//! Backup and restore: everything PilotTree keeps — the database and the
//! data directory — in one encrypted file, and back again.
//!
//! The file is a gzipped tar encrypted with age, so `age -d` and `tar` open
//! it without PilotTree:
//!
//! ```text
//! manifest.json        what is inside, and which schema version it is
//! db/<table>.copy      one table each, as PostgreSQL's COPY writes text
//! data/…               the data directory (the server's keys among it)
//! ```
//!
//! It is always encrypted (decision 0003): the data directory holds the
//! master key. Restoring is into an empty database and an empty data
//! directory: the schema is brought to exactly the backup's version, the
//! rows are loaded, and only then is the schema migrated forward — so an
//! older backup restores into a newer server.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use age::secrecy::SecretString;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, PgConnection, PgPool, Row};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::config::Config;

/// The layout of the file. A reader refuses one it does not know.
pub const FORMAT: u32 = 1;

const MIGRATIONS_TABLE: &str = "_sqlx_migrations";

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error(
        "no backup can be made: set PILOTTREE_BACKUP_PASSPHRASE_FILE or PILOTTREE_BACKUP_RECIPIENTS"
    )]
    NoKey,
    #[error("`{0}` is not an age public key")]
    BadRecipient(String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("the database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the schema could not be prepared: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("the file cannot be opened with this passphrase or key")]
    WrongKey,
    #[error("the file is not a PilotTree backup: {0}")]
    NotABackup(String),
    #[error(
        "the backup is from a newer PilotTree than this one (schema {found}, this one knows up to {known})"
    )]
    Newer { found: i64, known: i64 },
    #[error("restore only into an empty installation: {0} is not empty")]
    NotEmpty(&'static str),
    #[error(
        "{0} — the restore stopped part-way: empty the database and the data directory before trying again"
    )]
    Partial(Box<BackupError>),
    #[error("{0}")]
    Other(String),
}

fn io(what: impl Into<String>) -> impl FnOnce(std::io::Error) -> BackupError {
    let what = what.into();
    move |error| BackupError::Io(what, error)
}

/// What a backup is encrypted with.
#[derive(Clone)]
pub enum Lock {
    Passphrase(String),
    /// age public keys: whoever holds a matching private key can open the
    /// backup, and the server that made it cannot.
    Recipients(Vec<String>),
}

impl Lock {
    /// From the configuration. Recipients win over a passphrase: someone who
    /// set them does not want the server to be able to read its backups.
    #[must_use]
    pub fn from_config(config: &Config) -> Option<Self> {
        if !config.backup_recipients.is_empty() {
            Some(Lock::Recipients(config.backup_recipients.clone()))
        } else {
            config.backup_passphrase.clone().map(Lock::Passphrase)
        }
    }
}

/// What opens a backup.
pub enum Unlock {
    Passphrase(String),
    /// A file of age private keys.
    IdentityFile(PathBuf),
}

/// Why a backup was made; part of its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Manual,
    Scheduled,
    PreMigration,
}

impl Kind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Manual => "manual",
            Kind::Scheduled => "scheduled",
            Kind::PreMigration => "pre-migration",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "manual" => Some(Kind::Manual),
            "scheduled" => Some(Kind::Scheduled),
            "pre-migration" => Some(Kind::PreMigration),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableInfo {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceInfo {
    pub name: String,
    pub last_value: i64,
    pub is_called: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub product_version: String,
    /// The newest migration applied when the backup was made.
    pub schema_version: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub tables: Vec<TableInfo>,
    pub sequences: Vec<SequenceInfo>,
}

/// A backup file in the backup directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    pub created_at: OffsetDateTime,
}

const NAME_PREFIX: &str = "pilottree-";
const NAME_SUFFIX: &str = ".tar.gz.age";
const STAMP: &[time::format_description::BorrowedFormatItem<'static>] =
    time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");

fn file_name(kind: Kind, at: OffsetDateTime) -> String {
    let stamp = at
        .to_offset(time::UtcOffset::UTC)
        .format(STAMP)
        .expect("a time can be written");
    format!("{NAME_PREFIX}{}-{stamp}{NAME_SUFFIX}", kind.as_str())
}

/// The kind and time in a backup's name — and so whether it is one.
#[must_use]
pub fn parse_name(name: &str) -> Option<(Kind, OffsetDateTime)> {
    let middle = name.strip_prefix(NAME_PREFIX)?.strip_suffix(NAME_SUFFIX)?;
    let (kind, stamp) = middle.rsplit_once('-')?;
    let at = time::PrimitiveDateTime::parse(stamp, STAMP)
        .ok()?
        .assume_utc();
    Some((Kind::parse(kind)?, at))
}

/// The backups in a directory, newest first.
#[must_use]
pub fn list(dir: &Path) -> Vec<Listed> {
    let mut found: Vec<Listed> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (kind, created_at) = parse_name(&name)?;
            let size = entry.metadata().ok()?.len();
            Some(Listed {
                name,
                kind,
                size,
                created_at,
            })
        })
        .collect();
    found.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.name.cmp(&a.name)));
    found
}

/// Deletes the scheduled backups beyond the newest `keep`. Returns their names.
pub fn prune(dir: &Path, keep: usize) -> Vec<String> {
    let mut removed = Vec::new();
    let scheduled = list(dir)
        .into_iter()
        .filter(|backup| backup.kind == Kind::Scheduled);
    for backup in scheduled.skip(keep) {
        if std::fs::remove_file(dir.join(&backup.name)).is_ok() {
            removed.push(backup.name);
        }
    }
    removed
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn private_dir(path: &Path) -> Result<(), BackupError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(io(path.display().to_string()))
}

// ───────────────────────── making one ─────────────────────────

/// The tables of the application, in name order.
async fn tables(conn: &mut PgConnection) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() AND c.relkind = 'r' AND c.relname <> $1 ORDER BY c.relname",
    )
    .bind(MIGRATIONS_TABLE)
    .fetch_all(conn)
    .await
}

/// Writes every table to a file of its own, from one consistent view of
/// the database, and describes what was written.
async fn dump(pool: &PgPool, spool: &Path, now: OffsetDateTime) -> Result<Manifest, BackupError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let schema_version: i64 =
        sqlx::query_scalar("SELECT COALESCE(max(version), 0) FROM _sqlx_migrations WHERE success")
            .fetch_one(&mut *tx)
            .await?;

    let mut described = Vec::new();
    for table in tables(&mut tx).await? {
        // Not the columns the database computes by itself.
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT a.attname::text FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema() AND c.relname = $1 AND a.attnum > 0
               AND NOT a.attisdropped AND a.attgenerated = '' ORDER BY a.attnum",
        )
        .bind(&table)
        .fetch_all(&mut *tx)
        .await?;
        let list = columns
            .iter()
            .map(|column| quote(column))
            .collect::<Vec<_>>()
            .join(", ");
        let statement = format!("COPY {} ({list}) TO STDOUT", quote(&table));
        let path = spool.join("db").join(format!("{table}.copy"));
        let mut file = tokio::fs::File::create(&path)
            .await
            .map_err(io(path.display().to_string()))?;
        let mut rows = 0u64;
        {
            let mut stream = tx.copy_out_raw(&statement).await?;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                // In this format a row is a line; a newline inside a value is escaped.
                rows += chunk.iter().filter(|byte| **byte == b'\n').count() as u64;
                file.write_all(&chunk)
                    .await
                    .map_err(io(path.display().to_string()))?;
            }
        }
        file.flush().await.map_err(io(path.display().to_string()))?;
        described.push(TableInfo {
            name: table,
            columns,
            rows,
        });
    }

    let names: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() AND c.relkind = 'S' ORDER BY c.relname",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut sequences = Vec::new();
    for name in names {
        let row = sqlx::query(AssertSqlSafe(format!(
            "SELECT last_value, is_called FROM {}",
            quote(&name)
        )))
        .fetch_one(&mut *tx)
        .await?;
        sequences.push(SequenceInfo {
            name,
            last_value: row.get("last_value"),
            is_called: row.get("is_called"),
        });
    }
    tx.commit().await?;
    Ok(Manifest {
        format: FORMAT,
        product_version: env!("CARGO_PKG_VERSION").to_owned(),
        schema_version,
        created_at: now,
        tables: described,
        sequences,
    })
}

/// Every regular file under `dir`, relative to it, skipping `skip` (the
/// backup directory, when it is inside) and anything that is not a plain
/// file or directory.
fn files_under(dir: &Path, skip: &Path) -> Result<Vec<PathBuf>, BackupError> {
    fn walk(base: &Path, dir: &Path, skip: &Path, found: &mut Vec<PathBuf>) -> std::io::Result<()> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            if path == skip {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                walk(base, &path, skip, found)?;
            } else if kind.is_file() {
                found.push(path.strip_prefix(base).expect("under the base").to_owned());
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    match walk(dir, dir, skip, &mut found) {
        Ok(()) => Ok(found),
        // No data directory yet is an empty one.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(BackupError::Io(dir.display().to_string(), error)),
    }
}

fn encryptor(lock: &Lock) -> Result<age::Encryptor, BackupError> {
    match lock {
        Lock::Passphrase(passphrase) => Ok(age::Encryptor::with_user_passphrase(
            SecretString::from(passphrase.clone()),
        )),
        Lock::Recipients(keys) => {
            let recipients: Vec<age::x25519::Recipient> = keys
                .iter()
                .map(|key| {
                    key.parse()
                        .map_err(|_| BackupError::BadRecipient(key.clone()))
                })
                .collect::<Result<_, _>>()?;
            age::Encryptor::with_recipients(
                recipients
                    .iter()
                    .map(|recipient| recipient as &dyn age::Recipient),
            )
            .map_err(|error| BackupError::Other(error.to_string()))
        }
    }
}

fn append(
    archive: &mut tar::Builder<impl Write>,
    name: &Path,
    mode: u32,
    mtime: u64,
    size: u64,
    content: impl Read,
) -> std::io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(mode);
    header.set_mtime(mtime);
    header.set_entry_type(tar::EntryType::Regular);
    archive.append_data(&mut header, name, content)
}

/// Packs the dumped tables and the data directory into the encrypted file.
fn pack(
    spool: &Path,
    data_dir: &Path,
    backup_dir: &Path,
    lock: &Lock,
    manifest: &Manifest,
    target: &Path,
) -> Result<(), BackupError> {
    let partial = target.with_extension("partial");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .map_err(io(partial.display().to_string()))?;
    let written = (|| -> Result<(), BackupError> {
        let what = || target.display().to_string();
        let encrypted = encryptor(lock)?
            .wrap_output(BufWriter::new(file))
            .map_err(io(what()))?;
        let mut archive = tar::Builder::new(GzEncoder::new(encrypted, Compression::default()));
        let mtime = u64::try_from(manifest.created_at.unix_timestamp()).unwrap_or(0);

        let described = serde_json::to_vec_pretty(manifest).expect("a manifest is serialisable");
        append(
            &mut archive,
            Path::new("manifest.json"),
            0o600,
            mtime,
            described.len() as u64,
            described.as_slice(),
        )
        .map_err(io(what()))?;
        for table in &manifest.tables {
            let name = format!("db/{}.copy", table.name);
            let path = spool.join(&name);
            let source = File::open(&path).map_err(io(path.display().to_string()))?;
            let size = source
                .metadata()
                .map_err(io(path.display().to_string()))?
                .len();
            append(&mut archive, Path::new(&name), 0o600, mtime, size, source)
                .map_err(io(what()))?;
        }
        for relative in files_under(data_dir, backup_dir)? {
            let path = data_dir.join(&relative);
            let source = File::open(&path).map_err(io(path.display().to_string()))?;
            let metadata = source.metadata().map_err(io(path.display().to_string()))?;
            let name = Path::new("data").join(&relative);
            let mode = metadata.permissions().mode() & 0o777;
            append(&mut archive, &name, mode, mtime, metadata.len(), source).map_err(io(what()))?;
        }
        let file = archive
            .into_inner()
            .and_then(GzEncoder::finish)
            .and_then(age::stream::StreamWriter::finish)
            .and_then(|buffered| {
                buffered
                    .into_inner()
                    .map_err(std::io::IntoInnerError::into_error)
            })
            .map_err(io(what()))?;
        file.sync_all().map_err(io(what()))
    })();
    match written {
        Ok(()) => std::fs::rename(&partial, target).map_err(io(target.display().to_string())),
        Err(error) => {
            let _ = std::fs::remove_file(&partial);
            Err(error)
        }
    }
}

/// Makes a backup in the configured directory. Returns where, and what it
/// holds.
pub async fn create(
    pool: &PgPool,
    config: &Config,
    lock: &Lock,
    kind: Kind,
    now: OffsetDateTime,
) -> Result<(PathBuf, Manifest), BackupError> {
    private_dir(&config.backup_dir)?;
    let spool = config
        .backup_dir
        .join(format!(".partial-{}", Uuid::new_v4()));
    private_dir(&spool.join("db"))?;
    let target = config.backup_dir.join(file_name(kind, now));
    let made = async {
        let manifest = dump(pool, &spool, now).await?;
        let (data_dir, backup_dir) = (config.data_dir.clone(), config.backup_dir.clone());
        let (spool, lock, target, packed) = (
            spool.clone(),
            lock.clone(),
            target.clone(),
            manifest.clone(),
        );
        tokio::task::spawn_blocking(move || {
            pack(&spool, &data_dir, &backup_dir, &lock, &packed, &target)
        })
        .await
        .map_err(|error| BackupError::Other(error.to_string()))??;
        Ok(manifest)
    }
    .await;
    let _ = std::fs::remove_dir_all(&spool);
    made.map(|manifest| (target, manifest))
}

// ───────────────────────── putting one back ─────────────────────────

fn decrypted(file: &Path, unlock: &Unlock) -> Result<impl Read, BackupError> {
    let source = BufReader::new(File::open(file).map_err(io(file.display().to_string()))?);
    let decryptor = age::Decryptor::new_buffered(source)
        .map_err(|_| BackupError::NotABackup("it is not an age file".to_owned()))?;
    let opened = match unlock {
        Unlock::Passphrase(passphrase) => {
            let identity = age::scrypt::Identity::new(SecretString::from(passphrase.clone()));
            decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity))
        }
        Unlock::IdentityFile(path) => {
            let identities = age::IdentityFile::from_file(path.display().to_string())
                .map_err(io(path.display().to_string()))?
                .into_identities()
                .map_err(|_| BackupError::WrongKey)?;
            decryptor.decrypt(
                identities
                    .iter()
                    .map(|identity| identity.as_ref() as &dyn age::Identity),
            )
        }
    };
    opened.map_err(|_| BackupError::WrongKey)
}

/// Unpacks the file into `spool`, accepting only what a backup contains:
/// plain files under the three known names, nothing that climbs out.
fn unpack(file: &Path, unlock: &Unlock, spool: &Path) -> Result<Manifest, BackupError> {
    let broken = |error: std::io::Error| BackupError::NotABackup(error.to_string());
    let mut archive = tar::Archive::new(GzDecoder::new(decrypted(file, unlock)?));
    for entry in archive.entries().map_err(broken)? {
        let mut entry = entry.map_err(broken)?;
        let path = entry.path().map_err(broken)?.into_owned();
        let plain = path
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        let known = path == Path::new("manifest.json")
            || path.starts_with("db")
            || path.starts_with("data");
        if !plain || !known {
            return Err(BackupError::NotABackup(format!(
                "unexpected entry {}",
                path.display()
            )));
        }
        match entry.header().entry_type() {
            tar::EntryType::Directory => continue,
            tar::EntryType::Regular => {}
            _ => {
                return Err(BackupError::NotABackup(format!(
                    "{} is not a plain file",
                    path.display()
                )));
            }
        }
        let target = spool.join(&path);
        if let Some(parent) = target.parent() {
            private_dir(parent)?;
        }
        let mode = entry.header().mode().unwrap_or(0o600) & 0o777;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&target)
            .map_err(io(target.display().to_string()))?;
        std::io::copy(&mut entry, &mut out).map_err(broken)?;
    }
    let manifest = std::fs::read(spool.join("manifest.json"))
        .map_err(|_| BackupError::NotABackup("it has no manifest".to_owned()))?;
    let manifest: Manifest = serde_json::from_slice(&manifest)
        .map_err(|error| BackupError::NotABackup(error.to_string()))?;
    if manifest.format != FORMAT {
        return Err(BackupError::NotABackup(format!(
            "its layout is version {}, this PilotTree reads version {FORMAT}",
            manifest.format
        )));
    }
    Ok(manifest)
}

/// Whether there is anything in the data directory besides the backups.
fn data_dir_is_empty(config: &Config) -> Result<bool, BackupError> {
    Ok(files_under(&config.data_dir, &config.backup_dir)?.is_empty())
}

/// Loads the rows. The schema is already at the backup's version. In one
/// transaction: all of it, or nothing.
async fn load(pool: &PgPool, spool: &Path, manifest: &Manifest) -> Result<(), BackupError> {
    let mut tx = pool.begin().await?;
    let present = tables(&mut tx).await?;
    for table in &manifest.tables {
        if !present.contains(&table.name) {
            return Err(BackupError::NotABackup(format!(
                "it holds a table `{}` that schema version {} does not have",
                table.name, manifest.schema_version
            )));
        }
    }
    // Rows go in as they were, not as triggers would have them; and tables
    // refer to each other in circles, so the references are checked at the
    // end, all at once, by putting the constraints back.
    let references = sqlx::query(
        "SELECT conrelid::regclass::text AS on_table, conname::text AS name, pg_get_constraintdef(oid) AS definition
         FROM pg_constraint WHERE contype = 'f' AND connamespace = current_schema()::regnamespace
         ORDER BY conrelid::regclass::text, conname",
    )
    .fetch_all(&mut *tx)
    .await?;
    for table in &present {
        sqlx::query(AssertSqlSafe(format!(
            "ALTER TABLE {} DISABLE TRIGGER USER",
            quote(table)
        )))
        .execute(&mut *tx)
        .await?;
    }
    for row in &references {
        let statement = format!(
            "ALTER TABLE {} DROP CONSTRAINT {}",
            row.get::<String, _>("on_table"),
            quote(&row.get::<String, _>("name"))
        );
        sqlx::query(AssertSqlSafe(statement))
            .execute(&mut *tx)
            .await?;
    }
    // What the migrations themselves put in is replaced by what was there.
    let all = present
        .iter()
        .map(|table| quote(table))
        .collect::<Vec<_>>()
        .join(", ");
    sqlx::query(AssertSqlSafe(format!("TRUNCATE {all}")))
        .execute(&mut *tx)
        .await?;

    for table in &manifest.tables {
        let list = table
            .columns
            .iter()
            .map(|column| quote(column))
            .collect::<Vec<_>>()
            .join(", ");
        let statement = format!("COPY {} ({list}) FROM STDIN", quote(&table.name));
        let path = spool.join("db").join(format!("{}.copy", table.name));
        let mut file = tokio::fs::File::open(&path).await.map_err(|_| {
            BackupError::NotABackup(format!("the table `{}` is missing", table.name))
        })?;
        let mut copy = tx.copy_in_raw(&statement).await?;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .await
                .map_err(io(path.display().to_string()))?;
            if read == 0 {
                break;
            }
            copy.send(&buffer[..read]).await?;
        }
        let rows = copy.finish().await?;
        if rows != table.rows {
            return Err(BackupError::NotABackup(format!(
                "the table `{}` has {rows} rows, the manifest says {}",
                table.name, table.rows
            )));
        }
    }

    for row in &references {
        let statement = format!(
            "ALTER TABLE {} ADD CONSTRAINT {} {}",
            row.get::<String, _>("on_table"),
            quote(&row.get::<String, _>("name")),
            row.get::<String, _>("definition")
        );
        sqlx::query(AssertSqlSafe(statement))
            .execute(&mut *tx)
            .await?;
    }
    for table in &present {
        sqlx::query(AssertSqlSafe(format!(
            "ALTER TABLE {} ENABLE TRIGGER USER",
            quote(table)
        )))
        .execute(&mut *tx)
        .await?;
    }
    for sequence in &manifest.sequences {
        sqlx::query("SELECT setval(to_regclass($1), $2, $3)")
            .bind(quote(&sequence.name))
            .bind(sequence.last_value)
            .bind(sequence.is_called)
            .execute(&mut *tx)
            .await?;
    }
    // Nobody is signed in to a server that has just come back from a file.
    sqlx::query("DELETE FROM login_session")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Puts the data directory's files where they belong.
fn place_files(spool: &Path, data_dir: &Path) -> Result<u64, BackupError> {
    let from = spool.join("data");
    let mut placed = 0;
    for relative in files_under(&from, Path::new(""))? {
        let target = data_dir.join(&relative);
        if let Some(parent) = target.parent() {
            private_dir(parent)?;
        }
        let source = from.join(&relative);
        std::fs::copy(&source, &target).map_err(io(target.display().to_string()))?;
        placed += 1;
    }
    Ok(placed)
}

/// What a restore did.
#[derive(Debug)]
pub struct Restored {
    pub manifest: Manifest,
    pub files: u64,
}

/// Restores a backup into an empty database and an empty data directory,
/// then brings the schema to this version's.
pub async fn restore(
    pool: &PgPool,
    config: &Config,
    file: &Path,
    unlock: Unlock,
) -> Result<Restored, BackupError> {
    let existing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() AND c.relkind = 'r'",
    )
    .fetch_one(pool)
    .await?;
    if existing > 0 {
        return Err(BackupError::NotEmpty("the database"));
    }
    if !data_dir_is_empty(config)? {
        return Err(BackupError::NotEmpty("the data directory"));
    }

    private_dir(&config.backup_dir)?;
    let spool = config
        .backup_dir
        .join(format!(".restore-{}", Uuid::new_v4()));
    private_dir(&spool)?;
    let restored = async {
        // Everything that can be wrong with the file is found before the
        // database is touched.
        let (source, into) = (file.to_owned(), spool.clone());
        let manifest = tokio::task::spawn_blocking(move || unpack(&source, &unlock, &into))
            .await
            .map_err(|error| BackupError::Other(error.to_string()))??;
        let known = crate::MIGRATOR
            .iter()
            .map(|migration| migration.version)
            .max()
            .unwrap_or(0);
        if manifest.schema_version > known {
            return Err(BackupError::Newer {
                found: manifest.schema_version,
                known,
            });
        }
        let loaded = async {
            // The schema as it was when the backup was made ...
            crate::MIGRATOR
                .run_to(manifest.schema_version, pool)
                .await?;
            load(pool, &spool, &manifest).await?;
            // ... then forward to this version's.
            crate::MIGRATOR.run(pool).await?;
            place_files(&spool, &config.data_dir)
        }
        .await;
        match loaded {
            Ok(files) => Ok(Restored { manifest, files }),
            Err(error) => Err(BackupError::Partial(Box::new(error))),
        }
    }
    .await;
    let _ = std::fs::remove_dir_all(&spool);
    restored
}

/// Whether starting this version would change the schema of a database
/// that already holds something — the moment a backup is owed first.
pub async fn owed_before_migrating(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(MIGRATIONS_TABLE)
        .fetch_one(pool)
        .await?;
    if !exists {
        return Ok(false);
    }
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(pool)
            .await?;
    let known = crate::MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max();
    Ok(applied.is_some() && applied < known)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn a_backups_name_says_what_it_is_and_when() {
        let at = datetime!(2026-11-17 08:05:09 UTC);
        let name = file_name(Kind::PreMigration, at);
        assert_eq!(name, "pilottree-pre-migration-20261117T080509Z.tar.gz.age");
        assert_eq!(parse_name(&name), Some((Kind::PreMigration, at)));
        assert_eq!(
            parse_name(&file_name(Kind::Manual, at)),
            Some((Kind::Manual, at))
        );
        for other in [
            "pilottree-manual-20261117T080509Z.tar.gz",
            "pilottree-nightly-20261117T080509Z.tar.gz.age",
            "pilottree-manual-2026.tar.gz.age",
            "../pilottree-manual-20261117T080509Z.tar.gz.age",
            "notes.txt",
        ] {
            assert_eq!(parse_name(other), None, "{other}");
        }
    }

    #[test]
    fn only_scheduled_backups_are_pruned_oldest_first() {
        let dir = std::env::temp_dir().join(format!("pt-backups-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = |day: u8| datetime!(2026-11-01 00:00:00 UTC).replace_day(day).unwrap();
        for day in 1..=5 {
            std::fs::write(dir.join(file_name(Kind::Scheduled, at(day))), b"x").unwrap();
        }
        std::fs::write(dir.join(file_name(Kind::Manual, at(1))), b"x").unwrap();
        std::fs::write(dir.join("unrelated.txt"), b"x").unwrap();

        let removed = prune(&dir, 2);
        assert_eq!(removed.len(), 3);
        let left = list(&dir);
        let days: Vec<u8> = left
            .iter()
            .filter(|backup| backup.kind == Kind::Scheduled)
            .map(|backup| backup.created_at.day())
            .collect();
        assert_eq!(days, [5, 4]);
        assert_eq!(
            left.iter()
                .filter(|backup| backup.kind == Kind::Manual)
                .count(),
            1
        );
        assert!(dir.join("unrelated.txt").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An archive as `pack` makes one, but holding exactly the entries given
    /// — written without the checks a well-behaved writer applies.
    fn archive(dir: &Path, entries: &[(&str, tar::EntryType, &[u8])]) -> PathBuf {
        let path = dir.join(format!("{}.tar.gz.age", Uuid::new_v4()));
        let lock = Lock::Passphrase("for the test".to_owned());
        let encrypted = encryptor(&lock)
            .unwrap()
            .wrap_output(File::create(&path).unwrap())
            .unwrap();
        let mut archive = tar::Builder::new(GzEncoder::new(encrypted, Compression::fast()));
        for (name, kind, content) in entries {
            let mut header = tar::Header::new_gnu();
            // Straight into the header: `set_path` would refuse what is tried here.
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(*kind);
            if *kind == tar::EntryType::Symlink {
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            archive.append(&header, *content).unwrap();
        }
        let encrypted = archive.into_inner().unwrap().finish().unwrap();
        encrypted.finish().unwrap();
        path
    }

    #[test]
    fn a_file_that_reaches_outside_is_not_unpacked() {
        let dir = std::env::temp_dir().join(format!("pt-unpack-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let unlock = || Unlock::Passphrase("for the test".to_owned());
        let manifest = serde_json::to_vec(&Manifest {
            format: FORMAT,
            product_version: "0.0.0".to_owned(),
            schema_version: 1,
            created_at: datetime!(2026-11-17 08:05:09 UTC),
            tables: Vec::new(),
            sequences: Vec::new(),
        })
        .unwrap();
        let regular = tar::EntryType::Regular;

        // What a backup looks like is accepted ...
        let good = archive(
            &dir,
            &[
                ("manifest.json", regular, &manifest),
                ("data/keys/master.key", regular, b"k"),
            ],
        );
        let spool = dir.join("good");
        assert!(unpack(&good, &unlock(), &spool).is_ok());
        assert!(spool.join("data/keys/master.key").exists());

        // ... and nothing else: a path that climbs out, an absolute one, a
        // name outside the three known, a link, a second file of one name.
        let bad: [&[(&str, tar::EntryType, &[u8])]; 5] = [
            &[
                ("manifest.json", regular, &manifest),
                ("data/../../escaped", regular, b"x"),
            ],
            &[
                ("manifest.json", regular, &manifest),
                ("/tmp/pt-absolute", regular, b"x"),
            ],
            &[
                ("manifest.json", regular, &manifest),
                ("elsewhere/file", regular, b"x"),
            ],
            &[
                ("manifest.json", regular, &manifest),
                ("data/link", tar::EntryType::Symlink, b""),
            ],
            &[
                ("manifest.json", regular, &manifest),
                ("manifest.json", regular, &manifest),
            ],
        ];
        for (index, entries) in bad.iter().enumerate() {
            let file = archive(&dir, entries);
            let spool = dir.join(format!("bad-{index}"));
            assert!(
                unpack(&file, &unlock(), &spool).is_err(),
                "{:?}",
                entries[1].0
            );
        }
        assert!(!dir.join("escaped").exists() && !Path::new("/tmp/pt-absolute").exists());
        // A layout this version does not know, and no manifest at all.
        let future = String::from_utf8(manifest.clone())
            .unwrap()
            .replace("\"format\":1", "\"format\":2");
        let file = archive(&dir, &[("manifest.json", regular, future.as_bytes())]);
        assert!(matches!(
            unpack(&file, &unlock(), &dir.join("future")),
            Err(BackupError::NotABackup(_))
        ));
        let file = archive(&dir, &[("data/x", regular, b"x")]);
        assert!(matches!(
            unpack(&file, &unlock(), &dir.join("bare")),
            Err(BackupError::NotABackup(_))
        ));
        // The wrong passphrase.
        let wrong = Unlock::Passphrase("not it".to_owned());
        assert!(matches!(
            unpack(&good, &wrong, &dir.join("wrong")),
            Err(BackupError::WrongKey)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_identifier_cannot_end_its_own_quoting() {
        assert_eq!(quote("node"), "\"node\"");
        assert_eq!(quote("we\"ird"), "\"we\"\"ird\"");
    }
}
