//! The `pt` command: run the server, get back in when locked out, check an
//! installation.

use std::net::SocketAddr;

use pilottree_core::builtin::event;
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::authz::{Permit, Via};
use crate::backup::{BackupError, Kind, Lock, Unlock};
use crate::config::Config;
use crate::crypto::{MasterKey, Passwords};
use crate::keys::ServerKeys;
use crate::state::{AppState, system_clock};
use crate::{accounts, events};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
pt — PilotTree

  pt server          run the server
  pt admin recover   print a one-time setup code for a new administrator
                     (when nobody can sign in any more)
  pt backup          make a backup now, in the backup directory (and the bucket, if one is configured)
  pt restore FILE [--passphrase-file FILE | --identity-file FILE]
                     restore a backup into an empty database and data directory;
                     FILE may be s3:NAME, a backup in the configured bucket
  pt doctor          check this installation
  pt healthcheck     exit 0 if the server on this host answers (for containers)
  pt version         print the version

Making an extension module (these need no server):
EXT_USAGE

Configuration is read from PILOTTREE_* environment variables; see the installation guide.";

fn usage() -> String {
    USAGE.replace("EXT_USAGE", crate::authoring::USAGE)
}

async fn connect(config: &Config) -> Result<PgPool, Failure> {
    Ok(PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await?)
}

/// Runs the command line. Returns the process's exit code.
pub async fn run(args: &[String]) -> Result<i32, Failure> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["server"] => server().await.map(|()| 0),
        ["admin", "recover"] => recover().await.map(|()| 0),
        ["backup"] => backup().await.map(|()| 0),
        ["restore", file, options @ ..] => restore(file, options).await.map(|()| 0),
        ["doctor"] => doctor().await,
        ["healthcheck"] => Ok(healthcheck()),
        ["ext", rest @ ..] => crate::authoring::run(rest),
        ["version" | "--version" | "-V"] => {
            println!("pt {}", crate::VERSION);
            Ok(0)
        }
        [] | ["help" | "--help" | "-h"] => {
            println!("{}", usage());
            Ok(0)
        }
        _ => {
            eprintln!("{}", usage());
            Ok(2)
        }
    }
}

fn print_setup_code(config: &Config, code: &str, purpose: &str) {
    println!();
    println!("  {purpose}");
    println!(
        "  Open {}/setup and enter this code (valid for 30 minutes, usable once):",
        config.public_origin
    );
    println!();
    println!("      {code}");
    println!();
}

async fn server() -> Result<(), Failure> {
    let config = Config::from_env()?;
    let master_key = MasterKey::load_or_create(&config.data_dir)?;
    let keys = ServerKeys::load_or_create(&config.data_dir)?;
    let pool = connect(&config).await?;
    let clock = system_clock();
    // A migration cannot be undone, so what is there is copied first.
    if crate::backup::owed_before_migrating(&pool).await? {
        match Lock::from_config(&config) {
            Some(lock) => {
                let (file, _) =
                    crate::backup::create(&pool, &config, &lock, Kind::PreMigration, clock())
                        .await?;
                tracing::info!(file = %file.display(), "backed up before changing the schema");
            }
            None if config.migrate_without_backup => {
                tracing::warn!("changing the schema without a backup, as configured");
            }
            None => {
                return Err(format!(
                    "this version changes the database's schema, and no backup can be made first: {}. \
                     Or set PILOTTREE_MIGRATE_WITHOUT_BACKUP=true to go ahead without one.",
                    BackupError::NoKey
                )
                .into());
            }
        }
    }
    crate::prepare(&pool, clock())
        .await
        .map_err(|error| error.message)?;
    // Whether this is a demonstration is the database's word as much as
    // the configuration's: the two must agree before anything listens.
    crate::demo::prepare(&pool, config.demo, clock()).await?;
    if config.demo {
        println!();
        println!("  THIS IS A DEMONSTRATION: anyone who can reach it is let in as anyone.");
        println!("  Open {} and choose who to be.", config.public_origin);
        println!();
    } else if let Some(code) = crate::offer_setup_code(&pool, clock())
        .await
        .map_err(|error| error.message)?
    {
        print_setup_code(&config, &code, "PilotTree has no administrator yet.");
    }
    let listen = config.listen;
    let demo = config.demo;
    let state = AppState::new(pool, config, master_key, keys, Passwords::default(), clock);
    tokio::spawn(crate::background(state.clone()));
    if demo {
        tokio::spawn(crate::demo::run(state.clone()));
    }
    // What sessions serve is shown at an address of its own, never the
    // console's.
    if let Some(preview) = state.config.preview.clone() {
        let previews = tokio::net::TcpListener::bind(preview.listen).await?;
        tracing::info!(listen = %preview.listen, origin = %preview.origin, "showing previews");
        let router = crate::preview::router(state.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(previews, router).await {
                tracing::error!(%error, "previews are no longer shown");
            }
        });
    }
    // And so are people's own browsers.
    if let Some(shown) = state.config.browser.clone() {
        let browsers = tokio::net::TcpListener::bind(shown.listen).await?;
        tracing::info!(listen = %shown.listen, origin = %shown.origin, "showing browsers");
        let router = crate::browser::router(state.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(browsers, router).await {
                tracing::error!(%error, "browsers are no longer shown");
            }
        });
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "listening");
    axum::serve(
        listener,
        crate::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("a handler for SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    })
    .await?;
    Ok(())
}

/// Being able to run this — on the server's host, with its configuration —
/// is the authorisation.
async fn recover() -> Result<(), Failure> {
    let config = Config::from_env()?;
    let pool = connect(&config).await?;
    let now = system_clock()();
    crate::prepare(&pool, now)
        .await
        .map_err(|error| error.message)?;
    let mut tx = pool.begin().await?;
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
        .fetch_one(&mut *tx)
        .await?;
    let purpose = if accounts == 0 { "init" } else { "recover" };
    let code = accounts::new_setup_code(&mut tx, purpose, now)
        .await
        .map_err(|error| error.message)?;
    if purpose == "recover" {
        let permit = Permit::system(Via::Cli);
        let seq = events::append(
            &mut tx,
            &permit,
            event::ADMIN_RECOVERY_STARTED,
            None,
            json!({}),
            now,
        )
        .await
        .map_err(|error| error.message)?;
        let admins = accounts::active_platform_admins(&mut tx)
            .await
            .map_err(|error| error.message)?;
        events::notify(&mut tx, &admins, seq)
            .await
            .map_err(|error| error.message)?;
    }
    tx.commit().await?;
    let purpose = if purpose == "init" {
        "PilotTree has no administrator yet."
    } else {
        "A new platform administrator can be created. Every administrator is told that this was done."
    };
    print_setup_code(&config, &code, purpose);
    Ok(())
}

async fn backup() -> Result<(), Failure> {
    let config = Config::from_env()?;
    let lock = Lock::from_config(&config).ok_or(BackupError::NoKey)?;
    let pool = connect(&config).await?;
    let now = system_clock()();
    let (file, manifest) = crate::backup::create(&pool, &config, &lock, Kind::Manual, now).await?;
    let mut tx = pool.begin().await?;
    let size = std::fs::metadata(&file)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let name = file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    let payload = json!({ "file": name, "kind": Kind::Manual.as_str(), "size": size });
    events::append(
        &mut tx,
        &Permit::system(Via::Cli),
        event::BACKUP_CREATED,
        None,
        payload,
        now,
    )
    .await
    .map_err(|error| error.message)?;
    tx.commit().await?;
    let rows: u64 = manifest.tables.iter().map(|table| table.rows).sum();
    println!(
        "{} ({} tables, {rows} rows, {size} bytes)",
        file.display(),
        manifest.tables.len()
    );
    if let Some(bucket) = config.backup_s3.clone() {
        let bucket = crate::s3::S3::new(bucket).map_err(|error| error.to_string())?;
        let name = name.unwrap_or_default();
        // The backup is made; a copy that did not arrive is still a failure
        // of what was asked.
        bucket.put_file(&name, &file).await.map_err(|error| {
            format!("the backup was made, but not copied to the bucket: {error}")
        })?;
        println!("copied to {}", bucket.location(&name));
    }
    Ok(())
}

/// Being able to run this — on the server's host, with its configuration,
/// against an empty database — is the authorisation.
async fn restore(file: &str, options: &[&str]) -> Result<(), Failure> {
    let config = Config::from_env()?;
    let unlock = match options {
        [] => match &config.backup_passphrase {
            Some(passphrase) => Unlock::Passphrase(passphrase.clone()),
            None => {
                return Err(
                    "say what opens the backup: --passphrase-file FILE or --identity-file FILE"
                        .into(),
                );
            }
        },
        ["--passphrase-file", path] => {
            Unlock::Passphrase(std::fs::read_to_string(path)?.trim().to_owned())
        }
        ["--identity-file", path] => Unlock::IdentityFile(path.into()),
        _ => {
            eprintln!("{}", usage());
            return Err(
                "restore takes a file and at most one of --passphrase-file, --identity-file".into(),
            );
        }
    };
    // From the bucket: fetched first, into the backup directory.
    let fetched;
    let file = match file.strip_prefix("s3:") {
        Some(name) => {
            if crate::backup::parse_name(name).is_none() {
                return Err(format!("`{name}` is not a backup's name").into());
            }
            let bucket = config
                .backup_s3
                .clone()
                .ok_or("no bucket is configured (PILOTTREE_BACKUP_S3_BUCKET)")?;
            let bucket = crate::s3::S3::new(bucket).map_err(|error| error.to_string())?;
            std::fs::create_dir_all(&config.backup_dir)?;
            fetched = config.backup_dir.join(name);
            bucket
                .get_file(name, &fetched)
                .await
                .map_err(|error| error.to_string())?;
            println!("fetched {} to {}", bucket.location(name), fetched.display());
            fetched.as_path()
        }
        None => std::path::Path::new(file),
    };
    let pool = connect(&config).await?;
    let restored = crate::backup::restore(&pool, &config, file, unlock).await?;
    let now = system_clock()();
    // The built-in definitions of this version, as at every start.
    crate::prepare(&pool, now)
        .await
        .map_err(|error| error.message)?;
    let mut tx = pool.begin().await?;
    let made = restored
        .manifest
        .created_at
        .format(&time::format_description::well_known::Rfc3339)?;
    let payload = json!({
        "made_at": made,
        "schema_version": restored.manifest.schema_version,
        "made_by_version": restored.manifest.product_version,
    });
    events::append(
        &mut tx,
        &Permit::system(Via::Cli),
        event::BACKUP_RESTORED,
        None,
        payload,
        now,
    )
    .await
    .map_err(|error| error.message)?;
    tx.commit().await?;
    let rows: u64 = restored
        .manifest
        .tables
        .iter()
        .map(|table| table.rows)
        .sum();
    println!(
        "restored the backup made {made}: {} tables, {rows} rows, {} files",
        restored.manifest.tables.len(),
        restored.files
    );
    println!("everyone has to sign in again; agents reconnect by themselves");
    Ok(())
}

async fn doctor() -> Result<i32, Failure> {
    let mut failures = 0;
    let mut report = |name: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("  ok    {name}: {detail}"),
        Err(detail) => {
            failures += 1;
            println!("  FAIL  {name}: {detail}");
        }
    };

    let config = match Config::from_env() {
        Ok(config) => {
            report(
                "configuration",
                Ok(format!("serving {}", config.public_origin)),
            );
            config
        }
        Err(error) => {
            report("configuration", Err(error.to_string()));
            return Ok(1);
        }
    };
    let keys = config.data_dir.join("keys/master.key");
    report(
        "master key",
        match std::fs::read(&keys) {
            Ok(bytes) if bytes.len() == 32 => Ok(format!("{} is readable", keys.display())),
            Ok(_) => Err(format!("{} does not hold a 256-bit key", keys.display())),
            Err(error) => Err(format!(
                "{}: {error} (created at the server's first start)",
                keys.display()
            )),
        },
    );
    // Not having a backup is not a failure of the installation; saying
    // nothing about it would be one of this command.
    let backups = crate::backup::list(&config.backup_dir);
    let backup_note = match (Lock::from_config(&config), backups.first()) {
        (None, _) => {
            "NOT CONFIGURED: no backup can be made (see the installation guide)".to_owned()
        }
        (Some(_), None) => format!(
            "configured; none made yet in {}",
            config.backup_dir.display()
        ),
        (Some(_), Some(latest)) => format!(
            "{} in {}, the latest from {}",
            backups.len(),
            config.backup_dir.display(),
            latest.created_at.date()
        ),
    };
    report("backups", Ok(backup_note));
    if let Some(bucket) = config.backup_s3.clone() {
        let asked = match crate::s3::S3::new(bucket) {
            Ok(bucket) => bucket
                .list()
                .await
                .map(|copies| format!("{} backups in {}", copies.len(), bucket.location("")))
                .map_err(|error| error.to_string()),
            Err(error) => Err(error.to_string()),
        };
        report("backup bucket", asked);
    }
    let pool = match connect(&config).await {
        Ok(pool) => {
            report("database", Ok("connected".to_owned()));
            pool
        }
        Err(error) => {
            report("database", Err(error.to_string()));
            return Ok(1);
        }
    };

    let applied: Result<i64, _> =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
            .fetch_one(&pool)
            .await;
    let known = i64::try_from(crate::MIGRATOR.iter().count()).unwrap_or(i64::MAX);
    report(
        "schema",
        match applied {
            Ok(applied) if applied == known => Ok(format!("{applied} migrations applied")),
            Ok(applied) => Err(format!(
                "{applied} migrations applied, this version has {known}"
            )),
            Err(_) => Err("no migration has been applied; start the server once".to_owned()),
        },
    );
    if applied_ok(&pool).await {
        let mut conn = pool.acquire().await?;
        report(
            "event log",
            match events::verify(&mut conn).await {
                Ok(chain) if chain.broken_at.is_none() => {
                    Ok(format!("{} events, chain intact", chain.events))
                }
                Ok(chain) => Err(format!(
                    "the chain is broken at event {}",
                    chain.broken_at.unwrap_or_default()
                )),
                Err(error) => Err(error.message),
            },
        );
        let now = system_clock()();
        report(
            "platform administrator",
            match accounts::active_platform_admins(&mut conn).await {
                Ok(admins) if !admins.is_empty() => Ok(format!("{} active", admins.len())),
                Ok(_) => Err("none can sign in; run `pt admin recover`".to_owned()),
                Err(error) => Err(error.message),
            },
        );
        report(
            "project owner",
            match crate::authz::load(&mut conn).await {
                Ok(snapshot) => match snapshot.root_manager_gap(now) {
                    None => Ok("present".to_owned()),
                    Some(at) => Err(format!(
                        "nobody is allowed grant.manage on the root from {at}"
                    )),
                },
                Err(error) => Err(error.message),
            },
        );
    }
    println!(
        "{}",
        if failures == 0 {
            "All checks passed."
        } else {
            "Some checks failed."
        }
    );
    Ok(i32::from(failures > 0))
}

async fn applied_ok(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM event_type")
        .fetch_one(pool)
        .await
        .is_ok()
}

/// Asks the server in this container whether it is up, without needing
/// curl in the image.
fn healthcheck() -> i32 {
    use std::io::{Read, Write};
    use std::time::Duration;

    let listen = std::env::var(format!("{}LISTEN", crate::config::PREFIX)).unwrap_or_default();
    let port = listen
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(8080);
    let answer = || -> std::io::Result<String> {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(b"GET /readyz HTTP/1.0\r\n\r\n")?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    };
    match answer() {
        Ok(response)
            if response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200") =>
        {
            0
        }
        Ok(response) => {
            eprintln!(
                "pt: the server answered {}",
                response.lines().next().unwrap_or("nothing")
            );
            1
        }
        Err(error) => {
            eprintln!("pt: the server does not answer on port {port}: {error}");
            1
        }
    }
}
