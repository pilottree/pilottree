//! Replacing this program with a newer one the server offers — only where
//! the machine's configuration allows it, only a signed one, only a newer
//! one, and only after the new one has shown it can reach the server. If it
//! then does not, it puts the old one back.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use pilottree_proto::message::UpdateMode;
use pilottree_proto::update::{self, Manifest};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::config::{CONFIG_ENV, Config, Paths, STATE_ENV};
use crate::identity::{Identity, write_private};

/// No agent program is anywhere near this size; more is refused unread.
const MAX_PROGRAM: u64 = 256 * 1024 * 1024;
/// A new program that has not reached the server after this many starts,
/// or this long, gives way to the old one.
pub const MAX_STARTS: u32 = 3;
pub const PROBATION: time::Duration = time::Duration::minutes(3);
const SELF_TEST: Duration = Duration::from_secs(90);

/// Whether this program's own file can be replaced by the user it runs as.
#[must_use]
pub fn can_replace(exe: &Path) -> bool {
    let Some(dir) = exe.parent() else {
        return false;
    };
    let probe = dir.join(format!(".pt-agent-write-test-{}", std::process::id()));
    let writable = std::fs::File::create(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    writable
}

/// The key releases are signed with — its public half — when this program
/// came from one: the build puts it in (`PILOTTREE_RELEASE_SIGNER`). A
/// program built from source carries none.
pub const RELEASE_KEY: Option<&str> = match option_env!("PILOTTREE_RELEASE_SIGNER") {
    Some(key) if !key.is_empty() => Some(key),
    _ => None,
};

/// Whose signature over a newer program this machine takes.
///
/// The keys the machine's own configuration names — or, when it names
/// none, the key the running program's release was signed with. The key
/// of the server it enrolled with only where the machine says so, or for a
/// program built from source on a machine that names none: a server that
/// has been taken over then cannot have a machine run a program of its own
/// making.
#[must_use]
pub fn trusted_keys(
    config: &Config,
    identity: &Identity,
    release_key: Option<&str>,
) -> Vec<[u8; 32]> {
    let named = &config.updates.trusted_keys;
    let mut trusted: Vec<[u8; 32]> = if named.is_empty() {
        release_key
            .and_then(pilottree_proto::decode_key)
            .into_iter()
            .collect()
    } else {
        named
            .iter()
            .filter_map(|key| pilottree_proto::decode_key(key))
            .collect()
    };
    // "Nobody at all" is only ever a program built from source. One that
    // was given a release key it cannot read came from a release that went
    // wrong, and takes nobody's word rather than its server's.
    let from_source = named.is_empty() && release_key.is_none();
    if config.updates.server_key || from_source {
        trusted.extend(
            identity
                .update_key
                .as_deref()
                .and_then(pilottree_proto::decode_key),
        );
    }
    trusted
}

/// Decides whether an offer may be taken at all. The reason for a refusal
/// is reported to the server. `signatures` are the ones the offer came
/// with: one by a key in `trusted` is enough.
pub fn consider(
    trusted: &[[u8; 32]],
    updates: UpdateMode,
    own_version: &str,
    manifest: &Manifest,
    signatures: &[&str],
) -> Result<(), String> {
    if updates != UpdateMode::Auto {
        return Err("updates from the server are off on this machine".to_owned());
    }
    if !trusted.iter().any(|key| {
        signatures
            .iter()
            .any(|signature| !signature.is_empty() && update::verify(key, manifest, signature))
    }) {
        return Err("the program is not signed by a key this machine trusts".to_owned());
    }
    if manifest.target != pilottree_proto::target() {
        return Err(format!(
            "the program is for {}, not for this machine",
            manifest.target
        ));
    }
    if !update::is_newer(&manifest.version, own_version) {
        return Err(format!(
            "version {} is not newer than {own_version}",
            manifest.version
        ));
    }
    if manifest.size == 0 || manifest.size > MAX_PROGRAM {
        return Err("the program's size is not plausible".to_owned());
    }
    Ok(())
}

/// A program on its way in, piece by piece.
pub struct Download {
    pub manifest: Manifest,
    pub path: PathBuf,
    /// Open while pieces arrive. Closed before the program is run: a file
    /// someone holds open for writing cannot be executed.
    file: Option<std::fs::File>,
    received: u64,
}

pub enum Progress {
    /// Ask for the piece at this offset next.
    More(u64),
    /// Everything has arrived and is what the signed manifest describes.
    Complete,
}

impl Download {
    /// Starts beside the running program, so that taking its place later is
    /// one rename.
    pub fn start(exe: &Path, manifest: Manifest) -> Result<Self, String> {
        let path = exe.with_extension("new");
        let file = std::fs::File::create(&path)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        Ok(Self {
            manifest,
            path,
            file: Some(file),
            received: 0,
        })
    }

    pub fn accept(
        &mut self,
        version: &str,
        offset: u64,
        data: &str,
        last: bool,
    ) -> Result<Progress, String> {
        if version != self.manifest.version || offset != self.received {
            return Err("a piece arrived that was not asked for".to_owned());
        }
        let bytes = data_encoding::BASE64
            .decode(data.as_bytes())
            .map_err(|_| "a piece is not base64".to_owned())?;
        self.received += bytes.len() as u64;
        if self.received > self.manifest.size || (bytes.is_empty() && !last) {
            return Err("the program is not the size that was signed".to_owned());
        }
        let mut file = self
            .file
            .take()
            .ok_or_else(|| "a piece arrived after the last".to_owned())?;
        file.write_all(&bytes)
            .map_err(|error| format!("cannot write the new program: {error}"))?;
        if !last {
            self.file = Some(file);
            return Ok(Progress::More(self.received));
        }
        file.sync_all()
            .map_err(|error| format!("cannot write the new program: {error}"))?;
        drop(file);
        let program = std::fs::read(&self.path)
            .map_err(|error| format!("cannot read the new program: {error}"))?;
        if !self.manifest.matches(&program) {
            return Err("the program is not the one that was signed".to_owned());
        }
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot make the new program runnable: {error}"))?;
        Ok(Progress::Complete)
    }

    pub fn discard(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Runs the new program's own check: it must start, read this machine's
/// configuration and reach the server with this agent's identity.
pub async fn self_test(program: &Path, paths: &Paths) -> Result<(), String> {
    let mut command = tokio::process::Command::new(program);
    command
        .arg("self-test")
        .env(CONFIG_ENV, &paths.config)
        .env(STATE_ENV, &paths.state)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // "Text file busy": some other program of this agent — a session being
    // started, say — was created in the instant the download was still open
    // for writing, and holds it open until it has started. That passes in
    // milliseconds; it is waited out rather than called a broken program.
    let mut busy = 0;
    let child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(error) if error.raw_os_error() == Some(26) && busy < 20 => {
                busy += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(error) => return Err(format!("the new program does not start: {error}")),
        }
    };
    match tokio::time::timeout(SELF_TEST, child.wait_with_output()).await {
        Ok(Ok(output)) if output.status.success() => Ok(()),
        Ok(Ok(output)) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let last = stderr.lines().last().unwrap_or("no reason given");
            Err(format!("the new program failed its own check: {last}"))
        }
        Ok(Err(error)) => Err(format!("the new program does not run: {error}")),
        Err(_) => Err("the new program's own check did not finish".to_owned()),
    }
}

/// What is remembered while a new program is on probation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub from: String,
    pub to: String,
    pub starts: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
}

fn marker_path(state: &Path) -> PathBuf {
    state.join("update.json")
}

pub fn previous_path(exe: &Path) -> PathBuf {
    exe.with_extension("previous")
}

impl Marker {
    #[must_use]
    pub fn load(state: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(marker_path(state)).ok()?).ok()
    }

    pub fn save(&self, state: &Path) -> std::io::Result<()> {
        write_private(
            &marker_path(state),
            &serde_json::to_vec(self).expect("serialisable"),
        )
    }

    pub fn clear(state: &Path) {
        let _ = std::fs::remove_file(marker_path(state));
    }

    /// Whether the new program has had its chance.
    #[must_use]
    pub fn expired(&self, now: OffsetDateTime) -> bool {
        self.starts > MAX_STARTS || now - self.since > PROBATION
    }
}

/// Puts the new program in the old one's place, keeping the old one beside
/// it, and notes that the new one is on probation.
pub fn swap(exe: &Path, new: &Path, state: &Path, from: &str, to: &str) -> Result<(), String> {
    let previous = previous_path(exe);
    std::fs::copy(exe, &previous)
        .map_err(|error| format!("cannot keep the old program: {error}"))?;
    let marker = Marker {
        from: from.to_owned(),
        to: to.to_owned(),
        starts: 0,
        since: OffsetDateTime::now_utc(),
    };
    marker
        .save(state)
        .map_err(|error| format!("cannot note the update: {error}"))?;
    if let Err(error) = std::fs::rename(new, exe) {
        Marker::clear(state);
        return Err(format!("cannot put the new program in place: {error}"));
    }
    Ok(())
}

/// Puts the old program back.
pub fn roll_back(exe: &Path) -> Result<(), String> {
    let previous = previous_path(exe);
    let staged = exe.with_extension("rollback");
    std::fs::copy(&previous, &staged)
        .map_err(|error| format!("the old program is gone: {error}"))?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
        .and_then(|()| std::fs::rename(&staged, exe))
        .map_err(|error| format!("cannot put the old program back: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;
    use pilottree_proto::enrollment::EnrollmentCode;

    const SERVER_SECRET: [u8; 32] = [5; 32];
    const RELEASE_SECRET: [u8; 32] = [6; 32];

    fn identity() -> Identity {
        let code = EnrollmentCode {
            server_key: [9; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        };
        let mut identity = Identity::new("https://tree.example.com", &code.to_string()).unwrap();
        identity.update_key = Some(pilottree_proto::encode_key(&update::public_key(
            &SERVER_SECRET,
        )));
        identity
    }

    fn offer(version: &str, secret: &[u8; 32]) -> (Manifest, String) {
        let manifest = Manifest::of(version, &pilottree_proto::target(), b"a newer program");
        let signature = update::sign(secret, &manifest);
        (manifest, signature)
    }

    fn auto() -> Config {
        let mut config = Config::default();
        config.updates.mode = Mode::Auto;
        config
    }

    #[test]
    fn an_offer_is_taken_only_when_everything_about_it_is_right() {
        let (manifest, signature) = offer("1.1.0", &SERVER_SECRET);
        let ok = |config: &Config, mode, manifest: &Manifest, signature: &str| {
            let trusted = trusted_keys(config, &identity(), None);
            consider(&trusted, mode, "1.0.0", manifest, &[signature])
        };
        assert_eq!(ok(&auto(), UpdateMode::Auto, &manifest, &signature), Ok(()));

        // The machine has not allowed it.
        assert!(ok(&Config::default(), UpdateMode::Off, &manifest, &signature).is_err());
        // Signed by someone else, or not what was signed.
        let (_, forged) = offer("1.1.0", &[7; 32]);
        assert!(ok(&auto(), UpdateMode::Auto, &manifest, &forged).is_err());
        let mut altered = manifest.clone();
        altered.sha256 = Manifest::of("", "", b"something else").sha256;
        assert!(ok(&auto(), UpdateMode::Auto, &altered, &signature).is_err());
        // Not newer: the same version, or an older one, however well signed.
        for version in ["1.0.0", "0.9.0"] {
            let (manifest, signature) = offer(version, &SERVER_SECRET);
            assert!(
                ok(&auto(), UpdateMode::Auto, &manifest, &signature).is_err(),
                "{version}"
            );
        }
        // For another kind of machine.
        let mut manifest = Manifest::of("1.1.0", "sparc-plan9", b"a newer program");
        let signature = update::sign(&SERVER_SECRET, &manifest);
        assert!(ok(&auto(), UpdateMode::Auto, &manifest, &signature).is_err());
        // Implausibly large.
        manifest.target = pilottree_proto::target();
        manifest.size = MAX_PROGRAM + 1;
        let signature = update::sign(&SERVER_SECRET, &manifest);
        assert!(ok(&auto(), UpdateMode::Auto, &manifest, &signature).is_err());
    }

    #[test]
    fn a_machine_that_names_its_signers_does_not_take_the_servers_word() {
        let mut config = auto();
        config.updates.trusted_keys = vec![pilottree_proto::encode_key(&update::public_key(
            &RELEASE_SECRET,
        ))];
        let (manifest, by_server) = offer("1.1.0", &SERVER_SECRET);
        let (_, by_release) = offer("1.1.0", &RELEASE_SECRET);
        let trusted = trusted_keys(&config, &identity(), None);
        let check = |signatures: &[&str]| {
            consider(&trusted, UpdateMode::Auto, "1.0.0", &manifest, signatures)
        };
        assert!(check(&[&by_server]).is_err());
        assert_eq!(check(&[&by_release]), Ok(()));
        // Either of the signatures an offer comes with will do; none, or an
        // empty one, will not.
        assert_eq!(check(&[&by_server, &by_release]), Ok(()));
        assert!(check(&[]).is_err());
        assert!(check(&["", &by_server]).is_err());
    }

    fn key_of(secret: &[u8; 32]) -> [u8; 32] {
        update::public_key(secret)
    }

    /// A program from a release takes the release's signature and not its
    /// server's, unless the machine says otherwise; one built from source
    /// has only its server to go by.
    #[test]
    fn a_program_from_a_release_does_not_take_its_servers_word_by_itself() {
        let release = pilottree_proto::encode_key(&key_of(&RELEASE_SECRET));
        let (server, released) = (key_of(&SERVER_SECRET), key_of(&RELEASE_SECRET));
        let keys =
            |config: &Config, carried: Option<&str>| trusted_keys(config, &identity(), carried);

        // Built from source, nothing named: the server it enrolled with.
        assert_eq!(keys(&auto(), None), [server]);
        // From a release, nothing named: the release's key, and only it.
        assert_eq!(keys(&auto(), Some(&release)), [released]);
        // The machine may take its server's word as well — by saying so.
        let mut both = auto();
        both.updates.server_key = true;
        assert_eq!(keys(&both, Some(&release)), [released, server]);
        // What the machine names comes before what the program carries.
        let other = [7u8; 32];
        let mut named = auto();
        named.updates.trusted_keys = vec![pilottree_proto::encode_key(&key_of(&other))];
        assert_eq!(keys(&named, Some(&release)), [key_of(&other)]);
        named.updates.server_key = true;
        assert_eq!(keys(&named, Some(&release)), [key_of(&other), server]);
        // A build given something that is no key is a release that went
        // wrong: it takes nobody's word — not its server's by default.
        assert!(keys(&auto(), Some("not a key")).is_empty());
        assert_eq!(keys(&both, Some("not a key")), [server]);

        // And so: the same offer, signed by the server alone, is taken by a
        // program built from source and refused by one from a release —
        // which takes it once the release has signed it too.
        let (manifest, by_server) = offer("1.1.0", &SERVER_SECRET);
        let (_, by_release) = offer("1.1.0", &RELEASE_SECRET);
        let taken = |trusted: &[[u8; 32]], signatures: &[&str]| {
            consider(trusted, UpdateMode::Auto, "1.0.0", &manifest, signatures).is_ok()
        };
        assert!(taken(&keys(&auto(), None), &[&by_server, ""]));
        assert!(!taken(&keys(&auto(), Some(&release)), &[&by_server, ""]));
        assert!(taken(
            &keys(&auto(), Some(&release)),
            &[&by_server, &by_release]
        ));
        assert!(taken(&keys(&both, Some(&release)), &[&by_server, ""]));
        // An enrolment that never learnt the server's key trusts nobody.
        let mut unknown = identity();
        unknown.update_key = None;
        assert!(trusted_keys(&auto(), &unknown, None).is_empty());
        assert!(!taken(&[], &[&by_server, &by_release]));
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pt-agent-update-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_download_must_be_exactly_what_was_signed() {
        let dir = scratch();
        let exe = dir.join("pt-agent");
        let program = b"a newer program";
        let manifest = Manifest::of("1.1.0", &pilottree_proto::target(), program);
        let piece = |bytes: &[u8]| data_encoding::BASE64.encode(bytes);

        let mut download = Download::start(&exe, manifest.clone()).unwrap();
        assert!(matches!(
            download.accept("1.1.0", 0, &piece(&program[..7]), false),
            Ok(Progress::More(7))
        ));
        // A piece out of order, or of another version.
        assert!(
            download
                .accept("1.1.0", 0, &piece(&program[..7]), false)
                .is_err()
        );
        assert!(
            download
                .accept("1.2.0", 7, &piece(&program[7..]), true)
                .is_err()
        );
        assert!(matches!(
            download.accept("1.1.0", 7, &piece(&program[7..]), true),
            Ok(Progress::Complete)
        ));
        let mode = std::fs::metadata(&download.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111);
        assert_eq!(std::fs::read(&download.path).unwrap(), program);

        // The right size, the wrong content.
        let mut download = Download::start(&exe, manifest.clone()).unwrap();
        assert!(
            download
                .accept("1.1.0", 0, &piece(b"a newer progran"), true)
                .is_err()
        );
        // Too much, too little, never ending.
        let mut download = Download::start(&exe, manifest.clone()).unwrap();
        assert!(
            download
                .accept("1.1.0", 0, &piece(b"a newer program and more"), true)
                .is_err()
        );
        let mut download = Download::start(&exe, manifest.clone()).unwrap();
        assert!(
            download
                .accept("1.1.0", 0, &piece(&program[..7]), true)
                .is_err()
        );
        let mut download = Download::start(&exe, manifest).unwrap();
        assert!(download.accept("1.1.0", 0, "", false).is_err());
        download.discard();
        assert!(!exe.with_extension("new").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// What arrives through a download is run as it is — which a file
    /// still held open for writing could not be.
    #[tokio::test]
    async fn a_downloaded_program_can_be_run_at_once() {
        let dir = scratch();
        let exe = dir.join("pt-agent");
        let program = b"#!/bin/sh\n[ \"$1\" = self-test ]\n";
        let manifest = Manifest::of("1.1.0", &pilottree_proto::target(), program);
        let mut download = Download::start(&exe, manifest).unwrap();
        let piece = data_encoding::BASE64.encode(program);
        assert!(matches!(
            download.accept("1.1.0", 0, &piece, true),
            Ok(Progress::Complete)
        ));
        let paths = Paths {
            config: dir.join("agent.toml"),
            state: dir.join("state"),
        };
        assert_eq!(self_test(&download.path, &paths).await, Ok(()));
        // Nothing more is taken once it is complete.
        assert!(
            download
                .accept("1.1.0", program.len() as u64, "", true)
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_new_program_must_pass_its_own_check_before_anything_is_replaced() {
        let dir = scratch();
        let paths = Paths {
            config: dir.join("agent.toml"),
            state: dir.join("state"),
        };
        // It is run with `self-test`, and told where this machine's files are.
        let good = script(
            &dir,
            "good",
            &format!(
                "[ \"$1\" = self-test ] && [ \"$PILOTTREE_AGENT_STATE\" = \"{}\" ]",
                paths.state.display()
            ),
        );
        assert_eq!(self_test(&good, &paths).await, Ok(()));
        let bad = script(
            &dir,
            "bad",
            "echo starting >&2; echo 'cannot reach the server' >&2; exit 3",
        );
        let reason = self_test(&bad, &paths).await.unwrap_err();
        assert!(reason.contains("cannot reach the server"), "{reason}");
        // Not a program at all.
        std::fs::write(dir.join("garbage"), b"\x00\x01\x02 not a program").unwrap();
        std::fs::set_permissions(dir.join("garbage"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(self_test(&dir.join("garbage"), &paths).await.is_err());
        assert!(self_test(&dir.join("missing"), &paths).await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_old_program_is_kept_and_can_be_put_back() {
        let dir = scratch();
        let exe = dir.join("pt-agent");
        let new = dir.join("pt-agent.new");
        std::fs::write(&exe, b"old").unwrap();
        std::fs::write(&new, b"new").unwrap();

        swap(&exe, &new, &dir, "1.0.0", "1.1.0").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert_eq!(std::fs::read(previous_path(&exe)).unwrap(), b"old");
        let mut marker = Marker::load(&dir).unwrap();
        assert_eq!(
            (marker.from.as_str(), marker.to.as_str(), marker.starts),
            ("1.0.0", "1.1.0", 0)
        );

        // On probation until it has started too often or taken too long.
        let now = marker.since;
        assert!(!marker.expired(now + time::Duration::minutes(2)));
        assert!(marker.expired(now + time::Duration::minutes(4)));
        marker.starts = MAX_STARTS;
        assert!(!marker.expired(now));
        marker.starts = MAX_STARTS + 1;
        assert!(marker.expired(now));

        roll_back(&exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"old");
        Marker::clear(&dir);
        assert_eq!(Marker::load(&dir), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
