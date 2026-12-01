//! The copies of AI runtimes a machine keeps for everyone's sessions.
//!
//! PilotTree ships no AI runtime. A machine may keep one copy of each for
//! all the sessions on it — `pt-agent runtime install claude-code`, run by
//! whoever looks after the machine, as root — so that nobody has to
//! install one in a session of their own first. The copy is root's:
//! sessions run it and cannot change it. Each person still signs in to it
//! as themselves; what they sign in with stays in their own home.
//!
//! Only someone on the machine can do this. The server is told which
//! copies there are and has no message that fetches or replaces one.
//!
//! What is fetched is the installer the runtime's own maker publishes,
//! from the address their documentation gives, over https. It is run as
//! `nobody`, in a directory of its own that is thrown away, and checks its
//! download the way its maker has it check; PilotTree knows no checksum of
//! a program that changes every few days. Someone who would rather not
//! have a machine run that hands it the program instead: `--from FILE`.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{Mode, OFlags};

use crate::exec::system_program;

/// Where the machine's copies are. Root's, and read by everyone.
pub const DIR: &str = "/opt/pilottree-runtimes";

/// The longest an installer is given, in seconds.
const INSTALLER_SECONDS: &str = "900";
/// The smallest file that is taken for a program, and the largest.
const SMALLEST: u64 = 16;
const LARGEST: u64 = 2 * 1024 * 1024 * 1024;

/// A kind of runtime a machine can keep a copy of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// As in `[sessions] runtimes`.
    pub key: &'static str,
    pub name: &'static str,
    /// The program a session starts.
    pub program: &'static str,
    /// Its maker's installer, and the shell their documentation runs it with.
    installer: &'static str,
    shell: &'static str,
    /// Where that installer leaves the program, below the home it ran in.
    left_at: &'static str,
}

pub const KINDS: [Kind; 2] = [
    Kind {
        key: "claude-code",
        name: "Claude Code",
        program: "claude",
        installer: "https://claude.ai/install.sh",
        shell: "bash",
        left_at: ".local/bin/claude",
    },
    Kind {
        key: "codex",
        name: "Codex",
        program: "codex",
        installer: "https://chatgpt.com/codex/install.sh",
        shell: "sh",
        left_at: ".local/bin/codex",
    },
];

#[must_use]
pub fn kind(key: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|kind| kind.key == key)
}

/// The directory sessions find the machine's copies in, after their own.
#[must_use]
pub fn bin_dir(dir: &Path) -> PathBuf {
    dir.join("bin")
}

fn version_file(dir: &Path, kind: &Kind) -> PathBuf {
    dir.join(kind.key).join("VERSION")
}

/// What a program says its version is, cut to something that can be shown.
fn version_text(said: &str) -> String {
    said.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect()
}

/// The version of the machine's own copy of a kind of runtime, as it said
/// when it was put there. Empty: the machine keeps none.
#[must_use]
pub fn machine_version(dir: &Path, key: &str) -> String {
    let Some(kind) = kind(key) else {
        return String::new();
    };
    if !bin_dir(dir).join(kind.program).is_file() {
        return String::new();
    }
    std::fs::read_to_string(version_file(dir, kind))
        .map(|text| version_text(&text))
        .unwrap_or_default()
}

/// Every kind, and the version of the machine's copy of it (empty: none).
#[must_use]
pub fn list(dir: &Path) -> Vec<(&'static Kind, String)> {
    KINDS
        .iter()
        .map(|kind| (kind, machine_version(dir, kind.key)))
        .collect()
}

/// Who a program that is not trusted with anything is run as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nobody {
    uid: u32,
    gid: u32,
}

/// The user `nobody`, as `/etc/passwd` has it.
#[must_use]
pub fn nobody(passwd: &str) -> Option<Nobody> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let uid = fields.nth(1)?.parse().ok()?;
        let gid = fields.next()?.parse().ok()?;
        (name == "nobody" && uid != 0).then_some(Nobody { uid, gid })
    })
}

/// A program of the system's, started with nothing of root's environment
/// — and, with `who`, as that user, unable to become anyone else again.
fn plain(who: Option<Nobody>, home: &Path, seconds: &str, argv: &[&str]) -> Command {
    let mut command = Command::new(system_program("timeout"));
    command.arg(seconds);
    if let Some(who) = who {
        command.arg(system_program("setpriv")).args([
            &format!("--reuid={}", who.uid),
            &format!("--regid={}", who.gid),
            "--clear-groups",
            "--no-new-privs",
            "--",
        ]);
    }
    command.args(argv);
    command
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C.UTF-8")
        .current_dir(home)
        .stdin(Stdio::null());
    // A machine that reaches the outside through a proxy says so here.
    for name in ["https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"] {
        if let Ok(value) = std::env::var(name) {
            command.env(name, value);
        }
    }
    command
}

/// The last lines of what a program said, for when it failed.
fn tail(output: &std::process::Output) -> String {
    let said = [&output.stdout[..], &output.stderr[..]].concat();
    let said = String::from_utf8_lossy(&said);
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(8)..].join("\n")
}

/// Copies a program to where the machine keeps it, asks the copy for its
/// version — as `who`, where there is one — and only then lets it take the
/// place of the copy before it.
fn place(dir: &Path, kind: &Kind, source: &Path, who: Option<Nobody>) -> Result<String, String> {
    let bad = |what: &str, error: std::io::Error| format!("{what}: {error}");
    // Not through a link: what is copied is the file that was looked at.
    let mut from = rustix::fs::open(
        source,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|error| bad(&source.display().to_string(), error.into()))?;
    let meta = from
        .metadata()
        .map_err(|error| bad(&source.display().to_string(), error))?;
    if !meta.is_file() || meta.len() < SMALLEST || meta.len() > LARGEST {
        return Err(format!("{} is not a program", source.display()));
    }
    let own = dir.join(kind.key);
    let bin = bin_dir(dir);
    for made in [dir, &own, &bin] {
        std::fs::create_dir_all(made).map_err(|error| bad(&made.display().to_string(), error))?;
        std::fs::set_permissions(made, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| bad(&made.display().to_string(), error))?;
    }
    let new = own.join(format!("{}.new", kind.program));
    let _ = std::fs::remove_file(&new);
    let copied = (|| {
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&new)?;
        std::io::copy(&mut from, &mut to)?;
        to.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        to.sync_all()
    })();
    if let Err(error) = copied {
        let _ = std::fs::remove_file(&new);
        return Err(bad(&new.display().to_string(), error));
    }
    let new_text = new.to_string_lossy().into_owned();
    let asked = plain(who, Path::new("/"), "60", &[&new_text, "--version"]).output();
    let version = match asked {
        Ok(output) if output.status.success() => {
            version_text(&String::from_utf8_lossy(&output.stdout))
        }
        Ok(output) => {
            let _ = std::fs::remove_file(&new);
            return Err(format!(
                "{} does not run here (`--version` failed):\n{}",
                source.display(),
                tail(&output)
            ));
        }
        Err(error) => {
            let _ = std::fs::remove_file(&new);
            return Err(bad("the copy could not be tried", error));
        }
    };
    if version.is_empty() {
        let _ = std::fs::remove_file(&new);
        return Err(format!(
            "{} does not say what version it is: not taken for {}",
            source.display(),
            kind.name
        ));
    }
    let program = own.join(kind.program);
    std::fs::rename(&new, &program).map_err(|error| bad(&program.display().to_string(), error))?;
    let file = version_file(dir, kind);
    std::fs::write(&file, format!("{version}\n"))
        .map_err(|error| bad(&file.display().to_string(), error))?;
    let link = bin.join(kind.program);
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(Path::new("..").join(kind.key).join(kind.program), &link)
        .map_err(|error| bad(&link.display().to_string(), error))?;
    Ok(version)
}

/// Fetches a kind's installer and runs it as `who` in a home of its own
/// under `work`. Returns where it left the program.
fn fetch(kind: &Kind, who: Nobody, work: &Path) -> Result<PathBuf, String> {
    for needed in ["curl", kind.shell, "setpriv", "timeout"] {
        if !Path::new(&system_program(needed)).is_file() {
            return Err(format!(
                "`{needed}` is needed to fetch {} and is not on this machine. Install it — or hand over a copy of the program you already have: --from FILE",
                kind.name
            ));
        }
    }
    let script = work.join("install.sh");
    let script_text = script.to_string_lossy().into_owned();
    let fetched = plain(
        Some(who),
        work,
        "120",
        &[
            &system_program("curl"),
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "-o",
            &script_text,
            kind.installer,
        ],
    )
    .output()
    .map_err(|error| format!("curl: {error}"))?;
    if !fetched.status.success() {
        return Err(format!(
            "{} could not be fetched:\n{}",
            kind.installer,
            tail(&fetched)
        ));
    }
    let ran = plain(
        Some(who),
        work,
        INSTALLER_SECONDS,
        &[&system_program(kind.shell), &script_text],
    )
    .output()
    .map_err(|error| format!("{}: {error}", kind.shell))?;
    if !ran.status.success() {
        return Err(format!(
            "{}'s installer did not succeed:\n{}",
            kind.name,
            tail(&ran)
        ));
    }
    left_by(kind, work)
}

/// What a kind's installer left in the home it ran in, wherever its own
/// links lead — as long as that is still inside that home: a program of
/// the machine's is not taken for the runtime because a link says so.
fn left_by(kind: &Kind, work: &Path) -> Result<PathBuf, String> {
    let inside = work
        .canonicalize()
        .map_err(|error| format!("{}: {error}", work.display()))?;
    let left = work.join(kind.left_at).canonicalize().map_err(|_| {
        format!(
            "{}'s installer left no program at ~/{}",
            kind.name, kind.left_at
        )
    })?;
    if !left.starts_with(&inside) {
        return Err(format!(
            "{}'s installer left a link out of its own directory: not taken",
            kind.name
        ));
    }
    Ok(left)
}

/// A new directory nobody else has, owned by `who`.
fn work_dir(who: Nobody) -> Result<PathBuf, String> {
    let made = Command::new(system_program("mktemp"))
        .args(["-d", "/var/tmp/pilottree-runtime.XXXXXXXX"])
        .env_clear()
        .output()
        .map_err(|error| format!("mktemp: {error}"))?;
    let dir = PathBuf::from(String::from_utf8_lossy(&made.stdout).trim());
    if !made.status.success() || !dir.is_dir() {
        return Err("a directory to work in could not be made in /var/tmp".to_owned());
    }
    std::os::unix::fs::chown(&dir, Some(who.uid), Some(who.gid))
        .and_then(|()| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)))
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    Ok(dir)
}

/// Puts a copy of a kind of runtime on the machine for everyone's
/// sessions, or a newer one in its place: the program in `from`, or what
/// its maker's installer fetches. Root only. Says what it did.
pub fn install(key: &str, from: Option<&Path>) -> Result<Vec<String>, String> {
    let Some(kind) = kind(key) else {
        let known: Vec<&str> = KINDS.iter().map(|kind| kind.key).collect();
        return Err(format!(
            "`{key}` is not a kind of runtime a machine keeps a copy of: {}",
            known.join(", ")
        ));
    };
    if !rustix::process::geteuid().is_root() {
        return Err("putting a runtime on the machine needs root: run it with sudo".to_owned());
    }
    let dir = Path::new(DIR);
    let who = nobody(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
    let before = machine_version(dir, key);
    let version = if let Some(from) = from {
        let source = from
            .canonicalize()
            .map_err(|error| format!("{}: {error}", from.display()))?;
        place(dir, kind, &source, who)?
    } else {
        let who = who.ok_or(
            "this machine has no user `nobody` to run the installer as. Hand over a copy of the program instead: --from FILE",
        )?;
        let work = work_dir(who)?;
        let placed = fetch(kind, who, &work).and_then(|left| place(dir, kind, &left, Some(who)));
        let _ = std::fs::remove_dir_all(&work);
        placed?
    };
    let program = bin_dir(dir).join(kind.program);
    let mut done = vec![if before.is_empty() {
        format!(
            "{} {version} is on this machine for every session: {}",
            kind.name,
            program.display()
        )
    } else {
        format!(
            "{} is now {version} (it was {before}): {}",
            kind.name,
            program.display()
        )
    }];
    done.push(
        "A session started from now on runs it — unless its person has a copy of their own in ~/.local/bin, which comes first. Each person signs in to it as themselves, from their session's page."
            .to_owned(),
    );
    done.push(
        "It is not updated by itself: run this again for a newer one. The agent tells the server at its next start (systemctl restart pilottree-agent)."
            .to_owned(),
    );
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("pt-runtimes-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A program that says its version, as the real ones do.
    fn program(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn a_copy_is_tried_before_it_takes_the_place_of_the_one_before() {
        let temp = Temp::new();
        let dir = temp.path().join("runtimes");
        let claude = kind("claude-code").unwrap();
        assert_eq!(machine_version(&dir, "claude-code"), "");

        let first = program(temp.path(), "one", "echo '2.1.333 (Claude Code)'");
        assert_eq!(
            place(&dir, claude, &first, None).unwrap(),
            "2.1.333 (Claude Code)"
        );
        assert_eq!(
            machine_version(&dir, "claude-code"),
            "2.1.333 (Claude Code)"
        );
        let link = bin_dir(&dir).join("claude");
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            Path::new("../claude-code/claude")
        );
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir.join("claude-code/claude")), 0o755);
        assert_eq!(mode(&bin_dir(&dir)), 0o755);

        // One that does not run is not put in the first one's place.
        let broken = program(temp.path(), "two", "echo 'cannot run' >&2; exit 3");
        let refused = place(&dir, claude, &broken, None).unwrap_err();
        assert!(refused.contains("does not run here"), "{refused}");
        assert!(refused.contains("cannot run"), "{refused}");
        // Nor one that says nothing, nor something that is no program.
        let silent = program(temp.path(), "three", "exit 0");
        assert!(place(&dir, claude, &silent, None).is_err());
        std::fs::write(temp.path().join("four"), "").unwrap();
        assert!(place(&dir, claude, &temp.path().join("four"), None).is_err());
        assert!(place(&dir, claude, temp.path(), None).is_err());
        assert_eq!(
            machine_version(&dir, "claude-code"),
            "2.1.333 (Claude Code)"
        );
        assert!(!dir.join("claude-code/claude.new").exists());

        // A link is not followed to whatever it names.
        std::os::unix::fs::symlink(&first, temp.path().join("five")).unwrap();
        assert!(place(&dir, claude, &temp.path().join("five"), None).is_err());

        // A newer one takes its place; the other kind is untouched.
        let newer = program(
            temp.path(),
            "six",
            "echo; echo '  2.2.0 (Claude Code)  '; echo more",
        );
        assert_eq!(
            place(&dir, claude, &newer, None).unwrap(),
            "2.2.0 (Claude Code)"
        );
        let listed: Vec<(&str, String)> = list(&dir)
            .into_iter()
            .map(|(kind, version)| (kind.key, version))
            .collect();
        assert_eq!(
            listed,
            [
                ("claude-code", "2.2.0 (Claude Code)".to_owned()),
                ("codex", String::new())
            ]
        );
        // The version on file counts only while the program is there.
        std::fs::remove_file(&link).unwrap();
        assert_eq!(machine_version(&dir, "claude-code"), "");
        assert_eq!(machine_version(&dir, "shell"), "");
    }

    #[test]
    fn what_a_program_says_of_its_version_is_one_line_that_can_be_shown() {
        assert_eq!(version_text("codex-cli 0.172.0\n"), "codex-cli 0.172.0");
        assert_eq!(
            version_text("\n  2.1.333 (Claude Code)\nmore\n"),
            "2.1.333 (Claude Code)"
        );
        assert_eq!(version_text("a\u{1b}[2Jb"), "a[2Jb");
        assert_eq!(version_text(&"9".repeat(500)).len(), 80);
        assert_eq!(version_text(" \n\t\n"), "");
    }

    #[test]
    fn the_installer_is_run_as_nobody_and_nothing_of_roots_goes_with_it() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
        let who = nobody(passwd).unwrap();
        assert_eq!(
            who,
            Nobody {
                uid: 65534,
                gid: 65534
            }
        );
        // A machine where that name is root's, or nobody's at all.
        assert_eq!(nobody("nobody:x:0:0::/:/bin/sh\n"), None);
        assert_eq!(nobody("root:x:0:0:root:/root:/bin/bash\n"), None);
        assert_eq!(nobody("nobody:x:abc:1::/:/bin/sh\n"), None);

        let command = plain(
            Some(who),
            Path::new("/var/tmp/w"),
            "900",
            &["/usr/bin/bash", "/var/tmp/w/install.sh"],
        );
        let argv: Vec<String> = std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        assert!(argv[0].ends_with("/timeout"), "{argv:?}");
        assert!(argv[2].ends_with("/setpriv"), "{argv:?}");
        assert_eq!(
            argv[3..],
            [
                "--reuid=65534",
                "--regid=65534",
                "--clear-groups",
                "--no-new-privs",
                "--",
                "/usr/bin/bash",
                "/var/tmp/w/install.sh"
            ]
        );
        let env: std::collections::BTreeMap<String, String> = command
            .get_envs()
            .filter_map(|(name, value)| {
                Some((
                    name.to_string_lossy().into_owned(),
                    value?.to_string_lossy().into_owned(),
                ))
            })
            .filter(|(name, _)| !name.to_lowercase().contains("proxy"))
            .collect();
        let names: Vec<&str> = env.keys().map(String::as_str).collect();
        assert_eq!(names, ["HOME", "LANG", "PATH"]);
        assert_eq!(env["HOME"], "/var/tmp/w");
        assert_eq!(env["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin");
        // And as it really runs: whatever this test was started with,
        // the program gets none of it.
        let said = plain(None, Path::new("/"), "30", &["/usr/bin/env"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        let mut got: Vec<&str> = said
            .lines()
            .filter_map(|line| line.split('=').next())
            .filter(|name| !name.to_lowercase().contains("proxy"))
            .collect();
        got.sort_unstable();
        assert_eq!(got, ["HOME", "LANG", "PATH"], "{said}");
    }

    #[test]
    fn what_an_installer_left_is_taken_only_from_inside_the_home_it_ran_in() {
        let temp = Temp::new();
        let claude = kind("claude-code").unwrap();
        let home = temp.path().join("home");
        // Nothing left: said, not guessed at.
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        assert!(
            left_by(claude, &home)
                .unwrap_err()
                .contains("left no program")
        );
        // As the real one leaves it: a link to the version beside it.
        let versions = home.join(".local/share/claude/versions");
        std::fs::create_dir_all(&versions).unwrap();
        let real = program(&versions, "2.1.333", "echo '2.1.333 (Claude Code)'");
        std::os::unix::fs::symlink(&real, home.join(".local/bin/claude")).unwrap();
        assert_eq!(
            left_by(claude, &home).unwrap(),
            real.canonicalize().unwrap()
        );
        // A link that leads out of that home is not followed there.
        let outside = program(temp.path(), "something-of-the-machines", "echo 1.0");
        std::fs::remove_file(home.join(".local/bin/claude")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".local/bin/claude")).unwrap();
        let refused = left_by(claude, &home).unwrap_err();
        assert!(
            refused.contains("a link out of its own directory"),
            "{refused}"
        );
    }

    #[test]
    fn the_kinds_are_fetched_from_their_makers_over_https() {
        for kind in &KINDS {
            assert!(kind.installer.starts_with("https://"), "{kind:?}");
            assert!(kind.left_at.ends_with(kind.program), "{kind:?}");
            assert!(
                crate::sessions::runtime::adapter(kind.key).is_some(),
                "{kind:?}"
            );
        }
        assert!(kind("shell").is_none());
    }
}
