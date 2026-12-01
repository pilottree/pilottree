//! Running programs for sessions, as the Linux user of an account.
//!
//! A program is always given as a list of arguments, never as a line for a
//! shell to take apart. Changing user is left to `setpriv` and, where the
//! machine has systemd, to `systemd-run`: this code never does it itself.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The group every session user is in. A user outside it is never run as.
pub const SESSIONS_GROUP: &str = "pt-sessions";
/// The agent's own user: never a session's.
pub const AGENT_USER: &str = "pt-agent";
/// The most that is kept of what a program prints.
pub const MAX_OUTPUT: usize = 256 * 1024;

/// Whether a name is one a session user may have: `pt-` and then lower-case
/// letters, digits and hyphens. The agent's own user and the group's name
/// are not.
#[must_use]
pub fn valid_user(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("pt-") else {
        return false;
    };
    let mut chars = rest.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first_ok
        && rest.len() <= 29
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && name != AGENT_USER
        && name != SESSIONS_GROUP
}

pub use pilottree_proto::session::valid_env_name;

/// A unit name the helper will start or stop: `pt-session-` and hex.
#[must_use]
pub fn valid_unit(name: &str) -> bool {
    name.strip_prefix("pt-session-")
        .is_some_and(|id| id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()))
}

#[must_use]
pub fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// A Linux user, as `/etc/passwd` has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

/// Finds a user in the text of `/etc/passwd`.
#[must_use]
pub fn find_user(passwd: &str, name: &str) -> Option<UserInfo> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 6 && fields[0] == name).then(|| {
            Some(UserInfo {
                name: name.to_owned(),
                uid: fields[2].parse().ok()?,
                gid: fields[3].parse().ok()?,
                home: PathBuf::from(fields[5]),
            })
        })?
    })
}

/// Whether the text of `/etc/group` puts a user in a group.
#[must_use]
pub fn in_group(groups: &str, group: &str, user: &UserInfo) -> bool {
    groups.lines().any(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        fields.len() >= 4
            && fields[0] == group
            && (fields[2].parse() == Ok(user.gid) || fields[3].split(',').any(|m| m == user.name))
    })
}

/// The user this process runs as, for a machine without separate users.
#[must_use]
pub fn myself() -> UserInfo {
    let uid = rustix::process::getuid().as_raw();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let known = passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 6 && fields[2].parse() == Ok(uid)).then(|| fields[0].to_owned())
    });
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            known
                .as_deref()
                .and_then(|name| find_user(&passwd, name))
                .map(|user| user.home)
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    UserInfo {
        name: known.unwrap_or_else(|| format!("uid-{uid}")),
        uid,
        gid: rustix::process::getgid().as_raw(),
        home,
    }
}

/// Limits systemd keeps a session within.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Unit {
    pub name: String,
    pub memory_max: String,
    pub cpu_max: String,
    pub tasks_max: u32,
}

/// A program to run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cmd {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    /// Added to the few variables every program of a session user gets.
    pub env: BTreeMap<String, String>,
    pub stdin: Option<String>,
    /// 0: thirty seconds.
    pub timeout_seconds: u64,
    /// Start it as a service of its own that outlives this call, within
    /// these limits. Only where the machine has systemd and the caller is root.
    pub unit: Option<Unit>,
}

impl Cmd {
    #[must_use]
    pub fn new<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn cwd(mut self, dir: &Path) -> Self {
        self.cwd = Some(dir.to_string_lossy().into_owned());
        self
    }

    #[must_use]
    pub fn env(mut self, name: &str, value: &str) -> Self {
        self.env.insert(name.to_owned(), value.to_owned());
        self
    }

    #[must_use]
    pub fn stdin(mut self, text: String) -> Self {
        self.stdin = Some(text);
        self
    }

    #[must_use]
    pub fn timeout(mut self, seconds: u64) -> Self {
        self.timeout_seconds = seconds;
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Output {
    /// The exit status; -1 when it was killed or ran out of time.
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.status == 0
    }

    /// What went wrong, in one line: the line that says it is the error if
    /// there is one, or else the last thing the program said.
    #[must_use]
    pub fn reason(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        let lines = || text.lines().map(str::trim).filter(|line| !line.is_empty());
        let named = lines().find(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("fatal:") || lower.starts_with("error:")
        });
        match named.or_else(|| lines().next_back()) {
            Some(line) => line.chars().take(300).collect(),
            None => format!("exit status {}", self.status),
        }
    }
}

/// Who a program runs as.
#[derive(Clone, Copy, Debug)]
pub enum As<'a> {
    /// This process's own user.
    Me,
    /// Another user: this process must be root.
    User(&'a UserInfo),
}

/// What every program of a user starts with: nothing of the agent's own
/// environment is passed on.
#[must_use]
pub fn base_env(user: &UserInfo) -> BTreeMap<String, String> {
    let home = user.home.to_string_lossy().into_owned();
    // A person's own programs first; then the runtimes the machine keeps
    // for everyone's sessions (`pt-agent runtime install`), which only
    // root can change; then the system's.
    let path = format!(
        "{home}/.local/bin:{}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        crate::runtimes::DIR
    );
    let lang = std::env::var("LANG")
        .ok()
        .filter(|lang| !lang.is_empty())
        .unwrap_or_else(|| "C.UTF-8".to_owned());
    [
        ("HOME", home),
        ("USER", user.name.clone()),
        ("LOGNAME", user.name.clone()),
        ("SHELL", "/bin/bash".to_owned()),
        ("PATH", path),
        ("LANG", lang),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

/// Where the programs that change user are found: the system's own
/// directories, which only root writes to. Never looked for along a
/// `PATH` — least of all the `PATH` of the user to become, which begins in
/// that user's home.
const SYSTEM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// A program of the system's, by its whole path.
#[must_use]
pub fn system_program(name: &str) -> String {
    SYSTEM_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| Path::new(SYSTEM_DIRS[0]).join(name))
        .to_string_lossy()
        .into_owned()
}

/// What a program that changes user runs with while it is still root:
/// nothing anyone chose. What the user's program is to have reaches it
/// after the change, as arguments — a variable such as `LD_PRELOAD` or
/// `PATH` given to the program that is still root would be root's to obey.
fn changing_user_env() -> BTreeMap<String, String> {
    [
        ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LANG", "C.UTF-8"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

/// The program and arguments that run `cmd` as `who`, and the environment
/// of the program started here — which, for another user, is the one that
/// changes user and not yet theirs.
#[must_use]
pub fn plan(who: As<'_>, cmd: &Cmd) -> (Vec<String>, BTreeMap<String, String>) {
    plan_on(who, cmd, has_systemd())
}

/// [`plan`], on a machine that has systemd or has not: where it has, a
/// program asked for as a unit is started by `systemd-run`.
fn plan_on(who: As<'_>, cmd: &Cmd, systemd: bool) -> (Vec<String>, BTreeMap<String, String>) {
    let me = myself();
    let user = match who {
        As::Me => &me,
        As::User(user) => user,
    };
    let mut env = base_env(user);
    env.extend(cmd.env.clone());
    let mut argv = Vec::new();
    match (who, cmd.unit.as_ref().filter(|_| systemd)) {
        (As::User(user), Some(unit)) => {
            argv.push(system_program("systemd-run"));
            argv.extend(["--quiet", "--collect", "--service-type=forking"].map(str::to_owned));
            argv.push(format!("--unit={}", unit.name));
            // By name, so that the unit says whose it is.
            argv.push(format!("--uid={}", user.name));
            argv.push(format!("--gid={}", user.gid));
            if !unit.memory_max.is_empty() {
                argv.push(format!("--property=MemoryMax={}", unit.memory_max));
            }
            if !unit.cpu_max.is_empty() {
                argv.push(format!("--property=CPUQuota={}", unit.cpu_max));
            }
            if unit.tasks_max > 0 {
                argv.push(format!("--property=TasksMax={}", unit.tasks_max));
            }
            if let Some(cwd) = &cmd.cwd {
                argv.push(format!("--working-directory={cwd}"));
            }
            // The service starts from nothing: it is given what a program
            // of this user would have. Never a secret: these are visible
            // in the unit's description.
            for (name, value) in &env {
                argv.push(format!("--setenv={name}={value}"));
            }
            argv.push("--".to_owned());
            env = changing_user_env();
        }
        (As::User(user), None) => {
            argv.extend([system_program("setpriv"), format!("--reuid={}", user.uid)]);
            argv.push(format!("--regid={}", user.gid));
            argv.extend(["--init-groups", "--"].map(str::to_owned));
            // From here on it is the user: `env` gives the program its
            // environment, and a shell finds the program along the user's
            // own `PATH` and becomes it. (The shell is there so that a
            // program whose name holds a `=` is not read as a variable.)
            argv.extend([system_program("env"), "-i".to_owned()]);
            for (name, value) in &env {
                argv.push(format!("{name}={value}"));
            }
            argv.extend([system_program("sh"), "-c".to_owned()]);
            argv.extend(["exec \"$@\"", "sh"].map(str::to_owned));
            env = changing_user_env();
        }
        (As::Me, _) => {}
    }
    argv.extend(cmd.argv.iter().cloned());
    (argv, env)
}

async fn read_bounded(mut pipe: impl tokio::io::AsyncRead + Unpin) -> String {
    let mut kept = Vec::new();
    let mut buffer = [0u8; 8192];
    // Read to the end even past what is kept, so that the program is never
    // blocked on a full pipe.
    while let Ok(n) = pipe.read(&mut buffer).await {
        if n == 0 {
            break;
        }
        let room = MAX_OUTPUT.saturating_sub(kept.len());
        kept.extend_from_slice(&buffer[..n.min(room)]);
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Runs a program to its end and returns what it printed.
pub async fn run(who: As<'_>, cmd: &Cmd) -> std::io::Result<Output> {
    if cmd.argv.is_empty() {
        return Err(std::io::Error::other("no program to run"));
    }
    let (argv, env) = plan(who, cmd);
    let mut command = tokio::process::Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .env_clear()
        .envs(&env)
        .stdin(if cmd.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Under systemd-run the directory is the service's, not this call's.
    let wrapped = cmd.unit.is_some() && matches!(who, As::User(_)) && has_systemd();
    if let Some(cwd) = cmd.cwd.as_ref().filter(|_| !wrapped) {
        command.current_dir(cwd);
    }
    let mut child = command.spawn()?;
    if let (Some(text), Some(mut stdin)) = (&cmd.stdin, child.stdin.take()) {
        let text = text.clone();
        tokio::spawn(async move {
            let _ = stdin.write_all(text.as_bytes()).await;
            let _ = stdin.shutdown().await;
        });
    }
    let stdout = tokio::spawn(read_bounded(child.stdout.take().expect("piped")));
    let stderr = tokio::spawn(read_bounded(child.stderr.take().expect("piped")));
    let limit = Duration::from_secs(if cmd.timeout_seconds == 0 {
        30
    } else {
        cmd.timeout_seconds
    });
    let status = match tokio::time::timeout(limit, child.wait()).await {
        Ok(status) => status?.code().unwrap_or(-1),
        Err(_) => {
            let _ = child.kill().await;
            return Ok(Output {
                status: -1,
                stdout: String::new(),
                stderr: format!("did not finish within {} seconds", limit.as_secs()),
            });
        }
    };
    Ok(Output {
        status,
        stdout: stdout.await.unwrap_or_default(),
        stderr: stderr.await.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        pt-agent:x:998:998::/var/lib/pilottree-agent:/usr/sbin/nologin\n\
        pt-alice:x:1001:1001::/home/pt-alice:/bin/bash\n\
        pt-bob:x:1002:1002::/home/pt-bob:/bin/bash\n\
        broken:x:abc\n";
    const GROUPS: &str = "root:x:0:\npt-sessions:x:990:pt-alice\npt-bob:x:1002:\n";

    #[test]
    fn only_a_session_user_has_a_session_users_name() {
        for good in ["pt-alice", "pt-a", "pt-0day", "pt-mary-ann-2"] {
            assert!(valid_user(good), "{good}");
        }
        for bad in [
            "root",
            "alice",
            "pt-",
            "pt--x",
            "pt-Alice",
            "pt-agent",
            "pt-sessions",
            "pt-a b",
            "pt-a/../root",
            "pt-a;id",
            "pt-abcdefghijklmnopqrstuvwxyz0123456789",
            "",
        ] {
            assert!(!valid_user(bad), "{bad}");
        }
    }

    #[test]
    fn a_user_is_found_and_its_group_checked() {
        let alice = find_user(PASSWD, "pt-alice").unwrap();
        assert_eq!((alice.uid, alice.gid), (1001, 1001));
        assert_eq!(alice.home, PathBuf::from("/home/pt-alice"));
        assert!(find_user(PASSWD, "pt-carol").is_none());
        assert!(find_user(PASSWD, "broken").is_none());
        // A prefix of a name is not the name.
        assert!(find_user(PASSWD, "pt-ali").is_none());

        assert!(in_group(GROUPS, SESSIONS_GROUP, &alice));
        // Made by someone else, with a name that fits: not one of ours.
        let bob = find_user(PASSWD, "pt-bob").unwrap();
        assert!(!in_group(GROUPS, SESSIONS_GROUP, &bob));
    }

    #[test]
    fn another_user_is_reached_through_setpriv_with_its_own_environment() {
        let alice = find_user(PASSWD, "pt-alice").unwrap();
        let cmd = Cmd::new(["tmux", "ls"]).env("TERM", "xterm");
        let (argv, _) = plan(As::User(&alice), &cmd);
        let change = &argv[..5];
        assert!(change[0].ends_with("/setpriv"), "{argv:?}");
        assert_eq!(
            change[1..],
            ["--reuid=1001", "--regid=1001", "--init-groups", "--"]
        );
        // What the program is to have is handed over after the change of
        // user, by `env`, and the program found from there.
        let after = &argv[5..];
        assert!(after[0].ends_with("/env") && after[1] == "-i", "{argv:?}");
        for given in ["HOME=/home/pt-alice", "USER=pt-alice", "TERM=xterm"] {
            assert!(after.contains(&given.to_owned()), "{given} in {argv:?}");
        }
        assert!(after.iter().any(|one| one.starts_with(
            "PATH=/home/pt-alice/.local/bin:/opt/pilottree-runtimes/bin:/usr/local/sbin:"
        )));
        let tail = &argv[argv.len() - 6..];
        assert!(tail[0].ends_with("/sh"), "{argv:?}");
        assert_eq!(tail[1..], ["-c", "exec \"$@\"", "sh", "tmux", "ls"]);
        // Nothing of this process's own environment comes along.
        assert!(!argv.iter().any(|one| one.starts_with("CARGO_HOME=")));

        let (argv, env_of_mine) = plan(As::Me, &cmd);
        assert_eq!(argv, ["tmux", "ls"]);
        assert_eq!(env_of_mine["TERM"], "xterm");
    }

    /// The program that changes user is still root while it starts: it is
    /// found where only root writes, and is given nothing that the user it
    /// is about to become, or whoever asked, could have chosen. A `PATH`
    /// that begins in that user's home, or an `LD_PRELOAD`, in the hands of
    /// a program that is still root would make the user root.
    #[test]
    fn what_changes_user_takes_nothing_from_the_user_or_the_asker() {
        let alice = find_user(PASSWD, "pt-alice").unwrap();
        let hostile = Cmd::new(["true"])
            .env("LD_PRELOAD", "/home/pt-alice/evil.so")
            .env("LD_LIBRARY_PATH", "/home/pt-alice/lib")
            .env("PATH", "/home/pt-alice/bin:/usr/bin");
        let unit = Unit {
            name: "pt-session-0123456789abcdef0123456789abcdef".to_owned(),
            ..Unit::default()
        };
        let in_a_unit = Cmd {
            unit: Some(unit),
            ..hostile.clone()
        };
        // Both ways of becoming the user: `setpriv`, and `systemd-run` for a
        // session's unit on a machine that has systemd.
        for (cmd, systemd, changes_user) in [
            (hostile, false, "setpriv"),
            (in_a_unit, true, "systemd-run"),
        ] {
            let (argv, env) = plan_on(As::User(&alice), &cmd, systemd);
            // By its whole path, in one of the system's own directories.
            let program = Path::new(&argv[0]);
            assert_eq!(
                program.file_name().and_then(|name| name.to_str()),
                Some(changes_user)
            );
            assert!(
                SYSTEM_DIRS
                    .iter()
                    .any(|dir| program.parent() == Some(Path::new(dir))),
                "{argv:?}"
            );
            // Its own environment: two fixed things.
            let names: Vec<&str> = env.keys().map(String::as_str).collect();
            assert_eq!(names, ["LANG", "PATH"], "{env:?}");
            assert_eq!(env["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin");
            assert!(
                !env.values().any(|value| value.contains("pt-alice")),
                "{env:?}"
            );
            // The user's program still gets what was asked for it.
            assert!(
                argv.iter()
                    .any(|one| one.ends_with("LD_PRELOAD=/home/pt-alice/evil.so")),
                "{argv:?}"
            );
        }
    }

    /// From `env` on, the plan is what the user's own side of it does:
    /// here it is run for real, as whoever runs the tests.
    #[tokio::test]
    async fn after_the_change_the_program_is_found_along_its_own_path_and_given_its_own_variables()
    {
        let alice = find_user(PASSWD, "pt-alice").unwrap();
        let dir = std::env::temp_dir().join(format!("pt-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A program with a `=` in its name, found only along the PATH given.
        let program = dir.join("says=so");
        std::fs::write(
            &program,
            "#!/bin/sh\necho \"$GIVEN|$1|${LANG_OF_THE_ASKER:-none}\"\n",
        )
        .unwrap();
        std::fs::set_permissions(
            &program,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let cmd = Cmd::new(["says=so", "a b"])
            .env("GIVEN", "yes; it is")
            .env("PATH", &format!("{}:/usr/bin:/bin", dir.display()));
        let (argv, _) = plan(As::User(&alice), &cmd);
        let from_env = argv.iter().position(|one| one.ends_with("/env")).unwrap();
        let out = tokio::process::Command::new(&argv[from_env])
            .args(&argv[from_env + 1..])
            .env_clear()
            .env("LANG_OF_THE_ASKER", "should not arrive")
            .output()
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "yes; it is|a b|none\n",
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_are_what_they_must_be() {
        assert!(valid_env_name("DATABASE_URL"));
        assert!(valid_env_name("_x1"));
        for bad in ["", "1X", "A B", "A=B", "A-B", "A\nB"] {
            assert!(!valid_env_name(bad), "{bad:?}");
        }
        assert!(valid_unit("pt-session-0123456789abcdef0123456789abcdef"));
        for bad in [
            "pt-session-",
            "ssh.service",
            "pt-session-xyz",
            "pt-session-0123456789abcdef0123456789abcdef.x",
        ] {
            assert!(!valid_unit(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_program_runs_with_its_arguments_as_given() {
        let out = run(As::Me, &Cmd::new(["printf", "%s|", "a b", "$HOME", ";id"]))
            .await
            .unwrap();
        assert!(out.ok());
        // No shell took the arguments apart or expanded anything.
        assert_eq!(out.stdout, "a b|$HOME|;id|");

        let out = run(As::Me, &Cmd::new(["cat"]).stdin("from stdin".to_owned()))
            .await
            .unwrap();
        assert_eq!(out.stdout, "from stdin");

        // It starts with the few variables it is given, not with this
        // process's own — which cargo fills with its own while testing.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let script = "echo ${CARGO_MANIFEST_DIR:-none} ${GIVEN:-none}";
        let out = run(As::Me, &Cmd::new(["sh", "-c", script]).env("GIVEN", "yes"))
            .await
            .unwrap();
        assert_eq!(out.stdout, "none yes\n");

        let out = run(As::Me, &Cmd::new(["sh", "-c", "echo no >&2; exit 3"]))
            .await
            .unwrap();
        assert_eq!(out.status, 3);
        assert_eq!(out.reason(), "no");

        // Of several lines, the one that names the error — not a hint
        // that happens to come last.
        let script = "echo 'fatal: detected dubious ownership' >&2; echo 'Please make sure' >&2; echo 'and the repository exists.' >&2; exit 128";
        let out = run(As::Me, &Cmd::new(["sh", "-c", script])).await.unwrap();
        assert_eq!(out.reason(), "fatal: detected dubious ownership");
        let silent = run(As::Me, &Cmd::new(["sh", "-c", "exit 7"]))
            .await
            .unwrap();
        assert_eq!(silent.reason(), "exit status 7");

        let out = run(As::Me, &Cmd::new(["sleep", "30"]).timeout(1))
            .await
            .unwrap();
        assert_eq!(out.status, -1);
        assert!(out.reason().contains("did not finish"));
    }
}
