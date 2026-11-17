//! What runs inside a session, as the session's own user: the launcher that
//! gives the runtime its environment, the command a runtime calls to say
//! what it is doing, and a stand-in runtime for the tests.
//!
//! The environment — ports, the database's address, secrets — is in a file
//! in memory that only the session's user can read. It is never on a
//! command line, where every user of the machine could see it, and never
//! on a disk.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const LAUNCH_FILE: &str = "launch.json";
pub const ENV_SESSION: &str = "PILOTTREE_SESSION";
pub const ENV_HOOK_SOCKET: &str = "PILOTTREE_HOOK_SOCKET";
pub const ENV_HOOK_TOKEN: &str = "PILOTTREE_HOOK_TOKEN";

/// The states a runtime may report.
pub const STATES: [&str; 3] = ["running", "idle", "waiting_approval"];

/// What the launcher is told.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Launch {
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// Run once, by `sh -c`, before the runtime's first start.
    pub setup: String,
    /// The file whose presence says the setup has been done.
    pub setup_marker: String,
    pub start: Vec<String>,
    pub resume: Vec<String>,
    /// Resume instead of starting anew when this file exists.
    pub resume_if: String,
    pub shell: Vec<String>,
}

/// What a runtime's report looks like on its way to the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub session: String,
    pub token: String,
    pub state: String,
}

fn read(dir: &Path) -> Result<Launch, String> {
    let path = dir.join(LAUNCH_FILE);
    let text =
        std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn command(argv: &[String], launch: &Launch) -> Command {
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]).envs(&launch.env);
    if !launch.cwd.is_empty() {
        command.current_dir(&launch.cwd);
    }
    command
}

/// Runs the session's runtime — or, with `shell`, a shell beside it — with
/// the session's environment. Returns only if that could not be done.
#[must_use]
pub fn launch(dir: &Path, shell: bool) -> String {
    let launch = match read(dir) {
        Ok(launch) => launch,
        Err(error) => return error,
    };
    if launch.shell.is_empty() {
        return "the session has no shell to fall back to".to_owned();
    }
    if shell {
        let error = command(&launch.shell, &launch).exec();
        return format!("{}: {error}", launch.shell[0]);
    }

    if !launch.setup.is_empty() && !Path::new(&launch.setup_marker).exists() {
        println!(
            "PilotTree: preparing the working directory: {}",
            launch.setup
        );
        let done = command(
            &["sh".to_owned(), "-c".to_owned(), launch.setup.clone()],
            &launch,
        )
        .status()
        .is_ok_and(|status| status.success());
        if done {
            if let Some(parent) = Path::new(&launch.setup_marker).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&launch.setup_marker, b"");
        } else {
            // Not marked done: it is tried again at the next start.
            println!("PilotTree: that did not succeed; the session starts anyway.");
            std::thread::sleep(Duration::from_secs(3));
        }
    }

    let resume = !launch.resume.is_empty()
        && !launch.resume_if.is_empty()
        && Path::new(&launch.resume_if).exists();
    let argv = if resume {
        &launch.resume
    } else {
        &launch.start
    };
    if argv.is_empty() {
        return "the session has no runtime to start".to_owned();
    }
    let error = command(argv, &launch).exec();
    // The runtime is not installed for this user, most likely. A shell in
    // its place lets the person see why and put it right.
    println!(
        "PilotTree: {} could not be started: {error}\nThis is a shell instead. Once that is put right, stop the session and start it again.",
        argv[0]
    );
    let error = command(&launch.shell, &launch).exec();
    format!("{}: {error}", launch.shell[0])
}

/// Tells the agent what the runtime is doing. Called by the runtime's
/// hooks; never fails, so that it can never be in the runtime's way.
pub fn hook(state: &str) {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    let (socket, session, token) = (var(ENV_HOOK_SOCKET), var(ENV_SESSION), var(ENV_HOOK_TOKEN));
    if socket.is_empty() || session.is_empty() || !STATES.contains(&state) {
        return;
    }
    let report = Report {
        session,
        token,
        state: state.to_owned(),
    };
    let Ok(mut stream) = UnixStream::connect(&socket) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut line = serde_json::to_vec(&report).expect("a report is always serialisable");
    line.push(b'\n');
    let _ = stream.write_all(&line);
}

/// Where the stand-in runtime keeps a conversation.
fn fake_log(conversation: &str) -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    super::runtime::fake_conversation(&home, conversation)
}

/// The stand-in runtime: reads lines, answers them, keeps the conversation
/// and reports its state like a real one.
///
/// ```text
/// env NAME      print a variable of the session
/// work SECONDS  be busy for a while
/// ask           wait for an approval (the next line)
/// exit          end
/// ```
///
/// Anything else is echoed.
pub fn fake_runtime(conversation: &str) {
    let log = fake_log(conversation);
    if let Some(parent) = log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let earlier = std::fs::read_to_string(&log).unwrap_or_default();
    println!("stand-in runtime, conversation {conversation}");
    if !earlier.is_empty() {
        println!("resumed with {} earlier lines:", earlier.lines().count());
        for line in earlier.lines() {
            println!("  {line}");
        }
    }
    let mut record = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .ok();
    let mut remember = |line: &str| {
        if let Some(file) = record.as_mut() {
            let _ = writeln!(file, "{line}");
        }
    };
    hook("idle");
    print!("> ");
    let _ = std::io::stdout().flush();
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    while let Some(Ok(line)) = lines.next() {
        let line = line.trim().to_owned();
        if line.is_empty() {
            print!("> ");
            let _ = std::io::stdout().flush();
            continue;
        }
        hook("running");
        remember(&format!("you: {line}"));
        let answer = match line.split_once(' ').unwrap_or((line.as_str(), "")) {
            ("exit", _) => break,
            ("env", name) => format!("{name}={}", std::env::var(name.trim()).unwrap_or_default()),
            ("work", seconds) => {
                let seconds = seconds.trim().parse::<u64>().unwrap_or(1).min(600);
                std::thread::sleep(Duration::from_secs(seconds));
                format!("worked for {seconds} seconds")
            }
            ("ask", _) => {
                hook("waiting_approval");
                println!("may I? (answer on the next line)");
                let reply = lines.next().and_then(Result::ok).unwrap_or_default();
                hook("running");
                format!("you answered: {}", reply.trim())
            }
            _ => format!("you said: {line}"),
        };
        println!("{answer}");
        // What a variable held is not written down: only that it was asked.
        if !line.starts_with("env ") {
            remember(&format!("runtime: {answer}"));
        }
        hook("idle");
        print!("> ");
        let _ = std::io::stdout().flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_launch_file_is_read_back_as_written() {
        let dir = std::env::temp_dir().join(format!("pt-launch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let launch = Launch {
            cwd: "/tmp".to_owned(),
            env: [("PORT".to_owned(), "42000".to_owned())].into(),
            start: vec!["true".to_owned()],
            shell: vec!["/bin/sh".to_owned()],
            ..Launch::default()
        };
        std::fs::write(dir.join(LAUNCH_FILE), serde_json::to_vec(&launch).unwrap()).unwrap();
        assert_eq!(read(&dir).unwrap(), launch);
        std::fs::remove_dir_all(&dir).unwrap();
        // No file: the reason, not a panic.
        assert!(super::launch(&dir, false).contains(LAUNCH_FILE));
    }

    #[test]
    fn a_report_without_a_session_goes_nowhere() {
        // Nothing in the environment says where to report: nothing happens.
        hook("idle");
        hook("not a state");
    }
}
