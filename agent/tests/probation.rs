//! A newer program on probation, as the real program behaves: one that has
//! not reached the server puts the old one back and hands over to it.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use pilottree_agent::agent::VERSION;
use pilottree_agent::config::{CONFIG_ENV, STATE_ENV};
use pilottree_agent::identity::Identity;
use pilottree_agent::update::{MAX_STARTS, Marker, previous_path};
use pilottree_proto::enrollment::EnrollmentCode;
use time::OffsetDateTime;

/// A machine with the agent "installed": the real program, the old one kept
/// beside it, and an identity for a server that is not there.
struct Machine {
    dir: PathBuf,
    exe: PathBuf,
    state: PathBuf,
}

const OLD: &str =
    "#!/bin/sh\necho \"the old version ran: $*\" > \"$(dirname \"$0\")/handed-over\"\n";

impl Machine {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pt-agent-probation-{}", uuid::Uuid::new_v4()));
        let state = dir.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let exe = dir.join("pt-agent");
        std::fs::copy(env!("CARGO_BIN_EXE_pt-agent"), &exe).unwrap();
        let previous = previous_path(&exe);
        std::fs::write(&previous, OLD).unwrap();
        std::fs::set_permissions(&previous, std::fs::Permissions::from_mode(0o755)).unwrap();
        let code = EnrollmentCode {
            server_key: [3; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        };
        // Nothing listens there: the server cannot be reached.
        Identity::new("http://127.0.0.1:9", &code.to_string())
            .unwrap()
            .save(&state)
            .unwrap();
        Self { dir, exe, state }
    }

    fn run(&self) -> Command {
        let mut command = Command::new(&self.exe);
        command
            .arg("run")
            .env(STATE_ENV, &self.state)
            .env(CONFIG_ENV, self.dir.join("agent.toml"));
        command
    }

    fn handed_over(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("handed-over")).ok()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn marker(to: &str, starts: u32, since: OffsetDateTime) -> Marker {
    Marker {
        from: "0.0.0-old".to_owned(),
        to: to.to_owned(),
        starts,
        since,
    }
}

fn spooled(state: &Path) -> String {
    std::fs::read_to_string(state.join("events.json")).unwrap_or_default()
}

#[test]
fn a_new_version_that_keeps_restarting_puts_the_old_one_back() {
    let machine = Machine::new();
    // It has started as often as it may without reaching the server.
    marker(VERSION, MAX_STARTS, OffsetDateTime::now_utc())
        .save(&machine.state)
        .unwrap();
    let status = machine.run().status().unwrap();
    assert!(status.success());
    // The old program is back in place and was started with the same arguments.
    assert_eq!(
        machine.handed_over().as_deref(),
        Some("the old version ran: run\n")
    );
    assert_eq!(std::fs::read_to_string(&machine.exe).unwrap(), OLD);
    // What happened waits to be told to the server.
    let spool = spooled(&machine.state);
    assert!(
        spool.contains("update_failed") && spool.contains("0.0.0-old"),
        "{spool}"
    );
}

#[test]
fn a_new_version_that_never_reaches_the_server_gives_up_after_a_while() {
    let machine = Machine::new();
    marker(
        VERSION,
        0,
        OffsetDateTime::now_utc() - time::Duration::minutes(4),
    )
    .save(&machine.state)
    .unwrap();
    assert!(machine.run().status().unwrap().success());
    assert!(machine.handed_over().is_some());
}

#[test]
fn a_new_version_still_within_its_time_keeps_trying() {
    let machine = Machine::new();
    marker(VERSION, 0, OffsetDateTime::now_utc())
        .save(&machine.state)
        .unwrap();
    let mut child = machine.run().spawn().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(child.try_wait().unwrap(), None, "still running");
    assert_eq!(machine.handed_over(), None);
    // It counted this start.
    assert_eq!(Marker::load(&machine.state).unwrap().starts, 1);
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn the_old_version_coming_back_forgets_the_attempt() {
    let machine = Machine::new();
    // The note is about another version: this program is the one gone back to.
    marker("9.9.9", 2, OffsetDateTime::now_utc())
        .save(&machine.state)
        .unwrap();
    let mut child = machine.run().spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Marker::load(&machine.state).is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(Marker::load(&machine.state), None);
    assert_eq!(child.try_wait().unwrap(), None, "it carries on as usual");
    child.kill().unwrap();
    child.wait().unwrap();
}
