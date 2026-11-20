//! Sessions: what the server asks a machine to keep running for a person,
//! and what the machine says about each.
//!
//! The server sends the whole list of sessions that should exist on a
//! machine, never a difference; the machine keeps a copy, so that it can
//! bring them back after a restart without being told again. Being absent
//! from the list stops a session and deletes nothing: files are only
//! removed by the one message that says so.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Whether a session should be running.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Desired {
    #[default]
    Running,
    /// Kept, with its files and its conversation, but not running.
    Stopped,
    #[serde(other)]
    Unknown,
}

/// Where a session's code comes from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Repository {
    /// The node the repository is; names the person's copy of it.
    pub node: Uuid,
    pub url: String,
    /// The branch a new session starts from. Empty: the remote's default.
    pub base: String,
    /// The branch whose tip the session's own branch begins at, when that
    /// is not `base`: work handed over by someone else, to be carried on.
    /// What the session's work is compared with, and delivered to, is
    /// still `base`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from: String,
}

/// What a session is given to work with, as defined for its node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setup {
    /// Run once in the working directory before the first start, by `sh -c`.
    pub command: String,
    pub env: BTreeMap<String, String>,
    /// Variable → directory name: each points at a directory shared by all
    /// of the person's sessions on the same repository.
    pub cache: BTreeMap<String, String>,
    /// Whether the session gets a development database of its own.
    pub database: bool,
    /// Programs that must be on the machine.
    pub tools: Vec<String>,
}

/// A pointer to a secret. Its value is read on the machine, by the machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretRef {
    /// The environment variable the session sees.
    pub name: String,
    pub backend: String,
    pub locator: String,
}

/// One session that should exist on the machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSpec {
    pub id: Uuid,
    /// The Linux user it runs as, `pt-alice`.
    pub user: String,
    pub name: String,
    /// The kind of AI runtime, one of those the machine said it offers.
    pub runtime: String,
    /// The runtime's own name for the conversation, so that it can be resumed.
    pub conversation: String,
    pub desired: Desired,
    /// Counts the times a person asked for it to be started. A session that
    /// ended by itself, or failed, is started again only when this goes up
    /// — or when the machine itself starts again.
    pub attempt: u32,
    pub repository: Option<Repository>,
    /// The session's own branch.
    pub branch: String,
    pub setup: Setup,
    pub secrets: Vec<SecretRef>,
    /// What the session's AI may do on this machine. Absent from a server
    /// that does not say: the AI is then not restricted by PilotTree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::operation::SessionPolicy>,
    /// Whose name the commits made for its turns carry. Absent: whatever
    /// the Linux user's own configuration of `git` says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<crate::turn::Author>,
    /// What the runtime is told when it starts: where it is, and an index
    /// of what the project remembers about that — not the memory itself.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub context: String,
}

/// The most a runtime is told when it starts.
pub const MAX_CONTEXT: usize = 9000;
/// The most that is typed into a runtime as one instruction
/// ([`crate::message::Down::Tell`]).
pub const MAX_TOLD: usize = 8000;

/// An instruction as it is typed into a runtime: one line, with nothing
/// in it that a terminal would take for a key. `None`: nothing is left
/// to say.
#[must_use]
pub fn told_line(text: &str) -> Option<String> {
    let mut line = String::new();
    for word in text.split_whitespace() {
        let word: String = word.chars().filter(|c| !c.is_control()).collect();
        if word.is_empty() {
            continue;
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(&word);
    }
    if line.len() > MAX_TOLD {
        let mut end = MAX_TOLD;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    Some(line).filter(|line| !line.is_empty())
}

/// What a machine says about one session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionStatus {
    pub id: Uuid,
    /// The attempt this is about ([`SessionSpec::attempt`]).
    pub attempt: u32,
    /// `starting`, `running` (the AI is working), `idle` (waiting for the
    /// person), `waiting_approval`, `stopped` (not running), `ended` (the
    /// runtime ended by itself: it is not started again unasked), `failed`.
    pub state: String,
    /// Why it failed, or what is missing.
    pub detail: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub activity_at: Option<OffsetDateTime>,
    /// The ports that are this session's own: `port_base` and the
    /// `port_count - 1` after it.
    pub port_base: u16,
    pub port_count: u16,
    /// What the working directory takes on disk.
    pub disk_bytes: Option<u64>,
    /// Commits on the session's branch that its base does not have.
    pub ahead: Option<u32>,
    /// Whether there are changes not committed.
    pub dirty: Option<bool>,
    /// Whether the machine's limits on processor and memory are in force.
    pub limited: bool,
}

/// One of the kinds of AI runtime a machine offers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub key: String,
    pub name: String,
}

/// What a machine's own configuration says about sessions on it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionLimits {
    /// `users`: each account its own Linux user. `none`: all as the agent's.
    pub isolation: String,
    pub runtimes: Vec<Runtime>,
    /// Whether it can give a session a development database.
    pub database: bool,
    /// The secret backends it can read.
    pub secret_backends: Vec<String>,
    /// Whether limits on processor and memory can be enforced here.
    pub limited: bool,
}

/// The size of a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
}

impl Size {
    /// Within what any terminal can be.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            cols: self.cols.clamp(20, 500),
            rows: self.rows.clamp(5, 300),
        }
    }
}

// ───────────────────────── what a spec may hold ─────────────────────────
//
// Checked by the server when it is given them and again by the machine
// before it uses them: neither takes the other's word.

/// Whether an address is one `git` may be given: a transport that runs no
/// program of the address's choosing, and nothing that reads as an option.
#[must_use]
pub fn valid_url(url: &str) -> bool {
    let known = ["https://", "http://", "ssh://", "git://", "file:///"]
        .iter()
        .any(|scheme| url.starts_with(scheme));
    // user@host:path, the short form of ssh.
    let scp = url.split_once(':').is_some_and(|(host, path)| {
        host.contains('@')
            && !path.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "@.-_".contains(c))
    });
    (known || scp)
        && !url.starts_with('-')
        && url.len() <= 2048
        && !url.chars().any(|c| c.is_control() || c == ' ')
}

/// Whether a name can be a branch's, and cannot be mistaken for an option.
#[must_use]
pub fn valid_ref(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.ends_with(".lock")
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("@{")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
}

/// A cache directory's name: one plain path component.
#[must_use]
pub fn valid_cache_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Whether a name can be an environment variable's.
#[must_use]
pub fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 128
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_is_typed_into_a_runtime_is_one_line_and_no_keys() {
        assert_eq!(
            told_line("  Change the title.\n\nThen\ttell me.\r\n").as_deref(),
            Some("Change the title. Then tell me.")
        );
        // Nothing a terminal takes for a key: an escape, a bell, a delete.
        assert_eq!(
            told_line("a\u{1b}[2Jb \u{7}c\u{7f}").as_deref(),
            Some("a[2Jb c")
        );
        assert_eq!(told_line(" \n\t "), None);
        assert_eq!(told_line("\u{1b}"), None);
        let long = "é".repeat(MAX_TOLD);
        let cut = told_line(&long).unwrap();
        assert!(cut.len() <= MAX_TOLD && cut.chars().all(|c| c == 'é'));
    }

    #[test]
    fn a_session_from_a_newer_server_is_still_a_session() {
        let spec: SessionSpec = serde_json::from_value(json!({
            "id": "6f1b2c3d-0000-4000-8000-000000000001",
            "user": "pt-alice",
            "runtime": "shell",
            "desired": "hibernating",
            "colour": "green",
        }))
        .unwrap();
        assert_eq!(spec.user, "pt-alice");
        // A wish this version does not know is not mistaken for "running".
        assert_eq!(spec.desired, Desired::Unknown);
        assert!(spec.repository.is_none());
        assert!(spec.secrets.is_empty());
    }

    #[test]
    fn a_terminal_has_a_size_a_terminal_can_have() {
        let size = Size {
            cols: 0,
            rows: 9999,
        }
        .clamped();
        assert_eq!(
            size,
            Size {
                cols: 20,
                rows: 300
            }
        );
        let size = Size {
            cols: 120,
            rows: 40,
        }
        .clamped();
        assert_eq!(
            size,
            Size {
                cols: 120,
                rows: 40
            }
        );
    }

    #[test]
    fn only_an_address_git_can_safely_be_given_is_fetched() {
        for good in [
            "https://example.org/team/app.git",
            "ssh://git@example.org:2222/team/app.git",
            "git@example.org:team/app.git",
            "file:///srv/git/app.git",
        ] {
            assert!(valid_url(good), "{good}");
        }
        for bad in [
            "",
            "--upload-pack=touch /tmp/x",
            "-oProxyCommand=id",
            // A transport that runs a program.
            "ext::sh -c id",
            "fd::3",
            "/srv/git/app.git",
            "https://example.org/a b",
            "https://example.org/a\nb",
            "git@exa mple.org:team/app.git",
        ] {
            assert!(!valid_url(bad), "{bad}");
        }
    }

    #[test]
    fn a_branch_name_cannot_be_an_option_or_leave_its_place() {
        for good in ["main", "pt/alice/3f2a", "release-1.2", "feature/x_y"] {
            assert!(valid_ref(good), "{good}");
        }
        for bad in [
            "", "-b", "--orphan", "a..b", "a b", "a;b", "/a", "a/", "a//b", "x.lock", "a@{1}",
            "a~1",
        ] {
            assert!(!valid_ref(bad), "{bad}");
        }
        assert!(valid_cache_name("cargo-target"));
        for bad in ["", ".", "..", "a/b", "../x", "a b"] {
            assert!(!valid_cache_name(bad), "{bad}");
        }
    }
}
