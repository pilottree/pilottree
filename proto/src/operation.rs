//! An operation: something the server asks a machine to do — run a
//! program, read or write a file, restart a service — and the ticket
//! without which no machine does it.
//!
//! A ticket says who asked, who approved, on which node, under which
//! capability, exactly what, and until when. The server signs the very
//! bytes it sends; the machine checks the signature against the key it
//! pinned at its enrolment before it reads them, then checks everything
//! in them against its own configuration. A ticket is good once.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::extension::{self, Target};
use crate::session::{SecretRef, valid_env_name};

/// The longest a ticket may be good for. The server issues them for much
/// less; a machine refuses one that claims more.
pub const MAX_LIFETIME: Duration = Duration::minutes(10);
/// How far a machine's clock may differ from the server's.
pub const CLOCK_SKEW: Duration = Duration::seconds(90);

/// The most arguments of a command, and the most bytes of all of them.
pub const MAX_ARGS: usize = 256;
pub const MAX_ARGV_BYTES: usize = 128 * 1024;
/// The most a file written through PilotTree may hold.
pub const MAX_WRITE_BYTES: usize = 1024 * 1024;
/// The most of a file, of a log or of a program's output that is sent back.
pub const MAX_READ_BYTES: u32 = 1024 * 1024;
pub const MAX_LOG_LINES: u32 = 5000;
/// The longest a program may be given.
pub const MAX_TIMEOUT_SECONDS: u32 = 3600;

/// Who asked for an operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    #[default]
    Person,
    /// The AI of a person's session.
    Ai,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TicketActor {
    pub kind: ActorKind,
    /// The person; for an AI, the person whose session it is.
    pub account: Uuid,
    pub username: String,
    /// The session, when an AI asked.
    pub session: Option<Uuid>,
}

/// What is to be done on the machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Run a program: a list of arguments, never a line for a shell.
    Exec {
        argv: Vec<String>,
        /// Empty: the directory the machine's configuration names.
        #[serde(default)]
        cwd: String,
        #[serde(default)]
        stdin: String,
        /// Variables added to the program's environment, and secrets the
        /// machine reads itself and adds too. Only for a node's own
        /// deployment commands, which whoever manages the node wrote.
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        secrets: Vec<SecretRef>,
        timeout_seconds: u32,
    },
    ReadFile {
        path: String,
        /// At most this much, from the start.
        max_bytes: u32,
    },
    WriteFile {
        path: String,
        /// base64.
        content: String,
        /// Permission bits for a file that does not exist yet.
        #[serde(default)]
        mode: Option<u32>,
    },
    /// Start, stop or restart what a node stands for on the machine.
    Service {
        /// What looks after it there: `systemd`, `container`.
        manager: String,
        name: String,
        /// `start`, `stop`, `restart`.
        verb: String,
    },
    /// The last lines of its log.
    Logs {
        manager: String,
        name: String,
        lines: u32,
    },
    /// Something an extension module does to a node: the module, which of
    /// its operations, and what it is told.
    Extension {
        extension: String,
        /// The version the asking was checked against. A machine that has
        /// another does not do it.
        version: String,
        operation: String,
        target: Target,
        #[serde(default)]
        params: serde_json::Map<String, serde_json::Value>,
        timeout_seconds: u32,
    },
    #[serde(other)]
    Unknown,
}

fn plain(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

/// Whether a path names one place and cannot be mistaken for anything
/// else: absolute, with no `.` or `..` on the way and no empty part.
#[must_use]
pub fn valid_path(path: &str) -> bool {
    plain(path, 4096)
        && path.starts_with('/')
        && path != "/"
        && path[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Whether a name can be a service's or a container's, and cannot be
/// mistaken for an option.
#[must_use]
pub fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._:-".contains(c))
}

pub const SERVICE_VERBS: [&str; 3] = ["start", "stop", "restart"];

impl Action {
    /// The kind of action, as it is written.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Action::Exec { .. } => "exec",
            Action::ReadFile { .. } => "read_file",
            Action::WriteFile { .. } => "write_file",
            Action::Service { .. } => "service",
            Action::Logs { .. } => "logs",
            Action::Extension { .. } => "extension",
            Action::Unknown => "unknown",
        }
    }

    /// Whether every part of the action is what it must be. Checked by the
    /// server before it issues a ticket and by the machine before it acts.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Action::Exec {
                argv,
                cwd,
                stdin,
                env,
                secrets,
                timeout_seconds,
            } => {
                if argv.is_empty() || argv.len() > MAX_ARGS {
                    return Err(format!("a command has 1 to {MAX_ARGS} arguments"));
                }
                if argv[0].is_empty() {
                    return Err("a command names a program first".to_owned());
                }
                if argv.iter().any(|arg| arg.contains('\0'))
                    || argv.iter().map(String::len).sum::<usize>() > MAX_ARGV_BYTES
                {
                    return Err("the command is too long, or has a zero byte in it".to_owned());
                }
                if !cwd.is_empty() && !valid_path(cwd) {
                    return Err("the directory must be an absolute path".to_owned());
                }
                if stdin.len() > MAX_WRITE_BYTES {
                    return Err("what the program is given to read is too long".to_owned());
                }
                if !(1..=MAX_TIMEOUT_SECONDS).contains(timeout_seconds) {
                    return Err(format!(
                        "a program is given 1 to {MAX_TIMEOUT_SECONDS} seconds"
                    ));
                }
                let names = env.keys().chain(secrets.iter().map(|secret| &secret.name));
                for name in names {
                    if !valid_env_name(name) {
                        return Err(format!("`{name}` cannot be a variable's name"));
                    }
                }
                if env.values().any(|value| value.contains('\0')) || env.len() + secrets.len() > 200
                {
                    return Err("the environment is not usable".to_owned());
                }
                Ok(())
            }
            Action::ReadFile { path, max_bytes } => {
                if !valid_path(path) {
                    return Err("the file must be named by an absolute path".to_owned());
                }
                if !(1..=MAX_READ_BYTES).contains(max_bytes) {
                    return Err(format!("at most {MAX_READ_BYTES} bytes are read"));
                }
                Ok(())
            }
            Action::WriteFile {
                path,
                content,
                mode,
            } => {
                if !valid_path(path) {
                    return Err("the file must be named by an absolute path".to_owned());
                }
                // Four characters of base64 for three bytes.
                if content.len() > MAX_WRITE_BYTES / 3 * 4 + 4 {
                    return Err(format!("at most {MAX_WRITE_BYTES} bytes are written"));
                }
                if mode.is_some_and(|mode| mode > 0o777) {
                    return Err("the permission bits are 0 to 0777".to_owned());
                }
                Ok(())
            }
            Action::Service {
                manager,
                name,
                verb,
            } => {
                if !valid_service_name(manager) || !valid_service_name(name) {
                    return Err("that cannot be a service's name".to_owned());
                }
                if !SERVICE_VERBS.contains(&verb.as_str()) {
                    return Err("a service is started, stopped or restarted".to_owned());
                }
                Ok(())
            }
            Action::Logs {
                manager,
                name,
                lines,
            } => {
                if !valid_service_name(manager) || !valid_service_name(name) {
                    return Err("that cannot be a service's name".to_owned());
                }
                if !(1..=MAX_LOG_LINES).contains(lines) {
                    return Err(format!("1 to {MAX_LOG_LINES} lines are read"));
                }
                Ok(())
            }
            Action::Extension {
                extension,
                version,
                operation,
                target,
                params,
                timeout_seconds,
            } => {
                if !extension::valid_id(extension) || extension::version_of(version).is_none() {
                    return Err("that names no module".to_owned());
                }
                if !plain(operation, 40) {
                    return Err("that names no operation of a module".to_owned());
                }
                if !(1..=extension::MAX_TIMEOUT_SECONDS).contains(timeout_seconds) {
                    return Err(format!(
                        "a module is given 1 to {} seconds",
                        extension::MAX_TIMEOUT_SECONDS
                    ));
                }
                let told = serde_json::to_string(params).map_or(usize::MAX, |text| text.len())
                    + target.attrs.to_string().len()
                    + target.name.len()
                    + target.kind.len();
                if told > extension::MAX_REQUEST {
                    return Err("a module is told too much at once".to_owned());
                }
                Ok(())
            }
            Action::Unknown => Err("this version does not know that kind of operation".to_owned()),
        }
    }
}

/// The permission to do one thing on one machine, once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    /// The operation. A machine acts on an id once.
    pub id: Uuid,
    /// The agent it is for; no other acts on it.
    pub agent: Uuid,
    pub node: Uuid,
    /// The capability it was allowed under: `exec`, `read`, …
    pub capability: String,
    pub actor: TicketActor,
    /// The person who approved it, when it had to be approved.
    #[serde(default)]
    pub approved_by: Option<Uuid>,
    #[serde(default)]
    pub approved_by_name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// While an operation with this lock runs on the machine, another
    /// with the same lock is refused. Empty: none.
    #[serde(default)]
    pub lock: String,
    pub action: Action,
}

/// Why a ticket is not acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    #[error("the ticket is not signed by the server this machine enrolled with")]
    BadSignature,
    #[error("the ticket cannot be read")]
    Malformed,
    #[error("the ticket is for another machine")]
    WrongAgent,
    #[error("the ticket has expired, or this machine's clock is not the server's")]
    Expired,
    #[error("the ticket is not valid yet: this machine's clock is not the server's")]
    NotYetValid,
    #[error("the ticket claims to be good for longer than any ticket is")]
    TooLong,
}

impl TicketError {
    /// A name a program can act on.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            TicketError::BadSignature => "bad_signature",
            TicketError::Malformed => "malformed",
            TicketError::WrongAgent => "wrong_agent",
            TicketError::Expired => "expired",
            TicketError::NotYetValid => "not_yet_valid",
            TicketError::TooLong => "too_long",
        }
    }
}

/// The bytes a signature is made over: the ticket exactly as sent, under a
/// label no other kind of signed thing uses.
fn signed_bytes(ticket: &str) -> Vec<u8> {
    let mut bytes = b"pilottree operation ticket 1\n".to_vec();
    bytes.extend_from_slice(ticket.as_bytes());
    bytes
}

/// A ticket as it travels: its text, and the server's signature over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub ticket: String,
    pub signature: String,
}

/// Writes a ticket down and signs it.
#[must_use]
pub fn seal(secret: &[u8; 32], ticket: &Ticket) -> Sealed {
    let text = serde_json::to_string(ticket).expect("a ticket is always serialisable");
    let signature = SigningKey::from_bytes(secret).sign(&signed_bytes(&text));
    Sealed {
        signature: crate::encode_key(&signature.to_bytes()),
        ticket: text,
    }
}

/// Reads a ticket — after checking that `public` signed exactly this text.
pub fn open(public: &[u8; 32], ticket: &str, signature: &str) -> Result<Ticket, TicketError> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| TicketError::BadSignature)?;
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(signature.trim().as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .ok_or(TicketError::BadSignature)?;
    key.verify_strict(&signed_bytes(ticket), &Signature::from_bytes(&bytes))
        .map_err(|_| TicketError::BadSignature)?;
    serde_json::from_str(ticket).map_err(|_| TicketError::Malformed)
}

impl Ticket {
    /// Whether the ticket is for this agent and good now.
    pub fn check(&self, agent: Uuid, now: OffsetDateTime) -> Result<(), TicketError> {
        if self.agent != agent {
            return Err(TicketError::WrongAgent);
        }
        if self.expires_at - self.issued_at > MAX_LIFETIME || self.expires_at < self.issued_at {
            return Err(TicketError::TooLong);
        }
        // (A time so late that nothing can be added to it has not passed.)
        if self
            .expires_at
            .checked_add(CLOCK_SKEW)
            .is_some_and(|limit| now > limit)
        {
            return Err(TicketError::Expired);
        }
        if now < self.issued_at - CLOCK_SKEW {
            return Err(TicketError::NotYetValid);
        }
        Ok(())
    }
}

/// How an operation ended on the machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It was done. For a program: it ran and ended, whatever it returned.
    Done,
    /// The machine would not: the ticket, or its own configuration.
    Refused,
    /// It could not be done.
    #[default]
    Failed,
    /// It ran longer than it was given and was stopped.
    TimedOut,
    /// It was stopped: someone cancelled it, or an emergency stop.
    Cancelled,
    #[serde(other)]
    Unknown,
}

/// What a machine says of an operation once it has ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpResult {
    pub outcome: Outcome,
    /// Why it was refused, as a name a program can act on:
    /// `not_allowed_here`, `halted`, `busy`, `replayed`, or a ticket's fault.
    pub code: String,
    /// In words.
    pub reason: String,
    /// What a program returned.
    pub exit_code: Option<i32>,
    /// What it wrote, a log's lines, or — for a file — nothing: see `content`.
    pub stdout: String,
    pub stderr: String,
    /// A file's bytes, base64.
    pub content: Option<String>,
    /// More was there than is sent.
    pub truncated: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// What a machine's own configuration allows of operations, whatever the
/// server asks or a ticket says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecLimits {
    /// The capabilities operations may be done under here: `read`,
    /// `write`, `exec`, `service.control`, `deploy.script`.
    pub capabilities: BTreeSet<String>,
    /// The most an AI may do here: `off`, `read`, `approval`, `full`.
    pub ai: String,
    /// What looks after services here: `systemd`, `container`.
    pub managers: Vec<String>,
    /// Whether programs are limited to a list.
    pub programs_listed: bool,
}

/// Whether the AI in a session may do something there without being asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gate {
    Allow,
    /// The person at the session's terminal is asked each time.
    Ask,
    /// What is not understood is not allowed.
    #[default]
    #[serde(other)]
    Deny,
}

/// What the AI inside a session may do on the session's own machine, as
/// the server decided it from the grants, the AI policy and any stop.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionPolicy {
    /// Running commands.
    pub shell: Gate,
    /// Changing files.
    pub files: Gate,
    /// Whether it may use any tool at all.
    pub acts: bool,
    /// An emergency stop covers it.
    pub halted: bool,
    /// Said to the AI and to the person when something is not allowed.
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    fn ticket() -> Ticket {
        Ticket {
            id: Uuid::from_u128(1),
            agent: Uuid::from_u128(2),
            node: Uuid::from_u128(3),
            capability: "exec".to_owned(),
            actor: TicketActor {
                kind: ActorKind::Ai,
                account: Uuid::from_u128(4),
                username: "alice".to_owned(),
                session: Some(Uuid::from_u128(5)),
            },
            approved_by: Some(Uuid::from_u128(6)),
            approved_by_name: "bob".to_owned(),
            issued_at: OffsetDateTime::UNIX_EPOCH,
            expires_at: OffsetDateTime::UNIX_EPOCH + Duration::minutes(2),
            lock: String::new(),
            action: Action::Exec {
                argv: vec!["docker".to_owned(), "ps".to_owned()],
                cwd: String::new(),
                stdin: String::new(),
                env: BTreeMap::new(),
                secrets: Vec::new(),
                timeout_seconds: 60,
            },
        }
    }

    const SECRET: [u8; 32] = [7; 32];

    fn public() -> [u8; 32] {
        crate::update::public_key(&SECRET)
    }

    #[test]
    fn a_ticket_is_read_only_if_the_server_signed_exactly_it() {
        let sealed = seal(&SECRET, &ticket());
        assert_eq!(
            open(&public(), &sealed.ticket, &sealed.signature),
            Ok(ticket())
        );

        // One character of it changed: `ps` for `rm`.
        let forged = sealed.ticket.replace("\"ps\"", "\"rm\"");
        assert_ne!(forged, sealed.ticket);
        assert_eq!(
            open(&public(), &forged, &sealed.signature),
            Err(TicketError::BadSignature)
        );
        // Signed by someone else.
        let other = seal(&[8; 32], &ticket());
        assert_eq!(
            open(&public(), &other.ticket, &other.signature),
            Err(TicketError::BadSignature)
        );
        // No signature, or not one.
        for signature in ["", "AAAA", "not a signature"] {
            assert_eq!(
                open(&public(), &sealed.ticket, signature),
                Err(TicketError::BadSignature)
            );
        }
        // Signed, and not a ticket.
        let nonsense = "{\"id\":1}";
        let signature = crate::encode_key(
            &SigningKey::from_bytes(&SECRET)
                .sign(&signed_bytes(nonsense))
                .to_bytes(),
        );
        assert_eq!(
            open(&public(), nonsense, &signature),
            Err(TicketError::Malformed)
        );
    }

    #[test]
    fn a_signature_for_something_else_is_not_a_tickets() {
        // The same key signs agent programs: a signature made for one of
        // those must not pass for a ticket whose text is the same bytes.
        let text = seal(&SECRET, &ticket()).ticket;
        let bare = crate::encode_key(
            &SigningKey::from_bytes(&SECRET)
                .sign(text.as_bytes())
                .to_bytes(),
        );
        assert_eq!(
            open(&public(), &text, &bare),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn a_ticket_is_for_one_agent_and_for_a_short_while() {
        let ticket = ticket();
        let agent = ticket.agent;
        let at = |seconds: i64| OffsetDateTime::UNIX_EPOCH + Duration::seconds(seconds);
        assert_eq!(ticket.check(agent, at(0)), Ok(()));
        assert_eq!(ticket.check(agent, at(120)), Ok(()));
        // A clock a little off is forgiven; more is not.
        assert_eq!(ticket.check(agent, at(120 + 90)), Ok(()));
        assert_eq!(ticket.check(agent, at(120 + 91)), Err(TicketError::Expired));
        // One dated at the end of time is a ticket like any other to
        // check — not a way to stop the machine that reads it.
        let mut last = ticket.clone();
        last.expires_at = time::PrimitiveDateTime::MAX.assume_utc();
        last.issued_at = last.expires_at - Duration::seconds(60);
        assert_eq!(last.check(agent, at(0)), Err(TicketError::NotYetValid));
        assert_eq!(ticket.check(agent, at(-90)), Ok(()));
        assert_eq!(ticket.check(agent, at(-91)), Err(TicketError::NotYetValid));
        assert_eq!(
            ticket.check(Uuid::from_u128(99), at(0)),
            Err(TicketError::WrongAgent)
        );
        // A ticket that claims a day is refused whatever the time.
        let mut long = ticket.clone();
        long.expires_at = long.issued_at + Duration::days(1);
        assert_eq!(long.check(agent, at(0)), Err(TicketError::TooLong));
        let mut backwards = ticket;
        backwards.expires_at = backwards.issued_at - Duration::seconds(1);
        assert_eq!(backwards.check(agent, at(0)), Err(TicketError::TooLong));
    }

    #[test]
    fn the_wire_format_is_what_it_was() {
        let wire: Value = serde_json::from_str(&seal(&SECRET, &ticket()).ticket).unwrap();
        assert_eq!(
            wire,
            json!({
                "id": "00000000-0000-0000-0000-000000000001",
                "agent": "00000000-0000-0000-0000-000000000002",
                "node": "00000000-0000-0000-0000-000000000003",
                "capability": "exec",
                "actor": {
                    "kind": "ai",
                    "account": "00000000-0000-0000-0000-000000000004",
                    "username": "alice",
                    "session": "00000000-0000-0000-0000-000000000005",
                },
                "approved_by": "00000000-0000-0000-0000-000000000006",
                "approved_by_name": "bob",
                "issued_at": "1970-01-01T00:00:00Z",
                "expires_at": "1970-01-01T00:02:00Z",
                "lock": "",
                "action": {
                    "kind": "exec", "argv": ["docker", "ps"], "cwd": "", "stdin": "",
                    "env": {}, "secrets": [], "timeout_seconds": 60,
                },
            })
        );
    }

    #[test]
    fn what_a_newer_server_adds_is_ignored_and_what_is_unknown_is_not_done() {
        let action: Action =
            serde_json::from_value(json!({ "kind": "teleport", "to": "mars" })).unwrap();
        assert_eq!(action, Action::Unknown);
        assert!(action.validate().is_err());
        let action: Action = serde_json::from_value(
            json!({ "kind": "read_file", "path": "/etc/hostname", "max_bytes": 100, "colour": "green" }),
        )
        .unwrap();
        assert_eq!(action.validate(), Ok(()));
        // A policy only half understood is the strict half.
        let policy: SessionPolicy =
            serde_json::from_value(json!({ "shell": "maybe", "acts": true })).unwrap();
        assert_eq!((policy.shell, policy.files), (Gate::Deny, Gate::Deny));
        let actor: TicketActor = serde_json::from_value(json!({ "kind": "robot" })).unwrap();
        assert_eq!(actor.kind, ActorKind::Unknown);
    }

    fn exec(argv: &[&str]) -> Action {
        Action::Exec {
            argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
            cwd: String::new(),
            stdin: String::new(),
            env: BTreeMap::new(),
            secrets: Vec::new(),
            timeout_seconds: 60,
        }
    }

    #[test]
    fn every_part_of_an_action_is_checked() {
        assert_eq!(exec(&["uptime"]).validate(), Ok(()));
        assert!(exec(&[]).validate().is_err());
        assert!(exec(&[""]).validate().is_err());
        assert!(exec(&["echo", "a\0b"]).validate().is_err());
        assert!(exec(&["x"; MAX_ARGS + 1]).validate().is_err());
        let Action::Exec { argv, .. } = exec(&["echo"]) else {
            unreachable!()
        };
        for (cwd, timeout, ok) in [
            ("", 1, true),
            ("/srv/app", MAX_TIMEOUT_SECONDS, true),
            ("srv/app", 60, false),
            ("/srv/../etc", 60, false),
            ("", 0, false),
            ("", MAX_TIMEOUT_SECONDS + 1, false),
        ] {
            let action = Action::Exec {
                argv: argv.clone(),
                cwd: cwd.to_owned(),
                stdin: String::new(),
                env: BTreeMap::new(),
                secrets: Vec::new(),
                timeout_seconds: timeout,
            };
            assert_eq!(action.validate().is_ok(), ok, "{cwd} {timeout}");
        }
        let with_env = |name: &str| Action::Exec {
            argv: argv.clone(),
            cwd: String::new(),
            stdin: String::new(),
            env: [(name.to_owned(), "1".to_owned())].into(),
            secrets: Vec::new(),
            timeout_seconds: 60,
        };
        assert_eq!(with_env("APP_ENV").validate(), Ok(()));
        assert!(with_env("APP ENV").validate().is_err());
        assert!(with_env("1X").validate().is_err());

        for (path, ok) in [
            ("/etc/hostname", true),
            ("/var/log/app/today.log", true),
            ("etc/hostname", false),
            ("/", false),
            ("", false),
            ("/etc/../root/.ssh/id_ed25519", false),
            ("/etc/./hostname", false),
            ("/etc//hostname", false),
            ("/etc/hostname/", false),
            ("/etc/host\nname", false),
        ] {
            let read = Action::ReadFile {
                path: path.to_owned(),
                max_bytes: 100,
            };
            assert_eq!(read.validate().is_ok(), ok, "{path:?}");
            let write = Action::WriteFile {
                path: path.to_owned(),
                content: String::new(),
                mode: Some(0o640),
            };
            assert_eq!(write.validate().is_ok(), ok, "{path:?}");
        }
        let read = |max_bytes| Action::ReadFile {
            path: "/etc/hostname".to_owned(),
            max_bytes,
        };
        assert!(read(0).validate().is_err());
        assert!(read(MAX_READ_BYTES + 1).validate().is_err());
        let write = |content: String, mode| Action::WriteFile {
            path: "/srv/app/config".to_owned(),
            content,
            mode,
        };
        assert!(
            write("x".repeat(2 * MAX_WRITE_BYTES), None)
                .validate()
                .is_err()
        );
        assert!(write(String::new(), Some(0o4755)).validate().is_err());

        for (manager, name, verb, ok) in [
            ("systemd", "nginx.service", "restart", true),
            ("container", "web_1", "stop", true),
            ("systemd", "--force", "restart", false),
            ("systemd", "nginx; reboot", "restart", false),
            ("systemd", "nginx", "reload-or-anything", false),
            ("", "nginx", "start", false),
        ] {
            let service = Action::Service {
                manager: manager.to_owned(),
                name: name.to_owned(),
                verb: verb.to_owned(),
            };
            assert_eq!(service.validate().is_ok(), ok, "{manager} {name} {verb}");
        }
        let logs = |lines| Action::Logs {
            manager: "container".to_owned(),
            name: "web".to_owned(),
            lines,
        };
        assert_eq!(logs(200).validate(), Ok(()));
        assert!(logs(0).validate().is_err());
        assert!(logs(MAX_LOG_LINES + 1).validate().is_err());
    }

    proptest! {
        /// Whatever arrives as a ticket is refused or read, never a panic,
        /// and nothing unsigned is ever read.
        #[test]
        fn garbage_is_not_a_ticket(text in ".{0,300}", signature in "[A-Za-z0-9_-]{0,100}") {
            prop_assert!(open(&public(), &text, &signature).is_err());
        }

        #[test]
        fn any_json_as_an_action_does_not_panic(kind in "(exec|read_file|write_file|service|logs|other)", path in ".{0,40}", number in 0u32..5000) {
            let value = json!({ "kind": kind, "path": path, "argv": [path], "max_bytes": number, "lines": number,
                "timeout_seconds": number, "content": path, "manager": path, "name": path, "verb": path });
            if let Ok(action) = serde_json::from_value::<Action>(value) {
                let _ = action.validate();
            }
        }
    }
}
