//! The messages. Each is a JSON object whose `t` names its kind. A kind or
//! a field one side does not know is ignored, so either can be added without
//! a new protocol number.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::browser::{BrowserLimits, BrowserPort, BrowserSpec, BrowserState};
use crate::extension::{ExtensionLimits, ExtensionSpec, ExtensionState};
use crate::inventory::{Host, Inventory, Load};
use crate::operation::{ExecLimits, OpResult};
use crate::session::{SecretRef, SessionLimits, SessionSpec, SessionStatus, Size};
use crate::turn::{Deliver, Delivered, Revert, Reverted, TurnRecord};
use crate::update::Manifest;

/// Whether the server may replace the agent's program.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Not on this machine: it is updated by whoever looks after it.
    #[default]
    Off,
    /// The server may send a signed newer version.
    Auto,
}

/// What the machine's own configuration allows, whatever the server asks.
/// Raising any of it is done on the machine, never from the server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Report only; act on nothing.
    pub observe: bool,
    /// The modules switched on: `inventory`, `sessions`, and later `exec`, `logs`, …
    pub modules: BTreeSet<String>,
    pub updates: UpdateMode,
    /// What the machine allows of sessions, when that module is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessions: Option<SessionLimits>,
    /// What the machine allows of operations, when that module is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecLimits>,
    /// What the machine allows of browsers, when that module is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browsers: Option<BrowserLimits>,
    /// What the machine allows of extension modules, when that is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<ExtensionLimits>,
}

/// The first message of an agent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u32,
    /// The agent's version, `1.4.2`.
    pub version: String,
    /// What it was built for, `x86_64-linux`.
    pub target: String,
    /// The one-time secret of an enrolment code, the first time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll: Option<String>,
    /// A new version checking that it can reach the server before it takes
    /// the old one's place. It is answered and then hangs up; the agent's
    /// real connection is left alone.
    #[serde(default)]
    pub probe: bool,
    #[serde(default)]
    pub host: Host,
    #[serde(default)]
    pub limits: Limits,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub seq: u64,
    #[serde(default)]
    pub load: Load,
}

/// Something that happened on the machine, kept until the server has it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentEvent {
    /// Counts up for the life of the agent's identity; the server
    /// acknowledges by it and ignores one it has seen.
    pub seq: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// `started`, `connection_lost`, `update_applied`, `update_failed`.
    pub kind: String,
    #[serde(default)]
    pub payload: Value,
}

/// What an agent sends.
// A greeting is the largest by far and is sent once a connection.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Up {
    Hello(Hello),
    Heartbeat(Heartbeat),
    Inventory(Box<Inventory>),
    Event(AgentEvent),
    /// Asks for a piece of the program offered, from `offset`.
    FetchUpdate {
        version: String,
        target: String,
        offset: u64,
    },
    Pong {
        id: u64,
    },
    /// How every session on the machine is, each time anything changes.
    SessionReport {
        sessions: Vec<SessionStatus>,
    },
    /// The answer to [`Down::SessionPurge`].
    SessionPurged {
        id: Uuid,
        /// Why it could not be done; empty when it was.
        #[serde(default)]
        error: String,
    },
    /// What a terminal shows, base64. Secrets given to the session are
    /// already replaced: they do not leave the machine this way.
    TermOutput {
        term: Uuid,
        data: String,
    },
    /// The terminal is gone; nothing more will come for it.
    TermClosed {
        term: Uuid,
        #[serde(default)]
        reason: String,
    },
    /// The answer to [`Down::SecretReveal`].
    SecretRevealed {
        request: Uuid,
        #[serde(default)]
        value: Option<String>,
        #[serde(default)]
        error: String,
    },
    /// An operation was accepted and has begun.
    OpStarted {
        id: Uuid,
    },
    /// How an operation ended. Sent again after every reconnection until
    /// the server says it has it ([`Down::OpAck`]).
    OpResult {
        id: Uuid,
        result: Box<OpResult>,
    },
    /// Whether every AI on this machine has been stopped from the machine
    /// itself, with its own command. Said on connecting and on any change.
    LocalHalt {
        halted: bool,
        #[serde(default)]
        reason: String,
    },
    /// The AI of a session uses one of PilotTree's tools: `method` is
    /// `tools/list` or `tools/call`, `params` what the runtime sent with
    /// it. The machine vouches for which session it is.
    ToolCall {
        call: Uuid,
        session: Uuid,
        method: String,
        #[serde(default)]
        params: Value,
    },
    /// The runtime no longer waits for the answer to a tool call.
    ToolCancel {
        call: Uuid,
    },
    /// A turn has ended: everything it did. Sent again after every
    /// reconnection until the server says it is kept ([`Down::Kept`]).
    Turn {
        record: Box<TurnRecord>,
    },
    /// The answer to [`Down::TurnRevert`]; sent until kept.
    TurnReverted {
        reverted: Reverted,
    },
    /// The answer to [`Down::Deliver`]; sent until kept.
    Delivered {
        delivered: Box<Delivered>,
    },
    /// The answer to [`Down::BranchPush`]; sent until kept.
    BranchPushed {
        request: Uuid,
        session: Uuid,
        /// The commit the branch was at when it was sent; empty when it
        /// could not be.
        #[serde(default)]
        head: String,
        /// The working directory held changes that are in no commit: they
        /// were not sent.
        #[serde(default)]
        dirty: bool,
        #[serde(default)]
        error: String,
    },
    /// The answer to [`Down::Tell`]: typed, or `error` says why not.
    Told {
        request: Uuid,
        session: Uuid,
        #[serde(default)]
        error: String,
    },
    /// How every browser on this machine is. Said after each
    /// [`Down::Browsers`], and whenever one changes by itself.
    Browsers {
        browsers: Vec<BrowserState>,
    },
    /// The answer to [`Down::BrowserPurge`]: nothing of the browser is
    /// left on the machine, or `error` says what could not be removed.
    BrowserPurged {
        browser: Uuid,
        #[serde(default)]
        error: String,
    },
    /// Asks for a piece of a module's package, from `offset`.
    FetchExtension {
        id: String,
        version: String,
        offset: u64,
    },
    /// How every extension module on this machine is. Said after each
    /// [`Down::Extensions`], and whenever one changes.
    Extensions {
        extensions: Vec<ExtensionState>,
    },
    /// What the other end of a tunnel sent, base64.
    TunnelData {
        tunnel: Uuid,
        data: String,
    },
    /// This much of what the server sent into a tunnel has been written.
    TunnelAck {
        tunnel: Uuid,
        bytes: u64,
    },
    /// The tunnel is gone — or could not be opened, and `reason` says why.
    TunnelClosed {
        tunnel: Uuid,
        #[serde(default)]
        reason: String,
    },
    /// The agent is stopping on purpose.
    Bye {
        #[serde(default)]
        reason: String,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub protocol: u32,
    pub server_version: String,
    pub agent_id: Uuid,
    /// The name the agent goes by on the server.
    #[serde(default)]
    pub name: String,
    pub heartbeat_seconds: u32,
    pub inventory_seconds: u32,
    /// The last event of this agent the server has kept.
    #[serde(default)]
    pub acked_event_seq: u64,
    /// The key the server signs agent programs with (unless the machine's
    /// configuration names the keys it trusts instead).
    #[serde(default)]
    pub update_key: String,
    /// The key the server signs operation tickets with. A machine keeps
    /// the first one it is told and acts on no ticket signed by another.
    #[serde(default)]
    pub ticket_key: String,
    /// The server's clock at this moment. A ticket is good for a short
    /// while by the server's clock; a machine whose own clock is off
    /// measures that while from here.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub server_time: Option<OffsetDateTime>,
}

/// Why the server will not talk, in a form a program can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectCode {
    /// The key is not one the server knows, and no enrolment code came with it.
    UnknownAgent,
    /// The enrolment code is wrong, used or expired.
    InvalidCode,
    Revoked,
    /// The agent is too old for the server: update the agent.
    AgentTooOld,
    /// The agent is too new for the server: update the server.
    ServerTooOld,
    /// The first message was not a greeting.
    Protocol,
    #[serde(other)]
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reject {
    pub code: RejectCode,
    #[serde(default)]
    pub message: String,
}

/// Why a tool call could not be answered: not the tool failing (that is a
/// result that says so), but the call itself being wrong.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolError {
    pub code: i64,
    pub message: String,
}

/// What the server sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Down {
    Welcome(Welcome),
    /// Sent instead of a welcome; the connection is closed after it.
    Reject(Reject),
    /// Every event up to this one is kept.
    Ack {
        seq: u64,
    },
    /// Report the inventory now.
    RefreshInventory,
    /// The files to keep an eye on from now on: for each, the inventory
    /// says whether it is there and a fingerprint of what is in it. The
    /// whole list each time; a machine looks only at what its own
    /// configuration lets be watched.
    Watch {
        files: Vec<String>,
    },
    /// A newer program is available; fetch it if the machine allows.
    UpdateOffer {
        manifest: Manifest,
        /// The server's own, over [`Manifest::signed_bytes`], base64url.
        signature: String,
        /// The signature the program came with, when it is from a release:
        /// over the same bytes, by the key releases are signed with. A
        /// machine decides which of the two it takes.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        release_signature: String,
    },
    UpdateChunk {
        version: String,
        offset: u64,
        /// base64.
        data: String,
        last: bool,
    },
    /// The program asked for is not there (any more).
    UpdateUnavailable {
        version: String,
    },
    Ping {
        id: u64,
    },
    /// Every session that should exist on this machine. One that is not
    /// listed is stopped; its files stay.
    Sessions {
        sessions: Vec<SessionSpec>,
    },
    /// Remove what a session left on the machine: its working directory
    /// and its development database. Its branch is kept. The only message
    /// that deletes anything of a session.
    SessionPurge {
        session: Box<SessionSpec>,
    },
    /// An account was disabled: stop everything of this Linux user and do
    /// not start anything as it.
    UserLock {
        user: String,
    },
    /// Attach a terminal to a session. Without `write`, it only looks.
    TermOpen {
        term: Uuid,
        session: Uuid,
        size: Size,
        #[serde(default)]
        write: bool,
    },
    /// What was typed, base64.
    TermInput {
        term: Uuid,
        data: String,
    },
    TermResize {
        term: Uuid,
        size: Size,
    },
    TermClose {
        term: Uuid,
    },
    /// This much of the terminal's output has been passed on: send more.
    TermAck {
        term: Uuid,
        bytes: u64,
    },
    /// Read a secret and say what it is, for someone allowed to see it.
    SecretReveal {
        request: Uuid,
        secret: SecretRef,
    },
    /// Do something on the machine. `ticket` is the text of a
    /// [`crate::operation::Ticket`], `signature` the server's over it.
    Operation {
        ticket: String,
        signature: String,
    },
    /// Stop an operation that is running.
    OpCancel {
        id: Uuid,
        #[serde(default)]
        reason: String,
    },
    /// The result of this operation is kept: it need not be sent again.
    OpAck {
        id: Uuid,
    },
    /// The answer to [`Up::ToolCall`]: what the runtime is to be told, as
    /// its protocol writes a result, or an error.
    ToolResult {
        call: Uuid,
        #[serde(default)]
        result: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<ToolError>,
    },
    /// Something the machine keeps sending until it is kept, is: `key`
    /// names it — `turn:<id>`, `revert:<request>`, `delivery:<id>:<run>`.
    Kept {
        key: String,
    },
    /// Undo a turn on its session's branch.
    TurnRevert {
        revert: Revert,
    },
    /// Check a session's branch against the branch it is to go to and,
    /// when asked, merge it there.
    Deliver {
        deliver: Box<Deliver>,
    },
    /// Send a session's own branch to where the code comes from, under
    /// its own name, so that someone else can carry the work on. Nothing
    /// is merged, and no other branch is touched.
    BranchPush {
        request: Uuid,
        session: Uuid,
    },
    /// Type an instruction into a session's runtime, as its person would
    /// at its terminal: one line, then the key that sends it. Only for a
    /// kind of runtime that takes instructions; never for a plain shell.
    Tell {
        request: Uuid,
        session: Uuid,
        text: String,
    },
    /// Every browser that should exist on this machine, and whether it is
    /// to run. One that is not listed is stopped; what it is signed in to
    /// stays.
    Browsers {
        browsers: Vec<BrowserSpec>,
    },
    /// Remove a browser and everything it is signed in to. The only
    /// message that deletes anything of a browser.
    BrowserPurge {
        browser: Uuid,
    },
    /// Every extension module that should be on this machine. One that
    /// is not listed is no longer asked anything and its files are
    /// removed. Whether a module is taken at all is the machine's own
    /// to say: its configuration names whose packages it runs.
    Extensions {
        extensions: Vec<ExtensionSpec>,
    },
    /// A piece of a module's package.
    ExtensionChunk {
        id: String,
        version: String,
        offset: u64,
        /// base64.
        data: String,
        last: bool,
    },
    /// The package asked for is not there (any more).
    ExtensionUnavailable {
        id: String,
        version: String,
    },
    /// Connect to a running browser, from inside it, and carry what is
    /// sent either way — as a tunnel to a session's port is carried.
    BrowserTunnel {
        tunnel: Uuid,
        browser: Uuid,
        #[serde(default)]
        to: BrowserPort,
    },
    /// Connect to a port of a session, on the machine itself, and carry
    /// what is sent either way. Only a port that is the session's own.
    TunnelOpen {
        tunnel: Uuid,
        session: Uuid,
        port: u16,
    },
    /// What to send into a tunnel, base64.
    TunnelData {
        tunnel: Uuid,
        data: String,
    },
    /// This much of what the tunnel sent has been passed on: send more.
    TunnelAck {
        tunnel: Uuid,
        bytes: u64,
    },
    TunnelClose {
        tunnel: Uuid,
    },
    #[serde(other)]
    Unknown,
}

/// The name [`Down::Kept`] knows a turn's record by.
#[must_use]
pub fn turn_key(turn: Uuid) -> String {
    format!("turn:{turn}")
}

/// The name [`Down::Kept`] knows the answer to a revert by.
#[must_use]
pub fn revert_key(request: Uuid) -> String {
    format!("revert:{request}")
}

/// The name [`Down::Kept`] knows the answer to a branch being sent by.
#[must_use]
pub fn push_key(request: Uuid) -> String {
    format!("push:{request}")
}

/// The name [`Down::Kept`] knows the answer to one run of a delivery by.
#[must_use]
pub fn delivery_key(delivery: Uuid, run: u32) -> String {
    format!("delivery:{delivery}:{run}")
}

impl Up {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a message is always serialisable")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

impl Down {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a message is always serialisable")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn hello() -> Hello {
        Hello {
            protocol: crate::PROTOCOL,
            version: "0.1.0".to_owned(),
            target: "x86_64-linux".to_owned(),
            enroll: None,
            probe: false,
            host: Host::default(),
            limits: Limits {
                observe: true,
                modules: ["inventory".to_owned()].into(),
                updates: UpdateMode::Off,
                sessions: None,
                exec: None,
                browsers: None,
                extensions: None,
            },
            started_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn messages_survive_the_wire() {
        for message in [
            Up::Hello(hello()),
            Up::Heartbeat(Heartbeat {
                seq: 7,
                load: Load::default(),
            }),
            Up::Pong { id: 3 },
            Up::TermOutput {
                term: Uuid::nil(),
                data: "aGk=".to_owned(),
            },
            Up::SessionReport {
                sessions: vec![SessionStatus {
                    state: "idle".to_owned(),
                    port_base: 42000,
                    port_count: 10,
                    ..SessionStatus::default()
                }],
            },
            Up::Bye {
                reason: "stopping".to_owned(),
            },
        ] {
            assert_eq!(Up::decode(&message.encode()).unwrap(), message);
        }
        for message in [
            Down::RefreshInventory,
            Down::Watch {
                files: vec!["/etc/app/app.conf".to_owned()],
            },
            Down::Ack { seq: 9 },
            Down::Sessions {
                sessions: vec![SessionSpec::default()],
            },
            Down::TermOpen {
                term: Uuid::nil(),
                session: Uuid::nil(),
                size: Size { cols: 80, rows: 24 },
                write: true,
            },
            Down::Reject(Reject {
                code: RejectCode::Revoked,
                message: String::new(),
            }),
            Down::Operation {
                ticket: "{}".to_owned(),
                signature: "sig".to_owned(),
            },
            Down::OpCancel {
                id: Uuid::nil(),
                reason: "emergency stop".to_owned(),
            },
            Down::ToolResult {
                call: Uuid::nil(),
                result: json!({ "content": [] }),
                error: None,
            },
            Down::ToolResult {
                call: Uuid::nil(),
                result: Value::Null,
                error: Some(ToolError {
                    code: -32602,
                    message: "no such tool".to_owned(),
                }),
            },
        ] {
            assert_eq!(Down::decode(&message.encode()).unwrap(), message);
        }
        for message in [
            Up::OpStarted { id: Uuid::nil() },
            Up::OpResult {
                id: Uuid::nil(),
                result: Box::new(OpResult {
                    outcome: crate::operation::Outcome::Done,
                    exit_code: Some(0),
                    stdout: "ok\n".to_owned(),
                    ..OpResult::default()
                }),
            },
            Up::LocalHalt {
                halted: true,
                reason: "on call".to_owned(),
            },
            Up::ToolCall {
                call: Uuid::nil(),
                session: Uuid::nil(),
                method: "tools/call".to_owned(),
                params: json!({ "name": "server_exec" }),
            },
            Up::ToolCancel { call: Uuid::nil() },
            Up::Turn {
                record: Box::new(TurnRecord {
                    outcome: "done".to_owned(),
                    steps: vec![crate::turn::Step {
                        kind: "command".to_owned(),
                        target: "make check".to_owned(),
                        exit: Some(0),
                        ..crate::turn::Step::default()
                    }],
                    ..TurnRecord::default()
                }),
            },
            Up::TurnReverted {
                reverted: Reverted::default(),
            },
            Up::Delivered {
                delivered: Box::default(),
            },
            Up::TunnelData {
                tunnel: Uuid::nil(),
                data: "aGk=".to_owned(),
            },
            Up::TunnelAck {
                tunnel: Uuid::nil(),
                bytes: 2,
            },
            Up::TunnelClosed {
                tunnel: Uuid::nil(),
                reason: "nothing listens there".to_owned(),
            },
            Up::BranchPushed {
                request: Uuid::nil(),
                session: Uuid::nil(),
                head: "a".repeat(40),
                dirty: true,
                error: String::new(),
            },
            Up::Browsers {
                browsers: vec![BrowserState {
                    id: Uuid::nil(),
                    state: crate::browser::BrowserRun::Failed,
                    error: "the image is not on this machine".to_owned(),
                    port: 52000,
                }],
            },
            Up::BrowserPurged {
                browser: Uuid::nil(),
                error: String::new(),
            },
        ] {
            assert_eq!(Up::decode(&message.encode()).unwrap(), message);
        }
        for message in [
            Down::Kept {
                key: turn_key(Uuid::nil()),
            },
            Down::TurnRevert {
                revert: Revert::default(),
            },
            Down::Deliver {
                deliver: Box::default(),
            },
            Down::TunnelOpen {
                tunnel: Uuid::nil(),
                session: Uuid::nil(),
                port: 42000,
            },
            Down::TunnelData {
                tunnel: Uuid::nil(),
                data: "aGk=".to_owned(),
            },
            Down::TunnelAck {
                tunnel: Uuid::nil(),
                bytes: 2,
            },
            Down::TunnelClose {
                tunnel: Uuid::nil(),
            },
            Down::BranchPush {
                request: Uuid::nil(),
                session: Uuid::nil(),
            },
            Down::Browsers {
                browsers: vec![BrowserSpec {
                    id: Uuid::nil(),
                    account: "ann".to_owned(),
                    run: true,
                    secret: "s".to_owned(),
                    home: "https://pilottree.example.com/entrances".to_owned(),
                }],
            },
            Down::BrowserPurge {
                browser: Uuid::nil(),
            },
            Down::BrowserTunnel {
                tunnel: Uuid::nil(),
                browser: Uuid::nil(),
                to: BrowserPort::Control,
            },
        ] {
            assert_eq!(Down::decode(&message.encode()).unwrap(), message);
        }
        assert_eq!(
            delivery_key(Uuid::nil(), 3),
            "delivery:00000000-0000-0000-0000-000000000000:3"
        );
        assert_ne!(turn_key(Uuid::nil()), revert_key(Uuid::nil()));
    }

    /// The wire format itself, so that a change to it is a decision and not
    /// an accident of renaming a field.
    #[test]
    fn the_wire_format_is_what_it_was() {
        let wire: Value = serde_json::from_slice(&Up::Hello(hello()).encode()).unwrap();
        assert_eq!(
            wire,
            json!({
                "t": "hello", "protocol": 1, "version": "0.1.0", "target": "x86_64-linux", "probe": false,
                "host": {
                    "hostname": "", "os_name": "", "os_version": "", "kernel": "", "arch": "",
                    "cpus": 0, "boot_id": "", "containerized": false,
                },
                "limits": { "observe": true, "modules": ["inventory"], "updates": "off" },
                "started_at": "1970-01-01T00:00:00Z",
            })
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&Down::RefreshInventory.encode()).unwrap(),
            json!({ "t": "refresh_inventory" })
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&Down::Ack { seq: 4 }.encode()).unwrap(),
            json!({ "t": "ack", "seq": 4 })
        );
        let open = Down::TermOpen {
            term: Uuid::nil(),
            session: Uuid::nil(),
            size: Size { cols: 80, rows: 24 },
            write: false,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&open.encode()).unwrap(),
            json!({
                "t": "term_open",
                "term": "00000000-0000-0000-0000-000000000000",
                "session": "00000000-0000-0000-0000-000000000000",
                "size": { "cols": 80, "rows": 24 },
                "write": false,
            })
        );
    }

    /// An agent older than sessions is not broken by a server that has them.
    #[test]
    fn a_terminal_without_write_only_looks() {
        let open: Down = serde_json::from_value(json!({
            "t": "term_open",
            "term": "00000000-0000-0000-0000-000000000000",
            "session": "00000000-0000-0000-0000-000000000000",
            "size": { "cols": 80, "rows": 24 },
        }))
        .unwrap();
        assert!(matches!(open, Down::TermOpen { write: false, .. }));
    }

    #[test]
    fn what_a_newer_side_adds_is_ignored_by_an_older_one() {
        // A kind this version has never heard of.
        let unknown = br#"{"t":"teleport","to":"mars"}"#;
        assert_eq!(Up::decode(unknown).unwrap(), Up::Unknown);
        assert_eq!(Down::decode(unknown).unwrap(), Down::Unknown);
        // A field it has never heard of, and a missing one it has a default for.
        let heartbeat = br#"{"t":"heartbeat","seq":1,"mood":"fine"}"#;
        assert!(matches!(
            Up::decode(heartbeat).unwrap(),
            Up::Heartbeat(Heartbeat { seq: 1, .. })
        ));
        // A reason for refusing that this version does not know is still a refusal.
        let reject = br#"{"t":"reject","code":"out_of_coffee"}"#;
        assert!(matches!(
            Down::decode(reject).unwrap(),
            Down::Reject(Reject {
                code: RejectCode::Other,
                ..
            })
        ));
        // What is required stays required.
        assert!(Up::decode(br#"{"t":"hello"}"#).is_err());
        assert!(Up::decode(br#"{"seq":1}"#).is_err());
    }

    /// An offer says who signed the program: the server always, a release
    /// when the program is from one. A server from before releases were
    /// signed says nothing of a release, and that reads as "none".
    #[test]
    fn an_offer_may_carry_a_releases_signature_beside_the_servers() {
        let manifest = Manifest::of("1.1.0", "x86_64-linux", b"a program");
        let offer = |release: &str| Down::UpdateOffer {
            manifest: manifest.clone(),
            signature: "the server's".to_owned(),
            release_signature: release.to_owned(),
        };
        let wire: Value = serde_json::from_slice(&offer("the release's").encode()).unwrap();
        assert_eq!(wire["signature"], "the server's");
        assert_eq!(wire["release_signature"], "the release's");
        assert_eq!(
            Down::decode(&offer("the release's").encode()).unwrap(),
            offer("the release's")
        );
        // None is not sent, and none sent is none.
        let wire: Value = serde_json::from_slice(&offer("").encode()).unwrap();
        assert!(wire.get("release_signature").is_none());
        let older =
            json!({ "t": "update_offer", "manifest": manifest, "signature": "the server's" });
        assert_eq!(
            Down::decode(older.to_string().as_bytes()).unwrap(),
            offer("")
        );
    }

    proptest! {
        /// Whatever arrives is a message or an error, never a panic.
        #[test]
        fn garbage_does_not_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = Up::decode(&bytes);
            let _ = Down::decode(&bytes);
        }

        #[test]
        fn json_of_any_shape_does_not_panic(text in "\\{\"t\":\"(hello|heartbeat|inventory|event|welcome|ack|update_offer)\"(,\"[a-z_]{1,12}\":(\"[a-z]{0,8}\"|[0-9]{1,6}|null|true|\\[\\]|\\{\\})){0,6}\\}") {
            let _ = Up::decode(text.as_bytes());
            let _ = Down::decode(text.as_bytes());
        }
    }
}
