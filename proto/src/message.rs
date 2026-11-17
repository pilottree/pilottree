//! The messages. Each is a JSON object whose `t` names its kind. A kind or
//! a field one side does not know is ignored, so either can be added without
//! a new protocol number.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::inventory::{Host, Inventory, Load};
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
    /// The modules switched on: `inventory`, and later `exec`, `logs`, …
    pub modules: BTreeSet<String>,
    pub updates: UpdateMode,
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
    /// A newer program is available; fetch it if the machine allows.
    UpdateOffer {
        manifest: Manifest,
        /// Over [`Manifest::signed_bytes`], base64url.
        signature: String,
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
    #[serde(other)]
    Unknown,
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
            Up::Bye {
                reason: "stopping".to_owned(),
            },
        ] {
            assert_eq!(Up::decode(&message.encode()).unwrap(), message);
        }
        for message in [
            Down::RefreshInventory,
            Down::Ack { seq: 9 },
            Down::Reject(Reject {
                code: RejectCode::Revoked,
                message: String::new(),
            }),
        ] {
            assert_eq!(Down::decode(&message.encode()).unwrap(), message);
        }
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
