//! What happened on the machine, kept on disk until the server has it —
//! so a server that was away is told afterwards.

use std::path::{Path, PathBuf};

use pilottree_proto::message::AgentEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::identity::write_private;

/// More waiting than this and the oldest are dropped: a server gone for
/// good must not fill the disk.
const MAX_WAITING: usize = 2000;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    last_seq: u64,
    events: Vec<AgentEvent>,
}

pub struct Spool {
    path: PathBuf,
    stored: Stored,
}

impl Spool {
    /// Opens the spool in the state directory. A damaged file is set aside
    /// rather than stopping the agent; the numbering then continues from
    /// the server's acknowledgement.
    pub fn open(state: &Path) -> Self {
        let path = state.join("events.json");
        let stored = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                tracing::warn!(%error, "the event spool is damaged and was set aside");
                let _ = std::fs::rename(&path, path.with_extension("damaged"));
                Stored::default()
            }),
            Err(_) => Stored::default(),
        };
        Self { path, stored }
    }

    fn save(&self) {
        let bytes = serde_json::to_vec(&self.stored).expect("events are serialisable");
        if let Err(error) = write_private(&self.path, &bytes) {
            tracing::warn!(%error, "the event spool could not be written");
        }
    }

    /// Records an event. Returns it, to send if a connection is open.
    pub fn push(&mut self, kind: &str, payload: Value, at: OffsetDateTime) -> AgentEvent {
        self.stored.last_seq += 1;
        let event = AgentEvent {
            seq: self.stored.last_seq,
            at,
            kind: kind.to_owned(),
            payload,
        };
        self.stored.events.push(event.clone());
        if self.stored.events.len() > MAX_WAITING {
            let excess = self.stored.events.len() - MAX_WAITING;
            self.stored.events.drain(..excess);
        }
        self.save();
        event
    }

    /// The server has kept everything up to `seq`.
    pub fn acknowledge(&mut self, seq: u64) {
        let before = self.stored.events.len();
        self.stored.events.retain(|event| event.seq > seq);
        // A server restored from a backup may know less than this agent
        // remembers sending; one that knows more means the spool was lost.
        if seq > self.stored.last_seq {
            self.stored.last_seq = seq;
        }
        if self.stored.events.len() != before {
            self.save();
        }
    }

    /// What the server has not acknowledged, oldest first.
    #[must_use]
    pub fn waiting(&self) -> &[AgentEvent] {
        &self.stored.events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pt-agent-spool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn events_wait_across_restarts_until_acknowledged() {
        let state = scratch();
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut spool = Spool::open(&state);
        assert_eq!(spool.push("started", json!({}), now).seq, 1);
        assert_eq!(
            spool
                .push("connection_lost", json!({ "seconds": 90 }), now)
                .seq,
            2
        );
        drop(spool);

        let mut spool = Spool::open(&state);
        assert_eq!(
            spool.waiting().iter().map(|e| e.seq).collect::<Vec<_>>(),
            [1, 2]
        );
        spool.acknowledge(1);
        assert_eq!(
            spool.waiting().iter().map(|e| e.seq).collect::<Vec<_>>(),
            [2]
        );
        // Acknowledging again, or something older, changes nothing.
        spool.acknowledge(1);
        spool.acknowledge(0);
        assert_eq!(spool.waiting().len(), 1);
        drop(spool);

        let mut spool = Spool::open(&state);
        assert_eq!(spool.waiting().len(), 1);
        spool.acknowledge(2);
        assert!(spool.waiting().is_empty());
        // Numbers are never used twice.
        assert_eq!(spool.push("started", json!({}), now).seq, 3);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn a_lost_spool_continues_after_what_the_server_has() {
        let state = scratch();
        let mut spool = Spool::open(&state);
        spool.acknowledge(41);
        assert_eq!(
            spool
                .push("started", json!({}), OffsetDateTime::UNIX_EPOCH)
                .seq,
            42
        );
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn a_server_gone_for_good_does_not_fill_the_disk() {
        let state = scratch();
        let mut spool = Spool::open(&state);
        // As if a full spool's worth had been pushed already.
        let now = OffsetDateTime::UNIX_EPOCH;
        spool.stored.last_seq = MAX_WAITING as u64;
        spool.stored.events = (1..=MAX_WAITING as u64)
            .map(|seq| AgentEvent {
                seq,
                at: now,
                kind: "started".to_owned(),
                payload: json!({}),
            })
            .collect();
        for _ in 0..50 {
            spool.push("started", json!({}), now);
        }
        assert_eq!(spool.waiting().len(), MAX_WAITING);
        assert_eq!(spool.waiting()[0].seq, 51);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn a_damaged_spool_does_not_stop_the_agent() {
        let state = scratch();
        std::fs::write(state.join("events.json"), b"{ not json").unwrap();
        let mut spool = Spool::open(&state);
        assert!(spool.waiting().is_empty());
        assert_eq!(
            spool
                .push("started", json!({}), OffsetDateTime::UNIX_EPOCH)
                .seq,
            1
        );
        assert!(state.join("events.damaged").exists());
        std::fs::remove_dir_all(state).unwrap();
    }
}
