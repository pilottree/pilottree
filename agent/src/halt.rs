//! The emergency stop of this machine: a file. While it is there no AI
//! acts here — no operation asked for by an AI is done, and no AI in a
//! session uses a tool — whatever the server says, and whether or not the
//! server can be reached.
//!
//! `pt-agent halt` makes the file and `pt-agent resume` removes it. Every
//! decision reads it again, so it takes effect at once and needs no
//! running agent to be told.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// What the file says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stop {
    pub reason: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub at: Option<OffsetDateTime>,
}

/// Where the stop of a machine is kept.
#[derive(Clone, Debug)]
pub struct Halt {
    path: PathBuf,
}

impl Halt {
    #[must_use]
    pub fn new(state: &Path) -> Self {
        Self {
            path: state.join("halt.json"),
        }
    }

    /// The stop in force, if there is one. A file that is there and cannot
    /// be read is a stop all the same: when in doubt, stopped.
    #[must_use]
    pub fn read(&self) -> Option<Stop> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes).unwrap_or_default()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => Some(Stop::default()),
        }
    }

    #[must_use]
    pub fn is_set(&self) -> bool {
        self.read().is_some()
    }

    pub fn set(&self, reason: &str, now: OffsetDateTime) -> std::io::Result<()> {
        let stop = Stop {
            reason: reason.chars().take(500).collect(),
            at: Some(now),
        };
        let bytes = serde_json::to_vec(&stop).expect("always serialisable");
        // Readable by the agent whoever made it: root stops a machine too.
        std::fs::write(&self.path, bytes)
    }

    /// Returns whether there was a stop to lift.
    pub fn lift(&self) -> std::io::Result<bool> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_is_a_file_that_is_there_or_not() {
        let dir = std::env::temp_dir().join(format!("pt-halt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let halt = Halt::new(&dir);
        assert_eq!(halt.read(), None);
        assert!(!halt.lift().unwrap());

        halt.set("the deploy went wrong", OffsetDateTime::UNIX_EPOCH)
            .unwrap();
        let stop = halt.read().unwrap();
        assert_eq!(stop.reason, "the deploy went wrong");
        assert_eq!(stop.at, Some(OffsetDateTime::UNIX_EPOCH));
        // Another process sees it: nothing is kept in memory.
        assert!(Halt::new(&dir).is_set());

        // A file that makes no sense is still a stop.
        std::fs::write(dir.join("halt.json"), b"\x00\x01 not json").unwrap();
        assert_eq!(halt.read(), Some(Stop::default()));

        assert!(halt.lift().unwrap());
        assert!(!halt.is_set());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
