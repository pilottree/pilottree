//! The server's side of its agents: which are connected now, the programs
//! it can offer them, and the events and reports they send.

pub mod connection;
pub mod rollout;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use pilottree_proto::inventory::Load;
use pilottree_proto::message::Down;
use pilottree_proto::update::{self, Manifest};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use uuid::Uuid;

/// What the server does on its own, every few seconds: move a roll-out on
/// and notice agents that have been away too long.
pub async fn background(state: crate::state::AppState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tick.tick().await;
        if let Err(error) = rollout::drive(&state).await {
            tracing::error!(error = %error.message, "the agent roll-out could not be moved on");
        }
        if let Err(error) = rollout::sweep_offline(&state).await {
            tracing::error!(error = %error.message, "agents that are away could not be looked for");
        }
    }
}

/// An agent connected right now.
pub struct Live {
    /// Tells this connection apart from one that replaced it.
    pub connection: Uuid,
    pub sender: mpsc::Sender<Down>,
    pub connected_at: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub load: Load,
    pub version: String,
}

/// What the console is shown of a live agent.
#[derive(Clone, Debug)]
pub struct LiveView {
    pub connected_at: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub load: Load,
    pub version: String,
}

/// The agents connected to this server process.
#[derive(Default)]
pub struct Hub {
    live: Mutex<HashMap<Uuid, Live>>,
}

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Live>> {
        // Nothing done under the lock can panic half-way through a change.
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes a connection the agent's current one. An earlier one loses its
    /// sender, which is how it learns it has been replaced.
    pub fn register(&self, agent: Uuid, live: Live) {
        self.lock().insert(agent, live);
    }

    /// Forgets a connection, unless another has taken its place meanwhile.
    /// Returns whether the agent is now offline.
    pub fn unregister(&self, agent: Uuid, connection: Uuid) -> bool {
        let mut live = self.lock();
        if live
            .get(&agent)
            .is_some_and(|current| current.connection == connection)
        {
            live.remove(&agent);
            true
        } else {
            false
        }
    }

    pub fn beat(&self, agent: Uuid, connection: Uuid, load: Load, now: OffsetDateTime) {
        if let Some(current) = self.lock().get_mut(&agent)
            && current.connection == connection
        {
            current.last_seen = now;
            current.load = load;
        }
    }

    #[must_use]
    pub fn get(&self, agent: Uuid) -> Option<LiveView> {
        self.lock().get(&agent).map(|live| LiveView {
            connected_at: live.connected_at,
            last_seen: live.last_seen,
            load: live.load.clone(),
            version: live.version.clone(),
        })
    }

    #[must_use]
    pub fn is_online(&self, agent: Uuid) -> bool {
        self.lock().contains_key(&agent)
    }

    /// Hands a message to the agent's connection. `false` when it has none
    /// or is too far behind to take more.
    pub fn send(&self, agent: Uuid, message: Down) -> bool {
        self.lock()
            .get(&agent)
            .is_some_and(|live| live.sender.try_send(message).is_ok())
    }

    /// Drops the agent's connection, if it has one.
    pub fn disconnect(&self, agent: Uuid) {
        self.lock().remove(&agent);
    }
}

/// An agent program the server can offer, with its signed description.
#[derive(Clone)]
pub struct Program {
    pub manifest: Manifest,
    pub signature: String,
    pub bytes: Arc<Vec<u8>>,
}

/// The agent programs this server holds, by what they run on.
#[derive(Clone, Default)]
pub struct Programs {
    by_target: HashMap<String, Program>,
}

impl Programs {
    /// Reads `<dir>/<target>/pt-agent` and the `version` file beside it, and
    /// signs what it finds. A directory that is not there means no programs.
    #[must_use]
    pub fn load(dir: Option<&Path>, signing_key: &[u8; 32]) -> Self {
        let mut programs = Self::default();
        let Some(entries) = dir.and_then(|dir| std::fs::read_dir(dir).ok()) else {
            return programs;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(target) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let (Ok(bytes), Ok(version)) = (
                std::fs::read(path.join("pt-agent")),
                std::fs::read_to_string(path.join("version")),
            ) else {
                continue;
            };
            programs.add(target, version.trim(), bytes, signing_key);
            tracing::info!(
                target,
                version = version.trim(),
                "an agent program is available"
            );
        }
        programs
    }

    pub fn add(&mut self, target: &str, version: &str, bytes: Vec<u8>, signing_key: &[u8; 32]) {
        let manifest = Manifest::of(version, target, &bytes);
        let signature = update::sign(signing_key, &manifest);
        self.by_target.insert(
            target.to_owned(),
            Program {
                manifest,
                signature,
                bytes: Arc::new(bytes),
            },
        );
    }

    #[must_use]
    pub fn get(&self, target: &str) -> Option<&Program> {
        self.by_target.get(target)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Program> {
        let mut programs: Vec<&Program> = self.by_target.values().collect();
        programs.sort_by(|a, b| a.manifest.target.cmp(&b.manifest.target));
        programs.into_iter()
    }

    /// Whether the server holds a newer program than `version` for `target`.
    #[must_use]
    pub fn newer_than(&self, target: Option<&str>, version: Option<&str>) -> Option<&Program> {
        let program = self.get(target?)?;
        update::is_newer(&program.manifest.version, version?).then_some(program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(connection: Uuid) -> (Live, mpsc::Receiver<Down>) {
        let (sender, receiver) = mpsc::channel(4);
        let now = OffsetDateTime::UNIX_EPOCH;
        let live = Live {
            connection,
            sender,
            connected_at: now,
            last_seen: now,
            load: Load::default(),
            version: "1.0.0".to_owned(),
        };
        (live, receiver)
    }

    #[test]
    fn a_newer_connection_replaces_the_older_and_is_not_undone_by_it() {
        let hub = Hub::default();
        let agent = Uuid::new_v4();
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let (old, mut old_receiver) = live(first);
        hub.register(agent, old);
        assert!(hub.send(agent, Down::RefreshInventory));
        assert_eq!(old_receiver.try_recv().ok(), Some(Down::RefreshInventory));

        let (new, mut new_receiver) = live(second);
        hub.register(agent, new);
        // The old connection sees its sender gone ...
        assert!(matches!(
            old_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        // ... and its leaving does not take the agent offline.
        assert!(!hub.unregister(agent, first));
        assert!(hub.is_online(agent));
        assert!(hub.send(agent, Down::Ping { id: 1 }));
        assert_eq!(new_receiver.try_recv().ok(), Some(Down::Ping { id: 1 }));
        assert!(hub.unregister(agent, second));
        assert!(!hub.is_online(agent));
        assert!(!hub.send(agent, Down::RefreshInventory));
    }

    #[test]
    fn programs_are_signed_as_they_are_loaded() {
        let dir = std::env::temp_dir().join(format!("pt-programs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("x86_64-linux")).unwrap();
        std::fs::write(dir.join("x86_64-linux/pt-agent"), b"a program").unwrap();
        std::fs::write(dir.join("x86_64-linux/version"), "1.2.0\n").unwrap();
        // Not a program: no version beside it.
        std::fs::create_dir_all(dir.join("mips-linux")).unwrap();
        std::fs::write(dir.join("mips-linux/pt-agent"), b"another").unwrap();

        let key = [3u8; 32];
        let programs = Programs::load(Some(&dir), &key);
        assert_eq!(programs.iter().count(), 1);
        let program = programs.get("x86_64-linux").unwrap();
        assert_eq!(program.manifest.version, "1.2.0");
        assert!(update::verify(
            &update::public_key(&key),
            &program.manifest,
            &program.signature
        ));
        assert!(
            programs
                .newer_than(Some("x86_64-linux"), Some("1.1.9"))
                .is_some()
        );
        assert!(
            programs
                .newer_than(Some("x86_64-linux"), Some("1.2.0"))
                .is_none()
        );
        assert!(
            programs
                .newer_than(Some("aarch64-linux"), Some("1.0.0"))
                .is_none()
        );
        assert!(programs.newer_than(None, None).is_none());
        assert_eq!(Programs::load(None, &key).iter().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
