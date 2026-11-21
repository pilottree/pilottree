//! The server's side of its agents: which are connected now, the programs
//! it can offer them, and the events and reports they send.

pub mod connection;
pub mod rollout;

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pilottree_proto::inventory::Load;
use pilottree_proto::message::Down;
use pilottree_proto::update::{self, Manifest};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// How much of a terminal's output may wait for a slow browser before the
/// terminal is closed. An agent that keeps to the protocol never comes
/// near it: it waits for acknowledgements long before.
const TERM_BACKLOG: usize = 8 * 1024 * 1024;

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

/// What a terminal on a machine sends to whoever has it open.
#[derive(Debug, PartialEq, Eq)]
pub enum TermEvent {
    Output(Vec<u8>),
    Closed(String),
}

/// A terminal open in someone's browser: which agent it is on, and where
/// what it shows goes.
struct Route {
    agent: Uuid,
    sender: mpsc::UnboundedSender<TermEvent>,
    /// Bytes handed over and not yet written to the browser.
    backlog: Arc<AtomicUsize>,
}

/// The receiving end of a terminal, held by the browser's connection.
pub struct TermStream {
    pub events: mpsc::UnboundedReceiver<TermEvent>,
    backlog: Arc<AtomicUsize>,
}

impl TermStream {
    /// Notes that this much has been written to the browser.
    pub fn written(&self, bytes: usize) {
        self.backlog.fetch_sub(
            bytes.min(self.backlog.load(Ordering::Relaxed)),
            Ordering::Relaxed,
        );
    }
}

type Reveal = oneshot::Sender<Result<String, String>>;

/// What comes back through a tunnel to a session's port.
#[derive(Debug)]
pub enum TunnelEvent {
    Data(Vec<u8>),
    /// The machine has written this much of what was sent into it.
    Written(u64),
    /// It is gone; with why, when it could not be opened.
    Closed(String),
}

/// A tunnel open through an agent, and where what comes back goes.
struct TunnelRoute {
    agent: Uuid,
    sender: mpsc::UnboundedSender<TunnelEvent>,
}

/// The agents connected to this server process.
#[derive(Default)]
pub struct Hub {
    live: Mutex<HashMap<Uuid, Live>>,
    terms: Mutex<HashMap<Uuid, Route>>,
    /// Secrets asked of an agent, waiting for its answer.
    reveals: Mutex<HashMap<Uuid, (Uuid, Reveal)>>,
    tunnels: Mutex<HashMap<Uuid, TunnelRoute>>,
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

    /// The way to the agent's connection, for a message that must wait its
    /// turn rather than be dropped.
    #[must_use]
    pub fn sender(&self, agent: Uuid) -> Option<mpsc::Sender<Down>> {
        self.lock().get(&agent).map(|live| live.sender.clone())
    }

    fn routes(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Route>> {
        self.terms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a terminal about to be opened on an agent.
    pub fn open_term(&self, term: Uuid, agent: Uuid) -> TermStream {
        let (sender, events) = mpsc::unbounded_channel();
        let backlog = Arc::new(AtomicUsize::new(0));
        let route = Route {
            agent,
            sender,
            backlog: Arc::clone(&backlog),
        };
        self.routes().insert(term, route);
        TermStream { events, backlog }
    }

    /// Passes on what a terminal shows. `false` when the terminal is not
    /// this agent's, is gone, or is too far behind: the agent is told to
    /// close it.
    pub fn term_output(&self, agent: Uuid, term: Uuid, bytes: Vec<u8>) -> bool {
        let mut routes = self.routes();
        let Some(route) = routes.get(&term).filter(|route| route.agent == agent) else {
            return false;
        };
        let waiting = route.backlog.fetch_add(bytes.len(), Ordering::Relaxed) + bytes.len();
        if waiting > TERM_BACKLOG || route.sender.send(TermEvent::Output(bytes)).is_err() {
            if let Some(route) = routes.remove(&term) {
                let _ = route
                    .sender
                    .send(TermEvent::Closed("too far behind".to_owned()));
            }
            return false;
        }
        true
    }

    /// The agent says a terminal has ended.
    pub fn term_closed(&self, agent: Uuid, term: Uuid, reason: String) {
        let mut routes = self.routes();
        if routes.get(&term).is_some_and(|route| route.agent == agent)
            && let Some(route) = routes.remove(&term)
        {
            let _ = route.sender.send(TermEvent::Closed(reason));
        }
    }

    /// The browser's side has gone.
    pub fn forget_term(&self, term: Uuid) {
        self.routes().remove(&term);
    }

    fn tunnel_routes(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, TunnelRoute>> {
        self.tunnels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a tunnel about to be opened through an agent. What the
    /// machine sends ahead is bounded by the machine: it sends no more
    /// than a window beyond what it has been told was passed on.
    pub fn open_tunnel(&self, tunnel: Uuid, agent: Uuid) -> mpsc::UnboundedReceiver<TunnelEvent> {
        let (sender, events) = mpsc::unbounded_channel();
        self.tunnel_routes()
            .insert(tunnel, TunnelRoute { agent, sender });
        events
    }

    /// Passes on what came through a tunnel. `false` when the tunnel is
    /// not this agent's or nobody listens any more: the agent is told to
    /// close it.
    pub fn tunnel_event(&self, agent: Uuid, tunnel: Uuid, event: TunnelEvent) -> bool {
        let mut routes = self.tunnel_routes();
        let Some(route) = routes.get(&tunnel).filter(|route| route.agent == agent) else {
            return false;
        };
        let closing = matches!(event, TunnelEvent::Closed(_));
        let passed = route.sender.send(event).is_ok();
        if closing || !passed {
            routes.remove(&tunnel);
        }
        passed
    }

    /// The near side of a tunnel has gone.
    pub fn forget_tunnel(&self, tunnel: Uuid) {
        self.tunnel_routes().remove(&tunnel);
    }

    /// An agent's connection ended: so did every terminal through it, and
    /// nothing it was asked will be answered.
    pub fn agent_gone(&self, agent: Uuid) {
        self.tunnel_routes().retain(|_, route| {
            if route.agent == agent {
                let _ = route.sender.send(TunnelEvent::Closed(
                    "the machine's agent disconnected".to_owned(),
                ));
                false
            } else {
                true
            }
        });
        self.routes().retain(|_, route| {
            if route.agent == agent {
                let _ = route.sender.send(TermEvent::Closed(
                    "the machine's agent disconnected".to_owned(),
                ));
                false
            } else {
                true
            }
        });
        let mut reveals = self
            .reveals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let asked: Vec<Uuid> = reveals
            .iter()
            .filter(|(_, (of, _))| *of == agent)
            .map(|(request, _)| *request)
            .collect();
        for request in asked {
            if let Some((_, answer)) = reveals.remove(&request) {
                let _ = answer.send(Err("the machine's agent disconnected".to_owned()));
            }
        }
    }

    /// Expects an agent's answer about a secret.
    pub fn expect_reveal(
        &self,
        request: Uuid,
        agent: Uuid,
    ) -> oneshot::Receiver<Result<String, String>> {
        let (sender, receiver) = oneshot::channel();
        self.reveals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(request, (agent, sender));
        receiver
    }

    /// An agent's answer about a secret. Only the agent that was asked is
    /// listened to.
    pub fn revealed(&self, agent: Uuid, request: Uuid, result: Result<String, String>) {
        let mut reveals = self
            .reveals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if reveals.get(&request).is_some_and(|(of, _)| *of == agent)
            && let Some((_, answer)) = reveals.remove(&request)
        {
            let _ = answer.send(result);
        }
    }

    /// Nobody waits for this answer any more.
    pub fn forget_reveal(&self, request: Uuid) {
        self.reveals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&request);
    }
}

/// An agent program the server can offer, with its signed description.
#[derive(Clone)]
pub struct Program {
    pub manifest: Manifest,
    /// This server's own.
    pub signature: String,
    /// The one the program came with, when it is from a release: an agent
    /// from a release takes this one, and not the server's, unless its
    /// machine says otherwise. Empty when there is none.
    pub release_signature: String,
    pub bytes: Arc<Vec<u8>>,
}

/// The agent programs this server holds, by what they run on.
#[derive(Clone, Default)]
pub struct Programs {
    by_target: HashMap<String, Program>,
}

impl Programs {
    /// Reads `<dir>/<target>/pt-agent` and the `version` file beside it, and
    /// signs what it finds; a `signature` file beside them is the release's
    /// own over the same program, and is passed on as it is — the server
    /// cannot tell whether a machine will take it, only the machine can.
    /// A directory that is not there means no programs.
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
            let release_signature = std::fs::read_to_string(path.join("signature"))
                .map(|text| text.trim().to_owned())
                .unwrap_or_default();
            tracing::info!(
                target,
                version = version.trim(),
                from_a_release = !release_signature.is_empty(),
                "an agent program is available"
            );
            programs.add(target, version.trim(), bytes, signing_key);
            if let Some(program) = programs.by_target.get_mut(target) {
                program.release_signature = release_signature;
            }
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
                release_signature: String::new(),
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
    fn a_terminal_takes_output_from_its_own_agent_only() {
        let hub = Hub::default();
        let (agent, other, term) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut stream = hub.open_term(term, agent);
        assert!(hub.term_output(agent, term, b"hello".to_vec()));
        assert_eq!(
            stream.events.try_recv().ok(),
            Some(TermEvent::Output(b"hello".to_vec()))
        );
        // Another agent cannot write to it, nor close it.
        assert!(!hub.term_output(other, term, b"injected".to_vec()));
        hub.term_closed(other, term, "not yours".to_owned());
        assert!(stream.events.try_recv().is_err());
        // A terminal nobody opened takes nothing.
        assert!(!hub.term_output(agent, Uuid::new_v4(), b"x".to_vec()));

        // Its agent going away closes it.
        hub.agent_gone(other);
        assert!(stream.events.try_recv().is_err());
        hub.agent_gone(agent);
        assert!(matches!(stream.events.try_recv(), Ok(TermEvent::Closed(_))));
        assert!(!hub.term_output(agent, term, b"late".to_vec()));
    }

    #[test]
    fn a_terminal_nobody_reads_is_closed_rather_than_filling_memory() {
        let hub = Hub::default();
        let (agent, term) = (Uuid::new_v4(), Uuid::new_v4());
        let mut stream = hub.open_term(term, agent);
        let chunk = vec![0u8; 1024 * 1024];
        let mut taken = 0;
        while hub.term_output(agent, term, chunk.clone()) {
            taken += 1;
            assert!(taken <= 8, "it never stopped taking");
        }
        assert_eq!(taken, 8);
        // What was written to the browser makes room again, on a new terminal.
        let mut last = None;
        while let Ok(event) = stream.events.try_recv() {
            last = Some(event);
        }
        assert!(matches!(last, Some(TermEvent::Closed(_))));
        let stream = hub.open_term(term, agent);
        assert!(hub.term_output(agent, term, chunk.clone()));
        stream.written(chunk.len());
        for _ in 0..8 {
            assert!(hub.term_output(agent, term, chunk.clone()));
            stream.written(chunk.len());
        }
    }

    #[tokio::test]
    async fn a_secret_is_only_heard_from_the_agent_that_was_asked() {
        let hub = Hub::default();
        let (agent, other, request) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut answer = hub.expect_reveal(request, agent);
        hub.revealed(other, request, Ok("from someone else".to_owned()));
        assert!(answer.try_recv().is_err());
        hub.revealed(agent, request, Ok("the value".to_owned()));
        assert_eq!(answer.await.unwrap(), Ok("the value".to_owned()));
        // The agent leaving answers what it was still asked.
        let answer = hub.expect_reveal(request, agent);
        hub.agent_gone(agent);
        assert!(answer.await.unwrap().is_err());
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
        // It came with no signature of a release's.
        assert_eq!(program.release_signature, "");
        // One that did is handed on with it, as it came.
        let release = [4u8; 32];
        let signed = update::sign(&release, &program.manifest);
        std::fs::write(dir.join("x86_64-linux/signature"), format!("{signed}\n")).unwrap();
        let programs = Programs::load(Some(&dir), &key);
        let program = programs.get("x86_64-linux").unwrap();
        assert_eq!(program.release_signature, signed);
        assert!(update::verify(
            &update::public_key(&release),
            &program.manifest,
            &program.release_signature
        ));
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
