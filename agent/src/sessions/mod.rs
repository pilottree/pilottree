//! The sessions on this machine: each a `tmux` server of its own, running
//! an AI runtime in a working directory of its own, as the Linux user of
//! the account it belongs to.
//!
//! The server says which sessions should exist; this keeps a copy of that
//! list on disk and makes the machine agree with it — at once when the
//! list changes, every few seconds after, and when the agent starts, with
//! or without the server. So sessions come back after a restart of the
//! machine even while the server cannot be reached.
//!
//! A session that is no longer listed is stopped and nothing of it is
//! deleted. Only [`Command::Purge`] removes files.

pub mod database;
mod delivery;
pub mod launch;
pub mod mask;
pub mod runtime;
pub mod tunnel;
pub mod turns;
pub mod workspace;

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use pilottree_proto::message::{ToolError, Up};
use pilottree_proto::operation::Gate;
use pilottree_proto::session::{Desired, SecretRef, SessionSpec, SessionStatus, Size};
use pilottree_proto::turn::{CATEGORIES, Deliver, Revert};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::config::{Config, Isolation, Paths, Sessions, Sops};
use crate::exec::{self, Cmd, Unit, UserInfo};
use crate::halt::Halt;
use crate::helper::Runner;
use crate::identity::{Identity, write_private};
use crate::pty::TermIn;
use crate::secrets;

use launch::{
    CallReply, ENV_HOOK_SOCKET, ENV_HOOK_TOKEN, ENV_SESSION, GateReply, LAUNCH_FILE, Launch,
    Report, ToolCall,
};
use mask::Masker;
use runtime::ToolClass;

/// How often the machine is compared with the list.
const SWEEP: Duration = Duration::from_secs(10);
/// Every this many sweeps, what a working directory holds is looked at.
const INSPECT_EVERY: u32 = 30;
/// How much of a terminal's output may be on its way to the browser.
const WINDOW: u64 = 512 * 1024;
/// How long the end of a terminal's output is kept back in case it is the
/// start of a secret.
const HOLD: Duration = Duration::from_millis(150);
/// The most terminals open at once on one machine.
const MAX_TERMINALS: usize = 64;
/// The longest thing a session says to the agent in one line: a call of a
/// tool that writes a file carries the file.
const MAX_SAID: u64 = 4 * 1024 * 1024;
/// How long the answer to a tool call is waited for. The server answers
/// "still waiting for approval" long before.
const CALL_WAIT: Duration = Duration::from_secs(30 * 60);
/// The most tool calls waiting for the server at once.
const MAX_CALLS: usize = 256;

/// The tool by which a session's AI says what a turn is for.
pub const DESCRIBE_TOOL: &str = "turn_describe";

/// The tool as a runtime is told of it, beside those the server lists.
fn describe_tool() -> serde_json::Value {
    serde_json::json!({
        "name": DESCRIBE_TOOL,
        "title": "Say what this turn is for",
        "description": "Records, for the people who will read the history of this work, what the current turn of \
    this conversation was for. Call it once, before you finish a turn in which you did something.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": { "type": "string", "description": "One line: what was done and why." },
                "category": { "type": "string", "enum": CATEGORIES },
            },
            "required": ["title", "category"],
        },
    })
}

/// What the connection to the server hands to the sessions.
#[derive(Debug)]
pub enum Command {
    /// Every session that should exist here.
    Sessions(Vec<SessionSpec>),
    Purge(Box<SessionSpec>),
    UserLock(String),
    TermOpen {
        term: Uuid,
        session: Uuid,
        size: Size,
        write: bool,
    },
    TermInput {
        term: Uuid,
        data: Vec<u8>,
    },
    TermResize {
        term: Uuid,
        size: Size,
    },
    TermClose {
        term: Uuid,
    },
    TermAck {
        term: Uuid,
        bytes: u64,
    },
    Reveal {
        request: Uuid,
        secret: SecretRef,
    },
    /// The server's answer to a session's call of one of PilotTree's tools.
    ToolResult {
        call: Uuid,
        result: serde_json::Value,
        error: Option<ToolError>,
    },
    /// The server has what this machine kept sending it.
    Kept(String),
    TurnRevert(Revert),
    Deliver(Box<Deliver>),
    BranchPush {
        request: Uuid,
        session: Uuid,
    },
    /// Type an instruction into a session's runtime.
    Tell {
        request: Uuid,
        session: Uuid,
        text: String,
    },
    TunnelOpen {
        tunnel: Uuid,
        session: Uuid,
        port: u16,
    },
    TunnelData {
        tunnel: Uuid,
        data: Vec<u8>,
    },
    TunnelAck {
        tunnel: Uuid,
        bytes: u64,
    },
    TunnelClose {
        tunnel: Uuid,
    },
    /// The server can be reached: say how everything is.
    Connected,
    /// It cannot: nobody is looking at a terminal any more.
    Disconnected,
}

/// The two ends the agent's connection holds.
pub struct Handle {
    pub commands: mpsc::Sender<Command>,
    pub outbound: mpsc::Receiver<Up>,
}

/// One session, as kept on disk between restarts. Nothing secret is in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    spec: SessionSpec,
    port_base: u16,
    user: Option<UserInfo>,
    /// The attempt during which the session's runtime ended by itself: it
    /// is not started again until the server counts a new one.
    settled: Option<u32>,
    /// How many turns its conversation has had.
    turns: u32,
    /// What its runtime last said it was doing. A session goes on while
    /// the agent is started again, and says nothing until something
    /// happens in it: without this, one that waits for input would look
    /// busy for as long as nobody types.
    said: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Book {
    sessions: BTreeMap<Uuid, Entry>,
}

/// What is known of a session while the agent runs.
#[derive(Clone, Debug, Default)]
struct Live {
    alive: bool,
    starting: bool,
    /// What the runtime last said it was doing.
    reported: Option<String>,
    failed: Option<String>,
    /// How often starting it has failed in a row, and when to try again.
    failures: u32,
    retry_at: Option<tokio::time::Instant>,
    /// The attempt that failed: a new one is tried at once.
    failed_attempt: u32,
    /// Something that is not right but did not stop the session.
    note: String,
    activity_at: Option<OffsetDateTime>,
    inspection: workspace::Inspection,
    limited: bool,
    /// The values its terminals must not show.
    masks: Vec<String>,
    /// Whether `masks` is known. Not from the moment the agent starts —
    /// a session goes on while the agent is started again, and its secrets
    /// were only in the agent's memory — until they have been read again:
    /// nothing of the session is shown or recorded before.
    masked: bool,
    sweeps: u32,
    /// What its runtime shows its person for signing in, while it waits
    /// for that; and whether its screen is being read for it.
    sign_in: Option<pilottree_proto::session::SignIn>,
    reading_sign_in: bool,
}

/// How long what shows or records a session's words waits to be told what
/// they must be cleared of.
const MASKS_WAIT: Duration = Duration::from_secs(30);
/// How often the screen of a session that waits for its person to sign in
/// is read for the page they are to open.
const SIGN_IN_LOOK: Duration = Duration::from_secs(2);
/// The tmux buffer an instruction is pasted from; it is deleted as it is.
const TOLD_BUFFER: &str = "pt-told";
/// How long after an instruction was pasted the key that sends it is pressed.
const TOLD_PAUSE: Duration = Duration::from_millis(300);

/// The values a session's words are cleared of, once they are known.
async fn known_masks(live: &Mutex<HashMap<Uuid, Live>>, session: Uuid) -> Option<Vec<String>> {
    let give_up = tokio::time::Instant::now() + MASKS_WAIT;
    loop {
        let known = locked(live)
            .get(&session)
            .filter(|live| live.masked)
            .map(|live| live.masks.clone());
        if known.is_some() || tokio::time::Instant::now() >= give_up {
            return known;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Held by whoever is working on something only one may work on at a time.
type Turn = Arc<tokio::sync::Mutex<()>>;

enum TermCmd {
    In(TermIn),
    Ack(u64),
    Close,
}

struct TermHandle {
    session: Uuid,
    commands: mpsc::Sender<TermCmd>,
}

struct Inner {
    config: Sessions,
    sops: Sops,
    exe: PathBuf,
    book_path: PathBuf,
    runner: Runner,
    /// From the agent's own key: what local secrets are derived from.
    key: [u8; 32],
    out: mpsc::Sender<Up>,
    book: Mutex<Book>,
    live: Mutex<HashMap<Uuid, Live>>,
    terms: Mutex<HashMap<Uuid, TermHandle>>,
    busy: Mutex<HashMap<Uuid, Turn>>,
    /// One at a time on a person's copy of a repository.
    repositories: Mutex<HashMap<(String, Uuid), Turn>>,
    last_report: Mutex<Option<Vec<SessionStatus>>>,
    connected: AtomicBool,
    /// The machine's own emergency stop.
    halt: Halt,
    /// Whether it was set when last looked at, to notice the moment it is.
    was_halted: AtomicBool,
    /// Calls of PilotTree's tools the server has yet to answer.
    calls: Mutex<HashMap<Uuid, oneshot::Sender<CallReply>>>,
    /// What each session's conversation is doing, turn by turn.
    turns: turns::Recorder,
    /// Connections to sessions' own ports, for looking at what they serve.
    tunnels: Mutex<HashMap<Uuid, mpsc::Sender<tunnel::TunnelCmd>>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing done under these locks can panic half-way through a change.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The name of a session's `tmux` server, socket and session.
#[must_use]
pub fn tmux_name(id: Uuid) -> String {
    format!("pt-{}", id.simple())
}

fn unit_name(id: Uuid) -> String {
    format!("pt-session-{}", id.simple())
}

/// What a session's runtime must send with a report for it to count.
#[must_use]
pub fn hook_token(key: &[u8; 32], id: Uuid) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length is a key");
    mac.update(b"pilottree session hook 1\n");
    mac.update(id.as_bytes());
    data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes()[..16])
}

/// The first free block of ports, or none.
fn free_ports(range: (u16, u16), each: u16, taken: &[u16]) -> Option<u16> {
    let (first, last) = range;
    let mut base = first;
    loop {
        let end = base.checked_add(each - 1)?;
        if end > last {
            return None;
        }
        if !taken.contains(&base) {
            return Some(base);
        }
        base = base.checked_add(each)?;
    }
}

fn quoted(path: &Path) -> Result<String, String> {
    let text = path.to_string_lossy();
    if text.contains('\'') {
        return Err(format!("{text} cannot be used in a command"));
    }
    Ok(format!("'{text}'"))
}

/// Starts looking after sessions, if this machine hosts them.
#[must_use]
pub fn start(config: &Config, paths: &Paths, identity: &Identity, exe: &Path) -> Option<Handle> {
    if !config.hosts_sessions() {
        return None;
    }
    let runner = match config.sessions.isolation {
        Isolation::Users => Runner::Helper {
            socket: config.sessions.helper_socket.clone(),
        },
        Isolation::None => Runner::Direct {
            runtime_dir: config.sessions.runtime_dir.clone(),
            home: (!config.sessions.home.is_empty()).then(|| PathBuf::from(&config.sessions.home)),
        },
    };
    let private = identity.keys().map(|keys| keys.private).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"pilottree agent local secrets 1\n");
    hasher.update(private);
    let key: [u8; 32] = hasher.finalize().into();

    let book_path = paths.state.join("sessions.json");
    let book = std::fs::read(&book_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Book>(&bytes).ok())
        .unwrap_or_default();
    let (commands, received) = mpsc::channel(256);
    let (out, outbound) = mpsc::channel(256);
    let inner = Arc::new(Inner {
        config: config.sessions.clone(),
        sops: config.secrets.sops.clone(),
        exe: exe.to_owned(),
        book_path,
        runner,
        key,
        out,
        book: Mutex::new(book),
        live: Mutex::default(),
        terms: Mutex::default(),
        busy: Mutex::default(),
        repositories: Mutex::default(),
        last_report: Mutex::default(),
        connected: AtomicBool::new(false),
        halt: Halt::new(&paths.state),
        was_halted: AtomicBool::new(false),
        calls: Mutex::default(),
        turns: turns::Recorder::new(&paths.state),
        tunnels: Mutex::default(),
    });
    tokio::spawn(run(inner, received));
    Some(Handle { commands, outbound })
}

async fn run(inner: Arc<Inner>, mut commands: mpsc::Receiver<Command>) {
    let (reports, mut reported) = mpsc::channel::<Report>(64);
    inner.listen_for_hooks(reports);
    // What the list said when the agent last ran: the machine may have
    // restarted since, and the server may not be reachable yet.
    inner.reconcile();
    let mut sweep = tokio::time::interval(SWEEP);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sweep.tick().await;
    loop {
        tokio::select! {
            // In this order: an agent that is stopping does not look over
            // its sessions one last time. They keep running without it,
            // and what becomes of them is no longer its to say.
            biased;
            command = commands.recv() => match command {
                Some(command) => inner.handle(command).await,
                None => return,
            },
            _ = sweep.tick() => inner.reconcile(),
            report = reported.recv() => if let Some(report) = report {
                inner.heard(&report).await;
            },
        }
    }
}

impl Inner {
    fn save(&self, book: &Book) {
        let bytes = serde_json::to_vec_pretty(book).expect("the book is always serialisable");
        if let Err(error) = write_private(&self.book_path, &bytes) {
            tracing::error!(%error, "the list of sessions could not be kept");
        }
    }

    fn lock_for(&self, id: Uuid) -> Turn {
        Arc::clone(locked(&self.busy).entry(id).or_default())
    }

    async fn send(&self, message: Up) {
        if self.connected.load(Ordering::Relaxed) {
            let _ = self.out.try_send(message);
        }
    }

    // ───────────────────────── the list ─────────────────────────

    async fn handle(self: &Arc<Self>, command: Command) {
        match command {
            Command::Sessions(list) => {
                self.listed(list);
                self.reconcile();
            }
            Command::Purge(spec) => {
                let inner = Arc::clone(self);
                tokio::spawn(async move { inner.purge(*spec).await });
            }
            Command::UserLock(user) => {
                let inner = Arc::clone(self);
                tokio::spawn(async move { inner.lock_user(&user).await });
            }
            Command::TermOpen {
                term,
                session,
                size,
                write,
            } => {
                // Known from this moment, so that what is typed while it is
                // still being attached waits for it instead of being lost.
                let (commands, received) = mpsc::channel(256);
                let refused = {
                    let mut terms = locked(&self.terms);
                    if terms.len() >= MAX_TERMINALS || terms.contains_key(&term) {
                        true
                    } else {
                        terms.insert(term, TermHandle { session, commands });
                        false
                    }
                };
                if refused {
                    let reason = "too many terminals are open on this machine".to_owned();
                    self.send(Up::TermClosed { term, reason }).await;
                    return;
                }
                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    if let Err(reason) = inner.term_open(term, session, size, write, received).await
                    {
                        locked(&inner.terms).remove(&term);
                        inner.send(Up::TermClosed { term, reason }).await;
                    }
                });
            }
            Command::TermInput { term, data } => {
                self.to_term(term, TermCmd::In(TermIn::Data(data))).await;
            }
            Command::TermResize { term, size } => {
                let size = size.clamped();
                let resize = TermIn::Resize {
                    cols: size.cols,
                    rows: size.rows,
                };
                self.to_term(term, TermCmd::In(resize)).await;
            }
            Command::TermAck { term, bytes } => self.to_term(term, TermCmd::Ack(bytes)).await,
            Command::TermClose { term } => self.to_term(term, TermCmd::Close).await,
            Command::Reveal { request, secret } => {
                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    let (value, error) = match secrets::resolve(&inner.sops, &secret).await {
                        Ok(value) => (Some(value), String::new()),
                        Err(error) => (None, error),
                    };
                    inner
                        .send(Up::SecretRevealed {
                            request,
                            value,
                            error,
                        })
                        .await;
                });
            }
            Command::ToolResult {
                call,
                result,
                error,
            } => {
                if let Some(waiting) = locked(&self.calls).remove(&call) {
                    let _ = waiting.send(CallReply { result, error });
                }
            }
            Command::Kept(key) => self.turns.outbox.remove(&key),
            Command::TurnRevert(revert) => {
                self.record(revert.session, turns::Job::Revert(revert));
            }
            Command::Deliver(deliver) => {
                let inner = Arc::clone(self);
                tokio::spawn(async move { inner.deliver(*deliver).await });
            }
            Command::BranchPush { request, session } => {
                let inner = Arc::clone(self);
                tokio::spawn(async move { inner.push_branch(request, session).await });
            }
            Command::Tell {
                request,
                session,
                text,
            } => {
                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    let error = inner.tell(session, &text).await.err().unwrap_or_default();
                    inner
                        .send(Up::Told {
                            request,
                            session,
                            error,
                        })
                        .await;
                });
            }
            Command::TunnelOpen {
                tunnel,
                session,
                port,
            } => self.tunnel_open(tunnel, session, port).await,
            Command::TunnelData { tunnel, data } => {
                self.to_tunnel(tunnel, tunnel::TunnelCmd::Data(data)).await;
            }
            Command::TunnelAck { tunnel, bytes } => {
                self.to_tunnel(tunnel, tunnel::TunnelCmd::Ack(bytes)).await;
            }
            Command::TunnelClose { tunnel } => {
                self.to_tunnel(tunnel, tunnel::TunnelCmd::Close).await;
            }
            Command::Connected => {
                self.connected.store(true, Ordering::Relaxed);
                *locked(&self.last_report) = None;
                self.report().await;
                // What ended while the server could not be reached.
                let inner = Arc::clone(self);
                tokio::spawn(async move { inner.resend().await });
            }
            Command::Disconnected => {
                self.connected.store(false, Ordering::Relaxed);
                // Dropping the handles ends every terminal, every call
                // that waited for the server's answer and every tunnel.
                locked(&self.terms).clear();
                locked(&self.calls).clear();
                locked(&self.tunnels).clear();
            }
        }
    }

    /// Takes the server's list as what should exist from now on.
    fn listed(self: &Arc<Self>, list: Vec<SessionSpec>) {
        let mut book = locked(&self.book);
        let mut next = BTreeMap::new();
        let halted = |spec: &SessionSpec| spec.policy.as_ref().is_some_and(|policy| policy.halted);
        for spec in list {
            let mut entry = book.sessions.remove(&spec.id).unwrap_or_default();
            // An emergency stop has just reached this session: what its AI
            // is doing this moment is interrupted, not only its next step.
            if halted(&spec) && !halted(&entry.spec) {
                self.interrupt(spec.id, entry.user.clone(), &spec.runtime);
            }
            entry.spec = spec;
            next.insert(entry.spec.id, entry);
        }
        // What is no longer listed is stopped, then forgotten; until it
        // has been stopped it stays in the book as not wanted.
        for (id, mut entry) in std::mem::take(&mut book.sessions) {
            entry.spec.desired = Desired::Unknown;
            next.insert(id, entry);
        }
        book.sessions = next;
        self.save(&book);
    }

    /// Makes a session's runtime stop what it is doing, where its kind can
    /// be told to.
    fn interrupt(self: &Arc<Self>, id: Uuid, user: Option<UserInfo>, runtime: &str) {
        let keys = runtime::adapter(runtime).map_or(&[][..], |adapter| adapter.interrupt());
        let (Some(user), false) = (user, keys.is_empty()) else {
            return;
        };
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let name = tmux_name(id);
            let mut argv = vec!["send-keys", "-t", &name];
            argv.extend(keys);
            let _ = inner
                .runner
                .run(&user, Self::tmux(id, &argv).timeout(10))
                .await;
            tracing::warn!(session = %id, "a session's AI was interrupted by an emergency stop");
        });
    }

    /// Types an instruction into a session's runtime, as its person would
    /// at its terminal: the line, then the key that sends it. Only into a
    /// kind of runtime that takes instructions, and only one that is there.
    async fn tell(&self, id: Uuid, text: &str) -> Result<(), String> {
        let (user, runtime) = {
            let book = locked(&self.book);
            let entry = book
                .sessions
                .get(&id)
                .ok_or("this machine has no such session")?;
            (entry.user.clone(), entry.spec.runtime.clone())
        };
        if !runtime::adapter(&runtime).is_some_and(|adapter| adapter.takes_instructions()) {
            return Err("a session of this kind is not told anything this way".to_owned());
        }
        let user = user.ok_or("the session has not been started here")?;
        let line = pilottree_proto::session::told_line(text).ok_or("there is nothing to say")?;
        if !self.tmux_state(&user, id).await?.0 {
            return Err("the session is not running".to_owned());
        }
        let name = tmux_name(id);
        // The line as one paste — marked as such where the runtime asked
        // for pastes to be marked — then, after a moment, the key that
        // sends it. Typed key by key and sent at once, a long line comes
        // faster than anyone types: a runtime may take that for a paste
        // still arriving, and the key for a line break in it. Nothing the
        // runtimes document says so; it is how a program that has typed
        // into the real ones for months does it.
        for (keys, pause) in [
            (vec!["set-buffer", "-b", TOLD_BUFFER, "--", &line], false),
            (
                vec!["paste-buffer", "-p", "-d", "-b", TOLD_BUFFER, "-t", &name],
                true,
            ),
            (vec!["send-keys", "-t", &name, "Enter"], false),
        ] {
            let out = self
                .runner
                .run(&user, Self::tmux(id, &keys).timeout(10))
                .await?;
            if !out.ok() {
                return Err(format!("it could not be typed in: {}", out.reason()));
            }
            if pause {
                tokio::time::sleep(TOLD_PAUSE).await;
            }
        }
        tracing::info!(session = %id, chars = line.chars().count(), "an instruction was typed into a session for its person");
        Ok(())
    }

    /// Makes the machine agree with the list, one session at a time each.
    fn reconcile(self: &Arc<Self>) {
        // The machine's own stop, set since the last look.
        let halted = self.halt.is_set();
        if halted && !self.was_halted.swap(halted, Ordering::Relaxed) {
            let all: Vec<(Uuid, Option<UserInfo>, String)> = locked(&self.book)
                .sessions
                .values()
                .map(|entry| {
                    (
                        entry.spec.id,
                        entry.user.clone(),
                        entry.spec.runtime.clone(),
                    )
                })
                .collect();
            for (id, user, runtime) in all {
                self.interrupt(id, user, &runtime);
            }
        }
        self.was_halted.store(halted, Ordering::Relaxed);
        let ids: Vec<Uuid> = locked(&self.book).sessions.keys().copied().collect();
        for id in ids {
            let inner = Arc::clone(self);
            tokio::spawn(async move { inner.apply(id).await });
        }
    }

    async fn apply(self: &Arc<Self>, id: Uuid) {
        let lock = self.lock_for(id);
        // Already being looked at: that look will do.
        let Ok(_guard) = lock.try_lock() else { return };
        let Some(entry) = locked(&self.book).sessions.get(&id).cloned() else {
            return;
        };
        let wanted = entry.spec.desired == Desired::Running;
        let listed = entry.spec.desired != Desired::Unknown;
        let settled = entry.settled == Some(entry.spec.attempt);

        // Without a user nothing of it was ever started.
        let user = match (&entry.user, wanted && !settled) {
            (Some(user), _) => Some(user.clone()),
            (None, true) => match self.runner.ensure_user(&entry.spec.user).await {
                Ok(user) => {
                    self.edit(id, |entry| entry.user = Some(user.clone()));
                    Some(user)
                }
                Err(reason) => {
                    let again = locked(&self.live).get(&id).is_none_or(|live| {
                        live.retry_at
                            .is_none_or(|at| tokio::time::Instant::now() >= at)
                            || live.failed_attempt != entry.spec.attempt
                    });
                    if again {
                        self.failed(id, entry.spec.attempt, reason);
                    }
                    None
                }
            },
            (None, false) => None,
        };
        if let Some(user) = &user {
            // First of all, for a session this agent did not start itself:
            // what must not be shown of it.
            if !locked(&self.live).get(&id).is_some_and(|live| live.masked) {
                self.remask(id, &entry.spec).await;
            }
            let was_alive = locked(&self.live).get(&id).is_some_and(|live| live.alive);
            // Not being able to ask is not an answer: nothing is started,
            // stopped or cleaned up on the strength of it.
            let Ok((mut alive, activity)) = self.tmux_state(user, id).await else {
                return;
            };
            let may_try = locked(&self.live).get(&id).is_none_or(|live| {
                live.failed.is_none()
                    || live.failed_attempt != entry.spec.attempt
                    || live
                        .retry_at
                        .is_none_or(|at| tokio::time::Instant::now() >= at)
            });
            if wanted && !alive && was_alive {
                // It was running a moment ago: the runtime ended by itself.
                // That is the person's doing, not something to undo.
                self.edit(id, |entry| entry.settled = Some(entry.spec.attempt));
                self.cleanup(user, id).await;
            } else if wanted && !alive && !settled && may_try {
                self.update(id, |live| {
                    live.starting = true;
                    live.failed = None;
                });
                self.report().await;
                match self.start(&entry).await {
                    Ok(()) => alive = true,
                    Err(reason) => self.failed(id, entry.spec.attempt, reason),
                }
                self.update(id, |live| live.starting = false);
            } else if !wanted && alive {
                self.stop(user, id).await;
                alive = false;
            }
            if !alive && self.turns.has_open(id) {
                // Its runtime is gone in the middle of a turn.
                self.record(id, turns::Job::Gone);
            }
            let inspect = self.update(id, |live| {
                live.alive = alive;
                if alive {
                    live.activity_at = activity.or(live.activity_at);
                } else {
                    live.reported = None;
                }
                live.sweeps += 1;
                live.sweeps % INSPECT_EVERY == 1
            });
            if inspect {
                let inspection = workspace::inspect(&self.runner, user, &entry.spec).await;
                self.update(id, |live| live.inspection = inspection);
            }
            // One that was waiting for a sign-in when the agent last ran
            // still is.
            self.read_sign_in(id);
        }
        if !listed {
            // Stopped, and no longer the server's wish: forgotten. Its
            // files stay where they are.
            let mut book = locked(&self.book);
            book.sessions.remove(&id);
            self.save(&book);
            locked(&self.live).remove(&id);
            locked(&self.busy).remove(&id);
        }
        self.report().await;
    }

    fn edit(&self, id: Uuid, change: impl FnOnce(&mut Entry)) {
        let mut book = locked(&self.book);
        if let Some(entry) = book.sessions.get_mut(&id) {
            change(entry);
            self.save(&book);
        }
    }

    fn update<T>(&self, id: Uuid, change: impl FnOnce(&mut Live) -> T) -> T {
        change(locked(&self.live).entry(id).or_default())
    }

    /// Notes a failure. It is tried again — after a minute, then two, up
    /// to half an hour — and at once when someone asks for a new attempt.
    fn failed(&self, id: Uuid, attempt: u32, reason: String) {
        tracing::warn!(session = %id, %reason, "a session could not be started");
        self.update(id, |live| {
            live.failed = Some(reason);
            live.alive = false;
            live.failures = if live.failed_attempt == attempt {
                live.failures + 1
            } else {
                1
            };
            live.failed_attempt = attempt;
            let minutes = 1u64 << (live.failures - 1).min(5);
            live.retry_at =
                Some(tokio::time::Instant::now() + Duration::from_secs(60 * minutes.min(30)));
        });
    }

    // ───────────────────────── tmux ─────────────────────────

    fn tmux(id: Uuid, more: &[&str]) -> Cmd {
        let name = tmux_name(id);
        let mut argv = vec!["tmux".to_owned(), "-L".to_owned(), name];
        argv.extend(more.iter().map(|arg| (*arg).to_owned()));
        Cmd::new(argv)
    }

    /// Whether the session's `tmux` is there, and when it was last active.
    /// An error means it could not be asked — which says nothing about
    /// whether the session is there.
    async fn tmux_state(
        &self,
        user: &UserInfo,
        id: Uuid,
    ) -> Result<(bool, Option<OffsetDateTime>), String> {
        let list = Self::tmux(id, &["list-sessions", "-F", "#{session_activity}"]).timeout(10);
        let out = self.runner.run(user, list).await?;
        if out.status == -1 {
            return Err("tmux did not answer".to_owned());
        }
        if !out.ok() {
            return Ok((false, None));
        }
        let activity = out
            .stdout
            .lines()
            .filter_map(|line| line.trim().parse::<i64>().ok())
            .max()
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok());
        Ok((true, activity))
    }

    fn run_dir(&self, user: &UserInfo, id: Uuid) -> PathBuf {
        self.runner
            .runtime_dir(&self.config.runtime_dir, user)
            .join(id.simple().to_string())
    }

    /// Puts a file where only the session's user can read it, in memory.
    async fn write(
        &self,
        user: &UserInfo,
        dir: &Path,
        name: &str,
        content: String,
    ) -> Result<(), String> {
        let script = "umask 077 && mkdir -p \"$1\" && cat > \"$1/$2\"";
        let dir = dir.to_string_lossy().into_owned();
        let cmd = Cmd::new(["sh", "-c", script, "sh", &dir, name]).stdin(content);
        let out = self.runner.run(user, cmd).await?;
        if out.ok() {
            Ok(())
        } else {
            Err(format!(
                "the session's files could not be written: {}",
                out.reason()
            ))
        }
    }

    fn ports(&self, id: Uuid) -> Result<u16, String> {
        let mut book = locked(&self.book);
        if let Some(base) = book
            .sessions
            .get(&id)
            .map(|entry| entry.port_base)
            .filter(|base| *base != 0)
        {
            return Ok(base);
        }
        let taken: Vec<u16> = book
            .sessions
            .values()
            .map(|entry| entry.port_base)
            .collect();
        let range = self
            .config
            .port_range()
            .ok_or("no ports are configured for sessions")?;
        let base = free_ports(range, self.config.ports_each, &taken)
            .ok_or("every port this machine keeps for sessions is taken")?;
        if let Some(entry) = book.sessions.get_mut(&id) {
            entry.port_base = base;
        }
        self.save(&book);
        Ok(base)
    }

    async fn start(&self, entry: &Entry) -> Result<(), String> {
        let spec = &entry.spec;
        let id = spec.id;
        // Asked for at every start, not only the first: after a restart of
        // the machine the user is still there, but its place in memory for
        // what its sessions need is not.
        let ensured = self.runner.ensure_user(&spec.user).await?;
        let user = &ensured;
        // What sessions reach is the helper's to keep. One that does not
        // say it keeps it starts nothing here.
        if self.config.network.mode == crate::config::Reach::Limited {
            self.runner.limits_network().await?;
        }
        if *user != *entry.user.as_ref().unwrap_or(user) || entry.user.is_none() {
            self.edit(id, |entry| entry.user = Some(ensured.clone()));
        }
        let offered = self.config.runtimes.contains(&spec.runtime);
        let adapter = runtime::adapter(&spec.runtime)
            .filter(|_| offered)
            .ok_or_else(|| format!("this machine does not offer the runtime `{}`", spec.runtime))?;
        let dir = {
            // Two sessions of one person on one repository would otherwise
            // both set its copy up at the same moment.
            let turn = spec.repository.as_ref().map(|repository| {
                let key = (spec.user.clone(), repository.node);
                Arc::clone(locked(&self.repositories).entry(key).or_default())
            });
            let _held = match &turn {
                Some(turn) => Some(turn.lock().await),
                None => None,
            };
            workspace::prepare(&self.runner, user, spec).await?
        };
        let run_dir = self.run_dir(user, id);
        let port_base = self.ports(id)?;

        let mut env = self.plain_env(user, spec).await;
        let mut notes = Vec::new();
        let mut masks = Vec::new();
        for tool in &spec.setup.tools {
            let plain = !tool.is_empty()
                && tool
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c));
            let found = plain
                && self
                    .runner
                    .run(
                        user,
                        Cmd::new(["sh", "-c", "command -v \"$1\"", "sh", tool]),
                    )
                    .await
                    .is_ok_and(|out| out.ok());
            if !found {
                notes.push(format!("`{tool}` is not on this machine"));
            }
        }
        if spec.setup.database {
            match self.database(id).await {
                Ok(database) => {
                    env.insert("DATABASE_URL".to_owned(), database.url());
                    env.insert("PGHOST".to_owned(), database.host.clone());
                    env.insert("PGPORT".to_owned(), database.port.to_string());
                    env.insert("PGDATABASE".to_owned(), database.name.clone());
                    env.insert("PGUSER".to_owned(), database.user.clone());
                    env.insert("PGPASSWORD".to_owned(), database.password.clone());
                    masks.push(database.password);
                }
                Err(reason) => notes.push(reason),
            }
        }
        for secret in &spec.secrets {
            if !exec::valid_env_name(&secret.name) {
                continue;
            }
            match secrets::resolve(&self.sops, secret).await {
                Ok(value) => {
                    env.insert(secret.name.clone(), value.clone());
                    masks.push(value);
                }
                Err(reason) => notes.push(format!(
                    "the secret {} could not be read: {reason}",
                    secret.name
                )),
            }
        }
        // Last, so that nothing above can stand in for them.
        env.insert(ENV_SESSION.to_owned(), id.to_string());
        env.insert("PILOTTREE_SESSION_NAME".to_owned(), spec.name.clone());
        env.insert(
            ENV_HOOK_SOCKET.to_owned(),
            self.config.hook_socket.to_string_lossy().into_owned(),
        );
        env.insert(ENV_HOOK_TOKEN.to_owned(), hook_token(&self.key, id));
        env.insert("PORT".to_owned(), port_base.to_string());
        env.insert("PILOTTREE_PORT_BASE".to_owned(), port_base.to_string());
        env.insert(
            "PILOTTREE_PORT_COUNT".to_owned(),
            self.config.ports_each.to_string(),
        );

        let repository = spec
            .repository
            .as_ref()
            .map(|repository| workspace::repo_of(&user.home, repository.node));
        let context = runtime::Context {
            conversation: &spec.conversation,
            name: &spec.name,
            home: &user.home,
            cwd: &dir,
            exe: &self.exe,
            run_dir: &run_dir,
            env: &env,
            repository: repository.as_deref(),
        };
        let plan = adapter.plan(&context);
        // A machine does only what its own file allows.
        let trust = plan.trust.filter(|_| self.config.trust_folders);
        let launch = Launch {
            cwd: dir.to_string_lossy().into_owned(),
            env,
            setup: spec.setup.command.clone(),
            setup_marker: user
                .home
                .join("pilottree/sessions")
                .join(format!("{}.prepared", id.simple()))
                .to_string_lossy()
                .into_owned(),
            start: plan.start,
            resume: plan.resume,
            resume_if: plan
                .resume_if
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default(),
            shell: vec!["/bin/bash".to_owned(), "-l".to_owned()],
            trust,
            sign_in: plan.sign_in,
            program: plan.program,
            machines_env: plan.machines_env,
        };
        let launch = serde_json::to_string(&launch).expect("always serialisable");
        self.write(user, &run_dir, LAUNCH_FILE, launch).await?;
        for (name, content) in plan.files {
            self.write(user, &run_dir, &name, content).await?;
        }

        let exe = quoted(&self.exe)?;
        let run = quoted(&run_dir)?;
        let first = format!("exec {exe} launch {run}");
        let beside = format!("exec {exe} launch {run} --shell");
        let name = tmux_name(id);
        let dir_text = dir.to_string_lossy().into_owned();
        let mut tmux = Self::tmux(
            id,
            &[
                "new-session",
                "-d",
                "-s",
                &name,
                "-x",
                "200",
                "-y",
                "50",
                "-c",
                &dir_text,
                &first,
                ";",
                "set-option",
                "-t",
                &name,
                "default-command",
                &beside,
            ],
        )
        .cwd(&dir)
        .timeout(60);
        // A service of its own where there is systemd: it outlives the
        // agent and the helper, and is kept within the machine's limits.
        tmux.unit = Some(Unit {
            name: unit_name(id),
            memory_max: self.config.memory_max.clone(),
            cpu_max: self.config.cpu_max.clone(),
            tasks_max: self.config.tasks_max,
        });
        // Until it says otherwise, a runtime that speaks is waiting. Set
        // before it is started: what it says first — that its person has
        // to sign in, say — may come before this has returned.
        let reports = adapter.reports_state();
        self.update(id, |live| {
            live.reported = reports.then(|| "idle".to_owned());
            live.sign_in = None;
        });
        self.edit(id, |entry| entry.said = reports.then(|| "idle".to_owned()));
        let out = self.runner.run(user, tmux).await?;
        if !out.ok() {
            return Err(format!(
                "the session could not be started: {}",
                out.reason()
            ));
        }
        let limited = self.runner.can_limit().await
            && (!self.config.memory_max.is_empty()
                || !self.config.cpu_max.is_empty()
                || self.config.tasks_max > 0);
        self.update(id, |live| {
            live.masks = masks;
            live.masked = true;
            live.note = notes.join("; ");
            live.limited = limited;
            live.failed = None;
            live.failures = 0;
            live.retry_at = None;
            live.activity_at = Some(OffsetDateTime::now_utc());
        });
        tracing::info!(session = %id, user = %user.name, "a session was started");
        Ok(())
    }

    /// The values a session was given that must not be shown, read again:
    /// the agent was started anew while the session went on. The same
    /// values `start` handed it — its database's password, which is worked
    /// out and not kept, and its secrets, read where they are kept.
    async fn remask(&self, id: Uuid, spec: &SessionSpec) {
        let mut masks = Vec::new();
        if spec.setup.database && !self.config.postgres_url_file.is_empty() {
            masks.push(database::password_of(&self.key, id));
        }
        for secret in &spec.secrets {
            if let Ok(value) = secrets::resolve(&self.sops, secret).await {
                masks.push(value);
            }
        }
        self.update(id, |live| {
            live.masks = masks;
            live.masked = true;
        });
    }

    async fn database(&self, id: Uuid) -> Result<database::Database, String> {
        let file = &self.config.postgres_url_file;
        if file.is_empty() {
            return Err("this machine gives sessions no database".to_owned());
        }
        let admin = std::fs::read_to_string(file).map_err(|error| format!("{file}: {error}"))?;
        database::ensure(&admin, id, &self.key).await
    }

    async fn stop(&self, user: &UserInfo, id: Uuid) {
        let _ = self
            .runner
            .run(user, Self::tmux(id, &["kill-server"]).timeout(20))
            .await;
        self.cleanup(user, id).await;
        tracing::info!(session = %id, "a session was stopped");
    }

    /// What is left once a session's `tmux` is gone.
    async fn cleanup(&self, user: &UserInfo, id: Uuid) {
        self.runner.stop_unit(&unit_name(id)).await;
        let run_dir = self.run_dir(user, id).to_string_lossy().into_owned();
        let _ = self
            .runner
            .run(user, Cmd::new(["rm", "-rf", "--", &run_dir]))
            .await;
        locked(&self.terms).retain(|_, term| term.session != id);
        self.update(id, |live| live.masks.clear());
    }

    async fn purge(self: &Arc<Self>, spec: SessionSpec) {
        let id = spec.id;
        let lock = self.lock_for(id);
        let _guard = lock.lock().await;
        let result = async {
            if !exec::valid_user(&spec.user) && matches!(self.runner, Runner::Helper { .. }) {
                return Err("that is not a session user".to_owned());
            }
            let user = self.runner.ensure_user(&spec.user).await?;
            self.stop(&user, id).await;
            workspace::remove(&self.runner, &user, &spec).await?;
            let marker = user
                .home
                .join("pilottree/sessions")
                .join(format!("{}.prepared", id.simple()));
            let marker = marker.to_string_lossy().into_owned();
            let _ = self
                .runner
                .run(&user, Cmd::new(["rm", "-f", "--", &marker]))
                .await;
            if !self.config.postgres_url_file.is_empty()
                && let Ok(admin) = std::fs::read_to_string(&self.config.postgres_url_file)
            {
                database::remove(&admin, id).await?;
            }
            Ok(())
        }
        .await;
        {
            let mut book = locked(&self.book);
            book.sessions.remove(&id);
            self.save(&book);
        }
        locked(&self.live).remove(&id);
        self.turns.forget(id);
        let error = result.err().unwrap_or_default();
        self.send(Up::SessionPurged { id, error }).await;
        self.report().await;
    }

    async fn lock_user(self: &Arc<Self>, user: &str) {
        let theirs: Vec<Uuid> = locked(&self.book)
            .sessions
            .values()
            .filter(|entry| entry.spec.user == user)
            .map(|entry| entry.spec.id)
            .collect();
        for id in theirs {
            self.edit(id, |entry| entry.spec.desired = Desired::Stopped);
            self.apply(id).await;
        }
        if let Err(reason) = self.runner.lock_user(user).await {
            tracing::warn!(user, %reason, "a user could not be locked");
        }
    }

    // ───────────────────────── what a session says ─────────────────────────

    fn listen_for_hooks(self: &Arc<Self>, reports: mpsc::Sender<Report>) {
        let path = self.config.hook_socket.clone();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::remove_file(&path);
        let listener = match UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(error) => {
                tracing::error!(path = %path.display(), %error, "sessions cannot report what they are doing");
                return;
            }
        };
        // Any session's user may speak here; what it says counts only
        // with the session's own token.
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666));
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let reports = reports.clone();
                let inner = Arc::clone(&inner);
                tokio::spawn(async move {
                    let (from, mut to) = stream.into_split();
                    let mut line = Vec::new();
                    let mut limited = BufReader::new(from).take(MAX_SAID);
                    let read = limited.read_until(b'\n', &mut line);
                    let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(20), read).await
                    else {
                        return;
                    };
                    let Ok(said) = serde_json::from_slice::<Report>(&line) else {
                        return;
                    };
                    // A session may only speak for itself.
                    let Some(id) = inner.speaks(&said) else {
                        return;
                    };
                    let reply = if let Some(tool) = &said.tool {
                        let (gate, reason) = inner.gate(id, tool);
                        // Kept before the runtime is answered, and so
                        // before the tool can run: what it does once it
                        // runs cannot make this unsaid.
                        if let Some(mut step) = said.about.clone() {
                            step.asked = match gate {
                                Gate::Allow => "allow",
                                Gate::Ask => "ask",
                                Gate::Deny => "deny",
                            }
                            .to_owned();
                            inner.record(id, turns::Job::Asked(step, said.use_id.clone()));
                        }
                        serde_json::to_vec(&GateReply { gate, reason })
                    } else if let Some(call) = said.call {
                        // The session hanging up means its runtime no
                        // longer waits for the answer.
                        let mut rest = limited.into_inner();
                        let gone = async move {
                            let mut byte = [0u8; 1];
                            while !matches!(rest.read(&mut byte).await, Ok(0) | Err(_)) {}
                        };
                        serde_json::to_vec(&inner.relay(id, call, gone).await)
                    } else if let Some(event) = said.event.clone() {
                        // The state it means is known at once; what it
                        // leads to is done in the session's own order.
                        let (done, taken) = oneshot::channel();
                        let starting = matches!(event, turns::Event::Started { .. });
                        inner.record(id, turns::Job::Event(event, Some(done)));
                        let wait = said.wait;
                        if !said.state.is_empty() {
                            let _ = reports.send(said).await;
                        }
                        if !wait {
                            return;
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(6), taken).await;
                        // A runtime that is starting is told where it is
                        // and what the project remembers about that.
                        let context = if starting {
                            locked(&inner.book)
                                .sessions
                                .get(&id)
                                .map(|entry| entry.spec.context.clone())
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        serde_json::to_vec(&launch::EventReply { context })
                    } else {
                        // The runtime only says it waits for its person: a
                        // turn it never said ended was interrupted.
                        if said.state == "idle" && inner.turns.has_open(id) {
                            inner.record(id, turns::Job::Waiting);
                        }
                        let _ = reports.send(said).await;
                        return;
                    };
                    if let Ok(mut reply) = reply {
                        reply.push(b'\n');
                        let _ = to.write_all(&reply).await;
                        let _ = to.shutdown().await;
                    }
                });
            }
        });
    }

    /// The session something on the socket speaks for, if it proves it.
    fn speaks(&self, said: &Report) -> Option<Uuid> {
        let id = said.session.parse::<Uuid>().ok()?;
        let known = locked(&self.book).sessions.contains_key(&id);
        (known && said.token == hook_token(&self.key, id)).then_some(id)
    }

    /// Whether the session's AI may use a tool of its runtime's own, and
    /// what it is told when it may not.
    fn gate(&self, id: Uuid, tool: &str) -> (Gate, String) {
        if self.halt.is_set() {
            return (
                Gate::Deny,
                "PilotTree: an emergency stop is set on this machine. No AI acts here until someone on the machine lifts it."
                    .to_owned(),
            );
        }
        let book = locked(&self.book);
        let Some(entry) = book.sessions.get(&id) else {
            return (
                Gate::Deny,
                "PilotTree: this session is not known".to_owned(),
            );
        };
        // A server that says nothing about it does not restrict it.
        let Some(policy) = &entry.spec.policy else {
            return (Gate::Allow, String::new());
        };
        if policy.halted {
            let why = if policy.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", policy.reason)
            };
            return (
                Gate::Deny,
                format!(
                    "PilotTree: an emergency stop is in force{why}. No AI acts here until it is lifted."
                ),
            );
        }
        if !policy.acts {
            return (
                Gate::Deny,
                "PilotTree: the AI policy here is off: an AI does nothing on this node or this machine."
                    .to_owned(),
            );
        }
        let class = runtime::adapter(&entry.spec.runtime)
            .map_or(ToolClass::Other, |adapter| adapter.tool_class(tool));
        let (gate, what, whose) = match class {
            ToolClass::Other => return (Gate::Allow, String::new()),
            ToolClass::Shell => (policy.shell, "run a command", "this machine"),
            ToolClass::Files => (policy.files, "change a file", "what this session is about"),
        };
        let reason = match gate {
            Gate::Allow => String::new(),
            Gate::Ask => {
                format!("PilotTree: by the AI policy of {whose}, an AI asks before it may {what}.")
            }
            Gate::Deny => format!("PilotTree: the AI policy of {whose} does not let an AI {what}."),
        };
        (gate, reason)
    }

    /// Passes a call of one of PilotTree's tools to the server and waits
    /// for what it says.
    async fn relay(
        self: &Arc<Self>,
        session: Uuid,
        asked: ToolCall,
        gone: impl Future<Output = ()>,
    ) -> CallReply {
        let fault = |message: &str| CallReply {
            result: serde_json::Value::Null,
            error: Some(ToolError {
                code: -32000,
                message: message.to_owned(),
            }),
        };
        // What a turn is for is the machine's to note: the turn is here
        // until it ends, whether or not the server can be reached.
        let listing = asked.method == "tools/list";
        if asked.method == "tools/call" && asked.params["name"] == DESCRIBE_TOOL {
            return self.describe(session, &asked.params["arguments"]).await;
        }
        if !self.connected.load(Ordering::Relaxed) {
            return fault("PilotTree's server cannot be reached from this machine right now");
        }
        let call = Uuid::new_v4();
        let (answer, answered) = oneshot::channel();
        {
            let mut calls = locked(&self.calls);
            if calls.len() >= MAX_CALLS {
                return fault("too many calls are waiting on this machine");
            }
            calls.insert(call, answer);
        }
        let message = Up::ToolCall {
            call,
            session,
            method: asked.method,
            params: asked.params,
        };
        if self.out.send(message).await.is_err() {
            locked(&self.calls).remove(&call);
            return fault("PilotTree's server cannot be reached from this machine right now");
        }
        tokio::select! {
            answered = answered => match answered {
                Ok(mut reply) => {
                    if listing
                        && let Some(tools) =
                            reply.result.get_mut("tools").and_then(serde_json::Value::as_array_mut)
                    {
                        tools.push(describe_tool());
                    }
                    reply
                }
                Err(_) => fault("the connection to PilotTree's server was lost while waiting"),
            },
            () = gone => {
                locked(&self.calls).remove(&call);
                let _ = self.out.send(Up::ToolCancel { call }).await;
                fault("nobody waits for this any more")
            }
            () = tokio::time::sleep(CALL_WAIT) => {
                locked(&self.calls).remove(&call);
                let _ = self.out.send(Up::ToolCancel { call }).await;
                fault("PilotTree's server did not answer in time")
            }
        }
    }

    /// The AI says what the turn it is in is for.
    async fn describe(self: &Arc<Self>, session: Uuid, arguments: &serde_json::Value) -> CallReply {
        let text = |key: &str| arguments[key].as_str().unwrap_or_default().to_owned();
        let (answer, answered) = oneshot::channel();
        self.record(
            session,
            turns::Job::Describe {
                title: text("title"),
                category: text("category"),
                answer,
            },
        );
        let said = match tokio::time::timeout(Duration::from_secs(30), answered).await {
            Ok(Ok(Ok(()))) => Ok("Noted."),
            Ok(Ok(Err(reason))) => Err(reason),
            _ => Err("it could not be noted in time".to_owned()),
        };
        let (text, failed) = match said {
            Ok(text) => (text.to_owned(), false),
            Err(reason) => (reason, true),
        };
        CallReply {
            result: serde_json::json!({
                "content": [{ "type": "text", "text": text }],
                "isError": failed,
            }),
            error: None,
        }
    }

    /// Whether a session's runtime waits for its person to sign in — as
    /// its launcher said, to this agent or to the one before it.
    fn waits_for_sign_in(&self, id: Uuid) -> bool {
        let said = locked(&self.book)
            .sessions
            .get(&id)
            .and_then(|entry| entry.said.clone());
        locked(&self.live).get(&id).is_some_and(|live| {
            (live.alive || live.starting)
                && live.reported.as_deref().or(said.as_deref()) == Some(launch::SIGN_IN)
        })
    }

    /// Reads the screen of a session that waits for its person to sign
    /// in, for as long as it does, and passes on the page its runtime
    /// tells them to open — what its adapter makes of the screen, which
    /// is only ever a page at the runtime's own provider. Nothing of it
    /// is written anywhere here.
    fn read_sign_in(self: &Arc<Self>, id: Uuid) {
        if !self.waits_for_sign_in(id)
            || self.update(id, |live| {
                std::mem::replace(&mut live.reading_sign_in, true)
            })
        {
            return;
        }
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let name = tmux_name(id);
            while inner.waits_for_sign_in(id) {
                let known = locked(&inner.book)
                    .sessions
                    .get(&id)
                    .and_then(|entry| Some((entry.user.clone()?, entry.spec.runtime.clone())));
                let Some((user, runtime)) = known else { break };
                let Some(adapter) = runtime::adapter(&runtime) else {
                    break;
                };
                // -J: a line the terminal broke is read as the one line it is.
                let screen = Self::tmux(id, &["capture-pane", "-p", "-J", "-t", &name]).timeout(10);
                if let Ok(out) = inner.runner.run(&user, screen).await
                    && out.ok()
                    && let Some(shown) = adapter.sign_in_shown(&out.stdout)
                {
                    let new = inner.update(id, |live| {
                        let new = live.sign_in.as_ref() != Some(&shown);
                        live.sign_in = Some(shown);
                        new
                    });
                    if new {
                        tracing::info!(session = %id, "a session's runtime asks its person to sign in");
                        inner.report().await;
                    }
                }
                tokio::time::sleep(SIGN_IN_LOOK).await;
            }
            inner.update(id, |live| {
                live.reading_sign_in = false;
                live.sign_in = None;
            });
            inner.report().await;
        });
    }

    async fn heard(self: &Arc<Self>, report: &Report) {
        // Its token was checked where it was heard.
        let Ok(id) = report.session.parse::<Uuid>() else {
            return;
        };
        if !launch::STATES.contains(&report.state.as_str()) {
            return;
        }
        self.update(id, |live| {
            live.reported = Some(report.state.clone());
            live.activity_at = Some(OffsetDateTime::now_utc());
        });
        let kept = locked(&self.book)
            .sessions
            .get(&id)
            .is_some_and(|entry| entry.said.as_deref() == Some(report.state.as_str()));
        if !kept {
            self.edit(id, |entry| entry.said = Some(report.state.clone()));
        }
        self.read_sign_in(id);
        self.report().await;
    }

    fn statuses(&self) -> Vec<SessionStatus> {
        let book = locked(&self.book);
        let live = locked(&self.live);
        book.sessions
            .values()
            .filter(|entry| entry.spec.desired != Desired::Unknown)
            .map(|entry| {
                let id = entry.spec.id;
                let now = live.get(&id).cloned().unwrap_or_default();
                let state = if now.starting {
                    "starting"
                } else if now.failed.is_some() {
                    "failed"
                } else if now.alive {
                    // What it said to this agent, or to the one before it.
                    now.reported
                        .as_deref()
                        .or(entry.said.as_deref())
                        .unwrap_or("running")
                } else if entry.settled == Some(entry.spec.attempt) {
                    "ended"
                } else {
                    "stopped"
                };
                SessionStatus {
                    id,
                    attempt: entry.spec.attempt,
                    state: state.to_owned(),
                    detail: now.failed.clone().unwrap_or(now.note),
                    // To the minute: enough for "idle since", and not a
                    // new report for every key pressed.
                    activity_at: now
                        .activity_at
                        .and_then(|at| at.replace_second(0).ok())
                        .and_then(|at| at.replace_nanosecond(0).ok()),
                    port_base: entry.port_base,
                    port_count: if entry.port_base == 0 {
                        0
                    } else {
                        self.config.ports_each
                    },
                    disk_bytes: now.inspection.disk_bytes,
                    ahead: now.inspection.ahead,
                    dirty: now.inspection.dirty,
                    limited: now.limited,
                    sign_in: now.sign_in.filter(|_| state == launch::SIGN_IN),
                }
            })
            .collect()
    }

    /// Tells the server how every session is, if that has changed.
    async fn report(&self) {
        if !self.connected.load(Ordering::Relaxed) {
            return;
        }
        let sessions = self.statuses();
        {
            let mut last = locked(&self.last_report);
            if last.as_ref() == Some(&sessions) {
                return;
            }
            *last = Some(sessions.clone());
        }
        if self.out.try_send(Up::SessionReport { sessions }).is_err() {
            // Not sent: the next look says it again.
            *locked(&self.last_report) = None;
        }
    }

    // ───────────────────────── terminals ─────────────────────────

    async fn to_term(&self, term: Uuid, command: TermCmd) {
        let sender = locked(&self.terms)
            .get(&term)
            .map(|handle| handle.commands.clone());
        if let Some(sender) = sender {
            // A terminal that takes nothing more is one that is closing.
            let _ = tokio::time::timeout(Duration::from_secs(5), sender.send(command)).await;
        }
    }

    async fn term_open(
        self: &Arc<Self>,
        term: Uuid,
        session: Uuid,
        size: Size,
        write: bool,
        mut received: mpsc::Receiver<TermCmd>,
    ) -> Result<(), String> {
        let entry = locked(&self.book).sessions.get(&session).cloned();
        let user = entry
            .and_then(|entry| entry.user)
            .ok_or("that session is not on this machine")?;
        let (alive, _) = self.tmux_state(&user, session).await?;
        if !alive {
            return Err("the session is not running".to_owned());
        }
        let name = tmux_name(session);
        let attach: &[&str] = if write {
            &["attach-session", "-t", &name]
        } else {
            // Looks only, and its own window's size changes nothing for
            // the person whose session it is.
            &["attach-session", "-t", &name, "-f", "read-only,ignore-size"]
        };
        let size = size.clamped();
        let cmd = Self::tmux(session, attach)
            .env("TERM", "xterm-256color")
            .cwd(&user.home);
        // Nothing of a session is shown before it is known what must not be.
        let masks = known_masks(&self.live, session)
            .await
            .ok_or("what this session must not show is not known yet: try again in a moment")?;
        let mut terminal = self.runner.pty(&user, cmd, size.cols, size.rows).await?;

        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let mut masker = Masker::new(masks);
            let mut unacked = 0u64;
            let reason = loop {
                let shown = tokio::select! {
                    printed = terminal.output.recv(), if unacked < WINDOW => match printed {
                        Some(bytes) => masker.feed(&bytes),
                        None => break "the session ended",
                    },
                    command = received.recv() => match command {
                        Some(TermCmd::In(TermIn::Data(_))) if !write => continue,
                        Some(TermCmd::In(input)) => {
                            if terminal.input.send(input).await.is_err() {
                                break "the session ended";
                            }
                            continue;
                        }
                        Some(TermCmd::Ack(bytes)) => {
                            unacked = unacked.saturating_sub(bytes);
                            continue;
                        }
                        Some(TermCmd::Close) | None => break "closed",
                    },
                    () = tokio::time::sleep(HOLD), if masker.holding() => masker.flush(),
                };
                if shown.is_empty() {
                    continue;
                }
                unacked += shown.len() as u64;
                let output = Up::TermOutput {
                    term,
                    data: BASE64.encode(&shown),
                };
                // A server that takes nothing for this long is not there.
                let sent =
                    tokio::time::timeout(Duration::from_secs(20), inner.out.send(output)).await;
                if !matches!(sent, Ok(Ok(()))) {
                    break "the connection was lost";
                }
            };
            locked(&inner.terms).remove(&term);
            let closed = Up::TermClosed {
                term,
                reason: reason.to_owned(),
            };
            inner.send(closed).await;
            if reason == "the session ended" {
                // Its runtime may have ended: say so now, not at the next look.
                inner.apply(session).await;
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_session_gets_ports_no_other_has() {
        let range = (42000, 42029);
        assert_eq!(free_ports(range, 10, &[]), Some(42000));
        assert_eq!(free_ports(range, 10, &[42000]), Some(42010));
        // A block given back is used again.
        assert_eq!(free_ports(range, 10, &[42000, 42020]), Some(42010));
        // All three taken: none, rather than one that is someone's.
        assert_eq!(free_ports(range, 10, &[42000, 42010, 42020]), None);
        // The last block must fit whole.
        assert_eq!(free_ports((42000, 42014), 10, &[42000]), None);
        assert_eq!(free_ports((65530, 65535), 10, &[]), None);
        // A session that has none yet (0) takes nothing.
        assert_eq!(free_ports(range, 10, &[0, 0]), Some(42000));
    }

    #[test]
    fn a_token_is_one_sessions_own() {
        let key = [5u8; 32];
        let (one, two) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_ne!(hook_token(&key, one), hook_token(&key, two));
        assert_eq!(hook_token(&key, one), hook_token(&key, one));
        assert_ne!(hook_token(&key, one), hook_token(&[6u8; 32], one));
    }

    #[test]
    fn names_are_made_from_the_id_alone() {
        let id = Uuid::from_u128(0xabc);
        assert_eq!(tmux_name(id), format!("pt-{}", id.simple()));
        assert!(exec::valid_unit(&unit_name(id)));
        assert!(quoted(Path::new("/usr/local/bin/pt-agent")).is_ok());
        assert!(quoted(Path::new("/tmp/it's")).is_err());
    }
}
