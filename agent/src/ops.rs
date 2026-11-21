//! Operations: what the server asks this machine to do, one ticket each —
//! run a program, read or write a file, start, stop or restart a service,
//! read its log.
//!
//! This is where a machine protects itself from its server. Before
//! anything is done:
//!
//! 1. the ticket must be signed by the key this machine was told when it
//!    enrolled, be for this agent, and be good now;
//! 2. it must not have been acted on before;
//! 3. every part of what it asks must be well formed;
//! 4. the machine's own configuration must allow it — the capability, the
//!    program, the path, and how much an AI may do here at all;
//! 5. no emergency stop set on the machine may cover it;
//! 6. nothing else holding the same lock may be running.
//!
//! None of that depends on the server having checked anything. Everything
//! is done as the agent's own user, with nothing of the agent's
//! environment, and a program is a list of arguments — no shell reads it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use data_encoding::BASE64;
use pilottree_proto::message::Up;
use pilottree_proto::operation::{
    Action, ActorKind, MAX_READ_BYTES, OpResult, Outcome, Ticket, TicketError, open,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::config::{AiCap, Config, Exec, Paths, Sops};
use crate::exec::{base_env, myself};
use crate::extensions::Modules;
use crate::halt::Halt;
use crate::identity::{Identity, write_private};
use crate::sessions::mask::Masker;

/// How much of what a program writes is kept, of each of its two streams.
const MAX_OUTPUT: usize = 512 * 1024;
/// How many results wait for the server at most; the oldest go first.
const MAX_KEPT: usize = 200;
/// How long an id is remembered after its ticket ran out, so that the
/// ticket cannot be used again.
const REMEMBER: time::Duration = time::Duration::hours(1);

pub const EXEC: &str = "exec";
pub const DEPLOY_SCRIPT: &str = "deploy.script";
pub const READ: &str = "read";
pub const WRITE: &str = "write";
pub const SERVICE_CONTROL: &str = "service.control";

/// What the connection to the server hands to this module.
#[derive(Debug)]
pub enum Command {
    Operation {
        ticket: String,
        signature: String,
    },
    Cancel {
        id: Uuid,
        reason: String,
    },
    /// The server has the result: it need not be kept.
    Ack {
        id: Uuid,
    },
    /// Who this agent is, as the server last said, and how far the
    /// server's clock is ahead of this machine's.
    Identity(Box<Identity>, time::Duration),
    Connected,
    Disconnected,
}

/// The two ends the agent's connection holds.
pub struct Handle {
    pub commands: mpsc::Sender<Command>,
    pub outbound: mpsc::Receiver<Up>,
}

/// Why an operation is not done, as a name the server can act on and a
/// sentence a person can read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub reason: String,
}

fn refuse(code: &'static str, reason: impl Into<String>) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

impl From<TicketError> for Refusal {
    fn from(error: TicketError) -> Self {
        refuse(error.code(), error.to_string())
    }
}

/// Whether `path` is `root` or lies below it, part by part: `/var/logs`
/// is not below `/var/log`.
#[must_use]
pub fn below(root: &Path, path: &Path) -> bool {
    let mut parts = path.components();
    root.components().all(|part| parts.next() == Some(part))
}

/// Whether a capability is one this kind of action can be done under.
#[must_use]
pub fn fits(capability: &str, action: &Action) -> bool {
    match action {
        Action::Exec { .. } => capability == EXEC || capability == DEPLOY_SCRIPT,
        Action::ReadFile { .. } | Action::Logs { .. } => capability == READ,
        Action::WriteFile { .. } => capability == WRITE,
        Action::Service { .. } => capability == SERVICE_CONTROL,
        // A module's operation is the module's own to describe: see
        // `extensions::Modules::allowed`.
        Action::Extension { .. } | Action::Unknown => false,
    }
}

/// Whether a variable says where programs are found, what a program loads
/// before it begins, or what a shell runs before what it was given.
fn redirects_a_program(name: &str) -> bool {
    name == "PATH"
        || name.starts_with("LD_")
        || matches!(
            name,
            "BASH_ENV" | "ENV" | "SHELLOPTS" | "BASHOPTS" | "PS4" | "IFS" | "CDPATH" | "GLOBIGNORE"
        )
}

/// The machine's own word on a ticket that is genuine: whether what it
/// asks is allowed here at all.
pub fn allowed_here(config: &Exec, ticket: &Ticket) -> Result<(), Refusal> {
    let no = |reason: String| Err(refuse("not_allowed_here", reason));
    let capability = ticket.capability.as_str();
    if !config
        .capabilities
        .iter()
        .any(|allowed| allowed == capability)
    {
        return no(format!(
            "this machine's configuration does not allow `{capability}`"
        ));
    }
    if !fits(capability, &ticket.action) {
        return no(format!(
            "`{capability}` does not cover this kind of operation ({})",
            ticket.action.kind()
        ));
    }
    match ticket.actor.kind {
        ActorKind::Person => {}
        ActorKind::Ai => match config.ai {
            AiCap::Full => {}
            AiCap::Off => {
                return no("this machine's configuration lets no AI act here".to_owned());
            }
            AiCap::Read if capability != READ => {
                return no(
                    "this machine's configuration lets an AI read here, and no more".to_owned(),
                );
            }
            AiCap::Approval if capability != READ && ticket.approved_by.is_none() => {
                return no(
                    "this machine's configuration lets an AI change something here only with a person's approval"
                        .to_owned(),
                );
            }
            AiCap::Read | AiCap::Approval => {}
        },
        ActorKind::Unknown => return no("the ticket does not say who asked".to_owned()),
    }
    match &ticket.action {
        Action::Exec {
            argv,
            env,
            secrets,
            timeout_seconds,
            ..
        } => {
            // An environment is a way to make a program do something else.
            // Only a node's own deployment commands come with one.
            if capability != DEPLOY_SCRIPT && !(env.is_empty() && secrets.is_empty()) {
                return no("only a deployment command is given an environment".to_owned());
            }
            if !config.programs.is_empty() && !config.programs.contains(&argv[0]) {
                return no(format!(
                    "`{}` is not among the programs this machine's configuration lists",
                    argv[0]
                ));
            }
            // Where the machine names its programs, what comes with a
            // deployment command may not say where programs are found or
            // what one loads before it begins: that would be another
            // program under a listed one's name.
            if !config.programs.is_empty()
                && let Some(name) = env.keys().find(|name| redirects_a_program(name))
            {
                return no(format!(
                    "`{name}` is not given to a program on a machine that lists its programs: it would change which program runs"
                ));
            }
            if *timeout_seconds > config.max_seconds {
                return no(format!(
                    "a program is given at most {} seconds here",
                    config.max_seconds
                ));
            }
        }
        Action::Service { manager, .. } | Action::Logs { manager, .. } => {
            if !config.managers.contains(manager) {
                return no(format!(
                    "this machine's configuration does not let `{manager}` be used"
                ));
            }
        }
        Action::ReadFile { .. }
        | Action::WriteFile { .. }
        | Action::Extension { .. }
        | Action::Unknown => {}
    }
    Ok(())
}

/// What is kept of an operation between restarts: that it was seen, and
/// until when its ticket was good. Nothing of what it did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    /// Still running when this was written.
    #[serde(default)]
    running: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Journal {
    seen: BTreeMap<Uuid, Seen>,
}

struct Running {
    cancel: Option<oneshot::Sender<String>>,
    lock: String,
    ai: bool,
}

struct Inner {
    config: Exec,
    /// The extension modules in place here, where this machine runs any.
    modules: Option<Modules>,
    sops: Sops,
    container_socket: String,
    /// Which agent this is and the key its tickets are signed with: known
    /// once the server has welcomed it.
    known: Mutex<(Option<Uuid>, Option<[u8; 32]>)>,
    /// How far the server's clock was ahead of this machine's when it
    /// last connected. A ticket's time is the server's.
    ahead: Mutex<time::Duration>,
    halt: Halt,
    journal_path: PathBuf,
    out: mpsc::Sender<Up>,
    journal: Mutex<Journal>,
    running: Mutex<HashMap<Uuid, Running>>,
    /// Results the server has not said it has, oldest first.
    kept: Mutex<Vec<(Uuid, OpResult)>>,
    connected: AtomicBool,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn known_of(identity: &Identity) -> (Option<Uuid>, Option<[u8; 32]>) {
    let key = identity
        .ticket_key
        .as_deref()
        .and_then(pilottree_proto::decode_key);
    (identity.agent_id, key)
}

/// Starts taking operations, if this machine takes any: its own kinds,
/// those of the extension modules it runs, or both.
#[must_use]
pub fn start(
    config: &Config,
    paths: &Paths,
    identity: &Identity,
    modules: Option<Modules>,
) -> Option<Handle> {
    if !config.takes_operations() && modules.is_none() {
        return None;
    }
    let mut exec = config.exec.clone();
    if !config.takes_operations() {
        // Only the modules' operations are done here.
        exec.capabilities.clear();
    }
    let journal_path = paths.state.join("operations.json");
    let mut journal: Journal = std::fs::read(&journal_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    // What was running when the agent last stopped did not finish under
    // its eyes: say so rather than nothing.
    let now = OffsetDateTime::now_utc();
    let mut kept = Vec::new();
    for (id, seen) in &mut journal.seen {
        if std::mem::take(&mut seen.running) {
            kept.push((
                *id,
                OpResult {
                    outcome: Outcome::Failed,
                    code: "interrupted".to_owned(),
                    reason:
                        "the agent stopped while this was running; whether it finished is not known"
                            .to_owned(),
                    finished_at: Some(now),
                    ..OpResult::default()
                },
            ));
        }
    }
    let (commands, received) = mpsc::channel(256);
    let (out, outbound) = mpsc::channel(256);
    let inner = Arc::new(Inner {
        config: exec,
        modules,
        sops: config.secrets.sops.clone(),
        container_socket: config.inventory.container_socket.clone(),
        known: Mutex::new(known_of(identity)),
        ahead: Mutex::new(time::Duration::ZERO),
        halt: Halt::new(&paths.state),
        journal_path,
        out,
        journal: Mutex::new(journal),
        running: Mutex::default(),
        kept: Mutex::new(kept),
        connected: AtomicBool::new(false),
    });
    inner.save();
    tokio::spawn(run(inner, received));
    Some(Handle { commands, outbound })
}

async fn run(inner: Arc<Inner>, mut commands: mpsc::Receiver<Command>) {
    let mut watch = tokio::time::interval(Duration::from_secs(1));
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(command) => inner.handle(command).await,
                None => return,
            },
            // A stop set on the machine ends what an AI has running here,
            // whether or not the server can be reached.
            _ = watch.tick() => {
                if inner.halt.is_set() {
                    inner.cancel_where(|running| running.ai, "an emergency stop was set on this machine");
                }
            }
        }
    }
}

impl Inner {
    fn save(&self) {
        let now = OffsetDateTime::now_utc();
        let mut journal = locked(&self.journal);
        journal
            .seen
            .retain(|_, seen| seen.running || seen.expires_at + REMEMBER > now);
        let bytes = serde_json::to_vec(&*journal).expect("always serialisable");
        if let Err(error) = write_private(&self.journal_path, &bytes) {
            tracing::error!(%error, "the list of operations seen could not be kept");
        }
    }

    async fn send(&self, message: Up) {
        if self.connected.load(Ordering::Relaxed) {
            let _ = self.out.send(message).await;
        }
    }

    fn cancel_where(&self, which: impl Fn(&Running) -> bool, reason: &str) {
        for running in locked(&self.running).values_mut() {
            if which(running)
                && let Some(cancel) = running.cancel.take()
            {
                let _ = cancel.send(reason.to_owned());
            }
        }
    }

    async fn handle(self: &Arc<Self>, command: Command) {
        match command {
            Command::Connected => {
                self.connected.store(true, Ordering::Relaxed);
                let waiting = locked(&self.kept).clone();
                for (id, result) in waiting {
                    let result = Box::new(result);
                    self.send(Up::OpResult { id, result }).await;
                }
            }
            Command::Disconnected => self.connected.store(false, Ordering::Relaxed),
            Command::Identity(identity, ahead) => {
                *locked(&self.known) = known_of(&identity);
                *locked(&self.ahead) = ahead;
            }
            Command::Ack { id } => locked(&self.kept).retain(|(kept, _)| *kept != id),
            Command::Cancel { id, reason } => {
                if let Some(running) = locked(&self.running).get_mut(&id)
                    && let Some(cancel) = running.cancel.take()
                {
                    let _ = cancel.send(reason);
                }
            }
            Command::Operation { ticket, signature } => self.take(&ticket, &signature).await,
        }
    }

    /// The checks, in order. `Err` carries the id when the ticket was
    /// genuine enough to have one.
    fn admit(&self, text: &str, signature: &str) -> Result<Ticket, (Option<Uuid>, Refusal)> {
        let none = |refusal: Refusal| (None, refusal);
        let (agent, key) = *locked(&self.known);
        let key = key.ok_or_else(|| {
            none(refuse(
                "no_key",
                "this machine was not told which key signs tickets; enrol it again",
            ))
        })?;
        let ticket = open(&key, text, signature).map_err(|error| none(error.into()))?;
        let id = Some(ticket.id);
        // An agent that does not know who it is acts on nothing.
        let agent = agent.ok_or_else(|| (id, TicketError::WrongAgent.into()))?;
        // (A server's clock so far off that the sum is no time at all is
        // not followed: the machine's own is used.)
        let here = OffsetDateTime::now_utc();
        let now = here.checked_add(*locked(&self.ahead)).unwrap_or(here);
        ticket
            .check(agent, now)
            .map_err(|error| (id, error.into()))?;
        if locked(&self.journal).seen.contains_key(&ticket.id) {
            return Err((
                id,
                refuse("replayed", "this operation has been asked for before"),
            ));
        }
        ticket
            .action
            .validate()
            .map_err(|reason| (id, refuse("invalid", reason)))?;
        let allowed = match (&ticket.action, &self.modules) {
            (Action::Extension { .. }, Some(modules)) => modules.allowed(&ticket),
            (Action::Extension { .. }, None) => Err(refuse(
                "not_allowed_here",
                "this machine's configuration runs no extension modules",
            )),
            _ => allowed_here(&self.config, &ticket),
        };
        allowed.map_err(|refusal| (id, refusal))?;
        if ticket.actor.kind == ActorKind::Ai && self.halt.is_set() {
            return Err((
                id,
                refuse(
                    "halted",
                    "an emergency stop is set on this machine: no AI acts here until it is lifted",
                ),
            ));
        }
        if !ticket.lock.is_empty()
            && locked(&self.running)
                .values()
                .any(|running| running.lock == ticket.lock)
        {
            return Err((
                id,
                refuse(
                    "busy",
                    "another operation on the same thing is still running",
                ),
            ));
        }
        Ok(ticket)
    }

    async fn take(self: &Arc<Self>, text: &str, signature: &str) {
        let ticket = match self.admit(text, signature) {
            Ok(ticket) => ticket,
            Err((id, refusal)) => {
                tracing::warn!(operation = ?id, code = refusal.code, reason = %refusal.reason, "an operation was refused");
                // Asked again for what was already done: say again how it
                // ended, if that is still known, rather than do it twice.
                let known = id.and_then(|id| {
                    locked(&self.kept)
                        .iter()
                        .find(|(kept, _)| *kept == id)
                        .map(|(_, result)| result.clone())
                });
                if let Some(id) = id {
                    if refusal.code == "replayed" {
                        if let Some(result) = known {
                            let result = Box::new(result);
                            self.send(Up::OpResult { id, result }).await;
                        }
                        return;
                    }
                    let now = OffsetDateTime::now_utc();
                    let result = Box::new(OpResult {
                        outcome: Outcome::Refused,
                        code: refusal.code.to_owned(),
                        reason: refusal.reason,
                        finished_at: Some(now),
                        ..OpResult::default()
                    });
                    self.send(Up::OpResult { id, result }).await;
                }
                return;
            }
        };
        let id = ticket.id;
        let (cancel, cancelled) = oneshot::channel();
        locked(&self.journal).seen.insert(
            id,
            Seen {
                expires_at: ticket.expires_at,
                running: true,
            },
        );
        self.save();
        locked(&self.running).insert(
            id,
            Running {
                cancel: Some(cancel),
                lock: ticket.lock.clone(),
                ai: ticket.actor.kind == ActorKind::Ai,
            },
        );
        tracing::info!(
            operation = %id, capability = %ticket.capability, kind = ticket.action.kind(),
            by = %ticket.actor.username, ai = ticket.actor.kind == ActorKind::Ai,
            approved_by = %ticket.approved_by_name, "an operation begins"
        );
        self.send(Up::OpStarted { id }).await;
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let started_at = OffsetDateTime::now_utc();
            let mut result = match (&ticket.action, &inner.modules) {
                (Action::Extension { .. }, Some(modules)) => {
                    modules.operate(&ticket, cancelled).await
                }
                _ => inner.perform(&ticket.action, cancelled).await,
            };
            result.started_at = Some(started_at);
            result.finished_at = Some(OffsetDateTime::now_utc());
            locked(&inner.running).remove(&id);
            if let Some(seen) = locked(&inner.journal).seen.get_mut(&id) {
                seen.running = false;
            }
            inner.save();
            {
                let mut kept = locked(&inner.kept);
                kept.push((id, result.clone()));
                let excess = kept.len().saturating_sub(MAX_KEPT);
                kept.drain(..excess);
            }
            tracing::info!(operation = %id, outcome = ?result.outcome, exit = ?result.exit_code, "an operation ended");
            let result = Box::new(result);
            inner.send(Up::OpResult { id, result }).await;
        });
    }

    async fn perform(&self, action: &Action, cancelled: oneshot::Receiver<String>) -> OpResult {
        let failed = |reason: String| OpResult {
            outcome: Outcome::Failed,
            reason,
            ..OpResult::default()
        };
        let refused = |refusal: Refusal| OpResult {
            outcome: Outcome::Refused,
            code: refusal.code.to_owned(),
            reason: refusal.reason,
            ..OpResult::default()
        };
        match action {
            Action::Exec {
                argv,
                cwd,
                stdin,
                env,
                secrets,
                timeout_seconds,
            } => {
                let mut env = env.clone();
                let mut values = Vec::new();
                for secret in secrets {
                    match crate::secrets::resolve(&self.sops, secret).await {
                        Ok(value) => {
                            values.push(value.clone());
                            env.insert(secret.name.clone(), value);
                        }
                        Err(reason) => {
                            return failed(format!(
                                "the secret {} could not be read: {reason}",
                                secret.name
                            ));
                        }
                    }
                }
                let cwd = if cwd.is_empty() {
                    self.config.cwd.clone()
                } else {
                    cwd.clone()
                };
                let mut result = run_program(
                    argv,
                    &cwd,
                    &env,
                    stdin,
                    Duration::from_secs(u64::from(*timeout_seconds)),
                    cancelled,
                )
                .await;
                // What a deployment was given must not come back in what it printed.
                if !values.is_empty() {
                    for text in [&mut result.stdout, &mut result.stderr] {
                        let mut masker = Masker::new(&values);
                        let mut shown = masker.feed(text.as_bytes());
                        shown.extend(masker.flush());
                        *text = String::from_utf8_lossy(&shown).into_owned();
                    }
                }
                result
            }
            Action::ReadFile { path, max_bytes } => {
                match read_file(&self.config.read_paths, Path::new(path), *max_bytes).await {
                    Ok((bytes, truncated)) => OpResult {
                        outcome: Outcome::Done,
                        content: Some(BASE64.encode(&bytes)),
                        truncated,
                        ..OpResult::default()
                    },
                    Err(Ok(refusal)) => refused(refusal),
                    Err(Err(reason)) => failed(reason),
                }
            }
            Action::WriteFile {
                path,
                content,
                mode,
            } => {
                let Ok(bytes) = BASE64.decode(content.as_bytes()) else {
                    return failed("what was to be written is not base64".to_owned());
                };
                match write_file(&self.config.write_paths, Path::new(path), &bytes, *mode).await {
                    Ok(()) => OpResult {
                        outcome: Outcome::Done,
                        ..OpResult::default()
                    },
                    Err(Ok(refusal)) => refused(refusal),
                    Err(Err(reason)) => failed(reason),
                }
            }
            Action::Service {
                manager,
                name,
                verb,
            } => match manager.as_str() {
                "systemd" => {
                    let mut argv = self.config.systemctl.clone();
                    argv.extend([verb.clone(), name.clone()]);
                    let none = BTreeMap::new();
                    run_program(&argv, "", &none, "", Duration::from_secs(120), cancelled).await
                }
                "container" => {
                    let path = format!("/containers/{name}/{verb}");
                    match container_api(&self.container_socket, "POST", &path).await {
                        // 304: it already is what was asked.
                        Ok((204 | 304, _)) => OpResult {
                            outcome: Outcome::Done,
                            exit_code: Some(0),
                            ..OpResult::default()
                        },
                        Ok((status, body)) => failed(format!(
                            "the container runtime answered {status}: {}",
                            runtime_message(&body)
                        )),
                        Err(reason) => failed(reason),
                    }
                }
                other => failed(format!("this agent does not know `{other}`")),
            },
            Action::Logs {
                manager,
                name,
                lines,
            } => match manager.as_str() {
                "systemd" => {
                    let mut argv = self.config.journalctl.clone();
                    argv.extend(
                        [
                            "--unit",
                            name,
                            "--lines",
                            &lines.to_string(),
                            "--no-pager",
                            "--output",
                            "short-iso",
                        ]
                        .map(str::to_owned),
                    );
                    let none = BTreeMap::new();
                    run_program(&argv, "", &none, "", Duration::from_secs(60), cancelled).await
                }
                "container" => {
                    let path = format!(
                        "/containers/{name}/logs?stdout=1&stderr=1&timestamps=1&tail={lines}"
                    );
                    match container_api(&self.container_socket, "GET", &path).await {
                        Ok((200, body)) => {
                            let (text, truncated) = container_log(&body);
                            OpResult {
                                outcome: Outcome::Done,
                                exit_code: Some(0),
                                stdout: text,
                                truncated,
                                ..OpResult::default()
                            }
                        }
                        Ok((status, body)) => failed(format!(
                            "the container runtime answered {status}: {}",
                            runtime_message(&body)
                        )),
                        Err(reason) => failed(reason),
                    }
                }
                other => failed(format!("this agent does not know `{other}`")),
            },
            Action::Extension { .. } => {
                failed("this machine's configuration runs no extension modules".to_owned())
            }
            Action::Unknown => failed("this agent does not know that kind of operation".to_owned()),
        }
    }
}

async fn read_bounded(mut pipe: impl tokio::io::AsyncRead + Unpin) -> (String, bool) {
    let mut kept = Vec::new();
    let mut more = false;
    let mut buffer = [0u8; 8192];
    // Read to the end even past what is kept, so that the program is never
    // blocked on a full pipe.
    while let Ok(n) = pipe.read(&mut buffer).await {
        if n == 0 {
            break;
        }
        let room = MAX_OUTPUT.saturating_sub(kept.len());
        kept.extend_from_slice(&buffer[..n.min(room)]);
        more |= n > room;
    }
    (String::from_utf8_lossy(&kept).into_owned(), more)
}

/// Ends a program and everything it started.
fn kill_group(pid: Option<u32>) {
    let pid = pid
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// Runs a program to its end, as this user, with nothing of this
/// process's environment, in a process group of its own so that all of it
/// can be stopped.
pub async fn run_program(
    argv: &[String],
    cwd: &str,
    extra_env: &BTreeMap<String, String>,
    stdin: &str,
    limit: Duration,
    cancelled: oneshot::Receiver<String>,
) -> OpResult {
    let me = myself();
    let mut env = base_env(&me);
    env.extend(extra_env.clone());
    // Where it runs: the directory asked for, which must be there; or the
    // agent's own, or failing that the root.
    let dir = if cwd.is_empty() {
        Some(me.home.clone())
            .filter(|home| home.is_dir())
            .unwrap_or_else(|| PathBuf::from("/"))
    } else {
        PathBuf::from(cwd)
    };
    if !dir.is_dir() {
        return OpResult {
            outcome: Outcome::Failed,
            reason: format!("the directory {} is not there", dir.display()),
            ..OpResult::default()
        };
    }
    let mut command = tokio::process::Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .env_clear()
        .envs(&env)
        .current_dir(dir)
        .stdin(if stdin.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return OpResult {
                outcome: Outcome::Failed,
                reason: format!("{} could not be started: {error}", argv[0]),
                ..OpResult::default()
            };
        }
    };
    let pid = child.id();
    if let Some(mut pipe) = child.stdin.take() {
        let text = stdin.to_owned();
        tokio::spawn(async move {
            let _ = pipe.write_all(text.as_bytes()).await;
            let _ = pipe.shutdown().await;
        });
    }
    let stdout = tokio::spawn(read_bounded(child.stdout.take().expect("piped")));
    let stderr = tokio::spawn(read_bounded(child.stderr.take().expect("piped")));
    let (outcome, exit_code, reason) = tokio::select! {
        status = child.wait() => match status {
            Ok(status) => (Outcome::Done, status.code(), String::new()),
            Err(error) => (Outcome::Failed, None, error.to_string()),
        },
        () = tokio::time::sleep(limit) => {
            kill_group(pid);
            let _ = child.wait().await;
            (Outcome::TimedOut, None, format!("it did not finish within {} seconds and was stopped", limit.as_secs()))
        }
        reason = cancelled => {
            kill_group(pid);
            let _ = child.wait().await;
            (Outcome::Cancelled, None, reason.unwrap_or_else(|_| "it was stopped".to_owned()))
        }
    };
    // What it started may hold the pipes open after it has gone.
    if outcome == Outcome::Done {
        kill_group(pid);
    }
    let (stdout, more_out) = stdout.await.unwrap_or_default();
    let (stderr, more_err) = stderr.await.unwrap_or_default();
    OpResult {
        outcome,
        exit_code,
        reason,
        stdout,
        stderr,
        truncated: more_out || more_err,
        ..OpResult::default()
    }
}

type Fault = Result<Refusal, String>;

/// The place a path really names, links followed, if it is within one of
/// the directories allowed.
fn within(roots: &[PathBuf], real: &Path, what: &str) -> Result<(), Refusal> {
    let allowed = roots.iter().any(|root| {
        // The root's own real place: `/var/log` may itself be a link.
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        below(&root, real)
    });
    if allowed {
        Ok(())
    } else {
        Err(refuse(
            "not_allowed_here",
            format!(
                "{} is not below a directory this machine's configuration lets PilotTree {what}",
                real.display()
            ),
        ))
    }
}

async fn read_file(
    roots: &[PathBuf],
    path: &Path,
    max_bytes: u32,
) -> Result<(Vec<u8>, bool), Fault> {
    let real =
        std::fs::canonicalize(path).map_err(|error| Err(format!("{}: {error}", path.display())))?;
    within(roots, &real, "read").map_err(Ok)?;
    let meta = std::fs::metadata(&real).map_err(|error| Err(error.to_string()))?;
    if !meta.is_file() {
        return Err(Err(format!("{} is not a file", real.display())));
    }
    let file = tokio::fs::File::open(&real)
        .await
        .map_err(|error| Err(format!("{}: {error}", real.display())))?;
    let limit = u64::from(max_bytes.min(MAX_READ_BYTES));
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| Err(format!("{}: {error}", real.display())))?;
    let truncated = bytes.len() as u64 > limit;
    bytes.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok((bytes, truncated))
}

async fn write_file(
    roots: &[PathBuf],
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), Fault> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Err("the path names no file".to_owned()));
    };
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(Err("the path must be plain".to_owned()));
    }
    // The directory must be there, and really be where it is allowed.
    let parent = std::fs::canonicalize(parent)
        .map_err(|error| Err(format!("{}: {error}", parent.display())))?;
    within(roots, &parent, "write").map_err(Ok)?;
    let target = parent.join(name);
    let existing = std::fs::symlink_metadata(&target).ok();
    if let Some(meta) = &existing
        && !meta.is_file()
    {
        // A link here would have the write land somewhere else.
        return Err(Err(format!("{} is not a plain file", target.display())));
    }
    let mode = match &existing {
        Some(meta) => meta.permissions().mode() & 0o777,
        None => mode.unwrap_or(0o644),
    };
    let temporary = parent.join(format!(".pilottree-{}.tmp", Uuid::new_v4().simple()));
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        // Either the old content or the new, never half of one.
        std::fs::rename(&temporary, &target)
    })();
    written.map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        Err(format!("{}: {error}", target.display()))
    })
}

/// One request to the container runtime's API socket: the status, and the
/// body. HTTP/1.0, so the answer is whole when the runtime hangs up.
async fn container_api(socket: &str, method: &str, path: &str) -> Result<(u16, Vec<u8>), String> {
    if socket.is_empty() {
        return Err("no container runtime is configured on this machine".to_owned());
    }
    let ask = async {
        let mut stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|error| format!("cannot open {socket}: {error}"))?;
        let request =
            format!("{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|error| format!("the container runtime did not take the request: {error}"))?;
        let mut answer = Vec::new();
        stream
            .take(u64::from(MAX_READ_BYTES) * 4)
            .read_to_end(&mut answer)
            .await
            .map_err(|error| format!("the container runtime's answer broke off: {error}"))?;
        Ok::<_, String>(answer)
    };
    let answer = tokio::time::timeout(Duration::from_secs(120), ask)
        .await
        .map_err(|_| "the container runtime did not answer in time".to_owned())??;
    let split = answer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("the container runtime's answer is not HTTP")?;
    let head = String::from_utf8_lossy(&answer[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("the container runtime's answer is not HTTP")?;
    Ok((status, answer[split + 4..].to_vec()))
}

/// What the runtime says went wrong: `{"message": "…"}`.
fn runtime_message(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(300).collect())
}

/// A container's log as text. The runtime sends it in frames — a byte for
/// the stream, three of nothing, four of length — unless the container
/// has a terminal, in which case it is plain.
#[must_use]
pub fn container_log(body: &[u8]) -> (String, bool) {
    let framed = body.len() >= 8 && body[0] <= 2 && body[1..4] == [0, 0, 0];
    let mut text = Vec::new();
    if framed {
        let mut rest = body;
        while rest.len() >= 8 && rest[0] <= 2 && rest[1..4] == [0, 0, 0] {
            let length = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
            let end = (8 + length).min(rest.len());
            text.extend_from_slice(&rest[8..end]);
            rest = &rest[end..];
        }
    } else {
        text.extend_from_slice(body);
    }
    let truncated = text.len() > MAX_OUTPUT;
    // The end is what matters of a log.
    let start = text.len().saturating_sub(MAX_OUTPUT);
    (
        String::from_utf8_lossy(&text[start..]).into_owned(),
        truncated,
    )
}

/// The capabilities, as a set, for a test or a summary.
#[must_use]
pub fn capabilities(config: &Exec) -> BTreeSet<String> {
    config.capabilities.iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pilottree_proto::operation::TicketActor;

    fn exec_ticket(argv: &[&str]) -> Ticket {
        Ticket {
            id: Uuid::new_v4(),
            agent: Uuid::from_u128(1),
            node: Uuid::from_u128(2),
            capability: EXEC.to_owned(),
            actor: TicketActor {
                kind: ActorKind::Person,
                account: Uuid::from_u128(3),
                username: "olivia".to_owned(),
                session: None,
            },
            approved_by: None,
            approved_by_name: String::new(),
            issued_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(2),
            lock: String::new(),
            action: Action::Exec {
                argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
                cwd: String::new(),
                stdin: String::new(),
                env: BTreeMap::new(),
                secrets: Vec::new(),
                timeout_seconds: 30,
            },
        }
    }

    fn config(capabilities: &[&str]) -> Exec {
        Exec {
            capabilities: capabilities.iter().map(|&c| c.to_owned()).collect(),
            ..Exec::default()
        }
    }

    fn code(result: Result<(), Refusal>) -> &'static str {
        result.map_or_else(|refusal| refusal.code, |()| "ok")
    }

    #[test]
    fn only_what_the_machine_lists_is_done_here() {
        let ticket = exec_ticket(&["uptime"]);
        // As installed: reading only.
        assert_eq!(
            code(allowed_here(&Exec::default(), &ticket)),
            "not_allowed_here"
        );
        assert_eq!(
            code(allowed_here(&config(&["read", "write"]), &ticket)),
            "not_allowed_here"
        );
        assert_eq!(code(allowed_here(&config(&["exec"]), &ticket)), "ok");
    }

    #[test]
    fn a_capability_covers_its_own_kind_of_operation_and_no_other() {
        let read = Action::ReadFile {
            path: "/var/log/syslog".to_owned(),
            max_bytes: 100,
        };
        let write = Action::WriteFile {
            path: "/srv/app/x".to_owned(),
            content: String::new(),
            mode: None,
        };
        let service = Action::Service {
            manager: "systemd".to_owned(),
            name: "nginx".to_owned(),
            verb: "restart".to_owned(),
        };
        let logs = Action::Logs {
            manager: "systemd".to_owned(),
            name: "nginx".to_owned(),
            lines: 10,
        };
        let exec = exec_ticket(&["uptime"]).action;
        let table = [
            (READ, &read, true),
            (READ, &logs, true),
            (READ, &exec, false),
            (READ, &write, false),
            (READ, &service, false),
            (WRITE, &write, true),
            (WRITE, &exec, false),
            (EXEC, &exec, true),
            (DEPLOY_SCRIPT, &exec, true),
            (EXEC, &write, false),
            (EXEC, &service, false),
            (SERVICE_CONTROL, &service, true),
            (SERVICE_CONTROL, &exec, false),
            ("grant.manage", &exec, false),
            (EXEC, &Action::Unknown, false),
        ];
        for (capability, action, expected) in table {
            assert_eq!(
                fits(capability, action),
                expected,
                "{capability} {}",
                action.kind()
            );
        }
        // A ticket that says "read" and carries a program is not run, even
        // on a machine that allows both.
        let mut ticket = exec_ticket(&["uptime"]);
        ticket.capability = READ.to_owned();
        assert_eq!(
            code(allowed_here(&config(&["read", "exec"]), &ticket)),
            "not_allowed_here"
        );
    }

    #[test]
    fn the_machine_says_how_much_an_ai_may_do_whatever_the_ticket_says() {
        let all = ["read", "write", "exec", "service.control", "deploy.script"];
        let by_ai = |capability: &str, action: Action, approved: bool| {
            let mut ticket = exec_ticket(&["uptime"]);
            ticket.capability = capability.to_owned();
            ticket.action = action;
            ticket.actor.kind = ActorKind::Ai;
            ticket.approved_by = approved.then(|| Uuid::from_u128(9));
            ticket
        };
        let run = || exec_ticket(&["uptime"]).action;
        let read = || Action::ReadFile {
            path: "/var/log/syslog".to_owned(),
            max_bytes: 100,
        };
        let with = |ai| Exec { ai, ..config(&all) };
        for approved in [false, true] {
            // Off: nothing, approved or not.
            assert_ne!(
                code(allowed_here(
                    &with(AiCap::Off),
                    &by_ai(READ, read(), approved)
                )),
                "ok"
            );
            assert_ne!(
                code(allowed_here(
                    &with(AiCap::Off),
                    &by_ai(EXEC, run(), approved)
                )),
                "ok"
            );
            // Read: reading, and nothing that changes, approved or not.
            assert_eq!(
                code(allowed_here(
                    &with(AiCap::Read),
                    &by_ai(READ, read(), approved)
                )),
                "ok"
            );
            assert_ne!(
                code(allowed_here(
                    &with(AiCap::Read),
                    &by_ai(EXEC, run(), approved)
                )),
                "ok"
            );
            // Full: whatever the ticket allows.
            assert_eq!(
                code(allowed_here(
                    &with(AiCap::Full),
                    &by_ai(EXEC, run(), approved)
                )),
                "ok"
            );
        }
        // Approval: a change only with a person named on the ticket.
        assert_eq!(
            code(allowed_here(
                &with(AiCap::Approval),
                &by_ai(READ, read(), false)
            )),
            "ok"
        );
        assert_eq!(
            code(allowed_here(
                &with(AiCap::Approval),
                &by_ai(EXEC, run(), false)
            )),
            "not_allowed_here"
        );
        assert_eq!(
            code(allowed_here(
                &with(AiCap::Approval),
                &by_ai(EXEC, run(), true)
            )),
            "ok"
        );
        // None of it is about people.
        for ai in [AiCap::Off, AiCap::Read, AiCap::Approval, AiCap::Full] {
            assert_eq!(
                code(allowed_here(&with(ai), &exec_ticket(&["uptime"]))),
                "ok"
            );
        }
        // Someone who is neither is nobody.
        let mut unknown = exec_ticket(&["uptime"]);
        unknown.actor.kind = ActorKind::Unknown;
        assert_ne!(code(allowed_here(&with(AiCap::Full), &unknown)), "ok");
    }

    #[test]
    fn programs_managers_time_and_environment_are_the_machines_to_limit() {
        let listed = Exec {
            programs: vec!["docker".to_owned(), "/usr/bin/uptime".to_owned()],
            max_seconds: 60,
            managers: vec!["systemd".to_owned()],
            ..config(&["exec", "service.control", "read", "deploy.script"])
        };
        assert_eq!(
            code(allowed_here(&listed, &exec_ticket(&["docker", "ps"]))),
            "ok"
        );
        assert_eq!(
            code(allowed_here(&listed, &exec_ticket(&["/usr/bin/uptime"]))),
            "ok"
        );
        // Named exactly as listed: another path is another program.
        for argv in [
            &["uptime"][..],
            &["/usr/bin/docker", "ps"],
            &["./docker"],
            &["sh", "-c", "docker ps"],
        ] {
            assert_eq!(
                code(allowed_here(&listed, &exec_ticket(argv))),
                "not_allowed_here",
                "{argv:?}"
            );
        }
        // No longer than the machine gives.
        let mut long = exec_ticket(&["docker", "ps"]);
        if let Action::Exec {
            timeout_seconds, ..
        } = &mut long.action
        {
            *timeout_seconds = 61;
        }
        assert_eq!(code(allowed_here(&listed, &long)), "not_allowed_here");

        // A manager the machine did not list.
        let mut restart = exec_ticket(&["x"]);
        restart.capability = SERVICE_CONTROL.to_owned();
        restart.action = Action::Service {
            manager: "container".to_owned(),
            name: "web".to_owned(),
            verb: "restart".to_owned(),
        };
        assert_eq!(code(allowed_here(&listed, &restart)), "not_allowed_here");
        restart.action = Action::Service {
            manager: "systemd".to_owned(),
            name: "web".to_owned(),
            verb: "restart".to_owned(),
        };
        assert_eq!(code(allowed_here(&listed, &restart)), "ok");

        // An environment comes only with a deployment command.
        let mut with_env = exec_ticket(&["docker", "ps"]);
        if let Action::Exec { env, .. } = &mut with_env.action {
            env.insert("PATH".to_owned(), "/tmp".to_owned());
        }
        assert_eq!(code(allowed_here(&listed, &with_env)), "not_allowed_here");
        with_env.capability = DEPLOY_SCRIPT.to_owned();
        // And even then not one that would make a listed program another:
        // where programs are found, what one loads, what a shell runs first.
        assert_eq!(code(allowed_here(&listed, &with_env)), "not_allowed_here");
        for name in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "PS4",
            "IFS",
        ] {
            let mut redirected = exec_ticket(&["docker", "ps"]);
            redirected.capability = DEPLOY_SCRIPT.to_owned();
            if let Action::Exec { env, .. } = &mut redirected.action {
                env.insert(name.to_owned(), "/tmp/x".to_owned());
            }
            assert_eq!(
                code(allowed_here(&listed, &redirected)),
                "not_allowed_here",
                "{name}"
            );
        }
        let mut told = exec_ticket(&["docker", "ps"]);
        told.capability = DEPLOY_SCRIPT.to_owned();
        if let Action::Exec { env, .. } = &mut told.action {
            env.insert("PILOTTREE_VERSION".to_owned(), "1.4.0".to_owned());
            env.insert("APP_ENV".to_owned(), "staging".to_owned());
        }
        assert_eq!(code(allowed_here(&listed, &told)), "ok");
        // A machine that lists no programs lets any be run, and so has
        // nothing for an environment to get around.
        let mut anything = listed.clone();
        anything.programs.clear();
        assert_eq!(code(allowed_here(&anything, &with_env)), "ok");
    }

    #[test]
    fn below_is_by_whole_parts() {
        assert!(below(Path::new("/var/log"), Path::new("/var/log")));
        assert!(below(
            Path::new("/var/log"),
            Path::new("/var/log/nginx/access.log")
        ));
        assert!(!below(Path::new("/var/log"), Path::new("/var/logs/x")));
        assert!(!below(Path::new("/var/log"), Path::new("/var")));
        assert!(below(Path::new("/"), Path::new("/etc/hostname")));
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pt-ops-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    #[tokio::test]
    async fn a_file_is_read_only_where_the_machine_allows_whatever_a_link_says() {
        let dir = scratch();
        let (open, closed) = (dir.join("open"), dir.join("closed"));
        std::fs::create_dir_all(&open).unwrap();
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::write(open.join("log.txt"), b"0123456789").unwrap();
        std::fs::write(closed.join("key"), b"private").unwrap();
        std::os::unix::fs::symlink(closed.join("key"), open.join("link")).unwrap();
        let roots = [open.clone()];

        assert_eq!(
            read_file(&roots, &open.join("log.txt"), 100).await,
            Ok((b"0123456789".to_vec(), false))
        );
        // No more than asked, and it is said that there was more.
        assert_eq!(
            read_file(&roots, &open.join("log.txt"), 4).await,
            Ok((b"0123".to_vec(), true))
        );
        // Outside, directly or through a link that lies inside.
        for path in [closed.join("key"), open.join("link")] {
            let refused = read_file(&roots, &path, 100).await.unwrap_err().unwrap();
            assert_eq!(refused.code, "not_allowed_here", "{}", path.display());
        }
        // Nothing listed: nowhere.
        assert!(read_file(&[], &open.join("log.txt"), 100).await.is_err());
        // Not there, or not a file: a failure, not a refusal.
        assert!(
            read_file(&roots, &open.join("missing"), 100)
                .await
                .unwrap_err()
                .is_err()
        );
        assert!(read_file(&roots, &open, 100).await.unwrap_err().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_file_is_written_whole_where_the_machine_allows_and_never_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let (open, closed) = (dir.join("open"), dir.join("closed"));
        std::fs::create_dir_all(&open).unwrap();
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::write(closed.join("victim"), b"untouched").unwrap();
        let roots = [open.clone()];
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        write_file(&roots, &open.join("new.conf"), b"first", Some(0o600))
            .await
            .unwrap();
        assert_eq!(std::fs::read(open.join("new.conf")).unwrap(), b"first");
        assert_eq!(mode(&open.join("new.conf")), 0o600);
        // Written again: the content changes, its permissions do not.
        write_file(&roots, &open.join("new.conf"), b"second", Some(0o644))
            .await
            .unwrap();
        assert_eq!(std::fs::read(open.join("new.conf")).unwrap(), b"second");
        assert_eq!(mode(&open.join("new.conf")), 0o600);
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(&open).unwrap().count(), 1);

        // Outside.
        let refused = write_file(&roots, &closed.join("x"), b"x", None)
            .await
            .unwrap_err()
            .unwrap();
        assert_eq!(refused.code, "not_allowed_here");
        // A link inside that points outside: the write does not follow it.
        std::os::unix::fs::symlink(closed.join("victim"), open.join("link")).unwrap();
        assert!(
            write_file(&roots, &open.join("link"), b"overwritten", None)
                .await
                .unwrap_err()
                .is_err()
        );
        assert_eq!(std::fs::read(closed.join("victim")).unwrap(), b"untouched");
        // A directory linked in from outside is outside.
        std::os::unix::fs::symlink(&closed, open.join("way-out")).unwrap();
        let refused = write_file(&roots, &open.join("way-out/x"), b"x", None)
            .await
            .unwrap_err()
            .unwrap();
        assert_eq!(refused.code, "not_allowed_here");
        // A directory that is not there is not made.
        assert!(
            write_file(&roots, &open.join("no/such/file"), b"x", None)
                .await
                .unwrap_err()
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    #[tokio::test]
    async fn a_program_gets_its_arguments_as_given_and_none_of_the_agents_environment() {
        let none = BTreeMap::new();
        let (_keep, never) = oneshot::channel();
        let script = "printf '%s|' \"$@\"; echo; echo \"home=$HOME cargo=${CARGO_MANIFEST_DIR:-none}\"; echo oops >&2; exit 3";
        let result = run_program(
            &argv(&["sh", "-c", script, "sh", "a b", "$(id)", "; reboot"]),
            "",
            &none,
            "",
            Duration::from_secs(20),
            never,
        )
        .await;
        assert_eq!(result.outcome, Outcome::Done);
        assert_eq!(result.exit_code, Some(3));
        let mut lines = result.stdout.lines();
        // Nothing was read by a shell on the way: each argument is itself.
        assert_eq!(lines.next(), Some("a b|$(id)|; reboot|"));
        // This test's own environment has the variable; the program's has not.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(lines.next().unwrap().ends_with("cargo=none"));
        assert_eq!(result.stderr, "oops\n");
        assert!(!result.truncated);

        // A program that is not there: a failure that says so.
        let (_keep, never) = oneshot::channel();
        let missing = run_program(
            &argv(&["/no/such/program"]),
            "",
            &none,
            "",
            Duration::from_secs(5),
            never,
        )
        .await;
        assert_eq!(missing.outcome, Outcome::Failed);
        assert!(missing.reason.contains("/no/such/program"));
        // Nor a directory that is not there.
        let (_keep, never) = oneshot::channel();
        let nowhere = run_program(
            &argv(&["true"]),
            "/no/such/dir",
            &none,
            "",
            Duration::from_secs(5),
            never,
        )
        .await;
        assert_eq!(nowhere.outcome, Outcome::Failed);
        assert!(nowhere.reason.contains("/no/such/dir"));
    }

    #[tokio::test]
    async fn a_program_is_stopped_with_all_it_started_when_its_time_is_up_or_it_is_cancelled() {
        let dir = scratch();
        let none = BTreeMap::new();
        // It starts another program that would write a file later.
        let late = dir.join("late");
        let script = format!("(sleep 2; touch {}) & sleep 30", late.display());
        let (_keep, never) = oneshot::channel();
        let started = std::time::Instant::now();
        let result = run_program(
            &argv(&["sh", "-c", &script]),
            "",
            &none,
            "",
            Duration::from_secs(1),
            never,
        )
        .await;
        assert_eq!(result.outcome, Outcome::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));

        let (cancel, cancelled) = oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = cancel.send("an emergency stop".to_owned());
        });
        let result = run_program(
            &argv(&["sh", "-c", &script]),
            "",
            &none,
            "",
            Duration::from_secs(30),
            cancelled,
        )
        .await;
        assert_eq!(result.outcome, Outcome::Cancelled);
        assert_eq!(result.reason, "an emergency stop");
        // What either had started is gone too.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!late.exists(), "a child outlived its parent");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn only_so_much_of_what_a_program_writes_is_kept() {
        let none = BTreeMap::new();
        let (_keep, never) = oneshot::channel();
        let result = run_program(
            &argv(&["sh", "-c", "head -c 2000000 /dev/zero | tr '\\0' x"]),
            "",
            &none,
            "",
            Duration::from_secs(30),
            never,
        )
        .await;
        assert_eq!(result.outcome, Outcome::Done);
        assert_eq!(result.stdout.len(), MAX_OUTPUT);
        assert!(result.truncated);
    }

    #[test]
    fn a_containers_log_is_read_framed_or_plain() {
        let mut framed = Vec::new();
        for (stream, text) in [(1u8, "out line\n"), (2, "err line\n")] {
            framed.extend([stream, 0, 0, 0]);
            framed.extend((text.len() as u32).to_be_bytes());
            framed.extend(text.as_bytes());
        }
        assert_eq!(
            container_log(&framed),
            ("out line\nerr line\n".to_owned(), false)
        );
        assert_eq!(
            container_log(b"plain, from a terminal\n"),
            ("plain, from a terminal\n".to_owned(), false)
        );
        assert_eq!(container_log(b""), (String::new(), false));
        // A frame that claims more than there is does not reach past the end.
        let mut short = vec![1, 0, 0, 0, 0, 0, 0, 99];
        short.extend(b"abc");
        assert_eq!(container_log(&short).0, "abc");
    }
}
