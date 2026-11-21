//! The agent at work: connect, say what this machine allows, then report
//! until told to stop — and connect again whenever the connection is lost.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use pilottree_proto::message::{Down, Heartbeat, Hello, RejectCode, Up, UpdateMode, Welcome};
use serde_json::json;
use time::OffsetDateTime;
use tokio::signal::unix::{Signal, SignalKind, signal};

use crate::browser;
use crate::config::{Config, Paths};
use crate::extensions;
use crate::halt::Halt;
use crate::identity::Identity;
use crate::inventory::Collector;
use crate::link::{Link, LinkError};
use crate::ops;
use crate::sessions::{self, Command};
use crate::spool::Spool;
use crate::update::{self, Download, Marker, Progress};

/// The version of this program. A build may be stamped with another (the
/// tests of updating need two).
pub const VERSION: &str = match option_env!("PILOTTREE_BUILD_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

/// How the agent's work ended.
pub enum Exit {
    /// Asked to stop.
    Stopped,
    /// Another program is to take this one's place: run it.
    Replace(PathBuf),
}

enum Ended {
    Stop,
    Replace,
    Lost(LinkError),
}

pub struct Agent {
    config: Config,
    paths: Paths,
    identity: Identity,
    spool: Spool,
    collector: Collector,
    exe: PathBuf,
    updates: UpdateMode,
    started_at: OffsetDateTime,
    /// Since when the server has been out of reach, having been reached before.
    lost_at: Option<OffsetDateTime>,
    /// The sessions on this machine, where it hosts any. They are looked
    /// after whether or not the server can be reached.
    sessions: Option<sessions::Handle>,
    /// The operations the server asks for, where this machine takes any.
    ops: Option<ops::Handle>,
    /// People's own browsers, where this machine runs any.
    browsers: Option<browser::Handle>,
    /// Extension modules, where this machine runs any.
    extensions: Option<extensions::Handle>,
    /// The machine's own emergency stop, and whether the server has been
    /// told how it stands.
    halt: Halt,
    halt_said: Option<bool>,
    /// How far the server's clock was ahead of this machine's at the last
    /// welcome.
    server_ahead: time::Duration,
}

/// The next thing the sessions or the operations have to say, if this
/// machine has either.
async fn said(outbound: Option<&mut tokio::sync::mpsc::Receiver<Up>>) -> Up {
    match outbound {
        Some(outbound) => match outbound.recv().await {
            Some(message) => message,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

/// Waits longer after each failure, up to a minute, never in step with
/// other agents.
struct Backoff(u32);

impl Backoff {
    fn next(&mut self) -> Duration {
        let exponent = self.0.min(6);
        self.0 += 1;
        let base = 1u64 << exponent;
        // Spread by the process and the clock: good enough to keep a
        // hundred agents from knocking at the same instant.
        let nanos = u64::from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.subsec_nanos()),
        );
        let jitter = (nanos ^ u64::from(std::process::id())) % 1000;
        Duration::from_millis((base * 1000).min(60_000) + jitter)
    }
}

impl Agent {
    pub fn new(config: Config, paths: Paths, identity: Identity, exe: PathBuf) -> Self {
        let updates = config.limits(update::can_replace(&exe)).updates;
        Self {
            collector: Collector::new(&config),
            spool: Spool::open(&paths.state),
            halt: Halt::new(&paths.state),
            config,
            paths,
            identity,
            exe,
            updates,
            started_at: OffsetDateTime::now_utc(),
            lost_at: None,
            sessions: None,
            ops: None,
            browsers: None,
            extensions: None,
            halt_said: None,
            server_ahead: time::Duration::ZERO,
        }
    }

    /// Hands a message of the server's to the operations.
    async fn ask(&self, command: ops::Command) {
        if let Some(handle) = &self.ops {
            let _ = handle.commands.send(command).await;
        }
    }

    /// Hands a message of the server's to the extension modules.
    async fn extend(&self, command: extensions::Command) {
        if let Some(handle) = &self.extensions {
            let _ = handle.commands.send(command).await;
        }
    }

    /// Hands a message of the server's to the browsers.
    async fn show(&self, command: browser::Command) {
        if let Some(handle) = &self.browsers {
            let _ = handle.commands.send(command).await;
        }
    }

    /// Hands a message of the server's to the sessions.
    async fn tell(&self, command: Command) {
        if let Some(handle) = &self.sessions {
            let _ = handle.commands.send(command).await;
        }
    }

    fn hello(&self, probe: bool) -> Hello {
        let mut limits = self.config.limits(true);
        limits.updates = self.updates;
        Hello {
            protocol: pilottree_proto::PROTOCOL,
            version: VERSION.to_owned(),
            target: pilottree_proto::target(),
            enroll: self.identity.pending_secret.clone(),
            probe,
            host: self.collector.host(),
            limits,
            started_at: self.started_at,
        }
    }

    /// Connects once and is welcomed, or says why not. For `enroll` and for
    /// a new program's check of itself.
    pub async fn check_in(&mut self, probe: bool) -> Result<Welcome, LinkError> {
        let mut link = Link::open(&self.identity, &self.config).await?;
        let welcome = link.greet(self.hello(probe)).await?;
        if !probe {
            self.remember(&welcome);
            let reason = "checked in".to_owned();
            let _ = link.send(&Up::Bye { reason }).await;
        }
        link.close().await;
        Ok(welcome)
    }

    /// Keeps what the server said that outlives the connection.
    fn remember(&mut self, welcome: &Welcome) {
        let update_key = (!welcome.update_key.is_empty()).then(|| welcome.update_key.clone());
        // The key tickets are signed with is taken once and kept: a server
        // that names another later is not believed.
        let ticket_key = (!welcome.ticket_key.is_empty()).then(|| welcome.ticket_key.clone());
        let pin = match (&self.identity.ticket_key, &ticket_key) {
            (None, Some(_)) => true,
            (Some(pinned), Some(told)) if pinned != told => {
                tracing::error!(
                    "the server names another key for operation tickets than the one this machine was told when it enrolled; \
                     its tickets will not be acted on until the agent is enrolled again"
                );
                false
            }
            _ => false,
        };
        let changed = self.identity.agent_id != Some(welcome.agent_id)
            || self.identity.pending_secret.is_some()
            || self.identity.update_key != update_key
            || pin;
        if changed {
            if pin {
                self.identity.ticket_key = ticket_key;
            }
            self.identity.agent_id = Some(welcome.agent_id);
            self.identity.pending_secret = None;
            self.identity.update_key = update_key;
            if let Err(error) = self.identity.save(&self.paths.state) {
                tracing::error!(%error, "the agent's identity could not be saved");
            }
        }
        self.spool.acknowledge(welcome.acked_event_seq);
        self.server_ahead = welcome.server_time.map_or(time::Duration::ZERO, |server| {
            server - OffsetDateTime::now_utc()
        });
    }

    /// Runs until asked to stop or to make way for a newer program.
    pub async fn run(mut self) -> Result<Exit, std::io::Error> {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;

        // A new program on probation counts its starts; an old one that
        // finds the note of a failed attempt clears it.
        let mut probation = Marker::load(&self.paths.state);
        match &mut probation {
            Some(marker) if marker.to == VERSION => {
                marker.starts += 1;
                let _ = marker.save(&self.paths.state);
            }
            Some(_) => {
                Marker::clear(&self.paths.state);
                probation = None;
            }
            None => {}
        }

        // From here on the sessions are looked after, connected or not.
        self.sessions = sessions::start(&self.config, &self.paths, &self.identity, &self.exe);
        self.extensions = extensions::start(&self.config, &self.paths);
        let modules = self
            .extensions
            .as_ref()
            .map(|handle| handle.modules.clone());
        self.ops = ops::start(&self.config, &self.paths, &self.identity, modules);
        self.browsers = browser::start(&self.config);
        let boot = self.collector.host().boot_id;
        self.spool.push(
            "started",
            json!({ "version": VERSION, "boot_id": boot }),
            OffsetDateTime::now_utc(),
        );
        let mut backoff = Backoff(0);
        loop {
            if let Some(marker) = &probation
                && marker.expired(OffsetDateTime::now_utc())
            {
                return Ok(self.give_way(marker));
            }
            let ended = self
                .session(&mut terminate, &mut interrupt, &mut backoff, &mut probation)
                .await;
            let error = match ended {
                Ended::Stop => return Ok(Exit::Stopped),
                Ended::Replace => return Ok(Exit::Replace(self.exe.clone())),
                Ended::Lost(error) => error,
            };
            // Refused outright: asking again at once would not change the answer.
            let wait = match &error {
                LinkError::Rejected(reject)
                    if matches!(
                        reject.code,
                        RejectCode::Revoked | RejectCode::UnknownAgent | RejectCode::InvalidCode
                    ) =>
                {
                    Duration::from_secs(300)
                }
                LinkError::WrongServer => Duration::from_secs(300),
                _ => backoff.next(),
            };
            tracing::warn!(%error, retry_in = ?wait, "not connected to the server");
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = terminate.recv() => return Ok(Exit::Stopped),
                _ = interrupt.recv() => return Ok(Exit::Stopped),
            }
        }
    }

    /// A new program that did not reach the server puts the old one back.
    fn give_way(&mut self, marker: &Marker) -> Exit {
        let reason = "the new version did not reach the server";
        tracing::error!(from = %marker.from, to = %marker.to, "{reason}; going back to the old version");
        match update::roll_back(&self.exe) {
            Ok(()) => {
                self.spool.push(
                    "update_failed",
                    json!({ "version": marker.to, "reason": reason, "rolled_back_to": marker.from }),
                    OffsetDateTime::now_utc(),
                );
                Exit::Replace(self.exe.clone())
            }
            Err(error) => {
                // Nothing to go back to: carry on as the new version.
                tracing::error!(%error, "could not go back");
                Marker::clear(&self.paths.state);
                Exit::Replace(self.exe.clone())
            }
        }
    }

    async fn session(
        &mut self,
        terminate: &mut Signal,
        interrupt: &mut Signal,
        backoff: &mut Backoff,
        probation: &mut Option<Marker>,
    ) -> Ended {
        let mut link = match Link::open(&self.identity, &self.config).await {
            Ok(link) => link,
            Err(error) => return Ended::Lost(error),
        };
        let welcome = match link.greet(self.hello(false)).await {
            Ok(welcome) => welcome,
            Err(error) => return Ended::Lost(error),
        };
        self.remember(&welcome);
        backoff.0 = 0;
        tracing::info!(server = %welcome.server_version, name = %welcome.name, "connected");

        let now = OffsetDateTime::now_utc();
        if let Some(marker) = probation.take() {
            // The new program reached the server: it stays.
            Marker::clear(&self.paths.state);
            self.spool.push(
                "update_applied",
                json!({ "from": marker.from, "to": marker.to }),
                now,
            );
        }
        if let Some(since) = self.lost_at.take() {
            let seconds = (now - since).whole_seconds();
            self.spool
                .push("connection_lost", json!({ "seconds": seconds }), now);
        }

        let identity = Box::new(self.identity.clone());
        self.ask(ops::Command::Identity(identity, self.server_ahead))
            .await;
        self.tell(Command::Connected).await;
        self.ask(ops::Command::Connected).await;
        self.extend(extensions::Command::Connected).await;
        self.halt_said = None;
        let ended = self
            .converse(&mut link, &welcome, terminate, interrupt)
            .await;
        self.tell(Command::Disconnected).await;
        self.ask(ops::Command::Disconnected).await;
        self.show(browser::Command::Disconnected).await;
        if matches!(ended, Ended::Lost(_)) {
            self.lost_at = Some(OffsetDateTime::now_utc());
        }
        link.close().await;
        ended
    }

    async fn converse(
        &mut self,
        link: &mut Link,
        welcome: &Welcome,
        terminate: &mut Signal,
        interrupt: &mut Signal,
    ) -> Ended {
        macro_rules! send {
            ($message:expr) => {
                if let Err(error) = link.send(&$message).await {
                    return Ended::Lost(error);
                }
            };
        }
        // What the server has not seen yet, oldest first.
        for event in self.spool.waiting().to_vec() {
            send!(Up::Event(event));
        }

        let beat = Duration::from_secs(u64::from(welcome.heartbeat_seconds.clamp(1, 300)));
        let mut heartbeat = tokio::time::interval(beat);
        let mut inventory = tokio::time::interval(Duration::from_secs(u64::from(
            welcome.inventory_seconds.clamp(5, 3600),
        )));
        let mut heard = Instant::now();
        let mut seq = 0u64;
        let mut download: Option<Download> = None;
        let mut stop_watch = tokio::time::interval(Duration::from_secs(2));
        // The tunnels that lead into a browser rather than to a session.
        let mut into_browsers: std::collections::HashSet<uuid::Uuid> =
            std::collections::HashSet::new();

        loop {
            tokio::select! {
                _ = heartbeat.tick() => {
                    // The server answers every heartbeat; silence means the
                    // connection is dead whatever the socket says.
                    if heard.elapsed() > beat * 3 {
                        return Ended::Lost(LinkError::Timeout);
                    }
                    seq += 1;
                    send!(Up::Heartbeat(Heartbeat { seq, load: self.collector.load() }));
                }
                _ = inventory.tick() => {
                    let report = self.collector.collect().await;
                    send!(Up::Inventory(Box::new(report)));
                }
                message = said(self.sessions.as_mut().map(|handle| &mut handle.outbound)) => send!(message),
                message = said(self.ops.as_mut().map(|handle| &mut handle.outbound)) => send!(message),
                message = said(self.extensions.as_mut().map(|handle| &mut handle.outbound)) => send!(message),
                message = said(self.browsers.as_mut().map(|handle| &mut handle.outbound)) => {
                    if let Up::TunnelClosed { tunnel, .. } = &message {
                        into_browsers.remove(tunnel);
                    }
                    send!(message);
                }
                // The machine's own stop: the server is told when it is
                // set or lifted. It is in force here whether told or not.
                _ = stop_watch.tick() => {
                    let stop = self.halt.read();
                    if self.halt_said != Some(stop.is_some()) {
                        self.halt_said = Some(stop.is_some());
                        let reason = stop.as_ref().map(|stop| stop.reason.clone()).unwrap_or_default();
                        send!(Up::LocalHalt { halted: stop.is_some(), reason });
                    }
                }
                message = link.receive() => {
                    let message = match message {
                        Ok(message) => message,
                        Err(error) => return Ended::Lost(error),
                    };
                    heard = Instant::now();
                    match message {
                        Down::Ack { seq } => self.spool.acknowledge(seq),
                        Down::RefreshInventory => inventory.reset_immediately(),
                        Down::Watch { files } => {
                            if self.collector.watch(files) {
                                inventory.reset_immediately();
                            }
                        }
                        Down::Ping { id } => send!(Up::Pong { id }),
                        Down::UpdateOffer { manifest, signature, release_signature } => {
                            let trusted =
                                update::trusted_keys(&self.config, &self.identity, update::RELEASE_KEY);
                            let considered = update::consider(
                                &trusted, self.updates, VERSION, &manifest, &[&signature, &release_signature],
                            )
                            .and_then(|()| Download::start(&self.exe, manifest.clone()));
                            match considered {
                                Ok(started) => {
                                    tracing::info!(version = %manifest.version, "fetching a newer version");
                                    send!(Up::FetchUpdate {
                                        version: manifest.version.clone(),
                                        target: manifest.target.clone(),
                                        offset: 0,
                                    });
                                    download = Some(started);
                                }
                                Err(reason) => {
                                    tracing::warn!(version = %manifest.version, %reason, "an update was refused");
                                    let event = self.spool.push(
                                        "update_refused",
                                        json!({ "version": manifest.version, "reason": reason }),
                                        OffsetDateTime::now_utc(),
                                    );
                                    send!(Up::Event(event));
                                }
                            }
                        }
                        Down::UpdateChunk { version, offset, data, last } => {
                            let Some(mut current) = download.take() else { continue };
                            let outcome = match current.accept(&version, offset, &data, last) {
                                Ok(Progress::More(next)) => {
                                    send!(Up::FetchUpdate {
                                        version: current.manifest.version.clone(),
                                        target: current.manifest.target.clone(),
                                        offset: next,
                                    });
                                    download = Some(current);
                                    continue;
                                }
                                Ok(Progress::Complete) => self.install(&current).await,
                                Err(reason) => Err(reason),
                            };
                            match outcome {
                                Ok(()) => {
                                    // The new program is in place: it runs next whether
                                    // or not the server hears this goodbye.
                                    let reason = "updating".to_owned();
                                    let _ = link.send(&Up::Bye { reason }).await;
                                    return Ended::Replace;
                                }
                                Err(reason) => {
                                    tracing::warn!(%reason, "an update failed");
                                    let event = self.spool.push(
                                        "update_failed",
                                        json!({ "version": current.manifest.version, "reason": reason }),
                                        OffsetDateTime::now_utc(),
                                    );
                                    current.discard();
                                    send!(Up::Event(event));
                                }
                            }
                        }
                        Down::UpdateUnavailable { version } => {
                            if let Some(current) = download.take() {
                                current.discard();
                                let event = self.spool.push(
                                    "update_failed",
                                    json!({ "version": version, "reason": "the server no longer has this version" }),
                                    OffsetDateTime::now_utc(),
                                );
                                send!(Up::Event(event));
                            }
                        }
                        Down::Sessions { sessions } => self.tell(Command::Sessions(sessions)).await,
                        Down::SessionPurge { session } => self.tell(Command::Purge(session)).await,
                        Down::UserLock { user } => self.tell(Command::UserLock(user)).await,
                        Down::TermOpen { term, session, size, write } => {
                            if self.sessions.is_some() {
                                self.tell(Command::TermOpen { term, session, size, write }).await;
                            } else {
                                let reason = "this machine hosts no sessions".to_owned();
                                send!(Up::TermClosed { term, reason });
                            }
                        }
                        Down::TermInput { term, data } => {
                            if let Ok(data) = data_encoding::BASE64.decode(data.as_bytes()) {
                                self.tell(Command::TermInput { term, data }).await;
                            }
                        }
                        Down::TermResize { term, size } => self.tell(Command::TermResize { term, size }).await,
                        Down::TermClose { term } => self.tell(Command::TermClose { term }).await,
                        Down::TermAck { term, bytes } => self.tell(Command::TermAck { term, bytes }).await,
                        Down::SecretReveal { request, secret } => {
                            if self.sessions.is_some() {
                                self.tell(Command::Reveal { request, secret }).await;
                            } else {
                                let error = "this machine reads no secrets".to_owned();
                                send!(Up::SecretRevealed { request, value: None, error });
                            }
                        }
                        Down::Operation { ticket, signature } => {
                            self.ask(ops::Command::Operation { ticket, signature }).await;
                        }
                        Down::OpCancel { id, reason } => self.ask(ops::Command::Cancel { id, reason }).await,
                        Down::OpAck { id } => self.ask(ops::Command::Ack { id }).await,
                        Down::ToolResult { call, result, error } => {
                            self.tell(Command::ToolResult { call, result, error }).await;
                        }
                        Down::Kept { key } => self.tell(Command::Kept(key)).await,
                        Down::TurnRevert { revert } => self.tell(Command::TurnRevert(revert)).await,
                        Down::Deliver { deliver } => self.tell(Command::Deliver(deliver)).await,
                        Down::Tell { request, session, text } => {
                            if self.sessions.is_some() {
                                self.tell(Command::Tell { request, session, text }).await;
                            } else {
                                let error = "this machine hosts no sessions".to_owned();
                                send!(Up::Told { request, session, error });
                            }
                        }
                        Down::BranchPush { request, session } => {
                            self.tell(Command::BranchPush { request, session }).await;
                        }
                        Down::TunnelOpen { tunnel, session, port } => {
                            if self.sessions.is_some() {
                                self.tell(Command::TunnelOpen { tunnel, session, port }).await;
                            } else {
                                let reason = "this machine hosts no sessions".to_owned();
                                send!(Up::TunnelClosed { tunnel, reason });
                            }
                        }
                        Down::Extensions { extensions } => {
                            if self.extensions.is_some() {
                                self.extend(extensions::Command::Extensions(extensions)).await;
                            } else if !extensions.is_empty() {
                                // Said rather than left unanswered: this
                                // machine's configuration runs none.
                                let extensions = extensions
                                    .into_iter()
                                    .map(|spec| pilottree_proto::extension::ExtensionState {
                                        id: spec.package.id,
                                        version: spec.package.version,
                                        state: pilottree_proto::extension::ExtensionRun::Refused,
                                        code: "not_allowed_here".to_owned(),
                                        error: "this machine's configuration runs no extension modules".to_owned(),
                                        ..Default::default()
                                    })
                                    .collect();
                                send!(Up::Extensions { extensions });
                            }
                        }
                        Down::ExtensionChunk { id, version, offset, data, last } => {
                            self.extend(extensions::Command::Chunk { id, version, offset, data, last }).await;
                        }
                        Down::ExtensionUnavailable { id, version } => {
                            self.extend(extensions::Command::Unavailable { id, version }).await;
                        }
                        Down::Browsers { browsers } => {
                            if self.browsers.is_some() {
                                self.show(browser::Command::Browsers(browsers)).await;
                            }
                        }
                        Down::BrowserPurge { browser } => {
                            if self.browsers.is_some() {
                                self.show(browser::Command::Purge(browser)).await;
                            } else {
                                let error = "this machine runs no browsers".to_owned();
                                send!(Up::BrowserPurged { browser, error });
                            }
                        }
                        Down::BrowserTunnel { tunnel, browser, to } => {
                            if self.browsers.is_some() {
                                into_browsers.insert(tunnel);
                                self.show(browser::Command::TunnelOpen { tunnel, browser, to }).await;
                            } else {
                                let reason = "this machine runs no browsers".to_owned();
                                send!(Up::TunnelClosed { tunnel, reason });
                            }
                        }
                        Down::TunnelData { tunnel, data } => {
                            if let Ok(data) = data_encoding::BASE64.decode(data.as_bytes()) {
                                if into_browsers.contains(&tunnel) {
                                    self.show(browser::Command::TunnelData { tunnel, data }).await;
                                } else {
                                    self.tell(Command::TunnelData { tunnel, data }).await;
                                }
                            }
                        }
                        Down::TunnelAck { tunnel, bytes } => {
                            if into_browsers.contains(&tunnel) {
                                self.show(browser::Command::TunnelAck { tunnel, bytes }).await;
                            } else {
                                self.tell(Command::TunnelAck { tunnel, bytes }).await;
                            }
                        }
                        Down::TunnelClose { tunnel } => {
                            if into_browsers.remove(&tunnel) {
                                self.show(browser::Command::TunnelClose { tunnel }).await;
                            } else {
                                self.tell(Command::TunnelClose { tunnel }).await;
                            }
                        }
                        Down::Welcome(_) | Down::Reject(_) | Down::Unknown => {}
                    }
                }
                _ = terminate.recv() => {
                    let _ = link.send(&Up::Bye { reason: "stopping".to_owned() }).await;
                    return Ended::Stop;
                }
                _ = interrupt.recv() => {
                    let _ = link.send(&Up::Bye { reason: "stopping".to_owned() }).await;
                    return Ended::Stop;
                }
            }
        }
    }

    /// The new program has arrived whole. Let it prove itself, then give it
    /// this one's place.
    async fn install(&self, download: &Download) -> Result<(), String> {
        update::self_test(&download.path, &self.paths).await?;
        update::swap(
            &self.exe,
            &download.path,
            &self.paths.state,
            VERSION,
            &download.manifest.version,
        )
    }
}
