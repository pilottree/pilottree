//! People's own browsers on this machine: a container each, made from the
//! image this machine's configuration names, kept between runs with
//! everything it is signed in to, and removed only when the server says
//! so in as many words.
//!
//! The server says which browsers should exist and which of them are to
//! run ([`Command::Browsers`]); this module makes the runtime agree and
//! says how each is. Of a browser, one port is published on the machine:
//! the one its picture is sent from, which is of no use to anyone who was
//! not handed the rest through the browser's own sign-in. Its screen and
//! the channel it is driven through listen inside the container only, and
//! are reached by running a program in it that connects to them — so no
//! other user of this machine can.

pub mod runtime;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pilottree_proto::browser::{BrowserPort, BrowserRun, BrowserSpec, BrowserState};
use pilottree_proto::message::Up;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::config::{Browser, Config};
use crate::tunnel::TunnelCmd;

/// The most tunnels into browsers open on a machine at once.
const MAX_TUNNELS: usize = 256;
/// How often the runtime is asked whether anything changed by itself.
const LOOK: Duration = Duration::from_secs(20);
/// The label that says a container is someone's browser, and whose.
const LABEL: &str = "pilottree.browser";
/// What it was made with: when that is no longer what it would be made
/// with, it is made again.
const LABEL_MADE: &str = "pilottree.made";
const LABEL_PORT: &str = "pilottree.port";

/// What the connection to the server hands to the browsers.
#[derive(Debug)]
pub enum Command {
    /// Every browser that should exist here.
    Browsers(Vec<BrowserSpec>),
    Purge(Uuid),
    TunnelOpen {
        tunnel: Uuid,
        browser: Uuid,
        to: BrowserPort,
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
    /// The server cannot be reached: nobody is at the other end of a tunnel.
    Disconnected,
}

/// The two ends the agent's connection holds.
pub struct Handle {
    pub commands: mpsc::Sender<Command>,
    pub outbound: mpsc::Receiver<Up>,
}

struct Inner {
    config: Browser,
    socket: PathBuf,
    out: mpsc::Sender<Up>,
    tunnels: Mutex<HashMap<Uuid, mpsc::Sender<TunnelCmd>>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The container and the volume of a browser.
#[must_use]
pub fn name(browser: Uuid) -> String {
    format!("pt-browser-{browser}")
}

/// A container the runtime lists.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Listed {
    state: String,
    labels: Option<BTreeMap<String, String>>,
}

/// What is known of a browser's container.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Found {
    running: bool,
    made: String,
    port: u16,
}

/// The browsers' containers among everything the runtime lists.
fn found(body: &[u8]) -> Result<BTreeMap<Uuid, Found>, String> {
    let listed: Vec<Listed> = serde_json::from_slice(body)
        .map_err(|error| format!("the runtime's list is not understood: {error}"))?;
    Ok(listed
        .into_iter()
        .filter_map(|container| {
            let labels = container.labels?;
            let id = labels.get(LABEL)?.parse().ok()?;
            Some((
                id,
                Found {
                    running: container.state == "running",
                    made: labels.get(LABEL_MADE).cloned().unwrap_or_default(),
                    port: labels
                        .get(LABEL_PORT)
                        .and_then(|port| port.parse().ok())
                        .unwrap_or(0),
                },
            ))
        })
        .collect())
}

/// What a browser's container is made with, for the runtime.
fn container(config: &Browser, spec: &BrowserSpec, port: u16) -> Value {
    let mut env = vec![
        format!("NEKO_SERVER_BIND=:{}", config.screen_port),
        "NEKO_SERVER_PROXY=true".to_owned(),
        format!("NEKO_DESKTOP_SCREEN={}", config.screen),
        format!("NEKO_WEBRTC_UDPMUX={port}"),
        format!("NEKO_WEBRTC_TCPMUX={port}"),
        "NEKO_MEMBER_PROVIDER=multiuser".to_owned(),
        format!("NEKO_MEMBER_MULTIUSER_USER_PASSWORD={}", spec.secret),
        format!(
            "NEKO_MEMBER_MULTIUSER_ADMIN_PASSWORD={}",
            spec.admin_password()
        ),
        "NEKO_SESSION_IMPLICIT_HOSTING=true".to_owned(),
        format!("NEKO_SESSION_API_TOKEN={}", spec.api_token()),
        format!("PT_BROWSER_HOME={}", spec.home),
        format!("PT_BROWSER_CONTROL_PORT={}", config.control_port),
    ];
    if !config.address.is_empty() {
        env.push(format!("NEKO_WEBRTC_NAT1TO1={}", config.address));
    }
    let published = json!([{ "HostIp": config.bind, "HostPort": port.to_string() }]);
    let mut made = Sha256::new();
    made.update(config.image.as_bytes());
    for line in &env {
        made.update([0]);
        made.update(line.as_bytes());
    }
    for limit in [
        &config.memory,
        &config.cpus,
        &config.shm,
        &config.profile,
        &config.network,
        &config.bind,
    ] {
        made.update([0]);
        made.update(limit.as_bytes());
    }
    let made = data_encoding::HEXLOWER.encode(&made.finalize()[..16]);
    // A browser on no network sends its picture nowhere: nothing to publish.
    let reachable = config.network != "none";
    let mut host = json!({
        "Binds": [format!("{}:{}", name(spec.id), config.profile)],
        "RestartPolicy": { "Name": "no" },
    });
    if reachable {
        host["PortBindings"] =
            json!({ format!("{port}/udp"): published, format!("{port}/tcp"): published });
    }
    if !config.network.is_empty() {
        host["NetworkMode"] = json!(config.network);
    }
    for (key, value) in [
        ("Memory", runtime::bytes(&config.memory)),
        ("NanoCpus", runtime::nano_cpus(&config.cpus)),
        ("ShmSize", runtime::bytes(&config.shm)),
    ] {
        if let Some(value) = value.filter(|value| *value > 0) {
            host[key] = json!(value);
        }
    }
    json!({
        "Image": config.image,
        // The same every time it is made: a browser that finds its profile
        // was last used "on another computer" does not start.
        "Hostname": "browser",
        "Env": env,
        "Labels": {
            LABEL: spec.id.to_string(),
            LABEL_MADE: made,
            LABEL_PORT: port.to_string(),
            "pilottree.account": spec.account,
        },
        "ExposedPorts": if reachable {
            json!({ format!("{port}/udp"): {}, format!("{port}/tcp"): {} })
        } else {
            json!({})
        },
        "HostConfig": host,
    })
}

fn made_of(container: &Value) -> &str {
    container["Labels"][LABEL_MADE].as_str().unwrap_or_default()
}

impl Inner {
    async fn api(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        runtime::request(&self.socket, method, path, body).await
    }

    /// Does `method` to `path`; any of `fine` is a success.
    async fn does(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        fine: &[u16],
    ) -> Result<(), String> {
        let (status, answer) = self.api(method, path, body).await?;
        if fine.contains(&status) {
            Ok(())
        } else {
            Err(runtime::message(&answer))
        }
    }

    async fn listed(&self) -> Result<BTreeMap<Uuid, Found>, String> {
        let (status, body) = self.api("GET", "/containers/json?all=true", None).await?;
        if status != 200 {
            return Err(runtime::message(&body));
        }
        found(&body)
    }

    /// Makes the runtime agree with what the server listed, and says how
    /// each browser is. Stops come first: they make room.
    async fn settle(&self, specs: &[BrowserSpec]) -> Vec<BrowserState> {
        let mut existing = match self.listed().await {
            Ok(existing) => existing,
            Err(error) => {
                return specs
                    .iter()
                    .map(|spec| BrowserState {
                        id: spec.id,
                        state: BrowserRun::Failed,
                        error: error.clone(),
                        port: 0,
                    })
                    .collect();
            }
        };
        let wanted: BTreeMap<Uuid, &BrowserSpec> =
            specs.iter().map(|spec| (spec.id, spec)).collect();
        // What is not to run, and what is no longer listed, is stopped.
        for (id, there) in &mut existing {
            let run = wanted.get(id).is_some_and(|spec| spec.run);
            if there.running && !run {
                let path = format!("/containers/{}/stop?t=10", name(*id));
                match self.does("POST", &path, None, &[204, 304, 404]).await {
                    Ok(()) => there.running = false,
                    Err(error) => {
                        tracing::warn!(browser = %id, %error, "a browser could not be stopped")
                    }
                }
            }
        }
        let mut states = Vec::new();
        for spec in specs {
            let state = match self.settle_one(spec, &mut existing).await {
                Ok(()) => {
                    let there = existing.get(&spec.id);
                    BrowserState {
                        id: spec.id,
                        state: if there.is_some_and(|there| there.running) {
                            BrowserRun::Running
                        } else {
                            BrowserRun::Stopped
                        },
                        error: String::new(),
                        port: there.map_or(0, |there| there.port),
                    }
                }
                Err(error) => BrowserState {
                    id: spec.id,
                    state: BrowserRun::Failed,
                    error,
                    port: 0,
                },
            };
            states.push(state);
        }
        states
    }

    async fn settle_one(
        &self,
        spec: &BrowserSpec,
        existing: &mut BTreeMap<Uuid, Found>,
    ) -> Result<(), String> {
        if !spec.run {
            return Ok(());
        }
        if existing.get(&spec.id).is_some_and(|there| there.running) {
            return Ok(());
        }
        let running = existing.values().filter(|there| there.running).count();
        if running >= self.config.max as usize {
            return Err(format!(
                "this machine runs no more than {} browsers at once",
                self.config.max
            ));
        }
        let container_name = name(spec.id);
        // The port it had, or the first nobody has.
        let port = match existing.get(&spec.id).map(|there| there.port) {
            Some(port) if port != 0 => port,
            _ => {
                let (first, last) = self.config.port_range().unwrap_or((0, 0));
                (first..=last)
                    .find(|port| *port != 0 && !existing.values().any(|there| there.port == *port))
                    .ok_or("every port this machine keeps for browsers is taken")?
            }
        };
        let wanted = container(&self.config, spec, port);
        // Made with something else — another image, another limit: made
        // again. What it is signed in to is in its volume, and stays.
        if existing
            .get(&spec.id)
            .is_some_and(|there| there.made != made_of(&wanted))
        {
            let path = format!("/containers/{container_name}?force=true");
            self.does("DELETE", &path, None, &[204, 404]).await?;
            existing.remove(&spec.id);
        }
        if let std::collections::btree_map::Entry::Vacant(place) = existing.entry(spec.id) {
            let path = format!("/containers/create?name={container_name}");
            let (status, answer) = self.api("POST", &path, Some(&wanted)).await?;
            match status {
                201 => {}
                404 => {
                    return Err(format!(
                        "the image `{}` is not on this machine: {}",
                        self.config.image,
                        runtime::message(&answer)
                    ));
                }
                _ => return Err(runtime::message(&answer)),
            }
            place.insert(Found {
                running: false,
                made: made_of(&wanted).to_owned(),
                port,
            });
        }
        let path = format!("/containers/{container_name}/start");
        self.does("POST", &path, None, &[204, 304]).await?;
        if let Some(there) = existing.get_mut(&spec.id) {
            there.running = true;
        }
        Ok(())
    }

    /// Removes a browser's container and its volume.
    async fn purge(&self, browser: Uuid) -> Result<(), String> {
        let container_name = name(browser);
        let path = format!("/containers/{container_name}?force=true&v=true");
        self.does("DELETE", &path, None, &[204, 404]).await?;
        let path = format!("/volumes/{container_name}");
        self.does("DELETE", &path, None, &[204, 404]).await
    }

    async fn tunnel_open(self: &Arc<Self>, tunnel: Uuid, browser: Uuid, to: BrowserPort) {
        let refusal = {
            let mut tunnels = locked(&self.tunnels);
            if tunnels.len() >= MAX_TUNNELS {
                Some("too many connections are open on this machine")
            } else if tunnels.contains_key(&tunnel) {
                Some("that connection is open already")
            } else {
                let (commands, received) = mpsc::channel(64);
                tunnels.insert(tunnel, commands);
                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    let port = match to {
                        BrowserPort::Screen => inner.config.screen_port,
                        BrowserPort::Control => inner.config.control_port,
                    };
                    let command: Vec<String> = inner
                        .config
                        .connect
                        .iter()
                        .map(|word| word.replace("{port}", &port.to_string()))
                        .collect();
                    let reason = match runtime::exec(&inner.socket, &name(browser), &command).await
                    {
                        Ok(stream) => {
                            crate::tunnel::carry(&inner.out, tunnel, stream, received).await
                        }
                        Err(error) => format!("the browser could not be reached: {error}"),
                    };
                    locked(&inner.tunnels).remove(&tunnel);
                    let _ = inner.out.send(Up::TunnelClosed { tunnel, reason }).await;
                });
                None
            }
        };
        if let Some(reason) = refusal {
            let reason = reason.to_owned();
            let _ = self.out.send(Up::TunnelClosed { tunnel, reason }).await;
        }
    }

    async fn to_tunnel(&self, tunnel: Uuid, command: TunnelCmd) {
        let sender = locked(&self.tunnels).get(&tunnel).cloned();
        if let Some(sender) = sender {
            let _ = sender.send(command).await;
        }
    }

    async fn run(self: Arc<Self>, mut commands: mpsc::Receiver<Command>) {
        let mut specs: Option<Vec<BrowserSpec>> = None;
        let mut said: Vec<BrowserState> = Vec::new();
        let mut look = tokio::time::interval(LOOK);
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    None => return,
                    Some(Command::Browsers(listed)) => {
                        said = self.settle(&listed).await;
                        specs = Some(listed);
                        let _ = self.out.send(Up::Browsers { browsers: said.clone() }).await;
                    }
                    Some(Command::Purge(browser)) => {
                        let error = self.purge(browser).await.err().unwrap_or_default();
                        if let Some(specs) = &mut specs {
                            specs.retain(|spec| spec.id != browser);
                        }
                        said.retain(|state| state.id != browser);
                        let _ = self.out.send(Up::BrowserPurged { browser, error }).await;
                    }
                    Some(Command::TunnelOpen { tunnel, browser, to }) => {
                        self.tunnel_open(tunnel, browser, to).await;
                    }
                    Some(Command::TunnelData { tunnel, data }) => {
                        self.to_tunnel(tunnel, TunnelCmd::Data(data)).await;
                    }
                    Some(Command::TunnelAck { tunnel, bytes }) => {
                        self.to_tunnel(tunnel, TunnelCmd::Ack(bytes)).await;
                    }
                    Some(Command::TunnelClose { tunnel }) => {
                        self.to_tunnel(tunnel, TunnelCmd::Close).await;
                    }
                    Some(Command::Disconnected) => {
                        let open: Vec<_> = locked(&self.tunnels).values().cloned().collect();
                        for tunnel in open {
                            let _ = tunnel.send(TunnelCmd::Close).await;
                        }
                    }
                },
                // One that ended by itself is said to have: it is not
                // started again until the server asks.
                _ = look.tick() => {
                    let Some(specs) = &specs else { continue };
                    let Ok(existing) = self.listed().await else { continue };
                    let mut changed = false;
                    for state in &mut said {
                        if state.state == BrowserRun::Failed {
                            continue;
                        }
                        let running = existing.get(&state.id).is_some_and(|there| there.running);
                        let now = if running { BrowserRun::Running } else { BrowserRun::Stopped };
                        if now != state.state {
                            state.state = now;
                            changed = true;
                        }
                    }
                    if changed && !specs.is_empty() {
                        let _ = self.out.send(Up::Browsers { browsers: said.clone() }).await;
                    }
                }
            }
        }
    }
}

/// Starts looking after browsers, if this machine runs any.
#[must_use]
pub fn start(config: &Config) -> Option<Handle> {
    if !config.runs_browsers() {
        return None;
    }
    let (commands, received) = mpsc::channel(256);
    let (out, outbound) = mpsc::channel(256);
    let inner = Arc::new(Inner {
        config: config.browser.clone(),
        socket: PathBuf::from(config.inventory.container_socket.trim()),
        out,
        tunnels: Mutex::default(),
    });
    tokio::spawn(inner.run(received));
    Some(Handle { commands, outbound })
}

#[cfg(test)]
mod tests;
