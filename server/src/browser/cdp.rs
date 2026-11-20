//! The channel a browser is driven through and asked which pages it has
//! open: the DevTools protocol, spoken over a tunnel into the browser's
//! container. Nothing of it listens anywhere a person's or a session's
//! program on the machine could reach.
//!
//! Two uses: listening to where a browser goes, for the record of
//! addresses an administrator may have kept ([`watch`]); and acting in
//! it for its owner's AI ([`super::act`]).

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pilottree_proto::browser::BrowserPort;
use pilottree_proto::message::Down;
use serde_json::{Value, json};
use tokio::io::DuplexStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use super::locked;
use crate::state::AppState;
use crate::tunnel::{self, Tunnel};

/// How long one question may take.
const PATIENCE: Duration = Duration::from_secs(20);
/// How long after a failure a browser is listened to again: soon at
/// first, for one that is still starting.
const SOON: Duration = Duration::from_secs(2);
const AGAIN: Duration = Duration::from_secs(15);

/// A conversation with a browser.
pub struct Cdp {
    socket: WebSocketStream<DuplexStream>,
    next: u64,
    /// What the browser said that was no answer.
    pub events: VecDeque<Value>,
}

async fn control(state: &AppState, agent: Uuid, browser: Uuid) -> Result<Tunnel, String> {
    tunnel::open(state, agent, |tunnel| Down::BrowserTunnel {
        tunnel,
        browser,
        to: BrowserPort::Control,
    })
    .await
    .ok_or_else(|| "the browser's machine is not connected to PilotTree right now".to_owned())
}

impl Cdp {
    /// Connects to a running browser.
    pub async fn connect(state: &AppState, agent: Uuid, browser: Uuid) -> Result<Self, String> {
        let connecting = async {
            // Where the browser as a whole is spoken to: it says.
            let Tunnel { near, refused } = control(state, agent, browser).await?;
            let Ok((status, body)) =
                tunnel::get(near, "/json/version", &[("host", "localhost")], 64 * 1024).await
            else {
                return Err(Tunnel::reason(
                    &refused,
                    "the browser has no channel to be driven through",
                ));
            };
            let said: Value = serde_json::from_slice(&body).unwrap_or_default();
            let Some(address) = said["webSocketDebuggerUrl"]
                .as_str()
                .filter(|_| status.is_success())
            else {
                return Err("the browser did not say where it is driven from".to_owned());
            };
            let path = address
                .split_once("://")
                .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
                .ok_or("the browser did not say where it is driven from")?;
            let Tunnel { near, refused } = control(state, agent, browser).await?;
            let (socket, _) =
                tokio_tungstenite::client_async(format!("ws://localhost{path}"), near)
                    .await
                    .map_err(|_| {
                        Tunnel::reason(&refused, "the browser did not take the connection")
                    })?;
            Ok(Self {
                socket,
                next: 0,
                events: VecDeque::new(),
            })
        };
        tokio::time::timeout(PATIENCE, connecting)
            .await
            .map_err(|_| "the browser did not answer in time".to_owned())?
    }

    async fn heard(&mut self) -> Result<Value, String> {
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Text(text))) => {
                    return serde_json::from_str(text.as_str()).map_err(|_| {
                        "the browser said something that is not understood".to_owned()
                    });
                }
                Some(Ok(Message::Close(_))) | None => return Err("the browser hung up".to_owned()),
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    return Err(format!("the connection to the browser broke: {error}"));
                }
            }
        }
    }

    /// Asks one thing and waits for its answer. `session`: the page asked,
    /// as [`Cdp::attach`] named it; without, the browser as a whole.
    pub async fn call(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        self.next += 1;
        let id = self.next;
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        let asking = async {
            self.socket
                .send(Message::text(message.to_string()))
                .await
                .map_err(|error| format!("the connection to the browser broke: {error}"))?;
            loop {
                let said = self.heard().await?;
                if said["id"].as_u64() == Some(id) {
                    if let Some(error) = said.get("error") {
                        let why = error["message"].as_str().unwrap_or("it refused");
                        return Err(format!("the browser answered {method} with: {why}"));
                    }
                    return Ok(said["result"].clone());
                }
                if said.get("method").is_some() {
                    self.events.push_back(said);
                }
            }
        };
        tokio::time::timeout(PATIENCE, asking)
            .await
            .map_err(|_| format!("the browser did not answer {method} in time"))?
    }

    /// The next thing the browser says by itself; `None` when it says
    /// nothing for `wait`.
    pub async fn event(&mut self, wait: Duration) -> Result<Option<Value>, String> {
        if let Some(event) = self.events.pop_front() {
            return Ok(Some(event));
        }
        match tokio::time::timeout(wait, self.heard()).await {
            Err(_) => Ok(None),
            Ok(said) => {
                let said = said?;
                Ok(said.get("method").is_some().then_some(said))
            }
        }
    }

    /// The pages it has open: what each is called here, its title, its address.
    pub async fn pages(&mut self) -> Result<Vec<(String, String, String)>, String> {
        let said = self.call(None, "Target.getTargets", json!({})).await?;
        Ok(said["targetInfos"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|target| target["type"] == "page")
            .filter_map(|target| {
                Some((
                    target["targetId"].as_str()?.to_owned(),
                    target["title"].as_str().unwrap_or_default().to_owned(),
                    target["url"].as_str().unwrap_or_default().to_owned(),
                ))
            })
            .collect())
    }

    /// Opens a conversation with one page; returns what to name it by.
    pub async fn attach(&mut self, page: &str) -> Result<String, String> {
        let said = self
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": page, "flatten": true }),
            )
            .await?;
        said["sessionId"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "the browser did not open the page to us".to_owned())
    }

    /// Runs a script of ours in a page and returns what it gives back.
    pub async fn evaluate(&mut self, session: &str, script: &str) -> Result<Value, String> {
        let said = self
            .call(
                Some(session),
                "Runtime.evaluate",
                json!({ "expression": script, "returnByValue": true, "awaitPromise": true }),
            )
            .await?;
        if said.get("exceptionDetails").is_some() {
            return Err("the page could not be read".to_owned());
        }
        Ok(said["result"]["value"].clone())
    }
}

/// Listens to where a browser goes, for as long as it runs: once per
/// browser, however often it is asked for.
pub fn watch(state: &AppState, browser: Uuid, agent: Uuid) {
    if !locked(&state.browsers.watching).insert(browser) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let mut complained = false;
        let mut failed = 0u32;
        loop {
            let still: Option<bool> = sqlx::query_scalar(
                "SELECT desired = 'running' AND state = 'running' FROM browser_instance WHERE id = $1 AND agent_id = $2",
            )
            .bind(browser)
            .bind(agent)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
            if still != Some(true) || !state.agents.is_online(agent) {
                break;
            }
            match listen(&state, browser, agent).await {
                Ok(()) => failed = 0,
                Err(error) => {
                    failed += 1;
                    // A browser that has just started is not there yet;
                    // one that never is, is said once.
                    if failed == 5 && !std::mem::replace(&mut complained, true) {
                        tracing::info!(%browser, error, "where a browser goes is not being recorded");
                    }
                }
            }
            tokio::time::sleep(if failed <= 5 { SOON } else { AGAIN }).await;
        }
        locked(&state.browsers.watching).remove(&browser);
    });
}

/// One connection's worth of listening. Returns when the browser hangs
/// up, stops, or cannot be reached.
async fn listen(state: &AppState, browser: Uuid, agent: Uuid) -> Result<(), String> {
    let mut cdp = Cdp::connect(state, agent, browser).await?;
    // Where each page was last seen to be. What is open as listening
    // begins was gone to while nobody listened — a browser runs for a
    // moment before it can be listened to — unless it is on record
    // already from this run: a connection made again must not record
    // every open page again.
    let mut at: HashMap<String, String> = HashMap::new();
    for (id, _, url) in cdp.pages().await? {
        let Some(address) = super::address(&url) else {
            continue;
        };
        let on_record: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM browser_visit v JOIN browser_instance b ON b.id = v.instance_id
                            WHERE v.instance_id = $1 AND v.url = $2 AND v.at >= COALESCE(b.asked_at, b.created_at))",
        )
        .bind(browser)
        .bind(&address)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(true);
        if !on_record {
            record(state, browser, &address).await;
        }
        at.insert(id, address);
    }
    cdp.call(
        None,
        "Target.setDiscoverTargets",
        json!({ "discover": true }),
    )
    .await?;
    let mut quiet = 0u32;
    loop {
        let Some(event) = cdp.event(Duration::from_secs(30)).await? else {
            // Nothing for a while: is it still to run?
            quiet += 1;
            let still: Option<bool> = sqlx::query_scalar(
                "SELECT desired = 'running' FROM browser_instance WHERE id = $1",
            )
            .bind(browser)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
            if still != Some(true) {
                return Ok(());
            }
            if quiet.is_multiple_of(4) {
                // And is it still there?
                cdp.call(None, "Target.getTargets", json!({})).await?;
            }
            continue;
        };
        quiet = 0;
        let method = event["method"].as_str().unwrap_or_default();
        let target = &event["params"]["targetInfo"];
        match method {
            "Target.targetDestroyed" => {
                if let Some(id) = event["params"]["targetId"].as_str() {
                    at.remove(id);
                }
            }
            "Target.targetCreated" | "Target.targetInfoChanged" if target["type"] == "page" => {
                let (Some(id), Some(url)) = (target["targetId"].as_str(), target["url"].as_str())
                else {
                    continue;
                };
                let Some(address) = super::address(url) else {
                    continue;
                };
                // Only where: what a page calls itself is what it shows —
                // and, until it has a name, its whole address.
                if at.get(id) == Some(&address) {
                    continue;
                }
                at.insert(id.to_owned(), address.clone());
                record(state, browser, &address).await;
            }
            _ => {}
        }
    }
}

/// Keeps where a browser went, if the platform keeps that.
async fn record(state: &AppState, browser: Uuid, address: &str) {
    let kept = async {
        let mut conn = state.pool.acquire().await?;
        if crate::settings::load(&mut conn).await?.browser_visit_log != "on" {
            return Ok(());
        }
        sqlx::query("INSERT INTO browser_visit (instance_id, url, at) VALUES ($1, $2, $3)")
            .bind(browser)
            .bind(address)
            .bind(state.now())
            .execute(&mut *conn)
            .await?;
        Ok::<_, crate::error::ApiError>(())
    };
    if let Err(error) = kept.await {
        tracing::error!(%browser, error = %error.message, "where a browser went could not be kept");
    }
}
