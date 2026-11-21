//! People's own browsers: made for their owner, shown to nobody else,
//! stopped when nobody looks, removed with their account; where they go
//! kept without what may be a secret; and a session's AI acting in its
//! owner's — only once let in, and asking where it must.
//!
//! The machine that runs the browsers is played here: it takes the
//! server's list, says each is running, and carries tunnels to a screen
//! and a control channel that are played too. The agent's own part — the
//! container runtime — has its tests in the agent, and the walk-through
//! runs real containers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use axum::body::Body;
use axum::http::Request;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use pilottree_agent::config::Config;
use pilottree_agent::identity::Identity;
use pilottree_agent::link::Link;
use pilottree_proto::browser::{BrowserLimits, BrowserPort, BrowserRun, BrowserSpec, BrowserState};
use pilottree_proto::message::{Down, Heartbeat, Up, UpdateMode};
use serde_json::{Value, json};
use time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;
use uuid::Uuid;

use crate::agents::{eventually, hello, prepare};
use crate::harness::{BROWSER_ORIGIN, Client, Person, SESSION_COOKIE, TestApp};
use crate::id;
use crate::sessions::{Machine, Screen, developer, in_state, start_session, terminal};

/// What the played machine was told and what was done to its browsers.
#[derive(Default)]
struct Played {
    /// The server's list, as last told.
    specs: Vec<BrowserSpec>,
    purged: Vec<Uuid>,
    /// Why a browser cannot be started, when it cannot.
    fail: Option<String>,
    /// Why one cannot be removed, when it cannot.
    stuck: Option<String>,
    /// How many people the screen says are connected to it.
    watching: u64,
    asked_who_watches: u32,
    /// How many more times a browser's screen is not there yet: a
    /// container runs before what is in it does.
    not_yet: u32,
    /// Whether the browsers have a control channel at all.
    no_control: bool,
    /// The pages of each browser: what it is called, its title, its address.
    pages: HashMap<Uuid, Vec<(String, String, String)>>,
    /// What was done through the control channel, in order.
    done: Vec<String>,
    /// Which browser a connection to the screen or the control channel
    /// is for, by the port it comes from.
    whose: HashMap<u16, Uuid>,
}

type Shared = Arc<Mutex<Played>>;

fn played(shared: &Shared) -> std::sync::MutexGuard<'_, Played> {
    shared.lock().unwrap()
}

/// A machine that runs browsers, played.
struct Host {
    node: Uuid,
    agent: Uuid,
    shared: Shared,
    /// What its browsers say by themselves on the control channel.
    events: broadcast::Sender<(Uuid, Value)>,
    /// What the machine says by itself.
    say: mpsc::Sender<Up>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Host {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The page every played browser shows.
fn fixture(url: &str) -> Value {
    json!({
        "title": "Domains", "url": url, "state": "complete",
        "text": "Your domains\n\nexample.com",
        "elements": [
            { "ref": 1, "kind": "a", "name": "example.com", "to": "https://registrar.example.com/domains/1" },
            { "ref": 2, "kind": "text", "name": "Search" },
            { "ref": 3, "kind": "button", "name": "Delete domain" },
        ],
    })
}

/// The screen: answers what it was asked, so that a test sees what
/// reached it; and says how many are watching when asked as the server
/// asks.
async fn screen(listener: TcpListener, shared: Shared) {
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            return;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => request.extend_from_slice(&buffer[..read]),
                }
            }
            let head = String::from_utf8_lossy(&request).into_owned();
            let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
            let header = |name: &str| {
                head.lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case(name)
                            .then(|| value.trim().to_owned())
                    })
                    .unwrap_or_default()
            };
            let browser = played(&shared).whose.get(&peer.port()).copied();
            let (status, body, extra) = if path == "/api/stats" {
                let mut played = played(&shared);
                played.asked_who_watches += 1;
                let expected = played
                    .specs
                    .iter()
                    .find(|spec| Some(spec.id) == browser)
                    .map(|spec| format!("Bearer {}", spec.api_token()));
                if Some(header("authorization")) == expected {
                    (
                        "200 OK",
                        json!({ "total_users": played.watching, "total_admins": 0 }).to_string(),
                        "",
                    )
                } else {
                    ("401 Unauthorized", "{}".to_owned(), "")
                }
            } else {
                let said = json!({
                    "browser": browser, "path": path, "host": header("host"),
                    "cookie": header("cookie"), "forwarded_proto": header("x-forwarded-proto"),
                });
                (
                    "200 OK",
                    said.to_string(),
                    "Set-Cookie: NEKO_SESSION=its-own; Path=/\r\nSet-Cookie: pt_browser=forged; Path=/\r\nX-Frame-Options: DENY\r\n",
                )
            };
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// The control channel: says where the browser is driven from, then
/// answers the few things PilotTree asks of one and notes what it was
/// told to do.
async fn control(listener: TcpListener, shared: Shared, events: broadcast::Sender<(Uuid, Value)>) {
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            return;
        };
        let shared = Arc::clone(&shared);
        let mut said = events.subscribe();
        tokio::spawn(async move {
            // Is it asked where it is driven from, or driven?
            let mut first = [0u8; 2048];
            let mut seen = 0;
            for _ in 0..50 {
                seen = stream.peek(&mut first).await.unwrap_or(0);
                if first[..seen].windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
            let head = String::from_utf8_lossy(&first[..seen]).to_ascii_lowercase();
            // A browser answers only who calls it by a local name.
            assert!(head.contains("host: localhost"), "{head}");
            let Some(browser) = played(&shared).whose.get(&peer.port()).copied() else {
                return;
            };
            if !head.contains("upgrade: websocket") {
                let mut request = vec![0u8; seen];
                let _ = stream.read_exact(&mut request).await;
                assert!(head.starts_with("get /json/version "), "{head}");
                let body =
                    json!({ "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/abc" })
                        .to_string();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
                return;
            }
            assert!(head.starts_with("get /devtools/browser/abc "), "{head}");
            let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                return;
            };
            let mut discovers = false;
            loop {
                tokio::select! {
                    event = said.recv() => {
                        if let Ok((of, event)) = event
                            && discovers
                            && of == browser
                            && socket.send(Message::text(event.to_string())).await.is_err()
                        {
                            return;
                        }
                    }
                    message = socket.next() => {
                        let Some(Ok(Message::Text(text))) = message else { return };
                        let asked: Value = serde_json::from_str(text.as_str()).unwrap();
                        let method = asked["method"].as_str().unwrap_or_default().to_owned();
                        let params = &asked["params"];
                        let page = asked["sessionId"].as_str().unwrap_or_default().trim_start_matches("s-").to_owned();
                        let result = {
                            let mut played = played(&shared);
                            let pages = played.pages.entry(browser).or_default();
                            let here = pages.iter().find(|(id, ..)| *id == page).map(|(.., url)| url.clone()).unwrap_or_default();
                            match method.as_str() {
                                "Target.setDiscoverTargets" => {
                                    discovers = true;
                                    json!({})
                                }
                                "Target.getTargets" => json!({
                                    "targetInfos": pages.iter().map(|(id, title, url)| json!({
                                        "targetId": id, "type": "page", "title": title, "url": url,
                                    })).chain([json!({ "targetId": "w", "type": "service_worker", "url": "chrome-extension://x/" })]).collect::<Vec<_>>(),
                                }),
                                "Target.createTarget" => {
                                    let id = format!("p{}", pages.len() + 1);
                                    let url = params["url"].as_str().unwrap().to_owned();
                                    pages.push((id.clone(), "New".to_owned(), url.clone()));
                                    played.done.push(format!("{browser}: new page {url}"));
                                    json!({ "targetId": id })
                                }
                                "Target.attachToTarget" => json!({ "sessionId": format!("s-{}", params["targetId"].as_str().unwrap()) }),
                                "Page.navigate" => {
                                    let url = params["url"].as_str().unwrap().to_owned();
                                    if let Some(entry) = pages.iter_mut().find(|(id, ..)| *id == page) {
                                        entry.2.clone_from(&url);
                                    }
                                    played.done.push(format!("{browser}: {page} goes to {url}"));
                                    json!({ "frameId": "f" })
                                }
                                "Runtime.evaluate" => {
                                    let script = params["expression"].as_str().unwrap();
                                    let value = if script == "document.readyState" {
                                        json!("complete")
                                    } else if script == "location.href" {
                                        json!(here)
                                    } else if script.contains("JSON.stringify({ title") {
                                        json!(fixture(&here).to_string())
                                    } else if script.contains("scrollIntoView") {
                                        let found = [(1, "example.com", "a"), (2, "Search", "text"), (3, "Delete domain", "button")]
                                            .into_iter()
                                            .find(|(number, ..)| script.ends_with(&format!("}})({number})")));
                                        match found {
                                            Some((number, name, kind)) => json!(json!({
                                                "x": 10 * number, "y": 20 * number, "name": name, "kind": kind,
                                            }).to_string()),
                                            None => json!(""),
                                        }
                                    } else if script.contains("el.focus()") {
                                        json!(true)
                                    } else {
                                        panic!("a script nobody wrote: {script}");
                                    };
                                    json!({ "result": { "type": "string", "value": value } })
                                }
                                "Input.dispatchMouseEvent" => {
                                    if params["type"] == "mousePressed" {
                                        played.done.push(format!("{browser}: {page} clicked at {},{}", params["x"], params["y"]));
                                    }
                                    json!({})
                                }
                                "Input.insertText" => {
                                    played.done.push(format!("{browser}: {page} typed {}", params["text"]));
                                    json!({})
                                }
                                "Input.dispatchKeyEvent" => {
                                    if params["type"] == "keyDown" {
                                        played.done.push(format!("{browser}: {page} pressed {}", params["key"].as_str().unwrap()));
                                    }
                                    json!({})
                                }
                                other => panic!("the browser was asked something it is never asked: {other}"),
                            }
                        };
                        let answer = json!({ "id": asked["id"], "result": result });
                        if socket.send(Message::text(answer.to_string())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }
}

impl Host {
    /// Enrols a machine that says it runs browsers, names it as the one
    /// browsers are made on, and plays it from then on.
    async fn start(
        app: &TestApp,
        url: &str,
        owner: &mut Client<'_>,
        olivia: &Person,
        name: &str,
    ) -> Self {
        let root = app.root().await;
        let node = owner.node(root, "server", name).await;
        let prepared = prepare(owner, olivia, node).await;
        let identity = Identity::new(url, prepared["code"].as_str().unwrap()).unwrap();
        let mut link = Link::open(&identity, &Config::default()).await.unwrap();
        let mut said = hello(&identity, "1.0.0", UpdateMode::Off);
        said.limits.observe = false;
        said.limits.modules.insert("browser".to_owned());
        said.limits.browsers = Some(BrowserLimits {
            max: 3,
            image: "pilottree-browser:1".to_owned(),
            memory: 2 << 30,
            address: "203.0.113.7".to_owned(),
        });
        let welcome = link.greet(said).await.unwrap();
        let agent = welcome.agent_id;

        let shared: Shared = Arc::default();
        let (events, _) = broadcast::channel(64);
        let screens = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let controls = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (screen_port, control_port) = (
            screens.local_addr().unwrap().port(),
            controls.local_addr().unwrap().port(),
        );
        tokio::spawn(screen(screens, Arc::clone(&shared)));
        tokio::spawn(control(controls, Arc::clone(&shared), events.clone()));

        let playing = Arc::clone(&shared);
        let (out, mut outbound) = mpsc::channel::<Up>(256);
        let say = out.clone();
        let task = tokio::spawn(async move {
            let mut tunnels: HashMap<Uuid, mpsc::Sender<Vec<u8>>> = HashMap::new();
            let mut beat = tokio::time::interval(StdDuration::from_secs(5));
            let mut seq = 0;
            loop {
                tokio::select! {
                    _ = beat.tick() => {
                        seq += 1;
                        if link.send(&Up::Heartbeat(Heartbeat { seq, load: Default::default() })).await.is_err() {
                            return;
                        }
                    }
                    message = outbound.recv() => {
                        let Some(message) = message else { return };
                        if let Up::TunnelClosed { tunnel, .. } = &message {
                            tunnels.remove(tunnel);
                        }
                        if link.send(&message).await.is_err() {
                            return;
                        }
                    }
                    message = link.receive() => {
                        let Ok(message) = message else { return };
                        match message {
                            Down::Ping { id } => { let _ = link.send(&Up::Pong { id }).await; }
                            Down::Browsers { browsers } => {
                                let states = {
                                    let mut played = played(&playing);
                                    played.specs.clone_from(&browsers);
                                    browsers.iter().map(|spec| match (&played.fail, spec.run) {
                                        (Some(why), true) => BrowserState { id: spec.id, state: BrowserRun::Failed, error: why.clone(), port: 0 },
                                        (_, run) => BrowserState {
                                            id: spec.id,
                                            state: if run { BrowserRun::Running } else { BrowserRun::Stopped },
                                            error: String::new(),
                                            port: 52000,
                                        },
                                    }).collect()
                                };
                                let _ = link.send(&Up::Browsers { browsers: states }).await;
                            }
                            Down::BrowserPurge { browser } => {
                                let error = {
                                    let mut played = played(&playing);
                                    played.purged.push(browser);
                                    played.stuck.clone().unwrap_or_default()
                                };
                                let _ = link.send(&Up::BrowserPurged { browser, error }).await;
                            }
                            Down::BrowserTunnel { tunnel, browser, to } => {
                                let running = played(&playing).specs.iter().any(|spec| spec.id == browser && spec.run);
                                let port = match to {
                                    BrowserPort::Screen if played(&playing).not_yet > 0 => {
                                        played(&playing).not_yet -= 1;
                                        None
                                    }
                                    BrowserPort::Screen => Some(screen_port),
                                    BrowserPort::Control if played(&playing).no_control => None,
                                    BrowserPort::Control => Some(control_port),
                                };
                                let (Some(port), true) = (port, running) else {
                                    let reason = "the browser could not be reached: nothing listens there".to_owned();
                                    let _ = link.send(&Up::TunnelClosed { tunnel, reason }).await;
                                    continue;
                                };
                                let (into, mut from_server) = mpsc::channel::<Vec<u8>>(64);
                                tunnels.insert(tunnel, into);
                                let (out, playing) = (out.clone(), Arc::clone(&playing));
                                tokio::spawn(async move {
                                    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                                    played(&playing).whose.insert(stream.local_addr().unwrap().port(), browser);
                                    let (mut reading, mut writing) = stream.into_split();
                                    let mut buffer = vec![0u8; 16 * 1024];
                                    let mut written = 0u64;
                                    loop {
                                        tokio::select! {
                                            data = from_server.recv() => {
                                                let Some(data) = data else { break };
                                                if writing.write_all(&data).await.is_err() { break }
                                                written += data.len() as u64;
                                                let _ = out.send(Up::TunnelAck { tunnel, bytes: written }).await;
                                            }
                                            read = reading.read(&mut buffer) => match read {
                                                Ok(0) | Err(_) => break,
                                                Ok(read) => {
                                                    let data = data_encoding::BASE64.encode(&buffer[..read]);
                                                    let _ = out.send(Up::TunnelData { tunnel, data }).await;
                                                }
                                            },
                                        }
                                    }
                                    let _ = out.send(Up::TunnelClosed { tunnel, reason: String::new() }).await;
                                });
                            }
                            Down::TunnelData { tunnel, data } => {
                                if let Some(into) = tunnels.get(&tunnel) {
                                    let _ = into.send(data_encoding::BASE64.decode(data.as_bytes()).unwrap()).await;
                                }
                            }
                            Down::TunnelClose { tunnel } => { tunnels.remove(&tunnel); }
                            _ => {}
                        }
                    }
                }
            }
        });

        owner.reauth(olivia).await;
        owner
            .patch("/api/v1/admin/settings", json!({ "browser_host": agent }))
            .await
            .ok();
        Self {
            node,
            agent,
            shared,
            events,
            say,
            task,
        }
    }

    fn spec(&self, account: &str) -> Option<BrowserSpec> {
        played(&self.shared)
            .specs
            .iter()
            .find(|spec| spec.account == account)
            .cloned()
    }

    /// Waits until the machine was told something that satisfies `done`.
    async fn told(&self, what: &str, done: impl Fn(&Played) -> bool) {
        for _ in 0..200 {
            if done(&played(&self.shared)) {
                return;
            }
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
        panic!("the machine was never told: {what}");
    }

    fn done(&self) -> Vec<String> {
        std::mem::take(&mut played(&self.shared).done)
    }
}

/// One request at the browsers' origin.
async fn at_browsers(
    app: &TestApp,
    path: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, String) {
    let mut request = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "browser.test");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let response = app
        .browsers()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
        .collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

/// Opens one's browser from the console and then in "one's own
/// browser": returns the cookie it is left with, and where it was sent.
async fn opened(app: &TestApp, client: &mut Client<'_>, embed: bool) -> (String, String) {
    let url = client
        .post("/api/v1/browser/open", json!({ "embed": embed }))
        .await
        .ok()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = url
        .strip_prefix(BROWSER_ORIGIN)
        .expect("at the browsers' origin");
    assert!(path.starts_with("/__pilottree/open?t="));
    let (status, headers, _) = at_browsers(app, path, None, &[]).await;
    assert_eq!(status, 303);
    let cookie = header(&headers, "set-cookie")[0]
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("pt_browser="));
    // The address works once.
    let (status, _, _) = at_browsers(app, path, None, &[]).await;
    assert_eq!(status, 401);
    (cookie, header(&headers, "location")[0].to_owned())
}

/// Counts the lines typed, so that each has a mark of its own.
static MARKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// What a terminal showed, without what only moves the cursor or colours
/// the text, and without the ends of its lines: a long line is broken
/// wherever the terminal is wide enough to break it.
fn plain(seen: &str) -> String {
    let mut text = String::new();
    let mut characters = seen.chars().peekable();
    while let Some(c) = characters.next() {
        match c {
            '\u{1b}' if characters.peek() == Some(&'[') => {
                characters.next();
                for c in characters.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            '\r' | '\n' | '\u{1b}' => {}
            c => text.push(c),
        }
    }
    text
}

/// Types a line into the stand-in runtime, with a mark in front by which
/// what it says of it is told from what was on the screen before.
async fn typed(screen: &mut Screen, line: &str) -> String {
    let n = MARKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    screen.type_in(&format!("env BMARK{n} && {line}\n")).await;
    format!("BMARK{n}=")
}

/// Waits for what the runtime says after a mark.
async fn after(screen: &mut Screen, mark: &str, needle: &str) {
    screen
        .shows_that(&format!("after {mark}: {needle:?}"), |seen| {
            plain(seen)
                .rsplit_once(mark)
                .is_some_and(|(_, rest)| rest.contains(needle))
        })
        .await;
}

async fn says(screen: &mut Screen, line: &str, needle: &str) {
    let mark = typed(screen, line).await;
    after(screen, &mark, needle).await;
}

/// A project, its owner, a machine that runs browsers, and two members
/// who may each have one.
async fn office<'a>(
    app: &'a TestApp,
) -> (
    String,
    Client<'a>,
    Person,
    Host,
    (Client<'a>, Person),
    (Client<'a>, Person),
) {
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let host = Host::start(app, &url, &mut owner, &olivia, "desk-1").await;
    let ann = app.join(&mut owner, "ann", &["member"]).await;
    let bob = app.join(&mut owner, "bob", &["member"]).await;
    owner.reauth(&olivia).await;
    let root = app.root().await;
    for person in [&ann.1, &bob.1] {
        owner
            .grant(root, ("account", person.id), "browser.use", "allow")
            .await
            .ok();
    }
    (url, owner, olivia, host, ann, bob)
}

#[tokio::test]
async fn a_browser_is_made_for_its_owner_opened_once_and_shown_to_nobody_else() {
    let app = TestApp::with_browsers().await;
    let (_url, mut owner, olivia, host, (mut ann, anna), (mut bob, _)) = office(&app).await;

    // Someone who is allowed none has none, and is told so before trying.
    let (mut cy, _) = app.join(&mut owner, "cy", &["member"]).await;
    let mine = cy.get("/api/v1/browser").await.ok();
    assert_eq!(mine["available"], true);
    assert_eq!(mine["browser"], Value::Null);
    assert_eq!(mine["can"]["use"], false);
    cy.post("/api/v1/browser/open", json!({}))
        .await
        .refused(403, "forbidden");
    assert!(played(&host.shared).specs.is_empty());

    // Ann's is made the first time she opens it.
    let mine = ann.get("/api/v1/browser").await.ok();
    assert_eq!(mine["can"]["use"], true);
    assert_eq!(mine["host"]["name"], "desk-1");
    let before = app.events().await;
    let (cookie, location) = opened(&app, &mut ann, true).await;
    assert_eq!(app.event_types_since(before).await, ["browser.started"]);
    let spec = host
        .spec("ann")
        .expect("the machine was told of ann's browser");
    assert!(spec.run);
    assert_eq!(spec.home, "https://tree.test/entrances");
    // Her own browser is signed in to it with what only the two know.
    assert_eq!(location, format!("/?usr=owner&pwd={}&embed=1", spec.secret));
    let mine = ann.get("/api/v1/browser").await.ok();
    assert_eq!(mine["browser"]["state"], "running");
    assert_eq!(mine["browser"]["machine"]["name"], "desk-1");
    assert!(!mine.to_string().contains(&spec.secret));

    // Without having opened it: nothing. Nor with the console's cookie.
    for cookie in [
        None,
        Some("pt_browser=made-up".to_owned()),
        ann.cookie.as_ref().map(|c| format!("{SESSION_COOKIE}={c}")),
    ] {
        let (status, _, _) = at_browsers(&app, "/", cookie.as_deref(), &[]).await;
        assert_eq!(status, 401);
    }
    // With it: her browser's screen, called what it is called here, and
    // handed neither the console's sign-in nor PilotTree's own cookie.
    let with = format!(
        "{cookie}; {SESSION_COOKIE}={}; NEKO_SESSION=abc",
        ann.cookie.clone().unwrap()
    );
    let (status, headers, body) = at_browsers(&app, "/api/whoami?x=1", Some(&with), &[]).await;
    assert_eq!(status, 200, "{body}");
    let said: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(said["browser"], json!(spec.id));
    assert_eq!(said["path"], "/api/whoami?x=1");
    assert_eq!(said["host"], "browser.test");
    assert_eq!(said["cookie"], "NEKO_SESSION=abc");
    assert_eq!(said["forwarded_proto"], "https");
    // What the browser's own software sets is its own; never ours.
    assert_eq!(
        header(&headers, "set-cookie"),
        ["NEKO_SESSION=its-own; Path=/"]
    );
    // Shown inside the console and nowhere else.
    assert!(header(&headers, "x-frame-options").is_empty());
    assert_eq!(
        header(&headers, "content-security-policy"),
        ["frame-ancestors https://tree.test"]
    );
    // A page elsewhere cannot have a connection opened with her cookie.
    let upgrade = [
        ("upgrade", "websocket"),
        ("connection", "upgrade"),
        ("origin", "https://evil.example"),
    ];
    let (status, _, _) = at_browsers(&app, "/api/ws", Some(&cookie), &upgrade).await;
    assert_eq!(status, 403);

    // Bob's is his own: another browser, another secret, another cookie.
    // (Its container runs a moment before what is in it answers: he is
    // not sent there until it does.)
    played(&host.shared).not_yet = 3;
    let (bobs, _) = opened(&app, &mut bob, false).await;
    assert_eq!(played(&host.shared).not_yet, 0);
    let his = host.spec("bob").unwrap();
    assert_ne!(his.id, spec.id);
    assert_ne!(his.secret, spec.secret);
    let (_, _, body) = at_browsers(&app, "/", Some(&bobs), &[]).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["browser"],
        json!(his.id)
    );
    let (_, _, body) = at_browsers(&app, "/", Some(&cookie), &[]).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["browser"],
        json!(spec.id)
    );

    // Whoever manages the machine sees that they exist — whose, and how —
    // and nothing that opens one. Nobody else sees even that.
    let listed = owner.get("/api/v1/browsers").await.ok();
    let names: Vec<&str> = listed["browsers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["of"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["ann", "bob"]);
    assert!(!listed.to_string().contains(&spec.secret));
    assert_eq!(
        ann.get("/api/v1/browsers").await.ok()["browsers"],
        json!([])
    );
    // The project's owner has no way to open hers: what there is opens their own.
    owner.reauth(&olivia).await;
    owner
        .grant(
            app.root().await,
            ("account", olivia.id),
            "browser.use",
            "allow",
        )
        .await
        .ok();
    let (owners, _) = opened(&app, &mut owner, false).await;
    let (_, _, body) = at_browsers(&app, "/", Some(&owners), &[]).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["browser"],
        json!(host.spec("olivia").unwrap().id)
    );

    // No longer allowed a browser there: hers is no longer shown to her.
    owner.reauth(&olivia).await;
    owner
        .grant(host.node, ("account", anna.id), "browser.use", "deny")
        .await
        .ok();
    tokio::time::sleep(StdDuration::from_millis(1200)).await;
    let (status, _, _) = at_browsers(&app, "/", Some(&cookie), &[]).await;
    assert_eq!(status, 401);
    ann.post("/api/v1/browser/open", json!({}))
        .await
        .refused(403, "forbidden");

    // It ends with the sign-in it was opened from.
    bob.post("/api/v1/auth/logout", json!({})).await.ok();
    tokio::time::sleep(StdDuration::from_millis(1200)).await;
    let (status, _, _) = at_browsers(&app, "/", Some(&bobs), &[]).await;
    assert_eq!(status, 401);

    // A server with no address for browsers, or no machine named for them, says so.
    let plain = TestApp::new().await;
    let (mut other, _) = plain.set_up().await;
    assert_eq!(other.get("/api/v1/browser").await.ok()["available"], false);
    other
        .post("/api/v1/browser/open", json!({}))
        .await
        .refused(409, "browsers_off");
    let unnamed = TestApp::with_browsers().await;
    let (mut other, _) = unnamed.set_up().await;
    assert_eq!(other.get("/api/v1/browser").await.ok()["available"], false);
    other
        .post("/api/v1/browser/open", json!({}))
        .await
        .refused(409, "no_browser_host");
}

#[tokio::test]
async fn a_browser_nobody_looks_at_is_stopped_and_keeps_what_it_holds() {
    let app = TestApp::with_browsers().await;
    let (_url, mut owner, olivia, host, (mut ann, _), _) = office(&app).await;
    owner.reauth(&olivia).await;
    owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "browser_idle_minutes": 10 }),
        )
        .await
        .ok();
    let (cookie, _) = opened(&app, &mut ann, true).await;
    let first = host.spec("ann").unwrap();
    let sweep = || async {
        pilottree_server::browser::sweep_now(&app.state)
            .await
            .unwrap()
    };

    // While the console says she is looking, it runs.
    for _ in 0..3 {
        app.advance(Duration::minutes(6));
        ann.post("/api/v1/browser/seen", json!({})).await.ok();
        sweep().await;
        assert_eq!(
            ann.get("/api/v1/browser").await.ok()["browser"]["state"],
            "running"
        );
    }
    assert_eq!(played(&host.shared).asked_who_watches, 0);
    // Open in a tab of its own the console sees nothing: the browser is
    // asked whether anyone is there, and someone is.
    played(&host.shared).watching = 1;
    app.advance(Duration::minutes(11));
    sweep().await;
    assert_eq!(played(&host.shared).asked_who_watches, 1);
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["state"],
        "running"
    );

    // Nobody for longer than the settings say: stopped, and said why.
    played(&host.shared).watching = 0;
    app.advance(Duration::minutes(11));
    let before = app.events().await;
    sweep().await;
    assert_eq!(app.event_types_since(before).await, ["browser.stopped"]);
    let mine = ann.get("/api/v1/browser").await.ok();
    assert_eq!(mine["browser"]["state"], "stopped");
    assert_eq!(mine["browser"]["stop_reason"], "idle");
    host.told("ann's browser is not to run", |played| {
        played
            .specs
            .iter()
            .any(|spec| spec.account == "ann" && !spec.run)
    })
    .await;
    // Stopped, not removed.
    assert!(played(&host.shared).purged.is_empty());
    // What her own browser held opens nothing any more.
    tokio::time::sleep(StdDuration::from_millis(1200)).await;
    let (status, _, _) = at_browsers(&app, "/", Some(&cookie), &[]).await;
    assert_eq!(status, 401);
    ann.post("/api/v1/browser/seen", json!({})).await.ok();
    sweep().await;
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["state"],
        "stopped"
    );

    // Opened again it is the same browser: same volume, same sign-in.
    let (_, location) = opened(&app, &mut ann, false).await;
    let again = host.spec("ann").unwrap();
    assert_eq!(
        (again.id, &again.secret, again.run),
        (first.id, &first.secret, true)
    );
    assert_eq!(location, format!("/?usr=owner&pwd={}", first.secret));

    // She stops it herself.
    let before = app.events().await;
    ann.post("/api/v1/browser/stop", json!({})).await.ok();
    assert_eq!(app.event_types_since(before).await, ["browser.stopped"]);
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["stop_reason"],
        "owner"
    );
    ann.post("/api/v1/browser/stop", json!({})).await.ok();
    assert_eq!(app.event_types_since(before).await, ["browser.stopped"]);

    // A machine that cannot start one says why, and she is told.
    played(&host.shared).fail =
        Some("this machine runs no more than 3 browsers at once".to_owned());
    let refused = ann.post("/api/v1/browser/open", json!({})).await;
    assert_eq!(refused.status, 409);
    assert!(
        refused.body.to_string().contains("no more than 3 browsers"),
        "{}",
        refused.body
    );
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["state"],
        "failed"
    );
    played(&host.shared).fail = None;
    opened(&app, &mut ann, false).await;
}

#[tokio::test]
async fn a_browser_goes_with_its_account_or_when_its_owner_or_the_machines_manager_says() {
    let app = TestApp::with_browsers().await;
    let (_url, mut owner, olivia, host, (mut ann, anna), (mut bob, bobby)) = office(&app).await;
    opened(&app, &mut ann, false).await;
    opened(&app, &mut bob, false).await;
    let (hers, his) = (host.spec("ann").unwrap().id, host.spec("bob").unwrap().id);

    // Someone who does not manage the machine stops and removes nobody's.
    ann.post(&format!("/api/v1/browsers/{his}/stop"), json!({}))
        .await
        .refused(403, "no_grant_manage");
    ann.reauth(&anna).await;
    ann.delete(&format!("/api/v1/browsers/{his}"))
        .await
        .refused(403, "no_grant_manage");
    // Whoever does, may: without seeing it.
    let before = app.events().await;
    owner
        .post(&format!("/api/v1/browsers/{his}/stop"), json!({}))
        .await
        .ok();
    assert_eq!(app.event_types_since(before).await, ["browser.stopped"]);
    assert_eq!(
        bob.get("/api/v1/browser").await.ok()["browser"]["stop_reason"],
        "manager"
    );

    // Its owner removes it, having confirmed who they are: everything it
    // was signed in to goes.
    // (Signing in was a while ago.)
    app.advance(Duration::minutes(30));
    bob.delete("/api/v1/browser")
        .await
        .refused(403, "reauth_required");
    bob.reauth(&bobby).await;
    let before = app.events().await;
    bob.delete("/api/v1/browser").await.ok();
    assert_eq!(app.event_types_since(before).await, ["browser.removed"]);
    host.told("bob's browser is to be removed", |played| {
        played.purged == [his]
    })
    .await;
    assert_eq!(
        bob.get("/api/v1/browser").await.ok()["browser"],
        Value::Null
    );
    // A new one is a new one.
    opened(&app, &mut bob, false).await;
    assert_ne!(host.spec("bob").unwrap().id, his);

    // A machine that could not remove one is asked again until it has.
    played(&host.shared).stuck = Some("the volume is in use".to_owned());
    owner.reauth(&olivia).await;
    owner
        .post(
            &format!("/api/v1/admin/accounts/{}/disable", anna.id),
            json!({}),
        )
        .await
        .ok();
    host.told("ann's browser is to be removed", |played| {
        played.purged.contains(&hers)
    })
    .await;
    let waiting = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM browser_instance WHERE id = $1")
            .bind(hers)
            .fetch_one(&app.pool)
            .await
            .unwrap()
    };
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    assert_eq!(waiting().await, 1);
    played(&host.shared).stuck = None;
    played(&host.shared).purged.clear();
    pilottree_server::browser::sweep_now(&app.state)
        .await
        .unwrap();
    host.told("ann's browser is to be removed, again", |played| {
        played.purged.contains(&hers)
    })
    .await;
    for _ in 0..50 {
        if waiting().await == 0 {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert_eq!(waiting().await, 0);
    // Enabled again she has none, and a new one holds nothing of the old.
    owner
        .post(
            &format!("/api/v1/admin/accounts/{}/enable", anna.id),
            json!({}),
        )
        .await
        .ok();
    let mut ann = Client::sign_in(&app, &anna).await;
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"],
        Value::Null
    );
    opened(&app, &mut ann, false).await;
    let new = host.spec("ann").unwrap();
    assert_ne!(new.id, hers);

    // An account that is deleted takes its browser with it too.
    let (mut cy, cyrus) = app.join(&mut owner, "cy", &["member"]).await;
    owner.reauth(&olivia).await;
    owner
        .grant(
            app.root().await,
            ("account", cyrus.id),
            "browser.use",
            "allow",
        )
        .await
        .ok();
    opened(&app, &mut cy, false).await;
    let its = host.spec("cy").unwrap().id;
    owner
        .delete(&format!("/api/v1/admin/accounts/{}", cyrus.id))
        .await
        .ok();
    host.told("cy's browser is to be removed", |played| {
        played.purged.contains(&its)
    })
    .await;
}

#[tokio::test]
async fn where_a_browser_goes_is_kept_without_what_may_be_a_secret() {
    let app = TestApp::with_browsers().await;
    let (_url, mut owner, olivia, host, (mut ann, anna), (mut bob, _)) = office(&app).await;
    opened(&app, &mut ann, false).await;
    let hers = host.spec("ann").unwrap().id;
    let goes = |page: &str, url: &str, title: &str| {
        let event = json!({ "method": "Target.targetInfoChanged", "params": { "targetInfo": {
            "targetId": page, "type": "page", "url": url, "title": title,
        } } });
        let _ = host.events.send((hers, event));
    };
    // (Until the server listens, what the browser says is said to nobody.)
    for _ in 0..100 {
        goes(
            "p1",
            "https://registrar.example.com/login?next=%2Fdomains&token=abc#top",
            "",
        );
        tokio::time::sleep(StdDuration::from_millis(50)).await;
        if ann.get("/api/v1/browser/visits").await.ok()["visits"]
            .as_array()
            .unwrap()
            .len()
            == 1
        {
            break;
        }
    }
    goes(
        "p1",
        "https://registrar.example.com/login?next=%2Fdomains&token=abc#top",
        "registrar.example.com/login?next=%2Fdomains&token=abc",
    );
    goes("p1", "https://registrar.example.com/domains", "Domains");
    goes("p2", "chrome://settings/", "Settings");
    goes(
        "p2",
        "https://ann:hunter2@chat.example.com/team/town-square",
        "Town Square",
    );
    let kept = eventually(&mut ann, "/api/v1/browser/visits", |reply| {
        reply["visits"]
            .as_array()
            .is_some_and(|visits| visits.len() >= 3)
    })
    .await["visits"]
        .clone();
    let listed: Vec<&str> = kept
        .as_array()
        .unwrap()
        .iter()
        .map(|visit| visit["url"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        [
            "https://chat.example.com/team/town-square",
            "https://registrar.example.com/domains",
            "https://registrar.example.com/login",
        ]
    );
    // Not what a page calls itself either: until it has a name of its
    // own, that is its whole address.
    assert!(!kept.to_string().contains("Town Square") && !kept.to_string().contains("next="));
    assert!(!kept.to_string().contains("token") && !kept.to_string().contains("hunter2"));

    // Her own record is hers; an administrator may read it, and that is recorded.
    bob.get("/api/v1/browser/visits")
        .await
        .refused(404, "not_found");
    bob.get(&format!("/api/v1/admin/browsers/{hers}/visits"))
        .await
        .refused(403, "not_platform_admin");
    let before = app.events().await;
    let read = owner
        .get(&format!("/api/v1/admin/browsers/{hers}/visits"))
        .await
        .ok();
    assert_eq!(read["of"], "ann");
    assert_eq!(read["visits"].as_array().unwrap().len(), 3);
    assert_eq!(app.event_types_since(before).await, ["browser.visits_read"]);
    assert_eq!(ann.get("/api/v1/browser").await.ok()["visits_kept"], true);

    // Switched off, nothing more is kept.
    owner.reauth(&olivia).await;
    owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "browser_visit_log": "off" }),
        )
        .await
        .ok();
    goes("p1", "https://bank.example.com/accounts", "Accounts");
    tokio::time::sleep(StdDuration::from_millis(400)).await;
    assert_eq!(
        ann.get("/api/v1/browser/visits").await.ok()["visits"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(ann.get("/api/v1/browser").await.ok()["visits_kept"], false);

    // Where the nodes she sees are entered; and one of them opened in a
    // page of her browser from the tree.
    let shop = owner.node(host.node, "service", "shop").await;
    let site = owner.node(shop, "site", "shop.example.com").await;
    let chat = owner
        .post(
            "/api/v1/nodes",
            json!({ "parent_id": host.node, "type": "service", "name": "chat", "attrs": { "url": "https://chat.example.com/team" } }),
        )
        .await
        .ok();
    owner.node(host.node, "service", "nothing-to-enter").await;
    let hidden = owner
        .post(
            "/api/v1/nodes",
            json!({ "parent_id": host.node, "type": "service", "name": "payroll", "attrs": { "url": "https://payroll.example.com" } }),
        )
        .await
        .ok();
    owner.reauth(&olivia).await;
    owner
        .grant(id(&hidden["id"]), ("account", anna.id), "view", "deny")
        .await
        .ok();
    let entrances = ann.get("/api/v1/entrances").await.ok();
    let listed: Vec<(&str, &str)> = entrances["entrances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entrance| {
            (
                entrance["name"].as_str().unwrap(),
                entrance["url"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("chat", "https://chat.example.com/team"),
            ("shop.example.com", "https://shop.example.com")
        ]
    );
    host.done();
    ann.post("/api/v1/browser/visit", json!({ "node": site }))
        .await
        .ok();
    ann.post(
        "/api/v1/browser/visit",
        json!({ "url": "https://example.org/a?b=1" }),
    )
    .await
    .ok();
    assert_eq!(
        host.done(),
        [
            format!("{hers}: new page https://shop.example.com"),
            format!("{hers}: new page https://example.org/a?b=1"),
        ]
    );
    // Not what is no page, not a node she cannot see, not into anyone else's.
    ann.post(
        "/api/v1/browser/visit",
        json!({ "url": "javascript:alert(1)" }),
    )
    .await
    .refused(400, "not_an_address");
    ann.post(
        "/api/v1/browser/visit",
        json!({ "node": id(&hidden["id"]) }),
    )
    .await
    .refused(404, "not_found");
    ann.post("/api/v1/browser/visit", json!({ "node": id(&chat["id"]) }))
        .await
        .ok();
    assert_eq!(
        host.done(),
        [format!("{hers}: new page https://chat.example.com/team")]
    );
    // A browser that cannot be driven says so rather than nothing.
    played(&host.shared).no_control = true;
    ann.post(
        "/api/v1/browser/visit",
        json!({ "url": "https://example.org/" }),
    )
    .await
    .refused(409, "browser_not_driven");
}

/// The kinds of event since `since` that are about browsers: a session's
/// turns are recorded as each ends, whenever that is.
async fn recorded(app: &TestApp, since: i64) -> Vec<String> {
    app.event_types_since(since)
        .await
        .into_iter()
        .filter(|kind| kind.starts_with("browser."))
        .collect()
}

#[tokio::test]
async fn a_sessions_ai_acts_in_its_owners_browser_once_let_in_and_asks_where_it_must() {
    let app = TestApp::with_browsers().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let host = Host::start(&app, &url, &mut owner, &olivia, "desk-1").await;
    let machine = Machine::new(&app, &url, &mut owner, &olivia, "dev-1").await;
    let root = app.root().await;
    let repository = owner.node(root, "repository", "shop").await;
    let (mut ann, anna) = developer(&app, &mut owner, &olivia, "ann", repository, &machine).await;
    let (mut bob, bobby) = developer(&app, &mut owner, &olivia, "bob", repository, &machine).await;
    owner.reauth(&olivia).await;
    for person in [&anna, &bobby] {
        owner
            .grant(root, ("account", person.id), "browser.use", "allow")
            .await
            .ok();
    }
    owner
        .put(
            &format!("/api/v1/nodes/{root}/ai-policy"),
            json!({ "policy": "full" }),
        )
        .await
        .ok();
    let session = id(&start_session(&mut ann, repository, &machine, "work", "fake").await["id"]);
    in_state(&mut ann, session, "idle").await;
    let mut screen = terminal(&url, &ann, session, "write").await;
    screen.shows("stand-in runtime").await;

    // The tools are there; with no browser, and then with one its owner
    // has not let anyone into, they do nothing.
    says(&mut screen, "mcp list", "browser_click").await;
    says(
        &mut screen,
        "mcp browser_tabs {}",
        "Your owner has no browser in PilotTree yet",
    )
    .await;
    opened(&app, &mut ann, false).await;
    let hers = host.spec("ann").unwrap().id;
    played(&host.shared).pages.insert(
        hers,
        vec![(
            "p1".to_owned(),
            "Domains".to_owned(),
            "https://registrar.example.com/domains?sid=9".to_owned(),
        )],
    );
    let kept_out = "has not let their sessions act in this browser";
    says(&mut screen, "mcp browser_read {}", kept_out).await;

    // Letting them in takes the capability, as a person, on the machine.
    ann.put("/api/v1/browser/ai", json!({ "on": true }))
        .await
        .refused(403, "forbidden");
    owner.reauth(&olivia).await;
    owner
        .grant(root, ("account", anna.id), "browser.ai_control", "allow")
        .await
        .ok();
    assert_eq!(ann.get("/api/v1/browser").await.ok()["can"]["let_ai"], true);
    let before = app.events().await;
    ann.put("/api/v1/browser/ai", json!({ "on": true }))
        .await
        .ok();
    ann.put("/api/v1/browser/ai", json!({ "on": true }))
        .await
        .ok();
    assert_eq!(recorded(&app, before).await, ["browser.ai_let_in"]);

    // Let in, and allowed outright: it reads, clicks, types, presses, goes.
    host.done();
    says(&mut screen, "mcp browser_tabs {}", "1. Domains").await;
    says(&mut screen, "mcp browser_read {}", "Delete domain").await;
    assert!(
        plain(&screen.seen).contains("Your domains"),
        "{}",
        screen.seen
    );
    let before = app.events().await;
    says(&mut screen, "mcp browser_click {\"ref\":1}", "Done: click").await;
    says(
        &mut screen,
        "mcp browser_type {\"ref\":2,\"text\":\"s3cret words\",\"submit\":true}",
        "Done: type 12 characters",
    )
    .await;
    says(
        &mut screen,
        "mcp browser_open {\"url\":\"https://example.org/next?k=v\"}",
        "Done: go to https://example.org/next",
    )
    .await;
    assert_eq!(
        host.done(),
        [
            format!("{hers}: p1 clicked at 10.0,20.0"),
            format!("{hers}: p1 typed \"s3cret words\""),
            format!("{hers}: p1 pressed Enter"),
            format!("{hers}: p1 goes to https://example.org/next?k=v"),
        ]
    );
    // Each is said on the node the session is about, and kept for its
    // owner — what was typed is in neither.
    let kinds = recorded(&app, before).await;
    assert_eq!(
        kinds
            .iter()
            .filter(|kind| *kind == "browser.ai_acted")
            .count(),
        3,
        "{kinds:?}"
    );
    let mine = ann.get("/api/v1/browser").await.ok();
    let summaries: Vec<&str> = mine["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| action["summary"].as_str().unwrap())
        .collect();
    assert_eq!(
        summaries,
        [
            "go to https://example.org/next",
            "type 12 characters into \"Search\" (text) on https://registrar.example.com/domains, and press Enter",
            "click \"example.com\" (a) on https://registrar.example.com/domains",
        ]
    );
    assert!(
        mine["actions"].as_array().unwrap().iter().all(|action| {
            action["state"] == "done" && action["session"]["id"] == json!(session)
        })
    );
    let written: String = sqlx::query_scalar(
        "SELECT string_agg(payload::text, ' ') FROM event WHERE type LIKE 'browser.%'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert!(!written.contains("s3cret") && !mine.to_string().contains("s3cret"));
    assert!(
        !written.contains("sid=9") && !written.contains("k=v"),
        "{written}"
    );
    // And on the node the session is about, where those who follow the
    // project's work see it.
    let on_node: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM event WHERE type = 'browser.ai_acted' AND node_id = $1",
    )
    .bind(repository)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(on_node, 3);

    // What is wrong with a call is said, and nothing is done.
    for (line, said) in [
        (
            "mcp browser_open {\"url\":\"file:///etc/passwd\"}",
            "`url` is the address of a page",
        ),
        ("mcp browser_press {\"key\":\"F12\"}", "`key` is one of"),
        ("mcp browser_click {}", "`ref` is needed"),
        (
            "mcp browser_click {\"ref\":9}",
            "nothing on the page is numbered 9",
        ),
        (
            "mcp browser_read {\"tab\":5}",
            "`tab` is a number from 1 to 1",
        ),
    ] {
        says(&mut screen, line, said).await;
    }
    assert!(host.done().is_empty());

    // Where the AI is to ask first, each thing it would do waits for its
    // owner's word — hers, and nobody else's.
    owner.reauth(&olivia).await;
    owner
        .put(
            &format!("/api/v1/nodes/{repository}/ai-policy"),
            json!({ "policy": "approval" }),
        )
        .await
        .ok();
    let before = app.events().await;
    let mark = typed(&mut screen, "mcp browser_click {\"ref\":3}").await;
    let asks = |reply: &Value| {
        reply["asks"]
            .as_array()
            .is_some_and(|asks| !asks.is_empty())
    };
    let asked = eventually(&mut ann, "/api/v1/browser", asks).await;
    let ask = &asked["asks"][0];
    assert_eq!(
        ask["summary"],
        "click \"Delete domain\" (button) on https://example.org/next"
    );
    assert_eq!(ask["state"], "waiting");
    assert!(host.done().is_empty());
    let answer = format!("/api/v1/browser/asks/{}", id(&ask["id"]));
    owner
        .post(&answer, json!({ "allow": true }))
        .await
        .refused(404, "not_found");
    bob.post(&answer, json!({ "allow": true }))
        .await
        .refused(404, "not_found");
    ann.post(&answer, json!({ "allow": true })).await.ok();
    ann.post(&answer, json!({ "allow": false }))
        .await
        .refused(409, "not_waiting");
    after(&mut screen, &mark, "Done: click \"Delete domain\"").await;
    assert_eq!(host.done(), [format!("{hers}: p1 clicked at 30.0,60.0")]);
    let kinds: Vec<String> = app
        .event_types_since(before)
        .await
        .into_iter()
        .filter(|kind| kind.starts_with("browser."))
        .collect();
    assert_eq!(
        kinds,
        [
            "browser.ai_asked",
            "browser.ai_answered",
            "browser.ai_acted"
        ]
    );
    // She was told that it asks.
    let told = ann.get("/api/v1/me/notifications").await.ok();
    assert!(told.to_string().contains("browser.ai_asked"), "{told}");
    // Said no: not done, and the AI is told.
    let mark = typed(&mut screen, "mcp browser_press {\"key\":\"Enter\"}").await;
    let asked = eventually(&mut ann, "/api/v1/browser", asks).await;
    ann.post(
        &format!("/api/v1/browser/asks/{}", id(&asked["asks"][0]["id"])),
        json!({ "allow": false }),
    )
    .await
    .ok();
    after(&mut screen, &mark, "Your owner said no to: press Enter").await;
    assert!(host.done().is_empty());
    // Looking needs no asking.
    says(&mut screen, "mcp browser_read {}", "Your domains").await;

    // Another person's session acts in that person's browser, never in hers.
    owner.reauth(&olivia).await;
    owner
        .put(
            &format!("/api/v1/nodes/{repository}/ai-policy"),
            json!({ "policy": "full" }),
        )
        .await
        .ok();
    owner
        .grant(root, ("account", bobby.id), "browser.ai_control", "allow")
        .await
        .ok();
    let other = id(&start_session(&mut bob, repository, &machine, "his", "fake").await["id"]);
    in_state(&mut bob, other, "idle").await;
    let mut his_screen = terminal(&url, &bob, other, "write").await;
    his_screen.shows("stand-in runtime").await;
    let new_page = "mcp browser_open {\"url\":\"https://example.org/bob\",\"new_tab\":true}";
    says(
        &mut his_screen,
        new_page,
        "Your owner has no browser in PilotTree yet",
    )
    .await;
    opened(&app, &mut bob, false).await;
    let his = host.spec("bob").unwrap().id;
    bob.put("/api/v1/browser/ai", json!({ "on": true }))
        .await
        .ok();
    says(&mut his_screen, new_page, "Your domains").await;
    assert_eq!(
        host.done(),
        [format!("{his}: new page https://example.org/bob")]
    );

    // A browser that ended by itself — its machine says so — is not acted
    // in, let in or not; it is when its machine says it runs again.
    let ended = |state| Up::Browsers {
        browsers: vec![BrowserState {
            id: hers,
            state,
            error: String::new(),
            port: 52000,
        }],
    };
    host.say.send(ended(BrowserRun::Stopped)).await.unwrap();
    eventually(&mut ann, "/api/v1/browser", |reply| {
        reply["browser"]["state"] != "running"
    })
    .await;
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["lets_ai"],
        true
    );
    host.done();
    says(
        &mut screen,
        "mcp browser_read {}",
        "Your owner's browser is not running",
    )
    .await;
    says(
        &mut screen,
        "mcp browser_press {\"key\":\"Enter\"}",
        "Your owner's browser is not running",
    )
    .await;
    assert!(host.done().is_empty());
    host.say.send(ended(BrowserRun::Running)).await.unwrap();
    eventually(&mut ann, "/api/v1/browser", |reply| {
        reply["browser"]["state"] == "running"
    })
    .await;
    says(&mut screen, "mcp browser_read {}", "Your domains").await;

    // Kept out again, and out when the browser stops.
    let before = app.events().await;
    ann.put("/api/v1/browser/ai", json!({ "on": false }))
        .await
        .ok();
    assert_eq!(recorded(&app, before).await, ["browser.ai_kept_out"]);
    says(&mut screen, "mcp browser_read {}", kept_out).await;
    ann.put("/api/v1/browser/ai", json!({ "on": true }))
        .await
        .ok();
    ann.post("/api/v1/browser/stop", json!({})).await.ok();
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["lets_ai"],
        false
    );
    ann.put("/api/v1/browser/ai", json!({ "on": true }))
        .await
        .refused(409, "browser_stopped");
    opened(&app, &mut ann, false).await;
    assert_eq!(
        ann.get("/api/v1/browser").await.ok()["browser"]["lets_ai"],
        false
    );
    says(&mut screen, "mcp browser_read {}", kept_out).await;
    let _ = host.agent;
}
