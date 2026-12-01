//! Sessions, from the console's API to a real agent running real `tmux`:
//! who may start, type into, watch, stop and remove one; that a secret
//! reaches a session and nothing else; and that sessions come back when
//! their machine does.
//!
//! The agent here is the real one. Sessions run as this process's own
//! user (`isolation = "none"`); the Linux users that keep accounts apart
//! need root and are walked through by `make e2e`.

use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::time::Duration as StdDuration;

use futures_util::{SinkExt, StreamExt};
use pilottree_agent::agent::Agent;
use pilottree_agent::config::{Config, Paths};
use pilottree_agent::identity::Identity;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

use crate::agents::{eventually, prepare};
use crate::harness::{Client, ORIGIN, Person, TestApp};
use crate::id;

const SECRET: &str = "sk_test_51Hh-not-a-real-key-9zQ";
const WAIT: StdDuration = StdDuration::from_secs(40);

/// The agent's program, which a session's launcher and the stand-in
/// runtime are. `cargo test --workspace` builds it beside the tests; a run
/// of this package alone needs `cargo build -p pilottree-agent` first.
fn agent_exe() -> PathBuf {
    let test = std::env::current_exe().unwrap();
    // Somewhere above the test program is the directory programs are built into.
    test.ancestors()
        .map(|dir| dir.join("pt-agent"))
        .find(|exe| exe.is_file())
        .expect("pt-agent is not built: `cargo build -p pilottree-agent`")
}

fn sh(dir: &Path, script: &str) -> String {
    let out = Process::new("sh")
        .args(["-c", script])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A machine that hosts sessions: a node, and the real agent on it.
pub struct Machine {
    pub node: Uuid,
    pub agent: Uuid,
    dir: PathBuf,
    config: Config,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Machine {
    pub async fn new(
        app: &TestApp,
        url: &str,
        owner: &mut Client<'_>,
        olivia: &Person,
        name: &str,
    ) -> Self {
        Self::with(app, url, owner, olivia, name, None).await
    }

    /// A machine that also takes operations, within `exec`: the `[exec]`
    /// part of its configuration, where `{dir}` is the machine's own
    /// directory.
    pub async fn with(
        app: &TestApp,
        url: &str,
        owner: &mut Client<'_>,
        olivia: &Person,
        name: &str,
        exec: Option<&str>,
    ) -> Self {
        Self::with_modules(app, url, owner, olivia, name, exec, None).await
    }

    /// A machine that also runs extension modules, within `extensions`:
    /// the `[extensions]` part of its configuration.
    pub async fn with_modules(
        app: &TestApp,
        url: &str,
        owner: &mut Client<'_>,
        olivia: &Person,
        name: &str,
        exec: Option<&str>,
        extensions: Option<&str>,
    ) -> Self {
        let root = app.root().await;
        let node = owner.node(root, "server", name).await;
        let prepared = prepare(owner, olivia, node).await;
        let machine = Self::from_code(
            url,
            node,
            id(&prepared["agent_id"]),
            prepared["code"].as_str().unwrap(),
            exec,
            extensions,
        );
        let path = format!("/api/v1/nodes/{node}/agent");
        eventually(owner, &path, |reply| {
            reply["agent"]["status"] == "online" && reply["agent"]["limits"]["sessions"].is_object()
        })
        .await;
        machine
    }

    /// The real agent, started with an enrolment code for a place that is
    /// prepared already — however the code was come by.
    pub fn from_code(
        url: &str,
        node: Uuid,
        agent: Uuid,
        code: &str,
        exec: Option<&str>,
        extensions: Option<&str>,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("pt-machine-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        std::fs::create_dir_all(dir.join("state")).unwrap();
        sh(&dir, "age-keygen -o age.key 2>/dev/null");
        let recipient = sh(&dir, "age-keygen -y age.key");
        std::fs::write(
            dir.join("plain.yaml"),
            format!("STRIPE_KEY: {SECRET}\nPROD_KEY: live-key-never-for-a-session\n"),
        )
        .unwrap();
        sh(
            &dir,
            &format!(
                "sops encrypt --age {} plain.yaml > secrets/app.enc.yaml && rm plain.yaml",
                recipient.trim()
            ),
        );
        let database = std::env::var("PILOTTREE_TEST_DATABASE_URL").unwrap();
        std::fs::write(dir.join("postgres.url"), database).unwrap();
        let text = format!(
            r#"
observe = false
[modules]
sessions = true
exec = {operations}
extensions = {modules}
[sessions]
isolation = "none"
home = "{dir}/home"
runtime_dir = "{dir}/run"
hook_socket = "{dir}/hook.sock"
runtimes = ["fake", "shell"]
ports = "44000-44099"
postgres_url_file = "{dir}/postgres.url"
[secrets.sops]
dir = "{dir}/secrets"
age_key_file = "{dir}/age.key"
[exec]
{exec}
[extensions]
{extensions}
"#,
            dir = dir.display(),
            operations = exec.is_some(),
            modules = extensions.is_some(),
            extensions = extensions.unwrap_or_default(),
            exec = exec
                .unwrap_or_default()
                .replace("{dir}", &dir.display().to_string()),
        );
        let config = Config::parse(&text).unwrap();
        Identity::new(url, code)
            .unwrap()
            .save(&dir.join("state"))
            .unwrap();
        let mut machine = Self {
            node,
            agent,
            dir,
            config,
            task: None,
        };
        machine.start();
        machine
    }

    /// The agent starts, as after an installation or a restart.
    pub fn start(&mut self) {
        let state = self.dir.join("state");
        let identity = Identity::load(&state).unwrap();
        let paths = Paths {
            config: self.dir.join("agent.toml"),
            state,
        };
        let agent = Agent::new(self.config.clone(), paths, identity, agent_exe());
        self.task = Some(tokio::spawn(async move {
            let _ = agent.run().await;
        }));
    }

    /// The agent is gone. Its sessions are not.
    pub fn halt(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    fn sessions(&self) -> Vec<Uuid> {
        std::fs::read_to_string(self.dir.join("state/sessions.json"))
            .ok()
            .and_then(|book| serde_json::from_str::<Value>(&book).ok())
            .and_then(|book| book["sessions"].as_object().cloned())
            .map(|sessions| sessions.keys().filter_map(|id| id.parse().ok()).collect())
            .unwrap_or_default()
    }

    fn tmux(id: Uuid, command: &str) -> bool {
        Process::new("tmux")
            .args(["-L", &format!("pt-{}", id.simple()), command])
            .output()
            .is_ok_and(|out| out.status.success())
    }

    pub fn alive(id: Uuid) -> bool {
        Self::tmux(id, "has-session")
    }

    /// Everything on the machine stops at once, as when it loses power:
    /// the agent first and for good, so that it is not there to see its
    /// sessions go.
    pub async fn power_off(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        }
        self.kill_sessions();
    }

    fn kill_sessions(&self) {
        for id in self.sessions() {
            Self::tmux(id, "kill-server");
        }
    }

    /// The machine's own directory: its configuration, and a place for
    /// what a test has its programs leave behind.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn workdir(&self, id: Uuid) -> PathBuf {
        self.dir
            .join("home/pilottree/sessions")
            .join(id.simple().to_string())
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.halt();
        self.kill_sessions();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A browser's end of a terminal.
pub struct Screen {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    pub seen: String,
    closed: Option<String>,
}

/// Opens a terminal the way the console does — or not quite, to see it refused.
async fn open(
    url: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    session: Uuid,
    mode: &str,
) -> Result<Screen, u16> {
    let address = format!(
        "{}/api/v1/sessions/{session}/terminal?mode={mode}&cols=100&rows=30",
        url.replace("http://", "ws://")
    );
    let mut request = address.into_client_request().unwrap();
    if let Some(cookie) = cookie {
        let value = format!("{}={cookie}", crate::harness::SESSION_COOKIE)
            .parse()
            .unwrap();
        request.headers_mut().insert("cookie", value);
    }
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert("origin", origin.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(request).await {
        Ok((socket, _)) => Ok(Screen {
            socket,
            seen: String::new(),
            closed: None,
        }),
        Err(WsError::Http(response)) => Err(response.status().as_u16()),
        Err(other) => panic!("the terminal could not be asked for: {other}"),
    }
}

pub async fn terminal(url: &str, client: &Client<'_>, session: Uuid, mode: &str) -> Screen {
    open(url, client.cookie.as_deref(), Some(ORIGIN), session, mode)
        .await
        .unwrap_or_else(|status| panic!("the terminal was refused with {status}"))
}

async fn refused(url: &str, client: &Client<'_>, session: Uuid, mode: &str) -> u16 {
    match open(url, client.cookie.as_deref(), Some(ORIGIN), session, mode).await {
        Err(status) => status,
        Ok(_) => panic!("the terminal was opened"),
    }
}

impl Screen {
    pub async fn type_in(&mut self, text: &str) {
        self.socket
            .send(Message::Binary(text.as_bytes().to_vec().into()))
            .await
            .unwrap();
    }

    /// Takes what arrives until `done`, or the terminal closes, or time is up.
    async fn until(&mut self, what: &str, done: impl Fn(&Screen) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !done(self) {
            let message = tokio::time::timeout_at(deadline, self.socket.next())
                .await
                .unwrap_or_else(|_| panic!("never: {what}\nscreen: {:?}", self.seen));
            match message {
                Some(Ok(Message::Binary(bytes))) => {
                    self.seen.push_str(&String::from_utf8_lossy(&bytes))
                }
                Some(Ok(Message::Text(text))) => {
                    let said: Value = serde_json::from_str(text.as_str()).unwrap();
                    assert_eq!(said["t"], "closed");
                    self.closed = Some(said["reason"].as_str().unwrap().to_owned());
                }
                Some(Ok(_)) => {}
                Some(Err(_)) | None => {
                    self.closed
                        .get_or_insert_with(|| "the connection ended".to_owned());
                    if !done(self) {
                        panic!(
                            "closed ({:?}) before: {what}\nscreen: {:?}",
                            self.closed, self.seen
                        );
                    }
                }
            }
        }
    }

    /// Waits until everything the terminal has shown satisfies `done`.
    pub async fn shows_that(&mut self, what: &str, done: impl Fn(&str) -> bool) {
        self.until(what, |screen| done(&screen.seen)).await;
    }

    pub async fn shows(&mut self, needle: &str) {
        self.until(&format!("the terminal shows {needle:?}"), |screen| {
            screen.seen.contains(needle)
        })
        .await;
    }

    async fn closes(&mut self) -> String {
        self.until("the terminal closes", |screen| screen.closed.is_some())
            .await;
        self.closed.clone().unwrap()
    }
}

pub async fn start_session(
    client: &mut Client<'_>,
    node: Uuid,
    machine: &Machine,
    name: &str,
    runtime: &str,
) -> Value {
    let body =
        json!({ "node_id": node, "agent_id": machine.agent, "name": name, "runtime": runtime });
    client.post("/api/v1/sessions", body).await.ok()
}

pub async fn in_state(client: &mut Client<'_>, session: Uuid, state: &str) -> Value {
    eventually(client, &format!("/api/v1/sessions/{session}"), |reply| {
        reply["state"] == state
    })
    .await
}

/// A project with a repository node, a machine, and its owner.
async fn workshop(app: &TestApp) -> (String, Client<'_>, Person, Uuid, Machine) {
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let repository = owner.node(root, "repository", "app").await;
    let machine = Machine::new(app, &url, &mut owner, &olivia, "dev-1").await;
    (url, owner, olivia, repository, machine)
}

/// A colleague allowed to have sessions about `node` on the machine.
pub async fn developer<'a>(
    app: &'a TestApp,
    owner: &mut Client<'_>,
    olivia: &Person,
    name: &str,
    node: Uuid,
    machine: &Machine,
) -> (Client<'a>, Person) {
    let (client, person) = app.join(owner, name, &["member"]).await;
    owner.reauth(olivia).await;
    for on in [node, machine.node] {
        owner
            .grant(on, ("account", person.id), "session.manage", "allow")
            .await
            .ok();
    }
    (client, person)
}

#[tokio::test]
async fn five_people_each_run_a_session_and_none_is_in_anothers_way() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let names = ["ana", "ben", "cy", "dee", "eli"];
    let mut people = Vec::new();
    for name in names {
        let (mut client, person) =
            developer(&app, &mut owner, &olivia, name, repository, &machine).await;
        let session = start_session(
            &mut client,
            repository,
            &machine,
            &format!("{name}'s work"),
            "fake",
        )
        .await;
        people.push((client, person, id(&session["id"])));
    }

    // Each has their own: a Linux user's name, a branch, a set of ports.
    let mut ports = Vec::new();
    for (index, (client, _, session)) in people.iter_mut().enumerate() {
        let shown = in_state(client, *session, "idle").await;
        assert_eq!(shown["mine"], true);
        assert_eq!(shown["owner"]["username"], names[index]);
        assert!(
            shown["branch"]
                .as_str()
                .unwrap()
                .starts_with(&format!("pt/{}/", names[index]))
        );
        assert_eq!(shown["port_count"], 10);
        ports.push(shown["port_base"].as_i64().unwrap());
    }
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 5, "{ports:?}");
    let users: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT linux_username FROM account WHERE username = ANY($1) ORDER BY username",
    )
    .bind(names.map(str::to_owned).to_vec())
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert_eq!(users, names.map(|name| Some(format!("pt-{name}"))));

    // Each types into their own, all at once, and sees only their own.
    let mut screens = Vec::new();
    for (client, _, session) in &people {
        screens.push(terminal(&url, client, *session, "write").await);
    }
    for (screen, name) in screens.iter_mut().zip(names) {
        screen.shows("stand-in runtime").await;
        screen.type_in(&format!("this is {name}\n")).await;
    }
    for (screen, name) in screens.iter_mut().zip(names) {
        screen.shows(&format!("you said: this is {name}")).await;
        for other in names.iter().filter(|other| **other != name) {
            assert!(
                !screen.seen.contains(&format!("this is {other}")),
                "{name} saw {other}"
            );
        }
    }

    // Nobody types into someone else's — not a colleague, not the owner of
    // the whole project.
    let (ana, _, _) = &people[0];
    let ben_session = people[1].2;
    assert_eq!(refused(&url, ana, ben_session, "write").await, 403);
    assert_eq!(refused(&url, &owner, ben_session, "write").await, 403);
    // Looking takes its own capability ...
    assert_eq!(refused(&url, ana, ben_session, "watch").await, 403);
    owner.reauth(&olivia).await;
    let ana_id = people[0].1.id;
    owner
        .grant(repository, ("account", ana_id), "session.watch", "allow")
        .await
        .ok();
    let mut watching = terminal(&url, &people[0].0, ben_session, "watch").await;
    watching.shows("you said: this is ben").await;
    // ... and is looking only.
    watching.type_in("typed by the watcher\n").await;
    screens[1].type_in("still ben\n").await;
    watching.shows("you said: still ben").await;
    assert!(!watching.seen.contains("watcher"));
    assert!(!screens[1].seen.contains("watcher"));

    // Ben closes his session to watching: the watcher's terminal goes, and
    // cannot be opened again.
    let (ben, _, _) = &mut people[1];
    let closed = ben
        .patch(
            &format!("/api/v1/sessions/{ben_session}"),
            json!({ "watchable": false }),
        )
        .await
        .ok();
    assert_eq!(closed["watchable"], false);
    assert!(watching.closes().await.contains("no longer allowed"));
    assert_eq!(refused(&url, &people[0].0, ben_session, "watch").await, 403);
    // Only its owner decides that.
    people[0]
        .0
        .patch(
            &format!("/api/v1/sessions/{ben_session}"),
            json!({ "watchable": true }),
        )
        .await
        .refused(403, "not_session_owner");

    // Everyone who sees the node sees the sessions about it, and what they
    // may do with each.
    let listed = people[0]
        .0
        .get(&format!("/api/v1/sessions?node={repository}"))
        .await
        .ok();
    let listed = listed["sessions"].as_array().unwrap();
    assert_eq!(listed.len(), 5);
    for session in listed {
        let mine = session["owner"]["username"] == "ana";
        assert_eq!(session["can"]["attach"], mine, "{session}");
        assert_eq!(session["can"]["stop"], mine, "{session}");
    }
    let mine = people[0].0.get("/api/v1/sessions?mine=true").await.ok();
    assert_eq!(mine["sessions"].as_array().unwrap().len(), 1);

    // Who opened which terminal is on record.
    let kinds = app.event_types_since(0).await;
    let count = |kind: &str| kinds.iter().filter(|k| *k == kind).count();
    assert_eq!(count("session.created"), 5);
    assert_eq!(count("session.attached"), 5);
    assert_eq!(count("session.watched"), 1);
}

#[tokio::test]
async fn a_session_needs_the_capability_where_it_is_about_and_where_it_runs() {
    let app = TestApp::new().await;
    let (_url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let (mut mallory, mallory_person) = app.join(&mut owner, "mallory", &["member"]).await;
    let body =
        json!({ "node_id": repository, "agent_id": machine.agent, "name": "x", "runtime": "fake" });

    // A member sees the tree and may start nothing.
    mallory
        .post("/api/v1/sessions", body.clone())
        .await
        .refused(403, "forbidden");
    let options = mallory
        .get(&format!("/api/v1/sessions/options?node={repository}"))
        .await
        .ok();
    assert_eq!(options["allowed"], false);
    assert_eq!(options["machines"], json!([]));

    // Allowed on the repository, not on the machine: still nothing.
    owner.reauth(&olivia).await;
    owner
        .grant(
            repository,
            ("account", mallory_person.id),
            "session.manage",
            "allow",
        )
        .await
        .ok();
    mallory
        .post("/api/v1/sessions", body.clone())
        .await
        .refused(403, "forbidden");
    // On both: yes, and the machine is offered.
    owner
        .grant(
            machine.node,
            ("account", mallory_person.id),
            "session.manage",
            "allow",
        )
        .await
        .ok();
    let options = mallory
        .get(&format!("/api/v1/sessions/options?node={repository}"))
        .await
        .ok();
    assert_eq!(options["allowed"], true);
    assert_eq!(options["machines"][0]["agent_id"], json!(machine.agent));
    assert_eq!(options["machines"][0]["isolation"], "none");
    let runtimes: Vec<&str> = options["machines"][0]["runtimes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|runtime| runtime["key"].as_str().unwrap())
        .collect();
    assert_eq!(runtimes, ["fake", "shell"]);

    // What the machine does not offer cannot be asked of it.
    let mut wrong = body.clone();
    wrong["runtime"] = json!("claude-code");
    mallory
        .post("/api/v1/sessions", wrong)
        .await
        .refused(400, "unknown_runtime");
    let mut unnamed = body.clone();
    unnamed["name"] = json!("  ");
    mallory
        .post("/api/v1/sessions", unnamed)
        .await
        .refused(400, "invalid_name");
    // A machine that only reports hosts no sessions.
    let root = app.root().await;
    let other = owner.node(root, "server", "db-1").await;
    let prepared = prepare(&mut owner, &olivia, other).await;
    owner
        .grant(
            other,
            ("account", mallory_person.id),
            "session.manage",
            "allow",
        )
        .await
        .ok();
    let mut elsewhere = body.clone();
    elsewhere["agent_id"] = prepared["agent_id"].clone();
    mallory
        .post("/api/v1/sessions", elsewhere)
        .await
        .refused(409, "no_sessions_here");

    // Not with an API token: a session is used by the person themself.
    mallory.reauth(&mallory_person).await;
    let token = mallory
        .post("/api/v1/me/tokens", json!({ "name": "script" }))
        .await
        .ok();
    let mut script = app.visitor();
    script.bearer = Some(token["token"].as_str().unwrap().to_owned());
    script
        .post("/api/v1/sessions", body.clone())
        .await
        .refused(403, "not_with_a_token");

    // One at a time, when that is the limit.
    app.setting("work_sessions_per_account", 1).await;
    let first = mallory.post("/api/v1/sessions", body.clone()).await.ok();
    mallory
        .post("/api/v1/sessions", body.clone())
        .await
        .refused(409, "too_many_sessions");
    // A stopped one does not count.
    let first = id(&first["id"]);
    mallory
        .post(&format!("/api/v1/sessions/{first}/stop"), json!({}))
        .await
        .ok();
    let second = mallory.post("/api/v1/sessions", body).await.ok();
    mallory
        .post(&format!("/api/v1/sessions/{first}/start"), json!({}))
        .await
        .refused(409, "too_many_sessions");

    // Whoever manages the node can end a session left running; a
    // colleague cannot, and nobody but its owner starts it again.
    let second = id(&second["id"]);
    let (mut carol, _) = developer(&app, &mut owner, &olivia, "carol", repository, &machine).await;
    carol
        .post(&format!("/api/v1/sessions/{second}/stop"), json!({}))
        .await
        .refused(403, "no_grant_manage");
    owner
        .post(&format!("/api/v1/sessions/{second}/stop"), json!({}))
        .await
        .ok();
    owner
        .post(&format!("/api/v1/sessions/{second}/start"), json!({}))
        .await
        .refused(403, "not_session_owner");
    // Someone who does not see the node is told there is no such session.
    owner
        .grant(repository, ("account", mallory_person.id), "view", "deny")
        .await
        .ok();
    let (mut dana, _) = app.join(&mut owner, "dana", &["member"]).await;
    owner
        .grant(
            repository,
            ("role", app.role_id("member").await),
            "view",
            "deny",
        )
        .await
        .ok();
    dana.get(&format!("/api/v1/sessions/{second}"))
        .await
        .refused(404, "not_found");
}

#[tokio::test]
async fn a_session_is_stopped_started_archived_and_removed() {
    let app = TestApp::new().await;
    let (url, mut owner, _olivia, repository, machine) = workshop(&app).await;
    let session = start_session(&mut owner, repository, &machine, "the login page", "fake").await;
    let session = id(&session["id"]);
    let path = format!("/api/v1/sessions/{session}");
    in_state(&mut owner, session, "idle").await;
    let mut screen = terminal(&url, &owner, session, "write").await;
    screen.shows("stand-in runtime").await;
    screen.type_in("remember the blue door\n").await;
    screen.shows("you said: remember the blue door").await;

    // Stopped: the terminal goes, the machine no longer runs it, the files stay.
    let stopped = owner.post(&format!("{path}/stop"), json!({})).await.ok();
    assert_eq!(
        (stopped["state"].clone(), stopped["desired"].clone()),
        (json!("stopped"), json!("stopped"))
    );
    screen.closes().await;
    for _ in 0..100 {
        if !Machine::alive(session) {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    assert!(!Machine::alive(session));
    assert!(machine.workdir(session).is_dir());
    assert_eq!(refused(&url, &owner, session, "write").await, 409);
    owner
        .post(&format!("{path}/stop"), json!({}))
        .await
        .refused(409, "already_stopped");

    // Started again: the same conversation.
    let started = owner.post(&format!("{path}/start"), json!({})).await.ok();
    assert_eq!(started["state"], "starting");
    in_state(&mut owner, session, "idle").await;
    owner
        .post(&format!("{path}/start"), json!({}))
        .await
        .refused(409, "already_running");
    let mut screen = terminal(&url, &owner, session, "write").await;
    screen.shows("you: remember the blue door").await;

    // The person ends the runtime themself: the session is stopped, and
    // the server does not start it again.
    let before = app.events().await;
    screen.type_in("exit\n").await;
    let ended = eventually(&mut owner, &path, |reply| reply["desired"] == "stopped").await;
    assert_eq!(ended["state"], "stopped");
    assert!(
        app.event_types_since(before)
            .await
            .contains(&"session.ended".to_owned())
    );
    tokio::time::sleep(StdDuration::from_secs(12)).await;
    assert!(!Machine::alive(session), "it was started again unasked");

    // Archived: no longer among the sessions, and not to be started.
    std::fs::write(machine.workdir(session).join("notes.txt"), "kept").unwrap();
    owner.delete(&path).await.refused(409, "not_archived");
    let archived = owner.post(&format!("{path}/archive"), json!({})).await.ok();
    assert_eq!(archived["state"], "archived");
    owner
        .post(&format!("{path}/start"), json!({}))
        .await
        .refused(409, "archived");
    let listed = owner.get("/api/v1/sessions").await.ok();
    assert_eq!(listed["sessions"], json!([]));
    let listed = owner.get("/api/v1/sessions?archived=true").await.ok();
    assert_eq!(listed["sessions"][0]["id"], json!(session));
    // Its files are still on the machine.
    tokio::time::sleep(StdDuration::from_secs(1)).await;
    assert!(machine.workdir(session).join("notes.txt").exists());

    // Removed: the machine deletes the files and says so; only then is
    // the session gone from the server.
    let before = app.events().await;
    let asked = owner.delete(&path).await.ok();
    assert_eq!(asked["machine_online"], true);
    for _ in 0..200 {
        if owner.get(&path).await.status.as_u16() == 404 {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    owner.get(&path).await.refused(404, "not_found");
    assert!(!machine.workdir(session).exists());
    assert!(
        app.event_types_since(before)
            .await
            .contains(&"session.purged".to_owned())
    );
}

#[tokio::test]
async fn a_secret_reaches_the_session_and_neither_the_screen_nor_the_server() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let secrets = format!("/api/v1/nodes/{repository}/secrets");
    let pointer = json!({
        "name": "STRIPE_KEY", "backend": "sops", "locator": "app.enc.yaml#STRIPE_KEY",
        "description": "Stripe, test mode",
    });

    // Saying where a secret is kept takes a fresh confirmation of identity.
    let (mut dev, dev_person) =
        developer(&app, &mut owner, &olivia, "dev", repository, &machine).await;
    owner.reauth(&olivia).await;
    owner.post(&secrets, pointer.clone()).await.ok();
    owner
        .post(&secrets, pointer.clone())
        .await
        .refused(409, "already_exists");
    for (field, bad) in [
        ("name", "not a name"),
        ("name", "PILOTTREE_SESSION"),
        ("backend", "notepad"),
        ("locator", ""),
    ] {
        let mut wrong = pointer.clone();
        wrong["name"] = json!("OTHER");
        wrong[field] = json!(bad);
        assert_eq!(
            owner.post(&secrets, wrong).await.status.as_u16(),
            400,
            "{field}={bad}"
        );
    }
    dev.reauth(&dev_person).await;
    dev.post(
        &secrets,
        json!({ "name": "MINE", "backend": "sops", "locator": "a#b" }),
    )
    .await
    .refused(403, "forbidden");

    // A secret of production's is never a session's, whoever may use it.
    owner
        .put(
            "/api/v1/environments/production",
            json!({ "name": "Production", "is_production": true }),
        )
        .await
        .ok();
    let live = owner.node(repository, "folder", "live").await;
    owner
        .patch(
            &format!("/api/v1/nodes/{live}"),
            json!({ "environment": "production" }),
        )
        .await
        .ok();
    owner.reauth(&olivia).await;
    owner
        .post(
            &format!("/api/v1/nodes/{live}/secrets"),
            json!({ "name": "PROD_KEY", "backend": "sops", "locator": "app.enc.yaml#PROD_KEY" }),
        )
        .await
        .ok();
    for on in [repository, live] {
        owner
            .grant(on, ("account", dev_person.id), "secret.use", "allow")
            .await
            .ok();
    }

    // Two sessions about the production folder: the developer's, who may
    // use the secrets, and a colleague's, who may not.
    let (mut other, _) = developer(&app, &mut owner, &olivia, "other", repository, &machine).await;
    let with = id(&start_session(&mut dev, live, &machine, "with", "fake").await["id"]);
    let without = id(&start_session(&mut other, live, &machine, "without", "fake").await["id"]);
    in_state(&mut dev, with, "idle").await;
    in_state(&mut other, without, "idle").await;

    let mut screen = terminal(&url, &dev, with, "write").await;
    screen.shows("stand-in runtime").await;
    screen.type_in("env STRIPE_KEY\n").await;
    // The runtime has it; the screen shows that it is there, not what it is.
    screen.shows("STRIPE_KEY=********").await;
    screen.type_in("env PROD_KEY\n").await;
    screen.shows("PROD_KEY=\r").await;
    assert!(!screen.seen.contains(SECRET));
    assert!(!screen.seen.contains("live-key"));

    let mut screen = terminal(&url, &other, without, "write").await;
    screen.shows("stand-in runtime").await;
    screen.type_in("env STRIPE_KEY\n").await;
    screen.shows("STRIPE_KEY=\r").await;

    // What each is told about the secrets of the node.
    let listed = dev.get(&format!("/api/v1/nodes/{live}/secrets")).await.ok();
    let by_name = |name: &str| {
        listed["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|secret| secret["name"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(by_name("STRIPE_KEY")["given_to_my_sessions"], true);
    assert_eq!(by_name("STRIPE_KEY")["inherited"], true);
    assert_eq!(by_name("PROD_KEY")["given_to_my_sessions"], false);
    // Where it is kept is for those who look after it.
    assert_eq!(by_name("STRIPE_KEY")["locator"], Value::Null);
    let listed = other
        .get(&format!("/api/v1/nodes/{live}/secrets"))
        .await
        .ok();
    assert_eq!(listed["secrets"], json!([]));
    let listed = owner.get(&secrets).await.ok();
    assert_eq!(listed["secrets"][0]["locator"], "app.enc.yaml#STRIPE_KEY");
    let secret = id(&listed["secrets"][0]["id"]);

    // Being shown the value is its own capability, and a confirmation.
    let reveal = format!("/api/v1/secrets/{secret}/reveal");
    let ask = json!({ "agent_id": machine.agent });
    dev.reauth(&dev_person).await;
    dev.post(&reveal, ask.clone())
        .await
        .refused(403, "forbidden");
    app.advance(time::Duration::minutes(11));
    owner
        .post(&reveal, ask.clone())
        .await
        .refused(403, "reauth_required");
    owner.reauth(&olivia).await;
    let before = app.events().await;
    let shown = owner.post(&reveal, ask).await.ok();
    assert_eq!(shown["value"], SECRET);
    // (A turn of the session's conversation is recorded when it ends,
    // whenever that is.)
    let kinds: Vec<String> = app
        .event_types_since(before)
        .await
        .into_iter()
        .filter(|kind| !kind.starts_with("turn."))
        .collect();
    assert_eq!(kinds, ["secret.revealed"]);

    // The server kept nothing of it: not in an event, not in any table.
    let everything: Vec<String> = sqlx::query_scalar(
        "SELECT payload::text FROM event UNION ALL SELECT row_to_json(s)::text FROM session s
         UNION ALL SELECT row_to_json(r)::text FROM secret_ref r",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert!(everything.len() > 10);
    assert!(everything.iter().all(|row| !row.contains(SECRET)));

    // Forgotten: the next session no longer gets it.
    owner.reauth(&olivia).await;
    owner
        .delete(&format!("/api/v1/secrets/{secret}"))
        .await
        .ok();
    dev.post(&format!("/api/v1/sessions/{with}/stop"), json!({}))
        .await
        .ok();
    in_state(&mut dev, with, "stopped").await;
    dev.post(&format!("/api/v1/sessions/{with}/start"), json!({}))
        .await
        .ok();
    in_state(&mut dev, with, "idle").await;
    let mut screen = terminal(&url, &dev, with, "write").await;
    screen.shows("resumed with").await;
    screen.type_in("env STRIPE_KEY\n").await;
    screen.shows("STRIPE_KEY=\r").await;
}

#[tokio::test]
async fn a_terminal_opens_only_from_the_console_and_closes_when_it_may_no_longer_be_open() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let (mut dev, _dev_person) =
        developer(&app, &mut owner, &olivia, "dev", repository, &machine).await;
    let session = id(&start_session(&mut dev, repository, &machine, "work", "fake").await["id"]);
    in_state(&mut dev, session, "idle").await;
    let cookie = dev.cookie.clone();

    // A page on another site holds the person's cookie too — the browser
    // sends it. It must not get a terminal.
    for origin in [
        None,
        Some("https://evil.test"),
        Some("https://tree.test.evil.test"),
    ] {
        let status = open(&url, cookie.as_deref(), origin, session, "write")
            .await
            .err();
        assert_eq!(status, Some(403), "{origin:?}");
    }
    // Nobody signed in.
    assert_eq!(
        open(&url, None, Some(ORIGIN), session, "write").await.err(),
        Some(401)
    );
    assert_eq!(
        open(&url, Some("not-a-session"), Some(ORIGIN), session, "write")
            .await
            .err(),
        Some(401)
    );
    // A session that is not there.
    assert_eq!(refused(&url, &dev, Uuid::new_v4(), "write").await, 404);

    // Open, and working.
    let mut screen = terminal(&url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;
    // A message that is neither typing nor a resize changes nothing.
    screen
        .socket
        .send(Message::Text("{\"t\":\"become_root\"}".into()))
        .await
        .unwrap();
    screen
        .socket
        .send(Message::Text(
            "{\"t\":\"resize\",\"cols\":90,\"rows\":20}".into(),
        ))
        .await
        .unwrap();
    screen.type_in("still here\n").await;
    screen.shows("you said: still here").await;

    // The capability is taken away while the terminal is open: it closes.
    owner.reauth(&olivia).await;
    owner
        .grant(
            repository,
            ("role", app.role_id("member").await),
            "session.manage",
            "deny",
        )
        .await
        .ok();
    assert!(screen.closes().await.contains("no longer allowed"));
    assert_eq!(refused(&url, &dev, session, "write").await, 403);
    // The session itself goes on: its owner can still stop it.
    assert!(Machine::alive(session));
    let shown = dev.get(&format!("/api/v1/sessions/{session}")).await.ok();
    assert_eq!(
        (shown["can"]["attach"].clone(), shown["can"]["stop"].clone()),
        (json!(false), json!(true))
    );
}

#[tokio::test]
async fn signing_out_or_being_disabled_ends_what_was_open_and_running() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let (mut dev, dev_person) =
        developer(&app, &mut owner, &olivia, "dev", repository, &machine).await;
    let session = id(&start_session(&mut dev, repository, &machine, "work", "fake").await["id"]);
    in_state(&mut dev, session, "idle").await;

    // Signed out on that device: the terminal opened from it closes.
    let mut screen = terminal(&url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;
    dev.post("/api/v1/auth/logout", json!({})).await.ok();
    assert_eq!(screen.closes().await, "signed out");
    // The session is not the device's: it runs on.
    assert!(Machine::alive(session));

    // The account is disabled: what ran for it stops.
    let dev = Client::sign_in(&app, &dev_person).await;
    let mut screen = terminal(&url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;
    owner.reauth(&olivia).await;
    let before = app.events().await;
    owner
        .post(
            &format!("/api/v1/admin/accounts/{}/disable", dev_person.id),
            json!({}),
        )
        .await
        .ok();
    screen.closes().await;
    let shown = in_state(&mut owner, session, "stopped").await;
    assert_eq!(shown["desired"], "stopped");
    for _ in 0..100 {
        if !Machine::alive(session) {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    assert!(!Machine::alive(session));
    let kinds = app.event_types_since(before).await;
    assert!(kinds.contains(&"session.stopped".to_owned()), "{kinds:?}");
    // Its work is on a machine: the account is not deleted from under it.
    owner.reauth(&olivia).await;
    owner
        .delete(&format!("/api/v1/admin/accounts/{}", dev_person.id))
        .await
        .refused(409, "has_sessions");
}

#[tokio::test]
async fn sessions_come_back_when_their_machine_does() {
    let app = TestApp::new().await;
    let (url, mut owner, _olivia, repository, mut machine) = workshop(&app).await;
    let running =
        id(&start_session(&mut owner, repository, &machine, "running", "fake").await["id"]);
    let stopped =
        id(&start_session(&mut owner, repository, &machine, "stopped", "fake").await["id"]);
    in_state(&mut owner, running, "idle").await;
    in_state(&mut owner, stopped, "idle").await;
    owner
        .post(&format!("/api/v1/sessions/{stopped}/stop"), json!({}))
        .await
        .ok();
    let mut screen = terminal(&url, &owner, running, "write").await;
    screen.shows("stand-in runtime").await;
    screen.type_in("before the power cut\n").await;
    screen.shows("you said: before the power cut").await;

    // The machine loses power.
    machine.power_off().await;
    assert!(screen.closes().await.contains("disconnected"));
    let shown = eventually(
        &mut owner,
        &format!("/api/v1/sessions/{running}"),
        |reply| reply["machine_online"] == false,
    )
    .await;
    // What it was asked to do has not changed, and nothing can be opened.
    assert_eq!(shown["desired"], "running");
    assert_eq!(shown["can"]["attach"], false);
    assert_eq!(refused(&url, &owner, running, "write").await, 409);

    // It comes back: the session that was running runs again, with its
    // conversation; the one that was stopped stays stopped.
    machine.start();
    eventually(
        &mut owner,
        &format!("/api/v1/sessions/{running}"),
        |reply| reply["machine_online"] == true && reply["state"] == "idle",
    )
    .await;
    let mut screen = terminal(&url, &owner, running, "write").await;
    screen.shows("you: before the power cut").await;
    assert!(Machine::alive(running));
    assert!(!Machine::alive(stopped));
    let shown = owner.get(&format!("/api/v1/sessions/{stopped}")).await.ok();
    assert_eq!(shown["state"], "stopped");
}

#[tokio::test]
async fn a_node_says_what_its_sessions_are_given_and_the_home_page_what_waits() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let setup = format!("/api/v1/nodes/{repository}/session-setup");
    let definition = json!({
        "command": "echo ready > .prepared", "env": { "APP_ENV": "development" },
        "cache": { "CARGO_TARGET_DIR": "cargo-target" }, "database": true, "tools": ["git", "no-such-tool"],
    });

    // Only whoever manages the node says so, and only what makes sense.
    let (mut dev, _) = developer(&app, &mut owner, &olivia, "dev", repository, &machine).await;
    dev.put(&setup, definition.clone())
        .await
        .refused(403, "forbidden");
    for (field, bad) in [
        ("repository_url", json!("ext::sh -c id")),
        ("default_branch", json!("--orphan")),
        ("env", json!({ "PILOTTREE_HOOK_TOKEN": "x" })),
        ("cache", json!({ "X": "../.." })),
        ("unknown", json!(true)),
    ] {
        let mut wrong = definition.clone();
        wrong[field] = bad;
        assert_eq!(
            owner.put(&setup, wrong).await.status.as_u16(),
            400,
            "{field}"
        );
    }
    let before = app.events().await;
    owner.put(&setup, definition).await.ok();
    assert_eq!(app.event_types_since(before).await, ["session.setup_saved"]);
    // It applies to the nodes below.
    let below = owner.node(repository, "folder", "backend").await;
    let seen = dev
        .get(&format!("/api/v1/nodes/{below}/session-setup"))
        .await
        .ok();
    assert_eq!(seen["own"], Value::Null);
    assert_eq!(seen["effective"]["node_id"], json!(repository));
    assert_eq!(seen["can_manage"], false);

    let session = id(&start_session(&mut dev, below, &machine, "api work", "fake").await["id"]);
    let shown = in_state(&mut dev, session, "idle").await;
    // What is missing on the machine is said, and stopped nothing.
    assert!(
        shown["detail"].as_str().unwrap().contains("no-such-tool"),
        "{shown}"
    );
    let mut screen = terminal(&url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;
    screen.type_in("env APP_ENV\n").await;
    screen.shows("APP_ENV=development").await;
    screen.type_in("env PGDATABASE\n").await;
    screen.shows("PGDATABASE=pt_s_").await;
    assert_eq!(
        std::fs::read_to_string(machine.workdir(session).join(".prepared")).unwrap(),
        "ready\n"
    );

    // The home page: what waits for me first.
    let busy = id(&start_session(&mut dev, below, &machine, "busy", "fake").await["id"]);
    in_state(&mut dev, busy, "idle").await;
    let mut screen = terminal(&url, &dev, busy, "write").await;
    screen.shows("stand-in runtime").await;
    screen.type_in("work 30\n").await;
    in_state(&mut dev, busy, "running").await;
    screen.type_in("\n").await;
    let home = dev.get("/api/v1/me/home").await.ok();
    assert_eq!(home["waiting_for_me"], 1);
    assert_eq!(home["sessions"][0]["id"], json!(session));
    assert_eq!(home["sessions"][0]["needs_me"], true);
    assert_eq!(home["sessions"][1]["id"], json!(busy));
    assert_eq!(home["sessions"][1]["needs_me"], false);
    assert_eq!(home["attention"]["failed_sessions"], 0);
    // Someone else's home has none of this.
    let home = owner.get("/api/v1/me/home").await.ok();
    assert_eq!(home["sessions"], json!([]));

    // Removing the setup: the next session gets none of it.
    owner.delete(&setup).await.ok();
    owner.delete(&setup).await.refused(404, "not_found");
    let plain = id(&start_session(&mut dev, below, &machine, "plain", "fake").await["id"]);
    let shown = in_state(&mut dev, plain, "idle").await;
    assert_eq!(shown["detail"], "");
    assert_eq!(shown["machine_production"], false);

    // A production machine may host sessions: it is said, not refused.
    let options = format!("/api/v1/sessions/options?node={below}");
    let offered = dev.get(&options).await.ok();
    assert_eq!(offered["machines"][0]["production"], false);
    owner
        .patch(
            &format!("/api/v1/nodes/{}", machine.node),
            json!({ "environment": "production" }),
        )
        .await
        .ok();
    let offered = dev.get(&options).await.ok();
    assert_eq!(offered["machines"][0]["production"], true);
    let live = id(&start_session(&mut dev, below, &machine, "live", "fake").await["id"]);
    let shown = in_state(&mut dev, live, "idle").await;
    assert_eq!(shown["machine_production"], true);
    let of_node = format!("/api/v1/nodes/{}/agent", machine.node);
    assert_eq!(owner.get(&of_node).await.ok()["production"], true);
    // Clean up what the test made in the shared PostgreSQL.
    for id in [session, busy, plain, live] {
        dev.post(&format!("/api/v1/sessions/{id}/archive"), json!({}))
            .await
            .ok();
        dev.delete(&format!("/api/v1/sessions/{id}?force=true"))
            .await
            .ok();
    }
    for id in [session, busy, plain, live] {
        for _ in 0..200 {
            if dev
                .get(&format!("/api/v1/sessions/{id}"))
                .await
                .status
                .as_u16()
                == 404
            {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(100)).await;
        }
    }
}

#[tokio::test]
async fn a_runtime_that_waits_for_a_sign_in_shows_its_page_to_its_own_person_and_it_is_kept_nowhere()
 {
    use pilottree_agent::sessions::launch::FAKE_SIGN_IN_CODE;
    use pilottree_agent::sessions::runtime::{FAKE_SIGN_IN_AT, fake_sign_in};
    use pilottree_proto::message::{Down, Up, UpdateMode};
    use pilottree_proto::session::{SessionStatus, SignIn};

    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let (mut dana, _) = developer(&app, &mut owner, &olivia, "dana", repository, &machine).await;
    // The stand-in asks its person to sign in first, as a real runtime
    // does on a machine they have never signed in on.
    let home = machine.dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let (wanted, done) = fake_sign_in(&home);
    std::fs::write(&wanted, b"").unwrap();

    let session = id(&start_session(&mut owner, repository, &machine, "work", "fake").await["id"]);
    let path = format!("/api/v1/sessions/{session}");
    let shown = eventually(&mut owner, &path, |reply| {
        reply["sign_in"]["link"]
            .as_str()
            .is_some_and(|link| link.starts_with(FAKE_SIGN_IN_AT))
    })
    .await;
    // Waiting for its person, as far as anything that is kept goes.
    assert_eq!(shown["state"], "idle");
    assert_eq!(shown["sign_in"]["code"], "");
    let home_page = owner.get("/api/v1/me/home").await.ok();
    assert_eq!(home_page["sessions"][0]["needs_me"], true);

    // Someone else who may look at the session is not sent to sign in to
    // its runtime; nor is its person through the list of a node's sessions
    // any less than on its own page.
    let seen = dana.get(&path).await.ok();
    assert_eq!(seen["state"], "idle");
    assert!(seen["sign_in"].is_null(), "{seen}");
    // Nor a script holding a token of its person's: it is the person who
    // signs in, at the console.
    let token = owner
        .post("/api/v1/me/tokens", json!({ "name": "script" }))
        .await
        .ok();
    let mut script = app.visitor();
    script.bearer = Some(token["token"].as_str().unwrap().to_owned());
    let seen = script.get(&path).await.ok();
    assert_eq!(seen["id"], session.to_string());
    assert!(seen["sign_in"].is_null(), "{seen}");
    let listed = owner.get("/api/v1/sessions").await.ok();
    assert!(listed.to_string().contains(FAKE_SIGN_IN_AT), "{listed}");
    let listed = dana.get("/api/v1/sessions").await.ok();
    assert!(
        listed.to_string().contains(&session.to_string()),
        "{listed}"
    );
    assert!(!listed.to_string().contains("sign-in.invalid"), "{listed}");

    // Neither the page nor anything else of it is in the database: not
    // with the session, not in the record of what happened.
    let kept: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM session s WHERE row_to_json(s)::text LIKE '%sign-in.invalid%')
              + (SELECT count(*) FROM event e WHERE row_to_json(e)::text LIKE '%sign-in.invalid%')",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(kept, 0);

    // Another machine's agent says this session waits for a sign-in
    // somewhere else: not its session to speak of.
    let (_, _, _, mut intruder) =
        crate::agents::enrolled(&app, &url, &mut owner, &olivia, "other", UpdateMode::Off).await;
    intruder
        .send(&Up::SessionReport {
            sessions: vec![SessionStatus {
                id: session,
                attempt: 1,
                state: "sign_in".to_owned(),
                sign_in: Some(SignIn {
                    link: "https://sign-in.invalid.example.org/oauth".to_owned(),
                    code: String::new(),
                }),
                ..SessionStatus::default()
            }],
        })
        .await
        .unwrap();
    // (Heard, once the next thing it says has been answered: a terminal
    // it was never asked to open, which it is told to close.)
    intruder
        .send(&Up::TermOutput {
            term: Uuid::new_v4(),
            data: "aGk=".to_owned(),
        })
        .await
        .unwrap();
    loop {
        if let Down::TermClose { .. } = crate::agents::next(&mut intruder).await {
            break;
        }
    }
    let shown = owner.get(&path).await.ok();
    assert!(
        shown["sign_in"]["link"]
            .as_str()
            .unwrap()
            .starts_with(FAKE_SIGN_IN_AT),
        "{shown}"
    );

    // The code is typed at the session's own terminal — which is what the
    // console's field for it does. Then the runtime starts, and nothing
    // of the sign-in is shown any more.
    let mut screen = terminal(&url, &owner, session, "write").await;
    screen.shows("Paste code here if prompted").await;
    assert!(!screen.seen.contains("stand-in runtime"));
    screen.type_in(&format!("{FAKE_SIGN_IN_CODE}\r")).await;
    screen.shows("stand-in runtime").await;
    let shown = eventually(&mut owner, &path, |reply| reply["sign_in"].is_null()).await;
    assert_eq!(shown["state"], "idle");
    assert!(done.exists());
}

#[tokio::test]
async fn a_machine_speaks_only_of_its_own_sessions() {
    use pilottree_proto::message::{Down, Up, UpdateMode};
    use pilottree_proto::session::SessionStatus;

    let app = TestApp::new().await;
    let (url, mut owner, olivia, repository, machine) = workshop(&app).await;
    let session = id(&start_session(&mut owner, repository, &machine, "work", "fake").await["id"]);
    in_state(&mut owner, session, "idle").await;

    // Another machine's agent — a made-up one — says things about it.
    let (_, _, _, mut intruder) =
        crate::agents::enrolled(&app, &url, &mut owner, &olivia, "other", UpdateMode::Off).await;
    let claim = SessionStatus {
        id: session,
        attempt: 1,
        state: "failed".to_owned(),
        detail: "said by another machine".to_owned(),
        ..SessionStatus::default()
    };
    intruder
        .send(&Up::SessionReport {
            sessions: vec![claim],
        })
        .await
        .unwrap();
    intruder
        .send(&Up::SessionPurged {
            id: session,
            error: String::new(),
        })
        .await
        .unwrap();
    // A terminal it was never asked to open, and a secret nobody asked it for.
    intruder
        .send(&Up::TermOutput {
            term: Uuid::new_v4(),
            data: "aGk=".to_owned(),
        })
        .await
        .unwrap();
    // The server tells it to close the terminal it made up, and nothing else changes.
    loop {
        if let Down::TermClose { .. } = crate::agents::next(&mut intruder).await {
            break;
        }
    }
    let shown = owner.get(&format!("/api/v1/sessions/{session}")).await.ok();
    assert_eq!(shown["state"], "idle");
    assert_eq!(shown["detail"], "");
    assert!(Machine::alive(session));
}
