//! Agents: enrolment, the live connection, what is kept of what they say,
//! revocation, and the roll-out of a newer version. The agent here is the
//! real one (`pilottree_agent`), talking to the server over a real socket.

use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;

use pilottree_agent::agent::Agent;
use pilottree_agent::config::{Config, Paths};
use pilottree_agent::identity::Identity;
use pilottree_agent::link::{Link, LinkError};
use pilottree_proto::enrollment::EnrollmentCode;
use pilottree_proto::inventory::{Container, Found, Host, Inventory, Load};
use pilottree_proto::message::{
    AgentEvent, Down, Hello, Limits, RejectCode, Up, UpdateMode, Welcome,
};
use pilottree_proto::update;
use pilottree_server::agents::{Programs, rollout};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::harness::{Client, Person, TestApp};
use crate::id;

pub fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pt-test-agent-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn paths(state: &Path) -> Paths {
    Paths {
        // Not there: the machine allows the default, which is to observe.
        config: state.join("agent.toml"),
        state: state.to_owned(),
    }
}

/// Prepares a place for an agent on a node and returns what the console is told.
pub async fn prepare(owner: &mut Client<'_>, olivia: &Person, node: Uuid) -> Value {
    owner.reauth(olivia).await;
    owner
        .post(&format!("/api/v1/nodes/{node}/agent"), json!({}))
        .await
        .ok()
}

/// The real agent, with a new identity made from an enrolment code.
pub fn agent(url: &str, code: &str) -> (Agent, PathBuf) {
    let state = scratch();
    let identity = Identity::new(url, code).unwrap();
    identity.save(&state).unwrap();
    let agent = Agent::new(
        Config::default(),
        paths(&state),
        identity,
        state.join("pt-agent"),
    );
    (agent, state)
}

pub fn hello(identity: &Identity, version: &str, updates: UpdateMode) -> Hello {
    Hello {
        protocol: pilottree_proto::PROTOCOL,
        version: version.to_owned(),
        target: "x86_64-linux".to_owned(),
        enroll: identity.pending_secret.clone(),
        probe: false,
        host: Host {
            hostname: "made-up".to_owned(),
            ..Host::default()
        },
        limits: Limits {
            observe: true,
            modules: ["inventory".to_owned()].into(),
            updates,
            sessions: None,
            exec: None,
            browsers: None,
            extensions: None,
        },
        started_at: OffsetDateTime::now_utc(),
    }
}

/// A connection that says whatever the test makes it say.
pub async fn connect(
    identity: &Identity,
    version: &str,
    updates: UpdateMode,
) -> Result<(Link, Welcome), LinkError> {
    let mut link = Link::open(identity, &Config::default()).await?;
    let welcome = link.greet(hello(identity, version, updates)).await?;
    Ok((link, welcome))
}

/// Enrols a made-up agent on a new node and leaves it connected.
pub async fn enrolled(
    app: &TestApp,
    url: &str,
    owner: &mut Client<'_>,
    olivia: &Person,
    name: &str,
    updates: UpdateMode,
) -> (Uuid, Uuid, Identity, Link) {
    let root = app.root().await;
    let node = owner.node(root, "server", name).await;
    let prepared = prepare(owner, olivia, node).await;
    let mut identity = Identity::new(url, prepared["code"].as_str().unwrap()).unwrap();
    let (link, welcome) = connect(&identity, "1.0.0", updates).await.unwrap();
    identity.pending_secret = None;
    (node, welcome.agent_id, identity, link)
}

pub async fn next(link: &mut Link) -> Down {
    tokio::time::timeout(StdDuration::from_secs(10), link.receive())
        .await
        .expect("the server says something")
        .expect("the connection is open")
}

async fn silent(link: &mut Link) -> bool {
    tokio::time::timeout(StdDuration::from_millis(400), link.receive())
        .await
        .is_err()
}

pub fn refused(result: Result<(Link, Welcome), LinkError>) -> RejectCode {
    match result {
        Err(LinkError::Rejected(reject)) => reject.code,
        Err(other) => panic!("expected a refusal, got {other}"),
        Ok(_) => panic!("expected a refusal, was welcomed"),
    }
}

/// Asks until the answer satisfies `done`, for what happens a moment later.
pub async fn eventually(
    client: &mut Client<'_>,
    path: &str,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let mut last = Value::Null;
    // Long enough for a machine that is busy with every other test at once.
    for _ in 0..400 {
        last = client.get(path).await.ok();
        if done(&last) {
            return last;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    panic!("never happened at {path}: {last}");
}

/// The kinds of event since `since`, once there are at least `count` —
/// for what the server records a moment after the agent is done.
async fn events_since(app: &TestApp, since: i64, count: usize) -> Vec<String> {
    let mut kinds = Vec::new();
    for _ in 0..100 {
        kinds = app.event_types_since(since).await;
        if kinds.len() >= count {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    kinds
}

async fn agent_row(owner: &mut Client<'_>, agent: Uuid) -> Value {
    let listed = owner.get("/api/v1/admin/agents").await.ok();
    listed["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| id(&row["id"]) == agent)
        .cloned()
        .expect("the agent is listed")
}

#[tokio::test]
async fn an_agent_enrols_once_with_a_code_and_is_known_by_its_key_after() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let node = owner.node(root, "server", "db-1").await;

    // Who may prepare a place, and where.
    let (mut mallory, _) = app.join(&mut owner, "mallory", &["member"]).await;
    mallory
        .post(&format!("/api/v1/nodes/{node}/agent"), json!({}))
        .await
        .refused(403, "forbidden");
    let folder = owner.node(root, "folder", "papers").await;
    owner.reauth(&olivia).await;
    owner
        .post(&format!("/api/v1/nodes/{folder}/agent"), json!({}))
        .await
        .refused(409, "not_a_machine");
    let before = owner.get(&format!("/api/v1/nodes/{node}/agent")).await.ok();
    assert_eq!(before["agent"], Value::Null);
    assert_eq!(
        (before["hosts_agent"].clone(), before["can_manage"].clone()),
        (json!(true), json!(true))
    );

    let events = app.events().await;
    let prepared = prepare(&mut owner, &olivia, node).await;
    let code = prepared["code"].as_str().unwrap().to_owned();
    assert_eq!(prepared["name"], "db-1");
    let pending = owner.get(&format!("/api/v1/nodes/{node}/agent")).await.ok();
    assert_eq!(pending["agent"]["status"], "pending");

    // The code carries the server's key: an agent given a code for another
    // server stops before it has said anything about itself.
    let parsed: EnrollmentCode = code.parse().unwrap();
    let elsewhere = EnrollmentCode {
        server_key: [1; 32],
        secret: parsed.secret.clone(),
    };
    let (mut misled, _) = agent(&url, &elsewhere.to_string());
    assert!(matches!(
        misled.check_in(false).await,
        Err(LinkError::WrongServer)
    ));

    // The real agent enrols.
    let (mut real, state) = agent(&url, &code);
    let welcome = real.check_in(false).await.unwrap();
    assert_eq!(welcome.name, "db-1");
    let identity = Identity::load(&state).unwrap();
    assert_eq!(identity.agent_id, Some(welcome.agent_id));
    assert_eq!(identity.pending_secret, None);
    assert!(!welcome.update_key.is_empty());
    // (The server notices that it has gone a moment after it went.)
    let after = eventually(
        &mut owner,
        &format!("/api/v1/nodes/{node}/agent"),
        |reply| reply["agent"]["status"] == "offline",
    )
    .await;
    assert_eq!(after["agent"]["limits"]["observe"], true);
    assert_eq!(after["agent"]["limits"]["updates"], "off");
    assert_eq!(
        events_since(&app, events, 5).await,
        [
            "auth.reauth",
            "agent.enrollment_created",
            "agent.enrolled",
            "agent.connected",
            "agent.disconnected"
        ]
    );

    // From now on the key is the identity: no code needed, and the code is spent.
    real.check_in(false).await.unwrap();
    let (mut second, _) = agent(&url, &code);
    assert!(matches!(
        second.check_in(false).await,
        Err(LinkError::Rejected(reject)) if reject.code == RejectCode::InvalidCode
    ));
    // A key the server has never seen, with no code at all.
    let mut stranger = Identity::new(&url, &code).unwrap();
    stranger.pending_secret = None;
    assert_eq!(
        refused(connect(&stranger, "1.0.0", UpdateMode::Off).await),
        RejectCode::UnknownAgent
    );

    // A code not used within the hour is no longer one.
    let other = owner.node(root, "server", "db-2").await;
    let late = prepare(&mut owner, &olivia, other).await;
    app.advance(Duration::minutes(61));
    let (mut too_late, _) = agent(&url, late["code"].as_str().unwrap());
    assert!(matches!(
        too_late.check_in(false).await,
        Err(LinkError::Rejected(reject)) if reject.code == RejectCode::InvalidCode
    ));
    // Asking again replaces the code that was never used.
    let first = prepare(&mut owner, &olivia, other).await;
    let second = prepare(&mut owner, &olivia, other).await;
    let (mut with_first, _) = agent(&url, first["code"].as_str().unwrap());
    assert!(with_first.check_in(false).await.is_err());
    let (mut with_second, _) = agent(&url, second["code"].as_str().unwrap());
    with_second.check_in(false).await.unwrap();
}

#[tokio::test]
async fn a_connected_agent_is_seen_live_and_missed_when_it_goes() {
    let app = TestApp::new().await;
    app.setting("agent_heartbeat_seconds", 1).await;
    app.setting("agent_inventory_seconds", 5).await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let node = owner.node(root, "server", "web-1").await;
    let prepared = prepare(&mut owner, &olivia, node).await;
    let path = format!("/api/v1/nodes/{node}/agent");

    let (real, state) = agent(&url, prepared["code"].as_str().unwrap());
    let running = tokio::spawn(real.run());
    let seen = eventually(&mut owner, &path, |answer| {
        answer["agent"]["status"] == "online" && answer["inventory"].is_object()
    })
    .await;
    let agent_id = id(&seen["agent"]["id"]);
    // What this very machine says about itself.
    let reported = &seen["inventory"]["data"];
    assert!(!reported["host"]["kernel"].as_str().unwrap().is_empty());
    assert!(reported["load"]["memory_total"].as_u64().unwrap() > 0);
    assert_eq!(reported["ports"]["state"], "ok");
    assert_eq!(seen["agent"]["host"]["kernel"], reported["host"]["kernel"]);
    assert!(seen["agent"]["load"]["memory_total"].as_u64().unwrap() > 0);

    // Asked, it reports at once rather than at its next turn.
    app.advance(Duration::minutes(1));
    let received = seen["inventory"]["received_at"].clone();
    let asked = owner
        .post(&format!("/api/v1/agents/{agent_id}/refresh"), json!({}))
        .await
        .ok();
    assert_eq!(asked["sent"], true);
    eventually(&mut owner, &path, |answer| {
        answer["inventory"]["received_at"] != received
    })
    .await;

    // Someone who may not see the node sees no agent on it.
    let (mut mallory, _) = app.join(&mut owner, "mallory", &["member"]).await;
    owner
        .grant(node, ("role", app.role_id("member").await), "view", "deny")
        .await
        .ok();
    mallory.get(&path).await.refused(404, "not_found");
    mallory
        .post(&format!("/api/v1/agents/{agent_id}/refresh"), json!({}))
        .await
        .refused(404, "not_found");
    assert_eq!(
        mallory.get("/api/v1/agents").await.ok()["agents"],
        json!([])
    );
    assert_eq!(
        owner.get("/api/v1/agents").await.ok()["agents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // The server lets go of the connection; the agent comes back by itself
    // and then says what the server missed.
    let events = app.events().await;
    app.state.agents.disconnect(agent_id);
    eventually(&mut owner, &path, |answer| {
        answer["agent"]["status"] == "online"
    })
    .await;
    let mut kinds = Vec::new();
    for _ in 0..100 {
        kinds = app.event_types_since(events).await;
        if kinds.iter().any(|kind| kind == "agent.connection_lost") {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    assert!(
        kinds.iter().any(|kind| kind == "agent.disconnected"),
        "{kinds:?}"
    );
    assert!(
        kinds.iter().any(|kind| kind == "agent.connected"),
        "{kinds:?}"
    );
    assert!(
        kinds.iter().any(|kind| kind == "agent.connection_lost"),
        "{kinds:?}"
    );

    // It stops for good. Nobody is told at once ...
    running.abort();
    eventually(&mut owner, &path, |answer| {
        answer["agent"]["status"] == "offline"
    })
    .await;
    // (The server notes the disconnection a moment after it shows.)
    for _ in 0..100 {
        let kinds = app.event_types_since(0).await;
        if kinds
            .last()
            .is_some_and(|kind| kind == "agent.disconnected")
        {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    let unread = owner.get("/api/v1/me/notifications").await.ok()["unread"]
        .as_i64()
        .unwrap();
    rollout::sweep_offline(&app.state).await.unwrap();
    assert_eq!(
        owner.get("/api/v1/me/notifications").await.ok()["unread"],
        unread
    );
    // ... but after the time the setting allows, those who manage the node are, once.
    app.advance(Duration::minutes(3));
    let events = app.events().await;
    rollout::sweep_offline(&app.state).await.unwrap();
    rollout::sweep_offline(&app.state).await.unwrap();
    assert_eq!(app.event_types_since(events).await, ["agent.offline"]);
    assert_eq!(
        owner.get("/api/v1/me/notifications").await.ok()["unread"],
        unread + 1
    );
    assert_eq!(
        mallory.get("/api/v1/me/notifications").await.ok()["unread"],
        0
    );
    std::fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
async fn what_an_agent_says_is_bounded_and_counted_once() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (node, agent_id, identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "noisy", UpdateMode::Off).await;

    // A report far longer than any machine's.
    let long = "x".repeat(2000);
    let containers = (0..6000)
        .map(|n| Container {
            name: format!("{long}{n}"),
            ..Container::default()
        })
        .collect();
    let report = Inventory {
        at: OffsetDateTime::now_utc(),
        host: Host {
            hostname: long.clone(),
            ..Host::default()
        },
        load: Load::default(),
        disks: Vec::new(),
        ports: Found::Off,
        containers: Found::Ok { items: containers },
        units: Found::Unavailable {
            reason: long.clone(),
        },
        proxies: Found::Off,
        files: Found::Off,
    };
    link.send(&Up::Inventory(Box::new(report))).await.unwrap();
    let path = format!("/api/v1/nodes/{node}/agent");
    let kept = eventually(&mut owner, &path, |answer| answer["inventory"].is_object()).await;
    assert_eq!(kept["inventory"]["truncated"], true);
    let data = &kept["inventory"]["data"];
    assert_eq!(data["containers"]["items"].as_array().unwrap().len(), 5000);
    assert_eq!(
        data["containers"]["items"][0]["name"]
            .as_str()
            .unwrap()
            .len(),
        512
    );
    assert_eq!(data["units"]["reason"].as_str().unwrap().len(), 512);
    assert!(data["host"]["hostname"].as_str().unwrap().len() <= 512);

    // Its own events: each kept once, in order, whatever is resent.
    let events = app.events().await;
    let event = |seq: u64, kind: &str| {
        Up::Event(AgentEvent {
            seq,
            at: OffsetDateTime::now_utc(),
            kind: kind.to_owned(),
            payload: json!({ "version": "1.0.0" }),
        })
    };
    link.send(&event(1, "started")).await.unwrap();
    assert_eq!(next(&mut link).await, Down::Ack { seq: 1 });
    link.send(&event(1, "started")).await.unwrap();
    assert_eq!(next(&mut link).await, Down::Ack { seq: 1 });
    // A kind this server does not know is acknowledged, and not recorded.
    link.send(&event(2, "became_sentient")).await.unwrap();
    assert_eq!(next(&mut link).await, Down::Ack { seq: 2 });
    // What it says about an event is kept only up to a size.
    link.send(&Up::Event(AgentEvent {
        seq: 3,
        at: OffsetDateTime::now_utc(),
        kind: "connection_lost".to_owned(),
        payload: json!({ "note": "y".repeat(20_000) }),
    }))
    .await
    .unwrap();
    assert_eq!(next(&mut link).await, Down::Ack { seq: 3 });
    // (What the long report held that could go on a map is said too,
    // whenever the server has read it for that.)
    let kinds: Vec<String> = app
        .event_types_since(events)
        .await
        .into_iter()
        .filter(|kind| kind != "discovery.found")
        .collect();
    assert_eq!(kinds, ["agent.started", "agent.connection_lost"]);
    let history = owner
        .get(&format!("/api/v1/events?node={node}&limit=2"))
        .await
        .ok();
    let latest = &history["events"][0];
    assert_eq!(latest["type"], "agent.connection_lost");
    assert_eq!(latest["payload"]["details"], json!({ "truncated": true }));
    assert_eq!(latest["node_id"], json!(node));

    // After reconnecting, the server says how far it has got.
    drop(link);
    let (mut link, welcome) = connect(&identity, "1.0.0", UpdateMode::Off).await.unwrap();
    assert_eq!((welcome.agent_id, welcome.acked_event_seq), (agent_id, 3));

    // Before the greeting nothing else is listened to; versions out of range are told which side to update.
    let mut early = Link::open(&identity, &Config::default()).await.unwrap();
    early.send(&Up::Pong { id: 1 }).await.unwrap();
    assert!(
        matches!(early.receive().await, Ok(Down::Reject(reject)) if reject.code == RejectCode::Protocol)
    );
    for (protocol, code) in [(0, RejectCode::AgentTooOld), (99, RejectCode::ServerTooOld)] {
        let mut odd = Link::open(&identity, &Config::default()).await.unwrap();
        let mut greeting = hello(&identity, "1.0.0", UpdateMode::Off);
        greeting.protocol = protocol;
        assert!(matches!(
            odd.greet(greeting).await,
            Err(LinkError::Rejected(reject)) if reject.code == code
        ));
    }
    // None of that disturbed the agent's real connection.
    link.send(&event(4, "started")).await.unwrap();
    assert_eq!(next(&mut link).await, Down::Ack { seq: 4 });
}

#[tokio::test]
async fn revoking_an_agent_ends_its_connection_and_its_key() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (node, agent_id, identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "old-box", UpdateMode::Off).await;
    let path = format!("/api/v1/nodes/{node}/agent");
    assert_eq!(owner.get(&path).await.ok()["agent"]["status"], "online");

    // A node is not deleted from under its agent.
    owner
        .delete(&format!("/api/v1/nodes/{node}"))
        .await
        .refused(409, "has_agent");

    let (mut mallory, _) = app.join(&mut owner, "mallory", &["member"]).await;
    mallory
        .delete(&format!("/api/v1/agents/{agent_id}"))
        .await
        .refused(403, "forbidden");
    owner.reauth(&olivia).await;
    owner
        .delete(&format!("/api/v1/agents/{agent_id}"))
        .await
        .ok();
    owner
        .delete(&format!("/api/v1/agents/{agent_id}"))
        .await
        .refused(409, "already_revoked");
    assert_eq!(owner.get(&path).await.ok()["agent"]["status"], "revoked");
    // The connection is closed under it, and the key is no longer welcome.
    assert!(link.receive().await.is_err());
    assert_eq!(
        refused(connect(&identity, "1.0.0", UpdateMode::Off).await),
        RejectCode::Revoked
    );

    // The place can be taken again, by a machine with a key of its own.
    let again = prepare(&mut owner, &olivia, node).await;
    assert_eq!(id(&again["agent_id"]), agent_id);
    assert_eq!(owner.get(&path).await.ok()["agent"]["status"], "pending");
    let replacement = Identity::new(&url, again["code"].as_str().unwrap()).unwrap();
    let (_link, welcome) = connect(&replacement, "1.0.0", UpdateMode::Off)
        .await
        .unwrap();
    assert_eq!((welcome.agent_id, welcome.acked_event_seq), (agent_id, 0));
    assert_eq!(owner.get(&path).await.ok()["agent"]["status"], "online");
    assert_eq!(
        refused(connect(&identity, "1.0.0", UpdateMode::Off).await),
        RejectCode::UnknownAgent
    );

    // Revoked, the node can go, and the agent's place with it.
    owner.reauth(&olivia).await;
    owner
        .delete(&format!("/api/v1/agents/{agent_id}"))
        .await
        .ok();
    owner.delete(&format!("/api/v1/nodes/{node}")).await.ok();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM agent")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

const PROGRAM: &[u8] = b"not really a program, but exactly these bytes";

fn programs(app_key: &[u8; 32]) -> Programs {
    let mut programs = Programs::default();
    programs.add("x86_64-linux", "1.1.0", PROGRAM.to_vec(), app_key);
    programs
}

#[tokio::test]
async fn agents_are_updated_one_at_a_time_and_a_failure_stops_the_rest() {
    let app = TestApp::with_programs(programs).await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;

    let (_, a, a_identity, mut a_link) =
        enrolled(&app, &url, &mut owner, &olivia, "a", UpdateMode::Auto).await;
    let (_, b, _b_identity, mut b_link) =
        enrolled(&app, &url, &mut owner, &olivia, "b", UpdateMode::Auto).await;
    let (p_node, p, _p_identity, mut p_link) =
        enrolled(&app, &url, &mut owner, &olivia, "p", UpdateMode::Auto).await;
    let (_, fixed, _, mut fixed_link) =
        enrolled(&app, &url, &mut owner, &olivia, "fixed", UpdateMode::Off).await;
    owner
        .patch(
            &format!("/api/v1/nodes/{p_node}"),
            json!({ "environment": "production" }),
        )
        .await
        .ok();
    assert_eq!(agent_row(&mut owner, a).await["latest_version"], "1.1.0");

    // Only a platform administrator starts a roll-out, having confirmed who they are.
    let (mut eve, _) = app.join(&mut owner, "eve", &["member"]).await;
    eve.post("/api/v1/admin/agents/update", json!({}))
        .await
        .refused(403, "not_platform_admin");
    owner.reauth(&olivia).await;
    let started = owner
        .post("/api/v1/admin/agents/update", json!({}))
        .await
        .ok();
    assert_eq!(
        started,
        json!({ "queued": 2, "waiting_approval": 1, "updates_off": 1, "up_to_date": 0 })
    );

    // The first is offered the program; nobody else hears anything.
    let Down::UpdateOffer {
        manifest,
        signature,
        ..
    } = next(&mut a_link).await
    else {
        panic!("expected an offer");
    };
    let update_key = update::public_key(&app.state.keys.signing);
    assert!(update::verify(&update_key, &manifest, &signature));
    assert_eq!(
        (manifest.version.as_str(), manifest.size),
        ("1.1.0", PROGRAM.len() as u64)
    );
    assert!(
        silent(&mut b_link).await && silent(&mut p_link).await && silent(&mut fixed_link).await
    );
    assert_eq!(agent_row(&mut owner, a).await["update"]["state"], "offered");
    assert_eq!(agent_row(&mut owner, b).await["update"]["state"], "queued");
    assert_eq!(
        agent_row(&mut owner, p).await["update"]["state"],
        "waiting_approval"
    );
    assert_eq!(
        agent_row(&mut owner, fixed).await["update"]["state"],
        "idle"
    );
    // An agent that was offered nothing says an update failed: it has
    // none, and what it says stops nobody else's.
    fixed_link
        .send(&Up::Event(AgentEvent {
            seq: 1,
            at: OffsetDateTime::now_utc(),
            kind: "update_refused".to_owned(),
            payload: json!({ "version": "1.1.0", "reason": "made up by a machine that was not asked" }),
        }))
        .await
        .unwrap();
    assert_eq!(next(&mut fixed_link).await, Down::Ack { seq: 1 });
    assert_eq!(agent_row(&mut owner, a).await["update"]["state"], "offered");
    assert_eq!(agent_row(&mut owner, b).await["update"]["state"], "queued");
    assert_eq!(
        agent_row(&mut owner, fixed).await["update"]["state"],
        "idle"
    );

    // The program arrives as it was signed.
    a_link
        .send(&Up::FetchUpdate {
            version: "1.1.0".to_owned(),
            target: "x86_64-linux".to_owned(),
            offset: 0,
        })
        .await
        .unwrap();
    let Down::UpdateChunk {
        data, last, offset, ..
    } = next(&mut a_link).await
    else {
        panic!("expected a piece");
    };
    assert!(last && offset == 0);
    assert!(manifest.matches(&data_encoding::BASE64.decode(data.as_bytes()).unwrap()));
    a_link
        .send(&Up::FetchUpdate {
            version: "9.9.9".to_owned(),
            target: "x86_64-linux".to_owned(),
            offset: 0,
        })
        .await
        .unwrap();
    assert!(matches!(
        next(&mut a_link).await,
        Down::UpdateUnavailable { .. }
    ));

    // Nothing moves while the first is out.
    rollout::drive(&app.state).await.unwrap();
    assert!(silent(&mut b_link).await);
    // It comes back as the new version ...
    drop(a_link);
    let (_a_link, _) = connect(&a_identity, "1.1.0", UpdateMode::Auto)
        .await
        .unwrap();
    rollout::drive(&app.state).await.unwrap();
    assert_eq!(
        agent_row(&mut owner, a).await["update"]["state"],
        "confirming"
    );
    assert!(silent(&mut b_link).await);
    // Asking again changes nothing: it has not been up for long enough yet.
    rollout::drive(&app.state).await.unwrap();
    assert_eq!(
        agent_row(&mut owner, a).await["update"]["state"],
        "confirming"
    );
    assert!(silent(&mut b_link).await);
    // ... and only once it has stayed up for a while is the next one offered.
    app.advance(Duration::seconds(61));
    rollout::drive(&app.state).await.unwrap();
    let row = agent_row(&mut owner, a).await;
    assert_eq!(
        (row["update"]["state"].clone(), row["version"].clone()),
        (json!("idle"), json!("1.1.0"))
    );
    assert_eq!(row["latest_version"], Value::Null);
    assert!(matches!(next(&mut b_link).await, Down::UpdateOffer { .. }));

    // The second reports that it could not: the roll-out stops there.
    b_link
        .send(&Up::Event(AgentEvent {
            seq: 1,
            at: OffsetDateTime::now_utc(),
            kind: "update_failed".to_owned(),
            payload: json!({ "version": "1.1.0", "reason": "the new program failed its own check" }),
        }))
        .await
        .unwrap();
    assert_eq!(next(&mut b_link).await, Down::Ack { seq: 1 });
    let row = agent_row(&mut owner, b).await;
    assert_eq!(row["update"]["state"], "failed");
    assert_eq!(
        row["update"]["detail"],
        "the new program failed its own check"
    );
    let row = agent_row(&mut owner, p).await;
    assert_eq!(row["update"]["state"], "idle");
    assert!(
        row["update"]["detail"]
            .as_str()
            .unwrap()
            .starts_with("stopped")
    );
    rollout::drive(&app.state).await.unwrap();
    assert!(silent(&mut p_link).await);

    // The one on a production node is updated only when named.
    owner.reauth(&olivia).await;
    let started = owner
        .post("/api/v1/admin/agents/update", json!({ "agents": [p] }))
        .await
        .ok();
    assert_eq!(started["queued"], 1);
    assert!(matches!(next(&mut p_link).await, Down::UpdateOffer { .. }));
    // It never comes back: after a while that is a failure too.
    app.advance(Duration::minutes(11));
    rollout::drive(&app.state).await.unwrap();
    let row = agent_row(&mut owner, p).await;
    assert_eq!(row["update"]["state"], "failed");

    // What was queued and not offered can be taken back.
    owner.reauth(&olivia).await;
    owner
        .post("/api/v1/admin/agents/update", json!({ "agents": [b] }))
        .await
        .ok();
    let Down::UpdateOffer { .. } = next(&mut b_link).await else {
        panic!("expected an offer");
    };
    owner
        .post("/api/v1/admin/agents/update", json!({ "agents": [p] }))
        .await
        .ok();
    assert_eq!(agent_row(&mut owner, p).await["update"]["state"], "queued");
    let cancelled = owner
        .post("/api/v1/admin/agents/update/cancel", json!({}))
        .await
        .ok();
    assert_eq!(cancelled["cancelled"], 1);
    assert_eq!(agent_row(&mut owner, p).await["update"]["state"], "idle");
    assert_eq!(agent_row(&mut owner, b).await["update"]["state"], "offered");
}

#[tokio::test]
async fn the_agent_program_can_be_downloaded_by_anyone() {
    let app = TestApp::with_programs(programs).await;
    let mut visitor = app.visitor();
    let listed = visitor.get("/agent/v1/programs").await.ok();
    assert_eq!(listed["programs"][0]["target"], "x86_64-linux");
    assert_eq!(listed["programs"][0]["version"], "1.1.0");
    let downloaded = visitor.get("/agent/v1/programs/x86_64-linux").await;
    assert_eq!(downloaded.status.as_u16(), 200);
    assert_eq!(downloaded.body, json!(String::from_utf8_lossy(PROGRAM)));
    visitor
        .get("/agent/v1/programs/pdp11-unix")
        .await
        .refused(404, "not_found");
    // The connection point is for agents: an ordinary request gets nowhere.
    assert!(visitor.get("/agent/v1").await.status.is_client_error());
}
