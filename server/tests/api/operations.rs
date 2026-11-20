//! Operations, from the console's API and from a session's AI to a real
//! agent that really runs programs: what is allowed goes ahead, what needs
//! a person waits for one, what the machine does not allow the machine
//! refuses, an emergency stop stops, and all of it is kept.
//!
//! The AI here is the stand-in runtime, which calls PilotTree's tools the
//! way a real one does: through the agent's own `mcp` program.

use std::time::Duration as StdDuration;

use pilottree_agent::halt::Halt;
use pilottree_server::{operations, sessions as server_sessions};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::agents::eventually;
use crate::harness::{Client, Person, TestApp};
use crate::id;
use crate::sessions::{Machine, Screen, developer, in_state, start_session, terminal};

/// A machine that allows everything PilotTree can ask, of a few programs,
/// and lets an AI do whatever the server allows it.
const OPEN: &str = r#"capabilities = ["read", "write", "exec", "service.control", "deploy.script"]
ai = "full"
programs = ["sh", "sleep", "cat", "echo"]
read_paths = ["{dir}/open"]
write_paths = ["{dir}/open"]
max_seconds = 120"#;

const ENDED: [&str; 7] = [
    "done",
    "failed",
    "refused",
    "denied",
    "expired",
    "cancelled",
    "lost",
];

/// A project, its owner, and a machine that takes operations.
async fn workshop<'a>(app: &'a TestApp, exec: &str) -> (String, Client<'a>, Person, Machine) {
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let machine = Machine::with(app, &url, &mut owner, &olivia, "ops-1", Some(exec)).await;
    std::fs::create_dir_all(machine.dir().join("open")).unwrap();
    let path = format!("/api/v1/nodes/{}/agent", machine.node);
    eventually(&mut owner, &path, |reply| {
        reply["agent"]["limits"]["exec"].is_object()
    })
    .await;
    (url, owner, olivia, machine)
}

/// The kinds of event since `since`, without what a machine's agent says
/// of itself: that arrives when it arrives.
async fn recorded(app: &TestApp, since: i64) -> Vec<String> {
    app.event_types_since(since)
        .await
        .into_iter()
        // Nor the turns of a session's conversation, which are recorded
        // as each ends.
        .filter(|kind| !kind.starts_with("agent.") && !kind.starts_with("turn."))
        .collect()
}

fn exec(script: &str) -> Value {
    json!({ "kind": "exec", "argv": ["sh", "-c", script], "purpose": "a test" })
}

/// Asks for an operation and returns it as it is right after asking.
async fn ask(client: &mut Client<'_>, node: Uuid, body: Value) -> Value {
    let path = format!("/api/v1/nodes/{node}/operations");
    client.post(&path, body).await.ok()["operation"].clone()
}

/// The operation once nothing more will happen to it.
async fn ended(client: &mut Client<'_>, operation: Uuid) -> Value {
    let path = format!("/api/v1/operations/{operation}");
    eventually(client, &path, |reply| {
        ENDED.contains(&reply["operation"]["state"].as_str().unwrap_or_default())
    })
    .await["operation"]
        .clone()
}

async fn run(client: &mut Client<'_>, node: Uuid, body: Value) -> Value {
    let asked = ask(client, node, body).await;
    ended(client, id(&asked["id"])).await
}

/// The one operation waiting for a decision the caller may make.
async fn waiting_for(client: &mut Client<'_>) -> Value {
    eventually(client, "/api/v1/approvals", |reply| {
        reply["waiting"]
            .as_array()
            .is_some_and(|waiting| waiting.iter().any(|op| op["can"]["decide"] == true))
    })
    .await["waiting"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["can"]["decide"] == true)
        .unwrap()
        .clone()
}

async fn policy(owner: &mut Client<'_>, app: &TestApp, node: Uuid, policy: &str) {
    owner
        .put(
            &format!("/api/v1/nodes/{node}/ai-policy"),
            json!({ "policy": policy }),
        )
        .await
        .ok();
    // What the server does by itself every few seconds.
    server_sessions::policies(&app.state).await.unwrap();
}

/// A developer with a session on the machine, about a repository of
/// their own, and a terminal on it.
async fn with_session<'a>(
    app: &'a TestApp,
    url: &str,
    owner: &mut Client<'_>,
    olivia: &Person,
    machine: &Machine,
    name: &str,
) -> (Client<'a>, Person, Uuid, Screen) {
    let repository = owner
        .node(app.root().await, "repository", &format!("{name}-code"))
        .await;
    let (mut dev, person) = developer(app, owner, olivia, name, repository, machine).await;
    let session = id(&start_session(&mut dev, repository, machine, "work", "fake").await["id"]);
    in_state(&mut dev, session, "idle").await;
    let mut screen = terminal(url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;
    (dev, person, session, screen)
}

#[tokio::test]
async fn a_person_runs_a_command_on_a_machine_and_all_of_it_is_kept() {
    let app = TestApp::new().await;
    let (_url, mut owner, _olivia, machine) = workshop(&app, OPEN).await;
    let (mut dev, person) = app.join(&mut owner, "dev", &["member"]).await;
    for capability in ["exec", "read"] {
        owner
            .grant(machine.node, ("account", person.id), capability, "allow")
            .await
            .ok();
    }
    let (mut guest, _) = app.join(&mut owner, "guest", &["member"]).await;

    // What the node is on its machine, and what the caller may ask for.
    let operating = dev
        .get(&format!("/api/v1/nodes/{}/operating", machine.node))
        .await
        .ok();
    assert_eq!(operating["machine"]["name"], "ops-1");
    assert_eq!(operating["may"]["exec"]["me"], "allow");
    assert_eq!(operating["may"]["write"]["me"], "deny");
    // The root's policy is "approval": an AI would have to ask.
    assert_eq!(operating["may"]["exec"]["my_ai"], "approval");

    let before = app.events().await;
    let script = "echo \"$1|$2\"; echo careful >&2; exit 3";
    let body = json!({ "kind": "exec", "argv": ["sh", "-c", script, "sh", "a b", "$(id)"], "purpose": "see what is there" });
    let asked = ask(&mut dev, machine.node, body).await;
    assert_eq!(asked["decision"], "allow");
    let done = ended(&mut dev, id(&asked["id"])).await;
    assert_eq!(
        (done["state"].as_str(), done["exit_code"].as_i64()),
        (Some("done"), Some(3))
    );
    // Arguments are themselves: nothing was read by a shell on the way.
    assert_eq!(done["output"]["stdout"], "a b|$(id)\n");
    assert_eq!(done["output"]["stderr"], "careful\n");
    assert_eq!(done["by"]["name"], "dev");
    assert_eq!(done["purpose"], "see what is there");
    assert_eq!(done["risk"], json!(["shell"]));
    assert_eq!(
        recorded(&app, before).await,
        ["operation.started", "operation.finished"]
    );

    // Whoever reads the node's history sees it, output and all; someone
    // who merely sees the node does not learn it exists.
    let path = format!("/api/v1/operations/{}", id(&asked["id"]));
    assert_eq!(
        owner.get(&path).await.ok()["operation"]["output"]["stdout"],
        "a b|$(id)\n"
    );
    guest.get(&path).await.refused(404, "not_found");
    let listed = guest
        .get(&format!("/api/v1/operations?node={}", machine.node))
        .await
        .ok();
    assert_eq!(listed["operations"], json!([]));

    // Someone not allowed: a record that it was asked and refused, and nothing run.
    let marker = machine.dir().join("marker");
    let refused = ask(
        &mut guest,
        machine.node,
        exec(&format!("touch {}", marker.display())),
    )
    .await;
    assert_eq!(
        (refused["state"].as_str(), refused["code"].as_str()),
        (Some("refused"), Some("forbidden"))
    );
    assert!(!marker.exists());
    // A node that cannot be seen is not there.
    let hidden = owner.node(app.root().await, "folder", "hidden").await;
    owner
        .grant(hidden, ("account", person.id), "view", "deny")
        .await
        .ok();
    dev.post(&format!("/api/v1/nodes/{hidden}/operations"), exec("true"))
        .await
        .refused(404, "not_found");

    // Asked twice under one name of the asker's: done once.
    let count = machine.dir().join("count");
    let mut body = exec(&format!("echo ran >> {}", count.display()));
    body["request_key"] = json!("retry-1");
    let first = run(&mut dev, machine.node, body.clone()).await;
    let again = ask(&mut dev, machine.node, body).await;
    assert_eq!(again["id"], first["id"]);
    assert_eq!(std::fs::read_to_string(&count).unwrap(), "ran\n");

    // A file: read where the machine allows, with what it holds.
    std::fs::write(machine.dir().join("open/app.log"), "line one\n").unwrap();
    let read = json!({ "kind": "read_file", "path": machine.dir().join("open/app.log") });
    let done = run(&mut dev, machine.node, read).await;
    assert_eq!(done["state"], "done");
    assert_eq!(done["output"]["content"], "bGluZSBvbmUK");
    // What is not a well-formed request is the asker's mistake.
    let bad = json!({ "kind": "read_file", "path": "../etc/shadow" });
    dev.post(&format!("/api/v1/nodes/{}/operations", machine.node), bad)
        .await
        .refused(400, "invalid_operation");

    // An API token narrows what its account may do, here as everywhere:
    // the owner's own token, for reading only.
    let scope = json!({ "name": "reader", "capabilities": ["view", "read"], "expires_in_days": 1 });
    let created = owner.post("/api/v1/me/tokens", scope).await.ok();
    let mut script = Client {
        app: &app,
        cookie: None,
        bearer: Some(created["token"].as_str().unwrap().to_owned()),
        origin: None,
        ip: None,
    };
    let read = json!({ "kind": "read_file", "path": machine.dir().join("open/app.log") });
    assert_eq!(run(&mut script, machine.node, read).await["state"], "done");
    let refused = ask(&mut script, machine.node, exec("true")).await;
    assert_eq!(
        (refused["state"].as_str(), refused["code"].as_str()),
        (Some("refused"), Some("forbidden"))
    );
    assert!(
        refused["reason"].as_str().unwrap().contains("token"),
        "{refused}"
    );
}

#[tokio::test]
async fn what_the_machine_does_not_allow_the_machine_refuses() {
    let app = TestApp::new().await;
    // This machine lets an AI read and no more, runs two programs, and
    // lets files be read below one directory.
    let strict = OPEN.replace("ai = \"full\"", "ai = \"read\"").replace(
        "[\"sh\", \"sleep\", \"cat\", \"echo\"]",
        "[\"sh\", \"echo\"]",
    );
    let (url, mut owner, olivia, machine) = workshop(&app, &strict).await;
    std::fs::write(machine.dir().join("private"), "not for reading").unwrap();
    std::fs::write(machine.dir().join("open/app.log"), "fine\n").unwrap();

    // The owner is allowed everything by the server. The machine has its
    // own word: a program it does not list.
    let before = app.events().await;
    let body = json!({ "kind": "exec", "argv": ["cat", "/etc/hostname"] });
    let refused = run(&mut owner, machine.node, body).await;
    assert_eq!(
        (refused["state"].as_str(), refused["code"].as_str()),
        (Some("refused"), Some("not_allowed_here"))
    );
    assert!(
        refused["reason"].as_str().unwrap().contains("cat"),
        "{refused}"
    );
    assert_eq!(refused["decision"], "allow");
    // Sent, and refused there: both are on record.
    assert_eq!(
        recorded(&app, before).await,
        ["operation.started", "operation.refused"]
    );
    // A file outside what it lets be read, and a program given too long.
    let body = json!({ "kind": "read_file", "path": machine.dir().join("private") });
    let refused = run(&mut owner, machine.node, body).await;
    assert_eq!(
        (refused["state"].as_str(), refused["code"].as_str()),
        (Some("refused"), Some("not_allowed_here"))
    );
    let body = json!({ "kind": "exec", "argv": ["echo", "hi"], "timeout_seconds": 3600 });
    let refused = run(&mut owner, machine.node, body).await;
    assert_eq!(
        (refused["state"].as_str(), refused["code"].as_str()),
        (Some("refused"), Some("not_allowed_here"))
    );

    // The server lets this AI run commands; this machine lets an AI read.
    policy(&mut owner, &app, machine.node, "full").await;
    let (mut dev, person, _session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    for capability in ["exec", "read"] {
        owner
            .grant(machine.node, ("account", person.id), capability, "allow")
            .await
            .ok();
    }
    screen
        .type_in(
            "mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"echo\",\"hi\"],\"reason\":\"try\"}\n",
        )
        .await;
    screen
        .shows(
            "tool error: Not done: this machine's configuration lets an AI read here, and no more.",
        )
        .await;
    let read = format!(
        "mcp server_read_file {{\"node\":\"ops-1\",\"path\":\"{}\"}}\n",
        machine.dir().join("open/app.log").display()
    );
    screen.type_in(&read).await;
    screen.shows("tool result: fine").await;
    // The person themself is not an AI.
    let done = run(
        &mut dev,
        machine.node,
        json!({ "kind": "exec", "argv": ["echo", "hi"] }),
    )
    .await;
    assert_eq!(done["state"], "done");
}

#[tokio::test]
async fn an_ai_waits_for_a_person_where_it_must_and_goes_ahead_where_it_may() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    // The root's policy, as installed: an AI asks first.
    let (mut dev, person, session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    for capability in ["exec", "read"] {
        owner
            .grant(machine.node, ("account", person.id), capability, "allow")
            .await
            .ok();
    }
    let marker = machine.dir().join("marker");
    let command = |text: &str| {
        format!(
            "mcp server_exec {{\"node\":\"ops-1\",\"argv\":[\"sh\",\"-c\",\"echo {text} >> {}\"],\"reason\":\"note {text}\"}}\n",
            marker.display()
        )
    };

    // The tools are there, and the nodes the AI may see with what it may do.
    screen.type_in("mcp list\n").await;
    screen.shows("server_exec").await;
    // (A node its owner may not see is not there for the AI either.)
    let hidden = owner.node(app.root().await, "folder", "hidden-thing").await;
    owner
        .grant(hidden, ("account", person.id), "view", "deny")
        .await
        .ok();
    screen.type_in("mcp node_list {}\n").await;
    screen.shows("ops-1 — server").await;
    screen.shows("exec (a person is asked first)").await;
    assert!(!screen.seen.contains("hidden-thing"), "{}", screen.seen);
    screen
        .type_in("mcp server_read_file {\"node\":\"hidden-thing\",\"path\":\"/etc/hostname\"}\n")
        .await;
    screen
        .shows("there is no node `hidden-thing` that you may see")
        .await;
    // Nor is someone else's operation one of this session's.
    let own = run(&mut owner, machine.node, exec("true")).await;
    screen
        .type_in(&format!(
            "mcp operation_wait {{\"operation\":\"{}\"}}\n",
            id(&own["id"])
        ))
        .await;
    screen
        .shows("There is no such operation of this session.")
        .await;

    // Its command stops and waits for a person.
    let before = app.events().await;
    screen.type_in(&command("one")).await;
    let waiting = waiting_for(&mut owner).await;
    assert_eq!(waiting["state"], "waiting");
    assert_eq!(waiting["by"]["ai"], true);
    assert_eq!(waiting["by"]["name"], "dev");
    assert_eq!(waiting["by"]["session_id"], json!(session));
    assert_eq!(waiting["purpose"], "note one");
    assert_eq!(waiting["risk"], json!(["ai", "shell"]));
    assert!(
        waiting["reason"]
            .as_str()
            .unwrap()
            .contains("an AI asks a person first"),
        "{waiting}"
    );
    assert!(
        waiting["summary"]
            .as_str()
            .unwrap()
            .starts_with("sh -c 'echo one")
    );
    // Nothing has run, and the session shows as working, not as done.
    tokio::time::sleep(StdDuration::from_millis(700)).await;
    assert!(!marker.exists());
    assert_eq!(
        in_state(&mut dev, session, "running").await["state"],
        "running"
    );
    // The owner's home page says it waits for them.
    let home = owner.get("/api/v1/me/home").await.ok();
    assert_eq!(home["approvals"][0]["id"], waiting["id"]);
    // Its owner sees it wait, and — not being allowed to decide here — cannot say yes.
    let mine = dev.get("/api/v1/approvals").await.ok();
    assert_eq!(mine["waiting"][0]["id"], waiting["id"]);
    assert_eq!(mine["waiting"][0]["can"]["decide"], false);
    let approve = format!("/api/v1/operations/{}/approve", id(&waiting["id"]));
    dev.post(&approve, json!({}))
        .await
        .refused(403, "forbidden");
    assert!(!marker.exists());

    // A person approves: it runs, and the AI gets its answer.
    owner.post(&approve, json!({ "note": "go on" })).await.ok();
    screen.shows("tool result: exit code 0").await;
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "one\n");
    let done = ended(&mut owner, id(&waiting["id"])).await;
    assert_eq!(
        (done["state"].as_str(), done["decided_by"].as_str()),
        (Some("done"), Some("olivia"))
    );
    assert_eq!(
        recorded(&app, before).await,
        [
            "operation.requested",
            "operation.approved",
            "operation.started",
            "operation.finished"
        ]
    );
    // The AI is on record as itself — its owner's, through a tool — and
    // the approval as the person's.
    let actors: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT type, actor_type, via FROM event WHERE type LIKE 'operation.%' ORDER BY seq",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    let recorded_as = |kind: &str| {
        actors
            .iter()
            .rev()
            .find(|(event, ..)| event == kind)
            .map(|(_, actor, via)| (actor.as_str(), via.as_str()))
    };
    assert_eq!(recorded_as("operation.requested"), Some(("ai", "mcp")));
    assert_eq!(recorded_as("operation.approved"), Some(("account", "web")));
    assert_eq!(recorded_as("operation.finished"), Some(("agent", "agent")));
    // Decided once.
    owner
        .post(&approve, json!({}))
        .await
        .refused(409, "not_waiting");

    // Denied: nothing runs, and the AI is told by whom and why.
    screen.type_in(&command("two")).await;
    let waiting = waiting_for(&mut owner).await;
    // What the same session did just before is shown with it.
    assert!(
        waiting["before"][0]["summary"]
            .as_str()
            .unwrap()
            .contains("echo one")
    );
    let deny = format!("/api/v1/operations/{}/deny", id(&waiting["id"]));
    owner.post(&deny, json!({ "note": "not today" })).await.ok();
    screen
        .shows("tool error: Denied by olivia: not today.")
        .await;
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "one\n");

    // "The rest in this session": what it asks next of the same kind on
    // the same node goes ahead in the approver's name.
    screen.type_in(&command("three")).await;
    let waiting = waiting_for(&mut owner).await;
    let approve = format!("/api/v1/operations/{}/approve", id(&waiting["id"]));
    owner
        .post(&approve, json!({ "rest_of_session": true }))
        .await
        .ok();
    screen.shows("tool result: exit code 0").await;
    screen.type_in(&command("four")).await;
    eventually(
        &mut owner,
        &format!("/api/v1/operations?session={session}"),
        |reply| {
            reply["operations"][0]["state"] == "done" && reply["operations"][0]["standing"] == true
        },
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "one\nthree\nfour\n"
    );
    let standing = owner.get("/api/v1/approvals").await.ok()["standing"].clone();
    assert_eq!(standing[0]["session_id"], json!(session));
    // Taken back: it asks again.
    owner
        .delete(&format!(
            "/api/v1/approvals/standing/{}",
            id(&standing[0]["id"])
        ))
        .await
        .ok();
    screen.type_in(&command("five")).await;
    let waiting = waiting_for(&mut owner).await;
    owner
        .post(
            &format!("/api/v1/operations/{}/cancel", id(&waiting["id"])),
            json!({}),
        )
        .await
        .ok();
    screen
        .shows("tool error: It was stopped: withdrawn by olivia.")
        .await;

    // Where the policy is "full": straight ahead, nobody asked.
    policy(&mut owner, &app, machine.node, "full").await;
    let before = app.events().await;
    screen.type_in(&command("six")).await;
    eventually(
        &mut owner,
        &format!("/api/v1/operations?session={session}"),
        |reply| {
            reply["operations"][0]["state"] == "done"
                && reply["operations"][0]["decision"] == "allow"
        },
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "one\nthree\nfour\nsix\n"
    );
    assert_eq!(
        recorded(&app, before).await,
        ["operation.started", "operation.finished"]
    );

    // "Read only": it reads, and may not run anything; "off": nothing.
    policy(&mut owner, &app, machine.node, "read").await;
    screen.type_in(&command("seven")).await;
    screen
        .shows("the AI policy of ops-1 is `read`, which does not let an AI do this")
        .await;
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "one\nthree\nfour\nsix\n"
    );
    // What it was refused is on record too.
    let last = owner
        .get(&format!("/api/v1/operations?session={session}&limit=1"))
        .await
        .ok()["operations"][0]
        .clone();
    assert_eq!(
        (last["state"].as_str(), last["code"].as_str()),
        (Some("refused"), Some("forbidden"))
    );
}

#[tokio::test]
async fn nobody_approves_their_own_request_and_an_owner_their_ai_only_where_they_need_not_ask() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    // dev is allowed outright; ed only with someone's approval. Both may decide.
    let (mut dev, dev_person, _session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    let (mut ed, ed_person) = app.join(&mut owner, "ed", &["member"]).await;
    owner
        .grant(machine.node, ("account", dev_person.id), "exec", "allow")
        .await
        .ok();
    owner
        .grant(machine.node, ("account", ed_person.id), "exec", "approval")
        .await
        .ok();
    let mut may_decide = Vec::new();
    for person in [&dev_person, &ed_person] {
        let granted = owner
            .grant(
                machine.node,
                ("account", person.id),
                "approval.decide",
                "allow",
            )
            .await
            .ok();
        may_decide.push(id(&granted["id"]));
    }

    // ed asks: it waits, and ed cannot say yes to it.
    let asked = ask(&mut ed, machine.node, exec("echo by-ed")).await;
    assert_eq!(
        (asked["state"].as_str(), asked["decision"].as_str()),
        (Some("waiting"), Some("approval"))
    );
    assert_eq!(asked["can"]["decide"], false);
    let approve = format!("/api/v1/operations/{}/approve", id(&asked["id"]));
    ed.post(&approve, json!({}))
        .await
        .refused(403, "own_request");
    // Someone else can.
    dev.post(&approve, json!({})).await.ok();
    let done = ended(&mut ed, id(&asked["id"])).await;
    assert_eq!(
        (done["state"].as_str(), done["decided_by"].as_str()),
        (Some("done"), Some("dev"))
    );
    assert_eq!(done["output"]["stdout"], "by-ed\n");
    // Whoever may decide sees the request — not what it printed, which is
    // for its asker and for whoever reads the node's history.
    let seen = dev
        .get(&format!("/api/v1/operations/{}", id(&asked["id"])))
        .await
        .ok();
    assert_eq!(seen["operation"]["summary"], asked["summary"]);
    assert_eq!(seen["operation"]["output"], Value::Null);

    // Saying no takes the capability too: a passer-by decides nothing.
    let (mut guest, _) = app.join(&mut owner, "guest", &["member"]).await;
    let again = ask(&mut ed, machine.node, exec("echo again")).await;
    for verb in ["approve", "deny"] {
        guest
            .post(
                &format!("/api/v1/operations/{}/{verb}", id(&again["id"])),
                json!({}),
            )
            .await
            .refused(403, "forbidden");
    }
    // Whoever asked may take it back.
    ed.post(
        &format!("/api/v1/operations/{}/cancel", id(&again["id"])),
        json!({}),
    )
    .await
    .ok();
    assert_eq!(ended(&mut ed, id(&again["id"])).await["state"], "cancelled");

    // dev's AI asks because the node's policy says an AI asks: dev, who
    // could have done it outright, may say yes to it.
    screen
        .type_in(
            "mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"echo\",\"by-ai\"],\"reason\":\"x\"}\n",
        )
        .await;
    let waiting = waiting_for(&mut dev).await;
    dev.post(
        &format!("/api/v1/operations/{}/approve", id(&waiting["id"])),
        json!({}),
    )
    .await
    .ok();
    screen.shows("\r\nby-ai").await;

    // "The rest in this session", given by ed, holds only while ed may
    // still approve here.
    let call = |text: &str| {
        format!(
            "mcp server_exec {{\"node\":\"ops-1\",\"argv\":[\"echo\",\"{text}\"],\"reason\":\"x\"}}\n"
        )
    };
    screen.type_in(&call("standing-one")).await;
    let waiting = waiting_for(&mut ed).await;
    ed.post(
        &format!("/api/v1/operations/{}/approve", id(&waiting["id"])),
        json!({ "rest_of_session": true }),
    )
    .await
    .ok();
    screen.shows("\r\nstanding-one").await;
    screen.type_in(&call("standing-two")).await;
    screen.shows("\r\nstanding-two").await;
    // ed loses the capability: the next request waits for someone again.
    owner
        .delete(&format!("/api/v1/grants/{}", may_decide[1]))
        .await
        .ok();
    screen.type_in(&call("standing-three")).await;
    let waiting = waiting_for(&mut dev).await;
    assert_eq!(waiting["standing"], false);
    tokio::time::sleep(StdDuration::from_millis(500)).await;
    assert!(!screen.seen.contains("standing-three\r\n"));
    dev.post(
        &format!("/api/v1/operations/{}/deny", id(&waiting["id"])),
        json!({}),
    )
    .await
    .ok();
}

#[tokio::test]
async fn an_emergency_stop_takes_effect_at_once_and_stops_no_person() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let root = app.root().await;
    policy(&mut owner, &app, root, "full").await;
    let (mut dev, person, session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    owner
        .grant(machine.node, ("account", person.id), "exec", "allow")
        .await
        .ok();
    // Someone who can only look around.
    let (mut guest, _) = app.join(&mut owner, "guest", &["member"]).await;

    // The AI has something running, and its own tools are free to it.
    screen.type_in("tool Bash\n").await;
    screen.shows("used Bash").await;
    screen
        .type_in("mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"sleep\",\"60\"],\"reason\":\"long\"}\n")
        .await;
    let running = eventually(
        &mut owner,
        &format!("/api/v1/operations?session={session}"),
        |reply| reply["operations"][0]["state"] == "running",
    )
    .await["operations"][0]
        .clone();

    // Anyone who sees the node pulls the cord.
    let before = app.events().await;
    let stopped_at = std::time::Instant::now();
    let halt = format!("/api/v1/nodes/{root}/halt");
    guest
        .post(&halt, json!({ "reason": "it is deleting things" }))
        .await
        .ok();
    // Pulled twice is pulled once.
    assert_eq!(guest.post(&halt, json!({})).await.ok()["already"], true);

    // What it had running is stopped, now.
    let ended_op = ended(&mut owner, id(&running["id"])).await;
    assert_eq!(ended_op["state"], "cancelled");
    assert!(
        stopped_at.elapsed() < StdDuration::from_secs(10),
        "{:?}",
        stopped_at.elapsed()
    );
    screen
        .shows("tool error: It was stopped: an emergency stop was set.")
        .await;
    // What it asks next is refused, with the reason.
    screen
        .type_in("mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"echo\",\"hi\"],\"reason\":\"again\"}\n")
        .await;
    screen.shows("an emergency stop is in force on").await;
    // And its own tools: not even looking.
    screen.type_in("tool Read\n").await;
    screen
        .shows("DENIED: PilotTree: an emergency stop is in force (it is deleting things)")
        .await;
    assert!(
        app.event_types_since(before)
            .await
            .contains(&"ai_halt.set".to_owned())
    );
    // It is shown where people look.
    let halts = dev.get("/api/v1/halts").await.ok();
    assert_eq!(halts["halts"][0]["reason"], "it is deleting things");
    assert_eq!(halts["halts"][0]["set_by"], "guest");
    let operating = dev
        .get(&format!("/api/v1/nodes/{}/operating", machine.node))
        .await
        .ok();
    assert_eq!(operating["halt"]["node_id"], json!(root));
    assert_eq!(operating["may"]["exec"]["my_ai"], "deny");

    // A person goes on working.
    assert_eq!(operating["may"]["exec"]["me"], "allow");
    let done = run(
        &mut dev,
        machine.node,
        json!({ "kind": "exec", "argv": ["echo", "still here"] }),
    )
    .await;
    assert_eq!(done["state"], "done");

    // Lifting it is for whoever manages the node, with identity confirmed.
    guest.delete(&halt).await.refused(403, "no_grant_manage");
    dev.reauth(&person).await;
    dev.delete(&halt).await.refused(403, "no_grant_manage");
    owner.delete(&halt).await.ok();
    owner.delete(&halt).await.refused(404, "not_found");
    screen.type_in("tool Edit\n").await;
    screen.shows("used Edit").await;
    assert_eq!(dev.get("/api/v1/halts").await.ok()["halts"], json!([]));
}

#[tokio::test]
async fn a_stop_ends_what_waited_and_a_machine_can_be_stopped_from_the_machine() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let (mut dev, person, session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    owner
        .grant(machine.node, ("account", person.id), "exec", "allow")
        .await
        .ok();
    let call = "mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"echo\",\"hi\"],\"reason\":\"x\"}\n";

    // Something of the AI's waits for approval when a stop is set on its
    // node — and so does something a person asked for.
    let (mut ed, ed_person) = app.join(&mut owner, "ed", &["member"]).await;
    owner
        .grant(machine.node, ("account", ed_person.id), "exec", "approval")
        .await
        .ok();
    let by_person = ask(&mut ed, machine.node, exec("echo by a person")).await;
    assert_eq!(by_person["state"], "waiting");
    screen.type_in(call).await;
    let waiting = eventually(&mut owner, "/api/v1/approvals", |reply| {
        reply["waiting"]
            .as_array()
            .is_some_and(|all| all.len() == 2)
    })
    .await["waiting"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["by"]["ai"] == true)
        .unwrap()
        .clone();
    owner
        .post(&format!("/api/v1/nodes/{}/halt", machine.node), json!({}))
        .await
        .ok();
    let gone = ended(&mut owner, id(&waiting["id"])).await;
    assert_eq!(gone["state"], "cancelled");
    // The person's request is not the stop's business: it still waits,
    // and is approved and done under the stop.
    owner
        .post(
            &format!("/api/v1/operations/{}/approve", id(&by_person["id"])),
            json!({}),
        )
        .await
        .ok();
    assert_eq!(ended(&mut ed, id(&by_person["id"])).await["state"], "done");
    screen
        .shows("tool error: It was stopped: an emergency stop was set.")
        .await;
    // What can no longer be done cannot be approved.
    owner
        .post(
            &format!("/api/v1/operations/{}/approve", id(&waiting["id"])),
            json!({}),
        )
        .await
        .refused(409, "not_waiting");
    owner
        .delete(&format!("/api/v1/nodes/{}/halt", machine.node))
        .await
        .ok();
    policy(&mut owner, &app, machine.node, "full").await;

    // On the machine itself, with its own command (here: the file it makes).
    let before = app.events().await;
    let halt = Halt::new(&machine.dir().join("state"));
    halt.set("unplugging the AI", time::OffsetDateTime::now_utc())
        .unwrap();
    let agent = format!("/api/v1/nodes/{}/agent", machine.node);
    let told = eventually(&mut owner, &agent, |reply| {
        reply["agent"]["local_halt"].is_object()
    })
    .await;
    assert_eq!(told["agent"]["local_halt"]["reason"], "unplugging the AI");
    assert!(
        app.event_types_since(before)
            .await
            .contains(&"ai_halt.local".to_owned())
    );
    assert_eq!(
        owner.get("/api/v1/halts").await.ok()["machines"][0]["name"],
        "ops-1"
    );
    // The server does not even ask the machine on an AI's behalf.
    screen.type_in(call).await;
    screen
        .shows("an emergency stop is set on the machine ops-1 itself")
        .await;
    let last = owner
        .get(&format!("/api/v1/operations?session={session}&limit=1"))
        .await
        .ok()["operations"][0]
        .clone();
    assert_eq!(
        (last["state"].as_str(), last["code"].as_str()),
        (Some("refused"), Some("halted"))
    );
    // A person's command is done as ever.
    let done = run(
        &mut dev,
        machine.node,
        json!({ "kind": "exec", "argv": ["echo", "me"] }),
    )
    .await;
    assert_eq!(done["state"], "done");

    assert!(halt.lift().unwrap());
    eventually(&mut owner, &agent, |reply| {
        reply["agent"]["local_halt"].is_null()
    })
    .await;
    screen.type_in(call).await;
    screen.shows("tool result: exit code 0").await;
}

#[tokio::test]
async fn a_rule_about_commands_excuses_an_ai_from_asking_or_stops_everyone() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let (mut dev, person, session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    owner
        .grant(machine.node, ("account", person.id), "exec", "allow")
        .await
        .ok();
    let rules = format!("/api/v1/nodes/{}/command-rules", machine.node);

    // Rules are set by whoever sets the node's AI policy, and are patterns.
    dev.reauth(&person).await;
    dev.post(&rules, json!({ "pattern": "echo **", "effect": "allow" }))
        .await
        .refused(403, "no_grant_manage");
    for bad in ["", "** echo", "echo ** now"] {
        owner
            .post(&rules, json!({ "pattern": bad, "effect": "allow" }))
            .await
            .refused(400, "invalid_pattern");
    }
    owner
        .post(
            &rules,
            json!({ "pattern": "echo x", "effect": "sometimes" }),
        )
        .await
        .refused(400, "invalid_effect");
    let before = app.events().await;
    owner
        .post(
            &rules,
            json!({ "pattern": "  echo   ** ", "effect": "allow", "note": "harmless" }),
        )
        .await
        .ok();
    let never = id(&owner
        .post(&rules, json!({ "pattern": "sleep **", "effect": "deny" }))
        .await
        .ok()["id"]);
    owner
        .post(&rules, json!({ "pattern": "echo **", "effect": "deny" }))
        .await
        .refused(409, "already_exists");
    assert_eq!(
        recorded(&app, before).await,
        ["command_rule.created", "command_rule.created"]
    );
    // Seen by whoever sees the node, with where each comes from.
    let seen = dev.get(&rules).await.ok();
    assert_eq!(seen["rules"][0]["pattern"], "echo **");
    assert_eq!(seen["rules"][0]["inherited"], false);
    assert_eq!(seen["can_manage"], false);

    // The AI, where an AI asks first: excused for this command …
    screen
        .type_in("mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"echo\",\"excused\"],\"reason\":\"x\"}\n")
        .await;
    screen.shows("tool result: exit code 0").await;
    let last = owner
        .get(&format!("/api/v1/operations?session={session}&limit=1"))
        .await
        .ok()["operations"][0]
        .clone();
    assert_eq!(
        (last["decision"].as_str(), last["decided_by"].as_str()),
        (Some("allow"), None)
    );
    // … and for no other, nor for the same words handed to a shell.
    screen
        .type_in("mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"sh\",\"-c\",\"echo sneaky\"],\"reason\":\"x\"}\n")
        .await;
    let waiting = waiting_for(&mut owner).await;
    assert_eq!(waiting["decision"], "approval");
    owner
        .post(
            &format!("/api/v1/operations/{}/deny", id(&waiting["id"])),
            json!({}),
        )
        .await
        .ok();
    screen.shows("Denied by olivia").await;

    // A rule that says never: for the owner of the project too.
    for client in [&mut owner, &mut dev] {
        let refused = ask(
            client,
            machine.node,
            json!({ "kind": "exec", "argv": ["sleep", "1"] }),
        )
        .await;
        assert_eq!(
            (refused["state"].as_str(), refused["code"].as_str()),
            (Some("refused"), Some("forbidden"))
        );
        assert!(
            refused["reason"].as_str().unwrap().contains("sleep **"),
            "{refused}"
        );
    }
    owner
        .delete(&format!("/api/v1/command-rules/{never}"))
        .await
        .ok();
    let done = run(
        &mut dev,
        machine.node,
        json!({ "kind": "exec", "argv": ["sleep", "0"] }),
    )
    .await;
    assert_eq!(done["state"], "done");
}

#[tokio::test]
async fn a_sessions_ai_obeys_the_policy_of_its_machine_and_of_what_it_is_about() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let root = app.root().await;
    let repository = owner.node(root, "repository", "app").await;
    let (mut dev, _person) =
        developer(&app, &mut owner, &olivia, "dev", repository, &machine).await;
    let session = id(&start_session(&mut dev, repository, &machine, "work", "fake").await["id"]);
    in_state(&mut dev, session, "idle").await;
    let mut screen = terminal(&url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;

    // As installed, an AI asks first — for a command on the machine and
    // for a change to the working directory alike.
    screen.type_in("tool Bash\n").await;
    screen
        .shows("ASK: PilotTree: by the AI policy of this machine")
        .await;
    in_state(&mut dev, session, "waiting_approval").await;
    screen.type_in("n\n").await;
    screen.shows("did not use Bash").await;

    // A production machine where an AI only reads; a repository it may change.
    policy(&mut owner, &app, machine.node, "read").await;
    policy(&mut owner, &app, repository, "full").await;
    screen.type_in("tool Bash\n").await;
    screen
        .shows("DENIED: PilotTree: the AI policy of this machine does not let an AI run a command.")
        .await;
    screen.type_in("tool Write\n").await;
    screen.shows("used Write").await;
    screen.type_in("tool Read\n").await;
    screen.shows("used Read").await;

    // Off on the machine: the AI does nothing there at all.
    policy(&mut owner, &app, machine.node, "off").await;
    screen.type_in("tool Grep\n").await;
    screen
        .shows("DENIED: PilotTree: the AI policy here is off")
        .await;

    // Full on both: free.
    policy(&mut owner, &app, machine.node, "full").await;
    screen.type_in("tool Bash\n").await;
    screen.shows("used Bash\r").await;
}

/// A service node below the machine with deployment commands that leave
/// what they did in files: `live` holds the version, `log` every step.
async fn deployable(owner: &mut Client<'_>, machine: &Machine, name: &str, health: &str) -> Uuid {
    let node = owner.node(machine.node, "service", name).await;
    let dir = machine.dir().display().to_string();
    let step = |what: &str, more: &str| {
        json!([
            "sh",
            "-c",
            format!("echo {what} $PILOTTREE_VERSION >> {dir}/{name}.log; {more}")
        ])
    };
    let definition = json!({
        "before": step("before", "true"),
        "deploy": step("deploy", &format!("echo $PILOTTREE_VERSION > {dir}/{name}.live; echo key=$PROD_KEY")),
        "health": ["sh", "-c", health.replace("{live}", &format!("{dir}/{name}.live"))],
        "health_tries": 2,
        "health_wait_seconds": 0,
        "rollback": step("rollback", &format!("echo $PILOTTREE_VERSION > {dir}/{name}.live")),
        "timeout_seconds": 60,
    });
    owner
        .put(
            &format!("/api/v1/nodes/{node}/deploy/definition"),
            definition,
        )
        .await
        .ok();
    node
}

/// Starts a deployment and returns it once it is over.
async fn deployed(client: &mut Client<'_>, node: Uuid, version: Option<&str>) -> Value {
    client
        .post(
            &format!("/api/v1/nodes/{node}/deployments"),
            json!({ "version": version, "purpose": "a test" }),
        )
        .await
        .ok();
    let state = eventually(client, &format!("/api/v1/nodes/{node}/deploy"), |reply| {
        !matches!(
            reply["deployments"][0]["state"].as_str(),
            Some("running" | "waiting")
        )
    })
    .await;
    // Shown when a test fails: how the deployment went.
    eprintln!("deployment: {}", state["deployments"][0]);
    state
}

const HEALTHY_UNLESS_BAD: &str = "test \"$(cat {live})\" != bad";

#[tokio::test]
async fn a_deployment_runs_its_steps_checks_itself_and_goes_back_when_it_fails() {
    let app = TestApp::new().await;
    let (_url, mut owner, _olivia, machine) = workshop(&app, OPEN).await;
    let web = deployable(&mut owner, &machine, "web", HEALTHY_UNLESS_BAD).await;
    let live = || std::fs::read_to_string(machine.dir().join("web.live")).unwrap_or_default();
    let log = || std::fs::read_to_string(machine.dir().join("web.log")).unwrap_or_default();
    // A secret of production's, where a deployment — and only one — gets it.
    owner
        .patch(
            &format!("/api/v1/nodes/{web}"),
            json!({ "environment": "production" }),
        )
        .await
        .ok();
    owner
        .post(
            &format!("/api/v1/nodes/{web}/secrets"),
            json!({ "name": "PROD_KEY", "backend": "sops", "locator": "app.enc.yaml#PROD_KEY" }),
        )
        .await
        .ok();

    // Only whoever manages the node says how it is deployed, and only sense.
    let (mut dev, person) = app.join(&mut owner, "dev", &["member"]).await;
    dev.reauth(&person).await;
    let definition = format!("/api/v1/nodes/{web}/deploy/definition");
    dev.put(&definition, json!({ "deploy": ["true"] }))
        .await
        .refused(403, "forbidden");
    owner
        .put(&definition, json!({ "deploy": [] }))
        .await
        .refused(400, "invalid_definition");
    owner
        .put(
            &definition,
            json!({ "deploy": ["true"], "env": { "PILOTTREE_VERSION": "x" } }),
        )
        .await
        .refused(400, "invalid_definition");
    // And only someone allowed deploys.
    dev.post(
        &format!("/api/v1/nodes/{web}/deployments"),
        json!({ "version": "1.0" }),
    )
    .await
    .refused(403, "forbidden");
    owner
        .post(
            &format!("/api/v1/nodes/{web}/deployments"),
            json!({ "version": "1.0; reboot" }),
        )
        .await
        .refused(400, "invalid_version");

    // A first version goes live.
    let before = app.events().await;
    let state = deployed(&mut owner, web, Some("1.0")).await;
    assert_eq!(state["deployments"][0]["state"], "succeeded", "{state}");
    assert_eq!(state["live_version"], "1.0");
    assert_eq!(live(), "1.0\n");
    assert_eq!(log(), "before 1.0\ndeploy 1.0\n");
    let steps: Vec<&str> = state["deployments"][0]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["step"].as_str().unwrap())
        .collect();
    assert_eq!(steps, ["before", "deploy", "health"]);
    let kinds = recorded(&app, before).await;
    assert_eq!(kinds.first().map(String::as_str), Some("deploy.started"));
    assert_eq!(kinds.last().map(String::as_str), Some("deploy.succeeded"));
    // Production's secret reached the command, and not what is kept of it.
    let deploy_step = id(&state["deployments"][0]["steps"][1]["operation"]);
    let shown = owner
        .get(&format!("/api/v1/operations/{deploy_step}"))
        .await
        .ok()["operation"]
        .clone();
    assert_eq!(shown["output"]["stdout"], "key=********\n");
    assert_eq!(shown["action"]["secrets"], json!(["PROD_KEY"]));
    assert!(!shown.to_string().contains("live-key-never-for-a-session"));

    // A version that does not pass its check: what was live is put back.
    let state = deployed(&mut owner, web, Some("bad")).await;
    assert_eq!(state["deployments"][0]["state"], "rolled_back");
    assert!(
        state["deployments"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("1.0 was put back")
    );
    assert_eq!(state["live_version"], "1.0");
    assert_eq!(live(), "1.0\n");
    assert!(
        log().ends_with("before bad\ndeploy bad\nrollback 1.0\n"),
        "{}",
        log()
    );
    // Whoever started it is told.
    let notes = owner.get("/api/v1/me/notifications").await.ok();
    assert!(notes.to_string().contains("deploy.rolled_back"), "{notes}");

    // A second good version, then back to the one before on purpose.
    let state = deployed(&mut owner, web, Some("2.0")).await;
    assert_eq!(
        (
            state["live_version"].as_str(),
            state["earlier_version"].as_str()
        ),
        (Some("2.0"), Some("1.0"))
    );
    let state = deployed(&mut owner, web, None).await;
    assert_eq!(state["deployments"][0]["kind"], "rollback");
    assert_eq!(state["deployments"][0]["state"], "succeeded");
    assert_eq!(state["live_version"], "1.0");
    assert_eq!(live(), "1.0\n");

    // The step before the change fails: nothing is changed at all.
    let fragile = owner.node(machine.node, "service", "fragile").await;
    let touched = machine.dir().join("fragile.live");
    owner
        .put(
            &format!("/api/v1/nodes/{fragile}/deploy/definition"),
            json!({
                "before": ["sh", "-c", "echo the backup failed >&2; exit 1"],
                "deploy": ["sh", "-c", format!("echo deployed > {}", touched.display())],
                "timeout_seconds": 60,
            }),
        )
        .await
        .ok();
    let state = deployed(&mut owner, fragile, Some("1.0")).await;
    assert_eq!(state["deployments"][0]["state"], "failed");
    assert!(
        state["deployments"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("nothing was changed"),
        "{state}"
    );
    assert_eq!(state["live_version"], Value::Null);
    assert!(!touched.exists());
}

#[tokio::test]
async fn one_deployment_at_a_time_and_a_version_goes_through_the_environments_in_order() {
    let app = TestApp::new().await;
    let (_url, mut owner, _olivia, machine) = workshop(&app, OPEN).await;
    let staging = deployable(&mut owner, &machine, "staging", "true").await;
    let production = deployable(&mut owner, &machine, "production", "true").await;
    for (node, environment) in [(staging, "staging"), (production, "production")] {
        owner
            .patch(
                &format!("/api/v1/nodes/{node}"),
                json!({ "environment": environment }),
            )
            .await
            .ok();
    }
    owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": staging, "to_node": production, "type": "same_in_environment" }),
        )
        .await
        .ok();
    let deployments = |node: Uuid| format!("/api/v1/nodes/{node}/deployments");

    // Production says where a version comes from.
    let shown = owner
        .get(&format!("/api/v1/nodes/{production}/deploy"))
        .await
        .ok();
    assert_eq!(shown["before"]["name"], "staging");
    // Not there yet: not here.
    let refused = owner
        .post(&deployments(production), json!({ "version": "3.1" }))
        .await;
    assert_eq!(refused.status.as_u16(), 409);
    assert_eq!(refused.body["error"]["code"], "not_promoted");
    assert!(!machine.dir().join("production.live").exists());

    // The first environment takes any version; then it may go on.
    assert_eq!(
        deployed(&mut owner, staging, Some("3.1")).await["live_version"],
        "3.1"
    );
    let shown = owner
        .get(&format!("/api/v1/nodes/{production}/deploy"))
        .await
        .ok();
    assert_eq!(shown["before"]["live_version"], "3.1");
    assert_eq!(
        deployed(&mut owner, production, Some("3.1")).await["live_version"],
        "3.1"
    );
    // A node that says it need not be in order takes what it is given.
    let mut definition = shown["definition"].clone();
    definition["ordered"] = json!(false);
    owner
        .put(
            &format!("/api/v1/nodes/{production}/deploy/definition"),
            definition,
        )
        .await
        .ok();
    assert_eq!(
        deployed(&mut owner, production, Some("9.9")).await["live_version"],
        "9.9"
    );

    // One at a time on a node: a second while the first is under way.
    let slow = owner.node(machine.node, "service", "slow").await;
    owner
        .put(
            &format!("/api/v1/nodes/{slow}/deploy/definition"),
            json!({ "deploy": ["sleep", "3"], "timeout_seconds": 60 }),
        )
        .await
        .ok();
    owner
        .post(&deployments(slow), json!({ "version": "1" }))
        .await
        .ok();
    owner
        .post(&deployments(slow), json!({ "version": "2" }))
        .await
        .refused(409, "node_busy");
    // And nothing else that holds the node while it runs.
    owner
        .patch(
            &format!("/api/v1/nodes/{slow}"),
            json!({ "attrs": { "service": { "manager": "container", "name": "slow" } } }),
        )
        .await
        .ok();
    eventually(
        &mut owner,
        &format!("/api/v1/nodes/{slow}/deploy"),
        |reply| reply["deployments"][0]["steps"][0]["state"] == "running",
    )
    .await;
    let restart = ask(
        &mut owner,
        slow,
        json!({ "kind": "service", "verb": "restart" }),
    )
    .await;
    assert_eq!(
        (restart["state"].as_str(), restart["code"].as_str()),
        (Some("failed"), Some("busy"))
    );
    let done = eventually(
        &mut owner,
        &format!("/api/v1/nodes/{slow}/deploy"),
        |reply| reply["deployments"][0]["state"] == "succeeded",
    )
    .await;
    assert_eq!(done["live_version"], "1");
}

#[tokio::test]
async fn an_ai_deploys_with_the_nodes_own_commands_once_a_person_has_said_yes() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let web = deployable(&mut owner, &machine, "web", "true").await;
    let (_dev, person, _session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    owner
        .grant(web, ("account", person.id), "deploy.script", "allow")
        .await
        .ok();

    // Where an AI asks first: the deployment begins, and waits at its first step.
    screen
        .type_in("mcp deploy_run {\"node\":\"ops-1/web\",\"version\":\"4.0\",\"reason\":\"ship the fix\"}\n")
        .await;
    screen.shows("tool result: The deployment has begun").await;
    let waiting = waiting_for(&mut owner).await;
    assert_eq!(waiting["capability"], "deploy.script");
    assert_eq!(waiting["step"], "before");
    assert_eq!(waiting["risk"], json!(["ai", "shell", "deploy"]));
    assert!(!machine.dir().join("web.live").exists());
    let shown = owner.get(&format!("/api/v1/nodes/{web}/deploy")).await.ok();
    assert_eq!(shown["deployments"][0]["state"], "waiting");

    // Approved once, the rest of it follows without asking again.
    owner
        .post(
            &format!("/api/v1/operations/{}/approve", id(&waiting["id"])),
            json!({}),
        )
        .await
        .ok();
    let done = eventually(
        &mut owner,
        &format!("/api/v1/nodes/{web}/deploy"),
        |reply| reply["deployments"][0]["state"] == "succeeded",
    )
    .await;
    assert_eq!(done["live_version"], "4.0");
    assert_eq!(done["deployments"][0]["ai"], true);
    assert_eq!(
        std::fs::read_to_string(machine.dir().join("web.live")).unwrap(),
        "4.0\n"
    );
    // Each step went to the machine with the approver's name on it.
    for step in done["deployments"][0]["steps"].as_array().unwrap() {
        let op = owner
            .get(&format!("/api/v1/operations/{}", id(&step["operation"])))
            .await
            .ok()["operation"]
            .clone();
        assert_eq!(op["decided_by"], "olivia", "{op}");
    }
    screen
        .type_in("mcp deploy_status {\"node\":\"ops-1/web\"}\n")
        .await;
    screen.shows("tool result: Live: 4.0").await;

    // Denied: nothing is deployed, and the deployment says it was not carried out.
    screen
        .type_in(
            "mcp deploy_run {\"node\":\"ops-1/web\",\"version\":\"5.0\",\"reason\":\"more\"}\n",
        )
        .await;
    screen.shows("tool result: The deployment has begun").await;
    let waiting = waiting_for(&mut owner).await;
    owner
        .post(
            &format!("/api/v1/operations/{}/deny", id(&waiting["id"])),
            json!({ "note": "freeze" }),
        )
        .await
        .ok();
    let ended = eventually(
        &mut owner,
        &format!("/api/v1/nodes/{web}/deploy"),
        |reply| reply["deployments"][0]["state"] == "cancelled",
    )
    .await;
    assert_eq!(ended["live_version"], "4.0");
    assert_eq!(
        std::fs::read_to_string(machine.dir().join("web.live")).unwrap(),
        "4.0\n"
    );
}

#[tokio::test]
async fn an_operation_nobody_decides_lapses_and_one_never_heard_of_again_is_given_up() {
    let app = TestApp::new().await;
    let (_url, mut owner, _olivia, machine) = workshop(&app, OPEN).await;
    let (mut ed, person) = app.join(&mut owner, "ed", &["member"]).await;
    owner
        .grant(machine.node, ("account", person.id), "exec", "approval")
        .await
        .ok();
    let asked = ask(&mut ed, machine.node, exec("echo late")).await;
    assert_eq!(asked["state"], "waiting");
    // Half an hour, as installed.
    app.advance(time::Duration::minutes(29));
    operations::sweep(&app.state).await.unwrap();
    assert_eq!(
        ed.get(&format!("/api/v1/operations/{}", id(&asked["id"])))
            .await
            .ok()["operation"]["state"],
        "waiting"
    );
    app.advance(time::Duration::minutes(2));
    let before = app.events().await;
    operations::sweep(&app.state).await.unwrap();
    let lapsed = ended(&mut ed, id(&asked["id"])).await;
    assert_eq!(
        (lapsed["state"].as_str(), lapsed["code"].as_str()),
        (Some("expired"), Some("expired"))
    );
    assert_eq!(recorded(&app, before).await, ["operation.expired"]);
    owner
        .post(
            &format!("/api/v1/operations/{}/approve", id(&asked["id"])),
            json!({}),
        )
        .await
        .refused(409, "not_waiting");
}

#[tokio::test]
async fn nothing_but_its_own_machine_speaks_for_an_operation_or_for_a_session() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let asked = ask(
        &mut owner,
        machine.node,
        json!({ "kind": "exec", "argv": ["sh", "-c", "sleep 2; echo real"] }),
    )
    .await;
    let operation = id(&asked["id"]);
    let path = format!("/api/v1/operations/{operation}");
    eventually(&mut owner, &path, |reply| {
        reply["operation"]["state"] == "running"
    })
    .await;
    // Something that is not that machine says it is done, with an output.
    let forged = pilottree_proto::operation::OpResult {
        outcome: pilottree_proto::operation::Outcome::Done,
        exit_code: Some(0),
        stdout: "forged\n".to_owned(),
        ..Default::default()
    };
    operations::finished(&app.state, Uuid::new_v4(), operation, forged)
        .await
        .unwrap();
    assert_eq!(owner.get(&path).await.ok()["operation"]["state"], "running");
    let done = ended(&mut owner, operation).await;
    assert_eq!(done["output"]["stdout"], "real\n");

    // A session's AI is spoken for by the machine the session is on. A
    // call that names the session and arrives from anywhere else does nothing.
    policy(&mut owner, &app, machine.node, "full").await;
    let (_dev, person, session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    owner
        .grant(machine.node, ("account", person.id), "exec", "allow")
        .await
        .ok();
    let marker = machine.dir().join("marker");
    let arguments = json!({
        "name": "server_exec",
        "arguments": { "node": "ops-1", "argv": ["sh", "-c", format!("echo x >> {}", marker.display())], "reason": "forged" },
    });
    pilottree_server::tools::take(
        &app.state,
        Uuid::new_v4(),
        Uuid::new_v4(),
        session,
        "tools/call".to_owned(),
        arguments,
    );
    tokio::time::sleep(StdDuration::from_secs(2)).await;
    assert!(!marker.exists());
    let listed = owner
        .get(&format!("/api/v1/operations?session={session}"))
        .await
        .ok();
    assert_eq!(listed["operations"], json!([]));
    // The same call from the session itself, through its machine, is done.
    screen
        .type_in(&format!(
            "mcp server_exec {{\"node\":\"ops-1\",\"argv\":[\"sh\",\"-c\",\"echo x >> {}\"],\"reason\":\"real\"}}\n",
            marker.display()
        ))
        .await;
    screen.shows("tool result: exit code 0").await;
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "x\n");
}

#[tokio::test]
async fn a_machine_that_wants_a_person_named_does_an_ais_change_only_with_one() {
    let app = TestApp::new().await;
    // As installed: an AI's change must carry a person's approval.
    let careful = OPEN.replace("ai = \"full\"", "ai = \"approval\"");
    let (url, mut owner, olivia, machine) = workshop(&app, &careful).await;
    policy(&mut owner, &app, machine.node, "full").await;
    let (_dev, person, _session, mut screen) =
        with_session(&app, &url, &mut owner, &olivia, &machine, "dev").await;
    owner
        .grant(machine.node, ("account", person.id), "exec", "allow")
        .await
        .ok();
    let call =
        "mcp server_exec {\"node\":\"ops-1\",\"argv\":[\"echo\",\"changed\"],\"reason\":\"x\"}\n";

    // The server's policy says "full" and sends it straight on. The
    // machine says no: nobody approved it.
    screen.type_in(call).await;
    screen
        .shows("lets an AI change something here only with a person's approval")
        .await;
    // Where a person does approve, their name is on the ticket, and the
    // machine does it.
    policy(&mut owner, &app, machine.node, "approval").await;
    screen.type_in(call).await;
    let waiting = waiting_for(&mut owner).await;
    owner
        .post(
            &format!("/api/v1/operations/{}/approve", id(&waiting["id"])),
            json!({}),
        )
        .await
        .ok();
    screen.shows("tool result: exit code 0").await;
}

// ───────────────────────── when deployments happen; nodes deployed together ─────────────────────────

fn rfc3339(at: time::OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

#[tokio::test]
async fn nothing_is_deployed_in_a_period_or_outside_the_hours_set_on_a_node_or_above_and_going_back_always_is()
 {
    let app = TestApp::new().await;
    let (_url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let web = deployable(&mut owner, &machine, "web", "true").await;
    let live = || {
        std::fs::read_to_string(machine.dir().join("web.live"))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    for version in ["v1", "v2"] {
        assert_eq!(
            deployed(&mut owner, web, Some(version)).await["deployments"][0]["state"],
            "succeeded"
        );
    }
    let start = format!("/api/v1/nodes/{web}/deployments");
    let on_machine = format!("/api/v1/nodes/{}/deploy/windows", machine.node);
    let on_web = format!("/api/v1/nodes/{web}/deploy/windows");
    let now = app.now();
    let period = |from: time::Duration, to: time::Duration, reason: &str| json!({ "kind": "freeze", "starts_at": rfc3339(now + from), "ends_at": rfc3339(now + to), "reason": reason });
    use time::Duration as D;

    // Only who says what an AI may do there says when deployments happen,
    // and only something that can be held to.
    let (mut dev, person) = app.join(&mut owner, "dev", &["member"]).await;
    owner.reauth(&olivia).await;
    owner
        .grant(
            machine.node,
            ("account", person.id),
            "deploy.script",
            "allow",
        )
        .await
        .ok();
    dev.reauth(&person).await;
    dev.post(&on_machine, period(D::hours(-1), D::days(2), "mine"))
        .await
        .refused(403, "no_grant_manage");
    for wrong in [
        period(D::days(2), D::days(1), "ends before it begins"),
        period(D::days(-3), D::days(-1), "over already"),
        json!({ "kind": "holiday" }),
        json!({ "kind": "hours", "days": [1], "from": "9", "to": "17:00" }),
        json!({ "kind": "hours", "days": [8], "from": "09:00", "to": "17:00" }),
        json!({ "kind": "hours", "days": [], "from": "09:00", "to": "17:00" }),
    ] {
        owner
            .post(&on_machine, wrong)
            .await
            .refused(400, "invalid_window");
    }
    assert_eq!(owner.get(&on_web).await.ok()["held"], Value::Null);

    // A period set on the machine holds for what is below it — for
    // whoever set it too.
    let before = app.events().await;
    let set = owner
        .post(&on_machine, period(D::hours(-1), D::days(2), "the sale"))
        .await
        .ok();
    assert_eq!(app.event_types_since(before).await, ["deploy.window_set"]);
    let seen = dev.get(&on_web).await.ok();
    assert_eq!(seen["windows"][0]["inherited"], true);
    assert_eq!(seen["windows"][0]["node_name"], "ops-1");
    assert_eq!(seen["windows"][0]["reason"], "the sale");
    assert_eq!(seen["held"]["held"], "frozen");
    assert_eq!(seen["can"]["change"], false);
    for client in [&mut owner, &mut dev] {
        let refused = client
            .post(
                &start,
                json!({ "version": "v3", "purpose": "during the sale" }),
            )
            .await;
        assert_eq!(refused.status.as_u16(), 409, "{}", refused.body);
        assert_eq!(refused.body["error"]["code"], "deployments_held");
        assert!(
            refused.body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("nothing is deployed on ops-1 and below until"),
            "{}",
            refused.body
        );
        assert!(
            refused.body["error"]["message"]
                .as_str()
                .unwrap()
                .ends_with(": the sale")
        );
        assert_eq!(refused.body["error"]["details"]["node_name"], "ops-1");
    }
    assert_eq!(live(), "v2");
    // Going back is what is done when something is wrong: never held back.
    assert_eq!(
        deployed(&mut dev, web, None).await["deployments"][0]["state"],
        "succeeded"
    );
    assert_eq!(live(), "v1");

    // Taken back by who may set it: deployments go through again.
    let lift = format!("/api/v1/deploy/windows/{}", id(&set["id"]));
    dev.delete(&lift).await.refused(403, "no_grant_manage");
    let before = app.events().await;
    owner.delete(&lift).await.ok();
    assert_eq!(
        app.event_types_since(before).await,
        ["deploy.window_lifted"]
    );
    owner.delete(&lift).await.refused(404, "not_found");
    assert_eq!(owner.get(&on_web).await.ok()["windows"], json!([]));
    assert_eq!(
        deployed(&mut dev, web, Some("v3")).await["deployments"][0]["state"],
        "succeeded"
    );

    // Hours: on days that are neither today nor yesterday, it is outside them.
    let today = now.weekday().number_from_monday();
    let other = (today + 2) % 7 + 1;
    let hours = |days: Vec<u8>, from: &str, to: &str| json!({ "kind": "hours", "days": days, "from": from, "to": to, "reason": "when someone is there" });
    let elsewhen = owner
        .post(&on_web, hours(vec![other], "00:00", "23:59"))
        .await
        .ok();
    let refused = owner.post(&start, json!({ "version": "v4" })).await;
    assert_eq!(
        refused.body["error"]["code"], "deployments_held",
        "{}",
        refused.body
    );
    assert_eq!(refused.body["error"]["details"]["held"], "outside_hours");
    assert_eq!(owner.get(&on_web).await.ok()["windows"][0]["from"], "00:00");
    // Within the hours of one of the node's own rows is within the node's.
    for (from, to) in [("00:00", "23:59"), ("23:00", "01:00")] {
        owner
            .post(&on_web, hours((1..=7).collect(), from, to))
            .await
            .ok();
    }
    assert_eq!(owner.get(&on_web).await.ok()["held"], Value::Null);
    // And what the machine says as well holds too: it only ever narrows.
    let narrower = owner
        .post(&on_machine, hours(vec![other], "00:00", "23:59"))
        .await
        .ok();
    let refused = owner.post(&start, json!({ "version": "v4" })).await;
    assert_eq!(
        refused.body["error"]["details"]["node_name"], "ops-1",
        "{}",
        refused.body
    );
    for window in [&elsewhen, &narrower] {
        owner
            .delete(&format!("/api/v1/deploy/windows/{}", id(&window["id"])))
            .await
            .ok();
    }
    assert_eq!(
        deployed(&mut owner, web, Some("v4")).await["deployments"][0]["state"],
        "succeeded"
    );
    assert_eq!(live(), "v4");
}

#[tokio::test]
async fn the_nodes_of_a_group_are_deployed_in_order_and_go_back_together_when_one_fails() {
    let app = TestApp::new().await;
    let (_url, mut owner, olivia, machine) = workshop(&app, OPEN).await;
    let api = deployable(&mut owner, &machine, "api", "true").await;
    let worker = deployable(&mut owner, &machine, "worker", "true").await;
    let site = deployable(&mut owner, &machine, "site", HEALTHY_UNLESS_BAD).await;
    let live = |name: &str| {
        std::fs::read_to_string(machine.dir().join(format!("{name}.live")))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let lives = || [live("api"), live("worker"), live("site")];
    let groups = format!("/api/v1/nodes/{}/deploy/groups", machine.node);
    owner.reauth(&olivia).await;

    // Kept on a node by whoever manages it, and made of nodes below it.
    let (mut dev, person) = app.join(&mut owner, "dev", &["member"]).await;
    dev.reauth(&person).await;
    let named = json!({ "name": "shop", "members": [api, worker, site] });
    dev.post(&groups, named.clone())
        .await
        .refused(403, "forbidden");
    let elsewhere = owner.node(app.root().await, "folder", "elsewhere").await;
    for wrong in [
        json!({ "name": "shop", "members": [api] }),
        json!({ "name": "shop", "members": [api, api] }),
        json!({ "name": "", "members": [api, worker] }),
        json!({ "name": "shop", "members": [api, elsewhere] }),
    ] {
        owner
            .post(&groups, wrong)
            .await
            .refused(400, "invalid_group");
    }
    let group = id(&owner.post(&groups, named).await.ok()["id"]);
    let deploy = format!("/api/v1/deploy/groups/{group}/deployments");
    let listed = owner.get(&groups).await.ok();
    assert_eq!(listed["groups"][0]["name"], "shop");
    let order: Vec<&str> = listed["groups"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member["name"].as_str().unwrap())
        .collect();
    assert_eq!(order, ["api", "worker", "site"]);
    // A member says which groups it is one of.
    assert_eq!(
        owner
            .get(&format!("/api/v1/nodes/{site}/deploy/groups"))
            .await
            .ok()["groups"][0]["kept_here"],
        false
    );

    /// The group's last deployment, once it is over.
    async fn run(client: &mut Client<'_>, groups: &str) -> Value {
        eventually(client, groups, |reply| {
            reply["groups"][0]["runs"][0]["state"]
                .as_str()
                .is_some_and(|state| state != "running")
        })
        .await["groups"][0]["runs"][0]
            .clone()
    }
    let steps = |run: &Value| -> Vec<String> {
        run["deployments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|one| {
                format!(
                    "{} {} {} {}",
                    one["node_name"].as_str().unwrap(),
                    one["kind"].as_str().unwrap(),
                    one["version"].as_str().unwrap(),
                    one["state"].as_str().unwrap()
                )
            })
            .collect()
    };

    // Someone not allowed to deploy one of them deploys none of them.
    owner
        .grant(api, ("account", person.id), "deploy.script", "allow")
        .await
        .ok();
    owner
        .grant(machine.node, ("account", person.id), "view", "allow")
        .await
        .ok();
    let refused = dev.post(&deploy, json!({ "version": "v1" })).await;
    assert_eq!(refused.status.as_u16(), 403, "{}", refused.body);
    assert!(
        refused.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not allowed on worker"),
        "{}",
        refused.body
    );
    assert_eq!(lives(), ["", "", ""]);

    // In order, each a deployment of its own node, by whoever started the group.
    let before = app.events().await;
    owner
        .post(
            &deploy,
            json!({ "version": "v1", "purpose": "the first release" }),
        )
        .await
        .ok();
    let first = run(&mut owner, &groups).await;
    assert_eq!(first["state"], "succeeded", "{first}");
    assert_eq!(
        steps(&first),
        [
            "api deploy v1 succeeded",
            "worker deploy v1 succeeded",
            "site deploy v1 succeeded"
        ]
    );
    assert_eq!(lives(), ["v1", "v1", "v1"]);
    let kinds: Vec<String> = app
        .event_types_since(before)
        .await
        .into_iter()
        .filter(|kind| kind.starts_with("deploy.group"))
        .collect();
    assert_eq!(kinds, ["deploy.group_started", "deploy.group_finished"]);
    let on_site = owner
        .get(&format!("/api/v1/nodes/{site}/deploy"))
        .await
        .ok();
    assert_eq!(on_site["deployments"][0]["by"], "olivia");
    assert!(
        on_site["deployments"][0]["purpose"]
            .as_str()
            .unwrap()
            .contains("with the group shop")
    );
    owner.post(&deploy, json!({ "version": "v2" })).await.ok();
    assert_eq!(run(&mut owner, &groups).await["state"], "succeeded");

    // The last of them fails its check: it goes back by its own commands,
    // and the two already live go back after it, last first.
    owner.post(&deploy, json!({ "version": "bad" })).await.ok();
    let failed = run(&mut owner, &groups).await;
    assert_eq!(failed["state"], "rolled_back", "{failed}");
    assert!(
        failed["detail"]
            .as_str()
            .unwrap()
            .starts_with("site: rolled_back"),
        "{failed}"
    );
    assert_eq!(
        steps(&failed),
        [
            "api deploy bad succeeded",
            "worker deploy bad succeeded",
            "site deploy bad rolled_back",
            "worker rollback v2 succeeded",
            "api rollback v2 succeeded",
        ]
    );
    assert_eq!(lives(), ["v2", "v2", "v2"]);

    // What would hold one of them back is said before any is touched.
    let now = app.now();
    owner
        .post(
            &format!("/api/v1/nodes/{site}/deploy/windows"),
            json!({ "kind": "freeze", "starts_at": rfc3339(now - time::Duration::hours(1)),
                    "ends_at": rfc3339(now + time::Duration::days(1)), "reason": "the site is being shown" }),
        )
        .await
        .ok();
    let log = std::fs::read_to_string(machine.dir().join("api.log")).unwrap();
    owner
        .post(&deploy, json!({ "version": "v3" }))
        .await
        .refused(409, "deployments_held");
    assert_eq!(
        std::fs::read_to_string(machine.dir().join("api.log")).unwrap(),
        log
    );
    assert_eq!(lives(), ["v2", "v2", "v2"]);

    // Removed by whoever manages where it is kept; what it did stays on each node.
    let one = format!("/api/v1/deploy/groups/{group}");
    dev.delete(&one).await.refused(403, "forbidden");
    owner.delete(&one).await.ok();
    assert_eq!(owner.get(&groups).await.ok()["groups"], json!([]));
    owner
        .post(&deploy, json!({ "version": "v3" }))
        .await
        .refused(404, "not_found");
}
