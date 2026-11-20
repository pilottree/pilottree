//! The same thing done to several nodes: first to one, then — once
//! whoever asked says to go on — to the rest, and to none after one that
//! failed. Against a real agent that really runs the programs.

use serde_json::{Value, json};
use uuid::Uuid;

use crate::agents::eventually;
use crate::harness::{Client, Person, TestApp};
use crate::id;
use crate::sessions::Machine;

const OPEN: &str = r#"capabilities = ["read", "write", "exec", "service.control"]
ai = "full"
programs = ["sh"]
max_seconds = 120"#;

/// A project, its owner, a machine that takes operations, and `count`
/// nodes below it for things to be done to.
async fn workshop<'a>(app: &'a TestApp, count: usize) -> (Client<'a>, Person, Machine, Vec<Uuid>) {
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let machine = Machine::with(app, &url, &mut owner, &olivia, "fleet", Some(OPEN)).await;
    let path = format!("/api/v1/nodes/{}/agent", machine.node);
    eventually(&mut owner, &path, |reply| {
        reply["agent"]["limits"]["exec"].is_object()
    })
    .await;
    let mut nodes = Vec::new();
    for n in 1..=count {
        nodes.push(
            owner
                .node(machine.node, "service", &format!("svc-{n}"))
                .await,
        );
    }
    (owner, olivia, machine, nodes)
}

/// A command that notes it ran, and fails where the note says `bad`.
fn noting(machine: &Machine, word: &str) -> Value {
    let log = machine.dir().join("done.log");
    json!({ "kind": "exec", "argv": ["sh", "-c", format!("echo {word} >> {}; test {word} != bad", log.display())],
            "purpose": "the same everywhere" })
}

fn noted(machine: &Machine) -> usize {
    std::fs::read_to_string(machine.dir().join("done.log"))
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

async fn in_state(client: &mut Client<'_>, batch: Uuid, state: &str) -> Value {
    eventually(client, &format!("/api/v1/batches/{batch}"), |reply| {
        reply["batch"]["state"] == state
    })
    .await["batch"]
        .clone()
}

fn states(batch: &Value) -> Vec<&str> {
    batch["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member["state"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn the_first_node_is_done_alone_and_the_rest_only_when_whoever_asked_says_so() {
    let app = TestApp::new().await;
    let (mut owner, _olivia, machine, nodes) = workshop(&app, 5).await;
    let before = app.events().await;
    let begun = owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "step_size": 2, "request": noting(&machine, "ok") }),
        )
        .await
        .ok();
    let batch = id(&begun["batch"]["id"]);
    assert_eq!(begun["batch"]["members"].as_array().unwrap().len(), 5);

    // The first is done; nothing else is, however long one waits.
    let waiting = in_state(&mut owner, batch, "confirm").await;
    assert_eq!(
        states(&waiting),
        ["done", "pending", "pending", "pending", "pending"]
    );
    assert_eq!(waiting["can"], json!({ "confirm": true, "cancel": true }));
    assert_eq!(waiting["members"][0]["operation"]["state"], "done");
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    assert_eq!(noted(&machine), 1);
    // Whoever asked is told that it waits for them.
    let told = owner.get("/api/v1/me/notifications").await.ok();
    assert!(told.to_string().contains("batch.waiting"), "{told}");

    // Nobody else says to go on, and nobody else is shown it.
    let (mut mia, _) = app.join(&mut owner, "mia", &["member"]).await;
    let path = format!("/api/v1/batches/{batch}");
    mia.get(&path).await.refused(404, "not_found");
    mia.post(&format!("{path}/confirm"), json!({}))
        .await
        .refused(403, "forbidden");
    assert_eq!(mia.get("/api/v1/batches").await.ok()["batches"], json!([]));

    // Gone on with: the rest, two at a time, each an operation of its own
    // on its own node, asked for by whoever started the batch.
    owner.post(&format!("{path}/confirm"), json!({})).await.ok();
    let done = in_state(&mut owner, batch, "done").await;
    assert_eq!(states(&done), ["done"; 5]);
    assert_eq!(noted(&machine), 5);
    for (member, node) in done["members"].as_array().unwrap().iter().zip(&nodes) {
        let operation = owner
            .get(&format!(
                "/api/v1/operations/{}",
                id(&member["operation"]["id"])
            ))
            .await
            .ok()["operation"]
            .clone();
        assert_eq!(operation["node_id"], json!(node));
        assert_eq!(operation["by"]["name"], "olivia");
        assert_eq!(operation["purpose"], "the same everywhere");
    }
    owner
        .post(&format!("{path}/confirm"), json!({}))
        .await
        .refused(409, "not_waiting");
    owner
        .post(&format!("{path}/cancel"), json!({}))
        .await
        .refused(409, "not_open");
    let kinds: Vec<String> = app
        .event_types_since(before)
        .await
        .into_iter()
        .filter(|kind| kind.starts_with("batch."))
        .collect();
    assert_eq!(
        kinds,
        [
            "batch.started",
            "batch.waiting",
            "batch.confirmed",
            "batch.finished"
        ]
    );
    assert_eq!(
        owner.get("/api/v1/batches").await.ok()["batches"][0]["state"],
        "done"
    );
}

#[tokio::test]
async fn nothing_is_done_after_a_node_that_failed() {
    let app = TestApp::new().await;
    let (mut owner, _olivia, machine, nodes) = workshop(&app, 4).await;

    // The first fails: the batch is over, and nobody is asked to go on.
    let begun = owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "request": noting(&machine, "bad") }),
        )
        .await
        .ok();
    let failed = in_state(&mut owner, id(&begun["batch"]["id"]), "failed").await;
    assert_eq!(states(&failed), ["failed", "skipped", "skipped", "skipped"]);
    assert!(
        failed["detail"]
            .as_str()
            .unwrap()
            .contains("svc-1: it ended with status 1"),
        "{failed}"
    );
    assert_eq!(failed["can"], json!({ "confirm": false, "cancel": false }));
    assert_eq!(noted(&machine), 1);

    // One of the rest fails: those after it are not done. (The command
    // fails on the node whose turn is third.)
    let third = machine.dir().join("turns");
    let counting = json!({ "kind": "exec", "purpose": "counted", "argv": ["sh", "-c",
        format!("echo x >> {0}; test \"$(wc -l < {0})\" != 3", third.display())] });
    let begun = owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "request": counting }),
        )
        .await
        .ok();
    let batch = id(&begun["batch"]["id"]);
    in_state(&mut owner, batch, "confirm").await;
    owner
        .post(&format!("/api/v1/batches/{batch}/confirm"), json!({}))
        .await
        .ok();
    let failed = in_state(&mut owner, batch, "failed").await;
    assert_eq!(states(&failed), ["done", "done", "failed", "skipped"]);
    assert_eq!(std::fs::read_to_string(&third).unwrap().lines().count(), 3);

    // Stopped by whoever started it while it waits: the rest is not done.
    let begun = owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "request": noting(&machine, "ok") }),
        )
        .await
        .ok();
    let batch = id(&begun["batch"]["id"]);
    in_state(&mut owner, batch, "confirm").await;
    let stopped = owner
        .post(&format!("/api/v1/batches/{batch}/cancel"), json!({}))
        .await
        .ok();
    assert_eq!(stopped["batch"]["state"], "cancelled");
    assert_eq!(
        states(&stopped["batch"]),
        ["done", "skipped", "skipped", "skipped"]
    );
    owner
        .post(&format!("/api/v1/batches/{batch}/confirm"), json!({}))
        .await
        .refused(409, "not_waiting");
}

#[tokio::test]
async fn a_batch_is_checked_whole_before_anything_is_done_and_each_turn_is_decided_for_its_node() {
    let app = TestApp::new().await;
    let (mut owner, _olivia, machine, nodes) = workshop(&app, 3).await;
    let request = noting(&machine, "ok");

    // Two different nodes at least, each once, and each one the caller sees.
    for wrong in [json!([nodes[0]]), json!([nodes[0], nodes[0]]), json!([])] {
        owner
            .post(
                "/api/v1/batches",
                json!({ "nodes": wrong, "request": request }),
            )
            .await
            .refused(400, "invalid_batch");
    }
    owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": [nodes[0], Uuid::new_v4()], "request": request }),
        )
        .await
        .refused(404, "not_found");
    owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "step_size": 0, "request": request }),
        )
        .await
        .refused(400, "invalid_batch");
    // A request that makes no sense on one of them: said before any is touched.
    let restart = json!({ "kind": "service", "verb": "restart", "purpose": "x" });
    owner
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "request": restart }),
        )
        .await
        .refused(409, "no_service");

    // Someone refused on one of the nodes is refused the whole batch,
    // told which, and nothing is done on the others.
    let (mut mia, mia_account) = app.join(&mut owner, "mia", &["member"]).await;
    for node in &nodes[..2] {
        owner
            .grant(*node, ("account", mia_account.id), "exec", "allow")
            .await
            .ok();
    }
    owner
        .grant(machine.node, ("account", mia_account.id), "view", "allow")
        .await
        .ok();
    let refused = mia
        .post(
            "/api/v1/batches",
            json!({ "nodes": nodes, "request": request }),
        )
        .await;
    assert_eq!(refused.status.as_u16(), 403);
    assert_eq!(refused.body["error"]["details"]["nodes"], json!(["svc-3"]));
    assert_eq!(noted(&machine), 0);
    // A node she may not see is not named back to her, in a refusal or
    // otherwise: it is as if it were not there.
    let hidden = owner.node(machine.node, "service", "svc-hidden").await;
    owner
        .grant(hidden, ("account", mia_account.id), "view", "deny")
        .await
        .ok();
    let unseen = mia
        .post(
            "/api/v1/batches",
            json!({ "nodes": [nodes[0], hidden], "request": request }),
        )
        .await;
    unseen.refused(404, "not_found");
    assert_eq!(noted(&machine), 0);

    // Where one node has her wait for an approval, the batch waits there
    // with it: the turn is an operation like any other.
    owner
        .grant(nodes[2], ("account", mia_account.id), "exec", "approval")
        .await
        .ok();
    let begun = mia
        .post(
            "/api/v1/batches",
            json!({ "nodes": [nodes[0], nodes[2]], "request": request }),
        )
        .await
        .ok();
    let batch = id(&begun["batch"]["id"]);
    in_state(&mut mia, batch, "confirm").await;
    mia.post(&format!("/api/v1/batches/{batch}/confirm"), json!({}))
        .await
        .ok();
    let waiting = eventually(&mut owner, "/api/v1/approvals", |reply| {
        reply["waiting"]
            .as_array()
            .is_some_and(|waiting| !waiting.is_empty())
    })
    .await["waiting"][0]
        .clone();
    assert_eq!(waiting["by"]["name"], "mia");
    assert_eq!(waiting["node_id"], json!(nodes[2]));
    assert_eq!(
        mia.get(&format!("/api/v1/batches/{batch}")).await.ok()["batch"]["state"],
        "running"
    );
    assert_eq!(noted(&machine), 1);
    // Denied: that node's turn failed, and so the batch.
    owner
        .post(
            &format!("/api/v1/operations/{}/deny", id(&waiting["id"])),
            json!({ "note": "not today" }),
        )
        .await
        .ok();
    let failed = in_state(&mut mia, batch, "failed").await;
    assert_eq!(states(&failed), ["done", "failed"]);
    assert!(
        failed["detail"].as_str().unwrap().contains("svc-3: denied"),
        "{failed}"
    );
    assert_eq!(noted(&machine), 1);
}
