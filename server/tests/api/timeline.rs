//! The timeline, from a real agent recording real turns to the console's
//! API: who sees that a turn happened and who reads what was said in it,
//! undoing one, removing something from a record, deliveries from
//! submitting to the merge on the main branch, what a session serves, and
//! work items.

use std::path::{Path, PathBuf};
use std::process::Command as Process;

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use pilottree_proto::turn::{Step, TurnRecord};
use serde_json::{Value, json};
use time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

use crate::agents::eventually;
use crate::harness::{Client, PREVIEW_ORIGIN, Person, SESSION_COOKIE, TestApp};
use crate::id;
use crate::sessions::{Machine, Screen, developer, in_state, start_session, terminal};

pub(crate) fn sh(dir: &Path, script: &str) -> String {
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

/// A project with a repository whose code comes from a real place, a
/// machine, and its owner.
pub(crate) struct Shop<'a> {
    pub(crate) url: String,
    pub(crate) owner: Client<'a>,
    pub(crate) olivia: Person,
    pub(crate) repository: Uuid,
    pub(crate) machine: Machine,
    pub(crate) origin: PathBuf,
}

pub(crate) async fn shop(app: &TestApp) -> Shop<'_> {
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let repository = owner.node(root, "repository", "app").await;
    let machine = Machine::new(app, &url, &mut owner, &olivia, "dev-1").await;
    sh(
        machine.dir(),
        "git init -q --bare -b main origin.git && git clone -q origin.git seed 2>/dev/null && cd seed \
         && echo hello > README.md && git add README.md \
         && git -c user.name=t -c user.email=t@example.invalid commit -q -m first && git push -q origin HEAD:main",
    );
    let origin = machine.dir().join("origin.git");
    let setup = json!({ "repository_url": format!("file://{}", origin.display()) });
    owner
        .put(&format!("/api/v1/nodes/{repository}/session-setup"), setup)
        .await
        .ok();
    // The AI in a session does what it is told without asking each time:
    // these tests are about what is recorded of it, not about the asking.
    owner.reauth(&olivia).await;
    owner
        .put(
            &format!("/api/v1/nodes/{root}/ai-policy"),
            json!({ "policy": "full" }),
        )
        .await
        .ok();
    Shop {
        url,
        owner,
        olivia,
        repository,
        machine,
        origin,
    }
}

/// A developer's session on the repository, with a terminal that has
/// shown the runtime is there.
pub(crate) async fn working<'a>(
    app: &'a TestApp,
    shop: &mut Shop<'_>,
    name: &str,
) -> (Client<'a>, Person, Uuid, Screen) {
    let (mut dev, person) = developer(
        app,
        &mut shop.owner,
        &shop.olivia,
        name,
        shop.repository,
        &shop.machine,
    )
    .await;
    let session = start_session(&mut dev, shop.repository, &shop.machine, "the work", "fake").await;
    let session = id(&session["id"]);
    in_state(&mut dev, session, "idle").await;
    let mut screen = terminal(&shop.url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;
    (dev, person, session, screen)
}

/// The session's turns once there are `count`, oldest first.
pub(crate) async fn turns(client: &mut Client<'_>, session: Uuid, count: usize) -> Vec<Value> {
    let path = format!("/api/v1/timeline?session={session}");
    let reply = eventually(client, &path, |reply| {
        reply["items"]
            .as_array()
            .is_some_and(|items| items.len() >= count)
    })
    .await;
    let mut items = reply["items"].as_array().unwrap().clone();
    items.reverse();
    items
}

async fn turn(client: &mut Client<'_>, turn: &Value) -> Value {
    client
        .get(&format!("/api/v1/turns/{}", id(&turn["id"])))
        .await
        .ok()
}

/// Someone with an account and nothing else: no role, no grant.
async fn outsider<'a>(
    app: &'a TestApp,
    owner: &mut Client<'_>,
    name: &str,
) -> (Client<'a>, Person) {
    app.join(owner, name, &[]).await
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
    pilottree_server::sessions::policies(&app.state)
        .await
        .unwrap();
}

#[tokio::test]
async fn what_an_ai_is_about_to_do_is_kept_before_it_does_it() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, _dee, session, mut screen) = working(&app, &mut shop, "dee").await;
    let said = |step: &Value| {
        (
            step["target"].as_str().unwrap().to_owned(),
            step["asked"].as_str().unwrap().to_owned(),
            step["unfinished"].as_bool().unwrap(),
            step["ok"].as_bool(),
        )
    };
    let step = |target: &str, asked: &str, unfinished: bool, ok: Option<bool>| {
        (target.to_owned(), asked.to_owned(), unfinished, ok)
    };

    // One command says how it went. The next is allowed, begins, and is
    // never heard of again — as one that ended its own runtime would be.
    screen
        .type_in("run echo built && vanish pkill -f the-runtime\n")
        .await;
    let first = turns(&mut dev, session, 1).await[0].clone();
    assert_eq!(first["risk"], json!(["unreported"]));
    let whole = turn(&mut dev, &first).await;
    let steps = whole["step_list"].as_array().unwrap();
    assert_eq!(steps.len(), 2, "{steps:?}");
    assert_eq!(
        said(&steps[0]),
        step("echo built", "allow", false, Some(true))
    );
    assert_eq!(steps[0]["output"], "built\n");
    assert_eq!(
        said(&steps[1]),
        step("pkill -f the-runtime", "allow", true, None)
    );
    assert_eq!(steps[1]["output"], "");

    // Where an AI runs nothing: what it tried is in the record as refused,
    // and a test that was refused is not a test that failed.
    policy(&mut shop.owner, &app, shop.machine.node, "read").await;
    screen.type_in("run make test\n").await;
    screen.shows("DENIED: PilotTree").await;
    let second = turns(&mut dev, session, 2).await[1].clone();
    assert_eq!(second["risk"], json!([]));
    assert_eq!(second["verified"], "none");
    let whole = turn(&mut dev, &second).await;
    let steps = whole["step_list"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(said(&steps[0]), step("make test", "deny", true, None));

    // Where its person is asked, and says no: asked, and no more.
    policy(&mut shop.owner, &app, shop.machine.node, "approval").await;
    screen.type_in("run make test\n").await;
    screen.shows("ASK: PilotTree").await;
    screen.type_in("n\n").await;
    screen.shows("did not use Bash").await;
    let third = turns(&mut dev, session, 3).await[2].clone();
    assert_eq!(
        (third["risk"].clone(), third["verified"].clone()),
        (json!([]), json!("none"))
    );
    let whole = turn(&mut dev, &third).await;
    let steps = whole["step_list"].as_array().unwrap();
    assert_eq!(said(&steps[0]), step("make test", "ask", true, None));

    // And says yes: the same step, done, and it counts.
    let passing = "make() { echo all passed; }; make test";
    screen.type_in(&format!("run {passing}\n")).await;
    screen.shows("ASK: PilotTree").await;
    screen.type_in("y\n").await;
    screen.shows("you allowed it").await;
    let fourth = turns(&mut dev, session, 4).await[3].clone();
    assert_eq!(fourth["verified"], "passed");
    let whole = turn(&mut dev, &fourth).await;
    let steps = whole["step_list"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(said(&steps[0]), step(passing, "ask", false, Some(true)));
}

#[tokio::test]
async fn a_turn_is_kept_with_what_it_touched_and_read_only_by_those_who_may() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, dee, session, mut screen) = working(&app, &mut shop, "dee").await;
    let before = app.events().await;

    screen
        .type_in(
            "write db/migrations/0001_init.sql create table a && run make() { echo all tests passed; }; make test \
             && describe feature Add the first table\n",
        )
        .await;
    let listed = turns(&mut dev, session, 1).await;
    let first = &listed[0];
    assert_eq!(first["kind"], "turn");
    assert_eq!(first["title"], "Add the first table");
    assert_eq!(first["category"], "feature");
    assert_eq!(first["outcome"], "done");
    assert_eq!(first["number"], 1);
    assert_eq!(first["owner"]["name"], "dee");
    assert_eq!(first["session"]["name"], "the work");
    assert_eq!(first["node"]["id"], json!(shop.repository));
    assert_eq!(
        (first["files"].as_i64(), first["added"].as_i64()),
        (Some(1), Some(1))
    );
    // By the rules, from what was done: a migration, and a test that passed.
    assert_eq!(first["risk"], json!(["schema"]));
    assert_eq!(first["verified"], "passed");
    assert_eq!(first["mine"], true);
    assert_eq!(first["can_read"], true);
    assert!(
        first["prompt"]
            .as_str()
            .unwrap()
            .starts_with("write db/migrations")
    );

    // Its owner reads all of it.
    let whole = turn(&mut dev, first).await;
    let steps = whole["step_list"].as_array().unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(
        (steps[0]["kind"].as_str(), steps[0]["target"].as_str()),
        (Some("edit"), Some("db/migrations/0001_init.sql"))
    );
    assert_eq!(steps[1]["verifies"], "test");
    assert_eq!(steps[1]["output"], "all tests passed\n");
    assert!(whole["patch"].as_str().unwrap().contains("+create table a"));
    assert_eq!(whole["file_list"][0]["path"], "db/migrations/0001_init.sql");
    assert_eq!(whole["file_list"][0]["status"], "added");
    assert_eq!(
        whole["verification"],
        json!([{ "step": 1, "kind": "test", "ok": true, "command": steps[1]["target"] }])
    );
    assert_eq!(whole["can"]["revert"], true);
    assert_eq!(whole["can"]["redact"], false);
    assert_eq!(whole["commit"].as_str().unwrap().len(), 40);
    // An API token narrows what its account reads, the owner's own too:
    // one for seeing the tree shows that the turn happened, not what was
    // said in it.
    dev.reauth(&dee).await;
    let made = dev
        .post(
            "/api/v1/me/tokens",
            json!({ "name": "looks", "capabilities": ["view"], "expires_in_days": 1 }),
        )
        .await
        .ok();
    let mut looks = Client {
        app: &app,
        cookie: None,
        bearer: Some(made["token"].as_str().unwrap().to_owned()),
        origin: None,
        ip: None,
    };
    let outline = turns(&mut looks, session, 1).await;
    assert_eq!(outline[0]["title"], "Add the first table");
    assert_eq!(outline[0]["can_read"], false);
    assert_eq!(outline[0]["prompt"], Value::Null);
    assert!(turn(&mut looks, &outline[0]).await.get("patch").is_none());
    let made = dev
        .post(
            "/api/v1/me/tokens",
            json!({ "name": "reads", "capabilities": ["view", "transcript.read"], "expires_in_days": 1 }),
        )
        .await
        .ok();
    let mut reads = Client {
        app: &app,
        cookie: None,
        bearer: Some(made["token"].as_str().unwrap().to_owned()),
        origin: None,
        ip: None,
    };
    assert_eq!(turns(&mut reads, session, 1).await[0]["can_read"], true);

    // A member reads conversations unless a node says otherwise (SPEC §5).
    let (mut mia, _) = app.join(&mut shop.owner, "mia", &["member"]).await;
    let seen = turns(&mut mia, session, 1).await;
    assert_eq!(seen[0]["can_read"], true);
    assert_eq!(seen[0]["mine"], false);
    assert!(turn(&mut mia, &seen[0]).await["patch"].is_string());

    // Someone who sees the node and was not given its conversations: that
    // it happened, what it was for and what it touched — not what was said.
    let (mut vic, victor) = outsider(&app, &mut shop.owner, "vic").await;
    assert_eq!(
        vic.get(&format!("/api/v1/timeline?session={session}"))
            .await
            .ok()["items"],
        json!([])
    );
    vic.get(&format!("/api/v1/turns/{}", id(&first["id"])))
        .await
        .refused(404, "not_found");
    shop.owner.reauth(&shop.olivia).await;
    shop.owner
        .grant(shop.repository, ("account", victor.id), "view", "allow")
        .await
        .ok();
    let seen = turns(&mut vic, session, 1).await;
    assert_eq!(seen[0]["title"], "Add the first table");
    assert_eq!(seen[0]["risk"], json!(["schema"]));
    assert_eq!(seen[0]["can_read"], false);
    assert_eq!(seen[0]["prompt"], Value::Null);
    let outline = turn(&mut vic, &seen[0]).await;
    for hidden in ["prompt", "said", "patch", "step_list"] {
        assert!(
            outline.get(hidden).is_none_or(Value::is_null),
            "{hidden}: {outline}"
        );
    }
    assert_eq!(
        outline["file_list"][0]["path"],
        "db/migrations/0001_init.sql"
    );
    assert_eq!(outline["verification"][0]["ok"], true);
    assert_eq!(outline["verification"][0]["command"], Value::Null);
    assert_eq!(outline["can"]["revert"], false);
    // The search of commands is a reading.
    assert_eq!(
        vic.get("/api/v1/turns/steps?q=make%20test").await.ok()["steps"],
        json!([])
    );

    // What the record says happened is in the event log; what was said is not.
    let kinds = app.event_types_since(before).await;
    assert!(kinds.contains(&"turn.recorded".to_owned()), "{kinds:?}");
    let payload: sqlx::types::Json<Value> = sqlx::query_scalar(
        "SELECT payload FROM event WHERE type = 'turn.recorded' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(payload.0["title"], "Add the first table");
    assert_eq!(payload.0["by"], "dee");
    assert!(!payload.0.to_string().contains("write db/migrations"));

    // A turn that fails what it ran, and one that verifies nothing.
    screen
        .type_in("write src/app.txt x && run make() { echo 2 failed; return 2; }; make test\n")
        .await;
    screen.type_in("write notes.txt remember\n").await;
    let listed = turns(&mut dev, session, 3).await;
    assert_eq!(listed[1]["verified"], "failed");
    assert_eq!(listed[1]["risk"], json!([]));
    assert_eq!(listed[2]["verified"], "none");
    let failed = dev
        .get(&format!(
            "/api/v1/timeline?session={session}&verified=failed,none"
        ))
        .await
        .ok();
    assert_eq!(failed["items"].as_array().unwrap().len(), 2);
    // And only what changed something: a question asked changes nothing.
    screen.type_in("what does this do\n").await;
    turns(&mut dev, session, 4).await;
    let changed = dev
        .get(&format!("/api/v1/timeline?session={session}&changed=true"))
        .await
        .ok();
    assert_eq!(changed["items"].as_array().unwrap().len(), 3);
    let risky = dev.get("/api/v1/timeline?risk=schema").await.ok();
    assert_eq!(risky["items"].as_array().unwrap().len(), 1);
    // Who ran this, and what it printed.
    let found = dev.get("/api/v1/turns/steps?q=2%20failed").await.ok();
    let found = found["steps"].as_array().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["line"], "2 failed");
    assert_eq!(found[0]["exit_code"], 2);
    assert_eq!(found[0]["owner"]["name"], "dee");
    assert_eq!(found[0]["turn"], listed[1]["id"]);
    // Which turns changed this file.
    let history = dev
        .get("/api/v1/turns/files?path=db/migrations/0001_init.sql")
        .await
        .ok();
    assert_eq!(history["changes"].as_array().unwrap().len(), 1);
    assert_eq!(history["changes"][0]["title"], "Add the first table");
    let below = dev.get("/api/v1/turns/files?path=db/").await.ok();
    assert_eq!(
        below["changes"][0]["file"]["path"],
        "db/migrations/0001_init.sql"
    );
    assert_eq!(
        dev.get("/api/v1/turns/files?path=db").await.ok()["changes"],
        json!([])
    );

    // A machine speaks only of its own sessions, and a turn is kept once.
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM turn")
            .fetch_one(&app.pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 4);
    let forged = TurnRecord {
        id: Uuid::new_v4(),
        session,
        outcome: "done".to_owned(),
        title: "Forged".to_owned(),
        steps: vec![Step::default()],
        ..TurnRecord::default()
    };
    let other = Uuid::new_v4();
    pilottree_server::timeline::recorded(&app.state, other, forged.clone())
        .await
        .unwrap();
    assert_eq!(count().await, 4);
    let again = TurnRecord {
        id: id(&first["id"]),
        ..forged
    };
    pilottree_server::timeline::recorded(&app.state, shop.machine.agent, again)
        .await
        .unwrap();
    assert_eq!(count().await, 4);
    assert_eq!(turn(&mut dev, first).await["title"], "Add the first table");
    let _ = dee;
}

#[tokio::test]
async fn one_turn_is_undone_by_its_sessions_owner_and_nobody_else() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, _, session, mut screen) = working(&app, &mut shop, "dee").await;
    screen
        .type_in("write one.txt first && describe feature Add one\n")
        .await;
    screen.type_in("write two.txt second\n").await;
    screen.type_in("nothing to change here\n").await;
    let listed = turns(&mut dev, session, 3).await;
    let (one, two, idle) = (&listed[0], &listed[1], &listed[2]);
    let revert = |turn: &Value| format!("/api/v1/turns/{}/revert", id(&turn["id"]));

    // Not the project's owner, whatever they hold; not with a token.
    shop.owner
        .post(&revert(one), json!({}))
        .await
        .refused(403, "not_session_owner");
    let (mut mia, _) = app.join(&mut shop.owner, "mia", &["member"]).await;
    mia.post(&revert(one), json!({}))
        .await
        .refused(403, "not_session_owner");
    // A turn that changed nothing has nothing to undo.
    dev.post(&revert(idle), json!({}))
        .await
        .refused(409, "nothing_to_undo");

    let before = app.events().await;
    dev.post(&revert(one), json!({})).await.ok();
    let path = format!("/api/v1/turns/{}", id(&one["id"]));
    let undone = eventually(&mut dev, &path, |reply| reply["reverted"] == true).await;
    assert_eq!(undone["reverted_by"], "dee");
    assert_eq!(undone["revert_commit"].as_str().unwrap().len(), 40);
    assert_eq!(undone["undoing"]["pending"], false);
    assert_eq!(undone["undoing"]["error"], "");
    assert_eq!(undone["can"]["revert"], false);
    let dir = shop.machine.workdir(session);
    assert!(!dir.join("one.txt").exists());
    assert!(dir.join("two.txt").exists());
    assert_eq!(
        sh(&dir, "git log -1 --format=%s").trim(),
        "Undo turn 1: Add one"
    );
    let kinds = app.event_types_since(before).await;
    assert!(
        kinds.contains(&"turn.revert_requested".to_owned()),
        "{kinds:?}"
    );
    assert!(kinds.contains(&"turn.reverted".to_owned()), "{kinds:?}");
    dev.post(&revert(one), json!({}))
        .await
        .refused(409, "already_undone");
    // Those undone are a list of their own.
    let undone = dev
        .get(&format!(
            "/api/v1/timeline?session={session}&state=reverted"
        ))
        .await
        .ok();
    assert_eq!(undone["items"].as_array().unwrap().len(), 1);

    // Where it cannot be undone, the reason is said and nothing changes.
    std::fs::write(dir.join("unsaved.txt"), "in no commit\n").unwrap();
    dev.post(&revert(two), json!({})).await.ok();
    let path = format!("/api/v1/turns/{}", id(&two["id"]));
    let refused = eventually(&mut dev, &path, |reply| {
        reply["undoing"]["pending"] == false
    })
    .await;
    assert_eq!(refused["reverted"], false);
    assert!(
        refused["undoing"]["error"]
            .as_str()
            .unwrap()
            .contains("in no commit")
    );
    assert!(dir.join("two.txt").exists());
    assert_eq!(refused["can"]["revert"], true);

    // The machine is away: said at once.
    shop.machine.halt();
    let agent = format!("/api/v1/nodes/{}/agent", shop.machine.node);
    eventually(&mut shop.owner, &agent, |reply| {
        reply["agent"]["status"] != "online"
    })
    .await;
    dev.post(&revert(two), json!({}))
        .await
        .refused(409, "machine_away");
}

#[tokio::test]
async fn what_should_not_be_in_a_record_is_removed_for_everyone() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, dee, session, mut screen) = working(&app, &mut shop, "dee").await;
    let pasted = "hunter2-pasted-by-mistake";
    let key = format!("AKIA{}", "QWERTYUIOPASDFGH");
    screen
        .type_in(&format!(
            "run echo the password is {pasted} && write conf.txt password={pasted} {key}\n"
        ))
        .await;
    let listed = turns(&mut dev, session, 1).await;
    // What has the shape of a credential is pointed out to those who read it.
    assert_eq!(listed[0]["suspected"], json!(["access_key"]));
    let path = format!("/api/v1/turns/{}", id(&listed[0]["id"]));
    let redact = format!("{path}/redact");
    let body = json!({ "text": pasted });

    // Not its owner: what is removed is gone for everyone.
    dev.reauth(&dee).await;
    dev.post(&redact, body.clone())
        .await
        .refused(403, "forbidden");
    shop.owner.reauth(&shop.olivia).await;
    shop.owner
        .grant(
            shop.repository,
            ("account", shop.olivia.id),
            "transcript.manage",
            "allow",
        )
        .await
        .ok();
    shop.owner
        .post(&redact, json!({ "text": "abc" }))
        .await
        .refused(400, "invalid_text");
    shop.owner
        .post(&redact, json!({ "text": "not in the record at all" }))
        .await
        .refused(404, "not_found");
    let before = app.events().await;
    let removed = shop.owner.post(&redact, body).await.ok();
    // The instruction (twice), what the runtime said, the command, what it
    // printed, and the file.
    assert!(removed["removed"].as_i64().unwrap() >= 5, "{removed}");
    let after = dev.get(&path).await.ok();
    assert!(!after.to_string().contains(pasted), "{after}");
    assert!(after["prompt"].as_str().unwrap().contains("[redacted]"));
    assert!(
        after["patch"]
            .as_str()
            .unwrap()
            .contains("password=[redacted]")
    );
    assert_eq!(after["redacted"], true);
    assert_eq!(app.event_types_since(before).await, ["turn.redacted"]);
    let payload: sqlx::types::Json<Value> =
        sqlx::query_scalar("SELECT payload FROM event WHERE type = 'turn.redacted'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(!payload.0.to_string().contains(pasted));
    assert_eq!(payload.0["occurrences"], removed["removed"]);
    // It is not found by looking for it either.
    let found = dev
        .get(&format!("/api/v1/turns/steps?q={pasted}"))
        .await
        .ok();
    assert_eq!(found["steps"], json!([]));
    let stored: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM turn WHERE prompt LIKE $1 OR said LIKE $1 OR patch LIKE $1)
              + (SELECT count(*) FROM turn_step WHERE target LIKE $1 OR output LIKE $1)",
    )
    .bind(format!("%{pasted}%"))
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn a_nodes_history_is_its_turns_and_what_else_was_done_to_it() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let root = app.root().await;
    // A service on the machine, built from the repository.
    let service = shop.owner.node(shop.machine.node, "service", "web").await;
    let elsewhere = shop.owner.node(root, "folder", "elsewhere").await;
    shop.owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": shop.repository, "to_node": service, "type": "build_deploy" }),
        )
        .await
        .ok();
    let (mut dev, _, session, mut screen) = working(&app, &mut shop, "dee").await;
    screen.type_in("write a.txt one\n").await;
    turns(&mut dev, session, 1).await;
    // Something done to the repository that changed no code.
    shop.owner.reauth(&shop.olivia).await;
    shop.owner
        .put(
            &format!("/api/v1/nodes/{}/ai-policy", shop.repository),
            json!({ "policy": "approval" }),
        )
        .await
        .ok();

    let kinds = |reply: &Value| -> Vec<String> {
        reply["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                item["type"]
                    .as_str()
                    .map_or_else(|| "turn".to_owned(), str::to_owned)
            })
            .collect()
    };
    // Whoever reads the node's history sees both, newest first.
    let history = shop
        .owner
        .get(&format!("/api/v1/timeline?node={}", shop.repository))
        .await
        .ok();
    let seen = kinds(&history);
    assert!(seen.contains(&"turn".to_owned()), "{seen:?}");
    assert_eq!(seen[0], "ai_policy.changed", "{seen:?}");
    // A member sees the turn; a change to who may do what is for those
    // who read the history.
    let history = dev
        .get(&format!("/api/v1/timeline?node={}", shop.repository))
        .await
        .ok();
    assert_eq!(kinds(&history), ["turn"]);
    // Turns alone, and what happened elsewhere.
    let only = shop
        .owner
        .get(&format!(
            "/api/v1/timeline?node={}&only=turns",
            shop.repository
        ))
        .await
        .ok();
    assert_eq!(kinds(&only), ["turn"]);
    let none = shop
        .owner
        .get(&format!("/api/v1/timeline?node={elsewhere}"))
        .await
        .ok();
    assert_eq!(kinds(&none), ["node.created"]);

    // Looking back from the service: nothing happened on it — but
    // something did on what it is built from, and on the machine under it.
    let alone = shop
        .owner
        .get(&format!("/api/v1/timeline?node={service}&only=turns"))
        .await
        .ok();
    assert_eq!(alone["items"], json!([]));
    let related = shop
        .owner
        .get(&format!(
            "/api/v1/timeline?node={service}&related=true&order=risk"
        ))
        .await
        .ok();
    let seen = kinds(&related);
    assert!(seen.contains(&"turn".to_owned()), "{seen:?}");
    assert!(seen.contains(&"ai_policy.changed".to_owned()), "{seen:?}");
    // Before it happened, there was nothing.
    let earlier = (app.now() - Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let before = shop
        .owner
        .get(&format!(
            "/api/v1/timeline?node={service}&related=true&before={}",
            earlier.replace('+', "%2B")
        ))
        .await
        .ok();
    assert_eq!(before["items"], json!([]));
    // A node the caller does not see is not asked about.
    let (mut vic, _) = outsider(&app, &mut shop.owner, "vic").await;
    vic.get(&format!("/api/v1/timeline?node={service}"))
        .await
        .refused(404, "not_found");
    assert_eq!(vic.get("/api/v1/timeline").await.ok()["items"], json!([]));

    // Two sessions whose work touches the same file are told of each other.
    shop.owner.reauth(&shop.olivia).await;
    shop.owner
        .put(
            &format!("/api/v1/nodes/{}/ai-policy", shop.repository),
            json!({ "policy": null }),
        )
        .await
        .ok();
    let (mut eve, _, other, mut second) = working(&app, &mut shop, "eve").await;
    second
        .type_in("write a.txt two && write b.txt mine\n")
        .await;
    turns(&mut eve, other, 1).await;
    let mine = dev.get(&format!("/api/v1/sessions/{session}")).await.ok();
    assert_eq!(mine["overlaps"].as_array().unwrap().len(), 1, "{mine}");
    assert_eq!(mine["overlaps"][0]["owner"], "eve");
    assert_eq!(mine["overlaps"][0]["paths"], json!(["a.txt"]));
    assert_eq!(mine["turns"], 1);
    let theirs = eve.get(&format!("/api/v1/sessions/{other}")).await.ok();
    assert_eq!(theirs["overlaps"][0]["owner"], "dee");
}

async fn delivery(client: &mut Client<'_>, id: Uuid, state: &str) -> Value {
    let path = format!("/api/v1/deliveries/{id}");
    eventually(client, &path, |reply| reply["state"] == state).await
}

#[tokio::test]
async fn a_delivery_is_checked_approved_by_someone_else_and_merged() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let definition = format!("/api/v1/nodes/{}/delivery-definition", shop.repository);
    let checks = json!({
        "checks": [
            { "name": "greeting is there", "command": "test -f greeting.txt && echo found it" },
            { "name": "style", "command": "! grep -q TODO greeting.txt" },
        ],
        "required": true,
    });
    let (mut dev, dee, session, mut screen) = working(&app, &mut shop, "dee").await;

    // How deliveries are checked is said by whoever manages the node.
    dev.put(&definition, checks.clone())
        .await
        .refused(403, "no_grant_manage");
    shop.owner.reauth(&shop.olivia).await;
    for (field, bad) in [
        ("target", json!("--force")),
        ("checks", json!([{ "name": "", "command": "true" }])),
        (
            "checks",
            json!([{ "name": "a", "command": "true" }, { "name": "a", "command": "false" }]),
        ),
        ("unknown", json!(true)),
    ] {
        let mut wrong = checks.clone();
        wrong[field] = bad;
        assert_eq!(
            shop.owner.put(&definition, wrong).await.status.as_u16(),
            400,
            "{field}"
        );
    }
    shop.owner.put(&definition, checks).await.ok();
    let seen = dev.get(&definition).await.ok();
    assert_eq!(seen["effective"]["node_id"], json!(shop.repository));
    assert_eq!(seen["can_manage"], false);

    screen
        .type_in("write greeting.txt hello TODO && describe feature Greet people\n")
        .await;
    turns(&mut dev, session, 1).await;
    let submit = format!("/api/v1/sessions/{session}/deliveries");
    let body = json!({ "title": "Greet people", "description": "Adds the greeting." });
    // Only the session's owner submits its work.
    shop.owner
        .post(&submit, body.clone())
        .await
        .refused(403, "not_session_owner");
    dev.post(&submit, json!({ "title": " " }))
        .await
        .refused(400, "invalid_title");
    let first = id(&dev.post(&submit, body.clone()).await.ok()["id"]);
    dev.post(&submit, body.clone())
        .await
        .refused(409, "delivery_open");

    // A check that must pass does not: it cannot be approved.
    let failed = delivery(&mut dev, first, "failed").await;
    assert_eq!(failed["error"], "a check that must pass did not");
    assert_eq!(
        (
            failed["checks_passed"].as_i64(),
            failed["checks_failed"].as_i64()
        ),
        (Some(1), Some(1))
    );
    assert_eq!(failed["results"][0]["output"], "found it\n");
    assert_eq!(failed["results"][1]["ok"], false);
    assert_eq!(failed["can"]["approve"], false);
    assert_eq!(failed["target"], "main");
    let approve = |id: Uuid| format!("/api/v1/deliveries/{id}/approve");
    shop.owner
        .post(&approve(first), json!({}))
        .await
        .refused(409, "not_open");

    // Put right in the session, and submitted again.
    screen
        .type_in("write greeting.txt hello && describe fix Remove the note\n")
        .await;
    turns(&mut dev, session, 2).await;
    let second = id(&dev.post(&submit, body).await.ok()["id"]);
    let waiting = delivery(&mut dev, second, "waiting").await;
    assert_eq!(waiting["checks_failed"], 0);
    assert_eq!(waiting["files"], 1);
    assert!(waiting["patch"].as_str().unwrap().contains("+hello"));
    assert_eq!(waiting["file_list"][0]["path"], "greeting.txt");
    // The story: what was asked for and what was done, turn by turn.
    let story: Vec<&str> = waiting["turns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|turn| turn["title"].as_str().unwrap())
        .collect();
    assert_eq!(story, ["Greet people", "Remove the note"]);
    assert_eq!(waiting["mine"], true);

    // Someone who sees the node and may neither read its conversations
    // nor decide: that there is a delivery, not what it would change.
    let (mut vic, victor) = outsider(&app, &mut shop.owner, "vic").await;
    vic.get(&format!("/api/v1/deliveries/{second}"))
        .await
        .refused(404, "not_found");
    shop.owner
        .grant(shop.repository, ("account", victor.id), "view", "allow")
        .await
        .ok();
    let outline = vic.get(&format!("/api/v1/deliveries/{second}")).await.ok();
    assert_eq!(outline["title"], "Greet people");
    assert_eq!(outline["can_read"], false);
    assert!(outline.get("patch").is_none_or(Value::is_null), "{outline}");
    assert_eq!(outline["results"][0]["ok"], true);
    assert_eq!(outline["results"][0]["output"], "");
    assert_eq!(outline["file_list"][0]["path"], "greeting.txt");

    // Nobody approves their own — even with the capability.
    shop.owner
        .grant(
            shop.repository,
            ("account", dee.id),
            "deliver.approve",
            "allow",
        )
        .await
        .ok();
    dev.post(&approve(second), json!({}))
        .await
        .refused(403, "own_request");
    assert_eq!(
        delivery(&mut dev, second, "waiting").await["can"]["approve"],
        false
    );
    // Nor someone without it; nor with a token.
    let (mut mia, _) = app.join(&mut shop.owner, "mia", &["member"]).await;
    mia.post(&approve(second), json!({}))
        .await
        .refused(403, "forbidden");
    assert_eq!(
        mia.get(&format!("/api/v1/deliveries/{second}")).await.ok()["can"]["approve"],
        false
    );

    // Someone else, who may: it is merged where the code comes from.
    let main_before = sh(&shop.origin, "git rev-parse main");
    let before = app.events().await;
    let seen = shop.owner.get("/api/v1/deliveries?show=for_me").await.ok();
    assert_eq!(seen["deliveries"].as_array().unwrap().len(), 1);
    shop.owner
        .post(&approve(second), json!({ "note": "looks right" }))
        .await
        .ok();
    let merged = delivery(&mut dev, second, "merged").await;
    assert_eq!(merged["decided_by"], "olivia");
    assert_eq!(merged["note"], "looks right");
    let commit = merged["merged_commit"].as_str().unwrap();
    assert_eq!(sh(&shop.origin, "git rev-parse main").trim(), commit);
    assert_ne!(main_before.trim(), commit);
    assert_eq!(sh(&shop.origin, "git show main:greeting.txt"), "hello\n");
    let message = sh(&shop.origin, "git log -1 --format=%B main");
    assert!(message.starts_with("Deliver: Greet people\n"), "{message}");
    assert!(message.contains("Approved-by: olivia"), "{message}");
    let kinds = app.event_types_since(before).await;
    assert!(kinds.contains(&"delivery.approved".to_owned()), "{kinds:?}");
    assert!(kinds.contains(&"delivery.merged".to_owned()), "{kinds:?}");
    // Its turns say which delivery took them to the main branch.
    let listed = turns(&mut dev, session, 2).await;
    assert!(
        listed
            .iter()
            .all(|turn| turn["delivery_id"] == json!(second))
    );
    let whole = turn(&mut dev, &listed[0]).await;
    assert_eq!(whole["delivery"]["state"], "merged");
    assert_eq!(merged["turns"].as_array().unwrap().len(), 2);
    // And it is on the node's timeline for everyone who sees the node.
    let history = mia
        .get(&format!(
            "/api/v1/timeline?node={}&only=events",
            shop.repository
        ))
        .await
        .ok();
    let types: Vec<&str> = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["type"].as_str())
        .collect();
    assert!(types.contains(&"delivery.merged"), "{types:?}");

    // What went out between two versions deployed to a service: the
    // deliveries merged between them, each with its turns.
    let root = app.root().await;
    let service = shop.owner.node(root, "folder", "shop").await;
    for (version, hours) in [("1.0", -2), ("1.1", 1)] {
        sqlx::query(
            "INSERT INTO deployment (id, node_id, kind, version, state, actor_type, account_id, account_name, created_at)
             VALUES ($1, $2, 'deploy', $3, 'succeeded', 'account', $4, 'olivia', $5)",
        )
        .bind(Uuid::new_v4())
        .bind(service)
        .bind(version)
        .bind(shop.olivia.id)
        .bind(app.now() + Duration::hours(hours))
        .execute(&app.pool)
        .await
        .unwrap();
    }
    let changes = format!("/api/v1/nodes/{service}/deploy/changes");
    let between = mia.get(&format!("{changes}?from=1.0&to=1.1")).await.ok();
    assert_eq!(between["by_commit"], false);
    assert_eq!(
        between["deliveries"].as_array().unwrap().len(),
        1,
        "{between}"
    );
    assert_eq!(between["deliveries"][0]["title"], "Greet people");
    assert_eq!(between["deliveries"][0]["approved_by"], "olivia");
    assert_eq!(
        between["deliveries"][0]["turns"].as_array().unwrap().len(),
        2
    );
    // The same, as notes for whoever asks what the release holds.
    let notes = mia
        .get(&format!(
            "/api/v1/nodes/{service}/deploy/notes?from=1.0&to=1.1"
        ))
        .await
        .ok();
    assert_eq!(notes["deliveries"], 1);
    let text = notes["markdown"].as_str().unwrap();
    assert!(text.starts_with("# shop: 1.0 → 1.1\n"), "{text}");
    assert!(
        text.contains("## New\n\n- Greet people (dee, approved by olivia)\n"),
        "{text}"
    );
    assert!(text.contains("not found as merges"), "{text}");
    // Nothing went out before the first of them; a version that was
    // never deployed there is not known.
    let none = mia.get(&format!("{changes}?from=1.1&to=1.1")).await.ok();
    assert_eq!(none["deliveries"], json!([]));
    mia.get(&format!("{changes}?from=1.0&to=9.9"))
        .await
        .refused(404, "not_found");

    // Nothing is left to deliver.
    let third = id(&dev.post(&submit, json!({ "title": "Again" })).await.ok()["id"]);
    let nothing = delivery(&mut dev, third, "failed").await;
    assert!(
        nothing["error"].as_str().unwrap().contains("nothing that"),
        "{nothing}"
    );
}

#[tokio::test]
async fn a_delivery_is_taken_back_sent_back_or_approved_by_its_own_where_the_node_says() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, dee, session, mut screen) = working(&app, &mut shop, "dee").await;
    screen.type_in("write a.txt one\n").await;
    turns(&mut dev, session, 1).await;
    let submit = format!("/api/v1/sessions/{session}/deliveries");
    let act = |id: Uuid, what: &str| format!("/api/v1/deliveries/{id}/{what}");

    // Without a definition: nothing is checked, and it waits for someone.
    let first = id(&dev.post(&submit, json!({ "title": "One" })).await.ok()["id"]);
    let waiting = delivery(&mut dev, first, "waiting").await;
    assert_eq!(waiting["checks_defined"], 0);
    assert_eq!(waiting["can"]["withdraw"], true);
    // Taken back by whoever sent it.
    let (mut mia, _) = app.join(&mut shop.owner, "mia", &["member"]).await;
    mia.post(&act(first, "withdraw"), json!({}))
        .await
        .refused(403, "no_grant_manage");
    dev.post(&act(first, "withdraw"), json!({})).await.ok();
    assert_eq!(
        delivery(&mut dev, first, "withdrawn").await["can"]["approve"],
        false
    );
    shop.owner
        .post(&act(first, "approve"), json!({}))
        .await
        .refused(409, "not_open");

    // Sent back, with why.
    let second = id(&dev.post(&submit, json!({ "title": "Two" })).await.ok()["id"]);
    delivery(&mut dev, second, "waiting").await;
    dev.post(&act(second, "reject"), json!({}))
        .await
        .refused(403, "forbidden");
    shop.owner
        .post(&act(second, "reject"), json!({ "note": "needs a test" }))
        .await
        .ok();
    let rejected = delivery(&mut dev, second, "rejected").await;
    assert_eq!(rejected["note"], "needs a test");
    assert_eq!(
        sh(&shop.origin, "git ls-tree --name-only main").trim(),
        "README.md"
    );

    // Where the node says a person may approve their own, they may — with
    // the capability, never without.
    shop.owner.reauth(&shop.olivia).await;
    let definition = format!("/api/v1/nodes/{}/delivery-definition", shop.repository);
    shop.owner
        .put(&definition, json!({ "own_approval": true }))
        .await
        .ok();
    let third = id(&dev.post(&submit, json!({ "title": "Three" })).await.ok()["id"]);
    delivery(&mut dev, third, "waiting").await;
    dev.post(&act(third, "approve"), json!({}))
        .await
        .refused(403, "forbidden");
    shop.owner
        .grant(
            shop.repository,
            ("account", dee.id),
            "deliver.approve",
            "allow",
        )
        .await
        .ok();
    dev.post(&act(third, "approve"), json!({})).await.ok();
    let merged = delivery(&mut dev, third, "merged").await;
    assert_eq!(merged["decided_by"], "dee");
    assert_eq!(sh(&shop.origin, "git show main:a.txt"), "one\n");

    // What the owner may no longer do cannot be approved: the merge is
    // made as them, on their machine.
    screen.type_in("write b.txt two\n").await;
    turns(&mut dev, session, 2).await;
    let fourth = id(&dev.post(&submit, json!({ "title": "Four" })).await.ok()["id"]);
    delivery(&mut dev, fourth, "waiting").await;
    let grants = shop
        .owner
        .get(&format!("/api/v1/nodes/{}/grants", shop.machine.node))
        .await
        .ok();
    let shell = grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| {
            grant["subject"]["id"] == json!(dee.id) && grant["capability"] == "session.manage"
        })
        .expect("the developer's grant on the machine")["id"]
        .clone();
    shop.owner
        .delete(&format!("/api/v1/grants/{}", id(&shell)))
        .await
        .ok();
    shop.owner
        .post(&act(fourth, "approve"), json!({}))
        .await
        .refused(409, "no_longer_allowed");
    // The node's manager takes it back for them.
    shop.owner
        .post(&act(fourth, "withdraw"), json!({}))
        .await
        .ok();
    delivery(&mut dev, fourth, "withdrawn").await;
    dev.post(&submit, json!({ "title": "Five" }))
        .await
        .refused(403, "forbidden");
}

/// What a session serves on one of its ports: says what it was asked,
/// which cookies came with it and under what name it was called, and
/// tries to set a cookie of the console's.
async fn serve(port: u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buffer = [0u8; 4096];
                let (head, mut body) = loop {
                    let Ok(n) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&buffer[..n]);
                    if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&seen[..at]).into_owned();
                        break (head, seen[at + 4..].to_vec());
                    }
                };
                let header = |name: &str| {
                    head.lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case(name)
                                .then(|| value.trim().to_owned())
                        })
                        .unwrap_or_default()
                };
                let length: usize = header("content-length").parse().unwrap_or(0);
                while body.len() < length {
                    let Ok(n) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&buffer[..n]);
                }
                let said = json!({
                    "request": head.lines().next().unwrap_or_default(),
                    "cookie": header("cookie"),
                    "host": header("host"),
                    "forwarded_host": header("x-forwarded-host"),
                    "body": String::from_utf8_lossy(&body),
                })
                .to_string();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     set-cookie: pt_session=forged; Path=/\r\nset-cookie: theme=dark; Path=/\r\nconnection: close\r\n\r\n{said}",
                    said.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
}

/// One request at the preview's origin.
async fn at_preview(
    app: &TestApp,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> (u16, Vec<String>, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "preview.test");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
        .unwrap();
    let response = app.previews().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        cookies,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn what_a_session_serves_is_shown_at_another_origin_to_those_who_may_look() {
    let app = TestApp::with_previews().await;
    let mut shop = shop(&app).await;
    let (mut dev, _, session, _screen) = working(&app, &mut shop, "dee").await;
    let shown = dev.get(&format!("/api/v1/sessions/{session}")).await.ok();
    assert_eq!(shown["can"]["preview"], true);
    let base = u16::try_from(shown["port_base"].as_i64().unwrap()).unwrap();
    serve(base + 1).await;
    let open = format!("/api/v1/sessions/{session}/preview");

    // Only one of the session's own ports; only by someone who may look.
    dev.post(&open, json!({ "port": 22 }))
        .await
        .refused(400, "not_its_port");
    dev.post(&open, json!({ "port": base + 10 }))
        .await
        .refused(400, "not_its_port");
    let (mut vic, victor) = outsider(&app, &mut shop.owner, "vic").await;
    vic.post(&open, json!({ "port": base + 1 }))
        .await
        .refused(404, "not_found");
    shop.owner.reauth(&shop.olivia).await;
    shop.owner
        .grant(shop.repository, ("account", victor.id), "view", "allow")
        .await
        .ok();
    vic.post(&open, json!({ "port": base + 1 }))
        .await
        .refused(403, "forbidden");

    let before = app.events().await;
    let url = dev.post(&open, json!({ "port": base + 1 })).await.ok()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(app.event_types_since(before).await, ["preview.opened"]);
    // An address at the preview's origin — never the console's.
    let path = url
        .strip_prefix(PREVIEW_ORIGIN)
        .expect("at the preview's origin");
    assert!(path.starts_with("/__pilottree/open?t="));

    // Without having opened it: nothing.
    let (status, _, _) = at_preview(&app, "GET", "/", None, None).await;
    assert_eq!(status, 401);
    let (status, _, _) = at_preview(&app, "GET", "/", Some("pt_preview=made-up"), None).await;
    assert_eq!(status, 401);
    // The console's own sign-in means nothing there.
    let console = format!("{SESSION_COOKIE}={}", dev.cookie.clone().unwrap());
    let (status, _, _) = at_preview(&app, "GET", "/", Some(&console), None).await;
    assert_eq!(status, 401);

    // Opened, once.
    let (status, cookies, _) = at_preview(&app, "GET", path, None, None).await;
    assert_eq!(status, 303);
    let cookie = cookies[0].split(';').next().unwrap().to_owned();
    assert!(cookie.starts_with("pt_preview="));
    assert!(cookies[0].contains("HttpOnly") && cookies[0].contains("Secure"));
    let (status, _, _) = at_preview(&app, "GET", path, None, None).await;
    assert_eq!(status, 401);

    // What the session serves, through the machine's agent.
    let with = format!("{cookie}; {console}; theme=light");
    let (status, set, body) = at_preview(&app, "GET", "/hello?x=1", Some(&with), None).await;
    assert_eq!(status, 200, "{body}");
    let said: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(said["request"], "GET /hello?x=1 HTTP/1.1");
    // The page is handed neither the console's sign-in nor the preview's.
    assert_eq!(said["cookie"], "theme=light");
    assert_eq!(said["host"], format!("localhost:{}", base + 1));
    assert_eq!(said["forwarded_host"], "preview.test");
    // And it cannot set them.
    assert_eq!(set, ["theme=dark; Path=/"]);
    // What is sent is passed on whole.
    let long = "x".repeat(200_000);
    let (status, _, body) = at_preview(&app, "POST", "/save", Some(&cookie), Some(&long)).await;
    assert_eq!(status, 200);
    let said: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(said["request"], "POST /save HTTP/1.1");
    assert_eq!(said["body"].as_str().unwrap().len(), 200_000);

    // One of its ports with nothing behind it: said, not hung.
    let url = dev.post(&open, json!({ "port": base + 2 })).await.ok()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, cookies, _) = at_preview(
        &app,
        "GET",
        url.strip_prefix(PREVIEW_ORIGIN).unwrap(),
        None,
        None,
    )
    .await;
    let empty = cookies[0].split(';').next().unwrap().to_owned();
    let (status, _, body) = at_preview(&app, "GET", "/", Some(&empty), None).await;
    assert_eq!(status, 502);
    assert!(body.contains("nothing in the session listens"), "{body}");

    // It ends with the sign-in it was opened from.
    dev.post("/api/v1/auth/logout", json!({})).await.ok();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let (status, _, _) = at_preview(&app, "GET", "/hello", Some(&cookie), None).await;
    assert_eq!(status, 401);

    // A server that has no address for previews says so.
    let plain = TestApp::new().await;
    let mut other = self::shop(&plain).await;
    let (mut dev, _, session, _screen) = working(&plain, &mut other, "dee").await;
    let shown = dev.get(&format!("/api/v1/sessions/{session}")).await.ok();
    assert_eq!(shown["can"]["preview"], false);
    let port = shown["port_base"].as_i64().unwrap();
    dev.post(
        &format!("/api/v1/sessions/{session}/preview"),
        json!({ "port": port }),
    )
    .await
    .refused(409, "previews_off");
}

#[tokio::test]
async fn a_work_item_gathers_what_belongs_to_one_aim() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, dee, session, mut screen) = working(&app, &mut shop, "dee").await;
    let (mut vic, _) = outsider(&app, &mut shop.owner, "vic").await;
    let root = app.root().await;
    let other = shop.owner.node(root, "folder", "other").await;

    // About a node the caller sees.
    vic.post(
        "/api/v1/work-items",
        json!({ "title": "Sneak", "node": shop.repository }),
    )
    .await
    .refused(404, "not_found");
    dev.post(
        "/api/v1/work-items",
        json!({ "title": " ", "node": shop.repository }),
    )
    .await
    .refused(400, "invalid_title");
    let before = app.events().await;
    let created = dev
        .post(
            "/api/v1/work-items",
            json!({ "title": "Coupons", "description": "Customers can redeem a code.", "node": shop.repository }),
        )
        .await
        .ok();
    let item = id(&created["id"]);
    assert_eq!(app.event_types_since(before).await, ["work_item.created"]);
    let path = format!("/api/v1/work-items/{item}");
    let shown = dev.get(&path).await.ok();
    assert_eq!(shown["title"], "Coupons");
    assert_eq!(shown["status"], "open");
    assert_eq!(shown["owner"]["username"], "dee");
    assert_eq!(shown["mine"], true);
    assert_eq!(
        shown["links"],
        json!([{ "kind": "node", "id": shop.repository, "name": "app" }])
    );

    // Seen by whoever sees what it is about; not by anyone else.
    let listed = shop.owner.get("/api/v1/work-items").await.ok();
    assert_eq!(listed["work_items"].as_array().unwrap().len(), 1);
    assert_eq!(
        vic.get("/api/v1/work-items").await.ok()["work_items"],
        json!([])
    );
    vic.get(&path).await.refused(404, "not_found");
    vic.patch(&path, json!({ "status": "done" }))
        .await
        .refused(404, "not_found");

    // A session, started for it or linked later; a second node.
    let links = format!("{path}/links");
    dev.post(&links, json!({ "kind": "session", "id": session }))
        .await
        .ok();
    dev.post(&links, json!({ "kind": "session", "id": session }))
        .await
        .ok();
    dev.post(&links, json!({ "kind": "node", "id": other }))
        .await
        .ok();
    dev.post(&links, json!({ "kind": "planet", "id": other }))
        .await
        .refused(400, "invalid_kind");
    dev.post(&links, json!({ "kind": "session", "id": Uuid::new_v4() }))
        .await
        .refused(404, "not_found");
    let body = json!({
        "node_id": shop.repository, "agent_id": shop.machine.agent, "name": "more coupons",
        "runtime": "fake", "work_item": item,
    });
    let second = id(&dev.post("/api/v1/sessions", body).await.ok()["id"]);
    let shown = dev.get(&path).await.ok();
    let mut kinds: Vec<&str> = shown["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|link| link["kind"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["node", "node", "session", "session"]);
    assert_eq!(shown["hidden_links"], 0);
    // The session says what it is for, and the timeline can be asked by it.
    let of = dev.get(&format!("/api/v1/sessions/{second}")).await.ok();
    assert_eq!(
        of["work_items"],
        json!([{ "id": item, "title": "Coupons", "status": "open" }])
    );
    screen.type_in("write coupon.txt ten percent\n").await;
    turns(&mut dev, session, 1).await;
    let by_item = dev
        .get(&format!("/api/v1/timeline?work_item={item}"))
        .await
        .ok();
    assert_eq!(by_item["items"].as_array().unwrap().len(), 1);
    let none = dev
        .get(&format!("/api/v1/timeline?work_item={}", Uuid::new_v4()))
        .await
        .ok();
    assert_eq!(none["items"], json!([]));

    // Handed to someone else, moved on, and closed.
    dev.patch(&path, json!({ "status": "underway" }))
        .await
        .refused(400, "invalid_work_status");
    dev.patch(&path, json!({ "owner": Uuid::new_v4() }))
        .await
        .refused(400, "invalid_owner");
    dev.patch(
        &path,
        json!({ "status": "in_progress", "owner": shop.olivia.id }),
    )
    .await
    .ok();
    let shown = dev.get(&path).await.ok();
    assert_eq!(
        (
            shown["status"].as_str(),
            shown["owner"]["username"].as_str()
        ),
        (Some("in_progress"), Some("olivia"))
    );
    assert_eq!(shown["mine"], false);
    let home = shop.owner.get("/api/v1/me/home").await.ok();
    assert_eq!(home["work_items"][0]["title"], "Coupons");
    shop.owner
        .patch(&path, json!({ "status": "done", "owner": null }))
        .await
        .ok();
    let shown = dev.get(&path).await.ok();
    assert_eq!(shown["owner"], Value::Null);
    assert!(shown["closed_at"].is_string());
    // What is done is no longer among what is open.
    assert_eq!(
        dev.get("/api/v1/work-items").await.ok()["work_items"],
        json!([])
    );
    assert_eq!(
        dev.get("/api/v1/work-items?show=all").await.ok()["work_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // It stays about at least one node.
    dev.delete(&format!("{links}/node/{other}")).await.ok();
    dev.delete(&format!("{links}/node/{}", shop.repository))
        .await
        .refused(409, "last_node");
    dev.delete(&format!("{links}/session/{session}")).await.ok();
    dev.delete(&format!("{links}/session/{session}"))
        .await
        .refused(404, "not_found");
    let _ = dee;
}

#[tokio::test]
async fn work_that_has_no_repository_is_not_delivered() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let root = app.root().await;
    // Sessions here are set up — with a command — and have no code to
    // come from: there is nothing to merge their work into.
    let scratch = shop.owner.node(root, "folder", "scratch").await;
    shop.owner
        .put(
            &format!("/api/v1/nodes/{scratch}/session-setup"),
            json!({ "command": "true" }),
        )
        .await
        .ok();
    let (mut dev, _) = developer(
        &app,
        &mut shop.owner,
        &shop.olivia,
        "dee",
        scratch,
        &shop.machine,
    )
    .await;
    let session = start_session(&mut dev, scratch, &shop.machine, "notes", "fake").await;
    let session = id(&session["id"]);
    in_state(&mut dev, session, "idle").await;
    dev.post(
        &format!("/api/v1/sessions/{session}/deliveries"),
        json!({ "title": "Notes" }),
    )
    .await
    .refused(409, "no_repository");
}

// ───────────────────────── a review, and back ─────────────────────────

#[tokio::test]
async fn what_a_reviewer_says_goes_back_to_the_sessions_ai_by_its_owners_word_and_no_other_way() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, _dee, session, mut screen) = working(&app, &mut shop, "dee").await;
    screen
        .type_in("write greeting.txt hello && describe feature Greet people\n")
        .await;
    turns(&mut dev, session, 1).await;
    let submit = format!("/api/v1/sessions/{session}/deliveries");
    let first = id(&dev
        .post(&submit, json!({ "title": "Greet people" }))
        .await
        .ok()["id"]);
    delivery(&mut dev, first, "waiting").await;
    let at = |id: Uuid, what: &str| format!("/api/v1/deliveries/{id}/{what}");

    // Remarks: on the whole, and on a line of a file — by whoever may
    // read what the session's work came to.
    let (mut mia, _) = outsider(&app, &mut shop.owner, "mia").await;
    mia.post(
        &at(first, "comments"),
        json!({ "body": "looks fine to me" }),
    )
    .await
    .refused(404, "not_found");
    for wrong in [
        json!({ "body": " " }),
        json!({ "body": "x", "path": "a\nb" }),
        json!({ "body": "x", "path": "a.txt", "line": 0 }),
    ] {
        shop.owner
            .post(&at(first, "comments"), wrong)
            .await
            .refused(400, "invalid_comment");
    }
    let before = app.events().await;
    shop.owner
        .post(
            &at(first, "comments"),
            json!({ "path": "greeting.txt", "line": 1, "body": "Say \"good morning\" instead." }),
        )
        .await
        .ok();
    shop.owner
        .post(
            &at(first, "comments"),
            json!({ "body": "And add a farewell." }),
        )
        .await
        .ok();
    let slip = shop
        .owner
        .post(
            &at(first, "comments"),
            json!({ "body": "a slip of the pen" }),
        )
        .await
        .ok();
    assert_eq!(
        app.event_types_since(before).await,
        ["delivery.commented"; 3]
    );
    // What was written is with the delivery, not in the event log.
    let logged: Vec<String> =
        sqlx::query_scalar("SELECT payload::text FROM event WHERE type = 'delivery.commented'")
            .fetch_all(&app.pool)
            .await
            .unwrap();
    assert!(
        logged
            .iter()
            .all(|payload| !payload.contains("good morning") && !payload.contains("farewell")),
        "{logged:?}"
    );
    assert_eq!(
        logged
            .iter()
            .filter(|payload| payload.contains("greeting.txt"))
            .count(),
        1
    );
    // Taken back by whoever wrote it, and nobody else.
    dev.delete(&format!("/api/v1/delivery-comments/{}", id(&slip["id"])))
        .await
        .refused(404, "not_found");
    shop.owner
        .delete(&format!("/api/v1/delivery-comments/{}", id(&slip["id"])))
        .await
        .ok();
    let seen = dev.get(&format!("/api/v1/deliveries/{first}")).await.ok();
    let bodies: Vec<&str> = seen["comments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|comment| comment["body"].as_str().unwrap())
        .collect();
    assert_eq!(
        bodies,
        ["Say \"good morning\" instead.", "And add a farewell."]
    );
    assert_eq!(seen["comments"][0]["path"], "greeting.txt");
    assert_eq!(seen["comments"][0]["line"], 1);
    assert_eq!(seen["comments"][0]["by"], "olivia");
    assert_eq!(seen["can"]["comment"], true);
    assert_eq!(seen["can"]["hand_back"], false, "not sent back yet");
    // The session's owner was told that someone remarked.
    assert!(
        dev.get("/api/v1/me/notifications")
            .await
            .ok()
            .to_string()
            .contains("delivery.commented")
    );

    // Sent back. The instruction is for the session's own person to read
    // and to send: the reviewer cannot have it typed into her session.
    shop.owner
        .post(&at(first, "reject"), json!({ "note": "nearly there" }))
        .await
        .ok();
    delivery(&mut dev, first, "rejected").await;
    shop.owner
        .get(&format!("{}?kind=changes", at(first, "instruction")))
        .await
        .refused(403, "not_session_owner");
    shop.owner
        .post(&at(first, "hand"), json!({ "kind": "changes" }))
        .await
        .refused(403, "not_session_owner");
    dev.get(&format!("{}?kind=sideways", at(first, "instruction")))
        .await
        .refused(400, "invalid_kind");
    let text = dev
        .get(&format!("{}?kind=changes", at(first, "instruction")))
        .await
        .ok()["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        text,
        "The delivery \"Greet people\" was sent back by olivia. Change the work as asked below, keep what was not remarked on as it is, then say what you changed. \
         olivia wrote: \"nearly there\". \
         Remark 1 (on greeting.txt, line 1, from olivia): \"Say \"good morning\" instead.\". \
         Remark 2 (on the whole of it, from olivia): \"And add a farewell.\"."
    );
    assert!(!text.contains('\n'), "one line: typed as one instruction");

    // Sent by her word: it arrives in her session as an instruction, the
    // turn it starts is recorded like any other, and that it was typed
    // in for her is on record — without what it said.
    let before = app.events().await;
    let handed = dev
        .post(&at(first, "hand"), json!({ "kind": "changes" }))
        .await
        .ok();
    assert_eq!(handed["text"], json!(text));
    screen
        .shows("you said: The delivery \"Greet people\" was sent back by olivia.")
        .await;
    let recorded = turns(&mut dev, session, 2).await;
    assert!(
        recorded[1]["prompt"]
            .as_str()
            .unwrap()
            .starts_with("The delivery \"Greet people\" was sent back"),
        "{}",
        recorded[1]
    );
    let told: Value =
        sqlx::query_scalar("SELECT payload FROM event WHERE type = 'session.told' AND seq > $1")
            .bind(before)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(told["about"], "changes");
    assert_eq!(told["by"], "dee");
    assert_eq!(told["characters"], json!(text.chars().count()));
    assert!(!told.to_string().contains("good morning"));

    // The work is changed and submitted again: the new delivery says
    // which one it answers, with what was said of that one.
    screen.type_in("write greeting.txt good morning && write farewell.txt goodbye && describe fix Do as the review asked\n").await;
    turns(&mut dev, session, 3).await;
    let second = id(&dev
        .post(&submit, json!({ "title": "Greet people, again" }))
        .await
        .ok()["id"]);
    let again = delivery(&mut shop.owner, second, "waiting").await;
    assert_eq!(again["follows"]["id"], json!(first));
    assert_eq!(again["follows"]["note"], "nearly there");
    assert_eq!(again["follows"]["comments"].as_array().unwrap().len(), 2);
    assert_eq!(again["comments"], json!([]));

    // The branch it goes to has moved: its person has her AI told to
    // bring the work up to date, with what the delivery is checked with.
    let update = dev
        .get(&format!("{}?kind=update", at(second, "instruction")))
        .await
        .ok()["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(update.starts_with("The branch this work is to be merged into (main) has changed since the work began. Fetch it and merge it into this session's branch."), "{update}");
    assert!(update.ends_with("Say what you did, so that the work can be submitted again."));
    dev.get(&format!("{}?kind=changes", at(second, "instruction")))
        .await
        .refused(409, "not_open");
    dev.post(&at(second, "hand"), json!({ "kind": "update" }))
        .await
        .ok();
    screen
        .shows("you said: The branch this work is to be merged into (main)")
        .await;
    turns(&mut dev, session, 4).await;

    // Nothing is typed into the middle of a turn, into a session that is
    // not running, or into one that is a plain shell.
    screen.type_in("stall\n").await;
    in_state(&mut dev, session, "running").await;
    dev.post(&at(second, "hand"), json!({ "kind": "update" }))
        .await
        .refused(409, "not_told");
}

#[tokio::test]
async fn a_plain_shell_is_never_typed_into_for_its_person() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut dev, _person) = developer(
        &app,
        &mut shop.owner,
        &shop.olivia,
        "sol",
        shop.repository,
        &shop.machine,
    )
    .await;
    let session = id(
        &start_session(&mut dev, shop.repository, &shop.machine, "by hand", "shell").await["id"],
    );
    in_state(&mut dev, session, "running").await;
    // A shell says nothing of what it is doing; were it shown as waiting,
    // its machine would still say no.
    sqlx::query("UPDATE session SET state = 'idle' WHERE id = $1")
        .bind(session)
        .execute(&app.pool)
        .await
        .unwrap();
    let refused = pilottree_server::sessions::tell(&app.state, session, "rm -rf /")
        .await
        .unwrap_err();
    assert_eq!(refused.code, "not_told");
    assert_eq!(
        refused.message,
        "a session of this kind is not told anything this way"
    );
    let marker = shop.machine.workdir(session).join("typed");
    let refused = pilottree_server::sessions::tell(
        &app.state,
        session,
        &format!("touch {}", marker.display()),
    )
    .await;
    assert!(refused.is_err() && !marker.exists());
}
