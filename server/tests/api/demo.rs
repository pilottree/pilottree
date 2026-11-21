//! A demonstration: made-up people whom a visitor may be without a
//! password — there, and nowhere else — and a story told with the real
//! agent and its stand-in runtime.

use std::path::Path;
use std::process::Command as Process;
use std::time::Duration as StdDuration;

use pilottree_server::demo;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};

use crate::harness::{Client, TestApp};
use crate::id;
use crate::sessions::Machine;

/// What the stand-in machine allows, as the demonstration's own does.
const EXEC: &str = r#"capabilities = ["read", "exec", "deploy.script"]
ai = "full"
programs = ["sh", "echo", "cat", "tail"]
read_paths = ["{dir}"]"#;

async fn be<'a>(app: &'a TestApp, who: &str) -> Client<'a> {
    let mut client = app.visitor();
    let signed = client
        .post("/api/v1/demo/sign-in", json!({ "username": who }))
        .await
        .ok();
    assert_eq!(signed["stage"], "full");
    client
}

/// Asks until the answer satisfies `done`: the demonstration sets itself
/// up, and tells its story, in its own time.
async fn in_time(client: &mut Client<'_>, path: &str, done: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    for _ in 0..300 {
        last = client.get(path).await.ok();
        if done(&last) {
            return last;
        }
        tokio::time::sleep(StdDuration::from_millis(200)).await;
    }
    panic!("never happened at {path}: {last}");
}

fn sh(dir: &Path, script: &str) {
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
}

fn listed(value: &Value) -> usize {
    value.as_array().map_or(0, Vec::len)
}

#[tokio::test]
async fn a_visitor_is_one_of_its_people_and_finds_work_waiting_for_a_decision() {
    let app = TestApp::demonstration().await;
    let url = app.listen().await;
    tokio::spawn(demo::run(app.state.clone()));
    let mut visitor = app.visitor();

    // It says what it is before anyone is anyone, and who a visitor can be.
    assert_eq!(visitor.get("/api/v1/setup/status").await.ok()["demo"], true);
    let shown = in_time(&mut visitor, "/api/v1/demo", |demo| demo["ready"] == true).await;
    let people: Vec<&str> = shown["people"]
        .as_array()
        .unwrap()
        .iter()
        .map(|person| person["username"].as_str().unwrap())
        .collect();
    assert_eq!(people, ["ada", "ben", "chen"]);
    assert_eq!(shown["machine_online"], false);
    assert_eq!(shown["story_told"], false);

    // Its people have passwords nobody was told: the door everyone else
    // uses is shut to a visitor.
    visitor
        .post(
            "/api/v1/auth/login",
            json!({ "username": "ada", "password": "a long and unusual phrase" }),
        )
        .await
        .refused(401, "invalid_credentials");
    // One of them, by saying so; and nobody who is not one of them.
    let mut ada = be(&app, "ada").await;
    let me = ada.get("/api/v1/auth/state").await.ok();
    assert_eq!(me["stage"], "full");
    assert_eq!(me["account"]["username"], "ada");
    assert_eq!(me["account"]["platform_admin"], true);
    visitor
        .post("/api/v1/demo/sign-in", json!({ "username": "root" }))
        .await
        .refused(404, "not_found");
    // Someone who joins a demonstration the ordinary way is an account
    // like any other: nobody is let in as them.
    app.join(&mut ada, "dora", &[]).await;
    visitor
        .post("/api/v1/demo/sign-in", json!({ "username": "dora" }))
        .await
        .refused(404, "not_found");
    assert_eq!(visitor.cookie, None);

    // What was made for them is what the API makes for anyone: the tree,
    // the roles, what an AI may do where.
    let tree = ada.get("/api/v1/tree").await.ok();
    let node = |name: &str| {
        let found = tree["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["name"] == name)
            .unwrap_or_else(|| panic!("no node called {name}"));
        (id(&found["id"]), found.clone())
    };
    let (repository, shop) = node("shop");
    let (machine_node, _) = node(demo::MACHINE);
    let (_, staging) = node("shop (staging)");
    assert_eq!(shop["ai_policy"], "full");
    assert_eq!(staging["ai_policy"], "approval");
    assert_eq!(staging["environment"], "staging");
    // Ben is no reviewer and Chen has no sessions: each sees their own part.
    let mut ben = be(&app, "ben").await;
    let mut chen = be(&app, "chen").await;
    let may = |who: &Value, capability: &str| {
        who["capabilities"].as_array().is_some_and(|all| {
            all.iter()
                .any(|one| one["key"] == capability && one["effect"] == "allow")
        })
    };
    let simulate = |who: &str, node| format!("/api/v1/authz/simulate?account={who}&node={node}");
    let ben_id = id(&ben.get("/api/v1/me").await.ok()["id"]);
    let chen_id = id(&chen.get("/api/v1/me").await.ok()["id"]);
    let of_ben = ada
        .get(&simulate(&ben_id.to_string(), repository))
        .await
        .ok();
    let of_chen = ada
        .get(&simulate(&chen_id.to_string(), repository))
        .await
        .ok();
    assert!(
        may(&of_ben, "session.manage") && !may(&of_ben, "deliver.approve"),
        "{of_ben}"
    );
    assert!(
        may(&of_chen, "deliver.approve") && !may(&of_chen, "session.manage"),
        "{of_chen}"
    );
    // What Ben wrote down waits for someone who may say it holds.
    let home = ada.get("/api/v1/me/home").await.ok();
    assert_eq!(listed(&home["memory_for_me"]), 1, "{home}");

    // The stand-in machine: its repository is wherever this test has one,
    // and it comes by its code as the demonstration's own machine does —
    // by asking.
    let scratch = std::env::temp_dir().join(format!("pt-demo-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&scratch).unwrap();
    sh(
        &scratch,
        "git init -q --bare -b main origin.git && git clone -q origin.git seed 2>/dev/null && cd seed \
         && mkdir src && echo 'Monday to Friday: 9 to 18' > src/hours.txt && git add -A \
         && git -c user.name=t -c user.email=t@example.invalid commit -q -m first && git push -q origin HEAD:main",
    );
    let setup =
        json!({ "repository_url": format!("file://{}", scratch.join("origin.git").display()) });
    ada.put(&format!("/api/v1/nodes/{repository}/session-setup"), setup)
        .await
        .ok();
    let code = visitor.post("/api/v1/demo/machine", json!({})).await.ok();
    let code = code.as_str().expect("an enrolment code, as text");
    assert!(code.starts_with("pte1."), "{code}");
    let agent = ada
        .get(&format!("/api/v1/nodes/{machine_node}/agent"))
        .await
        .ok();
    let _machine = Machine::from_code(
        &url,
        machine_node,
        id(&agent["agent"]["id"]),
        code,
        Some(EXEC),
        None,
    );

    // Once it is there the story is told: a session's turns, a delivery,
    // and an AI that waits for a person.
    in_time(&mut visitor, "/api/v1/demo", |demo| {
        demo["story_told"] == true
    })
    .await;
    // A machine that is connected is not handed another code: that would put it out.
    visitor
        .post("/api/v1/demo/machine", json!({}))
        .await
        .refused(409, "not_now");

    let sessions = ben.get("/api/v1/sessions").await.ok();
    let mine: Vec<&Value> = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|session| session["mine"] == true)
        .collect();
    assert_eq!(mine.len(), 2, "{sessions}");
    let hours = mine
        .iter()
        .find(|session| session["name"] == "Open on Sundays")
        .expect("the session that changed the hours");
    let hours = ben
        .get(&format!("/api/v1/sessions/{}", id(&hours["id"])))
        .await
        .ok();
    assert_eq!(hours["turns"], 2, "{hours}");
    assert_eq!(hours["delivery"]["title"], "Open on Sundays");
    // Each turn is a commit on the session's branch, made by the machine.
    let timeline = ben.get("/api/v1/timeline").await.ok();
    let titles: Vec<&str> = timeline["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["title"].as_str())
        .collect();
    assert!(
        titles.contains(&"Open on Sundays") && titles.contains(&"Read the hours back"),
        "{timeline}"
    );

    // For the owner: the delivery to review, and the AI's request — which
    // Ben, whose AI asked, may not decide himself.
    let home = ada.get("/api/v1/me/home").await.ok();
    assert_eq!(listed(&home["deliveries_for_me"]), 1, "{home}");
    let waiting = in_time(&mut ada, "/api/v1/approvals", |queue| {
        listed(&queue["waiting"]) == 1
    })
    .await;
    let asked = &waiting["waiting"][0];
    assert_eq!(asked["by"]["ai"], true, "{asked}");
    assert_eq!(asked["by"]["session_name"], "Why was checkout slow?");
    assert_eq!(asked["can"]["decide"], true);
    let of_ben = ben.get("/api/v1/approvals").await.ok();
    assert!(
        of_ben["waiting"]
            .as_array()
            .unwrap()
            .iter()
            .all(|op| op["can"]["decide"] == false),
        "{of_ben}"
    );
    ada.post(
        &format!("/api/v1/operations/{}/approve", id(&asked["id"])),
        json!({}),
    )
    .await
    .ok();

    // It is all on record, and says how: that someone came in as a
    // demonstration lets them, and that a session was told something.
    let recorded = |kind: &'static str, key: &'static str, value: &'static str| {
        let pool = app.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM event WHERE type = $1 AND payload ->> $2 = $3",
            )
            .bind(kind)
            .bind(key)
            .bind(value)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert!(recorded("auth.login", "method", "demonstration").await >= 3);
    assert_eq!(recorded("session.told", "about", "demonstration").await, 3);

    // What would ask for a password elsewhere asks for a click here, and
    // is still asked: identity confirmed long ago is not confirmed.
    app.advance(Duration::minutes(11));
    let policy = format!("/api/v1/nodes/{repository}/ai-policy");
    ada.put(&policy, json!({ "policy": "approval" }))
        .await
        .refused(403, "reauth_required");
    ada.post("/api/v1/demo/confirm", json!({})).await.ok();
    ada.put(&policy, json!({ "policy": "approval" })).await.ok();
    assert_eq!(recorded("auth.reauth", "method", "demonstration").await, 1);
    // Nobody who is not signed in confirms anything.
    visitor
        .post("/api/v1/demo/confirm", json!({}))
        .await
        .refused(401, "not_signed_in");
    let _ = std::fs::remove_dir_all(scratch);
}

/// The way in without a password is a demonstration's: a server that is
/// not one has nothing at those addresses, whoever asks.
#[tokio::test]
async fn an_installation_has_no_way_in_without_a_password() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let mut visitor = app.visitor();
    assert_eq!(
        visitor.get("/api/v1/setup/status").await.ok()["demo"],
        false
    );
    visitor.get("/api/v1/demo").await.refused(404, "not_found");
    for who in [&mut visitor, &mut owner] {
        // The owner's own name, too.
        who.post("/api/v1/demo/sign-in", json!({ "username": "olivia" }))
            .await
            .refused(404, "not_found");
        who.post("/api/v1/demo/confirm", json!({}))
            .await
            .refused(404, "not_found");
        who.post("/api/v1/demo/machine", json!({}))
            .await
            .refused(404, "not_found");
    }
    let listed = |listing: &Value| {
        listing["paths"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|path| path.starts_with("/api/v1/demo"))
            .count()
    };
    assert_eq!(listed(&visitor.get("/api/v1/openapi.json").await.ok()), 0);
}

/// A database is a demonstration from its first start or never, and a
/// server that is not one will not run on one that is.
#[tokio::test]
async fn a_database_is_a_demonstration_from_the_start_or_never() {
    let now = OffsetDateTime::now_utc();
    let marked = |pool: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM demonstration")
            .fetch_one(&pool)
            .await
            .unwrap()
    };

    // One that people use: it does not become a demonstration by a setting.
    let app = TestApp::new().await;
    app.set_up().await;
    assert_eq!(demo::prepare(&app.pool, false, now).await, Ok(()));
    let refused = demo::prepare(&app.pool, true, now).await.unwrap_err();
    assert!(refused.contains("holds an installation"), "{refused}");
    assert_eq!(marked(app.pool.clone()).await, 0);

    // One that has never held anything: a demonstration from now on —
    // however often it is started as one, and never as anything else.
    let fresh = TestApp::new().await;
    assert_eq!(demo::prepare(&fresh.pool, true, now).await, Ok(()));
    assert_eq!(demo::prepare(&fresh.pool, true, now).await, Ok(()));
    assert_eq!(marked(fresh.pool.clone()).await, 1);
    let refused = demo::prepare(&fresh.pool, false, now).await.unwrap_err();
    assert!(refused.contains("a demonstration's"), "{refused}");
}
