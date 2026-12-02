//! The server's own version, from the console: it asks its host and reads
//! the answer, and can ask for nothing but the two things there are.

use serde_json::{Value, json};
use time::Duration;

use crate::harness::{Client, TestApp};

/// What the host would have written.
fn host_says(app: &TestApp, lines: &str) {
    let dir = app.state.config.update_dir.clone().unwrap();
    std::fs::write(dir.join("says/status"), lines).unwrap();
}

fn asked(app: &TestApp) -> Vec<String> {
    let dir = app.state.config.update_dir.clone().unwrap();
    let mut names: Vec<String> = std::fs::read_dir(dir.join("ask"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The host took up what was asked.
fn taken_up(app: &TestApp) {
    let dir = app.state.config.update_dir.clone().unwrap();
    for name in asked(app) {
        std::fs::remove_file(dir.join("ask").join(name)).unwrap();
    }
}

async fn update(client: &mut Client<'_>) -> Value {
    client.get("/api/v1/admin/update").await.ok()
}

#[tokio::test]
async fn a_server_without_a_host_to_ask_only_says_which_version_runs() {
    // A demonstration, or a server run some other way: nowhere to ask.
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    assert_eq!(
        update(&mut owner).await,
        json!({ "version": pilottree_server::VERSION, "host": false, "offered": false, "said": null, "asked": null })
    );
    let before = app.events().await;
    owner
        .post("/api/v1/admin/update/check", json!({}))
        .await
        .refused(409, "update_not_offered");
    owner
        .post("/api/v1/admin/update", json!({}))
        .await
        .refused(409, "update_not_offered");
    assert_eq!(app.event_types_since(before).await, Vec::<String>::new());
}

#[tokio::test]
async fn nothing_is_asked_of_a_host_where_nothing_was_set_up_to_answer() {
    let app = TestApp::with_update_dir().await;
    let (mut owner, _) = app.set_up().await;
    // The directories are there, as every installation's are, and nobody
    // on the host has said that anything watches them.
    let seen = update(&mut owner).await;
    assert_eq!(
        (&seen["host"], &seen["offered"], &seen["said"]),
        (&json!(true), &json!(false), &Value::Null)
    );
    for lines in [
        // Someone looked by hand once: that is not something that watches.
        "installed 0.2.0\nnewest 0.2.0\nnewer no\nwatched no\nstate idle\nchanged 1\n",
        // Nothing that can be read.
        "watched yes\n",
        "",
    ] {
        host_says(&app, lines);
        assert_eq!(update(&mut owner).await["offered"], false, "{lines:?}");
        let before = app.events().await;
        owner
            .post("/api/v1/admin/update/check", json!({}))
            .await
            .refused(409, "update_not_offered");
        assert_eq!(asked(&app), Vec::<String>::new());
        assert_eq!(app.event_types_since(before).await, Vec::<String>::new());
    }
}

#[tokio::test]
async fn an_administrator_asks_the_host_to_look_and_then_to_install_and_nothing_else_can_be_asked()
{
    let app = TestApp::with_update_dir().await;
    let (mut owner, olivia) = app.set_up().await;
    let (mut eve, _) = app.join(&mut owner, "eve", &["member"]).await;
    let now = app.now().unix_timestamp();
    host_says(
        &app,
        &format!("installed 0.2.0\nwatched yes\nstate idle\nchanged {now}\n"),
    );
    let seen = update(&mut owner).await;
    assert_eq!(
        seen,
        json!({
            "version": pilottree_server::VERSION, "host": true, "offered": true, "asked": null,
            "said": {
                "installed": "0.2.0", "newest": null, "newer": false, "checked_at": null, "before": null,
                "state": "idle", "changed_at": seen["said"]["changed_at"], "error": null, "detail": null,
            },
        })
    );
    assert!(seen["said"]["changed_at"].as_str().unwrap().ends_with('Z'));

    // Not someone who does not administer the platform — not even to look.
    eve.get("/api/v1/admin/update")
        .await
        .refused(403, "not_platform_admin");
    eve.post("/api/v1/admin/update/check", json!({}))
        .await
        .refused(403, "not_platform_admin");
    eve.post("/api/v1/admin/update", json!({}))
        .await
        .refused(403, "not_platform_admin");
    assert_eq!(asked(&app), Vec::<String>::new());

    // Nothing newer is known: there is nothing to install, only to look for.
    owner
        .post("/api/v1/admin/update", json!({}))
        .await
        .refused(409, "update_nothing_newer");
    assert_eq!(asked(&app), Vec::<String>::new());

    // To look: a file, empty, named for what is asked — whatever is sent along.
    let before = app.events().await;
    let reply = owner
        .post(
            "/api/v1/admin/update/check",
            json!({ "version": "0.0.1", "from": "https://elsewhere.example/", "what": "update" }),
        )
        .await
        .ok();
    assert_eq!(reply, json!({ "asked": "check" }));
    assert_eq!(asked(&app), ["check"]);
    let dir = app.state.config.update_dir.clone().unwrap();
    assert_eq!(std::fs::read(dir.join("ask/check")).unwrap(), b"");
    assert_eq!(
        app.event_types_since(before).await,
        ["server.update_check_requested"]
    );
    let seen = update(&mut owner).await;
    assert_eq!(seen["asked"]["what"], "check");
    assert!(seen["asked"]["at"].is_string());

    // The host looked, and there is a newer one.
    taken_up(&app);
    host_says(
        &app,
        &format!(
            "installed 0.2.0\nnewest 0.3.0\nnewer yes\nchecked {now}\nwatched yes\nstate idle\nchanged {now}\n"
        ),
    );
    let seen = update(&mut owner).await;
    assert_eq!(
        (
            &seen["said"]["newest"],
            &seen["said"]["newer"],
            &seen["asked"]
        ),
        (&json!("0.3.0"), &json!(true), &Value::Null)
    );

    // To install it, the administrator says again who they are.
    app.advance(Duration::minutes(11));
    owner
        .post("/api/v1/admin/update", json!({}))
        .await
        .refused(403, "reauth_required");
    assert_eq!(asked(&app), Vec::<String>::new());
    owner.reauth(&olivia).await;
    let before = app.events().await;
    let reply = owner
        .post(
            "/api/v1/admin/update",
            json!({ "version": "0.0.1", "from": "https://elsewhere.example/" }),
        )
        .await
        .ok();
    assert_eq!(reply, json!({ "asked": "update" }));
    assert_eq!(asked(&app), ["update"]);
    assert_eq!(std::fs::read(dir.join("ask/update")).unwrap(), b"");
    assert_eq!(
        app.event_types_since(before).await,
        ["server.update_requested"]
    );
    let recorded: Value = sqlx::query_scalar("SELECT payload FROM event ORDER BY seq DESC LIMIT 1")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(
        recorded,
        json!({ "running": pilottree_server::VERSION, "newest": "0.3.0" })
    );
    assert_eq!(update(&mut owner).await["asked"]["what"], "update");

    // Not through an API token, an administrator's or not: a token is about the tree.
    let token = owner
        .post("/api/v1/me/tokens", json!({ "name": "script" }))
        .await
        .ok();
    let mut script = app.visitor();
    script.bearer = Some(token["token"].as_str().unwrap().to_owned());
    taken_up(&app);
    let reply = script.post("/api/v1/admin/update/check", json!({})).await;
    assert_eq!(reply.status.as_u16(), 403, "{}", reply.body);
    let reply = script.post("/api/v1/admin/update", json!({})).await;
    assert_eq!(reply.status.as_u16(), 403, "{}", reply.body);
    assert_eq!(asked(&app), Vec::<String>::new());
}

#[tokio::test]
async fn what_the_host_says_is_passed_on_only_as_what_it_may_say() {
    let app = TestApp::with_update_dir().await;
    let (mut owner, _) = app.set_up().await;
    let now = app.now().unix_timestamp();
    // A failure, with the host's own words.
    host_says(
        &app,
        &format!(
            "installed 0.2.0\nnewest 0.3.0\nnewer yes\nchecked {now}\nwatched yes\nstate failed\nchanged {now}\n\
             error pull\ndetail registry.example/pilottree: denied\n"
        ),
    );
    let said = update(&mut owner).await["said"].clone();
    assert_eq!(
        (&said["state"], &said["error"], &said["detail"]),
        (
            &json!("failed"),
            &json!("pull"),
            &json!("registry.example/pilottree: denied")
        )
    );
    // It is being replaced right now.
    host_says(
        &app,
        &format!(
            "installed 0.2.0\nnewest 0.3.0\nnewer yes\nwatched yes\nstate starting\nchanged {now}\n"
        ),
    );
    assert_eq!(update(&mut owner).await["said"]["state"], "starting");
    // And an hour and more later it is not: whatever was doing it is gone.
    app.advance(Duration::seconds(
        pilottree_server::update::GIVEN_UP_AFTER + 1,
    ));
    let said = update(&mut owner).await["said"].clone();
    assert_eq!(
        (&said["state"], &said["error"]),
        (&json!("failed"), &json!("gave-up"))
    );

    // What is not a version, a state or a reason is not passed on as one.
    host_says(
        &app,
        "installed <img src=x>\nnewest 9.9.9; rm -rf /\nnewer yes\nwatched yes\nstate idle\nerror <b>\ndetail \u{1b}[31mred\n",
    );
    let said = update(&mut owner).await["said"].clone();
    assert_eq!(
        (
            &said["installed"],
            &said["newest"],
            &said["error"],
            &said["detail"]
        ),
        (&Value::Null, &Value::Null, &Value::Null, &Value::Null)
    );
}
