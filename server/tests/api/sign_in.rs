//! First start, signing in, sessions.

use serde_json::json;
use time::Duration;

use crate::harness::{Client, PASSWORD, TestApp};

#[tokio::test]
async fn the_first_start_creates_the_administrator_and_the_root() {
    let app = TestApp::new().await;
    let mut visitor = app.visitor();
    assert_eq!(
        visitor.get("/api/v1/setup/status").await.ok()["initialized"],
        false
    );
    assert_eq!(
        visitor.get("/api/v1/auth/state").await.ok()["stage"],
        "none"
    );

    let code = pilottree_server::offer_setup_code(&app.pool, app.now())
        .await
        .unwrap()
        .unwrap();
    let body = |code: &str, password: &str, project: Option<&str>| json!({ "code": code, "username": "Olivia", "display_name": "Olivia", "password": password, "project_name": project });
    visitor
        .post(
            "/api/v1/setup/admin",
            body("AAAAA-AAAAA-AAAAA-AAAAA", PASSWORD, Some("P")),
        )
        .await
        .refused(403, "invalid_setup_code");
    visitor
        .post("/api/v1/setup/admin", body(&code, "short", Some("P")))
        .await
        .refused(400, "weak_password");
    visitor
        .post("/api/v1/setup/admin", body(&code, PASSWORD, None))
        .await
        .refused(400, "project_name_required");
    // A refused attempt does not use the code up. It is typed without dashes and in lower case here.
    let typed = code.replace('-', "").to_lowercase();
    let created = visitor
        .post(
            "/api/v1/setup/admin",
            body(&typed, PASSWORD, Some("Test project")),
        )
        .await
        .ok();
    assert_eq!(created["stage"], "enroll");

    // Until the second factor is set up, nothing else is available.
    visitor.get("/api/v1/me").await.refused(403, "wrong_stage");
    visitor
        .get("/api/v1/tree")
        .await
        .refused(403, "wrong_stage");
    let olivia = visitor.enroll("olivia").await;
    assert_eq!(olivia.recovery_codes.len(), 10);

    // The code worked once, and no new one is offered.
    app.visitor()
        .post("/api/v1/setup/admin", body(&code, PASSWORD, Some("Again")))
        .await
        .refused(403, "invalid_setup_code");
    assert!(
        pilottree_server::offer_setup_code(&app.pool, app.now())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        visitor.get("/api/v1/setup/status").await.ok()["initialized"],
        true
    );

    let me = visitor.get("/api/v1/me").await.ok();
    assert_eq!(me["username"], "olivia");
    assert_eq!(me["roles"], json!(["platform_admin", "project_owner"]));
    let tree = visitor.get("/api/v1/tree").await.ok();
    assert_eq!(tree["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(tree["nodes"][0]["name"], "Test project");
    assert_eq!(
        tree["nodes"][0]["ai_policy"], "approval",
        "the factory default asks a person first"
    );
    assert_eq!(tree["project_owner"], true);

    let types = app.event_types_since(0).await;
    assert_eq!(
        types,
        [
            "registry.applied",
            "setup.completed",
            "auth.totp_enrolled",
            "auth.login"
        ]
    );
}

#[tokio::test]
async fn signing_in_takes_a_password_and_then_a_second_factor() {
    let app = TestApp::new().await;
    let (_, olivia) = app.set_up().await;

    let mut client = app.visitor();
    let login =
        |password: &str, username: &str| json!({ "username": username, "password": password });
    client
        .post("/api/v1/auth/login", login("not the password", "olivia"))
        .await
        .refused(401, "invalid_credentials");
    // An unknown name is answered exactly as a wrong password is.
    client
        .post("/api/v1/auth/login", login(PASSWORD, "nobody"))
        .await
        .refused(401, "invalid_credentials");

    let first = client
        .post("/api/v1/auth/login", login(PASSWORD, "OLIVIA"))
        .await
        .ok();
    assert_eq!(first["stage"], "second_factor");
    client.get("/api/v1/me").await.refused(403, "wrong_stage");
    client
        .post("/api/v1/auth/login/totp", json!({ "code": "000000" }))
        .await
        .refused(401, "invalid_code");
    let before_second_factor = client.cookie.clone();
    let code = olivia.code(&app);
    client
        .post("/api/v1/auth/login/totp", json!({ "code": code }))
        .await
        .ok();
    assert_ne!(
        client.cookie, before_second_factor,
        "the session token changes with the privilege"
    );
    assert_eq!(client.get("/api/v1/me").await.ok()["username"], "olivia");

    // A code is good once.
    let mut again = app.visitor();
    again
        .post("/api/v1/auth/login", login(PASSWORD, "olivia"))
        .await
        .ok();
    again
        .post("/api/v1/auth/login/totp", json!({ "code": code }))
        .await
        .refused(401, "invalid_code");

    // So is a recovery code.
    let recovery = json!({ "code": olivia.recovery_codes[0] });
    again
        .post("/api/v1/auth/login/recovery", recovery.clone())
        .await
        .ok();
    assert_eq!(again.get("/api/v1/me").await.ok()["recovery_codes_left"], 9);
    let mut third = app.visitor();
    third
        .post("/api/v1/auth/login", login(PASSWORD, "olivia"))
        .await
        .ok();
    third
        .post("/api/v1/auth/login/recovery", recovery)
        .await
        .refused(401, "invalid_code");

    client.post("/api/v1/auth/logout", json!({})).await.ok();
    assert_eq!(client.cookie, None);
    client.get("/api/v1/me").await.refused(401, "not_signed_in");
}

#[tokio::test]
async fn too_many_failures_lock_the_account_for_a_while() {
    let app = TestApp::new().await;
    let (_, olivia) = app.set_up().await;
    let mut client = app.visitor();
    let wrong = json!({ "username": "olivia", "password": "not the password" });
    for _ in 0..5 {
        client
            .post("/api/v1/auth/login", wrong.clone())
            .await
            .refused(401, "invalid_credentials");
    }
    // Locked, even with the right password.
    let right = json!({ "username": "olivia", "password": PASSWORD });
    client
        .post("/api/v1/auth/login", right.clone())
        .await
        .refused(429, "locked_out");
    app.advance(Duration::minutes(16));
    client.post("/api/v1/auth/login", right).await.ok();
    client
        .post(
            "/api/v1/auth/login/totp",
            json!({ "code": olivia.code(&app) }),
        )
        .await
        .ok();

    // A failed second factor counts as well, and a success clears the count.
    let mut other = app.visitor();
    other
        .post(
            "/api/v1/auth/login",
            json!({ "username": "olivia", "password": PASSWORD }),
        )
        .await
        .ok();
    for _ in 0..4 {
        other
            .post("/api/v1/auth/login/totp", json!({ "code": "000000" }))
            .await
            .refused(401, "invalid_code");
    }
    other
        .post(
            "/api/v1/auth/login/totp",
            json!({ "code": olivia.code(&app) }),
        )
        .await
        .ok();
}

#[tokio::test]
async fn too_many_failures_from_one_address_lock_the_address_not_the_others() {
    let app = TestApp::new().await;
    let (_, olivia) = app.set_up().await;
    let mut attacker = app.visitor();
    attacker.ip = Some("203.0.113.7".to_owned());
    // Twenty usernames, one try each: no username is anywhere near its own lock.
    let events = app.events().await;
    for n in 0..20 {
        let body = json!({ "username": format!("guess{n}"), "password": "not the password" });
        attacker
            .post("/api/v1/auth/login", body)
            .await
            .refused(401, "invalid_credentials");
    }
    assert_eq!(app.events().await, events + 20);
    // From here the address is refused, even with a right password —
    // and what it tries is no longer written down.
    let right = json!({ "username": "olivia", "password": PASSWORD });
    for _ in 0..3 {
        let reply = attacker.post("/api/v1/auth/login", right.clone()).await;
        let wait = reply.body["error"]["details"]["retry_after_seconds"].as_i64();
        assert!(wait.is_some_and(|seconds| (1..=15 * 60).contains(&seconds)));
        reply.refused(429, "too_many_attempts");
    }
    assert_eq!(app.events().await, events + 20);

    // Someone else, somewhere else, is not affected.
    let mut owner = app.visitor();
    owner.ip = Some("198.51.100.20".to_owned());
    owner.post("/api/v1/auth/login", right.clone()).await.ok();
    owner
        .post(
            "/api/v1/auth/login/totp",
            json!({ "code": olivia.code(&app) }),
        )
        .await
        .ok();

    // The lock ends by itself.
    app.advance(Duration::minutes(16));
    attacker.post("/api/v1/auth/login", right).await.ok();
}

#[tokio::test]
async fn sessions_end_when_idle_when_old_and_when_told() {
    let app = TestApp::new().await;
    let (mut first, olivia) = app.set_up().await;

    // Idle for longer than the setting allows.
    app.advance(Duration::hours(13));
    first.get("/api/v1/me").await.refused(401, "not_signed_in");

    // Used regularly, a session still ends after its absolute lifetime.
    let mut second = Client::sign_in(&app, &olivia).await;
    for _ in 0..(30 * 24 / 6) - 1 {
        app.advance(Duration::hours(6));
        second.get("/api/v1/me").await.ok();
    }
    app.advance(Duration::hours(7));
    second.get("/api/v1/me").await.refused(401, "not_signed_in");

    // Changing the password ends the other sessions, not this one.
    let mut here = Client::sign_in(&app, &olivia).await;
    let mut there = Client::sign_in(&app, &olivia).await;
    assert_eq!(
        here.get("/api/v1/me/sessions").await.ok()["sessions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let change = json!({ "current": PASSWORD, "new": "another long and unusual phrase" });
    assert_eq!(
        here.post("/api/v1/me/password", change).await.ok()["other_sessions_ended"],
        1
    );
    there.get("/api/v1/me").await.refused(401, "not_signed_in");
    here.get("/api/v1/me").await.ok();
    here.post(
        "/api/v1/me/password",
        json!({ "current": PASSWORD, "new": "yet another long phrase" }),
    )
    .await
    .refused(403, "wrong_password");

    // One's own device can be signed out from another.
    let mut phone = app.visitor();
    phone
        .post(
            "/api/v1/auth/login",
            json!({ "username": "olivia", "password": "another long and unusual phrase" }),
        )
        .await
        .ok();
    phone
        .post(
            "/api/v1/auth/login/totp",
            json!({ "code": olivia.code(&app) }),
        )
        .await
        .ok();
    let sessions = here.get("/api/v1/me/sessions").await.ok();
    let other = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == false)
        .unwrap()["id"]
        .clone();
    here.delete(&format!("/api/v1/me/sessions/{}", other.as_str().unwrap()))
        .await
        .ok();
    phone.get("/api/v1/me").await.refused(401, "not_signed_in");
}

#[tokio::test]
async fn sensitive_actions_need_identity_confirmed_recently() {
    let app = TestApp::new().await;
    let (mut olivia_client, olivia) = app.set_up().await;
    let token = json!({ "name": "ci" });
    // Just signed in: confirmed.
    olivia_client
        .post("/api/v1/me/tokens", token.clone())
        .await
        .ok();
    app.advance(Duration::minutes(11));
    olivia_client
        .post("/api/v1/me/tokens", token.clone())
        .await
        .refused(403, "reauth_required");
    let state = olivia_client.get("/api/v1/auth/state").await.ok();
    assert!(state["reauth_valid_seconds"].is_null());

    let wrong = json!({ "password": PASSWORD, "code": "000000" });
    olivia_client
        .post("/api/v1/auth/reauth", wrong)
        .await
        .refused(401, "invalid_credentials");
    let wrong = json!({ "password": "not the password", "code": olivia.code(&app) });
    olivia_client
        .post("/api/v1/auth/reauth", wrong)
        .await
        .refused(401, "invalid_credentials");
    olivia_client.reauth(&olivia).await;
    olivia_client.post("/api/v1/me/tokens", token).await.ok();
    assert_eq!(
        olivia_client.get("/api/v1/me/tokens").await.ok()["tokens"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn the_second_factor_can_be_replaced_without_ever_being_without_one() {
    let app = TestApp::new().await;
    let (mut client, olivia) = app.set_up().await;
    app.advance(Duration::minutes(11));
    client
        .post("/api/v1/me/totp/begin", json!({}))
        .await
        .refused(403, "reauth_required");
    client.reauth(&olivia).await;
    let begun = client.post("/api/v1/me/totp/begin", json!({})).await.ok();

    // Started but not confirmed: the old app still signs in.
    Client::sign_in(&app, &olivia).await;

    let secret = data_encoding::BASE32_NOPAD
        .decode(begun["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let mut replaced = olivia.clone();
    replaced.secret = secret;
    client
        .post(
            "/api/v1/me/totp/confirm",
            json!({ "code": replaced.code(&app) }),
        )
        .await
        .ok();
    Client::sign_in(&app, &replaced).await;
    let mut old = app.visitor();
    old.post(
        "/api/v1/auth/login",
        json!({ "username": "olivia", "password": PASSWORD }),
    )
    .await
    .ok();
    old.post(
        "/api/v1/auth/login/totp",
        json!({ "code": olivia.code(&app) }),
    )
    .await
    .refused(401, "invalid_code");

    // New recovery codes replace the old ones.
    let mut fresh = Client::sign_in(&app, &replaced).await;
    let codes = fresh
        .post("/api/v1/me/recovery-codes", json!({}))
        .await
        .ok();
    assert_eq!(codes["recovery_codes"].as_array().unwrap().len(), 10);
    let mut with_old_code = app.visitor();
    with_old_code
        .post(
            "/api/v1/auth/login",
            json!({ "username": "olivia", "password": PASSWORD }),
        )
        .await
        .ok();
    let old_code = json!({ "code": olivia.recovery_codes[0] });
    with_old_code
        .post("/api/v1/auth/login/recovery", old_code)
        .await
        .refused(401, "invalid_code");
}
