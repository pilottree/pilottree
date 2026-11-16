//! The platform's administration, and the event log.

use serde_json::json;
use time::Duration;

use crate::harness::{Client, PASSWORD, TestApp};
use crate::id;

#[tokio::test]
async fn an_invitation_works_once_until_it_expires_or_is_withdrawn() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let member = app.role_id("member").await;
    let accept = |token: &serde_json::Value, username: &str| json!({ "token": token, "username": username, "password": PASSWORD });

    let first = invite(&mut owner, member).await;
    assert!(
        first["url"]
            .as_str()
            .unwrap()
            .starts_with("https://tree.test/invite/")
    );
    let info = app
        .visitor()
        .get(&format!(
            "/api/v1/invites/{}",
            first["token"].as_str().unwrap()
        ))
        .await
        .ok();
    assert_eq!(
        info,
        json!({ "kind": "new", "display_name": "Nia", "username": null })
    );

    let mut nia = app.visitor();
    nia.post("/api/v1/invites/accept", accept(&first["token"], "olivia"))
        .await
        .refused(409, "username_taken");
    nia.post("/api/v1/invites/accept", accept(&first["token"], "n"))
        .await
        .refused(400, "invalid_username");
    let before = app.events().await;
    nia.post("/api/v1/invites/accept", accept(&first["token"], "nia"))
        .await
        .ok();
    assert_eq!(app.event_types_since(before).await, ["account.created"]);
    let nia_account = nia.enroll("nia").await;
    assert_eq!(nia.get("/api/v1/me").await.ok()["roles"], json!(["member"]));
    app.visitor()
        .post("/api/v1/invites/accept", accept(&first["token"], "nia2"))
        .await
        .refused(404, "not_found");

    let withdrawn = invite(&mut owner, member).await;
    assert_eq!(
        owner.get("/api/v1/admin/invites").await.ok()["invites"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    owner
        .delete(&format!("/api/v1/admin/invites/{}", id(&withdrawn["id"])))
        .await
        .ok();
    app.visitor()
        .post(
            "/api/v1/invites/accept",
            accept(&withdrawn["token"], "nia3"),
        )
        .await
        .refused(404, "not_found");

    let stale = invite(&mut owner, member).await;
    app.advance(Duration::hours(73));
    app.visitor()
        .post("/api/v1/invites/accept", accept(&stale["token"], "nia4"))
        .await
        .refused(404, "not_found");

    // The administrator never learns a password: resetting hands over a link.
    let mut owner = Client::sign_in(&app, &olivia).await;
    let reset = owner
        .post(
            &format!(
                "/api/v1/admin/accounts/{}/reset-credentials",
                nia_account.id
            ),
            json!({}),
        )
        .await
        .ok();
    nia.get("/api/v1/me").await.refused(401, "not_signed_in");
    app.visitor()
        .post(
            "/api/v1/auth/login",
            json!({ "username": "nia", "password": PASSWORD }),
        )
        .await
        .refused(401, "invalid_credentials");
    let info = app
        .visitor()
        .get(&format!(
            "/api/v1/invites/{}",
            reset["token"].as_str().unwrap()
        ))
        .await
        .ok();
    assert_eq!(info["kind"], "reset");
    assert_eq!(info["username"], "nia");
    let mut nia = app.visitor();
    let new_password = json!({ "token": reset["token"], "password": "a brand new long phrase" });
    nia.post("/api/v1/invites/accept", new_password).await.ok();
    nia.enroll("nia").await;
    assert_eq!(
        nia.get("/api/v1/me").await.ok()["roles"],
        json!(["member"]),
        "the account keeps what it had"
    );
    let notified = nia.get("/api/v1/me/notifications").await.ok();
    assert_eq!(
        notified["notifications"][0]["event"]["type"],
        "account.credentials_reset"
    );
    assert_eq!(notified["unread"], 1);
    nia.post("/api/v1/me/notifications/read", json!({}))
        .await
        .ok();
    assert_eq!(nia.get("/api/v1/me/notifications").await.ok()["unread"], 0);
}

async fn invite(owner: &mut Client<'_>, role: uuid::Uuid) -> serde_json::Value {
    owner
        .post(
            "/api/v1/admin/invites",
            json!({ "display_name": "Nia", "roles": [role] }),
        )
        .await
        .ok()
}

#[tokio::test]
async fn accounts_are_disabled_enabled_and_deleted_without_losing_the_last_of_anything() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let (mut mia, mia_account) = app.join(&mut owner, "mia", &["member"]).await;
    owner
        .grant(root, ("account", mia_account.id), "exec", "allow")
        .await
        .ok();
    owner
        .grant(root, ("ai_of", mia_account.id), "exec", "deny")
        .await
        .ok();

    let listed = owner.get("/api/v1/admin/accounts").await.ok();
    let row = listed["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["username"] == "mia")
        .unwrap()
        .clone();
    assert_eq!(
        (
            row["status"].as_str(),
            row["has_totp"].as_bool(),
            row["sessions"].as_i64()
        ),
        (Some("active"), Some(true), Some(1))
    );
    assert_eq!(
        owner
            .get(&format!(
                "/api/v1/admin/accounts/{}/sessions",
                mia_account.id
            ))
            .await
            .ok()["sessions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Disabling ends the sessions at once and closes the door.
    let account = |id, action: &str| format!("/api/v1/admin/accounts/{id}/{action}");
    assert_eq!(
        owner
            .post(&account(mia_account.id, "disable"), json!({}))
            .await
            .ok()["sessions_ended"],
        1
    );
    mia.get("/api/v1/me").await.refused(401, "not_signed_in");
    let login = json!({ "username": "mia", "password": PASSWORD });
    app.visitor()
        .post("/api/v1/auth/login", login.clone())
        .await
        .refused(401, "invalid_credentials");
    owner
        .post(&account(mia_account.id, "disable"), json!({}))
        .await
        .refused(409, "already_disabled");
    // A disabled account is not asked about; it is refused.
    owner
        .get(&format!(
            "/api/v1/authz/simulate?account={}&node={root}",
            mia_account.id
        ))
        .await
        .refused(403, "account_not_active");
    assert_eq!(
        owner
            .post(&account(mia_account.id, "enable"), json!({}))
            .await
            .ok()["status"],
        "active"
    );
    let mut mia = Client::sign_in(&app, &mia_account).await;

    // Nobody does this to themselves, and the last of a kind stays.
    owner
        .post(&account(olivia.id, "disable"), json!({}))
        .await
        .refused(409, "not_yourself");
    owner
        .delete(&format!("/api/v1/admin/accounts/{}", olivia.id))
        .await
        .refused(409, "not_yourself");
    owner
        .post(
            "/api/v1/admin/platform-admins",
            json!({ "account_id": mia_account.id }),
        )
        .await
        .ok();
    let mut mia_admin = Client::sign_in(&app, &mia_account).await;
    mia_admin
        .post(&account(olivia.id, "disable"), json!({}))
        .await
        .refused(409, "no_project_owner_left");
    mia_admin
        .delete(&format!("/api/v1/admin/accounts/{}", olivia.id))
        .await
        .refused(409, "no_project_owner_left");
    mia_admin
        .post(&account(olivia.id, "reset-credentials"), json!({}))
        .await
        .refused(409, "no_project_owner_left");
    owner.reauth(&olivia).await;
    owner
        .delete(&format!("/api/v1/admin/platform-admins/{}", mia_account.id))
        .await
        .ok();
    owner
        .delete(&format!("/api/v1/admin/platform-admins/{}", olivia.id))
        .await
        .refused(409, "last_platform_admin");
    mia.get("/api/v1/admin/accounts")
        .await
        .refused(403, "not_platform_admin");

    // Signing someone out everywhere, and one device.
    assert_eq!(
        owner
            .delete(&format!(
                "/api/v1/admin/accounts/{}/sessions",
                mia_account.id
            ))
            .await
            .ok()["sessions_ended"],
        2
    );
    mia.get("/api/v1/me").await.refused(401, "not_signed_in");

    // Deleting takes the grants along; the history stays.
    let before = app.events().await;
    let deleted = owner
        .delete(&format!("/api/v1/admin/accounts/{}", mia_account.id))
        .await
        .ok();
    assert_eq!(deleted["grants_revoked"], 2);
    assert_eq!(app.event_types_since(before).await, ["account.deleted"]);
    app.visitor()
        .post("/api/v1/auth/login", login)
        .await
        .refused(401, "invalid_credentials");
    let trail = owner
        .get("/api/v1/admin/events?type=account.deleted")
        .await
        .ok();
    assert_eq!(trail["events"][0]["payload"]["username"], "mia");
    assert_eq!(trail["events"][0]["actor"], "olivia");
}

#[tokio::test]
async fn settings_are_checked_and_take_effect() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    assert_eq!(
        owner.get("/api/v1/admin/settings").await.ok()["settings"]["lockout_threshold"],
        5
    );
    owner
        .patch("/api/v1/admin/settings", json!({ "lockout_threshold": 1 }))
        .await
        .refused(400, "invalid_setting");
    owner
        .patch("/api/v1/admin/settings", json!({ "no_such_setting": 1 }))
        .await
        .refused(400, "invalid_setting");
    owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "memory_approval": "whenever" }),
        )
        .await
        .refused(400, "invalid_setting");
    let before = app.events().await;
    let saved = owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "lockout_threshold": 3, "session_idle_minutes": 30 }),
        )
        .await
        .ok();
    assert_eq!(
        saved["changed"],
        json!(["lockout_threshold", "session_idle_minutes"])
    );
    assert_eq!(app.event_types_since(before).await, ["setting.changed"]);
    // Saving the same again changes nothing and says nothing.
    owner
        .patch("/api/v1/admin/settings", json!({ "lockout_threshold": 3 }))
        .await
        .ok();
    assert_eq!(app.event_types_since(before).await, ["setting.changed"]);

    let wrong = json!({ "username": "olivia", "password": "not the password" });
    for _ in 0..3 {
        app.visitor()
            .post("/api/v1/auth/login", wrong.clone())
            .await
            .refused(401, "invalid_credentials");
    }
    app.visitor()
        .post("/api/v1/auth/login", wrong)
        .await
        .refused(429, "locked_out");
    app.advance(Duration::minutes(31));
    owner.get("/api/v1/me").await.refused(401, "not_signed_in");
}

#[tokio::test]
async fn the_event_log_is_append_only_and_shows_tampering() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    owner.node(root, "folder", "one").await;
    owner.node(root, "folder", "two").await;

    let report = owner.get("/api/v1/admin/events/verify").await.ok();
    assert_eq!(report["intact"], true);
    assert_eq!(report["events"].as_i64().unwrap(), app.events().await);

    for statement in [
        "UPDATE event SET payload = '{}' WHERE seq = 2",
        "DELETE FROM event WHERE seq = 2",
        "TRUNCATE event CASCADE",
    ] {
        let error = sqlx::query(statement).execute(&app.pool).await.unwrap_err();
        assert!(
            error.to_string().contains("append-only"),
            "{statement}: {error}"
        );
    }

    // Someone with the database to themselves can still rewrite a row — and it shows.
    let mut conn = app.pool.acquire().await.unwrap();
    sqlx::query("ALTER TABLE event DISABLE TRIGGER event_is_append_only")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("UPDATE event SET payload = '{\"username\": \"mallory\"}' WHERE seq = 2")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE event ENABLE TRIGGER event_is_append_only")
        .execute(&mut *conn)
        .await
        .unwrap();
    let report = owner.get("/api/v1/admin/events/verify").await.ok();
    assert_eq!(
        (report["intact"].as_bool(), report["broken_at"].as_i64()),
        (Some(false), Some(2))
    );

    // Removing a row from the middle shows at the row after it.
    sqlx::query("ALTER TABLE event DISABLE TRIGGER event_is_append_only")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("UPDATE event SET payload = (SELECT payload FROM event WHERE seq = 1) WHERE false")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("DELETE FROM event WHERE seq = 2")
        .execute(&mut *conn)
        .await
        .unwrap();
    let report = owner.get("/api/v1/admin/events/verify").await.ok();
    assert_eq!(report["broken_at"], 3);

    let health = owner.get("/api/v1/admin/health").await.ok();
    assert_eq!(health["nodes"], 3);
    assert!(health["project_owner_missing_from"].is_null());
}

#[tokio::test]
async fn an_administrator_locked_out_gets_back_in_from_the_host() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    // What `pt admin recover` does.
    let mut conn = app.pool.acquire().await.unwrap();
    let code = pilottree_server::accounts::new_setup_code(&mut conn, "recover", app.now())
        .await
        .unwrap();
    assert_eq!(
        app.visitor().get("/api/v1/setup/status").await.ok()["recovery_pending"],
        true
    );

    let mut rita = app.visitor();
    let body =
        json!({ "code": code, "username": "rita", "display_name": "Rita", "password": PASSWORD });
    rita.post("/api/v1/setup/admin", body.clone()).await.ok();
    rita.enroll("rita").await;
    app.visitor()
        .post("/api/v1/setup/admin", body)
        .await
        .refused(403, "invalid_setup_code");

    // A platform administrator, and nothing on the tree.
    assert_eq!(
        rita.get("/api/v1/me").await.ok()["roles"],
        json!(["platform_admin"])
    );
    rita.get("/api/v1/admin/accounts").await.ok();
    assert_eq!(rita.get("/api/v1/tree").await.ok()["nodes"], json!([]));
    // The administrators already there are told.
    let notified = owner.get("/api/v1/me/notifications").await.ok();
    assert_eq!(
        notified["notifications"][0]["event"]["type"],
        "admin.recovered"
    );
}
