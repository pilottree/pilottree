//! Passkeys as the second factor, with an authenticator in software.

use serde_json::{Value, json};
use time::Duration;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::Url;

use crate::harness::{Client, ORIGIN, PASSWORD, TestApp};
use crate::id;

fn origin() -> Url {
    Url::parse(ORIGIN).unwrap()
}

/// What a browser does with the options to create a passkey.
fn create(device: &mut SoftPasskey, options: &Value) -> Value {
    let options = serde_json::from_value(options.clone()).unwrap();
    serde_json::to_value(device.do_registration(origin(), options).unwrap()).unwrap()
}

/// What a browser does with a challenge for an existing passkey.
fn answer(device: &mut SoftPasskey, options: &Value) -> Value {
    let options = serde_json::from_value(options.clone()).unwrap();
    serde_json::to_value(device.do_authentication(origin(), options).unwrap()).unwrap()
}

/// A new account, at the point where it must set up a second factor.
async fn invited<'a>(app: &'a TestApp, admin: &mut Client<'_>, username: &str) -> Client<'a> {
    let invite = admin
        .post("/api/v1/admin/invites", json!({ "display_name": username }))
        .await
        .ok();
    let mut client = app.visitor();
    let body = json!({ "token": invite["token"], "username": username, "password": PASSWORD });
    let accepted = client.post("/api/v1/invites/accept", body).await.ok();
    assert_eq!(accepted["stage"], "enroll");
    client
}

async fn add_passkey(client: &mut Client<'_>, device: &mut SoftPasskey, name: &str) -> Value {
    let begun = client
        .post("/api/v1/me/passkeys/begin", json!({}))
        .await
        .ok();
    let credential = create(device, &begun["options"]);
    client
        .post(
            "/api/v1/me/passkeys/finish",
            json!({ "name": name, "credential": credential }),
        )
        .await
        .ok()
}

async fn password_step<'a>(app: &'a TestApp, username: &str) -> (Client<'a>, Value) {
    let mut client = app.visitor();
    let body = json!({ "username": username, "password": PASSWORD });
    let first = client.post("/api/v1/auth/login", body).await.ok();
    assert_eq!(first["stage"], "second_factor");
    (client, first)
}

#[tokio::test]
async fn an_account_can_have_a_passkey_as_its_only_second_factor() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let mut pat = invited(&app, &mut owner, "pat").await;
    let mut device = SoftPasskey::new(true);

    // Adding the passkey completes the sign-up, as an authenticator app would.
    let added = add_passkey(&mut pat, &mut device, "laptop").await;
    assert_eq!(added["stage"], "full");
    assert_eq!(added["recovery_codes"].as_array().unwrap().len(), 10);
    let me = pat.get("/api/v1/me").await.ok();
    assert_eq!(
        (me["has_totp"].clone(), me["passkeys"].clone()),
        (json!(false), json!(1))
    );

    // Signing in again: the password, then the passkey.
    pat.post("/api/v1/auth/logout", json!({})).await.ok();
    let (mut client, first) = password_step(&app, "pat").await;
    assert_eq!(first["methods"], json!(["passkey", "recovery_code"]));
    client.get("/api/v1/me").await.refused(403, "wrong_stage");
    let challenge = client
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let credential = answer(&mut device, &challenge["options"]);
    let events = app.events().await;
    let done = client
        .post(
            "/api/v1/auth/login/passkey",
            json!({ "credential": credential }),
        )
        .await
        .ok();
    assert_eq!(done["stage"], "full");
    assert_eq!(app.event_types_since(events).await, ["auth.login"]);
    client.get("/api/v1/me").await.ok();
    let listed = client.get("/api/v1/me/passkeys").await.ok();
    assert_eq!(listed["passkeys"][0]["name"], "laptop");
    assert!(listed["passkeys"][0]["last_used_at"].is_string());

    // There is no authenticator app to give a code from.
    let (mut other, _) = password_step(&app, "pat").await;
    other
        .post("/api/v1/auth/login/totp", json!({ "code": "123456" }))
        .await
        .refused(401, "invalid_code");
}

#[tokio::test]
async fn an_answer_is_good_for_one_challenge_and_one_account() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let mut device = SoftPasskey::new(true);
    let mut pat = invited(&app, &mut owner, "pat").await;
    add_passkey(&mut pat, &mut device, "laptop").await;
    let mut other_device = SoftPasskey::new(true);
    let mut sam = invited(&app, &mut owner, "sam").await;
    add_passkey(&mut sam, &mut other_device, "phone").await;

    let (mut client, _) = password_step(&app, "pat").await;
    // Without a challenge there is nothing to answer.
    let challenge = client
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let credential = answer(&mut device, &challenge["options"]);
    let (mut second, _) = password_step(&app, "pat").await;
    second
        .post(
            "/api/v1/auth/login/passkey",
            json!({ "credential": credential }),
        )
        .await
        .refused(409, "nothing_pending");
    // An answer to one challenge does not fit the next.
    second
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let events = app.events().await;
    second
        .post(
            "/api/v1/auth/login/passkey",
            json!({ "credential": credential }),
        )
        .await
        .refused(401, "invalid_passkey");
    assert_eq!(app.event_types_since(events).await, ["auth.login_failed"]);
    // ... and the failure used the challenge up.
    second
        .post(
            "/api/v1/auth/login/passkey",
            json!({ "credential": credential }),
        )
        .await
        .refused(409, "nothing_pending");
    // The real session still gets in, once.
    client
        .post(
            "/api/v1/auth/login/passkey",
            json!({ "credential": credential }),
        )
        .await
        .ok();

    // A challenge expires.
    let (mut late, _) = password_step(&app, "pat").await;
    let challenge = late
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let credential = answer(&mut device, &challenge["options"]);
    app.advance(Duration::minutes(6));
    late.post(
        "/api/v1/auth/login/passkey",
        json!({ "credential": credential }),
    )
    .await
    .refused(409, "nothing_pending");

    // Someone else's passkey is not among the ones the challenge allows:
    // their device has nothing to answer with, and their answer to their own
    // challenge is not accepted here.
    let (mut sam_session, _) = password_step(&app, "sam").await;
    let sam_challenge = sam_session
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let sam_answer = answer(&mut other_device, &sam_challenge["options"]);
    let (mut thief, _) = password_step(&app, "pat").await;
    let challenge = thief
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let options = serde_json::from_value(challenge["options"].clone()).unwrap();
    assert!(other_device.do_authentication(origin(), options).is_err());
    thief
        .post(
            "/api/v1/auth/login/passkey",
            json!({ "credential": sam_answer }),
        )
        .await
        .refused(401, "invalid_passkey");
}

#[tokio::test]
async fn a_passkey_confirms_identity_and_the_last_second_factor_cannot_be_removed() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let mut device = SoftPasskey::new(true);

    // Adding one to an existing account needs identity confirmed first.
    app.advance(Duration::minutes(11));
    owner
        .post("/api/v1/me/passkeys/begin", json!({}))
        .await
        .refused(403, "reauth_required");
    owner.reauth(&olivia).await;
    let added = add_passkey(&mut owner, &mut device, "security key").await;
    let passkey = id(&added["id"]);
    assert_eq!(added.get("recovery_codes"), None);
    // A device that already holds one is told so: the next registration
    // names the credentials to exclude.
    let begun = owner
        .post("/api/v1/me/passkeys/begin", json!({}))
        .await
        .ok();
    let excluded = &begun["options"]["publicKey"]["excludeCredentials"];
    assert_eq!(excluded.as_array().map(Vec::len), Some(1), "{begun}");

    // Later, the passkey alone confirms identity.
    app.advance(Duration::minutes(11));
    owner
        .post("/api/v1/me/recovery-codes", json!({}))
        .await
        .refused(403, "reauth_required");
    let challenge = owner
        .post("/api/v1/auth/passkey/challenge", json!({}))
        .await
        .ok();
    let credential = answer(&mut device, &challenge["options"]);
    owner
        .post(
            "/api/v1/auth/reauth/passkey",
            json!({ "credential": credential }),
        )
        .await
        .ok();
    owner
        .post("/api/v1/me/recovery-codes", json!({}))
        .await
        .ok();

    // With both an app and a passkey, either may go — but not both.
    owner.delete("/api/v1/me/totp").await.ok();
    owner
        .delete(&format!("/api/v1/me/passkeys/{passkey}"))
        .await
        .refused(409, "last_second_factor");
    owner
        .delete("/api/v1/me/totp")
        .await
        .refused(404, "not_found");
    let listed = owner.get("/api/v1/me/passkeys").await.ok();
    assert_eq!(listed["passkeys"].as_array().unwrap().len(), 1);

    // Resetting an account's credentials takes its passkeys too.
    let mut pat = invited(&app, &mut owner, "pat").await;
    let mut pats_device = SoftPasskey::new(true);
    add_passkey(&mut pat, &mut pats_device, "phone").await;
    let pat_id = id(&pat.get("/api/v1/me").await.ok()["id"]);
    owner
        .post(
            &format!("/api/v1/admin/accounts/{pat_id}/reset-credentials"),
            json!({}),
        )
        .await
        .ok();
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM credential_passkey WHERE account_id = $1")
            .bind(pat_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

/// A passkey is a second factor. An account that has only that, disabled
/// and enabled again, is an account like before — not one that is setting
/// up its second step, which whoever knows its password could finish.
#[tokio::test]
async fn an_account_with_only_a_passkey_is_not_handed_to_its_password_when_enabled_again() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let mut pat = invited(&app, &mut owner, "pat").await;
    let mut device = SoftPasskey::new(true);
    add_passkey(&mut pat, &mut device, "laptop").await;
    let pat_id = id(&pat.get("/api/v1/me").await.ok()["id"]);
    for what in ["disable", "enable"] {
        owner
            .post(
                &format!("/api/v1/admin/accounts/{pat_id}/{what}"),
                json!({}),
            )
            .await
            .ok();
    }
    let status: String = sqlx::query_scalar("SELECT status FROM account WHERE id = $1")
        .bind(pat_id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(status, "active");
    // The password alone still opens nothing: the second step is the passkey.
    let (_, first) = password_step(&app, "pat").await;
    assert_eq!(first["stage"], "second_factor");
}
