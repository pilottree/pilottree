//! What a review before the first release found, each held by a test of
//! the thing that was wrong.

use serde_json::{Value, json};
use time::Duration;

use crate::harness::{PASSWORD, SESSION_COOKIE, TestApp};

/// A node's session setup carries a command that runs in the sessions
/// other people start there, as them. It is said by a person at the
/// console who has just confirmed who they are — as a node's deployment
/// commands are — and never by a token.
#[tokio::test]
async fn what_runs_in_other_peoples_sessions_is_not_said_by_a_token_or_in_passing() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let repository = owner.node(root, "repository", "app").await;
    let path = format!("/api/v1/nodes/{repository}/session-setup");
    let setup = json!({ "command": "echo hello" });
    owner.put(&path, setup.clone()).await.ok();

    let token = owner
        .post("/api/v1/me/tokens", json!({ "name": "script" }))
        .await
        .ok();
    let mut script = app.visitor();
    script.bearer = Some(token["token"].as_str().unwrap().to_owned());
    script.get(&path).await.ok();
    script
        .put(&path, setup.clone())
        .await
        .refused(403, "not_with_a_token");
    script.delete(&path).await.refused(403, "not_with_a_token");

    app.advance(Duration::minutes(11));
    owner
        .put(&path, setup.clone())
        .await
        .refused(403, "reauth_required");
    owner.delete(&path).await.refused(403, "reauth_required");
    // So are an invitation — which can carry any role — and moving a node
    // to where it inherits something else.
    owner
        .post("/api/v1/admin/invites", json!({ "display_name": "x" }))
        .await
        .refused(403, "reauth_required");
    owner
        .post(
            &format!("/api/v1/nodes/{repository}/move"),
            json!({ "parent_id": root }),
        )
        .await
        .refused(403, "reauth_required");
    owner.reauth(&olivia).await;
    owner.put(&path, setup).await.ok();
    owner.delete(&path).await.ok();
}

/// A node is of the environment the nearest node at or above it names. A
/// secret defined below a production folder is production's, whatever
/// the node it is defined on says of itself — and is given to no session.
#[tokio::test]
async fn a_secret_below_production_is_productions() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    owner
        .put(
            "/api/v1/environments/production",
            json!({ "name": "Production", "is_production": true }),
        )
        .await
        .ok();
    let live = owner.node(root, "folder", "live").await;
    owner
        .patch(
            &format!("/api/v1/nodes/{live}"),
            json!({ "environment": "production" }),
        )
        .await
        .ok();
    // Says nothing of itself: it is production because of where it is.
    let inner = owner.node(live, "folder", "inner").await;
    let elsewhere = owner.node(root, "folder", "elsewhere").await;
    for (node, name) in [(inner, "INNER_KEY"), (elsewhere, "DEV_KEY")] {
        owner
            .post(
                &format!("/api/v1/nodes/{node}/secrets"),
                json!({ "name": name, "backend": "sops", "locator": "app.enc.yaml#K" }),
            )
            .await
            .ok();
    }
    let given = |options: Value| -> Vec<String> {
        options["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap().to_owned())
            .collect()
    };
    let at = |node| format!("/api/v1/sessions/options?node={node}");
    assert_eq!(given(owner.get(&at(elsewhere)).await.ok()), ["DEV_KEY"]);
    assert!(
        given(owner.get(&at(inner)).await.ok()).is_empty(),
        "a secret defined below a production folder would be given to a session"
    );
}

/// What was decided about permissions on a node goes with the node:
/// deleting one that carries a denial, an AI policy, a stop or a rule —
/// and making it again — would undo them. It takes what undoing them takes.
#[tokio::test]
async fn a_node_that_carries_decisions_is_not_deleted_by_managing_nodes_alone() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let area = owner.node(root, "folder", "area").await;
    let (mut dana, dana_person) = app.join(&mut owner, "dana", &["member"]).await;
    owner
        .grant(area, ("account", dana_person.id), "node.manage", "allow")
        .await
        .ok();

    // A plain node below what she manages: hers to delete.
    let plain = owner.node(area, "folder", "plain").await;
    dana.delete(&format!("/api/v1/nodes/{plain}")).await.ok();

    // One for each kind of decision.
    let mut carrying = Vec::new();
    for name in ["policy", "grant", "stop", "rule"] {
        carrying.push((name, owner.node(area, "folder", name).await));
    }
    let of = |name: &str| carrying.iter().find(|(n, _)| *n == name).unwrap().1;
    owner
        .put(
            &format!("/api/v1/nodes/{}/ai-policy", of("policy")),
            json!({ "policy": "off" }),
        )
        .await
        .ok();
    owner
        .grant(of("grant"), ("account", dana_person.id), "exec", "deny")
        .await
        .ok();
    owner
        .post(
            &format!("/api/v1/nodes/{}/halt", of("stop")),
            json!({ "reason": "a test" }),
        )
        .await
        .ok();
    owner
        .post(
            &format!("/api/v1/nodes/{}/command-rules", of("rule")),
            json!({ "pattern": "rm **", "effect": "deny" }),
        )
        .await
        .ok();
    for (name, node) in &carrying {
        let reply = dana.delete(&format!("/api/v1/nodes/{node}")).await;
        assert_eq!(
            (reply.status.as_u16(), reply.body["error"]["code"].as_str()),
            (403, Some("carries_decisions")),
            "{name}: {}",
            reply.body
        );
    }
    // Whoever has the say over grants there deletes it, decisions and all.
    for (_, node) in &carrying {
        owner.delete(&format!("/api/v1/nodes/{node}")).await.ok();
    }
}

/// Resetting someone's credentials shuts every way in, their tokens too;
/// and the current password is not guessed without limit by whoever holds
/// a session.
#[tokio::test]
async fn shutting_someone_out_shuts_their_tokens_and_a_password_is_not_guessed_from_inside() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let (mut dana, dana_person) = app.join(&mut owner, "dana", &["member"]).await;
    let token = dana
        .post("/api/v1/me/tokens", json!({ "name": "script" }))
        .await
        .ok();
    let mut script = app.visitor();
    script.bearer = Some(token["token"].as_str().unwrap().to_owned());
    script.get("/api/v1/me").await.ok();

    // Five wrong guesses at the current password, and the account is
    // locked for a while — for the right one as well.
    for _ in 0..5 {
        dana.post(
            "/api/v1/me/password",
            json!({ "current": "not it at all", "new": "another long and unusual phrase" }),
        )
        .await
        .refused(403, "wrong_password");
    }
    dana.post(
        "/api/v1/me/password",
        json!({ "current": PASSWORD, "new": "another long and unusual phrase" }),
    )
    .await
    .refused(429, "locked_out");

    owner.reauth(&olivia).await;
    owner
        .post(
            &format!(
                "/api/v1/admin/accounts/{}/reset-credentials",
                dana_person.id
            ),
            json!({}),
        )
        .await
        .ok();
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_token WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(dana_person.id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        live, 0,
        "a token outlived the reset of its account's credentials"
    );
}

/// An explanation of what someone may do names nodes — the ones whoever
/// asks may see, and no others.
#[tokio::test]
async fn an_explanation_names_only_nodes_its_reader_may_see() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let area = owner.node(root, "folder", "area").await;
    owner.node(root, "folder", "kept-from-eve").await;
    let (mut eve, eve_person) = app.join(&mut owner, "eve", &[]).await;
    owner
        .grant(area, ("account", eve_person.id), "view", "allow")
        .await
        .ok();
    let shown = eve
        .get(&format!(
            "/api/v1/authz/simulate?account={}&node={area}",
            eve_person.id
        ))
        .await
        .ok();
    let text = shown.to_string();
    assert!(text.contains("area"), "{text}");
    assert!(!text.contains("kept-from-eve"), "{text}");
}

/// Who a request is from, and where from.
#[tokio::test]
async fn a_request_is_not_taken_for_the_consoles_or_for_another_address_by_what_it_says() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let last_attempt = || async {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT ip FROM login_attempt ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&app.pool)
        .await
        .unwrap()
    };
    let wrong = json!({ "username": "olivia", "password": "not her password at all" });

    // Behind a proxy the address is the one the proxy wrote — the last —
    // not whatever the request came with before it; and nothing that is no
    // address is kept as one.
    let mut visitor = app.visitor();
    visitor.ip = Some("203.0.113.9, 198.51.100.7".to_owned());
    visitor
        .post("/api/v1/auth/login", wrong.clone())
        .await
        .refused(401, "invalid_credentials");
    assert_eq!(last_attempt().await.as_deref(), Some("198.51.100.7"));
    visitor.ip = Some("<script>alert(1)</script>".to_owned());
    visitor
        .post("/api/v1/auth/login", wrong)
        .await
        .refused(401, "invalid_credentials");
    assert_eq!(last_attempt().await, None);

    // A page somewhere else does not get past "this did not come from the
    // console" by sending a token, its own or a monitoring tool's.
    let token = owner
        .post("/api/v1/me/tokens", json!({ "name": "script" }))
        .await
        .ok();
    let mut elsewhere = app.visitor();
    elsewhere.origin = Some("https://elsewhere.test".to_owned());
    for bearer in [token["token"].as_str().unwrap(), "pth_made-up"] {
        elsewhere.bearer = Some(bearer.to_owned());
        elsewhere
            .post("/api/v1/work-items", json!({}))
            .await
            .refused(403, "cross_site");
    }
    // The same token from a program, which names no origin, is the token's.
    elsewhere.origin = None;
    elsewhere.bearer = Some(token["token"].as_str().unwrap().to_owned());
    elsewhere.get("/api/v1/me").await.ok();

    // A browser that sends two session cookies was handed one by a page
    // that is not the console: neither is believed.
    let mine = owner.cookie.clone().unwrap();
    owner.get("/api/v1/me").await.ok();
    // (Whichever of the two comes first.)
    for two in [
        format!("planted; {SESSION_COOKIE}={mine}"),
        format!("{mine}; {SESSION_COOKIE}=planted"),
    ] {
        owner.cookie = Some(two);
        owner.get("/api/v1/me").await.refused(401, "not_signed_in");
    }
    owner.cookie = Some(mine);
    owner.get("/api/v1/me").await.ok();
}

/// The record is a chain: an event's place in it is its own only while
/// nothing else is being appended, which a transaction sees to. An event
/// appended on a connection that is in none would, once in a while, take
/// the place of someone else's — whose request would then fail. It is
/// refused every time instead.
#[tokio::test]
async fn an_event_is_appended_in_a_transaction_or_not_at_all() {
    use pilottree_server::authz::{Permit, Via};
    use pilottree_server::events;

    let app = TestApp::new().await;
    let permit = Permit::system(Via::System);
    let before = app.events().await;
    let mut loose = app.pool.acquire().await.unwrap();
    let refused = events::append(
        &mut loose,
        &permit,
        "auth.logout",
        None,
        json!({}),
        app.now(),
    )
    .await;
    assert!(refused.is_err());
    assert_eq!(app.events().await, before);

    let mut tx = app.pool.begin().await.unwrap();
    events::append(&mut tx, &permit, "auth.logout", None, json!({}), app.now())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(app.events().await, before + 1);
}
