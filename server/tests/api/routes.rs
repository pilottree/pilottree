//! Every route, against the people its policy excludes.

use std::collections::BTreeSet;

use pilottree_server::authz::Stage;
use pilottree_server::http::Policy;
use serde_json::json;
use time::Duration;
use uuid::Uuid;

use crate::harness::{Client, PASSWORD, TestApp};

/// A route's path with something in each placeholder.
fn concrete(path: &str) -> String {
    path.split('/')
        .map(|part| match part {
            "{token}" => "no-such-token".to_owned(),
            "{key}" => "no-such-key".to_owned(),
            part if part.starts_with('{') => Uuid::new_v4().to_string(),
            part => part.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
async fn every_route_declares_who_may_call_it_and_refuses_the_rest() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let (mut member, _) = app.join(&mut owner, "mia", &["member"]).await;
    // Mia's identity was confirmed when she signed up; let that lapse.
    app.advance(Duration::minutes(11));

    // Mia again, stopped after the password.
    let mut half = app.visitor();
    half.post(
        "/api/v1/auth/login",
        json!({ "username": "mia", "password": PASSWORD }),
    )
    .await
    .ok();

    let routes = pilottree_server::api::api().routes;
    assert!(routes.len() > 60, "the route table is the whole API");
    let mut seen = BTreeSet::new();
    for route in &routes {
        assert!(
            seen.insert((route.method, route.path)),
            "{} {} is registered twice",
            route.method,
            route.path
        );
        assert!(
            !route.summary.is_empty(),
            "{} {} has no summary",
            route.method,
            route.path
        );
        let path = concrete(route.path);
        let body = (route.method != "GET" && route.method != "DELETE").then(|| json!({}));
        let label = format!("{} {}", route.method, route.path);

        // Nobody.
        let reply = app
            .visitor()
            .request(route.method, &path, body.clone())
            .await;
        if route.policy == Policy::Public {
            assert_ne!(reply.status.as_u16(), 401, "{label} is public");
        } else {
            assert_eq!(
                reply.status.as_u16(),
                401,
                "{label} without signing in: {}",
                reply.body
            );
        }

        // Someone who has only given a password.
        if matches!(route.policy, Policy::SignedIn | Policy::Platform) {
            let reply = half.request(route.method, &path, body.clone()).await;
            assert_eq!(
                reply.body["error"]["code"], "wrong_stage",
                "{label} half signed in"
            );
        }

        // A signed-in member who administers nothing. (Signing out would end the experiment.)
        if route.path.ends_with("/auth/logout") {
            continue;
        }
        let reply = member.request(route.method, &path, body.clone()).await;
        let code = reply.body["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        match route.policy {
            Policy::Platform => assert_eq!(code, "not_platform_admin", "{label} as a member"),
            Policy::At(Stage::SecondFactor) => {
                assert_eq!(code, "wrong_stage", "{label} when fully signed in")
            }
            Policy::SignedIn if route.reauth => {
                assert_eq!(code, "reauth_required", "{label} without confirming")
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn a_request_from_another_site_is_refused() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let new_node = json!({ "parent_id": root, "type": "folder", "name": "x" });

    owner.origin = Some("https://evil.test".to_owned());
    owner
        .post("/api/v1/nodes", new_node.clone())
        .await
        .refused(403, "cross_site");
    // Reading is not changing.
    owner.get("/api/v1/tree").await.ok();
    // The same origin in another case is the same origin.
    owner.origin = Some("HTTPS://TREE.TEST".to_owned());
    owner.post("/api/v1/nodes", new_node).await.ok();
}

#[tokio::test]
async fn an_unknown_address_under_api_is_an_api_error() {
    let app = TestApp::new().await;
    app.visitor()
        .get("/api/v1/nothing-here")
        .await
        .refused(404, "not_found");
    assert_eq!(app.visitor().get("/healthz").await.body, "ok");
    assert_eq!(app.visitor().get("/readyz").await.body, "ready");
    let listing = app.visitor().get("/api/v1/openapi.json").await.ok();
    assert_eq!(
        listing["paths"]["/api/v1/nodes/{id}/grants"]["post"]["x-reauth"],
        true
    );
}

#[tokio::test]
async fn an_api_token_narrows_what_its_account_may_do_and_never_adds() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let inside = owner.node(root, "folder", "inside").await;
    let outside = owner.node(root, "folder", "outside").await;

    let scope = json!({ "name": "ci", "capabilities": ["view", "node.manage"], "node_id": inside, "expires_in_days": 30 });
    let created = owner.post("/api/v1/me/tokens", scope).await.ok();
    let token = created["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("pt_"));
    let mut ci = Client {
        app: &app,
        cookie: None,
        bearer: Some(token),
        origin: None,
        ip: None,
    };

    ci.node(inside, "folder", "made by ci").await;
    let new_node = |parent| json!({ "parent_id": parent, "type": "folder", "name": "nope" });
    ci.post("/api/v1/nodes", new_node(outside))
        .await
        .refused(403, "forbidden");
    // The owner may read the audit trail there; the token was not given that.
    ci.get(&format!("/api/v1/events?node={inside}"))
        .await
        .refused(403, "forbidden");

    let tree = ci.get("/api/v1/tree").await.ok();
    let names: Vec<&str> = tree["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert_eq!(names, ["inside", "made by ci"]);
    assert_eq!(tree["project_owner"], false);

    // Nothing that needs a person.
    ci.grant(inside, ("account", Uuid::new_v4()), "view", "allow")
        .await
        .refused(403, "not_with_a_token");
    ci.get("/api/v1/admin/accounts")
        .await
        .refused(403, "not_platform_admin");
    ci.post(
        "/api/v1/me/password",
        json!({ "current": PASSWORD, "new": "another long and unusual phrase" }),
    )
    .await
    .refused(403, "not_with_a_token");

    let mut forged = Client {
        app: &app,
        cookie: None,
        bearer: Some("pt_not-a-real-token".to_owned()),
        origin: None,
        ip: None,
    };
    forged
        .get("/api/v1/tree")
        .await
        .refused(401, "invalid_token");

    app.advance(Duration::days(31));
    ci.get("/api/v1/tree").await.refused(401, "invalid_token");
}
