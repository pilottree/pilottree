//! Building the tree, and what of it each person sees.

use serde_json::json;

use crate::harness::TestApp;
use crate::id;

#[tokio::test]
async fn the_tree_is_built_node_by_node_within_the_rules_of_its_kinds() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;

    let server = owner.node(root, "server", "web-1").await;
    let service = owner.node(server, "service", "nginx").await;
    let site = owner.node(service, "site", "shop.example").await;

    let new =
        |parent, kind: &str, name: &str| json!({ "parent_id": parent, "type": kind, "name": name });
    owner
        .post("/api/v1/nodes", new(root, "site", "misplaced"))
        .await
        .refused(400, "wrong_parent_type");
    owner
        .post("/api/v1/nodes", new(root, "project", "second root"))
        .await
        .refused(400, "root_type");
    owner
        .post("/api/v1/nodes", new(root, "spaceship", "x"))
        .await
        .refused(400, "unknown_node_type");
    owner
        .post("/api/v1/nodes", new(root, "server", "web-1"))
        .await
        .refused(409, "name_taken");
    owner
        .post("/api/v1/nodes", new(root, "server", "  "))
        .await
        .refused(400, "invalid_name");
    owner
        .post("/api/v1/nodes", new(uuid::Uuid::new_v4(), "server", "x"))
        .await
        .refused(404, "not_found");

    // Attributes of a node.
    let patch = json!({ "name": "web-01", "environment": "production", "data_classification": ["pii"], "status": "planned" });
    let patched = owner
        .patch(&format!("/api/v1/nodes/{server}"), patch)
        .await
        .ok();
    assert_eq!(patched["name"], "web-01");
    assert_eq!(patched["environment"], "production");
    assert_eq!(patched["data_classification"], json!(["pii"]));
    let cleared = owner
        .patch(
            &format!("/api/v1/nodes/{server}"),
            json!({ "environment": "" }),
        )
        .await
        .ok();
    assert!(cleared["environment"].is_null());
    assert_eq!(
        cleared["name"], "web-01",
        "what is not mentioned is not touched"
    );
    owner
        .patch(
            &format!("/api/v1/nodes/{server}"),
            json!({ "environment": "mars" }),
        )
        .await
        .refused(409, "reference_missing");
    owner
        .patch(
            &format!("/api/v1/nodes/{server}"),
            json!({ "status": "gone" }),
        )
        .await
        .refused(400, "invalid_status");

    // Moving.
    let other_server = owner.node(root, "server", "web-2").await;
    let other_service = owner.node(other_server, "service", "caddy").await;
    owner
        .post(
            &format!("/api/v1/nodes/{site}/move"),
            json!({ "parent_id": other_service }),
        )
        .await
        .ok();
    owner
        .post(
            &format!("/api/v1/nodes/{server}/move"),
            json!({ "parent_id": service }),
        )
        .await
        .refused(409, "would_create_cycle");
    owner
        .post(
            &format!("/api/v1/nodes/{root}/move"),
            json!({ "parent_id": server }),
        )
        .await
        .refused(409, "root_cannot_move");
    owner
        .post(
            &format!("/api/v1/nodes/{site}/move"),
            json!({ "parent_id": root }),
        )
        .await
        .refused(400, "wrong_parent_type");

    // Deleting.
    owner
        .delete(&format!("/api/v1/nodes/{other_server}"))
        .await
        .refused(409, "has_children");
    owner
        .delete(&format!("/api/v1/nodes/{root}"))
        .await
        .refused(409, "root_cannot_be_deleted");
    let before = app.events().await;
    owner.delete(&format!("/api/v1/nodes/{site}")).await.ok();
    assert_eq!(app.event_types_since(before).await, ["node.deleted"]);
    owner
        .get(&format!("/api/v1/nodes/{site}"))
        .await
        .refused(404, "not_found");

    // Environments are the project's own list.
    owner
        .put(
            "/api/v1/environments/preview",
            json!({ "name": "Preview", "sort_order": 15 }),
        )
        .await
        .ok();
    owner
        .put("/api/v1/environments/UPPER", json!({ "name": "x" }))
        .await
        .refused(400, "invalid_key");
    let environments = owner.get("/api/v1/environments").await.ok();
    let keys: Vec<&str> = environments["environments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["development", "preview", "staging", "production"]);
    owner.delete("/api/v1/environments/preview").await.ok();
    owner
        .delete("/api/v1/environments/preview")
        .await
        .refused(404, "not_found");
}

#[tokio::test]
async fn a_member_sees_the_tree_and_changes_nothing_until_granted() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let team = owner.node(root, "folder", "team").await;
    let (mut mia, mia_account) = app.join(&mut owner, "mia", &["member"]).await;

    let tree = mia.get("/api/v1/tree").await.ok();
    assert_eq!(tree["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(tree["nodes"][0]["can"]["node_manage"], false);
    let new = |parent, name: &str| json!({ "parent_id": parent, "type": "folder", "name": name });
    mia.post("/api/v1/nodes", new(team, "mine"))
        .await
        .refused(403, "forbidden");
    mia.patch(&format!("/api/v1/nodes/{team}"), json!({ "name": "ours" }))
        .await
        .refused(403, "forbidden");
    mia.delete(&format!("/api/v1/nodes/{team}"))
        .await
        .refused(403, "forbidden");
    mia.put("/api/v1/environments/x", json!({ "name": "X" }))
        .await
        .refused(403, "forbidden");

    // Allowed to manage one subtree, and only that.
    owner
        .grant(team, ("account", mia_account.id), "node.manage", "allow")
        .await
        .ok();
    let mine = mia.node(team, "folder", "mine").await;
    mia.post("/api/v1/nodes", new(root, "elsewhere"))
        .await
        .refused(403, "forbidden");
    mia.delete(&format!("/api/v1/nodes/{mine}")).await.ok();
    // Moving needs the say over grants too, since it changes what the node inherits.
    let other = owner.node(team, "folder", "other").await;
    let again = mia.node(team, "folder", "again").await;
    mia.post(
        &format!("/api/v1/nodes/{again}/move"),
        json!({ "parent_id": other }),
    )
    .await
    .refused(403, "no_grant_manage");

    // "Needs approval" is a refusal that says so, until approvals exist.
    owner
        .grant(root, ("account", mia_account.id), "node.manage", "approval")
        .await
        .ok();
    mia.post("/api/v1/nodes", new(root, "elsewhere"))
        .await
        .refused(403, "approval_required");
}

#[tokio::test]
async fn what_someone_may_not_view_is_not_shown_and_not_named() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let ops = owner.node(root, "folder", "ops").await;
    let database = owner.node(ops, "server", "db-1").await;
    let web = owner.node(root, "folder", "web").await;
    let frontend = owner.node(web, "server", "web-1").await;
    let edge = owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": frontend, "to_node": database, "type": "sql" }),
        )
        .await
        .ok();
    owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": frontend, "to_node": database, "type": "sql" }),
        )
        .await
        .refused(409, "already_exists");
    owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": frontend, "to_node": database, "type": "telepathy" }),
        )
        .await
        .refused(400, "unknown_edge_type");

    // Dan belongs to no role; he is allowed to view one server.
    let (mut dan, dan_account) = app.join(&mut owner, "dan", &[]).await;
    assert_eq!(dan.get("/api/v1/tree").await.ok()["nodes"], json!([]));
    owner
        .grant(database, ("account", dan_account.id), "view", "allow")
        .await
        .ok();

    let tree = dan.get("/api/v1/tree").await.ok();
    let nodes = tree["nodes"].as_array().unwrap();
    let shown: Vec<(bool, Option<&str>)> = nodes
        .iter()
        .map(|n| (n["placeholder"].as_bool().unwrap(), n["name"].as_str()))
        .collect();
    // The two nodes above are there so the tree hangs together, without their names.
    assert_eq!(shown.len(), 3);
    assert_eq!(
        shown
            .iter()
            .filter(|(placeholder, name)| *placeholder && name.is_none())
            .count(),
        2
    );
    assert!(shown.contains(&(false, Some("db-1"))));
    assert_eq!(tree["edges"], json!([]), "an edge needs both ends visible");
    for hidden in [root, ops, web, frontend] {
        dan.get(&format!("/api/v1/nodes/{hidden}"))
            .await
            .refused(404, "not_found");
    }
    dan.get(&format!("/api/v1/nodes/{database}")).await.ok();

    // The owner sees the edge, and removes it.
    assert_eq!(
        owner.get("/api/v1/tree").await.ok()["edges"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    dan.delete(&format!("/api/v1/edges/{}", id(&edge["id"])))
        .await
        .refused(403, "forbidden");
    owner
        .delete(&format!("/api/v1/edges/{}", id(&edge["id"])))
        .await
        .ok();
}

#[tokio::test]
async fn the_history_of_a_node_is_for_those_allowed_to_read_it() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let team = owner.node(root, "folder", "team").await;
    let secret = owner.node(root, "folder", "secret").await;
    let inner = owner.node(team, "folder", "inner").await;
    let (mut ada, ada_account) = app.join(&mut owner, "ada", &["member"]).await;

    // A member has no audit.read anywhere.
    ada.get("/api/v1/events").await.refused(403, "forbidden");
    owner
        .grant(team, ("account", ada_account.id), "audit.read", "allow")
        .await
        .ok();
    owner
        .grant(inner, ("account", ada_account.id), "audit.read", "deny")
        .await
        .ok();
    ada.get("/api/v1/events").await.refused(403, "forbidden");
    ada.get(&format!("/api/v1/events?node={secret}"))
        .await
        .refused(403, "forbidden");

    let types = |reply: serde_json::Value| -> Vec<String> {
        reply["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect()
    };
    // Newest first: the grant made on the team node, then its creation. Nothing of the node below.
    let seen = types(ada.get(&format!("/api/v1/events?node={team}")).await.ok());
    assert_eq!(seen, ["grant.created", "node.created"]);

    // The owner sees everything about the tree, filtered as asked.
    let all = types(owner.get("/api/v1/events").await.ok());
    assert!(
        all.contains(&"setup.completed".to_owned()) && all.len() >= 6,
        "{all:?}"
    );
    let only = types(owner.get("/api/v1/events?type=node.created").await.ok());
    assert_eq!(only.len(), 3);
    let by_ada = owner
        .get(&format!("/api/v1/events?actor={}", ada_account.id))
        .await
        .ok();
    assert_eq!(
        by_ada["events"],
        json!([]),
        "ada has changed nothing on the tree"
    );

    // A deleted node's history stays, for the root's auditors.
    owner.delete(&format!("/api/v1/nodes/{secret}")).await.ok();
    let all = owner.get("/api/v1/events?limit=1").await.ok();
    assert_eq!(all["events"][0]["type"], "node.deleted");
    assert!(all["events"][0]["node_name"].is_null());
    // Sign-ins and accounts are the platform's events, not the tree's.
    assert!(
        !types(owner.get("/api/v1/events").await.ok())
            .iter()
            .any(|t| t.starts_with("auth."))
    );
}
