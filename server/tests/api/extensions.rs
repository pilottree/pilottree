//! SPEC §18: what an extension registers is usable without a change to the core.

use pilottree_core::authz::{CapabilityClass, CapabilityDef};
use pilottree_core::registry::{EdgeTypeDef, EventTypeDef, NodeTypeDef, Registration};
use pilottree_server::authz::{Permit, Via};
use serde_json::json;

use crate::harness::TestApp;

#[tokio::test]
async fn an_extension_adds_a_kind_of_node_and_a_capability() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let gateway = owner.node(root, "server", "gateway").await;
    let device = json!({ "parent_id": gateway, "type": "ext.serial.device", "name": "sensor-7" });
    owner
        .post("/api/v1/nodes", device.clone())
        .await
        .refused(400, "unknown_node_type");

    // The same call the built-in definitions go through at every start.
    let registration = Registration {
        source: "ext.serial".to_owned(),
        node_types: vec![NodeTypeDef {
            key: "ext.serial.device".to_owned(),
            icon: Some("chip".to_owned()),
            root: false,
            allowed_parents: Some(vec!["server".to_owned()]),
            hosts_agent: true,
        }],
        edge_types: vec![EdgeTypeDef {
            key: "ext.serial.wired_to".to_owned(),
            color: None,
        }],
        capabilities: vec![CapabilityDef {
            key: "ext.serial.flash".into(),
            class: CapabilityClass::Change,
            ai_usable: true,
        }],
        event_types: vec![EventTypeDef {
            key: "ext.serial.flashed".to_owned(),
            category: "ext.serial".to_owned(),
        }],
    };
    let mut tx = app.pool.begin().await.unwrap();
    let permit = Permit::system(Via::System);
    assert!(
        pilottree_server::registry::apply(&mut tx, &permit, &registration, app.now())
            .await
            .unwrap()
    );
    assert!(
        !pilottree_server::registry::apply(&mut tx, &permit, &registration, app.now())
            .await
            .unwrap(),
        "idempotent"
    );
    tx.commit().await.unwrap();

    let registry = owner.get("/api/v1/registry").await.ok();
    let from_extension = |list: &str| -> Vec<String> {
        registry[list]
            .as_array()
            .unwrap()
            .iter()
            .filter(|def| def["source"] == "ext.serial")
            .map(|def| def["key"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(from_extension("node_types"), ["ext.serial.device"]);
    assert_eq!(from_extension("capabilities"), ["ext.serial.flash"]);
    assert_eq!(from_extension("edge_types"), ["ext.serial.wired_to"]);
    assert_eq!(from_extension("event_types"), ["ext.serial.flashed"]);

    // A node of the new kind, placed by the kind's own rule.
    let sensor = owner.post("/api/v1/nodes", device).await.ok();
    let misplaced = json!({ "parent_id": root, "type": "ext.serial.device", "name": "loose" });
    owner
        .post("/api/v1/nodes", misplaced)
        .await
        .refused(400, "wrong_parent_type");
    let sensor = crate::id(&sensor["id"]);

    // Nobody holds the new capability, the owner included — who can still hand it out.
    assert_eq!(
        owner
            .simulated(olivia.id, sensor, false, "ext.serial.flash")
            .await,
        "deny"
    );
    let (mut eve, eve_account) = app.join(&mut owner, "eve", &["member"]).await;
    owner
        .grant(
            gateway,
            ("account", eve_account.id),
            "ext.serial.flash",
            "allow",
        )
        .await
        .ok();
    assert_eq!(
        eve.simulated(eve_account.id, sensor, false, "ext.serial.flash")
            .await,
        "allow"
    );
    // It is a capability that changes things, so Eve's AI has to ask.
    assert_eq!(
        eve.simulated(eve_account.id, sensor, true, "ext.serial.flash")
            .await,
        "approval"
    );

    // The new kind says a node of it is a machine; no built-in name is asked.
    owner.reauth(&olivia).await;
    let prepared = owner
        .post(&format!("/api/v1/nodes/{sensor}/agent"), json!({}))
        .await
        .ok();
    assert!(prepared["code"].as_str().unwrap().starts_with("pte1."));
    let folder = owner.node(root, "folder", "papers").await;
    owner
        .post(&format!("/api/v1/nodes/{folder}/agent"), json!({}))
        .await
        .refused(409, "not_a_machine");

    // And an edge of the new kind.
    owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": sensor, "to_node": gateway, "type": "ext.serial.wired_to" }),
        )
        .await
        .ok();
}
