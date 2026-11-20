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

// ───────────────────────── modules that run ─────────────────────────
//
// From here on the module is a real package — a manifest and a program,
// written against nothing but the conversation's two lines — and the
// machine a real agent that fetches it, checks who signed it, unpacks it
// and starts it.

use std::path::Path;
use std::process::Command as Process;

use pilottree_proto::extension::{self, Package};
use serde_json::Value;
use uuid::Uuid;

use crate::agents::eventually;
use crate::harness::{Client, Person};
use crate::id;
use crate::sessions::{Machine, developer, in_state, start_session, terminal};

const PUBLISHER: [u8; 32] = [21u8; 32];
const SOMEONE_ELSE: [u8; 32] = [22u8; 32];

fn key(secret: &[u8; 32]) -> String {
    pilottree_proto::encode_key(&pilottree_proto::update::public_key(secret))
}

const MANIFEST: &str = r#"
[extension]
id = "serial"
name = "Serial devices"
version = "VERSION"
description = "Devices on a machine's serial ports."
author = "Someone else"
license = "MIT"
format = 1
api = 1

[run]
command = ["/bin/sh", "./serial.sh"]

[resources]
devices = ["/dev/ttyUSB*"]
programs = ["sh"]

[discovery]
every_minutes = 10

[[node_types]]
key = "ext.serial.device"
icon = "chip"
parents = ["server"]

[[event_types]]
key = "ext.serial.flashed"

[[operations]]
key = "identify"
name = "Read what the device says it is"
class = "read"
ai = true
node_types = ["ext.serial.device"]
timeout_seconds = 30

[[operations]]
key = "flash"
name = "Flash firmware"
description = "Writes an image to the device."
ai = true
risk = ["firmware"]
node_types = ["ext.serial.device"]
timeout_seconds = 30
[[operations.params]]
key = "image"
label = "The image to write"
kind = "text"
required = true
[[operations.params]]
key = "verify"
kind = "boolean"
default = true
"#;

const PROGRAM: &str = r#"read -r asked
say() { printf '%s\n' "$1"; }
case "$asked" in
  *'"method":"discover"'*)
    say '{"result":{"items":[{"key":"ttyUSB0","type":"ext.serial.device","name":"sensor-7","attrs":{"port":"/dev/ttyUSB0"}}]}}' ;;
  *'"operation":"identify"'*)
    say '{"result":{"summary":"an X-200, firmware 1.4","output":"model X-200\n"}}' ;;
  *'"operation":"flash"'*)
    say '{"log":"erasing"}'
    say "$asked" >> "$HOME/flashed.jsonl"
    say '{"result":{"summary":"flashed and verified","output":"4096 bytes written\n"}}' ;;
  *) say '{"error":"not something this module does"}' ;;
esac
"#;

fn package(dir: &Path, version: &str) -> Vec<u8> {
    packed(dir, version, MANIFEST)
}

/// The same module with one thing more that the module says is not for
/// an AI.
const NOT_FOR_AN_AI: &str = r#"
[[operations]]
key = "erase"
name = "Erase the device"
ai = false
node_types = ["ext.serial.device"]
timeout_seconds = 30
"#;

fn packed(dir: &Path, version: &str, manifest: &str) -> Vec<u8> {
    let source = dir.join(format!("module-{version}-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("extension.toml"),
        manifest.replace("VERSION", version),
    )
    .unwrap();
    std::fs::write(source.join("serial.sh"), PROGRAM).unwrap();
    let out = Process::new("tar")
        .args(["-czf", "-", "-C"])
        .arg(&source)
        .arg(".")
        .output()
        .unwrap();
    assert!(out.status.success());
    out.stdout
}

/// What is sent to install a package, signed by `secret` — or by nobody.
fn upload(bytes: &[u8], version: &str, secret: Option<&[u8; 32]>) -> Value {
    let package = Package::of("serial", version, bytes);
    json!({
        "package": data_encoding::BASE64.encode(bytes),
        "signer": secret.map(key).unwrap_or_default(),
        "signature": secret.map(|secret| extension::sign(secret, &package)).unwrap_or_default(),
    })
}

/// A project, its owner, and a machine that runs the modules of whoever
/// holds `PUBLISHER` — and nothing else PilotTree could ask of it.
async fn workshop<'a>(app: &'a TestApp, settings: &str) -> (String, Client<'a>, Person, Machine) {
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let machine = Machine::with_modules(
        app,
        &url,
        &mut owner,
        &olivia,
        "gateway",
        None,
        Some(settings),
    )
    .await;
    (url, owner, olivia, machine)
}

fn trusting() -> String {
    format!("signers = [\"{}\"]\nai = \"approval\"", key(&PUBLISHER))
}

/// The module as the machine has it, once it says `state`.
async fn on_machine(owner: &mut Client<'_>, machine: &Machine, state: &str) -> Value {
    let all = eventually(owner, "/api/v1/extensions", |reply| {
        reply["extensions"][0]["machines"]
            .as_array()
            .is_some_and(|machines| {
                machines
                    .iter()
                    .any(|one| one["agent"] == json!(machine.agent) && one["state"] == state)
            })
    })
    .await;
    all["extensions"][0]["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["agent"] == json!(machine.agent))
        .unwrap()
        .clone()
}

async fn ask(client: &mut Client<'_>, node: Uuid, operation: &str, params: Value) -> Value {
    let body = json!({ "kind": "extension", "operation": operation, "params": params, "purpose": "a test" });
    client
        .post(&format!("/api/v1/nodes/{node}/operations"), body)
        .await
        .ok()["operation"]
        .clone()
}

async fn ended(client: &mut Client<'_>, operation: &Value) -> Value {
    let path = format!("/api/v1/operations/{}", id(&operation["id"]));
    eventually(client, &path, |reply| {
        ["done", "failed", "refused", "denied", "cancelled", "lost"]
            .contains(&reply["operation"]["state"].as_str().unwrap_or_default())
    })
    .await["operation"]
        .clone()
}

#[tokio::test]
async fn a_module_someone_else_wrote_adds_a_kind_of_node_and_an_operation_without_a_change_to_the_core()
 {
    let app = TestApp::new().await;
    let (_url, mut owner, olivia, machine) = workshop(&app, &trusting()).await;
    let bytes = package(machine.dir(), "0.1.0");
    let sent = upload(&bytes, "0.1.0", Some(&PUBLISHER));

    // Read first: what it is, what it adds, what it asks for, who signed
    // it, and what each machine would say to that. Nothing is changed.
    let read = owner
        .post("/api/v1/admin/extensions/inspect", sent.clone())
        .await
        .ok();
    assert_eq!(read["problems"], json!([]));
    assert_eq!(read["signature"], "valid");
    assert_eq!(read["installed"], Value::Null);
    assert_eq!(
        read["extension"]["resources"]["devices"],
        json!(["/dev/ttyUSB*"])
    );
    assert_eq!(
        read["extension"]["command"],
        json!(["/bin/sh", "./serial.sh"])
    );
    assert_eq!(
        read["extension"]["operations"][1]["capability"],
        "ext.serial.flash"
    );
    let files: Vec<&str> = read["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["name"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["extension.toml", "serial.sh"]);
    assert_eq!(read["machines"][0]["name"], "gateway");
    assert_eq!(read["machines"][0]["trusts_signer"], true);
    assert_eq!(read["machines"][0]["isolates"], false);
    assert_eq!(
        owner.get("/api/v1/extensions").await.ok()["extensions"],
        json!([])
    );

    // Installing is the platform administrator's, with identity confirmed.
    let (mut mia, mia_account) = app.join(&mut owner, "mia", &["member"]).await;
    mia.post("/api/v1/admin/extensions", sent.clone())
        .await
        .refused(403, "not_platform_admin");
    owner.reauth(&olivia).await;
    let before = app.events().await;
    owner
        .post("/api/v1/admin/extensions", sent.clone())
        .await
        .ok();
    assert_eq!(
        app.event_types_since(before).await,
        ["registry.applied", "extension.installed"]
    );

    // What it named is registered — and that is all: it runs nowhere and
    // nobody may use it.
    let registry = owner.get("/api/v1/registry").await.ok();
    let registered = |list: &str| -> Vec<String> {
        registry[list]
            .as_array()
            .unwrap()
            .iter()
            .filter(|def| def["source"] == "ext.serial")
            .map(|def| def["key"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(registered("node_types"), ["ext.serial.device"]);
    assert_eq!(
        registered("capabilities"),
        ["ext.serial.flash", "ext.serial.identify"]
    );
    assert_eq!(registered("event_types"), ["ext.serial.flashed"]);
    let sensor = owner
        .node(machine.node, "ext.serial.device", "sensor-1")
        .await;
    let offered = format!("/api/v1/nodes/{sensor}/extension-operations");
    let offer = owner.get(&offered).await.ok();
    assert_eq!(offer["operations"].as_array().unwrap().len(), 2);
    assert_eq!(offer["operations"][1]["capability"], "ext.serial.flash");
    assert_eq!(offer["operations"][1]["can"], "deny");
    assert_eq!(offer["operations"][1]["machine_state"], Value::Null);
    let refused = ask(
        &mut owner,
        sensor,
        "ext.serial.flash",
        json!({ "image": "v2.bin" }),
    )
    .await;
    assert_eq!(
        (refused["state"].as_str(), refused["code"].as_str()),
        (Some("refused"), Some("forbidden"))
    );

    // Granted, and still not done: it is switched on for no machine.
    owner
        .grant(
            machine.node,
            ("account", olivia.id),
            "ext.serial.flash",
            "allow",
        )
        .await
        .ok();
    owner
        .grant(
            machine.node,
            ("account", olivia.id),
            "ext.serial.identify",
            "allow",
        )
        .await
        .ok();
    let refused = ask(
        &mut owner,
        sensor,
        "ext.serial.flash",
        json!({ "image": "v2.bin" }),
    )
    .await;
    assert_eq!(refused["code"], "not_allowed_here");
    assert!(
        refused["reason"]
            .as_str()
            .unwrap()
            .contains("not switched on for the machine gateway"),
        "{refused}"
    );

    // Switched on for the machine: it fetches the package, checks who
    // signed it, and puts it in place.
    let on = format!("/api/v1/admin/extensions/serial/machines/{}", machine.agent);
    mia.put(&on, json!({}))
        .await
        .refused(403, "not_platform_admin");
    let before = app.events().await;
    owner.put(&on, json!({})).await.ok();
    assert_eq!(app.event_types_since(before).await, ["extension.enabled"]);
    let there = on_machine(&mut owner, &machine, "ready").await;
    assert_eq!(there["version"], "0.1.0");
    assert_eq!(there["isolated"], false);
    assert_eq!(
        owner.get(&offered).await.ok()["operations"][1]["machine_state"],
        "ready"
    );
    assert_eq!(
        owner.get(&offered).await.ok()["operations"][1]["can"],
        "allow"
    );

    // The operation, done: asked like any other, kept like any other.
    let before = app.events().await;
    let asked = ask(
        &mut owner,
        sensor,
        "ext.serial.flash",
        json!({ "image": "v2.bin" }),
    )
    .await;
    let done = ended(&mut owner, &asked).await;
    assert_eq!(done["state"], "done", "{done}");
    assert_eq!(done["capability"], "ext.serial.flash");
    assert_eq!(done["kind"], "extension");
    assert_eq!(
        done["summary"],
        "serial: flash sensor-1 image=v2.bin verify=true"
    );
    assert_eq!(done["reason"], "flashed and verified");
    assert_eq!(done["output"]["stdout"], "erasing\n4096 bytes written\n");
    assert_eq!(done["risk"], json!(["module", "firmware", "irreversible"]));
    let kinds: Vec<String> = app
        .event_types_since(before)
        .await
        .into_iter()
        .filter(|kind| kind.starts_with("operation."))
        .collect();
    assert_eq!(kinds, ["operation.started", "operation.finished"]);
    // What the module was told: the node as the tree has it, what was
    // said with what was left out filled in, and who asked.
    let told = std::fs::read_to_string(
        machine
            .dir()
            .join("state/extensions/modules/serial/flashed.jsonl"),
    )
    .unwrap();
    let told: Value = serde_json::from_str(told.lines().next().unwrap()).unwrap();
    assert_eq!(told["operation"], "flash");
    assert_eq!(told["node"]["name"], "sensor-1");
    assert_eq!(told["node"]["type"], "ext.serial.device");
    assert_eq!(told["params"], json!({ "image": "v2.bin", "verify": true }));
    assert_eq!(told["asker"], json!({ "kind": "person", "name": "olivia" }));

    // What it is told is what it declares; and it is done to its own kind of node.
    let wrong = json!({ "kind": "extension", "operation": "ext.serial.flash", "params": { "image": 7 }, "purpose": "x" });
    owner
        .post(&format!("/api/v1/nodes/{sensor}/operations"), wrong)
        .await
        .refused(400, "invalid_operation");
    let other = json!({ "kind": "extension", "operation": "ext.serial.flash", "params": { "image": "a" }, "purpose": "x" });
    owner
        .post(&format!("/api/v1/nodes/{}/operations", machine.node), other)
        .await
        .refused(400, "unknown_operation");
    let none = json!({ "kind": "extension", "operation": "ext.serial.reboot", "params": {}, "purpose": "x" });
    owner
        .post(&format!("/api/v1/nodes/{sensor}/operations"), none)
        .await
        .refused(400, "unknown_operation");
    // Someone without the capability is refused by the core, as for anything.
    owner
        .grant(machine.node, ("account", mia_account.id), "view", "allow")
        .await
        .ok();
    let refused = ask(
        &mut mia,
        sensor,
        "ext.serial.flash",
        json!({ "image": "v2.bin" }),
    )
    .await;
    assert_eq!(refused["code"], "forbidden");

    // What the module found on the machine waits to be put on the map,
    // as a node of the module's own kind with what the module said of it.
    let found = eventually(&mut owner, "/api/v1/discovery?state=pending", |reply| {
        reply["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item["kind"] == "module"))
    })
    .await;
    let item = found["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "module")
        .unwrap();
    assert_eq!(item["key"], "serial:ttyUSB0");
    assert_eq!(item["name"], "sensor-7");
    assert_eq!(item["suggest"]["type"], "ext.serial.device");
    let made = owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": item["id"] }] }),
        )
        .await
        .ok();
    let found_node = id(&made["confirmed"][0]["node"]);
    let tree = owner.get("/api/v1/tree").await.ok();
    let node = tree["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["id"] == json!(found_node))
        .unwrap();
    assert_eq!(node["type"], "ext.serial.device");
    assert_eq!(node["name"], "sensor-7");
    assert_eq!(node["attrs"], json!({ "port": "/dev/ttyUSB0" }));
    let read = ask(&mut owner, found_node, "ext.serial.identify", json!({})).await;
    let read = ended(&mut owner, &read).await;
    assert_eq!(
        (read["state"].as_str(), read["reason"].as_str()),
        (Some("done"), Some("an X-200, firmware 1.4"))
    );
    assert_eq!(read["risk"], json!(["module"]));

    // Another version takes its place on the server and on the machine.
    let newer = package(machine.dir(), "0.2.0");
    owner
        .post(
            "/api/v1/admin/extensions",
            upload(&newer, "0.2.0", Some(&PUBLISHER)),
        )
        .await
        .ok();
    let there = eventually(&mut owner, "/api/v1/extensions", |reply| {
        reply["extensions"][0]["machines"][0]["state"] == "ready"
            && reply["extensions"][0]["machines"][0]["version"] == "0.2.0"
    })
    .await;
    assert_eq!(there["extensions"][0]["version"], "0.2.0");
    assert!(
        machine
            .dir()
            .join("state/extensions/modules/serial/0.2.0/serial.sh")
            .exists()
    );
    assert!(
        !machine
            .dir()
            .join("state/extensions/modules/serial/0.1.0")
            .exists()
    );

    // It stays while a node is of a kind it defines; then it goes — from
    // the machine too, and every grant of its capabilities with it.
    owner
        .delete("/api/v1/admin/extensions/serial")
        .await
        .refused(409, "extension_in_use");
    for node in [sensor, found_node] {
        owner.delete(&format!("/api/v1/nodes/{node}")).await.ok();
    }
    let before = app.events().await;
    owner.delete("/api/v1/admin/extensions/serial").await.ok();
    assert_eq!(app.event_types_since(before).await, ["extension.removed"]);
    assert_eq!(
        owner.get("/api/v1/extensions").await.ok()["extensions"],
        json!([])
    );
    let registry = owner.get("/api/v1/registry").await.ok();
    assert!(
        !registry["node_types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|def| def["source"] == "ext.serial")
    );
    assert_eq!(
        owner
            .simulated(olivia.id, machine.node, false, "ext.serial.flash")
            .await,
        "deny"
    );
    for _ in 0..100 {
        if !machine
            .dir()
            .join("state/extensions/modules/serial/0.2.0")
            .exists()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        !machine
            .dir()
            .join("state/extensions/modules/serial/0.2.0")
            .exists()
    );
}

#[tokio::test]
async fn a_machine_runs_only_the_modules_of_those_its_own_configuration_names() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, &trusting()).await;
    owner.reauth(&olivia).await;
    let bytes = package(machine.dir(), "0.1.0");
    let on = format!("/api/v1/admin/extensions/serial/machines/{}", machine.agent);

    // A signature that is not the signer's over this package: not installed at all.
    let mut forged = upload(&bytes, "0.1.0", Some(&PUBLISHER));
    forged["signature"] = upload(b"something else", "0.1.0", Some(&PUBLISHER))["signature"].clone();
    let read = owner
        .post("/api/v1/admin/extensions/inspect", forged.clone())
        .await
        .ok();
    assert_eq!(read["signature"], "invalid");
    owner
        .post("/api/v1/admin/extensions", forged)
        .await
        .refused(400, "invalid_extension");

    // Rightly signed by someone the machine does not name: the server
    // takes it — and says, before anyone installs it, that this machine
    // will not.
    let theirs = upload(&bytes, "0.1.0", Some(&SOMEONE_ELSE));
    let read = owner
        .post("/api/v1/admin/extensions/inspect", theirs.clone())
        .await
        .ok();
    assert_eq!(read["signature"], "valid");
    assert_eq!(read["machines"][0]["trusts_signer"], false);
    owner.post("/api/v1/admin/extensions", theirs).await.ok();
    owner.put(&on, json!({})).await.ok();
    let there = on_machine(&mut owner, &machine, "refused").await;
    assert_eq!(there["code"], "untrusted_signer");
    assert!(
        !machine.dir().join("state/extensions/modules").exists(),
        "nothing was unpacked"
    );
    // Asked for anyway, it is refused before it is sent — and the reason is the machine's.
    let sensor = owner
        .node(machine.node, "ext.serial.device", "sensor-1")
        .await;
    owner
        .grant(
            machine.node,
            ("account", olivia.id),
            "ext.serial.identify",
            "allow",
        )
        .await
        .ok();
    let refused = ask(&mut owner, sensor, "ext.serial.identify", json!({})).await;
    assert_eq!(refused["code"], "not_allowed_here");
    assert!(
        refused["reason"]
            .as_str()
            .unwrap()
            .contains("does not list whoever signed"),
        "{refused}"
    );

    // Signed by nobody: the same.
    owner
        .post("/api/v1/admin/extensions", upload(&bytes, "0.1.0", None))
        .await
        .ok();
    let there = eventually(&mut owner, "/api/v1/extensions", |reply| {
        reply["extensions"][0]["signer"] == ""
            && reply["extensions"][0]["machines"][0]["state"] == "refused"
    })
    .await;
    assert_eq!(
        there["extensions"][0]["machines"][0]["code"],
        "untrusted_signer"
    );

    // Signed by whom it names: taken.
    owner
        .post(
            "/api/v1/admin/extensions",
            upload(&bytes, "0.1.0", Some(&PUBLISHER)),
        )
        .await
        .ok();
    on_machine(&mut owner, &machine, "ready").await;
    let done = ask(&mut owner, sensor, "ext.serial.identify", json!({})).await;
    assert_eq!(ended(&mut owner, &done).await["state"], "done");

    // A machine whose configuration runs no modules says so, whatever it is told.
    let plain = Machine::new(&app, &url, &mut owner, &olivia, "plain").await;
    owner.reauth(&olivia).await;
    owner
        .put(
            &format!("/api/v1/admin/extensions/serial/machines/{}", plain.agent),
            json!({}),
        )
        .await
        .ok();
    let said = on_machine(&mut owner, &plain, "refused").await;
    assert_eq!(said["code"], "not_allowed_here");
    assert_eq!(said["runs_modules"], false);

    // Switched off: the machine removes it, and it is asked nothing more.
    owner.delete(&on).await.ok();
    for _ in 0..100 {
        if !machine
            .dir()
            .join("state/extensions/modules/serial/0.1.0")
            .exists()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        !machine
            .dir()
            .join("state/extensions/modules/serial/0.1.0")
            .exists()
    );
    let refused = ask(&mut owner, sensor, "ext.serial.identify", json!({})).await;
    assert!(
        refused["reason"]
            .as_str()
            .unwrap()
            .contains("not switched on"),
        "{refused}"
    );
}

#[tokio::test]
async fn an_ai_is_offered_a_modules_operations_as_tools_and_asks_first_where_it_must() {
    let app = TestApp::new().await;
    let (url, mut owner, olivia, machine) = workshop(&app, &trusting()).await;
    owner.reauth(&olivia).await;
    let bytes = packed(
        machine.dir(),
        "0.1.0",
        &format!("{MANIFEST}{NOT_FOR_AN_AI}"),
    );
    owner
        .post(
            "/api/v1/admin/extensions",
            upload(&bytes, "0.1.0", Some(&PUBLISHER)),
        )
        .await
        .ok();
    owner
        .put(
            &format!("/api/v1/admin/extensions/serial/machines/{}", machine.agent),
            json!({}),
        )
        .await
        .ok();
    on_machine(&mut owner, &machine, "ready").await;
    let sensor = owner
        .node(machine.node, "ext.serial.device", "sensor-1")
        .await;

    let repository = owner.node(app.root().await, "repository", "firmware").await;
    let (mut dev, person) = developer(&app, &mut owner, &olivia, "dev", repository, &machine).await;
    for capability in [
        "ext.serial.identify",
        "ext.serial.flash",
        "ext.serial.erase",
    ] {
        owner
            .grant(machine.node, ("account", person.id), capability, "allow")
            .await
            .ok();
    }
    let session = id(&start_session(&mut dev, repository, &machine, "work", "fake").await["id"]);
    in_state(&mut dev, session, "idle").await;
    let mut screen = terminal(&url, &dev, session, "write").await;
    screen.shows("stand-in runtime").await;

    // The tools are there, named after the module and its operations.
    screen.type_in("mcp list\n").await;
    screen.shows("ext_serial_identify").await;
    screen.shows("ext_serial_flash").await;

    // What only reads goes ahead.
    screen
        .type_in("mcp ext_serial_identify {\"node\":\"gateway/sensor-1\"}\n")
        .await;
    screen.shows("an X-200, firmware 1.4").await;

    // What changes something waits for a person, as the node's policy has it.
    screen
        .type_in("mcp ext_serial_flash {\"node\":\"gateway/sensor-1\",\"image\":\"v3.bin\",\"reason\":\"the fix\"}\n")
        .await;
    let waiting = eventually(&mut owner, "/api/v1/approvals", |reply| {
        reply["waiting"]
            .as_array()
            .is_some_and(|waiting| !waiting.is_empty())
    })
    .await["waiting"][0]
        .clone();
    assert_eq!(waiting["capability"], "ext.serial.flash");
    assert_eq!(waiting["by"]["ai"], true);
    assert_eq!(waiting["purpose"], "the fix");
    assert_eq!(
        waiting["risk"],
        json!(["ai", "module", "firmware", "irreversible"])
    );
    assert_eq!(
        waiting["summary"],
        "serial: flash sensor-1 image=v3.bin verify=true"
    );
    let flashed = machine
        .dir()
        .join("state/extensions/modules/serial/flashed.jsonl");
    assert!(!flashed.exists(), "nothing was done yet");
    owner
        .post(
            &format!("/api/v1/operations/{}/approve", id(&waiting["id"])),
            json!({}),
        )
        .await
        .ok();
    screen.shows("flashed and verified").await;
    let told: Value = serde_json::from_str(
        std::fs::read_to_string(&flashed)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(told["asker"], json!({ "kind": "ai", "name": "dev" }));

    // What the module says is not for an AI is no tool at all, though
    // the person whose AI it is was granted it: not listed, and asking
    // for it by name asks for nothing.
    screen
        .shows_that("the tools listed", |seen| {
            !seen.contains("ext_serial_erase")
        })
        .await;
    screen
        .type_in("mcp ext_serial_erase {\"node\":\"gateway/sensor-1\",\"reason\":\"clean\"}\n")
        .await;

    // Without a reason nothing that changes is asked for; and a node of
    // another kind is not one the operation is done to.
    screen
        .type_in("mcp ext_serial_flash {\"node\":\"gateway/sensor-1\",\"image\":\"v4.bin\"}\n")
        .await;
    screen.shows("`reason` is needed").await;
    screen
        .type_in("mcp ext_serial_identify {\"node\":\"gateway\"}\n")
        .await;
    screen.shows("no installed module has an operation").await;
    // (The runtime takes one line at a time: had the erasing been asked
    // for, it would be waiting here.)
    let asked = owner.get("/api/v1/approvals").await.ok();
    assert_eq!(asked["waiting"], json!([]), "{asked}");
    let asked_for = sqlx::query_as::<_, (String, String, String, String, String)>(
        "SELECT actor_type, via, state, summary, purpose FROM operation WHERE capability = 'ext.serial.erase'",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert_eq!(asked_for, vec![], "an AI had the erasing asked for");
    let _ = sensor;
}

/// An index and the one package it leads to, served the way a
/// repository's pages or a company's own server would serve them.
async fn served(index: Value, package: Vec<u8>) -> String {
    use axum::routing::get;
    let router = axum::Router::new()
        .route(
            "/index.json",
            get(move || {
                let index = index.clone();
                async move { axum::Json(index) }
            }),
        )
        .route(
            "/packages/serial.tar.gz",
            get(move || {
                let package = package.clone();
                async move { package }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/index.json", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    address
}

#[tokio::test]
async fn a_module_comes_from_an_index_only_as_the_bytes_the_index_describes() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let dir = std::env::temp_dir().join(format!("pt-index-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = package(&dir, "0.1.0");
    let described = Package::of("serial", "0.1.0", &bytes);
    let entry = |version: &str, sha256: &str| {
        json!({
            "id": "serial", "version": version, "name": "Serial devices",
            "description": "Devices on a machine's serial ports.",
            "url": "packages/serial.tar.gz", "size": bytes.len(), "sha256": sha256,
            "signer": key(&PUBLISHER), "signature": extension::sign(&PUBLISHER, &described),
            "publisher": "Someone else", "listed_as": "community",
        })
    };
    let address = served(
        json!({ "format": 1, "name": "A company's own", "packages": [
            entry("0.1.0", &described.sha256),
            // Described as other bytes than are there.
            entry("0.2.0", &"0".repeat(64)),
            // What could not be a package is not listed at all.
            { "id": "Not A Module", "version": "1", "url": "x" },
        ] }),
        bytes.clone(),
    )
    .await;
    let wanted = |version: &str| json!({ "id": "serial", "version": version });
    let (inspect, install) = (
        "/api/v1/admin/extension-index/inspect",
        "/api/v1/admin/extension-index/install",
    );

    // No index is named: there is none to look in.
    assert_eq!(
        owner.get("/api/v1/admin/extension-index").await.ok(),
        json!({ "address": "", "packages": [] })
    );
    owner
        .post(inspect, wanted("0.1.0"))
        .await
        .refused(409, "no_index");
    owner.reauth(&olivia).await;
    owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "extension_index": "ftp://example.com/index.json" }),
        )
        .await
        .refused(400, "invalid_setting");
    owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "extension_index": address }),
        )
        .await
        .ok();

    let listed = owner.get("/api/v1/admin/extension-index").await.ok();
    assert_eq!(listed["name"], "A company's own");
    assert_eq!(listed["packages"].as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(listed["packages"][0]["listed_as"], "community");
    assert_eq!(listed["packages"][0]["installed"], Value::Null);

    // Fetched and read like a file handed over: nothing is installed by looking.
    let read = owner.post(inspect, wanted("0.1.0")).await.ok();
    assert_eq!(read["extension"]["id"], "serial");
    assert_eq!(read["signature"], "valid");
    assert_eq!(read["problems"], json!([]));
    assert_eq!(
        owner.get("/api/v1/extensions").await.ok()["extensions"],
        json!([])
    );

    // What is fetched is not what the index said: not read, not installed.
    owner
        .post(inspect, wanted("0.2.0"))
        .await
        .refused(409, "index_failed");
    owner
        .post(install, wanted("0.2.0"))
        .await
        .refused(409, "index_failed");
    owner
        .post(install, wanted("9.9.9"))
        .await
        .refused(404, "not_found");
    let (mut mia, _) = app.join(&mut owner, "mia", &["member"]).await;
    mia.post(install, wanted("0.1.0"))
        .await
        .refused(403, "not_platform_admin");

    owner.post(install, wanted("0.1.0")).await.ok();
    let installed = owner.get("/api/v1/extensions").await.ok();
    assert_eq!(installed["extensions"][0]["version"], "0.1.0");
    assert_eq!(installed["extensions"][0]["signer"], key(&PUBLISHER));
    let listed = owner.get("/api/v1/admin/extension-index").await.ok();
    assert_eq!(listed["packages"][0]["installed"], "0.1.0");

    // An index that is not there says so, where the list would be.
    owner
        .patch(
            "/api/v1/admin/settings",
            json!({ "extension_index": address.replace("index.json", "gone.json") }),
        )
        .await
        .ok();
    let gone = owner.get("/api/v1/admin/extension-index").await.ok();
    assert!(gone["error"].as_str().unwrap().contains("404"), "{gone}");
}
