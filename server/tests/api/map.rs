//! The service map: what a machine's reports hold waits until someone
//! puts it on the map; the map says where it differs from what is there;
//! what changes by itself is noticed; alerts come in and open incidents;
//! content packs and the tree as a file.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pilottree_agent::link::Link;
use pilottree_proto::inventory::{
    Container, FileState, Found, Host, Inventory, Load, ProxyRoute, PublishedPort, Unit, Upstream,
};
use pilottree_proto::message::{Down, Up, UpdateMode};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::agents::{enrolled, eventually, next};
use crate::harness::{Client, TestApp};
use crate::id;

fn container(name: &str, service: Option<(&str, &str)>, state: &str, image: &str) -> Container {
    Container {
        id: name.to_owned(),
        name: name.to_owned(),
        image: "shop/web:1".to_owned(),
        image_id: image.to_owned(),
        state: state.to_owned(),
        status: state.to_owned(),
        project: service.map(|(project, _)| project.to_owned()),
        service: service.map(|(_, service)| service.to_owned()),
        ..Container::default()
    }
}

fn unit(name: &str, local: bool, active: &str) -> Unit {
    Unit {
        name: name.to_owned(),
        active: active.to_owned(),
        local,
        ..Unit::default()
    }
}

fn route(domains: &[&str], host: &str, port: u16) -> ProxyRoute {
    ProxyRoute {
        file: "/etc/nginx/conf.d/shop.conf".to_owned(),
        domains: domains.iter().map(|&domain| domain.to_owned()).collect(),
        upstreams: vec![Upstream {
            host: host.to_owned(),
            port,
        }],
        tls: true,
    }
}

/// A machine with a web container behind a proxy, a database container,
/// two services of its own and one that came with a package.
fn report() -> Inventory {
    let mut web = container("shop-web-1", Some(("shop", "web")), "running", "sha256:aaa");
    web.addresses = vec!["172.18.0.7".to_owned()];
    web.ports = vec![PublishedPort {
        protocol: "tcp".to_owned(),
        host_address: "0.0.0.0".to_owned(),
        host_port: 8080,
        container_port: 3000,
    }];
    Inventory {
        at: OffsetDateTime::now_utc(),
        host: Host {
            hostname: "web-1".to_owned(),
            addresses: vec!["203.0.113.9".to_owned()],
            ..Host::default()
        },
        load: Load::default(),
        disks: Vec::new(),
        ports: Found::Off,
        containers: Found::Ok {
            items: vec![web, container("db", None, "running", "sha256:ddd")],
        },
        units: Found::Ok {
            items: vec![
                unit("shop.service", true, "active"),
                unit("legacy.service", true, "active"),
                unit("ssh.service", false, "active"),
            ],
        },
        proxies: Found::Ok {
            items: vec![
                route(
                    &["shop.example.com", "www.shop.example.com"],
                    "shop-web-1",
                    3000,
                ),
                route(&["admin.example.com"], "127.0.0.1", 8080),
                route(&["old.example.com"], "10.1.2.3", 80),
            ],
        },
        files: Found::Off,
    }
}

async fn tell(link: &mut Link, report: Inventory) {
    link.send(&Up::Inventory(Box::new(report))).await.unwrap();
}

/// The items in a state, once there are `count` of them.
async fn items(client: &mut Client<'_>, state: &str, count: usize) -> Vec<Value> {
    let found = eventually(
        client,
        &format!("/api/v1/discovery?state={state}"),
        |reply| {
            reply["items"]
                .as_array()
                .is_some_and(|items| items.len() == count)
        },
    )
    .await;
    found["items"].as_array().unwrap().clone()
}

fn named<'a>(items: &'a [Value], key: &str) -> &'a Value {
    items
        .iter()
        .find(|item| item["key"] == key)
        .unwrap_or_else(|| panic!("{key} among {items:?}"))
}

async fn map_state(client: &mut Client<'_>) -> Value {
    client.get("/api/v1/map/state").await.ok()
}

/// The map's word on a node, once it satisfies `done`.
async fn found_on(client: &mut Client<'_>, node: Uuid, done: impl Fn(&Value) -> bool) -> Value {
    let state = eventually(client, "/api/v1/map/state", |state| {
        done(&state["found"][node.to_string()][0])
    })
    .await;
    state["found"][node.to_string()][0].clone()
}

async fn tree_node(client: &mut Client<'_>, node: Uuid) -> Value {
    let tree = client.get("/api/v1/tree").await.ok();
    tree["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["id"] == json!(node))
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test]
async fn what_a_machine_holds_waits_until_it_is_put_on_the_map() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (machine, _, _identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "web-1", UpdateMode::Off).await;
    // A node that already says what it is on the machine.
    let legacy = owner
        .post(
            "/api/v1/nodes",
            json!({ "parent_id": machine, "type": "service", "name": "legacy",
                    "attrs": { "service": { "manager": "systemd", "name": "legacy.service" } } }),
        )
        .await
        .ok();
    let legacy = id(&legacy["id"]);
    let before = app.events().await;
    let nodes_before = owner.get("/api/v1/tree").await.ok()["nodes"]
        .as_array()
        .unwrap()
        .len();

    tell(&mut link, report()).await;
    let waiting = items(&mut owner, "pending", 6).await;
    let keys: Vec<&str> = waiting
        .iter()
        .map(|item| item["key"].as_str().unwrap())
        .collect();
    // The two containers, the machine's own service nothing stands for
    // yet, the three names the proxy answers to — not the packaged
    // service, and not the one a node already stands for.
    assert_eq!(
        keys,
        [
            "db",
            "shop/web",
            "admin.example.com",
            "old.example.com",
            "shop.example.com",
            "shop.service"
        ]
    );
    let bound = items(&mut owner, "bound", 1).await;
    assert_eq!(
        (bound[0]["key"].as_str(), &bound[0]["node"]),
        (Some("legacy.service"), &json!(legacy))
    );
    assert_eq!(app.event_types_since(before).await, ["discovery.found"]);
    // Nothing is on the map by itself.
    assert_eq!(
        owner.get("/api/v1/tree").await.ok()["nodes"]
            .as_array()
            .unwrap()
            .len(),
        nodes_before
    );
    assert_eq!(
        map_state(&mut owner).await["pending"][machine.to_string()],
        6
    );

    let web = named(&waiting, "shop/web");
    assert_eq!(web["name"], "web");
    assert_eq!(web["facts"]["image"], "shop/web:1");
    assert_eq!(web["facts"]["ports"], json!(["8080/tcp"]));
    assert_eq!(
        web["suggest"],
        json!({ "type": "service", "parent": machine })
    );
    assert_eq!(web["can"]["decide"], true);
    let shop = named(&waiting, "shop.example.com");
    assert_eq!(
        shop["facts"]["domains"],
        json!(["shop.example.com", "www.shop.example.com"])
    );
    // Where its proxy sends requests is known; that is not on the map yet.
    assert_eq!(shop["leads_to"][0]["target"], "shop-web-1:3000");
    assert_eq!(shop["leads_to"][0]["item"], web["id"]);
    assert_eq!(shop["suggest"], json!({ "type": "site", "parent": null }));
    // By the port a container publishes on the machine itself.
    assert_eq!(
        named(&waiting, "admin.example.com")["leads_to"][0]["item"],
        web["id"]
    );
    assert_eq!(
        named(&waiting, "old.example.com")["leads_to"][0]["item"],
        Value::Null
    );

    // Someone who sees the machine sees what waits, and decides nothing.
    let (mut mia, _) = app.join(&mut owner, "mia", &["member"]).await;
    let hers = items(&mut mia, "pending", 6).await;
    assert_eq!(hers[0]["can"]["decide"], false);
    let confirm = |ids: &[&Value]| json!({ "items": ids.iter().map(|id| json!({ "id": id })).collect::<Vec<_>>() });
    mia.post("/api/v1/discovery/confirm", confirm(&[&web["id"]]))
        .await
        .refused(403, "forbidden");
    mia.post("/api/v1/discovery/ignore", json!({ "ids": [web["id"]] }))
        .await
        .refused(403, "forbidden");
    // Someone who does not see the machine is shown nothing of it.
    let (mut vic, _) = app.join(&mut owner, "vic", &[]).await;
    assert_eq!(vic.get("/api/v1/discovery").await.ok()["items"], json!([]));
    assert_eq!(map_state(&mut vic).await["pending"], json!({}));
    vic.post("/api/v1/discovery/confirm", confirm(&[&web["id"]]))
        .await
        .refused(404, "not_found");

    // A site cannot go on the map before what it leads to — unless they
    // are confirmed together, in whatever order they are named.
    owner
        .post("/api/v1/discovery/confirm", confirm(&[&shop["id"]]))
        .await
        .refused(400, "needs_a_parent");
    let events = app.events().await;
    let made = owner
        .post(
            "/api/v1/discovery/confirm",
            confirm(&[&shop["id"], &web["id"]]),
        )
        .await
        .ok();
    let confirmed = made["confirmed"].as_array().unwrap();
    assert_eq!(confirmed.len(), 2);
    let web_node = id(&confirmed[0]["node"]);
    let shop_node = id(&confirmed[1]["node"]);
    let on_map = tree_node(&mut owner, web_node).await;
    assert_eq!(
        (
            on_map["name"].as_str(),
            on_map["type"].as_str(),
            on_map["source"].as_str(),
            &on_map["parent_id"]
        ),
        (
            Some("web"),
            Some("service"),
            Some("discovered"),
            &json!(machine)
        )
    );
    // It can be restarted and its log read: it says what it is there.
    assert_eq!(
        on_map["attrs"]["service"],
        json!({ "manager": "container", "name": "shop-web-1" })
    );
    let site = tree_node(&mut owner, shop_node).await;
    assert_eq!(
        (site["type"].as_str(), &site["parent_id"]),
        (Some("site"), &json!(web_node))
    );
    assert_eq!(
        site["attrs"]["domains"],
        json!(["shop.example.com", "www.shop.example.com"])
    );
    // The connection that was found is drawn.
    let tree = owner.get("/api/v1/tree").await.ok();
    let edges = tree["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(
        (
            &edges[0]["from_node"],
            &edges[0]["to_node"],
            edges[0]["type"].as_str()
        ),
        (&json!(shop_node), &json!(web_node), Some("http"))
    );
    assert_eq!(edges[0]["attrs"]["discovered"], true);
    assert_eq!(
        app.event_types_since(events).await,
        [
            "node.created",
            "discovery.confirmed",
            "node.created",
            "discovery.confirmed",
            "edge.created"
        ]
    );
    owner
        .post("/api/v1/discovery/confirm", confirm(&[&web["id"]]))
        .await
        .refused(409, "not_in_that_state");

    // Tied to a node that is there already: no node is made, and the
    // node learns what it is on the machine.
    let db = owner.node(machine, "service", "database").await;
    let db_item = &named(&waiting, "db")["id"];
    let elsewhere = owner.node(app.root().await, "folder", "elsewhere").await;
    owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": db_item, "node": elsewhere }] }),
        )
        .await
        .refused(400, "not_on_that_machine");
    owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": db_item, "node": db }] }),
        )
        .await
        .ok();
    assert_eq!(
        tree_node(&mut owner, db).await["attrs"]["service"],
        json!({ "manager": "container", "name": "db" })
    );
    // A site that leads nowhere known goes where it is said to — where a
    // site may go.
    let old = &named(&waiting, "old.example.com")["id"];
    owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": old, "parent": machine }] }),
        )
        .await
        .refused(400, "wrong_parent_type");
    // Left off the map: it is not offered again, until it is asked for.
    owner
        .post("/api/v1/discovery/ignore", json!({ "ids": [old] }))
        .await
        .ok();
    owner
        .post("/api/v1/discovery/ignore", json!({ "ids": [old] }))
        .await
        .refused(409, "not_in_that_state");
    tell(&mut link, report()).await;
    let left = items(&mut owner, "pending", 2).await;
    assert_eq!(left.len(), 2);
    assert_eq!(
        items(&mut owner, "ignored", 1).await[0]["key"],
        "old.example.com"
    );
    owner
        .post("/api/v1/discovery/restore", json!({ "ids": [old] }))
        .await
        .ok();
    assert_eq!(items(&mut owner, "pending", 3).await.len(), 3);
    assert_eq!(
        map_state(&mut owner).await["pending"][machine.to_string()],
        3
    );

    // A node made by hand afterwards that says what it is on the machine:
    // what waited is tied to it, and waits no more.
    let by_hand = owner
        .post(
            "/api/v1/nodes",
            json!({ "parent_id": machine, "type": "service", "name": "shop-unit",
                    "attrs": { "service": { "manager": "systemd", "name": "shop.service" } } }),
        )
        .await
        .ok();
    tell(&mut link, report()).await;
    let left = items(&mut owner, "pending", 2).await;
    assert!(!left.iter().any(|item| item["key"] == "shop.service"));
    let tied = items(&mut owner, "bound", 5).await;
    assert_eq!(named(&tied, "shop.service")["node"], by_hand["id"]);
}

#[tokio::test]
async fn the_map_says_where_it_differs_from_what_is_there() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (machine, agent, _identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "web-1", UpdateMode::Off).await;
    tell(&mut link, report()).await;
    let waiting = items(&mut owner, "pending", 7).await;
    let web = named(&waiting, "shop/web")["id"].clone();
    let made = owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": web }] }),
        )
        .await
        .ok();
    let node = id(&made["confirmed"][0]["node"]);
    let well = found_on(&mut owner, node, |found| found["kind"] == "container").await;
    assert_eq!(
        (&well["drift"], well["facts"]["state"].as_str()),
        (&Value::Null, Some("running"))
    );
    let before = app.events().await;

    // The container is stopped: the node says so, from when.
    let mut stopped = report();
    if let Found::Ok { items } = &mut stopped.containers {
        items[0].state = "exited".to_owned();
    }
    tell(&mut link, stopped.clone()).await;
    let drifted = found_on(&mut owner, node, |found| found["drift"] == "stopped").await;
    assert!(drifted["since"].is_string());
    // Said once, however often the machine reports.
    tell(&mut link, stopped).await;
    // Removed altogether: missing — and that it was wrong was said already.
    let mut gone = report();
    if let Found::Ok { items } = &mut gone.containers {
        items.remove(0);
        // Something nobody put on the map appears.
        items.push(container("rogue", None, "running", "sha256:rrr"));
    }
    tell(&mut link, gone.clone()).await;
    found_on(&mut owner, node, |found| found["drift"] == "missing").await;
    let state = map_state(&mut owner).await;
    assert_eq!(state["pending"][machine.to_string()], 7);
    assert_eq!(
        named(&items(&mut owner, "pending", 7).await, "rogue")["facts"]["state"],
        "running"
    );

    // A source that cannot be asked says nothing about what it would list:
    // the services are not "gone" because systemd could not be reached.
    let mut blind = gone;
    blind.units = Found::Unavailable {
        reason: "systemctl is not on this machine".to_owned(),
    };
    if let Found::Ok { items } = &mut blind.containers {
        // (Something new, to tell when this report has been read.)
        items.push(container("seen-while-blind", None, "running", "sha256:sss"));
    }
    tell(&mut link, blind).await;
    let meanwhile = items(&mut owner, "pending", 8).await;
    assert!(
        meanwhile
            .iter()
            .any(|item| item["key"] == "seen-while-blind")
    );
    for unit in ["shop.service", "legacy.service"] {
        assert!(meanwhile.iter().any(|item| item["key"] == unit), "{unit}");
    }
    // Back, and running.
    tell(&mut link, report()).await;
    found_on(&mut owner, node, |found| {
        found["drift"].is_null() && found["facts"]["state"] == "running"
    })
    .await;
    // (What went away before anyone decided about it no longer waits.)
    let still = items(&mut owner, "pending", 6).await;
    assert!(
        still
            .iter()
            .any(|item| item["key"] == "shop.service" && item["present"] == true)
    );
    assert!(!still.iter().any(|item| item["key"] == "rogue"));
    assert_eq!(
        app.event_types_since(before).await,
        [
            "node.drifted",
            "discovery.found",
            "discovery.found",
            "node.recovered"
        ]
    );

    // The same name, another image, and nothing done here that would
    // explain it: a change of unknown origin, on the node.
    let events = app.events().await;
    let mut other = report();
    if let Found::Ok { items } = &mut other.containers {
        items[0].image_id = "sha256:bbbbbbbbbbbbbbbbbbbb".to_owned();
    }
    tell(&mut link, other.clone()).await;
    let state = eventually(&mut owner, "/api/v1/map/state", |state| {
        state["unexplained"][node.to_string()]["count"] == 1
    })
    .await;
    assert!(state["unexplained"][node.to_string()]["last"].is_string());
    assert_eq!(app.event_types_since(events).await, ["change.detected"]);
    let payload: sqlx::types::Json<Value> = sqlx::query_scalar(
        "SELECT payload FROM event WHERE type = 'change.detected' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        payload.0,
        json!({ "what": "image", "key": "shop/web", "from": "aaa", "to": "bbbbbbbbbbbb",
                "explained": false, "operations": 0, "turns": 0 })
    );
    // The same again is no change.
    tell(&mut link, other).await;

    // Something was done on the machine through PilotTree in between: the
    // change is recorded, and said to be explained.
    sqlx::query(
        "INSERT INTO operation (id, node_id, node_name, agent_id, capability, kind, action, summary, actor_type,
             account_id, account_name, via, decision, state, created_at, finished_at)
         VALUES ($1, $2, 'web-1', $3, 'exec', 'exec', '{}', 'docker compose up -d', 'account', $4, 'olivia', 'web',
                 'allow', 'done', $5, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(machine)
    .bind(agent)
    .bind(olivia.id)
    .bind(app.now())
    .execute(&app.pool)
    .await
    .unwrap();
    let mut third = report();
    if let Found::Ok { items } = &mut third.containers {
        items[0].image_id = "sha256:cccccccccccccccccccc".to_owned();
    }
    tell(&mut link, third).await;
    let mut latest = Value::Null;
    for _ in 0..200 {
        let found: Option<sqlx::types::Json<Value>> = sqlx::query_scalar(
            "SELECT payload FROM event WHERE type = 'change.detected' AND payload ->> 'to' = 'cccccccccccc'",
        )
        .fetch_optional(&app.pool)
        .await
        .unwrap();
        if let Some(found) = found {
            latest = found.0;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        (&latest["explained"], &latest["operations"]),
        (&json!(true), &json!(1))
    );
    // Only what nothing explains is marked on the map.
    assert_eq!(
        map_state(&mut owner).await["unexplained"][node.to_string()]["count"],
        1
    );

    // The node is deleted: what it stood for waits again.
    owner.reauth(&olivia).await;
    owner.delete(&format!("/api/v1/nodes/{node}")).await.ok();
    tell(&mut link, report()).await;
    assert!(
        items(&mut owner, "pending", 7)
            .await
            .iter()
            .any(|item| item["key"] == "shop/web")
    );
}

#[tokio::test]
async fn a_machine_keeps_an_eye_on_the_files_it_is_asked_to() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (machine, _, identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "web-1", UpdateMode::Off).await;
    let path = format!("/api/v1/nodes/{machine}/watch");
    let shown = owner.get(&path).await.ok();
    assert_eq!(
        (&shown["machine"], &shown["files"], &shown["can"]["change"]),
        (&json!(true), &json!([]), &json!(true))
    );

    // Whoever manages the machine's node says which; the machine is told.
    let (mut mia, _) = app.join(&mut owner, "mia", &["member"]).await;
    mia.put(&path, json!({ "files": ["/etc/app/app.conf"] }))
        .await
        .refused(403, "forbidden");
    for bad in [
        json!(["etc/app.conf"]),
        json!(["/etc/../shadow"]),
        json!((0..201).map(|n| format!("/f{n}")).collect::<Vec<_>>()),
    ] {
        owner
            .put(&path, json!({ "files": bad }))
            .await
            .refused(400, "invalid_paths");
    }
    let folder = owner.node(app.root().await, "folder", "plain").await;
    owner
        .put(
            &format!("/api/v1/nodes/{folder}/watch"),
            json!({ "files": ["/etc/app/app.conf"] }),
        )
        .await
        .refused(409, "no_agent");
    let before = app.events().await;
    owner
        .put(
            &path,
            json!({ "files": ["/etc/nginx/nginx.conf", "/etc/app/app.conf", "/etc/app/app.conf"] }),
        )
        .await
        .ok();
    let told = loop {
        if let Down::Watch { files } = next(&mut link).await
            && !files.is_empty()
        {
            break files;
        }
    };
    assert_eq!(told, ["/etc/app/app.conf", "/etc/nginx/nginx.conf"]);
    assert_eq!(app.event_types_since(before).await, ["watch.changed"]);

    // What the machine says of them: a fingerprint, or why there is none.
    let with = |sha: &str| {
        let mut report = report();
        report.files = Found::Ok {
            items: vec![
                FileState {
                    path: "/etc/app/app.conf".to_owned(),
                    sha256: sha.to_owned(),
                    size: 120,
                    modified: 1_790_000_000,
                    error: String::new(),
                },
                FileState {
                    path: "/etc/nginx/nginx.conf".to_owned(),
                    error:
                        "not below a directory this machine's configuration lets PilotTree watch"
                            .to_owned(),
                    ..FileState::default()
                },
            ],
        };
        report
    };
    tell(&mut link, with(&"a".repeat(64))).await;
    // (The report has been read for the map: what it found waits.)
    items(&mut owner, "pending", 7).await;
    let shown = eventually(&mut owner, &path, |shown| {
        shown["files"][0]["sha256"].is_string()
    })
    .await;
    assert_eq!(shown["watching"], "ok");
    assert_eq!(shown["files"][0]["path"], "/etc/app/app.conf");
    assert_eq!(shown["files"][0]["changed_at"], Value::Null);
    assert!(
        shown["files"][1]["error"]
            .as_str()
            .unwrap()
            .contains("not below")
    );
    // The first sight of a file is not a change.
    let events = app.events().await;
    tell(&mut link, with(&"b".repeat(64))).await;
    let changed = eventually(&mut owner, &path, |shown| {
        shown["files"][0]["changed_at"].is_string()
    })
    .await;
    assert_eq!(changed["files"][1]["changed_at"], Value::Null);
    assert_eq!(app.event_types_since(events).await, ["change.detected"]);
    let payload: sqlx::types::Json<Value> = sqlx::query_scalar(
        "SELECT payload FROM event WHERE type = 'change.detected' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        (payload.0["what"].as_str(), payload.0["key"].as_str()),
        (Some("file"), Some("/etc/app/app.conf"))
    );
    assert_eq!(payload.0["explained"], false);
    // On the machine's node, for whoever looks at the map.
    assert_eq!(
        map_state(&mut owner).await["unexplained"][machine.to_string()]["count"],
        1
    );

    // A machine that comes back is told again what to watch.
    drop(link);
    let (mut again, _) = crate::agents::connect(&identity, "1.0.0", UpdateMode::Off)
        .await
        .unwrap();
    let told = loop {
        if let Down::Watch { files } = next(&mut again).await {
            break files;
        }
    };
    assert_eq!(told.len(), 2);
    // No longer watched: no longer compared.
    owner.put(&path, json!({ "files": [] })).await.ok();
    assert_eq!(owner.get(&path).await.ok()["files"], json!([]));
}

#[tokio::test]
async fn a_name_that_resolves_to_a_machine_is_connected_to_it_and_a_change_is_noticed() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (machine, _, _identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "web-1", UpdateMode::Off).await;
    tell(&mut link, report()).await;
    let waiting = items(&mut owner, "pending", 7).await;
    let made = owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": named(&waiting, "shop/web")["id"] }, { "id": named(&waiting, "shop.example.com")["id"] }] }),
        )
        .await
        .ok();
    let site = id(&made["confirmed"][1]["node"]);

    // What names resolve to is asked of something that can be told here.
    let table: Arc<Mutex<HashMap<String, Option<Vec<String>>>>> = Arc::default();
    let answers = Arc::clone(&table);
    *app.state.resolver.write().unwrap() = Arc::new(move |name: String| {
        let answer = answers.lock().unwrap().get(&name).cloned().flatten();
        let answered: std::pin::Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>> =
            Box::pin(async move { answer });
        answered
    });
    let set = |name: &str, addresses: Option<&[&str]>| {
        table.lock().unwrap().insert(
            name.to_owned(),
            addresses.map(|addresses| {
                addresses
                    .iter()
                    .map(|&address| address.to_owned())
                    .collect()
            }),
        );
    };
    set("shop.example.com", Some(&["203.0.113.9"]));
    set(
        "www.shop.example.com",
        Some(&["198.51.100.7", "198.51.100.8"]),
    );
    set("admin.example.com", None);
    let before = app.events().await;
    // The two names of the site; what could not be asked — the names of
    // the sites that still wait — is not counted.
    assert_eq!(
        pilottree_server::discovery::resolve_sites(&app.state)
            .await
            .unwrap(),
        2
    );
    let tree = owner.get("/api/v1/tree").await.ok();
    let dns: Vec<&Value> = tree["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["type"] == "dns")
        .collect();
    assert_eq!(dns.len(), 1);
    assert_eq!(
        (&dns[0]["from_node"], &dns[0]["to_node"]),
        (&json!(site), &json!(machine))
    );
    assert_eq!(app.event_types_since(before).await, ["edge.created"]);

    // The same answers, in another order: nothing changed.
    set(
        "www.shop.example.com",
        Some(&["198.51.100.8", "198.51.100.7"]),
    );
    let events = app.events().await;
    pilottree_server::discovery::resolve_sites(&app.state)
        .await
        .unwrap();
    assert_eq!(app.events().await, events);
    // Pointed somewhere else: a change on the site, of unknown origin.
    set("shop.example.com", Some(&["192.0.2.66"]));
    pilottree_server::discovery::resolve_sites(&app.state)
        .await
        .unwrap();
    assert_eq!(app.event_types_since(events).await, ["change.detected"]);
    let state = map_state(&mut owner).await;
    assert_eq!(state["unexplained"][site.to_string()]["count"], 1);
    // Not being able to ask is not "resolves to nothing".
    set("shop.example.com", None);
    let events = app.events().await;
    pilottree_server::discovery::resolve_sites(&app.state)
        .await
        .unwrap();
    assert_eq!(app.events().await, events);
}

/// Whoever sends alerts: no cookie, a token of a source.
fn monitoring<'a>(app: &'a TestApp, token: Option<&str>) -> Client<'a> {
    Client {
        app,
        cookie: None,
        bearer: token.map(str::to_owned),
        origin: None,
        ip: None,
    }
}

#[tokio::test]
async fn an_alert_is_matched_to_a_node_and_opens_an_incident() {
    let app = TestApp::new().await;
    let url = app.listen().await;
    let (mut owner, olivia) = app.set_up().await;
    let (machine, _, _identity, mut link) =
        enrolled(&app, &url, &mut owner, &olivia, "web-1", UpdateMode::Off).await;
    tell(&mut link, report()).await;
    let waiting = items(&mut owner, "pending", 7).await;
    let made = owner
        .post(
            "/api/v1/discovery/confirm",
            json!({ "items": [{ "id": named(&waiting, "shop/web")["id"] }] }),
        )
        .await
        .ok();
    let web = id(&made["confirmed"][0]["node"]);
    let (mut mia, _) = app.join(&mut owner, "mia", &["member"]).await;
    let (mut vic, _) = app.join(&mut owner, "vic", &[]).await;

    // Where alerts come from is a platform administrator's to say. The
    // token is shown once, and kept as a hash.
    mia.post(
        "/api/v1/admin/alert-sources",
        json!({ "name": "prometheus" }),
    )
    .await
    .refused(403, "not_platform_admin");
    owner.reauth(&olivia).await;
    let source = owner
        .post(
            "/api/v1/admin/alert-sources",
            json!({ "name": "prometheus" }),
        )
        .await
        .ok();
    let token = source["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("pth_"));
    let hook = format!("/api/v1/hooks/alerts/{}", id(&source["id"]));
    assert!(source["address"].as_str().unwrap().ends_with(&hook));
    owner
        .post(
            "/api/v1/admin/alert-sources",
            json!({ "name": "prometheus" }),
        )
        .await
        .refused(409, "already_exists");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_source WHERE token_hash = $1")
        .bind(token.as_bytes())
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(kept, 0);

    // Only with the source's own token, and that token opens nothing else.
    let alert = json!({
        "title": "Latency high", "status": "firing", "severity": "page", "key": "latency-web",
        "description": "p99 above two seconds for ten minutes", "labels": { "container": "shop-web-1" },
    });
    monitoring(&app, None)
        .post(&hook, alert.clone())
        .await
        .refused(403, "invalid_hook_token");
    monitoring(&app, Some("pth_not-the-token"))
        .post(&hook, alert.clone())
        .await
        .refused(403, "invalid_hook_token");
    monitoring(&app, Some(&token))
        .post(
            &format!("/api/v1/hooks/alerts/{}", Uuid::new_v4()),
            alert.clone(),
        )
        .await
        .refused(403, "invalid_hook_token");
    monitoring(&app, Some(&token))
        .get("/api/v1/tree")
        .await
        .refused(401, "not_signed_in");
    monitoring(&app, Some(&token))
        .post(&hook, json!({ "status": "firing" }))
        .await
        .refused(400, "invalid_alert");

    // It names a container a node stands for: the alert is about that
    // node, an incident is opened, and whoever manages the node is told.
    let before = app.events().await;
    let unread = owner.get("/api/v1/me/notifications").await.ok()["unread"]
        .as_i64()
        .unwrap();
    let taken = monitoring(&app, Some(&token))
        .post(&hook, alert.clone())
        .await
        .ok();
    assert_eq!(taken, json!({ "alerts": 1, "matched": 1 }));
    assert_eq!(
        app.event_types_since(before).await,
        ["alert.fired", "incident.opened"]
    );
    assert_eq!(
        owner.get("/api/v1/me/notifications").await.ok()["unread"],
        unread + 1
    );
    let listed = mia.get("/api/v1/incidents").await.ok();
    assert_eq!(listed["incidents"].as_array().unwrap().len(), 1);
    let incident = &listed["incidents"][0];
    assert_eq!(
        (
            incident["title"].as_str(),
            incident["status"].as_str(),
            incident["severity"].as_str(),
            &incident["firing"]
        ),
        (Some("Latency high"), Some("open"), Some("page"), &json!(1))
    );
    assert_eq!(incident["nodes"], json!([{ "id": web, "name": "web" }]));
    assert_eq!(incident["opened_by"], "alerts: prometheus");
    assert_eq!(listed["alerts"][0]["node"]["id"], json!(web));
    let incident = id(&incident["id"]);
    let path = format!("/api/v1/incidents/{incident}");

    // Told again while it fires: the same alert. Something else going
    // wrong on the node meanwhile is part of the same incident.
    let events = app.events().await;
    monitoring(&app, Some(&token)).post(&hook, alert).await.ok();
    assert_eq!(app.events().await, events);
    // (By the address alone, for a tool that cannot send a header.)
    monitoring(&app, None)
        .post(
            &format!("{hook}?token={token}"),
            json!({ "title": "Errors above 5%", "node": web, "key": "errors-web" }),
        )
        .await
        .ok();
    let shown = mia.get(&path).await.ok();
    let alerts = shown["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        (&alerts[0]["count"], alerts[0]["description"].as_str()),
        (&json!(2), Some("p99 above two seconds for ten minutes"))
    );
    let said: Vec<&str> = shown["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|update| update["text"].as_str().unwrap())
        .collect();
    assert_eq!(said, ["Firing: Latency high", "Firing: Errors above 5%"]);
    assert_eq!(
        mia.get("/api/v1/incidents").await.ok()["incidents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Alertmanager's own shape; its instance is the machine.
    let group = json!({
        "version": "4", "status": "firing",
        "alerts": [
            { "status": "firing", "fingerprint": "f00d", "labels": { "alertname": "DiskFull", "instance": "web-1:9100" },
              "annotations": { "summary": "Disk almost full" }, "generatorURL": "http://prometheus.example.com/g" },
            { "status": "firing", "fingerprint": "beef", "labels": { "alertname": "Mystery", "instance": "nowhere:1" },
              "annotations": {} },
        ],
    });
    let taken = monitoring(&app, Some(&token)).post(&hook, group).await.ok();
    assert_eq!(taken, json!({ "alerts": 2, "matched": 1 }));
    let listed = owner.get("/api/v1/incidents").await.ok();
    assert_eq!(listed["incidents"].as_array().unwrap().len(), 2);
    assert_eq!(listed["incidents"][0]["nodes"][0]["id"], json!(machine));
    // What names nothing known opens nothing; an administrator sees it.
    let sources = owner.get("/api/v1/admin/alert-sources").await.ok();
    assert_eq!(sources["sources"][0]["firing"], 4);
    assert_eq!(sources["unmatched"].as_array().unwrap().len(), 1);
    assert_eq!(sources["unmatched"][0]["title"], "Mystery");

    // Resolved, one after the other: the incident says so, and stays open
    // for a person to close.
    let resolve = |key: &str| json!({ "key": key, "status": "resolved", "title": "x" });
    monitoring(&app, Some(&token))
        .post(&hook, resolve("latency-web"))
        .await
        .ok();
    monitoring(&app, Some(&token))
        .post(&hook, resolve("errors-web"))
        .await
        .ok();
    monitoring(&app, Some(&token))
        .post(&hook, resolve("never-fired"))
        .await
        .ok();
    let shown = mia.get(&path).await.ok();
    assert_eq!(
        (&shown["firing"], shown["status"].as_str()),
        (&json!(0), Some("open"))
    );
    let last = shown["updates"].as_array().unwrap().last().unwrap()["text"]
        .as_str()
        .unwrap();
    assert!(
        last.ends_with("No alert of this incident is firing any more."),
        "{last}"
    );
    assert!(
        shown["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|alert| alert["state"] == "resolved")
    );

    // Whoever sees a node it is about sees it, says something, changes it.
    assert_eq!(shown["can"]["change"], true);
    mia.patch(&path, json!({ "text": "Looking at the proxy." }))
        .await
        .ok();
    mia.patch(&path, json!({ "status": "mitigated", "owner": olivia.id }))
        .await
        .ok();
    for (bad, code) in [
        (json!({ "status": "forgotten" }), "invalid_incident_status"),
        (json!({ "title": "  " }), "invalid_title"),
        (json!({ "owner": Uuid::new_v4() }), "invalid_owner"),
    ] {
        mia.patch(&path, bad).await.refused(400, code);
    }
    let events = app.events().await;
    mia.patch(&path, json!({ "status": "closed", "summary": "A proxy timeout was too short.", "text": "Raised it." }))
        .await
        .ok();
    assert_eq!(app.event_types_since(events).await, ["incident.closed"]);
    let closed = mia.get(&path).await.ok();
    assert_eq!(
        (closed["status"].as_str(), closed["summary"].as_str()),
        (Some("closed"), Some("A proxy timeout was too short."))
    );
    assert!(closed["closed_at"].is_string());
    assert_eq!(closed["owner"]["id"], json!(olivia.id));
    let updates = closed["updates"].as_array().unwrap();
    let tail: Vec<(&str, &Value)> = updates[updates.len() - 3..]
        .iter()
        .map(|update| (update["text"].as_str().unwrap(), &update["status"]))
        .collect();
    assert_eq!(
        tail,
        [
            ("Looking at the proxy.", &Value::Null),
            ("", &json!("mitigated")),
            ("Raised it.", &json!("closed"))
        ]
    );
    // Closed ones are not listed unless asked for; one can be opened again.
    assert_eq!(
        mia.get("/api/v1/incidents").await.ok()["incidents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        mia.get("/api/v1/incidents?show=all").await.ok()["incidents"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    mia.patch(&path, json!({ "status": "open" })).await.ok();
    assert_eq!(mia.get(&path).await.ok()["closed_at"], Value::Null);

    // Someone who sees none of its nodes: it is not there.
    assert_eq!(
        vic.get("/api/v1/incidents").await.ok(),
        json!({ "incidents": [], "alerts": [] })
    );
    vic.get(&path).await.refused(404, "not_found");
    vic.patch(&path, json!({ "text": "hello" }))
        .await
        .refused(404, "not_found");
    vic.post("/api/v1/incidents", json!({ "title": "Mine", "node": web }))
        .await
        .refused(404, "not_found");
    // A person opens one by hand; it is about at least one node.
    let by_hand = mia
        .post(
            "/api/v1/incidents",
            json!({ "title": "Checkout is slow", "node": web, "text": "Customers say so." }),
        )
        .await
        .ok();
    let by_hand = format!("/api/v1/incidents/{}", id(&by_hand["id"]));
    assert_eq!(mia.get(&by_hand).await.ok()["opened_by"], "mia");
    mia.post(&format!("{by_hand}/nodes"), json!({ "node": machine }))
        .await
        .ok();
    assert_eq!(
        mia.get(&by_hand).await.ok()["nodes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    mia.delete(&format!("{by_hand}/nodes/{web}")).await.ok();
    mia.delete(&format!("{by_hand}/nodes/{machine}"))
        .await
        .refused(409, "last_node");

    // What an alert or a person said is in no event.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM event WHERE payload::text LIKE '%two seconds%' OR payload::text LIKE '%Looking at%'
            OR payload::text LIKE '%timeout was too short%'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
    // A source that is removed takes its alerts with it; incidents stay.
    owner.reauth(&olivia).await;
    owner
        .delete(&format!(
            "/api/v1/admin/alert-sources/{}",
            id(&source["id"])
        ))
        .await
        .ok();
    monitoring(&app, Some(&token))
        .post(&hook, json!({ "title": "After" }))
        .await
        .refused(403, "invalid_hook_token");
    assert_eq!(
        owner.get("/api/v1/incidents?show=all").await.ok()["incidents"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

const PACK: &str = include_str!("../../../packs/web-service.toml");

#[tokio::test]
async fn a_content_pack_is_installed_and_nodes_are_made_from_its_template() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let (mut mia, maria) = app.join(&mut owner, "mia", &["member"]).await;
    let content = json!({ "content": PACK });

    // Read through first: what it holds, and nothing is changed.
    mia.post("/api/v1/admin/packs/inspect", content.clone())
        .await
        .refused(403, "not_platform_admin");
    let read = owner
        .post("/api/v1/admin/packs/inspect", content.clone())
        .await
        .ok();
    assert_eq!(read["problems"], json!([]));
    assert_eq!(
        (read["pack"]["id"].as_str(), &read["installed"]),
        (Some("web-service"), &Value::Null)
    );
    // The commands a template would have a node deployed with are shown.
    assert_eq!(
        read["pack"]["templates"][0]["nodes"][0]["deploy"]["deploy"],
        json!(["docker", "compose", "up", "-d"])
    );
    let taking = PACK.replace("web-service.database", "service");
    let wrong = owner
        .post("/api/v1/admin/packs/inspect", json!({ "content": taking }))
        .await
        .ok();
    assert!(wrong["problems"].as_array().unwrap().iter().any(|problem| {
        problem
            .as_str()
            .unwrap()
            .contains("is not `web-service.<name>`")
    }));
    let nonsense = owner
        .post(
            "/api/v1/admin/packs/inspect",
            json!({ "content": "[pack]\nid = \"x\"\n[run]\ncommand = \"true\"" }),
        )
        .await
        .ok();
    assert_eq!(nonsense["pack"], Value::Null);
    let kinds = |registry: &Value| -> Vec<String> {
        registry["node_types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| kind["key"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(
        !kinds(&owner.get("/api/v1/registry").await.ok())
            .contains(&"web-service.database".to_owned())
    );

    // Installed by a platform administrator; one that is wrong is not.
    owner.reauth(&olivia).await;
    owner
        .post("/api/v1/admin/packs", json!({ "content": taking }))
        .await
        .refused(400, "invalid_pack");
    let before = app.events().await;
    let installed = owner
        .post("/api/v1/admin/packs", content.clone())
        .await
        .ok();
    assert_eq!(
        installed,
        json!({ "id": "web-service", "version": "1.0.0" })
    );
    assert_eq!(
        app.event_types_since(before).await,
        ["registry.applied", "pack.installed"]
    );
    assert!(
        kinds(&owner.get("/api/v1/registry").await.ok())
            .contains(&"web-service.database".to_owned())
    );
    let listed = mia.get("/api/v1/packs").await.ok();
    assert_eq!(
        listed["packs"][0]["templates"][0]["key"],
        "service-with-database"
    );
    assert_eq!(listed["packs"][0]["sha256"].as_str().unwrap().len(), 64);
    let rules = owner.get("/api/v1/admin/settings").await.ok()["settings"]["risk_rules"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        rules.contains(
            "# pack web-service\nschema: **/prisma/**, *.prisma\n# end pack web-service\n"
        ),
        "{rules}"
    );
    assert_eq!(
        owner
            .post("/api/v1/admin/packs/inspect", content.clone())
            .await
            .ok()["installed"],
        "1.0.0"
    );

    // A template makes its nodes under a node, for whoever could have
    // made them by hand — all of them or none.
    let shops = owner.node(root, "folder", "shops").await;
    let apply = format!("/api/v1/nodes/{shops}/from-template");
    let ask = |name: &str| json!({ "pack": "web-service", "template": "service-with-database", "params": { "name": name } });
    mia.reauth(&maria).await;
    mia.post(&apply, ask("shop"))
        .await
        .refused(403, "forbidden");
    for (bad, status, code) in [
        (
            json!({ "pack": "web-service", "template": "service-with-database", "params": { "name": "a; rm -rf /" } }),
            400,
            "invalid_params",
        ),
        (
            json!({ "pack": "web-service", "template": "service-with-database", "params": { "host": "x" } }),
            400,
            "invalid_params",
        ),
        (
            json!({ "pack": "web-service", "template": "nothing" }),
            404,
            "not_found",
        ),
        (
            json!({ "pack": "nothing", "template": "service-with-database" }),
            404,
            "not_found",
        ),
    ] {
        owner.post(&apply, bad).await.refused(status, code);
    }
    let before = app.events().await;
    let made = owner.post(&apply, ask("shop")).await.ok();
    let nodes = made["nodes"].as_array().unwrap();
    let names: Vec<&str> = nodes
        .iter()
        .map(|node| node["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["shop", "shop.example.com", "shop-db"]);
    assert_eq!(made["deploy_definitions"], 1);
    // The owner could have published the page and approved the entry.
    assert_eq!(made["pages"], json!({ "published": 1, "drafted": 0 }));
    assert_eq!(made["memory"], json!({ "in_effect": 1, "proposed": 0 }));
    assert_eq!(made["skipped"], json!([]));
    let (service, site, database) = (
        id(&nodes[0]["id"]),
        id(&nodes[1]["id"]),
        id(&nodes[2]["id"]),
    );
    let on_map = tree_node(&mut owner, service).await;
    assert_eq!(
        (
            on_map["type"].as_str(),
            on_map["status"].as_str(),
            on_map["source"].as_str(),
            &on_map["parent_id"]
        ),
        (
            Some("service"),
            Some("planned"),
            Some("imported"),
            &json!(shops)
        )
    );
    assert_eq!(
        on_map["attrs"]["template"],
        json!({ "pack": "web-service", "template": "service-with-database" })
    );
    assert_eq!(
        tree_node(&mut owner, site).await["parent_id"],
        json!(service)
    );
    assert_eq!(
        tree_node(&mut owner, database).await["type"],
        "web-service.database"
    );
    let tree = owner.get("/api/v1/tree").await.ok();
    let edge = &tree["edges"][0];
    assert_eq!(
        (&edge["from_node"], &edge["to_node"], edge["type"].as_str()),
        (&json!(service), &json!(database), Some("web-service.reads"))
    );
    let page = owner
        .get(&format!("/api/v1/nodes/{service}/manual"))
        .await
        .ok();
    assert_eq!(page["page"]["title"], "shop");
    assert!(
        page["page"]["body"]
            .as_str()
            .unwrap()
            .contains("The shop service.")
    );
    let remembered = owner
        .get(&format!("/api/v1/memory?node={service}"))
        .await
        .ok();
    assert_eq!(
        remembered["entries"][0]["summary"],
        "shop is deployed with its compose file"
    );
    let deploy = owner
        .get(&format!("/api/v1/nodes/{service}/deploy"))
        .await
        .ok();
    assert_eq!(
        deploy["definition"]["deploy"],
        json!(["docker", "compose", "up", "-d"])
    );
    let kinds_seen = app.event_types_since(before).await;
    for kind in [
        "node.created",
        "edge.created",
        "deploy.definition_saved",
        "template.applied",
        "manual.published",
        "memory.added",
    ] {
        assert!(
            kinds_seen.iter().any(|seen| seen == kind),
            "{kind} in {kinds_seen:?}"
        );
    }
    // The same again: a name is taken, and nothing of it is made.
    let count = owner.get("/api/v1/tree").await.ok()["nodes"]
        .as_array()
        .unwrap()
        .len();
    owner
        .post(&apply, ask("shop"))
        .await
        .refused(409, "name_taken");
    assert_eq!(
        owner.get("/api/v1/tree").await.ok()["nodes"]
            .as_array()
            .unwrap()
            .len(),
        count
    );

    // Someone who manages a node and decides nothing about its memory:
    // the nodes are made, the page and the entry wait for someone.
    let hers = owner.node(root, "folder", "hers").await;
    owner
        .grant(hers, ("account", maria.id), "node.manage", "allow")
        .await
        .ok();
    let made = mia
        .post(&format!("/api/v1/nodes/{hers}/from-template"), ask("blog"))
        .await
        .ok();
    assert_eq!(made["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(made["pages"], json!({ "published": 0, "drafted": 1 }));
    assert_eq!(made["memory"], json!({ "in_effect": 0, "proposed": 1 }));

    // While something is of a kind it defines, a pack stays.
    owner.reauth(&olivia).await;
    owner
        .delete("/api/v1/admin/packs/web-service")
        .await
        .refused(409, "pack_in_use");
    mia.delete("/api/v1/admin/packs/web-service")
        .await
        .refused(403, "not_platform_admin");
    for node in [database, id(&made["nodes"][2]["id"])] {
        owner.delete(&format!("/api/v1/nodes/{node}")).await.ok();
    }
    owner.delete("/api/v1/admin/packs/web-service").await.ok();
    assert_eq!(owner.get("/api/v1/packs").await.ok()["packs"], json!([]));
    assert!(
        !kinds(&owner.get("/api/v1/registry").await.ok())
            .contains(&"web-service.database".to_owned())
    );
    let rules = owner.get("/api/v1/admin/settings").await.ok()["settings"]["risk_rules"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!rules.contains("pack web-service"), "{rules}");
    // What was made from it stays.
    assert_eq!(tree_node(&mut owner, service).await["name"], "shop");
    owner
        .delete("/api/v1/admin/packs/web-service")
        .await
        .refused(404, "not_found");
}

#[tokio::test]
async fn the_tree_is_written_to_a_file_and_read_back() {
    let app = TestApp::new().await;
    let (mut owner, _olivia) = app.set_up().await;
    let root = app.root().await;
    let shop = owner.node(root, "folder", "shop").await;
    let api = owner
        .post(
            "/api/v1/nodes",
            json!({ "parent_id": shop, "type": "service", "name": "api", "environment": null,
                    "attrs": { "service": { "manager": "container", "name": "shop-api-1" } } }),
        )
        .await
        .ok();
    let api = id(&api["id"]);
    let www = owner.node(api, "site", "www").await;
    owner
        .post(
            "/api/v1/edges",
            json!({ "from_node": www, "to_node": api, "type": "http", "status": "planned" }),
        )
        .await
        .ok();
    let (mut mia, _) = app.join(&mut owner, "mia", &["member"]).await;
    let (mut vic, _) = app.join(&mut owner, "vic", &[]).await;

    // Whoever sees the nodes can have them as a file.
    let exported = mia
        .get(&format!("/api/v1/nodes/{root}/tree-file"))
        .await
        .ok();
    assert_eq!(exported["nodes"], 3);
    let text = exported["content"].as_str().unwrap().to_owned();
    let file: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["format"], "pilottree.tree/1");
    assert_eq!(
        file["nodes"],
        json!([{ "name": "shop", "type": "folder", "children": [
            { "name": "api", "type": "service",
              "attrs": { "service": { "manager": "container", "name": "shop-api-1" } },
              "children": [{ "name": "www", "type": "site" }] },
        ] }])
    );
    assert_eq!(
        file["edges"],
        json!([{ "from": "shop/api/www", "to": "shop/api", "type": "http", "status": "planned" }])
    );
    vic.get(&format!("/api/v1/nodes/{root}/tree-file"))
        .await
        .refused(404, "not_found");

    // Read back somewhere else: first only said, then done.
    let copy = owner.node(root, "folder", "copy").await;
    let import = format!("/api/v1/nodes/{copy}/tree-file");
    mia.post(&import, json!({ "content": text }))
        .await
        .refused(403, "forbidden");
    owner
        .post(
            &import,
            json!({ "content": text.replace("pilottree.tree/1", "something/9") }),
        )
        .await
        .refused(400, "invalid_tree_file");
    owner
        .post(&import, json!({ "content": "not json" }))
        .await
        .refused(400, "invalid_tree_file");
    let count = owner.get("/api/v1/tree").await.ok()["nodes"]
        .as_array()
        .unwrap()
        .len();
    let plan = owner
        .post(
            &format!("{import}?dry_run=true"),
            json!({ "content": text }),
        )
        .await
        .ok();
    assert_eq!(plan["applied"], false);
    assert_eq!(plan["create"], json!(["shop", "shop/api", "shop/api/www"]));
    assert_eq!(plan["edges"].as_array().unwrap().len(), 1);
    assert_eq!(plan["problems"], json!([]));
    assert_eq!(
        owner.get("/api/v1/tree").await.ok()["nodes"]
            .as_array()
            .unwrap()
            .len(),
        count
    );
    let before = app.events().await;
    let done = owner.post(&import, json!({ "content": text })).await.ok();
    assert_eq!(
        (&done["applied"], done["create"].as_array().unwrap().len()),
        (&json!(true), 3)
    );
    assert_eq!(
        app.event_types_since(before).await,
        [
            "node.created",
            "node.created",
            "node.created",
            "edge.created",
            "tree.imported"
        ]
    );
    // What comes out of the copy is what went in.
    let again = owner
        .get(&format!("/api/v1/nodes/{copy}/tree-file"))
        .await
        .ok();
    assert_eq!(again["content"], json!(text));
    // Read a second time, nothing is left to do.
    let twice = owner.post(&import, json!({ "content": text })).await.ok();
    assert_eq!(
        (
            &twice["create"],
            &twice["update"],
            &twice["unchanged"],
            &twice["edges"]
        ),
        (&json!([]), &json!([]), &json!(3), &json!([]))
    );

    // Changed in the file: what differs is changed, what is new is made,
    // and what the file no longer names is left as it is.
    let mut changed = file.clone();
    changed["nodes"][0]["children"][0]["status"] = json!("planned");
    // (The file says nothing of what the node is on its machine.)
    changed["nodes"][0]["children"][0]["attrs"] = json!({ "port": 8080 });
    changed["nodes"][0]["children"][0]["children"] = json!([]);
    changed["nodes"][0]["children"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "name": "worker", "type": "service" }));
    changed["edges"] = json!([]);
    let done = owner
        .post(&import, json!({ "content": changed.to_string() }))
        .await
        .ok();
    assert_eq!(done["applied"], true);
    assert_eq!(done["create"], json!(["shop/worker"]));
    assert_eq!(
        done["update"],
        json!([{ "path": "shop/api", "fields": ["status", "attrs"] }])
    );
    assert_eq!(done["unchanged"], 1);
    let after: Value = serde_json::from_str(
        owner
            .get(&format!("/api/v1/nodes/{copy}/tree-file"))
            .await
            .ok()["content"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let api_now = &after["nodes"][0]["children"][0];
    assert_eq!(
        (api_now["status"].as_str(), &api_now["attrs"]["port"]),
        (Some("planned"), &json!(8080))
    );
    // Nothing the node had is taken away, and nothing is deleted.
    assert_eq!(api_now["attrs"]["service"]["name"], "shop-api-1");
    assert_eq!(api_now["children"][0]["name"], "www");
    assert_eq!(after["edges"].as_array().unwrap().len(), 1);

    // Something in the file cannot be: nothing of the file is done.
    let mut wrong = changed.clone();
    wrong["nodes"][0]["type"] = json!("server");
    wrong["nodes"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "name": "late", "type": "folder" }));
    let refused = owner
        .post(&import, json!({ "content": wrong.to_string() }))
        .await
        .ok();
    assert_eq!(refused["applied"], false);
    assert_eq!(
        refused["problems"],
        json!(["shop: is a folder, the file says server"])
    );
    let tree = owner.get("/api/v1/tree").await.ok();
    assert!(
        !tree["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["name"] == "late")
    );
}
