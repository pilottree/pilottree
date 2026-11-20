//! The map's raw material: what machines are found to hold.
//!
//! Every report of a machine is read for the things a map is made of —
//! containers (the several of one compose service as one), the machine's
//! own systemd services, the names its reverse proxies answer to and where
//! they send requests. Each is an *item*. An item is on no map, and can be
//! acted on by nobody, until someone who manages the place it would go
//! confirms it: that makes a node of it, or ties it to a node that stands
//! for it already. Until then it waits in a list, so that discovery never
//! fills the tree by itself (SPEC §16).
//!
//! Once an item is tied to a node, the node says when what it stands for
//! is no longer there or no longer runs; connections found between two
//! items become edges when both ends are nodes; and what should not change
//! by itself — a container's image, a watched file, what a name resolves
//! to — is fingerprinted, and a change is recorded with whether anything
//! PilotTree did on that machine in the meantime could explain it.

use std::collections::{BTreeMap, BTreeSet};

use pilottree_core::builtin::event;
use pilottree_proto::inventory::{Container, Found, Inventory, Upstream};
use pilottree_proto::message::Down;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::Permit;
use crate::error::ApiResult;
use crate::events;
use crate::state::AppState;

/// The most a single report is read for.
const MAX_ITEMS: usize = 1000;

/// Something a report holds that could be a node.
#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub kind: &'static str,
    pub key: String,
    pub name: String,
    pub facts: Value,
    pub running: bool,
    /// How a node would name it to have it controlled: the manager, and
    /// every name it goes by there.
    pub service: Option<(&'static str, Vec<String>)>,
    /// For a site: where its proxy sends requests.
    pub upstreams: Vec<Upstream>,
    /// For a container: what its image is, whatever it is called.
    pub image: String,
}

/// Which kinds a report could speak of at all: of a kind it could not
/// look at, nothing is concluded from its silence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Looked {
    pub containers: bool,
    pub units: bool,
    pub sites: bool,
}

fn container_key(container: &Container) -> String {
    match (&container.project, &container.service) {
        (Some(project), Some(service)) if !project.is_empty() && !service.is_empty() => {
            format!("{project}/{service}")
        }
        _ => container.name.clone(),
    }
}

/// PilotTree's own services are not what a map is of.
fn own_unit(name: &str) -> bool {
    name.starts_with("pilottree-") || name.starts_with("pt-")
}

/// What a report holds that could be nodes.
#[must_use]
pub fn candidates(inventory: &Inventory) -> (Vec<Candidate>, Looked) {
    let looked = Looked {
        containers: matches!(inventory.containers, Found::Ok { .. }),
        units: matches!(inventory.units, Found::Ok { .. }),
        sites: matches!(inventory.proxies, Found::Ok { .. }),
    };
    let mut found = Vec::new();

    // The containers of one compose service are one thing on a map.
    let mut groups: BTreeMap<String, Vec<&Container>> = BTreeMap::new();
    for container in inventory.containers.items() {
        if !container.name.is_empty() {
            groups
                .entry(container_key(container))
                .or_default()
                .push(container);
        }
    }
    for (key, group) in groups {
        let first = group[0];
        let running = group.iter().any(|container| container.state == "running");
        let names: Vec<String> = group
            .iter()
            .map(|container| container.name.clone())
            .collect();
        let mut images: Vec<&str> = group
            .iter()
            .map(|container| container.image_id.as_str())
            .filter(|id| !id.is_empty())
            .collect();
        images.sort_unstable();
        images.dedup();
        let mut ports: BTreeSet<String> = BTreeSet::new();
        let mut addresses: BTreeSet<&str> = BTreeSet::new();
        for container in &group {
            for port in &container.ports {
                ports.insert(format!("{}/{}", port.host_port, port.protocol));
            }
            addresses.extend(container.addresses.iter().map(String::as_str));
        }
        let mut service_names = names.clone();
        service_names.extend(first.service.clone());
        found.push(Candidate {
            kind: "container",
            name: first.service.clone().unwrap_or_else(|| first.name.clone()),
            facts: json!({
                "image": first.image,
                "state": if running { "running" } else { first.state.as_str() },
                "status": first.status,
                "containers": names,
                "ports": ports,
                "addresses": addresses,
                "project": first.project,
                "service": first.service,
            }),
            running,
            service: Some(("container", service_names)),
            upstreams: Vec::new(),
            image: images.join(","),
            key,
        });
    }

    for unit in inventory.units.items() {
        if !unit.local || own_unit(&unit.name) {
            continue;
        }
        let short = unit.name.trim_end_matches(".service").to_owned();
        found.push(Candidate {
            kind: "unit",
            key: unit.name.clone(),
            name: short.clone(),
            facts: json!({
                "description": unit.description,
                "state": unit.active,
                "status": unit.sub,
            }),
            running: unit.active == "active",
            service: Some(("systemd", vec![unit.name.clone(), short])),
            upstreams: Vec::new(),
            image: String::new(),
        });
    }

    // A name answered on port 80 and on 443 is one site.
    let mut sites: BTreeMap<String, (BTreeSet<String>, Vec<Upstream>, bool)> = BTreeMap::new();
    for route in inventory.proxies.items() {
        let Some(first) = route.domains.first() else {
            continue;
        };
        let site = sites.entry(first.clone()).or_default();
        site.0.extend(route.domains.iter().cloned());
        for upstream in &route.upstreams {
            if !site.1.contains(upstream) {
                site.1.push(upstream.clone());
            }
        }
        site.2 |= route.tls;
    }
    for (key, (domains, upstreams, tls)) in sites {
        let to: Vec<String> = upstreams
            .iter()
            .map(|upstream| format!("{}:{}", upstream.host, upstream.port))
            .collect();
        found.push(Candidate {
            kind: "site",
            name: key.clone(),
            facts: json!({ "domains": domains, "tls": tls, "to": to }),
            running: true,
            service: None,
            upstreams,
            image: String::new(),
            key,
        });
    }
    (found, looked)
}

/// The container a proxy's destination leads to on its own machine, by
/// the container's key: named by a name the container goes by or by its
/// address, or — when the destination is the machine itself — by the port
/// a container publishes there.
#[must_use]
pub fn leads_to(upstream: &Upstream, inventory: &Inventory) -> Option<String> {
    let containers = inventory.containers.items();
    let host = upstream.host.as_str();
    let named = containers.iter().find(|container| {
        container.name == host
            || container.service.as_deref() == Some(host)
            || container.addresses.iter().any(|address| address == host)
    });
    if let Some(container) = named {
        return Some(container_key(container));
    }
    let itself = matches!(
        host,
        "localhost" | "127.0.0.1" | "::1" | "host.docker.internal"
    ) || inventory
        .host
        .addresses
        .iter()
        .any(|address| address == host);
    if !itself {
        return None;
    }
    containers
        .iter()
        .find(|container| {
            container
                .ports
                .iter()
                .any(|port| port.host_port == upstream.port && port.protocol != "udp")
        })
        .map(container_key)
}

/// The nodes at and below a machine's own that say what they are on it:
/// `attrs.service = {manager, name}` (as operations read it).
async fn declared(
    conn: &mut PgConnection,
    machine: Uuid,
) -> ApiResult<Vec<(Uuid, String, String)>> {
    let rows = sqlx::query(
        "WITH RECURSIVE below AS (
             SELECT id, attrs FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.attrs FROM node n JOIN below b ON n.parent_id = b.id
         )
         SELECT id, attrs -> 'service' ->> 'manager' AS manager, attrs -> 'service' ->> 'name' AS name
         FROM below WHERE attrs -> 'service' ->> 'name' IS NOT NULL",
    )
    .bind(machine)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            (
                row.get("id"),
                row.get::<Option<String>, _>("manager").unwrap_or_default(),
                row.get("name"),
            )
        })
        .collect())
}

fn short(fingerprint: &str) -> String {
    let plain = fingerprint.trim_start_matches("sha256:");
    plain.chars().take(12).collect()
}

/// Notes the fingerprint of something that should not change by itself.
/// When it differs from the one before, records the change — with whether
/// anything PilotTree did on that machine since could explain it.
#[allow(clippy::too_many_arguments)]
pub async fn fingerprinted(
    conn: &mut PgConnection,
    permit: &Permit,
    agent: Uuid,
    kind: &str,
    key: &str,
    fingerprint: &str,
    node: Uuid,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    let before = sqlx::query(
        "SELECT fingerprint, seen_at FROM observed WHERE agent_id = $1 AND kind = $2 AND key = $3 FOR UPDATE",
    )
    .bind(agent)
    .bind(kind)
    .bind(key)
    .fetch_optional(&mut *conn)
    .await?;
    let changed = before
        .as_ref()
        .is_some_and(|row| row.get::<String, _>("fingerprint") != fingerprint);
    sqlx::query(
        "INSERT INTO observed (agent_id, kind, key, fingerprint, seen_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (agent_id, kind, key) DO UPDATE SET fingerprint = EXCLUDED.fingerprint,
             seen_at = EXCLUDED.seen_at,
             changed_at = CASE WHEN observed.fingerprint <> EXCLUDED.fingerprint THEN EXCLUDED.seen_at
                               ELSE observed.changed_at END",
    )
    .bind(agent)
    .bind(kind)
    .bind(key)
    .bind(fingerprint)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    let Some(before) = before.filter(|_| changed) else {
        return Ok(false);
    };
    // What was done through PilotTree on that machine since it was last
    // seen as it was: operations, and turns of sessions that run there.
    let since: OffsetDateTime = before.get("seen_at");
    let did = sqlx::query(
        "SELECT (SELECT count(*) FROM operation WHERE agent_id = $1 AND created_at <= $3
                    AND state IN ('sent', 'running', 'done', 'failed', 'cancelled', 'lost')
                    AND COALESCE(finished_at, $3) >= $2) AS operations,
                (SELECT count(*) FROM turn WHERE agent_id = $1 AND received_at >= $2) AS turns",
    )
    .bind(agent)
    .bind(since)
    .bind(now)
    .fetch_one(&mut *conn)
    .await?;
    let (operations, turns): (i64, i64) = (did.get("operations"), did.get("turns"));
    events::append(
        conn,
        permit,
        event::CHANGE_DETECTED,
        Some(node),
        json!({
            "what": kind, "key": key,
            "from": short(&before.get::<String, _>("fingerprint")), "to": short(fingerprint),
            "explained": operations + turns > 0, "operations": operations, "turns": turns,
        }),
        now,
    )
    .await?;
    Ok(true)
}

/// Reads a machine's report for what a map is made of.
pub async fn observed(
    state: &AppState,
    agent: Uuid,
    inventory: &Inventory,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let (mut found, looked) = candidates(inventory);
    // More than this is not a machine anyone puts on a map item by item;
    // the same ones are kept each time, so nothing flickers.
    found.truncate(MAX_ITEMS);
    let permit = Permit::agent(agent, None);
    let mut tx = state.pool.begin().await?;
    let machine: Option<Uuid> =
        sqlx::query_scalar("SELECT node_id FROM agent WHERE id = $1 FOR SHARE")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
    let Some(machine) = machine else {
        return Ok(());
    };
    let declared = declared(&mut tx, machine).await?;
    let mut ids: BTreeMap<(&str, String), (Uuid, Option<Uuid>)> = BTreeMap::new();
    let mut fresh = 0;
    // The node that says it is this, on this machine, if one does.
    let claimed = |candidate: &Candidate| {
        candidate.service.as_ref().and_then(|(manager, names)| {
            declared
                .iter()
                .find(|(_, declared_manager, name)| {
                    (declared_manager.is_empty() || declared_manager == manager)
                        && names.iter().any(|known| known == name)
                })
                .map(|(node, _, _)| *node)
        })
    };

    for candidate in &found {
        let known = sqlx::query(
            "SELECT id, state, node_id, present, running FROM discovery_item
             WHERE agent_id = $1 AND kind = $2 AND key = $3 FOR UPDATE",
        )
        .bind(agent)
        .bind(candidate.kind)
        .bind(&candidate.key)
        .fetch_optional(&mut *tx)
        .await?;
        let (id, node) = if let Some(known) = known {
            let id: Uuid = known.get("id");
            let node: Option<Uuid> = known.get("node_id");
            // The node it was tied to is gone: it waits again.
            let item_state: String = known.get("state");
            let waits = item_state == "bound" && node.is_none();
            sqlx::query(
                "UPDATE discovery_item SET facts = $2, present = true, running = $3, last_seen = $4,
                     missing_since = NULL,
                     stopped_since = CASE WHEN $3 THEN NULL ELSE COALESCE(stopped_since, $4) END,
                     state = CASE WHEN $5 THEN 'pending' ELSE state END
                 WHERE id = $1",
            )
            .bind(id)
            .bind(sqlx::types::Json(&candidate.facts))
            .bind(candidate.running)
            .bind(now)
            .bind(waits)
            .execute(&mut *tx)
            .await?;
            if let Some(node) = node {
                let (was_present, was_running): (bool, bool) =
                    (known.get("present"), known.get("running"));
                let was_well = was_present && was_running;
                if was_well != candidate.running {
                    let kind = if candidate.running {
                        event::NODE_RECOVERED
                    } else {
                        event::NODE_DRIFTED
                    };
                    let payload = json!({
                        "what": if candidate.running { "back" } else { "stopped" },
                        "kind": candidate.kind, "key": candidate.key,
                    });
                    events::append(&mut tx, &permit, kind, Some(node), payload, now).await?;
                }
            }
            // It waits, and a node says by now that it is this: tied to it.
            let node = match node {
                None if item_state != "ignored" => {
                    let claimed = claimed(candidate);
                    if let Some(node) = claimed {
                        sqlx::query(
                            "UPDATE discovery_item SET state = 'bound', node_id = $2 WHERE id = $1",
                        )
                        .bind(id)
                        .bind(node)
                        .execute(&mut *tx)
                        .await?;
                    }
                    claimed
                }
                tied => tied,
            };
            (id, node)
        } else {
            // Something a node already says it is: tied to it at once.
            let node = claimed(candidate);
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO discovery_item (id, agent_id, kind, key, name, facts, state, node_id, present, running,
                     first_seen, last_seen, stopped_since)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, $10, $10, CASE WHEN $9 THEN NULL ELSE $10 END)",
            )
            .bind(id)
            .bind(agent)
            .bind(candidate.kind)
            .bind(&candidate.key)
            .bind(&candidate.name)
            .bind(sqlx::types::Json(&candidate.facts))
            .bind(if node.is_some() { "bound" } else { "pending" })
            .bind(node)
            .bind(candidate.running)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            if node.is_none() {
                fresh += 1;
            }
            (id, node)
        };
        ids.insert((candidate.kind, candidate.key.clone()), (id, node));
        if candidate.kind == "container" && !candidate.image.is_empty() {
            fingerprinted(
                &mut tx,
                &permit,
                agent,
                "image",
                &candidate.key,
                &candidate.image,
                node.unwrap_or(machine),
                now,
            )
            .await?;
        }
    }

    // What a kind's source could be asked about and did not mention is
    // no longer there.
    for (kind, asked) in [
        ("container", looked.containers),
        ("unit", looked.units),
        ("site", looked.sites),
    ] {
        if !asked {
            continue;
        }
        let seen: Vec<&str> = found
            .iter()
            .filter(|candidate| candidate.kind == kind)
            .map(|candidate| candidate.key.as_str())
            .collect();
        let gone = sqlx::query(
            "UPDATE discovery_item SET present = false, missing_since = $4
             WHERE agent_id = $1 AND kind = $2 AND present AND NOT (key = ANY($3))
             RETURNING key, node_id, running",
        )
        .bind(agent)
        .bind(kind)
        .bind(&seen)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        for row in gone {
            let node: Option<Uuid> = row.get("node_id");
            // One that had stopped was said to be wrong already.
            if let (Some(node), true) = (node, row.get::<bool, _>("running")) {
                let payload =
                    json!({ "what": "missing", "kind": kind, "key": row.get::<String, _>("key") });
                events::append(
                    &mut tx,
                    &permit,
                    event::NODE_DRIFTED,
                    Some(node),
                    payload,
                    now,
                )
                .await?;
            }
        }
    }

    // Where the proxies send what each name is asked.
    if looked.sites {
        sqlx::query(
            "DELETE FROM discovery_link WHERE from_item IN
                 (SELECT id FROM discovery_item WHERE agent_id = $1 AND kind = 'site')",
        )
        .bind(agent)
        .execute(&mut *tx)
        .await?;
        for candidate in found.iter().filter(|candidate| candidate.kind == "site") {
            let (from, from_node) = ids[&("site", candidate.key.clone())];
            for upstream in &candidate.upstreams {
                let target = leads_to(upstream, inventory)
                    .and_then(|key| ids.get(&("container", key)).copied());
                sqlx::query(
                    "INSERT INTO discovery_link (from_item, target, to_item, type) VALUES ($1, $2, $3, 'http')
                     ON CONFLICT DO NOTHING",
                )
                .bind(from)
                .bind(format!("{}:{}", upstream.host, upstream.port))
                .bind(target.map(|(item, _)| item))
                .execute(&mut *tx)
                .await?;
                if let (Some(from_node), Some((_, Some(to_node)))) = (from_node, target) {
                    connect(&mut tx, &permit, from_node, to_node, "http", now).await?;
                }
            }
        }
    }

    // The files the machine was asked about.
    if let Found::Ok { items } = &inventory.files {
        for file in items {
            let fingerprint = if file.error.is_empty() {
                file.sha256.clone()
            } else {
                format!("!{}", file.error)
            };
            fingerprinted(
                &mut tx,
                &permit,
                agent,
                "file",
                &file.path,
                &fingerprint,
                machine,
                now,
            )
            .await?;
        }
    }

    if fresh > 0 {
        events::append(
            &mut tx,
            &permit,
            event::DISCOVERY_FOUND,
            Some(machine),
            json!({ "count": fresh }),
            now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Draws a connection that was found, between two nodes, unless one of
/// that kind is there already. Returns whether it was drawn.
pub async fn connect(
    conn: &mut PgConnection,
    permit: &Permit,
    from: Uuid,
    to: Uuid,
    kind: &str,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    if from == to {
        return Ok(false);
    }
    let made: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO edge (from_node, to_node, type, status, attrs, created_at)
         VALUES ($1, $2, $3, 'live', '{\"discovered\": true}', $4)
         ON CONFLICT (from_node, to_node, type) DO NOTHING RETURNING id",
    )
    .bind(from)
    .bind(to)
    .bind(kind)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(edge) = made else {
        return Ok(false);
    };
    events::append(
        conn,
        permit,
        event::EDGE_CREATED,
        Some(from),
        json!({ "edge": edge, "to": to, "type": kind, "discovered": true }),
        now,
    )
    .await?;
    Ok(true)
}

/// Draws the connections found from and to an item that has just been
/// tied to a node.
pub async fn connect_item(
    conn: &mut PgConnection,
    permit: &Permit,
    item: Uuid,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let links = sqlx::query(
        "SELECT f.node_id AS from_node, t.node_id AS to_node, l.type
         FROM discovery_link l JOIN discovery_item f ON f.id = l.from_item JOIN discovery_item t ON t.id = l.to_item
         WHERE (l.from_item = $1 OR l.to_item = $1) AND f.node_id IS NOT NULL AND t.node_id IS NOT NULL",
    )
    .bind(item)
    .fetch_all(&mut *conn)
    .await?;
    for link in links {
        connect(
            conn,
            permit,
            link.get("from_node"),
            link.get("to_node"),
            &link.get::<String, _>("type"),
            now,
        )
        .await?;
    }
    Ok(())
}

/// Takes in what a machine's extension modules say they found there.
/// Each is an item of the kind `module`, waiting like everything else
/// that is found; what a module that looks no longer mentions is no
/// longer there. Only a module switched on for the machine is heard, and
/// only of kinds of its own.
pub async fn found_by_modules(
    state: &AppState,
    agent: Uuid,
    states: &[pilottree_proto::extension::ExtensionState],
    now: OffsetDateTime,
) -> ApiResult<()> {
    let permit = Permit::agent(agent, None);
    let mut tx = state.pool.begin().await?;
    let mut fresh = 0;
    for said in states {
        if said.state != pilottree_proto::extension::ExtensionRun::Ready {
            continue;
        }
        let looks: Option<bool> = sqlx::query_scalar(
            "SELECT (e.manifest -> 'discovery' ->> 'every_minutes')::int > 0
             FROM extension e JOIN extension_machine m ON m.extension_id = e.id
             WHERE e.id = $1 AND m.agent_id = $2",
        )
        .bind(&said.id)
        .bind(agent)
        .fetch_optional(&mut *tx)
        .await?;
        if looks != Some(true) {
            continue;
        }
        let prefix = format!("{}.", crate::extensions::source(&said.id));
        let mut seen = Vec::new();
        for item in said.found.iter().take(MAX_ITEMS) {
            if !item.kind.starts_with(&prefix) || item.key.is_empty() || item.key.len() > 300 {
                continue;
            }
            let key = format!("{}:{}", said.id, item.key);
            let name: String = if item.name.trim().is_empty() {
                &item.key
            } else {
                &item.name
            }
            .chars()
            .take(200)
            .collect();
            let facts = json!({ "module": said.id, "type": item.kind, "attrs": item.attrs });
            let known = sqlx::query(
                "SELECT id, node_id, present FROM discovery_item
                 WHERE agent_id = $1 AND kind = 'module' AND key = $2 FOR UPDATE",
            )
            .bind(agent)
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(known) = known {
                sqlx::query(
                    "UPDATE discovery_item SET facts = $2, present = true, running = true, last_seen = $3,
                         missing_since = NULL, stopped_since = NULL,
                         state = CASE WHEN state = 'bound' AND node_id IS NULL THEN 'pending' ELSE state END
                     WHERE id = $1",
                )
                .bind(known.get::<Uuid, _>("id"))
                .bind(sqlx::types::Json(&facts))
                .bind(now)
                .execute(&mut *tx)
                .await?;
                if let (Some(node), false) = (
                    known.get::<Option<Uuid>, _>("node_id"),
                    known.get::<bool, _>("present"),
                ) {
                    let payload = json!({ "what": "back", "kind": "module", "key": key });
                    events::append(
                        &mut tx,
                        &permit,
                        event::NODE_RECOVERED,
                        Some(node),
                        payload,
                        now,
                    )
                    .await?;
                }
            } else {
                sqlx::query(
                    "INSERT INTO discovery_item (id, agent_id, kind, key, name, facts, state, present, running,
                         first_seen, last_seen)
                     VALUES ($1, $2, 'module', $3, $4, $5, 'pending', true, true, $6, $6)",
                )
                .bind(Uuid::new_v4())
                .bind(agent)
                .bind(&key)
                .bind(&name)
                .bind(sqlx::types::Json(&facts))
                .bind(now)
                .execute(&mut *tx)
                .await?;
                fresh += 1;
            }
            seen.push(key);
        }
        let gone = sqlx::query(
            "UPDATE discovery_item SET present = false, missing_since = $4
             WHERE agent_id = $1 AND kind = 'module' AND present AND starts_with(key, $2) AND NOT (key = ANY($3))
             RETURNING key, node_id",
        )
        .bind(agent)
        .bind(format!("{}:", said.id))
        .bind(&seen)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        for row in gone {
            if let Some(node) = row.get::<Option<Uuid>, _>("node_id") {
                let payload = json!({ "what": "missing", "kind": "module", "key": row.get::<String, _>("key") });
                events::append(
                    &mut tx,
                    &permit,
                    event::NODE_DRIFTED,
                    Some(node),
                    payload,
                    now,
                )
                .await?;
            }
        }
    }
    let machine: Option<Uuid> = sqlx::query_scalar("SELECT node_id FROM agent WHERE id = $1")
        .bind(agent)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
    if let (Some(machine), true) = (machine, fresh > 0) {
        events::append(
            &mut tx,
            &permit,
            event::DISCOVERY_FOUND,
            Some(machine),
            json!({ "count": fresh, "by": "module" }),
            now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Tells a machine which files to keep an eye on: the whole list, each
/// time the list changes and each time the machine connects. A machine
/// that connects, has nothing to watch and — by its last report — watches
/// nothing is told nothing: there is nothing to say.
pub async fn push_watch(state: &AppState, agent: Uuid, connecting: bool) -> ApiResult<()> {
    let files: Vec<String> = sqlx::query_scalar(
        "SELECT w.path FROM watch_file w JOIN agent a ON a.node_id = w.node_id WHERE a.id = $1 ORDER BY w.path",
    )
    .bind(agent)
    .fetch_all(&state.pool)
    .await?;
    if connecting && files.is_empty() {
        let watching: bool = sqlx::query_scalar(
            "SELECT COALESCE(jsonb_array_length(data -> 'files' -> 'items') > 0, false)
             FROM agent_inventory WHERE agent_id = $1",
        )
        .bind(agent)
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or(false);
        if !watching {
            return Ok(());
        }
    }
    state.agents.send(agent, Down::Watch { files });
    Ok(())
}

/// What resolving a name gave, as one text: the same addresses in any
/// order are the same answer.
#[must_use]
pub fn addresses_text(mut addresses: Vec<String>) -> String {
    addresses.sort();
    addresses.dedup();
    addresses.join(",")
}

/// Looks up what the names the proxies answer to resolve to. A name that
/// resolves to one of the machines here is connected to it; a name that
/// resolves to something else than last time is a change.
pub async fn resolve_sites(state: &AppState) -> ApiResult<usize> {
    let now = state.now();
    let sites = sqlx::query(
        "SELECT id, agent_id, node_id, facts -> 'domains' AS domains FROM discovery_item
         WHERE kind = 'site' AND present AND state <> 'ignored' ORDER BY seq LIMIT 2000",
    )
    .fetch_all(&state.pool)
    .await?;
    // Which machine has which address.
    let machines = sqlx::query(
        "SELECT a.node_id, i.data -> 'host' -> 'addresses' AS addresses
         FROM agent a JOIN agent_inventory i ON i.agent_id = a.id WHERE a.node_id IS NOT NULL",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut owner: BTreeMap<String, Uuid> = BTreeMap::new();
    for machine in &machines {
        let addresses: Option<sqlx::types::Json<Vec<String>>> = machine.try_get("addresses").ok();
        for address in addresses.map(|json| json.0).unwrap_or_default() {
            owner.insert(address, machine.get("node_id"));
        }
    }
    let mut looked_up = 0;
    for site in sites {
        let agent: Uuid = site.get("agent_id");
        let node: Option<Uuid> = site.get("node_id");
        let domains: Option<sqlx::types::Json<Vec<String>>> = site.try_get("domains").ok();
        let permit = Permit::agent(agent, None);
        for domain in domains.map(|json| json.0).unwrap_or_default() {
            // A pattern is not a name to look up.
            if domain.contains('*') {
                continue;
            }
            let Some(addresses) = state.resolve(&domain).await else {
                continue;
            };
            looked_up += 1;
            let mut tx = state.pool.begin().await?;
            let machine: Option<Uuid> =
                sqlx::query_scalar("SELECT node_id FROM agent WHERE id = $1")
                    .bind(agent)
                    .fetch_optional(&mut *tx)
                    .await?
                    .flatten();
            let Some(machine) = machine else {
                continue;
            };
            let entry = addresses
                .iter()
                .find_map(|address| owner.get(address).copied());
            fingerprinted(
                &mut tx,
                &permit,
                agent,
                "dns",
                &domain,
                &addresses_text(addresses),
                node.unwrap_or(machine),
                now,
            )
            .await?;
            if let (Some(node), Some(entry)) = (node, entry) {
                connect(&mut tx, &permit, node, entry, "dns", now).await?;
            }
            tx.commit().await?;
        }
    }
    Ok(looked_up)
}

/// Looks the sites' names up every ten minutes, however often it is called.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    {
        let mut last = state
            .resolved_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|at| now >= at && now - at < time::Duration::minutes(10)) {
            return Ok(());
        }
        *last = Some(now);
    }
    resolve_sites(state).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pilottree_proto::inventory::{Host, Load, ProxyRoute, PublishedPort, Unit};

    fn container(name: &str, service: Option<(&str, &str)>, state: &str) -> Container {
        Container {
            id: name.to_owned(),
            name: name.to_owned(),
            image: "shop/web:1".to_owned(),
            image_id: format!("sha256:{name}"),
            state: state.to_owned(),
            project: service.map(|(project, _)| project.to_owned()),
            service: service.map(|(_, service)| service.to_owned()),
            ..Container::default()
        }
    }

    fn report() -> Inventory {
        let mut web = container("shop-web-1", Some(("shop", "web")), "running");
        web.addresses = vec!["172.18.0.7".to_owned()];
        web.ports = vec![PublishedPort {
            protocol: "tcp".to_owned(),
            host_address: "0.0.0.0".to_owned(),
            host_port: 8080,
            container_port: 3000,
        }];
        let unit = |name: &str, local: bool, active: &str| Unit {
            name: name.to_owned(),
            active: active.to_owned(),
            local,
            ..Unit::default()
        };
        let route = |domains: &[&str], host: &str, port: u16, tls: bool| ProxyRoute {
            file: "/etc/nginx/conf.d/a.conf".to_owned(),
            domains: domains.iter().map(|&d| d.to_owned()).collect(),
            upstreams: vec![Upstream {
                host: host.to_owned(),
                port,
            }],
            tls,
        };
        Inventory {
            at: OffsetDateTime::UNIX_EPOCH,
            host: Host {
                addresses: vec!["203.0.113.9".to_owned()],
                ..Host::default()
            },
            load: Load::default(),
            disks: Vec::new(),
            ports: Found::Off,
            containers: Found::Ok {
                items: vec![
                    web,
                    container("shop-web-2", Some(("shop", "web")), "exited"),
                    container("lonely", None, "exited"),
                ],
            },
            units: Found::Ok {
                items: vec![
                    unit("shop.service", true, "active"),
                    unit("ssh.service", false, "active"),
                    unit("pilottree-agent.service", true, "active"),
                    unit("backup.service", true, "failed"),
                ],
            },
            proxies: Found::Ok {
                items: vec![
                    route(&["shop.example.com"], "shop-web-1", 3000, false),
                    route(
                        &["shop.example.com", "www.shop.example.com"],
                        "web",
                        3000,
                        true,
                    ),
                    route(&["admin.example.com"], "127.0.0.1", 8080, true),
                    route(&["old.example.com"], "10.1.2.3", 80, false),
                ],
            },
            files: Found::Off,
        }
    }

    #[test]
    fn a_report_is_read_for_what_a_map_is_made_of() {
        let (found, looked) = candidates(&report());
        assert_eq!(
            looked,
            Looked {
                containers: true,
                units: true,
                sites: true
            }
        );
        let keys: Vec<(&str, &str, bool)> = found
            .iter()
            .map(|candidate| (candidate.kind, candidate.key.as_str(), candidate.running))
            .collect();
        assert_eq!(
            keys,
            [
                // The two of one compose service are one thing, running while one is.
                ("container", "lonely", false),
                ("container", "shop/web", true),
                // The machine's own services — not packaged ones, not PilotTree's.
                ("unit", "shop.service", true),
                ("unit", "backup.service", false),
                // A name answered twice is one site.
                ("site", "admin.example.com", true),
                ("site", "old.example.com", true),
                ("site", "shop.example.com", true),
            ]
        );
        let web = &found[1];
        assert_eq!(web.name, "web");
        assert_eq!(web.facts["containers"], json!(["shop-web-1", "shop-web-2"]));
        assert_eq!(web.facts["ports"], json!(["8080/tcp"]));
        assert_eq!(web.image, "sha256:shop-web-1,sha256:shop-web-2");
        assert_eq!(
            web.service,
            Some((
                "container",
                vec![
                    "shop-web-1".to_owned(),
                    "shop-web-2".to_owned(),
                    "web".to_owned()
                ]
            ))
        );
        let shop = &found[6];
        assert_eq!(
            shop.facts,
            json!({ "domains": ["shop.example.com", "www.shop.example.com"], "tls": true,
                    "to": ["shop-web-1:3000", "web:3000"] })
        );
        assert_eq!(
            found[2].service.as_ref().unwrap().1,
            ["shop.service", "shop"]
        );

        // What could not be looked at is not concluded from.
        let mut blind = report();
        blind.containers = Found::Unavailable {
            reason: "no socket".to_owned(),
        };
        blind.proxies = Found::Off;
        let (found, looked) = candidates(&blind);
        assert_eq!(
            (looked.containers, looked.units, looked.sites),
            (false, true, false)
        );
        assert!(found.iter().all(|candidate| candidate.kind == "unit"));
    }

    #[test]
    fn a_proxys_destination_leads_to_a_container_when_that_can_be_told() {
        let report = report();
        let to = |host: &str, port: u16| {
            leads_to(
                &Upstream {
                    host: host.to_owned(),
                    port,
                },
                &report,
            )
        };
        // By the container's name, its service's name, its address.
        for host in ["shop-web-1", "web", "172.18.0.7"] {
            assert_eq!(to(host, 3000).as_deref(), Some("shop/web"), "{host}");
        }
        // The machine itself: by the port a container publishes there.
        for host in ["127.0.0.1", "localhost", "203.0.113.9"] {
            assert_eq!(to(host, 8080).as_deref(), Some("shop/web"), "{host}");
            assert_eq!(to(host, 9999), None, "{host}");
        }
        // Somewhere else is not guessed at.
        assert_eq!(to("10.1.2.3", 8080), None);
        assert_eq!(to("web.internal", 3000), None);
    }

    #[test]
    fn the_same_addresses_in_any_order_are_the_same_answer() {
        let one = addresses_text(vec![
            "2.2.2.2".to_owned(),
            "1.1.1.1".to_owned(),
            "2.2.2.2".to_owned(),
        ]);
        assert_eq!(one, "1.1.1.1,2.2.2.2");
        assert_eq!(short("sha256:0123456789abcdef0123"), "0123456789ab");
    }
}
