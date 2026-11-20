//! What was found on machines and is on no map yet, for people: the list
//! that waits, putting an item on the map or leaving it off, how what is
//! on the map differs from what is there, and the files a machine is
//! asked to keep an eye on.
//!
//! Seeing what a machine was found to hold takes sight of the machine's
//! node; putting it on the map is making a node, and takes `node.manage`
//! where the node goes; leaving something off takes it on the machine.

use std::collections::BTreeMap;

use axum::extract::State;
use pilottree_core::authz::{NODE_MANAGE, NodeId, VIEW};
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::me::opt_rfc3339;
use super::tree::{NodeSpec, insert_node};
use crate::discovery;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta, Params};
use crate::state::AppState;

const COLUMNS: &str =
    "i.id, i.agent_id, i.kind, i.key, i.name, i.facts, i.state, i.node_id, i.present, i.running,
    i.first_seen, i.last_seen, i.missing_since, i.stopped_since, i.decided_by_name, i.decided_at,
    a.node_id AS machine, a.name AS machine_name";
const FROM: &str = "FROM discovery_item i JOIN agent a ON a.id = i.agent_id";

fn item_json(row: &PgRow) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "kind": row.get::<String, _>("kind"),
        "key": row.get::<String, _>("key"),
        "name": row.get::<String, _>("name"),
        "facts": row.get::<sqlx::types::Json<Value>, _>("facts").0,
        "state": row.get::<String, _>("state"),
        "node": row.get::<Option<Uuid>, _>("node_id"),
        "present": row.get::<bool, _>("present"),
        "running": row.get::<bool, _>("running"),
        "machine": { "node": row.get::<Option<Uuid>, _>("machine"), "name": row.get::<String, _>("machine_name") },
        "first_seen": opt_rfc3339(Some(row.get("first_seen"))),
        "last_seen": opt_rfc3339(Some(row.get("last_seen"))),
        "missing_since": opt_rfc3339(row.get("missing_since")),
        "stopped_since": opt_rfc3339(row.get("stopped_since")),
        "decided_by": row.get::<Option<String>, _>("decided_by_name"),
    })
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    /// `pending` (the default), `ignored`, `bound`.
    state: Option<String>,
    /// Only what was found on the machine this node is.
    node: Option<Uuid>,
}

/// What was found on the machines the caller sees. Of what waits, only
/// what is still there: something that went away before anyone put it on
/// the map is not worth a decision.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let wanted = query.state.as_deref().unwrap_or("pending");
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE i.state = $1 AND ($2::uuid IS NULL OR a.node_id = $2)
           AND (i.present OR i.state <> 'pending')
         ORDER BY a.name, i.kind, i.name LIMIT 2000"
    )))
    .bind(wanted)
    .bind(query.node)
    .fetch_all(&state.pool)
    .await?;
    // Where each site's proxy sends requests, and what that is here.
    let links = sqlx::query(
        "SELECT l.from_item, l.target, t.id AS item, t.name, t.node_id
         FROM discovery_link l LEFT JOIN discovery_item t ON t.id = l.to_item",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut leads: BTreeMap<Uuid, Vec<Value>> = BTreeMap::new();
    for link in &links {
        leads.entry(link.get("from_item")).or_default().push(json!({
            "target": link.get::<String, _>("target"),
            "item": link.get::<Option<Uuid>, _>("item"),
            "name": link.get::<Option<String>, _>("name"),
            "node": link.get::<Option<Uuid>, _>("node_id"),
        }));
    }
    let items: Vec<Value> = rows
        .iter()
        .filter(|row| {
            row.get::<Option<Uuid>, _>("machine")
                .is_some_and(|machine| me.allowed(&snapshot, machine, VIEW, meta.now))
        })
        .map(|row| {
            let mut item = item_json(row);
            let id: Uuid = row.get("id");
            let machine: Uuid = row.get::<Option<Uuid>, _>("machine").unwrap_or_default();
            let leads_to = leads.remove(&id).unwrap_or_default();
            let site = row.get::<String, _>("kind") == "site";
            // Where it would go: a site under what it leads to, anything
            // else under its machine.
            let parent = if site {
                leads_to.iter().find_map(|lead| lead["node"].as_str().map(str::to_owned))
            } else {
                Some(machine.to_string())
            };
            item["leads_to"] = json!(leads_to);
            // What a module found is of the kind the module says.
            let kind = match item["facts"]["type"].as_str() {
                Some(kind) if item["kind"] == "module" => kind.to_owned(),
                _ => if site { "site" } else { "service" }.to_owned(),
            };
            item["suggest"] = json!({ "type": kind, "parent": parent });
            item["can"] = json!({
                "decide": me.token.is_none() && me.allowed(&snapshot, machine, NODE_MANAGE, meta.now),
            });
            item
        })
        .collect();
    Ok(axum::Json(json!({ "items": items })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmItem {
    id: Uuid,
    /// Its name as a node; the suggested one when left out.
    name: Option<String>,
    r#type: Option<String>,
    /// Where the node goes; its machine (for a site: what it leads to)
    /// when left out.
    parent: Option<Uuid>,
    /// A node that stands for it already: it is tied to that one, and no
    /// node is made.
    node: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmBody {
    items: Vec<ConfirmItem>,
}

/// Puts items on the map: each becomes a node, or is tied to one.
pub async fn confirm(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(mut body): Body<ConfirmBody>,
) -> ApiResult<axum::Json<Value>> {
    if body.items.is_empty() || body.items.len() > 500 {
        return Err(ApiError::bad_request(
            "invalid_items",
            "one to five hundred items at a time",
        ));
    }
    let snapshot = state.snapshot().await?;
    let now = meta.now;
    let mut tx = state.pool.begin().await?;
    let mut rows = Vec::new();
    for asked in body.items.drain(..) {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} {FROM} WHERE i.id = $1 FOR UPDATE OF i"
        )))
        .bind(asked.id)
        .fetch_optional(&mut *tx)
        .await?;
        // What was found on a machine the caller does not see is not there.
        let row = row
            .filter(|row| {
                row.get::<Option<Uuid>, _>("machine")
                    .is_some_and(|machine| me.allowed(&snapshot, machine, VIEW, now))
            })
            .ok_or_else(|| ApiError::not_found("the item"))?;
        rows.push((asked, row));
    }
    // What a site leads to goes on the map before the site does.
    rows.sort_by_key(|(_, row)| row.get::<String, _>("kind") == "site");

    let mut made = Vec::new();
    // A node made a moment ago is not in the picture permissions are
    // decided from; nothing was granted or denied on it yet, so what the
    // caller may do there is what they may do on the node it hangs under.
    let mut above: BTreeMap<Uuid, Uuid> = BTreeMap::new();
    for (asked, row) in rows {
        if row.get::<String, _>("state") == "bound" {
            return Err(ApiError::conflict(
                "not_in_that_state",
                format!("{} is on the map already", row.get::<String, _>("name")),
            ));
        }
        let machine: Uuid = row.get::<Option<Uuid>, _>("machine").unwrap_or_default();
        let kind: String = row.get("kind");
        let facts = row.get::<sqlx::types::Json<Value>, _>("facts").0;
        // How a node says what it is on its machine, so that it can be
        // restarted and its log read.
        let service = match kind.as_str() {
            "container" => facts["containers"][0]
                .as_str()
                .map(|name| json!({ "manager": "container", "name": name })),
            "unit" => Some(json!({ "manager": "systemd", "name": row.get::<String, _>("key") })),
            _ => None,
        };
        let (node, permit) = if let Some(node) = asked.node {
            let permit = me.permit_node(&snapshot, node, NODE_MANAGE, now)?;
            if !snapshot.is_at_or_below(NodeId(node), NodeId(machine)) {
                return Err(ApiError::bad_request(
                    "not_on_that_machine",
                    "what was found on a machine is tied to a node at or below that machine's",
                ));
            }
            if let Some(service) = &service {
                sqlx::query(
                    "UPDATE node SET attrs = attrs || jsonb_build_object('service', $2::jsonb), updated_at = $3
                     WHERE id = $1 AND NOT attrs ? 'service'",
                )
                .bind(node)
                .bind(sqlx::types::Json(service))
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
            (node, permit)
        } else {
            let parent = match (asked.parent, kind.as_str()) {
                (Some(parent), _) => parent,
                (None, "site") => sqlx::query_scalar(
                    "SELECT t.node_id FROM discovery_link l JOIN discovery_item t ON t.id = l.to_item
                     WHERE l.from_item = $1 AND t.node_id IS NOT NULL ORDER BY l.target LIMIT 1",
                )
                .bind(asked.id)
                .fetch_optional(&mut *tx)
                .await?
                .flatten()
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "needs_a_parent",
                        format!(
                            "say where {} goes: what it leads to is not on the map",
                            row.get::<String, _>("name")
                        ),
                    )
                })?,
                (None, _) => machine,
            };
            let known = above.get(&parent).copied().unwrap_or(parent);
            let permit = me.permit_node(&snapshot, known, NODE_MANAGE, now)?;
            let attrs = match (&service, kind.as_str()) {
                (Some(service), _) => json!({ "service": service }),
                // What its module said of it: what the module is told
                // again when it is asked to do something to the node.
                (None, "module") if facts["attrs"].is_object() => facts["attrs"].clone(),
                (None, "module") => json!({}),
                (None, _) => json!({ "domains": facts["domains"] }),
            };
            let name = asked.name.unwrap_or_else(|| row.get("name"));
            let default = match kind.as_str() {
                "site" => "site",
                "module" => facts["type"].as_str().unwrap_or("service"),
                _ => "service",
            };
            let spec = NodeSpec {
                parent,
                kind: asked.r#type.as_deref().unwrap_or(default),
                name: &name,
                status: "live",
                source: "discovered",
                environment: None,
                classification: &[],
                attrs: &attrs,
            };
            let node = insert_node(&mut tx, &permit, &spec, now).await?;
            above.insert(node, known);
            (node, permit)
        };
        sqlx::query(
            "UPDATE discovery_item SET state = 'bound', node_id = $2, decided_by = $3, decided_by_name = $4,
                 decided_at = $5 WHERE id = $1",
        )
        .bind(asked.id)
        .bind(node)
        .bind(me.account)
        .bind(&me.username)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        events::append(
            &mut tx,
            &permit,
            event::DISCOVERY_CONFIRMED,
            Some(node),
            json!({ "item": asked.id, "kind": kind, "key": row.get::<String, _>("key"), "by": me.username,
                    "tied": asked.node.is_some() }),
            now,
        )
        .await?;
        discovery::connect_item(&mut tx, &permit, asked.id, now).await?;
        made.push(json!({ "item": asked.id, "node": node }));
    }
    tx.commit().await?;
    // A site that has just gone on the map: what its names resolve to
    // is looked up at the next look, not at the next ten minutes.
    *state
        .resolved_at
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    Ok(axum::Json(json!({ "confirmed": made })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdsBody {
    ids: Vec<Uuid>,
}

async fn set_aside(
    state: &AppState,
    me: &crate::authz::Principal,
    now: time::OffsetDateTime,
    ids: &[Uuid],
    ignore: bool,
) -> ApiResult<axum::Json<Value>> {
    if ids.is_empty() || ids.len() > 500 {
        return Err(ApiError::bad_request(
            "invalid_items",
            "one to five hundred items at a time",
        ));
    }
    let snapshot = state.snapshot().await?;
    let (from, to, kind) = if ignore {
        ("pending", "ignored", event::DISCOVERY_IGNORED)
    } else {
        ("ignored", "pending", event::DISCOVERY_RESTORED)
    };
    let mut tx = state.pool.begin().await?;
    for id in ids {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} {FROM} WHERE i.id = $1 FOR UPDATE OF i"
        )))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .filter(|row| {
            row.get::<Option<Uuid>, _>("machine")
                .is_some_and(|machine| me.allowed(&snapshot, machine, VIEW, now))
        })
        .ok_or_else(|| ApiError::not_found("the item"))?;
        let machine: Uuid = row.get::<Option<Uuid>, _>("machine").unwrap_or_default();
        let permit = me.permit_node(&snapshot, machine, NODE_MANAGE, now)?;
        if row.get::<String, _>("state") != from {
            return Err(ApiError::conflict(
                "not_in_that_state",
                format!(
                    "{} is not in a state for that",
                    row.get::<String, _>("name")
                ),
            ));
        }
        sqlx::query(
            "UPDATE discovery_item SET state = $2, decided_by = $3, decided_by_name = $4, decided_at = $5 WHERE id = $1",
        )
        .bind(id)
        .bind(to)
        .bind(me.account)
        .bind(&me.username)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        events::append(
            &mut tx,
            &permit,
            kind,
            Some(machine),
            json!({ "item": id, "kind": row.get::<String, _>("kind"), "key": row.get::<String, _>("key"),
                    "by": me.username }),
            now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Leaves items off the map: they are not offered again.
pub async fn ignore(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<IdsBody>,
) -> ApiResult<axum::Json<Value>> {
    set_aside(&state, &me, meta.now, &body.ids, true).await
}

/// Offers items again that were left off.
pub async fn restore(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<IdsBody>,
) -> ApiResult<axum::Json<Value>> {
    set_aside(&state, &me, meta.now, &body.ids, false).await
}

/// How the map differs from what is there: for each node that stands for
/// something found, whether that is still there and running; for each
/// machine, how much was found that is on no map; and where something
/// changed lately that nothing done here explains.
pub async fn map_state(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let sees = |node: Uuid| me.allowed(&snapshot, node, VIEW, meta.now);
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE i.state IN ('bound', 'pending') ORDER BY i.seq"
    )))
    .fetch_all(&state.pool)
    .await?;
    let mut found: BTreeMap<Uuid, Vec<Value>> = BTreeMap::new();
    let mut pending: BTreeMap<Uuid, i64> = BTreeMap::new();
    for row in &rows {
        let machine = row.get::<Option<Uuid>, _>("machine");
        match (row.get::<Option<Uuid>, _>("node_id"), machine) {
            (Some(node), _) if sees(node) => {
                let present: bool = row.get("present");
                let running: bool = row.get("running");
                found.entry(node).or_default().push(json!({
                    "kind": row.get::<String, _>("kind"),
                    "key": row.get::<String, _>("key"),
                    "facts": row.get::<sqlx::types::Json<Value>, _>("facts").0,
                    // What is wrong, if anything is.
                    "drift": if !present { json!("missing") } else if !running { json!("stopped") } else { Value::Null },
                    "since": opt_rfc3339(if present { row.get("stopped_since") } else { row.get("missing_since") }),
                    "last_seen": opt_rfc3339(Some(row.get("last_seen"))),
                }));
            }
            (None, Some(machine))
                if row.get::<String, _>("state") == "pending"
                    && row.get::<bool, _>("present")
                    && sees(machine) =>
            {
                *pending.entry(machine).or_default() += 1;
            }
            _ => {}
        }
    }
    let changes = sqlx::query(
        "SELECT node_id, count(*) AS n, max(at) AS last FROM event
         WHERE type = $1 AND at > $2 AND payload ->> 'explained' = 'false' AND node_id IS NOT NULL
         GROUP BY node_id",
    )
    .bind(event::CHANGE_DETECTED)
    .bind(meta.now - time::Duration::days(7))
    .fetch_all(&state.pool)
    .await?;
    let unexplained: BTreeMap<Uuid, Value> = changes
        .iter()
        .filter(|row| sees(row.get("node_id")))
        .map(|row| {
            (
                row.get("node_id"),
                json!({ "count": row.get::<i64, _>("n"), "last": opt_rfc3339(row.get("last")) }),
            )
        })
        .collect();
    Ok(axum::Json(
        json!({ "found": found, "pending": pending, "unexplained": unexplained }),
    ))
}

/// The files a machine is asked to keep an eye on, and what it last said
/// of each.
pub async fn watch(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let agent = sqlx::query(
        "SELECT a.id, i.data -> 'files' AS files FROM agent a LEFT JOIN agent_inventory i ON i.agent_id = a.id
         WHERE a.node_id = $1",
    )
    .bind(node)
    .fetch_optional(&state.pool)
    .await?;
    let Some(agent) = agent else {
        return Ok(axum::Json(
            json!({ "machine": false, "files": [], "can": { "change": false } }),
        ));
    };
    let reported = agent
        .try_get::<Option<sqlx::types::Json<Value>>, _>("files")
        .ok()
        .flatten()
        .map_or(Value::Null, |json| json.0);
    let rows = sqlx::query(
        "SELECT w.path, w.added_by_name, w.added_at, o.changed_at FROM watch_file w
         LEFT JOIN observed o ON o.agent_id = $2 AND o.kind = 'file' AND o.key = w.path
         WHERE w.node_id = $1 ORDER BY w.path",
    )
    .bind(node)
    .bind(agent.get::<Uuid, _>("id"))
    .fetch_all(&state.pool)
    .await?;
    let files: Vec<Value> = rows
        .iter()
        .map(|row| {
            let path: String = row.get("path");
            let said = reported["items"]
                .as_array()
                .and_then(|items| items.iter().find(|item| item["path"] == path.as_str()));
            json!({
                "path": path,
                "added_by": row.get::<String, _>("added_by_name"),
                "changed_at": opt_rfc3339(row.get("changed_at")),
                "sha256": said.map(|said| said["sha256"].clone()),
                "size": said.map(|said| said["size"].clone()),
                "error": said.map(|said| said["error"].clone()),
            })
        })
        .collect();
    Ok(axum::Json(json!({
        "machine": true,
        // `off`: the machine's own configuration names nowhere to watch.
        "watching": reported["state"].as_str().unwrap_or("unknown"),
        "files": files,
        "can": { "change": me.token.is_none() && me.allowed(&snapshot, node, NODE_MANAGE, meta.now) },
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchBody {
    files: Vec<String>,
}

/// Says which files a machine keeps an eye on: the whole list.
pub async fn put_watch(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<WatchBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, node, NODE_MANAGE, meta.now)?;
    let mut files: Vec<String> = body
        .files
        .iter()
        .map(|path| path.trim().to_owned())
        .collect();
    files.sort();
    files.dedup();
    let plain = |path: &String| {
        path.starts_with('/')
            && path.len() <= 500
            && !path.split('/').any(|part| part == "..")
            && !path.chars().any(char::is_control)
    };
    if files.len() > pilottree_proto::inventory::MAX_WATCHED || !files.iter().all(plain) {
        return Err(ApiError::bad_request(
            "invalid_paths",
            "up to two hundred files, each by its absolute path",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let agent: Option<Uuid> = sqlx::query_scalar("SELECT id FROM agent WHERE node_id = $1")
        .bind(node)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(agent) = agent else {
        return Err(ApiError::conflict(
            "no_agent",
            "files are watched on a machine that has an agent",
        ));
    };
    sqlx::query("DELETE FROM watch_file WHERE node_id = $1 AND NOT (path = ANY($2))")
        .bind(node)
        .bind(&files)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO watch_file (node_id, path, added_by, added_by_name, added_at)
         SELECT $1, path, $3, $4, $5 FROM unnest($2::text[]) AS path ON CONFLICT DO NOTHING",
    )
    .bind(node)
    .bind(&files)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    // What is no longer watched is no longer compared.
    sqlx::query(
        "DELETE FROM observed WHERE agent_id = $1 AND kind = 'file' AND NOT (key = ANY($2))",
    )
    .bind(agent)
    .bind(&files)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::WATCH_CHANGED,
        Some(node),
        json!({ "files": files.len(), "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    discovery::push_watch(&state, agent, false).await?;
    Ok(axum::Json(json!({ "files": files })))
}
