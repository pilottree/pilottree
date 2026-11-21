//! The tree: nodes, the edges between them, environments, and the
//! registries that say what kinds of each exist.

use std::collections::BTreeSet;

use axum::extract::{Path, State};
use pilottree_core::authz::{GRANT_MANAGE, NODE_MANAGE, NodeId, Snapshot, VIEW};
use pilottree_core::builtin::{cap, event};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::{self, Principal, policy_text};
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta, db_conflict};
use crate::state::AppState;

/// The columns of a node, as a literal: queries are static text, never assembled at run time.
macro_rules! node_columns {
    () => {
        "id, parent_id, type, name, status, source, environment, data_classification, \
         managed_by_agent, ai_policy, attrs, sort_order, created_at, updated_at"
    };
}

fn node_json(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "parent_id": row.get::<Option<Uuid>, _>("parent_id"),
        "type": row.get::<String, _>("type"),
        "name": row.get::<String, _>("name"),
        "status": row.get::<String, _>("status"),
        "source": row.get::<String, _>("source"),
        "environment": row.get::<Option<String>, _>("environment"),
        "data_classification": row.get::<Vec<String>, _>("data_classification"),
        "managed_by_agent": row.get::<Option<Uuid>, _>("managed_by_agent"),
        "ai_policy": row.get::<Option<String>, _>("ai_policy"),
        "attrs": row.get::<sqlx::types::Json<Value>, _>("attrs").0,
        "sort_order": row.get::<i32, _>("sort_order"),
    })
}

/// The AI policy that applies to a node: its own, or the nearest above.
fn effective_policy(snapshot: &Snapshot, node: Uuid) -> Option<&'static str> {
    let mut current = Some(NodeId(node));
    while let Some(id) = current {
        let own = snapshot
            .data()
            .nodes
            .iter()
            .find(|entry| entry.id == id)
            .and_then(|entry| entry.ai_policy);
        if let Some(policy) = own {
            return Some(policy_text(policy));
        }
        current = snapshot.parent(id);
    }
    None
}

/// What the caller may see of the tree. A node they may not view but which
/// has a visible node below it is returned as a nameless placeholder, so
/// that the tree still hangs together.
pub async fn tree(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let rows = sqlx::query(concat!(
        "SELECT ",
        node_columns!(),
        " FROM node ORDER BY sort_order, lower(name)"
    ))
    .fetch_all(&state.pool)
    .await?;
    let visible: BTreeSet<Uuid> = rows
        .iter()
        .map(|row| row.get::<Uuid, _>("id"))
        .filter(|&id| {
            snapshot.contains_node(NodeId(id)) && me.allowed(&snapshot, id, VIEW, meta.now)
        })
        .collect();
    let mut placeholders = BTreeSet::new();
    for &id in &visible {
        let mut current = snapshot.parent(NodeId(id));
        while let Some(NodeId(parent)) = current {
            if !visible.contains(&parent) {
                placeholders.insert(parent);
            }
            current = snapshot.parent(NodeId(parent));
        }
    }

    let is_owner = me.token.is_none()
        && snapshot.is_root_manager(pilottree_core::authz::AccountId(me.account), meta.now)?;
    let mut nodes = Vec::new();
    for row in &rows {
        let id: Uuid = row.get("id");
        if visible.contains(&id) {
            let mut node = node_json(row);
            node["placeholder"] = json!(false);
            node["effective_ai_policy"] = json!(effective_policy(&snapshot, id));
            node["can"] = json!({
                "node_manage": me.allowed(&snapshot, id, NODE_MANAGE, meta.now),
                "grant_manage": is_owner || me.allowed(&snapshot, id, GRANT_MANAGE, meta.now),
                "audit_read": me.allowed(&snapshot, id, cap::AUDIT_READ, meta.now),
            });
            nodes.push(node);
        } else if placeholders.contains(&id) {
            nodes.push(json!({
                "id": id,
                "parent_id": row.get::<Option<Uuid>, _>("parent_id"),
                "placeholder": true,
            }));
        }
    }

    let edge_rows = sqlx::query(
        "SELECT id, from_node, to_node, type, status, attrs FROM edge ORDER BY created_at",
    )
    .fetch_all(&state.pool)
    .await?;
    let edges: Vec<Value> = edge_rows
        .iter()
        .filter(|row| {
            visible.contains(&row.get("from_node")) && visible.contains(&row.get("to_node"))
        })
        .map(edge_json)
        .collect();
    Ok(axum::Json(
        json!({ "root": snapshot.root().0, "nodes": nodes, "edges": edges, "project_owner": is_owner }),
    ))
}

fn edge_json(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "from_node": row.get::<Uuid, _>("from_node"),
        "to_node": row.get::<Uuid, _>("to_node"),
        "type": row.get::<String, _>("type"),
        "status": row.get::<String, _>("status"),
        "attrs": row.get::<sqlx::types::Json<Value>, _>("attrs").0,
    })
}

/// Whether a node of this kind may hang under that parent.
async fn check_placement(conn: &mut PgConnection, node_type: &str, parent: Uuid) -> ApiResult<()> {
    let row = sqlx::query(
        "SELECT t.root, t.allowed_parents, p.type AS parent_type
         FROM node_type t, node p WHERE t.key = $1 AND p.id = $2",
    )
    .bind(node_type)
    .bind(parent)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| {
        ApiError::bad_request(
            "unknown_node_type",
            format!("{node_type} is not a kind of node"),
        )
    })?;
    if row.get::<bool, _>("root") {
        return Err(ApiError::bad_request(
            "root_type",
            format!("only the root is a {node_type}"),
        ));
    }
    let parent_type: String = row.get("parent_type");
    let allowed: Option<Vec<String>> = row.get("allowed_parents");
    if allowed.is_some_and(|allowed| !allowed.contains(&parent_type)) {
        return Err(ApiError::bad_request(
            "wrong_parent_type",
            format!("a {node_type} cannot be placed under a {parent_type}"),
        ));
    }
    Ok(())
}

fn clean_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a name is 1 to 120 characters",
        ));
    }
    Ok(name.to_owned())
}

fn check_status(status: Option<&str>) -> ApiResult<()> {
    match status {
        None | Some("live" | "planned" | "discovered" | "archived") => Ok(()),
        Some(_) => Err(ApiError::bad_request(
            "invalid_status",
            "the status is live, planned, discovered or archived",
        )),
    }
}

fn name_taken(error: sqlx::Error) -> ApiError {
    match db_conflict(error) {
        conflict if conflict.code == "already_exists" => ApiError::conflict(
            "name_taken",
            "another node under the same parent has this name",
        ),
        other => other,
    }
}

/// A node to be made by something other than the form for one: a
/// confirmed discovery, a template, an imported file.
pub(crate) struct NodeSpec<'a> {
    pub parent: Uuid,
    pub kind: &'a str,
    pub name: &'a str,
    pub status: &'a str,
    pub source: &'a str,
    pub environment: Option<&'a str>,
    pub classification: &'a [String],
    pub attrs: &'a Value,
}

/// Makes a node where the caller was already found to be allowed to: the
/// same checks of its kind, its place and its name as the form's, and
/// the same event.
pub(crate) async fn insert_node(
    conn: &mut PgConnection,
    permit: &crate::authz::Permit,
    spec: &NodeSpec<'_>,
    now: OffsetDateTime,
) -> ApiResult<Uuid> {
    let name = clean_name(spec.name)?;
    check_status(Some(spec.status))?;
    if !spec.attrs.is_object() {
        return Err(ApiError::bad_request("invalid_attrs", "attrs is an object"));
    }
    check_placement(conn, spec.kind, spec.parent).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO node (parent_id, type, name, status, source, environment, data_classification, attrs,
                           created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9) RETURNING id",
    )
    .bind(spec.parent)
    .bind(spec.kind)
    .bind(&name)
    .bind(spec.status)
    .bind(spec.source)
    .bind(spec.environment)
    .bind(spec.classification)
    .bind(sqlx::types::Json(spec.attrs))
    .bind(now)
    .fetch_one(&mut *conn)
    .await
    .map_err(name_taken)?;
    let payload =
        json!({ "name": name, "type": spec.kind, "parent": spec.parent, "source": spec.source });
    events::append(conn, permit, event::NODE_CREATED, Some(id), payload, now).await?;
    Ok(id)
}

#[derive(Deserialize)]
pub struct NewNode {
    parent_id: Uuid,
    r#type: String,
    name: String,
    status: Option<String>,
    environment: Option<String>,
    #[serde(default)]
    data_classification: Vec<String>,
    attrs: Option<Value>,
    sort_order: Option<i32>,
}

pub async fn create_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<NewNode>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, body.parent_id, NODE_MANAGE, meta.now)?;
    let name = clean_name(&body.name)?;
    check_status(body.status.as_deref())?;
    let attrs = body.attrs.unwrap_or_else(|| json!({}));
    if !attrs.is_object() {
        return Err(ApiError::bad_request("invalid_attrs", "attrs is an object"));
    }
    let mut tx = state.pool.begin().await?;
    check_placement(&mut tx, &body.r#type, body.parent_id).await?;
    let row = sqlx::query(concat!(
        "INSERT INTO node (parent_id, type, name, status, environment, data_classification, attrs, sort_order,
                           created_at, updated_at)
         VALUES ($1, $2, $3, COALESCE($4, 'live'), $5, $6, $7, COALESCE($8, 0), $9, $9) RETURNING ",
        node_columns!()
    ))
    .bind(body.parent_id)
    .bind(&body.r#type)
    .bind(&name)
    .bind(body.status)
    .bind(body.environment)
    .bind(&body.data_classification)
    .bind(sqlx::types::Json(&attrs))
    .bind(body.sort_order)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await
    .map_err(name_taken)?;
    let id: Uuid = row.get("id");
    let payload = json!({ "name": name, "type": body.r#type, "parent": body.parent_id });
    events::append(
        &mut tx,
        &permit,
        event::NODE_CREATED,
        Some(id),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(node_json(&row)))
}

pub async fn get_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    // Not being allowed to see a node and the node not existing look the same.
    if !snapshot.contains_node(NodeId(id)) || !me.allowed(&snapshot, id, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let row = sqlx::query(concat!(
        "SELECT ",
        node_columns!(),
        " FROM node WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("the node"))?;
    let mut node = node_json(&row);
    node["effective_ai_policy"] = json!(effective_policy(&snapshot, id));
    Ok(axum::Json(node))
}

#[derive(Deserialize)]
pub struct NodePatch {
    name: Option<String>,
    status: Option<String>,
    /// `""` clears it.
    environment: Option<String>,
    data_classification: Option<Vec<String>>,
    attrs: Option<Value>,
    sort_order: Option<i32>,
}

pub async fn patch_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<NodePatch>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, id, NODE_MANAGE, meta.now)?;
    let name = body.name.as_deref().map(clean_name).transpose()?;
    check_status(body.status.as_deref())?;
    if body.attrs.as_ref().is_some_and(|attrs| !attrs.is_object()) {
        return Err(ApiError::bad_request("invalid_attrs", "attrs is an object"));
    }
    let mut changed: Vec<&str> = Vec::new();
    for (field, present) in [
        ("name", name.is_some()),
        ("status", body.status.is_some()),
        ("environment", body.environment.is_some()),
        ("data_classification", body.data_classification.is_some()),
        ("attrs", body.attrs.is_some()),
        ("sort_order", body.sort_order.is_some()),
    ] {
        if present {
            changed.push(field);
        }
    }
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(concat!(
        "UPDATE node SET name = COALESCE($2, name), status = COALESCE($3, status),
             environment = CASE WHEN $4::text IS NULL THEN environment ELSE NULLIF($4, '') END,
             data_classification = COALESCE($5, data_classification), attrs = COALESCE($6, attrs),
             sort_order = COALESCE($7, sort_order), updated_at = $8
         WHERE id = $1 RETURNING ",
        node_columns!()
    ))
    .bind(id)
    .bind(&name)
    .bind(&body.status)
    .bind(&body.environment)
    .bind(&body.data_classification)
    .bind(body.attrs.as_ref().map(sqlx::types::Json))
    .bind(body.sort_order)
    .bind(meta.now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(name_taken)?
    .ok_or_else(|| ApiError::not_found("the node"))?;
    events::append(
        &mut tx,
        &permit,
        event::NODE_UPDATED,
        Some(id),
        json!({ "changed": changed }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(node_json(&row)))
}

#[derive(Deserialize)]
pub struct MoveBody {
    parent_id: Uuid,
}

pub async fn move_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<MoveBody>,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let permit = me.permit_checked(snapshot.check_node_move(
        me.actor(),
        NodeId(id),
        NodeId(body.parent_id),
        meta.now,
    ))?;
    let node_type: String = sqlx::query_scalar("SELECT type FROM node WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    check_placement(&mut tx, &node_type, body.parent_id).await?;
    let from = snapshot.parent(NodeId(id)).map(|parent| parent.0);
    sqlx::query("UPDATE node SET parent_id = $2, updated_at = $3 WHERE id = $1")
        .bind(id)
        .bind(body.parent_id)
        .bind(meta.now)
        .execute(&mut *tx)
        .await
        .map_err(name_taken)?;
    let payload = json!({ "from": from, "to": body.parent_id });
    events::append(
        &mut tx,
        &permit,
        event::NODE_MOVED,
        Some(id),
        payload,
        meta.now,
    )
    .await?;
    authz::ensure_owner_remains(&mut tx, &snapshot, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn delete_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let permit = me.permit_node(&snapshot, id, NODE_MANAGE, meta.now)?;
    if NodeId(id) == snapshot.root() {
        return Err(ApiError::conflict(
            "root_cannot_be_deleted",
            "the root cannot be deleted",
        ));
    }
    // What was decided about permissions on the node goes with it: a
    // grant, a denial, what an AI may do there, an emergency stop, a rule
    // about commands. Deleting the node and making it again would undo
    // all of that — so it takes what undoing each of them takes.
    let decided: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM node_grant WHERE node_id = $1 AND revoked_at IS NULL)
             OR EXISTS (SELECT 1 FROM node WHERE id = $1 AND ai_policy IS NOT NULL)
             OR EXISTS (SELECT 1 FROM ai_halt WHERE node_id = $1)
             OR EXISTS (SELECT 1 FROM command_rule WHERE node_id = $1)",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if decided && !me.allowed(&snapshot, id, GRANT_MANAGE, meta.now) {
        return Err(ApiError::forbidden(
            "carries_decisions",
            "grants, an AI policy, an emergency stop or rules about commands are set on this node: \
             deleting it takes the say over grants here as well",
        ));
    }
    let children: i64 = sqlx::query_scalar("SELECT count(*) FROM node WHERE parent_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if children > 0 {
        return Err(ApiError::conflict(
            "has_children",
            "delete or move the nodes below it first",
        ));
    }
    // A machine with an agent on it is not removed from under the agent.
    let agents: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent WHERE node_id = $1 AND status <> 'revoked'")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if agents > 0 {
        return Err(ApiError::conflict(
            "has_agent",
            "revoke the agent on this node first",
        ));
    }
    let grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM node_grant WHERE node_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let row = sqlx::query("DELETE FROM node WHERE id = $1 RETURNING name, type, parent_id")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    let payload = json!({
        "name": row.get::<String, _>("name"),
        "type": row.get::<String, _>("type"),
        "parent": row.get::<Option<Uuid>, _>("parent_id"),
        "grants_removed": grants,
    });
    events::append(
        &mut tx,
        &permit,
        event::NODE_DELETED,
        Some(id),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "grants_removed": grants })))
}

// ───────────────────────── edges ─────────────────────────

#[derive(Deserialize)]
pub struct NewEdge {
    from_node: Uuid,
    to_node: Uuid,
    r#type: String,
    status: Option<String>,
    attrs: Option<Value>,
}

/// An edge is drawn by someone who manages both of its ends.
fn permit_edge(
    me: &Principal,
    snapshot: &Snapshot,
    from: Uuid,
    to: Uuid,
    now: OffsetDateTime,
) -> ApiResult<crate::authz::Permit> {
    me.permit_node(snapshot, from, NODE_MANAGE, now)?;
    me.permit_node(snapshot, to, NODE_MANAGE, now)
}

pub async fn create_edge(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<NewEdge>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = permit_edge(&me, &snapshot, body.from_node, body.to_node, meta.now)?;
    if !matches!(body.status.as_deref(), None | Some("live" | "planned")) {
        return Err(ApiError::bad_request(
            "invalid_status",
            "the status of an edge is live or planned",
        ));
    }
    let attrs = body.attrs.unwrap_or_else(|| json!({}));
    let mut tx = state.pool.begin().await?;
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM edge_type WHERE key = $1)")
        .bind(&body.r#type)
        .fetch_one(&mut *tx)
        .await?;
    if !known {
        return Err(ApiError::bad_request(
            "unknown_edge_type",
            format!("{} is not a kind of edge", body.r#type),
        ));
    }
    let row = sqlx::query(
        "INSERT INTO edge (from_node, to_node, type, status, attrs, created_at)
         VALUES ($1, $2, $3, COALESCE($4, 'live'), $5, $6) RETURNING id, from_node, to_node, type, status, attrs",
    )
    .bind(body.from_node)
    .bind(body.to_node)
    .bind(&body.r#type)
    .bind(body.status)
    .bind(sqlx::types::Json(&attrs))
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_conflict)?;
    let payload =
        json!({ "edge": row.get::<Uuid, _>("id"), "to": body.to_node, "type": body.r#type });
    events::append(
        &mut tx,
        &permit,
        event::EDGE_CREATED,
        Some(body.from_node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(edge_json(&row)))
}

pub async fn delete_edge(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT from_node, to_node, type FROM edge WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("the edge"))?;
    let (from, to): (Uuid, Uuid) = (row.get("from_node"), row.get("to_node"));
    let permit = permit_edge(&me, &snapshot, from, to, meta.now)?;
    sqlx::query("DELETE FROM edge WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "edge": id, "to": to, "type": row.get::<String, _>("type") });
    events::append(
        &mut tx,
        &permit,
        event::EDGE_DELETED,
        Some(from),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── environments and registries ─────────────────────────

pub async fn environments(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT key, name, sort_order, is_production FROM environment ORDER BY sort_order, key",
    )
    .fetch_all(&state.pool)
    .await?;
    let environments: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "key": row.get::<String, _>("key"),
                "name": row.get::<String, _>("name"),
                "sort_order": row.get::<i32, _>("sort_order"),
                "is_production": row.get::<bool, _>("is_production"),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "environments": environments })))
}

#[derive(Deserialize)]
pub struct EnvironmentBody {
    name: String,
    sort_order: Option<i32>,
    #[serde(default)]
    is_production: bool,
}

/// Environments are the project's vocabulary: whoever manages the root.
pub async fn put_environment(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path(key): Path<String>,
    Body(body): Body<EnvironmentBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let root = snapshot.root().0;
    let permit = me.permit_node(&snapshot, root, NODE_MANAGE, meta.now)?;
    let valid_key = (1..=40).contains(&key.len())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
    if !valid_key {
        return Err(ApiError::bad_request(
            "invalid_key",
            "a key is 1 to 40 of a-z, 0-9, dash and underscore",
        ));
    }
    let name = clean_name(&body.name)?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO environment (key, name, sort_order, is_production) VALUES ($1, $2, COALESCE($3, 0), $4)
         ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name,
             sort_order = COALESCE($3, environment.sort_order), is_production = EXCLUDED.is_production",
    )
    .bind(&key)
    .bind(&name)
    .bind(body.sort_order)
    .bind(body.is_production)
    .execute(&mut *tx)
    .await?;
    let payload = json!({ "key": key, "name": name, "is_production": body.is_production });
    events::append(
        &mut tx,
        &permit,
        event::ENVIRONMENT_SAVED,
        Some(root),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn delete_environment(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path(key): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let root = snapshot.root().0;
    let permit = me.permit_node(&snapshot, root, NODE_MANAGE, meta.now)?;
    let mut tx = state.pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM environment WHERE key = $1")
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("the environment"));
    }
    events::append(
        &mut tx,
        &permit,
        event::ENVIRONMENT_DELETED,
        Some(root),
        json!({ "key": key }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// What kinds of node, edge, capability and event exist.
pub async fn registry(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let pool = &state.pool;
    let node_types = sqlx::query(
        "SELECT key, source, icon, root, allowed_parents, hosts_agent FROM node_type ORDER BY key",
    )
    .fetch_all(pool)
    .await?;
    let edge_types = sqlx::query("SELECT key, source, color FROM edge_type ORDER BY key")
        .fetch_all(pool)
        .await?;
    let capabilities =
        sqlx::query("SELECT key, source, class, ai_usable FROM capability ORDER BY key")
            .fetch_all(pool)
            .await?;
    let event_types = sqlx::query("SELECT key, source, category FROM event_type ORDER BY key")
        .fetch_all(pool)
        .await?;
    Ok(axum::Json(json!({
        "node_types": node_types.iter().map(|row| json!({
            "key": row.get::<String, _>("key"),
            "source": row.get::<String, _>("source"),
            "icon": row.get::<Option<String>, _>("icon"),
            "root": row.get::<bool, _>("root"),
            "allowed_parents": row.get::<Option<Vec<String>>, _>("allowed_parents"),
            "hosts_agent": row.get::<bool, _>("hosts_agent"),
        })).collect::<Vec<_>>(),
        "edge_types": edge_types.iter().map(|row| json!({
            "key": row.get::<String, _>("key"),
            "source": row.get::<String, _>("source"),
            "color": row.get::<Option<String>, _>("color"),
        })).collect::<Vec<_>>(),
        "capabilities": capabilities.iter().map(|row| json!({
            "key": row.get::<String, _>("key"),
            "source": row.get::<String, _>("source"),
            "class": row.get::<String, _>("class"),
            "ai_usable": row.get::<bool, _>("ai_usable"),
        })).collect::<Vec<_>>(),
        "event_types": event_types.iter().map(|row| json!({
            "key": row.get::<String, _>("key"),
            "source": row.get::<String, _>("source"),
            "category": row.get::<String, _>("category"),
        })).collect::<Vec<_>>(),
    })))
}
