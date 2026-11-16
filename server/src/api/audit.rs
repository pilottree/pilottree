//! The audit trail of the tree: every event about a node, for those allowed
//! `audit.read` there.

use axum::extract::State;
use pilottree_core::authz::NodeId;
use pilottree_core::builtin::cap;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::error::{ApiError, ApiResult};
use crate::http::{Me, Meta, Params};
use crate::state::AppState;

pub fn event_json(row: &sqlx::postgres::PgRow) -> Value {
    let node_name: Option<String> = row.try_get("node_name").ok().flatten();
    let node: Option<Uuid> = row.try_get("node_id").ok().flatten();
    json!({
        "seq": row.get::<i64, _>("seq"),
        "id": row.get::<Uuid, _>("id"),
        "at": opt_rfc3339(Some(row.get("at"))),
        "type": row.get::<String, _>("type"),
        "actor_id": row.get::<Option<Uuid>, _>("actor_id"),
        "actor": row.get::<Option<String>, _>("actor"),
        "via": row.get::<String, _>("via"),
        "node_id": node,
        "node_name": node_name,
        "payload": row.get::<sqlx::types::Json<Value>, _>("payload").0,
        "ip": row.get::<Option<String>, _>("ip"),
    })
}

#[derive(Deserialize)]
pub struct EventQuery {
    /// The node whose history is wanted; the root when left out.
    node: Option<Uuid>,
    /// Whether to include the nodes below it. Default: yes.
    subtree: Option<bool>,
    before: Option<i64>,
    limit: Option<i64>,
    r#type: Option<String>,
    actor: Option<Uuid>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    to: Option<OffsetDateTime>,
}

pub async fn events(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<EventQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let root = snapshot.root();
    let node = query.node.map_or(root, NodeId);
    if !snapshot.contains_node(node) {
        return Err(ApiError::not_found("the node"));
    }
    // Asking needs the capability on the node asked about; what comes back
    // is limited, node by node, to where it is actually allowed.
    me.permit_node(&snapshot, node.0, cap::AUDIT_READ, meta.now)?;
    let nodes: Vec<Uuid> = snapshot
        .node_ids()
        .filter(|&id| {
            if query.subtree.unwrap_or(true) {
                snapshot.is_at_or_below(id, node)
            } else {
                id == node
            }
        })
        .map(|id| id.0)
        .filter(|&id| me.allowed(&snapshot, id, cap::AUDIT_READ, meta.now))
        .collect();
    // The history of nodes that no longer exist is the root's to show.
    let with_deleted = node == root && query.subtree.unwrap_or(true);

    let rows = sqlx::query(
        "SELECT e.seq, e.id, e.at, e.type, e.actor_id, a.username AS actor, e.via, e.node_id, n.name AS node_name,
                e.payload, e.ip
         FROM event e LEFT JOIN account a ON a.id = e.actor_id LEFT JOIN node n ON n.id = e.node_id
         WHERE e.node_id IS NOT NULL
           AND (e.node_id = ANY($1) OR ($2 AND n.id IS NULL))
           AND ($3::bigint IS NULL OR e.seq < $3) AND ($4::text IS NULL OR e.type = $4)
           AND ($5::uuid IS NULL OR e.actor_id = $5)
           AND ($6::timestamptz IS NULL OR e.at >= $6) AND ($7::timestamptz IS NULL OR e.at < $7)
         ORDER BY e.seq DESC LIMIT $8",
    )
    .bind(&nodes)
    .bind(with_deleted)
    .bind(query.before)
    .bind(query.r#type)
    .bind(query.actor)
    .bind(query.from)
    .bind(query.to)
    .bind(query.limit.unwrap_or(100).clamp(1, 1000))
    .fetch_all(&state.pool)
    .await?;
    let events: Vec<Value> = rows.iter().map(event_json).collect();
    Ok(axum::Json(json!({ "events": events })))
}
