//! One's own page: what is waiting for me.

use axum::extract::State;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::error::ApiResult;
use crate::http::Me;
use crate::state::AppState;

/// The caller's sessions — those that wait for them first — their work
/// items, and what has gone wrong that concerns them. Approvals arrive
/// with M3; the list is there so that the page need not change.
pub async fn home(State(state): State<AppState>, Me(me): Me) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT s.id, s.name, s.state, s.detail, s.runtime, s.node_id, n.name AS node_name,
                s.agent_id, a.name AS machine_name, s.activity_at, s.created_at
         FROM session s JOIN node n ON n.id = s.node_id JOIN agent a ON a.id = s.agent_id
         WHERE s.owner_id = $1 AND s.desired <> 'archived'
         ORDER BY CASE s.state WHEN 'waiting_approval' THEN 0 WHEN 'idle' THEN 1 WHEN 'failed' THEN 2
                      WHEN 'starting' THEN 3 WHEN 'running' THEN 4 ELSE 5 END,
                  COALESCE(s.activity_at, s.created_at) DESC
         LIMIT 200",
    )
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let mut offline: Vec<Value> = Vec::new();
    let sessions: Vec<Value> = rows
        .iter()
        .map(|row| {
            let agent: Uuid = row.get("agent_id");
            let online = state.agents.is_online(agent);
            let session_state: String = row.get("state");
            let machine: String = row.get("machine_name");
            if !online && session_state != "stopped" && !offline.iter().any(|m| m["agent_id"] == json!(agent)) {
                offline.push(json!({ "agent_id": agent, "name": machine }));
            }
            json!({
                "id": row.get::<Uuid, _>("id"),
                "name": row.get::<String, _>("name"),
                "state": session_state,
                "detail": row.get::<String, _>("detail"),
                "runtime": row.get::<String, _>("runtime"),
                "node_id": row.get::<Uuid, _>("node_id"),
                "node_name": row.get::<String, _>("node_name"),
                "machine_name": machine,
                "machine_online": online,
                "activity_at": opt_rfc3339(row.get("activity_at")),
                // Waiting for the person: to answer, or to approve.
                "needs_me": matches!(row.get::<String, _>("state").as_str(), "idle" | "waiting_approval"),
            })
        })
        .collect();
    let work_items = sqlx::query(
        "SELECT id, title, status, updated_at FROM work_item
         WHERE owner_id = $1 AND closed_at IS NULL ORDER BY updated_at DESC LIMIT 100",
    )
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let work_items: Vec<Value> = work_items
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "title": row.get::<String, _>("title"),
                "status": row.get::<String, _>("status"),
                "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
            })
        })
        .collect();
    let unread: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification WHERE account_id = $1 AND read_at IS NULL",
    )
    .bind(me.account)
    .fetch_one(&state.pool)
    .await?;
    let failed = sessions.iter().filter(|s| s["state"] == "failed").count();
    let waiting = sessions.iter().filter(|s| s["needs_me"] == true).count();
    Ok(axum::Json(json!({
        "sessions": sessions,
        "waiting_for_me": waiting,
        "approvals": [],
        "work_items": work_items,
        "attention": {
            "failed_sessions": failed,
            "machines_offline": offline,
            "unread_notifications": unread,
        },
    })))
}
