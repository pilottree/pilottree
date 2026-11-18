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
/// items, what waits for their approval, and what has gone wrong that
/// concerns them.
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
    // What waits for this person's decision, and what of theirs waits
    // for someone else's.
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let waiting_rows = sqlx::query(
        "SELECT id, node_id, node_name, capability, action, summary, actor_type, account_id, account_name,
                session_name, purpose, risk, created_at, expires_at
         FROM operation WHERE state = 'waiting' ORDER BY seq LIMIT 500",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut approvals = Vec::new();
    let mut mine_waiting = 0;
    for row in &waiting_rows {
        let capability: String = row.get("capability");
        let action: sqlx::types::Json<Value> = row.get("action");
        let action: Option<pilottree_proto::operation::Action> =
            serde_json::from_value(action.0).ok();
        let command = match &action {
            Some(pilottree_proto::operation::Action::Exec { argv, .. }) if capability == "exec" => {
                Some(argv.as_slice())
            }
            _ => None,
        };
        let facts = pilottree_core::authz::OperationFacts {
            requester: crate::operations::requester(row),
            node: pilottree_core::authz::NodeId(row.get("node_id")),
            capability: &capability,
            command,
        };
        if row.get::<Uuid, _>("account_id") == me.account {
            mine_waiting += 1;
        }
        if me.token.is_none() && snapshot.check_approval(me.actor(), &facts, now).is_ok() {
            approvals.push(json!({
                "id": row.get::<Uuid, _>("id"),
                "node_id": row.get::<Uuid, _>("node_id"),
                "node_name": row.get::<String, _>("node_name"),
                "summary": row.get::<String, _>("summary"),
                "capability": capability,
                "by": row.get::<String, _>("account_name"),
                "ai": row.get::<String, _>("actor_type") == "ai",
                "session_name": row.get::<Option<String>, _>("session_name"),
                "purpose": row.get::<String, _>("purpose"),
                "risk": row.get::<Vec<String>, _>("risk"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
                "expires_at": opt_rfc3339(row.get("expires_at")),
            }));
        }
    }
    // Deliveries: those that wait for this person's decision, and their
    // own that are on their way or did not get there.
    let delivery_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {} {} WHERE d.state IN ('checking', 'waiting', 'merging')
            OR (d.submitter_id = $1 AND d.state IN ('failed', 'rejected') AND d.updated_at > $2)
         ORDER BY d.seq DESC LIMIT 300",
        crate::deliveries::COLUMNS,
        crate::deliveries::FROM
    )))
    .bind(me.account)
    .bind(now - time::Duration::days(7))
    .fetch_all(&state.pool)
    .await?;
    let mut deliveries_for_me = Vec::new();
    let mut my_deliveries = Vec::new();
    for row in &delivery_rows {
        let delivery_state: String = row.get("state");
        let shown = json!({
            "id": row.get::<Uuid, _>("id"),
            "title": row.get::<String, _>("title"),
            "state": delivery_state,
            "node_name": row.get::<String, _>("node_name"),
            "session_name": row.get::<String, _>("session_name"),
            "by": row.get::<String, _>("submitter_name"),
            "error": row.get::<String, _>("error"),
            "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        });
        let mine = row.get::<Uuid, _>("submitter_id") == me.account;
        if mine {
            my_deliveries.push(shown.clone());
        }
        let decides = delivery_state == "waiting"
            && me.token.is_none()
            && crate::deliveries::facts(row).is_some_and(|facts| {
                snapshot
                    .check_delivery(
                        me.actor(),
                        &facts,
                        pilottree_core::authz::DeliveryAction::Approve,
                        now,
                    )
                    .is_ok()
            });
        if decides {
            deliveries_for_me.push(shown);
        }
    }
    // What waits for the caller's look in the shared memory, and work
    // someone wants to hand them.
    let proposals: Vec<Value> = sqlx::query(
        "SELECT m.id, m.node_id, m.kind, m.summary, m.author_name, m.actor_type, n.name AS node_name
         FROM memory_entry m JOIN node n ON n.id = m.node_id WHERE m.status = 'proposed'
         ORDER BY m.seq DESC LIMIT 200",
    )
    .fetch_all(&state.pool)
    .await?
    .iter()
    .filter(|row| {
        let node = pilottree_core::authz::NodeId(row.get("node_id"));
        me.token.is_none()
            && snapshot.check_memory_read(me.actor(), node, now).is_ok()
            && snapshot.check_memory_decision(me.actor(), node, now).is_ok()
    })
    .map(|row| {
        json!({
            "id": row.get::<Uuid, _>("id"),
            "kind": row.get::<String, _>("kind"),
            "summary": row.get::<String, _>("summary"),
            "by": row.get::<String, _>("author_name"),
            "ai": row.get::<String, _>("actor_type") == "ai",
            "node_name": row.get::<String, _>("node_name"),
        })
    })
    .collect();
    let handovers: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM handover h WHERE h.state = 'ready' AND h.from_id <> $1
           AND (h.to_id = $1 OR h.to_id IS NULL) ORDER BY h.seq DESC LIMIT 50",
        crate::handover::COLUMNS
    )))
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .filter(|row| {
        snapshot
            .check_handover(
                me.actor(),
                &crate::handover::facts(row),
                pilottree_core::authz::HandoverAction::Take,
                now,
            )
            .is_ok()
    })
    .map(|row| {
        json!({
            "id": row.get::<Uuid, _>("id"),
            "session_name": row.get::<String, _>("session_name"),
            "node_name": row.get::<String, _>("node_name"),
            "by": row.get::<String, _>("from_name"),
            "for_me": row.get::<Option<Uuid>, _>("to_id").is_some(),
            "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        })
    })
    .collect();
    let failed_deliveries = my_deliveries
        .iter()
        .filter(|delivery| matches!(delivery["state"].as_str(), Some("failed" | "rejected")))
        .count();
    let failed = sessions.iter().filter(|s| s["state"] == "failed").count();
    let waiting = sessions.iter().filter(|s| s["needs_me"] == true).count();
    Ok(axum::Json(json!({
        "sessions": sessions,
        "waiting_for_me": waiting,
        "approvals": approvals,
        "my_requests_waiting": mine_waiting,
        "work_items": work_items,
        "deliveries_for_me": deliveries_for_me,
        "my_deliveries": my_deliveries,
        "memory_for_me": proposals,
        "handovers_for_me": handovers,
        "attention": {
            "failed_sessions": failed,
            "failed_deliveries": failed_deliveries,
            "machines_offline": offline,
            "unread_notifications": unread,
        },
    })))
}
