//! Batches: the same thing done to several nodes — started, looked at,
//! gone on with, stopped.
//!
//! Nothing here decides a permission: each node's turn is an operation
//! asked for like any other (`operations::ask`).

use axum::extract::State;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::batches;
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me};
use crate::operations::Wanted;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeginBody {
    /// The nodes, in the order they are to be done: the first is done
    /// alone, and looked at, before any other.
    nodes: Vec<Uuid>,
    /// How many at once after the first. 1 when left out.
    step_size: Option<i32>,
    /// What is done to each, as it would be asked for on one node.
    request: Wanted,
}

const COLUMNS: &str =
    "id, capability, kind, summary, purpose, step_size, state, detail, account_id, account_name,
    created_at, confirmed_at, finished_at";

fn may_see(me: &Principal, row: &PgRow) -> bool {
    row.get::<Uuid, _>("account_id") == me.account || (me.platform_admin && me.token.is_none())
}

fn batch_json(me: &Principal, row: &PgRow, members: Option<Vec<Value>>) -> Value {
    let state: String = row.get("state");
    let mine = row.get::<Uuid, _>("account_id") == me.account;
    let open = matches!(state.as_str(), "first" | "confirm" | "running");
    let mut batch = json!({
        "id": row.get::<Uuid, _>("id"),
        "capability": row.get::<String, _>("capability"),
        "kind": row.get::<String, _>("kind"),
        "summary": row.get::<String, _>("summary"),
        "purpose": row.get::<String, _>("purpose"),
        "step_size": row.get::<i32, _>("step_size"),
        "state": state,
        "detail": row.get::<String, _>("detail"),
        "by": row.get::<String, _>("account_name"),
        "mine": mine,
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "confirmed_at": opt_rfc3339(row.get("confirmed_at")),
        "finished_at": opt_rfc3339(row.get("finished_at")),
        "can": { "confirm": mine && state == "confirm", "cancel": open && (mine || me.platform_admin) },
    });
    if let Some(members) = members {
        batch["members"] = json!(members);
    }
    batch
}

async fn members(state: &AppState, id: Uuid) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT m.position, m.node_id, m.node_name, m.state, m.operation_id,
                o.state AS op_state, o.exit_code, o.reason, o.code
         FROM batch_member m LEFT JOIN operation o ON o.id = m.operation_id
         WHERE m.batch_id = $1 ORDER BY m.position",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "position": row.get::<i32, _>("position"),
                "node_id": row.get::<Uuid, _>("node_id"),
                "node_name": row.get::<String, _>("node_name"),
                "state": row.get::<String, _>("state"),
                "operation": row.get::<Option<Uuid>, _>("operation_id").map(|operation| json!({
                    "id": operation,
                    "state": row.get::<Option<String>, _>("op_state"),
                    "exit_code": row.get::<Option<i32>, _>("exit_code"),
                    "code": row.get::<Option<String>, _>("code"),
                    "reason": row.get::<Option<String>, _>("reason"),
                })),
            })
        })
        .collect())
}

async fn load(state: &AppState, me: &Principal, id: Uuid) -> ApiResult<Value> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM batch WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .filter(|row| may_see(me, row))
    .ok_or_else(|| ApiError::not_found("the batch"))?;
    Ok(batch_json(me, &row, Some(members(state, id).await?)))
}

/// Starts doing the same thing to several nodes: the first now, the rest
/// once the caller has said to go on.
pub async fn begin(
    State(state): State<AppState>,
    Me(me): Me,
    Body(body): Body<BeginBody>,
) -> ApiResult<axum::Json<Value>> {
    let id = batches::begin(
        &state,
        &me,
        &body.nodes,
        body.step_size.unwrap_or(1),
        body.request,
    )
    .await?;
    Ok(axum::Json(json!({ "batch": load(&state, &me, id).await? })))
}

/// The caller's batches, newest first.
pub async fn list(State(state): State<AppState>, Me(me): Me) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM batch WHERE account_id = $1 OR $2 ORDER BY seq DESC LIMIT 100"
    )))
    .bind(me.account)
    .bind(me.platform_admin && me.token.is_none())
    .fetch_all(&state.pool)
    .await?;
    let batches: Vec<Value> = rows.iter().map(|row| batch_json(&me, row, None)).collect();
    Ok(axum::Json(json!({ "batches": batches })))
}

/// One batch, with each node's turn and the operation it came to.
pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    Ok(axum::Json(json!({ "batch": load(&state, &me, id).await? })))
}

/// Goes on with the rest, after the first.
pub async fn confirm(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    batches::confirm(&state, &me, id).await?;
    Ok(axum::Json(json!({ "batch": load(&state, &me, id).await? })))
}

/// Stops a batch where it is.
pub async fn cancel(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    batches::cancel(&state, &me, id).await?;
    Ok(axum::Json(json!({ "batch": load(&state, &me, id).await? })))
}
