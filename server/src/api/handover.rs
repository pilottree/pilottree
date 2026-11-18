//! A session's work handed to someone else, for people. What may be done
//! with one is the core's to say (`check_handover`); taking one is
//! starting a session with it (`POST /api/v1/sessions`).

use axum::extract::State;
use pilottree_core::authz::{HandoverAction, Snapshot};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::handover::{self, COLUMNS, facts};
use crate::http::{Body, Id, Me, Meta, Params};
use crate::state::AppState;

fn handover_json(
    me: &Principal,
    snapshot: &Snapshot,
    row: &PgRow,
    now: OffsetDateTime,
    whole: bool,
) -> Value {
    let about = facts(row);
    let state: String = row.get("state");
    let may = |action| {
        snapshot
            .check_handover(me.actor(), &about, action, now)
            .is_ok()
    };
    let mut handover = json!({
        "id": row.get::<Uuid, _>("id"),
        "session": { "id": row.get::<Uuid, _>("session_id"), "name": row.get::<String, _>("session_name") },
        "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
        "from": { "id": row.get::<Uuid, _>("from_id"), "name": row.get::<String, _>("from_name") },
        "to": row.get::<Option<Uuid>, _>("to_id").map(|id| json!({
            "id": id, "name": row.get::<Option<String>, _>("to_name"),
        })),
        "branch": row.get::<String, _>("branch"),
        "base": row.get::<String, _>("base"),
        "commit": row.get::<String, _>("head_commit"),
        "state": state,
        "error": row.get::<String, _>("error"),
        "taken_by": row.get::<Option<String>, _>("taken_by_name"),
        "taken_session": row.get::<Option<Uuid>, _>("taken_session"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        "mine": row.get::<Uuid, _>("from_id") == me.account,
        "can": {
            "take": me.token.is_none() && state == "ready" && may(HandoverAction::Take),
            "withdraw": me.token.is_none()
                && matches!(state.as_str(), "sending" | "ready" | "failed")
                && may(HandoverAction::Withdraw),
        },
    });
    if whole {
        handover["note"] = json!(row.get::<String, _>("note"));
        handover["summary"] = json!(row.get::<String, _>("summary"));
    }
    handover
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    node: Option<Uuid>,
    session: Option<Uuid>,
    /// Only those that can be taken.
    #[serde(default)]
    open: bool,
}

/// The handovers the caller may read: their own, those for them, and
/// those for nobody in particular on nodes they see.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM handover h
         WHERE ($1::uuid IS NULL OR h.node_id = $1) AND ($2::uuid IS NULL OR h.session_id = $2)
           AND (NOT $3 OR h.state = 'ready')
           AND (h.from_id = $4 OR h.to_id = $4 OR h.to_id IS NULL)
         ORDER BY h.seq DESC LIMIT 200"
    )))
    .bind(query.node)
    .bind(query.session)
    .bind(query.open)
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let handovers: Vec<Value> = rows
        .iter()
        .filter(|row| {
            snapshot
                .check_handover(me.actor(), &facts(row), HandoverAction::Read, meta.now)
                .is_ok()
        })
        .map(|row| handover_json(&me, &snapshot, row, meta.now, false))
        .collect();
    Ok(axum::Json(json!({ "handovers": handovers })))
}

pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = handover::load(&mut conn, id, false).await?;
    if snapshot
        .check_handover(me.actor(), &facts(&row), HandoverAction::Read, meta.now)
        .is_err()
    {
        return Err(ApiError::not_found("the handover"));
    }
    Ok(axum::Json(handover_json(
        &me, &snapshot, &row, meta.now, true,
    )))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct GiveBody {
    /// Whom it is for; left out, whoever takes it.
    to: Option<Uuid>,
    /// Where the work stands, in the giver's words.
    note: String,
}

/// Hands a session's work over: its branch is sent to where the code
/// comes from, and a summary is put together.
pub async fn give(
    State(state): State<AppState>,
    Me(me): Me,
    Id(session): Id,
    Body(body): Body<GiveBody>,
) -> ApiResult<axum::Json<Value>> {
    let id = handover::give(&state, &me, session, body.to, &body.note).await?;
    Ok(axum::Json(json!({ "id": id, "state": "sending" })))
}

pub async fn withdraw(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    handover::withdraw(&state, &me, id).await?;
    Ok(axum::Json(json!({ "ok": true })))
}
