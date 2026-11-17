//! Agents: where one connects, preparing a place for one, what one last
//! reported, and bringing them to a newer version.

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use pilottree_core::authz::{NODE_MANAGE, NodeId, VIEW};
use pilottree_core::builtin::event;
use pilottree_proto::channel::MAX_FRAME;
use pilottree_proto::enrollment::EnrollmentCode;
use pilottree_proto::message::Down;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::agents::{connection, rollout};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta};
use crate::state::AppState;
use crate::{crypto, events};

/// How long an enrolment code can be used.
const ENROLLMENT_TTL: Duration = Duration::hours(1);

// ───────────────────────── what agents themselves reach ─────────────────────────

/// Where an agent connects. Public as a route: who is on the other end is
/// settled inside the channel, by its key.
pub async fn connect(
    State(state): State<AppState>,
    Meta(meta): Meta,
    upgrade: WebSocketUpgrade,
) -> Response {
    upgrade
        .max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| connection::serve(state, socket, meta.ip))
}

fn program_json(program: &crate::agents::Program) -> Value {
    json!({
        "target": program.manifest.target,
        "version": program.manifest.version,
        "size": program.manifest.size,
        "sha256": program.manifest.sha256,
    })
}

/// The agent programs this server can hand out. Public: they are the same
/// for everyone, and a new machine has no account.
pub async fn programs(State(state): State<AppState>) -> axum::Json<Value> {
    let programs: Vec<Value> = state.programs.iter().map(program_json).collect();
    axum::Json(json!({ "programs": programs }))
}

pub async fn download(
    State(state): State<AppState>,
    Path(target): Path<String>,
) -> ApiResult<Response> {
    let program = state
        .programs
        .get(&target)
        .ok_or_else(|| ApiError::not_found("an agent program for that kind of machine"))?;
    let headers = [
        (CONTENT_TYPE, "application/octet-stream"),
        (CONTENT_DISPOSITION, "attachment; filename=\"pt-agent\""),
    ];
    Ok((StatusCode::OK, headers, program.bytes.as_ref().clone()).into_response())
}

// ───────────────────────── what people see ─────────────────────────

macro_rules! agent_columns {
    () => {
        "a.id, a.node_id, n.name AS node_name, a.name, a.status, a.version, a.protocol, a.target, a.host, a.limits,
         a.enrolled_at, a.last_connected_at, a.last_seen_at, a.last_disconnected_at,
         a.update_state, a.update_version, a.update_detail, a.update_changed_at,
         a.local_halt, a.local_halt_reason, a.local_halt_at"
    };
}

fn agent_json(state: &AppState, row: &PgRow) -> Value {
    let id: Uuid = row.get("id");
    let live = state.agents.get(id);
    let status: String = row.get("status");
    let version: Option<String> = row.get("version");
    let target: Option<String> = row.get("target");
    let newer = state
        .programs
        .newer_than(target.as_deref(), version.as_deref());
    json!({
        "id": id,
        "node_id": row.get::<Uuid, _>("node_id"),
        "node_name": row.get::<String, _>("node_name"),
        "name": row.get::<String, _>("name"),
        // pending and revoked as stored; an active one is online or offline.
        "status": match (status.as_str(), live.is_some()) {
            ("active", true) => "online",
            ("active", false) => "offline",
            (other, _) => other,
        },
        "version": version,
        "target": target,
        "protocol": row.get::<Option<i32>, _>("protocol"),
        "host": row.get::<sqlx::types::Json<Value>, _>("host").0,
        "limits": row.get::<sqlx::types::Json<Value>, _>("limits").0,
        "enrolled_at": opt_rfc3339(row.get("enrolled_at")),
        "connected_since": opt_rfc3339(live.as_ref().map(|live| live.connected_at)),
        "last_seen_at": opt_rfc3339(live.as_ref().map(|live| live.last_seen).or(row.get("last_seen_at"))),
        "load": live.as_ref().map(|live| &live.load),
        "latest_version": newer.map(|program| program.manifest.version.clone()),
        // Every AI stopped from the machine itself, with its own command.
        "local_halt": row.get::<bool, _>("local_halt").then(|| json!({
            "reason": row.get::<String, _>("local_halt_reason"),
            "at": opt_rfc3339(row.get("local_halt_at")),
        })),
        "update": {
            "state": row.get::<String, _>("update_state"),
            "version": row.get::<Option<String>, _>("update_version"),
            "detail": row.get::<Option<String>, _>("update_detail"),
            "changed_at": opt_rfc3339(row.get("update_changed_at")),
        },
    })
}

/// The agents on nodes the caller may see.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let rows = sqlx::query(concat!(
        "SELECT ",
        agent_columns!(),
        " FROM agent a JOIN node n ON n.id = a.node_id ORDER BY a.name"
    ))
    .fetch_all(&state.pool)
    .await?;
    let agents: Vec<Value> = rows
        .iter()
        .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now))
        .map(|row| agent_json(&state, row))
        .collect();
    Ok(axum::Json(json!({ "agents": agents })))
}

/// The agent of a node and what it last reported.
pub async fn of_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    // Not being allowed to see a node and the node not existing look the same.
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let hosts_agent: bool = sqlx::query_scalar(
        "SELECT t.hosts_agent FROM node n JOIN node_type t ON t.key = n.type WHERE n.id = $1",
    )
    .bind(node)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("the node"))?;
    let agent = sqlx::query(concat!(
        "SELECT ",
        agent_columns!(),
        " FROM agent a JOIN node n ON n.id = a.node_id WHERE a.node_id = $1"
    ))
    .bind(node)
    .fetch_optional(&state.pool)
    .await?;
    let inventory = match &agent {
        Some(row) => sqlx::query("SELECT reported_at, received_at, truncated, data FROM agent_inventory WHERE agent_id = $1")
            .bind(row.get::<Uuid, _>("id"))
            .fetch_optional(&state.pool)
            .await?
            .map(|row| {
                json!({
                    "reported_at": opt_rfc3339(Some(row.get("reported_at"))),
                    "received_at": opt_rfc3339(Some(row.get("received_at"))),
                    "truncated": row.get::<bool, _>("truncated"),
                    "data": row.get::<sqlx::types::Json<Value>, _>("data").0,
                })
            }),
        None => None,
    };
    let production: bool = sqlx::query_scalar("SELECT node_is_production($1)")
        .bind(node)
        .fetch_one(&state.pool)
        .await?;
    Ok(axum::Json(json!({
        "hosts_agent": hosts_agent,
        "production": production,
        "can_manage": me.allowed(&snapshot, node, NODE_MANAGE, meta.now),
        "agent": agent.as_ref().map(|row| agent_json(&state, row)),
        "inventory": inventory,
    })))
}

#[derive(Deserialize)]
pub struct EnrollBody {
    name: Option<String>,
}

/// Prepares a place for an agent on a node and issues the code that lets
/// one machine take it. Asking again for a node that has an agent gives a
/// code that replaces that agent's key: a reinstall.
pub async fn enroll(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<EnrollBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let permit = me.permit_node(&snapshot, node, NODE_MANAGE, meta.now)?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT n.name, t.hosts_agent FROM node n JOIN node_type t ON t.key = n.type WHERE n.id = $1 FOR UPDATE OF n",
    )
    .bind(node)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the node"))?;
    if !row.get::<bool, _>("hosts_agent") {
        return Err(ApiError::conflict(
            "not_a_machine",
            "an agent is installed on a node that stands for a machine",
        ));
    }
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let name = name.map_or_else(|| row.get::<String, _>("name"), str::to_owned);
    if name.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a name is 1 to 120 characters",
        ));
    }
    // A revoked agent's place can be taken again; an active one stays
    // active until the new machine actually arrives.
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agent (node_id, name, status, created_by, created_at) VALUES ($1, $2, 'pending', $3, $4)
         ON CONFLICT (node_id) DO UPDATE SET name = EXCLUDED.name,
             status = CASE WHEN agent.status = 'revoked' THEN 'pending' ELSE agent.status END
         RETURNING id",
    )
    .bind(node)
    .bind(&name)
    .bind(me.account)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await?;
    // One code at a time: an earlier one that was never used stops working.
    sqlx::query("UPDATE agent_enrollment SET used_at = $2 WHERE agent_id = $1 AND used_at IS NULL")
        .bind(agent)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let secret = crypto::random_token();
    let expires_at = meta.now + ENROLLMENT_TTL;
    sqlx::query(
        "INSERT INTO agent_enrollment (agent_id, secret_hash, created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(agent)
    .bind(crypto::sha256(secret.as_bytes()))
    .bind(me.account)
    .bind(meta.now)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    let payload = json!({ "agent": agent, "name": name });
    events::append(
        &mut tx,
        &permit,
        event::AGENT_ENROLLMENT_CREATED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;

    let code = EnrollmentCode {
        server_key: state.keys.channel.public,
        secret,
    };
    let programs: Vec<Value> = state.programs.iter().map(program_json).collect();
    Ok(axum::Json(json!({
        "agent_id": agent,
        "name": name,
        // Shown once.
        "code": code.to_string(),
        "expires_at": opt_rfc3339(Some(expires_at)),
        "server_url": state.config.public_origin,
        "programs": programs,
    })))
}

/// The node an agent is on, if the caller may see it.
async fn node_of(
    state: &AppState,
    me: &crate::authz::Principal,
    agent: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Uuid> {
    let node: Option<Uuid> = sqlx::query_scalar("SELECT node_id FROM agent WHERE id = $1")
        .bind(agent)
        .fetch_optional(&state.pool)
        .await?;
    let snapshot = state.snapshot().await?;
    node.filter(|node| me.allowed(&snapshot, *node, VIEW, now))
        .ok_or_else(|| ApiError::not_found("the agent"))
}

/// Ends an agent's right to connect, at once.
pub async fn revoke(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(agent): Id,
) -> ApiResult<axum::Json<Value>> {
    let node = node_of(&state, &me, agent, meta.now).await?;
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, node, NODE_MANAGE, meta.now)?;
    let mut tx = state.pool.begin().await?;
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE agent SET status = 'revoked', revoked_at = $2, update_state = 'idle', update_version = NULL
         WHERE id = $1 AND status <> 'revoked' RETURNING name",
    )
    .bind(agent)
    .bind(meta.now)
    .fetch_optional(&mut *tx)
    .await?;
    let name =
        name.ok_or_else(|| ApiError::conflict("already_revoked", "the agent is revoked already"))?;
    sqlx::query("UPDATE agent_enrollment SET used_at = $2 WHERE agent_id = $1 AND used_at IS NULL")
        .bind(agent)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "agent": agent, "name": name });
    events::append(
        &mut tx,
        &permit,
        event::AGENT_REVOKED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    // Only now: a connection dropped before the commit could come straight back.
    state.agents.disconnect(agent);
    Ok(axum::Json(json!({ "ok": true })))
}

/// Asks an agent for its inventory now instead of at its next turn.
pub async fn refresh(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(agent): Id,
) -> ApiResult<axum::Json<Value>> {
    node_of(&state, &me, agent, meta.now).await?;
    Ok(axum::Json(
        json!({ "sent": state.agents.send(agent, Down::RefreshInventory) }),
    ))
}

// ───────────────────────── the platform administrator's ─────────────────────────

/// Every agent, and the programs the server can offer them.
pub async fn admin_list(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        agent_columns!(),
        " FROM agent a JOIN node n ON n.id = a.node_id ORDER BY a.name"
    ))
    .fetch_all(&state.pool)
    .await?;
    let agents: Vec<Value> = rows.iter().map(|row| agent_json(&state, row)).collect();
    let programs: Vec<Value> = state.programs.iter().map(program_json).collect();
    Ok(axum::Json(
        json!({ "agents": agents, "programs": programs }),
    ))
}

#[derive(Deserialize)]
pub struct RolloutBody {
    /// Just these agents — which also approves the ones on production nodes.
    agents: Option<Vec<Uuid>>,
}

/// Starts bringing agents to the newest program the server holds.
pub async fn start_rollout(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<RolloutBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let started = rollout::start(&state, &permit, body.agents.as_deref(), meta.now).await?;
    rollout::drive(&state).await?;
    Ok(axum::Json(
        serde_json::to_value(started).map_err(ApiError::internal)?,
    ))
}

/// Takes back the updates that have not been offered yet.
pub async fn cancel_rollout(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let cancelled = rollout::cancel(&state, &permit, meta.now).await?;
    Ok(axum::Json(json!({ "cancelled": cancelled })))
}
