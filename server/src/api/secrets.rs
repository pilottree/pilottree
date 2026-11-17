//! Secrets: where each is kept, never what it is. PilotTree stores a
//! pointer — a backend and a locator — on a node; the machine that needs
//! the value reads it with a key of its own.
//!
//! Three capabilities, all on the node a secret is defined on:
//! `secret.manage` to say where one is kept, `secret.use` to have it given
//! to one's sessions, `secret.view` to be shown its value.

use std::time::Duration;

use axum::extract::State;
use pilottree_core::authz::VIEW;
use pilottree_core::builtin::{cap, event};
use pilottree_proto::message::Down;
use pilottree_proto::session::{SecretRef, valid_env_name};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, db_conflict};
use crate::state::AppState;
use crate::{events, sessions};

/// How long a machine has to answer when asked for a secret's value.
const REVEAL_WAIT: Duration = Duration::from_secs(30);
/// The backends a pointer may name. Which of them a machine can read is
/// the machine's own configuration.
const BACKENDS: [&str; 1] = ["sops"];

/// The secrets defined on a node and above it, as far as the caller has
/// anything to do with each.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let above = sessions::secrets_above(&mut conn, node).await?;
    let given: Vec<Uuid> = sessions::secrets_given(&snapshot, &above, me.account, meta.now)
        .into_iter()
        .map(|found| found.id)
        .collect();
    let secrets: Vec<Value> = above
        .iter()
        .filter_map(|found| {
            let may = |capability| me.allowed(&snapshot, found.node, capability, meta.now);
            let (manage, view, used) = (
                may(cap::SECRET_MANAGE),
                may(cap::SECRET_VIEW),
                may(cap::SECRET_USE),
            );
            if !(manage || view || used) {
                return None;
            }
            Some(json!({
                "id": found.id,
                "node_id": found.node,
                "inherited": found.node != node,
                "name": found.secret.name,
                "description": found.description,
                "backend": found.secret.backend,
                // Where it is kept is for those who look after it.
                "locator": (manage || view).then_some(&found.secret.locator),
                "production": found.production,
                // Of several with one name, the nearest the caller may use.
                "given_to_my_sessions": given.contains(&found.id),
                "can_manage": manage,
                "can_view": view,
            }))
        })
        .collect();
    Ok(axum::Json(json!({
        "secrets": secrets,
        "can_manage": me.allowed(&snapshot, node, cap::SECRET_MANAGE, meta.now),
        "backends": BACKENDS,
    })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    name: String,
    backend: String,
    locator: String,
    #[serde(default)]
    description: String,
}

pub async fn create(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<CreateBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, node, cap::SECRET_MANAGE, meta.now)?;
    if !valid_env_name(&body.name) || body.name.starts_with("PILOTTREE_") {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a secret's name is the variable a session sees: letters, digits and `_`",
        ));
    }
    if !BACKENDS.contains(&body.backend.as_str()) {
        return Err(ApiError::bad_request(
            "unknown_backend",
            "that is not a secret backend",
        ));
    }
    let locator = body.locator.trim();
    if locator.is_empty() || locator.len() > 500 || locator.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_locator",
            "say where the secret is kept: for SOPS, `file#key`",
        ));
    }
    let description: String = body.description.trim().chars().take(500).collect();
    let mut tx = state.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO secret_ref (node_id, name, backend, locator, description, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(node)
    .bind(&body.name)
    .bind(&body.backend)
    .bind(locator)
    .bind(&description)
    .bind(me.account)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_conflict)?;
    // Where it is kept is recorded; what it is was never here to record.
    let payload =
        json!({ "secret": id, "name": body.name, "backend": body.backend, "locator": locator });
    events::append(
        &mut tx,
        &permit,
        event::SECRET_CREATED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT node_id, name FROM secret_ref WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now))
        .ok_or_else(|| ApiError::not_found("the secret"))?;
    let node: Uuid = row.get("node_id");
    let permit = me.permit_node(&snapshot, node, cap::SECRET_MANAGE, meta.now)?;
    sqlx::query("DELETE FROM secret_ref WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "secret": id, "name": row.get::<String, _>("name") });
    events::append(
        &mut tx,
        &permit,
        event::SECRET_DELETED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
pub struct RevealBody {
    /// The machine to read it: one that holds the key.
    agent_id: Uuid,
}

/// Shows a secret's value to someone allowed to see it. The machine reads
/// it; the server passes it on and keeps nothing of it — not in the
/// database, not in the event that records who asked.
pub async fn reveal(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<RevealBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let row = sqlx::query("SELECT node_id, name, backend, locator FROM secret_ref WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now))
        .ok_or_else(|| ApiError::not_found("the secret"))?;
    let node: Uuid = row.get("node_id");
    let permit = me.permit_node(&snapshot, node, cap::SECRET_VIEW, meta.now)?;
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "a secret is not shown to an API token",
        ));
    }
    let machine: Option<Uuid> =
        sqlx::query_scalar("SELECT node_id FROM agent WHERE id = $1 AND status = 'active'")
            .bind(body.agent_id)
            .fetch_optional(&state.pool)
            .await?;
    let machine = machine
        .filter(|machine| me.allowed(&snapshot, *machine, VIEW, meta.now))
        .ok_or_else(|| ApiError::not_found("the machine"))?;
    let name: String = row.get("name");

    // Recorded before the value is fetched: an attempt counts too.
    let mut tx = state.pool.begin().await?;
    let payload = json!({ "secret": id, "name": name, "machine": machine });
    events::append(
        &mut tx,
        &permit,
        event::SECRET_REVEALED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;

    let request = Uuid::new_v4();
    let answer = state.agents.expect_reveal(request, body.agent_id);
    let ask = Down::SecretReveal {
        request,
        secret: SecretRef {
            name,
            backend: row.get("backend"),
            locator: row.get("locator"),
        },
    };
    if !state.agents.send(body.agent_id, ask) {
        state.agents.forget_reveal(request);
        return Err(ApiError::conflict(
            "machine_offline",
            "that machine cannot be reached",
        ));
    }
    match tokio::time::timeout(REVEAL_WAIT, answer).await {
        Ok(Ok(Ok(value))) => Ok(axum::Json(json!({ "value": value }))),
        Ok(Ok(Err(reason))) => Err(ApiError::conflict("unreadable", reason)),
        Ok(Err(_)) => Err(ApiError::conflict(
            "machine_offline",
            "that machine went away",
        )),
        Err(_) => {
            state.agents.forget_reveal(request);
            Err(ApiError::conflict(
                "machine_offline",
                "that machine did not answer in time",
            ))
        }
    }
}
