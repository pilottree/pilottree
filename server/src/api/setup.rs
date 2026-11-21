//! First start: the one-time setup code, the first administrator and the
//! root of the tree. Also the way back in when every administrator is
//! locked out (`pt admin recover`).

use axum::extract::State;
use axum::response::Response;
use pilottree_core::builtin::{MEMBER_CAPABILITIES, event, role};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::accounts::{self, ENROLL_TTL};
use crate::authz::{self, Permit, Stage};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Meta, with_session_cookie};
use crate::state::AppState;
use crate::{crypto, events, settings};

pub async fn status(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
        .fetch_one(&state.pool)
        .await?;
    let recovering: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM setup_code WHERE purpose = 'recover' AND used_at IS NULL AND expires_at > $1)",
    )
    .bind(state.now())
    .fetch_one(&state.pool)
    .await?;
    Ok(axum::Json(json!({
        "initialized": accounts > 0,
        "recovery_pending": recovering,
        // A demonstration: the console lets a visitor choose who to be.
        "demo": state.config.demo,
    })))
}

#[derive(Deserialize)]
pub struct SetupBody {
    code: String,
    username: String,
    display_name: String,
    password: String,
    /// The name of the root node. Needed the first time only.
    project_name: Option<String>,
}

pub async fn create_admin(
    State(state): State<AppState>,
    Meta(meta): Meta,
    Body(body): Body<SetupBody>,
) -> ApiResult<Response> {
    let now = meta.now;
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;

    let code = sqlx::query(
        "SELECT id, purpose FROM setup_code WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $2 FOR UPDATE",
    )
    .bind(crypto::sha256(crypto::normalize_code(&body.code).as_bytes()))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::forbidden("invalid_setup_code", "the setup code is wrong, used or expired"))?;
    let purpose: String = code.get("purpose");
    let first = purpose == "init";

    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
        .fetch_one(&mut *tx)
        .await?;
    if first && accounts > 0 {
        return Err(ApiError::conflict(
            "already_initialized",
            "PilotTree has been set up already",
        ));
    }

    let settings = settings::load(&mut tx).await?;
    let username = accounts::normalize_username(&body.username)?;
    let display_name = accounts::clean_display_name(&body.display_name)?;
    accounts::check_password(&body.password, &username, &settings)?;

    let account: Uuid = sqlx::query_scalar(
        "INSERT INTO account (username, display_name, password_hash, status, created_at)
         VALUES ($1, $2, $3, 'enrolling', $4) RETURNING id",
    )
    .bind(&username)
    .bind(&display_name)
    .bind(state.passwords.hash(&body.password))
    .bind(now)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::http::db_conflict)?;
    let permit = Permit::signing_in(Some(account), meta.request_id, meta.ip.clone());

    let roles: &[&str] = if first {
        &[role::PLATFORM_ADMIN, role::PROJECT_OWNER]
    } else {
        &[role::PLATFORM_ADMIN]
    };
    sqlx::query(
        "INSERT INTO role_member (role_id, account_id, added_at) SELECT id, $1, $3 FROM role WHERE key = ANY($2)",
    )
    .bind(account)
    .bind(roles.iter().map(|&key| key.to_owned()).collect::<Vec<_>>())
    .bind(now)
    .execute(&mut *tx)
    .await?;

    if first {
        let project_name = body
            .project_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty());
        let project_name = project_name.ok_or_else(|| {
            ApiError::bad_request("project_name_required", "the project needs a name")
        })?;
        // The factory default for what an AI may do is "ask a person first".
        let root: Uuid = sqlx::query_scalar(
            "INSERT INTO node (type, name, ai_policy, created_at, updated_at)
             SELECT key, $1, 'approval', $2, $2 FROM node_type WHERE root RETURNING id",
        )
        .bind(project_name)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        // The owner role is allowed everything registered today; the member
        // role, the little a new colleague needs to look around.
        sqlx::query(
            "INSERT INTO node_grant (subject_type, subject_id, node_id, capability, effect, reason, created_by, created_at)
             SELECT 'role', r.id, $1, c.key, 'allow', 'initial setup', $2, $3
             FROM role r, capability c
             WHERE r.key = $4 OR (r.key = $5 AND c.key = ANY($6))",
        )
        .bind(root)
        .bind(account)
        .bind(now)
        .bind(role::PROJECT_OWNER)
        .bind(role::MEMBER)
        .bind(MEMBER_CAPABILITIES.iter().map(|&key| key.to_owned()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
        let payload = json!({ "username": username, "project_name": project_name });
        events::append(
            &mut tx,
            &permit,
            event::SETUP_COMPLETED,
            Some(root),
            payload,
            now,
        )
        .await?;
    } else {
        let seq = events::append(
            &mut tx,
            &permit,
            event::ADMIN_RECOVERED,
            None,
            json!({ "username": username }),
            now,
        )
        .await?;
        let admins = accounts::active_platform_admins(&mut tx).await?;
        events::notify(&mut tx, &admins, seq).await?;
    }

    sqlx::query("UPDATE setup_code SET used_at = $2 WHERE id = $1")
        .bind(code.get::<Uuid, _>("id"))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let token = accounts::open_session(&mut tx, account, Stage::Enroll, ENROLL_TTL, &meta).await?;
    tx.commit().await?;
    Ok(with_session_cookie(
        &state,
        Some((&token, ENROLL_TTL)),
        json!({ "stage": Stage::Enroll.as_str() }),
    ))
}
