//! One's own account: profile, second factor, password, sessions, API
//! tokens, notifications.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use pilottree_core::authz::NodeId;
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::accounts;
use crate::authz::{Principal, Stage};
use crate::crypto::{self, totp};
use crate::error::{ApiError, ApiResult};
use crate::http::{
    Body, Id, Me, Meta, REAUTH_WINDOW, RequestMeta, TOKEN_PREFIX, with_session_cookie,
};
use crate::state::AppState;
use crate::{events, settings};

pub fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn opt_rfc3339(at: Option<OffsetDateTime>) -> Option<String> {
    at.map(rfc3339)
}

pub async fn get(State(state): State<AppState>, Me(me): Me) -> ApiResult<axum::Json<Value>> {
    let row = sqlx::query(
        "SELECT a.username, a.display_name, a.email, a.locale, a.timezone, a.created_at, a.last_login_at,
                (SELECT secret_enc IS NOT NULL FROM credential_totp WHERE account_id = a.id) AS has_totp,
                (SELECT count(*) FROM recovery_code WHERE account_id = a.id AND used_at IS NULL) AS recovery_codes,
                (SELECT count(*) FROM credential_passkey WHERE account_id = a.id) AS passkeys,
                ARRAY(SELECT r.key FROM role_member m JOIN role r ON r.id = m.role_id WHERE m.account_id = a.id
                      ORDER BY r.key) AS roles
         FROM account a WHERE a.id = $1",
    )
    .bind(me.account)
    .fetch_one(&state.pool)
    .await?;
    Ok(axum::Json(json!({
        "id": me.account,
        "username": row.get::<String, _>("username"),
        "display_name": row.get::<String, _>("display_name"),
        "email": row.get::<Option<String>, _>("email"),
        "locale": row.get::<String, _>("locale"),
        "timezone": row.get::<String, _>("timezone"),
        "created_at": rfc3339(row.get("created_at")),
        "last_login_at": opt_rfc3339(row.get("last_login_at")),
        "has_totp": row.get::<Option<bool>, _>("has_totp").unwrap_or(false),
        "recovery_codes_left": row.get::<i64, _>("recovery_codes"),
        "passkeys": row.get::<i64, _>("passkeys"),
        "passkeys_available": state.webauthn.is_some(),
        "roles": row.get::<Vec<String>, _>("roles"),
        "platform_admin": me.platform_admin,
    })))
}

#[derive(Deserialize)]
pub struct ProfilePatch {
    display_name: Option<String>,
    email: Option<String>,
    locale: Option<String>,
    timezone: Option<String>,
}

pub async fn patch(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<ProfilePatch>,
) -> ApiResult<axum::Json<Value>> {
    let display_name = body
        .display_name
        .as_deref()
        .map(accounts::clean_display_name)
        .transpose()?;
    if body
        .locale
        .as_deref()
        .is_some_and(|locale| !matches!(locale, "en" | "zh-TW"))
    {
        return Err(ApiError::bad_request(
            "invalid_locale",
            "the locale is en or zh-TW",
        ));
    }
    if body
        .timezone
        .as_deref()
        .is_some_and(|zone| zone.is_empty() || zone.len() > 64)
    {
        return Err(ApiError::bad_request(
            "invalid_timezone",
            "the time zone is an IANA name such as Asia/Taipei",
        ));
    }
    let email = body.email.as_deref().map(str::trim);
    if email.is_some_and(|email| !email.is_empty() && (!email.contains('@') || email.len() > 254)) {
        return Err(ApiError::bad_request(
            "invalid_email",
            "that is not an e-mail address",
        ));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE account SET display_name = COALESCE($2, display_name), locale = COALESCE($3, locale),
             timezone = COALESCE($4, timezone),
             email = CASE WHEN $5::text IS NULL THEN email ELSE NULLIF($5, '') END
         WHERE id = $1",
    )
    .bind(me.account)
    .bind(display_name)
    .bind(body.locale)
    .bind(body.timezone)
    .bind(email)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &me.permit_self(),
        event::ACCOUNT_UPDATED,
        None,
        json!({ "account": me.account }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── the second factor ─────────────────────────

/// Setting up a second factor is for a new account, or for someone who has
/// just confirmed who they are.
pub fn may_change_second_factor(me: &Principal, meta: &RequestMeta) -> ApiResult<()> {
    match me.stage {
        Stage::Enroll => Ok(()),
        Stage::Full
            if me.token.is_none()
                && me
                    .reauth_at
                    .is_some_and(|at| meta.now - at <= REAUTH_WINDOW) =>
        {
            Ok(())
        }
        Stage::Full => Err(ApiError::forbidden(
            "reauth_required",
            "confirm your identity first",
        )),
        Stage::SecondFactor => Err(ApiError::forbidden(
            "wrong_stage",
            "finish signing in first",
        )),
    }
}

/// Starts (or restarts) setting up the authenticator app: a new secret,
/// kept aside until a code from it has been confirmed.
pub async fn totp_begin(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    may_change_second_factor(&me, &meta)?;
    let secret = totp::new_secret();
    sqlx::query(
        "INSERT INTO credential_totp (account_id, pending_secret_enc, created_at) VALUES ($1, $2, $3)
         ON CONFLICT (account_id) DO UPDATE SET pending_secret_enc = EXCLUDED.pending_secret_enc",
    )
    .bind(me.account)
    .bind(state.master_key.encrypt(&secret))
    .bind(meta.now)
    .execute(&state.pool)
    .await?;
    Ok(axum::Json(json!({
        "secret": totp::secret_text(&secret),
        "uri": totp::uri(pilottree_core::PRODUCT_NAME, &me.username, &secret),
    })))
}

#[derive(Deserialize)]
pub struct CodeBody {
    code: String,
}

/// Confirms the authenticator app with a first code. For a new account this
/// completes the sign-up.
pub async fn totp_confirm(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<CodeBody>,
) -> ApiResult<Response> {
    may_change_second_factor(&me, &meta)?;
    let permit = me.permit_self();
    let mut tx = state.pool.begin().await?;
    let pending: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT pending_secret_enc FROM credential_totp WHERE account_id = $1 FOR UPDATE",
    )
    .bind(me.account)
    .fetch_optional(&mut *tx)
    .await?
    .flatten();
    let pending =
        pending.ok_or_else(|| ApiError::conflict("nothing_pending", "start the setup first"))?;
    let secret = state.master_key.decrypt(&pending).ok_or_else(|| {
        ApiError::internal("a pending secret cannot be decrypted with this master key")
    })?;
    let step = totp::matching_step(&secret, &body.code, meta.now.unix_timestamp(), None)
        .ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::UNAUTHORIZED,
                "invalid_code",
                "the code is wrong; check the clock of the device",
            )
        })?;
    sqlx::query(
        "UPDATE credential_totp SET secret_enc = pending_secret_enc, pending_secret_enc = NULL, last_step = $2
         WHERE account_id = $1",
    )
    .bind(me.account)
    .bind(step)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::AUTH_TOTP_ENROLLED,
        None,
        json!({}),
        meta.now,
    )
    .await?;

    complete_enrolment(tx, &state, &me, &meta, json!({})).await
}

/// Ends a change to the second factor. For a new account the first one
/// completes the sign-up: the account becomes active, the session full, and
/// the recovery codes are shown — once. `body` is what the answer carries
/// besides.
pub async fn complete_enrolment(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    me: &Principal,
    meta: &RequestMeta,
    mut body: Value,
) -> ApiResult<Response> {
    if me.stage != Stage::Enroll {
        tx.commit().await?;
        body["ok"] = json!(true);
        return Ok(axum::Json(body).into_response());
    }
    let session = me.session.ok_or_else(ApiError::unauthorized)?;
    sqlx::query("UPDATE account SET status = 'active', last_login_at = $2 WHERE id = $1")
        .bind(me.account)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let codes = accounts::new_recovery_codes(&mut tx, me.account, meta.now).await?;
    let settings = settings::load(&mut tx).await?;
    let (token, ttl) = accounts::complete_session(&mut tx, session, &settings, meta.now).await?;
    accounts::record_attempt(&mut tx, &me.username, true, meta).await?;
    events::append(
        &mut tx,
        &me.permit_self(),
        event::AUTH_LOGIN,
        None,
        json!({ "method": "enrolment" }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    body["stage"] = json!(Stage::Full.as_str());
    body["recovery_codes"] = json!(codes);
    Ok(with_session_cookie(state, Some((&token, ttl)), body))
}

pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    let codes = accounts::new_recovery_codes(&mut tx, me.account, meta.now).await?;
    events::append(
        &mut tx,
        &me.permit_self(),
        event::AUTH_RECOVERY_CODES_REGENERATED,
        None,
        json!({}),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
pub struct PasswordBody {
    current: String,
    new: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<PasswordBody>,
) -> ApiResult<axum::Json<Value>> {
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "sign in to the console for this",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let settings = settings::load(&mut tx).await?;
    // Guessing the current password here counts as guessing it at the
    // door: someone holding a session that is not theirs gets no more
    // tries than anyone else.
    accounts::check_lockout(&mut tx, &me.username, &settings, &meta).await?;
    let hash: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM account WHERE id = $1")
            .bind(me.account)
            .fetch_one(&mut *tx)
            .await?;
    if !hash.is_some_and(|hash| state.passwords.verify(&body.current, &hash)) {
        accounts::record_attempt(&mut tx, &me.username, false, &meta).await?;
        tx.commit().await?;
        return Err(ApiError::forbidden(
            "wrong_password",
            "the current password is wrong",
        ));
    }
    accounts::check_password(&body.new, &me.username, &settings)?;
    sqlx::query("UPDATE account SET password_hash = $2 WHERE id = $1")
        .bind(me.account)
        .bind(state.passwords.hash(&body.new))
        .execute(&mut *tx)
        .await?;
    let ended = accounts::revoke_sessions(&mut tx, me.account, me.session, meta.now).await?;
    let payload = json!({ "other_sessions_ended": ended });
    events::append(
        &mut tx,
        &me.permit_self(),
        event::ACCOUNT_PASSWORD_CHANGED,
        None,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "other_sessions_ended": ended })))
}

// ───────────────────────── sessions ─────────────────────────

/// The sessions of an account that are still usable, newest first.
pub async fn sessions_of(
    state: &AppState,
    account: Uuid,
    current: Option<Uuid>,
    now: OffsetDateTime,
) -> ApiResult<Value> {
    let rows = sqlx::query(
        "SELECT id, created_at, last_seen_at, expires_at, ip, user_agent FROM login_session
         WHERE account_id = $1 AND stage = 'full' AND revoked_at IS NULL AND expires_at > $2
         ORDER BY last_seen_at DESC",
    )
    .bind(account)
    .bind(now)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            json!({
                "id": id,
                "created_at": rfc3339(row.get("created_at")),
                "last_seen_at": rfc3339(row.get("last_seen_at")),
                "expires_at": rfc3339(row.get("expires_at")),
                "ip": row.get::<Option<String>, _>("ip"),
                "user_agent": row.get::<Option<String>, _>("user_agent"),
                "current": Some(id) == current,
            })
        })
        .collect())
}

pub async fn sessions(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    Ok(axum::Json(
        json!({ "sessions": sessions_of(&state, me.account, me.session, meta.now).await? }),
    ))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(session): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    let ended = sqlx::query(
        "UPDATE login_session SET revoked_at = $3 WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
    )
    .bind(session)
    .bind(me.account)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    if ended.rows_affected() == 0 {
        return Err(ApiError::not_found("the session"));
    }
    let payload = json!({ "session": session, "account": me.account });
    events::append(
        &mut tx,
        &me.permit_self(),
        event::AUTH_SESSION_REVOKED,
        None,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── API tokens ─────────────────────────

pub async fn tokens(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT t.id, t.name, t.capabilities, t.node_id, n.name AS node_name, t.created_at, t.expires_at, t.last_used_at
         FROM api_token t LEFT JOIN node n ON n.id = t.node_id
         WHERE t.account_id = $1 AND t.revoked_at IS NULL ORDER BY t.created_at DESC",
    )
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let tokens: Vec<Value> = rows
        .iter()
        .map(|row| {
            let expires: Option<OffsetDateTime> = row.get("expires_at");
            json!({
                "id": row.get::<Uuid, _>("id"),
                "name": row.get::<String, _>("name"),
                "capabilities": row.get::<Option<Vec<String>>, _>("capabilities"),
                "node_id": row.get::<Option<Uuid>, _>("node_id"),
                "node_name": row.get::<Option<String>, _>("node_name"),
                "created_at": rfc3339(row.get("created_at")),
                "expires_at": opt_rfc3339(expires),
                "expired": expires.is_some_and(|at| at <= meta.now),
                "last_used_at": opt_rfc3339(row.get("last_used_at")),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "tokens": tokens })))
}

#[derive(Deserialize)]
pub struct TokenBody {
    pub(super) name: String,
    /// Leave out for any capability the account has.
    capabilities: Option<Vec<String>>,
    /// Leave out for the whole tree.
    node_id: Option<Uuid>,
    expires_in_days: Option<i64>,
}

pub async fn create_token(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<TokenBody>,
) -> ApiResult<axum::Json<Value>> {
    issue_token(&state, me.account, &me.permit_self(), &body, meta.now).await
}

/// Makes a token of an account: the caller's own, or — by a platform
/// administrator — a service identity's.
pub(super) async fn issue_token(
    state: &AppState,
    account: Uuid,
    permit: &crate::authz::Permit,
    body: &TokenBody,
    now: time::OffsetDateTime,
) -> ApiResult<axum::Json<Value>> {
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a token's name is 1 to 80 characters",
        ));
    }
    if body
        .expires_in_days
        .is_some_and(|days| !(1..=3650).contains(&days))
    {
        return Err(ApiError::bad_request(
            "invalid_expiry",
            "a token expires in 1 to 3650 days",
        ));
    }
    let snapshot = state.snapshot().await?;
    if let Some(capabilities) = &body.capabilities {
        let unknown = capabilities.iter().find(|key| {
            !snapshot
                .capabilities()
                .any(|def| def.key.as_str() == key.as_str())
        });
        if let Some(key) = unknown {
            return Err(ApiError::bad_request(
                "unknown_capability",
                format!("capability {key} is not registered"),
            ));
        }
    }
    if body
        .node_id
        .is_some_and(|node| !snapshot.contains_node(NodeId(node)))
    {
        return Err(ApiError::not_found("the node"));
    }

    let token = format!("{TOKEN_PREFIX}{}", crypto::random_token());
    let expires_at = body.expires_in_days.map(|days| now + Duration::days(days));
    let mut tx = state.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO api_token (account_id, name, token_hash, capabilities, node_id, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(account)
    .bind(name)
    .bind(crypto::sha256(token.as_bytes()))
    .bind(&body.capabilities)
    .bind(body.node_id)
    .bind(now)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;
    let payload = json!({ "token": id, "name": name, "capabilities": body.capabilities, "node": body.node_id,
                          "account": account });
    events::append(&mut tx, permit, event::TOKEN_CREATED, None, payload, now).await?;
    tx.commit().await?;
    // The token itself is shown now and never again.
    Ok(axum::Json(
        json!({ "id": id, "token": token, "expires_at": opt_rfc3339(expires_at) }),
    ))
}

pub async fn revoke_token(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(token): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    let revoked =
        sqlx::query("UPDATE api_token SET revoked_at = $3 WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL")
            .bind(token)
            .bind(me.account)
            .bind(meta.now)
            .execute(&mut *tx)
            .await?;
    if revoked.rows_affected() == 0 {
        return Err(ApiError::not_found("the token"));
    }
    events::append(
        &mut tx,
        &me.permit_self(),
        event::TOKEN_REVOKED,
        None,
        json!({ "token": token }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── notifications ─────────────────────────

pub async fn notifications(
    State(state): State<AppState>,
    Me(me): Me,
) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT n.id, n.created_at, n.read_at, e.seq, e.type, e.at, e.node_id, e.payload, a.username AS actor
         FROM notification n JOIN event e ON e.seq = n.event_seq LEFT JOIN account a ON a.id = e.actor_id
         WHERE n.account_id = $1 ORDER BY n.created_at DESC LIMIT 100",
    )
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let notifications: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "created_at": rfc3339(row.get("created_at")),
                "read": row.get::<Option<OffsetDateTime>, _>("read_at").is_some(),
                "event": {
                    "seq": row.get::<i64, _>("seq"),
                    "type": row.get::<String, _>("type"),
                    "at": rfc3339(row.get("at")),
                    "node_id": row.get::<Option<Uuid>, _>("node_id"),
                    "actor": row.get::<Option<String>, _>("actor"),
                    "payload": row.get::<sqlx::types::Json<Value>, _>("payload").0,
                },
            })
        })
        .collect();
    let unread = notifications.iter().filter(|n| n["read"] == false).count();
    Ok(axum::Json(
        json!({ "notifications": notifications, "unread": unread }),
    ))
}

pub async fn read_notifications(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    sqlx::query("UPDATE notification SET read_at = $2 WHERE account_id = $1 AND read_at IS NULL")
        .bind(me.account)
        .bind(meta.now)
        .execute(&state.pool)
        .await?;
    Ok(axum::Json(json!({ "ok": true })))
}
