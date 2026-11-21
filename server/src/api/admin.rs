//! The platform's administration: accounts, invitations, sign-in sessions,
//! settings, the platform's own events. Platform administrators only — and
//! being one gives no permission on the tree.

use axum::extract::{Path, State};
use axum::response::Response;
use pilottree_core::authz::{AccountId, Refusal};
use pilottree_core::builtin::{event, role};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::me::{opt_rfc3339, sessions_of};
use crate::accounts::{self, ENROLL_TTL};
use crate::authz::{self, Permit, Principal, Stage};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params, db_conflict, with_session_cookie};
use crate::state::AppState;
use crate::{crypto, events, settings};

// ───────────────────────── accounts ─────────────────────────

pub async fn accounts(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT a.id, a.username, a.display_name, a.email, a.status, a.kind, a.linux_username, a.created_at, a.last_login_at,
                COALESCE((SELECT secret_enc IS NOT NULL FROM credential_totp WHERE account_id = a.id), false) AS has_totp,
                (SELECT count(*) FROM credential_passkey WHERE account_id = a.id) AS passkeys,
                (SELECT count(*) FROM login_session s WHERE s.account_id = a.id AND s.stage = 'full'
                    AND s.revoked_at IS NULL AND s.expires_at > $1) AS sessions,
                ARRAY(SELECT r.key FROM role_member m JOIN role r ON r.id = m.role_id WHERE m.account_id = a.id
                      ORDER BY r.key) AS roles
         FROM account a ORDER BY lower(a.username)",
    )
    .bind(state.now())
    .fetch_all(&state.pool)
    .await?;
    let accounts: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "username": row.get::<String, _>("username"),
                "display_name": row.get::<String, _>("display_name"),
                "email": row.get::<Option<String>, _>("email"),
                "status": row.get::<String, _>("status"),
                // `person`, or `service`: an identity nobody signs in as.
                "kind": row.get::<String, _>("kind"),
                "linux_username": row.get::<Option<String>, _>("linux_username"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
                "last_login_at": opt_rfc3339(row.get("last_login_at")),
                "has_totp": row.get::<bool, _>("has_totp"),
                "passkeys": row.get::<i64, _>("passkeys"),
                "sessions": row.get::<i64, _>("sessions"),
                "roles": row.get::<Vec<String>, _>("roles"),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "accounts": accounts })))
}

/// What removing an account's ability to act (disabling, deleting,
/// resetting its credentials) must not break: the project keeps an owner.
async fn check_removal(
    tx: &mut PgConnection,
    me: &Principal,
    target: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Option<pilottree_core::authz::Snapshot>> {
    if target == me.account {
        return Err(ApiError::conflict(
            "not_yourself",
            "ask another administrator to do this to your account",
        ));
    }
    // The caller is an active platform administrator and not the target, so
    // the platform keeps one whatever happens to the target.
    authz::lock(tx).await?;
    let snapshot = match authz::load(tx).await {
        Ok(snapshot) => snapshot,
        // Nothing to protect before the tree exists.
        Err(error) if error.code == "not_initialized" => return Ok(None),
        Err(error) => return Err(error),
    };
    if snapshot.root_manager_gap(now).is_none() {
        snapshot.check_account_removal(AccountId(target), now)?;
    }
    Ok(Some(snapshot))
}

/// A service identity has nothing to sign in with, and is never given
/// anything to: what is for a person's account is refused for one.
async fn a_persons(tx: &mut PgConnection, account: Uuid) -> ApiResult<()> {
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM account WHERE id = $1")
        .bind(account)
        .fetch_optional(tx)
        .await?;
    if kind.as_deref() == Some("service") {
        return Err(ApiError::conflict(
            "service_identity",
            "this is a service identity: nobody signs in as it",
        ));
    }
    Ok(())
}

async fn username_of(tx: &mut PgConnection, account: Uuid) -> ApiResult<(String, String)> {
    let row = sqlx::query("SELECT username, status FROM account WHERE id = $1 FOR UPDATE")
        .bind(account)
        .fetch_optional(tx)
        .await?
        .ok_or_else(|| ApiError::not_found("the account"))?;
    Ok((row.get("username"), row.get("status")))
}

pub async fn disable(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let (username, status) = username_of(&mut tx, target).await?;
    if status == "disabled" {
        return Err(ApiError::conflict(
            "already_disabled",
            "the account is disabled already",
        ));
    }
    let before = check_removal(&mut tx, &me, target, meta.now).await?;
    sqlx::query("UPDATE account SET status = 'disabled', disabled_at = $2 WHERE id = $1")
        .bind(target)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let ended = accounts::revoke_sessions(&mut tx, target, None, meta.now).await?;
    // What runs for the account on any machine stops with it, and its
    // browser goes with everything it was signed in to.
    let machines = crate::sessions::stop_all_of(&mut tx, &permit, target, meta.now).await?;
    let browsers = crate::browser::remove_all_of(&mut tx, &permit, target, meta.now).await?;
    let linux_user: Option<String> =
        sqlx::query_scalar("SELECT linux_username FROM account WHERE id = $1")
            .bind(target)
            .fetch_one(&mut *tx)
            .await?;
    let payload = json!({ "account": target, "username": username, "sessions_ended": ended });
    events::append(
        &mut tx,
        &permit,
        event::ACCOUNT_DISABLED,
        None,
        payload,
        meta.now,
    )
    .await?;
    if let Some(before) = before {
        authz::ensure_owner_remains(&mut tx, &before, meta.now).await?;
    }
    tx.commit().await?;
    for machine in browsers {
        crate::browser::push(&state, machine).await;
    }
    for machine in machines {
        crate::sessions::push(&state, machine).await;
        // And nothing more starts as its Linux user until it is enabled.
        if let Some(user) = &linux_user {
            let lock = pilottree_proto::message::Down::UserLock { user: user.clone() };
            state.agents.send(machine, lock);
        }
    }
    Ok(axum::Json(json!({ "sessions_ended": ended })))
}

pub async fn enable(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let (username, status) = username_of(&mut tx, target).await?;
    if status != "disabled" {
        return Err(ApiError::conflict(
            "not_disabled",
            "the account is not disabled",
        ));
    }
    // Without a second factor the account goes back to setting one up.
    let status: String = sqlx::query_scalar(
        "UPDATE account a SET disabled_at = NULL, status = CASE WHEN a.password_hash IS NOT NULL AND (EXISTS
             (SELECT 1 FROM credential_totp t WHERE t.account_id = a.id AND t.secret_enc IS NOT NULL)
             -- A passkey is a second factor too: an account that has only
             -- that must not be handed back to whoever knows its password.
             OR EXISTS (SELECT 1 FROM credential_passkey k WHERE k.account_id = a.id))
             THEN 'active' ELSE 'enrolling' END
         WHERE a.id = $1 RETURNING status",
    )
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    let payload = json!({ "account": target, "username": username });
    events::append(
        &mut tx,
        &permit,
        event::ACCOUNT_ENABLED,
        None,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "status": status })))
}

pub async fn delete(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let (username, _) = username_of(&mut tx, target).await?;
    let before = check_removal(&mut tx, &me, target, meta.now).await?;
    // Sessions hold a person's work on machines: someone must decide what
    // becomes of it before the account that owns it is gone.
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM session WHERE owner_id = $1")
        .bind(target)
        .fetch_one(&mut *tx)
        .await?;
    if sessions > 0 {
        return Err(ApiError::conflict(
            "has_sessions",
            format!(
                "the account still has {sessions} sessions on machines: archive and remove them first, or disable the account instead"
            ),
        ));
    }
    // The grants made to the account and to its AI go with it. What it did
    // stays in the event log, under an identifier that no longer resolves.
    let grants = sqlx::query(
        "UPDATE node_grant SET revoked_at = $2, revoked_by = $3
         WHERE subject_type IN ('account', 'ai_of') AND subject_id = $1 AND revoked_at IS NULL",
    )
    .bind(target)
    .bind(meta.now)
    .bind(me.account)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Its browser goes with everything it was signed in to.
    let browsers = crate::browser::remove_all_of(&mut tx, &permit, target, meta.now).await?;
    sqlx::query("DELETE FROM account WHERE id = $1")
        .bind(target)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "account": target, "username": username, "grants_revoked": grants });
    events::append(
        &mut tx,
        &permit,
        event::ACCOUNT_DELETED,
        None,
        payload,
        meta.now,
    )
    .await?;
    if let Some(before) = before {
        authz::ensure_owner_remains(&mut tx, &before, meta.now).await?;
    }
    tx.commit().await?;
    for machine in browsers {
        crate::browser::push(&state, machine).await;
    }
    Ok(axum::Json(json!({ "grants_revoked": grants })))
}

/// Takes away an account's password and second factor and hands back a
/// one-time link with which its owner sets new ones.
pub async fn reset_credentials(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    a_persons(&mut tx, target).await?;
    let (username, status) = username_of(&mut tx, target).await?;
    if status == "disabled" {
        return Err(ApiError::conflict(
            "account_disabled",
            "enable the account first",
        ));
    }
    let before = check_removal(&mut tx, &me, target, meta.now).await?;
    let settings = settings::load(&mut tx).await?;
    sqlx::query("UPDATE account SET password_hash = NULL, status = 'enrolling' WHERE id = $1")
        .bind(target)
        .execute(&mut *tx)
        .await?;
    for delete in [
        "DELETE FROM credential_totp WHERE account_id = $1",
        "DELETE FROM credential_passkey WHERE account_id = $1",
        "DELETE FROM recovery_code WHERE account_id = $1",
    ] {
        sqlx::query(delete).bind(target).execute(&mut *tx).await?;
    }
    // Its API tokens are ways in as well: whoever is being shut out by
    // this may hold one.
    sqlx::query(
        "UPDATE api_token SET revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(target)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    let ended = accounts::revoke_sessions(&mut tx, target, None, meta.now).await?;
    sqlx::query("UPDATE invite SET revoked_at = $2 WHERE account_id = $1 AND used_at IS NULL AND revoked_at IS NULL")
        .bind(target)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let token = crypto::random_token();
    let expires_at = meta.now + Duration::hours(settings.invite_hours);
    sqlx::query("INSERT INTO invite (token_hash, account_id, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(crypto::sha256(token.as_bytes()))
        .bind(target)
        .bind(me.account)
        .bind(meta.now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "account": target, "username": username, "sessions_ended": ended });
    let seq = events::append(
        &mut tx,
        &permit,
        event::ACCOUNT_CREDENTIALS_RESET,
        None,
        payload,
        meta.now,
    )
    .await?;
    // The owner of the account is told, in case it was not their idea.
    events::notify(&mut tx, &[target], seq).await?;
    if let Some(before) = before {
        authz::ensure_owner_remains(&mut tx, &before, meta.now).await?;
    }
    tx.commit().await?;
    Ok(axum::Json(json!({
        "token": token,
        "url": format!("{}/invite/{token}", state.config.public_origin),
        "expires_at": opt_rfc3339(Some(expires_at)),
    })))
}

// ───────────────────────── invitations ─────────────────────────

#[derive(Deserialize)]
pub struct InviteBody {
    display_name: Option<String>,
    email: Option<String>,
    /// Roles the new account joins. A project role needs the inviter to be
    /// the project owner as well.
    #[serde(default)]
    roles: Vec<Uuid>,
}

pub async fn create_invite(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<InviteBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let settings = settings::load(&mut tx).await?;
    let scopes: Vec<String> = sqlx::query_scalar("SELECT scope FROM role WHERE id = ANY($1)")
        .bind(&body.roles)
        .fetch_all(&mut *tx)
        .await?;
    if scopes.len() != body.roles.len() {
        return Err(ApiError::not_found("one of the roles"));
    }
    if scopes.iter().any(|scope| scope == "project") {
        // Being a platform administrator is not being the project's owner.
        let snapshot = authz::load(&mut tx).await?;
        if !snapshot.is_root_manager(AccountId(me.account), meta.now)? {
            return Err(Refusal::NotRootManager.into());
        }
    }
    let token = crypto::random_token();
    let expires_at = meta.now + Duration::hours(settings.invite_hours);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO invite (token_hash, display_name, email, roles, created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(crypto::sha256(token.as_bytes()))
    .bind(body.display_name.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(body.email.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(&body.roles)
    .bind(me.account)
    .bind(meta.now)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;
    let payload = json!({ "invite": id, "display_name": body.display_name, "roles": body.roles });
    events::append(
        &mut tx,
        &permit,
        event::ACCOUNT_INVITED,
        None,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({
        "id": id,
        "token": token,
        "url": format!("{}/invite/{token}", state.config.public_origin),
        "expires_at": opt_rfc3339(Some(expires_at)),
    })))
}

pub async fn invites(
    State(state): State<AppState>,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT i.id, i.display_name, i.email, i.roles, i.created_at, i.expires_at, i.account_id,
                a.username AS for_username, c.username AS created_by
         FROM invite i LEFT JOIN account a ON a.id = i.account_id LEFT JOIN account c ON c.id = i.created_by
         WHERE i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > $1 ORDER BY i.created_at DESC",
    )
    .bind(meta.now)
    .fetch_all(&state.pool)
    .await?;
    let invites: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "kind": if row.get::<Option<Uuid>, _>("account_id").is_some() { "reset" } else { "new" },
                "display_name": row.get::<Option<String>, _>("display_name"),
                "email": row.get::<Option<String>, _>("email"),
                "for_username": row.get::<Option<String>, _>("for_username"),
                "roles": row.get::<Vec<Uuid>, _>("roles"),
                "created_by": row.get::<Option<String>, _>("created_by"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
                "expires_at": opt_rfc3339(Some(row.get("expires_at"))),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "invites": invites })))
}

pub async fn revoke_invite(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(invite): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let revoked = sqlx::query("UPDATE invite SET revoked_at = $2 WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL")
        .bind(invite)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    if revoked.rows_affected() == 0 {
        return Err(ApiError::not_found("the invitation"));
    }
    events::append(
        &mut tx,
        &permit,
        event::ACCOUNT_INVITE_REVOKED,
        None,
        json!({ "invite": invite }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

async fn live_invite(
    conn: &mut PgConnection,
    token: &str,
    now: OffsetDateTime,
    lock: bool,
) -> ApiResult<sqlx::postgres::PgRow> {
    macro_rules! select {
        ($tail:literal) => {
            concat!(
                "SELECT i.id, i.account_id, i.display_name, i.roles, i.created_by, a.username
                 FROM invite i LEFT JOIN account a ON a.id = i.account_id
                 WHERE i.token_hash = $1 AND i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > $2",
                $tail
            )
        };
    }
    sqlx::query(if lock {
        select!(" FOR UPDATE OF i")
    } else {
        select!("")
    })
    .bind(crypto::sha256(token.as_bytes()))
    .bind(now)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the invitation"))
}

/// What an invitation link is for. Public: the link is the credential.
pub async fn invite_info(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let mut conn = state.pool.acquire().await?;
    let row = live_invite(&mut conn, &token, state.now(), false).await?;
    Ok(axum::Json(json!({
        "kind": if row.get::<Option<Uuid>, _>("account_id").is_some() { "reset" } else { "new" },
        "display_name": row.get::<Option<String>, _>("display_name"),
        "username": row.get::<Option<String>, _>("username"),
    })))
}

#[derive(Deserialize)]
pub struct AcceptBody {
    token: String,
    /// Needed for a new account; ignored when setting credentials again.
    username: Option<String>,
    display_name: Option<String>,
    password: String,
}

/// Uses an invitation: creates the account (or sets its credentials again)
/// and opens a session that can only set up the second factor.
pub async fn accept_invite(
    State(state): State<AppState>,
    Meta(meta): Meta,
    Body(body): Body<AcceptBody>,
) -> ApiResult<Response> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let invite = live_invite(&mut tx, &body.token, meta.now, true).await?;
    let settings = settings::load(&mut tx).await?;
    let hash = |password: &str, username: &str| -> ApiResult<String> {
        accounts::check_password(password, username, &settings)?;
        Ok(state.passwords.hash(password))
    };

    let (account, username, created) = match invite.get::<Option<Uuid>, _>("account_id") {
        Some(account) => {
            let username: String = invite.get("username");
            let password_hash = hash(&body.password, &username)?;
            sqlx::query(
                "UPDATE account SET password_hash = $2 WHERE id = $1 AND status = 'enrolling'",
            )
            .bind(account)
            .bind(password_hash)
            .execute(&mut *tx)
            .await?;
            (account, username, false)
        }
        None => {
            let username =
                accounts::normalize_username(body.username.as_deref().unwrap_or_default())?;
            let display_name = body
                .display_name
                .or_else(|| invite.get("display_name"))
                .unwrap_or_else(|| username.clone());
            let display_name = accounts::clean_display_name(&display_name)?;
            let password_hash = hash(&body.password, &username)?;
            let account: Uuid = sqlx::query_scalar(
                "INSERT INTO account (username, display_name, password_hash, status, created_at)
                 VALUES ($1, $2, $3, 'enrolling', $4) RETURNING id",
            )
            .bind(&username)
            .bind(display_name)
            .bind(password_hash)
            .bind(meta.now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| match db_conflict(error) {
                conflict if conflict.code == "already_exists" => {
                    ApiError::conflict("username_taken", "that username is taken")
                }
                other => other,
            })?;
            sqlx::query(
                "INSERT INTO role_member (role_id, account_id, added_by, added_at)
                 SELECT id, $1, $3, $4 FROM role WHERE id = ANY($2)",
            )
            .bind(account)
            .bind(invite.get::<Vec<Uuid>, _>("roles"))
            .bind(invite.get::<Option<Uuid>, _>("created_by"))
            .bind(meta.now)
            .execute(&mut *tx)
            .await?;
            (account, username, true)
        }
    };
    sqlx::query("UPDATE invite SET used_at = $2, account_id = $3 WHERE id = $1")
        .bind(invite.get::<Uuid, _>("id"))
        .bind(meta.now)
        .bind(account)
        .execute(&mut *tx)
        .await?;
    if created {
        let permit = Permit::signing_in(Some(account), meta.request_id, meta.ip.clone());
        let payload = json!({ "account": account, "username": username, "roles": invite.get::<Vec<Uuid>, _>("roles") });
        events::append(
            &mut tx,
            &permit,
            event::ACCOUNT_CREATED,
            None,
            payload,
            meta.now,
        )
        .await?;
    }
    let token = accounts::open_session(&mut tx, account, Stage::Enroll, ENROLL_TTL, &meta).await?;
    tx.commit().await?;
    Ok(with_session_cookie(
        &state,
        Some((&token, ENROLL_TTL)),
        json!({ "stage": Stage::Enroll.as_str() }),
    ))
}

// ───────────────────────── sign-in sessions ─────────────────────────

pub async fn account_sessions(
    State(state): State<AppState>,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    Ok(axum::Json(
        json!({ "sessions": sessions_of(&state, target, None, meta.now).await? }),
    ))
}

/// Signs an account out everywhere.
pub async fn revoke_account_sessions(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let except = (target == me.account).then_some(me.session).flatten();
    let ended = accounts::revoke_sessions(&mut tx, target, except, meta.now).await?;
    let payload = json!({ "account": target, "sessions_ended": ended });
    let seq = events::append(
        &mut tx,
        &permit,
        event::AUTH_SESSION_REVOKED,
        None,
        payload,
        meta.now,
    )
    .await?;
    events::notify(&mut tx, &[target], seq).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "sessions_ended": ended })))
}

/// Signs one device out.
pub async fn revoke_session(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(session): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let account: Option<Uuid> = sqlx::query_scalar(
        "UPDATE login_session SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING account_id",
    )
    .bind(session)
    .bind(meta.now)
    .fetch_optional(&mut *tx)
    .await?;
    let account = account.ok_or_else(|| ApiError::not_found("the session"))?;
    let payload = json!({ "account": account, "session": session });
    events::append(
        &mut tx,
        &permit,
        event::AUTH_SESSION_REVOKED,
        None,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── platform administrators ─────────────────────────

#[derive(Deserialize)]
pub struct AccountBody {
    account_id: Uuid,
}

pub async fn add_platform_admin(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<AccountBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    a_persons(&mut tx, body.account_id).await?;
    let (username, status) = username_of(&mut tx, body.account_id).await?;
    if status != "active" {
        return Err(ApiError::conflict(
            "account_not_active",
            "only an active account can administer the platform",
        ));
    }
    sqlx::query(
        "INSERT INTO role_member (role_id, account_id, added_by, added_at)
         SELECT id, $1, $2, $3 FROM role WHERE key = $4 ON CONFLICT DO NOTHING",
    )
    .bind(body.account_id)
    .bind(me.account)
    .bind(meta.now)
    .bind(role::PLATFORM_ADMIN)
    .execute(&mut *tx)
    .await?;
    let payload =
        json!({ "role": role::PLATFORM_ADMIN, "account": body.account_id, "username": username });
    let seq = events::append(
        &mut tx,
        &permit,
        event::ROLE_MEMBER_ADDED,
        None,
        payload,
        meta.now,
    )
    .await?;
    let admins = accounts::active_platform_admins(&mut tx).await?;
    events::notify(&mut tx, &admins, seq).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn remove_platform_admin(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(target): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let (username, _) = username_of(&mut tx, target).await?;
    if accounts::active_platform_admins(&mut tx).await? == [target] {
        return Err(ApiError::conflict(
            "last_platform_admin",
            "this is the last platform administrator",
        ));
    }
    let removed = sqlx::query(
        "DELETE FROM role_member WHERE account_id = $1 AND role_id = (SELECT id FROM role WHERE key = $2)",
    )
    .bind(target)
    .bind(role::PLATFORM_ADMIN)
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::not_found("the administrator"));
    }
    let payload = json!({ "role": role::PLATFORM_ADMIN, "account": target, "username": username });
    events::append(
        &mut tx,
        &permit,
        event::ROLE_MEMBER_REMOVED,
        None,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── settings ─────────────────────────

pub async fn get_settings(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let mut conn = state.pool.acquire().await?;
    Ok(axum::Json(
        json!({ "settings": settings::load(&mut conn).await? }),
    ))
}

pub async fn patch_settings(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(patch): Body<Map<String, Value>>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let (updated, changed) = settings::save(&mut tx, patch, me.account, meta.now).await?;
    if !changed.is_empty() {
        let payload = json!({ "keys": changed });
        events::append(
            &mut tx,
            &permit,
            event::SETTING_CHANGED,
            None,
            payload,
            meta.now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(axum::Json(
        json!({ "settings": updated, "changed": changed }),
    ))
}

// ───────────────────────── the platform's events and health ─────────────────────────

#[derive(Deserialize)]
pub struct EventQuery {
    before: Option<i64>,
    limit: Option<i64>,
    r#type: Option<String>,
    actor: Option<Uuid>,
}

/// Events that are not about a node: sign-ins, accounts, settings.
pub async fn platform_events(
    State(state): State<AppState>,
    Params(query): Params<EventQuery>,
) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT e.seq, e.id, e.at, e.type, e.actor_id, a.username AS actor, e.via, e.payload, e.ip
         FROM event e LEFT JOIN account a ON a.id = e.actor_id
         WHERE e.node_id IS NULL AND ($1::bigint IS NULL OR e.seq < $1) AND ($2::text IS NULL OR e.type = $2)
           AND ($3::uuid IS NULL OR e.actor_id = $3)
         ORDER BY e.seq DESC LIMIT $4",
    )
    .bind(query.before)
    .bind(query.r#type)
    .bind(query.actor)
    .bind(query.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&state.pool)
    .await?;
    let events: Vec<Value> = rows.iter().map(super::audit::event_json).collect();
    Ok(axum::Json(json!({ "events": events })))
}

pub async fn verify_events(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let mut conn = state.pool.acquire().await?;
    let report = events::verify(&mut conn).await?;
    Ok(axum::Json(
        json!({ "events": report.events, "broken_at": report.broken_at, "intact": report.broken_at.is_none() }),
    ))
}

pub async fn health(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let now = state.now();
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM account WHERE status = 'active') AS accounts,
                (SELECT count(*) FROM node) AS nodes,
                (SELECT count(*) FROM node_grant WHERE revoked_at IS NULL) AS grants,
                (SELECT COALESCE(max(seq), 0) FROM event) AS events,
                (SELECT count(*) FROM login_session WHERE stage = 'full' AND revoked_at IS NULL AND expires_at > $1) AS sessions,
                (SELECT epoch FROM authz_epoch) AS authz_epoch,
                pg_database_size(current_database()) AS database_bytes,
                current_setting('server_version') AS postgres",
    )
    .bind(now)
    .fetch_one(&state.pool)
    .await?;
    let owner_gap = match state.snapshot().await {
        Ok(snapshot) => snapshot.root_manager_gap(now).map(|at| at.unix_timestamp()),
        Err(_) => None,
    };
    Ok(axum::Json(json!({
        "version": crate::VERSION,
        "uptime_seconds": (now - state.started_at).whole_seconds(),
        "postgres": row.get::<String, _>("postgres"),
        "database_bytes": row.get::<i64, _>("database_bytes"),
        "accounts": row.get::<i64, _>("accounts"),
        "nodes": row.get::<i64, _>("nodes"),
        "grants": row.get::<i64, _>("grants"),
        "events": row.get::<i64, _>("events"),
        "sessions": row.get::<i64, _>("sessions"),
        "authz_epoch": row.get::<i64, _>("authz_epoch"),
        "project_owner_missing_from": owner_gap,
    })))
}
