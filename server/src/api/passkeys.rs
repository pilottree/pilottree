//! Passkeys (WebAuthn): a second factor that cannot be phished. A passkey
//! is registered and used with user verification required — the device asks
//! for its PIN or a fingerprint — so presenting one is two factors by itself.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn,
};

use crate::api::me::{complete_enrolment, may_change_second_factor, opt_rfc3339};
use crate::authz::Stage;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta};
use crate::state::AppState;

/// How long a browser has to answer a challenge.
const CEREMONY_TTL: Duration = Duration::minutes(5);

fn webauthn(state: &AppState) -> ApiResult<&Webauthn> {
    state.webauthn.as_ref().ok_or_else(|| {
        ApiError::conflict(
            "passkeys_unavailable",
            "passkeys need the console to be reached over HTTPS at a host name",
        )
    })
}

fn rejected(error: impl std::fmt::Display) -> ApiError {
    tracing::info!(%error, "a passkey answer was rejected");
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_passkey",
        "the passkey was not accepted",
    )
}

async fn save_ceremony(
    conn: &mut PgConnection,
    session: Uuid,
    purpose: &str,
    state: Value,
    now: OffsetDateTime,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO passkey_ceremony (session_id, purpose, state, expires_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (session_id, purpose) DO UPDATE SET state = EXCLUDED.state, expires_at = EXCLUDED.expires_at",
    )
    .bind(session)
    .bind(purpose)
    .bind(sqlx::types::Json(state))
    .bind(now + CEREMONY_TTL)
    .execute(conn)
    .await?;
    Ok(())
}

/// The challenge a browser is answering. Taken, not read: an answer is
/// checked against it once.
async fn take_ceremony<T: serde::de::DeserializeOwned>(
    conn: &mut PgConnection,
    session: Uuid,
    purpose: &str,
    now: OffsetDateTime,
) -> ApiResult<T> {
    let state: Option<sqlx::types::Json<Value>> = sqlx::query_scalar(
        "DELETE FROM passkey_ceremony WHERE session_id = $1 AND purpose = $2 AND expires_at > $3 RETURNING state",
    )
    .bind(session)
    .bind(purpose)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    let state = state.ok_or_else(|| {
        ApiError::conflict("nothing_pending", "start again: the challenge has expired")
    })?;
    serde_json::from_value(state.0).map_err(ApiError::internal)
}

/// The account's passkeys, with the row each is kept in.
pub async fn of_account(conn: &mut PgConnection, account: Uuid) -> ApiResult<Vec<(Uuid, Passkey)>> {
    let rows = sqlx::query(
        "SELECT id, credential FROM credential_passkey WHERE account_id = $1 ORDER BY created_at",
    )
    .bind(account)
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|row| {
            let credential: sqlx::types::Json<Value> = row.get("credential");
            let passkey = serde_json::from_value(credential.0).map_err(ApiError::internal)?;
            Ok((row.get("id"), passkey))
        })
        .collect()
}

// ───────────────────────── one's own passkeys ─────────────────────────

pub async fn list(State(state): State<AppState>, Me(me): Me) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT id, name, created_at, last_used_at FROM credential_passkey WHERE account_id = $1 ORDER BY created_at",
    )
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let passkeys: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "name": row.get::<String, _>("name"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
                "last_used_at": opt_rfc3339(row.get("last_used_at")),
            })
        })
        .collect();
    Ok(axum::Json(json!({
        "available": state.webauthn.is_some(),
        "passkeys": passkeys,
    })))
}

/// Starts adding a passkey: the challenge the browser hands to the device.
pub async fn register_begin(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    may_change_second_factor(&me, &meta)?;
    let session = me.session.ok_or_else(ApiError::unauthorized)?;
    let webauthn = webauthn(&state)?;
    let mut tx = state.pool.begin().await?;
    let display_name: String = sqlx::query_scalar("SELECT display_name FROM account WHERE id = $1")
        .bind(me.account)
        .fetch_one(&mut *tx)
        .await?;
    // A device that holds one of the account's passkeys already says so
    // instead of making a second.
    let existing = of_account(&mut tx, me.account)
        .await?
        .iter()
        .map(|(_, passkey)| passkey.cred_id().clone())
        .collect();
    let (options, registration) = webauthn
        .start_passkey_registration(me.account, &me.username, &display_name, Some(existing))
        .map_err(ApiError::internal)?;
    let pending = serde_json::to_value(&registration).map_err(ApiError::internal)?;
    save_ceremony(&mut tx, session, "register", pending, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "options": options })))
}

#[derive(Deserialize)]
pub struct RegisterBody {
    name: String,
    credential: RegisterPublicKeyCredential,
}

/// Finishes adding a passkey. For a new account this completes the sign-up,
/// as confirming an authenticator app does.
pub async fn register_finish(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<RegisterBody>,
) -> ApiResult<Response> {
    may_change_second_factor(&me, &meta)?;
    let session = me.session.ok_or_else(ApiError::unauthorized)?;
    let webauthn = webauthn(&state)?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a passkey's name is 1 to 120 characters",
        ));
    }
    let permit = me.permit_self();
    let mut tx = state.pool.begin().await?;
    let registration: PasskeyRegistration =
        take_ceremony(&mut tx, session, "register", meta.now).await?;
    let passkey = match webauthn.finish_passkey_registration(&body.credential, &registration) {
        Ok(passkey) => passkey,
        Err(error) => {
            // The challenge is spent either way.
            tx.commit().await?;
            return Err(rejected(error));
        }
    };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO credential_passkey (account_id, name, credential_id, credential, created_at)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(me.account)
    .bind(name)
    .bind(AsRef::<[u8]>::as_ref(passkey.cred_id()).to_vec())
    .bind(sqlx::types::Json(
        serde_json::to_value(&passkey).map_err(ApiError::internal)?,
    ))
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::http::db_conflict)?;
    events::append(
        &mut tx,
        &permit,
        event::AUTH_PASSKEY_ADDED,
        None,
        json!({ "passkey": id, "name": name }),
        meta.now,
    )
    .await?;
    complete_enrolment(tx, &state, &me, &meta, json!({ "id": id })).await
}

/// Removes a passkey — unless it is the only second factor left.
pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    let name: Option<String> = sqlx::query_scalar(
        "DELETE FROM credential_passkey WHERE id = $1 AND account_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(me.account)
    .fetch_optional(&mut *tx)
    .await?;
    let name = name.ok_or_else(|| ApiError::not_found("this passkey"))?;
    ensure_second_factor_remains(&mut tx, me.account).await?;
    events::append(
        &mut tx,
        &me.permit_self(),
        event::AUTH_PASSKEY_REMOVED,
        None,
        json!({ "passkey": id, "name": name }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Refuses a change that left an active account with a password only.
pub async fn ensure_second_factor_remains(conn: &mut PgConnection, account: Uuid) -> ApiResult<()> {
    let remains: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM credential_totp WHERE account_id = $1 AND secret_enc IS NOT NULL)
             OR EXISTS (SELECT 1 FROM credential_passkey WHERE account_id = $1)",
    )
    .bind(account)
    .fetch_one(conn)
    .await?;
    if remains {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "last_second_factor",
            "set up another second factor before removing this one",
        ))
    }
}

// ───────────────────────── signing in with one ─────────────────────────

/// The challenge for the account's passkeys: to finish signing in, or to
/// confirm identity before a sensitive action.
pub async fn challenge(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let session = me.session.ok_or_else(|| {
        ApiError::forbidden("not_with_a_token", "sign in to the console for this")
    })?;
    let purpose = match me.stage {
        Stage::SecondFactor => "sign_in",
        Stage::Full => "confirm",
        Stage::Enroll => {
            return Err(ApiError::forbidden(
                "wrong_stage",
                "this is not available at this point of signing in",
            ));
        }
    };
    let webauthn = webauthn(&state)?;
    let mut tx = state.pool.begin().await?;
    let passkeys: Vec<Passkey> = of_account(&mut tx, me.account)
        .await?
        .into_iter()
        .map(|(_, passkey)| passkey)
        .collect();
    if passkeys.is_empty() {
        return Err(ApiError::conflict(
            "no_passkey",
            "this account has no passkey",
        ));
    }
    let (options, authentication) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(ApiError::internal)?;
    let pending = serde_json::to_value(&authentication).map_err(ApiError::internal)?;
    save_ceremony(&mut tx, session, purpose, pending, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "options": options })))
}

/// Checks the device's answer to [`challenge`]. Right: the passkey's
/// counter and last use are brought up to date.
pub async fn verify(
    conn: &mut PgConnection,
    state: &AppState,
    session: Uuid,
    account: Uuid,
    purpose: &str,
    credential: &PublicKeyCredential,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    let webauthn = webauthn(state)?;
    let authentication: PasskeyAuthentication = take_ceremony(conn, session, purpose, now).await?;
    let result = match webauthn.finish_passkey_authentication(credential, &authentication) {
        Ok(result) => result,
        Err(error) => {
            tracing::info!(%error, "a passkey answer was rejected");
            return Ok(false);
        }
    };
    for (id, mut passkey) in of_account(conn, account).await? {
        if passkey.cred_id() != result.cred_id() {
            continue;
        }
        passkey.update_credential(&result);
        sqlx::query(
            "UPDATE credential_passkey SET credential = $2, last_used_at = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(sqlx::types::Json(
            serde_json::to_value(&passkey).map_err(ApiError::internal)?,
        ))
        .bind(now)
        .execute(&mut *conn)
        .await?;
        return Ok(true);
    }
    // Removed between the challenge and the answer.
    Ok(false)
}

/// Removes the authenticator app — only when a passkey remains.
pub async fn remove_totp(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    let removed = sqlx::query("DELETE FROM credential_totp WHERE account_id = $1")
        .bind(me.account)
        .execute(&mut *tx)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::not_found("an authenticator app"));
    }
    ensure_second_factor_remains(&mut tx, me.account).await?;
    events::append(
        &mut tx,
        &me.permit_self(),
        event::AUTH_TOTP_REMOVED,
        None,
        json!({}),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// The second factors an account can sign in with.
pub async fn methods(
    conn: &mut PgConnection,
    state: &AppState,
    account: Uuid,
) -> ApiResult<Vec<&'static str>> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM credential_totp WHERE account_id = $1 AND secret_enc IS NOT NULL) AS totp,
                EXISTS (SELECT 1 FROM credential_passkey WHERE account_id = $1) AS passkey,
                EXISTS (SELECT 1 FROM recovery_code WHERE account_id = $1 AND used_at IS NULL) AS recovery",
    )
    .bind(account)
    .fetch_one(conn)
    .await?;
    let mut methods = Vec::new();
    if row.get("passkey") && state.webauthn.is_some() {
        methods.push("passkey");
    }
    if row.get("totp") {
        methods.push("totp");
    }
    if row.get("recovery") {
        methods.push("recovery_code");
    }
    Ok(methods)
}

#[derive(Deserialize)]
pub struct AnswerBody {
    pub credential: PublicKeyCredential,
}
