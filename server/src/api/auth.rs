//! Signing in: password, then the second factor; confirming identity again
//! before a sensitive action; signing out.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::accounts::{self, ENROLL_TTL, SECOND_FACTOR_TTL};
use crate::api::passkeys::{self, AnswerBody};
use crate::authz::{Permit, Stage};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, MaybeMe, Me, Meta, REAUTH_WINDOW, with_session_cookie};
use crate::state::AppState;
use crate::{events, settings};

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "the username or password is wrong",
    )
}

fn invalid_code() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_code",
        "the code is wrong or was used already",
    )
}

fn invalid_passkey() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_passkey",
        "the passkey was not accepted",
    )
}

/// Where the caller is in signing in. Public, so the console can ask before
/// it knows anything.
pub async fn state(
    State(state): State<AppState>,
    MaybeMe(me): MaybeMe,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let Some(me) = me else {
        return Ok(axum::Json(json!({ "stage": "none" })));
    };
    let row = sqlx::query("SELECT display_name, locale, timezone FROM account WHERE id = $1")
        .bind(me.account)
        .fetch_one(&state.pool)
        .await?;
    let mut conn = state.pool.acquire().await?;
    let methods = passkeys::methods(&mut conn, &state, me.account).await?;
    let reauth_until = me
        .reauth_at
        .map(|at| at + REAUTH_WINDOW)
        .filter(|until| *until > meta.now);
    Ok(axum::Json(json!({
        "stage": me.stage.as_str(),
        "account": {
            "id": me.account,
            "username": me.username,
            "display_name": row.get::<String, _>("display_name"),
            "locale": row.get::<String, _>("locale"),
            "timezone": row.get::<String, _>("timezone"),
            "platform_admin": me.platform_admin,
        },
        "reauth_valid_seconds": reauth_until.map(|until| (until - meta.now).whole_seconds()),
        "via_token": me.token.is_some(),
        "methods": methods,
        "passkeys_available": state.webauthn.is_some(),
    })))
}

#[derive(Deserialize)]
pub struct LoginBody {
    username: String,
    password: String,
}

pub async fn login(
    State(state): State<AppState>,
    Meta(meta): Meta,
    Body(body): Body<LoginBody>,
) -> ApiResult<Response> {
    let username = body.username.trim().to_ascii_lowercase();
    let mut tx = state.pool.begin().await?;
    let settings = settings::load(&mut tx).await?;
    accounts::check_lockout(&mut tx, &username, &settings, &meta).await?;

    let row = sqlx::query(
        "SELECT id, password_hash, status FROM account
         WHERE lower(username) = $1 AND status <> 'disabled' AND kind = 'person'",
    )
    .bind(&username)
    .fetch_optional(&mut *tx)
    .await?;
    let known = row.as_ref().and_then(|row| {
        Some((
            row.get::<Uuid, _>("id"),
            row.get::<Option<String>, _>("password_hash")?,
        ))
    });
    let verified = match &known {
        Some((_, hash)) => state.passwords.verify(&body.password, hash),
        None => {
            // Spend the time a real check would, so that the answer does
            // not say whether the account exists.
            let _ = state.passwords.hash(&body.password);
            false
        }
    };
    let Some((account, _)) = known.filter(|_| verified) else {
        accounts::record_attempt(&mut tx, &username, false, &meta).await?;
        let permit = Permit::signing_in(None, meta.request_id, meta.ip.clone());
        let payload = json!({ "username": username, "step": "password" });
        events::append(
            &mut tx,
            &permit,
            event::AUTH_LOGIN_FAILED,
            None,
            payload,
            meta.now,
        )
        .await?;
        tx.commit().await?;
        return Err(invalid_credentials());
    };

    let status: String = row
        .as_ref()
        .map(|row| row.get("status"))
        .unwrap_or_default();
    let (stage, ttl) = if status == "enrolling" {
        (Stage::Enroll, ENROLL_TTL)
    } else {
        (Stage::SecondFactor, SECOND_FACTOR_TTL)
    };
    let token = accounts::open_session(&mut tx, account, stage, ttl, &meta).await?;
    let methods = passkeys::methods(&mut tx, &state, account).await?;
    tx.commit().await?;
    Ok(with_session_cookie(
        &state,
        Some((&token, ttl)),
        json!({
            "stage": stage.as_str(),
            "methods": methods,
            "passkeys_available": state.webauthn.is_some(),
        }),
    ))
}

#[derive(Deserialize)]
pub struct CodeBody {
    code: String,
}

/// What is presented as the second factor.
enum Factor {
    Totp(String),
    Recovery(String),
    Passkey(Box<webauthn_rs::prelude::PublicKeyCredential>),
}

impl Factor {
    fn name(&self) -> &'static str {
        match self {
            Factor::Totp(_) => "totp",
            Factor::Recovery(_) => "recovery_code",
            Factor::Passkey(_) => "passkey",
        }
    }
}

/// The second step, with a code from the authenticator app.
pub async fn login_totp(
    state: State<AppState>,
    me: Me,
    meta: Meta,
    Body(body): Body<CodeBody>,
) -> ApiResult<Response> {
    second_factor(state, me, meta, Factor::Totp(body.code)).await
}

/// The second step, with a recovery code.
pub async fn login_recovery(
    state: State<AppState>,
    me: Me,
    meta: Meta,
    Body(body): Body<CodeBody>,
) -> ApiResult<Response> {
    second_factor(state, me, meta, Factor::Recovery(body.code)).await
}

/// The second step, with a passkey's answer to the challenge.
pub async fn login_passkey(
    state: State<AppState>,
    me: Me,
    meta: Meta,
    Body(body): Body<AnswerBody>,
) -> ApiResult<Response> {
    second_factor(state, me, meta, Factor::Passkey(Box::new(body.credential))).await
}

async fn second_factor(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    factor: Factor,
) -> ApiResult<Response> {
    let session = me.session.ok_or_else(ApiError::unauthorized)?;
    let permit = me.permit_self();
    let mut tx = state.pool.begin().await?;
    let settings = settings::load(&mut tx).await?;
    accounts::check_lockout(&mut tx, &me.username, &settings, &meta).await?;

    let method = factor.name();
    let accepted = match &factor {
        Factor::Totp(code) => {
            accounts::verify_totp(&mut tx, &state, me.account, code, meta.now).await?
        }
        Factor::Recovery(code) => {
            accounts::use_recovery_code(&mut tx, me.account, code, meta.now).await?
        }
        Factor::Passkey(credential) => {
            let account = me.account;
            passkeys::verify(
                &mut tx, &state, session, account, "sign_in", credential, meta.now,
            )
            .await?
        }
    };
    if !accepted {
        accounts::record_attempt(&mut tx, &me.username, false, &meta).await?;
        let payload = json!({ "username": me.username, "step": method });
        events::append(
            &mut tx,
            &permit,
            event::AUTH_LOGIN_FAILED,
            None,
            payload,
            meta.now,
        )
        .await?;
        tx.commit().await?;
        return Err(match factor {
            Factor::Passkey(_) => invalid_passkey(),
            _ => invalid_code(),
        });
    }

    accounts::record_attempt(&mut tx, &me.username, true, &meta).await?;
    let (token, ttl) = accounts::complete_session(&mut tx, session, &settings, meta.now).await?;
    sqlx::query("UPDATE account SET last_login_at = $2 WHERE id = $1")
        .bind(me.account)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    if matches!(factor, Factor::Recovery(_)) {
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM recovery_code WHERE account_id = $1 AND used_at IS NULL",
        )
        .bind(me.account)
        .fetch_one(&mut *tx)
        .await?;
        let seq = events::append(
            &mut tx,
            &permit,
            event::AUTH_RECOVERY_CODE_USED,
            None,
            json!({ "left": left }),
            meta.now,
        )
        .await?;
        events::notify(&mut tx, &[me.account], seq).await?;
    }
    events::append(
        &mut tx,
        &permit,
        event::AUTH_LOGIN,
        None,
        json!({ "method": method }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(with_session_cookie(
        &state,
        Some((&token, ttl)),
        json!({ "stage": Stage::Full.as_str() }),
    ))
}

#[derive(Deserialize)]
pub struct ReauthBody {
    password: String,
    code: String,
}

/// What confirms identity again.
enum Proof {
    PasswordAndCode(ReauthBody),
    Passkey(Box<webauthn_rs::prelude::PublicKeyCredential>),
}

/// Confirms identity again — password and a fresh code — for the next few
/// minutes of sensitive actions.
pub async fn reauth(
    state: State<AppState>,
    me: Me,
    meta: Meta,
    Body(body): Body<ReauthBody>,
) -> ApiResult<axum::Json<Value>> {
    confirm(state, me, meta, Proof::PasswordAndCode(body)).await
}

/// Confirms identity again with a passkey, which checks its holder itself.
pub async fn reauth_passkey(
    state: State<AppState>,
    me: Me,
    meta: Meta,
    Body(body): Body<AnswerBody>,
) -> ApiResult<axum::Json<Value>> {
    confirm(state, me, meta, Proof::Passkey(Box::new(body.credential))).await
}

async fn confirm(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    proof: Proof,
) -> ApiResult<axum::Json<Value>> {
    let session = me.session.ok_or_else(|| {
        ApiError::forbidden("not_with_a_token", "sign in to the console for this")
    })?;
    let permit = me.permit_self();
    let mut tx = state.pool.begin().await?;
    let settings = settings::load(&mut tx).await?;
    accounts::check_lockout(&mut tx, &me.username, &settings, &meta).await?;

    let confirmed = match &proof {
        Proof::PasswordAndCode(body) => {
            let hash: Option<String> =
                sqlx::query_scalar("SELECT password_hash FROM account WHERE id = $1")
                    .bind(me.account)
                    .fetch_one(&mut *tx)
                    .await?;
            hash.is_some_and(|hash| state.passwords.verify(&body.password, &hash))
                && accounts::verify_totp(&mut tx, &state, me.account, &body.code, meta.now).await?
        }
        Proof::Passkey(credential) => {
            let account = me.account;
            passkeys::verify(
                &mut tx, &state, session, account, "confirm", credential, meta.now,
            )
            .await?
        }
    };
    if !confirmed {
        accounts::record_attempt(&mut tx, &me.username, false, &meta).await?;
        let payload = json!({ "username": me.username, "step": "reauth" });
        events::append(
            &mut tx,
            &permit,
            event::AUTH_LOGIN_FAILED,
            None,
            payload,
            meta.now,
        )
        .await?;
        tx.commit().await?;
        return Err(match proof {
            Proof::Passkey(_) => invalid_passkey(),
            Proof::PasswordAndCode(_) => invalid_credentials(),
        });
    }
    sqlx::query("UPDATE login_session SET reauth_at = $2 WHERE id = $1")
        .bind(session)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let method = match proof {
        Proof::Passkey(_) => "passkey",
        Proof::PasswordAndCode(_) => "totp",
    };
    events::append(
        &mut tx,
        &permit,
        event::AUTH_REAUTH,
        None,
        json!({ "method": method }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(
        json!({ "reauth_valid_seconds": REAUTH_WINDOW.whole_seconds() }),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<Response> {
    if let Some(session) = me.session {
        let mut tx = state.pool.begin().await?;
        sqlx::query("UPDATE login_session SET revoked_at = $2 WHERE id = $1")
            .bind(session)
            .bind(meta.now)
            .execute(&mut *tx)
            .await?;
        if me.stage == Stage::Full {
            events::append(
                &mut tx,
                &me.permit_self(),
                event::AUTH_LOGOUT,
                None,
                json!({}),
                meta.now,
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(with_session_cookie(
        &state,
        None,
        json!({ "stage": "none" }),
    ))
}
