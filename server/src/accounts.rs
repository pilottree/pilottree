//! What the sign-in, account and administration routes share: the rules for
//! names and passwords, sessions, lock-out, recovery codes.

use axum::http::StatusCode;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::Stage;
use crate::crypto::{self, totp};
use crate::error::{ApiError, ApiResult};
use crate::http::RequestMeta;
use crate::settings::Settings;
use crate::state::AppState;

/// How long the steps before a full sign-in may take.
pub const SECOND_FACTOR_TTL: Duration = Duration::minutes(10);
pub const ENROLL_TTL: Duration = Duration::minutes(30);
pub const SETUP_CODE_TTL: Duration = Duration::minutes(30);
pub const RECOVERY_CODES: usize = 10;

/// Lower case, 2 to 32 of `a-z 0-9 . _ -`, starting with a letter or digit.
pub fn normalize_username(username: &str) -> ApiResult<String> {
    let username = username.trim().to_ascii_lowercase();
    let valid = (2..=32).contains(&username.len())
        && username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && username.starts_with(|c: char| c.is_ascii_alphanumeric());
    if valid {
        Ok(username)
    } else {
        Err(ApiError::bad_request(
            "invalid_username",
            "a username is 2 to 32 of a-z, 0-9, dot, underscore and dash, starting with a letter or digit",
        ))
    }
}

pub fn clean_display_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "invalid_display_name",
            "a display name is 1 to 80 characters",
        ));
    }
    Ok(name.to_owned())
}

/// Passwords long enough to pass the length rule that are still among the
/// first anyone would try.
const COMMON_PASSWORDS: &[&str] = &[
    "password1234",
    "passwordpassword",
    "password12345",
    "123456789012",
    "1234567890123",
    "qwertyuiop12",
    "qwertyuiopas",
    "qwerty123456",
    "iloveyou1234",
    "administrator",
    "adminadmin12",
    "letmein123456",
    "changeme1234",
    "welcome12345",
    "abcdefghijkl",
    "1q2w3e4r5t6y",
    "correcthorsebatterystaple",
];

/// Passwords found in breaches and on lists of the most used: see
/// `server/assets/README.md` for where the list comes from.
static BREACHED: &str = include_str!("../assets/common-passwords.txt");

/// Whether a password, in lower case, is on the list. The file is sorted
/// byte-wise, one entry a line.
fn is_breached(lower: &str) -> bool {
    static INDEX: std::sync::LazyLock<Vec<&'static str>> =
        std::sync::LazyLock::new(|| BREACHED.lines().collect());
    INDEX.binary_search(&lower).is_ok()
}

pub fn check_password(password: &str, username: &str, settings: &Settings) -> ApiResult<()> {
    let weak = |message: &str| Err(ApiError::bad_request("weak_password", message));
    let length = password.chars().count();
    if i64::try_from(length).unwrap_or(i64::MAX) < settings.password_min_length {
        return weak(&format!(
            "a password has at least {} characters",
            settings.password_min_length
        ));
    }
    if length > 256 {
        return weak("a password has at most 256 characters");
    }
    let lower = password.to_lowercase();
    let distinct: std::collections::BTreeSet<char> = lower.chars().collect();
    if distinct.len() < 5 {
        return weak("a password needs more than a few different characters");
    }
    if COMMON_PASSWORDS.contains(&lower.as_str()) {
        return weak("this password is among the first anyone would try");
    }
    if is_breached(&lower) {
        return weak("this password is on lists of passwords found in breaches");
    }
    if username.len() >= 4 && lower.contains(username) {
        return weak("a password does not contain the username");
    }
    Ok(())
}

// ───────────────────────── sessions ─────────────────────────

/// Opens a session and returns the token for the cookie.
pub async fn open_session(
    conn: &mut PgConnection,
    account: Uuid,
    stage: Stage,
    ttl: Duration,
    meta: &RequestMeta,
) -> ApiResult<String> {
    let token = crypto::random_token();
    sqlx::query(
        "INSERT INTO login_session (account_id, token_hash, stage, created_at, last_seen_at, expires_at, ip, user_agent)
         VALUES ($1, $2, $3, $4, $4, $5, $6, $7)",
    )
    .bind(account)
    .bind(crypto::sha256(token.as_bytes()))
    .bind(stage.as_str())
    .bind(meta.now)
    .bind(meta.now + ttl)
    .bind(meta.ip.as_deref())
    .bind(meta.user_agent.as_deref())
    .execute(conn)
    .await?;
    Ok(token)
}

/// Turns a session into a full one. The token changes with the privilege,
/// so one seen before the second factor is worth nothing after it.
pub async fn complete_session(
    conn: &mut PgConnection,
    session: Uuid,
    settings: &Settings,
    now: OffsetDateTime,
) -> ApiResult<(String, Duration)> {
    let token = crypto::random_token();
    let ttl = Duration::hours(settings.session_absolute_hours);
    sqlx::query(
        "UPDATE login_session SET stage = 'full', token_hash = $2, expires_at = $3, reauth_at = $4, last_seen_at = $4
         WHERE id = $1",
    )
    .bind(session)
    .bind(crypto::sha256(token.as_bytes()))
    .bind(now + ttl)
    .bind(now)
    .execute(conn)
    .await?;
    Ok((token, ttl))
}

/// Ends every session of an account that has not ended by itself, except
/// one if given. Returns how many.
pub async fn revoke_sessions(
    conn: &mut PgConnection,
    account: Uuid,
    except: Option<Uuid>,
    now: OffsetDateTime,
) -> ApiResult<u64> {
    let result = sqlx::query(
        "UPDATE login_session SET revoked_at = $2
         WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > $2 AND ($3::uuid IS NULL OR id <> $3)",
    )
    .bind(account)
    .bind(now)
    .bind(except)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

// ───────────────────────── lock-out ─────────────────────────

fn too_many(code: &'static str, until: OffsetDateTime, now: OffsetDateTime) -> ApiError {
    let seconds = (until - now).whole_seconds().max(1);
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        code,
        format!(
            "too many failed attempts; try again in {} minutes",
            (seconds + 59) / 60
        ),
    )
    .with_details(serde_json::json!({ "retry_after_seconds": seconds }))
}

/// Refuses, before anything is checked, when too many attempts have failed:
/// from the address the request comes from, whatever the username, or for
/// the username since it last succeeded. The lock ends by itself when the
/// oldest of the failures counted leaves the window.
///
/// A refused request is not recorded, so neither count — nor the event log —
/// grows while a lock holds.
pub async fn check_lockout(
    conn: &mut PgConnection,
    username: &str,
    settings: &Settings,
    meta: &RequestMeta,
) -> ApiResult<()> {
    let window = Duration::minutes(settings.lockout_minutes);
    let since = meta.now - window;
    // The failure that completed the threshold, if there are that many.
    let by_source: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT at FROM login_attempt
         WHERE ip IS NOT DISTINCT FROM $1 AND NOT success AND at > $2
         ORDER BY id DESC OFFSET $3 LIMIT 1",
    )
    .bind(meta.ip.as_deref())
    .bind(since)
    .bind(settings.source_lockout_threshold - 1)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(at) = by_source {
        return Err(too_many("too_many_attempts", at + window, meta.now));
    }
    let by_username: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT at FROM login_attempt
         WHERE lower(username) = lower($1) AND NOT success AND at > $2
           AND id > COALESCE((SELECT max(id) FROM login_attempt WHERE lower(username) = lower($1) AND success), 0)
         ORDER BY id DESC OFFSET $3 LIMIT 1",
    )
    .bind(username)
    .bind(since)
    .bind(settings.lockout_threshold - 1)
    .fetch_optional(conn)
    .await?;
    if let Some(at) = by_username {
        return Err(too_many("locked_out", at + window, meta.now));
    }
    Ok(())
}

pub async fn record_attempt(
    conn: &mut PgConnection,
    username: &str,
    success: bool,
    meta: &RequestMeta,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO login_attempt (username, ip, at, success) VALUES ($1, $2, $3, $4)")
        .bind(username)
        .bind(meta.ip.as_deref())
        .bind(meta.now)
        .bind(success)
        .execute(conn)
        .await?;
    Ok(())
}

// ───────────────────────── the second factor ─────────────────────────

/// Checks a one-time code against the account's secret and, if it is right,
/// remembers the time step so the code cannot be used again.
pub async fn verify_totp(
    conn: &mut PgConnection,
    state: &AppState,
    account: Uuid,
    code: &str,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    let row = sqlx::query(
        "SELECT secret_enc, last_step FROM credential_totp WHERE account_id = $1 FOR UPDATE",
    )
    .bind(account)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else { return Ok(false) };
    let Some(sealed) = row.get::<Option<Vec<u8>>, _>("secret_enc") else {
        return Ok(false);
    };
    let secret = state.master_key.decrypt(&sealed).ok_or_else(|| {
        ApiError::internal("a one-time-code secret cannot be decrypted with this master key")
    })?;
    let Some(step) = totp::matching_step(&secret, code, now.unix_timestamp(), row.get("last_step"))
    else {
        return Ok(false);
    };
    sqlx::query("UPDATE credential_totp SET last_step = $2 WHERE account_id = $1")
        .bind(account)
        .bind(step)
        .execute(conn)
        .await?;
    Ok(true)
}

/// Uses up a recovery code, if it is one of the account's unused ones.
pub async fn use_recovery_code(
    conn: &mut PgConnection,
    account: Uuid,
    code: &str,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    let used = sqlx::query(
        "UPDATE recovery_code SET used_at = $3 WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(account)
    .bind(crypto::sha256(crypto::normalize_code(code).as_bytes()))
    .bind(now)
    .execute(conn)
    .await?;
    Ok(used.rows_affected() == 1)
}

/// Replaces the account's recovery codes and returns the new ones, to be
/// shown once.
pub async fn new_recovery_codes(
    conn: &mut PgConnection,
    account: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Vec<String>> {
    sqlx::query("DELETE FROM recovery_code WHERE account_id = $1")
        .bind(account)
        .execute(&mut *conn)
        .await?;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| crypto::random_code()).collect();
    for code in &codes {
        sqlx::query(
            "INSERT INTO recovery_code (account_id, code_hash, created_at) VALUES ($1, $2, $3)",
        )
        .bind(account)
        .bind(crypto::sha256(crypto::normalize_code(code).as_bytes()))
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    Ok(codes)
}

/// The accounts that administer the platform and can act.
pub async fn active_platform_admins(conn: &mut PgConnection) -> ApiResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT a.id FROM account a JOIN role_member m ON m.account_id = a.id JOIN role r ON r.id = m.role_id
         WHERE r.key = 'platform_admin' AND a.status = 'active'",
    )
    .fetch_all(conn)
    .await?)
}

/// Creates a one-time setup code and returns it. `purpose` is `init` for
/// the first administrator, `recover` when every administrator is locked out.
pub async fn new_setup_code(
    conn: &mut PgConnection,
    purpose: &str,
    now: OffsetDateTime,
) -> ApiResult<String> {
    let code = crypto::random_code();
    sqlx::query("UPDATE setup_code SET used_at = $1 WHERE used_at IS NULL")
        .bind(now)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO setup_code (code_hash, purpose, created_at, expires_at) VALUES ($1, $2, $3, $4)")
        .bind(crypto::sha256(crypto::normalize_code(&code).as_bytes()))
        .bind(purpose)
        .bind(now)
        .bind(now + SETUP_CODE_TTL)
        .execute(conn)
        .await?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        assert_eq!(normalize_username("  Alice.B ").unwrap(), "alice.b");
        for bad in [
            "a",
            "",
            "-alice",
            "al ice",
            "alice@example",
            &"x".repeat(33),
        ] {
            assert!(normalize_username(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_breached_list_is_sorted_the_way_it_is_searched() {
        let lines: Vec<&str> = BREACHED.lines().collect();
        assert!(lines.len() > 50_000);
        assert!(lines.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(lines.iter().all(|line| line.len() >= 12));
    }

    #[test]
    fn passwords() {
        let settings = Settings::default();
        assert!(check_password("a long and unusual phrase", "alice", &settings).is_ok());
        for bad in [
            "short",
            "aaaaaaaaaaaaaaaa",
            "Password1234",
            "my-alice-password",
            "Westsidestory",
            "comeflywithme",
            &"x1y2".repeat(100),
        ] {
            assert!(check_password(bad, "alice", &settings).is_err(), "{bad}");
        }
    }
}
