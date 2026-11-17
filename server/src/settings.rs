//! Settings an administrator may change, with their defaults. Stored one
//! row per key, so a new setting needs no migration.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// A session not used for this long ends.
    pub session_idle_minutes: i64,
    /// A session ends this long after signing in, however active.
    pub session_absolute_hours: i64,
    /// Failed sign-ins in a row before an account is locked for a while.
    pub lockout_threshold: i64,
    /// Failed sign-ins from one address, whatever the username, before the
    /// address is refused for a while.
    pub source_lockout_threshold: i64,
    /// How long either lock lasts, and the window the failures are counted in.
    pub lockout_minutes: i64,
    pub password_min_length: i64,
    /// How long an invitation stays valid.
    pub invite_hours: i64,
    /// `review`: a shared-memory entry waits for a person. `auto`: it takes
    /// effect at once and can be revoked. (Used from M5.)
    pub memory_approval: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            session_idle_minutes: 12 * 60,
            session_absolute_hours: 30 * 24,
            lockout_threshold: 5,
            source_lockout_threshold: 20,
            lockout_minutes: 15,
            password_min_length: 12,
            invite_hours: 72,
            memory_approval: "review".to_owned(),
        }
    }
}

impl Settings {
    fn validate(&self) -> ApiResult<()> {
        let range = |name: &str, value: i64, min: i64, max: i64| {
            if (min..=max).contains(&value) {
                Ok(())
            } else {
                Err(ApiError::bad_request(
                    "invalid_setting",
                    format!("{name} must be between {min} and {max}"),
                ))
            }
        };
        range(
            "session_idle_minutes",
            self.session_idle_minutes,
            5,
            30 * 24 * 60,
        )?;
        range(
            "session_absolute_hours",
            self.session_absolute_hours,
            1,
            90 * 24,
        )?;
        range("lockout_threshold", self.lockout_threshold, 3, 100)?;
        range(
            "source_lockout_threshold",
            self.source_lockout_threshold,
            5,
            1000,
        )?;
        range("lockout_minutes", self.lockout_minutes, 1, 24 * 60)?;
        range("password_min_length", self.password_min_length, 12, 128)?;
        range("invite_hours", self.invite_hours, 1, 30 * 24)?;
        if !matches!(self.memory_approval.as_str(), "review" | "auto") {
            return Err(ApiError::bad_request(
                "invalid_setting",
                "memory_approval must be review or auto",
            ));
        }
        Ok(())
    }
}

pub async fn load(conn: &mut PgConnection) -> ApiResult<Settings> {
    let mut values = Map::new();
    for row in sqlx::query("SELECT key, value FROM setting")
        .fetch_all(conn)
        .await?
    {
        values.insert(
            row.get("key"),
            row.get::<sqlx::types::Json<Value>, _>("value").0,
        );
    }
    // A key this version does not know is ignored rather than fatal.
    let known = serde_json::to_value(Settings::default()).map_err(ApiError::internal)?;
    values.retain(|key, _| known.get(key).is_some());
    serde_json::from_value(Value::Object(values)).map_err(ApiError::internal)
}

/// Applies a partial change. Returns the new settings and the keys changed.
pub async fn save(
    conn: &mut PgConnection,
    patch: Map<String, Value>,
    by: Uuid,
    now: OffsetDateTime,
) -> ApiResult<(Settings, Vec<String>)> {
    let current = load(conn).await?;
    let mut merged = serde_json::to_value(&current).map_err(ApiError::internal)?;
    for (key, value) in &patch {
        merged[key] = value.clone();
    }
    let updated: Settings = serde_json::from_value(merged)
        .map_err(|error| ApiError::bad_request("invalid_setting", error.to_string()))?;
    updated.validate()?;
    let before = serde_json::to_value(&current).map_err(ApiError::internal)?;
    let after = serde_json::to_value(&updated).map_err(ApiError::internal)?;
    let mut changed = Vec::new();
    for (key, value) in after.as_object().into_iter().flatten() {
        if before.get(key) != Some(value) {
            sqlx::query(
                "INSERT INTO setting (key, value, updated_at, updated_by) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at,
                     updated_by = EXCLUDED.updated_by",
            )
            .bind(key)
            .bind(sqlx::types::Json(value))
            .bind(now)
            .bind(by)
            .execute(&mut *conn)
            .await?;
            changed.push(key.clone());
        }
    }
    Ok((updated, changed))
}
