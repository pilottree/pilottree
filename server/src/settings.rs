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
    /// How often an agent says it is there, and reports its machine.
    pub agent_heartbeat_seconds: i64,
    pub agent_inventory_seconds: i64,
    /// How long an agent may be away before the node's managers are told.
    pub agent_offline_minutes: i64,
    /// How long an updated agent must stay connected before the next one
    /// is updated.
    pub agent_update_confirm_seconds: i64,
    /// A backup every so many hours; 0 for none.
    pub backup_interval_hours: i64,
    /// How many scheduled backups are kept.
    pub backup_keep: i64,
    /// How many sessions an account may have running at once. (The other
    /// `session_` settings above are about being signed in.)
    pub work_sessions_per_account: i64,
    /// A session waiting for its person this long is stopped; 0 for never.
    pub work_session_idle_stop_hours: i64,
    /// An archived session's files are removed from its machine after so
    /// many days; 0 for never. Its branch is kept either way.
    pub work_session_keep_days: i64,
    /// A working directory larger than this is pointed out; 0 for never.
    pub work_session_disk_warn_mb: i64,
    /// An operation waiting for an approval this long lapses.
    pub approval_wait_minutes: i64,
    /// "Approve the rest in this session" holds this long at most.
    pub approval_standing_hours: i64,
    /// How long a machine has to check or merge a delivery before it is
    /// given up on.
    pub delivery_wait_minutes: i64,
    /// How long what a session serves stays open to whoever opened it.
    pub preview_minutes: i64,
    /// How many days what was said in a turn, what its commands printed
    /// and what a delivery's checks printed are kept; 0 for always. That
    /// the turn happened, its title, its files and its commit stay.
    pub retention_content_days: i64,
    /// How many days what an operation printed is kept; 0 for always.
    pub retention_output_days: i64,
    /// Which changed paths carry which risk: one rule a line,
    /// `name: pattern, pattern`. In a pattern `*` stays within a
    /// directory and `**` does not; one without a `/` is about the name.
    pub risk_rules: String,
    /// Which commands verify something: `test:`, `build:` and `check:`,
    /// each followed by the words of commands, `*` for any one word.
    pub verify_rules: String,
    /// The machine people's own browsers are made on: an agent's id.
    /// Empty: nobody is given one.
    pub browser_host: String,
    /// A browser nobody has looked at or acted in for this long is
    /// stopped; what it is signed in to stays.
    pub browser_idle_minutes: i64,
    /// `on`: where a browser goes is kept — the address without what
    /// follows a `?`, and when. `off`: it is not.
    pub browser_visit_log: String,
    /// Where an index of extension modules is: an http(s) address.
    /// Empty: modules are installed from files only.
    pub extension_index: String,
}

/// The risks as installed. They name what is common; an administrator
/// adds what a project has of its own.
const RISK_RULES: &str = "\
schema: **/migrations/**, **/migrate/**, *.sql, schema.prisma, schema.rb
dependencies: Cargo.toml, Cargo.lock, package.json, package-lock.json, pnpm-lock.yaml, yarn.lock, go.mod, go.sum, requirements*.txt, pyproject.toml, poetry.lock, Gemfile, Gemfile.lock, composer.json, composer.lock, pom.xml, build.gradle*
config: *.yml, *.yaml, *.toml, *.ini, *.conf, *.cfg, .env*, Dockerfile*, Makefile, **/deploy/**, .github/workflows/*
permissions: **/authz/**, **/auth/**, **/permissions/**, **/policies/**, *.rego, sudoers*, **/polkit*/**
secrets: .env*, *.pem, *.key, *.p12, *.pfx, *.keystore, **/secrets/**, *.enc.yaml, *.enc.json, .sops.yaml, id_rsa*, id_ed25519*
";

/// What counts as verifying, as installed.
const VERIFY_RULES: &str = "\
test: cargo test, cargo nextest, npm test, npm run test, npm run * test, pnpm test, yarn test, pytest, python -m pytest, go test, make test, mvn test, gradle test, rspec, phpunit, jest, vitest, playwright test, make e2e
build: cargo build, cargo check, npm run build, pnpm build, yarn build, go build, make build, tsc, mvn package, gradle build, docker build
check: cargo clippy, cargo fmt --check, cargo fmt --all -- --check, cargo deny, npm run lint, npm run check, npm run typecheck, pnpm lint, yarn lint, eslint, go vet, make check, make lint, ruff, mypy, shellcheck
";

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
            agent_heartbeat_seconds: 15,
            agent_inventory_seconds: 60,
            agent_offline_minutes: 2,
            agent_update_confirm_seconds: 60,
            backup_interval_hours: 0,
            backup_keep: 7,
            work_sessions_per_account: 5,
            work_session_idle_stop_hours: 0,
            work_session_keep_days: 30,
            work_session_disk_warn_mb: 10 * 1024,
            approval_wait_minutes: 30,
            approval_standing_hours: 8,
            delivery_wait_minutes: 120,
            preview_minutes: 120,
            retention_content_days: 0,
            retention_output_days: 0,
            risk_rules: RISK_RULES.to_owned(),
            verify_rules: VERIFY_RULES.to_owned(),
            browser_host: String::new(),
            browser_idle_minutes: 30,
            browser_visit_log: "on".to_owned(),
            extension_index: String::new(),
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
        range(
            "agent_heartbeat_seconds",
            self.agent_heartbeat_seconds,
            1,
            300,
        )?;
        range(
            "agent_inventory_seconds",
            self.agent_inventory_seconds,
            5,
            3600,
        )?;
        range("agent_offline_minutes", self.agent_offline_minutes, 1, 1440)?;
        range(
            "agent_update_confirm_seconds",
            self.agent_update_confirm_seconds,
            0,
            3600,
        )?;
        range("backup_interval_hours", self.backup_interval_hours, 0, 720)?;
        range("backup_keep", self.backup_keep, 1, 365)?;
        range(
            "work_sessions_per_account",
            self.work_sessions_per_account,
            1,
            100,
        )?;
        range(
            "work_session_idle_stop_hours",
            self.work_session_idle_stop_hours,
            0,
            24 * 365,
        )?;
        range(
            "work_session_keep_days",
            self.work_session_keep_days,
            0,
            3650,
        )?;
        range(
            "work_session_disk_warn_mb",
            self.work_session_disk_warn_mb,
            0,
            10_000_000,
        )?;
        range(
            "approval_wait_minutes",
            self.approval_wait_minutes,
            1,
            7 * 24 * 60,
        )?;
        range(
            "approval_standing_hours",
            self.approval_standing_hours,
            1,
            7 * 24,
        )?;
        range(
            "delivery_wait_minutes",
            self.delivery_wait_minutes,
            5,
            24 * 60,
        )?;
        range("preview_minutes", self.preview_minutes, 5, 24 * 60)?;
        range(
            "retention_content_days",
            self.retention_content_days,
            0,
            3650,
        )?;
        range("retention_output_days", self.retention_output_days, 0, 3650)?;
        let rules = |name: &str, text: &str, kinds: Option<&[&str]>| {
            crate::timeline::valid_rules(text, kinds).map_err(|reason| {
                ApiError::bad_request("invalid_setting", format!("{name}: {reason}"))
            })
        };
        rules("risk_rules", &self.risk_rules, None)?;
        rules(
            "verify_rules",
            &self.verify_rules,
            Some(&["test", "build", "check"]),
        )?;
        range(
            "browser_idle_minutes",
            self.browser_idle_minutes,
            1,
            24 * 60,
        )?;
        if !self.browser_host.is_empty() && self.browser_host.parse::<Uuid>().is_err() {
            return Err(ApiError::bad_request(
                "invalid_setting",
                "browser_host must be a machine's agent, or empty",
            ));
        }
        if !matches!(self.browser_visit_log.as_str(), "on" | "off") {
            return Err(ApiError::bad_request(
                "invalid_setting",
                "browser_visit_log must be on or off",
            ));
        }
        if !(self.extension_index.is_empty()
            || self.extension_index.len() <= 500
                && crate::extensions::index::valid_address(&self.extension_index))
        {
            return Err(ApiError::bad_request(
                "invalid_setting",
                "extension_index must be an http(s) address, or empty",
            ));
        }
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
