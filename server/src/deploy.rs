//! Deployments: a node's own commands for putting a version live, checking
//! that it is, and going back when it is not (SPEC §8).
//!
//! Whoever manages a node writes the commands. Whoever is allowed
//! `deploy.script` there — a person, or an AI under the node's policy —
//! starts a deployment of a version; each step is an operation like any
//! other, with a ticket, on the node's machine, and all of it is kept.
//!
//! - **One at a time** on a node.
//! - **In order through the environments**: where the node says so, a
//!   version goes to an environment only after it went live in the one
//!   before — the same service there, joined by an edge.
//! - **A deployment that fails goes back**: when the deployment command
//!   or the check after it fails, the rollback command is run with the
//!   version that was live before.
//! - A deployment's commands are given the secrets defined at or above its
//!   node, production's included: read by the node's machine, never seen
//!   by whoever started it (SPEC §21).

use std::collections::BTreeMap;
use std::time::Duration as StdDuration;

use pilottree_core::authz::{Effect, NodeId, Request};
use pilottree_core::builtin::{cap, event};
use pilottree_core::calendar::{self, Held, Window};
use pilottree_proto::operation::Action;
use pilottree_proto::session::{SecretRef, valid_env_name};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::{Permit, Via};
use crate::error::{ApiError, ApiResult};
use crate::operations::{self, Asked, Asker, ENDED};
use crate::state::AppState;

use crate::{events, sessions, settings};

/// How a node is deployed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Definition {
    /// Puts the version live. A list of arguments, like every command.
    pub deploy: Vec<String>,
    /// Run first; if it fails nothing has been changed and nothing is.
    /// For what must be safe before the change: a backup.
    pub before: Vec<String>,
    /// Says whether the version is live and well, by returning 0.
    pub health: Vec<String>,
    pub health_tries: u32,
    pub health_wait_seconds: u32,
    /// Puts the version that was live before back.
    pub rollback: Vec<String>,
    /// Where the commands run.
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// How long each command is given.
    pub timeout_seconds: u32,
    /// A version goes here only after it went live in the environment
    /// before this one.
    pub ordered: bool,
}

impl Default for Definition {
    fn default() -> Self {
        Self {
            deploy: Vec::new(),
            before: Vec::new(),
            health: Vec::new(),
            health_tries: 5,
            health_wait_seconds: 5,
            rollback: Vec::new(),
            cwd: String::new(),
            env: BTreeMap::new(),
            timeout_seconds: 600,
            ordered: true,
        }
    }
}

/// The variables a deployment's commands are told the version by.
pub const ENV_VERSION: &str = "PILOTTREE_VERSION";
pub const ENV_PREVIOUS: &str = "PILOTTREE_PREVIOUS_VERSION";

impl Definition {
    fn command(&self, argv: &[String]) -> Action {
        Action::Exec {
            argv: argv.to_vec(),
            cwd: self.cwd.clone(),
            stdin: String::new(),
            env: self.env.clone(),
            secrets: Vec::new(),
            timeout_seconds: self.timeout_seconds,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.deploy.is_empty() {
            return Err("a deployment needs the command that deploys".to_owned());
        }
        for (name, argv) in [
            ("deploy", &self.deploy),
            ("before", &self.before),
            ("health", &self.health),
            ("rollback", &self.rollback),
        ] {
            if !argv.is_empty() {
                self.command(argv)
                    .validate()
                    .map_err(|reason| format!("{name}: {reason}"))?;
            }
        }
        if !(1..=60).contains(&self.health_tries) || self.health_wait_seconds > 300 {
            return Err("the check is tried 1 to 60 times, at most 300 seconds apart".to_owned());
        }
        if let Some(name) = self
            .env
            .keys()
            .find(|name| !valid_env_name(name) || name.starts_with("PILOTTREE_"))
        {
            return Err(format!("`{name}` cannot be set here"));
        }
        Ok(())
    }
}

/// Whether a text can name a version: a tag, a commit, an image's tag.
#[must_use]
pub fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 200
        && !version.starts_with('-')
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@+-".contains(c))
}

pub async fn definition_of(conn: &mut PgConnection, node: Uuid) -> ApiResult<Option<Definition>> {
    let found: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT definition FROM deploy_definition WHERE node_id = $1")
            .bind(node)
            .fetch_optional(conn)
            .await?;
    found
        .map(|definition| serde_json::from_value(definition.0).map_err(ApiError::internal))
        .transpose()
}

/// The version live on a node: that of its last deployment that succeeded.
pub async fn live_version(conn: &mut PgConnection, node: Uuid) -> ApiResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT version FROM deployment WHERE node_id = $1 AND state = 'succeeded'
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(node)
    .fetch_optional(conn)
    .await?)
}

/// The same thing in the environment before this node's: of the nodes
/// joined to it as "the same in another environment", the one whose
/// environment comes last before this one's. Its id, name and environment.
pub async fn stage_before(
    conn: &mut PgConnection,
    node: Uuid,
) -> ApiResult<Option<(Uuid, String, String)>> {
    let row = sqlx::query(
        "WITH RECURSIVE same AS (
             SELECT $1::uuid AS id
             UNION
             SELECT CASE WHEN e.from_node = same.id THEN e.to_node ELSE e.from_node END
             FROM edge e JOIN same ON e.from_node = same.id OR e.to_node = same.id
             WHERE e.type = 'same_in_environment'
         ), staged AS (
             SELECT n.id, n.name, env.name AS environment, env.sort_order, env.key
             FROM same JOIN node n ON n.id = same.id
             JOIN environment env ON env.key = node_environment(n.id)
         )
         SELECT other.id, other.name, other.environment FROM staged own JOIN staged other ON other.id <> own.id
         WHERE own.id = $1 AND (other.sort_order, other.key) < (own.sort_order, own.key)
         ORDER BY other.sort_order DESC, other.key DESC LIMIT 1",
    )
    .bind(node)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| (row.get("id"), row.get("name"), row.get("environment"))))
}

/// The secrets a deployment's commands are given: the nearest of each
/// name defined at or above the node — production's too.
async fn secrets_for(conn: &mut PgConnection, node: Uuid) -> ApiResult<Vec<SecretRef>> {
    let mut given: BTreeMap<String, SecretRef> = BTreeMap::new();
    for found in sessions::secrets_above(conn, node).await? {
        given
            .entry(found.secret.name.clone())
            .or_insert(found.secret);
    }
    Ok(given.into_values().collect())
}

/// What starting a deployment needs to know, once it is known that it
/// may be started.
struct Prepared {
    name: String,
    definition: Definition,
    /// The version live now.
    live: Option<String>,
    kind: &'static str,
    version: String,
}

fn window_of(row: &sqlx::postgres::PgRow) -> Window {
    if row.get::<String, _>("kind") == "freeze" {
        Window::Freeze {
            from: row.get("starts_at"),
            to: row.get("ends_at"),
        }
    } else {
        let minute =
            |name: &str| u16::try_from(row.get::<Option<i32>, _>(name).unwrap_or(0)).unwrap_or(0);
        Window::Hours {
            days: row
                .get::<Vec<i16>, _>("days")
                .into_iter()
                .filter_map(|day| u8::try_from(day).ok())
                .collect(),
            from_minute: minute("from_minute"),
            to_minute: minute("to_minute"),
            offset_minutes: i16::try_from(row.get::<i32, _>("offset_minutes")).unwrap_or(0),
        }
    }
}

/// What is set about when deployments happen, at a node and at every
/// node above it — the node itself first: each place, its name, and the
/// rows set there that have not been taken back.
pub async fn windows_above(
    conn: &mut PgConnection,
    node: Uuid,
) -> ApiResult<Vec<(Uuid, String, Vec<sqlx::postgres::PgRow>)>> {
    let places = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, name, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, n.name, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT id, name FROM up ORDER BY depth",
    )
    .bind(node)
    .fetch_all(&mut *conn)
    .await?;
    let mut found = Vec::new();
    for place in places {
        let id: Uuid = place.get("id");
        let rows = sqlx::query(
            "SELECT id, node_id, kind, starts_at, ends_at, days, from_minute, to_minute, offset_minutes, reason,
                    set_by_name, set_at
             FROM deploy_window WHERE node_id = $1 AND lifted_at IS NULL ORDER BY set_at",
        )
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
        found.push((id, place.get("name"), rows));
    }
    Ok(found)
}

/// Why nothing is deployed to a node right now, if nothing is: in words,
/// and for a program.
pub async fn held(
    conn: &mut PgConnection,
    node: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Option<(String, Value)>> {
    let above = windows_above(conn, node).await?;
    let places: Vec<(usize, Vec<Window>)> = above
        .iter()
        .enumerate()
        .map(|(at, (_, _, rows))| (at, rows.iter().map(window_of).collect()))
        .collect();
    Ok(calendar::held(&places, now).map(|held| match held {
        Held::Frozen { at, until } => {
            let (place, name, rows) = &above[at];
            let reason = rows
                .iter()
                .filter(|row| window_of(row).covers(now))
                .map(|row| row.get::<String, _>("reason"))
                .find(|reason| !reason.is_empty())
                .unwrap_or_default();
            let until_text = until
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default();
            let why = if reason.is_empty() {
                format!("nothing is deployed on {name} and below until {until_text}")
            } else {
                format!("nothing is deployed on {name} and below until {until_text}: {reason}")
            };
            (why, json!({ "held": "frozen", "node": place, "node_name": name, "until": until_text, "reason": reason }))
        }
        Held::OutsideHours { at } => {
            let (place, name, _) = &above[at];
            (
                format!("it is outside the hours in which deployments are let through on {name} and below"),
                json!({ "held": "outside_hours", "node": place, "node_name": name }),
            )
        }
    }))
}

/// Everything that has to hold for a deployment to be started, checked:
/// whoever asks may, the node says how it is deployed, the version is
/// one, it has been through the environment before, and nothing is set
/// that holds deployments back right now. Going back is never held back:
/// that is what is done when something is wrong.
async fn prepare(
    tx: &mut PgConnection,
    snapshot: &pilottree_core::authz::Snapshot,
    asker: &Asker,
    node: Uuid,
    version: Option<&str>,
    now: OffsetDateTime,
) -> ApiResult<Prepared> {
    let name: String = sqlx::query_scalar("SELECT name FROM node WHERE id = $1")
        .bind(node)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("the node"))?;
    let request = Request {
        actor: asker.actor(),
        node: NodeId(node),
        capability: cap::DEPLOY_SCRIPT,
        now,
    };
    let decision = snapshot.decide_operation(&request, None)?;
    let covered = match asker {
        Asker::Person(me) => me.token_covers(snapshot, node, cap::DEPLOY_SCRIPT),
        Asker::Ai { .. } => true,
    };
    if decision.effect == Effect::Deny || !covered {
        return Err(ApiError::forbidden(
            "forbidden",
            format!("deploy.script is not allowed on {name}"),
        ));
    }
    let Some(definition) = definition_of(&mut *tx, node).await? else {
        return Err(ApiError::conflict(
            "no_deploy_definition",
            format!("nobody has said how {name} is deployed"),
        ));
    };
    let live = live_version(&mut *tx, node).await?;
    let (kind, version) = match version {
        Some(version) => {
            if !valid_version(version) {
                return Err(ApiError::bad_request(
                    "invalid_version",
                    "a version is a tag, a commit or the like: letters, digits and . _ : / @ + -",
                ));
            }
            if let Some((why, details)) = held(&mut *tx, node, now).await? {
                return Err(ApiError::conflict("deployments_held", why).with_details(details));
            }
            if definition.ordered
                && let Some((before, before_name, environment)) =
                    stage_before(&mut *tx, node).await?
            {
                let went_live: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM deployment WHERE node_id = $1 AND version = $2 AND state = 'succeeded')",
                )
                .bind(before)
                .bind(version)
                .fetch_one(&mut *tx)
                .await?;
                if !went_live {
                    return Err(ApiError::conflict(
                        "not_promoted",
                        format!("{version} has not gone live on {before_name} ({environment}) yet: it goes there first"),
                    )
                    .with_details(json!({ "before": before, "environment": environment })));
                }
            }
            ("deploy", version.to_owned())
        }
        None => {
            // The one before the one that is live.
            let earlier: Option<String> = sqlx::query_scalar(
                "SELECT version FROM deployment WHERE node_id = $1 AND state = 'succeeded'
                 ORDER BY seq DESC OFFSET 1 LIMIT 1",
            )
            .bind(node)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(earlier) = earlier else {
                return Err(ApiError::conflict(
                    "nothing_to_go_back_to",
                    "no earlier version went live here through PilotTree",
                ));
            };
            ("rollback", earlier)
        }
    };
    Ok(Prepared {
        name,
        definition,
        live,
        kind,
        version,
    })
}

/// Whether a deployment of `version` to a node could be started right
/// now by whoever asks; if not, why.
pub async fn could_start(
    state: &AppState,
    asker: &Asker,
    node: Uuid,
    version: &str,
) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    prepare(
        &mut conn,
        &snapshot,
        asker,
        node,
        Some(version),
        state.now(),
    )
    .await?;
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployment WHERE node_id = $1 AND state IN ('waiting', 'running'))",
    )
    .bind(node)
    .fetch_one(&mut *conn)
    .await?;
    if busy {
        return Err(ApiError::conflict(
            "node_busy",
            "a deployment of one of the nodes is under way: one at a time",
        ));
    }
    Ok(())
}

/// Starts deploying `version` to a node — or, with `back`, going back to
/// the version that was live before the one that is now. Returns the
/// deployment, which is carried through in the background.
pub async fn start(
    state: &AppState,
    asker: Asker,
    node: Uuid,
    version: Option<&str>,
    purpose: &str,
) -> ApiResult<Uuid> {
    let now = state.now();
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let Prepared {
        name,
        definition,
        live,
        kind,
        version,
    } = prepare(&mut tx, &snapshot, &asker, node, version, now).await?;
    let id = Uuid::new_v4();
    let (session, is_ai) = match &asker {
        Asker::Ai { session, .. } => (Some(*session), true),
        Asker::Person(_) => (None, false),
    };
    let account_name = match &asker {
        Asker::Person(me) => me.username.clone(),
        Asker::Ai { owner_name, .. } => owner_name.clone(),
    };
    let purpose: String = purpose.trim().chars().take(1000).collect();
    let inserted = sqlx::query(
        "INSERT INTO deployment (id, node_id, kind, version, previous_version, state, actor_type, account_id,
             account_name, session_id, purpose, created_at)
         VALUES ($1, $2, $3, $4, $5, 'running', $6, $7, $8, $9, $10, $11)",
    )
    .bind(id)
    .bind(node)
    .bind(kind)
    .bind(&version)
    .bind(&live)
    .bind(if is_ai { "ai" } else { "account" })
    .bind(asker.account())
    .bind(&account_name)
    .bind(session)
    .bind(&purpose)
    .bind(now)
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        // The index that allows one at a time on a node.
        return Err(
            match error
                .as_database_error()
                .and_then(|error| error.constraint())
            {
                Some("deployment_one_at_a_time") => ApiError::conflict(
                    "node_busy",
                    "a deployment of this node is under way: one at a time",
                ),
                _ => error.into(),
            },
        );
    }
    let payload = json!({
        "deployment": id, "node": name, "kind": kind, "version": version, "previous_version": live,
        "by": account_name, "ai": is_ai, "session": session, "purpose": purpose,
    });
    events::append(
        &mut tx,
        &asker.permit(),
        event::DEPLOY_STARTED,
        Some(node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;

    state
        .deploys
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id);
    let carried = state.clone();
    tokio::spawn(async move {
        let ended = carry(
            &carried,
            &asker,
            id,
            node,
            &definition,
            kind,
            &version,
            live.as_deref(),
        )
        .await;
        let (final_state, detail) = match ended {
            Ok(ended) => ended,
            Err(error) => (
                "failed",
                format!("it could not be carried through: {}", error.message),
            ),
        };
        if let Err(error) = finish(&carried, id, node, final_state, &detail).await {
            tracing::error!(deployment = %id, error = %error.message, "a deployment's end could not be recorded");
        }
        carried
            .deploys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
    });
    Ok(id)
}

/// One step of a deployment, as an operation: whether it succeeded, and
/// in a few words how it ended.
struct Step {
    ok: bool,
    said: String,
    /// It never ran: it was denied, lapsed, or was withdrawn.
    not_run: bool,
}

#[allow(clippy::too_many_arguments)]
async fn step(
    state: &AppState,
    asker: &Asker,
    deployment: Uuid,
    node: Uuid,
    definition: &Definition,
    name: &'static str,
    argv: &[String],
    version: &str,
    previous: &str,
    approved: &mut Option<(Uuid, String)>,
) -> ApiResult<Step> {
    let mut conn = state.pool.acquire().await?;
    let wait_minutes = settings::load(&mut conn).await?.approval_wait_minutes;
    let secrets = secrets_for(&mut conn, node).await?;
    sqlx::query("UPDATE deployment SET step = $2 WHERE id = $1")
        .bind(deployment)
        .bind(name)
        .execute(&mut *conn)
        .await?;
    drop(conn);
    let mut env = definition.env.clone();
    env.insert(ENV_VERSION.to_owned(), version.to_owned());
    env.insert(ENV_PREVIOUS.to_owned(), previous.to_owned());
    let asked = Asked {
        node,
        capability: cap::DEPLOY_SCRIPT.to_owned(),
        action: Action::Exec {
            argv: argv.to_vec(),
            cwd: definition.cwd.clone(),
            stdin: String::new(),
            env,
            secrets,
            timeout_seconds: definition.timeout_seconds,
        },
        purpose: format!("deployment of {version}: {name}"),
        request_key: None,
        deployment: Some((deployment, name)),
        // Approved once, for the whole deployment.
        approved: approved.clone(),
        lock: true,
    };
    let answer = operations::ask(state, asker, asked).await?;
    let mut row = {
        let mut conn = state.pool.acquire().await?;
        operations::load(&mut conn, answer.id, false).await?
    };
    if answer.state == "waiting" {
        // (That it waits is read off its step, which is what waits.)
        let patience = StdDuration::from_secs(u64::try_from(wait_minutes).unwrap_or(30) * 60 + 60);
        let mut gone = ENDED.to_vec();
        gone.extend(["accepted", "sent", "running"]);
        row = operations::wait(state, answer.id, &gone, patience).await?;
    }
    if let (Some(by), Some(by_name)) = (
        row.get::<Option<Uuid>, _>("decided_by"),
        row.get::<Option<String>, _>("decided_by_name"),
    ) && !matches!(
        row.get::<String, _>("state").as_str(),
        "denied" | "cancelled"
    ) {
        *approved = Some((by, by_name));
    }
    let given = StdDuration::from_secs(u64::from(definition.timeout_seconds) + 180);
    let row = operations::wait(state, answer.id, &ENDED, given).await?;
    let ended: String = row.get("state");
    let exit: Option<i32> = row.get("exit_code");
    let reason: String = row.get("reason");
    let said = match (ended.as_str(), exit) {
        ("done", Some(0)) => "succeeded".to_owned(),
        ("done", code) => format!(
            "returned {}",
            code.map_or_else(|| "nothing".to_owned(), |code| code.to_string())
        ),
        (other, _) if reason.is_empty() => other.to_owned(),
        (other, _) => format!("{other}: {reason}"),
    };
    Ok(Step {
        ok: ended == "done" && exit == Some(0),
        said,
        not_run: matches!(
            ended.as_str(),
            "denied" | "expired" | "cancelled" | "waiting"
        ) || (ended == "refused"
            && row
                .get::<Option<time::OffsetDateTime>, _>("sent_at")
                .is_none()),
    })
}

/// Carries a deployment through its steps. Returns its final state and a
/// sentence about how it went.
#[allow(clippy::too_many_arguments)]
async fn carry(
    state: &AppState,
    asker: &Asker,
    id: Uuid,
    node: Uuid,
    definition: &Definition,
    kind: &str,
    version: &str,
    live: Option<&str>,
) -> ApiResult<(&'static str, String)> {
    let previous = live.unwrap_or_default();
    let mut approved = None;
    macro_rules! run {
        ($name:expr, $argv:expr, $version:expr) => {
            step(
                state,
                asker,
                id,
                node,
                definition,
                $name,
                $argv,
                $version,
                previous,
                &mut approved,
            )
            .await?
        };
    }

    if kind == "rollback" {
        // Going back on purpose: the rollback command if there is one,
        // or else deploying the earlier version like any other.
        let argv = if definition.rollback.is_empty() {
            &definition.deploy
        } else {
            &definition.rollback
        };
        let back = run!("rollback", argv, version);
        if back.not_run {
            return Ok((
                "cancelled",
                format!("it was not carried out: {}", back.said),
            ));
        }
        if !back.ok {
            return Ok(("failed", format!("going back to {version} {}", back.said)));
        }
        return check(
            state,
            asker,
            id,
            node,
            definition,
            version,
            previous,
            &mut approved,
        )
        .await
        .map(|well| match well {
            Ok(()) => ("succeeded", format!("{version} is live again")),
            Err(said) => (
                "failed",
                format!("{version} was put back, and the check {said}"),
            ),
        });
    }

    if !definition.before.is_empty() {
        let before = run!("before", &definition.before, version);
        if before.not_run {
            return Ok((
                "cancelled",
                format!("it was not carried out: {}", before.said),
            ));
        }
        if !before.ok {
            return Ok((
                "failed",
                format!(
                    "the step before the deployment {}; nothing was changed",
                    before.said
                ),
            ));
        }
    }
    let deployed = run!("deploy", &definition.deploy, version);
    if deployed.not_run {
        return Ok((
            "cancelled",
            format!("it was not carried out: {}", deployed.said),
        ));
    }
    let failed = if deployed.ok {
        match check(
            state,
            asker,
            id,
            node,
            definition,
            version,
            previous,
            &mut approved,
        )
        .await?
        {
            Ok(()) => return Ok(("succeeded", format!("{version} is live"))),
            Err(said) => format!("the check after deploying {version} {said}"),
        }
    } else {
        format!("deploying {version} {}", deployed.said)
    };
    // It failed after something may have changed: back to what was live.
    if definition.rollback.is_empty() {
        return Ok((
            "failed",
            format!("{failed}; no rollback command is defined, so nothing was put back"),
        ));
    }
    let back = run!("rollback", &definition.rollback, previous);
    if back.ok {
        let to = if previous.is_empty() {
            "what was there before".to_owned()
        } else {
            previous.to_owned()
        };
        Ok(("rolled_back", format!("{failed}; {to} was put back")))
    } else {
        Ok((
            "rollback_failed",
            format!(
                "{failed}; and putting the earlier version back {}",
                back.said
            ),
        ))
    }
}

/// Runs the health check until it passes or its tries are used up.
/// `Ok(Err(…))` says how the last try ended.
#[allow(clippy::too_many_arguments)]
async fn check(
    state: &AppState,
    asker: &Asker,
    id: Uuid,
    node: Uuid,
    definition: &Definition,
    version: &str,
    previous: &str,
    approved: &mut Option<(Uuid, String)>,
) -> ApiResult<Result<(), String>> {
    if definition.health.is_empty() {
        return Ok(Ok(()));
    }
    let mut last = String::new();
    for attempt in 0..definition.health_tries {
        if attempt > 0 {
            tokio::time::sleep(StdDuration::from_secs(u64::from(
                definition.health_wait_seconds,
            )))
            .await;
        }
        let tried = step(
            state,
            asker,
            id,
            node,
            definition,
            "health",
            &definition.health,
            version,
            previous,
            approved,
        )
        .await?;
        if tried.ok {
            return Ok(Ok(()));
        }
        last = tried.said;
    }
    Ok(Err(format!("{last} ({} tries)", definition.health_tries)))
}

async fn finish(
    state: &AppState,
    id: Uuid,
    node: Uuid,
    final_state: &str,
    detail: &str,
) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE deployment SET state = $2, detail = $3, finished_at = $4, step = ''
         WHERE id = $1 AND state IN ('waiting', 'running')
         RETURNING version, kind, account_id, account_name",
    )
    .bind(id)
    .bind(final_state)
    .bind(detail)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(()) };
    let kind = match final_state {
        "succeeded" => event::DEPLOY_SUCCEEDED,
        "rolled_back" => event::DEPLOY_ROLLED_BACK,
        _ => event::DEPLOY_FAILED,
    };
    let payload = json!({
        "deployment": id, "version": row.get::<String, _>("version"), "kind": row.get::<String, _>("kind"),
        "state": final_state, "detail": detail, "by": row.get::<String, _>("account_name"),
    });
    let seq = events::append(
        &mut tx,
        &Permit::system(Via::System),
        kind,
        Some(node),
        payload,
        now,
    )
    .await?;
    // Whoever started it is told how it went.
    events::notify(&mut tx, &[row.get("account_id")], seq).await?;
    tx.commit().await?;
    Ok(())
}

/// A deployment that was under way when the server stopped is not under
/// way any more: said, rather than left looking as if it were.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let open = sqlx::query("SELECT id, node_id FROM deployment WHERE state IN ('waiting', 'running') AND created_at < $1")
        .bind(state.now() - time::Duration::seconds(30))
        .fetch_all(&state.pool)
        .await?;
    for row in open {
        let id: Uuid = row.get("id");
        let carried = state
            .deploys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&id);
        if !carried {
            let detail = "the server stopped while this was under way; what state the node is in must be looked at";
            finish(state, id, row.get("node_id"), "failed", detail).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    #[test]
    fn a_definition_must_say_how_to_deploy_and_every_command_must_be_one() {
        assert!(Definition::default().validate().is_err());
        let minimal = Definition {
            deploy: argv(&["/srv/app/deploy.sh"]),
            ..Definition::default()
        };
        assert_eq!(minimal.validate(), Ok(()));
        assert!(minimal.ordered);
        let with = |change: fn(&mut Definition)| {
            let mut definition = Definition {
                deploy: argv(&["/srv/app/deploy.sh"]),
                ..Definition::default()
            };
            change(&mut definition);
            definition.validate()
        };
        assert!(
            with(|d| d.health = argv(&["curl", "-fsS", "http://127.0.0.1:8080/healthz"])).is_ok()
        );
        assert!(with(|d| d.rollback = argv(&[""])).is_err());
        assert!(with(|d| d.cwd = "relative/path".to_owned()).is_err());
        assert!(with(|d| d.timeout_seconds = 0).is_err());
        assert!(with(|d| d.health_tries = 0).is_err());
        assert!(with(|d| d.health_wait_seconds = 301).is_err());
        assert!(
            with(|d| {
                d.env.insert("APP_ENV".to_owned(), "production".to_owned());
            })
            .is_ok()
        );
        // What tells a command the version is PilotTree's to set.
        assert!(
            with(|d| {
                d.env.insert(ENV_VERSION.to_owned(), "x".to_owned());
            })
            .is_err()
        );
        assert!(
            with(|d| {
                d.env.insert("NOT A NAME".to_owned(), "x".to_owned());
            })
            .is_err()
        );
        // A field that is not one is a mistake, not a default.
        assert!(
            serde_json::from_value::<Definition>(json!({ "deploy": ["x"], "rolback": ["y"] }))
                .is_err()
        );
    }

    #[test]
    fn a_version_is_a_plain_name() {
        for version in [
            "1.4.2",
            "v2026.11.17",
            "3f9c2ab",
            "registry.example/app:1.4",
            "feature/login@sha256:ab",
        ] {
            assert!(valid_version(version), "{version}");
        }
        for version in [
            "",
            "-rf",
            "1.4 && reboot",
            "$(id)",
            "a\nb",
            &"x".repeat(201),
        ] {
            assert!(!valid_version(version), "{version:?}");
        }
    }
}
