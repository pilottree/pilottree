//! Sessions, on the server's side: what each machine is told to keep
//! running, and what is made of what the machines say back.
//!
//! The table is the one truth about which sessions exist. A machine is
//! sent the whole list of its sessions whenever anything about it changes
//! and whenever its agent connects; it never decides for itself that a
//! session should exist.

use std::collections::BTreeMap;

use pilottree_core::authz::{AccountId, Actor, Effect, NodeId, Request, SessionFacts, Snapshot};
use pilottree_core::builtin::{cap, event};
use pilottree_proto::message::Down;
use pilottree_proto::operation::{Gate, SessionPolicy};
use pilottree_proto::session::{
    Desired, Repository, SecretRef, SessionSpec, SessionStatus, Setup, SignIn, valid_cache_name,
    valid_env_name, valid_ref, valid_url,
};
use pilottree_proto::turn::Author;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::{Permit, Via};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{events, settings};

/// How long a machine has to say it removed a session's files before it
/// is asked again.
const PURGE_RETRY: Duration = Duration::minutes(2);

/// What sessions on a node and below are given to work with, as a person
/// wrote it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SetupDefinition {
    /// Where the code comes from. Empty: sessions start in an empty directory.
    pub repository_url: String,
    /// The branch new sessions start from. Empty: the repository's default.
    pub default_branch: String,
    /// Run once in a new working directory, by `sh -c`.
    pub command: String,
    pub env: BTreeMap<String, String>,
    /// Variable → directory name, shared by a person's sessions here.
    pub cache: BTreeMap<String, String>,
    /// Whether each session gets a development database of its own.
    pub database: bool,
    /// Programs that must be on the machine.
    pub tools: Vec<String>,
}

impl SetupDefinition {
    pub fn validate(&self) -> ApiResult<()> {
        let bad = |message: &str| Err(ApiError::bad_request("invalid_setup", message.to_owned()));
        if !self.repository_url.is_empty() && !valid_url(&self.repository_url) {
            return bad(
                "the repository address must be https://, ssh://, git://, file:/// or user@host:path",
            );
        }
        if !self.default_branch.is_empty() && !valid_ref(&self.default_branch) {
            return bad("that is not a branch's name");
        }
        if self.command.len() > 4000 || self.command.contains('\0') {
            return bad("the command is too long");
        }
        if self.env.len() > 100 || self.cache.len() > 20 || self.tools.len() > 50 {
            return bad("there are too many entries");
        }
        for (name, value) in &self.env {
            if !valid_env_name(name) || name.starts_with("PILOTTREE_") {
                return bad(
                    "a variable's name is letters, digits and `_`, and not PilotTree's own",
                );
            }
            if value.len() > 4000 || value.contains('\0') {
                return bad("a variable's value is too long");
            }
        }
        for (name, dir) in &self.cache {
            if !valid_env_name(name) || !valid_cache_name(dir) {
                return bad("a cache is a variable's name and a plain directory name");
            }
        }
        let plain = |tool: &String| {
            !tool.is_empty()
                && tool.len() <= 64
                && tool
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
        };
        if !self.tools.iter().all(plain) {
            return bad("a tool is the name of a program");
        }
        Ok(())
    }
}

/// The setup in effect on a node: the nearest one at or above it, and the
/// node it is defined on.
pub async fn setup_for(
    conn: &mut PgConnection,
    node: Uuid,
) -> ApiResult<Option<(Uuid, SetupDefinition)>> {
    let row = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT s.node_id, s.definition FROM up JOIN session_setup s ON s.node_id = up.id
         ORDER BY up.depth LIMIT 1",
    )
    .bind(node)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| {
        let definition: sqlx::types::Json<SetupDefinition> = row.get("definition");
        (row.get("node_id"), definition.0)
    }))
}

/// A secret a session on a node would be given, and where it is defined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretFor {
    pub id: Uuid,
    pub node: Uuid,
    pub secret: SecretRef,
    pub description: String,
    /// Defined on a node of a production environment: never given to a session.
    pub production: bool,
}

/// Every secret defined at or above a node, nearest first.
pub async fn secrets_above(conn: &mut PgConnection, node: Uuid) -> ApiResult<Vec<SecretFor>> {
    let rows = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, environment, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, n.environment, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT r.id, r.node_id, r.name, r.backend, r.locator, r.description,
                -- As everywhere: a node is of the environment the nearest
                -- node at or above it names, not only of its own.
                node_is_production(r.node_id) AS production
         FROM up JOIN secret_ref r ON r.node_id = up.id
         ORDER BY up.depth, r.name",
    )
    .bind(node)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| SecretFor {
            id: row.get("id"),
            node: row.get("node_id"),
            secret: SecretRef {
                name: row.get("name"),
                backend: row.get("backend"),
                locator: row.get("locator"),
            },
            description: row.get("description"),
            production: row.get("production"),
        })
        .collect())
}

/// The secrets a session of `owner` on `node` is given: of those defined
/// at or above the node, the nearest of each name that is not production's
/// and that the owner is allowed to use where it is defined.
pub fn secrets_given<'a>(
    snapshot: &Snapshot,
    above: &'a [SecretFor],
    owner: Uuid,
    now: OffsetDateTime,
) -> Vec<&'a SecretFor> {
    let mut given: BTreeMap<&str, &SecretFor> = BTreeMap::new();
    for found in above {
        // A session only ever gets what is meant for development.
        if found.production || given.contains_key(found.secret.name.as_str()) {
            continue;
        }
        let request = Request {
            actor: Actor::Human(AccountId(owner)),
            node: NodeId(found.node),
            capability: cap::SECRET_USE,
            now,
        };
        if snapshot
            .evaluate(&request)
            .is_ok_and(|decision| decision.is_allowed())
        {
            given.insert(&found.secret.name, found);
        }
    }
    given.into_values().collect()
}

/// A session as a machine is told of it.
async fn spec_of(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    row: &sqlx::postgres::PgRow,
    now: OffsetDateTime,
) -> ApiResult<SessionSpec> {
    let node: Uuid = row.get("node_id");
    let owner: Uuid = row.get("owner_id");
    let desired: String = row.get("desired");
    let setup = setup_for(conn, node).await?;
    let above = secrets_above(conn, node).await?;
    let base: String = row.get("base");
    let (repository, setup) = match setup {
        Some((setup_node, definition)) => {
            let repository = (!definition.repository_url.is_empty()).then(|| Repository {
                node: setup_node,
                url: definition.repository_url.clone(),
                base: if base.is_empty() {
                    definition.default_branch.clone()
                } else {
                    base
                },
                from: row.get("start_from"),
            });
            let setup = Setup {
                command: definition.command,
                env: definition.env,
                cache: definition.cache,
                database: definition.database,
                tools: definition.tools,
            };
            (repository, setup)
        }
        None => (None, Setup::default()),
    };
    Ok(SessionSpec {
        id: row.get("id"),
        user: row.get("linux_user"),
        name: row.get("name"),
        runtime: row.get("runtime"),
        conversation: row.get("conversation"),
        desired: if desired == "running" {
            Desired::Running
        } else {
            Desired::Stopped
        },
        attempt: u32::try_from(row.get::<i32, _>("attempt")).unwrap_or(1),
        repository,
        branch: row.get("branch"),
        setup,
        secrets: secrets_given(snapshot, &above, owner, now)
            .into_iter()
            .map(|found| found.secret.clone())
            .collect(),
        policy: Some(policy_of(conn, snapshot, row, now).await?),
        author: Some(author_of(
            row.get("owner_display"),
            row.get("owner_email"),
            row.get("owner_username"),
        )),
        context: crate::memory::index_for(conn, snapshot, row, now).await?,
    })
}

/// The name an account's commits are made under on a machine where its
/// Linux user has not set one: the account's own, and its address — or,
/// without one, an address that is nobody's.
fn author_of(display: &str, email: Option<&str>, username: &str) -> Author {
    let plain = |text: &str| -> String {
        text.chars()
            .filter(|c| !c.is_control() && !"<>".contains(*c))
            .collect::<String>()
            .trim()
            .to_owned()
    };
    let name = Some(plain(display))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| plain(username));
    let email = email
        .map(plain)
        .filter(|email| !email.is_empty() && !email.contains(' '))
        .unwrap_or_else(|| format!("{}@users.invalid", system_name(username)));
    Author { name, email }
}

/// What a session's AI may do on its own machine, as the core decides it
/// from the grants, the AI policy and any stop — for the machine to hold
/// the runtime to.
async fn policy_of(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    row: &sqlx::postgres::PgRow,
    now: OffsetDateTime,
) -> ApiResult<SessionPolicy> {
    let facts = SessionFacts {
        owner: AccountId(row.get("owner_id")),
        node: NodeId(row.get("node_id")),
        machine: NodeId(row.get("machine_node_id")),
        watchable: true,
    };
    let gate = |effect| match effect {
        Effect::Allow => Gate::Allow,
        Effect::Approval => Gate::Ask,
        Effect::Deny => Gate::Deny,
    };
    // An owner who can no longer act: neither can their AI.
    let Ok(ai) = snapshot.session_ai(&facts, now) else {
        return Ok(SessionPolicy::default());
    };
    let reason = if ai.halted {
        sqlx::query_scalar::<_, Option<String>>(
            "WITH RECURSIVE up AS (
                 SELECT id, parent_id FROM node WHERE id IN ($1, $2)
                 UNION
                 SELECT n.id, n.parent_id FROM node n JOIN up ON n.id = up.parent_id
             )
             SELECT h.reason FROM ai_halt h JOIN up ON up.id = h.node_id
             WHERE h.lifted_at IS NULL ORDER BY h.set_at DESC LIMIT 1",
        )
        .bind(facts.node.0)
        .bind(facts.machine.0)
        .fetch_optional(conn)
        .await?
        .flatten()
        .unwrap_or_default()
    } else {
        String::new()
    };
    Ok(SessionPolicy {
        shell: gate(ai.shell),
        files: gate(ai.files),
        acts: ai.acts,
        halted: ai.halted,
        reason,
    })
}

const SPEC_COLUMNS: &str = "id, owner_id, node_id, name, runtime, conversation, linux_user, branch, base, start_from, desired, attempt,
    (SELECT a.node_id FROM agent a WHERE a.id = session.agent_id) AS machine_node_id,
    (SELECT o.display_name FROM account o WHERE o.id = session.owner_id) AS owner_display,
    (SELECT o.email FROM account o WHERE o.id = session.owner_id) AS owner_email,
    (SELECT o.username FROM account o WHERE o.id = session.owner_id) AS owner_username";

/// Every session that should exist on a machine. An archived one is not
/// among them: the machine stops it and leaves its files where they are.
pub async fn specs_for(state: &AppState, agent: Uuid) -> ApiResult<Vec<SessionSpec>> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SPEC_COLUMNS} FROM session
         WHERE agent_id = $1 AND desired IN ('running', 'stopped') ORDER BY created_at"
    )))
    .bind(agent)
    .fetch_all(&mut *conn)
    .await?;
    let mut specs = Vec::with_capacity(rows.len());
    for row in &rows {
        specs.push(spec_of(&mut conn, &snapshot, row, now).await?);
    }
    Ok(specs)
}

/// Tells a machine what should exist on it now. A machine that is away is
/// told when it is back.
pub async fn push(state: &AppState, agent: Uuid) {
    if !state.agents.is_online(agent) {
        return;
    }
    match specs_for(state, agent).await {
        Ok(sessions) => {
            if !state.agents.send(agent, Down::Sessions { sessions }) {
                tracing::warn!(%agent, "a machine could not be told of its sessions; it will be at the next change");
            }
        }
        Err(error) => {
            tracing::error!(%agent, error = %error.message, "the sessions of a machine could not be read");
        }
    }
}

/// Tells every machine that hosts sessions and is connected what should
/// exist on it now — and with that, what each session's AI may do.
pub async fn push_all(state: &AppState) {
    let agents: Vec<Uuid> = match sqlx::query_scalar(
        "SELECT DISTINCT agent_id FROM session WHERE desired IN ('running', 'stopped')",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(agents) => agents,
        Err(error) => {
            tracing::error!(%error, "the machines that host sessions could not be listed");
            return;
        }
    };
    for agent in agents {
        push(state, agent).await;
    }
}

/// What a session's AI may do changes with the grants, the AI policy and
/// the stops — and with time, as grants run out. Machines are told when
/// any of the first has changed, and once a minute regardless.
pub async fn policies(state: &AppState) -> ApiResult<()> {
    use std::sync::atomic::Ordering;
    let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM authz_epoch")
        .fetch_one(&state.pool)
        .await?;
    // The minute is folded in, so that either changing counts as a change.
    let stamp = epoch * 100_000 + state.now().unix_timestamp() / 60 % 100_000;
    if state.policies_told.swap(stamp, Ordering::Relaxed) != stamp {
        push_all(state).await;
    }
    Ok(())
}

/// What the server shows for what a machine said, given what was asked.
fn shown(reported: &str, desired: &str) -> Option<&'static str> {
    match (reported, desired) {
        ("starting", "running") => Some("starting"),
        ("running", "running") => Some("running"),
        ("idle", "running") => Some("idle"),
        ("waiting_approval", "running") => Some("waiting_approval"),
        // Its runtime waits for its person to sign in to it: waiting for
        // its person, which is what is kept. What they are to do about it
        // is not kept at all ([`SignIns`]).
        ("sign_in", "running") => Some("idle"),
        ("failed", "running") => Some("failed"),
        // Not running yet: the machine has not got to it.
        ("stopped", "running") => Some("starting"),
        // The runtime ended by itself: that is a stop nobody need undo.
        ("ended", "running") => Some("stopped"),
        // Asked to stop: whatever it still says, it is on its way there.
        (_, "stopped") => Some("stopped"),
        _ => None,
    }
}

/// What sessions' runtimes show their people for signing in — the page to
/// open, a code to type there — as their machines last said. Held in
/// memory by the process the machine is connected to and nowhere else:
/// not in the database, not in the record of events, not in a backup.
/// An entry without a link: the runtime waits, and the machine has not
/// read the page off its screen yet.
#[derive(Default)]
pub struct SignIns(std::sync::Mutex<std::collections::HashMap<Uuid, SignIn>>);

impl SignIns {
    fn set(&self, session: Uuid, shown: Option<SignIn>) {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match shown {
            Some(shown) => held.insert(session, shown),
            None => held.remove(&session),
        };
    }

    /// What a session's runtime shows for signing in, if it waits for that.
    #[must_use]
    pub fn of(&self, session: Uuid) -> Option<SignIn> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
            .cloned()
    }
}

/// What is held of a sign-in from what a machine says of a session that
/// should be running: something only while its runtime waits for one,
/// and of what the machine sent only what is a link and a code.
fn signing_in(status: &SessionStatus, desired: &str) -> Option<SignIn> {
    (status.state == "sign_in" && desired == "running").then(|| {
        status
            .sign_in
            .clone()
            .filter(SignIn::presentable)
            .unwrap_or_default()
    })
}

/// Takes in what a machine says about its sessions. Only its own: a
/// session on another machine is not its to speak of.
pub async fn reported(
    state: &AppState,
    agent: Uuid,
    address: Option<&str>,
    statuses: Vec<SessionStatus>,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let permit = Permit::agent(agent, address.map(str::to_owned));
    for status in statuses.into_iter().take(1000) {
        let mut tx = state.pool.begin().await?;
        let row = sqlx::query(
            "SELECT node_id, state, desired, attempt, name FROM session
             WHERE id = $1 AND agent_id = $2 FOR UPDATE",
        )
        .bind(status.id)
        .bind(agent)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { continue };
        let (before, desired): (String, String) = (row.get("state"), row.get("desired"));
        let attempt = u32::try_from(row.get::<i32, _>("attempt")).unwrap_or(1);
        // About an earlier attempt: the machine has not caught up.
        if status.attempt != attempt {
            continue;
        }
        let Some(after) = shown(&status.state, &desired) else {
            continue;
        };
        let ended = status.state == "ended" && desired == "running";
        // What its runtime shows for signing in, while it waits for that
        // — and only what can be shown as a link and a code; anything
        // else a machine sends in their place is dropped.
        state.sign_ins.set(status.id, signing_in(&status, &desired));
        let detail: String = status.detail.chars().take(1000).collect();
        sqlx::query(
            "UPDATE session SET state = $2, detail = $3, port_base = $4, port_count = $5,
                 disk_bytes = COALESCE($6, disk_bytes), ahead = COALESCE($7, ahead),
                 dirty = COALESCE($8, dirty), limited = $9,
                 activity_at = COALESCE($10, activity_at), reported_at = $11,
                 desired = CASE WHEN $12 THEN 'stopped' ELSE desired END,
                 stopped_at = CASE WHEN $12 THEN $11 ELSE stopped_at END,
                 updated_at = CASE WHEN state <> $2 THEN $11 ELSE updated_at END
             WHERE id = $1",
        )
        .bind(status.id)
        .bind(after)
        .bind(&detail)
        .bind((status.port_base != 0).then_some(i32::from(status.port_base)))
        .bind((status.port_base != 0).then_some(i32::from(status.port_count)))
        .bind(
            status
                .disk_bytes
                .and_then(|bytes| i64::try_from(bytes).ok()),
        )
        .bind(status.ahead.and_then(|ahead| i32::try_from(ahead).ok()))
        .bind(status.dirty)
        .bind(status.limited)
        .bind(status.activity_at)
        .bind(now)
        .bind(ended)
        .execute(&mut *tx)
        .await?;
        let node: Uuid = row.get("node_id");
        let name: String = row.get("name");
        if ended {
            let payload = json!({ "session": status.id, "name": name });
            events::append(
                &mut tx,
                &permit,
                event::SESSION_ENDED,
                Some(node),
                payload,
                now,
            )
            .await?;
        } else if after == "failed" && before != "failed" {
            let payload = json!({ "session": status.id, "name": name, "reason": detail });
            events::append(
                &mut tx,
                &permit,
                event::SESSION_FAILED,
                Some(node),
                payload,
                now,
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

/// A machine says it removed a session's files, or why it could not.
pub async fn purged(
    state: &AppState,
    agent: Uuid,
    address: Option<&str>,
    session: Uuid,
    error: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT node_id, name FROM session
         WHERE id = $1 AND agent_id = $2 AND purge_requested_at IS NOT NULL FOR UPDATE",
    )
    .bind(session)
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(()) };
    if error.is_empty() {
        sqlx::query("DELETE FROM session WHERE id = $1")
            .bind(session)
            .execute(&mut *tx)
            .await?;
        let permit = Permit::agent(agent, address.map(str::to_owned));
        let payload = json!({ "session": session, "name": row.get::<String, _>("name") });
        let node: Uuid = row.get("node_id");
        events::append(
            &mut tx,
            &permit,
            event::SESSION_PURGED,
            Some(node),
            payload,
            now,
        )
        .await?;
    } else {
        let reason: String = error.chars().take(1000).collect();
        sqlx::query("UPDATE session SET purge_error = $2 WHERE id = $1")
            .bind(session)
            .bind(reason)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// What happens to sessions without anyone asking: one left idle too long
/// is stopped, an archived one's files are removed after a while, and a
/// machine that was away when asked to remove files is asked again.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    let settings = settings::load(&mut conn).await?;
    drop(conn);
    let permit = Permit::system(Via::System);
    let mut touched: Vec<Uuid> = Vec::new();

    if settings.work_session_idle_stop_hours > 0 {
        let before = now - Duration::hours(settings.work_session_idle_stop_hours);
        let mut tx = state.pool.begin().await?;
        let rows = sqlx::query(
            "UPDATE session SET desired = 'stopped', state = 'stopped', stopped_at = $1, updated_at = $1
             WHERE desired = 'running' AND state = 'idle' AND COALESCE(activity_at, created_at) < $2
             RETURNING id, node_id, agent_id, name",
        )
        .bind(now)
        .bind(before)
        .fetch_all(&mut *tx)
        .await?;
        for row in &rows {
            let payload = json!({
                "session": row.get::<Uuid, _>("id"),
                "name": row.get::<String, _>("name"),
                "reason": "idle",
            });
            let node: Uuid = row.get("node_id");
            events::append(
                &mut tx,
                &permit,
                event::SESSION_STOPPED,
                Some(node),
                payload,
                now,
            )
            .await?;
            touched.push(row.get("agent_id"));
        }
        tx.commit().await?;
    }

    if settings.work_session_keep_days > 0 {
        let before = now - Duration::days(settings.work_session_keep_days);
        sqlx::query(
            "UPDATE session SET purge_requested_at = $1
             WHERE desired = 'archived' AND purge_requested_at IS NULL AND archived_at < $2",
        )
        .bind(now)
        .bind(before)
        .execute(&state.pool)
        .await?;
    }

    touched.sort_unstable();
    touched.dedup();
    for agent in touched {
        push(state, agent).await;
    }
    send_purges(state, None).await
}

/// Asks machines to remove the files of sessions that are to go — one
/// session, or every one that is waiting.
pub async fn send_purges(state: &AppState, only: Option<Uuid>) -> ApiResult<()> {
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SPEC_COLUMNS}, agent_id FROM session
         WHERE purge_requested_at IS NOT NULL AND ($1::uuid IS NULL OR id = $1)
           AND (purge_sent_at IS NULL OR purge_sent_at < $2 OR id = $1)"
    )))
    .bind(only)
    .bind(now - PURGE_RETRY)
    .fetch_all(&mut *conn)
    .await?;
    // Nothing to remove, most of the time — and before the first start
    // there is not even a tree to decide anything against.
    if rows.is_empty() {
        return Ok(());
    }
    let snapshot = state.snapshot().await?;
    for row in &rows {
        let agent: Uuid = row.get("agent_id");
        if !state.agents.is_online(agent) {
            continue;
        }
        let spec = spec_of(&mut conn, &snapshot, row, now).await?;
        let id = spec.id;
        let purge = Down::SessionPurge {
            session: Box::new(spec),
        };
        if state.agents.send(agent, purge) {
            sqlx::query("UPDATE session SET purge_sent_at = $2 WHERE id = $1")
                .bind(id)
                .bind(now)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}

/// Types an instruction into a session's runtime for its person, and
/// waits for the machine to say that it did. The session must be there
/// and waiting for input: nothing is typed into the middle of a turn.
/// Whether the kind of runtime takes instructions at all is the
/// machine's to say.
pub async fn tell(state: &AppState, session: Uuid, text: &str) -> ApiResult<()> {
    let row = sqlx::query("SELECT agent_id, desired, state FROM session WHERE id = $1")
        .bind(session)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("the session"))?;
    let not_told = |why: &str| ApiError::conflict("not_told", why.to_owned());
    let (desired, shown): (String, String) = (row.get("desired"), row.get("state"));
    if desired != "running" {
        return Err(not_told("the session is not running: start it first"));
    }
    if shown != "idle" {
        return Err(not_told(
            "the session's AI is not waiting for input right now: say it when it is",
        ));
    }
    let Some(text) = pilottree_proto::session::told_line(text) else {
        return Err(ApiError::bad_request(
            "invalid_text",
            "there is nothing to say",
        ));
    };
    let agent: Uuid = row.get("agent_id");
    let request = Uuid::new_v4();
    let answer = state.agents.expect_reveal(request, agent);
    if !state.agents.send(
        agent,
        Down::Tell {
            request,
            session,
            text,
        },
    ) {
        state.agents.forget_reveal(request);
        return Err(not_told(
            "the session's machine cannot be reached right now",
        ));
    }
    match tokio::time::timeout(std::time::Duration::from_secs(20), answer).await {
        Ok(Ok(Ok(_))) => Ok(()),
        Ok(Ok(Err(why))) => Err(ApiError::conflict("not_told", why)),
        _ => {
            state.agents.forget_reveal(request);
            Err(not_told("the session's machine did not answer"))
        }
    }
}

/// The Linux user an account's sessions run as, given to it if it has
/// none yet: `pt-` and what of the username a Linux user's name can hold.
pub async fn linux_user(conn: &mut PgConnection, account: Uuid) -> ApiResult<String> {
    let row = sqlx::query("SELECT username, linux_username FROM account WHERE id = $1 FOR UPDATE")
        .bind(account)
        .fetch_one(&mut *conn)
        .await?;
    if let Some(user) = row.get::<Option<String>, _>("linux_username") {
        return Ok(user);
    }
    let base = system_name(&row.get::<String, _>("username"));
    for number in 1..1000 {
        let candidate = if number == 1 {
            base.clone()
        } else {
            format!("{base}-{number}")
        };
        let taken: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account WHERE linux_username = $1)")
                .bind(&candidate)
                .fetch_one(&mut *conn)
                .await?;
        if !taken {
            sqlx::query("UPDATE account SET linux_username = $2 WHERE id = $1")
                .bind(account)
                .bind(&candidate)
                .execute(&mut *conn)
                .await?;
            return Ok(candidate);
        }
    }
    Err(ApiError::internal(
        "no Linux user name could be found for the account",
    ))
}

/// A username as a Linux user's name: lower case, what is not a letter or
/// a digit as a hyphen, never the names PilotTree itself uses.
#[must_use]
pub fn system_name(username: &str) -> String {
    let mut name = String::new();
    for c in username.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('-') && !name.is_empty() {
            name.push('-');
        }
    }
    let name: String = name.trim_matches('-').chars().take(20).collect();
    let name = name.trim_matches('-');
    if name.is_empty() || name == "agent" || name == "sessions" {
        "pt-user".to_owned()
    } else if name == "x" || name.starts_with("x-") {
        // `pt-x-…` are the users extension modules run as: a person's
        // sessions must never run as one of those.
        format!("pt-user-{name}")
    } else {
        format!("pt-{name}")
    }
}

/// Stops every running session of an account, as when it is disabled.
/// Returns the machines to tell.
pub async fn stop_all_of(
    conn: &mut PgConnection,
    permit: &Permit,
    account: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Vec<Uuid>> {
    let rows = sqlx::query(
        "UPDATE session SET desired = 'stopped', state = 'stopped', stopped_at = $2, updated_at = $2
         WHERE owner_id = $1 AND desired = 'running' RETURNING id, node_id, agent_id, name",
    )
    .bind(account)
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;
    for row in &rows {
        let payload = json!({
            "session": row.get::<Uuid, _>("id"),
            "name": row.get::<String, _>("name"),
            "reason": "account_disabled",
        });
        let node: Uuid = row.get("node_id");
        events::append(
            conn,
            permit,
            event::SESSION_STOPPED,
            Some(node),
            payload,
            now,
        )
        .await?;
    }
    // Every machine the account has anything on, running or not.
    let agents: Vec<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT agent_id FROM session WHERE owner_id = $1")
            .bind(account)
            .fetch_all(conn)
            .await?;
    Ok(agents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_what_a_machine_says_of_a_sign_in_only_a_link_and_a_code_are_held() {
        let said = |state: &str, link: &str, code: &str| SessionStatus {
            state: state.to_owned(),
            sign_in: Some(SignIn {
                link: link.to_owned(),
                code: code.to_owned(),
            }),
            ..SessionStatus::default()
        };
        let page = "https://claude.ai/oauth/authorize?abc";
        let held = signing_in(&said("sign_in", page, ""), "running").unwrap();
        assert_eq!((held.link.as_str(), held.code.as_str()), (page, ""));
        let held = signing_in(
            &said(
                "sign_in",
                "https://auth.openai.com/codex/device",
                "AB12-CD345",
            ),
            "running",
        )
        .unwrap();
        assert_eq!(held.code, "AB12-CD345");
        // Anything else in their place: the session still waits, and
        // there is nothing to send its person to.
        for (link, code) in [
            ("javascript:alert(1)", ""),
            ("http://claude.ai/oauth/authorize", ""),
            ("https://claude.ai/\u{1b}[2J", ""),
            (page, "<script>"),
        ] {
            assert_eq!(
                signing_in(&said("sign_in", link, code), "running"),
                Some(SignIn::default()),
                "{link} {code}"
            );
        }
        let waiting = SessionStatus {
            state: "sign_in".to_owned(),
            ..SessionStatus::default()
        };
        assert_eq!(signing_in(&waiting, "running"), Some(SignIn::default()));
        // A page said to go with any other state is nobody's to open,
        // nor one of a session that is to be stopped.
        for state in [
            "idle",
            "running",
            "waiting_approval",
            "starting",
            "failed",
            "ended",
        ] {
            assert_eq!(
                signing_in(&said(state, page, ""), "running"),
                None,
                "{state}"
            );
        }
        assert_eq!(signing_in(&said("sign_in", page, ""), "stopped"), None);
        // And what is kept of such a session is that it waits for its person.
        assert_eq!(shown("sign_in", "running"), Some("idle"));
        assert_eq!(shown("sign_in", "stopped"), Some("stopped"));
    }

    #[test]
    fn a_username_becomes_a_name_a_linux_user_can_have() {
        assert_eq!(system_name("alice"), "pt-alice");
        assert_eq!(system_name("Mary.Ann O'Neil"), "pt-mary-ann-o-neil");
        assert_eq!(system_name("王小明"), "pt-user");
        assert_eq!(system_name("--"), "pt-user");
        // Never a name an extension module's user could have.
        assert_eq!(system_name("x_y__z"), "pt-user-x-y-z");
        assert_eq!(system_name("X"), "pt-user-x");
        assert_eq!(system_name("xavier"), "pt-xavier");
        // Never the agent's own user or the sessions' group.
        assert_eq!(system_name("agent"), "pt-user");
        assert_eq!(system_name("Sessions"), "pt-user");
        let long = system_name("a-very-long-username-that-goes-on-and-on");
        assert!(long.len() <= 23, "{long}");
        assert!(!long.ends_with('-'));
        for name in [
            "alice",
            "Mary.Ann O'Neil",
            "王小明",
            "a-very-long-username-that-goes-on",
        ] {
            let name = system_name(name);
            let rest = name.strip_prefix("pt-").unwrap();
            assert!(
                rest.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            );
            assert!(rest.starts_with(|c: char| c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn what_a_machine_says_is_read_against_what_was_asked() {
        // Not started yet is not the same as stopped.
        assert_eq!(shown("stopped", "running"), Some("starting"));
        assert_eq!(shown("idle", "running"), Some("idle"));
        assert_eq!(shown("ended", "running"), Some("stopped"));
        // Asked to stop, and the machine has not got to it yet.
        assert_eq!(shown("running", "stopped"), Some("stopped"));
        // Archived: nothing a machine says brings it back.
        assert_eq!(shown("running", "archived"), None);
        assert_eq!(shown("idle", "archived"), None);
        // A state from a newer agent this server does not know.
        assert_eq!(shown("levitating", "running"), None);
    }

    #[test]
    fn commits_are_made_under_the_accounts_own_name() {
        let author = author_of("Alice Example", Some("alice@example.org"), "alice");
        assert_eq!(
            (author.name.as_str(), author.email.as_str()),
            ("Alice Example", "alice@example.org")
        );
        assert!(author.is_valid());
        // No address: one that is nobody's. Nothing an identity may not hold.
        let author = author_of("Bo <root>\nx", None, "Bo.B");
        assert_eq!(
            (author.name.as_str(), author.email.as_str()),
            ("Bo rootx", "pt-bo-b@users.invalid")
        );
        assert!(author.is_valid());
        let author = author_of("  ", Some("not an address"), "cy");
        assert_eq!(
            (author.name.as_str(), author.email.as_str()),
            ("cy", "pt-cy@users.invalid")
        );
    }

    #[test]
    fn a_setup_is_checked_before_it_is_kept() {
        let good = SetupDefinition {
            repository_url: "https://example.org/team/app.git".to_owned(),
            default_branch: "main".to_owned(),
            command: "npm ci".to_owned(),
            env: [("NODE_ENV".to_owned(), "development".to_owned())].into(),
            cache: [("npm_config_cache".to_owned(), "npm".to_owned())].into(),
            database: true,
            tools: vec!["node".to_owned(), "g++".to_owned()],
        };
        assert!(good.validate().is_ok());
        assert!(SetupDefinition::default().validate().is_ok());
        let bad = [
            SetupDefinition {
                repository_url: "ext::sh -c id".to_owned(),
                ..good.clone()
            },
            SetupDefinition {
                repository_url: "--upload-pack=x".to_owned(),
                ..good.clone()
            },
            SetupDefinition {
                default_branch: "-x".to_owned(),
                ..good.clone()
            },
            SetupDefinition {
                env: [("A B".to_owned(), String::new())].into(),
                ..good.clone()
            },
            // Not a name a session's own variables use.
            SetupDefinition {
                env: [("PILOTTREE_HOOK_TOKEN".to_owned(), "x".to_owned())].into(),
                ..good.clone()
            },
            SetupDefinition {
                cache: [("X".to_owned(), "../../etc".to_owned())].into(),
                ..good.clone()
            },
            SetupDefinition {
                tools: vec!["rm -rf /".to_owned()],
                ..good.clone()
            },
        ];
        for setup in bad {
            assert!(setup.validate().is_err(), "{setup:?}");
        }
    }
}
