//! Sessions: starting one, stopping it, looking into it, and the terminal
//! that connects a browser to it.
//!
//! Who may do what is decided by `Snapshot::check_session` and nowhere
//! else. None of it can be done with an API token: a session is used by
//! the person themself.

use std::time::Duration as StdDuration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::http::header::ORIGIN;
use axum::response::Response;
use data_encoding::BASE64;
use pilottree_core::authz::{AccountId, NodeId, SessionAction, SessionFacts, Snapshot, VIEW};
use pilottree_core::builtin::{cap, event};
use pilottree_proto::message::Down;
use pilottree_proto::session::{SessionLimits, Size, valid_ref};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::agents::TermEvent;
use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params};
use crate::sessions::{self, SetupDefinition};
use crate::state::AppState;
use crate::{events, settings};

/// How much a terminal passes to the browser before it tells the machine
/// to send more.
const ACK_EVERY: usize = 32 * 1024;

const COLUMNS: &str = "s.id, s.owner_id, o.username AS owner_name, o.display_name AS owner_display,
    s.node_id, n.name AS node_name, s.agent_id, a.node_id AS machine_node_id, a.name AS machine_name,
    node_is_production(a.node_id) AS machine_production,
    s.name, s.runtime, s.desired, s.state, s.detail, s.watchable, s.branch, s.base,
    s.port_base, s.port_count, s.disk_bytes, s.ahead, s.dirty, s.limited, s.activity_at,
    s.created_at, s.stopped_at, s.archived_at, s.purge_requested_at, s.purge_error, s.attempt";
const FROM: &str = "FROM session s
    JOIN account o ON o.id = s.owner_id
    JOIN node n ON n.id = s.node_id
    JOIN agent a ON a.id = s.agent_id";

pub(crate) fn facts(row: &PgRow) -> SessionFacts {
    SessionFacts {
        owner: AccountId(row.get("owner_id")),
        node: NodeId(row.get("node_id")),
        machine: NodeId(row.get("machine_node_id")),
        watchable: row.get("watchable"),
    }
}

fn session_json(
    state: &AppState,
    snapshot: &Snapshot,
    me: &Principal,
    row: &PgRow,
    now: OffsetDateTime,
) -> Value {
    let facts = facts(row);
    let may = |action| {
        snapshot
            .check_session(me.actor(), &facts, action, now)
            .is_ok()
            && me.token.is_none()
    };
    let desired: String = row.get("desired");
    let running = desired == "running";
    let archived = desired == "archived";
    let online = state.agents.is_online(row.get("agent_id"));
    let purging = row
        .get::<Option<OffsetDateTime>, _>("purge_requested_at")
        .is_some();
    // What its runtime shows for signing in: for the person whose session
    // it is, signed in here themselves, while the machine that said so is
    // there. Nobody else is sent to sign in to someone's runtime.
    let sign_in = (facts.owner.0 == me.account && me.token.is_none() && running && online)
        .then(|| state.sign_ins.of(row.get("id")))
        .flatten()
        .filter(|_| row.get::<String, _>("state") == "idle");
    json!({
        "id": row.get::<Uuid, _>("id"),
        "name": row.get::<String, _>("name"),
        "owner": {
            "id": row.get::<Uuid, _>("owner_id"),
            "username": row.get::<String, _>("owner_name"),
            "display_name": row.get::<String, _>("owner_display"),
        },
        "mine": facts.owner.0 == me.account,
        "node_id": row.get::<Uuid, _>("node_id"),
        "node_name": row.get::<String, _>("node_name"),
        "agent_id": row.get::<Uuid, _>("agent_id"),
        "machine_node_id": row.get::<Uuid, _>("machine_node_id"),
        "machine_name": row.get::<String, _>("machine_name"),
        "machine_online": online,
        // The session has a shell beside what is live there: said, not refused.
        "machine_production": row.get::<bool, _>("machine_production"),
        "runtime": row.get::<String, _>("runtime"),
        "desired": desired,
        "state": row.get::<String, _>("state"),
        "sign_in": sign_in.map(|shown| json!({ "link": shown.link, "code": shown.code })),
        "detail": row.get::<String, _>("detail"),
        "watchable": row.get::<bool, _>("watchable"),
        "branch": row.get::<String, _>("branch"),
        "base": row.get::<String, _>("base"),
        "port_base": row.get::<Option<i32>, _>("port_base"),
        "port_count": row.get::<Option<i32>, _>("port_count"),
        "disk_bytes": row.get::<Option<i64>, _>("disk_bytes"),
        "ahead": row.get::<Option<i32>, _>("ahead"),
        "dirty": row.get::<Option<bool>, _>("dirty"),
        "limited": row.get::<bool, _>("limited"),
        "activity_at": opt_rfc3339(row.get("activity_at")),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "stopped_at": opt_rfc3339(row.get("stopped_at")),
        "archived_at": opt_rfc3339(row.get("archived_at")),
        "purging": purging,
        "purge_error": row.get::<Option<String>, _>("purge_error"),
        // What the caller may do with it now; each is decided again when done.
        "can": {
            "attach": running && online && may(SessionAction::Attach),
            "watch": running && online && may(SessionAction::Watch),
            "start": !running && !archived && may(SessionAction::Start),
            "stop": running && may(SessionAction::Stop),
            "archive": !archived && may(SessionAction::Archive),
            "purge": archived && !purging && may(SessionAction::Purge),
            "configure": may(SessionAction::Configure),
        },
    })
}

pub(crate) async fn load(conn: &mut PgConnection, id: Uuid, lock: bool) -> ApiResult<PgRow> {
    let suffix = if lock { " FOR UPDATE OF s" } else { "" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE s.id = $1{suffix}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the session"))
}

/// Whether the caller may know the session exists: it is theirs, or they
/// see the node it is about.
pub(crate) fn visible(
    snapshot: &Snapshot,
    me: &Principal,
    row: &PgRow,
    now: OffsetDateTime,
) -> bool {
    row.get::<Uuid, _>("owner_id") == me.account
        || me.allowed(snapshot, row.get("node_id"), VIEW, now)
}

#[derive(Deserialize)]
pub struct ListQuery {
    /// Sessions about this node and below.
    node: Option<Uuid>,
    #[serde(default)]
    mine: bool,
    #[serde(default)]
    archived: bool,
}

pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM}
         WHERE ($1 OR s.desired <> 'archived') AND (NOT $2 OR s.owner_id = $3)
         ORDER BY s.created_at DESC LIMIT 2000"
    )))
    .bind(query.archived)
    .bind(query.mine)
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let sessions: Vec<Value> = rows
        .iter()
        .filter(|row| visible(&snapshot, &me, row, meta.now))
        .filter(|row| {
            query.node.is_none_or(|node| {
                snapshot.is_at_or_below(NodeId(row.get("node_id")), NodeId(node))
            })
        })
        .map(|row| session_json(&state, &snapshot, &me, row, meta.now))
        .collect();
    Ok(axum::Json(json!({ "sessions": sessions })))
}

pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = load(&mut conn, id, false).await?;
    if !visible(&snapshot, &me, &row, meta.now) {
        return Err(ApiError::not_found("the session"));
    }
    let mut session = session_json(&state, &snapshot, &me, &row, meta.now);
    // What else there is to know of one session: what it is for, whose
    // work touches the same files, what of it waits to be merged, and
    // whether what it serves can be looked at.
    session["work_items"] =
        json!(super::work::items_of(&mut conn, &me, &snapshot, "session", id, meta.now).await?);
    drop(conn);
    session["overlaps"] =
        json!(super::timeline::overlaps(&state, &me, &snapshot, id, meta.now).await?);
    let counts = sqlx::query(
        "SELECT (SELECT count(*) FROM turn WHERE session_id = $1) AS turns,
                (SELECT count(*) FROM turn WHERE session_id = $1 AND delivery_id IS NULL
                    AND head_commit <> base_commit) AS undelivered",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;
    session["turns"] = json!(counts.get::<i64, _>("turns"));
    session["undelivered_turns"] = json!(counts.get::<i64, _>("undelivered"));
    let open = sqlx::query(
        "SELECT id, state, title FROM delivery WHERE session_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    session["delivery"] = open.map_or(Value::Null, |open| {
        json!({
            "id": open.get::<Uuid, _>("id"),
            "state": open.get::<String, _>("state"),
            "title": open.get::<String, _>("title"),
        })
    });
    let may = |action| {
        me.token.is_none()
            && snapshot
                .check_session(me.actor(), &facts(&row), action, meta.now)
                .is_ok()
    };
    let archived = row.get::<String, _>("desired") == "archived";
    // Its work handed to someone, and the work it carries on.
    let given = sqlx::query(
        "SELECT id, state, to_name, taken_by_name, error FROM handover WHERE session_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let handed = given.as_ref().is_some_and(|given| {
        matches!(
            given.get::<String, _>("state").as_str(),
            "sending" | "ready"
        )
    });
    session["handover"] = given.map_or(Value::Null, |given| {
        json!({
            "id": given.get::<Uuid, _>("id"),
            "state": given.get::<String, _>("state"),
            "to": given.get::<Option<String>, _>("to_name"),
            "taken_by": given.get::<Option<String>, _>("taken_by_name"),
            "error": given.get::<String, _>("error"),
        })
    });
    let carried = sqlx::query(
        "SELECT h.id, h.from_name, h.session_name FROM session s JOIN handover h ON h.id = s.handover_id WHERE s.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    session["carries_on"] = carried.map_or(Value::Null, |carried| {
        json!({
            "id": carried.get::<Uuid, _>("id"),
            "from": carried.get::<String, _>("from_name"),
            "session_name": carried.get::<String, _>("session_name"),
        })
    });
    session["can"]["hand_over"] = json!(!archived && !handed && may(SessionAction::Attach));
    session["can"]["deliver"] = json!(!archived && may(SessionAction::Attach));
    session["can"]["preview"] = json!(
        !archived
            && state.config.preview.is_some()
            && me.session.is_some()
            && may(SessionAction::Watch)
    );
    session["previews"] = json!(state.config.preview.is_some());
    Ok(axum::Json(session))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewBody {
    /// One of the session's own ports.
    port: i32,
}

/// Opens what a session serves on one of its ports: for whoever may look
/// at the session, from the console they are signed in to. Returns an
/// address, at the preview's own origin, that works once.
pub async fn preview(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<PreviewBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = load(&mut conn, id, false).await?;
    drop(conn);
    if !visible(&snapshot, &me, &row, meta.now) {
        return Err(ApiError::not_found("the session"));
    }
    let checked = snapshot.check_session(me.actor(), &facts(&row), SessionAction::Watch, meta.now);
    let permit = me.permit_checked(checked)?;
    // It ends with the sign-in it was opened from: there must be one.
    let Some(login) = me.session else {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    };
    if row.get::<String, _>("desired") == "archived" {
        return Err(ApiError::conflict(
            "session_archived",
            "the session is archived: it serves nothing",
        ));
    }
    let url = crate::preview::open(&state, &permit, me.account, login, &row, body.port).await?;
    Ok(axum::Json(json!({ "url": url })))
}

#[derive(Deserialize)]
pub struct OptionsQuery {
    node: Uuid,
}

/// What a new session about a node could be: the machines the caller may
/// use and what each offers, and what the session would be given.
pub async fn options(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<OptionsQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, query.node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(
        "SELECT a.id, a.node_id, a.name, a.limits, node_is_production(a.node_id) AS production
         FROM agent a WHERE a.status = 'active' ORDER BY a.name",
    )
    .fetch_all(&mut *conn)
    .await?;
    let machines: Vec<Value> = rows
        .iter()
        .filter_map(|row| {
            let limits: sqlx::types::Json<Value> = row.get("limits");
            let offered: SessionLimits =
                serde_json::from_value(limits.0.get("sessions")?.clone()).ok()?;
            let machine: Uuid = row.get("node_id");
            me.allowed(&snapshot, machine, cap::SESSION_MANAGE, meta.now)
                .then(|| {
                    json!({
                        "agent_id": row.get::<Uuid, _>("id"),
                        "node_id": machine,
                        "name": row.get::<String, _>("name"),
                        "online": state.agents.is_online(row.get("id")),
                        "production": row.get::<bool, _>("production"),
                        "isolation": offered.isolation,
                        "runtimes": offered.runtimes,
                        "database": offered.database,
                        "secret_backends": offered.secret_backends,
                        "limited": offered.limited,
                    })
                })
        })
        .collect();
    let setup = sessions::setup_for(&mut conn, query.node).await?;
    let above = sessions::secrets_above(&mut conn, query.node).await?;
    let secrets: Vec<String> = sessions::secrets_given(&snapshot, &above, me.account, meta.now)
        .into_iter()
        .map(|found| found.secret.name.clone())
        .collect();
    let limit = settings::load(&mut conn).await?.work_sessions_per_account;
    let running: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session WHERE owner_id = $1 AND desired = 'running'",
    )
    .bind(me.account)
    .fetch_one(&mut *conn)
    .await?;
    Ok(axum::Json(json!({
        "allowed": me.token.is_none() && me.allowed(&snapshot, query.node, cap::SESSION_MANAGE, meta.now),
        "machines": machines,
        "setup": setup.map(|(node, definition)| json!({ "node_id": node, "definition": definition })),
        "secrets": secrets,
        "running": running,
        "limit": limit,
    })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    node_id: Uuid,
    agent_id: Uuid,
    name: String,
    runtime: String,
    /// The branch to start from, when not the setup's own.
    #[serde(default)]
    base: String,
    /// The work item it is for, if any.
    #[serde(default)]
    work_item: Option<Uuid>,
    /// The handover it carries on, if any: it begins at that branch.
    #[serde(default)]
    handover: Option<Uuid>,
}

async fn within_limit(conn: &mut PgConnection, account: Uuid) -> ApiResult<()> {
    let limit = settings::load(conn).await?.work_sessions_per_account;
    let running: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session WHERE owner_id = $1 AND desired = 'running'",
    )
    .bind(account)
    .fetch_one(conn)
    .await?;
    if running >= limit {
        return Err(ApiError::conflict(
            "too_many_sessions",
            format!("an account may have {limit} sessions running at once: stop one first"),
        ));
    }
    Ok(())
}

pub async fn create(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<CreateBody>,
) -> ApiResult<axum::Json<Value>> {
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a name is 1 to 120 characters",
        ));
    }
    if !body.base.is_empty() && !valid_ref(&body.base) {
        return Err(ApiError::bad_request(
            "invalid_branch",
            "that is not a branch's name",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let agent = sqlx::query("SELECT node_id, status, limits FROM agent WHERE id = $1")
        .bind(body.agent_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("the machine"))?;
    let machine: Uuid = agent.get("node_id");
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(body.node_id)) {
        return Err(ApiError::not_found("the node"));
    }
    let facts = SessionFacts {
        owner: AccountId(me.account),
        node: NodeId(body.node_id),
        machine: NodeId(machine),
        watchable: true,
    };
    let permit = me.permit_checked(snapshot.check_session(
        me.actor(),
        &facts,
        SessionAction::Create,
        meta.now,
    ))?;

    let limits: sqlx::types::Json<Value> = agent.get("limits");
    let offered: Option<SessionLimits> = limits
        .0
        .get("sessions")
        .and_then(|value| serde_json::from_value(value.clone()).ok());
    let offered = offered
        .filter(|_| agent.get::<String, _>("status") == "active")
        .ok_or_else(|| {
            ApiError::conflict(
                "no_sessions_here",
                "that machine does not host sessions: its own configuration decides that",
            )
        })?;
    if !offered
        .runtimes
        .iter()
        .any(|runtime| runtime.key == body.runtime)
    {
        return Err(ApiError::bad_request(
            "unknown_runtime",
            "that machine does not offer this kind of runtime",
        ));
    }
    within_limit(&mut tx, me.account).await?;
    // Work taken over from someone begins where they left it, and goes
    // back to where theirs would have.
    let carried = match body.handover {
        Some(handover) => Some(
            crate::handover::take(&mut tx, &me, &snapshot, handover, body.node_id, meta.now)
                .await?,
        ),
        None => None,
    };
    let (base, start_from) = match &carried {
        Some(taken) => (taken.base.clone(), taken.branch.clone()),
        None => (body.base.clone(), String::new()),
    };

    let user = sessions::linux_user(&mut tx, me.account).await?;
    let id = Uuid::new_v4();
    let short = &id.simple().to_string()[..8];
    let branch = format!("pt/{}/{short}", user.trim_start_matches("pt-"));
    sqlx::query(
        "INSERT INTO session (id, owner_id, node_id, agent_id, name, runtime, conversation, linux_user,
             branch, base, desired, state, created_at, updated_at, activity_at, start_from, handover_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'running', 'starting', $11, $11, $11, $12, $13)",
    )
    .bind(id)
    .bind(me.account)
    .bind(body.node_id)
    .bind(body.agent_id)
    .bind(&name)
    .bind(&body.runtime)
    .bind(Uuid::new_v4().to_string())
    .bind(&user)
    .bind(&branch)
    .bind(&base)
    .bind(meta.now)
    .bind(&start_from)
    .bind(body.handover)
    .execute(&mut *tx)
    .await?;
    let payload = json!({
        "session": id, "name": name, "runtime": body.runtime, "machine": machine, "user": user,
        "handover": body.handover,
    });
    events::append(
        &mut tx,
        &permit,
        event::SESSION_CREATED,
        Some(body.node_id),
        payload,
        meta.now,
    )
    .await?;
    if let Some(item) = body.work_item {
        super::work::link_in(&mut tx, &me, &snapshot, item, "session", id, meta.now).await?;
    }
    if let Some(taken) = &carried {
        crate::handover::taken(&mut tx, &me, &permit, taken, id, meta.now).await?;
    }
    let row = load(&mut tx, id, false).await?;
    tx.commit().await?;
    sessions::push(&state, body.agent_id).await;
    Ok(axum::Json(session_json(
        &state, &snapshot, &me, &row, meta.now,
    )))
}

#[derive(Deserialize)]
pub struct PatchBody {
    name: Option<String>,
    watchable: Option<bool>,
}

pub async fn patch(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<PatchBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    if !visible(&snapshot, &me, &row, meta.now) {
        return Err(ApiError::not_found("the session"));
    }
    let permit = me.permit_checked(snapshot.check_session(
        me.actor(),
        &facts(&row),
        SessionAction::Configure,
        meta.now,
    ))?;
    let name = match body.name.as_deref().map(str::trim) {
        Some(name) if name.is_empty() || name.chars().count() > 120 => {
            return Err(ApiError::bad_request(
                "invalid_name",
                "a name is 1 to 120 characters",
            ));
        }
        Some(name) => name.to_owned(),
        None => row.get("name"),
    };
    let watchable = body.watchable.unwrap_or_else(|| row.get("watchable"));
    sqlx::query("UPDATE session SET name = $2, watchable = $3, updated_at = $4 WHERE id = $1")
        .bind(id)
        .bind(&name)
        .bind(watchable)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "session": id, "name": name, "watchable": watchable });
    let node: Uuid = row.get("node_id");
    events::append(
        &mut tx,
        &permit,
        event::SESSION_UPDATED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    let row = load(&mut tx, id, false).await?;
    tx.commit().await?;
    Ok(axum::Json(session_json(
        &state, &snapshot, &me, &row, meta.now,
    )))
}

/// One of the three things that change whether a session runs.
async fn change(
    state: &AppState,
    me: &Principal,
    now: OffsetDateTime,
    id: Uuid,
    action: SessionAction,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    if !visible(&snapshot, me, &row, now) {
        return Err(ApiError::not_found("the session"));
    }
    let permit =
        me.permit_checked(snapshot.check_session(me.actor(), &facts(&row), action, now))?;
    let desired: String = row.get("desired");
    let (query, kind) = match (action, desired.as_str()) {
        (_, "archived") => {
            return Err(ApiError::conflict(
                "archived",
                "the session is archived: it can only be removed",
            ));
        }
        (SessionAction::Start, "running") => {
            return Err(ApiError::conflict("already_running", "the session is running already"));
        }
        (SessionAction::Stop, "stopped") => {
            return Err(ApiError::conflict("already_stopped", "the session is stopped already"));
        }
        (SessionAction::Start, _) => {
            within_limit(&mut tx, row.get("owner_id")).await?;
            (
                "UPDATE session SET desired = 'running', state = 'starting', detail = '',
                     attempt = attempt + 1, activity_at = $2, updated_at = $2 WHERE id = $1",
                event::SESSION_STARTED,
            )
        }
        (SessionAction::Stop, _) => (
            "UPDATE session SET desired = 'stopped', state = 'stopped', stopped_at = $2, updated_at = $2
             WHERE id = $1",
            event::SESSION_STOPPED,
        ),
        _ => (
            "UPDATE session SET desired = 'archived', state = 'archived', archived_at = $2,
                 stopped_at = COALESCE(stopped_at, $2), updated_at = $2 WHERE id = $1",
            event::SESSION_ARCHIVED,
        ),
    };
    sqlx::query(query)
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "session": id, "name": row.get::<String, _>("name") });
    let node: Uuid = row.get("node_id");
    events::append(&mut tx, &permit, kind, Some(node), payload, now).await?;
    let after = load(&mut tx, id, false).await?;
    tx.commit().await?;
    sessions::push(state, row.get("agent_id")).await;
    Ok(axum::Json(session_json(state, &snapshot, me, &after, now)))
}

pub async fn start(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    change(&state, &me, meta.now, id, SessionAction::Start).await
}

pub async fn stop(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    change(&state, &me, meta.now, id, SessionAction::Stop).await
}

pub async fn archive(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    change(&state, &me, meta.now, id, SessionAction::Archive).await
}

#[derive(Deserialize)]
pub struct PurgeQuery {
    /// Remove it although it holds work that is nowhere else.
    #[serde(default)]
    force: bool,
}

/// Removes an archived session's files from its machine. Its branch stays
/// in the person's copy of the repository.
pub async fn purge(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Params(query): Params<PurgeQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    if !visible(&snapshot, &me, &row, meta.now) {
        return Err(ApiError::not_found("the session"));
    }
    // The permission is used for the request; the event is the machine's,
    // when the files are really gone.
    let _permit = me.permit_checked(snapshot.check_session(
        me.actor(),
        &facts(&row),
        SessionAction::Purge,
        meta.now,
    ))?;
    if row.get::<String, _>("desired") != "archived" {
        return Err(ApiError::conflict(
            "not_archived",
            "archive the session first: only an archived session's files are removed",
        ));
    }
    let dirty = row.get::<Option<bool>, _>("dirty").unwrap_or(false);
    let ahead = row.get::<Option<i32>, _>("ahead").unwrap_or(0);
    if dirty && !query.force {
        return Err(ApiError::conflict(
            "uncommitted_work",
            "the working directory holds changes that were never committed: they would be lost",
        )
        .with_details(json!({ "dirty": dirty, "ahead": ahead })));
    }
    sqlx::query("UPDATE session SET purge_requested_at = $2, purge_sent_at = NULL, purge_error = NULL WHERE id = $1")
        .bind(id)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    sessions::send_purges(&state, Some(id)).await?;
    let online = state.agents.is_online(row.get("agent_id"));
    Ok(axum::Json(
        json!({ "requested": true, "machine_online": online }),
    ))
}

// ───────────────────────── the terminal ─────────────────────────

#[derive(Deserialize)]
pub struct TerminalQuery {
    /// `write` (the default, for one's own session) or `watch`.
    #[serde(default)]
    mode: String,
    #[serde(default)]
    cols: u16,
    #[serde(default)]
    rows: u16,
}

/// What a browser may say on a terminal's connection besides typing.
#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum FromBrowser {
    Resize { cols: u16, rows: u16 },
}

/// Whether a terminal may be (or stay) open: the session is still to run,
/// and the person still allowed.
async fn may_open(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    action: SessionAction,
    now: OffsetDateTime,
) -> ApiResult<PgRow> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = load(&mut conn, id, false).await?;
    if !visible(&snapshot, me, &row, now) {
        return Err(ApiError::not_found("the session"));
    }
    snapshot.check_session(me.actor(), &facts(&row), action, now)?;
    if row.get::<String, _>("desired") != "running" {
        return Err(ApiError::conflict(
            "not_running",
            "the session is not running",
        ));
    }
    Ok(row)
}

/// A terminal on a session, as a WebSocket: binary messages are what is
/// typed and what is shown; a text message is a resize, or the reason it
/// closed.
pub async fn terminal(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Params(query): Params<TerminalQuery>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> ApiResult<Response> {
    // A WebSocket is not held to the same-origin rule by the browser: a
    // page anywhere could open one with this person's cookie. It must
    // come from the console itself.
    let from_console = headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|origin| origin.eq_ignore_ascii_case(&state.config.public_origin));
    if !from_console {
        return Err(ApiError::forbidden(
            "cross_site",
            "a terminal can only be opened from the console",
        ));
    }
    let (Some(login), None) = (me.session, &me.token) else {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "a terminal cannot be opened with an API token",
        ));
    };
    let write = query.mode != "watch";
    let action = if write {
        SessionAction::Attach
    } else {
        SessionAction::Watch
    };
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = load(&mut conn, id, false).await?;
    drop(conn);
    if !visible(&snapshot, &me, &row, meta.now) {
        return Err(ApiError::not_found("the session"));
    }
    let permit =
        me.permit_checked(snapshot.check_session(me.actor(), &facts(&row), action, meta.now))?;
    if row.get::<String, _>("desired") != "running" {
        return Err(ApiError::conflict(
            "not_running",
            "the session is not running",
        ));
    }
    let agent: Uuid = row.get("agent_id");
    if !state.agents.is_online(agent) {
        return Err(ApiError::conflict(
            "machine_offline",
            "the machine the session is on cannot be reached",
        ));
    }
    let kind = if write {
        event::SESSION_ATTACHED
    } else {
        event::SESSION_WATCHED
    };
    let payload = json!({
        "session": id,
        "name": row.get::<String, _>("name"),
        "owner": row.get::<Uuid, _>("owner_id"),
    });
    let mut tx = state.pool.begin().await?;
    events::append(
        &mut tx,
        &permit,
        kind,
        Some(row.get("node_id")),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;

    let size = Size {
        cols: if query.cols == 0 { 120 } else { query.cols },
        rows: if query.rows == 0 { 32 } else { query.rows },
    }
    .clamped();
    Ok(upgrade
        .max_message_size(256 * 1024)
        .on_upgrade(move |socket| relay(state, socket, me, login, id, agent, action, size)))
}

async fn close(socket: &mut WebSocket, reason: &str) {
    let text = json!({ "t": "closed", "reason": reason }).to_string();
    let _ = socket.send(Message::Text(text.into())).await;
    let _ = socket.send(Message::Close(None)).await;
}

/// Whether the person is still signed in on the device the terminal was
/// opened from. Typing in a terminal counts as using it.
async fn still_signed_in(state: &AppState, login: Uuid, now: OffsetDateTime) -> bool {
    sqlx::query_scalar::<_, Uuid>(
        "UPDATE login_session s SET last_seen_at = $2 FROM account a
         WHERE s.id = $1 AND a.id = s.account_id AND a.status = 'active'
           AND s.revoked_at IS NULL AND s.expires_at > $2 RETURNING s.id",
    )
    .bind(login)
    .bind(now)
    .fetch_optional(&state.pool)
    .await
    .is_ok_and(|found| found.is_some())
}

#[allow(clippy::too_many_arguments)]
async fn relay(
    state: AppState,
    mut socket: WebSocket,
    me: Principal,
    login: Uuid,
    session: Uuid,
    agent: Uuid,
    action: SessionAction,
    size: Size,
) {
    let write = action == SessionAction::Attach;
    let Some(to_agent) = state.agents.sender(agent) else {
        return close(&mut socket, "the machine cannot be reached").await;
    };
    let term = Uuid::new_v4();
    let mut stream = state.agents.open_term(term, agent);
    let open = Down::TermOpen {
        term,
        session,
        size,
        write,
    };
    let mut reason = "closed";
    if to_agent.send(open).await.is_ok() {
        let mut recheck = tokio::time::interval(StdDuration::from_secs(
            state.config.terminal_recheck_seconds,
        ));
        recheck.tick().await;
        let mut unacked = 0usize;
        loop {
            tokio::select! {
                event = stream.events.recv() => match event {
                    Some(TermEvent::Output(bytes)) => {
                        let count = bytes.len();
                        if socket.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                        stream.written(count);
                        unacked += count;
                        // The machine sends no more than a window ahead of
                        // what the browser has taken.
                        if unacked >= ACK_EVERY || stream.events.is_empty() {
                            let ack = Down::TermAck { term, bytes: unacked as u64 };
                            unacked = 0;
                            if to_agent.send(ack).await.is_err() {
                                reason = "the machine cannot be reached";
                                break;
                            }
                        }
                    }
                    Some(TermEvent::Closed(why)) => {
                        close(&mut socket, &why).await;
                        state.agents.forget_term(term);
                        return;
                    }
                    None => break,
                },
                message = socket.recv() => {
                    let down = match message {
                        Some(Ok(Message::Binary(data))) if write => Down::TermInput {
                            term,
                            data: BASE64.encode(&data),
                        },
                        Some(Ok(Message::Text(text))) => match serde_json::from_str(text.as_str()) {
                            Ok(FromBrowser::Resize { cols, rows }) => Down::TermResize {
                                term,
                                size: Size { cols, rows }.clamped(),
                            },
                            Err(_) => continue,
                        },
                        Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                        Some(Ok(_)) => continue,
                    };
                    if to_agent.send(down).await.is_err() {
                        reason = "the machine cannot be reached";
                        break;
                    }
                }
                _ = recheck.tick() => {
                    // A terminal can stay open for days. What allowed it
                    // may not last as long.
                    let now = state.now();
                    if !still_signed_in(&state, login, now).await {
                        reason = "signed out";
                        break;
                    }
                    if may_open(&state, &me, session, action, now).await.is_err() {
                        reason = "no longer allowed, or the session was stopped";
                        break;
                    }
                }
            }
        }
        let _ = to_agent.send(Down::TermClose { term }).await;
    } else {
        reason = "the machine cannot be reached";
    }
    state.agents.forget_term(term);
    close(&mut socket, reason).await;
}

// ───────────────────────── what a node's sessions are given ─────────────────────────

pub async fn get_setup(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let own: Option<sqlx::types::Json<SetupDefinition>> =
        sqlx::query_scalar("SELECT definition FROM session_setup WHERE node_id = $1")
            .bind(node)
            .fetch_optional(&mut *conn)
            .await?;
    let effective = sessions::setup_for(&mut conn, node).await?;
    Ok(axum::Json(json!({
        "own": own.map(|definition| definition.0),
        "effective": effective.map(|(from, definition)| json!({ "node_id": from, "definition": definition })),
        "can_manage": me.allowed(&snapshot, node, cap::NODE_MANAGE, meta.now),
    })))
}

/// The machines with a session that a change to a node's setup could reach.
async fn machines_below(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    node: Uuid,
) -> ApiResult<Vec<Uuid>> {
    let rows =
        sqlx::query("SELECT DISTINCT agent_id, node_id FROM session WHERE desired <> 'archived'")
            .fetch_all(conn)
            .await?;
    let mut agents: Vec<Uuid> = rows
        .iter()
        .filter(|row| snapshot.is_at_or_below(NodeId(row.get("node_id")), NodeId(node)))
        .map(|row| row.get("agent_id"))
        .collect();
    agents.sort_unstable();
    agents.dedup();
    Ok(agents)
}

fn not_with_a_token(me: &crate::authz::Principal) -> ApiResult<()> {
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    Ok(())
}

pub async fn put_setup(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(definition): Body<SetupDefinition>,
) -> ApiResult<axum::Json<Value>> {
    // Its command is run in the sessions other people start here, as
    // them: said by a person at the console with identity confirmed, as a
    // node's deployment commands are — never by a token.
    not_with_a_token(&me)?;
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, node, cap::NODE_MANAGE, meta.now)?;
    definition.validate()?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO session_setup (node_id, definition, updated_at, updated_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (node_id) DO UPDATE SET definition = EXCLUDED.definition,
             updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by",
    )
    .bind(node)
    .bind(sqlx::types::Json(&definition))
    .bind(meta.now)
    .bind(me.account)
    .execute(&mut *tx)
    .await?;
    // What it holds is configuration, not secrets, and belongs in the record.
    let payload = json!({ "definition": definition });
    events::append(
        &mut tx,
        &permit,
        event::SESSION_SETUP_SAVED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    let agents = machines_below(&mut tx, &snapshot, node).await?;
    tx.commit().await?;
    for agent in agents {
        sessions::push(&state, agent).await;
    }
    Ok(axum::Json(json!({ "definition": definition })))
}

pub async fn delete_setup(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    // Taking one away leaves the one above it in force: a change of what
    // runs in people's sessions all the same.
    not_with_a_token(&me)?;
    let snapshot = state.snapshot().await?;
    let permit = me.permit_node(&snapshot, node, cap::NODE_MANAGE, meta.now)?;
    let mut tx = state.pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM session_setup WHERE node_id = $1")
        .bind(node)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::not_found("a setup on this node"));
    }
    events::append(
        &mut tx,
        &permit,
        event::SESSION_SETUP_DELETED,
        Some(node),
        json!({}),
        meta.now,
    )
    .await?;
    let agents = machines_below(&mut tx, &snapshot, node).await?;
    tx.commit().await?;
    for agent in agents {
        sessions::push(&state, agent).await;
    }
    Ok(axum::Json(json!({ "deleted": true })))
}
