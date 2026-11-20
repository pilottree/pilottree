//! Service identities — accounts no person is behind — and the tasks
//! that run by themselves as one.
//!
//! Making a service identity and giving one a token is the platform
//! administrator's. Defining a task on a node is for whoever sets the
//! node's AI policy (`check_automation_change`); it grants nothing — what
//! the task's AI may do is what its identity was granted.

use axum::extract::State;
use pilottree_core::authz::{NodeId, VIEW};
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::Duration;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::automation::{self, COLUMNS, FROM};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta};
use crate::state::AppState;
use crate::{accounts, events};

// ───────────────────────── service identities ─────────────────────────

/// The service identities there are.
pub async fn services(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT a.id, a.username, a.display_name, a.status, a.linux_username, a.created_at,
                (SELECT count(*) FROM api_token t WHERE t.account_id = a.id AND t.revoked_at IS NULL) AS tokens,
                (SELECT count(*) FROM automation u WHERE u.service_id = a.id) AS tasks
         FROM account a WHERE a.kind = 'service' ORDER BY lower(a.username)",
    )
    .fetch_all(&state.pool)
    .await?;
    let services: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "username": row.get::<String, _>("username"),
                "display_name": row.get::<String, _>("display_name"),
                "status": row.get::<String, _>("status"),
                "linux_username": row.get::<Option<String>, _>("linux_username"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
                "tokens": row.get::<i64, _>("tokens"),
                "tasks": row.get::<i64, _>("tasks"),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "services": services })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceBody {
    username: String,
    display_name: String,
}

/// Makes a service identity: an account with nothing to sign in with,
/// and nothing granted.
pub async fn create_service(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<ServiceBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let username = accounts::normalize_username(&body.username)?;
    let display_name = accounts::clean_display_name(&body.display_name)?;
    let mut tx = state.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO account (username, display_name, status, kind, created_at)
         VALUES ($1, $2, 'active', 'service', $3) RETURNING id",
    )
    .bind(&username)
    .bind(&display_name)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::http::db_conflict)?;
    events::append(
        &mut tx,
        &permit,
        event::SERVICE_CREATED,
        None,
        json!({ "account": id, "username": username, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id, "username": username })))
}

/// Makes a token of a service identity, for a program outside PilotTree:
/// shown once. It reaches what the identity was granted, narrowed by
/// what the token says — and nothing that takes a person.
pub async fn service_token(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(service): Id,
    Body(body): Body<super::me::TokenBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM account WHERE id = $1 AND status = 'active'")
            .bind(service)
            .fetch_optional(&state.pool)
            .await?;
    if kind.as_deref() != Some("service") {
        return Err(ApiError::not_found("the service identity"));
    }
    super::me::issue_token(&state, service, &permit, &body, meta.now).await
}

// ───────────────────────── tasks ─────────────────────────

fn task_json(row: &PgRow, runs: Vec<Value>) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "name": row.get::<String, _>("name"),
        "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
        "machine": { "agent_id": row.get::<Uuid, _>("agent_id"), "name": row.get::<String, _>("machine_name") },
        "service": { "id": row.get::<Uuid, _>("service_id"), "username": row.get::<String, _>("service_name") },
        "runtime": row.get::<String, _>("runtime"),
        "prompt": row.get::<String, _>("prompt"),
        "every_minutes": row.get::<Option<i32>, _>("every_minutes"),
        "on_event": row.get::<Option<String>, _>("on_event"),
        "max_minutes": row.get::<i32, _>("max_minutes"),
        "recipient": row.get::<Option<Uuid>, _>("recipient_id").map(|id| json!({
            "id": id, "username": row.get::<Option<String>, _>("recipient_name"),
        })),
        "deliver": row.get::<bool, _>("deliver"),
        "enabled": row.get::<bool, _>("enabled"),
        "next_at": opt_rfc3339(row.get("next_at")),
        "updated_by": row.get::<String, _>("updated_by_name"),
        "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        "runs": runs,
    })
}

async fn runs_of(state: &AppState, task: Uuid) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, session_id, cause, state, detail, turn_id, delivery_id, started_at, finished_at
         FROM automation_run WHERE automation_id = $1 ORDER BY seq DESC LIMIT 10",
    )
    .bind(task)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "session": row.get::<Option<Uuid>, _>("session_id"),
                "cause": row.get::<String, _>("cause"),
                "state": row.get::<String, _>("state"),
                "detail": row.get::<String, _>("detail"),
                "turn": row.get::<Option<Uuid>, _>("turn_id"),
                "delivery": row.get::<Option<Uuid>, _>("delivery_id"),
                "started_at": opt_rfc3339(Some(row.get("started_at"))),
                "finished_at": opt_rfc3339(row.get("finished_at")),
            })
        })
        .collect())
}

fn may_change(
    me: &Principal,
    snapshot: &pilottree_core::authz::Snapshot,
    node: Uuid,
    now: time::OffsetDateTime,
) -> bool {
    me.token.is_none()
        && snapshot
            .check_automation_change(me.actor(), NodeId(node), now)
            .is_ok()
}

/// The tasks defined on a node, how their last runs went, and — for
/// whoever may define one — the identities one can run as.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE a.node_id = $1 ORDER BY a.name"
    )))
    .bind(node)
    .fetch_all(&state.pool)
    .await?;
    let mut tasks = Vec::new();
    for row in &rows {
        tasks.push(task_json(row, runs_of(&state, row.get("id")).await?));
    }
    let change = may_change(&me, &snapshot, node, meta.now);
    let services: Vec<Value> = if change {
        sqlx::query("SELECT id, username, display_name FROM account WHERE kind = 'service' AND status = 'active' ORDER BY lower(username)")
            .fetch_all(&state.pool)
            .await?
            .iter()
            .map(|row| json!({ "id": row.get::<Uuid, _>("id"), "username": row.get::<String, _>("username"),
                               "display_name": row.get::<String, _>("display_name") }))
            .collect()
    } else {
        Vec::new()
    };
    // The machines that host sessions, and the kinds of runtime each offers.
    let machines: Vec<Value> = if change {
        sqlx::query("SELECT id, name, limits -> 'sessions' -> 'runtimes' AS runtimes FROM agent WHERE status = 'active' AND limits ? 'sessions' ORDER BY name")
            .fetch_all(&state.pool)
            .await?
            .iter()
            .map(|row| json!({ "agent_id": row.get::<Uuid, _>("id"), "name": row.get::<String, _>("name"),
                               "runtimes": row.get::<Option<sqlx::types::Json<Value>>, _>("runtimes").map(|kinds| kinds.0) }))
            .collect()
    } else {
        Vec::new()
    };
    Ok(axum::Json(json!({
        "tasks": tasks, "services": services, "machines": machines, "can": { "change": change },
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskBody {
    name: String,
    agent_id: Uuid,
    service_id: Uuid,
    runtime: String,
    prompt: String,
    every_minutes: Option<i32>,
    on_event: Option<String>,
    #[serde(default = "thirty")]
    max_minutes: i32,
    recipient_id: Option<Uuid>,
    #[serde(default)]
    deliver: bool,
    #[serde(default = "yes")]
    enabled: bool,
}

fn thirty() -> i32 {
    30
}

fn yes() -> bool {
    true
}

/// Checks what a task is said to be, against what there is.
async fn checked(state: &AppState, body: &TaskBody) -> ApiResult<(String, String)> {
    let invalid = |reason: &str| ApiError::bad_request("invalid_task", reason.to_owned());
    let name = body.name.trim().to_owned();
    let prompt = body.prompt.trim().to_owned();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(invalid("a task has a name of 1 to 80 characters"));
    }
    if prompt.is_empty() || prompt.len() > 4000 {
        return Err(invalid(
            "a task says what the AI is told, in at most 4000 characters",
        ));
    }
    if body.every_minutes.is_none() && body.on_event.is_none() {
        return Err(invalid(
            "a task runs by the clock, by what happens, or both",
        ));
    }
    if body
        .every_minutes
        .is_some_and(|minutes| !(5..=527_040).contains(&minutes))
    {
        return Err(invalid("by the clock is every 5 minutes to every year"));
    }
    if !(1..=720).contains(&body.max_minutes) {
        return Err(invalid("a run is given 1 to 720 minutes"));
    }
    if let Some(kind) = &body.on_event {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM event_type WHERE key = $1)")
                .bind(kind)
                .fetch_one(&state.pool)
                .await?;
        // What a task itself brings about would start it again, for ever.
        let own = ["automation.", "session.", "turn.", "delivery."]
            .iter()
            .any(|prefix| kind.starts_with(prefix));
        if !known || own {
            return Err(invalid(
                "that is not a kind of event a task can be started by",
            ));
        }
    }
    let service: Option<String> =
        sqlx::query_scalar("SELECT kind FROM account WHERE id = $1 AND status = 'active'")
            .bind(body.service_id)
            .fetch_optional(&state.pool)
            .await?;
    if service.as_deref() != Some("service") {
        return Err(invalid("a task runs as a service identity"));
    }
    if let Some(recipient) = body.recipient_id {
        let person: Option<String> =
            sqlx::query_scalar("SELECT kind FROM account WHERE id = $1 AND status = 'active'")
                .bind(recipient)
                .fetch_optional(&state.pool)
                .await?;
        if person.as_deref() != Some("person") {
            return Err(invalid("whoever is told how it went is a person"));
        }
    }
    let machine: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent WHERE id = $1 AND status = 'active')",
    )
    .bind(body.agent_id)
    .fetch_one(&state.pool)
    .await?;
    if !machine || body.runtime.is_empty() || body.runtime.len() > 60 {
        return Err(invalid(
            "a task names the machine it runs on and a kind of runtime",
        ));
    }
    Ok((name, prompt))
}

/// Defines a task on a node.
pub async fn create(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<TaskBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    let permit =
        me.permit_checked(snapshot.check_automation_change(me.actor(), NodeId(node), meta.now))?;
    let (name, prompt) = checked(&state, &body).await?;
    let id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    let seen = automation::newest_event(&mut tx).await?;
    sqlx::query(
        "INSERT INTO automation (id, name, node_id, agent_id, service_id, runtime, prompt, every_minutes, on_event,
             max_minutes, recipient_id, deliver, enabled, next_at, seen_event, updated_by, updated_by_name,
             created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $18)",
    )
    .bind(id)
    .bind(&name)
    .bind(node)
    .bind(body.agent_id)
    .bind(body.service_id)
    .bind(&body.runtime)
    .bind(&prompt)
    .bind(body.every_minutes)
    .bind(&body.on_event)
    .bind(body.max_minutes)
    .bind(body.recipient_id)
    .bind(body.deliver)
    .bind(body.enabled)
    .bind(body.every_minutes.map(|minutes| meta.now + Duration::minutes(i64::from(minutes))))
    .bind(seen)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    // That a task was defined, as whom and started by what. What the AI
    // is told is with the task.
    events::append(
        &mut tx,
        &permit,
        event::AUTOMATION_SAVED,
        Some(node),
        json!({ "automation": id, "name": name, "service": body.service_id, "runtime": body.runtime,
                "every_minutes": body.every_minutes, "on_event": body.on_event, "max_minutes": body.max_minutes,
                "deliver": body.deliver, "enabled": body.enabled, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

/// The task, for whoever may change tasks where it is defined.
async fn changeable(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    now: time::OffsetDateTime,
) -> ApiResult<(PgRow, crate::authz::Permit)> {
    let snapshot = state.snapshot().await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE a.id = $1"
    )))
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, now))
    .ok_or_else(|| ApiError::not_found("the task"))?;
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    let node: Uuid = row.get("node_id");
    let permit =
        me.permit_checked(snapshot.check_automation_change(me.actor(), NodeId(node), now))?;
    Ok((row, permit))
}

/// Changes a task.
pub async fn update(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<TaskBody>,
) -> ApiResult<axum::Json<Value>> {
    let (row, permit) = changeable(&state, &me, id, meta.now).await?;
    let (name, prompt) = checked(&state, &body).await?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE automation SET name = $2, agent_id = $3, service_id = $4, runtime = $5, prompt = $6,
             every_minutes = $7, on_event = $8, max_minutes = $9, recipient_id = $10, deliver = $11, enabled = $12,
             next_at = $13, updated_by = $14, updated_by_name = $15, updated_at = $16 WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(body.agent_id)
    .bind(body.service_id)
    .bind(&body.runtime)
    .bind(&prompt)
    .bind(body.every_minutes)
    .bind(&body.on_event)
    .bind(body.max_minutes)
    .bind(body.recipient_id)
    .bind(body.deliver)
    .bind(body.enabled)
    .bind(body.every_minutes.map(|minutes| meta.now + Duration::minutes(i64::from(minutes))))
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::AUTOMATION_SAVED,
        Some(row.get("node_id")),
        json!({ "automation": id, "name": name, "service": body.service_id, "runtime": body.runtime,
                "every_minutes": body.every_minutes, "on_event": body.on_event, "max_minutes": body.max_minutes,
                "deliver": body.deliver, "enabled": body.enabled, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

/// Removes a task. What its runs did stays where it is.
pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let (row, permit) = changeable(&state, &me, id, meta.now).await?;
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM automation WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::AUTOMATION_DELETED,
        Some(row.get("node_id")),
        json!({ "automation": id, "name": row.get::<String, _>("name"), "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Starts a run of a task now, by hand.
pub async fn run(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    changeable(&state, &me, id, meta.now).await?;
    let run = automation::start(&state, id, "hand", None).await?;
    Ok(axum::Json(json!({ "run": run })))
}
