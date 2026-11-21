//! Tasks that run by themselves (SPEC §19): an AI session started by the
//! clock, or by something that happened, with nobody at its terminal —
//! told one thing, given so long, stopped, and its person told how it
//! went.
//!
//! A task runs as a service identity: an account no person is behind,
//! which never signs in and is granted what it may do like any account.
//! Nothing here widens that. Its session is a session like any other —
//! the core is asked whether that identity may have one there, the
//! machine runs it as a Linux user of that identity's own, the node's AI
//! policy governs its AI, every turn is recorded — and what it changed
//! goes nowhere by itself: at most it is submitted as a delivery, which a
//! person has to approve.
//!
//! What starts a task by an event is the kind of event and where it was
//! recorded. Nothing an event carries is put into what the AI is told: an
//! alert's words are someone else's.

use pilottree_core::authz::{
    AccountId, Actor, DeliveryAction, DeliveryFacts, NodeId, SessionAction, SessionFacts,
};
use pilottree_core::builtin::event;
use pilottree_proto::session::SessionLimits;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::{Origin, Permit, Principal, Stage, Via};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{deliveries, events, sessions};

/// How long a task's session is given to be there and waiting for input.
const STARTING: Duration = Duration::minutes(10);

pub const COLUMNS: &str = "a.id, a.name, a.node_id, n.name AS node_name, a.agent_id, g.name AS machine_name,
    a.service_id, s.username AS service_name, a.runtime, a.prompt, a.every_minutes, a.on_event, a.max_minutes,
    a.recipient_id, r.username AS recipient_name, a.deliver, a.enabled, a.next_at, a.updated_by_name, a.updated_at";
pub const FROM: &str =
    "FROM automation a JOIN node n ON n.id = a.node_id JOIN agent g ON g.id = a.agent_id
    JOIN account s ON s.id = a.service_id LEFT JOIN account r ON r.id = a.recipient_id";

/// The service identity as whoever does something: for what is recorded
/// under its name.
fn principal(account: Uuid, username: &str) -> Principal {
    Principal {
        account,
        username: username.to_owned(),
        stage: Stage::Full,
        session: None,
        token: None,
        reauth_at: None,
        platform_admin: false,
        origin: Origin {
            actor: Some(account),
            agent: None,
            ai_session: None,
            via: Via::System,
            request_id: None,
            ip: None,
        },
    }
}

/// What the AI is told: the task's own words, and — for one started by
/// something that happened — that, where and when. Never what the event
/// carried.
fn told(task: &PgRow, cause: &str, happened: Option<&PgRow>) -> String {
    let prompt: String = task.get("prompt");
    match (cause, happened) {
        ("event", Some(event)) => format!(
            "{prompt} (This task was started by itself because an event of the kind {} was recorded on {} — event number {}. Nobody is at this terminal: do what you can, then say what you found.)",
            event.get::<String, _>("type"),
            event
                .get::<Option<String>, _>("node_name")
                .unwrap_or_else(|| "a node".to_owned()),
            event.get::<i64, _>("seq"),
        ),
        _ => format!(
            "{prompt} (This task was started by itself. Nobody is at this terminal: do what you can, then say what you found.)"
        ),
    }
}

async fn end_run(
    state: &AppState,
    run: Uuid,
    how: &str,
    detail: &str,
    turn: Option<Uuid>,
    delivery: Option<Uuid>,
) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE automation_run u SET state = $2, detail = $3, turn_id = $4, delivery_id = $5, finished_at = $6
         FROM automation a WHERE u.id = $1 AND a.id = u.automation_id AND u.state IN ('starting', 'running')
         RETURNING a.id, a.name, a.node_id, a.recipient_id, a.service_id, u.session_id",
    )
    .bind(run)
    .bind(how)
    .bind(detail)
    .bind(turn)
    .bind(delivery)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(()) };
    // Its session has done what it was for: stopped, its files kept.
    let session: Option<Uuid> = row.get("session_id");
    let mut agent = None;
    if let Some(session) = session {
        agent = sqlx::query_scalar(
            "UPDATE session SET desired = 'stopped', state = 'stopped', stopped_at = $2, updated_at = $2
             WHERE id = $1 AND desired = 'running' RETURNING agent_id",
        )
        .bind(session)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
    }
    // How it went, and where to read what the AI said: the turn. What it
    // said is not put here.
    let seq = events::append(
        &mut tx,
        &Permit::service(row.get("service_id")),
        event::AUTOMATION_FINISHED,
        Some(row.get("node_id")),
        json!({ "automation": row.get::<Uuid, _>("id"), "name": row.get::<String, _>("name"), "run": run,
                "state": how, "detail": detail, "session": session, "turn": turn, "delivery": delivery }),
        now,
    )
    .await?;
    if let Some(recipient) = row.get::<Option<Uuid>, _>("recipient_id") {
        events::notify(&mut tx, &[recipient], seq).await?;
    }
    tx.commit().await?;
    if let Some(agent) = agent {
        sessions::push(state, agent).await;
    }
    Ok(())
}

/// Starts a run of a task: asks the core whether its identity may have a
/// session there, and has one started. Returns the run.
pub async fn start(
    state: &AppState,
    automation: Uuid,
    cause: &str,
    happened: Option<i64>,
) -> ApiResult<Uuid> {
    let now = state.now();
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let task = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS}, g.node_id AS machine_node, g.status AS machine_status, g.limits, s.status AS service_status,
                s.kind AS service_kind
         {FROM} WHERE a.id = $1 FOR UPDATE OF a"
    )))
    .bind(automation)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the task"))?;
    let run = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO automation_run (id, automation_id, cause, cause_event, state, started_at)
         VALUES ($1, $2, $3, $4, 'starting', $5)",
    )
    .bind(run)
    .bind(automation)
    .bind(cause)
    .bind(happened)
    .bind(now)
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        return Err(
            match error
                .as_database_error()
                .and_then(|error| error.constraint())
            {
                Some("automation_run_one_at_a_time") => ApiError::conflict(
                    "already_running",
                    "a run of this task is under way: one at a time",
                ),
                _ => error.into(),
            },
        );
    }
    let service: Uuid = task.get("service_id");
    let service_name: String = task.get("service_name");
    let node: Uuid = task.get("node_id");
    let agent: Uuid = task.get("agent_id");
    let runtime: String = task.get("runtime");
    let name: String = task.get("name");
    events::append(
        &mut tx,
        &Permit::service(service),
        event::AUTOMATION_STARTED,
        Some(node),
        json!({ "automation": automation, "name": name, "run": run, "cause": cause, "event": happened,
                "as": service_name }),
        now,
    )
    .await?;

    // Whether it can be started at all: said on the run, where whoever
    // looks after the task will see it.
    let facts = SessionFacts {
        owner: AccountId(service),
        node: NodeId(node),
        machine: NodeId(task.get("machine_node")),
        watchable: true,
    };
    let offered: Option<SessionLimits> = task
        .get::<sqlx::types::Json<Value>, _>("limits")
        .0
        .get("sessions")
        .and_then(|value| serde_json::from_value(value.clone()).ok());
    let stopped = if task.get::<String, _>("service_kind") != "service"
        || task.get::<String, _>("service_status") != "active"
    {
        Some((
            "refused",
            "the identity it runs as is not an active service identity".to_owned(),
        ))
    } else if let Err(refusal) = snapshot.check_session(
        Actor::Human(AccountId(service)),
        &facts,
        SessionAction::Create,
        now,
    ) {
        Some((
            "refused",
            format!(
                "{service_name} may not have a session there: {}",
                ApiError::from(refusal).message
            ),
        ))
    } else if task.get::<String, _>("machine_status") != "active"
        || !offered
            .as_ref()
            .is_some_and(|offered| offered.runtimes.iter().any(|kind| kind.key == runtime))
    {
        Some((
            "failed",
            format!(
                "the machine {} does not host sessions of the kind {runtime}",
                task.get::<String, _>("machine_name")
            ),
        ))
    } else if !state.agents.is_online(agent) {
        Some((
            "failed",
            format!(
                "the machine {} cannot be reached right now",
                task.get::<String, _>("machine_name")
            ),
        ))
    } else {
        None
    };
    if let Some((how, why)) = stopped {
        tx.commit().await?;
        end_run(state, run, how, &why, None, None).await?;
        return Ok(run);
    }

    let user = sessions::linux_user(&mut tx, service).await?;
    let session = Uuid::new_v4();
    let short = &session.simple().to_string()[..8];
    let date = now.date();
    sqlx::query(
        "INSERT INTO session (id, owner_id, node_id, agent_id, name, runtime, conversation, linux_user,
             branch, base, desired, state, created_at, updated_at, activity_at, start_from)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '', 'running', 'starting', $10, $10, $10, '')",
    )
    .bind(session)
    .bind(service)
    .bind(node)
    .bind(agent)
    .bind(format!("{name} — {date}"))
    .bind(&runtime)
    .bind(Uuid::new_v4().to_string())
    .bind(&user)
    .bind(format!("pt/{}/{short}", user.trim_start_matches("pt-")))
    .bind(now)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &Permit::service(service),
        event::SESSION_CREATED,
        Some(node),
        json!({ "session": session, "name": name, "runtime": runtime, "user": user, "automation": automation }),
        now,
    )
    .await?;
    sqlx::query("UPDATE automation_run SET session_id = $2 WHERE id = $1")
        .bind(run)
        .bind(session)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    sessions::push(state, agent).await;
    Ok(run)
}

/// Moves one run on: tells the AI once its session waits for input,
/// takes its turn when that has ended, stops it when its time is up.
async fn advance(state: &AppState, run: &PgRow) -> ApiResult<()> {
    let now = state.now();
    let id: Uuid = run.get("id");
    let Some(session) = run.get::<Option<Uuid>, _>("session_id") else {
        return Ok(());
    };
    let shown: Option<(String, String)> =
        sqlx::query("SELECT state, detail FROM session WHERE id = $1")
            .bind(session)
            .fetch_optional(&state.pool)
            .await?
            .map(|row| (row.get("state"), row.get("detail")));
    let Some((shown, detail)) = shown else {
        return end_run(state, id, "failed", "its session is gone", None, None).await;
    };
    let started: OffsetDateTime = run.get("started_at");
    if run.get::<String, _>("state") == "starting" {
        if shown == "failed" {
            let why = format!("its session could not be started: {detail}");
            return end_run(state, id, "failed", &why, None, None).await;
        }
        if shown == "idle" {
            let task = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {COLUMNS} {FROM} WHERE a.id = $1"
            )))
            .bind(run.get::<Uuid, _>("automation_id"))
            .fetch_one(&state.pool)
            .await?;
            let happened = match run.get::<Option<i64>, _>("cause_event") {
                Some(seq) => sqlx::query(
                    "SELECT e.seq, e.type, n.name AS node_name FROM event e LEFT JOIN node n ON n.id = e.node_id
                     WHERE e.seq = $1",
                )
                .bind(seq)
                .fetch_optional(&state.pool)
                .await?,
                None => None,
            };
            let text = told(&task, &run.get::<String, _>("cause"), happened.as_ref());
            match sessions::tell(state, session, &text).await {
                Ok(()) => {
                    // In a transaction: an event has its place in the
                    // record only while nothing else is being appended.
                    let mut tx = state.pool.begin().await?;
                    sqlx::query("UPDATE automation_run SET state = 'running', told_at = $2 WHERE id = $1 AND state = 'starting'")
                        .bind(id)
                        .bind(now)
                        .execute(&mut *tx)
                        .await?;
                    events::append(
                        &mut tx,
                        &Permit::service(task.get("service_id")),
                        event::SESSION_TOLD,
                        Some(task.get("node_id")),
                        json!({ "session": session, "automation": task.get::<Uuid, _>("id"),
                                "about": "task", "characters": text.chars().count() }),
                        now,
                    )
                    .await?;
                    tx.commit().await?;
                }
                // Not waiting after all, or its machine is away: tried
                // again at the next look, until its time to start is up.
                Err(error) if now - started <= STARTING => {
                    tracing::debug!(run = %id, error = %error.message, "a task's AI could not be told yet");
                }
                Err(error) => {
                    let why = format!("its AI could not be told: {}", error.message);
                    return end_run(state, id, "failed", &why, None, None).await;
                }
            }
            return Ok(());
        }
        if now - started > STARTING {
            return end_run(
                state,
                id,
                "failed",
                "its session did not come to wait for input in time",
                None,
                None,
            )
            .await;
        }
        return Ok(());
    }

    // The AI was told: the turn that began then, once it has ended — by
    // when the server was told of it, not by the machine's clock, which
    // is another clock.
    let told_at: OffsetDateTime = run
        .get::<Option<OffsetDateTime>, _>("told_at")
        .unwrap_or(started);
    let turn = sqlx::query(
        "SELECT id, outcome, files FROM turn WHERE session_id = $1 AND received_at >= $2 ORDER BY seq LIMIT 1",
    )
    .bind(session)
    .bind(told_at)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(turn) = turn {
        let outcome: String = turn.get("outcome");
        let turn_id: Uuid = turn.get("id");
        let mut delivery = None;
        let mut detail = String::new();
        if outcome == "done" && run.get::<bool, _>("deliver") && turn.get::<i32, _>("files") > 0 {
            match submit(state, run, session).await {
                Ok(id) => delivery = Some(id),
                Err(error) => {
                    detail = format!("what it changed could not be submitted: {}", error.message)
                }
            }
        }
        let how = if outcome == "done" { "done" } else { "failed" };
        if how == "failed" {
            detail = format!("its turn ended as {outcome}");
        }
        return end_run(state, id, how, &detail, Some(turn_id), delivery).await;
    }
    let given = Duration::minutes(i64::from(run.get::<i32, _>("max_minutes")));
    if now - told_at > given || shown == "failed" || shown == "stopped" {
        let why = if now - told_at > given {
            format!(
                "it was not done within {} minutes and was stopped",
                given.whole_minutes()
            )
        } else {
            "its session ended before the AI was done".to_owned()
        };
        return end_run(
            state,
            id,
            if now - told_at > given {
                "timed_out"
            } else {
                "failed"
            },
            &why,
            None,
            None,
        )
        .await;
    }
    Ok(())
}

/// Submits what a run changed as a delivery, in the service identity's
/// name: for a person to look at and approve. The identity itself
/// approves nothing.
async fn submit(state: &AppState, run: &PgRow, session: Uuid) -> ApiResult<Uuid> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = crate::api::sessions::load(&mut conn, session, false).await?;
    drop(conn);
    let service: Uuid = row.get("owner_id");
    let username: String = sqlx::query_scalar("SELECT username FROM account WHERE id = $1")
        .bind(service)
        .fetch_one(&state.pool)
        .await?;
    let facts = DeliveryFacts {
        session: crate::api::sessions::facts(&row),
        submitter: AccountId(service),
        own_approval: false,
    };
    snapshot.check_delivery(
        Actor::Human(AccountId(service)),
        &facts,
        DeliveryAction::Submit,
        state.now(),
    )?;
    let title = format!("{} — {}", run.get::<String, _>("name"), state.now().date());
    deliveries::submit(
        state,
        &Permit::service(service),
        &principal(service, &username),
        &row,
        &title,
        "Submitted by a task that runs by itself.",
    )
    .await
}

/// Starts what is due and moves on what is under way.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    // By the clock.
    let due: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE automation a SET next_at = $1 + make_interval(mins => a.every_minutes)
         WHERE a.enabled AND a.every_minutes IS NOT NULL AND a.next_at <= $1
           AND NOT EXISTS (SELECT 1 FROM automation_run u WHERE u.automation_id = a.id AND u.state IN ('starting', 'running'))
         RETURNING a.id",
    )
    .bind(now)
    .fetch_all(&state.pool)
    .await?;
    for automation in due {
        if let Err(error) = start(state, automation, "clock", None).await {
            tracing::warn!(%automation, error = %error.message, "a task that was due could not be started");
        }
    }
    // By what happened: the newest event of the task's kind on its node
    // or below, since the last one looked at. Several at once start one run.
    let heard = sqlx::query(
        "WITH RECURSIVE below AS (
             SELECT a.id AS automation, a.node_id AS node FROM automation a WHERE a.enabled AND a.on_event IS NOT NULL
             UNION ALL
             SELECT below.automation, n.id FROM node n JOIN below ON n.parent_id = below.node
         )
         SELECT a.id, max(e.seq) AS seq FROM automation a JOIN below ON below.automation = a.id
         JOIN event e ON e.node_id = below.node AND e.type = a.on_event AND e.seq > a.seen_event
         WHERE NOT EXISTS (SELECT 1 FROM automation_run u WHERE u.automation_id = a.id AND u.state IN ('starting', 'running'))
         GROUP BY a.id",
    )
    .fetch_all(&state.pool)
    .await?;
    for row in heard {
        let (automation, seq): (Uuid, i64) = (row.get("id"), row.get("seq"));
        sqlx::query("UPDATE automation SET seen_event = $2 WHERE id = $1")
            .bind(automation)
            .bind(seq)
            .execute(&state.pool)
            .await?;
        if let Err(error) = start(state, automation, "event", Some(seq)).await {
            tracing::warn!(%automation, error = %error.message, "a task could not be started by what happened");
        }
    }
    let open = sqlx::query(
        "SELECT u.id, u.automation_id, u.session_id, u.cause, u.cause_event, u.state, u.started_at, u.told_at,
                a.name, a.max_minutes, a.deliver
         FROM automation_run u JOIN automation a ON a.id = u.automation_id
         WHERE u.state IN ('starting', 'running') ORDER BY u.seq",
    )
    .fetch_all(&state.pool)
    .await?;
    for run in open {
        if let Err(error) = advance(state, &run).await {
            tracing::warn!(run = %run.get::<Uuid, _>("id"), error = %error.message, "a task's run could not be moved on");
        }
    }
    Ok(())
}

/// The newest event there is: what a task started by events begins after.
pub async fn newest_event(conn: &mut PgConnection) -> ApiResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT COALESCE(max(seq), 0) FROM event")
            .fetch_one(conn)
            .await?,
    )
}
