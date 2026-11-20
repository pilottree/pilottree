//! Doing the same thing to several nodes, carefully (SPEC §19): first to
//! one; then — once whoever asked has seen how that went and says to go
//! on — to the rest, one at a time or a few at once; and to none after
//! one that failed.
//!
//! A batch decides nothing and does nothing by itself. Each node's turn
//! is an operation like any other, asked for by whoever started the batch
//! ([`crate::operations::ask`]): the core decides it for that node, a
//! person approves it where that node's policy says so, its machine has
//! the last word, and it is kept. The batch is the order they are asked
//! in, and the stopping.

use std::time::Duration as StdDuration;

use pilottree_core::authz::{Effect, NodeId, Request, VIEW};
use pilottree_core::builtin::event;
use pilottree_proto::operation::Action;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::operations::{self, Asked, Asker, ENDED, Wanted};
use crate::state::AppState;

/// The most nodes in one batch.
pub const MAX_NODES: usize = 200;
/// How long one node's turn is waited for before the batch is given up:
/// longer than an approval may wait and a program may run.
const PATIENCE: StdDuration = StdDuration::from_secs(26 * 3600);

fn carrying(state: &AppState) -> std::sync::MutexGuard<'_, std::collections::HashSet<Uuid>> {
    state
        .batches
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Starts a batch: checks that every node could be asked at all, then
/// does the first. The rest wait for [`confirm`].
pub async fn begin(
    state: &AppState,
    me: &Principal,
    nodes: &[Uuid],
    step_size: i32,
    wanted: Wanted,
) -> ApiResult<Uuid> {
    let now = state.now();
    let distinct: std::collections::BTreeSet<&Uuid> = nodes.iter().collect();
    if nodes.len() < 2 || nodes.len() > MAX_NODES || distinct.len() != nodes.len() {
        return Err(ApiError::bad_request(
            "invalid_batch",
            format!("a batch is 2 to {MAX_NODES} different nodes"),
        ));
    }
    if !(1..=50).contains(&step_size) {
        return Err(ApiError::bad_request(
            "invalid_batch",
            "1 to 50 nodes at once",
        ));
    }
    let snapshot = state.snapshot().await?;
    // Before anything is done anywhere: every node is one the request
    // makes sense for, and one whoever asks is not refused on outright.
    let mut names = Vec::new();
    let mut refused = Vec::new();
    let mut first = None;
    for &node in nodes {
        if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, now) {
            return Err(ApiError::not_found("one of the nodes"));
        }
        let name: String = sqlx::query_scalar("SELECT name FROM node WHERE id = $1")
            .bind(node)
            .fetch_one(&state.pool)
            .await?;
        let (capability, action, _) =
            operations::wanted(state, node, &wanted)
                .await
                .map_err(|error| ApiError {
                    message: format!("{name}: {}", error.message),
                    ..error
                })?;
        action
            .validate()
            .map_err(|reason| ApiError::bad_request("invalid_operation", reason))?;
        let request = Request {
            actor: me.actor(),
            node: NodeId(node),
            capability: &capability,
            now,
        };
        let command = match &action {
            Action::Exec { argv, .. } => Some(argv.as_slice()),
            _ => None,
        };
        let decision = snapshot.decide_operation(&request, command)?;
        if decision.effect == Effect::Deny || !me.token_covers(&snapshot, node, &capability) {
            refused.push(name.clone());
        }
        if first.is_none() {
            first = Some((capability, operations::summary(&action), action));
        }
        names.push(name);
    }
    if !refused.is_empty() {
        return Err(ApiError::forbidden(
            "forbidden",
            format!("not allowed on: {}", refused.join(", ")),
        )
        .with_details(json!({ "nodes": refused })));
    }
    let (capability, summary, action) = first.expect("at least two nodes");
    let id = Uuid::new_v4();
    let purpose: String = wanted.purpose.trim().chars().take(1000).collect();
    let mut kept = wanted.clone();
    // Each node's turn is a request of its own.
    kept.request_key = None;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO batch (id, request, capability, kind, summary, purpose, step_size, state, account_id,
             account_name, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'first', $8, $9, $10)",
    )
    .bind(id)
    .bind(sqlx::types::Json(&kept))
    .bind(&capability)
    .bind(action.kind())
    .bind(&summary)
    .bind(&purpose)
    .bind(step_size)
    .bind(me.account)
    .bind(&me.username)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    for (position, (node, name)) in nodes.iter().zip(&names).enumerate() {
        sqlx::query(
            "INSERT INTO batch_member (batch_id, position, node_id, node_name) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(i32::try_from(position).unwrap_or(i32::MAX))
        .bind(node)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    }
    events::append(
        &mut tx,
        &me.permit_asking(),
        event::BATCH_STARTED,
        Some(nodes[0]),
        json!({ "batch": id, "summary": summary, "capability": capability, "nodes": names,
                "step_size": step_size, "purpose": purpose, "by": me.username }),
        now,
    )
    .await?;
    tx.commit().await?;
    carry(state, me.clone(), id);
    Ok(id)
}

/// Whoever started a batch has seen how the first node went and says to
/// go on with the rest.
pub async fn confirm(state: &AppState, me: &Principal, id: Uuid) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT state, account_id FROM batch WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("the batch"))?;
    if row.get::<Uuid, _>("account_id") != me.account {
        return Err(ApiError::forbidden(
            "forbidden",
            "only whoever started a batch says to go on with it",
        ));
    }
    if row.get::<String, _>("state") != "confirm" {
        return Err(ApiError::conflict(
            "not_waiting",
            "this batch is not waiting to be gone on with",
        ));
    }
    sqlx::query("UPDATE batch SET state = 'running', confirmed_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let first: Uuid =
        sqlx::query_scalar("SELECT node_id FROM batch_member WHERE batch_id = $1 AND position = 0")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    events::append(
        &mut tx,
        &me.permit_asking(),
        event::BATCH_CONFIRMED,
        Some(first),
        json!({ "batch": id, "by": me.username }),
        now,
    )
    .await?;
    tx.commit().await?;
    carry(state, me.clone(), id);
    Ok(())
}

/// Stops a batch where it is: what has not been asked for is not asked
/// for. What is with a machine already goes on.
pub async fn cancel(state: &AppState, me: &Principal, id: Uuid) -> ApiResult<()> {
    let row = sqlx::query("SELECT state, account_id FROM batch WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("the batch"))?;
    if row.get::<Uuid, _>("account_id") != me.account && !me.platform_admin {
        return Err(ApiError::forbidden(
            "forbidden",
            "a batch is stopped by whoever started it",
        ));
    }
    if !finish(
        state,
        id,
        "cancelled",
        &format!("stopped by {}", me.username),
    )
    .await?
    {
        return Err(ApiError::conflict("not_open", "this batch is over already"));
    }
    Ok(())
}

/// Ends a batch that is still open. Returns whether it was.
async fn finish(state: &AppState, id: Uuid, how: &str, detail: &str) -> ApiResult<bool> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let ended = sqlx::query(
        "UPDATE batch SET state = $2, detail = $3, finished_at = $4
         WHERE id = $1 AND state IN ('first', 'confirm', 'running') RETURNING account_id, summary",
    )
    .bind(id)
    .bind(how)
    .bind(detail)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(ended) = ended else {
        return Ok(false);
    };
    sqlx::query(
        "UPDATE batch_member SET state = 'skipped' WHERE batch_id = $1 AND state = 'pending'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let first: Uuid =
        sqlx::query_scalar("SELECT node_id FROM batch_member WHERE batch_id = $1 AND position = 0")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let counts = sqlx::query(
        "SELECT count(*) FILTER (WHERE state = 'done') AS done, count(*) FILTER (WHERE state = 'failed') AS failed,
                count(*) FILTER (WHERE state = 'skipped') AS skipped FROM batch_member WHERE batch_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let seq = events::append(
        &mut tx,
        &crate::authz::Permit::system(crate::authz::Via::System),
        event::BATCH_FINISHED,
        Some(first),
        json!({ "batch": id, "state": how, "detail": detail, "summary": ended.get::<String, _>("summary"),
                "done": counts.get::<i64, _>("done"), "failed": counts.get::<i64, _>("failed"),
                "not_done": counts.get::<i64, _>("skipped") }),
        now,
    )
    .await?;
    // Whoever started it is told how it ended, unless they ended it.
    if how != "cancelled" {
        events::notify(&mut tx, &[ended.get("account_id")], seq).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Does one node's turn: asks for the operation and waits for its end.
/// Returns whether it went well, and in a few words how it ended.
async fn turn(
    state: &AppState,
    me: &Principal,
    batch: Uuid,
    position: i32,
    node: Uuid,
    wanted: &Wanted,
) -> ApiResult<(bool, String)> {
    let (capability, action, lock) = operations::wanted(state, node, wanted).await?;
    let asked = Asked {
        node,
        capability,
        action,
        purpose: wanted.purpose.clone(),
        // Asked once, however often this is come back to.
        request_key: Some(format!("batch:{batch}:{position}")),
        deployment: None,
        approved: None,
        lock,
    };
    let answer = operations::ask(state, &Asker::Person(Box::new(me.clone())), asked).await?;
    sqlx::query(
        "UPDATE batch_member SET operation_id = $3, state = 'asked' WHERE batch_id = $1 AND position = $2",
    )
    .bind(batch)
    .bind(position)
    .bind(answer.id)
    .execute(&state.pool)
    .await?;
    let row = operations::wait(state, answer.id, &ENDED, PATIENCE).await?;
    let ended: String = row.get("state");
    let exit: Option<i32> = row.get("exit_code");
    let well = ended == "done" && exit.is_none_or(|code| code == 0);
    sqlx::query("UPDATE batch_member SET state = $3 WHERE batch_id = $1 AND position = $2")
        .bind(batch)
        .bind(position)
        .bind(if well { "done" } else { "failed" })
        .execute(&state.pool)
        .await?;
    let said = match (ended.as_str(), exit) {
        ("done", Some(code)) if code != 0 => format!("it ended with status {code}"),
        ("done", _) => "done".to_owned(),
        (other, _) => {
            let reason: String = row.get("reason");
            if reason.is_empty() {
                other.to_owned()
            } else {
                format!("{other}: {reason}")
            }
        }
    };
    Ok((well, said))
}

/// Carries a batch on from where it is, in the background: the first
/// node, or — once it was said to go on — the rest, a step at a time.
fn carry(state: &AppState, me: Principal, id: Uuid) {
    carrying(state).insert(id);
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = carried(&state, &me, id).await {
            tracing::error!(batch = %id, error = %error.message, "a batch could not be carried on");
            let detail = format!("it could not be carried on: {}", error.message);
            let _ = finish(&state, id, "failed", &detail).await;
        }
        carrying(&state).remove(&id);
    });
}

async fn carried(state: &AppState, me: &Principal, id: Uuid) -> ApiResult<()> {
    loop {
        let batch = sqlx::query("SELECT state, step_size, request FROM batch WHERE id = $1")
            .bind(id)
            .fetch_one(&state.pool)
            .await?;
        let wanted: Wanted =
            serde_json::from_value(batch.get::<sqlx::types::Json<Value>, _>("request").0)
                .map_err(ApiError::internal)?;
        let at_once = match batch.get::<String, _>("state").as_str() {
            "first" => 1,
            "running" => i64::from(batch.get::<i32, _>("step_size")),
            // Waiting to be gone on with, or over.
            _ => return Ok(()),
        };
        let next = sqlx::query(
            "SELECT position, node_id, node_name FROM batch_member
             WHERE batch_id = $1 AND state IN ('pending', 'asked') ORDER BY position LIMIT $2",
        )
        .bind(id)
        .bind(at_once)
        .fetch_all(&state.pool)
        .await?;
        if next.is_empty() {
            finish(state, id, "done", "").await?;
            return Ok(());
        }
        let turns = next.iter().map(|member| {
            let (position, node): (i32, Uuid) = (member.get("position"), member.get("node_id"));
            let wanted = &wanted;
            async move { turn(state, me, id, position, node, wanted).await }
        });
        let mut failed = Vec::new();
        for (member, ended) in next.iter().zip(futures_util::future::join_all(turns).await) {
            let name: String = member.get("node_name");
            match ended {
                Ok((true, _)) => {}
                Ok((false, said)) => failed.push(format!("{name}: {said}")),
                Err(error) => {
                    let position: i32 = member.get("position");
                    sqlx::query("UPDATE batch_member SET state = 'failed' WHERE batch_id = $1 AND position = $2")
                        .bind(id)
                        .bind(position)
                        .execute(&state.pool)
                        .await?;
                    failed.push(format!("{name}: {}", error.message));
                }
            }
        }
        if !failed.is_empty() {
            // None after one that failed.
            finish(state, id, "failed", &failed.join("; ")).await?;
            return Ok(());
        }
        // The first went well: whoever asked looks at it before the rest.
        let waits = sqlx::query(
            "UPDATE batch SET state = 'confirm' WHERE id = $1 AND state = 'first'
               AND EXISTS (SELECT 1 FROM batch_member WHERE batch_id = $1 AND state = 'pending')
             RETURNING account_id",
        )
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
        if let Some(waits) = waits {
            let mut tx = state.pool.begin().await?;
            let first: Uuid = sqlx::query_scalar(
                "SELECT node_id FROM batch_member WHERE batch_id = $1 AND position = 0",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            let seq = events::append(
                &mut tx,
                &crate::authz::Permit::system(crate::authz::Via::System),
                event::BATCH_WAITING,
                Some(first),
                json!({ "batch": id }),
                state.now(),
            )
            .await?;
            events::notify(&mut tx, &[waits.get("account_id")], seq).await?;
            tx.commit().await?;
            return Ok(());
        }
    }
}

/// A batch that was being carried when the server stopped is not being
/// carried any more: said, rather than left looking as if it were.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let open: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM batch WHERE state IN ('first', 'running') AND COALESCE(confirmed_at, created_at) < $1",
    )
    .bind(state.now() - time::Duration::seconds(30))
    .fetch_all(&state.pool)
    .await?;
    for id in open {
        if !carrying(state).contains(&id) {
            let detail = "the server stopped while this was under way: what had been asked for went on by itself, and the rest was not done";
            finish(state, id, "failed", detail).await?;
        }
    }
    Ok(())
}
