//! Bringing agents to a newer version, carefully: one at a time, the next
//! only when the one before is back and healthy, and none after a failure.
//! Also here: telling people when an agent has been away too long.
//!
//! The server only offers. Whether a machine takes the offer is the
//! machine's own decision (its configuration, the signature, the version).

use pilottree_core::authz::{AccountId, Actor, Effect, NODE_MANAGE, NodeId, Request};
use pilottree_core::builtin::event;
use pilottree_proto::message::Down;
use serde_json::json;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::Permit;
use crate::error::ApiResult;
use crate::state::AppState;
use crate::{events, settings};

/// How long an agent has to come back with the version it was offered.
pub const OFFER_TIMEOUT: Duration = Duration::minutes(10);

const ROLLOUT_LOCK: i64 = 0x7074_7570; // "ptup"

/// What starting a roll-out did.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Started {
    pub queued: u32,
    /// On a production node: waits for someone to approve it by name.
    pub waiting_approval: u32,
    /// The machine does not let the server replace its agent.
    pub updates_off: u32,
    /// Already at the newest version the server holds for its kind of machine.
    pub up_to_date: u32,
}

/// Whether a node is production: its own environment, or the nearest one above it.
async fn is_production(conn: &mut PgConnection, node: Uuid) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT node_is_production($1)")
        .bind(node)
        .fetch_one(conn)
        .await?)
}

/// Queues agents for the newest program the server holds. With `only`, just
/// those — and naming an agent is the approval a production node asks for.
pub async fn start(
    state: &AppState,
    permit: &Permit,
    only: Option<&[Uuid]>,
    now: OffsetDateTime,
) -> ApiResult<Started> {
    let mut tx = state.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ROLLOUT_LOCK)
        .execute(&mut *tx)
        .await?;
    let agents = sqlx::query(
        "SELECT id, node_id, version, target, limits #>> '{updates}' AS updates FROM agent
         WHERE status = 'active' AND update_state IN ('idle', 'failed', 'waiting_approval')
           AND ($1::uuid[] IS NULL OR id = ANY($1))
         ORDER BY name",
    )
    .bind(only)
    .fetch_all(&mut *tx)
    .await?;
    let mut started = Started::default();
    for row in agents {
        let id: Uuid = row.get("id");
        let target: Option<String> = row.get("target");
        let version: Option<String> = row.get("version");
        let Some(program) = state
            .programs
            .newer_than(target.as_deref(), version.as_deref())
        else {
            started.up_to_date += 1;
            continue;
        };
        if row.get::<Option<String>, _>("updates").as_deref() != Some("auto") {
            started.updates_off += 1;
            continue;
        }
        let approved = only.is_some();
        let next = if !approved && is_production(&mut tx, row.get("node_id")).await? {
            started.waiting_approval += 1;
            "waiting_approval"
        } else {
            started.queued += 1;
            "queued"
        };
        sqlx::query(
            "UPDATE agent SET update_state = $2, update_version = $3, update_detail = NULL, update_changed_at = $4
             WHERE id = $1",
        )
        .bind(id)
        .bind(next)
        .bind(&program.manifest.version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    let payload = serde_json::to_value(&started).map_err(crate::error::ApiError::internal)?;
    events::append(
        &mut tx,
        permit,
        event::AGENT_UPDATE_REQUESTED,
        None,
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(started)
}

/// Takes back what has not been offered yet. Returns how many.
pub async fn cancel(state: &AppState, permit: &Permit, now: OffsetDateTime) -> ApiResult<u64> {
    let mut tx = state.pool.begin().await?;
    let cancelled = sqlx::query(
        "UPDATE agent SET update_state = 'idle', update_version = NULL, update_detail = NULL, update_changed_at = $1
         WHERE update_state IN ('queued', 'waiting_approval')",
    )
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let payload = json!({ "cancelled": cancelled });
    events::append(
        &mut tx,
        permit,
        event::AGENT_UPDATE_CANCELLED,
        None,
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(cancelled)
}

/// An agent's update did not work. The rest of the roll-out stops: what
/// broke one machine is not tried on the next.
pub async fn failed(
    conn: &mut PgConnection,
    agent: Uuid,
    reason: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE agent SET update_state = 'failed', update_detail = $2, update_changed_at = $3
         WHERE id = $1 AND update_state <> 'idle'",
    )
    .bind(agent)
    .bind(reason)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE agent SET update_state = 'idle', update_version = NULL, update_changed_at = $1,
             update_detail = 'stopped: the update of another agent failed'
         WHERE update_state IN ('queued', 'waiting_approval')",
    )
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// An agent says its update did not work, or that it would not take it.
/// That counts for an agent that was being updated: one that was offered
/// nothing has nothing to report, and stops nobody else's update by
/// saying so.
pub async fn reported_failed(
    conn: &mut PgConnection,
    agent: Uuid,
    reason: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let being_updated: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent WHERE id = $1 AND update_state IN ('offered', 'confirming'))",
    )
    .bind(agent)
    .fetch_one(&mut *conn)
    .await?;
    if being_updated {
        failed(conn, agent, reason, now).await?;
    }
    Ok(())
}

/// Moves the roll-out one step on. Called every few seconds; does nothing
/// when there is nothing to do.
pub async fn drive(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ROLLOUT_LOCK)
        .execute(&mut *tx)
        .await?;
    let confirm = Duration::seconds(settings::load(&mut tx).await?.agent_update_confirm_seconds);

    let in_flight = sqlx::query(
        "SELECT id, version, update_state, update_version, update_changed_at FROM agent
         WHERE update_state IN ('offered', 'confirming')",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut busy = false;
    for row in in_flight {
        let id: Uuid = row.get("id");
        let since: OffsetDateTime = row
            .get::<Option<OffsetDateTime>, _>("update_changed_at")
            .unwrap_or(now);
        let arrived = row.get::<Option<String>, _>("version")
            == row.get::<Option<String>, _>("update_version");
        let online = state.agents.is_online(id);
        match row.get::<String, _>("update_state").as_str() {
            // Back with the new version: now it has to stay up for a while.
            "offered" if arrived => {
                sqlx::query("UPDATE agent SET update_state = 'confirming', update_changed_at = $2 WHERE id = $1")
                    .bind(id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                busy = true;
            }
            "offered" if now - since > OFFER_TIMEOUT => {
                failed(
                    &mut tx,
                    id,
                    "the agent did not come back with the new version",
                    now,
                )
                .await?;
            }
            "confirming" if online && now - since >= confirm => {
                sqlx::query(
                    "UPDATE agent SET update_state = 'idle', update_version = NULL, update_detail = NULL,
                         update_changed_at = $2 WHERE id = $1",
                )
                .bind(id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
            "confirming" if !online && now - since > OFFER_TIMEOUT => {
                failed(&mut tx, id, "the agent went away after updating", now).await?;
            }
            _ => busy = true,
        }
    }

    if !busy {
        let queued = sqlx::query(
            "SELECT id, node_id, target, update_version FROM agent
             WHERE update_state = 'queued' AND status = 'active' ORDER BY update_changed_at, name",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in queued {
            let id: Uuid = row.get("id");
            // One that is away keeps its place; the next is tried.
            if !state.agents.is_online(id) {
                continue;
            }
            let version: Option<String> = row.get("update_version");
            let program = row
                .get::<Option<String>, _>("target")
                .and_then(|target| state.programs.get(&target))
                .filter(|program| Some(&program.manifest.version) == version.as_ref());
            let Some(program) = program else {
                failed(&mut tx, id, "the server no longer holds that version", now).await?;
                break;
            };
            let offer = Down::UpdateOffer {
                manifest: program.manifest.clone(),
                signature: program.signature.clone(),
                release_signature: program.release_signature.clone(),
            };
            if !state.agents.send(id, offer) {
                continue;
            }
            sqlx::query(
                "UPDATE agent SET update_state = 'offered', update_changed_at = $2 WHERE id = $1",
            )
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            let payload = json!({ "agent": id, "version": program.manifest.version });
            let permit = Permit::system(crate::authz::Via::System);
            events::append(
                &mut tx,
                &permit,
                event::AGENT_UPDATE_OFFERED,
                Some(row.get("node_id")),
                payload,
                now,
            )
            .await?;
            break;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Tells the people who manage a node when its agent has been away for
/// longer than the setting allows. Once per absence.
pub async fn sweep_offline(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let grace = Duration::minutes(settings::load(&mut tx).await?.agent_offline_minutes);
    // An agent cannot have been seen by this process before it started.
    let away = sqlx::query(
        "SELECT id, node_id, name, last_seen_at FROM agent
         WHERE status = 'active' AND offline_notified_at IS NULL AND last_connected_at IS NOT NULL
           AND GREATEST(COALESCE(last_seen_at, last_connected_at), $1) < $2
         FOR UPDATE SKIP LOCKED",
    )
    .bind(state.started_at)
    .bind(now - grace)
    .fetch_all(&mut *tx)
    .await?;
    let away: Vec<_> = away
        .into_iter()
        .filter(|row| !state.agents.is_online(row.get("id")))
        .collect();
    if away.is_empty() {
        return Ok(());
    }
    let snapshot = state.snapshot().await?;
    for row in away {
        let id: Uuid = row.get("id");
        let node: Uuid = row.get("node_id");
        let managers: Vec<Uuid> = snapshot
            .data()
            .accounts
            .iter()
            .filter(|AccountId(account)| {
                let request = Request {
                    actor: Actor::Human(AccountId(*account)),
                    node: NodeId(node),
                    capability: NODE_MANAGE,
                    now,
                };
                snapshot
                    .evaluate(&request)
                    .is_ok_and(|decision| decision.effect == Effect::Allow)
            })
            .map(|AccountId(account)| *account)
            .collect();
        let payload = json!({ "agent": id, "name": row.get::<String, _>("name") });
        let permit = Permit::system(crate::authz::Via::System);
        let seq = events::append(
            &mut tx,
            &permit,
            event::AGENT_OFFLINE,
            Some(node),
            payload,
            now,
        )
        .await?;
        events::notify(&mut tx, &managers, seq).await?;
        sqlx::query("UPDATE agent SET offline_notified_at = $2 WHERE id = $1")
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}
