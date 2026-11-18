//! How long what was said and printed is kept.
//!
//! That something happened is kept for good: the event log is never
//! shortened, and a turn keeps its title, its files and its commit — the
//! code itself is in the repository. What is removed, once it is older
//! than the settings say, is content: what was said in a turn, what its
//! commands printed, the change as text, what a delivery's checks
//! printed, what an operation printed. As installed, nothing is removed.
//!
//! The shared memory and the manuals are not content of this kind: they
//! are kept until someone takes them back.

use std::sync::Mutex;

use pilottree_core::builtin::event;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::authz::{Permit, Via};
use crate::error::ApiResult;
use crate::state::AppState;
use crate::{events, settings};

/// At most this many of each kind in one look, so that the first look
/// after a setting is shortened does not hold the database up.
const BATCH: i64 = 500;

/// When this process last looked.
#[derive(Default)]
pub struct Looked {
    at: Mutex<Option<OffsetDateTime>>,
}

/// What one look removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub turns: u64,
    pub deliveries: u64,
    pub operations: u64,
}

/// Removes what is older than is kept. Looks once an hour, however often
/// it is called.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    {
        let mut last = state
            .retention
            .at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|at| now - at < Duration::hours(1) && now >= at) {
            return Ok(());
        }
        *last = Some(now);
    }
    run(state).await.map(|_| ())
}

/// One look, now.
pub async fn run(state: &AppState) -> ApiResult<Removed> {
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    let kept = settings::load(&mut conn).await?;
    drop(conn);
    let mut removed = Removed::default();

    if kept.retention_content_days > 0 {
        let before = now - Duration::days(kept.retention_content_days);
        let mut tx = state.pool.begin().await?;
        let turns: Vec<uuid::Uuid> = sqlx::query_scalar(
            "UPDATE turn SET prompt = '', said = '', patch = '', content_expired_at = $2
             WHERE id IN (SELECT id FROM turn WHERE ended_at < $1 AND content_expired_at IS NULL
                          ORDER BY ended_at LIMIT $3)
             RETURNING id",
        )
        .bind(before)
        .bind(now)
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("UPDATE turn_step SET output = '' WHERE turn_id = ANY($1) AND output <> ''")
            .bind(&turns)
            .execute(&mut *tx)
            .await?;
        removed.turns = turns.len() as u64;
        // A delivery that is over; one that still waits is still read.
        removed.deliveries = sqlx::query(
            "UPDATE delivery SET patch = '', content_expired_at = $2,
                 results = COALESCE((SELECT jsonb_agg(result || '{\"output\": \"\"}'::jsonb)
                                     FROM jsonb_array_elements(results) AS result), '[]'::jsonb)
             WHERE id IN (SELECT id FROM delivery
                          WHERE updated_at < $1 AND content_expired_at IS NULL
                            AND state IN ('merged', 'rejected', 'withdrawn', 'failed')
                          ORDER BY updated_at LIMIT $3)",
        )
        .bind(before)
        .bind(now)
        .bind(BATCH)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
    }

    if kept.retention_output_days > 0 {
        let before = now - Duration::days(kept.retention_output_days);
        let old: Vec<(uuid::Uuid, String)> = sqlx::query_as(
            "SELECT id, output_ref FROM operation
             WHERE finished_at < $1 AND output_ref IS NOT NULL ORDER BY finished_at LIMIT $2",
        )
        .bind(before)
        .bind(BATCH)
        .fetch_all(&state.pool)
        .await?;
        for (id, reference) in old {
            // The file first: a row that says "removed" while the file is
            // still there would be a lie.
            match tokio::fs::remove_file(state.config.data_dir.join(&reference)).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::error!(%error, operation = %id, "what an operation printed could not be removed");
                    continue;
                }
            }
            sqlx::query(
                "UPDATE operation SET output_ref = NULL, output_expired_at = $2 WHERE id = $1",
            )
            .bind(id)
            .bind(now)
            .execute(&state.pool)
            .await?;
            removed.operations += 1;
        }
    }

    if removed != Removed::default() {
        let mut tx = state.pool.begin().await?;
        events::append(
            &mut tx,
            &Permit::system(Via::System),
            event::RETENTION_SWEPT,
            None,
            json!({
                "turns": removed.turns, "deliveries": removed.deliveries, "operations": removed.operations,
                "content_days": kept.retention_content_days, "output_days": kept.retention_output_days,
            }),
            now,
        )
        .await?;
        tx.commit().await?;
    }
    Ok(removed)
}
