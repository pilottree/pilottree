//! The event log: append-only, each row chained to the one before by a hash.
//! The audit trail, notifications and (later) the timeline are read from it.
//!
//! A state change and its event are written in the same transaction, and an
//! event can only be written with a [`Permit`] — so nothing changes without
//! saying who changed it.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::Permit;
use crate::error::{ApiError, ApiResult};

/// Serialises appends, so that the chain has one tail.
const CHAIN_LOCK: i64 = 0x7074_6576; // "ptev"

/// What is hashed for a row: everything in it except the hash itself. The
/// time is in microseconds, which is what the database keeps.
#[allow(clippy::too_many_arguments)]
fn chain_hash(
    seq: i64,
    id: Uuid,
    at: OffsetDateTime,
    kind: &str,
    actor: Option<Uuid>,
    via: &str,
    node: Option<Uuid>,
    payload: &Value,
    blob_ref: Option<&str>,
    request_id: Option<Uuid>,
    ip: Option<&str>,
    prev_hash: Option<&[u8]>,
) -> Vec<u8> {
    let micros = i64::try_from(at.unix_timestamp_nanos() / 1_000).expect("a time within range");
    let prev = prev_hash.map(|hash| data_encoding::HEXLOWER.encode(hash));
    // serde_json keeps object keys sorted, so the text is the same however
    // the payload was built or read back.
    let canonical = json!([
        seq, id, micros, kind, actor, via, node, payload, blob_ref, request_id, ip, prev
    ]);
    Sha256::digest(canonical.to_string().as_bytes()).to_vec()
}

/// Appends an event, in the caller's transaction. Returns its sequence number.
pub async fn append(
    conn: &mut PgConnection,
    permit: &Permit,
    kind: &str,
    node: Option<Uuid>,
    payload: Value,
    at: OffsetDateTime,
) -> ApiResult<i64> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CHAIN_LOCK)
        .execute(&mut *conn)
        .await?;
    // The lock is a transaction's. On a connection that is in none it is
    // gone the moment it is taken: two events appended at once would then
    // be given the same place in the chain, and whichever came second —
    // someone else's, as likely as not — would fail. That is refused here,
    // every time, rather than left to happen once in a while.
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()
             AND granted AND classid::bigint = 0 AND objid::bigint = $1 AND objsubid = 1)",
    )
    .bind(CHAIN_LOCK)
    .fetch_one(&mut *conn)
    .await?;
    if !held {
        return Err(ApiError::internal(
            "an event was appended outside a transaction",
        ));
    }
    let tail = sqlx::query("SELECT seq, hash FROM event ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut *conn)
        .await?;
    let (seq, prev_hash): (i64, Option<Vec<u8>>) = match tail {
        Some(row) => (row.get::<i64, _>("seq") + 1, Some(row.get("hash"))),
        None => (1, None),
    };
    let origin = permit.origin();
    let id = Uuid::new_v4();
    let via = origin.via.as_str();
    // An agent is an actor of its own kind; the two are never both set.
    // An AI is an actor of its own kind too: the account is its owner's.
    let (actor_type, actor) = match (origin.agent, origin.actor, origin.ai_session) {
        (Some(agent), _, _) => ("agent", Some(agent)),
        (None, Some(owner), Some(_)) => ("ai", Some(owner)),
        (None, Some(account), None) => ("account", Some(account)),
        (None, None, _) => ("system", None),
    };
    let hash = chain_hash(
        seq,
        id,
        at,
        kind,
        actor,
        via,
        node,
        &payload,
        None,
        origin.request_id,
        origin.ip.as_deref(),
        prev_hash.as_deref(),
    );
    sqlx::query(
        "INSERT INTO event (seq, id, at, type, actor_type, actor_id, via, node_id, payload, request_id, ip, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(seq)
    .bind(id)
    .bind(at)
    .bind(kind)
    .bind(actor_type)
    .bind(actor)
    .bind(via)
    .bind(node)
    .bind(sqlx::types::Json(&payload))
    .bind(origin.request_id)
    .bind(origin.ip.as_deref())
    .bind(prev_hash)
    .bind(hash)
    .execute(&mut *conn)
    .await?;
    Ok(seq)
}

/// Tells accounts about an event (the in-app notification list).
pub async fn notify(conn: &mut PgConnection, accounts: &[Uuid], event_seq: i64) -> ApiResult<()> {
    sqlx::query("INSERT INTO notification (account_id, event_seq) SELECT unnest($1::uuid[]), $2")
        .bind(accounts)
        .bind(event_seq)
        .execute(conn)
        .await?;
    Ok(())
}

/// The result of walking the whole chain.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct ChainReport {
    pub events: i64,
    /// The first row whose hash, or whose link to the row before, is wrong.
    pub broken_at: Option<i64>,
}

/// Recomputes every hash from the first row on.
pub async fn verify(conn: &mut PgConnection) -> ApiResult<ChainReport> {
    let mut events = 0;
    let mut expected_seq = 1;
    let mut prev_hash: Option<Vec<u8>> = None;
    let mut after = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT seq, id, at, type, actor_id, via, node_id, payload, blob_ref, request_id, ip, prev_hash, hash
             FROM event WHERE seq > $1 ORDER BY seq LIMIT 1000",
        )
        .bind(after)
        .fetch_all(&mut *conn)
        .await?;
        if rows.is_empty() {
            return Ok(ChainReport {
                events,
                broken_at: None,
            });
        }
        for row in rows {
            let seq: i64 = row.get("seq");
            let stored_prev: Option<Vec<u8>> = row.get("prev_hash");
            let stored_hash: Vec<u8> = row.get("hash");
            let payload: sqlx::types::Json<Value> = row.get("payload");
            let computed = chain_hash(
                seq,
                row.get("id"),
                row.get("at"),
                row.get("type"),
                row.get("actor_id"),
                row.get("via"),
                row.get("node_id"),
                &payload.0,
                row.get::<Option<String>, _>("blob_ref").as_deref(),
                row.get("request_id"),
                row.get::<Option<String>, _>("ip").as_deref(),
                stored_prev.as_deref(),
            );
            if seq != expected_seq || stored_prev != prev_hash || computed != stored_hash {
                return Ok(ChainReport {
                    events,
                    broken_at: Some(seq),
                });
            }
            events += 1;
            expected_seq = seq + 1;
            prev_hash = Some(stored_hash);
            after = seq;
        }
    }
}
