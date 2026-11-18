//! The shared memory: what sessions and people tell the next session about
//! a node — a decision, a convention, a trap, how something is done.
//!
//! One store, read and written the same way by a person in the console
//! and by the AI of a session through PilotTree's tools. Who may read,
//! who may write and what becomes of what is written is the core's to say
//! (`check_memory_read`, `memory_write`, `check_memory_decision`); nothing
//! here decides a permission.
//!
//! Nothing with the shape of a credential is kept: a memory is told to
//! every session that may read the node, and that is no place for one.

use pilottree_core::authz::{Actor, NodeId, Snapshot, Written};
use pilottree_core::builtin::{cap, event};
use pilottree_core::timeline::suspected_secrets;
use pilottree_proto::session::MAX_CONTEXT;
use pilottree_proto::turn::{clip, one_line};
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::operations::Asker;
use crate::state::AppState;
use crate::{events, sessions, settings};

/// What an entry is.
pub const KINDS: [&str; 5] = ["decision", "convention", "pitfall", "procedure", "fact"];
/// The most an entry says.
const MAX_BODY: usize = 8000;
/// The most lines of the index a session is told as it starts.
const INDEX_LINES: usize = 40;

pub const COLUMNS: &str = "m.id, m.seq, m.node_id, n.name AS node_name, m.repository_node, m.kind, m.summary, m.body,
    m.paths, m.commit_ref, m.status, m.actor_type, m.author_id, m.author_name, m.session_id, m.session_name,
    m.turn_id, m.created_at, m.updated_at, m.decided_by_name, m.decided_at, m.decision_note, m.supersedes,
    m.replaced_by, m.needs_check, m.check_reason, m.check_turn,
    (SELECT count(*) FROM memory_use u WHERE u.entry_id = m.id) AS uses";
pub const FROM: &str = "FROM memory_entry m JOIN node n ON n.id = m.node_id";

/// Something to be remembered, as whoever writes it gives it.
#[derive(Clone, Debug, Default)]
pub struct NewEntry {
    pub node: Uuid,
    pub kind: String,
    pub summary: String,
    pub body: String,
    pub paths: Vec<String>,
    pub commit: String,
    /// The entry this one is to take the place of.
    pub supersedes: Option<Uuid>,
}

/// A decision about an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// A proposal takes effect.
    Approve,
    /// A proposal is sent back.
    Reject,
    /// An entry is taken back: no session is told it any more.
    Revoke,
    /// An entry that was taken back or marked out of date is told again.
    Restore,
    /// A file it names changed, and it was looked at: it still holds.
    Confirm,
}

/// Whether a request that came with an API token reaches a capability on
/// a node. A token narrows; an AI has none.
fn covered(asker: &Asker, snapshot: &Snapshot, node: Uuid, capability: &str) -> bool {
    match asker {
        Asker::Person(me) => me.token_covers(snapshot, node, capability),
        Asker::Ai { .. } => true,
    }
}

/// Whether whoever asks may read the memory of a node.
#[must_use]
pub fn may_read(asker: &Asker, snapshot: &Snapshot, node: Uuid, now: OffsetDateTime) -> bool {
    covered(asker, snapshot, node, cap::MEMORY_READ)
        && snapshot
            .check_memory_read(asker.actor(), NodeId(node), now)
            .is_ok()
}

/// The nodes whose memory an actor may read.
#[must_use]
pub fn readable(asker: &Asker, snapshot: &Snapshot, now: OffsetDateTime) -> Vec<Uuid> {
    snapshot
        .node_ids()
        .map(|id| id.0)
        .filter(|&id| may_read(asker, snapshot, id, now))
        .collect()
}

/// Whether this project lets entries take effect without anyone looking
/// first (decision 0003: a setting; as installed, no).
async fn unreviewed(conn: &mut PgConnection) -> ApiResult<bool> {
    Ok(settings::load(conn).await?.memory_approval == "auto")
}

fn invalid(message: &str) -> ApiError {
    ApiError::bad_request("invalid_memory", message.to_owned())
}

/// Brings what was given within what an entry may hold, or says what is
/// wrong with it.
fn checked(new: &NewEntry) -> ApiResult<NewEntry> {
    let summary = one_line(&new.summary);
    if summary.is_empty() {
        return Err(invalid(
            "an entry begins with one line that says what it is",
        ));
    }
    if !KINDS.contains(&new.kind.as_str()) {
        return Err(invalid(
            "an entry is a decision, a convention, a pitfall, a procedure or a fact",
        ));
    }
    let body = new.body.trim();
    if body.len() > MAX_BODY || body.contains('\0') {
        return Err(invalid(
            "an entry is short: eight thousand characters at most",
        ));
    }
    if new.paths.len() > 20 {
        return Err(invalid("an entry names twenty files at most"));
    }
    let mut paths = Vec::new();
    for path in &new.paths {
        let path = path.trim().trim_start_matches("./");
        let plain = !path.is_empty()
            && path.len() <= 500
            && !path.starts_with('/')
            && !path.split('/').any(|part| part == "..")
            && !path.chars().any(char::is_control);
        if !plain {
            return Err(invalid(
                "a file is named as the repository knows it: a path inside it",
            ));
        }
        paths.push(path.to_owned());
    }
    paths.sort();
    paths.dedup();
    let commit = new.commit.trim();
    let hex = commit.len() <= 64 && commit.bytes().all(|b| b.is_ascii_hexdigit());
    if !(commit.is_empty() || (commit.len() >= 7 && hex)) {
        return Err(invalid("a commit is named by its hexadecimal name"));
    }
    // Told to every session that may read the node: no place for a secret.
    let found = suspected_secrets(&format!("{summary}\n{body}"));
    if !found.is_empty() {
        let kinds: Vec<&str> = found.into_iter().collect();
        return Err(ApiError::bad_request(
            "holds_a_secret",
            format!(
                "this looks as if it holds a credential ({}); the shared memory keeps none — say where it is kept instead",
                kinds.join(", ")
            ),
        ));
    }
    Ok(NewEntry {
        node: new.node,
        kind: new.kind.clone(),
        summary,
        body: body.to_owned(),
        paths,
        commit: commit.to_ascii_lowercase(),
        supersedes: new.supersedes,
    })
}

fn author(asker: &Asker) -> (&'static str, Uuid, String, Option<Uuid>, Option<String>) {
    match asker {
        Asker::Person(me) => ("account", me.account, me.username.clone(), None, None),
        Asker::Ai {
            owner,
            owner_name,
            session,
            session_name,
        } => (
            "ai",
            *owner,
            owner_name.clone(),
            Some(*session),
            Some(session_name.clone()),
        ),
    }
}

/// Takes an entry's place: the one it replaces is taken back, and says
/// what replaced it.
async fn replace(
    conn: &mut PgConnection,
    old: Uuid,
    by: Uuid,
    now: OffsetDateTime,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE memory_entry SET status = 'revoked', replaced_by = $2, updated_at = $3
         WHERE id = $1 AND status <> 'revoked'",
    )
    .bind(old)
    .bind(by)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Writes an entry. Returns it and whether it takes effect at once or
/// waits for someone to look.
pub async fn write(state: &AppState, asker: &Asker, new: &NewEntry) -> ApiResult<(Uuid, Written)> {
    let new = checked(new)?;
    let snapshot = state.snapshot().await?;
    let now = state.now();
    if !snapshot.contains_node(NodeId(new.node)) {
        return Err(ApiError::not_found("the node"));
    }
    let mut tx = state.pool.begin().await?;
    let written = snapshot.memory_write(
        asker.actor(),
        NodeId(new.node),
        unreviewed(&mut tx).await?,
        now,
    )?;
    if !covered(asker, &snapshot, new.node, cap::MEMORY_WRITE) {
        return Err(ApiError::forbidden(
            "forbidden",
            "this token does not cover writing to that node's memory",
        ));
    }
    // What it replaces is one the writer may read, on a node they may
    // write to as well: replacing is writing there.
    if let Some(old) = new.supersedes {
        let on: Option<Uuid> = sqlx::query_scalar(
            "SELECT node_id FROM memory_entry WHERE id = $1 AND status <> 'revoked'",
        )
        .bind(old)
        .fetch_optional(&mut *tx)
        .await?;
        let theirs = on.is_some_and(|node| {
            may_read(asker, &snapshot, node, now)
                && snapshot
                    .check_memory_narrowing(asker.actor(), NodeId(node), now)
                    .is_ok()
        });
        if !theirs {
            return Err(ApiError::not_found("the entry to replace"));
        }
    }
    let repository: Option<Uuid> = sessions::setup_for(&mut tx, new.node)
        .await?
        .filter(|(_, setup)| !setup.repository_url.is_empty())
        .map(|(from, _)| from);
    let (actor_type, account, name, session, session_name) = author(asker);
    let id = Uuid::new_v4();
    let active = written == Written::Active;
    sqlx::query(
        "INSERT INTO memory_entry (id, node_id, repository_node, kind, summary, body, paths, commit_ref, status,
             actor_type, author_id, author_name, session_id, session_name, created_at, updated_at, supersedes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15, $16)",
    )
    .bind(id)
    .bind(new.node)
    .bind(repository)
    .bind(&new.kind)
    .bind(&new.summary)
    .bind(&new.body)
    .bind(&new.paths)
    .bind(&new.commit)
    .bind(if active { "active" } else { "proposed" })
    .bind(actor_type)
    .bind(account)
    .bind(&name)
    .bind(session)
    .bind(&session_name)
    .bind(now)
    .bind(new.supersedes)
    .execute(&mut *tx)
    .await?;
    if let (true, Some(old)) = (active, new.supersedes) {
        replace(&mut tx, old, id, now).await?;
    }
    let payload = json!({
        "entry": id, "kind": new.kind, "summary": new.summary, "by": name,
        "session": session, "replaces": new.supersedes,
    });
    let kind = if active {
        event::MEMORY_ADDED
    } else {
        event::MEMORY_PROPOSED
    };
    events::append(&mut tx, &asker.permit(), kind, Some(new.node), payload, now).await?;
    tx.commit().await?;
    Ok((id, written))
}

pub async fn load(conn: &mut PgConnection, id: Uuid, lock: bool) -> ApiResult<PgRow> {
    let lock = if lock { " FOR UPDATE OF m" } else { "" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE m.id = $1{lock}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the entry"))
}

/// Approves, sends back, takes back, brings back or confirms an entry.
/// Never with an API token, never an AI.
pub async fn decide(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    decision: Decision,
    note: &str,
) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    let node: Uuid = row.get("node_id");
    let asker = Asker::Person(Box::new(me.clone()));
    if !may_read(&asker, &snapshot, node, now) {
        return Err(ApiError::not_found("the entry"));
    }
    let permit =
        me.permit_checked(snapshot.check_memory_decision(me.actor(), NodeId(node), now))?;
    let status: String = row.get("status");
    let (next, kind) = match (decision, status.as_str()) {
        (Decision::Approve, "proposed") => ("active", event::MEMORY_APPROVED),
        (Decision::Reject, "proposed") => ("revoked", event::MEMORY_REJECTED),
        (Decision::Revoke, "active" | "stale") => ("revoked", event::MEMORY_REVOKED),
        (Decision::Restore, "revoked" | "stale") => ("active", event::MEMORY_RESTORED),
        (Decision::Confirm, "active") if row.get::<bool, _>("needs_check") => {
            ("active", event::MEMORY_CONFIRMED)
        }
        _ => {
            return Err(ApiError::conflict(
                "not_in_that_state",
                "the entry is not in a state for that any more",
            ));
        }
    };
    let note = clip(note.trim(), 1000);
    sqlx::query(
        "UPDATE memory_entry SET status = $2, decided_by = $3, decided_by_name = $4, decided_at = $5,
             decision_note = $6, updated_at = $5, needs_check = false, check_reason = '',
             replaced_by = CASE WHEN $2 = 'active' THEN NULL ELSE replaced_by END
         WHERE id = $1",
    )
    .bind(id)
    .bind(next)
    .bind(me.account)
    .bind(&me.username)
    .bind(now)
    .bind(note)
    .execute(&mut *tx)
    .await?;
    // A proposal that was to take another entry's place takes it now.
    if decision == Decision::Approve
        && let Some(old) = row.get::<Option<Uuid>, _>("supersedes")
    {
        replace(&mut tx, old, id, now).await?;
    }
    let mut payload = json!({
        "entry": id, "summary": row.get::<String, _>("summary"), "by": me.username,
        "written_by": row.get::<String, _>("author_name"),
    });
    if !note.is_empty() {
        payload["note"] = json!(note);
    }
    events::append(&mut tx, &permit, kind, Some(node), payload, now).await?;
    tx.commit().await?;
    Ok(())
}

/// Marks an entry as out of date. It only narrows: whoever may write to
/// the node's memory may, a session's AI included.
pub async fn mark_stale(state: &AppState, asker: &Asker, id: Uuid, why: &str) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    let node: Uuid = row.get("node_id");
    if !may_read(asker, &snapshot, node, now) {
        return Err(ApiError::not_found("the entry"));
    }
    snapshot.check_memory_narrowing(asker.actor(), NodeId(node), now)?;
    if !covered(asker, &snapshot, node, cap::MEMORY_WRITE) {
        return Err(ApiError::forbidden(
            "forbidden",
            "this token does not cover writing to that node's memory",
        ));
    }
    if row.get::<String, _>("status") != "active" {
        return Err(ApiError::conflict(
            "not_in_that_state",
            "only an entry that is in effect can be marked out of date",
        ));
    }
    let why = clip(why.trim(), 1000);
    sqlx::query(
        "UPDATE memory_entry SET status = 'stale', updated_at = $2, check_reason = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .bind(why)
    .execute(&mut *tx)
    .await?;
    let (_, _, name, session, _) = author(asker);
    events::append(
        &mut tx,
        &asker.permit(),
        event::MEMORY_MARKED_STALE,
        Some(node),
        json!({ "entry": id, "summary": row.get::<String, _>("summary"), "by": name, "session": session, "why": why }),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Folds one entry into another that says the same: the first is taken
/// back and points at the second.
pub async fn merge(state: &AppState, me: &Principal, from: Uuid, into: Uuid) -> ApiResult<()> {
    if from == into {
        return Err(invalid("an entry is not merged into itself"));
    }
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let gone = load(&mut tx, from, true).await?;
    let kept = load(&mut tx, into, true).await?;
    let asker = Asker::Person(Box::new(me.clone()));
    for row in [&gone, &kept] {
        if !may_read(&asker, &snapshot, row.get("node_id"), now) {
            return Err(ApiError::not_found("the entry"));
        }
    }
    // A decision about both.
    let node: Uuid = gone.get("node_id");
    snapshot.check_memory_decision(me.actor(), NodeId(kept.get("node_id")), now)?;
    let permit =
        me.permit_checked(snapshot.check_memory_decision(me.actor(), NodeId(node), now))?;
    if kept.get::<String, _>("status") != "active" || gone.get::<String, _>("status") == "revoked" {
        return Err(ApiError::conflict(
            "not_in_that_state",
            "an entry is merged into one that is in effect, and only while it is not taken back itself",
        ));
    }
    replace(&mut tx, from, into, now).await?;
    events::append(
        &mut tx,
        &permit,
        event::MEMORY_MERGED,
        Some(node),
        json!({
            "entry": from, "summary": gone.get::<String, _>("summary"),
            "into": into, "into_summary": kept.get::<String, _>("summary"), "by": me.username,
        }),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The words of a question, each as a pattern that finds it as written.
fn patterns(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .take(12)
        .map(|word| {
            let escaped = word
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{escaped}%")
        })
        .collect()
}

/// Notes that entries were handed to someone.
async fn used(
    conn: &mut PgConnection,
    asker: &Asker,
    entries: &[Uuid],
    how: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let (actor_type, account, _, session, _) = author(asker);
    sqlx::query(
        "INSERT INTO memory_use (entry_id, how, actor_type, account_id, session_id, at)
         SELECT entry, $2, $3, $4, $5, $6 FROM unnest($1::uuid[]) AS entry",
    )
    .bind(entries)
    .bind(how)
    .bind(actor_type)
    .bind(account)
    .bind(session)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// What is asked of a search.
#[derive(Clone, Debug, Default)]
pub struct Search {
    /// Every word must be in the entry: its line, its text or a file it names.
    pub query: String,
    /// Only entries on these nodes.
    pub nodes: Option<Vec<Uuid>>,
    /// The states looked in.
    pub statuses: Vec<String>,
    /// Only entries someone should look at again.
    pub needs_check: bool,
    pub limit: i64,
    /// Whether being found counts as the entry being used. A person
    /// leafing through the console does not use an entry; a session that
    /// searches does.
    pub counts: bool,
}

/// The entries that answer a search, among those whoever asks may read.
pub async fn search(state: &AppState, asker: &Asker, asked: &Search) -> ApiResult<Vec<PgRow>> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let nodes = readable(asker, &snapshot, now);
    let words = patterns(&asked.query);
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM}
         WHERE m.node_id = ANY($1) AND m.status = ANY($2)
           AND ($3::uuid[] IS NULL OR m.node_id = ANY($3))
           AND (NOT $4 OR m.needs_check)
           AND NOT EXISTS (
               SELECT 1 FROM unnest($5::text[]) AS word
               WHERE NOT (m.summary ILIKE word OR m.body ILIKE word OR m.kind ILIKE word
                          OR array_to_string(m.paths, ' ') ILIKE word))
         ORDER BY (SELECT count(*) FROM unnest($5::text[]) AS word WHERE m.summary ILIKE word) DESC,
                  m.updated_at DESC, m.seq DESC
         LIMIT $6"
    )))
    .bind(&nodes)
    .bind(&asked.statuses)
    .bind(&asked.nodes)
    .bind(asked.needs_check)
    .bind(&words)
    .bind(asked.limit.clamp(1, 500))
    .fetch_all(&mut *conn)
    .await?;
    if asked.counts {
        let found: Vec<Uuid> = rows.iter().map(|row| row.get("id")).collect();
        used(&mut conn, asker, &found, "search", now).await?;
    }
    Ok(rows)
}

/// One entry, in full, if whoever asks may read it. An AI is handed only
/// what is in effect — and what its own session proposed.
pub async fn read(state: &AppState, asker: &Asker, named: &str, counts: bool) -> ApiResult<PgRow> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    let named = named.trim().to_ascii_lowercase();
    let id = match named.parse::<Uuid>() {
        Ok(id) => id,
        // The beginning of an id, as an index gives it.
        Err(_) if named.len() >= 8 && named.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') => {
            let nodes = readable(asker, &snapshot, now);
            let found: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM memory_entry WHERE node_id = ANY($1) AND starts_with(id::text, $2) LIMIT 2",
            )
            .bind(&nodes)
            .bind(&named)
            .fetch_all(&mut *conn)
            .await?;
            match found.as_slice() {
                [one] => *one,
                _ => return Err(ApiError::not_found("the entry")),
            }
        }
        Err(_) => return Err(ApiError::not_found("the entry")),
    };
    let row = load(&mut conn, id, false).await?;
    if !may_read(asker, &snapshot, row.get("node_id"), now) {
        return Err(ApiError::not_found("the entry"));
    }
    if let Asker::Ai { session, .. } = asker {
        let own = row.get::<Option<Uuid>, _>("session_id") == Some(*session);
        let told = match row.get::<String, _>("status").as_str() {
            "active" | "stale" => true,
            "proposed" => own,
            _ => false,
        };
        if !told {
            return Err(ApiError::not_found("the entry"));
        }
    }
    if counts {
        used(&mut conn, asker, &[id], "read", now).await?;
    }
    Ok(row)
}

/// An entry as the API gives it.
#[must_use]
pub fn entry_json(row: &PgRow) -> Value {
    let at = |name: &str| -> Option<String> {
        row.get::<Option<OffsetDateTime>, _>(name)
            .map(crate::api::me::rfc3339)
    };
    json!({
        "id": row.get::<Uuid, _>("id"),
        "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
        "kind": row.get::<String, _>("kind"),
        "summary": row.get::<String, _>("summary"),
        "body": row.get::<String, _>("body"),
        "paths": row.get::<Vec<String>, _>("paths"),
        "commit": row.get::<String, _>("commit_ref"),
        "status": row.get::<String, _>("status"),
        "ai": row.get::<String, _>("actor_type") == "ai",
        "by": row.get::<String, _>("author_name"),
        "author_id": row.get::<Uuid, _>("author_id"),
        "session": row.get::<Option<Uuid>, _>("session_id").map(|id| json!({
            "id": id, "name": row.get::<Option<String>, _>("session_name"),
        })),
        "turn": row.get::<Option<Uuid>, _>("turn_id"),
        "created_at": at("created_at"),
        "updated_at": at("updated_at"),
        "decided_by": row.get::<Option<String>, _>("decided_by_name"),
        "decided_at": at("decided_at"),
        "note": row.get::<String, _>("decision_note"),
        "supersedes": row.get::<Option<Uuid>, _>("supersedes"),
        "replaced_by": row.get::<Option<Uuid>, _>("replaced_by"),
        "needs_check": row.get::<bool, _>("needs_check"),
        "check_reason": row.get::<String, _>("check_reason"),
        "check_turn": row.get::<Option<Uuid>, _>("check_turn"),
        "uses": row.get::<i64, _>("uses"),
    })
}

/// A turn changed these files of a repository: the entries that name one
/// of them are marked for someone to look at again (SPEC §19: memory that
/// refers to a file that changed is to be confirmed).
pub async fn files_changed(
    conn: &mut PgConnection,
    repository: Uuid,
    paths: &[String],
    turn: Uuid,
    now: OffsetDateTime,
) -> ApiResult<u64> {
    if paths.is_empty() {
        return Ok(0);
    }
    let marked = sqlx::query(
        "UPDATE memory_entry m SET needs_check = true, check_turn = $3, updated_at = $4,
             check_reason = (SELECT 'changed since: ' || string_agg(path, ', ')
                             FROM (SELECT path FROM unnest(m.paths) AS path WHERE path = ANY($2) LIMIT 5) AS hit)
         WHERE m.repository_node = $1 AND m.status = 'active' AND m.paths && $2
           AND (m.turn_id IS DISTINCT FROM $3)",
    )
    .bind(repository)
    .bind(paths)
    .bind(turn)
    .bind(now)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(marked)
}

/// A turn's record has arrived: what its session wrote to the memory and
/// was handed from it since the turn before was written and handed in
/// this turn. By the order things reached the server, not by the clocks:
/// the machine's and the server's need not agree.
pub async fn in_turn(conn: &mut PgConnection, session: Uuid, turn: Uuid) -> ApiResult<()> {
    for table in ["memory_entry", "memory_use"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET turn_id = $2 WHERE session_id = $1 AND turn_id IS NULL"
        )))
        .bind(session)
        .bind(turn)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// What a session is told as it starts: where it is, and one line for
/// each thing the project remembers about that — the session's node and
/// what it hangs under, its machine and what that hangs under. An index,
/// not the memory: the AI reads an entry when it needs it.
pub async fn index_for(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    row: &PgRow,
    now: OffsetDateTime,
) -> ApiResult<String> {
    let owner: Uuid = row.get("owner_id");
    let actor = Actor::Ai {
        owner: pilottree_core::authz::AccountId(owner),
    };
    let mut nodes = Vec::new();
    for start in [
        row.get::<Uuid, _>("node_id"),
        row.get::<Uuid, _>("machine_node_id"),
    ] {
        let mut at = Some(NodeId(start));
        while let Some(node) = at {
            if !nodes.contains(&node.0) && snapshot.check_memory_read(actor, node, now).is_ok() {
                nodes.push(node.0);
            }
            at = snapshot.parent(node);
        }
    }
    let names = sqlx::query(
        "SELECT (SELECT name FROM node WHERE id = $1) AS node_name,
                (SELECT name FROM node WHERE id = $2) AS machine_name",
    )
    .bind(row.get::<Uuid, _>("node_id"))
    .bind(row.get::<Uuid, _>("machine_node_id"))
    .fetch_one(&mut *conn)
    .await?;
    let mut text = format!(
        "PilotTree: this is the session \"{}\" of {}, about the node {}, on the machine {}.\n",
        one_line(&row.get::<String, _>("name")),
        row.get::<String, _>("owner_username"),
        names
            .get::<Option<String>, _>("node_name")
            .unwrap_or_default(),
        names
            .get::<Option<String>, _>("machine_name")
            .unwrap_or_default(),
    );
    let entries = sqlx::query(
        "SELECT m.id, m.kind, m.summary, m.needs_check, n.name AS node_name,
                (SELECT count(*) FROM memory_entry WHERE node_id = ANY($1) AND status = 'active') AS all_of_them
         FROM memory_entry m JOIN node n ON n.id = m.node_id
         WHERE m.node_id = ANY($1) AND m.status = 'active'
         ORDER BY m.needs_check, (SELECT count(*) FROM memory_use u WHERE u.entry_id = m.id) DESC, m.seq DESC
         LIMIT $2",
    )
    .bind(&nodes)
    .bind(i64::try_from(INDEX_LINES).unwrap_or(40))
    .fetch_all(&mut *conn)
    .await?;
    let manuals: Vec<String> = sqlx::query_scalar(
        "SELECT n.name FROM manual d JOIN node n ON n.id = d.node_id WHERE d.node_id = ANY($1) ORDER BY n.name",
    )
    .bind(&nodes)
    .fetch_all(&mut *conn)
    .await?;
    if entries.is_empty() {
        text.push_str(
            "The project's shared memory holds nothing about this yet. When you learn what the next session should know, say so with memory_propose.\n",
        );
    } else {
        text.push_str(
            "What the project remembers about this, one line each — read one in full with memory_get, look for more with memory_search:\n",
        );
        for entry in &entries {
            let id = entry.get::<Uuid, _>("id").to_string();
            let line = format!(
                "- [{}] {} ({}; id {}{})\n",
                entry.get::<String, _>("kind"),
                entry.get::<String, _>("summary"),
                entry.get::<String, _>("node_name"),
                &id[..8],
                if entry.get::<bool, _>("needs_check") {
                    "; a file it names has changed since — check before relying on it"
                } else {
                    ""
                },
            );
            // Never more than a runtime takes at its start.
            if text.len() + line.len() > MAX_CONTEXT - 400 {
                break;
            }
            text.push_str(&line);
        }
        let all: i64 = entries[0].get("all_of_them");
        let shown = i64::try_from(text.lines().count()).unwrap_or(0) - 2;
        if all > shown {
            text.push_str(&format!(
                "…and {} more: memory_search finds them.\n",
                all - shown
            ));
        }
    }
    if !manuals.is_empty() {
        text.push_str(&format!(
            "There is a manual page, written for people, for: {}. Read one with manual_get.\n",
            manuals.join(", ")
        ));
    }
    Ok(clip(&text, MAX_CONTEXT).to_owned())
}

/// Entries as a markdown document: for keeping in a repository, and as
/// the makings of a manual.
#[must_use]
pub fn markdown(title: &str, rows: &[PgRow]) -> String {
    let mut text = format!("# {title}\n");
    for kind in KINDS {
        let of_kind: Vec<&PgRow> = rows
            .iter()
            .filter(|row| row.get::<String, _>("kind") == kind)
            .collect();
        if of_kind.is_empty() {
            continue;
        }
        let heading = match kind {
            "decision" => "Decisions",
            "convention" => "Conventions",
            "pitfall" => "Pitfalls",
            "procedure" => "Procedures",
            _ => "Facts",
        };
        text.push_str(&format!("\n## {heading}\n"));
        for row in of_kind {
            text.push_str(&format!("\n### {}\n\n", row.get::<String, _>("summary")));
            let body: String = row.get("body");
            if !body.is_empty() {
                text.push_str(&body);
                text.push_str("\n\n");
            }
            let paths: Vec<String> = row.get("paths");
            if !paths.is_empty() {
                text.push_str(&format!("Files: `{}`\n\n", paths.join("`, `")));
            }
            let commit: String = row.get("commit_ref");
            if !commit.is_empty() {
                text.push_str(&format!("Commit: `{commit}`\n\n"));
            }
            text.push_str(&format!(
                "_{} · {} · {}_\n",
                row.get::<String, _>("node_name"),
                row.get::<String, _>("author_name"),
                row.get::<OffsetDateTime, _>("created_at").date(),
            ));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(summary: &str, body: &str) -> NewEntry {
        NewEntry {
            node: Uuid::nil(),
            kind: "pitfall".to_owned(),
            summary: summary.to_owned(),
            body: body.to_owned(),
            ..NewEntry::default()
        }
    }

    #[test]
    fn an_entry_is_one_line_and_a_short_text() {
        let good = checked(&NewEntry {
            paths: vec![
                "./src/app.ts".to_owned(),
                "src/app.ts".to_owned(),
                " db/schema.sql ".to_owned(),
            ],
            commit: "A1B2C3D4".to_owned(),
            ..entry(
                "\n  The staging database is shared\nsecond line",
                "  Do not truncate it.  ",
            )
        })
        .unwrap();
        assert_eq!(good.summary, "The staging database is shared");
        assert_eq!(good.body, "Do not truncate it.");
        assert_eq!(good.paths, ["db/schema.sql", "src/app.ts"]);
        assert_eq!(good.commit, "a1b2c3d4");
        for bad in [
            entry("", "text"),
            entry("  \n ", "text"),
            NewEntry {
                kind: "rumour".to_owned(),
                ..entry("x", "")
            },
            entry("x", &"y".repeat(MAX_BODY + 1)),
            NewEntry {
                paths: vec!["/etc/passwd".to_owned()],
                ..entry("x", "")
            },
            NewEntry {
                paths: vec!["../outside".to_owned()],
                ..entry("x", "")
            },
            NewEntry {
                paths: (0..21).map(|n| format!("f{n}")).collect(),
                ..entry("x", "")
            },
            NewEntry {
                commit: "main".to_owned(),
                ..entry("x", "")
            },
            NewEntry {
                commit: "abc".to_owned(),
                ..entry("x", "")
            },
        ] {
            assert_eq!(checked(&bad).unwrap_err().status.as_u16(), 400, "{bad:?}");
        }
    }

    #[test]
    fn what_looks_like_a_credential_is_not_remembered() {
        let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        for (summary, body) in [
            ("The deploy key", format!("it is {key}")),
            (&format!("Use {key}") as &str, String::new()),
            (
                "The signing key",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
                    .to_owned(),
            ),
        ] {
            let refused = checked(&entry(summary, &body)).unwrap_err();
            assert_eq!(refused.code, "holds_a_secret", "{summary}");
        }
        // Where one is kept is what belongs here.
        assert!(
            checked(&entry(
                "The deploy key",
                "is in the vault, under deploy/prod"
            ))
            .is_ok()
        );
    }

    #[test]
    fn every_word_of_a_question_is_looked_for_as_written() {
        assert_eq!(
            patterns("  staging   100%_done "),
            ["%staging%", "%100\\%\\_done%"]
        );
        assert!(patterns("").is_empty());
        assert_eq!(patterns(&"word ".repeat(30)).len(), 12);
    }
}
