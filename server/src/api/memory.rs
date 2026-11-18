//! The shared memory, for people: what a node's sessions are told, what
//! waits for someone to look at it, and taking an entry back.
//!
//! Who may read, write and decide is the core's to say; `crate::memory`
//! asks it, and nothing here decides a permission.

use axum::extract::State;
use pilottree_core::authz::{NodeId, Snapshot, VIEW, Written};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params};
use crate::memory::{self, Decision, NewEntry, Search};
use crate::operations::Asker;
use crate::state::AppState;

fn asker(me: &Principal) -> Asker {
    Asker::Person(Box::new(me.clone()))
}

/// An entry with what the caller may do with it now.
fn shown(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> Value {
    let node = NodeId(row.get("node_id"));
    let status: String = row.get("status");
    let decides = me.token.is_none()
        && snapshot
            .check_memory_decision(me.actor(), node, now)
            .is_ok();
    let narrows = snapshot
        .check_memory_narrowing(me.actor(), node, now)
        .is_ok();
    let mut entry = memory::entry_json(row);
    entry["mine"] = json!(row.get::<Uuid, _>("author_id") == me.account);
    entry["can"] = json!({
        "approve": decides && status == "proposed",
        "reject": decides && status == "proposed",
        "revoke": decides && matches!(status.as_str(), "active" | "stale"),
        "restore": decides && matches!(status.as_str(), "revoked" | "stale"),
        "confirm": decides && status == "active" && row.get::<bool, _>("needs_check"),
        "merge": decides && status != "revoked",
        "stale": narrows && status == "active",
        "replace": narrows && status != "revoked",
    });
    entry
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    /// Entries on this node and below.
    node: Option<Uuid>,
    /// Also those on what the node hangs under: what a session there is told.
    #[serde(default)]
    above: bool,
    q: Option<String>,
    /// `active` (the default), `proposed`, `stale`, `revoked`, separated
    /// by commas; `all` for every one.
    status: Option<String>,
    #[serde(default)]
    needs_check: bool,
    limit: Option<i64>,
}

pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let nodes = match query.node {
        Some(node) => {
            if !me.allowed(&snapshot, node, VIEW, meta.now) {
                return Err(ApiError::not_found("the node"));
            }
            let mut nodes: Vec<Uuid> = snapshot
                .node_ids()
                .filter(|id| snapshot.is_at_or_below(*id, NodeId(node)))
                .map(|id| id.0)
                .collect();
            if query.above {
                let mut at = snapshot.parent(NodeId(node));
                while let Some(parent) = at {
                    nodes.push(parent.0);
                    at = snapshot.parent(parent);
                }
            }
            Some(nodes)
        }
        None => None,
    };
    let statuses: Vec<String> = match query.status.as_deref() {
        None | Some("") => vec!["active".to_owned()],
        Some("all") => ["proposed", "active", "stale", "revoked"]
            .map(str::to_owned)
            .to_vec(),
        Some(given) => given.split(',').map(|s| s.trim().to_owned()).collect(),
    };
    let asked = Search {
        query: query.q.unwrap_or_default(),
        nodes,
        statuses,
        needs_check: query.needs_check,
        limit: query.limit.unwrap_or(200),
        counts: false,
    };
    let rows = memory::search(&state, &asker(&me), &asked).await?;
    let entries: Vec<Value> = rows
        .iter()
        .map(|row| shown(&me, &snapshot, row, meta.now))
        .collect();
    // What waits for the caller's look, wherever it is.
    let waiting = rows
        .iter()
        .filter(|row| row.get::<String, _>("status") == "proposed")
        .count();
    Ok(axum::Json(
        json!({ "entries": entries, "proposed": waiting }),
    ))
}

pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let row = memory::read(&state, &asker(&me), &id.to_string(), false).await?;
    let mut entry = shown(&me, &snapshot, &row, meta.now);
    // Who was handed it, and in which turn: what to look at when it is
    // taken back.
    let uses = sqlx::query(
        "SELECT u.how, u.actor_type, u.at, u.session_id, u.turn_id, a.username,
                (SELECT s.name FROM session s WHERE s.id = u.session_id) AS session_name
         FROM memory_use u JOIN account a ON a.id = u.account_id
         WHERE u.entry_id = $1 ORDER BY u.at DESC, u.id DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    entry["used"] = uses
        .iter()
        .map(|used| {
            json!({
                "how": used.get::<String, _>("how"),
                "ai": used.get::<String, _>("actor_type") == "ai",
                "by": used.get::<String, _>("username"),
                "at": opt_rfc3339(Some(used.get("at"))),
                "session": used.get::<Option<Uuid>, _>("session_id").map(|session| json!({
                    "id": session, "name": used.get::<Option<String>, _>("session_name"),
                })),
                "turn": used.get::<Option<Uuid>, _>("turn_id"),
            })
        })
        .collect();
    Ok(axum::Json(entry))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteBody {
    kind: String,
    summary: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    commit: String,
    #[serde(default)]
    supersedes: Option<Uuid>,
}

/// Writes an entry to a node's memory. It takes effect at once or waits
/// for someone to look, as the core says.
pub async fn write(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<WriteBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let new = NewEntry {
        node,
        kind: body.kind,
        summary: body.summary,
        body: body.body,
        paths: body.paths,
        commit: body.commit,
        supersedes: body.supersedes,
    };
    let (id, written) = memory::write(&state, &asker(&me), &new).await?;
    Ok(axum::Json(json!({
        "id": id,
        "status": if written == Written::Active { "active" } else { "proposed" },
    })))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NoteBody {
    note: String,
}

async fn decided(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    decision: Decision,
    note: &str,
) -> ApiResult<axum::Json<Value>> {
    memory::decide(state, me, id, decision, note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn approve(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    decided(&state, &me, id, Decision::Approve, &body.note).await
}

pub async fn reject(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    decided(&state, &me, id, Decision::Reject, &body.note).await
}

pub async fn revoke(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    decided(&state, &me, id, Decision::Revoke, &body.note).await
}

pub async fn restore(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    decided(&state, &me, id, Decision::Restore, &body.note).await
}

pub async fn confirm(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    decided(&state, &me, id, Decision::Confirm, &body.note).await
}

/// Marks an entry as out of date: whoever may write to the node's memory.
pub async fn stale(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    memory::mark_stale(&state, &asker(&me), id, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeBody {
    /// The entry that stays.
    into: Uuid,
}

pub async fn merge(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<MergeBody>,
) -> ApiResult<axum::Json<Value>> {
    memory::merge(&state, &me, id, body.into).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// What a node and the nodes below it remember, as one markdown
/// document: for keeping in a repository, and as the makings of a manual.
pub async fn export(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let nodes: Vec<Uuid> = snapshot
        .node_ids()
        .filter(|id| snapshot.is_at_or_below(*id, NodeId(node)))
        .map(|id| id.0)
        .collect();
    let asked = Search {
        nodes: Some(nodes),
        statuses: vec!["active".to_owned()],
        limit: 500,
        ..Search::default()
    };
    let rows = memory::search(&state, &asker(&me), &asked).await?;
    let name: String = sqlx::query_scalar("SELECT name FROM node WHERE id = $1")
        .bind(node)
        .fetch_one(&state.pool)
        .await?;
    Ok(axum::Json(json!({
        "entries": rows.len(),
        "markdown": memory::markdown(&format!("What is remembered about {name}"), &rows),
    })))
}

// ───────────────────────── manuals ─────────────────────────

/// A node's manual page, with its versions for whoever may write it.
pub async fn manual(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let asker = asker(&me);
    let mut conn = state.pool.acquire().await?;
    let page = crate::manuals::published(&mut conn, &snapshot, &asker, node, meta.now).await?;
    let at = NodeId(node);
    let writes = snapshot
        .check_memory_narrowing(me.actor(), at, meta.now)
        .is_ok();
    let publishes = me.token.is_none()
        && snapshot
            .check_memory_decision(me.actor(), at, meta.now)
            .is_ok();
    // Drafts are for whoever writes or publishes; a reader sees the page.
    let versions = if writes || publishes {
        sqlx::query(
            "SELECT id, title, status, actor_type, author_name, created_at, decided_by_name, decided_at,
                    decision_note, length(body) AS characters
             FROM manual_version WHERE node_id = $1 ORDER BY seq DESC LIMIT 50",
        )
        .bind(node)
        .fetch_all(&mut *conn)
        .await?
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "title": row.get::<String, _>("title"),
                "status": row.get::<String, _>("status"),
                "ai": row.get::<String, _>("actor_type") == "ai",
                "by": row.get::<String, _>("author_name"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
                "decided_by": row.get::<Option<String>, _>("decided_by_name"),
                "decided_at": opt_rfc3339(row.get("decided_at")),
                "note": row.get::<String, _>("decision_note"),
                "characters": row.get::<i32, _>("characters"),
            })
        })
        .collect()
    } else {
        Vec::new()
    };
    Ok(axum::Json(json!({
        "page": page,
        "versions": versions,
        "can": { "write": writes, "publish": publishes },
    })))
}

/// One version of a node's page, in full: for whoever writes or publishes.
pub async fn manual_version(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(version): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let row = sqlx::query(
        "SELECT node_id, title, body, status, actor_type, author_name, created_at FROM manual_version WHERE id = $1",
    )
    .bind(version)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("the version"))?;
    let node: Uuid = row.get("node_id");
    let asker = asker(&me);
    let reads = memory::may_read(&asker, &snapshot, node, meta.now);
    let at = NodeId(node);
    let involved = snapshot
        .check_memory_narrowing(me.actor(), at, meta.now)
        .is_ok()
        || snapshot
            .check_memory_decision(me.actor(), at, meta.now)
            .is_ok();
    if !(reads && involved) {
        return Err(ApiError::not_found("the version"));
    }
    Ok(axum::Json(json!({
        "id": version,
        "node": node,
        "title": row.get::<String, _>("title"),
        "body": row.get::<String, _>("body"),
        "status": row.get::<String, _>("status"),
        "ai": row.get::<String, _>("actor_type") == "ai",
        "by": row.get::<String, _>("author_name"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualBody {
    title: String,
    body: String,
}

/// Writes a version of a node's page: published at once for someone who
/// could publish it, a draft otherwise.
pub async fn manual_write(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<ManualBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let (id, published) =
        crate::manuals::draft(&state, &asker(&me), node, &body.title, &body.body).await?;
    Ok(axum::Json(json!({ "id": id, "published": published })))
}

pub async fn manual_publish(
    State(state): State<AppState>,
    Me(me): Me,
    Id(version): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    crate::manuals::decide(&state, &me, version, true, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn manual_reject(
    State(state): State<AppState>,
    Me(me): Me,
    Id(version): Id,
    Body(body): Body<NoteBody>,
) -> ApiResult<axum::Json<Value>> {
    crate::manuals::decide(&state, &me, version, false, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}
