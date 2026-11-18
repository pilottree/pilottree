//! Work items: one aim — a feature, a fix, a piece of upkeep — and what
//! belongs to it: the nodes it is about, the sessions working on it, the
//! deliveries and deployments that carry it out. A title, someone who
//! answers for it, a state and its links: not a project-management tool
//! (SPEC §19).
//!
//! A work item is about nodes, and is seen by whoever sees one of them —
//! and by whoever made it or answers for it. Whoever sees it may change
//! it. Nothing about it gives anyone anything: what is linked to it is
//! shown only to those who may see that thing itself.

use axum::extract::{Path, State};
use pilottree_core::authz::{Snapshot, VIEW};
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta, Params, db_conflict};
use crate::state::AppState;

const STATUSES: [&str; 4] = ["open", "in_progress", "done", "dropped"];
const KINDS: [&str; 4] = ["node", "session", "delivery", "deployment"];

/// What a link of a work item points at: the node it is on, a name for
/// it, and what else is worth showing of it.
struct Linked {
    kind: String,
    id: Uuid,
    node: Option<Uuid>,
    /// Whose it is, where it is someone's.
    owner: Option<Uuid>,
    shown: Value,
}

async fn links_of(conn: &mut PgConnection, item: Uuid) -> ApiResult<Vec<Linked>> {
    let rows = sqlx::query(
        "SELECT l.kind, l.ref_id,
                n.name AS node_name,
                s.name AS session_name, s.node_id AS session_node, s.owner_id AS session_owner, s.state AS session_state,
                d.title AS delivery_title, d.node_id AS delivery_node, d.state AS delivery_state,
                d.submitter_id AS delivery_by,
                p.version AS deploy_version, p.node_id AS deploy_node, p.state AS deploy_state,
                (SELECT name FROM node WHERE id = p.node_id) AS deploy_node_name
         FROM work_item_link l
              LEFT JOIN node n ON l.kind = 'node' AND n.id = l.ref_id
              LEFT JOIN session s ON l.kind = 'session' AND s.id = l.ref_id
              LEFT JOIN delivery d ON l.kind = 'delivery' AND d.id = l.ref_id
              LEFT JOIN deployment p ON l.kind = 'deployment' AND p.id = l.ref_id
         WHERE l.work_item_id = $1 ORDER BY l.added_at, l.ref_id",
    )
    .bind(item)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            let kind: String = row.get("kind");
            let id: Uuid = row.get("ref_id");
            let (node, owner, shown) = match kind.as_str() {
                "node" => (
                    row.get::<Option<String>, _>("node_name").map(|_| id),
                    None,
                    json!({ "name": row.get::<Option<String>, _>("node_name") }),
                ),
                "session" => (
                    row.get("session_node"),
                    row.get("session_owner"),
                    json!({
                        "name": row.get::<Option<String>, _>("session_name"),
                        "state": row.get::<Option<String>, _>("session_state"),
                    }),
                ),
                "delivery" => (
                    row.get("delivery_node"),
                    row.get("delivery_by"),
                    json!({
                        "name": row.get::<Option<String>, _>("delivery_title"),
                        "state": row.get::<Option<String>, _>("delivery_state"),
                    }),
                ),
                _ => (
                    row.get("deploy_node"),
                    None,
                    json!({
                        "name": row.get::<Option<String>, _>("deploy_version"),
                        "state": row.get::<Option<String>, _>("deploy_state"),
                        "node_name": row.get::<Option<String>, _>("deploy_node_name"),
                    }),
                ),
            };
            Linked {
                kind,
                id,
                node,
                owner,
                shown,
            }
        })
        .collect())
}

/// Whether the caller may see what a link points at.
fn sees(me: &Principal, snapshot: &Snapshot, link: &Linked, now: OffsetDateTime) -> bool {
    link.owner == Some(me.account)
        || link
            .node
            .is_some_and(|node| me.allowed(snapshot, node, VIEW, now))
}

/// Whether the caller may see a work item: they made it or answer for
/// it, or see something it is linked to.
fn visible(
    me: &Principal,
    snapshot: &Snapshot,
    row: &sqlx::postgres::PgRow,
    links: &[Linked],
    now: OffsetDateTime,
) -> bool {
    row.get::<Option<Uuid>, _>("owner_id") == Some(me.account)
        || row.get::<Option<Uuid>, _>("created_by") == Some(me.account)
        || links.iter().any(|link| sees(me, snapshot, link, now))
}

fn item_json(
    me: &Principal,
    snapshot: &Snapshot,
    row: &sqlx::postgres::PgRow,
    links: &[Linked],
    now: OffsetDateTime,
) -> Value {
    let shown: Vec<Value> = links
        .iter()
        .filter(|link| sees(me, snapshot, link, now))
        .map(|link| {
            let mut shown = link.shown.clone();
            shown["kind"] = json!(link.kind);
            shown["id"] = json!(link.id);
            shown
        })
        .collect();
    json!({
        "id": row.get::<Uuid, _>("id"),
        "title": row.get::<String, _>("title"),
        "description": row.get::<String, _>("description"),
        "status": row.get::<String, _>("status"),
        "owner": row.get::<Option<Uuid>, _>("owner_id").map(|id| json!({
            "id": id,
            "username": row.get::<Option<String>, _>("owner_name"),
            "display_name": row.get::<Option<String>, _>("owner_display"),
        })),
        "mine": row.get::<Option<Uuid>, _>("owner_id") == Some(me.account),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        "closed_at": opt_rfc3339(row.get("closed_at")),
        "links": shown,
        // Links to what the caller may not see are counted, not shown.
        "hidden_links": links.len() - shown_count(links, me, snapshot, now),
    })
}

fn shown_count(
    links: &[Linked],
    me: &Principal,
    snapshot: &Snapshot,
    now: OffsetDateTime,
) -> usize {
    links
        .iter()
        .filter(|link| sees(me, snapshot, link, now))
        .count()
}

const SELECT: &str =
    "SELECT w.id, w.title, w.description, w.status, w.owner_id, w.created_by, w.created_at,
    w.updated_at, w.closed_at, o.username AS owner_name, o.display_name AS owner_display
    FROM work_item w LEFT JOIN account o ON o.id = w.owner_id";

async fn load(
    conn: &mut PgConnection,
    me: &Principal,
    snapshot: &Snapshot,
    id: Uuid,
    now: OffsetDateTime,
    lock: bool,
) -> ApiResult<(sqlx::postgres::PgRow, Vec<Linked>)> {
    let lock = if lock { " FOR UPDATE OF w" } else { "" };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE w.id = $1{lock}"
    )))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the work item"))?;
    let links = links_of(conn, id).await?;
    if !visible(me, snapshot, &row, &links, now) {
        return Err(ApiError::not_found("the work item"));
    }
    Ok((row, links))
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    /// `open` (not done or dropped; the default), or `all`.
    show: Option<String>,
    #[serde(default)]
    mine: bool,
    /// Those about this node or one below it.
    node: Option<Uuid>,
}

pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let all = query.show.as_deref() == Some("all");
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE ($1 OR w.closed_at IS NULL) AND (NOT $2 OR w.owner_id = $3)
         ORDER BY w.closed_at IS NOT NULL, w.updated_at DESC LIMIT 1000"
    )))
    .bind(all)
    .bind(query.mine)
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let mut conn = state.pool.acquire().await?;
    let mut items = Vec::new();
    for row in &rows {
        let links = links_of(&mut conn, row.get("id")).await?;
        if !visible(&me, &snapshot, row, &links, meta.now) {
            continue;
        }
        let about = query.node.is_none_or(|node| {
            links.iter().any(|link| {
                link.node.is_some_and(|linked| {
                    snapshot.is_at_or_below(
                        pilottree_core::authz::NodeId(linked),
                        pilottree_core::authz::NodeId(node),
                    )
                })
            })
        });
        if about {
            items.push(item_json(&me, &snapshot, row, &links, meta.now));
        }
    }
    Ok(axum::Json(json!({ "work_items": items })))
}

pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let (row, links) = load(&mut conn, &me, &snapshot, id, meta.now, false).await?;
    Ok(axum::Json(item_json(
        &me, &snapshot, &row, &links, meta.now,
    )))
}

fn clean_title(title: &str) -> ApiResult<String> {
    let title = pilottree_proto::turn::one_line(title);
    if title.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_title",
            "a work item has a title of one line",
        ));
    }
    Ok(title)
}

async fn active_account(conn: &mut PgConnection, account: Uuid) -> ApiResult<()> {
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM account WHERE id = $1 AND status = 'active')",
    )
    .bind(account)
    .fetch_one(conn)
    .await?;
    if known {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "invalid_owner",
            "whoever answers for a work item is an active account",
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    title: String,
    #[serde(default)]
    description: String,
    /// What it is about: a node the caller sees.
    node: Uuid,
    /// Who answers for it. Left out: whoever makes it.
    owner: Option<Uuid>,
}

pub async fn create(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<CreateBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = me
        .permit_node(&snapshot, body.node, VIEW, meta.now)
        .map_err(|_| ApiError::not_found("the node"))?;
    let title = clean_title(&body.title)?;
    let owner = body.owner.unwrap_or(me.account);
    let id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    active_account(&mut tx, owner).await?;
    sqlx::query(
        "INSERT INTO work_item (id, title, description, owner_id, status, created_by, created_at, updated_at)
         VALUES ($1, $2, $3, $4, 'open', $5, $6, $6)",
    )
    .bind(id)
    .bind(&title)
    .bind(pilottree_proto::turn::clip(body.description.trim(), 8000))
    .bind(owner)
    .bind(me.account)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO work_item_link (work_item_id, kind, ref_id, added_by, added_at) VALUES ($1, 'node', $2, $3, $4)",
    )
    .bind(id)
    .bind(body.node)
    .bind(me.account)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::WORK_ITEM_CREATED,
        Some(body.node),
        json!({ "work_item": id, "title": title, "owner": owner }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PatchBody {
    title: Option<String>,
    description: Option<String>,
    status: Option<String>,
    /// `null` leaves it with nobody.
    #[serde(deserialize_with = "present")]
    owner: Option<Option<Uuid>>,
}

/// Tells a field that was sent as `null` from one that was not sent.
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// The node an event about a work item is kept under: one it is about
/// that the caller sees.
fn anchor(
    me: &Principal,
    snapshot: &Snapshot,
    links: &[Linked],
    now: OffsetDateTime,
) -> Option<Uuid> {
    links
        .iter()
        .filter_map(|link| link.node)
        .find(|node| me.allowed(snapshot, *node, VIEW, now))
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
    let (row, links) = load(&mut tx, &me, &snapshot, id, meta.now, true).await?;
    let permit = me.permit_asking();
    let title = body.title.as_deref().map(clean_title).transpose()?;
    if let Some(status) = &body.status
        && !STATUSES.contains(&status.as_str())
    {
        return Err(ApiError::bad_request(
            "invalid_work_status",
            "a work item is open, in_progress, done or dropped",
        ));
    }
    if let Some(Some(owner)) = body.owner {
        active_account(&mut tx, owner).await?;
    }
    let status = body
        .status
        .clone()
        .unwrap_or_else(|| row.get::<String, _>("status"));
    let closed = matches!(status.as_str(), "done" | "dropped");
    let was_closed: Option<OffsetDateTime> = row.get("closed_at");
    let owner = match body.owner {
        Some(owner) => owner,
        None => row.get("owner_id"),
    };
    sqlx::query(
        "UPDATE work_item SET title = COALESCE($2, title), description = COALESCE($3, description),
             status = $4, owner_id = $5, updated_at = $6, closed_at = $7
         WHERE id = $1",
    )
    .bind(id)
    .bind(&title)
    .bind(
        body.description
            .as_deref()
            .map(|text| pilottree_proto::turn::clip(text.trim(), 8000).to_owned()),
    )
    .bind(&status)
    .bind(owner)
    .bind(meta.now)
    .bind(if closed {
        was_closed.or(Some(meta.now))
    } else {
        None
    })
    .execute(&mut *tx)
    .await?;
    let mut changed =
        json!({ "work_item": id, "title": title.clone().unwrap_or_else(|| row.get("title")) });
    if body.status.is_some() {
        changed["status"] = json!(status);
    }
    if body.owner.is_some() {
        changed["owner"] = json!(owner);
    }
    events::append(
        &mut tx,
        &permit,
        event::WORK_ITEM_UPDATED,
        anchor(&me, &snapshot, &links, meta.now),
        changed,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// The node what is to be linked is on, and whose it is — if there is
/// such a thing.
async fn target(conn: &mut PgConnection, kind: &str, id: Uuid) -> ApiResult<(Uuid, Option<Uuid>)> {
    let query = match kind {
        "node" => "SELECT id AS node_id, NULL::uuid AS owner_id FROM node WHERE id = $1",
        "session" => "SELECT node_id, owner_id FROM session WHERE id = $1",
        "delivery" => "SELECT node_id, submitter_id AS owner_id FROM delivery WHERE id = $1",
        "deployment" => "SELECT node_id, NULL::uuid AS owner_id FROM deployment WHERE id = $1",
        _ => {
            return Err(ApiError::bad_request(
                "invalid_kind",
                "a work item is linked to a node, a session, a delivery or a deployment",
            ));
        }
    };
    let row = sqlx::query(query)
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| ApiError::not_found("what is to be linked"))?;
    Ok((row.get("node_id"), row.get("owner_id")))
}

/// Links something to a work item, in the caller's transaction. Whoever
/// links it must see it.
pub async fn link_in(
    conn: &mut PgConnection,
    me: &Principal,
    snapshot: &Snapshot,
    item: Uuid,
    kind: &str,
    id: Uuid,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let (_, links) = load(conn, me, snapshot, item, now, true).await?;
    if !KINDS.contains(&kind) {
        return Err(ApiError::bad_request(
            "invalid_kind",
            "a work item is linked to a node, a session, a delivery or a deployment",
        ));
    }
    let (node, owner) = target(conn, kind, id).await?;
    if owner != Some(me.account) && !me.allowed(snapshot, node, VIEW, now) {
        return Err(ApiError::not_found("what is to be linked"));
    }
    if links.len() >= 500 {
        return Err(ApiError::conflict(
            "too_many_links",
            "a work item has five hundred links at most",
        ));
    }
    sqlx::query(
        "INSERT INTO work_item_link (work_item_id, kind, ref_id, added_by, added_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING",
    )
    .bind(item)
    .bind(kind)
    .bind(id)
    .bind(me.account)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(db_conflict)?;
    sqlx::query("UPDATE work_item SET updated_at = $2 WHERE id = $1")
        .bind(item)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    events::append(
        conn,
        &me.permit_asking(),
        event::WORK_ITEM_LINKED,
        Some(node),
        json!({ "work_item": item, "kind": kind, "id": id }),
        now,
    )
    .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkBody {
    kind: String,
    id: Uuid,
}

pub async fn link(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(item): Id,
    Body(body): Body<LinkBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    link_in(&mut tx, &me, &snapshot, item, &body.kind, body.id, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Takes a link away. The last node a work item is about stays: without
/// one, nobody but its maker would see it any more.
pub async fn unlink(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path((item, kind, id)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let (_, links) = load(&mut tx, &me, &snapshot, item, meta.now, true).await?;
    let Some(link) = links.iter().find(|link| link.kind == kind && link.id == id) else {
        return Err(ApiError::not_found("that link"));
    };
    if !sees(&me, &snapshot, link, meta.now) {
        return Err(ApiError::not_found("that link"));
    }
    let nodes = links.iter().filter(|link| link.kind == "node").count();
    if kind == "node" && nodes <= 1 {
        return Err(ApiError::conflict(
            "last_node",
            "a work item stays about at least one node",
        ));
    }
    sqlx::query("DELETE FROM work_item_link WHERE work_item_id = $1 AND kind = $2 AND ref_id = $3")
        .bind(item)
        .bind(&kind)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE work_item SET updated_at = $2 WHERE id = $1")
        .bind(item)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &me.permit_asking(),
        event::WORK_ITEM_UNLINKED,
        link.node,
        json!({ "work_item": item, "kind": kind, "id": id }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// The work items something belongs to, as far as the caller sees them.
pub async fn items_of(
    conn: &mut PgConnection,
    me: &Principal,
    snapshot: &Snapshot,
    kind: &str,
    id: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} JOIN work_item_link l ON l.work_item_id = w.id WHERE l.kind = $1 AND l.ref_id = $2
         ORDER BY w.title LIMIT 50"
    )))
    .bind(kind)
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut items = Vec::new();
    for row in &rows {
        let links = links_of(conn, row.get("id")).await?;
        if visible(me, snapshot, row, &links, now) {
            items.push(json!({
                "id": row.get::<Uuid, _>("id"),
                "title": row.get::<String, _>("title"),
                "status": row.get::<String, _>("status"),
            }));
        }
    }
    Ok(items)
}
