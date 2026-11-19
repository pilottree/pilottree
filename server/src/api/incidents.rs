//! Alerts and incidents, for people and for the tools that send alerts.
//!
//! Where alerts come from is set by a platform administrator. An alert
//! is seen by whoever sees the node it is about; one that names no node
//! that is known, by platform administrators. An incident is about nodes
//! and is seen by whoever sees one of them, and by whoever opened it or
//! answers for it; whoever sees it may say something on it and change it
//! — as with a work item, nothing about it gives anyone anything.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use pilottree_core::authz::{Snapshot, VIEW};
use pilottree_core::builtin::event;
use pilottree_proto::turn::{clip, one_line};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::alerts::{self, TOKEN_PREFIX};
use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params, db_conflict};
use crate::state::AppState;
use crate::{crypto, events};

const STATUSES: [&str; 3] = ["open", "mitigated", "closed"];

// ───────────────────────── where alerts come from ─────────────────────────

fn source_json(row: &PgRow) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "name": row.get::<String, _>("name"),
        "node": row.get::<Option<Uuid>, _>("node_id"),
        "node_name": row.get::<Option<String>, _>("node_name"),
        "open_incident": row.get::<bool, _>("open_incident"),
        "created_by": row.get::<String, _>("created_by_name"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "last_at": opt_rfc3339(row.get("last_at")),
        "firing": row.get::<i64, _>("firing"),
        "unmatched": row.get::<i64, _>("unmatched"),
    })
}

const SOURCE_COLUMNS: &str = "s.id, s.name, s.node_id, s.open_incident, s.created_by_name, s.created_at, s.last_at,
    (SELECT name FROM node WHERE id = s.node_id) AS node_name,
    (SELECT count(*) FROM alert a WHERE a.source_id = s.id AND a.state = 'firing') AS firing,
    (SELECT count(*) FROM alert a WHERE a.source_id = s.id AND a.state = 'firing' AND a.node_id IS NULL) AS unmatched";

/// Where alerts come from, and the alerts that name no node that is known.
pub async fn sources(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SOURCE_COLUMNS} FROM alert_source s ORDER BY s.name"
    )))
    .fetch_all(&state.pool)
    .await?;
    let unmatched = sqlx::query(
        "SELECT a.id, a.title, a.severity, a.first_at, a.last_at, a.count, a.labels, s.name AS source
         FROM alert a JOIN alert_source s ON s.id = a.source_id
         WHERE a.state = 'firing' AND a.node_id IS NULL ORDER BY a.seq DESC LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(axum::Json(json!({
        "sources": rows.iter().map(source_json).collect::<Vec<_>>(),
        "unmatched": unmatched.iter().map(|row| json!({
            "id": row.get::<Uuid, _>("id"),
            "title": row.get::<String, _>("title"),
            "severity": row.get::<String, _>("severity"),
            "source": row.get::<String, _>("source"),
            "labels": row.get::<sqlx::types::Json<Value>, _>("labels").0,
            "count": row.get::<i32, _>("count"),
            "first_at": opt_rfc3339(Some(row.get("first_at"))),
            "last_at": opt_rfc3339(Some(row.get("last_at"))),
        })).collect::<Vec<_>>(),
        "address": format!("{}/api/v1/hooks/alerts/<id>", state.config.public_origin),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBody {
    name: String,
    /// The node an alert is about when it names none that is known.
    #[serde(default)]
    node: Option<Uuid>,
    #[serde(default = "yes")]
    open_incident: bool,
}

fn yes() -> bool {
    true
}

/// Adds a place alerts come from. Its token is shown this once.
pub async fn create_source(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<SourceBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let name = one_line(&body.name);
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "invalid_name",
            "a name is 1 to 80 characters",
        ));
    }
    let snapshot = state.snapshot().await?;
    if body
        .node
        .is_some_and(|node| !snapshot.contains_node(pilottree_core::authz::NodeId(node)))
    {
        return Err(ApiError::not_found("the node"));
    }
    let token = format!("{TOKEN_PREFIX}{}", crypto::random_token());
    let id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO alert_source (id, name, token_hash, node_id, open_incident, created_by, created_by_name, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(&name)
    .bind(crypto::sha256(token.as_bytes()))
    .bind(body.node)
    .bind(body.open_incident)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await
    .map_err(db_conflict)?;
    events::append(
        &mut tx,
        &permit,
        event::ALERT_SOURCE_CREATED,
        body.node,
        json!({ "source": id, "name": name, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({
        "id": id,
        "token": token,
        "address": format!("{}/api/v1/hooks/alerts/{id}", state.config.public_origin),
    })))
}

pub async fn delete_source(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM alert_source WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let name = name.ok_or_else(|| ApiError::not_found("the source"))?;
    events::append(
        &mut tx,
        &permit,
        event::ALERT_SOURCE_DELETED,
        None,
        json!({ "source": id, "name": name, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
pub struct HookQuery {
    /// For a tool that cannot send a header.
    token: Option<String>,
}

/// Where a monitoring tool sends its alerts. It says who it is with the
/// source's token — as `Authorization: Bearer …`, or in the address.
pub async fn hook(
    State(state): State<AppState>,
    Id(id): Id,
    Params(query): Params<HookQuery>,
    headers: HeaderMap,
    Body(payload): Body<Value>,
) -> ApiResult<axum::Json<Value>> {
    let said = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned)
        .or(query.token)
        .unwrap_or_default();
    let source = sqlx::query(
        "SELECT id, name, node_id, open_incident, token_hash FROM alert_source WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    // The same answer for a source that is not there and a token that is
    // not its own.
    let source = source
        .filter(|source| {
            said.starts_with(TOKEN_PREFIX)
                && crypto::constant_time_eq(
                    &source.get::<Vec<u8>, _>("token_hash"),
                    &crypto::sha256(said.as_bytes()),
                )
        })
        .ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::UNAUTHORIZED,
                "invalid_hook_token",
                "that is not the token of a place alerts come from",
            )
        })?;
    let (alerts, matched) = alerts::take(&state, &source, &payload).await?;
    Ok(axum::Json(json!({ "alerts": alerts, "matched": matched })))
}

// ───────────────────────── incidents ─────────────────────────

async fn nodes_of(conn: &mut PgConnection, incident: Uuid) -> ApiResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT n.id, n.name FROM incident_node l JOIN node n ON n.id = l.node_id
         WHERE l.incident_id = $1 ORDER BY n.name",
    )
    .bind(incident)
    .fetch_all(conn)
    .await?)
}

/// Whether the caller sees an incident: it is about a node they see, or
/// they opened it or answer for it.
fn visible(
    me: &Principal,
    snapshot: &Snapshot,
    row: &PgRow,
    nodes: &[(Uuid, String)],
    now: OffsetDateTime,
) -> bool {
    row.get::<Option<Uuid>, _>("opened_by") == Some(me.account)
        || row.get::<Option<Uuid>, _>("owner_id") == Some(me.account)
        || nodes
            .iter()
            .any(|(node, _)| me.allowed(snapshot, *node, VIEW, now))
}

const COLUMNS: &str =
    "i.id, i.seq, i.title, i.status, i.severity, i.owner_id, i.summary, i.opened_at, i.closed_at,
    i.opened_by, i.opened_by_name, i.updated_at,
    (SELECT display_name FROM account WHERE id = i.owner_id) AS owner_name,
    (SELECT count(*) FROM alert a WHERE a.incident_id = i.id AND a.state = 'firing') AS firing";

fn incident_json(
    me: &Principal,
    snapshot: &Snapshot,
    row: &PgRow,
    nodes: &[(Uuid, String)],
    now: OffsetDateTime,
) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "title": row.get::<String, _>("title"),
        "status": row.get::<String, _>("status"),
        "severity": row.get::<String, _>("severity"),
        "owner": row.get::<Option<Uuid>, _>("owner_id").map(|id| json!({
            "id": id, "name": row.get::<Option<String>, _>("owner_name"),
        })),
        "summary": row.get::<Option<String>, _>("summary").unwrap_or_default(),
        "opened_by": row.get::<String, _>("opened_by_name"),
        "opened_at": opt_rfc3339(Some(row.get("opened_at"))),
        "closed_at": opt_rfc3339(row.get("closed_at")),
        "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        "firing": row.get::<i64, _>("firing"),
        // The nodes it is about that the caller sees.
        "nodes": nodes.iter()
            .filter(|(node, _)| me.allowed(snapshot, *node, VIEW, now))
            .map(|(node, name)| json!({ "id": node, "name": name }))
            .collect::<Vec<_>>(),
    })
}

async fn load(
    conn: &mut PgConnection,
    me: &Principal,
    snapshot: &Snapshot,
    id: Uuid,
    now: OffsetDateTime,
    lock: bool,
) -> ApiResult<(PgRow, Vec<(Uuid, String)>)> {
    let lock = if lock { " FOR UPDATE OF i" } else { "" };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM incident i WHERE i.id = $1{lock}"
    )))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the incident"))?;
    let nodes = nodes_of(conn, id).await?;
    // One the caller may not see is, to them, not there.
    if !visible(me, snapshot, &row, &nodes, now) {
        return Err(ApiError::not_found("the incident"));
    }
    Ok((row, nodes))
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    /// `open` (the default: not closed), or `all`.
    show: Option<String>,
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
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM incident i
         WHERE ($1 OR i.status <> 'closed')
           AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM incident_node l WHERE l.incident_id = i.id AND l.node_id = $2))
         ORDER BY (i.status = 'closed'), i.seq DESC LIMIT 300"
    )))
    .bind(all)
    .bind(query.node)
    .fetch_all(&mut *conn)
    .await?;
    let mut incidents = Vec::new();
    for row in &rows {
        let nodes = nodes_of(&mut conn, row.get("id")).await?;
        if visible(&me, &snapshot, row, &nodes, meta.now) {
            incidents.push(incident_json(&me, &snapshot, row, &nodes, meta.now));
        }
    }
    // The alerts that fire on nodes the caller sees, whatever incident
    // they belong to.
    let firing = sqlx::query(
        "SELECT a.id, a.title, a.severity, a.node_id, a.first_at, a.last_at, a.count, a.url, a.incident_id,
                n.name AS node_name, s.name AS source
         FROM alert a JOIN node n ON n.id = a.node_id JOIN alert_source s ON s.id = a.source_id
         WHERE a.state = 'firing' AND ($1::uuid IS NULL OR a.node_id = $1) ORDER BY a.seq DESC LIMIT 300",
    )
    .bind(query.node)
    .fetch_all(&mut *conn)
    .await?;
    let alerts: Vec<Value> = firing
        .iter()
        .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now))
        .map(alert_json)
        .collect();
    Ok(axum::Json(
        json!({ "incidents": incidents, "alerts": alerts }),
    ))
}

fn alert_json(row: &PgRow) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "title": row.get::<String, _>("title"),
        "severity": row.get::<String, _>("severity"),
        "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
        "source": row.get::<String, _>("source"),
        "url": row.get::<String, _>("url"),
        "count": row.get::<i32, _>("count"),
        "first_at": opt_rfc3339(Some(row.get("first_at"))),
        "last_at": opt_rfc3339(Some(row.get("last_at"))),
        "incident": row.get::<Option<Uuid>, _>("incident_id"),
    })
}

pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let (row, nodes) = load(&mut conn, &me, &snapshot, id, meta.now, false).await?;
    let mut incident = incident_json(&me, &snapshot, &row, &nodes, meta.now);
    let updates = sqlx::query(
        "SELECT at, by_name, text, status FROM incident_update WHERE incident_id = $1 ORDER BY seq",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    incident["updates"] = updates
        .iter()
        .map(|update| {
            json!({
                "at": opt_rfc3339(Some(update.get("at"))),
                "by": update.get::<String, _>("by_name"),
                "text": update.get::<String, _>("text"),
                "status": update.get::<Option<String>, _>("status"),
            })
        })
        .collect();
    let its = sqlx::query(
        "SELECT a.id, a.title, a.severity, a.state, a.node_id, a.first_at, a.last_at, a.resolved_at, a.count, a.url,
                a.description, n.name AS node_name, s.name AS source
         FROM alert a LEFT JOIN node n ON n.id = a.node_id JOIN alert_source s ON s.id = a.source_id
         WHERE a.incident_id = $1 ORDER BY a.seq",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    incident["alerts"] = its
        .iter()
        .filter(|alert| {
            alert
                .get::<Option<Uuid>, _>("node_id")
                .is_some_and(|node| me.allowed(&snapshot, node, VIEW, meta.now))
        })
        .map(|alert| {
            json!({
                "id": alert.get::<Uuid, _>("id"),
                "title": alert.get::<String, _>("title"),
                "severity": alert.get::<String, _>("severity"),
                "state": alert.get::<String, _>("state"),
                "node_name": alert.get::<Option<String>, _>("node_name"),
                "source": alert.get::<String, _>("source"),
                "description": alert.get::<String, _>("description"),
                "url": alert.get::<String, _>("url"),
                "count": alert.get::<i32, _>("count"),
                "first_at": opt_rfc3339(Some(alert.get("first_at"))),
                "resolved_at": opt_rfc3339(alert.get("resolved_at")),
            })
        })
        .collect();
    incident["can"] = json!({ "change": me.token.is_none() });
    Ok(axum::Json(incident))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    title: String,
    node: Uuid,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    text: String,
}

fn clean_title(title: &str) -> ApiResult<String> {
    let title = one_line(title);
    if title.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_title",
            "a title is one line that says what it is about",
        ));
    }
    Ok(title)
}

/// Opens an incident about a node the caller sees.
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
    let severity = clip(body.severity.trim(), 40).to_owned();
    let mut tx = state.pool.begin().await?;
    let id = alerts::open_incident(
        &mut tx,
        &snapshot,
        &permit,
        body.node,
        &title,
        &severity,
        (Some(me.account), &me.username),
        meta.now,
    )
    .await?;
    let text = clip(body.text.trim(), 4000);
    if !text.is_empty() {
        alerts::say(
            &mut tx,
            id,
            (Some(me.account), &me.username),
            text,
            None,
            meta.now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PatchBody {
    title: Option<String>,
    severity: Option<String>,
    status: Option<String>,
    /// `null` for nobody.
    #[serde(deserialize_with = "some")]
    owner: Option<Option<Uuid>>,
    summary: Option<String>,
    /// Something said with the change.
    text: String,
}

fn some<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<Uuid>>, D::Error> {
    Option::<Uuid>::deserialize(deserializer).map(Some)
}

/// Changes an incident, or says something on it: whoever sees it may.
pub async fn patch(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<PatchBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let (row, nodes) = load(&mut tx, &me, &snapshot, id, meta.now, true).await?;
    let permit = me.permit_asking();
    let title = body.title.as_deref().map(clean_title).transpose()?;
    if body
        .status
        .as_deref()
        .is_some_and(|status| !STATUSES.contains(&status))
    {
        return Err(ApiError::bad_request(
            "invalid_incident_status",
            "an incident is open, mitigated or closed",
        ));
    }
    if let Some(Some(owner)) = body.owner {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM account WHERE id = $1 AND status = 'active')",
        )
        .bind(owner)
        .fetch_one(&mut *tx)
        .await?;
        if !active {
            return Err(ApiError::bad_request(
                "invalid_owner",
                "whoever answers for it is an active account",
            ));
        }
    }
    let before: String = row.get("status");
    let moved = body.status.clone().filter(|status| *status != before);
    let closing = moved.as_deref() == Some("closed");
    let reopening = before == "closed" && moved.is_some();
    sqlx::query(
        "UPDATE incident SET title = COALESCE($2, title), severity = COALESCE($3, severity),
             status = COALESCE($4, status), summary = COALESCE($5, summary),
             owner_id = CASE WHEN $6 THEN $7 ELSE owner_id END,
             closed_at = CASE WHEN $8 THEN $9 WHEN $10 THEN NULL ELSE closed_at END, updated_at = $9
         WHERE id = $1",
    )
    .bind(id)
    .bind(&title)
    .bind(
        body.severity
            .as_deref()
            .map(|severity| clip(severity.trim(), 40)),
    )
    .bind(&moved)
    .bind(
        body.summary
            .as_deref()
            .map(|summary| clip(summary.trim(), 8000)),
    )
    .bind(body.owner.is_some())
    .bind(body.owner.flatten())
    .bind(closing)
    .bind(meta.now)
    .bind(reopening)
    .execute(&mut *tx)
    .await?;
    let text = clip(body.text.trim(), 4000);
    if !text.is_empty() || moved.is_some() {
        alerts::say(
            &mut tx,
            id,
            (Some(me.account), &me.username),
            text,
            moved.as_deref(),
            meta.now,
        )
        .await?;
    }
    let kind = if closing {
        event::INCIDENT_CLOSED
    } else {
        event::INCIDENT_UPDATED
    };
    // On the first node it is about; what was said is not in the log.
    events::append(
        &mut tx,
        &permit,
        kind,
        nodes.first().map(|(node, _)| *node),
        json!({ "incident": id, "title": title.unwrap_or_else(|| row.get("title")), "status": moved, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeBody {
    node: Uuid,
}

/// Says an incident is about one more node.
pub async fn add_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<NodeBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    load(&mut tx, &me, &snapshot, id, meta.now, true).await?;
    if !me.allowed(&snapshot, body.node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    sqlx::query(
        "INSERT INTO incident_node (incident_id, node_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(body.node)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Says an incident is not about a node after all. It stays about one.
pub async fn remove_node(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path((id, node)): Path<(Uuid, Uuid)>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let (_, nodes) = load(&mut tx, &me, &snapshot, id, meta.now, true).await?;
    if nodes.len() <= 1 {
        return Err(ApiError::conflict(
            "last_node",
            "an incident is about at least one node",
        ));
    }
    sqlx::query("DELETE FROM incident_node WHERE incident_id = $1 AND node_id = $2")
        .bind(id)
        .bind(node)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}
