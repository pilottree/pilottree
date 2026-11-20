//! When deployments happen on a node and below — periods in which none
//! does, the hours in which they are let through — and nodes that are
//! deployed together.
//!
//! Who may say when is the core's to say (`check_deploy_window_change`);
//! naming the nodes of a group is `node.manage` where the group is kept;
//! deploying one is `deploy.script` on every node of it, decided node by
//! node as for any deployment.

use axum::extract::State;
use pilottree_core::authz::{NODE_MANAGE, NodeId, VIEW};
use pilottree_core::builtin::event;
use pilottree_core::calendar::Window;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta};
use crate::state::AppState;
use crate::{deploy, deploy_groups, events};

fn no_token(me: &crate::authz::Principal) -> ApiResult<()> {
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    Ok(())
}

fn clock(minute: i32) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn window_json(row: &PgRow, place: Uuid, name: &str, node: Uuid) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "node_id": place,
        "node_name": name,
        "inherited": place != node,
        "kind": row.get::<String, _>("kind"),
        "starts_at": opt_rfc3339(row.get("starts_at")),
        "ends_at": opt_rfc3339(row.get("ends_at")),
        "days": row.get::<Vec<i16>, _>("days"),
        "from": row.get::<Option<i32>, _>("from_minute").map(clock),
        "to": row.get::<Option<i32>, _>("to_minute").map(clock),
        "offset_minutes": row.get::<i32, _>("offset_minutes"),
        "reason": row.get::<String, _>("reason"),
        "set_by": row.get::<String, _>("set_by_name"),
        "set_at": opt_rfc3339(Some(row.get("set_at"))),
    })
}

/// What is set about when deployments happen on a node — on it and
/// above it — and whether one could be started right now.
pub async fn windows(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let above = deploy::windows_above(&mut conn, node).await?;
    let listed: Vec<Value> = above
        .iter()
        .flat_map(|(place, name, rows)| {
            rows.iter()
                // A period that is over says nothing any more.
                .filter(|row| {
                    row.get::<Option<OffsetDateTime>, _>("ends_at")
                        .is_none_or(|end| end > meta.now)
                })
                .map(|row| window_json(row, *place, name, node))
                .collect::<Vec<_>>()
        })
        .collect();
    let held = deploy::held(&mut conn, node, meta.now).await?;
    let can = me.token.is_none()
        && snapshot
            .check_deploy_window_change(me.actor(), NodeId(node), meta.now)
            .is_ok();
    Ok(axum::Json(json!({
        "windows": listed,
        "held": held.map(|(why, mut details)| {
            details["why"] = json!(why);
            details
        }),
        "can": { "change": can },
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowBody {
    /// `freeze`: nothing is deployed from `starts_at` until `ends_at`.
    /// `hours`: deployments are let through on `days` from `from` to `to`.
    kind: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    starts_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    ends_at: Option<OffsetDateTime>,
    /// 1 for Monday to 7 for Sunday.
    #[serde(default)]
    days: Vec<u8>,
    /// `HH:MM`, by a clock `offset_minutes` ahead of UTC.
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    offset_minutes: i16,
    #[serde(default)]
    reason: String,
}

fn minute_of(text: &str) -> Option<u16> {
    let (hours, minutes) = text.split_once(':')?;
    let (hours, minutes): (u16, u16) = (hours.parse().ok()?, minutes.parse().ok()?);
    (hours < 24 && minutes < 60 && text.len() == 5).then_some(hours * 60 + minutes)
}

/// Says when deployments happen on a node and everything below it.
pub async fn set_window(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<WindowBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    no_token(&me)?;
    let permit =
        me.permit_checked(snapshot.check_deploy_window_change(me.actor(), NodeId(node), meta.now))?;
    let invalid = |reason: String| ApiError::bad_request("invalid_window", reason);
    let window = match body.kind.as_str() {
        "freeze" => {
            let (Some(from), Some(to)) = (body.starts_at, body.ends_at) else {
                return Err(invalid("a period has a beginning and an end".to_owned()));
            };
            if to <= meta.now {
                return Err(invalid(
                    "a period that is over holds nothing back".to_owned(),
                ));
            }
            Window::Freeze { from, to }
        }
        "hours" => {
            let (Some(from_minute), Some(to_minute)) = (minute_of(&body.from), minute_of(&body.to))
            else {
                return Err(invalid("a time of day is written HH:MM".to_owned()));
            };
            Window::Hours {
                days: body.days.clone(),
                from_minute,
                to_minute,
                offset_minutes: body.offset_minutes,
            }
        }
        _ => return Err(invalid("kind is freeze or hours".to_owned())),
    };
    window.validate().map_err(invalid)?;
    let reason: String = body.reason.trim().chars().take(500).collect();
    let id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    let (starts, ends, days, from, to, offset) = match &window {
        Window::Freeze { from, to } => (Some(*from), Some(*to), Vec::new(), None, None, 0),
        Window::Hours {
            days,
            from_minute,
            to_minute,
            offset_minutes,
        } => (
            None,
            None,
            days.iter().map(|&day| i16::from(day)).collect(),
            Some(i32::from(*from_minute)),
            Some(i32::from(*to_minute)),
            i32::from(*offset_minutes),
        ),
    };
    sqlx::query(
        "INSERT INTO deploy_window (id, node_id, kind, starts_at, ends_at, days, from_minute, to_minute,
             offset_minutes, reason, set_by, set_by_name, set_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(id)
    .bind(node)
    .bind(&body.kind)
    .bind(starts)
    .bind(ends)
    .bind(&days)
    .bind(from)
    .bind(to)
    .bind(offset)
    .bind(&reason)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::DEPLOY_WINDOW_SET,
        Some(node),
        json!({ "window": id, "kind": body.kind, "starts_at": opt_rfc3339(starts), "ends_at": opt_rfc3339(ends),
                "days": days, "from": from.map(clock), "to": to.map(clock), "offset_minutes": offset,
                "reason": reason, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

/// Takes back what was said about when deployments happen: a period
/// ends now, hours no longer hold.
pub async fn lift_window(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT node_id, kind, reason FROM deploy_window WHERE id = $1 AND lifted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let node: Option<Uuid> = row.as_ref().map(|row| row.get("node_id"));
    let Some(node) = node.filter(|node| me.allowed(&snapshot, *node, VIEW, meta.now)) else {
        return Err(ApiError::not_found("this"));
    };
    no_token(&me)?;
    let permit =
        me.permit_checked(snapshot.check_deploy_window_change(me.actor(), NodeId(node), meta.now))?;
    sqlx::query("UPDATE deploy_window SET lifted_at = $2, lifted_by_name = $3 WHERE id = $1")
        .bind(id)
        .bind(meta.now)
        .bind(&me.username)
        .execute(&mut *tx)
        .await?;
    let row = row.expect("found above");
    events::append(
        &mut tx,
        &permit,
        event::DEPLOY_WINDOW_LIFTED,
        Some(node),
        json!({ "window": id, "kind": row.get::<String, _>("kind"), "reason": row.get::<String, _>("reason"),
                "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── groups ─────────────────────────

async fn runs_of(state: &AppState, group: Uuid, limit: i64) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, version, state, detail, account_name, purpose, created_at, finished_at
         FROM group_deployment WHERE group_id = $1 ORDER BY seq DESC LIMIT $2",
    )
    .bind(group)
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    let mut runs = Vec::new();
    for row in rows {
        let id: Uuid = row.get("id");
        let members = sqlx::query(
            "SELECT d.id, d.node_id, n.name, d.kind, d.version, d.state, d.detail FROM deployment d
             LEFT JOIN node n ON n.id = d.node_id WHERE d.group_deployment_id = $1 ORDER BY d.seq",
        )
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        runs.push(json!({
            "id": id,
            "version": row.get::<String, _>("version"),
            "state": row.get::<String, _>("state"),
            "detail": row.get::<String, _>("detail"),
            "by": row.get::<String, _>("account_name"),
            "purpose": row.get::<String, _>("purpose"),
            "created_at": opt_rfc3339(Some(row.get("created_at"))),
            "finished_at": opt_rfc3339(row.get("finished_at")),
            "deployments": members.iter().map(|member| json!({
                "id": member.get::<Uuid, _>("id"),
                "node_id": member.get::<Uuid, _>("node_id"),
                "node_name": member.get::<Option<String>, _>("name"),
                "kind": member.get::<String, _>("kind"),
                "version": member.get::<String, _>("version"),
                "state": member.get::<String, _>("state"),
                "detail": member.get::<String, _>("detail"),
            })).collect::<Vec<_>>(),
        }));
    }
    Ok(runs)
}

/// The groups kept on a node, and those the node is one of: their nodes
/// in order, and how their last deployments went.
pub async fn groups(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT g.id FROM deploy_group g WHERE g.node_id = $1
            OR EXISTS (SELECT 1 FROM deploy_group_member m WHERE m.group_id = g.id AND m.node_id = $1)
         ORDER BY g.name",
    )
    .bind(node)
    .fetch_all(&state.pool)
    .await?;
    let mut listed = Vec::new();
    for id in ids {
        let group = {
            let mut conn = state.pool.acquire().await?;
            deploy_groups::load(&mut conn, id).await?
        };
        // Shown to those who see where it is kept.
        if !me.allowed(&snapshot, group.node, VIEW, meta.now) {
            continue;
        }
        let may_deploy = group.members.iter().all(|(member, _)| {
            me.effect(
                &snapshot,
                *member,
                pilottree_core::builtin::cap::DEPLOY_SCRIPT,
                meta.now,
            )
            .is_ok_and(|effect| effect != pilottree_core::authz::Effect::Deny)
        });
        listed.push(json!({
            "id": group.id,
            "node_id": group.node,
            "name": group.name,
            "kept_here": group.node == node,
            "members": group.members.iter().map(|(member, name)| json!({ "node_id": member, "name": name })).collect::<Vec<_>>(),
            "runs": runs_of(&state, group.id, 5).await?,
            "can": {
                "define": me.token.is_none() && me.allowed(&snapshot, group.node, NODE_MANAGE, meta.now),
                "deploy": may_deploy && !group.members.is_empty(),
            },
        }));
    }
    Ok(axum::Json(json!({
        "groups": listed,
        "can": { "define": me.token.is_none() && me.allowed(&snapshot, node, NODE_MANAGE, meta.now) },
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupBody {
    name: String,
    /// The nodes, in the order they are deployed: each at or below the
    /// node the group is kept on.
    members: Vec<Uuid>,
}

/// Names the nodes that are deployed together, in order — or, for a
/// group of that name kept on the node already, names them anew.
pub async fn save_group(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<GroupBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    no_token(&me)?;
    let permit = me.permit_node(&snapshot, node, NODE_MANAGE, meta.now)?;
    let name: String = body.name.trim().chars().take(120).collect();
    let distinct: std::collections::BTreeSet<&Uuid> = body.members.iter().collect();
    if name.is_empty()
        || body.members.len() < 2
        || body.members.len() > deploy_groups::MAX_MEMBERS
        || distinct.len() != body.members.len()
    {
        return Err(ApiError::bad_request(
            "invalid_group",
            format!(
                "a group has a name and 2 to {} different nodes",
                deploy_groups::MAX_MEMBERS
            ),
        ));
    }
    for member in &body.members {
        if !snapshot.contains_node(NodeId(*member))
            || !snapshot.is_at_or_below(NodeId(*member), NodeId(node))
        {
            return Err(ApiError::bad_request(
                "invalid_group",
                "a group is made of nodes at or below the node it is kept on",
            ));
        }
    }
    let mut tx = state.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO deploy_group (id, node_id, name, updated_by, updated_by_name, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (node_id, name) DO UPDATE SET updated_by = EXCLUDED.updated_by,
             updated_by_name = EXCLUDED.updated_by_name, updated_at = EXCLUDED.updated_at
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(node)
    .bind(&name)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM deploy_group_member WHERE group_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for (position, member) in body.members.iter().enumerate() {
        sqlx::query(
            "INSERT INTO deploy_group_member (group_id, position, node_id) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(i32::try_from(position).unwrap_or(i32::MAX))
        .bind(member)
        .execute(&mut *tx)
        .await?;
    }
    events::append(
        &mut tx,
        &permit,
        event::DEPLOY_GROUP_SAVED,
        Some(node),
        json!({ "group": id, "name": name, "members": body.members, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

pub async fn delete_group(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let group = deploy_groups::load(&mut tx, id).await?;
    if !me.allowed(&snapshot, group.node, VIEW, meta.now) {
        return Err(ApiError::not_found("the group"));
    }
    no_token(&me)?;
    let permit = me.permit_node(&snapshot, group.node, NODE_MANAGE, meta.now)?;
    sqlx::query("DELETE FROM deploy_group WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::DEPLOY_GROUP_DELETED,
        Some(group.node),
        json!({ "group": id, "name": group.name, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDeployBody {
    version: String,
    #[serde(default)]
    purpose: String,
}

/// Deploys a version to every node of a group, in order.
pub async fn deploy_group(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<GroupDeployBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let group = {
        let mut conn = state.pool.acquire().await?;
        deploy_groups::load(&mut conn, id).await?
    };
    if !me.allowed(&snapshot, group.node, VIEW, meta.now) {
        return Err(ApiError::not_found("the group"));
    }
    let started = deploy_groups::start(&state, &me, id, &body.version, &body.purpose).await?;
    Ok(axum::Json(json!({ "id": started })))
}
