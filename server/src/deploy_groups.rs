//! Nodes that are deployed together (SPEC §19): in an order, the next
//! only when the one before is live and well; and when one fails, those
//! already done go back, last first.
//!
//! A group starts nothing a person could not start one by one. Each
//! member's deployment is a deployment like any other
//! ([`crate::deploy::start`]), in the name of whoever started the group:
//! allowed or not by the core for that node, held back by what is set on
//! it, made of that node's own commands. Before the first is started,
//! every one is checked — so that a group is not left half deployed for
//! a reason that was known beforehand.

use std::time::Duration as StdDuration;

use pilottree_core::builtin::event;
use serde_json::json;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::authz::{Permit, Principal, Via};
use crate::deploy;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::operations::Asker;
use crate::state::AppState;

/// The most nodes in a group.
pub const MAX_MEMBERS: usize = 50;

/// A group as it is kept.
pub struct Group {
    pub id: Uuid,
    /// The node it is kept on.
    pub node: Uuid,
    pub name: String,
    /// Its members in order: the node, and its name.
    pub members: Vec<(Uuid, String)>,
}

pub async fn load(conn: &mut PgConnection, id: Uuid) -> ApiResult<Group> {
    let row = sqlx::query("SELECT node_id, name FROM deploy_group WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::not_found("the group"))?;
    let members = sqlx::query(
        "SELECT m.node_id, n.name FROM deploy_group_member m JOIN node n ON n.id = m.node_id
         WHERE m.group_id = $1 ORDER BY m.position",
    )
    .bind(id)
    .fetch_all(conn)
    .await?;
    Ok(Group {
        id,
        node: row.get("node_id"),
        name: row.get("name"),
        members: members
            .iter()
            .map(|member| (member.get("node_id"), member.get("name")))
            .collect(),
    })
}

fn carrying(state: &AppState) -> std::sync::MutexGuard<'_, std::collections::HashSet<Uuid>> {
    state
        .deploys
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Starts deploying a version to every node of a group, in order.
pub async fn start(
    state: &AppState,
    me: &Principal,
    group: Uuid,
    version: &str,
    purpose: &str,
) -> ApiResult<Uuid> {
    let now = state.now();
    let asker = Asker::Person(Box::new(me.clone()));
    let group = {
        let mut conn = state.pool.acquire().await?;
        load(&mut conn, group).await?
    };
    if group.members.is_empty() {
        return Err(ApiError::conflict(
            "empty_group",
            "the group has no nodes in it",
        ));
    }
    // Every member, before any: what would stop one of them is said now.
    for (node, _) in &group.members {
        deploy::could_start(state, &asker, *node, version).await?;
    }
    let id = Uuid::new_v4();
    let purpose: String = purpose.trim().chars().take(1000).collect();
    let mut tx = state.pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO group_deployment (id, group_id, group_name, node_id, version, state, account_id, account_name,
             purpose, created_at)
         VALUES ($1, $2, $3, $4, $5, 'running', $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(group.id)
    .bind(&group.name)
    .bind(group.node)
    .bind(version)
    .bind(me.account)
    .bind(&me.username)
    .bind(&purpose)
    .bind(now)
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        return Err(
            match error
                .as_database_error()
                .and_then(|error| error.constraint())
            {
                Some("group_deployment_one_at_a_time") => ApiError::conflict(
                    "group_busy",
                    "a deployment of this group is under way: one at a time",
                ),
                _ => error.into(),
            },
        );
    }
    let names: Vec<&str> = group
        .members
        .iter()
        .map(|(_, name)| name.as_str())
        .collect();
    events::append(
        &mut tx,
        &me.permit_asking(),
        event::DEPLOY_GROUP_STARTED,
        Some(group.node),
        json!({ "group_deployment": id, "group": group.name, "version": version, "nodes": names,
                "by": me.username, "purpose": purpose }),
        now,
    )
    .await?;
    tx.commit().await?;

    carrying(state).insert(id);
    let carried = state.clone();
    let version = version.to_owned();
    tokio::spawn(async move {
        let (final_state, detail) =
            match carry(&carried, &asker, id, &group, &version, &purpose).await {
                Ok(ended) => ended,
                Err(error) => (
                    "failed",
                    format!("it could not be carried through: {}", error.message),
                ),
            };
        if let Err(error) = finish(&carried, id, final_state, &detail).await {
            tracing::error!(group_deployment = %id, error = %error.message, "a group's deployment could not be ended");
        }
        carrying(&carried).remove(&id);
    });
    Ok(id)
}

/// Waits for a deployment to be over, and returns how it ended.
async fn ended(state: &AppState, deployment: Uuid) -> ApiResult<(String, String)> {
    loop {
        let row = sqlx::query("SELECT state, detail FROM deployment WHERE id = $1")
            .bind(deployment)
            .fetch_one(&state.pool)
            .await?;
        let how: String = row.get("state");
        if !matches!(how.as_str(), "waiting" | "running") {
            return Ok((how, row.get("detail")));
        }
        tokio::time::sleep(StdDuration::from_millis(500)).await;
    }
}

/// One member's deployment, as part of the group's: started, marked as
/// the group's, waited for.
async fn one(
    state: &AppState,
    asker: &Asker,
    id: Uuid,
    node: Uuid,
    version: Option<&str>,
    purpose: &str,
) -> ApiResult<(String, String)> {
    let deployment = deploy::start(state, asker.clone(), node, version, purpose).await?;
    sqlx::query("UPDATE deployment SET group_deployment_id = $2 WHERE id = $1")
        .bind(deployment)
        .bind(id)
        .execute(&state.pool)
        .await?;
    ended(state, deployment).await
}

async fn carry(
    state: &AppState,
    asker: &Asker,
    id: Uuid,
    group: &Group,
    version: &str,
    purpose: &str,
) -> ApiResult<(&'static str, String)> {
    let said = if purpose.is_empty() {
        format!("with the group {}", group.name)
    } else {
        format!("{purpose} (with the group {})", group.name)
    };
    let mut live: Vec<&(Uuid, String)> = Vec::new();
    let mut failure = None;
    for member in &group.members {
        let (node, name) = member;
        match one(state, asker, id, *node, Some(version), &said).await {
            Ok((how, _)) if how == "succeeded" => live.push(member),
            Ok((how, detail)) => {
                failure = Some(format!("{name}: {how}. {detail}"));
                break;
            }
            Err(error) => {
                failure = Some(format!("{name}: {}", error.message));
                break;
            }
        }
    }
    let Some(failure) = failure else {
        return Ok(("succeeded", String::new()));
    };
    if live.is_empty() {
        // Nothing else was touched.
        return Ok(("failed", failure));
    }
    // Those already live go back, last first.
    let back = format!(
        "going back: {} could not be deployed with the group {}",
        version, group.name
    );
    let mut stuck = Vec::new();
    for (node, name) in live.into_iter().rev() {
        match one(state, asker, id, *node, None, &back).await {
            Ok((how, _)) if how == "succeeded" => {}
            Ok((how, detail)) => stuck.push(format!("{name}: {how}. {detail}")),
            Err(error) => stuck.push(format!("{name}: {}", error.message)),
        }
    }
    if stuck.is_empty() {
        Ok(("rolled_back", failure))
    } else {
        Ok((
            "rollback_failed",
            format!(
                "{failure} — and could not be put back: {}",
                stuck.join("; ")
            ),
        ))
    }
}

async fn finish(state: &AppState, id: Uuid, final_state: &str, detail: &str) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE group_deployment SET state = $2, detail = $3, finished_at = $4 WHERE id = $1 AND state = 'running'
         RETURNING node_id, group_name, version, account_id, account_name",
    )
    .bind(id)
    .bind(final_state)
    .bind(detail)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(()) };
    let seq = events::append(
        &mut tx,
        &Permit::system(Via::System),
        event::DEPLOY_GROUP_FINISHED,
        Some(row.get("node_id")),
        json!({ "group_deployment": id, "group": row.get::<String, _>("group_name"),
                "version": row.get::<String, _>("version"), "state": final_state, "detail": detail,
                "by": row.get::<String, _>("account_name") }),
        now,
    )
    .await?;
    events::notify(&mut tx, &[row.get("account_id")], seq).await?;
    tx.commit().await?;
    Ok(())
}

/// A group's deployment that was under way when the server stopped is
/// not under way any more: said, rather than left looking as if it were.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let open: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM group_deployment WHERE state = 'running' AND created_at < $1",
    )
    .bind(state.now() - time::Duration::seconds(30))
    .fetch_all(&state.pool)
    .await?;
    for id in open {
        if !carrying(state).contains(&id) {
            let detail = "the server stopped while this was under way; which of its nodes run which version must be looked at";
            finish(state, id, "failed", detail).await?;
        }
    }
    Ok(())
}
