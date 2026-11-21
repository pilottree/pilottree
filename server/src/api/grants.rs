//! Grants, AI policies, project roles — and the simulation that shows what
//! they add up to. Every change here is asked of the core first
//! (`pilottree_core::authz::manage`), inside a transaction that holds the
//! authorization lock.

use std::collections::BTreeSet;

use axum::extract::{Path, State};
use pilottree_core::authz::{
    AccountId, Actor, Decision, GRANT_MANAGE, Grant, GrantChange, GrantId, NodeId, Refusal,
    Resolution, RoleChange, RoleId, Snapshot, Source, Verdict,
};
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::{
    self, Principal, class_text, effect_text, parse_effect, parse_policy, parse_subject,
    policy_text,
};
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta, Params, db_conflict};
use crate::state::AppState;

/// Whether the caller has the say over grants on a node: what it takes to
/// see who is allowed what there.
fn manages_grants(
    me: &Principal,
    snapshot: &Snapshot,
    node: Uuid,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    if !snapshot.contains_node(NodeId(node)) {
        return Err(ApiError::not_found("the node"));
    }
    Ok(
        me.token.is_none() && snapshot.is_root_manager(AccountId(me.account), now)?
            || me.allowed(snapshot, node, GRANT_MANAGE, now),
    )
}

fn require_manages_grants(
    me: &Principal,
    snapshot: &Snapshot,
    node: Uuid,
    now: OffsetDateTime,
) -> ApiResult<()> {
    if manages_grants(me, snapshot, node, now)? {
        Ok(())
    } else {
        Err(Refusal::NoGrantManage(NodeId(node)).into())
    }
}

/// The grant with the names needed to show it, as a literal: queries are
/// static text, never assembled at run time.
macro_rules! grant_select {
    () => {
        "SELECT g.id, g.subject_type, g.subject_id, g.node_id, n.name AS node_name, g.capability,
        g.effect, g.expires_at, g.reason, g.created_at, c.username AS created_by,
        COALESCE(a.display_name, r.name) AS subject_label, a.username AS subject_username
    FROM node_grant g JOIN node n ON n.id = g.node_id
    LEFT JOIN account a ON g.subject_type IN ('account', 'ai_of') AND a.id = g.subject_id
    LEFT JOIN role r ON g.subject_type = 'role' AND r.id = g.subject_id
    LEFT JOIN account c ON c.id = g.created_by"
    };
}

fn grant_json(row: &sqlx::postgres::PgRow, now: OffsetDateTime) -> Value {
    let expires_at: Option<OffsetDateTime> = row.get("expires_at");
    json!({
        "id": row.get::<Uuid, _>("id"),
        "subject": {
            "type": row.get::<String, _>("subject_type"),
            "id": row.get::<Uuid, _>("subject_id"),
            "label": row.get::<Option<String>, _>("subject_label"),
            "username": row.get::<Option<String>, _>("subject_username"),
        },
        "node_id": row.get::<Uuid, _>("node_id"),
        "node_name": row.get::<String, _>("node_name"),
        "capability": row.get::<String, _>("capability"),
        "effect": row.get::<String, _>("effect"),
        "expires_at": opt_rfc3339(expires_at),
        "expired": expires_at.is_some_and(|at| at <= now),
        "reason": row.get::<Option<String>, _>("reason"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "created_by": row.get::<Option<String>, _>("created_by"),
    })
}

/// The grants on a node and those it inherits from the nodes above.
pub async fn node_grants(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    require_manages_grants(&me, &snapshot, node, meta.now)?;
    let mut path = vec![node];
    while let Some(NodeId(parent)) = snapshot.parent(NodeId(*path.last().expect("not empty"))) {
        path.push(parent);
    }
    let rows = sqlx::query(concat!(
        grant_select!(),
        " WHERE g.revoked_at IS NULL AND g.node_id = ANY($1)
         ORDER BY array_position($1, g.node_id), g.capability, g.created_at"
    ))
    .bind(&path)
    .fetch_all(&state.pool)
    .await?;
    let grants: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut grant = grant_json(row, meta.now);
            grant["inherited"] = json!(row.get::<Uuid, _>("node_id") != node);
            grant
        })
        .collect();
    Ok(axum::Json(json!({ "grants": grants })))
}

#[derive(Deserialize)]
pub struct NewGrant {
    subject_type: String,
    subject_id: Uuid,
    capability: String,
    effect: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
    reason: Option<String>,
}

pub async fn create_grant(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<NewGrant>,
) -> ApiResult<axum::Json<Value>> {
    let subject = parse_subject(&body.subject_type, body.subject_id).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_subject",
            "the subject is an account, a role or ai_of",
        )
    })?;
    let effect = parse_effect(&body.effect).ok_or_else(|| {
        ApiError::bad_request("invalid_effect", "the effect is allow, approval or deny")
    })?;
    if body.expires_at.is_some_and(|at| at <= meta.now) {
        return Err(ApiError::bad_request(
            "invalid_expiry",
            "the expiry is in the future",
        ));
    }
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|reason| !reason.is_empty());

    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let subject_exists: bool = sqlx::query_scalar(if body.subject_type == "role" {
        "SELECT EXISTS (SELECT 1 FROM role WHERE id = $1 AND scope = 'project')"
    } else {
        "SELECT EXISTS (SELECT 1 FROM account WHERE id = $1)"
    })
    .bind(body.subject_id)
    .fetch_one(&mut *tx)
    .await?;
    if !subject_exists {
        return Err(ApiError::not_found("the subject"));
    }
    // An expired grant in the way is cleared; a live one has to be revoked
    // on purpose, since grants are not edited.
    sqlx::query(
        "UPDATE node_grant SET revoked_at = $5, revoked_by = $6
         WHERE subject_type = $1 AND subject_id = $2 AND node_id = $3 AND capability = $4
           AND revoked_at IS NULL AND expires_at <= $5",
    )
    .bind(&body.subject_type)
    .bind(body.subject_id)
    .bind(node)
    .bind(&body.capability)
    .bind(meta.now)
    .bind(me.account)
    .execute(&mut *tx)
    .await?;

    let snapshot = authz::load(&mut tx).await?;
    let grant = Grant {
        id: GrantId(Uuid::new_v4()),
        subject,
        node: NodeId(node),
        capability: body.capability.as_str().into(),
        effect,
        expires_at: body.expires_at,
    };
    let checked =
        snapshot.check_grant_change(me.actor(), &GrantChange::Create(grant.clone()), meta.now);
    let permit = me.permit_checked(checked)?;

    sqlx::query(
        "INSERT INTO node_grant (id, subject_type, subject_id, node_id, capability, effect, expires_at, reason,
                                 created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(grant.id.0)
    .bind(&body.subject_type)
    .bind(body.subject_id)
    .bind(node)
    .bind(&body.capability)
    .bind(&body.effect)
    .bind(body.expires_at)
    .bind(reason)
    .bind(me.account)
    .bind(meta.now)
    .execute(&mut *tx)
    .await
    .map_err(|error| match db_conflict(error) {
        conflict if conflict.code == "already_exists" => ApiError::conflict(
            "grant_exists",
            "this subject already has a grant of this capability on this node; revoke it first",
        ),
        other => other,
    })?;
    let payload = json!({
        "grant": grant.id.0,
        "subject_type": body.subject_type,
        "subject_id": body.subject_id,
        "capability": body.capability,
        "effect": body.effect,
        "expires_at": opt_rfc3339(body.expires_at),
        "reason": reason,
    });
    events::append(
        &mut tx,
        &permit,
        event::GRANT_CREATED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    authz::ensure_owner_remains(&mut tx, &snapshot, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": grant.id.0 })))
}

pub async fn revoke_grant(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(grant): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let checked =
        snapshot.check_grant_change(me.actor(), &GrantChange::Revoke(GrantId(grant)), meta.now);
    let permit = me.permit_checked(checked)?;
    let row = sqlx::query(
        "UPDATE node_grant SET revoked_at = $2, revoked_by = $3 WHERE id = $1 AND revoked_at IS NULL
         RETURNING node_id, subject_type, subject_id, capability, effect",
    )
    .bind(grant)
    .bind(meta.now)
    .bind(me.account)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the grant"))?;
    let payload = json!({
        "grant": grant,
        "subject_type": row.get::<String, _>("subject_type"),
        "subject_id": row.get::<Uuid, _>("subject_id"),
        "capability": row.get::<String, _>("capability"),
        "effect": row.get::<String, _>("effect"),
    });
    events::append(
        &mut tx,
        &permit,
        event::GRANT_REVOKED,
        Some(row.get("node_id")),
        payload,
        meta.now,
    )
    .await?;
    authz::ensure_owner_remains(&mut tx, &snapshot, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct PolicyBody {
    /// `null` for "as the parent".
    policy: Option<String>,
}

pub async fn put_ai_policy(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<PolicyBody>,
) -> ApiResult<axum::Json<Value>> {
    let policy = match body.policy.as_deref() {
        None => None,
        Some(text) => Some(parse_policy(text).ok_or_else(|| {
            ApiError::bad_request(
                "invalid_policy",
                "the policy is off, read, approval, full, or null to inherit",
            )
        })?),
    };
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let permit =
        me.permit_checked(snapshot.check_ai_policy_change(me.actor(), NodeId(node), meta.now))?;
    if policy.is_none() && NodeId(node) == snapshot.root() {
        return Err(ApiError::bad_request(
            "root_needs_a_policy",
            "the root has nothing to inherit from",
        ));
    }
    let before: Option<String> =
        sqlx::query_scalar("SELECT ai_policy FROM node WHERE id = $1 FOR UPDATE")
            .bind(node)
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("UPDATE node SET ai_policy = $2, updated_at = $3 WHERE id = $1")
        .bind(node)
        .bind(policy.map(policy_text))
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "from": before, "to": policy.map(policy_text) });
    events::append(
        &mut tx,
        &permit,
        event::AI_POLICY_CHANGED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── project roles ─────────────────────────

pub async fn roles(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT r.id, r.key, r.name, r.built_in,
                COALESCE((SELECT json_agg(json_build_object('id', a.id, 'username', a.username,
                              'display_name', a.display_name, 'status', a.status) ORDER BY lower(a.username))
                          FROM role_member m JOIN account a ON a.id = m.account_id WHERE m.role_id = r.id),
                         '[]'::json) AS members
         FROM role r WHERE r.scope = 'project' ORDER BY r.built_in DESC, r.key",
    )
    .fetch_all(&state.pool)
    .await?;
    let roles: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "key": row.get::<String, _>("key"),
                "name": row.get::<String, _>("name"),
                "built_in": row.get::<bool, _>("built_in"),
                "members": row.get::<sqlx::types::Json<Value>, _>("members").0,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "roles": roles })))
}

/// Accounts and project roles, for choosing who a grant is for.
pub async fn subjects(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let accounts = sqlx::query(
        "SELECT id, username, display_name, status FROM account ORDER BY lower(username)",
    )
    .fetch_all(&state.pool)
    .await?;
    let roles = sqlx::query(
        "SELECT id, key, name FROM role WHERE scope = 'project' ORDER BY built_in DESC, key",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(axum::Json(json!({
        "accounts": accounts.iter().map(|row| json!({
            "id": row.get::<Uuid, _>("id"),
            "username": row.get::<String, _>("username"),
            "display_name": row.get::<String, _>("display_name"),
            "status": row.get::<String, _>("status"),
        })).collect::<Vec<_>>(),
        "roles": roles.iter().map(|row| json!({
            "id": row.get::<Uuid, _>("id"),
            "key": row.get::<String, _>("key"),
            "name": row.get::<String, _>("name"),
        })).collect::<Vec<_>>(),
    })))
}

/// Roles are the project owner's.
fn require_owner(
    me: &Principal,
    snapshot: &Snapshot,
    now: OffsetDateTime,
) -> ApiResult<crate::authz::Permit> {
    let is_owner = snapshot.is_root_manager(AccountId(me.account), now)?;
    me.permit_checked(if is_owner {
        Ok(())
    } else {
        Err(Refusal::NotRootManager)
    })
}

#[derive(Deserialize)]
pub struct NewRole {
    key: String,
    name: String,
}

pub async fn create_role(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<NewRole>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let permit = require_owner(&me, &snapshot, meta.now)?;
    let valid_key = (2..=40).contains(&body.key.len())
        && body
            .key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
    let name = body.name.trim();
    if !valid_key || name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "invalid_role",
            "a role has a key of 2 to 40 of a-z, 0-9, dash and underscore, and a name of 1 to 80 characters",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO role (key, name, scope) VALUES ($1, $2, 'project') RETURNING id",
    )
    .bind(&body.key)
    .bind(name)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_conflict)?;
    let payload = json!({ "role": id, "key": body.key, "name": name });
    events::append(
        &mut tx,
        &permit,
        event::ROLE_CREATED,
        Some(snapshot.root().0),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

async fn project_role(conn: &mut PgConnection, role: Uuid) -> ApiResult<(String, bool)> {
    let row = sqlx::query(
        "SELECT key, built_in FROM role WHERE id = $1 AND scope = 'project' FOR UPDATE",
    )
    .bind(role)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the role"))?;
    Ok((row.get("key"), row.get("built_in")))
}

pub async fn delete_role(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(role): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let permit = require_owner(&me, &snapshot, meta.now)?;
    let (key, built_in) = project_role(&mut tx, role).await?;
    if built_in {
        return Err(ApiError::conflict(
            "built_in_role",
            "a built-in role cannot be deleted",
        ));
    }
    let grants = sqlx::query(
        "UPDATE node_grant SET revoked_at = $2, revoked_by = $3
         WHERE subject_type = 'role' AND subject_id = $1 AND revoked_at IS NULL",
    )
    .bind(role)
    .bind(meta.now)
    .bind(me.account)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM role WHERE id = $1")
        .bind(role)
        .execute(&mut *tx)
        .await?;
    let payload = json!({ "role": role, "key": key, "grants_revoked": grants });
    events::append(
        &mut tx,
        &permit,
        event::ROLE_DELETED,
        Some(snapshot.root().0),
        payload,
        meta.now,
    )
    .await?;
    authz::ensure_owner_remains(&mut tx, &snapshot, meta.now).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "grants_revoked": grants })))
}

#[derive(Deserialize)]
pub struct MemberBody {
    account_id: Uuid,
}

pub async fn add_role_member(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(role): Id,
    Body(body): Body<MemberBody>,
) -> ApiResult<axum::Json<Value>> {
    change_membership(state, me, meta.now, role, body.account_id, true).await
}

pub async fn remove_role_member(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path((role, account)): Path<(Uuid, Uuid)>,
) -> ApiResult<axum::Json<Value>> {
    change_membership(state, me, meta.now, role, account, false).await
}

async fn change_membership(
    state: AppState,
    me: Principal,
    now: OffsetDateTime,
    role: Uuid,
    account: Uuid,
    add: bool,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let (key, _) = project_role(&mut tx, role).await?;
    let change = if add {
        RoleChange::Add {
            role: RoleId(role),
            account: AccountId(account),
        }
    } else {
        RoleChange::Remove {
            role: RoleId(role),
            account: AccountId(account),
        }
    };
    let permit = me.permit_checked(snapshot.check_role_change(me.actor(), change, now))?;
    let username: Option<String> = sqlx::query_scalar("SELECT username FROM account WHERE id = $1")
        .bind(account)
        .fetch_optional(&mut *tx)
        .await?;
    let username = username.ok_or_else(|| ApiError::not_found("the account"))?;
    let changed = if add {
        sqlx::query(
            "INSERT INTO role_member (role_id, account_id, added_by, added_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
        )
        .bind(role)
        .bind(account)
        .bind(me.account)
        .bind(now)
        .execute(&mut *tx)
        .await?
    } else {
        sqlx::query("DELETE FROM role_member WHERE role_id = $1 AND account_id = $2")
            .bind(role)
            .bind(account)
            .execute(&mut *tx)
            .await?
    };
    if changed.rows_affected() > 0 {
        let kind = if add {
            event::ROLE_MEMBER_ADDED
        } else {
            event::ROLE_MEMBER_REMOVED
        };
        let payload = json!({ "role": key, "account": account, "username": username });
        events::append(
            &mut tx,
            &permit,
            kind,
            Some(snapshot.root().0),
            payload,
            now,
        )
        .await?;
    }
    authz::ensure_owner_remains(&mut tx, &snapshot, now).await?;
    tx.commit().await?;
    Ok(axum::Json(
        json!({ "changed": changed.rows_affected() > 0 }),
    ))
}

// ───────────────────────── simulation ─────────────────────────

fn resolution_json(resolution: &Resolution, used: &mut BTreeSet<Uuid>) -> Value {
    match &resolution.source {
        Source::NoGrant => {
            json!({ "effect": effect_text(resolution.effect), "node_id": null, "grants": [] })
        }
        Source::Grants { node, grants } => {
            used.extend(grants.iter().map(|grant| grant.0));
            json!({
                "effect": effect_text(resolution.effect),
                "node_id": node.0,
                "grants": grants.iter().map(|grant| grant.0).collect::<Vec<_>>(),
            })
        }
    }
}

fn verdict_json(verdict: &Verdict, used: &mut BTreeSet<Uuid>) -> Value {
    match verdict {
        Verdict::Human(resolution) => {
            let mut value = resolution_json(resolution, used);
            value["kind"] = json!("person");
            value
        }
        Verdict::Ai(ai) => json!({
            "kind": "ai",
            "effect": effect_text(ai.effect),
            "halted_at": ai.halted_at.map(|node| node.0),
            "ai_usable": ai.ai_usable,
            "owner": resolution_json(&ai.owner, used),
            "policy": {
                "policy": policy_text(ai.policy.policy),
                "node_id": ai.policy.node.map(|node| node.0),
                "effect": effect_text(ai.policy.effect),
            },
            "ai_grant": ai.ai_grant.as_ref().map(|grant| resolution_json(grant, used)),
        }),
    }
}

fn decision_json(decision: &Decision, used: &mut BTreeSet<Uuid>) -> Value {
    json!({
        "effect": effect_text(decision.effect),
        "capability": verdict_json(&decision.capability, used),
        "view": decision.view.as_ref().map(|view| verdict_json(view, used)),
    })
}

#[derive(Deserialize)]
pub struct SimulateQuery {
    account: Uuid,
    node: Uuid,
    /// Whether to answer for the account's AI rather than the person.
    #[serde(default)]
    ai: bool,
}

/// "What may this person — or their AI — do here, and why?" Anyone may ask
/// about themselves; asking about someone else takes the say over grants on
/// the node.
pub async fn simulate(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<SimulateQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if query.account == me.account {
        if !snapshot.contains_node(NodeId(query.node))
            || !me.allowed(&snapshot, query.node, pilottree_core::authz::VIEW, meta.now)
        {
            return Err(ApiError::not_found("the node"));
        }
    } else {
        require_manages_grants(&me, &snapshot, query.node, meta.now)?;
    }
    let actor = if query.ai {
        Actor::Ai {
            owner: AccountId(query.account),
        }
    } else {
        Actor::Human(AccountId(query.account))
    };
    let decisions = snapshot.evaluate_all(actor, NodeId(query.node), meta.now)?;

    let mut used = BTreeSet::new();
    let capabilities: Vec<Value> = snapshot
        .capabilities()
        .map(|def| {
            let mut value = decision_json(&decisions[&def.key], &mut used);
            value["key"] = json!(def.key.as_str());
            value["class"] = json!(class_text(def.class));
            value["ai_usable"] = json!(def.ai_usable);
            value
        })
        .collect();

    // The grants and nodes the explanations refer to, so the page can name them.
    let used: Vec<Uuid> = used.into_iter().collect();
    let grant_rows = sqlx::query(concat!(grant_select!(), " WHERE g.id = ANY($1)"))
        .bind(&used)
        .fetch_all(&state.pool)
        .await?;
    let grants: Vec<Value> = grant_rows
        .iter()
        .map(|row| grant_json(row, meta.now))
        .collect();
    let node_rows = sqlx::query("SELECT id, name FROM node")
        .fetch_all(&state.pool)
        .await?;
    // Only the nodes whoever asks may see: an explanation names nodes, and
    // must not be a list of the ones that were hidden.
    let nodes: serde_json::Map<String, Value> = node_rows
        .iter()
        .filter(|row| {
            me.allowed(
                &snapshot,
                row.get("id"),
                pilottree_core::authz::VIEW,
                meta.now,
            )
        })
        .map(|row| {
            (
                row.get::<Uuid, _>("id").to_string(),
                json!(row.get::<String, _>("name")),
            )
        })
        .collect();
    Ok(axum::Json(json!({
        "account": query.account,
        "node": query.node,
        "ai": query.ai,
        "capabilities": capabilities,
        "grants": grants,
        "node_names": nodes,
    })))
}

#[derive(Deserialize)]
pub struct EffectiveQuery {
    #[serde(default)]
    ai: bool,
}

/// Everyone's effective permissions on one node: the node's permission page.
pub async fn effective(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Params(query): Params<EffectiveQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    require_manages_grants(&me, &snapshot, node, meta.now)?;
    let rows = sqlx::query(
        "SELECT id, username, display_name FROM account WHERE status = 'active' ORDER BY lower(username)",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut accounts = Vec::new();
    for row in &rows {
        let id: Uuid = row.get("id");
        let actor = if query.ai {
            Actor::Ai {
                owner: AccountId(id),
            }
        } else {
            Actor::Human(AccountId(id))
        };
        // An account that became active after the snapshot was taken is skipped until the next one.
        let Ok(decisions) = snapshot.evaluate_all(actor, NodeId(node), meta.now) else {
            continue;
        };
        let effects: serde_json::Map<String, Value> = decisions
            .iter()
            .map(|(key, decision)| (key.as_str().to_owned(), json!(effect_text(decision.effect))))
            .collect();
        accounts.push(json!({
            "id": id,
            "username": row.get::<String, _>("username"),
            "display_name": row.get::<String, _>("display_name"),
            "effects": effects,
        }));
    }
    Ok(axum::Json(
        json!({ "node": node, "ai": query.ai, "accounts": accounts }),
    ))
}
