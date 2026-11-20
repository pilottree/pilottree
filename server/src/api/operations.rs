//! Operations asked for by people, the queue of those that wait for an
//! approval, the rules about commands, the emergency stop, and
//! deployments.
//!
//! Who may do what is the core's to say (`decide_operation`,
//! `check_approval`, `check_halt`, `check_command_rule_change`); nothing
//! here decides a permission.

use axum::extract::State;
use data_encoding::BASE64;
use pilottree_core::authz::{
    Actor, Effect, HaltAction, NODE_MANAGE, NodeId, OperationFacts, Pattern, Request, Snapshot,
    VIEW,
};
use pilottree_core::builtin::{cap, event};
use pilottree_proto::operation::{Action, MAX_LOG_LINES, MAX_READ_BYTES};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::{self, Principal, effect_text, parse_effect};
use crate::deploy::{self, Definition};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params, db_conflict};
use crate::operations::{self, Asked, Asker};
use crate::state::AppState;
use crate::{events, sessions};

/// The most of a file's content shown to whoever is to approve writing it.
const SHOWN_CONTENT: usize = 64 * 1024;

fn allowed(
    me: &Principal,
    snapshot: &Snapshot,
    node: Uuid,
    capability: &str,
    now: OffsetDateTime,
) -> bool {
    me.allowed(snapshot, node, capability, now)
}

/// What the caller may be told of an operation at all: it is theirs, or
/// they read the node's history, or they are among those who decide.
fn may_see(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> bool {
    let node: Uuid = row.get("node_id");
    row.get::<Uuid, _>("account_id") == me.account
        || allowed(me, snapshot, node, cap::AUDIT_READ, now)
        || allowed(me, snapshot, node, cap::APPROVAL_DECIDE, now)
}

/// What a program printed and what a file held are for whoever asked and
/// for whoever reads the node's history.
fn may_see_output(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> bool {
    row.get::<Uuid, _>("account_id") == me.account
        || allowed(me, snapshot, row.get("node_id"), cap::AUDIT_READ, now)
}

fn facts_of<'a>(row: &PgRow, capability: &'a str, action: &'a Action) -> OperationFacts<'a> {
    OperationFacts {
        requester: operations::requester(row),
        node: NodeId(row.get("node_id")),
        capability,
        command: match action {
            Action::Exec { argv, .. } if capability == cap::EXEC => Some(argv),
            _ => None,
        },
    }
}

/// An operation as the console shows it. What a file is to hold is shown
/// as text where it is text, and by its size where it is not.
fn op_json(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> Value {
    let action: sqlx::types::Json<Value> = row.get("action");
    let mut action = action.0;
    let parsed: Option<Action> = serde_json::from_value(action.clone()).ok();
    if let Some(Action::WriteFile { content, .. }) = &parsed {
        let bytes = BASE64.decode(content.as_bytes()).unwrap_or_default();
        action["bytes"] = json!(bytes.len());
        action["fingerprint"] = json!(operations::fingerprint(&bytes));
        action["content"] = Value::Null;
        action["text"] = match String::from_utf8(bytes) {
            Ok(text) if text.len() <= SHOWN_CONTENT => json!(text),
            _ => Value::Null,
        };
    }
    // What a deployment is handed is named, never shown.
    if let Some(Action::Exec { secrets, .. }) = &parsed {
        action["secrets"] = json!(
            secrets
                .iter()
                .map(|secret| &secret.name)
                .collect::<Vec<_>>()
        );
    }
    let capability: String = row.get("capability");
    let state: String = row.get("state");
    let can_decide = state == "waiting"
        && me.token.is_none()
        && parsed.as_ref().is_some_and(|action| {
            snapshot
                .check_approval(me.actor(), &facts_of(row, &capability, action), now)
                .is_ok()
        });
    let mine = row.get::<Uuid, _>("account_id") == me.account;
    let open = matches!(state.as_str(), "waiting" | "accepted" | "sent" | "running");
    let node: Uuid = row.get("node_id");
    json!({
        "id": row.get::<Uuid, _>("id"),
        "node_id": node,
        "node_name": row.get::<String, _>("node_name"),
        "capability": capability,
        "kind": row.get::<String, _>("kind"),
        "summary": row.get::<String, _>("summary"),
        "action": action,
        "by": {
            "ai": row.get::<String, _>("actor_type") == "ai",
            "account_id": row.get::<Uuid, _>("account_id"),
            "name": row.get::<String, _>("account_name"),
            "session_id": row.get::<Option<Uuid>, _>("session_id"),
            "session_name": row.get::<Option<String>, _>("session_name"),
        },
        "mine": mine,
        "via": row.get::<String, _>("via"),
        "purpose": row.get::<String, _>("purpose"),
        "risk": row.get::<Vec<String>, _>("risk"),
        "decision": row.get::<String, _>("decision"),
        "state": state,
        "expires_at": opt_rfc3339(row.get("expires_at")),
        "decided_by": row.get::<Option<String>, _>("decided_by_name"),
        "decided_at": opt_rfc3339(row.get("decided_at")),
        "decision_note": row.get::<String, _>("decision_note"),
        "standing": row.get::<Option<Uuid>, _>("standing_id").is_some(),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "started_at": opt_rfc3339(row.get("started_at")),
        "finished_at": opt_rfc3339(row.get("finished_at")),
        "outcome": row.get::<Option<String>, _>("outcome"),
        "code": row.get::<String, _>("code"),
        "reason": row.get::<String, _>("reason"),
        "exit_code": row.get::<Option<i32>, _>("exit_code"),
        // Who said no: the server, before anything was sent — or the
        // machine, by its own configuration.
        "refused_by": (state == "refused").then(|| {
            if row.get::<Option<OffsetDateTime>, _>("sent_at").is_some() {
                "machine"
            } else {
                "server"
            }
        }),
        "truncated": row.get::<bool, _>("truncated"),
        "output_expired_at": opt_rfc3339(row.get("output_expired_at")),
        "deployment_id": row.get::<Option<Uuid>, _>("deployment_id"),
        "step": row.get::<Option<String>, _>("step"),
        "can": {
            "decide": can_decide,
            "cancel": open && me.token.is_none()
                && (mine || allowed(me, snapshot, node, cap::APPROVAL_DECIDE, now)),
        },
    })
}

use crate::operations::COLUMNS;

// ───────────────────────── asking ─────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskBody {
    /// `exec`, `read_file`, `write_file`, `service`, `logs`, or
    /// `extension`: an operation of an extension module.
    kind: String,
    /// For `extension`: the operation, by its capability
    /// (`ext.<module>.<operation>`), and what it is told.
    #[serde(default)]
    operation: String,
    #[serde(default)]
    params: serde_json::Map<String, Value>,
    #[serde(default)]
    argv: Vec<String>,
    #[serde(default)]
    cwd: String,
    timeout_seconds: Option<u32>,
    #[serde(default)]
    path: String,
    /// What a file is to hold, as text.
    #[serde(default)]
    content: String,
    /// `start`, `stop`, `restart`.
    #[serde(default)]
    verb: String,
    lines: Option<u32>,
    #[serde(default)]
    purpose: String,
    request_key: Option<String>,
}

/// Asks for something to be done on the machine behind a node. The
/// answer is the operation, whatever became of it: done at once, waiting
/// for an approval, or refused — and then it says why.
pub async fn ask(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<AskBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    // Not being allowed to see a node and the node not existing look the same.
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let service = || async {
        let mut conn = state.pool.acquire().await?;
        operations::service_of(&mut conn, node)
            .await?
            .ok_or_else(|| {
                ApiError::conflict(
                    "no_service",
                    "this node does not say which service it is on its machine",
                )
            })
    };
    let (capability, action, lock): (&str, Action, bool) = match body.kind.as_str() {
        "extension" => {
            let mut conn = state.pool.acquire().await?;
            let action =
                crate::extensions::action_for(&mut conn, node, &body.operation, &body.params)
                    .await?;
            // One thing at a time to a node, of what a module does to it.
            (body.operation.as_str(), action, true)
        }
        "exec" => (
            cap::EXEC,
            Action::Exec {
                argv: body.argv,
                cwd: body.cwd,
                stdin: String::new(),
                env: std::collections::BTreeMap::new(),
                secrets: Vec::new(),
                timeout_seconds: body.timeout_seconds.unwrap_or(120),
            },
            false,
        ),
        "read_file" => (
            cap::READ,
            Action::ReadFile {
                path: body.path,
                max_bytes: MAX_READ_BYTES,
            },
            false,
        ),
        "write_file" => (
            cap::WRITE,
            Action::WriteFile {
                path: body.path,
                content: BASE64.encode(body.content.as_bytes()),
                mode: None,
            },
            false,
        ),
        "service" => {
            let (manager, name) = service().await?;
            (
                cap::SERVICE_CONTROL,
                Action::Service {
                    manager,
                    name,
                    verb: body.verb,
                },
                true,
            )
        }
        "logs" => {
            let (manager, name) = service().await?;
            let lines = body.lines.unwrap_or(200).min(MAX_LOG_LINES);
            (
                cap::READ,
                Action::Logs {
                    manager,
                    name,
                    lines,
                },
                false,
            )
        }
        _ => {
            return Err(ApiError::bad_request(
                "invalid_operation",
                "kind is exec, read_file, write_file, service, logs or extension",
            ));
        }
    };
    let asked = Asked {
        node,
        capability: capability.to_owned(),
        action,
        purpose: body.purpose,
        request_key: body.request_key,
        deployment: None,
        approved: None,
        lock,
    };
    let answer = operations::ask(&state, &Asker::Person(Box::new(me.clone())), asked).await?;
    let mut conn = state.pool.acquire().await?;
    let row = operations::load(&mut conn, answer.id, false).await?;
    Ok(axum::Json(
        json!({ "operation": op_json(&me, &snapshot, &row, state.now()) }),
    ))
}

#[derive(Deserialize)]
pub struct ListQuery {
    node: Option<Uuid>,
    session: Option<Uuid>,
    #[serde(default)]
    mine: bool,
    limit: Option<i64>,
}

/// Operations, newest first: on a node and below, of a session, or the
/// caller's own.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE down AS (
             SELECT id FROM node WHERE id = $1
             UNION ALL
             SELECT n.id FROM node n JOIN down ON n.parent_id = down.id
         )
         SELECT {COLUMNS} FROM operation o
         WHERE ($1::uuid IS NULL OR o.node_id IN (SELECT id FROM down))
           AND ($2::uuid IS NULL OR o.session_id = $2)
           AND (NOT $3 OR o.account_id = $4)
         ORDER BY o.seq DESC LIMIT 1000"
    )))
    .bind(query.node)
    .bind(query.session)
    .bind(query.mine)
    .bind(me.account)
    .fetch_all(&state.pool)
    .await?;
    let operations: Vec<Value> = rows
        .iter()
        .filter(|row| may_see(&me, &snapshot, row, meta.now))
        .take(usize::try_from(limit).unwrap_or(50))
        .map(|row| op_json(&me, &snapshot, row, meta.now))
        .collect();
    Ok(axum::Json(json!({ "operations": operations })))
}

/// One operation, with what it printed for those who may see that, and
/// what the same session did just before.
pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = operations::load(&mut conn, id, false).await?;
    if !may_see(&me, &snapshot, &row, meta.now) {
        return Err(ApiError::not_found("the operation"));
    }
    let mut shown = op_json(&me, &snapshot, &row, meta.now);
    shown["output"] = if may_see_output(&me, &snapshot, &row, meta.now) {
        operations::output(&state, &row).await
    } else {
        Value::Null
    };
    shown["before"] = json!(before(&mut conn, &row).await?);
    Ok(axum::Json(json!({ "operation": shown })))
}

/// The steps the same session took just before this one: what whoever
/// approves needs to see where the request comes from.
async fn before(conn: &mut PgConnection, row: &PgRow) -> ApiResult<Vec<Value>> {
    let Some(session) = row.get::<Option<Uuid>, _>("session_id") else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query(
        "SELECT id, summary, capability, state, exit_code, node_name, created_at FROM operation
         WHERE session_id = $1 AND seq < $2 ORDER BY seq DESC LIMIT 5",
    )
    .bind(session)
    .bind(row.get::<i64, _>("seq"))
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "summary": row.get::<String, _>("summary"),
                "capability": row.get::<String, _>("capability"),
                "state": row.get::<String, _>("state"),
                "exit_code": row.get::<Option<i32>, _>("exit_code"),
                "node_name": row.get::<String, _>("node_name"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
            })
        })
        .collect())
}

// ───────────────────────── approving ─────────────────────────

/// What waits for a decision the caller may make, what the caller asked
/// for that waits for someone else, and the approvals "for the rest of a
/// session" the caller gave or that cover the caller's sessions.
pub async fn approvals(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM operation WHERE state = 'waiting' ORDER BY seq LIMIT 500"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let mut waiting = Vec::new();
    for row in &rows {
        let mut shown = op_json(&me, &snapshot, row, meta.now);
        let mine = shown["mine"] == true;
        if shown["can"]["decide"] != true && !mine {
            continue;
        }
        shown["before"] = json!(before(&mut conn, row).await?);
        // What the session is for, where it says (SPEC §19: the work item
        // is part of what an approver is shown).
        shown["work_items"] = match row.get::<Option<Uuid>, _>("session_id") {
            Some(session) => json!(
                super::work::items_of(&mut conn, &me, &snapshot, "session", session, meta.now)
                    .await?
            ),
            None => json!([]),
        };
        waiting.push(shown);
    }
    let standing = sqlx::query(
        "SELECT s.id, s.session_id, w.name AS session_name, s.node_id, n.name AS node_name, s.capability,
                g.username AS granted_by, s.granted_by AS granted_by_id, s.granted_at, s.expires_at, w.owner_id
         FROM approval_standing s JOIN session w ON w.id = s.session_id JOIN node n ON n.id = s.node_id
         JOIN account g ON g.id = s.granted_by
         WHERE s.ended_at IS NULL AND s.expires_at > $2 AND (s.granted_by = $1 OR w.owner_id = $1)
         ORDER BY s.granted_at DESC",
    )
    .bind(me.account)
    .bind(meta.now)
    .fetch_all(&mut *conn)
    .await?;
    let standing: Vec<Value> = standing
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "session_id": row.get::<Uuid, _>("session_id"),
                "session_name": row.get::<String, _>("session_name"),
                "node_id": row.get::<Uuid, _>("node_id"),
                "node_name": row.get::<String, _>("node_name"),
                "capability": row.get::<String, _>("capability"),
                "granted_by": row.get::<String, _>("granted_by"),
                "granted_at": opt_rfc3339(Some(row.get("granted_at"))),
                "expires_at": opt_rfc3339(Some(row.get("expires_at"))),
            })
        })
        .collect();
    Ok(axum::Json(
        json!({ "waiting": waiting, "standing": standing }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideBody {
    /// Also approve what this session's AI asks next under the same
    /// capability on the same node.
    #[serde(default)]
    rest_of_session: bool,
    #[serde(default)]
    note: String,
}

pub async fn approve(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<DecideBody>,
) -> ApiResult<axum::Json<Value>> {
    operations::decide(&state, &me, id, true, body.rest_of_session, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn deny(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<DecideBody>,
) -> ApiResult<axum::Json<Value>> {
    operations::decide(&state, &me, id, false, false, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Withdraws an operation: whoever asked for it, or whoever may decide.
pub async fn cancel(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = operations::load(&mut conn, id, false).await?;
    drop(conn);
    if !may_see(&me, &snapshot, &row, meta.now) {
        return Err(ApiError::not_found("the operation"));
    }
    let mine = row.get::<Uuid, _>("account_id") == me.account;
    if !(mine
        || allowed(
            &me,
            &snapshot,
            row.get("node_id"),
            cap::APPROVAL_DECIDE,
            meta.now,
        ))
    {
        return Err(ApiError::forbidden(
            "forbidden",
            "only whoever asked for it, or whoever may decide on this node, withdraws it",
        ));
    }
    let permit = me.permit_checked(Ok(()))?;
    let reason = format!("withdrawn by {}", me.username);
    operations::cancel(&state, &permit, id, &reason).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Ends an approval "for the rest of a session": whoever gave it, or the
/// session's owner.
pub async fn end_standing(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_checked(Ok(()))?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE approval_standing s SET ended_at = $2 FROM session w
         WHERE s.id = $1 AND w.id = s.session_id AND s.ended_at IS NULL AND (s.granted_by = $3 OR w.owner_id = $3)
         RETURNING s.node_id, s.session_id, s.capability",
    )
    .bind(id)
    .bind(meta.now)
    .bind(me.account)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the approval"))?;
    let payload = json!({
        "standing": id, "session": row.get::<Uuid, _>("session_id"), "capability": row.get::<String, _>("capability"),
    });
    events::append(
        &mut tx,
        &permit,
        event::APPROVAL_STANDING_ENDED,
        Some(row.get("node_id")),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── what a node is on its machine ─────────────────────────

/// What can be done on a node and by whom the caller is: the machine
/// behind it and what that machine allows, the service the node stands
/// for, what the caller may ask for, and any stop in force.
pub async fn operating(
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
    let machine = operations::machine_of(&mut conn, node).await?;
    let service = operations::service_of(&mut conn, node).await?;
    let production: bool = sqlx::query_scalar("SELECT node_is_production($1)")
        .bind(node)
        .fetch_one(&mut *conn)
        .await?;
    let effect = |actor: Actor, capability: &str| {
        let request = Request {
            actor,
            node: NodeId(node),
            capability,
            now: meta.now,
        };
        snapshot
            .decide_operation(&request, None)
            .map_or("deny", |decision| effect_text(decision.effect))
    };
    let capabilities = [
        cap::READ,
        cap::WRITE,
        cap::EXEC,
        cap::SERVICE_CONTROL,
        cap::DEPLOY_SCRIPT,
    ];
    let ai = Actor::Ai {
        owner: pilottree_core::authz::AccountId(me.account),
    };
    let may: serde_json::Map<String, Value> = capabilities
        .iter()
        .map(|&capability| {
            let own = if me.token_covers(&snapshot, node, capability) {
                effect(me.actor(), capability)
            } else {
                "deny"
            };
            (
                capability.to_owned(),
                json!({ "me": own, "my_ai": effect(ai, capability) }),
            )
        })
        .collect();
    let halt = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, name, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, n.name, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT h.id, h.reason, h.set_at, up.id AS node_id, up.name AS node_name, a.username
         FROM up JOIN ai_halt h ON h.node_id = up.id AND h.lifted_at IS NULL
         LEFT JOIN account a ON a.id = h.set_by ORDER BY up.depth LIMIT 1",
    )
    .bind(node)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(axum::Json(json!({
        "machine": machine.as_ref().map(|machine| json!({
            "agent_id": machine.agent,
            "name": machine.name,
            "node_id": machine.node,
            "online": state.agents.is_online(machine.agent),
            "exec": machine.exec,
            "local_halt": machine.local_halt,
        })),
        "service": service.map(|(manager, name)| json!({ "manager": manager, "name": name })),
        "production": production,
        "may": may,
        "halt": halt.map(|row| json!({
            "node_id": row.get::<Uuid, _>("node_id"),
            "node_name": row.get::<String, _>("node_name"),
            "reason": row.get::<Option<String>, _>("reason").unwrap_or_default(),
            "set_by": row.get::<Option<String>, _>("username"),
            "set_at": opt_rfc3339(Some(row.get("set_at"))),
        })),
        "can": {
            "stop": me.token.is_none()
                && snapshot.check_halt(me.actor(), NodeId(node), HaltAction::Set, meta.now).is_ok(),
            "lift": me.token.is_none()
                && snapshot.check_halt(me.actor(), NodeId(node), HaltAction::Lift, meta.now).is_ok(),
            "rules": me.token.is_none()
                && snapshot.check_command_rule_change(me.actor(), NodeId(node), meta.now).is_ok(),
            "define": me.token.is_none() && me.allowed(&snapshot, node, NODE_MANAGE, meta.now),
        },
    })))
}

// ───────────────────────── rules about commands ─────────────────────────

/// The rules on a node and those it inherits, nearest first.
pub async fn rules(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let rows = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, name, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, n.name, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT r.id, r.pattern, r.effect, r.note, r.created_at, up.id AS node_id, up.name AS node_name, up.depth,
                a.username
         FROM up JOIN command_rule r ON r.node_id = up.id LEFT JOIN account a ON a.id = r.created_by
         ORDER BY up.depth, r.pattern",
    )
    .bind(node)
    .fetch_all(&state.pool)
    .await?;
    let listed: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "pattern": row.get::<String, _>("pattern"),
                "effect": row.get::<String, _>("effect"),
                "note": row.get::<String, _>("note"),
                "node_id": row.get::<Uuid, _>("node_id"),
                "node_name": row.get::<String, _>("node_name"),
                "inherited": row.get::<i32, _>("depth") > 0,
                "created_by": row.get::<Option<String>, _>("username"),
                "created_at": opt_rfc3339(Some(row.get("created_at"))),
            })
        })
        .collect();
    Ok(axum::Json(json!({
        "rules": listed,
        "can_manage": me.token.is_none()
            && snapshot.check_command_rule_change(me.actor(), NodeId(node), meta.now).is_ok(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleBody {
    pattern: String,
    effect: String,
    #[serde(default)]
    note: String,
}

pub async fn create_rule(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<RuleBody>,
) -> ApiResult<axum::Json<Value>> {
    let pattern = Pattern::parse(&body.pattern)
        .map_err(|error| ApiError::bad_request("invalid_pattern", error.to_string()))?;
    let effect = parse_effect(&body.effect).ok_or_else(|| {
        ApiError::bad_request("invalid_effect", "the effect is allow, approval or deny")
    })?;
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let permit =
        me.permit_checked(snapshot.check_command_rule_change(me.actor(), NodeId(node), meta.now))?;
    let note: String = body.note.trim().chars().take(500).collect();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO command_rule (node_id, pattern, effect, note, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(node)
    .bind(pattern.to_string())
    .bind(effect_text(effect))
    .bind(&note)
    .bind(me.account)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_conflict)?;
    let payload = json!({ "rule": id, "pattern": pattern.to_string(), "effect": effect_text(effect), "note": note });
    events::append(
        &mut tx,
        &permit,
        event::COMMAND_RULE_CREATED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": id })))
}

pub async fn delete_rule(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let row =
        sqlx::query("SELECT node_id, pattern, effect FROM command_rule WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::not_found("the rule"))?;
    let node: Uuid = row.get("node_id");
    let permit =
        me.permit_checked(snapshot.check_command_rule_change(me.actor(), NodeId(node), meta.now))?;
    sqlx::query("DELETE FROM command_rule WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let payload = json!({
        "rule": id, "pattern": row.get::<String, _>("pattern"), "effect": row.get::<String, _>("effect"),
    });
    events::append(
        &mut tx,
        &permit,
        event::COMMAND_RULE_DELETED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── the emergency stop ─────────────────────────

/// The stops in force on nodes the caller may see, and the machines that
/// say one was set on them.
pub async fn halts(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let rows = sqlx::query(
        "SELECT h.id, h.node_id, n.name AS node_name, h.reason, h.set_at, a.username
         FROM ai_halt h JOIN node n ON n.id = h.node_id LEFT JOIN account a ON a.id = h.set_by
         WHERE h.lifted_at IS NULL ORDER BY h.set_at",
    )
    .fetch_all(&state.pool)
    .await?;
    let listed: Vec<Value> = rows
        .iter()
        .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now))
        .map(|row| {
            let node: Uuid = row.get("node_id");
            json!({
                "id": row.get::<Uuid, _>("id"),
                "node_id": node,
                "node_name": row.get::<String, _>("node_name"),
                "reason": row.get::<Option<String>, _>("reason").unwrap_or_default(),
                "set_by": row.get::<Option<String>, _>("username"),
                "set_at": opt_rfc3339(Some(row.get("set_at"))),
                "can_lift": me.token.is_none()
                    && snapshot.check_halt(me.actor(), NodeId(node), HaltAction::Lift, meta.now).is_ok(),
            })
        })
        .collect();
    let machines = sqlx::query(
        "SELECT id, node_id, name, local_halt_reason, local_halt_at FROM agent
         WHERE local_halt AND status = 'active' ORDER BY name",
    )
    .fetch_all(&state.pool)
    .await?;
    let machines: Vec<Value> = machines
        .iter()
        .filter(|row| me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now))
        .map(|row| {
            json!({
                "agent_id": row.get::<Uuid, _>("id"),
                "node_id": row.get::<Uuid, _>("node_id"),
                "name": row.get::<String, _>("name"),
                "reason": row.get::<String, _>("local_halt_reason"),
                "at": opt_rfc3339(row.get("local_halt_at")),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "halts": listed, "machines": machines })))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HaltBody {
    reason: String,
}

/// Stops every AI on a node and below, now: nothing an AI asks for there
/// is allowed, what waits is withdrawn, what runs is stopped, and the AI
/// of every session it covers is interrupted.
pub async fn set_halt(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<HaltBody>,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    if !snapshot.contains_node(NodeId(node)) {
        return Err(ApiError::not_found("the node"));
    }
    let checked = snapshot.check_halt(me.actor(), NodeId(node), HaltAction::Set, meta.now);
    // What cannot be seen does not exist; and stopping only narrows, so a
    // token that covers the node may do it.
    if checked.is_err() && !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let permit = me.permit_narrowing(&snapshot, node, checked)?;
    let already: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM ai_halt WHERE node_id = $1 AND lifted_at IS NULL")
            .bind(node)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(id) = already {
        return Ok(axum::Json(json!({ "id": id, "already": true })));
    }
    let reason: String = body.reason.trim().chars().take(500).collect();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO ai_halt (node_id, reason, set_by, set_at) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(node)
    .bind(&reason)
    .bind(me.account)
    .bind(meta.now)
    .fetch_one(&mut *tx)
    .await?;
    let seq = events::append(
        &mut tx,
        &permit,
        event::AI_HALT_SET,
        Some(node),
        json!({ "halt": id, "reason": reason }),
        meta.now,
    )
    .await?;
    // Whoever manages the tree is told: someone pulled the cord.
    let tell: Vec<Uuid> = snapshot
        .data()
        .accounts
        .iter()
        .filter(|account| account.0 != me.account)
        .filter(|account| {
            snapshot
                .check_halt(
                    Actor::Human(**account),
                    NodeId(node),
                    HaltAction::Lift,
                    meta.now,
                )
                .is_ok()
        })
        .map(|account| account.0)
        .collect();
    events::notify(&mut tx, &tell, seq).await?;
    tx.commit().await?;
    // At once, not at the next look: sessions are told, what was waiting
    // or running for an AI is ended.
    sessions::push_all(&state).await;
    operations::stopped(&state, node).await?;
    Ok(axum::Json(json!({ "id": id, "already": false })))
}

pub async fn lift_halt(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let mut tx = state.pool.begin().await?;
    authz::lock(&mut tx).await?;
    let snapshot = authz::load(&mut tx).await?;
    let permit = me.permit_checked(snapshot.check_halt(
        me.actor(),
        NodeId(node),
        HaltAction::Lift,
        meta.now,
    ))?;
    let lifted: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE ai_halt SET lifted_at = $2, lifted_by = $3 WHERE node_id = $1 AND lifted_at IS NULL RETURNING id",
    )
    .bind(node)
    .bind(meta.now)
    .bind(me.account)
    .fetch_all(&mut *tx)
    .await?;
    if lifted.is_empty() {
        return Err(ApiError::not_found("a stop on this node"));
    }
    events::append(
        &mut tx,
        &permit,
        event::AI_HALT_LIFTED,
        Some(node),
        json!({ "halts": lifted }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    sessions::push_all(&state).await;
    Ok(axum::Json(json!({ "ok": true })))
}

// ───────────────────────── deployments ─────────────────────────

fn deployment_json(row: &PgRow, steps: &[&PgRow]) -> Value {
    // Under way, with its present step waiting for someone's approval:
    // that is what it is doing.
    let state: String = row.get("state");
    let waits = state == "running"
        && steps
            .last()
            .is_some_and(|step| step.get::<String, _>("state") == "waiting");
    let state = if waits { "waiting".to_owned() } else { state };
    json!({
        "id": row.get::<Uuid, _>("id"),
        "kind": row.get::<String, _>("kind"),
        "version": row.get::<String, _>("version"),
        "previous_version": row.get::<Option<String>, _>("previous_version"),
        "state": state,
        "step": row.get::<String, _>("step"),
        "detail": row.get::<String, _>("detail"),
        "by": row.get::<String, _>("account_name"),
        "ai": row.get::<String, _>("actor_type") == "ai",
        "purpose": row.get::<String, _>("purpose"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "finished_at": opt_rfc3339(row.get("finished_at")),
        "steps": steps.iter().map(|step| json!({
            "operation": step.get::<Uuid, _>("id"),
            "step": step.get::<Option<String>, _>("step"),
            "state": step.get::<String, _>("state"),
            "exit_code": step.get::<Option<i32>, _>("exit_code"),
            "reason": step.get::<String, _>("reason"),
        })).collect::<Vec<_>>(),
    })
}

/// How a node is deployed, what is live on it, what may come next, and
/// how its last deployments went.
pub async fn deploy(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    // One moment's view: what is live and how the deployments went are
    // read together, not one before and one after a deployment ended.
    let mut conn = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *conn)
        .await?;
    let definition = deploy::definition_of(&mut conn, node).await?;
    let live = deploy::live_version(&mut conn, node).await?;
    let before = match deploy::stage_before(&mut conn, node).await? {
        Some((id, name, environment)) => {
            // What is live there is what may come here next — told only to
            // someone who may see that node.
            let seen = me.allowed(&snapshot, id, VIEW, meta.now);
            let version = if seen {
                deploy::live_version(&mut conn, id).await?
            } else {
                None
            };
            Some(
                json!({ "node_id": seen.then_some(id), "name": name, "environment": environment, "live_version": version }),
            )
        }
        None => None,
    };
    let rows = sqlx::query(
        "SELECT id, kind, version, previous_version, state, step, detail, account_name, actor_type, purpose,
                created_at, finished_at
         FROM deployment WHERE node_id = $1 ORDER BY seq DESC LIMIT 20",
    )
    .bind(node)
    .fetch_all(&mut *conn)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|row| row.get("id")).collect();
    let steps = sqlx::query(
        "SELECT id, deployment_id, step, state, exit_code, reason FROM operation
         WHERE deployment_id = ANY($1) ORDER BY seq",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let deployments: Vec<Value> = rows
        .iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            let own: Vec<&PgRow> = steps
                .iter()
                .filter(|step| step.get::<Option<Uuid>, _>("deployment_id") == Some(id))
                .collect();
            deployment_json(row, &own)
        })
        .collect();
    let request = Request {
        actor: me.actor(),
        node: NodeId(node),
        capability: cap::DEPLOY_SCRIPT,
        now: meta.now,
    };
    let may = snapshot
        .decide_operation(&request, None)
        .map_or(Effect::Deny, |decision| decision.effect);
    let earlier: Option<String> = sqlx::query_scalar(
        "SELECT version FROM deployment WHERE node_id = $1 AND state = 'succeeded'
         ORDER BY seq DESC OFFSET 1 LIMIT 1",
    )
    .bind(node)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(axum::Json(json!({
        "definition": definition,
        "live_version": live,
        "earlier_version": earlier,
        "before": before,
        "deployments": deployments,
        "may_deploy": effect_text(may),
        "can_define": me.token.is_none() && me.allowed(&snapshot, node, NODE_MANAGE, meta.now),
    })))
}

/// Says how a node is deployed. The commands will run on its machine, so
/// this is for whoever manages the node, with identity confirmed.
pub async fn put_definition(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(definition): Body<Definition>,
) -> ApiResult<axum::Json<Value>> {
    definition
        .validate()
        .map_err(|reason| ApiError::bad_request("invalid_definition", reason))?;
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    let permit = me.permit_node(&snapshot, node, NODE_MANAGE, meta.now)?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO deploy_definition (node_id, definition, updated_by, updated_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (node_id) DO UPDATE SET definition = EXCLUDED.definition, updated_by = EXCLUDED.updated_by,
             updated_at = EXCLUDED.updated_at",
    )
    .bind(node)
    .bind(sqlx::types::Json(&definition))
    .bind(me.account)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    // The commands are part of the record: what will run is what was said.
    let payload = json!({
        "deploy": definition.deploy, "before": definition.before, "health": definition.health,
        "rollback": definition.rollback, "cwd": definition.cwd, "ordered": definition.ordered,
        "env": definition.env.keys().collect::<Vec<_>>(),
    });
    events::append(
        &mut tx,
        &permit,
        event::DEPLOY_DEFINITION_SAVED,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn delete_definition(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    let permit = me.permit_node(&snapshot, node, NODE_MANAGE, meta.now)?;
    let mut tx = state.pool.begin().await?;
    let removed = sqlx::query("DELETE FROM deploy_definition WHERE node_id = $1")
        .bind(node)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if removed == 0 {
        return Err(ApiError::not_found("a deployment definition on this node"));
    }
    events::append(
        &mut tx,
        &permit,
        event::DEPLOY_DEFINITION_DELETED,
        Some(node),
        json!({}),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployBody {
    /// Absent: go back to the version that was live before the one that is.
    version: Option<String>,
    #[serde(default)]
    purpose: String,
}

/// Starts a deployment (`deploy.script`). It is carried through in the
/// background; the node's deployments say how it goes.
pub async fn start_deployment(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(body): Body<DeployBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(NodeId(node)) || !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let asker = Asker::Person(Box::new(me));
    let id = deploy::start(&state, asker, node, body.version.as_deref(), &body.purpose).await?;
    Ok(axum::Json(json!({ "id": id })))
}
