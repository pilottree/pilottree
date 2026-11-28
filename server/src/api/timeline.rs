//! The timeline: what was done, turn by turn, and around it what else
//! happened to a node — deployments, restarts, changes to who may do what.
//!
//! Who may see that a turn happened, who may read what was said in it,
//! who may undo it and who may remove something from its record is the
//! core's to say (`check_turn`); nothing here decides a permission.

use std::collections::BTreeSet;

use axum::extract::State;
use pilottree_core::authz::{
    AccountId, NodeId, SessionFacts, Snapshot, TRANSCRIPT_READ, TurnAction, VIEW,
};
use pilottree_core::builtin::{cap, event};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params};
use crate::state::AppState;
use crate::{events, timeline};

const TURN_COLUMNS: &str = "t.id, t.seq, t.session_id, t.session_name, t.node_id, t.node_name, t.repository_node,
    t.machine_node_id, t.owner_id, t.owner_name, t.runtime, t.model, t.number, t.started_at, t.ended_at,
    t.outcome, t.detail, t.title, t.category, t.prompt, t.said, t.base_commit, t.head_commit, t.commit_error,
    t.files, t.added, t.removed, t.files_dropped, t.patch_truncated, t.steps, t.steps_dropped, t.risk,
    t.verified, t.suspected, t.redacted_at, t.reverted_at, t.reverted_by_name, t.revert_commit, t.delivery_id,
    t.content_expired_at";

/// Events anyone who sees a node is shown on its timeline: what was
/// deployed, delivered and undone there.
const OPEN_EVENTS: [&str; 10] = [
    event::DEPLOY_STARTED,
    event::DEPLOY_SUCCEEDED,
    event::DEPLOY_FAILED,
    event::DEPLOY_ROLLED_BACK,
    event::DELIVERY_SUBMITTED,
    event::DELIVERY_MERGED,
    event::DELIVERY_FAILED,
    event::DELIVERY_REJECTED,
    event::TURN_REVERTED,
    event::AI_HALT_SET,
];

/// Events shown on a timeline to those who read a node's history: what
/// was done to it without any code changing.
const AUDITED_EVENTS: [&str; 22] = [
    event::OPERATION_FINISHED,
    event::OPERATION_FAILED,
    event::OPERATION_REFUSED,
    event::OPERATION_DENIED,
    event::NODE_CREATED,
    event::NODE_UPDATED,
    event::NODE_MOVED,
    event::NODE_DELETED,
    event::EDGE_CREATED,
    event::EDGE_DELETED,
    event::GRANT_CREATED,
    event::GRANT_REVOKED,
    event::AI_POLICY_CHANGED,
    event::AI_HALT_LIFTED,
    event::AI_HALT_LOCAL,
    event::COMMAND_RULE_CREATED,
    event::COMMAND_RULE_DELETED,
    event::SESSION_SETUP_SAVED,
    event::DEPLOY_DEFINITION_SAVED,
    event::DELIVERY_DEFINITION_SAVED,
    event::SECRET_CREATED,
    event::SECRET_DELETED,
];

/// What the core decides about a turn from. A machine that is gone is
/// stood in for by the node itself: nothing about it can be done there
/// any more, and seeing and reading do not ask about the machine.
fn facts(row: &PgRow) -> SessionFacts {
    let node: Uuid = row.get("node_id");
    SessionFacts {
        owner: AccountId(row.get("owner_id")),
        node: NodeId(node),
        machine: NodeId(
            row.get::<Option<Uuid>, _>("machine_node_id")
                .unwrap_or(node),
        ),
        watchable: true,
    }
}

/// Whether the caller may do something with a turn — by the core's rule,
/// and within what a token, if the request came with one, reaches.
fn may(
    me: &Principal,
    snapshot: &Snapshot,
    row: &PgRow,
    action: TurnAction,
    now: OffsetDateTime,
) -> bool {
    // A node that is gone decides nothing for anyone but the owner.
    let node: Uuid = row.get("node_id");
    if !snapshot.contains_node(NodeId(node)) {
        return row.get::<Uuid, _>("owner_id") == me.account
            && matches!(action, TurnAction::See | TurnAction::Read)
            && me.token.is_none();
    }
    let covered = match action {
        TurnAction::See => me.token_covers(snapshot, node, VIEW),
        TurnAction::Read => me.token_covers(snapshot, node, TRANSCRIPT_READ),
        TurnAction::Revert | TurnAction::Redact => me.token.is_none(),
    };
    covered
        && snapshot
            .check_turn(me.actor(), &facts(row), action, now)
            .is_ok()
}

fn seconds(row: &PgRow) -> i64 {
    (row.get::<OffsetDateTime, _>("ended_at") - row.get::<OffsetDateTime, _>("started_at"))
        .whole_seconds()
        .max(0)
}

/// A turn as a row of a list: that it happened and what it touched, and,
/// for whoever may read it, the beginning of the instruction.
fn turn_json(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> Value {
    let reads = may(me, snapshot, row, TurnAction::Read, now);
    let prompt: String = row.get("prompt");
    json!({
        "kind": "turn",
        "id": row.get::<Uuid, _>("id"),
        "at": opt_rfc3339(Some(row.get("ended_at"))),
        "session": { "id": row.get::<Uuid, _>("session_id"), "name": row.get::<String, _>("session_name") },
        "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
        "owner": { "id": row.get::<Uuid, _>("owner_id"), "name": row.get::<String, _>("owner_name") },
        "mine": row.get::<Uuid, _>("owner_id") == me.account,
        "number": row.get::<i32, _>("number"),
        "started_at": opt_rfc3339(Some(row.get("started_at"))),
        "ended_at": opt_rfc3339(Some(row.get("ended_at"))),
        "seconds": seconds(row),
        "outcome": row.get::<String, _>("outcome"),
        "reverted": row.get::<Option<OffsetDateTime>, _>("reverted_at").is_some(),
        "title": row.get::<String, _>("title"),
        "category": row.get::<String, _>("category"),
        "runtime": row.get::<String, _>("runtime"),
        "model": row.get::<String, _>("model"),
        "files": row.get::<i32, _>("files"),
        "added": row.get::<i32, _>("added"),
        "removed": row.get::<i32, _>("removed"),
        "steps": row.get::<i32, _>("steps"),
        "risk": row.get::<Vec<String>, _>("risk"),
        "verified": row.get::<String, _>("verified"),
        "commit": row.get::<String, _>("head_commit"),
        "changed": row.get::<String, _>("head_commit") != row.get::<String, _>("base_commit"),
        "delivery_id": row.get::<Option<Uuid>, _>("delivery_id"),
        "can_read": reads,
        "prompt": reads.then(|| pilottree_proto::turn::clip(&prompt, 600).to_owned()),
        "suspected": if reads { row.get::<Vec<String>, _>("suspected") } else { Vec::new() },
    })
}

fn csv(text: Option<&str>) -> Option<Vec<String>> {
    let values: Vec<String> = text?
        .split(',')
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect();
    (!values.is_empty()).then_some(values)
}

/// A pattern for `ILIKE` that finds a text as it is written.
fn like(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

#[derive(Deserialize, Default)]
pub struct TimelineQuery {
    /// What happened on this node and below.
    node: Option<Uuid>,
    /// With `node`: also what it hangs under and what it is connected to —
    /// the machine a service runs on, the database it reads.
    #[serde(default)]
    related: bool,
    session: Option<Uuid>,
    owner: Option<Uuid>,
    work_item: Option<Uuid>,
    /// `done`, `failed`, `interrupted`, `reverted`, separated by commas.
    state: Option<String>,
    /// Only turns that changed something in the working directory.
    #[serde(default)]
    changed: bool,
    /// `passed`, `failed`, `none`.
    verified: Option<String>,
    risk: Option<String>,
    /// Found in the title — and in the instruction, where the caller may
    /// read it.
    q: Option<String>,
    /// `turns` or `events`; both when left out.
    only: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    before: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    /// `risk`: what carries a risk first, then by time.
    order: Option<String>,
    limit: Option<i64>,
}

/// The nodes a question about `node` is about: it and what is below it —
/// and, when what is related is asked for, what it hangs under and
/// whatever any of those is connected to, with what is below that.
async fn scope(
    state: &AppState,
    snapshot: &Snapshot,
    node: Uuid,
    related: bool,
) -> ApiResult<Vec<Uuid>> {
    let below = |of: &BTreeSet<Uuid>| -> BTreeSet<Uuid> {
        snapshot
            .node_ids()
            .filter(|id| {
                of.iter()
                    .any(|top| snapshot.is_at_or_below(*id, NodeId(*top)))
            })
            .map(|id| id.0)
            .collect()
    };
    let mut nodes = below(&BTreeSet::from([node]));
    if related {
        let mut tops = BTreeSet::new();
        let mut above = snapshot.parent(NodeId(node));
        let root = snapshot.root();
        while let Some(parent) = above {
            // The root is above everything: it says nothing about this node.
            if parent != root {
                nodes.insert(parent.0);
            }
            above = snapshot.parent(parent);
        }
        let known: Vec<Uuid> = nodes.iter().copied().collect();
        let edges = sqlx::query(
            "SELECT from_node, to_node FROM edge WHERE from_node = ANY($1) OR to_node = ANY($1)",
        )
        .bind(&known)
        .fetch_all(&state.pool)
        .await?;
        for edge in &edges {
            for end in ["from_node", "to_node"] {
                tops.insert(edge.get::<Uuid, _>(end));
            }
        }
        nodes.extend(below(&tops));
    }
    Ok(nodes.into_iter().collect())
}

/// What happened, newest first: turns, and around them what else was done
/// to the nodes asked about.
pub async fn timeline(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<TimelineQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let now = meta.now;
    let can = |capability: &str| -> Vec<Uuid> {
        snapshot
            .node_ids()
            .map(|id| id.0)
            .filter(|&id| me.allowed(&snapshot, id, capability, now))
            .collect()
    };
    let viewable = can(VIEW);
    let readable = can(TRANSCRIPT_READ);
    let auditable = can(cap::AUDIT_READ);
    let scope_nodes = match query.node {
        Some(node) => {
            if !me.allowed(&snapshot, node, VIEW, now) {
                return Err(ApiError::not_found("the node"));
            }
            Some(scope(&state, &snapshot, node, query.related).await?)
        }
        None => None,
    };
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let states = csv(query.state.as_deref());
    let reverted_only = states
        .as_ref()
        .is_some_and(|states| states.iter().any(|state| state == "reverted"));
    let outcomes: Option<Vec<String>> = states.map(|states| {
        states
            .into_iter()
            .filter(|state| state != "reverted")
            .collect()
    });
    let outcomes = outcomes.filter(|outcomes| !outcomes.is_empty());
    let verified = csv(query.verified.as_deref());
    let risk = query.risk.as_deref().filter(|risk| !risk.is_empty());
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(like);
    let of_work_item: Option<Vec<Uuid>> = match query.work_item {
        Some(item) => Some(
            sqlx::query_scalar(
                "SELECT ref_id FROM work_item_link WHERE work_item_id = $1 AND kind = 'session'",
            )
            .bind(item)
            .fetch_all(&state.pool)
            .await?,
        ),
        None => None,
    };
    // A question about turns alone is not answered with events.
    let about_turns = query.session.is_some()
        || query.owner.is_some()
        || query.work_item.is_some()
        || query.changed
        || outcomes.is_some()
        || reverted_only
        || verified.is_some()
        || risk.is_some()
        || search.is_some();
    let want_turns = query.only.as_deref() != Some("events");
    let want_events = query.only.as_deref() != Some("turns") && !about_turns;

    let mut items: Vec<(OffsetDateTime, bool, Value)> = Vec::new();
    if want_turns {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TURN_COLUMNS} FROM turn t
             WHERE (t.node_id = ANY($1) OR t.owner_id = $2)
               AND ($3::uuid[] IS NULL OR t.node_id = ANY($3) OR t.machine_node_id = ANY($3))
               AND ($4::uuid IS NULL OR t.session_id = $4)
               AND ($5::uuid IS NULL OR t.owner_id = $5)
               AND ($6::text[] IS NULL OR t.outcome = ANY($6))
               AND (NOT $7 OR t.reverted_at IS NOT NULL)
               AND ($8::text[] IS NULL OR t.verified = ANY($8))
               AND ($9::text IS NULL OR $9 = ANY(t.risk))
               AND ($10::timestamptz IS NULL OR t.ended_at < $10)
               AND ($11::timestamptz IS NULL OR t.ended_at >= $11)
               AND ($12::uuid[] IS NULL OR t.session_id = ANY($12))
               AND ($13::text IS NULL OR t.title ILIKE $13
                    OR ((t.node_id = ANY($14) OR t.owner_id = $2) AND t.prompt ILIKE $13))
               AND (NOT $16 OR t.head_commit <> t.base_commit)
             ORDER BY t.ended_at DESC, t.seq DESC LIMIT $15"
        )))
        .bind(&viewable)
        .bind(me.account)
        .bind(&scope_nodes)
        .bind(query.session)
        .bind(query.owner)
        .bind(&outcomes)
        .bind(reverted_only)
        .bind(&verified)
        .bind(risk)
        .bind(query.before)
        .bind(query.from)
        .bind(&of_work_item)
        .bind(&search)
        .bind(&readable)
        .bind(limit + 1)
        .bind(query.changed)
        .fetch_all(&state.pool)
        .await?;
        for row in &rows {
            if may(&me, &snapshot, row, TurnAction::See, now) {
                let risky = !row.get::<Vec<String>, _>("risk").is_empty();
                items.push((
                    row.get("ended_at"),
                    risky,
                    turn_json(&me, &snapshot, row, now),
                ));
            }
        }
    }
    if want_events {
        let shown: Vec<&str> = OPEN_EVENTS.iter().chain(&AUDITED_EVENTS).copied().collect();
        let rows = sqlx::query(
            "SELECT e.seq, e.id, e.at, e.type, e.actor_id, COALESCE(a.username, g.name) AS actor, e.via,
                    e.node_id, n.name AS node_name, e.payload, NULL::text AS ip
             FROM event e LEFT JOIN account a ON a.id = e.actor_id LEFT JOIN agent g ON g.id = e.actor_id
                  LEFT JOIN node n ON n.id = e.node_id
             WHERE e.type = ANY($1) AND e.node_id IS NOT NULL
               AND ((e.type = ANY($2) AND e.node_id = ANY($3)) OR e.node_id = ANY($4))
               AND ($5::uuid[] IS NULL OR e.node_id = ANY($5))
               AND ($6::timestamptz IS NULL OR e.at < $6)
               AND ($7::timestamptz IS NULL OR e.at >= $7)
             ORDER BY e.at DESC, e.seq DESC LIMIT $8",
        )
        .bind(&shown)
        .bind(&OPEN_EVENTS[..])
        .bind(&viewable)
        .bind(&auditable)
        .bind(&scope_nodes)
        .bind(query.before)
        .bind(query.from)
        .bind(limit + 1)
        .fetch_all(&state.pool)
        .await?;
        for row in &rows {
            let mut item = super::audit::event_json(row);
            item["kind"] = json!("event");
            items.push((row.get("at"), false, item));
        }
    }
    items.sort_by_key(|item| std::cmp::Reverse(item.0));
    let more = items.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next = more.then(|| items.last().map(|item| item.0)).flatten();
    if query.order.as_deref() == Some("risk") {
        // What carries a risk first; within each, as it was.
        items.sort_by_key(|item| !item.1);
    }
    let items: Vec<Value> = items.into_iter().map(|item| item.2).collect();
    Ok(axum::Json(json!({
        "items": items,
        "next_before": opt_rfc3339(next),
    })))
}

async fn load(state: &AppState, id: Uuid) -> ApiResult<PgRow> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TURN_COLUMNS}, t.patch FROM turn t WHERE t.id = $1"
    )))
    .bind(id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("the turn"))
}

/// One turn: what it was for and what it touched for whoever sees the
/// node; what was said, each step and the change itself for whoever may
/// read it.
pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let now = meta.now;
    let row = load(&state, id).await?;
    if !may(&me, &snapshot, &row, TurnAction::See, now) {
        return Err(ApiError::not_found("the turn"));
    }
    let reads = may(&me, &snapshot, &row, TurnAction::Read, now);
    let mut turn = turn_json(&me, &snapshot, &row, now);
    let session: Uuid = row.get("session_id");

    let files = sqlx::query(
        "SELECT path, status, added, removed, binary_file FROM turn_file WHERE turn_id = $1 ORDER BY path",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    turn["file_list"] = files
        .iter()
        .map(|file| {
            json!({
                "path": file.get::<String, _>("path"),
                "status": file.get::<String, _>("status"),
                "added": file.get::<i32, _>("added"),
                "removed": file.get::<i32, _>("removed"),
                "binary": file.get::<bool, _>("binary_file"),
            })
        })
        .collect();
    turn["files_dropped"] = json!(row.get::<i32, _>("files_dropped"));
    turn["steps_dropped"] = json!(row.get::<i32, _>("steps_dropped"));
    turn["base_commit"] = json!(row.get::<String, _>("base_commit"));
    turn["commit_error"] = json!(row.get::<String, _>("commit_error"));
    turn["detail"] = json!(row.get::<String, _>("detail"));
    turn["redacted"] = json!(
        row.get::<Option<OffsetDateTime>, _>("redacted_at")
            .is_some()
    );
    // What was said and printed is no longer kept: it was not withheld.
    turn["content_expired_at"] = json!(opt_rfc3339(row.get("content_expired_at")));
    turn["reverted_by"] = json!(row.get::<Option<String>, _>("reverted_by_name"));
    turn["reverted_at"] = json!(opt_rfc3339(row.get("reverted_at")));
    turn["revert_commit"] = json!(row.get::<Option<String>, _>("revert_commit"));

    // What was verified is part of what happened; what the commands
    // printed is part of what was said.
    let steps = sqlx::query(
        "SELECT n, kind, tool, target, ok, exit_code, at, millis, output, truncated, verifies, asked, unfinished
         FROM turn_step WHERE turn_id = $1 ORDER BY n",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    turn["verification"] = steps
        .iter()
        .filter(|step| step.get::<Option<String>, _>("verifies").is_some())
        .map(|step| {
            json!({
                "step": step.get::<i32, _>("n"),
                "kind": step.get::<Option<String>, _>("verifies"),
                "ok": step.get::<Option<bool>, _>("ok") == Some(true),
                "command": reads.then(|| step.get::<String, _>("target")),
            })
        })
        .collect();
    if reads {
        turn["prompt"] = json!(row.get::<String, _>("prompt"));
        turn["said"] = json!(row.get::<String, _>("said"));
        turn["patch"] = json!(row.get::<String, _>("patch"));
        turn["patch_truncated"] = json!(row.get::<bool, _>("patch_truncated"));
        turn["step_list"] = steps
            .iter()
            .map(|step| {
                json!({
                    "n": step.get::<i32, _>("n"),
                    "kind": step.get::<String, _>("kind"),
                    "tool": step.get::<String, _>("tool"),
                    "target": step.get::<String, _>("target"),
                    "ok": step.get::<Option<bool>, _>("ok"),
                    "exit_code": step.get::<Option<i32>, _>("exit_code"),
                    "at": opt_rfc3339(step.get("at")),
                    "millis": step.get::<Option<i64>, _>("millis"),
                    "output": step.get::<String, _>("output"),
                    "truncated": step.get::<bool, _>("truncated"),
                    "verifies": step.get::<Option<String>, _>("verifies"),
                    "asked": step.get::<String, _>("asked"),
                    "unfinished": step.get::<bool, _>("unfinished"),
                })
            })
            .collect();
    }

    // What was asked of other machines while it ran.
    let operations = sqlx::query(
        "SELECT id, node_id, node_name, summary, state, capability FROM operation
         WHERE session_id = $1 AND actor_type = 'ai' AND created_at BETWEEN $2 AND $3 ORDER BY seq LIMIT 200",
    )
    .bind(session)
    .bind(row.get::<OffsetDateTime, _>("started_at") - Duration::seconds(5))
    .bind(row.get::<OffsetDateTime, _>("ended_at") + Duration::seconds(5))
    .fetch_all(&state.pool)
    .await?;
    turn["operations"] = operations
        .iter()
        .filter(|operation| me.allowed(&snapshot, operation.get("node_id"), VIEW, now))
        .map(|operation| {
            json!({
                "id": operation.get::<Uuid, _>("id"),
                "node_name": operation.get::<String, _>("node_name"),
                "capability": operation.get::<String, _>("capability"),
                "state": operation.get::<String, _>("state"),
                "summary": reads.then(|| operation.get::<String, _>("summary")),
            })
        })
        .collect();

    // What it wrote to the shared memory, and what of it it was handed —
    // as far as the caller reads that memory.
    let remembered = sqlx::query(
        "SELECT m.id, m.node_id, m.kind, m.summary, m.status, (m.turn_id = $1) IS TRUE AS written
         FROM memory_entry m
         WHERE m.turn_id = $1
            OR EXISTS (SELECT 1 FROM memory_use u WHERE u.entry_id = m.id AND u.turn_id = $1 AND u.how = 'read')
         ORDER BY m.seq LIMIT 100",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let asker = crate::operations::Asker::Person(Box::new(me.clone()));
    turn["memory"] = remembered
        .iter()
        .filter(|entry| crate::memory::may_read(&asker, &snapshot, entry.get("node_id"), now))
        .map(|entry| {
            json!({
                "id": entry.get::<Uuid, _>("id"),
                "kind": entry.get::<String, _>("kind"),
                "summary": entry.get::<String, _>("summary"),
                "status": entry.get::<String, _>("status"),
                "written": entry.get::<bool, _>("written"),
            })
        })
        .collect();

    let neighbours = sqlx::query(
        "SELECT (SELECT id FROM turn WHERE session_id = $1 AND seq < $2 ORDER BY seq DESC LIMIT 1) AS before,
                (SELECT id FROM turn WHERE session_id = $1 AND seq > $2 ORDER BY seq LIMIT 1) AS after",
    )
    .bind(session)
    .bind(row.get::<i64, _>("seq"))
    .fetch_one(&state.pool)
    .await?;
    turn["previous"] = json!(neighbours.get::<Option<Uuid>, _>("before"));
    turn["next"] = json!(neighbours.get::<Option<Uuid>, _>("after"));

    if let Some(delivery) = row.get::<Option<Uuid>, _>("delivery_id") {
        let found = sqlx::query("SELECT title, state, merged_commit FROM delivery WHERE id = $1")
            .bind(delivery)
            .fetch_optional(&state.pool)
            .await?;
        turn["delivery"] = found.map_or(Value::Null, |found| {
            json!({
                "id": delivery,
                "title": found.get::<String, _>("title"),
                "state": found.get::<String, _>("state"),
                "commit": found.get::<String, _>("merged_commit"),
            })
        });
    }
    let undoing = sqlx::query(
        "SELECT asked_by_name, asked_at, answered_at, error FROM turn_revert
         WHERE turn_id = $1 ORDER BY asked_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    turn["undoing"] = undoing.map_or(Value::Null, |undoing| {
        json!({
            "by": undoing.get::<String, _>("asked_by_name"),
            "asked_at": opt_rfc3339(Some(undoing.get("asked_at"))),
            "pending": undoing.get::<Option<OffsetDateTime>, _>("answered_at").is_none(),
            "error": undoing.get::<String, _>("error"),
        })
    });
    let still_there: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM session WHERE id = $1 AND desired <> 'archived')",
    )
    .bind(session)
    .fetch_one(&state.pool)
    .await?;
    let changed = row.get::<String, _>("head_commit") != row.get::<String, _>("base_commit");
    turn["can"] = json!({
        "revert": changed
            && still_there
            && row.get::<Option<OffsetDateTime>, _>("reverted_at").is_none()
            && may(&me, &snapshot, &row, TurnAction::Revert, now),
        "redact": may(&me, &snapshot, &row, TurnAction::Redact, now),
    });
    Ok(axum::Json(turn))
}

/// Has the turn undone on its session's branch: its owner, while the
/// session is still theirs to use.
pub async fn revert(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let row = load(&state, id).await?;
    if !may(&me, &snapshot, &row, TurnAction::See, meta.now) {
        return Err(ApiError::not_found("the turn"));
    }
    if !snapshot.contains_node(NodeId(row.get("node_id"))) {
        return Err(ApiError::conflict(
            "session_gone",
            "the session's working directory is no longer there to undo it in",
        ));
    }
    let checked = snapshot.check_turn(me.actor(), &facts(&row), TurnAction::Revert, meta.now);
    let permit = me.permit_checked(checked)?;
    let request = timeline::ask_revert(&state, &permit, id, (me.account, &me.username)).await?;
    Ok(axum::Json(json!({ "request": request })))
}

#[derive(Deserialize)]
pub struct RedactBody {
    /// What is to be removed, exactly as it stands in the record.
    text: String,
}

/// Removes something from a turn's record — a password pasted by mistake
/// — wherever it stands in it. What was there is not kept anywhere.
pub async fn redact(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<RedactBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let row = load(&state, id).await?;
    if !may(&me, &snapshot, &row, TurnAction::See, meta.now) {
        return Err(ApiError::not_found("the turn"));
    }
    let checked = snapshot.check_turn(me.actor(), &facts(&row), TurnAction::Redact, meta.now);
    let permit = me.permit_checked(checked)?;
    let text = body.text;
    if text.trim().len() < 4 || text.len() > 4000 {
        return Err(ApiError::bad_request(
            "invalid_text",
            "what is to be removed is at least four characters, as it stands in the record",
        ));
    }
    let mut tx = state.pool.begin().await?;
    // How often it stands there, counted before it is gone.
    let found: i64 = sqlx::query_scalar(
        "SELECT (SELECT (length(prompt) - length(replace(prompt, $2, ''))
                       + length(said) - length(replace(said, $2, ''))
                       + length(title) - length(replace(title, $2, ''))
                       + length(detail) - length(replace(detail, $2, ''))
                       + length(patch) - length(replace(patch, $2, ''))) FROM turn WHERE id = $1)
              + COALESCE((SELECT sum(length(target) - length(replace(target, $2, ''))
                                   + length(output) - length(replace(output, $2, '')))
                          FROM turn_step WHERE turn_id = $1), 0)",
    )
    .bind(id)
    .bind(&text)
    .fetch_one(&mut *tx)
    .await?;
    let occurrences = found / i64::try_from(text.chars().count()).unwrap_or(1).max(1);
    if occurrences == 0 {
        return Err(ApiError::not_found("that text in this turn's record"));
    }
    sqlx::query(
        "UPDATE turn SET prompt = replace(prompt, $2, $3), said = replace(said, $2, $3),
             title = replace(title, $2, $3), detail = replace(detail, $2, $3), patch = replace(patch, $2, $3),
             redacted_at = $4
         WHERE id = $1",
    )
    .bind(id)
    .bind(&text)
    .bind(timeline::REDACTED)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE turn_step SET target = replace(target, $2, $3), output = replace(output, $2, $3)
         WHERE turn_id = $1 AND (position($2 in target) > 0 OR position($2 in output) > 0)",
    )
    .bind(id)
    .bind(&text)
    .bind(timeline::REDACTED)
    .execute(&mut *tx)
    .await?;
    // That something was removed, and how often — never what.
    events::append(
        &mut tx,
        &permit,
        event::TURN_REDACTED,
        Some(row.get("node_id")),
        json!({
            "turn": id,
            "session": row.get::<Uuid, _>("session_id"),
            "number": row.get::<i32, _>("number"),
            "occurrences": occurrences,
        }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "removed": occurrences })))
}

#[derive(Deserialize)]
pub struct StepQuery {
    /// Found in a command, or in what one printed.
    q: String,
    node: Option<Uuid>,
    /// Only steps that did not succeed.
    #[serde(default)]
    failed: bool,
    limit: Option<i64>,
}

/// Who ran this command, and where: the steps of every turn the caller
/// may read whose command or output holds the text.
pub async fn steps(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<StepQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let text = query.q.trim();
    if text.len() < 2 {
        return Err(ApiError::bad_request(
            "invalid_search",
            "say at least two characters of what to look for",
        ));
    }
    let readable: Vec<Uuid> = snapshot
        .node_ids()
        .map(|id| id.0)
        .filter(|&id| me.allowed(&snapshot, id, TRANSCRIPT_READ, meta.now))
        .collect();
    let scope_nodes = match query.node {
        Some(node) => {
            if !me.allowed(&snapshot, node, VIEW, meta.now) {
                return Err(ApiError::not_found("the node"));
            }
            Some(scope(&state, &snapshot, node, false).await?)
        }
        None => None,
    };
    let rows = sqlx::query(
        "SELECT s.n, s.kind, s.tool, s.target, s.ok, s.exit_code, s.at, s.output,
                t.id AS turn_id, t.number, t.title, t.session_id, t.session_name, t.node_id, t.node_name,
                t.machine_node_id, t.owner_id, t.owner_name, t.ended_at
         FROM turn_step s JOIN turn t ON t.id = s.turn_id
         WHERE (t.node_id = ANY($1) OR t.owner_id = $2)
           AND ($3::uuid[] IS NULL OR t.node_id = ANY($3) OR t.machine_node_id = ANY($3))
           AND (s.target ILIKE $4 OR s.output ILIKE $4)
           AND (NOT $5 OR s.ok = false)
         ORDER BY t.ended_at DESC, s.n LIMIT $6",
    )
    .bind(&readable)
    .bind(me.account)
    .bind(&scope_nodes)
    .bind(like(text))
    .bind(query.failed)
    .bind(query.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&state.pool)
    .await?;
    let lower = text.to_lowercase();
    let found: Vec<Value> = rows
        .iter()
        .filter(|row| may(&me, &snapshot, row, TurnAction::Read, meta.now))
        .map(|row| {
            // The line of what it printed that holds the text.
            let output: String = row.get("output");
            let line = output
                .lines()
                .find(|line| line.to_lowercase().contains(&lower))
                .map(|line| pilottree_proto::turn::clip(line.trim(), 400).to_owned());
            json!({
                "turn": row.get::<Uuid, _>("turn_id"),
                "number": row.get::<i32, _>("number"),
                "title": row.get::<String, _>("title"),
                "step": row.get::<i32, _>("n"),
                "kind": row.get::<String, _>("kind"),
                "tool": row.get::<String, _>("tool"),
                "target": row.get::<String, _>("target"),
                "ok": row.get::<Option<bool>, _>("ok"),
                "exit_code": row.get::<Option<i32>, _>("exit_code"),
                "line": line,
                "at": opt_rfc3339(row.get::<Option<OffsetDateTime>, _>("at").or(Some(row.get("ended_at")))),
                "session": { "id": row.get::<Uuid, _>("session_id"), "name": row.get::<String, _>("session_name") },
                "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
                "owner": { "id": row.get::<Uuid, _>("owner_id"), "name": row.get::<String, _>("owner_name") },
            })
        })
        .collect();
    Ok(axum::Json(json!({ "steps": found })))
}

#[derive(Deserialize)]
pub struct FileQuery {
    /// A file as the repository knows it; with a `/` at the end,
    /// everything below a directory.
    path: String,
    node: Option<Uuid>,
    limit: Option<i64>,
}

/// Which turns changed this file, and what each was for.
pub async fn files(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<FileQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let path = query.path.trim();
    if path.is_empty() {
        return Err(ApiError::bad_request("invalid_search", "name a file"));
    }
    let viewable: Vec<Uuid> = snapshot
        .node_ids()
        .map(|id| id.0)
        .filter(|&id| me.allowed(&snapshot, id, VIEW, meta.now))
        .collect();
    let scope_nodes = match query.node {
        Some(node) => {
            if !me.allowed(&snapshot, node, VIEW, meta.now) {
                return Err(ApiError::not_found("the node"));
            }
            Some(scope(&state, &snapshot, node, false).await?)
        }
        None => None,
    };
    let below = path.ends_with('/');
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TURN_COLUMNS}, f.path AS file_path, f.status AS file_status, f.added AS file_added,
                f.removed AS file_removed
         FROM turn_file f JOIN turn t ON t.id = f.turn_id
         WHERE (t.node_id = ANY($1) OR t.owner_id = $2)
           AND ($3::uuid[] IS NULL OR t.node_id = ANY($3) OR t.repository_node = ANY($3))
           AND (f.path = $4 OR ($5 AND starts_with(f.path, $4)))
         ORDER BY t.ended_at DESC, t.seq DESC LIMIT $6"
    )))
    .bind(&viewable)
    .bind(me.account)
    .bind(&scope_nodes)
    .bind(path)
    .bind(below)
    .bind(query.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&state.pool)
    .await?;
    let changes: Vec<Value> = rows
        .iter()
        .filter(|row| may(&me, &snapshot, row, TurnAction::See, meta.now))
        .map(|row| {
            let mut turn = turn_json(&me, &snapshot, row, meta.now);
            turn["file"] = json!({
                "path": row.get::<String, _>("file_path"),
                "status": row.get::<String, _>("file_status"),
                "added": row.get::<i32, _>("file_added"),
                "removed": row.get::<i32, _>("file_removed"),
            });
            turn
        })
        .collect();
    Ok(axum::Json(json!({ "changes": changes })))
}

/// The sessions whose work, not yet on the main branch, touches the same
/// files as this session's: said to both, so that neither is surprised
/// when the second one is merged.
pub async fn overlaps(
    state: &AppState,
    me: &Principal,
    snapshot: &Snapshot,
    session: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "WITH mine AS (
             SELECT DISTINCT f.path, t.repository_node FROM turn t JOIN turn_file f ON f.turn_id = t.id
             WHERE t.session_id = $1 AND t.delivery_id IS NULL AND t.reverted_at IS NULL
               AND t.repository_node IS NOT NULL
         )
         SELECT s.id, s.name, s.node_id, s.owner_id, o.username AS owner_name,
                array_agg(DISTINCT f.path ORDER BY f.path) AS paths
         FROM mine JOIN turn_file f ON f.path = mine.path
              JOIN turn t ON t.id = f.turn_id AND t.repository_node = mine.repository_node
              JOIN session s ON s.id = t.session_id
              JOIN account o ON o.id = s.owner_id
         WHERE t.session_id <> $1 AND t.delivery_id IS NULL AND t.reverted_at IS NULL
           AND s.desired <> 'archived'
         GROUP BY s.id, s.name, s.node_id, s.owner_id, o.username
         ORDER BY s.name LIMIT 50",
    )
    .bind(session)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .iter()
        .filter(|row| {
            row.get::<Uuid, _>("owner_id") == me.account
                || me.allowed(snapshot, row.get("node_id"), VIEW, now)
        })
        .map(|row| {
            let paths: Vec<String> = row.get("paths");
            json!({
                "session": { "id": row.get::<Uuid, _>("id"), "name": row.get::<String, _>("name") },
                "owner": row.get::<String, _>("owner_name"),
                "files": paths.len(),
                "paths": paths.into_iter().take(20).collect::<Vec<_>>(),
            })
        })
        .collect())
}

/// When a version was first deployed to a node.
async fn first_deployed(
    state: &AppState,
    node: Uuid,
    version: &str,
) -> ApiResult<Option<OffsetDateTime>> {
    Ok(sqlx::query_scalar(
        "SELECT min(created_at) FROM deployment WHERE node_id = $1 AND version = $2 AND kind = 'deploy'",
    )
    .bind(node)
    .bind(version)
    .fetch_one(&state.pool)
    .await?)
}

/// The delivery a version is the merge of, if it is the name of one:
/// where it stands in the order deliveries were made.
async fn merged_as(state: &AppState, version: &str) -> ApiResult<Option<i64>> {
    if version.len() < 7 || !version.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    Ok(sqlx::query_scalar(
        "SELECT seq FROM delivery WHERE state = 'merged' AND starts_with(merged_commit, $1) LIMIT 1",
    )
    .bind(version.to_ascii_lowercase())
    .fetch_optional(&state.pool)
    .await?)
}

#[derive(Deserialize)]
pub struct ChangesQuery {
    /// Two versions that were deployed to the node, the earlier first.
    pub(crate) from: String,
    pub(crate) to: String,
}

/// What went to the main branch between two deployments of a node: the
/// deliveries, each with its turns. Where a version is the commit a
/// delivery was merged as, the deliveries are exactly those merged after
/// the one and up to the other; otherwise those merged between the times
/// the two versions were first deployed.
pub async fn changes_between(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Params(query): Params<ChangesQuery>,
) -> ApiResult<axum::Json<Value>> {
    changes(&state, &me, &meta, node, &query)
        .await
        .map(axum::Json)
}

/// The deliveries between two versions deployed to a node, as the caller
/// may see them.
pub(crate) async fn changes(
    state: &AppState,
    me: &Principal,
    meta: &crate::http::RequestMeta,
    node: Uuid,
    query: &ChangesQuery,
) -> ApiResult<Value> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let (Some(from_at), Some(to_at)) = (
        first_deployed(state, node, &query.from).await?,
        first_deployed(state, node, &query.to).await?,
    ) else {
        return Err(ApiError::not_found(
            "a deployment of that version to this node",
        ));
    };
    // The repositories this node is built from, if the tree says.
    let repositories: Vec<Uuid> = sqlx::query_scalar(
        "SELECT CASE WHEN from_node = $1 THEN to_node ELSE from_node END FROM edge
         WHERE type = 'build_deploy' AND (from_node = $1 OR to_node = $1)",
    )
    .bind(node)
    .fetch_all(&state.pool)
    .await?;
    let bounds = (
        merged_as(state, &query.from).await?,
        merged_as(state, &query.to).await?,
    );
    let (exact, rows) = if let (Some(after), Some(up_to)) = bounds {
        let rows = sqlx::query(
            "SELECT id, title, node_id, node_name, session_id, session_name, submitter_name, decided_by_name,
                    merged_at, merged_commit, files, added, removed
             FROM delivery WHERE state = 'merged' AND seq > $1 AND seq <= $2
               AND (cardinality($3::uuid[]) = 0 OR repository_node = ANY($3))
             ORDER BY seq",
        )
        .bind(after)
        .bind(up_to)
        .bind(&repositories)
        .fetch_all(&state.pool)
        .await?;
        (true, rows)
    } else {
        let rows = sqlx::query(
            "SELECT id, title, node_id, node_name, session_id, session_name, submitter_name, decided_by_name,
                    merged_at, merged_commit, files, added, removed
             FROM delivery WHERE state = 'merged' AND merged_at > $1 AND merged_at <= $2
               AND (cardinality($3::uuid[]) = 0 OR repository_node = ANY($3))
             ORDER BY seq",
        )
        .bind(from_at)
        .bind(to_at)
        .bind(&repositories)
        .fetch_all(&state.pool)
        .await?;
        (false, rows)
    };
    let mut deliveries = Vec::new();
    for row in &rows {
        if !me.allowed(&snapshot, row.get("node_id"), VIEW, meta.now) {
            continue;
        }
        let id: Uuid = row.get("id");
        let turns = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TURN_COLUMNS} FROM turn t WHERE t.delivery_id = $1 ORDER BY t.seq"
        )))
        .bind(id)
        .fetch_all(&state.pool)
        .await?;
        let turns: Vec<Value> = turns
            .iter()
            .filter(|turn| may(me, &snapshot, turn, TurnAction::See, meta.now))
            .map(|turn| turn_json(me, &snapshot, turn, meta.now))
            .collect();
        deliveries.push(json!({
            "id": id,
            "title": row.get::<String, _>("title"),
            "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
            "session": { "id": row.get::<Uuid, _>("session_id"), "name": row.get::<String, _>("session_name") },
            "by": row.get::<String, _>("submitter_name"),
            "approved_by": row.get::<Option<String>, _>("decided_by_name"),
            "merged_at": opt_rfc3339(row.get("merged_at")),
            "commit": row.get::<String, _>("merged_commit"),
            "files": row.get::<i32, _>("files"),
            "added": row.get::<i32, _>("added"),
            "removed": row.get::<i32, _>("removed"),
            "turns": turns,
        }));
    }
    Ok(json!({
        "from": query.from,
        "to": query.to,
        // Whether the two versions were found as merges, or the answer
        // goes by when each was first deployed.
        "by_commit": exact,
        "deliveries": deliveries,
    }))
}
