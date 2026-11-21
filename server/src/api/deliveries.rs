//! Deliveries: submitting a session's work, looking at what the machine
//! found, approving it or sending it back; and how deliveries on a node
//! are checked.
//!
//! Who may do what is the core's to say (`check_delivery`,
//! `check_delivery_setup_change`); nothing here decides a permission.

use axum::extract::State;
use pilottree_core::authz::{DeliveryAction, NodeId, SessionAction, Snapshot, VIEW};
use pilottree_core::builtin::{cap, event};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::deliveries::{self, Definition, Instruction};
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta, Params};
use crate::state::AppState;

/// Whether the caller may know of a delivery: they sent it, or see the
/// node it is on.
fn visible(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> bool {
    row.get::<Uuid, _>("submitter_id") == me.account
        || me.allowed(snapshot, row.get("node_id"), VIEW, now)
}

fn delivery_json(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> Value {
    let state: String = row.get("state");
    let may = |action| {
        me.token.is_none()
            && deliveries::facts(row).is_some_and(|facts| {
                snapshot
                    .check_delivery(me.actor(), &facts, action, now)
                    .is_ok()
            })
    };
    let mine = row.get::<Uuid, _>("submitter_id") == me.account;
    let results: sqlx::types::Json<Value> = row.get("results");
    let passed = results.0.as_array().map_or(0, |checks| {
        checks.iter().filter(|check| check["ok"] == true).count()
    });
    let failed = results.0.as_array().map_or(0, Vec::len) - passed;
    json!({
        "id": row.get::<Uuid, _>("id"),
        "title": row.get::<String, _>("title"),
        "description": row.get::<String, _>("description"),
        "state": state,
        "session": { "id": row.get::<Uuid, _>("session_id"), "name": row.get::<String, _>("session_name") },
        "session_gone": row.get::<Option<Uuid>, _>("session_owner").is_none(),
        "node": { "id": row.get::<Uuid, _>("node_id"), "name": row.get::<String, _>("node_name") },
        "by": row.get::<String, _>("submitter_name"),
        "mine": mine,
        "target": row.get::<String, _>("target_branch"),
        "head_commit": row.get::<String, _>("head_commit"),
        "target_commit": row.get::<String, _>("target_commit"),
        "merged_commit": row.get::<String, _>("merged_commit"),
        "dirty": row.get::<bool, _>("dirty"),
        "conflicts": row.get::<Vec<String>, _>("conflicts"),
        "required": row.get::<bool, _>("required"),
        "own_approval": row.get::<bool, _>("own_approval"),
        "checks_defined": row.get::<sqlx::types::Json<Value>, _>("checks").0.as_array().map_or(0, Vec::len),
        "checks_passed": passed,
        "checks_failed": failed,
        "files": row.get::<i32, _>("files"),
        "added": row.get::<i32, _>("added"),
        "removed": row.get::<i32, _>("removed"),
        "error": row.get::<String, _>("error"),
        "decided_by": row.get::<Option<String>, _>("decided_by_name"),
        "decided_at": opt_rfc3339(row.get("decided_at")),
        "note": row.get::<String, _>("decision_note"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "updated_at": opt_rfc3339(Some(row.get("updated_at"))),
        "merged_at": opt_rfc3339(row.get("merged_at")),
        "can": {
            "approve": state == "waiting" && may(DeliveryAction::Approve),
            "reject": state == "waiting" && may(DeliveryAction::Reject),
            "withdraw": matches!(state.as_str(), "checking" | "waiting")
                && (may(DeliveryAction::Withdraw)
                    || (mine && me.token.is_none() && deliveries::facts(row).is_none())),
        },
    })
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    /// Deliveries on this node and below.
    node: Option<Uuid>,
    session: Option<Uuid>,
    /// `open`: with a machine or waiting for a person. `mine`: sent by
    /// the caller. `for_me`: waiting for the caller's decision.
    show: Option<String>,
    limit: Option<i64>,
}

pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Params(query): Params<ListQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let show = query.show.as_deref().unwrap_or_default();
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {} {} WHERE ($1::uuid IS NULL OR d.session_id = $1)
           AND (NOT $2 OR d.state IN ('checking', 'waiting', 'merging'))
           AND (NOT $3 OR d.submitter_id = $4)
           AND (NOT $5 OR d.state = 'waiting')
         ORDER BY d.seq DESC LIMIT $6",
        deliveries::COLUMNS,
        deliveries::FROM
    )))
    .bind(query.session)
    .bind(show == "open")
    .bind(show == "mine")
    .bind(me.account)
    .bind(show == "for_me")
    .bind(query.limit.unwrap_or(200).clamp(1, 1000))
    .fetch_all(&state.pool)
    .await?;
    let found: Vec<Value> = rows
        .iter()
        .filter(|row| visible(&me, &snapshot, row, meta.now))
        .filter(|row| {
            query.node.is_none_or(|node| {
                snapshot.is_at_or_below(NodeId(row.get("node_id")), NodeId(node))
            })
        })
        .map(|row| delivery_json(&me, &snapshot, row, meta.now))
        .filter(|delivery| show != "for_me" || delivery["can"]["approve"] == true)
        .collect();
    Ok(axum::Json(json!({ "deliveries": found })))
}

/// One delivery: what is asked, the story of the turns in it, what the
/// checks said, and the change it would make.
pub async fn get(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = deliveries::load(&mut conn, id, false).await?;
    drop(conn);
    if !visible(&me, &snapshot, &row, meta.now) {
        return Err(ApiError::not_found("the delivery"));
    }
    let mut delivery = delivery_json(&me, &snapshot, &row, meta.now);
    // What the checks printed and the change itself are what the session
    // did: for whoever may read its conversations — and for whoever is
    // to decide, who cannot decide without them.
    let node: Uuid = row.get("node_id");
    let reads = me.token_covers(&snapshot, node, cap::TRANSCRIPT_READ)
        && snapshot
            .check_delivery(
                me.actor(),
                &deliveries::facts_for_reading(&row),
                DeliveryAction::Read,
                meta.now,
            )
            .is_ok();
    delivery["can_read"] = json!(reads);
    let checks: sqlx::types::Json<Value> = row.get("checks");
    let mut results = row.get::<sqlx::types::Json<Value>, _>("results").0;
    if !reads && let Some(results) = results.as_array_mut() {
        for result in results {
            result["output"] = json!("");
        }
    }
    delivery["checks"] = checks.0;
    delivery["results"] = results;
    delivery["file_list"] = row.get::<sqlx::types::Json<Value>, _>("file_list").0;
    delivery["patch_truncated"] = json!(row.get::<bool, _>("patch_truncated"));
    delivery["content_expired_at"] = json!(opt_rfc3339(row.get("content_expired_at")));
    if reads {
        let patch: String = sqlx::query_scalar("SELECT patch FROM delivery WHERE id = $1")
            .bind(id)
            .fetch_one(&state.pool)
            .await?;
        delivery["patch"] = json!(patch);
    }
    // The story: the session's turns that this delivery takes, or took,
    // to the main branch.
    let merged = row.get::<String, _>("state") == "merged";
    let turns = sqlx::query(
        "SELECT id, number, title, category, outcome, files, added, removed, risk, verified, ended_at,
                reverted_at IS NOT NULL AS reverted
         FROM turn
         WHERE session_id = $1 AND (delivery_id = $2 OR (NOT $3 AND delivery_id IS NULL))
         ORDER BY seq LIMIT 1000",
    )
    .bind(row.get::<Uuid, _>("session_id"))
    .bind(id)
    .bind(merged)
    .fetch_all(&state.pool)
    .await?;
    delivery["turns"] = turns
        .iter()
        .map(|turn| {
            json!({
                "id": turn.get::<Uuid, _>("id"),
                "number": turn.get::<i32, _>("number"),
                "title": turn.get::<String, _>("title"),
                "category": turn.get::<String, _>("category"),
                "outcome": turn.get::<String, _>("outcome"),
                "reverted": turn.get::<bool, _>("reverted"),
                "files": turn.get::<i32, _>("files"),
                "added": turn.get::<i32, _>("added"),
                "removed": turn.get::<i32, _>("removed"),
                "risk": turn.get::<Vec<String>, _>("risk"),
                "verified": turn.get::<String, _>("verified"),
                "ended_at": opt_rfc3339(Some(turn.get("ended_at"))),
            })
        })
        .collect();
    let items = sqlx::query(
        "SELECT w.id, w.title FROM work_item_link l JOIN work_item w ON w.id = l.work_item_id
         WHERE (l.kind = 'delivery' AND l.ref_id = $1) OR (l.kind = 'session' AND l.ref_id = $2)
         ORDER BY w.title LIMIT 20",
    )
    .bind(id)
    .bind(row.get::<Uuid, _>("session_id"))
    .fetch_all(&state.pool)
    .await?;
    delivery["work_items"] = items
        .iter()
        .map(|item| json!({ "id": item.get::<Uuid, _>("id"), "title": item.get::<String, _>("title") }))
        .collect();
    // What was remarked on it: part of what the session's work came to,
    // so for the same readers.
    let mut conn = state.pool.acquire().await?;
    let open = !matches!(
        row.get::<String, _>("state").as_str(),
        "merged" | "withdrawn"
    );
    if reads {
        delivery["comments"] =
            comments_json(&me, &deliveries::comments(&mut conn, id).await?, open);
        // The delivery this one answers, and what was said of that one.
        if let Some(earlier) = row.get::<Option<Uuid>, _>("follows") {
            let before = deliveries::load(&mut conn, earlier, false).await?;
            delivery["follows"] = json!({
                "id": earlier,
                "title": before.get::<String, _>("title"),
                "decided_by": before.get::<Option<String>, _>("decided_by_name"),
                "note": before.get::<String, _>("decision_note"),
                "comments": comments_json(&me, &deliveries::comments(&mut conn, earlier).await?, false),
            });
        }
    }
    let owner = owns_session(&me, &snapshot, &row, meta.now);
    let state_text: String = row.get("state");
    delivery["can"]["comment"] = json!(reads && open && me.token.is_none());
    // Only the session's own person has anything typed into it.
    delivery["can"]["hand_back"] = json!(owner && state_text == "rejected");
    delivery["can"]["update_branch"] =
        json!(owner && matches!(state_text.as_str(), "waiting" | "failed" | "rejected"));
    Ok(axum::Json(delivery))
}

fn comments_json(me: &Principal, comments: &[PgRow], open: bool) -> Value {
    comments
        .iter()
        .map(|comment| {
            let mine = comment.get::<Option<Uuid>, _>("author_id") == Some(me.account);
            json!({
                "id": comment.get::<Uuid, _>("id"),
                "by": comment.get::<String, _>("author_name"),
                "path": comment.get::<String, _>("path"),
                "line": comment.get::<Option<i32>, _>("line"),
                "body": comment.get::<String, _>("body"),
                "created_at": opt_rfc3339(Some(comment.get("created_at"))),
                "can_remove": mine && open && me.token.is_none(),
            })
        })
        .collect()
}

/// Whether the caller is the person whose session the delivery is of,
/// and may still type into it: the core's rule for a session's terminal.
fn owns_session(me: &Principal, snapshot: &Snapshot, row: &PgRow, now: OffsetDateTime) -> bool {
    me.token.is_none()
        && deliveries::facts(row).is_some_and(|facts| {
            snapshot
                .check_session(me.actor(), &facts.session, SessionAction::Attach, now)
                .is_ok()
        })
}

/// The delivery, for someone who may read what the session's work came to.
async fn readable(
    state: &AppState,
    me: &Principal,
    snapshot: &Snapshot,
    id: Uuid,
    now: OffsetDateTime,
) -> ApiResult<PgRow> {
    let mut conn = state.pool.acquire().await?;
    let row = deliveries::load(&mut conn, id, false).await?;
    if !visible(me, snapshot, &row, now) {
        return Err(ApiError::not_found("the delivery"));
    }
    let node: Uuid = row.get("node_id");
    let reads = me.token_covers(snapshot, node, cap::TRANSCRIPT_READ)
        && snapshot
            .check_delivery(
                me.actor(),
                &deliveries::facts_for_reading(&row),
                DeliveryAction::Read,
                now,
            )
            .is_ok();
    if !reads {
        return Err(ApiError::forbidden(
            "forbidden",
            "what a delivery holds is for those who may read the session's work",
        ));
    }
    Ok(row)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentBody {
    /// The file the remark is about, as the change names it; empty for
    /// the whole delivery.
    #[serde(default)]
    path: String,
    line: Option<i32>,
    body: String,
}

/// Remarks on a delivery: on the whole of it, or on a line of a file.
pub async fn comment(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<CommentBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let row = readable(&state, &me, &snapshot, id, meta.now).await?;
    if me.token.is_some() {
        return Err(ApiError::forbidden(
            "not_with_a_token",
            "this cannot be done with an API token",
        ));
    }
    if matches!(
        row.get::<String, _>("state").as_str(),
        "merged" | "withdrawn"
    ) {
        return Err(ApiError::conflict(
            "not_open",
            "this delivery is over: there is nothing left to remark on",
        ));
    }
    let text = body.body.trim();
    let path = body.path.trim();
    let line = body.line.filter(|_| !path.is_empty());
    if text.is_empty()
        || text.len() > 4000
        || path.len() > 500
        || path.chars().any(char::is_control)
        || line.is_some_and(|line| !(1..=10_000_000).contains(&line))
    {
        return Err(ApiError::bad_request(
            "invalid_comment",
            "a remark says something, in at most 4000 characters, about the whole or about a line of a file",
        ));
    }
    let comment = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO delivery_comment (id, delivery_id, author_id, author_name, path, line, body, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(comment)
    .bind(id)
    .bind(me.account)
    .bind(&me.username)
    .bind(path)
    .bind(line)
    .bind(text)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    // That someone remarked, and where; what they wrote is with the delivery.
    let seq = events::append(
        &mut tx,
        &me.permit_asking(),
        event::DELIVERY_COMMENTED,
        Some(row.get("node_id")),
        json!({ "delivery": id, "title": row.get::<String, _>("title"), "comment": comment, "path": path,
                "line": line, "by": me.username }),
        meta.now,
    )
    .await?;
    let mut tell: Vec<Uuid> = [
        Some(row.get::<Uuid, _>("submitter_id")),
        row.get("session_owner"),
    ]
    .into_iter()
    .flatten()
    .filter(|account| *account != me.account)
    .collect();
    tell.dedup();
    events::notify(&mut tx, &tell, seq).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "id": comment })))
}

/// Takes back a remark of one's own, while the delivery is not over.
pub async fn remove_comment(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let gone = sqlx::query(
        "UPDATE delivery_comment c SET removed_at = $3 FROM delivery d
         WHERE c.id = $1 AND c.author_id = $2 AND c.removed_at IS NULL AND d.id = c.delivery_id
           AND d.state NOT IN ('merged', 'withdrawn')",
    )
    .bind(id)
    .bind(me.account)
    .bind(meta.now)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if gone == 0 || me.token.is_some() {
        return Err(ApiError::not_found(
            "a remark of yours that can be taken back",
        ));
    }
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandBody {
    /// `changes`: what the reviewer asked for. `update`: bring the branch
    /// up to date with what it is to be merged into.
    kind: String,
}

fn kind_of(kind: &str) -> ApiResult<Instruction> {
    match kind {
        "changes" => Ok(Instruction::Changes),
        "update" => Ok(Instruction::Update),
        _ => Err(ApiError::bad_request(
            "invalid_kind",
            "kind is changes or update",
        )),
    }
}

/// The delivery and the instruction for it, for the session's own person
/// and nobody else.
async fn instruction_for(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    kind: &str,
    now: OffsetDateTime,
) -> ApiResult<(PgRow, String)> {
    let kind = kind_of(kind)?;
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = deliveries::load(&mut conn, id, false).await?;
    if !visible(me, &snapshot, &row, now) {
        return Err(ApiError::not_found("the delivery"));
    }
    if !owns_session(me, &snapshot, &row, now) {
        return Err(ApiError::forbidden(
            "not_session_owner",
            "only the person whose session it is has anything typed into it",
        ));
    }
    let state_text: String = row.get("state");
    let fits = match kind {
        Instruction::Changes => state_text == "rejected",
        Instruction::Update => matches!(state_text.as_str(), "waiting" | "failed" | "rejected"),
    };
    if !fits {
        return Err(ApiError::conflict(
            "not_open",
            "this delivery is not waiting for that",
        ));
    }
    let comments = deliveries::comments(&mut conn, id).await?;
    let text = deliveries::instruction(&row, &comments, kind);
    Ok((row, text))
}

#[derive(Deserialize)]
pub struct InstructionQuery {
    kind: String,
}

/// What would be typed into the session's runtime, word for word: read
/// by its person before it is sent.
pub async fn instruction(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Params(query): Params<InstructionQuery>,
) -> ApiResult<axum::Json<Value>> {
    let (_, text) = instruction_for(&state, &me, id, &query.kind, meta.now).await?;
    Ok(axum::Json(json!({ "text": text })))
}

/// Has the session's AI told what the review asked for: the instruction
/// is typed into the session's runtime, by the word of the session's own
/// person. What a reviewer wrote reaches someone else's AI no other way.
pub async fn hand(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<HandBody>,
) -> ApiResult<axum::Json<Value>> {
    let (row, text) = instruction_for(&state, &me, id, &body.kind, meta.now).await?;
    let session: Uuid = row.get("session_id");
    crate::sessions::tell(&state, session, &text).await?;
    let mut tx = state.pool.begin().await?;
    events::append(
        &mut tx,
        &me.permit_asking(),
        event::SESSION_TOLD,
        Some(row.get("node_id")),
        json!({ "session": session, "session_name": row.get::<String, _>("session_name"), "delivery": id,
                "about": body.kind, "characters": text.chars().count(), "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true, "text": text })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitBody {
    title: String,
    #[serde(default)]
    description: String,
}

/// Submits a session's work for merging: its owner, while the session is
/// theirs to use.
pub async fn submit(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(session): Id,
    Body(body): Body<SubmitBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let row = super::sessions::load(&mut conn, session, false).await?;
    drop(conn);
    if !super::sessions::visible(&snapshot, &me, &row, meta.now) {
        return Err(ApiError::not_found("the session"));
    }
    if row.get::<String, _>("desired") == "archived" {
        return Err(ApiError::conflict(
            "session_archived",
            "the session is archived: its working directory is not there to merge from",
        ));
    }
    let facts = pilottree_core::authz::DeliveryFacts {
        session: super::sessions::facts(&row),
        submitter: pilottree_core::authz::AccountId(me.account),
        own_approval: false,
    };
    let checked = snapshot.check_delivery(me.actor(), &facts, DeliveryAction::Submit, meta.now);
    let permit = me.permit_checked(checked)?;
    let id = deliveries::submit(&state, &permit, &me, &row, &body.title, &body.description).await?;
    Ok(axum::Json(json!({ "id": id })))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DecideBody {
    note: String,
}

pub async fn approve(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<DecideBody>,
) -> ApiResult<axum::Json<Value>> {
    deliveries::decide(&state, &me, id, DeliveryAction::Approve, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn reject(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<DecideBody>,
) -> ApiResult<axum::Json<Value>> {
    deliveries::decide(&state, &me, id, DeliveryAction::Reject, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

pub async fn withdraw(
    State(state): State<AppState>,
    Me(me): Me,
    Id(id): Id,
    Body(body): Body<DecideBody>,
) -> ApiResult<axum::Json<Value>> {
    deliveries::decide(&state, &me, id, DeliveryAction::Withdraw, &body.note).await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// How deliveries on a node are checked: its own definition, and the one
/// in effect.
pub async fn get_definition(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let own: Option<sqlx::types::Json<Definition>> =
        sqlx::query_scalar("SELECT definition FROM delivery_definition WHERE node_id = $1")
            .bind(node)
            .fetch_optional(&mut *conn)
            .await?;
    let effective = deliveries::definition_for(&mut conn, node).await?;
    let can_manage = me.token.is_none()
        && snapshot
            .check_delivery_setup_change(me.actor(), NodeId(node), meta.now)
            .is_ok();
    Ok(axum::Json(json!({
        "own": own.map(|definition| definition.0),
        "effective": effective.map(|(from, definition)| json!({ "node_id": from, "definition": definition })),
        "can_manage": can_manage,
    })))
}

pub async fn put_definition(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Body(definition): Body<Definition>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let checked = snapshot.check_delivery_setup_change(me.actor(), NodeId(node), meta.now);
    let permit = me.permit_checked(checked)?;
    definition.validate()?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO delivery_definition (node_id, definition, updated_at, updated_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (node_id) DO UPDATE SET definition = EXCLUDED.definition,
             updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by",
    )
    .bind(node)
    .bind(sqlx::types::Json(&definition))
    .bind(meta.now)
    .bind(me.account)
    .execute(&mut *tx)
    .await?;
    // The commands are configuration, and belong in the record.
    events::append(
        &mut tx,
        &permit,
        event::DELIVERY_DEFINITION_SAVED,
        Some(node),
        json!({ "definition": definition }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "definition": definition })))
}

pub async fn delete_definition(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let checked = snapshot.check_delivery_setup_change(me.actor(), NodeId(node), meta.now);
    let permit = me.permit_checked(checked)?;
    let mut tx = state.pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM delivery_definition WHERE node_id = $1")
        .bind(node)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::not_found("a definition on this node"));
    }
    events::append(
        &mut tx,
        &permit,
        event::DELIVERY_DEFINITION_DELETED,
        Some(node),
        json!({}),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "deleted": true })))
}
