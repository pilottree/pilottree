//! Deliveries: a session's work, asked to be merged into the branch it
//! came from.
//!
//! The server has no copy of anyone's code. The machine the session is on
//! does the looking — merging the session's branch onto its target in a
//! clean copy and running the node's checks there — and, once a person
//! has approved, the merging. What the server keeps is what was asked,
//! what the machine found, and who decided.
//!
//! Who may submit, approve, send back or take back is the core's to say
//! (`check_delivery`); nothing here decides a permission.

use pilottree_core::authz::{AccountId, DeliveryAction, DeliveryFacts, NodeId, SessionFacts};
use pilottree_core::builtin::event;
use pilottree_proto::message::Down;
use pilottree_proto::session::valid_ref;
use pilottree_proto::turn::{Check, Deliver, Delivered, MAX_CHECKS, clip, one_line, valid_commit};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::Duration;
use uuid::Uuid;

use crate::authz::{Permit, Principal, Via};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{events, sessions, settings};

/// How deliveries on a node and below are checked, as a person wrote it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Definition {
    /// The branch deliveries go to. Empty: the one sessions start from.
    pub target: String,
    /// Run in a clean copy of what would be merged, by `sh -c`.
    pub checks: Vec<Check>,
    /// Whether every check must pass before a delivery can be approved.
    pub required: bool,
    /// Whether a person may approve a delivery of their own.
    pub own_approval: bool,
}

impl Definition {
    pub fn validate(&self) -> ApiResult<()> {
        let bad = |message: &str| {
            Err(ApiError::bad_request(
                "invalid_delivery_definition",
                message.to_owned(),
            ))
        };
        if !self.target.is_empty() && !valid_ref(&self.target) {
            return bad("that is not a branch's name");
        }
        if self.checks.len() > MAX_CHECKS {
            return bad("there are too many checks");
        }
        if !self.checks.iter().all(Check::is_valid) {
            return bad("a check is a name and a command; it may take three hours at most");
        }
        let mut names: Vec<&str> = self.checks.iter().map(|check| check.name.trim()).collect();
        names.sort_unstable();
        names.dedup();
        if names.len() != self.checks.len() {
            return bad("two checks have the same name");
        }
        Ok(())
    }
}

/// The definition in effect on a node: the nearest one at or above it,
/// and the node it is on. None: deliveries there are not checked, go to
/// the branch sessions start from, and are not approved by their own
/// submitter.
pub async fn definition_for(
    conn: &mut PgConnection,
    node: Uuid,
) -> ApiResult<Option<(Uuid, Definition)>> {
    let row = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT d.node_id, d.definition FROM up JOIN delivery_definition d ON d.node_id = up.id
         ORDER BY up.depth LIMIT 1",
    )
    .bind(node)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| {
        let definition: sqlx::types::Json<Definition> = row.get("definition");
        (row.get("node_id"), definition.0)
    }))
}

pub const COLUMNS: &str = "d.follows, d.id, d.seq, d.session_id, d.session_name, d.node_id, d.node_name, d.repository_node,
    d.agent_id, d.submitter_id, d.submitter_name, d.title, d.description, d.state, d.run, d.sent_at, d.checks,
    d.required, d.own_approval, d.target, d.head_commit, d.target_branch, d.target_commit, d.dirty, d.conflicts,
    d.results, d.file_list, d.files, d.added, d.removed, d.patch_truncated, d.error, d.merged_commit, d.decided_by,
    d.decided_by_name, d.decided_at, d.decision_note, d.created_at, d.updated_at, d.merged_at,
    d.content_expired_at, s.owner_id AS session_owner, s.watchable AS session_watchable, s.desired AS session_desired,
    (SELECT a.node_id FROM agent a WHERE a.id = s.agent_id) AS machine_node_id";

pub const FROM: &str = "FROM delivery d LEFT JOIN session s ON s.id = d.session_id";

pub async fn load(conn: &mut PgConnection, id: Uuid, lock: bool) -> ApiResult<PgRow> {
    let lock = if lock { " FOR UPDATE OF d" } else { "" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE d.id = $1{lock}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the delivery"))
}

/// What the core decides about a delivery from. None: its session is gone,
/// and with it the machine that could merge it.
#[must_use]
pub fn facts(row: &PgRow) -> Option<DeliveryFacts> {
    Some(DeliveryFacts {
        session: SessionFacts {
            owner: AccountId(row.get::<Option<Uuid>, _>("session_owner")?),
            node: NodeId(row.get("node_id")),
            machine: NodeId(row.get::<Option<Uuid>, _>("machine_node_id")?),
            watchable: row.get::<Option<bool>, _>("session_watchable")?,
        },
        submitter: AccountId(row.get("submitter_id")),
        own_approval: row.get("own_approval"),
    })
}

/// What reading a delivery is decided from: that needs nothing of the
/// machine, so a delivery whose session is gone can still be read.
#[must_use]
pub fn facts_for_reading(row: &PgRow) -> DeliveryFacts {
    let node: Uuid = row.get("node_id");
    let submitter: Uuid = row.get("submitter_id");
    DeliveryFacts {
        session: SessionFacts {
            owner: AccountId(
                row.get::<Option<Uuid>, _>("session_owner")
                    .unwrap_or(submitter),
            ),
            node: NodeId(node),
            machine: NodeId(node),
            watchable: true,
        },
        submitter: AccountId(submitter),
        own_approval: false,
    }
}

fn event_payload(row: &PgRow) -> Value {
    json!({
        "delivery": row.get::<Uuid, _>("id"),
        "title": row.get::<String, _>("title"),
        "session": row.get::<Uuid, _>("session_id"),
        "session_name": row.get::<String, _>("session_name"),
        "by": row.get::<String, _>("submitter_name"),
    })
}

/// Tells the session's machine to look at a delivery — or, once approved,
/// to merge it. A machine that is away is told when it is back.
pub async fn send(state: &AppState, id: Uuid) -> ApiResult<()> {
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    let delivery_state: String = row.get("state");
    let merge = match delivery_state.as_str() {
        "checking" => false,
        "merging" => true,
        _ => return Ok(()),
    };
    let Some(agent) = row.get::<Option<Uuid>, _>("agent_id") else {
        return Ok(());
    };
    if !state.agents.is_online(agent) {
        return Ok(());
    }
    let checks: sqlx::types::Json<Vec<Check>> = row.get("checks");
    let deliver = Deliver {
        delivery: id,
        run: u32::try_from(row.get::<i32, _>("run")).unwrap_or(1),
        session: row.get("session_id"),
        target: row.get("target"),
        title: row.get("title"),
        checks: checks.0,
        required: row.get("required"),
        merge,
        expect_head: row.get("head_commit"),
        approved_by: row
            .get::<Option<String>, _>("decided_by_name")
            .unwrap_or_default(),
    };
    sqlx::query("UPDATE delivery SET sent_at = $2 WHERE id = $1")
        .bind(id)
        .bind(state.now())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let message = Down::Deliver {
        deliver: Box::new(deliver),
    };
    if !state.agents.send(agent, message) {
        // Not taken: it is sent again at the next look.
        sqlx::query("UPDATE delivery SET sent_at = NULL WHERE id = $1")
            .bind(id)
            .execute(&state.pool)
            .await?;
    }
    Ok(())
}

/// Submits a session's work. The caller has been told by the core that
/// this person may.
pub async fn submit(
    state: &AppState,
    permit: &Permit,
    me: &Principal,
    session: &PgRow,
    title: &str,
    description: &str,
) -> ApiResult<Uuid> {
    let title = one_line(title);
    if title.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_title",
            "say in one line what is being delivered",
        ));
    }
    let now = state.now();
    let node: Uuid = session.get("node_id");
    let session_id: Uuid = session.get("id");
    let mut tx = state.pool.begin().await?;
    let repository = sessions::setup_for(&mut tx, node)
        .await?
        .filter(|(_, setup)| !setup.repository_url.is_empty())
        .map(|(from, _)| from)
        .ok_or_else(|| {
            ApiError::conflict(
                "no_repository",
                "this session has no repository: there is nothing to merge its work into",
            )
        })?;
    let definition = definition_for(&mut tx, node)
        .await?
        .map(|(_, definition)| definition)
        .unwrap_or_default();
    let id = Uuid::new_v4();
    let node_name: String = sqlx::query_scalar("SELECT name FROM node WHERE id = $1")
        .bind(node)
        .fetch_one(&mut *tx)
        .await?;
    // The session's delivery that was sent back last, if this answers one.
    let follows: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM delivery WHERE session_id = $1 AND state = 'rejected' AND seq =
             (SELECT max(seq) FROM delivery WHERE session_id = $1)",
    )
    .bind(session_id)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO delivery (id, session_id, session_name, node_id, node_name, repository_node, agent_id,
             submitter_id, submitter_name, title, description, state, checks, required, own_approval, target,
             created_at, updated_at, follows)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'checking', $12, $13, $14, $15, $16, $16, $17)",
    )
    .bind(id)
    .bind(session_id)
    .bind(session.get::<String, _>("name"))
    .bind(node)
    .bind(&node_name)
    .bind(repository)
    .bind(session.get::<Uuid, _>("agent_id"))
    .bind(me.account)
    .bind(&me.username)
    .bind(&title)
    .bind(clip(description.trim(), 8000))
    .bind(sqlx::types::Json(&definition.checks))
    .bind(definition.required)
    .bind(definition.own_approval)
    .bind(&definition.target)
    .bind(now)
    .bind(follows)
    .execute(&mut *tx)
    .await
    .map_err(|error| match crate::http::db_conflict(error) {
        conflict if conflict.code == "already_exists" => ApiError::conflict(
            "delivery_open",
            "a delivery of this session is open already; take it back first",
        ),
        other => other,
    })?;
    let payload = json!({
        "delivery": id, "title": title, "session": session_id,
        "session_name": session.get::<String, _>("name"), "by": me.username,
        "checks": definition.checks.len(),
    });
    events::append(
        &mut tx,
        permit,
        event::DELIVERY_SUBMITTED,
        Some(node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    send(state, id).await?;
    Ok(id)
}

/// What was remarked on a delivery and not taken back, oldest first.
pub async fn comments(conn: &mut PgConnection, delivery: Uuid) -> ApiResult<Vec<PgRow>> {
    Ok(sqlx::query(
        "SELECT id, author_id, author_name, path, line, body, created_at FROM delivery_comment
         WHERE delivery_id = $1 AND removed_at IS NULL ORDER BY seq LIMIT 500",
    )
    .bind(delivery)
    .fetch_all(conn)
    .await?)
}

/// What a session's AI is told so that it does what a review asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    /// The delivery was sent back: change the work as the reviewer said.
    Changes,
    /// The branch it is to be merged into has moved, or the two do not
    /// merge: bring the session's branch up to date.
    Update,
}

/// The instruction for a delivery, in full, as it would be typed into the
/// session's runtime. What reviewers wrote is in it word for word, each
/// remark marked as someone's — it is what a person said about the work,
/// and the session's owner reads it before it is sent.
#[must_use]
pub fn instruction(row: &PgRow, comments: &[PgRow], kind: Instruction) -> String {
    let title: String = row.get("title");
    match kind {
        Instruction::Changes => {
            let by = row
                .get::<Option<String>, _>("decided_by_name")
                .unwrap_or_else(|| "A reviewer".to_owned());
            let mut text = format!(
                "The delivery \"{title}\" was sent back by {by}. Change the work as asked below, keep what was not remarked on as it is, then say what you changed."
            );
            let note: String = row.get("decision_note");
            if !note.trim().is_empty() {
                text.push_str(&format!(" {by} wrote: \"{}\".", note.trim()));
            }
            for (n, comment) in comments.iter().enumerate() {
                let path: String = comment.get("path");
                let at = match (path.as_str(), comment.get::<Option<i32>, _>("line")) {
                    ("", _) => "on the whole of it".to_owned(),
                    (path, Some(line)) => format!("on {path}, line {line}"),
                    (path, None) => format!("on {path}"),
                };
                text.push_str(&format!(
                    " Remark {} ({at}, from {}): \"{}\".",
                    n + 1,
                    comment.get::<String, _>("author_name"),
                    comment.get::<String, _>("body").trim()
                ));
            }
            text
        }
        Instruction::Update => {
            let target: String = row.get("target_branch");
            let target = if target.is_empty() {
                row.get::<String, _>("target")
            } else {
                target
            };
            let conflicts: Vec<String> = row.get("conflicts");
            let mut text = format!(
                "The branch this work is to be merged into ({target}) has changed since the work began. Fetch it and merge it into this session's branch"
            );
            if conflicts.is_empty() {
                text.push('.');
            } else {
                text.push_str(&format!(
                    ", resolving what does not merge by itself: {}.",
                    conflicts.join(", ")
                ));
            }
            let checks = row.get::<sqlx::types::Json<Value>, _>("checks").0;
            let commands: Vec<&str> = checks
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|check| check["command"].as_str())
                .collect();
            if !commands.is_empty() {
                text.push_str(&format!(
                    " Then run what the delivery \"{title}\" is checked with and put right what fails: {}.",
                    commands.join(" ; ")
                ));
            }
            text.push_str(" Say what you did, so that the work can be submitted again.");
            text
        }
    }
}

/// Ends a delivery that is with its machine, for a reason.
async fn fail(
    tx: &mut PgConnection,
    row: &PgRow,
    reason: &str,
    permit: &Permit,
    now: time::OffsetDateTime,
) -> ApiResult<()> {
    sqlx::query("UPDATE delivery SET state = 'failed', error = $2, updated_at = $3 WHERE id = $1")
        .bind(row.get::<Uuid, _>("id"))
        .bind(clip(reason, 2000))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let mut payload = event_payload(row);
    payload["reason"] = json!(clip(reason, 500));
    events::append(
        tx,
        permit,
        event::DELIVERY_FAILED,
        Some(row.get("node_id")),
        payload,
        now,
    )
    .await?;
    Ok(())
}

/// The machine says what it found, or what came of merging. Only the
/// machine the delivery was sent to is listened to, and only about the
/// run it was last sent.
pub async fn delivered(state: &AppState, agent: Uuid, mut report: Delivered) -> ApiResult<()> {
    report.bound();
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM}
         WHERE d.id = $1 AND d.agent_id = $2 AND d.run = $3 AND d.state IN ('checking', 'merging')
         FOR UPDATE OF d"
    )))
    .bind(report.delivery)
    .bind(agent)
    .bind(i32::try_from(report.run).unwrap_or(-1))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(());
    };
    let merging = row.get::<String, _>("state") == "merging";
    let permit = Permit::agent(agent, None);
    let passed = report.checks.iter().filter(|check| check.ok).count();
    let failed = report.checks.len() - passed;
    let (added, removed) = report
        .files
        .iter()
        .fold((0i64, 0i64), |(added, removed), file| {
            (
                added + i64::from(file.added),
                removed + i64::from(file.removed),
            )
        });
    sqlx::query(
        "UPDATE delivery SET head_commit = $2, target_branch = $3, target_commit = $4, dirty = $5, conflicts = $6,
             results = $7, file_list = $8, files = $9, added = $10, removed = $11, patch = $12,
             patch_truncated = $13, updated_at = $14
         WHERE id = $1",
    )
    .bind(report.delivery)
    // A look that got nowhere says nothing of the branch: what was
    // approved stays what was approved.
    .bind(if report.head.is_empty() {
        row.get::<String, _>("head_commit")
    } else {
        report.head.clone()
    })
    .bind(&report.target)
    .bind(&report.target_head)
    .bind(report.dirty)
    .bind(&report.conflicts)
    .bind(sqlx::types::Json(&report.checks))
    .bind(sqlx::types::Json(&report.files))
    .bind(i32::try_from(report.files.len()).unwrap_or(i32::MAX))
    .bind(i32::try_from(added).unwrap_or(i32::MAX))
    .bind(i32::try_from(removed).unwrap_or(i32::MAX))
    .bind(&report.patch)
    .bind(report.patch_truncated)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let must_pass: bool = row.get("required");
    let problem = if !report.error.is_empty() {
        Some(report.error.clone())
    } else if !report.conflicts.is_empty() {
        Some(format!(
            "the session's branch and `{}` changed the same lines; bring the branch up to date in the session and submit it again",
            report.target
        ))
    } else if report.stale {
        Some("the session's branch changed after it was approved; submit it again".to_owned())
    } else if must_pass && failed > 0 {
        Some("a check that must pass did not".to_owned())
    } else if merging && !valid_commit(&report.merged) {
        Some("the machine did not say that it merged".to_owned())
    } else {
        None
    };
    if let Some(problem) = problem {
        fail(&mut tx, &row, &problem, &permit, now).await?;
    } else if merging {
        sqlx::query(
            "UPDATE delivery SET state = 'merged', merged_commit = $2, merged_at = $3, error = '' WHERE id = $1",
        )
        .bind(report.delivery)
        .bind(&report.merged)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        // What of the session was recorded before someone approved is
        // what was approved.
        sqlx::query(
            "UPDATE turn SET delivery_id = $1
             WHERE session_id = $2 AND delivery_id IS NULL AND received_at <= $3",
        )
        .bind(report.delivery)
        .bind(row.get::<Uuid, _>("session_id"))
        .bind(
            row.get::<Option<time::OffsetDateTime>, _>("decided_at")
                .unwrap_or(now),
        )
        .execute(&mut *tx)
        .await?;
        let mut payload = event_payload(&row);
        payload["commit"] = json!(report.merged);
        payload["into"] = json!(report.target);
        payload["approved_by"] = json!(row.get::<Option<String>, _>("decided_by_name"));
        events::append(
            &mut tx,
            &permit,
            event::DELIVERY_MERGED,
            Some(row.get("node_id")),
            payload,
            now,
        )
        .await?;
    } else {
        sqlx::query("UPDATE delivery SET state = 'waiting', error = '' WHERE id = $1")
            .bind(report.delivery)
            .execute(&mut *tx)
            .await?;
        let mut payload = event_payload(&row);
        payload["passed"] = json!(passed);
        payload["failed"] = json!(failed);
        events::append(
            &mut tx,
            &permit,
            event::DELIVERY_CHECKED,
            Some(row.get("node_id")),
            payload,
            now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Approves a delivery, sends it back, or takes it back. Who may is the
/// core's to say; never with an API token.
pub async fn decide(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    action: DeliveryAction,
    note: &str,
) -> ApiResult<()> {
    let now = state.now();
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    let delivery_state: String = row.get("state");
    let open = match action {
        DeliveryAction::Approve | DeliveryAction::Reject => delivery_state == "waiting",
        DeliveryAction::Withdraw => matches!(delivery_state.as_str(), "checking" | "waiting"),
        DeliveryAction::Submit | DeliveryAction::Read => false,
    };
    if !open {
        return Err(ApiError::conflict(
            "not_open",
            "this delivery is not waiting for that any more",
        ));
    }
    let permit = match facts(&row) {
        Some(facts) => {
            me.permit_checked(snapshot.check_delivery(me.actor(), &facts, action, now))?
        }
        // Its session is gone. Nothing can merge it; whoever sent it may
        // still take it back.
        None if action == DeliveryAction::Withdraw
            && row.get::<Uuid, _>("submitter_id") == me.account =>
        {
            me.permit_checked(Ok(()))?
        }
        None => {
            return Err(ApiError::conflict(
                "session_gone",
                "the session this delivery is of is no longer there",
            ));
        }
    };
    let note = clip(note.trim(), 2000);
    let (next, kind) = match action {
        DeliveryAction::Approve => ("merging", event::DELIVERY_APPROVED),
        DeliveryAction::Reject => ("rejected", event::DELIVERY_REJECTED),
        _ => ("withdrawn", event::DELIVERY_WITHDRAWN),
    };
    sqlx::query(
        "UPDATE delivery SET state = $2, decided_by = $3, decided_by_name = $4, decided_at = $5, decision_note = $6,
             run = run + $7, sent_at = NULL, updated_at = $5
         WHERE id = $1",
    )
    .bind(id)
    .bind(next)
    .bind(me.account)
    .bind(&me.username)
    .bind(now)
    .bind(note)
    .bind(i32::from(action == DeliveryAction::Approve))
    .execute(&mut *tx)
    .await?;
    let mut payload = event_payload(&row);
    payload["decided_by"] = json!(me.username);
    if !note.is_empty() {
        payload["note"] = json!(note);
    }
    payload["commit"] = json!(row.get::<String, _>("head_commit"));
    events::append(
        &mut tx,
        &permit,
        kind,
        Some(row.get("node_id")),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    if action == DeliveryAction::Approve {
        send(state, id).await?;
    }
    Ok(())
}

/// Sends what waits for a machine that is back, and gives up on machines
/// that never answered.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let waiting: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM delivery WHERE state IN ('checking', 'merging') AND sent_at IS NULL ORDER BY seq",
    )
    .fetch_all(&state.pool)
    .await?;
    for id in waiting {
        send(state, id).await?;
    }
    let mut conn = state.pool.acquire().await?;
    let wait = settings::load(&mut conn).await?.delivery_wait_minutes;
    drop(conn);
    let overdue: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM delivery WHERE state IN ('checking', 'merging') AND sent_at < $1",
    )
    .bind(now - Duration::minutes(wait))
    .fetch_all(&state.pool)
    .await?;
    for id in overdue {
        let mut tx = state.pool.begin().await?;
        let row = load(&mut tx, id, true).await?;
        if matches!(
            row.get::<String, _>("state").as_str(),
            "checking" | "merging"
        ) {
            let permit = Permit::system(Via::System);
            fail(
                &mut tx,
                &row,
                "the session's machine did not answer in time",
                &permit,
                now,
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

/// A machine is back. What it was asked and has not answered may have
/// been lost with its agent: it is asked again, as a new run, so that an
/// answer to the old one is not mistaken for the answer to this.
pub async fn machine_back(state: &AppState, agent: Uuid) -> ApiResult<()> {
    let asked: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE delivery SET run = run + 1, sent_at = NULL
         WHERE agent_id = $1 AND state IN ('checking', 'merging') AND sent_at IS NOT NULL RETURNING id",
    )
    .bind(agent)
    .fetch_all(&state.pool)
    .await?;
    for id in asked {
        send(state, id).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &str, command: &str) -> Check {
        Check {
            name: name.to_owned(),
            command: command.to_owned(),
            timeout_seconds: 0,
        }
    }

    #[test]
    fn a_definition_is_checked_before_it_is_kept() {
        let good = Definition {
            target: "main".to_owned(),
            checks: vec![check("tests", "make test"), check("lint", "make lint")],
            required: true,
            own_approval: false,
        };
        assert!(good.validate().is_ok());
        assert!(Definition::default().validate().is_ok());
        let bad = |change: &dyn Fn(&mut Definition)| {
            let mut definition = good.clone();
            change(&mut definition);
            definition.validate().is_err()
        };
        assert!(bad(&|d| d.target = "--force".to_owned()));
        assert!(bad(&|d| d.checks.push(check("tests", "make test2"))));
        assert!(bad(&|d| d.checks.push(check("", "true"))));
        assert!(bad(&|d| d.checks.push(check("empty", " "))));
        assert!(bad(&|d| {
            d.checks = (0..=MAX_CHECKS)
                .map(|n| check(&format!("c{n}"), "true"))
                .collect();
        }));
        // What is not in it is refused rather than ignored.
        assert!(serde_json::from_str::<Definition>(r#"{"reqired":true}"#).is_err());
    }
}
