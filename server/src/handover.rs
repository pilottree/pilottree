//! A session's work handed to someone else.
//!
//! The session does not move, and no permission does: the machine sends
//! the session's branch to where the code comes from, a summary says
//! where the work stands, and whoever takes it starts a session of their
//! own from that branch — on any machine they may use, as themselves.
//! The same work items go with it.
//!
//! The summary is put together from what was recorded — turns' titles,
//! the files they changed, what was verified, what waits — and not by an
//! AI: it says no more than the timeline shows whoever may see the node.
//! What was said in the conversation is not in it.

use pilottree_core::authz::{AccountId, HandoverAction, HandoverFacts, NodeId, SessionFacts};
use pilottree_core::builtin::event;
use pilottree_core::timeline::suspected_secrets;
use pilottree_proto::message::Down;
use pilottree_proto::turn::{clip, valid_commit};
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::{Permit, Principal};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{events, sessions};

/// How long a machine has to send a branch before it is given up on.
const WAIT: Duration = Duration::minutes(30);

pub const COLUMNS: &str = "h.id, h.session_id, h.session_name, h.node_id, h.node_name, h.agent_id, h.from_id,
    h.from_name, h.to_id, h.to_name, h.note, h.summary, h.branch, h.base, h.head_commit, h.state, h.error,
    h.sent_at, h.taken_by, h.taken_by_name, h.taken_session, h.created_at, h.updated_at";

/// What the core decides about a handover from. Reading and taking need
/// nothing of the machine, so one whose session is gone is still read.
#[must_use]
pub fn facts(row: &PgRow) -> HandoverFacts {
    let node: Uuid = row.get("node_id");
    HandoverFacts {
        session: SessionFacts {
            owner: AccountId(row.get("from_id")),
            node: NodeId(node),
            machine: NodeId(node),
            watchable: true,
        },
        to: row.get::<Option<Uuid>, _>("to_id").map(AccountId),
    }
}

pub async fn load(conn: &mut PgConnection, id: Uuid, lock: bool) -> ApiResult<PgRow> {
    let lock = if lock { " FOR UPDATE" } else { "" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM handover h WHERE h.id = $1{lock}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the handover"))
}

/// Hands a session's work over: asks its machine to send the branch.
pub async fn give(
    state: &AppState,
    me: &Principal,
    session: Uuid,
    to: Option<Uuid>,
    note: &str,
) -> ApiResult<Uuid> {
    let note = note.trim();
    if note.len() > 4000 || note.contains('\0') {
        return Err(ApiError::bad_request(
            "invalid_text",
            "a note is four thousand characters at most",
        ));
    }
    if !suspected_secrets(note).is_empty() {
        return Err(ApiError::bad_request(
            "holds_a_secret",
            "this looks as if it holds a credential; say where it is kept instead",
        ));
    }
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT s.owner_id, s.node_id, s.agent_id, s.name, s.branch, s.base, s.desired, s.watchable,
                n.name AS node_name, a.node_id AS machine_node_id
         FROM session s JOIN node n ON n.id = s.node_id JOIN agent a ON a.id = s.agent_id
         WHERE s.id = $1 FOR UPDATE OF s",
    )
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the session"))?;
    let node: Uuid = row.get("node_id");
    let handover = HandoverFacts {
        session: SessionFacts {
            owner: AccountId(row.get("owner_id")),
            node: NodeId(node),
            machine: NodeId(row.get("machine_node_id")),
            watchable: row.get("watchable"),
        },
        to: to.map(AccountId),
    };
    // Someone who may not even look at it is told it is not there.
    if row.get::<Uuid, _>("owner_id") != me.account
        && !me.allowed(&snapshot, node, pilottree_core::authz::VIEW, now)
    {
        return Err(ApiError::not_found("the session"));
    }
    let permit = me.permit_checked(snapshot.check_handover(
        me.actor(),
        &handover,
        HandoverAction::Give,
        now,
    ))?;
    if row.get::<String, _>("desired") == "archived" {
        return Err(ApiError::conflict(
            "session_archived",
            "the session is archived: its files may be gone from the machine",
        ));
    }
    let has_repository = sessions::setup_for(&mut tx, node)
        .await?
        .is_some_and(|(_, setup)| !setup.repository_url.is_empty());
    if !has_repository {
        return Err(ApiError::conflict(
            "no_branch",
            "the session has no repository: there is no branch to hand over",
        ));
    }
    let to_name: Option<String> = match to {
        None => None,
        Some(to) if to == me.account => {
            return Err(ApiError::bad_request(
                "invalid_recipient",
                "work is handed to someone else",
            ));
        }
        Some(to) => Some(
            sqlx::query_scalar("SELECT username FROM account WHERE id = $1 AND status = 'active'")
                .bind(to)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| {
                    ApiError::bad_request("invalid_recipient", "there is no such active account")
                })?,
        ),
    };
    let open: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM handover WHERE session_id = $1 AND state IN ('sending', 'ready'))",
    )
    .bind(session)
    .fetch_one(&mut *tx)
    .await?;
    if open {
        return Err(ApiError::conflict(
            "handover_open",
            "this session's work is being handed over already: take that back first",
        ));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO handover (id, session_id, session_name, node_id, node_name, agent_id, from_id, from_name,
             to_id, to_name, note, branch, base, state, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'sending', $14, $14)",
    )
    .bind(id)
    .bind(session)
    .bind(row.get::<String, _>("name"))
    .bind(node)
    .bind(row.get::<String, _>("node_name"))
    .bind(row.get::<Uuid, _>("agent_id"))
    .bind(me.account)
    .bind(&me.username)
    .bind(to)
    .bind(&to_name)
    .bind(note)
    .bind(row.get::<String, _>("branch"))
    .bind(row.get::<String, _>("base"))
    .bind(now)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::HANDOVER_CREATED,
        Some(node),
        json!({
            "handover": id, "session": session, "session_name": row.get::<String, _>("name"),
            "by": me.username, "to": to_name,
        }),
        now,
    )
    .await?;
    tx.commit().await?;
    send(state, id).await?;
    Ok(id)
}

/// Asks the session's machine to send the branch. A machine that is away
/// is asked when it is back.
pub async fn send(state: &AppState, id: Uuid) -> ApiResult<()> {
    let row = sqlx::query(
        "SELECT session_id, agent_id FROM handover WHERE id = $1 AND state = 'sending'",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Ok(());
    };
    let Some(agent) = row.get::<Option<Uuid>, _>("agent_id") else {
        return Ok(());
    };
    let message = Down::BranchPush {
        request: id,
        session: row.get("session_id"),
    };
    if state.agents.is_online(agent) && state.agents.send(agent, message) {
        sqlx::query("UPDATE handover SET sent_at = $2 WHERE id = $1")
            .bind(id)
            .bind(state.now())
            .execute(&state.pool)
            .await?;
    }
    Ok(())
}

/// Where a session's work stands, from what was recorded of it. Markdown.
async fn summary(
    conn: &mut PgConnection,
    row: &PgRow,
    head: &str,
    dirty: bool,
) -> ApiResult<String> {
    let session: Uuid = row.get("session_id");
    let base: String = row.get("base");
    let mut text = format!(
        "## {}\n\nHanded over by {}. About {}.\n\n- Branch: `{}`{}\n- At commit: `{}`\n",
        row.get::<String, _>("session_name"),
        row.get::<String, _>("from_name"),
        row.get::<String, _>("node_name"),
        row.get::<String, _>("branch"),
        if base.is_empty() {
            String::new()
        } else {
            format!(" (started from `{base}`)")
        },
        &head[..head.len().min(12)],
    );
    if dirty {
        text.push_str(
            "- **The working directory held changes that were in no commit. They were not sent**: ask for them, or for one more turn.\n",
        );
    }
    let note: String = row.get("note");
    if !note.is_empty() {
        text.push_str(&format!(
            "\n### In {}'s words\n\n{note}\n",
            row.get::<String, _>("from_name")
        ));
    }
    let totals = sqlx::query(
        "SELECT count(*) AS turns, count(*) FILTER (WHERE files > 0) AS changing,
                min(started_at) AS first, max(ended_at) AS last
         FROM turn WHERE session_id = $1",
    )
    .bind(session)
    .fetch_one(&mut *conn)
    .await?;
    let turns: i64 = totals.get("turns");
    if turns == 0 {
        text.push_str("\n### What was done\n\nNo turn of this session was recorded.\n");
    } else {
        text.push_str(&format!(
            "\n### What was done\n\n{turns} turns, {} of which changed something, between {} and {}. The latest first:\n\n",
            totals.get::<i64, _>("changing"),
            totals.get::<Option<OffsetDateTime>, _>("first").map(|at| at.date().to_string()).unwrap_or_default(),
            totals.get::<Option<OffsetDateTime>, _>("last").map(|at| at.date().to_string()).unwrap_or_default(),
        ));
        let told = sqlx::query(
            "SELECT number, title, category, outcome, files, added, removed, verified, reverted_at IS NOT NULL AS undone
             FROM turn WHERE session_id = $1 AND (title <> '' OR files > 0 OR outcome <> 'done')
             ORDER BY seq DESC LIMIT 30",
        )
        .bind(session)
        .fetch_all(&mut *conn)
        .await?;
        for turn in &told {
            let title: String = turn.get("title");
            let mut line = format!(
                "- #{} {}",
                turn.get::<i32, _>("number"),
                if title.is_empty() {
                    "(no title)"
                } else {
                    &title
                },
            );
            let files: i32 = turn.get("files");
            if files > 0 {
                line.push_str(&format!(
                    " — {files} files, +{} −{}",
                    turn.get::<i32, _>("added"),
                    turn.get::<i32, _>("removed")
                ));
            }
            match turn.get::<String, _>("verified").as_str() {
                "passed" => line.push_str("; verified"),
                "failed" => line.push_str("; **verification failed**"),
                _ => {}
            }
            match turn.get::<String, _>("outcome").as_str() {
                "failed" => line.push_str("; the turn failed"),
                "interrupted" => line.push_str("; interrupted"),
                _ => {}
            }
            if turn.get::<bool, _>("undone") {
                line.push_str("; undone since");
            }
            text.push_str(&line);
            text.push('\n');
        }
        // How it stood at the end: the last turn that verified anything.
        let last: Option<(i32, String)> = sqlx::query_as(
            "SELECT number, verified FROM turn WHERE session_id = $1 AND verified <> 'none' ORDER BY seq DESC LIMIT 1",
        )
        .bind(session)
        .fetch_optional(&mut *conn)
        .await?;
        text.push_str(&match last {
            Some((number, verified)) => format!(
                "\nThe last verification, in turn #{number}, {}.\n",
                if verified == "passed" {
                    "passed"
                } else {
                    "**failed**"
                }
            ),
            None => "\nNothing that verifies anything was run in this session.\n".to_owned(),
        });
        let files: Vec<(String, i64)> = sqlx::query_as(
            "SELECT f.path, count(*) FROM turn_file f JOIN turn t ON t.id = f.turn_id
             WHERE t.session_id = $1 AND t.reverted_at IS NULL
             GROUP BY f.path ORDER BY count(*) DESC, f.path LIMIT 40",
        )
        .bind(session)
        .fetch_all(&mut *conn)
        .await?;
        if !files.is_empty() {
            text.push_str("\n### Files changed\n\n");
            for (path, times) in &files {
                text.push_str(&format!(
                    "- `{path}`{}\n",
                    if *times > 1 {
                        format!(" ({times} turns)")
                    } else {
                        String::new()
                    }
                ));
            }
        }
    }
    let deliveries: Vec<(String, String)> = sqlx::query_as(
        "SELECT title, state FROM delivery WHERE session_id = $1 ORDER BY seq DESC LIMIT 5",
    )
    .bind(session)
    .fetch_all(&mut *conn)
    .await?;
    if !deliveries.is_empty() {
        text.push_str("\n### Deliveries\n\n");
        for (title, state) in &deliveries {
            text.push_str(&format!("- {title} — {state}\n"));
        }
    }
    let items: Vec<(String, String)> = sqlx::query_as(
        "SELECT w.title, w.status FROM work_item_link l JOIN work_item w ON w.id = l.work_item_id
         WHERE l.kind = 'session' AND l.ref_id = $1 ORDER BY w.title",
    )
    .bind(session)
    .fetch_all(&mut *conn)
    .await?;
    if !items.is_empty() {
        text.push_str("\n### Work items\n\n");
        for (title, status) in &items {
            text.push_str(&format!("- {title} ({status})\n"));
        }
    }
    let remembered: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, summary, status FROM memory_entry
         WHERE session_id = $1 AND status IN ('active', 'proposed') ORDER BY seq",
    )
    .bind(session)
    .fetch_all(&mut *conn)
    .await?;
    if !remembered.is_empty() {
        text.push_str("\n### Written to the shared memory in this session\n\n");
        for (kind, line, status) in &remembered {
            text.push_str(&format!(
                "- [{kind}] {line}{}\n",
                if status == "proposed" {
                    " (waits for someone to look)"
                } else {
                    ""
                }
            ));
        }
    }
    Ok(clip(&text, 60_000).to_owned())
}

/// A machine says what became of sending a branch.
pub async fn pushed(
    state: &AppState,
    agent: Uuid,
    id: Uuid,
    head: &str,
    dirty: bool,
    error: &str,
) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM handover h WHERE h.id = $1 AND h.agent_id = $2 AND h.state = 'sending' FOR UPDATE"
    )))
    .bind(id)
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await?;
    // Not this machine's, or decided already: the answer is kept all the
    // same, so that it is not sent for ever.
    let Some(row) = row else {
        return Ok(());
    };
    let sent = error.is_empty() && valid_commit(head);
    let error = if sent {
        String::new()
    } else if error.is_empty() {
        "the machine did not say which commit it sent".to_owned()
    } else {
        clip(error, 2000).to_owned()
    };
    let text = if sent {
        summary(&mut tx, &row, head, dirty).await?
    } else {
        String::new()
    };
    sqlx::query(
        "UPDATE handover SET state = $2, head_commit = $3, summary = $4, error = $5, updated_at = $6 WHERE id = $1",
    )
    .bind(id)
    .bind(if sent { "ready" } else { "failed" })
    .bind(if sent { head } else { "" })
    .bind(&text)
    .bind(&error)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let mut payload = json!({
        "handover": id, "session": row.get::<Uuid, _>("session_id"),
        "session_name": row.get::<String, _>("session_name"),
        "by": row.get::<String, _>("from_name"), "to": row.get::<Option<String>, _>("to_name"),
    });
    if !sent {
        payload["error"] = json!(error);
    }
    events::append(
        &mut tx,
        &Permit::agent(agent, None),
        if sent {
            event::HANDOVER_READY
        } else {
            event::HANDOVER_FAILED
        },
        Some(row.get("node_id")),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Takes an offer back before anyone took it.
pub async fn withdraw(state: &AppState, me: &Principal, id: Uuid) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    let handover = facts(&row);
    if snapshot
        .check_handover(me.actor(), &handover, HandoverAction::Read, now)
        .is_err()
    {
        return Err(ApiError::not_found("the handover"));
    }
    let permit = me.permit_checked(snapshot.check_handover(
        me.actor(),
        &handover,
        HandoverAction::Withdraw,
        now,
    ))?;
    if !matches!(
        row.get::<String, _>("state").as_str(),
        "sending" | "ready" | "failed"
    ) {
        return Err(ApiError::conflict(
            "not_in_that_state",
            "it was taken, or taken back, already",
        ));
    }
    sqlx::query("UPDATE handover SET state = 'withdrawn', updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::HANDOVER_WITHDRAWN,
        Some(row.get("node_id")),
        json!({ "handover": id, "session_name": row.get::<String, _>("session_name"), "by": me.username }),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// What a session that carries a handover on begins with.
pub struct Taken {
    pub handover: Uuid,
    pub node: Uuid,
    pub branch: String,
    pub base: String,
    pub from_session: Uuid,
}

/// Checks that `me` may take a handover for a session about `node`, and
/// locks it. The caller makes the session — whether they may is decided
/// there, as for any session — and then calls [`taken`].
pub async fn take(
    conn: &mut PgConnection,
    me: &Principal,
    snapshot: &pilottree_core::authz::Snapshot,
    id: Uuid,
    node: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Taken> {
    let row = load(conn, id, true).await?;
    let handover = facts(&row);
    if snapshot
        .check_handover(me.actor(), &handover, HandoverAction::Read, now)
        .is_err()
    {
        return Err(ApiError::not_found("the handover"));
    }
    snapshot.check_handover(me.actor(), &handover, HandoverAction::Take, now)?;
    if row.get::<String, _>("state") != "ready" {
        return Err(ApiError::conflict(
            "not_in_that_state",
            "it is not there to be taken: it was taken, taken back, or its branch has not arrived",
        ));
    }
    // The branch is in that node's repository, and nowhere else.
    if row.get::<Uuid, _>("node_id") != node {
        return Err(ApiError::bad_request(
            "not_its_node",
            "work is carried on about the node it was done about",
        ));
    }
    Ok(Taken {
        handover: id,
        node,
        branch: row.get("branch"),
        base: row.get("base"),
        from_session: row.get("session_id"),
    })
}

/// A session was made to carry a handover on: the handover is taken, and
/// the work items of the session it came from are the new session's too.
pub async fn taken(
    conn: &mut PgConnection,
    me: &Principal,
    permit: &Permit,
    taken: &Taken,
    session: Uuid,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let (id, from_session, node) = (taken.handover, taken.from_session, taken.node);
    sqlx::query(
        "UPDATE handover SET state = 'taken', taken_by = $2, taken_by_name = $3, taken_session = $4,
             updated_at = $5 WHERE id = $1",
    )
    .bind(id)
    .bind(me.account)
    .bind(&me.username)
    .bind(session)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO work_item_link (work_item_id, kind, ref_id)
         SELECT work_item_id, 'session', $2 FROM work_item_link WHERE kind = 'session' AND ref_id = $1
         ON CONFLICT DO NOTHING",
    )
    .bind(from_session)
    .bind(session)
    .execute(&mut *conn)
    .await?;
    events::append(
        conn,
        permit,
        event::HANDOVER_TAKEN,
        Some(node),
        json!({ "handover": id, "session": session, "from_session": from_session, "by": me.username }),
        now,
    )
    .await?;
    Ok(())
}

/// Asks again for what a machine has not answered, and gives up on what
/// it never will.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let waiting: Vec<(Uuid, Option<Uuid>, OffsetDateTime, Option<OffsetDateTime>)> =
        sqlx::query_as(
            "SELECT id, agent_id, created_at, sent_at FROM handover WHERE state = 'sending'",
        )
        .fetch_all(&state.pool)
        .await?;
    for (id, agent, created, sent) in waiting {
        if now - created > WAIT {
            let mut tx = state.pool.begin().await?;
            let row = load(&mut tx, id, true).await?;
            if row.get::<String, _>("state") != "sending" {
                continue;
            }
            let error = "the machine did not send the branch in time";
            sqlx::query(
                "UPDATE handover SET state = 'failed', error = $2, updated_at = $3 WHERE id = $1",
            )
            .bind(id)
            .bind(error)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            events::append(
                &mut tx,
                &Permit::system(crate::authz::Via::System),
                event::HANDOVER_FAILED,
                Some(row.get("node_id")),
                json!({
                    "handover": id, "session_name": row.get::<String, _>("session_name"),
                    "by": row.get::<String, _>("from_name"), "error": error,
                }),
                now,
            )
            .await?;
            tx.commit().await?;
            continue;
        }
        // Not yet asked, or asked of a connection that has gone since.
        let again = sent.is_none_or(|at| now - at > Duration::minutes(2));
        if again && agent.is_some_and(|agent| state.agents.is_online(agent)) {
            send(state, id).await?;
        }
    }
    Ok(())
}
