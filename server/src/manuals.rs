//! Manuals: a node's page for people — what it is, who answers for it,
//! how to get in, what is usually done, whom to ask. The root's page is
//! where a new colleague begins.
//!
//! A manual is of the same kind as the shared memory, written for people
//! instead of sessions, and is governed the same way: read with
//! `memory.read`, drafted with `memory.write`, published with
//! `memory.approve`. An AI may draft one; a person publishes it — always,
//! whatever the project lets through for the memory: a page people act on
//! is read by a person first (SPEC §10).
//!
//! Every version is kept. The server has no repository to put pages in;
//! a page is exported as the markdown it is.

use pilottree_core::authz::{NodeId, Snapshot, Written};
use pilottree_core::builtin::{cap, event};
use pilottree_core::timeline::suspected_secrets;
use pilottree_proto::turn::{clip, one_line};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::Principal;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::operations::Asker;
use crate::state::AppState;

/// The most a page holds.
const MAX_PAGE: usize = 100_000;

/// What happened to a node since its page was published that may have
/// made the page wrong.
const CHANGES: [&str; 9] = [
    event::NODE_UPDATED,
    event::NODE_MOVED,
    event::NODE_CREATED,
    event::NODE_DELETED,
    event::EDGE_CREATED,
    event::EDGE_DELETED,
    event::DEPLOY_DEFINITION_SAVED,
    event::SESSION_SETUP_SAVED,
    event::DELIVERY_DEFINITION_SAVED,
];

fn covered(asker: &Asker, snapshot: &Snapshot, node: Uuid, capability: &str) -> bool {
    match asker {
        Asker::Person(me) => me.token_covers(snapshot, node, capability),
        Asker::Ai { .. } => true,
    }
}

/// A node's published page, if whoever asks may read it, with whether the
/// node has changed since.
pub async fn published(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    asker: &Asker,
    node: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Option<Value>> {
    if !covered(asker, snapshot, node, cap::MEMORY_READ)
        || snapshot
            .check_memory_read(asker.actor(), NodeId(node), now)
            .is_err()
    {
        return Err(ApiError::not_found("the node"));
    }
    let row = sqlx::query(
        "SELECT d.version_id, d.title, d.body, d.published_at, d.published_by_name,
                (SELECT max(e.at) FROM event e
                 WHERE e.at > d.published_at AND e.type = ANY($2)
                   AND (e.node_id = $1 OR (e.type = ANY($3) AND e.payload ->> 'parent' = $1::text))) AS changed_at
         FROM manual d WHERE d.node_id = $1",
    )
    .bind(node)
    .bind(&CHANGES[..])
    .bind(&[event::NODE_CREATED][..])
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| {
        json!({
            "version": row.get::<Uuid, _>("version_id"),
            "title": row.get::<String, _>("title"),
            "body": row.get::<String, _>("body"),
            "published_at": crate::api::me::rfc3339(row.get("published_at")),
            "published_by": row.get::<String, _>("published_by_name"),
            // The node was changed after this was written: it may no
            // longer be right.
            "maybe_stale_since": row.get::<Option<OffsetDateTime>, _>("changed_at").map(crate::api::me::rfc3339),
        })
    }))
}

async fn publish(
    conn: &mut PgConnection,
    node: Uuid,
    version: Uuid,
    title: &str,
    body: &str,
    by: (Uuid, &str),
    now: OffsetDateTime,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO manual (node_id, version_id, title, body, published_at, published_by, published_by_name)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (node_id) DO UPDATE SET version_id = EXCLUDED.version_id, title = EXCLUDED.title,
             body = EXCLUDED.body, published_at = EXCLUDED.published_at, published_by = EXCLUDED.published_by,
             published_by_name = EXCLUDED.published_by_name",
    )
    .bind(node)
    .bind(version)
    .bind(title)
    .bind(body)
    .bind(now)
    .bind(by.0)
    .bind(by.1)
    .execute(conn)
    .await?;
    Ok(())
}

/// Writes a version of a node's page. Returns it and whether it was
/// published at once — only for a person who could have published it
/// themselves; anyone else's, an AI's always, waits as a draft.
pub async fn draft(
    state: &AppState,
    asker: &Asker,
    node: Uuid,
    title: &str,
    body: &str,
) -> ApiResult<(Uuid, bool)> {
    let title = one_line(title);
    let body = body.trim();
    let bad = |message: &str| ApiError::bad_request("invalid_manual", message.to_owned());
    if title.is_empty() {
        return Err(bad("a page has a title of one line"));
    }
    if body.is_empty() || body.len() > MAX_PAGE || body.contains('\0') {
        return Err(bad(
            "a page says something, in a hundred thousand characters at most",
        ));
    }
    let found = suspected_secrets(body);
    if !found.is_empty() {
        let kinds: Vec<&str> = found.into_iter().collect();
        return Err(ApiError::bad_request(
            "holds_a_secret",
            format!(
                "this looks as if it holds a credential ({}); a page says where one is kept, not what it is",
                kinds.join(", ")
            ),
        ));
    }
    let snapshot = state.snapshot().await?;
    let now = state.now();
    if !snapshot.contains_node(NodeId(node)) {
        return Err(ApiError::not_found("the node"));
    }
    // Never unreviewed: a page people act on is read by a person first.
    let written = snapshot.memory_write(asker.actor(), NodeId(node), false, now)?;
    if !covered(asker, &snapshot, node, cap::MEMORY_WRITE) {
        return Err(ApiError::forbidden(
            "forbidden",
            "this token does not cover writing that node's page",
        ));
    }
    let (actor_type, account, name, session) = match asker {
        Asker::Person(me) => ("account", me.account, me.username.clone(), None),
        Asker::Ai {
            owner,
            owner_name,
            session,
            ..
        } => ("ai", *owner, owner_name.clone(), Some(*session)),
    };
    let at_once = written == Written::Active;
    let id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO manual_version (id, node_id, title, body, status, actor_type, author_id, author_name,
             session_id, created_at, decided_by, decided_by_name, decided_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(id)
    .bind(node)
    .bind(&title)
    .bind(body)
    .bind(if at_once { "published" } else { "draft" })
    .bind(actor_type)
    .bind(account)
    .bind(&name)
    .bind(session)
    .bind(now)
    .bind(at_once.then_some(account))
    .bind(at_once.then_some(name.as_str()))
    .bind(at_once.then_some(now))
    .execute(&mut *tx)
    .await?;
    if at_once {
        publish(
            &mut tx,
            node,
            id,
            &title,
            body,
            (account, name.as_str()),
            now,
        )
        .await?;
    }
    let kind = if at_once {
        event::MANUAL_PUBLISHED
    } else {
        event::MANUAL_DRAFTED
    };
    events::append(
        &mut tx,
        &asker.permit(),
        kind,
        Some(node),
        json!({ "version": id, "title": title, "by": name, "session": session, "characters": body.len() }),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok((id, at_once))
}

/// Publishes a draft, or sends it back. A person's, with `memory.approve`.
pub async fn decide(
    state: &AppState,
    me: &Principal,
    version: Uuid,
    publish_it: bool,
    note: &str,
) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT node_id, title, body, status, author_name FROM manual_version WHERE id = $1 FOR UPDATE",
    )
    .bind(version)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the draft"))?;
    let node: Uuid = row.get("node_id");
    if snapshot
        .check_memory_read(me.actor(), NodeId(node), now)
        .is_err()
    {
        return Err(ApiError::not_found("the draft"));
    }
    let permit =
        me.permit_checked(snapshot.check_memory_decision(me.actor(), NodeId(node), now))?;
    let status: String = row.get("status");
    // A draft is decided once; an earlier version can be published again.
    let open = if publish_it {
        matches!(status.as_str(), "draft" | "published")
    } else {
        status == "draft"
    };
    if !open {
        return Err(ApiError::conflict(
            "not_in_that_state",
            "that version is not waiting for this any more",
        ));
    }
    let note = clip(note.trim(), 1000);
    sqlx::query(
        "UPDATE manual_version SET status = $2, decided_by = $3, decided_by_name = $4, decided_at = $5,
             decision_note = $6 WHERE id = $1",
    )
    .bind(version)
    .bind(if publish_it { "published" } else { "rejected" })
    .bind(me.account)
    .bind(&me.username)
    .bind(now)
    .bind(note)
    .execute(&mut *tx)
    .await?;
    let title: String = row.get("title");
    if publish_it {
        let body: String = row.get("body");
        publish(
            &mut tx,
            node,
            version,
            &title,
            &body,
            (me.account, me.username.as_str()),
            now,
        )
        .await?;
    }
    let kind = if publish_it {
        event::MANUAL_PUBLISHED
    } else {
        event::MANUAL_REJECTED
    };
    events::append(
        &mut tx,
        &permit,
        kind,
        Some(node),
        json!({ "version": version, "title": title, "by": me.username, "written_by": row.get::<String, _>("author_name") }),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
