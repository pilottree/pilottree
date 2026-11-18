//! The tools by which a session's AI reads and writes what the project
//! knows: the shared memory, and the pages written for people.
//!
//! Everything is asked of `crate::memory` and `crate::manuals` as that
//! session's AI; what it may read and what becomes of what it writes is
//! decided there, by the core.

use pilottree_core::authz::{NodeId, Snapshot, Written};
use pilottree_proto::message::ToolError;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::{find_node, said, text_of, tool, wrong};
use crate::error::ApiError;
use crate::manuals;
use crate::memory::{self, KINDS, NewEntry, Search};
use crate::operations::Asker;
use crate::state::AppState;

/// The tools, as `tools/list` gives them.
pub(super) fn list() -> Vec<Value> {
    let node = json!({ "type": "string", "description": "A node: its path as node_list shows it, or its id. Left out: the node this session is about." });
    vec![
        tool(
            "memory_search",
            "Look in the project's shared memory: decisions, conventions, pitfalls, procedures and facts that earlier sessions and people wrote down. Every word of `query` must be in an entry. With `node`, what applies to that node: what is written on it, below it and above it.",
            json!({ "query": { "type": "string" }, "node": node }),
            &["query"],
        ),
        tool(
            "memory_get",
            "Read one entry of the shared memory in full, by the id a search or the index gave.",
            json!({ "id": { "type": "string" } }),
            &["id"],
        ),
        tool(
            "memory_propose",
            "Write down something the next session should know: a decision and why, a convention, a pitfall, how something is done, a fact. One line that says it, and a short text. Never a password or a key: say where it is kept. Depending on the project it takes effect at once or waits for a person to look.",
            json!({
                "kind": { "type": "string", "enum": KINDS },
                "summary": { "type": "string", "description": "One line that says it." },
                "body": { "type": "string", "description": "The reason, the detail. Short." },
                "node": node,
                "paths": { "type": "array", "items": { "type": "string" }, "description": "Files it is about, as the repository knows them. When one of them changes, the entry is marked to be looked at again." },
                "commit": { "type": "string" },
            }),
            &["kind", "summary"],
        ),
        tool(
            "memory_update",
            "Say that an entry of the shared memory is out of date (`stale: true`, with `why`), or replace what it says: the new text takes the old entry's place once it is in effect.",
            json!({
                "id": { "type": "string" },
                "stale": { "type": "boolean" },
                "why": { "type": "string" },
                "summary": { "type": "string" },
                "body": { "type": "string" },
            }),
            &["id"],
        ),
        tool(
            "manual_get",
            "Read a node's manual page: what people are told about it — what it is, who answers for it, what is usually done there.",
            json!({ "node": node }),
            &[],
        ),
        tool(
            "manual_propose",
            "Draft a node's manual page, in markdown, for a person to read and publish. The whole page, not a change to it.",
            json!({ "node": node, "title": { "type": "string" }, "body": { "type": "string" } }),
            &["title", "body"],
        ),
    ]
}

/// What an API refusal is to an AI: something to read, unless the server
/// itself failed.
fn refused(error: ApiError) -> Result<Value, ToolError> {
    if error.status.is_server_error() {
        Err(ToolError {
            code: -32603,
            message: error.message,
        })
    } else {
        Ok(said(error.message, true))
    }
}

fn line(row: &PgRow) -> String {
    let id = row.get::<Uuid, _>("id").to_string();
    format!(
        "- [{}] {} ({}; id {}{})",
        row.get::<String, _>("kind"),
        row.get::<String, _>("summary"),
        row.get::<String, _>("node_name"),
        &id[..8],
        if row.get::<bool, _>("needs_check") {
            "; a file it names has changed since"
        } else {
            ""
        },
    )
}

fn whole(row: &PgRow) -> String {
    let mut text = format!(
        "[{}] {}\nOn: {} · written by {}{} · {}\n",
        row.get::<String, _>("kind"),
        row.get::<String, _>("summary"),
        row.get::<String, _>("node_name"),
        row.get::<String, _>("author_name"),
        if row.get::<String, _>("actor_type") == "ai" {
            "'s AI"
        } else {
            ""
        },
        row.get::<time::OffsetDateTime, _>("created_at").date(),
    );
    match row.get::<String, _>("status").as_str() {
        "stale" => text.push_str("MARKED OUT OF DATE: do not rely on it without checking.\n"),
        "proposed" => text.push_str("A proposal: nobody has looked at it yet.\n"),
        _ => {}
    }
    if row.get::<bool, _>("needs_check") {
        text.push_str(&format!(
            "A file it names has changed since it was written ({}): check before relying on it.\n",
            row.get::<String, _>("check_reason")
        ));
    }
    let body: String = row.get("body");
    if !body.is_empty() {
        text.push('\n');
        text.push_str(&body);
        text.push('\n');
    }
    let paths: Vec<String> = row.get("paths");
    if !paths.is_empty() {
        text.push_str(&format!("\nFiles: {}\n", paths.join(", ")));
    }
    let commit: String = row.get("commit_ref");
    if !commit.is_empty() {
        text.push_str(&format!("Commit: {commit}\n"));
    }
    text.push_str(&format!("id {}\n", row.get::<Uuid, _>("id")));
    text
}

/// The node a call is about: the one it names, or the one its session is
/// about.
async fn node_of(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    arguments: &Value,
) -> Result<Result<Uuid, String>, ApiError> {
    match arguments["node"]
        .as_str()
        .map(str::trim)
        .filter(|named| !named.is_empty())
    {
        Some(named) => find_node(state, snapshot, asker.actor(), named).await,
        None => {
            let Asker::Ai { session, .. } = asker else {
                return Ok(Err("say which node".to_owned()));
            };
            let node: Option<Uuid> =
                sqlx::query_scalar("SELECT node_id FROM session WHERE id = $1")
                    .bind(session)
                    .fetch_optional(&state.pool)
                    .await?;
            Ok(node.ok_or_else(|| "this session is not about a node any more".to_owned()))
        }
    }
}

/// Answers a call of one of these tools; `None` when the tool is not one
/// of them.
pub(super) async fn call(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    name: &str,
    arguments: &Value,
) -> Option<Result<Value, ToolError>> {
    let answer = match name {
        "memory_search" => search(state, snapshot, asker, arguments).await,
        "memory_get" => get(state, asker, arguments).await,
        "memory_propose" => propose(state, snapshot, asker, arguments).await,
        "memory_update" => update(state, asker, arguments).await,
        "manual_get" => manual_get(state, snapshot, asker, arguments).await,
        "manual_propose" => manual_propose(state, snapshot, asker, arguments).await,
        _ => return None,
    };
    Some(answer)
}

async fn search(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    arguments: &Value,
) -> Result<Value, ToolError> {
    let query = text_of(arguments, "query")?;
    // What applies to a node: what is on it, below it and above it.
    let nodes = if arguments["node"]
        .as_str()
        .is_some_and(|named| !named.trim().is_empty())
    {
        let node = match node_of(state, snapshot, asker, arguments).await {
            Ok(Ok(node)) => node,
            Ok(Err(why)) => return Ok(said(why, true)),
            Err(error) => return refused(error),
        };
        let mut nodes: Vec<Uuid> = snapshot
            .node_ids()
            .filter(|id| snapshot.is_at_or_below(*id, NodeId(node)))
            .map(|id| id.0)
            .collect();
        let mut at = snapshot.parent(NodeId(node));
        while let Some(parent) = at {
            nodes.push(parent.0);
            at = snapshot.parent(parent);
        }
        Some(nodes)
    } else {
        None
    };
    let asked = Search {
        query: query.to_owned(),
        nodes,
        statuses: vec!["active".to_owned()],
        needs_check: false,
        limit: 20,
        counts: true,
    };
    let rows = match memory::search(state, asker, &asked).await {
        Ok(rows) => rows,
        Err(error) => return refused(error),
    };
    if rows.is_empty() {
        return Ok(said(
            "Nothing in the shared memory that you may read holds all of those words.",
            false,
        ));
    }
    let lines: Vec<String> = rows.iter().map(line).collect();
    Ok(said(
        format!("{}\nRead one in full with memory_get.", lines.join("\n")),
        false,
    ))
}

async fn get(state: &AppState, asker: &Asker, arguments: &Value) -> Result<Value, ToolError> {
    let id = text_of(arguments, "id")?;
    match memory::read(state, asker, id, true).await {
        Ok(row) => Ok(said(whole(&row), false)),
        Err(error) => refused(error),
    }
}

fn list_of(arguments: &Value, name: &str) -> Result<Vec<String>, ToolError> {
    match &arguments[name] {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| wrong(format!("`{name}` is a list of texts")))
            })
            .collect(),
        _ => Err(wrong(format!("`{name}` is a list of texts"))),
    }
}

fn told(written: Written, id: Uuid) -> Value {
    let id = id.to_string();
    said(
        match written {
            Written::Active => format!(
                "Written down: it is in effect, and sessions that may read that node are told it. (id {})",
                &id[..8]
            ),
            Written::Proposed => format!(
                "Proposed: it waits for a person to look at it before other sessions are told it. (id {})",
                &id[..8]
            ),
        },
        false,
    )
}

async fn propose(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    arguments: &Value,
) -> Result<Value, ToolError> {
    let node = match node_of(state, snapshot, asker, arguments).await {
        Ok(Ok(node)) => node,
        Ok(Err(why)) => return Ok(said(why, true)),
        Err(error) => return refused(error),
    };
    let new = NewEntry {
        node,
        kind: text_of(arguments, "kind")?.to_owned(),
        summary: text_of(arguments, "summary")?.to_owned(),
        body: arguments["body"].as_str().unwrap_or_default().to_owned(),
        paths: list_of(arguments, "paths")?,
        commit: arguments["commit"].as_str().unwrap_or_default().to_owned(),
        supersedes: None,
    };
    match memory::write(state, asker, &new).await {
        Ok((id, written)) => Ok(told(written, id)),
        Err(error) => refused(error),
    }
}

async fn update(state: &AppState, asker: &Asker, arguments: &Value) -> Result<Value, ToolError> {
    let named = text_of(arguments, "id")?;
    let row = match memory::read(state, asker, named, false).await {
        Ok(row) => row,
        Err(error) => return refused(error),
    };
    let id: Uuid = row.get("id");
    if arguments["stale"] == true {
        let why = arguments["why"].as_str().unwrap_or_default();
        return match memory::mark_stale(state, asker, id, why).await {
            Ok(()) => Ok(said(
                "Marked out of date: sessions are no longer told it. A person can bring it back.",
                false,
            )),
            Err(error) => refused(error),
        };
    }
    let summary = arguments["summary"].as_str();
    let body = arguments["body"].as_str();
    if summary.is_none() && body.is_none() {
        return Err(wrong(
            "say what changes: `stale: true`, or a new `summary` or `body`",
        ));
    }
    let new = NewEntry {
        node: row.get("node_id"),
        kind: row.get("kind"),
        summary: summary.map_or_else(|| row.get("summary"), str::to_owned),
        body: body.map_or_else(|| row.get("body"), str::to_owned),
        paths: row.get("paths"),
        commit: row.get("commit_ref"),
        supersedes: Some(id),
    };
    match memory::write(state, asker, &new).await {
        Ok((id, written)) => Ok(told(written, id)),
        Err(error) => refused(error),
    }
}

async fn manual_get(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    arguments: &Value,
) -> Result<Value, ToolError> {
    let node = match node_of(state, snapshot, asker, arguments).await {
        Ok(Ok(node)) => node,
        Ok(Err(why)) => return Ok(said(why, true)),
        Err(error) => return refused(error),
    };
    let mut conn = match state.pool.acquire().await {
        Ok(conn) => conn,
        Err(error) => return refused(error.into()),
    };
    match manuals::published(&mut conn, snapshot, asker, node, state.now()).await {
        Ok(Some(page)) => {
            let mut text = format!(
                "# {}\n\n{}\n",
                page["title"].as_str().unwrap_or_default(),
                page["body"].as_str().unwrap_or_default()
            );
            if !page["maybe_stale_since"].is_null() {
                text.push_str("\n(The node has been changed since this page was published: it may no longer be right.)\n");
            }
            Ok(said(text, false))
        }
        Ok(None) => Ok(said("That node has no manual page yet.", false)),
        Err(_) => Ok(said("There is no such node whose page you may read.", true)),
    }
}

async fn manual_propose(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    arguments: &Value,
) -> Result<Value, ToolError> {
    let node = match node_of(state, snapshot, asker, arguments).await {
        Ok(Ok(node)) => node,
        Ok(Err(why)) => return Ok(said(why, true)),
        Err(error) => return refused(error),
    };
    let title = text_of(arguments, "title")?;
    let body = text_of(arguments, "body")?;
    match manuals::draft(state, asker, node, title, body).await {
        Ok((_, true)) => Ok(said("Published.", false)),
        Ok((_, false)) => Ok(said(
            "Drafted: a person reads it and publishes it, or sends it back.",
            false,
        )),
        Err(error) => refused(error),
    }
}
