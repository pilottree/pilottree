//! Reports put together from what was recorded: what a week was spent
//! on, and what a release holds.
//!
//! Both are composed on request, from the records, for whoever asks and
//! of what they may see — and by no AI: a report says what the records
//! say. Nothing is stored; asking again gives the report as of then.

use std::collections::BTreeMap;

use axum::extract::State;
use pilottree_core::authz::{NodeId, VIEW};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::me::rfc3339;
use super::timeline::{ChangesQuery, changes};
use crate::error::{ApiError, ApiResult};
use crate::http::{Id, Me, Meta, Params};
use crate::memory;
use crate::operations::Asker;
use crate::state::AppState;

/// The heading a category of work goes under in release notes, in the
/// order they are given.
const SECTIONS: [(&str, &str); 4] = [
    ("feature", "New"),
    ("fix", "Fixed"),
    ("refactor", "Changed inside"),
    ("config", "Configuration"),
];

/// What a delivery mostly was: the category most of its turns that
/// changed something were given.
fn category_of(delivery: &Value) -> &str {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for turn in delivery["turns"].as_array().into_iter().flatten() {
        let category = turn["category"].as_str().unwrap_or_default();
        if !category.is_empty() && turn["files"].as_i64().unwrap_or(0) > 0 {
            *counts.entry(category).or_default() += 1;
        }
    }
    // Of two that are as many, the one that comes first in the list of
    // categories: a feature with a fix in it is a feature.
    let rank = |category: &str| {
        pilottree_proto::turn::CATEGORIES
            .iter()
            .position(|known| *known == category)
            .unwrap_or(usize::MAX)
    };
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| rank(b.0).cmp(&rank(a.0))))
        .map_or("", |(category, _)| category)
}

/// Release notes for what went to the main branch between two versions,
/// as markdown.
fn notes(node: &str, found: &Value) -> String {
    let deliveries: Vec<&Value> = found["deliveries"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let mut text = format!(
        "# {node}: {} → {}\n",
        found["from"].as_str().unwrap_or_default(),
        found["to"].as_str().unwrap_or_default()
    );
    if deliveries.is_empty() {
        text.push_str("\nNothing was delivered between these two versions.\n");
        return text;
    }
    let line = |delivery: &Value| {
        let approved = delivery["approved_by"].as_str().unwrap_or_default();
        format!(
            "- {} ({}{})\n",
            delivery["title"].as_str().unwrap_or_default(),
            delivery["by"].as_str().unwrap_or_default(),
            if approved.is_empty() {
                String::new()
            } else {
                format!(", approved by {approved}")
            },
        )
    };
    let mut placed = vec![false; deliveries.len()];
    for (category, heading) in SECTIONS {
        let mut of_it = String::new();
        for (n, delivery) in deliveries.iter().enumerate() {
            if category_of(delivery) == category {
                of_it.push_str(&line(delivery));
                placed[n] = true;
            }
        }
        if !of_it.is_empty() {
            text.push_str(&format!("\n## {heading}\n\n{of_it}"));
        }
    }
    let rest: String = deliveries
        .iter()
        .zip(&placed)
        .filter(|(_, placed)| !**placed)
        .map(|(delivery, _)| line(delivery))
        .collect();
    if !rest.is_empty() {
        text.push_str(&format!("\n## Other\n\n{rest}"));
    }
    if found["by_commit"] != true {
        text.push_str(
            "\n_These versions were not found as merges: the list goes by when each was first deployed._\n",
        );
    }
    text
}

/// Release notes between two versions deployed to a node.
pub async fn release_notes(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Params(query): Params<ChangesQuery>,
) -> ApiResult<axum::Json<Value>> {
    let found = changes(&state, &me, &meta, node, &query).await?;
    let name: String = sqlx::query_scalar("SELECT name FROM node WHERE id = $1")
        .bind(node)
        .fetch_one(&state.pool)
        .await?;
    Ok(axum::Json(json!({
        "deliveries": found["deliveries"].as_array().map_or(0, Vec::len),
        "by_commit": found["by_commit"],
        "markdown": notes(&name, &found),
    })))
}

#[derive(Deserialize, Default)]
pub struct ReportQuery {
    /// How many days back from now; a week when left out.
    days: Option<i64>,
}

/// What was done on a node and below it in the last days, as the caller
/// may see it.
pub async fn weekly(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
    Params(query): Params<ReportQuery>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, node, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let days = query.days.unwrap_or(7);
    if !(1..=92).contains(&days) {
        return Err(ApiError::bad_request(
            "invalid_period",
            "a report covers one to ninety-two days",
        ));
    }
    let to: OffsetDateTime = meta.now;
    let from = to - Duration::days(days);
    let nodes: Vec<Uuid> = snapshot
        .node_ids()
        .filter(|id| snapshot.is_at_or_below(*id, NodeId(node)))
        .map(|id| id.0)
        .filter(|id| me.allowed(&snapshot, *id, VIEW, meta.now))
        .collect();
    let name: String = sqlx::query_scalar("SELECT name FROM node WHERE id = $1")
        .bind(node)
        .fetch_one(&state.pool)
        .await?;
    let mut text = format!("# {name}: {} to {}\n", from.date(), to.date());

    let people = sqlx::query(
        "SELECT owner_name, count(*) AS turns, count(*) FILTER (WHERE files > 0) AS changing,
                COALESCE(sum(added), 0)::bigint AS added, COALESCE(sum(removed), 0)::bigint AS removed,
                count(DISTINCT session_id) AS sessions,
                count(*) FILTER (WHERE verified = 'failed') AS failed
         FROM turn WHERE node_id = ANY($1) AND ended_at > $2 AND ended_at <= $3
         GROUP BY owner_name ORDER BY count(*) DESC",
    )
    .bind(&nodes)
    .bind(from)
    .bind(to)
    .fetch_all(&state.pool)
    .await?;
    let turns: i64 = people.iter().map(|row| row.get::<i64, _>("turns")).sum();
    text.push_str("\n## Who worked on it\n\n");
    if people.is_empty() {
        text.push_str("No turn was recorded.\n");
    }
    for row in &people {
        text.push_str(&format!(
            "- {}: {} turns in {} sessions, {} of which changed something (+{} −{}){}\n",
            row.get::<String, _>("owner_name"),
            row.get::<i64, _>("turns"),
            row.get::<i64, _>("sessions"),
            row.get::<i64, _>("changing"),
            row.get::<i64, _>("added"),
            row.get::<i64, _>("removed"),
            match row.get::<i64, _>("failed") {
                0 => String::new(),
                failed => format!("; verification failed in {failed}"),
            },
        ));
    }

    let kinds: Vec<(String, i64)> = sqlx::query_as(
        "SELECT category, count(*) FROM turn
         WHERE node_id = ANY($1) AND ended_at > $2 AND ended_at <= $3 AND category <> ''
         GROUP BY category ORDER BY count(*) DESC",
    )
    .bind(&nodes)
    .bind(from)
    .bind(to)
    .fetch_all(&state.pool)
    .await?;
    if !kinds.is_empty() {
        text.push_str("\n## What kind of work\n\n");
        for (category, count) in &kinds {
            text.push_str(&format!("- {category}: {count} turns\n"));
        }
    }

    let done = sqlx::query(
        "SELECT title, owner_name, node_name, files FROM turn
         WHERE node_id = ANY($1) AND ended_at > $2 AND ended_at <= $3 AND title <> '' AND files > 0
           AND reverted_at IS NULL
         ORDER BY seq DESC LIMIT 60",
    )
    .bind(&nodes)
    .bind(from)
    .bind(to)
    .fetch_all(&state.pool)
    .await?;
    if !done.is_empty() {
        text.push_str("\n## What was done\n\n");
        for row in &done {
            text.push_str(&format!(
                "- {} ({}, {})\n",
                row.get::<String, _>("title"),
                row.get::<String, _>("owner_name"),
                row.get::<String, _>("node_name"),
            ));
        }
    }

    let delivered = sqlx::query(
        "SELECT title, state, submitter_name, decided_by_name, node_name FROM delivery
         WHERE node_id = ANY($1) AND updated_at > $2 AND updated_at <= $3 ORDER BY seq DESC LIMIT 100",
    )
    .bind(&nodes)
    .bind(from)
    .bind(to)
    .fetch_all(&state.pool)
    .await?;
    let merged = delivered
        .iter()
        .filter(|row| row.get::<String, _>("state") == "merged")
        .count();
    if !delivered.is_empty() {
        text.push_str("\n## Deliveries\n\n");
        for row in &delivered {
            let state_text: String = row.get("state");
            text.push_str(&format!(
                "- {} — {}{} ({})\n",
                row.get::<String, _>("title"),
                state_text,
                match row.get::<Option<String>, _>("decided_by_name") {
                    Some(by) if state_text == "merged" => format!(", approved by {by}"),
                    _ => String::new(),
                },
                row.get::<String, _>("submitter_name"),
            ));
        }
    }

    let deployed = sqlx::query(
        "SELECT d.kind, d.version, d.state, d.account_name, n.name AS node_name FROM deployment d
         JOIN node n ON n.id = d.node_id
         WHERE d.node_id = ANY($1) AND d.created_at > $2 AND d.created_at <= $3 ORDER BY d.seq DESC LIMIT 100",
    )
    .bind(&nodes)
    .bind(from)
    .bind(to)
    .fetch_all(&state.pool)
    .await?;
    if !deployed.is_empty() {
        text.push_str("\n## Deployments\n\n");
        for row in &deployed {
            text.push_str(&format!(
                "- {}: {} {} — {} ({})\n",
                row.get::<String, _>("node_name"),
                row.get::<String, _>("kind"),
                row.get::<String, _>("version"),
                row.get::<String, _>("state"),
                row.get::<String, _>("account_name"),
            ));
        }
    }

    // What the project learned: only where the caller reads the memory.
    let asker = Asker::Person(Box::new(me.clone()));
    let readable: Vec<Uuid> = nodes
        .iter()
        .copied()
        .filter(|id| memory::may_read(&asker, &snapshot, *id, meta.now))
        .collect();
    let learned: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, summary, author_name FROM memory_entry
         WHERE node_id = ANY($1) AND status = 'active' AND created_at > $2 AND created_at <= $3
         ORDER BY seq DESC LIMIT 60",
    )
    .bind(&readable)
    .bind(from)
    .bind(to)
    .fetch_all(&state.pool)
    .await?;
    if !learned.is_empty() {
        text.push_str("\n## Written to the shared memory\n\n");
        for (kind, summary, by) in &learned {
            text.push_str(&format!("- [{kind}] {summary} ({by})\n"));
        }
    }

    Ok(axum::Json(json!({
        "from": rfc3339(from),
        "to": rfc3339(to),
        "turns": turns,
        "merged": merged,
        "deployments": deployed.len(),
        "remembered": learned.len(),
        "markdown": text,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivery(title: &str, categories: &[(&str, i64)]) -> Value {
        json!({
            "title": title, "by": "ann", "approved_by": "bo",
            "turns": categories.iter().map(|(category, files)| json!({ "category": category, "files": files })).collect::<Vec<_>>(),
        })
    }

    #[test]
    fn a_delivery_is_what_most_of_its_changing_turns_were() {
        assert_eq!(
            category_of(&delivery("x", &[("fix", 2), ("feature", 1), ("fix", 1)])),
            "fix"
        );
        // A turn that changed nothing says nothing about the delivery.
        assert_eq!(
            category_of(&delivery("x", &[("investigation", 0), ("feature", 3)])),
            "feature"
        );
        assert_eq!(category_of(&delivery("x", &[("", 4)])), "");
        // As many of one as of another: the first in the list.
        assert_eq!(
            category_of(&delivery("x", &[("fix", 1), ("feature", 1)])),
            "feature"
        );
        assert_eq!(
            category_of(&delivery(
                "x",
                &[
                    ("config", 1),
                    ("config", 1),
                    ("refactor", 1),
                    ("refactor", 1),
                    ("fix", 1)
                ]
            )),
            "refactor"
        );
        assert_eq!(category_of(&json!({ "title": "x" })), "");
    }

    #[test]
    fn release_notes_group_deliveries_under_what_they_were() {
        let found = json!({
            "from": "1.0", "to": "1.1", "by_commit": true,
            "deliveries": [
                delivery("Search by plate", &[("feature", 2)]),
                delivery("Totals rounded twice", &[("fix", 1)]),
                delivery("Tidy the importer", &[("refactor", 1)]),
                delivery("Something untitled work", &[]),
            ],
        });
        let text = notes("shop", &found);
        assert!(text.starts_with("# shop: 1.0 → 1.1\n"));
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {text}"))
        };
        assert!(at("## New") < at("- Search by plate (ann, approved by bo)"));
        assert!(at("- Search by plate") < at("## Fixed"));
        assert!(at("## Fixed") < at("- Totals rounded twice"));
        assert!(at("## Changed inside") < at("- Tidy the importer"));
        assert!(at("## Other") < at("- Something untitled work"));
        assert!(!text.contains("not found as merges"));

        let none = notes(
            "shop",
            &json!({ "from": "a", "to": "b", "by_commit": false, "deliveries": [] }),
        );
        assert!(none.contains("Nothing was delivered"));
    }
}
