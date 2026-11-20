//! The operations of extension modules, as tools: each one a module says
//! an AI may be let do is a tool of its own, named `ext_<module>_<operation>`
//! and told what the operation declares (SPEC §18).
//!
//! A call asks for the operation like any other — as that session's AI,
//! under the operation's own capability on the node, waiting for a person
//! where the node's policy says so. Nothing here decides a permission.

use pilottree_proto::extension::Manifest;
use pilottree_proto::message::ToolError;
use serde_json::{Map, Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::{find_node, follow, said, text_of, tool, wrong};
use crate::error::ApiError;
use crate::extensions;
use crate::operations::{self, Asked, Asker};
use crate::state::AppState;

fn name_of(manifest: &Manifest, operation: &str) -> String {
    format!("ext_{}_{operation}", manifest.extension.id)
}

async fn installed(state: &AppState) -> Result<Vec<Manifest>, ApiError> {
    let rows = sqlx::query("SELECT manifest FROM extension ORDER BY id")
        .fetch_all(&state.pool)
        .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            serde_json::from_value(row.get::<sqlx::types::Json<Value>, _>("manifest").0).ok()
        })
        .collect())
}

/// The tools, as `tools/list` gives them: what is installed right now.
pub(super) async fn list(state: &AppState) -> Vec<Value> {
    let mut tools = Vec::new();
    for manifest in installed(state).await.unwrap_or_default() {
        for operation in manifest.operations.iter().filter(|operation| operation.ai) {
            let reads = operation.class == "read";
            let mut properties = Map::new();
            properties.insert(
                "node".to_owned(),
                json!({ "type": "string", "description": format!(
                    "The node to do it to: its path as node_list shows it, or its id. A node of the kind {}.",
                    operation.node_types.join(" or ")
                ) }),
            );
            let mut required = vec!["node"];
            if !reads {
                properties.insert(
                    "reason".to_owned(),
                    json!({ "type": "string", "description": "What this is for, in a sentence. A person who is asked to approve reads it." }),
                );
                required.push("reason");
            }
            for param in &operation.params {
                let mut schema = match param.kind.as_str() {
                    "number" => json!({ "type": "number" }),
                    "boolean" => json!({ "type": "boolean" }),
                    "choice" => json!({ "type": "string", "enum": param.choices }),
                    _ => json!({ "type": "string" }),
                };
                if !param.label.is_empty() {
                    schema["description"] = json!(param.label);
                }
                properties.insert(param.key.clone(), schema);
                if param.required {
                    required.push(&param.key);
                }
            }
            let waits = if reads {
                ""
            } else {
                " May wait for a person's approval."
            };
            let description = format!(
                "{}. {} An operation of the module \"{}\".{waits}",
                operation.name.trim_end_matches('.'),
                operation.description,
                manifest.extension.name
            );
            tools.push(tool(
                &name_of(&manifest, &operation.key),
                &description,
                Value::Object(properties),
                &required,
            ));
        }
    }
    tools
}

/// Answers a call of one of these tools; `None` when the name is none of them.
pub(super) async fn call(
    state: &AppState,
    snapshot: &pilottree_core::authz::Snapshot,
    asker: &Asker,
    this: Uuid,
    name: &str,
    arguments: &Value,
) -> Option<Result<Value, ToolError>> {
    if !name.starts_with("ext_") {
        return None;
    }
    let internal = |error: ApiError| ToolError {
        code: -32603,
        message: error.message,
    };
    let found = match installed(state).await {
        Ok(manifests) => manifests.into_iter().find_map(|manifest| {
            let operation = manifest
                .operations
                .iter()
                .find(|operation| operation.ai && name_of(&manifest, &operation.key) == name)?
                .clone();
            Some((manifest.capability(&operation.key), operation))
        }),
        Err(error) => return Some(Err(internal(error))),
    };
    let (capability, operation) = found?;
    let answer = async {
        let target = text_of(arguments, "node")?;
        let purpose = arguments["reason"].as_str().unwrap_or_default().to_owned();
        if purpose.trim().is_empty() && operation.class != "read" {
            return Err(wrong("`reason` is needed: say what this is for"));
        }
        let node = match find_node(state, snapshot, asker.actor(), target)
            .await
            .map_err(internal)?
        {
            Ok(node) => node,
            Err(why) => return Ok(said(why, true)),
        };
        let mut params = arguments.as_object().cloned().unwrap_or_default();
        params.remove("node");
        params.remove("reason");
        let action = {
            let mut conn = state
                .pool
                .acquire()
                .await
                .map_err(|error| internal(error.into()))?;
            match extensions::action_for(&mut conn, node, &capability, &params).await {
                Ok(action) => action,
                Err(error) => return Ok(said(format!("Not done: {}.", error.message), true)),
            }
        };
        let asked = Asked {
            node,
            capability,
            action,
            purpose,
            request_key: None,
            deployment: None,
            approved: None,
            lock: true,
        };
        let answer = match operations::ask(state, asker, asked).await {
            Ok(answer) => answer,
            Err(error) => return Ok(said(format!("Not done: {}.", error.message), true)),
        };
        state.calls.waits_on(this, answer.id);
        follow(state, answer.id).await.map_err(internal)
    };
    Some(answer.await)
}
