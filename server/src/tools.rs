//! PilotTree's tools, as the AI of a session sees them: the answers to
//! the `tools/list` and `tools/call` a machine passes on from a session's
//! runtime.
//!
//! A tool does nothing a person could not ask for through the console: it
//! asks for an operation, as that session's AI, and reports what became of
//! it. A call that needs a person's approval waits for it — and says so,
//! rather than fail, when the wait is long.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration as StdDuration;

use data_encoding::BASE64;
use pilottree_core::authz::{Actor, Effect, NodeId, Request, Snapshot, VIEW, Verdict};
use pilottree_core::builtin::cap;
use pilottree_proto::message::{Down, ToolError};
use pilottree_proto::operation::{Action, MAX_LOG_LINES, MAX_READ_BYTES};
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

mod browsing;
mod knowledge;
mod modules;

use crate::deploy;
use crate::error::{ApiError, ApiResult};
use crate::operations::{self, Asked, Asker, ENDED};
use crate::state::AppState;

/// How long a call waits for a person's approval before it says "still
/// waiting". A runtime gives a tool that is silent about half an hour.
const PATIENCE: StdDuration = StdDuration::from_secs(20 * 60);
/// The most of what a program printed that an AI is handed back.
const MAX_TEXT: usize = 60_000;

/// A call that is being answered: which machine asked, how to stop
/// answering, and the operation it is waiting on.
struct Pending {
    agent: Uuid,
    abort: tokio::task::AbortHandle,
    operation: Option<Uuid>,
}

/// The tool calls this process has yet to answer.
#[derive(Default)]
pub struct Calls {
    pending: Mutex<HashMap<Uuid, Pending>>,
}

impl Calls {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Pending>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn waits_on(&self, call: Uuid, operation: Uuid) {
        if let Some(pending) = self.lock().get_mut(&call) {
            pending.operation = Some(operation);
        }
    }
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": properties, "required": required, "additionalProperties": false },
    })
}

/// The tools, as `tools/list` gives them: PilotTree's own, and one for
/// each operation of an installed extension module that an AI may be let do.
pub async fn list_for(state: &AppState) -> Value {
    let mut all = list();
    if let Some(tools) = all["tools"].as_array_mut() {
        tools.extend(modules::list(state).await);
    }
    all
}

/// PilotTree's own tools.
#[must_use]
pub fn list() -> Value {
    let node = json!({ "type": "string", "description": "The node to act on: its path as node_list shows it, or its id." });
    let reason = json!({ "type": "string", "description": "What this is for, in a sentence. A person who is asked to approve reads it." });
    let mut tools = vec![
        tool(
            "node_list",
            "The nodes of this project you may see, with what you may do on each and the machine behind it. Start here.",
            json!({}),
            &[],
        ),
        tool(
            "server_exec",
            "Run a program on the machine behind a node. `argv` is the program and its arguments as a list: no shell reads it, so there are no pipes, quotes or variables unless you run a shell yourself (which a person will look at twice). May wait for a person's approval.",
            json!({
                "node": node, "reason": reason,
                "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "cwd": { "type": "string", "description": "An absolute path. Empty: the machine's own choice." },
                "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 3600 },
            }),
            &["node", "argv", "reason"],
        ),
        tool(
            "server_read_file",
            "Read a file on the machine behind a node, by its absolute path.",
            json!({ "node": node, "path": { "type": "string" }, "max_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_READ_BYTES } }),
            &["node", "path"],
        ),
        tool(
            "server_write_file",
            "Write a file on the machine behind a node: the whole content, replacing what is there. May wait for a person's approval.",
            json!({ "node": node, "reason": reason, "path": { "type": "string" }, "content": { "type": "string" } }),
            &["node", "path", "content", "reason"],
        ),
        tool(
            "service_restart",
            "Restart the service a node stands for. May wait for a person's approval.",
            json!({ "node": node, "reason": reason }),
            &["node", "reason"],
        ),
        tool(
            "service_start",
            "Start the service a node stands for. May wait for a person's approval.",
            json!({ "node": node, "reason": reason }),
            &["node", "reason"],
        ),
        tool(
            "service_stop",
            "Stop the service a node stands for. May wait for a person's approval.",
            json!({ "node": node, "reason": reason }),
            &["node", "reason"],
        ),
        tool(
            "service_logs",
            "The last lines of the log of the service a node stands for.",
            json!({ "node": node, "lines": { "type": "integer", "minimum": 1, "maximum": MAX_LOG_LINES } }),
            &["node"],
        ),
        tool(
            "deploy_run",
            "Deploy a version to a node with the node's own deployment commands: they run, the result is checked, and a failure is rolled back. Returns at once; follow it with deploy_status.",
            json!({ "node": node, "reason": reason, "version": { "type": "string" } }),
            &["node", "version", "reason"],
        ),
        tool(
            "deploy_rollback",
            "Put the version that was live before the current one back on a node. Returns at once; follow it with deploy_status.",
            json!({ "node": node, "reason": reason }),
            &["node", "reason"],
        ),
        tool(
            "deploy_status",
            "What is live on a node, and how its last deployments went.",
            json!({ "node": node }),
            &["node"],
        ),
        tool(
            "operation_wait",
            "Keep waiting for an operation that was still waiting for approval, or still running, when a call returned.",
            json!({ "operation": { "type": "string" } }),
            &["operation"],
        ),
    ];
    tools.extend(knowledge::list());
    tools.extend(browsing::list());
    json!({ "tools": tools })
}

fn said(text: impl Into<String>, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": is_error })
}

/// A call that is wrong in itself: an unknown tool, an argument missing.
fn wrong(message: impl Into<String>) -> ToolError {
    ToolError {
        code: -32602,
        message: message.into(),
    }
}

fn text_of<'a>(arguments: &'a Value, name: &str) -> Result<&'a str, ToolError> {
    arguments[name]
        .as_str()
        .ok_or_else(|| wrong(format!("`{name}` is needed, as text")))
}

fn number_of(arguments: &Value, name: &str, default: u32, max: u32) -> Result<u32, ToolError> {
    match &arguments[name] {
        Value::Null => Ok(default),
        value => value
            .as_u64()
            .and_then(|number| u32::try_from(number).ok())
            .filter(|number| (1..=max).contains(number))
            .ok_or_else(|| wrong(format!("`{name}` is a number from 1 to {max}"))),
    }
}

/// Every node, with its path from the root.
pub(crate) async fn paths(conn: &mut PgConnection) -> ApiResult<Vec<(Uuid, String, PgRow)>> {
    let rows = sqlx::query(
        "SELECT id, parent_id, name, type, node_environment(id) AS environment, node_is_production(id) AS production
         FROM node ORDER BY sort_order, name",
    )
    .fetch_all(conn)
    .await?;
    let by_id: HashMap<Uuid, (Option<Uuid>, String)> = rows
        .iter()
        .map(|row| (row.get("id"), (row.get("parent_id"), row.get("name"))))
        .collect();
    let path_of = |mut id: Uuid| {
        let mut parts = Vec::new();
        // No deeper than the tree can be.
        for _ in 0..=by_id.len() {
            let Some((parent, name)) = by_id.get(&id) else {
                break;
            };
            parts.push(name.as_str());
            match parent {
                Some(parent) => id = *parent,
                None => break,
            }
        }
        parts.reverse();
        parts.join("/")
    };
    let mut listed: Vec<(Uuid, String, PgRow)> = rows
        .into_iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            (id, path_of(id), row)
        })
        .collect();
    listed.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(listed)
}

fn sees(snapshot: &Snapshot, actor: Actor, node: Uuid, now: time::OffsetDateTime) -> bool {
    let request = Request {
        actor,
        node: NodeId(node),
        capability: VIEW,
        now,
    };
    snapshot
        .evaluate(&request)
        .is_ok_and(|decision| decision.is_allowed())
}

/// The node an AI names, if it may see it. What it may not see does not
/// exist, as far as it is told.
async fn find_node(
    state: &AppState,
    snapshot: &Snapshot,
    actor: Actor,
    named: &str,
) -> ApiResult<Result<Uuid, String>> {
    let mut conn = state.pool.acquire().await?;
    let now = state.now();
    let named = named.trim().trim_matches('/');
    let all = paths(&mut conn).await?;
    let found = all.iter().find(|(id, path, _)| {
        named.parse::<Uuid>().is_ok_and(|asked| asked == *id)
            || path == named
            // Without the root's own name in front.
            || path.split_once('/').is_some_and(|(_, rest)| rest == named)
    });
    let missing =
        || format!("there is no node `{named}` that you may see; node_list shows those there are");
    let Some((id, path, _)) = found else {
        return Ok(Err(missing()));
    };
    if sees(snapshot, actor, *id, now) {
        return Ok(Ok(*id));
    }
    // Hidden from the AI by an emergency stop, on a node its owner sees:
    // say that, rather than that the node is not there.
    let request = Request {
        actor,
        node: NodeId(*id),
        capability: VIEW,
        now,
    };
    let stopped = match (actor, snapshot.evaluate(&request)) {
        (Actor::Ai { owner }, Ok(decision)) => match &decision.capability {
            Verdict::Ai(verdict) if sees(snapshot, Actor::Human(owner), *id, now) => {
                verdict.halted_at
            }
            _ => None,
        },
        _ => None,
    };
    Ok(Err(match stopped {
        Some(_) => format!(
            "an emergency stop is in force on {path} or above it: no AI acts there until a person lifts it"
        ),
        None => missing(),
    }))
}

async fn node_list(state: &AppState, snapshot: &Snapshot, actor: Actor) -> ApiResult<String> {
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    let mut lines = Vec::new();
    for (id, path, row) in paths(&mut conn).await? {
        if !sees(snapshot, actor, id, now) {
            continue;
        }
        let mut may = Vec::new();
        for capability in [
            cap::READ,
            cap::EXEC,
            cap::WRITE,
            cap::SERVICE_CONTROL,
            cap::DEPLOY_SCRIPT,
        ] {
            let request = Request {
                actor,
                node: NodeId(id),
                capability,
                now,
            };
            match snapshot
                .decide_operation(&request, None)
                .map(|decision| decision.effect)
            {
                Ok(Effect::Allow) => may.push(capability.to_owned()),
                Ok(Effect::Approval) => may.push(format!("{capability} (a person is asked first)")),
                _ => {}
            }
        }
        let machine = operations::machine_of(&mut conn, id).await?;
        let behind = match &machine {
            Some(machine) if machine.exec.is_some() => format!("machine {}", machine.name),
            Some(machine) => format!("machine {} (takes no operations)", machine.name),
            None => "no machine".to_owned(),
        };
        let service = operations::service_of(&mut conn, id)
            .await?
            .map_or_else(String::new, |(manager, name)| {
                format!(" · service {name} ({manager})")
            });
        let kind: String = row.get("type");
        let environment = row
            .get::<Option<String>, _>("environment")
            .map_or_else(String::new, |environment| format!(", {environment}"));
        lines.push(format!(
            "{path} — {kind}{environment} — {behind}{service} — you may: {}",
            if may.is_empty() {
                "look only".to_owned()
            } else {
                may.join(", ")
            }
        ));
    }
    Ok(if lines.is_empty() {
        "You may see no node of this project.".to_owned()
    } else {
        lines.join("\n")
    })
}

fn clip(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    // The end is what matters of what a program printed.
    let mut start = text.len() - MAX_TEXT;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "[… the first {start} bytes are left out …]\n{}",
        &text[start..]
    )
}

/// What an AI is told of an operation that has ended.
async fn told(state: &AppState, row: &PgRow) -> Value {
    let id: Uuid = row.get("id");
    let ended: String = row.get("state");
    let reason: String = row.get("reason");
    match ended.as_str() {
        "done" => {
            let output = operations::output(state, row).await;
            let text = match row.get::<String, _>("kind").as_str() {
                "read_file" => {
                    let bytes = output["content"]
                        .as_str()
                        .and_then(|content| BASE64.decode(content.as_bytes()).ok())
                        .unwrap_or_default();
                    clip(&String::from_utf8_lossy(&bytes))
                }
                "write_file" => "written".to_owned(),
                // What the module said it came to, then what there is to read.
                "extension" => {
                    let stdout = output["stdout"].as_str().unwrap_or_default();
                    clip(format!("{reason}\n{stdout}").trim())
                }
                _ => {
                    let (stdout, stderr) = (
                        output["stdout"].as_str().unwrap_or_default(),
                        output["stderr"].as_str().unwrap_or_default(),
                    );
                    let exit = row.get::<Option<i32>, _>("exit_code");
                    let mut text =
                        exit.map_or_else(String::new, |code| format!("exit code {code}\n"));
                    if !stdout.is_empty() {
                        text.push_str(&clip(stdout));
                    }
                    if !stderr.is_empty() {
                        text.push_str("\n--- standard error ---\n");
                        text.push_str(&clip(stderr));
                    }
                    text
                }
            };
            let cut = if row.get::<bool, _>("truncated") {
                "\n[more was there than the machine sent back]"
            } else {
                ""
            };
            let failed = row
                .get::<Option<i32>, _>("exit_code")
                .is_some_and(|code| code != 0);
            said(format!("{text}{cut}"), failed)
        }
        "denied" => said(
            format!(
                "Denied by {}{}. Do not ask again for the same thing; say what was denied and stop, or do it another way.",
                row.get::<Option<String>, _>("decided_by_name")
                    .unwrap_or_default(),
                match row.get::<String, _>("decision_note").as_str() {
                    "" => String::new(),
                    note => format!(": {note}"),
                }
            ),
            true,
        ),
        "refused" => said(format!("Not done: {reason}."), true),
        "expired" => said("Nobody approved this in time, so it was not done.", true),
        "cancelled" => said(format!("It was stopped: {reason}."), true),
        "failed" | "lost" => said(format!("It failed: {reason}."), true),
        "waiting" => said(
            format!(
                "This waits for a person's approval and has not been decided yet (operation {id}). \
                 It is still in their queue: call operation_wait with this id to keep waiting. \
                 Do not ask for the same thing again — that would be a second request."
            ),
            false,
        ),
        _ => said(
            format!(
                "This is still running on the machine (operation {id}). Call operation_wait with this id for how it ends."
            ),
            false,
        ),
    }
}

/// Waits for an operation as long as a call may, and reports it.
async fn follow(state: &AppState, id: Uuid) -> ApiResult<Value> {
    let mut gone = ENDED.to_vec();
    gone.extend(["accepted", "sent", "running"]);
    let row = operations::wait(state, id, &gone, PATIENCE).await?;
    if row.get::<String, _>("state") == "waiting" {
        return Ok(told(state, &row).await);
    }
    let given = u64::try_from(row.get::<i32, _>("timeout_seconds")).unwrap_or(120) + 60;
    let row = operations::wait(
        state,
        id,
        &ENDED,
        StdDuration::from_secs(given).min(PATIENCE),
    )
    .await?;
    Ok(told(state, &row).await)
}

async fn deploy_status(state: &AppState, node: Uuid) -> ApiResult<String> {
    let mut conn = state.pool.acquire().await?;
    if deploy::definition_of(&mut conn, node).await?.is_none() {
        return Ok("Nobody has said how this node is deployed.".to_owned());
    }
    let live = deploy::live_version(&mut conn, node).await?;
    let mut text = format!(
        "Live: {}\n",
        live.as_deref()
            .unwrap_or("nothing deployed through PilotTree yet")
    );
    if let Some((_, name, environment)) = deploy::stage_before(&mut conn, node).await? {
        text.push_str(&format!(
            "A version goes to {name} ({environment}) before it comes here.\n"
        ));
    }
    let rows = sqlx::query(
        "SELECT kind, version, state, step, detail, account_name, actor_type FROM deployment
         WHERE node_id = $1 ORDER BY seq DESC LIMIT 5",
    )
    .bind(node)
    .fetch_all(&mut *conn)
    .await?;
    for row in rows {
        let (kind, version, state_text, step, detail): (String, String, String, String, String) = (
            row.get("kind"),
            row.get("version"),
            row.get("state"),
            row.get("step"),
            row.get("detail"),
        );
        let at = if step.is_empty() {
            String::new()
        } else {
            format!(" (at: {step})")
        };
        text.push_str(&format!(
            "- {kind} of {version}: {state_text}{at}. {detail}\n"
        ));
    }
    Ok(text)
}

/// Answers one `tools/call`.
async fn call(
    state: &AppState,
    asker: &Asker,
    this: Uuid,
    name: &str,
    arguments: &Value,
) -> Result<Value, ToolError> {
    let internal = |error: ApiError| ToolError {
        code: -32603,
        message: error.message,
    };
    let snapshot = state.snapshot().await.map_err(internal)?;
    let actor = asker.actor();
    // What the project knows: the shared memory and the manual pages.
    if let Some(answer) = knowledge::call(state, &snapshot, asker, name, arguments).await {
        return answer;
    }
    // What its owner's own browser shows, and what is done in it.
    if let Some(answer) = browsing::call(state, &snapshot, asker, name, arguments).await {
        return answer;
    }

    // What an extension module does to a node.
    if let Some(answer) = modules::call(state, &snapshot, asker, this, name, arguments).await {
        return answer;
    }

    // The node, and what to ask of it.
    let target = |arguments: &Value| -> Result<String, ToolError> {
        text_of(arguments, "node").map(str::to_owned)
    };
    let purpose = arguments["reason"].as_str().unwrap_or_default().to_owned();
    let (capability, action, lock): (&'static str, Action, bool) = match name {
        "node_list" => {
            return node_list(state, &snapshot, actor)
                .await
                .map(|text| said(text, false))
                .map_err(internal);
        }
        "operation_wait" => {
            let id: Uuid = text_of(arguments, "operation")?
                .parse()
                .map_err(|_| wrong("`operation` is the id a call gave"))?;
            // Only its own: an operation asked for by this session.
            let own: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM operation WHERE id = $1 AND session_id = $2)",
            )
            .bind(id)
            .bind(match asker {
                Asker::Ai { session, .. } => Some(*session),
                Asker::Person(_) => None,
            })
            .fetch_one(&state.pool)
            .await
            .map_err(|error| internal(error.into()))?;
            if !own {
                return Ok(said("There is no such operation of this session.", true));
            }
            state.calls.waits_on(this, id);
            return follow(state, id).await.map_err(internal);
        }
        "deploy_status" | "deploy_run" | "deploy_rollback" => {
            let node = match find_node(state, &snapshot, actor, &target(arguments)?)
                .await
                .map_err(internal)?
            {
                Ok(node) => node,
                Err(why) => return Ok(said(why, true)),
            };
            if name == "deploy_status" {
                return deploy_status(state, node)
                    .await
                    .map(|text| said(text, false))
                    .map_err(internal);
            }
            let version = if name == "deploy_run" {
                Some(text_of(arguments, "version")?)
            } else {
                None
            };
            return Ok(
                match deploy::start(state, asker.clone(), node, version, &purpose).await {
                    Ok(id) => said(
                        format!(
                            "The deployment has begun (deployment {id}). It runs on its own: its steps, the check, and going back if it fails. Use deploy_status to see how it goes."
                        ),
                        false,
                    ),
                    Err(error) => said(format!("Not started: {}.", error.message), true),
                },
            );
        }
        "server_exec" => {
            let argv: Vec<String> = arguments["argv"]
                .as_array()
                .and_then(|argv| {
                    argv.iter()
                        .map(|arg| arg.as_str().map(str::to_owned))
                        .collect()
                })
                .ok_or_else(|| {
                    wrong("`argv` is the program and its arguments, as a list of text")
                })?;
            let action = Action::Exec {
                argv,
                cwd: arguments["cwd"].as_str().unwrap_or_default().to_owned(),
                stdin: String::new(),
                env: std::collections::BTreeMap::new(),
                secrets: Vec::new(),
                timeout_seconds: number_of(arguments, "timeout_seconds", 120, 3600)?,
            };
            (cap::EXEC, action, false)
        }
        "server_read_file" => {
            let action = Action::ReadFile {
                path: text_of(arguments, "path")?.to_owned(),
                max_bytes: number_of(arguments, "max_bytes", 200_000, MAX_READ_BYTES)?,
            };
            (cap::READ, action, false)
        }
        "server_write_file" => {
            let action = Action::WriteFile {
                path: text_of(arguments, "path")?.to_owned(),
                content: BASE64.encode(text_of(arguments, "content")?.as_bytes()),
                mode: None,
            };
            (cap::WRITE, action, false)
        }
        "service_restart" | "service_start" | "service_stop" | "service_logs" => {
            // Which service: what the node says it is on its machine.
            (
                if name == "service_logs" {
                    cap::READ
                } else {
                    cap::SERVICE_CONTROL
                },
                Action::Unknown,
                name != "service_logs",
            )
        }
        _ => return Err(wrong(format!("there is no tool `{name}`"))),
    };
    let node = match find_node(state, &snapshot, actor, &target(arguments)?)
        .await
        .map_err(internal)?
    {
        Ok(node) => node,
        Err(why) => return Ok(said(why, true)),
    };
    let action = if action == Action::Unknown {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(|error| internal(error.into()))?;
        let Some((manager, service)) = operations::service_of(&mut conn, node)
            .await
            .map_err(internal)?
        else {
            return Ok(said(
                "This node does not say which service it is on its machine: whoever manages it sets that on the node.",
                true,
            ));
        };
        match name {
            "service_logs" => Action::Logs {
                manager,
                name: service,
                lines: number_of(arguments, "lines", 200, MAX_LOG_LINES)?,
            },
            verb => Action::Service {
                manager,
                name: service,
                verb: verb.trim_start_matches("service_").to_owned(),
            },
        }
    } else {
        action
    };
    if purpose.trim().is_empty() && capability != cap::READ {
        return Err(wrong("`reason` is needed: say what this is for"));
    }
    let asked = Asked {
        node,
        capability: capability.to_owned(),
        action,
        purpose,
        request_key: None,
        deployment: None,
        approved: None,
        lock,
    };
    let answer = match operations::ask(state, asker, asked).await {
        Ok(answer) => answer,
        Err(error) => return Ok(said(format!("Not done: {}.", error.message), true)),
    };
    state.calls.waits_on(this, answer.id);
    follow(state, answer.id).await.map_err(internal)
}

/// The session a machine says a call comes from, if it is one of that
/// machine's and is meant to be running.
async fn asker_of(state: &AppState, agent: Uuid, session: Uuid) -> ApiResult<Option<Asker>> {
    let row = sqlx::query(
        "SELECT s.owner_id, s.name, a.username FROM session s JOIN account a ON a.id = s.owner_id
         WHERE s.id = $1 AND s.agent_id = $2 AND s.desired = 'running' AND a.status = 'active'",
    )
    .bind(session)
    .bind(agent)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|row| Asker::Ai {
        owner: row.get("owner_id"),
        owner_name: row.get("username"),
        session,
        session_name: row.get("name"),
    }))
}

/// Takes a call a machine passed on. It is answered when it can be: the
/// connection it came on is not held up meanwhile.
pub fn take(
    state: &AppState,
    agent: Uuid,
    this: Uuid,
    session: Uuid,
    method: String,
    params: Value,
) {
    let answering = state.clone();
    let task = tokio::spawn(async move {
        let state = answering;
        let outcome: Result<Value, ToolError> = match asker_of(&state, agent, session).await {
            Err(error) => Err(ToolError {
                code: -32603,
                message: error.message,
            }),
            Ok(None) => Err(ToolError {
                code: -32000,
                message: "this session is not one PilotTree knows to be running on this machine"
                    .to_owned(),
            }),
            Ok(Some(asker)) => match method.as_str() {
                "tools/list" => Ok(list_for(&state).await),
                "tools/call" => match params["name"].as_str() {
                    Some(name) => call(&state, &asker, this, name, &params["arguments"]).await,
                    None => Err(wrong("a call names a tool")),
                },
                _ => Err(ToolError {
                    code: -32601,
                    message: "there is no such method".to_owned(),
                }),
            },
        };
        state.calls.lock().remove(&this);
        let (result, error) = match outcome {
            Ok(result) => (result, None),
            Err(error) => (Value::Null, Some(error)),
        };
        if let Some(sender) = state.agents.sender(agent) {
            let _ = sender
                .send(Down::ToolResult {
                    call: this,
                    result,
                    error,
                })
                .await;
        }
    });
    state.calls.lock().insert(
        this,
        Pending {
            agent,
            abort: task.abort_handle(),
            operation: None,
        },
    );
}

/// The runtime no longer waits for a call: neither does the server, and
/// what the call was waiting to have approved is withdrawn.
pub async fn cancel(state: &AppState, agent: Uuid, this: Uuid) -> ApiResult<()> {
    let pending = {
        let mut calls = state.calls.lock();
        match calls.get(&this) {
            Some(pending) if pending.agent == agent => calls.remove(&this),
            _ => None,
        }
    };
    let Some(pending) = pending else {
        return Ok(());
    };
    pending.abort.abort();
    if let Some(operation) = pending.operation {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM operation WHERE id = $1 AND state = 'waiting')",
        )
        .bind(operation)
        .fetch_one(&state.pool)
        .await?;
        if waiting {
            let permit = crate::authz::Permit::system(crate::authz::Via::System);
            operations::cancel(
                state,
                &permit,
                operation,
                "the session stopped waiting for it",
            )
            .await?;
        }
    }
    Ok(())
}

/// A machine's connection ended: its calls will not be answered.
pub fn agent_gone(state: &AppState, agent: Uuid) {
    state.calls.lock().retain(|_, pending| {
        if pending.agent == agent {
            pending.abort.abort();
            false
        } else {
            true
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_a_name_a_description_and_a_schema() {
        let listed = list();
        let tools = listed["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        // The five SPEC §8 names, among the rest.
        for needed in [
            "server_exec",
            "server_read_file",
            "server_write_file",
            "service_restart",
            "service_logs",
        ] {
            assert!(names.contains(&needed), "{needed}");
        }
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
        for tool in tools {
            assert!(
                tool["description"]
                    .as_str()
                    .is_some_and(|text| text.len() > 20)
            );
            assert_eq!(tool["inputSchema"]["type"], "object");
            let properties = tool["inputSchema"]["properties"].as_object().unwrap();
            for required in tool["inputSchema"]["required"].as_array().unwrap() {
                assert!(
                    properties.contains_key(required.as_str().unwrap()),
                    "{tool}"
                );
            }
        }
        // Whatever changes something says why.
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            let changes = [
                "server_exec",
                "server_write_file",
                "service_restart",
                "service_start",
                "service_stop",
                "deploy_run",
                "deploy_rollback",
            ];
            let required = tool["inputSchema"]["required"].as_array().unwrap();
            assert_eq!(
                required.contains(&json!("reason")),
                changes.contains(&name),
                "{name}"
            );
        }
    }

    #[test]
    fn arguments_are_what_they_must_be() {
        let arguments =
            json!({ "path": "/etc/hostname", "lines": 50, "big": 9_999_999, "word": "ten" });
        assert_eq!(text_of(&arguments, "path").unwrap(), "/etc/hostname");
        assert!(text_of(&arguments, "lines").is_err());
        assert!(text_of(&arguments, "missing").is_err());
        assert_eq!(number_of(&arguments, "lines", 200, 5000).unwrap(), 50);
        assert_eq!(number_of(&arguments, "missing", 200, 5000).unwrap(), 200);
        assert!(number_of(&arguments, "big", 200, 5000).is_err());
        assert!(number_of(&arguments, "word", 200, 5000).is_err());
    }

    #[test]
    fn a_long_output_keeps_its_end() {
        let long = format!("{}THE END", "x".repeat(MAX_TEXT * 2));
        let clipped = clip(&long);
        assert!(clipped.ends_with("THE END"));
        assert!(clipped.starts_with("[… the first"));
        assert!(clipped.len() < MAX_TEXT + 100);
        assert_eq!(clip("short"), "short");
    }
}
