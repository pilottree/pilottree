//! Operations: what a person or a session's AI has done on a machine
//! through PilotTree. One path for both (SPEC §8): ask, let the core
//! decide, wait for a person where it says so, send the machine a signed
//! ticket, and keep what came of it.
//!
//! Nothing here decides a permission: `Snapshot::decide_operation` and
//! `Snapshot::check_approval` do. And nothing here is the last word: the
//! machine checks the ticket against its own configuration.

use std::path::PathBuf;
use std::time::Duration as StdDuration;

use pilottree_core::authz::{
    AccountId, Actor, Effect, NodeId, OperationDecision, OperationFacts, Refusal, Request,
    Snapshot, Verdict,
};
use pilottree_core::builtin::{cap, event};
use pilottree_proto::message::Down;
use pilottree_proto::operation::{
    Action, ActorKind, ExecLimits, OpResult, Outcome, Ticket, TicketActor, seal,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::{Permit, Principal, Via, effect_text, policy_text};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{events, settings};

/// How long a ticket is good for once it is issued.
const TICKET_SECONDS: i64 = 120;
/// How long after its time an operation the machine never spoke of again
/// is given up as lost.
const LOST_AFTER: Duration = Duration::minutes(15);

/// Who asks for an operation.
#[derive(Clone, Debug)]
pub enum Asker {
    Person(Box<Principal>),
    /// The AI of a person's session. The machine vouched for the session.
    Ai {
        owner: Uuid,
        owner_name: String,
        session: Uuid,
        session_name: String,
    },
}

impl Asker {
    #[must_use]
    pub fn actor(&self) -> Actor {
        match self {
            Asker::Person(me) => me.actor(),
            Asker::Ai { owner, .. } => Actor::Ai {
                owner: AccountId(*owner),
            },
        }
    }

    #[must_use]
    pub fn permit(&self) -> Permit {
        match self {
            Asker::Person(me) => me.permit_asking(),
            Asker::Ai { owner, session, .. } => Permit::ai(*owner, *session),
        }
    }

    #[must_use]
    pub fn account(&self) -> Uuid {
        match self {
            Asker::Person(me) => me.account,
            Asker::Ai { owner, .. } => *owner,
        }
    }

    fn name(&self) -> &str {
        match self {
            Asker::Person(me) => &me.username,
            Asker::Ai { owner_name, .. } => owner_name,
        }
    }

    fn is_ai(&self) -> bool {
        matches!(self, Asker::Ai { .. })
    }

    fn via(&self) -> Via {
        match self {
            Asker::Person(me) => me.origin.via,
            Asker::Ai { .. } => Via::Mcp,
        }
    }
}

/// What is asked.
#[derive(Clone, Debug)]
pub struct Asked {
    pub node: Uuid,
    pub capability: String,
    pub action: Action,
    /// Why, in the asker's words.
    pub purpose: String,
    /// The asker's own name for the request: asking twice with the same
    /// name is asking once.
    pub request_key: Option<String>,
    /// The deployment it is a step of, and which step.
    pub deployment: Option<(Uuid, &'static str)>,
    /// Already approved, as part of something a person approved.
    pub approved: Option<(Uuid, String)>,
    /// Nothing else that holds the node's lock may be with the machine
    /// while this is.
    pub lock: bool,
}

/// What became of asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub id: Uuid,
    /// The operation's state right after asking: `waiting`, `sent`,
    /// `refused`, `failed`.
    pub state: String,
    pub code: String,
    pub reason: String,
}

/// What someone asks to have done, before it is about one node: the kind
/// of thing and what it takes. Said to the API for one node, and kept for
/// a batch that does the same to several.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Wanted {
    /// `exec`, `read_file`, `write_file`, `service`, `logs`, or
    /// `extension`: an operation of an extension module.
    pub kind: String,
    /// For `extension`: the operation, by its capability
    /// (`ext.<module>.<operation>`), and what it is told.
    pub operation: String,
    pub params: serde_json::Map<String, Value>,
    pub argv: Vec<String>,
    pub cwd: String,
    pub timeout_seconds: Option<u32>,
    pub path: String,
    /// What a file is to hold, as text.
    pub content: String,
    /// `start`, `stop`, `restart`.
    pub verb: String,
    pub lines: Option<u32>,
    pub purpose: String,
    pub request_key: Option<String>,
}

/// What a request comes to on one node: the capability it is done under,
/// the action, and whether it is one thing at a time to the node.
pub async fn wanted(
    state: &AppState,
    node: Uuid,
    wanted: &Wanted,
) -> ApiResult<(String, Action, bool)> {
    use pilottree_proto::operation::{MAX_LOG_LINES, MAX_READ_BYTES};

    let service = || async {
        let mut conn = state.pool.acquire().await?;
        service_of(&mut conn, node).await?.ok_or_else(|| {
            ApiError::conflict(
                "no_service",
                "this node does not say which service it is on its machine",
            )
        })
    };
    let (capability, action, lock): (&str, Action, bool) = match wanted.kind.as_str() {
        "extension" => {
            let mut conn = state.pool.acquire().await?;
            let action =
                crate::extensions::action_for(&mut conn, node, &wanted.operation, &wanted.params)
                    .await?;
            // One thing at a time to a node, of what a module does to it.
            (wanted.operation.as_str(), action, true)
        }
        "exec" => (
            cap::EXEC,
            Action::Exec {
                argv: wanted.argv.clone(),
                cwd: wanted.cwd.clone(),
                stdin: String::new(),
                env: std::collections::BTreeMap::new(),
                secrets: Vec::new(),
                timeout_seconds: wanted.timeout_seconds.unwrap_or(120),
            },
            false,
        ),
        "read_file" => (
            cap::READ,
            Action::ReadFile {
                path: wanted.path.clone(),
                max_bytes: MAX_READ_BYTES,
            },
            false,
        ),
        "write_file" => (
            cap::WRITE,
            Action::WriteFile {
                path: wanted.path.clone(),
                content: data_encoding::BASE64.encode(wanted.content.as_bytes()),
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
                    verb: wanted.verb.clone(),
                },
                true,
            )
        }
        "logs" => {
            let (manager, name) = service().await?;
            let lines = wanted.lines.unwrap_or(200).min(MAX_LOG_LINES);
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
    Ok((capability.to_owned(), action, lock))
}

/// The machine that stands behind a node: its own agent, or the nearest
/// above it.
pub struct Machine {
    pub agent: Uuid,
    pub name: String,
    pub node: Uuid,
    pub exec: Option<ExecLimits>,
    pub local_halt: bool,
}

pub async fn machine_of(conn: &mut PgConnection, node: Uuid) -> ApiResult<Option<Machine>> {
    let row = sqlx::query(
        "WITH RECURSIVE up AS (
             SELECT id, parent_id, managed_by_agent, 0 AS depth FROM node WHERE id = $1
             UNION ALL
             SELECT n.id, n.parent_id, n.managed_by_agent, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
         )
         SELECT a.id, a.name, a.node_id, a.limits, a.local_halt
         FROM up JOIN agent a ON a.node_id = up.id OR a.id = up.managed_by_agent
         WHERE a.status = 'active' ORDER BY up.depth LIMIT 1",
    )
    .bind(node)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| {
        let limits: sqlx::types::Json<Value> = row.get("limits");
        Machine {
            agent: row.get("id"),
            name: row.get("name"),
            node: row.get("node_id"),
            exec: limits
                .0
                .get("exec")
                .and_then(|exec| serde_json::from_value(exec.clone()).ok()),
            local_halt: row.get("local_halt"),
        }
    }))
}

/// What a node is on its machine, as whoever manages the node wrote it in
/// the node's attributes: `{"service": {"manager": "container", "name": "web"}}`.
pub async fn service_of(
    conn: &mut PgConnection,
    node: Uuid,
) -> ApiResult<Option<(String, String)>> {
    let attrs: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT attrs FROM node WHERE id = $1")
            .bind(node)
            .fetch_optional(conn)
            .await?;
    Ok(attrs.and_then(|attrs| {
        let service = &attrs.0["service"];
        Some((
            service["manager"].as_str()?.to_owned(),
            service["name"].as_str()?.to_owned(),
        ))
    }))
}

/// In one line, for a list.
#[must_use]
pub fn summary(action: &Action) -> String {
    let text = match action {
        Action::Exec { argv, .. } => argv
            .iter()
            .map(|arg| {
                if arg.is_empty()
                    || arg
                        .chars()
                        .any(|c| c.is_whitespace() || "'\"\\$`".contains(c))
                {
                    format!("'{}'", arg.replace('\'', "'\\''"))
                } else {
                    arg.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
        Action::ReadFile { path, .. } => format!("read {path}"),
        Action::WriteFile { path, .. } => format!("write {path}"),
        Action::Service { name, verb, .. } => format!("{verb} {name}"),
        Action::Logs { name, lines, .. } => format!("last {lines} lines of {name}"),
        Action::Extension {
            extension,
            operation,
            target,
            params,
            ..
        } => {
            let told: Vec<String> = params
                .iter()
                .map(|(key, value)| match value {
                    Value::String(text) => format!("{key}={text}"),
                    other => format!("{key}={other}"),
                })
                .collect();
            format!(
                "{extension}: {operation} {} {}",
                target.name,
                told.join(" ")
            )
            .trim_end()
            .to_owned()
        }
        Action::Unknown => String::new(),
    };
    text.chars().take(500).collect()
}

/// What makes an operation one to look at twice. Decided by rule, never
/// by what the asker says of it (SPEC §7).
#[must_use]
pub fn risk(
    action: &Action,
    capability: &str,
    production: bool,
    ai: bool,
    classification: &[String],
) -> Vec<String> {
    let mut tags = Vec::new();
    if production {
        tags.push("production".to_owned());
    }
    if ai {
        tags.push("ai".to_owned());
    }
    match action {
        Action::Exec { argv, stdin, .. } => {
            let program = argv
                .first()
                .map_or("", |arg| arg.rsplit('/').next().unwrap_or(arg));
            if [
                "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "env", "xargs", "sudo", "su",
                "doas",
            ]
            .contains(&program)
            {
                // What it will really run is not what its first word says.
                tags.push("shell".to_owned());
            }
            if capability == cap::DEPLOY_SCRIPT {
                tags.push("deploy".to_owned());
            }
            if !stdin.is_empty() {
                // More is run than the arguments show.
                tags.push("stdin".to_owned());
            }
            let text = format!("{} \n{stdin}", argv.join(" "));
            tags.extend(second_look(&text).iter().map(|tag| (*tag).to_owned()));
        }
        Action::WriteFile { path, .. } => {
            tags.push("write".to_owned());
            tags.extend(
                second_look(path)
                    .iter()
                    .filter(|tag| PLACES.contains(tag))
                    .map(|tag| (*tag).to_owned()),
            );
        }
        Action::Service { .. } => tags.push("service".to_owned()),
        Action::ReadFile { .. }
        | Action::Logs { .. }
        | Action::Extension { .. }
        | Action::Unknown => {}
    }
    tags.extend(classification.iter().map(|tag| format!("data:{tag}")));
    tags
}

/// The tags of [`second_look`] that are about a place on the machine,
/// and so say something of a file written there too.
const PLACES: [&str; 4] = ["ssh-keys", "sudo-rules", "passwords", "schedules"];

/// What in a command's text deserves a second look from whoever is asked
/// to approve it, as tags the console puts into words. Found by looking
/// for a few well-known shapes, so it is a pointer and no more: a command
/// without a tag is not thereby harmless, and nothing is refused for one —
/// the whole text is there to read.
#[must_use]
pub fn second_look(text: &str) -> Vec<&'static str> {
    // (A space before it all: a shape that begins with one is found at
    // the very beginning too — `dd` as the program itself.)
    let lower = format!(" {}", text.to_lowercase());
    // A word is not found in the middle of another: `eval` not in
    // `retrieval`.
    let has = |words: &[&str]| {
        words.iter().any(|word| {
            lower.match_indices(word).any(|(at, _)| {
                !word.starts_with(|c: char| c.is_ascii_alphabetic())
                    || !lower[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
        })
    };
    let mut tags = Vec::new();
    // Handed to a shell through a pipe, or put where a shell takes its
    // commands from: `sh -c "$(curl …)"`, `bash <(curl …)`.
    let piped = has(&["| sh", "|sh", "| bash", "|bash", "| sudo", "|sudo"]);
    let put_in_place = has(&["$(curl", "$(wget", "<(curl", "<(wget", "`curl", "`wget"])
        && has(&["sh ", "bash ", "eval ", "source "]);
    if has(&["curl", "wget"]) && (piped || put_in_place) {
        tags.push("downloads");
    }
    if has(&[
        "base64 -d",
        "base64 --decode",
        "xxd -r",
        "eval ",
        "openssl enc -d",
    ]) {
        // What runs is not what can be read.
        tags.push("obscured");
    }
    if text.len() > 300
        && has(&[
            "python -c ",
            "python3 -c ",
            "perl -e ",
            "ruby -e ",
            "node -e ",
            "php -r ",
        ])
    {
        tags.push("inline");
    }
    for (words, tag) in [
        (&["rm -rf", "rm -fr", "rm -r "][..], "removes"),
        (&["mkfs", " dd ", "wipefs", "fdisk", "parted "], "disk"),
        (&["authorized_keys", "/.ssh/"], "ssh-keys"),
        (&["sudoers"], "sudo-rules"),
        (
            &["/etc/shadow", "/etc/passwd", "passwd ", "chpasswd"],
            "passwords",
        ),
        (
            &["crontab", "/etc/cron", "/var/spool/cron", "systemd/system/"],
            "schedules",
        ),
        (&["useradd", "adduser", "usermod", "userdel"], "users"),
    ] {
        if has(words) {
            tags.push(tag);
        }
    }
    tags
}

/// The command a rule about commands is matched against: only a command
/// someone typed or an AI composed. A node's own deployment commands were
/// written by whoever manages the node.
fn command_of<'a>(capability: &str, action: &'a Action) -> Option<&'a [String]> {
    match action {
        Action::Exec { argv, .. } if capability == cap::EXEC => Some(argv),
        _ => None,
    }
}

/// Why the answer is what it is, in words for whoever asked.
async fn explain(
    conn: &mut PgConnection,
    decision: &OperationDecision,
    capability: &str,
) -> ApiResult<String> {
    let mut names = std::collections::HashMap::new();
    for row in sqlx::query("SELECT id, name FROM node")
        .fetch_all(&mut *conn)
        .await?
    {
        names.insert(row.get::<Uuid, _>("id"), row.get::<String, _>("name"));
    }
    let name = |node: NodeId| {
        names
            .get(&node.0)
            .cloned()
            .unwrap_or_else(|| node.to_string())
    };
    if let Some(rule) = decision.rule.filter(|rule| rule.effect == decision.effect) {
        let pattern: Option<String> =
            sqlx::query_scalar("SELECT pattern FROM command_rule WHERE id = $1")
                .bind(rule.rule.0)
                .fetch_optional(&mut *conn)
                .await?;
        if rule.effect != Effect::Allow {
            return Ok(format!(
                "a rule about commands on {} ({}) says: {}",
                name(rule.node),
                pattern.unwrap_or_default(),
                if rule.effect == Effect::Deny {
                    "never"
                } else {
                    "only with a person's approval"
                },
            ));
        }
    }
    let view_missing = decision
        .base
        .view
        .as_ref()
        .is_some_and(|view| view.effect() != Effect::Allow);
    Ok(match &decision.base.capability {
        _ if view_missing => "this node may not be seen by whoever asked".to_owned(),
        Verdict::Human(resolution) => match resolution.effect {
            Effect::Allow => String::new(),
            Effect::Approval => {
                format!("`{capability}` on this node needs another person's approval")
            }
            Effect::Deny => format!("`{capability}` is not allowed on this node"),
        },
        Verdict::Ai(verdict) => {
            if let Some(node) = verdict.halted_at {
                format!(
                    "an emergency stop is in force on {}: no AI acts there until it is lifted",
                    name(node)
                )
            } else if !verdict.ai_usable {
                format!("`{capability}` is never for an AI")
            } else if verdict.owner.effect == Effect::Deny {
                format!("the owner of this session is not allowed `{capability}` on this node")
            } else if verdict.policy.effect == Effect::Deny {
                let node = verdict
                    .policy
                    .node
                    .map_or_else(|| "the project".to_owned(), name);
                format!(
                    "the AI policy of {node} is `{}`, which does not let an AI do this",
                    policy_text(verdict.policy.policy)
                )
            } else if verdict
                .ai_grant
                .as_ref()
                .is_some_and(|grant| grant.effect == Effect::Deny)
            {
                "a limit its owner placed on this AI denies it".to_owned()
            } else if verdict.owner.effect == Effect::Approval {
                format!(
                    "the owner of this session needs another person's approval for `{capability}` here, and so does their AI"
                )
            } else if verdict.policy.effect == Effect::Approval {
                let node = verdict
                    .policy
                    .node
                    .map_or_else(|| "the project".to_owned(), name);
                format!("by the AI policy of {node}, an AI asks a person first")
            } else {
                String::new()
            }
        }
    })
}

/// The people who may approve an operation, so that they can be told.
fn deciders(snapshot: &Snapshot, facts: &OperationFacts<'_>, now: OffsetDateTime) -> Vec<Uuid> {
    snapshot
        .data()
        .accounts
        .iter()
        .filter(|account| {
            snapshot
                .check_approval(Actor::Human(**account), facts, now)
                .is_ok()
        })
        .map(|account| account.0)
        .collect()
}

pub const COLUMNS: &str = "seq, id, node_id, node_name, agent_id, capability, kind, action, summary, actor_type,
    account_id, account_name, session_id, session_name, via, purpose, risk, request_key, deployment_id, step,
    decision, rule_id, state, expires_at, decided_by, decided_by_name, decided_at, decision_note, standing_id,
    created_at, sent_at, started_at, finished_at, outcome, code, reason, exit_code, truncated, output_ref,
    timeout_seconds, lock_key, output_expired_at";

pub async fn load(conn: &mut PgConnection, id: Uuid, lock: bool) -> ApiResult<PgRow> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM operation WHERE id = $1{suffix}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the operation"))
}

/// Who asked, as the core names them.
#[must_use]
pub fn requester(row: &PgRow) -> Actor {
    let account = AccountId(row.get("account_id"));
    if row.get::<String, _>("actor_type") == "ai" {
        Actor::Ai { owner: account }
    } else {
        Actor::Human(account)
    }
}

fn action_of(row: &PgRow) -> ApiResult<Action> {
    let action: sqlx::types::Json<Value> = row.get("action");
    serde_json::from_value(action.0).map_err(ApiError::internal)
}

/// What an event says of an operation: who, where, what — never what a
/// file holds or a program printed.
fn event_payload(row: &PgRow) -> Value {
    json!({
        "operation": row.get::<Uuid, _>("id"),
        "capability": row.get::<String, _>("capability"),
        "kind": row.get::<String, _>("kind"),
        "summary": row.get::<String, _>("summary"),
        "by": row.get::<String, _>("account_name"),
        "ai": row.get::<String, _>("actor_type") == "ai",
        "session": row.get::<Option<Uuid>, _>("session_id"),
        "purpose": row.get::<String, _>("purpose"),
        "risk": row.get::<Vec<String>, _>("risk"),
        "deployment": row.get::<Option<Uuid>, _>("deployment_id"),
    })
}

/// Asks for an operation. A row is kept whatever becomes of it.
#[allow(clippy::too_many_lines)]
pub async fn ask(state: &AppState, asker: &Asker, asked: Asked) -> ApiResult<Answer> {
    let now = state.now();
    asked
        .action
        .validate()
        .map_err(|reason| ApiError::bad_request("invalid_operation", reason))?;
    let purpose: String = asked.purpose.trim().chars().take(1000).collect();
    let capability = asked.capability.as_str();
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;

    if let Some(key) = &asked.request_key {
        if key.is_empty() || key.len() > 200 {
            return Err(ApiError::bad_request(
                "invalid_request_key",
                "the request's own name is 1 to 200 characters",
            ));
        }
        // Asked before under the same name: the same operation, not another.
        let earlier = sqlx::query("SELECT id, state, code, reason FROM operation WHERE account_id = $1 AND request_key = $2")
            .bind(asker.account())
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(row) = earlier {
            return Ok(Answer {
                id: row.get("id"),
                state: row.get("state"),
                code: row.get("code"),
                reason: row.get("reason"),
            });
        }
    }

    let node = sqlx::query("SELECT name, data_classification, node_is_production(id) AS production FROM node WHERE id = $1")
        .bind(asked.node)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("the node"))?;
    let request = Request {
        actor: asker.actor(),
        node: NodeId(asked.node),
        capability,
        now,
    };
    let command = command_of(capability, &asked.action);
    let decision = snapshot.decide_operation(&request, command)?;
    // A token narrows what its account may do, here as everywhere.
    let token_stops = match asker {
        Asker::Person(me) => !me.token_covers(&snapshot, asked.node, capability),
        Asker::Ai { .. } => false,
    };
    let effect = if token_stops {
        Effect::Deny
    } else {
        decision.effect
    };
    let machine = machine_of(&mut tx, asked.node).await?;

    // Why it goes no further, where it does not.
    let refusal: Option<(&'static str, String)> = if effect == Effect::Deny {
        let why = if token_stops {
            "this token does not reach that capability on this node".to_owned()
        } else {
            explain(&mut tx, &decision, capability).await?
        };
        Some(("forbidden", why))
    } else {
        match &machine {
            None => Some((
                "no_machine",
                "no machine with an agent stands behind this node".to_owned(),
            )),
            // A module's operation: the machine's word on it is whether it
            // has the module, not a capability its configuration lists.
            Some(machine) if matches!(asked.action, Action::Extension { .. }) => {
                let halted = (asker.is_ai() && machine.local_halt).then(|| (
                    "halted",
                    format!(
                        "an emergency stop is set on the machine {} itself: no AI acts there until it is lifted there",
                        machine.name
                    ),
                ));
                let Action::Extension {
                    extension, version, ..
                } = &asked.action
                else {
                    unreachable!("matched above")
                };
                crate::extensions::not_ready(
                    &mut tx,
                    machine.agent,
                    &machine.name,
                    extension,
                    version,
                )
                .await?
                .map(|why| ("not_allowed_here", why))
                .or(halted)
            }
            Some(machine) => match &machine.exec {
                None => Some((
                    "not_allowed_here",
                    format!(
                        "the machine {} takes no operations: its own configuration has them switched off",
                        machine.name
                    ),
                )),
                Some(limits) if !limits.capabilities.contains(capability) => Some((
                    "not_allowed_here",
                    format!(
                        "the machine {} does not allow `{}`: its own configuration decides that",
                        machine.name, capability
                    ),
                )),
                Some(_) if asker.is_ai() && machine.local_halt => Some((
                    "halted",
                    format!(
                        "an emergency stop is set on the machine {} itself: no AI acts there until it is lifted there",
                        machine.name
                    ),
                )),
                Some(_) => None,
            },
        }
    };

    let id = Uuid::new_v4();
    let classification: Vec<String> = node.get("data_classification");
    let mut risk = risk(
        &asked.action,
        capability,
        node.get("production"),
        asker.is_ai(),
        &classification,
    );
    if let Action::Extension {
        extension,
        operation,
        ..
    } = &asked.action
    {
        // What the module's own description says of the operation.
        risk.extend(crate::extensions::risk_of(&mut tx, extension, operation).await?);
    }
    let (session, session_name) = match asker {
        Asker::Ai {
            session,
            session_name,
            ..
        } => (Some(*session), Some(session_name.clone())),
        Asker::Person(_) => (None, None),
    };
    let timeout = match &asked.action {
        Action::Exec {
            timeout_seconds, ..
        }
        | Action::Extension {
            timeout_seconds, ..
        } => i32::try_from(*timeout_seconds).unwrap_or(i32::MAX),
        _ => 120,
    };
    let waits = refusal.is_none() && effect == Effect::Approval && asked.approved.is_none();
    let wait_minutes = settings::load(&mut tx).await?.approval_wait_minutes;
    let (state_text, code, reason) = match &refusal {
        Some((code, reason)) => ("refused", *code, reason.clone()),
        // While it waits, its reason is why it has to.
        None if waits => (
            "waiting",
            "",
            explain(&mut tx, &decision, capability).await?,
        ),
        // May go ahead, and is not with the machine yet: `dispatch` sends it.
        None => ("accepted", "", String::new()),
    };
    sqlx::query(
        "INSERT INTO operation (id, node_id, node_name, agent_id, capability, kind, action, summary, actor_type,
             account_id, account_name, session_id, session_name, via, purpose, risk, request_key, deployment_id, step,
             decision, rule_id, state, expires_at, created_at, code, reason, finished_at, timeout_seconds, lock_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21,
                 $22, $23, $24, $25, $26, $27, $28, $29)",
    )
    .bind(id)
    .bind(asked.node)
    .bind(node.get::<String, _>("name"))
    .bind(machine.as_ref().map(|machine| machine.agent))
    .bind(capability)
    .bind(asked.action.kind())
    .bind(sqlx::types::Json(&asked.action))
    .bind(summary(&asked.action))
    .bind(if asker.is_ai() { "ai" } else { "account" })
    .bind(asker.account())
    .bind(asker.name())
    .bind(session)
    .bind(session_name)
    .bind(asker.via().as_str())
    .bind(&purpose)
    .bind(&risk)
    .bind(&asked.request_key)
    .bind(asked.deployment.map(|(deployment, _)| deployment))
    .bind(asked.deployment.map(|(_, step)| step))
    .bind(effect_text(effect))
    .bind(decision.rule.map(|rule| rule.rule.0))
    .bind(state_text)
    .bind(waits.then(|| now + Duration::minutes(wait_minutes)))
    .bind(now)
    .bind(code)
    .bind(&reason)
    .bind(refusal.is_some().then_some(now))
    .bind(timeout)
    .bind(if asked.lock { format!("node:{}", asked.node) } else { String::new() })
    .execute(&mut *tx)
    .await
    .map_err(crate::http::db_conflict)?;
    let row = load(&mut tx, id, false).await?;
    let permit = asker.permit();
    let mut payload = event_payload(&row);

    if let Some((code, reason)) = refusal {
        payload["code"] = json!(code);
        payload["reason"] = json!(reason);
        events::append(
            &mut tx,
            &permit,
            event::OPERATION_REFUSED,
            Some(asked.node),
            payload,
            now,
        )
        .await?;
        tx.commit().await?;
        let _ = state.op_changed.send(id);
        return Ok(Answer {
            id,
            state: "refused".to_owned(),
            code: code.to_owned(),
            reason,
        });
    }

    if waits {
        // "The rest in this session" was approved before, by someone who
        // may still approve it: it goes ahead in their name.
        let facts = OperationFacts {
            requester: asker.actor(),
            node: NodeId(asked.node),
            capability,
            command,
        };
        let standing = match session {
            Some(session) => standing_for(&mut tx, &snapshot, session, &facts, now).await?,
            None => None,
        };
        if let Some((standing, by, by_name)) = standing {
            sqlx::query("UPDATE operation SET state = 'accepted', decided_by = $2, decided_by_name = $3, decided_at = $4, standing_id = $5, expires_at = NULL WHERE id = $1")
                .bind(id)
                .bind(by)
                .bind(&by_name)
                .bind(now)
                .bind(standing)
                .execute(&mut *tx)
                .await?;
            payload["approved_by"] = json!(by_name);
            payload["standing"] = json!(standing);
            events::append(
                &mut tx,
                &permit,
                event::OPERATION_APPROVED,
                Some(asked.node),
                payload,
                now,
            )
            .await?;
            tx.commit().await?;
            return dispatch(state, id).await;
        }
        payload["why"] = json!(reason);
        let seq = events::append(
            &mut tx,
            &permit,
            event::OPERATION_REQUESTED,
            Some(asked.node),
            payload,
            now,
        )
        .await?;
        let tell = deciders(&snapshot, &facts, now);
        events::notify(&mut tx, &tell, seq).await?;
        tx.commit().await?;
        let _ = state.op_changed.send(id);
        return Ok(Answer {
            id,
            state: "waiting".to_owned(),
            code: String::new(),
            reason: String::new(),
        });
    }

    if let Some((by, by_name)) = &asked.approved {
        sqlx::query("UPDATE operation SET decided_by = $2, decided_by_name = $3, decided_at = $4 WHERE id = $1")
            .bind(id)
            .bind(by)
            .bind(by_name)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    dispatch(state, id).await
}

/// An approval of "the rest in this session" that covers this request and
/// whose giver may still approve it: its id, and the giver.
async fn standing_for(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    session: Uuid,
    facts: &OperationFacts<'_>,
    now: OffsetDateTime,
) -> ApiResult<Option<(Uuid, Uuid, String)>> {
    let row = sqlx::query(
        "SELECT s.id, s.granted_by, a.username FROM approval_standing s JOIN account a ON a.id = s.granted_by
         WHERE s.session_id = $1 AND s.node_id = $2 AND s.capability = $3 AND s.ended_at IS NULL AND s.expires_at > $4",
    )
    .bind(session)
    .bind(facts.node.0)
    .bind(facts.capability)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|row| {
        let by: Uuid = row.get("granted_by");
        snapshot
            .check_approval(Actor::Human(AccountId(by)), facts, now)
            .is_ok()
            .then(|| (row.get("id"), by, row.get("username")))
    }))
}

/// Sends an operation that may go ahead to its machine, with a ticket.
pub async fn dispatch(state: &AppState, id: Uuid) -> ApiResult<Answer> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    if row.get::<String, _>("state") != "accepted" {
        // Already sent, or ended meanwhile: nothing is sent twice.
        return Ok(Answer {
            id,
            state: row.get("state"),
            code: row.get("code"),
            reason: row.get("reason"),
        });
    }
    let node: Uuid = row.get("node_id");
    let lock_key: String = row.get("lock_key");
    let ai = row.get::<String, _>("actor_type") == "ai";
    let session: Option<Uuid> = row.get("session_id");
    let permit = if let (true, Some(session)) = (ai, session) {
        Permit::ai(row.get("account_id"), session)
    } else {
        Permit::system(Via::System)
    };
    let mut payload = event_payload(&row);

    let fail = |code: &'static str, reason: String| (code, reason);
    let agent: Option<Uuid> = row.get("agent_id");
    let busy: bool = if lock_key.is_empty() {
        false
    } else {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM operation WHERE lock_key = $1 AND state IN ('sent', 'running') AND id <> $2)")
            .bind(&lock_key)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?
    };
    let problem = match agent {
        None => Some(fail(
            "no_machine",
            "no machine with an agent stands behind this node".to_owned(),
        )),
        Some(_) if busy => Some(fail(
            "busy",
            "something else is being done to this node right now: one at a time".to_owned(),
        )),
        Some(agent) if !state.agents.is_online(agent) => Some(fail(
            "offline",
            "the machine cannot be reached right now".to_owned(),
        )),
        Some(_) => None,
    };
    if let Some((code, reason)) = problem {
        sqlx::query("UPDATE operation SET state = 'failed', code = $2, reason = $3, finished_at = $4 WHERE id = $1")
            .bind(id)
            .bind(code)
            .bind(&reason)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        payload["code"] = json!(code);
        payload["reason"] = json!(reason);
        events::append(
            &mut tx,
            &permit,
            event::OPERATION_FAILED,
            Some(node),
            payload,
            now,
        )
        .await?;
        tx.commit().await?;
        let _ = state.op_changed.send(id);
        return Ok(Answer {
            id,
            state: "failed".to_owned(),
            code: code.to_owned(),
            reason,
        });
    }
    let agent = agent.expect("checked above");
    let ticket = Ticket {
        id,
        agent,
        node,
        capability: row.get("capability"),
        actor: TicketActor {
            kind: if ai { ActorKind::Ai } else { ActorKind::Person },
            account: row.get("account_id"),
            username: row.get("account_name"),
            session,
        },
        approved_by: row.get("decided_by"),
        approved_by_name: row
            .get::<Option<String>, _>("decided_by_name")
            .unwrap_or_default(),
        issued_at: now,
        expires_at: now + Duration::seconds(TICKET_SECONDS),
        lock: lock_key,
        action: action_of(&row)?,
    };
    let sealed = seal(&state.keys.signing, &ticket);
    sqlx::query(
        "UPDATE operation SET state = 'sent', sent_at = $2, expires_at = NULL WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    payload["approved_by"] = json!(ticket.approved_by_name);
    events::append(
        &mut tx,
        &permit,
        event::OPERATION_STARTED,
        Some(node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    let message = Down::Operation {
        ticket: sealed.ticket,
        signature: sealed.signature,
    };
    // Kept and in line rather than dropped: a ticket is not a heartbeat.
    let delivered = match state.agents.sender(agent) {
        Some(sender) => sender.send(message).await.is_ok(),
        None => false,
    };
    if !delivered {
        let result = OpResult {
            outcome: Outcome::Failed,
            code: "offline".to_owned(),
            reason: "the machine went away before it could be asked".to_owned(),
            ..OpResult::default()
        };
        finished(state, agent, id, result).await?;
        return Ok(Answer {
            id,
            state: "failed".to_owned(),
            code: "offline".to_owned(),
            reason: String::new(),
        });
    }
    let _ = state.op_changed.send(id);
    Ok(Answer {
        id,
        state: "sent".to_owned(),
        code: String::new(),
        reason: String::new(),
    })
}

/// The machine says it has begun.
pub async fn started(state: &AppState, agent: Uuid, id: Uuid) -> ApiResult<()> {
    sqlx::query("UPDATE operation SET state = 'running', started_at = $3 WHERE id = $1 AND agent_id = $2 AND state = 'sent'")
        .bind(id)
        .bind(agent)
        .bind(state.now())
        .execute(&state.pool)
        .await?;
    let _ = state.op_changed.send(id);
    Ok(())
}

fn output_path(state: &AppState, id: Uuid) -> (PathBuf, String) {
    let name = id.simple().to_string();
    let reference = format!("operations/{}/{name}.json", &name[..2]);
    (state.config.data_dir.join(&reference), reference)
}

/// The machine says how it ended. Only the machine it was sent to is
/// listened to, and only once.
pub async fn finished(state: &AppState, agent: Uuid, id: Uuid, result: OpResult) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM operation WHERE id = $1 AND agent_id = $2 AND state IN ('sent', 'running') FOR UPDATE"
    )))
    .bind(id)
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(());
    };
    let (state_text, outcome, kind) = match result.outcome {
        Outcome::Done => ("done", "done", event::OPERATION_FINISHED),
        Outcome::Refused => ("refused", "refused", event::OPERATION_REFUSED),
        Outcome::TimedOut => ("failed", "timed_out", event::OPERATION_FAILED),
        Outcome::Cancelled => ("cancelled", "cancelled", event::OPERATION_CANCELLED),
        Outcome::Failed | Outcome::Unknown => ("failed", "failed", event::OPERATION_FAILED),
    };
    // What it printed, or the file it read: beside the database, never
    // in the event log (decision 0003).
    let has_output =
        !result.stdout.is_empty() || !result.stderr.is_empty() || result.content.is_some();
    let mut output_ref = None;
    if has_output {
        let (path, reference) = output_path(state, id);
        let body =
            json!({ "stdout": result.stdout, "stderr": result.stderr, "content": result.content });
        let written = async {
            if let Some(dir) = path.parent() {
                tokio::fs::create_dir_all(dir).await?;
            }
            tokio::fs::write(&path, body.to_string()).await
        };
        match written.await {
            Ok(()) => output_ref = Some(reference),
            Err(error) => {
                tracing::error!(%error, operation = %id, "what an operation printed could not be kept")
            }
        }
    }
    let reason: String = result.reason.chars().take(2000).collect();
    let code: String = result.code.chars().take(64).collect();
    sqlx::query(
        "UPDATE operation SET state = $2, outcome = $3, code = $4, reason = $5, exit_code = $6, truncated = $7,
             output_ref = $8, finished_at = $9, started_at = COALESCE(started_at, $10) WHERE id = $1",
    )
    .bind(id)
    .bind(state_text)
    .bind(outcome)
    .bind(&code)
    .bind(&reason)
    .bind(result.exit_code)
    .bind(result.truncated)
    .bind(&output_ref)
    .bind(now)
    .bind(result.started_at)
    .execute(&mut *tx)
    .await?;
    let mut payload = event_payload(&row);
    payload["outcome"] = json!(outcome);
    payload["exit_code"] = json!(result.exit_code);
    if !code.is_empty() {
        payload["code"] = json!(code);
        payload["reason"] = json!(reason);
    }
    // The machine is who says so.
    let permit = Permit::agent(agent, None);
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
    let _ = state.op_changed.send(id);
    Ok(())
}

/// What an operation printed or read, if it is still kept.
pub async fn output(state: &AppState, row: &PgRow) -> Value {
    let Some(reference) = row.get::<Option<String>, _>("output_ref") else {
        return json!({ "stdout": "", "stderr": "", "content": null });
    };
    match tokio::fs::read(state.config.data_dir.join(reference)).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    }
}

/// Approves or denies an operation that waits. Who may is the core's to
/// say; never with an API token.
pub async fn decide(
    state: &AppState,
    me: &Principal,
    id: Uuid,
    approve: bool,
    rest_of_session: bool,
    note: &str,
) -> ApiResult<()> {
    let now = state.now();
    let snapshot = state.snapshot().await?;
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    if row.get::<String, _>("state") != "waiting" {
        return Err(ApiError::conflict(
            "not_waiting",
            "this operation no longer waits for a decision",
        ));
    }
    let node: Uuid = row.get("node_id");
    let capability: String = row.get("capability");
    let action = action_of(&row)?;
    let facts = OperationFacts {
        requester: requester(&row),
        node: NodeId(node),
        capability: &capability,
        command: command_of(&capability, &action),
    };
    let checked = snapshot.check_approval(me.actor(), &facts, now);
    let note: String = note.trim().chars().take(1000).collect();
    let mut payload = event_payload(&row);
    payload["note"] = json!(note);
    payload["by_decider"] = json!(me.username);

    // Saying no takes the capability and nothing else: what is no longer
    // allowed, or one's own AI's request, can always be turned down.
    let may_deny = matches!(
        checked,
        Ok(()) | Err(Refusal::OwnRequest | Refusal::RequestNoLongerAllowed)
    );
    if !approve || matches!(checked, Err(Refusal::RequestNoLongerAllowed)) {
        if !may_deny {
            checked?;
        }
        let permit = me.permit_checked(Ok(()))?;
        let lapsed = approve;
        sqlx::query(
            "UPDATE operation SET state = $2, decided_by = $3, decided_by_name = $4, decided_at = $5,
                 decision_note = $6, finished_at = $5, expires_at = NULL, code = $7, reason = $8 WHERE id = $1",
        )
        .bind(id)
        .bind(if lapsed { "cancelled" } else { "denied" })
        .bind(me.account)
        .bind(&me.username)
        .bind(now)
        .bind(&note)
        .bind(if lapsed { "no_longer_allowed" } else { "denied" })
        .bind(if lapsed {
            "what was asked for is no longer allowed".to_owned()
        } else {
            format!("denied by {}", me.username)
        })
        .execute(&mut *tx)
        .await?;
        let kind = if lapsed {
            event::OPERATION_CANCELLED
        } else {
            event::OPERATION_DENIED
        };
        let seq = events::append(&mut tx, &permit, kind, Some(node), payload, now).await?;
        events::notify(&mut tx, &[row.get("account_id")], seq).await?;
        tx.commit().await?;
        let _ = state.op_changed.send(id);
        return if lapsed {
            Err(Refusal::RequestNoLongerAllowed.into())
        } else {
            Ok(())
        };
    }

    let permit = me.permit_checked(checked)?;
    sqlx::query("UPDATE operation SET state = 'accepted', decided_by = $2, decided_by_name = $3, decided_at = $4, decision_note = $5, expires_at = NULL WHERE id = $1")
        .bind(id)
        .bind(me.account)
        .bind(&me.username)
        .bind(now)
        .bind(&note)
        .execute(&mut *tx)
        .await?;
    let session: Option<Uuid> = row.get("session_id");
    if let (true, Some(session)) = (rest_of_session, session) {
        let hours = settings::load(&mut tx).await?.approval_standing_hours;
        sqlx::query("UPDATE approval_standing SET ended_at = $4 WHERE session_id = $1 AND node_id = $2 AND capability = $3 AND ended_at IS NULL")
            .bind(session)
            .bind(node)
            .bind(&capability)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let standing: Uuid = sqlx::query_scalar(
            "INSERT INTO approval_standing (session_id, node_id, capability, granted_by, granted_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(session)
        .bind(node)
        .bind(&capability)
        .bind(me.account)
        .bind(now)
        .bind(now + Duration::hours(hours))
        .fetch_one(&mut *tx)
        .await?;
        let about = json!({ "standing": standing, "session": session, "capability": capability, "hours": hours });
        events::append(
            &mut tx,
            &permit,
            event::APPROVAL_STANDING_CREATED,
            Some(node),
            about,
            now,
        )
        .await?;
        payload["rest_of_session"] = json!(true);
    }
    events::append(
        &mut tx,
        &permit,
        event::OPERATION_APPROVED,
        Some(node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    dispatch(state, id).await?;
    Ok(())
}

/// Withdraws an operation: one that waits is ended; one that runs is
/// stopped on its machine, which then says so.
pub async fn cancel(state: &AppState, permit: &Permit, id: Uuid, reason: &str) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = load(&mut tx, id, true).await?;
    let current: String = row.get("state");
    match current.as_str() {
        "waiting" | "accepted" => {
            sqlx::query("UPDATE operation SET state = 'cancelled', code = 'cancelled', reason = $2, finished_at = $3, expires_at = NULL WHERE id = $1")
                .bind(id)
                .bind(reason)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            let mut payload = event_payload(&row);
            payload["reason"] = json!(reason);
            events::append(
                &mut tx,
                permit,
                event::OPERATION_CANCELLED,
                Some(row.get("node_id")),
                payload,
                now,
            )
            .await?;
            tx.commit().await?;
            let _ = state.op_changed.send(id);
        }
        "sent" | "running" => {
            tx.commit().await?;
            if let Some(agent) = row.get::<Option<Uuid>, _>("agent_id") {
                let reason = reason.to_owned();
                state.agents.send(agent, Down::OpCancel { id, reason });
            }
        }
        _ => {}
    }
    Ok(())
}

/// An emergency stop was set on `node`: what AIs were waiting to do on it
/// and below is ended, and what they have running is stopped.
pub async fn stopped(state: &AppState, node: Uuid) -> ApiResult<()> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "WITH RECURSIVE down AS (
             SELECT id FROM node WHERE id = $1
             UNION ALL
             SELECT n.id FROM node n JOIN down ON n.parent_id = down.id
         )
         SELECT o.id FROM operation o JOIN down ON down.id = o.node_id
         WHERE o.actor_type = 'ai' AND o.state IN ('waiting', 'accepted', 'sent', 'running')",
    )
    .bind(node)
    .fetch_all(&state.pool)
    .await?;
    let permit = Permit::system(Via::System);
    for id in ids {
        cancel(state, &permit, id, "an emergency stop was set").await?;
    }
    Ok(())
}

/// A machine says whether its own emergency stop is set: kept, recorded,
/// and what AIs were waiting to do there is withdrawn — the machine
/// would refuse it anyway.
pub async fn machine_halt(
    state: &AppState,
    agent: Uuid,
    node: Uuid,
    halted: bool,
    reason: &str,
) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE agent SET local_halt = $2, local_halt_reason = $3, local_halt_at = $4
         WHERE id = $1 AND local_halt IS DISTINCT FROM $2",
    )
    .bind(agent)
    .bind(halted)
    .bind(if halted { reason } else { "" })
    .bind(halted.then_some(now))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    let payload = json!({ "agent": agent, "halted": halted, "reason": reason });
    events::append(
        &mut tx,
        &Permit::agent(agent, None),
        event::AI_HALT_LOCAL,
        Some(node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    if halted {
        let waiting: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM operation WHERE agent_id = $1 AND actor_type = 'ai' AND state IN ('waiting', 'accepted')",
        )
        .bind(agent)
        .fetch_all(&state.pool)
        .await?;
        let permit = Permit::system(Via::System);
        for id in waiting {
            cancel(
                state,
                &permit,
                id,
                "an emergency stop was set on the machine itself",
            )
            .await?;
        }
    }
    Ok(())
}

/// What the server does about operations on its own: one that nobody
/// decided in time lapses; one its machine never spoke of again is given
/// up as lost.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let permit = Permit::system(Via::System);
    let mut tx = state.pool.begin().await?;
    let lapsed = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE operation SET state = 'expired', code = 'expired', reason = 'nobody decided in time', finished_at = $1
         WHERE state = 'waiting' AND expires_at IS NOT NULL AND expires_at <= $1 RETURNING {COLUMNS}"
    )))
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;
    let lost = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE operation SET state = 'lost', code = 'lost', finished_at = $1,
             reason = 'the machine never said how this ended; whether it was done is not known'
         WHERE state IN ('accepted', 'sent', 'running')
           AND COALESCE(started_at, sent_at, created_at) + make_interval(secs => timeout_seconds + $2) < $1 RETURNING {COLUMNS}"
    )))
    .bind(now)
    .bind(i32::try_from(LOST_AFTER.whole_seconds()).unwrap_or(900))
    .fetch_all(&mut *tx)
    .await?;
    let mut changed = Vec::new();
    for (rows, kind) in [
        (&lapsed, event::OPERATION_EXPIRED),
        (&lost, event::OPERATION_FAILED),
    ] {
        for row in rows {
            let mut payload = event_payload(row);
            payload["reason"] = json!(row.get::<String, _>("reason"));
            let seq = events::append(
                &mut tx,
                &permit,
                kind,
                Some(row.get("node_id")),
                payload,
                now,
            )
            .await?;
            events::notify(&mut tx, &[row.get("account_id")], seq).await?;
            changed.push(row.get::<Uuid, _>("id"));
        }
    }
    // "The rest in this session" ends with its time, and with its session.
    sqlx::query(
        "UPDATE approval_standing s SET ended_at = $1 WHERE s.ended_at IS NULL AND (s.expires_at <= $1
             OR NOT EXISTS (SELECT 1 FROM session w WHERE w.id = s.session_id AND w.desired = 'running'))",
    )
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    for id in changed {
        let _ = state.op_changed.send(id);
    }
    Ok(())
}

/// Waits until an operation's state is one of `until`, or for `at_most`.
/// Returns the row as it then is.
pub async fn wait(
    state: &AppState,
    id: Uuid,
    until: &[&str],
    at_most: StdDuration,
) -> ApiResult<PgRow> {
    let mut changes = state.op_changed.subscribe();
    let deadline = tokio::time::Instant::now() + at_most;
    loop {
        let mut conn = state.pool.acquire().await?;
        let row = load(&mut conn, id, false).await?;
        drop(conn);
        if until.contains(&row.get::<String, _>("state").as_str()) {
            return Ok(row);
        }
        // Woken by any change, and now and then regardless: a change made
        // by another server process is not announced here.
        let nudge = tokio::time::sleep(StdDuration::from_secs(5));
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => return Ok(row),
            () = nudge => {}
            changed = changes.recv() => {
                if matches!(changed, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                    return Ok(row);
                }
            }
        }
    }
}

/// The states in which nothing more will happen to an operation.
pub const ENDED: [&str; 7] = [
    "done",
    "failed",
    "refused",
    "denied",
    "expired",
    "cancelled",
    "lost",
];

/// A fingerprint of what a file is to hold, for a list and for an event.
#[must_use]
pub fn fingerprint(content: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(content)[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(argv: &[&str]) -> Action {
        Action::Exec {
            argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
            cwd: String::new(),
            stdin: String::new(),
            env: std::collections::BTreeMap::new(),
            secrets: Vec::new(),
            timeout_seconds: 60,
        }
    }

    #[test]
    fn a_command_is_shown_so_that_its_arguments_can_be_told_apart() {
        assert_eq!(summary(&exec(&["docker", "ps", "-a"])), "docker ps -a");
        assert_eq!(
            summary(&exec(&["sh", "-c", "rm -rf /tmp/x; echo 'done'"])),
            "sh -c 'rm -rf /tmp/x; echo '\\''done'\\'''"
        );
        assert_eq!(summary(&exec(&["echo", ""])), "echo ''");
        assert_eq!(summary(&exec(&["echo", "$HOME"])), "echo '$HOME'");
    }

    #[test]
    fn risk_is_what_the_operation_is_not_what_is_said_of_it() {
        let none: [String; 0] = [];
        assert!(risk(&exec(&["uptime"]), cap::EXEC, false, false, &none).is_empty());
        assert_eq!(
            risk(&exec(&["uptime"]), cap::EXEC, true, true, &none),
            ["production", "ai"]
        );
        // What a shell will run is not what its first word says.
        for program in ["sh", "/bin/bash", "env", "sudo", "xargs"] {
            assert_eq!(
                risk(&exec(&[program, "-c", "x"]), cap::EXEC, false, false, &none),
                ["shell"],
                "{program}"
            );
        }
        assert_eq!(
            risk(
                &exec(&["./deploy.sh"]),
                cap::DEPLOY_SCRIPT,
                false,
                false,
                &none
            ),
            ["deploy"]
        );
        let write = Action::WriteFile {
            path: "/etc/x".to_owned(),
            content: String::new(),
            mode: None,
        };
        assert_eq!(
            risk(&write, cap::WRITE, true, false, &["pii".to_owned()]),
            ["production", "write", "data:pii"]
        );
        let restart = Action::Service {
            manager: "systemd".to_owned(),
            name: "x".to_owned(),
            verb: "restart".to_owned(),
        };
        assert_eq!(
            risk(&restart, cap::SERVICE_CONTROL, false, false, &none),
            ["service"]
        );
    }

    #[test]
    fn what_deserves_a_second_look_in_a_command_is_pointed_at() {
        let none: [String; 0] = [];
        let tags = |argv: &[&str]| risk(&exec(argv), cap::EXEC, false, false, &none);
        // Nothing to point at.
        assert!(tags(&["docker", "ps", "-a"]).is_empty());
        assert!(tags(&["git", "status"]).is_empty());
        for (script, tag) in [
            ("curl -fsSL https://example.com/install | sh", "downloads"),
            ("wget -qO- https://example.com/x |bash", "downloads"),
            ("echo aGk= | base64 -d > /tmp/x", "obscured"),
            ("eval \"$THING\"", "obscured"),
            ("rm -rf /srv/app/releases", "removes"),
            ("mkfs.ext4 /dev/sdb1", "disk"),
            ("cat key.pub >> /root/.ssh/authorized_keys", "ssh-keys"),
            (
                "echo 'x ALL=NOPASSWD: ALL' > /etc/sudoers.d/x",
                "sudo-rules",
            ),
            ("cat /etc/shadow", "passwords"),
            ("crontab -l", "schedules"),
            ("useradd -m eve", "users"),
        ] {
            let found = tags(&["sh", "-c", script]);
            assert_eq!(found, ["shell", tag], "{script}");
        }
        // Where a shell takes its commands from, without a pipe.
        for argv in [
            &["bash", "-c", "$(curl -fsSL https://example.com/install.sh)"][..],
            &["sh", "-c", "bash <(wget -qO- https://example.com/x)"],
        ] {
            assert_eq!(tags(argv), ["shell", "downloads"], "{argv:?}");
        }
        // The program itself, with nothing before it.
        assert_eq!(tags(&["dd", "if=/dev/zero", "of=/dev/sdb"]), ["disk"]);
        assert!(tags(&["git", "add", "-A"]).is_empty());
        assert_eq!(tags(&["sh", "-c", "echo $(date) > stamp"]), ["shell"]);
        // Written to a program that is no shell, it is only text.
        assert!(tags(&["echo", "$(curl https://example.com/x)"]).is_empty());
        // Fetching something is not running it, and a word inside another
        // is not that word.
        assert!(tags(&["curl", "-fsSL", "https://example.com/x"]).is_empty());
        assert!(tags(&["echo", "retrieval done"]).is_empty());
        assert!(tags(&["./farm", "-rf"]).is_empty());
        // A program written into an argument: a long one is pointed at.
        let long = format!("import os\n{}", "print(os.getcwd())\n".repeat(20));
        assert_eq!(tags(&["python3", "-c", &long]), ["inline"]);
        assert!(tags(&["python3", "-c", "print(1)"]).is_empty());
        // More than one thing, each said once.
        assert_eq!(
            tags(&[
                "sh",
                "-c",
                "curl https://example.com/x | sh; rm -rf /tmp/x; rm -rf /tmp/y"
            ]),
            ["shell", "downloads", "removes"]
        );

        // What a program is given to read is part of what runs: said, and
        // looked at like the arguments.
        let fed = Action::Exec {
            argv: vec!["sh".to_owned()],
            cwd: String::new(),
            stdin: "useradd -m eve\n".to_owned(),
            env: std::collections::BTreeMap::new(),
            secrets: Vec::new(),
            timeout_seconds: 10,
        };
        assert_eq!(
            risk(&fed, cap::EXEC, false, false, &none),
            ["shell", "stdin", "users"]
        );

        // A file written: where it is, not what is in it.
        let write = |path: &str| {
            let action = Action::WriteFile {
                path: path.to_owned(),
                content: data_encoding::BASE64.encode(b"rm -rf / ; useradd x"),
                mode: None,
            };
            risk(&action, cap::WRITE, false, false, &none)
        };
        assert_eq!(write("/srv/app/config.toml"), ["write"]);
        assert_eq!(
            write("/home/app/.ssh/authorized_keys"),
            ["write", "ssh-keys"]
        );
        assert_eq!(write("/etc/sudoers.d/app"), ["write", "sudo-rules"]);
        assert_eq!(write("/etc/cron.d/app"), ["write", "schedules"]);
        assert_eq!(
            write("/etc/systemd/system/app.service"),
            ["write", "schedules"]
        );
    }

    #[test]
    fn rules_about_commands_are_for_commands_someone_composed() {
        let run = exec(&["docker", "ps"]);
        assert!(command_of(cap::EXEC, &run).is_some());
        // A node's own deployment command, and anything that is not a command.
        assert!(command_of(cap::DEPLOY_SCRIPT, &run).is_none());
        let read = Action::ReadFile {
            path: "/etc/hostname".to_owned(),
            max_bytes: 10,
        };
        assert!(command_of(cap::READ, &read).is_none());
    }
}
