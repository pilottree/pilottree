//! Turns, on the server's side: taking in what machines record of each
//! round of a conversation, saying by rule what each touched and whether
//! anything was verified, and having one undone.
//!
//! A machine speaks only of its own sessions. What a record says of
//! itself is bounded again here, and nothing in it decides anything: the
//! risks and the verification are worked out from the files and the
//! commands, by rules an administrator can change.

use pilottree_core::builtin::event;
use pilottree_core::timeline::{RiskRule, VerifyRule, risks, suspected_secrets, verification};
use pilottree_proto::message::Down;
use pilottree_proto::turn::{Revert, Reverted, TurnRecord, clip};
use serde_json::json;
use sqlx::Row;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::Permit;
use crate::error::ApiResult;
use crate::settings::Settings;
use crate::state::AppState;
use crate::{events, sessions};

/// How long a machine has to say it undid a turn.
const REVERT_WAIT: Duration = Duration::minutes(5);
/// What is shown in place of something removed from a record.
pub const REDACTED: &str = "[redacted]";
/// The risk a turn carries for where it happened, not for what it changed.
pub const RISK_PRODUCTION: &str = "production";
/// A tool the machine let the AI use, of which nothing was heard after.
pub const RISK_UNREPORTED: &str = "unreported";

/// Whether, as far as is known, a step did not happen: the machine was
/// asked about it and said no, or left it to the session's person, and
/// nothing was heard of it after.
fn not_done(step: &pilottree_proto::turn::Step) -> bool {
    step.unfinished && step.asked != "allow"
}

/// The rules as an administrator writes them: one a line, `name: a, b, c`.
/// A line that is empty or starts with `#` says nothing.
#[must_use]
pub fn parse_rules(text: &str) -> Vec<(String, Vec<String>)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let (name, values) = line.split_once(':')?;
            let values: Vec<String> = values
                .split(',')
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .collect();
            let name = name.trim();
            (!name.is_empty() && !values.is_empty()).then(|| (name.to_owned(), values))
        })
        .collect()
}

/// Whether rules as written can be kept: every line says something, a
/// name is a plain word, and there are not too many.
pub fn valid_rules(text: &str, kinds: Option<&[&str]>) -> Result<(), String> {
    if text.len() > 20_000 {
        return Err("the rules are too long".to_owned());
    }
    let lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();
    let parsed = parse_rules(text);
    if parsed.len() != lines {
        return Err("each rule is a line `name: value, value`".to_owned());
    }
    for (name, _) in &parsed {
        let plain = name.len() <= 40
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !plain {
            return Err(format!(
                "`{name}`: a rule's name is lower-case letters, digits and `_`"
            ));
        }
        if kinds.is_some_and(|kinds| !kinds.contains(&name.as_str())) {
            return Err(format!("`{name}` is not one of: test, build, check"));
        }
    }
    Ok(())
}

/// The rules in force.
#[must_use]
pub fn rules_of(settings: &Settings) -> (Vec<RiskRule>, Vec<VerifyRule>) {
    let risk = parse_rules(&settings.risk_rules)
        .into_iter()
        .map(|(tag, paths)| RiskRule { tag, paths })
        .collect();
    let verify = parse_rules(&settings.verify_rules)
        .into_iter()
        .map(|(kind, commands)| VerifyRule { kind, commands })
        .collect();
    (risk, verify)
}

/// What a record holds that has the shape of a credential.
fn suspected(record: &TurnRecord) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    let mut look = |text: &str| found.extend(suspected_secrets(text));
    look(&record.prompt);
    look(&record.said);
    look(&record.detail);
    for step in &record.steps {
        look(&step.target);
        look(&step.output);
    }
    if let Some(changes) = &record.changes {
        look(&changes.patch);
    }
    found.into_iter().map(str::to_owned).collect()
}

/// Takes in the record of a turn. Only the machine a session runs on is
/// listened to about it, and a turn is kept once: told again, nothing
/// changes. Returns whether the machine may stop sending it — which is
/// always, unless it could not be looked at just now.
pub async fn recorded(state: &AppState, agent: Uuid, mut record: TurnRecord) -> ApiResult<()> {
    record.bound();
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let session = sqlx::query(
        "SELECT s.name, s.node_id, s.owner_id, s.runtime, n.name AS node_name, o.username AS owner_name,
                a.node_id AS machine_node_id,
                node_is_production(s.node_id) OR node_is_production(a.node_id) AS production
         FROM session s JOIN node n ON n.id = s.node_id JOIN account o ON o.id = s.owner_id
              JOIN agent a ON a.id = s.agent_id
         WHERE s.id = $1 AND s.agent_id = $2",
    )
    .bind(record.session)
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await?;
    // Not a session of this machine (any more): there is nothing to keep
    // it under, and nothing more to wait for.
    let Some(session) = session else {
        return Ok(());
    };
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM turn WHERE id = $1)")
        .bind(record.id)
        .fetch_one(&mut *tx)
        .await?;
    if known {
        return Ok(());
    }
    let node: Uuid = session.get("node_id");
    let settings = crate::settings::load(&mut tx).await?;
    let (risk_rules, verify_rules) = rules_of(&settings);
    let changes = record.changes.clone().unwrap_or_default();

    // What it touched, by the rules; and where it happened.
    let mut risk = risks(
        &risk_rules,
        changes.files.iter().map(|file| file.path.as_str()),
    );
    let ended_at = record.ended_at.min(now);
    let started_at = record.started_at.min(ended_at);
    let elsewhere: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM operation
                        WHERE session_id = $1 AND actor_type = 'ai' AND created_at BETWEEN $2 AND $3
                          AND 'production' = ANY(risk))",
    )
    .bind(record.session)
    .bind(started_at - Duration::minutes(1))
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    let changed_anything = !changes.files.is_empty()
        || record.steps.iter().any(|step| {
            matches!(step.kind.as_str(), "command" | "edit" | "remote") && !not_done(step)
        });
    if (session.get::<bool, _>("production") && changed_anything) || elsewhere {
        risk.insert(RISK_PRODUCTION.to_owned());
    }
    // Allowed, begun, and never said to be done: what a command that ends
    // its own runtime, or one that is still running, leaves behind.
    if record
        .steps
        .iter()
        .any(|step| step.unfinished && step.asked == "allow")
    {
        risk.insert(RISK_UNREPORTED.to_owned());
    }
    let risk: Vec<String> = risk.into_iter().collect();

    // What was verified: the commands that are a test, a build or a check.
    let verifies: Vec<Option<&str>> = record
        .steps
        .iter()
        .map(|step| {
            // A test that was refused is not a test that failed.
            (step.kind == "command" && !not_done(step))
                .then(|| verification(&verify_rules, &step.target))
                .flatten()
        })
        .collect();
    let ran: Vec<bool> = record
        .steps
        .iter()
        .zip(&verifies)
        .filter(|(_, kind)| kind.is_some())
        .map(|(step, _)| step.ok == Some(true) && step.exit.is_none_or(|code| code == 0))
        .collect();
    let verified = match (ran.is_empty(), ran.iter().all(|ok| *ok)) {
        (true, _) => "none",
        (false, true) => "passed",
        (false, false) => "failed",
    };
    let suspected = suspected(&record);
    let repository: Option<Uuid> = sessions::setup_for(&mut tx, node)
        .await?
        .filter(|(_, definition)| !definition.repository_url.is_empty())
        .map(|(from, _)| from);
    let (added, removed) = changes
        .files
        .iter()
        .fold((0i64, 0i64), |(added, removed), file| {
            (
                added + i64::from(file.added),
                removed + i64::from(file.removed),
            )
        });
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    let small = |n: u32| i32::try_from(n).unwrap_or(i32::MAX);

    sqlx::query(
        "INSERT INTO turn (id, session_id, session_name, node_id, node_name, repository_node, machine_node_id, agent_id,
             owner_id, owner_name, runtime, model, number, started_at, ended_at, received_at, outcome, detail,
             title, category, prompt, said, base_commit, head_commit, commit_error, files, added, removed,
             files_dropped, patch, patch_truncated, steps, steps_dropped, risk, verified, suspected)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22,
             $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36)",
    )
    .bind(record.id)
    .bind(record.session)
    .bind(session.get::<String, _>("name"))
    .bind(node)
    .bind(session.get::<String, _>("node_name"))
    .bind(repository)
    .bind(session.get::<Option<Uuid>, _>("machine_node_id"))
    .bind(agent)
    .bind(session.get::<Uuid, _>("owner_id"))
    .bind(session.get::<String, _>("owner_name"))
    .bind(session.get::<String, _>("runtime"))
    .bind(&record.model)
    .bind(small(record.number))
    .bind(started_at)
    .bind(ended_at)
    .bind(now)
    .bind(&record.outcome)
    .bind(&record.detail)
    .bind(&record.title)
    .bind(&record.category)
    .bind(&record.prompt)
    .bind(&record.said)
    .bind(&changes.base)
    .bind(&changes.head)
    .bind(&changes.error)
    .bind(count(changes.files.len()))
    .bind(i32::try_from(added).unwrap_or(i32::MAX))
    .bind(i32::try_from(removed).unwrap_or(i32::MAX))
    .bind(small(changes.files_dropped))
    .bind(&changes.patch)
    .bind(changes.patch_truncated)
    .bind(count(record.steps.len()))
    .bind(small(record.steps_dropped))
    .bind(&risk)
    .bind(verified)
    .bind(&suspected)
    .execute(&mut *tx)
    .await?;
    for (n, (step, verifies)) in record.steps.iter().zip(&verifies).enumerate() {
        sqlx::query(
            "INSERT INTO turn_step (turn_id, n, kind, tool, target, ok, exit_code, at, millis, output, truncated, verifies,
                 asked, unfinished)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(record.id)
        .bind(count(n))
        .bind(&step.kind)
        .bind(&step.tool)
        .bind(&step.target)
        .bind(step.ok)
        .bind(step.exit)
        .bind(step.at)
        .bind(step.millis.map(|millis| i64::try_from(millis).unwrap_or(i64::MAX)))
        .bind(&step.output)
        .bind(step.truncated)
        .bind(*verifies)
        .bind(&step.asked)
        .bind(step.unfinished)
        .execute(&mut *tx)
        .await?;
    }
    for file in &changes.files {
        sqlx::query(
            "INSERT INTO turn_file (turn_id, path, status, added, removed, binary_file)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(record.id)
        .bind(&file.path)
        .bind(&file.status)
        .bind(small(file.added))
        .bind(small(file.removed))
        .bind(file.binary)
        .execute(&mut *tx)
        .await?;
    }
    // What the session wrote to the shared memory while the turn ran was
    // written in it; and what the memory says about a file this turn
    // changed is to be looked at again.
    crate::memory::in_turn(&mut tx, record.session, record.id).await?;
    if !changes.files.is_empty()
        && let Some((repository, _)) = crate::sessions::setup_for(&mut tx, node).await?
    {
        let paths: Vec<String> = changes.files.iter().map(|file| file.path.clone()).collect();
        crate::memory::files_changed(&mut tx, repository, &paths, record.id, now).await?;
    }
    // That it happened and what it touched — never what was said in it.
    let payload = json!({
        "turn": record.id,
        "session": record.session,
        "session_name": session.get::<String, _>("name"),
        "by": session.get::<String, _>("owner_name"),
        "number": record.number,
        "outcome": record.outcome,
        "title": record.title,
        "category": record.category,
        "files": changes.files.len(),
        "added": added,
        "removed": removed,
        "risk": risk,
        "verified": verified,
        "commit": changes.head,
    });
    let permit = Permit::agent(agent, None);
    events::append(
        &mut tx,
        &permit,
        event::TURN_RECORDED,
        Some(node),
        payload,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Asks the machine of a turn's session to undo it. The caller has
/// already been told by the core that this person may.
pub async fn ask_revert(
    state: &AppState,
    permit: &Permit,
    turn: Uuid,
    by: (Uuid, &str),
) -> ApiResult<Uuid> {
    use crate::error::ApiError;
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT t.session_id, t.node_id, t.number, t.title, t.base_commit, t.head_commit, t.reverted_at,
                s.agent_id, s.desired
         FROM turn t LEFT JOIN session s ON s.id = t.session_id WHERE t.id = $1 FOR UPDATE OF t",
    )
    .bind(turn)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("the turn"))?;
    let (base, head): (String, String) = (row.get("base_commit"), row.get("head_commit"));
    if base.is_empty() || head.is_empty() || base == head {
        return Err(ApiError::conflict(
            "nothing_to_undo",
            "that turn changed nothing in the working directory",
        ));
    }
    if row
        .get::<Option<OffsetDateTime>, _>("reverted_at")
        .is_some()
    {
        return Err(ApiError::conflict(
            "already_undone",
            "that turn has been undone already",
        ));
    }
    let agent = row
        .get::<Option<Uuid>, _>("agent_id")
        .filter(|_| row.get::<Option<String>, _>("desired").as_deref() != Some("archived"))
        .ok_or_else(|| {
            ApiError::conflict(
                "session_gone",
                "the session's working directory is no longer there to undo it in",
            )
        })?;
    if !state.agents.is_online(agent) {
        return Err(ApiError::conflict(
            "machine_away",
            "the session's machine is not connected right now",
        ));
    }
    let request = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO turn_revert (id, turn_id, asked_by, asked_by_name, asked_at, sent_at)
         VALUES ($1, $2, $3, $4, $5, $5)",
    )
    .bind(request)
    .bind(turn)
    .bind(by.0)
    .bind(by.1)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|error| match crate::http::db_conflict(error) {
        conflict if conflict.code == "already_exists" => {
            ApiError::conflict("being_undone", "that turn is being undone already")
        }
        other => other,
    })?;
    let session: Uuid = row.get("session_id");
    events::append(
        &mut tx,
        permit,
        event::TURN_REVERT_REQUESTED,
        Some(row.get("node_id")),
        json!({ "turn": turn, "session": session, "number": row.get::<i32, _>("number") }),
        now,
    )
    .await?;
    tx.commit().await?;
    let revert = Revert {
        request,
        session,
        turn,
        number: u32::try_from(row.get::<i32, _>("number")).unwrap_or(0),
        title: row.get("title"),
        base,
        head,
    };
    if !state.agents.send(agent, Down::TurnRevert { revert }) {
        answered(
            state,
            request,
            "",
            "the session's machine could not be told",
        )
        .await?;
    }
    Ok(request)
}

/// Notes how a request to undo a turn ended.
async fn answered(state: &AppState, request: Uuid, commit: &str, error: &str) -> ApiResult<()> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE turn_revert r SET answered_at = $2, error = $3 FROM turn t
         WHERE r.id = $1 AND r.answered_at IS NULL AND t.id = r.turn_id
         RETURNING r.turn_id, r.asked_by, r.asked_by_name, t.node_id, t.session_id, t.number, t.agent_id",
    )
    .bind(request)
    .bind(now)
    .bind(clip(error, 2000))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(());
    };
    let turn: Uuid = row.get("turn_id");
    let by: String = row.get("asked_by_name");
    let mut payload = json!({
        "turn": turn,
        "session": row.get::<Uuid, _>("session_id"),
        "number": row.get::<i32, _>("number"),
        "by": by,
    });
    let kind = if commit.is_empty() {
        payload["reason"] = json!(clip(error, 500));
        event::TURN_REVERT_FAILED
    } else {
        sqlx::query(
            "UPDATE turn SET reverted_at = $2, reverted_by = $3, reverted_by_name = $4, revert_commit = $5
             WHERE id = $1",
        )
        .bind(turn)
        .bind(now)
        .bind(row.get::<Uuid, _>("asked_by"))
        .bind(&by)
        .bind(commit)
        .execute(&mut *tx)
        .await?;
        payload["commit"] = json!(commit);
        event::TURN_REVERTED
    };
    // The machine is who says so; who asked is in what it says.
    let permit = match row.get::<Option<Uuid>, _>("agent_id") {
        Some(agent) => Permit::agent(agent, None),
        None => Permit::system(crate::authz::Via::System),
    };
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
    Ok(())
}

/// The machine says what came of undoing a turn. Only the machine the
/// turn's session is on is listened to.
pub async fn reverted(state: &AppState, agent: Uuid, said: Reverted) -> ApiResult<()> {
    let theirs: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM turn_revert r JOIN turn t ON t.id = r.turn_id
                        WHERE r.id = $1 AND t.agent_id = $2 AND t.id = $3)",
    )
    .bind(said.request)
    .bind(agent)
    .bind(said.turn)
    .fetch_one(&state.pool)
    .await?;
    if !theirs {
        return Ok(());
    }
    let commit = Some(said.commit.as_str())
        .filter(|name| pilottree_proto::turn::valid_commit(name))
        .unwrap_or_default();
    let error = if commit.is_empty() && said.error.is_empty() {
        "the machine did not say what happened"
    } else {
        said.error.as_str()
    };
    answered(state, said.request, commit, error).await
}

/// Gives up on machines that never said whether they undid a turn.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let overdue: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM turn_revert WHERE answered_at IS NULL AND asked_at < $1",
    )
    .bind(state.now() - REVERT_WAIT)
    .fetch_all(&state.pool)
    .await?;
    for request in overdue {
        answered(
            state,
            request,
            "",
            "the session's machine did not answer in time",
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pilottree_proto::turn::Step;

    #[test]
    fn every_part_of_a_record_is_looked_at_for_the_shape_of_a_credential() {
        use pilottree_proto::turn::Changes;
        let key = format!("AKIA{}", "QWERTYUIOPASDFGH");
        let clean = TurnRecord::default();
        assert!(suspected(&clean).is_empty());
        let step = |target: &str, output: &str| Step {
            target: target.to_owned(),
            output: output.to_owned(),
            ..Step::default()
        };
        for record in [
            TurnRecord {
                prompt: format!("use {key}"),
                ..clean.clone()
            },
            TurnRecord {
                said: format!("I used {key}"),
                ..clean.clone()
            },
            TurnRecord {
                detail: format!("failed with {key}"),
                ..clean.clone()
            },
            TurnRecord {
                steps: vec![step(&format!("export KEY={key}"), "")],
                ..clean.clone()
            },
            TurnRecord {
                steps: vec![step("env", &format!("KEY={key}"))],
                ..clean.clone()
            },
            TurnRecord {
                changes: Some(Changes {
                    patch: format!("+KEY={key}"),
                    ..Changes::default()
                }),
                ..clean.clone()
            },
        ] {
            assert_eq!(suspected(&record), ["access_key"], "{record:?}");
        }
    }

    #[test]
    fn rules_are_read_a_line_each() {
        let text = "
            # what a change to the schema looks like
            schema: **/migrations/**, *.sql
            dependencies:Cargo.lock ,  package-lock.json,
            nothing:
            not a rule
            : orphan
        ";
        assert_eq!(
            parse_rules(text),
            [
                (
                    "schema".to_owned(),
                    vec!["**/migrations/**".to_owned(), "*.sql".to_owned()]
                ),
                (
                    "dependencies".to_owned(),
                    vec!["Cargo.lock".to_owned(), "package-lock.json".to_owned()]
                ),
            ]
        );
        assert!(parse_rules("").is_empty());
    }

    #[test]
    fn rules_that_say_nothing_are_not_kept() {
        assert_eq!(
            valid_rules("schema: *.sql\n# note\n\nconfig: *.toml", None),
            Ok(())
        );
        assert!(valid_rules("schema *.sql", None).is_err());
        assert!(valid_rules("schema:", None).is_err());
        assert!(valid_rules("Bad Name: *.sql", None).is_err());
        assert!(valid_rules(&"a: b\n".repeat(10_000), None).is_err());
        let kinds = ["test", "build", "check"];
        assert_eq!(valid_rules("test: cargo test", Some(&kinds)), Ok(()));
        assert!(valid_rules("lint: cargo clippy", Some(&kinds)).is_err());
    }

    #[test]
    fn the_rules_as_installed_say_what_they_should() {
        let (risk, verify) = rules_of(&Settings::default());
        let found = |paths: &[&str]| -> Vec<String> {
            risks(&risk, paths.iter().copied()).into_iter().collect()
        };
        assert_eq!(found(&["server/migrations/0007_timeline.sql"]), ["schema"]);
        assert_eq!(found(&["Cargo.lock", "web/package.json"]), ["dependencies"]);
        assert_eq!(found(&["deploy/compose.yml"]), ["config"]);
        assert_eq!(found(&["core/src/authz/model.rs"]), ["permissions"]);
        assert_eq!(
            found(&["deploy/secrets/prod.enc.yaml", ".env"]),
            ["config", "secrets"]
        );
        assert!(found(&["src/main.rs", "README.md", "web/src/app.tsx"]).is_empty());
        let kind = |command: &str| verification(&verify, command);
        assert_eq!(kind("cargo test --workspace"), Some("test"));
        assert_eq!(kind("npm run build"), Some("build"));
        assert_eq!(kind("make check"), Some("check"));
        assert_eq!(kind("cargo clippy -- -D warnings"), Some("check"));
        assert_eq!(kind("ls -la"), None);
        // What is installed can be kept as it is.
        let defaults = Settings::default();
        assert_eq!(valid_rules(&defaults.risk_rules, None), Ok(()));
        assert_eq!(
            valid_rules(&defaults.verify_rules, Some(&["test", "build", "check"])),
            Ok(())
        );
    }

    #[test]
    fn what_looks_like_a_credential_anywhere_in_a_record_is_noticed() {
        let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        let record = TurnRecord {
            prompt: "deploy it".to_owned(),
            steps: vec![Step {
                target: "env".to_owned(),
                output: format!("AWS_ACCESS_KEY_ID={key}"),
                ..Step::default()
            }],
            ..TurnRecord::default()
        };
        assert_eq!(suspected(&record), ["access_key"]);
        assert!(suspected(&TurnRecord::default()).is_empty());
    }
}
