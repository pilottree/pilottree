//! Turns as the agent really records them: the stand-in runtime in a real
//! `tmux`, a real repository, real commits — what each turn did, undoing
//! one, merging a session's branch where it came from, and reaching what
//! a session serves.

mod common;

use std::time::Duration;

use common::*;
use pilottree_agent::sessions::Command;
use pilottree_proto::message::{delivery_key, revert_key, turn_key};
use pilottree_proto::session::{Desired, SecretRef};
use pilottree_proto::turn::{Check, Deliver, Delivered, Revert};
use uuid::Uuid;

fn log(machine: &Machine, session: Uuid, format: &str) -> String {
    sh(
        &machine.workdir(session),
        &format!("git log -1 --format='{format}'"),
    )
}

fn commits(machine: &Machine, session: Uuid) -> u32 {
    sh(&machine.workdir(session), "git rev-list --count HEAD")
        .trim()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn every_turn_is_a_record_and_a_commit_of_what_it_changed() {
    let mut machine = Machine::new();
    let repository = machine.origin();
    let first = machine.at_origin("git rev-parse main").trim().to_owned();
    machine.connect().await;
    let (spec, term) = machine.session_on("ada", &repository).await;
    let id = spec.id;

    machine
        .type_in(
            term,
            "write src/app.txt first version && run cat src/app.txt && describe feature Add the app\n",
        )
        .await;
    let record = machine.turn(1).await;
    assert_eq!((record.session, record.number), (id, 1));
    assert_eq!(record.outcome, "done");
    assert_eq!(record.model, "stand-in");
    assert!(record.prompt.starts_with("write src/app.txt first version"));
    assert_eq!(
        (record.title.as_str(), record.category.as_str()),
        ("Add the app", "feature")
    );
    assert!(record.ended_at >= record.started_at);
    // What it did, in order — from what was done, not from what it says.
    let steps: Vec<_> = record
        .steps
        .iter()
        .map(|step| (step.kind.as_str(), step.tool.as_str(), step.target.as_str()))
        .collect();
    assert_eq!(
        steps,
        [
            ("edit", "Write", "src/app.txt"),
            ("command", "Bash", "cat src/app.txt")
        ]
    );
    assert_eq!(record.steps[0].ok, Some(true));
    assert_eq!(record.steps[1].exit, Some(0));
    assert_eq!(record.steps[1].output, "first version\n");
    assert!(record.steps.iter().all(|step| step.at.is_some()));
    // What it changed: one commit on the session's branch.
    let changes = record.changes.clone().unwrap();
    assert_eq!(changes.base, first);
    assert_eq!(changes.head, log(&machine, id, "%H").trim());
    assert_ne!(changes.head, changes.base);
    assert_eq!(changes.error, "");
    assert_eq!(changes.files.len(), 1);
    let file = &changes.files[0];
    assert_eq!(
        (
            file.path.as_str(),
            file.status.as_str(),
            file.added,
            file.removed
        ),
        ("src/app.txt", "added", 1, 0)
    );
    assert!(changes.patch.contains("+first version"));
    assert_eq!(commits(&machine, id), 2);
    // The commit says which session and turn it is of, and whose it is.
    let message = log(&machine, id, "%B");
    assert!(message.starts_with("Turn 1: Add the app\n"), "{message}");
    assert!(message.contains(&format!("PilotTree-Session: {id}")));
    assert!(message.contains(&format!("PilotTree-Turn: {}", record.id)));
    assert!(message.contains("PilotTree-User: pt-ada"));
    assert_eq!(
        log(&machine, id, "%an <%ae>").trim(),
        "ada Example <ada@example.invalid>"
    );
    assert_eq!(sh(&machine.workdir(id), "git status --porcelain"), "");

    // A turn that changes nothing is a record all the same, and no commit.
    machine.type_in(term, "hello there\n").await;
    let record = machine.turn(2).await;
    assert_eq!((record.number, record.outcome.as_str()), (2, "done"));
    assert_eq!(record.said, "you said: hello there");
    assert_eq!(record.title, "");
    assert!(record.steps.is_empty());
    let unchanged = record.changes.unwrap();
    assert_eq!(unchanged.base, changes.head);
    assert_eq!(unchanged.head, changes.head);
    assert!(unchanged.files.is_empty() && unchanged.patch.is_empty());
    assert_eq!(commits(&machine, id), 2);

    // What a person changed beside the AI is a commit of its own: the
    // turn's commit holds the turn's changes.
    std::fs::write(
        machine.workdir(id).join("by-hand.txt"),
        "typed by a person\n",
    )
    .unwrap();
    machine
        .type_in(term, "write src/app.txt second version\n")
        .await;
    let record = machine.turn(3).await;
    let changes = record.changes.unwrap();
    let paths: Vec<_> = changes
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(paths, ["src/app.txt"]);
    assert_eq!(
        (
            changes.files[0].status.as_str(),
            changes.files[0].added,
            changes.files[0].removed
        ),
        ("modified", 1, 1)
    );
    assert!(!changes.patch.contains("typed by a person"));
    assert_eq!(commits(&machine, id), 4);
    let before = sh(&machine.workdir(id), "git log -1 --format=%s HEAD~1");
    assert_eq!(before.trim(), "Changes made outside a turn");
    assert_eq!(
        changes.base,
        sh(&machine.workdir(id), "git rev-parse HEAD~1").trim()
    );
    // Without a title, the commit says which turn of which session.
    assert_eq!(log(&machine, id, "%s").trim(), "Turn 3 of ada's session");

    // What the AI committed itself during a turn is the turn's too: its
    // record begins where the turn began, not at the AI's last commit.
    let began = sh(&machine.workdir(id), "git rev-parse HEAD");
    machine
        .type_in(
            term,
            "write one.txt first && run git add -A . ; git -c user.name=ai -c user.email=ai@example.invalid commit -q -m by-the-ai \
             && write two.txt second\n",
        )
        .await;
    let record = machine.turn(4).await;
    let changes = record.changes.unwrap();
    let paths: Vec<_> = changes
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(paths, ["one.txt", "two.txt"]);
    assert_eq!(changes.base, began.trim());
    assert_eq!(commits(&machine, id), 6);
    assert_eq!(
        sh(&machine.workdir(id), "git log -1 --format=%s HEAD~1").trim(),
        "by-the-ai"
    );
}

#[tokio::test]
async fn what_a_session_was_given_in_secret_is_not_in_the_record_of_a_turn() {
    let mut machine = Machine::new();
    let repository = machine.origin();
    machine.connect().await;
    let mut spec = machine.spec("bo");
    spec.repository = Some(repository);
    spec.branch = "pt/bo/one".to_owned();
    spec.secrets = vec![SecretRef {
        name: "STRIPE_KEY".to_owned(),
        backend: "sops".to_owned(),
        locator: "dev.enc.yaml#STRIPE_KEY".to_owned(),
    }];
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;

    // Printed by a command, written into a file, said by the runtime,
    // and typed by the person: the value leaves the machine in none.
    machine
        .type_in(
            term,
            "run echo key=$STRIPE_KEY && run printf '%s\\n' \"$STRIPE_KEY\" > leaked.txt && env STRIPE_KEY\n",
        )
        .await;
    machine
        .type_in(term, &format!("remember that the key is {SECRET}\n"))
        .await;
    let record = machine.turn(1).await;
    assert_eq!(record.steps.len(), 2, "{record:#?}");
    assert_eq!(record.steps[0].output, "key=********\n");
    let whole = serde_json::to_string(&record).unwrap();
    assert!(!whole.contains(SECRET), "{whole}");
    assert!(record.said.contains("STRIPE_KEY=********"));
    let changes = record.changes.clone().unwrap();
    assert_eq!(changes.files.len(), 1, "{record:#?}");
    assert_eq!(changes.files[0].path, "leaked.txt");
    assert!(changes.patch.contains("+********"));
    let record = machine.turn(2).await;
    assert_eq!(record.prompt, "remember that the key is ********");
    assert!(!serde_json::to_string(&record).unwrap().contains(SECRET));
}

#[tokio::test]
async fn a_turn_that_never_said_it_ended_is_closed_as_interrupted() {
    let mut machine = Machine::new();
    let repository = machine.origin();
    machine.connect().await;
    let (spec, term) = machine.session_on("cy", &repository).await;
    let id = spec.id;

    // The runtime is interrupted: it says nothing of the turn's end.
    machine.type_in(term, "write a.txt one && stall\n").await;
    machine.shows(term, "interrupted").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(machine.turns.is_empty());
    // The next instruction ends it; and this one fails.
    machine.type_in(term, "fail\n").await;
    let interrupted = machine.turn(1).await;
    assert_eq!(interrupted.outcome, "interrupted");
    assert_eq!(interrupted.steps.len(), 1);
    // What it had changed is committed all the same.
    let changes = interrupted.changes.unwrap();
    assert_eq!(changes.files[0].path, "a.txt");
    let failed = machine.turn(2).await;
    assert_eq!(failed.outcome, "failed");
    assert_eq!(failed.detail, "stand_in_failure");
    assert_eq!(failed.said, "the stand-in runtime cannot go on");
    assert_eq!(failed.number, 2);

    // The runtime says only that it waits for its person: so the turn it
    // was in is over.
    machine.type_in(term, "write b.txt two && stall\n").await;
    machine.shows(term, "wrote b.txt").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(machine.turns.len(), 2);
    machine.say(id, "idle");
    let waited = machine.turn(3).await;
    assert_eq!(waited.outcome, "interrupted");
    assert_eq!(waited.changes.unwrap().files[0].path, "b.txt");

    // The runtime is gone in the middle of one.
    machine.type_in(term, "write c.txt three && stall\n").await;
    machine.shows(term, "wrote c.txt").await;
    let mut stopped = spec.clone();
    stopped.desired = Desired::Stopped;
    machine.tell(Command::Sessions(vec![stopped])).await;
    let gone = machine.turn(4).await;
    assert_eq!(gone.outcome, "interrupted");
    assert_eq!(gone.changes.unwrap().files[0].path, "c.txt");
}

#[tokio::test]
async fn a_turn_survives_the_agent_and_its_record_is_sent_until_it_is_kept() {
    let mut machine = Machine::new();
    let repository = machine.origin();
    machine.connect().await;
    let (spec, term) = machine.session_on("di", &repository).await;
    let id = spec.id;

    // The agent goes away in the middle of a turn. The session does not.
    machine.type_in(term, "write a.txt one && stall\n").await;
    machine.shows(term, "wrote a.txt").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    machine.halt();
    machine.boot();
    machine.connect().await;
    machine.in_state(id, "running").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "> ").await;
    machine.type_in(term, "hello again\n").await;
    // What the turn had done before the agent went is in its record.
    let earlier = machine.turn(1).await;
    assert_eq!(earlier.outcome, "interrupted");
    assert!(earlier.prompt.starts_with("write a.txt one"));
    assert_eq!(earlier.steps.len(), 1);
    assert_eq!(earlier.number, 1);
    let next = machine.turn(2).await;
    assert_eq!((next.number, next.outcome.as_str()), (2, "done"));

    // Nobody said the records are kept: they are sent again when the
    // server is back.
    machine.turns.clear();
    machine.tell(Command::Disconnected).await;
    machine.connect().await;
    machine.turn(2).await;
    let mut again: Vec<Uuid> = machine.turns.iter().map(|turn| turn.id).collect();
    again.sort_unstable();
    let mut expected = vec![earlier.id, next.id];
    expected.sort_unstable();
    assert_eq!(again, expected);
    // Once one is kept it is not sent again; the other still is.
    machine.tell(Command::Kept(turn_key(earlier.id))).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    machine.turns.clear();
    machine.tell(Command::Disconnected).await;
    machine.connect().await;
    // (Losing the server closed the terminal.)
    let term = machine.open(id, true).await;
    machine.shows(term, "hello again").await;
    machine.type_in(term, "one more\n").await;
    machine.turn(2).await;
    let sent: Vec<(Uuid, u32)> = machine
        .turns
        .iter()
        .map(|turn| (turn.id, turn.number))
        .collect();
    assert!(sent.contains(&(next.id, 2)), "{sent:?}");
    assert!(!sent.iter().any(|(id, _)| *id == earlier.id), "{sent:?}");
    assert!(sent.iter().any(|(_, number)| *number == 3), "{sent:?}");
}

/// What the second kind of runtime hands the command it runs when
/// something happens, as a line typed into a shell: the same bytes, to
/// the same program, from inside the session.
fn hook_line(what: &str, said: &serde_json::Value) -> String {
    format!("printf '%s' '{said}' | \"$PT\" hook {what} codex\n")
}

#[tokio::test]
async fn a_second_kind_of_runtime_is_recorded_as_the_same_turns_and_held_to_the_same_policy() {
    use pilottree_proto::operation::{Gate, SessionPolicy};
    use serde_json::json;

    if std::path::Path::new("/etc/codex/hooks.json").exists() {
        // A machine really set up for that runtime would start it.
        return;
    }
    let mut machine = Machine::new();
    let repository = machine.origin();
    machine.connect().await;
    let mut spec = machine.spec("kit");
    spec.runtime = "codex".to_owned();
    spec.repository = Some(repository.clone());
    spec.branch = format!("pt/kit/{}", &spec.id.simple().to_string()[..8]);
    spec.author = Some(pilottree_proto::turn::Author {
        name: "kit Example".to_owned(),
        email: "kit@example.invalid".to_owned(),
    });
    let policy = |shell, files| {
        Some(SessionPolicy {
            shell,
            files,
            acts: true,
            ..SessionPolicy::default()
        })
    };
    // Files wait for the person; commands go ahead.
    spec.policy = policy(Gate::Allow, Gate::Ask);
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    let term = loop {
        machine
            .until("the session is there", |machine| {
                machine.state(id).is_some()
            })
            .await;
        if machine.tmux_alive(id) {
            break machine.open(id, true).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // This machine is not set up for it: nothing of it is started, and
    // the person is told why. The shell they are given instead is inside
    // the session — where the runtime's own hooks would run.
    machine
        .shows(term, "this machine is not set up for Codex")
        .await;
    machine
        .type_in(term, &format!("PT='{}'\n", env!("CARGO_BIN_EXE_pt-agent")))
        .await;
    let event = |name: &str, more: serde_json::Value| {
        let mut said = json!({ "session_id": "0199a213-81c0-7800-8aa1-bbab2a035a53", "hook_event_name": name, "model": "gpt-x" });
        for (key, value) in more.as_object().unwrap() {
            said[key] = value.clone();
        }
        said
    };

    // It starts, and waits for its person.
    machine
        .type_in(
            term,
            &hook_line(
                "event",
                &event("SessionStart", json!({ "source": "startup" })),
            ),
        )
        .await;
    machine.in_state(id, "idle").await;
    // An instruction: a turn begins.
    machine
        .type_in(
            term,
            &hook_line(
                "event",
                &event("UserPromptSubmit", json!({ "prompt": "add a greeting" })),
            ),
        )
        .await;
    machine.in_state(id, "running").await;

    // Before it changes a file nothing stops it; when it is about to ask
    // its person, PilotTree — whose policy here is that a person is asked
    // — says nothing, and the session shows that it waits for them.
    let patch = json!({ "tool_name": "apply_patch", "tool_input": { "command": "*** Begin Patch\n*** Add File: greeting.txt\n" } });
    machine
        .type_in(
            term,
            &format!(
                "{}echo \"before=$?\"\n",
                hook_line("tool", &event("PreToolUse", patch.clone()))
                    .trim_end()
                    .to_owned()
                    + "; "
            ),
        )
        .await;
    machine.shows(term, "before=0").await;
    machine
        .type_in(
            term,
            &hook_line("tool", &event("PermissionRequest", patch.clone())),
        )
        .await;
    machine.in_state(id, "waiting_approval").await;
    assert!(
        !machine.screen(term).contains("\"behavior\""),
        "{}",
        machine.screen(term)
    );

    // The person says yes, the file is changed, and the runtime says so.
    machine.type_in(term, "echo hello > greeting.txt\n").await;
    let mut done = patch.clone();
    done["tool_response"] = json!("Success. Updated the following files:\nA greeting.txt\n");
    machine
        .type_in(term, &hook_line("event", &event("PostToolUse", done)))
        .await;
    machine.in_state(id, "running").await;
    machine
        .type_in(
            term,
            &hook_line(
                "event",
                &event(
                    "Stop",
                    json!({ "last_assistant_message": "Added the greeting." }),
                ),
            ),
        )
        .await;

    // The same record as any turn, and the same commit.
    let record = machine.turn(1).await;
    assert_eq!((record.session, record.number), (id, 1));
    assert_eq!(record.outcome, "done");
    assert_eq!(record.model, "gpt-x");
    assert_eq!(record.prompt, "add a greeting");
    assert_eq!(record.said, "Added the greeting.");
    let steps: Vec<_> = record
        .steps
        .iter()
        .map(|step| (step.kind.as_str(), step.tool.as_str(), step.target.as_str()))
        .collect();
    assert_eq!(steps, [("edit", "apply_patch", "")]);
    assert!(record.steps[0].output.contains("A greeting.txt"));
    let changes = record.changes.clone().unwrap();
    assert_eq!(changes.files.len(), 1);
    assert_eq!(
        (
            changes.files[0].path.as_str(),
            changes.files[0].status.as_str()
        ),
        ("greeting.txt", "added")
    );
    let message = log(&machine, id, "%B");
    assert!(
        message.contains(&format!("PilotTree-Turn: {}", record.id)),
        "{message}"
    );
    assert_eq!(log(&machine, id, "%an").trim(), "kit Example");
    machine.in_state(id, "idle").await;

    // The policy changes while the session runs: commands are not
    // allowed any more, files go ahead. The runtime is told so in the
    // words it takes: stopped before a command; allowed when it would
    // have asked about a file.
    spec.policy = policy(Gate::Deny, Gate::Allow);
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let command = json!({ "tool_name": "Bash", "tool_input": { "command": "rm -rf build" } });
    machine
        .type_in(
            term,
            &hook_line("tool", &event("PreToolUse", command.clone())),
        )
        .await;
    machine.shows(term, "\"permissionDecision\":\"deny\"").await;
    machine
        .type_in(
            term,
            &hook_line("tool", &event("PermissionRequest", command)),
        )
        .await;
    machine.shows(term, "\"behavior\":\"deny\"").await;
    machine
        .type_in(term, &hook_line("tool", &event("PermissionRequest", patch)))
        .await;
    machine.shows(term, "\"behavior\":\"allow\"").await;

    // Its person stops it in the middle of a turn: closed as interrupted.
    machine
        .type_in(
            term,
            &hook_line(
                "event",
                &event("UserPromptSubmit", json!({ "prompt": "and a farewell" })),
            ),
        )
        .await;
    machine.in_state(id, "running").await;
    machine.type_in(term, "echo bye > farewell.txt\n").await;
    machine
        .type_in(term, &hook_line("event", &event("Interrupt", json!({}))))
        .await;
    // The command it was stopped before is in the record all the same, as
    // refused — once, though the runtime asked twice about it — and the
    // file it was let change without ever saying so is not.
    let refused = machine.turn(2).await;
    assert_eq!(refused.prompt, "");
    let attempts: Vec<_> = refused
        .steps
        .iter()
        .map(|step| {
            (
                step.kind.as_str(),
                step.target.as_str(),
                step.asked.as_str(),
                step.unfinished,
            )
        })
        .collect();
    assert_eq!(attempts, [("command", "rm -rf build", "deny", true)]);
    let interrupted = machine.turn(3).await;
    assert_eq!(interrupted.outcome, "interrupted");
    assert_eq!(interrupted.prompt, "and a farewell");
    assert_eq!(interrupted.changes.unwrap().files[0].path, "farewell.txt");

    // The first kind of runtime's words, from the same shell, where the
    // machine now lets commands go ahead. What its own settings then do
    // with a tool the machine allowed is the runtime's to say, and it
    // says little: its person is asked and says no — nothing after; a
    // check of its own refuses one; its person is asked and says yes;
    // and one begins and is never heard of again. Only the last is a
    // tool that was allowed and vanished.
    spec.policy = policy(Gate::Allow, Gate::Allow);
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let claude = |what: &str, name: &str, more: serde_json::Value| {
        let said = event(name, more);
        format!("printf '%s' '{said}' | \"$PT\" hook {what} claude-code\n")
    };
    let bash = |command: &str, more: serde_json::Value| {
        let mut said = json!({ "tool_name": "Bash", "tool_input": { "command": command } });
        for (key, value) in more.as_object().unwrap() {
            said[key] = value.clone();
        }
        said
    };
    let used = |id: &str| json!({ "tool_use_id": id });
    for line in [
        claude("event", "UserPromptSubmit", json!({ "prompt": "tidy up" })),
        claude("tool", "PreToolUse", bash("npm publish", used("toolu_1"))),
        claude("event", "PermissionRequest", bash("npm publish", json!({}))),
        claude("tool", "PreToolUse", bash("rm -rf dist", used("toolu_2"))),
        claude(
            "event",
            "PermissionDenied",
            bash(
                "rm -rf dist",
                json!({ "tool_use_id": "toolu_2", "reason": "[Irreversible Local Destruction]" }),
            ),
        ),
        claude("tool", "PreToolUse", bash("ls", used("toolu_3"))),
        claude("event", "PermissionRequest", bash("ls", json!({}))),
        claude(
            "event",
            "PostToolUse",
            bash(
                "ls",
                json!({ "tool_use_id": "toolu_3", "tool_response": { "stdout": "a.txt", "stderr": "" } }),
            ),
        ),
        claude("tool", "PreToolUse", bash("sleep 900", used("toolu_4"))),
        claude(
            "event",
            "Stop",
            json!({ "last_assistant_message": "Tidied." }),
        ),
    ] {
        machine.type_in(term, &line).await;
    }
    let held = machine.turn(4).await;
    assert_eq!(
        (held.prompt.as_str(), held.outcome.as_str()),
        ("tidy up", "done")
    );
    let steps: Vec<_> = held
        .steps
        .iter()
        .map(|step| (step.target.as_str(), step.asked.as_str(), step.unfinished))
        .collect();
    assert_eq!(
        steps,
        [
            ("npm publish", "ask", true),
            ("rm -rf dist", "deny", true),
            ("ls", "ask", false),
            ("sleep 900", "allow", true),
        ]
    );
    assert!(
        held.steps[1]
            .output
            .contains("[Irreversible Local Destruction]"),
        "{:?}",
        held.steps[1]
    );
    assert_eq!(held.steps[2].output, "a.txt");

    // The same commands, run by someone's own use of that runtime outside
    // any session, stay out of the way: nothing is asked, nothing refused.
    let outside = std::process::Command::new(env!("CARGO_BIN_EXE_pt-agent"))
        .args(["hook", "tool", "codex"])
        .env_remove("PILOTTREE_HOOK_SOCKET")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(outside.status.success() && outside.stdout.is_empty());
    // (The runtime whose hooks are a session's own is stopped there.)
    let own = std::process::Command::new(env!("CARGO_BIN_EXE_pt-agent"))
        .args(["hook", "tool", "claude-code"])
        .env_remove("PILOTTREE_HOOK_SOCKET")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(own.status.code(), Some(2));
}

fn revert_of(record: &pilottree_proto::turn::TurnRecord) -> Revert {
    let changes = record.changes.as_ref().unwrap();
    Revert {
        request: Uuid::new_v4(),
        session: record.session,
        turn: record.id,
        number: record.number,
        title: record.title.clone(),
        base: changes.base.clone(),
        head: changes.head.clone(),
    }
}

async fn reverted(machine: &mut Machine, asked: Revert) -> pilottree_proto::turn::Reverted {
    let request = asked.request;
    machine.tell(Command::TurnRevert(asked)).await;
    machine
        .until("the revert is answered", |machine| {
            machine.reverted.iter().any(|said| said.request == request)
        })
        .await;
    machine.tell(Command::Kept(revert_key(request))).await;
    machine
        .reverted
        .iter()
        .find(|said| said.request == request)
        .unwrap()
        .clone()
}

#[tokio::test]
async fn one_turn_is_undone_and_the_others_stay() {
    let mut machine = Machine::new();
    let repository = machine.origin();
    machine.connect().await;
    let (spec, term) = machine.session_on("ed", &repository).await;
    let id = spec.id;
    let dir = machine.workdir(id);

    machine
        .type_in(term, "write one.txt first && describe feature Add one\n")
        .await;
    let one = machine.turn(1).await;
    machine.type_in(term, "write two.txt second\n").await;
    let two = machine.turn(2).await;
    machine
        .type_in(term, "write two.txt second, changed\n")
        .await;
    let three = machine.turn(3).await;

    // The first is undone: a new commit, and what the others did stays.
    let said = reverted(&mut machine, revert_of(&one)).await;
    assert_eq!(said.error, "");
    assert_eq!((said.session, said.turn), (id, one.id));
    assert_eq!(said.commit, log(&machine, id, "%H").trim());
    assert!(!dir.join("one.txt").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("two.txt")).unwrap(),
        "second, changed\n"
    );
    let message = log(&machine, id, "%B");
    assert!(message.starts_with("Undo turn 1: Add one\n"), "{message}");
    assert!(message.contains(&format!("PilotTree-Undoes: {}", one.id)));
    assert_eq!(sh(&dir, "git status --porcelain"), "");

    // Undoing the second would take back lines the third changed since:
    // it is refused, and nothing is left half done.
    let before = log(&machine, id, "%H");
    let said = reverted(&mut machine, revert_of(&two)).await;
    assert!(said.commit.is_empty());
    assert!(said.error.contains("two.txt"), "{}", said.error);
    assert_eq!(log(&machine, id, "%H"), before);
    assert_eq!(sh(&dir, "git status --porcelain"), "");
    assert_eq!(
        std::fs::read_to_string(dir.join("two.txt")).unwrap(),
        "second, changed\n"
    );

    // Not into a working directory that holds changes in no commit.
    std::fs::write(dir.join("unsaved.txt"), "work in progress\n").unwrap();
    let said = reverted(&mut machine, revert_of(&three)).await;
    assert!(said.error.contains("in no commit"), "{}", said.error);
    assert!(dir.join("unsaved.txt").exists());
    std::fs::remove_file(dir.join("unsaved.txt")).unwrap();

    // Only commits, named in full, that are on this session's branch.
    for (base, head) in [
        ("HEAD~1".to_owned(), "HEAD".to_owned()),
        (
            "--all".to_owned(),
            three.changes.as_ref().unwrap().head.clone(),
        ),
        ("0".repeat(40), "1".repeat(40)),
    ] {
        let asked = Revert {
            base,
            head,
            ..revert_of(&three)
        };
        let said = reverted(&mut machine, asked).await;
        assert!(said.commit.is_empty() && !said.error.is_empty());
    }
    // A turn that changed nothing has nothing to undo.
    machine.type_in(term, "nothing to see\n").await;
    let four = machine.turn(4).await;
    let said = reverted(&mut machine, revert_of(&four)).await;
    assert!(said.error.contains("changed nothing"), "{}", said.error);

    // And not in the middle of a turn.
    machine.type_in(term, "write later.txt x && stall\n").await;
    machine.shows(term, "wrote later.txt").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let said = reverted(&mut machine, revert_of(&three)).await;
    assert!(said.error.contains("middle of a turn"), "{}", said.error);
}

fn deliver_of(spec: &pilottree_proto::session::SessionSpec, run: u32) -> Deliver {
    Deliver {
        delivery: Uuid::new_v4(),
        run,
        session: spec.id,
        title: "Add the greeting".to_owned(),
        ..Deliver::default()
    }
}

async fn delivered(machine: &mut Machine, asked: Deliver) -> Delivered {
    let (delivery, run) = (asked.delivery, asked.run);
    machine.tell(Command::Deliver(Box::new(asked))).await;
    machine
        .until("the delivery is answered", |machine| {
            machine
                .delivered
                .iter()
                .any(|said| said.delivery == delivery && said.run == run)
        })
        .await;
    machine
        .tell(Command::Kept(delivery_key(delivery, run)))
        .await;
    machine
        .delivered
        .iter()
        .find(|said| said.delivery == delivery && said.run == run)
        .unwrap()
        .clone()
}

fn check(name: &str, command: &str) -> Check {
    Check {
        name: name.to_owned(),
        command: command.to_owned(),
        timeout_seconds: 60,
    }
}

#[tokio::test]
async fn a_delivery_is_checked_in_a_clean_copy_and_merged_only_when_asked() {
    let mut machine = Machine::new();
    let repository = machine.origin();
    machine.connect().await;
    let mut spec = machine.spec("fay");
    spec.repository = Some(repository);
    spec.branch = "pt/fay/one".to_owned();
    spec.setup.env = [("GREETING".to_owned(), "hello".to_owned())].into();
    spec.secrets = vec![SecretRef {
        name: "STRIPE_KEY".to_owned(),
        backend: "sops".to_owned(),
        locator: "dev.enc.yaml#STRIPE_KEY".to_owned(),
    }];
    spec.author = Some(pilottree_proto::turn::Author {
        name: "Fay Example".to_owned(),
        email: "fay@example.invalid".to_owned(),
    });
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;
    machine.type_in(term, "write greeting.txt hello\n").await;
    let turn = machine.turn(1).await;
    let head = turn.changes.unwrap().head;
    // Meanwhile someone else's work reached the main branch.
    sh(
        &machine.dir.join("seed"),
        "echo other > other.txt && git add other.txt \
         && git -c user.name=t -c user.email=t@example.invalid commit -q -m other && git push -q origin HEAD:main",
    );
    let main = machine.at_origin("git rev-parse main").trim().to_owned();
    // Something in the working directory that is in no commit.
    std::fs::write(machine.workdir(id).join("scratch.txt"), "x\n").unwrap();

    // Looked at and checked; nothing merged.
    let mut asked = deliver_of(&spec, 1);
    asked.checks = vec![
        // What is merged is there, with the others' work under it; the
        // setup's variables are given; nothing of the session is.
        check(
            "merged",
            "test -f greeting.txt && test -f other.txt && test ! -e scratch.txt && test \"$GREETING\" = hello",
        ),
        check(
            "no secrets",
            "test -z \"$STRIPE_KEY\" && test -z \"$PGPASSWORD\" && echo clean",
        ),
        check("fails", "echo about to fail; exit 3"),
    ];
    let report = delivered(&mut machine, asked.clone()).await;
    assert_eq!(report.error, "");
    assert_eq!(
        (report.head.as_str(), report.target.as_str()),
        (head.as_str(), "main")
    );
    assert_eq!(report.target_head, main);
    assert!(report.dirty);
    assert!(report.conflicts.is_empty() && !report.stale);
    let checks: Vec<_> = report
        .checks
        .iter()
        .map(|check| (check.name.as_str(), check.ok, check.exit))
        .collect();
    assert_eq!(
        checks,
        [
            ("merged", true, 0),
            ("no secrets", true, 0),
            ("fails", false, 3)
        ]
    );
    assert_eq!(report.checks[1].output.trim(), "clean");
    assert!(report.checks[2].output.contains("about to fail"));
    // What it would change on the main branch: its own file, not the others'.
    let paths: Vec<_> = report.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(paths, ["greeting.txt"]);
    assert!(report.patch.contains("+hello"));
    assert_eq!(report.merged, "");
    assert_eq!(machine.at_origin("git rev-parse main").trim(), main);
    // The copy it was done in is gone.
    assert!(
        !machine
            .home()
            .join("pilottree/deliveries")
            .join(asked.delivery.simple().to_string())
            .exists()
    );

    // Approved, but a check that must pass does not: not merged.
    let mut merge = asked.clone();
    merge.run = 2;
    merge.merge = true;
    merge.required = true;
    merge.expect_head = head.clone();
    merge.approved_by = "Grace Example".to_owned();
    let report = delivered(&mut machine, merge.clone()).await;
    assert_eq!((report.merged.as_str(), report.error.as_str()), ("", ""));
    assert!(!report.checks[2].ok);
    assert_eq!(machine.at_origin("git rev-parse main").trim(), main);

    // The branch has moved since it was approved: not merged.
    let mut stale = merge.clone();
    stale.run = 3;
    stale.checks.truncate(2);
    stale.expect_head = main.clone();
    let report = delivered(&mut machine, stale).await;
    assert!(report.stale && report.merged.is_empty());
    assert_eq!(machine.at_origin("git rev-parse main").trim(), main);

    // Everything passes: the merge is on the main branch where the code
    // comes from, with who approved it.
    let mut passing = merge.clone();
    passing.run = 4;
    passing.checks.truncate(2);
    let report = delivered(&mut machine, passing.clone()).await;
    assert_eq!(report.error, "");
    assert!(report.checks.iter().all(|check| check.ok));
    assert_eq!(
        report.merged,
        machine.at_origin("git rev-parse main").trim()
    );
    assert_ne!(report.merged, main);
    assert_eq!(
        machine.at_origin("git show main:greeting.txt && git show main:other.txt"),
        "hello\nother\n"
    );
    let message = machine.at_origin("git log -1 --format=%B main");
    assert!(
        message.starts_with("Deliver: Add the greeting\n"),
        "{message}"
    );
    assert!(message.contains(&format!("PilotTree-Delivery: {}", passing.delivery)));
    assert!(message.contains(&format!("PilotTree-Session: {id}")));
    assert!(message.contains("Approved-by: Grace Example"));
    assert_eq!(
        machine
            .at_origin("git log -1 --format='%an <%ae>' main")
            .trim(),
        "Fay Example <fay@example.invalid>"
    );
    // Both lines of work are under it.
    assert_eq!(
        machine
            .at_origin("git log -1 --format=%P main")
            .split_whitespace()
            .collect::<Vec<_>>(),
        [main.as_str(), head.as_str()]
    );

    // Nothing is left to deliver.
    let mut again = deliver_of(&spec, 1);
    again.merge = true;
    again.expect_head = head.clone();
    let report = delivered(&mut machine, again).await;
    assert!(report.error.contains("nothing that"), "{}", report.error);
    assert!(report.merged.is_empty());

    // The two changed the same lines: said, with the files, and not merged.
    std::fs::remove_file(machine.workdir(id).join("scratch.txt")).unwrap();
    machine.type_in(term, "write other.txt mine\n").await;
    let turn = machine.turn(2).await;
    sh(
        &machine.dir.join("seed"),
        "git pull -q origin main && echo theirs > other.txt && git add other.txt \
         && git -c user.name=t -c user.email=t@example.invalid commit -q -m theirs && git push -q origin HEAD:main",
    );
    let theirs = machine.at_origin("git rev-parse main").trim().to_owned();
    let mut clash = deliver_of(&spec, 1);
    clash.merge = true;
    clash.expect_head = turn.changes.unwrap().head;
    let report = delivered(&mut machine, clash).await;
    assert_eq!(report.conflicts, ["other.txt"]);
    assert!(report.merged.is_empty() && !report.dirty);
    assert_eq!(machine.at_origin("git rev-parse main").trim(), theirs);

    // A session this machine does not know, and a branch with no name.
    let mut unknown = deliver_of(&spec, 1);
    unknown.session = Uuid::new_v4();
    let report = delivered(&mut machine, unknown).await;
    assert!(report.error.contains("does not know"), "{}", report.error);
    let mut odd = deliver_of(&spec, 1);
    odd.target = "--upload-pack=x".to_owned();
    let report = delivered(&mut machine, odd).await;
    assert!(report.error.contains("branch's name"), "{}", report.error);
}

#[tokio::test]
async fn only_a_sessions_own_ports_are_reached() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut machine = Machine::new();
    machine.connect().await;
    let spec = machine.spec("gus");
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    let status = machine.in_state(id, "idle").await;
    let port = status.port_base + 1;
    // Something the session serves on one of its ports: it answers what
    // it is sent, in capitals.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buffer).await {
                    if n == 0 {
                        break;
                    }
                    let answer = buffer[..n].to_ascii_uppercase();
                    if stream.write_all(&answer).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let tunnel = Uuid::new_v4();
    machine
        .tell(Command::TunnelOpen {
            tunnel,
            session: id,
            port,
        })
        .await;
    machine
        .tell(Command::TunnelData {
            tunnel,
            data: b"hello through the tunnel".to_vec(),
        })
        .await;
    machine
        .until("the answer comes back", |machine| {
            machine
                .tunnelled
                .get(&tunnel)
                .is_some_and(|bytes| bytes == b"HELLO THROUGH THE TUNNEL")
        })
        .await;
    // The machine says how much it has written.
    assert_eq!(machine.tunnel_acked.get(&tunnel), Some(&24));
    machine.tell(Command::TunnelClose { tunnel }).await;
    machine
        .until("the tunnel closes", |machine| {
            machine.tunnel_closed.contains_key(&tunnel)
        })
        .await;
    assert_eq!(machine.tunnel_closed[&tunnel], "");

    // A port that is not the session's, on this very machine; one of its
    // own with nothing behind it; and a session there is not.
    let elsewhere = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let foreign = elsewhere.local_addr().unwrap().port();
    for (session, port, why) in [
        (id, foreign, "not one of the session's own"),
        (id, 22, "not one of the session's own"),
        (id, status.port_base + 5, "nothing in the session listens"),
        (Uuid::new_v4(), port, "does not know the session"),
    ] {
        let tunnel = Uuid::new_v4();
        machine
            .tell(Command::TunnelOpen {
                tunnel,
                session,
                port,
            })
            .await;
        machine
            .until("the tunnel is refused", |machine| {
                machine.tunnel_closed.contains_key(&tunnel)
            })
            .await;
        assert!(
            machine.tunnel_closed[&tunnel].contains(why),
            "{port}: {}",
            machine.tunnel_closed[&tunnel]
        );
    }
    // Nothing was ever connected to the foreign port.
    let nobody = tokio::time::timeout(Duration::from_millis(300), elsewhere.accept()).await;
    assert!(nobody.is_err());
}
