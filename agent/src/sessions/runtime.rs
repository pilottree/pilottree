//! The kinds of AI runtime a session can be: how each is started, how a
//! conversation is taken up again, and how it says what it is doing.
//!
//! Everything about one product is here and nowhere else. The server knows
//! a runtime only by the key and the name a machine reports.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pilottree_proto::operation::Gate;
use pilottree_proto::turn::{Step, clip};
use serde_json::{Value, json};

use super::launch::{SignIn, Trust};
use super::turns::Event;

/// What a runtime told one of its hooks, as PilotTree understands it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub event: Event,
    /// What the session is doing from now on, where the event says.
    pub state: Option<&'static str>,
    /// Whether the runtime waits until the agent has taken the event in.
    pub wait: bool,
}

/// What a tool of a runtime does, as far as PilotTree's policy goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolClass {
    /// It runs commands on the machine.
    Shell,
    /// It changes files in the working directory.
    Files,
    /// Anything else: looking at files, searching, PilotTree's own tools
    /// (which the server decides one by one).
    Other,
}

/// The name PilotTree's tools are offered to a runtime under.
pub const MCP_SERVER: &str = "pilottree";

/// What an adapter is told about the session it is to start.
pub struct Context<'a> {
    /// The runtime's own name for the conversation.
    pub conversation: &'a str,
    /// What the person called the session.
    pub name: &'a str,
    pub home: &'a Path,
    /// The session's working directory.
    pub cwd: &'a Path,
    /// This program, which the runtime calls to say what it is doing.
    pub exe: &'a Path,
    /// Where the session's own files for this run are.
    pub run_dir: &'a Path,
    /// What the runtime is started with in its environment.
    pub env: &'a BTreeMap<String, String>,
    /// The person's own copy of the repository the working directory is
    /// a worktree of, where there is one.
    pub repository: Option<&'a Path>,
}

/// How to start a session's runtime.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// A new conversation.
    pub start: Vec<String>,
    /// The same conversation again, if `resume_if` is a file that exists.
    pub resume: Vec<String>,
    pub resume_if: Option<PathBuf>,
    /// Files to put in the run directory first: name and content.
    pub files: Vec<(String, String)>,
    /// Where it keeps that its person trusts the folder it is started in,
    /// if it asks before it does anything in one. Marked only where the
    /// machine says sessions' folders are to be trusted.
    pub trust: Option<Trust>,
    /// How it is asked whether its person is signed in to it, and how it
    /// signs them in, where it has commands for both.
    pub sign_in: Option<SignIn>,
    /// The program it is, as it is found along the session's `PATH`, and
    /// what it is started with when the one found is the machine's own
    /// copy — which the session cannot replace with a newer one.
    pub program: String,
    pub machines_env: BTreeMap<String, String>,
}

pub trait Adapter: Sync {
    fn key(&self) -> &'static str;
    /// What people are shown.
    fn name(&self) -> &'static str;
    fn plan(&self, context: &Context<'_>) -> Plan;
    /// Whether it says when it is working and when it waits. One that does
    /// not is shown as running for as long as it is there.
    fn reports_state(&self) -> bool;
    /// What kind of thing one of its tools does.
    fn tool_class(&self, _tool: &str) -> ToolClass {
        ToolClass::Other
    }
    /// The name of the tool it is about to use, from what it hands the
    /// command it runs before using one.
    fn tool_asked(&self, _input: &str) -> Option<String> {
        None
    }
    /// What the tool is about to be used on, and the runtime's own name
    /// for this use, from what it hands the command it runs before one.
    /// Nothing: it does not say, or this is not the moment before a use.
    fn tool_about(&self, _input: &str) -> Option<(Step, String)> {
        None
    }
    /// What that command prints for a decision, as the runtime expects it.
    /// Nothing: the runtime goes on as it would have.
    fn tool_answer(&self, _gate: Gate, _reason: &str) -> String {
        String::new()
    }
    /// The keys that make it stop what it is doing, as `tmux send-keys`
    /// names them. None: it cannot be interrupted that way.
    fn interrupt(&self) -> &'static [&'static str] {
        &[]
    }
    /// What the command it runs as it starts prints, for it to be told
    /// `context`: where it is and what the project remembers about that.
    /// Nothing: it cannot be told that way.
    fn told_at_start(&self, _context: &str) -> String {
        String::new()
    }
    /// What it told the command it runs when something happens — an
    /// instruction came, a tool was used, it stopped — as an event of
    /// PilotTree's own. Nothing: not something PilotTree records.
    fn heard(&self, _input: &str) -> Option<Heard> {
        None
    }
    /// What the command prints for a decision when the runtime's answer
    /// depends on what it was asked — `input` is what the runtime handed
    /// the command. As [`Adapter::tool_answer`] unless a runtime needs more.
    fn tool_answer_to(&self, _input: &str, gate: Gate, reason: &str) -> String {
        self.tool_answer(gate, reason)
    }
    /// What the command it runs when something happens prints, where the
    /// runtime wants something printed whatever happened.
    fn said_after(&self, _input: &str) -> &'static str {
        ""
    }
    /// What the session is doing, for something the runtime says that is
    /// no part of a turn's record.
    fn state_only(&self, _input: &str) -> Option<&'static str> {
        None
    }
    /// Whether the decision just printed leaves the person at the
    /// terminal being asked.
    fn asks_person(&self, _input: &str, _gate: Gate) -> bool {
        false
    }
    /// Whether an instruction can be typed into it for its person: a
    /// line, then the key that sends it. Never a plain shell, where a
    /// line is a command.
    fn takes_instructions(&self) -> bool {
        false
    }
    /// Whether its commands are set up once for the whole machine rather
    /// than for each session: then they are also run where there is no
    /// session, and must stay out of the way there.
    fn machine_wide(&self) -> bool {
        false
    }
    /// The file that sets those commands up, and where whoever looks
    /// after the machine puts it.
    fn machine_file(&self, _exe: &Path) -> Option<(&'static str, String)> {
        None
    }
    /// What it shows its person while it waits for them to sign in, read
    /// off its screen: the page to open and, for one that signs in that
    /// way, the code to type there. Only a page at its own provider's
    /// address counts — whatever else is on a session's screen, and a
    /// session can put anything there, is not passed on as a sign-in.
    fn sign_in_shown(&self, _screen: &str) -> Option<Shown> {
        None
    }
}

/// What a runtime shows for signing in, as the server is told it.
pub type Shown = pilottree_proto::session::SignIn;

/// The first word on a screen that is a link to one of these places.
fn link_to<'a>(screen: &'a str, places: &[&str]) -> Option<&'a str> {
    screen
        .split_whitespace()
        .find(|word| places.iter().any(|place| word.starts_with(place)))
}

/// A page to sign in on, and what is to be typed there, if anything.
fn shown(link: &str, code: &str) -> Option<Shown> {
    Some(Shown {
        link: link.to_owned(),
        code: code.to_owned(),
    })
    .filter(Shown::presentable)
}

/// The command a runtime runs to report a state, as `sh -c` takes it.
fn hook(exe: &Path, state: &str) -> String {
    format!("'{}' hook {state}", exe.display())
}

struct ClaudeCode;

/// What a tool is about to be used on, from what the runtime hands a
/// command it runs before the tool: nothing yet of how it went.
fn claude_about(said: &Value) -> Step {
    Step {
        ok: None,
        exit: None,
        millis: None,
        output: String::new(),
        ..claude_step(said, true)
    }
}

/// One use of a tool, from what the runtime hands the command it runs
/// after one (the hooks reference, "PostToolUse" and "PostToolUseFailure",
/// read 2026-11-18). Only fields that page documents are relied on: a
/// command's text and what it printed, a file's path, the error's text.
fn claude_step(said: &Value, succeeded: bool) -> Step {
    let tool = said["tool_name"].as_str().unwrap_or_default();
    let input = &said["tool_input"];
    let response = &said["tool_response"];
    let error = said["error"].as_str().unwrap_or_default();
    let field = |key: &str| input[key].as_str().unwrap_or_default().to_owned();
    let cwd = said["cwd"].as_str().unwrap_or_default();
    // A path as the repository knows it, where it lies in the working directory.
    let relative = |path: String| {
        path.strip_prefix(cwd)
            .filter(|_| !cwd.is_empty())
            .and_then(|rest| rest.strip_prefix('/'))
            .map(str::to_owned)
            .unwrap_or(path)
    };
    let compact = |value: &Value| {
        if value.is_null() {
            String::new()
        } else {
            clip(&value.to_string(), 500).to_owned()
        }
    };
    let mut step = Step {
        tool: tool.to_owned(),
        ok: Some(succeeded),
        millis: said["duration_ms"].as_u64(),
        ..Step::default()
    };
    let kind = match tool {
        "Bash" | "PowerShell" => {
            step.target = field("command");
            if succeeded {
                let mut printed = response["stdout"].as_str().unwrap_or_default().to_owned();
                let errors = response["stderr"].as_str().unwrap_or_default();
                if !errors.is_empty() {
                    if !printed.is_empty() && !printed.ends_with('\n') {
                        printed.push('\n');
                    }
                    printed.push_str(errors);
                }
                step.output = printed;
                if response["interrupted"] == true {
                    step.ok = Some(false);
                } else {
                    // A command that ends with an error is reported as a
                    // failed tool: one that comes this way did not.
                    step.exit = Some(0);
                }
            } else {
                // "Exit code N" is the first line of a failed command's error.
                step.exit = error
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix("Exit code "))
                    .and_then(|code| code.trim().parse().ok());
            }
            "command"
        }
        "Edit" | "Write" | "MultiEdit" => {
            step.target = relative(field("file_path"));
            "edit"
        }
        "NotebookEdit" => {
            let path = field("notebook_path");
            step.target = relative(if path.is_empty() {
                field("file_path")
            } else {
                path
            });
            "edit"
        }
        "Read" => {
            step.target = relative(field("file_path"));
            "read"
        }
        "Glob" | "Grep" => {
            let within = field("path");
            step.target = if within.is_empty() {
                field("pattern")
            } else {
                format!("{} in {}", field("pattern"), relative(within))
            };
            "search"
        }
        "WebFetch" => {
            step.target = field("url");
            "web"
        }
        "WebSearch" => {
            step.target = field("query");
            "web"
        }
        _ => {
            if let Some(own) = tool.strip_prefix(&format!("mcp__{MCP_SERVER}__")) {
                // One of PilotTree's own tools: something done elsewhere.
                step.target = format!("{own} {}", compact(input)).trim_end().to_owned();
                step.output = match response {
                    Value::String(text) => text.clone(),
                    other => compact(other),
                };
                "remote"
            } else {
                step.target = compact(input);
                "other"
            }
        }
    };
    kind.clone_into(&mut step.kind);
    if !succeeded && step.output.is_empty() {
        error.clone_into(&mut step.output);
    }
    step
}

impl Adapter for ClaudeCode {
    fn key(&self) -> &'static str {
        "claude-code"
    }

    fn name(&self) -> &'static str {
        "Claude Code"
    }

    fn reports_state(&self) -> bool {
        true
    }

    fn takes_instructions(&self) -> bool {
        true
    }

    /// `claude auth login` prints the page — "If the browser didn't
    /// open, visit:" — and waits for the code that page gives.
    fn sign_in_shown(&self, screen: &str) -> Option<Shown> {
        shown(
            link_to(screen, &["https://claude.ai/", "https://claude.com/"])?,
            "",
        )
    }

    fn tool_class(&self, tool: &str) -> ToolClass {
        match tool {
            "Bash" | "PowerShell" => ToolClass::Shell,
            "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => ToolClass::Files,
            _ => ToolClass::Other,
        }
    }

    fn tool_asked(&self, input: &str) -> Option<String> {
        let input: serde_json::Value = serde_json::from_str(input).ok()?;
        input["tool_name"].as_str().map(str::to_owned)
    }

    /// The hooks reference, "PreToolUse" (read 2026-11-28): the command
    /// is handed `tool_name`, `tool_input` and `tool_use_id`, and the
    /// commands run after the tool are handed the same `tool_use_id`.
    fn tool_about(&self, input: &str) -> Option<(Step, String)> {
        let said: Value = serde_json::from_str(input).ok()?;
        if said["hook_event_name"] != "PreToolUse" {
            return None;
        }
        let id = said["tool_use_id"].as_str().unwrap_or_default().to_owned();
        Some((claude_about(&said), id))
    }

    /// The hooks reference, "PreToolUse decision control": `ask` has the
    /// person at the terminal asked, `deny` stops the tool and tells the
    /// model why, and no output leaves the runtime's own permissions to
    /// decide. PilotTree never answers `allow`: it does not widen what the
    /// person's own settings ask about.
    fn tool_answer(&self, gate: Gate, reason: &str) -> String {
        let decision = match gate {
            Gate::Allow => return String::new(),
            Gate::Ask => "ask",
            Gate::Deny => "deny",
        };
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": reason,
            }
        })
        .to_string()
    }

    fn interrupt(&self) -> &'static [&'static str] {
        &["Escape"]
    }

    /// The hooks reference, "SessionStart", read 2026-11-18: the command's
    /// output may add context, as `hookSpecificOutput.additionalContext`,
    /// of no more than 10,000 characters.
    fn told_at_start(&self, context: &str) -> String {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": clip(context, pilottree_proto::session::MAX_CONTEXT),
            }
        })
        .to_string()
    }

    /// The hooks reference, read 2026-11-18. An instruction is
    /// `UserPromptSubmit` with `prompt`; a turn ends with `Stop`, whose
    /// `last_assistant_message` is what was said last, or with
    /// `StopFailure` when the runtime could not go on. **`Stop` does not
    /// run when a person interrupts**, and nothing else does either: such
    /// a turn is closed when the next instruction comes, or when the
    /// runtime says it waits for input. Only `SessionStart` may name the
    /// model.
    ///
    /// Read again 2026-11-30, for a tool PilotTree let it use and that
    /// did not run all the same. "Permission denials fire `PreToolUse`
    /// but not" `PostToolUseFailure`, and `PermissionDenied` "doesn't run
    /// when you deny a permission dialog": of a tool its person says no
    /// to, nothing is heard after. So `PermissionRequest` — "when Claude
    /// Code is about to ask you for permission to use a tool", handed
    /// `tool_name` and `tool_input` "but without `tool_use_id`" — is
    /// listened to, and answered with nothing, which decides nothing: the
    /// person is asked as they would have been. And `PermissionDenied`,
    /// when auto mode's own check refuses a tool, with its `reason`.
    /// "Cancelling a running tool does not fire" anything either, nor
    /// does a `deny` rule of the person's own settings: those still look
    /// like a tool that began and never said it was done.
    fn heard(&self, input: &str) -> Option<Heard> {
        let said: Value = serde_json::from_str(input).ok()?;
        let text = |key: &str| said[key].as_str().unwrap_or_default().to_owned();
        let (event, state, wait) = match said["hook_event_name"].as_str()? {
            "SessionStart" => {
                // A conversation is also "started" when it is compacted,
                // in the middle of a turn: the AI is not waiting then.
                let waits = said["source"].as_str() != Some("compact");
                let event = Event::Started {
                    model: text("model"),
                };
                // It waits for the answer: what it is told as it starts.
                (event, waits.then_some("idle"), true)
            }
            "UserPromptSubmit" => {
                let event = Event::Prompt {
                    text: text("prompt"),
                };
                (event, Some("running"), true)
            }
            "PostToolUse" => {
                let step = claude_step(&said, true);
                let id = text("tool_use_id");
                (Event::Step { step, id }, Some("running"), false)
            }
            "PostToolUseFailure" => {
                let step = claude_step(&said, false);
                let id = text("tool_use_id");
                (Event::Step { step, id }, Some("running"), false)
            }
            "PermissionRequest" => {
                let event = Event::Held {
                    step: claude_about(&said),
                    id: String::new(),
                    how: "ask".to_owned(),
                    why: String::new(),
                };
                (event, None, false)
            }
            "PermissionDenied" => {
                let event = Event::Held {
                    step: claude_about(&said),
                    id: text("tool_use_id"),
                    how: "deny".to_owned(),
                    why: format!(
                        "Refused by the runtime's own check (auto mode): {}",
                        text("reason")
                    ),
                };
                (event, None, false)
            }
            "Stop" => {
                let event = Event::Stop {
                    said: text("last_assistant_message"),
                };
                (event, Some("idle"), false)
            }
            "StopFailure" => {
                let mut error = text("error");
                let details = text("error_details");
                if !details.is_empty() {
                    error = format!("{error}: {details}");
                }
                let event = Event::Failed {
                    error,
                    said: text("last_assistant_message"),
                };
                (event, Some("idle"), false)
            }
            "SessionEnd" => (Event::Ended, None, false),
            _ => return None,
        };
        Some(Heard { event, state, wait })
    }

    /// As documented at code.claude.com/docs (CLI reference, hooks,
    /// settings, sessions, MCP), read 2026-11-17: `--session-id` takes a
    /// UUID, `--resume` an id, `--settings` a file whose hooks are added
    /// to the person's own, `--mcp-config` a file of MCP servers (`${VAR}`
    /// in it is taken from the environment), and a conversation is kept
    /// under `~/.claude/projects/<working directory with every character
    /// that is not a letter or a digit replaced by ->/<id>.jsonl`.
    ///
    /// Read again 2026-11-25 (sessions, "Where transcripts are stored"):
    /// a name of more than 200 characters is cut and given a hash the page
    /// does not describe, nothing is said of a working directory reached
    /// through a link, and `--resume` finds a conversation by its id
    /// wherever it was begun. So the conversation is looked for by its id
    /// under any directory there, not under a name worked out here: with
    /// the name wrong, a session that comes back would be started as new
    /// under an id that is taken. What `--session-id` does with a taken id,
    /// and what `--name` does to a conversation taken up again, the pages
    /// do not say: a name is given only to a new one.
    ///
    /// The folder it asks its person to trust (permissions, "Project allow
    /// rules and workspace trust", read 2026-11-28): outside a repository
    /// the folder it is started in; in a repository the repository's root;
    /// in a worktree "the main checkout's root" — and the copies sessions
    /// are worktrees of have no checkout, which the page does not cover.
    /// Version 2.1.311 was asked, with no account and nothing to run, in a
    /// worktree laid out as a session's is, and named the copy itself
    /// (`…/repos/<node>.git`), by its real path where a link led there;
    /// with that set by hand it no longer said the folder was untrusted,
    /// and with the worktree's own path set it still did. So that is what
    /// is marked, where the machine says to. The page gives the edit:
    /// `projects["<path>"].hasTrustDialogAccepted` in `~/.claude.json`,
    /// which is under `CLAUDE_CONFIG_DIR` when that is set (the page on
    /// the `.claude` directory).
    ///
    /// The command run before a tool is used is told to block the tool
    /// when it fails or takes too long: a policy that cannot be asked is
    /// not a permission.
    fn plan(&self, context: &Context<'_>) -> Plan {
        let run = |state: &str| json!({ "type": "command", "command": hook(context.exe, state) });
        // What happened, for the record of the turn: the same command for
        // every event, which reads what the runtime hands it.
        let told = json!([{ "hooks": [{
            "type": "command",
            "command": format!("'{}' hook event {}", context.exe.display(), self.key()),
            "timeout": 15,
        }] }]);
        let before_tool = json!({
            "type": "command",
            "command": format!("'{}' hook tool {}", context.exe.display(), self.key()),
            "timeout": 20,
            "onFailure": "block",
        });
        let settings = json!({
            "hooks": {
                "SessionStart": told,
                "UserPromptSubmit": told,
                "PreToolUse": [{ "matcher": "*", "hooks": [before_tool] }],
                "PostToolUse": told,
                "PostToolUseFailure": told,
                // Listened to, and answered with nothing: what came
                // between a tool PilotTree allowed and its running.
                "PermissionRequest": told,
                "PermissionDenied": told,
                "Stop": told,
                "StopFailure": told,
                "SessionEnd": told,
                "Notification": [
                    { "matcher": "permission_prompt", "hooks": [run("waiting_approval")] },
                    { "matcher": "idle_prompt", "hooks": [run("idle")] },
                ],
            }
        });
        // PilotTree's tools: this program again, speaking MCP on its
        // standard input and output. What tells it which session it is
        // comes from the session's environment, not from the file.
        let from_env = |name: &str| format!("${{{name}}}");
        let tools = json!({
            "mcpServers": {
                MCP_SERVER: {
                    "command": context.exe.to_string_lossy(),
                    "args": ["mcp"],
                    "env": {
                        super::launch::ENV_SESSION: from_env(super::launch::ENV_SESSION),
                        super::launch::ENV_HOOK_SOCKET: from_env(super::launch::ENV_HOOK_SOCKET),
                        super::launch::ENV_HOOK_TOKEN: from_env(super::launch::ENV_HOOK_TOKEN),
                    },
                }
            }
        });
        let settings_file = context.run_dir.join("runtime-settings.json");
        let tools_file = context.run_dir.join("runtime-tools.json");
        let common = |mut argv: Vec<String>| {
            argv.extend([
                "--settings".to_owned(),
                settings_file.to_string_lossy().into_owned(),
                "--mcp-config".to_owned(),
                tools_file.to_string_lossy().into_owned(),
            ]);
            argv
        };
        let transcript = context
            .home
            .join(".claude/projects/*")
            .join(format!("{}.jsonl", context.conversation));
        let kept = context
            .env
            .get("CLAUDE_CONFIG_DIR")
            .filter(|dir| !dir.is_empty())
            .map_or_else(|| context.home.to_path_buf(), PathBuf::from);
        let id = context.conversation.to_owned();
        let mut start = common(vec![
            "claude".to_owned(),
            "--session-id".to_owned(),
            id.clone(),
        ]);
        start.extend(["--name".to_owned(), context.name.to_owned()]);
        let words = |words: &[&str]| words.iter().map(|&word| word.to_owned()).collect();
        Plan {
            // The CLI reference: `claude auth status` "exits with code 0
            // if logged in, 1 if not"; `claude auth login` signs in.
            sign_in: Some(SignIn {
                check: words(&["claude", "auth", "status"]),
                login: words(&["claude", "auth", "login"]),
            }),
            program: "claude".to_owned(),
            // "Set to 1 to disable automatic background updates": a copy
            // that is root's is replaced by whoever looks after the
            // machine, not by a session that cannot write to it.
            machines_env: [("DISABLE_AUTOUPDATER".to_owned(), "1".to_owned())].into(),
            start,
            resume: common(vec!["claude".to_owned(), "--resume".to_owned(), id]),
            resume_if: Some(transcript),
            files: vec![
                ("runtime-settings.json".to_owned(), settings.to_string()),
                ("runtime-tools.json".to_owned(), tools.to_string()),
            ],
            trust: Some(Trust {
                file: kept.join(".claude.json").to_string_lossy().into_owned(),
                under: "projects".to_owned(),
                folder: context
                    .repository
                    .unwrap_or(context.cwd)
                    .to_string_lossy()
                    .into_owned(),
                name: "hasTrustDialogAccepted".to_owned(),
            }),
        }
    }
}

struct Codex;

/// Where a machine's own hooks for the runtime are: set up by whoever
/// looks after the machine, and run without anyone being asked to trust
/// them ("managed" hooks, the hooks page).
const CODEX_HOOKS: &str = "/etc/codex/hooks.json";

/// One use of a tool, from what the runtime hands the command it runs
/// after one (the hooks page, "PostToolUse", read 2026-11-20). Only what
/// that page says is relied on: the tool's name, `tool_input.command` for
/// a command and for a patch, and that `tool_response` is there. Whether
/// a command succeeded is not said in a way that page documents, so it is
/// not guessed.
fn codex_step(said: &Value) -> Step {
    let tool = said["tool_name"].as_str().unwrap_or_default();
    let input = &said["tool_input"];
    let response = &said["tool_response"];
    let compact = |value: &Value| match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => clip(&other.to_string(), 500).to_owned(),
    };
    let command = match &input["command"] {
        Value::Array(words) => words
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" "),
        other => compact(other),
    };
    let mut step = Step {
        tool: tool.to_owned(),
        ..Step::default()
    };
    let kind = match tool {
        "Bash" => {
            step.target = command;
            step.output = compact(response);
            "command"
        }
        "apply_patch" => {
            // The patch itself is the change, which the turn's commit
            // records; how a patch names its files is not something that
            // page documents, so what the runtime answered is kept and
            // nothing is read out of the patch.
            step.output = compact(response);
            "edit"
        }
        _ => {
            if let Some(own) = tool.strip_prefix(&format!("mcp__{MCP_SERVER}__")) {
                step.target = format!("{own} {}", clip(&input.to_string(), 500))
                    .trim_end()
                    .to_owned();
                step.output = compact(response);
                "remote"
            } else {
                step.target = if input.is_null() {
                    String::new()
                } else {
                    clip(&input.to_string(), 500).to_owned()
                };
                "other"
            }
        }
    };
    kind.clone_into(&mut step.kind);
    step
}

/// A text as TOML writes one.
fn toml_text(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Adapter for Codex {
    fn key(&self) -> &'static str {
        "codex"
    }

    fn name(&self) -> &'static str {
        "Codex"
    }

    fn reports_state(&self) -> bool {
        true
    }

    fn takes_instructions(&self) -> bool {
        true
    }

    /// `codex login --device-auth` prints the page and, under it, a
    /// one-time code to enter there: capitals and digits around a dash.
    fn sign_in_shown(&self, screen: &str) -> Option<Shown> {
        let link = link_to(
            screen,
            &["https://auth.openai.com/", "https://chatgpt.com/"],
        )?;
        let after = &screen[screen.find(link)? + link.len()..];
        let code = after
            .split_whitespace()
            .find(|word| {
                (6..=20).contains(&word.len())
                    && word.contains('-')
                    && !word.starts_with('-')
                    && !word.ends_with('-')
                    && word
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
            })
            .unwrap_or("");
        shown(link, code)
    }

    /// The hooks page, "Tool coverage": a command arrives as `Bash`, a
    /// patch as `apply_patch`.
    fn tool_class(&self, tool: &str) -> ToolClass {
        match tool {
            "Bash" => ToolClass::Shell,
            "apply_patch" | "Edit" | "Write" => ToolClass::Files,
            _ => ToolClass::Other,
        }
    }

    fn tool_asked(&self, input: &str) -> Option<String> {
        let input: Value = serde_json::from_str(input).ok()?;
        input["tool_name"].as_str().map(str::to_owned)
    }

    /// The hooks page (read 2026-11-28): `PreToolUse` and `PostToolUse`
    /// are both handed `tool_use_id`, the "tool-call id for this
    /// invocation". The question it asks a second time, when it is about
    /// to ask its person, is the same use and is not kept twice.
    fn tool_about(&self, input: &str) -> Option<(Step, String)> {
        let said: Value = serde_json::from_str(input).ok()?;
        if said["hook_event_name"] != "PreToolUse" {
            return None;
        }
        let step = Step {
            ok: None,
            exit: None,
            millis: None,
            output: String::new(),
            ..codex_step(&said)
        };
        let id = said["tool_use_id"].as_str().unwrap_or_default().to_owned();
        Some((step, id))
    }

    /// Before a tool is used (`PreToolUse`) a hook can stop it and
    /// nothing more: `"ask"` is "parsed but not supported yet", and the
    /// tool goes ahead. So where the project has a person asked, nothing
    /// is said here — the session was started so that the runtime itself
    /// asks before anything that changes something (see [`Self::plan`]).
    fn tool_answer(&self, gate: Gate, reason: &str) -> String {
        match gate {
            Gate::Allow | Gate::Ask => String::new(),
            Gate::Deny => json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            })
            .to_string(),
        }
    }

    /// When the runtime is about to ask the person (`PermissionRequest`,
    /// which "runs only when Codex would otherwise ask for approval"):
    /// where the project lets the AI go ahead, it goes ahead; where it
    /// has a person asked, nothing is said and the runtime asks; where it
    /// does not allow it, it is refused.
    fn tool_answer_to(&self, input: &str, gate: Gate, reason: &str) -> String {
        let asked: Value = serde_json::from_str(input).unwrap_or_default();
        if asked["hook_event_name"] != "PermissionRequest" {
            return self.tool_answer(gate, reason);
        }
        let decision = match gate {
            Gate::Ask => return String::new(),
            Gate::Allow => json!({ "behavior": "allow" }),
            Gate::Deny => json!({ "behavior": "deny", "message": reason }),
        };
        json!({ "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": decision } })
            .to_string()
    }

    fn asks_person(&self, input: &str, gate: Gate) -> bool {
        gate == Gate::Ask
            && serde_json::from_str::<Value>(input)
                .is_ok_and(|asked| asked["hook_event_name"] == "PermissionRequest")
    }

    /// The hooks page: `SessionStart`'s output "is added as extra
    /// developer context", as plain text or as `additionalContext`.
    fn told_at_start(&self, context: &str) -> String {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": clip(context, pilottree_proto::session::MAX_CONTEXT),
            }
        })
        .to_string()
    }

    /// The hooks page, read 2026-11-20: `SessionStart` (with `source`),
    /// `UserPromptSubmit` (`prompt`), `PostToolUse`, `Stop`
    /// (`last_assistant_message`, which may be null), `SessionEnd`; every
    /// one carries `model`. There is no event for a tool that failed, and
    /// none that says the runtime could not go on.
    fn heard(&self, input: &str) -> Option<Heard> {
        let said: Value = serde_json::from_str(input).ok()?;
        let text = |key: &str| said[key].as_str().unwrap_or_default().to_owned();
        let (event, state, wait) = match said["hook_event_name"].as_str()? {
            "SessionStart" => {
                let waits = said["source"].as_str() != Some("compact");
                let event = Event::Started {
                    model: text("model"),
                };
                (event, waits.then_some("idle"), true)
            }
            "UserPromptSubmit" => {
                let event = Event::Prompt {
                    text: text("prompt"),
                };
                (event, Some("running"), true)
            }
            "PostToolUse" => {
                let step = codex_step(&said);
                let id = text("tool_use_id");
                (Event::Step { step, id }, Some("running"), false)
            }
            "Stop" => {
                let event = Event::Stop {
                    said: text("last_assistant_message"),
                };
                (event, Some("idle"), false)
            }
            "SessionEnd" => (Event::Ended, None, false),
            _ => return None,
        };
        Some(Heard { event, state, wait })
    }

    /// `Stop` "must emit JSON": an empty object decides nothing.
    fn said_after(&self, input: &str) -> &'static str {
        match serde_json::from_str::<Value>(input) {
            Ok(said) if said["hook_event_name"] == "Stop" => "{}",
            _ => "",
        }
    }

    /// `Interrupt`: the person stopped the turn. It waits for input
    /// again; the turn is closed as interrupted, as for any runtime.
    fn state_only(&self, input: &str) -> Option<&'static str> {
        match serde_json::from_str::<Value>(input) {
            Ok(said) if said["hook_event_name"] == "Interrupt" => Some("idle"),
            _ => None,
        }
    }

    fn machine_wide(&self) -> bool {
        true
    }

    /// The hooks page: hooks in `/etc/codex/hooks.json` are the machine's
    /// own, "trusted by policy"; a person's or a project's must be
    /// reviewed in the runtime before they run and are skipped until
    /// then. PilotTree's are the machine's: nobody's home is written to,
    /// and no session is started with trust switched off. `SessionEnd`
    /// and `Interrupt` allow three seconds at most.
    fn machine_file(&self, exe: &Path) -> Option<(&'static str, String)> {
        let run = |what: &str, timeout: u32| json!({ "type": "command", "command": format!("'{}' hook {what} codex", exe.display()), "timeout": timeout });
        let told = |timeout: u32| json!([{ "hooks": [run("event", timeout)] }]);
        let asked = json!([{ "matcher": "*", "hooks": [run("tool", 20)] }]);
        let hooks = json!({
            "hooks": {
                "SessionStart": told(15),
                "UserPromptSubmit": told(15),
                "PreToolUse": asked,
                "PermissionRequest": asked,
                "PostToolUse": [{ "matcher": "*", "hooks": [run("event", 15)] }],
                "Stop": told(15),
                "Interrupt": told(3),
                "SessionEnd": told(3),
            }
        });
        let text = serde_json::to_string_pretty(&hooks).expect("always serialisable");
        Some((CODEX_HOOKS, format!("{text}\n")))
    }

    /// As documented at learn.chatgpt.com/docs (the command-line
    /// reference, hooks, MCP, approvals and security, configuration),
    /// read 2026-11-20:
    ///
    /// - A conversation cannot be started under an id of the caller's
    ///   choosing. Each session has a working directory of its own, and
    ///   `codex resume --last` takes up "the most recent chat from the
    ///   current working directory" — so that is how one is resumed, once
    ///   the runtime has been started in it at all.
    /// - `--sandbox read-only --ask-for-approval on-request`: the runtime
    ///   asks before anything that changes something, and what PilotTree
    ///   says to that is the project's policy at that moment
    ///   ([`Self::tool_answer_to`]). Started any other way, a hook could
    ///   not make it ask.
    /// - `-c key=value` sets a configuration key for one run, the value
    ///   written as TOML; `mcp_servers.<name>` takes `command`, `args`
    ///   and `env_vars`, "environment variables to allow and forward" —
    ///   what tells PilotTree's tools which session they are in is passed
    ///   on by name and written nowhere.
    ///
    /// Nothing is started unless the machine's own hooks file names
    /// PilotTree's hooks: without them nothing the AI did would be
    /// recorded or held to the project's policy.
    fn plan(&self, context: &Context<'_>) -> Plan {
        let marker = context
            .home
            .join(".pilottree-codex")
            .join(format!("{}.started", context.conversation));
        let script = format!(
            "marker=$1; shift\n\
             if ! grep -qs 'hook event codex' {CODEX_HOOKS}; then\n\
             \x20 echo \"PilotTree: this machine is not set up for Codex.\"\n\
             \x20 echo \"{CODEX_HOOKS} does not name PilotTree's hooks, so nothing the\"\n\
             \x20 echo \"AI did here would be recorded or held to the project's policy.\"\n\
             \x20 echo \"Whoever looks after the machine runs, as root:\"\n\
             \x20 echo \"  pt-agent runtime-hooks codex > {CODEX_HOOKS}\"\n\
             \x20 echo \"This is a shell instead. Once that is put right, stop the session\"\n\
             \x20 echo \"and start it again.\"\n\
             \x20 exec \"${{SHELL:-/bin/sh}}\"\n\
             fi\n\
             mkdir -p \"$(dirname \"$marker\")\" && : > \"$marker\"\n\
             exec \"$@\"\n"
        );
        let forwarded = [
            super::launch::ENV_SESSION,
            super::launch::ENV_HOOK_SOCKET,
            super::launch::ENV_HOOK_TOKEN,
        ]
        .map(toml_text)
        .join(", ");
        let server = format!("mcp_servers.{MCP_SERVER}");
        let argv = |more: &[&str]| {
            let mut argv = vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                script.clone(),
                "pilottree-codex".to_owned(),
                marker.to_string_lossy().into_owned(),
                "codex".to_owned(),
                "--sandbox".to_owned(),
                "read-only".to_owned(),
                "--ask-for-approval".to_owned(),
                "on-request".to_owned(),
                "-c".to_owned(),
                format!(
                    "{server}.command={}",
                    toml_text(&context.exe.to_string_lossy())
                ),
                "-c".to_owned(),
                format!("{server}.args=[\"mcp\"]"),
                "-c".to_owned(),
                format!("{server}.env_vars=[{forwarded}]"),
            ];
            argv.extend(more.iter().map(|&word| word.to_owned()));
            argv
        };
        let words = |words: &[&str]| words.iter().map(|&word| word.to_owned()).collect();
        Plan {
            // The authentication page: `codex login status` says whether
            // there is a login (and fails where there is none);
            // "Login on headless devices" prefers `--device-auth`, which
            // needs no browser on the machine. Nobody is asked to sign
            // in on a machine that is not set up for it: no session of
            // this kind is started there (the script above says why).
            sign_in: Some(SignIn {
                check: vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "grep -qs 'hook event codex' {CODEX_HOOKS} || exit 0\nexec codex login status"
                    ),
                ],
                login: words(&["codex", "login", "--device-auth"]),
            }),
            program: "codex".to_owned(),
            machines_env: BTreeMap::new(),
            start: argv(&[]),
            resume: argv(&["resume", "--last"]),
            resume_if: Some(marker),
            files: Vec::new(),
            // Its question about a folder decides only whether the folder's
            // own `.codex/` is read; the machine's hooks run either way.
            trust: None,
        }
    }
}

/// A plain shell: a session without an AI.
struct Shell;

impl Adapter for Shell {
    fn key(&self) -> &'static str {
        "shell"
    }

    fn name(&self) -> &'static str {
        "Shell"
    }

    fn reports_state(&self) -> bool {
        false
    }

    fn plan(&self, _: &Context<'_>) -> Plan {
        Plan {
            start: vec!["/bin/bash".to_owned(), "-l".to_owned()],
            ..Plan::default()
        }
    }
}

/// A stand-in for an AI runtime that needs no account and no network: it
/// keeps a conversation, takes it up again, and reports its state the way
/// a real one does. For the tests, and for trying PilotTree out.
struct Fake;

/// Where the stand-in keeps a conversation.
#[must_use]
pub fn fake_conversation(home: &Path, conversation: &str) -> PathBuf {
    home.join(".pilottree-fake")
        .join(format!("{conversation}.log"))
}

/// The page the stand-in sends its person to for signing in. Nobody's.
pub const FAKE_SIGN_IN_AT: &str = "https://sign-in.invalid/";

/// Where the stand-in is told to ask its person to sign in first, and
/// where it keeps that they have.
#[must_use]
pub fn fake_sign_in(home: &Path) -> (PathBuf, PathBuf) {
    (
        home.join(".pilottree-fake-sign-in"),
        home.join(".pilottree-fake-signed-in"),
    )
}

/// Where the stand-in is told which folders its person trusts.
#[must_use]
pub fn fake_trust(home: &Path) -> PathBuf {
    home.join(".pilottree-fake.json")
}

impl Adapter for Fake {
    fn key(&self) -> &'static str {
        "fake"
    }

    fn name(&self) -> &'static str {
        "Stand-in runtime (no AI)"
    }

    fn reports_state(&self) -> bool {
        true
    }

    fn takes_instructions(&self) -> bool {
        true
    }

    fn sign_in_shown(&self, screen: &str) -> Option<Shown> {
        shown(link_to(screen, &[FAKE_SIGN_IN_AT])?, "")
    }

    /// Its tools are named as the commonest runtime names its own, so a
    /// test reads like the real thing.
    fn tool_class(&self, tool: &str) -> ToolClass {
        match tool {
            "Bash" => ToolClass::Shell,
            "Edit" | "Write" => ToolClass::Files,
            _ => ToolClass::Other,
        }
    }

    fn tool_asked(&self, input: &str) -> Option<String> {
        Some(input.trim().to_owned()).filter(|name| !name.is_empty())
    }

    fn tool_answer(&self, gate: Gate, reason: &str) -> String {
        match gate {
            Gate::Allow => "allow".to_owned(),
            Gate::Ask => format!("ask {reason}"),
            Gate::Deny => format!("deny {reason}"),
        }
    }

    fn plan(&self, context: &Context<'_>) -> Plan {
        let argv = vec![
            context.exe.to_string_lossy().into_owned(),
            "fake-runtime".to_owned(),
            context.conversation.to_owned(),
        ];
        let exe = context.exe.to_string_lossy().into_owned();
        let sign_in = |what: &str| vec![exe.clone(), "fake-sign-in".to_owned(), what.to_owned()];
        Plan {
            // Signed in unless its person's home says it is to be asked
            // for: then it asks the way a real one does.
            sign_in: Some(SignIn {
                check: sign_in("status"),
                login: sign_in("login"),
            }),
            program: String::new(),
            machines_env: BTreeMap::new(),
            start: argv.clone(),
            resume: argv,
            resume_if: Some(fake_conversation(context.home, context.conversation)),
            files: Vec::new(),
            // It asks nobody anything; it is marked the way one that does
            // would be, so that the tests walk the same path.
            trust: Some(Trust {
                file: fake_trust(context.home).to_string_lossy().into_owned(),
                under: "folders".to_owned(),
                folder: context
                    .repository
                    .unwrap_or(context.cwd)
                    .to_string_lossy()
                    .into_owned(),
                name: "trusted".to_owned(),
            }),
        }
    }
}

/// The adapter for a kind of runtime, if this agent has one.
#[must_use]
pub fn adapter(key: &str) -> Option<&'static dyn Adapter> {
    match key {
        "claude-code" => Some(&ClaudeCode),
        "codex" => Some(&Codex),
        "shell" => Some(&Shell),
        "fake" => Some(&Fake),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context<'a>(run_dir: &'a Path) -> Context<'a> {
        Context {
            conversation: "0b0e7b8e-1111-4222-8333-444455556666",
            name: "fix the login page",
            home: Path::new("/home/pt-alice"),
            cwd: Path::new("/home/pt-alice/pilottree/sessions/abc_1.2"),
            exe: Path::new("/usr/local/bin/pt-agent"),
            run_dir,
            env: &NO_ENV,
            repository: None,
        }
    }

    static NO_ENV: BTreeMap<String, String> = BTreeMap::new();

    /// What `claude auth login` of 2.1.333 put on a screen, as `tmux
    /// capture-pane -J` gives it back.
    const CLAUDE_SIGN_IN: &str = "Opening browser to sign in…\nIf the browser didn't open, visit:\n\nhttps://claude.ai/oauth/authorize?z-PUNQ7mSi662HhyeqQraDppq9L8tdTzyJeLZcx0tGqT8\n\nPaste code here if prompted > \n";
    /// And `codex login --device-auth` of codex-cli 0.172.0 (the code is
    /// made up, in the shape it had).
    const CODEX_SIGN_IN: &str = "Welcome to Codex [v0.172.0]\nOpenAI's command-line coding agent\n\nFollow these steps to sign in with ChatGPT using device code authorization:\n\n1. Open this link in your browser and sign in to your account\n   https://auth.openai.com/codex/device\n\n2. Enter this one-time code (expires in 15 minutes)\n   AB12-CD345\n\nContinue only if you started this login in Codex. If a website or another person gave you this code, cancel.\n";

    #[test]
    fn what_a_runtime_shows_for_signing_in_is_read_off_its_screen() {
        let shown = |key: &str, screen: &str| adapter(key).unwrap().sign_in_shown(screen);
        let page = shown("claude-code", CLAUDE_SIGN_IN).unwrap();
        assert_eq!(
            page.link,
            "https://claude.ai/oauth/authorize?z-PUNQ7mSi662HhyeqQraDppq9L8tdTzyJeLZcx0tGqT8"
        );
        // It wants a code typed into it; it gives none to type elsewhere.
        assert_eq!(page.code, "");
        // The same after a code it did not take: the page is still there.
        let again = format!(
            "{CLAUDE_SIGN_IN}not-a-code\nThat doesn't look like the full code. Copy all of it, including the # in the middle.\nPaste code here if prompted > "
        );
        assert_eq!(shown("claude-code", &again), Some(page));

        let page = shown("codex", CODEX_SIGN_IN).unwrap();
        assert_eq!(page.link, "https://auth.openai.com/codex/device");
        assert_eq!(page.code, "AB12-CD345");
        // The page before the code is on the screen: the page alone.
        let early = CODEX_SIGN_IN.split("2. Enter").next().unwrap();
        let page = shown("codex", early).unwrap();
        assert_eq!(
            (page.link.as_str(), page.code.as_str()),
            ("https://auth.openai.com/codex/device", "")
        );
        // What stands before the page is not its code, nor is a word that
        // only has a dash in it.
        let page = shown(
            "codex",
            "RETRY-12345 see https://auth.openai.com/codex/device then one-time code -AB12 AB12- ab12-cd345 ZZ99-YY888",
        )
        .unwrap();
        assert_eq!(page.code, "ZZ99-YY888");

        let page = shown(
            "fake",
            "If the browser didn't open, visit:\n\nhttps://sign-in.invalid/oauth/authorize?stand-in=1&state=1234\n",
        )
        .unwrap();
        assert!(page.link.starts_with(FAKE_SIGN_IN_AT), "{page:?}");
        // A plain shell signs nobody in to anything.
        assert_eq!(shown("shell", CLAUDE_SIGN_IN), None);
    }

    #[test]
    fn only_a_page_at_the_runtimes_own_provider_is_passed_on_as_a_sign_in() {
        // A session can put anything on its own screen, and say it waits
        // for a sign-in: none of this reaches its person as one.
        for screen in [
            "",
            "Sign in again at https://claude.ai.evil.example/oauth/authorize?x=1",
            "https://evil.example/?next=https://claude.ai/oauth/authorize",
            "http://claude.ai/oauth/authorize?x=1",
            "visit https://auth.openai.com.evil.example/codex/device AB12-CD345",
            "https://sign-in.invalid.evil.example/oauth",
            "xhttps://claude.ai/oauth/authorize",
            // Something a terminal would take for a key, in the link.
            "https://claude.ai/oauth\u{1b}[2J",
            "https://auth.openai.com/\u{7}",
        ] {
            for key in ["claude-code", "codex", "fake", "shell"] {
                assert_eq!(
                    adapter(key).unwrap().sign_in_shown(screen),
                    None,
                    "{key}: {screen}"
                );
            }
        }
        // Each reads only its own provider's page.
        assert_eq!(
            adapter("codex").unwrap().sign_in_shown(CLAUDE_SIGN_IN),
            None
        );
        assert_eq!(
            adapter("claude-code").unwrap().sign_in_shown(CODEX_SIGN_IN),
            None
        );
        assert_eq!(adapter("fake").unwrap().sign_in_shown(CLAUDE_SIGN_IN), None);
        // A link too long to be one.
        let long = format!("https://claude.ai/{}", "a".repeat(3000));
        assert_eq!(adapter("claude-code").unwrap().sign_in_shown(&long), None);
    }

    #[test]
    fn a_runtime_is_asked_whether_its_person_is_signed_in_before_it_is_started() {
        let run_dir = PathBuf::from("/run/pilottree-sessions/pt-alice/abc");
        let plan = adapter("claude-code").unwrap().plan(&context(&run_dir));
        let sign_in = plan.sign_in.unwrap();
        assert_eq!(sign_in.check, ["claude", "auth", "status"]);
        assert_eq!(sign_in.login, ["claude", "auth", "login"]);
        // The machine's own copy does not try to replace itself.
        assert_eq!(plan.program, "claude");
        assert_eq!(
            plan.machines_env,
            [("DISABLE_AUTOUPDATER".to_owned(), "1".to_owned())].into()
        );
        // Not in what every session is started with, whoever's copy it is.
        assert!(
            !plan
                .files
                .iter()
                .any(|(_, content)| content.contains("DISABLE_AUTOUPDATER"))
        );

        let plan = adapter("codex").unwrap().plan(&context(&run_dir));
        let sign_in = plan.sign_in.unwrap();
        // Asked only on a machine that is set up for it.
        assert_eq!(sign_in.check[..2], ["/bin/sh", "-c"]);
        assert_eq!(
            sign_in.check[2],
            "grep -qs 'hook event codex' /etc/codex/hooks.json || exit 0\nexec codex login status"
        );
        // Without a browser on the machine.
        assert_eq!(sign_in.login, ["codex", "login", "--device-auth"]);
        assert_eq!(plan.program, "codex");

        let plan = adapter("fake").unwrap().plan(&context(&run_dir));
        let sign_in = plan.sign_in.unwrap();
        assert_eq!(sign_in.check[1..], ["fake-sign-in", "status"]);
        assert_eq!(sign_in.login[1..], ["fake-sign-in", "login"]);
        assert_eq!(
            adapter("shell").unwrap().plan(&context(&run_dir)).sign_in,
            None
        );
    }

    #[test]
    fn a_conversation_is_started_with_its_id_and_resumed_by_it() {
        let run_dir = PathBuf::from("/run/pilottree-sessions/pt-alice/abc");
        let plan = adapter("claude-code").unwrap().plan(&context(&run_dir));
        assert_eq!(
            plan.start[..3],
            [
                "claude",
                "--session-id",
                "0b0e7b8e-1111-4222-8333-444455556666"
            ]
        );
        assert_eq!(
            plan.resume[..3],
            ["claude", "--resume", "0b0e7b8e-1111-4222-8333-444455556666"]
        );
        for argv in [&plan.start, &plan.resume] {
            let settings = argv.iter().position(|arg| arg == "--settings").unwrap();
            assert_eq!(
                argv[settings + 1],
                "/run/pilottree-sessions/pt-alice/abc/runtime-settings.json"
            );
        }
        // Where the runtime keeps the conversation: by its id, under a
        // directory whose name is the runtime's to choose.
        assert_eq!(
            plan.resume_if.unwrap(),
            PathBuf::from(
                "/home/pt-alice/.claude/projects/*/0b0e7b8e-1111-4222-8333-444455556666.jsonl"
            )
        );
        // A new conversation is given the session's name; one taken up
        // again keeps whatever it is called by now.
        let named = plan.start.iter().position(|arg| arg == "--name").unwrap();
        assert_eq!(plan.start[named + 1], "fix the login page");
        assert!(!plan.resume.iter().any(|arg| arg == "--name"));
        // The settings are the hooks, and each reports a state.
        let (name, content) = &plan.files[0];
        assert_eq!(name, "runtime-settings.json");
        let settings: serde_json::Value = serde_json::from_str(content).unwrap();
        for event in [
            "SessionStart",
            "UserPromptSubmit",
            "PostToolUse",
            "PostToolUseFailure",
            "PermissionRequest",
            "PermissionDenied",
            "Stop",
            "StopFailure",
            "SessionEnd",
        ] {
            assert_eq!(
                settings["hooks"][event][0]["hooks"][0]["command"],
                "'/usr/local/bin/pt-agent' hook event claude-code",
                "{event}"
            );
        }
        assert_eq!(
            settings["hooks"]["Notification"][0]["matcher"],
            "permission_prompt"
        );
        assert_eq!(
            settings["hooks"]["Notification"][0]["hooks"][0]["command"],
            "'/usr/local/bin/pt-agent' hook waiting_approval"
        );
    }

    #[test]
    fn where_a_runtime_keeps_that_a_folder_is_trusted() {
        let run_dir = PathBuf::from("/run/pilottree-sessions/pt-alice/abc");
        let claude = adapter("claude-code").unwrap();
        // Claude Code, with no repository: its own file in the person's
        // home, by the folder it is started in.
        let trust = claude.plan(&context(&run_dir)).trust.unwrap();
        assert_eq!(
            trust,
            Trust {
                file: "/home/pt-alice/.claude.json".to_owned(),
                under: "projects".to_owned(),
                folder: "/home/pt-alice/pilottree/sessions/abc_1.2".to_owned(),
                name: "hasTrustDialogAccepted".to_owned(),
            }
        );
        // In a worktree: by the repository the worktree is of, which is
        // what it looks up there — not by the worktree.
        let copy = Path::new("/home/pt-alice/pilottree/repos/0123.git");
        let of_a_repository = Context {
            repository: Some(copy),
            ..context(&run_dir)
        };
        let trust = claude.plan(&of_a_repository).trust.unwrap();
        assert_eq!(trust.folder, "/home/pt-alice/pilottree/repos/0123.git");
        // Told to keep what is its own elsewhere, it keeps that file there.
        let env: BTreeMap<String, String> =
            [("CLAUDE_CONFIG_DIR".to_owned(), "/srv/claude".to_owned())].into();
        let elsewhere = Context {
            env: &env,
            ..context(&run_dir)
        };
        let trust = claude.plan(&elsewhere).trust.unwrap();
        assert_eq!(trust.file, "/srv/claude/.claude.json");
        // The others ask nothing that keeps PilotTree from hearing them.
        for key in ["codex", "shell"] {
            assert_eq!(adapter(key).unwrap().plan(&context(&run_dir)).trust, None);
        }
    }

    #[test]
    fn a_tool_is_asked_about_before_it_is_used_and_the_answer_is_the_runtimes_own() {
        let run_dir = PathBuf::from("/run/pilottree-sessions/pt-alice/abc");
        let adapter = adapter("claude-code").unwrap();
        let plan = adapter.plan(&context(&run_dir));
        let settings: serde_json::Value = serde_json::from_str(&plan.files[0].1).unwrap();
        let before = &settings["hooks"]["PreToolUse"][0];
        // Every tool, and a tool is not used when the question fails.
        assert_eq!(before["matcher"], "*");
        assert_eq!(
            before["hooks"][0]["command"],
            "'/usr/local/bin/pt-agent' hook tool claude-code"
        );
        assert_eq!(before["hooks"][0]["onFailure"], "block");

        // What the runtime hands the command, as its documentation shows it.
        let input = r#"{"session_id":"abc123","cwd":"/home/pt-alice/x","permission_mode":"default",
            "hook_event_name":"PreToolUse","tool_name":"Bash",
            "tool_input":{"command":"npm test","description":"Run test suite"},"tool_use_id":"toolu_01"}"#;
        assert_eq!(adapter.tool_asked(input).as_deref(), Some("Bash"));
        // What it is about to be used on, and the name of this one use:
        // nothing yet of how it went.
        let (about, id) = adapter.tool_about(input).unwrap();
        assert_eq!(id, "toolu_01");
        assert_eq!(
            about,
            Step {
                kind: "command".to_owned(),
                tool: "Bash".to_owned(),
                target: "npm test".to_owned(),
                ..Step::default()
            }
        );
        let writing = r#"{"cwd":"/home/pt-alice/x","hook_event_name":"PreToolUse","tool_name":"Write",
            "tool_input":{"file_path":"/home/pt-alice/x/src/a.rs","content":"fn a() {}"},"tool_use_id":"toolu_02"}"#;
        let (about, _) = adapter.tool_about(writing).unwrap();
        assert_eq!(
            (about.kind.as_str(), about.target.as_str()),
            ("edit", "src/a.rs")
        );
        // After the tool, the same name comes with how it went.
        let after = r#"{"cwd":"/home/pt-alice/x","hook_event_name":"PostToolUse","tool_name":"Bash",
            "tool_input":{"command":"npm test"},"tool_response":{"stdout":"ok","stderr":""},"tool_use_id":"toolu_01"}"#;
        assert_eq!(adapter.tool_about(after), None);
        let Event::Step { id, .. } = adapter.heard(after).unwrap().event else {
            panic!("a step")
        };
        assert_eq!(id, "toolu_01");
        // Its own settings have its person asked about a tool PilotTree
        // let it use: said, with no name for the use, and nothing of how
        // the session is doing — the runtime says that itself.
        let npm_test = Step {
            kind: "command".to_owned(),
            tool: "Bash".to_owned(),
            target: "npm test".to_owned(),
            ..Step::default()
        };
        let asking = r#"{"cwd":"/home/pt-alice/x","hook_event_name":"PermissionRequest","tool_name":"Bash",
            "tool_input":{"command":"npm test","description":"Run test suite"},"permission_suggestions":[]}"#;
        assert_eq!(adapter.tool_about(asking), None);
        let heard = adapter.heard(asking).unwrap();
        assert_eq!((heard.state, heard.wait), (None, false));
        let Event::Held { step, id, how, why } = heard.event else {
            panic!("held")
        };
        assert_eq!(step, npm_test);
        assert_eq!((id.as_str(), how.as_str(), why.as_str()), ("", "ask", ""));
        // A check of its own refuses one: which, and why.
        let refused = r#"{"cwd":"/home/pt-alice/x","hook_event_name":"PermissionDenied","tool_name":"Bash",
            "tool_input":{"command":"npm test"},"tool_use_id":"toolu_01","reason":"[Irreversible Local Destruction]"}"#;
        let Event::Held { step, id, how, why } = adapter.heard(refused).unwrap().event else {
            panic!("held")
        };
        assert_eq!(step, npm_test);
        assert_eq!((id.as_str(), how.as_str()), ("toolu_01", "deny"));
        assert!(
            why.ends_with("(auto mode): [Irreversible Local Destruction]"),
            "{why}"
        );
        assert_eq!(adapter.tool_asked("not json"), None);
        assert_eq!(adapter.tool_asked("{}"), None);

        for (tool, class) in [
            ("Bash", ToolClass::Shell),
            ("PowerShell", ToolClass::Shell),
            ("Edit", ToolClass::Files),
            ("Write", ToolClass::Files),
            ("NotebookEdit", ToolClass::Files),
            ("Read", ToolClass::Other),
            ("Grep", ToolClass::Other),
            ("mcp__pilottree__server_exec", ToolClass::Other),
            ("bash", ToolClass::Other),
        ] {
            assert_eq!(adapter.tool_class(tool), class, "{tool}");
        }

        // Allowed: nothing is said, and the runtime's own permissions decide.
        assert_eq!(adapter.tool_answer(Gate::Allow, "x"), "");
        for (gate, decision) in [(Gate::Ask, "ask"), (Gate::Deny, "deny")] {
            let answer: serde_json::Value =
                serde_json::from_str(&adapter.tool_answer(gate, "why")).unwrap();
            let said = &answer["hookSpecificOutput"];
            assert_eq!(said["hookEventName"], "PreToolUse");
            assert_eq!(said["permissionDecision"], decision);
            assert_eq!(said["permissionDecisionReason"], "why");
        }
    }

    /// What the runtime hands its hooks, as its documentation shows it,
    /// becomes events of PilotTree's own.
    #[test]
    fn what_the_runtime_says_becomes_pilottrees_own_events() {
        let adapter = adapter("claude-code").unwrap();
        let common = r#""session_id":"abc123","transcript_path":"/home/pt-alice/.claude/projects/x/abc123.jsonl","cwd":"/home/pt-alice/work","permission_mode":"default""#;
        let heard = |rest: &str| adapter.heard(&format!("{{{common},{rest}}}"));

        let started =
            heard(r#""hook_event_name":"SessionStart","source":"startup","model":"model-x""#)
                .unwrap();
        assert_eq!(
            started.event,
            Event::Started {
                model: "model-x".to_owned()
            }
        );
        assert_eq!(started.state, Some("idle"));
        assert!(started.wait);
        // What it is told as it starts, the way its documentation takes it.
        let told: serde_json::Value =
            serde_json::from_str(&adapter.told_at_start("You are in the repository app.")).unwrap();
        assert_eq!(told["hookSpecificOutput"]["hookEventName"], "SessionStart");
        assert_eq!(
            told["hookSpecificOutput"]["additionalContext"],
            "You are in the repository app."
        );
        let long = "x".repeat(20_000);
        let told: serde_json::Value = serde_json::from_str(&adapter.told_at_start(&long)).unwrap();
        assert!(
            told["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .len()
                < 10_000
        );
        // Compacting is not the AI waiting for its person.
        let compacted = heard(r#""hook_event_name":"SessionStart","source":"compact""#).unwrap();
        assert_eq!(compacted.state, None);

        let prompt =
            heard(r#""hook_event_name":"UserPromptSubmit","prompt":"fix the login page""#).unwrap();
        assert_eq!(
            prompt.event,
            Event::Prompt {
                text: "fix the login page".to_owned()
            }
        );
        assert!(prompt.wait && prompt.state == Some("running"));

        let ran = heard(
            r#""hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},
               "tool_response":{"stdout":"12 passed\n","stderr":"","interrupted":false,"isImage":false},
               "tool_use_id":"toolu_01","duration_ms":4200"#,
        )
        .unwrap();
        let Event::Step { step, .. } = ran.event else {
            panic!("a step")
        };
        assert_eq!(
            (step.kind.as_str(), step.tool.as_str(), step.target.as_str()),
            ("command", "Bash", "npm test")
        );
        assert_eq!(
            (step.ok, step.exit, step.millis),
            (Some(true), Some(0), Some(4200))
        );
        assert_eq!(step.output, "12 passed\n");
        // What it printed on its error stream is part of what it printed.
        let warned = heard(
            r#""hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},
               "tool_response":{"stdout":"12 passed","stderr":"npm warn deprecated\n","interrupted":false},
               "tool_use_id":"toolu_01b","duration_ms":10"#,
        )
        .unwrap();
        let Event::Step { step: warned, .. } = warned.event else {
            panic!("a step")
        };
        assert_eq!(warned.output, "12 passed\nnpm warn deprecated\n");
        let only_errors = heard(
            r#""hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},
               "tool_response":{"stdout":"","stderr":"npm warn deprecated\n","interrupted":false},
               "tool_use_id":"toolu_01c","duration_ms":10"#,
        )
        .unwrap();
        let Event::Step {
            step: only_errors, ..
        } = only_errors.event
        else {
            panic!("a step")
        };
        assert_eq!(only_errors.output, "npm warn deprecated\n");

        let failed = heard(
            r#""hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"npm test"},
               "tool_use_id":"toolu_02","error":"Exit code 1\nError: Cannot find module 'express'""#,
        )
        .unwrap();
        let Event::Step { step, .. } = failed.event else {
            panic!("a step")
        };
        assert_eq!((step.ok, step.exit), (Some(false), Some(1)));
        assert!(step.output.contains("Cannot find module"));

        let wrote = heard(
            r#""hook_event_name":"PostToolUse","tool_name":"Write",
               "tool_input":{"file_path":"/home/pt-alice/work/src/login.ts","content":"x"},
               "tool_response":{"filePath":"/home/pt-alice/work/src/login.ts","type":"create"},"duration_ms":12"#,
        )
        .unwrap();
        let Event::Step { step, .. } = wrote.event else {
            panic!("a step")
        };
        // As the repository knows the file; and what was written is in
        // the commit, not in the step.
        assert_eq!(
            (
                step.kind.as_str(),
                step.target.as_str(),
                step.output.as_str()
            ),
            ("edit", "src/login.ts", "")
        );

        for (tool, input, kind, target) in [
            (
                "Read",
                r#"{"file_path":"/etc/hosts"}"#,
                "read",
                "/etc/hosts",
            ),
            (
                "Grep",
                r#"{"pattern":"TODO","path":"/home/pt-alice/work/src"}"#,
                "search",
                "TODO in src",
            ),
            ("Glob", r#"{"pattern":"**/*.rs"}"#, "search", "**/*.rs"),
            (
                "WebFetch",
                r#"{"url":"https://example.org/x"}"#,
                "web",
                "https://example.org/x",
            ),
            (
                "mcp__pilottree__server_exec",
                r#"{"node":"web"}"#,
                "remote",
                r#"server_exec {"node":"web"}"#,
            ),
            (
                "Agent",
                r#"{"prompt":"look"}"#,
                "other",
                r#"{"prompt":"look"}"#,
            ),
        ] {
            let said = heard(&format!(
                r#""hook_event_name":"PostToolUse","tool_name":"{tool}","tool_input":{input},"tool_response":{{}}"#
            ))
            .unwrap();
            let Event::Step { step, .. } = said.event else {
                panic!("a step")
            };
            assert_eq!(
                (step.kind.as_str(), step.target.as_str()),
                (kind, target),
                "{tool}"
            );
        }

        let stopped = heard(
            r#""hook_event_name":"Stop","stop_hook_active":false,"last_assistant_message":"Done: the page loads.""#,
        )
        .unwrap();
        assert_eq!(
            stopped.event,
            Event::Stop {
                said: "Done: the page loads.".to_owned()
            }
        );
        assert_eq!(stopped.state, Some("idle"));
        let broke = heard(
            r#""hook_event_name":"StopFailure","error":"rate_limit","error_details":"try later","last_assistant_message":"API error""#,
        )
        .unwrap();
        assert_eq!(
            broke.event,
            Event::Failed {
                error: "rate_limit: try later".to_owned(),
                said: "API error".to_owned()
            }
        );
        assert_eq!(
            heard(r#""hook_event_name":"SessionEnd","reason":"other""#)
                .unwrap()
                .event,
            Event::Ended
        );
        // What PilotTree does not record, and what is not what a runtime sends.
        assert_eq!(heard(r#""hook_event_name":"PreCompact""#), None);
        assert_eq!(adapter.heard("not json"), None);
        assert_eq!(adapter.heard("{}"), None);
        // A runtime without events says nothing.
        assert_eq!(super::adapter("shell").unwrap().heard("{}"), None);
    }

    #[test]
    fn pilottrees_tools_are_offered_without_anything_secret_in_a_file() {
        let run_dir = PathBuf::from("/run/pilottree-sessions/pt-alice/abc");
        let plan = adapter("claude-code").unwrap().plan(&context(&run_dir));
        for argv in [&plan.start, &plan.resume] {
            let at = argv.iter().position(|arg| arg == "--mcp-config").unwrap();
            assert_eq!(
                argv[at + 1],
                "/run/pilottree-sessions/pt-alice/abc/runtime-tools.json"
            );
        }
        let (name, content) = &plan.files[1];
        assert_eq!(name, "runtime-tools.json");
        let tools: serde_json::Value = serde_json::from_str(content).unwrap();
        let server = &tools["mcpServers"]["pilottree"];
        assert_eq!(server["command"], "/usr/local/bin/pt-agent");
        assert_eq!(server["args"], json!(["mcp"]));
        // The session's token is named, not written.
        assert_eq!(
            server["env"]["PILOTTREE_HOOK_TOKEN"],
            "${PILOTTREE_HOOK_TOKEN}"
        );
        assert_eq!(server["env"]["PILOTTREE_SESSION"], "${PILOTTREE_SESSION}");
    }

    // ───────────────────────── a second kind of AI runtime ─────────────────────────

    #[test]
    fn a_second_runtime_is_started_so_that_it_asks_and_is_taken_up_again_where_it_was() {
        let codex = adapter("codex").unwrap();
        let plan = codex.plan(&context(Path::new("/run/x")));
        // Through a few lines of shell that refuse to start it on a machine
        // that is not set up for it, and note that it was started.
        assert_eq!(plan.start[..2], ["/bin/sh", "-c"]);
        assert!(plan.start[2].contains("grep -qs 'hook event codex' /etc/codex/hooks.json"));
        let marker = "/home/pt-alice/.pilottree-codex/0b0e7b8e-1111-4222-8333-444455556666.started";
        assert_eq!(plan.start[4], marker);
        assert_eq!(plan.resume_if.as_deref(), Some(Path::new(marker)));
        let runtime = &plan.start[5..];
        assert_eq!(
            runtime,
            [
                "codex",
                "--sandbox",
                "read-only",
                "--ask-for-approval",
                "on-request",
                "-c",
                "mcp_servers.pilottree.command=\"/usr/local/bin/pt-agent\"",
                "-c",
                "mcp_servers.pilottree.args=[\"mcp\"]",
                "-c",
                "mcp_servers.pilottree.env_vars=[\"PILOTTREE_SESSION\", \"PILOTTREE_HOOK_SOCKET\", \"PILOTTREE_HOOK_TOKEN\"]",
            ]
        );
        // Taken up again: the most recent conversation of this working directory.
        assert_eq!(plan.resume[..plan.start.len()], plan.start[..]);
        assert_eq!(plan.resume[plan.start.len()..], ["resume", "--last"]);
        // Nothing of the session is written to a file: nothing secret could be.
        assert!(plan.files.is_empty());
        // A path with a quote in it is still one value.
        assert_eq!(toml_text("/opt/a \"b\"\\c"), "\"/opt/a \\\"b\\\"\\\\c\"");

        // On a machine that is not set up for it, nothing is started: the
        // person is told why and given a shell.
        let dir = std::env::temp_dir().join(format!("pt-codex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let marker = dir.join("m/x.started");
        let out = std::process::Command::new(&plan.start[0])
            .args(&plan.start[1..4])
            .arg(&marker)
            .args(["sh", "-c", "echo started-anyway"])
            .env("SHELL", "/bin/true")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        if Path::new("/etc/codex/hooks.json").exists() {
            // (A machine that really is set up: the test cannot say more.)
            return;
        }
        assert!(
            said.contains("this machine is not set up for Codex"),
            "{said}"
        );
        assert!(
            said.contains("pt-agent runtime-hooks codex > /etc/codex/hooks.json"),
            "{said}"
        );
        assert!(!said.contains("started-anyway"));
        assert!(!marker.exists());
    }

    #[test]
    fn a_second_runtimes_hooks_are_the_machines_own_and_name_one_command_for_everything() {
        let codex = adapter("codex").unwrap();
        assert!(codex.machine_wide());
        assert!(!adapter("claude-code").unwrap().machine_wide());
        assert!(
            adapter("claude-code")
                .unwrap()
                .machine_file(Path::new("/x"))
                .is_none()
        );
        let (place, content) = codex
            .machine_file(Path::new("/usr/local/bin/pt-agent"))
            .unwrap();
        assert_eq!(place, "/etc/codex/hooks.json");
        let hooks: Value = serde_json::from_str(&content).unwrap();
        for (event, timeout) in [
            ("SessionStart", 15),
            ("UserPromptSubmit", 15),
            ("PostToolUse", 15),
            ("Stop", 15),
            ("Interrupt", 3),
            ("SessionEnd", 3),
        ] {
            let hook = &hooks["hooks"][event][0]["hooks"][0];
            assert_eq!(hook["type"], "command", "{event}");
            assert_eq!(
                hook["command"], "'/usr/local/bin/pt-agent' hook event codex",
                "{event}"
            );
            assert_eq!(hook["timeout"], timeout, "{event}");
        }
        // Before a tool, and when the runtime is about to ask: every tool.
        for event in ["PreToolUse", "PermissionRequest"] {
            assert_eq!(hooks["hooks"][event][0]["matcher"], "*");
            assert_eq!(
                hooks["hooks"][event][0]["hooks"][0]["command"],
                "'/usr/local/bin/pt-agent' hook tool codex"
            );
        }
        assert_eq!(hooks["hooks"].as_object().unwrap().len(), 8);
    }

    #[test]
    fn a_second_runtime_is_stopped_before_a_tool_and_answered_when_it_asks() {
        let codex = adapter("codex").unwrap();
        assert_eq!(codex.tool_class("Bash"), ToolClass::Shell);
        assert_eq!(codex.tool_class("apply_patch"), ToolClass::Files);
        assert_eq!(
            codex.tool_class("mcp__pilottree__server_exec"),
            ToolClass::Other
        );
        assert_eq!(codex.tool_class("update_plan"), ToolClass::Other);
        let before = json!({ "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": { "command": "ls" } }).to_string();
        let asking = json!({ "hook_event_name": "PermissionRequest", "tool_name": "apply_patch", "tool_input": { "command": "*** Begin Patch" } }).to_string();
        assert_eq!(codex.tool_asked(&before).as_deref(), Some("Bash"));
        assert_eq!(codex.tool_asked(&asking).as_deref(), Some("apply_patch"));
        assert_eq!(codex.tool_asked("not json"), None);
        // What it is about to do is kept once: when it is about to use
        // the tool, not again when it is about to ask its person.
        let named = json!({ "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": { "command": "ls -la" }, "tool_use_id": "call_7" })
        .to_string();
        let (about, id) = codex.tool_about(&named).unwrap();
        assert_eq!(
            (about.kind.as_str(), about.target.as_str(), id.as_str()),
            ("command", "ls -la", "call_7")
        );
        assert_eq!((about.ok, about.output.as_str()), (None, ""));
        assert_eq!(codex.tool_about(&asking), None);
        assert_eq!(codex.tool_about("not json"), None);

        // Before a tool: stopped where it is not allowed. Never "ask" —
        // the runtime would go ahead — and never "allow".
        assert_eq!(codex.tool_answer_to(&before, Gate::Allow, ""), "");
        assert_eq!(
            codex.tool_answer_to(&before, Gate::Ask, "a person is asked first"),
            ""
        );
        let denied: Value =
            serde_json::from_str(&codex.tool_answer_to(&before, Gate::Deny, "an emergency stop"))
                .unwrap();
        assert_eq!(
            denied,
            json!({ "hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": "an emergency stop",
            } })
        );
        assert!(!codex.asks_person(&before, Gate::Ask));

        // When it is about to ask the person: the project's policy answers.
        let allowed: Value =
            serde_json::from_str(&codex.tool_answer_to(&asking, Gate::Allow, "")).unwrap();
        assert_eq!(
            allowed,
            json!({ "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": { "behavior": "allow" } } })
        );
        let denied: Value =
            serde_json::from_str(&codex.tool_answer_to(&asking, Gate::Deny, "not here")).unwrap();
        assert_eq!(
            denied["hookSpecificOutput"]["decision"],
            json!({ "behavior": "deny", "message": "not here" })
        );
        // A person is asked first: nothing is said, the runtime asks, and
        // the session shows that it waits for them.
        assert_eq!(
            codex.tool_answer_to(&asking, Gate::Ask, "a person is asked first"),
            ""
        );
        assert!(codex.asks_person(&asking, Gate::Ask));
        assert!(!codex.asks_person(&asking, Gate::Allow));
    }

    #[test]
    fn what_a_second_runtime_says_becomes_the_same_events() {
        let codex = adapter("codex").unwrap();
        let heard = |said: Value| codex.heard(&said.to_string());
        let common = |event: &str| json!({ "session_id": "0199a213-81c0-7800-8aa1-bbab2a035a53", "cwd": "/w", "hook_event_name": event, "model": "gpt-x" });
        let with = |event: &str, more: Value| {
            let mut said = common(event);
            for (key, value) in more.as_object().unwrap() {
                said[key] = value.clone();
            }
            said
        };

        let started = heard(with("SessionStart", json!({ "source": "startup" }))).unwrap();
        assert_eq!(
            started.event,
            Event::Started {
                model: "gpt-x".to_owned()
            }
        );
        assert_eq!((started.state, started.wait), (Some("idle"), true));
        // Started again in the middle of a turn, to make room: it is not waiting.
        let compacted = heard(with("SessionStart", json!({ "source": "compact" }))).unwrap();
        assert_eq!(compacted.state, None);

        let prompt = heard(with(
            "UserPromptSubmit",
            json!({ "prompt": "fix the login page" }),
        ))
        .unwrap();
        assert_eq!(
            prompt.event,
            Event::Prompt {
                text: "fix the login page".to_owned()
            }
        );
        assert_eq!((prompt.state, prompt.wait), (Some("running"), true));

        let step = |more: Value| match heard(with("PostToolUse", more)).unwrap().event {
            Event::Step { step, .. } => step,
            other => panic!("{other:?}"),
        };
        let ran = step(
            json!({ "tool_name": "Bash", "tool_input": { "command": "cargo test" }, "tool_response": "ok: 12 passed" }),
        );
        assert_eq!(
            (ran.kind.as_str(), ran.target.as_str(), ran.output.as_str()),
            ("command", "cargo test", "ok: 12 passed")
        );
        // Whether it succeeded is not said in a way the runtime documents.
        assert_eq!((ran.ok, ran.exit), (None, None));
        let listed = step(
            json!({ "tool_name": "Bash", "tool_input": { "command": ["ls", "-la"] }, "tool_response": { "stdout": "x" } }),
        );
        assert_eq!(listed.target, "ls -la");
        assert_eq!(listed.output, "{\"stdout\":\"x\"}");
        let patched = step(
            json!({ "tool_name": "apply_patch", "tool_input": { "command": "\n*** Begin Patch\n*** Update File: src/login.rs\n" }, "tool_response": null }),
        );
        assert_eq!(
            (patched.kind.as_str(), patched.target.as_str()),
            ("edit", "")
        );
        let remote = step(
            json!({ "tool_name": "mcp__pilottree__server_exec", "tool_input": { "node": "web" }, "tool_response": "exit code 0" }),
        );
        assert_eq!(remote.kind, "remote");
        assert_eq!(remote.target, "server_exec {\"node\":\"web\"}");
        assert_eq!(remote.output, "exit code 0");
        assert_eq!(
            step(json!({ "tool_name": "update_plan", "tool_input": { "plan": [] } })).kind,
            "other"
        );

        let stopped = heard(with(
            "Stop",
            json!({ "stop_hook_active": false, "last_assistant_message": "Done." }),
        ))
        .unwrap();
        assert_eq!(
            stopped.event,
            Event::Stop {
                said: "Done.".to_owned()
            }
        );
        assert_eq!(stopped.state, Some("idle"));
        // What it said last may be nothing at all.
        let silent = heard(with("Stop", json!({ "last_assistant_message": null }))).unwrap();
        assert_eq!(
            silent.event,
            Event::Stop {
                said: String::new()
            }
        );
        // The runtime wants an answer to that one, whatever it is.
        assert_eq!(codex.said_after(&common("Stop").to_string()), "{}");
        assert_eq!(codex.said_after(&common("PostToolUse").to_string()), "");
        assert_eq!(
            adapter("claude-code")
                .unwrap()
                .said_after(&common("Stop").to_string()),
            ""
        );

        assert_eq!(
            heard(with("SessionEnd", json!({ "reason": "other" })))
                .unwrap()
                .event,
            Event::Ended
        );
        // The person stopped the turn: no part of its record, and the
        // session waits for input again.
        assert!(heard(common("Interrupt")).is_none());
        assert_eq!(
            codex.state_only(&common("Interrupt").to_string()),
            Some("idle")
        );
        assert_eq!(codex.state_only(&common("Stop").to_string()), None);
        // What PilotTree does not record, and what is no event at all.
        for other in [
            "PreToolUse",
            "PermissionRequest",
            "PreCompact",
            "SubagentStop",
            "PostModelRequest",
        ] {
            assert!(heard(common(other)).is_none(), "{other}");
        }
        assert!(codex.heard("not json").is_none());

        // What it is told as it starts, the way it takes it.
        let told: Value =
            serde_json::from_str(&codex.told_at_start("You are in the shop project.")).unwrap();
        assert_eq!(told["hookSpecificOutput"]["hookEventName"], "SessionStart");
        assert_eq!(
            told["hookSpecificOutput"]["additionalContext"],
            "You are in the shop project."
        );
    }

    #[test]
    fn only_known_runtimes_have_an_adapter() {
        for key in ["claude-code", "codex", "shell", "fake"] {
            assert_eq!(adapter(key).unwrap().key(), key);
        }
        assert!(adapter("").is_none());
        assert!(adapter("Claude-Code").is_none());
        // A shell has no conversation to take up again.
        let plan = adapter("shell")
            .unwrap()
            .plan(&context(Path::new("/run/x")));
        assert!(plan.resume.is_empty() && plan.resume_if.is_none());
    }
}
