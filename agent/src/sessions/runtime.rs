//! The kinds of AI runtime a session can be: how each is started, how a
//! conversation is taken up again, and how it says what it is doing.
//!
//! Everything about one product is here and nowhere else. The server knows
//! a runtime only by the key and the name a machine reports.

use std::path::{Path, PathBuf};

use pilottree_proto::operation::Gate;
use pilottree_proto::turn::{Step, clip};
use serde_json::{Value, json};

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
}

/// The command a runtime runs to report a state, as `sh -c` takes it.
fn hook(exe: &Path, state: &str) -> String {
    format!("'{}' hook {state}", exe.display())
}

struct ClaudeCode;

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
                (Event::Step { step }, Some("running"), false)
            }
            "PostToolUseFailure" => {
                let step = claude_step(&said, false);
                (Event::Step { step }, Some("running"), false)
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
                "--name".to_owned(),
                context.name.to_owned(),
            ]);
            argv
        };
        let project: String = context
            .cwd
            .to_string_lossy()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let transcript = context
            .home
            .join(".claude/projects")
            .join(project)
            .join(format!("{}.jsonl", context.conversation));
        let id = context.conversation.to_owned();
        Plan {
            start: common(vec![
                "claude".to_owned(),
                "--session-id".to_owned(),
                id.clone(),
            ]),
            resume: common(vec!["claude".to_owned(), "--resume".to_owned(), id]),
            resume_if: Some(transcript),
            files: vec![
                ("runtime-settings.json".to_owned(), settings.to_string()),
                ("runtime-tools.json".to_owned(), tools.to_string()),
            ],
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
        Plan {
            start: argv.clone(),
            resume: argv,
            resume_if: Some(fake_conversation(context.home, context.conversation)),
            files: Vec::new(),
        }
    }
}

/// The adapter for a kind of runtime, if this agent has one.
#[must_use]
pub fn adapter(key: &str) -> Option<&'static dyn Adapter> {
    match key {
        "claude-code" => Some(&ClaudeCode),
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
        }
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
        // Where the runtime keeps the conversation, as its documentation says.
        assert_eq!(
            plan.resume_if.unwrap(),
            PathBuf::from(
                "/home/pt-alice/.claude/projects/-home-pt-alice-pilottree-sessions-abc-1-2/0b0e7b8e-1111-4222-8333-444455556666.jsonl"
            )
        );
        // The settings are the hooks, and each reports a state.
        let (name, content) = &plan.files[0];
        assert_eq!(name, "runtime-settings.json");
        let settings: serde_json::Value = serde_json::from_str(content).unwrap();
        for event in [
            "SessionStart",
            "UserPromptSubmit",
            "PostToolUse",
            "PostToolUseFailure",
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
        let Event::Step { step } = ran.event else {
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
        let Event::Step { step: warned } = warned.event else {
            panic!("a step")
        };
        assert_eq!(warned.output, "12 passed\nnpm warn deprecated\n");
        let only_errors = heard(
            r#""hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},
               "tool_response":{"stdout":"","stderr":"npm warn deprecated\n","interrupted":false},
               "tool_use_id":"toolu_01c","duration_ms":10"#,
        )
        .unwrap();
        let Event::Step { step: only_errors } = only_errors.event else {
            panic!("a step")
        };
        assert_eq!(only_errors.output, "npm warn deprecated\n");

        let failed = heard(
            r#""hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"npm test"},
               "tool_use_id":"toolu_02","error":"Exit code 1\nError: Cannot find module 'express'""#,
        )
        .unwrap();
        let Event::Step { step } = failed.event else {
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
        let Event::Step { step } = wrote.event else {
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
            let Event::Step { step } = said.event else {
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

    #[test]
    fn only_known_runtimes_have_an_adapter() {
        for key in ["claude-code", "shell", "fake"] {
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
