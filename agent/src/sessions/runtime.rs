//! The kinds of AI runtime a session can be: how each is started, how a
//! conversation is taken up again, and how it says what it is doing.
//!
//! Everything about one product is here and nowhere else. The server knows
//! a runtime only by the key and the name a machine reports.

use std::path::{Path, PathBuf};

use pilottree_proto::operation::Gate;
use serde_json::json;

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
}

/// The command a runtime runs to report a state, as `sh -c` takes it.
fn hook(exe: &Path, state: &str) -> String {
    format!("'{}' hook {state}", exe.display())
}

struct ClaudeCode;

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
        let on = |state: &str| json!([{ "hooks": [run(state)] }]);
        let before_tool = json!({
            "type": "command",
            "command": format!("'{}' hook tool {}", context.exe.display(), self.key()),
            "timeout": 20,
            "onFailure": "block",
        });
        let settings = json!({
            "hooks": {
                "SessionStart": on("idle"),
                "UserPromptSubmit": on("running"),
                "PreToolUse": [{ "matcher": "*", "hooks": [before_tool] }],
                "PostToolUse": on("running"),
                "Stop": on("idle"),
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
        assert_eq!(
            settings["hooks"]["Stop"][0]["hooks"][0]["command"],
            "'/usr/local/bin/pt-agent' hook idle"
        );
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
