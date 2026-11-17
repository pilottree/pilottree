//! What runs inside a session, as the session's own user: the launcher that
//! gives the runtime its environment, the command a runtime calls to say
//! what it is doing, and a stand-in runtime for the tests.
//!
//! The environment — ports, the database's address, secrets — is in a file
//! in memory that only the session's user can read. It is never on a
//! command line, where every user of the machine could see it, and never
//! on a disk.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pilottree_proto::message::ToolError;
use pilottree_proto::operation::Gate;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const LAUNCH_FILE: &str = "launch.json";
pub const ENV_SESSION: &str = "PILOTTREE_SESSION";
pub const ENV_HOOK_SOCKET: &str = "PILOTTREE_HOOK_SOCKET";
pub const ENV_HOOK_TOKEN: &str = "PILOTTREE_HOOK_TOKEN";

/// The states a runtime may report.
pub const STATES: [&str; 3] = ["running", "idle", "waiting_approval"];

/// What the launcher is told.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Launch {
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// Run once, by `sh -c`, before the runtime's first start.
    pub setup: String,
    /// The file whose presence says the setup has been done.
    pub setup_marker: String,
    pub start: Vec<String>,
    pub resume: Vec<String>,
    /// Resume instead of starting anew when this file exists.
    pub resume_if: String,
    pub shell: Vec<String>,
}

/// What a session says to the agent: what its runtime is doing, or a
/// question — may this tool be used, or a call to one of PilotTree's own
/// tools. A question is answered on the same connection, in one line.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub session: String,
    pub token: String,
    pub state: String,
    /// The runtime is about to use this tool of its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The runtime calls PilotTree's tools.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<ToolCall>,
}

/// A call as the runtime's protocol writes it: `tools/list` or
/// `tools/call`, and what came with it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolCall {
    pub method: String,
    pub params: Value,
}

/// The agent's answer about a tool of the runtime's own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GateReply {
    pub gate: Gate,
    pub reason: String,
}

/// The server's answer to a call of one of PilotTree's tools.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CallReply {
    pub result: Value,
    pub error: Option<ToolError>,
}

/// The longest a question to the agent is waited on. A tool call may wait
/// for a person's approval; the server answers "still waiting" well before.
const CALL_TIMEOUT: Duration = Duration::from_secs(35 * 60);
const GATE_TIMEOUT: Duration = Duration::from_secs(10);

fn read(dir: &Path) -> Result<Launch, String> {
    let path = dir.join(LAUNCH_FILE);
    let text =
        std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn command(argv: &[String], launch: &Launch) -> Command {
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]).envs(&launch.env);
    if !launch.cwd.is_empty() {
        command.current_dir(&launch.cwd);
    }
    command
}

/// Runs the session's runtime — or, with `shell`, a shell beside it — with
/// the session's environment. Returns only if that could not be done.
#[must_use]
pub fn launch(dir: &Path, shell: bool) -> String {
    let launch = match read(dir) {
        Ok(launch) => launch,
        Err(error) => return error,
    };
    if launch.shell.is_empty() {
        return "the session has no shell to fall back to".to_owned();
    }
    if shell {
        let error = command(&launch.shell, &launch).exec();
        return format!("{}: {error}", launch.shell[0]);
    }

    if !launch.setup.is_empty() && !Path::new(&launch.setup_marker).exists() {
        println!(
            "PilotTree: preparing the working directory: {}",
            launch.setup
        );
        let done = command(
            &["sh".to_owned(), "-c".to_owned(), launch.setup.clone()],
            &launch,
        )
        .status()
        .is_ok_and(|status| status.success());
        if done {
            if let Some(parent) = Path::new(&launch.setup_marker).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&launch.setup_marker, b"");
        } else {
            // Not marked done: it is tried again at the next start.
            println!("PilotTree: that did not succeed; the session starts anyway.");
            std::thread::sleep(Duration::from_secs(3));
        }
    }

    let resume = !launch.resume.is_empty()
        && !launch.resume_if.is_empty()
        && Path::new(&launch.resume_if).exists();
    let argv = if resume {
        &launch.resume
    } else {
        &launch.start
    };
    if argv.is_empty() {
        return "the session has no runtime to start".to_owned();
    }
    let error = command(argv, &launch).exec();
    // The runtime is not installed for this user, most likely. A shell in
    // its place lets the person see why and put it right.
    println!(
        "PilotTree: {} could not be started: {error}\nThis is a shell instead. Once that is put right, stop the session and start it again.",
        argv[0]
    );
    let error = command(&launch.shell, &launch).exec();
    format!("{}: {error}", launch.shell[0])
}

/// Tells the agent what the runtime is doing. Called by the runtime's
/// hooks; never fails, so that it can never be in the runtime's way.
pub fn hook(state: &str) {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    let (socket, session, token) = (var(ENV_HOOK_SOCKET), var(ENV_SESSION), var(ENV_HOOK_TOKEN));
    if socket.is_empty() || session.is_empty() || !STATES.contains(&state) {
        return;
    }
    let report = Report {
        session,
        token,
        state: state.to_owned(),
        ..Report::default()
    };
    let Ok(mut stream) = UnixStream::connect(&socket) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut line = serde_json::to_vec(&report).expect("a report is always serialisable");
    line.push(b'\n');
    let _ = stream.write_all(&line);
}

/// Sends a question to the agent and returns the connection its answer
/// will come on.
fn ask(question: Report, wait: Duration) -> Result<UnixStream, String> {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    let socket = var(ENV_HOOK_SOCKET);
    if socket.is_empty() {
        return Err("this is not a PilotTree session".to_owned());
    }
    let question = Report {
        session: var(ENV_SESSION),
        token: var(ENV_HOOK_TOKEN),
        ..question
    };
    let mut stream = UnixStream::connect(&socket)
        .map_err(|error| format!("PilotTree's agent cannot be reached: {error}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_read_timeout(Some(wait));
    let mut line = serde_json::to_vec(&question).expect("always serialisable");
    line.push(b'\n');
    stream
        .write_all(&line)
        .map_err(|error| format!("PilotTree's agent did not take the question: {error}"))?;
    Ok(stream)
}

fn answer<T: serde::de::DeserializeOwned>(stream: UnixStream) -> Result<T, String> {
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|error| format!("PilotTree's agent did not answer: {error}"))?;
    if line.trim().is_empty() {
        return Err("PilotTree's agent did not answer".to_owned());
    }
    serde_json::from_str(&line)
        .map_err(|error| format!("PilotTree's agent's answer is not understood: {error}"))
}

/// Asks the agent whether the session's AI may use a tool of its
/// runtime's own. An error is not a permission.
pub fn ask_gate(tool: &str) -> Result<GateReply, String> {
    let question = Report {
        tool: Some(tool.to_owned()),
        ..Report::default()
    };
    answer(ask(question, GATE_TIMEOUT)?)
}

/// The command a runtime runs before it uses a tool: reads what the
/// runtime hands it, asks the agent, and prints the decision the way that
/// runtime expects. Returns the exit status: 2 stops the tool where
/// nothing could be decided.
#[must_use]
pub fn hook_tool(adapter: &str, input: &str) -> u8 {
    let Some(adapter) = super::runtime::adapter(adapter) else {
        eprintln!("PilotTree: `{adapter}` is not a kind of runtime this agent knows");
        return 2;
    };
    let Some(tool) = adapter.tool_asked(input) else {
        eprintln!("PilotTree: the runtime did not say which tool it is about to use");
        return 2;
    };
    match ask_gate(&tool) {
        Ok(reply) => {
            let said = adapter.tool_answer(reply.gate, &reply.reason);
            if !said.is_empty() {
                println!("{said}");
            }
            0
        }
        Err(reason) => {
            eprintln!("PilotTree: {reason}. Until it can be asked, the tool is not used.");
            2
        }
    }
}

// ───────────────────────── PilotTree's tools, as an MCP server ─────────────────────────

/// The revisions of the protocol this speaks: the `initialize` handshake
/// of each. A client that first tries the newer way of starting — one
/// request, no handshake — is answered "no such method", which that
/// revision says means: fall back to the handshake.
const MCP_REVISIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const MCP_INSTRUCTIONS: &str = "PilotTree's tools act on the machines and services of this project. \
Every call is checked against what the owner of this session is allowed and the AI policy of the node it is about. \
A call that needs a person's approval waits for it: say plainly, in `reason`, what it is for. \
`node_list` shows what you may act on.";

fn write_line(out: &Mutex<std::io::Stdout>, message: &Value) {
    let mut out = out
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // One message a line; the text of a message never holds a newline.
    let _ = writeln!(out, "{message}");
    let _ = out.flush();
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// The answer to one message, when it can be given at once. `None`: it is
/// a notification, or a call that is answered later.
fn mcp_local(message: &Value) -> Option<Value> {
    let id = message.get("id").filter(|id| !id.is_null())?;
    let result = match message["method"].as_str()? {
        "initialize" => {
            let asked = message["params"]["protocolVersion"]
                .as_str()
                .unwrap_or_default();
            let revision = if MCP_REVISIONS.contains(&asked) {
                asked
            } else {
                MCP_REVISIONS[0]
            };
            json!({
                "protocolVersion": revision,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": super::runtime::MCP_SERVER, "title": "PilotTree", "version": crate::agent::VERSION },
                "instructions": MCP_INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" | "tools/call" => return None,
        _ => return Some(rpc_error(id, -32601, "this server has no such method")),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// Speaks the Model Context Protocol on standard input and output, one
/// JSON-RPC message a line, and passes every call of a tool to the agent,
/// which passes it to the server. Nothing is decided here.
pub fn mcp_server() {
    let out = Arc::new(Mutex::new(std::io::stdout()));
    // The connections calls are waiting on, by request id, so that one
    // the runtime gives up on can be let go.
    let waiting: Arc<Mutex<HashMap<String, UnixStream>>> = Arc::default();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            write_line(&out, &rpc_error(&Value::Null, -32700, "that is not JSON"));
            continue;
        };
        if let Some(reply) = mcp_local(&message) {
            write_line(&out, &reply);
            continue;
        }
        let method = message["method"].as_str().unwrap_or_default().to_owned();
        if method == "notifications/cancelled" {
            let key = message["params"]["requestId"].to_string();
            let gone = waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&key);
            if let Some(stream) = gone {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            continue;
        }
        let Some(id) = message.get("id").filter(|id| !id.is_null()).cloned() else {
            // Some other notification: nothing to do, nothing to answer.
            continue;
        };
        let question = Report {
            call: Some(ToolCall {
                method,
                params: message.get("params").cloned().unwrap_or(Value::Null),
            }),
            ..Report::default()
        };
        let (out, waiting) = (Arc::clone(&out), Arc::clone(&waiting));
        std::thread::spawn(move || {
            let key = id.to_string();
            let asked = ask(question, CALL_TIMEOUT).and_then(|stream| {
                if let Ok(copy) = stream.try_clone() {
                    waiting
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(key.clone(), copy);
                }
                answer::<CallReply>(stream)
            });
            let cancelled = waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&key)
                .is_none();
            let reply = match asked {
                Ok(CallReply {
                    error: Some(error), ..
                }) => rpc_error(&id, error.code, &error.message),
                Ok(CallReply { result, .. }) => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": result })
                }
                // The runtime no longer waits: it must not be answered.
                Err(_) if cancelled => return,
                // The tool could not be reached: a result that says so, which
                // the model reads, rather than a fault of the protocol.
                Err(reason) => json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "content": [{ "type": "text", "text": reason }], "isError": true,
                } }),
            };
            write_line(&out, &reply);
        });
    }
}

/// What the stand-in runtime does with `mcp …`: starts PilotTree's tools
/// the way a real runtime does — this program, speaking the protocol on
/// its pipes — and makes one call.
fn fake_call(what: &str) -> String {
    let (tool, arguments) = what.trim().split_once(' ').unwrap_or((what.trim(), "{}"));
    let Ok(arguments) = serde_json::from_str::<Value>(arguments) else {
        return "tool error: the arguments are not JSON".to_owned();
    };
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("pt-agent"));
    let spawned = Command::new(exe)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return "tool error: the tools could not be started".to_owned();
    };
    let (Some(mut to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        return "tool error: the tools could not be started".to_owned();
    };
    let mut from = BufReader::new(from).lines();
    let mut exchange = |message: Value, expect_answer: bool| -> Option<Value> {
        writeln!(to, "{message}").ok()?;
        to.flush().ok()?;
        if !expect_answer {
            return None;
        }
        serde_json::from_str(&from.next()?.ok()?).ok()
    };
    let hello = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": MCP_REVISIONS[0], "capabilities": {},
        "clientInfo": { "name": "stand-in runtime", "version": crate::agent::VERSION },
    } });
    let greeted = exchange(hello, true);
    let _ = exchange(
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        false,
    );
    let call = if tool == "list" {
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })
    } else {
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": tool, "arguments": arguments } })
    };
    let reply = greeted.and_then(|_| exchange(call, true));
    drop(exchange);
    drop(to);
    let _ = child.wait();
    let Some(reply) = reply else {
        return "tool error: the tools did not answer".to_owned();
    };
    if let Some(error) = reply.get("error") {
        return format!(
            "tool refused: {}",
            error["message"].as_str().unwrap_or_default()
        );
    }
    let result = &reply["result"];
    if tool == "list" {
        let names: Vec<&str> = result["tools"]
            .as_array()
            .map(|tools| {
                tools
                    .iter()
                    .filter_map(|tool| tool["name"].as_str())
                    .collect()
            })
            .unwrap_or_default();
        return format!("tools: {}", names.join(" "));
    }
    let text: Vec<&str> = result["content"]
        .as_array()
        .map(|parts| {
            parts
                .iter()
                .filter_map(|part| part["text"].as_str())
                .collect()
        })
        .unwrap_or_default();
    let head = if result["isError"] == true {
        "tool error"
    } else {
        "tool result"
    };
    format!("{head}: {}", text.join("\n"))
}

/// Where the stand-in runtime keeps a conversation.
fn fake_log(conversation: &str) -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    super::runtime::fake_conversation(&home, conversation)
}

/// The stand-in runtime: reads lines, answers them, keeps the conversation
/// and reports its state like a real one.
///
/// ```text
/// env NAME        print a variable of the session
/// work SECONDS    be busy for a while
/// ask             wait for an approval (the next line)
/// tool NAME       use one of the runtime's own tools, as policy allows
/// mcp TOOL JSON   call one of PilotTree's tools (`mcp list` names them)
/// exit            end
/// ```
///
/// Anything else is echoed.
pub fn fake_runtime(conversation: &str) {
    let log = fake_log(conversation);
    if let Some(parent) = log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let earlier = std::fs::read_to_string(&log).unwrap_or_default();
    println!("stand-in runtime, conversation {conversation}");
    if !earlier.is_empty() {
        println!("resumed with {} earlier lines:", earlier.lines().count());
        for line in earlier.lines() {
            println!("  {line}");
        }
    }
    let mut record = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .ok();
    let mut remember = |line: &str| {
        if let Some(file) = record.as_mut() {
            let _ = writeln!(file, "{line}");
        }
    };
    hook("idle");
    print!("> ");
    let _ = std::io::stdout().flush();
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    while let Some(Ok(line)) = lines.next() {
        let line = line.trim().to_owned();
        if line.is_empty() {
            print!("> ");
            let _ = std::io::stdout().flush();
            continue;
        }
        hook("running");
        remember(&format!("you: {line}"));
        let answer = match line.split_once(' ').unwrap_or((line.as_str(), "")) {
            ("exit", _) => break,
            ("env", name) => format!("{name}={}", std::env::var(name.trim()).unwrap_or_default()),
            ("work", seconds) => {
                let seconds = seconds.trim().parse::<u64>().unwrap_or(1).min(600);
                std::thread::sleep(Duration::from_secs(seconds));
                format!("worked for {seconds} seconds")
            }
            ("ask", _) => {
                hook("waiting_approval");
                println!("may I? (answer on the next line)");
                let reply = lines.next().and_then(Result::ok).unwrap_or_default();
                hook("running");
                format!("you answered: {}", reply.trim())
            }
            // A tool of its own: asked about first, exactly as a real
            // runtime asks, and used only as the answer says.
            ("tool", name) => match ask_gate(name.trim()) {
                Ok(GateReply {
                    gate: Gate::Allow, ..
                }) => format!("used {}", name.trim()),
                Ok(GateReply {
                    gate: Gate::Ask,
                    reason,
                }) => {
                    hook("waiting_approval");
                    println!("ASK: {reason} (y to allow, on the next line)");
                    let reply = lines.next().and_then(Result::ok).unwrap_or_default();
                    hook("running");
                    if reply.trim().starts_with('y') {
                        format!("used {} (you allowed it)", name.trim())
                    } else {
                        format!("did not use {}", name.trim())
                    }
                }
                Ok(GateReply {
                    gate: Gate::Deny,
                    reason,
                }) => format!("DENIED: {reason}"),
                Err(reason) => format!("BLOCKED: {reason}"),
            },
            ("mcp", what) => fake_call(what),
            _ => format!("you said: {line}"),
        };
        println!("{answer}");
        // What a variable held is not written down: only that it was asked.
        if !line.starts_with("env ") {
            remember(&format!("runtime: {answer}"));
        }
        hook("idle");
        print!("> ");
        let _ = std::io::stdout().flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_launch_file_is_read_back_as_written() {
        let dir = std::env::temp_dir().join(format!("pt-launch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let launch = Launch {
            cwd: "/tmp".to_owned(),
            env: [("PORT".to_owned(), "42000".to_owned())].into(),
            start: vec!["true".to_owned()],
            shell: vec!["/bin/sh".to_owned()],
            ..Launch::default()
        };
        std::fs::write(dir.join(LAUNCH_FILE), serde_json::to_vec(&launch).unwrap()).unwrap();
        assert_eq!(read(&dir).unwrap(), launch);
        std::fs::remove_dir_all(&dir).unwrap();
        // No file: the reason, not a panic.
        assert!(super::launch(&dir, false).contains(LAUNCH_FILE));
    }

    #[test]
    fn the_handshake_names_a_revision_both_sides_speak() {
        let hello = |revision: &str| {
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": revision, "capabilities": {}, "clientInfo": { "name": "x", "version": "1" } } })
        };
        // One this speaks: the same one back.
        let reply = mcp_local(&hello("2024-11-05")).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(reply["id"], 1);
        assert!(reply["result"]["capabilities"]["tools"].is_object());
        assert_eq!(reply["result"]["serverInfo"]["name"], "pilottree");
        // One it does not: the newest it does, for the client to take or leave.
        let reply = mcp_local(&hello("2031-01-01")).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], MCP_REVISIONS[0]);

        // The newer way of starting, and anything else unknown: "no such
        // method", which is what makes a client fall back to the handshake.
        let reply = mcp_local(&json!({ "jsonrpc": "2.0", "id": "a", "method": "server/discover" }))
            .unwrap();
        assert_eq!(reply["error"]["code"], -32601);
        assert_eq!(reply["id"], "a");
        assert_eq!(
            mcp_local(&json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" })).unwrap()["result"],
            json!({})
        );
        // A notification is never answered; a call is answered later.
        assert_eq!(
            mcp_local(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })),
            None
        );
        assert_eq!(
            mcp_local(&json!({ "jsonrpc": "2.0", "method": "no/such" })),
            None
        );
        assert_eq!(
            mcp_local(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
            None
        );
        assert_eq!(
            mcp_local(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {} })),
            None
        );
    }

    #[test]
    fn a_tool_is_not_used_when_nobody_can_be_asked() {
        // No session in the environment, and so no agent to ask.
        assert!(ask_gate("Bash").is_err());
        assert_eq!(hook_tool("claude-code", r#"{"tool_name":"Bash"}"#), 2);
        assert_eq!(hook_tool("claude-code", "not what a runtime sends"), 2);
        assert_eq!(hook_tool("no-such-runtime", r#"{"tool_name":"Bash"}"#), 2);
    }

    #[test]
    fn a_report_without_a_session_goes_nowhere() {
        // Nothing in the environment says where to report: nothing happens.
        hook("idle");
        hook("not a state");
    }
}
