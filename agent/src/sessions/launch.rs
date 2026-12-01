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
use pilottree_proto::turn::Step;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::turns::Event;

pub const LAUNCH_FILE: &str = "launch.json";
pub const ENV_SESSION: &str = "PILOTTREE_SESSION";
pub const ENV_HOOK_SOCKET: &str = "PILOTTREE_HOOK_SOCKET";
pub const ENV_HOOK_TOKEN: &str = "PILOTTREE_HOOK_TOKEN";

/// The states a runtime may report.
pub const STATES: [&str; 4] = ["running", "idle", "waiting_approval", SIGN_IN];
/// The runtime waits for its person to sign in to it. Said by the
/// launcher, before the runtime itself is started.
pub const SIGN_IN: &str = "sign_in";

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
    /// Resume instead of starting anew when this file exists. One whole
    /// part of the path may be `*`: any directory there.
    pub resume_if: String,
    pub shell: Vec<String>,
    /// Where the runtime keeps that its person trusts the folder it is
    /// started in, to be marked before it starts. There only where the
    /// machine's own configuration allows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust: Option<Trust>,
    /// How the runtime is asked whether its person is signed in, and how
    /// it signs them in: done before it is started, where it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignIn>,
    /// The runtime's program as it is found along `PATH`, and what it is
    /// started with when the one found is the machine's own copy.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub program: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub machines_env: BTreeMap<String, String>,
}

/// The two commands of a runtime that has them: one that succeeds only
/// when its person is signed in to it, and one that signs them in at the
/// terminal it is run in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SignIn {
    pub check: Vec<String>,
    pub login: Vec<String>,
}

/// Where a runtime keeps that a folder is trusted: in a JSON file of its
/// own, in the session's home, as `file[under][folder][name] = true`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Trust {
    pub file: String,
    pub under: String,
    /// Written as the path it really is, whatever links lead to it.
    pub folder: String,
    pub name: String,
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
    /// With `tool`: what it is about to be used on, for the record of the
    /// turn — kept by the agent before the tool runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub about: Option<Step>,
    /// The runtime's own name for this use of the tool, by which what it
    /// says after is known to be about the same one.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub use_id: String,
    /// The runtime calls PilotTree's tools.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<ToolCall>,
    /// Something happened in the conversation, for the record of the turn.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<Event>,
    /// The session waits, on this connection, until the agent has taken
    /// the event in.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub wait: bool,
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

/// The agent's answer to an event it was asked to take in before the
/// runtime goes on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventReply {
    /// For a runtime that is starting: what it is to be told.
    pub context: String,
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
/// The longest the start of a turn waits for the agent to have noted
/// where the working directory stood. Past it the runtime goes on.
const EVENT_TIMEOUT: Duration = Duration::from_secs(8);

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

/// Whether a file is there. One whole part of its path may be `*`, which
/// stands for any one directory: a runtime that keeps a conversation in a
/// directory named after where it was started names it by rules of its
/// own, and those are its to change.
#[must_use]
pub fn there(pattern: &str) -> bool {
    let Some((before, after)) = pattern.split_once("/*/") else {
        return Path::new(pattern).exists();
    };
    std::fs::read_dir(before).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.path().join(after).exists())
    })
}

/// Marks a folder as one its person trusts, in the runtime's own file:
/// what the runtime's question would have written, had the person been
/// asked and said yes. Run as the session's user.
///
/// The file is the runtime's, and it writes it again as it runs. So only
/// the one value is set; a file that is not what is expected is left as it
/// is; one that already says so is not written; and the new file takes the
/// old one's place in one step, readable by whoever could read the old.
/// What a runtime of the same user writes at that very moment may still be
/// lost, or this may: then the runtime asks, as it would have.
///
/// # Errors
/// Why the file was left as it was.
pub fn mark(trust: &Trust) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if [&trust.file, &trust.under, &trust.folder, &trust.name]
        .iter()
        .any(|part| part.is_empty())
    {
        return Err("nothing says what to mark".to_owned());
    }
    let real = |path: &str| std::fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
    let folder = real(&trust.folder).to_string_lossy().into_owned();
    // Where the person keeps the file, if what is in its place is a link.
    let path = real(&trust.file);
    let (text, mode) = match std::fs::read_to_string(&path) {
        Ok(text) => {
            let mode = std::fs::metadata(&path).map_or(0o600, |kept| kept.permissions().mode());
            (text, mode & 0o777)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (String::new(), 0o600),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let unexpected = || format!("{} is not as expected", path.display());
    let mut whole: Value = if text.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&text).map_err(|_| unexpected())?
    };
    let mut at = &mut whole;
    for key in [&trust.under, &folder] {
        at = at
            .as_object_mut()
            .ok_or_else(unexpected)?
            .entry(key.as_str())
            .or_insert_with(|| json!({}));
    }
    let at = at.as_object_mut().ok_or_else(unexpected)?;
    if at.get(&trust.name) == Some(&Value::Bool(true)) {
        return Ok(());
    }
    at.insert(trust.name.clone(), Value::Bool(true));
    let mut text = serde_json::to_string_pretty(&whole).expect("always serialisable");
    text.push('\n');

    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let beside = path.with_file_name(format!(".{name}.pilottree-{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&beside)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&beside, &path));
    written.map_err(|error| {
        let _ = std::fs::remove_file(&beside);
        format!("{}: {error}", path.display())
    })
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

    let resume =
        !launch.resume.is_empty() && !launch.resume_if.is_empty() && there(&launch.resume_if);
    let argv = if resume {
        launch.resume.clone()
    } else {
        launch.start.clone()
    };
    let argv = &argv;
    if argv.is_empty() {
        return "the session has no runtime to start".to_owned();
    }
    let mut launch = launch;
    // The machine's own copy of the runtime, where that is the one this
    // session finds: started with what such a copy is started with.
    let kept = crate::runtimes::bin_dir(Path::new(crate::runtimes::DIR));
    if machines_copy(&launch.program, &launch.env, &kept) {
        let more = launch.machines_env.clone();
        launch.env.extend(more);
    }
    if let Some(sign_in) = launch.sign_in.clone() {
        signed_in_first(&sign_in, &launch);
    }
    if let Some(trust) = &launch.trust {
        // One at a time among a person's sessions, which may all start at
        // once: each writes the whole file.
        let turn = dir
            .parent()
            .and_then(|sessions| std::fs::File::create(sessions.join("trust.lock")).ok());
        let held = turn.as_ref().is_some_and(|turn| turn.lock().is_ok());
        if let Err(reason) = mark(trust) {
            // Not in the way of the session: the runtime asks its person.
            println!("PilotTree: this folder was not marked as trusted: {reason}");
        }
        if held && let Some(turn) = &turn {
            let _ = turn.unlock();
        }
    }
    let error = command(argv, &launch).exec();
    // The runtime is not on this machine, most likely. A shell in its
    // place lets the person see why and put it right.
    println!("PilotTree: {} could not be started: {error}", argv[0]);
    if let Some(kind) = crate::runtimes::KINDS
        .iter()
        .find(|kind| kind.program == launch.program)
    {
        println!(
            "{} is not on this machine. Whoever looks after it puts a copy here for\neveryone's sessions, as root:\n  sudo pt-agent runtime install {}\nOr install one of your own in this shell, as its maker's documentation says.",
            kind.name, kind.key
        );
    }
    println!(
        "This is a shell instead. Once that is put right, stop the session and start it again."
    );
    let error = command(&launch.shell, &launch).exec();
    format!("{}: {error}", launch.shell[0])
}

/// Where a program is, looked for along the `PATH` a session is given.
fn found(program: &str, env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if program.contains('/') {
        return Some(PathBuf::from(program));
    }
    env.get("PATH")?
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join(program))
        .find(|path| path.is_file())
}

/// Whether the program a session finds under this name is the copy the
/// machine keeps in `kept` — and not its person's own, which comes first.
fn machines_copy(program: &str, env: &BTreeMap<String, String>, kept: &Path) -> bool {
    !program.is_empty() && found(program, env).is_some_and(|path| path.starts_with(kept))
}

/// Has the runtime's person sign in to it before it is started, where the
/// runtime says they are not: at this terminal — which is the session's,
/// so also from the session's page, where the agent passes on the page to
/// open. Whatever comes of it, the runtime is started after: one that is
/// still not signed in says so in its own way.
fn signed_in_first(sign_in: &SignIn, launch: &Launch) {
    if sign_in.check.is_empty() || sign_in.login.is_empty() {
        return;
    }
    let asked = command(&sign_in.check, launch)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // A runtime that is not there cannot be asked: starting it says so.
    // (127 and 126: a shell's word for a program it did not find, or
    // could not run.)
    let Ok(status) = asked else {
        return;
    };
    if status.success() || matches!(status.code(), Some(126 | 127)) {
        return;
    }
    let from = |name: &str| launch.env.get(name).cloned().unwrap_or_default();
    let tell = |state: &str| {
        say(
            &from(ENV_HOOK_SOCKET),
            from(ENV_SESSION),
            from(ENV_HOOK_TOKEN),
            state,
        );
    };
    println!(
        "PilotTree: you are not signed in to this session's AI runtime on this machine yet.\nSign in below — the same is on this session's page in PilotTree. It is your own\naccount, and what it signs in with stays in your own home here.\n"
    );
    tell(SIGN_IN);
    let done = command(&sign_in.login, launch).status();
    if !done.is_ok_and(|status| status.success()) {
        println!("\nPilotTree: that did not sign you in. The runtime is started all the same.");
        std::thread::sleep(Duration::from_secs(2));
    }
    tell("idle");
}

/// Tells the agent what the runtime is doing. Called by the runtime's
/// hooks; never fails, so that it can never be in the runtime's way.
pub fn hook(state: &str) {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    say(
        &var(ENV_HOOK_SOCKET),
        var(ENV_SESSION),
        var(ENV_HOOK_TOKEN),
        state,
    );
}

/// [`hook`], for whoever knows the session's socket, name and token.
fn say(socket: &str, session: String, token: String, state: &str) {
    if socket.is_empty() || session.is_empty() || !STATES.contains(&state) {
        return;
    }
    let report = Report {
        session,
        token,
        state: state.to_owned(),
        ..Report::default()
    };
    let Ok(mut stream) = UnixStream::connect(socket) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut line = serde_json::to_vec(&report).expect("a report is always serialisable");
    line.push(b'\n');
    let _ = stream.write_all(&line);
}

/// Tells the agent something happened in the conversation, and with it
/// what the session is doing now. Never fails: the record of a turn must
/// not be in the runtime's way.
pub fn tell(event: Event, state: Option<&str>, wait: bool) -> EventReply {
    let report = Report {
        state: state.unwrap_or_default().to_owned(),
        event: Some(event),
        wait,
        ..Report::default()
    };
    let Ok(mut stream) = ask(report, EVENT_TIMEOUT) else {
        return EventReply::default();
    };
    if !wait {
        return EventReply::default();
    }
    // Any answer, or none in time: the runtime goes on.
    let mut line = String::new();
    let _ = BufReader::new(&mut stream).read_line(&mut line);
    serde_json::from_str(&line).unwrap_or_default()
}

/// The command a runtime runs when something happens in a conversation:
/// reads what the runtime hands it and passes on what its adapter makes
/// of that. What the adapter does not know is not an error.
pub fn hook_event(adapter: &str, input: &str) {
    let known = super::runtime::adapter(adapter);
    // Where the runtime wants something printed whatever happened.
    let after = known.map_or("", |adapter| adapter.said_after(input));
    if !after.is_empty() {
        println!("{after}");
    }
    let Some(heard) = known.and_then(|adapter| adapter.heard(input)) else {
        // Not part of a turn's record; it may still say what the session is doing.
        if let Some(state) = known.and_then(|adapter| adapter.state_only(input)) {
            hook(state);
        }
        return;
    };
    let starting = matches!(heard.event, Event::Started { .. });
    let reply = tell(heard.event, heard.state, heard.wait);
    // What a runtime that is starting is told, the way that runtime takes it.
    if starting
        && !reply.context.is_empty()
        && let Some(adapter) = super::runtime::adapter(adapter)
    {
        let said = adapter.told_at_start(&reply.context);
        if !said.is_empty() {
            println!("{said}");
        }
    }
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
pub fn ask_gate(tool: &str, about: Option<(Step, String)>) -> Result<GateReply, String> {
    let (about, use_id) = about.map_or((None, String::new()), |(step, id)| (Some(step), id));
    let question = Report {
        tool: Some(tool.to_owned()),
        about,
        use_id,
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
    // Set up for the whole machine, and run here by someone's own use of
    // the runtime, outside any session: none of PilotTree's business.
    if adapter.machine_wide()
        && std::env::var(ENV_HOOK_SOCKET)
            .unwrap_or_default()
            .is_empty()
    {
        return 0;
    }
    let Some(tool) = adapter.tool_asked(input) else {
        eprintln!("PilotTree: the runtime did not say which tool it is about to use");
        return 2;
    };
    match ask_gate(&tool, adapter.tool_about(input)) {
        Ok(reply) => {
            let said = adapter.tool_answer_to(input, reply.gate, &reply.reason);
            if !said.is_empty() {
                println!("{said}");
            }
            if adapter.asks_person(input, reply.gate) {
                hook("waiting_approval");
            }
            0
        }
        Err(reason) => {
            let reason =
                format!("PilotTree: {reason}. Until it can be asked, the tool is not used.");
            eprintln!("{reason}");
            // A runtime whose commands refuse in words is refused in words.
            let said = adapter.tool_answer_to(input, Gate::Deny, &reason);
            if adapter.machine_wide() && !said.is_empty() {
                println!("{said}");
                return 0;
            }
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
`node_list` shows what you may act on. \
PilotTree keeps a record of each turn of this conversation. Before you finish a turn in which you did something, \
call `turn_describe` once with a one-line title of what the turn was for and its category. \
The project's shared memory holds what earlier sessions learned. Look there with `memory_search` before deciding \
something that may have been decided already; and when you learn what the next session should know — a decision \
and why, a convention, a trap, how something is done — say so with `memory_propose`. Never a password or a key.";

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
/// The stand-in's own `auth status` and `auth login`: signed in unless a
/// file in its person's home says it is to ask — and then until they have
/// typed the code its page would have given them.
pub const FAKE_SIGN_IN_CODE: &str = "fake-code#from-the-page";

#[must_use]
pub fn fake_sign_in(what: &str) -> bool {
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let (wanted, done) = super::runtime::fake_sign_in(&home);
    let signed_in = !wanted.exists() || done.exists();
    if what != "login" || signed_in {
        return signed_in;
    }
    println!("Opening browser to sign in…");
    println!("If the browser didn't open, visit:\n");
    println!(
        "{}oauth/authorize?stand-in=1&state={}&end=1",
        super::runtime::FAKE_SIGN_IN_AT,
        // Longer than a terminal is wide, as the real ones have been.
        "0123456789".repeat(26)
    );
    let stdin = std::io::stdin();
    loop {
        print!("\nPaste code here if prompted > ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        if line.trim() == FAKE_SIGN_IN_CODE {
            let _ = std::fs::write(&done, b"");
            println!("Login successful.");
            return true;
        }
        println!(
            "That doesn't look like the full code. Copy all of it, including the # in the middle."
        );
    }
}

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
/// write PATH TEXT write a file in the working directory, as policy allows
/// run COMMAND     run a command by `sh -c`, as policy allows
/// mcp TOOL JSON   call one of PilotTree's tools (`mcp list` names them)
/// describe CATEGORY TITLE   say what this turn is for
/// fail            end this turn as a runtime that cannot go on does
/// stall           end this line without saying the turn ended, as a
///                 runtime that was interrupted does
/// help            say what it understands
/// exit            end
/// ```
///
/// Anything else is echoed. Every line is a turn: it tells the agent of
/// the instruction, of each tool it used and of the end, as a real
/// runtime's hooks do.
pub fn fake_runtime(conversation: &str) {
    let log = fake_log(conversation);
    if let Some(parent) = log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let earlier = std::fs::read_to_string(&log).unwrap_or_default();
    println!("stand-in runtime, conversation {conversation}");
    println!("(no AI is here: `help` says what this understands)");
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
    let told = tell(
        Event::Started {
            model: "stand-in".to_owned(),
        },
        Some("idle"),
        true,
    );
    // What a real runtime would be told as it starts.
    if !told.context.is_empty() {
        println!("told at the start:");
        for line in told.context.lines() {
            // In short lines: a terminal that is made narrower re-wraps
            // long ones, and what was above them leaves the screen.
            let mut row = String::new();
            for word in line.split(' ') {
                if !row.is_empty() && row.chars().count() + 1 + word.chars().count() > 76 {
                    println!("  {row}");
                    row.clear();
                }
                if !row.is_empty() {
                    row.push(' ');
                }
                row.push_str(word);
            }
            println!("  {row}");
        }
    }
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
        if line == "exit" {
            remember("you: exit");
            break;
        }
        // A turn begins; the agent notes where the working directory
        // stood before anything is changed.
        tell(Event::Prompt { text: line.clone() }, Some("running"), true);
        remember(&format!("you: {line}"));
        let mut ending = Ending::Stop;
        // Several things in one turn: `write a.txt x && run cat a.txt`.
        let answers: Vec<String> = line
            .split(" && ")
            .map(|command| fake_command(command.trim(), &mut lines, &mut ending))
            .collect();
        let answer = answers.join("\n");
        println!("{answer}");
        // What a variable held is not written down: only that it was asked.
        if !line.starts_with("env ") {
            remember(&format!("runtime: {answer}"));
        }
        match ending {
            Ending::Stop => {
                tell(Event::Stop { said: answer }, Some("idle"), false);
            }
            Ending::Failed => {
                tell(
                    Event::Failed {
                        error: "stand_in_failure".to_owned(),
                        said: answer,
                    },
                    Some("idle"),
                    false,
                );
            }
            // A runtime that was interrupted says nothing of the turn; in
            // time it says only that it waits.
            Ending::Unsaid => {}
        }
        print!("> ");
        let _ = std::io::stdout().flush();
    }
}

/// One command of the stand-in runtime; returns what it says of it.
fn fake_command(
    command: &str,
    lines: &mut impl Iterator<Item = std::io::Result<String>>,
    ending: &mut Ending,
) -> String {
    let (word, rest) = command.split_once(' ').unwrap_or((command, ""));
    let rest = rest.trim();
    match word {
        "env" => format!("{rest}={}", std::env::var(rest).unwrap_or_default()),
        "work" => {
            let seconds = rest.parse::<u64>().unwrap_or(1).min(600);
            std::thread::sleep(Duration::from_secs(seconds));
            format!("worked for {seconds} seconds")
        }
        "ask" => {
            hook("waiting_approval");
            println!("may I? (answer on the next line)");
            let reply = lines.next().and_then(Result::ok).unwrap_or_default();
            hook("running");
            format!("you answered: {}", reply.trim())
        }
        // A tool of its own: asked about first, exactly as a real
        // runtime asks, and used only as the answer says.
        "tool" | "write" | "run" | "vanish" => {
            let tool = match word {
                "write" => "Write",
                "run" | "vanish" => "Bash",
                _ => rest,
            };
            // What it is about to do, said before it does it, under a
            // name of its own for this one use.
            let use_id = uuid::Uuid::new_v4().to_string();
            let about = Step {
                kind: match word {
                    "write" => "edit",
                    "run" | "vanish" => "command",
                    _ => "other",
                }
                .to_owned(),
                tool: tool.to_owned(),
                target: match word {
                    "write" => rest.split(' ').next().unwrap_or_default(),
                    "tool" => "",
                    _ => rest,
                }
                .to_owned(),
                ..Step::default()
            };
            let allowed = match ask_gate(tool, Some((about, use_id.clone()))) {
                Ok(GateReply {
                    gate: Gate::Allow, ..
                }) => Ok(""),
                Ok(GateReply {
                    gate: Gate::Ask,
                    reason,
                }) => {
                    hook("waiting_approval");
                    println!("ASK: {reason} (y to allow, on the next line)");
                    let reply = lines.next().and_then(Result::ok).unwrap_or_default();
                    hook("running");
                    if reply.trim().starts_with('y') {
                        Ok(" (you allowed it)")
                    } else {
                        Err(format!("did not use {tool}"))
                    }
                }
                Ok(GateReply {
                    gate: Gate::Deny,
                    reason,
                }) => Err(format!("DENIED: {reason}")),
                Err(reason) => Err(format!("BLOCKED: {reason}")),
            };
            match allowed {
                Err(refused) => refused,
                // A tool that is used and never says it is done: what a
                // command that ends its own runtime leaves behind.
                Ok(_) if word == "vanish" => "started it, and says no more of it".to_owned(),
                Ok(how) => {
                    let (step, said) = fake_use(word, tool, rest);
                    let event = Event::Step { step, id: use_id };
                    tell(event, Some("running"), false);
                    format!("{said}{how}")
                }
            }
        }
        "mcp" => {
            let started = std::time::Instant::now();
            let said = fake_call(rest);
            let (tool, arguments) = rest.split_once(' ').unwrap_or((rest, ""));
            if tool != "list" && tool != super::DESCRIBE_TOOL {
                let step = Step {
                    kind: "remote".to_owned(),
                    tool: format!("mcp__{}__{tool}", super::runtime::MCP_SERVER),
                    target: format!("{tool} {arguments}").trim_end().to_owned(),
                    ok: Some(said.starts_with("tool result")),
                    millis: u64::try_from(started.elapsed().as_millis()).ok(),
                    output: said.clone(),
                    ..Step::default()
                };
                let event = Event::Step {
                    step,
                    id: String::new(),
                };
                tell(event, Some("running"), false);
            }
            said
        }
        "describe" => {
            let (category, title) = rest.split_once(' ').unwrap_or((rest, ""));
            let arguments = json!({ "title": title.trim(), "category": category });
            fake_call(&format!("{} {arguments}", super::DESCRIBE_TOOL))
        }
        "fail" => {
            *ending = Ending::Failed;
            "the stand-in runtime cannot go on".to_owned()
        }
        "stall" => {
            *ending = Ending::Unsaid;
            "interrupted".to_owned()
        }
        "help" => "this stands in for an AI: it does what a line says, and tells PilotTree of it as a real one would\n  \
                   write PATH TEXT            change a file in the working directory\n  \
                   run COMMAND                run a command there\n  \
                   vanish COMMAND             begin one, and never say it is done\n  \
                   mcp list                   name PilotTree's tools; mcp TOOL JSON uses one\n  \
                   describe CATEGORY TITLE    say what this turn was for\n\
                   several on one line: write notes.txt hello && run cat notes.txt"
            .to_owned(),
        _ => format!("you said: {command}"),
    }
}

/// How a line of the stand-in runtime ends.
enum Ending {
    Stop,
    Failed,
    Unsaid,
}

/// The stand-in runtime uses a tool of its own: the step it reports, and
/// what it says of it.
fn fake_use(word: &str, tool: &str, rest: &str) -> (Step, String) {
    let started = std::time::Instant::now();
    let mut step = Step {
        tool: tool.to_owned(),
        ..Step::default()
    };
    let said = match word {
        "write" => {
            let (path, text) = rest.split_once(' ').unwrap_or((rest, ""));
            "edit".clone_into(&mut step.kind);
            path.clone_into(&mut step.target);
            let inside = !path.is_empty()
                && !path.starts_with('/')
                && !path.split('/').any(|part| part == "..");
            let written = inside
                && Path::new(path).parent().is_none_or(|dir| {
                    dir.as_os_str().is_empty() || std::fs::create_dir_all(dir).is_ok()
                })
                && std::fs::write(path, format!("{text}\n")).is_ok();
            step.ok = Some(written);
            if written {
                format!("wrote {path}")
            } else {
                "could not write that".clone_into(&mut step.output);
                format!("could not write {path}")
            }
        }
        "run" => {
            "command".clone_into(&mut step.kind);
            rest.clone_into(&mut step.target);
            match Command::new("sh")
                .arg("-c")
                .arg(rest)
                .stdin(Stdio::null())
                .output()
            {
                Ok(out) => {
                    let mut printed = String::from_utf8_lossy(&out.stdout).into_owned();
                    printed.push_str(&String::from_utf8_lossy(&out.stderr));
                    step.exit = out.status.code();
                    step.ok = Some(out.status.success());
                    step.output.clone_from(&printed);
                    format!(
                        "ran it (exit {}): {}",
                        out.status.code().unwrap_or(-1),
                        printed.trim_end()
                    )
                }
                Err(error) => {
                    step.ok = Some(false);
                    step.output = error.to_string();
                    format!("could not run it: {error}")
                }
            }
        }
        _ => {
            "other".clone_into(&mut step.kind);
            step.ok = Some(true);
            format!("used {tool}")
        }
    };
    step.millis = u64::try_from(started.elapsed().as_millis()).ok();
    (step, said)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conversation_is_found_in_whichever_directory_it_was_kept() {
        let dir = std::env::temp_dir().join(format!("pt-there-{}", uuid::Uuid::new_v4()));
        let projects = dir.join(".claude/projects");
        // A name worked out the documented way, and one that was cut and
        // given a hash because it was too long: found alike.
        let kept = projects.join("-home-alice-a-very-long-way-down-1f3a9c");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::create_dir_all(projects.join("-home-alice-other")).unwrap();
        std::fs::write(kept.join("one.jsonl"), "{}").unwrap();
        let pattern = |id: &str| format!("{}/*/{id}.jsonl", projects.display());
        assert!(there(&pattern("one")));
        assert!(!there(&pattern("two")));
        // Nothing kept at all yet; and a path with no `*` is a file.
        assert!(!there(&format!("{}/nowhere/*/one.jsonl", dir.display())));
        assert!(there(&kept.join("one.jsonl").to_string_lossy()));
        assert!(!there(&kept.join("two.jsonl").to_string_lossy()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_is_marked_as_trusted_and_nothing_else_in_the_file_is_touched() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("pt-trust-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".claude.json");
        let trust = |folder: &str| Trust {
            file: file.to_string_lossy().into_owned(),
            under: "projects".to_owned(),
            folder: folder.to_owned(),
            name: "hasTrustDialogAccepted".to_owned(),
        };
        let kept = || -> Value { serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap() };
        let mode = || std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;

        // No file yet: one that says this and nothing else, the user's own.
        mark(&trust("/home/alice/one")).unwrap();
        assert_eq!(
            kept(),
            json!({ "projects": { "/home/alice/one": { "hasTrustDialogAccepted": true } } })
        );
        assert_eq!(mode(), 0o600);

        // A file the runtime has been writing: all of it is still there,
        // and a folder it knows and was never told to trust is trusted.
        let before = json!({
            "numStartups": 41,
            "oauthAccount": { "emailAddress": "alice@example.com" },
            "projects": {
                "/home/alice/one": { "hasTrustDialogAccepted": false, "history": ["a", "b"] },
                "/home/alice/other": { "hasTrustDialogAccepted": false },
            },
        });
        std::fs::write(&file, serde_json::to_vec(&before).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        mark(&trust("/home/alice/one")).unwrap();
        mark(&trust("/home/alice/two")).unwrap();
        let mut after = before.clone();
        after["projects"]["/home/alice/one"]["hasTrustDialogAccepted"] = json!(true);
        after["projects"]["/home/alice/two"] = json!({ "hasTrustDialogAccepted": true });
        assert_eq!(kept(), after);
        assert_eq!(mode(), 0o640);
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // Already said: the file is not written again.
        let inode = std::fs::metadata(&file).unwrap().ino();
        mark(&trust("/home/alice/two")).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);

        // Kept elsewhere, with a link in its place: the link stays one.
        let link = dir.join("linked.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let through = Trust {
            file: link.to_string_lossy().into_owned(),
            ..trust("/home/alice/three")
        };
        mark(&through).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            kept()["projects"]["/home/alice/three"]["hasTrustDialogAccepted"],
            true
        );

        // Not what is expected — not JSON, not an object, or a value where
        // the folders should be: left exactly as it was, and said.
        for odd in ["{ half", "[1, 2]", r#"{"projects": "none"}"#] {
            std::fs::write(&file, odd).unwrap();
            let error = mark(&trust("/home/alice/one")).unwrap_err();
            assert!(error.contains("not as expected"), "{error}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), odd);
        }
        // An empty one is a new one.
        std::fs::write(&file, "\n").unwrap();
        mark(&trust("/home/alice/one")).unwrap();
        assert_eq!(
            kept()["projects"]["/home/alice/one"]["hasTrustDialogAccepted"],
            true
        );
        // A folder reached through a link is named as what it really is:
        // that is the name the runtime looks it up by.
        let real = std::fs::canonicalize(&dir).unwrap().join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("by-link")).unwrap();
        mark(&trust(&dir.join("by-link").to_string_lossy())).unwrap();
        let folders = kept()["projects"].as_object().unwrap().clone();
        assert_eq!(
            folders[&*real.to_string_lossy()]["hasTrustDialogAccepted"],
            true
        );
        assert_eq!(folders.len(), 2);
        // Nothing named: nothing done.
        assert!(mark(&Trust::default()).is_err());
        let nameless = Trust {
            name: String::new(),
            ..trust("/home/alice/one")
        };
        assert!(mark(&nameless).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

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

    /// What a session says to the agent, heard here in its place.
    fn heard(socket: &std::os::unix::net::UnixListener) -> Vec<String> {
        socket.set_nonblocking(true).unwrap();
        let mut states = Vec::new();
        while let Ok((stream, _)) = socket.accept() {
            stream.set_nonblocking(false).unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            let said: Report = serde_json::from_str(&line).unwrap();
            assert_eq!((said.session.as_str(), said.token.as_str()), ("s-1", "t-1"));
            states.push(said.state);
        }
        states
    }

    #[test]
    fn a_runtime_that_is_not_signed_in_signs_its_person_in_before_it_is_started() {
        let dir = std::env::temp_dir().join(format!("pt-sign-in-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("hooks.sock");
        let socket = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let launch = Launch {
            cwd: dir.to_string_lossy().into_owned(),
            env: [
                (ENV_HOOK_SOCKET, socket_path.to_string_lossy().into_owned()),
                (ENV_SESSION, "s-1".to_owned()),
                (ENV_HOOK_TOKEN, "t-1".to_owned()),
                ("PATH", "/usr/bin:/bin".to_owned()),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
            ..Launch::default()
        };
        let sh = |script: &str| vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()];
        let ran = dir.join("signed-in");
        let login = sh("printf %s \"$PILOTTREE_SESSION\" > signed-in");

        // Signed in already: nothing is asked of anyone, and nothing said.
        signed_in_first(
            &SignIn {
                check: sh("exit 0"),
                login: login.clone(),
            },
            &launch,
        );
        assert!(!ran.exists());
        assert_eq!(heard(&socket), [""; 0]);

        // Not signed in: the agent is told the session waits for that,
        // the runtime's own sign-in runs with the session's environment,
        // and then the agent is told it is over.
        signed_in_first(
            &SignIn {
                check: sh("exit 1"),
                login: login.clone(),
            },
            &launch,
        );
        assert_eq!(std::fs::read_to_string(&ran).unwrap(), "s-1");
        assert_eq!(heard(&socket), [SIGN_IN, "idle"]);

        // A runtime that is not there cannot be asked: its person is not
        // sent to sign in to nothing.
        std::fs::remove_file(&ran).unwrap();
        let missing = vec!["pilottree-no-such-runtime".to_owned(), "auth".to_owned()];
        signed_in_first(
            &SignIn {
                check: missing,
                login: login.clone(),
            },
            &launch,
        );
        assert!(!ran.exists());
        assert_eq!(heard(&socket), [""; 0]);
        // The same when it is a shell that did not find it.
        let asked_through_a_shell = SignIn {
            check: sh("exec pilottree-no-such-runtime auth status"),
            login: login.clone(),
        };
        signed_in_first(&asked_through_a_shell, &launch);
        assert!(!ran.exists());
        assert_eq!(heard(&socket), [""; 0]);
        // Nor one that has no such commands.
        signed_in_first(&SignIn::default(), &launch);
        signed_in_first(
            &SignIn {
                check: sh("exit 1"),
                login: Vec::new(),
            },
            &launch,
        );
        assert_eq!(heard(&socket), [""; 0]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_program_is_looked_for_along_the_path_the_session_is_given() {
        let dir = std::env::temp_dir().join(format!("pt-found-{}", uuid::Uuid::new_v4()));
        let (own, machines) = (dir.join("own"), dir.join("machines"));
        for made in [&own, &machines] {
            std::fs::create_dir_all(made).unwrap();
        }
        std::fs::write(machines.join("claude"), b"#!/bin/sh\n").unwrap();
        let env = |path: String| -> BTreeMap<String, String> { [("PATH".to_owned(), path)].into() };
        let path = format!("{}::{}:/usr/bin", own.display(), machines.display());
        assert_eq!(
            found("claude", &env(path.clone())),
            Some(machines.join("claude"))
        );
        // It is the machine's copy this session runs, which is started
        // with what such a copy is started with.
        assert!(machines_copy("claude", &env(path.clone()), &machines));
        assert!(!machines_copy("", &env(path.clone()), &machines));
        assert!(!machines_copy("codex", &env(path.clone()), &machines));
        // A person's own copy comes first — and is theirs to look after.
        std::fs::write(own.join("claude"), b"#!/bin/sh\n").unwrap();
        assert!(!machines_copy("claude", &env(path.clone()), &machines));
        assert_eq!(
            found("claude", &env(path.clone())),
            Some(own.join("claude"))
        );
        // A directory of that name is not a program.
        std::fs::create_dir(own.join("codex")).unwrap();
        assert_eq!(found("codex", &env(path)), None);
        assert_eq!(found("claude", &BTreeMap::new()), None);
        assert_eq!(
            found("/bin/sh", &BTreeMap::new()),
            Some(PathBuf::from("/bin/sh"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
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
        assert!(ask_gate("Bash", None).is_err());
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
