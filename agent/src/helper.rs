//! The privileged helper: the one part of PilotTree on a machine that runs
//! as root, kept as small as what needs root.
//!
//! The agent itself has no privileges. Sessions need three things it cannot
//! do: make the Linux user of an account, run a program as that user, and
//! put a session under systemd's limits. The helper does these and nothing
//! else, for one caller — the agent's own user, checked by the kernel on
//! every connection — and only ever as users it made itself: members of the
//! group `pt-sessions`, named `pt-…`. It will not run anything as root or as
//! any other user of the machine, whatever it is asked.
//!
//! So an agent that has been taken over can act as the people who have
//! sessions on that machine — it could already type into their terminals —
//! but not as the machine.
//!
//! One more thing needs root, and is the helper's for the same reason:
//! where the machine's file limits what sessions reach on the network, the
//! helper keeps the rules ([`crate::network`]). It takes them from the
//! file, which it reads itself, never from the agent; and where they are
//! not in place for a user, nothing is started as that user.
//!
//! One request a connection: a line of JSON, answered by a line of JSON.
//! After a `pty` request is accepted the connection carries the terminal:
//! what the program prints comes back as it is; what goes in is framed
//! ([`write_frame`]).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::exec::{
    self, As, Cmd, Output, SESSIONS_GROUP, UserInfo, find_user, in_group, valid_user,
};
use crate::network::Keeper;
use crate::pty::{self, TermIn, Terminal};

/// The version of the conversation between agent and helper.
pub const VERSION: u32 = 1;
const FRAME_DATA: u8 = 0;
const FRAME_RESIZE: u8 = 1;
/// The longest request line and the longest frame.
const MAX_REQUEST: usize = 2 * 1024 * 1024;
const MAX_FRAME: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// What the helper is.
    Hello,
    /// Make the user if it is not there, and a place for what its running
    /// sessions need.
    EnsureUser {
        user: String,
    },
    /// End everything of a user and let nothing more start as it until it
    /// is ensured again.
    LockUser {
        user: String,
    },
    Run {
        user: String,
        cmd: Cmd,
    },
    Pty {
        user: String,
        cmd: Cmd,
        cols: u16,
        rows: u16,
    },
    /// Stop a session's service, with whatever is left in it.
    StopUnit {
        unit: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reply {
    pub ok: bool,
    pub error: String,
    pub version: u32,
    pub user: Option<UserInfo>,
    pub output: Option<Output>,
    /// Whether limits can be enforced here.
    pub systemd: bool,
    /// What sessions reach on the network, as this helper keeps it:
    /// `open`, `limited`, or `failed`. Empty from a helper that keeps
    /// nothing of the kind.
    pub network: String,
}

impl Reply {
    fn ok() -> Self {
        Self {
            ok: true,
            version: VERSION,
            systemd: exec::has_systemd(),
            ..Self::default()
        }
    }

    fn refused(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: error.into(),
            version: VERSION,
            ..Self::default()
        }
    }
}

/// Writes one frame of what goes into a terminal.
pub async fn write_frame(
    stream: &mut (impl AsyncWriteExt + Unpin),
    message: &TermIn,
) -> std::io::Result<()> {
    match message {
        TermIn::Data(data) => {
            for chunk in data.chunks(MAX_FRAME) {
                stream.write_u8(FRAME_DATA).await?;
                stream
                    .write_u32(u32::try_from(chunk.len()).expect("bounded"))
                    .await?;
                stream.write_all(chunk).await?;
            }
        }
        TermIn::Resize { cols, rows } => {
            stream.write_u8(FRAME_RESIZE).await?;
            stream.write_u32(4).await?;
            stream.write_u16(*cols).await?;
            stream.write_u16(*rows).await?;
        }
    }
    stream.flush().await
}

/// Reads one frame. `None`: the other side is gone or said something else.
pub async fn read_frame(stream: &mut (impl AsyncReadExt + Unpin)) -> Option<TermIn> {
    let kind = stream.read_u8().await.ok()?;
    let length = usize::try_from(stream.read_u32().await.ok()?).ok()?;
    if length > MAX_FRAME {
        return None;
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await.ok()?;
    match kind {
        FRAME_DATA => Some(TermIn::Data(payload)),
        FRAME_RESIZE if length == 4 => Some(TermIn::Resize {
            cols: u16::from_be_bytes([payload[0], payload[1]]),
            rows: u16::from_be_bytes([payload[2], payload[3]]),
        }),
        _ => None,
    }
}

// ───────────────────────── the helper itself ─────────────────────────

/// What the helper was started with.
#[derive(Clone, Debug)]
pub struct Options {
    pub socket: PathBuf,
    /// The only user, besides root, whose requests are answered.
    pub agent_user: String,
    /// Where each user gets a directory for what its running sessions need.
    pub runtime_dir: PathBuf,
    /// What sessions may reach on the network, from the machine's file.
    pub network: Arc<Keeper>,
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The user a request names, if it is one of ours: named as a session
/// user is, on this machine, not a system account, and in the group only
/// the helper puts users in.
fn session_user_in(passwd: &str, groups: &str, name: &str) -> Result<UserInfo, String> {
    if !valid_user(name) {
        return Err(format!("`{name}` is not a session user's name"));
    }
    let user = find_user(passwd, name)
        .ok_or_else(|| format!("there is no user {name} on this machine"))?;
    if user.uid < 1000 || !in_group(groups, SESSIONS_GROUP, &user) {
        return Err(format!("{name} is not a user PilotTree made"));
    }
    Ok(user)
}

fn session_user(name: &str) -> Result<UserInfo, String> {
    session_user_in(&read("/etc/passwd"), &read("/etc/group"), name)
}

/// Whether a connection's other end may ask anything: the agent's user,
/// or root. Nobody else — and nobody the kernel could not name.
fn may_ask(caller: Option<u32>, agent_uid: u32) -> bool {
    caller == Some(agent_uid) || caller == Some(0)
}

async fn root(argv: &[&str]) -> Result<(), String> {
    let out = exec::run(As::Me, &Cmd::new(argv.iter().copied()).timeout(60))
        .await
        .map_err(|error| format!("{}: {error}", argv[0]))?;
    if out.ok() {
        Ok(())
    } else {
        Err(format!("{}: {}", argv[0], out.reason()))
    }
}

async fn ensure_user(options: &Options, name: &str) -> Result<UserInfo, String> {
    if !valid_user(name) {
        return Err(format!("`{name}` is not a session user's name"));
    }
    if !read("/etc/group")
        .lines()
        .any(|line| line.split(':').next() == Some(SESSIONS_GROUP))
    {
        root(&["groupadd", "--system", SESSIONS_GROUP]).await?;
    }
    if find_user(&read("/etc/passwd"), name).is_none() {
        let home = format!("/home/{name}");
        root(&[
            "useradd",
            "--create-home",
            "--home-dir",
            &home,
            "--shell",
            "/bin/bash",
            "--user-group",
            "--groups",
            SESSIONS_GROUP,
            name,
        ])
        .await?;
        // Nobody else on the machine reads an account's files.
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("{home}: {error}"))?;
    }
    // A user of that name made by someone else is refused here.
    let user = session_user(name)?;
    // Locked when its account was disabled: it is asked for again.
    root(&["usermod", "--expiredate", "", name]).await?;

    let dir = options.runtime_dir.join(name);
    std::fs::create_dir_all(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    std::fs::set_permissions(&options.runtime_dir, std::fs::Permissions::from_mode(0o711))
        .map_err(|error| error.to_string())?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    rustix::fs::chown(
        &dir,
        Some(rustix::fs::Uid::from_raw(user.uid)),
        Some(rustix::fs::Gid::from_raw(user.gid)),
    )
    .map_err(|error| format!("{}: {error}", dir.display()))?;
    // Before anything runs as it: where sessions are limited in what they
    // reach, the rules are about this user too, or it is not started.
    options.network.apply().await?;
    options.network.covers(user.uid)?;
    Ok(user)
}

async fn lock_user(name: &str) -> Result<(), String> {
    let user = session_user(name)?;
    root(&["usermod", "--expiredate", "1", name]).await?;
    // Whatever is running as it ends now. Nothing to kill is not a failure.
    let uid = user.uid.to_string();
    let _ = exec::run(As::Me, &Cmd::new(["pkill", "-KILL", "-U", &uid])).await;
    Ok(())
}

fn check_cmd(cmd: &Cmd) -> Result<(), String> {
    if cmd.argv.is_empty() || cmd.argv[0].is_empty() {
        return Err("no program to run".to_owned());
    }
    if let Some(name) = cmd.env.keys().find(|name| !exec::valid_env_name(name)) {
        return Err(format!("`{name}` is not a variable's name"));
    }
    if let Some(unit) = &cmd.unit {
        if !exec::valid_unit(&unit.name) {
            return Err(format!("`{}` is not a session's unit", unit.name));
        }
        let limit_ok = |text: &str| {
            text.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '%' || c == '.')
        };
        if !limit_ok(&unit.memory_max) || !limit_ok(&unit.cpu_max) {
            return Err("that is not a limit".to_owned());
        }
    }
    Ok(())
}

async fn answer(stream: &mut BufReader<UnixStream>, reply: &Reply) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(reply).expect("a reply is always serialisable");
    line.push(b'\n');
    stream.get_mut().write_all(&line).await?;
    stream.get_mut().flush().await
}

async fn relay(stream: BufReader<UnixStream>, terminal: Terminal) {
    let Terminal { input, mut output } = terminal;
    // The agent says nothing before it has the answer, so nothing of the
    // terminal's is left in the reader's buffer.
    let (mut from_agent, mut to_agent) = stream.into_inner().into_split();
    // Frames are read in a task of their own: half a frame must never be
    // dropped because the program printed something meanwhile.
    let typing = tokio::spawn(async move {
        while let Some(message) = read_frame(&mut from_agent).await {
            if input.send(message).await.is_err() {
                break;
            }
        }
        // `input` is dropped here: the program on the terminal is ended.
    });
    while let Some(bytes) = output.recv().await {
        if to_agent.write_all(&bytes).await.is_err() {
            break;
        }
    }
    let _ = to_agent.shutdown().await;
    typing.abort();
}

async fn handle(options: &Options, stream: UnixStream) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let mut line = Vec::new();
    let read = (&mut stream)
        .take(MAX_REQUEST as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(());
    }
    let request: Request = match serde_json::from_slice(&line) {
        Ok(request) => request,
        Err(error) => {
            return answer(
                &mut stream,
                &Reply::refused(format!("not a request: {error}")),
            )
            .await;
        }
    };
    let reply = match request {
        Request::Hello => Reply {
            network: options.network.word().to_owned(),
            ..Reply::ok()
        },
        Request::EnsureUser { user } => match ensure_user(options, &user).await {
            Ok(user) => Reply {
                user: Some(user),
                ..Reply::ok()
            },
            Err(error) => Reply::refused(error),
        },
        Request::LockUser { user } => match lock_user(&user).await {
            Ok(()) => Reply::ok(),
            Err(error) => Reply::refused(error),
        },
        Request::Run { user, cmd } => {
            match session_user(&user)
                .and_then(|user| check_cmd(&cmd).map(|()| user))
                .and_then(|user| options.network.covers(user.uid).map(|()| user))
            {
                Ok(user) => match exec::run(As::User(&user), &cmd).await {
                    Ok(output) => Reply {
                        output: Some(output),
                        ..Reply::ok()
                    },
                    Err(error) => Reply::refused(format!("{}: {error}", cmd.argv[0])),
                },
                Err(error) => Reply::refused(error),
            }
        }
        Request::StopUnit { unit } => {
            if exec::valid_unit(&unit) {
                if exec::has_systemd() {
                    // One that is not running is already stopped.
                    let stop = Cmd::new(["systemctl", "stop", &format!("{unit}.service")]);
                    let _ = exec::run(As::Me, &stop.timeout(30)).await;
                }
                Reply::ok()
            } else {
                Reply::refused(format!("`{unit}` is not a session's unit"))
            }
        }
        Request::Pty {
            user,
            cmd,
            cols,
            rows,
        } => {
            let started = session_user(&user)
                .and_then(|user| check_cmd(&cmd).map(|()| user))
                .and_then(|user| options.network.covers(user.uid).map(|()| user))
                .and_then(|user| {
                    pty::spawn(As::User(&user), &cmd, cols, rows)
                        .map_err(|error| format!("{}: {error}", cmd.argv[0]))
                });
            match started {
                Ok(terminal) => {
                    answer(&mut stream, &Reply::ok()).await?;
                    relay(stream, terminal).await;
                    return Ok(());
                }
                Err(error) => Reply::refused(error),
            }
        }
    };
    answer(&mut stream, &reply).await
}

/// Runs the helper until the process is stopped. Must be root.
pub async fn serve(options: Options) -> Result<(), String> {
    if !rustix::process::getuid().is_root() {
        return Err("the helper makes users and runs programs as them: it must be root".to_owned());
    }
    let agent_uid = find_user(&read("/etc/passwd"), &options.agent_user)
        .map(|user| user.uid)
        .ok_or_else(|| format!("there is no user {} on this machine", options.agent_user))?;
    if let Some(dir) = options.socket.parent() {
        std::fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    }
    std::fs::create_dir_all(&options.runtime_dir)
        .map_err(|error| format!("{}: {error}", options.runtime_dir.display()))?;
    let _ = std::fs::remove_file(&options.socket);
    let listener = UnixListener::bind(&options.socket)
        .map_err(|error| format!("{}: {error}", options.socket.display()))?;
    // Reachable by the agent's user alone; who is on the other end is
    // checked again on every connection.
    rustix::fs::chown(
        &options.socket,
        None,
        Some(rustix::fs::Gid::from_raw(
            find_user(&read("/etc/passwd"), &options.agent_user).map_or(0, |user| user.gid),
        )),
    )
    .map_err(|error| error.to_string())?;
    std::fs::set_permissions(&options.socket, std::fs::Permissions::from_mode(0o660))
        .map_err(|error| error.to_string())?;
    // Before anyone is answered. Should the rules not go in, the helper
    // still listens — and starts nothing as anyone until they do.
    let _ = options.network.apply().await;
    tracing::info!(
        socket = %options.socket.display(),
        network = options.network.word(),
        "the helper is listening"
    );

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|error| error.to_string())?;
    // The rules are the kernel's, and something else on the machine can
    // take them away: looked at now and then, and put back.
    let mut look = tokio::time::interval(crate::network::LOOK_AGAIN);
    look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(error) => {
                    tracing::warn!(%error, "a connection could not be accepted");
                    continue;
                }
            },
            _ = look.tick() => {
                let network = Arc::clone(&options.network);
                tokio::spawn(async move { network.keep().await });
                continue;
            }
            _ = terminate.recv() => return Ok(()),
        };
        let caller = stream.peer_cred().map(|cred| cred.uid()).ok();
        if !may_ask(caller, agent_uid) {
            tracing::warn!(
                ?caller,
                "a connection from someone who is not the agent was dropped"
            );
            continue;
        }
        let options = options.clone();
        tokio::spawn(async move {
            if let Err(error) = handle(&options, stream).await {
                tracing::debug!(%error, "a request ended early");
            }
        });
    }
}

// ───────────────────────── the agent's side ─────────────────────────

/// What the Linux users of extension modules are named. No account's
/// sessions run as a user so named.
pub const MODULE_USER_PREFIX: &str = "pt-x-";

/// How the agent reaches what a session runs as.
#[derive(Clone, Debug)]
pub enum Runner {
    /// Everything runs as the agent's own user (`isolation = "none"`),
    /// with `home` as the sessions' home if one is given.
    Direct {
        runtime_dir: PathBuf,
        home: Option<PathBuf>,
    },
    /// Through the helper, as the Linux user of each account.
    Helper { socket: PathBuf },
}

async fn ask(socket: &Path, request: &Request) -> Result<(Reply, BufReader<UnixStream>), String> {
    let stream = UnixStream::connect(socket).await.map_err(|error| {
        format!(
            "the helper at {} cannot be reached: {error}",
            socket.display()
        )
    })?;
    let mut stream = BufReader::new(stream);
    let mut line = serde_json::to_vec(request).expect("a request is always serialisable");
    line.push(b'\n');
    let io = |error: std::io::Error| format!("the helper: {error}");
    stream.get_mut().write_all(&line).await.map_err(io)?;
    let mut answer = Vec::new();
    (&mut stream)
        .take(MAX_REQUEST as u64)
        .read_until(b'\n', &mut answer)
        .await
        .map_err(io)?;
    let reply: Reply =
        serde_json::from_slice(&answer).map_err(|_| "the helper did not answer".to_owned())?;
    if reply.ok {
        Ok((reply, stream))
    } else {
        Err(reply.error)
    }
}

impl Runner {
    /// Whether what sessions reach on the network is limited, and kept
    /// so, by whoever starts them.
    ///
    /// # Errors
    /// Why it is not: nothing limits it here, the rules are not in place,
    /// or the helper is an older copy of the program that knows nothing
    /// of them.
    pub async fn limits_network(&self) -> Result<(), String> {
        let found = match self {
            Runner::Direct { .. } => "open".to_owned(),
            Runner::Helper { socket } => ask(socket, &Request::Hello).await?.0.network,
        };
        match found.as_str() {
            "limited" => Ok(()),
            "" => Err("this machine's file limits what sessions reach on the network, and its helper is an older one that does not: run the installer again to update it".to_owned()),
            other => Err(format!(
                "this machine's file limits what sessions reach on the network, and the helper says that is `{other}`: restart it, and look at what it logged"
            )),
        }
    }

    /// Whether limits on a session can be enforced through this runner.
    pub async fn can_limit(&self) -> bool {
        match self {
            Runner::Direct { .. } => false,
            Runner::Helper { socket } => ask(socket, &Request::Hello)
                .await
                .is_ok_and(|(reply, _)| reply.systemd),
        }
    }

    /// The user an account's sessions run as, made if need be. Never one
    /// of the names kept for extension modules, whatever the server asks:
    /// a person's session must not run as a module's user, nor a module as
    /// a person's.
    pub async fn ensure_user(&self, name: &str) -> Result<UserInfo, String> {
        if name.starts_with(MODULE_USER_PREFIX) {
            return Err(format!(
                "`{name}` is a name kept for extension modules: no session runs as it"
            ));
        }
        self.ensure(name).await
    }

    /// The user an extension module runs as, made if need be.
    pub async fn ensure_module_user(&self, module: &str) -> Result<UserInfo, String> {
        self.ensure(&format!("{MODULE_USER_PREFIX}{module}")).await
    }

    async fn ensure(&self, name: &str) -> Result<UserInfo, String> {
        match self {
            Runner::Direct { home, runtime_dir } => {
                let mut me = exec::myself();
                if let Some(home) = home {
                    me.home.clone_from(home);
                }
                for dir in [&me.home, runtime_dir] {
                    std::fs::create_dir_all(dir)
                        .map_err(|error| format!("{}: {error}", dir.display()))?;
                }
                std::fs::set_permissions(runtime_dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
                Ok(me)
            }
            Runner::Helper { socket } => {
                let request = Request::EnsureUser {
                    user: name.to_owned(),
                };
                let (reply, _) = ask(socket, &request).await?;
                reply
                    .user
                    .ok_or_else(|| "the helper named no user".to_owned())
            }
        }
    }

    /// Where what a user's running sessions need is kept.
    #[must_use]
    pub fn runtime_dir(&self, configured: &Path, user: &UserInfo) -> PathBuf {
        match self {
            Runner::Direct { runtime_dir, .. } => runtime_dir.clone(),
            Runner::Helper { .. } => configured.join(&user.name),
        }
    }

    pub async fn lock_user(&self, name: &str) -> Result<(), String> {
        if name.starts_with(MODULE_USER_PREFIX) {
            return Err(format!("`{name}` is no account's user"));
        }
        match self {
            Runner::Direct { .. } => Ok(()),
            Runner::Helper { socket } => {
                let request = Request::LockUser {
                    user: name.to_owned(),
                };
                ask(socket, &request).await.map(|_| ())
            }
        }
    }

    /// A program of this process's own user, with the sessions' home.
    fn at_home(user: &UserInfo, mut cmd: Cmd) -> Cmd {
        let home = user.home.to_string_lossy().into_owned();
        cmd.env.entry("HOME".to_owned()).or_insert(home);
        cmd
    }

    pub async fn run(&self, user: &UserInfo, cmd: Cmd) -> Result<Output, String> {
        match self {
            Runner::Direct { .. } => {
                let cmd = Self::at_home(user, cmd);
                let program = cmd.argv.first().cloned().unwrap_or_default();
                exec::run(As::Me, &cmd)
                    .await
                    .map_err(|error| format!("{program}: {error}"))
            }
            Runner::Helper { socket } => {
                let request = Request::Run {
                    user: user.name.clone(),
                    cmd,
                };
                let (reply, _) = ask(socket, &request).await?;
                reply
                    .output
                    .ok_or_else(|| "the helper sent no result".to_owned())
            }
        }
    }

    pub async fn stop_unit(&self, unit: &str) {
        if let Runner::Helper { socket } = self {
            let request = Request::StopUnit {
                unit: unit.to_owned(),
            };
            let _ = ask(socket, &request).await;
        }
    }

    /// A program on a terminal of its own, as the user.
    pub async fn pty(
        &self,
        user: &UserInfo,
        cmd: Cmd,
        cols: u16,
        rows: u16,
    ) -> Result<Terminal, String> {
        match self {
            Runner::Direct { .. } => {
                let cmd = Self::at_home(user, cmd);
                let program = cmd.argv.first().cloned().unwrap_or_default();
                pty::spawn(As::Me, &cmd, cols, rows).map_err(|error| format!("{program}: {error}"))
            }
            Runner::Helper { socket } => {
                let request = Request::Pty {
                    user: user.name.clone(),
                    cmd,
                    cols,
                    rows,
                };
                let (_, stream) = ask(socket, &request).await?;
                Ok(remote_terminal(stream))
            }
        }
    }
}

/// A terminal that lives in the helper, reached through its connection.
fn remote_terminal(stream: BufReader<UnixStream>) -> Terminal {
    let (input, mut typed) = mpsc::channel::<TermIn>(64);
    let (printed, output) = mpsc::channel::<Vec<u8>>(8);
    tokio::spawn(async move {
        // What arrived with the answer is terminal output already.
        let early = stream.buffer().to_vec();
        let (mut from_helper, mut to_helper) = stream.into_inner().into_split();
        if !early.is_empty() && printed.send(early).await.is_err() {
            return;
        }
        let mut buffer = vec![0u8; 16 * 1024];
        let mut pending: Option<Vec<u8>> = None;
        loop {
            tokio::select! {
                read = from_helper.read(&mut buffer), if pending.is_none() => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => pending = Some(buffer[..n].to_vec()),
                },
                permit = printed.reserve(), if pending.is_some() => match permit {
                    Ok(permit) => permit.send(pending.take().expect("checked")),
                    Err(_) => break,
                },
                message = typed.recv() => match message {
                    Some(message) => {
                        if write_frame(&mut to_helper, &message).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
        let _ = to_helper.shutdown().await;
    });
    Terminal { input, output }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_carry_what_is_typed_and_the_size() {
        let (mut near, mut far) = tokio::io::duplex(1 << 20);
        let big = vec![7u8; MAX_FRAME * 2 + 5];
        write_frame(&mut near, &TermIn::Data(b"ls\n".to_vec()))
            .await
            .unwrap();
        write_frame(
            &mut near,
            &TermIn::Resize {
                cols: 132,
                rows: 43,
            },
        )
        .await
        .unwrap();
        write_frame(&mut near, &TermIn::Data(big.clone()))
            .await
            .unwrap();
        drop(near);
        assert_eq!(
            read_frame(&mut far).await,
            Some(TermIn::Data(b"ls\n".to_vec()))
        );
        assert_eq!(
            read_frame(&mut far).await,
            Some(TermIn::Resize {
                cols: 132,
                rows: 43
            })
        );
        // Something long arrives in pieces, all of it.
        let mut whole = Vec::new();
        while let Some(TermIn::Data(piece)) = read_frame(&mut far).await {
            assert!(piece.len() <= MAX_FRAME);
            whole.extend(piece);
        }
        assert_eq!(whole, big);
    }

    #[tokio::test]
    async fn a_frame_that_claims_too_much_is_not_read() {
        let (mut near, mut far) = tokio::io::duplex(64);
        near.write_u8(FRAME_DATA).await.unwrap();
        near.write_u32(u32::MAX).await.unwrap();
        assert_eq!(read_frame(&mut far).await, None);
        // Nor a kind of frame there is not.
        near.write_u8(9).await.unwrap();
        near.write_u32(0).await.unwrap();
        assert_eq!(read_frame(&mut far).await, None);
    }

    #[test]
    fn only_users_the_helper_made_are_run_as() {
        // Whatever this machine's files say, these are refused by name.
        for name in ["root", "pt-agent", "daemon", "pt-../x", ""] {
            assert!(session_user(name).is_err(), "{name}");
        }
        // A name that fits but is not on the machine.
        assert!(session_user("pt-nobody-of-that-name").is_err());
    }

    #[test]
    fn a_user_of_the_right_name_that_the_helper_did_not_make_is_refused() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
            pt-alice:x:1001:1001::/home/pt-alice:/bin/bash\n\
            pt-bob:x:1002:1002::/home/pt-bob:/bin/bash\n\
            pt-daemon:x:120:120::/var/lib/x:/usr/sbin/nologin\n";
        let groups = "pt-sessions:x:990:pt-alice,pt-daemon\npt-bob:x:1002:\n";
        assert_eq!(
            session_user_in(passwd, groups, "pt-alice").unwrap().uid,
            1001
        );
        // Made by someone else: the name fits, the group does not.
        assert!(
            session_user_in(passwd, groups, "pt-bob")
                .unwrap_err()
                .contains("not a user PilotTree made")
        );
        // In the group, but a system account: never.
        assert!(session_user_in(passwd, groups, "pt-daemon").is_err());
        assert!(session_user_in(passwd, groups, "root").is_err());
        assert!(
            session_user_in(passwd, groups, "pt-carol")
                .unwrap_err()
                .contains("no user")
        );
    }

    #[test]
    fn only_the_agents_user_and_root_are_answered() {
        assert!(may_ask(Some(998), 998));
        assert!(may_ask(Some(0), 998));
        // A session's user, anyone else, or someone the kernel did not name.
        assert!(!may_ask(Some(1001), 998));
        assert!(!may_ask(Some(999), 998));
        assert!(!may_ask(None, 998));
    }

    #[test]
    fn a_command_is_checked_before_it_is_run() {
        assert!(check_cmd(&Cmd::new(["true"])).is_ok());
        assert!(check_cmd(&Cmd::default()).is_err());
        assert!(check_cmd(&Cmd::new(["true"]).env("A=B", "x")).is_err());
        let mut cmd = Cmd::new(["true"]);
        cmd.unit = Some(exec::Unit {
            name: "sshd".to_owned(),
            ..exec::Unit::default()
        });
        assert!(check_cmd(&cmd).is_err());
        cmd.unit = Some(exec::Unit {
            name: "pt-session-0123456789abcdef0123456789abcdef".to_owned(),
            memory_max: "4G --property=User=root".to_owned(),
            ..exec::Unit::default()
        });
        assert!(check_cmd(&cmd).is_err());
        cmd.unit.as_mut().unwrap().memory_max = "4G".to_owned();
        assert!(check_cmd(&cmd).is_ok());
    }

    #[tokio::test]
    async fn only_a_helper_that_says_so_limits_what_sessions_reach() {
        // Without a helper every session is the agent's own user: nothing
        // is limited, and nothing claims to be.
        let direct = Runner::Direct {
            runtime_dir: std::env::temp_dir(),
            home: None,
        };
        let why = direct.limits_network().await.unwrap_err();
        assert!(why.contains("`open`"), "{why}");
        // A helper that cannot be reached says nothing at all.
        let absent = Runner::Helper {
            socket: std::env::temp_dir().join("pt-no-such-helper.sock"),
        };
        assert!(absent.limits_network().await.is_err());
    }

    #[tokio::test]
    async fn the_helper_refuses_to_be_anything_but_root() {
        if rustix::process::getuid().is_root() {
            return;
        }
        let options = Options {
            socket: std::env::temp_dir().join("pt-helper-test.sock"),
            agent_user: "root".to_owned(),
            runtime_dir: std::env::temp_dir(),
            network: Arc::new(Keeper::new(Path::new("/nonexistent/agent.toml"))),
        };
        assert!(serve(options).await.unwrap_err().contains("must be root"));
    }
}
