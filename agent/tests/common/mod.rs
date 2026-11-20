//! A machine that hosts sessions, as the agent really runs them, and the
//! server's end of its agent — for the tests of sessions and of turns.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::time::Duration;

use data_encoding::BASE64;
use pilottree_agent::config::{Config, Paths};
use pilottree_agent::identity::Identity;
use pilottree_agent::sessions::{self, Command, Handle, hook_token, tmux_name};
use pilottree_proto::enrollment::EnrollmentCode;
use pilottree_proto::message::Up;
use pilottree_proto::session::{Desired, SessionSpec, SessionStatus, Size};
use pilottree_proto::turn::{Delivered, Reverted, TurnRecord};
use uuid::Uuid;

pub const SECRET: &str = "sk_test_51Hh-not-a-real-key-9zQ";
pub const WAIT: Duration = Duration::from_secs(40);

pub fn sh(dir: &Path, script: &str) -> String {
    let out = Process::new("sh")
        .args(["-c", script])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{script}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A machine that hosts sessions, and the server's end of its agent.
pub struct Machine {
    pub dir: PathBuf,
    pub config: Config,
    pub paths: Paths,
    pub identity: Identity,
    pub handle: Option<Handle>,
    /// The last word on every session.
    pub statuses: Vec<SessionStatus>,
    /// What each terminal has shown.
    pub screens: HashMap<Uuid, String>,
    pub closed: HashMap<Uuid, String>,
    pub purged: HashMap<Uuid, String>,
    pub revealed: HashMap<Uuid, (Option<String>, String)>,
    /// Calls of PilotTree's tools: the call, the session, what was asked.
    pub calls: Vec<(Uuid, Uuid, String, serde_json::Value)>,
    pub cancelled: Vec<Uuid>,
    /// The turns that ended, as they were recorded.
    pub turns: Vec<TurnRecord>,
    pub reverted: Vec<Reverted>,
    pub delivered: Vec<Delivered>,
    /// What each tunnel has carried from the machine, how much of what
    /// was sent into it has been written, and why it closed.
    pub tunnelled: HashMap<Uuid, Vec<u8>>,
    pub tunnel_acked: HashMap<Uuid, u64>,
    pub tunnel_closed: HashMap<Uuid, String>,
}

impl Machine {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pt-sessions-{}", Uuid::new_v4().simple()));
        let state = dir.join("state");
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        // A secret kept the way a team would keep it: a file encrypted to
        // this machine's age key.
        sh(&dir, "age-keygen -o age.key 2>/dev/null");
        let recipient = sh(&dir, "age-keygen -y age.key");
        std::fs::write(
            dir.join("plain.yaml"),
            format!("STRIPE_KEY: {SECRET}\nOTHER: another-value-entirely\n"),
        )
        .unwrap();
        sh(
            &dir,
            &format!(
                "sops encrypt --age {} plain.yaml > secrets/dev.enc.yaml && rm plain.yaml",
                recipient.trim()
            ),
        );
        let database = std::env::var("PILOTTREE_TEST_DATABASE_URL").unwrap_or_default();
        std::fs::write(dir.join("postgres.url"), &database).unwrap();
        let postgres = if database.is_empty() {
            String::new()
        } else {
            dir.join("postgres.url").display().to_string()
        };
        let text = format!(
            r#"
observe = false
[modules]
sessions = true
[sessions]
isolation = "none"
home = "{dir}/home"
runtime_dir = "{dir}/run"
hook_socket = "{dir}/hook.sock"
runtimes = ["fake", "shell", "codex"]
ports = "43000-43029"
ports_each = 10
postgres_url_file = "{postgres}"
[secrets.sops]
dir = "{dir}/secrets"
age_key_file = "{dir}/age.key"
"#,
            dir = dir.display()
        );
        let config = Config::parse(&text).unwrap();
        let code = EnrollmentCode {
            server_key: [3; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        };
        let identity = Identity::new("http://127.0.0.1:9", &code.to_string()).unwrap();
        let paths = Paths {
            config: dir.join("agent.toml"),
            state,
        };
        let mut machine = Self {
            dir,
            config,
            paths,
            identity,
            handle: None,
            statuses: Vec::new(),
            screens: HashMap::new(),
            closed: HashMap::new(),
            purged: HashMap::new(),
            revealed: HashMap::new(),
            calls: Vec::new(),
            cancelled: Vec::new(),
            turns: Vec::new(),
            reverted: Vec::new(),
            delivered: Vec::new(),
            tunnelled: HashMap::new(),
            tunnel_acked: HashMap::new(),
            tunnel_closed: HashMap::new(),
        };
        machine.boot();
        machine
    }

    /// The agent starts: as after an installation, or after a restart.
    pub fn boot(&mut self) {
        let exe = Path::new(env!("CARGO_BIN_EXE_pt-agent"));
        self.handle = sessions::start(&self.config, &self.paths, &self.identity, exe);
        assert!(self.handle.is_some());
    }

    /// The agent stops. Its sessions do not.
    pub fn halt(&mut self) {
        self.handle = None;
        self.statuses.clear();
    }

    pub async fn tell(&self, command: Command) {
        self.handle
            .as_ref()
            .unwrap()
            .commands
            .send(command)
            .await
            .unwrap();
    }

    pub async fn connect(&self) {
        self.tell(Command::Connected).await;
    }

    pub fn spec(&self, name: &str) -> SessionSpec {
        SessionSpec {
            id: Uuid::new_v4(),
            user: format!("pt-{name}"),
            name: format!("{name}'s session"),
            runtime: "fake".to_owned(),
            conversation: Uuid::new_v4().to_string(),
            desired: Desired::Running,
            attempt: 1,
            ..SessionSpec::default()
        }
    }

    pub fn take(&mut self, message: Up) {
        match message {
            Up::SessionReport { sessions } => self.statuses = sessions,
            Up::TermOutput { term, data } => {
                let bytes = BASE64.decode(data.as_bytes()).unwrap();
                self.screens
                    .entry(term)
                    .or_default()
                    .push_str(&String::from_utf8_lossy(&bytes));
            }
            Up::TermClosed { term, reason } => {
                self.closed.insert(term, reason);
            }
            Up::SessionPurged { id, error } => {
                self.purged.insert(id, error);
            }
            Up::SecretRevealed {
                request,
                value,
                error,
            } => {
                self.revealed.insert(request, (value, error));
            }
            Up::ToolCall {
                call,
                session,
                method,
                params,
            } => self.calls.push((call, session, method, params)),
            Up::ToolCancel { call } => self.cancelled.push(call),
            Up::Turn { record } => self.turns.push(*record),
            Up::TurnReverted { reverted } => self.reverted.push(reverted),
            Up::Delivered { delivered } => self.delivered.push(*delivered),
            Up::TunnelData { tunnel, data } => {
                let bytes = BASE64.decode(data.as_bytes()).unwrap();
                self.tunnelled.entry(tunnel).or_default().extend(bytes);
            }
            Up::TunnelAck { tunnel, bytes } => {
                self.tunnel_acked.insert(tunnel, bytes);
            }
            Up::TunnelClosed { tunnel, reason } => {
                self.tunnel_closed.insert(tunnel, reason);
            }
            other => panic!("unexpected from the sessions: {other:?}"),
        }
    }

    /// Listens until something is so, or gives up and says what it had.
    pub async fn until(&mut self, what: &str, so: impl Fn(&Machine) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !so(self) {
            let outbound = &mut self.handle.as_mut().unwrap().outbound;
            match tokio::time::timeout_at(deadline, outbound.recv()).await {
                Ok(Some(message)) => self.take(message),
                Ok(None) => panic!("the sessions stopped before {what}"),
                Err(_) => panic!(
                    "never: {what}\nstatuses: {:#?}\nscreens: {:#?}\nclosed: {:?}\nturns: {:#?}\nreverted: {:?}\ndelivered: {:#?}",
                    self.statuses,
                    self.screens,
                    self.closed,
                    self.turns,
                    self.reverted,
                    self.delivered
                ),
            }
        }
    }

    pub fn state(&self, id: Uuid) -> Option<&SessionStatus> {
        self.statuses.iter().find(|status| status.id == id)
    }

    pub async fn in_state(&mut self, id: Uuid, state: &str) -> SessionStatus {
        self.until(&format!("{id} is {state}"), |machine| {
            machine
                .state(id)
                .is_some_and(|status| status.state == state)
        })
        .await;
        self.state(id).unwrap().clone()
    }

    pub async fn open(&mut self, session: Uuid, write: bool) -> Uuid {
        let term = Uuid::new_v4();
        let size = Size {
            cols: 120,
            rows: 30,
        };
        self.tell(Command::TermOpen {
            term,
            session,
            size,
            write,
        })
        .await;
        term
    }

    pub async fn type_in(&self, term: Uuid, text: &str) {
        self.tell(Command::TermInput {
            term,
            data: text.as_bytes().to_vec(),
        })
        .await;
    }

    pub async fn shows(&mut self, term: Uuid, needle: &str) {
        self.until(&format!("the terminal shows {needle:?}"), |machine| {
            machine
                .screens
                .get(&term)
                .is_some_and(|screen| screen.contains(needle))
        })
        .await;
    }

    pub fn screen(&self, term: Uuid) -> &str {
        self.screens.get(&term).map_or("", String::as_str)
    }

    pub fn tmux_alive(&self, id: Uuid) -> bool {
        Process::new("tmux")
            .args(["-L", &tmux_name(id), "has-session"])
            .output()
            .is_ok_and(|out| out.status.success())
    }

    pub fn kill_tmux(&self, id: Uuid) {
        let _ = Process::new("tmux")
            .args(["-L", &tmux_name(id), "kill-server"])
            .output();
    }

    /// A repository to clone, with one commit on `main`: what a session
    /// is told of where its code comes from.
    pub fn origin(&self) -> pilottree_proto::session::Repository {
        sh(
            &self.dir,
            "git init -q --bare -b main origin.git && git clone -q origin.git seed 2>/dev/null && cd seed \
             && echo hello > README.md && git add README.md \
             && git -c user.name=t -c user.email=t@example.invalid commit -q -m first && git push -q origin HEAD:main",
        );
        pilottree_proto::session::Repository {
            node: Uuid::new_v4(),
            url: format!("file://{}", self.dir.join("origin.git").display()),
            ..Default::default()
        }
    }

    /// Something run in the place the code comes from.
    pub fn at_origin(&self, script: &str) -> String {
        sh(&self.dir.join("origin.git"), script)
    }

    /// A session with the stand-in runtime on a branch of the repository,
    /// started, with a terminal that has shown the runtime is there.
    pub async fn session_on(
        &mut self,
        name: &str,
        repository: &pilottree_proto::session::Repository,
    ) -> (SessionSpec, Uuid) {
        let mut spec = self.spec(name);
        spec.repository = Some(repository.clone());
        spec.branch = format!("pt/{name}/{}", &spec.id.simple().to_string()[..8]);
        spec.author = Some(pilottree_proto::turn::Author {
            name: format!("{name} Example"),
            email: format!("{name}@example.invalid"),
        });
        self.tell(Command::Sessions(vec![spec.clone()])).await;
        self.in_state(spec.id, "idle").await;
        let term = self.open(spec.id, true).await;
        self.shows(term, "stand-in runtime").await;
        (spec, term)
    }

    /// The `n`th turn that ended, counted from one.
    pub async fn turn(&mut self, n: usize) -> TurnRecord {
        self.until(&format!("turn {n} has ended"), |machine| {
            machine.turns.len() >= n
        })
        .await;
        self.turns[n - 1].clone()
    }

    /// Says something on the agent's socket as a session's runtime would.
    pub fn say(&self, session: Uuid, state: &str) {
        use std::io::Write;
        let mut stream =
            std::os::unix::net::UnixStream::connect(self.dir.join("hook.sock")).unwrap();
        let token = hook_token(&machine_key(self), session);
        let line = serde_json::json!({ "session": session, "token": token, "state": state });
        writeln!(stream, "{line}").unwrap();
    }

    pub fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    pub fn workdir(&self, id: Uuid) -> PathBuf {
        self.home()
            .join("pilottree/sessions")
            .join(id.simple().to_string())
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Ok(book) = std::fs::read_to_string(self.paths.state.join("sessions.json"))
            && let Ok(book) = serde_json::from_str::<serde_json::Value>(&book)
            && let Some(sessions) = book["sessions"].as_object()
        {
            for id in sessions.keys().filter_map(|id| id.parse::<Uuid>().ok()) {
                self.kill_tmux(id);
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The key a machine derives its sessions' tokens from, as the agent does.
pub fn machine_key(machine: &Machine) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"pilottree agent local secrets 1\n");
    hasher.update(machine.identity.keys().unwrap().private);
    hasher.finalize().into()
}

/// One line said to the agent's socket by something on the machine, and
/// the line that comes back (empty when the agent hangs up without one).
pub async fn ask_socket(machine: &Machine, said: &serde_json::Value) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let socket = machine.dir.join("hook.sock");
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    stream
        .write_all(format!("{said}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    let mut reader = tokio::io::BufReader::new(stream);
    let _ = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await;
    line
}
