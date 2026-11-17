//! Sessions as the agent really runs them: real `tmux`, the real launcher,
//! a real terminal, a real PostgreSQL and real SOPS files — with the
//! stand-in runtime in place of an AI, and every session as this process's
//! own user (`isolation = "none"`). What keeps accounts apart, the helper,
//! needs root and is walked through by `make e2e`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::time::Duration;

use data_encoding::BASE64;
use pilottree_agent::config::{Config, Paths};
use pilottree_agent::halt::Halt;
use pilottree_agent::identity::Identity;
use pilottree_agent::sessions::{self, Command, Handle, hook_token, tmux_name};
use pilottree_proto::enrollment::EnrollmentCode;
use pilottree_proto::message::{ToolError, Up};
use pilottree_proto::operation::{Gate, SessionPolicy};
use pilottree_proto::session::{
    Desired, Repository, SecretRef, SessionSpec, SessionStatus, Setup, Size,
};
use uuid::Uuid;

const SECRET: &str = "sk_test_51Hh-not-a-real-key-9zQ";
const WAIT: Duration = Duration::from_secs(40);

fn sh(dir: &Path, script: &str) -> String {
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
struct Machine {
    dir: PathBuf,
    config: Config,
    paths: Paths,
    identity: Identity,
    handle: Option<Handle>,
    /// The last word on every session.
    statuses: Vec<SessionStatus>,
    /// What each terminal has shown.
    screens: HashMap<Uuid, String>,
    closed: HashMap<Uuid, String>,
    purged: HashMap<Uuid, String>,
    revealed: HashMap<Uuid, (Option<String>, String)>,
    /// Calls of PilotTree's tools: the call, the session, what was asked.
    calls: Vec<(Uuid, Uuid, String, serde_json::Value)>,
    cancelled: Vec<Uuid>,
}

impl Machine {
    fn new() -> Self {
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
runtimes = ["fake", "shell"]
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
        };
        machine.boot();
        machine
    }

    /// The agent starts: as after an installation, or after a restart.
    fn boot(&mut self) {
        let exe = Path::new(env!("CARGO_BIN_EXE_pt-agent"));
        self.handle = sessions::start(&self.config, &self.paths, &self.identity, exe);
        assert!(self.handle.is_some());
    }

    /// The agent stops. Its sessions do not.
    fn halt(&mut self) {
        self.handle = None;
        self.statuses.clear();
    }

    async fn tell(&self, command: Command) {
        self.handle
            .as_ref()
            .unwrap()
            .commands
            .send(command)
            .await
            .unwrap();
    }

    async fn connect(&self) {
        self.tell(Command::Connected).await;
    }

    fn spec(&self, name: &str) -> SessionSpec {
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

    fn take(&mut self, message: Up) {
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
            other => panic!("unexpected from the sessions: {other:?}"),
        }
    }

    /// Listens until something is so, or gives up and says what it had.
    async fn until(&mut self, what: &str, so: impl Fn(&Machine) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !so(self) {
            let outbound = &mut self.handle.as_mut().unwrap().outbound;
            match tokio::time::timeout_at(deadline, outbound.recv()).await {
                Ok(Some(message)) => self.take(message),
                Ok(None) => panic!("the sessions stopped before {what}"),
                Err(_) => panic!(
                    "never: {what}\nstatuses: {:#?}\nscreens: {:#?}\nclosed: {:?}",
                    self.statuses, self.screens, self.closed
                ),
            }
        }
    }

    fn state(&self, id: Uuid) -> Option<&SessionStatus> {
        self.statuses.iter().find(|status| status.id == id)
    }

    async fn in_state(&mut self, id: Uuid, state: &str) -> SessionStatus {
        self.until(&format!("{id} is {state}"), |machine| {
            machine
                .state(id)
                .is_some_and(|status| status.state == state)
        })
        .await;
        self.state(id).unwrap().clone()
    }

    async fn open(&mut self, session: Uuid, write: bool) -> Uuid {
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

    async fn type_in(&self, term: Uuid, text: &str) {
        self.tell(Command::TermInput {
            term,
            data: text.as_bytes().to_vec(),
        })
        .await;
    }

    async fn shows(&mut self, term: Uuid, needle: &str) {
        self.until(&format!("the terminal shows {needle:?}"), |machine| {
            machine
                .screens
                .get(&term)
                .is_some_and(|screen| screen.contains(needle))
        })
        .await;
    }

    fn screen(&self, term: Uuid) -> &str {
        self.screens.get(&term).map_or("", String::as_str)
    }

    fn tmux_alive(&self, id: Uuid) -> bool {
        Process::new("tmux")
            .args(["-L", &tmux_name(id), "has-session"])
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn kill_tmux(&self, id: Uuid) {
        let _ = Process::new("tmux")
            .args(["-L", &tmux_name(id), "kill-server"])
            .output();
    }

    fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    fn workdir(&self, id: Uuid) -> PathBuf {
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

#[tokio::test]
async fn a_session_runs_takes_what_is_typed_and_keeps_its_secrets_off_the_screen() {
    let mut machine = Machine::new();
    machine.connect().await;
    let mut spec = machine.spec("alice");
    spec.secrets = vec![
        SecretRef {
            name: "STRIPE_KEY".to_owned(),
            backend: "sops".to_owned(),
            locator: "dev.enc.yaml#STRIPE_KEY".to_owned(),
        },
        SecretRef {
            name: "MISSING".to_owned(),
            backend: "sops".to_owned(),
            locator: "dev.enc.yaml#NOT_THERE".to_owned(),
        },
    ];
    spec.setup = Setup {
        env: [("APP_ENV".to_owned(), "development".to_owned())].into(),
        database: !machine.config.sessions.postgres_url_file.is_empty(),
        ..Setup::default()
    };
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;

    // The runtime says it is waiting for the person.
    let status = machine.in_state(id, "idle").await;
    assert_eq!((status.port_base, status.port_count), (43000, 10));
    // What could not be read is said, by name, and did not stop the session.
    assert!(status.detail.contains("MISSING"), "{}", status.detail);
    assert!(!status.detail.contains(SECRET));

    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;
    machine.type_in(term, "env APP_ENV\n").await;
    machine.shows(term, "APP_ENV=development").await;
    machine.type_in(term, "env PORT\n").await;
    machine.shows(term, "PORT=43000").await;

    // The runtime has the secret; the screen does not show it.
    machine.type_in(term, "env STRIPE_KEY\n").await;
    machine.shows(term, "STRIPE_KEY=********").await;
    if machine.config.sessions.postgres_url_file.is_empty() {
        eprintln!("no PostgreSQL for the tests: the session's database was not tried");
    } else {
        machine.type_in(term, "env DATABASE_URL\n").await;
        machine.shows(term, "DATABASE_URL=postgres://pt_s_").await;
        machine.shows(term, ":********@").await;
    }
    assert!(
        !machine.screen(term).contains(SECRET),
        "{}",
        machine.screen(term)
    );
    // The session's environment is its own user's to read and nobody else's.
    {
        use std::os::unix::fs::PermissionsExt;
        let launch = machine
            .dir
            .join("run")
            .join(id.simple().to_string())
            .join("launch.json");
        let mode = std::fs::metadata(&launch).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        assert!(std::fs::read_to_string(&launch).unwrap().contains(SECRET));
    }
    // Nor is it anywhere the agent keeps things on disk.
    let kept = std::fs::read_to_string(machine.paths.state.join("sessions.json")).unwrap();
    assert!(!kept.contains(SECRET));
    assert!(kept.contains("dev.enc.yaml#STRIPE_KEY"));

    // What the runtime says it is doing is what the server is told.
    machine.type_in(term, "ask\n").await;
    machine.in_state(id, "waiting_approval").await;
    machine.type_in(term, "yes\n").await;
    machine.in_state(id, "idle").await;
    machine.shows(term, "you answered: yes").await;

    // Closing the terminal ends the terminal, not the session.
    machine.tell(Command::TermClose { term }).await;
    machine
        .until("the terminal closed", |m| m.closed.contains_key(&term))
        .await;
    assert!(machine.tmux_alive(id));
}

#[tokio::test]
async fn sessions_come_back_after_a_restart_with_their_conversation_and_without_the_server() {
    let mut machine = Machine::new();
    machine.connect().await;
    let spec = machine.spec("bob");
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;
    machine.type_in(term, "remember the blue door\n").await;
    machine
        .shows(term, "you said: remember the blue door")
        .await;

    // The machine restarts: the agent is gone and so is every tmux.
    machine.halt();
    machine.kill_tmux(id);
    assert!(!machine.tmux_alive(id));

    // The agent starts and the server cannot be reached: nothing is sent
    // to it, and nothing comes from it. The session is back all the same.
    machine.boot();
    let deadline = std::time::Instant::now() + WAIT;
    while !machine.tmux_alive(id) {
        assert!(
            std::time::Instant::now() < deadline,
            "the session did not come back"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Then the server is there again, and is told.
    machine.connect().await;
    let status = machine.in_state(id, "idle").await;
    assert_eq!(status.port_base, 43000);
    let term = machine.open(id, true).await;
    machine.shows(term, "resumed with 2 earlier lines").await;
    machine.shows(term, "you: remember the blue door").await;
}

#[tokio::test]
async fn two_sessions_share_no_port_no_directory_and_no_database() {
    let mut machine = Machine::new();
    machine.connect().await;
    let with_database = !machine.config.sessions.postgres_url_file.is_empty();
    let mut specs = vec![
        machine.spec("carol"),
        machine.spec("dave"),
        machine.spec("erin"),
    ];
    for spec in &mut specs {
        spec.setup.database = with_database;
    }
    let ids: Vec<Uuid> = specs.iter().map(|spec| spec.id).collect();
    machine.tell(Command::Sessions(specs.clone())).await;
    let mut ports = Vec::new();
    for id in &ids {
        ports.push(machine.in_state(*id, "idle").await.port_base);
    }
    ports.sort_unstable();
    assert_eq!(ports, [43000, 43010, 43020]);
    for id in &ids {
        assert!(machine.workdir(*id).is_dir());
    }

    // A fourth: every port this machine keeps for sessions is taken, and
    // it is told so rather than given someone else's.
    let extra = machine.spec("frank");
    let extra_id = extra.id;
    let mut all = specs.clone();
    all.push(extra);
    machine.tell(Command::Sessions(all)).await;
    let status = machine.in_state(extra_id, "failed").await;
    assert!(status.detail.contains("port"), "{}", status.detail);
    assert_eq!(status.port_base, 0);

    if with_database {
        let mut urls = Vec::new();
        for id in &ids {
            let term = machine.open(*id, true).await;
            machine.shows(term, "stand-in runtime").await;
            machine.type_in(term, "env PGDATABASE\n").await;
            let whole = |screen: &str| {
                screen
                    .find("PGDATABASE=pt_s_")
                    .and_then(|at| screen.get(at..at + 16 + 32))
                    .map(str::to_owned)
            };
            machine
                .until("the database's name is shown", |m| {
                    whole(m.screen(term)).is_some()
                })
                .await;
            urls.push(whole(machine.screen(term)).unwrap());
        }
        urls.sort();
        urls.dedup();
        assert_eq!(urls.len(), 3, "{urls:?}");
    }
    // What the test made in the shared PostgreSQL is taken away again.
    for spec in specs {
        let id = spec.id;
        machine.tell(Command::Purge(Box::new(spec))).await;
        machine
            .until("purged", |m| m.purged.contains_key(&id))
            .await;
        assert_eq!(machine.purged[&id], "");
    }
}

#[tokio::test]
async fn a_session_no_longer_listed_is_stopped_and_only_a_purge_removes_its_files() {
    let mut machine = Machine::new();
    machine.connect().await;
    let spec = machine.spec("gina");
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.in_state(id, "idle").await;
    std::fs::write(machine.workdir(id).join("notes.txt"), "work in progress").unwrap();

    // Asked to stop: stopped, and still spoken of.
    let mut stopped = spec.clone();
    stopped.desired = Desired::Stopped;
    machine.tell(Command::Sessions(vec![stopped])).await;
    machine.in_state(id, "stopped").await;
    assert!(!machine.tmux_alive(id));
    assert!(machine.workdir(id).join("notes.txt").exists());

    // Started again, then dropped from the list altogether — as when a
    // server restored from an old backup no longer knows it.
    let mut again = spec.clone();
    again.attempt = 2;
    machine.tell(Command::Sessions(vec![again])).await;
    machine.in_state(id, "idle").await;
    machine.tell(Command::Sessions(Vec::new())).await;
    machine.until("forgotten", |m| m.state(id).is_none()).await;
    let deadline = std::time::Instant::now() + WAIT;
    while machine.tmux_alive(id) {
        assert!(std::time::Instant::now() < deadline, "still running");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Nothing of the person's work was touched.
    assert_eq!(
        std::fs::read_to_string(machine.workdir(id).join("notes.txt")).unwrap(),
        "work in progress"
    );

    // Only this removes it.
    machine.tell(Command::Purge(Box::new(spec))).await;
    machine
        .until("purged", |m| m.purged.contains_key(&id))
        .await;
    assert_eq!(machine.purged[&id], "");
    assert!(!machine.workdir(id).exists());
}

#[tokio::test]
async fn a_runtime_that_ends_is_not_started_again_until_someone_asks() {
    let mut machine = Machine::new();
    machine.connect().await;
    let spec = machine.spec("hana");
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;
    machine.type_in(term, "exit\n").await;

    // The person ended it: the server is told so, and it stays ended.
    let status = machine.in_state(id, "ended").await;
    assert_eq!(status.attempt, 1);
    machine
        .until("the terminal closed", |m| m.closed.contains_key(&term))
        .await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(!machine.tmux_alive(id), "it was started again unasked");

    // Asked for again, it runs again — the same conversation.
    let mut again = spec;
    again.attempt = 2;
    machine.tell(Command::Sessions(vec![again])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "resumed with").await;
}

#[tokio::test]
async fn someone_watching_sees_everything_and_can_type_nothing() {
    let mut machine = Machine::new();
    machine.connect().await;
    let spec = machine.spec("ivan");
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    machine.in_state(id, "idle").await;
    let owner = machine.open(id, true).await;
    let watcher = machine.open(id, false).await;
    machine.shows(owner, "stand-in runtime").await;
    machine.shows(watcher, "stand-in runtime").await;

    machine.type_in(watcher, "typed by the watcher\n").await;
    machine.type_in(owner, "typed by the owner\n").await;
    machine.shows(owner, "you said: typed by the owner").await;
    // The watcher sees what the owner did ...
    machine.shows(watcher, "you said: typed by the owner").await;
    // ... and nothing the watcher typed reached the session.
    assert!(!machine.screen(owner).contains("watcher"));
    assert!(!machine.screen(watcher).contains("watcher"));
}

#[tokio::test]
async fn a_session_may_only_speak_for_itself() {
    let mut machine = Machine::new();
    machine.connect().await;
    let (one, two) = (machine.spec("judy"), machine.spec("karl"));
    let (one_id, two_id) = (one.id, two.id);
    machine.tell(Command::Sessions(vec![one, two])).await;
    machine.in_state(one_id, "idle").await;
    machine.in_state(two_id, "idle").await;
    // The first session's runtime has said all it has to say for now: it
    // is at its prompt. What comes next about it is not its own doing.
    let own = machine.open(one_id, true).await;
    machine.shows(own, "> ").await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let say = |session: Uuid, token: String, state: &str| {
        use std::io::Write;
        let mut stream =
            std::os::unix::net::UnixStream::connect(machine.dir.join("hook.sock")).unwrap();
        let line = serde_json::json!({ "session": session, "token": token, "state": state });
        writeln!(stream, "{line}").unwrap();
    };
    // The agent's key is not the test's: a token made up, or another
    // session's way of making one, counts for nothing.
    say(one_id, "0".repeat(32), "running");
    say(one_id, hook_token(&[0u8; 32], one_id), "running");
    // A state there is not.
    say(one_id, String::new(), "root");
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Still what the runtime itself last said.
    let term = machine.open(two_id, true).await;
    machine.shows(term, "stand-in runtime").await;
    machine.type_in(term, "ask\n").await;
    machine.in_state(two_id, "waiting_approval").await;
    assert_eq!(machine.state(one_id).unwrap().state, "idle");
}

#[tokio::test]
async fn a_session_works_in_a_worktree_of_its_own_on_a_branch_of_its_own() {
    let mut machine = Machine::new();
    // A repository to clone, with one commit on `main`.
    let origin = machine.dir.join("origin.git");
    sh(
        &machine.dir,
        "git init -q --bare -b main origin.git && git clone -q origin.git seed 2>/dev/null && cd seed \
         && echo hello > README.md && git add README.md \
         && git -c user.name=t -c user.email=t@example.invalid commit -q -m first && git push -q origin HEAD:main",
    );
    machine.connect().await;
    let node = Uuid::new_v4();
    let repository = Repository {
        node,
        url: format!("file://{}", origin.display()),
        base: String::new(),
    };
    let mut one = machine.spec("lena");
    one.repository = Some(repository.clone());
    one.branch = "pt/lena/one".to_owned();
    one.runtime = "shell".to_owned();
    one.setup.command = "echo prepared > .prepared-by-setup".to_owned();
    one.setup.cache = [("CARGO_TARGET_DIR".to_owned(), "cargo-target".to_owned())].into();
    let mut two = machine.spec("lena");
    two.repository = Some(repository);
    two.branch = "pt/lena/two".to_owned();
    two.runtime = "shell".to_owned();
    let (one_id, two_id) = (one.id, two.id);
    machine
        .tell(Command::Sessions(vec![one.clone(), two]))
        .await;
    // A shell says nothing about itself: it is running while it is there.
    machine.in_state(one_id, "running").await;
    machine.in_state(two_id, "running").await;

    for (id, branch) in [(one_id, "pt/lena/one"), (two_id, "pt/lena/two")] {
        let dir = machine.workdir(id);
        assert_eq!(
            std::fs::read_to_string(dir.join("README.md")).unwrap(),
            "hello\n"
        );
        assert_eq!(sh(&dir, "git rev-parse --abbrev-ref HEAD").trim(), branch);
    }
    // One copy of the repository for both.
    let repos: Vec<_> = std::fs::read_dir(machine.home().join("pilottree/repos"))
        .unwrap()
        .collect();
    assert_eq!(repos.len(), 1);

    // The setup ran once, in the working directory, and the cache is the
    // same directory for both sessions of the repository.
    let term = machine.open(one_id, true).await;
    let ask = "cat .prepared-by-setup; d=$CARGO_TARGET_DIR; echo cache=$(basename $d) of=$(basename $(dirname $d))\n";
    machine.type_in(term, ask).await;
    machine.shows(term, "prepared").await;
    machine
        .shows(term, &format!("cache=cargo-target of={}", node.simple()))
        .await;
    let cache = machine
        .home()
        .join("pilottree/cache")
        .join(node.simple().to_string());
    assert!(cache.join("cargo-target").is_dir());

    // Purged: the directory goes, the branch and its commits stay.
    sh(
        &machine.workdir(one_id),
        "echo more >> README.md && git -c user.name=t -c user.email=t@example.invalid commit -q -am second",
    );
    machine.tell(Command::Purge(Box::new(one))).await;
    machine
        .until("purged", |m| m.purged.contains_key(&one_id))
        .await;
    assert_eq!(machine.purged[&one_id], "");
    assert!(!machine.workdir(one_id).exists());
    let repo = repos.into_iter().next().unwrap().unwrap().path();
    assert_eq!(
        sh(&repo, "git log --format=%s pt/lena/one").trim(),
        "second\nfirst"
    );
    // And the other session is as it was.
    assert!(machine.tmux_alive(two_id));
    assert!(machine.workdir(two_id).join("README.md").exists());
}

#[tokio::test]
async fn what_cannot_be_started_says_why_and_a_secret_is_only_read_when_asked() {
    let mut machine = Machine::new();
    machine.connect().await;
    // A runtime this machine's configuration does not offer.
    let mut spec = machine.spec("mona");
    spec.runtime = "claude-code".to_owned();
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    let status = machine.in_state(id, "failed").await;
    assert!(
        status.detail.contains("does not offer"),
        "{}",
        status.detail
    );
    assert!(!machine.tmux_alive(id));

    // Someone allowed to see a secret asks for it.
    let request = Uuid::new_v4();
    let secret = SecretRef {
        name: "STRIPE_KEY".to_owned(),
        backend: "sops".to_owned(),
        locator: "dev.enc.yaml#STRIPE_KEY".to_owned(),
    };
    machine.tell(Command::Reveal { request, secret }).await;
    machine
        .until("revealed", |m| m.revealed.contains_key(&request))
        .await;
    assert_eq!(
        machine.revealed[&request],
        (Some(SECRET.to_owned()), String::new())
    );
    // One that is not there: the reason, and nothing else of the file.
    let request = Uuid::new_v4();
    let secret = SecretRef {
        name: "X".to_owned(),
        backend: "sops".to_owned(),
        locator: "../age.key#x".to_owned(),
    };
    machine.tell(Command::Reveal { request, secret }).await;
    machine
        .until("refused", |m| m.revealed.contains_key(&request))
        .await;
    let (value, error) = &machine.revealed[&request];
    assert!(value.is_none());
    assert!(error.contains("below the secrets directory"), "{error}");
}

/// What the server says a session's AI may do where the session is.
fn policy(shell: Gate, files: Gate) -> Option<SessionPolicy> {
    Some(SessionPolicy {
        shell,
        files,
        acts: true,
        ..SessionPolicy::default()
    })
}

#[tokio::test]
async fn a_sessions_ai_uses_its_own_tools_only_as_the_policy_says() {
    let mut machine = Machine::new();
    machine.connect().await;
    let mut spec = machine.spec("nora");
    // Commands wait for the person; files are not to be changed.
    spec.policy = policy(Gate::Ask, Gate::Deny);
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;

    // Looking is not asked about.
    machine.type_in(term, "tool Read\n").await;
    machine.shows(term, "used Read").await;
    // A command: the person at the terminal is asked, and the session
    // shows as waiting for that.
    machine.type_in(term, "tool Bash\n").await;
    machine
        .shows(term, "ASK: PilotTree: by the AI policy of this machine")
        .await;
    machine.in_state(id, "waiting_approval").await;
    machine.type_in(term, "y\n").await;
    machine.shows(term, "used Bash (you allowed it)").await;
    // Refused by the person: not used.
    machine.type_in(term, "tool Bash\n").await;
    machine.in_state(id, "waiting_approval").await;
    machine.type_in(term, "n\n").await;
    machine.shows(term, "did not use Bash").await;
    // A change to a file: not at all.
    machine.type_in(term, "tool Write\n").await;
    machine
        .shows(
            term,
            "DENIED: PilotTree: the AI policy of what this session is about",
        )
        .await;

    // The policy changes while the session runs: it holds from the next tool on.
    spec.policy = policy(Gate::Allow, Gate::Allow);
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.type_in(term, "tool Write\n").await;
    machine.shows(term, "used Write").await;

    // Off: nothing at all, looking included.
    spec.policy = Some(SessionPolicy::default());
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.type_in(term, "tool Grep\n").await;
    machine
        .shows(term, "DENIED: PilotTree: the AI policy here is off")
        .await;

    // An emergency stop, with its reason.
    spec.policy = Some(SessionPolicy {
        halted: true,
        reason: "the deploy went wrong".to_owned(),
        ..policy(Gate::Allow, Gate::Allow).unwrap()
    });
    machine.tell(Command::Sessions(vec![spec.clone()])).await;
    machine.type_in(term, "tool Glob\n").await;
    machine
        .shows(
            term,
            "DENIED: PilotTree: an emergency stop is in force (the deploy went wrong)",
        )
        .await;

    // A server that says nothing about it restricts nothing (as before).
    spec.policy = None;
    machine.tell(Command::Sessions(vec![spec])).await;
    machine.type_in(term, "tool Bash\n").await;
    machine.shows(term, "used Bash\r").await;
}

#[tokio::test]
async fn a_stop_set_on_the_machine_stops_a_sessions_ai_whatever_the_server_says() {
    let mut machine = Machine::new();
    machine.connect().await;
    let mut spec = machine.spec("omar");
    spec.policy = policy(Gate::Allow, Gate::Allow);
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;
    machine.type_in(term, "tool Bash\n").await;
    machine.shows(term, "used Bash").await;

    let halt = Halt::new(&machine.paths.state);
    halt.set("", time::OffsetDateTime::now_utc()).unwrap();
    // At once, with the server out of reach.
    machine.tell(Command::Disconnected).await;
    machine.connect().await;
    let term = machine.open(id, true).await;
    machine.type_in(term, "tool Read\n").await;
    machine
        .shows(
            term,
            "DENIED: PilotTree: an emergency stop is set on this machine",
        )
        .await;
    assert!(halt.lift().unwrap());
    machine.type_in(term, "tool Edit\n").await;
    machine.shows(term, "used Edit").await;
}

#[tokio::test]
async fn a_call_of_pilottrees_tools_goes_to_the_server_and_its_answer_comes_back() {
    let mut machine = Machine::new();
    machine.connect().await;
    let spec = machine.spec("pia");
    let id = spec.id;
    machine.tell(Command::Sessions(vec![spec])).await;
    machine.in_state(id, "idle").await;
    let term = machine.open(id, true).await;
    machine.shows(term, "stand-in runtime").await;

    // The runtime asks which tools there are: the machine asks the server,
    // and vouches for which session it is.
    machine.type_in(term, "mcp list\n").await;
    machine
        .until("the list is asked for", |m| !m.calls.is_empty())
        .await;
    let (call, session, method, _) = machine.calls.remove(0);
    assert_eq!((session, method.as_str()), (id, "tools/list"));
    let tools =
        serde_json::json!({ "tools": [{ "name": "node_list" }, { "name": "server_exec" }] });
    machine
        .tell(Command::ToolResult {
            call,
            result: tools,
            error: None,
        })
        .await;
    machine.shows(term, "tools: node_list server_exec").await;

    // A call, with its arguments as the runtime gave them.
    machine
        .type_in(
            term,
            "mcp server_exec {\"node\":\"web\",\"argv\":[\"uptime\"]}\n",
        )
        .await;
    machine
        .until("the call arrives", |m| !m.calls.is_empty())
        .await;
    let (call, session, method, params) = machine.calls.remove(0);
    assert_eq!((session, method.as_str()), (id, "tools/call"));
    assert_eq!(params["name"], "server_exec");
    assert_eq!(params["arguments"]["argv"][0], "uptime");
    // The session shows as working while the answer is awaited.
    machine.in_state(id, "running").await;
    let said = serde_json::json!({ "content": [{ "type": "text", "text": "up 3 days" }], "isError": false });
    machine
        .tell(Command::ToolResult {
            call,
            result: said,
            error: None,
        })
        .await;
    machine.shows(term, "tool result: up 3 days").await;

    // A call that is wrong in itself.
    machine.type_in(term, "mcp no_such_tool {}\n").await;
    machine
        .until("the call arrives", |m| !m.calls.is_empty())
        .await;
    let (call, ..) = machine.calls.remove(0);
    let error = Some(ToolError {
        code: -32602,
        message: "no such tool".to_owned(),
    });
    machine
        .tell(Command::ToolResult {
            call,
            result: serde_json::Value::Null,
            error,
        })
        .await;
    machine.shows(term, "tool refused: no such tool").await;

    // The server cannot be reached: said at once, not waited for.
    // (The terminal goes with the connection, so the session's own
    // question is put to the agent directly, with the session's token.)
    machine.tell(Command::Disconnected).await;
    let token = hook_token(&machine_key(&machine), id);
    let reply = ask_socket(
        &machine,
        &serde_json::json!({ "session": id.to_string(), "token": token, "call": { "method": "tools/list" } }),
    )
    .await;
    assert!(reply.contains("cannot be reached"), "{reply}");

    // Someone else's session, or a wrong token: no answer at all.
    machine.connect().await;
    let reply = ask_socket(
        &machine,
        &serde_json::json!({ "session": id.to_string(), "token": "0000", "call": { "method": "tools/list" } }),
    )
    .await;
    assert_eq!(reply, "");
    let reply = ask_socket(
        &machine,
        &serde_json::json!({ "session": id.to_string(), "token": "0000", "tool": "Bash" }),
    )
    .await;
    assert_eq!(reply, "");
    assert!(machine.calls.is_empty());
}

/// The key a machine derives its sessions' tokens from, as the agent does.
fn machine_key(machine: &Machine) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"pilottree agent local secrets 1\n");
    hasher.update(machine.identity.keys().unwrap().private);
    hasher.finalize().into()
}

/// One line said to the agent's socket by something on the machine, and
/// the line that comes back (empty when the agent hangs up without one).
async fn ask_socket(machine: &Machine, said: &serde_json::Value) -> String {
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
