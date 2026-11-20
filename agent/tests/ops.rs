//! Operations as the agent really takes them: tickets signed with a real
//! key, real programs, real files — and the server's end of the agent
//! played by the test, including a server that lies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use data_encoding::BASE64;
use pilottree_agent::config::{Config, Paths};
use pilottree_agent::halt::Halt;
use pilottree_agent::identity::Identity;
use pilottree_agent::ops::{self, Command, Handle};
use pilottree_proto::enrollment::EnrollmentCode;
use pilottree_proto::message::Up;
use pilottree_proto::operation::{Action, ActorKind, OpResult, Outcome, Ticket, TicketActor, seal};
use time::OffsetDateTime;
use uuid::Uuid;

const SERVER: [u8; 32] = [11; 32];
const SOMEONE_ELSE: [u8; 32] = [12; 32];
const WAIT: Duration = Duration::from_secs(30);

/// A machine that takes operations, and the server's end of its agent.
struct Machine {
    dir: PathBuf,
    config: Config,
    paths: Paths,
    identity: Identity,
    handle: Handle,
    started: Vec<Uuid>,
    results: Vec<(Uuid, OpResult)>,
}

impl Machine {
    /// `exec` is the `[exec]` part of the machine's configuration.
    fn new(exec: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pt-ops-{}", Uuid::new_v4().simple()));
        let dir = {
            std::fs::create_dir_all(dir.join("state")).unwrap();
            std::fs::create_dir_all(dir.join("open")).unwrap();
            std::fs::canonicalize(dir).unwrap()
        };
        let text = format!(
            "observe = false\n[modules]\nexec = true\n[inventory]\ncontainer_socket = \"{dir}/runtime.sock\"\n[exec]\n{exec}\n",
            dir = dir.display()
        )
        .replace("{dir}", &dir.display().to_string());
        let config = Config::parse(&text).unwrap();
        let code = EnrollmentCode {
            server_key: [3; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        };
        let mut identity = Identity::new("http://127.0.0.1:9", &code.to_string()).unwrap();
        identity.agent_id = Some(Uuid::from_u128(77));
        identity.ticket_key = Some(pilottree_proto::encode_key(
            &pilottree_proto::update::public_key(&SERVER),
        ));
        let paths = Paths {
            config: dir.join("agent.toml"),
            state: dir.join("state"),
        };
        let handle = ops::start(&config, &paths, &identity, None).unwrap();
        Self {
            dir,
            config,
            paths,
            identity,
            handle,
            started: Vec::new(),
            results: Vec::new(),
        }
    }

    /// The agent starts again on the same machine.
    fn restart(&mut self) {
        self.handle = ops::start(&self.config, &self.paths, &self.identity, None).unwrap();
        self.started.clear();
        self.results.clear();
    }

    async fn tell(&self, command: Command) {
        self.handle.commands.send(command).await.unwrap();
    }

    fn ticket(&self, capability: &str, action: Action) -> Ticket {
        let now = OffsetDateTime::now_utc();
        Ticket {
            id: Uuid::new_v4(),
            agent: Uuid::from_u128(77),
            node: Uuid::from_u128(5),
            capability: capability.to_owned(),
            actor: TicketActor {
                kind: ActorKind::Person,
                account: Uuid::from_u128(6),
                username: "olivia".to_owned(),
                session: None,
            },
            approved_by: None,
            approved_by_name: String::new(),
            issued_at: now,
            expires_at: now + time::Duration::minutes(2),
            lock: String::new(),
            action,
        }
    }

    /// Sends a ticket signed by the server.
    async fn send(&self, ticket: &Ticket) {
        self.send_signed(ticket, &SERVER).await;
    }

    async fn send_signed(&self, ticket: &Ticket, key: &[u8; 32]) {
        let sealed = seal(key, ticket);
        self.tell(Command::Operation {
            ticket: sealed.ticket,
            signature: sealed.signature,
        })
        .await;
    }

    fn take(&mut self, message: Up) {
        match message {
            Up::OpStarted { id } => self.started.push(id),
            Up::OpResult { id, result } => self.results.push((id, *result)),
            other => panic!("unexpected from the operations: {other:?}"),
        }
    }

    /// Listens for a little while and takes in whatever comes.
    async fn listen(&mut self, for_long: Duration) {
        let deadline = tokio::time::Instant::now() + for_long;
        while let Ok(Some(message)) =
            tokio::time::timeout_at(deadline, self.handle.outbound.recv()).await
        {
            self.take(message);
        }
    }

    /// The result of an operation, once it is there.
    async fn result(&mut self, id: Uuid) -> OpResult {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            if let Some((_, result)) = self.results.iter().find(|(of, _)| *of == id) {
                return result.clone();
            }
            match tokio::time::timeout_at(deadline, self.handle.outbound.recv()).await {
                Ok(Some(message)) => self.take(message),
                _ => panic!(
                    "no result for {id}: started {:?}, results {:#?}",
                    self.started, self.results
                ),
            }
        }
    }

    async fn done(&mut self, ticket: &Ticket) -> OpResult {
        self.send(ticket).await;
        self.result(ticket.id).await
    }

    fn open(&self) -> PathBuf {
        self.dir.join("open")
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run(argv: &[&str]) -> Action {
    Action::Exec {
        argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
        cwd: String::new(),
        stdin: String::new(),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        timeout_seconds: 30,
    }
}

/// A script that appends a line to a file each time it really runs.
fn counted(file: &Path) -> Action {
    run(&["sh", "-c", &format!("echo ran >> {}", file.display())])
}

fn times(file: &Path) -> usize {
    std::fs::read_to_string(file).map_or(0, |text| text.lines().count())
}

const EVERYTHING: &str = "capabilities = [\"read\", \"write\", \"exec\", \"service.control\", \"deploy.script\"]\nai = \"approval\"\nread_paths = [\"{dir}/open\"]\nwrite_paths = [\"{dir}/open\"]\nmanagers = [\"container\"]";

#[tokio::test]
async fn a_ticket_the_server_signed_is_acted_on_and_says_how_it_ended() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let ticket = machine.ticket(
        "exec",
        run(&["sh", "-c", "echo hello; echo problem >&2; exit 4"]),
    );
    let result = machine.done(&ticket).await;
    assert_eq!(machine.started, [ticket.id]);
    assert_eq!(result.outcome, Outcome::Done);
    assert_eq!(result.exit_code, Some(4));
    assert_eq!(
        (result.stdout.as_str(), result.stderr.as_str()),
        ("hello\n", "problem\n")
    );
    assert!(result.started_at.is_some() && result.finished_at >= result.started_at);
}

#[tokio::test]
async fn a_ticket_is_acted_on_only_if_it_is_genuine_for_this_agent_and_good_now() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let file = machine.dir.join("count");

    // Signed by a key that is not the one this machine was told.
    let forged = machine.ticket("exec", counted(&file));
    machine.send_signed(&forged, &SOMEONE_ELSE).await;
    // Signed, then changed on the way.
    let genuine = machine.ticket("exec", counted(&file));
    let sealed = seal(&SERVER, &genuine);
    machine
        .tell(Command::Operation {
            ticket: sealed.ticket.replace("echo ran", "echo RAN"),
            signature: sealed.signature,
        })
        .await;
    // Not a ticket at all.
    machine
        .tell(Command::Operation {
            ticket: "{}".to_owned(),
            signature: String::new(),
        })
        .await;
    machine.listen(Duration::from_millis(1500)).await;
    // Nothing is said about what cannot be believed, and nothing is done.
    assert!(machine.started.is_empty() && machine.results.is_empty());
    assert_eq!(times(&file), 0);

    // For another agent; out of date; claiming to be good for a day.
    let mut elsewhere = machine.ticket("exec", counted(&file));
    elsewhere.agent = Uuid::from_u128(78);
    let mut stale = machine.ticket("exec", counted(&file));
    stale.issued_at -= time::Duration::minutes(30);
    stale.expires_at -= time::Duration::minutes(30);
    let mut endless = machine.ticket("exec", counted(&file));
    endless.expires_at += time::Duration::days(1);
    for (ticket, code) in [
        (elsewhere, "wrong_agent"),
        (stale, "expired"),
        (endless, "too_long"),
    ] {
        let result = machine.done(&ticket).await;
        assert_eq!(
            (result.outcome, result.code.as_str()),
            (Outcome::Refused, code)
        );
    }
    // Malformed inside: an action that is not well formed.
    let relative = machine.ticket(
        "read",
        Action::ReadFile {
            path: "../etc/shadow".to_owned(),
            max_bytes: 10,
        },
    );
    let result = machine.done(&relative).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "invalid")
    );
    assert!(machine.started.is_empty());
    assert_eq!(times(&file), 0);

    // A ticket's time is the server's. A machine whose own clock is ten
    // minutes behind measures from what the server said its time was.
    let ahead = time::Duration::minutes(10);
    let identity = Box::new(machine.identity.clone());
    machine.tell(Command::Identity(identity, ahead)).await;
    let mut by_server_time = machine.ticket("exec", counted(&file));
    by_server_time.issued_at += ahead;
    by_server_time.expires_at += ahead;
    assert_eq!(machine.done(&by_server_time).await.outcome, Outcome::Done);
    assert_eq!(times(&file), 1);
    // And one issued by this machine's own idea of now is out of date.
    let by_own_clock = machine.ticket("exec", counted(&file));
    let result = machine.done(&by_own_clock).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "expired")
    );
    assert_eq!(times(&file), 1);
}

#[tokio::test]
async fn a_ticket_is_good_once_even_across_a_restart_of_the_agent() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let file = machine.dir.join("count");
    let ticket = machine.ticket("exec", counted(&file));
    let first = machine.done(&ticket).await;
    assert_eq!(first.outcome, Outcome::Done);
    assert_eq!(times(&file), 1);

    // Sent again — a connection that broke and a server that is not sure:
    // it is told again how it ended, and nothing runs twice.
    machine.results.clear();
    machine.send(&ticket).await;
    let again = machine.result(ticket.id).await;
    assert_eq!(again, first);
    assert_eq!(times(&file), 1);

    // After a restart the result is gone; the ticket is still spent.
    machine.restart();
    machine.tell(Command::Connected).await;
    machine.send(&ticket).await;
    machine.listen(Duration::from_millis(1500)).await;
    assert!(machine.started.is_empty());
    assert_eq!(times(&file), 1);
}

#[tokio::test]
async fn what_the_machine_does_not_allow_is_refused_whatever_the_ticket_says() {
    // As installed: reading, below one directory.
    let mut machine = Machine::new("read_paths = [\"{dir}/open\"]");
    machine.tell(Command::Connected).await;
    let file = machine.dir.join("count");
    std::fs::write(machine.open().join("app.log"), b"line one\n").unwrap();
    std::fs::write(machine.dir.join("private"), b"not for reading").unwrap();

    let refused = |result: &OpResult| (result.outcome, result.code.clone());
    let no = (Outcome::Refused, "not_allowed_here".to_owned());

    // A genuine ticket for something the machine does not list.
    let ticket = machine.ticket("exec", counted(&file));
    assert_eq!(refused(&machine.done(&ticket).await), no);
    let ticket = machine.ticket(
        "write",
        Action::WriteFile {
            path: machine.open().join("x").display().to_string(),
            content: BASE64.encode(b"x"),
            mode: None,
        },
    );
    assert_eq!(refused(&machine.done(&ticket).await), no);
    // A ticket that calls a program "read".
    let ticket = machine.ticket("read", counted(&file));
    assert_eq!(refused(&machine.done(&ticket).await), no);
    assert_eq!(times(&file), 0);
    assert!(!machine.open().join("x").exists());

    // Reading where it may, and not where it may not.
    let read = |path: PathBuf| Action::ReadFile {
        path: path.display().to_string(),
        max_bytes: 1000,
    };
    let ticket = machine.ticket("read", read(machine.open().join("app.log")));
    let result = machine.done(&ticket).await;
    assert_eq!(result.outcome, Outcome::Done);
    assert_eq!(
        BASE64.decode(result.content.unwrap().as_bytes()).unwrap(),
        b"line one\n"
    );
    let ticket = machine.ticket("read", read(machine.dir.join("private")));
    assert_eq!(refused(&machine.done(&ticket).await), no);
}

/// A ticket for an operation of an extension module.
fn module_ticket(machine: &Machine) -> Ticket {
    let action = Action::Extension {
        extension: "serial".to_owned(),
        version: "0.1.0".to_owned(),
        operation: "flash".to_owned(),
        target: pilottree_proto::extension::Target {
            id: Uuid::from_u128(5),
            name: "sensor".to_owned(),
            kind: "ext.serial.device".to_owned(),
            attrs: serde_json::json!({}),
        },
        params: serde_json::Map::new(),
        timeout_seconds: 10,
    };
    machine.ticket("ext.serial.flash", action)
}

#[tokio::test]
async fn a_modules_operation_is_done_only_where_the_machine_runs_modules_and_has_that_one() {
    // A machine that takes PilotTree's own operations and runs no
    // modules: a genuine ticket for one changes nothing.
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let ticket = module_ticket(&machine);
    machine.send(&ticket).await;
    let result = machine.result(ticket.id).await;
    assert_eq!(result.outcome, Outcome::Refused);
    assert_eq!(result.code, "not_allowed_here");
    assert!(
        result.reason.contains("runs no extension modules"),
        "{}",
        result.reason
    );
    // Nor does naming one of the machine's own capabilities on it.
    let mut posing = module_ticket(&machine);
    posing.capability = "exec".to_owned();
    machine.send(&posing).await;
    assert_eq!(machine.result(posing.id).await.outcome, Outcome::Refused);

    // A machine that runs modules and takes none of PilotTree's own
    // operations: tickets are heard, the module asked for is not there,
    // and a program is still not run.
    let dir = machine.dir.join("other");
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let config = Config::parse(&format!(
        "observe = false\n[modules]\nextensions = true\n[sessions]\nhelper_socket = \"{dir}/none.sock\"\n[extensions]\nplaced_by_hand = true\n[exec]\n{EVERYTHING}\n",
        dir = dir.display()
    ).replace("{dir}", &dir.display().to_string()))
    .unwrap();
    assert!(!config.takes_operations());
    let paths = Paths {
        config: dir.join("agent.toml"),
        state: dir.join("state"),
    };
    let modules = pilottree_agent::extensions::start(&config, &paths).unwrap();
    machine.handle = ops::start(
        &config,
        &paths,
        &machine.identity,
        Some(modules.modules.clone()),
    )
    .unwrap();
    machine.tell(Command::Connected).await;
    let ticket = module_ticket(&machine);
    machine.send(&ticket).await;
    let result = machine.result(ticket.id).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "not_allowed_here")
    );
    assert!(
        result
            .reason
            .contains("the module `serial` is not on this machine"),
        "{}",
        result.reason
    );
    let program = machine.ticket("exec", run(&["echo", "hello"]));
    machine.send(&program).await;
    let result = machine.result(program.id).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "not_allowed_here")
    );
    assert!(
        result.reason.contains("does not allow `exec`"),
        "{}",
        result.reason
    );
}

#[tokio::test]
async fn an_ai_does_here_only_what_the_machine_lets_an_ai_do() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let file = machine.dir.join("count");
    let by_ai = |machine: &Machine, approved: bool| {
        let mut ticket = machine.ticket("exec", counted(&file));
        ticket.actor.kind = ActorKind::Ai;
        ticket.actor.session = Some(Uuid::from_u128(9));
        ticket.approved_by = approved.then(|| Uuid::from_u128(8));
        ticket
    };
    // The server says "go" without a person having approved: not here.
    let ticket = by_ai(&machine, false);
    let result = machine.done(&ticket).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "not_allowed_here")
    );
    assert_eq!(times(&file), 0);
    // With a person's approval on the ticket.
    let ticket = by_ai(&machine, true);
    assert_eq!(machine.done(&ticket).await.outcome, Outcome::Done);
    assert_eq!(times(&file), 1);
}

#[tokio::test]
async fn a_stop_set_on_the_machine_stops_every_ai_here_at_once_and_no_person() {
    let mut machine = Machine::new(&EVERYTHING.replace("\"approval\"", "\"full\""));
    machine.tell(Command::Connected).await;
    let file = machine.dir.join("count");
    let halt = Halt::new(&machine.paths.state);
    let by_ai = |machine: &Machine, action: Action| {
        let mut ticket = machine.ticket("exec", action);
        ticket.actor.kind = ActorKind::Ai;
        ticket
    };

    // Something an AI started is running when the stop is set.
    let long = by_ai(&machine, run(&["sleep", "25"]));
    machine.send(&long).await;
    machine.listen(Duration::from_millis(500)).await;
    assert_eq!(machine.started, [long.id]);
    halt.set("someone on call", OffsetDateTime::now_utc())
        .unwrap();
    let began = std::time::Instant::now();
    let result = machine.result(long.id).await;
    assert_eq!(result.outcome, Outcome::Cancelled);
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );

    // While it is set: nothing an AI asks for, whatever the ticket says.
    let mut approved = by_ai(&machine, counted(&file));
    approved.approved_by = Some(Uuid::from_u128(8));
    let result = machine.done(&approved).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "halted")
    );
    assert_eq!(times(&file), 0);
    // A person goes on.
    let ticket = machine.ticket("exec", counted(&file));
    assert_eq!(machine.done(&ticket).await.outcome, Outcome::Done);
    assert_eq!(times(&file), 1);

    // Lifted: the AI goes on too.
    assert!(halt.lift().unwrap());
    let ticket = by_ai(&machine, counted(&file));
    assert_eq!(machine.done(&ticket).await.outcome, Outcome::Done);
    assert_eq!(times(&file), 2);
}

#[tokio::test]
async fn one_operation_at_a_time_holds_a_lock_and_one_can_be_cancelled() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let file = machine.dir.join("count");
    let locked = |machine: &Machine, action: Action| {
        let mut ticket = machine.ticket("exec", action);
        ticket.lock = "node:5".to_owned();
        ticket
    };
    let first = locked(&machine, run(&["sleep", "25"]));
    machine.send(&first).await;
    machine.listen(Duration::from_millis(500)).await;

    // The same lock: refused while the first runs. Another lock, or none: fine.
    let second = locked(&machine, counted(&file));
    let result = machine.done(&second).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "busy")
    );
    assert_eq!(times(&file), 0);
    let free = machine.ticket("exec", counted(&file));
    assert_eq!(machine.done(&free).await.outcome, Outcome::Done);

    // The first is cancelled, with the reason given.
    machine
        .tell(Command::Cancel {
            id: first.id,
            reason: "withdrawn".to_owned(),
        })
        .await;
    let result = machine.result(first.id).await;
    assert_eq!(
        (result.outcome, result.reason.as_str()),
        (Outcome::Cancelled, "withdrawn")
    );
    // The lock is free again.
    let third = locked(&machine, counted(&file));
    assert_eq!(machine.done(&third).await.outcome, Outcome::Done);
    assert_eq!(times(&file), 2);
}

#[tokio::test]
async fn a_result_is_kept_until_the_server_has_it() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let ticket = machine.ticket("exec", run(&["echo", "kept"]));
    let first = machine.done(&ticket).await;

    // The connection breaks before the server said it has the result.
    machine.tell(Command::Disconnected).await;
    machine.results.clear();
    machine.tell(Command::Connected).await;
    assert_eq!(machine.result(ticket.id).await, first);

    // Once it has, it is not sent again.
    machine.tell(Command::Ack { id: ticket.id }).await;
    machine.tell(Command::Disconnected).await;
    machine.results.clear();
    machine.tell(Command::Connected).await;
    machine.listen(Duration::from_millis(800)).await;
    assert!(machine.results.is_empty());
}

#[tokio::test]
async fn what_was_running_when_the_agent_stopped_is_reported_as_not_known_to_have_finished() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let ticket = machine.ticket("exec", run(&["sleep", "20"]));
    machine.send(&ticket).await;
    machine.listen(Duration::from_millis(500)).await;
    assert_eq!(machine.started, [ticket.id]);

    machine.restart();
    machine.tell(Command::Connected).await;
    let result = machine.result(ticket.id).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Failed, "interrupted")
    );
}

#[tokio::test]
async fn a_file_is_written_where_the_machine_allows_and_nowhere_else() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let write = |path: PathBuf, text: &str| Action::WriteFile {
        path: path.display().to_string(),
        content: BASE64.encode(text.as_bytes()),
        mode: Some(0o640),
    };
    let ticket = machine.ticket(
        "write",
        write(machine.open().join("app.conf"), "port = 8080\n"),
    );
    assert_eq!(machine.done(&ticket).await.outcome, Outcome::Done);
    assert_eq!(
        std::fs::read_to_string(machine.open().join("app.conf")).unwrap(),
        "port = 8080\n"
    );

    let ticket = machine.ticket(
        "write",
        write(machine.dir.join("state/identity.json"), "{}"),
    );
    let result = machine.done(&ticket).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "not_allowed_here")
    );
}

/// A stand-in for the container runtime's API socket: answers every
/// request with `status`, and remembers what was asked.
async fn runtime(
    socket: PathBuf,
    status: &'static str,
    body: &'static [u8],
) -> tokio::sync::mpsc::Receiver<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (asked, requests) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = vec![0u8; 2048];
            let n = stream.read(&mut request).await.unwrap_or(0);
            let line = String::from_utf8_lossy(&request[..n])
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            let _ = asked.send(line).await;
            let head = format!(
                "HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body).await;
        }
    });
    requests
}

#[tokio::test]
async fn a_container_is_restarted_and_its_log_read_through_the_runtimes_socket() {
    let mut machine = Machine::new(EVERYTHING);
    machine.tell(Command::Connected).await;
    let restart = Action::Service {
        manager: "container".to_owned(),
        name: "shop-web-1".to_owned(),
        verb: "restart".to_owned(),
    };
    let mut asked = runtime(machine.dir.join("runtime.sock"), "204 No Content", b"").await;
    let ticket = machine.ticket("service.control", restart.clone());
    let result = machine.done(&ticket).await;
    assert_eq!(result.outcome, Outcome::Done);
    assert_eq!(
        asked.recv().await.unwrap(),
        "POST /containers/shop-web-1/restart HTTP/1.0"
    );

    // A manager the machine does not list is not used, even though this
    // agent knows how.
    let ticket = machine.ticket(
        "service.control",
        Action::Service {
            manager: "systemd".to_owned(),
            name: "nginx".to_owned(),
            verb: "restart".to_owned(),
        },
    );
    let result = machine.done(&ticket).await;
    assert_eq!(
        (result.outcome, result.code.as_str()),
        (Outcome::Refused, "not_allowed_here")
    );
    drop(asked);
    std::fs::remove_file(machine.dir.join("runtime.sock")).unwrap();

    // What the runtime says when there is no such container.
    let _asked = runtime(
        machine.dir.join("runtime.sock"),
        "404 Not Found",
        br#"{"message":"No such container: shop-web-1"}"#,
    )
    .await;
    let ticket = machine.ticket("service.control", restart);
    let result = machine.done(&ticket).await;
    assert_eq!(result.outcome, Outcome::Failed);
    assert!(
        result.reason.contains("No such container"),
        "{}",
        result.reason
    );
}
