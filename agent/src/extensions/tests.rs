use std::process::Command as Process;

use pilottree_proto::extension::Target;
use pilottree_proto::operation::TicketActor;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::*;

const SIGNER: [u8; 32] = [7u8; 32];
const STRANGER: [u8; 32] = [8u8; 32];

fn key(secret: &[u8; 32]) -> String {
    pilottree_proto::encode_key(&pilottree_proto::update::public_key(secret))
}

const MANIFEST: &str = r#"
[extension]
id = "serial"
name = "Serial devices"
version = "VERSION"
format = 1
api = 1

[run]
command = ["/bin/sh", "./module.sh"]

[discovery]
every_minutes = 5

[[node_types]]
key = "ext.serial.device"
parents = ["server"]

[[operations]]
key = "identify"
name = "Read what the device says it is"
class = "read"
ai = true
node_types = ["ext.serial.device"]
timeout_seconds = 20

[[operations]]
key = "flash"
name = "Flash firmware"
ai = true
node_types = ["ext.serial.device"]
timeout_seconds = 20
[[operations.params]]
key = "image"
kind = "text"
required = true
[[operations.params]]
key = "speed"
kind = "choice"
choices = ["slow", "fast"]
default = "slow"

[[operations]]
key = "erase"
name = "Erase the device"
node_types = ["ext.serial.device"]
"#;

/// A module in a few lines of shell: it reads the one line it is told
/// and answers as the conversation has it.
const MODULE: &str = r#"read -r asked
say() { printf '%s\n' "$1"; }
case "$asked" in
  *'"method":"discover"'*)
    say '{"result":{"items":[{"key":"ttyUSB0","type":"ext.serial.device","name":"sensor-7","attrs":{"port":"/dev/ttyUSB0"}},{"key":"x","type":"server","name":"not its to find"}]}}' ;;
  *'"operation":"identify"'*)
    say '{"log":"asking the device"}'
    say "in $(pwd) with ${PILOTTREE_EXTENSION} ${PILOTTREE_EXTENSION_VERSION} home=$HOME secret=${CARGO_MANIFEST_DIR:-none}"
    say '{"result":{"summary":"an X-200, firmware 1.4","output":"model X-200\n"}}' ;;
  *'"image":"bad.bin"'*)
    say '{"error":"the image is not for this device"}' ; exit 3 ;;
  *'"image":"slow.bin"'*)
    sleep 30 ; say '{"result":{"summary":"late"}}' ;;
  *'"operation":"flash"'*)
    say "$asked" > "$HOME/asked.json"
    say '{"result":{"summary":"flashed","output":""}}' ;;
  *) say "nothing to say" ; exit 1 ;;
esac
"#;

struct Machine {
    dir: PathBuf,
    paths: Paths,
    handle: Handle,
    /// The last word on every module.
    said: Vec<ExtensionState>,
    /// How often it has said how they are.
    reports: usize,
    /// What was asked to be fetched: id, version, offset.
    fetches: Vec<(String, String, u64)>,
}

fn package(dir: &Path, version: &str, module: &str) -> Vec<u8> {
    let source = dir.join(format!("source-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("extension.toml"),
        MANIFEST.replace("VERSION", version),
    )
    .unwrap();
    std::fs::write(source.join("module.sh"), module).unwrap();
    let out = Process::new("tar")
        .args(["-czf", "-", "-C"])
        .arg(&source)
        .arg(".")
        .output()
        .unwrap();
    assert!(out.status.success());
    out.stdout
}

fn spec(bytes: &[u8], version: &str, secret: &[u8; 32]) -> ExtensionSpec {
    let package = Package::of("serial", version, bytes);
    ExtensionSpec {
        signature: extension::sign(secret, &package),
        signer: key(secret),
        package,
    }
}

impl Machine {
    fn at(dir: PathBuf, settings: &str) -> Self {
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let config = Config::parse(&format!(
            "observe = false\n[modules]\nextensions = true\n[sessions]\nhelper_socket = \"{}\"\n[extensions]\n{settings}\n",
            dir.join("no-helper.sock").display()
        ))
        .unwrap();
        let paths = Paths {
            config: dir.join("agent.toml"),
            state: dir.join("state"),
        };
        let handle = start(&config, &paths).unwrap();
        Self {
            dir,
            paths,
            handle,
            said: Vec::new(),
            reports: 0,
            fetches: Vec::new(),
        }
    }

    fn new(settings: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pt-ext-{}", Uuid::new_v4().simple()));
        Self::at(dir, settings)
    }

    fn trusting() -> Self {
        Self::new(&format!(
            "signers = [\"{}\"]\nai = \"approval\"",
            key(&SIGNER)
        ))
    }

    /// As after the agent was started again.
    fn again(self, settings: &str) -> Self {
        let dir = self.dir.clone();
        drop(self);
        Self::at(dir, settings)
    }

    async fn tell(&self, command: Command) {
        self.handle.commands.send(command).await.unwrap();
    }

    /// Takes in what the agent says until `done`.
    async fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !done(self) {
            let message = tokio::time::timeout_at(deadline, self.handle.outbound.recv())
                .await
                .unwrap_or_else(|_| panic!("waited for {what}; last said {:?}", self.said))
                .unwrap();
            match message {
                Up::Extensions { extensions } => {
                    self.said = extensions;
                    self.reports += 1;
                }
                Up::FetchExtension {
                    id,
                    version,
                    offset,
                } => self.fetches.push((id, version, offset)),
                other => panic!("{other:?}"),
            }
        }
    }

    fn state(&self) -> Option<&ExtensionState> {
        self.said.first()
    }

    async fn is(&mut self, state: ExtensionRun) {
        self.until(&format!("{state:?}"), |machine| {
            machine.state().is_some_and(|said| said.state == state)
        })
        .await;
    }

    /// Hands the package over as the server would, in pieces.
    async fn send(&mut self, spec: &ExtensionSpec, bytes: &[u8]) {
        let mut offset = 0usize;
        loop {
            let asked = self.fetches.len();
            self.until("a piece to be asked for", |machine| {
                machine.fetches.len() > asked
                    || machine
                        .fetches
                        .last()
                        .is_some_and(|last| last.2 == offset as u64)
            })
            .await;
            assert_eq!(self.fetches.last().unwrap().2, offset as u64);
            let end = (offset + 700).min(bytes.len());
            self.tell(Command::Chunk {
                id: spec.package.id.clone(),
                version: spec.package.version.clone(),
                offset: offset as u64,
                data: BASE64.encode(&bytes[offset..end]),
                last: end == bytes.len(),
            })
            .await;
            if end == bytes.len() {
                return;
            }
            offset = end;
        }
    }

    /// Says what should be here, and waits for the machine's word on it.
    async fn wants(&mut self, wanted: Vec<ExtensionSpec>) {
        let reports = self.reports;
        self.tell(Command::Extensions(wanted)).await;
        self.until("its word", |machine| machine.reports > reports)
            .await;
    }

    /// A module in place, fetched from the server.
    async fn with_module() -> (Self, ExtensionSpec) {
        Self::with_module_where("approval").await
    }

    async fn with_module_where(ai: &str) -> (Self, ExtensionSpec) {
        let mut machine = Self::new(&format!("signers = [\"{}\"]\nai = \"{ai}\"", key(&SIGNER)));
        let bytes = package(&machine.dir, "0.1.0", MODULE);
        let spec = spec(&bytes, "0.1.0", &SIGNER);
        machine.tell(Command::Extensions(vec![spec.clone()])).await;
        machine.send(&spec, &bytes).await;
        machine.is(ExtensionRun::Ready).await;
        (machine, spec)
    }

    fn home(&self) -> PathBuf {
        self.paths.state.join("extensions/modules/serial")
    }
}

fn ticket(operation: &str, params: Value, ai: bool, approved: bool) -> Ticket {
    Ticket {
        id: Uuid::new_v4(),
        agent: Uuid::nil(),
        node: Uuid::from_u128(3),
        capability: format!("ext.serial.{operation}"),
        actor: TicketActor {
            kind: if ai { ActorKind::Ai } else { ActorKind::Person },
            account: Uuid::from_u128(4),
            username: "olivia".to_owned(),
            session: None,
        },
        approved_by: approved.then(|| Uuid::from_u128(6)),
        approved_by_name: String::new(),
        issued_at: OffsetDateTime::UNIX_EPOCH,
        expires_at: OffsetDateTime::UNIX_EPOCH,
        lock: String::new(),
        action: Action::Extension {
            extension: "serial".to_owned(),
            version: "0.1.0".to_owned(),
            operation: operation.to_owned(),
            target: Target {
                id: Uuid::from_u128(3),
                name: "sensor-7".to_owned(),
                kind: "ext.serial.device".to_owned(),
                attrs: json!({ "port": "/dev/ttyUSB0" }),
            },
            params: params.as_object().unwrap().clone(),
            timeout_seconds: 20,
        },
    }
}

fn why(result: Result<(), Refusal>) -> String {
    match result {
        Ok(()) => "allowed".to_owned(),
        Err(refusal) => {
            assert_eq!(refusal.code, "not_allowed_here");
            refusal.reason
        }
    }
}

#[tokio::test]
async fn a_package_is_unpacked_only_when_this_machine_lists_who_signed_it() {
    let mut machine = Machine::trusting();
    let bytes = package(&machine.dir, "0.1.0", MODULE);

    // Signed by someone this machine's configuration does not name:
    // nothing is fetched, whatever the server says.
    let strangers = spec(&bytes, "0.1.0", &STRANGER);
    machine.tell(Command::Extensions(vec![strangers])).await;
    machine.is(ExtensionRun::Refused).await;
    assert_eq!(machine.state().unwrap().code, "untrusted_signer");

    // Said to be signed by someone it does name, with a signature that
    // is theirs over another package — or over nothing.
    let good = spec(&bytes, "0.1.0", &SIGNER);
    let other = spec(b"another package", "0.1.0", &SIGNER);
    for signature in [
        other.signature.clone(),
        String::new(),
        spec(&bytes, "0.1.0", &STRANGER).signature,
    ] {
        let forged = ExtensionSpec {
            signature,
            ..good.clone()
        };
        machine.wants(vec![forged]).await;
        assert_eq!(machine.state().unwrap().code, "bad_signature");
    }
    assert!(machine.fetches.is_empty(), "nothing was asked for");
    assert!(!machine.home().exists(), "nothing was unpacked");

    // Rightly signed: fetched, and in place.
    machine.tell(Command::Extensions(vec![good.clone()])).await;
    machine.is(ExtensionRun::Fetching).await;
    machine.send(&good, &bytes).await;
    machine.is(ExtensionRun::Ready).await;
    let state = machine.state().unwrap();
    assert!(
        !state.isolated,
        "no helper here: it runs as the agent's user, and says so"
    );
    assert!(machine.home().join("0.1.0/module.sh").exists());
    assert!(machine.home().join("0.1.0/extension.toml").exists());
}

#[tokio::test]
async fn what_arrives_must_be_the_bytes_that_were_signed() {
    let mut machine = Machine::trusting();
    let bytes = package(&machine.dir, "0.1.0", MODULE);
    let good = spec(&bytes, "0.1.0", &SIGNER);
    // The server hands over something else of the same length.
    let mut other = bytes.clone();
    let middle = other.len() / 2;
    other[middle] ^= 0xff;
    machine.tell(Command::Extensions(vec![good.clone()])).await;
    machine.send(&good, &other).await;
    machine.is(ExtensionRun::Failed).await;
    assert!(
        machine
            .state()
            .unwrap()
            .error
            .contains("not the package that was signed")
    );
    assert!(!machine.home().exists(), "nothing was unpacked");

    // Or more than was said.
    machine.tell(Command::Connected).await;
    machine.tell(Command::Extensions(vec![good.clone()])).await;
    let mut longer = bytes.clone();
    longer.extend_from_slice(&[0u8; 2000]);
    machine.is(ExtensionRun::Fetching).await;
    let fetches = machine.fetches.len();
    machine
        .tell(Command::Chunk {
            id: "serial".to_owned(),
            version: "0.1.0".to_owned(),
            offset: 0,
            data: BASE64.encode(&longer),
            last: false,
        })
        .await;
    machine.is(ExtensionRun::Failed).await;
    assert!(machine.state().unwrap().error.contains("not as long"));
    assert_eq!(
        machine.fetches.len(),
        fetches,
        "no more of it was asked for"
    );
    assert!(!machine.home().exists());
}

#[tokio::test]
async fn a_machine_that_takes_packages_by_hand_takes_none_from_the_server() {
    let mut machine = Machine::new("placed_by_hand = true");
    let bytes = package(&machine.dir, "0.1.0", MODULE);
    // Signed by anyone or by nobody: the server's word is not what counts here.
    let named = ExtensionSpec {
        package: Package::of("serial", "0.1.0", &bytes),
        ..ExtensionSpec::default()
    };
    machine.tell(Command::Extensions(vec![named.clone()])).await;
    machine.is(ExtensionRun::Refused).await;
    assert_eq!(machine.state().unwrap().code, "not_placed");
    assert!(machine.fetches.is_empty());

    // Another file under that name is not the one.
    let place = machine.paths.state.join("extensions/serial-0.1.0.tar.gz");
    std::fs::write(&place, package(&machine.dir, "0.1.0", "echo other")).unwrap();
    machine.wants(vec![named.clone()]).await;
    assert_eq!(machine.state().unwrap().code, "not_placed");

    std::fs::write(&place, &bytes).unwrap();
    machine.tell(Command::Extensions(vec![named])).await;
    machine.is(ExtensionRun::Ready).await;
    assert!(machine.fetches.is_empty());
}

#[tokio::test]
async fn what_an_operation_is_comes_from_the_package_and_not_from_the_ticket() {
    let (machine, _) = Machine::with_module().await;
    let modules = machine.handle.modules.clone();
    let allowed = |ticket: Ticket| why(modules.allowed(&ticket));
    let image = json!({ "image": "v2.bin", "speed": "slow" });

    assert_eq!(
        allowed(ticket("flash", image.clone(), false, false)),
        "allowed"
    );
    assert_eq!(
        allowed(ticket("identify", json!({}), false, false)),
        "allowed"
    );

    // Another version, another module, an operation it does not have.
    let mut other = ticket("flash", image.clone(), false, false);
    if let Action::Extension { version, .. } = &mut other.action {
        *version = "0.2.0".to_owned();
    }
    assert!(allowed(other).contains("has version 0.1.0"));
    let mut other = ticket("flash", image.clone(), false, false);
    if let Action::Extension { extension, .. } = &mut other.action {
        *extension = "parallel".to_owned();
    }
    assert!(allowed(other).contains("is not on this machine"));
    assert!(allowed(ticket("reboot", json!({}), false, false)).contains("no operation"));

    // A capability that is another operation's, or the machine's own.
    for capability in ["ext.serial.identify", "exec", "ext.other.flash"] {
        let mut other = ticket("flash", image.clone(), false, false);
        other.capability = capability.to_owned();
        assert!(allowed(other).contains("does not cover"), "{capability}");
    }

    // A node of a kind the operation is not done to.
    let mut other = ticket("flash", image.clone(), false, false);
    if let Action::Extension { target, .. } = &mut other.action {
        target.kind = "server".to_owned();
    }
    assert!(allowed(other).contains("not done to a node of the kind"));

    // What it is told: checked here again, and whole.
    assert!(allowed(ticket("flash", json!({}), false, false)).contains("has to be said"));
    assert!(
        allowed(ticket(
            "flash",
            json!({ "image": "a", "speed": "warp" }),
            false,
            false
        ))
        .contains("one of")
    );
    assert!(
        allowed(ticket(
            "flash",
            json!({ "image": "a", "force": true }),
            false,
            false
        ))
        .contains("not something")
    );
    assert!(
        allowed(ticket("flash", json!({ "image": "a" }), false, false)).contains("not complete")
    );

    // Longer than the module says it takes.
    let mut long = ticket("flash", image.clone(), false, false);
    if let Action::Extension {
        timeout_seconds, ..
    } = &mut long.action
    {
        *timeout_seconds = 21;
    }
    assert!(allowed(long).contains("at most 20 seconds"));

    // An AI: what only reads goes; what changes needs a person's
    // approval here; what the module does not offer an AI never goes.
    assert_eq!(
        allowed(ticket("identify", json!({}), true, false)),
        "allowed"
    );
    assert!(
        allowed(ticket("flash", image.clone(), true, false))
            .contains("only with a person's approval")
    );
    assert_eq!(
        allowed(ticket("flash", image.clone(), true, true)),
        "allowed"
    );
    assert!(allowed(ticket("erase", json!({}), true, true)).contains("not for an AI"));
    assert_eq!(allowed(ticket("erase", json!({}), false, false)), "allowed");
    // The ticket's own claim to be a reading capability changes nothing:
    // `flash` is what the package says it is.
    let mut posing = ticket("flash", image.clone(), true, false);
    posing.capability = "read".to_owned();
    assert_ne!(allowed(posing), "allowed");

    // The machine's own word on how much an AI may do through a module.
    for (ai, identify, flash_approved) in [
        ("off", "lets no AI use a module", "lets no AI use a module"),
        ("read", "allowed", "only what reads"),
        ("full", "allowed", "allowed"),
    ] {
        let (machine, _) = Machine::with_module_where(ai).await;
        let here = machine.handle.modules.clone();
        assert!(
            why(here.allowed(&ticket("identify", json!({}), true, false))).contains(identify),
            "{ai}"
        );
        assert!(
            why(here.allowed(&ticket("flash", image.clone(), true, true))).contains(flash_approved),
            "{ai}"
        );
        assert_eq!(
            why(here.allowed(&ticket("flash", image.clone(), false, false))),
            "allowed",
            "{ai}"
        );
    }
}

#[tokio::test]
async fn a_module_is_started_for_each_thing_asked_told_it_in_one_line_and_heard_out() {
    let (machine, _) = Machine::with_module().await;
    let modules = machine.handle.modules.clone();
    let never = || oneshot::channel::<String>();

    let (_keep, cancelled) = never();
    let result = modules
        .operate(&ticket("identify", json!({}), false, false), cancelled)
        .await;
    assert_eq!(result.outcome, Outcome::Done, "{result:?}");
    assert_eq!(result.reason, "an X-200, firmware 1.4");
    assert_eq!(result.exit_code, Some(0));
    // What it wrote as it went, then what there is to read.
    let lines: Vec<&str> = result.stdout.lines().collect();
    assert_eq!(lines[0], "asking the device");
    assert_eq!(lines[2], "model X-200");
    // Where it ran, as what, and with nothing of the agent's environment.
    let home = machine.home();
    assert!(
        lines[1].contains(&format!("in {}/0.1.0 with serial 0.1.0", home.display())),
        "{}",
        lines[1]
    );
    assert!(lines[1].contains(&format!("home={}", home.display())));
    assert!(lines[1].ends_with("secret=none"), "{}", lines[1]);

    // What it is told: the operation, the node, what was said, who asked.
    let (_keep, cancelled) = never();
    let flash = ticket(
        "flash",
        json!({ "image": "v2.bin", "speed": "fast" }),
        true,
        true,
    );
    let result = modules.operate(&flash, cancelled).await;
    assert_eq!(
        (result.outcome, result.reason.as_str()),
        (Outcome::Done, "flashed")
    );
    let asked: Value =
        serde_json::from_slice(&std::fs::read(home.join("asked.json")).unwrap()).unwrap();
    assert_eq!(
        asked,
        json!({
            "method": "operate",
            "pilottree": 1,
            "operation": "flash",
            "node": {
                "id": "00000000-0000-0000-0000-000000000003", "name": "sensor-7",
                "type": "ext.serial.device", "attrs": { "port": "/dev/ttyUSB0" },
            },
            "params": { "image": "v2.bin", "speed": "fast" },
            "asker": { "kind": "ai", "name": "olivia" },
        })
    );

    // It says what went wrong; or says nothing, and that is a failure too.
    let (_keep, cancelled) = never();
    let bad = ticket(
        "flash",
        json!({ "image": "bad.bin", "speed": "slow" }),
        false,
        false,
    );
    let result = modules.operate(&bad, cancelled).await;
    assert_eq!(result.outcome, Outcome::Failed);
    assert_eq!(result.reason, "the image is not for this device");
    assert_eq!(result.exit_code, Some(3));
    let (_keep, cancelled) = never();
    let result = modules
        .operate(&ticket("erase", json!({}), false, false), cancelled)
        .await;
    assert_eq!(result.outcome, Outcome::Failed);
    assert!(result.reason.contains("without saying how it went"));
    assert_eq!(result.stdout, "nothing to say\n");

    // Stopped when someone says so, with what it had started.
    let slow = ticket(
        "flash",
        json!({ "image": "slow.bin", "speed": "slow" }),
        false,
        false,
    );
    let (stop, cancelled) = never();
    let started = std::time::Instant::now();
    let running = tokio::spawn({
        let modules = modules.clone();
        let slow = slow.clone();
        async move { modules.operate(&slow, cancelled).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop.send("an emergency stop was set".to_owned()).unwrap();
    let result = running.await.unwrap();
    assert_eq!(result.outcome, Outcome::Cancelled);
    assert_eq!(result.reason, "an emergency stop was set");
    assert!(started.elapsed() < Duration::from_secs(10));

    // And when its time is up.
    let mut brief = slow;
    if let Action::Extension {
        timeout_seconds, ..
    } = &mut brief.action
    {
        *timeout_seconds = 1;
    }
    let (_keep, cancelled) = never();
    let result = modules.operate(&brief, cancelled).await;
    assert_eq!(result.outcome, Outcome::TimedOut);
}

#[tokio::test]
async fn a_module_says_what_it_finds_and_only_kinds_of_its_own_are_heard() {
    let (mut machine, _) = Machine::with_module().await;
    machine
        .until("what it finds", |machine| {
            machine.state().is_some_and(|said| !said.found.is_empty())
        })
        .await;
    let found = &machine.state().unwrap().found;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (
            found[0].key.as_str(),
            found[0].kind.as_str(),
            found[0].name.as_str()
        ),
        ("ttyUSB0", "ext.serial.device", "sensor-7")
    );
    assert_eq!(found[0].attrs, json!({ "port": "/dev/ttyUSB0" }));
}

#[tokio::test]
async fn a_module_stays_over_a_restart_is_replaced_by_a_newer_one_and_goes_when_unlisted() {
    let (machine, first) = Machine::with_module().await;
    let settings = format!("signers = [\"{}\"]", key(&SIGNER));
    let home = machine.home();

    // The agent starts again: the module is there before the server says anything.
    let mut machine = machine.again(&settings);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let modules = machine.handle.modules.clone();
    assert_eq!(
        why(modules.allowed(&ticket("identify", json!({}), false, false))),
        "allowed"
    );
    machine.tell(Command::Extensions(vec![first.clone()])).await;
    machine.is(ExtensionRun::Ready).await;
    assert!(
        machine.fetches.is_empty(),
        "what is in place is not fetched again"
    );

    // A newer version takes the older one's place.
    let bytes = package(&machine.dir, "0.2.0", MODULE);
    let second = spec(&bytes, "0.2.0", &SIGNER);
    machine
        .tell(Command::Extensions(vec![second.clone()]))
        .await;
    machine.send(&second, &bytes).await;
    machine
        .until("the newer one", |machine| {
            machine
                .state()
                .is_some_and(|said| said.version == "0.2.0" && said.state == ExtensionRun::Ready)
        })
        .await;
    assert!(home.join("0.2.0/module.sh").exists());
    assert!(
        !home.join("0.1.0").exists(),
        "the older one's files are gone"
    );
    assert!(
        why(modules.allowed(&ticket("identify", json!({}), false, false)))
            .contains("has version 0.2.0")
    );

    // Whoever signed it is taken off this machine's list: it goes as the
    // agent starts, before the server has said anything, and stays gone
    // whatever the server says.
    let mut machine = machine.again(&format!("signers = [\"{}\"]", key(&STRANGER)));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let modules = machine.handle.modules.clone();
    assert!(
        why(modules.allowed(&ticket("identify", json!({}), false, false)))
            .contains("is not on this machine")
    );
    assert!(!home.join("0.2.0").exists());
    machine
        .tell(Command::Extensions(vec![second.clone()]))
        .await;
    machine.is(ExtensionRun::Refused).await;
    assert_eq!(machine.state().unwrap().code, "untrusted_signer");
    assert!(!home.join("0.2.0").exists());
    let modules = machine.handle.modules.clone();
    assert!(
        why(modules.allowed(&ticket("identify", json!({}), false, false)))
            .contains("is not on this machine")
    );

    // And one the server no longer lists.
    let (mut machine, _) = Machine::with_module().await;
    machine.tell(Command::Extensions(Vec::new())).await;
    machine
        .until("nothing listed", |machine| machine.said.is_empty())
        .await;
    assert!(!machine.home().join("0.1.0").exists());
    let modules = machine.handle.modules.clone();
    assert!(
        why(modules.allowed(&ticket("identify", json!({}), false, false)))
            .contains("is not on this machine")
    );
}
