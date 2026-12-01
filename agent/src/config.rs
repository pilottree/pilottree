//! The machine's own configuration: what this agent may do, whatever the
//! server asks. It is read from a file only someone on the machine can
//! change, and the server is told what it says.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pilottree_proto::message::{Limits, UpdateMode};
use pilottree_proto::operation::ExecLimits;
use pilottree_proto::session::{Runtime, SessionLimits};
use serde::Deserialize;

pub const DEFAULT_CONFIG: &str = "/etc/pilottree/agent.toml";
pub const DEFAULT_STATE: &str = "/var/lib/pilottree-agent";
pub const CONFIG_ENV: &str = "PILOTTREE_AGENT_CONFIG";
pub const STATE_ENV: &str = "PILOTTREE_AGENT_STATE";

/// A setting this version does not know is an error: a typo in the file
/// that limits what a server may ask must not pass for a default.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Report only; act on nothing. The default.
    pub observe: bool,
    pub modules: Modules,
    pub inventory: InventoryConfig,
    pub updates: Updates,
    pub connection: Connection,
    pub sessions: Sessions,
    pub secrets: Secrets,
    pub exec: Exec,
    pub browser: Browser,
    pub extensions: Extensions,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Modules {
    pub inventory: bool,
    /// People's sessions run on this machine. Needs `observe = false`.
    pub sessions: bool,
    /// Operations — running a program, reading or writing a file,
    /// controlling a service — are done here when the server asks with a
    /// ticket. Needs `observe = false`.
    pub exec: bool,
    /// People's own browsers run on this machine, a container each.
    /// Needs `observe = false`, a container runtime and an image.
    pub browser: bool,
    /// Extension modules — programs someone else wrote — are run here
    /// when the server asks with a ticket. Needs `observe = false`, and
    /// `[extensions]` to say whose.
    pub extensions: bool,
}

/// Extension modules on this machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Extensions {
    /// The public keys whose packages are run here. A package signed by
    /// anyone else is not unpacked, whatever the server says.
    pub signers: Vec<String>,
    /// Take no package from the server: only what someone put in the
    /// agent's `extensions` directory by hand.
    pub placed_by_hand: bool,
    /// The most an AI may do through a module here.
    pub ai: AiCap,
}

/// People's own browsers on this machine.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Browser {
    /// The image a browser is made from. It must be on the machine
    /// already: the agent fetches none.
    pub image: String,
    /// The most that run at once.
    pub max: u32,
    /// Limits on each, as the container runtime writes them ("2g", "2").
    /// Empty: none.
    pub memory: String,
    pub cpus: String,
    /// Shared memory for each; a browser needs more than a container is
    /// given by default.
    pub shm: String,
    /// The ports their pictures are sent from, one each, UDP and TCP.
    /// People's own browsers must be able to reach them.
    pub ports: String,
    /// The address people's own browsers reach this machine at. Empty:
    /// the browser's software finds out by asking a service on the
    /// internet what address it appears to have.
    pub address: String,
    /// The address of this machine's that those ports are opened on.
    /// Empty: all of them.
    pub bind: String,
    /// The network of the container runtime's that browsers are put on,
    /// by its name: one the machine's owner made, to decide what a
    /// browser can reach. Empty: the runtime's own. `none`: no network
    /// at all, and no port published — a browser that reaches nothing.
    pub network: String,
    /// The size of its screen, and how often it is drawn.
    pub screen: String,
    /// Where in the container the browser keeps what it is signed in to.
    pub profile: String,
    /// The ports, inside the container, of its screen and of the channel
    /// it is driven through.
    pub screen_port: u16,
    pub control_port: u16,
    /// The program in the image that connects its input and output to a
    /// port inside the container; `{port}` is which.
    pub connect: Vec<String>,
}

/// The most an AI may do on a machine, whatever the server's own policy
/// for the node says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiCap {
    /// Nothing an AI asks for is done here.
    Off,
    /// Only what reads.
    Read,
    /// What changes anything must carry a person's approval.
    #[default]
    Approval,
    /// Whatever the ticket allows.
    Full,
}

impl AiCap {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AiCap::Off => "off",
            AiCap::Read => "read",
            AiCap::Approval => "approval",
            AiCap::Full => "full",
        }
    }
}

/// What this machine allows of operations. Nothing the server sends, and
/// no ticket, gets past it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Exec {
    /// The capabilities operations may be done under: `read`, `write`,
    /// `exec`, `service.control`, `deploy.script`.
    pub capabilities: Vec<String>,
    pub ai: AiCap,
    /// The only programs that may be run, each named as a command names
    /// it. Empty: any — the capability `exec` is then the whole gate.
    pub programs: Vec<String>,
    /// Files are read only below these directories, and written only
    /// below those. Empty: nowhere.
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    /// Where a program runs when the operation names no directory.
    /// Empty: the agent's own directory.
    pub cwd: String,
    /// The longest a program may be given.
    pub max_seconds: u32,
    /// What looks after services here and may be told to start, stop or
    /// restart one: `systemd`, `container`.
    pub managers: Vec<String>,
    /// How systemd is asked, for a machine where it is not plain
    /// `systemctl`.
    pub systemctl: Vec<String>,
    pub journalctl: Vec<String>,
}

/// The capabilities an operation can be done under.
pub const OPERATION_CAPABILITIES: [&str; 5] =
    ["read", "write", "exec", "service.control", "deploy.script"];
pub const MANAGERS: [&str; 2] = ["systemd", "container"];

/// How the accounts that have sessions on a machine are kept apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    /// Each account its own Linux user, made by the privileged helper.
    #[default]
    Users,
    /// Every session runs as the agent's own user: for a machine one
    /// person uses. Nothing keeps two accounts apart.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sessions {
    pub isolation: Isolation,
    /// Where the privileged helper listens (`isolation = "users"`).
    pub helper_socket: PathBuf,
    /// Where what a running session needs is kept, in memory only.
    pub runtime_dir: PathBuf,
    /// With `isolation = "none"`: the directory sessions have as their
    /// home. Empty: the home of the agent's own user.
    pub home: String,
    /// Where a session tells the agent what it is doing.
    pub hook_socket: PathBuf,
    /// The kinds of AI runtime offered here: `claude-code`, `codex`, `shell`.
    pub runtimes: Vec<String>,
    /// The ports sessions are given, `first-last`.
    pub ports: String,
    /// How many of them each session gets.
    pub ports_each: u16,
    /// Limits on each session, as systemd writes them: `4G`, `200%`.
    /// Empty: none. In force only where systemd starts the sessions.
    pub memory_max: String,
    pub cpu_max: String,
    pub tasks_max: u32,
    /// A file holding the address of a PostgreSQL in which the agent may
    /// create a database for each session. Empty: sessions get none.
    pub postgres_url_file: String,
    pub network: Network,
    /// Whether a session's working directory is marked as trusted for a
    /// runtime that asks its person before it does anything in a folder
    /// (Claude Code). Then nobody is asked, and what the repository's own
    /// settings for that runtime say — commands it runs by itself among
    /// them — takes effect in the session. Off: the person is asked at the
    /// session's terminal, and a task's session, which has nobody at its
    /// terminal, waits there.
    pub trust_folders: bool,
}

/// How far sessions reach on the network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    /// Whatever the machine reaches.
    #[default]
    Open,
    /// Only what the machine's file lists.
    Limited,
}

/// What sessions may reach on the network. In force only with
/// `isolation = "users"`: it is by a session's Linux user that the kernel
/// tells its packets from anyone else's.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub mode: Reach,
    /// Port 443, anywhere: what an AI runtime needs to reach its provider,
    /// and `git` a forge. With it, a session reaches every web server.
    pub https: bool,
    /// The resolvers sessions may ask. Empty: those `/etc/resolv.conf`
    /// names.
    pub dns: Vec<String>,
    /// What else: an address, a network or a name, with a port or
    /// without — `10.0.0.5:5432`, `10.9.0.0/16`, `git.example.com:22`.
    pub allow: Vec<String>,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            mode: Reach::Open,
            https: true,
            dns: Vec::new(),
            allow: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Secrets {
    pub sops: Sops,
}

/// Secrets kept as files encrypted with SOPS, which this machine can read.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sops {
    /// The directory the files are in. Empty: this backend is off.
    pub dir: String,
    /// The age key that opens them.
    pub age_key_file: String,
    pub program: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InventoryConfig {
    /// The container runtime's API socket: Docker's, or Podman's
    /// (`/run/podman/podman.sock`). Empty: do not look at containers.
    pub container_socket: String,
    /// Whether to list systemd services.
    pub systemd: bool,
    /// When the agent runs in a container: where the machine's own root is
    /// mounted, so that disks and the host's name are the machine's.
    pub host_root: Option<PathBuf>,
    /// Directories (or files) of nginx configuration to read for which
    /// names are passed where: nginx's own `conf.d`, or the `proxy_host`
    /// directory Nginx Proxy Manager writes. Empty: no proxy is looked at.
    pub nginx: Vec<PathBuf>,
    /// Directories below which the server may ask whether a file changed.
    /// Only a fingerprint is ever reported, never what is in the file.
    /// Empty: no file is watched.
    pub watch: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
    /// `off` (the default) or `auto`: whether the server may replace this
    /// program with a signed newer version.
    pub mode: Mode,
    /// Public keys trusted to sign an agent program. Empty: the key this
    /// program's release was signed with — or, for a program built from
    /// source, the key of the server this agent enrolled with.
    pub trusted_keys: Vec<String>,
    /// Take a program signed by the server alone as well: for a server
    /// that hands out agent programs it built itself.
    pub server_key: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Off,
    Auto,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Connection {
    /// An extra certificate authority to trust for the server's TLS, in PEM
    /// — for a server behind a private one.
    pub ca_file: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            observe: true,
            modules: Modules::default(),
            inventory: InventoryConfig::default(),
            updates: Updates::default(),
            connection: Connection::default(),
            sessions: Sessions::default(),
            secrets: Secrets::default(),
            exec: Exec::default(),
            browser: Browser::default(),
            extensions: Extensions::default(),
        }
    }
}

impl Default for Modules {
    fn default() -> Self {
        Self {
            inventory: true,
            sessions: false,
            exec: false,
            browser: false,
            extensions: false,
        }
    }
}

impl Default for Browser {
    fn default() -> Self {
        Self {
            image: String::new(),
            max: 2,
            memory: "2g".to_owned(),
            cpus: "2".to_owned(),
            shm: "2g".to_owned(),
            ports: "52000-52015".to_owned(),
            address: String::new(),
            bind: String::new(),
            network: String::new(),
            screen: "1280x720@30".to_owned(),
            profile: "/home/neko/.config/chromium".to_owned(),
            screen_port: 8080,
            control_port: 9222,
            connect: ["socat", "STDIO", "TCP:127.0.0.1:{port}"]
                .map(str::to_owned)
                .to_vec(),
        }
    }
}

impl Browser {
    /// The first and last port browsers may send their pictures from.
    #[must_use]
    pub fn port_range(&self) -> Option<(u16, u16)> {
        let (first, last) = self.ports.split_once('-')?;
        let first: u16 = first.trim().parse().ok()?;
        let last: u16 = last.trim().parse().ok()?;
        (first >= 1024 && first <= last).then_some((first, last))
    }
}

impl Default for Exec {
    fn default() -> Self {
        Self {
            capabilities: vec!["read".to_owned()],
            ai: AiCap::Approval,
            programs: Vec::new(),
            read_paths: Vec::new(),
            write_paths: Vec::new(),
            cwd: String::new(),
            max_seconds: 600,
            managers: Vec::new(),
            systemctl: vec!["systemctl".to_owned()],
            journalctl: vec!["journalctl".to_owned()],
        }
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            isolation: Isolation::Users,
            helper_socket: PathBuf::from("/run/pilottree-agent-helper/helper.sock"),
            runtime_dir: PathBuf::from("/run/pilottree-sessions"),
            home: String::new(),
            hook_socket: PathBuf::from("/run/pilottree-agent/hook.sock"),
            runtimes: vec!["claude-code".to_owned(), "shell".to_owned()],
            ports: "42000-42999".to_owned(),
            ports_each: 10,
            memory_max: String::new(),
            cpu_max: String::new(),
            tasks_max: 0,
            postgres_url_file: String::new(),
            network: Network::default(),
            trust_folders: false,
        }
    }
}

impl Default for Sops {
    fn default() -> Self {
        Self {
            dir: String::new(),
            age_key_file: String::new(),
            program: "sops".to_owned(),
        }
    }
}

impl Sessions {
    /// The first and last port sessions may be given.
    #[must_use]
    pub fn port_range(&self) -> Option<(u16, u16)> {
        let (first, last) = self.ports.split_once('-')?;
        let first: u16 = first.trim().parse().ok()?;
        let last: u16 = last.trim().parse().ok()?;
        (first >= 1024 && first <= last).then_some((first, last))
    }
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self {
            container_socket: "/var/run/docker.sock".to_owned(),
            systemd: true,
            host_root: None,
            nginx: Vec::new(),
            watch: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("{0} is not usable: {1}")]
    Parse(PathBuf, String),
}

impl Config {
    /// Reads the file. One that does not exist is the default: observe only.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(ConfigError::Read(path.to_owned(), error)),
        };
        Self::parse(&text).map_err(|message| ConfigError::Parse(path.to_owned(), message))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Config = toml::from_str(text).map_err(|error| error.to_string())?;
        for key in &config.updates.trusted_keys {
            if pilottree_proto::decode_key(key).is_none() {
                return Err(format!("updates.trusted_keys: `{key}` is not a public key"));
            }
        }
        let sessions = &config.sessions;
        if sessions.port_range().is_none() {
            return Err(format!(
                "sessions.ports: `{}` is not a range of ports above 1023, like 42000-42999",
                sessions.ports
            ));
        }
        if sessions.ports_each == 0 {
            return Err("sessions.ports_each: a session needs at least one port".to_owned());
        }
        let network = &sessions.network;
        for entry in &network.allow {
            crate::network::parse(entry)
                .map_err(|error| format!("sessions.network.allow: {error}"))?;
        }
        for entry in &network.dns {
            let address = crate::network::parse(entry)
                .map_err(|error| format!("sessions.network.dns: {error}"))?;
            if address.port.is_some() || entry.parse::<std::net::IpAddr>().is_err() {
                return Err(format!(
                    "sessions.network.dns: `{entry}` is not the address of a resolver"
                ));
            }
        }
        if network.mode == Reach::Limited && sessions.isolation == Isolation::None {
            return Err(
                "sessions.network: with isolation = \"none\" every session is the agent's own user, and what a session reaches cannot be told from what the agent reaches"
                    .to_owned(),
            );
        }
        for key in &sessions.runtimes {
            if crate::sessions::runtime::adapter(key).is_none() {
                return Err(format!(
                    "sessions.runtimes: `{key}` is not a kind of runtime this agent knows"
                ));
            }
        }
        for (name, value) in [
            ("memory_max", &sessions.memory_max),
            ("cpu_max", &sessions.cpu_max),
        ] {
            if !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '%' || c == '.')
            {
                return Err(format!("sessions.{name}: `{value}` is not a limit"));
            }
        }
        let exec = &config.exec;
        for capability in &exec.capabilities {
            if !OPERATION_CAPABILITIES.contains(&capability.as_str()) {
                return Err(format!(
                    "exec.capabilities: `{capability}` is not one of {}",
                    OPERATION_CAPABILITIES.join(", ")
                ));
            }
        }
        for manager in &exec.managers {
            if !MANAGERS.contains(&manager.as_str()) {
                return Err(format!(
                    "exec.managers: `{manager}` is not one of {}",
                    MANAGERS.join(", ")
                ));
            }
        }
        for (name, paths) in [
            ("nginx", &config.inventory.nginx),
            ("watch", &config.inventory.watch),
        ] {
            if let Some(path) = paths.iter().find(|path| !path.is_absolute()) {
                return Err(format!(
                    "inventory.{name}: `{}` is not an absolute path",
                    path.display()
                ));
            }
        }
        for (name, paths) in [
            ("read_paths", &exec.read_paths),
            ("write_paths", &exec.write_paths),
        ] {
            if let Some(path) = paths.iter().find(|path| !path.is_absolute()) {
                return Err(format!(
                    "exec.{name}: `{}` is not an absolute path",
                    path.display()
                ));
            }
        }
        if !exec.cwd.is_empty() && !Path::new(&exec.cwd).is_absolute() {
            return Err(format!("exec.cwd: `{}` is not an absolute path", exec.cwd));
        }
        if !(1..=pilottree_proto::operation::MAX_TIMEOUT_SECONDS).contains(&exec.max_seconds) {
            return Err(
                "exec.max_seconds: a program is given at least a second and at most an hour"
                    .to_owned(),
            );
        }
        if exec.programs.iter().any(String::is_empty)
            || exec.systemctl.is_empty()
            || exec.journalctl.is_empty()
        {
            return Err("exec: a program's name cannot be empty".to_owned());
        }
        // `./deploy.sh` would be whatever is called that in the directory
        // a ticket names.
        if let Some(program) = exec
            .programs
            .iter()
            .find(|program| program.contains('/') && !program.starts_with('/'))
        {
            return Err(format!(
                "exec.programs: `{program}` is neither a program's name nor its whole path"
            ));
        }
        if config.modules.exec && config.observe {
            return Err(
                "modules.exec needs `observe = false`: a machine that only reports does nothing it is asked"
                    .to_owned(),
            );
        }
        if config.modules.sessions && config.observe {
            return Err(
                "modules.sessions needs `observe = false`: a machine that only reports runs nothing"
                    .to_owned(),
            );
        }
        let browser = &config.browser;
        if browser.port_range().is_none() {
            return Err(format!(
                "browser.ports: `{}` is not a range of ports above 1023, like 52000-52015",
                browser.ports
            ));
        }
        for (name, value, read) in [
            (
                "memory",
                &browser.memory,
                crate::browser::runtime::bytes(&browser.memory),
            ),
            (
                "shm",
                &browser.shm,
                crate::browser::runtime::bytes(&browser.shm),
            ),
            (
                "cpus",
                &browser.cpus,
                crate::browser::runtime::nano_cpus(&browser.cpus),
            ),
        ] {
            if read.is_none() {
                return Err(format!("browser.{name}: `{value}` is not a limit"));
            }
        }
        // Each of these is put into a container's environment or a path
        // as it stands.
        let plain = |text: &str, also: &str| {
            text.chars()
                .all(|c| c.is_ascii_alphanumeric() || also.contains(c))
        };
        if !plain(&browser.address, ".:-,") {
            return Err(format!(
                "browser.address: `{}` is not an address",
                browser.address
            ));
        }
        if !plain(&browser.bind, ".:") {
            return Err(format!(
                "browser.bind: `{}` is not an address of this machine's",
                browser.bind
            ));
        }
        if !plain(&browser.network, "._-") {
            return Err(format!(
                "browser.network: `{}` is not the name of a network",
                browser.network
            ));
        }
        if !plain(&browser.screen, "x@") || browser.screen.is_empty() {
            return Err(format!(
                "browser.screen: `{}` is not a size like 1280x720@30",
                browser.screen
            ));
        }
        if !Path::new(&browser.profile).is_absolute() || browser.profile.contains(':') {
            return Err(format!(
                "browser.profile: `{}` is not an absolute path",
                browser.profile
            ));
        }
        if browser.connect.is_empty() || browser.connect[0].is_empty() {
            return Err("browser.connect: a program's name cannot be empty".to_owned());
        }
        if config.modules.browser {
            if config.observe {
                return Err(
                    "modules.browser needs `observe = false`: a machine that only reports runs nothing"
                        .to_owned(),
                );
            }
            if browser.image.trim().is_empty() {
                return Err(
                    "modules.browser needs `browser.image`: what a browser is made from".to_owned(),
                );
            }
            if config.inventory.container_socket.trim().is_empty() {
                return Err(
                    "modules.browser needs `inventory.container_socket`: a browser is a container"
                        .to_owned(),
                );
            }
            if browser.max == 0 {
                return Err(
                    "browser.max: a machine that runs browsers runs at least one".to_owned(),
                );
            }
        }
        for key in &config.extensions.signers {
            if pilottree_proto::decode_key(key).is_none() {
                return Err(format!("extensions.signers: `{key}` is not a public key"));
            }
        }
        if config.modules.extensions {
            if config.observe {
                return Err(
                    "modules.extensions needs `observe = false`: a machine that only reports runs nothing"
                        .to_owned(),
                );
            }
            if config.extensions.signers.is_empty() && !config.extensions.placed_by_hand {
                return Err(
                    "modules.extensions needs `extensions.signers` — whose packages are run here — or `extensions.placed_by_hand = true`"
                        .to_owned(),
                );
            }
        }
        Ok(config)
    }

    /// Whether extension modules are run here.
    #[must_use]
    pub fn runs_extensions(&self) -> bool {
        self.modules.extensions && !self.observe
    }

    /// Whether modules here run as users of their own: where accounts
    /// are kept apart and the helper that makes users is there.
    #[must_use]
    pub fn isolates_extensions(&self) -> bool {
        self.sessions.isolation == Isolation::Users && self.sessions.helper_socket.exists()
    }

    /// Whether people's own browsers run here.
    #[must_use]
    pub fn runs_browsers(&self) -> bool {
        self.modules.browser && !self.observe
    }

    /// Whether people's sessions run here.
    #[must_use]
    pub fn hosts_sessions(&self) -> bool {
        self.modules.sessions && !self.observe
    }

    /// Whether operations are done here.
    #[must_use]
    pub fn takes_operations(&self) -> bool {
        self.modules.exec && !self.observe
    }

    /// What the server is told this machine allows.
    #[must_use]
    pub fn limits(&self, can_replace_itself: bool) -> Limits {
        let mut modules = BTreeSet::new();
        if self.modules.inventory {
            modules.insert("inventory".to_owned());
        }
        let sessions = self.hosts_sessions().then(|| {
            modules.insert("sessions".to_owned());
            let users = self.sessions.isolation == Isolation::Users;
            let any_limit = !self.sessions.memory_max.is_empty()
                || !self.sessions.cpu_max.is_empty()
                || self.sessions.tasks_max > 0;
            SessionLimits {
                isolation: if users { "users" } else { "none" }.to_owned(),
                runtimes: self
                    .sessions
                    .runtimes
                    .iter()
                    .filter_map(|key| crate::sessions::runtime::adapter(key))
                    .map(|adapter| Runtime {
                        key: adapter.key().to_owned(),
                        name: adapter.name().to_owned(),
                        machine: crate::runtimes::machine_version(
                            Path::new(crate::runtimes::DIR),
                            adapter.key(),
                        ),
                    })
                    .collect(),
                database: !self.sessions.postgres_url_file.is_empty(),
                secret_backends: if self.secrets.sops.dir.is_empty() {
                    Vec::new()
                } else {
                    vec!["sops".to_owned()]
                },
                limited: users && any_limit && crate::exec::has_systemd(),
            }
        });
        let exec = self.takes_operations().then(|| {
            modules.insert("exec".to_owned());
            ExecLimits {
                capabilities: self.exec.capabilities.iter().cloned().collect(),
                ai: self.exec.ai.as_str().to_owned(),
                managers: self.exec.managers.clone(),
                programs_listed: !self.exec.programs.is_empty(),
            }
        });
        let browsers = self.runs_browsers().then(|| {
            modules.insert("browser".to_owned());
            pilottree_proto::browser::BrowserLimits {
                max: self.browser.max,
                image: self.browser.image.clone(),
                memory: crate::browser::runtime::bytes(&self.browser.memory).unwrap_or(0),
                address: self.browser.address.clone(),
            }
        });
        let extensions = self.runs_extensions().then(|| {
            modules.insert("extensions".to_owned());
            pilottree_proto::extension::ExtensionLimits {
                signers: self.extensions.signers.clone(),
                placed_by_hand: self.extensions.placed_by_hand,
                isolated: self.isolates_extensions(),
            }
        });
        Limits {
            observe: self.observe,
            modules,
            updates: match self.updates.mode {
                Mode::Auto if can_replace_itself => UpdateMode::Auto,
                _ => UpdateMode::Off,
            },
            sessions,
            exec,
            browsers,
            extensions,
        }
    }
}

/// Where the configuration and the agent's own files are.
#[derive(Clone, Debug)]
pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
}

impl Paths {
    #[must_use]
    pub fn from_env() -> Self {
        let var = |name: &str, default: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map_or_else(|| PathBuf::from(default), PathBuf::from)
        };
        Self {
            config: var(CONFIG_ENV, DEFAULT_CONFIG),
            state: var(STATE_ENV, DEFAULT_STATE),
        }
    }
}

/// What the installer writes when there is no configuration yet.
#[must_use]
pub fn template(
    updates: Mode,
    container_socket: Option<&str>,
    sessions: bool,
    exec: bool,
) -> String {
    let mode = match updates {
        Mode::Off => "off",
        Mode::Auto => "auto",
    };
    let socket = container_socket.unwrap_or("");
    let observe = !(sessions || exec);
    format!(
        r#"# PilotTree agent: what this machine allows, whatever the server asks.
# Only someone on this machine can change it; the server is told what it says.

# Report only; act on nothing. Sessions and operations need this to be false.
observe = {observe}

[modules]
inventory = true
# People's sessions run on this machine, each account as a Linux user of
# its own (pt-<name>) made by the privileged helper.
sessions = {sessions}
# Operations are done here when the server asks with a signed ticket:
# running a program, reading or writing a file, controlling a service.
# What exactly is in [exec] below.
exec = {exec}
# People's own browsers run on this machine, a container each, made from
# the image named in [browser] below.
browser = false
# Extension modules — programs someone else wrote, for what PilotTree does
# not know by itself — are run here when the server asks with a signed
# ticket. Whose is in [extensions] below.
extensions = false

[inventory]
# The container runtime's API socket (Docker's, or Podman's
# /run/podman/podman.sock). Empty: do not look at containers.
container_socket = "{socket}"
systemd = true
# Where nginx's configuration is, to learn which names are passed where:
# its own conf.d, or the proxy_host directory Nginx Proxy Manager writes.
nginx = []
# Directories below which the server may ask whether a file has changed
# (it is told a fingerprint, never the content).
watch = []

[updates]
# "off": this program is updated by whoever looks after the machine.
# "auto": the server may replace it with a signed newer version.
mode = "{mode}"
# Public keys trusted to sign an agent program. Empty: the key this
# program's release was signed with (`pt-agent status` names it) — or, for a
# program built from source, the key of the server this agent enrolled with.
trusted_keys = []
# true: a program signed by the server alone is taken too. For a server that
# hands out agent programs it built itself; it also means that whoever takes
# that server over can replace this program.
server_key = false

[sessions]
# "users": each account its own Linux user. "none": every session runs as
# the agent's own user, for a machine one person uses.
isolation = "users"
# The kinds of AI runtime offered here.
runtimes = ["claude-code", "shell"]
# The ports sessions are given, and how many each.
ports = "42000-42999"
ports_each = 10
# Limits on each session, as systemd writes them ("4G", "200%"). Empty: none.
memory_max = ""
cpu_max = ""
tasks_max = 0
# A file holding the address of a PostgreSQL in which the agent may create
# a database for each session (postgres://user:password@host/postgres).
postgres_url_file = ""
# Claude Code asks its person, in a folder it has not been in, whether the
# folder is trusted, and runs nothing until it is answered — so a task's
# session, with nobody at its terminal, does not get going. true: a
# session's working directory is marked as trusted before Claude Code starts
# there. Nobody is asked then, and what the repository's own .claude/
# settings say (commands it runs by itself among them) takes effect.
trust_folders = false

[sessions.network]
# "open": a session reaches whatever this machine reaches. "limited": only
# this machine itself, its resolvers, the PostgreSQL named above, and what
# is listed here; everything else is refused. For sessions' Linux users
# only (isolation = "users"), by nftables, which must be installed. The
# helper reads this when it starts and whenever a session is started.
mode = "open"
# Port 443, anywhere: an AI runtime's provider, a forge over https. With it
# a session reaches every web server there is.
https = true
# The resolvers sessions may ask. Empty: those /etc/resolv.conf names.
dns = []
# What else: an address, a network or a name (looked up when the rules are
# written), with a port or without. ["10.0.0.5:5432", "git.example.com:22"]
allow = []

[secrets.sops]
# A directory of files encrypted with SOPS that this machine can open, and
# the age key that opens them. Empty: sessions here get no secrets.
dir = ""
age_key_file = ""

[exec]
# What may be done here at all, whoever asks and whatever the server
# allows: "read" (files and logs), "write" (files), "exec" (programs),
# "service.control" (start, stop, restart), "deploy.script" (a node's own
# deployment commands). Everything is done as this agent's own user: what
# that user can reach is the rest of the limit, and yours to give.
capabilities = ["read"]
# The most an AI may do here: "off", "read", "approval" (what changes
# anything must carry a person's approval), "full".
ai = "approval"
# The only programs that may be run. Empty: any.
programs = []
# Files are read only below these, and written only below those.
read_paths = ["/var/log"]
write_paths = []
# The longest a program may run, in seconds.
max_seconds = 600
# What may be told to start, stop or restart a service: "systemd",
# "container" (through the socket named in [inventory]).
managers = []
# How systemd is asked. The agent can never gain privileges (so `sudo`
# is of no use here): let its user manage a unit with a polkit rule.
systemctl = ["systemctl"]
journalctl = ["journalctl"]

[browser]
# The image a person's browser is made from (deploy/browser in PilotTree's
# repository builds one). It must be on this machine: the agent fetches none.
image = ""
# The most that run at once, and what each may use ("2g", "2"; empty: no
# limit). A browser with a picture sent from it takes about a gigabyte.
max = 2
memory = "2g"
cpus = "2"
shm = "2g"
# The ports their pictures are sent from, one each (UDP and TCP), and the
# address people's own browsers reach this machine at. Both must be open
# to them: the picture does not pass through PilotTree's server.
ports = "52000-52015"
address = ""
# The address of this machine's the ports are opened on — a VPN's, say.
# Empty: all of them.
bind = ""
# A network of the container runtime's to put browsers on, by its name:
# yours to make, to decide what a browser can reach. Empty: the runtime's own.
network = ""
screen = "1280x720@30"

[extensions]
# The public keys whose packages are run here. The server cannot have a
# package signed by anyone else run on this machine.
signers = []
# true: take no package from the server at all. A module is used only
# when someone has put its package, the very file the server names, in
# the agent's own `extensions` directory.
placed_by_hand = false
# The most an AI may do through a module here: "off", "read" (only
# operations the module's own description says only read), "approval",
# "full".
ai = "approval"
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_configured_means_observe_only_and_no_updates() {
        let config = Config::parse("").unwrap();
        assert_eq!(config, Config::default());
        assert!(config.observe);
        let limits = config.limits(true);
        assert!(limits.observe);
        assert_eq!(limits.updates, UpdateMode::Off);
        assert_eq!(
            limits.modules.into_iter().collect::<Vec<_>>(),
            ["inventory"]
        );
    }

    #[test]
    fn browsers_run_only_where_the_machine_says_so_and_says_from_what() {
        // As installed: none, and the server is told none.
        let installed = Config::parse(&template(Mode::Off, None, true, true)).unwrap();
        assert!(!installed.runs_browsers());
        assert!(installed.limits(true).browsers.is_none());
        assert!(!installed.limits(true).modules.contains("browser"));
        assert_eq!(installed.browser.image, "");
        assert_eq!(installed.browser.connect[0], "socat");

        let on = |rest: &str| {
            Config::parse(&format!(
                "observe = false\n[modules]\nbrowser = true\n[inventory]\ncontainer_socket = \"/var/run/docker.sock\"\n[browser]\n{rest}"
            ))
        };
        let config =
            on("image = \"pilottree-browser:1\"\nmax = 3\naddress = \"203.0.113.7\"").unwrap();
        assert!(config.runs_browsers());
        let limits = config.limits(true);
        assert!(limits.modules.contains("browser"));
        let browsers = limits.browsers.unwrap();
        assert_eq!(
            (browsers.max, browsers.image.as_str()),
            (3, "pilottree-browser:1")
        );
        assert_eq!(browsers.memory, 2 << 30);
        assert_eq!(browsers.address, "203.0.113.7");
        assert_eq!(config.browser.port_range(), Some((52000, 52015)));

        // Not from nothing, not on a machine that only reports, not
        // without a runtime to make containers with.
        assert!(on("").unwrap_err().contains("browser.image"));
        assert!(
            Config::parse("[modules]\nbrowser = true\n[browser]\nimage = \"x\"")
                .unwrap_err()
                .contains("observe = false")
        );
        assert!(
            Config::parse("observe = false\n[modules]\nbrowser = true\n[inventory]\ncontainer_socket = \"\"\n[browser]\nimage = \"x\"")
                .unwrap_err()
                .contains("container_socket")
        );
        // What goes into a container's making is what it looks like.
        for (wrong, named) in [
            ("image = \"x\"\nmemory = \"a lot\"", "browser.memory"),
            ("image = \"x\"\nports = \"80-90\"", "browser.ports"),
            (
                "image = \"x\"\naddress = \"1.2.3.4 -e X=1\"",
                "browser.address",
            ),
            ("image = \"x\"\nbind = \"0.0.0.0; rm\"", "browser.bind"),
            ("image = \"x\"\nnetwork = \"a b\"", "browser.network"),
            (
                "image = \"x\"\nscreen = \"big\\nNEKO_X=1\"",
                "browser.screen",
            ),
            (
                "image = \"x\"\nprofile = \"relative/path\"",
                "browser.profile",
            ),
            ("image = \"x\"\nmax = 0", "browser.max"),
            ("image = \"x\"\nconnect = []", "browser.connect"),
        ] {
            let refused = on(wrong).unwrap_err();
            assert!(refused.contains(named), "{wrong}: {refused}");
        }
    }

    #[test]
    fn what_the_installer_writes_is_read_back() {
        let config = Config::parse(&template(
            Mode::Auto,
            Some("/run/podman/podman.sock"),
            false,
            false,
        ))
        .unwrap();
        assert_eq!(config.updates.mode, Mode::Auto);
        assert_eq!(config.inventory.container_socket, "/run/podman/podman.sock");
        assert!(config.observe);
        let config = Config::parse(&template(Mode::Off, None, false, false)).unwrap();
        assert_eq!(config.updates.mode, Mode::Off);
        assert_eq!(config.inventory.container_socket, "");
        assert!(!config.hosts_sessions());
        assert!(!config.takes_operations());
        let config = Config::parse(&template(Mode::Off, None, true, false)).unwrap();
        assert!(!config.observe);
        assert!(config.hosts_sessions());
        assert!(!config.takes_operations());
        assert_eq!(config.sessions, Sessions::default());
        // Operations, as installed: reading logs, an AI only with approval.
        let config = Config::parse(&template(Mode::Off, None, false, true)).unwrap();
        assert!(!config.observe);
        assert!(config.takes_operations() && !config.hosts_sessions());
        assert_eq!(config.exec.capabilities, ["read"]);
        assert_eq!(config.exec.ai, AiCap::Approval);
        assert_eq!(config.exec.read_paths, [PathBuf::from("/var/log")]);
        assert!(config.exec.write_paths.is_empty() && config.exec.managers.is_empty());
    }

    #[test]
    fn a_setting_that_is_not_one_is_an_error() {
        for bad in [
            "observ = false",
            "[modules]\nexec = true",
            "[updates]\nmode = \"always\"",
            "[updates]\ntrusted_keys = [\"not a key\"]",
            // Whatever is called that in the directory a ticket names.
            "[exec]\nprograms = [\"./deploy.sh\"]",
            "[exec]\nprograms = [\"bin/deploy\"]",
            "[inventory]\ndocker = true",
            "observe = \"no\"",
            "[sessions]\nisolation = \"containers\"",
            "[sessions]\nports = \"80-90\"",
            "[sessions]\nports = \"43000-42000\"",
            "[sessions]\nruntimes = [\"hal-9000\"]",
            "[sessions]\nmemory_max = \"4G; reboot\"",
            // Sessions on a machine that only reports: one of the two is a mistake.
            "[modules]\nsessions = true",
            "[exec]\ncapabilities = [\"root\"]",
            "[exec]\nai = \"always\"",
            "[exec]\nmanagers = [\"kubernetes\"]",
            "[exec]\nread_paths = [\"var/log\"]",
            "[exec]\nmax_seconds = 0",
            "[exec]\nmax_seconds = 86400",
            "[exec]\nsystemctl = []",
            "[exec]\nanything = true",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_sessions_reach_is_open_unless_the_machine_says_otherwise() {
        let installed = Config::parse(&template(Mode::Off, None, true, true)).unwrap();
        assert_eq!(installed.sessions.network, Network::default());
        assert_eq!(installed.sessions.network.mode, Reach::Open);
        assert!(installed.sessions.network.https);

        let limited = Config::parse(
            "[sessions.network]\nmode = \"limited\"\nhttps = false\ndns = [\"10.0.0.2\", \"fd00::53\"]\n\
             allow = [\"10.0.0.5:5432\", \"git.example.com:22\", \"10.9.0.0/16\", \"[fd00::7]:22\"]",
        )
        .unwrap()
        .sessions
        .network;
        assert_eq!(limited.mode, Reach::Limited);
        assert!(!limited.https);
        assert_eq!((limited.dns.len(), limited.allow.len()), (2, 4));

        for (wrong, about) in [
            // An entry that names nothing, where it is.
            (
                "[sessions.network]\nallow = [\"not an address\"]",
                "sessions.network.allow",
            ),
            // A resolver is an address: not a name, a network, or a port.
            (
                "[sessions.network]\ndns = [\"resolver.example.com\"]",
                "sessions.network.dns",
            ),
            (
                "[sessions.network]\ndns = [\"10.0.0.2:53\"]",
                "sessions.network.dns",
            ),
            (
                "[sessions.network]\ndns = [\"10.0.0.0/8\"]",
                "sessions.network.dns",
            ),
            // Without a user of its own, a session's packets are the agent's.
            (
                "[sessions]\nisolation = \"none\"\n[sessions.network]\nmode = \"limited\"",
                "isolation",
            ),
            ("[sessions.network]\nmode = \"closed\"", "mode"),
            ("[sessions.network]\nports = [22]", "ports"),
        ] {
            let error = Config::parse(wrong).unwrap_err();
            assert!(error.contains(about), "{wrong}: {error}");
        }
        // A machine one person uses, open as installed: nothing to refuse.
        assert!(Config::parse("[sessions]\nisolation = \"none\"").is_ok());
    }

    #[test]
    fn a_sessions_folder_is_trusted_for_nobody_unless_the_machine_says_so() {
        let installed = Config::parse(&template(Mode::Off, None, true, true)).unwrap();
        assert!(!installed.sessions.trust_folders);
        assert!(!Config::parse("").unwrap().sessions.trust_folders);
        let said = Config::parse(
            "observe = false\n[modules]\nsessions = true\n[sessions]\ntrust_folders = true",
        )
        .unwrap();
        assert!(said.sessions.trust_folders);
    }

    #[test]
    fn sessions_are_reported_only_where_the_machine_hosts_them() {
        let limits = Config::parse("").unwrap().limits(true);
        assert!(limits.sessions.is_none());
        assert!(!limits.modules.contains("sessions"));

        let text = "observe = false\n[modules]\nsessions = true\n[sessions]\nisolation = \"none\"\nruntimes = [\"shell\"]\n[secrets.sops]\ndir = \"/etc/pilottree/secrets\"";
        let limits = Config::parse(text).unwrap().limits(true);
        assert!(limits.modules.contains("sessions"));
        let sessions = limits.sessions.unwrap();
        assert_eq!(sessions.isolation, "none");
        assert_eq!(sessions.runtimes.len(), 1);
        assert_eq!(sessions.runtimes[0].key, "shell");
        assert!(!sessions.database);
        assert_eq!(sessions.secret_backends, ["sops"]);
        // Limits are only claimed where something enforces them.
        assert!(!sessions.limited);
    }

    #[test]
    fn operations_are_reported_only_where_the_machine_takes_them() {
        let limits = Config::parse("").unwrap().limits(true);
        assert!(limits.exec.is_none());
        assert!(!limits.modules.contains("exec"));
        // Configured but switched off: not reported, not done.
        let limits = Config::parse("[exec]\ncapabilities = [\"exec\"]")
            .unwrap()
            .limits(true);
        assert!(limits.exec.is_none());

        let text = "observe = false\n[modules]\nexec = true\n[exec]\ncapabilities = [\"read\", \"exec\"]\nai = \"read\"\nprograms = [\"docker\"]\nmanagers = [\"container\"]";
        let limits = Config::parse(text).unwrap().limits(true);
        assert!(limits.modules.contains("exec"));
        let exec = limits.exec.unwrap();
        assert_eq!(
            exec.capabilities.into_iter().collect::<Vec<_>>(),
            ["exec", "read"]
        );
        assert_eq!(exec.ai, "read");
        assert_eq!(exec.managers, ["container"]);
        assert!(exec.programs_listed);
    }

    #[test]
    fn updates_are_reported_off_when_the_program_cannot_replace_itself() {
        let config = Config::parse("[updates]\nmode = \"auto\"").unwrap();
        assert_eq!(config.limits(true).updates, UpdateMode::Auto);
        assert_eq!(config.limits(false).updates, UpdateMode::Off);
    }
}
