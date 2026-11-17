//! The machine's own configuration: what this agent may do, whatever the
//! server asks. It is read from a file only someone on the machine can
//! change, and the server is told what it says.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pilottree_proto::message::{Limits, UpdateMode};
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
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Modules {
    pub inventory: bool,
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
    /// `off` (the default) or `auto`: whether the server may replace this
    /// program with a signed newer version.
    pub mode: Mode,
    /// Public keys trusted to sign an agent program. Empty: the key of the
    /// server this agent enrolled with.
    pub trusted_keys: Vec<String>,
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
        }
    }
}

impl Default for Modules {
    fn default() -> Self {
        Self { inventory: true }
    }
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self {
            container_socket: "/var/run/docker.sock".to_owned(),
            systemd: true,
            host_root: None,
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
        Ok(config)
    }

    /// What the server is told this machine allows.
    #[must_use]
    pub fn limits(&self, can_replace_itself: bool) -> Limits {
        let mut modules = BTreeSet::new();
        if self.modules.inventory {
            modules.insert("inventory".to_owned());
        }
        Limits {
            observe: self.observe,
            modules,
            updates: match self.updates.mode {
                Mode::Auto if can_replace_itself => UpdateMode::Auto,
                _ => UpdateMode::Off,
            },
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
pub fn template(updates: Mode, container_socket: Option<&str>) -> String {
    let mode = match updates {
        Mode::Off => "off",
        Mode::Auto => "auto",
    };
    let socket = container_socket.unwrap_or("");
    format!(
        r#"# PilotTree agent: what this machine allows, whatever the server asks.
# Only someone on this machine can change it; the server is told what it says.

# Report only; act on nothing.
observe = true

[modules]
inventory = true

[inventory]
# The container runtime's API socket (Docker's, or Podman's
# /run/podman/podman.sock). Empty: do not look at containers.
container_socket = "{socket}"
systemd = true

[updates]
# "off": this program is updated by whoever looks after the machine.
# "auto": the server may replace it with a signed newer version.
mode = "{mode}"
# Public keys trusted to sign an agent program. Empty: the key of the server
# this agent enrolled with.
trusted_keys = []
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
    fn what_the_installer_writes_is_read_back() {
        let config = Config::parse(&template(Mode::Auto, Some("/run/podman/podman.sock"))).unwrap();
        assert_eq!(config.updates.mode, Mode::Auto);
        assert_eq!(config.inventory.container_socket, "/run/podman/podman.sock");
        assert!(config.observe);
        let config = Config::parse(&template(Mode::Off, None)).unwrap();
        assert_eq!(config.updates.mode, Mode::Off);
        assert_eq!(config.inventory.container_socket, "");
    }

    #[test]
    fn a_setting_that_is_not_one_is_an_error() {
        for bad in [
            "observ = false",
            "[modules]\nexec = true",
            "[updates]\nmode = \"always\"",
            "[updates]\ntrusted_keys = [\"not a key\"]",
            "[inventory]\ndocker = true",
            "observe = \"no\"",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn updates_are_reported_off_when_the_program_cannot_replace_itself() {
        let config = Config::parse("[updates]\nmode = \"auto\"").unwrap();
        assert_eq!(config.limits(true).updates, UpdateMode::Auto);
        assert_eq!(config.limits(false).updates, UpdateMode::Off);
    }
}
