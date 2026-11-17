//! What is on this machine. Every source is read fresh each time and says
//! either what it found or why it found nothing; none of them changes
//! anything.

mod containers;
mod host;
mod ports;
mod units;

use std::path::PathBuf;

use pilottree_proto::inventory::{Found, Host, Inventory, Load};
use time::OffsetDateTime;

use crate::config::Config;

/// Reads the machine. Keeps the previous processor counters, since "how
/// busy" is a difference between two readings.
pub struct Collector {
    proc_root: PathBuf,
    host_root: Option<PathBuf>,
    container_socket: Option<PathBuf>,
    systemd: bool,
    enabled: bool,
    cpu: Option<host::CpuTimes>,
}

impl Collector {
    #[must_use]
    pub fn new(config: &Config) -> Self {
        let socket = config.inventory.container_socket.trim();
        Self {
            proc_root: PathBuf::from("/proc"),
            host_root: config.inventory.host_root.clone(),
            container_socket: (!socket.is_empty()).then(|| PathBuf::from(socket)),
            systemd: config.inventory.systemd,
            enabled: config.modules.inventory,
            cpu: None,
        }
    }

    #[must_use]
    pub fn host(&self) -> Host {
        host::describe(&self.proc_root, self.host_root.as_deref())
    }

    /// How busy the machine is, since the last time this was asked.
    pub fn load(&mut self) -> Load {
        host::load(&self.proc_root, &mut self.cpu)
    }

    /// The whole picture. With the inventory module off, only what the
    /// machine is and how busy.
    pub async fn collect(&mut self) -> Inventory {
        let at = OffsetDateTime::now_utc();
        let host = self.host();
        let load = self.load();
        if !self.enabled {
            return Inventory {
                at,
                host,
                load,
                disks: Vec::new(),
                ports: Found::Off,
                containers: Found::Off,
                units: Found::Off,
            };
        }
        let containers = match &self.container_socket {
            Some(socket) => containers::list(socket).await,
            None => Found::Off,
        };
        let units = if self.systemd {
            units::list().await
        } else {
            Found::Off
        };
        Inventory {
            at,
            host,
            load,
            disks: host::disks(&self.proc_root, self.host_root.as_deref()),
            ports: ports::listening(&self.proc_root),
            containers,
            units,
        }
    }
}
