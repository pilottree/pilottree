//! What is on this machine. Every source is read fresh each time and says
//! either what it found or why it found nothing; none of them changes
//! anything.

mod containers;
mod files;
mod host;
mod ports;
mod proxies;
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
    /// Where reverse proxies' configuration is read from.
    proxies: Vec<PathBuf>,
    /// The directories below which a file may be watched, and the files
    /// the server asked about.
    watch_roots: Vec<PathBuf>,
    watched: Vec<String>,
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
            proxies: config.inventory.nginx.clone(),
            watch_roots: config.inventory.watch.clone(),
            watched: Vec::new(),
        }
    }

    /// The files to report on from now on. Returns whether the list changed.
    pub fn watch(&mut self, mut files: Vec<String>) -> bool {
        files.truncate(pilottree_proto::inventory::MAX_WATCHED);
        let changed = files != self.watched;
        self.watched = files;
        changed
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
                proxies: Found::Off,
                files: Found::Off,
            };
        }
        let containers = match &self.container_socket {
            Some(socket) => containers::list(socket).await,
            None => Found::Off,
        };
        let root = self.host_root.clone().unwrap_or_else(|| PathBuf::from("/"));
        let units = if self.systemd {
            units::list(&root).await
        } else {
            Found::Off
        };
        // Files are read off the thread that talks to the server.
        let (places, roots, watched) = (
            self.proxies.clone(),
            self.watch_roots.clone(),
            self.watched.clone(),
        );
        let (proxies, files) = tokio::task::spawn_blocking(move || {
            (proxies::read(&places), files::states(&roots, &watched))
        })
        .await
        .unwrap_or((Found::Off, Found::Off));
        Inventory {
            at,
            host,
            load,
            disks: host::disks(&self.proc_root, self.host_root.as_deref()),
            ports: ports::listening(&self.proc_root),
            containers,
            units,
            proxies,
            files,
        }
    }
}
