//! What an agent reports about its machine: a whole picture each time,
//! never a difference, so that a report lost on the way costs nothing.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// What a machine is. Changes rarely.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    pub hostname: String,
    /// `ID` and `VERSION_ID` of os-release, or what `uname` would say.
    pub os_name: String,
    pub os_version: String,
    pub kernel: String,
    /// `x86_64`, `aarch64`.
    pub arch: String,
    pub cpus: u32,
    /// Changes when the machine restarts.
    pub boot_id: String,
    /// Whether the agent runs in a container and sees the machine through it.
    pub containerized: bool,
}

/// How busy the machine is right now.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Load {
    /// 0 to 100, over all processors, since the previous report.
    pub cpu_percent: f32,
    pub load1: f32,
    pub load5: f32,
    pub load15: f32,
    pub memory_total: u64,
    /// What a new program could get without swapping.
    pub memory_available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
    pub uptime_seconds: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Disk {
    pub mount: String,
    pub device: String,
    pub filesystem: String,
    pub total: u64,
    pub available: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Port {
    /// `tcp` or `udp`.
    pub protocol: String,
    /// The address listened on; `0.0.0.0` and `::` mean every interface.
    pub address: String,
    pub port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// `running`, `exited`, `restarting`, …
    pub state: String,
    /// The runtime's own words: `Up 6 days (healthy)`.
    pub status: String,
    /// What the container publishes on the host.
    pub ports: Vec<PublishedPort>,
    /// The compose project and service it belongs to, if it says.
    pub project: Option<String>,
    pub service: Option<String>,
    pub created: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublishedPort {
    pub protocol: String,
    pub host_address: String,
    pub host_port: u16,
    pub container_port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Unit {
    pub name: String,
    pub description: String,
    /// `loaded`, `not-found`, `masked`.
    pub load: String,
    /// `active`, `inactive`, `failed`, …
    pub active: String,
    /// `running`, `exited`, `dead`, …
    pub sub: String,
}

/// What one way of looking found: the items, or why there are none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Found<T> {
    Ok {
        items: Vec<T>,
    },
    /// Tried and failed: no socket, no permission, no such tool.
    Unavailable {
        reason: String,
    },
    /// Switched off in the machine's own configuration.
    #[default]
    Off,
}

impl<T> Found<T> {
    #[must_use]
    pub fn items(&self) -> &[T] {
        match self {
            Found::Ok { items } => items,
            _ => &[],
        }
    }
}

/// The whole picture.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    #[serde(default)]
    pub host: Host,
    #[serde(default)]
    pub load: Load,
    #[serde(default)]
    pub disks: Vec<Disk>,
    #[serde(default)]
    pub ports: Found<Port>,
    #[serde(default)]
    pub containers: Found<Container>,
    #[serde(default)]
    pub units: Found<Unit>,
}

/// More than this of anything is not a report, it is a mistake or an attack;
/// the server keeps the first so many and says that it cut.
pub const MAX_ITEMS: usize = 5000;
/// The longest text kept from a report.
pub const MAX_TEXT: usize = 512;

fn clip(text: &mut String) {
    if text.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
}

fn clip_found<T>(found: &mut Found<T>, each: impl Fn(&mut T)) -> bool {
    match found {
        Found::Ok { items } => {
            let cut = items.len() > MAX_ITEMS;
            items.truncate(MAX_ITEMS);
            items.iter_mut().for_each(each);
            cut
        }
        Found::Unavailable { reason } => {
            clip(reason);
            false
        }
        Found::Off => false,
    }
}

impl Inventory {
    /// Bounds a report that came from outside: nothing an agent says is
    /// stored at whatever length it chose. Returns whether anything was cut.
    pub fn bound(&mut self) -> bool {
        let host = &mut self.host;
        for text in [
            &mut host.hostname,
            &mut host.os_name,
            &mut host.os_version,
            &mut host.kernel,
            &mut host.arch,
            &mut host.boot_id,
        ] {
            clip(text);
        }
        let mut cut = self.disks.len() > MAX_ITEMS;
        self.disks.truncate(MAX_ITEMS);
        for disk in &mut self.disks {
            clip(&mut disk.mount);
            clip(&mut disk.device);
            clip(&mut disk.filesystem);
        }
        cut |= clip_found(&mut self.ports, |port| {
            clip(&mut port.protocol);
            clip(&mut port.address);
        });
        cut |= clip_found(&mut self.containers, |container| {
            clip(&mut container.id);
            clip(&mut container.name);
            clip(&mut container.image);
            clip(&mut container.state);
            clip(&mut container.status);
            container.ports.truncate(256);
            for port in &mut container.ports {
                clip(&mut port.protocol);
                clip(&mut port.host_address);
            }
            container.project.iter_mut().for_each(clip);
            container.service.iter_mut().for_each(clip);
        });
        cut |= clip_found(&mut self.units, |unit| {
            clip(&mut unit.name);
            clip(&mut unit.description);
            clip(&mut unit.load);
            clip(&mut unit.active);
            clip(&mut unit.sub);
        });
        cut
    }
}
