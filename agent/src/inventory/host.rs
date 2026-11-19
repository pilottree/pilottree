//! The machine itself: what it is, how busy, how full. All from `/proc`
//! and `statvfs`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pilottree_proto::inventory::{Disk, Host, Load};

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn first_line(path: impl AsRef<Path>) -> String {
    read(path)
        .and_then(|text| text.lines().next().map(|line| line.trim().to_owned()))
        .unwrap_or_default()
}

/// `KEY=value` or `KEY="value"` of an os-release file.
pub fn os_release_field(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let value = line.strip_prefix(key)?.strip_prefix('=')?;
        Some(value.trim().trim_matches(['"', '\'']).to_owned())
    })
}

pub fn describe(proc_root: &Path, host_root: Option<&Path>) -> Host {
    let root = host_root.unwrap_or(Path::new("/"));
    let os_release = read(root.join("etc/os-release"))
        .or_else(|| read(root.join("usr/lib/os-release")))
        .unwrap_or_default();
    // In a container the kernel's idea of the host name is the container's.
    let hostname = match host_root {
        Some(root) => first_line(root.join("etc/hostname")),
        None => String::new(),
    };
    let hostname = if hostname.is_empty() {
        first_line(proc_root.join("sys/kernel/hostname"))
    } else {
        hostname
    };
    let cpus = read(proc_root.join("stat")).map_or(0, |stat| {
        stat.lines()
            .filter(|line| {
                line.strip_prefix("cpu")
                    .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            })
            .count()
    });
    Host {
        hostname,
        os_name: os_release_field(&os_release, "ID").unwrap_or_default(),
        os_version: os_release_field(&os_release, "VERSION_ID").unwrap_or_default(),
        kernel: first_line(proc_root.join("sys/kernel/osrelease")),
        arch: std::env::consts::ARCH.to_owned(),
        cpus: u32::try_from(cpus).unwrap_or(u32::MAX),
        boot_id: first_line(proc_root.join("sys/kernel/random/boot_id")),
        containerized: host_root.is_some() || Path::new("/.dockerenv").exists(),
        addresses: addresses(proc_root),
    }
}

/// The addresses the machine has, as the kernel lists them: IPv4 from the
/// routing table's local entries, IPv6 from the interfaces' list. Those
/// that reach nothing beyond the machine or its link are left out.
pub fn addresses(proc_root: &Path) -> Vec<String> {
    let mut found = local_v4(&read(proc_root.join("net/fib_trie")).unwrap_or_default());
    found.extend(global_v6(
        &read(proc_root.join("net/if_inet6")).unwrap_or_default(),
    ));
    found.sort();
    found.dedup();
    found
}

/// `|-- 10.0.0.5` followed by `/32 host LOCAL` is an address of the machine.
pub fn local_v4(fib_trie: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut last: Option<std::net::Ipv4Addr> = None;
    for line in fib_trie.lines() {
        let line = line.trim();
        if let Some(address) = line.strip_prefix("|-- ") {
            last = address.parse().ok();
        } else if line.starts_with("/32 host LOCAL")
            && let Some(address) = last.take()
            && !address.is_loopback()
            && !address.is_link_local()
        {
            found.push(address.to_string());
        }
    }
    found
}

/// `20010db8000000000000000000000001 02 40 00 80 eth0`: scope `00` is global.
pub fn global_v6(if_inet6: &str) -> Vec<String> {
    if_inet6
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let hex = fields.next()?;
            let scope = fields.nth(2)?;
            if scope != "00" || hex.len() != 32 {
                return None;
            }
            let bits = u128::from_str_radix(hex, 16).ok()?;
            Some(std::net::Ipv6Addr::from(bits).to_string())
        })
        .collect()
}

/// The processor counters of one reading of `/proc/stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub busy: u64,
    pub total: u64,
}

/// The first line of `/proc/stat`: user nice system idle iowait irq softirq steal.
pub fn parse_cpu(stat: &str) -> Option<CpuTimes> {
    let line = stat.lines().find(|line| line.starts_with("cpu "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|field| field.parse().ok())
        .collect();
    if fields.len() < 4 {
        return None;
    }
    let total: u64 = fields.iter().sum();
    let idle = fields[3] + fields.get(4).copied().unwrap_or(0);
    Some(CpuTimes {
        busy: total.saturating_sub(idle),
        total,
    })
}

/// Percent busy between two readings.
pub fn cpu_percent(before: CpuTimes, after: CpuTimes) -> f32 {
    let total = after.total.saturating_sub(before.total);
    if total == 0 {
        return 0.0;
    }
    let busy = after.busy.saturating_sub(before.busy).min(total);
    #[allow(clippy::cast_precision_loss)]
    let percent = busy as f32 * 100.0 / total as f32;
    percent
}

/// A `Name:  123 kB` field of `/proc/meminfo`, in bytes.
pub fn meminfo_field(meminfo: &str, name: &str) -> u64 {
    meminfo
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix(name)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
        .map_or(0, |kilobytes| kilobytes * 1024)
}

pub fn load(proc_root: &Path, previous: &mut Option<CpuTimes>) -> Load {
    let now = read(proc_root.join("stat")).and_then(|stat| parse_cpu(&stat));
    let cpu_percent = match (*previous, now) {
        (Some(before), Some(after)) => cpu_percent(before, after),
        _ => 0.0,
    };
    *previous = now.or(*previous);
    let loadavg = read(proc_root.join("loadavg")).unwrap_or_default();
    let mut averages = loadavg
        .split_whitespace()
        .map(|field| field.parse::<f32>().unwrap_or(0.0));
    let meminfo = read(proc_root.join("meminfo")).unwrap_or_default();
    let uptime = read(proc_root.join("uptime"))
        .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let uptime_seconds = uptime.max(0.0) as u64;
    Load {
        cpu_percent,
        load1: averages.next().unwrap_or(0.0),
        load5: averages.next().unwrap_or(0.0),
        load15: averages.next().unwrap_or(0.0),
        memory_total: meminfo_field(&meminfo, "MemTotal"),
        memory_available: meminfo_field(&meminfo, "MemAvailable"),
        swap_total: meminfo_field(&meminfo, "SwapTotal"),
        swap_free: meminfo_field(&meminfo, "SwapFree"),
        uptime_seconds,
    }
}

/// File systems that hold someone's data, as opposed to the kernel's views
/// of itself.
const REAL_FILESYSTEMS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "vfat", "exfat",
    "ntfs", "ntfs3", "fuseblk", "nfs", "nfs4", "cifs", "bcachefs",
];

/// One line of a mounts file: device, mount point, file system.
pub fn parse_mounts(mounts: &str) -> Vec<(String, String, String)> {
    let unescape = |field: &str| {
        field
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\134", "\\")
    };
    let mut found: Vec<(String, String, String)> = mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let device = unescape(fields.next()?);
            let mount = unescape(fields.next()?);
            let filesystem = fields.next()?.to_owned();
            REAL_FILESYSTEMS
                .contains(&filesystem.as_str())
                .then_some((device, mount, filesystem))
        })
        .collect();
    // The same device mounted in several places is one disk: the place
    // nearest the root says best where it is.
    found.sort_by(|a, b| (a.1.len(), &a.1).cmp(&(b.1.len(), &b.1)));
    let mut seen = BTreeSet::new();
    found.retain(|(device, _, _)| seen.insert(device.clone()));
    found
}

pub fn disks(proc_root: &Path, host_root: Option<&Path>) -> Vec<Disk> {
    // In a container, the machine's mounts are those of its first process,
    // and its files are under where its root is mounted.
    let mounts = match host_root {
        Some(_) => read(proc_root.join("1/mounts")).or_else(|| read(proc_root.join("self/mounts"))),
        None => read(proc_root.join("self/mounts")),
    };
    let mut disks = Vec::new();
    for (device, mount, filesystem) in parse_mounts(&mounts.unwrap_or_default()) {
        let path = match host_root {
            Some(root) => root.join(mount.trim_start_matches('/')),
            None => PathBuf::from(&mount),
        };
        // A single file bound into a container is not where a disk is.
        if !path.is_dir() {
            continue;
        }
        let Ok(stat) = rustix::fs::statvfs(&path) else {
            continue;
        };
        disks.push(Disk {
            mount,
            device,
            filesystem,
            total: stat.f_blocks.saturating_mul(stat.f_frsize),
            available: stat.f_bavail.saturating_mul(stat.f_frsize),
        });
    }
    disks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processor_time_is_a_difference_between_two_readings() {
        let before = parse_cpu("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n").unwrap();
        assert_eq!(
            before,
            CpuTimes {
                busy: 200,
                total: 1000
            }
        );
        let after = parse_cpu("cpu  150 0 150 1400 300 0 0 0 0 0\n").unwrap();
        // 100 busy out of 1000 more.
        assert!((cpu_percent(before, after) - 10.0).abs() < 0.001);
        // No time passed, or the counters went backwards.
        assert!(cpu_percent(after, after).abs() < f32::EPSILON);
        assert!(cpu_percent(after, before).abs() < f32::EPSILON);
        assert_eq!(parse_cpu("intr 1 2 3\n"), None);
        assert_eq!(parse_cpu("cpu  1 2\n"), None);
    }

    #[test]
    fn memory_is_reported_in_bytes() {
        let meminfo = "MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:   12000000 kB\nSwapTotal: 0 kB\n";
        assert_eq!(meminfo_field(meminfo, "MemTotal"), 16_000_000 * 1024);
        assert_eq!(meminfo_field(meminfo, "MemAvailable"), 12_000_000 * 1024);
        assert_eq!(meminfo_field(meminfo, "SwapTotal"), 0);
        assert_eq!(meminfo_field(meminfo, "SwapFree"), 0);
        // "Mem" is not "MemTotal".
        assert_eq!(meminfo_field(meminfo, "Mem"), 0);
    }

    #[test]
    fn only_file_systems_that_hold_data_are_disks() {
        let mounts = "\
/dev/sda1 /var/snap ext4 rw 0 0
/dev/sda1 / ext4 rw,relatime 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
overlay /var/lib/docker/overlay2/x/merged overlay rw 0 0
/dev/sdb1 /mnt/my\\040data xfs rw 0 0
";
        assert_eq!(
            parse_mounts(mounts),
            [
                ("/dev/sda1".to_owned(), "/".to_owned(), "ext4".to_owned()),
                (
                    "/dev/sdb1".to_owned(),
                    "/mnt/my data".to_owned(),
                    "xfs".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn the_distribution_is_read_from_os_release() {
        let text = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\nID_LIKE=x\n";
        assert_eq!(os_release_field(text, "ID").as_deref(), Some("debian"));
        assert_eq!(os_release_field(text, "VERSION_ID").as_deref(), Some("13"));
        assert_eq!(os_release_field(text, "BUILD_ID"), None);
    }

    /// Against the machine the tests run on: whatever it is, the answers
    /// are plausible.
    #[test]
    fn this_machine_can_be_described() {
        let host = describe(Path::new("/proc"), None);
        assert!(!host.kernel.is_empty());
        assert!(host.cpus >= 1);
        let mut previous = None;
        let first = load(Path::new("/proc"), &mut previous);
        assert!(first.memory_total > 0);
        assert!(first.memory_available <= first.memory_total);
        assert!(previous.is_some());
        let second = load(Path::new("/proc"), &mut previous);
        assert!((0.0..=100.0).contains(&second.cpu_percent));
    }
}
