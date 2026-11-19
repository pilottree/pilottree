//! The machine's systemd services, as `systemctl` lists them. The program
//! is run with fixed arguments and no shell.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use pilottree_proto::inventory::{Found, Unit};
use tokio::process::Command;

const TIMEOUT: Duration = Duration::from_secs(15);

/// `ssh.service loaded active running OpenBSD Secure Shell server`
pub fn parse(listing: &str) -> Vec<Unit> {
    let mut units: Vec<Unit> = listing
        .lines()
        .filter_map(|line| {
            // A failed unit is marked with a bullet in the first column.
            let line = line.trim_start_matches(['●', '*', '×', ' ']);
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            let load = fields.next()?;
            let active = fields.next()?;
            let sub = fields.next()?;
            name.ends_with(".service").then(|| Unit {
                name: name.to_owned(),
                load: load.to_owned(),
                active: active.to_owned(),
                sub: sub.to_owned(),
                description: fields.collect::<Vec<_>>().join(" "),
                local: false,
            })
        })
        .collect();
    units.sort_by(|a, b| a.name.cmp(&b.name));
    units
}

/// Whether a unit is the machine's own: its file is in the directory for
/// what an administrator adds, and is not a name for a packaged one (or
/// for nothing, which is how a unit is masked).
#[must_use]
pub fn local(root: &Path, name: &str) -> bool {
    // An instance of a template is the template's.
    let file = match name.split_once('@') {
        Some((template, rest)) => {
            let suffix = rest.rsplit_once('.').map_or("", |(_, suffix)| suffix);
            format!("{template}@.{suffix}")
        }
        None => name.to_owned(),
    };
    let path = root.join("etc/systemd/system").join(file);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::read_link(&path).is_ok_and(|to| {
            !(to.starts_with("/usr/lib") || to.starts_with("/lib") || to == Path::new("/dev/null"))
        }),
        Ok(meta) => meta.is_file(),
        Err(_) => false,
    }
}

/// The services, each marked as the machine's own or a package's. `root`:
/// where the machine's own root is, as this program sees it.
pub async fn list(root: &Path) -> Found<Unit> {
    let unavailable = |reason: String| Found::Unavailable { reason };
    let mut command = Command::new("systemctl");
    command
        .args([
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--no-pager",
            "--plain",
        ])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return unavailable("systemctl is not on this machine".to_owned());
        }
        Err(error) => return unavailable(format!("systemctl could not be run: {error}")),
    };
    let output = match tokio::time::timeout(TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => return unavailable(format!("systemctl could not be run: {error}")),
        Err(_) => return unavailable("systemctl did not answer in time".to_owned()),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr
            .lines()
            .next()
            .unwrap_or("systemctl failed")
            .trim()
            .to_owned();
        return unavailable(reason);
    }
    let mut items = parse(&String::from_utf8_lossy(&output.stdout));
    for unit in &mut items {
        unit.local = local(root, &unit.name);
    }
    Found::Ok { items }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_is_read_line_by_line() {
        let listing = "\
ssh.service                loaded    active   running OpenBSD Secure Shell server
● backup.service           loaded    failed   failed  Nightly backup
cron.service               loaded    active   running Regular background program processing daemon
display-manager.service    not-found inactive dead    display-manager.service
dev-sda1.device            loaded    active   plugged disk

2 loaded units listed.
";
        let units = parse(listing);
        assert_eq!(
            units
                .iter()
                .map(|unit| unit.name.as_str())
                .collect::<Vec<_>>(),
            [
                "backup.service",
                "cron.service",
                "display-manager.service",
                "ssh.service"
            ]
        );
        assert_eq!(units[0].active, "failed");
        assert_eq!(units[0].description, "Nightly backup");
        assert_eq!(units[2].load, "not-found");
        assert_eq!(units[3].description, "OpenBSD Secure Shell server");
    }

    #[test]
    fn a_unit_is_the_machines_own_when_its_file_was_put_there() {
        let root = std::env::temp_dir().join(format!("pt-units-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("etc/systemd/system");
        std::fs::create_dir_all(dir.join("multi-user.target.wants")).unwrap();
        std::fs::write(dir.join("shop.service"), "[Service]\n").unwrap();
        std::fs::write(dir.join("worker@.service"), "[Service]\n").unwrap();
        let link = std::os::unix::fs::symlink;
        // Another name for a packaged unit, a masked one, one that is only enabled.
        link(
            "/usr/lib/systemd/system/ssh.service",
            dir.join("sshd.service"),
        )
        .unwrap();
        link("/dev/null", dir.join("masked.service")).unwrap();
        link(
            "/usr/lib/systemd/system/cron.service",
            dir.join("multi-user.target.wants/cron.service"),
        )
        .unwrap();
        link("/opt/app/app.service", dir.join("app.service")).unwrap();
        for (name, own) in [
            ("shop.service", true),
            ("worker@3.service", true),
            ("app.service", true),
            ("sshd.service", false),
            ("masked.service", false),
            ("cron.service", false),
            ("nothing.service", false),
        ] {
            assert_eq!(local(&root, name), own, "{name}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
