//! The machine's systemd services, as `systemctl` lists them. The program
//! is run with fixed arguments and no shell.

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
            })
        })
        .collect();
    units.sort_by(|a, b| a.name.cmp(&b.name));
    units
}

pub async fn list() -> Found<Unit> {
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
    Found::Ok {
        items: parse(&String::from_utf8_lossy(&output.stdout)),
    }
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
}
