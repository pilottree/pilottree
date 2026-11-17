//! Putting the agent on a machine as a service, and taking it off again.
//! Both are done by the machine's administrator, as root, and say what
//! they did.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{self, Mode};

pub const USER: &str = "pt-agent";
pub const UNIT: &str = "pilottree-agent.service";

pub struct Options {
    pub updates: Mode,
    /// Let the agent's user read the container runtime's socket.
    pub containers: bool,
    /// Everything is placed under this directory instead of `/`, and the
    /// service is not registered. For packaging and for tests.
    pub root: Option<PathBuf>,
}

/// Where things go.
pub struct Layout {
    pub program_dir: PathBuf,
    pub program: PathBuf,
    pub link: PathBuf,
    pub config: PathBuf,
    pub state: PathBuf,
    pub unit: PathBuf,
}

impl Layout {
    #[must_use]
    pub fn under(root: Option<&Path>) -> Self {
        let at = |path: &str| match root {
            Some(root) => root.join(path.trim_start_matches('/')),
            None => PathBuf::from(path),
        };
        Self {
            program_dir: at("/opt/pilottree-agent"),
            program: at("/opt/pilottree-agent/pt-agent"),
            link: at("/usr/local/bin/pt-agent"),
            config: at(config::DEFAULT_CONFIG),
            state: at(config::DEFAULT_STATE),
            unit: at("/etc/systemd/system").join(UNIT),
        }
    }
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|error| format!("{program} could not be run: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`{program} {}` failed", args.join(" ")))
    }
}

fn succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn io(what: &str, path: &Path) -> impl Fn(std::io::Error) -> String {
    let message = format!("{what} {}", path.display());
    move |error| format!("{message}: {error}")
}

/// The service definition. The agent runs as its own user, sees the system
/// read-only, and can write only where it keeps its own files.
#[must_use]
pub fn unit(layout: &Layout, updates: Mode, containers: bool) -> String {
    let mut writable = layout.state.display().to_string();
    if updates == Mode::Auto {
        writable.push(' ');
        writable.push_str(&layout.program_dir.display().to_string());
    }
    let groups = if containers {
        "SupplementaryGroups=docker\n"
    } else {
        ""
    };
    format!(
        "[Unit]\n\
         Description=PilotTree agent\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         User={USER}\n\
         Group={USER}\n\
         {groups}\
         ExecStart={program} run\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectControlGroups=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         ReadWritePaths={writable}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        program = layout.program.display(),
    )
}

/// Installs the program, its user, its configuration and its service.
/// Returns what was done, a line each.
pub fn install(options: &Options) -> Result<Vec<String>, String> {
    if !rustix::process::geteuid().is_root() {
        return Err("installing needs root: run it with sudo".to_owned());
    }
    let layout = Layout::under(options.root.as_deref());
    let staged = options.root.is_some();
    let mut done = Vec::new();

    if !succeeds("id", &["-u", USER]) {
        let home = layout.state.display().to_string();
        if !succeeds("sh", &["-c", "command -v useradd"]) {
            return Err(format!(
                "this machine has no `useradd`: create a system user `{USER}` (home {home}, no shell) and run this again"
            ));
        }
        run(
            "useradd",
            &[
                "--system",
                "--home-dir",
                &home,
                "--shell",
                "/usr/sbin/nologin",
                USER,
            ],
        )?;
        done.push(format!("created the user {USER}"));
    }
    if options.containers {
        run("usermod", &["-aG", "docker", USER])?;
        done.push(format!(
            "added {USER} to the docker group — which is as good as root on this machine"
        ));
    }

    for dir in [&layout.program_dir, &layout.state] {
        std::fs::create_dir_all(dir).map_err(io("cannot create", dir))?;
    }
    for dir in [
        layout.config.parent(),
        layout.link.parent(),
        layout.unit.parent(),
    ]
    .into_iter()
    .flatten()
    {
        std::fs::create_dir_all(dir).map_err(io("cannot create", dir))?;
    }
    std::fs::set_permissions(&layout.state, std::fs::Permissions::from_mode(0o700))
        .map_err(io("cannot protect", &layout.state))?;

    let current =
        std::env::current_exe().map_err(|error| format!("cannot find this program: {error}"))?;
    if current != layout.program {
        // Copy beside, then rename: a running agent is never a half-written file.
        let staging = layout.program.with_extension("installing");
        std::fs::copy(&current, &staging).map_err(io("cannot write", &staging))?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .and_then(|()| std::fs::rename(&staging, &layout.program))
            .map_err(io("cannot write", &layout.program))?;
    }
    done.push(format!("installed {}", layout.program.display()));
    let _ = std::fs::remove_file(&layout.link);
    if std::os::unix::fs::symlink("/opt/pilottree-agent/pt-agent", &layout.link).is_ok() {
        done.push(format!("linked {}", layout.link.display()));
    }

    if layout.config.exists() {
        done.push(format!("kept the existing {}", layout.config.display()));
    } else {
        let socket = options.containers.then_some("/var/run/docker.sock");
        std::fs::write(&layout.config, config::template(options.updates, socket))
            .map_err(io("cannot write", &layout.config))?;
        done.push(format!("wrote {}", layout.config.display()));
    }

    // The agent's own files are its user's. The program directory too, but
    // only where the machine lets the server replace the program.
    let state = layout.state.display().to_string();
    run("chown", &["-R", &format!("{USER}:{USER}"), &state])?;
    let program_owner = if options.updates == Mode::Auto {
        format!("{USER}:{USER}")
    } else {
        "root:root".to_owned()
    };
    let program_dir = layout.program_dir.display().to_string();
    run("chown", &["-R", &program_owner, &program_dir])?;

    std::fs::write(
        &layout.unit,
        unit(&Layout::under(None), options.updates, options.containers),
    )
    .map_err(io("cannot write", &layout.unit))?;
    done.push(format!("wrote {}", layout.unit.display()));

    if !staged && Path::new("/run/systemd/system").exists() {
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", UNIT])?;
        done.push(format!("enabled {UNIT}"));
    } else {
        done.push("systemd is not running here: the service was not registered".to_owned());
    }
    Ok(done)
}

/// Starts (or restarts) the service, where there is a systemd to ask.
pub fn start() -> Result<bool, String> {
    if !Path::new("/run/systemd/system").exists() {
        return Ok(false);
    }
    run("systemctl", &["restart", UNIT])?;
    Ok(true)
}

/// Removes the service and the program. What the agent kept, its
/// configuration and its user are listed and left alone unless `purge`.
pub fn uninstall(purge: bool, root: Option<&Path>) -> Result<Vec<String>, String> {
    if !rustix::process::geteuid().is_root() {
        return Err("uninstalling needs root: run it with sudo".to_owned());
    }
    let layout = Layout::under(root);
    let mut done = Vec::new();
    if root.is_none() && Path::new("/run/systemd/system").exists() {
        let _ = run("systemctl", &["disable", "--now", UNIT]);
        done.push(format!("stopped and disabled {UNIT}"));
    }
    if std::fs::remove_file(&layout.unit).is_ok() {
        done.push(format!("removed {}", layout.unit.display()));
        if root.is_none() && Path::new("/run/systemd/system").exists() {
            let _ = run("systemctl", &["daemon-reload"]);
        }
    }
    if std::fs::remove_file(&layout.link).is_ok() {
        done.push(format!("removed {}", layout.link.display()));
    }
    if std::fs::remove_dir_all(&layout.program_dir).is_ok() {
        done.push(format!("removed {}", layout.program_dir.display()));
    }
    let user_exists = succeeds("id", &["-u", USER]);
    if purge {
        if std::fs::remove_dir_all(&layout.state).is_ok() {
            done.push(format!(
                "removed {} (this agent's identity)",
                layout.state.display()
            ));
        }
        if std::fs::remove_file(&layout.config).is_ok() {
            done.push(format!("removed {}", layout.config.display()));
        }
        if user_exists && run("userdel", &[USER]).is_ok() {
            done.push(format!("removed the user {USER}"));
        }
    } else {
        done.push("left in place — remove them yourself, or run again with --purge:".to_owned());
        if layout.state.exists() {
            done.push(format!(
                "  {} (this agent's identity)",
                layout.state.display()
            ));
        }
        if layout.config.exists() {
            done.push(format!("  {}", layout.config.display()));
        }
        if user_exists {
            done.push(format!("  the user {USER}"));
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_can_write_only_where_it_must() {
        let layout = Layout::under(None);
        let fixed = unit(&layout, Mode::Off, false);
        assert!(fixed.contains("User=pt-agent\n"));
        assert!(fixed.contains("ExecStart=/opt/pilottree-agent/pt-agent run\n"));
        assert!(fixed.contains("ProtectSystem=strict\n"));
        assert!(fixed.contains("ReadWritePaths=/var/lib/pilottree-agent\n"));
        assert!(!fixed.contains("docker"));

        // A program the server may replace has to be replaceable.
        let updatable = unit(&layout, Mode::Auto, true);
        assert!(
            updatable.contains("ReadWritePaths=/var/lib/pilottree-agent /opt/pilottree-agent\n")
        );
        assert!(updatable.contains("SupplementaryGroups=docker\n"));
    }

    #[test]
    fn a_staged_install_stays_under_its_directory() {
        let layout = Layout::under(Some(Path::new("/tmp/stage")));
        for path in [
            &layout.program,
            &layout.link,
            &layout.config,
            &layout.state,
            &layout.unit,
        ] {
            assert!(path.starts_with("/tmp/stage"), "{}", path.display());
        }
        assert_eq!(
            layout.unit,
            Path::new("/tmp/stage/etc/systemd/system/pilottree-agent.service")
        );
    }
}
