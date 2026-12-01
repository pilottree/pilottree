//! Putting the agent on a machine as a service, and taking it off again.
//! Both are done by the machine's administrator, as root, and say what
//! they did.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{self, Mode};

pub const USER: &str = "pt-agent";
pub const UNIT: &str = "pilottree-agent.service";
pub const HELPER_UNIT: &str = "pilottree-agent-helper.service";

pub struct Options {
    pub updates: Mode,
    /// Let the agent's user read the container runtime's socket.
    pub containers: bool,
    /// People's sessions run on this machine: install the privileged
    /// helper too, and switch the module on in a new configuration.
    pub sessions: bool,
    /// Operations are done on this machine when the server asks with a
    /// ticket: switch the module on in a new configuration. What exactly
    /// may be done is in that file, and starts at reading logs.
    pub exec: bool,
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
    /// The helper's own copy of the program. Root's, whatever the agent's
    /// is: a program the agent's user could replace must never run as root.
    pub helper_dir: PathBuf,
    pub helper: PathBuf,
    pub helper_unit: PathBuf,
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
            helper_dir: at("/opt/pilottree-agent-helper"),
            helper: at("/opt/pilottree-agent-helper/pt-agent-helper"),
            helper_unit: at("/etc/systemd/system").join(HELPER_UNIT),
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

/// The service definition. The agent runs as its own user and can never
/// gain privileges. Where it only reports, or hosts sessions, it also sees
/// the system read-only and can write only where it keeps its own files.
/// Where it takes operations (`exec`) it sees the system as its user does:
/// what an operation may read and write there is that user's permissions
/// and the machine's `[exec]` configuration, not this file.
#[must_use]
pub fn unit(
    layout: &Layout,
    updates: Mode,
    containers: bool,
    sessions: bool,
    exec: bool,
) -> String {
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
    // With sessions: the helper first, and a place in /run where sessions
    // tell the agent what they are doing.
    let (after, runtime) = if sessions {
        (
            format!(" {HELPER_UNIT}\nWants={HELPER_UNIT}"),
            "RuntimeDirectory=pilottree-agent\nRuntimeDirectoryMode=0755\n",
        )
    } else {
        (String::new(), "")
    };
    let view = if exec {
        String::new()
    } else {
        format!(
            "ProtectSystem=strict\n\
             ProtectHome=yes\n\
             PrivateTmp=yes\n\
             ReadWritePaths={writable}\n"
        )
    };
    format!(
        "[Unit]\n\
         Description=PilotTree agent\n\
         After=network-online.target{after}\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         User={USER}\n\
         Group={USER}\n\
         {groups}\
         {runtime}\
         ExecStart={program} run\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         {view}\
         PrivateDevices=yes\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectControlGroups=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        program = layout.program.display(),
    )
}

/// The helper's service. It runs as root — that is what it is for — from a
/// copy of the program that only root can change. Stopping it ends the
/// terminals that pass through it, never a session: each session is a
/// service of its own.
#[must_use]
pub fn helper_unit(layout: &Layout) -> String {
    let sessions = config::Sessions::default();
    format!(
        "[Unit]\n\
         Description=PilotTree agent's privileged helper (session users and what runs as them)\n\
         \n\
         [Service]\n\
         ExecStart={program} helper --socket {socket} --agent-user {USER} --runtime-dir {runtime}\n\
         RuntimeDirectory=pilottree-agent-helper\n\
         RuntimeDirectoryMode=0755\n\
         Restart=always\n\
         RestartSec=2\n\
         KillMode=process\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        program = layout.helper.display(),
        socket = sessions.helper_socket.display(),
        runtime = sessions.runtime_dir.display(),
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
    if options.sessions {
        for program in ["tmux", "git", "setpriv"] {
            if !succeeds("sh", &["-c", &format!("command -v {program}")]) {
                return Err(format!(
                    "sessions need `{program}` on this machine: install it and run this again"
                ));
            }
        }
        std::fs::create_dir_all(&layout.helper_dir)
            .map_err(io("cannot create", &layout.helper_dir))?;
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
    if options.sessions {
        let staging = layout.helper.with_extension("installing");
        std::fs::copy(&current, &staging).map_err(io("cannot write", &staging))?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .and_then(|()| std::fs::rename(&staging, &layout.helper))
            .map_err(io("cannot write", &layout.helper))?;
        let helper_dir = layout.helper_dir.display().to_string();
        run("chown", &["-R", "root:root", &helper_dir])?;
        std::fs::write(&layout.helper_unit, helper_unit(&Layout::under(None)))
            .map_err(io("cannot write", &layout.helper_unit))?;
        done.push(format!(
            "installed {} and {} — the one part that runs as root",
            layout.helper.display(),
            layout.helper_unit.display()
        ));
    }
    let _ = std::fs::remove_file(&layout.link);
    if std::os::unix::fs::symlink("/opt/pilottree-agent/pt-agent", &layout.link).is_ok() {
        done.push(format!("linked {}", layout.link.display()));
    }

    if layout.config.exists() {
        done.push(format!("kept the existing {}", layout.config.display()));
    } else {
        let socket = options.containers.then_some("/var/run/docker.sock");
        std::fs::write(
            &layout.config,
            config::template(options.updates, socket, options.sessions, options.exec),
        )
        .map_err(io("cannot write", &layout.config))?;
        done.push(format!("wrote {}", layout.config.display()));
    }
    // Whether sessions run here is what the configuration says, which may
    // have been there before this run.
    let hosts_sessions =
        config::Config::load(&layout.config).is_ok_and(|config| config.hosts_sessions());
    if options.sessions && !hosts_sessions {
        done.push(format!(
            "{} does not switch sessions on: set `observe = false` and `[modules] sessions = true` there",
            layout.config.display()
        ));
    }

    let takes_operations =
        config::Config::load(&layout.config).is_ok_and(|config| config.takes_operations());
    if options.exec && !takes_operations {
        done.push(format!(
            "{} does not switch operations on: set `observe = false` and `[modules] exec = true` there",
            layout.config.display()
        ));
    } else if options.exec {
        done.push(format!(
            "operations are on; what may be done here is in the [exec] part of {}",
            layout.config.display()
        ));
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
        unit(
            &Layout::under(None),
            options.updates,
            options.containers,
            options.sessions || hosts_sessions,
            options.exec || takes_operations,
        ),
    )
    .map_err(io("cannot write", &layout.unit))?;
    done.push(format!("wrote {}", layout.unit.display()));

    if !staged && Path::new("/run/systemd/system").exists() {
        run("systemctl", &["daemon-reload"])?;
        if options.sessions {
            run("systemctl", &["enable", HELPER_UNIT])?;
            done.push(format!("enabled {HELPER_UNIT}"));
        }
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
    if Path::new("/etc/systemd/system").join(HELPER_UNIT).exists() {
        run("systemctl", &["restart", HELPER_UNIT])?;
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
        if layout.helper_unit.exists() {
            let _ = run("systemctl", &["disable", "--now", HELPER_UNIT]);
            done.push(format!("stopped and disabled {HELPER_UNIT}"));
        }
    }
    if std::fs::remove_file(&layout.helper_unit).is_ok() {
        done.push(format!("removed {}", layout.helper_unit.display()));
    }
    if std::fs::remove_dir_all(&layout.helper_dir).is_ok() {
        done.push(format!("removed {}", layout.helper_dir.display()));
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
        if root.is_none() && std::fs::remove_dir_all(crate::runtimes::DIR).is_ok() {
            done.push(format!(
                "removed {} (the AI runtimes this machine kept for sessions)",
                crate::runtimes::DIR
            ));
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
        if root.is_none() && Path::new(crate::runtimes::DIR).exists() {
            done.push(format!(
                "  {} (the AI runtimes this machine kept for sessions)",
                crate::runtimes::DIR
            ));
        }
    }
    // People's work is never removed by a program: not even with --purge.
    let session_users: Vec<String> = std::fs::read_to_string("/etc/group")
        .unwrap_or_default()
        .lines()
        .filter(|line| line.split(':').next() == Some(crate::exec::SESSIONS_GROUP))
        .flat_map(|line| line.rsplit(':').next().unwrap_or("").split(','))
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    if root.is_none() && !session_users.is_empty() {
        done.push(format!(
            "the session users and their homes are left as they are: {}",
            session_users.join(", ")
        ));
    }
    // Rules the helper put into the kernel outlive it. Said, not undone:
    // the session users they are about are still on the machine.
    let table = crate::network::TABLE;
    if root.is_none() && succeeds("nft", &["list", "table", "inet", table]) {
        done.push(format!(
            "what limits the session users on the network stays in the kernel until the machine restarts (`nft delete table inet {table}` takes it away)"
        ));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_can_write_only_where_it_must() {
        let layout = Layout::under(None);
        let fixed = unit(&layout, Mode::Off, false, false, false);
        assert!(fixed.contains("User=pt-agent\n"));
        assert!(fixed.contains("ExecStart=/opt/pilottree-agent/pt-agent run\n"));
        assert!(fixed.contains("ProtectSystem=strict\n"));
        assert!(fixed.contains("ReadWritePaths=/var/lib/pilottree-agent\n"));
        assert!(!fixed.contains("docker"));
        assert!(!fixed.contains("helper"));

        // A program the server may replace has to be replaceable.
        let updatable = unit(&layout, Mode::Auto, true, false, false);
        assert!(
            updatable.contains("ReadWritePaths=/var/lib/pilottree-agent /opt/pilottree-agent\n")
        );
        assert!(updatable.contains("SupplementaryGroups=docker\n"));
    }

    #[test]
    fn where_it_takes_operations_the_agent_sees_what_its_user_sees_and_still_gains_nothing() {
        let layout = Layout::under(None);
        let operating = unit(&layout, Mode::Off, false, false, true);
        // What an operation may touch is the user's permissions and the
        // machine's configuration: the service does not hide the system.
        for hidden in [
            "ProtectSystem",
            "ProtectHome",
            "PrivateTmp",
            "ReadWritePaths",
        ] {
            assert!(!operating.contains(hidden), "{hidden}");
        }
        // But nothing it runs can become anyone else: no setuid program
        // helps a command an AI composed.
        assert!(operating.contains("User=pt-agent\n"));
        assert!(operating.contains("NoNewPrivileges=yes\n"));
        assert!(operating.contains("RestrictSUIDSGID=yes\n"));
        // A machine that only reports keeps its read-only view.
        assert!(unit(&layout, Mode::Off, false, false, false).contains("ProtectSystem=strict\n"));
    }

    #[test]
    fn with_sessions_the_agent_stays_unprivileged_and_the_helper_is_roots() {
        let layout = Layout::under(None);
        let agent = unit(&layout, Mode::Auto, false, true, false);
        // Still its own user, still unable to gain privileges.
        assert!(agent.contains("User=pt-agent\n"));
        assert!(agent.contains("NoNewPrivileges=yes\n"));
        assert!(agent.contains("After=network-online.target pilottree-agent-helper.service\n"));
        assert!(agent.contains("RuntimeDirectory=pilottree-agent\n"));

        let helper = helper_unit(&layout);
        assert!(!helper.contains("User="));
        // Its program is not the one the agent's user may replace.
        assert!(helper.contains("ExecStart=/opt/pilottree-agent-helper/pt-agent-helper helper "));
        assert!(!layout.helper.starts_with(&layout.program_dir));
        assert!(helper.contains("--agent-user pt-agent"));
        // Stopping it must not take the sessions with it.
        assert!(helper.contains("KillMode=process\n"));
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
            &layout.helper,
            &layout.helper_unit,
        ] {
            assert!(path.starts_with("/tmp/stage"), "{}", path.display());
        }
        assert_eq!(
            layout.unit,
            Path::new("/tmp/stage/etc/systemd/system/pilottree-agent.service")
        );
    }
}
