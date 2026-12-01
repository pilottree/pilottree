//! `pt-agent`: PilotTree's agent.

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::ExitCode;

use pilottree_agent::agent::{Agent, Exit, VERSION};
use pilottree_agent::config::{Config, Mode, Paths};
use pilottree_agent::identity::{Identity, IdentityError};
use pilottree_agent::sessions::launch;
use pilottree_agent::{helper, install, inventory, update};

const USAGE: &str = "\
pt-agent — PilotTree's agent

  pt-agent run                             Report to the server until stopped
  pt-agent enroll --server URL --code CODE Join a server with an enrolment code
  pt-agent status                          Who this agent is and what it allows
  pt-agent inventory                       Print what would be reported, and stop
  pt-agent install [--server URL --code CODE] [--updates auto|off] [--containers] [--sessions] [--exec]
                                           Install as a service (root). --sessions:
                                           people's sessions run on this machine.
                                           --exec: operations asked for by the
                                           server are done here, within [exec]
  pt-agent halt [--reason TEXT]            Stop every AI on this machine, now
  pt-agent resume                          Lift that stop
  pt-agent helper --socket PATH            The privileged helper sessions need (root;
                                           started by its own service)
  pt-agent runtime install KIND [--from FILE]
                                           Put a copy of an AI runtime (claude-code,
                                           codex) on this machine for every session,
                                           or a newer one in its place (root): what
                                           its maker's installer fetches, or FILE
  pt-agent runtime list                    The copies this machine keeps
  pt-agent runtime-hooks KIND              Print the file that sets up a kind of AI
                                           runtime for the whole machine, where that
                                           is how it is set up (codex), and say
                                           where it goes
  pt-agent uninstall [--purge]             Remove the service and the program (root)
  pt-agent version

The machine's configuration is /etc/pilottree/agent.toml (PILOTTREE_AGENT_CONFIG);
the agent's own files are in /var/lib/pilottree-agent (PILOTTREE_AGENT_STATE).
";

/// The value after `--name`, if the flag is there.
fn option(args: &[String], name: &str) -> Option<String> {
    let position = args.iter().position(|arg| arg == name)?;
    args.get(position + 1).cloned()
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

fn load(paths: &Paths) -> Result<(Config, Identity), String> {
    let config = Config::load(&paths.config).map_err(|error| error.to_string())?;
    let identity = Identity::load(&paths.state).map_err(|error| error.to_string())?;
    Ok((config, identity))
}

fn exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|error| format!("cannot find this program: {error}"))
}

/// The identity to run with. A machine started with a server address and an
/// enrolment code in its environment (a container) enrols on its first start.
fn identity_for_run(paths: &Paths) -> Result<Identity, String> {
    match Identity::load(&paths.state) {
        Ok(identity) => Ok(identity),
        Err(IdentityError::Missing) => {
            let var = |name: &str| {
                std::env::var(name)
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            };
            match (var("PILOTTREE_AGENT_SERVER"), var("PILOTTREE_AGENT_CODE")) {
                (Some(server), Some(code)) => {
                    let identity =
                        Identity::new(&server, &code).map_err(|error| error.to_string())?;
                    identity
                        .save(&paths.state)
                        .map_err(|error| error.to_string())?;
                    Ok(identity)
                }
                _ => Err(IdentityError::Missing.to_string()),
            }
        }
        Err(error) => Err(error.to_string()),
    }
}

async fn enroll(paths: &Paths, server: &str, code: &str) -> Result<String, String> {
    let config = Config::load(&paths.config).map_err(|error| error.to_string())?;
    let identity = Identity::new(server, code).map_err(|error| error.to_string())?;
    // Kept before it is used: if the answer is lost on the way back, the
    // same key asks again and is recognised.
    identity
        .save(&paths.state)
        .map_err(|error| error.to_string())?;
    let mut agent = Agent::new(config, paths.clone(), identity, exe()?);
    let welcome = agent
        .check_in(false)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "enrolled as \"{}\" with the server (version {})",
        welcome.name, welcome.server_version
    ))
}

async fn command(args: &[String]) -> Result<ExitCode, String> {
    let paths = Paths::from_env();
    match args.first().map(String::as_str) {
        Some("run") => {
            let config = Config::load(&paths.config).map_err(|error| error.to_string())?;
            let identity = identity_for_run(&paths)?;
            tracing::info!(
                version = VERSION,
                observe = config.observe,
                "the agent is starting"
            );
            let agent = Agent::new(config, paths, identity, exe()?);
            match agent.run().await.map_err(|error| error.to_string())? {
                Exit::Stopped => Ok(ExitCode::SUCCESS),
                Exit::Replace(program) => {
                    tracing::info!(program = %program.display(), "making way for another version");
                    let error = std::process::Command::new(&program).args(args).exec();
                    Err(format!(
                        "{} could not be started: {error}",
                        program.display()
                    ))
                }
            }
        }
        Some("enroll") => {
            let (Some(server), Some(code)) = (option(args, "--server"), option(args, "--code"))
            else {
                return Err("enroll needs --server URL and --code CODE".to_owned());
            };
            println!("{}", enroll(&paths, &server, &code).await?);
            Ok(ExitCode::SUCCESS)
        }
        // A new program checking, before it takes the old one's place, that
        // it can do the one thing that matters.
        Some("self-test") => {
            let (config, identity) = load(&paths)?;
            let mut agent = Agent::new(config, paths, identity, exe()?);
            agent
                .check_in(true)
                .await
                .map_err(|error| error.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        Some("status") => {
            let config = Config::load(&paths.config).map_err(|error| error.to_string())?;
            let limits = config.limits(update::can_replace(&exe()?));
            println!("version:   {VERSION} ({})", pilottree_proto::target());
            println!("observe:   {}", limits.observe);
            println!(
                "modules:   {}",
                limits.modules.into_iter().collect::<Vec<_>>().join(", ")
            );
            println!("updates:   {:?}", limits.updates);
            match update::RELEASE_KEY {
                Some(key) => {
                    println!("release:   this program is from a release signed with {key}")
                }
                None => println!("release:   this program was built from source"),
            }
            match Identity::load(&paths.state) {
                Ok(identity) => {
                    // Whose signature over a newer program is taken here.
                    let trusted: Vec<String> =
                        update::trusted_keys(&config, &identity, update::RELEASE_KEY)
                            .iter()
                            .map(|key| pilottree_proto::encode_key(key))
                            .collect();
                    println!(
                        "trusts:    {}",
                        if trusted.is_empty() {
                            "nobody's signature".to_owned()
                        } else {
                            trusted.join(", ")
                        }
                    );
                    println!("server:    {}", identity.server_url);
                    println!("this key:  {}", identity.public_key);
                    match identity.agent_id {
                        Some(id) => println!("enrolled:  yes ({id})"),
                        None => println!("enrolled:  not yet accepted by the server"),
                    }
                }
                Err(error) => println!("enrolled:  no — {error}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Some("inventory") => {
            let config = Config::load(&paths.config).map_err(|error| error.to_string())?;
            let report = inventory::Collector::new(&config).collect().await;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
            );
            Ok(ExitCode::SUCCESS)
        }
        Some("install") => {
            let updates = match option(args, "--updates").as_deref() {
                None | Some("off") => Mode::Off,
                Some("auto") => Mode::Auto,
                Some(other) => return Err(format!("--updates is auto or off, not `{other}`")),
            };
            let options = install::Options {
                updates,
                containers: flag(args, "--containers"),
                sessions: flag(args, "--sessions"),
                exec: flag(args, "--exec"),
                root: option(args, "--root").map(PathBuf::from),
            };
            let staged = options.root.is_some();
            for line in install::install(&options)? {
                println!("{line}");
            }
            if let (Some(server), Some(code)) = (option(args, "--server"), option(args, "--code")) {
                let layout = install::Layout::under(options.root.as_deref());
                let installed = Paths {
                    config: layout.config.clone(),
                    state: layout.state.clone(),
                };
                println!("{}", enroll(&installed, &server, &code).await?);
                // Enrolled as root; the identity is the agent's.
                let state = layout.state.display().to_string();
                let owner = format!("{0}:{0}", install::USER);
                let _ = std::process::Command::new("chown")
                    .args(["-R", &owner, &state])
                    .status();
            }
            if !staged && install::start()? {
                println!("started {}", install::UNIT);
            }
            Ok(ExitCode::SUCCESS)
        }
        Some("helper") => {
            let defaults = pilottree_agent::config::Sessions::default();
            let options = helper::Options {
                socket: option(args, "--socket").map_or(defaults.helper_socket, PathBuf::from),
                agent_user: option(args, "--agent-user")
                    .unwrap_or_else(|| install::USER.to_owned()),
                runtime_dir: option(args, "--runtime-dir")
                    .map_or(defaults.runtime_dir, PathBuf::from),
                // The machine's own file, read by the helper itself.
                network: std::sync::Arc::new(pilottree_agent::network::Keeper::new(
                    &option(args, "--config").map_or_else(|| paths.config.clone(), PathBuf::from),
                )),
            };
            helper::serve(options).await?;
            Ok(ExitCode::SUCCESS)
        }
        // The machine's own emergency stop. It is a file: it works whether
        // or not the agent is running or the server can be reached.
        Some("halt") => {
            let reason = option(args, "--reason").unwrap_or_default();
            pilottree_agent::halt::Halt::new(&paths.state)
                .set(&reason, time::OffsetDateTime::now_utc())
                .map_err(|error| format!("{}: {error}", paths.state.display()))?;
            println!("stopped: no AI acts on this machine until `pt-agent resume`");
            Ok(ExitCode::SUCCESS)
        }
        Some("resume") => {
            let lifted = pilottree_agent::halt::Halt::new(&paths.state)
                .lift()
                .map_err(|error| format!("{}: {error}", paths.state.display()))?;
            println!(
                "{}",
                if lifted {
                    "the stop set on this machine is lifted"
                } else {
                    "no stop was set on this machine"
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        Some("runtime-hooks") => {
            let kind = args.get(1).map_or("", String::as_str);
            let exe = std::env::current_exe().map_err(|error| error.to_string())?;
            let file = pilottree_agent::sessions::runtime::adapter(kind)
                .and_then(|adapter| adapter.machine_file(&exe));
            let Some((place, content)) = file else {
                return Err(format!(
                    "`{kind}` is not a kind of runtime that is set up for the whole machine"
                ));
            };
            print!("{content}");
            eprintln!(
                "pt-agent: this goes in {place} (as root). If a file is there already, add these to it."
            );
            Ok(ExitCode::SUCCESS)
        }
        Some("runtime") => match args.get(1).map(String::as_str) {
            Some("install") => {
                let Some(kind) = args.get(2).filter(|kind| !kind.starts_with('-')) else {
                    return Err(
                        "runtime install needs the kind of runtime: claude-code or codex"
                            .to_owned(),
                    );
                };
                let from = option(args, "--from").map(PathBuf::from);
                for line in pilottree_agent::runtimes::install(kind, from.as_deref())? {
                    println!("{line}");
                }
                Ok(ExitCode::SUCCESS)
            }
            Some("list") | None => {
                let dir = std::path::Path::new(pilottree_agent::runtimes::DIR);
                for (kind, version) in pilottree_agent::runtimes::list(dir) {
                    let version = if version.is_empty() {
                        format!(
                            "not on this machine (sudo pt-agent runtime install {})",
                            kind.key
                        )
                    } else {
                        version
                    };
                    println!("{:<12} {version}", kind.key);
                }
                Ok(ExitCode::SUCCESS)
            }
            Some(other) => Err(format!(
                "runtime {other}: there is `runtime install KIND [--from FILE]` and `runtime list`"
            )),
        },
        Some("uninstall") => {
            let root = option(args, "--root").map(PathBuf::from);
            for line in install::uninstall(flag(args, "--purge"), root.as_deref())? {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Some("version" | "--version" | "-V") => {
            println!("pt-agent {VERSION} ({})", pilottree_proto::target());
            Ok(ExitCode::SUCCESS)
        }
        Some("help" | "--help" | "-h") | None => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => Err(format!("`{other}` is not a command; see `pt-agent help`")),
    }
}

/// What runs inside a session, as the session's user: none of it needs
/// the agent's configuration, its identity or a runtime.
fn inside_a_session(args: &[String]) -> Option<ExitCode> {
    match args.first().map(String::as_str) {
        Some("launch") => {
            let Some(dir) = args.get(1) else {
                eprintln!("pt-agent: launch needs the session's directory");
                return Some(ExitCode::FAILURE);
            };
            // Returns only when nothing could be started.
            let reason = launch::launch(std::path::Path::new(dir), flag(args, "--shell"));
            eprintln!("pt-agent: {reason}");
            Some(ExitCode::FAILURE)
        }
        // Before a tool is used: what the runtime hands this on its
        // standard input, and the kind of runtime it is.
        Some("hook") if args.get(1).map(String::as_str) == Some("tool") => {
            let mut input = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut input);
            let adapter = args.get(2).map_or("", String::as_str);
            Some(ExitCode::from(launch::hook_tool(adapter, &input)))
        }
        // Something happened in the conversation: what the runtime
        // hands this on its standard input, for the record of the turn.
        Some("hook") if args.get(1).map(String::as_str) == Some("event") => {
            let mut input = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut input);
            launch::hook_event(args.get(2).map_or("", String::as_str), &input);
            Some(ExitCode::SUCCESS)
        }
        Some("hook") => {
            launch::hook(args.get(1).map_or("", String::as_str));
            Some(ExitCode::SUCCESS)
        }
        // PilotTree's tools, for the session's runtime.
        Some("mcp") => {
            launch::mcp_server();
            Some(ExitCode::SUCCESS)
        }
        Some("fake-runtime") => {
            launch::fake_runtime(args.get(1).map_or("conversation", String::as_str));
            Some(ExitCode::SUCCESS)
        }
        // The stand-in's own "are you signed in" and "sign in".
        Some("fake-sign-in") => {
            let signed_in = launch::fake_sign_in(args.get(1).map_or("status", String::as_str));
            Some(if signed_in {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = inside_a_session(&args) {
        return code;
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("pt-agent: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(command(&args)) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("pt-agent: {message}");
            ExitCode::FAILURE
        }
    }
}
