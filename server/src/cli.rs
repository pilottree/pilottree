//! The `pt` command: run the server, get back in when locked out, check an
//! installation.

use std::net::SocketAddr;

use pilottree_core::builtin::event;
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::authz::{Permit, Via};
use crate::config::Config;
use crate::crypto::{MasterKey, Passwords};
use crate::keys::ServerKeys;
use crate::state::{AppState, system_clock};
use crate::{accounts, events};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
pt — PilotTree

  pt server          run the server
  pt admin recover   print a one-time setup code for a new administrator
                     (when nobody can sign in any more)
  pt doctor          check this installation
  pt healthcheck     exit 0 if the server on this host answers (for containers)
  pt version         print the version

Configuration is read from PILOTTREE_* environment variables; see the installation guide.";

async fn connect(config: &Config) -> Result<PgPool, Failure> {
    Ok(PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await?)
}

/// Runs the command line. Returns the process's exit code.
pub async fn run(args: &[String]) -> Result<i32, Failure> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["server"] => server().await.map(|()| 0),
        ["admin", "recover"] => recover().await.map(|()| 0),
        ["doctor"] => doctor().await,
        ["healthcheck"] => Ok(healthcheck()),
        ["version" | "--version" | "-V"] => {
            println!("pt {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        [] | ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            Ok(0)
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

fn print_setup_code(config: &Config, code: &str, purpose: &str) {
    println!();
    println!("  {purpose}");
    println!(
        "  Open {}/setup and enter this code (valid for 30 minutes, usable once):",
        config.public_origin
    );
    println!();
    println!("      {code}");
    println!();
}

async fn server() -> Result<(), Failure> {
    let config = Config::from_env()?;
    let master_key = MasterKey::load_or_create(&config.data_dir)?;
    let keys = ServerKeys::load_or_create(&config.data_dir)?;
    let pool = connect(&config).await?;
    let clock = system_clock();
    crate::prepare(&pool, clock())
        .await
        .map_err(|error| error.message)?;
    if let Some(code) = crate::offer_setup_code(&pool, clock())
        .await
        .map_err(|error| error.message)?
    {
        print_setup_code(&config, &code, "PilotTree has no administrator yet.");
    }
    let listen = config.listen;
    let state = AppState::new(pool, config, master_key, keys, Passwords::default(), clock);
    tokio::spawn(crate::agents::background(state.clone()));
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "listening");
    axum::serve(
        listener,
        crate::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("a handler for SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    })
    .await?;
    Ok(())
}

/// Being able to run this — on the server's host, with its configuration —
/// is the authorisation.
async fn recover() -> Result<(), Failure> {
    let config = Config::from_env()?;
    let pool = connect(&config).await?;
    let now = system_clock()();
    crate::prepare(&pool, now)
        .await
        .map_err(|error| error.message)?;
    let mut tx = pool.begin().await?;
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
        .fetch_one(&mut *tx)
        .await?;
    let purpose = if accounts == 0 { "init" } else { "recover" };
    let code = accounts::new_setup_code(&mut tx, purpose, now)
        .await
        .map_err(|error| error.message)?;
    if purpose == "recover" {
        let permit = Permit::system(Via::Cli);
        let seq = events::append(
            &mut tx,
            &permit,
            event::ADMIN_RECOVERY_STARTED,
            None,
            json!({}),
            now,
        )
        .await
        .map_err(|error| error.message)?;
        let admins = accounts::active_platform_admins(&mut tx)
            .await
            .map_err(|error| error.message)?;
        events::notify(&mut tx, &admins, seq)
            .await
            .map_err(|error| error.message)?;
    }
    tx.commit().await?;
    let purpose = if purpose == "init" {
        "PilotTree has no administrator yet."
    } else {
        "A new platform administrator can be created. Every administrator is told that this was done."
    };
    print_setup_code(&config, &code, purpose);
    Ok(())
}

async fn doctor() -> Result<i32, Failure> {
    let mut failures = 0;
    let mut report = |name: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("  ok    {name}: {detail}"),
        Err(detail) => {
            failures += 1;
            println!("  FAIL  {name}: {detail}");
        }
    };

    let config = match Config::from_env() {
        Ok(config) => {
            report(
                "configuration",
                Ok(format!("serving {}", config.public_origin)),
            );
            config
        }
        Err(error) => {
            report("configuration", Err(error.to_string()));
            return Ok(1);
        }
    };
    let keys = config.data_dir.join("keys/master.key");
    report(
        "master key",
        match std::fs::read(&keys) {
            Ok(bytes) if bytes.len() == 32 => Ok(format!("{} is readable", keys.display())),
            Ok(_) => Err(format!("{} does not hold a 256-bit key", keys.display())),
            Err(error) => Err(format!(
                "{}: {error} (created at the server's first start)",
                keys.display()
            )),
        },
    );
    let pool = match connect(&config).await {
        Ok(pool) => {
            report("database", Ok("connected".to_owned()));
            pool
        }
        Err(error) => {
            report("database", Err(error.to_string()));
            return Ok(1);
        }
    };

    let applied: Result<i64, _> =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
            .fetch_one(&pool)
            .await;
    let known = i64::try_from(crate::MIGRATOR.iter().count()).unwrap_or(i64::MAX);
    report(
        "schema",
        match applied {
            Ok(applied) if applied == known => Ok(format!("{applied} migrations applied")),
            Ok(applied) => Err(format!(
                "{applied} migrations applied, this version has {known}"
            )),
            Err(_) => Err("no migration has been applied; start the server once".to_owned()),
        },
    );
    if applied_ok(&pool).await {
        let mut conn = pool.acquire().await?;
        report(
            "event log",
            match events::verify(&mut conn).await {
                Ok(chain) if chain.broken_at.is_none() => {
                    Ok(format!("{} events, chain intact", chain.events))
                }
                Ok(chain) => Err(format!(
                    "the chain is broken at event {}",
                    chain.broken_at.unwrap_or_default()
                )),
                Err(error) => Err(error.message),
            },
        );
        let now = system_clock()();
        report(
            "platform administrator",
            match accounts::active_platform_admins(&mut conn).await {
                Ok(admins) if !admins.is_empty() => Ok(format!("{} active", admins.len())),
                Ok(_) => Err("none can sign in; run `pt admin recover`".to_owned()),
                Err(error) => Err(error.message),
            },
        );
        report(
            "project owner",
            match crate::authz::load(&mut conn).await {
                Ok(snapshot) => match snapshot.root_manager_gap(now) {
                    None => Ok("present".to_owned()),
                    Some(at) => Err(format!(
                        "nobody is allowed grant.manage on the root from {at}"
                    )),
                },
                Err(error) => Err(error.message),
            },
        );
    }
    println!(
        "{}",
        if failures == 0 {
            "All checks passed."
        } else {
            "Some checks failed."
        }
    );
    Ok(i32::from(failures > 0))
}

async fn applied_ok(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM event_type")
        .fetch_one(pool)
        .await
        .is_ok()
}

/// Asks the server in this container whether it is up, without needing
/// curl in the image.
fn healthcheck() -> i32 {
    use std::io::{Read, Write};
    use std::time::Duration;

    let listen = std::env::var(format!("{}LISTEN", crate::config::PREFIX)).unwrap_or_default();
    let port = listen
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(8080);
    let answer = || -> std::io::Result<String> {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(b"GET /readyz HTTP/1.0\r\n\r\n")?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    };
    match answer() {
        Ok(response)
            if response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200") =>
        {
            0
        }
        Ok(response) => {
            eprintln!(
                "pt: the server answered {}",
                response.lines().next().unwrap_or("nothing")
            );
            1
        }
        Err(error) => {
            eprintln!("pt: the server does not answer on port {port}: {error}");
            1
        }
    }
}
