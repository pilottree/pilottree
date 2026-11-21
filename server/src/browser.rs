//! People's own browsers: one for an account, run on a machine as a
//! container, shown to its owner from the console and to nobody else.
//!
//! A browser holds what its owner is signed in to elsewhere. So, as with
//! a preview, it is never shown at the console's origin: it has a
//! listener and an origin of its own. Its owner asks the console to open
//! it and is given an address that works once, for a minute; opening it
//! leaves their own browser with a cookie of that origin, and every
//! request with it is passed through the agent's channel into the
//! container — for as long as that person stays signed in and may still
//! use a browser there. What the browser shows is sent to them directly
//! from the machine; what tells them where from passes here.
//!
//! Who may do what is the core's to say (`check_browser`, `browser_ai`).

pub mod act;
pub mod cdp;

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN,
    REFERRER_POLICY, SET_COOKIE, UPGRADE, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use pilottree_core::authz::{AccountId, Actor, BrowserAction, BrowserFacts, NodeId};
use pilottree_core::builtin::event;
use pilottree_proto::browser::{BrowserLimits, BrowserPort, BrowserRun, BrowserSpec, BrowserState};
use pilottree_proto::message::Down;
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::{Permit, Via};
use crate::error::{ApiError, ApiResult};
use crate::http::is_session_cookie;
use crate::state::AppState;
use crate::tunnel::{self, Tunnel};
use crate::{crypto, events, settings};

/// What a person's own browser holds once theirs is open, at the
/// browsers' origin.
pub const COOKIE_NAME: &str = "pt_browser";
/// Where a browser is opened with the address the console gave out.
pub const OPEN_PATH: &str = "/__pilottree/open";
/// How long an address that opens a browser works.
const TICKET: Duration = Duration::seconds(60);
/// How long what the person's own browser holds works, at most. It ends
/// sooner with the sign-in it was opened from.
const OPEN_FOR: Duration = Duration::hours(12);
/// How often running browsers are looked over.
const LOOK: std::time::Duration = std::time::Duration::from_secs(20);
/// How long an AI that asked waits for its owner's word.
pub const ASK_WAIT: Duration = Duration::seconds(120);

pub const COLUMNS: &str = "b.id, b.account_id, b.account_name, b.agent_id, b.desired, b.state, b.detail, \
     b.port, b.lets_ai, b.created_at, b.asked_at, b.last_used_at, b.stopped_at, b.stop_reason, \
     a.node_id AS machine_node_id, a.name AS machine_name";
pub const FROM: &str = "browser_instance b JOIN agent a ON a.id = b.agent_id";

/// A browser someone's own browser has open, as last checked.
#[derive(Clone, Debug)]
pub struct Opened {
    agent: Uuid,
    instance: Uuid,
    checked: Instant,
}

/// What this process keeps about browsers between requests.
#[derive(Default)]
pub struct Browsers {
    /// Those open in someone's own browser, by the hash of what it holds.
    opened: Mutex<HashMap<Vec<u8>, Opened>>,
    /// Those whose pages are being listened to.
    watching: Mutex<HashSet<Uuid>>,
    /// The page a browser's owner's AI last acted in.
    pub(crate) ai_tab: Mutex<HashMap<Uuid, String>>,
    looked: Mutex<Option<Instant>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a decision about a browser depends on.
#[must_use]
pub fn facts(row: &PgRow) -> BrowserFacts {
    BrowserFacts {
        // One whose account is gone is nobody's.
        owner: AccountId(row.get::<Option<Uuid>, _>("account_id").unwrap_or_default()),
        machine: NodeId(row.get("machine_node_id")),
        lets_ai: row.get("lets_ai"),
    }
}

/// The browser of an account, if it has one.
pub async fn of_account(conn: &mut PgConnection, account: Uuid) -> ApiResult<Option<PgRow>> {
    Ok(sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM {FROM} WHERE b.account_id = $1 AND b.desired <> 'removed'"
    )))
    .bind(account)
    .fetch_optional(conn)
    .await?)
}

pub async fn load(conn: &mut PgConnection, id: Uuid) -> ApiResult<PgRow> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM {FROM} WHERE b.id = $1 AND b.desired <> 'removed'"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ApiError::not_found("the browser"))
}

/// The machine new browsers are made on.
pub struct Host {
    pub agent: Uuid,
    pub node: Uuid,
    pub name: String,
    pub limits: BrowserLimits,
}

/// The machine the platform's settings name for browsers, if it is one
/// that runs them.
pub async fn host(conn: &mut PgConnection) -> ApiResult<Option<Host>> {
    let named = settings::load(conn).await?.browser_host;
    let Ok(agent) = named.parse::<Uuid>() else {
        return Ok(None);
    };
    let row =
        sqlx::query("SELECT node_id, name, limits FROM agent WHERE id = $1 AND status = 'active'")
            .bind(agent)
            .fetch_optional(conn)
            .await?;
    Ok(row.and_then(|row| {
        let limits: sqlx::types::Json<serde_json::Value> = row.get("limits");
        let limits: BrowserLimits =
            serde_json::from_value(limits.0.get("browsers")?.clone()).ok()?;
        Some(Host {
            agent,
            node: row.get("node_id"),
            name: row.get("name"),
            limits,
        })
    }))
}

/// Makes the account's browser if it has none, and asks for it to run.
/// The caller has asked the core. Returns the browser and its machine.
pub async fn start(
    state: &AppState,
    permit: &Permit,
    account: Uuid,
    now: OffsetDateTime,
) -> ApiResult<(Uuid, Uuid)> {
    let mut tx = state.pool.begin().await?;
    let existing = sqlx::query(
        "SELECT b.id, b.agent_id, b.desired, a.node_id FROM browser_instance b JOIN agent a ON a.id = b.agent_id
         WHERE b.account_id = $1 AND b.desired <> 'removed' FOR UPDATE OF b",
    )
    .bind(account)
    .fetch_optional(&mut *tx)
    .await?;
    let (id, agent, node, was) = match existing {
        Some(row) => (
            row.get::<Uuid, _>("id"),
            row.get::<Uuid, _>("agent_id"),
            row.get::<Uuid, _>("node_id"),
            row.get::<String, _>("desired"),
        ),
        None => {
            let Some(host) = host(&mut tx).await? else {
                return Err(ApiError::conflict(
                    "no_browser_host",
                    "no machine has been named to run browsers on",
                ));
            };
            let name: String = sqlx::query_scalar("SELECT username FROM account WHERE id = $1")
                .bind(account)
                .fetch_one(&mut *tx)
                .await?;
            let id = Uuid::new_v4();
            let secret = state.master_key.encrypt(crypto::random_token().as_bytes());
            sqlx::query(
                "INSERT INTO browser_instance (id, account_id, account_name, agent_id, secret, desired, created_at)
                 VALUES ($1, $2, $3, $4, $5, 'stopped', $6)",
            )
            .bind(id)
            .bind(account)
            .bind(name)
            .bind(host.agent)
            .bind(secret)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            (id, host.agent, host.node, "new".to_owned())
        }
    };
    // What the machine last said of it was said before this was asked:
    // unless it was already to run, it is not running until the machine
    // says so again.
    sqlx::query(
        "UPDATE browser_instance SET desired = 'running', asked_at = $2, last_used_at = $2,
             detail = CASE WHEN $3 AND state <> 'failed' THEN detail ELSE '' END,
             state = CASE WHEN $3 AND state <> 'failed' THEN state ELSE 'stopped' END
         WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .bind(was == "running")
    .execute(&mut *tx)
    .await?;
    if was != "running" {
        let payload = json!({ "browser": id, "made": was == "new" });
        events::append(
            &mut tx,
            permit,
            event::BROWSER_STARTED,
            Some(node),
            payload,
            now,
        )
        .await?;
    }
    tx.commit().await?;
    push(state, agent).await;
    Ok((id, agent))
}

/// Stops a browser: what it is signed in to stays, the AI its owner let
/// in is kept out again, and whoever has it open no longer does.
pub async fn stop(
    conn: &mut PgConnection,
    permit: &Permit,
    row: &PgRow,
    reason: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let id: Uuid = row.get("id");
    let stopped = sqlx::query(
        "UPDATE browser_instance SET desired = 'stopped', state = 'stopped', lets_ai = false,
             stopped_at = $2, stop_reason = $3
         WHERE id = $1 AND desired = 'running'",
    )
    .bind(id)
    .bind(now)
    .bind(reason)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if stopped == 0 {
        return Ok(());
    }
    close(conn, id, now).await?;
    let payload =
        json!({ "browser": id, "of": row.get::<String, _>("account_name"), "reason": reason });
    let node: Uuid = row.get("machine_node_id");
    events::append(
        conn,
        permit,
        event::BROWSER_STOPPED,
        Some(node),
        payload,
        now,
    )
    .await?;
    Ok(())
}

/// Whoever has it open no longer does, and nothing an AI asked still waits.
async fn close(conn: &mut PgConnection, id: Uuid, now: OffsetDateTime) -> ApiResult<()> {
    sqlx::query(
        "UPDATE browser_open SET closed_at = $2 WHERE instance_id = $1 AND closed_at IS NULL",
    )
    .bind(id)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE browser_action SET state = 'lapsed', decided_at = $2 WHERE instance_id = $1 AND state = 'waiting'",
    )
    .bind(id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Marks a browser to be removed with everything it holds. The row stays
/// until its machine has said that nothing is left.
pub async fn remove(
    conn: &mut PgConnection,
    permit: &Permit,
    row: &PgRow,
    reason: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let id: Uuid = row.get("id");
    sqlx::query(
        "UPDATE browser_instance SET desired = 'removed', lets_ai = false, stopped_at = $2, stop_reason = $3
         WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    close(conn, id, now).await?;
    let payload =
        json!({ "browser": id, "of": row.get::<String, _>("account_name"), "reason": reason });
    let node: Uuid = row.get("machine_node_id");
    events::append(
        conn,
        permit,
        event::BROWSER_REMOVED,
        Some(node),
        payload,
        now,
    )
    .await?;
    Ok(())
}

/// An account is disabled or deleted: its browser goes, with everything
/// it was signed in to. Returns the machines to tell.
pub async fn remove_all_of(
    conn: &mut PgConnection,
    permit: &Permit,
    account: Uuid,
    now: OffsetDateTime,
) -> ApiResult<Vec<Uuid>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM {FROM} WHERE b.account_id = $1 AND b.desired <> 'removed'"
    )))
    .bind(account)
    .fetch_all(&mut *conn)
    .await?;
    let mut machines = Vec::new();
    for row in &rows {
        remove(conn, permit, row, "account", now).await?;
        machines.push(row.get("agent_id"));
    }
    Ok(machines)
}

/// Tells a machine which browsers should exist on it and which are to
/// run, and which are to be removed.
pub async fn push(state: &AppState, agent: Uuid) {
    if !state.agents.is_online(agent) {
        return;
    }
    let listed = async {
        let mut conn = state.pool.acquire().await?;
        let home = format!("{}/entrances", state.config.public_origin);
        let rows = sqlx::query(
            "SELECT id, account_name, desired, secret FROM browser_instance WHERE agent_id = $1 ORDER BY created_at",
        )
        .bind(agent)
        .fetch_all(&mut *conn)
        .await?;
        let (mut browsers, mut gone) = (Vec::new(), Vec::new());
        for row in rows {
            let id: Uuid = row.get("id");
            let desired: String = row.get("desired");
            if desired == "removed" {
                gone.push(id);
                continue;
            }
            let Some(secret) = secret_of(state, &row) else {
                tracing::error!(browser = %id, "a browser's own secret cannot be read with this server's key");
                continue;
            };
            browsers.push(BrowserSpec {
                id,
                account: row.get("account_name"),
                run: desired == "running",
                secret,
                home: home.clone(),
            });
        }
        Ok::<_, ApiError>((browsers, gone))
    };
    match listed.await {
        Ok((browsers, gone)) => {
            state.agents.send(agent, Down::Browsers { browsers });
            for browser in gone {
                state.agents.send(agent, Down::BrowserPurge { browser });
            }
        }
        Err(error) => {
            tracing::error!(%agent, error = %error.message, "the browsers of a machine could not be read");
        }
    }
}

fn secret_of(state: &AppState, row: &PgRow) -> Option<String> {
    let sealed: Vec<u8> = row.get("secret");
    String::from_utf8(state.master_key.decrypt(&sealed)?).ok()
}

/// A machine said how its browsers are.
pub async fn reported(state: &AppState, agent: Uuid, browsers: Vec<BrowserState>) -> ApiResult<()> {
    for browser in browsers {
        let (text, detail) = match browser.state {
            BrowserRun::Running => ("running", String::new()),
            BrowserRun::Stopped => ("stopped", String::new()),
            BrowserRun::Failed => ("failed", browser.error.chars().take(500).collect()),
        };
        let known = sqlx::query(
            "UPDATE browser_instance SET state = $3, detail = $4, port = $5
             WHERE id = $1 AND agent_id = $2 AND desired <> 'removed' RETURNING desired",
        )
        .bind(browser.id)
        .bind(agent)
        .bind(text)
        .bind(detail)
        .bind(i32::from(browser.port))
        .fetch_optional(&state.pool)
        .await?;
        let wanted = known.is_some_and(|row| row.get::<String, _>("desired") == "running");
        if wanted && browser.state == BrowserRun::Running {
            cdp::watch(state, browser.id, agent);
        }
    }
    Ok(())
}

/// A machine said whether it removed a browser.
pub async fn purged(state: &AppState, agent: Uuid, browser: Uuid, error: &str) -> ApiResult<()> {
    if error.is_empty() {
        sqlx::query(
            "DELETE FROM browser_instance WHERE id = $1 AND agent_id = $2 AND desired = 'removed'",
        )
        .bind(browser)
        .bind(agent)
        .execute(&state.pool)
        .await?;
    } else {
        tracing::warn!(%browser, %agent, error, "a browser could not be removed from its machine; it will be asked again");
        sqlx::query(
            "UPDATE browser_instance SET detail = $3 WHERE id = $1 AND agent_id = $2 AND desired = 'removed'",
        )
        .bind(browser)
        .bind(agent)
        .bind(error.chars().take(500).collect::<String>())
        .execute(&state.pool)
        .await?;
    }
    Ok(())
}

/// Notes that a browser is being looked at or acted in.
pub async fn used(conn: &mut PgConnection, id: Uuid, now: OffsetDateTime) -> ApiResult<()> {
    sqlx::query("UPDATE browser_instance SET last_used_at = $2 WHERE id = $1")
        .bind(id)
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

/// Waits until a browser that runs answers at its screen. A container
/// that has started has not yet started what is in it: whoever is sent
/// to it before that is shown that it cannot be reached.
pub async fn answers(
    state: &AppState,
    agent: Uuid,
    id: Uuid,
    patience: std::time::Duration,
) -> bool {
    let started = Instant::now();
    loop {
        let opening = tunnel::open(state, agent, |tunnel| Down::BrowserTunnel {
            tunnel,
            browser: id,
            to: BrowserPort::Screen,
        });
        if let Some(Tunnel { near, .. }) = opening.await {
            let asked = tunnel::get(near, "/", &[("host", "localhost")], 16 * 1024 * 1024);
            let answered = tokio::time::timeout(std::time::Duration::from_secs(10), asked).await;
            if matches!(answered, Ok(Ok(_))) {
                return true;
            }
        }
        if started.elapsed() >= patience {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Whether anyone is connected to a browser's screen, as the browser's
/// own software counts them. `None` when it could not be asked.
async fn watched(state: &AppState, agent: Uuid, id: Uuid, secret: &str) -> Option<bool> {
    let spec = BrowserSpec {
        secret: secret.to_owned(),
        ..BrowserSpec::default()
    };
    let opening = tunnel::open(state, agent, |tunnel| Down::BrowserTunnel {
        tunnel,
        browser: id,
        to: BrowserPort::Screen,
    });
    let Tunnel { near, .. } = opening.await?;
    let bearer = format!("Bearer {}", spec.api_token());
    let headers = [("host", "localhost"), ("authorization", bearer.as_str())];
    let asked = tunnel::get(near, "/api/stats", &headers, 64 * 1024);
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(10), asked)
        .await
        .ok()?
        .ok()?;
    if status != StatusCode::OK {
        return None;
    }
    let stats: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let connected = |key: &str| stats[key].as_u64().unwrap_or(0) > 0;
    Some(connected("total_users") || connected("total_admins"))
}

/// Looks over the browsers: one nobody has looked at or acted in for as
/// long as the settings say is stopped; one that is to be removed and is
/// still on its machine is asked for again; what an AI asked and nobody
/// answered lapses.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    {
        let mut looked = locked(&state.browsers.looked);
        if looked.is_some_and(|at| at.elapsed() < LOOK) {
            return Ok(());
        }
        *looked = Some(Instant::now());
    }
    sweep_now(state).await
}

/// What [`sweep`] does, whenever it is asked.
pub async fn sweep_now(state: &AppState) -> ApiResult<()> {
    let now = state.now();
    let mut conn = state.pool.acquire().await?;
    sqlx::query("UPDATE browser_action SET state = 'lapsed', decided_at = $1 WHERE state = 'waiting' AND asked_at < $2")
        .bind(now)
        .bind(now - ASK_WAIT)
        .execute(&mut *conn)
        .await?;
    let idle = Duration::minutes(settings::load(&mut conn).await?.browser_idle_minutes);
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS}, b.secret FROM {FROM}
         WHERE b.desired = 'running' AND COALESCE(b.last_used_at, b.asked_at, b.created_at) < $1"
    )))
    .bind(now - idle)
    .fetch_all(&mut *conn)
    .await?;
    drop(conn);
    let mut machines = HashSet::new();
    for row in &rows {
        let (id, agent): (Uuid, Uuid) = (row.get("id"), row.get("agent_id"));
        // Open in a tab of its own, the console does not see it looked
        // at: the browser itself is asked whether anyone is there.
        if row.get::<String, _>("state") == "running"
            && let Some(secret) = secret_of(state, row)
            && watched(state, agent, id, &secret).await == Some(true)
        {
            used(&mut *state.pool.acquire().await?, id, now).await?;
            continue;
        }
        let mut tx = state.pool.begin().await?;
        stop(&mut tx, &Permit::system(Via::System), row, "idle", now).await?;
        tx.commit().await?;
        machines.insert(agent);
    }
    // What is to be removed and has not been said to be.
    let waiting: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT agent_id FROM browser_instance WHERE desired = 'removed'",
    )
    .fetch_all(&state.pool)
    .await?;
    machines.extend(waiting);
    for agent in machines {
        push(state, agent).await;
    }
    Ok(())
}

/// Gives out an address that opens a browser once, from the sign-in it
/// was asked from. The caller has asked the core and seen it running.
pub async fn open(
    state: &AppState,
    account: Uuid,
    login_session: Uuid,
    instance: Uuid,
    embed: bool,
) -> ApiResult<String> {
    let Some(shown) = &state.config.browser else {
        return Err(ApiError::conflict(
            "browsers_off",
            "this server has no address to show browsers at",
        ));
    };
    let now = state.now();
    let ticket = crypto::random_token();
    sqlx::query(
        "INSERT INTO browser_open (id, instance_id, account_id, login_session_id, embed, ticket_hash,
             ticket_expires_at, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(Uuid::new_v4())
    .bind(instance)
    .bind(account)
    .bind(login_session)
    .bind(embed)
    .bind(crypto::sha256(ticket.as_bytes()))
    .bind(now + TICKET)
    .bind(now)
    .bind(now + OPEN_FOR)
    .execute(&state.pool)
    .await?;
    Ok(format!("{}{OPEN_PATH}?t={ticket}", shown.origin))
}

/// The value of one cookie in a request.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name).then(|| value.to_owned())
        })
}

/// The cookies the browser's own software may see: all but PilotTree's.
fn cookies_for_the_browser(headers: &HeaderMap) -> Option<HeaderValue> {
    let kept: Vec<&str> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|pair| {
            let name = pair.split('=').next().unwrap_or_default().trim();
            !pair.is_empty() && !is_session_cookie(name) && name != COOKIE_NAME
        })
        .collect();
    if kept.is_empty() {
        None
    } else {
        HeaderValue::from_str(&kept.join("; ")).ok()
    }
}

/// Whether a `Set-Cookie` from the browser's software would set one of
/// PilotTree's own.
fn sets_our_cookie(value: &HeaderValue) -> bool {
    let name = value
        .to_str()
        .unwrap_or_default()
        .split('=')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    value.to_str().is_err() || is_session_cookie(&name) || name == COOKIE_NAME
}

fn plain(status: StatusCode, text: &str) -> Response {
    let mut response = (status, text.to_owned()).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn not_open() -> Response {
    plain(
        StatusCode::UNAUTHORIZED,
        "This browser is not open (any more). Open it again from PilotTree.",
    )
}

#[derive(serde::Deserialize)]
struct Enter {
    #[serde(default)]
    t: String,
}

/// Opens a browser with the address the console gave out: once.
async fn enter(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<Enter>,
) -> Response {
    let now = state.now();
    let token = crypto::random_token();
    let opened = sqlx::query(
        "UPDATE browser_open o SET token_hash = $2
         FROM browser_instance b
         WHERE b.id = o.instance_id AND o.ticket_hash = $1 AND o.token_hash IS NULL AND o.closed_at IS NULL
           AND o.ticket_expires_at > $3 AND o.expires_at > $3 AND b.desired = 'running'
         RETURNING o.expires_at, o.embed, b.secret",
    )
    .bind(crypto::sha256(query.t.as_bytes()))
    .bind(crypto::sha256(token.as_bytes()))
    .bind(now)
    .fetch_optional(&state.pool)
    .await;
    let row = match opened {
        Ok(Some(row)) => row,
        Ok(None) => {
            return plain(
                StatusCode::UNAUTHORIZED,
                "This address opened a browser once, or was not used in time. Open the browser again from PilotTree.",
            );
        }
        Err(error) => {
            tracing::error!(%error, "a browser could not be opened");
            return plain(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PilotTree could not open the browser.",
            );
        }
    };
    let Some(secret) = secret_of(&state, &row) else {
        return plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            "PilotTree could not open the browser.",
        );
    };
    let expires_at: OffsetDateTime = row.get("expires_at");
    let secure = state
        .config
        .browser
        .as_ref()
        .is_some_and(|shown| shown.origin.starts_with("https://"));
    let cookie = format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        (expires_at - now).whole_seconds().max(0),
        if secure { "; Secure" } else { "" }
    );
    // The browser's own software signs its owner in from the address.
    let location = format!(
        "/?usr={}&pwd={secret}{}",
        BrowserSpec::USER,
        if row.get::<bool, _>("embed") {
            "&embed=1"
        } else {
            ""
        }
    );
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    if let Ok(location) = HeaderValue::from_str(&location) {
        headers.insert(LOCATION, location);
    }
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        headers.insert(SET_COOKIE, cookie);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// The browser a person's own browser's cookie stands for, if it is still
/// open, still to run, and whoever opened it is still signed in and may
/// still use a browser there.
async fn opened(state: &AppState, token: &str) -> Option<Opened> {
    let hash = crypto::sha256(token.as_bytes());
    let fresh = std::time::Duration::from_secs(state.config.terminal_recheck_seconds);
    if let Some(known) = locked(&state.browsers.opened).get(&hash)
        && known.checked.elapsed() < fresh
    {
        return Some(known.clone());
    }
    let now = state.now();
    let checked = async {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS}, o.account_id AS opened_by
             FROM browser_open o
                  JOIN browser_instance b ON b.id = o.instance_id
                  JOIN agent a ON a.id = b.agent_id
                  JOIN account who ON who.id = o.account_id
                  JOIN login_session l ON l.id = o.login_session_id
             WHERE o.token_hash = $1 AND o.closed_at IS NULL AND o.expires_at > $2 AND b.desired = 'running'
               AND who.status = 'active' AND l.revoked_at IS NULL AND l.expires_at > $2 AND l.stage = 'full'"
        )))
        .bind(&hash)
        .bind(now)
        .fetch_optional(&state.pool)
        .await
        .ok()??;
        let actor = Actor::Human(AccountId(row.get("opened_by")));
        let snapshot = state.snapshot().await.ok()?;
        snapshot
            .check_browser(actor, &facts(&row), BrowserAction::Open, now)
            .ok()?;
        Some(Opened {
            agent: row.get("agent_id"),
            instance: row.get("id"),
            checked: Instant::now(),
        })
    }
    .await;
    let mut known = locked(&state.browsers.opened);
    match &checked {
        Some(opened) => {
            known.retain(|_, other| other.checked.elapsed() < fresh * 30);
            known.insert(hash, opened.clone());
        }
        None => {
            known.remove(&hash);
        }
    }
    checked
}

/// Every request at the browsers' origin that is not the opening of one:
/// passed to the browser's screen, if this person's own browser has
/// theirs open.
async fn pass(State(state): State<AppState>, mut request: Request) -> Response {
    let Some(token) = cookie(request.headers(), COOKIE_NAME) else {
        return not_open();
    };
    let Some(opened) = opened(&state, &token).await else {
        return not_open();
    };
    let Some(shown) = &state.config.browser else {
        return not_open();
    };
    // A page elsewhere can ask for a connection here and the person's
    // browser would send the cookie along: only this origin's own pages.
    if request.headers().contains_key(UPGRADE)
        && request
            .headers()
            .get(ORIGIN)
            .is_some_and(|origin| origin.as_bytes() != shown.origin.as_bytes())
    {
        return plain(StatusCode::FORBIDDEN, "Not from another site.");
    }
    let opening = tunnel::open(&state, opened.agent, |tunnel| Down::BrowserTunnel {
        tunnel,
        browser: opened.instance,
        to: BrowserPort::Screen,
    });
    let Some(Tunnel { near, refused }) = opening.await else {
        return plain(
            StatusCode::BAD_GATEWAY,
            "The browser's machine is not connected to PilotTree right now.",
        );
    };
    let scheme = if shown.origin.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let for_the_browser = cookies_for_the_browser(request.headers());
    let headers = request.headers_mut();
    headers.remove(COOKIE);
    if let Some(cookies) = for_the_browser {
        headers.insert(COOKIE, cookies);
    }
    // It is called what it is called here: it lets in only connections
    // that come from its own pages, and tells by this.
    if !headers.contains_key(HOST)
        && let Ok(host) =
            HeaderValue::from_str(shown.origin.split("://").nth(1).unwrap_or_default())
    {
        headers.insert(HOST, host);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(scheme),
    );
    let Ok(mut response) = tunnel::forward(near, request).await else {
        let said = Tunnel::reason(&refused, "it did not answer");
        return plain(
            StatusCode::BAD_GATEWAY,
            &format!("PilotTree could not reach the browser: {said}."),
        );
    };
    let kept: Vec<HeaderValue> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter(|value| !sets_our_cookie(value))
        .cloned()
        .collect();
    let headers = response.headers_mut();
    headers.remove(SET_COOKIE);
    for value in kept {
        headers.append(SET_COOKIE, value);
    }
    // Shown inside the console and nowhere else.
    headers.remove(X_FRAME_OPTIONS);
    if let Ok(only) =
        HeaderValue::from_str(&format!("frame-ancestors {}", state.config.public_origin))
    {
        headers.append(CONTENT_SECURITY_POLICY, only);
    }
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// Everything served at the browsers' origin.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(OPEN_PATH, axum::routing::get(enter))
        .fallback(pass)
        .with_state(state)
}

/// An address as the record of where a browser went keeps it: without
/// what follows a `?` or a `#`, and without a name and password before
/// the host. `None` for what is not a page on the web.
#[must_use]
pub fn address(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (host, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let host = host.rsplit('@').next().unwrap_or_default();
    if host.is_empty() {
        return None;
    }
    let kept: String = format!("{scheme}://{host}{path}")
        .chars()
        .take(500)
        .collect();
    Some(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        headers
    }

    #[test]
    fn the_browser_is_never_handed_pilottrees_own_cookies() {
        let sent = headers(&[
            "pt_browser=secret; NEKO_SESSION=abc",
            "pt_session=signed-in; theme=dark",
        ]);
        assert_eq!(cookie(&sent, COOKIE_NAME).as_deref(), Some("secret"));
        assert_eq!(
            cookies_for_the_browser(&sent).unwrap().to_str().unwrap(),
            "NEKO_SESSION=abc; theme=dark"
        );
        assert!(cookies_for_the_browser(&headers(&["pt_browser=secret"])).is_none());
        assert!(sets_our_cookie(&HeaderValue::from_static(
            "pt_browser=x; Path=/"
        )));
        assert!(sets_our_cookie(&HeaderValue::from_static("pt_session=x")));
        assert!(!sets_our_cookie(&HeaderValue::from_static(
            "NEKO_SESSION=x; Path=/"
        )));
    }

    #[test]
    fn where_a_browser_went_is_kept_without_what_may_be_a_secret() {
        assert_eq!(
            address("https://registrar.example.com/domains/edit?token=abc#top").as_deref(),
            Some("https://registrar.example.com/domains/edit")
        );
        assert_eq!(
            address("https://ann:hunter2@example.com/").as_deref(),
            Some("https://example.com/")
        );
        assert_eq!(
            address("http://localhost:3000").as_deref(),
            Some("http://localhost:3000/")
        );
        assert_eq!(
            address("https://example.com?next=/x").as_deref(),
            Some("https://example.com/")
        );
        for not_a_page in [
            "chrome://settings",
            "about:blank",
            "devtools://devtools/x",
            "file:///etc/passwd",
            "https://",
        ] {
            assert_eq!(address(not_a_page), None, "{not_a_page}");
        }
    }
}
