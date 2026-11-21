//! What a session serves on one of its own ports, looked at from the
//! console.
//!
//! A page a session serves is code PilotTree did not write, shown to
//! someone who is signed in to the console. So it is never served at the
//! console's origin: it has a listener and an origin of its own, where
//! the console's cookie means nothing and from where the console's API
//! takes no request that changes anything.
//!
//! Someone who may look at the session asks the console for a preview and
//! is given an address that works once, for a minute. Opening it leaves
//! the browser with a cookie of the preview's own; every request with it
//! is passed through the agent's channel to the session's port on the
//! machine itself, for as long as that person stays signed in and may
//! still look.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_TYPE, COOKIE, HOST, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use pilottree_core::authz::{AccountId, Actor, NodeId, SessionAction, SessionFacts};
use pilottree_core::builtin::event;
use pilottree_proto::message::Down;
use serde_json::json;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::Duration;
use uuid::Uuid;

use crate::authz::Permit;
use crate::error::{ApiError, ApiResult};
use crate::http::is_session_cookie;
use crate::state::AppState;
use crate::tunnel::{self, Tunnel};
use crate::{crypto, events, settings};

/// What the browser holds once a preview is open, at the preview's origin.
pub const COOKIE_NAME: &str = "pt_preview";
/// Where an address that opens a preview points.
pub const OPEN_PATH: &str = "/__pilottree/open";
/// How long an address that opens a preview works.
const TICKET: Duration = Duration::seconds(60);

/// A preview a browser has open, as last checked.
#[derive(Clone, Debug)]
pub struct Opened {
    agent: Uuid,
    session: Uuid,
    port: u16,
    checked: Instant,
}

/// The previews browsers have open, by the hash of what each holds.
#[derive(Default)]
pub struct Previews(Mutex<HashMap<Vec<u8>, Opened>>);

impl Previews {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, Opened>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether a port is one of a session's own.
fn own_port(row: &PgRow, port: i32) -> bool {
    match (
        row.get::<Option<i32>, _>("port_base"),
        row.get::<Option<i32>, _>("port_count"),
    ) {
        (Some(base), Some(count)) => base > 0 && port >= base && port < base + count,
        _ => false,
    }
}

/// Makes a preview of a session's port for whoever asks, and returns the
/// address that opens it — once, within a minute. The caller has been
/// told by the core that this person may look at the session.
pub async fn open(
    state: &AppState,
    permit: &Permit,
    account: Uuid,
    login_session: Uuid,
    session: &PgRow,
    port: i32,
) -> ApiResult<String> {
    let Some(preview) = &state.config.preview else {
        return Err(ApiError::conflict(
            "previews_off",
            "this server has no address to show previews at",
        ));
    };
    if !own_port(session, port) {
        return Err(ApiError::bad_request(
            "not_its_port",
            "that is not one of the session's own ports",
        ));
    }
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    let minutes = settings::load(&mut tx).await?.preview_minutes;
    let ticket = crypto::random_token();
    let id = Uuid::new_v4();
    let session_id: Uuid = session.get("id");
    sqlx::query(
        "INSERT INTO preview (id, session_id, port, account_id, login_session_id, ticket_hash,
             ticket_expires_at, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(session_id)
    .bind(port)
    .bind(account)
    .bind(login_session)
    .bind(crypto::sha256(ticket.as_bytes()))
    .bind(now + TICKET)
    .bind(now)
    .bind(now + Duration::minutes(minutes))
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        permit,
        event::PREVIEW_OPENED,
        Some(session.get("node_id")),
        json!({ "session": session_id, "session_name": session.get::<String, _>("name"), "port": port }),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(format!("{}{OPEN_PATH}?t={ticket}", preview.origin))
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
            (key == name && !value.is_empty()).then(|| value.to_owned())
        })
}

/// The cookies a request carries, without PilotTree's own: what a session
/// serves is never handed the console's sign-in, nor the preview's.
fn cookies_for_the_page(headers: &HeaderMap) -> Option<HeaderValue> {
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

/// Whether a `Set-Cookie` from the page would set one of PilotTree's own.
fn sets_our_cookie(value: &HeaderValue) -> bool {
    let name = value
        .to_str()
        .unwrap_or_default()
        .split('=')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    // Unreadable is not let through either.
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
        "This preview is not open (any more). Open it again from the session's page in PilotTree.",
    )
}

#[derive(serde::Deserialize)]
struct Enter {
    #[serde(default)]
    t: String,
}

/// Opens a preview with the address the console gave out: once.
async fn enter(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<Enter>,
) -> Response {
    let now = state.now();
    let token = crypto::random_token();
    let opened = sqlx::query(
        "UPDATE preview SET token_hash = $2
         WHERE ticket_hash = $1 AND token_hash IS NULL AND closed_at IS NULL AND ticket_expires_at > $3
           AND expires_at > $3
         RETURNING expires_at",
    )
    .bind(crypto::sha256(query.t.as_bytes()))
    .bind(crypto::sha256(token.as_bytes()))
    .bind(now)
    .fetch_optional(&state.pool)
    .await;
    let expires_at: time::OffsetDateTime = match opened {
        Ok(Some(row)) => row.get("expires_at"),
        Ok(None) => {
            return plain(
                StatusCode::UNAUTHORIZED,
                "This address opened a preview once, or was not used in time. Open the preview again from the session's page in PilotTree.",
            );
        }
        Err(error) => {
            tracing::error!(%error, "a preview could not be opened");
            return plain(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PilotTree could not open the preview.",
            );
        }
    };
    let secure = state
        .config
        .preview
        .as_ref()
        .is_some_and(|preview| preview.origin.starts_with("https://"));
    let cookie = format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        (expires_at - now).whole_seconds().max(0),
        if secure { "; Secure" } else { "" }
    );
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    headers.insert(LOCATION, HeaderValue::from_static("/"));
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        headers.insert(SET_COOKIE, cookie);
    }
    response
}

/// The preview a browser's cookie stands for, if it is still open and
/// whoever opened it is still signed in and may still look. Asked of the
/// database when it was last asked longer ago than a terminal is checked.
async fn opened(state: &AppState, token: &str) -> Option<Opened> {
    let hash = crypto::sha256(token.as_bytes());
    let fresh = std::time::Duration::from_secs(state.config.terminal_recheck_seconds);
    if let Some(known) = state.previews.lock().get(&hash)
        && known.checked.elapsed() < fresh
    {
        return Some(known.clone());
    }
    let now = state.now();
    let checked = async {
        let row = sqlx::query(
            "SELECT p.session_id, p.port, p.account_id, s.agent_id, s.owner_id, s.node_id, s.watchable,
                    s.desired, s.port_base, s.port_count,
                    (SELECT a.node_id FROM agent a WHERE a.id = s.agent_id) AS machine_node_id
             FROM preview p
                  JOIN session s ON s.id = p.session_id
                  JOIN account who ON who.id = p.account_id
                  JOIN login_session l ON l.id = p.login_session_id
             WHERE p.token_hash = $1 AND p.closed_at IS NULL AND p.expires_at > $2
               AND who.status = 'active' AND l.revoked_at IS NULL AND l.expires_at > $2 AND l.stage = 'full'",
        )
        .bind(&hash)
        .bind(now)
        .fetch_optional(&state.pool)
        .await
        .ok()??;
        let port: i32 = row.get("port");
        if row.get::<String, _>("desired") == "archived" || !own_port(&row, port) {
            return None;
        }
        let facts = SessionFacts {
            owner: AccountId(row.get("owner_id")),
            node: NodeId(row.get("node_id")),
            machine: NodeId(row.get("machine_node_id")),
            watchable: row.get("watchable"),
        };
        let actor = Actor::Human(AccountId(row.get("account_id")));
        let snapshot = state.snapshot().await.ok()?;
        snapshot
            .check_session(actor, &facts, SessionAction::Watch, now)
            .ok()?;
        Some(Opened {
            agent: row.get("agent_id"),
            session: row.get("session_id"),
            port: u16::try_from(port).ok()?,
            checked: Instant::now(),
        })
    }
    .await;
    let mut known = state.previews.lock();
    match &checked {
        Some(opened) => {
            // What is no longer open is forgotten as it is found out.
            known.retain(|_, other| other.checked.elapsed() < fresh * 30);
            known.insert(hash, opened.clone());
        }
        None => {
            known.remove(&hash);
        }
    }
    checked
}

/// Every request at the preview's origin that is not the opening of one:
/// passed to the session's port, if the browser has a preview open.
async fn pass(State(state): State<AppState>, mut request: Request) -> Response {
    let Some(token) = cookie(request.headers(), COOKIE_NAME) else {
        return not_open();
    };
    let Some(opened) = opened(&state, &token).await else {
        return not_open();
    };
    let unconnected = || {
        plain(
            StatusCode::BAD_GATEWAY,
            "The session's machine is not connected to PilotTree right now.",
        )
    };
    let opening = tunnel::open(&state, opened.agent, |tunnel| Down::TunnelOpen {
        tunnel,
        session: opened.session,
        port: opened.port,
    });
    let Some(Tunnel { near, refused }) = opening.await else {
        return unconnected();
    };
    let host = request.headers().get(HOST).cloned();
    let scheme = state.config.preview.as_ref().map_or("http", |preview| {
        if preview.origin.starts_with("https://") {
            "https"
        } else {
            "http"
        }
    });
    let page_cookies = cookies_for_the_page(request.headers());
    let headers = request.headers_mut();
    headers.remove(COOKIE);
    if let Some(cookies) = page_cookies {
        headers.insert(COOKIE, cookies);
    }
    // What a development server expects to be called, and what it was
    // really called, for one that wants to know.
    if let Ok(local) = HeaderValue::from_str(&format!("localhost:{}", opened.port)) {
        headers.insert(HOST, local);
    }
    if let Some(host) = host {
        headers.insert(HeaderName::from_static("x-forwarded-host"), host);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(scheme),
    );

    let Ok(mut response) = tunnel::forward(near, request).await else {
        let said = Tunnel::reason(
            &refused,
            "the connection to the session's port ended before it answered",
        );
        return plain(
            StatusCode::BAD_GATEWAY,
            &format!("PilotTree could not reach what the session serves: {said}."),
        );
    };
    let kept: Vec<HeaderValue> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter(|value| !sets_our_cookie(value))
        .cloned()
        .collect();
    response.headers_mut().remove(SET_COOKIE);
    for value in kept {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

/// Everything served at the preview's origin.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(OPEN_PATH, axum::routing::get(enter))
        .fallback(pass)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in cookies {
            headers.append(COOKIE, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn the_page_is_never_handed_pilottrees_own_cookies() {
        let sent = headers(&[
            "theme=dark; pt_session=console-secret; pt_preview=preview-secret",
            "cart=3",
        ]);
        assert_eq!(
            cookie(&sent, COOKIE_NAME).as_deref(),
            Some("preview-secret")
        );
        assert_eq!(
            cookies_for_the_page(&sent).unwrap().to_str().unwrap(),
            "theme=dark; cart=3"
        );
        // Nothing of the page's own: no header at all.
        assert_eq!(
            cookies_for_the_page(&headers(&["pt_session=x; pt_preview=y"])),
            None
        );
        assert_eq!(cookies_for_the_page(&HeaderMap::new()), None);
        assert_eq!(cookie(&headers(&["pt_preview="]), COOKIE_NAME), None);
        // A name that only begins like one of them is the page's own.
        assert_eq!(
            cookies_for_the_page(&headers(&["pt_session_id=1"]))
                .unwrap()
                .to_str()
                .unwrap(),
            "pt_session_id=1"
        );
    }

    #[test]
    fn the_page_cannot_set_pilottrees_own_cookies() {
        let value = |text: &str| HeaderValue::from_str(text).unwrap();
        assert!(sets_our_cookie(&value("pt_session=forged; Path=/")));
        assert!(sets_our_cookie(&value(" pt_preview = other; HttpOnly")));
        assert!(!sets_our_cookie(&value("sid=abc; Path=/; HttpOnly")));
        assert!(!sets_our_cookie(&value("pt_session_id=abc")));
        assert!(sets_our_cookie(
            &HeaderValue::from_bytes(b"pt\xffsession=x").unwrap()
        ));
    }
}
