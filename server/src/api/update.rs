//! The server's own version, from the console: which release runs, which
//! is the newest as far as the host has been asked, and asking the host to
//! look or to install it (`crate::update`).

use axum::extract::State;
use pilottree_core::builtin::event;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::me::opt_rfc3339;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Me, Meta};
use crate::state::AppState;
use crate::update::{self, Ask, Said};

fn at(seconds: Option<i64>) -> Option<String> {
    opt_rfc3339(seconds.and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok()))
}

fn said_json(said: &Said) -> Value {
    json!({
        "installed": said.installed,
        "newest": said.newest,
        "newer": said.newer,
        "checked_at": at(said.checked_at),
        "before": said.before,
        "state": said.state,
        "changed_at": at(said.changed_at),
        "error": said.error,
        "detail": said.detail,
    })
}

/// What the host last said, if something there does what is asked.
fn watched(state: &AppState, now: OffsetDateTime) -> Option<Said> {
    let dir = state.config.update_dir.as_deref()?;
    update::said(dir, now.unix_timestamp()).filter(|said| said.watched)
}

pub async fn get(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let said = watched(&state, state.now());
    let asked = state
        .config
        .update_dir
        .as_deref()
        .filter(|_| said.is_some())
        .and_then(update::asked);
    Ok(axum::Json(json!({
        "version": crate::VERSION,
        // Whether this server has a host it could ask at all (a
        // demonstration has none), and whether something there answers.
        "host": state.config.update_dir.is_some(),
        "offered": said.is_some(),
        "said": said.as_ref().map(said_json),
        "asked": asked.map(|(ask, since)| json!({ "what": ask.as_str(), "at": at(Some(since)) })),
    })))
}

async fn ask(
    state: &AppState,
    me: &crate::authz::Principal,
    now: OffsetDateTime,
    what: Ask,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let not_offered = || {
        ApiError::conflict(
            "update_not_offered",
            "nothing on this server's host was set up to be asked: sudo sh update/update.sh enable, in the installation's directory",
        )
    };
    let said = watched(state, now).ok_or_else(not_offered)?;
    let dir = state.config.update_dir.as_deref().ok_or_else(not_offered)?;
    if what == Ask::Update && !said.newer {
        return Err(ApiError::conflict(
            "update_nothing_newer",
            "no release newer than this one is known: check first",
        ));
    }
    let (kind, payload) = match what {
        Ask::Check => (
            event::SERVER_UPDATE_CHECK_REQUESTED,
            json!({ "running": crate::VERSION }),
        ),
        Ask::Update => (
            event::SERVER_UPDATE_REQUESTED,
            json!({ "running": crate::VERSION, "newest": said.newest }),
        ),
    };
    // Recorded only if it was asked, and asked only if it can be recorded.
    let mut tx = state.pool.begin().await?;
    events::append(&mut tx, &permit, kind, None, payload, now).await?;
    update::ask(dir, what).map_err(|_| not_offered())?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "asked": what.as_str() })))
}

/// Asks the host which release is the newest. It is the host that asks
/// where releases are published, and only now.
pub async fn check(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    ask(&state, &me, meta.now, Ask::Check).await
}

/// Asks the host to install the newest release.
pub async fn start(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    ask(&state, &me, meta.now, Ask::Update).await
}
