//! A person's own browser, for people: opening it, stopping it, letting
//! one's sessions act in it, answering one that asked — and, for whoever
//! manages the machine, stopping or removing someone's without seeing
//! it. What may be done is the core's to say (`check_browser`).

use axum::extract::State;
use pilottree_core::authz::{AccountId, BrowserAction, BrowserFacts, NodeId, Snapshot, VIEW};
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::authz::Principal;
use crate::browser::cdp::Cdp;
use crate::browser::{self, COLUMNS, FROM, act, facts};
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::http::{Body, Id, Me, Meta};
use crate::settings;
use crate::state::AppState;

/// How long opening a browser waits for its machine to have it running.
const START_WAIT: std::time::Duration = std::time::Duration::from_secs(90);

const ACTION_COLUMNS: &str =
    "id, session_id, session_name, kind, summary, url, state, error, asked_at, decided_at, done_at";

fn action_json(row: &PgRow) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "session": { "id": row.get::<Uuid, _>("session_id"), "name": row.get::<String, _>("session_name") },
        "kind": row.get::<String, _>("kind"),
        "summary": row.get::<String, _>("summary"),
        "url": row.get::<String, _>("url"),
        "state": row.get::<String, _>("state"),
        "error": row.get::<String, _>("error"),
        "asked_at": opt_rfc3339(Some(row.get("asked_at"))),
        "decided_at": opt_rfc3339(row.get("decided_at")),
        "done_at": opt_rfc3339(row.get("done_at")),
    })
}

/// What is shown for what was asked and what the machine said.
fn shown(row: &PgRow, now: OffsetDateTime) -> &'static str {
    let (desired, state): (String, String) = (row.get("desired"), row.get("state"));
    let asked: Option<OffsetDateTime> = row.get("asked_at");
    match (desired.as_str(), state.as_str()) {
        ("running", "running") => "running",
        ("running", "failed") => "failed",
        // Asked for and not there yet: the machine has not got to it.
        ("running", _) if asked.is_some_and(|asked| now - asked < Duration::seconds(120)) => {
            "starting"
        }
        _ => "stopped",
    }
}

fn browser_json(row: &PgRow, now: OffsetDateTime) -> Value {
    json!({
        "id": row.get::<Uuid, _>("id"),
        "state": shown(row, now),
        "detail": row.get::<String, _>("detail"),
        "machine": { "id": row.get::<Uuid, _>("machine_node_id"), "name": row.get::<String, _>("machine_name") },
        "lets_ai": row.get::<bool, _>("lets_ai"),
        "created_at": opt_rfc3339(Some(row.get("created_at"))),
        "last_used_at": opt_rfc3339(row.get("last_used_at")),
        "stopped_at": opt_rfc3339(row.get("stopped_at")),
        "stop_reason": row.get::<String, _>("stop_reason"),
    })
}

/// The caller's browser — or, when they have none yet, what one would be.
async fn mine_or_would_be(
    conn: &mut PgConnection,
    me: &Principal,
) -> ApiResult<(Option<PgRow>, Option<BrowserFacts>)> {
    if let Some(row) = browser::of_account(conn, me.account).await? {
        let about = facts(&row);
        return Ok((Some(row), Some(about)));
    }
    let would_be = browser::host(conn).await?.map(|host| BrowserFacts {
        owner: AccountId(me.account),
        machine: NodeId(host.node),
        lets_ai: false,
    });
    Ok((None, would_be))
}

fn not_with_a_token(me: &Principal) -> ApiResult<Uuid> {
    me.session.ok_or_else(|| {
        ApiError::forbidden("not_with_a_token", "this cannot be done with an API token")
    })
}

/// One's own browser: whether there is one, how it is, what one may do
/// with it, and what one's sessions' AI did in it or is asking to do.
pub async fn mine(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let (row, about) = mine_or_would_be(&mut conn, &me).await?;
    let settings = settings::load(&mut conn).await?;
    let host = browser::host(&mut conn).await?;
    let may = |action| {
        me.token.is_none()
            && about.as_ref().is_some_and(|about| {
                snapshot
                    .check_browser(me.actor(), about, action, meta.now)
                    .is_ok()
            })
    };
    let (mut asks, mut actions) = (Vec::new(), Vec::new());
    if let Some(row) = &row {
        let listed = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ACTION_COLUMNS} FROM browser_action WHERE instance_id = $1 ORDER BY seq DESC LIMIT 30"
        )))
        .bind(row.get::<Uuid, _>("id"))
        .fetch_all(&mut *conn)
        .await?;
        for action in &listed {
            if action.get::<String, _>("state") == "waiting" {
                asks.push(action_json(action));
            } else {
                actions.push(action_json(action));
            }
        }
    }
    Ok(axum::Json(json!({
        // Shown at an address of its own, or not at all.
        "available": state.config.browser.is_some() && host.is_some(),
        "host": host.as_ref().map(|host| json!({
            "name": host.name, "online": state.agents.is_online(host.agent), "max": host.limits.max,
        })),
        "browser": row.as_ref().map(|row| browser_json(row, meta.now)),
        "can": {
            "use": may(BrowserAction::Open),
            "let_ai": may(BrowserAction::LetAi),
        },
        "idle_minutes": settings.browser_idle_minutes,
        "visits_kept": settings.browser_visit_log == "on",
        "asks": asks,
        "actions": actions,
    })))
}

/// Makes sure the caller's browser runs, having asked the core; returns
/// it and its machine.
async fn running(state: &AppState, me: &Principal, now: OffsetDateTime) -> ApiResult<(Uuid, Uuid)> {
    not_with_a_token(me)?;
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let (_, about) = mine_or_would_be(&mut conn, me).await?;
    drop(conn);
    let Some(about) = about else {
        return Err(ApiError::conflict(
            "no_browser_host",
            "no machine has been named to run browsers on",
        ));
    };
    let permit =
        me.permit_checked(snapshot.check_browser(me.actor(), &about, BrowserAction::Open, now))?;
    let (id, agent) = browser::start(state, &permit, me.account, now).await?;
    if !state.agents.is_online(agent) {
        return Err(ApiError::conflict(
            "machine_offline",
            "the machine browsers run on is not connected to PilotTree right now",
        ));
    }
    let started = std::time::Instant::now();
    loop {
        let row = sqlx::query("SELECT state, detail, desired FROM browser_instance WHERE id = $1")
            .bind(id)
            .fetch_one(&state.pool)
            .await?;
        match (
            row.get::<String, _>("desired").as_str(),
            row.get::<String, _>("state").as_str(),
        ) {
            ("running", "running") => {
                // The container runs; what is in it may still be starting.
                let left = START_WAIT.saturating_sub(started.elapsed());
                if browser::answers(state, agent, id, left).await {
                    return Ok((id, agent));
                }
                return Err(ApiError::conflict(
                    "browser_slow",
                    "the browser has started but does not answer yet; try again in a moment",
                ));
            }
            ("running", "failed") => {
                return Err(ApiError::conflict(
                    "browser_failed",
                    format!(
                        "the browser could not be started: {}",
                        row.get::<String, _>("detail")
                    ),
                ));
            }
            ("running", _) if started.elapsed() < START_WAIT => {}
            ("running", _) => {
                return Err(ApiError::conflict(
                    "browser_slow",
                    "the machine has not started the browser yet; try again in a moment",
                ));
            }
            _ => {
                return Err(ApiError::conflict(
                    "browser_stopped",
                    "the browser was stopped while it was being opened",
                ));
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct OpenBody {
    /// Only the picture, without the browser's own controls around it.
    embed: bool,
}

/// Opens one's own browser — making it the first time — and returns an
/// address, at the browsers' own origin, that works once.
pub async fn open(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<OpenBody>,
) -> ApiResult<axum::Json<Value>> {
    let login = not_with_a_token(&me)?;
    if state.config.browser.is_none() {
        return Err(ApiError::conflict(
            "browsers_off",
            "this server has no address to show browsers at",
        ));
    }
    let (id, _) = running(&state, &me, meta.now).await?;
    let url = browser::open(&state, me.account, login, id, body.embed).await?;
    Ok(axum::Json(json!({ "url": url })))
}

/// The console says that its owner is looking at the browser: it is not
/// stopped for being idle while this keeps being said.
pub async fn seen(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    not_with_a_token(&me)?;
    let mut conn = state.pool.acquire().await?;
    let Some(row) = browser::of_account(&mut conn, me.account).await? else {
        return Err(ApiError::not_found("the browser"));
    };
    if row.get::<String, _>("desired") == "running" {
        browser::used(&mut conn, row.get("id"), meta.now).await?;
    }
    Ok(axum::Json(json!({ "state": shown(&row, meta.now) })))
}

/// Stops a browser, as whoever the core lets: `reason` is who that was.
async fn stop_it(
    state: &AppState,
    me: &Principal,
    row: &PgRow,
    reason: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let permit = me.permit_checked(snapshot.check_browser(
        me.actor(),
        &facts(row),
        BrowserAction::Stop,
        now,
    ))?;
    let mut tx = state.pool.begin().await?;
    browser::stop(&mut tx, &permit, row, reason, now).await?;
    tx.commit().await?;
    browser::push(state, row.get("agent_id")).await;
    Ok(())
}

async fn remove_it(
    state: &AppState,
    me: &Principal,
    row: &PgRow,
    reason: &str,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let snapshot = state.snapshot().await?;
    let permit = me.permit_checked(snapshot.check_browser(
        me.actor(),
        &facts(row),
        BrowserAction::Remove,
        now,
    ))?;
    let mut tx = state.pool.begin().await?;
    browser::remove(&mut tx, &permit, row, reason, now).await?;
    tx.commit().await?;
    browser::push(state, row.get("agent_id")).await;
    Ok(())
}

async fn own(state: &AppState, me: &Principal) -> ApiResult<PgRow> {
    let mut conn = state.pool.acquire().await?;
    browser::of_account(&mut conn, me.account)
        .await?
        .ok_or_else(|| ApiError::not_found("the browser"))
}

/// Stops one's own browser. What it is signed in to stays.
pub async fn stop(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let row = own(&state, &me).await?;
    stop_it(&state, &me, &row, "owner", meta.now).await?;
    Ok(axum::Json(json!({})))
}

/// Removes one's own browser, with everything it is signed in to.
pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let row = own(&state, &me).await?;
    remove_it(&state, &me, &row, "owner", meta.now).await?;
    Ok(axum::Json(json!({})))
}

/// Where a node is entered, if it says: an address of its own, or — for
/// a site — its name.
fn entrance(kind: &str, name: &str, attrs: &Value) -> Option<String> {
    let url = match attrs["url"].as_str().map(str::trim) {
        Some(url) if !url.is_empty() => url.to_owned(),
        _ if kind == "site" && !name.contains(['/', ' ']) => format!("https://{name}"),
        _ => return None,
    };
    act::may_go_to(&url).then_some(url)
}

/// The nodes the caller sees that say where they are entered.
async fn entrances_of(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    me: &Principal,
    now: OffsetDateTime,
) -> ApiResult<Vec<Value>> {
    let attrs: std::collections::HashMap<Uuid, Value> = sqlx::query("SELECT id, attrs FROM node")
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|row| {
            (
                row.get("id"),
                row.get::<sqlx::types::Json<Value>, _>("attrs").0,
            )
        })
        .collect();
    Ok(crate::tools::paths(conn)
        .await?
        .into_iter()
        .filter(|(id, _, _)| {
            snapshot.contains_node(NodeId(*id)) && me.allowed(snapshot, *id, VIEW, now)
        })
        .filter_map(|(id, path, row)| {
            let (kind, name): (String, String) = (row.get("type"), row.get("name"));
            let url = entrance(&kind, &name, attrs.get(&id)?)?;
            Some(json!({ "node": id, "name": name, "type": kind, "path": path, "url": url }))
        })
        .collect())
}

/// Where the nodes one sees are entered: what a browser opens on.
pub async fn entrances(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let mut conn = state.pool.acquire().await?;
    let entrances = entrances_of(&mut conn, &snapshot, &me, meta.now).await?;
    Ok(axum::Json(json!({ "entrances": entrances })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct VisitBody {
    url: String,
    /// A node, to be entered where it says it is.
    node: Option<Uuid>,
}

/// Opens an address — or where a node is entered — in a page of one's
/// own browser, starting the browser if it is not running.
pub async fn visit(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<VisitBody>,
) -> ApiResult<axum::Json<Value>> {
    let url = match body.node {
        Some(node) => {
            let snapshot = state.snapshot().await?;
            let mut conn = state.pool.acquire().await?;
            entrances_of(&mut conn, &snapshot, &me, meta.now)
                .await?
                .into_iter()
                .find(|entrance| entrance["node"] == json!(node))
                .and_then(|entrance| entrance["url"].as_str().map(str::to_owned))
                .ok_or_else(|| ApiError::not_found("where the node is entered"))?
        }
        None => body.url.trim().to_owned(),
    };
    if !act::may_go_to(&url) {
        return Err(ApiError::bad_request(
            "not_an_address",
            "an address of a page: http:// or https://",
        ));
    }
    let (id, agent) = running(&state, &me, meta.now).await?;
    // Its screen answers; the browser itself may be a moment behind.
    let opened = async {
        let mut tried = 0;
        let mut cdp = loop {
            match Cdp::connect(&state, agent, id).await {
                Ok(cdp) => break cdp,
                Err(why) if tried >= 5 => return Err(why),
                Err(_) => {
                    tried += 1;
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
        };
        act::open_tab(&mut cdp, &url).await
    };
    opened.await.map_err(|why| {
        ApiError::conflict(
            "browser_not_driven",
            format!("the page could not be opened in the browser: {why}"),
        )
    })?;
    browser::used(&mut *state.pool.acquire().await?, id, meta.now).await?;
    Ok(axum::Json(json!({ "url": url })))
}

#[derive(Deserialize)]
pub struct AiBody {
    on: bool,
}

/// Lets one's own sessions act in one's browser, or keeps them out again.
pub async fn let_ai(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<AiBody>,
) -> ApiResult<axum::Json<Value>> {
    let row = own(&state, &me).await?;
    let snapshot = state.snapshot().await?;
    let action = if body.on {
        BrowserAction::LetAi
    } else {
        BrowserAction::KeepAiOut
    };
    let permit =
        me.permit_checked(snapshot.check_browser(me.actor(), &facts(&row), action, meta.now))?;
    if body.on && row.get::<String, _>("desired") != "running" {
        return Err(ApiError::conflict(
            "browser_stopped",
            "the browser is not running: sessions are let into one that is, until it stops",
        ));
    }
    let id: Uuid = row.get("id");
    let mut tx = state.pool.begin().await?;
    let changed =
        sqlx::query("UPDATE browser_instance SET lets_ai = $2 WHERE id = $1 AND lets_ai <> $2")
            .bind(id)
            .bind(body.on)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if changed > 0 {
        if !body.on {
            sqlx::query(
                "UPDATE browser_action SET state = 'refused', decided_at = $2 WHERE instance_id = $1 AND state = 'waiting'",
            )
            .bind(id)
            .bind(meta.now)
            .execute(&mut *tx)
            .await?;
        }
        let kind = if body.on {
            event::BROWSER_AI_LET_IN
        } else {
            event::BROWSER_AI_KEPT_OUT
        };
        let node: Uuid = row.get("machine_node_id");
        events::append(
            &mut tx,
            &permit,
            kind,
            Some(node),
            json!({ "browser": id }),
            meta.now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(axum::Json(json!({ "lets_ai": body.on })))
}

#[derive(Deserialize)]
pub struct AnswerBody {
    allow: bool,
}

/// Answers a session's AI that asked before doing something in one's
/// browser.
pub async fn answer(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
    Body(body): Body<AnswerBody>,
) -> ApiResult<axum::Json<Value>> {
    let row = own(&state, &me).await?;
    let snapshot = state.snapshot().await?;
    let permit = me.permit_checked(snapshot.check_browser(
        me.actor(),
        &facts(&row),
        BrowserAction::Answer,
        meta.now,
    ))?;
    let mut tx = state.pool.begin().await?;
    let decided = sqlx::query(
        "UPDATE browser_action SET state = $3, decided_at = $4
         WHERE id = $1 AND instance_id = $2 AND state = 'waiting'
         RETURNING node_id, session_id, session_name, kind, summary",
    )
    .bind(id)
    .bind(row.get::<Uuid, _>("id"))
    .bind(if body.allow { "allowed" } else { "refused" })
    .bind(meta.now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(decided) = decided else {
        return Err(ApiError::conflict(
            "not_waiting",
            "that no longer waits for an answer",
        ));
    };
    let payload = json!({
        "browser": row.get::<Uuid, _>("id"), "action": id, "allowed": body.allow,
        "session": decided.get::<Uuid, _>("session_id"), "session_name": decided.get::<String, _>("session_name"),
        "kind": decided.get::<String, _>("kind"), "summary": decided.get::<String, _>("summary"),
    });
    let node: Option<Uuid> = decided.get("node_id");
    events::append(
        &mut tx,
        &permit,
        event::BROWSER_AI_ANSWERED,
        node,
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "allowed": body.allow })))
}

async fn visits_json(conn: &mut PgConnection, id: Uuid) -> ApiResult<Vec<Value>> {
    Ok(sqlx::query("SELECT url, title, at FROM browser_visit WHERE instance_id = $1 ORDER BY seq DESC LIMIT 500")
        .bind(id)
        .fetch_all(conn)
        .await?
        .iter()
        .map(|row| {
            json!({
                "url": row.get::<String, _>("url"),
                "title": row.get::<String, _>("title"),
                "at": opt_rfc3339(Some(row.get("at"))),
            })
        })
        .collect())
}

/// Where one's own browser went, as the platform has kept it.
pub async fn visits(State(state): State<AppState>, Me(me): Me) -> ApiResult<axum::Json<Value>> {
    let row = own(&state, &me).await?;
    let mut conn = state.pool.acquire().await?;
    let visits = visits_json(&mut conn, row.get("id")).await?;
    Ok(axum::Json(json!({ "visits": visits })))
}

/// Everyone's browsers on the machines the caller manages: whose, where,
/// how it is, when it was last used. Nothing of what is in one.
pub async fn list(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM {FROM} WHERE b.desired <> 'removed' ORDER BY lower(b.account_name)"
    )))
    .fetch_all(&state.pool)
    .await?;
    let browsers: Vec<Value> = rows
        .iter()
        .filter(|row| {
            me.token.is_none()
                && row.get::<Option<Uuid>, _>("account_id") != Some(me.account)
                && snapshot
                    .check_browser(me.actor(), &facts(row), BrowserAction::Stop, meta.now)
                    .is_ok()
        })
        .map(|row| {
            let mut browser = browser_json(row, meta.now);
            browser["of"] = json!(row.get::<String, _>("account_name"));
            browser
        })
        .collect();
    Ok(axum::Json(
        json!({ "browsers": browsers, "visits_readable": me.platform_admin }),
    ))
}

/// Stops someone's browser, for whoever manages its machine.
pub async fn stop_one(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let row = browser::load(&mut *state.pool.acquire().await?, id).await?;
    stop_it(&state, &me, &row, "manager", meta.now).await?;
    Ok(axum::Json(json!({})))
}

/// Removes someone's browser with everything it is signed in to, for
/// whoever manages its machine.
pub async fn remove_one(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let row = browser::load(&mut *state.pool.acquire().await?, id).await?;
    remove_it(&state, &me, &row, "manager", meta.now).await?;
    Ok(axum::Json(json!({})))
}

/// Where someone's browser went, for a platform administrator.
pub async fn visits_of(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(id): Id,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let row = browser::load(&mut tx, id).await?;
    let visits = visits_json(&mut tx, id).await?;
    // Reading where someone went is itself something that happened.
    let payload = json!({ "browser": id, "of": row.get::<String, _>("account_name") });
    let node: Uuid = row.get("machine_node_id");
    events::append(
        &mut tx,
        &permit,
        event::BROWSER_VISITS_READ,
        Some(node),
        payload,
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(
        json!({ "visits": visits, "of": row.get::<String, _>("account_name") }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_is_entered_where_it_says() {
        assert_eq!(
            entrance(
                "service",
                "chat",
                &json!({ "url": "https://chat.example.com/team" })
            )
            .as_deref(),
            Some("https://chat.example.com/team")
        );
        assert_eq!(
            entrance("site", "shop.example.com", &json!({})).as_deref(),
            Some("https://shop.example.com")
        );
        // Its own word before its name.
        assert_eq!(
            entrance(
                "site",
                "shop.example.com",
                &json!({ "url": "http://shop.example.com:8080/" })
            )
            .as_deref(),
            Some("http://shop.example.com:8080/")
        );
        assert_eq!(entrance("service", "chat", &json!({})), None);
        assert_eq!(
            entrance("service", "x", &json!({ "url": "javascript:alert(1)" })),
            None
        );
        assert_eq!(entrance("site", "not a name", &json!({})), None);
    }
}
