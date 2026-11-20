//! The tools by which a session's AI acts in its owner's own browser.
//!
//! The browser is the owner's: what it is signed in to is theirs, and
//! what the AI does there is done as them. So the AI of a session acts
//! only in the browser of that session's owner, only once the owner has
//! let their sessions in, and only as far as the core says
//! (`browser_ai`): outright, or each time with the owner's own word.
//! Everything it does or asks to do is kept, and said on the node the
//! session is about.

use pilottree_core::authz::{AccountId, Effect, NodeId, SessionFacts, Snapshot};
use pilottree_core::builtin::event;
use pilottree_proto::message::ToolError;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::{number_of, said, text_of, tool, wrong};
use crate::browser::act::{self, Located};
use crate::browser::cdp::Cdp;
use crate::browser::{self, ASK_WAIT};
use crate::error::ApiError;
use crate::events;
use crate::operations::Asker;
use crate::state::AppState;

/// The tools, as `tools/list` gives them.
pub(super) fn list() -> Vec<Value> {
    let tab = json!({ "type": "integer", "minimum": 1, "description": "Which page, by its number in browser_tabs. Left out: the page you last acted in." });
    let reference = json!({ "type": "integer", "minimum": 1, "description": "Which element, by the number browser_read gave it." });
    vec![
        tool(
            "browser_tabs",
            "The pages open in your owner's own browser — the one they are signed in to their accounts in. You act there as them, only if they have let their sessions in, and they can watch. What you do there is recorded.",
            json!({}),
            &[],
        ),
        tool(
            "browser_read",
            "Read a page of your owner's browser: its text, and what can be clicked or typed into, each with a number.",
            json!({ "tab": tab }),
            &[],
        ),
        tool(
            "browser_open",
            "Go to an address (http or https) in your owner's browser, and read the page. May wait for your owner's word.",
            json!({ "url": { "type": "string" }, "new_tab": { "type": "boolean", "description": "Open a page of its own instead of leaving the current one." }, "tab": tab }),
            &["url"],
        ),
        tool(
            "browser_click",
            "Click an element of a page in your owner's browser, and read what the page is then. May wait for your owner's word.",
            json!({ "ref": reference, "tab": tab }),
            &["ref"],
        ),
        tool(
            "browser_type",
            "Type into an element of a page in your owner's browser, in place of what it held. With `submit`, press Enter afterwards. Never type a password or a key: ask your owner to. May wait for your owner's word.",
            json!({ "ref": reference, "text": { "type": "string" }, "submit": { "type": "boolean" }, "tab": tab }),
            &["ref", "text"],
        ),
        tool(
            "browser_press",
            &format!(
                "Press a key in a page of your owner's browser: one of {}. May wait for your owner's word.",
                act::keys()
            ),
            json!({ "key": { "type": "string" }, "tab": tab }),
            &["key"],
        ),
    ]
}

fn internal(error: impl Into<ApiError>) -> ToolError {
    ToolError {
        code: -32603,
        message: error.into().message,
    }
}

/// What the call is about: the session, its owner's browser, and how far
/// the AI may go in it.
struct About {
    owner: Uuid,
    session: Uuid,
    session_name: String,
    node: Uuid,
    browser: Uuid,
    agent: Uuid,
    effect: Effect,
}

/// Asks the core. `Err` is what the AI is told when it may not.
async fn about(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
) -> Result<Result<About, String>, ApiError> {
    let Asker::Ai {
        owner,
        session,
        session_name,
        ..
    } = asker
    else {
        return Ok(Err(
            "A browser is acted in by a session's AI, for the session's owner.".to_owned(),
        ));
    };
    let mut conn = state.pool.acquire().await?;
    let of_session = sqlx::query(
        "SELECT s.node_id, s.watchable, a.node_id AS machine_node_id
         FROM session s JOIN agent a ON a.id = s.agent_id WHERE s.id = $1",
    )
    .bind(session)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(of_session) = of_session else {
        return Ok(Err("This session is not known.".to_owned()));
    };
    let Some(row) = browser::of_account(&mut conn, *owner).await? else {
        return Ok(Err(
            "Your owner has no browser in PilotTree yet. They open one from the console (Browser)."
                .to_owned(),
        ));
    };
    let facts = SessionFacts {
        owner: AccountId(*owner),
        node: NodeId(of_session.get("node_id")),
        machine: NodeId(of_session.get("machine_node_id")),
        watchable: of_session.get("watchable"),
    };
    let effect = match snapshot.browser_ai(&facts, &browser::facts(&row), state.now()) {
        Ok(effect) => effect,
        Err(refusal) => {
            return Ok(Err(format!(
                "You may not act in your owner's browser: {refusal}. They let their sessions in from the console (Browser), where they are allowed to."
            )));
        }
    };
    if row.get::<String, _>("desired") != "running" || row.get::<String, _>("state") != "running" {
        return Ok(Err(
            "Your owner's browser is not running. They start it from the console (Browser)."
                .to_owned(),
        ));
    }
    Ok(Ok(About {
        owner: *owner,
        session: *session,
        session_name: session_name.clone(),
        node: of_session.get("node_id"),
        browser: row.get("id"),
        agent: row.get("agent_id"),
        effect,
    }))
}

/// The page a call is about, opened to us: what it is called, and the
/// conversation with it.
async fn page(
    state: &AppState,
    cdp: &mut Cdp,
    about: &About,
    arguments: &Value,
) -> Result<(String, String), String> {
    let pages = cdp.pages().await?;
    if pages.is_empty() {
        return Err(
            "The browser has no page open. Open one with browser_open and `new_tab`.".to_owned(),
        );
    }
    let id = match &arguments["tab"] {
        Value::Null => {
            let last = state
                .browsers
                .ai_tab
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&about.browser)
                .cloned();
            last.filter(|last| pages.iter().any(|(id, ..)| id == last))
                .unwrap_or_else(|| pages[0].0.clone())
        }
        number => {
            let index = number
                .as_u64()
                .and_then(|number| usize::try_from(number).ok())
                .filter(|number| (1..=pages.len()).contains(number))
                .ok_or_else(|| {
                    format!(
                        "`tab` is a number from 1 to {}: see browser_tabs",
                        pages.len()
                    )
                })?;
            pages[index - 1].0.clone()
        }
    };
    let session = cdp.attach(&id).await?;
    Ok((id, session))
}

fn remember(state: &AppState, about: &About, page: &str) {
    state
        .browsers
        .ai_tab
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(about.browser, page.to_owned());
}

/// Something the AI is about to do: kept, and — where each thing needs
/// the owner's word — waited for. `Ok(Err)` is what the AI is told when
/// it is not to be done.
async fn begin(
    state: &AppState,
    asker: &Asker,
    about: &About,
    kind: &str,
    summary: &str,
    url: &str,
) -> Result<Result<Uuid, String>, ApiError> {
    let id = Uuid::new_v4();
    let now = state.now();
    let asks = about.effect == Effect::Approval;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO browser_action (id, instance_id, session_id, session_name, node_id, kind, summary, url, state, asked_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(about.browser)
    .bind(about.session)
    .bind(&about.session_name)
    .bind(about.node)
    .bind(kind)
    .bind(summary)
    .bind(url)
    .bind(if asks { "waiting" } else { "allowed" })
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if asks {
        let payload = json!({
            "browser": about.browser, "session": about.session, "session_name": about.session_name,
            "action": id, "kind": kind, "summary": summary,
        });
        let seq = events::append(
            &mut tx,
            &asker.permit(),
            event::BROWSER_AI_ASKED,
            Some(about.node),
            payload,
            now,
        )
        .await?;
        events::notify(&mut tx, &[about.owner], seq).await?;
    }
    tx.commit().await?;
    if !asks {
        return Ok(Ok(id));
    }
    // The owner's word, from the console; not for ever.
    let patience =
        std::time::Duration::from_secs(u64::try_from(ASK_WAIT.whole_seconds()).unwrap_or(120));
    let started = std::time::Instant::now();
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let state_now: String =
            sqlx::query_scalar("SELECT state FROM browser_action WHERE id = $1")
                .bind(id)
                .fetch_one(&state.pool)
                .await?;
        match state_now.as_str() {
            "allowed" => return Ok(Ok(id)),
            "refused" => return Ok(Err(format!("Your owner said no to: {summary}."))),
            "waiting" if started.elapsed() < patience => {}
            _ => {
                sqlx::query("UPDATE browser_action SET state = 'lapsed', decided_at = $2 WHERE id = $1 AND state = 'waiting'")
                    .bind(id)
                    .bind(state.now())
                    .execute(&state.pool)
                    .await?;
                return Ok(Err(format!(
                    "Your owner did not answer in time, and it was not done: {summary}. Each thing you do in their browser needs their word here; ask them to be at the console (Browser) and try again."
                )));
            }
        }
    }
}

/// What became of something the AI did.
async fn end(
    state: &AppState,
    asker: &Asker,
    about: &About,
    action: Uuid,
    (kind, summary, url): (&str, &str, &str),
    outcome: &Result<(), String>,
) -> Result<(), ApiError> {
    let now = state.now();
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE browser_action SET state = $2, error = $3, done_at = $4 WHERE id = $1")
        .bind(action)
        .bind(if outcome.is_ok() { "done" } else { "failed" })
        .bind(outcome.as_ref().err().map_or("", String::as_str))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let payload = json!({
        "browser": about.browser, "session": about.session, "session_name": about.session_name,
        "action": action, "kind": kind, "summary": summary, "url": url,
        "done": outcome.is_ok(),
    });
    events::append(
        &mut tx,
        &asker.permit(),
        event::BROWSER_AI_ACTED,
        Some(about.node),
        payload,
        now,
    )
    .await?;
    browser::used(&mut tx, about.browser, now).await?;
    tx.commit().await?;
    Ok(())
}

/// Where a page is, as the record keeps it.
async fn whereabouts(cdp: &mut Cdp, session: &str) -> String {
    cdp.evaluate(session, "location.href")
        .await
        .ok()
        .and_then(|url| url.as_str().and_then(browser::address))
        .unwrap_or_default()
}

pub(super) async fn call(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    name: &str,
    arguments: &Value,
) -> Option<Result<Value, ToolError>> {
    if !matches!(
        name,
        "browser_tabs"
            | "browser_read"
            | "browser_open"
            | "browser_click"
            | "browser_type"
            | "browser_press"
    ) {
        return None;
    }
    Some(answer(state, snapshot, asker, name, arguments).await)
}

async fn answer(
    state: &AppState,
    snapshot: &Snapshot,
    asker: &Asker,
    name: &str,
    arguments: &Value,
) -> Result<Value, ToolError> {
    // What is wrong with the call itself is said before anything is asked.
    let url = if name == "browser_open" {
        let url = text_of(arguments, "url")?.trim();
        if !act::may_go_to(url) {
            return Err(wrong("`url` is the address of a page: http:// or https://"));
        }
        url
    } else {
        ""
    };
    let reference = if matches!(name, "browser_click" | "browser_type") {
        number_of(arguments, "ref", 0, 100_000)?
    } else {
        0
    };
    if matches!(name, "browser_click" | "browser_type") && reference == 0 {
        return Err(wrong(
            "`ref` is needed: the number browser_read gave the element",
        ));
    }
    let text = if name == "browser_type" {
        text_of(arguments, "text")?
    } else {
        ""
    };
    let key = if name == "browser_press" {
        let key = text_of(arguments, "key")?;
        if !act::is_key(key) {
            return Err(wrong(format!("`key` is one of {}", act::keys())));
        }
        key
    } else {
        ""
    };

    let about = match about(state, snapshot, asker).await.map_err(internal)? {
        Ok(about) => about,
        Err(why) => return Ok(said(why, true)),
    };
    let mut cdp = match Cdp::connect(state, about.agent, about.browser).await {
        Ok(cdp) => cdp,
        Err(why) => {
            return Ok(said(
                format!("Your owner's browser cannot be driven right now: {why}."),
                true,
            ));
        }
    };
    let told = |why: String| Ok(said(why, true));

    if name == "browser_tabs" {
        let pages = match cdp.pages().await {
            Ok(pages) => pages,
            Err(why) => return told(why),
        };
        let mut text = String::from("The pages open in your owner's browser:\n");
        for (index, (_, title, url)) in pages.iter().enumerate() {
            text.push_str(&format!("{}. {title} — {url}\n", index + 1));
        }
        if pages.is_empty() {
            text.push_str("(none)\n");
        }
        if about.effect == Effect::Approval {
            text.push_str("\nEach thing you do here waits for your owner's word.\n");
        }
        return Ok(said(text, false));
    }

    // A page of its own needs no page to be open already.
    if name == "browser_open" && arguments["new_tab"] == true {
        let summary = format!(
            "open {} in a new page",
            browser::address(url).unwrap_or_default()
        );
        let action = match begin(state, asker, &about, "open", &summary, url)
            .await
            .map_err(internal)?
        {
            Ok(action) => action,
            Err(why) => return told(why),
        };
        let opened = act::open_tab(&mut cdp, url).await;
        let outcome = opened.as_ref().map(|_| ()).map_err(Clone::clone);
        let went = browser::address(url).unwrap_or_default();
        end(
            state,
            asker,
            &about,
            action,
            ("open", &summary, &went),
            &outcome,
        )
        .await
        .map_err(internal)?;
        let page = match opened {
            Ok(page) => page,
            Err(why) => return told(why),
        };
        remember(state, &about, &page);
        let session = match cdp.attach(&page).await {
            Ok(session) => session,
            Err(why) => return told(why),
        };
        act::settled(&mut cdp, &session).await;
        return match act::read(&mut cdp, &session).await {
            Ok(read) => Ok(said(read, false)),
            Err(why) => told(why),
        };
    }

    let (page_id, session) = match page(state, &mut cdp, &about, arguments).await {
        Ok(found) => found,
        Err(why) => return told(why),
    };
    remember(state, &about, &page_id);
    if name == "browser_read" {
        return match act::read(&mut cdp, &session).await {
            Ok(read) => {
                browser::used(
                    &mut *state.pool.acquire().await.map_err(internal)?,
                    about.browser,
                    state.now(),
                )
                .await
                .map_err(internal)?;
                Ok(said(read, false))
            }
            Err(why) => told(why),
        };
    }

    // What is about to be done, in words a person reads before saying yes.
    let located: Option<Located> = if reference == 0 {
        None
    } else {
        match act::locate(&mut cdp, &session, reference).await {
            Ok(located) => Some(located),
            Err(why) => return told(why),
        }
    };
    let here = whereabouts(&mut cdp, &session).await;
    let (kind, summary, at) = match name {
        "browser_open" => (
            "open",
            format!("go to {}", browser::address(url).unwrap_or_default()),
            browser::address(url).unwrap_or_default(),
        ),
        "browser_click" => (
            "click",
            format!(
                "click {} on {here}",
                located.as_ref().map(Located::said).unwrap_or_default()
            ),
            here.clone(),
        ),
        "browser_type" => (
            "type",
            format!(
                "type {} characters into {} on {here}{}",
                text.chars().count(),
                located.as_ref().map(Located::said).unwrap_or_default(),
                if arguments["submit"] == true {
                    ", and press Enter"
                } else {
                    ""
                }
            ),
            here.clone(),
        ),
        _ => ("press", format!("press {key} on {here}"), here.clone()),
    };
    let action = match begin(state, asker, &about, kind, &summary, &at)
        .await
        .map_err(internal)?
    {
        Ok(action) => action,
        Err(why) => return told(why),
    };
    let outcome: Result<(), String> = async {
        match name {
            "browser_open" => act::go(&mut cdp, &session, url).await,
            "browser_click" => {
                // Where it is now: the page may have moved while its owner was asked.
                let located = act::locate(&mut cdp, &session, reference).await?;
                act::click(&mut cdp, &session, &located).await
            }
            "browser_type" => {
                act::write(&mut cdp, &session, reference, text).await?;
                if arguments["submit"] == true {
                    act::press(&mut cdp, &session, "Enter").await?;
                }
                Ok(())
            }
            _ => act::press(&mut cdp, &session, key).await,
        }
    }
    .await;
    end(
        state,
        asker,
        &about,
        action,
        (kind, &summary, &at),
        &outcome,
    )
    .await
    .map_err(internal)?;
    if let Err(why) = outcome {
        return told(why);
    }
    act::settled(&mut cdp, &session).await;
    match act::read(&mut cdp, &session).await {
        Ok(read) => Ok(said(format!("Done: {summary}.\n\n{read}"), false)),
        Err(why) => Ok(said(
            format!("Done: {summary}. The page could not be read afterwards: {why}."),
            false,
        )),
    }
}
