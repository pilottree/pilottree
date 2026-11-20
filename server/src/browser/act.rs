//! What a session's AI does in its owner's browser: look at a page, go
//! to an address, click, type, press a key. Each is a fixed thing done
//! through the browser's control channel — a script of ours that lists
//! what is on the page, a click where an element is, text put where the
//! cursor is. The AI is handed no way to run a script of its own, and is
//! never told what a password field holds.
//!
//! Whether any of it may be done is asked before this is reached
//! (`browser_ai`); this is only how.

use std::time::Duration;

use serde_json::{Value, json};

use super::cdp::Cdp;

/// The most of a page's text an AI is handed.
const MAX_TEXT: usize = 20_000;
/// The most elements of a page that are listed.
const MAX_ELEMENTS: usize = 300;

/// Lists what is on a page: its title, its address, its text and what
/// can be clicked or typed into, each marked with a number to say which.
const READ: &str = r#"(() => {
  const flat = (text, most) => { text = (text || '').replace(/\s+/g, ' ').trim(); return text.length > most ? text.slice(0, most) + '…' : text; };
  const seen = (el) => { const box = el.getBoundingClientRect(); const style = getComputedStyle(el); return box.width > 0 && box.height > 0 && style.visibility !== 'hidden' && style.display !== 'none'; };
  for (const el of document.querySelectorAll('[data-pt-ref]')) el.removeAttribute('data-pt-ref');
  const wanted = 'a[href], button, input, select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [role=radio], [role=switch], [contenteditable=true]';
  const elements = [];
  for (const el of document.querySelectorAll(wanted)) {
    if (elements.length >= __MAX_ELEMENTS__) break;
    if (!seen(el) || el.disabled || el.type === 'hidden') continue;
    const ref = elements.length + 1;
    el.setAttribute('data-pt-ref', String(ref));
    const tag = el.tagName.toLowerCase();
    const kind = tag === 'input' ? (el.type || 'text') : (el.getAttribute('role') || tag);
    let name = el.getAttribute('aria-label') || '';
    if (!name && el.labels && el.labels.length) name = el.labels[0].innerText;
    if (!name) name = el.placeholder || el.innerText || el.title || el.alt || el.name || '';
    const item = { ref, kind, name: flat(name, 80) };
    if (tag === 'a') item.to = flat(el.href, 200);
    if ((tag === 'input' || tag === 'textarea') && el.type !== 'password' && el.value) item.value = flat(el.value, 80);
    if (tag === 'select' && el.selectedOptions.length) item.value = flat(el.selectedOptions[0].innerText, 80);
    if (el.type === 'checkbox' || el.type === 'radio') item.checked = el.checked;
    elements.push(item);
  }
  let text = document.body ? document.body.innerText : '';
  text = text.replace(/[ \t]+/g, ' ').replace(/\n\s*\n\s*/g, '\n\n').trim();
  if (text.length > __MAX_TEXT__) text = text.slice(0, __MAX_TEXT__) + '\n… (the page goes on)';
  return JSON.stringify({ title: document.title, url: location.href, state: document.readyState, text, elements });
})()"#;

/// Finds a marked element, brings it into view, and says where it is and
/// what it is called — never what it holds.
const LOCATE: &str = r#"((ref) => {
  const el = document.querySelector('[data-pt-ref="' + ref + '"]');
  if (!el) return '';
  el.scrollIntoView({ block: 'center', inline: 'center' });
  const box = el.getBoundingClientRect();
  const tag = el.tagName.toLowerCase();
  let name = el.getAttribute('aria-label') || '';
  if (!name && el.labels && el.labels.length) name = el.labels[0].innerText;
  if (!name) name = el.placeholder || (tag === 'input' || tag === 'textarea' || tag === 'select' ? '' : el.innerText) || el.title || el.alt || el.name || '';
  name = name.replace(/\s+/g, ' ').trim().slice(0, 80);
  const kind = tag === 'input' ? (el.type || 'text') : (el.getAttribute('role') || tag);
  return JSON.stringify({ x: box.left + box.width / 2, y: box.top + box.height / 2, name, kind });
})(__REF__)"#;

/// Puts the cursor in a marked element, with what it holds selected so
/// that what is typed takes its place.
const FOCUS: &str = r#"((ref) => {
  const el = document.querySelector('[data-pt-ref="' + ref + '"]');
  if (!el) return false;
  el.focus();
  if (typeof el.select === 'function') el.select();
  return document.activeElement === el;
})(__REF__)"#;

/// An element of a page, as [`locate`] found it.
#[derive(Clone, Debug, PartialEq)]
pub struct Located {
    pub x: f64,
    pub y: f64,
    pub name: String,
    pub kind: String,
}

impl Located {
    /// What it is, for a person to read: `"Sign in" (button)`.
    #[must_use]
    pub fn said(&self) -> String {
        if self.name.is_empty() {
            format!("an unnamed {}", self.kind)
        } else {
            format!("\"{}\" ({})", self.name, self.kind)
        }
    }
}

/// The keys an AI may press, as the browser names them: key, code, the
/// number Windows gave it, and the text it types.
const KEYS: [(&str, &str, u32, &str); 11] = [
    ("Enter", "Enter", 13, "\r"),
    ("Tab", "Tab", 9, ""),
    ("Escape", "Escape", 27, ""),
    ("Backspace", "Backspace", 8, ""),
    ("Delete", "Delete", 46, ""),
    ("ArrowUp", "ArrowUp", 38, ""),
    ("ArrowDown", "ArrowDown", 40, ""),
    ("ArrowLeft", "ArrowLeft", 37, ""),
    ("ArrowRight", "ArrowRight", 39, ""),
    ("PageUp", "PageUp", 33, ""),
    ("PageDown", "PageDown", 34, ""),
];

/// The keys that may be pressed, for telling an AI that named another.
#[must_use]
pub fn keys() -> String {
    KEYS.map(|(key, ..)| key).join(", ")
}

#[must_use]
pub fn is_key(key: &str) -> bool {
    KEYS.iter().any(|(known, ..)| *known == key)
}

/// An address an AI may send a browser to: a page on the web.
#[must_use]
pub fn may_go_to(url: &str) -> bool {
    super::address(url).is_some() && url.len() <= 2000 && !url.chars().any(char::is_control)
}

/// What a page is, written out for an AI.
fn written(page: &Value) -> String {
    let mut text = format!(
        "{}\n{}\n",
        page["title"].as_str().unwrap_or_default(),
        page["url"].as_str().unwrap_or_default()
    );
    if page["state"] != "complete" {
        text.push_str("(the page was still loading when it was read)\n");
    }
    text.push('\n');
    text.push_str(page["text"].as_str().unwrap_or_default());
    let elements = page["elements"].as_array().map_or(&[][..], Vec::as_slice);
    if !elements.is_empty() {
        text.push_str("\n\nWhat can be clicked or typed into (say which by its number):\n");
        for element in elements {
            let mut line = format!(
                "[{}] {} {:?}",
                element["ref"],
                element["kind"].as_str().unwrap_or_default(),
                element["name"].as_str().unwrap_or_default()
            );
            if let Some(to) = element["to"].as_str() {
                line.push_str(&format!(" → {to}"));
            }
            if let Some(value) = element["value"].as_str() {
                line.push_str(&format!(" = {value:?}"));
            }
            if let Some(checked) = element["checked"].as_bool() {
                line.push_str(if checked {
                    " (checked)"
                } else {
                    " (not checked)"
                });
            }
            text.push_str(&line);
            text.push('\n');
        }
        if elements.len() >= MAX_ELEMENTS {
            text.push_str("(there are more; only the first are listed)\n");
        }
    }
    text
}

/// Reads a page: marks what can be acted on and writes it all out.
pub async fn read(cdp: &mut Cdp, session: &str) -> Result<String, String> {
    let script = READ
        .replace("__MAX_ELEMENTS__", &MAX_ELEMENTS.to_string())
        .replace("__MAX_TEXT__", &MAX_TEXT.to_string());
    let said = cdp.evaluate(session, &script).await?;
    let page: Value = said
        .as_str()
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or("the page could not be read")?;
    Ok(written(&page))
}

/// Waits until a page has loaded, or long enough.
pub async fn settled(cdp: &mut Cdp, session: &str) {
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        match cdp.evaluate(session, "document.readyState").await {
            Ok(state) if state == "complete" => return,
            // A page that is being replaced may not answer for a moment.
            Ok(_) | Err(_) => {}
        }
    }
}

/// Finds the element an AI named by the number the last reading gave it.
pub async fn locate(cdp: &mut Cdp, session: &str, reference: u32) -> Result<Located, String> {
    let script = LOCATE.replace("__REF__", &reference.to_string());
    let said = cdp.evaluate(session, &script).await?;
    let found: Value = said
        .as_str()
        .filter(|text| !text.is_empty())
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or_else(|| {
            format!("nothing on the page is numbered {reference} (any more): read the page again")
        })?;
    Ok(Located {
        x: found["x"].as_f64().unwrap_or(0.0),
        y: found["y"].as_f64().unwrap_or(0.0),
        name: found["name"].as_str().unwrap_or_default().to_owned(),
        kind: found["kind"].as_str().unwrap_or_default().to_owned(),
    })
}

/// Sends a page somewhere.
pub async fn go(cdp: &mut Cdp, session: &str, url: &str) -> Result<(), String> {
    let said = cdp
        .call(Some(session), "Page.navigate", json!({ "url": url }))
        .await?;
    match said["errorText"].as_str() {
        Some(error) if !error.is_empty() => Err(format!("the browser could not go there: {error}")),
        _ => Ok(()),
    }
}

/// Opens an address in a page of its own; returns what the page is called.
pub async fn open_tab(cdp: &mut Cdp, url: &str) -> Result<String, String> {
    let said = cdp
        .call(None, "Target.createTarget", json!({ "url": url }))
        .await?;
    said["targetId"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "the browser did not open a page".to_owned())
}

/// Clicks where an element is, as a person's mouse would.
pub async fn click(cdp: &mut Cdp, session: &str, at: &Located) -> Result<(), String> {
    for (kind, buttons) in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 0)] {
        let mut event = json!({ "type": kind, "x": at.x, "y": at.y, "buttons": buttons });
        if kind != "mouseMoved" {
            event["button"] = json!("left");
            event["clickCount"] = json!(1);
        }
        cdp.call(Some(session), "Input.dispatchMouseEvent", event)
            .await?;
    }
    Ok(())
}

/// Types into a marked element, in place of what it held.
pub async fn write(cdp: &mut Cdp, session: &str, reference: u32, text: &str) -> Result<(), String> {
    let script = FOCUS.replace("__REF__", &reference.to_string());
    if cdp.evaluate(session, &script).await? != true {
        return Err("that cannot be typed into".to_owned());
    }
    cdp.call(Some(session), "Input.insertText", json!({ "text": text }))
        .await?;
    Ok(())
}

/// Presses one of the keys an AI may press.
pub async fn press(cdp: &mut Cdp, session: &str, key: &str) -> Result<(), String> {
    let Some((key, code, number, text)) = KEYS.iter().find(|(known, ..)| *known == key) else {
        return Err(format!("only these keys can be pressed: {}", keys()));
    };
    for kind in ["keyDown", "keyUp"] {
        let mut event = json!({
            "type": kind, "key": key, "code": code,
            "windowsVirtualKeyCode": number, "nativeVirtualKeyCode": number,
        });
        if kind == "keyDown" && !text.is_empty() {
            event["text"] = json!(text);
        }
        cdp.call(Some(session), "Input.dispatchKeyEvent", event)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_written_out_with_what_can_be_acted_on() {
        let page = json!({
            "title": "Domains", "url": "https://registrar.example.com/domains", "state": "complete",
            "text": "Your domains\n\nexample.com",
            "elements": [
                { "ref": 1, "kind": "a", "name": "example.com", "to": "https://registrar.example.com/domains/1" },
                { "ref": 2, "kind": "text", "name": "Search", "value": "exam" },
                { "ref": 3, "kind": "checkbox", "name": "Auto-renew", "checked": true },
                { "ref": 4, "kind": "password", "name": "Password" },
            ],
        });
        assert_eq!(
            written(&page),
            "Domains\nhttps://registrar.example.com/domains\n\nYour domains\n\nexample.com\n\n\
             What can be clicked or typed into (say which by its number):\n\
             [1] a \"example.com\" → https://registrar.example.com/domains/1\n\
             [2] text \"Search\" = \"exam\"\n\
             [3] checkbox \"Auto-renew\" (checked)\n\
             [4] password \"Password\"\n"
        );
        let loading = json!({ "title": "", "url": "about:blank", "state": "loading", "text": "", "elements": [] });
        assert!(written(&loading).contains("still loading"));
    }

    #[test]
    fn the_scripts_never_hand_out_what_a_password_field_holds() {
        // What a field holds is read in one place, and not for passwords.
        assert_eq!(READ.matches("el.value").count(), 2);
        assert!(READ.contains("el.type !== 'password' && el.value"));
        // Finding an element says what it is called, not what is in it.
        assert!(!LOCATE.contains("el.value"));
        assert!(!FOCUS.contains("el.value"));
    }

    #[test]
    fn only_pages_on_the_web_and_only_some_keys() {
        assert!(may_go_to("https://example.com/a?b=c"));
        assert!(may_go_to("http://localhost:3000"));
        for not in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "chrome://settings",
            "data:text/html,x",
            "https://exa\nmple.com/",
        ] {
            assert!(!may_go_to(not), "{not}");
        }
        assert!(is_key("Enter") && is_key("PageDown"));
        assert!(!is_key("F12") && !is_key("enter") && !is_key("Control+L"));
        let button = Located {
            x: 1.0,
            y: 2.0,
            name: "Delete domain".to_owned(),
            kind: "button".to_owned(),
        };
        assert_eq!(button.said(), "\"Delete domain\" (button)");
    }
}
