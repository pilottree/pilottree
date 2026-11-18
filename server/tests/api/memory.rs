//! The shared memory and what goes with it, from a session's AI calling
//! PilotTree's tools to the console's API: what one session writes the
//! next finds; what one may not read is not found; what is taken back is
//! no longer told; manuals; a session's work handed to someone else;
//! reports; and how long what was said is kept.

use serde_json::{Value, json};
use time::Duration;
use uuid::Uuid;

use crate::agents::eventually;
use crate::harness::{Client, TestApp};
use crate::id;
use crate::sessions::{Screen, in_state, terminal};
use crate::timeline::{Shop, sh, shop, turns, working};

/// Counts the lines typed, so that each has a mark of its own.
static MARKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Types a line into the stand-in runtime and waits for what it says of
/// it. A terminal draws what is on the screen again as it scrolls, so
/// what was said before is told apart by a mark printed in front.
async fn says(screen: &mut Screen, line: &str, needle: &str) {
    let mark = format!(
        "MARK{}",
        MARKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    );
    screen.type_in(&format!("env {mark} && {line}\n")).await;
    let after = format!("{mark}=");
    screen
        .shows_that(&format!("after {line:?}: {needle:?}"), |seen| {
            seen.rsplit_once(&after)
                .is_some_and(|(_, rest)| rest.contains(needle))
        })
        .await;
}

/// Types a line and, once it has been answered, sees that the answer
/// does not hold `absent`.
async fn never_says(screen: &mut Screen, line: &str, absent: &str) {
    let n = MARKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (mark, end) = (format!("MARK{n}="), format!("END{n}="));
    screen
        .type_in(&format!("env MARK{n} && {line} && env END{n}\n"))
        .await;
    screen
        .shows_that(&format!("the answer to {line:?}"), |seen| {
            seen.contains(&end)
        })
        .await;
    let (_, answer) = screen.seen.rsplit_once(&mark).unwrap();
    assert!(!answer.contains(absent), "{absent:?} in {answer}");
}

/// The entries the caller is shown, in the states asked for.
async fn entries(client: &mut Client<'_>, status: &str) -> Vec<Value> {
    client
        .get(&format!("/api/v1/memory?status={status}"))
        .await
        .ok()["entries"]
        .as_array()
        .unwrap()
        .clone()
}

async fn one(client: &mut Client<'_>, entry: Uuid) -> Value {
    client.get(&format!("/api/v1/memory/{entry}")).await.ok()
}

/// Lets entries take effect without anyone looking first.
async fn unreviewed(app: &TestApp) {
    sqlx::query(
        "INSERT INTO setting (key, value) VALUES ('memory_approval', '\"auto\"')
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .execute(&app.pool)
    .await
    .unwrap();
}

/// Writes an entry as a person, through the console's API.
async fn written(
    client: &mut Client<'_>,
    node: Uuid,
    kind: &str,
    summary: &str,
    body: &str,
) -> Value {
    client
        .post(
            &format!("/api/v1/nodes/{node}/memory"),
            json!({ "kind": kind, "summary": summary, "body": body }),
        )
        .await
        .ok()
}

fn short(entry: Uuid) -> String {
    entry.to_string()[..8].to_owned()
}

#[tokio::test]
async fn what_one_session_writes_the_next_finds_until_it_is_taken_back() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut ana, _, _, mut hers) = working(&app, &mut shop, "ana").await;
    let before = app.events().await;

    // Nothing is remembered yet, and a session is told so as it starts.
    hers.shows("told at the start").await;
    hers.shows("holds nothing").await;

    // Ana's AI writes down what it learned. As installed, someone looks
    // first: it is a proposal, and no session is told it.
    says(
        &mut hers,
        r#"mcp memory_propose {"kind":"pitfall","summary":"The staging database is shared","body":"Never truncate it: two teams test against it.","paths":["README.md"]}"#,
        "Proposed",
    )
    .await;
    let proposed = entries(&mut shop.owner, "proposed").await;
    assert_eq!(proposed.len(), 1);
    let entry = id(&proposed[0]["id"]);
    assert_eq!(proposed[0]["status"], "proposed");
    assert_eq!(proposed[0]["kind"], "pitfall");
    assert_eq!(proposed[0]["ai"], true);
    assert_eq!(proposed[0]["by"], "ana");
    assert_eq!(proposed[0]["session"]["name"], "the work");
    assert_eq!(proposed[0]["node"]["id"], json!(shop.repository));
    assert_eq!(proposed[0]["paths"], json!(["README.md"]));
    assert_eq!(proposed[0]["can"]["approve"], true);
    assert_eq!(entries(&mut shop.owner, "active").await.len(), 0);
    // It waits for whoever decides, on their home page.
    let home = shop.owner.get("/api/v1/me/home").await.ok();
    assert_eq!(
        home["memory_for_me"][0]["summary"],
        "The staging database is shared"
    );
    assert_eq!(
        ana.get("/api/v1/me/home").await.ok()["memory_for_me"],
        json!([])
    );
    // Whoever wrote it sees it wait, and decides nothing about it.
    let hers_too = entries(&mut ana, "proposed").await;
    assert_eq!(hers_too[0]["can"]["approve"], false);
    ana.post(&format!("/api/v1/memory/{entry}/approve"), json!({}))
        .await
        .refused(403, "forbidden");

    // Another session, meanwhile: it is told nothing, and finds nothing.
    let (_, _, _, mut bens) = working(&app, &mut shop, "ben").await;
    bens.shows("holds nothing").await;
    says(
        &mut bens,
        r#"mcp memory_search {"query":"staging"}"#,
        "Nothing in the shared memory",
    )
    .await;
    says(
        &mut bens,
        &format!(r#"mcp memory_get {{"id":"{entry}"}}"#),
        "tool error",
    )
    .await;

    // Approved: the next session is told it as it starts, finds it, and
    // reads it in full.
    shop.owner
        .post(
            &format!("/api/v1/memory/{entry}/approve"),
            json!({ "note": "true" }),
        )
        .await
        .ok();
    assert_eq!(
        shop.owner.get("/api/v1/me/home").await.ok()["memory_for_me"],
        json!([])
    );
    let (mut cy, _, _, mut cys) = working(&app, &mut shop, "cy").await;
    cys.shows("[pitfall] The staging database is shared").await;
    cys.shows(&format!("id {}", short(entry))).await;
    says(
        &mut cys,
        r#"mcp memory_search {"query":"shared STAGING"}"#,
        "tool result",
    )
    .await;
    says(
        &mut cys,
        &format!(r#"mcp memory_get {{"id":"{}"}}"#, short(entry)),
        "Never truncate it",
    )
    .await;
    // And Ben's, which was running already.
    says(
        &mut bens,
        r#"mcp memory_search {"query":"staging"}"#,
        "[pitfall] The staging",
    )
    .await;

    // Who was handed it is kept: what to look at when it is taken back.
    let shown = eventually(
        &mut shop.owner,
        &format!("/api/v1/memory/{entry}"),
        |entry| entry["uses"].as_i64().is_some_and(|uses| uses >= 3),
    )
    .await;
    assert_eq!(shown["status"], "active");
    assert_eq!(shown["decided_by"], "olivia");
    let used = shown["used"].as_array().unwrap();
    assert!(used.iter().all(|used| used["ai"] == true));
    assert!(
        used.iter()
            .any(|used| used["by"] == "cy" && used["how"] == "read")
    );
    assert!(
        used.iter()
            .any(|used| used["by"] == "ben" && used["how"] == "search")
    );
    // A person leafing through the console is not a use.
    assert_eq!(one(&mut cy, entry).await["uses"], shown["uses"]);

    // Taken back: no session finds it, reads it, or is told it — and it
    // is kept, for whoever decides to see.
    cy.post(&format!("/api/v1/memory/{entry}/revoke"), json!({}))
        .await
        .refused(403, "forbidden");
    shop.owner
        .post(
            &format!("/api/v1/memory/{entry}/revoke"),
            json!({ "note": "no longer so" }),
        )
        .await
        .ok();
    says(
        &mut cys,
        r#"mcp memory_search {"query":"staging database"}"#,
        "Nothing in the shared memory",
    )
    .await;
    says(
        &mut bens,
        &format!(r#"mcp memory_get {{"id":"{}"}}"#, short(entry)),
        "tool error",
    )
    .await;
    never_says(
        &mut bens,
        &format!(r#"mcp memory_get {{"id":"{entry}"}}"#),
        "Never truncate it",
    )
    .await;
    assert_eq!(entries(&mut cy, "active").await.len(), 0);
    let kept = entries(&mut shop.owner, "revoked").await;
    assert_eq!(kept[0]["id"], json!(entry));
    assert_eq!(kept[0]["note"], "no longer so");
    assert_eq!(kept[0]["can"]["restore"], true);
    let (_, _, _, mut dees) = working(&app, &mut shop, "dee").await;
    dees.shows("holds nothing").await;
    // Not twice.
    shop.owner
        .post(&format!("/api/v1/memory/{entry}/revoke"), json!({}))
        .await
        .refused(409, "not_in_that_state");

    // Brought back: found again.
    shop.owner
        .post(&format!("/api/v1/memory/{entry}/restore"), json!({}))
        .await
        .ok();
    says(
        &mut dees,
        r#"mcp memory_search {"query":"staging"}"#,
        "[pitfall] The staging",
    )
    .await;

    let kinds = app.event_types_since(before).await;
    for kind in [
        "memory.proposed",
        "memory.approved",
        "memory.revoked",
        "memory.restored",
    ] {
        assert_eq!(
            kinds.iter().filter(|k| *k == kind).count(),
            1,
            "{kind} in {kinds:?}"
        );
    }

    // What an AI would have it say instead waits too — and until someone
    // has looked, the entry says what it said.
    says(
        &mut dees,
        &format!(r#"mcp memory_update {{"id":"{}","summary":"Staging is shared: ask before truncating"}}"#, short(entry)),
        "Proposed",
    )
    .await;
    assert_eq!(one(&mut shop.owner, entry).await["status"], "active");
    let offered = entries(&mut shop.owner, "proposed").await;
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0]["supersedes"], json!(entry));
    let newer = id(&offered[0]["id"]);
    shop.owner
        .post(&format!("/api/v1/memory/{newer}/approve"), json!({}))
        .await
        .ok();
    let old = one(&mut shop.owner, entry).await;
    assert_eq!(
        (old["status"].as_str(), &old["replaced_by"]),
        (Some("revoked"), &json!(newer))
    );
    let now_told = entries(&mut cy, "active").await;
    assert_eq!(now_told.len(), 1);
    assert_eq!(
        now_told[0]["summary"],
        "Staging is shared: ask before truncating"
    );
    // What an entry says is in no event.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM event WHERE payload::text LIKE '%Never truncate%'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
}

#[tokio::test]
async fn memory_of_a_node_one_may_not_read_is_not_found() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let root = app.root().await;
    let payments = shop.owner.node(root, "folder", "payments").await;
    // The owner's own entries take effect at once: they could approve them.
    let open = written(
        &mut shop.owner,
        shop.repository,
        "convention",
        "Commits are in English",
        "",
    )
    .await;
    assert_eq!(open["status"], "active");
    let closed = written(
        &mut shop.owner,
        payments,
        "fact",
        "The ledger is reconciled on Mondays",
        "By the finance team.",
    )
    .await;
    let (open, closed) = (id(&open["id"]), id(&closed["id"]));

    let (mut ben, benjamin, _, mut bens) = working(&app, &mut shop, "ben").await;
    // A member reads the project's memory — the payments' too, so far.
    assert_eq!(entries(&mut ben, "active").await.len(), 2);
    says(
        &mut bens,
        r#"mcp memory_search {"query":"ledger"}"#,
        "[fact] The ledger",
    )
    .await;

    // Closed to Ben on that node.
    shop.owner
        .grant(payments, ("account", benjamin.id), "memory.read", "deny")
        .await
        .ok();
    let his = entries(&mut ben, "all").await;
    assert_eq!(his.len(), 1);
    assert_eq!(his[0]["id"], json!(open));
    ben.get(&format!("/api/v1/memory/{closed}"))
        .await
        .refused(404, "not_found");
    assert_eq!(
        ben.get("/api/v1/memory?q=ledger").await.ok()["entries"],
        json!([])
    );
    assert_eq!(
        ben.get(&format!("/api/v1/memory?node={payments}"))
            .await
            .ok()["entries"],
        json!([])
    );
    ben.get(&format!("/api/v1/nodes/{payments}/manual"))
        .await
        .refused(404, "not_found");
    // Nor may he do anything with it.
    for action in ["stale", "revoke", "confirm"] {
        ben.post(&format!("/api/v1/memory/{closed}/{action}"), json!({}))
            .await
            .refused(404, "not_found");
    }
    ben.post(
        &format!("/api/v1/memory/{open}/merge"),
        json!({ "into": closed }),
    )
    .await
    .refused(404, "not_found");
    // His session's AI: not by searching, not by its id, not by naming
    // the node, and not as a session starts.
    says(
        &mut bens,
        r#"mcp memory_search {"query":"ledger"}"#,
        "Nothing in the shared memory",
    )
    .await;
    says(
        &mut bens,
        &format!(r#"mcp memory_get {{"id":"{closed}"}}"#),
        "tool error",
    )
    .await;
    says(
        &mut bens,
        r#"mcp memory_search {"query":"Mondays","node":"payments"}"#,
        "Nothing in the shared memory",
    )
    .await;
    says(
        &mut bens,
        r#"mcp memory_search {"query":"English"}"#,
        "[convention] Commits are",
    )
    .await;
    // Being handed nothing is no use of it.
    assert_eq!(one(&mut shop.owner, closed).await["uses"], 1);

    // Nor is he told it as a session starts: what the machine's node
    // remembers is told to a session on it — unless it is closed to him.
    written(
        &mut shop.owner,
        shop.machine.node,
        "fact",
        "The machine reboots on Sundays",
        "",
    )
    .await;
    shop.owner
        .grant(
            shop.machine.node,
            ("account", benjamin.id),
            "memory.read",
            "deny",
        )
        .await
        .ok();
    let again =
        crate::sessions::start_session(&mut ben, shop.repository, &shop.machine, "again", "fake")
            .await;
    let again = id(&again["id"]);
    in_state(&mut ben, again, "idle").await;
    let mut second = terminal(&shop.url, &ben, again, "write").await;
    second.shows("[convention] Commits are in English").await;
    // (Everything it was told is on the screen once it answers.)
    second.type_in("env USER\n").await;
    second.shows("USER=").await;
    assert!(
        !second.seen.contains("reboots on Sundays"),
        "{}",
        second.seen
    );
    assert!(!second.seen.contains("ledger"), "{}", second.seen);

    // Writing is where it is granted: a member's waits for a look; and
    // someone with an account and nothing else neither reads nor writes.
    let proposal = written(
        &mut ben,
        shop.repository,
        "fact",
        "CI takes ten minutes",
        "",
    )
    .await;
    assert_eq!(proposal["status"], "proposed");
    ben.post(
        &format!("/api/v1/nodes/{payments}/memory"),
        json!({ "kind": "fact", "summary": "x" }),
    )
    .await
    .refused(403, "forbidden");
    let (mut vic, _) = app.join(&mut shop.owner, "vic", &[]).await;
    assert_eq!(entries(&mut vic, "all").await.len(), 0);
    vic.get(&format!("/api/v1/memory/{open}"))
        .await
        .refused(404, "not_found");
    vic.post(
        &format!("/api/v1/nodes/{}/memory", shop.repository),
        json!({ "kind": "fact", "summary": "x" }),
    )
    .await
    .refused(404, "not_found");
    // A proposal is not told to another member's session, and its text
    // is not handed to their AI.
    let (_, _, _, mut cys) = working(&app, &mut shop, "cy").await;
    // (Cy's session is told what the machine remembers.)
    cys.shows("[fact] The machine reboots on Sundays").await;
    says(
        &mut cys,
        r#"mcp memory_search {"query":"ten minutes"}"#,
        "Nothing in the shared memory",
    )
    .await;
    says(
        &mut cys,
        &format!(
            r#"mcp memory_get {{"id":"{}"}}"#,
            proposal["id"].as_str().unwrap()
        ),
        "tool error",
    )
    .await;
}

#[tokio::test]
async fn entries_are_checked_kept_fresh_replaced_and_merged() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    unreviewed(&app).await;
    let (mut ana, _, session, mut hers) = working(&app, &mut shop, "ana").await;
    let before = app.events().await;

    // The project lets entries through unreviewed: an AI's takes effect
    // at once.
    says(
        &mut hers,
        r#"mcp memory_propose {"kind":"convention","summary":"The README lists every make target","paths":["./README.md"],"commit":"ABCDEF12"}"#,
        "Written down",
    )
    .await;
    let active = entries(&mut ana, "active").await;
    assert_eq!(active.len(), 1);
    let entry = id(&active[0]["id"]);
    assert_eq!(active[0]["paths"], json!(["README.md"]));
    assert_eq!(active[0]["commit"], "abcdef12");
    assert_eq!(active[0]["needs_check"], false);

    // Nothing with the shape of a credential is kept, whoever writes it.
    let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
    says(
        &mut hers,
        &format!(r#"mcp memory_propose {{"kind":"fact","summary":"The deploy key","body":"It is {key}"}}"#),
        "looks as if it holds a credential",
    )
    .await;
    shop.owner
        .post(
            &format!("/api/v1/nodes/{}/memory", shop.repository),
            json!({ "kind": "fact", "summary": format!("Use {key}") }),
        )
        .await
        .refused(400, "holds_a_secret");
    for bad in [
        json!({ "kind": "rumour", "summary": "x" }),
        json!({ "kind": "fact", "summary": "  " }),
        json!({ "kind": "fact", "summary": "x", "paths": ["/etc/passwd"] }),
        json!({ "kind": "fact", "summary": "x", "commit": "main" }),
    ] {
        shop.owner
            .post(&format!("/api/v1/nodes/{}/memory", shop.repository), bad)
            .await
            .refused(400, "invalid_memory");
    }
    assert_eq!(entries(&mut ana, "all").await.len(), 1);

    // The turn it was written in says so.
    let listed = turns(&mut ana, session, 2).await;
    let first = ana
        .get(&format!("/api/v1/turns/{}", id(&listed[0]["id"])))
        .await
        .ok();
    assert_eq!(
        first["memory"],
        json!([{ "id": entry, "kind": "convention", "summary": "The README lists every make target", "status": "active", "written": true }])
    );

    // A later turn changes a file the entry names: someone should look
    // at it again. Sessions are still told it, with that said.
    says(&mut hers, "write README.md a new target", "wrote").await;
    let stale = eventually(&mut ana, &format!("/api/v1/memory/{entry}"), |entry| {
        entry["needs_check"] == true
    })
    .await;
    assert_eq!(stale["check_reason"], "changed since: README.md");
    assert_eq!(stale["status"], "active");
    assert_eq!(
        ana.get("/api/v1/memory?needs_check=true").await.ok()["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    says(
        &mut hers,
        &format!(r#"mcp memory_get {{"id":"{}"}}"#, short(entry)),
        "has changed since it was written",
    )
    .await;
    // A turn that changes a file and writes down something about it does
    // not mark what it has just written.
    says(
        &mut hers,
        r#"write docs.txt how to run it && mcp memory_propose {"kind":"procedure","summary":"docs.txt says how to run it","paths":["docs.txt"]}"#,
        "Written down",
    )
    .await;
    turns(&mut ana, session, 5).await;
    let fresh = entries(&mut ana, "active").await;
    let about_docs = fresh
        .iter()
        .find(|entry| entry["summary"] == "docs.txt says how to run it")
        .unwrap();
    assert_eq!(about_docs["needs_check"], false);
    shop.owner
        .post(
            &format!("/api/v1/memory/{}/revoke", id(&about_docs["id"])),
            json!({}),
        )
        .await
        .ok();
    // It still holds, says someone who decides.
    ana.post(&format!("/api/v1/memory/{entry}/confirm"), json!({}))
        .await
        .refused(403, "forbidden");
    shop.owner
        .post(&format!("/api/v1/memory/{entry}/confirm"), json!({}))
        .await
        .ok();
    assert_eq!(one(&mut ana, entry).await["needs_check"], false);
    shop.owner
        .post(&format!("/api/v1/memory/{entry}/confirm"), json!({}))
        .await
        .refused(409, "not_in_that_state");

    // Marking it out of date only narrows: whoever writes there may, a
    // session's AI included. Bringing it back is a decision.
    says(
        &mut hers,
        &format!(
            r#"mcp memory_update {{"id":"{}","stale":true,"why":"the targets moved"}}"#,
            short(entry)
        ),
        "Marked out of date",
    )
    .await;
    assert_eq!(one(&mut ana, entry).await["status"], "stale");
    assert_eq!(
        one(&mut ana, entry).await["check_reason"],
        "the targets moved"
    );
    says(
        &mut hers,
        r#"mcp memory_search {"query":"README"}"#,
        "Nothing in the shared memory",
    )
    .await;
    ana.post(&format!("/api/v1/memory/{entry}/restore"), json!({}))
        .await
        .refused(403, "forbidden");
    shop.owner
        .post(&format!("/api/v1/memory/{entry}/restore"), json!({}))
        .await
        .ok();

    // Changing what it says: the new text takes the old entry's place.
    says(
        &mut hers,
        &format!(r#"mcp memory_update {{"id":"{}","summary":"The Makefile documents itself: make help"}}"#, short(entry)),
        "Written down",
    )
    .await;
    let now_active = entries(&mut ana, "active").await;
    assert_eq!(now_active.len(), 1);
    let newer = id(&now_active[0]["id"]);
    assert_ne!(newer, entry);
    assert_eq!(now_active[0]["supersedes"], json!(entry));
    assert_eq!(now_active[0]["paths"], json!(["README.md"]));
    let old = one(&mut ana, entry).await;
    assert_eq!(old["status"], "revoked");
    assert_eq!(old["replaced_by"], json!(newer));

    // Two that say the same are folded into one, by someone who decides.
    let twin = written(
        &mut shop.owner,
        shop.repository,
        "convention",
        "make help lists the targets",
        "",
    )
    .await;
    let twin = id(&twin["id"]);
    ana.post(
        &format!("/api/v1/memory/{twin}/merge"),
        json!({ "into": newer }),
    )
    .await
    .refused(403, "forbidden");
    shop.owner
        .post(
            &format!("/api/v1/memory/{twin}/merge"),
            json!({ "into": twin }),
        )
        .await
        .refused(400, "invalid_memory");
    shop.owner
        .post(
            &format!("/api/v1/memory/{twin}/merge"),
            json!({ "into": newer }),
        )
        .await
        .ok();
    let folded = one(&mut ana, twin).await;
    assert_eq!(
        (folded["status"].as_str(), &folded["replaced_by"]),
        (Some("revoked"), &json!(newer))
    );
    assert_eq!(entries(&mut ana, "active").await.len(), 1);

    // As a document, for keeping in a repository.
    let export = ana
        .get(&format!("/api/v1/nodes/{}/memory/export", shop.repository))
        .await
        .ok();
    assert_eq!(export["entries"], 1);
    let markdown = export["markdown"].as_str().unwrap();
    assert!(markdown.starts_with("# What is remembered about app\n"));
    assert!(markdown.contains("## Conventions\n\n### The Makefile documents itself: make help\n"));
    assert!(markdown.contains("Files: `README.md`"));
    assert!(!markdown.contains("make help lists the targets"));

    let kinds = app.event_types_since(before).await;
    for kind in [
        "memory.added",
        "memory.confirmed",
        "memory.marked_stale",
        "memory.restored",
        "memory.merged",
    ] {
        assert!(kinds.iter().any(|k| k == kind), "{kind} in {kinds:?}");
    }
}

#[tokio::test]
async fn a_manual_is_drafted_by_anyone_who_writes_and_published_by_a_person_who_decides() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    // Even where the memory is unreviewed, a page for people is read by
    // a person first.
    unreviewed(&app).await;
    let (mut ana, _, _, mut hers) = working(&app, &mut shop, "ana").await;
    let page = format!("/api/v1/nodes/{}/manual", shop.repository);
    let before = app.events().await;

    let empty = ana.get(&page).await.ok();
    assert_eq!(empty["page"], Value::Null);
    assert_eq!(empty["can"], json!({ "write": true, "publish": false }));
    says(&mut hers, r#"mcp manual_get {}"#, "has no manual page yet").await;

    // An AI drafts; nobody is shown a draft as the page.
    says(
        &mut hers,
        r##"mcp manual_propose {"title":"The app","body":"# The app\n\nAsk Olivia. Deployed on Fridays."}"##,
        "Drafted",
    )
    .await;
    let drafted = ana.get(&page).await.ok();
    assert_eq!(drafted["page"], Value::Null);
    let draft = &drafted["versions"][0];
    assert_eq!(
        (
            draft["status"].as_str(),
            draft["ai"].as_bool(),
            draft["by"].as_str()
        ),
        (Some("draft"), Some(true), Some("ana"))
    );
    let version = id(&draft["id"]);
    ana.post(
        &format!("/api/v1/manual-versions/{version}/publish"),
        json!({}),
    )
    .await
    .refused(403, "forbidden");
    let whole = shop
        .owner
        .get(&format!("/api/v1/manual-versions/{version}"))
        .await
        .ok();
    assert!(
        whole["body"]
            .as_str()
            .unwrap()
            .contains("Deployed on Fridays.")
    );

    // Published by a person who decides: everyone who reads the node's
    // memory reads it, a session's AI too.
    shop.owner
        .post(
            &format!("/api/v1/manual-versions/{version}/publish"),
            json!({}),
        )
        .await
        .ok();
    let shown = ana.get(&page).await.ok();
    assert_eq!(shown["page"]["title"], "The app");
    assert_eq!(shown["page"]["published_by"], "olivia");
    assert_eq!(shown["page"]["maybe_stale_since"], Value::Null);
    says(
        &mut hers,
        r#"mcp manual_get {"node":"app"}"#,
        "Deployed on Fridays.",
    )
    .await;
    // A session that starts now is told there is one.
    let (_, _, _, mut bens) = working(&app, &mut shop, "ben").await;
    bens.shows("There is a manual page").await;

    // Someone who decides writes and publishes in one; the earlier
    // version stays, and can be published again.
    let second = shop
        .owner
        .post(
            &page,
            json!({ "title": "The app", "body": "Deployed on Thursdays." }),
        )
        .await
        .ok();
    assert_eq!(second["published"], true);
    assert!(
        ana.get(&page).await.ok()["page"]["body"]
            .as_str()
            .unwrap()
            .contains("Thursdays")
    );
    // A member's own is a draft, and can be sent back.
    let third = ana
        .post(
            &page,
            json!({ "title": "The app", "body": "Deployed whenever." }),
        )
        .await
        .ok();
    assert_eq!(third["published"], false);
    shop.owner
        .post(
            &format!("/api/v1/manual-versions/{}/reject", id(&third["id"])),
            json!({ "note": "not so" }),
        )
        .await
        .ok();
    shop.owner
        .post(
            &format!("/api/v1/manual-versions/{}/reject", id(&third["id"])),
            json!({}),
        )
        .await
        .refused(409, "not_in_that_state");
    assert_eq!(
        ana.get(&page).await.ok()["versions"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    shop.owner
        .post(
            &format!("/api/v1/manual-versions/{version}/publish"),
            json!({}),
        )
        .await
        .ok();
    assert!(
        ana.get(&page).await.ok()["page"]["body"]
            .as_str()
            .unwrap()
            .contains("Fridays")
    );

    // No credential in a page; and a page says something.
    let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
    shop.owner
        .post(
            &page,
            json!({ "title": "The app", "body": format!("The key is {key}") }),
        )
        .await
        .refused(400, "holds_a_secret");
    shop.owner
        .post(&page, json!({ "title": " ", "body": "x" }))
        .await
        .refused(400, "invalid_manual");

    // The node is changed after the page was written: it may be wrong now.
    app.advance(Duration::minutes(5));
    shop.owner
        .patch(
            &format!("/api/v1/nodes/{}", shop.repository),
            json!({ "name": "app-next" }),
        )
        .await
        .ok();
    assert!(ana.get(&page).await.ok()["page"]["maybe_stale_since"].is_string());

    // Someone who may not read the node's memory reads no page of it —
    // and sees no draft, whoever they are.
    let (mut vic, _) = app.join(&mut shop.owner, "vic", &[]).await;
    vic.get(&page).await.refused(404, "not_found");
    vic.get(&format!("/api/v1/manual-versions/{version}"))
        .await
        .refused(404, "not_found");
    let (mut mia, _) = app.join(&mut shop.owner, "mia", &["member"]).await;
    assert!(mia.get(&page).await.ok()["page"]["body"].is_string());

    let kinds = app.event_types_since(before).await;
    assert_eq!(kinds.iter().filter(|k| *k == "manual.drafted").count(), 2);
    assert_eq!(kinds.iter().filter(|k| *k == "manual.published").count(), 3);
    assert_eq!(kinds.iter().filter(|k| *k == "manual.rejected").count(), 1);
}

/// A session started to carry a handover on.
async fn carried_on<'a>(
    client: &mut Client<'a>,
    shop: &Shop<'_>,
    handover: Uuid,
    name: &str,
) -> (Uuid, Screen) {
    let body = json!({
        "node_id": shop.repository, "agent_id": shop.machine.agent, "name": name,
        "runtime": "fake", "handover": handover,
    });
    let session = id(&client.post("/api/v1/sessions", body).await.ok()["id"]);
    in_state(client, session, "idle").await;
    let mut screen = terminal(&shop.url, client, session, "write").await;
    screen.shows("stand-in runtime").await;
    (session, screen)
}

#[tokio::test]
async fn a_sessions_work_is_handed_to_someone_who_carries_it_on_from_its_branch() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut ana, _, session, mut hers) = working(&app, &mut shop, "ana").await;
    let (mut ben, benjamin, _, _) = working(&app, &mut shop, "ben").await;
    let (mut cy, _, _, _) = working(&app, &mut shop, "cy").await;
    let item = ana
        .post(
            "/api/v1/work-items",
            json!({ "title": "Coupons", "node": shop.repository }),
        )
        .await
        .ok();
    let item = id(&item["id"]);
    ana.post(
        &format!("/api/v1/work-items/{item}/links"),
        json!({ "kind": "session", "id": session }),
    )
    .await
    .ok();
    says(
        &mut hers,
        "write coupons.txt half of the coupon rules && describe feature Start on coupons",
        "wrote",
    )
    .await;
    turns(&mut ana, session, 1).await;
    let before = app.events().await;

    // Only the session's owner hands its work over, and to someone else.
    let give = format!("/api/v1/sessions/{session}/handover");
    ben.post(&give, json!({}))
        .await
        .refused(403, "not_session_owner");
    let me = ana.get("/api/v1/me").await.ok();
    ana.post(&give, json!({ "to": me["id"] }))
        .await
        .refused(400, "invalid_recipient");
    let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
    ana.post(&give, json!({ "note": format!("the key is {key}") }))
        .await
        .refused(400, "holds_a_secret");
    assert_eq!(
        ana.get(&format!("/api/v1/sessions/{session}")).await.ok()["can"]["hand_over"],
        true
    );

    let given = ana
        .post(
            &give,
            json!({ "to": benjamin.id, "note": "The rules for expiry are not written yet." }),
        )
        .await
        .ok();
    let handover = id(&given["id"]);
    ana.post(&give, json!({}))
        .await
        .refused(409, "handover_open");
    // The machine sends the branch to where the code comes from, under
    // its own name; nothing else there is touched.
    let path = format!("/api/v1/handovers/{handover}");
    let ready = eventually(&mut ana, &path, |handover| handover["state"] == "ready").await;
    let branch = ready["branch"].as_str().unwrap().to_owned();
    assert!(branch.starts_with("pt/"));
    let there = sh(
        &shop.origin,
        "git for-each-ref --format='%(refname:short) %(objectname)' refs/heads",
    );
    assert!(
        there.contains(&format!("{branch} {}", ready["commit"].as_str().unwrap())),
        "{there}"
    );
    assert_eq!(sh(&shop.origin, "git show main:README.md"), "hello\n");
    // Where the work stands, from the records — and in Ana's words.
    let summary = ready["summary"].as_str().unwrap();
    assert!(summary.contains("Handed over by ana. About app."));
    assert!(summary.contains("- #1 Start on coupons — 1 files, +1 −0"));
    assert!(summary.contains("- `coupons.txt`"));
    assert!(summary.contains("The rules for expiry are not written yet."));
    assert!(summary.contains("- Coupons (open)"));
    assert!(summary.contains("Nothing that verifies anything was run"));
    // What was said in the session is not in it.
    assert!(!summary.contains("half of the coupon rules"));
    assert_eq!(ready["can"], json!({ "take": false, "withdraw": true }));
    assert_eq!(
        ana.get(&format!("/api/v1/sessions/{session}")).await.ok()["handover"]["state"],
        "ready"
    );

    // It is for Ben: he is shown it; Cy, who sees the same node, is not.
    let his = ben.get("/api/v1/me/home").await.ok();
    assert_eq!(his["handovers_for_me"][0]["id"], json!(handover));
    assert_eq!(his["handovers_for_me"][0]["by"], "ana");
    assert_eq!(ben.get(&path).await.ok()["can"]["take"], true);
    cy.get(&path).await.refused(404, "not_found");
    assert_eq!(
        cy.get("/api/v1/handovers").await.ok()["handovers"],
        json!([])
    );
    assert_eq!(
        cy.get("/api/v1/me/home").await.ok()["handovers_for_me"],
        json!([])
    );
    let start = |handover: Uuid| {
        json!({
            "node_id": shop.repository, "agent_id": shop.machine.agent, "name": "take",
            "runtime": "fake", "handover": handover,
        })
    };
    cy.post("/api/v1/sessions", start(handover))
        .await
        .refused(404, "not_found");
    // Nobody takes their own; and not about another node.
    ana.post("/api/v1/sessions", start(handover))
        .await
        .refused(403, "own_request");
    let root = app.root().await;
    let other = shop.owner.node(root, "folder", "other").await;
    shop.owner
        .grant(other, ("account", benjamin.id), "session.manage", "allow")
        .await
        .ok();
    let mut elsewhere = start(handover);
    elsewhere["node_id"] = json!(other);
    ben.post("/api/v1/sessions", elsewhere)
        .await
        .refused(400, "not_its_node");

    // Ben carries it on: a session of his own, as himself, that begins
    // where Ana's branch was — and the work item is his session's too.
    let (his_session, mut his_screen) =
        carried_on(&mut ben, &shop, handover, "coupons, carried on").await;
    says(
        &mut his_screen,
        "run cat coupons.txt",
        "half of the coupon rules",
    )
    .await;
    let shown = ben
        .get(&format!("/api/v1/sessions/{his_session}"))
        .await
        .ok();
    assert_eq!(shown["carries_on"]["from"], "ana");
    assert_eq!(shown["carries_on"]["id"], json!(handover));
    assert_ne!(shown["branch"], json!(branch));
    assert!(shown["branch"].as_str().unwrap().starts_with("pt/"));
    let taken = ana.get(&path).await.ok();
    assert_eq!(taken["state"], "taken");
    assert_eq!(taken["taken_by"], "ben");
    assert_eq!(taken["taken_session"], json!(his_session));
    let links = ben.get(&format!("/api/v1/work-items/{item}")).await.ok()["links"].clone();
    let sessions: Vec<&Value> = links
        .as_array()
        .unwrap()
        .iter()
        .filter(|link| link["kind"] == "session")
        .collect();
    assert_eq!(sessions.len(), 2);
    // Ana's session is as it was: nothing moved.
    assert_eq!(
        ana.get(&format!("/api/v1/sessions/{session}")).await.ok()["state"],
        "idle"
    );
    // Taken once.
    ben.post("/api/v1/sessions", start(handover))
        .await
        .refused(409, "not_in_that_state");
    ana.post(&format!("{path}/withdraw"), json!({}))
        .await
        .refused(409, "not_in_that_state");

    // For nobody in particular: whoever sees the node may take it — until
    // it is taken back.
    let open = ana.post(&give, json!({})).await.ok();
    let open = id(&open["id"]);
    let open_path = format!("/api/v1/handovers/{open}");
    eventually(&mut cy, &open_path, |handover| handover["state"] == "ready").await;
    assert_eq!(cy.get(&open_path).await.ok()["can"]["take"], true);
    cy.post(&format!("{open_path}/withdraw"), json!({}))
        .await
        .refused(403, "not_session_owner");
    ana.post(&format!("{open_path}/withdraw"), json!({}))
        .await
        .ok();
    cy.post("/api/v1/sessions", start(open))
        .await
        .refused(409, "not_in_that_state");

    // Where the code comes from cannot be reached: the handover says so,
    // and is not there to be taken.
    let away = shop.origin.with_extension("away");
    std::fs::rename(&shop.origin, &away).unwrap();
    let lost = ana.post(&give, json!({})).await.ok();
    let lost_path = format!("/api/v1/handovers/{}", id(&lost["id"]));
    let failed = eventually(&mut ana, &lost_path, |handover| {
        handover["state"] == "failed"
    })
    .await;
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("could not be sent"),
        "{failed}"
    );
    assert_eq!(failed["summary"], "");
    cy.post("/api/v1/sessions", start(id(&lost["id"])))
        .await
        .refused(409, "not_in_that_state");
    std::fs::rename(&away, &shop.origin).unwrap();

    let kinds = app.event_types_since(before).await;
    for (kind, count) in [
        ("handover.created", 3),
        ("handover.failed", 1),
        ("handover.ready", 2),
        ("handover.taken", 1),
        ("handover.withdrawn", 1),
    ] {
        assert_eq!(
            kinds.iter().filter(|k| *k == kind).count(),
            count,
            "{kind} in {kinds:?}"
        );
    }
    // The note is in no event.
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM event WHERE payload::text LIKE '%expiry%'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
}

#[tokio::test]
async fn a_report_says_what_the_records_say_and_content_is_kept_as_long_as_it_is_set() {
    let app = TestApp::new().await;
    let mut shop = shop(&app).await;
    let (mut ana, anna, session, mut hers) = working(&app, &mut shop, "ana").await;
    says(
        &mut hers,
        "write coupons.txt the coupon rules && run echo printed-by-a-command && describe feature Coupons can be redeemed",
        "wrote",
    )
    .await;
    let listed = turns(&mut ana, session, 1).await;
    let turn = id(&listed[0]["id"]);
    written(
        &mut shop.owner,
        shop.repository,
        "decision",
        "Coupons expire after a year",
        "",
    )
    .await;

    // The week, for whoever sees the node — and of what they see.
    let report = ana
        .get(&format!("/api/v1/nodes/{}/report", shop.repository))
        .await
        .ok();
    assert_eq!(report["turns"], 1);
    assert_eq!(report["remembered"], 1);
    let text = report["markdown"].as_str().unwrap();
    assert!(text.starts_with("# app: "));
    assert!(text.contains("- ana: 1 turns in 1 sessions, 1 of which changed something (+1 −0)"));
    assert!(text.contains("- feature: 1 turns"));
    assert!(text.contains("- Coupons can be redeemed (ana, app)"));
    assert!(text.contains("- [decision] Coupons expire after a year (olivia)"));
    assert!(!text.contains("the coupon rules"));
    ana.get(&format!("/api/v1/nodes/{}/report?days=0", shop.repository))
        .await
        .refused(400, "invalid_period");
    let (mut vic, victor) = app.join(&mut shop.owner, "vic", &[]).await;
    vic.get(&format!("/api/v1/nodes/{}/report", shop.repository))
        .await
        .refused(404, "not_found");
    // Seeing the node is seeing what was done on it — not what it remembers.
    shop.owner
        .grant(shop.repository, ("account", victor.id), "view", "allow")
        .await
        .ok();
    let outline = vic
        .get(&format!("/api/v1/nodes/{}/report", shop.repository))
        .await
        .ok();
    assert_eq!(
        (outline["turns"].as_i64(), outline["remembered"].as_i64()),
        (Some(1), Some(0))
    );
    assert!(
        !outline["markdown"]
            .as_str()
            .unwrap()
            .contains("Coupons expire")
    );
    // Outside the days asked about, nothing.
    app.advance(Duration::days(3));
    let mut ana = Client::sign_in(&app, &anna).await;
    let later = ana
        .get(&format!("/api/v1/nodes/{}/report?days=2", shop.repository))
        .await
        .ok();
    assert_eq!(later["turns"], 0);
    assert!(
        later["markdown"]
            .as_str()
            .unwrap()
            .contains("No turn was recorded.")
    );

    // As installed, everything is kept.
    let path = format!("/api/v1/turns/{turn}");
    assert_eq!(
        pilottree_server::retention::run(&app.state).await.unwrap(),
        Default::default()
    );
    let whole = ana.get(&path).await.ok();
    assert!(
        whole["patch"]
            .as_str()
            .unwrap()
            .contains("+the coupon rules")
    );
    assert_eq!(whole["content_expired_at"], Value::Null);

    // Kept for two days: what was said, what was printed and the change
    // as text are gone; that it happened, its title, its files and its
    // commit stay — and so does the event log.
    app.setting("retention_content_days", 2).await;
    let events = app.events().await;
    let removed = pilottree_server::retention::run(&app.state).await.unwrap();
    assert_eq!(
        (removed.turns, removed.deliveries, removed.operations),
        (1, 0, 0)
    );
    let after = ana.get(&path).await.ok();
    assert!(after["content_expired_at"].is_string());
    assert_eq!(after["prompt"], "");
    assert_eq!(after["patch"], "");
    assert_eq!(after["title"], "Coupons can be redeemed");
    assert_eq!(after["file_list"][0]["path"], "coupons.txt");
    assert_eq!(after["commit"], whole["commit"]);
    let steps = after["step_list"].as_array().unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[1]["target"], "echo printed-by-a-command");
    assert_eq!(steps[1]["output"], "");
    assert_eq!(app.event_types_since(events).await, ["retention.swept"]);
    assert_eq!(app.events().await, events + 1);
    // Once: what is gone is not removed again.
    assert_eq!(
        pilottree_server::retention::run(&app.state).await.unwrap(),
        Default::default()
    );
    // The memory is not content of that kind.
    assert_eq!(entries(&mut ana, "active").await.len(), 1);
}
