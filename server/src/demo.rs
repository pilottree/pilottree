//! A demonstration: PilotTree with made-up people, a made-up project and a
//! stand-in machine, for someone to look around in without a machine of
//! their own or an AI account.
//!
//! **This is the one way into PilotTree without a password**, so it is
//! kept apart and kept small:
//!
//! - A server is a demonstration only when it was started as one
//!   (`PILOTTREE_DEMO`) *and* its database is marked as one. The mark is
//!   made by the first start of a demonstration on a database that has
//!   never held anything, and by nothing else; and a server not started as
//!   a demonstration refuses a database that carries it ([`prepare`]).
//!   So an installation that people use cannot become one by a setting,
//!   and one cannot be mistaken for an installation.
//! - The routes below exist only in such a server ([`routes`] is not
//!   called otherwise): elsewhere there is nothing at their addresses.
//! - Its people are made the way everyone is — a setup code, invitations,
//!   a second step — with passwords and second steps nobody is told. The
//!   way in is [`sign_in`], which lets anyone be one of them.
//! - Everything else it shows is made by asking this server's own API as
//!   those people ([`Actor`]): the same rules, the same records.
//!
//! Anyone who can reach a demonstration can be anyone in it. The compose
//! file it comes with listens on the computer it runs on and nowhere else.

use std::time::Duration as Wait;

use axum::Router;
use axum::body::Body as HttpBody;
use axum::extract::State;
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use pilottree_core::builtin::event;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

use crate::authz::{Permit, Stage, Via};
use crate::crypto::{self, totp};
use crate::error::{ApiError, ApiResult};
use crate::http::Policy::{Public, SignedIn};
use crate::http::{Api, Body, Me, Meta, RequestMeta, session_cookie_name, with_session_cookie};
use crate::state::AppState;
use crate::{accounts, events, sessions, settings};

/// Someone a visitor can be.
pub struct Person {
    pub username: &'static str,
    pub name: &'static str,
    /// What they are in the project, for the console to say in its own words.
    pub part: &'static str,
}

/// The people of a demonstration. The first sets it up and owns the project.
pub const PEOPLE: [Person; 3] = [
    Person {
        username: "ada",
        name: "Ada Park",
        part: "owner",
    },
    Person {
        username: "ben",
        name: "Ben Okafor",
        part: "developer",
    },
    Person {
        username: "chen",
        name: "Chen Wei",
        part: "reviewer",
    },
];

/// The node the stand-in machine's agent belongs to.
pub const MACHINE: &str = "demo-1";
const PROJECT: &str = "The shop";
const REPOSITORY: &str = "shop";
const STAGING: &str = "shop (staging)";

/// How far the story has been told.
const SCENE_SET: i32 = 1;
const STORY_TOLD: i32 = 2;
/// It could not be told to the end; what was told of it is there.
const STORY_STOPPED: i32 = 3;

/// Makes sure the server and its database agree about what this is. Run
/// at every start, after the schema is there and before anything listens.
pub async fn prepare(pool: &PgPool, demo: bool, now: OffsetDateTime) -> Result<(), String> {
    let fail = |error: sqlx::Error| error.to_string();
    let marked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM demonstration)")
        .fetch_one(pool)
        .await
        .map_err(fail)?;
    match (demo, marked) {
        (false, false) | (true, true) => Ok(()),
        (false, true) => Err(
            "this database is a demonstration's: anyone could be anyone in it. It runs only \
             with PILOTTREE_DEMO=true; an installation for people to use starts on a database \
             of its own."
                .to_owned(),
        ),
        (true, false) => {
            // In one statement: the mark is made only if nobody has an
            // account at that very moment.
            let marked = sqlx::query(
                "INSERT INTO demonstration (began_at)
                 SELECT $1 WHERE NOT EXISTS (SELECT 1 FROM account)",
            )
            .bind(now)
            .execute(pool)
            .await
            .map_err(fail)?
            .rows_affected();
            if marked == 0 {
                return Err(
                    "PILOTTREE_DEMO is set, and this database holds an installation: a \
                     demonstration lets anyone in as anyone, so it starts only on a database \
                     that has never held anything."
                        .to_owned(),
                );
            }
            Ok(())
        }
    }
}

async fn told(pool: &PgPool) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT told FROM demonstration")
        .fetch_one(pool)
        .await
}

async fn set_told(pool: &PgPool, told: i32) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE demonstration SET told = $1")
        .bind(told)
        .execute(pool)
        .await
        .map(|_| ())
}

/// The demonstration's own routes. Only a demonstration has them.
#[must_use]
#[rustfmt::skip]
pub fn routes(api: Api) -> Api {
    api
        .route("GET",  "/api/v1/demo",         Public,   false, "A demonstration: who a visitor can be, and how far it has been set up", info)
        .route("POST", "/api/v1/demo/sign-in", Public,   false, "A demonstration: be one of its people", sign_in)
        .route("POST", "/api/v1/demo/confirm", SignedIn, false, "A demonstration: confirm identity, which here asks nothing", confirm)
        .route("POST", "/api/v1/demo/machine", Public,   false, "A demonstration: an enrolment code for its stand-in machine", machine)
}

async fn account_of(pool: &PgPool, username: &str) -> ApiResult<Option<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM account WHERE username = $1 AND status = 'active'")
            .bind(username)
            .fetch_optional(pool)
            .await?,
    )
}

async fn machine_online(state: &AppState) -> ApiResult<bool> {
    let agent: Option<Uuid> = sqlx::query_scalar(
        "SELECT a.id FROM agent a JOIN node n ON n.id = a.node_id WHERE n.name = $1 AND a.status = 'active'",
    )
    .bind(MACHINE)
    .fetch_optional(&state.pool)
    .await?;
    Ok(agent.is_some_and(|agent| state.agents.is_online(agent)))
}

/// Who a visitor can be, and whether the demonstration is ready for them.
async fn info(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let told = told(&state.pool).await?;
    let people: Vec<Value> = PEOPLE
        .iter()
        .map(|person| json!({ "username": person.username, "name": person.name, "part": person.part }))
        .collect();
    Ok(axum::Json(json!({
        "people": people,
        // Its people and its project are there.
        "ready": told >= SCENE_SET,
        "machine_online": machine_online(&state).await?,
        // Its sessions have done their work: something waits for a decision.
        "story_told": told == STORY_TOLD,
        // It was begun and could not be finished: the log says where.
        "story_stopped": told == STORY_STOPPED,
    })))
}

/// A session of an account, fully signed in and with identity confirmed
/// this moment. The demonstration's whole way in.
async fn open(
    state: &AppState,
    account: Uuid,
    meta: &RequestMeta,
) -> ApiResult<(String, Duration)> {
    // Said here once more, where the door is: whoever calls this, it opens
    // only in a demonstration.
    if !state.config.demo {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "there is nothing at this address",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let settings = settings::load(&mut tx).await?;
    let ttl = Duration::hours(settings.session_absolute_hours);
    let token = accounts::open_session(&mut tx, account, Stage::Full, ttl, meta).await?;
    sqlx::query("UPDATE login_session SET reauth_at = $2 WHERE token_hash = $1")
        .bind(crypto::sha256(token.as_bytes()))
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    let permit = Permit::signing_in(Some(account), meta.request_id, meta.ip.clone());
    events::append(
        &mut tx,
        &permit,
        event::AUTH_LOGIN,
        None,
        json!({ "method": "demonstration" }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok((token, ttl))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInBody {
    username: String,
}

/// Lets the caller be one of the demonstration's people — and nobody else:
/// an account someone made inside the demonstration signs in as accounts do.
async fn sign_in(
    State(state): State<AppState>,
    Meta(meta): Meta,
    Body(body): Body<SignInBody>,
) -> ApiResult<Response> {
    let nobody = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "the demonstration has nobody of that name",
        )
    };
    let person = PEOPLE
        .iter()
        .find(|person| person.username == body.username)
        .ok_or_else(nobody)?;
    let account = account_of(&state.pool, person.username)
        .await?
        .ok_or_else(nobody)?;
    let (token, ttl) = open(&state, account, &meta).await?;
    Ok(with_session_cookie(
        &state,
        Some((&token, ttl)),
        json!({ "stage": Stage::Full.as_str() }),
    ))
}

/// Confirms identity for the next few minutes, as a password and a fresh
/// code do elsewhere. Here there is nothing to ask: whoever is at the
/// console chose who to be.
async fn confirm(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    // A token is never a person at the console, here either.
    let Some(session) = me.session.filter(|_| me.token.is_none()) else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "not_with_a_token",
            "identity is confirmed by a person, not by an API token",
        ));
    };
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE login_session SET reauth_at = $2 WHERE id = $1")
        .bind(session)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &me.permit_self(),
        event::AUTH_REAUTH,
        None,
        json!({ "method": "demonstration" }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// An enrolment code for the stand-in machine, to whoever asks: it has
/// nobody to type one in for it. Not while its agent is connected — a new
/// code would put that agent out.
async fn machine(State(state): State<AppState>) -> ApiResult<String> {
    let unready = |message: &'static str| ApiError::new(StatusCode::CONFLICT, "not_now", message);
    if told(&state.pool).await? < SCENE_SET {
        return Err(unready("the demonstration is still being set up"));
    }
    if machine_online(&state).await? {
        return Err(unready("the stand-in machine is connected already"));
    }
    let owner = Actor::be(&state, PEOPLE[0].username)
        .await
        .map_err(ApiError::internal)?;
    let node = owner.node(MACHINE).await.map_err(ApiError::internal)?;
    let made = owner
        .post(&format!("/api/v1/nodes/{node}/agent"), json!({}))
        .await
        .map_err(ApiError::internal)?;
    Ok(made["code"].as_str().unwrap_or_default().to_owned())
}

// ───────────────────────── asking this server as someone ─────────────────────────

/// One of the demonstration's people, asking this server's own API: every
/// request goes through the same router, the same sign-in check and the
/// same rules as one from a browser.
pub struct Actor {
    router: Router,
    /// The session cookie as a browser would send it back: `name=value`.
    cookie: String,
}

type Told<T> = Result<T, String>;

impl Actor {
    /// Nobody yet: for the requests that make someone.
    fn visitor(state: &AppState) -> Self {
        Self {
            router: crate::router(state.clone()),
            cookie: String::new(),
        }
    }

    /// One of the demonstration's people, signed in as [`sign_in`] does it.
    pub async fn be(state: &AppState, username: &str) -> Told<Self> {
        let account = account_of(&state.pool, username)
            .await
            .map_err(|error| error.message)?
            .ok_or_else(|| format!("the demonstration has no {username} yet"))?;
        let meta = RequestMeta {
            request_id: Uuid::new_v4(),
            ip: None,
            user_agent: Some("the demonstration".to_owned()),
            now: state.now(),
        };
        let (token, _) = open(state, account, &meta)
            .await
            .map_err(|error| error.message)?;
        let mut actor = Self::visitor(state);
        actor.cookie = format!("{}={token}", session_cookie_name(&state.config));
        Ok(actor)
    }

    async fn ask(&mut self, method: &str, path: &str, body: Option<Value>) -> Told<Value> {
        let mut request = Request::builder().method(method).uri(path);
        if !self.cookie.is_empty() {
            request = request.header(COOKIE, self.cookie.as_str());
        }
        let request = match body {
            Some(body) => request
                .header(CONTENT_TYPE, "application/json")
                .body(HttpBody::from(body.to_string())),
            None => request.body(HttpBody::empty()),
        }
        .map_err(|error| error.to_string())?;
        let response = match self.router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        // Signing in further changes the session, as it does in a browser.
        if let Some(set) = response
            .headers()
            .get(SET_COOKIE)
            .and_then(|set| set.to_str().ok())
        {
            let pair = set.split(';').next().unwrap_or_default().trim();
            if pair
                .split_once('=')
                .is_some_and(|(_, value)| !value.is_empty())
            {
                pair.clone_into(&mut self.cookie);
            }
        }
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|error| error.to_string())?
            .to_bytes();
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status.is_success() {
            Ok(answer)
        } else {
            let said = answer["error"]["message"]
                .as_str()
                .unwrap_or("no reason given");
            Err(format!("{method} {path}: {status}: {said}"))
        }
    }

    pub async fn get(&self, path: &str) -> Told<Value> {
        self.same().ask("GET", path, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Told<Value> {
        self.same().ask("POST", path, Some(body)).await
    }

    async fn put(&self, path: &str, body: Value) -> Told<Value> {
        self.same().ask("PUT", path, Some(body)).await
    }

    async fn patch(&self, path: &str, body: Value) -> Told<Value> {
        self.same().ask("PATCH", path, Some(body)).await
    }

    /// The same person again, for a request that leaves their session as it is.
    fn same(&self) -> Self {
        Self {
            router: self.router.clone(),
            cookie: self.cookie.clone(),
        }
    }

    /// The second step every account sets up before it can do anything.
    /// The secret is used once, here, and kept nowhere.
    async fn enrol(&mut self, now: OffsetDateTime) -> Told<()> {
        let begun = self
            .ask("POST", "/api/v1/me/totp/begin", Some(json!({})))
            .await?;
        let secret = data_encoding::BASE32_NOPAD
            .decode(begun["secret"].as_str().unwrap_or_default().as_bytes())
            .map_err(|_| "the second step's secret could not be read".to_owned())?;
        let code = totp::code(&secret, totp::step_at(now.unix_timestamp()));
        self.ask(
            "POST",
            "/api/v1/me/totp/confirm",
            Some(json!({ "code": code })),
        )
        .await
        .map(|_| ())
    }

    /// A node the person sees, by its name.
    pub async fn node(&self, name: &str) -> Told<Uuid> {
        let tree = self.get("/api/v1/tree").await?;
        tree["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|node| node["name"] == name)
            .and_then(|node| id_of(node).ok())
            .ok_or_else(|| format!("there is no node called {name}"))
    }

    async fn make(&self, parent: Uuid, kind: &str, name: &str, more: Value) -> Told<Uuid> {
        let mut body = json!({ "parent_id": parent, "type": kind, "name": name });
        if let (Some(body), Some(more)) = (body.as_object_mut(), more.as_object()) {
            body.extend(more.clone());
        }
        id_of(&self.post("/api/v1/nodes", body).await?)
    }
}

fn id_of(value: &Value) -> Told<Uuid> {
    value["id"]
        .as_str()
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| format!("no id in {value}"))
}

// ───────────────────────── what a visitor finds ─────────────────────────

/// A password nobody is told: the demonstration's people are not signed
/// in to with one.
fn unknown_password() -> String {
    crypto::random_token()
}

/// The people, the project and what is written down about it. Made once.
async fn set_the_scene(state: &AppState) -> Told<()> {
    let now = state.now();
    let code = crate::offer_setup_code(&state.pool, now)
        .await
        .map_err(|error| error.message)?
        .ok_or("someone has an account here already")?;

    // The first of them sets PilotTree up, as the first person always does.
    let first = &PEOPLE[0];
    let mut ada = Actor::visitor(state);
    ada.ask(
        "POST",
        "/api/v1/setup/admin",
        Some(json!({
            "code": code, "username": first.username, "display_name": first.name,
            "password": unknown_password(), "project_name": PROJECT,
        })),
    )
    .await?;
    ada.enrol(now).await?;
    let root = id_of(&json!({ "id": ada.get("/api/v1/tree").await?["root"] }))?;

    // What a developer and a reviewer may do, as two roles.
    let roles = [
        (
            "developer",
            "Developers",
            &[
                "view",
                "read",
                "exec",
                "deploy.script",
                "session.manage",
                "session.watch",
                "memory.read",
                "memory.write",
                "transcript.read",
                "secret.use",
            ][..],
        ),
        (
            "reviewer",
            "Reviewers",
            &[
                "view",
                "read",
                "approval.decide",
                "deliver.approve",
                "memory.read",
                "memory.write",
                "memory.approve",
                "transcript.read",
                "audit.read",
            ][..],
        ),
    ];
    let mut others = Vec::new();
    for (person, (key, name, capabilities)) in PEOPLE[1..].iter().zip(roles) {
        let role = id_of(
            &ada.post("/api/v1/roles", json!({ "key": key, "name": name }))
                .await?,
        )?;
        for capability in capabilities {
            let grant = json!({ "subject_type": "role", "subject_id": role, "capability": capability, "effect": "allow" });
            ada.post(&format!("/api/v1/nodes/{root}/grants"), grant)
                .await?;
        }
        let invite = ada
            .post(
                "/api/v1/admin/invites",
                json!({ "display_name": person.name, "roles": [role] }),
            )
            .await?;
        let mut joined = Actor::visitor(state);
        joined
            .ask(
                "POST",
                "/api/v1/invites/accept",
                Some(json!({ "token": invite["token"], "username": person.username, "password": unknown_password() })),
            )
            .await?;
        joined.enrol(now).await?;
        others.push(joined);
    }
    let (ben, chen) = (&others[0], &others[1]);
    let ben_id = id_of(&ben.get("/api/v1/me").await?)?;

    // A machine that reports often: a visitor does not wait a minute to see
    // what the stand-in machine holds.
    ada.patch(
        "/api/v1/admin/settings",
        json!({ "agent_inventory_seconds": 15, "agent_heartbeat_seconds": 5 }),
    )
    .await?;

    // The tree: a repository; a development machine with the shop's staging
    // copy on it; production, which no agent is on yet.
    let repository = ada.make(root, "repository", REPOSITORY, json!({})).await?;
    ada.put(
        &format!("/api/v1/nodes/{repository}/session-setup"),
        json!({ "repository_url": "file:///srv/git/shop.git" }),
    )
    .await?;
    ada.put(
        &format!("/api/v1/nodes/{repository}/delivery-definition"),
        json!({ "required": true, "checks": [
            { "name": "the hours are listed", "command": "test -s src/hours.txt" },
            { "name": "nothing left to do", "command": "! grep -rn TODO src" },
        ] }),
    )
    .await?;
    let development = ada.make(root, "folder", "Development", json!({})).await?;
    let machine = ada
        .make(
            development,
            "server",
            MACHINE,
            json!({ "environment": "development" }),
        )
        .await?;
    let staging = ada
        .make(
            machine,
            "service",
            STAGING,
            json!({ "environment": "staging" }),
        )
        .await?;
    let production = ada.make(root, "folder", "Production", json!({})).await?;
    let prod_machine = ada
        .make(
            production,
            "server",
            "prod-1",
            json!({ "environment": "production", "status": "planned" }),
        )
        .await?;
    let live = ada
        .make(
            prod_machine,
            "service",
            "shop",
            json!({ "environment": "production", "status": "planned" }),
        )
        .await?;
    let payments = ada
        .make(root, "third_party", "Payments provider", json!({}))
        .await?;
    for (from, to, kind) in [
        (live, payments, "api"),
        (staging, live, "same_in_environment"),
    ] {
        ada.post(
            "/api/v1/edges",
            json!({ "from_node": from, "to_node": to, "type": kind, "status": "planned" }),
        )
        .await?;
    }

    // What an AI may do: whatever its person may where development
    // happens, only with a person's yes on staging, nothing but looking
    // in production. (The project itself asks first, as installed.)
    for (node, policy) in [
        (repository, "full"),
        (machine, "full"),
        (staging, "approval"),
        (production, "read"),
    ] {
        ada.put(
            &format!("/api/v1/nodes/{node}/ai-policy"),
            json!({ "policy": policy }),
        )
        .await?;
    }
    ada.post(
        &format!("/api/v1/nodes/{root}/command-rules"),
        json!({ "pattern": "rm **", "effect": "deny", "note": "Nothing is deleted from a machine by asking here." }),
    )
    .await?;

    // How the staging copy is deployed, and a weekend on which production is not.
    ada.put(
        &format!("/api/v1/nodes/{staging}/deploy/definition"),
        json!({
            "deploy": ["sh", "-c", "echo \"$PILOTTREE_VERSION\" > /srv/shop/live && echo \"the shop now runs $PILOTTREE_VERSION\""],
            "health": ["sh", "-c", "test -s /srv/shop/live"],
            "rollback": ["sh", "-c", "echo \"$PILOTTREE_PREVIOUS_VERSION\" > /srv/shop/live"],
            "ordered": false,
        }),
    )
    .await?;
    let rfc3339 = |at: OffsetDateTime| {
        at.format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    ada.post(
        &format!("/api/v1/nodes/{production}/deploy/windows"),
        json!({
            "kind": "freeze", "starts_at": rfc3339(now + Duration::days(2)), "ends_at": rfc3339(now + Duration::days(4)),
            "reason": "Nobody is at work to watch it.",
        }),
    )
    .await?;

    // What the project remembers: two things that hold, one that waits to
    // be looked at; and the repository's page.
    let memory = format!("/api/v1/nodes/{repository}/memory");
    ada.post(&memory, json!({
        "kind": "convention", "summary": "Prices are whole cents, never fractions of a unit",
        "body": "Every amount is an integer number of cents, in the database and in the code. A price with a decimal point is a bug.",
    }))
    .await?;
    ada.post(&memory, json!({
        "kind": "pitfall", "summary": "The staging database is copied from production every Monday",
        "body": "Whatever was put into staging by hand is gone on Monday morning. Put test data in a migration or a script.",
    }))
    .await?;
    ben.post(&memory, json!({
        "kind": "fact", "summary": "Orders placed before 15:00 leave the same day",
        "body": "The cut-off is in src/shipping.txt and is what the packing list is printed by.",
        "paths": ["src/shipping.txt"],
    }))
    .await?;
    ada.post(
        &format!("/api/v1/nodes/{repository}/manual"),
        json!({ "title": "The shop", "body": "A small shop's site.\n\n- `src/` is the site, `db/migrations/` the database's changes in order.\n- Staging is on demo-1; a version goes there first and is looked at before production.\n- Production is not deployed at weekends.\n" }),
    )
    .await?;

    // What is being worked on, and something that went wrong last week.
    let work = id_of(&ada.post("/api/v1/work-items", json!({
        "title": "Open on Sundays", "description": "The shop opens on Sundays from next month: the site has to say so.",
        "node": repository, "owner": ben_id,
    }))
    .await?)?;
    ada.patch(
        &format!("/api/v1/work-items/{work}"),
        json!({ "status": "in_progress" }),
    )
    .await?;
    ada.post("/api/v1/work-items", json!({
        "title": "Free shipping from 30", "description": "Instead of 40. Marketing asked; nobody has started.", "node": repository,
    }))
    .await?;
    chen.post("/api/v1/incidents", json!({
        "title": "Checkout was slow on Friday evening", "node": live, "severity": "minor",
        "text": "Customers waited ten seconds and more to pay, from about 19:00 to 19:40. It passed by itself; nobody knows why yet.",
    }))
    .await?;
    Ok(())
}

/// Waits until a question about the demonstration has the answer wanted.
async fn until<F, Fut>(what: &str, tries: u32, mut ask: F) -> Told<Value>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Told<Option<Value>>>,
{
    for _ in 0..tries {
        if let Some(found) = ask().await? {
            return Ok(found);
        }
        tokio::time::sleep(Wait::from_secs(1)).await;
    }
    Err(format!("{what}: waited, and it did not happen"))
}

/// Has a session's stand-in AI told something, as a task that runs by
/// itself has its own told — and puts it on record the same way.
async fn tell(state: &AppState, node: Uuid, session: Uuid, text: &str) -> Told<()> {
    // The server hears that a session waits a moment after the session
    // does: "not waiting for input right now" is asked again.
    let mut tries = 0;
    loop {
        match sessions::tell(state, session, text).await {
            Ok(()) => break,
            Err(error) if error.code == "not_told" && tries < 20 => {
                tries += 1;
                tokio::time::sleep(Wait::from_secs(1)).await;
            }
            Err(error) => return Err(error.message),
        }
    }
    // In a transaction, as every event is: its place in the record is its
    // own only while nothing else is being appended.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|error| error.to_string())?;
    events::append(
        &mut tx,
        &Permit::system(Via::System),
        event::SESSION_TOLD,
        Some(node),
        json!({ "session": session, "about": "demonstration", "characters": text.chars().count() }),
        state.now(),
    )
    .await
    .map_err(|error| error.message)?;
    tx.commit().await.map_err(|error| error.to_string())
}

/// A session of the stand-in runtime, started and waiting for a word.
async fn session(
    who: &Actor,
    node: Uuid,
    agent: &Value,
    name: &str,
    work: Option<Uuid>,
) -> Told<Uuid> {
    let started = who
        .post(
            "/api/v1/sessions",
            json!({ "node_id": node, "agent_id": agent, "name": name, "runtime": "fake", "work_item": work }),
        )
        .await?;
    let id = id_of(&started)?;
    waits(who, id, 0).await?;
    Ok(id)
}

/// Until a session waits for a word again, having done at least `turns`.
async fn waits(who: &Actor, session: Uuid, turns: u64) -> Told<()> {
    let path = format!("/api/v1/sessions/{session}");
    until("a session of the stand-in runtime", 300, || async {
        let seen = who.get(&path).await?;
        let done = seen["turns"].as_u64().unwrap_or(0);
        Ok((seen["state"] == "idle" && done >= turns).then_some(seen))
    })
    .await
    .map(|_| ())
}

/// What happens once the stand-in machine is there: a session's work, a
/// delivery waiting to be reviewed, a version on staging, and an AI
/// waiting for someone's yes.
async fn tell_the_story(state: &AppState) -> Told<()> {
    let ben = Actor::be(state, "ben").await?;
    let chen = Actor::be(state, "chen").await?;
    let repository = ben.node(REPOSITORY).await?;
    let staging = ben.node(STAGING).await?;

    // The machine says what it offers once it has reported.
    let options = format!("/api/v1/sessions/options?node={repository}");
    let offered = until("the stand-in machine", 180, || async {
        let options = ben.get(&options).await?;
        let machine = options["machines"].as_array().and_then(|machines| {
            machines.iter().find(|machine| {
                machine["online"] == true
                    && machine["runtimes"].as_array().is_some_and(|runtimes| {
                        runtimes.iter().any(|runtime| runtime["key"] == "fake")
                    })
            })
        });
        Ok(machine.cloned())
    })
    .await?;
    let agent = &offered["agent_id"];
    let work = ben.get("/api/v1/work-items").await?;
    let work = work["work_items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item["title"] == "Open on Sundays")
        .and_then(|item| id_of(item).ok());

    // Ben's AI changes the hours and reads them back: two turns, two commits.
    let hours = session(&ben, repository, agent, "Open on Sundays", work).await?;
    tell(state, repository, hours,
        "describe feature Open on Sundays && write src/hours.txt Monday to Friday: 9 to 18. Saturday and Sunday: 10 to 14.").await?;
    waits(&ben, hours, 1).await?;
    tell(
        state,
        repository,
        hours,
        "describe investigation Read the hours back && run cat src/hours.txt",
    )
    .await?;
    waits(&ben, hours, 2).await?;

    // He sends it to be merged; the machine checks it; Chen has a remark.
    let delivery = id_of(&ben.post(
        &format!("/api/v1/sessions/{hours}/deliveries"),
        json!({ "title": "Open on Sundays", "description": "The site says the shop is open on Sundays from 10 to 14." }),
    )
    .await?)?;
    let sent = format!("/api/v1/deliveries/{delivery}");
    until("the delivery's checks", 300, || async {
        let seen = ben.get(&sent).await?;
        Ok((seen["state"] != "checking").then_some(seen))
    })
    .await?;
    chen.post(&format!("{sent}/comments"), json!({
        "path": "src/hours.txt", "line": 1, "body": "Should the page's footer say so too? It still lists Saturday as the last day.",
    }))
    .await?;

    // A version goes to staging, by a person.
    ben.post(
        &format!("/api/v1/nodes/{staging}/deployments"),
        json!({ "version": "1.4.0", "purpose": "The Sunday hours, to look at before production." }),
    )
    .await?;

    // And his AI, looking into last week's slowness, wants to read
    // staging's log — where an AI changes nothing and runs nothing
    // without a person's yes. It waits.
    let slow = session(&ben, staging, agent, "Why was checkout slow?", None).await?;
    tell(state, staging, slow, &format!(
        "mcp server_exec {}",
        json!({ "node": format!("Development/{MACHINE}/{STAGING}"), "argv": ["tail", "-n", "5", "/srv/shop/log/shop.log"], "reason": "To see what the shop logged around the time checkout was slow." }),
    ))
    .await?;
    // The story is told when that request is there for someone to decide —
    // not when the words that would lead to it were typed.
    until("the request of the session's AI", 120, || async {
        let queue = chen.get("/api/v1/approvals").await?;
        let waits = queue["waiting"]
            .as_array()
            .is_some_and(|waiting| !waiting.is_empty());
        Ok(waits.then_some(queue))
    })
    .await?;
    Ok(())
}

/// What a demonstration does by itself: sets the scene at its first start,
/// and tells the story once its machine is there. A step that fails is
/// said in the log and tried again; the server runs either way.
pub async fn run(state: AppState) {
    loop {
        let step = match told(&state.pool).await {
            Ok(told) if told >= STORY_TOLD => return,
            Ok(told) if told >= SCENE_SET => {
                match machine_online(&state).await {
                    Ok(true) => {}
                    _ => {
                        tokio::time::sleep(Wait::from_secs(2)).await;
                        continue;
                    }
                }
                tell_the_story(&state).await.map(|()| STORY_TOLD)
            }
            Ok(_) => set_the_scene(&state).await.map(|()| SCENE_SET),
            Err(error) => Err(error.to_string()),
        };
        match step {
            Ok(reached) => {
                if let Err(error) = set_told(&state.pool, reached).await {
                    tracing::error!(%error, "the demonstration could not note how far it is");
                }
                tracing::info!(reached, "the demonstration is further along");
            }
            Err(error) => {
                tracing::error!(%error, "the demonstration could not be set up further");
                // The scene is set once or not at all: half a project is
                // not tried again on top of itself. The story is.
                match told(&state.pool).await {
                    Ok(told) if told >= SCENE_SET => {
                        // Told as far as it got; a visitor has the rest to do by hand.
                        let _ = set_told(&state.pool, STORY_STOPPED).await;
                    }
                    _ => return,
                }
            }
        }
    }
}
