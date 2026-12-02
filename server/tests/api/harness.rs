//! A server per test, on its own database, driven without a network.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use pilottree_server::agents::Programs;
use pilottree_server::backup::{BackupError, Unlock};
use pilottree_server::config::Config;
use pilottree_server::crypto::{MasterKey, Passwords, totp};
use pilottree_server::keys::ServerKeys;
use pilottree_server::state::AppState;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

pub const PASSWORD: &str = "a long and unusual phrase";
pub const ORIGIN: &str = "https://tree.test";
/// What the session cookie is called at an https address.
pub const SESSION_COOKIE: &str = "__Host-pt_session";
pub const PREVIEW_ORIGIN: &str = "https://preview.test";
pub const BROWSER_ORIGIN: &str = "https://browser.test";

fn admin_url() -> String {
    std::env::var("PILOTTREE_TEST_DATABASE_URL")
        .expect("PILOTTREE_TEST_DATABASE_URL (run the tests with `make test`)")
}

fn url_for(database: &str) -> String {
    let admin = admin_url();
    let (base, _) = admin.rsplit_once('/').expect("a database URL");
    format!("{base}/{database}")
}

/// A database with the schema and the built-in definitions, made once and
/// copied for each test.
static TEMPLATE: OnceCell<String> = OnceCell::const_new();

async fn template() -> &'static str {
    TEMPLATE
        .get_or_init(|| async {
            // What the server logs shows up in a failing test's output.
            let _ = tracing_subscriber::fmt().with_test_writer().try_init();
            let mut admin = PgConnection::connect(&admin_url())
                .await
                .expect("the test database server");
            // Whatever an earlier run left behind.
            let stale: Vec<String> = sqlx::query_scalar(
                "SELECT datname FROM pg_database WHERE datname LIKE 'pt\\_test\\_%'",
            )
            .fetch_all(&mut admin)
            .await
            .unwrap();
            for name in stale {
                sqlx::query(AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
                )))
                .execute(&mut admin)
                .await
                .unwrap();
            }
            let name = format!("pt_test_template_{}", Uuid::new_v4().simple());
            sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
                .execute(&mut admin)
                .await
                .unwrap();
            let pool = PgPool::connect(&url_for(&name)).await.unwrap();
            pilottree_server::prepare(&pool, OffsetDateTime::now_utc())
                .await
                .unwrap();
            pool.close().await;
            name
        })
        .await
}

/// What backups are encrypted with in the tests.
pub const BACKUP_PASSPHRASE: &str = "a passphrase only the tests know";

/// A new database — a copy of the template, or with nothing in it — and
/// the configuration of a server on it, with a data directory of its own.
async fn installation(template: Option<&str>) -> (PgPool, Config) {
    let name = format!("pt_test_{}", Uuid::new_v4().simple());
    let mut admin = PgConnection::connect(&admin_url()).await.unwrap();
    let create = match template {
        Some(template) => format!("CREATE DATABASE \"{name}\" TEMPLATE \"{template}\""),
        None => format!("CREATE DATABASE \"{name}\""),
    };
    sqlx::query(AssertSqlSafe(create))
        .execute(&mut admin)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url_for(&name))
        .await
        .unwrap();
    let scratch = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&scratch).unwrap();
    let passphrase = scratch.join("backup-passphrase");
    std::fs::write(&passphrase, BACKUP_PASSPHRASE).unwrap();
    let config = Config::from_lookup(|variable| match variable {
        "PILOTTREE_DATABASE_URL" => Some(url_for(&name)),
        "PILOTTREE_DATA_DIR" => Some(scratch.join("data").display().to_string()),
        "PILOTTREE_BACKUP_DIR" => Some(scratch.join("backups").display().to_string()),
        "PILOTTREE_BACKUP_PASSPHRASE_FILE" => Some(passphrase.display().to_string()),
        "PILOTTREE_PUBLIC_URL" => Some(ORIGIN.to_owned()),
        // So that a test can be several addresses.
        "PILOTTREE_TRUST_FORWARDED_FOR" => Some("true".to_owned()),
        // So that a terminal notices within a test that it may no longer be open.
        "PILOTTREE_TERMINAL_RECHECK_SECONDS" => Some("1".to_owned()),
        _ => None,
    })
    .unwrap();
    (pool, config)
}

pub struct TestApp {
    pub state: AppState,
    pub pool: PgPool,
    router: Router,
    offset_seconds: Arc<AtomicI64>,
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_programs(|_| Programs::default()).await
    }

    /// A server that holds agent programs to offer. They are signed with
    /// the server's key, which is handed to `make`.
    pub async fn with_programs(make: impl FnOnce(&[u8; 32]) -> Programs) -> Self {
        let (pool, config) = installation(Some(template().await)).await;
        Self::assemble(pool, config, make)
    }

    /// A demonstration: a server started as one, on a database that has
    /// never held anything.
    pub async fn demonstration() -> Self {
        let (pool, mut config) = installation(Some(template().await)).await;
        config.demo = true;
        pilottree_server::demo::prepare(&pool, true, OffsetDateTime::now_utc())
            .await
            .unwrap();
        Self::assemble(pool, config, |_| Programs::default())
    }

    /// A server that copies its backups to a bucket.
    pub async fn with_bucket(bucket: pilottree_server::s3::S3Config) -> Self {
        let (pool, mut config) = installation(Some(template().await)).await;
        config.backup_s3 = Some(bucket);
        Self::assemble(pool, config, |_| Programs::default())
    }

    /// A server on a host it can ask for a newer release: the two
    /// directories every installation has, and nothing in them yet.
    pub async fn with_update_dir() -> Self {
        let (pool, mut config) = installation(Some(template().await)).await;
        let dir = config.data_dir.join("update");
        std::fs::create_dir_all(dir.join("ask")).unwrap();
        std::fs::create_dir_all(dir.join("says")).unwrap();
        config.update_dir = Some(dir);
        Self::assemble(pool, config, |_| Programs::default())
    }

    /// A server that shows what sessions serve, at an origin of its own.
    pub async fn with_previews() -> Self {
        let (pool, mut config) = installation(Some(template().await)).await;
        config.preview = Some(pilottree_server::config::Preview {
            listen: "127.0.0.1:0".parse().unwrap(),
            origin: PREVIEW_ORIGIN.to_owned(),
        });
        Self::assemble(pool, config, |_| Programs::default())
    }

    /// Everything served at the preview's origin.
    pub fn previews(&self) -> Router {
        pilottree_server::preview::router(self.state.clone())
    }

    /// A server that shows people's own browsers, at an origin of its own.
    pub async fn with_browsers() -> Self {
        let (pool, mut config) = installation(Some(template().await)).await;
        config.browser = Some(pilottree_server::config::Preview {
            listen: "127.0.0.1:0".parse().unwrap(),
            origin: BROWSER_ORIGIN.to_owned(),
        });
        Self::assemble(pool, config, |_| Programs::default())
    }

    /// Everything served at the browsers' origin.
    pub fn browsers(&self) -> Router {
        pilottree_server::browser::router(self.state.clone())
    }

    /// A server restored from a backup into a database and a data directory
    /// that have never held anything — a clean host.
    pub async fn restored(file: &std::path::Path, unlock: Unlock) -> Result<Self, BackupError> {
        let (pool, config) = installation(None).await;
        pilottree_server::backup::restore(&pool, &config, file, unlock).await?;
        pilottree_server::prepare(&pool, OffsetDateTime::now_utc())
            .await
            .unwrap();
        Ok(Self::assemble(pool, config, |_| Programs::default()))
    }

    /// A database that has never held anything, and where it would keep its files.
    pub async fn empty() -> (PgPool, Config) {
        installation(None).await
    }

    /// The server, on its database, with the keys in its data directory.
    fn assemble(pool: PgPool, config: Config, make: impl FnOnce(&[u8; 32]) -> Programs) -> Self {
        let offset_seconds = Arc::new(AtomicI64::new(0));
        let start = OffsetDateTime::now_utc();
        let offset = Arc::clone(&offset_seconds);
        let clock = Arc::new(move || start + Duration::seconds(offset.load(Ordering::SeqCst)));
        // On disk, as a real server's are: a backup takes them with it.
        let master_key = MasterKey::load_or_create(&config.data_dir).unwrap();
        let keys = ServerKeys::load_or_create(&config.data_dir).unwrap();
        let programs = make(&keys.signing);
        let state = AppState::new(
            pool.clone(),
            config,
            master_key,
            keys,
            Passwords::cheap(),
            clock,
        )
        .with_programs(programs);
        let router = pilottree_server::router(state.clone());
        Self {
            state,
            pool,
            router,
            offset_seconds,
        }
    }

    /// Puts the server on a real port, for what cannot be driven without a
    /// network: an agent's connection. Returns the address to reach it at.
    pub async fn listen(&self) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = self
            .router
            .clone()
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
        format!("http://{address}")
    }

    /// Changes a setting without going through the console.
    pub async fn setting(&self, key: &str, value: i64) {
        sqlx::query(
            "INSERT INTO setting (key, value) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(key)
        .bind(sqlx::types::Json(value))
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Moves the server's clock forward.
    pub fn advance(&self, by: Duration) {
        self.offset_seconds
            .fetch_add(by.whole_seconds(), Ordering::SeqCst);
    }

    pub fn now(&self) -> OffsetDateTime {
        self.state.now()
    }

    /// Someone not signed in.
    pub fn visitor(&self) -> Client<'_> {
        Client {
            app: self,
            cookie: None,
            bearer: None,
            origin: Some(ORIGIN.to_owned()),
            ip: None,
        }
    }

    pub async fn events(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM event")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The types of the events written since `since` events existed.
    pub async fn event_types_since(&self, since: i64) -> Vec<String> {
        sqlx::query_scalar("SELECT type FROM event WHERE seq > $1 ORDER BY seq")
            .bind(since)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    pub async fn role_id(&self, key: &str) -> Uuid {
        sqlx::query_scalar("SELECT id FROM role WHERE key = $1")
            .bind(key)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn root(&self) -> Uuid {
        sqlx::query_scalar("SELECT id FROM node WHERE parent_id IS NULL")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Sets PilotTree up: the first administrator, who is also the project
    /// owner, fully signed in.
    pub async fn set_up(&self) -> (Client<'_>, Person) {
        let code = pilottree_server::offer_setup_code(&self.pool, self.now())
            .await
            .unwrap()
            .expect("no account yet");
        let mut client = self.visitor();
        let body = json!({
            "code": code, "username": "olivia", "display_name": "Olivia Owner",
            "password": PASSWORD, "project_name": "Test project",
        });
        client.post("/api/v1/setup/admin", body).await.ok();
        let person = client.enroll("olivia").await;
        (client, person)
    }

    /// Invites someone and completes their sign-up. `roles` are role keys.
    pub async fn join(
        &self,
        admin: &mut Client<'_>,
        username: &str,
        roles: &[&str],
    ) -> (Client<'_>, Person) {
        let mut ids = Vec::new();
        for key in roles {
            ids.push(self.role_id(key).await);
        }
        let invite = admin
            .post(
                "/api/v1/admin/invites",
                json!({ "display_name": username, "roles": ids }),
            )
            .await
            .ok();
        let mut client = self.visitor();
        let body = json!({ "token": invite["token"], "username": username, "password": PASSWORD });
        client.post("/api/v1/invites/accept", body).await.ok();
        let person = client.enroll(username).await;
        (client, person)
    }
}

/// An account as its owner knows it.
#[derive(Clone, Debug)]
pub struct Person {
    pub id: Uuid,
    pub username: String,
    pub secret: Vec<u8>,
    pub recovery_codes: Vec<String>,
}

impl Person {
    /// A code from the authenticator app. The clock moves on first, since a
    /// code is accepted once per time step.
    pub fn code(&self, app: &TestApp) -> String {
        app.advance(Duration::seconds(31));
        totp::code(&self.secret, totp::step_at(app.now().unix_timestamp()))
    }
}

pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
}

impl Reply {
    /// The body of a successful reply.
    #[track_caller]
    pub fn ok(self) -> Value {
        assert!(
            self.status.is_success(),
            "expected success, got {}: {}",
            self.status,
            self.body
        );
        self.body
    }

    /// Asserts a refusal with this status and error code.
    #[track_caller]
    pub fn refused(self, status: u16, code: &str) {
        assert_eq!(
            (
                self.status.as_u16(),
                self.body["error"]["code"].as_str().unwrap_or_default()
            ),
            (status, code),
            "{}",
            self.body
        );
    }
}

/// A browser, more or less: it keeps the session cookie.
pub struct Client<'a> {
    pub app: &'a TestApp,
    pub cookie: Option<String>,
    pub bearer: Option<String>,
    pub origin: Option<String>,
    /// The address the request seems to come from.
    pub ip: Option<String>,
}

impl<'a> Client<'a> {
    pub async fn request(&mut self, method: &str, path: &str, body: Option<Value>) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(cookie) = &self.cookie {
            request = request.header(COOKIE, format!("{SESSION_COOKIE}={cookie}"));
        }
        if let Some(token) = &self.bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(origin) = &self.origin {
            request = request.header("origin", origin);
        }
        if let Some(ip) = &self.ip {
            request = request.header("x-forwarded-for", ip);
        }
        let request = match body {
            Some(body) => request
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = self.app.router.clone().oneshot(request).await.unwrap();
        if let Some(set) = response.headers().get(SET_COOKIE) {
            let value = set
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .trim_start_matches(SESSION_COOKIE)
                .trim_start_matches('=');
            self.cookie = (!value.is_empty()).then(|| value.to_owned());
        }
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        Reply { status, body }
    }

    pub async fn get(&mut self, path: &str) -> Reply {
        self.request("GET", path, None).await
    }

    pub async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.request("POST", path, Some(body)).await
    }

    pub async fn put(&mut self, path: &str, body: Value) -> Reply {
        self.request("PUT", path, Some(body)).await
    }

    pub async fn patch(&mut self, path: &str, body: Value) -> Reply {
        self.request("PATCH", path, Some(body)).await
    }

    pub async fn delete(&mut self, path: &str) -> Reply {
        self.request("DELETE", path, None).await
    }

    /// Sets up the authenticator app for a session at the enrol stage.
    pub async fn enroll(&mut self, username: &str) -> Person {
        let begun = self.post("/api/v1/me/totp/begin", json!({})).await.ok();
        let secret = data_encoding::BASE32_NOPAD
            .decode(begun["secret"].as_str().unwrap().as_bytes())
            .unwrap();
        let code = totp::code(&secret, totp::step_at(self.app.now().unix_timestamp()));
        let done = self
            .post("/api/v1/me/totp/confirm", json!({ "code": code }))
            .await
            .ok();
        assert_eq!(done["stage"], "full");
        let recovery_codes = done["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        let me = self.get("/api/v1/me").await.ok();
        Person {
            id: me["id"].as_str().unwrap().parse().unwrap(),
            username: username.to_owned(),
            secret,
            recovery_codes,
        }
    }

    /// Signs in from scratch, both steps.
    pub async fn sign_in(app: &'a TestApp, person: &Person) -> Client<'a> {
        let mut client = app.visitor();
        let first = client
            .post(
                "/api/v1/auth/login",
                json!({ "username": person.username, "password": PASSWORD }),
            )
            .await
            .ok();
        assert_eq!(first["stage"], "second_factor");
        client
            .post(
                "/api/v1/auth/login/totp",
                json!({ "code": person.code(app) }),
            )
            .await
            .ok();
        client
    }

    /// Confirms identity, for the routes that ask for it.
    pub async fn reauth(&mut self, person: &Person) {
        let body = json!({ "password": PASSWORD, "code": person.code(self.app) });
        self.post("/api/v1/auth/reauth", body).await.ok();
    }

    /// Creates a node and returns its identifier.
    pub async fn node(&mut self, parent: Uuid, kind: &str, name: &str) -> Uuid {
        let created = self
            .post(
                "/api/v1/nodes",
                json!({ "parent_id": parent, "type": kind, "name": name }),
            )
            .await
            .ok();
        created["id"].as_str().unwrap().parse().unwrap()
    }

    /// Grants a capability on a node. `subject` is `("account" | "role" | "ai_of", id)`.
    pub async fn grant(
        &mut self,
        node: Uuid,
        subject: (&str, Uuid),
        capability: &str,
        effect: &str,
    ) -> Reply {
        let body = json!({ "subject_type": subject.0, "subject_id": subject.1, "capability": capability, "effect": effect });
        self.post(&format!("/api/v1/nodes/{node}/grants"), body)
            .await
    }

    /// The effect the simulation reports for one capability.
    pub async fn simulated(
        &mut self,
        account: Uuid,
        node: Uuid,
        ai: bool,
        capability: &str,
    ) -> String {
        let reply = self
            .get(&format!(
                "/api/v1/authz/simulate?account={account}&node={node}&ai={ai}"
            ))
            .await
            .ok();
        let found = reply["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["key"] == capability)
            .unwrap()
            .clone();
        found["effect"].as_str().unwrap().to_owned()
    }
}
