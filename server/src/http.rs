//! The plumbing every route shares: who is asking (session cookie or API
//! token), the policy each route declares, and extractors that answer with
//! the API's own error shape.

use axum::Router;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request, State};
use axum::handler::Handler;
use axum::http::header::{AUTHORIZATION, COOKIE, ORIGIN, SET_COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, patch, post, put};
use serde::de::DeserializeOwned;
use sqlx::Row;
use std::net::SocketAddr;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authz::{Origin, Principal, Stage, TokenScope, Via};
use crate::crypto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "pt_session";
/// The same over https: by this prefix a browser takes the cookie only
/// from this very host, over https, for every path — so a page at a
/// related address (a preview at a name below the console's, say) cannot
/// hand the console a session of its own choosing.
pub const HOST_SESSION_COOKIE: &str = "__Host-pt_session";
/// What an API token starts with, so that one found in a log or a commit is
/// recognisable.
pub const TOKEN_PREFIX: &str = "pt_";
/// How long a confirmation of identity counts for a sensitive action.
pub const REAUTH_WINDOW: Duration = Duration::minutes(10);

/// Facts about the request itself.
#[derive(Clone, Debug)]
pub struct RequestMeta {
    pub request_id: Uuid,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub now: OffsetDateTime,
}

// ───────────────────────── who is asking ─────────────────────────

/// Runs before every API route: works out the principal, if any, and leaves
/// it with the request. Whether a principal is needed is the route's policy.
pub async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let forwarded = state
        .config
        .trust_forwarded_for
        .then(|| {
            // The last entry is the one the proxy in front wrote: whatever
            // stands before it came with the request, and is whoever sent
            // it saying who they are. Nothing that is not an address.
            headers
                .get("x-forwarded-for")?
                .to_str()
                .ok()?
                .rsplit(',')
                .next()
                .and_then(|ip| ip.trim().parse::<std::net::IpAddr>().ok())
                .map(|ip| ip.to_string())
        })
        .flatten();
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string());
    let meta = RequestMeta {
        request_id: Uuid::new_v4(),
        ip: forwarded.or(peer),
        user_agent: headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.chars().take(300).collect()),
        now: state.now(),
    };
    match resolve(&state, request.method(), request.headers(), &meta).await {
        Ok(principal) => {
            if let Some(principal) = principal {
                request.extensions_mut().insert(principal);
            }
            request.extensions_mut().insert(meta);
            next.run(request).await
        }
        Err(error) => error.into_response(),
    }
}

async fn resolve(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
    meta: &RequestMeta,
) -> ApiResult<Option<Principal>> {
    // A browser says where a request comes from: one that changes something
    // must come from the console itself — whatever else it carries. (A
    // program that is no browser says nothing of the kind, and is held to
    // its token.) Before anything else: a page somewhere else must not get
    // past this by adding a header.
    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let cross_site = match (
            headers.get(ORIGIN).and_then(|v| v.to_str().ok()),
            text("sec-fetch-site"),
        ) {
            (Some(origin), _) => !origin.eq_ignore_ascii_case(&state.config.public_origin),
            (None, Some(site)) => !matches!(site, "same-origin" | "none"),
            (None, None) => false,
        };
        if cross_site {
            return Err(ApiError::forbidden(
                "cross_site",
                "this request did not come from the console",
            ));
        }
    }

    if let Some(value) = headers.get(AUTHORIZATION) {
        let token = value
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        // A monitoring tool's token for sending alerts is nobody's sign-in:
        // the one address that takes it checks it itself.
        if token.starts_with(crate::alerts::TOKEN_PREFIX) {
            return Ok(None);
        }
        return by_token(state, token, meta).await.map(Some);
    }

    match session_token(&state.config, headers) {
        Some(token) => by_session(state, &token, meta).await,
        None => Ok(None),
    }
}

/// What the session cookie is called at the address this server is
/// reached at.
#[must_use]
pub fn session_cookie_name(config: &crate::config::Config) -> &'static str {
    if config.is_secure() {
        HOST_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    }
}

/// Whether a cookie of this name is the console's session, under either of
/// its names: what is shown at another origin is never passed one, and
/// never sets one.
#[must_use]
pub fn is_session_cookie(name: &str) -> bool {
    name == SESSION_COOKIE || name == HOST_SESSION_COOKIE
}

/// The session token in the `Cookie` header — when there is exactly one.
/// A browser that sends two has been handed one by a page that is not the
/// console (a page on the same host can set a cookie for a narrower path,
/// which is sent first): neither is believed.
pub fn session_token(config: &crate::config::Config, headers: &HeaderMap) -> Option<String> {
    let wanted = session_cookie_name(config);
    let mut found = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == wanted && !value.is_empty()).then(|| value.to_owned())
        });
    let token = found.next()?;
    found.next().is_none().then_some(token)
}

macro_rules! is_platform_admin {
    () => {
        "EXISTS (SELECT 1 FROM role_member m JOIN role r ON r.id = m.role_id
                 WHERE m.account_id = a.id AND r.key = 'platform_admin')"
    };
}

async fn by_token(state: &AppState, token: &str, meta: &RequestMeta) -> ApiResult<Principal> {
    let invalid = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "the API token is not valid",
        )
    };
    if !token.starts_with(TOKEN_PREFIX) {
        return Err(invalid());
    }
    let row = sqlx::query(concat!(
        "SELECT t.id, t.capabilities, t.node_id, t.last_used_at, a.id AS account_id, a.username, ",
        is_platform_admin!(),
        " AS platform_admin
         FROM api_token t JOIN account a ON a.id = t.account_id
         WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > $2)
           AND a.status = 'active'"
    ))
    .bind(crypto::sha256(token.as_bytes()))
    .bind(meta.now)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(invalid)?;

    let token_id: Uuid = row.get("id");
    let last_used: Option<OffsetDateTime> = row.get("last_used_at");
    if last_used.is_none_or(|at| meta.now - at > Duration::minutes(1)) {
        sqlx::query("UPDATE api_token SET last_used_at = $2 WHERE id = $1")
            .bind(token_id)
            .bind(meta.now)
            .execute(&state.pool)
            .await?;
    }
    let account: Uuid = row.get("account_id");
    Ok(Principal {
        account,
        username: row.get("username"),
        stage: Stage::Full,
        session: None,
        token: Some(TokenScope {
            token: token_id,
            capabilities: row.get("capabilities"),
            node: row.get("node_id"),
        }),
        reauth_at: None,
        platform_admin: row.get("platform_admin"),
        origin: Origin {
            actor: Some(account),
            agent: None,
            ai_session: None,
            via: Via::Api,
            request_id: Some(meta.request_id),
            ip: meta.ip.clone(),
        },
    })
}

async fn by_session(
    state: &AppState,
    token: &str,
    meta: &RequestMeta,
) -> ApiResult<Option<Principal>> {
    let row = sqlx::query(concat!(
        "SELECT s.id, s.stage, s.expires_at, s.last_seen_at, s.reauth_at,
                a.id AS account_id, a.username, a.status, ",
        is_platform_admin!(),
        " AS platform_admin,
                COALESCE((SELECT (value #>> '{}')::bigint FROM setting WHERE key = 'session_idle_minutes'), $2)
                    AS idle_minutes
         FROM login_session s JOIN account a ON a.id = s.account_id
         WHERE s.token_hash = $1 AND s.revoked_at IS NULL"
    ))
    .bind(crypto::sha256(token.as_bytes()))
    .bind(crate::settings::Settings::default().session_idle_minutes)
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else { return Ok(None) };

    let stage = Stage::parse(row.get("stage"))
        .ok_or_else(|| ApiError::internal("unexpected session stage"))?;
    let status: String = row.get("status");
    let last_seen: OffsetDateTime = row.get("last_seen_at");
    let live = meta.now < row.get::<OffsetDateTime, _>("expires_at")
        && match stage {
            Stage::Full => {
                status == "active"
                    && meta.now - last_seen <= Duration::minutes(row.get("idle_minutes"))
            }
            Stage::SecondFactor => status == "active",
            Stage::Enroll => status == "enrolling",
        };
    if !live {
        return Ok(None);
    }
    let session: Uuid = row.get("id");
    if meta.now - last_seen > Duration::minutes(1) {
        sqlx::query("UPDATE login_session SET last_seen_at = $2 WHERE id = $1")
            .bind(session)
            .bind(meta.now)
            .execute(&state.pool)
            .await?;
    }
    let account: Uuid = row.get("account_id");
    Ok(Some(Principal {
        account,
        username: row.get("username"),
        stage,
        session: Some(session),
        token: None,
        reauth_at: row.get("reauth_at"),
        platform_admin: row.get("platform_admin"),
        origin: Origin {
            actor: Some(account),
            agent: None,
            ai_session: None,
            via: Via::Web,
            request_id: Some(meta.request_id),
            ip: meta.ip.clone(),
        },
    }))
}

/// The `Set-Cookie` value that stores (or, with `None`, forgets) the session.
pub fn session_cookie(state: &AppState, token: Option<(&str, Duration)>) -> HeaderValue {
    let secure = if state.config.is_secure() {
        "; Secure"
    } else {
        ""
    };
    let (value, max_age) = token.map_or(("", 0), |(token, ttl)| (token, ttl.whole_seconds()));
    let name = session_cookie_name(&state.config);
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    ))
    .expect("a cookie made of token characters")
}

/// A JSON response that also sets the session cookie.
pub fn with_session_cookie(
    state: &AppState,
    token: Option<(&str, Duration)>,
    body: serde_json::Value,
) -> Response {
    let mut response = axum::Json(body).into_response();
    response
        .headers_mut()
        .insert(SET_COOKIE, session_cookie(state, token));
    response
}

// ───────────────────────── what each route demands ─────────────────────────

/// Who may call a route at all. What they may do to a particular node is
/// decided in the handler, which cannot write without a `Permit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// No sign-in needed.
    Public,
    /// A session at any stage of signing in.
    AnyStage,
    /// A session at exactly this stage.
    At(Stage),
    /// Fully signed in, or a valid API token.
    SignedIn,
    /// A platform administrator, fully signed in; never an API token.
    Platform,
}

/// One route, as registered: the source of the router, of the API listing
/// and of the test that no route is left without a policy.
#[derive(Clone, Copy, Debug)]
pub struct RouteInfo {
    pub method: &'static str,
    pub path: &'static str,
    pub policy: Policy,
    /// Whether identity must have been confirmed in the last few minutes.
    pub reauth: bool,
    pub summary: &'static str,
}

/// The API under construction: a router and the list of what is in it.
pub struct Api {
    router: Router<AppState>,
    pub routes: Vec<RouteInfo>,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            router: Router::new(),
            routes: Vec::new(),
        }
    }
}

impl Api {
    /// Adds a route. There is no way to add one without saying its policy.
    #[must_use]
    pub fn route<H, T>(
        mut self,
        method: &'static str,
        path: &'static str,
        policy: Policy,
        reauth: bool,
        summary: &'static str,
        handler: H,
    ) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        let method_router: MethodRouter<AppState> = match method {
            "GET" => get(handler),
            "POST" => post(handler),
            "PUT" => put(handler),
            "PATCH" => patch(handler),
            "DELETE" => delete(handler),
            other => panic!("unsupported method {other}"),
        };
        let guarded =
            method_router.route_layer(middleware::from_fn(move |request: Request, next: Next| {
                enforce(policy, reauth, request, next)
            }));
        self.router = self.router.route(path, guarded);
        self.routes.push(RouteInfo {
            method,
            path,
            policy,
            reauth,
            summary,
        });
        self
    }

    pub fn into_router(self) -> Router<AppState> {
        self.router
    }
}

async fn enforce(policy: Policy, reauth: bool, request: Request, next: Next) -> Response {
    match check(
        policy,
        reauth,
        request.extensions().get::<Principal>(),
        request.extensions().get::<RequestMeta>(),
    ) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    }
}

fn check(
    policy: Policy,
    reauth: bool,
    principal: Option<&Principal>,
    meta: Option<&RequestMeta>,
) -> ApiResult<()> {
    if policy == Policy::Public {
        return Ok(());
    }
    let principal = principal.ok_or_else(ApiError::unauthorized)?;
    let stage_ok = match policy {
        Policy::Public | Policy::AnyStage => true,
        Policy::At(stage) => principal.stage == stage,
        Policy::SignedIn | Policy::Platform => principal.stage == Stage::Full,
    };
    if !stage_ok {
        return Err(ApiError::forbidden(
            "wrong_stage",
            "this is not available at this point of signing in",
        ));
    }
    if policy == Policy::Platform && !(principal.platform_admin && principal.token.is_none()) {
        return Err(ApiError::forbidden(
            "not_platform_admin",
            "only a platform administrator may do this",
        ));
    }
    if reauth {
        if principal.token.is_some() {
            return Err(ApiError::forbidden(
                "not_with_a_token",
                "this cannot be done with an API token",
            ));
        }
        let now = meta
            .map(|meta| meta.now)
            .ok_or_else(|| ApiError::internal("request without metadata"))?;
        if !principal
            .reauth_at
            .is_some_and(|at| now - at <= REAUTH_WINDOW)
        {
            return Err(ApiError::forbidden(
                "reauth_required",
                "confirm your identity first",
            ));
        }
    }
    Ok(())
}

// ───────────────────────── extractors ─────────────────────────

/// The principal. Present on every route whose policy is not `Public`.
pub struct Me(pub Principal);

impl<S: Send + Sync> FromRequestParts<S> for Me {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .map(Me)
            .ok_or_else(ApiError::unauthorized)
    }
}

/// The principal, when there is one. For public routes that answer
/// differently to someone signed in.
pub struct MaybeMe(pub Option<Principal>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeMe {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        Ok(MaybeMe(parts.extensions.get::<Principal>().cloned()))
    }
}

pub struct Meta(pub RequestMeta);

impl<S: Send + Sync> FromRequestParts<S> for Meta {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        let meta = parts.extensions.get::<RequestMeta>().cloned();
        meta.map(Meta)
            .ok_or_else(|| ApiError::internal("request without metadata"))
    }
}

/// A JSON body.
pub struct Body<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Body(value)),
            Err(rejection) => Err(ApiError::bad_request("invalid_body", rejection.body_text())),
        }
    }
}

/// The query string.
pub struct Params<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Params<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(value)) => Ok(Params(value)),
            Err(rejection) => Err(ApiError::bad_request(
                "invalid_query",
                rejection.body_text(),
            )),
        }
    }
}

/// An identifier in the path.
pub struct Id(pub Uuid);

impl<S: Send + Sync> FromRequestParts<S> for Id {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match axum::extract::Path::<Uuid>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(id)) => Ok(Id(id)),
            Err(_) => Err(ApiError::not_found("this")),
        }
    }
}

/// Turns the database's refusal of a row into the client's mistake it is.
pub fn db_conflict(error: sqlx::Error) -> ApiError {
    let code = error
        .as_database_error()
        .and_then(|db| db.code().map(|code| code.into_owned()));
    match code.as_deref() {
        Some("23505") => ApiError::conflict("already_exists", "one like this exists already"),
        Some("23503") => ApiError::conflict(
            "reference_missing",
            "something this refers to does not exist",
        ),
        Some("23514") => ApiError::bad_request("invalid_value", "a value is not allowed here"),
        _ => ApiError::internal(error),
    }
}
