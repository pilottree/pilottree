//! PilotTree's server.

pub mod accounts;
pub mod agents;
pub mod alerts;
pub mod api;
pub mod authoring;
pub mod authz;
pub mod automation;
pub mod backup;
pub mod batches;
pub mod browser;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod deliveries;
pub mod demo;
pub mod deploy;
pub mod deploy_groups;
pub mod discovery;
pub mod error;
pub mod events;
pub mod extensions;
pub mod handover;
pub mod http;
pub mod keys;
pub mod manuals;
pub mod memory;
pub mod operations;
pub mod packs;
pub mod preview;
pub mod registry;
pub mod retention;
pub mod s3;
pub mod sessions;
pub mod settings;
pub mod state;
pub mod timeline;
pub mod tools;
pub mod tunnel;
pub mod update;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{
    CONTENT_SECURITY_POLICY, HeaderName, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use sqlx::PgPool;
use time::OffsetDateTime;
use tower_http::services::{ServeDir, ServeFile};

use crate::authz::{Permit, Via};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// The version of this program: the release it is from, which the build
/// says (`PILOTTREE_BUILD_VERSION`). One built from source without being
/// told is the workspace's 0.0.0 — older than any release.
pub const VERSION: &str = match option_env!("PILOTTREE_BUILD_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

/// The schema, embedded in the binary. Forward only.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Brings the database to this version's schema and registers the built-in
/// definitions. Run at every start.
pub async fn prepare(pool: &PgPool, now: OffsetDateTime) -> ApiResult<()> {
    MIGRATOR.run(pool).await.map_err(ApiError::internal)?;
    let mut tx = pool.begin().await?;
    let permit = Permit::system(Via::System);
    registry::apply(
        &mut tx,
        &permit,
        &pilottree_core::builtin::registration(),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// When nobody has an account yet, creates the one-time setup code the
/// first administrator needs. Only someone who can read the server's output
/// gets it.
pub async fn offer_setup_code(pool: &PgPool, now: OffsetDateTime) -> ApiResult<Option<String>> {
    let mut tx = pool.begin().await?;
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
        .fetch_one(&mut *tx)
        .await?;
    if accounts > 0 {
        return Ok(None);
    }
    let code = accounts::new_setup_code(&mut tx, "init", now).await?;
    tx.commit().await?;
    Ok(Some(code))
}

/// What the server does on its own, every few seconds: move a roll-out of
/// agents on, notice agents that have been away too long, and make the
/// backup that is due.
pub async fn background(state: AppState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tick.tick().await;
        if let Err(error) = agents::rollout::drive(&state).await {
            tracing::error!(error = %error.message, "the agent roll-out could not be moved on");
        }
        if let Err(error) = agents::rollout::sweep_offline(&state).await {
            tracing::error!(error = %error.message, "agents that are away could not be looked for");
        }
        if let Err(error) = api::backups::scheduled(&state).await {
            tracing::error!(error = %error.message, "the scheduled backup could not be made");
        }
        if let Err(error) = sessions::sweep(&state).await {
            tracing::error!(error = %error.message, "the sessions could not be looked over");
        }
        if let Err(error) = operations::sweep(&state).await {
            tracing::error!(error = %error.message, "the operations could not be looked over");
        }
        if let Err(error) = automation::sweep(&state).await {
            tracing::error!(error = %error.message, "the tasks that run by themselves could not be looked over");
        }
        if let Err(error) = batches::sweep(&state).await {
            tracing::error!(error = %error.message, "the batches could not be looked over");
        }
        if let Err(error) = deploy_groups::sweep(&state).await {
            tracing::error!(error = %error.message, "the groups' deployments could not be looked over");
        }
        if let Err(error) = deploy::sweep(&state).await {
            tracing::error!(error = %error.message, "the deployments could not be looked over");
        }
        if let Err(error) = timeline::sweep(&state).await {
            tracing::error!(error = %error.message, "the turns being undone could not be looked over");
        }
        if let Err(error) = deliveries::sweep(&state).await {
            tracing::error!(error = %error.message, "the deliveries could not be looked over");
        }
        if let Err(error) = discovery::sweep(&state).await {
            tracing::error!(error = %error.message, "the sites' names could not be looked up");
        }
        if let Err(error) = handover::sweep(&state).await {
            tracing::error!(error = %error.message, "the work being handed over could not be looked over");
        }
        if let Err(error) = browser::sweep(&state).await {
            tracing::error!(error = %error.message, "people's browsers could not be looked over");
        }
        if let Err(error) = retention::sweep(&state).await {
            tracing::error!(error = %error.message, "what is no longer kept could not be removed");
        }
        if let Err(error) = sessions::policies(&state).await {
            tracing::error!(error = %error.message, "machines could not be told what their sessions' AI may do");
        }
    }
}

async fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "there is nothing at this address",
    )
}

/// The whole application: the API, and the web console if there is one to serve.
pub fn router(state: AppState) -> Router {
    let api = api::api();
    // A demonstration's own way in: there, and nowhere else.
    let api = if state.config.demo {
        demo::routes(api)
    } else {
        api
    };
    let api = api
        .into_router()
        // An address under /api that is no route is an API error, never the console.
        .route("/api/{*rest}", axum::routing::any(not_found))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            http::authenticate,
        ))
        .with_state(state.clone());
    let app = match &state.config.web_dir {
        // Anything else is the console, which does its own routing.
        Some(web) => api
            .fallback_service(ServeDir::new(web).fallback(ServeFile::new(web.join("index.html")))),
        None => api.fallback(not_found),
    };
    app.layer(middleware::from_fn_with_state(state, security_headers))
}

/// Headers every response carries.
async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // A terminal is a WebSocket to this same server. Not every browser
    // takes `'self'` to cover it, so it is named.
    let socket = state.config.public_origin.replacen("http", "ws", 1);
    // A person's own browser is shown in a frame, from its own origin
    // and from nowhere else.
    let frames = state
        .config
        .browser
        .as_ref()
        .map_or_else(|| "'none'".to_owned(), |shown| shown.origin.clone());
    let csp = format!(
        "default-src 'self'; connect-src 'self' {socket}; img-src 'self' data:; \
         style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'; \
         frame-src {frames}; frame-ancestors 'none'"
    );
    if let Ok(csp) = HeaderValue::from_str(&csp) {
        headers.insert(CONTENT_SECURITY_POLICY, csp);
    }
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // Browsers only honour this one on an origin they trust, and say so loudly otherwise.
    if state.config.is_secure() {
        headers.insert(
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        );
    }
    response
}
