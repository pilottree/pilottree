//! What an operator and a monitoring tool ask: is it up, which version,
//! what does the API offer.

use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::error::ApiResult;
use crate::http::Policy;
use crate::state::AppState;

/// The process is running.
pub async fn healthz() -> &'static str {
    "ok"
}

/// The process can serve: the database answers.
pub async fn readyz(State(state): State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => "ready".into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the database does not answer",
        )
            .into_response(),
    }
}

/// Prometheus text format. Nothing here says anything about the project.
pub async fn metrics(State(state): State<AppState>) -> Response {
    let database_up = i32::from(
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&state.pool)
            .await
            .is_ok(),
    );
    let uptime = (state.now() - state.started_at).whole_seconds();
    let body = format!(
        "# TYPE pilottree_build_info gauge\npilottree_build_info{{version=\"{}\"}} 1\n\
         # TYPE pilottree_uptime_seconds gauge\npilottree_uptime_seconds {uptime}\n\
         # TYPE pilottree_database_up gauge\npilottree_database_up {database_up}\n",
        env!("CARGO_PKG_VERSION")
    );
    ([(CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

pub async fn version() -> axum::Json<Value> {
    axum::Json(
        json!({ "name": pilottree_core::PRODUCT_NAME, "version": env!("CARGO_PKG_VERSION"), "api": "v1" }),
    )
}

/// The API as registered: every route with its policy. Generated from the
/// same table the router is built from, so it cannot fall behind. Request
/// and response bodies are not described yet.
pub async fn openapi() -> ApiResult<axum::Json<Value>> {
    let mut paths: Map<String, Value> = Map::new();
    for route in super::api().routes {
        let policy = match route.policy {
            Policy::Public => "public",
            Policy::AnyStage => "session at any stage",
            Policy::At(stage) => stage.as_str(),
            Policy::SignedIn => "signed in",
            Policy::Platform => "platform administrator",
        };
        let operation = json!({
            "summary": route.summary,
            "x-policy": policy,
            "x-reauth": route.reauth,
            "responses": { "default": { "description": "JSON; errors are {\"error\": {\"code\", \"message\"}}" } },
        });
        let path = paths.entry(route.path).or_insert_with(|| json!({}));
        path[route.method.to_ascii_lowercase()] = operation;
    }
    Ok(axum::Json(json!({
        "openapi": "3.1.0",
        "info": { "title": pilottree_core::PRODUCT_NAME, "version": env!("CARGO_PKG_VERSION") },
        "paths": paths,
    })))
}
