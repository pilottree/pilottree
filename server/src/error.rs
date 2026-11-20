//! The one shape every API error has: a status, a stable code the console
//! translates, and an English message for logs and scripts.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use pilottree_core::authz::{AuthzError, Refusal, SnapshotError};
use serde_json::{Value, json};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "not_signed_in", "sign in first")
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    pub fn not_found(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{what} does not exist"),
        )
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    /// Something that is our fault. The cause goes to the log, not to the client.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        tracing::error!(%cause, "internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "something went wrong on the server",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let Some(details) = self.details {
            error["details"] = details;
        }
        (self.status, Json(json!({ "error": error }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        Self::internal(error)
    }
}

impl From<SnapshotError> for ApiError {
    fn from(error: SnapshotError) -> Self {
        Self::internal(error)
    }
}

impl From<AuthzError> for ApiError {
    fn from(error: AuthzError) -> Self {
        match error {
            AuthzError::UnknownNode(_) => Self::not_found("the node"),
            AuthzError::UnknownCapability(_) => {
                Self::bad_request("unknown_capability", error.to_string())
            }
            // An account that cannot act is refused, not reported as missing.
            AuthzError::UnknownAccount(_) => {
                Self::forbidden("account_not_active", error.to_string())
            }
        }
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        let message = refusal.to_string();
        match refusal {
            Refusal::NotHuman => Self::forbidden("not_a_person", message),
            Refusal::NoGrantManage(_) => Self::forbidden("no_grant_manage", message),
            Refusal::NoNodeManage(_) => Self::forbidden("no_node_manage", message),
            Refusal::CapabilityNotHeld(_) => Self::forbidden("capability_not_held", message),
            Refusal::NotRootManager => Self::forbidden("not_project_owner", message),
            Refusal::UnknownGrant(_) => Self::not_found("the grant"),
            Refusal::ViewCannotRequireApproval => {
                Self::bad_request("view_cannot_require_approval", message)
            }
            Refusal::NoRootManagerLeft { at } => Self::conflict("no_project_owner_left", message)
                .with_details(json!({ "at": at.unix_timestamp() })),
            Refusal::RootCannotMove => Self::conflict("root_cannot_move", message),
            Refusal::WouldCreateCycle => Self::conflict("would_create_cycle", message),
            Refusal::NotAllowed { .. } => Self::forbidden("forbidden", message),
            Refusal::NotSessionOwner => Self::forbidden("not_session_owner", message),
            Refusal::NotWatchable => Self::forbidden("not_watchable", message),
            Refusal::OwnRequest => Self::forbidden("own_request", message),
            Refusal::NotForThem => Self::forbidden("not_for_you", message),
            Refusal::NotBrowserOwner => Self::forbidden("not_browser_owner", message),
            Refusal::AiNotLetIn => Self::forbidden("ai_not_let_in", message),
            Refusal::RequestNoLongerAllowed => Self::conflict("no_longer_allowed", message),
            Refusal::Authz(error) => error.into(),
            Refusal::Snapshot(error) => Self::bad_request("invalid_change", error.to_string()),
        }
    }
}
