//! The API, end to end, against a real PostgreSQL.

mod harness;

mod admin;
mod agents;
mod automation;
mod backups;
mod batches;
mod browser;
mod demo;
mod extensions;
mod grants;
mod hardening;
mod map;
mod memory;
mod operations;
mod passkeys;
mod routes;
mod sessions;
mod sign_in;
mod timeline;
mod tree;
mod update;

use serde_json::Value;
use uuid::Uuid;

/// The identifier in a JSON value.
#[track_caller]
fn id(value: &Value) -> Uuid {
    value
        .as_str()
        .unwrap_or_else(|| panic!("an identifier, got {value}"))
        .parse()
        .unwrap()
}
