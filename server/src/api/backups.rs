//! Backups, from the console: which there are, making one now, deleting
//! one — and the one the schedule says is due. Restoring is not here: it is
//! done from the command line, into an empty installation.

use axum::extract::{Path, State};
use pilottree_core::builtin::event;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};

use super::me::opt_rfc3339;
use crate::authz::{Permit, Via};
use crate::backup::{self, Kind, Listed, Lock};
use crate::error::{ApiError, ApiResult};
use crate::http::{Me, Meta};
use crate::state::AppState;
use crate::{accounts, events, settings};

fn listed_json(backup: &Listed) -> Value {
    json!({
        "name": backup.name,
        "kind": backup.kind.as_str(),
        "size": backup.size,
        "created_at": opt_rfc3339(Some(backup.created_at)),
    })
}

pub async fn list(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let backups: Vec<Value> = backup::list(&state.config.backup_dir)
        .iter()
        .map(listed_json)
        .collect();
    let encrypted_with = match Lock::from_config(&state.config) {
        Some(Lock::Passphrase(_)) => Some("passphrase"),
        Some(Lock::Recipients(_)) => Some("recipients"),
        None => None,
    };
    Ok(axum::Json(json!({
        // Without something to encrypt with, no backup can be made at all.
        "encrypted_with": encrypted_with,
        "directory": state.config.backup_dir.display().to_string(),
        "backups": backups,
    })))
}

/// Makes a backup and records that it was made — or that it could not be,
/// which every platform administrator is then told.
async fn make(
    state: &AppState,
    permit: &Permit,
    kind: Kind,
    now: OffsetDateTime,
) -> ApiResult<Listed> {
    let lock = Lock::from_config(&state.config).ok_or_else(|| {
        ApiError::conflict(
            "backup_not_configured",
            "no backup can be made: the server has no passphrase or recipients to encrypt one with",
        )
    })?;
    let Ok(_running) = state.backup_lock.try_lock() else {
        return Err(ApiError::conflict(
            "backup_running",
            "a backup is being made already",
        ));
    };
    let made = backup::create(&state.pool, &state.config, &lock, kind, now).await;
    let mut tx = state.pool.begin().await?;
    let outcome = match made {
        Ok((file, _)) => {
            let name = file
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let size = std::fs::metadata(&file)
                .map(|metadata| metadata.len())
                .unwrap_or(0);
            let payload = json!({ "file": name, "kind": kind.as_str(), "size": size });
            events::append(&mut tx, permit, event::BACKUP_CREATED, None, payload, now).await?;
            Ok(Listed {
                name,
                kind,
                size,
                created_at: now,
            })
        }
        Err(error) => {
            let payload = json!({ "kind": kind.as_str(), "reason": error.to_string() });
            let seq =
                events::append(&mut tx, permit, event::BACKUP_FAILED, None, payload, now).await?;
            let admins = accounts::active_platform_admins(&mut tx).await?;
            events::notify(&mut tx, &admins, seq).await?;
            Err(ApiError::internal(error))
        }
    };
    tx.commit().await?;
    outcome
}

pub async fn create(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let made = make(&state, &permit, Kind::Manual, meta.now).await?;
    Ok(axum::Json(listed_json(&made)))
}

pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path(name): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    // Only something that is named like a backup, in the backup directory.
    if backup::parse_name(&name).is_none() {
        return Err(ApiError::not_found("this backup"));
    }
    std::fs::remove_file(state.config.backup_dir.join(&name))
        .map_err(|_| ApiError::not_found("this backup"))?;
    let mut tx = state.pool.begin().await?;
    events::append(
        &mut tx,
        &permit,
        event::BACKUP_DELETED,
        None,
        json!({ "file": name }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Makes the scheduled backup if one is due, and removes those beyond the
/// number kept. Called every few seconds; does nothing most of the time.
pub async fn scheduled(state: &AppState) -> ApiResult<()> {
    let settings = {
        let mut conn = state.pool.acquire().await?;
        settings::load(&mut conn).await?
    };
    if settings.backup_interval_hours == 0 || Lock::from_config(&state.config).is_none() {
        return Ok(());
    }
    let now = state.now();
    let latest = backup::list(&state.config.backup_dir)
        .into_iter()
        .find(|backup| backup.kind == Kind::Scheduled);
    let due = latest.is_none_or(|backup| {
        now - backup.created_at >= Duration::hours(settings.backup_interval_hours)
    });
    if !due {
        return Ok(());
    }
    make(state, &Permit::system(Via::System), Kind::Scheduled, now).await?;
    let keep = usize::try_from(settings.backup_keep).unwrap_or(1);
    for name in backup::prune(&state.config.backup_dir, keep) {
        tracing::info!(file = %name, "removed an old scheduled backup");
    }
    Ok(())
}
