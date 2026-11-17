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

fn listed_json(backup: &Listed, here: bool, copied: Option<bool>) -> Value {
    json!({
        "name": backup.name,
        "kind": backup.kind.as_str(),
        "size": backup.size,
        "created_at": opt_rfc3339(Some(backup.created_at)),
        // Whether it is in the server's own directory, and whether in the
        // bucket (null: there is no bucket, or it could not be asked).
        "in_directory": here,
        "in_bucket": copied,
    })
}

/// The backups in the bucket, if there is one and it answers.
async fn in_bucket(state: &AppState) -> Option<Result<Vec<Listed>, String>> {
    let bucket = state.backup_s3.as_ref()?;
    Some(
        bucket
            .list()
            .await
            .map(|objects| {
                objects
                    .into_iter()
                    .filter_map(|object| {
                        let (kind, created_at) = backup::parse_name(&object.name)?;
                        Some(Listed {
                            name: object.name,
                            kind,
                            size: object.size,
                            created_at,
                        })
                    })
                    .collect()
            })
            .map_err(|error| error.to_string()),
    )
}

pub async fn list(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let local = backup::list(&state.config.backup_dir);
    let remote = in_bucket(&state).await;
    let (copies, bucket_error) = match &remote {
        Some(Ok(copies)) => (Some(copies), None),
        Some(Err(error)) => (None, Some(error.clone())),
        None => (None, None),
    };
    let mut backups: Vec<(OffsetDateTime, Value)> = local
        .iter()
        .map(|backup| {
            let copied = copies.map(|copies| copies.iter().any(|copy| copy.name == backup.name));
            (backup.created_at, listed_json(backup, true, copied))
        })
        .collect();
    // Those only the bucket still has: a restore can start from them.
    for copy in copies.into_iter().flatten() {
        if !local.iter().any(|backup| backup.name == copy.name) {
            backups.push((copy.created_at, listed_json(copy, false, Some(true))));
        }
    }
    backups.sort_by_key(|(made, _)| std::cmp::Reverse(*made));
    let backups: Vec<Value> = backups.into_iter().map(|(_, backup)| backup).collect();
    let encrypted_with = match Lock::from_config(&state.config) {
        Some(Lock::Passphrase(_)) => Some("passphrase"),
        Some(Lock::Recipients(_)) => Some("recipients"),
        None => None,
    };
    Ok(axum::Json(json!({
        // Without something to encrypt with, no backup can be made at all.
        "encrypted_with": encrypted_with,
        "directory": state.config.backup_dir.display().to_string(),
        "bucket": state.backup_s3.as_ref().map(|bucket| json!({
            "location": bucket.location(""),
            "error": bucket_error,
        })),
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
    // Copied to the bucket before anything is recorded: the record says
    // where the backup is.
    let copied = match (&made, &state.backup_s3) {
        (Ok((file, _)), Some(bucket)) => {
            let name = file
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            Some(
                match bucket.put_file(&name.unwrap_or_default(), file).await {
                    Ok(()) => Ok(()),
                    Err(error) => Err(error.to_string()),
                },
            )
        }
        _ => None,
    };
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
            let copy = match (&copied, &state.backup_s3) {
                (Some(Ok(())), Some(bucket)) => Some(bucket.location(&name)),
                _ => None,
            };
            let payload =
                json!({ "file": name, "kind": kind.as_str(), "size": size, "copy": copy });
            events::append(&mut tx, permit, event::BACKUP_CREATED, None, payload, now).await?;
            if let Some(Err(reason)) = &copied {
                // The backup exists; the second place for it does not have
                // it. Those who look after the server are told.
                let payload = json!({ "file": name, "reason": reason });
                let seq = events::append(
                    &mut tx,
                    permit,
                    event::BACKUP_UPLOAD_FAILED,
                    None,
                    payload,
                    now,
                )
                .await?;
                let admins = accounts::active_platform_admins(&mut tx).await?;
                events::notify(&mut tx, &admins, seq).await?;
            }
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
    let copied = match in_bucket(&state).await {
        Some(Ok(copies)) => Some(copies.iter().any(|copy| copy.name == made.name)),
        _ => None,
    };
    Ok(axum::Json(listed_json(&made, true, copied)))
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
    // Its copy goes with it — first, and if the bucket cannot be asked
    // nothing is deleted at all: a backup thought deleted must not linger
    // there unnoticed.
    let there = match &state.backup_s3 {
        Some(bucket) => {
            let listed = bucket.list().await.map_err(|error| {
                ApiError::conflict(
                    "bucket_unreachable",
                    format!("the backup's copy could not be deleted: {error}"),
                )
            })?;
            let found = listed.iter().any(|object| object.name == name);
            if found {
                bucket.delete(&name).await.map_err(|error| {
                    ApiError::conflict(
                        "bucket_unreachable",
                        format!("the backup's copy could not be deleted: {error}"),
                    )
                })?;
            }
            found
        }
        None => false,
    };
    let here = std::fs::remove_file(state.config.backup_dir.join(&name)).is_ok();
    if !here && !there {
        return Err(ApiError::not_found("this backup"));
    }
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
    // The same number is kept in the bucket.
    if let (Some(bucket), Some(Ok(mut copies))) = (&state.backup_s3, in_bucket(state).await) {
        copies.retain(|copy| copy.kind == Kind::Scheduled);
        copies.sort_by_key(|copy| std::cmp::Reverse(copy.created_at));
        for copy in copies.into_iter().skip(keep) {
            match bucket.delete(&copy.name).await {
                Ok(()) => {
                    tracing::info!(file = %copy.name, "removed an old scheduled backup from the bucket")
                }
                Err(error) => {
                    tracing::warn!(file = %copy.name, %error, "an old backup could not be removed from the bucket")
                }
            }
        }
    }
    Ok(())
}
