//! Extension modules: reading a package before anything is done with it,
//! installing and removing one, switching it on for a machine, and what
//! modules offer for a node.
//!
//! Installing and switching on are the platform administrator's: a module
//! is a program that will run on machines. Neither grants anything —
//! using an operation of a module takes its capability on the node, like
//! any other, and the machine's own configuration has the last word.

use axum::extract::{Path, Request, State};
use pilottree_core::authz::VIEW;
use pilottree_core::builtin::event;
use pilottree_proto::extension;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::me::opt_rfc3339;
use crate::error::{ApiError, ApiResult};
use crate::extensions::{self, Opened};
use crate::http::{Id, Me, Meta};
use crate::state::AppState;
use crate::{events, registry};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageBody {
    /// The package, base64.
    package: String,
    /// Who signed it — a public key — and their signature. Both empty:
    /// nobody did.
    #[serde(default)]
    signer: String,
    #[serde(default)]
    signature: String,
}

/// A package is larger than other things said to the server: read here,
/// to a limit of its own.
async fn body_of(request: Request) -> ApiResult<(PackageBody, Vec<u8>)> {
    let most = usize::try_from(extension::MAX_PACKAGE).unwrap_or(usize::MAX) / 3 * 4 + 64 * 1024;
    let bytes = axum::body::to_bytes(request.into_body(), most)
        .await
        .map_err(|_| ApiError::bad_request("invalid_body", "the package is too large"))?;
    let body: PackageBody = serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::bad_request("invalid_body", error.to_string()))?;
    let package = data_encoding::BASE64
        .decode(body.package.trim().as_bytes())
        .map_err(|_| ApiError::bad_request("invalid_body", "the package is not base64"))?;
    Ok((body, package))
}

/// Whether the package is signed, and by whom: `valid`, `invalid`, `none`.
fn signature_of(signer: &str, signature: &str, read: &Opened) -> &'static str {
    if signer.is_empty() && signature.is_empty() {
        return "none";
    }
    let good = pilottree_proto::decode_key(signer)
        .is_some_and(|key| extension::verify(&key, &read.package, signature));
    if good { "valid" } else { "invalid" }
}

/// What each machine that runs modules would say to a package signed by `signer`.
async fn machines(conn: &mut PgConnection, id: &str, signer: &str) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT a.id, a.name, a.limits -> 'extensions' AS allows, node_is_production(a.node_id) AS production,
                m.state, m.version, m.code, m.error, m.isolated, m.enabled_by_name, m.enabled_at, m.reported_at
         FROM agent a LEFT JOIN extension_machine m ON m.agent_id = a.id AND m.extension_id = $1
         WHERE a.status = 'active' AND (a.limits -> 'modules' ? 'extensions' OR m.agent_id IS NOT NULL)
         ORDER BY a.name",
    )
    .bind(id)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            let allows = row
                .get::<Option<sqlx::types::Json<Value>>, _>("allows")
                .map(|allows| allows.0)
                .unwrap_or(Value::Null);
            let by_hand = allows["placed_by_hand"] == true;
            let lists = allows["signers"]
                .as_array()
                .is_some_and(|signers| signers.iter().any(|key| key == signer));
            json!({
                "agent": row.get::<Uuid, _>("id"),
                "name": row.get::<String, _>("name"),
                "production": row.get::<bool, _>("production"),
                "runs_modules": !allows.is_null(),
                "placed_by_hand": by_hand,
                // Whether its own configuration names whoever signed this.
                "trusts_signer": lists,
                "isolates": allows["isolated"] == true,
                "enabled": row.get::<Option<String>, _>("state").is_some(),
                "state": row.get::<Option<String>, _>("state"),
                "version": row.get::<Option<String>, _>("version"),
                "code": row.get::<Option<String>, _>("code"),
                "error": row.get::<Option<String>, _>("error"),
                "isolated": row.get::<Option<bool>, _>("isolated"),
                "enabled_by": row.get::<Option<String>, _>("enabled_by_name"),
                "enabled_at": opt_rfc3339(row.get("enabled_at")),
                "reported_at": opt_rfc3339(row.get("reported_at")),
            })
        })
        .collect())
}

fn files_json(read: &Opened) -> Vec<Value> {
    read.files
        .iter()
        .map(|(name, size)| json!({ "name": name, "size": size }))
        .collect()
}

/// Reads a package and says what it is, what it would add, what it asks
/// of a machine, who signed it and what is wrong with it. Nothing is changed.
pub async fn inspect(
    State(state): State<AppState>,
    request: Request,
) -> ApiResult<axum::Json<Value>> {
    let (body, bytes) = body_of(request).await?;
    inspected(&state, &bytes, &body.signer, &body.signature)
        .await
        .map(axum::Json)
}

async fn inspected(
    state: &AppState,
    bytes: &[u8],
    signer: &str,
    signature: &str,
) -> ApiResult<Value> {
    let read = match extensions::read(bytes) {
        Ok(read) => read,
        Err(reason) => return Ok(json!({ "extension": null, "problems": [reason] })),
    };
    let mut conn = state.pool.acquire().await?;
    let id = &read.manifest.extension.id;
    let installed: Option<String> =
        sqlx::query_scalar("SELECT version FROM extension WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    let mut problems = extensions::problems(&mut conn, &read.manifest).await?;
    let signed = signature_of(signer, signature, &read);
    if signed == "invalid" {
        problems.push("signature: it is not the signer's over this package".to_owned());
    }
    Ok(json!({
        "extension": extensions::summary(&read.manifest),
        "files": files_json(&read),
        "size": read.package.size,
        "sha256": read.package.sha256,
        "signature": signed,
        "signer": signer,
        "problems": problems,
        "installed": installed,
        "machines": machines(&mut conn, id, signer).await?,
    }))
}

/// Installs a module, or another version of one that is installed. The
/// kinds and capabilities it names are registered; nothing runs anywhere
/// and nobody is granted anything.
pub async fn install(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    request: Request,
) -> ApiResult<axum::Json<Value>> {
    me.permit_platform()?;
    let (body, bytes) = body_of(request).await?;
    installed(&state, &me, &meta, &bytes, &body.signer, &body.signature)
        .await
        .map(axum::Json)
}

async fn installed(
    state: &AppState,
    me: &crate::authz::Principal,
    meta: &crate::http::RequestMeta,
    bytes: &[u8],
    signer: &str,
    signature: &str,
) -> ApiResult<Value> {
    let permit = me.permit_platform()?;
    let read = extensions::read(bytes)
        .map_err(|reason| ApiError::bad_request("invalid_extension", reason))?;
    let mut tx = state.pool.begin().await?;
    let mut problems = extensions::problems(&mut tx, &read.manifest).await?;
    if signature_of(signer, signature, &read) == "invalid" {
        problems.push("signature: it is not the signer's over this package".to_owned());
    }
    if !problems.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_extension",
            "the module cannot be installed as it is",
        )
        .with_details(json!({ "problems": problems })));
    }
    let manifest = &read.manifest;
    let id = manifest.extension.id.clone();
    let source = extensions::source(&id);
    let registration = extensions::registration(manifest);
    let keys = |keys: Vec<&str>| keys.into_iter().map(str::to_owned).collect::<Vec<String>>();
    // What an earlier version named and this one does not is taken out —
    // a kind unless something is of it, a capability with every grant of it.
    sqlx::query(
        "DELETE FROM node_type t WHERE t.source = $1 AND NOT (t.key = ANY($2))
           AND NOT EXISTS (SELECT 1 FROM node n WHERE n.type = t.key)",
    )
    .bind(&source)
    .bind(keys(
        registration
            .node_types
            .iter()
            .map(|kind| kind.key.as_str())
            .collect(),
    ))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM edge_type t WHERE t.source = $1 AND NOT (t.key = ANY($2))
           AND NOT EXISTS (SELECT 1 FROM edge e WHERE e.type = t.key)",
    )
    .bind(&source)
    .bind(keys(
        registration
            .edge_types
            .iter()
            .map(|kind| kind.key.as_str())
            .collect(),
    ))
    .execute(&mut *tx)
    .await?;
    let capabilities = keys(
        registration
            .capabilities
            .iter()
            .map(|def| def.key.as_str())
            .collect(),
    );
    let revoked = retire(&mut tx, &source, &capabilities, me.account, meta.now).await?;
    registry::apply(&mut tx, &permit, &registration, meta.now).await?;
    let content = serde_json::to_value(manifest).map_err(ApiError::internal)?;
    sqlx::query(
        "INSERT INTO extension (id, version, manifest, files, package, size, sha256, signer, signature, installed_by,
             installed_by_name, installed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, manifest = EXCLUDED.manifest,
             files = EXCLUDED.files, package = EXCLUDED.package, size = EXCLUDED.size, sha256 = EXCLUDED.sha256,
             signer = EXCLUDED.signer, signature = EXCLUDED.signature, installed_by = EXCLUDED.installed_by,
             installed_by_name = EXCLUDED.installed_by_name, installed_at = EXCLUDED.installed_at",
    )
    .bind(&id)
    .bind(&manifest.extension.version)
    .bind(sqlx::types::Json(&content))
    .bind(sqlx::types::Json(files_json(&read)))
    .bind(bytes)
    .bind(i64::try_from(read.package.size).unwrap_or(i64::MAX))
    .bind(&read.package.sha256)
    .bind(signer)
    .bind(signature)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    // The machines it is switched on for have another version to fetch.
    sqlx::query("UPDATE extension_machine SET state = 'waiting', code = '', error = '' WHERE extension_id = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::EXTENSION_INSTALLED,
        None,
        json!({ "extension": id, "version": manifest.extension.version, "sha256": read.package.sha256,
                "signer": signer, "operations": capabilities, "resources": manifest.resources,
                "grants_revoked": revoked, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    extensions::push_all_of(state, &id, &[]).await;
    Ok(json!({ "id": id, "version": manifest.extension.version }))
}

/// Takes the capabilities of a source that are not in `kept` out of use:
/// every grant of one ends, and one that was never granted is forgotten.
/// (One that was stays as a name the history of grants refers to.)
async fn retire(
    conn: &mut PgConnection,
    source: &str,
    kept: &[String],
    by: Uuid,
    now: time::OffsetDateTime,
) -> ApiResult<u64> {
    let revoked = sqlx::query(
        "UPDATE node_grant g SET revoked_at = $3, revoked_by = $4
         FROM capability c
         WHERE c.key = g.capability AND c.source = $1 AND NOT (c.key = ANY($2)) AND g.revoked_at IS NULL",
    )
    .bind(source)
    .bind(kept)
    .bind(now)
    .bind(by)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "DELETE FROM capability c WHERE c.source = $1 AND NOT (c.key = ANY($2))
           AND NOT EXISTS (SELECT 1 FROM node_grant g WHERE g.capability = c.key)",
    )
    .bind(source)
    .bind(kept)
    .execute(conn)
    .await?;
    Ok(revoked)
}

/// The index this server is told to look in, if any.
async fn index_address(state: &AppState) -> ApiResult<String> {
    let mut conn = state.pool.acquire().await?;
    let address = crate::settings::load(&mut conn).await?.extension_index;
    if address.is_empty() {
        return Err(ApiError::conflict(
            "no_index",
            "no index of modules is named in the settings",
        ));
    }
    Ok(address)
}

/// What the index lists, and which of it is installed here.
pub async fn index(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let address = {
        let mut conn = state.pool.acquire().await?;
        crate::settings::load(&mut conn).await?.extension_index
    };
    if address.is_empty() {
        return Ok(axum::Json(json!({ "address": "", "packages": [] })));
    }
    let listed = match extensions::index::fetch(&address).await {
        Ok(listed) => listed,
        Err(reason) => {
            return Ok(axum::Json(
                json!({ "address": address, "packages": [], "error": reason }),
            ));
        }
    };
    let here: std::collections::BTreeMap<String, String> =
        sqlx::query("SELECT id, version FROM extension")
            .fetch_all(&state.pool)
            .await?
            .iter()
            .map(|row| (row.get("id"), row.get("version")))
            .collect();
    let packages: Vec<Value> = listed
        .packages
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id, "version": entry.version, "name": entry.name, "description": entry.description,
                "size": entry.size, "sha256": entry.sha256, "signer": entry.signer, "publisher": entry.publisher,
                "listed_as": entry.listed_as, "installed": here.get(&entry.id),
            })
        })
        .collect();
    Ok(axum::Json(
        json!({ "address": address, "name": listed.name, "packages": packages }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexBody {
    id: String,
    version: String,
}

/// Fetches a package the index lists: checked against what the index said of it.
async fn from_index(
    state: &AppState,
    body: &IndexBody,
) -> ApiResult<(Vec<u8>, extensions::index::Entry)> {
    let address = index_address(state).await?;
    let unreachable = |reason: String| ApiError::conflict("index_failed", reason);
    let listed = extensions::index::fetch(&address)
        .await
        .map_err(unreachable)?;
    let entry = listed
        .packages
        .into_iter()
        .find(|entry| entry.id == body.id && entry.version == body.version)
        .ok_or_else(|| ApiError::not_found("the package in the index"))?;
    let bytes = extensions::index::download(&address, &entry)
        .await
        .map_err(unreachable)?;
    Ok((bytes, entry))
}

/// Fetches a package the index lists and reads it, as `inspect` does one
/// that is handed over. Nothing is changed.
pub async fn inspect_listed(
    State(state): State<AppState>,
    crate::http::Body(body): crate::http::Body<IndexBody>,
) -> ApiResult<axum::Json<Value>> {
    let (bytes, entry) = from_index(&state, &body).await?;
    inspected(&state, &bytes, &entry.signer, &entry.signature)
        .await
        .map(axum::Json)
}

/// Fetches a package the index lists and installs it.
pub async fn install_listed(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    crate::http::Body(body): crate::http::Body<IndexBody>,
) -> ApiResult<axum::Json<Value>> {
    me.permit_platform()?;
    let (bytes, entry) = from_index(&state, &body).await?;
    installed(&state, &me, &meta, &bytes, &entry.signer, &entry.signature)
        .await
        .map(axum::Json)
}

/// The modules that are installed. Where each is switched on, and what
/// the machines say of it, is for the platform's administrators.
pub async fn list(State(state): State<AppState>, Me(me): Me) -> ApiResult<axum::Json<Value>> {
    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(
        "SELECT id, manifest, files, size, sha256, signer, installed_by_name, installed_at FROM extension ORDER BY id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut shown = Vec::new();
    for row in rows {
        let Ok(manifest) =
            serde_json::from_value(row.get::<sqlx::types::Json<Value>, _>("manifest").0)
        else {
            continue;
        };
        let mut one = extensions::summary(&manifest);
        one["size"] = json!(row.get::<i64, _>("size"));
        one["sha256"] = json!(row.get::<String, _>("sha256"));
        one["signer"] = json!(row.get::<String, _>("signer"));
        one["installed_by"] = json!(row.get::<String, _>("installed_by_name"));
        one["installed_at"] = json!(opt_rfc3339(Some(row.get("installed_at"))));
        if me.platform_admin {
            one["files"] = row.get::<sqlx::types::Json<Value>, _>("files").0;
            let id: String = row.get("id");
            let signer: String = row.get("signer");
            one["machines"] = json!(machines(&mut conn, &id, &signer).await?);
        }
        shown.push(one);
    }
    Ok(axum::Json(json!({ "extensions": shown })))
}

#[derive(Deserialize)]
pub struct ExtensionPath {
    id: String,
}

/// Removes a module from the server and from every machine. The kinds it
/// defined go with it — which is why it stays while a node or a
/// connection is of one of them — and every grant of its capabilities ends.
pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path(ExtensionPath { id }): Path<ExtensionPath>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let version: Option<String> =
        sqlx::query_scalar("SELECT version FROM extension WHERE id = $1 FOR UPDATE")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let version = version.ok_or_else(|| ApiError::not_found("the module"))?;
    let source = extensions::source(&id);
    let used: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM node n JOIN node_type t ON t.key = n.type WHERE t.source = $1)
              + (SELECT count(*) FROM edge e JOIN edge_type t ON t.key = e.type WHERE t.source = $1)",
    )
    .bind(&source)
    .fetch_one(&mut *tx)
    .await?;
    if used > 0 {
        return Err(ApiError::conflict(
            "extension_in_use",
            format!("{used} nodes or connections are of a kind this module defines"),
        ));
    }
    let agents: Vec<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM extension_machine WHERE extension_id = $1")
            .bind(&id)
            .fetch_all(&mut *tx)
            .await?;
    sqlx::query("DELETE FROM node_type WHERE source = $1")
        .bind(&source)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM edge_type WHERE source = $1")
        .bind(&source)
        .execute(&mut *tx)
        .await?;
    let revoked = retire(&mut tx, &source, &[], me.account, meta.now).await?;
    // What it found and nobody put on the map goes with it.
    sqlx::query(
        "DELETE FROM discovery_item WHERE kind = 'module' AND starts_with(key, $1) AND node_id IS NULL",
    )
    .bind(format!("{id}:"))
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM extension WHERE id = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::EXTENSION_REMOVED,
        None,
        json!({ "extension": id, "version": version, "grants_revoked": revoked, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    for agent in agents {
        extensions::push(&state, agent, false).await;
    }
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct MachinePath {
    id: String,
    agent: Uuid,
}

/// Switches a module on for one machine: the machine is told to have it.
/// Whether it takes it is its own configuration's to say.
pub async fn enable(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path(MachinePath { id, agent }): Path<MachinePath>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let version: Option<String> = sqlx::query_scalar("SELECT version FROM extension WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?;
    let version = version.ok_or_else(|| ApiError::not_found("the module"))?;
    let machine =
        sqlx::query("SELECT name, node_id FROM agent WHERE id = $1 AND status = 'active'")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::not_found("the machine"))?;
    let fresh = sqlx::query(
        "INSERT INTO extension_machine (extension_id, agent_id, enabled_by, enabled_by_name, enabled_at)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(&id)
    .bind(agent)
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if fresh > 0 {
        events::append(
            &mut tx,
            &permit,
            event::EXTENSION_ENABLED,
            machine.get("node_id"),
            json!({ "extension": id, "version": version, "machine": machine.get::<String, _>("name"),
                    "by": me.username }),
            meta.now,
        )
        .await?;
    }
    tx.commit().await?;
    extensions::push(&state, agent, false).await;
    Ok(axum::Json(json!({ "ok": true })))
}

/// Switches a module off for one machine: it is asked nothing more
/// there, and the machine removes its files.
pub async fn disable(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Path(MachinePath { id, agent }): Path<MachinePath>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let gone =
        sqlx::query("DELETE FROM extension_machine WHERE extension_id = $1 AND agent_id = $2")
            .bind(&id)
            .bind(agent)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if gone == 0 {
        return Err(ApiError::not_found("the module on that machine"));
    }
    let machine = sqlx::query("SELECT name, node_id FROM agent WHERE id = $1")
        .bind(agent)
        .fetch_optional(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::EXTENSION_DISABLED,
        machine.as_ref().and_then(|machine| machine.get("node_id")),
        json!({ "extension": id, "by": me.username,
                "machine": machine.as_ref().map(|machine| machine.get::<String, _>("name")) }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    extensions::push(&state, agent, false).await;
    Ok(axum::Json(json!({ "ok": true })))
}

/// What modules offer for a node: the operations done to its kind, what
/// each is told, and whether the caller could ask for it.
pub async fn offered(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(node): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !snapshot.contains_node(pilottree_core::authz::NodeId(node))
        || !me.allowed(&snapshot, node, VIEW, meta.now)
    {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let offered = extensions::offered(&mut conn, node).await?;
    let operations: Vec<Value> = offered
        .iter()
        .map(|offer| {
            let operation = &offer.operation;
            json!({
                "extension": offer.extension, "extension_name": offer.extension_name, "version": offer.version,
                "capability": offer.capability, "key": operation.key, "name": operation.name,
                "description": operation.description, "class": operation.class, "risk": operation.risk,
                "reversible": operation.reversible, "params": operation.params,
                "machine_state": offer.machine_state, "machine_error": offer.machine_error,
                // `allow`, `approval` (a person is asked first) or `deny`.
                "can": me.effect(&snapshot, node, &offer.capability, meta.now)
                    .map_or("deny", crate::authz::effect_text),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "operations": operations })))
}
