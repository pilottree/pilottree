//! Extension modules, on the server's side: reading a package, what
//! installing one registers, which machines are told to have it, and
//! turning "do this operation of that module to this node" into an
//! operation like any other (SPEC §18).
//!
//! A module decides no permission and the server runs none of its code.
//! Each of a module's operations is a capability, `ext.<id>.<operation>`,
//! granted like any other; asking for one goes down the one path every
//! operation goes ([`crate::operations::ask`]) — the core decides, a
//! person approves where it says so, the machine gets a signed ticket —
//! and the machine has the last word: it runs a module only when its own
//! configuration names the key that signed the package.

use std::collections::BTreeSet;
use std::io::Read;

use pilottree_core::authz::{CapabilityClass, CapabilityDef};
use pilottree_core::registry::{EdgeTypeDef, EventTypeDef, NodeTypeDef, Registration};
use pilottree_proto::extension::{
    self, ExtensionRun, ExtensionSpec, ExtensionState, MANIFEST_FILE, MAX_PACKAGE, Manifest,
    Operation, Package, Target,
};
use pilottree_proto::message::Down;
use pilottree_proto::operation::Action;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub mod index;

/// How much of a package is sent to a machine at a time.
const CHUNK: i64 = 256 * 1024;
/// The most files a package may hold, and the most they may take unpacked.
const MAX_FILES: usize = 5000;
const MAX_UNPACKED: u64 = 512 * 1024 * 1024;

/// A package, read.
#[derive(Clone, Debug, PartialEq)]
pub struct Opened {
    pub manifest: Manifest,
    pub package: Package,
    /// Every file in it and its size.
    pub files: Vec<(String, u64)>,
}

/// Reads a package without unpacking it anywhere: what it says of itself
/// and which files it holds. A package with anything in it but plain
/// files and directories, or with a path that leads out of it, is none.
pub fn read(bytes: &[u8]) -> Result<Opened, String> {
    if bytes.len() as u64 > MAX_PACKAGE {
        return Err(format!(
            "a package is at most {} megabytes",
            MAX_PACKAGE / 1024 / 1024
        ));
    }
    let not_one = |error: std::io::Error| format!("not a package (a gzipped tar): {error}");
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut manifest = None;
    let mut files = Vec::new();
    let mut unpacked = 0u64;
    for entry in archive.entries().map_err(not_one)? {
        let mut entry = entry.map_err(not_one)?;
        let path = entry.path().map_err(not_one)?.into_owned();
        let name = path.to_string_lossy().into_owned();
        let name = name
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned();
        let plain = path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        });
        if !plain {
            return Err(format!("`{name}` leads out of the package"));
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return Err(format!(
                "`{name}` is neither a file nor a directory: a package holds nothing else"
            ));
        }
        unpacked += entry.size();
        if files.len() >= MAX_FILES || unpacked > MAX_UNPACKED {
            return Err("the package holds too much".to_owned());
        }
        if name == MANIFEST_FILE {
            let mut text = String::new();
            (&mut entry)
                .take(512 * 1024)
                .read_to_string(&mut text)
                .map_err(|error| format!("{MANIFEST_FILE}: {error}"))?;
            let read: Manifest = toml::from_str(&text)
                .map_err(|error| format!("{MANIFEST_FILE}: {}", error.message()))?;
            manifest = Some(read);
        }
        files.push((name, entry.size()));
    }
    let manifest = manifest.ok_or_else(|| format!("the package has no {MANIFEST_FILE}"))?;
    files.sort();
    Ok(Opened {
        package: Package::of(&manifest.extension.id, &manifest.extension.version, bytes),
        manifest,
        files,
    })
}

/// The name everything a module registers is kept under.
#[must_use]
pub fn source(id: &str) -> String {
    format!("{}{id}", extension::PREFIX)
}

/// What a module registers: its kinds, and a capability for each of its
/// operations.
#[must_use]
pub fn registration(manifest: &Manifest) -> Registration {
    let source = source(&manifest.extension.id);
    Registration {
        node_types: manifest
            .node_types
            .iter()
            .map(|kind| NodeTypeDef {
                key: kind.key.clone(),
                icon: Some(kind.icon.clone()).filter(|icon| !icon.is_empty()),
                root: false,
                allowed_parents: Some(kind.parents.clone()).filter(|parents| !parents.is_empty()),
                hosts_agent: false,
            })
            .collect(),
        edge_types: manifest
            .edge_types
            .iter()
            .map(|kind| EdgeTypeDef {
                key: kind.key.clone(),
                color: Some(kind.color.clone()).filter(|color| !color.is_empty()),
            })
            .collect(),
        capabilities: manifest
            .operations
            .iter()
            .map(|operation| CapabilityDef {
                key: manifest.capability(&operation.key).as_str().into(),
                class: if operation.class == "read" {
                    CapabilityClass::Read
                } else {
                    CapabilityClass::Change
                },
                ai_usable: operation.ai,
            })
            .collect(),
        event_types: manifest
            .event_types
            .iter()
            .map(|kind| EventTypeDef {
                key: kind.key.clone(),
                category: source.clone(),
            })
            .collect(),
        source,
    }
}

/// What is wrong with a module as this server stands, beyond what is
/// wrong with it anywhere: kinds it names that do not exist.
pub async fn problems(conn: &mut PgConnection, manifest: &Manifest) -> ApiResult<Vec<String>> {
    let mut found = manifest.problems();
    let mut nodes: BTreeSet<String> = sqlx::query_scalar("SELECT key FROM node_type")
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .collect();
    nodes.extend(manifest.node_types.iter().map(|kind| kind.key.clone()));
    for kind in &manifest.node_types {
        if let Some(parent) = kind.parents.iter().find(|parent| !nodes.contains(*parent)) {
            found.push(format!(
                "node_types: `{}` hangs under `{parent}`, which is no kind of node",
                kind.key
            ));
        }
    }
    for operation in &manifest.operations {
        if let Some(kind) = operation
            .node_types
            .iter()
            .find(|kind| !nodes.contains(*kind))
        {
            found.push(format!(
                "operations.{}: `{kind}` is no kind of node",
                operation.key
            ));
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// The modules a machine should have: the whole list.
pub async fn specs_for(conn: &mut PgConnection, agent: Uuid) -> ApiResult<Vec<ExtensionSpec>> {
    let rows = sqlx::query(
        "SELECT e.id, e.version, e.size, e.sha256, e.signer, e.signature
         FROM extension_machine m JOIN extension e ON e.id = m.extension_id
         WHERE m.agent_id = $1 ORDER BY e.id",
    )
    .bind(agent)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| ExtensionSpec {
            package: Package {
                id: row.get("id"),
                version: row.get("version"),
                size: u64::try_from(row.get::<i64, _>("size")).unwrap_or_default(),
                sha256: row.get("sha256"),
            },
            signer: row.get("signer"),
            signature: row.get("signature"),
        })
        .collect())
}

/// Tells a machine which modules it should have: the whole list.
/// `only_if_any`: say nothing when there is none — for a machine that
/// does not run modules, as it connects.
pub async fn push(state: &AppState, agent: Uuid, only_if_any: bool) {
    let told = async {
        let mut conn = state.pool.acquire().await?;
        let extensions = specs_for(&mut conn, agent).await?;
        if !(only_if_any && extensions.is_empty()) {
            state.agents.send(agent, Down::Extensions { extensions });
        }
        Ok::<_, ApiError>(())
    };
    if let Err(error) = told.await {
        tracing::error!(%agent, error = %error.message, "a machine could not be told its modules");
    }
}

/// Tells every machine a module is switched on for.
pub async fn push_all_of(state: &AppState, extension: &str, also: &[Uuid]) {
    let agents: Vec<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM extension_machine WHERE extension_id = $1")
            .bind(extension)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    let all: BTreeSet<Uuid> = agents.into_iter().chain(also.iter().copied()).collect();
    for agent in all {
        push(state, agent, false).await;
    }
}

/// A piece of a package a machine asks for — only of one it was told to have.
pub async fn piece(state: &AppState, agent: Uuid, id: &str, version: &str, offset: u64) -> Down {
    let unavailable = || Down::ExtensionUnavailable {
        id: id.to_owned(),
        version: version.to_owned(),
    };
    let Ok(from) = i64::try_from(offset) else {
        return unavailable();
    };
    let row = sqlx::query(
        "SELECT substring(e.package FROM $4::int + 1 FOR $5::int) AS data, e.size
         FROM extension e JOIN extension_machine m ON m.extension_id = e.id
         WHERE e.id = $1 AND e.version = $2 AND m.agent_id = $3",
    )
    .bind(id)
    .bind(version)
    .bind(agent)
    .bind(from)
    .bind(CHUNK)
    .fetch_optional(&state.pool)
    .await;
    match row {
        Ok(Some(row)) => {
            let data: Vec<u8> = row.get("data");
            let size: i64 = row.get("size");
            Down::ExtensionChunk {
                id: id.to_owned(),
                version: version.to_owned(),
                offset,
                last: from + i64::try_from(data.len()).unwrap_or(i64::MAX) >= size,
                data: data_encoding::BASE64.encode(&data),
            }
        }
        _ => unavailable(),
    }
}

/// What a machine says of its modules: kept, and what they found handed
/// to the list of things found.
pub async fn reported(
    state: &AppState,
    agent: Uuid,
    states: Vec<ExtensionState>,
    now: OffsetDateTime,
) -> ApiResult<()> {
    let mut tx = state.pool.begin().await?;
    for said in &states {
        let text = match said.state {
            ExtensionRun::Fetching => "fetching",
            ExtensionRun::Ready => "ready",
            ExtensionRun::Refused => "refused",
            ExtensionRun::Failed | ExtensionRun::Unknown => "failed",
        };
        sqlx::query(
            "UPDATE extension_machine SET version = $3, state = $4, code = $5, error = $6, isolated = $7,
                 reported_at = $8
             WHERE extension_id = $1 AND agent_id = $2",
        )
        .bind(&said.id)
        .bind(agent)
        .bind(&said.version)
        .bind(text)
        .bind(pilottree_proto::turn::clip(&said.code, 60))
        .bind(pilottree_proto::turn::clip(&said.error, 1000))
        .bind(said.isolated)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    crate::discovery::found_by_modules(state, agent, &states, now).await
}

/// An installed module's own description.
pub async fn manifest_of(conn: &mut PgConnection, id: &str) -> ApiResult<Option<Manifest>> {
    let manifest: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT manifest FROM extension WHERE id = $1")
            .bind(id)
            .fetch_optional(conn)
            .await?;
    Ok(manifest.and_then(|manifest| serde_json::from_value(manifest.0).ok()))
}

/// The module and the operation a capability names, if it is a module's.
#[must_use]
pub fn named(capability: &str) -> Option<(&str, &str)> {
    capability
        .strip_prefix(extension::PREFIX)?
        .split_once('.')
        .filter(|(id, operation)| extension::valid_id(id) && !operation.is_empty())
}

/// One operation of a module that can be asked for on a node.
pub struct Offered {
    pub extension: String,
    pub extension_name: String,
    pub version: String,
    pub capability: String,
    pub operation: Operation,
    /// How the module is on the node's machine: `ready`, another state,
    /// or nothing when it is not switched on there (or there is none).
    pub machine_state: Option<String>,
    pub machine_error: String,
}

/// What modules offer for a node: every operation done to its kind.
pub async fn offered(conn: &mut PgConnection, node: Uuid) -> ApiResult<Vec<Offered>> {
    let kind: Option<String> = sqlx::query_scalar("SELECT type FROM node WHERE id = $1")
        .bind(node)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(kind) = kind else {
        return Ok(Vec::new());
    };
    let machine = crate::operations::machine_of(&mut *conn, node).await?;
    let rows = sqlx::query(
        "SELECT e.id, e.version, e.manifest, m.state, m.error, m.version AS there
         FROM extension e LEFT JOIN extension_machine m ON m.extension_id = e.id AND m.agent_id = $1
         ORDER BY e.id",
    )
    .bind(machine.map(|machine| machine.agent))
    .fetch_all(conn)
    .await?;
    let mut offered = Vec::new();
    for row in rows {
        let Ok(manifest) = serde_json::from_value::<Manifest>(
            row.get::<sqlx::types::Json<Value>, _>("manifest").0,
        ) else {
            continue;
        };
        let version: String = row.get("version");
        // Ready with another version is not ready with this one.
        let state: Option<String> = row.get("state");
        let there: Option<String> = row.get("there");
        let machine_state = state.map(|state| {
            if state == "ready" && there.as_deref() != Some(version.as_str()) {
                "waiting".to_owned()
            } else {
                state
            }
        });
        for operation in &manifest.operations {
            if operation.node_types.contains(&kind) {
                offered.push(Offered {
                    extension: manifest.extension.id.clone(),
                    extension_name: manifest.extension.name.clone(),
                    version: version.clone(),
                    capability: manifest.capability(&operation.key),
                    operation: operation.clone(),
                    machine_state: machine_state.clone(),
                    machine_error: row.get::<Option<String>, _>("error").unwrap_or_default(),
                });
            }
        }
    }
    Ok(offered)
}

/// The action that does a module's operation to a node, from what
/// someone said: the operation must be one that is offered for the node,
/// and everything it is told is checked against what it declares.
pub async fn action_for(
    conn: &mut PgConnection,
    node: Uuid,
    capability: &str,
    said: &Map<String, Value>,
) -> ApiResult<Action> {
    let unknown = || {
        ApiError::bad_request(
            "unknown_operation",
            format!("no installed module has an operation `{capability}` for this kind of node"),
        )
    };
    let offered = offered(&mut *conn, node).await?;
    let offer = offered
        .iter()
        .find(|offer| offer.capability == capability)
        .ok_or_else(unknown)?;
    let params = offer
        .operation
        .told(said)
        .map_err(|reason| ApiError::bad_request("invalid_operation", reason))?;
    let row = sqlx::query("SELECT name, type, attrs FROM node WHERE id = $1")
        .bind(node)
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| ApiError::not_found("the node"))?;
    Ok(Action::Extension {
        extension: offer.extension.clone(),
        version: offer.version.clone(),
        operation: offer.operation.key.clone(),
        target: Target {
            id: node,
            name: row.get("name"),
            kind: row.get("type"),
            attrs: row.get::<sqlx::types::Json<Value>, _>("attrs").0,
        },
        params,
        timeout_seconds: offer.operation.timeout_seconds,
    })
}

/// Why a module's operation cannot be sent to the machine behind a node
/// right now, if it cannot: the module is not switched on there, or the
/// machine has not got it. The machine would refuse it anyway; this says
/// so sooner and in words.
pub async fn not_ready(
    conn: &mut PgConnection,
    agent: Uuid,
    machine: &str,
    extension: &str,
    version: &str,
) -> ApiResult<Option<String>> {
    let row = sqlx::query(
        "SELECT state, version, error FROM extension_machine WHERE extension_id = $1 AND agent_id = $2",
    )
    .bind(extension)
    .bind(agent)
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        None => Some(format!(
            "the module `{extension}` is not switched on for the machine {machine}"
        )),
        Some(row) => {
            let state: String = row.get("state");
            let there: String = row.get("version");
            let error: String = row.get("error");
            if state == "ready" && there == version {
                None
            } else if matches!(state.as_str(), "refused" | "failed") {
                Some(format!(
                    "the machine {machine} does not have the module `{extension}`: {error}"
                ))
            } else {
                Some(format!(
                    "the machine {machine} does not have version {version} of the module `{extension}` yet"
                ))
            }
        }
    })
}

/// The marks every use of a module's operation carries.
pub async fn risk_of(
    conn: &mut PgConnection,
    extension: &str,
    operation: &str,
) -> ApiResult<Vec<String>> {
    let mut tags = vec!["module".to_owned()];
    if let Some(manifest) = manifest_of(conn, extension).await?
        && let Some(operation) = manifest.operation(operation)
    {
        tags.extend(operation.risk.iter().cloned());
        if operation.class != "read" && !operation.reversible {
            tags.push("irreversible".to_owned());
        }
    }
    Ok(tags)
}

/// What is shown of a module: everything it says of itself.
#[must_use]
pub fn summary(manifest: &Manifest) -> Value {
    json!({
        "id": manifest.extension.id, "name": manifest.extension.name, "version": manifest.extension.version,
        "description": manifest.extension.description, "author": manifest.extension.author,
        "license": manifest.extension.license,
        "command": manifest.run.command,
        "resources": manifest.resources,
        "node_types": manifest.node_types,
        "edge_types": manifest.edge_types,
        "event_types": manifest.event_types,
        "discovers": manifest.discovery.every_minutes > 0,
        "operations": manifest.operations.iter().map(|operation| json!({
            "key": operation.key, "capability": manifest.capability(&operation.key), "name": operation.name,
            "description": operation.description, "class": operation.class, "ai": operation.ai,
            "risk": operation.risk, "reversible": operation.reversible, "node_types": operation.node_types,
            "timeout_seconds": operation.timeout_seconds, "params": operation.params,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "[extension]\nid = \"serial\"\nname = \"Serial\"\nversion = \"0.1.0\"\nformat = 1\napi = 1\n[run]\ncommand = [\"./serial\"]\n";

    fn packed(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (name, kind, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            // Written as it is: a path that leads out is not put right on the way in.
            let field = &mut header.as_old_mut().name;
            field[..name.len()].copy_from_slice(name.as_bytes());
            if kind.is_symlink() {
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            builder.append(&header, *content).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn a_package_is_read_without_being_unpacked_and_holds_only_files_of_its_own() {
        let file = tar::EntryType::Regular;
        let good = packed(&[
            ("./", tar::EntryType::Directory, b""),
            ("./extension.toml", file, MANIFEST.as_bytes()),
            ("./serial", file, b"#!/bin/sh\n"),
        ]);
        let read = read(&good).unwrap();
        assert_eq!(read.manifest.extension.id, "serial");
        assert_eq!(read.package, Package::of("serial", "0.1.0", &good));
        assert_eq!(
            read.files,
            vec![
                ("extension.toml".to_owned(), MANIFEST.len() as u64),
                ("serial".to_owned(), 10)
            ]
        );
        assert_eq!(registration(&read.manifest).source, "ext.serial");

        let no =
            |entries: &[(&str, tar::EntryType, &[u8])]| super::read(&packed(entries)).unwrap_err();
        assert!(no(&[("serial", file, b"x")]).contains("has no extension.toml"));
        assert!(
            no(&[
                ("extension.toml", file, MANIFEST.as_bytes()),
                ("../outside", file, b"x")
            ])
            .contains("leads out")
        );
        assert!(
            no(&[
                ("extension.toml", file, MANIFEST.as_bytes()),
                ("/etc/cron.d/x", file, b"x")
            ])
            .contains("leads out")
        );
        assert!(
            no(&[
                ("extension.toml", file, MANIFEST.as_bytes()),
                ("passwd", tar::EntryType::Symlink, b"")
            ])
            .contains("neither a file nor a directory")
        );
        assert!(no(&[("extension.toml", file, b"id = 1")]).contains("extension.toml"));
        assert!(
            super::read(b"not a package")
                .unwrap_err()
                .contains("not a package")
        );
    }

    #[test]
    fn a_capability_names_a_module_and_its_operation() {
        assert_eq!(named("ext.serial.flash"), Some(("serial", "flash")));
        assert_eq!(
            named("ext.serial-2.read_log"),
            Some(("serial-2", "read_log"))
        );
        for other in [
            "exec",
            "ext.serial",
            "ext..flash",
            "ext.Serial.flash",
            "web-service.database",
        ] {
            assert_eq!(named(other), None, "{other}");
        }
    }
}
