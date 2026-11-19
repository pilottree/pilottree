//! Content packs and the tree as a file, for people.
//!
//! A pack is installed by a platform administrator, who is shown all of
//! it first. Applying one of its templates under a node is making nodes
//! there, and takes what making them by hand takes: `node.manage` on the
//! node, and — since a template may carry the commands a node is deployed
//! with — a fresh confirmation of who is asking. The page and the memory
//! entries a template carries go the way any page and entry go: published
//! or in effect only where the caller could have made them so.
//!
//! The tree as a file is the nodes and connections below a node, to keep
//! under version control, to change many at once, to rebuild from. What
//! is read back creates and changes; it never deletes, and it carries no
//! grant.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::State;
use pilottree_core::authz::{NODE_MANAGE, VIEW};
use pilottree_core::builtin::event;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::me::opt_rfc3339;
use super::tree::{NodeSpec, insert_node};
use crate::error::{ApiError, ApiResult};
use crate::http::{Body, Id, Me, Meta, Params};
use crate::memory::{self, NewEntry};
use crate::operations::Asker;
use crate::packs::{self, Pack};
use crate::state::AppState;
use crate::{crypto, events, manuals, registry, settings};

async fn kinds(
    conn: &mut PgConnection,
    without: &str,
) -> ApiResult<(BTreeSet<String>, BTreeSet<String>)> {
    let nodes: Vec<String> = sqlx::query_scalar("SELECT key FROM node_type WHERE source <> $1")
        .bind(without)
        .fetch_all(&mut *conn)
        .await?;
    let edges: Vec<String> = sqlx::query_scalar("SELECT key FROM edge_type WHERE source <> $1")
        .bind(without)
        .fetch_all(conn)
        .await?;
    Ok((nodes.into_iter().collect(), edges.into_iter().collect()))
}

fn summary(pack: &Pack) -> Value {
    json!({
        "id": pack.pack.id, "name": pack.pack.name, "version": pack.pack.version,
        "description": pack.pack.description, "author": pack.pack.author, "license": pack.pack.license,
        "node_types": pack.node_types,
        "edge_types": pack.edge_types,
        "risk_rules": pack.risk_rules,
        "templates": pack.templates.iter().map(|template| json!({
            "key": template.key, "name": template.name, "description": template.description,
            "params": template.params,
            "nodes": template.nodes.iter().map(|node| json!({
                "ref": node.r#ref, "type": node.r#type, "name": node.name, "parent": node.parent,
                "manual": node.manual.is_some(), "memory": node.memory.len(),
                // The commands a template would have a node deployed with
                // are shown in full before anyone installs it.
                "deploy": node.deploy,
            })).collect::<Vec<_>>(),
            "edges": template.edges,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBody {
    content: String,
}

/// Reads a pack and says what it holds and what is wrong with it.
/// Nothing is changed.
pub async fn inspect(
    State(state): State<AppState>,
    Body(body): Body<ContentBody>,
) -> ApiResult<axum::Json<Value>> {
    let pack = match packs::parse(&body.content) {
        Ok(pack) => pack,
        Err(reason) => return Ok(axum::Json(json!({ "pack": null, "problems": [reason] }))),
    };
    let mut conn = state.pool.acquire().await?;
    let (nodes, edges) = kinds(&mut conn, &pack.pack.id).await?;
    let installed: Option<String> = sqlx::query_scalar("SELECT version FROM pack WHERE id = $1")
        .bind(&pack.pack.id)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(axum::Json(json!({
        "pack": summary(&pack),
        "problems": pack.problems(&nodes, &edges),
        "installed": installed,
    })))
}

/// Installs a pack, or the newer version of one that is installed.
pub async fn install(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Body(body): Body<ContentBody>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let pack = packs::parse(&body.content)
        .map_err(|reason| ApiError::bad_request("invalid_pack", reason))?;
    let mut tx = state.pool.begin().await?;
    let (nodes, edges) = kinds(&mut tx, &pack.pack.id).await?;
    let problems = pack.problems(&nodes, &edges);
    if !problems.is_empty() {
        return Err(
            ApiError::bad_request("invalid_pack", "the pack cannot be installed as it is")
                .with_details(json!({ "problems": problems })),
        );
    }
    let id = pack.pack.id.clone();
    // A kind an earlier version defined and this one does not is taken
    // out — unless a node or a connection is of that kind.
    let declared_nodes: Vec<&str> = pack
        .node_types
        .iter()
        .map(|kind| kind.key.as_str())
        .collect();
    let declared_edges: Vec<&str> = pack
        .edge_types
        .iter()
        .map(|kind| kind.key.as_str())
        .collect();
    sqlx::query(
        "DELETE FROM node_type t WHERE t.source = $1 AND NOT (t.key = ANY($2))
           AND NOT EXISTS (SELECT 1 FROM node n WHERE n.type = t.key)",
    )
    .bind(&id)
    .bind(&declared_nodes)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM edge_type t WHERE t.source = $1 AND NOT (t.key = ANY($2))
           AND NOT EXISTS (SELECT 1 FROM edge e WHERE e.type = t.key)",
    )
    .bind(&id)
    .bind(&declared_edges)
    .execute(&mut *tx)
    .await?;
    registry::apply(&mut tx, &permit, &pack.registration(), meta.now).await?;
    let current = settings::load(&mut tx).await?;
    let rules = packs::with_rules(&current.risk_rules, &id, &pack.rules_text());
    if rules != current.risk_rules {
        let mut patch = Map::new();
        patch.insert("risk_rules".to_owned(), json!(rules));
        settings::save(&mut tx, patch, me.account, meta.now).await?;
    }
    let content = serde_json::to_value(&pack).map_err(ApiError::internal)?;
    sqlx::query(
        "INSERT INTO pack (id, name, version, description, author, license, content, sha256, installed_by,
             installed_by_name, installed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, version = EXCLUDED.version,
             description = EXCLUDED.description, author = EXCLUDED.author, license = EXCLUDED.license,
             content = EXCLUDED.content, sha256 = EXCLUDED.sha256, installed_by = EXCLUDED.installed_by,
             installed_by_name = EXCLUDED.installed_by_name, installed_at = EXCLUDED.installed_at",
    )
    .bind(&id)
    .bind(&pack.pack.name)
    .bind(&pack.pack.version)
    .bind(&pack.pack.description)
    .bind(&pack.pack.author)
    .bind(&pack.pack.license)
    .bind(sqlx::types::Json(&content))
    .bind(data_encoding::HEXLOWER.encode(&crypto::sha256(body.content.as_bytes())))
    .bind(me.account)
    .bind(&me.username)
    .bind(meta.now)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &permit,
        event::PACK_INSTALLED,
        None,
        json!({ "pack": id, "version": pack.pack.version, "node_types": pack.node_types.len(),
                "edge_types": pack.edge_types.len(), "templates": pack.templates.len(), "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(
        json!({ "id": id, "version": pack.pack.version }),
    ))
}

/// The packs that are installed, and their templates.
pub async fn list(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let rows = sqlx::query(
        "SELECT id, content, sha256, installed_by_name, installed_at FROM pack ORDER BY name",
    )
    .fetch_all(&state.pool)
    .await?;
    let packs: Vec<Value> = rows
        .iter()
        .filter_map(|row| {
            let pack: Pack =
                serde_json::from_value(row.get::<sqlx::types::Json<Value>, _>("content").0).ok()?;
            let mut shown = summary(&pack);
            shown["sha256"] = json!(row.get::<String, _>("sha256"));
            shown["installed_by"] = json!(row.get::<String, _>("installed_by_name"));
            shown["installed_at"] = json!(opt_rfc3339(Some(row.get("installed_at"))));
            Some(shown)
        })
        .collect();
    Ok(axum::Json(json!({ "packs": packs })))
}

#[derive(Deserialize)]
pub struct PackPath {
    id: String,
}

/// Removes a pack. The kinds it defined go with it — which is why it
/// stays while a node or a connection is of one of them.
pub async fn remove(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    axum::extract::Path(PackPath { id }): axum::extract::Path<PackPath>,
) -> ApiResult<axum::Json<Value>> {
    let permit = me.permit_platform()?;
    let mut tx = state.pool.begin().await?;
    let known: Option<String> =
        sqlx::query_scalar("SELECT version FROM pack WHERE id = $1 FOR UPDATE")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let version = known.ok_or_else(|| ApiError::not_found("the pack"))?;
    let used: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM node n JOIN node_type t ON t.key = n.type WHERE t.source = $1)
              + (SELECT count(*) FROM edge e JOIN edge_type t ON t.key = e.type WHERE t.source = $1)",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    if used > 0 {
        return Err(ApiError::conflict(
            "pack_in_use",
            format!("{used} nodes or connections are of a kind this pack defines"),
        ));
    }
    sqlx::query("DELETE FROM node_type WHERE source = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM edge_type WHERE source = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    let current = settings::load(&mut tx).await?;
    let rules = packs::with_rules(&current.risk_rules, &id, "");
    if rules != current.risk_rules {
        let mut patch = Map::new();
        patch.insert("risk_rules".to_owned(), json!(rules));
        settings::save(&mut tx, patch, me.account, meta.now).await?;
    }
    sqlx::query("DELETE FROM pack WHERE id = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    events::append(
        &mut tx,
        &permit,
        event::PACK_REMOVED,
        None,
        json!({ "pack": id, "version": version, "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyBody {
    pack: String,
    template: String,
    #[serde(default)]
    params: BTreeMap<String, String>,
}

/// Makes the nodes of a template under a node.
pub async fn apply(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(parent): Id,
    Body(body): Body<ApplyBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, parent, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let permit = me.permit_node(&snapshot, parent, NODE_MANAGE, meta.now)?;
    let content: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT content FROM pack WHERE id = $1")
            .bind(&body.pack)
            .fetch_optional(&state.pool)
            .await?;
    let pack: Pack = content
        .and_then(|content| serde_json::from_value(content.0).ok())
        .ok_or_else(|| ApiError::not_found("the pack"))?;
    let template = pack
        .templates
        .iter()
        .find(|template| template.key == body.template)
        .ok_or_else(|| ApiError::not_found("the template"))?;
    let values = packs::values(template, &body.params)
        .map_err(|reason| ApiError::bad_request("invalid_params", reason))?;

    // The nodes and their connections, all or none.
    let mut tx = state.pool.begin().await?;
    let mut made: BTreeMap<&str, Uuid> = BTreeMap::new();
    let mut nodes = Vec::new();
    for node in &template.nodes {
        let under = if node.parent.is_empty() {
            parent
        } else {
            made[node.parent.as_str()]
        };
        let name = packs::filled(&node.name, &values);
        let mut attrs: Map<String, Value> = node.attrs.clone().into_iter().collect();
        attrs.insert(
            "template".to_owned(),
            json!({ "pack": pack.pack.id, "template": template.key }),
        );
        let attrs = Value::Object(attrs);
        let spec = NodeSpec {
            parent: under,
            kind: &node.r#type,
            name: &name,
            status: if node.status.is_empty() {
                "live"
            } else {
                &node.status
            },
            source: "imported",
            environment: None,
            classification: &[],
            attrs: &attrs,
        };
        let id = insert_node(&mut tx, &permit, &spec, meta.now).await?;
        made.insert(&node.r#ref, id);
        nodes.push(json!({ "ref": node.r#ref, "id": id, "name": name }));
    }
    for edge in &template.edges {
        let (from, to) = (made[edge.from.as_str()], made[edge.to.as_str()]);
        let edge_id: Uuid = sqlx::query_scalar(
            "INSERT INTO edge (from_node, to_node, type, status, created_at) VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(from)
        .bind(to)
        .bind(&edge.r#type)
        .bind(if edge.status.is_empty() { "live" } else { &edge.status })
        .bind(meta.now)
        .fetch_one(&mut *tx)
        .await?;
        events::append(
            &mut tx,
            &permit,
            event::EDGE_CREATED,
            Some(from),
            json!({ "edge": edge_id, "to": to, "type": edge.r#type }),
            meta.now,
        )
        .await?;
    }
    // How each is deployed: the commands are part of the record, as when
    // they are written by hand.
    let mut deploys = 0;
    for node in &template.nodes {
        let Some(definition) = &node.deploy else {
            continue;
        };
        let id = made[node.r#ref.as_str()];
        sqlx::query(
            "INSERT INTO deploy_definition (node_id, definition, updated_by, updated_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(sqlx::types::Json(definition))
        .bind(me.account)
        .bind(meta.now)
        .execute(&mut *tx)
        .await?;
        events::append(
            &mut tx,
            &permit,
            event::DEPLOY_DEFINITION_SAVED,
            Some(id),
            json!({
                "deploy": definition.deploy, "before": definition.before, "health": definition.health,
                "rollback": definition.rollback, "cwd": definition.cwd, "ordered": definition.ordered,
                "env": definition.env.keys().collect::<Vec<_>>(), "template": template.key,
            }),
            meta.now,
        )
        .await?;
        deploys += 1;
    }
    events::append(
        &mut tx,
        &permit,
        event::TEMPLATE_APPLIED,
        Some(parent),
        json!({ "pack": pack.pack.id, "template": template.key, "nodes": nodes.len(), "by": me.username }),
        meta.now,
    )
    .await?;
    tx.commit().await?;

    // The pages and what is to be remembered, as the caller writing them:
    // what they could not publish or put into effect waits for someone.
    let asker = Asker::Person(Box::new(me.clone()));
    let (mut pages, mut drafts, mut entries, mut proposals) = (0, 0, 0, 0);
    let mut skipped = Vec::new();
    for node in &template.nodes {
        let id = made[node.r#ref.as_str()];
        if let Some(page) = &node.manual {
            let (title, text) = (
                packs::filled(&page.title, &values),
                packs::filled(&page.body, &values),
            );
            match manuals::draft(&state, &asker, id, &title, &text).await {
                Ok((_, true)) => pages += 1,
                Ok((_, false)) => drafts += 1,
                Err(error) => skipped.push(format!("{}: its page: {}", node.r#ref, error.message)),
            }
        }
        for seed in &node.memory {
            let entry = NewEntry {
                node: id,
                kind: seed.kind.clone(),
                summary: packs::filled(&seed.summary, &values),
                body: packs::filled(&seed.body, &values),
                ..NewEntry::default()
            };
            match memory::write(&state, &asker, &entry).await {
                Ok((_, pilottree_core::authz::Written::Active)) => entries += 1,
                Ok((_, pilottree_core::authz::Written::Proposed)) => proposals += 1,
                Err(error) => {
                    skipped.push(format!("{}: to remember: {}", node.r#ref, error.message))
                }
            }
        }
    }
    Ok(axum::Json(json!({
        "nodes": nodes,
        "deploy_definitions": deploys,
        "pages": { "published": pages, "drafted": drafts },
        "memory": { "in_effect": entries, "proposed": proposals },
        "skipped": skipped,
    })))
}

// ───────────────────────── the tree as a file ─────────────────────────

/// The name of this format, in the file itself.
const TREE_FORMAT: &str = "pilottree.tree/1";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TreeFile {
    format: String,
    /// The nodes below the one the file is of.
    nodes: Vec<FileNode>,
    /// By the paths of their ends, below the node the file is of.
    edges: Vec<FileEdge>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileNode {
    name: String,
    r#type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    data_classification: Vec<String>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    attrs: Map<String, Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    children: Vec<FileNode>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileEdge {
    from: String,
    to: String,
    r#type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    status: String,
}

struct Existing {
    id: Uuid,
    parent: Option<Uuid>,
    name: String,
    kind: String,
    status: String,
    environment: Option<String>,
    classification: Vec<String>,
    attrs: Map<String, Value>,
}

async fn existing(conn: &mut PgConnection) -> ApiResult<Vec<Existing>> {
    let rows = sqlx::query(
        "SELECT id, parent_id, name, type, status, environment, data_classification, attrs FROM node
         ORDER BY sort_order, lower(name)",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| Existing {
            id: row.get("id"),
            parent: row.get("parent_id"),
            name: row.get("name"),
            kind: row.get("type"),
            status: row.get("status"),
            environment: row.get("environment"),
            classification: row.get("data_classification"),
            attrs: row
                .get::<sqlx::types::Json<Value>, _>("attrs")
                .0
                .as_object()
                .cloned()
                .unwrap_or_default(),
        })
        .collect())
}

/// The nodes below a node, and the connections among them, as a file.
pub async fn export(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(top): Id,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, top, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let mut conn = state.pool.acquire().await?;
    let all = existing(&mut conn).await?;
    let mut paths: BTreeMap<Uuid, String> = BTreeMap::new();
    // What the caller does not see is not in their file, nor what hangs
    // under it.
    fn below(
        all: &[Existing],
        parent: Uuid,
        prefix: &str,
        sees: &dyn Fn(Uuid) -> bool,
        paths: &mut BTreeMap<Uuid, String>,
    ) -> Vec<FileNode> {
        all.iter()
            .filter(|node| node.parent == Some(parent) && sees(node.id))
            .map(|node| {
                let path = format!("{prefix}{}", node.name);
                paths.insert(node.id, path.clone());
                FileNode {
                    name: node.name.clone(),
                    r#type: node.kind.clone(),
                    status: if node.status == "live" {
                        String::new()
                    } else {
                        node.status.clone()
                    },
                    environment: node.environment.clone(),
                    data_classification: node.classification.clone(),
                    attrs: node.attrs.clone(),
                    children: below(all, node.id, &format!("{path}/"), sees, paths),
                }
            })
            .collect()
    }
    let sees = |node: Uuid| me.allowed(&snapshot, node, VIEW, meta.now);
    let nodes = below(&all, top, "", &sees, &mut paths);
    let rows = sqlx::query("SELECT from_node, to_node, type, status FROM edge ORDER BY created_at")
        .fetch_all(&mut *conn)
        .await?;
    let mut edges: Vec<FileEdge> = rows
        .iter()
        .filter_map(|row| {
            let status: String = row.get("status");
            Some(FileEdge {
                from: paths.get(&row.get("from_node"))?.clone(),
                to: paths.get(&row.get("to_node"))?.clone(),
                r#type: row.get("type"),
                status: if status == "live" {
                    String::new()
                } else {
                    status
                },
            })
        })
        .collect();
    edges.sort();
    let file = TreeFile {
        format: TREE_FORMAT.to_owned(),
        nodes,
        edges,
    };
    let text = serde_json::to_string_pretty(&file).map_err(ApiError::internal)?;
    Ok(axum::Json(
        json!({ "nodes": paths.len(), "content": format!("{text}\n") }),
    ))
}

#[derive(Deserialize, Default)]
pub struct ImportQuery {
    /// Say what would be done, and do nothing.
    #[serde(default)]
    dry_run: bool,
}

/// Reads a file of nodes back under a node: what is not there is made,
/// what differs is changed, nothing is deleted.
pub async fn import(
    State(state): State<AppState>,
    Me(me): Me,
    Meta(meta): Meta,
    Id(top): Id,
    Params(query): Params<ImportQuery>,
    Body(body): Body<ContentBody>,
) -> ApiResult<axum::Json<Value>> {
    let snapshot = state.snapshot().await?;
    if !me.allowed(&snapshot, top, VIEW, meta.now) {
        return Err(ApiError::not_found("the node"));
    }
    let permit = me.permit_node(&snapshot, top, NODE_MANAGE, meta.now)?;
    if body.content.len() > 4 * 1024 * 1024 {
        return Err(ApiError::bad_request(
            "invalid_tree_file",
            "a file of at most four megabytes",
        ));
    }
    let file: TreeFile = serde_json::from_str(&body.content).map_err(|error| {
        ApiError::bad_request("invalid_tree_file", format!("not a tree file: {error}"))
    })?;
    if file.format != TREE_FORMAT {
        return Err(ApiError::bad_request(
            "invalid_tree_file",
            format!("this server reads `{TREE_FORMAT}`"),
        ));
    }

    let mut tx = state.pool.begin().await?;
    let all = existing(&mut tx).await?;
    let (mut created, mut updated, mut problems) = (Vec::new(), Vec::new(), Vec::new());
    let mut unchanged = 0;
    let mut ids: BTreeMap<String, Uuid> = BTreeMap::new();
    // (file node, the node it goes under, its path, the node whose
    // permissions decide for a parent made a moment ago)
    let mut queue: Vec<(&FileNode, Uuid, String, Uuid)> = file
        .nodes
        .iter()
        .map(|node| (node, top, node.name.clone(), top))
        .collect();
    queue.reverse();
    let mut count = 0;
    while let Some((node, parent, path, decides)) = queue.pop() {
        count += 1;
        if count > 5000 {
            problems.push("more than five thousand nodes".to_owned());
            break;
        }
        let known = all
            .iter()
            .find(|candidate| candidate.parent == Some(parent) && candidate.name == node.name);
        let status = if node.status.is_empty() {
            "live"
        } else {
            node.status.as_str()
        };
        let (id, decides) = match known {
            Some(known) => {
                if known.kind != node.r#type {
                    problems.push(format!(
                        "{path}: is a {}, the file says {}",
                        known.kind, node.r#type
                    ));
                    continue;
                }
                // What the file says and the node does not; nothing the
                // node has is taken away.
                let mut attrs = known.attrs.clone();
                for (key, value) in &node.attrs {
                    attrs.insert(key.clone(), value.clone());
                }
                let mut fields = Vec::new();
                if known.status != status {
                    fields.push("status");
                }
                if known.environment != node.environment && node.environment.is_some() {
                    fields.push("environment");
                }
                if known.classification != node.data_classification
                    && !node.data_classification.is_empty()
                {
                    fields.push("data_classification");
                }
                if attrs != known.attrs {
                    fields.push("attrs");
                }
                if fields.is_empty() {
                    unchanged += 1;
                } else if !me.allowed(&snapshot, known.id, NODE_MANAGE, meta.now) {
                    problems.push(format!("{path}: node.manage is not allowed there"));
                } else {
                    if !query.dry_run {
                        sqlx::query(
                            "UPDATE node SET status = $2, environment = COALESCE($3, environment),
                                 data_classification = CASE WHEN cardinality($4::text[]) > 0 THEN $4 ELSE data_classification END,
                                 attrs = $5, updated_at = $6 WHERE id = $1",
                        )
                        .bind(known.id)
                        .bind(status)
                        .bind(&node.environment)
                        .bind(&node.data_classification)
                        .bind(sqlx::types::Json(Value::Object(attrs)))
                        .bind(meta.now)
                        .execute(&mut *tx)
                        .await
                        .map_err(|error| ApiError::bad_request("invalid_tree_file", format!("{path}: {error}")))?;
                        events::append(
                            &mut tx,
                            &permit,
                            event::NODE_UPDATED,
                            Some(known.id),
                            json!({ "changed": fields, "imported": true }),
                            meta.now,
                        )
                        .await?;
                    }
                    updated.push(json!({ "path": path, "fields": fields }));
                }
                (Some(known.id), known.id)
            }
            None => {
                if !me.allowed(&snapshot, decides, NODE_MANAGE, meta.now) {
                    problems.push(format!(
                        "{path}: node.manage is not allowed where it would go"
                    ));
                    continue;
                }
                let attrs = Value::Object(node.attrs.clone());
                let id = if query.dry_run {
                    // Its kind and place are checked all the same.
                    let known_kind: Option<Option<Vec<String>>> = sqlx::query_scalar(
                        "SELECT allowed_parents FROM node_type WHERE key = $1 AND NOT root",
                    )
                    .bind(&node.r#type)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if known_kind.is_none() {
                        problems.push(format!(
                            "{path}: {} is not a kind of node that can be made",
                            node.r#type
                        ));
                    }
                    None
                } else {
                    let spec = NodeSpec {
                        parent,
                        kind: &node.r#type,
                        name: &node.name,
                        status,
                        source: "imported",
                        environment: node.environment.as_deref(),
                        classification: &node.data_classification,
                        attrs: &attrs,
                    };
                    match insert_node(&mut tx, &permit, &spec, meta.now).await {
                        Ok(id) => Some(id),
                        Err(error) => {
                            problems.push(format!("{path}: {}", error.message));
                            None
                        }
                    }
                };
                created.push(path.clone());
                (id, decides)
            }
        };
        if let Some(id) = id {
            ids.insert(path.clone(), id);
        }
        // What hangs under a node that is not made in a dry run is still
        // looked at: under a made-up place nothing exists yet.
        let under = id.unwrap_or_else(Uuid::nil);
        for child in node.children.iter().rev() {
            queue.push((child, under, format!("{path}/{}", child.name), decides));
        }
    }

    let mut edges_made = Vec::new();
    for edge in &file.edges {
        let shown = format!("{} → {} ({})", edge.from, edge.to, edge.r#type);
        let (Some(from), Some(to)) = (ids.get(&edge.from), ids.get(&edge.to)) else {
            // In a dry run, an end that would be made is not there yet.
            if !(query.dry_run
                && [&edge.from, &edge.to]
                    .iter()
                    .all(|end| ids.contains_key(*end) || created.contains(end)))
            {
                problems.push(format!("{shown}: an end of it is not in the file"));
            } else {
                edges_made.push(shown);
            }
            continue;
        };
        let there: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM edge WHERE from_node = $1 AND to_node = $2 AND type = $3)",
        )
        .bind(from)
        .bind(to)
        .bind(&edge.r#type)
        .fetch_one(&mut *tx)
        .await?;
        if there {
            continue;
        }
        if !query.dry_run {
            let known: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM edge_type WHERE key = $1)")
                    .bind(&edge.r#type)
                    .fetch_one(&mut *tx)
                    .await?;
            if !known || from == to {
                problems.push(format!("{shown}: not a connection that can be drawn"));
                continue;
            }
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edge (from_node, to_node, type, status, created_at) VALUES ($1, $2, $3, $4, $5) RETURNING id",
            )
            .bind(from)
            .bind(to)
            .bind(&edge.r#type)
            .bind(if edge.status == "planned" { "planned" } else { "live" })
            .bind(meta.now)
            .fetch_one(&mut *tx)
            .await?;
            events::append(
                &mut tx,
                &permit,
                event::EDGE_CREATED,
                Some(*from),
                json!({ "edge": id, "to": to, "type": edge.r#type, "imported": true }),
                meta.now,
            )
            .await?;
        }
        edges_made.push(shown);
    }

    // With anything wrong, nothing is done.
    let applied = !query.dry_run && problems.is_empty();
    if applied {
        events::append(
            &mut tx,
            &permit,
            event::TREE_IMPORTED,
            Some(top),
            json!({ "created": created.len(), "updated": updated.len(), "edges": edges_made.len(), "by": me.username }),
            meta.now,
        )
        .await?;
        tx.commit().await?;
    }
    Ok(axum::Json(json!({
        "applied": applied,
        "create": created,
        "update": updated,
        "unchanged": unchanged,
        "edges": edges_made,
        "problems": problems,
    })))
}
