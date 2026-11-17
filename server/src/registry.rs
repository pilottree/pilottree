//! Writing registrations into the registry tables. The built-in definitions
//! take this path at every start; an extension's will take the same one.

use pilottree_core::authz::CapabilityClass;
use pilottree_core::builtin::event;
use pilottree_core::registry::Registration;
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;

use crate::authz::Permit;
use crate::error::ApiResult;
use crate::events;

/// Upserts everything a source registers. Returns whether anything changed.
pub async fn apply(
    conn: &mut PgConnection,
    permit: &Permit,
    registration: &Registration,
    now: OffsetDateTime,
) -> ApiResult<bool> {
    let source = registration.source.as_str();
    let mut changed = 0;

    // Event types first: the event that reports this registration is one.
    for def in &registration.event_types {
        changed += sqlx::query(
            "INSERT INTO event_type (key, source, category) VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE SET source = EXCLUDED.source, category = EXCLUDED.category
             WHERE (event_type.source, event_type.category) IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.category)",
        )
        .bind(&def.key)
        .bind(source)
        .bind(&def.category)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    for def in &registration.node_types {
        changed += sqlx::query(
            "INSERT INTO node_type (key, source, icon, root, allowed_parents, hosts_agent)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (key) DO UPDATE SET source = EXCLUDED.source, icon = EXCLUDED.icon,
                 root = EXCLUDED.root, allowed_parents = EXCLUDED.allowed_parents,
                 hosts_agent = EXCLUDED.hosts_agent
             WHERE (node_type.source, node_type.icon, node_type.root, node_type.allowed_parents, node_type.hosts_agent)
                 IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.icon, EXCLUDED.root, EXCLUDED.allowed_parents,
                                   EXCLUDED.hosts_agent)",
        )
        .bind(&def.key)
        .bind(source)
        .bind(&def.icon)
        .bind(def.root)
        .bind(&def.allowed_parents)
        .bind(def.hosts_agent)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    for def in &registration.edge_types {
        changed += sqlx::query(
            "INSERT INTO edge_type (key, source, color) VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE SET source = EXCLUDED.source, color = EXCLUDED.color
             WHERE (edge_type.source, edge_type.color) IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.color)",
        )
        .bind(&def.key)
        .bind(source)
        .bind(&def.color)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    for def in &registration.capabilities {
        let class = match def.class {
            CapabilityClass::Read => "read",
            CapabilityClass::Change => "change",
        };
        changed += sqlx::query(
            "INSERT INTO capability (key, source, class, ai_usable) VALUES ($1, $2, $3, $4)
             ON CONFLICT (key) DO UPDATE SET source = EXCLUDED.source, class = EXCLUDED.class,
                 ai_usable = EXCLUDED.ai_usable
             WHERE (capability.source, capability.class, capability.ai_usable)
                 IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.class, EXCLUDED.ai_usable)",
        )
        .bind(def.key.as_str())
        .bind(source)
        .bind(class)
        .bind(def.ai_usable)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }

    if changed > 0 {
        let payload = json!({ "source": source, "definitions_changed": changed });
        events::append(conn, permit, event::REGISTRY_APPLIED, None, payload, now).await?;
    }
    Ok(changed > 0)
}
