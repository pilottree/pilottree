//! What PilotTree registers itself. Nothing here is special: it reaches the
//! registry tables the way an extension's definitions do.

use crate::authz::{CapabilityClass, CapabilityDef};
use crate::registry::{EdgeTypeDef, EventTypeDef, NodeTypeDef, Registration};

/// The source name of the built-in definitions.
pub const SOURCE: &str = "core";

/// Capability keys the server itself asks about.
pub mod cap {
    pub use crate::authz::{GRANT_MANAGE, NODE_MANAGE, VIEW};
    pub const AUDIT_READ: &str = "audit.read";
    pub const TRANSCRIPT_READ: &str = "transcript.read";
    pub const MEMORY_READ: &str = "memory.read";
    pub use crate::authz::{SESSION_MANAGE, SESSION_WATCH};
    pub const SECRET_USE: &str = "secret.use";
    pub const SECRET_VIEW: &str = "secret.view";
    pub const SECRET_MANAGE: &str = "secret.manage";
}

/// The kind of node the root is.
pub const ROOT_NODE_TYPE: &str = "project";

/// Roles that exist from the first migration.
pub mod role {
    pub const PLATFORM_ADMIN: &str = "platform_admin";
    pub const PROJECT_OWNER: &str = "project_owner";
    pub const MEMBER: &str = "member";
}

use CapabilityClass::{Change, Read};

/// key, class, usable by an AI.
const CAPABILITIES: &[(&str, CapabilityClass, bool)] = &[
    (cap::VIEW, Read, true),
    ("read", Read, true),
    ("write", Change, true),
    ("exec", Change, true),
    ("service.control", Change, true),
    ("deploy.script", Change, true),
    ("deploy.freeform", Change, true),
    ("session.manage", Change, true),
    ("session.watch", Read, true),
    (cap::MEMORY_READ, Read, true),
    ("memory.write", Change, true),
    ("memory.approve", Change, false),
    ("browser.use", Change, true),
    ("browser.ai_control", Change, true),
    (cap::TRANSCRIPT_READ, Read, true),
    ("transcript.manage", Change, false),
    (cap::NODE_MANAGE, Change, true),
    (cap::AUDIT_READ, Read, true),
    (cap::GRANT_MANAGE, Change, false),
    ("approval.decide", Change, false),
    ("deliver.approve", Change, false),
    // Secrets: to have one given to one's sessions, to be shown its value,
    // and to say where one is kept. An AI is shown none and moves none.
    (cap::SECRET_USE, Change, true),
    (cap::SECRET_VIEW, Read, false),
    (cap::SECRET_MANAGE, Change, false),
];

/// What the built-in member role is allowed on the root.
pub const MEMBER_CAPABILITIES: &[&str] = &[cap::VIEW, cap::TRANSCRIPT_READ, cap::MEMORY_READ];

/// The kind of node that stands for a machine an agent can be installed on.
const MACHINE_NODE_TYPE: &str = "server";

/// key, icon, may only be the root, kinds it may hang under.
const NODE_TYPES: &[(&str, &str, bool, Option<&[&str]>)] = &[
    (ROOT_NODE_TYPE, "project", true, None),
    ("folder", "folder", false, None),
    (
        MACHINE_NODE_TYPE,
        "server",
        false,
        Some(&[ROOT_NODE_TYPE, "folder"]),
    ),
    (
        "service",
        "service",
        false,
        Some(&[MACHINE_NODE_TYPE, "folder"]),
    ),
    ("site", "site", false, Some(&["service", "folder"])),
    (
        "third_party",
        "cloud",
        false,
        Some(&[ROOT_NODE_TYPE, "folder"]),
    ),
    (
        "repository",
        "repository",
        false,
        Some(&[ROOT_NODE_TYPE, "folder"]),
    ),
];

const EDGE_TYPES: &[(&str, &str)] = &[
    ("http", "#2563eb"),
    ("sql", "#7c3aed"),
    ("dns", "#0891b2"),
    ("logical_replication", "#c026d3"),
    ("physical_replication", "#9333ea"),
    ("private_network", "#64748b"),
    ("backup_sync", "#ca8a04"),
    ("api", "#16a34a"),
    ("build_deploy", "#ea580c"),
    ("hosting", "#475569"),
    // The same site or service in another environment.
    ("same_in_environment", "#94a3b8"),
];

/// Event type keys, by category.
pub mod event {
    pub const SETUP_COMPLETED: &str = "setup.completed";
    pub const ADMIN_RECOVERY_STARTED: &str = "admin.recovery_started";
    pub const ADMIN_RECOVERED: &str = "admin.recovered";
    pub const REGISTRY_APPLIED: &str = "registry.applied";
    pub const SETTING_CHANGED: &str = "setting.changed";

    pub const ACCOUNT_INVITED: &str = "account.invited";
    pub const ACCOUNT_INVITE_REVOKED: &str = "account.invite_revoked";
    pub const ACCOUNT_CREATED: &str = "account.created";
    pub const ACCOUNT_UPDATED: &str = "account.updated";
    pub const ACCOUNT_DISABLED: &str = "account.disabled";
    pub const ACCOUNT_ENABLED: &str = "account.enabled";
    pub const ACCOUNT_DELETED: &str = "account.deleted";
    pub const ACCOUNT_CREDENTIALS_RESET: &str = "account.credentials_reset";
    pub const ACCOUNT_PASSWORD_CHANGED: &str = "account.password_changed";

    pub const AUTH_LOGIN: &str = "auth.login";
    pub const AUTH_LOGIN_FAILED: &str = "auth.login_failed";
    pub const AUTH_LOGOUT: &str = "auth.logout";
    pub const AUTH_REAUTH: &str = "auth.reauth";
    pub const AUTH_SESSION_REVOKED: &str = "auth.session_revoked";
    pub const AUTH_TOTP_ENROLLED: &str = "auth.totp_enrolled";
    pub const AUTH_TOTP_REMOVED: &str = "auth.totp_removed";
    pub const AUTH_PASSKEY_ADDED: &str = "auth.passkey_added";
    pub const AUTH_PASSKEY_REMOVED: &str = "auth.passkey_removed";
    pub const AUTH_RECOVERY_CODES_REGENERATED: &str = "auth.recovery_codes_regenerated";
    pub const AUTH_RECOVERY_CODE_USED: &str = "auth.recovery_code_used";
    pub const TOKEN_CREATED: &str = "token.created";
    pub const TOKEN_REVOKED: &str = "token.revoked";

    pub const NODE_CREATED: &str = "node.created";
    pub const NODE_UPDATED: &str = "node.updated";
    pub const NODE_MOVED: &str = "node.moved";
    pub const NODE_DELETED: &str = "node.deleted";
    pub const EDGE_CREATED: &str = "edge.created";
    pub const EDGE_DELETED: &str = "edge.deleted";
    pub const ENVIRONMENT_SAVED: &str = "environment.saved";
    pub const ENVIRONMENT_DELETED: &str = "environment.deleted";

    pub const GRANT_CREATED: &str = "grant.created";
    pub const GRANT_REVOKED: &str = "grant.revoked";
    pub const AI_POLICY_CHANGED: &str = "ai_policy.changed";
    pub const ROLE_CREATED: &str = "role.created";
    pub const ROLE_DELETED: &str = "role.deleted";
    pub const ROLE_MEMBER_ADDED: &str = "role.member_added";
    pub const ROLE_MEMBER_REMOVED: &str = "role.member_removed";

    pub const AGENT_ENROLLMENT_CREATED: &str = "agent.enrollment_created";
    pub const AGENT_ENROLLED: &str = "agent.enrolled";
    pub const AGENT_REVOKED: &str = "agent.revoked";
    pub const AGENT_CONNECTED: &str = "agent.connected";
    pub const AGENT_DISCONNECTED: &str = "agent.disconnected";
    pub const AGENT_OFFLINE: &str = "agent.offline";
    /// Reported by the agent itself, possibly long after the fact.
    pub const AGENT_STARTED: &str = "agent.started";
    pub const AGENT_CONNECTION_LOST: &str = "agent.connection_lost";
    pub const AGENT_UPDATE_REQUESTED: &str = "agent.update_requested";
    pub const AGENT_UPDATE_OFFERED: &str = "agent.update_offered";
    pub const AGENT_UPDATE_APPLIED: &str = "agent.update_applied";
    pub const AGENT_UPDATE_FAILED: &str = "agent.update_failed";
    pub const AGENT_UPDATE_REFUSED: &str = "agent.update_refused";
    pub const AGENT_UPDATE_CANCELLED: &str = "agent.update_cancelled";

    pub const BACKUP_CREATED: &str = "backup.created";
    pub const BACKUP_FAILED: &str = "backup.failed";
    /// The backup was made; its copy did not reach the bucket.
    pub const BACKUP_UPLOAD_FAILED: &str = "backup.upload_failed";
    pub const BACKUP_DELETED: &str = "backup.deleted";
    pub const BACKUP_RESTORED: &str = "backup.restored";

    pub const SESSION_CREATED: &str = "session.created";
    pub const SESSION_STARTED: &str = "session.started";
    pub const SESSION_STOPPED: &str = "session.stopped";
    pub const SESSION_UPDATED: &str = "session.updated";
    pub const SESSION_ARCHIVED: &str = "session.archived";
    pub const SESSION_PURGED: &str = "session.purged";
    pub const SESSION_ATTACHED: &str = "session.attached";
    pub const SESSION_WATCHED: &str = "session.watched";
    /// Reported by the machine: the runtime ended by itself, or could not
    /// be started.
    pub const SESSION_ENDED: &str = "session.ended";
    pub const SESSION_FAILED: &str = "session.failed";
    pub const SESSION_SETUP_SAVED: &str = "session.setup_saved";
    pub const SESSION_SETUP_DELETED: &str = "session.setup_deleted";

    pub const SECRET_CREATED: &str = "secret.created";
    pub const SECRET_DELETED: &str = "secret.deleted";
    /// Someone was shown a secret's value. The value is not in the event.
    pub const SECRET_REVEALED: &str = "secret.revealed";

    pub(super) const ALL: &[&str] = &[
        SETUP_COMPLETED,
        ADMIN_RECOVERY_STARTED,
        ADMIN_RECOVERED,
        REGISTRY_APPLIED,
        SETTING_CHANGED,
        ACCOUNT_INVITED,
        ACCOUNT_INVITE_REVOKED,
        ACCOUNT_CREATED,
        ACCOUNT_UPDATED,
        ACCOUNT_DISABLED,
        ACCOUNT_ENABLED,
        ACCOUNT_DELETED,
        ACCOUNT_CREDENTIALS_RESET,
        ACCOUNT_PASSWORD_CHANGED,
        AUTH_LOGIN,
        AUTH_LOGIN_FAILED,
        AUTH_LOGOUT,
        AUTH_REAUTH,
        AUTH_SESSION_REVOKED,
        AUTH_TOTP_ENROLLED,
        AUTH_TOTP_REMOVED,
        AUTH_PASSKEY_ADDED,
        AUTH_PASSKEY_REMOVED,
        AUTH_RECOVERY_CODES_REGENERATED,
        AUTH_RECOVERY_CODE_USED,
        TOKEN_CREATED,
        TOKEN_REVOKED,
        NODE_CREATED,
        NODE_UPDATED,
        NODE_MOVED,
        NODE_DELETED,
        EDGE_CREATED,
        EDGE_DELETED,
        ENVIRONMENT_SAVED,
        ENVIRONMENT_DELETED,
        GRANT_CREATED,
        GRANT_REVOKED,
        AI_POLICY_CHANGED,
        ROLE_CREATED,
        ROLE_DELETED,
        ROLE_MEMBER_ADDED,
        ROLE_MEMBER_REMOVED,
        AGENT_ENROLLMENT_CREATED,
        AGENT_ENROLLED,
        AGENT_REVOKED,
        AGENT_CONNECTED,
        AGENT_DISCONNECTED,
        AGENT_OFFLINE,
        AGENT_STARTED,
        AGENT_CONNECTION_LOST,
        AGENT_UPDATE_REQUESTED,
        AGENT_UPDATE_OFFERED,
        AGENT_UPDATE_APPLIED,
        AGENT_UPDATE_FAILED,
        AGENT_UPDATE_REFUSED,
        AGENT_UPDATE_CANCELLED,
        BACKUP_CREATED,
        BACKUP_FAILED,
        BACKUP_UPLOAD_FAILED,
        BACKUP_DELETED,
        BACKUP_RESTORED,
        SESSION_CREATED,
        SESSION_STARTED,
        SESSION_STOPPED,
        SESSION_UPDATED,
        SESSION_ARCHIVED,
        SESSION_PURGED,
        SESSION_ATTACHED,
        SESSION_WATCHED,
        SESSION_ENDED,
        SESSION_FAILED,
        SESSION_SETUP_SAVED,
        SESSION_SETUP_DELETED,
        SECRET_CREATED,
        SECRET_DELETED,
        SECRET_REVEALED,
    ];
}

/// The built-in definitions.
#[must_use]
pub fn registration() -> Registration {
    Registration {
        source: SOURCE.to_owned(),
        node_types: NODE_TYPES
            .iter()
            .map(|&(key, icon, root, parents)| NodeTypeDef {
                key: key.to_owned(),
                icon: Some(icon.to_owned()),
                root,
                allowed_parents: parents.map(|keys| keys.iter().map(|&k| k.to_owned()).collect()),
                hosts_agent: key == MACHINE_NODE_TYPE,
            })
            .collect(),
        edge_types: EDGE_TYPES
            .iter()
            .map(|&(key, color)| EdgeTypeDef {
                key: key.to_owned(),
                color: Some(color.to_owned()),
            })
            .collect(),
        capabilities: CAPABILITIES
            .iter()
            .map(|&(key, class, ai_usable)| CapabilityDef {
                key: key.into(),
                class,
                ai_usable,
            })
            .collect(),
        event_types: event::ALL
            .iter()
            .map(|&key| EventTypeDef {
                key: key.to_owned(),
                category: key.split('.').next().unwrap_or(key).to_owned(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn keys_are_unique_and_parents_exist() {
        let registration = registration();
        let node_types: BTreeSet<_> = registration
            .node_types
            .iter()
            .map(|t| t.key.as_str())
            .collect();
        assert_eq!(node_types.len(), registration.node_types.len());
        for node_type in &registration.node_types {
            for parent in node_type.allowed_parents.iter().flatten() {
                assert!(node_types.contains(parent.as_str()), "{parent}");
            }
        }
        assert_eq!(registration.node_types.iter().filter(|t| t.root).count(), 1);
        let capabilities: BTreeSet<_> = registration
            .capabilities
            .iter()
            .map(|c| c.key.as_str())
            .collect();
        assert_eq!(capabilities.len(), registration.capabilities.len());
        for needed in MEMBER_CAPABILITIES.iter().chain(&[
            cap::GRANT_MANAGE,
            cap::NODE_MANAGE,
            cap::AUDIT_READ,
        ]) {
            assert!(capabilities.contains(needed), "{needed}");
        }
        let events: BTreeSet<_> = registration
            .event_types
            .iter()
            .map(|e| e.key.as_str())
            .collect();
        assert_eq!(events.len(), registration.event_types.len());
    }

    /// Decision 0002: what only a person may ever do.
    #[test]
    fn an_ai_may_not_hold_the_capabilities_that_decide_for_people() {
        let registration = registration();
        let not_for_ai: BTreeSet<_> = registration
            .capabilities
            .iter()
            .filter(|c| !c.ai_usable)
            .map(|c| c.key.as_str())
            .collect();
        let expected = [
            "grant.manage",
            "approval.decide",
            "deliver.approve",
            "memory.approve",
            "secret.manage",
            "secret.view",
            "transcript.manage",
        ];
        assert_eq!(not_for_ai, expected.into_iter().collect());
    }
}
