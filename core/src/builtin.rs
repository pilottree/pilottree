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
    pub use crate::authz::{APPROVAL_DECIDE, SESSION_MANAGE, SESSION_WATCH};
    pub use crate::authz::{DELIVER_APPROVE, TRANSCRIPT_MANAGE, TRANSCRIPT_READ};
    pub use crate::authz::{MEMORY_APPROVE, MEMORY_READ, MEMORY_WRITE};
    pub const READ: &str = "read";
    pub const WRITE: &str = "write";
    pub const EXEC: &str = "exec";
    pub const SERVICE_CONTROL: &str = "service.control";
    pub const DEPLOY_SCRIPT: &str = "deploy.script";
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
    (cap::READ, Read, true),
    (cap::WRITE, Change, true),
    (cap::EXEC, Change, true),
    (cap::SERVICE_CONTROL, Change, true),
    (cap::DEPLOY_SCRIPT, Change, true),
    ("deploy.freeform", Change, true),
    ("session.manage", Change, true),
    ("session.watch", Read, true),
    (cap::MEMORY_READ, Read, true),
    (cap::MEMORY_WRITE, Change, true),
    (cap::MEMORY_APPROVE, Change, false),
    ("browser.use", Change, true),
    ("browser.ai_control", Change, true),
    (cap::TRANSCRIPT_READ, Read, true),
    (cap::TRANSCRIPT_MANAGE, Change, false),
    (cap::NODE_MANAGE, Change, true),
    (cap::AUDIT_READ, Read, true),
    (cap::GRANT_MANAGE, Change, false),
    (cap::APPROVAL_DECIDE, Change, false),
    (cap::DELIVER_APPROVE, Change, false),
    // Secrets: to have one given to one's sessions, to be shown its value,
    // and to say where one is kept. An AI is shown none and moves none.
    (cap::SECRET_USE, Change, true),
    (cap::SECRET_VIEW, Read, false),
    (cap::SECRET_MANAGE, Change, false),
];

/// What the built-in member role is allowed on the root.
/// Writing to the shared memory is among them: what a member — or their
/// session's AI — writes waits for someone allowed `memory.approve`,
/// unless the project lets entries take effect unreviewed.
pub const MEMBER_CAPABILITIES: &[&str] = &[
    cap::VIEW,
    cap::TRANSCRIPT_READ,
    cap::MEMORY_READ,
    cap::MEMORY_WRITE,
];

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

    /// The server's host was asked which release is the newest.
    pub const SERVER_UPDATE_CHECK_REQUESTED: &str = "server.update_check_requested";
    /// The server's host was asked to install the newest release.
    pub const SERVER_UPDATE_REQUESTED: &str = "server.update_requested";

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

    /// An operation: something done on a machine through PilotTree.
    pub const OPERATION_REQUESTED: &str = "operation.requested";
    pub const OPERATION_APPROVED: &str = "operation.approved";
    pub const OPERATION_DENIED: &str = "operation.denied";
    /// Nobody decided in time, or it was withdrawn or overtaken by a stop.
    pub const OPERATION_EXPIRED: &str = "operation.expired";
    pub const OPERATION_CANCELLED: &str = "operation.cancelled";
    /// Refused outright: not allowed, or the machine's own configuration
    /// does not allow it.
    pub const OPERATION_REFUSED: &str = "operation.refused";
    pub const OPERATION_STARTED: &str = "operation.started";
    pub const OPERATION_FINISHED: &str = "operation.finished";
    pub const OPERATION_FAILED: &str = "operation.failed";
    /// "Approve the rest in this session" was chosen, or taken back.
    pub const APPROVAL_STANDING_CREATED: &str = "approval.standing_created";
    pub const APPROVAL_STANDING_ENDED: &str = "approval.standing_ended";

    pub const COMMAND_RULE_CREATED: &str = "command_rule.created";
    pub const COMMAND_RULE_DELETED: &str = "command_rule.deleted";

    /// The emergency stop.
    pub const AI_HALT_SET: &str = "ai_halt.set";
    pub const AI_HALT_LIFTED: &str = "ai_halt.lifted";
    /// Set or lifted on a machine itself, with its own command.
    pub const AI_HALT_LOCAL: &str = "ai_halt.local";

    pub const DEPLOY_DEFINITION_SAVED: &str = "deploy.definition_saved";
    pub const DEPLOY_DEFINITION_DELETED: &str = "deploy.definition_deleted";
    /// When deployments happen on a node and below was said, or taken
    /// back; nodes that are deployed together were named, or no longer
    /// are; a deployment of such a group began, and ended.
    pub const DEPLOY_WINDOW_SET: &str = "deploy.window_set";
    pub const DEPLOY_WINDOW_LIFTED: &str = "deploy.window_lifted";
    pub const DEPLOY_GROUP_SAVED: &str = "deploy.group_saved";
    pub const DEPLOY_GROUP_DELETED: &str = "deploy.group_deleted";
    pub const DEPLOY_GROUP_STARTED: &str = "deploy.group_started";
    pub const DEPLOY_GROUP_FINISHED: &str = "deploy.group_finished";
    pub const DEPLOY_STARTED: &str = "deploy.started";
    pub const DEPLOY_SUCCEEDED: &str = "deploy.succeeded";
    pub const DEPLOY_FAILED: &str = "deploy.failed";
    pub const DEPLOY_ROLLED_BACK: &str = "deploy.rolled_back";

    /// A turn of a session's conversation ended, and what it did is kept.
    pub const TURN_RECORDED: &str = "turn.recorded";
    pub const TURN_REVERT_REQUESTED: &str = "turn.revert_requested";
    pub const TURN_REVERTED: &str = "turn.reverted";
    pub const TURN_REVERT_FAILED: &str = "turn.revert_failed";
    /// Something was removed from a turn's record. What, is not in the event.
    pub const TURN_REDACTED: &str = "turn.redacted";

    pub const DELIVERY_DEFINITION_SAVED: &str = "delivery.definition_saved";
    pub const DELIVERY_DEFINITION_DELETED: &str = "delivery.definition_deleted";
    pub const DELIVERY_SUBMITTED: &str = "delivery.submitted";
    /// The machine has looked at it and run the checks.
    pub const DELIVERY_CHECKED: &str = "delivery.checked";
    pub const DELIVERY_APPROVED: &str = "delivery.approved";
    pub const DELIVERY_REJECTED: &str = "delivery.rejected";
    /// Someone remarked on a delivery.
    pub const DELIVERY_COMMENTED: &str = "delivery.commented";
    /// An instruction was typed into a session's runtime for its person:
    /// by its owner's word, or by a task that runs by itself.
    pub const SESSION_TOLD: &str = "session.told";
    pub const DELIVERY_WITHDRAWN: &str = "delivery.withdrawn";
    pub const DELIVERY_MERGED: &str = "delivery.merged";
    pub const DELIVERY_FAILED: &str = "delivery.failed";

    pub const WORK_ITEM_CREATED: &str = "work_item.created";
    pub const WORK_ITEM_UPDATED: &str = "work_item.updated";
    pub const WORK_ITEM_LINKED: &str = "work_item.linked";
    pub const WORK_ITEM_UNLINKED: &str = "work_item.unlinked";

    /// Someone opened what a session serves on one of its ports.
    pub const PREVIEW_OPENED: &str = "preview.opened";

    /// The shared memory: an entry took effect at once, or waits for
    /// someone to look.
    pub const MEMORY_ADDED: &str = "memory.added";
    pub const MEMORY_PROPOSED: &str = "memory.proposed";
    pub const MEMORY_APPROVED: &str = "memory.approved";
    pub const MEMORY_REJECTED: &str = "memory.rejected";
    pub const MEMORY_REVOKED: &str = "memory.revoked";
    pub const MEMORY_RESTORED: &str = "memory.restored";
    /// A file an entry names changed, and someone said it still holds.
    pub const MEMORY_CONFIRMED: &str = "memory.confirmed";
    pub const MEMORY_MARKED_STALE: &str = "memory.marked_stale";
    pub const MEMORY_MERGED: &str = "memory.merged";

    pub const MANUAL_DRAFTED: &str = "manual.drafted";
    pub const MANUAL_PUBLISHED: &str = "manual.published";
    pub const MANUAL_REJECTED: &str = "manual.rejected";

    /// A session's work handed to someone else.
    pub const HANDOVER_CREATED: &str = "handover.created";
    pub const HANDOVER_READY: &str = "handover.ready";
    pub const HANDOVER_FAILED: &str = "handover.failed";
    pub const HANDOVER_TAKEN: &str = "handover.taken";
    pub const HANDOVER_WITHDRAWN: &str = "handover.withdrawn";

    /// What was said and printed longer ago than is kept was removed.
    pub const RETENTION_SWEPT: &str = "retention.swept";

    /// Something was found on a machine that is on no map yet.
    pub const DISCOVERY_FOUND: &str = "discovery.found";
    pub const DISCOVERY_CONFIRMED: &str = "discovery.confirmed";
    pub const DISCOVERY_IGNORED: &str = "discovery.ignored";
    pub const DISCOVERY_RESTORED: &str = "discovery.restored";
    /// What a node stands for is no longer there, or no longer runs.
    pub const NODE_DRIFTED: &str = "node.drifted";
    pub const NODE_RECOVERED: &str = "node.recovered";
    /// Something that should not change by itself did: a container's
    /// image, a watched file, what a name resolves to.
    pub const CHANGE_DETECTED: &str = "change.detected";
    pub const WATCH_CHANGED: &str = "watch.changed";

    pub const ALERT_SOURCE_CREATED: &str = "alert.source_created";
    pub const ALERT_SOURCE_DELETED: &str = "alert.source_deleted";
    pub const ALERT_FIRED: &str = "alert.fired";
    pub const ALERT_RESOLVED: &str = "alert.resolved";
    pub const INCIDENT_OPENED: &str = "incident.opened";
    pub const INCIDENT_UPDATED: &str = "incident.updated";
    pub const INCIDENT_CLOSED: &str = "incident.closed";

    pub const PACK_INSTALLED: &str = "pack.installed";
    pub const PACK_REMOVED: &str = "pack.removed";
    pub const TEMPLATE_APPLIED: &str = "template.applied";
    pub const TREE_IMPORTED: &str = "tree.imported";

    /// A service identity was made; a task that runs by itself was
    /// defined, changed or removed; a run of one began, and ended.
    pub const SERVICE_CREATED: &str = "service.created";
    pub const AUTOMATION_SAVED: &str = "automation.saved";
    pub const AUTOMATION_DELETED: &str = "automation.deleted";
    pub const AUTOMATION_STARTED: &str = "automation.started";
    pub const AUTOMATION_FINISHED: &str = "automation.finished";

    /// The same thing done to several nodes: started, the first went
    /// well and it waits to be gone on with, gone on with, over.
    pub const BATCH_STARTED: &str = "batch.started";
    pub const BATCH_WAITING: &str = "batch.waiting";
    pub const BATCH_CONFIRMED: &str = "batch.confirmed";
    pub const BATCH_FINISHED: &str = "batch.finished";

    /// An extension module was installed or removed, switched on or off
    /// for a machine.
    pub const EXTENSION_INSTALLED: &str = "extension.installed";
    pub const EXTENSION_REMOVED: &str = "extension.removed";
    pub const EXTENSION_ENABLED: &str = "extension.enabled";
    pub const EXTENSION_DISABLED: &str = "extension.disabled";

    /// A person's own browser was asked to run, was stopped, was removed
    /// with what it held.
    pub const BROWSER_STARTED: &str = "browser.started";
    pub const BROWSER_STOPPED: &str = "browser.stopped";
    pub const BROWSER_REMOVED: &str = "browser.removed";
    /// Its owner let their own sessions act in it, or kept them out again.
    pub const BROWSER_AI_LET_IN: &str = "browser.ai_let_in";
    pub const BROWSER_AI_KEPT_OUT: &str = "browser.ai_kept_out";
    /// A session's AI asked its owner before doing something in it; the
    /// owner answered; the AI did something in it.
    pub const BROWSER_AI_ASKED: &str = "browser.ai_asked";
    pub const BROWSER_AI_ANSWERED: &str = "browser.ai_answered";
    pub const BROWSER_AI_ACTED: &str = "browser.ai_acted";
    /// An administrator read where someone's browser went.
    pub const BROWSER_VISITS_READ: &str = "browser.visits_read";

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
        SERVER_UPDATE_CHECK_REQUESTED,
        SERVER_UPDATE_REQUESTED,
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
        OPERATION_REQUESTED,
        OPERATION_APPROVED,
        OPERATION_DENIED,
        OPERATION_EXPIRED,
        OPERATION_CANCELLED,
        OPERATION_REFUSED,
        OPERATION_STARTED,
        OPERATION_FINISHED,
        OPERATION_FAILED,
        APPROVAL_STANDING_CREATED,
        APPROVAL_STANDING_ENDED,
        COMMAND_RULE_CREATED,
        COMMAND_RULE_DELETED,
        AI_HALT_SET,
        AI_HALT_LIFTED,
        AI_HALT_LOCAL,
        DEPLOY_DEFINITION_SAVED,
        DEPLOY_DEFINITION_DELETED,
        DEPLOY_WINDOW_SET,
        DEPLOY_WINDOW_LIFTED,
        DEPLOY_GROUP_SAVED,
        DEPLOY_GROUP_DELETED,
        DEPLOY_GROUP_STARTED,
        DEPLOY_GROUP_FINISHED,
        DEPLOY_STARTED,
        DEPLOY_SUCCEEDED,
        DEPLOY_FAILED,
        DEPLOY_ROLLED_BACK,
        TURN_RECORDED,
        TURN_REVERT_REQUESTED,
        TURN_REVERTED,
        TURN_REVERT_FAILED,
        TURN_REDACTED,
        DELIVERY_DEFINITION_SAVED,
        DELIVERY_DEFINITION_DELETED,
        DELIVERY_SUBMITTED,
        DELIVERY_CHECKED,
        DELIVERY_APPROVED,
        DELIVERY_REJECTED,
        DELIVERY_COMMENTED,
        SESSION_TOLD,
        DELIVERY_WITHDRAWN,
        DELIVERY_MERGED,
        DELIVERY_FAILED,
        WORK_ITEM_CREATED,
        WORK_ITEM_UPDATED,
        WORK_ITEM_LINKED,
        WORK_ITEM_UNLINKED,
        PREVIEW_OPENED,
        MEMORY_ADDED,
        MEMORY_PROPOSED,
        MEMORY_APPROVED,
        MEMORY_REJECTED,
        MEMORY_REVOKED,
        MEMORY_RESTORED,
        MEMORY_CONFIRMED,
        MEMORY_MARKED_STALE,
        MEMORY_MERGED,
        MANUAL_DRAFTED,
        MANUAL_PUBLISHED,
        MANUAL_REJECTED,
        HANDOVER_CREATED,
        HANDOVER_READY,
        HANDOVER_FAILED,
        HANDOVER_TAKEN,
        HANDOVER_WITHDRAWN,
        RETENTION_SWEPT,
        DISCOVERY_FOUND,
        DISCOVERY_CONFIRMED,
        DISCOVERY_IGNORED,
        DISCOVERY_RESTORED,
        NODE_DRIFTED,
        NODE_RECOVERED,
        CHANGE_DETECTED,
        WATCH_CHANGED,
        ALERT_SOURCE_CREATED,
        ALERT_SOURCE_DELETED,
        ALERT_FIRED,
        ALERT_RESOLVED,
        INCIDENT_OPENED,
        INCIDENT_UPDATED,
        INCIDENT_CLOSED,
        PACK_INSTALLED,
        PACK_REMOVED,
        TEMPLATE_APPLIED,
        TREE_IMPORTED,
        SERVICE_CREATED,
        AUTOMATION_SAVED,
        AUTOMATION_DELETED,
        AUTOMATION_STARTED,
        AUTOMATION_FINISHED,
        BATCH_STARTED,
        BATCH_WAITING,
        BATCH_CONFIRMED,
        BATCH_FINISHED,
        EXTENSION_INSTALLED,
        EXTENSION_REMOVED,
        EXTENSION_ENABLED,
        EXTENSION_DISABLED,
        BROWSER_STARTED,
        BROWSER_STOPPED,
        BROWSER_REMOVED,
        BROWSER_AI_LET_IN,
        BROWSER_AI_KEPT_OUT,
        BROWSER_AI_ASKED,
        BROWSER_AI_ANSWERED,
        BROWSER_AI_ACTED,
        BROWSER_VISITS_READ,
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
