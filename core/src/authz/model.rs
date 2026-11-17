//! The data an authorization decision is computed from.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use time::OffsetDateTime;
use uuid::Uuid;

use super::command::{CommandRule, RuleId};

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub Uuid);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

id_type!(
    /// A node of the tree.
    NodeId
);
id_type!(
    /// A person's account.
    AccountId
);
id_type!(
    /// A project role: a group of accounts.
    RoleId
);
id_type!(
    /// One grant.
    GrantId
);

/// The capability every other capability depends on: seeing the node.
pub const VIEW: &str = "view";
/// Changing the grants, roles and AI policy at and below a node.
pub const GRANT_MANAGE: &str = "grant.manage";
/// Creating, editing, moving and deleting nodes and edges.
pub const NODE_MANAGE: &str = "node.manage";

/// The outcome of a grant, and of a decision. Ordered from least to most
/// strict, so the stricter of two is their maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    Allow,
    /// Allowed once a person approves this one operation.
    Approval,
    Deny,
}

impl Effect {
    /// The stricter of two effects.
    #[must_use]
    pub fn strictest(self, other: Effect) -> Effect {
        self.max(other)
    }
}

/// Whether using a capability can change anything. An AI policy of "read
/// only" lets the read class through and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapabilityClass {
    Read,
    Change,
}

/// The name of a capability, as registered (`view`, `exec`, `ext.serial.flash`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityKey(String);

impl CapabilityKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for CapabilityKey {
    fn from(key: &str) -> Self {
        Self::new(key)
    }
}

impl Borrow<str> for CapabilityKey {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A registered capability. Capabilities are data (the `capability` registry
/// table), so that an extension can add its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityDef {
    pub key: CapabilityKey,
    pub class: CapabilityClass,
    /// False for what only a person may ever do (changing grants, approving).
    pub ai_usable: bool,
}

/// What an AI may do on a node, on top of what its owner may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AiPolicy {
    /// The AI may not touch the node.
    Off,
    /// The AI may use capabilities of the read class.
    Read,
    /// The AI may read; anything that changes waits for a person's approval.
    Approval,
    /// The AI may do what its owner may do.
    Full,
}

impl AiPolicy {
    /// What the policy says about a capability of this class.
    #[must_use]
    pub fn effect_for(self, class: CapabilityClass) -> Effect {
        match (self, class) {
            (AiPolicy::Off, _) | (AiPolicy::Read, CapabilityClass::Change) => Effect::Deny,
            (AiPolicy::Approval, CapabilityClass::Change) => Effect::Approval,
            (AiPolicy::Full, _) | (AiPolicy::Read | AiPolicy::Approval, CapabilityClass::Read) => {
                Effect::Allow
            }
        }
    }
}

/// Who a grant is given to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    Account(AccountId),
    Role(RoleId),
    /// The AI sessions owned by this account. Such a grant can only narrow
    /// what the AI may do; it never gives the AI more than its owner has.
    AiOf(AccountId),
}

/// "This subject, on this node and below, gets this outcome for this
/// capability." Grants are never edited: a change is a revocation and a new
/// grant. Revoked grants are not part of a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: GrantId,
    pub subject: Subject,
    pub node: NodeId,
    pub capability: CapabilityKey,
    pub effect: Effect,
    /// The grant counts while `now < expires_at`.
    pub expires_at: Option<OffsetDateTime>,
}

impl Grant {
    #[must_use]
    pub fn is_active(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_none_or(|expires_at| now < expires_at)
    }
}

/// A node, as far as authorization is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeEntry {
    pub id: NodeId,
    /// `None` for the root, and only for the root.
    pub parent: Option<NodeId>,
    /// `None` means "as the parent".
    pub ai_policy: Option<AiPolicy>,
}

/// Everything a decision depends on, as plain rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotData {
    pub nodes: Vec<NodeEntry>,
    pub capabilities: Vec<CapabilityDef>,
    /// The accounts that may act: active people. A disabled account is left
    /// out, and every decision about it is then an error.
    pub accounts: Vec<AccountId>,
    /// Membership of project roles.
    pub role_members: Vec<(RoleId, AccountId)>,
    /// Grants that have not been revoked. Expiry is checked at decision time.
    pub grants: Vec<Grant>,
    /// Nodes under an emergency stop: no AI acts on them or below them.
    pub halts: Vec<NodeId>,
    /// Rules about commands (`super::command`).
    pub rules: Vec<CommandRule>,
}

/// Why a set of rows is not a usable snapshot.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    #[error("the tree has no root")]
    NoRoot,
    #[error("the tree has more than one root: {0} and {1}")]
    MultipleRoots(NodeId, NodeId),
    #[error("node {0} appears twice")]
    DuplicateNode(NodeId),
    #[error("node {0} has a parent that does not exist")]
    UnknownParent(NodeId),
    #[error("node {0} is its own ancestor")]
    Cycle(NodeId),
    #[error("capability {0} is registered twice")]
    DuplicateCapability(CapabilityKey),
    #[error("the capability {0} must be registered")]
    MissingCoreCapability(&'static str),
    #[error("grant {0} appears twice")]
    DuplicateGrant(GrantId),
    #[error("grant {0} is on a node that does not exist")]
    GrantOnUnknownNode(GrantId),
    #[error("grant {0} is for a capability that is not registered")]
    GrantForUnknownCapability(GrantId),
    #[error("an emergency stop is on node {0}, which does not exist")]
    HaltOnUnknownNode(NodeId),
    #[error("rule {0} is on a node that does not exist")]
    RuleOnUnknownNode(RuleId),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Node {
    pub(super) parent: Option<NodeId>,
    pub(super) ai_policy: Option<AiPolicy>,
}

/// A consistent, validated view of the tree, the grants and the roles at one
/// moment. Decisions are made against a snapshot, never against the database.
#[derive(Clone, Debug)]
pub struct Snapshot {
    data: SnapshotData,
    pub(super) root: NodeId,
    pub(super) nodes: BTreeMap<NodeId, Node>,
    pub(super) capabilities: BTreeMap<CapabilityKey, CapabilityDef>,
    pub(super) accounts: BTreeSet<AccountId>,
    pub(super) roles: BTreeMap<AccountId, BTreeSet<RoleId>>,
    pub(super) grants: BTreeMap<NodeId, BTreeMap<CapabilityKey, Vec<Grant>>>,
    pub(super) halts: BTreeSet<NodeId>,
    pub(super) rules: BTreeMap<NodeId, Vec<CommandRule>>,
}

impl Snapshot {
    /// Validates the rows and indexes them.
    pub fn build(data: SnapshotData) -> Result<Self, SnapshotError> {
        let mut nodes = BTreeMap::new();
        let mut root = None;
        for entry in &data.nodes {
            let node = Node {
                parent: entry.parent,
                ai_policy: entry.ai_policy,
            };
            if nodes.insert(entry.id, node).is_some() {
                return Err(SnapshotError::DuplicateNode(entry.id));
            }
            if entry.parent.is_none() {
                match root {
                    None => root = Some(entry.id),
                    Some(first) => return Err(SnapshotError::MultipleRoots(first, entry.id)),
                }
            }
        }
        let root = root.ok_or(SnapshotError::NoRoot)?;
        for &id in nodes.keys() {
            // A walk to the root visits each node at most once.
            let mut current = id;
            let mut steps = 0;
            while let Some(parent) = nodes[&current].parent {
                if !nodes.contains_key(&parent) {
                    return Err(SnapshotError::UnknownParent(current));
                }
                steps += 1;
                if steps > nodes.len() {
                    return Err(SnapshotError::Cycle(id));
                }
                current = parent;
            }
        }

        let mut capabilities = BTreeMap::new();
        for def in &data.capabilities {
            if capabilities.insert(def.key.clone(), def.clone()).is_some() {
                return Err(SnapshotError::DuplicateCapability(def.key.clone()));
            }
        }
        for core in [VIEW, GRANT_MANAGE, NODE_MANAGE] {
            if !capabilities.contains_key(core) {
                return Err(SnapshotError::MissingCoreCapability(core));
            }
        }

        let mut grants: BTreeMap<NodeId, BTreeMap<CapabilityKey, Vec<Grant>>> = BTreeMap::new();
        let mut grant_ids = BTreeSet::new();
        for grant in &data.grants {
            if !grant_ids.insert(grant.id) {
                return Err(SnapshotError::DuplicateGrant(grant.id));
            }
            if !nodes.contains_key(&grant.node) {
                return Err(SnapshotError::GrantOnUnknownNode(grant.id));
            }
            if !capabilities.contains_key(&grant.capability) {
                return Err(SnapshotError::GrantForUnknownCapability(grant.id));
            }
            grants
                .entry(grant.node)
                .or_default()
                .entry(grant.capability.clone())
                .or_default()
                .push(grant.clone());
        }

        let mut roles: BTreeMap<AccountId, BTreeSet<RoleId>> = BTreeMap::new();
        for &(role, account) in &data.role_members {
            roles.entry(account).or_default().insert(role);
        }

        let halts: BTreeSet<NodeId> = data.halts.iter().copied().collect();
        if let Some(&unknown) = halts.iter().find(|id| !nodes.contains_key(id)) {
            return Err(SnapshotError::HaltOnUnknownNode(unknown));
        }

        let mut rules: BTreeMap<NodeId, Vec<CommandRule>> = BTreeMap::new();
        for rule in &data.rules {
            if !nodes.contains_key(&rule.node) {
                return Err(SnapshotError::RuleOnUnknownNode(rule.id));
            }
            rules.entry(rule.node).or_default().push(rule.clone());
        }

        let accounts = data.accounts.iter().copied().collect();
        Ok(Self {
            data,
            root,
            nodes,
            capabilities,
            accounts,
            roles,
            grants,
            halts,
            rules,
        })
    }

    /// The rows this snapshot was built from.
    #[must_use]
    pub fn data(&self) -> &SnapshotData {
        &self.data
    }

    #[must_use]
    pub fn root(&self) -> NodeId {
        self.root
    }

    /// The registered capabilities, by key.
    pub fn capabilities(&self) -> impl Iterator<Item = &CapabilityDef> {
        self.capabilities.values()
    }

    /// The parent of a node; `None` for the root and for a node that does not exist.
    #[must_use]
    pub fn parent(&self, node: NodeId) -> Option<NodeId> {
        self.nodes.get(&node).and_then(|entry| entry.parent)
    }

    #[must_use]
    pub fn contains_node(&self, node: NodeId) -> bool {
        self.nodes.contains_key(&node)
    }

    /// Whether `node` is `ancestor` or somewhere below it.
    #[must_use]
    pub fn is_at_or_below(&self, node: NodeId, ancestor: NodeId) -> bool {
        self.path_to_root(node).any(|id| id == ancestor)
    }

    /// Every node, in no particular order.
    pub fn node_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.nodes.keys().copied()
    }

    /// The snapshot as it would be after a change to its rows.
    pub(super) fn with(
        &self,
        change: impl FnOnce(&mut SnapshotData),
    ) -> Result<Self, SnapshotError> {
        let mut data = self.data.clone();
        change(&mut data);
        Self::build(data)
    }

    /// The node, then its parent, and so on up to the root. Empty for a node
    /// that does not exist.
    pub(super) fn path_to_root(&self, node: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        let mut next = self.nodes.contains_key(&node).then_some(node);
        std::iter::from_fn(move || {
            let current = next?;
            next = self.nodes[&current].parent;
            Some(current)
        })
    }
}
