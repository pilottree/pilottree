//! Who may change the things decisions are computed from: grants, role
//! membership, AI policies, and where a node hangs in the tree.
//!
//! - Only a person changes any of them; an AI never does.
//! - A **root manager** — someone allowed `grant.manage` on the root, the
//!   project owner — may make any grant change. Someone has to be able to
//!   hand out a capability nobody holds yet (one an extension just added),
//!   and to undo a denial a delegate placed on them further down.
//! - Anyone else needs `grant.manage` on the grant's node and, for a change
//!   that can widen access, must be allowed the capability there themselves:
//!   nobody hands out what they do not have. Creating a denial and revoking
//!   an allowance can only narrow, so `grant.manage` is enough for those.
//! - No change may leave the project, now or at any later moment, without a
//!   root manager.

use time::OffsetDateTime;

use super::evaluate::{Actor, AuthzError, Request};
use super::model::{
    AccountId, CapabilityKey, Effect, GRANT_MANAGE, Grant, GrantId, NODE_MANAGE, NodeId, RoleId,
    Snapshot, SnapshotError, VIEW,
};

/// A change to the grants. Grants are not edited: to change one, revoke it
/// and create another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantChange {
    Create(Grant),
    Revoke(GrantId),
}

/// A change to the membership of a project role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleChange {
    Add { role: RoleId, account: AccountId },
    Remove { role: RoleId, account: AccountId },
}

/// Why a change is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("only a person may change this")]
    NotHuman,
    #[error("grant.manage is not allowed on node {0}")]
    NoGrantManage(NodeId),
    #[error("node.manage is not allowed on node {0}")]
    NoNodeManage(NodeId),
    #[error("{0} cannot be handed out by someone who is not allowed it on this node")]
    CapabilityNotHeld(CapabilityKey),
    #[error("only someone allowed grant.manage on the root may change roles")]
    NotRootManager,
    #[error("grant {0} does not exist")]
    UnknownGrant(GrantId),
    #[error("view is allowed or denied; it cannot wait for an approval")]
    ViewCannotRequireApproval,
    #[error("from {at} nobody would be allowed grant.manage on the root")]
    NoRootManagerLeft { at: OffsetDateTime },
    #[error("the root cannot be moved")]
    RootCannotMove,
    #[error("a node cannot be moved under itself")]
    WouldCreateCycle,
    #[error("{capability} is not allowed on node {node}")]
    NotAllowed {
        capability: &'static str,
        node: NodeId,
    },
    #[error("only the person whose session it is may do this")]
    NotSessionOwner,
    #[error("its owner has closed this session to watching")]
    NotWatchable,
    #[error("nobody approves their own request")]
    OwnRequest,
    #[error("this was handed to someone else")]
    NotForThem,
    #[error("a browser is opened by nobody but the person whose it is")]
    NotBrowserOwner,
    #[error("its owner has not let their sessions act in this browser")]
    AiNotLetIn,
    #[error("what was asked for is no longer allowed")]
    RequestNoLongerAllowed,
    #[error(transparent)]
    Authz(#[from] AuthzError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
}

impl Snapshot {
    /// Whether the account is allowed `grant.manage` on the root.
    pub fn is_root_manager(
        &self,
        account: AccountId,
        now: OffsetDateTime,
    ) -> Result<bool, AuthzError> {
        self.is_allowed(account, self.root, GRANT_MANAGE, now)
    }

    /// The first moment, from `now` on, at which no active account would be
    /// allowed `grant.manage` on the root; `None` when there is always one.
    ///
    /// The answer for the root depends only on grants on the root, and it
    /// changes only when one of them expires, so `now` and each later expiry
    /// are the moments to look at.
    #[must_use]
    pub fn root_manager_gap(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        let mut moments = vec![now];
        if let Some(on_root) = self.grants.get(&self.root) {
            for capability in [GRANT_MANAGE, VIEW] {
                let expiries = on_root.get(capability).into_iter().flatten();
                moments.extend(
                    expiries
                        .filter_map(|grant| grant.expires_at)
                        .filter(|&at| at > now),
                );
            }
        }
        moments.sort_unstable();
        moments.into_iter().find(|&at| {
            !self
                .accounts
                .iter()
                .any(|&account| self.is_root_manager(account, at) == Ok(true))
        })
    }

    /// Whether `actor` may make this change to the grants.
    pub fn check_grant_change(
        &self,
        actor: Actor,
        change: &GrantChange,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        // The grant concerned, and whether the change can widen access.
        let (grant, can_widen) = match change {
            GrantChange::Create(grant) => {
                if grant.capability.as_str() == VIEW && grant.effect == Effect::Approval {
                    return Err(Refusal::ViewCannotRequireApproval);
                }
                (grant, grant.effect != Effect::Deny)
            }
            GrantChange::Revoke(id) => {
                let grant = self
                    .data()
                    .grants
                    .iter()
                    .find(|grant| grant.id == *id)
                    .ok_or(Refusal::UnknownGrant(*id))?;
                (grant, grant.effect != Effect::Allow)
            }
        };

        if !self.is_root_manager(account, now)? {
            if !self.is_allowed(account, grant.node, GRANT_MANAGE, now)? {
                return Err(Refusal::NoGrantManage(grant.node));
            }
            if can_widen && !self.is_allowed(account, grant.node, grant.capability.as_str(), now)? {
                return Err(Refusal::CapabilityNotHeld(grant.capability.clone()));
            }
        }

        let after = self.with(|data| match change {
            GrantChange::Create(grant) => data.grants.push(grant.clone()),
            GrantChange::Revoke(id) => data.grants.retain(|grant| grant.id != *id),
        })?;
        after.require_root_manager(now)
    }

    /// Whether `actor` may change who belongs to a project role. Joining a
    /// role is receiving every grant it holds, so this is the project
    /// owner's to decide.
    pub fn check_role_change(
        &self,
        actor: Actor,
        change: RoleChange,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        if !self.is_root_manager(account, now)? {
            return Err(Refusal::NotRootManager);
        }
        let after = self.with(|data| match change {
            RoleChange::Add { role, account } => data.role_members.push((role, account)),
            RoleChange::Remove { role, account } => {
                data.role_members
                    .retain(|&member| member != (role, account));
            }
        })?;
        after.require_root_manager(now)
    }

    /// Whether the project would still have an owner once this account can
    /// no longer act (disabled or deleted).
    pub fn check_account_removal(
        &self,
        account: AccountId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let after = self.with(|data| data.accounts.retain(|&id| id != account))?;
        after.require_root_manager(now)
    }

    /// Whether `actor` may set the AI policy of a node.
    pub fn check_ai_policy_change(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        if self.is_root_manager(account, now)?
            || self.is_allowed(account, node, GRANT_MANAGE, now)?
        {
            Ok(())
        } else {
            Err(Refusal::NoGrantManage(node))
        }
    }

    /// Whether `actor` may move a node under another parent. A move changes
    /// what the node inherits, so it needs the say over grants as well as
    /// over the tree, where the node is and where it goes.
    pub fn check_node_move(
        &self,
        actor: Actor,
        node: NodeId,
        new_parent: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        for id in [node, new_parent] {
            if !self.nodes.contains_key(&id) {
                return Err(AuthzError::UnknownNode(id).into());
            }
        }
        if node == self.root {
            return Err(Refusal::RootCannotMove);
        }
        if self.path_to_root(new_parent).any(|id| id == node) {
            return Err(Refusal::WouldCreateCycle);
        }
        for id in [node, new_parent] {
            if !self.is_allowed(account, id, NODE_MANAGE, now)? {
                return Err(Refusal::NoNodeManage(id));
            }
            if !self.is_allowed(account, id, GRANT_MANAGE, now)? {
                return Err(Refusal::NoGrantManage(id));
            }
        }
        Ok(())
    }

    fn is_allowed(
        &self,
        account: AccountId,
        node: NodeId,
        capability: &str,
        now: OffsetDateTime,
    ) -> Result<bool, AuthzError> {
        let request = Request {
            actor: Actor::Human(account),
            node,
            capability,
            now,
        };
        Ok(self.evaluate(&request)?.is_allowed())
    }

    fn require_root_manager(&self, now: OffsetDateTime) -> Result<(), Refusal> {
        match self.root_manager_gap(now) {
            None => Ok(()),
            Some(at) => Err(Refusal::NoRootManagerLeft { at }),
        }
    }
}

pub(super) fn human(actor: Actor) -> Result<AccountId, Refusal> {
    match actor {
        Actor::Human(account) => Ok(account),
        Actor::Ai { .. } => Err(Refusal::NotHuman),
    }
}
