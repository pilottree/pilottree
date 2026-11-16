//! The decision: may this actor use this capability on this node, now?
//!
//! For a person:
//!
//! 1. The subjects are the account and the project roles it belongs to.
//! 2. Walk from the node towards the root. The first node that carries an
//!    active grant of this capability to any of the subjects decides, and
//!    where several grants meet on that node the strictest wins
//!    (deny > approval > allow). A personal grant and a role's grant rank
//!    the same.
//! 3. No grant anywhere on the way: deny.
//! 4. Any capability other than `view` also needs `view` to be allowed on
//!    the node. Apart from that, no capability implies another.
//!
//! For a person's AI, the strictest of three things:
//!
//! - what the owner gets (the walk above);
//! - what the node's AI policy says about a capability of this class (the
//!   nearest node with a policy; none anywhere: off);
//! - the nearest grant made to "this person's AI", if there is one.
//!
//! Before any of that: an emergency stop on the node or above it denies, and
//! so does a capability that is not usable by an AI at all.

use std::collections::BTreeMap;

use time::OffsetDateTime;

use super::model::{
    AccountId, AiPolicy, CapabilityClass, CapabilityKey, Effect, GrantId, NodeId, Snapshot,
    Subject, VIEW,
};

/// Who is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Actor {
    Human(AccountId),
    /// An AI session; it can never do more than its owner.
    Ai {
        owner: AccountId,
    },
}

/// One question to the authorization module.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub actor: Actor,
    pub node: NodeId,
    pub capability: &'a str,
    pub now: OffsetDateTime,
}

/// A question that cannot be answered. Callers treat it as a refusal.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthzError {
    #[error("node {0} does not exist")]
    UnknownNode(NodeId),
    #[error("capability {0} is not registered")]
    UnknownCapability(CapabilityKey),
    #[error("account {0} does not exist or is not active")]
    UnknownAccount(AccountId),
}

/// The answer, with everything that led to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub effect: Effect,
    /// What the grants say about the capability itself.
    pub capability: Verdict,
    /// What they say about `view` on the node, which the capability depends
    /// on. `None` when the question was about `view`.
    pub view: Option<Verdict>,
}

impl Decision {
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.effect == Effect::Allow
    }
}

/// What the grants say about one capability, before the dependency on `view`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Human(Resolution),
    Ai(AiVerdict),
}

impl Verdict {
    #[must_use]
    pub fn effect(&self) -> Effect {
        match self {
            Verdict::Human(resolution) => resolution.effect,
            Verdict::Ai(verdict) => verdict.effect,
        }
    }
}

/// The result of one walk towards the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub effect: Effect,
    pub source: Source,
}

/// Where a resolution came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// No grant on the node or above it.
    NoGrant,
    /// The grants that decided: those with the strictest effect on the
    /// nearest node that had any.
    Grants { node: NodeId, grants: Vec<GrantId> },
}

/// The three things an AI's permission is the strictest of, and the two that
/// override them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiVerdict {
    pub effect: Effect,
    /// The nearest node under an emergency stop, if any.
    pub halted_at: Option<NodeId>,
    /// Whether an AI may hold this capability at all.
    pub ai_usable: bool,
    pub owner: Resolution,
    pub policy: PolicyResolution,
    /// The nearest grant to this owner's AI; `None` adds no restriction.
    pub ai_grant: Option<Resolution>,
}

/// The AI policy that applies to a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyResolution {
    pub policy: AiPolicy,
    /// The node the policy is set on; `None` when no node on the way to the
    /// root has one, which counts as off.
    pub node: Option<NodeId>,
    /// What the policy says about the capability's class.
    pub effect: Effect,
}

impl Snapshot {
    /// Decides one request.
    pub fn evaluate(&self, request: &Request<'_>) -> Result<Decision, AuthzError> {
        let Request {
            actor,
            node,
            capability,
            now,
        } = *request;
        let verdict = self.verdict(actor, node, capability, now)?;
        if capability == VIEW {
            // Seeing a node cannot wait for an approval.
            let effect = match verdict.effect() {
                Effect::Allow => Effect::Allow,
                Effect::Approval | Effect::Deny => Effect::Deny,
            };
            return Ok(Decision {
                effect,
                capability: verdict,
                view: None,
            });
        }
        let view = self.verdict(actor, node, VIEW, now)?;
        let effect = match view.effect() {
            Effect::Allow => verdict.effect(),
            Effect::Approval | Effect::Deny => Effect::Deny,
        };
        Ok(Decision {
            effect,
            capability: verdict,
            view: Some(view),
        })
    }

    /// Decides every registered capability for one actor on one node: what
    /// the simulation page shows.
    pub fn evaluate_all(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<BTreeMap<CapabilityKey, Decision>, AuthzError> {
        self.capabilities
            .keys()
            .map(|key| {
                let request = Request {
                    actor,
                    node,
                    capability: key.as_str(),
                    now,
                };
                Ok((key.clone(), self.evaluate(&request)?))
            })
            .collect()
    }

    fn verdict(
        &self,
        actor: Actor,
        node: NodeId,
        capability: &str,
        now: OffsetDateTime,
    ) -> Result<Verdict, AuthzError> {
        let def = self
            .capabilities
            .get(capability)
            .ok_or_else(|| AuthzError::UnknownCapability(capability.into()))?;
        if !self.nodes.contains_key(&node) {
            return Err(AuthzError::UnknownNode(node));
        }
        match actor {
            Actor::Human(account) => Ok(Verdict::Human(
                self.resolve_human(account, node, capability, now)?,
            )),
            Actor::Ai { owner } => {
                let owner_resolution = self.resolve_human(owner, node, capability, now)?;
                let halted_at = self.path_to_root(node).find(|id| self.halts.contains(id));
                let policy = self.resolve_policy(node, def.class);
                let ai_grant = self.resolve(&[Subject::AiOf(owner)], node, capability, now);
                let effect = if halted_at.is_some() || !def.ai_usable {
                    Effect::Deny
                } else {
                    owner_resolution.effect.strictest(policy.effect).strictest(
                        ai_grant
                            .as_ref()
                            .map_or(Effect::Allow, |grant| grant.effect),
                    )
                };
                Ok(Verdict::Ai(AiVerdict {
                    effect,
                    halted_at,
                    ai_usable: def.ai_usable,
                    owner: owner_resolution,
                    policy,
                    ai_grant,
                }))
            }
        }
    }

    fn resolve_human(
        &self,
        account: AccountId,
        node: NodeId,
        capability: &str,
        now: OffsetDateTime,
    ) -> Result<Resolution, AuthzError> {
        if !self.accounts.contains(&account) {
            return Err(AuthzError::UnknownAccount(account));
        }
        let mut subjects = vec![Subject::Account(account)];
        if let Some(roles) = self.roles.get(&account) {
            subjects.extend(roles.iter().map(|&role| Subject::Role(role)));
        }
        Ok(self
            .resolve(&subjects, node, capability, now)
            .unwrap_or(Resolution {
                effect: Effect::Deny,
                source: Source::NoGrant,
            }))
    }

    /// The walk: the nearest node with an active grant of the capability to
    /// any of the subjects, and the strictest effect among its grants.
    fn resolve(
        &self,
        subjects: &[Subject],
        node: NodeId,
        capability: &str,
        now: OffsetDateTime,
    ) -> Option<Resolution> {
        self.path_to_root(node).find_map(|id| {
            let here: Vec<_> = self
                .grants
                .get(&id)?
                .get(capability)?
                .iter()
                .filter(|grant| grant.is_active(now) && subjects.contains(&grant.subject))
                .collect();
            let effect = here.iter().map(|grant| grant.effect).max()?;
            let grants = here
                .iter()
                .filter(|grant| grant.effect == effect)
                .map(|grant| grant.id)
                .collect();
            Some(Resolution {
                effect,
                source: Source::Grants { node: id, grants },
            })
        })
    }

    fn resolve_policy(&self, node: NodeId, class: CapabilityClass) -> PolicyResolution {
        let found = self
            .path_to_root(node)
            .find_map(|id| self.nodes[&id].ai_policy.map(|policy| (policy, id)));
        let (policy, node) = match found {
            Some((policy, id)) => (policy, Some(id)),
            None => (AiPolicy::Off, None),
        };
        PolicyResolution {
            policy,
            node,
            effect: policy.effect_for(class),
        }
    }
}
