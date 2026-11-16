//! The rules of `docs/decisions/0002-authorization-rules.md`, written a
//! second time as plainly as possible and sharing no code with the
//! implementation: flat lists, recursion, one `if` per rule. The property
//! tests compare the two on random worlds.

use pilottree_core::authz::{Actor, AiPolicy, CapabilityClass, Effect, NodeId, Subject};
use time::OffsetDateTime;

use super::{CAPABILITIES, VIEW, World};

pub fn decide(
    world: &World,
    actor: Actor,
    node: NodeId,
    capability: &str,
    now: OffsetDateTime,
) -> Effect {
    let about_capability = before_view(world, actor, node, capability, now);
    if capability == VIEW {
        return if about_capability == Effect::Allow {
            Effect::Allow
        } else {
            Effect::Deny
        };
    }
    if before_view(world, actor, node, VIEW, now) != Effect::Allow {
        return Effect::Deny;
    }
    about_capability
}

fn before_view(
    world: &World,
    actor: Actor,
    node: NodeId,
    capability: &str,
    now: OffsetDateTime,
) -> Effect {
    match actor {
        Actor::Human(account) => {
            let is_mine = |subject: Subject| match subject {
                Subject::Account(id) => id == account,
                Subject::Role(role) => world.role_members.contains(&(role, account)),
                Subject::AiOf(_) => false,
            };
            nearest(world, &is_mine, node, capability, now).unwrap_or(Effect::Deny)
        }
        Actor::Ai { owner } => {
            let (_, class, ai_usable) = *CAPABILITIES
                .iter()
                .find(|(key, _, _)| *key == capability)
                .unwrap();
            if !ai_usable {
                return Effect::Deny;
            }
            if path(world, node).iter().any(|id| world.halts.contains(id)) {
                return Effect::Deny;
            }
            let owner_effect = before_view(world, Actor::Human(owner), node, capability, now);
            let policy_effect = match (policy(world, node), class) {
                (AiPolicy::Full, _) => Effect::Allow,
                (AiPolicy::Approval, CapabilityClass::Read) => Effect::Allow,
                (AiPolicy::Approval, CapabilityClass::Change) => Effect::Approval,
                (AiPolicy::Read, CapabilityClass::Read) => Effect::Allow,
                (AiPolicy::Read, CapabilityClass::Change) => Effect::Deny,
                (AiPolicy::Off, _) => Effect::Deny,
            };
            let is_my_ai = |subject: Subject| subject == Subject::AiOf(owner);
            let ai_effect =
                nearest(world, &is_my_ai, node, capability, now).unwrap_or(Effect::Allow);
            strictest(&[owner_effect, policy_effect, ai_effect])
        }
    }
}

/// The node, its parent, and so on up to the root.
fn path(world: &World, node: NodeId) -> Vec<NodeId> {
    let entry = world.nodes.iter().find(|entry| entry.id == node).unwrap();
    let mut rest = match entry.parent {
        Some(parent) => path(world, parent),
        None => Vec::new(),
    };
    rest.insert(0, node);
    rest
}

fn nearest(
    world: &World,
    applies: &dyn Fn(Subject) -> bool,
    node: NodeId,
    capability: &str,
    now: OffsetDateTime,
) -> Option<Effect> {
    for id in path(world, node) {
        let mut here = Vec::new();
        for grant in &world.grants {
            let expired = matches!(grant.expires_at, Some(at) if at <= now);
            if grant.node == id
                && grant.capability.as_str() == capability
                && !expired
                && applies(grant.subject)
            {
                here.push(grant.effect);
            }
        }
        if !here.is_empty() {
            return Some(strictest(&here));
        }
    }
    None
}

fn policy(world: &World, node: NodeId) -> AiPolicy {
    for id in path(world, node) {
        let entry = world.nodes.iter().find(|entry| entry.id == id).unwrap();
        if let Some(policy) = entry.ai_policy {
            return policy;
        }
    }
    AiPolicy::Off
}

fn strictest(effects: &[Effect]) -> Effect {
    if effects.contains(&Effect::Deny) {
        Effect::Deny
    } else if effects.contains(&Effect::Approval) {
        Effect::Approval
    } else {
        Effect::Allow
    }
}
