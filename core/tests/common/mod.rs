//! A small world to ask questions about, and an independent answer to
//! compare the real one with.
#![allow(dead_code)]

pub mod reference;

use pilottree_core::authz::{
    AccountId, Actor, AiPolicy, CapabilityClass, CapabilityDef, CommandRule, Decision, Effect,
    Grant, GrantId, NodeEntry, NodeId, Pattern, Request, RoleId, RuleId, Snapshot, SnapshotData,
    Subject,
};
use time::OffsetDateTime;
use uuid::Uuid;

pub use pilottree_core::authz::{GRANT_MANAGE, NODE_MANAGE, SESSION_MANAGE, SESSION_WATCH, VIEW};
pub const READ: &str = "read";
pub const EXEC: &str = "exec";
pub use pilottree_core::authz::APPROVAL_DECIDE;
pub use pilottree_core::authz::{BROWSER_AI_CONTROL, BROWSER_USE};
pub use pilottree_core::authz::{DELIVER_APPROVE, TRANSCRIPT_MANAGE, TRANSCRIPT_READ};
pub use pilottree_core::authz::{MEMORY_APPROVE, MEMORY_READ, MEMORY_WRITE};
/// A capability an extension added and nobody holds yet.
pub const FLASH: &str = "ext.serial.flash";

/// The capabilities every test world registers: key, class, usable by an AI.
pub const CAPABILITIES: [(&str, CapabilityClass, bool); 17] = [
    (BROWSER_USE, CapabilityClass::Change, true),
    (BROWSER_AI_CONTROL, CapabilityClass::Change, true),
    (MEMORY_READ, CapabilityClass::Read, true),
    (MEMORY_WRITE, CapabilityClass::Change, true),
    (MEMORY_APPROVE, CapabilityClass::Change, false),
    (APPROVAL_DECIDE, CapabilityClass::Change, false),
    (DELIVER_APPROVE, CapabilityClass::Change, false),
    (TRANSCRIPT_READ, CapabilityClass::Read, true),
    (TRANSCRIPT_MANAGE, CapabilityClass::Change, false),
    (SESSION_MANAGE, CapabilityClass::Change, true),
    (SESSION_WATCH, CapabilityClass::Read, true),
    (VIEW, CapabilityClass::Read, true),
    (READ, CapabilityClass::Read, true),
    (EXEC, CapabilityClass::Change, true),
    (NODE_MANAGE, CapabilityClass::Change, true),
    (GRANT_MANAGE, CapabilityClass::Change, false),
    (FLASH, CapabilityClass::Change, true),
];

pub fn node(n: u128) -> NodeId {
    NodeId(Uuid::from_u128(0x1000 + n))
}

pub fn account(n: u128) -> AccountId {
    AccountId(Uuid::from_u128(0x2000 + n))
}

pub fn role(n: u128) -> RoleId {
    RoleId(Uuid::from_u128(0x3000 + n))
}

pub fn user(n: u128) -> Subject {
    Subject::Account(account(n))
}

pub fn members_of(n: u128) -> Subject {
    Subject::Role(role(n))
}

pub fn ai_of(n: u128) -> Subject {
    Subject::AiOf(account(n))
}

pub fn human(n: u128) -> Actor {
    Actor::Human(account(n))
}

pub fn ai(n: u128) -> Actor {
    Actor::Ai { owner: account(n) }
}

/// The moment every test asks its questions at.
pub fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

pub fn minutes_from_now(minutes: i64) -> OffsetDateTime {
    now() + time::Duration::minutes(minutes)
}

/// The rows of a world, kept flat so the reference can read them without
/// going through the code under test.
#[derive(Clone, Debug, Default)]
pub struct World {
    pub nodes: Vec<NodeEntry>,
    pub accounts: Vec<AccountId>,
    pub role_members: Vec<(RoleId, AccountId)>,
    pub grants: Vec<Grant>,
    pub halts: Vec<NodeId>,
    pub rules: Vec<CommandRule>,
}

impl World {
    /// A tree from `(node, parent)` pairs; node 0 is the root. Accounts 1 to
    /// 4 exist.
    pub fn tree(children: &[(u128, u128)]) -> Self {
        let mut nodes = vec![NodeEntry {
            id: node(0),
            parent: None,
            ai_policy: None,
        }];
        for &(id, parent) in children {
            nodes.push(NodeEntry {
                id: node(id),
                parent: Some(node(parent)),
                ai_policy: None,
            });
        }
        Self {
            nodes,
            accounts: (1..=4).map(account).collect(),
            ..Self::default()
        }
    }

    pub fn member(&mut self, role_number: u128, account_number: u128) -> &mut Self {
        self.role_members
            .push((role(role_number), account(account_number)));
        self
    }

    pub fn policy(&mut self, node_number: u128, policy: AiPolicy) -> &mut Self {
        let id = node(node_number);
        self.nodes
            .iter_mut()
            .find(|entry| entry.id == id)
            .unwrap()
            .ai_policy = Some(policy);
        self
    }

    pub fn halt(&mut self, node_number: u128) -> &mut Self {
        self.halts.push(node(node_number));
        self
    }

    /// A rule about commands on a node and below.
    pub fn rule(&mut self, node_number: u128, pattern: &str, effect: Effect) -> RuleId {
        let id = RuleId(Uuid::from_u128(0x5000 + self.rules.len() as u128));
        self.rules.push(CommandRule {
            id,
            node: node(node_number),
            pattern: Pattern::parse(pattern).expect("a pattern"),
            effect,
        });
        id
    }

    pub fn grant(
        &mut self,
        subject: Subject,
        node_number: u128,
        capability: &str,
        effect: Effect,
    ) -> GrantId {
        self.grant_until(subject, node_number, capability, effect, None)
    }

    pub fn grant_until(
        &mut self,
        subject: Subject,
        node_number: u128,
        capability: &str,
        effect: Effect,
        expires_at: Option<OffsetDateTime>,
    ) -> GrantId {
        let grant = self.new_grant(subject, node_number, capability, effect, expires_at);
        let id = grant.id;
        self.grants.push(grant);
        id
    }

    /// A grant that is not in the world yet, for proposing as a change.
    pub fn new_grant(
        &self,
        subject: Subject,
        node_number: u128,
        capability: &str,
        effect: Effect,
        expires_at: Option<OffsetDateTime>,
    ) -> Grant {
        let id = GrantId(Uuid::from_u128(0x4000 + self.grants.len() as u128));
        Grant {
            id,
            subject,
            node: node(node_number),
            capability: capability.into(),
            effect,
            expires_at,
        }
    }

    pub fn data(&self) -> SnapshotData {
        SnapshotData {
            nodes: self.nodes.clone(),
            capabilities: CAPABILITIES
                .iter()
                .map(|&(key, class, ai_usable)| CapabilityDef {
                    key: key.into(),
                    class,
                    ai_usable,
                })
                .collect(),
            accounts: self.accounts.clone(),
            role_members: self.role_members.clone(),
            grants: self.grants.clone(),
            halts: self.halts.clone(),
            rules: self.rules.clone(),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot::build(self.data()).expect("the test world is a valid snapshot")
    }

    pub fn decide(&self, actor: Actor, node_number: u128, capability: &str) -> Decision {
        self.decide_at(actor, node_number, capability, now())
    }

    pub fn decide_at(
        &self,
        actor: Actor,
        node_number: u128,
        capability: &str,
        at: OffsetDateTime,
    ) -> Decision {
        let request = Request {
            actor,
            node: node(node_number),
            capability,
            now: at,
        };
        self.snapshot()
            .evaluate(&request)
            .expect("the question can be answered")
    }

    pub fn effect(&self, actor: Actor, node_number: u128, capability: &str) -> Effect {
        self.decide(actor, node_number, capability).effect
    }
}
