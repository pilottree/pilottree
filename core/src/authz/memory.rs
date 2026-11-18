//! Who may read the shared memory of a node, who may write to it, and
//! what becomes of what is written.
//!
//! The shared memory is what sessions tell each other: a decision, a
//! convention, a trap, how something is done. An entry hangs on a node, and
//! a node's manual is of the same kind — written for people.
//!
//! - **Reading** takes `memory.read` on the node, for a person and for an
//!   AI alike. For an AI that is, as ever, the strictest of its owner's
//!   grant, the node's AI policy and any limit on the AI itself; and where
//!   that comes to "ask first" it is not read — a search cannot wait for a
//!   person.
//! - **Writing** takes `memory.write` — and reading: nobody writes to a
//!   memory they may not read. What is written takes effect at
//!   once only where nobody need look first: the project lets entries take
//!   effect unreviewed and the writer is allowed outright, or the writer is
//!   a person who could have approved it themselves. Otherwise it waits as
//!   a proposal — always so for a writer held to "ask first", which for an
//!   AI is what the node's policy says.
//! - **Approving, revoking and restoring** take `memory.approve`, and are
//!   a person's: an AI decides nothing about what other sessions are told.
//! - **Marking an entry as out of date** only narrows: whoever may write
//!   there may do it. Bringing it back is a decision.
//!
//! And who may hand a session's work to someone else, and take it
//! ([`Snapshot::check_handover`]).

use time::OffsetDateTime;

use super::evaluate::{Actor, Request};
use super::manage::{Refusal, human};
use super::model::{AccountId, Effect, NodeId, Snapshot, VIEW};
use super::session::{SessionAction, SessionFacts};

pub const MEMORY_READ: &str = "memory.read";
pub const MEMORY_WRITE: &str = "memory.write";
pub const MEMORY_APPROVE: &str = "memory.approve";

/// What becomes of something written to the shared memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Written {
    /// It takes effect at once.
    Active,
    /// It waits until someone allowed `memory.approve` has looked.
    Proposed,
}

impl Snapshot {
    fn memory_effect(
        &self,
        actor: Actor,
        node: NodeId,
        capability: &'static str,
        now: OffsetDateTime,
    ) -> Result<Effect, Refusal> {
        let request = Request {
            actor,
            node,
            capability,
            now,
        };
        Ok(self.evaluate(&request)?.effect)
    }

    /// Whether `actor` — a person or an AI — may read the memory of a node.
    pub fn check_memory_read(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        match self.memory_effect(actor, node, MEMORY_READ, now)? {
            Effect::Allow => Ok(()),
            Effect::Approval | Effect::Deny => Err(Refusal::NotAllowed {
                capability: MEMORY_READ,
                node,
            }),
        }
    }

    /// Whether `actor` may write to the memory of a node, and what becomes
    /// of what they write. `unreviewed`: the project lets entries take
    /// effect without anyone looking first.
    pub fn memory_write(
        &self,
        actor: Actor,
        node: NodeId,
        unreviewed: bool,
        now: OffsetDateTime,
    ) -> Result<Written, Refusal> {
        self.check_memory_read(actor, node, now)?;
        match self.memory_effect(actor, node, MEMORY_WRITE, now)? {
            Effect::Deny => Err(Refusal::NotAllowed {
                capability: MEMORY_WRITE,
                node,
            }),
            Effect::Approval => Ok(Written::Proposed),
            Effect::Allow => {
                let own_decision = matches!(actor, Actor::Human(_))
                    && self.memory_effect(actor, node, MEMORY_APPROVE, now)? == Effect::Allow;
                if unreviewed || own_decision {
                    Ok(Written::Active)
                } else {
                    Ok(Written::Proposed)
                }
            }
        }
    }

    /// Whether `actor` may mark an entry on a node as out of date: it only
    /// narrows, so whoever may write there may — allowed outright or asked
    /// to ask first alike.
    pub fn check_memory_narrowing(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        self.check_memory_read(actor, node, now)?;
        match self.memory_effect(actor, node, MEMORY_WRITE, now)? {
            Effect::Allow | Effect::Approval => Ok(()),
            Effect::Deny => Err(Refusal::NotAllowed {
                capability: MEMORY_WRITE,
                node,
            }),
        }
    }

    /// Whether `actor` may approve a proposal, revoke an entry or bring one
    /// back, on a node. A person's, always.
    pub fn check_memory_decision(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        human(actor)?;
        match self.memory_effect(actor, node, MEMORY_APPROVE, now)? {
            Effect::Allow => Ok(()),
            Effect::Approval | Effect::Deny => Err(Refusal::NotAllowed {
                capability: MEMORY_APPROVE,
                node,
            }),
        }
    }
}

/// What is being done with a session's work handed to someone else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverAction {
    /// Hand a session's work over.
    Give,
    /// Take the offer back before anyone took it.
    Withdraw,
    /// Read where the work stands.
    Read,
    /// Carry the work on in a session of one's own.
    Take,
}

/// What a decision about a handover depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoverFacts {
    /// The session whose work it is. Its owner is who hands it over.
    pub session: SessionFacts,
    /// Whom it is for; nobody in particular when `None`.
    pub to: Option<AccountId>,
}

impl Snapshot {
    /// Whether `actor` may do `action` with a handover.
    ///
    /// A handover moves no session and no permission: it sends a branch
    /// to where the code comes from and says where the work stands.
    /// Whoever takes it starts a session of their own, and whether they
    /// may is [`Snapshot::check_session`]'s to say, as for any session.
    ///
    /// - **Giving** is the session's owner's, while they may still work
    ///   in it: it makes the machine push, with their access.
    /// - **Withdrawing** is the giver's.
    /// - **Reading** is the giver's, and anyone's who sees the node the
    ///   session is about — a handover says no more than the timeline
    ///   shows them. One that names a person is read by that person and
    ///   the giver only: the note in it was written to them.
    /// - **Taking** is for whoever may read it; never the giver.
    pub fn check_handover(
        &self,
        actor: Actor,
        handover: &HandoverFacts,
        action: HandoverAction,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let Actor::Human(account) = actor else {
            return Err(Refusal::NotHuman);
        };
        let giver = account == handover.session.owner;
        let reads = || -> Result<(), Refusal> {
            if handover.to.is_some_and(|to| to != account) {
                return Err(Refusal::NotForThem);
            }
            let node = handover.session.node;
            match self.memory_effect(actor, node, VIEW, now)? {
                Effect::Allow => Ok(()),
                Effect::Approval | Effect::Deny => Err(Refusal::NotAllowed {
                    capability: VIEW,
                    node,
                }),
            }
        };
        match action {
            HandoverAction::Give => {
                self.check_session(actor, &handover.session, SessionAction::Attach, now)
            }
            HandoverAction::Withdraw if giver => Ok(()),
            HandoverAction::Withdraw => Err(Refusal::NotSessionOwner),
            HandoverAction::Read if giver => Ok(()),
            HandoverAction::Read => reads(),
            HandoverAction::Take if giver => Err(Refusal::OwnRequest),
            HandoverAction::Take => reads(),
        }
    }
}
