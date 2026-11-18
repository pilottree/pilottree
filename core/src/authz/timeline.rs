//! Who may see what a session did, who may undo it, and who may send a
//! session's work to the main branch.
//!
//! **A turn** — one round of a conversation — has two sides.
//!
//! - *That it happened*: who, when, what it was for, which files, whether
//!   anything was verified. Whoever may see the node the session is about
//!   sees this.
//! - *What was said*: the instruction as it was written, what the AI
//!   answered, the commands it ran with what they printed, the change
//!   itself. A conversation holds what people paste into one, so this is
//!   for the session's owner and for whoever is allowed `transcript.read`
//!   on the node. Everyone always reads their own.
//!
//! **Undoing a turn** makes a commit on the session's branch as the
//! session's Linux user: it is the owner's to do, and only while the
//! session is still theirs to use.
//!
//! **Removing something from a record** — a password pasted by mistake —
//! takes `transcript.manage` on the node. Owning the session is not enough:
//! what is removed is gone for everyone.
//!
//! **A delivery** asks for a session's branch to be merged into the branch
//! it was made from.
//!
//! - Its session's owner submits it, while the session is still theirs to
//!   use, and may take it back. So may whoever manages the node.
//! - Approving takes `deliver.approve` on the node — and is not for
//!   whoever submitted it, unless the node says a person may approve their
//!   own. The merge is made as the owner's Linux user, so it cannot be
//!   approved once the owner may no longer use the session.
//! - What its checks printed and the change it would make are what the
//!   session did: for whoever sent it, for whoever may read the node's
//!   conversations — and for whoever is to decide, who cannot decide
//!   without them.
//! - An AI does none of this.

use time::OffsetDateTime;

use super::evaluate::{Actor, AuthzError, Request};
use super::manage::{Refusal, human};
use super::model::{AccountId, GRANT_MANAGE, NodeId, Snapshot, VIEW};
use super::session::{SessionAction, SessionFacts};

pub const TRANSCRIPT_READ: &str = "transcript.read";
pub const TRANSCRIPT_MANAGE: &str = "transcript.manage";
pub const DELIVER_APPROVE: &str = "deliver.approve";

/// What is being done with the record of a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnAction {
    /// Know that it happened, and what it touched.
    See,
    /// Read what was said and done in it.
    Read,
    /// Undo it on the session's branch.
    Revert,
    /// Remove something from its record, for everyone.
    Redact,
}

/// What is being done with a delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryAction {
    Submit,
    /// Take it back before it is merged.
    Withdraw,
    Approve,
    /// Send it back unmerged.
    Reject,
    /// Read what its checks printed and the change it would make.
    Read,
}

/// What a decision about a delivery depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryFacts {
    pub session: SessionFacts,
    /// Who submitted it.
    pub submitter: AccountId,
    /// Whether the node lets a person approve their own delivery.
    pub own_approval: bool,
}

impl Snapshot {
    fn person_allowed(
        &self,
        actor: Actor,
        node: NodeId,
        capability: &'static str,
        now: OffsetDateTime,
    ) -> Result<bool, AuthzError> {
        let request = Request {
            actor,
            node,
            capability,
            now,
        };
        Ok(self.evaluate(&request)?.is_allowed())
    }

    /// Whether `actor` may do `action` with the record of a turn of
    /// `session`.
    pub fn check_turn(
        &self,
        actor: Actor,
        session: &SessionFacts,
        action: TurnAction,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        let owner = account == session.owner;
        let needs = |capability: &'static str| -> Result<(), Refusal> {
            if self.person_allowed(actor, session.node, capability, now)? {
                Ok(())
            } else {
                Err(Refusal::NotAllowed {
                    capability,
                    node: session.node,
                })
            }
        };
        match action {
            TurnAction::See if owner => Ok(()),
            TurnAction::See => needs(VIEW),
            TurnAction::Read if owner => Ok(()),
            TurnAction::Read => needs(TRANSCRIPT_READ),
            TurnAction::Revert => self.check_session(actor, session, SessionAction::Attach, now),
            TurnAction::Redact => needs(TRANSCRIPT_MANAGE),
        }
    }

    /// Whether `actor` may do `action` with a delivery.
    pub fn check_delivery(
        &self,
        actor: Actor,
        delivery: &DeliveryFacts,
        action: DeliveryAction,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        let session = &delivery.session;
        let may_decide = || -> Result<(), Refusal> {
            if self.person_allowed(actor, session.node, DELIVER_APPROVE, now)? {
                Ok(())
            } else {
                Err(Refusal::NotAllowed {
                    capability: DELIVER_APPROVE,
                    node: session.node,
                })
            }
        };
        match action {
            DeliveryAction::Submit => {
                self.check_session(actor, session, SessionAction::Attach, now)
            }
            DeliveryAction::Withdraw => {
                if account == delivery.submitter
                    || self.person_allowed(actor, session.node, GRANT_MANAGE, now)?
                {
                    Ok(())
                } else {
                    Err(Refusal::NoGrantManage(session.node))
                }
            }
            DeliveryAction::Reject => may_decide(),
            DeliveryAction::Read => {
                if account == delivery.submitter
                    || account == session.owner
                    || self.person_allowed(actor, session.node, TRANSCRIPT_READ, now)?
                    || self.person_allowed(actor, session.node, DELIVER_APPROVE, now)?
                {
                    Ok(())
                } else {
                    Err(Refusal::NotAllowed {
                        capability: TRANSCRIPT_READ,
                        node: session.node,
                    })
                }
            }
            DeliveryAction::Approve => {
                may_decide()?;
                // The merge is made as the owner, on the owner's machine.
                let owner = Actor::Human(session.owner);
                if self
                    .check_session(owner, session, SessionAction::Attach, now)
                    .is_err()
                {
                    return Err(Refusal::RequestNoLongerAllowed);
                }
                let own = account == delivery.submitter || account == session.owner;
                if own && !delivery.own_approval {
                    return Err(Refusal::OwnRequest);
                }
                Ok(())
            }
        }
    }

    /// Whether `actor` may say how deliveries on a node are checked and
    /// who may approve them: the same people who set its AI policy.
    pub fn check_delivery_setup_change(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        self.check_ai_policy_change(actor, node, now)
    }
}
