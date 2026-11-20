//! Who may approve an operation that waits for a person, who may stop
//! every AI on a node, and what the AI inside a session may do on the
//! session's own machine.
//!
//! **Approving.** An operation whose decision is "approval" waits until a
//! person allowed `approval.decide` on its node says yes.
//!
//! - Nobody approves their own request.
//! - The owner of an AI approves what *their* AI asks only where they
//!   could have done it themselves outright — where the asking is the
//!   node's AI policy, not a limit on the owner. Otherwise the AI's
//!   request needs someone else, exactly as its owner's would.
//! - A request that is no longer allowed at all — a grant was taken away,
//!   an emergency stop was set — cannot be approved.
//! - An AI approves nothing.
//!
//! **The emergency stop.** Stopping only narrows, so any person who can
//! see a node may stop every AI on it and below. Letting them go again is
//! for whoever manages the node (`grant.manage`).
//!
//! **Inside a session.** A session's AI works in the session's working
//! directory and has a shell on the session's machine — as its owner does,
//! who was allowed `session.manage` on both to have the session. What the
//! AI may do there is that same capability, decided for the AI: on the
//! machine's node for running commands, on the session's node for changing
//! files. So the AI policy of a production machine governs the AI in a
//! session on it, and an emergency stop there stops it.

use time::OffsetDateTime;

use super::evaluate::{Actor, AuthzError, Request, Verdict};
use super::manage::{Refusal, human};
use super::model::{Effect, GRANT_MANAGE, NodeId, Snapshot, VIEW};
use super::session::{SESSION_MANAGE, SessionFacts};

/// Approving an operation that waits on a node.
pub const APPROVAL_DECIDE: &str = "approval.decide";

/// What a decision about an approval depends on.
#[derive(Clone, Copy, Debug)]
pub struct OperationFacts<'a> {
    /// Who asked for the operation.
    pub requester: Actor,
    pub node: NodeId,
    pub capability: &'a str,
    /// The command, when the operation is one.
    pub command: Option<&'a [String]>,
}

/// What is being done with an emergency stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaltAction {
    Set,
    Lift,
}

/// What the AI inside a session may do on the session's own machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionAi {
    /// Running commands on the machine.
    pub shell: Effect,
    /// Changing files in the working directory.
    pub files: Effect,
    /// Whether it may do anything at all — look at files included. Not
    /// where the AI policy is off, nor under an emergency stop.
    pub acts: bool,
    /// An emergency stop is on the session's node, its machine, or above.
    pub halted: bool,
}

impl Snapshot {
    /// Whether `actor` may approve the operation.
    pub fn check_approval(
        &self,
        actor: Actor,
        operation: &OperationFacts<'_>,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let approver = human(actor)?;
        let decide = Request {
            actor,
            node: operation.node,
            capability: APPROVAL_DECIDE,
            now,
        };
        if !self.evaluate(&decide)?.is_allowed() {
            return Err(Refusal::NotAllowed {
                capability: APPROVAL_DECIDE,
                node: operation.node,
            });
        }
        let effect_for = |actor| -> Result<Effect, AuthzError> {
            let request = Request {
                actor,
                node: operation.node,
                capability: operation.capability,
                now,
            };
            Ok(self.decide_operation(&request, operation.command)?.effect)
        };
        if effect_for(operation.requester)? == Effect::Deny {
            return Err(Refusal::RequestNoLongerAllowed);
        }
        match operation.requester {
            Actor::Human(requester) if requester == approver => Err(Refusal::OwnRequest),
            Actor::Ai { owner }
                if owner == approver && effect_for(Actor::Human(owner))? != Effect::Allow =>
            {
                Err(Refusal::OwnRequest)
            }
            _ => Ok(()),
        }
    }

    /// Whether `actor` may set or lift an emergency stop on a node.
    pub fn check_halt(
        &self,
        actor: Actor,
        node: NodeId,
        action: HaltAction,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let account = human(actor)?;
        let allowed = |capability| -> Result<bool, AuthzError> {
            let request = Request {
                actor,
                node,
                capability,
                now,
            };
            Ok(self.evaluate(&request)?.is_allowed())
        };
        match action {
            HaltAction::Set => {
                if allowed(VIEW)? {
                    Ok(())
                } else {
                    Err(Refusal::NotAllowed {
                        capability: VIEW,
                        node,
                    })
                }
            }
            HaltAction::Lift => {
                if self.is_root_manager(account, now)? || allowed(GRANT_MANAGE)? {
                    Ok(())
                } else {
                    Err(Refusal::NoGrantManage(node))
                }
            }
        }
    }

    /// Whether `actor` may change the rules about commands on a node: the
    /// same people who set its AI policy.
    pub fn check_command_rule_change(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        self.check_ai_policy_change(actor, node, now)
    }

    /// Whether `actor` may say when deployments happen on a node and below
    /// — a period in which none does, the hours in which they are let
    /// through — and end what was said: the same people who set its AI
    /// policy. What they say holds for everyone, themselves included.
    pub fn check_deploy_window_change(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        self.check_ai_policy_change(actor, node, now)
    }

    /// Whether `actor` may define, change or remove a task that runs by
    /// itself on a node — an AI started there with nobody at its
    /// terminal: the same people who set the node's AI policy. What the
    /// task's AI may then do is what the identity it runs as was granted,
    /// under that same policy; defining a task grants nothing.
    pub fn check_automation_change(
        &self,
        actor: Actor,
        node: NodeId,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        self.check_ai_policy_change(actor, node, now)
    }

    /// What the AI inside a session may do where the session is.
    pub fn session_ai(
        &self,
        session: &SessionFacts,
        now: OffsetDateTime,
    ) -> Result<SessionAi, AuthzError> {
        let actor = Actor::Ai {
            owner: session.owner,
        };
        let ask = |node, capability| {
            let request = Request {
                actor,
                node,
                capability,
                now,
            };
            self.evaluate(&request)
        };
        let mut acts = true;
        let mut halted = false;
        for node in [session.node, session.machine] {
            let seen = ask(node, VIEW)?;
            acts &= seen.is_allowed();
            if let Verdict::Ai(verdict) = &seen.capability {
                halted |= verdict.halted_at.is_some();
            }
        }
        let within = |effect| if acts { effect } else { Effect::Deny };
        Ok(SessionAi {
            shell: within(ask(session.machine, SESSION_MANAGE)?.effect),
            files: within(ask(session.node, SESSION_MANAGE)?.effect),
            acts,
            halted,
        })
    }
}
