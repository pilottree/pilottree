//! Who may do what with a session.
//!
//! A session is a person's own: it runs as their Linux user, with their
//! login to the AI runtime and the secrets they are allowed to use. So:
//!
//! - Only its **owner** types into it or starts it, and only while they
//!   are still allowed `session.manage` on the node the session is about
//!   **and** on the node of the machine it runs on. Nobody else ever does,
//!   whatever they are allowed: that would be acting as someone else.
//! - Someone else may **watch** it — look, not type — with `session.watch`
//!   on the session's node, unless the owner has closed it to watching.
//! - It can be **stopped, archived or removed** by its owner, always, and
//!   by whoever manages the node (`grant.manage` there): a session left
//!   running by someone who has gone must not need that person to end it.
//! - An AI does none of these.

use time::OffsetDateTime;

use super::evaluate::{Actor, Request};
use super::manage::Refusal;
use super::model::{AccountId, GRANT_MANAGE, NodeId, Snapshot};

pub const SESSION_MANAGE: &str = "session.manage";
pub const SESSION_WATCH: &str = "session.watch";

/// What is being done with a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAction {
    Create,
    /// Run it (again).
    Start,
    /// Open a terminal that can type.
    Attach,
    /// Open a terminal that only looks.
    Watch,
    Stop,
    /// Stop it for good; its files stay.
    Archive,
    /// Remove its files from the machine.
    Purge,
    /// Rename it, or open or close it to watching.
    Configure,
}

/// What a decision about a session depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionFacts {
    pub owner: AccountId,
    /// The node the session is about.
    pub node: NodeId,
    /// The node of the machine it runs on.
    pub machine: NodeId,
    /// Whether its owner lets others watch.
    pub watchable: bool,
}

impl Snapshot {
    /// Whether `actor` may do `action` with a session.
    pub fn check_session(
        &self,
        actor: Actor,
        session: &SessionFacts,
        action: SessionAction,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let Actor::Human(account) = actor else {
            return Err(Refusal::NotHuman);
        };
        let owner = account == session.owner;
        let allowed = |node: NodeId, capability: &'static str| -> Result<(), Refusal> {
            let request = Request {
                actor,
                node,
                capability,
                now,
            };
            if self.evaluate(&request)?.is_allowed() {
                Ok(())
            } else {
                Err(Refusal::NotAllowed { capability, node })
            }
        };
        match action {
            SessionAction::Create | SessionAction::Start | SessionAction::Attach => {
                if !owner {
                    return Err(Refusal::NotSessionOwner);
                }
                allowed(session.node, SESSION_MANAGE)?;
                allowed(session.machine, SESSION_MANAGE)
            }
            SessionAction::Watch => {
                if owner {
                    return Ok(());
                }
                if !session.watchable {
                    return Err(Refusal::NotWatchable);
                }
                allowed(session.node, SESSION_WATCH)
            }
            SessionAction::Stop | SessionAction::Archive | SessionAction::Purge => {
                if owner {
                    return Ok(());
                }
                match allowed(session.node, GRANT_MANAGE) {
                    Err(Refusal::NotAllowed { node, .. }) => Err(Refusal::NoGrantManage(node)),
                    other => other,
                }
            }
            SessionAction::Configure => {
                if owner {
                    Ok(())
                } else {
                    Err(Refusal::NotSessionOwner)
                }
            }
        }
    }
}
