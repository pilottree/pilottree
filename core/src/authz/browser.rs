//! Who may do what with a person's own browser.
//!
//! A browser is a person's own in a stronger sense than a session is: it
//! holds what they are signed in to elsewhere — a chat, a password
//! manager, a registrar. So:
//!
//! - Only its **owner** opens it — sees its screen, types into it, has a
//!   page opened in it — and only while they are allowed `browser.use` on
//!   the node of the machine it runs on. Nobody else ever does, whatever
//!   they are allowed: there is no watching a browser, for an owner of the
//!   project or an administrator of the platform either.
//! - It can be **stopped** by its owner, always, and by whoever manages
//!   the machine's node (`grant.manage` there): a browser left running
//!   takes memory the machine may need. Stopping shows nothing of it.
//! - It is **removed** — with everything it is signed in to — by its
//!   owner and by whoever manages the machine's node.
//! - **An AI acts in it** only as a session of the browser's owner, only
//!   after the owner has let their sessions in ([`BrowserAction::LetAi`],
//!   which takes `browser.ai_control` on the machine's node as a person),
//!   and only as far as `browser.ai_control` goes for that AI on the node
//!   the session is about and on the machine's node: allowed outright it
//!   acts; where it comes to "ask first" each thing it would do waits for
//!   the owner's word — the owner's, not an approver's: what would be done
//!   is done as the owner, where only the owner is signed in.
//! - **Answering** an AI that asked is the owner's.

use time::OffsetDateTime;

use super::evaluate::{Actor, Request};
use super::manage::Refusal;
use super::model::{AccountId, Effect, GRANT_MANAGE, NodeId, Snapshot};
use super::session::SessionFacts;

pub const BROWSER_USE: &str = "browser.use";
pub const BROWSER_AI_CONTROL: &str = "browser.ai_control";

/// What is being done with a browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserAction {
    /// Make it, start it, look at it, type into it, open a page in it.
    Open,
    Stop,
    /// Remove it and everything it is signed in to.
    Remove,
    /// Let the owner's own sessions act in it.
    LetAi,
    /// Keep the owner's sessions out again: it only narrows.
    KeepAiOut,
    /// Answer an AI that asked before doing something in it.
    Answer,
}

/// What a decision about a browser depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserFacts {
    pub owner: AccountId,
    /// The node of the machine it runs on.
    pub machine: NodeId,
    /// Whether its owner has let their sessions act in it.
    pub lets_ai: bool,
}

impl Snapshot {
    /// Whether `actor` may do `action` with a browser.
    pub fn check_browser(
        &self,
        actor: Actor,
        browser: &BrowserFacts,
        action: BrowserAction,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let Actor::Human(account) = actor else {
            return Err(Refusal::NotHuman);
        };
        let owner = account == browser.owner;
        let allowed = |capability: &'static str| -> Result<(), Refusal> {
            let request = Request {
                actor,
                node: browser.machine,
                capability,
                now,
            };
            if self.evaluate(&request)?.is_allowed() {
                Ok(())
            } else {
                Err(Refusal::NotAllowed {
                    capability,
                    node: browser.machine,
                })
            }
        };
        match action {
            BrowserAction::Open => {
                if !owner {
                    return Err(Refusal::NotBrowserOwner);
                }
                allowed(BROWSER_USE)
            }
            BrowserAction::LetAi => {
                if !owner {
                    return Err(Refusal::NotBrowserOwner);
                }
                allowed(BROWSER_USE)?;
                allowed(BROWSER_AI_CONTROL)
            }
            BrowserAction::KeepAiOut | BrowserAction::Answer => {
                if owner {
                    Ok(())
                } else {
                    Err(Refusal::NotBrowserOwner)
                }
            }
            BrowserAction::Stop | BrowserAction::Remove => {
                if owner {
                    return Ok(());
                }
                match allowed(GRANT_MANAGE) {
                    Err(Refusal::NotAllowed { node, .. }) => Err(Refusal::NoGrantManage(node)),
                    other => other,
                }
            }
        }
    }

    /// How far the AI of a session may act in a browser: outright
    /// ([`Effect::Allow`]) or each time with its owner's word
    /// ([`Effect::Approval`]). Refused otherwise — and always for a
    /// session that is not the browser's owner's own.
    pub fn browser_ai(
        &self,
        session: &SessionFacts,
        browser: &BrowserFacts,
        now: OffsetDateTime,
    ) -> Result<Effect, Refusal> {
        if session.owner != browser.owner {
            return Err(Refusal::NotBrowserOwner);
        }
        if !browser.lets_ai {
            return Err(Refusal::AiNotLetIn);
        }
        // The owner must still be someone who may use it at all.
        self.check_browser(
            Actor::Human(browser.owner),
            browser,
            BrowserAction::Open,
            now,
        )?;
        let actor = Actor::Ai {
            owner: session.owner,
        };
        let mut effect = Effect::Allow;
        for node in [session.node, browser.machine] {
            let request = Request {
                actor,
                node,
                capability: BROWSER_AI_CONTROL,
                now,
            };
            match self.evaluate(&request)?.effect {
                Effect::Deny => {
                    return Err(Refusal::NotAllowed {
                        capability: BROWSER_AI_CONTROL,
                        node,
                    });
                }
                other => effect = effect.strictest(other),
            }
        }
        Ok(effect)
    }
}
