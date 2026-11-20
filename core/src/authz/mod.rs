//! Authorization: who may do what on which node.
//!
//! This module is the single place a permission is decided
//! (`docs/decisions/0002-authorization-rules.md`). The server's API, the
//! simulation page and the tools given to an AI all call
//! [`Snapshot::evaluate`]; there is no second implementation.
//!
//! - [`model`] — the data a decision is computed from.
//! - [`evaluate`] — the decision for a person and for a person's AI.
//! - [`manage`] — who may change grants, roles, AI policies and the tree.
//! - [`session`] — who may do what with a session.
//! - [`command`] — rules about commands, and the decision for an operation.
//! - [`operation`] — who may approve an operation, who may stop every AI
//!   on a node, and what a session's AI may do on its own machine.
//! - [`timeline`] — who may see, undo and redact what a session did, and
//!   who may send its work to the main branch.
//! - [`memory`] — who may read and write the shared memory of a node, and
//!   what becomes of what is written.
//! - [`browser`] — who may do what with a person's own browser, and how
//!   far a session's AI may act in it.

pub mod browser;
pub mod command;
pub mod evaluate;
pub mod manage;
pub mod memory;
pub mod model;
pub mod operation;
pub mod session;
pub mod timeline;

pub use browser::{BROWSER_AI_CONTROL, BROWSER_USE, BrowserAction, BrowserFacts};
pub use command::{CommandRule, OperationDecision, Pattern, PatternError, RuleId, RuleMatch};
pub use operation::{APPROVAL_DECIDE, HaltAction, OperationFacts, SessionAi};

pub use evaluate::{
    Actor, AiVerdict, AuthzError, Decision, PolicyResolution, Request, Resolution, Source, Verdict,
};
pub use manage::{GrantChange, Refusal, RoleChange};
pub use memory::{
    HandoverAction, HandoverFacts, MEMORY_APPROVE, MEMORY_READ, MEMORY_WRITE, Written,
};
pub use model::{
    AccountId, AiPolicy, CapabilityClass, CapabilityDef, CapabilityKey, Effect, GRANT_MANAGE,
    Grant, GrantId, NODE_MANAGE, NodeEntry, NodeId, RoleId, Snapshot, SnapshotData, SnapshotError,
    Subject, VIEW,
};
pub use session::{SESSION_MANAGE, SESSION_WATCH, SessionAction, SessionFacts};
pub use timeline::{
    DELIVER_APPROVE, DeliveryAction, DeliveryFacts, TRANSCRIPT_MANAGE, TRANSCRIPT_READ, TurnAction,
};
