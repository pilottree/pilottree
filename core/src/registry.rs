//! What can be registered with PilotTree: kinds of node, kinds of edge,
//! capabilities and kinds of event. The built-in ones (`crate::builtin`) and
//! an extension's are registered through the same structure, so the core
//! never has a list of its own to fall back on.

use crate::authz::CapabilityDef;

/// Everything one source registers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registration {
    /// `core`, or the identifier of the package the definitions come from.
    pub source: String,
    pub node_types: Vec<NodeTypeDef>,
    pub edge_types: Vec<EdgeTypeDef>,
    pub capabilities: Vec<CapabilityDef>,
    pub event_types: Vec<EventTypeDef>,
}

/// A kind of node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeTypeDef {
    pub key: String,
    /// The name of an icon the interface knows; it falls back to a generic one.
    pub icon: Option<String>,
    /// True for the kind the root is, and nothing else may be.
    pub root: bool,
    /// The kinds this one may hang under; `None` for any.
    pub allowed_parents: Option<Vec<String>>,
    /// Whether a node of this kind stands for a machine an agent can be
    /// installed on.
    pub hosts_agent: bool,
}

/// A kind of connection between two nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeTypeDef {
    pub key: String,
    /// A colour for the map, as `#rrggbb`.
    pub color: Option<String>,
}

/// A kind of event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventTypeDef {
    pub key: String,
    /// What the event is about: `auth`, `account`, `tree`, `grant`, `system`…
    pub category: String,
}
