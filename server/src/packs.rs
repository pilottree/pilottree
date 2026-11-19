//! Content packs: how a kind of project is organised, as a file of
//! declarations and nothing that runs (SPEC §18) — kinds of node and of
//! connection, rules for what a changed path risks, and templates from
//! which nodes are made with their page, what should be remembered about
//! them and how they are deployed.
//!
//! A pack is read whole before anything is done with it, and shown to
//! whoever installs it. What it declares is namespaced by its own name,
//! so that no pack redefines what the core or another pack defined.
//! Installing one changes the registry and nothing else; a template does
//! something only when someone applies it, and then nothing they could
//! not have done by hand.

use std::collections::{BTreeMap, BTreeSet};

use pilottree_core::registry::{EdgeTypeDef, NodeTypeDef, Registration};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::deploy;
use crate::memory::KINDS;

/// The version of this format.
pub const FORMAT: u32 = 1;
/// A pack is a text someone can read through.
pub const MAX_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pack {
    pub pack: About,
    pub node_types: Vec<NodeType>,
    pub edge_types: Vec<EdgeType>,
    pub risk_rules: Vec<RiskRule>,
    pub templates: Vec<Template>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct About {
    /// Its name in keys: lower-case letters, digits and hyphens.
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub license: String,
    pub format: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeType {
    /// `<pack>.<name>`.
    pub key: String,
    pub icon: String,
    /// The kinds it may hang under; empty for any.
    pub parents: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EdgeType {
    pub key: String,
    /// `#rrggbb`.
    pub color: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskRule {
    pub name: String,
    pub patterns: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Template {
    pub key: String,
    pub name: String,
    pub description: String,
    pub params: Vec<Param>,
    pub nodes: Vec<TemplateNode>,
    pub edges: Vec<TemplateEdge>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Param {
    pub key: String,
    pub label: String,
    pub default: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateNode {
    /// What the template calls it, for `parent` and for edges.
    pub r#ref: String,
    pub r#type: String,
    pub name: String,
    /// The `ref` of the node it hangs under; empty: where the template
    /// is applied.
    pub parent: String,
    /// `live` or `planned`.
    pub status: String,
    pub attrs: BTreeMap<String, Value>,
    pub manual: Option<Page>,
    pub memory: Vec<Seed>,
    pub deploy: Option<deploy::Definition>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Page {
    pub title: String,
    pub body: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Seed {
    pub kind: String,
    pub summary: String,
    pub body: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateEdge {
    pub from: String,
    pub to: String,
    pub r#type: String,
    pub status: String,
}

fn plain_id(text: &str, max: usize) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && text.len() <= max
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Reads a pack: TOML, or JSON when it begins with a brace.
pub fn parse(text: &str) -> Result<Pack, String> {
    if text.len() > MAX_BYTES {
        return Err("a pack is at most half a megabyte".to_owned());
    }
    let pack: Pack = if text.trim_start().starts_with('{') {
        serde_json::from_str(text).map_err(|error| format!("not a pack: {error}"))?
    } else {
        toml::from_str(text).map_err(|error| format!("not a pack: {}", error.message()))?
    };
    Ok(pack)
}

impl Pack {
    /// What is wrong with a pack, one line a problem; nothing when it can
    /// be installed. `known_nodes` and `known_edges`: the kinds that exist
    /// without it.
    #[must_use]
    pub fn problems(
        &self,
        known_nodes: &BTreeSet<String>,
        known_edges: &BTreeSet<String>,
    ) -> Vec<String> {
        let mut found = Vec::new();
        let about = &self.pack;
        if about.format != FORMAT {
            found.push(format!("format: this server reads format {FORMAT}"));
        }
        if !plain_id(&about.id, 40) || matches!(about.id.as_str(), "core" | "ext" | "pilottree") {
            found.push(
                "pack.id: lower-case letters, digits and hyphens, beginning with a letter"
                    .to_owned(),
            );
        }
        if about.name.trim().is_empty() || about.name.len() > 120 {
            found.push("pack.name: a name of 1 to 120 characters".to_owned());
        }
        if about.version.trim().is_empty() || about.version.len() > 40 {
            found.push("pack.version: a version".to_owned());
        }
        let prefix = format!("{}.", about.id);
        let own = |key: &str| {
            key.strip_prefix(&prefix)
                .is_some_and(|name| plain_id(name, 60))
        };
        let mut nodes = known_nodes.clone();
        for kind in &self.node_types {
            if !own(&kind.key) {
                found.push(format!(
                    "node_types: `{}` is not `{prefix}<name>`",
                    kind.key
                ));
            }
            if !nodes.insert(kind.key.clone()) {
                found.push(format!("node_types: `{}` is defined already", kind.key));
            }
        }
        for kind in &self.node_types {
            if let Some(parent) = kind.parents.iter().find(|parent| !nodes.contains(*parent)) {
                found.push(format!(
                    "node_types: `{}` hangs under `{parent}`, which is no kind of node",
                    kind.key
                ));
            }
        }
        let mut edges = known_edges.clone();
        for kind in &self.edge_types {
            if !own(&kind.key) {
                found.push(format!(
                    "edge_types: `{}` is not `{prefix}<name>`",
                    kind.key
                ));
            }
            if !edges.insert(kind.key.clone()) {
                found.push(format!("edge_types: `{}` is defined already", kind.key));
            }
            let color = kind.color.as_str();
            let hex = color.len() == 7
                && color.starts_with('#')
                && color[1..].bytes().all(|b| b.is_ascii_hexdigit());
            if !(color.is_empty() || hex) {
                found.push(format!("edge_types: `{}`: a colour is #rrggbb", kind.key));
            }
        }
        if let Err(reason) = crate::timeline::valid_rules(&self.rules_text(), None) {
            found.push(format!("risk_rules: {reason}"));
        }
        let mut keys = BTreeSet::new();
        for template in &self.templates {
            let at = format!("templates.{}", template.key);
            if !plain_id(&template.key, 60) || !keys.insert(&template.key) {
                found.push(format!(
                    "{at}: a key of its own, in lower-case letters, digits and hyphens"
                ));
            }
            if template.name.trim().is_empty() {
                found.push(format!("{at}: a name"));
            }
            if template.nodes.is_empty() || template.nodes.len() > 200 {
                found.push(format!("{at}: one to two hundred nodes"));
            }
            let params: BTreeSet<&str> = template
                .params
                .iter()
                .map(|param| param.key.as_str())
                .collect();
            if template
                .params
                .iter()
                .any(|param| !plain_id(&param.key, 40))
            {
                found.push(format!(
                    "{at}: a parameter's key is lower-case letters, digits and hyphens"
                ));
            }
            let mut refs = BTreeSet::new();
            for node in &template.nodes {
                let here = format!("{at}.{}", node.r#ref);
                if !plain_id(&node.r#ref, 60) || !refs.insert(node.r#ref.as_str()) {
                    found.push(format!("{here}: a `ref` of its own"));
                }
                if !nodes.contains(&node.r#type) {
                    found.push(format!("{here}: `{}` is no kind of node", node.r#type));
                }
                if node.name.trim().is_empty() {
                    found.push(format!("{here}: a name"));
                }
                if !matches!(node.status.as_str(), "" | "live" | "planned") {
                    found.push(format!("{here}: a status is live or planned"));
                }
                // A node hangs under one named before it.
                if !(node.parent.is_empty()
                    || refs.contains(node.parent.as_str()) && node.parent != node.r#ref)
                {
                    found.push(format!(
                        "{here}: its parent `{}` is not a node named before it",
                        node.parent
                    ));
                }
                for seed in &node.memory {
                    if !KINDS.contains(&seed.kind.as_str()) || seed.summary.trim().is_empty() {
                        found.push(format!(
                            "{here}: what is to be remembered has a kind and one line that says it"
                        ));
                    }
                }
                if let Some(page) = &node.manual
                    && (page.title.trim().is_empty() || page.body.trim().is_empty())
                {
                    found.push(format!("{here}: a page has a title and says something"));
                }
                if let Some(definition) = &node.deploy
                    && let Err(reason) = definition.validate()
                {
                    found.push(format!("{here}: deploy: {reason}"));
                }
                // Everything in braces is a parameter the template declares.
                let mut texts = vec![node.name.as_str()];
                if let Some(page) = &node.manual {
                    texts.extend([page.title.as_str(), page.body.as_str()]);
                }
                for seed in &node.memory {
                    texts.extend([seed.summary.as_str(), seed.body.as_str()]);
                }
                for text in texts {
                    for name in placeholders(text) {
                        if !params.contains(name) {
                            found.push(format!(
                                "{here}: `{{{name}}}` is not a parameter of the template"
                            ));
                        }
                    }
                }
            }
            for edge in &template.edges {
                if !refs.contains(edge.from.as_str())
                    || !refs.contains(edge.to.as_str())
                    || edge.from == edge.to
                {
                    found.push(format!(
                        "{at}: an edge joins two different nodes of the template"
                    ));
                }
                if !edges.contains(&edge.r#type) {
                    found.push(format!("{at}: `{}` is no kind of edge", edge.r#type));
                }
                if !matches!(edge.status.as_str(), "" | "live" | "planned") {
                    found.push(format!("{at}: an edge is live or planned"));
                }
            }
        }
        found.sort();
        found.dedup();
        found
    }

    /// What it registers.
    #[must_use]
    pub fn registration(&self) -> Registration {
        Registration {
            source: self.pack.id.clone(),
            node_types: self
                .node_types
                .iter()
                .map(|kind| NodeTypeDef {
                    key: kind.key.clone(),
                    icon: (!kind.icon.is_empty()).then(|| kind.icon.clone()),
                    root: false,
                    allowed_parents: (!kind.parents.is_empty()).then(|| kind.parents.clone()),
                    hosts_agent: false,
                })
                .collect(),
            edge_types: self
                .edge_types
                .iter()
                .map(|kind| EdgeTypeDef {
                    key: kind.key.clone(),
                    color: (!kind.color.is_empty()).then(|| kind.color.clone()),
                })
                .collect(),
            capabilities: Vec::new(),
            event_types: Vec::new(),
        }
    }

    /// Its risk rules, as the setting holds rules: one a line.
    #[must_use]
    pub fn rules_text(&self) -> String {
        self.risk_rules
            .iter()
            .map(|rule| format!("{}: {}\n", rule.name.trim(), rule.patterns.join(", ")))
            .collect()
    }
}

/// The names in braces a text holds: `{name}`.
#[must_use]
pub fn placeholders(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) if plain_id(&after[..close], 40) => {
                found.push(&after[..close]);
                rest = &after[close + 1..];
            }
            _ => rest = after,
        }
    }
    found
}

/// A text with its parameters put in.
#[must_use]
pub fn filled(text: &str, values: &BTreeMap<String, String>) -> String {
    let mut out = text.to_owned();
    for (key, value) in values {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

/// The values a template is applied with: what was given, the default
/// where nothing was; or what is wrong with them.
pub fn values(
    template: &Template,
    given: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    if let Some(unknown) = given
        .keys()
        .find(|key| !template.params.iter().any(|param| &param.key == *key))
    {
        return Err(format!("`{unknown}` is not a parameter of this template"));
    }
    let mut values = BTreeMap::new();
    for param in &template.params {
        let value = given
            .get(&param.key)
            .map_or(param.default.as_str(), String::as_str)
            .trim();
        // What goes into names and commands is kept plain.
        let plain = !value.is_empty()
            && value.len() <= 80
            && value
                .chars()
                .all(|c| c.is_alphanumeric() || " ._-".contains(c));
        if !plain {
            return Err(format!(
                "`{}` is 1 to 80 letters, digits, spaces, dots, hyphens and underscores",
                param.key
            ));
        }
        values.insert(param.key.clone(), value.to_owned());
    }
    Ok(values)
}

/// The block a pack's rules are kept in within the setting, so that they
/// can be taken out again.
fn block(id: &str, rules: &str) -> String {
    if rules.is_empty() {
        String::new()
    } else {
        format!("# pack {id}\n{rules}# end pack {id}\n")
    }
}

/// The risk rules with a pack's own put in, in place of what the pack
/// put there before.
#[must_use]
pub fn with_rules(setting: &str, id: &str, rules: &str) -> String {
    let (start, end) = (format!("# pack {id}"), format!("# end pack {id}"));
    let mut kept = String::new();
    let mut inside = false;
    for line in setting.lines() {
        if line.trim() == start {
            inside = true;
        } else if line.trim() == end {
            inside = false;
        } else if !inside {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept.push_str(&block(id, rules));
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../packs/web-service.toml");

    fn known() -> (BTreeSet<String>, BTreeSet<String>) {
        (
            ["project", "folder", "server", "service", "site"]
                .map(str::to_owned)
                .into(),
            ["http", "sql"].map(str::to_owned).into(),
        )
    }

    #[test]
    fn a_pack_is_read_and_says_what_it_registers() {
        let pack = parse(EXAMPLE).unwrap();
        let (nodes, edges) = known();
        assert_eq!(pack.problems(&nodes, &edges), Vec::<String>::new());
        assert_eq!(pack.pack.id, "web-service");
        let registration = pack.registration();
        assert_eq!(registration.source, "web-service");
        assert_eq!(registration.node_types[0].key, "web-service.database");
        assert_eq!(
            registration.node_types[0].allowed_parents.as_deref(),
            Some(&["server".to_owned(), "folder".to_owned()][..])
        );
        assert!(!registration.node_types[0].hosts_agent && !registration.node_types[0].root);
        assert!(registration.capabilities.is_empty() && registration.event_types.is_empty());
        assert_eq!(pack.rules_text(), "schema: **/prisma/**, *.prisma\n");
        let template = &pack.templates[0];
        assert_eq!(template.nodes.len(), 3);
        assert_eq!(
            template.nodes[0].deploy.as_ref().unwrap().deploy,
            ["docker", "compose", "up", "-d"]
        );
        // The same pack as JSON.
        let json = serde_json::to_string(&pack).unwrap();
        assert_eq!(parse(&json).unwrap(), pack);
        // Something that is not a declaration it knows is not let through.
        assert!(parse("[pack]\nid = \"x\"\n[run]\ncommand = \"rm -rf /\"").is_err());
        assert!(parse(&"x".repeat(MAX_BYTES + 1)).is_err());
    }

    #[test]
    fn a_pack_defines_only_what_is_its_own_and_refers_only_to_what_exists() {
        let (nodes, edges) = known();
        let broken = |change: &dyn Fn(&mut Pack)| {
            let mut pack = parse(EXAMPLE).unwrap();
            change(&mut pack);
            pack.problems(&nodes, &edges)
        };
        for (what, change) in [
            (
                "is not `web-service.<name>`",
                &(|pack: &mut Pack| pack.node_types[0].key = "service".to_owned())
                    as &dyn Fn(&mut Pack),
            ),
            ("is not `web-service.<name>`", &|pack: &mut Pack| {
                pack.edge_types[0].key = "http".to_owned()
            }),
            ("is not `web-service.<name>`", &|pack: &mut Pack| {
                pack.node_types[0].key = "other.database".to_owned()
            }),
            ("pack.id", &|pack: &mut Pack| {
                pack.pack.id = "core".to_owned()
            }),
            ("pack.id", &|pack: &mut Pack| {
                pack.pack.id = "Web Service".to_owned()
            }),
            ("format", &|pack: &mut Pack| pack.pack.format = 2),
            ("which is no kind of node", &|pack: &mut Pack| {
                pack.node_types[0].parents = vec!["rack".to_owned()]
            }),
            ("a colour is #rrggbb", &|pack: &mut Pack| {
                pack.edge_types[0].color = "purple".to_owned()
            }),
            ("is no kind of node", &|pack: &mut Pack| {
                pack.templates[0].nodes[0].r#type = "vm".to_owned()
            }),
            ("is no kind of edge", &|pack: &mut Pack| {
                pack.templates[0].edges[0].r#type = "wire".to_owned()
            }),
            ("not a node named before it", &|pack: &mut Pack| {
                pack.templates[0].nodes[0].parent = "site".to_owned()
            }),
            ("a `ref` of its own", &|pack: &mut Pack| {
                pack.templates[0].nodes[1].r#ref = "service".to_owned()
            }),
            ("is not a parameter", &|pack: &mut Pack| {
                pack.templates[0].nodes[0].name = "{host}".to_owned()
            }),
            ("joins two different nodes", &|pack: &mut Pack| {
                pack.templates[0].edges[0].to = "nowhere".to_owned()
            }),
            ("deploy:", &|pack: &mut Pack| {
                pack.templates[0].nodes[0]
                    .deploy
                    .as_mut()
                    .unwrap()
                    .deploy
                    .clear()
            }),
            ("has a kind and one line", &|pack: &mut Pack| {
                pack.templates[0].nodes[0].memory[0].kind = "rumour".to_owned()
            }),
            ("risk_rules", &|pack: &mut Pack| {
                pack.risk_rules[0].name = "not a name!".to_owned()
            }),
            ("one to two hundred nodes", &|pack: &mut Pack| {
                pack.templates[0].nodes.clear()
            }),
        ] {
            let problems = broken(change);
            assert!(
                problems.iter().any(|problem| problem.contains(what)),
                "{what}: {problems:?}"
            );
        }
    }

    #[test]
    fn a_template_is_filled_with_plain_values() {
        let pack = parse(EXAMPLE).unwrap();
        let template = &pack.templates[0];
        let given = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            values(template, &given(&[])).unwrap(),
            given(&[("name", "app")])
        );
        let shop = values(template, &given(&[("name", " shop ")])).unwrap();
        assert_eq!(
            filled("{name}-db for {name} {other}", &shop),
            "shop-db for shop {other}"
        );
        for bad in ["", "a; rm -rf /", "$(whoami)", "x/../y", &"n".repeat(81)] {
            assert!(values(template, &given(&[("name", bad)])).is_err(), "{bad}");
        }
        assert!(values(template, &given(&[("host", "x")])).is_err());
        assert_eq!(
            placeholders("{name} and {not a name} and {port} {"),
            ["name", "port"]
        );
    }

    #[test]
    fn a_packs_rules_go_into_the_setting_and_come_out_again() {
        let before = "schema: *.sql\n# a note\ndeps: Cargo.lock\n";
        let with = with_rules(before, "web-service", "schema: *.prisma\n");
        assert_eq!(
            with,
            "schema: *.sql\n# a note\ndeps: Cargo.lock\n# pack web-service\nschema: *.prisma\n# end pack web-service\n"
        );
        // Installed again: in place of what it put there before.
        let again = with_rules(&with, "web-service", "schema: *.prisma, prisma/**\n");
        assert_eq!(again.matches("# pack web-service").count(), 1);
        assert!(again.contains("prisma/**") && !again.contains("schema: *.prisma\n"));
        // Another pack's block is left alone; taken out, nothing of it is left.
        let two = with_rules(&again, "other", "config: *.ini\n");
        assert_eq!(
            with_rules(&with_rules(&two, "web-service", ""), "other", ""),
            before
        );
    }
}
