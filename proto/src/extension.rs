//! Extension modules: programs someone else wrote, run on a machine for
//! what PilotTree does not know by itself — a kind of device, a platform
//! (SPEC §18).
//!
//! A module comes as a package: one file, a gzipped tar of a directory
//! whose `extension.toml` says what it is, what it adds and how it is
//! started ([`Manifest`]). Whoever publishes it signs exactly which bytes
//! the package is ([`Package`]). A machine runs a module only when its
//! own configuration names the key that signed it; the server cannot
//! talk a machine into another.
//!
//! A module is a process of its own. It is started for each thing asked
//! of it, told what in one line of JSON on its standard input
//! ([`Request`]), and answers on its standard output: lines it wants
//! shown as it goes, and at the end one line with the result or with what
//! went wrong ([`Reply`]). It decides no permission: what reaches it was
//! allowed already.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The version of the package's format.
pub const FORMAT: u32 = 1;
/// The version of the conversation with a module. Experimental until 1.0
/// of PilotTree: it may still change.
pub const API: u32 = 1;
/// The file in a package that says what the package is.
pub const MANIFEST_FILE: &str = "extension.toml";
/// The most a package may be.
pub const MAX_PACKAGE: u64 = 32 * 1024 * 1024;
/// The most the parameters of one request, or what a node is told to be,
/// may take written down.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The longest a module may be given for one thing.
pub const MAX_TIMEOUT_SECONDS: u32 = 3600;
/// What every key a module adds begins with, followed by its id.
pub const PREFIX: &str = "ext.";

/// What a package says of itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Manifest {
    pub extension: About,
    pub run: Run,
    pub resources: Resources,
    pub node_types: Vec<NodeType>,
    pub edge_types: Vec<EdgeType>,
    pub event_types: Vec<EventType>,
    pub operations: Vec<Operation>,
    pub discovery: Discovery,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct About {
    /// Its name in keys: lower-case letters, digits and hyphens.
    pub id: String,
    pub name: String,
    /// Three numbers: `1.4.2`.
    pub version: String,
    pub description: String,
    pub author: String,
    pub license: String,
    pub format: u32,
    /// The version of the conversation it speaks.
    pub api: u32,
}

/// How the module is started.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Run {
    /// A list of arguments, never a line for a shell. One that begins
    /// with `./` names a file of the package.
    pub command: Vec<String>,
}

/// What the module says it needs of the machine. Shown to whoever
/// installs it and to whoever looks after the machine; a machine does not
/// hold a module to it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Resources {
    pub network: Vec<String>,
    pub paths: Vec<String>,
    pub devices: Vec<String>,
    pub programs: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeType {
    /// `ext.<id>.<name>`.
    pub key: String,
    pub icon: String,
    /// The kinds it may hang under; empty for any.
    pub parents: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EdgeType {
    pub key: String,
    /// `#rrggbb`.
    pub color: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventType {
    pub key: String,
}

/// Something the module does to a node when asked.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Operation {
    /// Its name within the module: the capability it is done under is
    /// `ext.<id>.<key>`.
    pub key: String,
    pub name: String,
    pub description: String,
    /// `read`: it only looks. `change`: anything else.
    pub class: String,
    /// Whether an AI may be allowed it at all.
    pub ai: bool,
    /// Marks put on every use of it, for whoever looks at what was done.
    pub risk: Vec<String>,
    /// Whether what it does can be undone by doing something else.
    pub reversible: bool,
    /// The kinds of node it is done to.
    pub node_types: Vec<String>,
    pub timeout_seconds: u32,
    pub params: Vec<Param>,
}

impl Default for Operation {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            description: String::new(),
            class: "change".to_owned(),
            ai: false,
            risk: Vec::new(),
            reversible: false,
            node_types: Vec::new(),
            timeout_seconds: 60,
            params: Vec::new(),
        }
    }
}

/// One thing an operation is told.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Param {
    pub key: String,
    pub label: String,
    /// `text`, `number`, `boolean`, `choice`.
    pub kind: String,
    pub required: bool,
    /// What it is when nothing is said. Not for one that is required.
    pub default: Option<Value>,
    /// What a `choice` may be.
    pub choices: Vec<String>,
}

/// Whether, and how often, the module is asked what it finds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    /// 0: never.
    pub every_minutes: u32,
}

fn plain_id(text: &str, max: usize) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && text.len() <= max
        && !text.ends_with('-')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn plain_key(text: &str, max: usize) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && text.len() <= max
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Whether a text can be a module's id. Short: a machine may run the
/// module as a user named after it.
#[must_use]
pub fn valid_id(id: &str) -> bool {
    plain_id(id, 24)
}

fn line(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

/// `1.4.2` as numbers.
#[must_use]
pub fn version_of(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let numbers = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    (parts.next().is_none() && version.len() <= 40).then_some(numbers)
}

impl Manifest {
    /// What everything the module adds begins with: `ext.<id>.`.
    #[must_use]
    pub fn prefix(&self) -> String {
        format!("{PREFIX}{}.", self.extension.id)
    }

    /// The capability an operation is done under.
    #[must_use]
    pub fn capability(&self, operation: &str) -> String {
        format!("{}{operation}", self.prefix())
    }

    #[must_use]
    pub fn operation(&self, key: &str) -> Option<&Operation> {
        self.operations
            .iter()
            .find(|operation| operation.key == key)
    }

    /// What is wrong with it, one line a problem; nothing when it can be
    /// used. Whether the kinds of node it names exist is the server's to
    /// say, which knows them.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut found = Vec::new();
        let about = &self.extension;
        if about.format != FORMAT {
            found.push(format!(
                "extension.format: this version reads format {FORMAT}"
            ));
        }
        if about.api != API {
            found.push(format!(
                "extension.api: this version speaks version {API} of the conversation with a module"
            ));
        }
        if !valid_id(&about.id) {
            found.push(
                "extension.id: 1 to 24 lower-case letters, digits and hyphens, beginning with a letter"
                    .to_owned(),
            );
        }
        if !line(&about.name, 120) {
            found.push("extension.name: a name of 1 to 120 characters".to_owned());
        }
        if version_of(&about.version).is_none() {
            found.push("extension.version: three numbers, as in 1.4.2".to_owned());
        }
        for (what, text) in [
            ("description", &about.description),
            ("author", &about.author),
            ("license", &about.license),
        ] {
            if text.len() > 2000 {
                found.push(format!("extension.{what}: at most 2000 characters"));
            }
        }
        let command = &self.run.command;
        if command.is_empty()
            || command.len() > 64
            || command[0].is_empty()
            || command
                .iter()
                .any(|arg| arg.len() > 1024 || arg.contains('\0') || arg.contains("/../"))
        {
            found.push("run.command: the program and its arguments, as a list".to_owned());
        }
        let resources = &self.resources;
        for list in [
            &resources.network,
            &resources.paths,
            &resources.devices,
            &resources.programs,
        ] {
            if list.len() > 100 || list.iter().any(|entry| !line(entry, 300)) {
                found.push(
                    "resources: each list names at most a hundred things, a line each".to_owned(),
                );
            }
        }
        let prefix = self.prefix();
        let own = |key: &str| {
            key.strip_prefix(&prefix)
                .is_some_and(|name| plain_key(name, 60))
        };
        let mut seen = BTreeSet::new();
        for kind in &self.node_types {
            if !own(&kind.key) || !seen.insert(&kind.key) {
                found.push(format!(
                    "node_types: `{}` is not a `{prefix}<name>` of its own",
                    kind.key
                ));
            }
            if kind.icon.len() > 40 {
                found.push(format!(
                    "node_types: `{}`: an icon is a short name",
                    kind.key
                ));
            }
        }
        for kind in &self.edge_types {
            if !own(&kind.key) || !seen.insert(&kind.key) {
                found.push(format!(
                    "edge_types: `{}` is not a `{prefix}<name>` of its own",
                    kind.key
                ));
            }
            let color = kind.color.as_str();
            let hex = color.len() == 7
                && color.starts_with('#')
                && color[1..].bytes().all(|b| b.is_ascii_hexdigit());
            if !(color.is_empty() || hex) {
                found.push(format!("edge_types: `{}`: a colour is #rrggbb", kind.key));
            }
        }
        for kind in &self.event_types {
            if !own(&kind.key) || !seen.insert(&kind.key) {
                found.push(format!(
                    "event_types: `{}` is not a `{prefix}<name>` of its own",
                    kind.key
                ));
            }
        }
        if self.operations.len() > 100 {
            found.push("operations: at most a hundred".to_owned());
        }
        let mut keys = BTreeSet::new();
        for operation in &self.operations {
            let at = format!("operations.{}", operation.key);
            if !plain_key(&operation.key, 40) || !keys.insert(&operation.key) {
                found.push(format!(
                    "{at}: a key of its own, in lower-case letters, digits, hyphens and underscores"
                ));
            }
            if seen.contains(&format!("{prefix}{}", operation.key)) {
                found.push(format!("{at}: something else of the module has that name"));
            }
            if !line(&operation.name, 120) {
                found.push(format!("{at}: a name"));
            }
            if operation.description.len() > 2000 {
                found.push(format!("{at}: a description of at most 2000 characters"));
            }
            if !matches!(operation.class.as_str(), "read" | "change") {
                found.push(format!("{at}: class is `read` or `change`"));
            }
            if operation.risk.len() > 10 || operation.risk.iter().any(|tag| !plain_key(tag, 30)) {
                found.push(format!("{at}: risk is a few short words"));
            }
            if operation.node_types.is_empty()
                || operation.node_types.len() > 50
                || operation.node_types.iter().any(|kind| !line(kind, 120))
            {
                found.push(format!("{at}: the kinds of node it is done to"));
            }
            if !(1..=MAX_TIMEOUT_SECONDS).contains(&operation.timeout_seconds) {
                found.push(format!(
                    "{at}: it is given 1 to {MAX_TIMEOUT_SECONDS} seconds"
                ));
            }
            let mut params = BTreeSet::new();
            if operation.params.len() > 50 {
                found.push(format!("{at}: at most fifty parameters"));
            }
            for param in &operation.params {
                let here = format!("{at}.{}", param.key);
                if !plain_key(&param.key, 40) || !params.insert(&param.key) {
                    found.push(format!("{here}: a key of its own"));
                }
                if param.label.len() > 200 {
                    found.push(format!("{here}: a label of at most 200 characters"));
                }
                match param.kind.as_str() {
                    "text" | "number" | "boolean" => {
                        if !param.choices.is_empty() {
                            found.push(format!("{here}: only a `choice` has choices"));
                        }
                    }
                    "choice" => {
                        if param.choices.is_empty()
                            || param.choices.len() > 100
                            || param.choices.iter().any(|choice| !line(choice, 200))
                        {
                            found.push(format!("{here}: one to a hundred choices"));
                        }
                    }
                    _ => found.push(format!(
                        "{here}: kind is `text`, `number`, `boolean` or `choice`"
                    )),
                }
                if let Some(default) = &param.default {
                    if param.required {
                        found.push(format!("{here}: what is required has no default"));
                    } else if let Err(reason) = param.check(default) {
                        found.push(format!("{here}: its default: {reason}"));
                    }
                }
            }
        }
        if self.discovery.every_minutes > 24 * 60 {
            found.push("discovery.every_minutes: at most once a day is 1440".to_owned());
        }
        found.sort();
        found.dedup();
        found
    }
}

impl Param {
    /// Whether a value is one this parameter takes.
    pub fn check(&self, value: &Value) -> Result<(), String> {
        let fits = match self.kind.as_str() {
            "text" => value.as_str().is_some_and(|text| text.len() <= 16 * 1024),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "choice" => value
                .as_str()
                .is_some_and(|text| self.choices.iter().any(|choice| choice == text)),
            _ => false,
        };
        if fits {
            Ok(())
        } else if self.kind == "choice" {
            Err(format!(
                "`{}` is one of: {}",
                self.key,
                self.choices.join(", ")
            ))
        } else {
            Err(format!("`{}` is a {}", self.key, self.kind))
        }
    }
}

impl Operation {
    /// What the operation is told, from what someone said: every value
    /// checked, what was left out filled in, and nothing it does not
    /// declare. The server does this before it asks; the machine does it
    /// again before the module hears anything.
    pub fn told(&self, said: &Map<String, Value>) -> Result<Map<String, Value>, String> {
        if let Some(unknown) = said
            .keys()
            .find(|key| !self.params.iter().any(|param| &param.key == *key))
        {
            return Err(format!(
                "`{unknown}` is not something `{}` is told",
                self.key
            ));
        }
        let mut told = Map::new();
        for param in &self.params {
            match said.get(&param.key).filter(|value| !value.is_null()) {
                Some(value) => {
                    param.check(value)?;
                    told.insert(param.key.clone(), value.clone());
                }
                None if param.required => {
                    return Err(format!("`{}` has to be said", param.key));
                }
                None => {
                    if let Some(default) = &param.default {
                        told.insert(param.key.clone(), default.clone());
                    }
                }
            }
        }
        Ok(told)
    }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// Exactly which bytes a package is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Package {
    pub id: String,
    pub version: String,
    pub size: u64,
    /// Of the whole file, in hexadecimal.
    pub sha256: String,
}

impl Package {
    /// Describes a package held in memory.
    #[must_use]
    pub fn of(id: &str, version: &str, bytes: &[u8]) -> Self {
        Self {
            id: id.to_owned(),
            version: version.to_owned(),
            size: bytes.len() as u64,
            sha256: hex(&Sha256::digest(bytes)),
        }
    }

    /// The bytes a signature is made over. One field a line, under a
    /// label no other kind of signed thing uses.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        format!(
            "pilottree extension package 1\n{}\n{}\n{}\n{}\n",
            self.id, self.version, self.size, self.sha256
        )
        .into_bytes()
    }

    /// Whether the fields could be told apart in [`Self::signed_bytes`].
    #[must_use]
    pub fn well_formed(&self) -> bool {
        valid_id(&self.id)
            && version_of(&self.version).is_some()
            && self.size <= MAX_PACKAGE
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    /// Whether these bytes are the package described.
    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.size == bytes.len() as u64 && self.sha256 == hex(&Sha256::digest(bytes))
    }
}

/// Signs a package. The signature travels as text.
#[must_use]
pub fn sign(secret: &[u8; 32], package: &Package) -> String {
    let signature = SigningKey::from_bytes(secret).sign(&package.signed_bytes());
    crate::encode_key(&signature.to_bytes())
}

/// Whether `signature` is `public`'s over this package.
#[must_use]
pub fn verify(public: &[u8; 32], package: &Package, signature: &str) -> bool {
    if !package.well_formed() {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Some(bytes) = data_encoding::BASE64URL_NOPAD
        .decode(signature.trim().as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
    else {
        return false;
    };
    key.verify_strict(&package.signed_bytes(), &Signature::from_bytes(&bytes))
        .is_ok()
}

/// A module that should be on a machine, as the server says it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExtensionSpec {
    pub package: Package,
    /// The public key that signed it, and its signature over
    /// [`Package::signed_bytes`]. Empty: nobody signed it.
    pub signer: String,
    pub signature: String,
}

/// How a module is on a machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionRun {
    /// The package is being fetched.
    Fetching,
    /// It can be asked.
    Ready,
    /// The machine will not have it: `code` says why — `untrusted_signer`,
    /// `bad_signature`, `placed_by_hand`, `not_placed`, `invalid`.
    Refused,
    /// It could not be put in place.
    #[default]
    Failed,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExtensionState {
    pub id: String,
    pub version: String,
    pub state: ExtensionRun,
    pub code: String,
    pub error: String,
    /// It runs as a user of its own, who reaches nothing of the agent's
    /// or of anyone's session.
    pub isolated: bool,
    /// What it last found on the machine, where it looks: the whole list
    /// each time.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub found: Vec<Found>,
}

/// What a machine's own configuration says of modules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExtensionLimits {
    /// The public keys whose packages it runs.
    pub signers: Vec<String>,
    /// It takes no package from the server: only what someone put on the
    /// machine by hand.
    pub placed_by_hand: bool,
    /// Modules run as users of their own here.
    pub isolated: bool,
}

/// The node an operation is done to, as the module is told it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    pub id: Uuid,
    pub name: String,
    /// Its kind.
    #[serde(rename = "type")]
    pub kind: String,
    /// What whoever manages the node wrote about it.
    pub attrs: Value,
}

/// Who asked, as the module is told: for what it shows, never to decide by.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Asker {
    /// `person` or `ai`.
    pub kind: String,
    pub name: String,
}

/// The one line a module is told when it is started.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Request {
    /// Do one of the module's operations to a node.
    Operate {
        pilottree: u32,
        operation: String,
        node: Target,
        params: Map<String, Value>,
        asker: Asker,
    },
    /// Say what is found on this machine.
    Discover { pilottree: u32 },
}

/// Something a module found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Found {
    /// What it is called where it was found; the same thing has the same
    /// key every time.
    pub key: String,
    /// The kind of node it would be: one of the module's own.
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub attrs: Value,
}

/// What an operation came to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Done {
    /// In one line.
    pub summary: String,
    /// What there is to read.
    pub output: String,
    /// What was found, when that was asked.
    pub items: Vec<Found>,
}

/// One line a module writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// Something to show as it goes.
    Log(String),
    /// The end: what it came to.
    Result(Done),
    /// The end: what went wrong.
    Error(String),
}

/// What a module said, read from everything it wrote: the lines to show,
/// and how it ended. A line that is no [`Reply`] is shown as it is; a
/// module that ends without saying how has failed.
pub fn heard(output: &str) -> (String, Result<Done, String>) {
    let mut shown = String::new();
    let mut end = None;
    for text in output.lines() {
        let reply = serde_json::from_str::<Reply>(text)
            .ok()
            .filter(|_| text.starts_with('{'));
        match reply {
            Some(Reply::Log(said)) => {
                shown.push_str(&said);
                shown.push('\n');
            }
            Some(Reply::Result(done)) => end = Some(Ok(done)),
            Some(Reply::Error(reason)) => end = Some(Err(reason)),
            None => {
                shown.push_str(text);
                shown.push('\n');
            }
        }
    }
    let end = end.unwrap_or_else(|| Err("the module ended without saying how it went".to_owned()));
    (shown, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest() -> Manifest {
        Manifest {
            extension: About {
                id: "serial".to_owned(),
                name: "Serial devices".to_owned(),
                version: "0.1.0".to_owned(),
                format: FORMAT,
                api: API,
                ..About::default()
            },
            run: Run {
                command: vec!["./serial".to_owned()],
            },
            node_types: vec![NodeType {
                key: "ext.serial.device".to_owned(),
                icon: "chip".to_owned(),
                parents: vec!["server".to_owned()],
            }],
            operations: vec![Operation {
                key: "flash".to_owned(),
                name: "Flash firmware".to_owned(),
                node_types: vec!["ext.serial.device".to_owned()],
                params: vec![
                    Param {
                        key: "image".to_owned(),
                        kind: "text".to_owned(),
                        required: true,
                        ..Param::default()
                    },
                    Param {
                        key: "speed".to_owned(),
                        kind: "choice".to_owned(),
                        choices: vec!["slow".to_owned(), "fast".to_owned()],
                        default: Some(json!("slow")),
                        ..Param::default()
                    },
                    Param {
                        key: "verify".to_owned(),
                        kind: "boolean".to_owned(),
                        ..Param::default()
                    },
                ],
                ..Operation::default()
            }],
            ..Manifest::default()
        }
    }

    #[test]
    fn a_manifest_names_only_what_is_under_its_own_name() {
        assert_eq!(manifest().problems(), Vec::<String>::new());
        assert_eq!(manifest().capability("flash"), "ext.serial.flash");

        let wrong = |change: fn(&mut Manifest)| {
            let mut manifest = manifest();
            change(&mut manifest);
            manifest.problems().join("\n")
        };
        assert!(wrong(|m| m.node_types[0].key = "server".to_owned()).contains("node_types"));
        assert!(
            wrong(|m| m.node_types[0].key = "ext.other.device".to_owned()).contains("node_types")
        );
        assert!(
            wrong(|m| m.edge_types.push(EdgeType {
                key: "ext.serial.device".to_owned(),
                color: String::new()
            }))
            .contains("edge_types")
        );
        assert!(
            wrong(|m| m.event_types.push(EventType {
                key: "operation.finished".to_owned()
            }))
            .contains("event_types")
        );
        assert!(wrong(|m| m.extension.id = "Serial".to_owned()).contains("extension.id"));
        assert!(
            wrong(|m| m.extension.id = "a-very-long-name-for-a-module".to_owned())
                .contains("extension.id")
        );
        assert!(wrong(|m| m.extension.version = "1.0".to_owned()).contains("extension.version"));
        assert!(wrong(|m| m.extension.format = 2).contains("extension.format"));
        assert!(wrong(|m| m.extension.api = 2).contains("extension.api"));
        assert!(wrong(|m| m.run.command.clear()).contains("run.command"));
        assert!(wrong(|m| m.run.command = vec!["./a/../../b".to_owned()]).contains("run.command"));
        assert!(wrong(|m| m.operations[0].class = "admin".to_owned()).contains("class"));
        assert!(wrong(|m| m.operations[0].node_types.clear()).contains("kinds of node"));
        assert!(wrong(|m| m.operations[0].timeout_seconds = 0).contains("seconds"));
        assert!(wrong(|m| m.operations[0].key = "device".to_owned()).contains("has that name"));
        assert!(wrong(|m| m.operations.push(m.operations[0].clone())).contains("key of its own"));
        assert!(wrong(|m| m.operations[0].params[0].kind = "file".to_owned()).contains("kind is"));
        assert!(
            wrong(|m| m.operations[0].params[1].default = Some(json!("warp")))
                .contains("its default")
        );
        assert!(
            wrong(|m| m.operations[0].params[0].default = Some(json!("x")))
                .contains("required has no default")
        );
    }

    #[test]
    fn a_package_is_its_bytes_and_not_only_how_many() {
        let bytes = b"what was signed".to_vec();
        let package = Package::of("bench", "0.1.0", &bytes);
        assert!(package.matches(&bytes));
        let mut other = bytes.clone();
        other[3] ^= 1;
        assert!(!package.matches(&other), "the same length is not the same");
        assert!(!package.matches(&bytes[1..]));
    }

    #[test]
    fn an_operation_is_told_only_what_it_declares_checked_and_filled_in() {
        let manifest = manifest();
        let flash = manifest.operation("flash").unwrap();
        let said = |value: Value| flash.told(value.as_object().unwrap());
        assert_eq!(
            said(json!({ "image": "v2.bin" })).unwrap(),
            *json!({ "image": "v2.bin", "speed": "slow" })
                .as_object()
                .unwrap()
        );
        assert_eq!(
            said(json!({ "image": "v2.bin", "speed": "fast", "verify": true, })).unwrap(),
            *json!({ "image": "v2.bin", "speed": "fast", "verify": true })
                .as_object()
                .unwrap()
        );
        assert!(said(json!({})).unwrap_err().contains("has to be said"));
        assert!(
            said(json!({ "image": null }))
                .unwrap_err()
                .contains("has to be said")
        );
        assert!(
            said(json!({ "image": 7 }))
                .unwrap_err()
                .contains("is a text")
        );
        assert!(
            said(json!({ "image": "a", "speed": "warp" }))
                .unwrap_err()
                .contains("one of: slow, fast")
        );
        assert!(
            said(json!({ "image": "a", "verify": "yes" }))
                .unwrap_err()
                .contains("boolean")
        );
        assert!(
            said(json!({ "image": "a", "force": true }))
                .unwrap_err()
                .contains("not something")
        );
    }

    #[test]
    fn a_signature_is_over_exactly_these_bytes_and_nothing_else() {
        let secret = [7u8; 32];
        let public = crate::update::public_key(&secret);
        let bytes = b"the package".to_vec();
        let package = Package::of("serial", "0.1.0", &bytes);
        assert_eq!(
            String::from_utf8(package.signed_bytes()).unwrap(),
            format!(
                "pilottree extension package 1\nserial\n0.1.0\n11\n{}\n",
                package.sha256
            )
        );
        let signature = sign(&secret, &package);
        assert!(verify(&public, &package, &signature));
        assert!(package.matches(&bytes));
        assert!(!package.matches(b"the package."));

        // Another package, another version, another key, another kind of
        // signed thing: none of them passes.
        for other in [
            Package {
                id: "serial2".to_owned(),
                ..package.clone()
            },
            Package {
                version: "0.1.1".to_owned(),
                ..package.clone()
            },
            Package {
                size: 12,
                ..package.clone()
            },
            Package {
                sha256: "0".repeat(64),
                ..package.clone()
            },
        ] {
            assert!(!verify(&public, &other, &signature));
        }
        assert!(!verify(
            &crate::update::public_key(&[8u8; 32]),
            &package,
            &signature
        ));
        assert!(!verify(&public, &package, ""));
        let program = crate::update::Manifest {
            version: package.version.clone(),
            target: package.id.clone(),
            size: package.size,
            sha256: package.sha256.clone(),
        };
        assert!(!verify(
            &public,
            &package,
            &crate::update::sign(&secret, &program)
        ));
        // What could not be told apart once written down is never good.
        let odd = Package {
            id: "serial\n0.1.0".to_owned(),
            ..package.clone()
        };
        assert!(!verify(&public, &odd, &sign(&secret, &odd)));
    }

    #[test]
    fn what_a_module_writes_is_lines_to_show_and_one_end() {
        let (shown, end) = heard(
            "{\"log\":\"erasing\"}\nplain words\n{\"result\":{\"summary\":\"flashed\",\"output\":\"ok\"}}\n",
        );
        assert_eq!(shown, "erasing\nplain words\n");
        assert_eq!(end.unwrap().summary, "flashed");
        let (_, end) = heard("{\"log\":\"erasing\"}\n{\"error\":\"no device\"}\n");
        assert_eq!(end.unwrap_err(), "no device");
        let (shown, end) = heard("Traceback\n");
        assert_eq!(shown, "Traceback\n");
        assert!(end.unwrap_err().contains("without saying"));
        // The request, as a module reads it.
        let request = Request::Operate {
            pilottree: API,
            operation: "flash".to_owned(),
            node: Target {
                id: Uuid::nil(),
                name: "sensor-7".to_owned(),
                kind: "ext.serial.device".to_owned(),
                attrs: json!({ "port": "/dev/ttyUSB0" }),
            },
            params: Map::new(),
            asker: Asker {
                kind: "person".to_owned(),
                name: "olivia".to_owned(),
            },
        };
        let written = serde_json::to_value(&request).unwrap();
        assert_eq!(written["method"], "operate");
        assert_eq!(written["node"]["type"], "ext.serial.device");
        assert_eq!(
            serde_json::to_value(Request::Discover { pilottree: API }).unwrap(),
            json!({ "method": "discover", "pilottree": 1 })
        );
    }
}
