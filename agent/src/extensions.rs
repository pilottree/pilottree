//! Extension modules on this machine: programs someone else wrote, taken
//! from the server only when this machine's own configuration names the
//! key that signed them, and asked to do something only with a ticket
//! (SPEC §18).
//!
//! This is the other place — with [`crate::ops`] — where a machine
//! protects itself from its server:
//!
//! 1. a package is unpacked only after its bytes were checked against a
//!    signature of a key listed in `[extensions] signers` here — or, where
//!    the configuration says packages are placed by hand, only if a person
//!    put that very file on the machine;
//! 2. what a module's operation is — whether it only reads, whether an AI
//!    may be let do it — is read from the package that was signed, never
//!    from what the server says of it;
//! 3. a module runs as a Linux user of its own (`pt-x-<id>`, made by the
//!    privileged helper) where the machine has the helper: it reaches
//!    nothing of the agent's and nothing of anyone's session. Without the
//!    helper it runs as the agent's own user, and the server is told so.
//!
//! A module is started for each thing asked of it and ends with it: one
//! line in, lines out ([`pilottree_proto::extension`]). One thing at a
//! time for each module.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use data_encoding::BASE64;
use pilottree_proto::extension::{
    self, API, Asker, ExtensionRun, ExtensionSpec, ExtensionState, Found, MAX_PACKAGE, Manifest,
    Package, Request,
};
use pilottree_proto::message::Up;
use pilottree_proto::operation::{Action, ActorKind, OpResult, Outcome, Ticket};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::config::{AiCap, Config, Extensions, Isolation, Paths};
use crate::exec::{Cmd, Output, UserInfo};
use crate::helper::Runner;
use crate::identity::write_private;
use crate::ops::Refusal;

/// How much of a package is handed to its user at a time, as text.
const HANDED: usize = 1024 * 1024;
/// How long a module is given to say what it finds.
const DISCOVER_SECONDS: u64 = 60;

/// What the connection to the server hands to this module.
#[derive(Debug)]
pub enum Command {
    /// Every module that should be here.
    Extensions(Vec<ExtensionSpec>),
    Chunk {
        id: String,
        version: String,
        offset: u64,
        data: String,
        last: bool,
    },
    Unavailable {
        id: String,
        version: String,
    },
    Connected,
}

pub struct Handle {
    pub commands: mpsc::Sender<Command>,
    pub outbound: mpsc::Receiver<Up>,
    /// What the operations ask before and when they do one of a module's.
    pub modules: Modules,
}

fn refuse(code: &'static str, reason: impl Into<String>) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A module that is in place.
struct Installed {
    package: Package,
    /// Who signed it, and their signature: checked again whenever the
    /// agent starts, against what the configuration says then.
    spec: ExtensionSpec,
    manifest: Manifest,
    runner: Runner,
    user: UserInfo,
    /// Where its files are.
    at: PathBuf,
    /// One thing at a time.
    busy: tokio::sync::Mutex<()>,
    found: Mutex<Vec<Found>>,
}

/// What is kept between restarts: which packages are in place.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Kept {
    installed: Vec<(ExtensionSpec, Manifest)>,
}

struct Shared {
    config: Extensions,
    /// The agent's own: packages as they came, and the list of what is in place.
    dir: PathBuf,
    /// Through the helper, where modules get users of their own.
    helper: Option<PathBuf>,
    installed: Mutex<BTreeMap<String, Arc<Installed>>>,
}

/// The modules in place on this machine, as the operations see them.
#[derive(Clone)]
pub struct Modules(Arc<Shared>);

const BEGIN: &str = r#"rm -rf "$HOME/.incoming" && mkdir -p "$HOME/.incoming""#;
const APPEND: &str = r#"cat >> "$HOME/.incoming/package.b64""#;
const DECODE: &str = r#"set -e; cd "$HOME/.incoming"; base64 -d package.b64 > package; rm package.b64; sha256sum package | cut -c1-64"#;
const UNPACK: &str = r#"set -e; rm -rf "$HOME/$PT_V"; mkdir "$HOME/$PT_V"; tar -xzf "$HOME/.incoming/package" -C "$HOME/$PT_V" --no-same-owner; rm -rf "$HOME/.incoming"; cat "$HOME/$PT_V/extension.toml""#;
const REMOVE: &str = r#"rm -rf "$HOME/$PT_V" "$HOME/.incoming""#;
/// Ends everything the module's user has running. Never run as the
/// agent's own user.
const END_ALL: &str = "kill -KILL -1";

fn sh(script: &str) -> Cmd {
    Cmd::new(["/bin/sh", "-c", script])
}

/// The Linux user a module runs as, where it has one of its own.
#[must_use]
pub fn user_name(id: &str) -> String {
    format!("pt-x-{id}")
}

impl Shared {
    fn isolated(&self) -> bool {
        self.helper.is_some()
    }

    /// How a module's programs are run here, and where its files go.
    fn runner(&self, id: &str) -> Runner {
        match &self.helper {
            Some(socket) => Runner::Helper {
                socket: socket.clone(),
            },
            None => Runner::Direct {
                runtime_dir: self.dir.join("run"),
                home: Some(self.dir.join("modules").join(id)),
            },
        }
    }

    fn package_file(&self, package: &Package) -> PathBuf {
        self.dir
            .join(format!("{}-{}.tar.gz", package.id, package.version))
    }

    fn save(&self) {
        let kept = Kept {
            installed: locked(&self.installed)
                .values()
                .map(|module| (module.spec.clone(), module.manifest.clone()))
                .collect(),
        };
        let bytes = serde_json::to_vec(&kept).expect("always serialisable");
        if let Err(error) = write_private(&self.dir.join("installed.json"), &bytes) {
            tracing::error!(%error, "the list of modules in place could not be kept");
        }
    }

    /// Whether this machine will have a package at all, by its own
    /// configuration. Nothing the server says is believed here but which
    /// bytes it means.
    fn trusted(&self, spec: &ExtensionSpec) -> Result<(), Refusal> {
        if !spec.package.well_formed() {
            return Err(refuse("invalid", "that does not name a package"));
        }
        if self.config.placed_by_hand {
            // The person who put the file here vouched for it.
            return Ok(());
        }
        if !self.config.signers.contains(&spec.signer) {
            return Err(refuse(
                "untrusted_signer",
                "this machine's configuration does not list whoever signed the package",
            ));
        }
        let key = pilottree_proto::decode_key(&spec.signer)
            .ok_or_else(|| refuse("untrusted_signer", "the signer's key is not a key"))?;
        if !extension::verify(&key, &spec.package, &spec.signature) {
            return Err(refuse(
                "bad_signature",
                "the package's signature is not its signer's over this package",
            ));
        }
        Ok(())
    }

    /// Puts a package whose bytes were checked in place: handed to the
    /// module's user, unpacked by it, its own description read back.
    async fn install(&self, spec: &ExtensionSpec, bytes: &[u8]) -> Result<Arc<Installed>, String> {
        let package = &spec.package;
        if !package.matches(bytes) {
            return Err("the package is not the one that was named".to_owned());
        }
        let runner = self.runner(&package.id);
        let user = runner.ensure_user(&user_name(&package.id)).await?;
        let run = |script: &'static str, stdin: Option<String>| {
            let mut cmd = sh(script).env("PT_V", &package.version).timeout(120);
            cmd.stdin = stdin;
            let runner = &runner;
            let user = &user;
            async move {
                let output = runner.run(user, cmd).await?;
                if output.ok() {
                    Ok(output.stdout)
                } else {
                    Err(output.reason())
                }
            }
        };
        run(BEGIN, None).await?;
        let text = BASE64.encode(bytes);
        for chunk in text.as_bytes().chunks(HANDED) {
            let chunk = String::from_utf8_lossy(chunk).into_owned();
            run(APPEND, Some(chunk)).await?;
        }
        let arrived = run(DECODE, None).await?;
        if arrived.trim() != package.sha256 {
            return Err("the package did not arrive whole where the module runs".to_owned());
        }
        let manifest = run(UNPACK, None)
            .await
            .map_err(|reason| format!("the package could not be unpacked: {reason}"))?;
        let manifest: Manifest = toml::from_str(&manifest)
            .map_err(|error| format!("{}: {}", extension::MANIFEST_FILE, error.message()))?;
        if let Some(problem) = manifest.problems().first() {
            return Err(format!("{}: {problem}", extension::MANIFEST_FILE));
        }
        if manifest.extension.id != package.id || manifest.extension.version != package.version {
            return Err("the package is not of the module and version it was named as".to_owned());
        }
        Ok(Arc::new(Installed {
            at: user.home.join(&package.version),
            package: package.clone(),
            spec: spec.clone(),
            manifest,
            runner,
            user,
            busy: tokio::sync::Mutex::new(()),
            found: Mutex::default(),
        }))
    }

    async fn remove(&self, module: &Installed) {
        let _busy = module.busy.lock().await;
        let cmd = sh(REMOVE).env("PT_V", &module.package.version);
        if let Err(error) = module.runner.run(&module.user, cmd).await {
            tracing::warn!(module = %module.package.id, error, "a module's files could not be removed");
        }
        let _ = std::fs::remove_file(self.package_file(&module.package));
    }
}

/// The program and arguments a module is started with: what names a file
/// of the package made a whole path.
fn argv_of(manifest: &Manifest, at: &Path) -> Vec<String> {
    manifest
        .run
        .command
        .iter()
        .map(|arg| match arg.strip_prefix("./") {
            Some(file) => at.join(file).to_string_lossy().into_owned(),
            None => arg.clone(),
        })
        .collect()
}

impl Installed {
    /// Starts the module, tells it one thing, and returns what it wrote.
    /// `Err`: it was stopped, and why.
    async fn ask(
        &self,
        request: &Request,
        seconds: u64,
        isolated: bool,
        cancelled: oneshot::Receiver<String>,
    ) -> Result<Output, (Outcome, String)> {
        let _busy = self.busy.lock().await;
        let mut line = serde_json::to_string(request).expect("always serialisable");
        line.push('\n');
        let cmd = Cmd::new(argv_of(&self.manifest, &self.at))
            .cwd(&self.at)
            .env("PILOTTREE_EXTENSION", &self.package.id)
            .env("PILOTTREE_EXTENSION_VERSION", &self.package.version)
            .stdin(line)
            .timeout(seconds);
        if !isolated {
            // As the agent's own user: in a group of its own, so that all
            // it started can be ended and nothing else is.
            let mut env = BTreeMap::from([(
                "HOME".to_owned(),
                self.user.home.to_string_lossy().into_owned(),
            )]);
            env.extend(cmd.env.clone());
            let result = crate::ops::run_program(
                &cmd.argv,
                &self.at.to_string_lossy(),
                &env,
                cmd.stdin.as_deref().unwrap_or_default(),
                Duration::from_secs(seconds),
                cancelled,
            )
            .await;
            return match result.outcome {
                Outcome::Done => Ok(Output {
                    status: result.exit_code.unwrap_or(-1),
                    stdout: result.stdout,
                    stderr: result.stderr,
                }),
                outcome => Err((outcome, result.reason)),
            };
        }
        let started = std::time::Instant::now();
        tokio::select! {
            output = self.runner.run(&self.user, cmd) => match output {
                Ok(output) if output.status == -1 && started.elapsed().as_secs() >= seconds => {
                    // What it started may still be there.
                    let _ = self.runner.run(&self.user, sh(END_ALL)).await;
                    Err((
                        Outcome::TimedOut,
                        format!("it did not finish within {seconds} seconds and was stopped"),
                    ))
                }
                Ok(output) => Ok(output),
                Err(reason) => Err((Outcome::Failed, reason)),
            },
            reason = cancelled => {
                // Its user runs nothing but this.
                let _ = self.runner.run(&self.user, sh(END_ALL)).await;
                Err((Outcome::Cancelled, reason.unwrap_or_else(|_| "it was stopped".to_owned())))
            }
        }
    }
}

impl Modules {
    fn get(&self, id: &str) -> Option<Arc<Installed>> {
        locked(&self.0.installed).get(id).cloned()
    }

    /// This machine's own word on a ticket for one of a module's
    /// operations: whether the module is here, the operation is its, and
    /// its own description lets this asker do it.
    pub fn allowed(&self, ticket: &Ticket) -> Result<(), Refusal> {
        let no = |reason: String| Err(refuse("not_allowed_here", reason));
        let Action::Extension {
            extension,
            version,
            operation,
            target,
            params,
            timeout_seconds,
        } = &ticket.action
        else {
            return no("that is no operation of a module".to_owned());
        };
        let Some(module) = self.get(extension) else {
            return no(format!("the module `{extension}` is not on this machine"));
        };
        if module.package.version != *version {
            return no(format!(
                "this machine has version {} of `{extension}`, not {version}",
                module.package.version
            ));
        }
        let Some(declared) = module.manifest.operation(operation) else {
            return no(format!("`{extension}` has no operation `{operation}`"));
        };
        if ticket.capability != module.manifest.capability(operation) {
            return no(format!(
                "`{}` does not cover this operation",
                ticket.capability
            ));
        }
        if !declared.node_types.contains(&target.kind) {
            return no(format!(
                "`{operation}` is not done to a node of the kind `{}`",
                target.kind
            ));
        }
        match declared.told(params) {
            Ok(told) if told == *params => {}
            Ok(_) => return no("what the operation is told is not complete".to_owned()),
            Err(reason) => return no(reason),
        }
        if *timeout_seconds > declared.timeout_seconds {
            return no(format!(
                "`{operation}` is given at most {} seconds",
                declared.timeout_seconds
            ));
        }
        let reads = declared.class == "read";
        match ticket.actor.kind {
            ActorKind::Person => {}
            ActorKind::Ai if !declared.ai => {
                return no(format!(
                    "`{operation}` is not for an AI: the module says so"
                ));
            }
            ActorKind::Ai => match self.0.config.ai {
                AiCap::Full => {}
                AiCap::Off => {
                    return no(
                        "this machine's configuration lets no AI use a module here".to_owned()
                    );
                }
                AiCap::Read if !reads => {
                    return no(
                        "this machine's configuration lets an AI use only what reads, of a module"
                            .to_owned(),
                    );
                }
                AiCap::Approval if !reads && ticket.approved_by.is_none() => {
                    return no(
                        "this machine's configuration lets an AI change something through a module only with a person's approval"
                            .to_owned(),
                    );
                }
                AiCap::Read | AiCap::Approval => {}
            },
            ActorKind::Unknown => return no("the ticket does not say who asked".to_owned()),
        }
        Ok(())
    }

    /// Does one of a module's operations. The ticket was admitted.
    pub async fn operate(&self, ticket: &Ticket, cancelled: oneshot::Receiver<String>) -> OpResult {
        let failed = |reason: String| OpResult {
            outcome: Outcome::Failed,
            reason,
            ..OpResult::default()
        };
        let Action::Extension {
            extension,
            operation,
            target,
            params,
            timeout_seconds,
            ..
        } = &ticket.action
        else {
            return failed("that is no operation of a module".to_owned());
        };
        let Some(module) = self.get(extension) else {
            return failed(format!("the module `{extension}` is not on this machine"));
        };
        let request = Request::Operate {
            pilottree: API,
            operation: operation.clone(),
            node: target.clone(),
            params: params.clone(),
            asker: Asker {
                kind: if ticket.actor.kind == ActorKind::Ai {
                    "ai"
                } else {
                    "person"
                }
                .to_owned(),
                name: ticket.actor.username.clone(),
            },
        };
        let seconds = u64::from(*timeout_seconds);
        let output = match module
            .ask(&request, seconds, self.0.isolated(), cancelled)
            .await
        {
            Ok(output) => output,
            Err((outcome, reason)) => {
                return OpResult {
                    outcome,
                    reason,
                    ..OpResult::default()
                };
            }
        };
        let (shown, end) = extension::heard(&output.stdout);
        match end {
            Ok(done) => OpResult {
                outcome: Outcome::Done,
                exit_code: Some(output.status),
                reason: done.summary,
                stdout: format!("{shown}{}", done.output),
                stderr: output.stderr,
                ..OpResult::default()
            },
            Err(reason) => OpResult {
                outcome: Outcome::Failed,
                exit_code: Some(output.status),
                reason,
                stdout: shown,
                stderr: output.stderr,
                ..OpResult::default()
            },
        }
    }
}

/// A package on its way here.
struct Coming {
    spec: ExtensionSpec,
    bytes: Vec<u8>,
}

struct Inner {
    modules: Modules,
    out: mpsc::Sender<Up>,
    /// What the server last said should be here, and how each is.
    wanted: Vec<ExtensionSpec>,
    states: BTreeMap<String, ExtensionState>,
    coming: Option<Coming>,
    /// A module has just been put in place: it is asked what it finds.
    look_now: bool,
}

impl Inner {
    fn shared(&self) -> &Shared {
        &self.modules.0
    }

    fn state(&mut self, spec: &ExtensionSpec, state: ExtensionRun, code: &str, error: String) {
        let package = &spec.package;
        let isolated = self.shared().isolated();
        if state != ExtensionRun::Ready && state != ExtensionRun::Fetching {
            tracing::warn!(module = %package.id, version = %package.version, code, error, "a module is not taken");
        }
        self.states.insert(
            package.id.clone(),
            ExtensionState {
                id: package.id.clone(),
                version: package.version.clone(),
                state,
                code: code.to_owned(),
                error,
                isolated,
                found: Vec::new(),
            },
        );
    }

    async fn report(&self) {
        let mut extensions: Vec<ExtensionState> = self.states.values().cloned().collect();
        for state in &mut extensions {
            if let Some(module) = self.modules.get(&state.id) {
                state.found = locked(&module.found).clone();
            }
        }
        let _ = self.out.send(Up::Extensions { extensions }).await;
    }

    async fn put_in_place(&mut self, spec: &ExtensionSpec, bytes: &[u8]) {
        match self.shared().install(spec, bytes).await {
            Ok(module) => {
                tracing::info!(
                    module = %spec.package.id, version = %spec.package.version,
                    isolated = self.shared().isolated(), "a module is in place"
                );
                let earlier =
                    locked(&self.shared().installed).insert(spec.package.id.clone(), module);
                if let Some(earlier) = earlier.filter(|earlier| earlier.package != spec.package) {
                    self.shared().remove(&earlier).await;
                }
                self.shared().save();
                self.look_now = true;
                self.state(spec, ExtensionRun::Ready, "", String::new());
            }
            Err(reason) => self.state(spec, ExtensionRun::Failed, "failed", reason),
        }
    }

    /// Brings what is here to what the server says should be — as far as
    /// this machine's own configuration lets it.
    async fn settle(&mut self) {
        let wanted = self.wanted.clone();
        self.states
            .retain(|id, _| wanted.iter().any(|spec| spec.package.id == *id));
        // What is no longer wanted is no longer asked anything, and goes.
        let gone: Vec<Arc<Installed>> = {
            let mut installed = locked(&self.shared().installed);
            let ids: Vec<String> = installed
                .keys()
                .filter(|id| !wanted.iter().any(|spec| spec.package.id == **id))
                .cloned()
                .collect();
            ids.iter().filter_map(|id| installed.remove(id)).collect()
        };
        for module in &gone {
            self.shared().remove(module).await;
        }
        if !gone.is_empty() {
            self.shared().save();
        }
        for spec in &wanted {
            let package = &spec.package;
            if let Err(refusal) = self.shared().trusted(spec) {
                // One that was in place is no longer trusted: it goes.
                let was = locked(&self.shared().installed).remove(&package.id);
                if let Some(module) = was {
                    self.shared().remove(&module).await;
                    self.shared().save();
                }
                self.state(spec, ExtensionRun::Refused, refusal.code, refusal.reason);
                continue;
            }
            if self
                .modules
                .get(&package.id)
                .is_some_and(|module| module.package == *package)
            {
                self.state(spec, ExtensionRun::Ready, "", String::new());
                continue;
            }
            let file = self.shared().package_file(package);
            match std::fs::read(&file) {
                Ok(bytes) if package.matches(&bytes) => self.put_in_place(spec, &bytes).await,
                _ if self.shared().config.placed_by_hand => self.state(
                    spec,
                    ExtensionRun::Refused,
                    "not_placed",
                    format!(
                        "this machine takes no package from the server: someone has to put this very one at {}",
                        file.display()
                    ),
                ),
                _ => {
                    if self.coming.as_ref().is_none_or(|coming| coming.spec != *spec) {
                        self.state(spec, ExtensionRun::Fetching, "", String::new());
                    }
                }
            }
        }
        self.fetch_next().await;
        self.report().await;
    }

    /// Asks for the next package that is waiting to be fetched, one at a time.
    async fn fetch_next(&mut self) {
        if self.coming.as_ref().is_some_and(|coming| {
            self.states
                .get(&coming.spec.package.id)
                .is_some_and(|state| state.state == ExtensionRun::Fetching)
                && self.wanted.contains(&coming.spec)
        }) {
            return;
        }
        self.coming = self
            .wanted
            .iter()
            .find(|spec| {
                self.states.get(&spec.package.id).is_some_and(|state| {
                    state.state == ExtensionRun::Fetching && state.version == spec.package.version
                })
            })
            .map(|spec| Coming {
                spec: spec.clone(),
                bytes: Vec::new(),
            });
        if let Some(coming) = &self.coming {
            let package = &coming.spec.package;
            let _ = self
                .out
                .send(Up::FetchExtension {
                    id: package.id.clone(),
                    version: package.version.clone(),
                    offset: 0,
                })
                .await;
        }
    }

    async fn chunk(&mut self, id: &str, version: &str, offset: u64, data: &str, last: bool) {
        let Some(coming) = self.coming.as_mut().filter(|coming| {
            coming.spec.package.id == id && coming.spec.package.version == version
        }) else {
            return;
        };
        let spec = coming.spec.clone();
        let fault = match BASE64.decode(data.as_bytes()) {
            _ if offset != coming.bytes.len() as u64 => Some("a piece came out of order"),
            Err(_) => Some("a piece could not be read"),
            Ok(bytes) => {
                coming.bytes.extend_from_slice(&bytes);
                let size = coming.bytes.len() as u64;
                (size > spec.package.size.min(MAX_PACKAGE) || last && size != spec.package.size)
                    .then_some("it is not as long as it was said to be")
            }
        };
        if let Some(fault) = fault {
            self.coming = None;
            self.state(
                &spec,
                ExtensionRun::Failed,
                "failed",
                format!("the package could not be fetched: {fault}"),
            );
        } else if last {
            let bytes = self
                .coming
                .take()
                .map(|coming| coming.bytes)
                .unwrap_or_default();
            // Checked before anything is done with it: these exact bytes
            // are what the signature this machine trusted was over.
            if spec.package.matches(&bytes) {
                let file = self.shared().package_file(&spec.package);
                if let Err(error) = write_private(&file, &bytes) {
                    tracing::warn!(%error, "a package could not be kept");
                }
                self.put_in_place(&spec, &bytes).await;
            } else {
                self.state(
                    &spec,
                    ExtensionRun::Failed,
                    "failed",
                    "what came is not the package that was signed".to_owned(),
                );
            }
        } else {
            let offset = self
                .coming
                .as_ref()
                .map_or(0, |coming| coming.bytes.len() as u64);
            let _ = self
                .out
                .send(Up::FetchExtension {
                    id: id.to_owned(),
                    version: version.to_owned(),
                    offset,
                })
                .await;
            return;
        }
        self.fetch_next().await;
        self.report().await;
    }

    /// Asks every module that looks for things what it finds. Returns
    /// whether anything is different.
    async fn discover(&self) -> bool {
        let modules: Vec<Arc<Installed>> =
            locked(&self.shared().installed).values().cloned().collect();
        let mut changed = false;
        for module in modules {
            if module.manifest.discovery.every_minutes == 0 {
                continue;
            }
            let (_keep, never) = oneshot::channel();
            let request = Request::Discover { pilottree: API };
            let found = match module
                .ask(&request, DISCOVER_SECONDS, self.shared().isolated(), never)
                .await
            {
                Ok(output) => match extension::heard(&output.stdout).1 {
                    Ok(done) => done.items,
                    Err(reason) => {
                        tracing::warn!(module = %module.package.id, reason, "a module could not say what it finds");
                        continue;
                    }
                },
                Err((_, reason)) => {
                    tracing::warn!(module = %module.package.id, reason, "a module could not say what it finds");
                    continue;
                }
            };
            // Only kinds of its own, and not without end.
            let prefix = module.manifest.prefix();
            let mut found: Vec<Found> = found
                .into_iter()
                .filter(|item| item.kind.starts_with(&prefix) && !item.key.is_empty())
                .take(500)
                .collect();
            found.sort_by(|a, b| a.key.cmp(&b.key));
            let mut kept = locked(&module.found);
            if *kept != found {
                *kept = found;
                changed = true;
            }
        }
        changed
    }

    /// What was in place when the agent last ran is in place still: its
    /// files are where they were, and its description was kept.
    async fn restore(&self) {
        let kept: Kept = std::fs::read(self.shared().dir.join("installed.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        for (spec, manifest) in kept.installed {
            let package = spec.package.clone();
            let runner = self.shared().runner(&package.id);
            let user = match runner.ensure_user(&user_name(&package.id)).await {
                Ok(user) => user,
                Err(error) => {
                    tracing::warn!(module = %package.id, error, "a module that was in place cannot be run any more");
                    continue;
                }
            };
            let module = Installed {
                at: user.home.join(&package.version),
                package,
                spec,
                manifest,
                runner,
                user,
                busy: tokio::sync::Mutex::new(()),
                found: Mutex::default(),
            };
            // Whoever signed it may have been taken off this machine's
            // list since: then it is not run again, and goes.
            if let Err(refusal) = self.shared().trusted(&module.spec) {
                tracing::warn!(module = %module.package.id, reason = %refusal.reason, "a module that was in place is no longer trusted here");
                self.shared().remove(&module).await;
                continue;
            }
            locked(&self.shared().installed).insert(module.package.id.clone(), Arc::new(module));
        }
        self.shared().save();
    }

    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        self.restore().await;
        let mut look = tokio::time::interval(Duration::from_secs(60));
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut minutes = 0u32;
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    None => return,
                    Some(Command::Extensions(wanted)) => {
                        self.wanted = wanted;
                        self.look_now = true;
                        self.settle().await;
                    }
                    Some(Command::Chunk { id, version, offset, data, last }) => {
                        self.chunk(&id, &version, offset, &data, last).await;
                    }
                    Some(Command::Unavailable { id, version }) => {
                        let spec = self.coming.take_if(|coming| {
                            coming.spec.package.id == id && coming.spec.package.version == version
                        });
                        if let Some(coming) = spec {
                            self.state(&coming.spec, ExtensionRun::Failed, "failed", "the server no longer has the package".to_owned());
                            self.fetch_next().await;
                            self.report().await;
                        }
                    }
                    // A package half fetched when the connection went is
                    // asked for again from the start.
                    Some(Command::Connected) => self.coming = None,
                },
                _ = look.tick() => {
                    minutes = minutes.wrapping_add(1);
                    let due = locked(&self.shared().installed).values().any(|module| {
                        let every = module.manifest.discovery.every_minutes;
                        every > 0 && minutes.is_multiple_of(every)
                    });
                    self.look_now |= due;
                }
            }
            if std::mem::take(&mut self.look_now) && self.discover().await {
                self.report().await;
            }
        }
    }
}

/// Starts looking after extension modules, if this machine takes any.
#[must_use]
pub fn start(config: &Config, paths: &Paths) -> Option<Handle> {
    if !config.runs_extensions() {
        return None;
    }
    let dir = paths.state.join("extensions");
    if let Err(error) = std::fs::create_dir_all(&dir) {
        tracing::error!(%error, dir = %dir.display(), "the directory for modules could not be made");
    }
    let helper = (config.sessions.isolation == Isolation::Users
        && config.sessions.helper_socket.exists())
    .then(|| config.sessions.helper_socket.clone());
    let shared = Arc::new(Shared {
        config: config.extensions.clone(),
        dir,
        helper,
        installed: Mutex::default(),
    });
    let modules = Modules(shared);
    let (commands, received) = mpsc::channel(64);
    let (out, outbound) = mpsc::channel(64);
    let inner = Inner {
        modules: modules.clone(),
        out,
        wanted: Vec::new(),
        states: BTreeMap::new(),
        coming: None,
        look_now: false,
    };
    tokio::spawn(inner.run(received));
    Some(Handle {
        commands,
        outbound,
        modules,
    })
}

#[cfg(test)]
mod tests;
