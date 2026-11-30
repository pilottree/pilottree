//! Turns: recording what each round of a session's conversation did.
//!
//! A runtime's adapter turns what the runtime tells its hooks into
//! [`Event`]s, PilotTree's own; everything from here on knows only those.
//! One turn runs from an instruction to the AI stopping. While it is open
//! it is kept in a journal on disk, so that an agent restarted in the
//! middle of one does not lose it. When it ends, everything changed in the
//! working directory is committed, the record is put together, and it is
//! kept in the outbox until the server says it has it.
//!
//! What a session's events lead to happens one at a time and in the order
//! they came: each session has a worker of its own.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pilottree_proto::message::{Up, revert_key, turn_key};
use pilottree_proto::turn::{CATEGORIES, MAX_STEPS, Revert, Reverted, Step, TurnRecord, one_line};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::mask::mask_text;
use super::{Inner, locked, workspace};

/// The most records kept for a server that never says it has them.
const MAX_OUTBOX: usize = 2000;

/// What a runtime says happened, in PilotTree's own words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    /// The runtime started, or took a conversation up again.
    Started {
        #[serde(default)]
        model: String,
    },
    /// A person sent an instruction: a turn begins.
    Prompt {
        #[serde(default)]
        text: String,
    },
    /// The AI used a tool. `id`: the runtime's own name for this use,
    /// where it gives one.
    Step {
        step: Step,
        #[serde(default)]
        id: String,
    },
    /// After the machine let a tool be used, the runtime itself came
    /// between the tool and its running: it is having its person asked
    /// (`how` is `ask`), or a check of its own refused it (`deny`, and
    /// `why`). Without this, a tool its person said no to would look like
    /// one that was allowed and never heard of again.
    Held {
        step: Step,
        #[serde(default)]
        id: String,
        how: String,
        #[serde(default)]
        why: String,
    },
    /// The AI stopped: the turn is done.
    Stop {
        #[serde(default)]
        said: String,
    },
    /// The turn ended because the runtime could not go on.
    Failed {
        #[serde(default)]
        error: String,
        #[serde(default)]
        said: String,
    },
    /// The runtime is ending.
    Ended,
}

/// A turn that has not ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Open {
    id: Uuid,
    number: u32,
    #[serde(with = "time::serde::rfc3339::option")]
    started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    last_at: Option<OffsetDateTime>,
    prompt: String,
    title: String,
    category: String,
    /// The commit the working directory was at when it began.
    base: String,
    #[serde(skip)]
    steps: Vec<Step>,
    steps_dropped: u32,
    /// The steps the runtime asked about and has said nothing of since:
    /// where each is among `steps`, and the runtime's name for it.
    #[serde(skip)]
    asked: Vec<(usize, String)>,
}

/// One line of a session's journal.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "j", rename_all = "snake_case")]
enum Line {
    Model {
        model: String,
    },
    Open {
        turn: Open,
    },
    /// A tool is about to be used: written before the runtime is answered.
    Asked {
        step: Step,
        #[serde(default)]
        id: String,
    },
    Step {
        step: Step,
        #[serde(default)]
        id: String,
    },
    /// The runtime itself came between a tool and its running.
    Held {
        step: Step,
        #[serde(default)]
        id: String,
        how: String,
        #[serde(default)]
        why: String,
    },
    Describe {
        title: String,
        category: String,
    },
}

/// What is known of a session's turns between restarts of the agent.
struct Journal {
    path: PathBuf,
}

impl Journal {
    fn new(dir: &Path, session: Uuid) -> Self {
        Self {
            path: dir.join(format!("{}.jsonl", session.simple())),
        }
    }

    /// The model last named, and the turn that was open, if one was.
    fn load(&self) -> (String, Option<Open>) {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let mut model = String::new();
        let mut open: Option<Open> = None;
        for line in text.lines() {
            // A line cut short by a crash is the last one, and is let go.
            let Ok(line) = serde_json::from_str::<Line>(line) else {
                continue;
            };
            match line {
                Line::Model { model: named } => model = named,
                Line::Open { turn } => open = Some(turn),
                Line::Asked { step, id } => {
                    if let Some(open) = &mut open {
                        open.ask(step, &id);
                    }
                }
                Line::Step { step, id } => {
                    if let Some(open) = &mut open {
                        open.take(step, &id);
                    }
                }
                Line::Held { step, id, how, why } => {
                    if let Some(open) = &mut open {
                        open.hold(&step, &id, &how, &why);
                    }
                }
                Line::Describe { title, category } => {
                    if let Some(open) = &mut open {
                        open.title = title;
                        open.category = category;
                    }
                }
            }
        }
        (model, open)
    }

    fn append(&self, line: &Line) {
        let written = (|| {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            let mut text = serde_json::to_vec(line).expect("always serialisable");
            text.push(b'\n');
            file.write_all(&text)
        })();
        if let Err(error) = written {
            tracing::warn!(path = %self.path.display(), %error, "a turn's journal could not be written");
        }
    }

    /// Nothing is open any more: only the model is remembered.
    fn reset(&self, model: &str) {
        let _ = std::fs::remove_file(&self.path);
        if !model.is_empty() {
            self.append(&Line::Model {
                model: model.to_owned(),
            });
        }
    }
}

impl Open {
    /// A tool is about to be used. It is a step from now on, of which
    /// nothing more is known until the runtime says how it went.
    fn ask(&mut self, step: Step, id: &str) {
        self.last_at = step.at.or(self.last_at);
        if self.steps.len() >= MAX_STEPS {
            self.steps_dropped = self.steps_dropped.saturating_add(1);
        } else {
            self.asked.push((self.steps.len(), id.to_owned()));
            self.steps.push(step);
        }
    }

    /// A tool was used. Where the runtime asked about this use before, it
    /// is that step, now finished: found by the runtime's name for the
    /// use, or, from a runtime that gives none, by its being the same tool
    /// on the same thing.
    fn take(&mut self, mut step: Step, id: &str) {
        self.last_at = step.at.or(self.last_at);
        let before = self.asked.iter().position(|(n, asked)| {
            if id.is_empty() || asked.is_empty() {
                let was = &self.steps[*n];
                // One that was refused did not run: this is not it.
                was.asked != "deny" && was.tool == step.tool && was.target == step.target
            } else {
                asked == id
            }
        });
        if let Some(before) = before {
            let (n, _) = self.asked.remove(before);
            let was = &self.steps[n];
            step.asked.clone_from(&was.asked);
            // When it began is when it was asked about.
            step.at = was.at.or(step.at);
            step.unfinished = false;
            self.steps[n] = step;
        } else if self.steps.len() >= MAX_STEPS {
            self.steps_dropped = self.steps_dropped.saturating_add(1);
        } else {
            self.steps.push(step);
        }
    }

    /// The runtime itself came between a tool the machine let it use and
    /// its running: its person is being asked, or a check of its own
    /// refused it. The step says so from now on, and is still waited for
    /// — its person may say yes. Found as a tool that is done is found;
    /// only a step the machine allowed can be one, and whether there was.
    fn hold(&mut self, step: &Step, id: &str, how: &str, why: &str) -> bool {
        if how != "ask" && how != "deny" {
            return false;
        }
        let held = self.asked.iter().find(|(n, asked)| {
            let was = &self.steps[*n];
            was.asked == "allow"
                && if id.is_empty() || asked.is_empty() {
                    was.tool == step.tool && was.target == step.target
                } else {
                    asked == id
                }
        });
        let Some(&(n, _)) = held else {
            return false;
        };
        how.clone_into(&mut self.steps[n].asked);
        if !why.is_empty() {
            why.clone_into(&mut self.steps[n].output);
        }
        self.steps[n].bound();
        true
    }
}

/// What is sent to the server again and again until it says it is kept:
/// one file a message.
pub(super) struct Outbox {
    dir: PathBuf,
}

impl Outbox {
    fn file(&self, key: &str) -> PathBuf {
        let name: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{name}.json"))
    }

    pub(super) fn put(&self, key: &str, message: &Up) {
        let written = (|| {
            std::fs::create_dir_all(&self.dir)?;
            let path = self.file(key);
            let partial = path.with_extension("part");
            std::fs::write(&partial, message.encode())?;
            std::fs::rename(&partial, &path)
        })();
        if let Err(error) = written {
            tracing::error!(key, %error, "what is to be sent to the server could not be kept");
        }
    }

    pub(super) fn remove(&self, key: &str) {
        let _ = std::fs::remove_file(self.file(key));
    }

    /// Everything waiting, oldest first. Beyond the most that is kept, the
    /// oldest are let go.
    pub(super) fn all(&self) -> Vec<Up> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .filter_map(|path| {
                let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
                Some((modified, path))
            })
            .collect();
        files.sort();
        if files.len() > MAX_OUTBOX {
            for (_, path) in files.drain(..files.len() - MAX_OUTBOX) {
                let _ = std::fs::remove_file(path);
            }
        }
        files
            .into_iter()
            .filter_map(|(_, path)| Up::decode(&std::fs::read(path).ok()?).ok())
            .filter(|message| !matches!(message, Up::Unknown))
            .collect()
    }
}

/// Something for a session's worker to do, in its turn.
pub(super) enum Job {
    /// What the runtime said; `done` is told when it has been taken in.
    Event(Event, Option<oneshot::Sender<()>>),
    /// The runtime waits for its person without having said a turn ended:
    /// the turn was interrupted.
    Waiting,
    /// The runtime is not running any more.
    Gone,
    /// The runtime asked whether it may use a tool, and was answered: the
    /// step, and the runtime's own name for this use.
    Asked(Step, String),
    /// The AI says what the turn is for.
    Describe {
        title: String,
        category: String,
        answer: oneshot::Sender<Result<(), String>>,
    },
    Revert(Revert),
}

pub(super) struct Recorder {
    dir: PathBuf,
    pub(super) outbox: Outbox,
    workers: Mutex<HashMap<Uuid, mpsc::UnboundedSender<Job>>>,
    /// The sessions with a turn open.
    open: Mutex<HashSet<Uuid>>,
}

impl Recorder {
    pub(super) fn new(state: &Path) -> Self {
        let dir = state.join("turns");
        // The turns that were open when the agent last stopped.
        let open = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let path = entry.path();
                let id = Uuid::parse_str(path.file_stem()?.to_str()?).ok()?;
                let journal = Journal { path };
                journal.load().1.map(|_| id)
            })
            .collect();
        Self {
            dir,
            outbox: Outbox {
                dir: state.join("outbox"),
            },
            workers: Mutex::default(),
            open: Mutex::new(open),
        }
    }

    pub(super) fn has_open(&self, session: Uuid) -> bool {
        locked(&self.open).contains(&session)
    }

    /// A session's files are gone: so is what was known of its turns.
    pub(super) fn forget(&self, session: Uuid) {
        locked(&self.workers).remove(&session);
        locked(&self.open).remove(&session);
        let _ = std::fs::remove_file(Journal::new(&self.dir, session).path);
    }
}

/// The message of the commit made for a turn: what it was for, and the
/// marks by which the history and the timeline find each other.
fn commit_message(headline: &str, session: Uuid, user: &str, mark: (&str, Uuid)) -> String {
    format!(
        "{headline}\n\nPilotTree-Session: {session}\n{}: {}\nPilotTree-User: {user}\n",
        mark.0, mark.1
    )
}

impl Inner {
    /// Hands a session's worker something to do.
    pub(super) fn record(self: &Arc<Self>, session: Uuid, job: Job) {
        let mut workers = locked(&self.turns.workers);
        let mut job = Some(job);
        for _ in 0..2 {
            let sender = workers.entry(session).or_insert_with(|| {
                let (sender, jobs) = mpsc::unbounded_channel();
                tokio::spawn(work(Arc::clone(self), session, jobs));
                sender
            });
            match sender.send(job.take().expect("sent at most once")) {
                Ok(()) => return,
                // Its worker is gone: a new one takes it.
                Err(mpsc::error::SendError(unsent)) => {
                    job = Some(unsent);
                    workers.remove(&session);
                }
            }
        }
    }

    fn masked(&self, session: Uuid, text: &str) -> String {
        let masks = locked(&self.live)
            .get(&session)
            .map(|live| live.masks.clone())
            .unwrap_or_default();
        mask_text(&masks, text)
    }

    /// Sends everything that waits for the server to say it has it.
    pub(super) async fn resend(&self) {
        for message in self.turns.outbox.all() {
            if self.out.send(message).await.is_err() {
                return;
            }
        }
    }

    /// Ends a turn: commits what it changed, puts its record together and
    /// keeps that until the server has it.
    async fn close(
        &self,
        session: Uuid,
        open: Open,
        outcome: &str,
        detail: &str,
        said: &str,
        model: &str,
    ) {
        let entry = locked(&self.book).sessions.get(&session).cloned();
        let now = OffsetDateTime::now_utc();
        let started_at = open.started_at.unwrap_or(now);
        // A turn nobody saw end, ended when it was last heard of.
        let ended_at = if outcome == "interrupted" {
            open.last_at.unwrap_or(started_at)
        } else {
            now
        };
        let title = one_line(&self.masked(session, &open.title));
        let changes = match &entry {
            Some(entry) if entry.spec.repository.is_some() => match &entry.user {
                Some(user) => {
                    let dir = workspace::dir_of(&user.home, session);
                    let headline = if title.is_empty() {
                        format!("Turn {} of {}", open.number, one_line(&entry.spec.name))
                    } else {
                        format!("Turn {}: {title}", open.number)
                    };
                    let message = commit_message(
                        &headline,
                        session,
                        &entry.spec.user,
                        ("PilotTree-Turn", open.id),
                    );
                    Some(
                        workspace::turn_changes(
                            &self.runner,
                            user,
                            &dir,
                            entry.spec.author.as_ref(),
                            &open.base,
                            &message,
                        )
                        .await,
                    )
                }
                None => None,
            },
            _ => None,
        };
        let mut record = TurnRecord {
            id: open.id,
            session,
            number: open.number,
            started_at,
            ended_at,
            outcome: outcome.to_owned(),
            detail: self.masked(session, detail),
            model: model.to_owned(),
            prompt: open.prompt,
            title,
            category: open.category,
            said: self.masked(session, said),
            steps: open.steps,
            steps_dropped: open.steps_dropped,
            changes,
        };
        if let Some(changes) = &mut record.changes {
            changes.patch = self.masked(session, &changes.patch);
        }
        record.bound();
        tracing::info!(%session, turn = %record.id, outcome, "a turn ended");
        let message = Up::Turn {
            record: Box::new(record),
        };
        self.turns.outbox.put(&turn_key(open.id), &message);
        self.send(message).await;
    }

    /// Begins a turn: what lies in the working directory from before it —
    /// changes a person made beside the AI — is committed apart, so that
    /// the turn's own commit holds the turn's own changes.
    async fn open(&self, session: Uuid, prompt: &str) -> Open {
        let entry = locked(&self.book).sessions.get(&session).cloned();
        let mut base = String::new();
        if let Some(entry) = &entry
            && entry.spec.repository.is_some()
            && let Some(user) = &entry.user
        {
            let dir = workspace::dir_of(&user.home, session);
            let message = commit_message(
                "Changes made outside a turn",
                session,
                &entry.spec.user,
                ("PilotTree-Before-Turn", session),
            );
            let _ = workspace::commit_all(
                &self.runner,
                user,
                &dir,
                entry.spec.author.as_ref(),
                &message,
            )
            .await;
            base = workspace::head(&self.runner, user, &dir).await;
        }
        let mut number = 0;
        self.edit(session, |entry| {
            entry.turns = entry.turns.saturating_add(1);
            number = entry.turns;
        });
        let now = OffsetDateTime::now_utc();
        Open {
            id: Uuid::new_v4(),
            number,
            started_at: Some(now),
            last_at: Some(now),
            prompt: self.masked(session, prompt),
            base,
            ..Open::default()
        }
    }

    async fn undo(&self, session: Uuid, busy: bool, asked: &Revert) -> Result<String, String> {
        if busy {
            return Err(
                "the AI is in the middle of a turn in this session; wait until it has stopped"
                    .to_owned(),
            );
        }
        let entry = locked(&self.book)
            .sessions
            .get(&session)
            .cloned()
            .ok_or("this machine does not know the session")?;
        if entry.spec.repository.is_none() {
            return Err("the session has no repository: there is nothing to undo".to_owned());
        }
        let user = entry
            .user
            .as_ref()
            .ok_or("the session was never started on this machine")?;
        let dir = workspace::dir_of(&user.home, session);
        let title = one_line(&asked.title);
        let headline = if title.is_empty() {
            format!("Undo turn {}", asked.number)
        } else {
            format!("Undo turn {}: {title}", asked.number)
        };
        let message = commit_message(
            &headline,
            session,
            &entry.spec.user,
            ("PilotTree-Undoes", asked.turn),
        );
        workspace::revert(
            &self.runner,
            user,
            &dir,
            entry.spec.author.as_ref(),
            asked,
            &message,
        )
        .await
    }
}

/// One session's turns, in the order things happen.
async fn work(inner: Arc<Inner>, session: Uuid, mut jobs: mpsc::UnboundedReceiver<Job>) {
    let journal = Journal::new(&inner.turns.dir, session);
    let (mut model, mut open) = journal.load();
    let mark = |is_open: bool| {
        let mut set = locked(&inner.turns.open);
        if is_open {
            set.insert(session);
        } else {
            set.remove(&session);
        }
    };
    while let Some(job) = jobs.recv().await {
        // Nothing of a session is recorded before it is known what must
        // not be: an agent started anew reads that again first. (Should it
        // never come to be known, the record is made all the same.)
        if super::known_masks(&inner.live, session).await.is_none() {
            tracing::warn!(%session, "a turn is recorded without knowing what the session must not show");
        }
        match job {
            Job::Event(event, done) => {
                match event {
                    Event::Started { model: named } => {
                        if !named.is_empty() && named != model {
                            model = pilottree_proto::turn::clip(&named, 128).to_owned();
                            journal.append(&Line::Model {
                                model: model.clone(),
                            });
                        }
                    }
                    Event::Prompt { text } => {
                        // The one before never said it ended.
                        if let Some(earlier) = open.take() {
                            inner
                                .close(session, earlier, "interrupted", "", "", &model)
                                .await;
                            journal.reset(&model);
                        }
                        let begun = inner.open(session, &text).await;
                        journal.append(&Line::Open {
                            turn: begun.clone(),
                        });
                        open = Some(begun);
                        mark(true);
                    }
                    Event::Step { mut step, id } => {
                        step.target = inner.masked(session, &step.target);
                        step.output = inner.masked(session, &step.output);
                        // What the machine answered is the machine's to
                        // say, not the runtime's.
                        step.asked.clear();
                        step.unfinished = false;
                        step.bound();
                        if step.at.is_none() {
                            step.at = Some(OffsetDateTime::now_utc());
                        }
                        if open.is_none() {
                            // A runtime that does not say when an
                            // instruction came, or an agent that was not
                            // there to hear it.
                            let begun = inner.open(session, "").await;
                            journal.append(&Line::Open {
                                turn: begun.clone(),
                            });
                            open = Some(begun);
                            mark(true);
                        }
                        journal.append(&Line::Step {
                            step: step.clone(),
                            id: id.clone(),
                        });
                        if let Some(open) = &mut open {
                            open.take(step, &id);
                        }
                    }
                    Event::Held {
                        mut step,
                        id,
                        how,
                        why,
                    } => {
                        // As the step was kept when it was asked about:
                        // it is by that it is found.
                        step.target = inner.masked(session, &step.target);
                        step.bound();
                        let why = inner.masked(session, &why);
                        if let Some(open) = &mut open
                            && open.hold(&step, &id, &how, &why)
                        {
                            journal.append(&Line::Held { step, id, how, why });
                        }
                    }
                    Event::Stop { said } => {
                        if let Some(ended) = open.take() {
                            inner.close(session, ended, "done", "", &said, &model).await;
                            journal.reset(&model);
                            mark(false);
                        }
                    }
                    Event::Failed { error, said } => {
                        if let Some(ended) = open.take() {
                            inner
                                .close(session, ended, "failed", &error, &said, &model)
                                .await;
                            journal.reset(&model);
                            mark(false);
                        }
                    }
                    Event::Ended => {
                        if let Some(ended) = open.take() {
                            inner
                                .close(session, ended, "interrupted", "", "", &model)
                                .await;
                            journal.reset(&model);
                            mark(false);
                        }
                    }
                }
                if let Some(done) = done {
                    let _ = done.send(());
                }
            }
            Job::Asked(mut step, id) => {
                step.target = inner.masked(session, &step.target);
                step.output.clear();
                (step.ok, step.exit, step.millis) = (None, None, None);
                step.unfinished = true;
                step.bound();
                step.at = Some(OffsetDateTime::now_utc());
                if open.is_none() {
                    let begun = inner.open(session, "").await;
                    journal.append(&Line::Open {
                        turn: begun.clone(),
                    });
                    open = Some(begun);
                    mark(true);
                }
                journal.append(&Line::Asked {
                    step: step.clone(),
                    id: id.clone(),
                });
                if let Some(open) = &mut open {
                    open.ask(step, &id);
                }
            }
            Job::Waiting | Job::Gone => {
                if let Some(ended) = open.take() {
                    inner
                        .close(session, ended, "interrupted", "", "", &model)
                        .await;
                    journal.reset(&model);
                    mark(false);
                }
            }
            Job::Describe {
                title,
                category,
                answer,
            } => {
                let title = one_line(&title);
                let said = match &mut open {
                    None => Err("no turn is open in this session".to_owned()),
                    Some(_) if title.is_empty() => Err("a title is one line of text".to_owned()),
                    Some(_) if !CATEGORIES.contains(&category.as_str()) => {
                        Err(format!("the category is one of: {}", CATEGORIES.join(", ")))
                    }
                    Some(open) => {
                        open.title.clone_from(&title);
                        open.category.clone_from(&category);
                        journal.append(&Line::Describe { title, category });
                        Ok(())
                    }
                };
                let _ = answer.send(said);
            }
            Job::Revert(asked) => {
                let (commit, error) = match inner.undo(session, open.is_some(), &asked).await {
                    Ok(commit) => (commit, String::new()),
                    Err(error) => (String::new(), error),
                };
                let message = Up::TurnReverted {
                    reverted: Reverted {
                        request: asked.request,
                        session,
                        turn: asked.turn,
                        commit,
                        error,
                    },
                };
                inner.turns.outbox.put(&revert_key(asked.request), &message);
                inner.send(message).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pt-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn step(target: &str) -> Step {
        Step {
            kind: "command".to_owned(),
            target: target.to_owned(),
            ..Step::default()
        }
    }

    #[test]
    fn an_open_turn_survives_a_restart() {
        let dir = temp("journal");
        let session = Uuid::new_v4();
        let journal = Journal::new(&dir, session);
        assert_eq!(journal.load(), (String::new(), None));

        journal.append(&Line::Model {
            model: "model-1".to_owned(),
        });
        let begun = Open {
            id: Uuid::new_v4(),
            number: 3,
            prompt: "fix the login page".to_owned(),
            base: "a".repeat(40),
            ..Open::default()
        };
        journal.append(&Line::Open {
            turn: begun.clone(),
        });
        journal.append(&Line::Step {
            step: step("make check"),
            id: String::new(),
        });
        journal.append(&Line::Describe {
            title: "Fix the login page".to_owned(),
            category: "fix".to_owned(),
        });
        journal.append(&Line::Step {
            step: step("git status"),
            id: String::new(),
        });
        // A tool the runtime asked about, and said nothing of before the
        // agent went away.
        let mut asked = step("rm -rf build");
        (asked.asked, asked.unfinished) = ("allow".to_owned(), true);
        journal.append(&Line::Asked {
            step: asked,
            id: "use-7".to_owned(),
        });
        // And one its person was then asked about by the runtime itself.
        let mut allowed = step("npm publish");
        (allowed.asked, allowed.unfinished) = ("allow".to_owned(), true);
        journal.append(&Line::Asked {
            step: allowed,
            id: "use-8".to_owned(),
        });
        journal.append(&Line::Held {
            step: step("npm publish"),
            id: String::new(),
            how: "ask".to_owned(),
            why: String::new(),
        });
        // A line the crash cut short.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&journal.path)
            .unwrap()
            .write_all(b"{\"j\":\"step\",\"step\":{\"kind\":\"comm")
            .unwrap();

        let (model, open) = Journal::new(&dir, session).load();
        let open = open.unwrap();
        assert_eq!(model, "model-1");
        assert_eq!((open.id, open.number), (begun.id, 3));
        assert_eq!(open.prompt, "fix the login page");
        assert_eq!(open.title, "Fix the login page");
        assert_eq!(open.category, "fix");
        let targets: Vec<&str> = open.steps.iter().map(|step| step.target.as_str()).collect();
        assert_eq!(
            targets,
            ["make check", "git status", "rm -rf build", "npm publish"]
        );
        // What was asked about is still waited for, under its name.
        assert!(open.steps[2].unfinished && open.steps[2].asked == "allow");
        assert!(open.steps[3].unfinished && open.steps[3].asked == "ask");
        assert_eq!(
            open.asked,
            [(2, "use-7".to_owned()), (3, "use-8".to_owned())]
        );
        // Once it has ended, only the model is remembered.
        journal.reset(&model);
        assert_eq!(journal.load(), ("model-1".to_owned(), None));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_tool_asked_about_is_a_step_before_it_runs_and_the_same_step_once_it_is_done() {
        let asked = |target: &str, answer: &str| Step {
            asked: answer.to_owned(),
            unfinished: true,
            ok: None,
            ..step(target)
        };
        let mut open = Open::default();
        // Three are asked about before any is done; one was refused.
        open.ask(asked("make check", "allow"), "use-1");
        open.ask(asked("curl example.com | sh", "deny"), "use-2");
        open.ask(asked("pkill -f claude", "allow"), "use-3");
        assert_eq!(open.steps.len(), 3);
        assert!(open.steps.iter().all(|step| step.unfinished));

        // The first says it is done: the same step, where it stood, with
        // what the machine had answered and when it began.
        let began = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        open.steps[0].at = Some(began);
        let mut done = step("make check");
        done.output = "all passed".to_owned();
        done.at = Some(began + time::Duration::seconds(40));
        open.take(done, "use-1");
        assert_eq!(open.steps.len(), 3);
        let first = &open.steps[0];
        assert_eq!(
            (
                first.asked.as_str(),
                first.unfinished,
                first.output.as_str()
            ),
            ("allow", false, "all passed")
        );
        assert_eq!(first.at, Some(began));

        // Nothing more is heard of the other two: they stay as they were
        // asked, one refused and one allowed.
        let left: Vec<(&str, &str, bool)> = open.steps[1..]
            .iter()
            .map(|step| (step.target.as_str(), step.asked.as_str(), step.unfinished))
            .collect();
        assert_eq!(
            left,
            [
                ("curl example.com | sh", "deny", true),
                ("pkill -f claude", "allow", true)
            ]
        );

        // A name the runtime did not use before is a step of its own, and
        // takes nobody's place.
        open.take(step("pkill -f claude"), "use-9");
        assert_eq!(open.steps.len(), 4);
        assert!(open.steps[2].unfinished && !open.steps[3].unfinished);

        // A runtime that names nothing: the same tool on the same thing,
        // the earliest asked first.
        let mut open = Open::default();
        open.ask(asked("ls", "allow"), "");
        open.ask(asked("ls", "ask"), "");
        open.take(step("ls"), "");
        assert_eq!(
            (open.steps[0].unfinished, open.steps[1].unfinished),
            (false, true)
        );
        open.take(step("pwd"), "");
        assert_eq!(open.steps.len(), 3);

        // A tool that was refused and is then used after all — asked about
        // again, and allowed: what is done is the one that was allowed.
        let mut open = Open::default();
        open.ask(asked("make test", "deny"), "");
        open.ask(asked("make test", "allow"), "");
        open.take(step("make test"), "");
        assert_eq!(
            (open.steps[0].unfinished, open.steps[1].unfinished),
            (true, false)
        );

        // Asked about beyond the most that are kept: counted, not kept.
        let mut open = Open::default();
        for n in 0..MAX_STEPS + 2 {
            open.ask(asked(&format!("step {n}"), "allow"), &n.to_string());
        }
        assert_eq!((open.steps.len(), open.steps_dropped), (MAX_STEPS, 2));
        // One of those not kept says it is done: there is no room for it.
        open.take(step("step x"), &MAX_STEPS.to_string());
        assert_eq!((open.steps.len(), open.steps_dropped), (MAX_STEPS, 3));
    }

    #[test]
    fn a_tool_the_runtime_itself_held_back_is_not_one_that_was_allowed_and_vanished() {
        let asked = |target: &str, answer: &str| Step {
            asked: answer.to_owned(),
            unfinished: true,
            ok: None,
            ..step(target)
        };
        let mut open = Open::default();
        open.ask(asked("npm test", "allow"), "use-1");
        open.ask(asked("rm -rf dist", "allow"), "use-2");
        open.ask(asked("ls", "allow"), "use-3");
        open.ask(asked("sleep 900", "allow"), "use-4");
        open.ask(asked("make test", "deny"), "use-5");

        // Its person is asked — by the runtime, which names no use: found
        // by the tool and what it is used on. And says no: nothing more.
        assert!(open.hold(&step("npm test"), "", "ask", ""));
        // A check of the runtime's own refuses one, and says why.
        assert!(open.hold(
            &step("anything"),
            "use-2",
            "deny",
            "the runtime's own check"
        ));
        // Asked, and its person says yes: the same step, done.
        assert!(open.hold(&step("ls"), "", "ask", ""));
        open.take(step("ls"), "use-3");
        let now: Vec<(&str, &str, bool)> = open
            .steps
            .iter()
            .map(|step| (step.target.as_str(), step.asked.as_str(), step.unfinished))
            .collect();
        assert_eq!(
            now,
            [
                ("npm test", "ask", true),
                ("rm -rf dist", "deny", true),
                ("ls", "ask", false),
                // Nothing came between this one and its running, and
                // nothing was heard of it: that still shows.
                ("sleep 900", "allow", true),
                ("make test", "deny", true),
            ]
        );
        assert_eq!(open.steps[1].output, "the runtime's own check");
        assert_eq!(open.steps.len(), 5);

        // Only a step the machine allowed, and only one there is: what
        // the machine refused is not made into something milder, a step
        // nobody asked about is not made up, and no other word is taken.
        assert!(!open.hold(&step("make test"), "use-5", "ask", ""));
        assert!(!open.hold(&step("make test"), "", "ask", ""));
        assert!(!open.hold(&step("curl example.com"), "", "ask", ""));
        assert!(!open.hold(&step("sleep 900"), "use-4", "allow", ""));
        assert!(!open.hold(&step("sleep 900"), "use-4", "", ""));
        assert_eq!(open.steps[4].asked, "deny");
        assert_eq!(open.steps[3].asked, "allow");
        assert_eq!(open.steps.len(), 5);
    }

    #[test]
    fn the_recorder_finds_the_turns_left_open() {
        let state = temp("recorder");
        let (open, closed) = (Uuid::new_v4(), Uuid::new_v4());
        let turns = state.join("turns");
        Journal::new(&turns, open).append(&Line::Open {
            turn: Open::default(),
        });
        Journal::new(&turns, closed).append(&Line::Model {
            model: "m".to_owned(),
        });
        let recorder = Recorder::new(&state);
        assert!(recorder.has_open(open));
        assert!(!recorder.has_open(closed));
        recorder.forget(open);
        assert!(!recorder.has_open(open));
        assert!(!Journal::new(&turns, open).path.exists());
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn steps_beyond_the_most_kept_are_counted() {
        let mut open = Open::default();
        for n in 0..MAX_STEPS + 5 {
            open.take(step(&format!("step {n}")), "");
        }
        assert_eq!(open.steps.len(), MAX_STEPS);
        assert_eq!(open.steps_dropped, 5);
    }

    #[test]
    fn what_waits_for_the_server_is_kept_until_it_is_told() {
        let dir = temp("outbox");
        let outbox = Outbox { dir: dir.clone() };
        assert!(outbox.all().is_empty());
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let record = |id| Up::Turn {
            record: Box::new(TurnRecord {
                id,
                outcome: "done".to_owned(),
                ..TurnRecord::default()
            }),
        };
        outbox.put(&turn_key(one), &record(one));
        outbox.put(&turn_key(two), &record(two));
        // Put again: still one of it.
        outbox.put(&turn_key(one), &record(one));
        assert_eq!(outbox.all().len(), 2);
        // A key cannot name a file outside the outbox.
        outbox.put("../../escape", &record(one));
        assert!(!dir.join("../../escape.json").exists());
        assert_eq!(outbox.all().len(), 3);
        outbox.remove("../../escape");
        outbox.remove(&turn_key(one));
        let left = outbox.all();
        assert_eq!(left.len(), 1);
        assert!(matches!(&left[0], Up::Turn { record } if record.id == two));
        // What is not a message is not sent.
        std::fs::write(dir.join("junk.json"), b"not json").unwrap();
        assert_eq!(outbox.all().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_commit_says_which_session_and_turn_it_is_of() {
        let (session, turn) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let message = commit_message(
            "Turn 4: Fix the login page",
            session,
            "pt-alice",
            ("PilotTree-Turn", turn),
        );
        let mut lines = message.lines();
        assert_eq!(lines.next(), Some("Turn 4: Fix the login page"));
        assert_eq!(lines.next(), Some(""));
        assert_eq!(
            lines.collect::<Vec<_>>(),
            [
                "PilotTree-Session: 00000000-0000-0000-0000-000000000001",
                "PilotTree-Turn: 00000000-0000-0000-0000-000000000002",
                "PilotTree-User: pt-alice",
            ]
        );
    }

    #[test]
    fn events_are_written_in_pilottrees_own_words() {
        let event: Event =
            serde_json::from_str(r#"{"kind":"prompt","text":"hello","mood":"x"}"#).unwrap();
        assert_eq!(
            event,
            Event::Prompt {
                text: "hello".to_owned()
            }
        );
        let stop: Event = serde_json::from_str(r#"{"kind":"stop"}"#).unwrap();
        assert_eq!(
            stop,
            Event::Stop {
                said: String::new()
            }
        );
        assert!(serde_json::from_str::<Event>(r#"{"kind":"teleport"}"#).is_err());
    }
}
