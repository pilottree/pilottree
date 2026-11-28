//! Turns and deliveries: what one round of a conversation did, as the
//! machine it happened on records it, and what came of merging a session's
//! branch into the branch it was made from.
//!
//! A turn begins when a person sends the AI an instruction and ends when
//! the AI stops. The machine sends the whole record once, at the end, and
//! again after every reconnection until the server says it is kept.
//!
//! Everything here is bounded, by the side that writes it and again by the
//! side that reads it: neither takes the other's word.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// The most steps kept of one turn. What a turn did beyond that is counted.
pub const MAX_STEPS: usize = 2000;
/// The most kept of what one step printed.
pub const MAX_OUTPUT: usize = 16 * 1024;
/// The most kept of what a step was about: a command, a path.
pub const MAX_TARGET: usize = 4 * 1024;
/// The most kept of an instruction, and of what the AI said last.
pub const MAX_TEXT: usize = 64 * 1024;
/// The most kept of a change as a patch.
pub const MAX_PATCH: usize = 512 * 1024;
/// The most files of a change that are listed.
pub const MAX_FILES: usize = 5000;
/// The most kept of everything the steps of one turn printed.
pub const MAX_ALL_OUTPUT: usize = 4 * 1024 * 1024;
/// The most checks a delivery runs.
pub const MAX_CHECKS: usize = 20;

/// What a turn was for, as the AI names it.
pub const CATEGORIES: [&str; 7] = [
    "feature",
    "fix",
    "refactor",
    "config",
    "deploy",
    "investigation",
    "operations",
];

/// What a step was, whatever the runtime calls its tools.
pub const STEP_KINDS: [&str; 7] = [
    "read", "search", "edit", "command", "remote", "web", "other",
];

/// How a turn ended.
pub const OUTCOMES: [&str; 3] = ["done", "failed", "interrupted"];

/// The longest text that is no longer than `max` bytes and ends between
/// two characters.
#[must_use]
pub fn clip(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Cuts a text to `max` bytes; says whether anything was cut.
pub fn bound(text: &mut String, max: usize) -> bool {
    let kept = clip(text, max).len();
    let cut = kept < text.len();
    text.truncate(kept);
    cut
}

/// Keeps the end of a text rather than its beginning: what a program says
/// last is usually what went wrong.
pub fn bound_tail(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text.drain(..start);
    true
}

/// Whether a text is a commit's name: hexadecimal, as `git` prints it in
/// full. Nothing else is ever handed to `git` as one.
#[must_use]
pub fn valid_commit(name: &str) -> bool {
    (name.len() == 40 || name.len() == 64) && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One thing the AI did in a turn.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Step {
    /// One of [`STEP_KINDS`].
    pub kind: String,
    /// The runtime's own name for the tool.
    pub tool: String,
    /// What it was about: a command, a path, what was searched for.
    pub target: String,
    /// Whether it succeeded. `None`: the runtime did not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    /// A command's exit status, where the runtime gives it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub at: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub millis: Option<u64>,
    /// What it printed or answered: the end of it, when it was long.
    pub output: String,
    pub truncated: bool,
    /// What the machine answered when the runtime asked, before the tool
    /// ran, whether it may be used: one of [`ASKED`]. Empty: the machine
    /// was not asked, or did not keep that it was.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub asked: String,
    /// The machine heard that the tool was about to be used, and nothing
    /// of it after: it was refused, or its person said no, or it never
    /// said it was done.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unfinished: bool,
}

/// What a machine answers a runtime that asks whether a tool may be used:
/// yes, its person decides, no.
pub const ASKED: [&str; 3] = ["allow", "ask", "deny"];

impl Step {
    pub fn bound(&mut self) {
        bound(&mut self.kind, 16);
        if !STEP_KINDS.contains(&self.kind.as_str()) {
            "other".clone_into(&mut self.kind);
        }
        if !ASKED.contains(&self.asked.as_str()) {
            self.asked.clear();
        }
        // Only a step the machine was asked about can be one it heard
        // nothing of afterwards.
        self.unfinished &= !self.asked.is_empty();
        bound(&mut self.tool, 128);
        bound(&mut self.target, MAX_TARGET);
        self.truncated |= bound_tail(&mut self.output, MAX_OUTPUT);
    }
}

/// One file of a change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileChange {
    pub path: String,
    /// `added`, `modified`, `deleted`, `renamed`.
    pub status: String,
    pub added: u32,
    pub removed: u32,
    /// Not text: its lines are not counted.
    pub binary: bool,
}

/// What a turn changed in the session's working directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Changes {
    /// The commit the working directory was at when the turn began.
    pub base: String,
    /// The commit it is at now. The same as `base`: the turn changed nothing.
    pub head: String,
    pub files: Vec<FileChange>,
    /// More files were changed than are listed.
    pub files_dropped: u32,
    /// The change as a patch, from `base` to `head`.
    pub patch: String,
    pub patch_truncated: bool,
    /// Why what was changed could not be committed; empty when it was.
    pub error: String,
}

impl Changes {
    pub fn bound(&mut self) {
        for name in [&mut self.base, &mut self.head] {
            if !valid_commit(name) {
                name.clear();
            }
        }
        if self.files.len() > MAX_FILES {
            let dropped = self.files.len() - MAX_FILES;
            self.files.truncate(MAX_FILES);
            self.files_dropped = self
                .files_dropped
                .saturating_add(u32::try_from(dropped).unwrap_or(u32::MAX));
        }
        for file in &mut self.files {
            bound(&mut file.path, MAX_TARGET);
            bound(&mut file.status, 16);
        }
        self.patch_truncated |= bound(&mut self.patch, MAX_PATCH);
        bound(&mut self.error, 2000);
    }
}

/// One turn, whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnRecord {
    pub id: Uuid,
    pub session: Uuid,
    /// Counts the session's turns, from one, on the machine.
    pub number: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub ended_at: OffsetDateTime,
    /// One of [`OUTCOMES`].
    pub outcome: String,
    /// Why it failed, in the runtime's words.
    pub detail: String,
    /// The model, where the runtime says which.
    pub model: String,
    /// The instruction, as the person wrote it.
    pub prompt: String,
    /// One line and one of [`CATEGORIES`], by the AI. Empty: it did not say.
    pub title: String,
    pub category: String,
    /// What the AI said last.
    pub said: String,
    pub steps: Vec<Step>,
    /// Steps beyond the most that are kept.
    pub steps_dropped: u32,
    /// `None`: the session has no repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<Changes>,
}

impl Default for TurnRecord {
    fn default() -> Self {
        Self {
            id: Uuid::nil(),
            session: Uuid::nil(),
            number: 0,
            started_at: OffsetDateTime::UNIX_EPOCH,
            ended_at: OffsetDateTime::UNIX_EPOCH,
            outcome: String::new(),
            detail: String::new(),
            model: String::new(),
            prompt: String::new(),
            title: String::new(),
            category: String::new(),
            said: String::new(),
            steps: Vec::new(),
            steps_dropped: 0,
            changes: None,
        }
    }
}

/// A title: one line of no more than 200 bytes.
#[must_use]
pub fn one_line(text: &str) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default();
    let line: String = line.chars().filter(|c| !c.is_control()).collect();
    clip(&line, 200).to_owned()
}

impl TurnRecord {
    /// Brings a record within what is kept, whoever wrote it.
    pub fn bound(&mut self) {
        if !OUTCOMES.contains(&self.outcome.as_str()) {
            "interrupted".clone_into(&mut self.outcome);
        }
        if self.ended_at < self.started_at {
            self.ended_at = self.started_at;
        }
        bound(&mut self.detail, 2000);
        bound(&mut self.model, 128);
        bound(&mut self.prompt, MAX_TEXT);
        bound(&mut self.said, MAX_TEXT);
        self.title = one_line(&self.title);
        if !CATEGORIES.contains(&self.category.as_str()) {
            self.category.clear();
        }
        if self.steps.len() > MAX_STEPS {
            let dropped = self.steps.len() - MAX_STEPS;
            self.steps.truncate(MAX_STEPS);
            self.steps_dropped = self
                .steps_dropped
                .saturating_add(u32::try_from(dropped).unwrap_or(u32::MAX));
        }
        let mut printed = 0usize;
        for step in &mut self.steps {
            step.bound();
            printed += step.output.len();
            if printed > MAX_ALL_OUTPUT {
                step.truncated |= !step.output.is_empty();
                step.output.clear();
            }
        }
        if let Some(changes) = &mut self.changes {
            changes.bound();
        }
    }
}

/// The name commits are made under for an account, where the Linux user's
/// own configuration of `git` gives none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Author {
    pub name: String,
    pub email: String,
}

impl Author {
    /// Whether both can be handed to `git`: one line each, and nothing an
    /// identity may not hold.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let plain = |text: &str| {
            !text.is_empty()
                && text.len() <= 200
                && !text.chars().any(|c| c.is_control() || "<>".contains(c))
        };
        plain(&self.name) && plain(&self.email) && !self.email.contains(' ')
    }
}

/// Undo one turn: a new commit on the session's branch that takes back
/// what the commits from `base` to `head` changed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Revert {
    pub request: Uuid,
    pub session: Uuid,
    pub turn: Uuid,
    pub number: u32,
    /// The turn's title, for the commit's message.
    pub title: String,
    pub base: String,
    pub head: String,
}

/// What came of a [`Revert`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reverted {
    pub request: Uuid,
    pub session: Uuid,
    pub turn: Uuid,
    /// The commit that undoes the turn; empty when it could not be made.
    pub commit: String,
    pub error: String,
}

/// A command a delivery must pass, run by `sh -c` in a clean copy of what
/// would be merged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Check {
    pub name: String,
    pub command: String,
    /// 0: ten minutes.
    pub timeout_seconds: u32,
}

impl Check {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.len() <= 80
            && !self.name.chars().any(char::is_control)
            && !self.command.trim().is_empty()
            && self.command.len() <= 4000
            && !self.command.contains('\0')
            && self.timeout_seconds <= 3 * 3600
    }
}

/// Merge a session's branch into the branch it is to go to: in a clean
/// working directory of its own, on top of what that branch is now; run
/// the checks there; and, when `merge` is set and nothing stands against
/// it, push the result.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Deliver {
    pub delivery: Uuid,
    /// Counts the times this delivery was sent to the machine: an answer
    /// to an earlier one is not mistaken for the answer to this.
    pub run: u32,
    pub session: Uuid,
    /// The branch to merge into. Empty: the one the session started from.
    pub target: String,
    pub title: String,
    pub checks: Vec<Check>,
    /// Whether every check must pass for the merge to be pushed.
    pub required: bool,
    /// Push the merge. Without it, only look and check.
    pub merge: bool,
    /// The session's branch as it was when a person approved: a branch
    /// that has moved since is not merged.
    pub expect_head: String,
    /// Who approved, for the merge's message.
    pub approved_by: String,
}

/// How one check went.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckResult {
    pub name: String,
    pub ok: bool,
    /// -1: killed, or ran out of time.
    pub exit: i32,
    pub millis: u64,
    pub output: String,
    pub truncated: bool,
}

/// What came of a [`Deliver`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Delivered {
    pub delivery: Uuid,
    pub run: u32,
    /// The session's branch, as it was looked at.
    pub head: String,
    /// The branch merged into, and where it was.
    pub target: String,
    pub target_head: String,
    /// The working directory holds changes that are in no commit, and so
    /// are not part of this.
    pub dirty: bool,
    /// The two branches changed the same lines: these files.
    pub conflicts: Vec<String>,
    /// The branch had moved since it was approved; nothing was merged.
    pub stale: bool,
    pub checks: Vec<CheckResult>,
    /// What the merge changes on the target.
    pub files: Vec<FileChange>,
    pub files_dropped: u32,
    pub patch: String,
    pub patch_truncated: bool,
    /// The merge commit, once it is on the target where the code comes from.
    pub merged: String,
    /// Why it could not be done; empty when it was.
    pub error: String,
}

impl Delivered {
    pub fn bound(&mut self) {
        for name in [&mut self.head, &mut self.target_head, &mut self.merged] {
            if !valid_commit(name) {
                name.clear();
            }
        }
        bound(&mut self.target, 200);
        self.conflicts.truncate(200);
        for path in &mut self.conflicts {
            bound(path, MAX_TARGET);
        }
        self.checks.truncate(MAX_CHECKS);
        for check in &mut self.checks {
            bound(&mut check.name, 80);
            check.truncated |= bound_tail(&mut check.output, 4 * MAX_OUTPUT);
        }
        if self.files.len() > MAX_FILES {
            let dropped = self.files.len() - MAX_FILES;
            self.files.truncate(MAX_FILES);
            self.files_dropped = self
                .files_dropped
                .saturating_add(u32::try_from(dropped).unwrap_or(u32::MAX));
        }
        for file in &mut self.files {
            bound(&mut file.path, MAX_TARGET);
            bound(&mut file.status, 16);
        }
        self.patch_truncated |= bound(&mut self.patch, MAX_PATCH);
        bound(&mut self.error, 2000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn a_text_is_cut_between_characters() {
        assert_eq!(clip("héllo", 2), "h");
        assert_eq!(clip("héllo", 3), "hé");
        assert_eq!(clip("abc", 10), "abc");
        let mut text = "one two three".to_owned();
        assert!(bound(&mut text, 7));
        assert_eq!(text, "one two");
        assert!(!bound(&mut text, 7));
        // The end is kept of what a program printed.
        let mut output = "line 1\nline 2\nérror".to_owned();
        assert!(bound_tail(&mut output, 6));
        assert_eq!(output, "érror");
        let mut output = "aé".to_owned();
        assert!(bound_tail(&mut output, 1));
        assert_eq!(output, "");
    }

    #[test]
    fn only_a_full_hexadecimal_name_is_a_commit() {
        assert!(valid_commit(&"a1".repeat(20)));
        assert!(valid_commit(&"0f".repeat(32)));
        for bad in [
            "",
            "HEAD",
            "main",
            "a1b2c3d",
            "--all",
            &"g".repeat(40),
            &format!("{}^", "a".repeat(39)),
            &format!("{} ", "a".repeat(39)),
        ] {
            assert!(!valid_commit(bad), "{bad}");
        }
    }

    #[test]
    fn a_record_is_brought_within_what_is_kept() {
        let mut record = TurnRecord {
            outcome: "exploded".to_owned(),
            title: "\n  Fix the login page\nand more\n".to_owned(),
            category: "magic".to_owned(),
            prompt: "x".repeat(MAX_TEXT + 10),
            steps: (0..MAX_STEPS + 3)
                .map(|n| Step {
                    kind: if n == 0 { "telepathy" } else { "command" }.to_owned(),
                    output: "y".repeat(MAX_OUTPUT + 5),
                    ..Step::default()
                })
                .collect(),
            changes: Some(Changes {
                base: "main".to_owned(),
                head: "a".repeat(40),
                patch: "z".repeat(MAX_PATCH + 1),
                ..Changes::default()
            }),
            started_at: OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1),
            ..TurnRecord::default()
        };
        record.bound();
        assert_eq!(record.outcome, "interrupted");
        assert_eq!(record.title, "Fix the login page");
        assert_eq!(record.category, "");
        assert_eq!(record.prompt.len(), MAX_TEXT);
        assert_eq!(record.steps.len(), MAX_STEPS);
        assert_eq!(record.steps_dropped, 3);
        assert_eq!(record.steps[0].kind, "other");
        assert_eq!(record.steps[1].kind, "command");
        assert!(record.steps[0].truncated && record.steps[0].output.len() == MAX_OUTPUT);
        // No more of everything printed than the whole may hold.
        let printed: usize = record.steps.iter().map(|step| step.output.len()).sum();
        assert!(printed <= MAX_ALL_OUTPUT + MAX_OUTPUT);
        assert!(record.steps.last().unwrap().output.is_empty());
        let changes = record.changes.unwrap();
        assert_eq!(changes.base, "");
        assert_eq!(changes.head.len(), 40);
        assert!(changes.patch_truncated && changes.patch.len() == MAX_PATCH);
        // It cannot end before it began.
        assert_eq!(record.ended_at, record.started_at);
    }

    #[test]
    fn what_a_machine_answered_about_a_step_is_one_of_three_words_or_nothing() {
        let step = |asked: &str, unfinished: bool| {
            let mut step = Step {
                kind: "command".to_owned(),
                asked: asked.to_owned(),
                unfinished,
                ..Step::default()
            };
            step.bound();
            (step.asked, step.unfinished)
        };
        for word in ASKED {
            assert_eq!(step(word, true), (word.to_owned(), true));
            assert_eq!(step(word, false), (word.to_owned(), false));
        }
        // Anything else is nothing; and a step nobody was asked about
        // cannot be one that was asked about and not heard of again.
        assert_eq!(step("maybe", true), (String::new(), false));
        assert_eq!(step("", true), (String::new(), false));
        // A step from a machine that says neither is written without them,
        // and read back the same.
        let plain = Step {
            kind: "command".to_owned(),
            ..Step::default()
        };
        let written = serde_json::to_value(&plain).unwrap();
        assert!(written.get("asked").is_none() && written.get("unfinished").is_none());
        assert_eq!(serde_json::from_value::<Step>(written).unwrap(), plain);
    }

    #[test]
    fn a_record_from_a_newer_machine_is_still_a_record() {
        let record: TurnRecord = serde_json::from_value(json!({
            "id": "6f1b2c3d-0000-4000-8000-000000000001",
            "session": "6f1b2c3d-0000-4000-8000-000000000002",
            "started_at": "2026-11-18T10:00:00Z",
            "ended_at": "2026-11-18T10:01:00Z",
            "outcome": "done",
            "mood": "cheerful",
            "steps": [{ "kind": "command", "target": "make check", "exit": 0, "colour": "green" }],
        }))
        .unwrap();
        assert_eq!(record.steps[0].exit, Some(0));
        assert_eq!(record.steps[0].ok, None);
        assert!(record.changes.is_none());
    }

    #[test]
    fn an_identity_for_commits_is_one_line_each() {
        let author = |name: &str, email: &str| Author {
            name: name.to_owned(),
            email: email.to_owned(),
        };
        assert!(author("Alice Example", "alice@example.org").is_valid());
        for (name, email) in [
            ("", "alice@example.org"),
            ("Alice", ""),
            ("Alice\nCommitter: Mallory", "alice@example.org"),
            ("Alice <root>", "alice@example.org"),
            ("Alice", "alice@example.org extra"),
            ("Alice", "<alice@example.org>"),
        ] {
            assert!(!author(name, email).is_valid(), "{name:?} {email:?}");
        }
    }

    #[test]
    fn a_check_is_a_name_and_a_command() {
        let check = |name: &str, command: &str, timeout_seconds| Check {
            name: name.to_owned(),
            command: command.to_owned(),
            timeout_seconds,
        };
        assert!(check("tests", "make test", 0).is_valid());
        assert!(!check("", "make test", 0).is_valid());
        assert!(!check("tests", "  ", 0).is_valid());
        assert!(!check("tests", "make\0test", 0).is_valid());
        assert!(!check("tests\nmore", "make test", 0).is_valid());
        assert!(!check("tests", "make test", 4 * 3600).is_valid());
    }

    #[test]
    fn what_came_of_a_delivery_is_brought_within_what_is_kept() {
        let mut delivered = Delivered {
            head: "not a commit".to_owned(),
            merged: "b".repeat(40),
            checks: (0..MAX_CHECKS + 2)
                .map(|_| CheckResult {
                    output: "o".repeat(5 * MAX_OUTPUT),
                    ..CheckResult::default()
                })
                .collect(),
            conflicts: vec!["a".to_owned(); 300],
            ..Delivered::default()
        };
        delivered.bound();
        assert_eq!(delivered.head, "");
        assert_eq!(delivered.merged.len(), 40);
        assert_eq!(delivered.checks.len(), MAX_CHECKS);
        assert!(delivered.checks[0].truncated);
        assert_eq!(delivered.checks[0].output.len(), 4 * MAX_OUTPUT);
        assert_eq!(delivered.conflicts.len(), 200);
    }

    proptest! {
        /// Whatever is bounded stays within its bound and stays text.
        #[test]
        fn bounding_never_splits_a_character(text in "\\PC{0,64}", max in 0usize..80) {
            let mut head = text.clone();
            bound(&mut head, max);
            prop_assert!(head.len() <= max && text.starts_with(&head));
            let mut tail = text.clone();
            bound_tail(&mut tail, max);
            prop_assert!(tail.len() <= max && text.ends_with(&tail));
        }

        #[test]
        fn a_title_is_always_one_short_line(text in "(\\PC|\n|\t){0,300}") {
            let title = one_line(&text);
            prop_assert!(title.len() <= 200);
            prop_assert!(!title.chars().any(char::is_control));
        }
    }
}
