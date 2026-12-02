//! Bringing the server itself to a newer release, as far as the server is
//! in it: it asks, and it reads the answer.
//!
//! A server cannot replace itself: it is a container that does not reach
//! Docker, on purpose. What can is a script on its host
//! (`deploy/update/update.sh`), run there by whoever looks after the host,
//! or by a unit they enabled that watches one directory. This is the
//! server's side of that directory: `ask/`, where it leaves a file whose
//! *name* is what it asks for — look for a newer release, or install it —
//! and `says/status`, which the host writes and the server only reads.
//!
//! The server cannot say which release, nor from where. The host checks
//! what it fetches against the release key it already holds, and installs
//! nothing that is not newer than what is there.

use std::path::Path;
use std::time::UNIX_EPOCH;

/// What can be asked of the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Which release is the newest. Changes nothing.
    Check,
    /// Install the newest release, if it is newer than this one.
    Update,
}

impl Ask {
    /// The more that is asked first: an update includes the check.
    pub const ALL: [Self; 2] = [Self::Update, Self::Check];

    /// The file's name. It is all that is said.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Update => "update",
        }
    }
}

/// What the host is doing. Anything else it says is not a state.
pub const STATES: [&str; 6] = [
    "idle", "checking", "fetching", "pulling", "starting", "failed",
];
/// How long the host's unit may take before it is stopped
/// (`TimeoutStartSec` in the unit `update.sh enable` writes), and a little:
/// a state older than this that still says it is busy is of a run that is
/// no more.
pub const GIVEN_UP_AFTER: i64 = 3700;
/// The answer is a few short lines.
const MAX_STATUS: u64 = 4096;

/// What the host last said.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    /// The release the installation's files are of.
    pub installed: Option<String>,
    /// The newest release there is, as of `checked_at`.
    pub newest: Option<String>,
    /// Whether that one is newer than what is installed. The host's word:
    /// it is the one that will, or will not, install it.
    pub newer: bool,
    pub checked_at: Option<i64>,
    /// What was installed before the last update.
    pub before: Option<String>,
    /// Whether something on the host does what is asked here.
    pub watched: bool,
    pub state: String,
    pub changed_at: Option<i64>,
    /// Why it failed, as a word the console has a sentence for.
    pub error: Option<String>,
    /// And as the host put it.
    pub detail: Option<String>,
}

/// A release's version, as `update.sh` takes one.
#[must_use]
pub fn is_version(text: &str) -> bool {
    let (numbers, suffix) = match text.split_once('-') {
        Some((numbers, suffix)) => (numbers, Some(suffix)),
        None => (text, None),
    };
    let parts: Vec<&str> = numbers.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| (1..=9).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|suffix| {
            (1..=40).contains(&suffix.len())
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.')
        })
}

/// Reads the host's answer: a word and its value on each line. A line
/// that does not say what it should is as if it were not there; an answer
/// without a state is no answer.
#[must_use]
pub fn parse(text: &str, now: i64) -> Option<Said> {
    let mut said = Said::default();
    let version = |value: &str| is_version(value).then(|| value.to_owned());
    let time = |value: &str| value.parse::<i64>().ok().filter(|at| *at >= 0);
    for line in text.lines() {
        let (word, value) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "installed" => said.installed = version(value),
            "newest" => said.newest = version(value),
            "before" => said.before = version(value),
            "newer" => said.newer = value == "yes",
            "watched" => said.watched = value == "yes",
            "checked" => said.checked_at = time(value),
            "changed" => said.changed_at = time(value),
            "state" if STATES.contains(&value) => value.clone_into(&mut said.state),
            "error"
                if (1..=32).contains(&value.len())
                    && value.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') =>
            {
                said.error = Some(value.to_owned());
            }
            "detail"
                if value.len() <= 300
                    && value.bytes().all(|b| b.is_ascii_graphic() || b == b' ') =>
            {
                said.detail = Some(value.to_owned());
            }
            _ => {}
        }
    }
    if said.state.is_empty() {
        return None;
    }
    let busy = said.state != "idle" && said.state != "failed";
    if busy && said.changed_at.is_none_or(|at| now - at > GIVEN_UP_AFTER) {
        "failed".clone_into(&mut said.state);
        said.error = Some("gave-up".to_owned());
        said.detail = None;
    }
    // Only a failure has a reason.
    if said.state != "failed" {
        said.error = None;
        said.detail = None;
    }
    Some(said)
}

/// What the host last said, if it has said anything that can be read.
#[must_use]
pub fn said(dir: &Path, now: i64) -> Option<Said> {
    let file = dir.join("says").join("status");
    let size = std::fs::metadata(&file).ok()?.len();
    if size > MAX_STATUS {
        return None;
    }
    parse(&std::fs::read_to_string(file).ok()?, now)
}

/// What has been asked and not yet taken up, and since when.
#[must_use]
pub fn asked(dir: &Path) -> Option<(Ask, i64)> {
    Ask::ALL.into_iter().find_map(|ask| {
        let made = std::fs::symlink_metadata(dir.join("ask").join(ask.as_str()))
            .ok()?
            .modified()
            .ok()?;
        let since = made.duration_since(UNIX_EPOCH).ok()?.as_secs();
        Some((ask, i64::try_from(since).ok()?))
    })
}

/// Asks. The file is empty: its name is the whole request.
///
/// # Errors
/// When the directory is not there or cannot be written to: nothing on
/// the host was set up to be asked.
pub fn ask(dir: &Path, what: Ask) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dir.join("ask").join(what.as_str()))
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_version_is_three_numbers_and_perhaps_a_suffix() {
        for good in ["0.1.0", "12.0.345", "1.0.0-rc.1", "0.9.0-e2e"] {
            assert!(is_version(good), "{good}");
        }
        for bad in [
            "",
            "1.0",
            "1.0.0.0",
            "v1.0.0",
            "1.0.x",
            "1..0",
            "1.0.0-",
            "1.0.0-a b",
            "1.0.0-a/b",
            "1.0.0\n",
            "1234567890.0.0",
            "../1.0.0",
        ] {
            assert!(!is_version(bad), "{bad:?}");
        }
    }

    #[test]
    fn what_the_host_says_is_read_a_word_at_a_time() {
        let said = parse(
            "installed 0.2.0\nnewest 0.3.0\nnewer yes\nchecked 1799999000\nwatched yes\nstate idle\nchanged 1799999001\n",
            NOW,
        )
        .unwrap();
        assert_eq!(
            said,
            Said {
                installed: Some("0.2.0".to_owned()),
                newest: Some("0.3.0".to_owned()),
                newer: true,
                checked_at: Some(1_799_999_000),
                watched: true,
                state: "idle".to_owned(),
                changed_at: Some(1_799_999_001),
                ..Said::default()
            }
        );
    }

    #[test]
    fn what_does_not_say_what_it_should_is_as_if_it_were_not_there() {
        // No state: no answer.
        assert_eq!(parse("installed 0.2.0\nwatched yes\n", NOW), None);
        assert_eq!(parse("state sleeping\n", NOW), None);
        assert_eq!(parse("", NOW), None);
        let said = parse(
            "installed <b>0.2.0</b>\nnewest https://elsewhere.example/\nnewer maybe\nchecked soon\nwatched 1\n\
             state failed\nchanged -4\nerror Not A Word\ndetail tab\there\nsomething else\n",
            NOW,
        )
        .unwrap();
        assert_eq!(
            said,
            Said {
                state: "failed".to_owned(),
                ..Said::default()
            }
        );
        let long = format!("state failed\nerror pull\ndetail {}\n", "x".repeat(301));
        assert_eq!(parse(&long, NOW).unwrap().detail, None);
    }

    #[test]
    fn only_a_failure_has_a_reason() {
        let failed = parse(
            "state failed\nerror pull\ndetail the registry said no (403)\nchanged 1799999999\n",
            NOW,
        )
        .unwrap();
        assert_eq!(failed.error.as_deref(), Some("pull"));
        assert_eq!(failed.detail.as_deref(), Some("the registry said no (403)"));
        let idle = parse("state idle\nerror pull\ndetail left over\n", NOW).unwrap();
        assert_eq!((idle.error, idle.detail), (None, None));
    }

    #[test]
    fn a_run_that_has_been_busy_for_longer_than_it_is_given_is_no_more() {
        let line = |changed: i64| format!("state starting\nchanged {changed}\n");
        assert_eq!(
            parse(&line(NOW - GIVEN_UP_AFTER), NOW).unwrap().state,
            "starting"
        );
        let gone = parse(&line(NOW - GIVEN_UP_AFTER - 1), NOW).unwrap();
        assert_eq!(
            (gone.state.as_str(), gone.error.as_deref()),
            ("failed", Some("gave-up"))
        );
        // Busy since nobody knows when: the same.
        assert_eq!(parse("state pulling\n", NOW).unwrap().state, "failed");
        // What has ended has ended, however long ago.
        assert_eq!(parse("state idle\nchanged 5\n", NOW).unwrap().state, "idle");
    }

    #[test]
    fn asking_leaves_an_empty_file_with_the_name_of_what_is_asked() {
        let dir = std::env::temp_dir().join(format!("pt-update-{}", uuid::Uuid::new_v4()));
        // Nothing was set up: nothing can be asked.
        assert!(ask(&dir, Ask::Check).is_err());
        assert_eq!(asked(&dir), None);
        assert_eq!(said(&dir, NOW), None);

        std::fs::create_dir_all(dir.join("ask")).unwrap();
        std::fs::create_dir_all(dir.join("says")).unwrap();
        ask(&dir, Ask::Check).unwrap();
        assert_eq!(std::fs::read(dir.join("ask/check")).unwrap(), b"");
        assert_eq!(asked(&dir).map(|(ask, _)| ask), Some(Ask::Check));
        // An update includes the check: it is what is waited for.
        ask(&dir, Ask::Update).unwrap();
        assert_eq!(std::fs::read(dir.join("ask/update")).unwrap(), b"");
        assert_eq!(asked(&dir).map(|(ask, _)| ask), Some(Ask::Update));
        std::fs::remove_file(dir.join("ask/update")).unwrap();
        std::fs::remove_file(dir.join("ask/check")).unwrap();
        assert_eq!(asked(&dir), None);

        std::fs::write(dir.join("says/status"), "state idle\nwatched yes\n").unwrap();
        assert!(said(&dir, NOW).unwrap().watched);
        // More than an answer is: not read.
        std::fs::write(
            dir.join("says/status"),
            format!("state idle\n{}", "x".repeat(4096)),
        )
        .unwrap();
        assert_eq!(said(&dir, NOW), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
