//! What a turn touched and whether anything was verified, decided by rules
//! from what was done — never from what the AI says of itself (SPEC §7).
//!
//! The rules are data: which paths carry which risk, which commands count
//! as a test, a build or a check. The server keeps them as settings; what
//! is here is only how a rule is applied.

use std::collections::BTreeSet;

/// Whether a path fits a pattern. In a pattern `?` is any one character
/// that is not `/`, `*` any run of such characters, and `**` any run of
/// characters at all. A pattern without a `/` is looked for in the last
/// part of the path, so `*.sql` finds one wherever it lies.
#[must_use]
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let subject = if pattern.contains('/') {
        path
    } else {
        path.rsplit('/').next().unwrap_or(path)
    };
    let pattern: Vec<char> = pattern.chars().collect();
    let subject: Vec<char> = subject.chars().collect();
    glob(&pattern, &subject)
}

fn glob(pattern: &[char], text: &[char]) -> bool {
    // `reach[i]`: whether the pattern so far can end after `i` characters.
    let mut reach = vec![false; text.len() + 1];
    reach[0] = true;
    let mut at = 0;
    while at < pattern.len() {
        let mut next = vec![false; text.len() + 1];
        match pattern[at] {
            '*' => {
                let across = pattern.get(at + 1) == Some(&'*');
                if across {
                    at += 1;
                    // `**/` also stands for no directory at all.
                    if pattern.get(at + 1) == Some(&'/') {
                        let mut without = reach.clone();
                        let mut open = false;
                        for i in 0..=text.len() {
                            open |= reach[i];
                            if open && i > 0 && text[i - 1] == '/' {
                                without[i] = true;
                            }
                        }
                        reach = without;
                        at += 2;
                        continue;
                    }
                }
                let mut open = false;
                for i in 0..=text.len() {
                    if i > 0 && !across && text[i - 1] == '/' {
                        open = false;
                    }
                    open |= reach[i];
                    next[i] = open;
                }
            }
            wanted => {
                for i in 0..text.len() {
                    let fits = if wanted == '?' {
                        text[i] != '/'
                    } else {
                        text[i] == wanted
                    };
                    if reach[i] && fits {
                        next[i + 1] = true;
                    }
                }
            }
        }
        reach = next;
        at += 1;
    }
    reach[text.len()]
}

/// Paths that carry a risk, and the name of the risk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskRule {
    pub tag: String,
    pub paths: Vec<String>,
}

/// The risks the changed paths carry, by the rules.
#[must_use]
pub fn risks<'a>(rules: &[RiskRule], paths: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for path in paths {
        for rule in rules {
            if !found.contains(&rule.tag)
                && rule.paths.iter().any(|pattern| path_matches(pattern, path))
            {
                found.insert(rule.tag.clone());
            }
        }
    }
    found
}

/// Commands that verify something, and what kind of verification it is:
/// `test`, `build` or `check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyRule {
    pub kind: String,
    /// Each is words that must follow one another in the command; `*` is
    /// any one word. A program is known by its name wherever it lies.
    pub commands: Vec<String>,
}

/// The commands of a command line, each as its words, as far as telling
/// what it runs goes: cut where commands are joined, then at blanks, a
/// path reduced to its last part.
fn commands(line: &str) -> Vec<Vec<&str>> {
    line.split(|c: char| ";&|()\n".contains(c))
        .map(|command| {
            command
                .split_whitespace()
                .map(|word| word.rsplit('/').next().unwrap_or(word))
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|words| !words.is_empty())
        .collect()
}

/// The kind of verification a command is, by the first rule that fits.
#[must_use]
pub fn verification<'a>(rules: &'a [VerifyRule], command: &str) -> Option<&'a str> {
    let said = commands(command);
    rules.iter().find_map(|rule| {
        let fits = rule.commands.iter().any(|pattern| {
            let wanted: Vec<&str> = pattern.split_whitespace().collect();
            !wanted.is_empty()
                && said.iter().any(|words| {
                    words.windows(wanted.len()).any(|window| {
                        window
                            .iter()
                            .zip(&wanted)
                            .all(|(word, want)| *want == "*" || word == want)
                    })
                })
        });
        fits.then_some(rule.kind.as_str())
    })
}

/// What a text holds that has the shape of a credential: the names of the
/// shapes found. A hint that something should be looked at — it finds what
/// is common and well formed, nothing more.
#[must_use]
pub fn suspected_secrets(text: &str) -> BTreeSet<&'static str> {
    // name, what it starts with, how many characters of a key follow at least.
    const SHAPES: [(&str, &str, usize); 9] = [
        ("access_key", "AKIA", 16),
        ("access_key", "ASIA", 16),
        ("token", "ghp_", 30),
        ("token", "gho_", 30),
        ("token", "ghs_", 30),
        ("token", "github_pat_", 30),
        ("token", "glpat-", 20),
        ("token", "xoxb-", 20),
        ("api_key", "sk-", 32),
    ];
    let mut found = BTreeSet::new();
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----") {
        found.insert("private_key");
    }
    let key_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    for (name, prefix, least) in SHAPES {
        let mut rest = text;
        while let Some(at) = rest.find(prefix) {
            let before = rest[..at].chars().next_back();
            let after = &rest[at + prefix.len()..];
            let run = after.chars().take_while(|&c| key_char(c)).count();
            // Not the middle of a longer word, and long enough to be one.
            if before.is_none_or(|c| !key_char(c)) && run >= least {
                found.insert(name);
                break;
            }
            rest = after;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_pattern_without_a_directory_is_looked_for_in_the_name() {
        for (pattern, path) in [
            ("*.sql", "db/migrations/0007_turns.sql"),
            ("*.sql", "schema.sql"),
            ("Cargo.lock", "Cargo.lock"),
            ("Cargo.lock", "tools/Cargo.lock"),
            (".env*", "deploy/.env.production"),
            ("?.txt", "a.txt"),
        ] {
            assert!(path_matches(pattern, path), "{pattern} {path}");
        }
        for (pattern, path) in [
            ("*.sql", "db/sql/readme.md"),
            ("Cargo.lock", "Cargo.lock.bak"),
            ("?.txt", "ab.txt"),
            (".env*", "src/environment.rs"),
        ] {
            assert!(!path_matches(pattern, path), "{pattern} {path}");
        }
    }

    #[test]
    fn a_pattern_with_a_directory_is_about_the_whole_path() {
        for (pattern, path) in [
            ("**/migrations/**", "server/migrations/0007_turns.sql"),
            ("**/migrations/**", "migrations/0007_turns.sql"),
            ("migrations/*", "migrations/0007_turns.sql"),
            ("src/**/authz/**", "src/authz/mod.rs"),
            ("src/**/authz/**", "src/a/b/authz/x/y.rs"),
            ("deploy/**", "deploy/compose.yml"),
            (".github/workflows/*", ".github/workflows/ci.yml"),
        ] {
            assert!(path_matches(pattern, path), "{pattern} {path}");
        }
        for (pattern, path) in [
            // One star stays within its directory.
            ("migrations/*", "migrations/old/0001.sql"),
            ("migrations/*", "server/migrations/0001.sql"),
            ("**/migrations/**", "docs/migrations.md"),
            ("deploy/**", "docs/deploy/readme.md"),
            ("src/**/authz/**", "src/authz.rs"),
        ] {
            assert!(!path_matches(pattern, path), "{pattern} {path}");
        }
    }

    #[test]
    fn risks_are_what_the_rules_say_of_the_paths() {
        let rules = vec![
            RiskRule {
                tag: "schema".to_owned(),
                paths: vec!["**/migrations/**".to_owned(), "*.sql".to_owned()],
            },
            RiskRule {
                tag: "dependencies".to_owned(),
                paths: vec!["*.lock".to_owned()],
            },
        ];
        let found = risks(
            &rules,
            ["src/main.rs", "db/migrations/0002.sql", "Cargo.lock"],
        );
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            ["dependencies", "schema"]
        );
        assert!(risks(&rules, ["src/main.rs", "README.md"]).is_empty());
        assert!(risks(&[], ["db/migrations/0002.sql"]).is_empty());
    }

    #[test]
    fn a_command_is_a_verification_when_a_rule_names_it() {
        let rule = |kind: &str, commands: &[&str]| VerifyRule {
            kind: kind.to_owned(),
            commands: commands.iter().map(|&c| c.to_owned()).collect(),
        };
        let rules = vec![
            rule("test", &["cargo test", "npm test", "pytest", "make test"]),
            rule("build", &["cargo build", "npm run build", "tsc"]),
            rule("check", &["cargo clippy", "npm run * lint", "make check"]),
        ];
        for (command, kind) in [
            ("cargo test --workspace", Some("test")),
            ("cd server && cargo test -p api", Some("test")),
            ("(cargo build 2>&1) | tail", Some("build")),
            ("./node_modules/.bin/tsc --noEmit", Some("build")),
            ("/usr/bin/pytest -q", Some("test")),
            ("npm run -s lint", Some("check")),
            ("make check; echo done", Some("check")),
            // Words that only look alike.
            ("cargo testify", None),
            ("echo cargo; test -f x", None),
            ("cat pytest.ini", None),
            ("npm run lint", None),
            ("", None),
        ] {
            assert_eq!(verification(&rules, command), kind, "{command}");
        }
        // The first rule that fits names it.
        let both = vec![rule("check", &["make *"]), rule("test", &["make test"])];
        assert_eq!(verification(&both, "make test"), Some("check"));
        assert_eq!(verification(&[rule("test", &[""])], "anything"), None);
    }

    #[test]
    fn what_has_the_shape_of_a_credential_is_noticed() {
        let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let block = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----";
        assert_eq!(
            suspected_secrets(&format!("export AWS_ACCESS_KEY_ID={key}")),
            ["access_key"].into()
        );
        assert_eq!(
            suspected_secrets(&format!("token: {token}\n{block}")),
            ["private_key", "token"].into()
        );
        assert_eq!(
            suspected_secrets(&format!("x sk-{} y", "k".repeat(40))),
            ["api_key"].into()
        );
        for plain in [
            "",
            "the task-force met; risk-free",
            "AKIA is a prefix",
            "ghp_short",
            // The middle of a longer word is not the start of a key.
            &format!("mask-{}", "k".repeat(40)),
            "-----BEGIN CERTIFICATE-----",
        ] {
            assert!(suspected_secrets(plain).is_empty(), "{plain}");
        }
    }

    proptest! {
        /// A pattern with no special character fits exactly itself.
        #[test]
        fn a_plain_pattern_is_an_exact_path(path in "[a-z]{1,6}(/[a-z.]{1,6}){1,3}", other in "[a-z]{1,6}(/[a-z.]{1,6}){1,3}") {
            prop_assert!(path_matches(&path, &path));
            prop_assert_eq!(path_matches(&path, &other), path == other);
        }

        /// `**` fits anything; and no pattern or path makes it panic.
        #[test]
        fn matching_never_panics(pattern in "[a-z*?/.]{0,12}", path in "\\PC{0,24}") {
            let _ = path_matches(&pattern, &path);
            let below = format!("a/{path}");
            prop_assert!(path_matches("a/**", &below));
        }

        #[test]
        fn looking_for_credentials_never_panics(text in "\\PC{0,200}") {
            let _ = suspected_secrets(&text);
            let _ = verification(&[VerifyRule { kind: "test".to_owned(), commands: vec!["a *".to_owned()] }], &text);
        }
    }
}
