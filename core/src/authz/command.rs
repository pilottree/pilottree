//! Rules about commands: exceptions, on a node and below, to what the
//! grants and the AI policy say about running one there.
//!
//! - A rule is a pattern and an effect. `docker logs **` *allow*: an AI
//!   need not ask first for that. `rm **` *deny*: nobody runs it through
//!   PilotTree.
//! - The nearest node that has a matching rule decides; where several
//!   match on that node the strictest wins — as with grants.
//! - **A rule never gives what the grants do not.** *Deny* and *approval*
//!   narrow, for a person and for an AI alike. *Allow* does one thing: it
//!   excuses an AI from the node's policy of asking first. It changes
//!   nothing for a person, nothing the AI's owner is not allowed, and
//!   nothing that is denied.
//! - A command is a list of arguments, never a line for a shell, and a
//!   pattern is matched against that list. So a rule about `docker` says
//!   nothing about `sh -c "docker …"`: an *allow* cannot be reached that
//!   way, and a *deny* cannot be relied on against someone who may run a
//!   shell. It is a guard rail, not a wall — the wall is the machine's own
//!   configuration.

use std::fmt;

use uuid::Uuid;

use super::evaluate::{Actor, AuthzError, Decision, Request, Verdict};
use super::model::{Effect, NodeId, Snapshot};

/// One rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(pub Uuid);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Literal(String),
    /// `*`: exactly one argument, whatever it is.
    One,
    /// `**`, last only: every argument that follows, including none.
    Rest,
}

/// What a command must look like for a rule to be about it: words
/// separated by spaces, the first the program. `*` stands for one
/// argument, a final `**` for all that follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    tokens: Vec<Token>,
}

/// Why a text is not a pattern.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("a pattern names a program first")]
    NoProgram,
    #[error("a pattern has at most {0} words")]
    TooLong(usize),
    #[error("`**` stands for everything that follows, so nothing can follow it")]
    RestNotLast,
    #[error("a word of a pattern is at most {0} characters, none of them a control character")]
    BadWord(usize),
}

impl Pattern {
    pub const MAX_WORDS: usize = 32;
    pub const MAX_WORD: usize = 200;

    pub fn parse(text: &str) -> Result<Self, PatternError> {
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.len() > Self::MAX_WORDS {
            return Err(PatternError::TooLong(Self::MAX_WORDS));
        }
        let mut tokens = Vec::with_capacity(words.len());
        for (index, word) in words.iter().enumerate() {
            if word.chars().count() > Self::MAX_WORD || word.chars().any(char::is_control) {
                return Err(PatternError::BadWord(Self::MAX_WORD));
            }
            tokens.push(match *word {
                "*" => Token::One,
                "**" if index + 1 == words.len() => Token::Rest,
                "**" => return Err(PatternError::RestNotLast),
                literal => Token::Literal(literal.to_owned()),
            });
        }
        match tokens.first() {
            Some(Token::Literal(_)) => Ok(Self { tokens }),
            _ => Err(PatternError::NoProgram),
        }
    }

    /// Whether the pattern is about this command.
    ///
    /// The program must be named exactly as the pattern names it. With
    /// `by_name`, a pattern that gives a bare name is also about that
    /// program wherever it lies (`rm` is about `/bin/rm`): right for a rule
    /// that narrows, wrong for one that excuses — `./docker` is not
    /// `docker`.
    #[must_use]
    pub fn matches(&self, argv: &[String], by_name: bool) -> bool {
        let mut given = argv.iter();
        for (index, token) in self.tokens.iter().enumerate() {
            match token {
                Token::Rest => return true,
                Token::One => {
                    if given.next().is_none() {
                        return false;
                    }
                }
                Token::Literal(literal) => {
                    let Some(argument) = given.next() else {
                        return false;
                    };
                    let same = argument == literal
                        || (index == 0
                            && by_name
                            && !literal.contains('/')
                            && argument.rsplit('/').next() == Some(literal.as_str()));
                    if !same {
                        return false;
                    }
                }
            }
        }
        given.next().is_none()
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, token) in self.tokens.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            f.write_str(match token {
                Token::Literal(literal) => literal,
                Token::One => "*",
                Token::Rest => "**",
            })?;
        }
        Ok(())
    }
}

/// "On this node and below, a command like this gets this outcome."
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandRule {
    pub id: RuleId,
    pub node: NodeId,
    pub pattern: Pattern,
    pub effect: Effect,
}

/// The rule that decided, when one matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule: RuleId,
    pub node: NodeId,
    pub effect: Effect,
}

/// The answer about an operation, with what led to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationDecision {
    pub effect: Effect,
    /// What the grants, the AI policy and an emergency stop say.
    pub base: Decision,
    /// The nearest matching rule. It is named even where it changed
    /// nothing, so that whoever looks can see it was considered.
    pub rule: Option<RuleMatch>,
}

impl Snapshot {
    /// Decides an operation: the capability on the node, and — where the
    /// operation is a command — the rules about commands.
    pub fn decide_operation(
        &self,
        request: &Request<'_>,
        command: Option<&[String]>,
    ) -> Result<OperationDecision, AuthzError> {
        let base = self.evaluate(request)?;
        let rule = command.and_then(|argv| self.nearest_rule(request.node, argv));
        let effect = match (base.effect, rule.map(|found| found.effect)) {
            // Nothing lifts a denial; without a rule the grants stand.
            (Effect::Deny, _) | (_, Some(Effect::Deny)) => Effect::Deny,
            (effect, None) => effect,
            (effect, Some(Effect::Approval)) => effect.strictest(Effect::Approval),
            (Effect::Allow, Some(Effect::Allow)) => Effect::Allow,
            (Effect::Approval, Some(Effect::Allow)) => {
                if asks_only_by_policy(request.actor, &base) {
                    Effect::Allow
                } else {
                    Effect::Approval
                }
            }
        };
        Ok(OperationDecision { effect, base, rule })
    }

    /// The strictest matching rule on the nearest node that has one.
    fn nearest_rule(&self, node: NodeId, argv: &[String]) -> Option<RuleMatch> {
        self.path_to_root(node).find_map(|id| {
            self.rules
                .get(&id)?
                .iter()
                .filter(|rule| rule.pattern.matches(argv, rule.effect != Effect::Allow))
                .max_by_key(|rule| rule.effect)
                .map(|rule| RuleMatch {
                    rule: rule.id,
                    node: id,
                    effect: rule.effect,
                })
        })
    }
}

/// Whether an approval is asked only because the node's AI policy says an
/// AI asks first: its owner is allowed outright, and no grant to the AI
/// itself asks or denies.
fn asks_only_by_policy(actor: Actor, base: &Decision) -> bool {
    let (Actor::Ai { .. }, Verdict::Ai(verdict)) = (actor, &base.capability) else {
        return false;
    };
    verdict.owner.effect == Effect::Allow
        && verdict.policy.effect == Effect::Approval
        && verdict
            .ai_grant
            .as_ref()
            .is_none_or(|grant| grant.effect == Effect::Allow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    #[test]
    fn a_pattern_is_words_with_one_and_rest() {
        let pattern = Pattern::parse("  docker   logs ** ").unwrap();
        assert_eq!(pattern.to_string(), "docker logs **");
        assert!(pattern.matches(&argv(&["docker", "logs"]), false));
        assert!(pattern.matches(&argv(&["docker", "logs", "-f", "web"]), false));
        assert!(!pattern.matches(&argv(&["docker", "rm", "web"]), false));
        assert!(!pattern.matches(&argv(&["docker"]), false));

        let pattern = Pattern::parse("systemctl status *").unwrap();
        assert!(pattern.matches(&argv(&["systemctl", "status", "nginx"]), false));
        // One argument is one argument: not none, not two.
        assert!(!pattern.matches(&argv(&["systemctl", "status"]), false));
        assert!(!pattern.matches(&argv(&["systemctl", "status", "nginx", "--now"]), false));

        // Without `**` the command ends where the pattern does.
        let pattern = Pattern::parse("uptime").unwrap();
        assert!(pattern.matches(&argv(&["uptime"]), false));
        assert!(!pattern.matches(&argv(&["uptime", "-p"]), false));
        assert!(!pattern.matches(&[], false));
    }

    #[test]
    fn a_program_is_named_exactly_unless_the_rule_narrows() {
        let pattern = Pattern::parse("rm **").unwrap();
        // Excusing: `./rm` and `/tmp/rm` are not `rm`.
        assert!(pattern.matches(&argv(&["rm", "-rf", "/"]), false));
        assert!(!pattern.matches(&argv(&["/bin/rm", "-rf", "/"]), false));
        assert!(!pattern.matches(&argv(&["./rm"]), false));
        // Narrowing: wherever it lies.
        assert!(pattern.matches(&argv(&["/bin/rm", "-rf", "/"]), true));
        assert!(pattern.matches(&argv(&["./rm"]), true));
        assert!(!pattern.matches(&argv(&["/bin/rmdir", "x"]), true));
        // A pattern that gives a path means that path, either way.
        let pattern = Pattern::parse("/usr/bin/docker ps").unwrap();
        assert!(pattern.matches(&argv(&["/usr/bin/docker", "ps"]), true));
        assert!(!pattern.matches(&argv(&["docker", "ps"]), true));
        // Only the program is looked at by name: an argument is itself.
        let pattern = Pattern::parse("cat passwd").unwrap();
        assert!(!pattern.matches(&argv(&["cat", "/etc/passwd"]), true));
    }

    #[test]
    fn what_is_not_a_pattern_is_refused() {
        assert_eq!(Pattern::parse(""), Err(PatternError::NoProgram));
        assert_eq!(Pattern::parse("   "), Err(PatternError::NoProgram));
        assert_eq!(Pattern::parse("* logs"), Err(PatternError::NoProgram));
        assert_eq!(Pattern::parse("**"), Err(PatternError::NoProgram));
        assert_eq!(
            Pattern::parse("docker ** logs"),
            Err(PatternError::RestNotLast)
        );
        let long = vec!["a"; Pattern::MAX_WORDS + 1].join(" ");
        assert!(matches!(
            Pattern::parse(&long),
            Err(PatternError::TooLong(_))
        ));
        let word = "a".repeat(Pattern::MAX_WORD + 1);
        assert!(matches!(
            Pattern::parse(&word),
            Err(PatternError::BadWord(_))
        ));
        assert!(matches!(
            Pattern::parse("echo \u{1b}[0m"),
            Err(PatternError::BadWord(_))
        ));
        assert!(Pattern::parse(&vec!["a"; Pattern::MAX_WORDS].join(" ")).is_ok());
    }
}
