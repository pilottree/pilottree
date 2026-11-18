//! Keeping the secrets given to a session out of what its terminal shows.
//!
//! This catches a value printed by accident — a program echoing its
//! configuration, a stack trace with a connection string in it. It does
//! not and cannot stop someone in the session from reading a secret on
//! purpose: they have a shell, and can print it backwards.

/// What is shown instead of a secret.
pub const MASK: &[u8] = b"********";
/// A value shorter than this is not hidden: it would blank out half of
/// everything else on the screen.
const SHORTEST: usize = 6;

/// A whole text with the secrets in it replaced.
#[must_use]
pub fn mask_text<S: AsRef<[u8]>>(secrets: &[S], text: &str) -> String {
    if secrets.is_empty() {
        return text.to_owned();
    }
    let mut masker = Masker::new(secrets);
    let mut shown = masker.feed(text.as_bytes());
    shown.extend(masker.flush());
    String::from_utf8_lossy(&shown).into_owned()
}

pub struct Masker {
    /// Longest first, so that a secret containing another is hidden whole.
    secrets: Vec<Vec<u8>>,
    /// The end of what has been seen, when it may be the start of a secret.
    held: Vec<u8>,
}

impl Masker {
    #[must_use]
    pub fn new<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut secrets: Vec<Vec<u8>> = values
            .into_iter()
            .map(|value| value.as_ref().to_vec())
            .filter(|value| value.len() >= SHORTEST)
            .collect();
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        Self {
            secrets,
            held: Vec::new(),
        }
    }

    fn scan(&mut self, seen: &[u8], last: bool) -> Vec<u8> {
        let mut shown = Vec::with_capacity(seen.len());
        let mut at = 0;
        while at < seen.len() {
            let rest = &seen[at..];
            // First, so that a secret which begins with another shorter one
            // is waited for and hidden whole.
            let may_continue =
                |secret: &&Vec<u8>| secret.len() > rest.len() && secret.starts_with(rest);
            if !last && self.secrets.iter().any(|secret| may_continue(&secret)) {
                self.held = rest.to_vec();
                break;
            }
            if let Some(secret) = self.secrets.iter().find(|secret| rest.starts_with(secret)) {
                shown.extend_from_slice(MASK);
                at += secret.len();
            } else {
                shown.push(seen[at]);
                at += 1;
            }
        }
        shown
    }

    /// Takes the next piece of output and returns what may be shown now.
    /// A secret split between two pieces is still hidden: the end of a
    /// piece that may be the start of one is kept until the next.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() {
            return chunk.to_vec();
        }
        let mut seen = std::mem::take(&mut self.held);
        seen.extend_from_slice(chunk);
        self.scan(&seen, false)
    }

    /// Whether something is being kept back.
    #[must_use]
    pub fn holding(&self) -> bool {
        !self.held.is_empty()
    }

    /// Gives up what was kept back: nothing more came, so it was not the
    /// start of a secret after all. A whole secret in it stays hidden.
    pub fn flush(&mut self) -> Vec<u8> {
        let held = std::mem::take(&mut self.held);
        self.scan(&held, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[test]
    fn a_secret_is_replaced_wherever_it_appears() {
        let mut masker = Masker::new(["sk_test_4eC39HqLyjWDarjtT1zdp7dc", "hunter2-hunter2"]);
        let shown =
            masker.feed(b"KEY=sk_test_4eC39HqLyjWDarjtT1zdp7dc\r\npw: hunter2-hunter2!\r\n");
        assert_eq!(text(&shown), "KEY=********\r\npw: ********!\r\n");
        assert!(!masker.holding());
    }

    #[test]
    fn a_secret_split_between_pieces_is_still_hidden() {
        let mut masker = Masker::new(["correct-horse-battery"]);
        let mut shown = masker.feed(b"the password is correct-ho");
        // The start of what may be the secret is not shown yet.
        assert_eq!(text(&shown), "the password is ");
        assert!(masker.holding());
        shown.extend(masker.feed(b"rse-batt"));
        shown.extend(masker.feed(b"ery, remember it"));
        assert_eq!(text(&shown), "the password is ********, remember it");
        assert!(!masker.holding());
    }

    #[test]
    fn what_only_looked_like_the_start_of_a_secret_is_shown_after_all() {
        let mut masker = Masker::new(["correct-horse-battery"]);
        let mut shown = masker.feed(b"that is corr");
        assert_eq!(text(&shown), "that is ");
        shown.extend(masker.feed(b"ect, yes"));
        assert_eq!(text(&shown), "that is correct, yes");
        // And when nothing more comes, what was kept is given up.
        let mut shown = masker.feed(b"$ cor");
        assert_eq!(text(&shown), "$ ");
        shown.extend(masker.flush());
        assert_eq!(text(&shown), "$ cor");
    }

    #[test]
    fn a_short_value_is_left_alone_and_the_longer_of_two_wins() {
        let mut masker = Masker::new(["abc", "secret-value", "secret-value-longer"]);
        assert_eq!(text(&masker.feed(b"abc ")), "abc ");
        let mut shown = masker.feed(b"secret-value-longer secret-value.");
        shown.extend(masker.flush());
        assert_eq!(text(&shown), "******** ********.");
        // The shorter one at the very end may be the start of the longer:
        // it is kept, and hidden when nothing more comes.
        let mut shown = masker.feed(b"x secret-value");
        assert_eq!(text(&shown), "x ");
        shown.extend(masker.flush());
        assert_eq!(text(&shown), "x ********");
        // No secrets at all: nothing is touched or kept.
        let mut plain = Masker::new(Vec::<String>::new());
        assert_eq!(plain.feed(b"anything"), b"anything");
    }

    proptest! {
        /// However the output is cut into pieces, the secret never comes
        /// through, and everything else does, in order.
        #[test]
        fn no_cut_lets_a_secret_through(
            before in "[a-z =:\\r\\n]{0,40}",
            after in "[a-z =:\\r\\n]{0,40}",
            cuts in prop::collection::vec(0usize..120, 0..6),
        ) {
            let secret = "S3cr3t-Va1ue-0f-the-t3st";
            let whole = format!("{before}{secret}{after}{secret}");
            let mut cuts: Vec<usize> = cuts.into_iter().map(|cut| cut.min(whole.len())).collect();
            cuts.sort_unstable();
            let mut masker = Masker::new([secret]);
            let mut shown = Vec::new();
            let mut from = 0;
            for cut in cuts {
                shown.extend(masker.feed(&whole.as_bytes()[from..cut]));
                from = cut;
            }
            shown.extend(masker.feed(&whole.as_bytes()[from..]));
            shown.extend(masker.flush());
            let shown = text(&shown);
            prop_assert!(!shown.contains(secret));
            prop_assert_eq!(shown, format!("{before}********{after}********"));
        }
    }
}
