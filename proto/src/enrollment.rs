//! The enrolment code: what the person installing an agent is given.
//!
//! It carries the server's public key, so the agent knows from its very
//! first connection whom it must be talking to, and a one-time secret that
//! binds the agent's own new key to the place prepared for it.

use std::fmt;
use std::str::FromStr;

const PREFIX: &str = "pte1";

#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentCode {
    pub server_key: [u8; 32],
    pub secret: String,
}

impl fmt::Debug for EnrollmentCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentCode")
            .field("server_key", &crate::encode_key(&self.server_key))
            .finish_non_exhaustive()
    }
}

impl fmt::Display for EnrollmentCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}.{}.{}",
            crate::encode_key(&self.server_key),
            self.secret
        )
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("that is not an enrolment code")]
pub struct NotACode;

impl FromStr for EnrollmentCode {
    type Err = NotACode;

    fn from_str(text: &str) -> Result<Self, NotACode> {
        let mut parts = text.trim().split('.');
        let (Some(PREFIX), Some(key), Some(secret), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(NotACode);
        };
        let server_key = crate::decode_key(key).ok_or(NotACode)?;
        let plausible = (16..=128).contains(&secret.len())
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !plausible {
            return Err(NotACode);
        }
        Ok(Self {
            server_key,
            secret: secret.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_reads_back_and_nothing_else_does() {
        let code = EnrollmentCode {
            server_key: [7; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        };
        let text = code.to_string();
        assert!(text.starts_with("pte1."));
        assert_eq!(format!("  {text}\n").parse::<EnrollmentCode>(), Ok(code));
        for bad in [
            "",
            "pte1",
            "pte1..",
            "pte2.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc.abcdefghijklmnopqrstuvwx",
            "pte1.short.abcdefghijklmnopqrstuvwx",
            "pte1.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc.short",
            "pte1.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc.abcdefghijklmnopqrstuvwx.more",
            "pte1.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc.abcdefghijklmnop qrstuvwx",
        ] {
            assert_eq!(bad.parse::<EnrollmentCode>(), Err(NotACode), "{bad}");
        }
    }

    #[test]
    fn the_secret_is_not_printed_by_accident() {
        let code = EnrollmentCode {
            server_key: [7; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        };
        assert!(!format!("{code:?}").contains("abcdefgh"));
    }
}
