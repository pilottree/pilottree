//! A person's own browser, run on a machine: what the server asks for and
//! what the machine says of it.
//!
//! The browser is a container the machine makes from an image its own
//! configuration names. Nothing of it listens on the machine but the one
//! port its picture is sent from; its screen and the channel it is driven
//! through are reached from inside, through the agent
//! ([`crate::message::Down::BrowserTunnel`]).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// One browser that should exist on a machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserSpec {
    pub id: Uuid,
    /// Whose it is, for whoever looks at the machine's containers: an
    /// account's name. Nothing is decided by it.
    pub account: String,
    /// Whether it is to run. One that is not keeps everything it is
    /// signed in to.
    pub run: bool,
    /// What its own sign-in takes: the server's, made for this browser
    /// and told to nobody but its owner's own browser.
    pub secret: String,
    /// The page it opens on.
    pub home: String,
}

impl BrowserSpec {
    /// The name its owner signs in to it by.
    pub const USER: &'static str = "owner";

    fn derived(&self, what: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.secret.as_bytes());
        hasher.update([0]);
        hasher.update(what.as_bytes());
        data_encoding::HEXLOWER.encode(&hasher.finalize())
    }

    /// What the server asks the browser about itself with. Not the
    /// owner's secret, and not to be had from it by anyone who does not
    /// hold it.
    #[must_use]
    pub fn api_token(&self) -> String {
        self.derived("api")
    }

    /// The password of the browser's own administrator, whom nobody
    /// signs in as.
    #[must_use]
    pub fn admin_password(&self) -> String {
        self.derived("admin")
    }
}

/// How a browser is, as its machine sees it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserRun {
    Running,
    #[default]
    Stopped,
    /// It could not be made or started; `error` says why.
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserState {
    pub id: Uuid,
    pub state: BrowserRun,
    pub error: String,
    /// The port its picture is sent from, on the machine.
    pub port: u16,
}

/// What of a browser a tunnel leads to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserPort {
    /// What its owner looks at and types into, over HTTP.
    #[default]
    Screen,
    /// The channel it is driven through and asked which pages are open.
    Control,
}

/// What the machine allows of browsers, when that module is on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserLimits {
    /// The most that run at once.
    pub max: u32,
    /// The image they are made from, as the machine names it.
    pub image: String,
    /// The memory each may use, in bytes; 0 for no limit.
    pub memory: u64,
    /// The address people's own browsers reach this machine at, for the
    /// picture; empty when the machine was not told.
    pub address: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_derived_from_a_secret_is_not_the_secret_and_differs_by_purpose() {
        let spec = BrowserSpec {
            secret: "s3cret".to_owned(),
            ..BrowserSpec::default()
        };
        assert_ne!(spec.api_token(), spec.secret);
        assert_ne!(spec.api_token(), spec.admin_password());
        assert_eq!(spec.api_token().len(), 64);
        let other = BrowserSpec {
            secret: "s3cres".to_owned(),
            ..BrowserSpec::default()
        };
        assert_ne!(spec.api_token(), other.api_token());
        // The same on both ends, whatever their versions: what it was
        // when this was written.
        assert_eq!(
            spec.api_token(),
            "31448897fd09e89038e9a8c1a0ae703bbfdeb98d76acdaa9168fd9adbda735fe"
        );
    }
}
