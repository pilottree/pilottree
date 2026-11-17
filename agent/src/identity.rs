//! Who this agent is: its key pair, the server it enrolled with and that
//! server's key. Kept in one file only the agent's user can read.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use pilottree_proto::channel::Keypair;
use pilottree_proto::enrollment::EnrollmentCode;
use pilottree_proto::{decode_key, encode_key};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    /// The address the server is reached at, `https://…`.
    pub server_url: String,
    /// The server's public key. A server that cannot prove it is not spoken to.
    pub server_key: String,
    pub public_key: String,
    private_key: String,
    /// Set once the server has accepted the agent.
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    /// The enrolment secret, until it has been used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_secret: Option<String>,
    /// The key the server signs agent programs with, as told at enrolment.
    #[serde(default)]
    pub update_key: Option<String>,
    /// The key the server signs operation tickets with: the first one it
    /// said, kept. A ticket signed by any other is not acted on.
    #[serde(default)]
    pub ticket_key: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("this agent has not been enrolled: run `pt-agent enroll --server URL --code CODE`")]
    Missing,
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("{0} is damaged: {1}")]
    Damaged(PathBuf, String),
    #[error("the server address must start with http:// or https://")]
    BadUrl,
    #[error("that is not an enrolment code")]
    BadCode,
    #[error("a key pair could not be made")]
    Keys,
}

/// Writes a file that is either the old content or the new, never half of
/// one, readable by its owner alone.
pub fn write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let temporary = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

impl Identity {
    #[must_use]
    pub fn path(state: &Path) -> PathBuf {
        state.join("identity.json")
    }

    /// A new identity for a new enrolment: a fresh key pair, the server's key
    /// taken from the code.
    pub fn new(server_url: &str, code: &str) -> Result<Self, IdentityError> {
        let server_url = server_url.trim().trim_end_matches('/').to_owned();
        if !(server_url.starts_with("https://") || server_url.starts_with("http://")) {
            return Err(IdentityError::BadUrl);
        }
        let code: EnrollmentCode = code.parse().map_err(|_| IdentityError::BadCode)?;
        let keys = Keypair::generate().map_err(|_| IdentityError::Keys)?;
        Ok(Self {
            server_url,
            server_key: encode_key(&code.server_key),
            public_key: encode_key(&keys.public),
            private_key: encode_key(&keys.private),
            agent_id: None,
            pending_secret: Some(code.secret),
            update_key: None,
            ticket_key: None,
        })
    }

    pub fn load(state: &Path) -> Result<Self, IdentityError> {
        let path = Self::path(state);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(IdentityError::Missing);
            }
            Err(error) => return Err(IdentityError::Io(path, error)),
        };
        let identity: Self = serde_json::from_str(&text)
            .map_err(|error| IdentityError::Damaged(path.clone(), error.to_string()))?;
        if identity.keys().is_none() || decode_key(&identity.server_key).is_none() {
            return Err(IdentityError::Damaged(
                path,
                "a key is not a key".to_owned(),
            ));
        }
        Ok(identity)
    }

    pub fn save(&self, state: &Path) -> Result<(), IdentityError> {
        let path = Self::path(state);
        std::fs::create_dir_all(state)
            .map_err(|error| IdentityError::Io(state.to_owned(), error))?;
        let text = serde_json::to_vec_pretty(self).expect("an identity is serialisable");
        write_private(&path, &text).map_err(|error| IdentityError::Io(path, error))
    }

    #[must_use]
    pub fn keys(&self) -> Option<Keypair> {
        Some(Keypair {
            private: decode_key(&self.private_key)?,
            public: decode_key(&self.public_key)?,
        })
    }

    #[must_use]
    pub fn server_public_key(&self) -> Option<[u8; 32]> {
        decode_key(&self.server_key)
    }

    /// `wss://host/agent/v1` for `https://host`.
    #[must_use]
    pub fn websocket_url(&self) -> String {
        let (scheme, rest) = match self.server_url.strip_prefix("https://") {
            Some(rest) => ("wss://", rest),
            None => (
                "ws://",
                self.server_url
                    .strip_prefix("http://")
                    .unwrap_or(&self.server_url),
            ),
        };
        format!("{scheme}{rest}{}", pilottree_proto::PATH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn code() -> String {
        EnrollmentCode {
            server_key: [9; 32],
            secret: "abcdefghijklmnopqrstuvwx".to_owned(),
        }
        .to_string()
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pt-agent-test-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn an_identity_is_kept_private_and_read_back() {
        let state = scratch("identity");
        assert!(matches!(
            Identity::load(&state),
            Err(IdentityError::Missing)
        ));
        let identity = Identity::new("https://tree.example.com/", &code()).unwrap();
        identity.save(&state).unwrap();
        let mode = std::fs::metadata(Identity::path(&state))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let loaded = Identity::load(&state).unwrap();
        assert_eq!(loaded.server_url, "https://tree.example.com");
        assert_eq!(loaded.server_public_key(), Some([9; 32]));
        assert_eq!(
            loaded.keys().unwrap().public,
            identity.keys().unwrap().public
        );
        assert_eq!(
            loaded.pending_secret.as_deref(),
            Some("abcdefghijklmnopqrstuvwx")
        );
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn the_address_decides_the_websocket_scheme() {
        let secure = Identity::new("https://tree.example.com", &code()).unwrap();
        assert_eq!(secure.websocket_url(), "wss://tree.example.com/agent/v1");
        let plain = Identity::new("http://10.0.0.5:8080", &code()).unwrap();
        assert_eq!(plain.websocket_url(), "ws://10.0.0.5:8080/agent/v1");
        assert!(matches!(
            Identity::new("tree.example.com", &code()),
            Err(IdentityError::BadUrl)
        ));
        assert!(matches!(
            Identity::new("https://tree.example.com", "nope"),
            Err(IdentityError::BadCode)
        ));
    }
}
