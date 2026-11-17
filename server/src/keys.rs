//! The server's own long-lived keys besides the master key: the one agents
//! know it by, and the one it signs with. Files in the data directory, so
//! they are part of a backup — and a restored server is still the server
//! its agents enrolled with.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use pilottree_proto::channel::Keypair;

use crate::crypto::KeyError;

/// Reads a key file under `keys/`, creating it — readable by this user
/// only — from `make` when it is not there.
fn load_or_create(
    data_dir: &Path,
    name: &str,
    length: usize,
    make: impl FnOnce() -> Vec<u8>,
) -> Result<Vec<u8>, KeyError> {
    let dir = data_dir.join("keys");
    let path = dir.join(name);
    let io = |source| KeyError::Io {
        path: path.display().to_string(),
        source,
    };
    match std::fs::read(&path) {
        Ok(bytes) if bytes.len() == length => Ok(bytes),
        Ok(_) => Err(KeyError::Malformed(path.display().to_string())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(io)?;
            let key = make();
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(io)?;
            file.write_all(&key).map_err(io)?;
            file.sync_all().map_err(io)?;
            tracing::info!(path = %path.display(), "created a key");
            Ok(key)
        }
        Err(error) => Err(io(error)),
    }
}

#[derive(Clone)]
pub struct ServerKeys {
    /// What agents know the server by: pinned by each at its enrolment.
    pub channel: Keypair,
    /// Signs the agent programs the server offers.
    pub signing: [u8; 32],
}

fn random_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the operating system provides randomness");
    bytes
}

fn new_channel_key() -> Keypair {
    Keypair::generate().expect("a key pair can be generated")
}

impl ServerKeys {
    pub fn load_or_create(data_dir: &Path) -> Result<Self, KeyError> {
        // Private half, then public half.
        let channel = load_or_create(data_dir, "agent-channel.key", 64, || {
            let pair = new_channel_key();
            [pair.private, pair.public].concat()
        })?;
        let signing = load_or_create(data_dir, "signing.key", 32, || random_32().to_vec())?;
        Ok(Self {
            channel: Keypair {
                private: channel[..32].try_into().expect("32 bytes"),
                public: channel[32..].try_into().expect("32 bytes"),
            },
            signing: signing.try_into().expect("32 bytes"),
        })
    }

    /// Keys that exist only in memory. For tests.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            channel: new_channel_key(),
            signing: random_32(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn keys_are_made_once_and_kept_private() {
        let dir = std::env::temp_dir().join(format!("pt-keys-{}", uuid::Uuid::new_v4()));
        let first = ServerKeys::load_or_create(&dir).unwrap();
        let again = ServerKeys::load_or_create(&dir).unwrap();
        assert_eq!(first.channel.public, again.channel.public);
        assert_eq!(first.channel.private, again.channel.private);
        assert_eq!(first.signing, again.signing);
        for name in ["agent-channel.key", "signing.key"] {
            let mode = std::fs::metadata(dir.join("keys").join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        // A file of the wrong size is not silently replaced.
        std::fs::write(dir.join("keys/signing.key"), b"short").unwrap();
        assert!(ServerKeys::load_or_create(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
