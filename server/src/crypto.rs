//! Random tokens, hashes, password hashing, one-time codes and the master
//! key. Small on purpose: every primitive is a well-known one from a
//! maintained crate, and this file only says how they are put together.

use std::path::Path;

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Fills a buffer from the operating system's generator.
fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the operating system provides randomness");
    bytes
}

/// A random token of 256 bits, in URL-safe base64.
#[must_use]
pub fn random_token() -> String {
    BASE64URL_NOPAD.encode(&random::<32>())
}

/// A code a person may have to type: 20 base32 characters in groups of five.
#[must_use]
pub fn random_code() -> String {
    let raw = BASE32_NOPAD.encode(&random::<13>());
    raw.as_bytes()[..20]
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

/// Codes are compared without their dashes and in upper case.
#[must_use]
pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// SHA-256. Tokens and codes are random, so a plain hash is what is stored:
/// nothing can be guessed back from it.
#[must_use]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

// ───────────────────────── passwords ─────────────────────────

/// Argon2id. The default parameters are the crate's (19 MiB, 2 passes);
/// tests use cheap ones.
#[derive(Clone, Default)]
pub struct Passwords {
    argon2: Argon2<'static>,
}

impl Passwords {
    /// Parameters that make a hash cost almost nothing. For tests only.
    #[must_use]
    pub fn cheap() -> Self {
        let params = argon2::Params::new(8, 1, 1, None).expect("valid Argon2 parameters");
        Self {
            argon2: Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params),
        }
    }

    #[must_use]
    pub fn hash(&self, password: &str) -> String {
        self.argon2
            .hash_password(password.as_bytes())
            .expect("hashing a password does not fail")
            .to_string()
    }

    /// Whether the password is the one that was hashed. A hash that cannot
    /// be read counts as a mismatch.
    #[must_use]
    pub fn verify(&self, password: &str, hash: &str) -> bool {
        PasswordHash::new(hash).is_ok_and(|parsed| {
            self.argon2
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
        })
    }
}

// ───────────────────────── time-based one-time codes ─────────────────────────

/// RFC 6238 with the defaults every authenticator app uses: SHA-1, six
/// digits, thirty seconds.
pub mod totp {
    use hmac::KeyInit;

    use super::{BASE32_NOPAD, Hmac, Mac, Sha1, random};

    pub const STEP_SECONDS: i64 = 30;

    /// A new secret of 160 bits.
    #[must_use]
    pub fn new_secret() -> Vec<u8> {
        random::<20>().to_vec()
    }

    /// The secret as an authenticator app wants it typed.
    #[must_use]
    pub fn secret_text(secret: &[u8]) -> String {
        BASE32_NOPAD.encode(secret)
    }

    #[must_use]
    pub fn step_at(unix_seconds: i64) -> i64 {
        unix_seconds.div_euclid(STEP_SECONDS)
    }

    /// The six digits for a time step.
    #[must_use]
    pub fn code(secret: &[u8], step: i64) -> String {
        let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes a key of any length");
        mac.update(&step.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let offset = usize::from(digest[19] & 0x0f);
        let binary = u32::from_be_bytes([
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        format!("{:06}", binary % 1_000_000)
    }

    /// The time step a code is valid for, looking one step either side of
    /// now and only after `last_step` — so a code works once.
    #[must_use]
    pub fn matching_step(
        secret: &[u8],
        given: &str,
        unix_seconds: i64,
        last_step: Option<i64>,
    ) -> Option<i64> {
        let given = given.trim();
        let now = step_at(unix_seconds);
        (now - 1..=now + 1)
            .filter(|step| last_step.is_none_or(|last| *step > last))
            .find(|step| super::constant_time_eq(code(secret, *step).as_bytes(), given.as_bytes()))
    }

    /// The link an authenticator app reads from a QR code.
    #[must_use]
    pub fn uri(issuer: &str, account: &str, secret: &[u8]) -> String {
        let escape = |text: &str| {
            text.bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                        (b as char).to_string()
                    }
                    other => format!("%{other:02X}"),
                })
                .collect::<String>()
        };
        format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
            escape(issuer),
            escape(account),
            secret_text(secret),
            escape(issuer)
        )
    }
}

// ───────────────────────── the master key ─────────────────────────

/// Encrypts the few things in the database that must not be readable from a
/// dump alone (one-time-code secrets). It lives in the data directory, so it
/// is part of a backup — which is why a backup is always encrypted.
#[derive(Clone)]
pub struct MasterKey(Key);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("cannot use the key file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("the key file {0} does not hold a 256-bit key")]
    Malformed(String),
}

impl MasterKey {
    /// Reads `keys/master.key` under the data directory, creating it — with
    /// a new random key, readable by this user only — when it is not there.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, KeyError> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        let dir = data_dir.join("keys");
        let path = dir.join("master.key");
        let io = |source| KeyError::Io {
            path: path.display().to_string(),
            source,
        };
        match std::fs::read(&path) {
            Ok(bytes) => {
                let key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| KeyError::Malformed(path.display().to_string()))?;
                Ok(Self(key.into()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&dir)
                    .map_err(io)?;
                let key = random::<32>();
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(io)?;
                file.write_all(&key).map_err(io)?;
                file.sync_all().map_err(io)?;
                tracing::warn!(path = %path.display(), "created the master key; keep a copy of it somewhere safe");
                Ok(Self(key.into()))
            }
            Err(error) => Err(io(error)),
        }
    }

    /// A key that exists only in memory. For tests.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self(random::<32>().into())
    }

    /// Nonce followed by ciphertext.
    #[must_use]
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = random::<24>();
        let ciphertext = XChaCha20Poly1305::new(&self.0)
            .encrypt(&XNonce::from(nonce), plaintext)
            .expect("encryption does not fail");
        [nonce.as_slice(), &ciphertext].concat()
    }

    /// `None` when the data was not encrypted with this key or was altered.
    #[must_use]
    pub fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        let (nonce, ciphertext) = data.split_at_checked(24)?;
        let nonce: [u8; 24] = nonce.try_into().ok()?;
        XChaCha20Poly1305::new(&self.0)
            .decrypt(&XNonce::from(nonce), ciphertext)
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B (SHA-1 rows, truncated to six digits).
    #[test]
    fn totp_matches_the_rfc_vectors() {
        let secret = b"12345678901234567890";
        for (seconds, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(
                totp::code(secret, totp::step_at(seconds)),
                expected,
                "at {seconds}"
            );
        }
    }

    #[test]
    fn a_code_is_accepted_one_step_either_side_and_only_once() {
        let secret = totp::new_secret();
        let now = 1_800_000_000;
        let step = totp::step_at(now);
        for offset in [-1, 0, 1] {
            let code = totp::code(&secret, step + offset);
            assert_eq!(
                totp::matching_step(&secret, &code, now, None),
                Some(step + offset)
            );
        }
        let old = totp::code(&secret, step - 2);
        assert_eq!(totp::matching_step(&secret, &old, now, None), None);
        let current = totp::code(&secret, step);
        assert_eq!(
            totp::matching_step(&secret, &current, now, Some(step)),
            None,
            "used already"
        );
        assert_eq!(totp::matching_step(&secret, "000000x", now, None), None);
    }

    #[test]
    fn a_password_verifies_against_its_own_hash_only() {
        let passwords = Passwords::cheap();
        let hash = passwords.hash("correct horse battery staple");
        assert!(hash.starts_with("$argon2id$"));
        assert!(passwords.verify("correct horse battery staple", &hash));
        assert!(!passwords.verify("correct horse battery stapl", &hash));
        assert!(!passwords.verify("anything", "not a hash"));
        assert_ne!(
            hash,
            passwords.hash("correct horse battery staple"),
            "salted"
        );
    }

    #[test]
    fn the_master_key_round_trips_and_detects_tampering() {
        let key = MasterKey::ephemeral();
        let sealed = key.encrypt(b"secret");
        assert_eq!(key.decrypt(&sealed).as_deref(), Some(b"secret".as_slice()));
        assert_ne!(sealed, key.encrypt(b"secret"), "a fresh nonce each time");
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(key.decrypt(&altered), None);
        assert_eq!(MasterKey::ephemeral().decrypt(&sealed), None);
        assert_eq!(key.decrypt(b"short"), None);
    }

    #[test]
    fn the_master_key_file_is_created_once_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pt-key-test-{}", random_token()));
        let first = MasterKey::load_or_create(&dir).unwrap();
        let sealed = first.encrypt(b"x");
        let again = MasterKey::load_or_create(&dir).unwrap();
        assert_eq!(again.decrypt(&sealed).as_deref(), Some(b"x".as_slice()));
        let mode = std::fs::metadata(dir.join("keys/master.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn codes_are_typed_with_or_without_dashes() {
        let code = random_code();
        assert_eq!(code.len(), 23);
        assert_eq!(normalize_code(&code.to_lowercase()), code.replace('-', ""));
    }
}
