//! A newer agent program, and the signature without which no agent runs it.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What exactly is being offered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    /// What it runs on, `x86_64-linux`.
    pub target: String,
    pub size: u64,
    /// Of the whole file, in hexadecimal.
    pub sha256: String,
}

impl Manifest {
    /// Describes a program held in memory.
    #[must_use]
    pub fn of(version: &str, target: &str, program: &[u8]) -> Self {
        Self {
            version: version.to_owned(),
            target: target.to_owned(),
            size: program.len() as u64,
            sha256: hex(&Sha256::digest(program)),
        }
    }

    /// The bytes a signature is made over. One field a line, under a label
    /// no other kind of signed thing uses, so a signature cannot be moved
    /// from one meaning to another.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        format!(
            "pilottree agent program 1\n{}\n{}\n{}\n{}\n",
            self.version, self.target, self.size, self.sha256
        )
        .into_bytes()
    }

    /// Whether the fields could be told apart in [`Self::signed_bytes`].
    fn well_formed(&self) -> bool {
        let line =
            |text: &str| !text.is_empty() && text.len() <= 100 && !text.contains(['\n', '\r']);
        line(&self.version)
            && line(&self.target)
            && self.sha256.len() == 64
            && self.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Whether a program is the one described.
    #[must_use]
    pub fn matches(&self, program: &[u8]) -> bool {
        self.size == program.len() as u64
            && self
                .sha256
                .eq_ignore_ascii_case(&hex(&Sha256::digest(program)))
    }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// The public half of a signing key.
#[must_use]
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

/// Signs a manifest. The signature travels as text.
#[must_use]
pub fn sign(secret: &[u8; 32], manifest: &Manifest) -> String {
    let signature = SigningKey::from_bytes(secret).sign(&manifest.signed_bytes());
    crate::encode_key(&signature.to_bytes())
}

/// Whether `signature` is `public`'s over this manifest.
#[must_use]
pub fn verify(public: &[u8; 32], manifest: &Manifest, signature: &str) -> bool {
    if !manifest.well_formed() {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(bytes) = data_encoding::BASE64URL_NOPAD.decode(signature.trim().as_bytes()) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(bytes) else {
        return false;
    };
    key.verify_strict(&manifest.signed_bytes(), &Signature::from_bytes(&bytes))
        .is_ok()
}

/// `1.4.2` as numbers; a suffix (`-beta.1`, `+build`) is not compared.
fn parse_version(version: &str) -> Option<[u64; 3]> {
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let numbers = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    parts.next().is_none().then_some(numbers)
}

/// Whether `candidate` is a later version than `current`. An agent only
/// ever moves forward: a correctly signed *older* program is how someone
/// holding the server would bring back a flaw already fixed.
#[must_use]
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(candidate), Some(current)) => candidate > current,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [42; 32];

    fn manifest() -> Manifest {
        Manifest::of("1.2.3", "x86_64-linux", b"the program")
    }

    #[test]
    fn a_signature_fits_exactly_what_was_signed() {
        let public = public_key(&SECRET);
        let signature = sign(&SECRET, &manifest());
        assert!(verify(&public, &manifest(), &signature));

        // Another key.
        assert!(!verify(&public_key(&[43; 32]), &manifest(), &signature));
        // Anything about the manifest.
        let changes: [fn(&mut Manifest); 4] = [
            |m| m.version = "1.2.4".to_owned(),
            |m| m.target = "aarch64-linux".to_owned(),
            |m| m.size += 1,
            |m| m.sha256 = Manifest::of("", "", b"another program").sha256,
        ];
        for change in changes {
            let mut altered = manifest();
            change(&mut altered);
            assert!(!verify(&public, &altered, &signature), "{altered:?}");
        }
        // The signature itself.
        for bad in ["", "AAAA", &signature[1..], &format!("{signature}A")] {
            assert!(!verify(&public, &manifest(), bad), "{bad}");
        }
    }

    #[test]
    fn fields_cannot_be_shifted_into_one_another() {
        // "1.2" + "3\nx" would read as the same lines as "1.2\n3" + "x".
        let public = public_key(&SECRET);
        let mut odd = manifest();
        odd.version = "1.2.3\nx86_64-linux".to_owned();
        let signature = sign(&SECRET, &odd);
        assert!(!verify(&public, &odd, &signature));
    }

    #[test]
    fn a_manifest_describes_one_program() {
        assert!(manifest().matches(b"the program"));
        assert!(!manifest().matches(b"the program!"));
        assert!(!manifest().matches(b"the progran"));
    }

    #[test]
    fn versions_only_go_forward() {
        for (candidate, current) in [
            ("1.2.4", "1.2.3"),
            ("1.3.0", "1.2.9"),
            ("2.0.0", "1.99.99"),
            ("0.10.0", "0.9.0"),
        ] {
            assert!(is_newer(candidate, current), "{candidate} > {current}");
            assert!(!is_newer(current, candidate), "{current} < {candidate}");
        }
        for (candidate, current) in [
            ("1.2.3", "1.2.3"),
            ("1.2", "1.2.3"),
            ("latest", "1.2.3"),
            ("1.2.3.4", "1.2.3"),
            ("", ""),
        ] {
            assert!(!is_newer(candidate, current), "{candidate} vs {current}");
        }
    }
}
