//! The release key: made once, kept off every server, and used for two
//! things — the agent programs of a release, which agents check, and the
//! list of a release's files, which people check.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use data_encoding::BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pilottree_proto::update::{self, Manifest};

/// Makes a key, in a file only its owner can read. Never over another.
pub fn generate(file: &Path) -> Result<[u8; 32], String> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|error| error.to_string())?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .map_err(|error| format!("{}: {error}", file.display()))?;
    writeln!(out, "{}", pilottree_proto::encode_key(&secret))
        .map_err(|error| format!("{}: {error}", file.display()))?;
    Ok(secret)
}

/// The key a file holds.
pub fn read(file: &Path) -> Result<[u8; 32], String> {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|text| pilottree_proto::decode_key(&text))
        .ok_or_else(|| format!("{} does not hold a key", file.display()))
}

/// The public half, as agents' configuration and a build take it.
#[must_use]
pub fn public(secret: &[u8; 32]) -> String {
    pilottree_proto::encode_key(&update::public_key(secret))
}

/// The public half as `openssl` reads it: the same 32 bytes, in the
/// wrapping every Ed25519 public key has.
#[must_use]
pub fn pem(public: &[u8; 32]) -> String {
    // SubjectPublicKeyInfo { algorithm: id-Ed25519, key }.
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(public);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        BASE64.encode(&der)
    )
}

/// Signs an agent program as a release's: what an agent that trusts the
/// release key takes in place of its server's word.
#[must_use]
pub fn sign_program(secret: &[u8; 32], version: &str, target: &str, program: &[u8]) -> String {
    update::sign(secret, &Manifest::of(version, target, program))
}

/// What everything PilotTree signs for a machine to check begins with: an
/// agent program's description, a ticket, a module's package. A file never
/// does.
const MACHINE_LABEL: &[u8] = b"pilottree ";

/// Signs a file as it is, byte for byte: `openssl pkeyutl -verify -rawin`
/// checks it with the key from [`pem`]. The signature is base64, on a line.
///
/// Not a file that reads as something a machine would check: a signature
/// over such a file, made with the key agents trust, would be a signature
/// over that agent program's description.
pub fn sign_file(secret: &[u8; 32], content: &[u8]) -> Result<String, String> {
    if content.starts_with(MACHINE_LABEL) {
        return Err(
            "this file begins as what an agent checks begins: it is not signed as a file"
                .to_owned(),
        );
    }
    let signature = SigningKey::from_bytes(secret).sign(content);
    Ok(format!("{}\n", BASE64.encode(&signature.to_bytes())))
}

/// Whether `signature` is `public`'s over this file.
#[must_use]
pub fn verify_file(public: &[u8; 32], content: &[u8], signature: &str) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(bytes) = BASE64.decode(signature.trim().as_bytes()) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(bytes) else {
        return false;
    };
    key.verify_strict(content, &Signature::from_bytes(&bytes))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [7; 32];

    #[test]
    fn a_key_is_written_once_and_read_back() {
        let dir = std::env::temp_dir().join(format!("pt-release-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("release.key");
        let secret = generate(&file).unwrap();
        assert_eq!(read(&file), Ok(secret));
        // Only its owner reads it, and it is never written over.
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&file).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        assert!(generate(&file).is_err());
        assert_eq!(read(&file), Ok(secret));
        std::fs::write(&file, "not a key").unwrap();
        assert!(read(&file).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_program_signed_for_a_release_is_what_an_agent_checks() {
        let program = b"an agent program";
        let signature = sign_program(&SECRET, "1.2.0", "x86_64-linux", program);
        let key = update::public_key(&SECRET);
        let manifest = Manifest::of("1.2.0", "x86_64-linux", program);
        assert!(update::verify(&key, &manifest, &signature));
        // Of that version, for that kind of machine, and no other program.
        for other in [
            Manifest::of("1.2.1", "x86_64-linux", program),
            Manifest::of("1.2.0", "aarch64-linux", program),
            Manifest::of("1.2.0", "x86_64-linux", b"another program"),
        ] {
            assert!(!update::verify(&key, &other, &signature));
        }
        assert!(!update::verify(
            &update::public_key(&[8; 32]),
            &manifest,
            &signature
        ));
    }

    #[test]
    fn a_file_is_signed_byte_for_byte() {
        let content = b"0123  pilottree-1.2.0.tar.gz\n";
        let signature = sign_file(&SECRET, content).unwrap();
        let key = update::public_key(&SECRET);
        assert!(verify_file(&key, content, &signature));
        assert!(!verify_file(
            &key,
            b"0124  pilottree-1.2.0.tar.gz\n",
            &signature
        ));
        assert!(!verify_file(
            &update::public_key(&[8; 32]),
            content,
            &signature
        ));
        assert!(!verify_file(&key, content, "not a signature"));
        assert!(!verify_file(&key, content, ""));
        // A signature over a program's description is not one over a file
        // that says the same: the two are told apart by what they sign.
        let program = sign_program(&SECRET, "1.2.0", "x86_64-linux", content);
        assert!(!verify_file(&key, content, &program));
        // And a file that reads as a program's description is not signed
        // at all: with the key agents trust, that would be a program's
        // signature made without anyone meaning to.
        let described = Manifest::of("9.9.9", "x86_64-linux", b"any program").signed_bytes();
        assert!(sign_file(&SECRET, &described).is_err());
        assert!(sign_file(&SECRET, b"pilottree operation ticket 1\n{}").is_err());
    }

    /// The wrapping is the one RFC 8410 gives; its example key reads back.
    #[test]
    fn the_public_half_is_written_as_openssl_reads_it() {
        let key: [u8; 32] = data_encoding::HEXLOWER
            .decode(b"19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            pem(&key),
            "-----BEGIN PUBLIC KEY-----\n\
             MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
             -----END PUBLIC KEY-----\n"
        );
    }
}
