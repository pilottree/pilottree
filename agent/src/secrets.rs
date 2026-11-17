//! Reading a secret from where it is kept. PilotTree stores only a pointer
//! — a backend and a locator — and the machine that needs the value reads
//! it itself, with a key that never leaves it.
//!
//! The one backend here is SOPS with age: files encrypted with `sops`, in a
//! directory on the machine, opened with the machine's age key. A locator
//! is `file#key`.

use std::path::{Component, Path, PathBuf};

use pilottree_proto::session::SecretRef;

use crate::config::Sops;
use crate::exec::{self, As, Cmd};

pub const SOPS: &str = "sops";
/// The longest value a secret may have.
const MAX_VALUE: usize = 64 * 1024;

/// The file and the key a locator names, if it names them properly: a file
/// below the directory, and a plain key.
pub fn parse_locator(dir: &Path, locator: &str) -> Result<(PathBuf, String), String> {
    let (file, key) = locator
        .split_once('#')
        .ok_or_else(|| "a SOPS locator is `file#key`".to_owned())?;
    let relative = Path::new(file);
    let inside = !file.is_empty()
        && relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if !inside {
        return Err("the file must be below the secrets directory".to_owned());
    }
    let key_ok = !key.is_empty()
        && key.len() <= 128
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if !key_ok {
        return Err("the key may hold letters, digits, `_`, `.` and `-`".to_owned());
    }
    Ok((dir.join(relative), key.to_owned()))
}

/// The value of a secret, or why it cannot be read. The reason never
/// contains the value.
pub async fn resolve(sops: &Sops, secret: &SecretRef) -> Result<String, String> {
    if secret.backend != SOPS {
        return Err(format!(
            "this machine cannot read secrets kept in `{}`",
            secret.backend
        ));
    }
    if sops.dir.is_empty() {
        return Err("this machine has no SOPS directory configured".to_owned());
    }
    let (file, key) = parse_locator(Path::new(&sops.dir), &secret.locator)?;
    if !file.is_file() {
        return Err(format!("{} is not there", file.display()));
    }
    let extract = format!("[\"{key}\"]");
    let file = file.to_string_lossy().into_owned();
    let mut cmd = Cmd::new([
        sops.program.as_str(),
        "decrypt",
        "--extract",
        &extract,
        &file,
    ])
    .timeout(20);
    if !sops.age_key_file.is_empty() {
        cmd = cmd.env("SOPS_AGE_KEY_FILE", &sops.age_key_file);
    }
    let out = exec::run(As::Me, &cmd)
        .await
        .map_err(|error| format!("{}: {error}", sops.program))?;
    if !out.ok() {
        // What sops says, which names files and keys, not values.
        return Err(format!("sops: {}", out.reason()));
    }
    let value = out.stdout.strip_suffix('\n').unwrap_or(&out.stdout);
    if value.is_empty() {
        return Err("the secret is empty".to_owned());
    }
    if value.len() > MAX_VALUE {
        return Err("the secret is too long to be given to a program".to_owned());
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_locator_stays_inside_the_secrets_directory() {
        let dir = Path::new("/etc/pilottree/secrets");
        assert_eq!(
            parse_locator(dir, "dev/app.enc.yaml#STRIPE_KEY").unwrap(),
            (
                PathBuf::from("/etc/pilottree/secrets/dev/app.enc.yaml"),
                "STRIPE_KEY".to_owned()
            )
        );
        for bad in [
            "app.enc.yaml",
            "#KEY",
            "app.enc.yaml#",
            "../age.key#x",
            "dev/../../age.key#x",
            "/etc/shadow#root",
            "app.enc.yaml#a\"][\"b",
            "app.enc.yaml#a b",
        ] {
            assert!(parse_locator(dir, bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_backend_this_machine_does_not_have_is_said_so() {
        let secret = SecretRef {
            name: "X".to_owned(),
            backend: "vault".to_owned(),
            locator: "a#b".to_owned(),
        };
        let error = resolve(&Sops::default(), &secret).await.unwrap_err();
        assert!(error.contains("vault"));
        let secret = SecretRef {
            backend: SOPS.to_owned(),
            ..secret
        };
        let error = resolve(&Sops::default(), &secret).await.unwrap_err();
        assert!(error.contains("no SOPS directory"));
    }
}
