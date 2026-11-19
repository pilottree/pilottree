//! The files the server asked this machine to keep an eye on: for each,
//! whether it is there and a fingerprint of what is in it — never the
//! content. Only files below the directories the machine's own
//! configuration names are looked at.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pilottree_proto::inventory::{FileState, Found};
use sha2::{Digest, Sha256};

use crate::ops::below;

/// A larger file is not fingerprinted.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

fn fingerprint(roots: &[PathBuf], asked: &Path) -> Result<(String, u64, i64), String> {
    if !asked.is_absolute() {
        return Err("not an absolute path".to_owned());
    }
    // Where it really is: a link out of a watched directory is not followed.
    let real = std::fs::canonicalize(asked).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => "not there".to_owned(),
        _ => error.to_string(),
    })?;
    let allowed = roots.iter().any(|root| {
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        below(&root, &real)
    });
    if !allowed {
        return Err(
            "not below a directory this machine's configuration lets PilotTree watch".to_owned(),
        );
    }
    let meta = std::fs::metadata(&real).map_err(|error| error.to_string())?;
    if !meta.is_file() {
        return Err("not a file".to_owned());
    }
    if meta.len() > MAX_BYTES {
        return Err("too large to fingerprint".to_owned());
    }
    let mut file = std::fs::File::open(&real).map_err(|error| error.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let modified = meta
        .modified()
        .ok()
        .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    Ok((
        data_encoding::HEXLOWER.encode(&hasher.finalize()),
        meta.len(),
        modified,
    ))
}

/// The state of each file asked about. With no directory to watch in the
/// machine's configuration, nothing is looked at.
pub fn states(roots: &[PathBuf], asked: &[String]) -> Found<FileState> {
    if roots.is_empty() {
        return Found::Off;
    }
    let items = asked
        .iter()
        .map(|path| match fingerprint(roots, Path::new(path)) {
            Ok((sha256, size, modified)) => FileState {
                path: path.clone(),
                sha256,
                size,
                modified,
                error: String::new(),
            },
            Err(error) => FileState {
                path: path.clone(),
                error,
                ..FileState::default()
            },
        })
        .collect();
    Found::Ok { items }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_fingerprinted_only_where_the_machine_lets_it_be_watched() {
        let dir = std::env::temp_dir().join(format!("pt-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::create_dir_all(dir.join("secret")).unwrap();
        std::fs::write(dir.join("etc/app.conf"), "port = 1\n").unwrap();
        std::fs::write(dir.join("secret/key"), "k").unwrap();
        std::os::unix::fs::symlink(dir.join("secret/key"), dir.join("etc/link")).unwrap();
        let roots = [dir.join("etc")];
        let path = |name: &str| dir.join(name).to_string_lossy().into_owned();

        assert_eq!(states(&[], &[path("etc/app.conf")]), Found::Off);
        let asked = [
            path("etc/app.conf"),
            path("etc/missing.conf"),
            path("secret/key"),
            path("etc/link"),
            path("etc"),
            "relative/app.conf".to_owned(),
        ];
        let Found::Ok { items } = states(&roots, &asked) else {
            panic!("watched")
        };
        assert_eq!(items.len(), 6);
        // sha256 of "port = 1\n"
        assert_eq!(items[0].sha256.len(), 64);
        assert_eq!((items[0].size, items[0].error.as_str()), (9, ""));
        assert!(items[0].modified > 1_600_000_000);
        assert_eq!(items[1].error, "not there");
        for outside in [&items[2], &items[3]] {
            assert!(outside.error.contains("not below"), "{outside:?}");
            assert_eq!(outside.sha256, "");
        }
        assert_eq!(items[4].error, "not a file");
        assert_eq!(items[5].error, "not an absolute path");

        // What is in it changes: so does the fingerprint.
        let before = items[0].sha256.clone();
        std::fs::write(dir.join("etc/app.conf"), "port = 2\n").unwrap();
        let Found::Ok { items } = states(&roots, &asked[..1]) else {
            panic!("watched")
        };
        assert_ne!(items[0].sha256, before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
