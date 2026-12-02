//! Configuration: environment variables, validated once at start. The
//! server refuses to start with a list of everything that is wrong.

use std::net::SocketAddr;
use std::path::PathBuf;

/// The prefix of every variable PilotTree reads.
pub const PREFIX: &str = "PILOTTREE_";

#[derive(Clone, Debug)]
pub struct Config {
    /// `postgres://…`. `PILOTTREE_DATABASE_URL`, or `…_FILE` naming a file that holds it.
    pub database_url: String,
    /// Where keys and (later) transcripts and uploads live. `PILOTTREE_DATA_DIR`.
    pub data_dir: PathBuf,
    /// `PILOTTREE_LISTEN`, default `0.0.0.0:8080`.
    pub listen: SocketAddr,
    /// The origin people reach the console at, `https://host[:port]`.
    /// `PILOTTREE_PUBLIC_URL`. Cookies, links and the cross-site check use it.
    pub public_origin: String,
    /// The built web console to serve. `PILOTTREE_WEB_DIR`, optional.
    pub web_dir: Option<PathBuf>,
    /// Whether to take the client address from `X-Forwarded-For`: only behind
    /// a reverse proxy that sets it. `PILOTTREE_TRUST_FORWARDED_FOR`.
    pub trust_forwarded_for: bool,
    /// Where the agent programs to hand out are: `<dir>/<target>/pt-agent`
    /// with a `version` file beside it. `PILOTTREE_AGENT_DIR`, optional.
    pub agent_dir: Option<PathBuf>,
    /// Where backups are written. `PILOTTREE_BACKUP_DIR`, default
    /// `backups` under the data directory.
    pub backup_dir: PathBuf,
    /// What backups are encrypted with: a passphrase
    /// (`PILOTTREE_BACKUP_PASSPHRASE_FILE`) or age public keys
    /// (`PILOTTREE_BACKUP_RECIPIENTS`, separated by commas). Neither: no
    /// backup can be made.
    pub backup_passphrase: Option<String>,
    pub backup_recipients: Vec<String>,
    /// Migrate even when no backup can be made first.
    /// `PILOTTREE_MIGRATE_WITHOUT_BACKUP`.
    pub migrate_without_backup: bool,
    /// A bucket in S3-compatible storage that every backup is copied to.
    /// `PILOTTREE_BACKUP_S3_BUCKET` switches it on; with it go
    /// `…_ENDPOINT`, `…_ACCESS_KEY_ID`, `…_SECRET_ACCESS_KEY_FILE`, and
    /// optionally `…_REGION` (default `us-east-1`), `…_PREFIX` and
    /// `…_PATH_STYLE` (default true).
    pub backup_s3: Option<crate::s3::S3Config>,
    /// How often an open terminal checks that the person may still have it
    /// open. `PILOTTREE_TERMINAL_RECHECK_SECONDS`, default 20.
    pub terminal_recheck_seconds: u64,
    /// Where what sessions serve is shown: a listener of its own
    /// (`PILOTTREE_PREVIEW_LISTEN`) reached at an origin of its own
    /// (`PILOTTREE_PREVIEW_URL`) — never the console's. A page a session
    /// serves is code PilotTree did not write; at the console's origin it
    /// could act as whoever looks at it. Both or neither.
    pub preview: Option<Preview>,
    /// Where people's own browsers are shown: as previews are, at an
    /// origin that is neither the console's nor the previews'.
    pub browser: Option<Preview>,
    /// Where the server leaves what it asks of its host — look for a newer
    /// release, install it — and reads what the host answers
    /// (`crate::update`). `PILOTTREE_UPDATE_DIR`, optional: without it the
    /// console only says which version runs.
    pub update_dir: Option<PathBuf>,
    /// A demonstration: made-up people whom anyone who reaches the console
    /// may be, and a stand-in machine (`crate::demo`). `PILOTTREE_DEMO`.
    /// Only a database that has never held anything else becomes one.
    pub demo: bool,
}

/// A listener and the origin what it serves is reached at: previews, or
/// people's own browsers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    pub listen: SocketAddr,
    pub origin: String,
}

#[derive(Debug, thiserror::Error)]
#[error("the configuration is not usable:\n{}", .0.iter().map(|p| format!("  - {p}")).collect::<Vec<_>>().join("\n"))]
pub struct ConfigError(pub Vec<String>);

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads the configuration through `lookup`, so that it can be tested
    /// without touching the process environment.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let var = |name: &str| lookup(&format!("{PREFIX}{name}")).filter(|v| !v.trim().is_empty());
        let mut problems = Vec::new();

        let database_url = match (var("DATABASE_URL"), var("DATABASE_URL_FILE")) {
            (Some(url), _) => url,
            (None, Some(path)) => match std::fs::read_to_string(&path) {
                Ok(url) => url.trim().to_owned(),
                Err(error) => {
                    problems.push(format!(
                        "{PREFIX}DATABASE_URL_FILE: cannot read {path}: {error}"
                    ));
                    String::new()
                }
            },
            (None, None) => {
                problems.push(format!(
                    "{PREFIX}DATABASE_URL (or {PREFIX}DATABASE_URL_FILE) is required"
                ));
                String::new()
            }
        };

        let listen = var("LISTEN").unwrap_or_else(|| "0.0.0.0:8080".to_owned());
        let listen: SocketAddr = listen.parse().unwrap_or_else(|_| {
            problems.push(format!(
                "{PREFIX}LISTEN: `{listen}` is not an address like 0.0.0.0:8080"
            ));
            SocketAddr::from(([0, 0, 0, 0], 8080))
        });

        let public_origin = match var("PUBLIC_URL") {
            Some(url) => match origin_of(&url) {
                Some(origin) => origin,
                None => {
                    problems.push(format!(
                        "{PREFIX}PUBLIC_URL: `{url}` is not an origin like https://pilottree.example.com"
                    ));
                    String::new()
                }
            },
            None => {
                problems.push(format!("{PREFIX}PUBLIC_URL is required"));
                String::new()
            }
        };

        let trust_forwarded_for = match var("TRUST_FORWARDED_FOR").as_deref() {
            None | Some("false" | "0") => false,
            Some("true" | "1") => true,
            Some(other) => {
                problems.push(format!(
                    "{PREFIX}TRUST_FORWARDED_FOR: `{other}` is not true or false"
                ));
                false
            }
        };

        let backup_passphrase = match var("BACKUP_PASSPHRASE_FILE") {
            Some(path) => match std::fs::read_to_string(&path) {
                Ok(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
                Ok(_) => {
                    problems.push(format!("{PREFIX}BACKUP_PASSPHRASE_FILE: {path} is empty"));
                    None
                }
                Err(error) => {
                    problems.push(format!(
                        "{PREFIX}BACKUP_PASSPHRASE_FILE: cannot read {path}: {error}"
                    ));
                    None
                }
            },
            None => None,
        };
        let backup_recipients: Vec<String> = var("BACKUP_RECIPIENTS")
            .map(|list| {
                list.split(',')
                    .map(|key| key.trim().to_owned())
                    .filter(|key| !key.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let migrate_without_backup =
            matches!(var("MIGRATE_WITHOUT_BACKUP").as_deref(), Some("true" | "1"));
        let demo = match var("DEMO").as_deref() {
            None | Some("false" | "0") => false,
            Some("true" | "1") => true,
            Some(other) => {
                problems.push(format!("{PREFIX}DEMO: `{other}` is not true or false"));
                false
            }
        };
        let backup_s3 = var("BACKUP_S3_BUCKET").and_then(|bucket| {
            let mut need = |name: &str| {
                let value = var(name);
                if value.is_none() {
                    problems.push(format!(
                        "{PREFIX}{name} is required when {PREFIX}BACKUP_S3_BUCKET is set"
                    ));
                }
                value
            };
            // Each is looked at whatever the others are, so that everything
            // wrong is said at once.
            let endpoint = need("BACKUP_S3_ENDPOINT");
            let access_key_id = need("BACKUP_S3_ACCESS_KEY_ID");
            let secret_file = need("BACKUP_S3_SECRET_ACCESS_KEY_FILE");
            if let Some(endpoint) = endpoint.as_deref().filter(|url| origin_of(url).is_none()) {
                problems.push(format!(
                    "{PREFIX}BACKUP_S3_ENDPOINT: `{endpoint}` is not an address like https://s3.example.com"
                ));
            }
            let secret_access_key = secret_file.and_then(|path| match std::fs::read_to_string(&path) {
                Ok(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
                Ok(_) => {
                    problems.push(format!(
                        "{PREFIX}BACKUP_S3_SECRET_ACCESS_KEY_FILE: {path} is empty"
                    ));
                    None
                }
                Err(error) => {
                    problems.push(format!(
                        "{PREFIX}BACKUP_S3_SECRET_ACCESS_KEY_FILE: cannot read {path}: {error}"
                    ));
                    None
                }
            });
            Some(crate::s3::S3Config {
                endpoint: endpoint?.trim().trim_end_matches('/').to_owned(),
                bucket: bucket.trim().to_owned(),
                region: var("BACKUP_S3_REGION")
                    .map_or_else(|| "us-east-1".to_owned(), |region| region.trim().to_owned()),
                prefix: var("BACKUP_S3_PREFIX")
                    .map(|prefix| prefix.trim().trim_matches('/').to_owned())
                    .unwrap_or_default(),
                access_key_id: access_key_id?.trim().to_owned(),
                secret_access_key: secret_access_key?,
                path_style: !matches!(var("BACKUP_S3_PATH_STYLE").as_deref(), Some("false" | "0")),
            })
        });
        let terminal_recheck_seconds = match var("TERMINAL_RECHECK_SECONDS") {
            None => 20,
            Some(text) => match text.trim().parse::<u64>() {
                Ok(seconds) if (1..=300).contains(&seconds) => seconds,
                _ => {
                    problems.push(format!(
                        "{PREFIX}TERMINAL_RECHECK_SECONDS: `{text}` is not a number of seconds from 1 to 300"
                    ));
                    20
                }
            },
        };
        let listen_on = listen;
        // An origin and a listener of its own, for what must never be
        // served at the console's: `what` is whose, `why` what would
        // follow if it were.
        let mut elsewhere = |name: &str, why: &str, taken: &[&Preview]| -> Option<Preview> {
            let (listen_key, url_key) = (format!("{name}_LISTEN"), format!("{name}_URL"));
            match (var(&listen_key), var(&url_key)) {
                (None, None) => None,
                (Some(listen), Some(url)) => {
                    let address = listen.parse::<SocketAddr>().ok();
                    if address.is_none() {
                        problems.push(format!(
                            "{PREFIX}{listen_key}: `{listen}` is not an address like 0.0.0.0:8081"
                        ));
                    }
                    let origin = origin_of(&url);
                    match &origin {
                        None => problems.push(format!(
                            "{PREFIX}{url_key}: `{url}` is not an origin like https://{}.example.com",
                            name.to_ascii_lowercase()
                        )),
                        Some(origin) if *origin == public_origin => problems.push(format!(
                            "{PREFIX}{url_key} must not be the console's own address: {why}"
                        )),
                        Some(origin) if taken.iter().any(|other| other.origin == *origin) => {
                            problems.push(format!(
                                "{PREFIX}{url_key} must not be the address previews are shown at: what a \
                                 session serves would then be able to act in a person's browser"
                            ));
                        }
                        Some(_) => {}
                    }
                    if address == Some(listen_on)
                        || taken.iter().any(|other| Some(other.listen) == address)
                    {
                        problems.push(format!(
                            "{PREFIX}{listen_key} must not be an address something else listens on"
                        ));
                    }
                    address
                        .zip(origin)
                        .map(|(listen, origin)| Preview { listen, origin })
                }
                _ => {
                    problems.push(format!(
                        "{PREFIX}{listen_key} and {PREFIX}{url_key} go together: set both, or neither"
                    ));
                    None
                }
            }
        };
        let preview = elsewhere(
            "PREVIEW",
            "what a session serves would then be able to act as whoever looks at it",
            &[],
        );
        let browser = elsewhere(
            "BROWSER",
            "a person's browser would then be able to act as whoever looks at it",
            &preview.iter().collect::<Vec<_>>(),
        );
        let data_dir = var("DATA_DIR").map_or_else(|| PathBuf::from("/data"), PathBuf::from);

        if problems.is_empty() {
            Ok(Self {
                database_url,
                backup_dir: var("BACKUP_DIR")
                    .map_or_else(|| data_dir.join("backups"), PathBuf::from),
                data_dir,
                agent_dir: var("AGENT_DIR").map(PathBuf::from),
                backup_passphrase,
                backup_recipients,
                migrate_without_backup,
                backup_s3,
                terminal_recheck_seconds,
                preview,
                browser,
                listen,
                public_origin,
                web_dir: var("WEB_DIR").map(PathBuf::from),
                update_dir: var("UPDATE_DIR").map(PathBuf::from),
                trust_forwarded_for,
                demo,
            })
        } else {
            Err(ConfigError(problems))
        }
    }

    /// Whether the console is reached over TLS, and cookies must say so.
    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.public_origin.starts_with("https://")
    }
}

/// `scheme://host[:port]` of a URL, without a trailing slash or a path.
fn origin_of(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches('/').to_ascii_lowercase();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    if rest.is_empty() || rest.contains(['/', '?', '#', ' ']) {
        return None;
    }
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        Config::from_lookup(|name| {
            vars.iter()
                .find(|(key, _)| format!("{PREFIX}{key}") == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn a_bucket_for_backups_is_all_there_or_not_at_all() {
        let base = [
            ("DATABASE_URL", "postgres://x"),
            ("PUBLIC_URL", "https://tree.example.com"),
        ];
        // Not named: nothing else about it is read, not even a file that is not there.
        let mut vars = base.to_vec();
        vars.push(("BACKUP_S3_SECRET_ACCESS_KEY_FILE", "/nonexistent/secret"));
        assert!(config(&vars).unwrap().backup_s3.is_none());

        // Named: everything it needs is asked for at once.
        vars.push(("BACKUP_S3_BUCKET", "backups"));
        let ConfigError(problems) = config(&vars).unwrap_err();
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("BACKUP_S3_ENDPOINT")));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("BACKUP_S3_ACCESS_KEY_ID"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("cannot read /nonexistent/secret"))
        );

        let secret = std::env::temp_dir().join(format!("pt-s3-secret-{}", std::process::id()));
        std::fs::write(&secret, "  the-secret\n").unwrap();
        let path = secret.display().to_string();
        let mut vars = base.to_vec();
        vars.extend([
            ("BACKUP_S3_BUCKET", "backups"),
            ("BACKUP_S3_ENDPOINT", "https://s3.example.com/"),
            ("BACKUP_S3_ACCESS_KEY_ID", "AKIDEXAMPLE"),
            ("BACKUP_S3_SECRET_ACCESS_KEY_FILE", path.as_str()),
            ("BACKUP_S3_PREFIX", "/pilottree/"),
        ]);
        let bucket = config(&vars).unwrap().backup_s3.unwrap();
        assert_eq!(bucket.endpoint, "https://s3.example.com");
        assert_eq!(bucket.secret_access_key, "the-secret");
        assert_eq!(bucket.prefix, "pilottree");
        assert_eq!(bucket.region, "us-east-1");
        assert!(bucket.path_style);
        vars.push(("BACKUP_S3_ENDPOINT", "not an address"));
        let vars: Vec<_> = vars
            .into_iter()
            .filter(|(key, value)| *key != "BACKUP_S3_ENDPOINT" || *value == "not an address")
            .collect();
        assert!(config(&vars).is_err());
        std::fs::remove_file(secret).unwrap();
    }

    #[test]
    fn previews_are_served_at_an_origin_of_their_own_or_not_at_all() {
        let base = [
            ("DATABASE_URL", "postgres://x"),
            ("PUBLIC_URL", "https://tree.example.com"),
        ];
        assert!(config(&base).unwrap().preview.is_none());
        let with = |more: &[(&'static str, &'static str)]| {
            let mut vars = base.to_vec();
            vars.extend_from_slice(more);
            config(&vars)
        };
        let preview = with(&[
            ("PREVIEW_LISTEN", "0.0.0.0:8081"),
            ("PREVIEW_URL", "https://Preview.Example.com/"),
        ])
        .unwrap()
        .preview
        .unwrap();
        assert_eq!(preview.origin, "https://preview.example.com");
        assert_eq!(preview.listen.port(), 8081);
        // One without the other; the console's own origin; the console's
        // own listener; an address that is none.
        for bad in [
            &[("PREVIEW_LISTEN", "0.0.0.0:8081")][..],
            &[("PREVIEW_URL", "https://preview.example.com")][..],
            &[
                ("PREVIEW_LISTEN", "0.0.0.0:8081"),
                ("PREVIEW_URL", "https://tree.example.com/"),
            ][..],
            &[
                ("PREVIEW_LISTEN", "0.0.0.0:8080"),
                ("PREVIEW_URL", "https://preview.example.com"),
            ][..],
            &[
                ("PREVIEW_LISTEN", "somewhere"),
                ("PREVIEW_URL", "https://preview.example.com"),
            ][..],
            &[
                ("PREVIEW_LISTEN", "0.0.0.0:8081"),
                ("PREVIEW_URL", "preview.example.com/path"),
            ][..],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
        // The same host on another port is another origin.
        assert!(
            with(&[
                ("PREVIEW_LISTEN", "0.0.0.0:8081"),
                ("PREVIEW_URL", "https://tree.example.com:8443"),
            ])
            .is_ok()
        );
    }

    #[test]
    fn the_required_variables_are_all_reported_at_once() {
        let ConfigError(problems) = config(&[("LISTEN", "nowhere")]).unwrap_err();
        assert_eq!(problems.len(), 3, "{problems:?}");
    }

    #[test]
    fn the_public_url_is_reduced_to_its_origin() {
        let vars = [
            ("DATABASE_URL", "postgres://x"),
            ("PUBLIC_URL", "HTTPS://Tree.Example.com:8443/"),
        ];
        let config = config(&vars).unwrap();
        assert_eq!(config.public_origin, "https://tree.example.com:8443");
        assert!(config.is_secure());
        assert!(!config.trust_forwarded_for);
        let with_path = [
            ("DATABASE_URL", "postgres://x"),
            ("PUBLIC_URL", "https://example.com/console"),
        ];
        assert!(self::config(&with_path).is_err());
    }
}
