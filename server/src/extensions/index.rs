//! An index of modules: a file someone publishes — in a repository, on a
//! company's own server — that lists packages, where each is fetched from,
//! and exactly which bytes each is (SPEC §18). Nothing is run to keep
//! one: adding a package to an index is a change to that file.
//!
//! The index is believed for nothing but where to look. What is fetched
//! is checked against the checksum the index gave, read like any package
//! before it is installed, and run by a machine only if the machine's own
//! configuration names who signed it.

use std::sync::Arc;
use std::time::Duration;

use pilottree_proto::extension::{MAX_PACKAGE, Package};
use serde::{Deserialize, Serialize};

/// The version of the index's format.
pub const FORMAT: u32 = 1;
const MAX_INDEX: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Index {
    pub format: u32,
    /// What the index calls itself.
    pub name: String,
    pub packages: Vec<Entry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    /// Where the package is: a whole address, or one beside the index.
    pub url: String,
    pub size: u64,
    pub sha256: String,
    /// The public key that signed it, and its signature. Empty: nobody did.
    pub signer: String,
    pub signature: String,
    /// Who publishes it, in the index's own words.
    pub publisher: String,
    /// How the index lists it: `official`, `verified` or `community`.
    /// The index's own word, for whoever reads it: nothing is decided by it.
    pub listed_as: String,
}

impl Entry {
    #[must_use]
    pub fn package(&self) -> Package {
        Package {
            id: self.id.clone(),
            version: self.version.clone(),
            size: self.size,
            sha256: self.sha256.to_ascii_lowercase(),
        }
    }
}

fn client() -> Result<reqwest::Client, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|error| error.to_string())
}

/// Whether a text can be where an index is.
#[must_use]
pub fn valid_address(text: &str) -> bool {
    reqwest::Url::parse(text).is_ok_and(|url| {
        matches!(url.scheme(), "https" | "http")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

async fn get(url: reqwest::Url, most: usize) -> Result<Vec<u8>, String> {
    let shown = url.to_string();
    let mut response = client()?
        .get(url)
        .send()
        .await
        .map_err(|error| format!("{shown} could not be fetched: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("{shown} answered {}", response.status()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("{shown} could not be read: {error}"))?
    {
        if bytes.len() + chunk.len() > most {
            return Err(format!("{shown} is larger than it may be"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Fetches an index and keeps of it what could be a package.
pub async fn fetch(address: &str) -> Result<Index, String> {
    if !valid_address(address) {
        return Err("the index's address is not an http(s) address".to_owned());
    }
    let url = reqwest::Url::parse(address).map_err(|error| error.to_string())?;
    let bytes = get(url, MAX_INDEX).await?;
    let mut index: Index =
        serde_json::from_slice(&bytes).map_err(|error| format!("that is not an index: {error}"))?;
    if index.format != FORMAT {
        return Err(format!("this server reads format {FORMAT} of an index"));
    }
    index.packages.retain(|entry| entry.package().well_formed());
    index.packages.truncate(2000);
    Ok(index)
}

/// Fetches the package an entry names, and returns it only if it is
/// exactly the bytes the index said.
pub async fn download(address: &str, entry: &Entry) -> Result<Vec<u8>, String> {
    let base = reqwest::Url::parse(address).map_err(|error| error.to_string())?;
    let url = base
        .join(&entry.url)
        .map_err(|_| "the index does not say where the package is".to_owned())?;
    // A package is fetched over https — or as the index itself was, where
    // that is plain http: someone's own network.
    if !(url.scheme() == "https" || url.scheme() == "http" && base.scheme() == "http") {
        return Err("the index names a place a package is not fetched from".to_owned());
    }
    let most = usize::try_from(entry.size.min(MAX_PACKAGE)).unwrap_or(usize::MAX);
    let bytes = get(url, most).await?;
    if !entry.package().matches(&bytes) {
        return Err("what was fetched is not the package the index describes".to_owned());
    }
    Ok(bytes)
}
