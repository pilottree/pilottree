//! A second place for backups: a bucket in S3-compatible storage.
//!
//! Only what a backup needs: put a file, get it back, delete it, list what
//! is there. Requests are signed the way S3 specifies (Signature Version 4,
//! the whole payload hashed), so that anything that speaks S3 will do —
//! and nothing here is specific to one provider.
//!
//! A backup is encrypted before it leaves the server: the bucket holds
//! nothing its keeper can read.

use std::path::Path;
use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_LENGTH, HOST};
use reqwest::{Method, StatusCode};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Where the bucket is and who asks.
#[derive(Clone)]
pub struct S3Config {
    /// `https://s3.eu-central-1.amazonaws.com`, or wherever the storage is.
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    /// Put before every name, with a `/` between: a folder in the bucket.
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// `endpoint/bucket/key` (the default, which everything understands)
    /// rather than `bucket.endpoint/key`.
    pub path_style: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the secret, wherever this is printed.
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    #[error("the storage could not be reached: {0}")]
    Unreachable(String),
    #[error("the storage refused ({status}): {message}")]
    Refused { status: u16, message: String },
    #[error("{0}")]
    Local(String),
}

/// Something in the bucket, by its name without the prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub name: String,
    pub size: u64,
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const AMZ_DATE: &[time::format_description::BorrowedFormatItem<'static>] =
    time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");

/// Percent-encodes as S3 wants it: everything but letters, digits and
/// `-._~`; a `/` only when it is not a path separator.
fn encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte))
            }
            b'/' if keep_slash => out.push('/'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length is a key");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// A request as it is signed.
struct Signable<'a> {
    method: &'a str,
    /// Already percent-encoded.
    path: &'a str,
    /// Name and value, not yet encoded.
    query: &'a [(&'a str, &'a str)],
    /// Lower-case name and value. `host` and the `x-amz-` ones must be among them.
    headers: &'a [(&'a str, &'a str)],
    payload_sha256: &'a str,
}

/// The `Authorization` header for a request (AWS Signature Version 4).
fn authorization(config: &S3Config, request: &Signable<'_>, amz_date: &str) -> String {
    let date = &amz_date[..8];
    let mut query: Vec<String> = request
        .query
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name, false), encode(value, false)))
        .collect();
    query.sort();
    let mut headers: Vec<(&str, &str)> = request.headers.to_vec();
    headers.sort_unstable();
    let canonical_headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let signed_headers: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let signed_headers = signed_headers.join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        request.method,
        request.path,
        query.join("&"),
        request.payload_sha256,
    );
    let scope = format!("{date}/{}/s3/aws4_request", config.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let mut key = hmac(
        format!("AWS4{}", config.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    for part in [config.region.as_str(), "s3", "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        config.access_key_id
    )
}

/// What is between `<tag>` and `</tag>`, first occurrence.
fn between<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some(&xml[start..end])
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The objects in a `ListObjectsV2` answer, and where to go on from.
fn parse_listing(xml: &str) -> (Vec<(String, u64)>, Option<String>) {
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let Some(length) = rest[start..].find("</Contents>") else {
            break;
        };
        let entry = &rest[start..start + length];
        if let (Some(key), Some(size)) = (between(entry, "Key"), between(entry, "Size")) {
            found.push((unescape(key), size.trim().parse().unwrap_or(0)));
        }
        rest = &rest[start + length..];
    }
    let more = between(xml, "IsTruncated").is_some_and(|flag| flag.trim() == "true");
    let next = between(xml, "NextContinuationToken").map(unescape);
    (found, next.filter(|_| more))
}

#[derive(Clone)]
pub struct S3 {
    client: reqwest::Client,
    config: Arc<S3Config>,
}

impl S3 {
    pub fn new(config: S3Config) -> Result<Self, S3Error> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| S3Error::Local(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .connect_timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|error| S3Error::Local(error.to_string()))?;
        Ok(Self {
            client,
            config: Arc::new(config),
        })
    }

    #[must_use]
    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Where a backup of this name is, for people: `s3://bucket/prefix/name`.
    #[must_use]
    pub fn location(&self, name: &str) -> String {
        format!("s3://{}/{}", self.config.bucket, self.key(name))
    }

    fn key(&self, name: &str) -> String {
        let prefix = self.config.prefix.trim_matches('/');
        if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        }
    }

    /// The host to sign for and the address and path of a key (`""`: the
    /// bucket itself).
    fn target(&self, key: &str) -> (String, String, String) {
        let endpoint = self.config.endpoint.trim_end_matches('/');
        let (scheme, host) = endpoint.split_once("://").unwrap_or(("https", endpoint));
        let key = encode(key, true);
        if self.config.path_style {
            let path = format!("/{}/{key}", encode(&self.config.bucket, false));
            let path = path.trim_end_matches('/').to_owned();
            (host.to_owned(), format!("{scheme}://{host}"), path)
        } else {
            let host = format!("{}.{host}", self.config.bucket);
            (
                host.clone(),
                format!("{scheme}://{host}"),
                format!("/{key}"),
            )
        }
    }

    async fn send(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        payload_sha256: &str,
        body: Option<(reqwest::Body, u64)>,
    ) -> Result<reqwest::Response, S3Error> {
        let (host, base, path) = self.target(key);
        let amz_date = OffsetDateTime::now_utc()
            .format(AMZ_DATE)
            .expect("a time can be written");
        let headers = [
            ("host", host.as_str()),
            ("x-amz-content-sha256", payload_sha256),
            ("x-amz-date", amz_date.as_str()),
        ];
        let signable = Signable {
            method: method.as_str(),
            path: &path,
            query,
            headers: &headers,
            payload_sha256,
        };
        let authorization = authorization(&self.config, &signable, &amz_date);
        let mut pairs: Vec<String> = query
            .iter()
            .map(|(name, value)| format!("{}={}", encode(name, false), encode(value, false)))
            .collect();
        pairs.sort();
        let url = if pairs.is_empty() {
            format!("{base}{path}")
        } else {
            format!("{base}{path}?{}", pairs.join("&"))
        };
        let mut request = self
            .client
            .request(method, url)
            .header(HOST, host)
            .header("x-amz-content-sha256", payload_sha256)
            .header("x-amz-date", &amz_date)
            .header("authorization", authorization);
        if let Some((body, length)) = body {
            request = request.header(CONTENT_LENGTH, length).body(body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| S3Error::Unreachable(error.to_string()))?;
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        let message = between(&text, "Message")
            .or_else(|| between(&text, "Code"))
            .map_or_else(|| text.chars().take(200).collect(), unescape);
        Err(S3Error::Refused { status, message })
    }

    /// Uploads a file under a name. One request: up to 5 GB.
    pub async fn put_file(&self, name: &str, path: &Path) -> Result<(), S3Error> {
        let local = |error: std::io::Error| S3Error::Local(format!("{}: {error}", path.display()));
        let mut file = tokio::fs::File::open(path).await.map_err(local)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 256 * 1024];
        let mut length = 0u64;
        loop {
            let read = file.read(&mut buffer).await.map_err(local)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            length += read as u64;
        }
        let sha256 = hex(&hasher.finalize());
        let file = tokio::fs::File::open(path).await.map_err(local)?;
        let body = Some((reqwest::Body::from(file), length));
        match self
            .send(Method::PUT, &self.key(name), &[], &sha256, body)
            .await
        {
            Ok(_) => Ok(()),
            Err(S3Error::Unreachable(sending)) => {
                // A storage that will not take an upload often hangs up in
                // the middle of it instead of saying why. A small request
                // gets the reason, if there is one.
                let asked = self
                    .send(
                        Method::GET,
                        "",
                        &[("list-type", "2"), ("max-keys", "1")],
                        EMPTY_SHA256,
                        None,
                    )
                    .await;
                match asked {
                    Err(refused @ S3Error::Refused { .. }) => Err(refused),
                    _ => Err(S3Error::Unreachable(sending)),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Downloads what is under a name into a file.
    pub async fn get_file(&self, name: &str, path: &Path) -> Result<(), S3Error> {
        let local = |error: std::io::Error| S3Error::Local(format!("{}: {error}", path.display()));
        let mut response = self
            .send(Method::GET, &self.key(name), &[], EMPTY_SHA256, None)
            .await?;
        let partial = path.with_extension("downloading");
        let mut file = tokio::fs::File::create(&partial).await.map_err(local)?;
        loop {
            let chunk = response
                .chunk()
                .await
                .map_err(|error| S3Error::Unreachable(error.to_string()))?;
            let Some(chunk) = chunk else { break };
            file.write_all(&chunk).await.map_err(local)?;
        }
        file.sync_all().await.map_err(local)?;
        drop(file);
        tokio::fs::rename(&partial, path).await.map_err(local)
    }

    /// Deletes what is under a name. Something that is not there is gone.
    pub async fn delete(&self, name: &str) -> Result<(), S3Error> {
        match self
            .send(Method::DELETE, &self.key(name), &[], EMPTY_SHA256, None)
            .await
        {
            Ok(_) => Ok(()),
            Err(S3Error::Refused { status, .. }) if status == StatusCode::NOT_FOUND.as_u16() => {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Everything under the prefix, by its name without it.
    pub async fn list(&self) -> Result<Vec<Object>, S3Error> {
        let prefix = self.key("");
        let mut objects = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", prefix.as_str())];
            if let Some(token) = &token {
                query.push(("continuation-token", token.as_str()));
            }
            let response = self
                .send(Method::GET, "", &query, EMPTY_SHA256, None)
                .await?;
            let xml = response
                .text()
                .await
                .map_err(|error| S3Error::Unreachable(error.to_string()))?;
            let (found, next) = parse_listing(&xml);
            for (key, size) in found {
                if let Some(name) = key.strip_prefix(&prefix) {
                    objects.push(Object {
                        name: name.to_owned(),
                        size,
                    });
                }
            }
            match next {
                Some(next) if objects.len() < 100_000 => token = Some(next),
                _ => break,
            }
        }
        Ok(objects)
    }

    /// Makes the bucket. For the tests: a real one is made by its owner.
    pub async fn create_bucket(&self) -> Result<(), S3Error> {
        match self.send(Method::PUT, "", &[], EMPTY_SHA256, None).await {
            Ok(_) => Ok(()),
            // There already, and ours.
            Err(S3Error::Refused { status: 409, .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The account in the examples of the S3 documentation ("Signature
    /// Calculations for the Authorization Header: Transferring Payload in
    /// a Single Chunk"). The signatures below are the ones it prints.
    fn example() -> S3Config {
        S3Config {
            endpoint: "https://s3.amazonaws.com".to_owned(),
            bucket: "examplebucket".to_owned(),
            region: "us-east-1".to_owned(),
            prefix: String::new(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            path_style: false,
        }
    }

    const DATE: &str = "20130524T000000Z";
    const HOST_NAME: &str = "examplebucket.s3.amazonaws.com";

    #[test]
    fn a_get_is_signed_as_the_documentation_signs_it() {
        let headers = [
            ("host", HOST_NAME),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", DATE),
        ];
        let request = Signable {
            method: "GET",
            path: "/test.txt",
            query: &[],
            headers: &headers,
            payload_sha256: EMPTY_SHA256,
        };
        assert_eq!(
            authorization(&example(), &request, DATE),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn a_put_is_signed_as_the_documentation_signs_it() {
        let payload = hex(&Sha256::digest(b"Welcome to Amazon S3."));
        assert_eq!(
            payload,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let headers = [
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("host", HOST_NAME),
            ("x-amz-content-sha256", payload.as_str()),
            ("x-amz-date", DATE),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ];
        let request = Signable {
            method: "PUT",
            // A name with a character that must be encoded.
            path: &format!("/{}", encode("test$file.text", true)),
            query: &[],
            headers: &headers,
            payload_sha256: &payload,
        };
        assert!(authorization(&example(), &request, DATE).ends_with(
            "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        ));
    }

    #[test]
    fn a_listing_is_signed_as_the_documentation_signs_it() {
        let headers = [
            ("host", HOST_NAME),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", DATE),
        ];
        let request = Signable {
            method: "GET",
            path: "/",
            // Given out of order: they are sorted before they are signed.
            query: &[("prefix", "J"), ("max-keys", "2")],
            headers: &headers,
            payload_sha256: EMPTY_SHA256,
        };
        assert!(authorization(&example(), &request, DATE).ends_with(
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        ));
    }

    #[test]
    fn names_are_encoded_the_way_s3_expects() {
        assert_eq!(
            encode("backups/pilottree-manual-20260101T000000Z.tar.gz.age", true),
            "backups/pilottree-manual-20260101T000000Z.tar.gz.age"
        );
        assert_eq!(encode("a b/c+d&e=f", true), "a%20b/c%2Bd%26e%3Df");
        assert_eq!(encode("a/b", false), "a%2Fb");
        assert_eq!(encode("é", true), "%C3%A9");
    }

    #[test]
    fn a_listing_is_read_and_says_whether_there_is_more() {
        let xml = "<?xml version=\"1.0\"?><ListBucketResult><Name>b</Name><IsTruncated>true</IsTruncated>\
            <Contents><Key>backups/one.age</Key><Size>42</Size></Contents>\
            <Contents><Key>backups/a&amp;b.age</Key><Size>7</Size><StorageClass>STANDARD</StorageClass></Contents>\
            <NextContinuationToken>abc==</NextContinuationToken></ListBucketResult>";
        let (found, next) = parse_listing(xml);
        assert_eq!(
            found,
            [
                ("backups/one.age".to_owned(), 42),
                ("backups/a&b.age".to_owned(), 7)
            ]
        );
        assert_eq!(next.as_deref(), Some("abc=="));
        let (found, next) =
            parse_listing("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>");
        assert!(found.is_empty() && next.is_none());
        // Not XML at all: nothing, rather than a panic.
        assert!(parse_listing("<Contents><Key>half").0.is_empty());
    }

    #[test]
    fn the_secret_is_never_printed() {
        let shown = format!("{:?}", example());
        assert!(shown.contains("examplebucket"));
        assert!(!shown.contains("wJalrXUtnFEMI"));
    }

    #[test]
    fn a_bucket_is_addressed_by_path_or_by_host() {
        let mut config = example();
        config.endpoint = "http://storage.internal:9000/".to_owned();
        config.path_style = true;
        config.prefix = "/pilottree/".to_owned();
        let s3 = S3::new(config.clone()).unwrap();
        assert_eq!(s3.key("x.age"), "pilottree/x.age");
        assert_eq!(
            s3.target(&s3.key("x.age")),
            (
                "storage.internal:9000".to_owned(),
                "http://storage.internal:9000".to_owned(),
                "/examplebucket/pilottree/x.age".to_owned()
            )
        );
        // The bucket itself, for a listing.
        assert_eq!(s3.target("").2, "/examplebucket");
        assert_eq!(s3.location("x.age"), "s3://examplebucket/pilottree/x.age");
        config.path_style = false;
        let s3 = S3::new(config).unwrap();
        assert_eq!(
            s3.target("x.age"),
            (
                "examplebucket.storage.internal:9000".to_owned(),
                "http://examplebucket.storage.internal:9000".to_owned(),
                "/x.age".to_owned()
            )
        );
        assert_eq!(s3.target("").2, "/");
    }
}
