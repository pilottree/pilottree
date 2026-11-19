//! The containers on the machine, asked of the runtime's API socket. Docker
//! and Podman answer the same question the same way.
//!
//! One request, read to the end: HTTP/1.0, so the answer is not chunked and
//! the runtime closes the connection after it. Nothing but a list is ever
//! asked — and of what a container says about itself, its environment and
//! its arbitrary labels are never reported: that is where secrets are.

use std::path::Path;
use std::time::Duration;

use pilottree_proto::inventory::{Container, Found, PublishedPort};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const REQUEST: &[u8] = b"GET /containers/json?all=true HTTP/1.0\r\nHost: localhost\r\nAccept: application/json\r\n\r\n";
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: u64 = 32 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiContainer {
    #[serde(default)]
    id: String,
    #[serde(default)]
    names: Option<Vec<String>>,
    #[serde(default)]
    image: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    created: i64,
    #[serde(default)]
    ports: Option<Vec<ApiPort>>,
    #[serde(default)]
    labels: Option<std::collections::BTreeMap<String, String>>,
    #[serde(rename = "ImageID", default)]
    image_id: String,
    #[serde(default)]
    network_settings: Option<ApiNetworkSettings>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiNetworkSettings {
    #[serde(default)]
    networks: Option<std::collections::BTreeMap<String, ApiNetwork>>,
}

#[derive(Deserialize)]
struct ApiNetwork {
    #[serde(rename = "IPAddress", default)]
    ip_address: Option<String>,
    #[serde(rename = "GlobalIPv6Address", default)]
    ipv6_address: Option<String>,
}

#[derive(Deserialize)]
struct ApiPort {
    #[serde(rename = "IP", default)]
    ip: Option<String>,
    #[serde(rename = "PrivatePort", default)]
    private_port: u16,
    #[serde(rename = "PublicPort", default)]
    public_port: Option<u16>,
    #[serde(rename = "Type", default)]
    kind: String,
}

fn unavailable<T>(reason: impl Into<String>) -> Found<T> {
    Found::Unavailable {
        reason: reason.into(),
    }
}

/// The body of an HTTP answer, if it is a success.
pub fn body_of(answer: &[u8]) -> Result<&[u8], String> {
    let split = answer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("the runtime's answer is not HTTP")?;
    let head = String::from_utf8_lossy(&answer[..split]);
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line.split_whitespace().nth(1).unwrap_or_default();
    if status != "200" {
        return Err(format!("the runtime answered: {status_line}"));
    }
    if head
        .lines()
        .any(|line| line.to_ascii_lowercase().replace(' ', "") == "transfer-encoding:chunked")
    {
        return Err("the runtime's answer is chunked, which was not asked for".to_owned());
    }
    Ok(&answer[split + 4..])
}

/// What the runtime's list says, as PilotTree reports it.
pub fn parse(body: &[u8]) -> Result<Vec<Container>, String> {
    let listed: Vec<ApiContainer> = serde_json::from_slice(body)
        .map_err(|error| format!("the runtime's list is not understood: {error}"))?;
    let mut containers: Vec<Container> = listed
        .into_iter()
        .map(|container| {
            let label = |key: &str| {
                container
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get(key).cloned())
            };
            let mut ports: Vec<PublishedPort> = container
                .ports
                .unwrap_or_default()
                .into_iter()
                .filter_map(|port| {
                    Some(PublishedPort {
                        protocol: port.kind,
                        host_address: port.ip.unwrap_or_default(),
                        host_port: port.public_port?,
                        container_port: port.private_port,
                    })
                })
                .collect();
            ports.sort_by(|a, b| {
                (a.host_port, &a.host_address, &a.protocol).cmp(&(
                    b.host_port,
                    &b.host_address,
                    &b.protocol,
                ))
            });
            ports.dedup();
            let mut addresses: Vec<String> = container
                .network_settings
                .and_then(|settings| settings.networks)
                .unwrap_or_default()
                .into_values()
                .flat_map(|network| [network.ip_address, network.ipv6_address])
                .flatten()
                .filter(|address| !address.is_empty())
                .collect();
            addresses.sort();
            addresses.dedup();
            Container {
                name: container
                    .names
                    .unwrap_or_default()
                    .first()
                    .map(|name| name.trim_start_matches('/').to_owned())
                    .unwrap_or_default(),
                project: label("com.docker.compose.project"),
                service: label("com.docker.compose.service"),
                id: container.id.chars().take(12).collect(),
                image: container.image,
                state: container.state,
                status: container.status,
                ports,
                created: container.created,
                image_id: container.image_id,
                addresses,
            }
        })
        .collect();
    containers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(containers)
}

async fn ask(socket: &Path) -> Result<Vec<u8>, String> {
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|error| format!("cannot open {}: {error}", socket.display()))?;
    stream
        .write_all(REQUEST)
        .await
        .map_err(|error| format!("the runtime did not take the question: {error}"))?;
    let mut answer = Vec::new();
    stream
        .take(MAX_ANSWER)
        .read_to_end(&mut answer)
        .await
        .map_err(|error| format!("the runtime's answer broke off: {error}"))?;
    Ok(answer)
}

pub async fn list(socket: &Path) -> Found<Container> {
    let answer = match tokio::time::timeout(TIMEOUT, ask(socket)).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(reason)) => return unavailable(reason),
        Err(_) => return unavailable("the container runtime did not answer in time"),
    };
    match body_of(&answer).and_then(parse) {
        Ok(items) => Found::Ok { items },
        Err(reason) => unavailable(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    const LIST: &str = r#"[
      {"Id":"8dfafdbc3a40b6d6a9a9a1fe4b6d9a7f1e2c3d4e5f60718293a4b5c6d7e8f901","Names":["/shop-web-1"],
       "Image":"shop/web:1.4","ImageID":"sha256:abc","Command":"node server.js","Created":1760000000,
       "State":"running","Status":"Up 6 days (healthy)",
       "Ports":[{"IP":"0.0.0.0","PrivatePort":3000,"PublicPort":8080,"Type":"tcp"},
                {"IP":"::","PrivatePort":3000,"PublicPort":8080,"Type":"tcp"},
                {"PrivatePort":9229,"Type":"tcp"}],
       "Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","api.key":"s3cr3t"},
       "Mounts":[],"NetworkSettings":{"Networks":{"shop_default":{"IPAddress":"172.18.0.7","GlobalIPv6Address":"",
          "Aliases":["web"]},"edge":{"IPAddress":"10.9.0.3"}}}},
      {"Id":"1111","Names":["/a-job"],"Image":"busybox","Created":1750000000,"State":"exited",
       "Status":"Exited (0) 3 weeks ago","Ports":[],"Labels":{}}
    ]"#;

    #[test]
    fn a_list_is_reduced_to_what_is_reported() {
        let containers = parse(LIST.as_bytes()).unwrap();
        assert_eq!(containers.len(), 2);
        assert_eq!(containers[0].name, "a-job");
        assert_eq!(containers[0].project, None);
        let web = &containers[1];
        assert_eq!(
            (web.id.as_str(), web.name.as_str()),
            ("8dfafdbc3a40", "shop-web-1")
        );
        assert_eq!(
            (web.project.as_deref(), web.service.as_deref()),
            (Some("shop"), Some("web"))
        );
        // What the image is and where the container is on the machine's networks.
        assert_eq!(web.image_id, "sha256:abc");
        assert_eq!(web.addresses, ["10.9.0.3", "172.18.0.7"]);
        assert!(containers[0].addresses.is_empty());
        // Published ports only; the one not published is not on the machine.
        assert_eq!(web.ports.len(), 2);
        assert!(
            web.ports
                .iter()
                .all(|port| port.host_port == 8080 && port.container_port == 3000)
        );
        // Nothing of the labels beyond the two, nothing of the command.
        let reported = serde_json::to_string(&containers).unwrap();
        assert!(!reported.contains("s3cr3t") && !reported.contains("server.js"));
    }

    #[test]
    fn an_answer_that_is_not_a_list_says_why() {
        assert!(body_of(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[]").is_ok());
        assert!(
            body_of(b"HTTP/1.1 403 Forbidden\r\n\r\n{}")
                .unwrap_err()
                .contains("403")
        );
        assert!(body_of(b"nonsense").is_err());
        assert!(
            body_of(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\n\r\n")
                .is_err()
        );
        assert!(parse(b"{\"message\":\"nope\"}").is_err());
        // Podman leaves out what Docker sets to null, and the other way round.
        let sparse = br#"[{"Id":"1","Names":null,"Ports":null,"Labels":null}]"#;
        assert_eq!(parse(sparse).unwrap().len(), 1);
    }

    /// A stand-in for the runtime: answers one connection the way Docker
    /// answers an HTTP/1.0 request.
    async fn runtime(listener: UnixListener, answer: &'static [u8]) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 512];
        let read = stream.read(&mut request).await.unwrap();
        assert!(request[..read].starts_with(b"GET /containers/json?all=true HTTP/1.0\r\n"));
        stream.write_all(answer).await.unwrap();
    }

    #[tokio::test]
    async fn the_socket_is_asked_once_and_read_to_the_end() {
        let dir = std::env::temp_dir().join(format!("pt-agent-sock-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("runtime.sock");

        let listener = UnixListener::bind(&socket).unwrap();
        let answer: &'static [u8] = Box::leak(
            format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{LIST}")
                .into_bytes()
                .into_boxed_slice(),
        );
        let server = tokio::spawn(runtime(listener, answer));
        let found = list(&socket).await;
        server.await.unwrap();
        assert_eq!(found.items().len(), 2);

        std::fs::remove_file(&socket).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(runtime(
            listener,
            b"HTTP/1.0 500 Internal Server Error\r\n\r\n",
        ));
        assert!(
            matches!(list(&socket).await, Found::Unavailable { reason } if reason.contains("500"))
        );
        server.await.unwrap();

        // No runtime at all.
        std::fs::remove_file(&socket).unwrap();
        assert!(matches!(list(&socket).await, Found::Unavailable { .. }));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
