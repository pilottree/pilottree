//! The container runtime, asked to make, start, stop and remove a
//! container, and to run a program inside one with its input and output
//! handed to us. Docker and Podman take the same requests on their API
//! socket.
//!
//! A request is HTTP/1.0 and read to the end, as the inventory asks its
//! one question. The exception is a program run inside a container: there
//! the connection is kept, and becomes the program's input and output.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UnixStream;

const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_ANSWER: u64 = 32 * 1024 * 1024;
/// The longest head of an answer that is read before giving up on it.
const MAX_HEAD: usize = 16 * 1024;

/// One request: the status and the body.
pub async fn request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>), String> {
    let ask = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|error| format!("cannot open {}: {error}", socket.display()))?;
        let body = body.map(|body| body.to_string()).unwrap_or_default();
        let head = format!(
            "{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|error| format!("the container runtime did not take the request: {error}"))?;
        stream
            .write_all(body.as_bytes())
            .await
            .map_err(|error| format!("the container runtime did not take the request: {error}"))?;
        let mut answer = Vec::new();
        stream
            .take(MAX_ANSWER)
            .read_to_end(&mut answer)
            .await
            .map_err(|error| format!("the container runtime's answer broke off: {error}"))?;
        Ok::<_, String>(answer)
    };
    let answer = tokio::time::timeout(TIMEOUT, ask)
        .await
        .map_err(|_| "the container runtime did not answer in time".to_owned())??;
    let (status, rest) = head_of(&answer).ok_or("the container runtime's answer is not HTTP")?;
    Ok((status, answer[rest..].to_vec()))
}

/// The status of an answer, and where its body begins.
fn head_of(answer: &[u8]) -> Option<(u16, usize)> {
    let split = answer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&answer[..split]);
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some((status, split + 4))
}

/// What the runtime says went wrong: `{"message": "…"}`.
#[must_use]
pub fn message(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value["message"]
                .as_str()
                .or_else(|| value["cause"].as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(300).collect())
}

/// Runs `command` inside a container and hands back its input and output
/// as one stream. What the program writes to its error output is dropped.
pub async fn exec(
    socket: &Path,
    container: &str,
    command: &[String],
) -> Result<DuplexStream, String> {
    let made = json!({
        "AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": false, "Cmd": command,
    });
    let (status, body) = request(
        socket,
        "POST",
        &format!("/containers/{container}/exec"),
        Some(&made),
    )
    .await?;
    if status != 201 {
        return Err(message(&body));
    }
    let id = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| value["Id"].as_str().map(str::to_owned))
        .ok_or("the container runtime did not say what it started")?;

    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|error| format!("cannot open {}: {error}", socket.display()))?;
    let start = r#"{"Detach":false,"Tty":false}"#;
    let head = format!(
        "POST /exec/{id}/start HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: {}\r\n\r\n{start}",
        start.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|error| format!("the container runtime did not take the request: {error}"))?;
    // The answer's head, and whatever of the program's output came with it.
    let mut answer = Vec::new();
    let mut buffer = [0u8; 4096];
    let begins = loop {
        if let Some(found) = head_of(&answer) {
            break found;
        }
        if answer.len() > MAX_HEAD {
            return Err("the container runtime's answer is not HTTP".to_owned());
        }
        let read = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .map_err(|_| "the container runtime did not answer in time".to_owned())?
            .map_err(|error| format!("the container runtime's answer broke off: {error}"))?;
        if read == 0 {
            return Err("the container runtime hung up".to_owned());
        }
        answer.extend_from_slice(&buffer[..read]);
    };
    let (status, rest) = begins;
    if status != 101 && status != 200 {
        return Err(message(&answer[rest..]));
    }
    let early = answer[rest..].to_vec();
    let (near, far) = tokio::io::duplex(64 * 1024);
    tokio::spawn(pump(stream, far, early));
    Ok(near)
}

/// Between the runtime's connection and our end: what we write goes to the
/// program as it is; what the program writes comes in frames — a byte for
/// which output, three of nothing, four of length — and only its standard
/// output is passed on.
async fn pump(stream: UnixStream, far: DuplexStream, early: Vec<u8>) {
    let (mut from_runtime, mut to_runtime) = stream.into_split();
    let (mut from_us, mut to_us) = tokio::io::split(far);
    let input = async {
        let _ = tokio::io::copy(&mut from_us, &mut to_runtime).await;
        let _ = to_runtime.shutdown().await;
        // Our end has no more to say; the program may, for a while.
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    let output = async {
        let mut pending = early;
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            while pending.len() >= 8 {
                let length =
                    u32::from_be_bytes([pending[4], pending[5], pending[6], pending[7]]) as usize;
                if pending.len() < 8 + length {
                    break;
                }
                let kind = pending[0];
                if kind == 1 && to_us.write_all(&pending[8..8 + length]).await.is_err() {
                    return;
                }
                pending.drain(..8 + length);
            }
            match from_runtime.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => pending.extend_from_slice(&buffer[..read]),
            }
        }
    };
    tokio::select! {
        () = input => {}
        () = output => {}
    }
    let _ = to_us.shutdown().await;
}

/// `2g`, `512m`, `1024` — bytes. `None` for what is not a size.
#[must_use]
pub fn bytes(text: &str) -> Option<u64> {
    let text = text.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Some(0);
    }
    let (number, unit) = match text.char_indices().find(|(_, c)| c.is_ascii_alphabetic()) {
        Some((at, _)) => text.split_at(at),
        None => (text.as_str(), ""),
    };
    let factor: u64 = match unit {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        _ => return None,
    };
    let number: f64 = number.trim().parse().ok()?;
    if !(number.is_finite() && number >= 0.0) {
        return None;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let total = (number * factor as f64) as u64;
    Some(total)
}

/// `2`, `1.5` — processors, in the billionths the runtime counts in.
#[must_use]
pub fn nano_cpus(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return Some(0);
    }
    let number: f64 = text.parse().ok()?;
    if !(number.is_finite() && (0.0..=1024.0).contains(&number)) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let nano = (number * 1e9) as u64;
    Some(nano)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn sizes_and_processors_are_read_as_written() {
        assert_eq!(bytes("2g"), Some(2 << 30));
        assert_eq!(bytes("512M"), Some(512 << 20));
        assert_eq!(bytes("1.5g"), Some(3 << 29));
        assert_eq!(bytes("4096"), Some(4096));
        assert_eq!(bytes(""), Some(0));
        assert_eq!(bytes("2 parsecs"), None);
        assert_eq!(bytes("-1g"), None);
        assert_eq!(nano_cpus("2"), Some(2_000_000_000));
        assert_eq!(nano_cpus("0.5"), Some(500_000_000));
        assert_eq!(nano_cpus(""), Some(0));
        assert_eq!(nano_cpus("many"), None);
    }

    #[test]
    fn what_went_wrong_is_what_the_runtime_said() {
        assert_eq!(
            message(br#"{"message":"No such image: x"}"#),
            "No such image: x"
        );
        assert_eq!(
            message(br#"{"cause":"no such container"}"#),
            "no such container"
        );
        assert_eq!(message(b"plain"), "plain");
    }

    fn socket() -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("pt-agent-run-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (dir.clone(), dir.join("runtime.sock"))
    }

    #[tokio::test]
    async fn a_request_carries_its_body_and_is_read_to_the_end() {
        let (dir, path) = socket();
        let listener = UnixListener::bind(&path).unwrap();
        let runtime = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 1024];
            let read = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            stream
                .write_all(b"HTTP/1.0 201 Created\r\nContent-Type: application/json\r\n\r\n{\"Id\":\"abc\"}")
                .await
                .unwrap();
            request
        });
        let (status, body) = request(
            &path,
            "POST",
            "/containers/create?name=x",
            Some(&json!({ "Image": "i" })),
        )
        .await
        .unwrap();
        assert_eq!(
            (status, body.as_slice()),
            (201, br#"{"Id":"abc"}"#.as_slice())
        );
        let asked = runtime.await.unwrap();
        assert!(asked.starts_with("POST /containers/create?name=x HTTP/1.0\r\n"));
        assert!(asked.contains("Content-Length: 13\r\n"));
        assert!(asked.ends_with(r#"{"Image":"i"}"#));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A stand-in for the runtime: makes the program, then becomes it —
    /// says what it was sent back, in frames, with something on its error
    /// output in between.
    async fn runtime(listener: UnixListener) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 1024];
        let read = stream.read(&mut request).await.unwrap();
        let asked = String::from_utf8_lossy(&request[..read]).into_owned();
        assert!(
            asked.starts_with("POST /containers/pt-browser-1/exec HTTP/1.0\r\n"),
            "{asked}"
        );
        assert!(
            asked.contains(r#""Cmd":["socat","STDIO","TCP:127.0.0.1:9222"]"#),
            "{asked}"
        );
        stream
            .write_all(b"HTTP/1.0 201 Created\r\n\r\n{\"Id\":\"e1\"}")
            .await
            .unwrap();
        drop(stream);

        let (mut stream, _) = listener.accept().await.unwrap();
        let read = stream.read(&mut request).await.unwrap();
        let asked = String::from_utf8_lossy(&request[..read]).into_owned();
        assert!(
            asked.starts_with("POST /exec/e1/start HTTP/1.1\r\n"),
            "{asked}"
        );
        assert!(asked.contains("Upgrade: tcp\r\n"));
        // The head, and the first of the output in the same breath.
        let mut first =
            b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n".to_vec();
        first.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 3]);
        first.extend_from_slice(b"hi ");
        stream.write_all(&first).await.unwrap();
        let mut said = vec![0u8; 64];
        let read = stream.read(&mut said).await.unwrap();
        let mut frames = vec![2, 0, 0, 0, 0, 0, 0, 4];
        frames.extend_from_slice(b"oops");
        // A frame in two pieces.
        frames.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
        stream.write_all(&frames).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut rest = vec![u8::try_from(read).unwrap()];
        rest.extend_from_slice(&said[..read]);
        stream.write_all(&rest).await.unwrap();
    }

    #[tokio::test]
    async fn a_program_inside_a_container_is_one_stream() {
        let (dir, path) = socket();
        let listener = UnixListener::bind(&path).unwrap();
        let runtime = tokio::spawn(runtime(listener));
        let command = ["socat", "STDIO", "TCP:127.0.0.1:9222"].map(str::to_owned);
        let mut stream = exec(&path, "pt-browser-1", &command).await.unwrap();
        stream.write_all(b"there").await.unwrap();
        let mut heard = String::new();
        stream.read_to_string(&mut heard).await.unwrap();
        // Its own output, in order, whole; not what it wrote to its errors.
        assert_eq!(heard, "hi there");
        runtime.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_program_that_cannot_be_run_says_why() {
        let (dir, path) = socket();
        let listener = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.0 409 Conflict\r\n\r\n{\"message\":\"container is not running\"}",
                )
                .await
                .unwrap();
        });
        let refused = exec(&path, "pt-browser-1", &["true".to_owned()]).await;
        assert_eq!(refused.unwrap_err(), "container is not running");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
