//! A connection to something on a machine, carried through its agent's
//! channel: to a port of a session, or into a person's browser. What
//! passes is not looked at here. Neither side may run ahead of the other
//! by more than a window: each says how much it has passed on.

use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::http::header::{CONNECTION, TRANSFER_ENCODING, UPGRADE};
use axum::http::{StatusCode, Version};
use axum::response::{IntoResponse, Response};
use data_encoding::BASE64;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use pilottree_proto::message::Down;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::agents::TunnelEvent;
use crate::state::AppState;

const WINDOW: u64 = 1024 * 1024;
const CHUNK: usize = 32 * 1024;

/// This end of a tunnel, and why the machine closed it, if it said.
pub struct Tunnel {
    pub near: DuplexStream,
    pub refused: Arc<Mutex<String>>,
}

impl Tunnel {
    /// Why the machine closed it, or `otherwise`.
    #[must_use]
    pub fn reason(refused: &Mutex<String>, otherwise: &str) -> String {
        let reason = refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if reason.is_empty() {
            otherwise.to_owned()
        } else {
            reason
        }
    }
}

/// Opens a tunnel to a machine: `open` is what the machine is asked, given
/// the tunnel's name. `None` when the machine is not connected.
pub async fn open(
    state: &AppState,
    agent: Uuid,
    open: impl FnOnce(Uuid) -> Down,
) -> Option<Tunnel> {
    let to_machine = state.agents.sender(agent)?;
    let tunnel = Uuid::new_v4();
    let events = state.agents.open_tunnel(tunnel, agent);
    if to_machine.send(open(tunnel)).await.is_err() {
        state.agents.forget_tunnel(tunnel);
        return None;
    }
    let (near, far) = tokio::io::duplex(64 * 1024);
    let refused = Arc::new(Mutex::new(String::new()));
    tokio::spawn(carry(
        state.clone(),
        tunnel,
        to_machine,
        events,
        far,
        Arc::clone(&refused),
    ));
    Some(Tunnel { near, refused })
}

/// Carries a tunnel between this side and the machine's until either is
/// done. Why the machine closed it, if it said, is left in `refused`.
async fn carry(
    state: AppState,
    tunnel: Uuid,
    to_machine: mpsc::Sender<Down>,
    mut events: mpsc::UnboundedReceiver<TunnelEvent>,
    far: DuplexStream,
    refused: Arc<Mutex<String>>,
) {
    let (mut from_page, mut to_page) = tokio::io::split(far);
    let (mut sent, mut written, mut passed) = (0u64, 0u64, 0u64);
    let mut buffer = vec![0u8; CHUNK];
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(TunnelEvent::Data(bytes)) => {
                    if to_page.write_all(&bytes).await.is_err() {
                        break;
                    }
                    passed += bytes.len() as u64;
                    let ack = Down::TunnelAck { tunnel, bytes: passed };
                    if to_machine.send(ack).await.is_err() {
                        break;
                    }
                }
                Some(TunnelEvent::Written(bytes)) => written = written.max(bytes.min(sent)),
                Some(TunnelEvent::Closed(reason)) => {
                    if !reason.is_empty() {
                        *refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = reason;
                    }
                    break;
                }
                None => break,
            },
            // Not while the machine is a window behind.
            read = from_page.read(&mut buffer), if sent - written < WINDOW => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    sent += n as u64;
                    let data = BASE64.encode(&buffer[..n]);
                    if to_machine.send(Down::TunnelData { tunnel, data }).await.is_err() {
                        break;
                    }
                }
            },
        }
    }
    state.agents.forget_tunnel(tunnel);
    let _ = to_machine.send(Down::TunnelClose { tunnel }).await;
    let _ = to_page.shutdown().await;
}

/// Headers that are about one connection, not about what is carried.
pub const HOP_BY_HOP: [&str; 7] = [
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
];

/// What is at the other end of a tunnel did not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unanswered;

/// Sends a request through a tunnel and hands back the answer. A
/// connection that is to become something else — a WebSocket — is handed
/// over whole once both ends agree. `Err` when what is at the other end
/// did not answer.
pub async fn forward(near: DuplexStream, mut request: Request) -> Result<Response, Unanswered> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(near))
        .await
        .map_err(|_| Unanswered)?;
    tokio::spawn(connection.with_upgrades());
    let upgrading = request.headers().contains_key(UPGRADE);
    let ours = upgrading.then(|| hyper::upgrade::on(&mut request));
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    if !upgrading {
        headers.insert(CONNECTION, axum::http::HeaderValue::from_static("close"));
        headers.remove(UPGRADE);
    }
    let mut response = sender.send_request(request).await.map_err(|_| Unanswered)?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(ours) = ours
    {
        let theirs = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            if let (Ok(ours), Ok(theirs)) = (ours.await, theirs.await) {
                let (mut ours, mut theirs) = (TokioIo::new(ours), TokioIo::new(theirs));
                let _ = tokio::io::copy_bidirectional(&mut ours, &mut theirs).await;
            }
            // Until the other side is done with it.
            drop(sender);
        });
        let mut switching = StatusCode::SWITCHING_PROTOCOLS.into_response();
        *switching.headers_mut() = response.headers().clone();
        return Ok(switching);
    }
    response.headers_mut().remove(TRANSFER_ENCODING);
    response.headers_mut().remove(CONNECTION);
    Ok(response.map(axum::body::Body::new))
}

/// Asks for one thing over a tunnel and reads the whole answer: its
/// status and at most `limit` bytes of it.
pub async fn get(
    near: DuplexStream,
    path: &str,
    headers: &[(&str, &str)],
    limit: usize,
) -> Result<(StatusCode, Vec<u8>), Unanswered> {
    let mut request = Request::builder().method("GET").uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request
        .body(axum::body::Body::empty())
        .map_err(|_| Unanswered)?;
    let response = forward(near, request).await?;
    let status = response.status();
    let mut body = response.into_body();
    let mut read = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Unanswered)?;
        if let Some(data) = frame.data_ref() {
            if read.len() + data.len() > limit {
                return Err(Unanswered);
            }
            read.extend_from_slice(data);
        }
    }
    Ok((status, read))
}
