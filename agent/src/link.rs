//! The connection to the server: a WebSocket, the Noise handshake inside
//! it — in which the server must prove the key pinned at enrolment — and
//! then messages.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pilottree_proto::channel::{Channel, ChannelError, Handshake, MAX_FRAME};
use pilottree_proto::message::{Down, Hello, Reject, Up, Welcome};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use crate::config::Config;
use crate::identity::Identity;

/// How long any one step of connecting may take.
const STEP: Duration = Duration::from_secs(20);

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("the server could not be reached: {0}")]
    Connect(String),
    #[error("the connection closed")]
    Closed,
    #[error("the server did not answer in time")]
    Timeout,
    #[error("the server at this address is not the one this agent enrolled with")]
    WrongServer,
    #[error("the server refused: {}", .0.message)]
    Rejected(Reject),
    #[error("the server said something this agent does not understand")]
    Protocol,
    #[error(transparent)]
    Channel(#[from] ChannelError),
    #[error("this agent's identity is damaged")]
    Identity,
    #[error("the extra certificate authority cannot be used: {0}")]
    Ca(String),
}

pub struct Link {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    channel: Channel,
}

fn tls(config: &Config) -> Result<Arc<rustls::ClientConfig>, LinkError> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = &config.connection.ca_file {
        let certificates = CertificateDer::pem_file_iter(path)
            .map_err(|error| LinkError::Ca(error.to_string()))?;
        for certificate in certificates {
            let certificate = certificate.map_err(|error| LinkError::Ca(error.to_string()))?;
            roots
                .add(certificate)
                .map_err(|error| LinkError::Ca(error.to_string()))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| LinkError::Connect(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(tls))
}

async fn within<T>(step: impl Future<Output = T>) -> Result<T, LinkError> {
    tokio::time::timeout(STEP, step)
        .await
        .map_err(|_| LinkError::Timeout)
}

impl Link {
    /// Connects and completes the handshake. Nothing about this agent
    /// beyond its public key is said before the server has proved its own.
    pub async fn open(identity: &Identity, config: &Config) -> Result<Self, LinkError> {
        let url = identity.websocket_url();
        let connector = if url.starts_with("wss://") {
            Connector::Rustls(tls(config)?)
        } else {
            Connector::Plain
        };
        let mut limits = WebSocketConfig::default();
        limits.max_message_size = Some(MAX_FRAME);
        limits.max_frame_size = Some(MAX_FRAME);
        let connecting = tokio_tungstenite::connect_async_tls_with_config(
            url.as_str(),
            Some(limits),
            true,
            Some(connector),
        );
        let (mut socket, _) = within(connecting)
            .await?
            .map_err(|error| LinkError::Connect(error.to_string()))?;

        let keys = identity.keys().ok_or(LinkError::Identity)?;
        let expected = identity.server_public_key().ok_or(LinkError::Identity)?;
        let mut handshake = Handshake::initiator(&keys.private)?;
        send_frame(&mut socket, handshake.write()?).await?;
        let reply = within(next_frame(&mut socket)).await??;
        handshake.read(&reply)?;
        if handshake.remote_key() != Some(expected) {
            return Err(LinkError::WrongServer);
        }
        send_frame(&mut socket, handshake.write()?).await?;
        Ok(Self {
            socket,
            channel: handshake.finish()?,
        })
    }

    pub async fn send(&mut self, message: &Up) -> Result<(), LinkError> {
        for frame in self.channel.seal(&message.encode())? {
            send_frame(&mut self.socket, frame).await?;
        }
        Ok(())
    }

    /// The next message. Safe to abandon and call again: a message that
    /// arrives in pieces is kept between calls.
    pub async fn receive(&mut self) -> Result<Down, LinkError> {
        loop {
            let frame = next_frame(&mut self.socket).await?;
            if let Some(message) = self.channel.open(&frame)? {
                return Down::decode(&message).map_err(|_| LinkError::Protocol);
            }
        }
    }

    /// Says who this agent is and waits to be welcomed or refused.
    pub async fn greet(&mut self, hello: Hello) -> Result<Welcome, LinkError> {
        self.send(&Up::Hello(hello)).await?;
        match within(self.receive()).await?? {
            Down::Welcome(welcome) => Ok(welcome),
            Down::Reject(reject) => Err(LinkError::Rejected(reject)),
            _ => Err(LinkError::Protocol),
        }
    }

    pub async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.socket.close(None)).await;
    }
}

async fn send_frame(
    socket: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    frame: Vec<u8>,
) -> Result<(), LinkError> {
    socket
        .send(Message::Binary(frame.into()))
        .await
        .map_err(|_| LinkError::Closed)
}

async fn next_frame(
    socket: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
) -> Result<Vec<u8>, LinkError> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Binary(frame))) => return Ok(frame.to_vec()),
            // Pings are answered by the library; text is not part of this protocol.
            Some(Ok(
                Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_),
            )) => {}
            Some(Ok(Message::Close(_)) | Err(_)) | None => return Err(LinkError::Closed),
        }
    }
}
