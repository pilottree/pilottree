//! Tunnels: a connection from the server to a port of a session, on the
//! machine itself, for looking at what the session is serving.
//!
//! Only a port that is the session's own — one of the block it was given —
//! is ever connected to, and only on the machine's own loopback address.
//! What passes is not looked at. Neither side may run ahead of the other
//! by more than a window: each says how much it has passed on.

use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64;
use pilottree_proto::message::Up;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{Inner, locked};

/// The most tunnels open on a machine at once.
const MAX_TUNNELS: usize = 256;
/// How far what the port sends may run ahead of what the server has taken.
const WINDOW: u64 = 1024 * 1024;
const CHUNK: usize = 32 * 1024;
/// A tunnel nothing has passed through for this long is closed.
const IDLE: Duration = Duration::from_secs(600);

pub(super) enum TunnelCmd {
    Data(Vec<u8>),
    /// This much of what the port sent has been passed on.
    Ack(u64),
    Close,
}

/// Whether `port` is one of the `count` ports from `base`.
#[must_use]
pub fn within(base: u16, count: u16, port: u16) -> bool {
    base != 0 && port >= base && u32::from(port) < u32::from(base) + u32::from(count)
}

impl Inner {
    pub(super) async fn tunnel_open(self: &Arc<Self>, tunnel: Uuid, session: Uuid, port: u16) {
        let refusal = {
            let base = locked(&self.book)
                .sessions
                .get(&session)
                .map(|entry| entry.port_base);
            let mut tunnels = locked(&self.tunnels);
            match base {
                None => Some("this machine does not know the session"),
                Some(base) if !within(base, self.config.ports_each, port) => {
                    Some("that port is not one of the session's own")
                }
                Some(_) if tunnels.len() >= MAX_TUNNELS => {
                    Some("too many connections are open on this machine")
                }
                Some(_) if tunnels.contains_key(&tunnel) => Some("that connection is open already"),
                Some(_) => {
                    let (commands, received) = mpsc::channel(64);
                    tunnels.insert(tunnel, commands);
                    let inner = Arc::clone(self);
                    tokio::spawn(async move {
                        let reason = inner.carry(tunnel, port, received).await;
                        locked(&inner.tunnels).remove(&tunnel);
                        let _ = inner.out.send(Up::TunnelClosed { tunnel, reason }).await;
                    });
                    None
                }
            }
        };
        if let Some(reason) = refusal {
            let reason = reason.to_owned();
            let _ = self.out.send(Up::TunnelClosed { tunnel, reason }).await;
        }
    }

    pub(super) async fn to_tunnel(&self, tunnel: Uuid, command: TunnelCmd) {
        let sender = locked(&self.tunnels).get(&tunnel).cloned();
        if let Some(sender) = sender {
            let _ = sender.send(command).await;
        }
    }

    /// Carries a tunnel until either end is done; returns why it ended,
    /// empty when that was simply the end.
    async fn carry(
        &self,
        tunnel: Uuid,
        port: u16,
        mut commands: mpsc::Receiver<TunnelCmd>,
    ) -> String {
        let mut stream = None;
        for address in ["127.0.0.1", "::1"] {
            let connecting = TcpStream::connect((address, port));
            if let Ok(Ok(connected)) =
                tokio::time::timeout(Duration::from_secs(5), connecting).await
            {
                stream = Some(connected);
                break;
            }
        }
        let Some(stream) = stream else {
            return format!("nothing in the session listens on port {port}");
        };
        let _ = stream.set_nodelay(true);
        let (mut from_port, mut to_port) = stream.into_split();
        let (mut sent, mut passed, mut written) = (0u64, 0u64, 0u64);
        let mut buffer = vec![0u8; CHUNK];
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(TunnelCmd::Data(data)) => {
                        if to_port.write_all(&data).await.is_err() {
                            return String::new();
                        }
                        written += data.len() as u64;
                        let ack = Up::TunnelAck { tunnel, bytes: written };
                        if self.out.send(ack).await.is_err() {
                            return String::new();
                        }
                    }
                    Some(TunnelCmd::Ack(bytes)) => passed = passed.max(bytes.min(sent)),
                    Some(TunnelCmd::Close) | None => return String::new(),
                },
                // Not while the server is a window behind.
                read = from_port.read(&mut buffer), if sent - passed < WINDOW => match read {
                    Ok(0) | Err(_) => return String::new(),
                    Ok(n) => {
                        sent += n as u64;
                        let data = BASE64.encode(&buffer[..n]);
                        if self.out.send(Up::TunnelData { tunnel, data }).await.is_err() {
                            return String::new();
                        }
                    }
                },
                () = tokio::time::sleep(IDLE) => return "nothing passed for too long".to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::within;

    #[test]
    fn only_a_sessions_own_ports_are_connected_to() {
        assert!(within(42000, 10, 42000));
        assert!(within(42000, 10, 42009));
        assert!(!within(42000, 10, 42010));
        assert!(!within(42000, 10, 41999));
        assert!(!within(42000, 10, 22));
        // A session that was given no ports has none.
        assert!(!within(0, 10, 5));
        assert!(!within(0, 10, 0));
        // The end of what a port can be.
        assert!(within(65530, 10, 65535));
        assert!(!within(42000, 0, 42000));
    }
}
