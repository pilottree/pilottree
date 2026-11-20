//! Carrying a tunnel: what the server sends goes into a connection on this
//! machine, what the connection sends goes to the server. What passes is
//! not looked at. Neither side may run ahead of the other by more than a
//! window: each says how much it has passed on.

use std::time::Duration;

use data_encoding::BASE64;
use pilottree_proto::message::Up;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use uuid::Uuid;

/// How far what this end sends may run ahead of what the server has taken.
const WINDOW: u64 = 1024 * 1024;
const CHUNK: usize = 32 * 1024;
/// A tunnel nothing has passed through for this long is closed.
const IDLE: Duration = Duration::from_secs(600);

pub enum TunnelCmd {
    Data(Vec<u8>),
    /// This much of what this end sent has been passed on.
    Ack(u64),
    Close,
}

/// Carries a tunnel until either end is done; returns why it ended, empty
/// when that was simply the end.
pub async fn carry<S>(
    out: &mpsc::Sender<Up>,
    tunnel: Uuid,
    stream: S,
    mut commands: mpsc::Receiver<TunnelCmd>,
) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_here, mut to_here) = tokio::io::split(stream);
    let (mut sent, mut passed, mut written) = (0u64, 0u64, 0u64);
    let mut buffer = vec![0u8; CHUNK];
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(TunnelCmd::Data(data)) => {
                    if to_here.write_all(&data).await.is_err() || to_here.flush().await.is_err() {
                        return String::new();
                    }
                    written += data.len() as u64;
                    let ack = Up::TunnelAck { tunnel, bytes: written };
                    if out.send(ack).await.is_err() {
                        return String::new();
                    }
                }
                Some(TunnelCmd::Ack(bytes)) => passed = passed.max(bytes.min(sent)),
                Some(TunnelCmd::Close) | None => return String::new(),
            },
            // Not while the server is a window behind.
            read = from_here.read(&mut buffer), if sent - passed < WINDOW => match read {
                Ok(0) | Err(_) => return String::new(),
                Ok(n) => {
                    sent += n as u64;
                    let data = BASE64.encode(&buffer[..n]);
                    if out.send(Up::TunnelData { tunnel, data }).await.is_err() {
                        return String::new();
                    }
                }
            },
            () = tokio::time::sleep(IDLE) => return "nothing passed for too long".to_owned(),
        }
    }
}
