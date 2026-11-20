//! What PilotTree's server and its agents say to each other.
//!
//! An agent opens a WebSocket to the server and, inside it, a Noise channel
//! in which each side proves the key the other has pinned ([`channel`]). The
//! messages are JSON ([`message`]). Nothing here does any I/O: the server,
//! the agent, the tests and a fuzzer all drive the same code.
//!
//! Once someone has installed an agent this is hard to change. A message or
//! a field can be added — both sides ignore what they do not know — but a
//! meaning cannot be altered: that takes a new [`PROTOCOL`] number.

pub mod browser;
pub mod channel;
pub mod enrollment;
pub mod extension;
pub mod inventory;
pub mod message;
pub mod operation;
pub mod session;
pub mod turn;
pub mod update;

/// The version of the protocol this code speaks.
pub const PROTOCOL: u32 = 1;
/// The oldest version it still understands.
pub const OLDEST_PROTOCOL: u32 = 1;

/// Where on the server an agent connects.
pub const PATH: &str = "/agent/v1";

/// `x86_64-linux`: what a build of the agent runs on.
#[must_use]
pub fn target() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Bytes as text that survives a URL, a shell and a configuration file.
#[must_use]
pub fn encode_key(bytes: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(bytes)
}

/// The 32 bytes of a key written by [`encode_key`].
#[must_use]
pub fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(text.trim().as_bytes())
        .ok()?;
    bytes.try_into().ok()
}
