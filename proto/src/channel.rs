//! The encrypted channel between an agent and the server.
//!
//! Noise `XX` over the WebSocket: both sides have a long-lived key, each
//! learns the other's during the handshake and checks it against the one it
//! has pinned — the agent the server's from its enrolment, the server the
//! agent's from its database. Whatever carries the WebSocket (a private
//! network, a reverse proxy, plain HTTP) is trusted with nothing.
//!
//! After the handshake a logical message is cut into fragments, one per
//! WebSocket frame, each a Noise transport message of at most 65 535 bytes
//! whose first plaintext byte says whether more follow.

use snow::params::NoiseParams;

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Mixed into the handshake, so that two sides speaking different framings
/// fail there and not later.
const PROLOGUE: &[u8] = b"pilottree agent channel 1";

/// The most a WebSocket frame of this protocol holds.
pub const MAX_FRAME: usize = 65_535;
const TAG: usize = 16;
const MAX_FRAGMENT: usize = MAX_FRAME - TAG - 1;
/// The longest logical message either side accepts.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

const MORE: u8 = 1;
const LAST: u8 = 0;

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error("the encrypted channel failed: {0}")]
    Noise(#[from] snow::Error),
    #[error("a frame is longer than the protocol allows")]
    FrameTooLong,
    #[error("a message is longer than the protocol allows")]
    MessageTooLong,
    #[error("a frame is not one this protocol makes")]
    Malformed,
    #[error("the handshake is not finished")]
    NotReady,
}

/// A long-lived key pair. The private half never leaves the machine it was
/// made on.
#[derive(Clone)]
pub struct Keypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &crate::encode_key(&self.public))
            .finish_non_exhaustive()
    }
}

fn params() -> NoiseParams {
    PATTERN.parse().expect("a pattern snow knows")
}

impl Keypair {
    pub fn generate() -> Result<Self, ChannelError> {
        let pair = snow::Builder::new(params()).generate_keypair()?;
        Ok(Self {
            private: pair
                .private
                .try_into()
                .map_err(|_| ChannelError::Malformed)?,
            public: pair
                .public
                .try_into()
                .map_err(|_| ChannelError::Malformed)?,
        })
    }
}

/// The three messages that open a channel.
pub struct Handshake {
    state: snow::HandshakeState,
}

impl Handshake {
    /// The agent's side: it speaks first.
    pub fn initiator(private: &[u8; 32]) -> Result<Self, ChannelError> {
        let state = snow::Builder::new(params())
            .local_private_key(private)?
            .prologue(PROLOGUE)?
            .build_initiator()?;
        Ok(Self { state })
    }

    /// The server's side.
    pub fn responder(private: &[u8; 32]) -> Result<Self, ChannelError> {
        let state = snow::Builder::new(params())
            .local_private_key(private)?
            .prologue(PROLOGUE)?
            .build_responder()?;
        Ok(Self { state })
    }

    /// The next handshake message to send.
    pub fn write(&mut self) -> Result<Vec<u8>, ChannelError> {
        let mut buffer = vec![0u8; 256];
        let length = self.state.write_message(&[], &mut buffer)?;
        buffer.truncate(length);
        Ok(buffer)
    }

    /// Takes in the other side's handshake message.
    pub fn read(&mut self, frame: &[u8]) -> Result<(), ChannelError> {
        if frame.len() > 256 {
            return Err(ChannelError::FrameTooLong);
        }
        let mut buffer = [0u8; 256];
        self.state.read_message(frame, &mut buffer)?;
        Ok(())
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// The other side's long-lived public key, once the handshake has shown it.
    #[must_use]
    pub fn remote_key(&self) -> Option<[u8; 32]> {
        self.state.get_remote_static()?.try_into().ok()
    }

    /// The channel, once all three messages have passed.
    pub fn finish(self) -> Result<Channel, ChannelError> {
        if !self.state.is_handshake_finished() {
            return Err(ChannelError::NotReady);
        }
        Ok(Channel {
            state: self.state.into_transport_mode()?,
            partial: Vec::new(),
        })
    }
}

/// An open channel: messages in, frames out, and the reverse.
pub struct Channel {
    state: snow::TransportState,
    partial: Vec<u8>,
}

impl Channel {
    /// The frames that carry one message, in the order to send them.
    pub fn seal(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, ChannelError> {
        if message.len() > MAX_MESSAGE {
            return Err(ChannelError::MessageTooLong);
        }
        let mut fragments = message.chunks(MAX_FRAGMENT).peekable();
        let mut frames = Vec::new();
        // An empty message is still one frame.
        if fragments.peek().is_none() {
            frames.push(self.frame(LAST, &[])?);
        }
        while let Some(fragment) = fragments.next() {
            let flag = if fragments.peek().is_some() {
                MORE
            } else {
                LAST
            };
            frames.push(self.frame(flag, fragment)?);
        }
        Ok(frames)
    }

    fn frame(&mut self, flag: u8, fragment: &[u8]) -> Result<Vec<u8>, ChannelError> {
        let mut plain = Vec::with_capacity(fragment.len() + 1);
        plain.push(flag);
        plain.extend_from_slice(fragment);
        let mut frame = vec![0u8; plain.len() + TAG];
        let length = self.state.write_message(&plain, &mut frame)?;
        frame.truncate(length);
        Ok(frame)
    }

    /// Takes in one frame. Returns a message when the frame completes one.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, ChannelError> {
        if frame.len() > MAX_FRAME {
            return Err(ChannelError::FrameTooLong);
        }
        let mut plain = vec![0u8; frame.len()];
        let length = self.state.read_message(frame, &mut plain)?;
        let (&flag, fragment) = plain[..length]
            .split_first()
            .ok_or(ChannelError::Malformed)?;
        if self.partial.len() + fragment.len() > MAX_MESSAGE {
            return Err(ChannelError::MessageTooLong);
        }
        self.partial.extend_from_slice(fragment);
        match flag {
            MORE => Ok(None),
            LAST => Ok(Some(std::mem::take(&mut self.partial))),
            _ => Err(ChannelError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Two ends that have finished the handshake, and the key each saw.
    fn connected(agent: &Keypair, server: &Keypair) -> (Channel, Channel, [u8; 32], [u8; 32]) {
        let mut initiator = Handshake::initiator(&agent.private).unwrap();
        let mut responder = Handshake::responder(&server.private).unwrap();
        responder.read(&initiator.write().unwrap()).unwrap();
        initiator.read(&responder.write().unwrap()).unwrap();
        // The agent knows who it is talking to before it says who it is.
        let seen_by_agent = initiator.remote_key().unwrap();
        assert_eq!(responder.remote_key(), None);
        responder.read(&initiator.write().unwrap()).unwrap();
        let seen_by_server = responder.remote_key().unwrap();
        assert!(initiator.is_finished() && responder.is_finished());
        (
            initiator.finish().unwrap(),
            responder.finish().unwrap(),
            seen_by_agent,
            seen_by_server,
        )
    }

    #[test]
    fn each_side_learns_the_others_key() {
        let agent = Keypair::generate().unwrap();
        let server = Keypair::generate().unwrap();
        let (_, _, seen_by_agent, seen_by_server) = connected(&agent, &server);
        assert_eq!(seen_by_agent, server.public);
        assert_eq!(seen_by_server, agent.public);
    }

    #[test]
    fn a_channel_cannot_be_used_before_the_handshake_ends() {
        let agent = Keypair::generate().unwrap();
        let mut initiator = Handshake::initiator(&agent.private).unwrap();
        initiator.write().unwrap();
        assert!(matches!(initiator.finish(), Err(ChannelError::NotReady)));
    }

    #[test]
    fn frames_must_arrive_whole_in_order_and_once() {
        let agent = Keypair::generate().unwrap();
        let server = Keypair::generate().unwrap();

        // Altered.
        let (mut a, mut b, ..) = connected(&agent, &server);
        let mut frame = a.seal(b"restart nothing").unwrap().remove(0);
        *frame.last_mut().unwrap() ^= 1;
        assert!(b.open(&frame).is_err());

        // Replayed.
        let (mut a, mut b, ..) = connected(&agent, &server);
        let frame = a.seal(b"once").unwrap().remove(0);
        assert_eq!(b.open(&frame).unwrap().as_deref(), Some(&b"once"[..]));
        assert!(b.open(&frame).is_err());

        // Out of order.
        let (mut a, mut b, ..) = connected(&agent, &server);
        let first = a.seal(b"first").unwrap().remove(0);
        let second = a.seal(b"second").unwrap().remove(0);
        assert!(b.open(&second).is_err());
        drop(first);

        // Sent back to its sender.
        let (mut a, ..) = connected(&agent, &server);
        let frame = a.seal(b"echo").unwrap().remove(0);
        assert!(a.open(&frame).is_err());

        // From another session of the same two keys.
        let (mut a, ..) = connected(&agent, &server);
        let (_, mut other, ..) = connected(&agent, &server);
        let frame = a.seal(b"elsewhere").unwrap().remove(0);
        assert!(other.open(&frame).is_err());
    }

    #[test]
    fn sides_that_disagree_about_the_framing_fail_in_the_handshake() {
        let agent = Keypair::generate().unwrap();
        let server = Keypair::generate().unwrap();
        let mut initiator = snow::Builder::new(params())
            .local_private_key(&agent.private)
            .unwrap()
            .prologue(b"some other protocol")
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut responder = Handshake::responder(&server.private).unwrap();
        let mut buffer = [0u8; 256];
        let length = initiator.write_message(&[], &mut buffer).unwrap();
        responder.read(&buffer[..length]).unwrap();
        let reply = responder.write().unwrap();
        assert!(initiator.read_message(&reply, &mut [0u8; 256]).is_err());
    }

    #[test]
    fn a_message_too_long_is_refused_by_both_ends() {
        let agent = Keypair::generate().unwrap();
        let server = Keypair::generate().unwrap();
        let (mut a, mut b, ..) = connected(&agent, &server);
        assert!(matches!(
            a.seal(&vec![0u8; MAX_MESSAGE + 1]),
            Err(ChannelError::MessageTooLong)
        ));
        // A sender that ignores the limit: fragments that never end.
        let fragment = vec![7u8; MAX_FRAGMENT];
        let mut refused = false;
        for _ in 0..=MAX_MESSAGE / MAX_FRAGMENT + 1 {
            let frame = a.frame(MORE, &fragment).unwrap();
            if matches!(b.open(&frame), Err(ChannelError::MessageTooLong)) {
                refused = true;
                break;
            }
        }
        assert!(refused);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn any_message_comes_out_as_it_went_in(
            messages in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..200_000), 1..4),
        ) {
            let agent = Keypair::generate().unwrap();
            let server = Keypair::generate().unwrap();
            let (mut a, mut b, ..) = connected(&agent, &server);
            for message in &messages {
                let frames = a.seal(message).unwrap();
                prop_assert_eq!(frames.len(), message.len().div_ceil(MAX_FRAGMENT).max(1));
                let mut received = None;
                for (index, frame) in frames.iter().enumerate() {
                    prop_assert!(frame.len() <= MAX_FRAME);
                    received = b.open(frame).unwrap();
                    prop_assert_eq!(received.is_some(), index + 1 == frames.len());
                }
                prop_assert_eq!(received.as_ref(), Some(message));
            }
        }

        /// Whatever arrives, the receiving end answers with a message or an
        /// error — it does not panic, and it accepts nothing it was not sent.
        #[test]
        fn garbage_is_refused(frame in prop::collection::vec(any::<u8>(), 0..2000)) {
            let agent = Keypair::generate().unwrap();
            let server = Keypair::generate().unwrap();
            let (_, mut b, ..) = connected(&agent, &server);
            prop_assert!(b.open(&frame).is_err());
            let mut responder = Handshake::responder(&server.private).unwrap();
            let _ = responder.read(&frame);
            prop_assert!(!responder.is_finished());
        }
    }
}
