//! What making a release needs, and nothing a running installation does:
//! the release key and what is signed with it ([`keys`]), and the list of
//! everything a release is made of, with the licences it comes under
//! ([`parts`]).
//!
//! The key is the kind every other signature in PilotTree is made with, so
//! that an agent checks a release's signature over its program exactly as
//! it checks a server's. What is signed for people — the list of a
//! release's files — is signed so that `openssl` alone can check it.

pub mod keys;
pub mod parts;
