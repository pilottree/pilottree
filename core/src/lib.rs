//! PilotTree's pure logic. Nothing in this crate touches a database, the
//! network or the clock: every input is passed in, so every decision can be
//! tested and replayed.

pub mod authz;
