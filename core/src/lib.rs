//! PilotTree's pure logic. Nothing in this crate touches a database, the
//! network or the clock: every input is passed in, so every decision can be
//! tested and replayed.

pub mod authz;
pub mod builtin;
pub mod calendar;
pub mod registry;
pub mod timeline;

/// The product's name, in one place.
pub const PRODUCT_NAME: &str = "PilotTree";
