//! PilotTree's agent: the program on each managed machine. It reports what
//! is on the machine to the server it enrolled with, over a channel in
//! which each proves its key to the other, and does nothing the machine's
//! own configuration does not allow.
//!
//! The program is `pt-agent` (`main.rs`); this library is the same code,
//! so that the server's tests can run a real agent against a real server.

pub mod agent;
pub mod browser;
pub mod config;
pub mod exec;
pub mod extensions;
pub mod halt;
pub mod helper;
pub mod identity;
pub mod install;
pub mod inventory;
pub mod link;
pub mod network;
pub mod ops;
pub mod pty;
pub mod runtimes;
pub mod secrets;
pub mod sessions;
pub mod spool;
pub mod tunnel;
pub mod update;
