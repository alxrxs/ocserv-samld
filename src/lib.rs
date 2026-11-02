//! `ocserv-samld` — SAML2 assertion validation for ocserv, over a unix socket.
//!
//! The wire contract is `PROTOCOL.md` beside this crate; the design notes for
//! the verify-before-read boundary are in the private `saml` module.
//!
//! Everything an attacker can reach is one of: [`server`] (framing),
//! [`validate::Validator`] (the verdict) and that `saml` module (parsing and
//! signature verification). There is no path from untrusted bytes to a username
//! that does not go through `saml::verify`.

#![forbid(unsafe_code)]
// Nothing on the request path may panic on attacker input: a panic is only
// contained because each connection is its own thread, and containment is a
// backstop, not a design.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod authn;
mod b64;
mod ecies;
mod logout;
pub mod config;
pub mod error;
mod proto;
mod replay;
mod saml;
mod shared_replay;
pub mod server;
pub mod time;
pub mod validate;

pub use config::Config;
pub use error::{ConfigError, Reject};
pub use server::Server;
pub use validate::Validator;
