#![doc = include_str!("../README.md")]
//!
//! # The pieces
//!
//! - [`egress`]: each agent's profile (allowed and denied hosts, budgets,
//!   routes) and the check every outbound request goes through.
//! - [`audit`]: the encrypted, append-only log of what was decided.
//! - [`guard`]: finding credentials, keys and encoded data on their way
//!   out; [`Session`] keeps the taint that makes risky actions ask first.
//! - [`secrets`]: the credential broker.
//! - [`memory`]: encrypted key-value memory and notes, with provenance.
//! - [`send`] and [`seal`]: messages and files to you or allowed contacts
//!   (cloak-send), and sealing with age.
//! - [`tool`] and [`mcp`]: the tools, the registry an in-process agent
//!   calls, and the MCP server (`cloak mcp`).
//!
//! # Errors
//!
//! [`Error`] says whether the policy refused ([`Error::Denied`]), the
//! arguments were wrong ([`Error::Invalid`]) or something failed; its
//! message is for the model and the user both, and says how to allow
//! what was refused. Functions outside the tools return `Result<_, String>`
//! like the other cloak crates.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod audit;
pub mod egress;
pub mod guard;
#[cfg(feature = "link")]
#[cfg_attr(docsrs, doc(cfg(feature = "link")))]
pub mod link;
pub mod mcp;
pub mod memory;
pub mod seal;
pub mod secrets;
pub mod send;
mod session;
mod store;
pub mod tool;
mod tools;
#[cfg(feature = "web")]
#[cfg_attr(docsrs, doc(cfg(feature = "web")))]
pub mod web;

#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub mod cli;

pub use session::{Session, Taint, Traffic, Usage};
pub use store::{default_dir, now, parse_duration, parse_since, parse_size, rfc3339, valid_name};

/// Why a tool or a check didn't do what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The policy refused, or the user said no.
    Denied(String),
    /// The arguments were wrong.
    Invalid(String),
    /// Something failed.
    Failed(String),
}

impl Error {
    /// Its message.
    pub fn message(&self) -> &str {
        match self {
            Error::Denied(m) | Error::Invalid(m) | Error::Failed(m) => m,
        }
    }

    /// The same, with credential values taken out of the message.
    pub fn scrubbed(self, scrubber: &secrets::Scrubber) -> Error {
        match self {
            Error::Denied(m) => Error::Denied(scrubber.scrub(&m)),
            Error::Invalid(m) => Error::Invalid(scrubber.scrub(&m)),
            Error::Failed(m) => Error::Failed(scrubber.scrub(&m)),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Denied(m) => write!(f, "refused: {m}"),
            Error::Invalid(m) | Error::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}
