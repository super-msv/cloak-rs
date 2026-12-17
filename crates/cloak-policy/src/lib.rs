//! Deciding what happens to connections: rules that route them by host,
//! program, user, address or port, and DNS blocklists (ads, trackers,
//! malware, whole companies). Shared by `cloak-tunnel` and `cloak-vpn`.

pub mod blocklist;
#[cfg(feature = "cli")]
pub mod cli;
pub mod rules;

pub use blocklist::{Blocklist, Cache, Filter, List};
pub use rules::{Owner, Route, Rule, RuleConfig, Subject, host_matches};
