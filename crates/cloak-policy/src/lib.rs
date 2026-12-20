#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod blocklist;
#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub mod cli;
pub mod rules;

pub use blocklist::{Blocklist, Cache, Filter, List, cache_root};
pub use rules::{AppConfig, AppMarks, Owner, Route, Rule, RuleConfig, Subject, host_matches};
