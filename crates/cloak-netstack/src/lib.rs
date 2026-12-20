#![doc = include_str!("../README.md")]
//!
//! `Upstream::Vpn` takes a [`cloak_reqwest::Stream`], a connection through a
//! VPN tunnel.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod fake_dns;
pub mod stack;
pub mod tun;

pub use fake_dns::FakeDns;
pub use stack::{BoxFuture, Config, DnsVerdict, Flow, Handler, Stats, Upstream, run};
pub use tun::Tun;
