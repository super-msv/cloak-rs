//! The packet side of cloak's tunnels: a userspace TCP/IP stack on a TUN
//! device (Linux, macOS or Windows) that turns the packets programs send into connections, and hands
//! each one to a [`Handler`] to forward through a VPN or directly. Shared by
//! `cloak-tunnel` (one program) and `cloak-vpn` (the whole system).

pub mod fake_dns;
pub mod stack;
pub mod tun;

pub use fake_dns::FakeDns;
pub use stack::{BoxFuture, Config, DnsVerdict, Flow, Handler, Stats, Upstream, run};
pub use tun::Tun;
