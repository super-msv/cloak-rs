//! wg-quick files pinned at setup: connecting under the kill switch must
//! never need a name lookup (which would go out in the clear, and which
//! the kill switch blocks).
//!
//! Each failure names the guarantee; proptest prints the smallest input
//! that breaks it and saves it under `proptest-regressions/`, so `cargo
//! test -p cloak-sim --test wg_quick` replays it first.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use base64::Engine;
use cloak_reqwest::provider::WgQuick;
use cloak_reqwest::setup::pin_endpoints;
use proptest::prelude::*;

fn key(b: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([b; 32])
}

/// An `Endpoint` value: a name, an IPv4 or IPv6 address, with a port.
fn endpoint() -> impl Strategy<Value = String> {
    prop_oneof![
        ("[a-z]{1,8}", 0..3usize, 1u16..65535)
            .prop_map(|(n, tld, p)| format!("{n}.{}:{p}", ["com", "net", "vpn.example"][tld])),
        (any::<[u8; 4]>(), 1u16..65535)
            .prop_map(|(a, p)| format!("{}.{}.{}.{}:{p}", a[0], a[1], a[2], a[3])),
        (any::<u16>(), 1u16..65535).prop_map(|(a, p)| format!("[2001:db8::{a:x}]:{p}")),
    ]
}

/// A wg-quick file with these peers' endpoints, in assorted spellings.
fn file(endpoints: &[(String, u8)]) -> String {
    let mut t = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.64.0.2/32\nDNS = 10.64.0.1\n",
        key(1)
    );
    for (i, (e, style)) in endpoints.iter().enumerate() {
        t.push_str(&format!(
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\n",
            key(10 + i as u8)
        ));
        t.push_str(&match style % 4 {
            0 => format!("Endpoint = {e}\n"),
            1 => format!("endpoint={e}\n"),
            2 => format!("Endpoint = {e} # the server\n"),
            _ => format!("  Endpoint =   {e}\n"),
        });
    }
    t
}

/// The `[Peer]` endpoints' values in `text`.
fn endpoints_in(text: &str) -> Vec<String> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let bare = line.split('#').next().unwrap_or("").trim();
        if bare.starts_with('[') {
            section = bare.to_ascii_lowercase();
        }
        if let Some((k, v)) = bare.split_once('=')
            && section == "[peer]"
            && k.trim().eq_ignore_ascii_case("endpoint")
        {
            out.push(v.trim().to_string());
        }
    }
    out
}

proptest! {
    /// After pinning, every endpoint whose name could be looked up is an
    /// address, so reading the file needs no lookup; a name that couldn't
    /// stays (and is reported); pinning again with the same answers
    /// changes nothing; and with no answers at all, pinned addresses stay.
    #[test]
    fn pinned_endpoints_need_no_lookup(
        peers in prop::collection::vec((endpoint(), any::<u8>()), 1..4),
        answers in prop::collection::btree_map("[a-z]{1,8}", (any::<[u8; 4]>(), any::<bool>()), 0..6),
        unknown in any::<bool>(),
    ) {
        // Each name resolves (to an address of its own) unless `unknown`
        // and it isn't among the answers.
        let answers: BTreeMap<String, ([u8; 4], bool)> = answers;
        let lookup = |name: &str| -> Option<SocketAddr> {
            let (host, port) = name.rsplit_once(':')?;
            let port: u16 = port.parse().ok()?;
            let first = host.split('.').next().unwrap_or("");
            match answers.get(first) {
                Some((a, true)) => Some(SocketAddr::from((*a, port))),
                Some((_, false)) => None,
                None if unknown => None,
                None => {
                    let h = host.bytes().fold(7u8, |h, b| h.wrapping_mul(31).wrapping_add(b));
                    Some(SocketAddr::from(([198, 51, 100, h], port)))
                }
            }
        };
        let text = file(&peers);
        let (pinned, notes) = pin_endpoints(&text, lookup);
        let names = peers.iter().filter(|(e, _)| e.parse::<SocketAddr>().is_err()).count();
        prop_assert_eq!(notes.len(), names, "guarantee: every name is reported, once");
        let after = endpoints_in(&pinned);
        prop_assert_eq!(after.len(), peers.len(), "guarantee: no endpoint is lost");
        for ((before, _), now) in peers.iter().zip(&after) {
            let resolved = before.parse::<SocketAddr>().ok().or_else(|| lookup(before));
            match resolved {
                Some(addr) => prop_assert_eq!(
                    now.parse::<SocketAddr>().ok(), Some(addr),
                    "guarantee: a name looked up at setup is an address after ({} in\n{})", before, pinned
                ),
                None => prop_assert_eq!(now, before, "guarantee: a name that can't be looked up stays"),
            }
        }
        // (cloak reads files of one peer each.)
        if peers.len() == 1 && after.iter().all(|e| e.parse::<SocketAddr>().is_ok()) {
            // Every endpoint an address: reading it can't look anything up.
            prop_assert!(
                WgQuick::new().config("sim", "peer", &pinned).is_ok(),
                "guarantee: a pinned file reads without a lookup:\n{}", pinned
            );
        }
        let (again, _) = pin_endpoints(&pinned, lookup);
        prop_assert_eq!(&again, &pinned, "guarantee: pinning again with the same answers changes nothing");
        let (offline, _) = pin_endpoints(&pinned, |_| None);
        prop_assert_eq!(
            endpoints_in(&offline), after,
            "guarantee: pinned addresses stay when lookups fail"
        );
    }
}
