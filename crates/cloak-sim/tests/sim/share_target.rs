//! `cloak share`'s target: random ports, addresses (on your network and on
//! the internet, IPv4, IPv6 and IPv4-mapped) and names (local and public).
//!
//! Checked every seed:
//!
//! - `share_never_direct`: without `--direct-target`, what the share
//!   would connect to is always this machine or your own network
//!   (loopback, private, link-local, CGNAT, unique local); an address on
//!   the internet, or a name that isn't a local one, is refused before
//!   anything is looked up, and the refusal names `--direct-target`. With
//!   it, an internet address is allowed, as asked.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use cloak_send::share::{on_your_network, target};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const NAME: &str = "share_never_direct";

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{NAME}: seed {seed}: {what}"))
}

/// An address, and whether it's on your network by construction.
fn address(rng: &mut StdRng) -> (IpAddr, bool) {
    let r = |rng: &mut StdRng| rng.random::<u8>();
    match rng.random_range(0..10) {
        0 => (Ipv4Addr::new(127, r(rng), r(rng), r(rng)).into(), true),
        1 => (Ipv4Addr::new(10, r(rng), r(rng), r(rng)).into(), true),
        2 => (Ipv4Addr::new(192, 168, r(rng), r(rng)).into(), true),
        3 => (
            Ipv4Addr::new(172, rng.random_range(16..32), r(rng), r(rng)).into(),
            true,
        ),
        4 => (Ipv4Addr::new(169, 254, r(rng), r(rng)).into(), true),
        5 => (
            Ipv6Addr::new(0xfd00 | r(rng) as u16, 1, 2, 3, 4, 5, 6, 7).into(),
            true,
        ),
        6 => {
            // Public IPv4: first octet outside the local ranges.
            let a = loop {
                let a = rng.random_range(1..224u8);
                if ![10, 100, 127, 169, 172, 192].contains(&a) {
                    break a;
                }
            };
            (Ipv4Addr::new(a, r(rng), r(rng), r(rng)).into(), false)
        }
        7 => (
            Ipv6Addr::new(0x2000 | r(rng) as u16, r(rng) as u16, 0, 0, 0, 0, 0, 1).into(),
            false,
        ),
        8 => {
            let a = rng.random_range(1..100u8);
            let v4 = Ipv4Addr::new(if a == 10 { 11 } else { a }, r(rng), r(rng), r(rng));
            (IpAddr::V6(v4.to_ipv6_mapped()), false)
        }
        _ => (Ipv6Addr::LOCALHOST.into(), true),
    }
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut trace = Vec::new();
    for _ in 0..200 {
        let port: u16 = rng.random_range(1..=u16::MAX);
        let arg = match rng.random_range(0..4) {
            0 => port.to_string(),
            1 | 2 => {
                let (ip, _) = address(&mut rng);
                SocketAddr::new(ip, port).to_string()
            }
            _ => {
                let tld = ["com", "org", "example", "io", "ch"][rng.random_range(0..5)];
                format!("host{}.{tld}:{port}", rng.random::<u16>())
            }
        };
        match target(&arg, false) {
            Ok((dial, _)) => {
                let a: SocketAddr = match dial.parse() {
                    Ok(a) => a,
                    Err(_) => return fail(seed, format!("{arg} dials {dial}, not an address")),
                };
                if !on_your_network(a.ip()) {
                    return fail(seed, format!("{arg} would be reached directly: {dial}"));
                }
                if let Ok(given) = arg.parse::<SocketAddr>()
                    && given != a
                {
                    return fail(seed, format!("{arg} dials {dial} instead"));
                }
                trace.push(format!("ok {arg}"));
            }
            Err(e) => {
                if !e.contains("--direct-target") {
                    return fail(seed, format!("{arg} refused without saying how: {e}"));
                }
                if e.contains("look it up") {
                    return fail(seed, format!("{arg} was looked up: {e}"));
                }
                if let Ok(given) = arg.parse::<SocketAddr>()
                    && on_your_network(given.ip())
                {
                    return fail(seed, format!("{arg} is on your network, but refused: {e}"));
                }
                trace.push(format!("refused {arg}"));
            }
        }
        // Addresses built as public are never counted as yours, and
        // `--direct-target` allows them.
        let (ip, local) = address(&mut rng);
        if on_your_network(ip) != local {
            return fail(seed, format!("{ip}: on your network? said {}", !local));
        }
        let arg = SocketAddr::new(ip, port).to_string();
        if target(&arg, true).is_err() {
            return fail(seed, format!("{arg} refused even with --direct-target"));
        }
    }
    Ok(trace.join("\n"))
}
