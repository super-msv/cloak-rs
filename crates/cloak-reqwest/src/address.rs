//! Which addresses are on the internet, and which are this machine's or a
//! private network's: what a name a website controls must never lead to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Name suffixes that only mean something on a local network.
pub const LOCAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "lan",
    "home",
    "corp",
    "private",
    "localdomain",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
];

/// Whether a host name only means something locally: `localhost`,
/// `*.local`, `*.internal`, `*.lan`, `*.corp`, `*.home.arpa`…, or a name
/// without a dot (a search domain would complete it to a local one).
/// Case and a trailing dot don't matter.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::address::is_local_name;
///
/// assert!(is_local_name("printer.local"));
/// assert!(is_local_name("Intranet.Corp."));
/// assert!(is_local_name("router"));
/// assert!(!is_local_name("example.com"));
/// ```
pub fn is_local_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if !name.contains('.') {
        return true;
    }
    LOCAL_SUFFIXES
        .iter()
        .any(|s| name == *s || name.ends_with(&format!(".{s}")))
}

/// Whether `ip` is a public unicast address: not loopback, private,
/// shared (CGNAT), link-local (cloud metadata), multicast, reserved or
/// documentation, nor cloak's fake DNS range; IPv6 forms that carry an
/// IPv4 address (mapped, NAT64, 6to4) are judged by it.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::address::is_public;
///
/// assert!(is_public("9.9.9.9".parse().unwrap()));
/// assert!(!is_public("169.254.169.254".parse().unwrap())); // cloud metadata
/// assert!(!is_public("::ffff:127.0.0.1".parse().unwrap()));
/// assert!(!is_public("64:ff9b::a00:1".parse().unwrap())); // 10.0.0.1, by NAT64
/// ```
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !blocked_v4(v4),
        IpAddr::V6(v6) => !blocked_v6(v6),
    }
}

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // "this network"
        || a == 10 // private
        || a == 127 // loopback
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
        || (a == 169 && b == 254) // link-local, cloud metadata
        || (a == 172 && (16..32).contains(&b)) // private
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 192 && b == 88 && c == 99) // 6to4 relay anycast
        || (a == 192 && b == 168) // private
        || (a == 198 && (b == 18 || b == 19)) // benchmarking; cloak's fake DNS range
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 224 // multicast, reserved, broadcast
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return blocked_v4(v4);
    }
    // IPv4-compatible (deprecated), ::, ::1.
    if s[..6] == [0; 6] {
        return true;
    }
    // NAT64 (64:ff9b::/96 and the local-use 64:ff9b:1::/48): the IPv4
    // address inside decides.
    if s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0; 4] || s[2] == 1) {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return blocked_v4(v4);
    }
    // 6to4: 2002:AABB:CCDD::/48 carries an IPv4 address.
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return blocked_v4(v4);
    }
    (s[0] & 0xfe00) == 0xfc00 // unique local
        || (s[0] & 0xffc0) == 0xfe80 // link-local
        || (s[0] & 0xffc0) == 0xfec0 // site-local (deprecated)
        || (s[0] & 0xff00) == 0xff00 // multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0100 && s[1..4] == [0; 3]) // discard
        || (s[0] == 0x2001 && s[1] < 0x0200) // IETF protocol assignments (Teredo etc.)
}
