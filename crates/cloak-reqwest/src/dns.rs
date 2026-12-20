//! Minimal DNS client messages for lookups inside a tunnel. Unlike a generic
//! resolver, it keeps the server's answer code, which is what tells "this
//! name doesn't exist" (the destination's problem) apart from "the resolver
//! is failing" or "no answer at all" (the VPN's problem).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// How a lookup ended, by the server's response code (RFC 1035 §4.1.1).
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// NOERROR with addresses of the requested type.
    Addresses(Vec<IpAddr>),
    /// NOERROR but no address of the requested type (e.g. an IPv6-only name).
    NoData,
    /// NXDOMAIN: the name does not exist.
    NoSuchName,
    /// SERVFAIL, REFUSED or any other error code.
    ServerError(u8),
}

/// A recursive query for `name`. `None` if the name isn't valid in DNS,
/// or is a Tor onion address (see [`crate::onion`]): no query for one is
/// ever built, whichever resolver it was meant for.
pub fn query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    if crate::onion::is_onion(name) {
        return None;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut msg = Vec::with_capacity(name.len() + 18);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    if !name.is_empty() {
        if name.len() > 253 {
            return None;
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(msg)
}

/// Parses a response: `(id, answer)`. Only records of `qtype` count as
/// addresses. `None` for anything that isn't a well-formed response.
pub fn parse_response(msg: &[u8], qtype: u16) -> Option<(u16, Answer)> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return None; // not a response
    }
    let rcode = (flags & 0x000f) as u8;
    match rcode {
        0 => {}
        3 => return Some((id, Answer::NoSuchName)),
        code => return Some((id, Answer::ServerError(code))),
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(msg, pos)? + 4;
    }
    let mut addrs = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(msg, pos)?;
        let header = msg.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        let data = msg.get(pos + 10..pos + 10 + len)?;
        pos += 10 + len;
        match (rtype, qtype, len) {
            (TYPE_A, TYPE_A, 4) => {
                addrs.push(IpAddr::V4(Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                )));
            }
            (TYPE_AAAA, TYPE_AAAA, 16) => {
                let bytes: [u8; 16] = data.try_into().ok()?;
                addrs.push(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
            _ => {} // CNAMEs and the like: the resolver already followed them
        }
    }
    Some((
        id,
        if addrs.is_empty() {
            Answer::NoData
        } else {
            Answer::Addresses(addrs)
        },
    ))
}

/// The offset just past a (possibly compressed) name.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)?;
        match len {
            0 => return Some(pos + 1),
            l if l & 0xc0 == 0xc0 => return Some(pos + 2), // pointer ends the name
            l if l & 0xc0 == 0 => pos += 1 + l as usize,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response to `query` with `rcode` and the given A records.
    fn response(query: &[u8], rcode: u8, a: &[[u8; 4]], cname_first: bool) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] = 0x81;
        r[3] = 0x80 | rcode;
        let count = a.len() + cname_first as usize;
        r[6..8].copy_from_slice(&(count as u16).to_be_bytes());
        if cname_first {
            // CNAME pointing at "x" (uncompressed), with the owner compressed.
            r.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3, 1, b'x', 0]);
        }
        for ip in a {
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(ip);
        }
        r
    }

    #[test]
    fn builds_queries() {
        let q = query(7, "Example.com.", TYPE_A).unwrap();
        assert_eq!(&q[..2], &[0, 7]);
        assert_eq!(&q[12..], b"\x07Example\x03com\x00\x00\x01\x00\x01");
        assert_eq!(&query(1, "", TYPE_NS).unwrap()[12..], &[0, 0, 2, 0, 1]);
        assert!(query(1, "a..b", TYPE_A).is_none());
        assert!(query(1, &"x".repeat(64), TYPE_A).is_none());
    }

    #[test]
    fn classifies_answers() {
        let q = query(9, "example.com", TYPE_A).unwrap();
        let ok = response(&q, 0, &[[1, 2, 3, 4], [5, 6, 7, 8]], true);
        assert_eq!(
            parse_response(&ok, TYPE_A),
            Some((
                9,
                Answer::Addresses(vec!["1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap()])
            ))
        );
        assert_eq!(
            parse_response(&response(&q, 0, &[], false), TYPE_A),
            Some((9, Answer::NoData))
        );
        assert_eq!(
            parse_response(&response(&q, 3, &[], false), TYPE_A),
            Some((9, Answer::NoSuchName))
        );
        assert_eq!(
            parse_response(&response(&q, 2, &[], false), TYPE_A),
            Some((9, Answer::ServerError(2)))
        );
        // An A record doesn't satisfy an AAAA question.
        assert_eq!(parse_response(&ok, TYPE_AAAA), Some((9, Answer::NoData)));
    }

    #[test]
    fn rejects_queries_and_garbage() {
        let q = query(1, "a.b", TYPE_A).unwrap();
        assert_eq!(parse_response(&q, TYPE_A), None);
        assert_eq!(parse_response(&[0x81; 5], TYPE_A), None);
        let mut truncated = response(&q, 0, &[[1, 2, 3, 4]], false);
        truncated.truncate(truncated.len() - 2);
        assert_eq!(parse_response(&truncated, TYPE_A), None);
    }
}
