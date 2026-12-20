//! A tiny DNS responder for programs inside the tunnel. Every name gets a
//! stable placeholder ("fake") IPv4 address from 198.18.0.0/15; when the
//! program connects to that address, the connection is opened to the *name*
//! through the VPN, which resolves it remotely. No lookup ever leaves the
//! machine outside the tunnel, and strategies see real host names.

use std::collections::HashMap;
use std::net::Ipv4Addr;

const BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
/// 198.18.0.0/15, minus network and broadcast addresses.
const SIZE: u32 = (1 << 17) - 2;
const TTL: u32 = 60;

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// Hands out addresses from 198.18.0.0/15 for host names, so a connection to
/// one can be traced back to the name it was looked up by.
#[derive(Default)]
pub struct FakeDns {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    next: u32,
}

impl FakeDns {
    /// Whether `ip` is in the fake range (198.18.0.0/15).
    pub fn is_fake(ip: Ipv4Addr) -> bool {
        u32::from(ip) & !((1 << 17) - 1) == BASE
    }

    /// The name a fake address stands for.
    pub fn name(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    fn address(&mut self, name: &str) -> Ipv4Addr {
        if let Some(ip) = self.by_name.get(name) {
            return *ip;
        }
        let ip = Ipv4Addr::from(BASE + 1 + self.next);
        self.next = (self.next + 1) % SIZE;
        // When the range wraps, the oldest name gives up its address.
        if let Some(old) = self.by_ip.insert(ip, name.to_string()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(name.to_string(), ip);
        ip
    }

    /// Answers one DNS query message. `None` if it isn't a query worth
    /// answering (malformed, or a response).
    pub fn answer(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        self.answer_with(query, |_| true)
    }

    /// Like [`FakeDns::answer`], answering "no such domain" (NXDOMAIN) for
    /// names `allow` rejects.
    pub fn answer_with(
        &mut self,
        query: &[u8],
        allow: impl FnOnce(&str) -> bool,
    ) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([query[2], query[3]]);
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if flags & 0x8000 != 0 || qdcount != 1 {
            return None;
        }
        let (name, end) = read_name(query, 12)?;
        if query.len() < end + 4 {
            return None;
        }
        let qtype = u16::from_be_bytes([query[end], query[end + 1]]);
        let qclass = u16::from_be_bytes([query[end + 2], query[end + 3]]);
        let question = &query[12..end + 4];

        let opcode = flags & 0x7800;
        let rd = flags & 0x0100;
        let mut answer = None;
        let rcode = if opcode != 0 {
            4 // NOTIMP
        } else if !name.is_empty() && !allow(&name) {
            3 // NXDOMAIN: blocked
        } else {
            if qtype == TYPE_A && qclass == CLASS_IN && !name.is_empty() {
                answer = Some(self.address(&name));
            }
            // Other types (AAAA, HTTPS, MX…) get an empty, successful answer,
            // so programs fall back to IPv4 A records.
            0
        };

        let mut out = Vec::with_capacity(question.len() + 32);
        out.extend_from_slice(&query[0..2]); // id
        out.extend_from_slice(&(0x8000 | opcode | rd | 0x0080 | rcode).to_be_bytes()); // QR RA
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(answer.is_some() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(question);
        if let Some(ip) = answer {
            out.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question's name
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        Some(out)
    }
}

/// Reads an uncompressed name starting at `pos`: (lowercased name without
/// trailing dot, offset just past it).
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression isn't used in questions
        }
        let label = msg.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
        if labels.len() > 127 {
            return None;
        }
    }
    Some((labels.join("."), pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    fn answer_ip(r: &[u8]) -> Option<Ipv4Addr> {
        let ancount = u16::from_be_bytes([r[6], r[7]]);
        (ancount == 1).then(|| {
            let ip = &r[r.len() - 4..];
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])
        })
    }

    #[test]
    fn a_records_get_stable_fake_addresses() {
        let mut dns = FakeDns::default();
        let r1 = dns.answer(&query("Example.COM", TYPE_A)).unwrap();
        assert_eq!(&r1[0..2], &[0x12, 0x34]);
        assert_eq!(r1[3] & 0x0f, 0, "rcode");
        let ip = answer_ip(&r1).unwrap();
        assert!(FakeDns::is_fake(ip));
        assert_eq!(dns.name(ip), Some("example.com"));

        let r2 = dns.answer(&query("example.com", TYPE_A)).unwrap();
        assert_eq!(answer_ip(&r2), Some(ip));
        let other = answer_ip(&dns.answer(&query("other.org", TYPE_A)).unwrap()).unwrap();
        assert_ne!(other, ip);
    }

    #[test]
    fn other_types_are_empty_answers() {
        let mut dns = FakeDns::default();
        let r = dns.answer(&query("example.com", 28)).unwrap();
        assert_eq!(answer_ip(&r), None);
        assert_eq!(r[3] & 0x0f, 0);
    }

    #[test]
    fn ignores_garbage_and_responses() {
        let mut dns = FakeDns::default();
        assert!(dns.answer(&[1, 2, 3]).is_none());
        let mut response = query("a.b", TYPE_A);
        response[2] |= 0x80;
        assert!(dns.answer(&response).is_none());
    }

    #[test]
    fn fake_range() {
        assert!(FakeDns::is_fake(Ipv4Addr::new(198, 19, 255, 1)));
        assert!(!FakeDns::is_fake(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(!FakeDns::is_fake(Ipv4Addr::new(10, 0, 0, 1)));
    }
}

#[cfg(test)]
mod blocking_tests {
    use super::*;

    #[test]
    fn blocked_names_get_nxdomain() {
        let mut dns = FakeDns::default();
        let query = |name: &str| {
            let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.extend_from_slice(&[0, 0, 1, 0, 1]);
            q
        };
        let blocked = dns
            .answer_with(&query("ads.example.com"), |n| n != "ads.example.com")
            .unwrap();
        assert_eq!(blocked[3] & 0x0f, 3, "NXDOMAIN");
        assert_eq!(&blocked[6..8], &[0, 0], "no answer records");
        let allowed = dns
            .answer_with(&query("example.com"), |n| n != "ads.example.com")
            .unwrap();
        assert_eq!(allowed[3] & 0x0f, 0);
        assert_eq!(&allowed[6..8], &[0, 1]);
    }
}
