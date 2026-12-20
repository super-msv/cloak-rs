//! AWS's event-stream framing (`application/vnd.amazon.eventstream`), as
//! Bedrock's ConverseStream answers: each message is
//!
//! ```text
//! total length (u32) | headers length (u32) | prelude CRC32
//! headers | payload | message CRC32
//! ```
//!
//! all big-endian, the CRCs over everything before them.

/// One message: its string headers and its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Headers with string values (`:event-type`, `:message-type`...).
    pub headers: Vec<(String, String)>,
    /// The payload (JSON for Bedrock).
    pub payload: Vec<u8>,
}

impl Frame {
    /// A header's value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Encodes it (for tests and fixtures).
    pub fn encode(&self) -> Vec<u8> {
        let mut headers = Vec::new();
        for (k, v) in &self.headers {
            headers.push(k.len() as u8);
            headers.extend_from_slice(k.as_bytes());
            headers.push(7);
            headers.extend_from_slice(&(v.len() as u16).to_be_bytes());
            headers.extend_from_slice(v.as_bytes());
        }
        let total = 12 + headers.len() + self.payload.len() + 4;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(total as u32).to_be_bytes());
        out.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(&headers);
        out.extend_from_slice(&self.payload);
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }
}

/// Largest message accepted (Bedrock's are small).
const MAX: usize = 16 << 20;

/// Turns chunks into frames.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    /// Feeds a chunk, returns the frames it completed.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Frame>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 12 {
                return Ok(out);
            }
            let total = u32::from_be_bytes(self.buf[0..4].try_into().unwrap()) as usize;
            let hlen = u32::from_be_bytes(self.buf[4..8].try_into().unwrap()) as usize;
            let pcrc = u32::from_be_bytes(self.buf[8..12].try_into().unwrap());
            if crc32fast::hash(&self.buf[0..8]) != pcrc {
                return Err("damaged event stream (prelude checksum)".into());
            }
            if !(16..=MAX).contains(&total) || hlen + 16 > total {
                return Err("damaged event stream (lengths)".into());
            }
            if self.buf.len() < total {
                return Ok(out);
            }
            let msg: Vec<u8> = self.buf.drain(..total).collect();
            let mcrc = u32::from_be_bytes(msg[total - 4..].try_into().unwrap());
            if crc32fast::hash(&msg[..total - 4]) != mcrc {
                return Err("damaged event stream (message checksum)".into());
            }
            let headers = parse_headers(&msg[12..12 + hlen])?;
            out.push(Frame {
                headers,
                payload: msg[12 + hlen..total - 4].to_vec(),
            });
        }
    }
}

fn parse_headers(mut b: &[u8]) -> Result<Vec<(String, String)>, String> {
    let bad = || "damaged event stream (headers)".to_string();
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = *b.first().ok_or_else(bad)? as usize;
        let name = b.get(1..1 + n).ok_or_else(bad)?;
        let name = String::from_utf8_lossy(name).into_owned();
        let kind = *b.get(1 + n).ok_or_else(bad)?;
        b = &b[2 + n..];
        // Value sizes by type: bool true/false, byte, short, int, long,
        // bytes, string, timestamp, uuid.
        let (len, skip) = match kind {
            0 | 1 => (0, 0),
            2 => (1, 0),
            3 => (2, 0),
            4 => (4, 0),
            5 | 8 => (8, 0),
            6 | 7 => {
                let l = u16::from_be_bytes(b.get(0..2).ok_or_else(bad)?.try_into().unwrap());
                (l as usize, 2)
            }
            9 => (16, 0),
            _ => return Err(bad()),
        };
        let value = b.get(skip..skip + len).ok_or_else(bad)?;
        if kind == 7 {
            out.push((name, String::from_utf8_lossy(value).into_owned()));
        }
        b = &b[skip + len..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_in_pieces() {
        let frames = vec![
            Frame {
                headers: vec![
                    (":event-type".into(), "contentBlockDelta".into()),
                    (":message-type".into(), "event".into()),
                ],
                payload: br#"{"delta":{"text":"hi"}}"#.to_vec(),
            },
            Frame {
                headers: vec![(":message-type".into(), "event".into())],
                payload: Vec::new(),
            },
        ];
        let bytes: Vec<u8> = frames.iter().flat_map(Frame::encode).collect();
        for size in [1, 3, 17, 1000] {
            let mut d = Decoder::default();
            let mut got = Vec::new();
            for c in bytes.chunks(size) {
                got.extend(d.feed(c).unwrap());
            }
            assert_eq!(got, frames);
        }
        assert_eq!(frames[0].header(":event-type"), Some("contentBlockDelta"));
    }

    #[test]
    fn damage_is_caught() {
        let mut b = Frame {
            headers: vec![],
            payload: b"x".to_vec(),
        }
        .encode();
        let n = b.len();
        b[n - 5] ^= 1;
        assert!(Decoder::default().feed(&b).is_err());
        b[1] ^= 1;
        assert!(Decoder::default().feed(&b).is_err());
    }
}
