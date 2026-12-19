//! What crossed the simulated wire: a stream that records both directions
//! with their (simulated) times, and a reader for the WebSocket messages in
//! them.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// One connection, as one end saw it.
#[derive(Default)]
pub struct ConnLog {
    /// The other end.
    pub peer: Option<SocketAddr>,
    /// When it opened and closed (simulated time).
    pub opened: Duration,
    pub closed: Option<Duration>,
    /// Bytes read, and written, with when.
    pub read: Vec<(Duration, Vec<u8>)>,
    pub written: Vec<(Duration, Vec<u8>)>,
}

pub type Log = Arc<Mutex<ConnLog>>;

pub fn sim_now() -> Duration {
    turmoil::sim_elapsed().unwrap_or_default()
}

/// A stream that records what passes through it.
pub struct Tee<S> {
    inner: S,
    log: Log,
}

impl<S> Tee<S> {
    pub fn new(inner: S, peer: SocketAddr) -> (Tee<S>, Log) {
        let log = Arc::new(Mutex::new(ConnLog {
            peer: Some(peer),
            opened: sim_now(),
            ..ConnLog::default()
        }));
        (
            Tee {
                inner,
                log: log.clone(),
            },
            log,
        )
    }
}

impl<S> Drop for Tee<S> {
    fn drop(&mut self) {
        self.log.lock().unwrap().closed = Some(sim_now());
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tee<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = r {
            let got = buf.filled()[before..].to_vec();
            if !got.is_empty() {
                self.log.lock().unwrap().read.push((sim_now(), got));
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tee<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.log
                .lock()
                .unwrap()
                .written
                .push((sim_now(), buf[..n].to_vec()));
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A WebSocket message.
#[derive(Debug, Clone)]
pub struct Msg {
    /// When its last byte arrived.
    pub at: Duration,
    /// 1 text, 2 binary, 8 close, 9 ping, 10 pong.
    pub opcode: u8,
    pub data: Vec<u8>,
}

/// One side's bytes, in order: the HTTP head (request or response) and the
/// WebSocket messages after it. Whatever is cut off at the end is left out.
pub fn parse(chunks: &[(Duration, Vec<u8>)]) -> (String, Vec<Msg>) {
    let mut bytes = Vec::new();
    let mut ends = Vec::new(); // (end offset, time)
    for (t, c) in chunks {
        bytes.extend_from_slice(c);
        ends.push((bytes.len(), *t));
    }
    let time_at = |offset: usize| {
        ends.iter()
            .find(|(end, _)| *end >= offset)
            .map(|(_, t)| *t)
            .unwrap_or_default()
    };
    let Some(head_end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return (String::from_utf8_lossy(&bytes).into_owned(), vec![]);
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let mut msgs = Vec::new();
    let mut i = head_end + 4;
    let mut partial: Option<(u8, Vec<u8>)> = None;
    loop {
        if bytes.len() < i + 2 {
            break;
        }
        let (b0, b1) = (bytes[i], bytes[i + 1]);
        let fin = b0 & 0x80 != 0;
        let opcode = b0 & 0x0f;
        let masked = b1 & 0x80 != 0;
        let mut len = (b1 & 0x7f) as usize;
        let mut j = i + 2;
        if len == 126 {
            if bytes.len() < j + 2 {
                break;
            }
            len = u16::from_be_bytes([bytes[j], bytes[j + 1]]) as usize;
            j += 2;
        } else if len == 127 {
            if bytes.len() < j + 8 {
                break;
            }
            len = u64::from_be_bytes(bytes[j..j + 8].try_into().unwrap()) as usize;
            j += 8;
        }
        let mask = if masked {
            if bytes.len() < j + 4 {
                break;
            }
            let m = [bytes[j], bytes[j + 1], bytes[j + 2], bytes[j + 3]];
            j += 4;
            Some(m)
        } else {
            None
        };
        if bytes.len() < j + len {
            break;
        }
        let mut data = bytes[j..j + len].to_vec();
        if let Some(m) = mask {
            for (k, b) in data.iter_mut().enumerate() {
                *b ^= m[k % 4];
            }
        }
        let at = time_at(j + len);
        i = j + len;
        match (opcode, partial.take()) {
            (0, Some((op, mut acc))) => {
                acc.extend_from_slice(&data);
                if fin {
                    msgs.push(Msg {
                        at,
                        opcode: op,
                        data: acc,
                    });
                } else {
                    partial = Some((op, acc));
                }
            }
            (op, prev) => {
                partial = prev;
                if fin || op >= 8 {
                    msgs.push(Msg {
                        at,
                        opcode: op,
                        data,
                    });
                } else {
                    partial = Some((op, data));
                }
            }
        }
    }
    (head, msgs)
}

/// The path in a request head (`GET /v1/... HTTP/1.1`).
pub fn path(head: &str) -> String {
    head.split_whitespace().nth(1).unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames() {
        let mut b = b"GET /v1/7/send HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        // A masked text frame "hi", then a binary one split in two.
        b.extend([0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
        b.extend([0x02, 0x01, 7, 0x80, 0x01, 8]);
        let (head, msgs) = parse(&[(Duration::ZERO, b)]);
        assert_eq!(path(&head), "/v1/7/send");
        assert_eq!(msgs.len(), 2);
        assert_eq!((msgs[0].opcode, msgs[0].data.as_slice()), (1, &b"hi"[..]));
        assert_eq!(
            (msgs[1].opcode, msgs[1].data.as_slice()),
            (2, &[7u8, 8][..])
        );
    }
}
