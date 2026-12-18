//! The client side of Mullvad's udp-over-tcp
//! (<https://github.com/mullvad/udp-over-tcp>): a tunnel's WireGuard
//! datagrams over one TCP connection, each preceded by its length as two
//! big-endian bytes. The network sees a TCP connection (to port 443, say)
//! instead of WireGuard's UDP.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;

/// Datagrams queued each way, as for a relay.
const DEPTH: usize = 256;
/// Datagrams already queued are written together, up to about this much.
const BATCH: usize = 64 * 1024;

/// Connects to `addr` and returns the ends a tunnel uses: datagrams to
/// send, datagrams received. The receiving end closes when the connection
/// does; dropping the sending end closes the connection.
pub(crate) async fn connect(
    addr: SocketAddr,
    timeout: Duration,
    bypass: Option<&crate::Bypass>,
) -> Result<(mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>), String> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| e.to_string())?;
    if let Some(bypass) = bypass.filter(|_| !addr.ip().is_loopback()) {
        bypass
            .apply(&socket, addr.is_ipv6())
            .map_err(|e| format!("keeping the tunnel off the VPN route: {e}"))?;
    }
    let stream = match tokio::time::timeout(timeout, socket.connect(addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(format!("{addr}/tcp: {e}")),
        Err(_) => {
            return Err(format!(
                "no TCP connection to {addr} within {}s",
                timeout.as_secs()
            ));
        }
    };
    // Each datagram is a packet of its own; don't hold it back.
    let _ = stream.set_nodelay(true);
    let (to_server, outgoing) = mpsc::channel(DEPTH);
    let (incoming, from_server) = mpsc::channel(DEPTH);
    tokio::spawn(pump(stream, outgoing, incoming));
    Ok((to_server, from_server))
}

/// Moves datagrams between the channels and the connection until either
/// side is done.
async fn pump(
    mut stream: TcpStream,
    mut outgoing: mpsc::Receiver<Bytes>,
    incoming: mpsc::Sender<Bytes>,
) {
    let mut received = BytesMut::with_capacity(BATCH);
    let mut out = Vec::with_capacity(BATCH);
    loop {
        if received.capacity() - received.len() < BATCH / 4 {
            received.reserve(BATCH);
        }
        tokio::select! {
            datagram = outgoing.recv() => {
                let Some(datagram) = datagram else {
                    return;
                };
                out.clear();
                frame(&datagram, &mut out);
                while out.len() < BATCH
                    && let Ok(more) = outgoing.try_recv()
                {
                    frame(&more, &mut out);
                }
                if stream.write_all(&out).await.is_err() {
                    return;
                }
            }
            read = stream.read_buf(&mut received) => {
                if !matches!(read, Ok(n) if n > 0) {
                    return;
                }
                while let Some(datagram) = unframe(&mut received) {
                    // A full queue drops the datagram, as a busy network would.
                    let _ = incoming.try_send(datagram);
                }
            }
        }
    }
}

/// Appends one datagram with its length in front.
fn frame(datagram: &[u8], out: &mut Vec<u8>) {
    // WireGuard's datagrams are far below 64 KiB.
    let len = u16::try_from(datagram.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&datagram[..len as usize]);
}

/// Takes the next whole datagram off the front of `buf`, if it's all there.
fn unframe(buf: &mut BytesMut) -> Option<Bytes> {
    loop {
        let len = u16::from_be_bytes(buf.get(..2)?.try_into().unwrap()) as usize;
        if buf.len() < 2 + len {
            return None;
        }
        buf.advance(2);
        let datagram = buf.split_to(len).freeze();
        if !datagram.is_empty() {
            return Some(datagram);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_in_pieces() {
        let mut wire = Vec::new();
        frame(b"hello", &mut wire);
        frame(b"", &mut wire);
        frame(&[7; 300], &mut wire);
        assert_eq!(&wire[..2], &[0, 5]);
        assert_eq!(&wire[9..11], &[1, 44]);

        // Arriving a byte at a time still yields whole datagrams.
        let mut buf = BytesMut::new();
        let mut got = Vec::new();
        for byte in wire {
            buf.extend_from_slice(&[byte]);
            while let Some(d) = unframe(&mut buf) {
                got.push(d);
            }
        }
        assert_eq!(
            got,
            [Bytes::from_static(b"hello"), Bytes::from(vec![7; 300])]
        );
        assert!(buf.is_empty());
    }
}
