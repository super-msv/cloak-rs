//! Sharing a local TCP port over a session: the sharer's side connects to
//! the one address it chose, the visitor's side listens on its own
//! localhost, and each connection there becomes a stream between them.
//!
//! After the offer ([`What::Share`](crate::What::Share)) is accepted, both
//! sides send [`Kind::Stream`] frames: a 4-byte stream ID (big-endian), an
//! op, and data.
//!
//! - `Open`: visitor → sharer, a new connection.
//! - `Data`: either way.
//! - `Eof`: no more data that way (TCP half-close).
//! - `Reset`: the connection failed or was refused; drop it.
//!
//! [`Kind::Bye`] ends the share. Only the visitor opens streams, so the
//! sharer is never asked to connect anywhere but its own address.

use std::collections::HashMap;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::session::{Error, FRAME_MAX, Kind, Session};

const OPEN: u8 = 0;
const DATA: u8 = 1;
const EOF: u8 = 2;
const RESET: u8 = 3;

/// Room for data in one frame, after the stream ID and op.
const CHUNK: usize = FRAME_MAX - 5;
/// Most connections open at once.
pub const STREAMS_MAX: usize = 256;

/// What happened, for showing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A connection opened (how many are open now).
    Opened(usize),
    /// A connection ended (how many are left).
    Closed(usize),
    /// The sharer couldn't connect to its address.
    Refused(String),
}

/// Which side this is.
pub enum Side {
    /// Connects each stream to this address (like `127.0.0.1:8080`).
    Sharer(String),
    /// Accepts connections here, each a new stream.
    Visitor(TcpListener),
}

fn frame(id: u32, op: u8, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + data.len());
    f.extend_from_slice(&id.to_be_bytes());
    f.push(op);
    f.extend_from_slice(data);
    f
}

struct Stream {
    /// To the connection's writer; dropped at the other side's EOF.
    input: Option<mpsc::Sender<Vec<u8>>>,
    task: AbortHandle,
}

/// What a connection's task reports.
enum Report {
    /// Both directions are done.
    Done(u32),
    /// The sharer's connect failed.
    Refused(u32, String),
}

/// Runs the share until either side ends it (Ctrl-C is the caller's) or
/// the session drops. `event` is told about connections.
pub async fn run(
    session: Session,
    side: Side,
    event: &mut (dyn FnMut(Event) + Send),
) -> Result<(), String> {
    let (mut tx, mut rx) = session.split();
    // Frames to send (None: Bye), from every connection.
    let (out, mut out_rx) = mpsc::channel::<Option<Vec<u8>>>(256);
    let writer = tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            let sent = match f {
                Some(f) => tx.send(Kind::Stream, &f).await,
                None => {
                    let _ = tx.send(Kind::Bye, &[]).await;
                    tx.close().await;
                    return;
                }
            };
            if sent.is_err() {
                return;
            }
        }
    });
    let (report, mut reports) = mpsc::channel::<Report>(64);
    let mut streams: HashMap<u32, Stream> = HashMap::new();
    let mut next_id: u32 = 0;
    let (target, listener) = match side {
        Side::Sharer(t) => (Some(t), None),
        Side::Visitor(l) => (None, Some(l)),
    };
    let result = loop {
        tokio::select! {
            accepted = async {
                match &listener {
                    Some(l) => l.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let Ok((sock, _)) = accepted else { continue };
                if streams.len() >= STREAMS_MAX {
                    continue; // dropped: closes it
                }
                let id = next_id;
                next_id = next_id.wrapping_add(1);
                if out.send(Some(frame(id, OPEN, &[]))).await.is_err() {
                    break Ok(());
                }
                streams.insert(id, connection(id, Conn::Ready(sock), out.clone(), report.clone()));
                event(Event::Opened(streams.len()));
            }
            msg = rx.recv() => match msg {
                Ok((Kind::Stream, f)) if f.len() >= 5 => {
                    let id = u32::from_be_bytes([f[0], f[1], f[2], f[3]]);
                    let data = &f[5..];
                    match f[4] {
                        OPEN => {
                            let Some(target) = &target else {
                                break Err("the sharer tried to open a connection".into());
                            };
                            if streams.contains_key(&id) || streams.len() >= STREAMS_MAX {
                                let _ = out.send(Some(frame(id, RESET, &[]))).await;
                                continue;
                            }
                            let dial = Conn::Dial(target.clone());
                            streams.insert(id, connection(id, dial, out.clone(), report.clone()));
                            event(Event::Opened(streams.len()));
                        }
                        DATA => {
                            let input = streams.get(&id).and_then(|s| s.input.clone());
                            if let Some(input) = input {
                                // Waits while that connection catches up.
                                let _ = input.send(data.to_vec()).await;
                            }
                        }
                        EOF => {
                            if let Some(s) = streams.get_mut(&id) {
                                s.input = None;
                            }
                        }
                        RESET => {
                            if let Some(s) = streams.remove(&id) {
                                s.task.abort();
                                event(Event::Closed(streams.len()));
                            }
                        }
                        op => break Err(format!("unknown share op {op}")),
                    }
                }
                Ok((Kind::Bye, _)) | Err(Error::Gone) => break Ok(()),
                Ok((k, _)) => break Err(format!("unexpected {k:?} during the share")),
                Err(e) => break Err(e.to_string()),
            },
            Some(r) = reports.recv() => {
                let id = match r {
                    Report::Done(id) => id,
                    Report::Refused(id, e) => {
                        event(Event::Refused(e));
                        id
                    }
                };
                if streams.remove(&id).is_some() {
                    event(Event::Closed(streams.len()));
                }
            }
        }
    };
    for (_, s) in streams.drain() {
        s.task.abort();
    }
    let _ = out.send(None).await;
    drop(out);
    let _ = writer.await;
    result
}

enum Conn {
    Ready(TcpStream),
    Dial(String),
}

/// Starts a connection's task: copies both ways between the socket and
/// the session.
fn connection(
    id: u32,
    conn: Conn,
    out: mpsc::Sender<Option<Vec<u8>>>,
    report: mpsc::Sender<Report>,
) -> Stream {
    let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(64);
    let task = tokio::spawn(async move {
        let sock = match conn {
            Conn::Ready(s) => s,
            Conn::Dial(addr) => match TcpStream::connect(&addr).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = out.send(Some(frame(id, RESET, &[]))).await;
                    let _ = report
                        .send(Report::Refused(id, format!("{addr}: {e}")))
                        .await;
                    return;
                }
            },
        };
        let _ = sock.set_nodelay(true);
        let (mut r, mut w) = sock.into_split();
        let out_r = out.clone();
        let reading = async move {
            let mut buf = vec![0u8; CHUNK.min(32 * 1024)];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) => {
                        let _ = out_r.send(Some(frame(id, EOF, &[]))).await;
                        return true;
                    }
                    Ok(n) => {
                        if out_r.send(Some(frame(id, DATA, &buf[..n]))).await.is_err() {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
        };
        let writing = async move {
            while let Some(data) = input_rx.recv().await {
                if w.write_all(&data).await.is_err() {
                    return false;
                }
            }
            let _ = w.shutdown().await;
            true
        };
        let (read_ok, write_ok) = tokio::join!(reading, writing);
        if !(read_ok && write_ok) {
            let _ = out.send(Some(frame(id, RESET, &[]))).await;
        }
        let _ = report.send(Report::Done(id)).await;
    });
    Stream {
        input: Some(input),
        task: task.abort_handle(),
    }
}
