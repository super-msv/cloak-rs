//! The end-to-end encrypted channel between the two people, over the
//! relay.
//!
//! 1. Both sides run SPAKE2 (symmetric) with the whole code as the
//!    password: each gets the same key, which the relay can't compute,
//!    and which an attacker can't test offline.
//! 2. That key is the pre-shared key of a Noise `NNpsk0` handshake, which
//!    adds fresh ephemeral keys: the transfer stays private even if the
//!    code leaks afterwards. A wrong code fails here, on the first
//!    message, and both sides stop.
//! 3. Every message after that is a Noise transport message (ChaCha20-
//!    Poly1305, in order, at most 64 KiB), carrying one [`Frame`].

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio_tungstenite::tungstenite::Message;

use crate::code::Code;
use crate::net::Ws;
use crate::relay::PAIRED;

const NOISE: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// Ties the key to this protocol and version.
const SPAKE_ID: &[u8] = b"cloak-send v1";
/// Largest Noise message.
const NOISE_MAX: usize = 65_535;
/// Largest payload in one frame (Noise tag and frame kind taken off).
pub const FRAME_MAX: usize = NOISE_MAX - 16 - 1 - 2;

/// What went wrong with the channel.
#[derive(Debug)]
pub enum Error {
    /// The other side used a different code.
    WrongCode,
    /// The other side left (or the relay closed the channel).
    Gone,
    /// A contact's side doesn't have the key saved for them.
    Unverified,
    /// The other side sent something it shouldn't have.
    Protocol(String),
    Timeout,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::WrongCode => write!(
                f,
                "the codes don't match: check it and start again (each code works only once)"
            ),
            Error::Gone => write!(f, "the other side disconnected"),
            Error::Unverified => write!(
                f,
                "couldn't verify the other side: they don't have the key you paired with (pair again with `cloak pair`)"
            ),
            Error::Protocol(e) => write!(f, "unexpected message from the other side: {e}"),
            Error::Timeout => write!(f, "timed out waiting for the other side"),
        }
    }
}

impl std::error::Error for Error {}

/// One message inside the encrypted channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// What's being sent (JSON), from the sender.
    Offer = 1,
    Accept = 2,
    Decline = 3,
    /// Some of the content.
    Data = 4,
    /// The end of the content: its SHA-256.
    End = 5,
    /// The receiver has everything, checksum verified.
    Done = 6,
    /// A chat message (UTF-8).
    Text = 7,
    /// Leaving the chat.
    Bye = 8,
    /// A long-term public key, when pairing.
    Identity = 9,
    /// Part of a shared port's traffic (see [`share`](crate::share)).
    Stream = 10,
    /// Where a resumed transfer continues (8 bytes, big-endian).
    Resume = 11,
    /// Padding in a mailbox item, ignored (see [`crate::pad`]).
    Pad = 12,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Offer,
            2 => Kind::Accept,
            3 => Kind::Decline,
            4 => Kind::Data,
            5 => Kind::End,
            6 => Kind::Done,
            7 => Kind::Text,
            8 => Kind::Bye,
            9 => Kind::Identity,
            10 => Kind::Stream,
            11 => Kind::Resume,
            12 => Kind::Pad,
            _ => return None,
        })
    }
}

/// The encrypted channel.
pub struct Session {
    ws: Ws,
    noise: Mutex<snow::TransportState>,
    buf: Vec<u8>,
}

async fn next_binary(ws: &mut Ws) -> Result<Vec<u8>, Error> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Err(Error::Gone),
            Some(Ok(_)) => {}
        }
    }
}

async fn send_binary(ws: &mut Ws, data: Vec<u8>) -> Result<(), Error> {
    ws.send(Message::binary(data))
        .await
        .map_err(|_| Error::Gone)
}

/// Waits until the relay says the other side is there.
pub async fn wait_paired(ws: &mut Ws, limit: Duration) -> Result<(), Error> {
    let wait = async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(t))) if t.as_str() == PAIRED => return Ok(()),
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Err(Error::Gone),
                Some(Ok(_)) => {}
            }
        }
    };
    tokio::time::timeout(limit, wait)
        .await
        .map_err(|_| Error::Timeout)?
}

impl Session {
    /// Sets up the channel, once paired. `initiator`: the side that opened
    /// the channel (the sender).
    pub async fn establish(mut ws: Ws, code: &Code, initiator: bool) -> Result<Session, Error> {
        let limit = Duration::from_secs(60);
        let setup = async {
            let password = Password::new(code.to_string().as_bytes());
            let (spake, outbound) =
                Spake2::<Ed25519Group>::start_symmetric(&password, &Identity::new(SPAKE_ID));
            send_binary(&mut ws, outbound).await?;
            let inbound = next_binary(&mut ws).await?;
            let key = spake
                .finish(&inbound)
                .map_err(|e| Error::Protocol(format!("key exchange: {e:?}")))?;
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| Error::Protocol("key exchange: wrong key size".into()))?;

            let builder = snow::Builder::new(NOISE.parse().expect("valid Noise name"))
                .psk(0, &key)
                .expect("psk slot 0");
            let mut buf = vec![0u8; NOISE_MAX];
            let noise = if initiator {
                let mut hs = builder.build_initiator().expect("initiator");
                let n = hs.write_message(&[], &mut buf).expect("first message");
                send_binary(&mut ws, buf[..n].to_vec()).await?;
                let reply = next_binary(&mut ws).await.map_err(|e| match e {
                    // The receiver hangs up when the codes don't match.
                    Error::Gone => Error::WrongCode,
                    e => e,
                })?;
                hs.read_message(&reply, &mut buf)
                    .map_err(|_| Error::WrongCode)?;
                hs.into_transport_mode().expect("handshake done")
            } else {
                let mut hs = builder.build_responder().expect("responder");
                let first = next_binary(&mut ws).await?;
                if hs.read_message(&first, &mut buf).is_err() {
                    let _ = ws.close(None).await;
                    return Err(Error::WrongCode);
                }
                let n = hs.write_message(&[], &mut buf).expect("reply");
                send_binary(&mut ws, buf[..n].to_vec()).await?;
                hs.into_transport_mode().expect("handshake done")
            };
            Ok::<_, Error>(noise)
        };
        let noise = tokio::time::timeout(limit, setup)
            .await
            .map_err(|_| Error::Timeout)??;
        Ok(Session {
            ws,
            noise: Mutex::new(noise),
            buf: vec![0u8; NOISE_MAX],
        })
    }

    /// Sets up the channel with a contact, once paired on the relay: a
    /// Noise `KK` handshake with both long-term keys. `initiator`: the
    /// side with the lower public key.
    pub async fn establish_known(
        mut ws: Ws,
        me: &crate::contacts::Identity,
        them: &crate::contacts::PublicKey,
        initiator: bool,
    ) -> Result<Session, Error> {
        let setup = async {
            let builder =
                snow::Builder::new(crate::contacts::KK.parse().expect("valid Noise name"))
                    .local_private_key(me.secret())
                    .and_then(|b| b.remote_public_key(them))
                    .and_then(|b| b.prologue(SPAKE_ID))
                    .expect("keys");
            let mut buf = vec![0u8; NOISE_MAX];
            let noise = if initiator {
                let mut hs = builder.build_initiator().expect("initiator");
                let n = hs.write_message(&[], &mut buf).expect("first message");
                send_binary(&mut ws, buf[..n].to_vec()).await?;
                let reply = next_binary(&mut ws).await.map_err(|e| match e {
                    Error::Gone => Error::Unverified,
                    e => e,
                })?;
                hs.read_message(&reply, &mut buf)
                    .map_err(|_| Error::Unverified)?;
                hs.into_transport_mode().expect("handshake done")
            } else {
                let mut hs = builder.build_responder().expect("responder");
                let first = next_binary(&mut ws).await?;
                if hs.read_message(&first, &mut buf).is_err() {
                    let _ = ws.close(None).await;
                    return Err(Error::Unverified);
                }
                let n = hs.write_message(&[], &mut buf).expect("reply");
                send_binary(&mut ws, buf[..n].to_vec()).await?;
                hs.into_transport_mode().expect("handshake done")
            };
            Ok::<_, Error>(noise)
        };
        let noise = tokio::time::timeout(Duration::from_secs(60), setup)
            .await
            .map_err(|_| Error::Timeout)??;
        Ok(Session {
            ws,
            noise: Mutex::new(noise),
            buf: vec![0u8; NOISE_MAX],
        })
    }

    /// Sends one frame. `data` is at most [`FRAME_MAX`] bytes.
    pub async fn send(&mut self, kind: Kind, data: &[u8]) -> Result<(), Error> {
        let out = seal(&self.noise, &mut self.buf, kind, data)?;
        send_binary(&mut self.ws, out).await
    }

    /// The next frame.
    pub async fn recv(&mut self) -> Result<(Kind, Vec<u8>), Error> {
        let msg = next_binary(&mut self.ws).await?;
        open(&self.noise, &mut self.buf, &msg)
    }

    /// Closes the channel.
    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }

    /// Separate halves for sending and receiving at the same time.
    pub fn split(self) -> (SessionTx, SessionRx) {
        let noise = Arc::new(self.noise);
        let (sink, stream) = self.ws.split();
        (
            SessionTx {
                sink,
                noise: noise.clone(),
                buf: vec![0u8; NOISE_MAX],
            },
            SessionRx {
                stream,
                noise,
                buf: vec![0u8; NOISE_MAX],
            },
        )
    }
}

fn seal(
    noise: &Mutex<snow::TransportState>,
    buf: &mut [u8],
    kind: Kind,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    assert!(data.len() <= FRAME_MAX);
    // The type, the data, zeros, and how many zeros (2 bytes): small frames
    // share a few sizes (see [`crate::pad`]).
    let pad = crate::pad::frame_padding(1 + data.len() + 2);
    let mut plain = Vec::with_capacity(1 + data.len() + pad + 2);
    plain.push(kind as u8);
    plain.extend_from_slice(data);
    plain.resize(1 + data.len() + pad, 0);
    plain.extend_from_slice(&(pad as u16).to_be_bytes());
    let n = noise
        .lock()
        .unwrap()
        .write_message(&plain, buf)
        .map_err(|e| Error::Protocol(e.to_string()))?;
    Ok(buf[..n].to_vec())
}

fn open(
    noise: &Mutex<snow::TransportState>,
    buf: &mut [u8],
    msg: &[u8],
) -> Result<(Kind, Vec<u8>), Error> {
    let n = noise
        .lock()
        .unwrap()
        .read_message(msg, buf)
        .map_err(|_| Error::Protocol("a message failed to decrypt".into()))?;
    let bad = || Error::Protocol("a damaged message".into());
    if n < 3 {
        return Err(bad());
    }
    let pad = u16::from_be_bytes([buf[n - 2], buf[n - 1]]) as usize;
    let end = (n - 2)
        .checked_sub(pad)
        .filter(|&e| e >= 1)
        .ok_or_else(bad)?;
    let (&kind, data) = buf[..end].split_first().ok_or_else(bad)?;
    let kind = Kind::from_u8(kind)
        .ok_or_else(|| Error::Protocol(format!("unknown message type {kind}")))?;
    Ok((kind, data.to_vec()))
}

/// The sending half of a [`Session`].
pub struct SessionTx {
    sink: SplitSink<Ws, Message>,
    noise: Arc<Mutex<snow::TransportState>>,
    buf: Vec<u8>,
}

impl SessionTx {
    pub async fn send(&mut self, kind: Kind, data: &[u8]) -> Result<(), Error> {
        let out = seal(&self.noise, &mut self.buf, kind, data)?;
        self.sink
            .send(Message::binary(out))
            .await
            .map_err(|_| Error::Gone)
    }

    pub async fn close(mut self) {
        let _ = self.sink.close().await;
    }
}

/// The receiving half of a [`Session`].
pub struct SessionRx {
    stream: SplitStream<Ws>,
    noise: Arc<Mutex<snow::TransportState>>,
    buf: Vec<u8>,
}

impl SessionRx {
    pub async fn recv(&mut self) -> Result<(Kind, Vec<u8>), Error> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Binary(b))) => return open(&self.noise, &mut self.buf, &b),
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Err(Error::Gone),
                Some(Ok(_)) => {}
            }
        }
    }
}
