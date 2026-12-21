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
//! 3. Inside it, an ML-KEM-768 exchange (the `ml-kem` crate): the side that
//!    opened the channel sends a fresh public key, the other a ciphertext
//!    for it, and both rekey each direction with HKDF-SHA256 (salt: the
//!    Noise handshake hash, input: the ML-KEM secret). So someone who
//!    records the session and later breaks X25519 (a quantum computer)
//!    still can't read it. Contacts' sessions ([`Session::establish_known`],
//!    Noise `KK`) do the same.
//! 4. Every message after that is a Noise transport message (ChaCha20-
//!    Poly1305, in order, at most 64 KiB), carrying one frame, padded to
//!    one of a few sizes (see [`crate::pad`]).
//!
//! Each side says what it can do in its handshake message's payload
//! (encrypted and authenticated by the handshake, so the relay can neither
//! read nor change it): [`CAPS`] and a version. A side from before 0.8
//! sends nothing there, and ignores what it gets: the other side then
//! sends it nothing it wouldn't understand ([`Kind::Pad`] frames, used for
//! cover traffic and to pad a transfer's total, only go to a [`VERSION`]
//! 2 side, which drops them).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio_tungstenite::tungstenite::Message;

use crate::code::Code;
use crate::net::Ws;
use crate::relay::{PAIRED, WAITING};

const NOISE: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// Ties the key to this protocol and version.
const SPAKE_ID: &[u8] = b"cloak-send v1";
/// Largest Noise message.
const NOISE_MAX: usize = 65_535;
/// Largest payload in one frame (Noise tag and frame kind taken off).
pub const FRAME_MAX: usize = NOISE_MAX - 16 - 1 - 2;
/// What a side puts in its handshake message, followed by its
/// [`VERSION`].
pub const CAPS: &[u8] = b"cloak-send caps ";
/// This side's version of the channel: 2 drops [`Kind::Pad`] frames (cover
/// traffic). A side that says nothing is 1.
pub const VERSION: u8 = 2;

fn caps() -> Vec<u8> {
    let mut c = CAPS.to_vec();
    c.push(VERSION);
    c
}

/// The version the other side said in its handshake payload.
fn version_in(payload: &[u8]) -> u8 {
    match payload.strip_prefix(CAPS) {
        Some([v, ..]) => (*v).max(1),
        _ => 1,
    }
}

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
    /// The other side stopped answering.
    Timeout,
    /// The other side left before the session was set up, and the relay
    /// has the channel waiting for someone else (a code's channel takes a
    /// few tries, see [`crate::guard::JOINS`]).
    Unpaired,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::WrongCode => write!(
                f,
                "the codes don't match: check it and try again (a code takes 3 tries), or ask for a new one"
            ),
            Error::Gone => write!(f, "the other side disconnected"),
            Error::Unverified => write!(
                f,
                "couldn't verify the other side: they don't have the key you paired with (pair again with `cloak pair`)"
            ),
            Error::Protocol(e) => write!(f, "unexpected message from the other side: {e}"),
            Error::Timeout => write!(f, "timed out waiting for the other side"),
            Error::Unpaired => write!(f, "the other side left before the session was set up"),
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
    /// The receiver takes the offer.
    Accept = 2,
    /// The receiver turns it down.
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
    /// Padding, dropped on arrival: in a mailbox item, after a padded
    /// transfer, and as cover traffic in a chat (see [`crate::pad`],
    /// [`crate::cover`]). Only sent to a [`VERSION`] 2 side.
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
    peer: u8,
    pad_total: bool,
}

async fn next_binary(ws: &mut Ws) -> Result<Vec<u8>, Error> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Text(t))) if t.as_str() == WAITING => return Err(Error::Unpaired),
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
        let (noise, peer) =
            Self::key_exchange(&mut ws, code, initiator, Duration::from_secs(60)).await?;
        Ok(Session::new(ws, noise, peer))
    }

    /// The key exchange and Noise handshake of [`establish`](Self::establish),
    /// leaving the WebSocket with the caller (to try again on it), within
    /// `limit`.
    pub(crate) async fn key_exchange(
        ws: &mut Ws,
        code: &Code,
        initiator: bool,
        limit: Duration,
    ) -> Result<(snow::TransportState, u8), Error> {
        let setup = async {
            let password = Password::new(code.to_string().as_bytes());
            let (spake, outbound) =
                Spake2::<Ed25519Group>::start_symmetric(&password, &Identity::new(SPAKE_ID));
            send_binary(ws, outbound).await?;
            let inbound = next_binary(ws).await?;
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
            let (noise, peer) = if initiator {
                let mut hs = builder.build_initiator().expect("initiator");
                let n = hs.write_message(&caps(), &mut buf).expect("first message");
                send_binary(ws, buf[..n].to_vec()).await?;
                let reply = next_binary(ws).await.map_err(|e| match e {
                    // The receiver hangs up when the codes don't match.
                    Error::Gone => Error::WrongCode,
                    e => e,
                })?;
                let n = hs
                    .read_message(&reply, &mut buf)
                    .map_err(|_| Error::WrongCode)?;
                (hs, version_in(&buf[..n]))
            } else {
                let mut hs = builder.build_responder().expect("responder");
                let first = next_binary(ws).await?;
                let Ok(n) = hs.read_message(&first, &mut buf) else {
                    let _ = ws.close(None).await;
                    return Err(Error::WrongCode);
                };
                let peer = version_in(&buf[..n]);
                let n = hs.write_message(&caps(), &mut buf).expect("reply");
                send_binary(ws, buf[..n].to_vec()).await?;
                (hs, peer)
            };
            Ok::<_, Error>((upgrade(ws, noise, initiator).await?, peer))
        };
        tokio::time::timeout(limit, setup)
            .await
            .map_err(|_| Error::Timeout)?
    }

    /// A session from a finished [`key_exchange`](Self::key_exchange).
    pub(crate) fn from_parts(ws: Ws, noise: snow::TransportState, peer: u8) -> Session {
        Session::new(ws, noise, peer)
    }

    /// Sets up the channel with a contact, once paired on the relay: a
    /// Noise `KK` handshake with both long-term keys. `initiator`: the
    /// side with the lower public key.
    pub async fn establish_known(
        ws: Ws,
        me: &crate::contacts::Identity,
        them: &crate::contacts::PublicKey,
        initiator: bool,
    ) -> Result<Session, Error> {
        Self::establish_known_within(ws, me, them, initiator, Duration::from_secs(60)).await
    }

    /// [`establish_known`](Self::establish_known), with the other side
    /// answering within `limit`.
    pub async fn establish_known_within(
        mut ws: Ws,
        me: &crate::contacts::Identity,
        them: &crate::contacts::PublicKey,
        initiator: bool,
        limit: Duration,
    ) -> Result<Session, Error> {
        let setup = async {
            let (hs, peer) = handshake_known(&mut ws, me, them, initiator, &caps()).await?;
            Ok::<_, Error>((upgrade(&mut ws, hs, initiator).await?, peer))
        };
        let (noise, peer) = tokio::time::timeout(limit, setup)
            .await
            .map_err(|_| Error::Timeout)??;
        Ok(Session::new(ws, noise, peer))
    }

    fn new(ws: Ws, noise: snow::TransportState, peer: u8) -> Session {
        Session {
            ws,
            noise: Mutex::new(noise),
            buf: vec![0u8; NOISE_MAX],
            peer,
            pad_total: false,
        }
    }

    /// The other side's [`VERSION`]: 1 for a side from before 0.8, which
    /// can't take [`Kind::Pad`] frames (so no cover traffic, and no padded
    /// total).
    pub fn peer_version(&self) -> u8 {
        self.peer
    }

    /// Pads what [`crate::transfer::send`] sends to a Padmé size in all
    /// (`cloak send --pad`), if the other side takes it
    /// ([`peer_version`](Self::peer_version) 2).
    pub fn pad_total(&mut self, on: bool) {
        self.pad_total = on;
    }

    /// Whether the total is padded: asked for, and the other side takes it.
    pub fn pads_total(&self) -> bool {
        self.pad_total && self.peer >= 2
    }

    /// Sends one frame. `data` is at most [`FRAME_MAX`] bytes.
    pub async fn send(&mut self, kind: Kind, data: &[u8]) -> Result<(), Error> {
        self.send_padded(kind, data, 0).await
    }

    /// Sends one frame with `extra` zeros of padding in it, on top of the
    /// usual (`data` and `extra` together at most [`FRAME_MAX`]).
    pub async fn send_padded(
        &mut self,
        kind: Kind,
        data: &[u8],
        extra: usize,
    ) -> Result<(), Error> {
        let out = seal(&self.noise, &mut self.buf, kind, data, extra)?;
        send_binary(&mut self.ws, out).await
    }

    /// The next frame ([`Kind::Pad`] frames are dropped).
    pub async fn recv(&mut self) -> Result<(Kind, Vec<u8>), Error> {
        loop {
            let msg = next_binary(&mut self.ws).await?;
            match open(&self.noise, &mut self.buf, &msg)? {
                (Kind::Pad, _) => continue,
                got => return Ok(got),
            }
        }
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
                peer: self.peer,
            },
            SessionRx {
                stream,
                noise,
                buf: vec![0u8; NOISE_MAX],
            },
        )
    }
}

/// The Noise `KK` handshake with a contact, up to (not including) the
/// post-quantum step.
async fn handshake_known(
    ws: &mut Ws,
    me: &crate::contacts::Identity,
    them: &crate::contacts::PublicKey,
    initiator: bool,
    caps: &[u8],
) -> Result<(snow::HandshakeState, u8), Error> {
    let builder = snow::Builder::new(crate::contacts::KK.parse().expect("valid Noise name"))
        .local_private_key(me.secret())
        .and_then(|b| b.remote_public_key(them))
        .and_then(|b| b.prologue(SPAKE_ID))
        .expect("keys");
    let mut buf = vec![0u8; NOISE_MAX];
    if initiator {
        let mut hs = builder.build_initiator().expect("initiator");
        let n = hs.write_message(caps, &mut buf).expect("first message");
        send_binary(ws, buf[..n].to_vec()).await?;
        let reply = next_binary(ws).await.map_err(|e| match e {
            Error::Gone => Error::Unverified,
            e => e,
        })?;
        let n = hs
            .read_message(&reply, &mut buf)
            .map_err(|_| Error::Unverified)?;
        Ok((hs, version_in(&buf[..n])))
    } else {
        let mut hs = builder.build_responder().expect("responder");
        let first = next_binary(ws).await?;
        let Ok(n) = hs.read_message(&first, &mut buf) else {
            let _ = ws.close(None).await;
            return Err(Error::Unverified);
        };
        let peer = version_in(&buf[..n]);
        let n = hs.write_message(caps, &mut buf).expect("reply");
        send_binary(ws, buf[..n].to_vec()).await?;
        Ok((hs, peer))
    }
}

/// What the side that opened the channel expects, under the new keys,
/// once the other side has rekeyed.
const PQ_CONFIRM: &[u8] = b"cloak-send pq ok";

fn pq_failed() -> Error {
    Error::Protocol(
        "the post-quantum key exchange failed (is cloak up to date on both sides?)".into(),
    )
}

/// After a finished handshake: an ML-KEM-768 exchange inside it, then
/// each direction rekeyed with HKDF(handshake hash, ML-KEM secret). The
/// initiator sends a fresh public key; the responder a ciphertext for it,
/// then a confirmation under the new keys, which the initiator checks.
async fn upgrade(
    ws: &mut Ws,
    hs: snow::HandshakeState,
    initiator: bool,
) -> Result<snow::TransportState, Error> {
    let hash = hs.get_handshake_hash().to_vec();
    let mut noise = hs.into_transport_mode().expect("handshake done");
    let mut buf = vec![0u8; NOISE_MAX];
    let mut write = |noise: &mut snow::TransportState, data: &[u8]| {
        noise
            .write_message(data, &mut buf)
            .map(|n| buf[..n].to_vec())
            .map_err(|e| Error::Protocol(e.to_string()))
    };
    let read = |noise: &mut snow::TransportState, msg: &[u8]| {
        let mut out = vec![0u8; NOISE_MAX];
        let n = noise.read_message(msg, &mut out).map_err(|_| pq_failed())?;
        out.truncate(n);
        Ok::<_, Error>(out)
    };
    if initiator {
        let (seed, public) = crate::pq::generate();
        let msg = write(&mut noise, &public)?;
        send_binary(ws, msg).await?;
        let ct = read(&mut noise, &next_binary(ws).await?)?;
        if ct.len() != crate::pq::CIPHERTEXT {
            return Err(pq_failed());
        }
        let secret = crate::pq::decapsulate(&seed, &ct).ok_or_else(pq_failed)?;
        rekey(&mut noise, &hash, &secret);
        if read(&mut noise, &next_binary(ws).await?)? != PQ_CONFIRM {
            return Err(pq_failed());
        }
    } else {
        let public = read(&mut noise, &next_binary(ws).await?)?;
        if public.len() != crate::pq::PUBLIC {
            return Err(pq_failed());
        }
        let (ct, secret) = crate::pq::encapsulate(&public).ok_or_else(pq_failed)?;
        let msg = write(&mut noise, &ct)?;
        send_binary(ws, msg).await?;
        rekey(&mut noise, &hash, &secret);
        let msg = write(&mut noise, PQ_CONFIRM)?;
        send_binary(ws, msg).await?;
    }
    Ok(noise)
}

/// New keys for both directions, from the handshake hash and the ML-KEM
/// secret.
fn rekey(noise: &mut snow::TransportState, hash: &[u8], secret: &[u8; 32]) {
    let kdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(hash), secret);
    let mut keys = [0u8; 64];
    kdf.expand(b"cloak-send pq rekey", &mut keys)
        .expect("64 bytes is a valid length");
    let (i, r) = keys.split_at(32);
    noise.rekey_manually(
        Some(i.try_into().expect("32 bytes")),
        Some(r.try_into().expect("32 bytes")),
    );
}

fn seal(
    noise: &Mutex<snow::TransportState>,
    buf: &mut [u8],
    kind: Kind,
    data: &[u8],
    extra: usize,
) -> Result<Vec<u8>, Error> {
    assert!(data.len() + extra <= FRAME_MAX);
    // The type, the data, zeros, and how many zeros (2 bytes): frames come
    // in a few sizes (see [`crate::pad`]).
    let pad = extra + crate::pad::frame_padding(1 + data.len() + extra + 2);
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
    peer: u8,
}

impl SessionTx {
    /// The other side's version (see [`Session::peer_version`]).
    pub fn peer_version(&self) -> u8 {
        self.peer
    }

    /// Sends one frame (encrypted and padded).
    pub async fn send(&mut self, kind: Kind, data: &[u8]) -> Result<(), Error> {
        let out = seal(&self.noise, &mut self.buf, kind, data, 0)?;
        self.sink
            .send(Message::binary(out))
            .await
            .map_err(|_| Error::Gone)
    }

    /// Closes the session cleanly.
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
    /// The next frame from the other side ([`Kind::Pad`] frames, cover
    /// traffic, are dropped).
    pub async fn recv(&mut self) -> Result<(Kind, Vec<u8>), Error> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Binary(b))) => match open(&self.noise, &mut self.buf, &b)? {
                    (Kind::Pad, _) => {}
                    got => return Ok(got),
                },
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Err(Error::Gone),
                Some(Ok(_)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::Identity as Me;
    use crate::relay::Role;
    use crate::{RelayUrl, Route};

    /// Two sockets paired on a local relay.
    async fn sockets() -> (Ws, Ws) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::relay::serve(listener));
        let url = RelayUrl::parse(&format!("ws://{addr}")).unwrap();
        let mut a = crate::net::connect(&url, &Route::Direct, 4242, Role::Send)
            .await
            .unwrap();
        let mut b = crate::net::connect(&url, &Route::Direct, 4242, Role::Receive)
            .await
            .unwrap();
        let limit = Duration::from_secs(10);
        let (x, y) = tokio::join!(wait_paired(&mut a, limit), wait_paired(&mut b, limit));
        x.unwrap();
        y.unwrap();
        (a, b)
    }

    #[tokio::test]
    async fn contacts_derive_the_hybrid_key_on_both_sides() {
        let (wa, wb) = sockets().await;
        let (alex, sam) = (Me::generate(), Me::generate());
        let (ka, ks) = (*alex.public(), *sam.public());
        let (a, b) = tokio::join!(
            Session::establish_known(wa, &alex, &ks, true),
            Session::establish_known(wb, &sam, &ka, false),
        );
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        a.send(Kind::Text, b"hello").await.unwrap();
        assert_eq!(b.recv().await.unwrap(), (Kind::Text, b"hello".to_vec()));
        b.send(Kind::Text, b"and back").await.unwrap();
        assert_eq!(a.recv().await.unwrap(), (Kind::Text, b"and back".to_vec()));
    }

    /// A side without the post-quantum step (its first frame comes right
    /// after the handshake) is refused cleanly, whichever role it has.
    #[tokio::test]
    async fn a_peer_without_it_fails_cleanly() {
        for new_side_leads in [true, false] {
            let (mut old_ws, new_ws) = sockets().await;
            let (old, new) = (Me::generate(), Me::generate());
            let (ko, kn) = (*old.public(), *new.public());
            let old_side = async {
                let (hs, _) = handshake_known(&mut old_ws, &old, &kn, !new_side_leads, &[]).await?;
                let noise = Mutex::new(hs.into_transport_mode().expect("done"));
                let mut buf = vec![0u8; NOISE_MAX];
                let frame = seal(&noise, &mut buf, Kind::Text, b"hi", 0)?;
                send_binary(&mut old_ws, frame).await
            };
            let (sent, got) = tokio::join!(
                old_side,
                Session::establish_known(new_ws, &new, &ko, new_side_leads)
            );
            sent.unwrap();
            let err = got.err().expect("an old peer was accepted").to_string();
            assert!(err.contains("post-quantum"), "{err}");
        }
    }

    /// Two contacts' sessions; `old_a`: the first side is from before 0.8
    /// (says nothing in its handshake).
    async fn pair(old_a: bool) -> (Session, Session) {
        let (mut wa, wb) = sockets().await;
        let (alex, sam) = (Me::generate(), Me::generate());
        let (ka, ks) = (*alex.public(), *sam.public());
        let initiator = ka < ks;
        let a = async {
            let caps = if old_a { vec![] } else { caps() };
            let (hs, peer) = handshake_known(&mut wa, &alex, &ks, initiator, &caps).await?;
            let noise = upgrade(&mut wa, hs, initiator).await?;
            Ok::<_, Error>(Session::new(wa, noise, peer))
        };
        let (a, b) = tokio::join!(a, Session::establish_known(wb, &sam, &ka, !initiator));
        (a.unwrap(), b.unwrap())
    }

    fn transport() -> snow::TransportState {
        let b = || snow::Builder::new("Noise_NN_25519_ChaChaPoly_SHA256".parse().unwrap());
        let mut i = b().build_initiator().unwrap();
        let mut r = b().build_responder().unwrap();
        let (mut m, mut p) = ([0u8; 200], [0u8; 200]);
        let n = i.write_message(&[], &mut m).unwrap();
        r.read_message(&m[..n], &mut p).unwrap();
        let n = r.write_message(&[], &mut m).unwrap();
        i.read_message(&m[..n], &mut p).unwrap();
        i.into_transport_mode().unwrap()
    }

    /// Every frame, whatever it carries, is one of the wire sizes; a cover
    /// frame is the same size as a short message.
    #[test]
    fn frames_on_the_wire_are_bucketed() {
        let noise = Mutex::new(transport());
        let mut buf = vec![0u8; NOISE_MAX];
        for len in [0, 1, 100, 237, 238, 1000, 5000, 40_000, FRAME_MAX] {
            let data = vec![7u8; len];
            let out = seal(&noise, &mut buf, Kind::Data, &data, 0).unwrap();
            assert!(
                crate::pad::is_wire_bucket(out.len()),
                "{len}: {}",
                out.len()
            );
        }
        let cover = seal(&noise, &mut buf, Kind::Pad, &[], 0).unwrap();
        let text = seal(&noise, &mut buf, Kind::Text, b"see you at 6?", 0).unwrap();
        assert_eq!(cover.len(), 256);
        assert_eq!(cover.len(), text.len());
        // Extra padding fills a frame up.
        let full = seal(&noise, &mut buf, Kind::Data, &[1; 10], FRAME_MAX - 10).unwrap();
        assert_eq!(full.len(), crate::pad::WIRE_MAX);
    }

    /// Both sides of 0.8 know it of each other; cover frames are dropped on
    /// arrival, so only the real messages come out.
    #[tokio::test]
    async fn cover_frames_are_dropped() {
        let (mut a, mut b) = pair(false).await;
        assert_eq!((a.peer_version(), b.peer_version()), (2, 2));
        a.send(Kind::Pad, &[]).await.unwrap();
        a.send(Kind::Text, b"one").await.unwrap();
        a.send_padded(Kind::Pad, &[], 5000).await.unwrap();
        a.send(Kind::Text, b"two").await.unwrap();
        assert_eq!(b.recv().await.unwrap(), (Kind::Text, b"one".to_vec()));
        assert_eq!(b.recv().await.unwrap(), (Kind::Text, b"two".to_vec()));
        let (tx, _rx) = a.split();
        let (mut pacer, note) = crate::cover::Pacer::new(tx, Some(Duration::from_millis(1)));
        assert!(note.is_none() && pacer.covering());
        pacer.send(Kind::Text, b"queued").await.unwrap();
        pacer.fire().await.unwrap();
        pacer.fire().await.unwrap();
        pacer.fire().await.unwrap();
        assert_eq!(pacer.covers(), 2);
        pacer.send(Kind::Text, b"last").await.unwrap();
        pacer.leave().await;
        assert_eq!(b.recv().await.unwrap(), (Kind::Text, b"queued".to_vec()));
        assert_eq!(b.recv().await.unwrap(), (Kind::Text, b"last".to_vec()));
        assert_eq!(b.recv().await.unwrap().0, Kind::Bye);
    }

    /// With a side from before 0.8: it gets padded frames it reads as
    /// before (the padding was always inside), and never a cover frame.
    #[tokio::test]
    async fn an_older_side_still_talks() {
        let (mut old, mut new) = pair(true).await;
        assert_eq!(new.peer_version(), 1);
        assert_eq!(old.peer_version(), 2);
        new.send(Kind::Text, &[b'x'; 3000]).await.unwrap();
        assert_eq!(old.recv().await.unwrap(), (Kind::Text, vec![b'x'; 3000]));
        old.send(Kind::Text, b"hi").await.unwrap();
        assert_eq!(new.recv().await.unwrap(), (Kind::Text, b"hi".to_vec()));
        new.pad_total(true);
        assert!(!new.pads_total());
        let (tx, _rx) = new.split();
        let (mut pacer, note) = crate::cover::Pacer::new(tx, Some(Duration::from_secs(1)));
        assert_eq!(note, Some(crate::cover::OLD_PEER));
        assert!(!pacer.covering());
        pacer.fire().await.unwrap();
        pacer.send(Kind::Text, b"now").await.unwrap();
        assert_eq!(old.recv().await.unwrap(), (Kind::Text, b"now".to_vec()));
    }
}
