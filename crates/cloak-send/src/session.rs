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
                hs
            } else {
                let mut hs = builder.build_responder().expect("responder");
                let first = next_binary(&mut ws).await?;
                if hs.read_message(&first, &mut buf).is_err() {
                    let _ = ws.close(None).await;
                    return Err(Error::WrongCode);
                }
                let n = hs.write_message(&[], &mut buf).expect("reply");
                send_binary(&mut ws, buf[..n].to_vec()).await?;
                hs
            };
            upgrade(&mut ws, noise, initiator).await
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
            let hs = handshake_known(&mut ws, me, them, initiator).await?;
            upgrade(&mut ws, hs, initiator).await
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

/// The Noise `KK` handshake with a contact, up to (not including) the
/// post-quantum step.
async fn handshake_known(
    ws: &mut Ws,
    me: &crate::contacts::Identity,
    them: &crate::contacts::PublicKey,
    initiator: bool,
) -> Result<snow::HandshakeState, Error> {
    let builder = snow::Builder::new(crate::contacts::KK.parse().expect("valid Noise name"))
        .local_private_key(me.secret())
        .and_then(|b| b.remote_public_key(them))
        .and_then(|b| b.prologue(SPAKE_ID))
        .expect("keys");
    let mut buf = vec![0u8; NOISE_MAX];
    if initiator {
        let mut hs = builder.build_initiator().expect("initiator");
        let n = hs.write_message(&[], &mut buf).expect("first message");
        send_binary(ws, buf[..n].to_vec()).await?;
        let reply = next_binary(ws).await.map_err(|e| match e {
            Error::Gone => Error::Unverified,
            e => e,
        })?;
        hs.read_message(&reply, &mut buf)
            .map_err(|_| Error::Unverified)?;
        Ok(hs)
    } else {
        let mut hs = builder.build_responder().expect("responder");
        let first = next_binary(ws).await?;
        if hs.read_message(&first, &mut buf).is_err() {
            let _ = ws.close(None).await;
            return Err(Error::Unverified);
        }
        let n = hs.write_message(&[], &mut buf).expect("reply");
        send_binary(ws, buf[..n].to_vec()).await?;
        Ok(hs)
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
                let hs = handshake_known(&mut old_ws, &old, &kn, !new_side_leads).await?;
                let noise = Mutex::new(hs.into_transport_mode().expect("done"));
                let mut buf = vec![0u8; NOISE_MAX];
                let frame = seal(&noise, &mut buf, Kind::Text, b"hi")?;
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
}
