//! A fake of Mullvad's tunnel config service (the ephemeral-peer exchange,
//! gRPC over HTTP/2 without TLS), written independently of cloak's client
//! so the two check each other. Used by cloak-reqwest's unit tests, its
//! end-to-end tests (behind the fake WireGuard server) and the simulations.
#![allow(dead_code)]

use bytes::Bytes;
use ml_kem::kem::TryKeyInit;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

/// Called with each peer registered, before the answer goes out.
pub type OnRegister = Arc<dyn Fn(Registration) + Send + Sync>;

/// How the fake answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behaviour {
    /// As the real one should.
    Normal,
    /// gRPC status 7 (permission denied).
    Refuse,
    /// An answer that isn't protobuf.
    Garbage,
    /// Two ciphertexts for the one KEM asked for.
    TwoCiphertexts,
    /// A ciphertext of the wrong length.
    ShortCiphertext,
    /// Closes the connection without answering.
    HangUp,
}

/// A peer the fake registered: the keys it was sent and the PSK it
/// derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub parent: [u8; 32],
    pub ephemeral: [u8; 32],
    pub psk: [u8; 32],
}

/// Serves one HTTP/2 connection on `io`.
pub async fn serve<IO>(io: IO, behaviour: Behaviour, registered: OnRegister)
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(mut conn) = h2::server::handshake(io).await else {
        return;
    };
    // Accepting drives the connection: each request is answered on a task
    // of its own meanwhile.
    while let Some(Ok((request, respond))) = conn.accept().await {
        if behaviour == Behaviour::HangUp {
            return;
        }
        tokio::spawn(handle(request, respond, behaviour, registered.clone()));
    }
}

async fn handle(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    behaviour: Behaviour,
    registered: OnRegister,
) {
    {
        let path = request.uri().path().to_string();
        let mut body = request.into_body();
        let mut data = Vec::new();
        while let Some(Ok(chunk)) = body.data().await {
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        let answer = if path == "/ephemeralpeer.EphemeralPeer/RegisterPeerV1" {
            answer(&data, behaviour, &registered)
        } else {
            Err(12) // unimplemented
        };
        let mut head = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc");
        match answer {
            Ok(message) => {
                let Ok(mut send) = respond.send_response(head.body(()).unwrap(), false) else {
                    return;
                };
                let mut framed = vec![0];
                framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
                framed.extend_from_slice(&message);
                let _ = send.send_data(Bytes::from(framed), false);
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                let _ = send.send_trailers(trailers);
            }
            Err(code) => {
                // Trailers-only.
                head = head
                    .header("grpc-status", code.to_string())
                    .header("grpc-message", "not allowed");
                let _ = respond.send_response(head.body(()).unwrap(), true);
            }
        }
    }
}

/// The answer to a RegisterPeerV1 request, or a gRPC status code.
fn answer(framed: &[u8], behaviour: Behaviour, registered: &OnRegister) -> Result<Vec<u8>, u32> {
    if behaviour == Behaviour::Refuse {
        return Err(7);
    }
    if behaviour == Behaviour::Garbage {
        return Ok(vec![0xff, 0xff, 0xff]);
    }
    let message = framed.get(5..).ok_or(3u32)?;
    let mut parent = None;
    let mut ephemeral = None;
    let mut kems = Vec::new();
    for (n, value) in parse(message).ok_or(3u32)? {
        match n {
            1 => parent = Some(value),
            2 => ephemeral = Some(value),
            3 => {
                for (m, kem) in parse(value).ok_or(3u32)? {
                    if m != 1 {
                        continue;
                    }
                    let mut name = None;
                    let mut key = None;
                    for (k, v) in parse(kem).ok_or(3u32)? {
                        match k {
                            1 => name = Some(v),
                            2 => key = Some(v),
                            _ => {}
                        }
                    }
                    kems.push((name.ok_or(3u32)?, key.ok_or(3u32)?));
                }
            }
            _ => {}
        }
    }
    let parent: [u8; 32] = parent.ok_or(3u32)?.try_into().map_err(|_| 3u32)?;
    let ephemeral: [u8; 32] = ephemeral.ok_or(3u32)?.try_into().map_err(|_| 3u32)?;
    let mut psk = [0u8; 32];
    let mut ciphertexts = Vec::new();
    for (name, key) in kems {
        if name != b"ML-KEM-1024" {
            return Err(3);
        }
        let ek = ml_kem::ml_kem_1024::EncapsulationKey::new_from_slice(key).map_err(|_| 3u32)?;
        let m: [u8; 32] = rand::random();
        let (ct, secret) = ek.encapsulate_deterministic(&m.into());
        for (p, s) in psk.iter_mut().zip(secret.iter()) {
            *p ^= s;
        }
        ciphertexts.push(ct.to_vec());
    }
    if ciphertexts.is_empty() {
        return Err(3);
    }
    match behaviour {
        Behaviour::TwoCiphertexts => ciphertexts.push(ciphertexts[0].clone()),
        Behaviour::ShortCiphertext => ciphertexts[0].truncate(100),
        _ => {}
    }
    registered(Registration {
        parent,
        ephemeral,
        psk,
    });
    let mut pq = Vec::new();
    for ct in &ciphertexts {
        put(&mut pq, 1, ct);
    }
    let mut out = Vec::new();
    put(&mut out, 1, &pq);
    Ok(out)
}

fn put(out: &mut Vec<u8>, n: u8, value: &[u8]) {
    out.push(n << 3 | 2);
    let mut len = value.len();
    while len >= 0x80 {
        out.push(len as u8 | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(value);
}

/// Length-delimited fields `(number, value)`; `None` on anything else.
fn parse(mut msg: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while let Some((&key, rest)) = msg.split_first() {
        if key & 7 != 2 || key & 0x80 != 0 {
            return None;
        }
        msg = rest;
        let mut len = 0usize;
        let mut shift = 0;
        loop {
            let (&b, rest) = msg.split_first()?;
            msg = rest;
            len |= usize::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        let (value, rest) = msg.split_at_checked(len)?;
        out.push((key >> 3, value));
        msg = rest;
    }
    Some(out)
}
