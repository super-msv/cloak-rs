//! Post-quantum WireGuard: a preshared key agreed on with ML-KEM, for
//! servers that offer it ([`Quantum`](crate::Quantum)).
//!
//! WireGuard's handshake rests on Curve25519, which a large quantum
//! computer could break, and traffic recorded now could be decrypted then.
//! WireGuard leaves a slot for this: a 32-byte preshared key (PSK) mixed
//! into every handshake. If the PSK is agreed on with a post-quantum KEM,
//! the tunnel stays secret as long as either the KEM or Curve25519 holds.
//!
//! # Mullvad's ephemeral peers
//!
//! As cloak implements it, after Mullvad's own published client
//! (`talpid-tunnel-config-client` in `mullvadvpn-app`, GPL; its protocol,
//! not its code):
//!
//! 1. The tunnel comes up as usual, with your account's WireGuard key (the
//!    "parent" key).
//! 2. Through it, cloak calls the relay's tunnel config service, gRPC over
//!    plain HTTP/2 at `10.64.0.1:1337` (inside the tunnel, so only the
//!    relay sees it): `ephemeralpeer.EphemeralPeer/RegisterPeerV1` with
//!    the parent's public key, a fresh ("ephemeral") WireGuard public key
//!    made for this tunnel only, and an ML-KEM-1024 encapsulation key
//!    (also fresh).
//! 3. The relay registers the ephemeral key as a peer, encapsulates a
//!    secret to the ML-KEM key and answers with the ciphertext.
//! 4. cloak decapsulates it; the PSK is the XOR of the KEMs' 32-byte shared
//!    secrets (with ML-KEM alone, its secret).
//! 5. The tunnel switches to the ephemeral private key and the PSK, and
//!    makes a new handshake. Every later handshake (WireGuard's rekeys
//!    every two minutes) uses them too. The decapsulation key is dropped.
//!
//! A tunnel that is started again (after being idle, or failing) does all
//! of this again, with new keys.
//!
//! The ephemeral peer and the parent peer exclude each other on the relay:
//! a handshake made with the parent key unloads the ephemeral peer. So
//! after step 5 the tunnel holds only the ephemeral key (the session made
//! with the parent key is thrown away, retries included), and never
//! handshakes with the parent key again.
//!
//! Checked against Mullvad's published sources (`ephemeralpeer.proto` and
//! `talpid-tunnel-config-client`) and its live relay list:
//!
//! - the service address: port 1337, and the relay's `ipv4_gateway`, which
//!   is `10.64.0.1` in the live relay list. Mullvad's app takes the address from
//!   the relay list (`api.mullvad.net/app/v1/relays`); the list cloak reads
//!   (`api.mullvad.net/www/relays/wireguard/`) doesn't carry it, so cloak
//!   uses the fixed address, as the configs Mullvad hands out do for DNS;
//! - the gRPC path, the message and field numbers (below) and the KEM's
//!   name (`ML-KEM-1024`);
//! - that a relay accepts ML-KEM-1024 alone: the proto says the four
//!   algorithms it knows (`Classic-McEliece-460896f-round3`, `Kyber1024`,
//!   `ML-KEM-1024`, `HQC-256`) may be sent alone or mixed (only Kyber1024
//!   and ML-KEM-1024 never together). Mullvad's app (since 2025.7) sends
//!   ML-KEM-1024 and HQC-256 together, and combines their secrets as
//!   [`psk_from_secrets`] does (HQC's hashed to 32 bytes with SHA-256
//!   first).
//!
//! What remains is a test against a real relay. Until then it's opt-in
//! ([`ClientBuilder::quantum_resistant`](crate::ClientBuilder::quantum_resistant)),
//! and it becomes the default for Mullvad once it's been seen working with
//! their relays. If a relay refuses, with `--quantum-resistant` that
//! server is treated as down (never used without the PSK).
//!
//! The messages (proto3):
//!
//! ```text
//! message EphemeralPeerRequestV1 {
//!   bytes wg_parent_pubkey = 1;
//!   bytes wg_ephemeral_peer_pubkey = 2;
//!   PostQuantumRequestV1 post_quantum = 3;
//!   DaitaRequestV1 daita = 4;            // not sent
//!   DaitaRequestV2 daita_v2 = 5;         // not sent
//! }
//! message PostQuantumRequestV1 { repeated KemPubkeyV1 kem_pubkeys = 1; }
//! message KemPubkeyV1 { string algorithm_name = 1; bytes key_data = 2; }
//! message EphemeralPeerResponseV1 {
//!   PostQuantumResponseV1 post_quantum = 1;
//!   DaitaResponseV2 daita = 2;           // ignored
//! }
//! message PostQuantumResponseV1 { repeated bytes ciphertexts = 1; }
//! ```
//!
//! (DAITA is Mullvad's traffic-analysis defence; cloak doesn't ask for it.)
//!
//! # Other providers
//!
//! IVPN offers a post-quantum preshared key, set up by hand rather than
//! negotiated in the tunnel: you make Kyber1024 and
//! Classic-McEliece-348864 key pairs, paste the public keys into IVPN's
//! WireGuard config generator, which answers with both ciphertexts, and
//! the PSK is SHA-256 of the two shared secrets joined. cloak doesn't
//! automate that, but its IVPN provider takes a preshared key you supply,
//! so a PSK made this way protects cloak's IVPN tunnels too, as one key
//! per registration rather than a fresh one per tunnel (IVPN's guide:
//! <https://www.ivpn.net/knowledgebase/general/quantum-resistant-wireguard-config/>).
//!
//! Windscribe hands every user a WireGuard preshared key over TLS with a
//! post-quantum key exchange (X25519MLKEM768): the delivery is
//! post-quantum, not an exchange in the tunnel. None of the other
//! providers cloak supports (Proton, NordVPN, PIA, Surfshark, AirVPN, OVPN
//! and AzireVPN) documents a post-quantum exchange a client outside their
//! own app can use; NordVPN and Surfshark ship one inside their apps only.
//! A `--wg-config` file with a `PresharedKey` gets that key's protection,
//! whatever made it.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::Bytes;
use ml_kem::MlKem1024;
use ml_kem::kem::{Decapsulate, FromSeed, KeyExport};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroize;

use crate::Key;

/// Where Mullvad's relays answer the tunnel config service, inside the
/// tunnel: port 1337 at the relay's gateway (`ipv4_gateway` in
/// `api.mullvad.net/app/v1/relays`, `10.64.0.1` there; the list cloak
/// reads doesn't carry it).
pub const MULLVAD_CONFIG_SERVICE: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 64, 0, 1), 1337));

/// The gRPC method that registers an ephemeral peer.
pub const REGISTER_PEER: &str = "/ephemeralpeer.EphemeralPeer/RegisterPeerV1";

/// The KEM cloak offers, by the name the service knows it by.
pub const ML_KEM_1024: &str = "ML-KEM-1024";

/// The largest answer accepted (an ML-KEM-1024 ciphertext is 1568 bytes).
const MAX_RESPONSE: usize = 64 * 1024;

/// The keys a tunnel switches to after the exchange.
pub(crate) struct Negotiated {
    /// The ephemeral WireGuard private key.
    pub private_key: Key,
    /// The preshared key from the KEMs.
    pub psk: Key,
}

/// The preshared key from the KEMs' shared secrets: their XOR, as
/// Mullvad's client combines them (one secret alone is itself). The PSK
/// is as strong as the strongest of them.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::quantum::psk_from_secrets;
///
/// let one = [7u8; 32];
/// assert_eq!(psk_from_secrets(&[one]), one);
/// assert_eq!(psk_from_secrets(&[one, one]), [0u8; 32]);
/// ```
pub fn psk_from_secrets(secrets: &[[u8; 32]]) -> [u8; 32] {
    let mut psk = [0u8; 32];
    for secret in secrets {
        for (p, s) in psk.iter_mut().zip(secret) {
            *p ^= s;
        }
    }
    psk
}

/// Runs the exchange over `io` (a TCP connection to the config service,
/// through the tunnel): `parent` is the tunnel's current private key.
pub(crate) async fn negotiate<IO>(io: IO, parent: &Key) -> Result<Negotiated, String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let parent_public = PublicKey::from(&StaticSecret::from(parent.0));
    let ephemeral = StaticSecret::from(rand::random::<[u8; 32]>());
    let ephemeral_public = PublicKey::from(&ephemeral);

    let mut seed: [u8; 64] = rand::random();
    let (dk, ek) = MlKem1024::from_seed(&seed.into());
    seed.zeroize();
    let request = proto::request(
        parent_public.as_bytes(),
        ephemeral_public.as_bytes(),
        &[(ML_KEM_1024, ek.to_bytes().as_slice())],
    );
    let response = grpc_call(io, REGISTER_PEER, &request).await?;
    let ciphertexts = proto::ciphertexts(&response)
        .ok_or("the service's answer isn't an EphemeralPeerResponseV1")?;
    let [ciphertext] = ciphertexts.as_slice() else {
        return Err(format!(
            "the service sent {} ciphertexts for one KEM",
            ciphertexts.len()
        ));
    };
    let mut secret: [u8; 32] = dk
        .decapsulate_slice(ciphertext)
        .map_err(|_| "the ML-KEM-1024 ciphertext has the wrong length".to_string())?
        .into();
    let psk = psk_from_secrets(&[secret]);
    secret.zeroize();
    Ok(Negotiated {
        private_key: Key(ephemeral.to_bytes()),
        psk: Key(psk),
    })
}

/// One unary gRPC call over HTTP/2 without TLS (the tunnel encrypts it):
/// the answer's message bytes.
async fn grpc_call<IO>(io: IO, path: &str, message: &[u8]) -> Result<Vec<u8>, String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let h2e = |e: h2::Error| e.to_string();
    let (client, connection) = h2::client::handshake(io).await.map_err(h2e)?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _stop = AbortOnDrop(driver);
    let mut client = client.ready().await.map_err(h2e)?;
    let request = http::Request::builder()
        .method("POST")
        .uri(format!(
            "http://{}{path}",
            MULLVAD_CONFIG_SERVICE // the authority only; the stream is already there
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| e.to_string())?;
    let (response, mut body) = client.send_request(request, false).map_err(h2e)?;
    let mut framed = Vec::with_capacity(5 + message.len());
    framed.push(0); // not compressed
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    body.send_data(Bytes::from(framed), true).map_err(h2e)?;

    let response = response.await.map_err(h2e)?;
    if response.status() != http::StatusCode::OK {
        return Err(format!("HTTP {}", response.status()));
    }
    grpc_status(response.headers())?;
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(h2e)?;
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
        if data.len() > MAX_RESPONSE {
            return Err("the answer is too long".into());
        }
    }
    if let Some(trailers) = body.trailers().await.map_err(h2e)? {
        grpc_status(&trailers)?;
    }
    // One length-prefixed message.
    let (head, rest) = data
        .split_at_checked(5)
        .ok_or("the answer has no gRPC message")?;
    if head[0] != 0 {
        return Err("the answer is compressed".into());
    }
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    rest.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "the answer's gRPC message is cut short".into())
}

/// An error unless `grpc-status` is absent (it comes in the trailers) or
/// 0.
fn grpc_status(headers: &http::HeaderMap) -> Result<(), String> {
    let Some(status) = headers.get("grpc-status") else {
        return Ok(());
    };
    if status.as_bytes() == b"0" {
        return Ok(());
    }
    let message = headers
        .get("grpc-message")
        .and_then(|m| m.to_str().ok())
        .unwrap_or("");
    Err(format!(
        "the service refused (gRPC status {}{}{})",
        String::from_utf8_lossy(status.as_bytes()),
        if message.is_empty() { "" } else { ": " },
        crate::safe::line(message)
    ))
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Upgrades a tunnel that just came up with `wg`'s keys: the exchange with
/// the service at `service`, then a new handshake with the ephemeral key
/// and the PSK. Any failure is an error: the tunnel must not be used.
pub(crate) async fn upgrade(
    tunnel: &crate::tunnel::Tunnel,
    wg: &crate::WireGuard,
    service: SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    use crate::tunnel::{ConnectError, Host};
    let exchange = async {
        let stream = match tunnel.connect(Host::Ip(service.ip()), service.port()).await {
            Ok(s) => s,
            Err(ConnectError::Tunnel(e) | ConnectError::Resolver(e)) => return Err(e),
            Err(ConnectError::Target(e)) => {
                return Err(format!("the tunnel config service at {service}: {e}"));
            }
        };
        negotiate(stream.into_io(), &wg.private_key).await
    };
    let keys = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| format!("no answer from the tunnel config service at {service}"))??;
    tunnel.rekey(keys.private_key, keys.psk, timeout).await
}

/// Just enough protobuf for the messages above.
pub(crate) mod proto {
    /// Field `n` as length-delimited (wire type 2).
    fn field(out: &mut Vec<u8>, n: u32, bytes: &[u8]) {
        varint(out, u64::from(n) << 3 | 2);
        varint(out, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }

    fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    /// An `EphemeralPeerRequestV1` with KEM keys `(algorithm, key)`.
    pub fn request(parent: &[u8], ephemeral: &[u8], kems: &[(&str, &[u8])]) -> Vec<u8> {
        let mut pq = Vec::new();
        for (name, key) in kems {
            let mut kem = Vec::new();
            field(&mut kem, 1, name.as_bytes());
            field(&mut kem, 2, key);
            field(&mut pq, 1, &kem);
        }
        let mut out = Vec::new();
        field(&mut out, 1, parent);
        field(&mut out, 2, ephemeral);
        field(&mut out, 3, &pq);
        out
    }

    /// The length-delimited fields of a message, `(number, bytes)`, in
    /// order; other wire types are skipped. `None` if it doesn't parse.
    pub fn fields(mut msg: &[u8]) -> Option<Vec<(u32, &[u8])>> {
        let mut out = Vec::new();
        while !msg.is_empty() {
            let key = read_varint(&mut msg)?;
            let n = u32::try_from(key >> 3).ok()?;
            match key & 7 {
                0 => {
                    read_varint(&mut msg)?;
                }
                1 => msg = msg.get(8..)?,
                2 => {
                    let len = usize::try_from(read_varint(&mut msg)?).ok()?;
                    let (value, rest) = msg.split_at_checked(len)?;
                    out.push((n, value));
                    msg = rest;
                }
                5 => msg = msg.get(4..)?,
                _ => return None,
            }
        }
        Some(out)
    }

    fn read_varint(msg: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let (&b, rest) = msg.split_first()?;
            *msg = rest;
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    /// The ciphertexts of an `EphemeralPeerResponseV1`, in order.
    pub fn ciphertexts(msg: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for (n, pq) in fields(msg)? {
            if n == 1 {
                for (m, ct) in fields(pq)? {
                    if m == 1 {
                        out.push(ct.to_vec());
                    }
                }
            }
        }
        Some(out)
    }

    /// An `EphemeralPeerResponseV1` with these ciphertexts.
    #[cfg(test)]
    pub fn response(ciphertexts: &[&[u8]]) -> Vec<u8> {
        let mut pq = Vec::new();
        for ct in ciphertexts {
            field(&mut pq, 1, ct);
        }
        let mut out = Vec::new();
        field(&mut out, 1, &pq);
        out
    }
}

#[cfg(test)]
#[path = "../tests/common/config_service.rs"]
pub(crate) mod fake_service;

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 203 known answers for ML-KEM-1024 (the C2SP "accumulated"
    /// vectors: 100 key generations, encapsulations and decapsulations,
    /// including of random ciphertexts, from one SHAKE-128 stream, all
    /// hashed), so the KEM the PSK comes from is the standard one.
    #[test]
    #[allow(deprecated)]
    fn ml_kem_1024_known_answers() {
        use ml_kem::ExpandedKeyEncoding;
        use ml_kem::kem::KeyInit;
        use shake::{ExtendableOutput, Shake128, Update, XofReader};
        let mut rng = Shake128::default().finalize_xof();
        let mut acc = Shake128::default();
        for _ in 0..100 {
            let mut seed = ml_kem::Seed::default();
            rng.read(&mut seed);
            let dk = ml_kem::ml_kem_1024::DecapsulationKey::new(&seed);
            let ek = dk.encapsulation_key();
            acc.update(&ek.to_bytes());
            acc.update(&dk.to_expanded_bytes());
            let mut m = ml_kem::B32::default();
            rng.read(&mut m);
            let (ct, k) = ek.encapsulate_deterministic(&m);
            assert_eq!(dk.decapsulate(&ct), k);
            acc.update(&ct);
            acc.update(&k);
            let mut random_ct = ml_kem::ml_kem_1024::Ciphertext::default();
            rng.read(&mut random_ct);
            acc.update(&dk.decapsulate(&random_ct));
        }
        let mut digest = [0u8; 32];
        acc.finalize_xof().read(&mut digest);
        assert_eq!(
            digest,
            hex("c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df")
        );
    }

    fn hex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// The PSK from a fixed key and encapsulation, against an independent
    /// implementation: the key from seed 00 01 .. 3f, encapsulated with
    /// randomness 42 42 .. 42, gives this key, ciphertext and secret in
    /// OpenSSL 4.1 too (`openssl genpkey -algorithm ML-KEM-1024 -pkeyopt
    /// hexseed:...`, `openssl pkeyutl -encap -pkeyopt hexikme:...`). With
    /// one KEM the PSK is that secret.
    #[test]
    fn psk_derivation_vector() {
        use sha2::Digest;
        let sha = |b: &[u8]| -> [u8; 32] { sha2::Sha256::digest(b).into() };
        let seed: [u8; 64] = std::array::from_fn(|i| i as u8);
        let (dk, ek) = MlKem1024::from_seed(&seed.into());
        assert_eq!(
            sha(&ek.to_bytes()),
            hex("c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530")
        );
        let (ct, k) = ek.encapsulate_deterministic(&[0x42; 32].into());
        assert_eq!(
            sha(&ct),
            hex("a92b6445ec6e627beec79dac695e8cc172bdb8560d3508cf31e638456849b449")
        );
        let secret: [u8; 32] = dk.decapsulate(&ct).into();
        assert_eq!(secret, <[u8; 32]>::from(k));
        assert_eq!(
            psk_from_secrets(&[secret]),
            hex("dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279")
        );
        // Two KEMs, as Mullvad's app uses (ML-KEM-1024 and HQC-256): the XOR.
        let other = [0xa5u8; 32];
        let both = psk_from_secrets(&[secret, other]);
        assert!(both.iter().zip(secret).all(|(b, s)| *b == s ^ 0xa5));
        assert_eq!(ct.len(), 1568);
    }

    #[test]
    fn protobuf_round_trips() {
        let req = proto::request(&[1; 32], &[2; 32], &[(ML_KEM_1024, &[3; 1568])]);
        let fields = proto::fields(&req).unwrap();
        assert_eq!(fields[0], (1, &[1u8; 32][..]));
        assert_eq!(fields[1], (2, &[2u8; 32][..]));
        let kems = proto::fields(fields[2].1).unwrap();
        let kem = proto::fields(kems[0].1).unwrap();
        assert_eq!(kem[0], (1, ML_KEM_1024.as_bytes()));
        assert_eq!(kem[1].1.len(), 1568);
        let resp = proto::response(&[&[9; 1568]]);
        assert_eq!(proto::ciphertexts(&resp).unwrap(), vec![vec![9; 1568]]);
        assert!(proto::fields(&[0x0a, 5, 1]).is_none());
        assert!(proto::ciphertexts(&[0xff; 3]).is_none());
    }

    /// Against a fake of the config service: the service and cloak end up
    /// with the same PSK, cloak registers the ephemeral key it then uses,
    /// and names its parent key.
    #[tokio::test]
    async fn exchange_with_a_fake_service() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (registered, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(fake_service::serve(
            theirs,
            fake_service::Behaviour::Normal,
            std::sync::Arc::new(move |r| {
                let _ = registered.send(r);
            }),
        ));
        let parent = Key([7; 32]);
        let keys = negotiate(ours, &parent).await.unwrap();
        let reg = seen.recv().await.unwrap();
        assert_eq!(reg.psk, keys.psk.0);
        assert_eq!(
            reg.parent,
            PublicKey::from(&StaticSecret::from([7; 32])).to_bytes()
        );
        assert_eq!(
            reg.ephemeral,
            PublicKey::from(&StaticSecret::from(keys.private_key.0)).to_bytes()
        );
        assert_ne!(keys.private_key, parent);
    }

    /// A service that refuses, answers garbage or the wrong number of
    /// ciphertexts is an error, never a tunnel without the PSK.
    #[tokio::test]
    async fn bad_services_are_errors() {
        use fake_service::Behaviour;
        for (behaviour, expect) in [
            (Behaviour::Refuse, "gRPC status 7"),
            (Behaviour::Garbage, "isn't an EphemeralPeerResponseV1"),
            (Behaviour::TwoCiphertexts, "2 ciphertexts"),
            (Behaviour::ShortCiphertext, "wrong length"),
            (Behaviour::HangUp, ""),
        ] {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(fake_service::serve(
                theirs,
                behaviour,
                std::sync::Arc::new(|_| {}),
            ));
            let e = match negotiate(ours, &Key([7; 32])).await {
                Ok(_) => panic!("{behaviour:?} gave keys"),
                Err(e) => e,
            };
            assert!(e.contains(expect), "{behaviour:?}: {e}");
        }
    }
}
