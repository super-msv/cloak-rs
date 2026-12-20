//! A fake DNS-over-HTTPS resolver on loopback: TLS with a test CA
//! (`doh/ca.pem`, a certificate for `doh.test` and `doh2.test`), HTTP/1.1,
//! RFC 8484 POSTs. It answers names from a table and says every other name
//! doesn't exist, and records what it was asked and the name the client
//! put in the TLS handshake (SNI).
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The test CA, for [`DohResolver::root_certificate`].
pub const CA: &[u8] = include_bytes!("doh/ca.pem");
const CERT: &[u8] = include_bytes!("doh/cert.pem");
const KEY: &[u8] = include_bytes!("doh/key.pem");

/// What a fake resolver saw.
#[derive(Default, Debug)]
pub struct Seen {
    /// `(SNI, name asked, query type)`, in order.
    pub queries: Vec<(String, String, u16)>,
    /// Query lengths (they should all be padded to 128 bytes).
    pub lengths: Vec<usize>,
    /// TLS handshakes that failed or connections that sent no request.
    pub failed: usize,
}

/// A running fake resolver.
pub struct FakeDoh {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Seen>>,
}

impl FakeDoh {
    /// Starts one answering `names` (A or AAAA by the address's family).
    pub async fn start(names: &[(&str, IpAddr)]) -> FakeDoh {
        let certs = rustls_pemfile_certs(CERT);
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(pem_der(KEY).into());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let table: Arc<HashMap<String, IpAddr>> = Arc::new(
            names
                .iter()
                .map(|(n, ip)| (n.to_ascii_lowercase(), *ip))
                .collect(),
        );
        let record = seen.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let record = record.clone();
                let table = table.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        record.lock().unwrap().failed += 1;
                        return;
                    };
                    let sni = tls.get_ref().1.server_name().unwrap_or("").to_string();
                    loop {
                        let Some(query) = read_request(&mut tls).await else {
                            return;
                        };
                        let (name, qtype) = question(&query);
                        {
                            let mut s = record.lock().unwrap();
                            s.queries.push((sni.clone(), name.clone(), qtype));
                            s.lengths.push(query.len());
                        }
                        let answer = answer(&query, &name, qtype, &table);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\n\
                             content-length: {}\r\n\r\n",
                            answer.len()
                        );
                        if tls.write_all(head.as_bytes()).await.is_err()
                            || tls.write_all(&answer).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        FakeDoh { addr, seen }
    }

    /// A resolver for cloak pointing here, as `doh.test`.
    pub fn resolver(&self) -> cloak_reqwest::doh::DohResolver {
        cloak_reqwest::doh::DohResolver::new("fake", "doh.test", [self.addr.ip()])
            .port(self.addr.port())
            .root_certificate(CA)
            .unwrap()
    }
}

fn pem_der(pem: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let text = std::str::from_utf8(pem).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

fn rustls_pemfile_certs(pem: &[u8]) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    vec![rustls::pki_types::CertificateDer::from(pem_der(pem))]
}

/// One HTTP/1.1 request's body, by its content-length.
async fn read_request<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
        if buf.len() > 16 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))?
        .trim()
        .parse()
        .ok()?;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.ok()?;
    Some(body)
}

/// The question's name and type.
fn question(q: &[u8]) -> (String, u16) {
    let mut labels = Vec::new();
    let mut i = 12;
    while i < q.len() && q[i] != 0 {
        let l = q[i] as usize;
        labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).to_string());
        i += 1 + l;
    }
    let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    (labels.join("."), qtype)
}

fn answer(q: &[u8], name: &str, qtype: u16, table: &HashMap<String, IpAddr>) -> Vec<u8> {
    // The header and the question, without the query's OPT record.
    let end = 12 + q[12..].iter().position(|&b| b == 0).unwrap() + 5;
    let mut r = q[..end].to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[10] = 0;
    r[11] = 0;
    match table.get(&name.to_ascii_lowercase()) {
        None => r[3] |= 3, // NXDOMAIN
        Some(IpAddr::V4(ip)) if qtype == 1 => {
            r[7] = 1;
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) if qtype == 28 => {
            r[7] = 1;
            r.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            r.extend_from_slice(&ip.octets());
        }
        Some(_) => {} // NOERROR, no data
    }
    r
}
