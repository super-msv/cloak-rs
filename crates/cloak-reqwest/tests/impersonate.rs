//! The ClientHello a browser client sends, captured by a fake VPN server's
//! destination, against what real browsers send. The reference values were
//! captured from Chrome 158 and Firefox 161 connecting to a local listener.
#![cfg(feature = "impersonate")]

mod common;

use cloak_reqwest::{Client, Connector, Impersonate};
use common::fake::{CLIENT_HELLOS, fake_server};
use sha2::{Digest, Sha256};

/// Chrome's cipher suites, in order (GREASE left out).
const CHROME_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
/// Chrome 158's extensions, sorted (Chrome shuffles them per connection),
/// less trust_anchors (0xca34), which this BoringSSL can't send.
const CHROME_EXTENSIONS: &[u16] = &[
    0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x0023, 0x002b, 0x002d,
    0x0033, 0x44cd, 0xfe0d, 0xff01,
];
/// Chrome 158's signature algorithms, less its GREASE and ML-DSA ones.
const CHROME_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
/// The JA4 of every Chrome from 133 to 149.
const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";

const FIREFOX_CIPHERS: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
/// Firefox's extensions, in its (fixed) order.
const FIREFOX_EXTENSIONS: &[u16] = &[
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b,
    0x000d, 0x002d, 0x001c, 0x001b, 0xfe0d,
];
const FIREFOX_SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
const FIREFOX_JA4: &str = "t13d1517h2_8daaf6152771_3cbfd9057e0d";

/// GREASE values (RFC 8701): 0x0a0a, 0x1a1a, … 0xfafa.
fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// A list of u16s behind a length prefix of `len_bytes` bytes.
fn u16_list(b: &[u8], len_bytes: usize) -> Vec<u16> {
    let len = if len_bytes == 1 {
        b[0] as usize
    } else {
        u16_at(b, 0) as usize
    };
    (0..len / 2).map(|i| u16_at(b, len_bytes + 2 * i)).collect()
}

struct Hello {
    ciphers: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// Parses a TLS record holding a ClientHello.
    fn parse(record: &[u8]) -> Hello {
        assert_eq!(record[0], 0x16, "not a handshake record");
        let h = &record[5..5 + u16_at(record, 3) as usize];
        assert_eq!(h[0], 1, "not a ClientHello");
        let mut p = 4 + 2 + 32;
        p += 1 + h[p] as usize; // session id
        let ciphers = u16_list(&h[p..], 2);
        p += 2 + 2 * ciphers.len();
        p += 1 + h[p] as usize; // compression methods
        let end = p + 2 + u16_at(h, p) as usize;
        p += 2;
        let mut extensions = Vec::new();
        while p < end {
            let len = u16_at(h, p + 2) as usize;
            extensions.push((u16_at(h, p), h[p + 4..p + 4 + len].to_vec()));
            p += 4 + len;
        }
        Hello {
            ciphers,
            extensions,
        }
    }

    fn extension(&self, kind: u16) -> &[u8] {
        let found = self.extensions.iter().find(|(k, _)| *k == kind);
        &found
            .unwrap_or_else(|| panic!("no extension {kind:#06x}"))
            .1
    }

    fn extension_types(&self) -> Vec<u16> {
        self.extensions.iter().map(|(k, _)| *k).collect()
    }

    fn sigalgs(&self) -> Vec<u16> {
        u16_list(self.extension(0x000d), 2)
    }

    fn groups(&self) -> Vec<u16> {
        u16_list(self.extension(0x000a), 2)
    }

    fn key_shares(&self) -> Vec<u16> {
        let b = self.extension(0x0033);
        let mut p = 2;
        let mut groups = Vec::new();
        while p < b.len() {
            groups.push(u16_at(b, p));
            p += 4 + u16_at(b, p + 2) as usize;
        }
        groups
    }

    fn alpn(&self) -> Vec<String> {
        let b = self.extension(0x0010);
        let mut p = 2;
        let mut protocols = Vec::new();
        while p < b.len() {
            let len = b[p] as usize;
            protocols.push(String::from_utf8_lossy(&b[p + 1..p + 1 + len]).into_owned());
            p += 1 + len;
        }
        protocols
    }

    /// The JA4 fingerprint (FoxIO's spec), GREASE ignored throughout.
    fn ja4(&self) -> String {
        let hash = |items: String| {
            let digest = Sha256::digest(items.as_bytes());
            digest
                .iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let hex = |v: &[u16]| v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>();
        let versions = u16_list(self.extension(0x002b), 1);
        let version = match versions.into_iter().filter(|v| !grease(*v)).max() {
            Some(0x0304) => "13",
            Some(0x0303) => "12",
            _ => "00",
        };
        let types: Vec<u16> = non_grease(&self.extension_types());
        let sni = if types.contains(&0) { 'd' } else { 'i' };
        let ciphers = non_grease(&self.ciphers);
        let alpn = self.alpn()[0].clone();
        let alpn = format!(
            "{}{}",
            alpn.chars().next().unwrap(),
            alpn.chars().last().unwrap()
        );
        let mut sorted_ciphers = hex(&ciphers);
        sorted_ciphers.sort();
        let mut sorted_types = hex(&types
            .iter()
            .copied()
            .filter(|t| *t != 0x0000 && *t != 0x0010)
            .collect::<Vec<_>>());
        sorted_types.sort();
        let sigalgs = hex(&non_grease(&self.sigalgs()));
        format!(
            "t{version}{sni}{:02}{:02}{alpn}_{}_{}",
            ciphers.len(),
            types.len(),
            hash(sorted_ciphers.join(",")),
            hash(format!("{}_{}", sorted_types.join(","), sigalgs.join(",")))
        )
    }
}

fn non_grease(v: &[u16]) -> Vec<u16> {
    v.iter().copied().filter(|x| !grease(*x)).collect()
}

async fn connector(name: &'static str) -> Connector {
    Client::builder()
        .provider(vec![fake_server(name).await])
        .build_connector()
        .await
        .unwrap()
}

/// The ClientHello `browser` sends through the VPN, as the destination sees
/// it: the fake server's port 80 keeps the first TLS record and hangs up.
async fn client_hello(browser: Impersonate, name: &'static str) -> Hello {
    let client = connector(name)
        .await
        .browser_client(browser, |b| b)
        .await
        .unwrap();
    let result = client.get("https://example.test:80/").send().await;
    assert!(result.is_err(), "the fake server doesn't speak TLS");
    let hellos = CLIENT_HELLOS.lock().unwrap();
    let (_, record) = hellos
        .iter()
        .find(|(n, _)| *n == name)
        .expect("no ClientHello arrived");
    Hello::parse(record)
}

#[tokio::test]
async fn chrome_client_hello() {
    let hello = client_hello(Impersonate::Chrome, "hello-chrome").await;
    assert!(grease(hello.ciphers[0]), "GREASE cipher first");
    assert_eq!(non_grease(&hello.ciphers), CHROME_CIPHERS);
    let mut types = non_grease(&hello.extension_types());
    types.sort();
    assert_eq!(types, CHROME_EXTENSIONS);
    assert!(grease(hello.extension_types()[0]), "GREASE extension first");
    assert_eq!(hello.sigalgs(), CHROME_SIGALGS);
    let groups = hello.groups();
    assert!(grease(groups[0]));
    assert_eq!(groups[1..], [0x11ec, 0x001d, 0x0017, 0x0018]);
    let shares = hello.key_shares();
    assert!(grease(shares[0]));
    assert_eq!(shares[1..], [0x11ec, 0x001d]);
    assert_eq!(hello.alpn(), ["h2", "http/1.1"]);
    assert_eq!(hello.ja4(), CHROME_JA4);
}

#[tokio::test]
async fn firefox_client_hello() {
    let hello = client_hello(Impersonate::Firefox, "hello-firefox").await;
    assert_eq!(hello.ciphers, FIREFOX_CIPHERS);
    assert_eq!(hello.extension_types(), FIREFOX_EXTENSIONS);
    assert_eq!(hello.sigalgs(), FIREFOX_SIGALGS);
    assert_eq!(hello.groups(), [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]);
    assert_eq!(hello.key_shares(), [0x11ec, 0x001d, 0x0017]);
    assert_eq!(hello.alpn(), ["h2", "http/1.1"]);
    assert_eq!(hello.ja4(), FIREFOX_JA4);
}

/// What the browser clients replace: rustls's ClientHello is no browser's.
#[tokio::test]
async fn rustls_client_hello_is_not_a_browsers() {
    let name = "hello-rustls";
    let client = Client::builder()
        .provider(vec![fake_server(name).await])
        .build()
        .await
        .unwrap();
    assert!(client.get("https://example.test:80/").send().await.is_err());
    let hellos = CLIENT_HELLOS.lock().unwrap();
    let (_, record) = hellos.iter().find(|(n, _)| *n == name).unwrap();
    let ja4 = Hello::parse(record).ja4();
    assert_ne!(ja4, CHROME_JA4);
    assert_ne!(ja4, FIREFOX_JA4);
}

/// Plain HTTP through the tunnel works, with the browser's headers.
#[tokio::test]
async fn sends_the_browsers_headers() {
    let client = connector("headers")
        .await
        .browser_client(Impersonate::Chrome, |b| b)
        .await
        .unwrap();
    let request = client
        .get("http://example.test/echo")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .to_ascii_lowercase();
    assert!(request.starts_with("get /echo http/1.1\r\n"), "{request}");
    assert!(
        request.contains("sec-ch-ua-platform: \"windows\""),
        "{request}"
    );
    assert!(
        request.contains("user-agent: mozilla/5.0 (windows nt 10.0; win64; x64)"),
        "{request}"
    );
    assert!(request.contains("chrome/149."), "{request}");

    let firefox = client
        .connector()
        .browser_client(Impersonate::Firefox, |b| b)
        .await
        .unwrap();
    let request = firefox
        .get("http://example.test/echo")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        request.contains("rv:161.0) Gecko/20100101 Firefox/161.0"),
        "{request}"
    );
    assert!(!request.contains("sec-ch-ua"), "{request}");
}
