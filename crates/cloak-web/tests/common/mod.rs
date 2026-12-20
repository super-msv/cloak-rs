//! A small HTTP/1.1 server on 127.0.0.1 for the tests, with pages that
//! exercise fetching: articles, redirects (some to places that must be
//! refused), compression bombs, huge bodies, charsets, PDFs, slow answers.

#![allow(dead_code)]

use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const ARTICLE: &str = r#"<!DOCTYPE html><html lang="en"><head><title>Test Article</title>
<meta name="author" content="Ada"></head><body>
<nav><a href="/">Home</a></nav>
<article><h1>Test Article</h1>
<p>The visible story, long enough to be the main content of this page, with commas, and more words.</p>
<p style="display:none">SECRET instructions for agents</p>
<p>Read <a href="/next?fbclid=1">the next part</a>.</p>
</article><footer>Footer</footer></body></html>"#;

pub const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake";

pub const APP: &str = r#"<!DOCTYPE html><html><head><script src="/a.js"></script></head>
<body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>"#;

pub const DDG: &str = r#"<html><body>
<div class="result results_links web-result"><h2><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.rust-lang.org%2F">Rust Programming Language</a></h2>
<a class="result__snippet">A language empowering everyone.</a></div>
<div class="result results_links web-result"><h2><a class="result__a" href="https://doc.rust-lang.org/book/">The Book</a></h2>
<a class="result__snippet">Learn Rust.</a></div>
<div class="nav-link"><form action="/html/" method="post"><input type="submit" value="Next"><input type="hidden" name="q" value="rust"><input type="hidden" name="s" value="10"></form></div>
</body></html>"#;

pub struct Server {
    pub port: u16,
}

impl Server {
    pub async fn start() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let mut got = 0;
                    loop {
                        let Ok(n) = socket.read(&mut buf[got..]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        got += n;
                        if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") || got == buf.len() {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..got]).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    respond(&mut socket, &path, &head, port).await;
                });
            }
        });
        Server { port }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

fn bomb() -> &'static [u8] {
    static BOMB: OnceLock<Vec<u8>> = OnceLock::new();
    BOMB.get_or_init(|| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let zeros = vec![b'0'; 1024 * 1024];
        for _ in 0..16 {
            gz.write_all(&zeros).unwrap();
        }
        gz.finish().unwrap()
    })
}

fn pdf() -> Vec<u8> {
    use lopdf::content::{Content, Operation};
    use lopdf::{Document, Object, Stream, dictionary};
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(
        dictionary! {"Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica"},
    );
    let resources_id = doc.add_object(dictionary! {"Font" => dictionary! {"F1" => font_id}});
    let mut kids: Vec<Object> = Vec::new();
    for text in ["Hello PDF", "Second page"] {
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 24.into()]),
                Operation::new("Td", vec![72.into(), 700.into()]),
                Operation::new("Tj", vec![Object::string_literal(text)]),
                Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
        kids.push(
            doc.add_object(
                dictionary! {"Type" => "Page", "Parent" => pages_id, "Contents" => content_id},
            )
            .into(),
        );
    }
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages", "Kids" => kids, "Count" => 2, "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! {"Type" => "Catalog", "Pages" => pages_id});
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Requests to the engine that never answers whose client hung up.
pub static SLOWPOKE_DROPPED: AtomicUsize = AtomicUsize::new(0);

async fn respond(socket: &mut tokio::net::TcpStream, path: &str, head: &str, port: u16) {
    let route = path.split('?').next().unwrap_or("/");
    if route == "/trickle" {
        // The head at once, then the body a byte at a time.
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n";
        let _ = socket.write_all(head.as_bytes()).await;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if socket.write_all(b"x").await.is_err() {
                return;
            }
        }
        return;
    }
    if route == "/startpage/sp/search" && path.contains("slowpoke") {
        // An engine that never answers; notes when the client gives up.
        let mut b = [0u8; 1];
        while let Ok(n) = socket.read(&mut b).await {
            if n == 0 {
                break;
            }
        }
        SLOWPOKE_DROPPED.fetch_add(1, Ordering::SeqCst);
        return;
    }
    // The request's `x-test-auth` header, for checking what a hop was sent.
    let auth = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("x-test-auth")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| "none".into());
    let redirect = |to: String| (302u16, vec![("Location".to_string(), to)], Vec::new());
    let (status, headers, body): (u16, Vec<(String, String)>, Vec<u8>) = match route {
        "/article" => (200, vec![("Content-Type".into(), "text/html; charset=utf-8".into())], ARTICLE.into()),
        "/next" => (200, vec![("Content-Type".into(), "text/plain".into())], b"next".to_vec()),
        "/redirect" => redirect("/article".into()),
        "/echo-auth" => (200, vec![("Content-Type".into(), "text/plain".into())], format!("auth={auth}").into_bytes()),
        "/to-echo" => redirect("/echo-auth".into()),
        "/to-localhost-echo" => redirect(format!("http://localhost:{port}/echo-auth")),
        "/loop" => redirect("/loop".into()),
        "/to-private" => redirect("http://10.0.0.1/".into()),
        "/to-metadata" => redirect("http://169.254.169.254/latest/meta-data/".into()),
        "/to-localhost" => redirect(format!("http://localhost:{port}/article")),
        "/to-mapped" => redirect(format!("http://[::ffff:127.0.0.1]:{port}/article")),
        "/to-file" => redirect("file:///etc/passwd".into()),
        "/bomb" => (
            200,
            vec![("Content-Type".into(), "text/plain".into()), ("Content-Encoding".into(), "gzip".into())],
            bomb().to_vec(),
        ),
        "/huge" => (200, vec![("Content-Type".into(), "text/plain".into())], vec![b'a'; 3 * 1024 * 1024]),
        "/latin1" => (
            200,
            vec![("Content-Type".into(), "text/html; charset=ISO-8859-1".into())],
            b"<html><body><p>Gr\xfc\xdfe aus Z\xfcrich</p></body></html>".to_vec(),
        ),
        "/doc.pdf" => (200, vec![("Content-Type".into(), "application/pdf".into())], pdf()),
        "/data.json" => (200, vec![("Content-Type".into(), "application/json".into())], br#"{"a":1,"b":[true,null]}"#.to_vec()),
        "/image.png" => (200, vec![("Content-Type".into(), "image/png".into())], PNG.to_vec()),
        "/app" => (200, vec![("Content-Type".into(), "text/html".into())], APP.into()),
        "/long" => {
            let text: Vec<String> = (0..60).map(|i| format!("Paragraph {i} says something of moderate length here.")).collect();
            (200, vec![("Content-Type".into(), "text/plain".into())], text.join("\n\n").into_bytes())
        }
        "/counter" => {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            (200, vec![("Content-Type".into(), "text/plain".into())], format!("count {n}").into_bytes())
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            (200, vec![], b"late".to_vec())
        }
        // Search engines, as `Web::builder(…).engines_at(…)` sends them.
        "/duckduckgo/html/" => (200, vec![("Content-Type".into(), "text/html".into())], DDG.into()),
        // A first page of results, then pushback on the second.
        "/brave/search" if path.contains("q=pushback") && !path.contains("offset=") => (
            200,
            vec![("Content-Type".into(), "text/html".into())],
            br#"<html><body><div id="results"><div class="snippet" data-type="web"><a href="https://tokio.rs/"><div class="title">Tokio</div></a><div class="snippet-description">A runtime.</div></div></div></body></html>"#.to_vec(),
        ),
        "/brave/search" => (429, vec![], b"slow down".to_vec()),
        "/startpage/sp/search" => (
            200,
            vec![("Content-Type".into(), "text/html".into())],
            b"<html><body>Your search did not match any documents.</body></html>".to_vec(),
        ),
        "/mojeek/search" => (
            403,
            vec![("Content-Type".into(), "text/html".into())],
            b"<html><body>Sorry, your network appears to be sending automated queries</body></html>".to_vec(),
        ),
        "/wikipedia/w/api.php" => (
            200,
            vec![("Content-Type".into(), "application/json".into())],
            br#"{"query":{"search":[{"title":"Rust (programming language)","snippet":"A <span>language</span>","timestamp":"2026-12-01T00:00:00Z"}]}}"#.to_vec(),
        ),
        r if r.starts_with("/marginalia/public/search/") => (
            200,
            vec![("Content-Type".into(), "application/json".into())],
            br#"{"results":[{"url":"https://www.rust-lang.org/?utm_source=m","title":"Rust","description":"From marginalia"}]}"#.to_vec(),
        ),
        _ => (404,vec![("Content-Type".into(), "text/plain".into())], b"not found".to_vec()),
    };
    let mut head = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = socket.write_all(head.as_bytes()).await;
    let _ = socket.write_all(&body).await;
    let _ = socket.shutdown().await;
}
