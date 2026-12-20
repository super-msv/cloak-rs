//! Fetching from a local test server: content, redirects, limits, refusals.
//! Nothing here leaves this machine (the test network only reaches it).

mod common;

use std::time::Duration;

use cloak_web::{Error, Exit, FetchOptions, Format, Kind, Network, Render, Web};
use common::Server;

fn web(_server: &Server) -> Web {
    Web::builder(Network::LocalOnly)
        .exempt_host("127.0.0.1")
        .max_body(1024 * 1024)
        .build()
}

#[tokio::test]
async fn reads_an_article() {
    let server = Server::start().await;
    let page = web(&server)
        .fetch(
            &server.url("/article?utm_source=x"),
            &FetchOptions {
                include_links: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(page.untrusted);
    assert_eq!(page.kind, Kind::Html);
    assert_eq!(page.status, 200);
    assert_eq!(page.title.as_deref(), Some("Test Article"));
    assert_eq!(page.exit, Exit::Direct);
    assert_eq!(page.sha256.len(), 64);
    assert_eq!(page.final_url, server.url("/article"));
    assert!(
        page.content.contains("The visible story"),
        "{}",
        page.content
    );
    assert!(!page.content.contains("SECRET"), "{}", page.content);
    assert!(page.links.iter().any(|l| l.url == server.url("/next")));
}

#[tokio::test]
async fn raw_is_the_body_as_received() {
    let server = Server::start().await;
    let web = web(&server);
    let raw = web
        .fetch(
            &server.url("/article"),
            &FetchOptions {
                format: Format::Raw,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(raw.content, common::ARTICLE);
    assert!(raw.content.contains("SECRET"));
    assert_eq!(raw.next_start_index, None);
    let both = web
        .fetch(
            &server.url("/article"),
            &FetchOptions {
                include_raw: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(both.raw.as_deref(), Some(common::ARTICLE));
    assert!(!both.content.contains("SECRET"));
    let bytes = web
        .fetch(
            &server.url("/image.png"),
            &FetchOptions {
                format: Format::Raw,
                raw_bytes: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bytes.raw_bytes.as_deref(), Some(common::PNG));
}

#[tokio::test]
async fn redirects_are_followed_and_checked() {
    let server = Server::start().await;
    let web = web(&server);
    let page = web
        .fetch(&server.url("/redirect"), &FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(page.final_url, server.url("/article"));
    assert_eq!(page.redirects, vec![server.url("/redirect")]);

    for (path, kind) in [
        ("/to-private", "local"),
        ("/to-metadata", "local"),
        ("/to-localhost", "local"),
        ("/to-mapped", "local"),
        ("/to-file", "invalid_url"),
    ] {
        let e = web
            .fetch(&server.url(path), &FetchOptions::default())
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{path}: {e}");
    }
    let e = web
        .fetch(&server.url("/loop"), &FetchOptions::default())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("redirects"), "{e}");
}

#[tokio::test]
async fn local_addresses_need_allow_local() {
    // Without the test exemption, this machine is refused, by any name.
    let web = Web::new(Network::Direct);
    for url in [
        "http://127.0.0.1:9/",
        "http://localhost:9/",
        "http://[::1]:9/",
        "http://169.254.169.254/latest/",
    ] {
        let e = web.fetch(url, &FetchOptions::default()).await.unwrap_err();
        assert!(matches!(e, Error::Local(_)), "{url}: {e}");
        assert!(e.to_string().contains("--allow-local"), "{e}");
    }
}

#[tokio::test]
async fn bodies_are_capped() {
    let server = Server::start().await;
    let web = web(&server);
    // 64 MB of zeros, gzipped to a few kilobytes: cut at 1 MB.
    let bomb = web
        .fetch(&server.url("/bomb"), &FetchOptions::default())
        .await
        .unwrap();
    assert!(bomb.body_truncated);
    assert_eq!(bomb.bytes, 1024 * 1024);
    let big = web
        .fetch(&server.url("/huge"), &FetchOptions::default())
        .await
        .unwrap();
    assert!(big.body_truncated);
    assert_eq!(big.bytes, 1024 * 1024);
    assert!(big.notes.iter().any(|n| n.contains("size limit")));
}

#[tokio::test]
async fn charsets_pdfs_json_images() {
    let server = Server::start().await;
    let web = web(&server);
    let latin = web
        .fetch(&server.url("/latin1"), &FetchOptions::default())
        .await
        .unwrap();
    assert!(
        latin.content.contains("Grüße aus Zürich"),
        "{}",
        latin.content
    );
    let pdf = web
        .fetch(&server.url("/doc.pdf"), &FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(pdf.kind, Kind::Pdf);
    assert!(pdf.content.contains("Hello PDF"), "{}", pdf.content);
    assert!(pdf.content.contains("[page 2]"));
    let json = web
        .fetch(
            &server.url("/data.json"),
            &FetchOptions {
                format: Format::Text,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(json.kind, Kind::Json);
    assert!(json.content.contains("\n  \"a\": 1"), "{}", json.content);
    let image = web
        .fetch(&server.url("/image.png"), &FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(image.kind, Kind::Image);
    assert!(image.content.contains("image/png") && image.content.contains("not text"));
}

#[tokio::test]
async fn long_pages_come_in_windows() {
    let server = Server::start().await;
    let web = web(&server);
    let mut options = FetchOptions {
        max_length: Some(500),
        format: Format::Text,
        ..Default::default()
    };
    let first = web.fetch(&server.url("/long"), &options).await.unwrap();
    let next = first.next_start_index.unwrap();
    assert!(first.content.contains("[truncated: "));
    options.start_index = next;
    let second = web.fetch(&server.url("/long"), &options).await.unwrap();
    assert_eq!(second.start_index, next);
    assert!(
        second.content.starts_with("Paragraph"),
        "{}",
        second.content
    );
}

#[tokio::test]
async fn timeouts() {
    let server = Server::start().await;
    let web = web(&server);
    let e = web
        .fetch(
            &server.url("/slow"),
            &FetchOptions {
                timeout_secs: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Timeout(_)), "{e}");
}

/// A body that keeps coming, too slowly, is a timeout too, not a network
/// error. (On a paused clock both deadlines fall together, as they did in
/// the simulation that found it.)
#[tokio::test(start_paused = true)]
async fn slow_bodies_time_out() {
    let server = Server::start().await;
    let web = web(&server);
    let e = web
        .fetch(
            &server.url("/trickle"),
            &FetchOptions {
                timeout_secs: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Timeout(_)), "{e}");
}

#[tokio::test]
async fn javascript_pages_without_a_browser() {
    let server = Server::start().await;
    let web = Web::builder(Network::LocalOnly)
        .exempt_host("127.0.0.1")
        .browser("/nonexistent/firefox")
        .build();
    let page = web
        .fetch(&server.url("/app"), &FetchOptions::default())
        .await
        .unwrap();
    assert!(!page.rendered);
    assert!(
        page.notes
            .iter()
            .any(|n| n.contains("JavaScript") && n.contains("wasn't found")),
        "{:?}",
        page.notes
    );
    let never = web
        .fetch(
            &server.url("/app"),
            &FetchOptions {
                render: Render::Never,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(never.notes.is_empty());
}

#[tokio::test]
async fn cache_and_fresh() {
    let server = Server::start().await;
    let web = Web::builder(Network::LocalOnly)
        .exempt_host("127.0.0.1")
        .cache(Duration::from_secs(60))
        .build();
    let a = web
        .fetch(&server.url("/counter"), &FetchOptions::default())
        .await
        .unwrap();
    let b = web
        .fetch(&server.url("/counter"), &FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(a.content, b.content);
    let c = web
        .fetch(
            &server.url("/counter"),
            &FetchOptions {
                fresh: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(a.content, c.content);
}

/// A hook's headers go to each hop it gives them for, and only there.
#[tokio::test]
async fn request_hooks_are_asked_for_each_hop() {
    let server = Server::start().await;
    let web = Web::builder(Network::LocalOnly)
        .exempt_host("127.0.0.1")
        .exempt_host("localhost")
        .build();
    let asked = std::sync::Mutex::new(Vec::new());
    // Only for 127.0.0.1, only GET.
    let hook = |method: &str, url: &url::Url| {
        asked.lock().unwrap().push(format!("{method} {url}"));
        if method == "GET" && url.host_str() == Some("127.0.0.1") {
            vec![("X-Test-Auth".to_string(), "token-123".to_string())]
        } else {
            Vec::new()
        }
    };
    let text = FetchOptions {
        format: Format::Text,
        ..Default::default()
    };
    let page = web
        .fetch_with(&server.url("/echo-auth"), &text, &hook)
        .await
        .unwrap();
    assert!(page.content.contains("auth=token-123"), "{}", page.content);
    // Same host after a redirect: asked again, given again.
    let page = web
        .fetch_with(&server.url("/to-echo"), &text, &hook)
        .await
        .unwrap();
    assert!(page.content.contains("auth=token-123"), "{}", page.content);
    // Another host after a redirect: not given.
    let page = web
        .fetch_with(&server.url("/to-localhost-echo"), &text, &hook)
        .await
        .unwrap();
    assert!(page.final_url.contains("localhost"), "{}", page.final_url);
    assert!(page.content.contains("auth=none"), "{}", page.content);
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 5, "{asked:?}");
    assert!(asked[4].starts_with("GET http://localhost:"), "{asked:?}");
    // Without a hook, nothing; and the hooked pages weren't cached.
    let page = web.fetch(&server.url("/echo-auth"), &text).await.unwrap();
    assert!(page.content.contains("auth=none"), "{}", page.content);
}
