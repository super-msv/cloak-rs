//! web_fetch and web_search through the egress policy, against a server
//! on this machine (cloak-web's local-only network: nothing goes out).
#![cfg(feature = "web")]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cloak_agents::Session;
use cloak_agents::audit::{AuditLog, Decision, Filter};
use cloak_agents::egress::{Egress, Profile};
use cloak_agents::secrets::Scrubber;
use cloak_agents::tool::{Context, Registry};
use cloak_agents::web::WebTools;
use cloak_web::agent::Limits;
use cloak_web::{Network, Web};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PAGE: &str = "<!DOCTYPE html><html><head><title>Notes</title></head><body><article><h1>Notes</h1>\
<p>The release steps are squash, tag and push, in that order, every time.</p></article></body></html>";

/// Requests that came addressed to `localhost`.
static TO_LOCALHOST: AtomicUsize = AtomicUsize::new(0);

/// Answers `/page` with PAGE, and `/away` with a redirect to `localhost`.
async fn site() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                if req.to_ascii_lowercase().contains("\r\nhost: localhost") {
                    TO_LOCALHOST.fetch_add(1, Ordering::SeqCst);
                }
                let answer = if req.starts_with("GET /away") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{port}/page\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
                        PAGE.len()
                    )
                };
                let _ = s.write_all(answer.as_bytes()).await;
            });
        }
    });
    port
}

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("cloak-agents-web-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn fetch_and_search_inside_the_policy() {
    // SAFETY: set before anything reads it; this binary has one test.
    unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
    let d = dir();
    let port = site().await;
    let web = Web::builder(Network::LocalOnly).allow_local(true).build();
    let tools = WebTools::new(Arc::new(web), Limits::default());
    let mut registry = Registry::new();
    for t in tools.tools() {
        registry.add(t);
    }
    let profile = Profile {
        private_addresses: true,
        deny: vec!["localhost".into()],
        routes: vec!["vpn".into()],
        ..Profile::default()
    };
    let ctx = Context::new(Egress::with_profile(
        &d,
        Arc::new(Session::new("coder")),
        profile,
        Scrubber::of([("k", "squash, tag and push")]),
    ));

    let url = format!("http://127.0.0.1:{port}/page");
    let (page, text) = registry
        .call_with_text("web_fetch", json!({"url": url}), &ctx)
        .await
        .unwrap();
    assert_eq!(page["final_url"], url);
    assert!(page["untrusted"].as_bool().unwrap());
    let text = text.unwrap();
    assert!(text.contains("release steps"), "{text}");
    // Credential values are scrubbed from what the model reads.
    assert!(
        text.contains("[credential k]") && !text.contains("squash, tag and push"),
        "{text}"
    );
    assert_eq!(ctx.session().tainted().unwrap().source, url);

    // A redirect to a host the profile denies: not returned.
    let e = registry
        .call(
            "web_fetch",
            json!({"url": format!("http://127.0.0.1:{port}/away")}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("redirected to localhost"), "{e}");
    // Refused before the request: the denied host was never sent one.
    assert_eq!(TO_LOCALHOST.load(Ordering::SeqCst), 0);
    // Routes the profile doesn't have.
    let e = registry
        .call("web_fetch", json!({"url": url, "tor": true}), &ctx)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("`tor` isn't allowed"), "{e}");
    // A search query carrying a secret never leaves.
    let e = registry
        .call(
            "web_search",
            json!({"query": "AKIAIOSFODNN7EXAMPLE1234"}),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("secret"), "{e}");
    // Bad arguments: cloak-web's types refuse what they don't know.
    assert!(
        registry
            .call("web_fetch", json!({"url": url, "direct": true}), &ctx)
            .await
            .is_err()
    );

    let log = AuditLog::new(&d).read(&Filter::default()).unwrap();
    let d2: Vec<(Decision, &str)> = log
        .entries
        .iter()
        .map(|e| (e.decision, e.tool.as_str()))
        .collect();
    assert_eq!(
        d2,
        [
            (Decision::Allow, "web_fetch"),
            (Decision::Allow, "web_fetch"),
            (Decision::Deny, "web_search"),
        ]
    );
    assert!(log.entries[0].bytes > 0);
    assert!(
        log.entries[1]
            .reason
            .as_deref()
            .unwrap()
            .contains("redirected")
    );
    let _ = std::fs::remove_dir_all(&d);
}
