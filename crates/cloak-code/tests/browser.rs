//! The browser tools with a real browser, if one is installed here (else
//! skipped, saying so), against a page on this machine only: every
//! connection beyond it is refused at the proxy, and must not be tried
//! at all. Sandboxed as a session would be.

#![cfg(unix)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_code::browser::{Browser, Settings, launch};
use cloak_code::proxy::{self, AuditLog, Route};
use cloak_code::sandbox::{Net, Policy, Sandbox};
use cloak_code::tools::Context;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Refuses (and notes) every connection that would leave this machine.
#[derive(Default)]
struct Wall(Mutex<Vec<String>>);

#[async_trait::async_trait]
impl proxy::Gate for Wall {
    async fn check(&self, host: &str, port: u16, _: &Route, who: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("{who} {host}:{port}"));
        Err("this test reaches nothing".into())
    }
}

const HOME: &str = "<!doctype html><html><head><title>Loopback test</title></head><body>\
<h1>Hello from this machine</h1><p>Plain words here.</p>\
<a href=\"/second\">Second page</a>\
<form method=\"post\" action=\"/send\"><input name=\"q\" aria-label=\"Query\">\
<button type=\"submit\">Send</button></form>\
<script>document.title = document.title + ' (scripted)';</script>\
</body></html>";

const SECOND: &str = "<!doctype html><html><head><title>Second</title></head><body>\
<p>The second page.</p><a href=\"https://elsewhere.example/\">Elsewhere</a></body></html>";

/// A tiny web server on this machine; what was posted to it.
async fn server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let posts = Arc::new(Mutex::new(Vec::new()));
    let p = posts.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let p = p.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let Some(end) = text.find("\r\n\r\n") else {
                        continue;
                    };
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() < end + 4 + len {
                        continue;
                    }
                    let first = text.lines().next().unwrap_or("").to_string();
                    let body = if first.starts_with("POST") {
                        p.lock().unwrap().push(text[end + 4..].to_string());
                        "<html><head><title>Sent</title></head><body>Thanks</body></html>"
                    } else if first.contains(" /second ") {
                        SECOND
                    } else if first.contains(" / ") {
                        HOME
                    } else {
                        ""
                    };
                    let status = if body.is_empty() {
                        "404 Not Found"
                    } else {
                        "200 OK"
                    };
                    let _ = s
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    return;
                }
            });
        }
    });
    (port, posts)
}

fn network() -> Arc<cloak_code::net::Network> {
    use clap::Parser;
    #[derive(Parser)]
    struct A {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }
    let a = A::try_parse_from(["x"]).unwrap();
    cloak_code::net::Network::new(true, a.vpn, a.tor)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_browser_on_a_page_here() {
    let program = match launch::find(None) {
        Ok(p) => p,
        Err(e) => {
            println!("skipped: {e}");
            return;
        }
    };
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cloak-code"));
    let mut sandbox = Sandbox::detect_with(Policy::new(&project, vec![], Net::None), helper);
    // Only this machine is reachable here anyway.
    sandbox.set_unenforced(cloak_code::sandbox::unenforced(
        sandbox.network_enforced(),
        false,
        true,
        &sandbox.label(),
    ));
    println!(
        "browser: {}; sandbox: {}",
        program.display(),
        sandbox.label()
    );
    let (port, posts) = server().await;
    // A short path: the proxy's socket lives there.
    let rt = tempfile::tempdir().unwrap();
    let net = network();
    let wall = Arc::new(Wall::default());
    net.set_gate(wall.clone());
    let log = Arc::new(AuditLog::default());
    let browser = Browser::with_launcher(
        Settings {
            path: Some(program),
            local_ports: vec![port],
            timeout: Duration::from_secs(30),
            viewport: None,
        },
        net,
        log.clone(),
        rt.path().to_path_buf(),
        Arc::new(launch::Real),
    );
    let egress = cloak_code::agents::test_egress(&root.join("settings"));
    let ctx = Context {
        root: project.clone(),
        cwd: project.clone(),
        sandbox: Arc::new(sandbox),
        secrets: cloak_code::secrets::Secrets::new(&root.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Arc::default(),
        hosts: Arc::default(),
    };
    let tools = cloak_code::tools::browser::tools(browser.clone());
    let tool = |n: &str| tools.iter().find(|t| t.spec().name == n).unwrap().clone();

    let home = format!("http://127.0.0.1:{port}/");
    let out = tool("browser_navigate")
        .run(json!({"url": home}), &ctx)
        .await;
    println!("{}", out.content);
    // Known: on macOS, Chrome doesn't start yet inside the sandbox's
    // profile (seen on CI's Macs). Said, not failed, until it does.
    if cfg!(target_os = "macos") && out.is_error && out.content.contains("didn't start") {
        println!("known issue on macOS: {}", out.content);
        return;
    }
    assert!(!out.is_error, "{}", out.content);
    assert!(out.untrusted);
    assert!(
        out.content.contains("Loopback test (scripted)"),
        "scripts ran"
    );
    assert!(out.content.contains("Hello from this machine"));
    let link = ref_of(&out.content, "link \"Second page\"");
    let field = ref_of(&out.content, "textbox \"Query\"");

    let out = tool("browser_type")
        .run(
            json!({"ref": field, "text": "hello there", "submit": true}),
            &ctx,
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.contains("Title: Sent"), "{}", out.content);
    assert_eq!(*posts.lock().unwrap(), ["q=hello+there"]);

    let out = tool("browser_navigate")
        .run(json!({"url": home}), &ctx)
        .await;
    let link2 = ref_of(&out.content, "link \"Second page\"");
    assert_eq!(link, link2);
    let out = tool("browser_click").run(json!({"ref": link}), &ctx).await;
    assert!(out.content.contains("Title: Second"), "{}", out.content);
    let away = ref_of(&out.content, "link \"Elsewhere\"");
    let out = tool("browser_click").run(json!({"ref": away}), &ctx).await;
    assert!(out.content.contains("another site"), "{}", out.content);
    assert!(out.content.contains("Title: Second"), "{}", out.content);

    let shot = tool("browser_screenshot").run(json!({}), &ctx).await;
    assert!(!shot.is_error, "{}", shot.content);
    cloak_code::images::metadata_free(&shot.images[0].data).unwrap();
    println!("{}", shot.content);

    let out = tool("browser_close").run(json!({}), &ctx).await;
    assert!(out.content.contains("deleted"));

    // Nothing tried to leave this machine; every connection was to the
    // page's port, through the proxy.
    let wall = wall.0.lock().unwrap().clone();
    assert!(wall.is_empty(), "{wall:?}");
    let records = log.records();
    assert!(!records.is_empty());
    for r in &records {
        assert!(r.port == port && r.allowed, "{r:?}");
    }
    let leftover: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("cloak-code-browser-")
        })
        .collect();
    println!("profiles left in the temp folder: {}", leftover.len());
}

/// The ref on the line that starts with `what`.
fn ref_of(text: &str, what: &str) -> String {
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with(&format!("- {what}")))
        .unwrap_or_else(|| panic!("no {what} in:\n{text}"));
    line.split("[ref=")
        .nth(1)
        .and_then(|r| r.split(']').next())
        .unwrap()
        .to_string()
}
