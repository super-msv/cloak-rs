//! The MCP server over streamable HTTP: the token, Host and Origin checks,
//! sessions, a tool call.

use std::sync::Arc;

use cloak_agents::Session;
use cloak_agents::egress::Egress;
use cloak_agents::mcp::Server;
use cloak_agents::tool::{Context, Group, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn http(port: u16, request: String) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn streamable_http() {
    // SAFETY: set before anything reads it; this test binary has one test.
    unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
    let d = std::env::temp_dir().join(format!("cloak-agents-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let dd = d.clone();
    let server = Server::new(Registry::with_groups(&[Group::Memory]), move |confirm| {
        let egress = Egress::new(&dd, Arc::new(Session::new("coder")))?;
        Ok(Context::new(egress).with_confirm(confirm))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        server
            .serve_http(listener, "a-long-enough-secret".into())
            .await
    });
    let post = |extra: &str, body: &str| {
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}"#;
    let auth = "Authorization: Bearer a-long-enough-secret\r\n";

    let no_token = http(port, post("", init)).await;
    assert!(no_token.starts_with("HTTP/1.1 401"), "{no_token}");
    let wrong = http(
        port,
        post("Authorization: Bearer a-long-enough-secreT\r\n", init),
    )
    .await;
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
    let evil = http(
        port,
        post(&format!("{auth}Origin: https://evil.example\r\n"), init),
    )
    .await;
    assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");
    let rebound = http(
        port,
        format!("POST /mcp HTTP/1.1\r\nHost: evil.example\r\n{auth}Content-Length: 2\r\n\r\n{{}}"),
    )
    .await;
    assert!(rebound.starts_with("HTTP/1.1 403"), "{rebound}");

    let ok = http(port, post(auth, init)).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.contains("\"protocolVersion\":\"2025-06-18\""), "{ok}");
    let session = ok
        .lines()
        .find_map(|l| l.strip_prefix("Mcp-Session-Id: "))
        .unwrap()
        .trim()
        .to_string();
    let with = format!("{auth}Mcp-Session-Id: {session}\r\n");

    let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let missing = http(port, post(auth, list)).await;
    assert!(missing.starts_with("HTTP/1.1 400"), "{missing}");
    let unknown = http(port, post(&format!("{auth}Mcp-Session-Id: nope\r\n"), list)).await;
    assert!(unknown.starts_with("HTTP/1.1 404"), "{unknown}");
    let listed = http(port, post(&with, list)).await;
    assert!(listed.contains("memory_note"), "{listed}");

    let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_put","arguments":{"key":"k","value":"v"}}}"#;
    let called = http(port, post(&with, call)).await;
    assert!(called.contains("\"isError\":false"), "{called}");
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let accepted = http(port, post(&with, note)).await;
    assert!(accepted.starts_with("HTTP/1.1 202"), "{accepted}");

    let delete = format!("DELETE /mcp HTTP/1.1\r\nHost: localhost:{port}\r\n{with}\r\n");
    assert!(http(port, delete).await.starts_with("HTTP/1.1 200"));
    let gone = http(port, post(&with, list)).await;
    assert!(gone.starts_with("HTTP/1.1 404"), "{gone}");
    let _ = std::fs::remove_dir_all(&d);
}
