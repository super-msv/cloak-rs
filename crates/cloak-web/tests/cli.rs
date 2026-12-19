//! The `cloak-web` command line against the local test server, connecting
//! directly (as asked) to this machine only.

mod common;

use common::Server;

fn run(args: &[&str]) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_cloak-web"));
    command
        .args(args)
        // Keep the user's own settings out of the tests.
        .env("CLOAK_CONFIG_DIR", "/nonexistent/cloak-test-config")
        .env("CLOAK_KEYCHAIN", "off")
        .env_remove("CLOAK_WEB_DIRECT")
        .env_remove("CLOAK_TOR")
        .env_remove("CLOAK_IMPERSONATE");
    for var in cloak_reqwest::cli::VpnArgs::env_vars() {
        command.env_remove(var);
    }
    command.output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn fetch_prints_markdown() {
    let server = Server::start().await;
    let url = server.url("/article");
    let out =
        tokio::task::spawn_blocking(move || run(&["fetch", "--direct", "--allow-local", &url]))
            .await
            .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("# Test Article\n\n"), "{stdout}");
    assert!(stdout.contains("via direct"), "{stdout}");
    assert!(stdout.contains("The visible story"));
    assert!(!stdout.contains("SECRET"));
}

#[tokio::test]
async fn fetch_json_and_raw() {
    let server = Server::start().await;
    let (a, b) = (server.url("/article"), server.url("/data.json"));
    let out = tokio::task::spawn_blocking(move || {
        run(&["fetch", "--direct", "--allow-local", "--json", &a, &b])
    })
    .await
    .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["title"], "Test Article");
    assert_eq!(v[0]["untrusted"], true);
    assert_eq!(v[0]["exit"], "direct");
    assert_eq!(v[1]["kind"], "json");
    let url = server.url("/article");
    let raw = tokio::task::spawn_blocking(move || {
        run(&["fetch", "--direct", "--allow-local", "--raw", &url])
    })
    .await
    .unwrap();
    assert_eq!(text(&raw.stdout), common::ARTICLE);
}

#[tokio::test]
async fn local_addresses_are_refused_with_the_way_out() {
    let out = tokio::task::spawn_blocking(|| run(&["fetch", "--direct", "http://127.0.0.1:9/"]))
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("--allow-local"), "{stderr}");
}

/// No VPN set up, no Tor in this build, not asked to connect directly: an
/// error that says how to opt in, and nothing sent.
#[cfg(not(feature = "tor"))]
#[test]
fn never_direct_unless_asked() {
    let out = run(&["fetch", "https://example.com/"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("--direct") && stderr.contains("CLOAK_WEB_DIRECT"),
        "{stderr}"
    );
}

#[test]
fn help_lists_options() {
    let out = run(&["fetch", "--help"]);
    let help = text(&out.stdout);
    for option in [
        "--format",
        "--raw",
        "--render",
        "--direct",
        "--allow-local",
        "--json",
    ] {
        assert!(help.contains(option), "{option} missing from\n{help}");
    }
    let out = run(&["search", "--help"]);
    let help = text(&out.stdout);
    for option in ["--engines", "--time", "--site", "--pages", "--json"] {
        assert!(help.contains(option), "{option} missing");
    }
}
