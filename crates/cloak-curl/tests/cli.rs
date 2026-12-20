//! Runs the `cloak-curl` binary against fake WireGuard servers on localhost.

#[path = "../../cloak-reqwest/tests/common/fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::Output;

use cloak_reqwest::Endpoint;
use fake::{SERVER_IP, fake_server};

/// Writes a wg-quick config for each endpoint into a fresh directory.
fn write_configs(endpoints: &[Endpoint]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-curl-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    for e in endpoints {
        let wg = &e.wireguard;
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}\n",
            wg.private_key.to_base64(),
            wg.addresses[0],
            wg.dns[0],
            wg.peer_public_key.to_base64(),
            wg.server,
        );
        std::fs::write(dir.join(format!("{}.conf", e.name)), conf).unwrap();
    }
    dir
}

fn command(configs: &Path, args: &[&str]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_cloak-curl"));
    command
        .arg("--wg-config")
        .arg(configs)
        .args(args)
        // Keep the developer's own VPN settings out of the tests.
        // Keep the user's own ~/.config/cloak/*.env out of the tests.
        .env("CLOAK_CONFIG_DIR", "/nonexistent/cloak-test-config")
        .env_remove("IVPN_PRIVATE_KEY")
        .env_remove("IVPN_ADDRESS")
        .env_remove("PROTON_CONFIG_DIR")
        .env_remove("PROTON_PRIVATE_KEY")
        .env_remove("CLOAK_IMPERSONATE");
    command
}

async fn cloak_curl(configs: &Path, args: &[&str]) -> Output {
    command(configs, args).output().await.unwrap()
}

fn url(path: &str) -> String {
    format!("http://{SERVER_IP}{path}")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[tokio::test]
async fn a_site_keeps_its_endpoint_unless_sticky_is_off() {
    let dir = write_configs(&[fake_server("alpha").await, fake_server("beta").await]);
    let o = cloak_curl(&dir, &["--no-shuffle", &url("/"), &url("/"), &url("/")]).await;
    assert!(o.status.success(), "{o:?}");
    assert_eq!(stdout(&o), "alphaalphaalpha");

    let o = cloak_curl(
        &dir,
        &[
            "--no-shuffle",
            "--sticky",
            "0",
            &url("/"),
            &url("/"),
            &url("/"),
        ],
    )
    .await;
    assert!(o.status.success(), "{o:?}");
    assert_eq!(stdout(&o), "alphabetaalpha");
}

#[tokio::test]
async fn include_headers_and_verbose_endpoint() {
    let dir = write_configs(&[fake_server("gamma").await]);
    let o = cloak_curl(&dir, &["-i", "-v", &url("/")]).await;
    assert!(o.status.success(), "{o:?}");
    let out = stdout(&o);
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    assert!(out.ends_with("\r\n\r\ngamma"), "{out}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("via gamma (wireguard)"), "{err}");
}

#[tokio::test]
async fn post_data_and_headers() {
    let dir = write_configs(&[fake_server("echo").await]);
    let o = cloak_curl(
        &dir,
        &["-d", "a=1", "-d", "b=2", "-H", "X-Test: yes", &url("/echo")],
    )
    .await;
    assert!(o.status.success(), "{o:?}");
    let echoed = stdout(&o).to_ascii_lowercase();
    assert!(echoed.starts_with("post /echo http/1.1\r\n"), "{echoed}");
    assert!(
        echoed.contains("content-type: application/x-www-form-urlencoded"),
        "{echoed}"
    );
    assert!(echoed.contains("x-test: yes"), "{echoed}");
    assert!(echoed.ends_with("\r\n\r\na=1&b=2"), "{echoed}");
}

#[tokio::test]
async fn fail_flag_exits_22_on_http_error() {
    let dir = write_configs(&[fake_server("f").await]);
    let o = cloak_curl(&dir, &["-f", "-s", &url("/missing")]).await;
    assert_eq!(o.status.code(), Some(22));
    assert_eq!(stdout(&o), "");

    // Without -f the error body is printed and the exit status is 0, as in curl.
    let o = cloak_curl(&dir, &[&url("/missing")]).await;
    assert!(o.status.success());
    assert_eq!(stdout(&o), "nope");
}

#[tokio::test]
async fn writes_output_file() {
    let dir = write_configs(&[fake_server("file").await]);
    let out = dir.join("body.bin");
    let o = cloak_curl(&dir, &["-o", out.to_str().unwrap(), &url("/big")]).await;
    assert!(o.status.success(), "{o:?}");
    assert_eq!(std::fs::read(&out).unwrap().len(), fake::BIG);
}

#[tokio::test]
async fn lists_endpoints() {
    let dir = write_configs(&[fake_server("one").await, fake_server("two").await]);
    let o = cloak_curl(&dir, &["--list-endpoints", "--no-shuffle"]).await;
    assert!(o.status.success(), "{o:?}");
    let names: Vec<_> = stdout(&o)
        .lines()
        .map(|l| l.split('\t').nth(2).unwrap().to_string())
        .collect();
    assert_eq!(names, ["one", "two"]);
}

/// Plain reqwest with `none`; otherwise a browser's headers (and handshake:
/// see cloak-reqwest's impersonate tests).
#[tokio::test]
async fn impersonates_a_browser() {
    let dir = write_configs(&[fake_server("ua").await]);
    let echo = url("/echo");

    let o = cloak_curl(&dir, &["--impersonate", "none", &echo]).await;
    assert!(o.status.success(), "{o:?}");
    // Never the program's own name: a browser's User-Agent.
    assert!(
        stdout(&o).contains("user-agent: Mozilla/5.0 (Windows NT 10.0")
            && !stdout(&o).contains("cloak-curl/"),
        "{}",
        stdout(&o)
    );

    if !cfg!(feature = "impersonate") {
        let o = cloak_curl(&dir, &["--impersonate", "chrome", &echo]).await;
        assert_eq!(o.status.code(), Some(2), "{o:?}");
        return;
    }
    let o = cloak_curl(&dir, &[&echo]).await;
    assert!(o.status.success(), "{o:?}");
    let echoed = stdout(&o).to_ascii_lowercase();
    assert!(echoed.contains("chrome/149."), "{echoed}");
    assert!(
        echoed.contains("sec-ch-ua-platform: \"windows\""),
        "{echoed}"
    );

    let o = command(&dir, &[&echo])
        .env("CLOAK_IMPERSONATE", "firefox")
        .output()
        .await
        .unwrap();
    assert!(stdout(&o).contains("Firefox/161.0"), "{}", stdout(&o));

    let o = cloak_curl(&dir, &["-A", "mine/1", &echo]).await;
    assert!(
        stdout(&o).contains("user-agent: mine/1\r\n"),
        "{}",
        stdout(&o)
    );
}

/// The exit codes that say which side failed, with either client.
#[tokio::test]
async fn failures_name_the_side_that_failed() {
    let dir = write_configs(&[fake_server("fail").await]);
    for browser in ["none", "chrome"] {
        if browser != "none" && !cfg!(feature = "impersonate") {
            continue;
        }
        let o = cloak_curl(&dir, &["--impersonate", browser, "http://nxdomain.test/"]).await;
        assert_eq!(o.status.code(), Some(6), "{browser}: {o:?}");
        let o = cloak_curl(
            &dir,
            &["--impersonate", browser, &format!("http://{SERVER_IP}:81/")],
        )
        .await;
        assert_eq!(o.status.code(), Some(7), "{browser}: {o:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("refused the connection"), "{browser}: {err}");
    }
}

#[tokio::test]
async fn no_vpn_configured_is_an_error() {
    let o = tokio::process::Command::new(env!("CARGO_BIN_EXE_cloak-curl"))
        .arg("http://example.com")
        // Keep the user's own ~/.config/cloak/*.env out of the tests.
        .env("CLOAK_CONFIG_DIR", "/nonexistent/cloak-test-config")
        .env_remove("IVPN_PRIVATE_KEY")
        .env_remove("IVPN_ADDRESS")
        .env_remove("PROTON_CONFIG_DIR")
        .env_remove("PROTON_PRIVATE_KEY")
        .output()
        .await
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no VPN configured"));
}

/// An onion address over the VPN fails before anything connects, with
/// curl's "couldn't resolve" code and how to reach it.
#[tokio::test]
async fn onion_addresses_need_tor() {
    let server = fake_server("onion-curl").await;
    let configs = write_configs(&[server]);
    let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    for url in [
        format!("http://{onion}/"),
        format!("{}.", onion.to_uppercase()),
    ] {
        let o = cloak_curl(&configs, &["-sS", &url]).await;
        assert_eq!(o.status.code(), Some(6), "{o:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("--tor") && err.contains("onion"), "{err}");
    }
}
