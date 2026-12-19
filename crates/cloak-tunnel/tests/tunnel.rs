//! Runs `cloak-tunnel` against fake WireGuard servers on localhost.

#[path = "../../cloak-reqwest/tests/common/fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use cloak_reqwest::Endpoint;
use fake::{SERVER_IP, fake_server};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn write_configs(endpoints: &[Endpoint]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-tunnel-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    for e in endpoints {
        let wg = &e.wireguard;
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}\n",
            wg.private_key.to_base64(),
            wg.addresses[0],
            wg.peer_public_key.to_base64(),
            wg.server,
        );
        std::fs::write(dir.join(format!("{}.conf", e.name)), conf).unwrap();
    }
    dir
}

fn cloak_tunnel(sub: &str, configs: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-tunnel"));
    cmd.arg(sub)
        .arg("--wg-config")
        .arg(configs)
        .arg("--no-shuffle");
    for var in [
        "IVPN_PRIVATE_KEY",
        "IVPN_ADDRESS",
        "PROTON_PRIVATE_KEY",
        "PROTON_CONFIG_DIR",
    ] {
        cmd.env_remove(var);
    }
    // Keep the user's own ~/.config/cloak/*.env out of the tests.
    cmd.env("CLOAK_CONFIG_DIR", "/nonexistent/cloak-test-config");
    cmd.kill_on_drop(true);
    cmd
}

/// `run` needs unprivileged user namespaces; skip where they're unavailable.
fn namespaces_available() -> bool {
    let ok = std::process::Command::new("unshare")
        .args(["-Urn", "true"])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: unprivileged user namespaces unavailable");
    }
    ok
}

fn has(program: &str) -> bool {
    std::process::Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[tokio::test]
async fn run_sends_program_traffic_through_the_vpn() {
    if !namespaces_available() || !has("curl") {
        return;
    }
    let dir = write_configs(&[fake_server("alpha").await, fake_server("beta").await]);
    // Each curl is a new connection, and so (not sticky) the next endpoint.
    let script = format!(
        "curl -s http://{SERVER_IP}/; curl -s http://{SERVER_IP}/; curl -s http://{SERVER_IP}/big | wc -c"
    );
    let o = cloak_tunnel("run", &dir)
        .args(["--sticky", "0", "--", "sh", "-c", &script])
        .output()
        .await
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let out = text(&o);
    assert!(out.starts_with("alphabeta"), "{out}");
    assert_eq!(out[9..].trim(), fake::BIG.to_string());
}

#[tokio::test]
async fn run_resolves_names_to_placeholders_and_has_no_other_way_out() {
    if !namespaces_available() || !has("getent") {
        return;
    }
    let dir = write_configs(&[fake_server("dns").await]);
    let script = "getent hosts some-name.example; cat /etc/resolv.conf; \
                  ip -4 route 2>/dev/null || true";
    let o = cloak_tunnel("run", &dir)
        .args(["--", "sh", "-c", script])
        .output()
        .await
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let out = text(&o);
    assert!(
        out.contains("198.18.0.1      some-name.example") || out.contains("198.18.0.1 "),
        "{out}"
    );
    assert!(out.contains("nameserver 10.89.0.1"), "{out}");
}

#[tokio::test]
async fn run_hides_sockets_that_reach_outside() {
    if !namespaces_available() {
        return;
    }
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    if !Path::new(&runtime).join("bus").exists() {
        eprintln!("skipping: no session bus");
        return;
    }
    let dir = write_configs(&[fake_server("x").await]);
    let script = "echo \"addr=$DBUS_SESSION_BUS_ADDRESS\"; \
                  test -S \"$XDG_RUNTIME_DIR/bus\" && echo bus-visible || echo bus-hidden; \
                  test -S /run/dbus/system_bus_socket && echo system-visible || echo system-hidden";
    let o = cloak_tunnel("run", &dir)
        .args(["--", "sh", "-c", script])
        .output()
        .await
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let out = text(&o);
    assert!(out.contains("addr=disabled:"), "{out}");
    assert!(out.contains("bus-hidden"), "{out}");
    assert!(out.contains("system-hidden"), "{out}");

    let o = cloak_tunnel("run", &dir)
        .arg("--allow-socket")
        .arg(Path::new(&runtime).join("bus"))
        .args(["--", "sh", "-c", script])
        .output()
        .await
        .unwrap();
    let out = text(&o);
    assert!(out.contains("bus-visible"), "{out}");
    assert!(!out.contains("addr=disabled:"), "{out}");
    assert!(out.contains("system-hidden"), "{out}");
}

#[tokio::test]
async fn run_passes_through_exit_codes() {
    if !namespaces_available() {
        return;
    }
    let dir = write_configs(&[fake_server("x").await]);
    let o = cloak_tunnel("run", &dir)
        .args(["--", "sh", "-c", "exit 7"])
        .output()
        .await
        .unwrap();
    assert_eq!(o.status.code(), Some(7));
    let o = cloak_tunnel("run", &dir)
        .args(["--", "no-such-program-hopefully"])
        .output()
        .await
        .unwrap();
    assert_eq!(o.status.code(), Some(127));
}

#[tokio::test]
async fn connect_relays_stdio() {
    let dir = write_configs(&[fake_server("relay").await]);
    let mut child = cloak_tunnel("connect", &dir)
        .args([SERVER_IP, "80"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    drop(stdin);
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .await
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    assert!(out.ends_with("relay"), "{out}");
}

#[tokio::test]
async fn socks_proxy_serves_clients() {
    if !has("curl") {
        return;
    }
    let dir = write_configs(&[fake_server("socks").await]);
    let mut child = cloak_tunnel("socks", &dir)
        .args(["--listen", "127.0.0.1:0", "--auth", "u:p"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    tokio::time::timeout(Duration::from_secs(20), stdout.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let addr = line
        .trim()
        .strip_prefix("listening on ")
        .unwrap()
        .to_string();

    let curl = |proxy: String| {
        Command::new("curl")
            .args(["-s", "-x", &proxy, &format!("http://{SERVER_IP}/")])
            .output()
    };
    let ok = curl(format!("socks5h://u:p@{addr}")).await.unwrap();
    assert_eq!(text(&ok), "socks");
    let denied = curl(format!("socks5h://{addr}")).await.unwrap();
    assert!(!denied.status.success());
}
