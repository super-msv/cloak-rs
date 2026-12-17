//! The unified command reaches each tool, including `run`, which starts
//! itself again inside the namespace.

#[path = "../../cloak-reqwest/tests/common/fake.rs"]
mod fake;

use std::process::Command;

fn cloak() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cloak"));
    c.env("CLOAK_CONFIG_DIR", "/nonexistent/cloak-test-config");
    for v in [
        "IVPN_PRIVATE_KEY",
        "IVPN_ADDRESS",
        "PROTON_PRIVATE_KEY",
        "CLOAK_COUNTRY",
        "CLOAK_PROVIDER",
        "CLOAK_BLOCK",
    ] {
        c.env_remove(v);
    }
    c
}

#[test]
fn help_and_unknown_commands() {
    let o = cloak().arg("--help").output().unwrap();
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("monitor"));
    let o = cloak().arg("frobnicate").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    let o = cloak().args(["blocklists"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("gafam"));
}

#[tokio::test]
async fn run_goes_through_the_vpn() {
    let ok = Command::new("unshare")
        .args(["-Urn", "true"])
        .status()
        .is_ok_and(|s| s.success());
    let curl = Command::new("sh")
        .args(["-c", "command -v curl"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok || !curl {
        eprintln!("skipping: needs user namespaces and curl");
        return;
    }
    let e = fake::fake_server("unified").await;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let wg = &e.wireguard;
    std::fs::write(
        dir.join("u.conf"),
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}\n",
            wg.private_key.to_base64(),
            wg.addresses[0],
            fake::SERVER_IP,
            wg.peer_public_key.to_base64(),
            wg.server
        ),
    )
    .unwrap();
    let mut cmd = cloak();
    cmd.arg("run").arg("--wg-config").arg(&dir).args([
        "--",
        "curl",
        "-s",
        "http://some-host.test/",
    ]);
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    assert_eq!(String::from_utf8_lossy(&o.stdout), "unified");
}
