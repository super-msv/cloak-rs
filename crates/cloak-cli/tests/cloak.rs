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

/// While the kill switch is held and cloak-vpn isn't running, every
/// command says so first, on stderr, with the way out; not otherwise.
#[test]
fn the_kill_switch_notice_comes_first() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-cli-notice-{}", std::process::id()));
    let run = dir.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let config = dir.join("vpn.toml");
    std::fs::write(
        &config,
        format!("[network]\nruntime_dir = {:?}\n", run.display().to_string()),
    )
    .unwrap();
    let state = run.join("state.json");
    let notice = "! The cloak kill switch is on, and the VPN isn't running";
    let cases: [&[&str]; 4] = [&["help"], &["--version"], &["frobnicate"], &["blocklists"]];
    for held in [true, false] {
        if held {
            std::fs::write(&state, "{}").unwrap();
        } else {
            std::fs::remove_file(&state).unwrap();
        }
        for args in cases {
            let o = cloak()
                .args(args)
                .env("CLOAK_VPN_CONFIG", &config)
                .env_remove("NO_COLOR")
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(!out.contains("kill switch is on"), "{args:?}: stdout {out}");
            if held {
                assert!(err.starts_with(notice), "{args:?}: {err}");
                assert!(err.contains("cloak down") && err.contains("goes out directly"));
                assert!(err.contains("cloak help kill-switch"), "{err}");
            } else {
                assert!(!err.contains("! The cloak kill switch"), "{args:?}: {err}");
            }
        }
    }
    // The help that needs no internet.
    for topic in ["kill-switch", "offline"] {
        let o = cloak().args(["help", topic]).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(o.status.success());
        assert!(
            out.contains("LAST RESORT") && out.contains("cloak down"),
            "{out}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The example `cloak config-example` prints passes `cloak check`.
#[test]
fn the_example_config_checks_out() {
    let o = cloak().arg("config-example").output().unwrap();
    assert!(o.status.success());
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-example-{}.toml", std::process::id()));
    std::fs::write(&file, &o.stdout).unwrap();
    let o = cloak()
        .arg("check")
        .arg("--config")
        .arg(&file)
        .env_remove("CLOAK_VPN_CONFIG")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("OK"));
}

/// `cloak doctor --leaks --offline` sends nothing, tests the kill switch
/// in a throwaway namespace with the settings in the config, and fails
/// (exit 1, with the fix) when it would let things out.
#[test]
fn doctor_leaks_tests_the_kill_switch_in_a_namespace() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-cli-leaks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let run = |kill_switch: bool| {
        let config = dir.join(format!("vpn-{kill_switch}.toml"));
        std::fs::write(
            &config,
            format!(
                "kill_switch = {kill_switch}\nblock_ipv6 = {kill_switch}\n[network]\n\
                 runtime_dir = {:?}\nstate_dir = {:?}\n",
                dir.join("run").display().to_string(),
                dir.join("state").display().to_string()
            ),
        )
        .unwrap();
        let o = cloak()
            .args(["doctor", "--leaks", "--offline", "--json"])
            .env("CLOAK_VPN_CONFIG", &config)
            .env("CLOAK_KEYCHAIN", "off")
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stdout)));
        let check = v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == "kill-switch")
            .unwrap()
            .clone();
        assert!(v["recovery"].as_str().unwrap().contains("cloak down"));
        assert!(
            v["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["network"] == false)
        );
        (o.status.code(), check)
    };
    let (code, check) = run(true);
    if check["result"] == "skip" {
        eprintln!("skipping: {}", check["message"]);
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    assert_eq!(check["result"], "pass", "{check}");
    assert_eq!(code, Some(0));
    let (code, check) = run(false);
    assert_eq!(check["result"], "fail", "{check}");
    assert!(
        check["message"]
            .as_str()
            .unwrap()
            .contains("with the tunnel gone"),
        "{check}"
    );
    assert!(
        check["fix"]
            .as_str()
            .unwrap()
            .contains("kill_switch = true")
    );
    assert_eq!(code, Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[path = "../src/commands.rs"]
mod commands;

/// `cloak COMMAND --help` (and `-h`) prints help and does nothing else, for
/// every command: no prompt, no connection, no change.
#[test]
fn every_command_prints_its_help() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-cli-help-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in commands::OWN
        .iter()
        .chain(commands::SEND)
        .chain(commands::VPN)
        .chain(commands::WEB)
    {
        for flag in ["--help", "-h"] {
            let mut c = cloak();
            c.args([name, flag])
                .env("CLOAK_CONFIG_DIR", &dir)
                .env("CLOAK_KEYCHAIN", "off")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = c.spawn().unwrap();
            // Help comes at once; anything else (a prompt, a connection)
            // would take longer. The output is read while it runs, so a
            // long help can't fill the pipe and stall it.
            let read = |mut r: Box<dyn std::io::Read + Send>| {
                std::thread::spawn(move || {
                    let mut v = Vec::new();
                    let _ = r.read_to_end(&mut v);
                    v
                })
            };
            let out = read(Box::new(child.stdout.take().unwrap()));
            let err = read(Box::new(child.stderr.take().unwrap()));
            let started = Instant::now();
            let status = loop {
                if let Some(s) = child.try_wait().unwrap() {
                    break s;
                }
                if started.elapsed() > Duration::from_secs(20) {
                    let _ = child.kill();
                    panic!("`cloak {name} {flag}` didn't just print help");
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            let o = std::process::Output {
                status,
                stdout: out.join().unwrap(),
                stderr: err.join().unwrap(),
            };
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(
                o.status.success(),
                "`cloak {name} {flag}`: {o:?}, {}",
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(
                out.to_lowercase().contains("usage"),
                "`cloak {name} {flag}` printed no usage: {out}"
            );
        }
    }
    // Nothing was written.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let _ = std::fs::remove_dir(&dir);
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

/// `cloak mcp` over its stdin and stdout, and `cloak agent` reading what
/// it left.
#[test]
fn mcp_over_stdio_and_agent_commands() {
    use std::io::{BufRead, BufReader, Write};
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-cli-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let agent = |args: &[&str]| {
        let o = cloak()
            .env("CLOAK_CONFIG_DIR", &dir)
            .env("CLOAK_KEYCHAIN", "off")
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    };
    let shown = agent(&[
        "agent", "profile", "set", "coder", "--allow", "docs.rs", "--route", "tor",
    ]);
    assert!(
        shown.contains("docs.rs") && shown.contains("tor"),
        "{shown}"
    );

    let mut child = cloak()
        .env("CLOAK_CONFIG_DIR", &dir)
        .env("CLOAK_KEYCHAIN", "off")
        .args(["mcp", "--agent", "coder", "--tools", "memory"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut ask = |line: &str| -> serde_json::Value {
        writeln!(stdin, "{line}").unwrap();
        serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap()
    };
    let init = ask(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let list = ask(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"memory_note") && names.contains(&"egress_status"));
    assert!(
        !names.contains(&"send_message"),
        "send is off unless asked for"
    );
    let r = ask(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_put","arguments":{"key":"k","value":"remember me"}}}"#,
    );
    assert_eq!(r["result"]["isError"], false, "{r}");
    let r = ask(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"egress_check","arguments":{"url":"https://example.com/"}}}"#,
    );
    assert_eq!(r["result"]["structuredContent"]["decision"], "deny");
    drop(ask);
    drop(stdin);
    assert!(child.wait().unwrap().success());

    assert!(agent(&["agent", "memory", "--agent", "coder"]).contains("remember me"));
    agent(&["agent", "check", "--agent", "coder", "https://example.com/"]);
    let log = agent(&["agent", "log", "--agent", "coder"]);
    assert!(log.contains("deny") && log.contains("example.com"), "{log}");
    let _ = std::fs::remove_dir_all(&dir);
}
