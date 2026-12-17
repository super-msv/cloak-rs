//! Runs the whole of `cloak-vpn` (TUN device, policy routing, nftables,
//! DNS takeover) inside a throwaway user + network + mount namespace, with
//! fake WireGuard servers, so it needs no root and touches nothing real.

#[path = "../../cloak-reqwest/tests/common/fake.rs"]
mod fake;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const INSIDE: &str = "CLOAK_VPN_TEST_INSIDE";

fn has(program: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn whole_system_in_a_namespace() {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    for tool in ["unshare", "ip", "nft", "curl", "getent", "bash", "mount"] {
        if !has(tool) {
            eprintln!("skipping: {tool} not installed");
            return;
        }
    }
    if !Command::new("unshare")
        .args(["-Urnm", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: unprivileged user namespaces unavailable");
        return;
    }
    let out = Command::new("unshare")
        .arg("-Urnm")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "whole_system_in_a_namespace",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "inside the namespace:\n{text}");
    assert!(text.contains("ALL CHECKS PASSED"), "{text}");
}

fn sh(script: &str) -> Output {
    Command::new("sh").args(["-c", script]).output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn curl(url: &str) -> Result<String, String> {
    let o = Command::new("curl")
        .args(["-sS", "--max-time", "10", url])
        .output()
        .unwrap();
    if o.status.success() {
        Ok(out(&o))
    } else {
        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
    }
}

fn resolves(name: &str) -> bool {
    sh(&format!("getent hosts {name}")).status.success()
}

struct Vpn {
    config: PathBuf,
    env_dir: PathBuf,
    log: PathBuf,
}

impl Vpn {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cloak-vpn"));
        c.arg("--config").arg(&self.config).args(args);
        c.env("CLOAK_CONFIG_DIR", &self.env_dir);
        for var in [
            "IVPN_PRIVATE_KEY",
            "IVPN_ADDRESS",
            "PROTON_PRIVATE_KEY",
            "MULLVAD_PRIVATE_KEY",
            "CLOAK_COUNTRY",
            "CLOAK_PROVIDER",
            "CLOAK_BLOCK",
        ] {
            c.env_remove(var);
        }
        c
    }

    fn run(&self, args: &[&str]) -> String {
        let o = self.cmd(args).output().unwrap();
        assert!(
            o.status.success(),
            "cloak-vpn {args:?}: {}{}",
            out(&o),
            String::from_utf8_lossy(&o.stderr)
        );
        out(&o)
    }

    fn start(&self) -> std::process::Child {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        let mut child = self
            .cmd(&["up", "--foreground", "--verbose"])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.cmd(&["status"]).output().unwrap().status.success() {
                return child;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("cloak-vpn didn't start");
    }
}

/// A DNS server for "direct" names: everything is 127.0.0.1.
fn direct_dns() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let q = &buf[..n];
            let mut end = 12;
            while end < n && q[end] != 0 {
                end += q[end] as usize + 1;
            }
            let question = &q[12..end + 5];
            let mut r = vec![q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
            r.extend_from_slice(question);
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
            let _ = socket.send_to(&r, from);
        }
    });
    port
}

/// A plain TCP server for "direct" connections.
fn direct_server() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let mut s = s;
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndirect-ok",
            );
        }
    });
    port
}

fn write_wg_configs(dir: &Path, endpoints: &[cloak_reqwest::Endpoint]) {
    std::fs::create_dir_all(dir).unwrap();
    for e in endpoints {
        let wg = &e.wireguard;
        std::fs::write(
            dir.join(format!("{}.conf", e.name)),
            format!(
                "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}\n",
                wg.private_key.to_base64(),
                wg.addresses[0],
                wg.peer_public_key.to_base64(),
                wg.server,
            ),
        )
        .unwrap();
    }
}

fn inside() {
    assert!(sh("ip link set lo up").status.success());
    let original_resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let alpha = rt.block_on(fake::fake_server("alpha"));

    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cloak-vpn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("env")).unwrap();
    write_wg_configs(&dir.join("wg"), &[alpha]);
    std::fs::write(
        dir.join("blocklist.txt"),
        "# test list\n0.0.0.0 blocked.test\n",
    )
    .unwrap();
    let dns_port = direct_dns();
    let web_port = direct_server();
    let d = dir.display();
    let config = format!(
        r#"
default = "vpn"
udp = "direct"
env_dir = "{d}/env"
[network]
runtime_dir = "{d}/run"
state_dir = "{d}/state"
[block]
lists = ["{d}/blocklist.txt"]
deny = ["denied.test"]
cache_dir = "{d}/cache"
[dns]
mode = "resolv.conf"
direct_servers = ["127.0.0.1:{dns_port}"]
[profiles.vpn]
wg_config = ["{d}/wg"]
[[rule]]
name = "local stuff"
hosts = ["direct.test"]
route = "direct"
[[rule]]
hosts = ["=refused.test"]
route = "block"
[[rule]]
name = "no bash"
programs = ["bash"]
route = "block"
"#
    );
    std::fs::write(dir.join("vpn.toml"), &config).unwrap();
    let vpn = Vpn {
        config: dir.join("vpn.toml"),
        env_dir: dir.join("env"),
        log: dir.join("daemon.log"),
    };
    let log = vpn.log.clone();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        eprintln!(
            "---- daemon log ----\n{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        default_hook(info);
    }));
    println!("{}", vpn.run(&["check"]));

    let mut daemon = vpn.start();
    println!("{}", vpn.run(&["status"]));

    // The system is set up.
    let rules = out(&sh("ip rule list"));
    assert!(
        rules.contains("not from all fwmark 0xc10a lookup 49418"),
        "{rules}"
    );
    assert!(rules.contains("suppress_prefixlength 0"), "{rules}");
    assert!(sh("nft list table inet cloak_vpn").status.success());
    assert!(
        std::fs::read_to_string("/etc/resolv.conf")
            .unwrap()
            .contains("nameserver 10.89.0.1")
    );

    // udp = "direct": UDP goes around the TUN device, by the main table,
    // which has no route out of this namespace.
    let udp = sh("bash -c 'echo x > /dev/udp/203.0.113.9/9' 2>&1");
    assert!(
        !udp.status.success() && out(&udp).contains("unreachable"),
        "{udp:?}"
    );

    // Through the VPN, directly, and blocked.
    assert_eq!(curl("http://anything.test/").unwrap(), "alpha");
    assert_eq!(
        curl(&format!("http://direct.test:{web_port}/")).unwrap(),
        "direct-ok"
    );
    assert_eq!(
        curl(&format!("http://www.direct.test:{web_port}/")).unwrap(),
        "direct-ok",
        "subdomains too"
    );
    assert!(curl("http://refused.test/").is_err());
    assert!(!resolves("blocked.test"));
    assert!(
        !resolves("ads.blocked.test"),
        "subdomains of listed domains"
    );
    assert!(!resolves("denied.test"));
    assert!(resolves("fine.test"));
    // A program rule: bash may not connect anywhere.
    assert!(
        !sh("bash -c 'echo > /dev/tcp/anything.test/80'")
            .status
            .success()
    );
    assert!(
        sh("curl -s --max-time 5 http://anything.test/ >/dev/null")
            .status
            .success()
    );

    assert!(vpn.run(&["explain", "www.direct.test"]).contains("direct"));
    assert!(vpn.run(&["explain", "x.blocked.test"]).contains("blocked"));
    assert!(
        vpn.run(&["explain", "example.org", "--program", "/usr/bin/bash"])
            .contains("no bash")
    );

    // The monitor sees connections and who made them.
    let mut monitor = vpn
        .cmd(&["monitor", "--json", "monitored"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let _ = curl("http://monitored.test/");
    let mut line = String::new();
    BufReader::new(monitor.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let _ = monitor.kill();
    let _ = monitor.wait();
    assert!(line.contains("\"host\":\"monitored.test\""), "{line}");
    assert!(line.contains("\"program\":\"curl\""), "{line}");
    assert!(line.contains("\"via\":\"alpha\""), "{line}");

    // Runtime changes.
    vpn.run(&["set", "--route", "direct"]);
    assert_eq!(
        curl(&format!("http://elsewhere.test:{web_port}/")).unwrap(),
        "direct-ok"
    );
    vpn.run(&["reset"]);
    assert_eq!(curl("http://anything.test/").unwrap(), "alpha");

    vpn.run(&["pause", "vpn", "1m"]);
    assert!(vpn.run(&["status"]).contains("VPN PAUSED"));
    assert_eq!(
        curl(&format!("http://paused.test:{web_port}/")).unwrap(),
        "direct-ok"
    );
    vpn.run(&["resume", "vpn"]);
    assert_eq!(curl("http://anything.test/").unwrap(), "alpha");

    vpn.run(&["pause", "blocking"]);
    assert!(resolves("blocked.test"));
    vpn.run(&["resume"]);
    assert!(!resolves("blocked.test"));

    vpn.run(&["allow", "blocked.test", "--for", "1m"]);
    assert!(resolves("ads.blocked.test"));
    vpn.run(&["resume", "blocking"]);
    vpn.run(&["deny", "fine.test"]);
    assert!(!resolves("fine.test"));
    vpn.run(&["unlist", "fine.test"]);
    assert!(resolves("fine.test"));
    vpn.run(&["block", "off"]);
    assert!(resolves("blocked.test"));
    vpn.run(&["block", "on"]);
    assert!(!resolves("blocked.test"));
    let bad = vpn.cmd(&["set", "--contry", "ch"]).output().unwrap();
    assert!(!bad.status.success() && String::from_utf8_lossy(&bad.stderr).contains("--contry"));

    // `down` puts everything back.
    println!("{}", vpn.run(&["down"]));
    let _ = daemon.wait();
    assert!(!out(&sh("ip rule list")).contains("fwmark"));
    assert!(
        !sh("nft list table inet cloak_vpn 2>/dev/null")
            .status
            .success()
    );
    assert_eq!(
        std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default(),
        original_resolv
    );

    // Changes made with `block` and `set` survive a restart; a crash is
    // cleaned up by `down`, and the kill switch holds in between.
    let mut daemon = vpn.start();
    assert!(!resolves("blocked.test"));
    let _ = daemon.kill();
    let _ = daemon.wait();
    assert!(
        sh("nft list table inet cloak_vpn").status.success(),
        "kill switch stays after a crash"
    );
    println!("{}", vpn.run(&["down"]));
    assert!(!out(&sh("ip rule list")).contains("fwmark"));
    assert!(
        !sh("nft list table inet cloak_vpn 2>/dev/null")
            .status
            .success()
    );
    assert_eq!(
        std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default(),
        original_resolv
    );

    // Passthrough: no VPN at all, only watching and blocking.
    let mut daemon = vpn
        .cmd(&["up", "--foreground", "--default", "direct"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !vpn.cmd(&["status"]).output().unwrap().status.success() {
        assert!(Instant::now() < deadline, "passthrough didn't start");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        curl(&format!("http://anything.test:{web_port}/")).unwrap(),
        "direct-ok"
    );
    assert!(!resolves("blocked.test"));
    vpn.run(&["down"]);
    let _ = daemon.wait();

    let _ = std::fs::remove_dir_all(&dir);
    println!("ALL CHECKS PASSED");
}
