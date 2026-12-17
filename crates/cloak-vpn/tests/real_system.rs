//! Runs `cloak-vpn` for real on Windows or macOS: the TUN adapter, routes,
//! DNS and kill switch of the machine itself, with a fake WireGuard server.
//! In stages, from least to most intrusive, each with a watchdog that gives
//! the machine its network back if it hangs.
//!
//! It changes the machine's network while it runs, so it only runs when
//! CLOAK_VPN_REAL_SYSTEM=1 (set in CI, on throwaway runners). Needs
//! Administrator rights on Windows (and wintun.dll next to cloak-vpn.exe),
//! passwordless sudo on macOS.

#![cfg(any(windows, target_os = "macos"))]

#[path = "../../cloak-reqwest/tests/common/fake.rs"]
mod fake;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Where the test is, for the watchdog.
static STEP: Mutex<String> = Mutex::new(String::new());
/// The current stage's daemon log.
static LOG: Mutex<Option<PathBuf>> = Mutex::new(None);
/// When the watchdog fires, and what it cleans up.
static DEADLINE: Mutex<Option<Instant>> = Mutex::new(None);
static DAEMON: Mutex<Option<u32>> = Mutex::new(None);
static START: Mutex<Option<Instant>> = Mutex::new(None);

fn step(name: &str) {
    let t = START
        .lock()
        .unwrap()
        .get_or_insert_with(Instant::now)
        .elapsed();
    let line = format!("[{:>6.1}s] {name}", t.as_secs_f64());
    println!("{line}");
    // Also on disk, in case the output never reaches the CI log.
    let trail = Path::new(env!("CARGO_TARGET_TMPDIR")).join("real-system-steps.txt");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(trail)
    {
        let _ = writeln!(f, "{line}");
    }
    *STEP.lock().unwrap() = name.to_string();
}

fn current_log() -> PathBuf {
    LOG.lock().unwrap().clone().expect("a stage")
}

/// Gives the current stage `limit` to finish.
fn arm(limit: Duration) {
    *DEADLINE.lock().unwrap() = Some(Instant::now() + limit);
}

/// Stops cloak-vpn and its daemon, so the machine has its network back.
fn stop_everything(vpn: &Vpn) {
    let down =
        std::panic::catch_unwind(|| output_within(vpn.cmd(&["down"]), Duration::from_secs(30)));
    eprintln!("cleanup: down: {:?}", down.map(|o| o.status));
    if let Some(pid) = DAEMON.lock().unwrap().take() {
        let pid = pid.to_string();
        let _ = if cfg!(windows) {
            Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid])
                .output()
        } else {
            Command::new("sudo")
                .args(["-n", "kill", "-TERM", &pid])
                .output()
        };
    }
    if cfg!(target_os = "macos") {
        let _ = Command::new("sudo")
            .args(["-n", "rm", "-f", "/etc/resolver/test"])
            .output();
    }
}

/// Fails the test if a stage hangs: first gives the machine its network
/// back, so the report can get out.
fn watchdog(vpn: Vpn) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let due = DEADLINE.lock().unwrap().is_some_and(|d| Instant::now() > d);
            if !due {
                continue;
            }
            eprintln!(
                "WATCHDOG: stuck in step `{}`; stopping cloak-vpn",
                STEP.lock().unwrap()
            );
            stop_everything(&vpn);
            std::thread::sleep(Duration::from_secs(3));
            eprintln!(
                "WATCHDOG: stuck in step `{}`\n---- daemon log ----\n{}",
                STEP.lock().unwrap(),
                std::fs::read_to_string(current_log()).unwrap_or_default()
            );
            std::process::exit(101);
        }
    });
}

/// A command's output, or a panic if it takes longer than `limit`.
fn output_within(mut cmd: Command, limit: Duration) -> std::process::Output {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + limit;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "{cmd:?} took over {}s: {}{}",
                limit.as_secs(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[derive(Clone)]
struct Vpn {
    config: PathBuf,
    env_dir: PathBuf,
    dir: PathBuf,
}

impl Vpn {
    fn cmd(&self, args: &[&str]) -> Command {
        let bin = env!("CARGO_BIN_EXE_cloak-vpn");
        let mut c = if cfg!(target_os = "macos") {
            let mut c = Command::new("sudo");
            c.args(["-n", "env"])
                .arg(format!("CLOAK_CONFIG_DIR={}", self.env_dir.display()))
                .arg(bin);
            c
        } else {
            let mut c = Command::new(bin);
            c.env("CLOAK_CONFIG_DIR", &self.env_dir);
            c
        };
        c.arg("--config").arg(&self.config).args(args);
        c
    }

    fn run(&self, args: &[&str]) -> String {
        let o = output_within(self.cmd(args), Duration::from_secs(90));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(o.status.success(), "cloak-vpn {args:?}: {text}");
        text
    }

    fn up(&self) -> bool {
        output_within(self.cmd(&["status"]), Duration::from_secs(30))
            .status
            .success()
    }

    fn start(&self) -> Child {
        let log = std::fs::File::create(current_log()).unwrap();
        let mut child = self
            .cmd(&["up", "--foreground", "--verbose"])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        *DAEMON.lock().unwrap() = Some(child.id());
        step("daemon spawned; waiting for status");
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("cloak-vpn exited ({status})");
            }
            if self.up() {
                return child;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("cloak-vpn didn't start");
    }
}

/// Seconds until `host` resolves (through cloak), up to `limit`.
fn ready(host: &str, limit: Duration) -> Option<f64> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if resolve(host).is_some() {
            return Some(t.elapsed().as_secs_f64());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

fn resolve(host: &str) -> Option<IpAddr> {
    (host, 80u16)
        .to_socket_addrs()
        .ok()?
        .map(|a| a.ip())
        .find(IpAddr::is_ipv4)
}

/// A plain HTTP GET; the body (and headers) as text.
fn http(host: &str) -> Result<String, String> {
    let addr = (host, 80u16)
        .to_socket_addrs()
        .map_err(|e| format!("{host}: {e}"))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| format!("{host}: no IPv4 address"))?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        .map_err(|e| format!("{host}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut body = String::new();
    s.read_to_string(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

fn write_wg_config(dir: &Path, e: &cloak_reqwest::Endpoint) {
    std::fs::create_dir_all(dir).unwrap();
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

/// One way of running cloak-vpn on this machine.
struct Stage {
    name: &'static str,
    /// network.routes: "all", or "cloak" (only names resolved through it).
    routes: &'static str,
    kill_switch: bool,
    /// dns.mode: "auto" (the system's DNS goes to cloak) or "none".
    dns: &'static str,
}

fn config(d: &str, stage: &Stage) -> String {
    format!(
        r#"
# The runner's own traffic goes out directly; the test hosts through the
# fake VPN.
default = "direct"
kill_switch = {kill}
block_ipv6 = {kill}
env_dir = "{d}/env"
[network]
routes = "{routes}"
runtime_dir = "{d}/run"
state_dir = "{d}/state"
[dns]
mode = "{dns}"
[block]
lists = ["{d}/blocklist.txt"]
deny = ["denied.test"]
cache_dir = "{d}/cache"
[profiles.vpn]
wg_config = ["{d}/wg"]
[[rule]]
hosts = ["anything.test", "monitored.test"]
route = "vpn"
"#,
        kill = stage.kill_switch,
        routes = stage.routes,
        dns = stage.dns,
    )
}

/// The monitor sees a connection, which VPN carried it, and which program
/// made it.
fn check_monitor(vpn: &Vpn) {
    let mut monitor = vpn
        .cmd(&["monitor", "--json", "monitored"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let _ = http("monitored.test");
    let stdout = monitor.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = rx.recv_timeout(Duration::from_secs(30)).unwrap_or_default();
    let _ = monitor.kill();
    let _ = monitor.wait();
    println!("monitor: {line}");
    assert!(line.contains("\"host\":\"monitored.test\""), "{line}");
    assert!(line.contains("\"via\":\"alpha\""), "{line}");
    assert!(line.contains("\"program\":\"real_system"), "{line}");
}

fn run_stage(vpn: &Vpn, d: &str, stage: &Stage, direct_before: bool) {
    let tag = stage.name;
    step(&format!(
        "== stage {tag}: routes {}, kill switch {}, dns {}",
        stage.routes, stage.kill_switch, stage.dns
    ));
    *LOG.lock().unwrap() = Some(vpn.dir.join(format!("daemon-{tag}.log")));
    std::fs::write(&vpn.config, config(d, stage)).unwrap();
    arm(Duration::from_secs(120));
    if stage.dns == "none" && cfg!(target_os = "macos") {
        // Only *.test names to cloak, through macOS's per-domain resolvers.
        step(&format!("{tag}: /etc/resolver/test"));
        let mut tee = Command::new("sudo")
            .args([
                "-n",
                "sh",
                "-c",
                "mkdir -p /etc/resolver && cat > /etc/resolver/test",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        tee.stdin
            .take()
            .unwrap()
            .write_all(b"nameserver 10.89.0.1\n")
            .unwrap();
        assert!(tee.wait().unwrap().success(), "writing /etc/resolver/test");
    }

    step(&format!("{tag}: start"));
    let mut daemon = vpn.start();
    println!("{}", vpn.run(&["status"]));

    step(&format!("{tag}: dns ready"));
    let dns = ready("anything.test", Duration::from_secs(45));
    println!("{tag}: dns through cloak ready after: {dns:?}s");
    assert!(dns.is_some(), "{tag}: names never resolved through cloak");
    let ip = resolve("anything.test").unwrap();
    assert!(
        matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && v4.octets()[1] & 0xfe == 18),
        "{ip}"
    );
    assert!(resolve("blocked.test").is_none(), "blocklist");
    assert!(resolve("sub.blocked.test").is_none(), "subdomains too");
    assert!(resolve("denied.test").is_none(), "deny list");

    step(&format!("{tag}: http through the fake VPN"));
    let body = http("anything.test").unwrap();
    assert!(body.ends_with("alpha"), "{body}");

    step(&format!("{tag}: monitor"));
    check_monitor(vpn);

    step(&format!("{tag}: direct traffic while up"));
    let t = Instant::now();
    let direct = ready("github.com", Duration::from_secs(30)).and_then(|_| {
        let a = ("github.com", 443u16)
            .to_socket_addrs()
            .ok()?
            .find(|a| a.is_ipv4())?;
        Some(TcpStream::connect_timeout(&a, Duration::from_secs(10)).map(|_| ()))
    });
    println!(
        "{tag}: direct to github.com: {direct:?} after {:.1}s",
        t.elapsed().as_secs_f64()
    );
    if direct_before {
        // By address (no lookup by cloak), then by name: which one fails
        // tells cloak's DNS apart from its sockets.
        let by_ip = http("1.1.1.1");
        println!(
            "{tag}: direct by address: {:?}",
            by_ip
                .as_ref()
                .map(|b| b.lines().next().unwrap_or("").to_string())
        );
        let by_name = http("example.com");
        println!(
            "{tag}: direct by name: {:?}",
            by_name.as_ref().map(|b| b.contains("Example Domain"))
        );
        let by_ip = by_ip.unwrap();
        assert!(by_ip.starts_with("HTTP/"), "{by_ip}");
        let body = by_name.unwrap();
        assert!(body.contains("Example Domain"), "{body}");
    }

    step(&format!("{tag}: explain"));
    assert!(vpn.run(&["explain", "anything.test"]).contains("vpn"));
    assert!(vpn.run(&["explain", "x.blocked.test"]).contains("blocked"));

    step(&format!("{tag}: down"));
    println!("{}", vpn.run(&["down"]));
    let status = daemon.wait().unwrap();
    *DAEMON.lock().unwrap() = None;
    assert!(status.success(), "{status}");
    assert!(!vpn.up());
    if stage.dns == "none" && cfg!(target_os = "macos") {
        let _ = Command::new("sudo")
            .args(["-n", "rm", "-f", "/etc/resolver/test"])
            .output();
    }
    step(&format!("{tag}: after down"));
    if direct_before {
        assert!(http("example.com").unwrap().contains("Example Domain"));
    }
    step(&format!("{tag}: passed"));
}

#[test]
fn on_this_machine() {
    step("test started");
    if std::env::var_os("CLOAK_VPN_REAL_SYSTEM").is_none() {
        eprintln!("skipping: set CLOAK_VPN_REAL_SYSTEM=1 to change this machine's network");
        return;
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    step("fake VPN server");
    let alpha = rt.block_on(fake::fake_server("alpha"));

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cloak-vpn-real");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("env")).unwrap();
    write_wg_config(&dir.join("wg"), &alpha);
    std::fs::write(dir.join("blocklist.txt"), "blocked.test\n").unwrap();
    let d = dir.display().to_string().replace('\\', "/");
    let vpn = Vpn {
        config: dir.join("vpn.toml"),
        env_dir: dir.join("env"),
        dir: dir.clone(),
    };
    let default_hook = std::panic::take_hook();
    let cleanup_vpn = vpn.clone();
    std::panic::set_hook(Box::new(move |info| {
        eprintln!(
            "---- daemon log ----\n{}",
            LOG.lock()
                .unwrap()
                .as_ref()
                .and_then(|l| std::fs::read_to_string(l).ok())
                .unwrap_or_default()
        );
        default_hook(info);
        stop_everything(&cleanup_vpn);
    }));
    watchdog(vpn.clone());

    step("direct request before");
    let before = http("example.com").is_ok();
    println!("before: {before}");

    // From least to most intrusive, so whatever breaks this machine's
    // network shows up as the first stage that fails.
    let mut stages = Vec::new();
    if cfg!(target_os = "macos") {
        stages.push(Stage {
            name: "A",
            routes: "cloak",
            kill_switch: false,
            dns: "none",
        });
    }
    stages.push(Stage {
        name: "B",
        routes: "all",
        kill_switch: false,
        dns: "auto",
    });
    stages.push(Stage {
        name: "C",
        routes: "all",
        kill_switch: true,
        dns: "auto",
    });
    for stage in &stages {
        run_stage(&vpn, &d, stage, before);
    }

    // As a service: started by the system, at boot from now on (with the
    // last stage's settings).
    arm(Duration::from_secs(180));
    *LOG.lock().unwrap() = Some(dir.join("daemon-service.log"));
    step("service install");
    println!("{}", vpn.run(&["service", "install"]));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !vpn.up() {
        assert!(Instant::now() < deadline, "the service didn't come up");
        std::thread::sleep(Duration::from_millis(500));
    }
    step("dns ready (service)");
    let dns = ready("anything.test", Duration::from_secs(45));
    println!("dns through the service ready after: {dns:?}s");
    step("http through the service");
    let body = http("anything.test").unwrap();
    assert!(body.ends_with("alpha"), "{body}");
    step("service uninstall");
    println!("{}", vpn.run(&["service", "uninstall"]));
    let deadline = Instant::now() + Duration::from_secs(30);
    while vpn.up() {
        assert!(Instant::now() < deadline, "the service didn't stop");
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(vpn.run(&["service", "status"]).contains("isn't installed"));
    *DEADLINE.lock().unwrap() = None;
    println!("ALL CHECKS PASSED");
}
