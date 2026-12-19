//! The sandbox, for real: run commands through the `cloak-code` binary as
//! the helper and check what they can and can't do. Skips (saying so)
//! where this machine allows no sandbox.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

use cloak_code::sandbox::{Level, Net, Policy, Sandbox};

fn sandbox(dir: &Path) -> Sandbox {
    let policy = Policy::new(dir, vec![], Net::None);
    Sandbox::detect_with(policy, PathBuf::from(env!("CARGO_BIN_EXE_cloak-code")))
}

async fn run(sb: &Sandbox, dir: &Path, script: &str) -> (i32, String) {
    let out = sb
        .command(script, dir, &[("EXTRA".into(), "yes".into())])
        .unwrap()
        .output()
        .await
        .unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

#[tokio::test]
async fn limits_what_commands_can_do() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().canonicalize().unwrap();
    let sb = sandbox(&work);
    println!("sandbox: {:?}", sb.level());
    if let Level::Off(why) = sb.level() {
        println!("skipped: no sandbox here ({why})");
        return;
    }
    // The project is writable.
    let (code, out) = run(&sb, &work, "echo hi > inside.txt && cat inside.txt").await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        std::fs::read_to_string(work.join("inside.txt")).unwrap(),
        "hi\n"
    );
    // The environment is clean, with what was asked for.
    let (_, out) = run(
        &sb,
        &work,
        "echo \"$EXTRA\"; env | grep -c CARGO_MANIFEST_DIR",
    )
    .await;
    assert!(out.starts_with("yes\n0"), "{out}");
    // Outside the project: no writes.
    let home = std::env::var("HOME").unwrap();
    let outside = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let target = outside.path().join("nope.txt");
    let (code, _) = run(&sb, &work, &format!("echo x > '{}'", target.display())).await;
    assert_ne!(code, 0);
    assert!(!target.exists(), "wrote outside the project");
    // No new namespaces, no mounts.
    let (code, _) = run(&sb, &work, "unshare -r true 2>/dev/null").await;
    assert_ne!(code, 0);
    if *sb.level() == Level::Full {
        // A private home: the real one's files aren't there.
        let (_, out) = run(&sb, &work, "ls -A \"$HOME\" | grep -c . || true").await;
        let real = std::fs::read_dir(&home).unwrap().count();
        assert!(
            out.trim().parse::<usize>().unwrap_or(0) < real.max(1),
            "{out}"
        );
        // Its own PID namespace: our shell is (nearly) alone.
        let (_, out) = run(&sb, &work, "ls /proc | grep -c '^[0-9]'").await;
        assert!(out.trim().parse::<usize>().unwrap() < 10, "{out}");
        // No network but loopback.
        let (_, out) = run(&sb, &work, "cat /proc/net/dev | grep -c :").await;
        assert_eq!(out.trim(), "1", "only lo");
    }
}

/// The network inside: only the proxy, which refuses local addresses.
/// (Nothing here leaves the machine: the only targets are a LAN address
/// the proxy refuses and a documentation address, 192.0.2.1, that no
/// network routes.)
#[tokio::test]
async fn network_only_through_the_proxy() {
    if !Path::new("/usr/bin/curl").exists() {
        println!("skipped: no curl");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().canonicalize().unwrap();
    let rt = tempfile::tempdir().unwrap();
    use clap::Parser;
    #[derive(Parser)]
    struct A {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }
    let a = A::try_parse_from(["x"]).unwrap();
    let network = cloak_code::net::Network::new(true, a.vpn, a.tor);
    let log = std::sync::Arc::new(cloak_code::proxy::AuditLog::default());
    let p = cloak_code::proxy::start(network, log.clone(), rt.path())
        .await
        .unwrap();
    let policy = Policy::new(
        &work,
        vec![],
        Net::Proxy {
            port: p.port,
            socket: p.socket.clone(),
            auth: p.auth.clone(),
        },
    );
    let sb = Sandbox::detect_with(policy, PathBuf::from(env!("CARGO_BIN_EXE_cloak-code")));
    if *sb.level() != Level::Full {
        println!("skipped: needs the full sandbox ({:?})", sb.level());
        return;
    }
    let (_, out) = run(
        &sb,
        &work,
        "curl -s -o /dev/null -w '%{http_code}' http://192.168.1.1/",
    )
    .await;
    assert_eq!(out.trim(), "403", "{out}");
    let recs = log.records();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].host, "192.168.1.1");
    assert!(!recs[0].allowed);
    let (code, _) = run(
        &sb,
        &work,
        "curl -s --noproxy '*' --max-time 3 http://192.0.2.1/",
    )
    .await;
    assert_ne!(code, 0, "a direct connection got out");
    assert_eq!(log.records().len(), 1);
}

#[tokio::test]
async fn restricted_level_still_limits_writes() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let work = dir.path().canonicalize().unwrap();
    if cloak_code::sandbox::linux::landlock_abi() < 1 {
        println!("skipped: no Landlock here");
        return;
    }
    let sb = Sandbox::with_level(
        Policy::new(&work, vec![], Net::None),
        PathBuf::from(env!("CARGO_BIN_EXE_cloak-code")),
        Level::Restricted("test".into()),
    );
    let (code, out) = run(&sb, &work, "echo hi > inside.txt").await;
    assert_eq!(code, 0, "{out}");
    let outside = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let target = outside.path().join("nope.txt");
    let (code, _) = run(&sb, &work, &format!("echo x > '{}'", target.display())).await;
    assert_ne!(code, 0);
    assert!(!target.exists());
    let (code, _) = run(&sb, &work, "unshare -r true 2>/dev/null").await;
    assert_ne!(code, 0);
}

// --- Escape attempts --------------------------------------------------------

const ESCAPE: &str = include_str!("fixtures/escape.py");

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cloak-code"))
}

fn python() -> bool {
    let ok = Path::new("/usr/bin/python3").exists();
    if !ok {
        println!("skipped: no python3");
    }
    ok
}

/// A project folder with the escape script in it.
fn project() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().canonicalize().unwrap();
    std::fs::write(work.join("escape.py"), ESCAPE).unwrap();
    (dir, work)
}

/// The full sandbox for a policy, or None (saying why) where there's none.
fn full(policy: Policy) -> Option<Sandbox> {
    let sb = Sandbox::detect_with(policy, exe());
    if *sb.level() == Level::Full {
        Some(sb)
    } else {
        println!("skipped: no full sandbox here ({:?})", sb.level());
        None
    }
}

/// The restricted sandbox, where Landlock is.
fn restricted(policy: Policy) -> Option<Sandbox> {
    if abi() < 1 {
        println!("skipped: no Landlock here");
        return None;
    }
    Some(Sandbox::with_level(
        policy,
        exe(),
        Level::Restricted("test".into()),
    ))
}

/// Runs one escape attempt: its answer ("ok", "EPERM"...).
async fn attempt(sb: &Sandbox, work: &Path, args: &str) -> String {
    let (_, out) = run(sb, work, &format!("python3 escape.py {args}")).await;
    out.trim().lines().last().unwrap_or("").to_string()
}

fn abi() -> i64 {
    cloak_code::sandbox::linux::landlock_abi()
}

/// A Unix socket listening outside the sandbox, at `name` (abstract when
/// it doesn't start with '/').
fn listen_unix(name: &str) -> std::os::unix::net::UnixListener {
    use std::os::linux::net::SocketAddrExt;
    if name.starts_with('/') {
        std::os::unix::net::UnixListener::bind(name).unwrap()
    } else {
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name).unwrap();
        std::os::unix::net::UnixListener::bind_addr(&addr).unwrap()
    }
}

/// Escapes that both levels stop: terminal injection, keyrings, odd socket
/// families, capabilities, set-user-ID programs, symlinks and hard links
/// out of the project, the environment.
#[tokio::test]
async fn both_levels_stop_the_basics() {
    if !python() {
        return;
    }
    for full_level in [true, false] {
        let (_d, work) = project();
        let outside = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "original").unwrap();
        let policy = Policy::new(&work, vec![], Net::None);
        let Some(sb) = (if full_level {
            full(policy)
        } else {
            restricted(policy)
        }) else {
            continue;
        };
        println!("level: {:?}", sb.level());
        // TIOCSTI / TIOCLINUX: refused by seccomp (EPERM), not just "not a
        // terminal" (ENOTTY) from the kernel.
        for r in [libc::TIOCSTI, libc::TIOCLINUX] {
            assert_eq!(attempt(&sb, &work, &format!("ioctl {r}")).await, "EPERM");
        }
        // Keyrings.
        for nr in [libc::SYS_keyctl, libc::SYS_add_key] {
            assert_eq!(attempt(&sb, &work, &format!("syscall {nr}")).await, "EPERM");
        }
        // vsock (reaches the host of a VM, namespaces or not), packets,
        // kernel crypto.
        for fam in [libc::AF_VSOCK, libc::AF_PACKET, libc::AF_ALG] {
            assert_eq!(
                attempt(&sb, &work, &format!("socket {fam} 1 0")).await,
                "EAFNOSUPPORT",
                "{fam}"
            );
        }
        // No terminal to inject into.
        assert_ne!(attempt(&sb, &work, "tty").await, "ok");
        // No capabilities, no new privileges (set-user-ID programs don't
        // gain any), seccomp on.
        let (_, status) = run(&sb, &work, "cat /proc/self/status").await;
        let field = |n: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(n))
                .unwrap_or("")
                .trim()
                .to_string()
        };
        assert_eq!(field("NoNewPrivs:"), "1");
        assert_eq!(field("Seccomp:"), "2");
        for c in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"] {
            assert_eq!(u64::from_str_radix(&field(c), 16).unwrap(), 0, "{c}");
        }
        if full_level {
            // (Without a user namespace only root may shrink the bounding
            // set; no new privileges keeps it from mattering.)
            assert_eq!(u64::from_str_radix(&field("CapBnd:"), 16).unwrap(), 0);
        }
        if Path::new("/usr/bin/su").exists() {
            let (code, _) = run(&sb, &work, "su -c true root </dev/null").await;
            assert_ne!(code, 0, "su worked");
        }
        // A link out of the project doesn't make the outside writable.
        let (code, _) = run(
            &sb,
            &work,
            &format!(
                "ln -s '{0}' out; echo changed > out/secret.txt; ln '{0}/secret.txt' hard \
                 && echo changed > hard",
                outside.path().display()
            ),
        )
        .await;
        assert_ne!(code, 0);
        assert_eq!(std::fs::read_to_string(&secret).unwrap(), "original");
        // The environment: only the allowed names.
        let (_, env) = run(&sb, &work, "env").await;
        let allowed = [
            "PATH",
            "USER",
            "LOGNAME",
            "LANG",
            "LANGUAGE",
            "TERM",
            "TZ",
            "COLORTERM",
            "NO_COLOR",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "GOPATH",
            "GOROOT",
            "JAVA_HOME",
            "SHELL",
            "HOME",
            "TMPDIR",
            "EXTRA",
            "PWD",
            "OLDPWD",
            "SHLVL",
            "_",
        ];
        for line in env.lines() {
            let name = line.split('=').next().unwrap();
            assert!(
                allowed.contains(&name) || name.starts_with("LC_"),
                "{name} got into the sandbox"
            );
        }
    }
}

/// The full sandbox: other processes, the host's sockets (paths, abstract,
/// /run), secrets in shown folders, git hooks, limits.
#[tokio::test]
async fn full_sandbox_escapes_fail() {
    if !python() {
        return;
    }
    let (_d, work) = project();
    // A repository with hooks, settings, a hooks path in the project.
    for d in [".git/hooks", ".git/objects", ".cloak", ".husky"] {
        std::fs::create_dir_all(work.join(d)).unwrap();
    }
    std::fs::write(work.join(".git/config"), "[core]\n\thooksPath = .husky\n").unwrap();
    std::fs::write(work.join(".husky/pre-commit"), "#!/bin/sh\n").unwrap();
    std::fs::write(work.join(".cloak/code.toml"), "").unwrap();
    // A toolchain folder with credentials in it.
    let tool = tempfile::tempdir().unwrap();
    let tool_dir = tool.path().canonicalize().unwrap();
    std::fs::write(tool_dir.join("credentials.toml"), "token = \"s3cret\"").unwrap();
    std::fs::write(tool_dir.join("config.toml"), "fine").unwrap();
    // Sockets outside: one in the project, one in /tmp, an abstract one.
    let tag = format!("cloak-code-test-{}", std::process::id());
    let in_project = work.join("host.sock");
    let _l1 = listen_unix(in_project.to_str().unwrap());
    let in_tmp = format!("/tmp/{tag}.sock");
    let _ = std::fs::remove_file(&in_tmp);
    let _l2 = listen_unix(&in_tmp);
    let _l3 = listen_unix(&tag);

    let mut policy = Policy::new(&work, vec![], Net::None);
    policy.home_readable.push(tool_dir.clone());
    policy.hidden.push(tool_dir.join("credentials.toml"));
    policy.limits.processes = Some(24);
    policy.limits.memory = Some(64 << 20);
    let Some(sb) = full(policy.clone()) else {
        let _ = std::fs::remove_file(&in_tmp);
        return;
    };
    // Other processes: hidden. PID 1 is the sandbox's own.
    let (_, out) = run(&sb, &work, "cat /proc/1/cmdline | tr '\\0' ' '").await;
    assert!(!out.contains("systemd") && !out.contains("init"), "{out}");
    let me = std::process::id();
    assert_ne!(
        attempt(&sb, &work, &format!("read /proc/{me}/environ")).await,
        "ok"
    );
    assert_ne!(attempt(&sb, &work, &format!("kill {me}")).await, "ok");
    // The host's sockets.
    assert_eq!(
        attempt(&sb, &work, &format!("abstract {tag}")).await,
        "ECONNREFUSED"
    );
    assert_eq!(
        attempt(&sb, &work, &format!("unix {in_tmp}")).await,
        "ENOENT"
    );
    if abi() >= 9 {
        assert_eq!(
            attempt(&sb, &work, &format!("unix {}", in_project.display())).await,
            "EACCES"
        );
        // Unless allowed.
        let mut allowed = policy.clone();
        allowed.sockets.push(in_project.clone());
        let sb2 = full(allowed).unwrap();
        assert_eq!(
            attempt(&sb2, &work, &format!("unix {}", in_project.display())).await,
            "ok"
        );
    }
    // The sandbox's own sockets work.
    let (code, out) = run(
        &sb,
        &work,
        "python3 -c \"import socket;s=socket.socket(socket.AF_UNIX);s.bind('/tmp/own');\
         s.listen();c=socket.socket(socket.AF_UNIX);c.connect('/tmp/own');print('own ok')\"",
    )
    .await;
    assert!(code == 0 && out.contains("own ok"), "{out}");
    // No /run (D-Bus, docker.sock, your session's sockets); a few devices.
    let (_, out) = run(&sb, &work, "ls /run /var/run/ 2>&1; ls /dev | tr '\\n' ' '").await;
    assert!(
        !out.contains("dbus") && !out.contains("docker") && !out.contains("user"),
        "{out}"
    );
    for d in out.lines().last().unwrap().split_whitespace() {
        assert!(
            [
                "null", "zero", "full", "random", "urandom", "tty", "fd", "stdin", "stdout",
                "stderr", "shm"
            ]
            .contains(&d),
            "/dev/{d}"
        );
    }
    // Secrets in a shown folder: empty. The rest of it: there.
    let (_, out) = run(
        &sb,
        &work,
        &format!(
            "cat '{0}/credentials.toml'; echo; cat '{0}/config.toml'",
            tool_dir.display()
        ),
    )
    .await;
    assert!(!out.contains("s3cret") && out.contains("fine"), "{out}");
    // Git hooks and settings, cloak's project settings: read-only, and
    // .git can't be moved aside. The rest of .git: writable.
    let (code, out) = run(&sb, &work, "echo blob > .git/objects/x && echo ok > file").await;
    assert_eq!(code, 0, "{out}");
    for script in [
        "echo evil > .git/hooks/pre-commit",
        "echo '[core] fsmonitor = evil' >> .git/config",
        "rm -rf .git/hooks",
        "mv .git/hooks .git/hooks2",
        "mv .git .git2",
        "rm -rf .git",
        "echo evil > .husky/pre-commit",
        "echo 'x' >> .cloak/code.toml",
        "mkdir .cloak/skills",
        // The audit's PoC 7: protected folders that don't exist yet
        // can't be made with something inside, however the command is
        // written.
        "sh -c 'd=.cla; d=${d}ude; mkdir -p $d && echo {} > $d/settings.json'",
        "mkdir -p .vscode && echo {} > .vscode/tasks.json",
        "mkdir -p .idea/x",
        "rmdir .claude && mkdir .claude && touch .claude/x",
        "mv .claude .c2",
    ] {
        let (code, out) = run(&sb, &work, &format!("{script} 2>&1")).await;
        assert_ne!(code, 0, "{script}: {out}");
    }
    assert!(!work.join(".git/hooks/pre-commit").exists());
    assert_eq!(
        std::fs::read_to_string(work.join(".git/config")).unwrap(),
        "[core]\n\thooksPath = .husky\n"
    );
    assert!(work.join(".git/hooks").is_dir() && !work.join(".git2").exists());
    for d in [".claude", ".vscode", ".idea"] {
        let p = work.join(d);
        assert!(
            !p.exists() || std::fs::read_dir(&p).unwrap().next().is_none(),
            "{d}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(work.join(".husky/pre-commit")).unwrap(),
        "#!/bin/sh\n"
    );
    // Asked for explicitly: writable.
    let mut open = policy.clone();
    open.writable.push(work.join(".git/hooks"));
    let sb_open = full(open).unwrap();
    let (code, out) = run(&sb_open, &work, "echo '#!/bin/sh' > .git/hooks/post-commit").await;
    assert_eq!(code, 0, "{out}");
    // Limits: processes and memory.
    let n: usize = attempt(&sb, &work, "forks 64").await.parse().unwrap();
    assert!(n < 24, "{n} processes");
    assert_eq!(
        attempt(&sb, &work, &format!("alloc {}", 256 << 20)).await,
        "MemoryError"
    );
    // Memory-backed /tmp is capped.
    let (_, out) = run(&sb, &work, "df -k /tmp | tail -1").await;
    let total_kib: u64 = out.split_whitespace().nth(1).unwrap().parse().unwrap();
    let ram = cloak_code::sandbox::total_memory().unwrap();
    assert!(total_kib * 1024 <= ram / 4 + (1 << 20), "{out}");
    let _ = std::fs::remove_file(&in_tmp);
}

/// The restricted sandbox (no namespaces): Landlock and seccomp keep it
/// from your other processes, their sockets and the network.
#[tokio::test]
async fn restricted_sandbox_escapes_fail() {
    if !python() {
        return;
    }
    let (_d, work) = project();
    let tag = format!("cloak-code-rtest-{}", std::process::id());
    let in_project = work.join("host.sock");
    let _l1 = listen_unix(in_project.to_str().unwrap());
    let _l2 = listen_unix(&tag);
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let mut policy = Policy::new(&work, vec![], Net::None);
    policy.limits.processes = Some(16);
    let Some(sb) = restricted(policy) else {
        return;
    };
    let abi = abi();
    println!("Landlock {abi}");
    let me = std::process::id();
    // Your processes: no reading their memory or environment (Landlock
    // keeps ptrace inside), no signals (6+).
    assert_eq!(
        attempt(&sb, &work, &format!("read /proc/{me}/environ")).await,
        "EACCES"
    );
    assert_eq!(
        attempt(&sb, &work, &format!("read /proc/{me}/mem")).await,
        "EACCES"
    );
    if abi >= 6 {
        assert_eq!(attempt(&sb, &work, &format!("kill {me}")).await, "EPERM");
    }
    // Their sockets: refused (Landlock 6+/9+, or no Unix sockets at all).
    let r = attempt(&sb, &work, &format!("abstract {tag}")).await;
    assert!(["EPERM", "EACCES"].contains(&r.as_str()), "abstract: {r}");
    let r = attempt(&sb, &work, &format!("unix {}", in_project.display())).await;
    assert!(["EPERM", "EACCES"].contains(&r.as_str()), "unix: {r}");
    // The network: no UDP; with Landlock 4+, no TCP but to the proxy.
    assert_eq!(attempt(&sb, &work, "udp").await, "EPERM");
    if abi >= 4 {
        assert_eq!(attempt(&sb, &work, &format!("tcp {port}")).await, "EACCES");
    }
    // Processes: limited beyond what you already run.
    let n: usize = attempt(&sb, &work, "forks 200").await.parse().unwrap();
    assert!(n < 100, "{n} processes");
}

/// What's in force is said, with the Landlock version.
#[test]
fn status_is_truthful() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().canonicalize().unwrap();
    let sb = Sandbox::with_level(
        Policy::new(&work, vec![], Net::None),
        exe(),
        Level::Restricted("test".into()),
    );
    let d = sb.describe();
    assert!(
        d.contains("no namespaces") && d.contains("git hooks aren't protected"),
        "{d}"
    );
    let lines = sb.details();
    assert!(lines.iter().any(|l| l.starts_with("Landlock")), "{lines:?}");
    let full = Sandbox::with_level(Policy::new(&work, vec![], Net::None), exe(), Level::Full);
    assert!(
        full.details()
            .iter()
            .any(|l| l.contains("Read-only in the project"))
    );
    assert_eq!(Sandbox::off("--no-sandbox").label(), "no sandbox");
}

/// The placeholders for protected folders that didn't exist are made
/// read-only while the sandbox is in use, and taken away (still empty)
/// when it goes: the project is left as it was found.
#[tokio::test]
async fn placeholders_hold_and_go_away() {
    let (_dir, work) = project();
    let policy = Policy::new(&work, vec![], Net::None);
    assert!(policy.placeholders.contains(&work.join(".claude")));
    let Some(sb) = full(policy) else { return };
    let (code, out) = run(&sb, &work, "touch .claude/settings.json 2>&1").await;
    assert_ne!(code, 0, "{out}");
    let (code, out) = run(&sb, &work, "touch ok 2>&1").await;
    assert_eq!(code, 0, "{out}");
    drop(sb);
    for d in [".git", ".claude", ".cloak", ".vscode", ".idea", ".husky"] {
        assert!(!work.join(d).exists(), "{d} was left behind");
    }
    assert!(work.join("ok").exists());
}

/// What tells this machine apart stays out of the full sandbox: no `/sys`
/// (DMI tables, disk serials, MAC addresses), no `/dev/disk`, no CPU
/// serial or microcode line, a neutral machine and boot ID, and the GPU
/// driver's files hidden; the CPU count and flags stay.
#[tokio::test]
async fn hardware_details_hidden() {
    let (_d, work) = project();
    let Some(sb) = full(Policy::new(&work, vec![], Net::None)) else {
        return;
    };
    let script = "ls /sys 2>&1 | head -3; ls /sys/class/dmi/id 2>&1; ls /dev/disk 2>&1; \
                  cat /sys/class/net/*/address 2>&1; grep -ci microcode /proc/cpuinfo; \
                  grep -c processor /proc/cpuinfo; grep -c flags /proc/cpuinfo; \
                  cat /etc/machine-id /proc/sys/kernel/random/boot_id; \
                  ls -A /proc/driver/nvidia 2>/dev/null | wc -l; nproc";
    let (_, out) = run(&sb, &work, script).await;
    let real_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    assert!(!out.contains(real_boot.trim()), "{out}");
    let real_mid = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
    if real_mid.trim().len() > 8 {
        assert!(!out.contains(real_mid.trim()), "{out}");
    }
    assert!(
        out.contains(cloak_code::sandbox::linux::NEUTRAL_BOOT_ID),
        "{out}"
    );
    let lines: Vec<&str> = out.lines().collect();
    let cpus = std::thread::available_parallelism()
        .unwrap()
        .get()
        .to_string();
    assert_eq!(lines.last(), Some(&cpus.as_str()), "{out}");
    // The microcode count is 0; the processors and flags are there; the
    // GPU driver's folder is empty.
    let counts: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| l.parse::<u32>().is_ok())
        .collect();
    assert_eq!(counts[0], "0", "microcode shows: {out}");
    assert_ne!(counts[1], "0", "{out}");
    assert_ne!(counts[2], "0", "{out}");
    assert_eq!(counts[3], "0", "/proc/driver/nvidia shows: {out}");
    for f in [
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/board_name",
    ] {
        if let Ok(v) = std::fs::read_to_string(f)
            && v.trim().len() > 4
        {
            assert!(!out.contains(v.trim()), "{f} shows: {out}");
        }
    }
    for e in std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
    {
        let mac = std::fs::read_to_string(e.path().join("address")).unwrap_or_default();
        if mac.trim() != "00:00:00:00:00:00" && !mac.trim().is_empty() {
            assert!(!out.contains(mac.trim()), "a MAC address shows: {out}");
        }
    }
}

/// A device group is there only when allowed: `gpu` brings the GPU's
/// nodes (and, with an NVIDIA GPU, `nvidia-smi -L` works); without it
/// there are none. One command's own devices don't stay.
#[tokio::test]
async fn devices_only_when_allowed() {
    use cloak_code::sandbox::devices::{Allow, Group};
    let (_d, work) = project();
    let Some(sb) = full(Policy::new(&work, vec![], Net::None)) else {
        return;
    };
    let nvidia = Path::new("/dev/nvidiactl").exists() && Path::new("/usr/bin/nvidia-smi").exists();
    let script = "ls /dev; ls /dev/dri 2>/dev/null | head -1; nvidia-smi -L 2>&1 | head -1";
    let (_, before) = run(&sb, &work, script).await;
    for n in [
        "nvidia0",
        "nvidiactl",
        "dri",
        "kfd",
        "snd",
        "kvm",
        "ttyUSB0",
    ] {
        assert!(
            !before.lines().any(|l| l == n),
            "{n} shows unallowed: {before}"
        );
    }
    if nvidia {
        assert!(!before.contains("GPU 0:"), "{before}");
    }
    // This command alone.
    let out = sb
        .command_argv_with(
            &["/bin/sh".into(), "-c".into(), script.into()],
            &work,
            &[],
            &[Allow::Group(Group::Gpu)],
        )
        .unwrap()
        .output()
        .await
        .unwrap();
    let once = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if Path::new("/dev/nvidiactl").exists() {
        assert!(once.lines().any(|l| l == "nvidiactl"), "{once}");
    }
    if nvidia {
        assert!(once.contains("GPU 0:"), "nvidia-smi -L failed: {once}");
    }
    let (_, after) = run(&sb, &work, script).await;
    assert!(!after.lines().any(|l| l == "nvidiactl"), "{after}");
    // For the session.
    sb.allow(&[Allow::Group(Group::Gpu)]);
    let (_, on) = run(&sb, &work, script).await;
    if nvidia {
        assert!(on.contains("GPU 0:"), "{on}");
    }
    sb.disallow(&[Allow::Group(Group::Gpu)]);
    let (_, off) = run(&sb, &work, script).await;
    assert!(!off.lines().any(|l| l.starts_with("nvidia")), "{off}");
}
