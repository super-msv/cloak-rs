//! The interactive session in a real pseudo-terminal: whatever ends it
//! (SIGTERM, SIGHUP, ctrl+z and fg), the terminal is left as it was:
//! not raw, echo on, bracketed paste off. Scripted model, settings in a
//! temporary folder, no network.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A pty: the side we drive, and the side the program gets.
fn pty() -> (OwnedFd, OwnedFd) {
    let (mut master, mut slave) = (0, 0);
    let ws = libc::winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty fills in two descriptors we then own.
    let r = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &ws,
        )
    };
    assert_eq!(r, 0, "openpty");
    // SAFETY: just opened, owned by nobody else.
    unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
}

fn termios(fd: &OwnedFd) -> libc::termios {
    // SAFETY: a zeroed termios is valid for tcgetattr to fill.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor and a valid termios.
    assert_eq!(unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut t) }, 0);
    t
}

fn cooked(t: &libc::termios) -> bool {
    t.c_lflag & libc::ICANON != 0 && t.c_lflag & libc::ECHO != 0
}

struct Session {
    _dir: tempfile::TempDir,
    child: Child,
    master: std::fs::File,
    slave: OwnedFd,
    out: Arc<Mutex<Vec<u8>>>,
}

impl Session {
    fn start() -> Session {
        Session::start_with(r#"[{"text": "Hello."}]"#, &[], &[])
    }

    /// With this model script, these arguments, and these files in the
    /// project.
    fn start_with(script_text: &str, args: &[&str], files: &[(&str, &[u8])]) -> Session {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (config, home, project) = (root.join("config"), root.join("home"), root.join("p"));
        for d in [&config, &home, &project] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::create_dir(project.join(".git")).unwrap();
        let script = root.join("script.json");
        std::fs::write(&script, script_text).unwrap();
        for (name, body) in files {
            std::fs::write(project.join(name), body).unwrap();
        }
        let (master, slave) = pty();
        let io = |fd: &OwnedFd| Stdio::from(fd.try_clone().unwrap());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-code"));
        cmd.arg("--fake-model")
            .arg(&script)
            .args(args)
            .current_dir(&project)
            .env("CLOAK_CONFIG_DIR", &config)
            .env("HOME", &home)
            .env("CLOAK_KEYCHAIN", "off")
            .env("TERM", "xterm-256color")
            .env("CLOAK_CODE_CLAUDE", "/nonexistent/claude")
            .env_remove("CLOAK_CODE_PROVIDER")
            .env_remove("CLOAK_CODE_MODEL")
            .env_remove("XDG_CONFIG_HOME")
            .stdin(io(&slave))
            .stdout(io(&slave))
            .stderr(io(&slave));
        // A process group of its own, like a shell's job (so ctrl+z can
        // stop it: a new session would be an orphaned group, where the
        // stop signal is dropped).
        // SAFETY: only an async-signal-safe call, in the child.
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let master = std::fs::File::from(master);
        let out = Arc::new(Mutex::new(Vec::new()));
        // Read what it draws, and answer the terminal's questions (the
        // keyboard protocol, the cursor's place) like a terminal would.
        let (mut r, mut w) = (master.try_clone().unwrap(), master.try_clone().unwrap());
        let o = out.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let chunk = &buf[..n];
                let has = |pat: &[u8]| chunk.windows(pat.len()).any(|x| x == pat);
                if has(b"\x1b[c") {
                    let _ = w.write_all(b"\x1b[?62c");
                }
                if has(b"\x1b[6n") {
                    let _ = w.write_all(b"\x1b[1;1R");
                }
                o.lock().unwrap().extend_from_slice(chunk);
            }
        });
        Session {
            _dir: dir,
            child,
            master,
            slave,
            out,
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
    }

    fn wait_for(&self, what: &str) {
        let start = Instant::now();
        while !self.text().contains(what) {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "never saw {what:?} in {:?}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn signal(&self, sig: i32) {
        // SAFETY: signalling our own child, by its pid.
        unsafe {
            libc::kill(self.child.id() as i32, sig);
        }
    }

    fn exit(&mut self) -> std::process::ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s;
            }
            if start.elapsed() > Duration::from_secs(20) {
                let _ = self.child.kill();
                panic!("it didn't leave: {:?}", self.text());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn ends_cleanly_on(sig: i32) {
    let mut s = Session::start();
    s.wait_for("Ask anything");
    assert!(!cooked(&termios(&s.slave)), "the session isn't in raw mode");
    s.signal(sig);
    let status = s.exit();
    assert_eq!(status.code(), Some(128 + sig), "{status:?}");
    assert!(cooked(&termios(&s.slave)), "the terminal was left raw");
    // Bracketed paste off again, the cursor shown.
    let out = s.text();
    assert!(out.contains("\x1b[?2004l"), "{out:?}");
    let _ = &s.master;
}

#[test]
fn sigterm_puts_the_terminal_back() {
    ends_cleanly_on(libc::SIGTERM);
}

#[test]
fn sighup_puts_the_terminal_back() {
    ends_cleanly_on(libc::SIGHUP);
}

#[test]
fn ctrl_z_gives_the_terminal_back_until_fg() {
    let mut s = Session::start();
    s.wait_for("Ask anything");
    s.master.write_all(b"draft").unwrap();
    s.wait_for("draft");
    // Ctrl+Z: stopped, with the terminal as it was.
    s.master.write_all(b"\x1a").unwrap();
    let start = Instant::now();
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", s.child.id())).unwrap();
        let state = stat.rsplit(')').next().unwrap().split_whitespace().next();
        if state == Some("T") {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "not stopped");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(cooked(&termios(&s.slave)), "stopped with the terminal raw");
    // fg: raw again, the draft still there.
    s.signal(libc::SIGCONT);
    let start = Instant::now();
    while cooked(&termios(&s.slave)) {
        assert!(start.elapsed() < Duration::from_secs(10), "not raw again");
        std::thread::sleep(Duration::from_millis(50));
    }
    s.out.lock().unwrap().clear();
    s.master.write_all(b"!").unwrap();
    s.wait_for("draft!");
    s.signal(libc::SIGTERM);
    assert_eq!(s.exit().code(), Some(128 + libc::SIGTERM));
    assert!(cooked(&termios(&s.slave)));
}

/// The answer and a command's output carry escape sequences (OSC 52 to
/// write the clipboard, an OSC 8 link, a new title): none reaches the
/// terminal, while the text around them does.
#[test]
fn escape_sequences_never_reach_the_terminal() {
    let script = r#"[
      {"text": "model says \u001b]52;c;UFdORUQtRlJPTS1NT0RFTA==\u0007 and \u001b]8;;https://evil.example/\u0007click\u001b]8;;\u0007 done",
       "tools": [{"name": "shell", "input": {"command": "cat README.md"}}]},
      {"text": "All finished."}
    ]"#;
    let readme: &[u8] =
        b"hello\x1b]52;c;UFdORUQtRlJPTS1GSUxF\x07\x1b]0;TITLE-FROM-FILE\x07 world\n";
    let mut s = Session::start_with(script, &["--mode", "auto"], &[("README.md", readme)]);
    s.wait_for("Ask anything");
    s.master.write_all(b"go\r").unwrap();
    s.wait_for("All finished.");
    let out = s.text();
    assert!(out.contains("click"), "{out:?}");
    for bad in [
        "\x1b]52;c;UFdORUQtRlJPTS1NT0RFTA",
        "\x1b]52;c;UFdORUQtRlJPTS1GSUxF",
        "\x1b]8;;https://evil",
        "\x1b]0;TITLE-FROM-FILE",
        "\x07",
    ] {
        assert!(!out.contains(bad), "{bad:?} reached the terminal");
    }
    s.signal(libc::SIGTERM);
    let _ = s.exit();
}
