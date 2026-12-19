//! Background sessions end to end: the real program as daemon and hosts,
//! a scripted model, settings and the daemon's socket in a temporary
//! folder. No network, no real model.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use cloak_code::bg::proto::{self, Asked, Event, Info, Reply, Request, Response, Status};
use cloak_code::permissions::Scope;

struct Env {
    _dir: tempfile::TempDir,
    config: PathBuf,
    home: PathBuf,
    project: PathBuf,
    rt: PathBuf,
}

/// The script: write a file (which asks in ask mode), then say so.
const WRITE: &str = r#"[{"text":"Let me write it.","tools":[{"name":"write","input":{"path":"out.txt","content":"hi\n"}}]},{"text":"Done: wrote out.txt."}]"#;

fn env() -> Env {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let config = root.join("config");
    let home = root.join("home");
    let project = root.join("project");
    // Short: a socket's path has a length limit.
    let rt = root.join("rt");
    for d in [&config, &home, &project] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::create_dir(project.join(".git")).unwrap();
    // No desktop notifications from the tests.
    std::fs::write(config.join("code.toml"), "[notify]\nmethod = \"off\"\n").unwrap();
    std::fs::write(project.join("script.json"), WRITE).unwrap();
    Env {
        _dir: dir,
        config,
        home,
        project,
        rt,
    }
}

impl Env {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-code"));
        cmd.args(args)
            .current_dir(&self.project)
            .env("CLOAK_CONFIG_DIR", &self.config)
            .env("HOME", &self.home)
            .env("CLOAK_KEYCHAIN", "off")
            .env("CLOAK_CODE_RUNTIME_DIR", &self.rt)
            .env("CLOAK_CODE_DAEMON_IDLE", "1")
            .env("CLOAK_CODE_SYSTEM_VPN", "0")
            .env_remove("CLOAK_CODE_PROVIDER")
            .env_remove("CLOAK_CODE_MODEL")
            .env_remove("CLOAK_CODE_DIRECT")
            .env_remove("CLOAK_CODE_OFFLINE")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_RUNTIME_DIR");
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).stdin(Stdio::null()).output().unwrap()
    }

    fn socket(&self) -> PathBuf {
        self.rt.join("code.sock")
    }

    /// Starts `--bg` with the write script; returns the session's id.
    fn start(&self, extra: &[&str], prompt: &str) -> String {
        let mut args = vec!["--fake-model", "script.json"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--bg", prompt]);
        let out = self.run(&args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let said = text(&out.stdout);
        let id = said
            .split("background: ")
            .nth(1)
            .and_then(|r| r.split('.').next())
            .unwrap_or_else(|| panic!("no id in {said}"))
            .to_string();
        assert_eq!(id.len(), 8, "{said}");
        id
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// A connection to the daemon, speaking its lines.
struct Client {
    r: BufReader<UnixStream>,
    w: UnixStream,
}

impl Client {
    fn open(e: &Env) -> Client {
        let s = UnixStream::connect(e.socket()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        Client {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        }
    }

    fn send(&mut self, r: &Request) {
        self.w.write_all(proto::line(r).as_bytes()).unwrap();
    }

    fn next(&mut self) -> Response {
        let mut l = String::new();
        self.r.read_line(&mut l).unwrap();
        proto::parse(&l).unwrap_or_else(|e| panic!("{e}: {l:?}"))
    }

    fn ask(&mut self, r: &Request) -> Response {
        self.send(r);
        self.next()
    }

    fn list(&mut self) -> Vec<Info> {
        match self.ask(&Request::List) {
            Response::Sessions { list } => list,
            other => panic!("{other:?}"),
        }
    }

    /// The session's events so far (a watch read until its status).
    fn transcript(e: &Env, id: &str) -> (Vec<(usize, Event)>, Info) {
        let mut c = Client::open(e);
        c.send(&Request::Watch {
            id: id.into(),
            from: 0,
        });
        let mut v = Vec::new();
        loop {
            match c.next() {
                Response::Event { n, event } => v.push((n, event)),
                Response::Status { info } => return (v, *info),
                other => panic!("{other:?}"),
            }
        }
    }
}

/// Waits until session `id` is as `ok` says (20 seconds at most).
fn wait_for(e: &Env, id: &str, what: &str, ok: impl Fn(&Info) -> bool) -> Info {
    let t = Instant::now();
    loop {
        let mut c = Client::open(e);
        if let Some(i) = c.list().into_iter().find(|i| i.id == id)
            && ok(&i)
        {
            return i;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "never {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn kill_all(e: &Env) {
    if let Ok(s) = UnixStream::connect(e.socket()) {
        drop(s);
        let mut c = Client::open(e);
        for i in c.list() {
            c.ask(&Request::Kill { id: i.id.clone() });
        }
    }
}

/// A question waits in the background (nothing written meanwhile) until
/// it's answered from elsewhere (as the manager does); then the turn
/// goes on and the session is saved, done.
#[test]
fn a_question_waits_and_is_answered_from_the_manager() {
    let e = env();
    let id = e.start(&[], "write out.txt please");
    let i = wait_for(&e, &id, "waiting", |i| i.status() == Status::Waiting);
    assert_eq!(i.title, "write out.txt please");
    let Some(Asked::Permission(a)) = i.waiting.first() else {
        panic!("{i:?}")
    };
    assert!(a.summary.contains("out.txt"), "{a:?}");
    // It waits: never answered for you.
    std::thread::sleep(Duration::from_millis(500));
    assert!(!e.project.join("out.txt").exists());
    let i = wait_for(&e, &id, "still waiting", |i| i.status() == Status::Waiting);
    assert_eq!(i.waiting.len(), 1);
    let mut c = Client::open(&e);
    match c.ask(&Request::Answer {
        id: id.clone(),
        q: a.q,
        reply: Reply::Yes,
    }) {
        Response::Ok => {}
        other => panic!("{other:?}"),
    }
    let i = wait_for(&e, &id, "done", |i| i.status() == Status::Done);
    assert_eq!(
        std::fs::read_to_string(e.project.join("out.txt")).unwrap(),
        "hi\n"
    );
    assert_eq!(i.last.as_deref(), Some("Done: wrote out.txt."));
    assert!(i.session.is_some());
    // Saved, like a session in a terminal.
    let out = e.run(&["sessions"]);
    assert!(
        text(&out.stdout).contains("write out.txt please"),
        "{}",
        text(&out.stdout)
    );
    // `ps` says so.
    let ps = text(&e.run(&["ps"]).stdout);
    assert!(ps.contains(&id) && ps.contains("done"), "{ps}");
    kill_all(&e);
}

/// An answer the terminal's picker wouldn't offer is refused: a
/// protected path's question can't be allowed for good from the manager
/// either, and nothing runs until a real yes.
#[test]
fn answers_beyond_the_picker_are_refused() {
    let e = env();
    std::fs::write(
        e.project.join("script.json"),
        r#"[{"tools":[{"name":"write","input":{"path":".git/hooks/x","content":"x"}}]},{"text":"ok"}]"#,
    )
    .unwrap();
    let id = e.start(&["--mode", "auto"], "touch a hook");
    let i = wait_for(&e, &id, "waiting", |i| i.status() == Status::Waiting);
    let Some(Asked::Permission(a)) = i.waiting.first() else {
        panic!("{i:?}")
    };
    assert!(a.rule.is_empty(), "a protected path offers no rule: {a:?}");
    let mut c = Client::open(&e);
    c.ask(&Request::Answer {
        id: id.clone(),
        q: a.q,
        reply: Reply::Always(Scope::User),
    });
    // Refused: still waiting, nothing written.
    let t = Instant::now();
    loop {
        let (events, _) = Client::transcript(&e, &id);
        if events
            .iter()
            .any(|(_, ev)| matches!(ev, Event::Notice { text } if text.contains("answer refused")))
        {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "{events:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    let i = wait_for(&e, &id, "still waiting", |i| i.status() == Status::Waiting);
    assert_eq!(i.waiting.len(), 1);
    assert!(!e.project.join(".git/hooks/x").exists());
    c.ask(&Request::Answer {
        id: id.clone(),
        q: a.q,
        reply: Reply::No(None),
    });
    wait_for(&e, &id, "done", |i| i.status() == Status::Done);
    assert!(!e.project.join(".git/hooks/x").exists());
    kill_all(&e);
}

/// Leaving and coming back shows the same transcript, and `attach`
/// prints it before carrying on with the session in the terminal UI.
#[test]
fn detach_and_reattach_show_the_same_transcript() {
    let e = env();
    let id = e.start(&["--mode", "accept-edits"], "write out.txt please");
    wait_for(&e, &id, "done", |i| i.status() == Status::Done);
    let (first, _) = Client::transcript(&e, &id);
    let (again, _) = Client::transcript(&e, &id);
    assert_eq!(first, again);
    assert!(matches!(&first[0].1, Event::User { text } if text == "write out.txt please"));
    assert!(
        first
            .iter()
            .any(|(_, ev)| matches!(ev, Event::Text { text } if text.contains("Done: wrote")))
    );
    let render = |events: &[(usize, Event)]| {
        let pal = cloak_code::ui::theme::Palette::new(cloak_reqwest::style::Colors::None, false);
        let mut tr = cloak_code::ui::sessions::Transcript::new(pal, 80);
        let mut v = Vec::new();
        for (n, ev) in events.iter().cloned() {
            v.extend(tr.event(n, ev));
        }
        v.extend(tr.finish());
        v
    };
    let lines = render(&first);
    assert_eq!(lines, render(&again));
    // `attach`: the transcript, then the session continues here (stdin
    // ends at once, so it's saved and left).
    let out = e.run(&["attach", &id[..6]]);
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}\n{}", text(&out.stderr));
    for l in lines.iter().filter(|l| !l.trim().is_empty()) {
        assert!(said.contains(l.trim()), "{l:?} not in:\n{said}");
    }
    assert!(said.contains("Continuing"), "{said}");
    // Handed over: the daemon (if it hasn't gone idle) has it no more.
    if let Ok(s) = UnixStream::connect(e.socket()) {
        drop(s);
        let mut c = Client::open(&e);
        assert!(c.list().iter().all(|i| i.id != id));
    }
    kill_all(&e);
}

/// Once the daemon has gone (idle), a finished session is still found
/// by its background id: its saved id starts with it.
#[test]
fn attach_after_the_daemon_has_gone() {
    let e = env();
    let id = e.start(&["--mode", "accept-edits"], "write out.txt please");
    wait_for(&e, &id, "done", |i| i.status() == Status::Done);
    let t = Instant::now();
    while e.socket().exists() {
        assert!(t.elapsed() < Duration::from_secs(20), "the daemon stays");
        std::thread::sleep(Duration::from_millis(100));
    }
    let out = e.run(&["attach", &id]);
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}\n{}", text(&out.stderr));
    assert!(said.contains("write out.txt please"), "{said}");
    assert!(said.contains("Continuing"), "{said}");
}

/// `kill` stops a session (its host saves and ends); killing a finished
/// one removes it from the list.
#[test]
fn kill_stops_and_removes() {
    let e = env();
    let id = e.start(&[], "write out.txt please");
    let i = wait_for(&e, &id, "waiting", |i| i.status() == Status::Waiting);
    let pid = i.pid.unwrap();
    let out = e.run(&["kill", &id]);
    assert!(
        text(&out.stdout).contains("Stopping"),
        "{}",
        text(&out.stdout)
    );
    wait_for(&e, &id, "stopped", |i| {
        i.status() == Status::Stopped && i.pid.is_none()
    });
    assert!(!e.project.join("out.txt").exists());
    // Its process is gone.
    let t = Instant::now();
    while Path::new(&format!("/proc/{pid}")).exists() && cfg!(target_os = "linux") {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "host {pid} still there"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = e.run(&["kill", &id]);
    assert!(
        text(&out.stdout).contains("Removed"),
        "{}",
        text(&out.stdout)
    );
    let ps = text(&e.run(&["ps"]).stdout);
    assert!(!ps.contains(&id), "{ps}");
}

/// The daemon's socket is yours only, in a folder only you can enter;
/// with nothing to do it exits and takes the socket with it; `ps` never
/// starts one.
#[test]
fn private_socket_and_idle_exit() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let ps = text(&e.run(&["ps"]).stdout);
    assert!(ps.contains("No background sessions"), "{ps}");
    assert!(!e.socket().exists(), "ps started a daemon");
    let id = e.start(&["--mode", "accept-edits"], "write out.txt please");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&e.socket()), 0o600);
    assert_eq!(mode(&e.rt), 0o700);
    wait_for(&e, &id, "done", |i| i.status() == Status::Done);
    // Nothing running, no client: it goes (idle: 1s here).
    let t = Instant::now();
    while e.socket().exists() {
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "the daemon didn't exit"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(UnixStream::connect(e.socket()).is_err());
}

/// A runtime folder others can enter is refused, with how to fix it.
#[test]
fn a_shared_runtime_folder_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    std::fs::create_dir_all(&e.rt).unwrap();
    std::fs::set_permissions(&e.rt, std::fs::Permissions::from_mode(0o777)).unwrap();
    let out = e.run(&["--fake-model", "script.json", "--bg", "hi"]);
    assert!(!out.status.success());
    assert!(!e.socket().exists());
    let err = text(&out.stderr);
    assert!(err.contains("isn't a private folder"), "{err}");
    assert!(err.contains("CLOAK_CODE_RUNTIME_DIR"), "{err}");
}

/// `--ephemeral`: kept in the host's memory (and the transcript in the
/// daemon's) after its turn, nothing on disk; handed over in memory.
#[test]
fn ephemeral_stays_in_memory() {
    let e = env();
    let id = e.start(
        &["--ephemeral", "--mode", "accept-edits"],
        "write out.txt please",
    );
    let i = wait_for(&e, &id, "idle", |i| i.status() == Status::Idle);
    assert!(i.ephemeral);
    assert!(i.pid.is_some(), "its host keeps it");
    let sessions = e.config.join("code").join("sessions");
    let saved = std::fs::read_dir(&sessions).map(|d| d.count()).unwrap_or(0);
    assert_eq!(saved, 0, "an ephemeral session was written");
    let mut c = Client::open(&e);
    match c.ask(&Request::Release { id: id.clone() }) {
        Response::Handover { adopt, .. } => {
            let s = adopt.expect("its conversation, in memory");
            assert!(s.messages.len() >= 3, "{:?}", s.messages);
        }
        other => panic!("{other:?}"),
    }
    let saved = std::fs::read_dir(&sessions).map(|d| d.count()).unwrap_or(0);
    assert_eq!(saved, 0);
    kill_all(&e);
}

/// `--offline` carries into the background: the session shows it, and
/// keeps to it.
#[test]
fn offline_is_kept() {
    let e = env();
    let id = e.start(
        &["--offline", "--mode", "accept-edits"],
        "write out.txt please",
    );
    let i = wait_for(&e, &id, "ready", |i| i.session.is_some());
    assert!(i.offline, "{i:?}");
    assert_eq!(i.route, "local only");
    // Offline mode asks as ask mode does.
    let i = wait_for(&e, &id, "waiting", |i| i.status() == Status::Waiting);
    assert_eq!(i.mode, "nothing leaves");
    let mut c = Client::open(&e);
    c.ask(&Request::Answer {
        id: id.clone(),
        q: i.waiting[0].q(),
        reply: Reply::Yes,
    });
    wait_for(&e, &id, "done", |i| i.status() == Status::Done);
    kill_all(&e);
}

/// `--bg` with `-p`, or without a prompt, says what's wrong.
#[test]
fn bg_usage_errors() {
    let e = env();
    let out = e.run(&["--bg", "-p", "hi"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("-p"), "{}", text(&out.stderr));
    let out = e.run(&["--bg"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("needs a prompt"));
    assert!(!e.socket().exists());
}
