//! A session stopped part way through a turn: killed outright (as a
//! crash or a power cut would), or asked to stop (SIGTERM). The steps it
//! got through are kept, and `-c` carries on from them, saying so. With a
//! scripted model, settings in a temporary folder.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use cloak_code::model::{Block, Role};
use cloak_code::session::{Session, Store};

struct Env {
    _dir: tempfile::TempDir,
    config: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

fn env() -> Env {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let config = root.join("config");
    let home = root.join("home");
    let project = root.join("project");
    for d in [&config, &home, &project] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::create_dir(project.join(".git")).unwrap();
    Env {
        _dir: dir,
        config,
        home,
        project,
    }
}

fn command(e: &Env, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-code"));
    cmd.args(args)
        .current_dir(&e.project)
        .env("CLOAK_CONFIG_DIR", &e.config)
        .env("HOME", &e.home)
        .env("CLOAK_KEYCHAIN", "off")
        .env_remove("CLOAK_CODE_PROVIDER")
        .env_remove("CLOAK_CODE_MODEL")
        .env_remove("CLOAK_CODE_DIRECT")
        .env_remove("CLOAK_CODE_DIRECT_COMMANDS")
        .env("CLOAK_CODE_SYSTEM_VPN", "0")
        .env_remove("XDG_CONFIG_HOME");
    cmd
}

fn run(e: &Env, args: &[&str]) -> Output {
    command(e, args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Three files written, one tool step each, then a reply that takes a
/// minute: the turn is stopped while it waits.
fn slow_script(e: &Env) -> PathBuf {
    let write = |f: &str| serde_json::json!({"tools": [{"name": "write", "input": {"path": f, "content": "x\n"}}]});
    let script = serde_json::json!([
        write("a.txt"),
        write("b.txt"),
        write("c.txt"),
        {"text": "All three written.", "wait_ms": 60_000},
    ]);
    let p = e.home.join("slow.json");
    std::fs::write(&p, script.to_string()).unwrap();
    p
}

/// Starts the slow turn and waits until its third file is written and
/// the model is asked again (the turn's sixth step saved).
fn start_slow(e: &Env) -> Child {
    let script = slow_script(e);
    let child = command(
        e,
        &[
            "-p",
            "--mode",
            "accept-edits",
            "--fake-model",
            script.to_str().unwrap(),
            "write three files",
        ],
    )
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .unwrap();
    let started = Instant::now();
    while !e.project.join("c.txt").exists() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the third file never came"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Its result is saved, and the model's next answer waits.
    std::thread::sleep(Duration::from_millis(1500));
    child
}

/// The session as saved, read as cloak-code reads it.
fn saved(e: &Env) -> Session {
    // SAFETY: this test's process reads the vault with no keychain, as
    // cloak-code did; set before anything reads it, the same value each
    // time.
    unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
    cloak_reqwest::vault::treat_as_settings(&e.config);
    let store = Store::new(&e.config.join("code").join("sessions"));
    let list = store.list();
    assert_eq!(list.len(), 1, "{list:?}");
    store.load(&list[0].id).unwrap()
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Killed outright mid-turn (SIGKILL, by its PID): the prompt and all six
/// steps are on disk, the turn shows as cut off, and `-c` says so, closes
/// it, and carries on from it.
#[test]
fn killed_mid_turn_keeps_its_steps() {
    let e = env();
    let mut child = start_slow(&e);
    // A hard kill: SIGKILL on Unix, TerminateProcess on Windows.
    child.kill().unwrap();
    child.wait().unwrap();

    let s = saved(&e);
    assert_eq!(s.title(), "write three files");
    // The prompt, then three replies with a call each and three results.
    assert_eq!(s.messages.len(), 7, "{:#?}", s.messages);
    assert!(s.turn.as_ref().unwrap().open);
    let calls = s
        .messages
        .iter()
        .filter(|m| !m.tool_uses().is_empty())
        .count();
    let results = s
        .messages
        .iter()
        .flat_map(|m| &m.content)
        .filter(|b| matches!(b, Block::ToolResult { .. }))
        .count();
    assert_eq!((calls, results), (3, 3));
    assert_eq!(s.cut_off().unwrap().steps, 6);
    let sessions = e.config.join("code").join("sessions");
    assert!(
        files(&sessions).iter().any(|f| f.ends_with(".turn")),
        "{:?}",
        files(&sessions)
    );

    // `-c` takes it, says which and that it was cut off, and the model
    // carries on with the history whole.
    let script = e.home.join("next.json");
    std::fs::write(&script, r#"[{"text": "Picking up: all three are there."}]"#).unwrap();
    let out = run(
        &e,
        &[
            "-c",
            "-p",
            "--fake-model",
            script.to_str().unwrap(),
            "continue",
        ],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(
        err.contains("Continuing “write three files” (8 messages, last active"),
        "{err}"
    );
    assert!(
        err.contains("The last turn stopped after 6 steps (the computer or cloak-code stopped)"),
        "{err}"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Picking up"));
    let s = saved(&e);
    assert!(s.cut_off().is_none());
    assert!(!s.turn.as_ref().unwrap().open);
    let texts: Vec<String> = s.messages.iter().map(|m| m.text()).collect();
    assert!(
        texts
            .iter()
            .any(|t| t.contains("the turn was cut off after 6 steps")),
        "{texts:#?}"
    );
    assert_eq!(s.messages.last().unwrap().role, Role::Assistant);
    assert_eq!(s.messages.len(), 10, "{texts:#?}");
    // Whole again: the turn file went.
    assert!(!files(&sessions).iter().any(|f| f.ends_with(".turn")));
    // Once said, not again.
    let again = run(
        &e,
        &["-c", "-p", "--fake-model", script.to_str().unwrap(), "ok"],
    );
    assert!(
        !stderr(&again).contains("The last turn stopped"),
        "{}",
        stderr(&again)
    );
}

/// Asked to stop (SIGTERM) mid-turn: the turn stops as with Esc, the
/// session is saved whole, and it exits 143. Nothing is cut off.
#[cfg(unix)]
#[test]
fn sigterm_mid_turn_saves_and_ends() {
    let e = env();
    let mut child = start_slow(&e);
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "still running");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(143));
    let s = saved(&e);
    assert!(s.cut_off().is_none(), "{:#?}", s.messages);
    assert!(!s.turn.as_ref().unwrap().open);
    assert!(
        s.messages
            .last()
            .unwrap()
            .text()
            .starts_with("[interrupted: cloak-code was asked to stop"),
        "{:#?}",
        s.messages
    );
    let sessions = e.config.join("code").join("sessions");
    assert!(!files(&sessions).iter().any(|f| f.ends_with(".turn")));
}
