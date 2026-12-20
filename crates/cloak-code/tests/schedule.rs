//! `cloak-code schedule` end to end: timer files written in a temporary
//! folder (`CLOAK_CODE_TIMER_DIR`: never switched on), a run with a
//! scripted model that refuses what would ask, the sealed records.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    _dir: tempfile::TempDir,
    config: PathBuf,
    home: PathBuf,
    project: PathBuf,
    timers: PathBuf,
}

fn env() -> Env {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let e = Env {
        config: root.join("config"),
        home: root.join("home"),
        project: root.join("project"),
        timers: root.join("timers"),
        _dir: dir,
    };
    for d in [&e.config, &e.home, &e.project] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::create_dir(e.project.join(".git")).unwrap();
    e
}

fn run(e: &Env, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cloak-code"))
        .args(args)
        .current_dir(&e.project)
        .env("CLOAK_CONFIG_DIR", &e.config)
        .env("HOME", &e.home)
        .env("CLOAK_KEYCHAIN", "off")
        .env("CLOAK_CODE_TIMER_DIR", &e.timers)
        .env("CLOAK_CODE_SYSTEM_VPN", "0")
        .env_remove("CLOAK_CODE_PROVIDER")
        .env_remove("CLOAK_CODE_MODEL")
        .env_remove("CLOAK_CODE_DIRECT")
        .env_remove("CLOAK_CODE_DIRECT_COMMANDS")
        .env_remove("CLOAK_CODE_OFFLINE")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn files(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .map(|r| {
            r.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[test]
fn add_list_run_remove() {
    let e = env();
    // Your settings allow writing notes, and nothing else. (A project
    // can't allow anything itself: its allow rules are ignored.)
    std::fs::write(
        e.config.join("code.toml"),
        "[permissions]\nallow = [\"write(notes/**)\"]\n",
    )
    .unwrap();
    std::fs::create_dir(e.project.join(".cloak")).unwrap();
    std::fs::write(
        e.project.join(".cloak/code.toml"),
        "[permissions]\nallow = [\"shell(*)\", \"write\"]\n",
    )
    .unwrap();
    let script = e.home.join("script.json");
    std::fs::write(
        &script,
        r#"[
          {"text": "", "tools": [
            {"name": "write", "input": {"path": "notes/today.md", "content": "all quiet\n"}},
            {"name": "write", "input": {"path": "src/main.rs", "content": "changed\n"}},
            {"name": "shell", "input": {"command": "touch made.txt"}}
          ]},
          {"text": "Wrote the note."}
        ]"#,
    )
    .unwrap();
    let out = run(
        &e,
        &[
            "schedule",
            "add",
            "30 7 * * 1-5",
            "write today's private note",
            "--fake-model",
            &script.to_string_lossy(),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("not switched on"), "{said}");
    let id = said
        .split_whitespace()
        .nth(2)
        .unwrap()
        .trim_end_matches(',')
        .to_string();
    assert_eq!(id.len(), 8, "{said}");
    // The timer's files: this system's kind, naming only the id.
    let made = files(&e.timers);
    assert!(!made.is_empty());
    for f in &made {
        assert!(f.contains(&id), "{f}");
        let raw = std::fs::read(e.timers.join(f)).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("private note"));
    }
    if cfg!(target_os = "linux") {
        assert_eq!(
            made,
            vec![
                format!("cloak-code-{id}.service"),
                format!("cloak-code-{id}.timer")
            ]
        );
        let timer = std::fs::read_to_string(e.timers.join(&made[1])).unwrap();
        assert!(timer.contains("OnCalendar=Mon,Tue,Wed,Thu,Fri *-*-* 07:30:00"));
        let service = std::fs::read_to_string(e.timers.join(&made[0])).unwrap();
        assert!(service.contains(&format!("\"schedule\" \"run-now\" \"{id}\" \"--timer\"")));
    }
    // The schedule itself is sealed.
    for f in walk(&e.config) {
        let raw = std::fs::read(&f).unwrap();
        assert!(
            !String::from_utf8_lossy(&raw).contains("private note"),
            "{}",
            f.display()
        );
    }
    let list = text(&run(&e, &["schedule", "list"]));
    assert!(list.contains(&id) && list.contains("not run yet"), "{list}");

    // A run: what's allowed goes through, what would ask is refused (and
    // said), and the record says so.
    let out = run(&e, &["schedule", "run-now", &id]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(6), "{said}");
    assert_eq!(
        std::fs::read_to_string(e.project.join("notes/today.md"))
            .map_err(|err| format!("{err}: {said}"))
            .unwrap(),
        "all quiet\n"
    );
    assert!(!e.project.join("src/main.rs").exists());
    assert!(!e.project.join("made.txt").exists());
    assert!(
        said.contains("Refused 2 calls (a scheduled run can't ask)"),
        "{said}"
    );
    assert!(said.contains("add an allow rule"), "{said}");
    let list = text(&run(&e, &["schedule", "list"]));
    assert!(
        list.contains("done, with 2 calls refused: they would have asked"),
        "{list}"
    );
    // Its session is saved like any other.
    let sessions = text(&run(&e, &["sessions"]));
    assert!(
        sessions.contains("⏱ write today's private note"),
        "{sessions}"
    );

    let out = run(&e, &["schedule", "remove", &id[..5]]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(files(&e.timers).is_empty());
    assert!(text(&run(&e, &["schedule", "list"])).contains("No schedules"));
    assert!(!run(&e, &["schedule", "run-now", &id]).status.success());
}

#[test]
fn bad_schedules_are_refused() {
    let e = env();
    let out = run(&e, &["schedule", "add", "0 7 * *", "x"]);
    assert!(!out.status.success());
    assert!(text(&out).contains("five fields"));
    let out = run(
        &e,
        &["schedule", "add", "@daily", "x", "--offline", "--direct"],
    );
    assert!(text(&out).contains("pick one"));
    assert!(files(&e.timers).is_empty());
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            v.extend(walk(&p));
        } else {
            v.push(p);
        }
    }
    v
}
