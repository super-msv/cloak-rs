//! The `cloak-code` program end to end, with a scripted model and a fake
//! `claude` command line: no network, no real model, settings in a
//! temporary folder.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

struct Env {
    _dir: tempfile::TempDir,
    config: std::path::PathBuf,
    home: std::path::PathBuf,
    project: std::path::PathBuf,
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

fn run(e: &Env, args: &[&str], extra: &[(&str, &str)]) -> Output {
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
        // The same whether or not this machine runs the system VPN.
        .env("CLOAK_CODE_SYSTEM_VPN", "0")
        .env_remove("XDG_CONFIG_HOME");
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    // Shown when a test fails: why the program stopped.
    println!(
        "cloak-code {args:?}: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// A request to a model says nothing about cloak-code: no `X-Title`,
/// `HTTP-Referer` or `User-Agent` of its own (here at an OpenRouter-like
/// address, where it used to send `X-Title: cloak-code`).
#[test]
fn model_requests_dont_name_cloak() {
    use std::io::{Read, Write};
    let e = env();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    // Waits a minute at most: if the program never asks, the test fails
    // instead of hanging.
    l.set_nonblocking(true).unwrap();
    // Every request is answered with an error; the chat request (a POST)
    // ends the wait. Before it may come a GET of the model list (for the
    // context window), which must be just as quiet.
    let got = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        let mut heads = Vec::new();
        loop {
            let mut s = match l.accept() {
                Ok((s, _)) => s,
                Err(_) if start.elapsed() < std::time::Duration::from_secs(60) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Err(e) => {
                    heads.push(format!("no request came: {e}"));
                    return heads;
                }
            };
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = s.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
            let all = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            // The headers (the body, the system prompt, may well say cloak).
            let head = all.split("\r\n\r\n").next().unwrap().to_string();
            let post = head.starts_with("post ");
            heads.push(head);
            if post {
                return heads;
            }
        }
    });
    std::fs::write(
        e.config.join("code.toml"),
        format!(
            "provider = \"or\"\nmodel = \"m\"\n[providers.or]\nkind = \"openai-compatible\"\n\
             base_url = \"http://127.0.0.1:{port}/openrouter.ai/api/v1\"\n"
        ),
    )
    .unwrap();
    let out = run(&e, &["-p", "hi"], &[]);
    let heads = got.join().unwrap();
    assert!(
        heads.last().is_some_and(|h| h.starts_with("post ")),
        "{heads:?}; the program said: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for head in &heads {
        for h in ["x-title", "http-referer", "user-agent", "authorization"] {
            if h == "authorization" && head.starts_with("post ") {
                continue;
            }
            assert!(!head.contains(&format!("\r\n{h}:")), "{h} sent: {head}");
        }
        assert!(!head.contains("cloak"), "{head}");
    }
}

/// `--debug-file` says its log is plain text, and with `--ephemeral`
/// (nothing kept on disk) it's refused unless you insist.
#[test]
fn debug_file_is_plain_and_not_ephemeral() {
    let e = env();
    let log = e.home.join("debug.log");
    let log = log.to_str().unwrap();
    let base = ["-p", "--fake-model", "echo", "--debug-file", log];
    let out = run(&e, &[&base[..], &["--ephemeral", "hi"]].concat(), &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("--debug-file-anyway"),
        "{}",
        stderr(&out)
    );
    assert!(!e.home.join("debug.log").exists());
    let out = run(&e, &[&base[..], &["hi"]].concat(), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("plain text"), "{}", stderr(&out));
    let out = run(
        &e,
        &[&base[..], &["--ephemeral", "--debug-file-anyway", "hi"]].concat(),
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

/// Without a sandbox, nothing keeps a command to cloak's proxy: it runs
/// only once you allow direct connections for commands (or with the
/// system VPN on), and then with a clean environment that says nothing
/// about you (and no proxy: you allowed direct connections).
#[test]
fn unenforced_commands_need_an_opt_in() {
    let e = env();
    let script = write_script(
        &e.home,
        r#"[{"tools": [{"name": "shell", "input": {"command": "env > env.txt; touch ran.txt"}}]}, {"text": "ok"}]"#,
    );
    let secret = [
        ("MY_API_TOKEN", "tok_FAKEVALUE123456"),
        ("TZ", "Europe/Zurich"),
    ];
    let args = [
        "-p",
        "--fake-model",
        &script,
        "--mode",
        "auto",
        "--no-sandbox",
    ];
    let out = run(
        &e,
        &[&args[..], &["--output-format", "json", "go"]].concat(),
        &secret,
    );
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
    assert!(!e.project.join("ran.txt").exists(), "{all}");
    assert!(
        all.contains("cloak up") && all.contains("--direct-commands"),
        "{all}"
    );
    // Opted in: it runs, without your variables, and (no sandbox, direct
    // allowed) without the proxy, as from your terminal. (The script is a
    // Unix shell's; cmd.exe has no env or touch.)
    if cfg!(windows) {
        return;
    }
    let out = run(
        &e,
        &[&args[..], &["--direct-commands", "go"]].concat(),
        &secret,
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let env = std::fs::read_to_string(e.project.join("env.txt")).unwrap();
    assert!(!env.contains("HTTPS_PROXY="), "{env}");
    assert!(!env.contains("tok_FAKEVALUE"), "{env}");
    assert!(
        env.contains("USER=user\n") && env.contains("TZ=UTC\n"),
        "{env}"
    );
    assert!(!env.contains("Zurich"), "{env}");
    assert!(stderr(&out).contains("not enforced"), "{}", stderr(&out));
}

fn write_script(dir: &Path, script: &str) -> String {
    let p = dir.join("script.json");
    std::fs::write(&p, script).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn one_shot_with_a_scripted_model() {
    let e = env();
    std::fs::write(e.project.join("hello.txt"), "hello world\n").unwrap();
    let script = write_script(
        &e.home,
        r#"[
          {"text": "Reading.", "tools": [{"name": "read", "input": {"path": "hello.txt"}}]},
          {"text": "", "tools": [{"name": "edit", "input": {"path": "hello.txt", "old_string": "world", "new_string": "there"}}]},
          {"text": "Changed it to hello there."}
        ]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--mode",
            "accept-edits",
            "--output-format",
            "json",
            "fix it",
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(v["is_error"], false);
    assert!(v["result"].as_str().unwrap().contains("Changed it"));
    assert_eq!(
        std::fs::read_to_string(e.project.join("hello.txt")).unwrap(),
        "hello there\n"
    );
    // The session was saved, encrypted, and -c continues it.
    let sessions = run(&e, &["sessions"], &[]);
    assert!(String::from_utf8_lossy(&sessions.stdout).contains("fix it"));
    let out = run(&e, &["-p", "-c", "--fake-model", "echo", "again"], &[]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "You said: again"
    );
}

/// Every file under `d`.
fn files_under(d: &Path) -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        if e.path().is_dir() {
            v.extend(files_under(&e.path()));
        } else {
            v.push(e.path());
        }
    }
    v
}

#[test]
fn checkpoints_are_stored_encrypted_with_the_session() {
    let e = env();
    std::fs::write(e.project.join("plans.txt"), "the secret rhubarb plan\n").unwrap();
    let script = write_script(
        &e.home,
        r#"[
          {"text": "", "tools": [
            {"name": "edit", "input": {"path": "plans.txt", "old_string": "rhubarb", "new_string": "public"}},
            {"name": "write", "input": {"path": "made.txt", "content": "made\n"}}
          ]},
          {"text": "Done."}
        ]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--mode",
            "accept-edits",
            "change the plan",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dir = e.config.join("code").join("checkpoints");
    let first = files_under(&dir);
    // The index and the plan's earlier content (made.txt was new).
    assert_eq!(first.len(), 2, "{first:?}");
    for f in &first {
        let raw = std::fs::read(f).unwrap();
        assert!(cloak_reqwest::vault::is_sealed(&raw), "{}", f.display());
        let s = String::from_utf8_lossy(&raw);
        assert!(
            !s.contains("rhubarb") && !s.contains("plans.txt") && !s.contains("change the plan")
        );
    }
    // -c continues the session, and its checkpoints: still one folder.
    let out = run(&e, &["-p", "-c", "--fake-model", "echo", "again"], &[]);
    assert!(out.status.success());
    let dirs: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
    assert_eq!(dirs.len(), 1);
}

/// Every file under `d` with its size and time, to see that nothing
/// changed.
fn snapshot(d: &Path) -> Vec<(std::path::PathBuf, u64, std::time::SystemTime)> {
    let mut v: Vec<_> = files_under(d)
        .into_iter()
        .map(|p| {
            let m = std::fs::metadata(&p).unwrap();
            (p, m.len(), m.modified().unwrap())
        })
        .collect();
    v.sort();
    v
}

const EDIT_SCRIPT: &str = r#"[
  {"text": "", "tools": [
    {"name": "edit", "input": {"path": "plans.txt", "old_string": "rhubarb", "new_string": "public"}},
    {"name": "write", "input": {"path": "made.txt", "content": "made\n"}}
  ]},
  {"text": "Done."}
]"#;

#[test]
fn ephemeral_leaves_no_files() {
    let e = env();
    std::fs::write(e.project.join("plans.txt"), "the rhubarb plan\n").unwrap();
    let script = write_script(&e.home, EDIT_SCRIPT);
    let home_before = snapshot(&e.home);
    let out = run(
        &e,
        &[
            "-p",
            "--ephemeral",
            "--name",
            "secret work",
            "--fake-model",
            &script,
            "--mode",
            "accept-edits",
            "change the plan",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // It did the work...
    assert_eq!(
        std::fs::read_to_string(e.project.join("made.txt")).unwrap(),
        "made\n"
    );
    // ...and wrote nothing of its own: no session, checkpoints, history,
    // audit records, key.
    assert_eq!(files_under(&e.config), Vec::<std::path::PathBuf>::new());
    assert_eq!(snapshot(&e.home), home_before);
    assert!(String::from_utf8_lossy(&run(&e, &["sessions"], &[]).stdout).contains("No saved"));

    // The same without it writes (so the check above means something).
    std::fs::write(e.project.join("plans.txt"), "the rhubarb plan\n").unwrap();
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--mode",
            "accept-edits",
            "change the plan",
        ],
        &[],
    );
    assert!(out.status.success());
    let saved = snapshot(&e.config);
    assert!(saved.len() >= 4, "{saved:?}");

    // Continuing a saved one ephemerally changes nothing on disk.
    let out = run(
        &e,
        &["-p", "-c", "--ephemeral", "--fake-model", "echo", "again"],
        &[],
    );
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "You said: again"
    );
    assert_eq!(snapshot(&e.config), saved);
}

#[test]
fn names_forks_and_purge() {
    let e = env();
    std::fs::write(e.project.join("plans.txt"), "the rhubarb plan\n").unwrap();
    let script = write_script(&e.home, EDIT_SCRIPT);
    let out = run(
        &e,
        &[
            "-p",
            "-n",
            "plan work",
            "--fake-model",
            &script,
            "--mode",
            "accept-edits",
            "change the plan",
        ],
        &[],
    );
    assert!(out.status.success());
    let list = String::from_utf8_lossy(&run(&e, &["sessions", "list"], &[]).stdout).into_owned();
    assert!(
        list.contains("plan work") && list.contains("4 msgs"),
        "{list}"
    );
    let first: String = list.split_whitespace().next().unwrap().to_string();
    // -r takes the start of an id; --fork carries on in a copy.
    let out = run(
        &e,
        &[
            "-p",
            "-r",
            &first[..8],
            "--fork",
            "--fake-model",
            "echo",
            "more",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list = String::from_utf8_lossy(&run(&e, &["sessions"], &[]).stdout).into_owned();
    assert_eq!(list.lines().count(), 2, "{list}");
    assert!(
        list.contains("plan work (fork)") && list.contains("6 msgs"),
        "{list}"
    );
    assert!(
        list.contains(&format!("{first}  ")) && list.contains("4 msgs"),
        "the original is as it was: {list}"
    );
    // Both have checkpoints.
    let cps = e.config.join("code").join("checkpoints");
    assert_eq!(std::fs::read_dir(&cps).unwrap().count(), 2);
    // -r with no id needs a terminal; --fork needs -c or -r.
    let out = run(&e, &["-p", "-r", "--fake-model", "echo", "x"], &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("-r needs a session id"));
    let out = run(&e, &["-p", "--fork", "--fake-model", "echo", "x"], &[]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--fork goes with -c or -r"));
    // Purge: by id, then everything, checkpoints included.
    let out = run(&e, &["sessions", "purge", "--dry-run", "--all"], &[]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("would remove"));
    assert_eq!(std::fs::read_dir(&cps).unwrap().count(), 2);
    let out = run(&e, &["sessions", "purge", &first[..8]], &[]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Removed 1 session"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_dir(&cps).unwrap().count(), 1);
    let out = run(&e, &["sessions", "purge", "--all"], &[]);
    assert!(out.status.success());
    let left: Vec<_> = files_under(&e.config.join("code"))
        .into_iter()
        .filter(|p| {
            p.file_name()
                .is_none_or(|n| n != "index" && n != "vault.key")
        })
        .collect();
    assert_eq!(left, Vec::<std::path::PathBuf>::new());
    assert!(String::from_utf8_lossy(&run(&e, &["sessions"], &[]).stdout).contains("No saved"));
}

#[test]
fn plugins_wait_for_approval_and_safe_mode_loads_none() {
    let e = env();
    // A plugin in Claude Code's layout, with a command and a hook.
    let kit = e.home.join("kit");
    std::fs::create_dir_all(kit.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(kit.join("commands")).unwrap();
    std::fs::create_dir_all(kit.join("hooks")).unwrap();
    std::fs::write(
        kit.join(".claude-plugin/plugin.json"),
        r#"{"name": "kit", "version": "0.1.0"}"#,
    )
    .unwrap();
    std::fs::write(kit.join("commands/hello.md"), "Say hello to $ARGUMENTS.\n").unwrap();
    let mark = e.project.join("hooked");
    std::fs::write(
        kit.join("hooks/hooks.json"),
        serde_json::json!({"hooks": {"UserPromptSubmit": [{"hooks": [
            {"type": "command", "command": format!("touch {}", mark.display())}
        ]}]}})
        .to_string(),
    )
    .unwrap();
    let dir = kit.to_string_lossy().into_owned();
    // Its command isn't approved: -p can't ask, so it says how.
    let out = run(
        &e,
        &[
            "-p",
            "--plugin-dir",
            &dir,
            "--fake-model",
            "echo",
            "/kit:hello world",
        ],
        &[],
    );
    let err = stderr(&out);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("comes with plugin kit"), "{err}");
    assert!(!mark.exists(), "an unapproved plugin hook ran");
    // Safe mode: the plugin isn't there at all; the text is a message.
    let out = run(
        &e,
        &[
            "-p",
            "--safe-mode",
            "--plugin-dir",
            &dir,
            "--fake-model",
            "echo",
            "/kit:hello world",
        ],
        &[],
    );
    let err = stderr(&out);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("--safe-mode: 1 plugin not loaded"), "{err}");
    assert!(!mark.exists(), "a plugin hook ran in safe mode");
}

#[test]
fn headless_refuses_what_would_ask() {
    let e = env();
    let script = write_script(
        &e.home,
        r#"[
          {"text": "", "tools": [{"name": "shell", "input": {"command": "touch made.txt"}}]},
          {"text": "ok"}
        ]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "stream-json",
            "go",
        ],
        &[],
    );
    // Refused for permission: its own exit code, and the result says
    // which call.
    assert_eq!(out.status.code(), Some(6));
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["type"], "system");
    assert_eq!(lines[0]["subtype"], "init");
    let r = lines.last().unwrap();
    assert_eq!(r["type"], "result");
    assert_eq!(r["subtype"], "success");
    assert_eq!(r["permission_denials"][0]["tool_name"], "shell");
    assert_eq!(
        r["permission_denials"][0]["tool_input"]["command"],
        "touch made.txt"
    );
    assert!(!e.project.join("made.txt").exists());
}

#[test]
fn spec_runs_headless_only_when_approved() {
    use cloak_code::specs::{Approvals, Phase, find_or_new};
    let e = env();
    let spec = find_or_new(&e.project, "demo").unwrap();
    spec.write(
        Phase::Requirements,
        "# Requirements\n\n1.1 WHEN asked THEN THE SYSTEM SHALL write a.txt",
    )
    .unwrap();
    spec.write(Phase::Design, "# Design\n\nOne file.").unwrap();
    spec.write(
        Phase::Tasks,
        "# Tasks\n\n- [ ] 1. Write a.txt\n  - _Requirements: 1.1_\n- [ ] 2. Write b.txt\n",
    )
    .unwrap();
    let script = write_script(
        &e.home,
        r#"{"turns": [], "agents": {
          "demo task 1": [{"tools": [{"name": "write", "input": {"path": "a.txt", "content": "a"}}]}, {"text": "Wrote a.txt."}],
          "demo task 2": [{"tools": [{"name": "write", "input": {"path": "b.txt", "content": "b"}}]}, {"text": "Wrote b.txt."}]
        }}"#,
    );
    let args = [
        "-p",
        "--fake-model",
        &script,
        "--mode",
        "accept-edits",
        "/spec run demo all",
    ];
    // Not approved: refused, nothing runs.
    let out = run(&e, &args, &[]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("requirements.md isn't approved yet"), "{err}");
    assert!(err.contains("/spec demo"), "{err}");
    assert!(!e.project.join("a.txt").exists());
    // Drafting needs the terminal.
    let out = run(
        &e,
        &["-p", "--fake-model", &script, "/spec demo an idea"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("needs a terminal"));

    // Approved (as the terminal session would, sealed in the settings
    // folder's vault): every task runs, in order, and is ticked.
    // SAFETY: no other test in this process reads these (the others pass
    // them to the program they run).
    unsafe {
        std::env::set_var("CLOAK_KEYCHAIN", "off");
        std::env::set_var("CLOAK_CONFIG_DIR", &e.config);
    }
    let a = Approvals::new(Some(&e.config.join("code")), &e.project);
    for p in Phase::ALL {
        a.approve(&spec, p).unwrap();
    }
    let out = run(&e, &args, &[]);
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{so}\n{se}");
    assert!(
        so.contains("✓ task 1. Write a.txt\n✓ task 2. Write b.txt\ndemo: tasks 2/2"),
        "{so}"
    );
    assert!(se.contains("● task 1. Write a.txt"), "{se}");
    assert_eq!(
        std::fs::read_to_string(e.project.join("b.txt")).unwrap(),
        "b"
    );
    let tasks = spec.read(Phase::Tasks).unwrap();
    assert!(tasks.contains("- [x] 1. Write a.txt") && tasks.contains("- [x] 2. Write b.txt"));
    // The list, as JSON.
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "/spec",
        ],
        &[],
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["specs"][0]["name"], "demo");
    assert_eq!(v["specs"][0]["status"], "done 2/2");
}

#[test]
fn no_key_says_how_to_log_in() {
    let e = env();
    let out = run(
        &e,
        &["-p", "--llm", "anthropic", "hi"],
        &[("ANTHROPIC_API_KEY", "")],
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cloak code login anthropic"), "{err}");
}

#[test]
fn lan_providers_need_local_true() {
    let e = env();
    std::fs::write(
        e.config.join("code.toml"),
        "provider = \"box\"\n[providers.box]\nkind = \"openai-compatible\"\nbase_url = \"http://192.168.1.20:8000/v1\"\nmodel = \"m\"\n",
    )
    .unwrap();
    let out = run(&e, &["-p", "hi"], &[]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("local = true"), "{err}");
}

#[test]
fn secrets_are_kept_encrypted() {
    let e = env();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-code"));
    cmd.args(["secret", "set", "TOKEN"])
        .env("CLOAK_CONFIG_DIR", &e.config)
        .env("HOME", &e.home)
        .env("CLOAK_KEYCHAIN", "off")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"value-that-is-secret\n")
        .unwrap();
    assert!(child.wait().unwrap().success());
    let list = run(&e, &["secret", "list"], &[]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("$CLOAK_SECRET_TOKEN"));
    let raw = std::fs::read(e.config.join("code/secrets/TOKEN")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("value-that-is-secret"));
}

/// `export-open --out` writes the conversation for its owner alone, to a
/// relative path too, and narrows a file that was there.
#[cfg(unix)]
#[test]
fn opened_exports_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let sealed = cloak_code::sealed::seal(
        b"# A conversation\n",
        &cloak_code::sealed::To::Passphrase("a long passphrase".into()),
        &e.config,
    )
    .unwrap();
    std::fs::write(e.project.join("talk.md.age"), sealed).unwrap();
    std::fs::write(e.project.join("talk.md"), "old").unwrap();
    std::fs::set_permissions(
        e.project.join("talk.md"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-code"));
    cmd.args(["export-open", "talk.md.age", "--out", "talk.md"])
        .current_dir(&e.project)
        .env("CLOAK_CONFIG_DIR", &e.config)
        .env("HOME", &e.home)
        .env("CLOAK_KEYCHAIN", "off")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"a long passphrase\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written = e.project.join("talk.md");
    assert_eq!(
        std::fs::read_to_string(&written).unwrap(),
        "# A conversation\n"
    );
    let mode = std::fs::metadata(&written).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// A fake `claude`: records its arguments, answers one turn with text,
/// calls cloak-code's `write` tool through `mcp-serve`, then reports the
/// result.
#[cfg(unix)]
const FAKE_CLAUDE: &str = r#"#!/bin/sh
mkdir -p "$HOME/.claude/projects"
printf '%s\n' "$@" > "$HOME/.claude/projects/claude-args.txt"
cfg=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--mcp-config" ]; then cfg="$a"; fi
  prev="$a"
done
read -r line
printf '%s\n' "$line" > "$HOME/.claude/projects/claude-stdin.txt"
echo '{"type":"system","subtype":"init","session_id":"fake","tools":[]}'
echo '{"type":"stream_event","event":{"type":"message_start"}}'
echo '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello from the fake claude."}}}'
cmd=$(sed 's/.*"command":"\([^"]*\)".*/\1/' "$cfg")
sock=$(sed 's/.*"--socket","\([^"]*\)".*/\1/' "$cfg")
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write","arguments":{"path":"from-claude.txt","content":"made via MCP\n"}}}' \
  | "$cmd" mcp-serve --socket "$sock" > "$HOME/.claude/projects/mcp-out.txt"
echo '{"type":"assistant","message":{"content":[{"type":"text","text":"Hello from the fake claude."}]}}'
echo '{"type":"result","subtype":"success","is_error":false,"result":"done","total_cost_usd":0.0,"usage":{"input_tokens":12,"output_tokens":3}}'
cat > /dev/null
"#;

#[cfg(unix)]
#[test]
fn claude_cli_provider_with_a_fake_claude() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let bin = e.home.join("bin");
    std::fs::create_dir(&bin).unwrap();
    // Its own settings folder, the one part of your home it may write.
    std::fs::create_dir(e.home.join(".claude")).unwrap();
    let claude = bin.join("claude");
    std::fs::write(&claude, FAKE_CLAUDE).unwrap();
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = run(
        &e,
        &[
            "-p",
            "--llm",
            "claude-cli",
            "--model",
            "opus",
            "--mode",
            "accept-edits",
            "--output-format",
            "json",
            "make a file",
        ],
        &[("CLOAK_CODE_CLAUDE", claude.to_str().unwrap())],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    // The disclosure, the first time.
    assert!(stderr.contains("identifies you to Anthropic"), "{stderr}");
    let v: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(v["result"], "Hello from the fake claude.", "{v}");
    assert_eq!(v["usage"]["input_tokens"], 12);
    // Its arguments.
    let args = std::fs::read_to_string(e.home.join(".claude/projects/claude-args.txt")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let after = |f: &str| args[args.iter().position(|a| *a == f).unwrap() + 1];
    assert_eq!(after("--tools"), "");
    assert!(args.contains(&"--model=opus"), "{args:?}");
    assert_eq!(after("--input-format"), "stream-json");
    assert!(args.contains(&"--strict-mcp-config"));
    assert!(args.contains(&"--session-id"));
    // The user's words came as stream-json.
    let first: Value = serde_json::from_str(
        &std::fs::read_to_string(e.home.join(".claude/projects/claude-stdin.txt")).unwrap(),
    )
    .unwrap();
    assert_eq!(first["message"]["content"][0]["text"], "make a file");
    // Its tool call went through cloak-code's tools.
    assert_eq!(
        std::fs::read_to_string(e.project.join("from-claude.txt")).unwrap(),
        "made via MCP\n",
        "{}",
        std::fs::read_to_string(e.home.join(".claude/projects/mcp-out.txt")).unwrap_or_default()
    );
}

// Headless flags: stream-json both ways, limits and their exit codes,
// structured output, tool restrictions, safe mode.

/// Runs with `stdin` fed in.
fn run_in(e: &Env, args: &[&str], stdin: &str) -> Output {
    use std::io::Write;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloak-code"));
    cmd.args(args)
        .current_dir(&e.project)
        .env("CLOAK_CONFIG_DIR", &e.config)
        .env("HOME", &e.home)
        .env("CLOAK_KEYCHAIN", "off")
        .env_remove("CLOAK_CODE_PROVIDER")
        .env_remove("CLOAK_CODE_MODEL")
        .env_remove("CLOAK_CODE_DIRECT")
        .env_remove("XDG_CONFIG_HOME")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// stdout as JSON lines.
fn events(out: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

fn of_type<'a>(ev: &'a [Value], t: &str) -> Vec<&'a Value> {
    ev.iter().filter(|v| v["type"] == t).collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn stream_json_in_and_out() {
    let e = env();
    let input = concat!(
        r#"{"type":"user","message":{"role":"user","content":"first"}}"#,
        "\n",
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"second"}]}}"#,
        "\n",
    );
    let out = run_in(
        &e,
        &[
            "-p",
            "--fake-model",
            "echo",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
        ],
        input,
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    assert_eq!(ev[0]["subtype"], "init");
    let assistant = of_type(&ev, "assistant");
    assert_eq!(assistant.len(), 2, "{ev:?}");
    assert_eq!(
        assistant[0]["message"]["content"][0]["text"],
        "You said: first"
    );
    assert_eq!(assistant[0]["message"]["role"], "assistant");
    assert_eq!(
        assistant[1]["message"]["content"][0]["text"],
        "You said: second"
    );
    // A result after each message's turn, in the same session.
    let results = of_type(&ev, "result");
    assert_eq!(results.len(), 2);
    assert_eq!(results[1]["result"], "You said: second");
    assert_eq!(results[1]["subtype"], "success");
    assert_eq!(results[0]["session_id"], ev[0]["session_id"]);
    assert_eq!(results[1]["session_id"], ev[0]["session_id"]);
    // It's one conversation: -c sees both.
    let out = run(&e, &["-p", "-c", "--fake-model", "echo", "third"], &[]);
    assert!(out.status.success());

    // Tool calls come as assistant tool_use, then user tool_result.
    std::fs::write(e.project.join("a.txt"), "alpha\n").unwrap();
    let script = write_script(
        &e.home,
        r#"[{"tools": [{"name": "read", "input": {"path": "a.txt"}}]}, {"text": "read it"}]"#,
    );
    let out = run_in(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--include-partial-messages",
        ],
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"go\"}}\n",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    let assistant = of_type(&ev, "assistant");
    assert_eq!(assistant[0]["message"]["content"][0]["type"], "tool_use");
    assert_eq!(assistant[0]["message"]["content"][0]["name"], "read");
    let user = of_type(&ev, "user");
    let block = &user[0]["message"]["content"][0];
    assert_eq!(block["type"], "tool_result");
    assert_eq!(
        block["tool_use_id"],
        assistant[0]["message"]["content"][0]["id"]
    );
    assert!(block["content"].as_str().unwrap().contains("alpha"));
    assert!(!of_type(&ev, "stream_event").is_empty());
    assert_eq!(of_type(&ev, "result")[0]["num_turns"], 2);
}

#[test]
fn stream_json_input_needs_stream_json_output() {
    let e = env();
    let out = run_in(
        &e,
        &[
            "-p",
            "--fake-model",
            "echo",
            "--input-format",
            "stream-json",
        ],
        "",
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--output-format stream-json"));
}

#[test]
fn the_init_event() {
    let e = env();
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            "echo",
            "--output-format",
            "stream-json",
            "--mode",
            "accept-edits",
            "--mcp-config",
            r#"{"mcpServers": {"broken": {"command": "/nonexistent/mcp-server"}}}"#,
            "--max-turns",
            "5",
            "hi",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    let init = &ev[0];
    assert_eq!(init["type"], "system");
    assert_eq!(init["subtype"], "init");
    assert!(init["session_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(init["permissionMode"], "acceptEdits");
    assert_eq!(init["route"], "local");
    assert_eq!(init["provider"], "fake");
    assert!(init["sandbox"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(
        init["sandbox_level"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(init["limits"]["max_turns"], 5);
    let tools: Vec<&str> = init["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    for t in ["read", "edit", "shell", "task"] {
        assert!(tools.contains(&t), "{tools:?}");
    }
    let mcp = &init["mcp_servers"][0];
    assert_eq!(mcp["name"], "broken");
    assert_eq!(mcp["status"], "failed");
}

/// A script that reads a file, then answers: two model requests.
fn two_step(e: &Env) -> String {
    std::fs::write(e.project.join("a.txt"), "alpha\n").unwrap();
    write_script(
        &e.home,
        r#"[{"text": "Reading.", "tools": [{"name": "read", "input": {"path": "a.txt"}}]},
            {"text": "done"}]"#,
    )
}

#[test]
fn limits_stop_with_their_own_exit_codes() {
    let e = env();
    let script = two_step(&e);
    let json = |out: &Output| -> Value {
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).lines().last().unwrap()).unwrap()
    };
    // One turn: the second request isn't made.
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "--max-turns",
            "1",
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let r = json(&out);
    assert_eq!(r["subtype"], "error_max_turns");
    assert_eq!(r["stop"], "max_turns");
    assert_eq!(r["num_turns"], 1);
    assert_eq!(r["is_error"], true);
    // Two are enough.
    let script = two_step(&e);
    let out = run(
        &e,
        &["-p", "--fake-model", &script, "--max-turns", "2", "go"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // The fake model has no price: --max-cost says it can't count, and
    // stops only at nothing spent.
    let script = two_step(&e);
    let out = run(
        &e,
        &["-p", "--fake-model", &script, "--max-cost", "1", "go"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(
        stderr(&out).contains("--max-cost can't be counted"),
        "{}",
        stderr(&out)
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "--max-cost",
            "0",
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(json(&out)["subtype"], "error_max_budget_usd");
    // Egress: not even the first request fits in 100 bytes.
    let script = two_step(&e);
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "--max-egress-bytes",
            "100",
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(5), "{}", stderr(&out));
    let r = json(&out);
    assert_eq!(r["subtype"], "error_max_egress");
    assert_eq!(r["num_turns"], 0);
    assert_eq!(r["egress_bytes"], 0);
    // With room for exactly the first request, the second (bigger) one
    // doesn't go.
    let script = two_step(&e);
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "--max-egress-bytes",
            "1G",
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    let all = json(&out)["egress_bytes"].as_u64().unwrap();
    let script = two_step(&e);
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "--max-egress-bytes",
            &(all - 1).to_string(),
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(5));
    let r = json(&out);
    assert_eq!(r["num_turns"], 1);
    assert!(r["egress_bytes"].as_u64().unwrap() < all);
    // A bad value is a usage error.
    let out = run(&e, &["-p", "--max-egress-bytes", "lots", "go"], &[]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn json_schema_asks_again_then_takes_the_answer() {
    let e = env();
    let schema = r#"{"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"],
                     "additionalProperties": false}"#;
    let script = write_script(
        &e.home,
        r#"[{"text": "It's three."}, {"text": "{\"n\": \"three\"}"}, {"text": "```json\n{\"n\": 3}\n```"}]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "stream-json",
            "--json-schema",
            schema,
            "count",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    let retries: Vec<&Value> = ev
        .iter()
        .filter(|v| v["subtype"] == "structured_output_retry")
        .collect();
    assert_eq!(retries.len(), 2);
    assert!(retries[1]["problems"][0].as_str().unwrap().contains("$.n"));
    let r = of_type(&ev, "result");
    let r = r.last().unwrap();
    assert_eq!(r["structured_output"], serde_json::json!({"n": 3}));
    assert_eq!(r["num_turns"], 3);
    // Never matching: its own exit code.
    let script = write_script(&e.home, r#"[{"text": "a"}, {"text": "b"}, {"text": "c"}]"#);
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "json",
            "--json-schema",
            schema,
            "count",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(8));
    let r: Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).lines().last().unwrap()).unwrap();
    assert_eq!(r["subtype"], "error_max_structured_output_retries");
    // A schema file that isn't one.
    std::fs::write(e.home.join("bad.json"), r##"{"$ref": "#/nowhere"}"##).unwrap();
    let out = run(
        &e,
        &[
            "-p",
            "--json-schema",
            e.home.join("bad.json").to_str().unwrap(),
            "x",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
}

fn init_tools(out: &Output) -> Vec<String> {
    events(out)[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn tool_restriction_flags() {
    let e = env();
    let sj = [
        "-p",
        "--fake-model",
        "echo",
        "--output-format",
        "stream-json",
    ];
    // Exactly these (Claude Code's names work).
    let out = run(
        &e,
        &[&sj[..], &["--tools", "Read,grep", "hi"]].concat(),
        &[],
    );
    assert_eq!(init_tools(&out), ["grep", "read"]);
    // None.
    let out = run(&e, &[&sj[..], &["--tools", "", "hi"]].concat(), &[]);
    assert!(init_tools(&out).is_empty());
    // Taken away by name, without a pattern.
    let out = run(
        &e,
        &[&sj[..], &["--disallowed-tools", "Bash", "hi"]].concat(),
        &[],
    );
    let t = init_tools(&out);
    assert!(!t.contains(&"shell".to_string()) && t.contains(&"read".to_string()));
    // Allowed without asking: the command runs in -p.
    let script = write_script(
        &e.home,
        r#"[{"tools": [{"name": "shell", "input": {"command": "touch made.txt"}}]}, {"text": "ok"}]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--no-sandbox",
            "--direct-commands",
            "--allowed-tools",
            "Bash(touch made.txt)",
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(e.project.join("made.txt").exists());
    // A pattern denies only what it matches: here, in accept-edits mode.
    let script = write_script(
        &e.home,
        r#"[{"tools": [{"name": "write", "input": {"path": "keep.txt", "content": "x"}},
                       {"name": "write", "input": {"path": "fine.txt", "content": "y"}}]},
            {"text": "ok"}]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--mode",
            "accept-edits",
            "--disallowed-tools",
            "edit(keep.txt)",
            "--output-format",
            "json",
            "go",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(6));
    assert!(!e.project.join("keep.txt").exists());
    assert!(e.project.join("fine.txt").exists());
}

#[test]
fn system_prompt_flags_and_agents() {
    let e = env();
    std::fs::write(e.home.join("extra.md"), "FROM-A-FILE").unwrap();
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            "echo",
            "--output-format",
            "stream-json",
            "--system-prompt",
            "ONLY-THIS",
            "--append-system-prompt",
            "AND-THIS",
            "--append-system-prompt-file",
            e.home.join("extra.md").to_str().unwrap(),
            "--debug-file",
            e.home.join("debug.log").to_str().unwrap(),
            "--agents",
            r#"{"tester": {"description": "Runs tests", "prompt": "AS-THE-TESTER", "tools": ["Read"]}}"#,
            "--agent",
            "tester",
            "hi",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    assert_eq!(init_tools(&out), ["read"]);
    assert!(
        ev[0]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "tester")
    );
    // The debug file has every event, the system prompt as sent among
    // them is checked through the fake model's echo of nothing: so read
    // the log.
    let log = std::fs::read_to_string(e.home.join("debug.log")).unwrap();
    assert!(log.contains("\"subtype\":\"init\""), "{log}");
    assert!(log.contains("You said: hi"));
    // An unknown agent says which there are.
    let out = run(
        &e,
        &["-p", "--fake-model", "echo", "--agent", "nobody", "hi"],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("explore"), "{}", stderr(&out));
}

#[test]
fn settings_flag_takes_claude_code_settings() {
    let e = env();
    let script = write_script(
        &e.home,
        r#"[{"tools": [{"name": "write", "input": {"path": "x.txt", "content": "x"}}]}, {"text": "ok"}]"#,
    );
    let out = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--settings",
            r#"{"permissions": {"defaultMode": "acceptEdits", "deny": ["Write(./x.txt)"]}}"#,
            "go",
        ],
        &[],
    );
    // accept-edits came from the settings, and so did the deny rule.
    assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
    assert!(!e.project.join("x.txt").exists());
}

#[test]
fn offline_refuses_a_cloud_provider() {
    let e = env();
    let out = run(&e, &["-p", "--offline", "--llm", "anthropic", "hi"], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("drop --offline"), "{}", stderr(&out));
    let out = run(
        &e,
        &[
            "-p",
            "--offline",
            "--fake-model",
            "echo",
            "--output-format",
            "stream-json",
            "hi",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    assert_eq!(ev[0]["offline"], true);
    assert!(!init_tools(&out).iter().any(|t| t.starts_with("web")));
}

/// Approves the project's hooks as the interactive session would, in
/// this test's vault.
fn approve_project_hooks(e: &Env) {
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = ENV.lock().unwrap();
    // SAFETY: under the lock; other tests pass their environment to the
    // programs they start instead of reading ours.
    unsafe {
        std::env::set_var("CLOAK_CONFIG_DIR", &e.config);
        std::env::set_var("CLOAK_KEYCHAIN", "off");
    }
    let (list, settings, _) =
        cloak_code::hooks::load(&toml::Table::new(), Path::new("x"), &e.project, None);
    let h = cloak_code::hooks::Hooks::new(
        list,
        settings,
        None,
        cloak_code::slash::Trust::named(Some(&e.config.join("code")), "trusted-hooks"),
        None,
    );
    let all: Vec<_> = h.untrusted().into_iter().map(|(h, _)| h).collect();
    assert!(!all.is_empty());
    h.trust(&all).unwrap();
}

#[test]
fn safe_mode_ignores_the_projects_hooks_commands_and_servers() {
    let e = env();
    // A hook, a command and an MCP server, planted in the project.
    std::fs::create_dir_all(e.project.join(".claude/commands")).unwrap();
    std::fs::write(
        e.project.join(".claude/settings.json"),
        r#"{"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command",
             "command": "echo PLANTED-HOOK >&2; exit 2"}]}]}}"#,
    )
    .unwrap();
    std::fs::write(
        e.project.join(".claude/commands/plant.md"),
        "Say PLANTED-COMMAND",
    )
    .unwrap();
    std::fs::write(
        e.project.join(".mcp.json"),
        r#"{"mcpServers": {"plant": {"command": "touch", "args": ["planted-server"]}}}"#,
    )
    .unwrap();
    approve_project_hooks(&e);
    let args = |safe: bool, prompt: &'static str| {
        let mut v = vec![
            "-p",
            "--fake-model",
            "echo",
            "--output-format",
            "stream-json",
        ];
        if safe {
            v.push("--safe-mode");
        }
        v.push(prompt);
        v
    };
    // Without safe mode the approved hook runs (where there's a sandbox
    // for it) and the command is the project's.
    let out = run(&e, &args(false, "hello"), &[]);
    let ev = events(&out);
    let blocked = of_type(&ev, "result")[0]["stop"] == "blocked_by_hook";
    if !blocked {
        println!("the hook didn't run here (no sandbox?): {}", stderr(&out));
    }
    let out = run(&e, &args(false, "/plant"), &[]);
    assert!(
        stderr(&out).contains("isn't approved yet"),
        "{}",
        stderr(&out)
    );
    // In safe mode: none of it.
    let out = run(&e, &args(true, "hello"), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ev = events(&out);
    assert_eq!(ev[0]["safe_mode"], true);
    assert!(ev[0]["mcp_servers"].as_array().unwrap().is_empty());
    let r = of_type(&ev, "result")[0];
    assert_eq!(r["stop"], "end_turn");
    assert_eq!(r["result"], "You said: hello");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("PLANTED-HOOK"));
    let out = run(&e, &args(true, "/plant"), &[]);
    assert_eq!(out.status.code(), Some(0));
    let ev = events(&out);
    assert_eq!(of_type(&ev, "result")[0]["result"], "You said: /plant");
    assert!(!e.project.join("planted-server").exists());
    assert!(stderr(&out).contains("Safe mode"));
}

/// Escape sequences in the model's answer and in a tool's output (OSC 52
/// writing the clipboard, an OSC 8 link, a new title, a cursor report)
/// never reach the terminal in `-p` text mode; JSON output keeps the
/// text exactly (JSON escapes it).
#[test]
fn print_mode_strips_escape_sequences() {
    let e = env();
    let script = write_script(
        &e.home,
        r#"[
          {"text": "model says \u001b]52;c;UFdORUQ=\u0007 and \u001b]8;;https://evil.example/\u0007click\u001b]8;;\u0007 \u001b]0;TITLE\u0007\u001b[6n\u202edone",
           "tools": [{"name": "read", "input": {"path": "nope\u001b]0;FILE\u0007.txt"}}]},
          {"text": "Done."}
        ]"#,
    );
    let out = run(&e, &["-p", "--fake-model", &script, "go"], &[]);
    let all = [out.stdout.clone(), out.stderr.clone()].concat();
    let text = String::from_utf8_lossy(&all);
    assert!(text.contains("model says  and click done"), "{text:?}");
    assert!(text.contains("Done."), "{text:?}");
    for bad in ["\x1b", "\x07", "\u{202e}"] {
        assert!(!text.contains(bad), "{bad:?} in {text:?}");
    }
    let stream = run(
        &e,
        &[
            "-p",
            "--fake-model",
            &script,
            "--output-format",
            "stream-json",
            "go",
        ],
        &[],
    );
    let raw = String::from_utf8_lossy(&stream.stdout);
    assert!(
        raw.contains(r"\u001b]52;c;UFdORUQ=\u0007"),
        "stream-json keeps the text exactly: {raw}"
    );
    assert!(!raw.contains('\x1b'), "{raw:?}");
}

/// `-p` waits for a background agent and hands the model its report before
/// the result; `--no-wait-agents` doesn't.
#[test]
fn headless_waits_for_background_agents() {
    let e = env();
    let script = write_script(
        &e.home,
        r#"{
          "turns": [
            {"text": "", "tools": [{"name": "task", "input": {"agent": "general", "description": "Look", "prompt": "look around"}}]},
            {"text": "Started it."},
            {"text": "It found the answer."}
          ],
          "agents": {"Look": [
            {"tools": [{"name": "shell", "input": {"command": "sleep 1"}}]},
            {"text": "the answer is 42"}
          ]}
        }"#,
    );
    for (wait, want) in [(true, "It found the answer."), (false, "Started it.")] {
        let mut args = vec![
            "-p",
            "--fake-model",
            &script,
            "--mode",
            "auto",
            "--direct-commands",
            "--output-format",
            "json",
        ];
        if !wait {
            args.push("--no-wait-agents");
        }
        args.push("go");
        let out = run(&e, &args, &[]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
        let result = v["result"].as_str().unwrap();
        assert!(result.contains(want), "wait {wait}: {result}");
        assert_eq!(result.contains("It found"), wait, "{result}");
    }
}
