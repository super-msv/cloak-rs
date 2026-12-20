//! Hooks in the real sandbox: the project read-only unless a hook may
//! write, no network, the project's folder in the environment. Skips
//! (saying so) where this machine allows no sandbox.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

use cloak_code::hooks::{self, Event, Hooks, Runner};
use cloak_code::sandbox::{Level, Net, Policy, Sandbox};
use cloak_code::slash::Trust;
use serde_json::json;
use tokio_util::sync::CancellationToken;

fn hooks(root: &Path, scratch: &Path, toml_text: &str) -> Option<Hooks> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_cloak-code"));
    let policy = Policy::new(root, vec![], Net::None);
    let level = Sandbox::detect_with(policy.clone(), exe.clone())
        .level()
        .clone();
    if let Level::Off(why) = &level {
        println!("skipped: no sandbox here ({why})");
        return None;
    }
    let table: toml::Table = toml::from_str(toml_text).unwrap();
    let t = table["hooks"].as_table().unwrap().clone();
    let (list, settings, warnings) = hooks::load(&t, &root.join("code.toml"), root, None);
    assert!(warnings.is_empty(), "{warnings:?}");
    let runner = Runner {
        root: root.to_path_buf(),
        policy: Some(policy),
        level,
        exe,
        scratch: scratch.to_path_buf(),
        net: None,
    };
    Some(Hooks::new(
        list,
        settings,
        Some(runner),
        Trust::named(None, "trusted-hooks"),
        None,
    ))
}

#[tokio::test]
async fn hooks_run_sandboxed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("proj")).unwrap();
    let root = dir.path().join("proj").canonicalize().unwrap();
    std::fs::write(root.join("a.txt"), "x").unwrap();
    let scratch = dir.path().join("scratch");
    let Some(h) = hooks(
        &root,
        &scratch,
        r#"
[hooks]
[[hooks.PreToolUse]]
name = "reader"
command = '''input=$(cat); echo "$input" | grep -q '"hook_event_name":"PreToolUse"' && echo saw-input >&2; cat "$CLAUDE_PROJECT_DIR/a.txt" >&2; touch "$CLOAK_PROJECT_DIR/nope" 2>/dev/null && echo WROTE >&2; exit 2'''
[[hooks.PostToolUse]]
name = "writer"
write = true
command = '''touch "$CLOAK_PROJECT_DIR/made" && echo '{"hookSpecificOutput":{"additionalContext":"made it"}}' '''
"#,
    ) else {
        return;
    };
    let cancel = CancellationToken::new();
    let fields = json!({"tool_name": "Bash", "tool_input": {"command": "ls"}});
    let o = h
        .fire(Event::PreToolUse, "shell", fields.clone(), &cancel)
        .await;
    let runs = h.last_runs();
    let i = h.list().iter().position(|k| k.name == "reader").unwrap();
    let last = runs[i].as_ref().unwrap();
    assert_eq!(last.result, "blocked (exit 2)", "{last:?} {o:?}");
    // stderr is the reason: it read its input and the project, and
    // couldn't write there.
    let why = o.block.unwrap();
    assert!(why.contains("saw-input") && why.contains('x'), "{why}");
    assert!(!why.contains("WROTE"), "{why}");
    assert!(!root.join("nope").exists(), "a hook wrote the project");
    // A hook allowed to write can.
    let o = h.fire(Event::PostToolUse, "shell", fields, &cancel).await;
    assert!(root.join("made").exists(), "{o:?}");
    assert_eq!(o.context, ["made it"]);
}

#[tokio::test]
async fn a_hook_sees_no_network_and_a_readonly_project() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("proj")).unwrap();
    let root = dir.path().join("proj").canonicalize().unwrap();
    std::fs::write(root.join("a.txt"), "hello").unwrap();
    let Some(h) = hooks(
        &root,
        &dir.path().join("scratch"),
        r#"
[hooks]
[[hooks.UserPromptSubmit]]
command = '''cat "$CLAUDE_PROJECT_DIR/a.txt"; echo " $(cat /proc/net/dev | grep -c :)"; (echo x > "$CLOAK_PROJECT_DIR/a.txt") 2>/dev/null && echo " wrote"; true'''
"#,
    ) else {
        return;
    };
    let o = h
        .fire(
            Event::UserPromptSubmit,
            "",
            json!({"prompt": "hi"}),
            &CancellationToken::new(),
        )
        .await;
    let ctx = o.context.join("");
    assert!(ctx.starts_with("hello"), "{o:?}");
    assert!(!ctx.contains("wrote"), "{ctx}");
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "hello"
    );
    // Only loopback, in the full sandbox.
    if ctx.contains(' ') {
        let n: String = ctx.split_whitespace().nth(1).unwrap_or("").to_string();
        assert!(n == "1" || n.is_empty(), "{ctx}");
    }
}
