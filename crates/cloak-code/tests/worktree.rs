//! Worktrees (`--worktree`, `isolation: worktree`) and overlay rewind
//! (`[sandbox] overlay`), for real: git repositories in temporary
//! folders, the `cloak-code` binary as the sandbox helper. The sandbox
//! parts skip (saying so) where this machine allows no full sandbox.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

use cloak_code::worktree::{self, Finish};

/// `git` for setting up a test: plain, with an identity.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A repository with one commit; its folder, links resolved.
fn repo() -> (tempfile::TempDir, PathBuf) {
    // Not under /tmp: the sandbox shows a private one there.
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = d.path().canonicalize().unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    std::fs::write(root.join("a.txt"), "one\n").unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "fn x() {}\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "first"]);
    (d, root)
}

#[test]
fn made_removed_when_unchanged_kept_when_changed() {
    let (_d, root) = repo();
    // From a subfolder: the session starts in the same subfolder of it.
    let (wt, at) = worktree::create(&root.join("src"), Some("fix")).unwrap();
    assert!(wt.created);
    assert_eq!(wt.path, root.join(".cloak/worktrees/fix"));
    assert_eq!(wt.branch, "worktree-fix");
    assert_eq!(at, wt.path.join("src"));
    assert_eq!(
        std::fs::read_to_string(wt.path.join("a.txt")).unwrap(),
        "one\n"
    );
    // The main tree's status stays clean: the folder ignores itself.
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    // Nothing changed: removed, branch and all.
    assert_eq!(wt.finish_unchanged().unwrap(), Finish::Removed);
    assert!(!wt.path.exists());
    assert_eq!(git(&root, &["branch", "--list", "worktree-fix"]), "");

    // A new file: kept.
    let (wt, _) = worktree::create(&root, None).unwrap();
    let name = wt.path.strip_prefix(root.join(".cloak/worktrees")).unwrap();
    assert!(
        name.to_str().unwrap().starts_with("wt-"),
        "{}",
        wt.path.display()
    );
    std::fs::write(wt.path.join("new.txt"), "x\n").unwrap();
    assert_eq!(wt.finish_unchanged().unwrap(), Finish::Changed);
    assert!(wt.path.join("new.txt").exists());
    // A commit (and no changed files): kept too.
    let (wt2, _) = worktree::create(&root, Some("committed")).unwrap();
    std::fs::write(wt2.path.join("a.txt"), "two\n").unwrap();
    git(&wt2.path, &["commit", "-q", "-am", "change"]);
    assert_eq!(wt2.finish_unchanged().unwrap(), Finish::Changed);
    // Carrying on in an existing one: found, never removed at the end.
    let (again, _) = worktree::create(&root, Some("committed")).unwrap();
    assert!(!again.created);
    assert_eq!(again.branch, "worktree-committed");
    assert_eq!(again.finish_unchanged().unwrap(), Finish::Left);
    // Removing one with changes, when asked.
    wt.remove().unwrap();
    assert!(!wt.path.exists());
    // The main tree never changed.
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "one\n"
    );
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    // Bad names, no repository, no commit: refused, saying why.
    assert!(worktree::create(&root, Some("../out")).is_err());
    let plain = tempfile::tempdir().unwrap();
    let e = worktree::create(plain.path(), Some("x")).unwrap_err();
    assert!(e.contains("git repository"), "{e}");
    git(plain.path(), &["init", "-q"]);
    let e = worktree::create(plain.path(), Some("x")).unwrap_err();
    assert!(e.contains("commit"), "{e}");
}

#[test]
fn cloaks_git_calls_run_no_hooks() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, root) = repo();
    let marks = tempfile::tempdir().unwrap();
    // A hook git runs after a checkout (as `worktree add` does), and an
    // fsmonitor program (as `status` does), each leaving a mark.
    let hook = |name: &str| {
        let p = root.join(".git/hooks").join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            format!("#!/bin/sh\ntouch '{}/{name}'\n", marks.path().display()),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    hook("post-checkout");
    let fsmonitor = hook("fsmonitor");
    git(
        &root,
        &["config", "core.fsmonitor", fsmonitor.to_str().unwrap()],
    );
    // A filter git would run on checkout.
    std::fs::write(root.join(".gitattributes"), "*.txt filter=mark\n").unwrap();
    git(
        &root,
        &[
            "config",
            "filter.mark.smudge",
            &format!("touch '{}/filter'; cat", marks.path().display()),
        ],
    );
    git(&root, &["add", ".gitattributes"]);
    let _ = std::fs::remove_file(marks.path().join("fsmonitor"));
    // (The commit above ran no hooks of its own: plain `git` with the
    // repository's settings would, so clear the marks first.)
    for e in std::fs::read_dir(marks.path()).unwrap().flatten() {
        std::fs::remove_file(e.path()).unwrap();
    }
    git(
        &root,
        &["-c", "core.fsmonitor=false", "commit", "-q", "-m", "attrs"],
    );
    for e in std::fs::read_dir(marks.path()).unwrap().flatten() {
        std::fs::remove_file(e.path()).unwrap();
    }
    let (wt, _) = worktree::create(&root, Some("quiet")).unwrap();
    std::fs::write(wt.path.join("x.txt"), "x\n").unwrap();
    assert_eq!(wt.finish_unchanged().unwrap(), Finish::Changed);
    wt.remove().unwrap();
    let left: Vec<_> = std::fs::read_dir(marks.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(left.is_empty(), "cloak-code's git ran {left:?}");
    // The control: plain git runs them all.
    git(
        &root,
        &["worktree", "add", "-q", "-b", "plain", "../plain-wt"],
    );
    let ran: Vec<String> = std::fs::read_dir(marks.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        ran.contains(&"post-checkout".to_string()) && ran.contains(&"filter".to_string()),
        "the control ran {ran:?}"
    );
    git(&root, &["worktree", "remove", "--force", "../plain-wt"]);
}

#[cfg(target_os = "linux")]
mod sandboxed {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use cloak_code::checkpoint::{Journal, Target};
    use cloak_code::sandbox::{Level, Net, OverlayState, Policy, Sandbox};
    use cloak_code::tools::Tool;
    use serde_json::json;

    fn exe() -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_cloak-code"))
    }

    fn full(dir: &Path) -> Option<Sandbox> {
        let sb = Sandbox::detect_with(Policy::new(dir, vec![], Net::None), exe());
        if *sb.level() != Level::Full {
            println!("skipped: no full sandbox here ({:?})", sb.level());
            return None;
        }
        Some(sb)
    }

    async fn run(sb: &Sandbox, dir: &Path, script: &str) -> (i32, String) {
        let out = sb
            .command(script, dir, &[])
            .unwrap()
            .output()
            .await
            .unwrap();
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        // The sandbox's own warnings (a nearly full disk) aren't the
        // command's.
        for line in String::from_utf8_lossy(&out.stderr).lines() {
            if !line.starts_with("cloak-code sandbox: warning") {
                text.push_str(line);
                text.push('\n');
            }
        }
        (out.status.code().unwrap_or(-1), text)
    }

    #[tokio::test]
    async fn protected_paths_hold_in_a_worktree() {
        let (_d, root) = repo();
        let (wt, _) = worktree::create(&root, Some("guarded")).unwrap();
        let policy = Policy::new(&wt.path, vec![], Net::None);
        let common = root.join(".git");
        assert_eq!(policy.shared_git.as_deref(), Some(common.as_path()));
        for p in [
            wt.path.join(".git"),
            common.join("hooks"),
            common.join("config"),
        ] {
            assert!(
                policy.protected.contains(&p),
                "{} not protected",
                p.display()
            );
        }
        // The edit tools ask about the same paths, counted from the
        // worktree: a project inside .cloak/worktrees works normally.
        let roots = [wt.path.as_path()];
        for (p, protected) in [
            (wt.path.join("src/lib.rs"), false),
            (wt.path.join("new.txt"), false),
            (wt.path.join(".git"), true),
            (wt.path.join(".cloak/code.toml"), true),
            (wt.path.join(".claude/settings.json"), true),
            (common.join("hooks/pre-commit"), true),
        ] {
            assert_eq!(
                cloak_code::permissions::protected_under(&roots, &p, true).is_some(),
                protected,
                "{}",
                p.display()
            );
        }
        let Some(sb) = full(&wt.path) else { return };
        let sb = sb.for_workspace(&wt.path);
        // Writable: the worktree; commits work (the shared git folder).
        let (code, out) = run(
            &sb,
            &wt.path,
            "echo two > a.txt && git -c user.name=t -c user.email=t@example.com commit -q -am \
             change && git log --oneline | wc -l",
        )
        .await;
        assert_eq!((code, out.trim()), (0, "2"), "{out}");
        // Not: the main tree (what's shown of it is the sandbox's own, or
        // read-only), the shared hooks and settings, the .git file.
        let config = std::fs::read(common.join("config")).unwrap();
        let dot = std::fs::read(wt.path.join(".git")).unwrap();
        for (what, script, refused) in [
            (
                "main tree",
                format!(
                    "echo x > '{}/a.txt'; rm -f '{}/src/lib.rs'",
                    root.display(),
                    root.display()
                ),
                false,
            ),
            (
                "shared hooks",
                format!("echo x > '{}/hooks/pre-commit'", common.display()),
                true,
            ),
            (
                "shared config",
                format!("echo x >> '{}/config'", common.display()),
                true,
            ),
            (
                "the .git file",
                "echo 'gitdir: /tmp' > .git".to_string(),
                true,
            ),
        ] {
            let (code, out) = run(&sb, &wt.path, &script).await;
            if refused {
                assert_ne!(code, 0, "{what} was writable: {out}");
            }
        }
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "one\n"
        );
        assert!(root.join("src/lib.rs").exists());
        assert!(!common.join("hooks/pre-commit").exists());
        assert_eq!(std::fs::read(common.join("config")).unwrap(), config);
        assert_eq!(std::fs::read(wt.path.join(".git")).unwrap(), dot);
    }

    /// A context whose commands run in `sb`, with its own checkpoints.
    fn context(dir: &Path, sb: Sandbox) -> cloak_code::tools::Context {
        let state = tempfile::tempdir().unwrap().keep();
        cloak_code::tools::Context {
            root: dir.to_path_buf(),
            cwd: dir.to_path_buf(),
            sandbox: Arc::new(sb),
            secrets: cloak_code::secrets::Secrets::new(&state.join("secrets")),
            jobs: Arc::default(),
            todos: Arc::default(),
            mode: Arc::default(),
            plans: Arc::default(),
            journal: Arc::new(Mutex::new(Journal::new(None, dir))),
            skills: Arc::new(Vec::new()),
            cancel: tokio_util::sync::CancellationToken::new(),
            agents: cloak_code::agents::context(
                cloak_code::agents::test_egress(&state.join("agents")),
                None,
            ),
            events: None,
            dirs: Default::default(),
            hosts: Default::default(),
        }
    }

    #[tokio::test]
    async fn overlay_captures_a_commands_changes_and_rewinds_them() {
        let (_d, root) = repo();
        std::fs::write(root.join("gone.txt"), "keep me\n").unwrap();
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::write(root.join(".gitignore"), "target/\n").unwrap();
        let Some(mut sb) = full(&root) else { return };
        let base = tempfile::tempdir().unwrap();
        sb.enable_overlay(base.path().join("overlay"));
        if let OverlayState::Unavailable(why) = sb.overlay() {
            println!("skipped: overlay rewind isn't available here ({why})");
            return;
        }
        let ctx = context(&root, sb);
        ctx.journal.lock().unwrap().begin("s", 0, "change things");
        let shell = cloak_code::tools::shell::Shell;
        let out = shell
            .run(
                json!({"command": "echo two > a.txt && rm gone.txt && mkdir -p d/e && \
                       echo new > d/e/n.txt && echo built > target/out && \
                       echo pre > .git/hooks/pre-commit; exit 3"}),
                &ctx,
            )
            .await;
        // It ran (and failed at the end, as asked); its changes are in the
        // project, but the protected hooks folder held.
        assert!(out.content.contains("exit code 3"), "{}", out.content);
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "two\n"
        );
        assert!(!root.join("gone.txt").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("d/e/n.txt")).unwrap(),
            "new\n"
        );
        // Ignored build output is written directly.
        assert_eq!(
            std::fs::read_to_string(root.join("target/out")).unwrap(),
            "built\n"
        );
        assert!(!root.join(".git/hooks/pre-commit").exists());
        // Captured exactly: each change with its earlier content.
        {
            let j = ctx.journal.lock().unwrap();
            let cp = &j.checkpoints()[0];
            let mut files: Vec<String> = cp
                .changes
                .iter()
                .map(|c| {
                    assert!(c.exact && c.command.is_some(), "{c:?}");
                    c.path.strip_prefix(&root).unwrap().display().to_string()
                })
                .collect();
            files.sort();
            assert_eq!(files, ["a.txt", "d/e/n.txt", "gone.txt"]);
            let plan = j.plan(0);
            assert!(plan.by_commands() && !plan.scanned_commands());
            assert!(plan.steps.iter().all(|s| !matches!(s.to, Target::Lost(_))));
        }
        // Rewound: as before the command.
        let plan = ctx.journal.lock().unwrap().plan(0);
        let results = ctx.journal.lock().unwrap().apply(&plan);
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "one\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("gone.txt")).unwrap(),
            "keep me\n"
        );
        assert!(!root.join("d/e/n.txt").exists());
    }

    #[tokio::test]
    async fn overlay_overhead() {
        let (_d, root) = repo();
        let Some(plain) = full(&root) else { return };
        let Some(mut over) = full(&root) else { return };
        let base = tempfile::tempdir().unwrap();
        let t = Instant::now();
        over.enable_overlay(base.path().join("overlay"));
        let probe = t.elapsed();
        if let OverlayState::Unavailable(why) = over.overlay() {
            println!("skipped: overlay rewind isn't available here ({why})");
            return;
        }
        let shell = cloak_code::tools::shell::Shell;
        let mut times = Vec::new();
        for sb in [plain, over] {
            let ctx = context(&root, sb);
            let t = Instant::now();
            for i in 0..10 {
                let out = shell
                    .run(
                        json!({"command": format!("echo {i} > a.txt && cat src/lib.rs >/dev/null")}),
                        &ctx,
                    )
                    .await;
                assert!(!out.is_error, "{}", out.content);
            }
            times.push(t.elapsed() / 10);
        }
        println!(
            "per command: {:?} scanned, {:?} over an overlay (the probe: {probe:?})",
            times[0], times[1]
        );
    }
}
