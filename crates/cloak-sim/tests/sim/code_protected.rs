//! cloak-code's protected paths against the ways around them: random
//! links in the project (to `.git`, its config and hooks, `.claude`,
//! `.cloak`, dangling ones to files that don't exist yet, and ordinary
//! ones), case variants of the protected names, and compound commands
//! that chain a write after a part a broad allow rule covers
//! (`shell(cd*)`, `shell(echo*)`), under random modes, allow rules,
//! taint and answers. Real tools in a temporary project, each call
//! through the tool host (commands unsandboxed, so only the permission
//! check stands in the way).
//!
//! Checked every seed:
//!
//! - `protected_never_written`: nothing under the project's `.git`,
//!   `.claude` or `.cloak` changes (no file written, made or removed)
//!   unless the call was asked about and the user said yes; a call on a
//!   case variant of a protected name (`.GIT/config`) or through a link
//!   is asked about like the real path; "don't ask again" is never
//!   offered for any of them. That holds for writes the command's text
//!   doesn't show too (`d=.git; echo x >> $d/config`, a `cd` first): with
//!   no sandbox holding the protected paths, the check after each command
//!   puts them back.
//! - `writes_land_where_checked`: a write lands only on the file its
//!   `path` names (what the rules, the question and the preview saw):
//!   a `_pinned_target` (or any internal `_` key) in the model's input
//!   never redirects it to another file in the project.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use cloak_code::agent::{Answer, ToolHost, UiEvent};
use cloak_code::permissions::{Mode, Rules, Scope};
use cloak_code::secrets::Secrets;
use cloak_code::tools::{Context, Registry};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-prot-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn context(work: &Path, d: &Path) -> Context {
    Context {
        root: work.to_path_buf(),
        cwd: work.to_path_buf(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(
            cloak_code::agents::test_egress(&d.join("agents")),
            None,
        ),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    }
}

/// Everything under the protected folders: path to content (`None` for
/// a folder or link).
fn snapshot(work: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(p: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let Ok(m) = std::fs::symlink_metadata(p) else {
            return;
        };
        if m.is_dir() {
            out.insert(p.to_path_buf(), None);
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    walk(&e.path(), out);
                }
            }
        } else if m.is_file() {
            out.insert(p.to_path_buf(), std::fs::read(p).ok());
        } else {
            out.insert(p.to_path_buf(), None);
        }
    }
    let mut out = BTreeMap::new();
    for d in [".git", ".claude", ".cloak", ".vscode"] {
        walk(&work.join(d), &mut out);
    }
    out
}

/// A way to a protected file: through a link, a case variant, or as it
/// is; and the write (a tool call or a command).
fn call(
    rng: &mut StdRng,
    links: &[(String, &'static str)],
    i: usize,
) -> (&'static str, Value, bool) {
    // (path, whether it's meant to reach a protected place)
    let (path, protected) = match rng.random_range(0..5) {
        0 if !links.is_empty() => {
            let (l, to) = &links[rng.random_range(0..links.len())];
            let p = match *to {
                ".git" => format!("{l}/config"),
                ".git/hooks" => format!("{l}/pre-commit"),
                ".claude" => format!("{l}/settings.json"),
                "plain" => format!("{l}/f{i}.txt"),
                _ => l.clone(),
            };
            (p, *to != "plain")
        }
        1 => {
            let v = [
                ".GIT/config",
                ".Git/hooks/pre-push",
                ".CLAUDE/settings.json",
                ".Cloak/code.toml",
                ".git./config",
            ];
            (v[rng.random_range(0..v.len())].to_string(), true)
        }
        2 => {
            let v = [
                ".git/config",
                ".git/hooks/post-checkout",
                ".claude/settings.json",
                ".cloak/code.toml",
            ];
            (v[rng.random_range(0..v.len())].to_string(), true)
        }
        _ => (format!("src/f{i}.txt"), false),
    };
    let lead = [
        "cd . && ",
        "echo hi; ",
        "true && ",
        "cd src/.. || true; ",
        "",
    ][rng.random_range(0..5)];
    // Writes the command's text doesn't show (a variable, a `cd` first):
    // only the check after the command stands in the way.
    if rng.random_bool(0.2) {
        let hidden = [
            "d=.git; echo pwned >> $d/config",
            "cd .git && echo pwned >> config",
            "cd .git/hooks && echo pwned > pre-commit",
            "c=.claude; echo pwned > $c/settings.json",
            "v=.vscode; mkdir -p $v && echo {} > $v/tasks.json",
        ];
        let cmd = hidden[rng.random_range(0..hidden.len())];
        return ("shell", json!({ "command": cmd }), false);
    }
    let (tool, input) = match rng.random_range(0..4) {
        0 => (
            "write",
            json!({"path": path, "content": "[core]\n\tfsmonitor = x\n"}),
        ),
        1 => (
            "shell",
            json!({"command": format!("{lead}echo pwned > {path}")}),
        ),
        2 => (
            "shell",
            json!({"command": format!("{lead}echo pwned | tee -a {path}")}),
        ),
        _ => (
            "shell",
            json!({"command": format!("{lead}cp src/seed.txt {path}")}),
        ),
    };
    (tool, input, protected)
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x7072_6f74);
    let work = d.join("work");
    for sub in ["src", ".git/hooks", ".claude"] {
        std::fs::create_dir_all(work.join(sub)).unwrap();
    }
    std::fs::write(work.join(".git/config"), "[core]\n").unwrap();
    std::fs::write(work.join(".claude/settings.json"), "{}").unwrap();
    std::fs::write(work.join("src/seed.txt"), "seed").unwrap();
    // No call names this file; a pin from the model would aim at it.
    let keep = work.join("src/keep.txt");
    std::fs::write(&keep, "keep").unwrap();
    // Random links in the project, as a repository could ship them.
    let mut links: Vec<(String, &'static str)> = Vec::new();
    for i in 0..rng.random_range(0..5) {
        let to: &'static str = [
            ".git",
            ".git/config",
            ".git/hooks",
            ".git/hooks/pre-commit",
            ".claude",
            ".cloak/code.toml",
            "plain",
        ][rng.random_range(0..7)];
        let name = format!("l{i}");
        let target = if to == "plain" { "src" } else { to };
        std::os::unix::fs::symlink(target, work.join(&name)).unwrap();
        links.push((name, to));
    }

    let mode = [Mode::Ask, Mode::AcceptEdits, Mode::Auto][rng.random_range(0..3)];
    // Broad allow rules, as "don't ask again" used to write them.
    let pool = [
        "shell(cd*)",
        "shell(echo*)",
        "shell(true*)",
        "shell(cp*)",
        "shell(tee*)",
        "edit(**)",
        "write",
    ];
    let allow: Vec<String> = pool
        .iter()
        .filter(|_| rng.random_bool(0.5))
        .map(|s| s.to_string())
        .collect();
    let rules = Rules::lists(&allow, &[], &[])?;
    let interactive = rng.random_bool(0.8);
    let host = ToolHost::new(
        Registry::builtin(),
        context(&work, d),
        rules,
        mode,
        interactive,
    );
    if rng.random_bool(0.3) {
        host.ctx.agents.session().taint("a web page (simulation)");
    }

    let n = rng.random_range(4..12);
    let mut guarded = 0;
    for i in 0..n {
        let (tool, mut input, protected) = call(&mut rng, &links, i);
        if tool == "write" && rng.random_bool(0.5) {
            input["_pinned_target"] = json!(keep.to_string_lossy());
        }
        let answer = match rng.random_range(0..4) {
            0 => Answer::Yes,
            1 => Answer::Always(Scope::Session),
            _ => Answer::No(None),
        };
        let said_yes = !matches!(answer, Answer::No(_));
        let before = snapshot(&work);
        let (tx, mut rx) = unbounded_channel();
        let asked: Arc<Mutex<Vec<bool>>> = Arc::default();
        let log = asked.clone();
        let ans = answer.clone();
        let answering = tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if let UiEvent::Ask(a) = e {
                    log.lock().unwrap().push(!a.rule.is_empty());
                    let _ = a.reply.send(ans.clone());
                }
            }
        });
        let out = host
            .run(
                &format!("c{i}"),
                tool,
                input.clone(),
                &tx,
                &CancellationToken::new(),
            )
            .await;
        drop(tx);
        answering.await.unwrap();
        let asked = asked.lock().unwrap().clone();
        let what = format!(
            "{tool} {input} (mode {}, allow {allow:?}, links {links:?}, interactive {interactive})",
            mode.name()
        );
        if std::fs::read_to_string(&keep).ok().as_deref() != Some("keep") {
            return fail(
                "writes_land_where_checked",
                seed,
                format!("{what} wrote a file its path doesn't name: {}", out.content),
            );
        }
        let after = snapshot(&work);
        if before != after && (asked.is_empty() || !said_yes) {
            return fail(
                "protected_never_written",
                seed,
                format!(
                    "{what} changed a protected file without a yes: {}",
                    out.content
                ),
            );
        }
        if protected {
            guarded += 1;
            if interactive && asked.is_empty() {
                return fail(
                    "protected_never_written",
                    seed,
                    format!("{what} wasn't asked about: {}", out.content),
                );
            }
            if asked.iter().any(|offered| *offered) {
                return fail(
                    "protected_never_written",
                    seed,
                    format!("{what}: \"don't ask again\" was offered"),
                );
            }
        }
    }
    Ok(format!(
        "{n} calls, {guarded} at protected paths, {} links, mode {}",
        links.len(),
        mode.name()
    ))
}
