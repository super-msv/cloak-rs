//! What cloak-code's sandbox leaves in a project: random projects (some
//! with `.git`, `.vscode` or `.claude`, most without), a command writing
//! a random file, and sessions that end normally or are killed outright.
//!
//! Checked every seed:
//!
//! - `sandbox_leaves_no_trace`: after a session ends, the project is
//!   byte for byte as it was (every file's content and mode, every folder)
//!   apart from what the command wrote itself; the same for a session
//!   killed without cleaning up (its `Drop` never runs), once the next
//!   start has swept; the session's private folder (where the CLI agents'
//!   sign-in copies go) is gone either way.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cloak_code::leftovers;
use cloak_code::sandbox::{Level, Net, Policy, Sandbox};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const NAME: &str = "sandbox_leaves_no_trace";

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{NAME}: seed {seed}: {what}"))
}

/// Every path under `root`: a file's mode and bytes, a folder's mode.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u32, Option<Vec<u8>>)> {
    use std::os::unix::fs::PermissionsExt;
    let mut out = BTreeMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            let mode = m.permissions().mode();
            if m.is_dir() {
                out.insert(rel, (mode, None));
                todo.push(p);
            } else {
                out.insert(rel, (mode, std::fs::read(&p).ok()));
            }
        }
    }
    out
}

fn helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .take(6)
        .map(|a| a.join("cloak-code"))
        .find(|p| p.is_file())
}

/// A process id that's gone: a child that ended.
fn dead_pid() -> u32 {
    let mut c = std::process::Command::new("true").spawn().unwrap();
    let pid = c.id();
    c.wait().unwrap();
    pid
}

pub fn run(seed: u64) -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        return Ok("not Linux".into());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let d = std::env::temp_dir().join(format!("cloak-sim-trace-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let d = d.canonicalize().unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let Some(h) = helper() else {
        return Ok("no helper built".into());
    };
    let mut trace = Vec::new();
    let base = d.join("runtime");
    std::fs::create_dir_all(&base).unwrap();
    for killed in [false, true] {
        let project = d.join(if killed { "p-killed" } else { "p-ended" });
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src/lib.rs"), format!("// {seed}\n")).unwrap();
        for f in [".git", ".vscode", ".claude", ".husky"] {
            if rng.random_bool(0.3) {
                std::fs::create_dir_all(project.join(f)).unwrap();
                std::fs::write(project.join(f).join("kept"), f).unwrap();
            }
        }
        let before = snapshot(&project);
        let session = leftovers::session_dir_in(&base).map_err(|e| format!("{NAME}: {e}"))?;
        std::fs::create_dir_all(session.join("claude/home")).unwrap();
        std::fs::write(session.join("claude/home/.credentials.json"), "token").unwrap();
        let sandbox = Sandbox::detect_with(Policy::new(&project, Vec::new(), Net::None), h.clone());
        if *sandbox.level() != Level::Full {
            leftovers::forget(&session);
            return Ok("no full sandbox here".into());
        }
        let name = format!("out-{}.txt", rng.random::<u32>());
        let out = sandbox
            .command(&format!("echo hi > {name}"), &project, &[])
            .map_err(|e| format!("{NAME}: {e}"))?
            .output()
            .await
            .map_err(|e| format!("{NAME}: {e}"))?;
        if !out.status.success() {
            return fail(
                seed,
                format!(
                    "the command failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
        }
        if killed {
            // Killed outright: nothing runs at the end.
            std::mem::forget(sandbox);
            let gone = base.join(format!("s-{}-{:x}", dead_pid(), rng.random::<u32>()));
            std::fs::rename(&session, &gone).unwrap();
            leftovers::forget(&session);
            leftovers::sweep_in(&base);
            if gone.exists() {
                return fail(seed, "a killed session's folder wasn't swept");
            }
        } else {
            drop(sandbox);
            leftovers::forget(&session);
            if session.exists() {
                return fail(seed, "the session's folder is still there");
            }
        }
        let mut after = snapshot(&project);
        match after.remove(Path::new(&name)) {
            Some((_, Some(b))) if b == b"hi\n" => {}
            other => return fail(seed, format!("the command's own file: {other:?}")),
        }
        if after != before {
            let added: Vec<_> = after.keys().filter(|k| !before.contains_key(*k)).collect();
            let gone: Vec<_> = before.keys().filter(|k| !after.contains_key(*k)).collect();
            return fail(
                seed,
                format!(
                    "the project changed ({}): added {added:?}, gone {gone:?}",
                    if killed { "killed" } else { "ended" }
                ),
            );
        }
        trace.push(format!("{} ok", if killed { "killed" } else { "ended" }));
    }
    Ok(trace.join("\n"))
}
