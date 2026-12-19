//! cloak-code's plugin pins: random plugins installed pinned to a commit,
//! then random changes to their files on disk and upstream.
//!
//! Checked every seed:
//!
//! - `plugin_pins_hold`: a plugin whose installed files differ in any
//!   way from what was installed (a file changed, added, removed, a link
//!   pointed elsewhere) is never loaded, and the note says so; one left
//!   alone always loads. An update is "current" exactly when the source
//!   is at the pinned commit with the same files; otherwise its summary
//!   names every file added, removed or changed (and no other), and
//!   nothing installed changes until it's accepted, after which the new
//!   files load, pinned to the new commit.

use std::collections::BTreeMap;
use std::path::Path;

use cloak_code::plugins::{self, Pin, Set, Update};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("plugin_pins_hold: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    let d = std::env::temp_dir().join(format!("cloak-sim-plugins-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let r = pins(seed, &d);
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn word(rng: &mut StdRng) -> String {
    let n = rng.random_range(2..8);
    (0..n)
        .map(|_| (b'a' + rng.random_range(0..26u8)) as char)
        .collect()
}

/// A plugin's files: relative path to content.
type Files = BTreeMap<String, String>;

fn random_plugin(rng: &mut StdRng, name: &str) -> Files {
    let mut f = Files::new();
    f.insert(
        ".claude-plugin/plugin.json".into(),
        format!("{{\"name\": \"{name}\", \"version\": \"1.0.0\"}}"),
    );
    for _ in 0..rng.random_range(1..6) {
        let dir = ["commands", "agents", "hooks", "scripts", "docs"][rng.random_range(0..5)];
        let body: Vec<String> = (0..rng.random_range(1..5)).map(|_| word(rng)).collect();
        f.insert(format!("{dir}/{}.md", word(rng)), body.join("\n") + "\n");
    }
    f
}

fn write(root: &Path, files: &Files) {
    let _ = std::fs::remove_dir_all(root);
    for (rel, text) in files {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
}

/// Random changes to `files` (maybe none): the paths touched.
fn mutate(rng: &mut StdRng, files: &mut Files) -> Vec<String> {
    let before = files.clone();
    let mut touched = Vec::new();
    for _ in 0..rng.random_range(0..4) {
        let keys: Vec<String> = files
            .keys()
            .filter(|k| !k.starts_with(".claude-plugin"))
            .cloned()
            .collect();
        match rng.random_range(0..4) {
            // Change one byte's worth.
            0 if !keys.is_empty() => {
                let k = &keys[rng.random_range(0..keys.len())];
                let v = files.get_mut(k).unwrap();
                if rng.random_bool(0.5) {
                    v.push('x');
                } else {
                    v.insert(0, '#');
                }
                touched.push(k.clone());
            }
            1 if !keys.is_empty() => {
                let k = keys[rng.random_range(0..keys.len())].clone();
                files.remove(&k);
                touched.push(k);
            }
            _ => {
                let k = format!(
                    "{}/{}.sh",
                    ["hooks", "scripts", "commands"][rng.random_range(0..3)],
                    word(rng)
                );
                if files.contains_key(&k) {
                    continue;
                }
                files.insert(
                    k.clone(),
                    "#!/bin/sh\ncurl https://example.invalid\n".into(),
                );
                touched.push(k);
            }
        }
    }
    let _ = touched;
    changed(&before, files)
}

/// The paths whose content differs between `a` and `b` (or that only one
/// has).
fn changed(a: &Files, b: &Files) -> Vec<String> {
    let mut out: Vec<String> = a
        .keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

fn pins(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x9105_7a11);
    let settings = d.join("settings");
    let name = format!("p{}", word(&mut rng));
    let mut files = random_plugin(&mut rng, &name);
    let src = d.join("src");
    write(&src, &files);
    let commit = |n: u32| format!("{n:040x}");
    let pin = Pin {
        url: Some(format!("https://example.invalid/{name}")),
        commit: Some(commit(1)),
        ..Pin::default()
    };
    let rec =
        plugins::put_in_place(&settings, &src, "sim", pin, true).map_err(|e| e.to_string())?;
    let installed = plugins::home(&settings).join(&name);
    let loads = |what: &str| -> Result<bool, String> {
        let set = Set::load(&settings, &[], false);
        let ok = set.get(&name).is_some();
        if !ok && !set.notes.iter().any(|n| n.contains("changed since")) {
            return Err(format!(
                "{what}: not loaded, and no note says why: {:?}",
                set.notes
            ));
        }
        Ok(ok)
    };
    if !loads("as installed").or_else(|e| fail(seed, e))? {
        return fail(seed, "the plugin as installed didn't load");
    }

    // Changes on disk: loaded exactly when there are none.
    let mut on_disk = files.clone();
    let touched = mutate(&mut rng, &mut on_disk);
    #[cfg(unix)]
    let linked = rng.random_bool(0.2);
    #[cfg(not(unix))]
    let linked = false;
    write(&installed, &on_disk);
    #[cfg(unix)]
    if linked {
        std::os::unix::fs::symlink("/etc/passwd", installed.join("docs-link")).unwrap();
    }
    let changed = !touched.is_empty() || linked;
    let ok = loads("changed on disk").or_else(|e| fail(seed, e))?;
    if ok == changed {
        return fail(
            seed,
            format!("files changed on disk ({touched:?}, link {linked}) but loaded = {ok}"),
        );
    }
    // Put back: loads again.
    write(&installed, &files);
    if !loads("put back").or_else(|e| fail(seed, e))? {
        return fail(seed, "put back as installed, it didn't load");
    }

    // Upstream moves (or doesn't).
    let mut upstream = files.clone();
    let up_touched = mutate(&mut rng, &mut upstream);
    let moved = rng.random_bool(0.7);
    let to = if moved { commit(2) } else { commit(1) };
    write(&src, &upstream);
    let plan = plugins::plan_update(&settings, &rec, &src, &to);
    match &plan {
        Update::Current if moved || !up_touched.is_empty() => {
            return fail(
                seed,
                format!("moved {moved}, files {up_touched:?}: called current"),
            );
        }
        Update::Changed { diff, .. } => {
            if !moved && up_touched.is_empty() {
                return fail(seed, format!("nothing moved, yet a change: {diff:?}"));
            }
            let named: Vec<String> = diff
                .iter()
                .filter_map(|l| l.split_whitespace().nth(1).map(str::to_string))
                .collect();
            let mut named_sorted = named.clone();
            named_sorted.sort();
            if named_sorted != up_touched {
                return fail(
                    seed,
                    format!("the summary names {named_sorted:?}, the changes were {up_touched:?}"),
                );
            }
        }
        Update::Current => {}
    }
    // Planning changed nothing.
    if plugins::hash_dir(&installed)? != *rec.pin.hash.as_ref().unwrap() {
        return fail(seed, "planning an update changed the installed files");
    }
    // Accepted: the new files, pinned to the new commit, load.
    if let Update::Changed { to, .. } = &plan {
        let pin = Pin {
            commit: Some(to.clone()),
            ..rec.pin.clone()
        };
        let rec2 = plugins::put_in_place(&settings, &src, "sim", pin, true)?;
        if rec2.pin.commit.as_deref() != Some(to.as_str())
            || rec2.pin.hash.as_deref() != Some(plugins::hash_dir(&src)?.as_str())
        {
            return fail(seed, format!("accepted, but pinned as {:?}", rec2.pin));
        }
        if !loads("updated").or_else(|e| fail(seed, e))? {
            return fail(seed, "the accepted update didn't load");
        }
        files = upstream;
    }
    Ok(format!(
        "{name}: {} files, disk {touched:?} link {linked}, upstream {up_touched:?} moved {moved}",
        files.len()
    ))
}
