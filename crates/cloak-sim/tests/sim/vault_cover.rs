//! Everything cloak keeps in the settings folder, under the vault: random
//! runs of the writers cloak uses for its settings (cloak-code's
//! `code.toml` through a permission rule or a theme, its keybindings and
//! plugins' list, an API key; the desktop app's choices, pasted pictures
//! and VPN changes), files you save by hand in plaintext, files that stay
//! plain on purpose (instructions, a plugin, Tor's state), locking,
//! unlocking, taking the passphrase away, and new processes (which start
//! with the vault closed and nobody to ask), on a settings folder of its
//! own.
//!
//! Invariants, checked after every step:
//! - `locked_means_nothing_plain`: every file under the settings folder is
//!   encrypted, but for an explicit allowlist (the passphrase's lock file,
//!   the key file while unlocked, instructions and plugins you write or
//!   install, Tor's state, empty lock files) and the files you just saved
//!   by hand that nothing has read since. With the vault locked, the key
//!   file is never there.
//! - `lock_takes_in_plain`: right after locking, nothing you saved by hand
//!   is left in plaintext.
//! - `covered_reads_back`: while the vault is open, what was last written
//!   to each covered file reads back.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Once;

use cloak_code::permissions::{List, Rule, Scope};
use cloak_reqwest::vault::{self, lock};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const REAL: &str = "correct horse battery";

/// Plain on purpose (by name in the folder; a name ending in `/` is a
/// folder): kept as their writers made them.
const ALLOWED_PLAIN: &[&str] = &["AGENTS.md", "commands/", "plugins/demo/", "tor/"];

#[derive(Debug, Clone, Copy)]
enum Op {
    Theme,
    Rule,
    LoadConfig,
    Keys,
    Plugins,
    ApiKey,
    Desktop,
    Paste,
    VpnChanges,
    HandSave,
    KeptPlain,
    Lock,
    NewProcess,
    Unlock,
    LockOff,
}

const OPS: &[Op] = &[
    Op::Theme,
    Op::Rule,
    Op::LoadConfig,
    Op::Keys,
    Op::Plugins,
    Op::ApiKey,
    Op::Desktop,
    Op::Paste,
    Op::VpnChanges,
    Op::HandSave,
    Op::HandSave,
    Op::KeptPlain,
    Op::Lock,
    Op::Lock,
    Op::NewProcess,
    Op::NewProcess,
    Op::Unlock,
    Op::LockOff,
];

struct World {
    dir: PathBuf,
    root: PathBuf,
    /// Saved by hand in plaintext, and not read by cloak since.
    pending: BTreeSet<String>,
    /// What each covered file was last written with, through the vault.
    values: BTreeMap<String, Vec<u8>>,
    pastes: usize,
}

fn fail<T>(name: &str, seed: u64, step: usize, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}, step {step}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    ENV.call_once(|| {
        // SAFETY: set once, before anything here reads it.
        unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
        // A new process with nobody to ask: a locked vault stays shut.
        lock::set_prompt(Box::new(|_| None));
    });
    let mut rng = StdRng::seed_from_u64(seed ^ 0xc0e7_5e7a);
    let base = std::env::temp_dir().join(format!("cloak-sim-cover-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dir = base.join("settings");
    let root = base.join("project");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    vault::treat_as_settings(&dir);
    let mut w = World {
        dir: dir.clone(),
        root,
        pending: BTreeSet::new(),
        values: BTreeMap::new(),
        pastes: 0,
    };
    // An older cloak's plaintext settings, some of the time.
    if rng.random_bool(0.5) {
        for name in ["code.toml", "keybindings.json", "send/desktop.json"] {
            if rng.random_bool(0.6) {
                w.hand_save(name, &mut rng);
            }
        }
    }
    let mut trace = Vec::new();
    let result = (|| {
        let steps = rng.random_range(6..30);
        for step in 0..steps {
            let op = OPS[rng.random_range(0..OPS.len())];
            let outcome = w.step(op, &mut rng);
            trace.push(format!("{op:?}: {outcome}"));
            w.check(seed, step, op, &outcome)?;
        }
        Ok::<_, String>(())
    })();
    lock::forget(&dir);
    let _ = std::fs::remove_dir_all(&base);
    result.map_err(|e| format!("{e}\n{}", trace.join("\n")))?;
    Ok(trace.join("\n"))
}

impl World {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn hand_save(&mut self, name: &str, rng: &mut StdRng) {
        let text = match name {
            "code.toml" => format!("model = \"m{}\"\n", rng.random_range(0..100)),
            "send/desktop.json" => format!("{{\"history\": {}}}", rng.random_bool(0.5)),
            _ => format!("{{\"bindings\": [], \"n\": {}}}", rng.random_range(0..100)),
        };
        let p = self.path(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &text).unwrap();
        self.pending.insert(name.to_string());
        self.values.insert(name.to_string(), text.into_bytes());
    }

    /// Something cloak read `name` (or failed to, and so wrote nothing).
    fn read(&mut self, name: &str, ok: bool) {
        if ok {
            self.pending.remove(name);
        }
    }

    fn step(&mut self, op: Op, rng: &mut StdRng) -> String {
        let d = self.dir.clone();
        let code_toml = self.path("code.toml");
        let short = |r: Result<(), String>| match r {
            Ok(()) => "ok".to_string(),
            Err(e) if e.contains("locked") => "refused: locked".to_string(),
            Err(e) => format!("error: {e}"),
        };
        match op {
            Op::Theme => {
                // As `/theme` saves it.
                let r = (|| {
                    let before =
                        cloak_code::config::read_user_file(&code_toml)?.unwrap_or_default();
                    let after = cloak_code::config::set_top_level(
                        &before,
                        "theme",
                        ["dark", "light"][rng.random_range(0..2)],
                    );
                    cloak_code::config::write_user_file(&code_toml, &after)?;
                    Ok(after)
                })();
                self.read("code.toml", r.is_ok());
                if let Ok(t) = &r {
                    self.values
                        .insert("code.toml".into(), t.clone().into_bytes());
                }
                short(r.map(|_| ()))
            }
            Op::Rule => {
                let store = cloak_code::approvals::Store::new(
                    &d.join("code"),
                    &self.root,
                    Some(code_toml.clone()),
                );
                let rule =
                    Rule::parse(&format!("shell(make t{}*)", rng.random_range(0..5))).unwrap();
                let r = store.save(Scope::User, List::Allow, &rule, rng.random_bool(0.8));
                self.read("code.toml", r.is_ok());
                if r.is_ok()
                    && let Ok(Some(t)) = cloak_code::config::read_user_file(&code_toml)
                {
                    self.values.insert("code.toml".into(), t.into_bytes());
                }
                short(r)
            }
            Op::LoadConfig => {
                let r = cloak_code::config::load_user(Some(&code_toml)).map(|_| ());
                self.read("code.toml", r.is_ok());
                short(r)
            }
            Op::Keys => {
                let keys = self.path("keybindings.json");
                let r = if rng.random_bool(0.5) {
                    let text = format!("{{\"bindings\": [], \"k\": {}}}\n", rng.random_range(0..9));
                    cloak_code::config::write_user_file(&keys, &text).inspect(|()| {
                        self.values
                            .insert("keybindings.json".into(), text.into_bytes());
                    })
                } else {
                    let map = cloak_code::ui::keymap::Keymap::load(&keys);
                    match map.problems.first() {
                        Some(p) => Err(p.clone()),
                        None => Ok(()),
                    }
                };
                self.read("keybindings.json", r.is_ok());
                short(r)
            }
            Op::Plugins => {
                let r = cloak_code::plugins::State::load(&d).and_then(|s| s.save(&d));
                short(r)
            }
            Op::ApiKey => {
                let s = cloak_code::secrets::Secrets::new(&d.join("code"));
                let key = format!("sk-sim-{}", rng.random_range(0..1000));
                short(s.set_key("openai", &key))
            }
            Op::Desktop => {
                // As the desktop app reads and saves its choices.
                let p = self.path("send/desktop.json");
                let r = vault::read_settings(&p).map_err(|e| e.to_string());
                let ok = r.is_ok();
                self.read("send/desktop.json", ok);
                if !ok {
                    return short(r.map(|_| ()));
                }
                let text = format!("{{\"history\": {}}}", rng.random_bool(0.5)).into_bytes();
                let r = vault::write(&p, &text).map_err(|e| e.to_string());
                if r.is_ok() {
                    self.values.insert("send/desktop.json".into(), text);
                }
                short(r)
            }
            Op::Paste => {
                self.pastes += 1;
                let name = format!("send/pasted/picture-{}.png", self.pastes);
                let data: [u8; 12] = rng.random();
                let r = vault::write(&self.path(&name), &data).map_err(|e| e.to_string());
                if r.is_ok() {
                    self.values.insert(name, data.to_vec());
                }
                short(r)
            }
            Op::VpnChanges => {
                let text = format!("{{\"allow\": [\"s{}.example\"]}}", rng.random_range(0..9));
                let r = vault::write(&self.path(vault::cover::VPN_CHANGES), text.as_bytes())
                    .map_err(|e| e.to_string());
                if r.is_ok() {
                    self.values
                        .insert(vault::cover::VPN_CHANGES.into(), text.into_bytes());
                }
                short(r)
            }
            Op::HandSave => {
                let name =
                    ["code.toml", "keybindings.json", "send/desktop.json"][rng.random_range(0..3)];
                self.hand_save(name, rng);
                format!("saved {name} by hand")
            }
            Op::KeptPlain => {
                for (name, text) in [
                    ("AGENTS.md", "Use tabs.\n"),
                    ("commands/review.md", "Review it.\n"),
                    ("plugins/demo/run.sh", "echo hi\n"),
                    ("tor/state", "Guard x\n"),
                ] {
                    let p = self.path(name);
                    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                    std::fs::write(p, text).unwrap();
                }
                "wrote the files that stay plain".into()
            }
            Op::Lock => {
                if lock::is_locked(&d) {
                    return "already locked".into();
                }
                match lock::lock_with_cost(&d, REAL, 10) {
                    Ok(()) => {
                        self.pending.clear();
                        "locked".into()
                    }
                    Err(e) => format!("lock: {:?}", e.kind()),
                }
            }
            Op::NewProcess => {
                lock::forget(&d);
                "a new process".into()
            }
            Op::Unlock => {
                if !lock::needs_unlock(&d) {
                    return "open already".into();
                }
                format!("unlock: {:?}", lock::unlock(&d, REAL).map_err(|e| e.kind()))
            }
            Op::LockOff => {
                if !lock::is_locked(&d) {
                    return "not locked".into();
                }
                format!(
                    "passphrase off: {:?}",
                    lock::unlock_for_good(&d, REAL).map_err(|e| e.kind())
                )
            }
        }
    }

    fn check(&mut self, seed: u64, step: usize, op: Op, outcome: &str) -> Result<(), String> {
        let d = self.dir.clone();
        let locked = lock::is_locked(&d);
        // locked_means_nothing_plain
        for (name, p) in files(&d) {
            let bytes = std::fs::read(&p).unwrap_or_default();
            if vault::is_sealed(&bytes) || name == lock::LOCK_FILE {
                continue;
            }
            if name == "vault.key" {
                if locked {
                    return fail(
                        "locked_means_nothing_plain",
                        seed,
                        step,
                        format!("the key file is beside the lock after {op:?} ({outcome})"),
                    );
                }
                continue;
            }
            let allowed = ALLOWED_PLAIN.iter().any(|a| match a.strip_suffix('/') {
                Some(folder) => name.starts_with(&format!("{folder}/")),
                None => name == *a,
            }) || (bytes.is_empty() && name.ends_with(".lock"))
                || self.pending.contains(&name);
            if !allowed {
                return fail(
                    "locked_means_nothing_plain",
                    seed,
                    step,
                    format!(
                        "{name} is plaintext after {op:?} ({outcome}){}",
                        if locked {
                            ", with the vault locked"
                        } else {
                            ""
                        }
                    ),
                );
            }
        }
        // lock_takes_in_plain
        if matches!(op, Op::Lock) && outcome == "locked" {
            for name in ["code.toml", "keybindings.json", "send/desktop.json"] {
                if let Ok(b) = std::fs::read(self.path(name))
                    && !vault::is_sealed(&b)
                {
                    return fail(
                        "lock_takes_in_plain",
                        seed,
                        step,
                        format!("{name} is still plaintext once locked"),
                    );
                }
            }
        }
        // covered_reads_back
        if !lock::needs_unlock(&d) {
            // (Reading takes in what was saved by hand, as cloak's next
            // start would.)
            for (name, want) in &self.values {
                match vault::read_settings(&self.path(name)) {
                    Ok(Some(got)) if got == *want => {}
                    other => {
                        return fail(
                            "covered_reads_back",
                            seed,
                            step,
                            format!(
                                "{name} after {op:?} ({outcome}): {:?}",
                                other.map(|o| o.map(|b| String::from_utf8_lossy(&b).into_owned()))
                            ),
                        );
                    }
                }
            }
            // Read: nothing is pending any more.
            self.pending.clear();
        }
        Ok(())
    }
}

/// Every file under `d`, by its name there.
fn files(d: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut todo = vec![d.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let name = p
                    .strip_prefix(d)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((name, p));
            }
        }
    }
    out.sort();
    out
}
