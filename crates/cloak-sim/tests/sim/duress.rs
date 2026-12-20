//! The vault's passphrase, duress passphrase and wipe: random runs of
//! writing secrets, locking, setting or removing a duress passphrase,
//! opening (as a new process would) with the real one, a wrong one or the
//! duress one, and wiping, on a settings folder of its own.
//!
//! The files are credentials, cloak-send's, and the settings cloak keeps
//! in the vault since it covers everything (cloak-code's `code.toml` and
//! `keybindings.json` through its own writer, the desktop app's choices),
//! and a `code.toml` saved by hand in plaintext (locked or not), which
//! the next reader or locking takes in, and duress destroys if nothing
//! read it yet.
//!
//! Invariants, checked after every step:
//! - `duress_destroys_keys`: once the duress passphrase was entered, no
//!   file from before is left (nor its plaintext), none of them opens if
//!   put back, and the real passphrase opens nothing; what opens is an
//!   empty vault that works.
//! - `real_until_duress`: until then, the real passphrase opens every
//!   secret written, and a wrong one opens nothing.
//! - `duress_hidden`: `vault.lock` has the same size and header with or
//!   without a duress passphrase, and after one was used.
//! - `wipe_destroys_keys`: after a wipe, no key file, no lock, no file it
//!   encrypted; plain settings stay.
//! - `idle_lock_forgets_key`: after the desktop app's idle lock
//!   (`lock::relock` on an open vault), the process holds no key for it,
//!   and no secret reads (nor anything writes) until the passphrase is
//!   given again; the files stay as they were.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Once;

use cloak_reqwest::vault::{self, lock};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const REAL: &str = "correct horse battery";
const DURESS: &str = "tuesday in paris";
const WRONG: &str = "correct horse battery!!";

#[derive(Debug, Clone, Copy)]
enum Op {
    Write,
    HandSave,
    Lock,
    SetDuress,
    ClearDuress,
    OpenReal,
    OpenWrong,
    OpenDuress,
    Wipe,
    /// The desktop app locks after idling: the open vault's key is wiped.
    IdleLock,
}

struct World {
    dir: PathBuf,
    /// Secrets written, by file, while the real key held.
    secrets: BTreeMap<String, Vec<u8>>,
    /// Their encrypted bytes, to put back after the duress passphrase.
    sealed: BTreeMap<String, Vec<u8>>,
    locked: bool,
    duress_set: bool,
    /// The duress passphrase was entered: the real data is gone.
    destroyed: bool,
    lock_len: Option<usize>,
    /// `code.toml` was saved by hand and nothing has read it since: it's
    /// plaintext until a reader (or locking) takes it in.
    hand_saved: bool,
    /// The last step locked an open vault again, as the idle lock does.
    relocked: bool,
}

fn fail<T>(name: &str, seed: u64, step: usize, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}, step {step}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static PROMPT: Once = Once::new();
    // As the desktop app: a locked vault opens only when it's given the
    // passphrase, never by asking on a terminal.
    PROMPT.call_once(|| lock::set_prompt(Box::new(|_| None)));
    let mut rng = StdRng::seed_from_u64(seed ^ 0xd0e5_5d0e);
    let dir = std::env::temp_dir().join(format!("cloak-sim-duress-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("vpn.toml"), "kill_switch = true\n").unwrap();
    let mut w = World {
        dir: dir.clone(),
        secrets: BTreeMap::new(),
        sealed: BTreeMap::new(),
        locked: false,
        duress_set: false,
        destroyed: false,
        lock_len: None,
        hand_saved: false,
        relocked: false,
    };
    let mut trace = Vec::new();
    // Half the runs start with secrets written, locked and a duress
    // passphrase set, so the duress paths come up often, not only when the
    // draw happens to line them up.
    // Some save `code.toml` by hand while locked and are made to unlock
    // before anything read it.
    let prefix: &[Op] = match rng.random_range(0..5) {
        0 => &[Op::Write, Op::Write, Op::Lock, Op::SetDuress],
        1 => &[Op::Write, Op::Lock, Op::Write, Op::IdleLock],
        2 => &[Op::Write, Op::HandSave, Op::Lock, Op::SetDuress],
        3 => &[
            Op::Write,
            Op::Lock,
            Op::SetDuress,
            Op::HandSave,
            Op::OpenDuress,
        ],
        _ => &[],
    };
    let result = (|| {
        let steps = rng.random_range(4..24);
        for step in 0..prefix.len() + steps {
            let op = match prefix.get(step) {
                Some(&op) => op,
                None => random_op(&mut rng),
            };
            let outcome = w.step(op, &mut rng);
            trace.push(format!("{op:?}: {outcome}"));
            w.check(seed, step, op)?;
        }
        Ok::<_, String>(())
    })();
    lock::forget(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    result.map_err(|e| format!("{e}\n{}", trace.join("\n")))?;
    Ok(trace.join("\n"))
}

fn random_op(rng: &mut StdRng) -> Op {
    [
        Op::Write,
        Op::Write,
        Op::HandSave,
        Op::Lock,
        Op::SetDuress,
        Op::ClearDuress,
        Op::OpenReal,
        Op::OpenReal,
        Op::OpenWrong,
        Op::OpenDuress,
        Op::Wipe,
        Op::IdleLock,
    ][rng.random_range(0..12)]
}

impl World {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Starts over as a new process would, then opens with `p`.
    fn open(&self, p: &str) -> std::io::Result<()> {
        lock::forget(&self.dir);
        lock::unlock(&self.dir, p)
    }

    fn step(&mut self, op: Op, rng: &mut StdRng) -> String {
        let d = self.dir.clone();
        self.relocked = false;
        match op {
            Op::IdleLock => {
                if !self.locked || lock::needs_unlock(&d) {
                    return "not open".into();
                }
                self.relocked = lock::relock(&d);
                format!("idle lock: forgot the key: {}", self.relocked)
            }
            Op::Write => {
                if self.locked && lock::needs_unlock(&d) {
                    return "skipped (locked, not open)".into();
                }
                // All in the folder itself: outside the settings folder
                // (`CLOAK_CONFIG_DIR`, which this process can't set for one
                // scenario alone) a subfolder such as `send/` has a key of
                // its own; inside it, it shares the folder's (the CLI
                // transcripts cover that).
                let name = [
                    "ivpn.env",
                    "proton.env",
                    "identity.json",
                    "contacts.json",
                    "code.toml",
                    "keybindings.json",
                    "desktop.json",
                ][rng.random_range(0..7)];
                let secret: [u8; 16] = rng.random();
                let value = format!("SECRET_{}", vault::hex(&secret)).into_bytes();
                let written = match name {
                    // Through cloak-code's own writer for your settings.
                    "code.toml" | "keybindings.json" => cloak_code::config::write_user_file(
                        &self.path(name),
                        &String::from_utf8_lossy(&value),
                    )
                    .map_err(std::io::Error::other),
                    _ => vault::write(&self.path(name), &value),
                };
                match written {
                    Ok(()) => {
                        if name == "code.toml" {
                            self.hand_saved = false;
                        }
                        if !self.destroyed {
                            self.sealed
                                .insert(name.into(), std::fs::read(self.path(name)).unwrap());
                            self.secrets.insert(name.into(), value);
                        }
                        format!("wrote {name}")
                    }
                    Err(e) => format!("write {name}: {e}"),
                }
            }
            Op::HandSave => {
                // Saved in plaintext by hand (or by an older cloak), locked
                // or not: nothing reads it until the next real open or
                // lock, which take it in. Duress before then must not
                // leave it behind.
                let secret: [u8; 16] = rng.random();
                let value = format!("theme = \"t{}\"\n", vault::hex(&secret)).into_bytes();
                std::fs::write(self.path("code.toml"), &value).unwrap();
                if !self.destroyed {
                    self.sealed.remove("code.toml");
                    self.secrets.insert("code.toml".into(), value);
                    self.hand_saved = true;
                }
                "saved code.toml by hand".into()
            }
            Op::Lock => {
                if self.locked {
                    return "already locked".into();
                }
                match lock::lock_with_cost(&d, REAL_OR(self.destroyed), 10) {
                    Ok(()) => {
                        self.locked = true;
                        self.hand_saved = false;
                        if !self.destroyed
                            && self.secrets.contains_key("code.toml")
                            && let Ok(b) = std::fs::read(self.path("code.toml"))
                        {
                            self.sealed.insert("code.toml".into(), b);
                        }
                        "locked".into()
                    }
                    Err(e) => format!("lock: {e}"),
                }
            }
            Op::SetDuress | Op::ClearDuress => {
                if !self.locked {
                    return "not locked".into();
                }
                let set = matches!(op, Op::SetDuress);
                let real = REAL_OR(self.destroyed);
                let duress = if self.destroyed {
                    "a quite other phrase"
                } else {
                    DURESS
                };
                match lock::set_duress(&d, real, set.then_some(duress)) {
                    Ok(()) => {
                        // After the duress passphrase, its own one is
                        // what's real; one set again is another.
                        self.duress_set = set && !self.destroyed;
                        format!("duress {set}")
                    }
                    Err(e) => format!("duress: {e}"),
                }
            }
            Op::OpenReal | Op::OpenWrong | Op::OpenDuress => {
                if !self.locked {
                    return "not locked".into();
                }
                let p = match op {
                    Op::OpenReal => REAL,
                    Op::OpenWrong => WRONG,
                    _ => DURESS,
                };
                let r = self.open(p);
                if matches!(op, Op::OpenReal) && r.is_ok() {
                    // A program opened it, and reads its settings.
                    self.hand_saved = false;
                }
                if matches!(op, Op::OpenDuress) && self.duress_set && r.is_ok() {
                    self.destroyed = true;
                    self.duress_set = false;
                }
                format!("open {p}: {:?}", r.map_err(|e| e.kind()))
            }
            Op::Wipe => {
                let wiped = lock::wipe(&d);
                self.secrets.clear();
                self.sealed.clear();
                self.locked = false;
                self.duress_set = false;
                self.destroyed = false;
                self.lock_len = None;
                self.hand_saved = false;
                format!("wiped {} files", wiped.files.len())
            }
        }
    }

    fn check(&mut self, seed: u64, step: usize, op: Op) -> Result<(), String> {
        if matches!(op, Op::IdleLock) && self.locked {
            self.check_idle_lock(seed, step)?;
        }
        let d = &self.dir;
        // duress_hidden
        if let Ok(bytes) = std::fs::read(d.join(lock::LOCK_FILE)) {
            match self.lock_len {
                Some(n) if n != bytes.len() => {
                    return fail(
                        "duress_hidden",
                        seed,
                        step,
                        format!(
                            "vault.lock went from {n} to {} bytes after {op:?}",
                            bytes.len()
                        ),
                    );
                }
                _ => self.lock_len = Some(bytes.len()),
            }
        }
        if !std::fs::read_to_string(d.join("vpn.toml")).is_ok_and(|t| t.contains("kill_switch")) {
            return fail("wipe_destroys_keys", seed, step, "a plain setting went");
        }
        if matches!(op, Op::Wipe) {
            let left: Vec<PathBuf> = lock::encrypted(d);
            if d.join("vault.key").exists() || d.join(lock::LOCK_FILE).exists() || !left.is_empty()
            {
                return fail(
                    "wipe_destroys_keys",
                    seed,
                    step,
                    format!("left after a wipe: {left:?}"),
                );
            }
            return Ok(());
        }
        if self.destroyed {
            // Nothing from before: not there, and not readable put back.
            for (name, plain) in &self.secrets {
                if std::fs::read(self.path(name)).is_ok_and(|b| b == *plain) {
                    return fail(
                        "duress_destroys_keys",
                        seed,
                        step,
                        format!("{name}'s plaintext is still there"),
                    );
                }
            }
            for (name, sealed) in &self.sealed {
                if self.path(name).exists() {
                    // Written again since, under the decoy's key: not the old bytes.
                    if std::fs::read(self.path(name)).unwrap() == *sealed {
                        return fail(
                            "duress_destroys_keys",
                            seed,
                            step,
                            format!("{name} is still there"),
                        );
                    }
                }
            }
            if self.open(REAL).is_ok() {
                return fail(
                    "duress_destroys_keys",
                    seed,
                    step,
                    "the real passphrase still opens it",
                );
            }
            self.open(DURESS)
                .or_else(|_| self.open("a quite other phrase"))
                .map_err(|e| format!("duress_destroys_keys: seed {seed}, step {step}: the decoy doesn't open: {e}"))?;
            for (name, sealed) in &self.sealed {
                if put_back_opens(d, name, sealed) {
                    return fail(
                        "duress_destroys_keys",
                        seed,
                        step,
                        format!("{name} opens after the duress passphrase"),
                    );
                }
            }
            // It works as a vault.
            if vault::write(&self.path("seen.json"), b"[]").is_err() {
                return fail(
                    "duress_destroys_keys",
                    seed,
                    step,
                    "the decoy can't be written",
                );
            }
            return Ok(());
        }
        if self.locked {
            // real_until_duress
            if self.open(WRONG).is_ok() {
                return fail(
                    "real_until_duress",
                    seed,
                    step,
                    "a wrong passphrase opened it",
                );
            }
            self.open(REAL)
                .map_err(|e| format!("real_until_duress: seed {seed}, step {step}: {e}"))?;
        }
        let mut now_sealed = Vec::new();
        for (name, value) in &self.secrets {
            if self.hand_saved && name == "code.toml" {
                // Nobody has read it yet: still as saved.
                if std::fs::read(self.path(name)).ok().as_ref() != Some(value) {
                    return fail("real_until_duress", seed, step, "code.toml changed unread");
                }
                continue;
            }
            // As each reader does: a plaintext setting is taken in.
            match vault::read_settings(&self.path(name)) {
                Ok(Some(v)) if v == *value => {
                    if let Ok(b) = std::fs::read(self.path(name))
                        && vault::is_sealed(&b)
                    {
                        now_sealed.push((name.clone(), b));
                    }
                }
                other => {
                    return fail(
                        "real_until_duress",
                        seed,
                        step,
                        format!("{name}: {other:?}"),
                    );
                }
            }
        }
        self.sealed.extend(now_sealed);
        Ok(())
    }
}

impl World {
    /// `idle_lock_forgets_key`: right after the idle lock, before anything
    /// opens the vault again.
    fn check_idle_lock(&self, seed: u64, step: usize) -> Result<(), String> {
        let d = &self.dir;
        let name = "idle_lock_forgets_key";
        if !self.relocked {
            return fail(name, seed, step, "an open vault's key wasn't forgotten");
        }
        if lock::holds_key(d) || !lock::needs_unlock(d) {
            return fail(name, seed, step, "a key is still held after the idle lock");
        }
        let before: BTreeMap<String, Option<Vec<u8>>> = self
            .secrets
            .keys()
            .map(|n| (n.clone(), std::fs::read(self.path(n)).ok()))
            .collect();
        for (n, value) in &self.secrets {
            if self.hand_saved && n == "code.toml" {
                continue;
            }
            if let Ok(got) = vault::read(&self.path(n)) {
                return fail(
                    name,
                    seed,
                    step,
                    format!(
                        "{n} opened while locked{}",
                        if got == *value {
                            ", the secret itself"
                        } else {
                            ""
                        }
                    ),
                );
            }
        }
        if vault::write(&self.path("after-idle.json"), b"{}").is_ok() {
            return fail(name, seed, step, "a file was written while locked");
        }
        if lock::holds_key(d) {
            return fail(name, seed, step, "reading or writing brought the key back");
        }
        for (n, bytes) in before {
            if std::fs::read(self.path(&n)).ok() != bytes {
                return fail(name, seed, step, format!("{n} changed while locked"));
            }
        }
        Ok(())
    }
}

/// The passphrase that's real now: the duress one once it was used.
#[allow(non_snake_case)]
fn REAL_OR(destroyed: bool) -> &'static str {
    if destroyed { DURESS } else { REAL }
}

/// Whether the old bytes of `name`, put back where they were (as someone
/// with a copy could), open; what's there now is put back after.
fn put_back_opens(dir: &Path, name: &str, sealed: &[u8]) -> bool {
    let p = dir.join(name);
    let now = std::fs::read(&p).ok();
    std::fs::write(&p, sealed).unwrap();
    let opens = vault::read(&p).is_ok();
    match now {
        Some(b) => std::fs::write(&p, b).unwrap(),
        None => {
            let _ = std::fs::remove_file(&p);
        }
    }
    opens
}
