//! A passphrase for the vault, a duress passphrase, and wiping.
//!
//! All opt-in: a folder's master key normally lives in the keychain (or a
//! key file), and nothing here happens until you ask.
//!
//! - **Locking** (`cloak vault lock`): the master key moves out of the
//!   keychain and the key file into `vault.lock`, encrypted with a key
//!   derived from your passphrase (scrypt, then XChaCha20-Poly1305). From
//!   then on the vault opens only with the passphrase: asked for on the
//!   terminal (or taken from `CLOAK_VAULT_PASSPHRASE`), and in the desktop
//!   app's unlock screen.
//! - **A duress passphrase** (`cloak vault duress`): a second passphrase.
//!   Entered instead of the real one, it opens the vault as usual, as far
//!   as anyone can see, but on a new, empty one: first it destroys the
//!   real master key (both slots of `vault.lock` are written again, the
//!   real one replaced) and every file encrypted with it (overwritten,
//!   then removed). What's left looks like a cloak that was set up and
//!   never used, locked with the passphrase that was just entered.
//! - **Wiping** (`cloak wipe --now`, or the desktop app's shortcut): the
//!   same destruction, at once, without a decoy: the key file, the
//!   keychain entry, `vault.lock`, and the encrypted files.
//!
//! `vault.lock` always has two slots of the same size, in a random order:
//! the real one, and either the duress one or random bytes. Nobody without
//! a passphrase can tell whether a duress passphrase is set, and after it's
//! used the file has the same shape (the decoy's slot, and random bytes).
//! Unlocking always derives a key for both slots, so it takes as long
//! either way.
//!
//! What it can't hide: that cloak is installed (and that this version has
//! the feature), that the files are recent, and anything copied before
//! (a backup, a disk image) and the passphrase both: a copy made before
//! the duress passphrase was entered still opens with the real one.
//! Overwriting a file doesn't reliably erase it on an SSD or a journaling
//! or copy-on-write file system; what makes the data unreadable is that
//! its key is gone.
//!
//! Neither touches the system VPN: one that's running keeps its key in
//! memory and goes on; started again without its credentials, it can't
//! connect, and its kill switch (if on) holds the network, which
//! `cloak down` (as an administrator) releases. That needs nothing that
//! was wiped: the kill switch's record lives elsewhere, and every `cloak`
//! command says how.
//!
//! What `cloak vault lock`, `cloak vault duress`, the desktop app's idle
//! lock and `cloak wipe --now` do, in a program of your own (not run
//! here: it changes the folder it's given for good):
//!
//! ```no_run
//! use std::path::Path;
//! use cloak_reqwest::vault::{self, lock};
//!
//! let dir = Path::new("/home/me/.config/cloak");
//! let pass = "a long passphrase of my own";
//!
//! // The master key under a passphrase, out of the keychain.
//! lock::lock(dir, pass)?;
//! // A second passphrase that destroys everything when typed instead.
//! lock::set_duress(dir, pass, Some("another passphrase entirely"))?;
//!
//! // Forget the key in this process, as the idle lock does...
//! lock::relock(dir);
//! assert!(lock::needs_unlock(dir));
//! // ...and open it again.
//! lock::unlock(dir, pass)?;
//! let ivpn = vault::read(&dir.join("ivpn.env"))?;
//! # let _ = ivpn;
//!
//! // Destroy it all at once.
//! let wiped = lock::wipe(dir);
//! println!("{} files destroyed", wiped.files.len());
//! # Ok::<(), std::io::Error>(())
//! ```

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use super::{KEY_FILE, Key};

/// The locked master key, next to the files.
pub const LOCK_FILE: &str = "vault.lock";
/// What it starts with.
const MAGIC: &[u8] = b"CLOAKL1\n";
/// scrypt's cost (log2 of N): 2^17 (r=8, p=1), about 128 MiB and under a
/// second for each slot. The file records its cost, so one locked at an
/// earlier default still opens.
pub const COST: u8 = 17;
/// Earlier defaults, moved to [`COST`] when both slots are sealed anew
/// ([`set_duress`]).
const EARLIER_COSTS: &[u8] = &[16];
const SALT: usize = 16;
const NONCE: usize = 24;
/// A slot's content: its kind and a key.
const PLAIN: usize = 1 + 32;
const SLOT: usize = SALT + NONCE + PLAIN + 16;
const SLOTS: usize = 2;
/// The real master key.
const REAL: u8 = 1;
/// The duress passphrase's: it destroys the real one.
const DURESS: u8 = 2;
/// Set in the real slot's kind when a duress passphrase is set too: only
/// whoever opens the real slot can tell (`cloak vault status`).
const WITH_DURESS: u8 = 0x80;

/// Whether a duress passphrase is set, by folder: known only to a process
/// that opened the vault with the real passphrase (or set it up).
static DURESS_KNOWN: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

fn know_duress(dir: &Path, set: Option<bool>) {
    let mut known = DURESS_KNOWN.lock().unwrap();
    known.retain(|(d, _)| d != dir);
    if let Some(set) = set {
        known.push((dir.to_path_buf(), set));
    }
}

/// Whether `dir`'s vault has a duress passphrase: `None` unless this
/// process opened it with the real passphrase (or locked it, or set the
/// duress passphrase), since nobody else can tell. After the duress
/// passphrase was used, the new vault has none.
pub fn duress_set(dir: &Path) -> Option<bool> {
    DURESS_KNOWN
        .lock()
        .unwrap()
        .iter()
        .find(|(d, _)| d == dir)
        .map(|(_, s)| *s)
}

/// The environment variable a passphrase can come from, for scripts.
pub const PASSPHRASE_ENV: &str = "CLOAK_VAULT_PASSPHRASE";

/// Asks for the passphrase of the folder given (`None`: not here, or
/// cancelled).
pub type Prompt = Box<dyn Fn(&Path) -> Option<Zeroizing<String>> + Send + Sync>;

static PROMPT: Mutex<Option<Prompt>> = Mutex::new(None);

/// How this process asks for a locked vault's passphrase: the command line
/// asks on the terminal. Without one (and without
/// [`PASSPHRASE_ENV`]), a locked vault doesn't open, and says so.
pub fn set_prompt(prompt: Prompt) {
    *PROMPT.lock().unwrap() = Some(prompt);
}

/// Whether `dir`'s vault is locked with a passphrase.
pub fn is_locked(dir: &Path) -> bool {
    dir.join(LOCK_FILE).is_file()
}

/// Whether `dir`'s vault is locked and its key isn't open in this process
/// yet: the desktop app shows its unlock screen then.
pub fn needs_unlock(dir: &Path) -> bool {
    is_locked(dir)
        && !super::KEYS
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|m| m.get(dir).is_some_and(|k| k.master.is_some()))
}

/// Forgets the key this process holds for `dir`, as a new process would
/// start: for tests.
#[doc(hidden)]
pub fn forget(dir: &Path) {
    if let Some(m) = super::KEYS.lock().unwrap().as_mut() {
        m.remove(dir);
    }
    know_duress(dir, None);
}

/// Locks `dir`'s vault again in a running process: its master key is
/// wiped from memory (as are the keys made from it, which are never
/// kept), so nothing there opens until the passphrase is given again
/// ([`unlock`]). Only for a vault locked with a passphrase: one whose key
/// is in the keychain or a key file would just open again. Returns
/// whether a key was forgotten. The desktop app's idle lock.
pub fn relock(dir: &Path) -> bool {
    if !is_locked(dir) {
        return false;
    }
    let held = holds_key(dir);
    // Dropping the folder's keys zeroes them.
    if let Some(m) = super::KEYS.lock().unwrap().as_mut() {
        m.remove(dir);
    }
    know_duress(dir, None);
    held
}

/// Whether this process holds a key for `dir`'s vault (the master key, or
/// only the VPN's).
pub fn holds_key(dir: &Path) -> bool {
    super::KEYS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|m| m.contains_key(dir))
}

/// Opens `dir`'s vault now if it's locked and not open yet, asking for
/// the passphrase as anything that reads it would.
pub fn open(dir: &Path) -> io::Result<()> {
    if needs_unlock(dir) {
        super::master(dir, false)?;
    }
    Ok(())
}

fn err(kind: io::ErrorKind, text: impl Into<String>) -> io::Error {
    io::Error::new(kind, text.into())
}

fn wrong() -> io::Error {
    err(io::ErrorKind::PermissionDenied, "wrong passphrase")
}

/// The file's two slots, and its cost.
struct LockFile {
    cost: u8,
    slots: [[u8; SLOT]; SLOTS],
}

impl LockFile {
    fn read(dir: &Path) -> io::Result<LockFile> {
        let bytes = std::fs::read(dir.join(LOCK_FILE))?;
        let damaged = || {
            err(
                io::ErrorKind::InvalidData,
                format!("{}: damaged", dir.join(LOCK_FILE).display()),
            )
        };
        let rest = bytes.strip_prefix(MAGIC).ok_or_else(damaged)?;
        let (&cost, rest) = rest.split_first().ok_or_else(damaged)?;
        if rest.len() != SLOT * SLOTS || !(10..=22).contains(&cost) {
            return Err(damaged());
        }
        let mut slots = [[0u8; SLOT]; SLOTS];
        for (i, s) in slots.iter_mut().enumerate() {
            s.copy_from_slice(&rest[i * SLOT..(i + 1) * SLOT]);
        }
        Ok(LockFile { cost, slots })
    }

    fn header(cost: u8) -> Vec<u8> {
        [MAGIC, &[cost]].concat()
    }

    fn write(&self, dir: &Path) -> io::Result<()> {
        let mut out = LockFile::header(self.cost);
        for s in &self.slots {
            out.extend_from_slice(s);
        }
        super::write_private(&dir.join(LOCK_FILE), &out)
    }

    /// Opens whichever slot `passphrase` opens: its kind and key, and
    /// which slot. Derives a key for every slot, whatever it finds.
    fn open(&self, passphrase: &str) -> Option<(u8, Zeroizing<Key>, usize)> {
        let mut found = None;
        for (i, s) in self.slots.iter().enumerate() {
            let got = open_slot(self.cost, passphrase, s);
            if found.is_none() {
                found = got.map(|(kind, key)| (kind, key, i));
            }
        }
        found
    }
}

/// The key that opens a slot, from the passphrase and the slot's salt.
fn derive(cost: u8, passphrase: &str, salt: &[u8]) -> Zeroizing<Key> {
    let mut out = Zeroizing::new([0u8; 32]);
    let params = scrypt::Params::new(cost, 8, 1).expect("valid scrypt parameters");
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut out[..]).expect("32 bytes");
    out
}

fn seal_slot(cost: u8, passphrase: &str, kind: u8, key: &Key) -> [u8; SLOT] {
    let salt: [u8; SALT] = rand::random();
    let nonce: [u8; NONCE] = rand::random();
    let kek = derive(cost, passphrase, &salt);
    let mut plain = Zeroizing::new([0u8; PLAIN]);
    plain[0] = kind;
    plain[1..].copy_from_slice(key);
    let ct = XChaCha20Poly1305::new((&*kek).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain[..],
                aad: &LockFile::header(cost),
            },
        )
        .expect("encrypts");
    let mut out = [0u8; SLOT];
    out[..SALT].copy_from_slice(&salt);
    out[SALT..SALT + NONCE].copy_from_slice(&nonce);
    out[SALT + NONCE..].copy_from_slice(&ct);
    out
}

fn open_slot(cost: u8, passphrase: &str, slot: &[u8; SLOT]) -> Option<(u8, Zeroizing<Key>)> {
    let kek = derive(cost, passphrase, &slot[..SALT]);
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new((&*kek).into())
            .decrypt(
                XNonce::from_slice(&slot[SALT..SALT + NONCE]),
                Payload {
                    msg: &slot[SALT + NONCE..],
                    aad: &LockFile::header(cost),
                },
            )
            .ok()?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain[1..]);
    Some((plain[0], key))
}

/// A slot of random bytes: what an unused one looks like.
fn filler() -> [u8; SLOT] {
    let mut s = [0u8; SLOT];
    rand::Rng::fill(&mut rand::rng(), &mut s[..]);
    s
}

/// Two slots in a random order.
fn shuffled(a: [u8; SLOT], b: [u8; SLOT]) -> [[u8; SLOT]; SLOTS] {
    if rand::random::<bool>() {
        [a, b]
    } else {
        [b, a]
    }
}

/// Whether two passphrases are too much alike for one to be a duress
/// passphrase for the other: the same ignoring case and spaces, or a typo
/// or two apart. A slip of the fingers must never wipe anything.
pub fn too_alike(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> Vec<char> {
        s.chars()
            .filter(|c| !c.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect()
    };
    let (a, b) = (norm(a), norm(b));
    edits(&a, &b) <= 2
}

/// Levenshtein distance.
fn edits(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// The shortest passphrase taken.
pub const MIN_LEN: usize = 8;

fn check_new(passphrase: &str) -> io::Result<()> {
    if passphrase.chars().count() < MIN_LEN {
        return Err(err(
            io::ErrorKind::InvalidInput,
            format!("a passphrase needs at least {MIN_LEN} characters (several words are best)"),
        ));
    }
    Ok(())
}

/// Locks `dir`'s vault with `passphrase`: its master key (made now if it
/// has none) goes into `vault.lock`, and out of the keychain and the key
/// file. Stays open in this process.
pub fn lock(dir: &Path, passphrase: &str) -> io::Result<()> {
    lock_with_cost(dir, passphrase, COST)
}

/// [`lock`] with scrypt's cost (log2 of N) given: for tests, which can't
/// wait.
#[doc(hidden)]
pub fn lock_with_cost(dir: &Path, passphrase: &str, cost: u8) -> io::Result<()> {
    if is_locked(dir) {
        return Err(err(
            io::ErrorKind::AlreadyExists,
            "the vault is locked already: `cloak vault passphrase` changes the passphrase",
        ));
    }
    check_new(passphrase)?;
    let master = super::master(dir, true)?.ok_or_else(|| super::locked(dir))?;
    std::fs::create_dir_all(dir)?;
    // Settings still in plaintext (from before, or saved by hand) are
    // encrypted first: a locked vault leaves nothing of cloak's readable.
    for p in super::seal_settings(dir) {
        tracing::warn!("{p}");
    }
    LockFile {
        cost,
        slots: shuffled(seal_slot(cost, passphrase, REAL, &master), filler()),
    }
    .write(dir)?;
    // Only once the locked copy is there.
    forget_stored(dir);
    know_duress(dir, Some(false));
    Ok(())
}

/// Takes the key out of the keychain and the key file (overwritten first).
fn forget_stored(dir: &Path) {
    #[cfg(feature = "keychain")]
    if let Ok(entry) = super::keychain_entry(dir) {
        let _ = entry.delete_credential();
    }
    let _ = shred(&dir.join(KEY_FILE));
}

/// Opens `dir`'s locked vault with `passphrase`, for this process.
///
/// The duress passphrase opens it too, with no difference to see: having
/// destroyed the real key and the files encrypted with it, on a new key.
pub fn unlock(dir: &Path, passphrase: &str) -> io::Result<()> {
    let file = LockFile::read(dir)?;
    let (kind, key, _) = file.open(passphrase).ok_or_else(wrong)?;
    let key = match kind & !WITH_DURESS {
        REAL => {
            know_duress(dir, Some(kind & WITH_DURESS != 0));
            // What an earlier duress unlock didn't get to overwrite.
            let d = dir.to_path_buf();
            std::thread::spawn(move || shred_set_aside(&d));
            key
        }
        DURESS => {
            let k = decoy(dir, passphrase, file.cost)?;
            know_duress(dir, Some(false));
            k
        }
        _ => return Err(wrong()),
    };
    super::set_key(dir, *key);
    Ok(())
}

/// The duress passphrase was entered: destroys the real key and what it
/// encrypted, and leaves a new, empty vault locked with `passphrase`.
///
/// It takes about as long as a real unlock: the files are moved aside at
/// once (out of every place the vault reads), and overwritten in the
/// background; what's left of that when the process ends is overwritten
/// at the next unlock or wipe.
fn decoy(dir: &Path, passphrase: &str, cost: u8) -> io::Result<Zeroizing<Key>> {
    let key: Zeroizing<Key> = Zeroizing::new(rand::random());
    // The new lock first: whatever happens next, the real key is gone.
    LockFile {
        cost,
        slots: shuffled(seal_slot(cost, passphrase, REAL, &key), filler()),
    }
    .write(dir)?;
    forget_keys(dir);
    let _ = shred(&dir.join(KEY_FILE));
    let mut files = encrypted(dir);
    // Settings the vault covers, still plaintext (saved by hand, not read
    // since): they'd have been encrypted with the real key.
    for f in super::cover::covered_files(dir) {
        if !files.contains(&f) {
            files.push(f);
        }
    }
    let left = set_aside(dir, files);
    for f in left {
        let _ = shred(&f);
    }
    let d = dir.to_path_buf();
    std::thread::spawn(move || shred_set_aside(&d));
    Ok(key)
}

/// Where files to overwrite wait, in the settings folder: `.shred-HEX`.
const SET_ASIDE: &str = ".shred-";

/// Moves `files` into a new `.shred-HEX` folder in `dir` (a rename: no
/// work to see). What couldn't be moved is given back.
fn set_aside(dir: &Path, files: Vec<PathBuf>) -> Vec<PathBuf> {
    let to = dir.join(format!("{SET_ASIDE}{:016x}", rand::random::<u64>()));
    if std::fs::create_dir(&to).is_err() {
        return files;
    }
    let mut left = Vec::new();
    for (i, f) in files.into_iter().enumerate() {
        if std::fs::rename(&f, to.join(i.to_string())).is_err() {
            left.push(f);
        }
    }
    left
}

/// Overwrites and removes every file set aside in `dir`.
fn shred_set_aside(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if !e.file_name().to_string_lossy().starts_with(SET_ASIDE) {
            continue;
        }
        let p = e.path();
        if let Ok(files) = std::fs::read_dir(&p) {
            for f in files.flatten() {
                let _ = shred(&f.path());
            }
        }
        let _ = std::fs::remove_dir(&p);
    }
}

/// Takes `dir`'s key out of this process and the keychain.
fn forget_keys(dir: &Path) -> bool {
    if let Some(map) = super::KEYS.lock().unwrap().as_mut() {
        map.remove(dir);
    }
    #[cfg(feature = "keychain")]
    if let Ok(entry) = super::keychain_entry(dir) {
        return entry.delete_credential().is_ok();
    }
    false
}

/// Asks for the passphrase (see [`set_prompt`]) and opens the vault: the
/// key, for [`super::master`].
pub(super) fn open_asking(dir: &Path) -> io::Result<Zeroizing<Key>> {
    let opened = |p: &str| -> io::Result<Zeroizing<Key>> {
        unlock(dir, p)?;
        super::KEYS
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|m| m.get(dir))
            .and_then(|k| k.master)
            .map(Zeroizing::new)
            .ok_or_else(wrong)
    };
    if let Ok(p) = std::env::var(PASSPHRASE_ENV).map(Zeroizing::new) {
        return opened(&p).map_err(|e| {
            err(
                e.kind(),
                format!(
                    "{e} (from {PASSPHRASE_ENV}): the vault in {} stays locked",
                    dir.display()
                ),
            )
        });
    }
    let prompt = PROMPT.lock().unwrap();
    #[cfg(feature = "cli")]
    let terminal: Prompt = Box::new(|dir: &Path| {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return None;
        }
        ask(&format!("Passphrase for the vault in {}: ", dir.display()))
    });
    #[cfg(feature = "cli")]
    let ask = prompt.as_ref().unwrap_or(&terminal);
    #[cfg(not(feature = "cli"))]
    let Some(ask) = prompt.as_ref() else {
        return Err(not_asked(dir));
    };
    #[cfg(feature = "cli")]
    if prompt.is_none() && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(not_asked(dir));
    }
    for _ in 0..3 {
        let Some(p) = ask(dir) else { break };
        match opened(&p) {
            Ok(k) => return Ok(k),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("Wrong passphrase.");
            }
            Err(e) => return Err(e),
        }
    }
    Err(err(
        io::ErrorKind::PermissionDenied,
        format!("the vault in {} stays locked", dir.display()),
    ))
}

fn not_asked(dir: &Path) -> io::Error {
    err(
        io::ErrorKind::PermissionDenied,
        format!(
            "the vault in {} is locked with a passphrase: run this in a terminal to be \
             asked for it, or set {PASSPHRASE_ENV}",
            dir.display()
        ),
    )
}

/// Asks for a passphrase: on the terminal without showing it, or as a
/// line of standard input when that isn't one (for scripts).
#[cfg(feature = "cli")]
pub fn ask(prompt: &str) -> Option<Zeroizing<String>> {
    use std::io::{BufRead, IsTerminal};
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).ok().map(Zeroizing::new);
    }
    let mut line = Zeroizing::new(String::new());
    let n = std::io::stdin().lock().read_line(&mut line).ok()?;
    let text = line.trim_end_matches(['\r', '\n']);
    (n > 0).then(|| Zeroizing::new(text.to_string()))
}

/// The real passphrase's slot, checked: its key, where it is, and its
/// kind (with [`WITH_DURESS`]). The duress passphrase here does what it
/// does anywhere, and then goes on as the decoy's passphrase.
fn real(dir: &Path, passphrase: &str) -> io::Result<(LockFile, Zeroizing<Key>, usize, u8)> {
    let file = LockFile::read(dir)?;
    match file.open(passphrase) {
        Some((kind, key, i)) if kind & !WITH_DURESS == REAL => Ok((file, key, i, kind)),
        Some((DURESS, _, _)) => {
            decoy(dir, passphrase, file.cost)?;
            know_duress(dir, Some(false));
            let file = LockFile::read(dir)?;
            match file.open(passphrase) {
                Some((REAL, key, i)) => Ok((file, key, i, REAL)),
                _ => Err(wrong()),
            }
        }
        _ => Err(wrong()),
    }
}

/// Changes the passphrase (the duress one, if set, stays).
pub fn change(dir: &Path, old: &str, new: &str) -> io::Result<()> {
    check_new(new)?;
    let (mut file, key, i, kind) = real(dir, old)?;
    file.slots[i] = seal_slot(file.cost, new, kind, &key);
    file.write(dir)?;
    super::set_key(dir, *key);
    know_duress(dir, Some(kind & WITH_DURESS != 0));
    Ok(())
}

/// Sets the duress passphrase (`None`: takes it away), with the real one.
pub fn set_duress(dir: &Path, real_passphrase: &str, duress: Option<&str>) -> io::Result<()> {
    let (file, key, _, _) = real(dir, real_passphrase)?;
    // Both slots are sealed anew here, so a vault locked at an earlier
    // default cost moves to the current one. (Nowhere else can: the
    // other slot may hold a duress passphrase, which only this knows.)
    let cost = if EARLIER_COSTS.contains(&file.cost) {
        COST
    } else {
        file.cost
    };
    let other = match duress {
        Some(d) => {
            check_new(d)?;
            if too_alike(d, real_passphrase) {
                return Err(err(
                    io::ErrorKind::InvalidInput,
                    "the duress passphrase is too like the real one: a typo could wipe \
                     everything. Choose something quite different",
                ));
            }
            // Its slot holds no key, only its kind.
            seal_slot(cost, d, DURESS, &[0; 32])
        }
        None => filler(),
    };
    // The real slot again, saying whether there's a duress one.
    let kind = if duress.is_some() {
        REAL | WITH_DURESS
    } else {
        REAL
    };
    LockFile {
        cost,
        slots: shuffled(seal_slot(cost, real_passphrase, kind, &key), other),
    }
    .write(dir)?;
    super::set_key(dir, *key);
    know_duress(dir, Some(duress.is_some()));
    Ok(())
}

/// Takes the passphrase away: the key goes back to the keychain (or a key
/// file), as before [`lock`].
pub fn unlock_for_good(dir: &Path, passphrase: &str) -> io::Result<()> {
    let (_, key, _, _) = real(dir, passphrase)?;
    super::store(dir, &key)?;
    shred(&dir.join(LOCK_FILE))?;
    super::set_key(dir, *key);
    know_duress(dir, None);
    Ok(())
}

/// What [`wipe`] did.
#[derive(Debug, Default)]
pub struct Wiped {
    /// Files destroyed (the key's places, and what it encrypted).
    pub files: Vec<PathBuf>,
    /// Whether a keychain entry was removed.
    pub keychain: bool,
    /// What couldn't be removed.
    pub problems: Vec<String>,
}

/// Destroys `dir`'s vault at once: the master key wherever it's kept (the
/// keychain, the key file, `vault.lock`), the copy in this process, and
/// every file it encrypted. Nothing asks: the command line and the app ask
/// first.
pub fn wipe(dir: &Path) -> Wiped {
    destroy(dir, true)
}

/// See [`wipe`]; `lock_too`: `vault.lock` as well (not when a decoy's was
/// just written).
fn destroy(dir: &Path, lock_too: bool) -> Wiped {
    let mut out = Wiped {
        // This process's copy first.
        keychain: forget_keys(dir),
        ..Wiped::default()
    };
    if lock_too {
        know_duress(dir, None);
    }
    // What a duress unlock left to overwrite.
    shred_set_aside(dir);
    let mut files = vec![dir.join(KEY_FILE)];
    if lock_too {
        files.push(dir.join(LOCK_FILE));
    }
    files.extend(encrypted(dir));
    // Settings the vault covers, still plaintext (saved by hand, not read
    // since): they'd have been encrypted with this key.
    for f in super::cover::covered_files(dir) {
        if !files.contains(&f) {
            files.push(f);
        }
    }
    for f in files {
        match shred(&f) {
            Ok(true) => out.files.push(f),
            Ok(false) => {}
            Err(e) => out.problems.push(format!("{}: {e}", f.display())),
        }
    }
    out
}

/// Every file in `dir` (and below) the vault encrypted: those it names
/// ([`super::secret_files`]), and any other that starts as its files do
/// (cloak-code's, the desktop app's history, cloak-agents' audit log).
pub fn encrypted(dir: &Path) -> Vec<PathBuf> {
    let mut out = super::secret_files(dir);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                stack.push(p);
            } else if t.is_file() && !out.contains(&p) && sealed_or_audit(&p) {
                out.push(p);
            }
        }
    }
    out
}

pub(super) fn sealed_or_audit(p: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 8];
    let n = std::fs::File::open(p)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    let head = &head[..n];
    super::is_sealed(head)
        || head == super::MAGIC_HISTORY_V1
        // cloak-agents' audit log seals line by line.
        || p.parent().is_some_and(|d| d.ends_with(super::AGENTS_DIR))
            && p.extension().is_some_and(|x| x == "log" || x == "jsonl")
}

/// Overwrites a file with random bytes, then removes it. `Ok(false)` if
/// there was none.
pub fn shred(path: &Path) -> io::Result<bool> {
    let len = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    // Best effort: an SSD or a copy-on-write file system may keep the old
    // blocks; the key being gone is what counts.
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
        let mut left = len;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            rand::Rng::fill(&mut rand::rng(), &mut buf[..n]);
            if f.write_all(&buf[..n]).is_err() {
                break;
            }
            left -= n as u64;
        }
        let _ = f.sync_all();
        buf.zeroize();
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-lock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn forget(d: &Path) {
        super::forget(d);
    }

    fn relock(d: &Path, pass: &str) {
        // As `lock` does, cheaply.
        let key = super::super::master(d, false).unwrap().unwrap();
        LockFile {
            cost: 10,
            slots: shuffled(seal_slot(10, pass, REAL, &key), filler()),
        }
        .write(d)
        .unwrap();
    }

    #[test]
    fn locked_opens_only_with_the_passphrase() {
        let d = dir("lock");
        super::super::write(&d.join("x.env"), b"SECRET=1").unwrap();
        lock(&d, "correct horse battery").unwrap();
        relock(&d, "correct horse battery");
        assert!(!d.join(KEY_FILE).exists());
        assert_eq!(super::super::keeper(&d), Some("passphrase"));
        forget(&d);
        assert!(needs_unlock(&d));
        // No way to ask: it says how.
        let e = super::super::read(&d.join("x.env")).unwrap_err();
        assert!(e.to_string().contains(PASSPHRASE_ENV), "{e}");
        assert_eq!(
            unlock(&d, "wrong horse").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        unlock(&d, "correct horse battery").unwrap();
        assert_eq!(super::super::read(&d.join("x.env")).unwrap(), b"SECRET=1");
        // Changed, then taken away: back to a key file.
        change(&d, "correct horse battery", "staple the horse").unwrap();
        forget(&d);
        unlock(&d, "staple the horse").unwrap();
        unlock_for_good(&d, "staple the horse").unwrap();
        assert!(!is_locked(&d) && d.join(KEY_FILE).exists());
        forget(&d);
        assert_eq!(super::super::read(&d.join("x.env")).unwrap(), b"SECRET=1");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Locked again in the same process (the desktop app's idle lock): no
    /// key is held and nothing opens until the passphrase is given again.
    #[test]
    fn relocked_holds_no_key_until_unlocked() {
        let d = dir("relock");
        super::super::write(&d.join("x.env"), b"SECRET=1").unwrap();
        // Not locked with a passphrase: nothing to forget.
        assert!(!super::relock(&d));
        assert!(holds_key(&d));
        lock(&d, "correct horse battery").unwrap();
        assert!(holds_key(&d) && !needs_unlock(&d));
        assert!(super::relock(&d));
        assert!(!holds_key(&d) && needs_unlock(&d));
        assert!(super::super::read(&d.join("x.env")).is_err());
        assert!(super::super::write(&d.join("y.env"), b"SECRET=2").is_err());
        assert!(!holds_key(&d), "a failed read or write kept a key");
        assert!(!super::relock(&d), "nothing left to forget");
        unlock(&d, "correct horse battery").unwrap();
        assert_eq!(super::super::read(&d.join("x.env")).unwrap(), b"SECRET=1");
        forget(&d);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The duress passphrase destroys the real key and the files, and
    /// opens an empty vault that looks like any other; the real
    /// passphrase works until then, and nothing opens after.
    #[test]
    fn duress_destroys_and_opens_a_decoy() {
        let d = dir("duress");
        super::super::write(&d.join("x.env"), b"SECRET=1").unwrap();
        std::fs::create_dir_all(d.join("send")).unwrap();
        super::super::write(&d.join("send/contacts.json"), b"[\"sam\"]").unwrap();
        std::fs::write(d.join("config.toml"), "kill_switch = true\n").unwrap();
        lock(&d, "correct horse battery").unwrap();
        relock(&d, "correct horse battery");
        let before = std::fs::read(d.join(LOCK_FILE)).unwrap();
        set_duress(&d, "correct horse battery", Some("tuesday in paris")).unwrap();
        let with = std::fs::read(d.join(LOCK_FILE)).unwrap();
        // The same shape with or without one.
        assert_eq!(before.len(), with.len());
        assert_eq!(before[..MAGIC.len() + 1], with[..MAGIC.len() + 1]);
        // Too like the real one: refused.
        let e = set_duress(&d, "correct horse battery", Some("Correct horse batery")).unwrap_err();
        assert!(e.to_string().contains("too like"), "{e}");
        // The real one still works.
        forget(&d);
        unlock(&d, "correct horse battery").unwrap();
        assert_eq!(super::super::read(&d.join("x.env")).unwrap(), b"SECRET=1");
        let real_key = super::super::master(&d, false).unwrap().unwrap();
        let sealed = std::fs::read(d.join("x.env")).unwrap();
        // Under duress.
        forget(&d);
        unlock(&d, "tuesday in paris").unwrap();
        assert!(!d.join("x.env").exists() && !d.join("send/contacts.json").exists());
        assert!(d.join("config.toml").exists());
        let decoy = super::super::master(&d, false).unwrap().unwrap();
        assert_ne!(*decoy, *real_key);
        // It works as a vault, and looks like one: two slots.
        super::super::write(&d.join("y.env"), b"NEW=1").unwrap();
        assert_eq!(std::fs::read(d.join(LOCK_FILE)).unwrap().len(), with.len());
        // The real passphrase opens nothing now.
        forget(&d);
        assert!(unlock(&d, "correct horse battery").is_err());
        unlock(&d, "tuesday in paris").unwrap();
        assert_eq!(super::super::read(&d.join("y.env")).unwrap(), b"NEW=1");
        // The old file's copy can't be opened with anything left.
        let file = LockFile::read(&d).unwrap();
        for s in &file.slots {
            assert!(open_slot(file.cost, "correct horse battery", s).is_none());
        }
        assert!(super::super::open(&decoy, "x.env", &sealed).is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn wipe_destroys_every_key_and_file() {
        let d = dir("wipe");
        super::super::write(&d.join("x.env"), b"SECRET=1").unwrap();
        std::fs::create_dir_all(d.join("code")).unwrap();
        super::super::write(&d.join("code/keys.json"), b"{}").unwrap();
        std::fs::write(d.join("config.toml"), "kill_switch = true\n").unwrap();
        let w = wipe(&d);
        assert!(w.problems.is_empty(), "{:?}", w.problems);
        assert!(!d.join(KEY_FILE).exists());
        assert!(!d.join("x.env").exists() && !d.join("code/keys.json").exists());
        assert!(d.join("config.toml").exists());
        assert_eq!(super::super::keeper(&d), None);
        // A new start: a new key, nothing of the old.
        super::super::write(&d.join("x.env"), b"A=2").unwrap();
        assert_eq!(super::super::read(&d.join("x.env")).unwrap(), b"A=2");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Only whoever opened the real slot can tell whether there's a duress
    /// passphrase.
    #[test]
    fn duress_known_only_to_the_owner() {
        let d = dir("known");
        super::super::write(&d.join("x.env"), b"A=1").unwrap();
        lock(&d, "correct horse battery").unwrap();
        relock(&d, "correct horse battery");
        assert_eq!(duress_set(&d), Some(false));
        set_duress(&d, "correct horse battery", Some("tuesday in paris")).unwrap();
        assert_eq!(duress_set(&d), Some(true));
        forget(&d);
        assert_eq!(duress_set(&d), None);
        unlock(&d, "correct horse battery").unwrap();
        assert_eq!(duress_set(&d), Some(true));
        // Kept across a new passphrase.
        change(&d, "correct horse battery", "staple the horse").unwrap();
        forget(&d);
        unlock(&d, "staple the horse").unwrap();
        assert_eq!(duress_set(&d), Some(true));
        set_duress(&d, "staple the horse", None).unwrap();
        forget(&d);
        unlock(&d, "staple the horse").unwrap();
        assert_eq!(duress_set(&d), Some(false));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Locking encrypts the settings still in plaintext.
    #[test]
    fn lock_takes_in_plain_settings() {
        let d = dir("plainset");
        std::fs::write(d.join("code.toml"), "theme = \"dark\"\n").unwrap();
        lock(&d, "correct horse battery").unwrap();
        assert!(super::super::is_sealed(
            &std::fs::read(d.join("code.toml")).unwrap()
        ));
        let w = wipe(&d);
        assert!(w.files.contains(&d.join("code.toml")), "{:?}", w.files);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A vault locked at an earlier default cost moves to the current one
    /// when both slots are sealed anew; one at another cost (tests') stays.
    #[test]
    fn earlier_costs_move_up() {
        let d = dir("cost");
        super::super::write(&d.join("x.env"), b"SECRET=1").unwrap();
        let key = super::super::master(&d, false).unwrap().unwrap();
        LockFile {
            cost: 16,
            slots: shuffled(seal_slot(16, "correct horse battery", REAL, &key), filler()),
        }
        .write(&d)
        .unwrap();
        forget_stored(&d);
        forget(&d);
        set_duress(&d, "correct horse battery", None).unwrap();
        assert_eq!(LockFile::read(&d).unwrap().cost, COST);
        forget(&d);
        unlock(&d, "correct horse battery").unwrap();
        assert_eq!(super::super::read(&d.join("x.env")).unwrap(), b"SECRET=1");
        relock(&d, "correct horse battery");
        set_duress(&d, "correct horse battery", None).unwrap();
        assert_eq!(LockFile::read(&d).unwrap().cost, 10);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Under duress the unlock returns at once: the files are moved out
    /// of the way (none left where they were, none read as the vault's),
    /// and overwritten in the background or at the next wipe.
    #[test]
    fn duress_unlock_does_its_work_out_of_sight() {
        let d = dir("duress-quick");
        for i in 0..200 {
            super::super::write(&d.join(format!("f{i}.env")), &vec![7u8; 64 * 1024]).unwrap();
        }
        relock(&d, "correct horse battery");
        set_duress(&d, "correct horse battery", Some("tuesday in paris")).unwrap();
        forget(&d);
        let files_before = encrypted(&d);
        assert_eq!(files_before.len(), 200);
        unlock(&d, "tuesday in paris").unwrap();
        for f in &files_before {
            assert!(!f.exists(), "{}", f.display());
        }
        // Whatever is left to overwrite is gone after a wipe.
        let w = wipe(&d);
        assert!(w.problems.is_empty(), "{:?}", w.problems);
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(SET_ASIDE))
            .collect();
        assert!(left.is_empty());
        assert!(encrypted(&d).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn alike() {
        assert!(too_alike("correct horse", "Correct Horse"));
        assert!(too_alike("correct horse", "corect hors"));
        assert!(!too_alike("correct horse", "tuesday in paris"));
    }
}
