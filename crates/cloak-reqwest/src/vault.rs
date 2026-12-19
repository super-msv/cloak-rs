//! Encryption at rest for everything sensitive the cloak tools keep: VPN
//! credentials and WireGuard configs, cloak-send's identity, contacts and
//! groups, and the desktop app's message history.
//!
//! As Signal Desktop does: one random 256-bit master key per folder, kept
//! by the operating system: the Secret Service on Linux, the Keychain on
//! macOS, the Credential Manager on Windows (feature `keychain`). Where
//! there is none (a server, a container, root), it's a file next to them
//! that only the user can read. That guards against a copy of one file, not
//! against a copy or backup of the whole folder: there the keychain is what
//! protects them.
//!
//! Each kind of file ([`Purpose`]) is encrypted (XChaCha20-Poly1305) with
//! its own key, derived from the master key with HKDF-SHA256, and the
//! encryption authenticates the format and the file's name in its folder:
//! a file can't be passed off as another.
//!
//! Plaintext files from before the vault are encrypted the first time (see
//! [`seal_existing`]); once a folder has a key, a plaintext file in it is
//! refused, since anyone could have put it there. Files from 0.7 (the
//! master key itself, without the name) are read once: the first time
//! one is read or anything is written, every 0.7 file in the folder is
//! written again in this format, bound to the name it has then. After
//! that (once anything in the folder is in this format) a 0.7 file is
//! refused: it can only be an old copy someone put back, or another file
//! renamed.
//!
//! Only the settings folder ([`crate::envfile::config_dir`]) uses the
//! keychain: other folders (tests, `--dir`) keep their key in a file, so
//! nothing but the real settings ever touches the user's keychain.
//! `CLOAK_KEYCHAIN=off` keeps the settings folder's key in a file too.
//!
//! The system VPN (root) can't reach the keychain: whoever starts it hands
//! it the key to the VPN's files only ([`export_vpn_key`], [`set_vpn_key`]).
//!
//! Opt-in, a passphrase can lock the master key instead (in `vault.lock`),
//! with a duress passphrase that destroys it, and the whole vault can be
//! wiped at once: see [`lock`].
//!
//! Settings files cloak writes for you (`code.toml`, `keybindings.json`,
//! the desktop app's choices, ...) are in the vault too: a plaintext one
//! (from before, or saved by hand) is encrypted the first time it's read
//! ([`read_settings`]). What's left unencrypted in the settings folder,
//! and why, is [`unencrypted`]'s list (`cloak vault status`): see
//! [`cover`].
//!
//! Not covered: putting back an older copy of a whole file (or folder)
//! from a backup. Each file is authentic, just old; a counter that could
//! tell would have to live outside the folder (in the keychain, written on
//! every change), and someone who can write to the folder can as well
//! change what runs cloak.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroize;
/// Wipes what it holds when dropped: for keys and their text.
pub use zeroize::Zeroizing;

pub mod cover;
pub mod lock;

pub use cover::{
    Status, Unencrypted, read_only, read_settings, read_settings_to_string, seal_settings,
    set_read_only, status, unencrypted, unencrypted_cache,
};

/// What an encrypted file starts with.
pub const MAGIC: &[u8] = b"CLOAKV2\n";
/// Files from 0.7: the master key itself, with only the magic as AAD.
/// Written again as [`MAGIC`] the first time the folder is used, refused
/// after.
const MAGIC_V1: &[u8] = b"CLOAKV1\n";
/// The desktop app's history from before it moved into the vault: the app
/// moves it over itself (its key is elsewhere), so it's left alone here.
pub const MAGIC_HISTORY_V1: &[u8] = b"CLOAKH1\n";
const NONCE: usize = 24;
const KEY_FILE: &str = "vault.key";
#[cfg(feature = "keychain")]
const SERVICE: &str = "cloak";
/// The desktop app's message history, in `send/`.
pub const HISTORY_FILE: &str = "desktop-history.enc";

/// cloak-send's encrypted files, in `send/`.
pub const SEND_FILES: &[&str] = &[
    "identity.json",
    "contacts.json",
    "groups.json",
    "seen.json",
    "sent.json",
    "prekeys.json",
    "timers.json",
    HISTORY_FILE,
];

/// cloak-agents' folder, in the settings folder.
pub const AGENTS_DIR: &str = "agents";

/// A vault key: 32 bytes for XChaCha20-Poly1305.
pub type Key = [u8; 32];

/// What a file is for. Each has its own key, derived from the folder's
/// master key, so a process given one (the system VPN gets
/// [`Purpose::Vpn`]'s only) can't open the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// VPN credentials and WireGuard configs: `*.env`, `*.conf`.
    Vpn,
    /// The desktop app's message history.
    History,
    /// cloak-code's API keys, secrets and sessions: `code/...`.
    Code,
    /// cloak-send's identity, contacts, groups and state: anything else.
    Send,
    /// cloak-agents' files, in `agents/`: agent profiles, the credentials
    /// they may use, their memory and the audit log.
    Agents,
    /// Settings cloak writes for you: `code.toml`, `keybindings.json`, the
    /// desktop app's choices, the plugins' list (see
    /// [`cover::SETTINGS_FILES`]).
    Settings,
}

impl Purpose {
    /// The purpose of the file called `name` (its path in its folder).
    pub fn of(name: &str) -> Purpose {
        let file = name.rsplit('/').next().unwrap_or(name);
        if name.starts_with("agents/") {
            Purpose::Agents
        } else if file.ends_with(".env")
            || file.ends_with(".conf")
            // Changes to the system VPN's settings made while it's off:
            // the VPN reads them when it starts, with its key only.
            || name == cover::VPN_CHANGES
        {
            Purpose::Vpn
        } else if cover::SETTINGS_FILES.contains(&name) {
            Purpose::Settings
        } else if file.starts_with("desktop-history") {
            Purpose::History
        } else if name.starts_with("code/") {
            Purpose::Code
        } else {
            Purpose::Send
        }
    }

    fn label(self) -> &'static [u8] {
        match self {
            Purpose::Vpn => b"cloak vault v2: vpn",
            Purpose::History => b"cloak vault v2: history",
            Purpose::Code => b"cloak vault v2: code",
            Purpose::Send => b"cloak vault v2: send",
            Purpose::Agents => b"cloak vault v2: agents",
            Purpose::Settings => b"cloak vault v2: settings",
        }
    }
}

/// The key for one purpose: HKDF-SHA256 of the master key.
fn subkey(master: &Key, purpose: Purpose) -> Zeroizing<Key> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, master)
        .expand(purpose.label(), &mut out[..])
        .expect("32 bytes is a valid length");
    out
}

/// A folder's keys: the master key (which makes the others), or only the
/// VPN's, as handed to the system VPN. Wiped when dropped.
struct Keys {
    master: Option<Key>,
    vpn: Option<Key>,
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.master.zeroize();
        self.vpn.zeroize();
    }
}

impl Keys {
    fn get(&self, purpose: Purpose) -> Option<Zeroizing<Key>> {
        match (&self.master, purpose) {
            (Some(m), p) => Some(subkey(m, p)),
            (None, Purpose::Vpn) => self.vpn.map(Zeroizing::new),
            (None, _) => None,
        }
    }
}

/// Keys found or handed over, by folder.
static KEYS: Mutex<Option<HashMap<PathBuf, Keys>>> = Mutex::new(None);

fn remember(dir: &Path, keys: Keys) {
    KEYS.lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(dir.to_path_buf(), keys);
}

/// Whether these bytes are an encrypted file.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC) || bytes.starts_with(MAGIC_V1)
}

/// The folder whose key protects `path`: the settings folder for anything
/// in it, else the file's own folder.
fn root_of(path: &Path) -> PathBuf {
    if let Some(dir) = crate::envfile::config_dir()
        && path.starts_with(&dir)
    {
        return dir;
    }
    if let Some(dir) = ROOTS.lock().unwrap().iter().find(|d| path.starts_with(d)) {
        return dir.clone();
    }
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// Folders treated as a settings folder (see [`treat_as_settings`]).
static ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Treats `dir` as a settings folder: every file in it and below shares
/// its key (and its lock), as in the real one. For tests and simulations,
/// which can't point `CLOAK_CONFIG_DIR` at a folder of their own.
#[doc(hidden)]
pub fn treat_as_settings(dir: &Path) {
    let mut roots = ROOTS.lock().unwrap();
    if !roots.iter().any(|d| d == dir) {
        roots.push(dir.to_path_buf());
    }
}

/// Whether `dir` is a settings folder: the real one, or one treated as it.
fn is_settings_root(dir: &Path) -> bool {
    crate::envfile::config_dir().is_some_and(|d| d == dir)
        || ROOTS.lock().unwrap().iter().any(|d| d == dir)
}

/// `path`'s name in its folder (`send/contacts.json`), always with `/`.
/// Outside the settings folder a file's folder is its root; one in a folder
/// called `agents` is still named `agents/...`, so it gets that purpose.
fn name_in(root: &Path, path: &Path) -> String {
    if root.file_name().is_some_and(|n| n == AGENTS_DIR)
        && crate::envfile::config_dir().is_none_or(|d| !path.starts_with(&d))
        && !is_settings_root(root)
        && let Some(file) = path.file_name()
    {
        return format!("{AGENTS_DIR}/{}", file.to_string_lossy());
    }
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `dir` keeps its key in the keychain: only the settings folder,
/// and not with `CLOAK_KEYCHAIN=off` (a key file instead).
#[cfg(feature = "keychain")]
fn is_settings(dir: &Path) -> bool {
    let off = std::env::var("CLOAK_KEYCHAIN").is_ok_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "off" | "0" | "no" | "false"
        )
    });
    !off && crate::envfile::config_dir().is_some_and(|d| d == dir)
}

/// Uses this master key for `dir` instead of looking for one.
pub fn set_key(dir: &Path, key: Key) {
    remember(
        dir,
        Keys {
            master: Some(key),
            vpn: None,
        },
    );
}

/// Uses this key for `dir`'s VPN files, and opens nothing else there: for
/// the system VPN, which can't reach the keychain and is handed the key
/// [`export_vpn_key`] gave whoever started it.
pub fn set_vpn_key(dir: &Path, key: Key) {
    remember(
        dir,
        Keys {
            master: None,
            vpn: Some(key),
        },
    );
}

/// The key to `dir`'s VPN files if there is one yet, to hand to the system
/// VPN (see [`set_vpn_key`]); never the master key. Files from 0.7 are
/// encrypted again first, so it opens them.
pub fn export_vpn_key(dir: &Path) -> io::Result<Option<Zeroizing<Key>>> {
    if master(dir, false)?.is_some() {
        for p in seal_existing(dir) {
            tracing::warn!("{p}");
        }
    }
    key_for(dir, Purpose::Vpn, false)
}

/// Where `dir`'s key is kept: "passphrase" (locked, see [`lock`]),
/// "keychain", "file", or `None` before anything was encrypted there.
pub fn keeper(dir: &Path) -> Option<&'static str> {
    if lock::is_locked(dir) {
        return Some("passphrase");
    }
    #[cfg(feature = "keychain")]
    if is_settings(dir) && keychain_get(dir).ok().flatten().is_some() {
        return Some("keychain");
    }
    dir.join(KEY_FILE).exists().then_some("file")
}

/// [`keeper`] of the folder whose key protects `path`.
pub fn keeper_of(path: &Path) -> Option<&'static str> {
    keeper(&root_of(path))
}

fn key_for(dir: &Path, purpose: Purpose, create: bool) -> io::Result<Option<Zeroizing<Key>>> {
    if let Some(keys) = KEYS.lock().unwrap().as_ref().and_then(|m| m.get(dir)) {
        return Ok(keys.get(purpose));
    }
    Ok(master(dir, create)?.map(|m| subkey(&m, purpose)))
}

/// `dir`'s master key: found (and kept for next time), or made if `create`.
fn master(dir: &Path, create: bool) -> io::Result<Option<Zeroizing<Key>>> {
    if let Some(keys) = KEYS.lock().unwrap().as_ref().and_then(|m| m.get(dir)) {
        return Ok(keys.master.map(Zeroizing::new));
    }
    let key = match find(dir)? {
        Some(k) => k,
        // Files encrypted with a key that isn't here (a locked keychain, a
        // session without one): a new key would leave them unreadable to
        // each other. Better to fail.
        None if create && any_sealed(dir) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "the key to the encrypted settings in {} isn't available \
                     (is the keychain locked, or is this another login?)",
                    dir.display()
                ),
            ));
        }
        None if create => make(dir)?,
        None => return Ok(None),
    };
    set_key(dir, *key);
    Ok(Some(key))
}

/// Whether `dir`'s files are meant to be encrypted: it has a key, or
/// encrypted files. Then a plaintext file there isn't one of ours.
fn guarded(dir: &Path) -> bool {
    KEYS.lock()
        .unwrap()
        .as_ref()
        .is_some_and(|m| m.contains_key(dir))
        || keeper(dir).is_some()
        || any_sealed(dir)
}

fn find(dir: &Path) -> io::Result<Option<Zeroizing<Key>>> {
    if lock::is_locked(dir) {
        return lock::open_asking(dir).map(Some);
    }
    #[cfg(feature = "keychain")]
    if is_settings(dir)
        && let Ok(Some(k)) = keychain_get(dir)
    {
        return Ok(Some(k));
    }
    match std::fs::read_to_string(dir.join(KEY_FILE)).map(Zeroizing::new) {
        Ok(text) => unhex(&text)
            .map(|k| Some(Zeroizing::new(k)))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: damaged", dir.join(KEY_FILE).display()),
                )
            }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// A new key, in the keychain if it takes it (and gives it back), else in
/// a file.
fn make(dir: &Path) -> io::Result<Zeroizing<Key>> {
    let k: Zeroizing<Key> = Zeroizing::new(rand::random());
    store(dir, &k)?;
    Ok(k)
}

/// Keeps `k` as `dir`'s key: in the keychain if it takes it (and gives it
/// back), else in a file.
fn store(dir: &Path, k: &Key) -> io::Result<()> {
    #[cfg(feature = "keychain")]
    if is_settings(dir)
        && keychain_set(dir, k).is_ok()
        && keychain_get(dir).ok().flatten().as_deref() == Some(k)
    {
        return Ok(());
    }
    write_private(&dir.join(KEY_FILE), hex_key(k).as_bytes())
}

#[cfg(feature = "keychain")]
fn keychain_entry(dir: &Path) -> keyring::Result<keyring::Entry> {
    // The same entry however the folder is written (a trailing slash, a
    // link to it).
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    keyring::Entry::new(SERVICE, &format!("vault {}", dir.display()))
}

#[cfg(feature = "keychain")]
fn keychain_get(dir: &Path) -> keyring::Result<Option<Zeroizing<Key>>> {
    // Root has no keychain of its own, and a user's isn't root's to open:
    // don't ask (on Linux, it would start a session bus).
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return Ok(None);
    }
    match keychain_entry(dir)?.get_password().map(Zeroizing::new) {
        Ok(text) => Ok(unhex(&text).map(Zeroizing::new)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(feature = "keychain")]
fn keychain_set(dir: &Path, k: &Key) -> keyring::Result<()> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return Err(keyring::Error::NoStorageAccess(
            "root has no keychain".into(),
        ));
    }
    keychain_entry(dir)?.set_password(&hex_key(k))
}

fn locked(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is encrypted, and its key isn't here (it's in the keychain of the user who wrote it)",
            path.display()
        ),
    )
}

fn damaged(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{}: damaged, renamed, or encrypted with another key",
            path.display()
        ),
    )
}

fn stray(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} isn't encrypted, but this folder's files are, so it's not used. \
             If you put it there yourself, run `cloak vault seal` to encrypt it",
            path.display()
        ),
    )
}

/// Reads an encrypted file. A plaintext one only where nothing is encrypted
/// yet (from before the vault): see the module's notes.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let root = root_of(path);
    // A locked folder is opened first: the duress passphrase removes its
    // files, which are then not there to read (as in any empty folder).
    if lock::needs_unlock(&root) {
        master(&root, false)?;
    }
    let bytes = std::fs::read(path)?;
    if !is_sealed(&bytes) {
        if guarded(&root) {
            return Err(stray(path));
        }
        return Ok(bytes);
    }
    let mut bytes = bytes;
    if bytes.starts_with(MAGIC_V1) {
        // 0.7's format isn't bound to the file's name. A folder still
        // all in it is brought up to date at once, each file bound to the
        // name it has now; after that, one turns up only if someone put it
        // there (an old copy, or another file renamed).
        if upgraded(&root) {
            return Err(old_copy(path));
        }
        for p in upgrade_v1(&root) {
            tracing::warn!("{p}");
        }
        bytes = std::fs::read(path)?;
        if bytes.starts_with(MAGIC_V1) {
            // It couldn't be written again (a read-only folder): read as
            // it is, this once.
            let m = master(&root, false)?.ok_or_else(|| locked(path))?;
            return open_v1(&m, &bytes).ok_or_else(|| damaged(path));
        }
    }
    let name = name_in(&root, path);
    let k = key_for(&root, Purpose::of(&name), false)?.ok_or_else(|| locked(path))?;
    open(&k, &name, &bytes).ok_or_else(|| damaged(path))
}

/// Like [`read`], as UTF-8 text.
pub fn read_to_string(path: &Path) -> io::Result<String> {
    String::from_utf8(read(path)?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: not text", path.display()),
        )
    })
}

/// Writes a file only the user can read, encrypted (making the key the
/// first time).
pub fn write(path: &Path, plain: &[u8]) -> io::Result<()> {
    let root = root_of(path);
    // The folder's 0.7 files first: once one file is in this format,
    // they'd be taken for old copies.
    if !upgraded(&root) {
        for p in upgrade_v1(&root) {
            tracing::warn!("{p}");
        }
    }
    write_now(path, plain)
}

/// [`write`], without looking for 0.7 files first.
fn write_now(path: &Path, plain: &[u8]) -> io::Result<()> {
    let root = root_of(path);
    std::fs::create_dir_all(&root)?;
    let name = name_in(&root, path);
    let k = key_for(&root, Purpose::of(&name), true)?.ok_or_else(|| locked(path))?;
    write_private(path, &seal(&k, &name, plain))
}

/// The key the vault encrypts `path` with (its purpose's, never the master
/// key), made the first time: for files it can't write whole, such as
/// cloak-agents' append-only audit log, which seals each line itself.
/// Returns the file's name in its folder too, to authenticate with it.
pub fn key_for_file(path: &Path) -> io::Result<(Zeroizing<Key>, String)> {
    let root = root_of(path);
    std::fs::create_dir_all(&root)?;
    let name = name_in(&root, path);
    let k = key_for(&root, Purpose::of(&name), true)?.ok_or_else(|| locked(path))?;
    Ok((k, name))
}

/// What the encryption authenticates besides the text: the format and the
/// file's name in its folder.
fn aad(name: &str) -> Vec<u8> {
    [MAGIC, name.as_bytes()].concat()
}

fn seal(k: &Key, name: &str, plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE] = rand::random();
    let ct = XChaCha20Poly1305::new(k.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &aad(name),
            },
        )
        .expect("encrypts");
    [MAGIC, &nonce[..], &ct].concat()
}

fn open(k: &Key, name: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    let rest = bytes.strip_prefix(MAGIC)?;
    if rest.len() < NONCE {
        return None;
    }
    let (nonce, ct) = rest.split_at(NONCE);
    XChaCha20Poly1305::new(k.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &aad(name),
            },
        )
        .ok()
}

fn old_copy(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} is in cloak 0.7's format, but this folder's files were brought up to date \
             already: it's an old copy put back, or another file renamed, so it's not used. \
             If you restored it from a 0.7 backup yourself, restore the whole folder from it",
            path.display()
        ),
    )
}

/// The files `dir` keeps whose first bytes are `magic`: in the settings
/// folder, all of them (in its folders too); in another folder, the
/// files in it. Links aren't followed. With `first`, the first found.
fn files_with(dir: &Path, magic: &[u8], first: bool) -> Vec<PathBuf> {
    use std::io::Read;
    let deep = is_settings_root(dir);
    let mut out = Vec::new();
    let mut todo = vec![(dir.to_path_buf(), 0)];
    while let Some((d, depth)) = todo.pop() {
        let Ok(r) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in r.flatten() {
            let Ok(t) = e.file_type() else {
                continue;
            };
            let p = e.path();
            if t.is_dir() && deep && depth < 8 {
                todo.push((p, depth + 1));
            } else if t.is_file() {
                let mut head = vec![0u8; magic.len()];
                let is = std::fs::File::open(&p)
                    .and_then(|mut f| f.read_exact(&mut head))
                    .is_ok()
                    && head == magic;
                if is {
                    out.push(p);
                    if first {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// Folders known to be in this format (it stays so).
static UPGRADED: Mutex<Option<std::collections::HashSet<PathBuf>>> = Mutex::new(None);

/// Whether anything in `dir` is in this format: then its 0.7 files were
/// brought up to date (by [`upgrade_v1`]), and one found later is a copy
/// someone put there.
fn upgraded(dir: &Path) -> bool {
    if UPGRADED
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.contains(dir))
    {
        return true;
    }
    let found = !files_with(dir, MAGIC, true).is_empty();
    if found {
        UPGRADED
            .lock()
            .unwrap()
            .get_or_insert_with(Default::default)
            .insert(dir.to_path_buf());
    }
    found
}

/// Writes every 0.7 file in `dir` again in this format, bound to the name
/// it has now. Returns what it couldn't do.
fn upgrade_v1(dir: &Path) -> Vec<String> {
    let files = files_with(dir, MAGIC_V1, false);
    if files.is_empty() {
        return Vec::new();
    }
    let m = match master(dir, false) {
        Ok(Some(m)) => m,
        Ok(None) => return files.iter().map(|f| locked(f).to_string()).collect(),
        Err(e) => return vec![format!("{}: {e}", dir.display())],
    };
    let mut problems = Vec::new();
    for f in files {
        let plain = match std::fs::read(&f).map(|b| open_v1(&m, &b)) {
            Ok(Some(p)) => Zeroizing::new(p),
            Ok(None) => {
                problems.push(damaged(&f).to_string());
                continue;
            }
            Err(e) => {
                problems.push(format!("{}: {e}", f.display()));
                continue;
            }
        };
        if let Err(e) = write_now(&f, &plain) {
            problems.push(format!("encrypting {}: {e}", f.display()));
        }
    }
    problems
}

/// A file from 0.7.
fn open_v1(master: &Key, bytes: &[u8]) -> Option<Vec<u8>> {
    let rest = bytes.strip_prefix(MAGIC_V1)?;
    if rest.len() < NONCE {
        return None;
    }
    let (nonce, ct) = rest.split_at(NONCE);
    XChaCha20Poly1305::new(master.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: MAGIC_V1,
            },
        )
        .ok()
}

/// Brings `dir`'s files up to date, as every start does: files from 0.7
/// are encrypted again in this format and, the first time only (while
/// nothing there is encrypted), plaintext files from before the vault are
/// encrypted. After that a plaintext file is reported, not taken in:
/// [`seal_plaintext`] does that when you ask. Returns what it couldn't do.
pub fn seal_existing(dir: &Path) -> Vec<String> {
    let first_time = !guarded(dir);
    update(dir, first_time)
}

/// Encrypts every plaintext file in `dir` (`cloak vault seal`): for files
/// you put there yourself.
pub fn seal_plaintext(dir: &Path) -> Vec<String> {
    update(dir, true)
}

fn update(dir: &Path, take_plaintext: bool) -> Vec<String> {
    let mut problems = Vec::new();
    let files = secret_files(dir);
    // 0.7's files, every folder's at once (see `read`).
    let mut roots: Vec<PathBuf> = files.iter().map(|f| root_of(f)).collect();
    roots.push(dir.to_path_buf());
    roots.sort();
    roots.dedup();
    let mut failed = std::collections::HashSet::new();
    for r in &roots {
        if !upgraded(r) {
            let p = upgrade_v1(r);
            if !p.is_empty() {
                failed.insert(r.clone());
            }
            problems.extend(p);
        }
    }
    for f in files {
        let b = match std::fs::read(&f) {
            Ok(b) => b,
            Err(e) => {
                problems.push(format!("{}: {e}", f.display()));
                continue;
            }
        };
        if b.starts_with(MAGIC) || b.starts_with(MAGIC_HISTORY_V1) {
            continue;
        }
        let plain = if b.starts_with(MAGIC_V1) {
            if !failed.contains(&root_of(&f)) {
                problems.push(old_copy(&f).to_string());
            }
            continue;
        } else if take_plaintext {
            Zeroizing::new(b)
        } else {
            problems.push(stray(&f).to_string());
            continue;
        };
        if let Err(e) = write_now(&f, &plain) {
            problems.push(format!("encrypting {}: {e}", f.display()));
        }
    }
    problems
}

/// The files the vault keeps encrypted in a settings folder.
pub fn secret_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let list = |d: &Path, ext: &str| -> Vec<PathBuf> {
        std::fs::read_dir(d)
            .map(|r| {
                r.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == ext))
                    .collect()
            })
            .unwrap_or_default()
    };
    files.extend(list(dir, "env"));
    if let Ok(r) = std::fs::read_dir(dir.join("wireguard")) {
        for e in r.flatten() {
            files.extend(list(&e.path(), "conf"));
        }
    }
    for name in SEND_FILES {
        let p = dir.join("send").join(name);
        if p.is_file() {
            files.push(p);
        }
    }
    files.extend(list(&dir.join(AGENTS_DIR), "json"));
    files
}

/// Whether anything in `dir` is encrypted already: then its key exists
/// somewhere, and a new one would split the folder in two.
fn any_sealed(dir: &Path) -> bool {
    secret_files(dir)
        .iter()
        .filter(|f| root_of(f) == dir)
        .any(|f| {
            use std::io::Read;
            let mut head = [0u8; MAGIC.len()];
            std::fs::File::open(f)
                .and_then(|mut file| file.read_exact(&mut head))
                .is_ok()
                && (is_sealed(&head) || head == MAGIC_HISTORY_V1)
        })
}

/// Writes a file only its owner can read (and, on Windows, SYSTEM and
/// administrators), replacing any, all at once: written to a new file
/// beside it, flushed to disk, renamed over it, and the rename flushed
/// too, so a crash or power cut leaves the old file or the new one,
/// never a mix. It's private from the
/// moment it exists: on Windows it's made with that access list, not given
/// it afterwards, and nothing is written if that fails.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // A name of its own, so two writers (the app and a command) never use
    // or remove each other's.
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{:016x}.tmp", rand::random::<u64>()));
    let tmp = PathBuf::from(tmp);
    let written = create_private(&tmp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(path);
    Ok(())
}

/// Makes a rename in `path`'s folder last through a power cut: the
/// folder's entry is written out too (Unix; Windows' rename needs no
/// such step to be kept).
fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(not(windows))]
fn create_private(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// A new file whose access list (not inherited) lets in only the current
/// user, SYSTEM and Administrators, from the start.
#[cfg(windows)]
fn create_private(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: plain Win32 calls; every buffer is sized as asked, and every
    // handle and allocation is released on each path out.
    unsafe {
        // Who we are, as a SID string.
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut n = 0;
        while *sid_text.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, n));
        LocalFree(sid_text.cast());

        // Protected (nothing inherited): full access for SYSTEM,
        // Administrators and this user.
        let sddl: Vec<u16> = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let handle = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let err = io::Error::last_os_error();
        LocalFree(sd);
        if handle == INVALID_HANDLE_VALUE {
            return Err(err);
        }
        Ok(std::fs::File::from_raw_handle(handle))
    }
}

/// Windows: no inherited access; the current user, SYSTEM and
/// Administrators only.
#[cfg(windows)]
pub fn restrict(path: &Path) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let user = std::env::var("USERNAME").unwrap_or_default();
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path).args([
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:F",
        "/grant:r",
        "*S-1-5-32-544:F",
    ]);
    if !user.is_empty() {
        cmd.args(["/grant:r", &format!("{user}:F")]);
    }
    let out = cmd
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "restricting {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stdout).trim()
        )));
    }
    Ok(())
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A key as hex, wiped from memory when dropped.
pub fn hex_key(k: &Key) -> Zeroizing<String> {
    Zeroizing::new(hex(k))
}

/// A key as the line `--key-from` reads.
pub fn key_line(k: &Key) -> Zeroizing<String> {
    let mut line = hex_key(k);
    line.push('\n');
    line
}

/// Parses 64 hex digits into a key.
pub fn unhex(text: &str) -> Option<Key> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn forget(d: &Path) {
        KEYS.lock().unwrap().as_mut().unwrap().remove(d);
    }

    #[test]
    fn round_trip_and_no_plaintext_on_disk() {
        let d = dir("rt");
        let f = d.join("secret.env");
        write(&f, b"WG_PRIVATE_KEY=abc\n").unwrap();
        let raw = std::fs::read(&f).unwrap();
        assert!(raw.starts_with(MAGIC));
        assert!(!raw.windows(3).any(|w| w == b"abc"));
        assert_eq!(read(&f).unwrap(), b"WG_PRIVATE_KEY=abc\n");
        // Outside the settings folder, the key is a file.
        assert_eq!(keeper(&d), Some("file"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&f, &d.join(KEY_FILE)] {
                let mode = std::fs::metadata(p).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "{}", p.display());
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn plaintext_is_sealed_once_then_refused() {
        let d = dir("old");
        std::fs::create_dir_all(d.join("send")).unwrap();
        std::fs::create_dir_all(d.join("wireguard/mine")).unwrap();
        std::fs::write(d.join("ivpn.env"), "IVPN_ACCOUNT=i-123\n").unwrap();
        std::fs::write(d.join("send/contacts.json"), "[]").unwrap();
        std::fs::write(d.join("wireguard/mine/a.conf"), "[Interface]\n").unwrap();
        std::fs::write(d.join("notes.txt"), "left alone").unwrap();
        // Nothing encrypted yet: plaintext is read.
        assert_eq!(read(&d.join("ivpn.env")).unwrap(), b"IVPN_ACCOUNT=i-123\n");
        // (Outside the settings folder each folder has its own key file.)
        assert!(seal_existing(&d).is_empty());
        for f in ["ivpn.env", "send/contacts.json", "wireguard/mine/a.conf"] {
            assert!(is_sealed(&std::fs::read(d.join(f)).unwrap()), "{f}");
        }
        assert_eq!(read(&d.join("send/contacts.json")).unwrap(), b"[]");
        assert_eq!(std::fs::read(d.join("notes.txt")).unwrap(), b"left alone");

        // Now the folder has a key: a plaintext file put there is refused,
        // and not taken in by the next start.
        std::fs::write(d.join("planted.env"), "CLOAK_PROXY=evil\n").unwrap();
        forget(&d);
        assert_eq!(
            read(&d.join("planted.env")).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let problems = seal_existing(&d);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(!is_sealed(&std::fs::read(d.join("planted.env")).unwrap()));
        // Unless asked to.
        assert!(seal_plaintext(&d).is_empty());
        assert_eq!(read(&d.join("planted.env")).unwrap(), b"CLOAK_PROXY=evil\n");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_file_cant_pass_for_another() {
        let d = dir("swap");
        write(&d.join("a.env"), b"A=1").unwrap();
        write(&d.join("b.env"), b"B=2").unwrap();
        std::fs::copy(d.join("a.env"), d.join("b.env")).unwrap();
        assert_eq!(
            read(&d.join("b.env")).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn files_from_0_7_open_and_are_written_again() {
        let d = dir("v1");
        std::fs::create_dir_all(d.join("send")).unwrap();
        let m: Key = [5; 32];
        // (Outside the settings folder, `send/` has a key file of its own.)
        std::fs::write(d.join(KEY_FILE), hex(&m)).unwrap();
        std::fs::write(d.join("send").join(KEY_FILE), hex(&m)).unwrap();
        let v1 = |plain: &[u8]| {
            let nonce = [1u8; NONCE];
            let ct = XChaCha20Poly1305::new((&m).into())
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: plain,
                        aad: MAGIC_V1,
                    },
                )
                .unwrap();
            [MAGIC_V1, &nonce[..], &ct].concat()
        };
        std::fs::write(d.join("x.env"), v1(b"X=1")).unwrap();
        std::fs::write(d.join("send/contacts.json"), v1(b"[]")).unwrap();
        assert_eq!(read(&d.join("x.env")).unwrap(), b"X=1");
        assert!(seal_existing(&d).is_empty());
        for f in ["x.env", "send/contacts.json"] {
            assert!(std::fs::read(d.join(f)).unwrap().starts_with(MAGIC), "{f}");
        }
        assert_eq!(read(&d.join("x.env")).unwrap(), b"X=1");
        assert_eq!(read(&d.join("send/contacts.json")).unwrap(), b"[]");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A 0.7 file isn't bound to its name. Once the folder is brought up to
    /// date, an old one renamed to another file's name (or put back over
    /// it) is refused; before that, the first read brings every file up to
    /// date, each bound to its own name.
    #[test]
    fn an_old_0_7_file_renamed_is_refused() {
        let d = dir("v1-swap");
        let m: Key = [6; 32];
        std::fs::write(d.join(KEY_FILE), hex(&m)).unwrap();
        let v1 = |plain: &[u8]| {
            let nonce = [2u8; NONCE];
            let ct = XChaCha20Poly1305::new((&m).into())
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: plain,
                        aad: MAGIC_V1,
                    },
                )
                .unwrap();
            [MAGIC_V1, &nonce[..], &ct].concat()
        };
        let old_approvals = v1(b"allow everything");
        std::fs::write(d.join("approvals.json"), &old_approvals).unwrap();
        std::fs::write(d.join("trusted-hooks.json"), v1(b"nothing")).unwrap();
        // The first read brings both up to date.
        assert_eq!(read(&d.join("trusted-hooks.json")).unwrap(), b"nothing");
        for f in ["approvals.json", "trusted-hooks.json"] {
            assert!(std::fs::read(d.join(f)).unwrap().starts_with(MAGIC), "{f}");
        }
        assert_eq!(
            read(&d.join("approvals.json")).unwrap(),
            b"allow everything"
        );
        // The old approvals put in place of the trusted hooks, or as a new
        // file: refused.
        std::fs::write(d.join("trusted-hooks.json"), &old_approvals).unwrap();
        let e = read(&d.join("trusted-hooks.json")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("0.7"), "{e}");
        std::fs::write(d.join("other.json"), &old_approvals).unwrap();
        assert!(read(&d.join("other.json")).is_err());
        // An old VPN file put back: seal_existing says so, and leaves it.
        std::fs::write(d.join("x.env"), &old_approvals).unwrap();
        let problems = seal_existing(&d);
        assert!(problems.iter().any(|p| p.contains("0.7")), "{problems:?}");
        assert!(
            std::fs::read(d.join("x.env"))
                .unwrap()
                .starts_with(MAGIC_V1)
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A 0.7 folder written to before anything is read: its old files
    /// are brought up to date first, so they still open.
    #[test]
    fn a_write_first_keeps_0_7_files() {
        let d = dir("v1-write");
        let m: Key = [7; 32];
        std::fs::write(d.join(KEY_FILE), hex(&m)).unwrap();
        let nonce = [3u8; NONCE];
        let ct = XChaCha20Poly1305::new((&m).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &b"K=1"[..],
                    aad: MAGIC_V1,
                },
            )
            .unwrap();
        std::fs::write(d.join("old.env"), [MAGIC_V1, &nonce[..], &ct].concat()).unwrap();
        write(&d.join("new.env"), b"N=2").unwrap();
        assert_eq!(read(&d.join("old.env")).unwrap(), b"K=1");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_vpn_key_opens_only_vpn_files() {
        // (Outside the settings folder a file's folder is its root.)
        let d = dir("hand");
        write(&d.join("x.env"), b"A=1").unwrap();
        write(&d.join("identity.json"), b"{}").unwrap();
        let k = export_vpn_key(&d).unwrap().unwrap();
        assert_ne!(Some(*k), master(&d, false).unwrap().map(|m| *m));
        // As the system VPN would: no key file, the VPN's key handed over.
        std::fs::remove_file(d.join(KEY_FILE)).unwrap();
        forget(&d);
        assert_eq!(
            read(&d.join("x.env")).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        set_vpn_key(&d, *k);
        assert_eq!(read(&d.join("x.env")).unwrap(), b"A=1");
        assert_eq!(
            read(&d.join("identity.json")).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(write(&d.join("identity.json"), b"{}").is_err());
        set_vpn_key(&d, [7; 32]);
        assert_eq!(
            read(&d.join("x.env")).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn purposes() {
        assert_eq!(Purpose::of("ivpn.env"), Purpose::Vpn);
        assert_eq!(Purpose::of("wireguard/p/a.conf"), Purpose::Vpn);
        assert_eq!(Purpose::of("send/identity.json"), Purpose::Send);
        assert_eq!(Purpose::of("send/desktop-history.enc"), Purpose::History);
        assert_eq!(Purpose::of("code/keys/anthropic"), Purpose::Code);
        let m = [3u8; 32];
        assert_ne!(*subkey(&m, Purpose::Vpn), *subkey(&m, Purpose::Send));
        assert_ne!(*subkey(&m, Purpose::Send), *subkey(&m, Purpose::History));
        assert_ne!(*subkey(&m, Purpose::Send), *subkey(&m, Purpose::Code));
        assert_eq!(Purpose::of("agents/secrets.json"), Purpose::Agents);
        assert_ne!(*subkey(&m, Purpose::Agents), *subkey(&m, Purpose::Send));
    }

    #[test]
    fn agents_files_have_their_own_key() {
        let d = dir("agents").join(AGENTS_DIR);
        write(&d.join("secrets.json"), b"{}").unwrap();
        let (k, name) = key_for_file(&d.join("secrets.json")).unwrap();
        assert_eq!(name, "agents/secrets.json");
        let m = master(&d, false).unwrap().unwrap();
        assert_eq!(*k, *subkey(&m, Purpose::Agents));
        assert_eq!(read(&d.join("secrets.json")).unwrap(), b"{}");
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }
}
