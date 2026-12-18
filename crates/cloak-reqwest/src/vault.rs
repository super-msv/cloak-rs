//! Encryption at rest for everything sensitive the cloak tools keep: VPN
//! credentials and WireGuard configs, and cloak-send's identity, contacts
//! and groups.
//!
//! As Signal Desktop does: one random 256-bit key encrypts every file
//! (XChaCha20-Poly1305), and the key is kept by the operating system: the
//! Secret Service on Linux, the Keychain on macOS, the Credential Manager on
//! Windows (feature `keychain`). Where there is none (a server, a container,
//! root), it's a file next to them that only the user can read. That
//! guards against a copy of one file, not against a copy or backup of the
//! whole folder: there the keychain is what protects them.
//!
//! Files written before this are plaintext; they're still read, and
//! [`seal_existing`] encrypts them.
//!
//! Only the settings folder ([`crate::envfile::config_dir`]) uses the
//! keychain: other folders (tests, `--dir`) keep their key in a file, so
//! nothing but the real settings ever touches the user's keychain.
//! `CLOAK_KEYCHAIN=off` keeps the settings folder's key in a file too.
//!
//! A process that can't reach the keychain (the system VPN, running as
//! root) is handed the key by whoever started it: [`set_key`].

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
/// Wipes what it holds when dropped: for keys and their text.
pub use zeroize::Zeroizing;

/// What an encrypted file starts with.
pub const MAGIC: &[u8] = b"CLOAKV1\n";
const NONCE: usize = 24;
const KEY_FILE: &str = "vault.key";
#[cfg(feature = "keychain")]
const SERVICE: &str = "cloak";

pub type Key = [u8; 32];

/// Keys found or handed over, by folder.
static KEYS: Mutex<Option<HashMap<PathBuf, Key>>> = Mutex::new(None);

/// Whether these bytes are an encrypted file.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// The folder whose key protects `path`: the settings folder for anything
/// in it, else the file's own folder.
fn root_of(path: &Path) -> PathBuf {
    if let Some(dir) = crate::envfile::config_dir()
        && path.starts_with(&dir)
    {
        return dir;
    }
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// Whether `dir` keeps its key in the keychain: only the settings folder,
/// and not with `CLOAK_KEYCHAIN=off` (a key file instead).
fn is_settings(dir: &Path) -> bool {
    let off = std::env::var("CLOAK_KEYCHAIN").is_ok_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "off" | "0" | "no" | "false"
        )
    });
    !off && crate::envfile::config_dir().is_some_and(|d| d == dir)
}

/// Uses this key for `dir` instead of looking for one: for a process that
/// can't reach the keychain, given the key by the one that started it.
pub fn set_key(dir: &Path, key: Key) {
    KEYS.lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(dir.to_path_buf(), key);
}

/// The key for `dir` if there is one yet, to hand to a process that can't
/// reach the keychain (see [`set_key`]).
pub fn export_key(dir: &Path) -> io::Result<Option<Key>> {
    key(dir, false)
}

/// Where `dir`'s key is kept: "keychain", "file", or `None` before anything
/// was encrypted there.
pub fn keeper(dir: &Path) -> Option<&'static str> {
    #[cfg(feature = "keychain")]
    if is_settings(dir) && keychain_get(dir).ok().flatten().is_some() {
        return Some("keychain");
    }
    dir.join(KEY_FILE).exists().then_some("file")
}

fn key(dir: &Path, create: bool) -> io::Result<Option<Key>> {
    if let Some(k) = KEYS.lock().unwrap().as_ref().and_then(|m| m.get(dir)) {
        return Ok(Some(*k));
    }
    let found = find(dir)?;
    let key = match found {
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
    set_key(dir, key);
    Ok(Some(key))
}

fn find(dir: &Path) -> io::Result<Option<Key>> {
    #[cfg(feature = "keychain")]
    if is_settings(dir)
        && let Ok(Some(k)) = keychain_get(dir)
    {
        return Ok(Some(k));
    }
    match std::fs::read_to_string(dir.join(KEY_FILE)).map(Zeroizing::new) {
        Ok(text) => unhex(&text).map(Some).ok_or_else(|| {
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
fn make(dir: &Path) -> io::Result<Key> {
    let k: Key = rand::random();
    #[cfg(feature = "keychain")]
    if is_settings(dir)
        && keychain_set(dir, &k).is_ok()
        && keychain_get(dir).ok().flatten() == Some(k)
    {
        return Ok(k);
    }
    write_private(&dir.join(KEY_FILE), hex_key(&k).as_bytes())?;
    Ok(k)
}

#[cfg(feature = "keychain")]
fn keychain_entry(dir: &Path) -> keyring::Result<keyring::Entry> {
    // The same entry however the folder is written (a trailing slash, a
    // link to it).
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    keyring::Entry::new(SERVICE, &format!("vault {}", dir.display()))
}

#[cfg(feature = "keychain")]
fn keychain_get(dir: &Path) -> keyring::Result<Option<Key>> {
    // Root has no keychain of its own, and a user's isn't root's to open:
    // don't ask (on Linux, it would start a session bus).
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return Ok(None);
    }
    match keychain_entry(dir)?.get_password().map(Zeroizing::new) {
        Ok(text) => Ok(unhex(&text)),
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

/// Reads a file, decrypting it if it's encrypted.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let bytes = std::fs::read(path)?;
    if !is_sealed(&bytes) {
        return Ok(bytes);
    }
    let k = key(&root_of(path), false)?.ok_or_else(|| locked(path))?;
    open(&k, &bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: damaged, or encrypted with another key", path.display()),
        )
    })
}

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
    std::fs::create_dir_all(&root)?;
    let k = key(&root, true)?.expect("made");
    write_private(path, &seal(&k, plain))
}

fn seal(k: &Key, plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE] = rand::random();
    let ct = XChaCha20Poly1305::new(k.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: MAGIC,
            },
        )
        .expect("encrypts");
    [MAGIC, &nonce[..], &ct].concat()
}

fn open(k: &Key, bytes: &[u8]) -> Option<Vec<u8>> {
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
                aad: MAGIC,
            },
        )
        .ok()
}

/// Encrypts the plaintext files written before there was a vault: the
/// settings folder's `*.env`, the WireGuard configs `cloak setup` copied
/// under `wireguard/`, and cloak-send's files under `send/`. Returns what
/// it couldn't do.
pub fn seal_existing(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for f in secret_files(dir) {
        match std::fs::read(&f) {
            Ok(b) if is_sealed(&b) => {}
            Ok(b) => {
                if let Err(e) = write(&f, &b) {
                    problems.push(format!("encrypting {}: {e}", f.display()));
                }
            }
            Err(e) => problems.push(format!("{}: {e}", f.display())),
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
    for name in [
        "identity.json",
        "contacts.json",
        "groups.json",
        "seen.json",
        "sent.json",
        "prekeys.json",
        "timers.json",
    ] {
        let p = dir.join("send").join(name);
        if p.is_file() {
            files.push(p);
        }
    }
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
                && is_sealed(&head)
        })
}

/// Writes a file only its owner can read (and, on Windows, SYSTEM and
/// administrators), replacing any, all at once.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // A name of its own, so two writers (the app and a command) never use
    // or remove each other's.
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{:016x}.tmp", rand::random::<u64>()));
    let tmp = PathBuf::from(tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(windows)]
    restrict(path)?;
    Ok(())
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

    #[test]
    fn round_trip_and_no_plaintext_on_disk() {
        let d = dir("rt");
        let f = d.join("secret.env");
        write(&f, b"WG_PRIVATE_KEY=abc\n").unwrap();
        let raw = std::fs::read(&f).unwrap();
        assert!(is_sealed(&raw));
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
    fn plaintext_is_read_and_sealed() {
        let d = dir("old");
        std::fs::create_dir_all(d.join("send")).unwrap();
        std::fs::create_dir_all(d.join("wireguard/mine")).unwrap();
        std::fs::write(d.join("ivpn.env"), "IVPN_ACCOUNT=i-123\n").unwrap();
        std::fs::write(d.join("send/contacts.json"), "[]").unwrap();
        std::fs::write(d.join("wireguard/mine/a.conf"), "[Interface]\n").unwrap();
        std::fs::write(d.join("notes.txt"), "left alone").unwrap();
        assert_eq!(read(&d.join("ivpn.env")).unwrap(), b"IVPN_ACCOUNT=i-123\n");
        // (Outside the settings folder each folder has its own key file.)
        assert!(seal_existing(&d).is_empty());
        for f in ["ivpn.env", "send/contacts.json", "wireguard/mine/a.conf"] {
            assert!(is_sealed(&std::fs::read(d.join(f)).unwrap()), "{f}");
        }
        assert_eq!(read(&d.join("send/contacts.json")).unwrap(), b"[]");
        assert_eq!(std::fs::read(d.join("notes.txt")).unwrap(), b"left alone");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_handed_key_opens_files_and_a_wrong_one_doesnt() {
        let d = dir("hand");
        let f = d.join("x.env");
        write(&f, b"A=1").unwrap();
        let k = export_key(&d).unwrap().unwrap();
        // As the system VPN would: no key file, the key handed over.
        std::fs::remove_file(d.join(KEY_FILE)).unwrap();
        KEYS.lock().unwrap().as_mut().unwrap().remove(&d);
        assert_eq!(
            read(&f).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        set_key(&d, k);
        assert_eq!(read(&f).unwrap(), b"A=1");
        set_key(&d, [7; 32]);
        assert_eq!(read(&f).unwrap_err().kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
