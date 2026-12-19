//! What the vault covers beyond credentials, and what it leaves.
//!
//! Settings cloak writes for you are encrypted like everything else in the
//! settings folder ([`SETTINGS_FILES`]: cloak-code's `code.toml` and
//! `keybindings.json`, the desktop app's choices, the plugins' list, the
//! system VPN's changes made while it's off). They're read with
//! [`read_settings`]: a plaintext one, from before this version or saved
//! by hand, is encrypted the first time it's read, over the plain copy,
//! and from then on it's read encrypted. That's one way: nothing writes it
//! plain again (`cloak vault edit` changes it in your editor).
//!
//! What stays unencrypted in the settings folder, with why, is
//! [`unencrypted`]'s list: the key itself where there's no keychain,
//! instructions you write yourself, plugins you installed, Tor's own
//! state. Anything else unencrypted there is reported as unexpected
//! (`cloak vault seal` encrypts it).
//!
//! A process that must write nothing (cloak-code's `--ephemeral`) calls
//! [`set_read_only`]: plaintext settings are then read as they are and
//! left alone.
//!
//! ```
//! use cloak_reqwest::vault;
//! # let dir = std::env::temp_dir().join(format!("cloak-cover-doc-{}", std::process::id()));
//! # std::fs::create_dir_all(&dir).unwrap();
//! let path = dir.join("code.toml");
//! // Saved by hand, or by an older cloak.
//! std::fs::write(&path, "theme = \"dark\"\n").unwrap();
//! let text = vault::read_settings_to_string(&path).unwrap().unwrap();
//! assert_eq!(text, "theme = \"dark\"\n");
//! // Encrypted now, over the plain copy.
//! assert!(vault::is_sealed(&std::fs::read(&path).unwrap()));
//! assert_eq!(vault::read_settings_to_string(&path).unwrap().unwrap(), text);
//! # std::fs::remove_dir_all(&dir).unwrap();
//! ```

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// The desktop app's changes to the system VPN's settings made while it's
/// off, in the settings folder. Encrypted with the VPN's key, which the
/// VPN is handed when the app starts it.
pub const VPN_CHANGES: &str = "vpn-changes.json";

/// Settings files cloak writes for you, by their name in the settings
/// folder: encrypted, and taken in from plaintext when read
/// ([`read_settings`]).
pub const SETTINGS_FILES: &[&str] = &[
    "code.toml",
    "keybindings.json",
    "send/desktop.json",
    "plugins/plugins.json",
    VPN_CHANGES,
];

/// The desktop app's pasted pictures, in the settings folder: encrypted.
pub const PASTED_DIR: &str = "send/pasted";

static READ_ONLY: AtomicBool = AtomicBool::new(false);

/// Makes this process write nothing to the vault on its own: plaintext
/// settings are read as they are, not encrypted over (cloak-code's
/// `--ephemeral`, which leaves the settings folder byte for byte as it
/// was).
pub fn set_read_only(on: bool) {
    READ_ONLY.store(on, Ordering::Relaxed);
}

/// Whether [`set_read_only`] is on.
pub fn read_only() -> bool {
    READ_ONLY.load(Ordering::Relaxed)
}

/// Root reading a folder it doesn't own (the system VPN given yours):
/// it never encrypts there, which would make a key you couldn't read.
fn foreign(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid can't fail.
        let root = unsafe { libc::geteuid() } == 0;
        root && std::fs::metadata(path).is_ok_and(|m| m.uid() != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Reads a settings file the vault covers: `None` if there's none.
///
/// An encrypted one is opened as [`super::read`] does (a locked vault asks
/// for its passphrase, or says how). A plaintext one (from before, or
/// saved by hand) is encrypted now, over the plain copy, and its text
/// returned; if it can't be (a locked vault, and no passphrase given),
/// that's the error: it's never read on and left plain. With
/// [`set_read_only`], it's read as it is and left alone.
pub fn read_settings(path: &Path) -> io::Result<Option<Vec<u8>>> {
    // A locked folder is opened first, as `read` does: the duress
    // passphrase removes the files (plaintext settings too), which are
    // then not there to read, nor to carry into the new vault.
    let root = super::root_of(path);
    if super::lock::needs_unlock(&root) && !read_only() {
        super::master(&root, false)?;
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if super::is_sealed(&bytes) {
        return super::read(path).map(Some);
    }
    if read_only() || foreign(path) {
        return Ok(Some(bytes));
    }
    replace_plain(path, &bytes).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("{} isn't encrypted yet, and {e}", path.display()),
        )
    })?;
    tracing::info!("{}: encrypted (it was plaintext)", path.display());
    Ok(Some(bytes))
}

/// Encrypts the plaintext file at `path` (holding `plain`) in place: the
/// encrypted copy replaces it all at once, then the old plaintext, still
/// open, is overwritten with random bytes. Best effort, that last part:
/// an SSD or a copy-on-write file system may keep the old blocks.
fn replace_plain(path: &Path, plain: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let old = std::fs::OpenOptions::new().write(true).open(path).ok();
    super::write(path, plain)?;
    if let Some(mut f) = old {
        let mut noise = vec![0u8; plain.len()];
        rand::Rng::fill(&mut rand::rng(), &mut noise[..]);
        let _ = f.write_all(&noise).and_then(|()| f.sync_all());
    }
    Ok(())
}

/// [`read_settings`], as UTF-8 text.
pub fn read_settings_to_string(path: &Path) -> io::Result<Option<String>> {
    read_settings(path)?
        .map(|b| {
            String::from_utf8(b).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: not text", path.display()),
                )
            })
        })
        .transpose()
}

/// Whether `path` is one of the settings files [`read_settings`] takes in
/// from plaintext (by its name in its settings folder).
pub fn is_setting(path: &Path) -> bool {
    let root = super::root_of(path);
    SETTINGS_FILES.contains(&super::name_in(&root, path).as_str())
}

/// The settings files and pasted pictures in the settings folder `dir`
/// that are there, encrypted or not: what the vault covers beyond
/// [`super::secret_files`].
pub fn covered_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = SETTINGS_FILES.iter().map(|n| dir.join(n)).collect();
    if let Ok(r) = std::fs::read_dir(dir.join(PASTED_DIR)) {
        files.extend(r.flatten().map(|e| e.path()));
    }
    files.retain(|f| f.symlink_metadata().is_ok_and(|m| m.is_file()));
    files
}

/// Encrypts the plaintext settings files and pasted pictures in the
/// settings folder `dir` (`cloak vault lock` and `cloak vault seal`; each
/// program does it for its own files when it reads them). Returns what it
/// couldn't do.
pub fn seal_settings(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for f in covered_files(dir) {
        match std::fs::read(&f) {
            Ok(b) if super::is_sealed(&b) => {}
            Ok(b) => {
                let b = super::Zeroizing::new(b);
                if let Err(e) = replace_plain(&f, &b) {
                    problems.push(format!("encrypting {}: {e}", f.display()));
                }
            }
            Err(e) => problems.push(format!("{}: {e}", f.display())),
        }
    }
    problems
}

/// A file cloak keeps unencrypted, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unencrypted {
    /// The file.
    pub path: PathBuf,
    /// Its name in its folder, with `/`.
    pub name: String,
    /// Why it isn't encrypted; `None`: it should be (a file put there by
    /// hand, or by something that went wrong): `cloak vault seal`
    /// encrypts it.
    pub why: Option<&'static str>,
}

/// Why each kind of file is left unencrypted, by its name in the settings
/// folder (a name ending in `/` covers a folder). First match wins.
const KEPT_PLAIN: &[(&str, &str)] = &[
    (
        "vault.key",
        "the vault's key itself, in a file because there's no keychain here; \
         `cloak vault lock` puts it under a passphrase instead",
    ),
    (
        "AGENTS.md",
        "instructions you write yourself (or ask for with `#`): kept as you wrote them, \
         for your editor; notes for cloak's own memory are encrypted",
    ),
    (
        "rules/",
        "instructions you write yourself: kept as you wrote them, for your editor",
    ),
    (
        "commands/",
        "slash commands you write yourself: kept as you wrote them, for your editor",
    ),
    (
        "skills/",
        "skills you write or install yourself: kept as they are, for your editor",
    ),
    (
        "output-styles/",
        "output styles you write yourself: kept as you wrote them, for your editor",
    ),
    (
        "hooks/",
        "hook scripts you write yourself: programs run by their path",
    ),
    (
        "plugins/",
        "plugins you installed: published code, run by its path",
    ),
    (
        "tor/",
        "Tor's own state and directory cache, kept by the Tor library: public directory \
         documents and the entry guards it chose, no keys or history of yours",
    ),
];

/// Agent definitions you write (`agents/NAME.md`): cloak-agents' own
/// files in `agents/` are encrypted.
const AGENT_DEFS: &str = "agent definitions you write yourself (or make with /agents): \
                          kept as you wrote them, for your editor";

/// The empty lock files cloak-agents takes turns with.
const LOCK_FILES: &str = "an empty file that only takes turns between writers: holds nothing";

/// Why `name` (a file in the settings folder) is kept unencrypted, if it
/// may be.
fn why_plain(name: &str, empty: bool) -> Option<&'static str> {
    if empty && name.ends_with(".lock") {
        return Some(LOCK_FILES);
    }
    if name.starts_with(&format!("{}/", super::AGENTS_DIR)) && name.ends_with(".md") {
        return Some(AGENT_DEFS);
    }
    // Covered: never meant to be plain.
    if SETTINGS_FILES.contains(&name) || name.starts_with(&format!("{PASTED_DIR}/")) {
        return None;
    }
    KEPT_PLAIN
        .iter()
        .find(|(pat, _)| match pat.strip_suffix('/') {
            Some(folder) => name.starts_with(&format!("{folder}/")),
            None => name == *pat,
        })
        .map(|(_, why)| *why)
}

/// Every unencrypted file under the settings folder `dir`, with why
/// (`cloak vault status`). The encrypted ones (and `vault.lock`, the key
/// under your passphrase) aren't listed. Links aren't followed.
///
/// ```
/// use cloak_reqwest::vault;
/// # let dir = std::env::temp_dir().join(format!("cloak-unenc-doc-{}", std::process::id()));
/// # std::fs::create_dir_all(&dir).unwrap();
/// std::fs::write(dir.join("AGENTS.md"), "Use tabs.\n").unwrap();
/// std::fs::write(dir.join("notes.txt"), "?").unwrap();
/// let left = vault::unencrypted(&dir);
/// assert!(left.iter().any(|f| f.name == "AGENTS.md" && f.why.is_some()));
/// // Not one of cloak's: it shouldn't be there unencrypted.
/// assert!(left.iter().any(|f| f.name == "notes.txt" && f.why.is_none()));
/// # std::fs::remove_dir_all(&dir).unwrap();
/// ```
pub fn unencrypted(dir: &Path) -> Vec<Unencrypted> {
    scan(dir).1
}

/// The files under `dir` the vault encrypted (counted), and the others
/// (listed, with why).
fn scan(dir: &Path) -> (usize, Vec<Unencrypted>) {
    let mut sealed = 0;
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
            if t.is_dir() {
                if depth < 16 {
                    todo.push((p, depth + 1));
                }
                continue;
            }
            if !t.is_file() {
                continue;
            }
            let name = p
                .strip_prefix(dir)
                .unwrap_or(&p)
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if name == super::lock::LOCK_FILE {
                continue;
            }
            if super::lock::sealed_or_audit(&p) {
                sealed += 1;
                continue;
            }
            let empty = e.metadata().is_ok_and(|m| m.len() == 0);
            out.push(Unencrypted {
                why: why_plain(&name, empty),
                path: p,
                name,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    (sealed, out)
}

/// Why each folder of the cache (`~/.cache/cloak`) is unencrypted.
const CACHE: &[(&str, &str)] = &[
    (
        "servers/",
        "public server lists from your VPN providers' own APIs (their names say which \
         providers you use); the system VPN reads them before anyone unlocks anything",
    ),
    (
        "blocklists/",
        "public blocklists, as downloaded; the system VPN reads them before anyone unlocks \
         anything",
    ),
    (
        "code/tasks/",
        "the system's timers for `cloak code schedule` (Windows): they must start before \
         you unlock; they hold the schedule's id, and its prompt is encrypted",
    ),
];

/// The unencrypted files in the cache folder (`~/.cache/cloak`), with
/// why: public lists, kept plain on purpose. Anything else there is
/// flagged (`why` is `None`).
pub fn unencrypted_cache() -> Vec<Unencrypted> {
    let Some(dir) = cloak_policy::cache_root() else {
        return Vec::new();
    };
    let mut out = scan(&dir).1;
    for f in &mut out {
        f.why = CACHE
            .iter()
            .find(|(pat, _)| f.name.starts_with(pat))
            .map(|(_, why)| *why);
    }
    out
}

/// The vault's state, for `cloak vault status` and the desktop app.
#[derive(Clone, Debug)]
pub struct Status {
    /// The settings folder.
    pub dir: PathBuf,
    /// Where the key is: "passphrase", "keychain", "file", or `None`
    /// before anything was encrypted.
    pub keeper: Option<&'static str>,
    /// Locked with a passphrase (`vault.lock`).
    pub locked: bool,
    /// Its key is open in this process.
    pub open: bool,
    /// Whether a duress passphrase is set: `None` unless this process
    /// opened the vault with the real passphrase (nobody else can tell).
    pub duress: Option<bool>,
    /// How many files are encrypted.
    pub encrypted: usize,
    /// The settings folder's unencrypted files, with why.
    pub unencrypted: Vec<Unencrypted>,
    /// The cache folder (`~/.cache/cloak`), if there's one.
    pub cache_dir: Option<PathBuf>,
    /// The cache folder's unencrypted files, with why.
    pub cache: Vec<Unencrypted>,
}

impl Status {
    /// Unencrypted files that should be encrypted (`cloak vault seal`).
    pub fn unexpected(&self) -> impl Iterator<Item = &Unencrypted> {
        self.unencrypted
            .iter()
            .chain(&self.cache)
            .filter(|f| f.why.is_none())
    }
}

/// The vault in the settings folder `dir`, as it is now. Opens nothing:
/// a locked vault stays as it is (see [`super::lock::open`]).
///
/// ```
/// use cloak_reqwest::vault;
/// # let dir = std::env::temp_dir().join(format!("cloak-status-doc-{}", std::process::id()));
/// # std::fs::create_dir_all(dir.join("cache")).unwrap();
/// # // SAFETY: one thread, before anything reads it.
/// # unsafe { std::env::set_var("CLOAK_CACHE_DIR", dir.join("cache")) };
/// vault::write(&dir.join("code.toml"), b"theme = \"dark\"\n").unwrap();
/// let s = vault::status(&dir);
/// assert!(!s.locked);
/// assert_eq!(s.encrypted, 1);
/// // Not locked: nobody's told about a duress passphrase.
/// assert_eq!(s.duress, None);
/// for f in &s.unencrypted {
///     println!("{}: {}", f.name, f.why.unwrap_or("shouldn't be unencrypted"));
/// }
/// assert_eq!(s.unexpected().count(), 0);
/// # std::fs::remove_dir_all(&dir).unwrap();
/// ```
pub fn status(dir: &Path) -> Status {
    let (encrypted, unencrypted) = scan(dir);
    Status {
        dir: dir.to_path_buf(),
        keeper: super::keeper(dir),
        locked: super::lock::is_locked(dir),
        open: !super::lock::needs_unlock(dir)
            && super::KEYS
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|m| m.contains_key(dir)),
        duress: super::lock::duress_set(dir),
        encrypted,
        unencrypted,
        cache_dir: cloak_policy::cache_root(),
        cache: unencrypted_cache(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-cover-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn settings_have_their_own_purpose() {
        use super::super::Purpose;
        assert_eq!(Purpose::of("code.toml"), Purpose::Settings);
        assert_eq!(Purpose::of("send/desktop.json"), Purpose::Settings);
        assert_eq!(Purpose::of("plugins/plugins.json"), Purpose::Settings);
        assert_eq!(Purpose::of(VPN_CHANGES), Purpose::Vpn);
        assert_eq!(Purpose::of("send/pasted/picture-1.png"), Purpose::Send);
    }

    /// Plaintext is taken in once and never written plain again; read
    /// only, it's left as it is.
    #[test]
    fn plaintext_settings_are_taken_in() {
        let d = dir("taken");
        let p = d.join("code.toml");
        assert_eq!(read_settings(&p).unwrap(), None);
        // A folder whose other files are encrypted already: still taken
        // in (it's a settings file, which you may save by hand).
        super::super::write(&d.join("x.env"), b"A=1").unwrap();
        std::fs::write(&p, "model = \"m\"\n").unwrap();
        set_read_only(true);
        assert_eq!(read_settings(&p).unwrap().unwrap(), b"model = \"m\"\n");
        assert!(!super::super::is_sealed(&std::fs::read(&p).unwrap()));
        set_read_only(false);
        assert_eq!(read_settings(&p).unwrap().unwrap(), b"model = \"m\"\n");
        assert!(super::super::is_sealed(&std::fs::read(&p).unwrap()));
        assert!(unencrypted(&d).iter().all(|f| f.name != "code.toml"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn seal_settings_takes_in_what_it_covers_only() {
        let d = dir("seal");
        std::fs::write(d.join("keybindings.json"), "{}").unwrap();
        std::fs::create_dir_all(d.join("send/pasted")).unwrap();
        std::fs::write(d.join("send/pasted/a.png"), [1u8, 2, 3]).unwrap();
        std::fs::write(d.join("AGENTS.md"), "mine").unwrap();
        // Outside the settings folder each folder has its own key.
        assert!(seal_settings(&d).is_empty());
        assert!(super::super::is_sealed(
            &std::fs::read(d.join("keybindings.json")).unwrap()
        ));
        assert!(super::super::is_sealed(
            &std::fs::read(d.join("send/pasted/a.png")).unwrap()
        ));
        assert_eq!(std::fs::read(d.join("AGENTS.md")).unwrap(), b"mine");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn every_unencrypted_file_has_a_reason_or_is_flagged() {
        let d = dir("list");
        super::super::treat_as_settings(&d);
        super::super::write(&d.join("code.toml"), b"x = 1").unwrap();
        std::fs::create_dir_all(d.join("agents")).unwrap();
        std::fs::write(d.join("agents/helper.md"), "Helps.").unwrap();
        std::fs::write(d.join("agents/notes.json.lock"), "").unwrap();
        std::fs::create_dir_all(d.join("plugins/p")).unwrap();
        std::fs::write(d.join("plugins/p/run.sh"), "echo").unwrap();
        std::fs::write(d.join("plugins/plugins.json"), "{}").unwrap();
        let left = unencrypted(&d);
        let why = |n: &str| left.iter().find(|f| f.name == n).map(|f| f.why);
        assert_eq!(why("code.toml"), None, "encrypted: not listed");
        assert!(why("vault.key").unwrap().is_some());
        assert!(why("agents/helper.md").unwrap().is_some());
        assert!(why("agents/notes.json.lock").unwrap().is_some());
        assert!(why("plugins/p/run.sh").unwrap().is_some());
        // Covered, but plain: flagged.
        assert_eq!(why("plugins/plugins.json"), Some(None));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
