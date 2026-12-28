//! Loads VPN settings from `KEY=VALUE` files, so credentials can live in
//! `~/.config/cloak/*.env` instead of the shell environment. The files are
//! encrypted ([`crate::vault`]).

use std::path::{Path, PathBuf};

/// The settings directory: `$CLOAK_CONFIG_DIR`, else
/// `$XDG_CONFIG_HOME/cloak`, else `~/.config/cloak` (on Windows,
/// `%APPDATA%\cloak`).
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("CLOAK_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Some(dir.into());
    }
    #[cfg(windows)]
    if let Some(dir) = std::env::var_os("APPDATA").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("cloak"));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("cloak"));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config/cloak"))
}

/// Reads every `*.env` file in [`config_dir`] (in name order) and sets each
/// variable that isn't already set, so real environment variables win.
/// Returns warnings to show the user (unreadable files, loose permissions).
///
/// Call it first thing in `main`, before starting threads: it modifies the
/// process environment.
pub fn load_default() -> Vec<String> {
    let Some(dir) = config_dir() else {
        return Vec::new();
    };
    if !dir.is_dir() {
        return Vec::new();
    }
    // Files from before the vault are encrypted now, by their owner: root
    // (the system VPN, given a user's folder) leaves them be, so it never
    // makes a key there that the user couldn't read.
    let mut warnings = Vec::new();
    #[cfg(unix)]
    let owner = unsafe { libc::geteuid() } != 0;
    #[cfg(not(unix))]
    let owner = true;
    if owner {
        warnings.extend(crate::vault::seal_existing(&dir));
    }
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return warnings;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "env"))
        .collect();
    files.sort();

    // Root reading a folder someone else owns (the desktop app's
    // `--credentials`): the paths in it must stay inside it.
    #[cfg(unix)]
    let confine = (!owner)
        .then(|| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&dir).ok().filter(|m| m.uid() != 0)?;
            dir.canonicalize().ok()
        })
        .flatten();
    #[cfg(not(unix))]
    let confine: Option<PathBuf> = None;
    for file in files {
        let result = load_file(&file, confine.as_deref());
        // Gone since it was listed (a locked vault removes its files when
        // opened with the duress passphrase): as if never there.
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        if result.is_err() {
            *LOCKED.lock().unwrap() = true;
        }
        match result {
            Ok(mut w) => warnings.append(&mut w),
            Err(e) => warnings.push(format!("{}: {e}", file.display())),
        }
    }
    warnings
}

/// Whether a settings file may set this variable: cloak's own and the VPN
/// providers' only. Anything else (`LD_PRELOAD`, `PATH`, ...) would reach
/// every program cloak runs, as root for the system VPN.
pub fn allowed(key: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "CLOAK_",
        "IVPN_",
        "MULLVAD_",
        "PROTON_",
        "NORDVPN_",
        "SURFSHARK_",
        "WINDSCRIBE_",
        "AIRVPN_",
        "OVPN_",
        "AZIREVPN_",
        "PIA_",
    ];
    // Where settings come from is the caller's to say, not a file's.
    const NEVER: &[&str] = &["CLOAK_CONFIG_DIR", "CLOAK_VPN_CONFIG", "CLOAK_KEYCHAIN"];
    PREFIXES.iter().any(|p| key.starts_with(p)) && !NEVER.contains(&key)
}

/// Whether root, reading a folder someone else owns (the desktop app's
/// `--credentials`), may take this variable from it. Where root caches
/// server lists and blocklists is root's own: from a user's file it would
/// be a folder they write to, so they'd choose the servers the whole
/// system goes through, and root's writes there could be pointed (by a
/// link) at any file.
pub fn root_may_take(key: &str) -> bool {
    const ROOT_NEVER: &[&str] = &["CLOAK_CACHE_DIR"];
    allowed(key) && !ROOT_NEVER.contains(&key)
}

/// The variables [`load_default`] set, so programs cloak starts can be
/// started without them (they're credentials).
pub fn loaded() -> Vec<String> {
    LOADED.lock().unwrap().clone()
}

/// Leaves out of `cmd`'s environment what [`load_default`] set: programs
/// cloak starts don't get your VPN credentials.
pub fn scrub(cmd: &mut std::process::Command) -> &mut std::process::Command {
    for key in loaded() {
        cmd.env_remove(key);
    }
    cmd
}

static LOADED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static LOCKED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// Whether [`load_default`] found settings files it couldn't read (its
/// key wasn't there: a locked keychain, say). Then "no VPN configured"
/// isn't true, and nothing should go out without one.
pub fn locked() -> bool {
    *LOCKED.lock().unwrap()
}

/// Paths in a value (`[NAME=]PATH;...`) that lead outside `root`.
fn escapes(value: &str, root: &Path) -> bool {
    value.split(';').filter(|e| !e.is_empty()).any(|entry| {
        let path = entry.split_once('=').map_or(entry, |(_, p)| p);
        !Path::new(path)
            .canonicalize()
            .is_ok_and(|p| p.starts_with(root))
    })
}

fn load_file(path: &Path, confine: Option<&Path>) -> std::io::Result<Vec<String>> {
    let text = crate::vault::read_to_string(path)?;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut warnings = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            warnings.push(format!(
                "{} is readable by other users; run: chmod 600 {}",
                path.display(),
                path.display()
            ));
        }
    }
    for (key, value) in parse(&text) {
        if !allowed(&key) {
            warnings.push(format!(
                "{}: ignoring {key} (only cloak's and VPN providers' settings belong here)",
                path.display()
            ));
            continue;
        }
        if confine.is_some() && !root_may_take(&key) {
            warnings.push(format!(
                "{}: ignoring {key}: the system VPN keeps its own (a folder anyone but root \
                 can write to would let them change what root reads and writes)",
                path.display()
            ));
            continue;
        }
        if let Some(root) = confine
            && matches!(key.as_str(), "CLOAK_WG_CONFIG" | "PROTON_CONFIG_DIR")
            && escapes(&value, root)
        {
            warnings.push(format!(
                "{}: ignoring {key}: the system VPN only reads configs inside {}",
                path.display(),
                root.display()
            ));
            continue;
        }
        if std::env::var_os(&key).is_none() {
            LOADED.lock().unwrap().push(key.clone());
            // SAFETY: called at startup, before any other threads exist (see
            // `load_default`'s contract).
            unsafe { std::env::set_var(&key, value) };
        }
    }
    Ok(warnings)
}

/// `KEY=VALUE` lines. Allows spaces around `=`, a leading `export`, quotes
/// around the value, blank lines and `#` comments.
pub fn parse(text: &str) -> Vec<(String, String)> {
    let mut vars = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let value = value.trim();
        let value = ['"', '\'']
            .iter()
            .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
            .unwrap_or(value);
        vars.push((key.to_string(), value.to_string()));
    }
    vars
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_cloaks_own_variables() {
        assert!(allowed("IVPN_PRIVATE_KEY"));
        assert!(allowed("CLOAK_WG_CONFIG"));
        for k in [
            "LD_PRELOAD",
            "PATH",
            "DYLD_INSERT_LIBRARIES",
            "CLOAK_CONFIG_DIR",
            "HOME",
        ] {
            assert!(!allowed(k), "{k}");
        }
    }

    #[test]
    fn root_keeps_its_own_cache() {
        assert!(allowed("CLOAK_CACHE_DIR"));
        assert!(!root_may_take("CLOAK_CACHE_DIR"));
        assert!(root_may_take("IVPN_PRIVATE_KEY"));
        assert!(!root_may_take("LD_PRELOAD"));
    }

    #[test]
    fn confined_paths() {
        let d = std::env::temp_dir().join(format!("cloak-confine-{}", std::process::id()));
        std::fs::create_dir_all(d.join("wireguard/x")).unwrap();
        let root = d.canonicalize().unwrap();
        let inside = root.join("wireguard/x").display().to_string();
        assert!(!escapes(&format!("x={inside}"), &root));
        assert!(escapes("x=/etc/shadow", &root));
        assert!(escapes(&format!("a={inside};b=/etc"), &root));
        assert!(escapes(&format!("{inside}/../../.."), &root));
        std::fs::remove_dir_all(&d).unwrap();
    }

    use super::*;

    #[test]
    fn parses_common_forms() {
        let text = "# comment\n\nA=1\nB = two\nexport C='three = 3'\nD=\"x=\"\nbad line\n1-x=no\n";
        let vars = parse(text);
        let want = [("A", "1"), ("B", "two"), ("C", "three = 3"), ("D", "x=")];
        assert_eq!(vars.len(), want.len());
        for ((k, v), (wk, wv)) in vars.iter().zip(want) {
            assert_eq!((k.as_str(), v.as_str()), (wk, wv));
        }
    }

    #[test]
    fn keeps_base64_padding() {
        let vars = parse("IVPN_PRIVATE_KEY = abc+/def==\n");
        assert_eq!(vars[0].1, "abc+/def==");
    }
}
