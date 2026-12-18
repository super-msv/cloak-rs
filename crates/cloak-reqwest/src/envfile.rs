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

    for file in files {
        match load_file(&file) {
            Ok(mut w) => warnings.append(&mut w),
            Err(e) => warnings.push(format!("{}: {e}", file.display())),
        }
    }
    warnings
}

fn load_file(path: &Path) -> std::io::Result<Vec<String>> {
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
        if std::env::var_os(&key).is_none() {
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
