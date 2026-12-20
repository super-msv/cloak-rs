//! Per-app routing: telling which app a process belongs to (its
//! executable's path and hash, its flatpak or snap id on Linux, its bundle
//! id on macOS), finding an app by the name you give it, and listing the
//! apps running now.
//!
//! An app's entry ([`AppConfig`]) is matched by
//! [`cloak_policy::Rule::from_app`]: blocked and VPN apps by any of their
//! marks (so a renamed or copied binary is still the app), direct apps by
//! their path or id *and* the very binary that was opted in.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cloak_policy::{AppConfig, Owner};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The SHA-256 of a file, in hex.
pub fn file_hash(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(cloak_reqwest::vault::hex(&hasher.finalize()))
}

/// What identifies a file's contents without reading it: hashes are kept
/// until the file changes.
#[derive(Clone, PartialEq, Eq, Hash)]
struct FileKey {
    path: PathBuf,
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

fn file_key(path: &Path) -> Option<FileKey> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileKey {
        path: path.to_path_buf(),
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        dev_ino: {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        },
    })
}

static HASHES: Mutex<Option<HashMap<FileKey, String>>> = Mutex::new(None);

/// The hash of a file, remembered until it changes (hashing a big browser
/// takes a moment; every connection it makes asks).
pub fn cached_hash(path: &Path) -> Option<String> {
    let key = file_key(path)?;
    if let Some(h) = HASHES
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&key).cloned())
    {
        return Some(h);
    }
    let hash = file_hash(path).ok()?;
    // Changed while being read: don't remember it.
    if file_key(path).as_ref() != Some(&key) {
        return Some(hash);
    }
    let mut cache = HASHES.lock().unwrap();
    let map = cache.get_or_insert_with(HashMap::new);
    if map.len() > 4096 {
        map.clear();
    }
    map.insert(key, hash.clone());
    Some(hash)
}

/// The hash of the executable a process runs. On Linux it's read through
/// `/proc/PID/exe`, which is the very file the process runs even inside a
/// sandbox's own filesystem (flatpak, snap) or after it was replaced.
pub fn exe_hash(pid: Option<u32>, exe: Option<&str>) -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Some(pid) = pid
        && let Some(h) = cached_hash(Path::new(&format!("/proc/{pid}/exe")))
    {
        return Some(h);
    }
    let _ = pid;
    cached_hash(Path::new(exe?))
}

/// Fills in what app rules need that finding the process doesn't give:
/// its executable's hash (only with `hash`, as it costs a read of the file
/// the first time).
pub fn complete(owner: &mut Owner, hash: bool) {
    if hash && owner.sha256.is_none() {
        owner.sha256 = exe_hash(owner.pid, owner.exe.as_deref());
    }
    if owner.app_id.is_none() {
        owner.app_id = app_id(owner.pid, owner.exe.as_deref(), owner.unit.as_deref());
    }
}

/// The app id of a process, where its sandbox or bundle gives one.
pub fn app_id(pid: Option<u32>, exe: Option<&str>, unit: Option<&str>) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let flatpak_info =
            pid.and_then(|p| std::fs::read_to_string(format!("/proc/{p}/root/.flatpak-info")).ok());
        linux_app_id(unit, exe, flatpak_info.as_deref())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (pid, unit);
        exe.and_then(bundle_of_exe)
            .map(|(_, id)| format!("bundle:{id}"))
    }
    #[cfg(windows)]
    {
        let _ = (pid, exe, unit);
        None
    }
}

/// A Linux process's app id, from its systemd unit (the scope flatpak and
/// snap start apps in) checked against what can't be faked as easily: the
/// sandbox's `.flatpak-info` (when it could be read) or the snap's own
/// read-only folder.
pub fn linux_app_id(
    unit: Option<&str>,
    exe: Option<&str>,
    flatpak_info: Option<&str>,
) -> Option<String> {
    let from_info = flatpak_info.and_then(flatpak_name);
    if let Some(unit) = unit {
        if let Some(id) = flatpak_from_unit(unit) {
            return match &from_info {
                Some(name) if *name != id => None,
                _ => Some(format!("flatpak:{id}")),
            };
        }
        if let Some(name) = snap_from_unit(unit) {
            let inside = exe.is_some_and(|e| e.starts_with(&format!("/snap/{name}/")));
            return inside.then(|| format!("snap:{name}"));
        }
    }
    from_info.map(|id| format!("flatpak:{id}"))
}

/// `app-flatpak-org.mozilla.firefox-12345.scope` → `org.mozilla.firefox`.
pub fn flatpak_from_unit(unit: &str) -> Option<String> {
    let rest = unit.strip_prefix("app-flatpak-")?.strip_suffix(".scope")?;
    let (id, n) = rest.rsplit_once('-')?;
    (!id.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then(|| id.to_string())
}

/// `snap.firefox.firefox-<uuid>.scope` or `snap.lxd.daemon.service` → `firefox`.
pub fn snap_from_unit(unit: &str) -> Option<String> {
    let rest = unit.strip_prefix("snap.")?;
    let name = rest.split('.').next()?;
    (!name.is_empty() && (unit.ends_with(".scope") || unit.ends_with(".service")))
        .then(|| name.to_string())
}

/// The `name=` of `.flatpak-info`'s `[Application]` group.
pub fn flatpak_name(text: &str) -> Option<String> {
    let mut in_app = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_app = line == "[Application]";
        } else if in_app && let Some(v) = line.strip_prefix("name=") {
            return Some(v.trim().to_string()).filter(|v| !v.is_empty());
        }
    }
    None
}

/// A macOS executable's bundle (`/Applications/Firefox.app`) and its id,
/// when it's inside one.
pub fn bundle_of_exe(exe: &str) -> Option<(PathBuf, String)> {
    let at = exe.find(".app/Contents/MacOS/")?;
    let bundle = PathBuf::from(&exe[..at + 4]);
    let id = bundle_id(&bundle)?;
    Some((bundle, id))
}

static BUNDLES: Mutex<Option<HashMap<PathBuf, Option<String>>>> = Mutex::new(None);

/// A bundle's `CFBundleIdentifier`, remembered.
pub fn bundle_id(bundle: &Path) -> Option<String> {
    if let Some(found) = BUNDLES
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(bundle).cloned())
    {
        return found;
    }
    let found = plist_value(&bundle.join("Contents/Info.plist"), "CFBundleIdentifier");
    BUNDLES
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(bundle.to_path_buf(), found.clone());
    found
}

/// A string from a property list: XML ones are read here, binary ones
/// (rarer for apps) with macOS's own `plutil`.
fn plist_value(path: &Path, key: &str) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if let Ok(text) = std::str::from_utf8(&bytes)
        && text.contains("<plist")
    {
        return xml_plist_value(text, key);
    }
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = crate::system::command("plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(path)
        .output()
        .ok()?;
    let v = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// `<key>KEY</key><string>VALUE</string>` from an XML property list.
pub fn xml_plist_value(text: &str, key: &str) -> Option<String> {
    let at = text.find(&format!("<key>{key}</key>"))?;
    let rest = &text[at..];
    let start = rest.find("<string>")? + "<string>".len();
    let end = rest[start..].find("</string>")?;
    let v = rest[start..start + end].trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// An app running now.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Running {
    /// What it's called: its id's last part, else its file name.
    pub name: String,
    /// Its executable.
    pub path: String,
    /// Its flatpak, snap or bundle id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// How many of its processes run.
    pub processes: usize,
}

/// The apps running now that this user can see (all of them, for root),
/// one entry per executable, by name.
pub fn running() -> Vec<Running> {
    let mut by_exe: HashMap<String, Running> = HashMap::new();
    for (pid, exe, unit) in processes() {
        if let Some(r) = by_exe.get_mut(&exe) {
            r.processes += 1;
            continue;
        }
        let id = app_id(Some(pid), Some(&exe), unit.as_deref());
        by_exe.insert(
            exe.clone(),
            Running {
                name: display_name(&exe, id.as_deref()),
                path: exe,
                id,
                processes: 1,
            },
        );
    }
    let mut list: Vec<Running> = by_exe.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.path.cmp(&b.path))
    });
    list
}

/// What to call an app: the last part of its id, else its file name.
pub fn display_name(exe: &str, id: Option<&str>) -> String {
    if let Some(id) = id {
        let id = id.split_once(':').map_or(id, |(_, v)| v);
        if let Some(last) = id.rsplit('.').next().filter(|l| !l.is_empty()) {
            return last.to_string();
        }
    }
    let file = exe.rsplit(['/', '\\']).next().unwrap_or(exe);
    if cfg!(windows) && file.len() > 4 && file[file.len() - 4..].eq_ignore_ascii_case(".exe") {
        file[..file.len() - 4].to_string()
    } else {
        file.to_string()
    }
}

/// Every process this user can see: pid, executable, systemd unit.
#[cfg(target_os = "linux")]
fn processes() -> Vec<(u32, String, Option<String>)> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
            let exe = exe
                .to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string();
            let unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .ok()
                .and_then(|t| crate::procinfo::unit_from_cgroup(&t));
            Some((pid, exe, unit))
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn processes() -> Vec<(u32, String, Option<String>)> {
    crate::procinfo::macos_processes()
}

#[cfg(windows)]
fn processes() -> Vec<(u32, String, Option<String>)> {
    crate::procinfo::windows_processes()
}

/// Finds the app `arg` names, for `cloak-vpn app ARG`: an id
/// (`flatpak:ID`, `snap:NAME`, `bundle:ID`), a path (a `.app` bundle on
/// macOS), a flatpak's id, an app running now, or a program on `PATH`.
/// Its hash is added where the file can be read.
pub fn resolve(arg: &str, route: &str) -> Result<AppConfig, String> {
    let entry = |name: String, path: Option<String>, id: Option<String>| {
        let sha256 = path.as_deref().and_then(|p| file_hash(Path::new(p)).ok());
        AppConfig {
            name,
            path,
            sha256,
            id,
            route: route.to_string(),
        }
    };
    if let Some((kind, value)) = arg.split_once(':')
        && ["flatpak", "snap", "bundle"].contains(&kind)
        && !value.is_empty()
    {
        return Ok(entry(
            display_name("", Some(arg)),
            None,
            Some(arg.to_string()),
        ));
    }
    if arg.contains(['/', '\\']) {
        let path = std::fs::canonicalize(arg).map_err(|e| format!("{arg}: {e}"))?;
        if path.extension().is_some_and(|e| e == "app") && path.is_dir() {
            return bundle_entry(&path, route);
        }
        if !path.is_file() {
            return Err(format!("{arg}: not a program"));
        }
        let path = path.to_string_lossy().into_owned();
        let id = app_id(None, Some(&path), None);
        return Ok(entry(display_name(&path, None), Some(path), id));
    }
    if cfg!(target_os = "linux") && arg.matches('.').count() >= 2 && flatpak_installed(arg) {
        return Ok(entry(
            display_name("", Some(arg)),
            None,
            Some(format!("flatpak:{arg}")),
        ));
    }
    if cfg!(target_os = "macos") {
        for dir in [PathBuf::from("/Applications"), home().join("Applications")] {
            let bundle = dir.join(format!("{arg}.app"));
            if bundle.is_dir() {
                return bundle_entry(&bundle, route);
            }
        }
    }
    let wanted = arg.to_lowercase();
    if let Some(r) = running()
        .into_iter()
        .find(|r| r.name.to_lowercase() == wanted)
    {
        let path = (!r.path.is_empty()).then_some(r.path);
        // A flatpak's binary lives in its own filesystem: its id says it.
        let path = if r.id.as_deref().is_some_and(|i| i.starts_with("flatpak:")) {
            None
        } else {
            path
        };
        return Ok(entry(arg.to_string(), path, r.id));
    }
    if let Some(found) = on_path(arg) {
        if cfg!(target_os = "linux")
            && std::fs::read_link(&found).is_ok_and(|t| t.ends_with("snap"))
        {
            return Ok(entry(arg.to_string(), None, Some(format!("snap:{arg}"))));
        }
        let path = std::fs::canonicalize(&found).unwrap_or(found);
        let path = path.to_string_lossy().into_owned();
        let id = app_id(None, Some(&path), None);
        return Ok(entry(arg.to_string(), Some(path), id));
    }
    Err(format!(
        "can't find an app called `{arg}` (not running, not on PATH): give its full path, \
         e.g. `cloak vpn app /opt/{arg}/{arg} --block`{}",
        if cfg!(target_os = "linux") {
            ", or flatpak:ID / snap:NAME"
        } else if cfg!(target_os = "macos") {
            ", its .app, or bundle:ID"
        } else {
            ""
        }
    ))
}

fn bundle_entry(bundle: &Path, route: &str) -> Result<AppConfig, String> {
    let id = bundle_id(bundle)
        .ok_or_else(|| format!("{}: no bundle id in its Info.plist", bundle.display()))?;
    let exe = plist_value(&bundle.join("Contents/Info.plist"), "CFBundleExecutable")
        .map(|e| bundle.join("Contents/MacOS").join(e))
        .filter(|p| p.is_file());
    let name = bundle
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| display_name("", Some(&id)));
    Ok(AppConfig {
        name,
        sha256: exe.as_deref().and_then(|p| file_hash(p).ok()),
        path: exe.map(|p| p.to_string_lossy().into_owned()),
        id: Some(format!("bundle:{id}")),
        route: route.to_string(),
    })
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// Whether a flatpak app with this id is installed, system-wide or for
/// this user.
fn flatpak_installed(id: &str) -> bool {
    [
        PathBuf::from("/var/lib/flatpak/app").join(id),
        home().join(".local/share/flatpak/app").join(id),
    ]
    .iter()
    .any(|p| p.is_dir())
}

fn on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidates = if cfg!(windows) {
            vec![dir.join(format!("{name}.exe")), dir.join(name)]
        } else {
            vec![dir.join(name)]
        };
        if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
            return Some(found);
        }
    }
    None
}

/// Takes `app` into `apps`: in place of an entry with the same name, else
/// at the end.
pub fn upsert(apps: &mut Vec<AppConfig>, app: AppConfig) {
    match apps.iter_mut().find(|a| a.name == app.name) {
        Some(a) => *a = app,
        None => apps.push(app),
    }
}

/// Where an app's route takes it, in words.
pub fn route_words(route: &str) -> String {
    match route {
        cloak_policy::rules::DIRECT => {
            "DIRECT, from your own address, around the VPN (you opted in)".into()
        }
        cloak_policy::rules::BLOCK => "blocked: nothing it sends gets out".into(),
        profile => format!("through the VPN, profile `{profile}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatpak_and_snap_ids() {
        assert_eq!(
            flatpak_from_unit("app-flatpak-org.mozilla.firefox-12345.scope").as_deref(),
            Some("org.mozilla.firefox")
        );
        assert_eq!(flatpak_from_unit("app-firefox-12.scope"), None);
        assert_eq!(flatpak_from_unit("app-flatpak-org.x.y-abc.scope"), None);
        assert_eq!(
            snap_from_unit("snap.firefox.firefox-0b8e1f1c-9b1e-4a1e.scope").as_deref(),
            Some("firefox")
        );
        assert_eq!(snap_from_unit("snapd.service"), None);
        let info = "[Application]\nname=org.mozilla.firefox\nruntime=runtime/org.freedesktop.Platform\n\n[Instance]\nname=x\n";
        assert_eq!(flatpak_name(info).as_deref(), Some("org.mozilla.firefox"));

        let unit = Some("app-flatpak-org.mozilla.firefox-77.scope");
        assert_eq!(
            linux_app_id(unit, Some("/app/lib/firefox/firefox"), Some(info)).as_deref(),
            Some("flatpak:org.mozilla.firefox")
        );
        // A scope named like a flatpak's, but the sandbox says otherwise.
        let other = "[Application]\nname=org.example.Other\n";
        assert_eq!(linux_app_id(unit, None, Some(other)), None);
        // Couldn't read the sandbox's file (not root): the scope says.
        assert!(linux_app_id(unit, None, None).is_some());
        let snap = Some("snap.firefox.firefox-1.scope");
        assert_eq!(
            linux_app_id(
                snap,
                Some("/snap/firefox/4793/usr/lib/firefox/firefox"),
                None
            )
            .as_deref(),
            Some("snap:firefox")
        );
        // A snap scope around a program outside the snap isn't the snap.
        assert_eq!(linux_app_id(snap, Some("/tmp/firefox"), None), None);
        assert_eq!(linux_app_id(None, Some("/usr/bin/curl"), None), None);
    }

    #[test]
    #[cfg(unix)] // app bundles are macOS's, named with /
    fn bundle_ids_from_info_plist() {
        let xml = r#"<?xml version="1.0"?><plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>firefox</string>
            <key>CFBundleIdentifier</key>
            <string>org.mozilla.firefox</string></dict></plist>"#;
        assert_eq!(
            xml_plist_value(xml, "CFBundleIdentifier").as_deref(),
            Some("org.mozilla.firefox")
        );
        assert_eq!(
            xml_plist_value(xml, "CFBundleExecutable").as_deref(),
            Some("firefox")
        );
        assert_eq!(xml_plist_value(xml, "Nope"), None);

        let dir = std::env::temp_dir().join(format!("cloak-apps-{}", std::process::id()));
        let macos = dir.join("Firefox.app/Contents/MacOS");
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::write(dir.join("Firefox.app/Contents/Info.plist"), xml).unwrap();
        std::fs::write(macos.join("firefox"), b"binary").unwrap();
        let exe = macos.join("firefox").to_string_lossy().into_owned();
        let (bundle, id) = bundle_of_exe(&exe).unwrap();
        assert_eq!(bundle, dir.join("Firefox.app"));
        assert_eq!(id, "org.mozilla.firefox");
        let entry = bundle_entry(&bundle, "block").unwrap();
        assert_eq!(entry.name, "Firefox");
        assert_eq!(entry.id.as_deref(), Some("bundle:org.mozilla.firefox"));
        assert_eq!(entry.path.as_deref(), Some(exe.as_str()));
        assert_eq!(entry.sha256, Some(file_hash(Path::new(&exe)).unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hashes_follow_contents_not_names() {
        let dir = std::env::temp_dir().join(format!("cloak-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("firefox");
        std::fs::write(&a, b"the real firefox").unwrap();
        let h = cached_hash(&a).unwrap();
        assert_eq!(h.len(), 64);
        let renamed = dir.join("notfirefox");
        std::fs::rename(&a, &renamed).unwrap();
        assert_eq!(cached_hash(&renamed).unwrap(), h);
        // Replaced (a different size): hashed again, not the cached one.
        std::fs::write(&renamed, b"something else entirely").unwrap();
        assert_ne!(cached_hash(&renamed).unwrap(), h);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolves_paths_and_ids() {
        let dir = std::env::temp_dir().join(format!("cloak-resolve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tool");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        let a = resolve(&exe.to_string_lossy(), "direct").unwrap();
        assert_eq!(a.name, "tool");
        assert_eq!(a.route, "direct");
        assert!(a.sha256.is_some());
        let f = resolve("flatpak:org.mozilla.firefox", "ch").unwrap();
        assert_eq!(f.name, "firefox");
        assert_eq!(f.id.as_deref(), Some("flatpak:org.mozilla.firefox"));
        assert!(f.path.is_none());
        assert!(resolve("no-such-app-zz-1", "block").is_err());
        assert!(resolve(&dir.to_string_lossy(), "block").is_err());
        std::fs::remove_dir_all(&dir).unwrap();

        let mut apps = vec![f.clone()];
        upsert(
            &mut apps,
            AppConfig {
                route: "block".into(),
                ..f
            },
        );
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].route, "block");
    }

    #[test]
    fn names() {
        assert_eq!(display_name("/usr/bin/firefox", None), "firefox");
        assert_eq!(
            display_name("/app/x", Some("flatpak:org.mozilla.firefox")),
            "firefox"
        );
        assert_eq!(display_name("", Some("snap:spotify")), "spotify");
    }

    #[test]
    fn lists_running_apps_including_this_one() {
        let me = std::env::current_exe().unwrap();
        let me = std::fs::canonicalize(me).unwrap();
        // Without Windows' \\?\ prefix, as the list names it.
        let me = PathBuf::from(me.to_string_lossy().trim_start_matches(r"\\?\"));
        let list = running();
        assert!(
            list.iter()
                .any(|r| Path::new(&r.path) == me || r.path.ends_with(&*me.to_string_lossy())),
            "{list:?}"
        );
    }
}
