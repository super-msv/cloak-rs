//! The system-wide VPN from the window: setting up the credentials,
//! starting and stopping it (the system asks for an administrator's
//! password), its controls, and what it's doing live.
//!
//! The app is also the VPN: started as `cloak-desktop vpn …` it runs the
//! same daemon as `cloak up`, so nothing else needs installing.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_reqwest::setup::{self, Answers};
use cloak_vpn::config::{self, Config};
use cloak_vpn::control::{self, Event, Request, Response};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::mpsc;

use crate::core::Core;

type Res<T> = Result<T, String>;

/// The live view's task, while the VPN view is open.
#[derive(Default)]
pub struct Watching(Mutex<Option<tauri::async_runtime::JoinHandle<()>>>);

/// Where the daemon's control socket is.
fn runtime_dir() -> PathBuf {
    Config::load(&cloak_vpn::config_path())
        .map(|c| c.network.runtime_dir)
        .unwrap_or_else(|_| config::default_runtime_dir())
}

/// Your own settings folder, where `cloak setup` keeps credentials.
fn credentials_dir() -> Res<PathBuf> {
    cloak_reqwest::envfile::config_dir().ok_or_else(|| "can't tell where your settings go".into())
}

#[derive(Serialize)]
pub struct Info {
    /// "linux", "macos" or "windows".
    platform: &'static str,
    /// "off", "on" or "locked" (running, but started without giving this
    /// app access: by `sudo cloak up`, say).
    state: &'static str,
    /// The daemon's `status --json`, when on.
    status: serde_json::Value,
    /// The providers setup knows.
    providers: Vec<setup::ProviderInfo>,
    /// The ones you've set up: (id, name).
    configured: Vec<(String, String)>,
    credentials_dir: String,
    /// The VPN's own settings file (root's to edit).
    config_path: String,
    /// A message for when it's locked or couldn't be asked.
    note: String,
}

fn platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

#[tauri::command]
pub async fn vpn_info() -> Res<Info> {
    let dir = credentials_dir()?;
    let (state, status, note) = match control::request(&runtime_dir(), &Request::Status).await {
        Ok(r) => ("on", r.data, String::new()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            ("locked", serde_json::Value::Null, e.to_string())
        }
        Err(_) => ("off", serde_json::Value::Null, String::new()),
    };
    Ok(Info {
        platform: platform(),
        state,
        status,
        providers: setup::providers(),
        configured: setup::configured(&dir),
        credentials_dir: dir.display().to_string(),
        config_path: cloak_vpn::config_path().display().to_string(),
        note,
    })
}

#[tauri::command]
pub fn vpn_setup_save(id: String, answers: Answers) -> Res<()> {
    setup::save(&credentials_dir()?, &id, &answers).map(|_| ())
}

/// Another provider: its WireGuard config files.
#[tauri::command]
pub fn vpn_setup_configs(name: String, paths: Vec<String>) -> Res<usize> {
    let mut files = Vec::new();
    for p in &paths {
        let path = PathBuf::from(p);
        let meta = std::fs::metadata(&path).map_err(|e| format!("{p}: {e}"))?;
        if meta.len() > 64 * 1024 {
            return Err(format!("{p} is too big to be a WireGuard config"));
        }
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{p}: {e}"))?;
        files.push((p.clone(), text));
    }
    setup::save_configs(&credentials_dir()?, &name, &files)
}

#[tauri::command]
pub fn vpn_setup_forget(id: String) -> Res<()> {
    let dir = credentials_dir()?;
    setup::forget(&dir, &id)?;
    // Not entering through a provider that's gone.
    let mut o = setup::options(&dir);
    let name = id.strip_prefix("wireguard:").unwrap_or(&id);
    if o.entry
        .as_deref()
        .is_some_and(|e| e.split(':').next() == Some(name))
    {
        o.entry = None;
        setup::save_options(&dir, &o)?;
    }
    Ok(())
}

/// Multihop across providers and obfuscation, for every provider.
#[tauri::command]
pub fn vpn_options() -> Res<setup::Options> {
    Ok(setup::options(&credentials_dir()?))
}

/// Saves them if the VPN can work with them; the relay link takes them at
/// once, the system VPN when it next starts.
#[tauri::command]
pub async fn vpn_options_save(core: State<'_, Arc<Core>>, options: setup::Options) -> Res<()> {
    let dir = credentials_dir()?;
    let old = setup::options(&dir);
    setup::save_options(&dir, &options)?;
    if let Err(e) = crate::core::vpn_args().and_then(|a| a.builder().map(|_| ()))
        && !e.starts_with("no VPN configured")
    {
        setup::save_options(&dir, &old)?;
        return Err(e);
    }
    core.drop_link().await;
    core.kick.notify_one();
    Ok(())
}

/// The same checks as `cloak doctor`: the address sites see, DNS, IPv6,
/// the system VPN and the settings folder.
#[tauri::command]
pub async fn leak_check(core: State<'_, Arc<Core>>) -> Res<serde_json::Value> {
    let vpn = crate::core::vpn_args()?;
    let warnings = crate::core::LOAD_WARNINGS
        .get()
        .cloned()
        .unwrap_or_default();
    let checks = cloak_vpn::doctor::run(&vpn, false, &warnings).await;
    let mut json = cloak_vpn::doctor::to_json(&checks);
    // Which way messages go: through the VPN, over Tor, or directly.
    let (result, message) = crate::core::messaging_check(&core.settings());
    if let Some(list) = json["checks"].as_array_mut() {
        list.push(serde_json::json!({
            "check": "messaging",
            "result": result,
            "message": message,
        }));
    }
    if result == "fail" {
        json["ok"] = false.into();
    }
    Ok(json)
}

/// The text of a file picked to set up a provider (its WireGuard config).
#[tauri::command]
pub fn vpn_read_conf(path: String) -> Res<String> {
    // Only what the picker offers: a WireGuard .conf, not any file the
    // window names.
    if !std::path::Path::new(&path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
    {
        return Err("choose a WireGuard .conf file".into());
    }
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("choose a WireGuard .conf file".into());
    }
    if meta.len() > 64 * 1024 {
        return Err("that's too big to be a WireGuard config".into());
    }
    std::fs::read_to_string(&path).map_err(|e| e.to_string())
}

/// Sends one request to the running VPN.
#[tauri::command]
pub async fn vpn_request(request: Request) -> Res<Response> {
    if matches!(request, Request::Monitor { .. }) {
        return Err("use vpn_watch".into());
    }
    control::request(&runtime_dir(), &request)
        .await
        .map_err(|e| e.to_string())
}

/// Changes made while the VPN is off, handed to it when the app starts it
/// (`up --runtime`).
fn changes_path() -> Res<PathBuf> {
    Ok(credentials_dir()?.join("vpn-changes.json"))
}

/// The hosts, lists, rules and settings to show and change while the VPN is
/// off: the ones changed here since, else the ones the VPN kept.
fn offline() -> Res<(Config, cloak_vpn::daemon::Runtime, bool)> {
    let config = Config::load(&cloak_vpn::config_path())?;
    let changes = changes_path()?;
    if changes.exists() {
        // From before they were encrypted: encrypted now.
        cloak_reqwest::vault::read_settings(&changes).map_err(|e| e.to_string())?;
        return Ok((config, cloak_vpn::daemon::Runtime::read(&changes)?, true));
    }
    let kept = cloak_vpn::daemon::Runtime::path(&config);
    if kept.exists() && std::fs::read(&kept).is_err() {
        return Err(format!(
            "can't read the VPN's saved settings in {}: turn it on to change them",
            kept.display()
        ));
    }
    let rt = cloak_vpn::daemon::Runtime::load(&config);
    Ok((config, rt, false))
}

/// Settings while the VPN is off, in the shape its `status` gives them.
#[tauri::command]
pub fn vpn_settings() -> Res<serde_json::Value> {
    let (config, rt, changed) = offline()?;
    let mut v = cloak_vpn::daemon::settings_off(&config, &rt);
    v["changed"] = changed.into();
    Ok(v)
}

/// Changes a setting while the VPN is off; it takes them when it starts.
#[tauri::command]
pub fn vpn_settings_change(request: Request) -> Res<String> {
    let (config, mut rt, _) = offline()?;
    let text = rt.change(&config, request)?;
    rt.write(&changes_path()?).map_err(|e| e.to_string())?;
    Ok(text)
}

/// The executable to start as the VPN: inside an AppImage, the AppImage
/// itself (its mount isn't root's to read).
fn exe() -> Res<PathBuf> {
    if let Some(a) = std::env::var_os("APPIMAGE").filter(|a| !a.is_empty()) {
        return Ok(a.into());
    }
    std::env::current_exe().map_err(|e| e.to_string())
}

#[cfg(unix)]
fn user_name() -> Res<String> {
    // SAFETY: getpwuid for our own uid; read at once.
    let pw = unsafe { libc::getpwuid(libc::getuid()) };
    if pw.is_null() {
        return Err("can't tell who you are".into());
    }
    let name = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) };
    Ok(name.to_string_lossy().into_owned())
}

/// The VPN's output while it starts: in a folder only you can use (not a
/// shared /tmp, where someone else could make the file first and read it).
fn log_path() -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|d| d.is_absolute() && d.is_dir())
        .or_else(|| {
            // macOS and Windows give each user a temp folder of their own.
            (!cfg!(target_os = "linux")).then(std::env::temp_dir)
        })
        .or_else(|| credentials_dir().ok())
        .unwrap_or_else(std::env::temp_dir);
    dir.join("cloak-desktop-vpn.log")
}

/// A new log file, readable only by you (an old one is replaced, never
/// written through).
#[cfg_attr(windows, allow(dead_code))]
fn new_log() -> Result<std::fs::File, String> {
    let path = log_path();
    let _ = std::fs::remove_file(&path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The last lines of the VPN's log (Windows reports differently).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn tail(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(6)..].join("\n")
}

/// Starts the VPN as an administrator, with your credentials, letting
/// this app control it. `default` overrides where connections go
/// ("direct": no VPN, just watching and blocking).
#[tauri::command]
pub async fn vpn_start(default: Option<String>) -> Res<()> {
    let dir = runtime_dir();
    if control::is_up(&dir).await {
        return Ok(());
    }
    let creds = credentials_dir()?;
    let exe = exe()?;
    let mut args: Vec<String> = vec!["vpn".into(), "up".into()];
    args.push("--credentials".into());
    args.push(creds.display().to_string());
    if let Some(d) = default.filter(|d| !d.is_empty()) {
        // A profile's name, `direct` or `block`: nothing that could read as
        // more arguments to the administrator's command.
        if !d
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("no profile named `{d}`"));
        }
        args.push("--default".into());
        args.push(d);
    }
    let changes = changes_path()?;
    let handing = changes.exists();
    if handing {
        args.push("--runtime".into());
        args.push(changes.display().to_string());
    }
    // The credentials are encrypted with a key in your keychain, which the
    // VPN (root) can't open: the key to them alone (not to your identity or
    // history) is handed over without touching the disk.
    let key = cloak_reqwest::vault::export_vpn_key(&creds).map_err(|e| e.to_string())?;
    start_elevated(&exe, args, &dir, key).await?;
    if handing {
        // The VPN keeps them now.
        let _ = std::fs::remove_file(&changes);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn start_elevated(
    exe: &std::path::Path,
    mut args: Vec<String>,
    dir: &std::path::Path,
    key: Option<cloak_reqwest::vault::Zeroizing<cloak_reqwest::vault::Key>>,
) -> Res<()> {
    // In the foreground, under pkexec: the daemon's process stays the one
    // pkexec started (which keeps an AppImage mounted).
    args.push("--foreground".into());
    args.push("--control-user".into());
    args.push(user_name()?);
    if key.is_some() {
        // On its standard input: pkexec passes it through.
        args.extend(["--key-from".into(), "-".into()]);
    }
    let log = new_log()?;
    let mut child = std::process::Command::new("pkexec")
        .arg(exe)
        .args(&args)
        .stdin(if key.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log)
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                "starting it needs pkexec (polkit), or run `sudo cloak up` in a terminal"
                    .to_string()
            }
            _ => e.to_string(),
        })?;
    if let (Some(k), Some(mut stdin)) = (key, child.stdin.take()) {
        // A pipe's buffer takes it at once; it's read once pkexec lets the
        // VPN start (and dropped with the pipe if it never does).
        use std::io::Write;
        let _ = stdin.write_all(cloak_reqwest::vault::key_line(&k).as_bytes());
    }
    // Waits for the password prompt, then for the tunnels.
    for _ in 0..1800 {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(match status.code() {
                Some(126) => "cancelled".into(),
                Some(127) => "not allowed to start it (no administrator password given)".into(),
                _ => format!("it stopped:\n{}", tail(&log_path())),
            });
        }
        if control::is_up(dir).await {
            // Reaped by a thread so it doesn't linger as a zombie.
            std::thread::spawn(move || child.wait());
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!(
        "it didn't come up within 3 minutes:\n{}",
        tail(&log_path())
    ))
}

#[cfg(target_os = "macos")]
async fn start_elevated(
    exe: &std::path::Path,
    mut args: Vec<String>,
    dir: &std::path::Path,
    key: Option<cloak_reqwest::vault::Zeroizing<cloak_reqwest::vault::Key>>,
) -> Res<()> {
    args.push("--control-user".into());
    args.push(user_name()?);
    // The key goes through a named pipe in a folder only you can open:
    // never in the script (which anyone can see in the process list) and
    // never on disk.
    let handoff = match key {
        Some(k) => {
            let pipe = KeyPipe::new(k)?;
            args.extend(["--key-from".into(), pipe.path.display().to_string()]);
            Some(pipe)
        }
        None => None,
    };
    let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let mut shell = quote(&exe.display().to_string());
    for a in &args {
        shell.push(' ');
        shell.push_str(&quote(a));
    }
    // Your own file, made now: root appends to it rather than creating
    // one where you can't see.
    drop(new_log()?);
    shell.push_str(&format!(
        " >> {} 2>&1",
        quote(&log_path().display().to_string())
    ));
    let script = format!(
        "do shell script \"{}\" with prompt \"cloak wants to start the VPN.\" with administrator privileges",
        shell.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = tokio::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    drop(handoff);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("-128") {
            return Err("cancelled".into());
        }
        return Err(format!("it didn't start:\n{}", tail(&log_path())));
    }
    if control::is_up(dir).await {
        Ok(())
    } else {
        Err(format!("it didn't start:\n{}", tail(&log_path())))
    }
}

/// A named pipe the key is written to once, when the VPN opens it.
#[cfg(target_os = "macos")]
struct KeyPipe {
    dir: PathBuf,
    path: PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(target_os = "macos")]
impl KeyPipe {
    fn new(key: cloak_reqwest::vault::Zeroizing<cloak_reqwest::vault::Key>) -> Res<KeyPipe> {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::Ordering;
        let dir = std::env::temp_dir().join(format!(
            "cloak-key-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| e.to_string())?;
        let path = dir.join("key");
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|e| e.to_string())?;
        // SAFETY: a valid C string.
        if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
            let _ = std::fs::remove_dir(&dir);
            return Err(std::io::Error::last_os_error().to_string());
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (p, s) = (path.clone(), stop.clone());
        std::thread::spawn(move || {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            // Without blocking: opening fails until the VPN opens its end.
            while !s.load(Ordering::Relaxed) {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&p)
                {
                    Ok(mut f) => {
                        let _ = f.write_all(cloak_reqwest::vault::key_line(&key).as_bytes());
                        return;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        Ok(KeyPipe { dir, path, stop })
    }
}

#[cfg(target_os = "macos")]
impl Drop for KeyPipe {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[cfg(target_os = "macos")]
fn rand_suffix() -> String {
    format!("{:016x}", rand::random::<u64>())
}

#[cfg(windows)]
async fn start_elevated(
    exe: &std::path::Path,
    args: Vec<String>,
    dir: &std::path::Path,
    // An administrator's process is still you: it opens your keychain
    // itself.
    _key: Option<cloak_reqwest::vault::Zeroizing<cloak_reqwest::vault::Key>>,
) -> Res<()> {
    run_elevated_windows(exe, &args).await?;
    if control::is_up(dir).await {
        return Ok(());
    }
    // Running, but only administrators may talk to it.
    Ok(())
}

/// One argument as Windows splits a command line (CommandLineToArgvW):
/// quotes escaped, and the backslashes before them and at the end doubled.
#[cfg_attr(not(windows), allow(dead_code))]
fn argv_quote(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
                continue;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                slashes = 0;
                out.push(c);
                continue;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

#[cfg(windows)]
async fn run_elevated_windows(exe: &std::path::Path, args: &[String]) -> Res<()> {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let list: Vec<String> = args.iter().map(|a| quote(&argv_quote(a))).collect();
    let script = format!(
        "$p = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
        quote(&exe.display().to_string()),
        list.join(",")
    );
    let out = tokio::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else if String::from_utf8_lossy(&out.stderr).contains("canceled") {
        Err("cancelled".into())
    } else {
        Err("it didn't start: try `cloak up` from an Administrator terminal".into())
    }
}

/// Runs `cloak-desktop vpn down` as an administrator: it also puts the
/// network back after a VPN that didn't stop properly (its kill switch).
#[allow(clippy::needless_return)] // one platform's block is the tail
async fn down_elevated() -> Res<()> {
    #[cfg(any(windows, target_os = "linux"))]
    let args = ["vpn".to_string(), "down".to_string()];
    #[cfg(windows)]
    return run_elevated_windows(&exe()?, &args).await;
    #[cfg(target_os = "linux")]
    {
        let out = tokio::process::Command::new("pkexec")
            .arg(exe()?)
            .args(&args)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        return match out.status.code() {
            Some(0) => Ok(()),
            Some(126) | Some(127) => Err("cancelled".into()),
            _ => Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        };
    }
    #[cfg(target_os = "macos")]
    {
        let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
        let shell = format!("{} vpn down", quote(&exe()?.display().to_string()));
        let script = format!(
            "do shell script \"{}\" with prompt \"cloak wants to put your network back.\" with administrator privileges",
            shell.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let out = tokio::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(());
        }
        return Err(if String::from_utf8_lossy(&out.stderr).contains("-128") {
            "cancelled".into()
        } else {
            String::from_utf8_lossy(&out.stderr).trim().to_string()
        });
    }
}

/// Puts the network back as it was, as an administrator, whether the VPN
/// is running or stopped without cleaning up.
#[tauri::command]
pub async fn vpn_restore() -> Res<()> {
    down_elevated().await
}

/// Stops the VPN and puts the network back.
#[tauri::command]
pub async fn vpn_stop() -> Res<()> {
    let dir = runtime_dir();
    match control::request(&dir, &Request::Shutdown).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => down_elevated().await?,
        Err(e) => return Err(e.to_string()),
    }
    for _ in 0..150 {
        if !control::is_up(&dir).await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("it didn't stop within 15 seconds".into())
}

/// One connection or lookup, for the live view.
#[derive(Clone, Serialize)]
struct Seen {
    time: u64,
    /// "vpn", "direct", "blocked" or "failed".
    what: &'static str,
    host: String,
    port: u16,
    route: String,
    via: Option<String>,
    country: Option<String>,
    reason: String,
    program: Option<String>,
    /// The app it is, by its flatpak, snap or bundle id.
    app: Option<String>,
    error: Option<String>,
}

fn seen(e: Event) -> Seen {
    let what = match e.kind.as_str() {
        "block" | "dns-block" => "blocked",
        "error" => "failed",
        _ if e.route == "direct" => "direct",
        _ => "vpn",
    };
    Seen {
        time: e.time,
        what,
        host: e.host,
        port: e.port,
        route: e.route,
        via: e.via,
        country: e.country,
        reason: e.reason,
        program: e.program,
        app: e.app,
        error: e.error,
    }
}

/// The apps running now, for the per-app picker: name, path, flatpak,
/// snap or bundle id, and how many processes.
#[tauri::command]
pub async fn vpn_apps_running() -> Res<Vec<cloak_vpn::apps::Running>> {
    tauri::async_runtime::spawn_blocking(cloak_vpn::apps::running)
        .await
        .map_err(|e| e.to_string())
}

/// An app as `cloak-vpn app` would add it: a path, a name on PATH, an
/// installed flatpak or a `flatpak:`/`snap:`/`bundle:` id, with where it
/// goes. The VPN records its hash when it's added.
#[tauri::command]
pub fn vpn_app_resolve(app: String, route: String) -> Res<serde_json::Value> {
    let app = cloak_vpn::apps::resolve(&app, &route)?;
    serde_json::to_value(app).map_err(|e| e.to_string())
}

/// Starts (or stops) sending the VPN's events to the window, as
/// "vpn-events" batches, starting with recent ones.
#[tauri::command]
pub fn vpn_watch(app: AppHandle, watching: State<'_, Watching>, on: bool) {
    let mut task = watching.0.lock().unwrap();
    if let Some(t) = task.take() {
        t.abort();
    }
    if !on {
        return;
    }
    *task = Some(tauri::async_runtime::spawn(async move {
        loop {
            let (tx, mut rx) = mpsc::channel::<Event>(4096);
            let dir = runtime_dir();
            let reader =
                tokio::spawn(async move { cloak_vpn::monitor::stream(&dir, 300, tx).await });
            let mut batch: Vec<Seen> = Vec::new();
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    e = rx.recv() => match e {
                        Some(e) => batch.push(seen(e)),
                        None => break,
                    },
                    _ = tick.tick() => {
                        if !batch.is_empty() {
                            let _ = app.emit("vpn-events", std::mem::take(&mut batch));
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let _ = app.emit("vpn-events", batch);
            }
            reader.abort();
            // Not running, or it stopped: look again in a while.
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }));
}

/// Started as `cloak-desktop vpn …`: the VPN itself, not the window.
pub fn run_if_asked() -> Option<std::process::ExitCode> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "vpn") {
        let rest = std::iter::once(std::ffi::OsString::from("cloak vpn"))
            .chain(args.into_iter().skip(2))
            .collect();
        return Some(cloak_vpn::main_from(rest, &["vpn"]));
    }
    None
}

/// The kill switch blocking the internet without a working VPN: for the
/// banner, the tray and the notification. Everything needed to get out is
/// in it, as there may be no internet to look anything up.
#[derive(Clone, Serialize, PartialEq)]
pub struct Blocked {
    /// "held" (the VPN isn't running) or "not-connected".
    kind: &'static str,
    /// Why the VPN can't connect.
    why: Option<String>,
    platform: &'static str,
    /// What each does, and the command, to run in a terminal (for when
    /// the buttons can't: no administrator's password, say).
    commands: Vec<(String, String)>,
    /// The same help, as a file.
    help_file: String,
}

/// How to run a cloak command in a terminal: `cloak` if it's installed,
/// else this app (which takes the same commands after `vpn`).
fn cli() -> String {
    let name = if cfg!(windows) { "cloak.exe" } else { "cloak" };
    let installed = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()));
    if installed {
        return "cloak".into();
    }
    match exe() {
        Ok(e) => format!("\"{}\" vpn", e.display()),
        Err(_) => "cloak".into(),
    }
}

/// What the kill switch is doing, when it blocks the internet.
pub async fn blocked() -> Option<Blocked> {
    use cloak_vpn::Notice;
    use cloak_vpn::rescue::{self, Os};
    let notice = cloak_vpn::notice::detect(&runtime_dir()).await?;
    let (kind, why) = match notice {
        Notice::Held => ("held", None),
        Notice::NotConnected { why } => ("not-connected", Some(why)),
        Notice::On => return None,
    };
    let cli = cli();
    let admin = |a: &str| {
        if cfg!(windows) {
            format!("{cli} {a}")
        } else {
            format!("sudo {cli} {a}")
        }
    };
    let mut commands = vec![
        ("Start the VPN".to_string(), admin("up")),
        (
            "Turn the kill switch off (traffic then goes out directly)".into(),
            admin("down"),
        ),
    ];
    if kind == "not-connected" {
        commands.push(("See what's wrong".into(), admin("status")));
    }
    commands.push((
        "Everything about it, offline".into(),
        format!("{cli} help kill-switch"),
    ));
    for line in rescue::last_resort(Os::this()) {
        let line = line.split("    (").next().unwrap_or(&line).to_string();
        commands.push(("If cloak itself won't run".into(), line));
    }
    Some(Blocked {
        kind,
        why,
        platform: platform(),
        commands,
        help_file: Os::this().help_file(),
    })
}

#[tauri::command]
pub async fn vpn_blocked() -> Option<Blocked> {
    blocked().await
}

/// Whether the app can see the VPN is on (for the tray).
pub async fn is_on() -> bool {
    control::is_up(&runtime_dir()).await
}

pub fn manage(app: &tauri::App) {
    app.manage(Watching::default());
}
