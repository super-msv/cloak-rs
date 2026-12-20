//! The vault's passphrase in the app: the unlock screen, locking, the
//! duress passphrase and wiping (see [`cloak_reqwest::vault::lock`]); the
//! idle lock (see [`crate::idle`]) and hiding the window from screen
//! capture.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_reqwest::vault::{self, lock};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, Manager};

use crate::core::Core;
use crate::idle::Clock;

type Res<T> = Result<T, String>;

fn dir() -> Res<PathBuf> {
    cloak_reqwest::envfile::config_dir()
        .ok_or_else(|| "no folder for settings: set CLOAK_CONFIG_DIR".to_string())
}

/// Whether the settings folder's vault is locked and not open yet.
pub fn needs_unlock() -> bool {
    dir().is_ok_and(|d| lock::needs_unlock(&d))
}

/// Whether the vault is locked (and still to be opened), and where its key
/// is.
#[tauri::command]
pub fn vault_state() -> Res<Value> {
    let d = dir()?;
    Ok(json!({
        "locked": lock::is_locked(&d),
        "waiting": lock::needs_unlock(&d),
        "keeper": vault::keeper(&d),
    }))
}

/// What the vault covers, for the settings panel: whether it's locked,
/// whether a duress passphrase is set (this app knows only when it was
/// opened with the real passphrase), how many files are encrypted, and
/// anything of cloak's left unencrypted, each with why.
#[tauri::command]
pub fn vault_status() -> Res<Value> {
    let s = vault::status(&dir()?);
    let list = |v: &[vault::Unencrypted]| -> Vec<Value> {
        v.iter()
            .map(|f| json!({ "name": f.name, "path": f.path.display().to_string(), "why": f.why }))
            .collect()
    };
    Ok(json!({
        "locked": s.locked,
        "open": s.open,
        "keeper": s.keeper,
        "duress": s.duress,
        "encrypted": s.encrypted,
        "unencrypted": list(&s.unencrypted),
        "cache": list(&s.cache),
        "unexpected": s.unexpected().count(),
    }))
}

/// The unlock screen's passphrase: opens the vault (whichever passphrase
/// it is), then starts the app, or after an idle lock gives it back what
/// it put away. `fresh`: the window should start over (it was the duress
/// passphrase, or the app wasn't running yet).
#[tauri::command]
pub async fn vault_unlock(app: AppHandle, passphrase: String) -> Res<Value> {
    let d = dir()?;
    let p = vault::Zeroizing::new(passphrase);
    // scrypt takes a moment: off the main thread.
    tauri::async_runtime::spawn_blocking(move || lock::unlock(&d, &p))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    if let Some(core) = app.try_state::<Arc<Core>>()
        && core.is_locked()
    {
        let core = core.inner().clone();
        let fresh = tauri::async_runtime::spawn_blocking(move || core.take_back())
            .await
            .map_err(|e| e.to_string())??;
        touch();
        protect(&app);
        return Ok(json!({ "fresh": fresh }));
    }
    crate::start(&app)?;
    touch();
    protect(&app);
    Ok(json!({ "fresh": true }))
}

/// Locks the vault with a passphrase (`on`), or takes the passphrase away.
#[tauri::command]
pub async fn vault_lock(app: AppHandle, on: bool, passphrase: String) -> Res<()> {
    let d = dir()?;
    let p = vault::Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        if on {
            lock::lock(&d, &p)
        } else {
            lock::unlock_for_good(&d, &p)
        }
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    // Screen capture protection's default follows the passphrase.
    protect(&app);
    Ok(())
}

/// Sets the duress passphrase (`None` takes it away), with the real one.
#[tauri::command]
pub async fn vault_duress(passphrase: String, duress: Option<String>) -> Res<()> {
    let d = dir()?;
    let p = vault::Zeroizing::new(passphrase);
    let duress = duress.map(vault::Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        lock::set_duress(&d, &p, duress.as_deref().map(|s| s.as_str()))
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

/// Destroys the vault's key and what it encrypted, then quits: nothing of
/// it stays in memory either. The window asked first.
#[tauri::command]
pub fn vault_wipe(app: tauri::AppHandle) -> Res<Value> {
    let d = dir()?;
    let wiped = lock::wipe(&d);
    // (It runs a runtime of its own: on a thread of its own.)
    let blocking = std::thread::spawn(|| cloak_vpn::kill_switch_notice().is_some())
        .join()
        .unwrap_or(false);
    let out = json!({
        "files": wiped.files.len(),
        "problems": wiped.problems,
        "kill_switch": blocking,
    });
    // A moment for the window to say so.
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        app.exit(0);
    });
    Ok(out)
}

// ------------------------------------------------------------ idle lock

/// When there was input in the window last.
static LAST_INPUT: Mutex<Option<Clock>> = Mutex::new(None);

/// Input now.
fn touch() {
    *LAST_INPUT.lock().unwrap() = Some(Clock::now());
}

/// The window saw input (it says so at most every few seconds).
#[tauri::command]
pub fn idle_touch() {
    touch();
}

/// Whether the vault is locked with a passphrase, so the app can lock.
fn lockable() -> bool {
    dir().is_ok_and(|d| lock::is_locked(&d))
}

/// Locks the app: the history is put away, the vault's key is wiped from
/// memory, and the window drops what it shows for the unlock screen. Live
/// chats keep going; what they bring waits, sealed. Only with a
/// passphrase: without one the key would just be read again. `why` goes
/// to the log.
pub async fn lock_app(app: &AppHandle, why: &str) -> Res<()> {
    let d = dir()?;
    if !lock::is_locked(&d) {
        return Err("Set a passphrase first (Settings, Lock and wipe): \
                    without one there's nothing to lock with."
            .into());
    }
    let Some(core) = app.try_state::<Arc<Core>>().map(|c| c.inner().clone()) else {
        // Not open yet: the unlock screen is showing already.
        return Ok(());
    };
    if core.is_locked() {
        return Ok(());
    }
    // Not while the inbox is reading a mailbox (it saves as it goes), but
    // not for long either.
    let pass = tokio::time::timeout(Duration::from_secs(10), core.pass.lock())
        .await
        .ok();
    let put = core.put_away();
    // The key goes even if the history couldn't be put away.
    lock::relock(&d);
    drop(pass);
    tracing::info!("locked: {why}");
    let _ = app.emit("locked", json!({ "count": core.locked_count() }));
    put
}

/// The "Lock now" button and shortcut.
#[tauri::command]
pub async fn lock_now(app: AppHandle) -> Res<()> {
    lock_app(&app, "asked").await
}

/// The idle lock's state for the window: whether the app can lock, is
/// locked, how many new messages wait, and whether this system can hide
/// the window from screen capture.
#[tauri::command]
pub fn lock_info(app: AppHandle) -> Value {
    let core = app.try_state::<Arc<Core>>();
    json!({
        "lockable": lockable(),
        "locked": core.as_ref().is_some_and(|c| c.is_locked()),
        "count": core.as_ref().map_or(0, |c| c.locked_count()),
        "capture": capture_protected(&app),
        "capture_supported": cfg!(any(windows, target_os = "macos")),
    })
}

/// Checks every few seconds whether the app has idled long enough.
pub fn watch_idle(app: AppHandle) {
    touch();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let Some(core) = app.try_state::<Arc<Core>>().map(|c| c.inner().clone()) else {
                continue;
            };
            if core.is_locked() || !lockable() {
                continue;
            }
            let minutes = core.settings().idle_lock;
            let due = LAST_INPUT
                .lock()
                .unwrap()
                .is_some_and(|c| c.due(minutes, Clock::now()));
            if due && let Err(e) = lock_app(&app, "idle").await {
                tracing::warn!("idle lock: {e}");
            }
        }
    });
}

/// The computer is going to sleep, or the screen or session locked (see
/// [`crate::sleep`]): lock now, if there's a passphrase.
pub fn system_locked(app: &AppHandle, what: &'static str) {
    if !lockable() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = lock_app(&app, what).await {
            tracing::warn!("lock on {what}: {e}");
        }
    });
}

// ------------------------------------------------------ screen capture

/// Whether the window hides from screen capture: as set, else on when the
/// vault is locked with a passphrase.
pub fn capture_protected(app: &AppHandle) -> bool {
    app.try_state::<Arc<Core>>()
        .and_then(|c| c.settings().capture_protect)
        .unwrap_or_else(lockable)
}

/// Hides the window's contents from screenshots, screen recording and
/// screen sharing, or not, as set (Windows: `WDA_EXCLUDEFROMCAPTURE`;
/// macOS: no sharing for the window). Linux has no such control: nothing
/// happens there.
pub fn protect(app: &AppHandle) {
    let on = capture_protected(app);
    for w in app.webview_windows().values() {
        if let Err(e) = w.set_content_protected(on) {
            tracing::warn!("screen capture protection: {e}");
        }
    }
}
