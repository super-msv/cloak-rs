//! What tells the idle lock the computer is going to sleep, or the screen
//! or session locked, where the system says so:
//!
//! - Linux: logind, over the system's D-Bus: `PrepareForSleep`, and the
//!   session's `Lock` signal and `LockedHint` (what desktops set when
//!   their lock screen is up). Without logind (or D-Bus), nothing: the
//!   idle timer still counts the time asleep.
//! - macOS: the workspace's notifications (sleep, screens asleep, the
//!   session switched away) and the screen lock's (`com.apple.screenIsLocked`).
//! - Windows: the session's notifications (`WTS_SESSION_LOCK`) and the
//!   power ones (`PBT_APMSUSPEND`), to a hidden window of its own.
//!
//! Each calls [`crate::lock::system_locked`].

use tauri::AppHandle;

/// Starts listening, for as long as the app runs.
pub fn watch(app: &AppHandle) {
    imp::watch(app.clone());
}

#[cfg(target_os = "linux")]
mod imp {
    use futures_util::StreamExt;
    use tauri::AppHandle;

    const LOGIND: &str = "org.freedesktop.login1";

    pub fn watch(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            if let Err(e) = listen(&app).await {
                tracing::info!(
                    "no word from logind ({e}): the app locks on idling only, not when \
                     the computer sleeps or the screen locks"
                );
            }
        });
    }

    async fn listen(app: &AppHandle) -> zbus::Result<()> {
        let conn = zbus::Connection::system().await?;
        let manager = zbus::Proxy::new(
            &conn,
            LOGIND,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;
        // This app's session (or the user's graphical one).
        let session = zbus::Proxy::new(
            &conn,
            LOGIND,
            "/org/freedesktop/login1/session/auto",
            "org.freedesktop.login1.Session",
        )
        .await?;
        let mut sleep = manager.receive_signal("PrepareForSleep").await?;
        let mut locks = session.receive_signal("Lock").await?;
        let mut hint = session.receive_property_changed::<bool>("LockedHint").await;
        loop {
            tokio::select! {
                Some(m) = sleep.next() => {
                    // true: about to sleep; false: awake again.
                    if m.body().deserialize::<bool>().unwrap_or(false) {
                        crate::lock::system_locked(app, "sleep");
                    }
                }
                Some(_) = locks.next() => crate::lock::system_locked(app, "session lock"),
                Some(c) = hint.next() => {
                    if c.get().await.unwrap_or(false) {
                        crate::lock::system_locked(app, "screen lock");
                    }
                }
                else => return Ok(()),
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ptr::NonNull;

    use block2::RcBlock;
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceScreensDidSleepNotification,
        NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{NSDistributedNotificationCenter, NSNotification, NSString};
    use tauri::AppHandle;

    pub fn watch(app: AppHandle) {
        let on = |what: &'static str| {
            let app = app.clone();
            RcBlock::new(move |_: NonNull<NSNotification>| {
                crate::lock::system_locked(&app, what);
            })
        };
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: the names are AppKit's constants; the blocks only hand
        // an event to the async runtime, from whichever thread posts it.
        unsafe {
            for (name, what) in [
                (NSWorkspaceWillSleepNotification, "sleep"),
                (NSWorkspaceScreensDidSleepNotification, "screens asleep"),
                (
                    NSWorkspaceSessionDidResignActiveNotification,
                    "session switched",
                ),
            ] {
                let token = workspace.addObserverForName_object_queue_usingBlock(
                    Some(name),
                    None,
                    None,
                    &on(what),
                );
                // Observing for as long as the app runs.
                std::mem::forget(token);
            }
            let name = NSString::from_str("com.apple.screenIsLocked");
            let token = NSDistributedNotificationCenter::defaultCenter()
                .addObserverForName_object_queue_usingBlock(
                    Some(&name),
                    None,
                    None,
                    &on("screen lock"),
                );
            std::mem::forget(token);
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;

    use tauri::AppHandle;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, PBT_APMSUSPEND,
        RegisterClassW, TranslateMessage, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
        WTS_SESSION_LOCK,
    };

    static APP: OnceLock<AppHandle> = OnceLock::new();

    pub fn watch(app: AppHandle) {
        if APP.set(app).is_err() {
            return;
        }
        std::thread::spawn(|| {
            // SAFETY: a hidden window of this thread's, with a window
            // procedure that only reads its messages, and its message loop.
            unsafe { run() }
        });
    }

    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        let what = match msg {
            WM_WTSSESSION_CHANGE if wp as u32 == WTS_SESSION_LOCK => Some("session lock"),
            WM_POWERBROADCAST if wp as u32 == PBT_APMSUSPEND => Some("sleep"),
            _ => None,
        };
        if let (Some(what), Some(app)) = (what, APP.get()) {
            crate::lock::system_locked(app, what);
        }
        // SAFETY: the arguments are the ones this procedure was given.
        unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
    }

    unsafe fn run() {
        let name: Vec<u16> = "cloak-session-watch\0".encode_utf16().collect();
        // SAFETY: plain Win32 calls with a class name that lives as long
        // as the loop.
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let class = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: name.as_ptr(),
            };
            if RegisterClassW(&class) == 0 {
                tracing::info!("no session notifications: the app locks on idling only");
                return;
            }
            // A top-level window that's never shown: it gets the power
            // broadcasts a message-only window wouldn't.
            let hwnd = CreateWindowExW(
                0,
                name.as_ptr(),
                name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                tracing::info!("no session notifications: the app locks on idling only");
                return;
            }
            if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
                tracing::info!("no session lock notifications: sleep and idling still lock");
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    pub fn watch(_: tauri::AppHandle) {}
}
