//! cloak's desktop app: the same identity, contacts and groups as the
//! `cloak` command line, in a window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod core;
mod idle;
mod inbox;
mod live;
mod lock;
mod sleep;
mod tray;
mod vault;
mod vpn;

use std::sync::Arc;

use tauri::Manager;

fn main() -> std::process::ExitCode {
    // Nothing of what's in memory (vault keys, messages) in a crash dump.
    cloak_reqwest::crash::no_core_dumps();
    // `cloak-desktop vpn …` is the system-wide VPN, started by the window
    // as an administrator.
    if let Some(code) = vpn::run_if_asked() {
        return code;
    }
    // The window asks for the passphrase itself: one in the environment
    // would reopen the vault after every idle lock.
    // SAFETY: no other thread exists yet.
    unsafe { std::env::remove_var(cloak_reqwest::vault::lock::PASSPHRASE_ENV) };
    // A locked vault opens only from the unlock screen: never by asking on
    // a terminal the app happens to have (after an idle lock, say).
    cloak_reqwest::vault::lock::set_prompt(Box::new(|_| None));
    // A vault locked with a passphrase is read once it's open (`start`).
    if !lock::needs_unlock() {
        let _ = core::LOAD_WARNINGS.set(cloak_reqwest::envfile::load_default());
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        // The window shows the app and nothing else: a link (or anything
        // injected) can't take it to a web page, which would load outside
        // the VPN with the app's powers.
        .plugin(
            tauri::plugin::Builder::<tauri::Wry>::new("stay-home")
                .on_navigation(|_, url| {
                    matches!(
                        (url.scheme(), url.host_str()),
                        ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
                    )
                })
                .build(),
        )
        .setup(|app| {
            vpn::manage(app);
            app.manage(live::Viewer::default());
            tray::build(app)?;
            // Hidden from screen capture from the start (where the system
            // can) when a passphrase locks the vault.
            lock::protect(app.handle());
            lock::watch_idle(app.handle().clone());
            sleep::watch(app.handle());
            // Started at login: stay in the tray.
            if std::env::args().any(|a| a == "--hidden")
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.hide();
            }
            // A vault locked with a passphrase waits for the unlock screen
            // (`lock::vault_unlock`).
            if !lock::needs_unlock() {
                start(app.handle())?;
            }
            // Debug builds: CLOAK_DESKTOP_EVAL runs a script in the page
            // once it's up (for testing what the window does).
            #[cfg(debug_assertions)]
            if let Ok(script) = std::env::var("CLOAK_DESKTOP_EVAL") {
                let window = app.get_webview_window("main").expect("the window");
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    let _ = window.eval(&script);
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            live::live_list,
            live::live_watch,
            live::live_pause,
            live::live_input,
            live::live_close,
            lock::vault_state,
            lock::vault_status,
            lock::vault_unlock,
            lock::vault_lock,
            lock::vault_duress,
            lock::vault_wipe,
            lock::idle_touch,
            lock::lock_now,
            lock::lock_info,
            commands::overview,
            commands::history,
            commands::mark_read,
            commands::viewing,
            commands::clear_history,
            commands::set_settings,
            commands::reveal,
            commands::open_file,
            commands::send_text,
            commands::send_files,
            commands::cancel,
            commands::code_open,
            commands::code_join,
            commands::code_accept,
            commands::code_decline,
            commands::contact_save,
            commands::contact_remove,
            commands::group_new,
            commands::group_add,
            commands::group_remove,
            commands::group_leave,
            commands::sync,
            commands::devices,
            commands::device_remove,
            commands::share_to,
            commands::share_visit,
            commands::seal,
            commands::unseal,
            commands::react,
            commands::delete_messages,
            commands::save_paste,
            commands::autostart,
            commands::search,
            commands::set_timer,
            commands::backup_write,
            commands::backup_restore,
            vpn::vpn_info,
            vpn::vpn_setup_save,
            vpn::vpn_setup_configs,
            vpn::vpn_setup_forget,
            vpn::vpn_read_conf,
            vpn::vpn_request,
            vpn::vpn_start,
            vpn::vpn_stop,
            vpn::vpn_restore,
            vpn::vpn_blocked,
            vpn::vpn_settings,
            vpn::vpn_settings_change,
            vpn::vpn_watch,
            vpn::vpn_options,
            vpn::vpn_options_save,
            vpn::vpn_apps_running,
            vpn::vpn_app_resolve,
            vpn::leak_check,
        ])
        .on_window_event(|window, event| {
            // With the tray on, closing the window keeps cloak receiving.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let tray = window
                    .try_state::<Arc<core::Core>>()
                    .is_some_and(|core| core.settings().tray);
                if tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("cloak's window");
    std::process::ExitCode::SUCCESS
}

/// The app proper, once the vault is open: the identity, the inbox, and
/// the timer for disappearing messages.
pub fn start(app: &tauri::AppHandle) -> Result<(), String> {
    if app.try_state::<Arc<core::Core>>().is_some() {
        return Ok(());
    }
    // Opened from the unlock screen: its settings now. (The settings set
    // only cloak's and VPN providers' variables, which nothing else in the
    // app reads.)
    if core::LOAD_WARNINGS.get().is_none() {
        let _ = core::LOAD_WARNINGS.set(cloak_reqwest::envfile::load_default());
    }
    let core = Arc::new(core::Core::new(app.clone())?);
    app.manage(core.clone());
    // Its settings now: whether to hide from screen capture.
    lock::protect(app);
    tauri::async_runtime::spawn(inbox::run(core.clone()));
    // Disappearing messages: deleted when due, checked twice a minute.
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            core.expire();
        }
    });
    Ok(())
}
