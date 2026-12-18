//! cloak's desktop app: the same identity, contacts and groups as the
//! `cloak` command line, in a window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod core;
mod inbox;
mod tray;
mod vault;
mod vpn;

use std::sync::Arc;

use tauri::Manager;

fn main() -> std::process::ExitCode {
    // `cloak-desktop vpn …` is the system-wide VPN, started by the window
    // as an administrator.
    if let Some(code) = vpn::run_if_asked() {
        return code;
    }
    let _ = core::LOAD_WARNINGS.set(cloak_reqwest::envfile::load_default());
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
            let core = Arc::new(core::Core::new(app.handle().clone())?);
            app.manage(core.clone());
            vpn::manage(app);
            tray::build(app)?;
            // Started at login: stay in the tray.
            if std::env::args().any(|a| a == "--hidden")
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.hide();
            }
            tauri::async_runtime::spawn(inbox::run(core.clone()));
            // Disappearing messages: deleted when due, checked twice a
            // minute.
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    core.expire();
                }
            });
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
            commands::overview,
            commands::history,
            commands::mark_read,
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
            commands::share_to,
            commands::share_visit,
            commands::seal,
            commands::unseal,
            commands::react,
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
            vpn::vpn_settings,
            vpn::vpn_settings_change,
            vpn::vpn_watch,
            vpn::vpn_options,
            vpn::vpn_options_save,
            vpn::leak_check,
        ])
        .on_window_event(|window, event| {
            // With the tray on, closing the window keeps cloak receiving.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let core = window.state::<Arc<core::Core>>();
                if core.settings().tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("cloak's window");
    std::process::ExitCode::SUCCESS
}
