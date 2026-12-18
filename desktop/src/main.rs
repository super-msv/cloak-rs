//! cloak's desktop app: the same identity, contacts and groups as the
//! `cloak` command line, in a window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod core;
mod inbox;

use std::sync::Arc;

use tauri::Manager;

fn main() {
    let _ = cloak_reqwest::envfile::load_default();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let core = Arc::new(core::Core::new(app.handle().clone())?);
            app.manage(core.clone());
            tauri::async_runtime::spawn(inbox::run(core));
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
        ])
        .run(tauri::generate_context!())
        .expect("cloak's window");
}
