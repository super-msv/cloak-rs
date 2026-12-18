//! The tray icon: show the window, start or stop the VPN, quit.

use std::time::Duration;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager};

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

pub fn build(app: &App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open cloak", true, None::<&str>)?;
    let vpn = MenuItem::with_id(app, "vpn", "Start the VPN", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &vpn, &sep, &quit])?;
    let icon = app.default_window_icon().cloned().expect("an icon");
    TrayIconBuilder::with_id("main")
        .icon(icon)
        .tooltip("cloak")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show(app),
            "quit" => app.exit(0),
            "vpn" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let result = if crate::vpn::is_on().await {
                        crate::vpn::vpn_stop().await
                    } else {
                        crate::vpn::vpn_start(None).await
                    };
                    if let Err(e) = result
                        && e != "cancelled"
                    {
                        let _ = app.emit("toast", format!("VPN: {e}"));
                        show(&app);
                    }
                    let _ = app.emit("vpn-changed", ());
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show(tray.app_handle());
            }
        })
        .build(app)?;
    // Keeps the VPN item saying what it will do.
    tauri::async_runtime::spawn(async move {
        let mut was = None;
        loop {
            let on = crate::vpn::is_on().await;
            if was != Some(on) {
                let _ = vpn.set_text(if on { "Stop the VPN" } else { "Start the VPN" });
                was = Some(on);
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
    Ok(())
}
