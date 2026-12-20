//! The tray icon: show the window, start or stop the VPN, quit. While the
//! kill switch blocks the internet it says so (a marked icon, a menu that
//! leads with it) and offers the way out.

use std::time::Duration;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager, Wry};

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// The app's icon with a warning mark in its corner: the theme's acid
/// yellow, ringed dark so it shows on light and dark bars alike.
fn marked(icon: &Image<'_>) -> Image<'static> {
    let (w, h) = (icon.width() as i64, icon.height() as i64);
    let mut rgba = icon.rgba().to_vec();
    let r = w.min(h) * 3 / 10;
    let (cx, cy) = (w - r - 1, h - r - 1);
    for y in 0..h {
        for x in 0..w {
            let d2 = (x - cx).pow(2) + (y - cy).pow(2);
            let px = if d2 <= (r - r / 4).pow(2) {
                [250, 214, 40, 255]
            } else if d2 <= r.pow(2) {
                [5, 4, 12, 255]
            } else {
                continue;
            };
            let i = ((y * w + x) * 4) as usize;
            rgba[i..i + 4].copy_from_slice(&px);
        }
    }
    Image::new_owned(rgba, w as u32, h as u32)
}

pub fn build(app: &App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open cloak", true, None::<&str>)?;
    let vpn = MenuItem::with_id(app, "vpn", "Start the VPN", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &vpn, &sep, &quit])?;
    // While the kill switch blocks the internet.
    let warn = MenuItem::with_id(
        app,
        "blocked",
        "Internet blocked by the kill switch",
        true,
        None::<&str>,
    )?;
    let start = MenuItem::with_id(app, "start", "Start the VPN", true, None::<&str>)?;
    let lift = MenuItem::with_id(app, "lift", "Turn the kill switch off…", true, None::<&str>)?;
    let open2 = MenuItem::with_id(app, "open", "Open cloak", true, None::<&str>)?;
    let quit2 = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let blocked_menu = Menu::with_items(
        app,
        &[
            &warn,
            &start,
            &lift,
            &PredefinedMenuItem::separator(app)?,
            &open2,
            &PredefinedMenuItem::separator(app)?,
            &quit2,
        ],
    )?;
    let icon = app.default_window_icon().expect("an icon");
    let icon = Image::new_owned(icon.rgba().to_vec(), icon.width(), icon.height());
    let warn_icon = marked(&icon);
    let tray = TrayIconBuilder::with_id("main")
        .icon(icon.clone())
        .tooltip("cloak")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" | "blocked" => show(app),
            "quit" => app.exit(0),
            // Asked in the window: it confirms that traffic goes out directly.
            "lift" => {
                show(app);
                let _ = app.emit("kill-switch-off", ());
            }
            id @ ("vpn" | "start") => {
                let app = app.clone();
                let start = id == "start";
                tauri::async_runtime::spawn(async move {
                    let result = if !start && crate::vpn::is_on().await {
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
    // Keeps the VPN item saying what it will do, and watches for the kill
    // switch blocking the internet: the window's banner, the tray, and one
    // notification each time it starts.
    let handle = app.handle().clone();
    tauri::async_runtime::spawn(async move {
        let mut was = None;
        let mut was_blocked: Option<Option<crate::vpn::Blocked>> = None;
        loop {
            let on = crate::vpn::is_on().await;
            if was != Some(on) {
                let _ = vpn.set_text(if on { "Stop the VPN" } else { "Start the VPN" });
                was = Some(on);
            }
            let blocked = crate::vpn::blocked().await;
            if was_blocked.as_ref() != Some(&blocked) {
                let _ = handle.emit("kill-switch", &blocked);
                let started = blocked.is_some() && !matches!(was_blocked, Some(Some(_)));
                set_state(
                    &tray,
                    blocked.is_some(),
                    &menu,
                    &blocked_menu,
                    &icon,
                    &warn_icon,
                );
                if started {
                    notify(&handle);
                }
                was_blocked = Some(blocked);
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
    Ok(())
}

fn set_state(
    tray: &tauri::tray::TrayIcon<Wry>,
    blocked: bool,
    menu: &Menu<Wry>,
    blocked_menu: &Menu<Wry>,
    icon: &Image<'static>,
    warn_icon: &Image<'static>,
) {
    if blocked {
        let _ = tray.set_icon(Some(warn_icon.clone()));
        let _ = tray.set_tooltip(Some("cloak: your internet is blocked by the kill switch"));
        let _ = tray.set_menu(Some(blocked_menu.clone()));
    } else {
        let _ = tray.set_icon(Some(icon.clone()));
        let _ = tray.set_tooltip(Some("cloak"));
        let _ = tray.set_menu(Some(menu.clone()));
    }
}

fn notify(app: &AppHandle) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title("Your internet is blocked by the cloak kill switch")
        .body("The VPN isn't working, so nothing gets out. Open cloak to start the VPN or turn the kill switch off.")
        .show();
}
