//! `/mcp login NAME` and `/mcp logout NAME`: signing in to an MCP server
//! at a URL ([`crate::tools::mcp::oauth`]). cloak never opens a browser:
//! it shows the address to open, offers to copy it (through the
//! terminal, as `/copy` does), and then waits for the browser to come
//! back to 127.0.0.1, or takes the address the browser ended on, pasted
//! (a browser on another machine). `/mcp login NAME ADDRESS` finishes a
//! waiting sign-in with that address.

use std::sync::Arc;

use super::copy;
use crate::tools::mcp::hub::Hub;
use crate::tools::mcp::oauth::Pending;
use crate::ui::dialogs::{ask_text, choose};
use crate::ui::input::Keys;
use crate::ui::picker::{Item, List};
use crate::ui::state::{Ui, width};
use crate::ui::text::{Span, St};

/// `/mcp login NAME [ADDRESS]`.
pub async fn login(hub: &Arc<Hub>, ui: &mut Ui, keys: &mut Keys, name: &str, pasted: Option<&str>) {
    if let Some(addr) = pasted {
        finish(hub, ui, keys, name, Some(addr.to_string())).await;
        return;
    }
    let p = match hub.pending_login(name) {
        Some(p) => p,
        None => {
            let (h, n) = (hub.clone(), name.to_string());
            let ran = crate::ui::turn::with_events(
                ui,
                keys,
                &format!("Finding where {name} signs in"),
                |_tx, cancel| async move {
                    tokio::select! {
                        r = h.login(&n) => r,
                        _ = cancel.cancelled() => Err("stopped".to_string()),
                    }
                },
            )
            .await;
            match ran.out {
                Ok(p) => p,
                Err(e) => {
                    ui.error(&format!("MCP server {name}: {e}"));
                    return;
                }
            }
        }
    };
    show(ui, name, &p);
    loop {
        let items = vec![
            Item::new("wait", "for the browser on this machine to come back"),
            Item::new(
                "copy",
                "the address to the clipboard (through the terminal)",
            ),
            Item::new(
                "paste",
                "the address the browser ended on (a browser on another machine)",
            ),
        ];
        let title = format!("Sign in to {name} (esc: later)");
        match choose(ui, keys, List::new(&title, items)).await {
            Some(0) => {
                if finish(hub, ui, keys, name, None).await {
                    return;
                }
            }
            Some(1) => match copy::refused() {
                Some(why) => ui.error(&format!(
                    "couldn't copy: {why}. Select the address above instead."
                )),
                None if p.url.len() > copy::MAX_BYTES => {
                    ui.error("the address is too long for the terminal's clipboard")
                }
                None => {
                    copy::put(ui, &p.url);
                    ui.notice(
                        "Copied the address through the terminal (not there? the terminal \
                         doesn't allow it: select it above instead).",
                    );
                }
            },
            Some(2) => {
                let Some(addr) = ask_text(ui, keys, "The address the browser ended on").await
                else {
                    continue;
                };
                if finish(hub, ui, keys, name, Some(addr)).await {
                    return;
                }
            }
            _ => {
                ui.notice(&format!(
                    "The sign-in to {name} still waits for the browser: /mcp login {name} comes \
                     back to it, or `/mcp login {name} ADDRESS` with the address the browser \
                     ended on."
                ));
                return;
            }
        }
    }
}

/// The address to open, and where the browser comes back.
fn show(ui: &mut Ui, name: &str, p: &Pending) {
    let pal = ui.pal;
    let port = p
        .redirect
        .rsplit(':')
        .next()
        .unwrap_or("")
        .trim_end_matches("/callback");
    let para = |t: &str, st: St| {
        let pad = [Span::plain("  ")];
        crate::ui::text::wrap(&[Span::new(t, st)], width(), &pad, &pad, &pal)
    };
    let mut lines = para(
        &format!(
            "To sign in to {name}, open this address in a browser (cloak doesn't open one); \
             you sign in at {}:",
            cloak_reqwest::safe::line(&p.host)
        ),
        St::PLAIN,
    );
    lines.push(String::new());
    // Whole, on a line of its own, so the terminal's selection takes it
    // in one piece.
    lines.push(cloak_reqwest::safe::line(&p.url).into_owned());
    lines.push(String::new());
    lines.extend(para(
        &format!(
            "The browser comes back to 127.0.0.1:{port} on this machine. A browser on another \
             machine can't reach that: its page won't load, so copy the address it ended on \
             and paste it here."
        ),
        St::dim(),
    ));
    ui.print(&lines);
}

/// Ends the sign-in (waiting for the browser, or with the pasted
/// address) and connects. Whether it's over (signed in, or failed for
/// good); false: it still waits (a wrong paste, esc).
async fn finish(
    hub: &Arc<Hub>,
    ui: &mut Ui,
    keys: &mut Keys,
    name: &str,
    pasted: Option<String>,
) -> bool {
    let label = if pasted.is_some() {
        format!("Signing in to {name}")
    } else {
        "Waiting for the browser to come back (esc: stop waiting)".to_string()
    };
    let (h, n) = (hub.clone(), name.to_string());
    let ran = crate::ui::turn::with_events(ui, keys, &label, |_tx, cancel| async move {
        tokio::select! {
            r = h.finish_login(&n, pasted.as_deref()) => r,
            _ = cancel.cancelled() => Err("stopped waiting".to_string()),
        }
    })
    .await;
    match ran.out {
        Ok(warning) => {
            if let Some(w) = warning {
                ui.warning(&w);
            }
            let status = hub
                .views()
                .into_iter()
                .find(|v| v.name == name)
                .map(|v| super::mcp::summary(&v))
                .unwrap_or_default();
            ui.notice(&format!("Signed in to {name}: {status}."));
            true
        }
        Err(e) => {
            ui.error(&format!("MCP server {name}: {e}"));
            hub.pending_login(name).is_none()
        }
    }
}

/// `/mcp logout NAME`.
pub fn logout(hub: &Hub, ui: &mut Ui, name: &str) {
    match hub.logout(name) {
        Ok(true) => ui.notice(&format!(
            "Signed out of {name}: its tokens are forgotten here (/mcp login {name} signs in \
             again)."
        )),
        Ok(false) => ui.notice(&format!("{name} wasn't signed in.")),
        Err(e) => ui.error(&e),
    }
}
