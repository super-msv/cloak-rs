//! Offline mode from the keys, and the redaction preview.
//!
//! - Shift+tab into "nothing leaves this machine" (or out of it) needs a
//!   dialog (a model to switch to, a question before traffic may leave
//!   again), so between turns the key hands it to `/offline`
//!   ([`State::run_next`]). During a turn it goes in only when the model is
//!   already on this machine, and out only after the turn.
//! - The preview ([`crate::privacy`]): ctrl+p shows what would be taken
//!   out of the prompt as typed now; `[privacy] preview_redactions = true`
//!   shows it before each message to a cloud model, and asks to send.

use std::sync::Arc;

use crate::net::Network;
use crate::permissions::Mode;
use crate::setup::App;

use super::dialogs::choose;
use super::input::Keys;
use super::picker::{Item, List};
use super::state::Ui;
use super::text::{St, paint};

/// The privacy side of the terminal's state.
#[derive(Default)]
pub struct State {
    /// A command to run once the key that asked for it is handled
    /// (`offline on`, `offline off`).
    pub run_next: Option<String>,
    /// The session's network (offline mode during a turn).
    pub network: Option<Arc<Network>>,
    /// Providers whose privacy label was shown already (once each).
    pub labelled: Vec<String>,
}

/// Shift+tab: the next mode, `app` there between turns. Into or out of
/// offline mode goes through `/offline`; the rest switch here. Returns
/// the mode now, for the hint.
pub fn cycle(ui: &mut Ui, app: Option<&mut App>) -> Option<Mode> {
    let now = ui.host.mode();
    let next = now.next();
    if now != Mode::Offline && next != Mode::Offline {
        match app {
            Some(app) => app.agent.set_mode(next),
            None => *ui.host.mode.lock().unwrap() = next,
        }
        return Some(next);
    }
    if app.is_some() {
        // The command says what happened; the last mode's note goes.
        ui.editor.hint = None;
        ui.privacy.run_next = Some(if next == Mode::Offline {
            "offline on".into()
        } else {
            "offline off".into()
        });
        return None;
    }
    // During a turn: in only with a local model already, out only after.
    let past = Mode::CYCLE
        [(Mode::CYCLE.iter().position(|m| *m == next).unwrap_or(0) + 1) % Mode::CYCLE.len()];
    if now == Mode::Offline {
        ui.editor.hint =
            Some("Leaving offline mode asks first: shift+tab again when the turn is done".into());
        return None;
    }
    match (&ui.privacy.network, ui.facts.local() && ui.cli.is_none()) {
        (Some(n), true) => {
            n.set_offline(true);
            *ui.host.mode.lock().unwrap() = Mode::Offline;
            Some(Mode::Offline)
        }
        _ => {
            *ui.host.mode.lock().unwrap() = past;
            ui.editor.hint = Some(format!(
                "{} · (offline mode needs a local model: shift+tab to it after the turn)",
                super::commands::mode::note(past)
            ));
            None
        }
    }
}

/// Ctrl+P: what would be taken out of the prompt as typed now, before it
/// went to the model.
pub fn preview_typed(ui: &mut Ui) {
    let typed = ui.editor.expanded();
    if typed.trim().is_empty() {
        ui.editor.hint = Some(
            "Type a message, then ctrl+p shows what would be redacted before it's sent".into(),
        );
        return;
    }
    let r = ui.host.preview_outgoing(&typed);
    let lines = preview(ui, &r);
    ui.screen.take_down();
    ui.say(lines);
}

/// The preview's lines, coloured: credentials in the warning colour.
fn preview(ui: &Ui, r: &crate::privacy::Redacted) -> Vec<String> {
    let pal = ui.pal;
    let who = if ui.facts.provider.is_empty() {
        ui.facts.model.clone()
    } else {
        ui.facts.provider.clone()
    };
    let route = if ui.facts.local() {
        "it stays on this machine".to_string()
    } else {
        format!("via {}", ui.facts.route)
    };
    crate::privacy::preview_lines(r, &who, &route)
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                super::text::bold(&l, &pal)
            } else if l.contains("[credential ") {
                paint(&l, St::fg(pal.warn()), &pal)
            } else {
                paint(&l, St::dim(), &pal)
            }
        })
        .collect()
}

/// Before a message goes to a cloud model with `preview_redactions` on:
/// the preview, then send or not. True: send it.
pub async fn before_send(app: &App, ui: &mut Ui, keys: &mut Keys, text: &str) -> bool {
    let cloud = app.agent.host.outgoing.lock().unwrap().cloud;
    if !app.config.privacy.preview_redactions || !cloud {
        return true;
    }
    let r = app.agent.host.preview_outgoing(text);
    let lines = preview(ui, &r);
    ui.say(lines);
    let items = vec![
        Item::new("Send it", "as redacted above"),
        Item::new("Don't send", "back to the prompt"),
    ];
    choose(ui, keys, List::new("Send this message?", items)).await == Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::ToolHost;
    use crate::permissions::Rules;
    use crate::tools::Registry;

    #[test]
    fn ctrl_p_lists_credentials_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let host = ToolHost::new(
            Registry::builtin(),
            crate::tools::testing::context(dir.path()),
            Rules::default(),
            Mode::Ask,
            true,
        );
        host.ctx
            .secrets
            .set("FAKE_KEY", "sk-fake-0123456789")
            .unwrap();
        *host.outgoing.lock().unwrap() = crate::privacy::Outgoing {
            cloud: true,
            redact_home: true,
        };
        let (mut ui, out) = Ui::for_test(host.clone(), false);
        ui.editor.set("deploy with sk-fake-0123456789 please");
        preview_typed(&mut ui);
        let shown = out.text();
        assert!(shown.contains("[credential FAKE_KEY]"), "{shown}");
        assert!(!shown.contains("sk-fake-0123456789"), "{shown}");
    }
}
