//! What the session's keys do ([`Action`]s from the keymap), the same
//! between turns and during one.

use crate::setup::App;

use super::commands::mode;
use super::editor::external;
use super::keymap::Action;
use super::state::Ui;
use super::text::{self, St, paint};

/// Does `a`. `app` is there between turns; during a turn it's busy, so
/// a mode change goes straight to the tools' host (and the model is told
/// when the turn ends).
pub fn run(ui: &mut Ui, app: Option<&mut App>, a: Action) {
    match a {
        Action::CycleMode => {
            if let Some(m) = super::privacy::cycle(ui, app) {
                ui.editor.hint = Some(mode::note(m));
            }
        }
        Action::PreviewRedactions => super::privacy::preview_typed(ui),
        Action::Expand => ui.expand(),
        Action::Suspend => ui.suspend(),
        Action::Redraw => ui.redraw(),
        Action::ToggleTodos => {
            ui.show_todos = !ui.show_todos;
            let empty = ui.host.ctx.todos.lock().unwrap().is_empty();
            ui.editor.hint = Some(
                match (empty, ui.show_todos) {
                    (true, _) => "No to-do list yet: the model makes one for work with steps.",
                    (false, true) => "To-do list shown · ctrl+t hides it",
                    (false, false) => "To-do list hidden · ctrl+t shows it",
                }
                .into(),
            );
        }
        Action::SteerNow => steer_now(ui),
        Action::EditPrompt => edit_prompt(ui),
        Action::PasteImage => super::images::ask_clipboard(ui),
    }
}

/// Ctrl+G: the prompt in `$VISUAL` or `$EDITOR`, the terminal given back
/// while it runs; what's saved there becomes the prompt (one undo step).
fn edit_prompt(ui: &mut Ui) {
    let Some(cmd) = external::command() else {
        ui.editor.hint = Some(external::NO_EDITOR.into());
        return;
    };
    let text = ui.editor.expanded();
    ui.screen.take_down();
    let guard = ui.guard.as_ref();
    let run = || {
        external::edit(&cmd, &text, |c| match guard {
            Some(g) => g.outside(|| c.status()),
            None => c.status(),
        })
    };
    // The editor blocks this thread: let the runtime's other work move.
    let multi = tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    let r = if multi {
        tokio::task::block_in_place(run)
    } else {
        run()
    };
    ui.screen.forget();
    match r {
        Ok(t) => {
            ui.editor.replace_all(&t);
            ui.editor.hint = Some("From your editor · enter sends it · ctrl+_ undoes".into());
        }
        Err(e) => ui.editor.hint = Some(e),
    }
}

/// Ctrl+S during a turn: the queued messages, and what's typed, go to
/// the model now (read before its next request). When the backend can't
/// take them mid-turn they stay queued, and the hint says why.
fn steer_now(ui: &mut Ui) {
    if !ui.in_turn {
        ui.editor.hint = Some("ctrl+s sends a message mid-turn; enter sends it now".into());
        return;
    }
    let mut notes = std::mem::take(&mut ui.queued);
    let typed = ui.editor.expanded();
    if !typed.trim().is_empty() {
        ui.editor.remember(&typed);
        ui.save_history();
        ui.editor.set("");
        notes.push(typed);
    }
    if notes.is_empty() {
        ui.editor.hint = Some("Nothing to send: type a message first".into());
        return;
    }
    let pal = ui.pal;
    let mut sent = Vec::new();
    for n in notes {
        let line = n.replace('\n', " ");
        match ui.host.steer(n) {
            Ok(()) => sent.push(line),
            Err(back) => ui.queued.push(back),
        }
    }
    if !ui.queued.is_empty() {
        ui.editor.hint = Some(
            "This model can't read messages mid-turn: they're queued for when the turn ends".into(),
        );
    }
    if !sent.is_empty() {
        ui.screen.take_down();
        let w = super::state::width();
        let lines: Vec<String> = sent
            .iter()
            .map(|t| {
                paint(
                    &text::truncate(&format!("  ↪ For its next step: {t}"), w),
                    St::dim(),
                    &pal,
                )
            })
            .collect();
        ui.print(&lines);
    }
}
