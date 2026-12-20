//! `/mode`: the permission mode, picked or named.

use super::{Command, Cx, Flow};
use crate::permissions::Mode;
use crate::setup::App;
use crate::ui::dialogs::choose;
use crate::ui::picker::{Item, List};

/// `/mode`.
pub const MODE: Command = Command {
    name: "mode",
    aliases: &[],
    help: "permission mode: ask, accept-edits, plan, auto, offline",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

const MODES: &[Mode] = Mode::CYCLE;

/// A mode and what it means, for the hint after shift+tab.
pub fn note(m: Mode) -> String {
    let what = match m {
        Mode::Ask => "edits and commands ask first",
        Mode::AcceptEdits => "edits in the project run without asking; commands ask",
        Mode::Auto => "tools run without asking, except risky commands",
        Mode::Plan => "read-only: it investigates and presents a plan",
        Mode::Offline => {
            "nothing leaves this machine: a local model only, no web, no network for commands"
        }
    };
    format!("Mode: {} — {what}", m.name())
}

/// What a mode means, without its name.
fn what(m: Mode) -> String {
    note(m).split(" — ").nth(1).unwrap_or("").to_string()
}

fn args(_: &App) -> Vec<(String, String)> {
    MODES
        .iter()
        .map(|m| (m.name().replace(' ', "-"), what(*m)))
        .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let m = match args.first() {
        Some(a) => match Mode::parse(a) {
            Some(m) => Some(m),
            None => {
                ui.error("modes: ask, accept-edits, plan, auto, offline");
                return Flow::Continue;
            }
        },
        None => {
            let now = app.agent.host.mode();
            let items = MODES
                .iter()
                .map(|m| {
                    let mut it = Item::new(m.name(), what(*m));
                    it.current = *m == now;
                    it
                })
                .collect();
            choose(ui, keys, List::new("Mode", items))
                .await
                .map(|i| MODES[i])
        }
    };
    if let Some(m) = m {
        app.agent.set_mode(m);
        ui.say(vec![note(m)]);
    }
    Flow::Continue
}
