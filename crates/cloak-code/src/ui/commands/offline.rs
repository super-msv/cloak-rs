//! `/offline [on|off]`: "nothing leaves this machine". On switches to a
//! local model if the session has a cloud one (or says how to get one);
//! off asks first. Shift+tab into and out of the mode comes here too.

use super::{Command, Cx, Flow};
use crate::permissions::Mode;
use crate::setup::App;
use crate::ui::dialogs::choose;
use crate::ui::picker::{Item, List};
use crate::ui::status::Facts;
use crate::ui::text::{St, paint};

/// `/offline`.
pub const OFFLINE: Command = Command {
    name: "offline",
    aliases: &["local-only"],
    help: "nothing leaves this machine: a local model, no web, no network (off asks)",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(_: &App) -> Vec<(String, String)> {
    vec![
        ("on".into(), "nothing leaves this machine".into()),
        ("off".into(), "let traffic out again (asks first)".into()),
    ]
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let on = app.network.is_offline();
    let want = match args.first().map(String::as_str) {
        None => !on,
        Some("on") => true,
        Some("off") => false,
        Some(other) => {
            ui.error(&format!("/offline takes on or off, not `{other}`"));
            return Flow::Continue;
        }
    };
    if want == on {
        ui.say(vec![if on {
            "Offline mode is already on: nothing leaves this machine.".into()
        } else {
            "Offline mode is off.".into()
        }]);
        return Flow::Continue;
    }
    if want {
        ui.busy("Going offline…");
        match app.go_offline().await {
            Ok(notes) => {
                ui.spinner = None;
                ui.facts = Facts::from_app(app);
                let mut lines = vec![super::mode::note(Mode::Offline)];
                lines.extend(notes);
                ui.say(lines);
            }
            Err(e) => {
                ui.spinner = None;
                // Shift+tab moves on past it.
                if app.agent.host.mode() == Mode::Auto {
                    app.agent.set_mode(Mode::Ask);
                }
                ui.facts = Facts::from_app(app);
                ui.error(&e);
            }
        }
        return Flow::Continue;
    }
    let route = match app.network.plan_online() {
        Ok(p) => crate::net::plan_label(&p),
        Err(e) => format!("no route ({e})"),
    };
    let items = vec![
        Item::new("Stay offline", "nothing leaves this machine"),
        Item::new(
            "Allow traffic out again",
            format!("web tools, commands' connections and cloud models go via {route}"),
        ),
    ];
    let pick = choose(
        ui,
        keys,
        List::new("Allow traffic out of this machine again?", items),
    )
    .await;
    if pick == Some(1) {
        let note = app.leave_offline(Mode::Ask);
        ui.facts = Facts::from_app(app);
        let mut v = vec![format!(
            "Offline mode off: traffic may leave again, via {route}. {}",
            super::mode::note(Mode::Ask)
        )];
        v.extend(note.map(|n| paint(&n, St::fg(ui.pal.warn()), &ui.pal)));
        ui.say(v);
    } else {
        ui.say(vec!["Still offline: nothing leaves this machine.".into()]);
    }
    Flow::Continue
}
