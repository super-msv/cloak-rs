//! `/rules`: the project's rule (steering) files and when each applies;
//! `/rules NAME` sends one with your next message (as `#NAME` does).

use super::{Command, Cx, Flow};
use crate::instructions::{RULE_DIRS, show};
use crate::setup::App;

/// `/rules`.
pub const RULES: Command = Command {
    name: "rules",
    aliases: &["steering"],
    help: "rule files: list, or send one with the next message",
    args: Some(choices),
    run: |cx, args| Box::pin(run(cx, args)),
};

fn choices(app: &App) -> Vec<(String, String)> {
    let i = app.agent.host.instructions.lock().unwrap();
    i.rules
        .iter()
        .map(|r| {
            let d = if r.description.is_empty() {
                r.inclusion.describe()
            } else {
                r.description.clone()
            };
            (r.name.clone(), d)
        })
        .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    if let Some(name) = args.first() {
        match app.include_rule(name) {
            Ok(place) => ui.notice(&format!(
                "{place} goes to the model with your next message."
            )),
            Err(e) => ui.error(&e),
        }
        return Flow::Continue;
    }
    let i = app.agent.host.instructions.lock().unwrap();
    if i.rules.is_empty() {
        ui.say(vec![format!(
            "No rule files. Put Markdown files in {} (front matter `inclusion: always`, \
             `fileMatch` with `fileMatchPattern`, or `manual`).",
            RULE_DIRS.join(", ")
        )]);
        return Flow::Continue;
    }
    let mut lines = Vec::new();
    for r in &i.rules {
        let state = if i.is_loaded(&r.path) {
            "loaded"
        } else {
            "not loaded"
        };
        lines.push(format!(
            "{}  {} · {} · {state}",
            r.name,
            show(i.root(), &r.path),
            r.inclusion.describe()
        ));
    }
    lines.push("#NAME in a message (or /rules NAME) sends one with it.".into());
    drop(i);
    ui.say(lines);
    Flow::Continue
}
