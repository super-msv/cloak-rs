//! `/resume`: continue a saved conversation, picked (filtered as you
//! type, with a preview: `ui::resume`) or by number or id.

use super::{Command, Cx, Flow};
use crate::setup::App;
use crate::ui::state::Ui;
use crate::ui::text::{St, paint};

/// `/resume`.
pub const RESUME: Command = Command {
    name: "resume",
    aliases: &[],
    help: "continue a saved conversation",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

/// The saved sessions, for the argument menu: a short id, and the
/// title, age and folder (the picker's rows).
fn args(app: &App) -> Vec<(String, String)> {
    crate::ui::resume::rows(app)
        .into_iter()
        .take(30)
        .map(|r| {
            (
                r.id.chars().take(8).collect(),
                format!("{} · {}", crate::tools::one_line(&r.title, 50), r.detail()),
            )
        })
        .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let id = match args.first() {
        None => crate::ui::resume::pick(app, ui, keys).await,
        Some(a) => {
            let list = app.store.list();
            Some(match a.parse::<usize>() {
                Ok(n) if n >= 1 && n <= list.len() => list[n - 1].id.clone(),
                // The start of an id (the menu's short ones), if only one has it.
                _ => match app.store.find(a).as_slice() {
                    [one] => one.id.clone(),
                    _ => a.to_string(),
                },
            })
        }
    };
    if let Some(id) = id {
        continue_in(app, ui, &id).await;
    }
    Flow::Continue
}

/// Carries on in the saved session `id` (the current one is saved
/// first). With the claude CLI on either side, the session is set up
/// again around it.
pub async fn continue_in(app: &mut App, ui: &mut Ui, id: &str) {
    let pal = ui.pal;
    let ok = |s: &str| paint(s, St::fg(pal.ok()), &pal);
    let said = |app: &App| {
        let s = &app.agent.session;
        let mut line = format!("{} {}", ok("✓"), crate::session::continuing(s));
        match s.subagents.len() {
            0 => {}
            1 => line.push_str(" 1 subagent run: /agents shows it."),
            n => line.push_str(&format!(" {n} subagent runs: /agents shows them.")),
        }
        let mut lines = vec![line];
        if let Some(c) = &s.cut {
            lines.push(paint(
                &format!("! {}", c.notice()),
                St::fg(pal.warn()),
                &pal,
            ));
        }
        lines
    };
    let theirs = app.store.load(id).map(|s| s.provider.clone());
    if let Ok(p) = &theirs
        && (app.cli.is_some() || app.needs_new_conversation(p))
    {
        let p = p.clone();
        match app
            .rebuild(Some(&p), None, crate::setup::Resume::Id(id.to_string()))
            .await
        {
            Ok(new) => {
                super::model::replace_app(app, ui, new);
                ui.say(said(app));
            }
            Err(e) => ui.error(&format!("couldn't continue it: {e}")),
        }
        return;
    }
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    match app.store.load(id) {
        Ok(s) => {
            app.adopt(s);
            ui.say(said(app));
        }
        Err(e) => ui.error(&e),
    }
}
