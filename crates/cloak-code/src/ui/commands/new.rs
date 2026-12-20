//! `/new` (and `/clear`): a new conversation; the current one is saved.

use super::{Command, Cx, Flow};
use crate::session::Session;
use crate::ui::state::width;
use crate::ui::text::{St, paint};

/// `/new`.
pub const NEW: Command = Command {
    name: "new",
    aliases: &[],
    help: "start a new conversation (the current one is saved)",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

/// `/clear`, listed on its own as people look for it.
pub const CLEAR: Command = Command {
    name: "clear",
    aliases: &[],
    help: "the same as /new",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, .. } = cx;
    if app.cli.is_some() {
        // The CLI's conversation is its own: a new one is a new CLI
        // session, started here.
        let p = app.provider.clone();
        let m = app.cli.as_ref().and_then(|c| c.model());
        match app
            .rebuild(Some(&p), m.as_deref(), crate::setup::Resume::New)
            .await
        {
            Ok(new) => super::model::replace_app(app, ui, new),
            Err(e) => {
                ui.error(&format!("couldn't start a new conversation: {e}"));
                return Flow::Continue;
            }
        }
    } else {
        let _ = app.save();
        let s = &app.agent.session;
        let fresh = Session::new(&s.cwd, &s.provider, &s.model);
        app.adopt(fresh);
    }
    let w = width();
    let label = " new conversation ";
    let side = w.saturating_sub(label.len()) / 2;
    let pal = ui.pal;
    ui.print(&[
        paint(
            &format!("{}{label}{}", "─".repeat(side), "─".repeat(side)),
            St::dim(),
            &pal,
        ),
        String::new(),
    ]);
    Flow::Continue
}
