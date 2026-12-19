//! `/rename [NAME]`: names the session (its title in `/resume` and
//! `cloak code sessions`); with no name, asks; `/rename -` drops the name,
//! so the title is the first message again.

use super::{Command, Cx, Flow};
use crate::ui::dialogs::ask_text;
use crate::ui::text::{St, paint};

/// `/rename`.
pub const RENAME: Command = Command {
    name: "rename",
    aliases: &["name"],
    help: "name this session (its title in /resume)",
    args: None,
    run: |cx, a| Box::pin(run(cx, a)),
};

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let name = if args.is_empty() {
        let now = app.agent.session.title();
        match ask_text(ui, keys, &format!("A name for this session (now “{now}”)")).await {
            Some(n) => n,
            None => return Flow::Continue,
        }
    } else {
        args.join(" ")
    };
    let s = &mut app.agent.session;
    if name.trim() == "-" {
        s.name = None;
    } else {
        s.name = Some(crate::tools::one_line(name.trim(), 80));
    }
    s.touch();
    let title = s.title();
    // An empty conversation is saved with its first message.
    if let Err(e) = app.save() {
        ui.error(&e);
        return Flow::Continue;
    }
    let pal = ui.pal;
    ui.say(vec![format!(
        "{} The session is “{title}”{}.",
        paint("✓", St::fg(pal.ok()), &pal),
        if app.ephemeral {
            " (for this run: --ephemeral saves nothing)"
        } else {
            ""
        }
    )]);
    Flow::Continue
}
