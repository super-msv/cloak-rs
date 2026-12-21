//! `/unattended`: whether nothing waits for you (see
//! [`crate::unattended`]). `/unattended on` before you leave a session
//! running, `/unattended off` when you're back.

use super::{Command, Cx, Flow};

/// `/unattended`.
pub const UNATTENDED: Command = Command {
    name: "unattended",
    aliases: &["afk"],
    help: "nothing waits for you: questions answer themselves (overnight runs)",
    args: Some(|_| {
        vec![
            (
                "on".into(),
                "every question answered yes, this once; plans approved; auto mode".into(),
            ),
            ("off".into(), "questions wait for you again".into()),
        ]
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

/// What it means, for the notice.
pub const ON: &str = "Unattended: nothing waits for you. Every permission question is answered \
    yes, this once; plans are approved; the model's questions are left to its judgment; turns \
    run until done. Your deny rules, the sandbox and cloak's tunnel still hold. /unattended off \
    when you're back.";

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let on = match args.first().map(String::as_str) {
        Some("on") => true,
        Some("off") => false,
        None => {
            ui.notice(if crate::unattended::on() {
                "Unattended is on: questions answer themselves. /unattended off asks again."
            } else {
                "Unattended is off: questions wait for you. /unattended on for runs nobody \
                 watches."
            });
            return Flow::Continue;
        }
        Some(other) => {
            ui.notice(&format!(
                "/unattended {other}: use /unattended, /unattended on or /unattended off."
            ));
            return Flow::Continue;
        }
    };
    app.agent.set_unattended(on);
    ui.notice(if on {
        ON
    } else {
        "Unattended is off: questions wait for you again, as the mode says."
    });
    Flow::Continue
}
