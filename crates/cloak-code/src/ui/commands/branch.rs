//! `/branch [NAME]` (or `/fork`): saves this conversation and carries on
//! in a copy of it, with its own id and its own checkpoints, so what you
//! do now (and any `/rewind`) leaves the original as it was. `/resume`
//! goes back to either.

use super::{Command, Cx, Flow};
use crate::ui::text::{St, paint};

/// `/branch`.
pub const BRANCH: Command = Command {
    name: "branch",
    aliases: &["fork"],
    help: "carry on in a copy of this conversation (the original stays)",
    args: None,
    run: |cx, a| Box::pin(run(cx, a)),
};

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    if app.agent.session.messages.is_empty() {
        ui.error("there's nothing to copy yet: send a message first");
        return Flow::Continue;
    }
    let name = (!args.is_empty()).then(|| args.join(" "));
    match app.branch(name.as_deref()) {
        Ok(old) => {
            let pal = ui.pal;
            let short: String = old.chars().take(8).collect();
            ui.say(vec![
                format!(
                    "{} Carrying on in a copy: “{}”.",
                    paint("✓", St::fg(pal.ok()), &pal),
                    app.agent.session.title()
                ),
                paint(
                    &format!("The original stays as it was: /resume {short}"),
                    St::dim(),
                    &pal,
                ),
            ]);
        }
        Err(e) => ui.error(&format!("couldn't copy it: {e}")),
    }
    Flow::Continue
}
