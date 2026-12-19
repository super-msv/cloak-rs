//! `/init`: the model looks around the project in plan mode (read-only)
//! and answers with an `AGENTS.md`; cloak-code scrubs it of anything that
//! looks secret, shows it, and writes it only when you say yes (asking
//! first, too, when there's one already).

use super::{Command, Cx, Flow};
use crate::memory::{INIT_PROMPT, init_file_text, init_target, init_text, scrub_patterns};
use crate::model::Role;
use crate::permissions::Mode;
use crate::ui::dialogs::confirm;

/// `/init`.
pub const INIT: Command = Command {
    name: "init",
    aliases: &[],
    help: "write an AGENTS.md for this project",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let exists = app.root.join("AGENTS.md").exists();
    if exists
        && !confirm(
            ui,
            keys,
            vec![
                "There's an AGENTS.md already.".into(),
                "The model will write a new one from the project (read-only); you see it \
                 before anything is replaced. Go on?"
                    .into(),
            ],
        )
        .await
    {
        ui.notice("AGENTS.md left as it is.");
        return Flow::Continue;
    }
    let before = app.agent.host.mode();
    app.agent.set_mode(Mode::Plan);
    let exit = crate::ui::turn::turn(app, ui, keys, INIT_PROMPT).await;
    app.agent.set_mode(before);
    if exit {
        return Flow::Exit;
    }
    let answer = app
        .agent
        .session
        .messages
        .iter()
        .rev()
        .find(|m| m.role == Role::Assistant)
        .map(|m| m.text())
        .unwrap_or_default();
    let text = scrub_patterns(&app.agent.host.scrub(&init_text(&answer)));
    if text.trim().is_empty() || text.starts_with("[interrupted") {
        ui.notice("No AGENTS.md this time: nothing was written.");
        return Flow::Continue;
    }
    let n = text.lines().count();
    let mut lines = vec![format!(
        "AGENTS.md, {n} lines (scrubbed of anything that looks secret):"
    )];
    for l in text.lines().take(12) {
        lines.push(format!("│ {l}"));
    }
    if n > 12 {
        lines.push(format!("│ … {} more lines", n - 12));
    }
    lines.push(if exists {
        "Replace the AGENTS.md there with this?".into()
    } else {
        "Write it to AGENTS.md?".into()
    });
    if !confirm(ui, keys, lines).await {
        ui.notice("Not written.");
        return Flow::Continue;
    }
    let path = match init_target(&app.root, exists) {
        Ok(p) => p,
        Err(e) => {
            ui.error(&e);
            return Flow::Continue;
        }
    };
    // Through the tool host, like any edit: the rules and hooks apply.
    match crate::ui::memory::write_file(app, ui, keys, &path, &init_file_text(&text)).await {
        Ok(()) => ui.notice(&format!(
            "Wrote AGENTS.md ({n} lines): the model reads it from your next session; /memory \
             lists it."
        )),
        Err(e) => ui.error(&format!("AGENTS.md not written: {e}")),
    }
    Flow::Continue
}
