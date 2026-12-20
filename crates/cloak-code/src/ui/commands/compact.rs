//! `/compact`: summarize older turns to free context.

use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

use super::cost::thousands;
use super::{Command, Cx, Flow};
use crate::agent::{Backend, UiEvent};
use crate::ui::text::{St, paint};

/// `/compact`.
pub const COMPACT: Command = Command {
    name: "compact",
    aliases: &[],
    help: "summarize older turns to free context",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let pal = ui.pal;
    match app.agent.backend.clone() {
        Backend::Model(p) => {
            let before = app.agent.context_tokens();
            let (tx, mut rx) = unbounded_channel();
            let cancel = CancellationToken::new();
            let r = ui
                .while_busy(
                    "Summarizing older turns…",
                    app.agent.compact(p.as_ref(), &tx, &cancel),
                )
                .await;
            drop(tx);
            while let Ok(UiEvent::Notice { text }) = rx.try_recv() {
                ui.notice(&text);
            }
            match r {
                Err(e) => ui.error(&e),
                Ok(_) => {
                    let after = app.agent.context_tokens();
                    ui.say(vec![format!(
                        "{} Context: about {} → {} tokens",
                        paint("✓", St::fg(pal.ok()), &pal),
                        thousands(before),
                        thousands(after)
                    )]);
                }
            }
            let _ = app.save();
        }
        Backend::External(_) => ui.say(vec![
            "The Claude CLI keeps its own context and compacts it by itself.".into(),
        ]),
    }
    Flow::Continue
}
