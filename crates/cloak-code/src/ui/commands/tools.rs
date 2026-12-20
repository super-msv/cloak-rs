//! `/tools`: cloak's tool groups, and which are on.

use super::{Command, Cx, Flow};

/// `/tools`.
pub const TOOLS: Command = Command {
    name: "tools",
    aliases: &[],
    help: "cloak's tool groups: which are on",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

async fn run(cx: Cx<'_>) -> Flow {
    let v = crate::agents::describe(&cx.app.tool_groups);
    cx.ui.say(v);
    Flow::Continue
}
