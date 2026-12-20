//! `/jobs`: background commands.

use super::{Command, Cx, Flow};

/// `/jobs`.
pub const JOBS: Command = Command {
    name: "jobs",
    aliases: &[],
    help: "background commands",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

async fn run(cx: Cx<'_>) -> Flow {
    let list = cx.app.agent.host.ctx.jobs.list();
    let v = list.lines().map(str::to_string).collect();
    cx.ui.say(v);
    Flow::Continue
}
