//! `/bg`: this session carries on in the background (with a task, if
//! given), and the terminal is yours again. `/sessions`: the background
//! sessions' manager. `& task` (in `submit`) starts a new background
//! session like this one.

use super::{Command, Cx, Flow};
use crate::bg::{self, host, proto::Spec};
use crate::setup::App;
use crate::ui::dialogs::confirm;
use crate::ui::models;
use crate::ui::state::Ui;

/// `/bg`.
pub const BG: Command = Command {
    name: "bg",
    aliases: &["background"],
    help: "carry on in the background (with a task: /bg run the tests and fix them)",
    args: None,
    run: |cx, a| Box::pin(run(cx, a)),
};

/// `/sessions`.
pub const SESSIONS: Command = Command {
    name: "sessions",
    aliases: &[],
    help: "background sessions: status, questions, cost, route; attach, answer, stop",
    args: None,
    run: |cx, a| Box::pin(sessions(cx, a)),
};

/// How the session runs again elsewhere: as it was started, in its
/// folder, with what it has switched to since.
fn spec(app: &App, prompt: Option<String>) -> Spec {
    Spec {
        args: bg::args(),
        cwd: app.options.cwd.clone(),
        env: bg::env(),
        prompt,
        state: Some(host::state(app)),
        ..Spec::default()
    }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let task = args.join(" ").trim().to_string();
    let (app, ui) = (cx.app, cx.ui);
    if app.agent.session.messages.is_empty() && task.is_empty() {
        ui.notice(
            "Nothing to carry on yet: /bg TASK starts this session in the background on TASK.",
        );
        return Flow::Continue;
    }
    let mut s = spec(app, (!task.is_empty()).then_some(task));
    if app.agent.session.messages.is_empty() {
        // Nothing said yet: a new session on the task, set up like this.
        s.fresh = true;
    } else if app.ephemeral {
        // In memory only: handed over through the daemon, never on disk.
        s.adopt = Some(Box::new(app.agent.session.clone()));
    } else {
        if let Err(e) = app.save() {
            ui.error(&format!(
                "couldn't save the session first, so it stays here: {e}"
            ));
            return Flow::Continue;
        }
        s.resume = Some(app.agent.session.id.clone());
    }
    match bg::start(s).await {
        Ok(id) => {
            bg::sent_away(&id);
            Flow::Exit
        }
        Err(e) => {
            ui.error(&format!("couldn't send it to the background: {e}"));
            Flow::Continue
        }
    }
}

/// `& task`: a new session in the background, set up like this one.
pub async fn start_new(app: &mut App, ui: &mut Ui, task: &str) {
    if task.is_empty() {
        ui.notice("& TASK starts a new session in the background on TASK.");
        return;
    }
    let mut s = spec(app, Some(task.to_string()));
    s.fresh = true;
    match bg::start(s).await {
        Ok(id) => ui.notice(&format!(
            "Started in the background: {id}. /sessions shows it (or `{} attach {id}`).",
            models::program(&app.options.self_prefix)
        )),
        Err(e) => ui.error(&format!("couldn't start it in the background: {e}")),
    }
}

async fn sessions(cx: Cx<'_>, _: Vec<String>) -> Flow {
    let pal = cx.ui.pal;
    cx.ui.screen.take_down();
    let picked = match crate::ui::sessions::manager(&mut cx.ui.screen, cx.keys, pal).await {
        Ok(p) => p,
        Err(e) => {
            cx.ui.error(&e);
            return Flow::Continue;
        }
    };
    let Some(id) = picked else {
        return Flow::Continue;
    };
    let what = if cx.app.ephemeral {
        "This session is ephemeral: leaving ends it, and nothing of it is kept."
    } else {
        "This session is saved first (`-c` comes back to it)."
    };
    let short = &id[..id.len().min(8)];
    if !confirm(
        cx.ui,
        cx.keys,
        vec![
            format!("Leave this session and attach to {short}?"),
            what.into(),
        ],
    )
    .await
    {
        return Flow::Continue;
    }
    bg::attach_next(&id);
    Flow::Exit
}
