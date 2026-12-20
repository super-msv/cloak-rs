//! `/undo`: undo the last turn's file changes (`/undo edit`: only the
//! last file change). Files changed outside cloak-code since are left as
//! they are; the model is told.

use super::rewind::{commands_note, result_lines};
use super::{Command, Cx, Flow};
use crate::setup::App;
use crate::ui::text::{St, paint};

/// `/undo`.
pub const UNDO: Command = Command {
    name: "undo",
    aliases: &[],
    help: "undo the last turn's file changes (/undo edit: the last change only)",
    args: Some(choices),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn choices(_: &App) -> Vec<(String, String)> {
    vec![
        ("turn".into(), "the last turn's file changes".into()),
        ("edit".into(), "only the last file change".into()),
    ]
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let pal = ui.pal;
    let journal = app.agent.host.ctx.journal.clone();
    if let Err(e) = journal.lock().unwrap().attach(&app.agent.session.id) {
        ui.error(&e);
    }
    if args.first().is_some_and(|a| a == "edit") {
        let r = journal.lock().unwrap().undo();
        match r {
            Ok(m) => {
                app.agent
                    .notes
                    .push(format!("The user undid your last file change: {m}."));
                ui.say(vec![format!(
                    "{} {}",
                    paint("✓", St::fg(pal.ok()), &pal),
                    m
                )]);
            }
            Err(e) => ui.error(&e),
        }
        let _ = app.save();
        return Flow::Continue;
    }
    let (i, plan, prompt) = {
        let j = journal.lock().unwrap();
        let Some(i) = j.last_with_changes() else {
            drop(j);
            ui.error("nothing to undo");
            return Flow::Continue;
        };
        (i, j.plan(i), j.checkpoints()[i].prompt.clone())
    };
    let short = crate::tools::one_line(&prompt, 50);
    let results = journal.lock().unwrap().apply(&plan);
    journal.lock().unwrap().forget_changes(i);
    let mut lines = vec![if prompt.is_empty() {
        "Undid the file changes made before any message:".to_string()
    } else {
        format!("Undid the file changes after “{short}”:")
    }];
    if results.is_empty() {
        lines.push("(the files were already as they were)".into());
    }
    lines.extend(result_lines(&results, &pal));
    ui.say(lines);
    if plan.scanned_commands() {
        ui.warning(&commands_note(&app.sandbox));
    }
    let done: Vec<&String> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    if !done.is_empty() {
        app.agent.notes.push(format!(
            "The user undid your file changes after their message “{short}”: {}. Read files \
             again before editing them.",
            done.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    Flow::Continue
}
