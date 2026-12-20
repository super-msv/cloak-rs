//! Memory in the session: `#` at the start of a message (a line to
//! remember, and where), `#name` (a manual rule with the message), the
//! line after a turn when the model saved something (auto memory), and
//! imports from outside the project asked about at the start. `/memory`
//! itself is in `commands/memory.rs`; the files and the vault side in
//! [`crate::memory`] and [`crate::instructions`].

use std::path::Path;
use std::process::{Command, ExitStatus};

use serde_json::json;

use crate::memory::{self, Places, Prepared, Target};
use crate::setup::App;

use super::dialogs::{choose, confirm};
use super::input::Keys;
use super::picker::{Item, List};
use super::state::Ui;
use super::text::{St, paint};
use super::turn::with_events;

/// Whether a message starting with `#` is a line to remember (not
/// `#name` for a rule, nor Kiro's `#[[file:...]]`).
pub fn is_memory_line(app: &App, text: &str) -> bool {
    let Some(rest) = text.strip_prefix('#') else {
        return false;
    };
    if rest.starts_with("[[") {
        return false;
    }
    let first = rest.split_whitespace().next().unwrap_or("");
    let i = app.agent.host.instructions.lock().unwrap();
    !i.rules.iter().any(|r| r.name == first)
}

/// `#text`: asks where to keep it (the suggestion first: cloak's
/// encrypted memory when it looks personal), saves it, and tells the
/// model.
pub async fn quick_add(app: &mut App, ui: &mut Ui, keys: &mut Keys, line: &str) {
    let line = line.trim();
    if line.is_empty() {
        ui.say(vec![
            "# at the start of a message keeps a line for later sessions: \
             #tests run with cargo nextest"
                .into(),
        ]);
        return;
    }
    let suggested = memory::default_target(line);
    let items = Target::ALL
        .iter()
        .map(|t| {
            let mut d = t.detail().to_string();
            if *t == suggested {
                d.push_str(if suggested == Target::Cloak {
                    " · suggested: it looks personal"
                } else {
                    " · suggested"
                });
            }
            Item::new(t.label(), d)
        })
        .collect();
    let mut list = List::new(
        &format!("Remember “{}” in…", crate::tools::one_line(line, 50)),
        items,
    );
    list.sel = Target::ALL
        .iter()
        .position(|t| *t == suggested)
        .unwrap_or(0);
    let Some(i) = choose(ui, keys, list).await else {
        ui.notice("Not saved.");
        return;
    };
    let target = Target::ALL[i];
    let user = cloak_reqwest::envfile::config_dir();
    let vault = app.agent.host.ctx.agents.dir().to_path_buf();
    let at = Places {
        root: &app.root,
        user: user.as_deref(),
        vault: &vault,
    };
    let saved = match memory::prepare(target, line, &at) {
        Ok(Prepared::Cloak(_)) if app.ephemeral => Err(
            "--ephemeral: nothing is written to disk, cloak's encrypted memory included; \
             pick a file, or start without --ephemeral"
                .to_string(),
        ),
        Ok(Prepared::Cloak(l)) => memory::keep_sealed(&vault, &l),
        Ok(Prepared::File { path, text, local }) => {
            let r = write_file(app, ui, keys, &path, &text).await;
            if r.is_ok() && local {
                memory::exclude_from_git(&app.root, "AGENTS.local.md")
            } else {
                r
            }
        }
        Err(e) => Err(e),
    };
    match saved {
        Ok(()) => {
            let place = memory::place(target);
            // Your words: the guard knows them.
            app.agent.host.ctx.agents.session().note_user(line);
            ui.notice(&format!("Saved to {place}."));
            app.agent.notes.push(format!(
                "The user asked you to remember this (saved to {place}): {line}"
            ));
        }
        Err(e) => ui.error(&format!("Not saved: {e}")),
    }
}

/// Writes `path` through the tool host (the `write` tool): the permission
/// rules, protected paths, hooks and checkpoints apply as to any edit,
/// and its question (if any) shows like a turn's.
pub async fn write_file(
    app: &mut App,
    ui: &mut Ui,
    keys: &mut Keys,
    path: &Path,
    text: &str,
) -> Result<(), String> {
    let host = app.agent.host.clone();
    let input = json!({"path": path.to_string_lossy(), "content": text});
    let ran = with_events(ui, keys, "Saving", |tx, cancel| async move {
        host.run("cloak-memory", "write", input, &tx, &cancel).await
    })
    .await;
    if ran.stopped {
        return Err("stopped: nothing was written".into());
    }
    if ran.out.is_error {
        return Err(ran.out.content);
    }
    Ok(())
}

/// `#name` in a message: the manual rules it names go with it.
pub fn include_mentioned(app: &mut App, ui: &mut Ui, text: &str) {
    for r in app.include_mentioned(text) {
        match r {
            Ok(place) => ui.notice(&format!("Including {place} with this message.")),
            Err(e) if e.contains("loaded already") => {}
            Err(e) => ui.warning(&e),
        }
    }
}

/// After a turn: what the model saved to memory, in a line.
pub fn after_turn(app: &App, ui: &mut Ui) {
    let saved = std::mem::take(&mut *app.agent.host.memory_saved.lock().unwrap());
    if saved.is_empty() {
        return;
    }
    let what = if saved.len() == 1 {
        format!("“{}”", saved[0])
    } else {
        format!("{} notes: “{}”…", saved.len(), saved[0])
    };
    let line = format!("✎ Saved to cloak's encrypted memory: {what} · /memory reviews it");
    let line = crate::ui::text::truncate(&line, super::state::width().saturating_sub(1));
    ui.print(&[paint(&line, St::dim(), &ui.pal), String::new()]);
}

/// At the start: each import from outside the project, asked about. A
/// yes loads it for this session.
pub async fn ask_outside(app: &mut App, ui: &mut Ui, keys: &mut Keys) {
    let outside = app.agent.host.instructions.lock().unwrap().outside.clone();
    let mut any = false;
    for (path, by) in outside {
        let root = &app.root;
        let lines = vec![
            format!(
                "{} imports {}, which is outside the project.",
                crate::instructions::show(root, &by),
                crate::instructions::show(root, &path)
            ),
            "It would go to the model with the instructions. Load it for this session?".into(),
        ];
        if confirm(ui, keys, lines).await {
            let user = cloak_reqwest::envfile::config_dir();
            let again = app
                .agent
                .host
                .instructions
                .lock()
                .unwrap()
                .allow_and_reload(&path, user.as_deref());
            *app.agent.host.instructions.lock().unwrap() = again;
            any = true;
        }
    }
    if any {
        app.rebuild_system();
    }
}

/// Runs `work` with the terminal given back (for `$EDITOR`): `work` gets
/// how to run the editor's command.
pub fn in_editor<T>(
    ui: &mut Ui,
    work: impl FnOnce(&dyn Fn(&mut Command) -> std::io::Result<ExitStatus>) -> T,
) -> T {
    ui.screen.take_down();
    let guard = ui.guard.as_ref();
    let runner = |c: &mut Command| match guard {
        Some(g) => g.outside(|| c.status()),
        None => c.status(),
    };
    let run = || work(&runner);
    // The editor blocks this thread: let the runtime's other work move.
    let multi = tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    let r = if multi {
        tokio::task::block_in_place(run)
    } else {
        run()
    };
    ui.screen.forget();
    r
}
