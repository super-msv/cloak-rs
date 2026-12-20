//! `/rewind` (also Esc twice on an empty prompt): go back to before one
//! of your messages. Pick the message (newest first, with when and which
//! files changed after it), then restore the files and the conversation,
//! the conversation only, or the files only. Before any file changes,
//! the files and what happens to each are listed; files changed outside
//! cloak-code since are never overwritten (their differences can be
//! shown instead).

use super::{Command, Cx, Flow};
use crate::checkpoint::{Before, Checkpoint, Plan, Target};
use crate::session::ago;
use crate::setup::App;
use crate::ui::dialogs::{choose, confirm};
use crate::ui::input::Keys;
use crate::ui::picker::{Item, List};
use crate::ui::state::Ui;
use crate::ui::text::{St, paint};
use crate::ui::theme::Palette;

/// `/rewind`.
pub const REWIND: Command = Command {
    name: "rewind",
    aliases: &["checkpoint"],
    help: "go back to before a message: files, conversation, or both",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

/// The note under every restore that involves commands.
pub const COMMANDS_NOTE: &str = "Changes made by commands may not be fully restorable: \
    cloak-code sees what they changed only by looking at the files before and after.";

/// [`COMMANDS_NOTE`], with what overlay rewind would do about it here.
pub fn commands_note(sandbox: &crate::sandbox::Sandbox) -> String {
    use crate::sandbox::OverlayState;
    match sandbox.overlay() {
        OverlayState::Off if sandbox.level() == &crate::sandbox::Level::Full => format!(
            "{COMMANDS_NOTE} To capture commands' changes exactly, set `overlay = true` under \
             [sandbox] in code.toml."
        ),
        OverlayState::Off => COMMANDS_NOTE.to_string(),
        OverlayState::Unavailable(why) => {
            format!("{COMMANDS_NOTE} (Overlay rewind is on, but not available here: {why}.)")
        }
        OverlayState::On => format!(
            "{COMMANDS_NOTE} (These were made before overlay rewind captured commands' changes.)"
        ),
    }
}

/// What to go back to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum What {
    Both,
    Conversation,
    Code,
}

/// "+", "~" or "−": what the checkpoint did to a file.
fn mark(cp: &Checkpoint, path: &std::path::Path) -> &'static str {
    let mine: Vec<_> = cp.changes.iter().filter(|c| c.path == path).collect();
    let created = mine.first().is_some_and(|c| c.before == Before::Missing);
    let gone = mine.last().is_some_and(|c| c.after.is_none());
    match (created, gone) {
        (true, false) => "+",
        (false, true) => "−",
        _ => "~",
    }
}

/// One line for the picker: when, and how many files changed.
fn detail(cp: &Checkpoint) -> String {
    let n = cp.files().len();
    let mut d = format!(
        "{} · {}",
        ago(cp.at),
        match n {
            0 => "no file changes".to_string(),
            1 => "1 file".to_string(),
            n => format!("{n} files"),
        }
    );
    if cp.by_commands() {
        d.push_str(" · by commands too");
    }
    d
}

/// The lines under a highlighted message: its files.
fn preview(app: &App, cp: &Checkpoint, convo: Option<&str>) -> Vec<String> {
    let ctx = &app.agent.host.ctx;
    let mut v = Vec::new();
    for p in cp.files() {
        let by = if cp
            .changes
            .iter()
            .any(|c| c.path == p && c.command.is_some())
        {
            "  (by a command)"
        } else {
            ""
        };
        v.push(format!("{} {}{by}", mark(cp, p), ctx.relative(p)));
    }
    for u in &cp.untracked {
        v.push(format!("? not tracked: {u}"));
    }
    if let crate::sandbox::OverlayState::Unavailable(why) = app.sandbox.overlay()
        && cp.changes.iter().any(|c| c.command.is_some() && !c.exact)
    {
        v.push(format!(
            "Commands' changes were found by scanning: overlay rewind isn't available here ({why})."
        ));
    }
    if v.is_empty() {
        v.push("No files changed after this message.".into());
    }
    if let Some(why) = convo {
        v.push(format!("The conversation can't go back here: {why}."));
    }
    v
}

/// The picker's title for a checkpoint.
fn label(cp: &Checkpoint) -> String {
    if cp.prompt.is_empty() {
        "(changes before any message)".into()
    } else {
        crate::tools::one_line(&cp.prompt, 60)
    }
}

/// Lines saying what restoring does to each file.
pub fn plan_lines(app: &App, plan: &Plan, pal: &Palette) -> Vec<String> {
    let ctx = &app.agent.host.ctx;
    let mut v = Vec::new();
    for s in &plan.steps {
        let rel = ctx.relative(&s.path);
        let by = if s.by_command {
            paint("  (by a command)", St::dim(), pal)
        } else {
            String::new()
        };
        let line = if s.changed_outside {
            paint(
                &format!("✗ {rel}  changed outside cloak-code since: left as it is"),
                St::fg(pal.block()),
                pal,
            )
        } else {
            match &s.to {
                Target::Lost(why) => paint(
                    &format!("! {rel}  can't be restored: {why}"),
                    St::fg(pal.warn()),
                    pal,
                ),
                Target::Absent => {
                    format!("− {rel}  {}", paint("removed (it was new)", St::dim(), pal))
                }
                Target::Content(b) => match std::fs::read(&s.path) {
                    Ok(now) => {
                        let d = crate::tools::fs::diff(
                            &rel,
                            &String::from_utf8_lossy(&now),
                            &String::from_utf8_lossy(b),
                        );
                        let st = crate::ui::diff::stats(&d);
                        format!("~ {rel}  {}", st.label(pal))
                    }
                    Err(_) => format!("+ {rel}  {}", paint("put back", St::dim(), pal)),
                },
            }
        };
        v.push(format!("{line}{by}"));
    }
    v
}

/// The outcome of a restore, a line per file.
pub fn result_lines(results: &[Result<String, String>], pal: &Palette) -> Vec<String> {
    results
        .iter()
        .map(|r| match r {
            Ok(m) => format!("{} {m}", paint("✓", St::fg(pal.ok()), pal)),
            Err(e) => paint(&format!("✗ {e}"), St::fg(pal.block()), pal),
        })
        .collect()
}

/// The differences between what's there now and what restoring would put
/// back, for the files changed outside cloak-code.
fn show_differences(app: &App, ui: &mut Ui, plan: &Plan) {
    let pal = ui.pal;
    let ctx = &app.agent.host.ctx;
    let mut v = Vec::new();
    for s in plan.conflicts() {
        let rel = ctx.relative(&s.path);
        let now = std::fs::read(&s.path).unwrap_or_default();
        let then: &[u8] = match &s.to {
            Target::Content(b) => b,
            Target::Absent => b"",
            Target::Lost(why) => {
                v.push(format!("{rel}: its earlier content wasn't kept ({why})"));
                continue;
            }
        };
        v.push(format!(
            "{}  {}",
            paint(&rel, St::PLAIN.bold(), &pal),
            paint("now → as it was then", St::dim(), &pal)
        ));
        let d = crate::tools::fs::diff(
            &rel,
            &String::from_utf8_lossy(&now),
            &String::from_utf8_lossy(then),
        );
        v.extend(crate::ui::events::tool_result(
            "",
            Some(&d),
            false,
            None,
            &pal,
        ));
    }
    ui.say(v);
}

/// Shows what restoring the files would do and asks; with files changed
/// outside cloak-code, offers their differences. Returns whether to go
/// ahead.
async fn agree(app: &App, ui: &mut Ui, keys: &mut Keys, plan: &Plan, head: String) -> bool {
    let pal = ui.pal;
    let mut lines = vec![head];
    lines.extend(plan_lines(app, plan, &pal));
    ui.say(lines);
    if plan.scanned_commands() {
        ui.warning(&commands_note(&app.sandbox));
    }
    if plan.conflicts().is_empty() {
        return confirm(ui, keys, vec!["Restore these files?".into()]).await;
    }
    loop {
        let n = plan.conflicts().len();
        let items = vec![
            Item::new(
                "Restore the others",
                format!(
                    "leave the {} changed outside cloak-code as {} now",
                    if n == 1 { "file" } else { "files" },
                    if n == 1 { "it is" } else { "they are" }
                ),
            ),
            Item::new("Show the differences", "what's there now, against then"),
            Item::new("Cancel", "change nothing"),
        ];
        let title = if n == 1 {
            "A file changed outside cloak-code since: it won't be overwritten".to_string()
        } else {
            format!("{n} files changed outside cloak-code since: they won't be overwritten")
        };
        match choose(ui, keys, List::new(&title, items)).await {
            Some(0) => return true,
            Some(1) => show_differences(app, ui, plan),
            _ => return false,
        }
    }
}

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let pal = ui.pal;
    let journal = app.agent.host.ctx.journal.clone();
    if let Err(e) = journal.lock().unwrap().attach(&app.agent.session.id) {
        ui.error(&e);
    }
    let (cps, positions) = {
        let j = journal.lock().unwrap();
        let cps = j.checkpoints().to_vec();
        let pos: Vec<Option<usize>> = (0..cps.len())
            .map(|i| j.position(i, &app.agent.session.messages))
            .collect();
        (cps, pos)
    };
    if cps.is_empty() {
        ui.say(vec![
            "Nothing to rewind yet: a checkpoint is made each time you send a message.".into(),
        ]);
        return Flow::Continue;
    }
    // Why the conversation can't go back to each one, if it can't.
    let why_not = |i: usize| -> Option<&'static str> {
        if app.cli.is_some() {
            Some("the CLI agent keeps its own conversation")
        } else if positions[i].is_some() {
            None
        } else if cps[i].prompt.is_empty() {
            Some("these changes came before any message")
        } else if cps[i].prompt.starts_with("/spec run ") {
            Some("spec tasks run outside it (only their files go back)")
        } else if cps[i].position.is_none() {
            Some("it was rewound already")
        } else {
            Some("it was summarized since (/compact)")
        }
    };
    let order: Vec<usize> = (0..cps.len()).rev().collect();
    let items: Vec<Item> = order
        .iter()
        .map(|&i| {
            let mut it = Item::new(label(&cps[i]), detail(&cps[i]));
            it.preview = preview(app, &cps[i], why_not(i));
            it
        })
        .collect();
    let n = items.len();
    let title = format!("Rewind to before a message ({n})");
    let Some(pick) = choose(ui, keys, List::new(&title, items)).await else {
        return Flow::Continue;
    };
    let i = order[pick];
    let cp = &cps[i];
    let plan = journal.lock().unwrap().plan(i);
    let convo = why_not(i).is_none();
    let code = !plan.is_empty();
    let mut options: Vec<(What, Item)> = Vec::new();
    if code && convo {
        options.push((
            What::Both,
            Item::new(
                "Restore code and conversation",
                "both as they were before this message",
            ),
        ));
    }
    if convo {
        options.push((
            What::Conversation,
            Item::new("Restore conversation", "the files stay as they are now"),
        ));
    }
    if code {
        options.push((
            What::Code,
            Item::new("Restore code", "the conversation stays as it is"),
        ));
    }
    if options.is_empty() {
        let why = why_not(i).unwrap_or("");
        ui.say(vec![format!(
            "Nothing to do there: the files are as they were then, and the conversation can't go back ({why})."
        )]);
        return Flow::Continue;
    }
    let mut items: Vec<Item> = options.iter().map(|(_, it)| it.clone()).collect();
    items.push(Item::new("Never mind", "change nothing"));
    let title = format!(
        "Rewind to before “{}”",
        crate::tools::one_line(&cp.prompt, 50)
    );
    let Some(choice) = choose(ui, keys, List::new(&title, items)).await else {
        return Flow::Continue;
    };
    let Some(&(what, _)) = options.get(choice) else {
        return Flow::Continue;
    };
    if what != What::Conversation {
        let head = format!(
            "Restoring the files to before “{}”:",
            crate::tools::one_line(&cp.prompt, 50)
        );
        if !agree(app, ui, keys, &plan, head).await {
            ui.say(vec!["Nothing changed.".into()]);
            return Flow::Continue;
        }
        let results = journal.lock().unwrap().apply(&plan);
        ui.say(result_lines(&results, &pal));
    }
    let ok = |s: &str| paint(s, St::fg(pal.ok()), &pal);
    let short = crate::tools::one_line(&cp.prompt, 50);
    match what {
        What::Both | What::Conversation => {
            let pos = positions[i].unwrap_or(app.agent.session.messages.len());
            let dropped = app.agent.session.messages.len().saturating_sub(pos);
            app.agent.session.messages.truncate(pos);
            app.agent.session.context = 0;
            app.agent.session.touch();
            {
                let mut j = journal.lock().unwrap();
                if what == What::Both {
                    j.truncate(i);
                } else {
                    j.conversation_rewound(i);
                }
            }
            ui.editor.set(&cp.prompt);
            let mut v = ui.marked(
                "✓",
                &format!(
                    "The conversation is back to before “{short}” ({dropped} messages \
                     dropped). Your message is in the prompt, to edit or send again."
                ),
                St::PLAIN,
            );
            if let Some(first) = v.first_mut() {
                *first = first.replacen('✓', &ok("✓"), 1);
            }
            v.push(String::new());
            ui.print(&v);
        }
        What::Code => {
            journal.lock().unwrap().forget_changes(i);
            app.agent.notes.push(format!(
                "The user restored the project's files to how they were before their message \
                 “{short}”: your file changes since then are undone. Read files again before \
                 editing them."
            ));
        }
    }
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    Flow::Continue
}
