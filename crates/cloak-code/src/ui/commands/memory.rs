//! `/memory`: the instruction files loaded and why (always, matched by a
//! glob, nested, imported), the rules waiting to apply, and cloak's
//! encrypted memory with auto memory on or off; then a picker to open a
//! file in `$EDITOR`, edit the encrypted memory, or turn auto memory on
//! or off. `/memory auto on|off` and `/memory show` skip the picker.

use std::sync::atomic::Ordering;

use cloak_agents::memory::{Entry, Memory};

use super::view::Report;
use super::{Command, Cx, Flow};
use crate::instructions::{Instructions, show};
use crate::setup::App;
use crate::ui::dialogs::choose;
use crate::ui::editor::external;
use crate::ui::memory::in_editor;
use crate::ui::picker::{Item, List};
use crate::ui::state::{Ui, width};
use crate::ui::text::St;
use crate::ui::theme::Palette;

/// `/memory`.
pub const MEMORY: Command = Command {
    name: "memory",
    aliases: &[],
    help: "instruction files and memory: what's loaded and why",
    args: Some(choices),
    run: |cx, args| Box::pin(run(cx, args)),
};

fn choices(_: &App) -> Vec<(String, String)> {
    vec![
        ("show".into(), "list what's loaded, no picker".into()),
        ("auto".into(), "turn auto memory on or off".into()),
    ]
}

/// What the view shows.
pub struct Facts<'a> {
    /// The instruction files.
    pub instructions: &'a Instructions,
    /// cloak's encrypted memory, newest first.
    pub entries: Vec<&'a Entry>,
    /// Auto memory is on.
    pub auto: bool,
    /// The memory tools are on (`[tools] groups`).
    pub tools: bool,
}

/// `key  value`, or (for a key too long for the column) the key on its
/// own row and the value under it.
fn row(r: &mut Report<'_>, key: &str, value: &str, st: St) {
    if crate::ui::text::width(key) < KEY_W {
        r.kv(key, value, st);
    } else {
        let w = r.width();
        r.raw(crate::ui::text::truncate(key, w));
        r.para(value, st, KEY_W.min(w / 3) + 1);
    }
}

/// The width of the file column.
const KEY_W: usize = 30;

/// The view, `w` columns wide.
pub fn render(f: &Facts<'_>, pal: &Palette, w: usize) -> Vec<String> {
    let mut r = Report::new(pal, w, KEY_W);
    let root = f.instructions.root();
    r.heading("Instruction files");
    let loaded: Vec<_> = f.instructions.all().collect();
    if loaded.is_empty() {
        r.para(
            "None loaded. /init writes an AGENTS.md for this project; # at the start of a \
             message adds a line to one.",
            St::dim(),
            2,
        );
    }
    for l in &loaded {
        row(
            &mut r,
            &format!("  {}", show(root, &l.path)),
            &format!("{} · {}", l.scope.name(), l.why.describe()),
            St::PLAIN,
        );
        for (p, by) in &l.imports {
            row(
                &mut r,
                &format!("    └ {}", show(root, p)),
                &format!("imported by {}", show(root, by)),
                St::dim(),
            );
        }
    }
    let waiting = f.instructions.waiting();
    if !waiting.is_empty() {
        r.heading("Not loaded yet");
        for rule in waiting {
            let when = match &rule.inclusion {
                crate::instructions::Inclusion::FileMatch(g) => {
                    format!("when a file matching {} is read or edited", g.join(", "))
                }
                _ => format!("with #{} in a message, or /rules {}", rule.name, rule.name),
            };
            row(
                &mut r,
                &format!("  {}", show(root, &rule.path)),
                &when,
                St::dim(),
            );
        }
    }
    r.heading("cloak's encrypted memory");
    let state = match (f.tools, f.auto) {
        (false, _) => "auto memory: off (the memory tools are off in [tools] groups)",
        (true, true) => "auto memory: on (the model saves notes; /memory auto off stops it)",
        (true, false) => "auto memory: off for this session (/memory auto on)",
    };
    r.para(state, St::PLAIN, 2);
    let bytes: usize = f.entries.iter().map(|e| e.text.len() + 3).sum();
    r.para(
        &format!(
            "{} entries · {:.1} KB · sealed in the vault, never in the repository · up to {} \
             lines and {} KB go in the prompt",
            f.entries.len(),
            bytes as f64 / 1024.0,
            crate::memory::PROMPT_LINES,
            crate::memory::PROMPT_BYTES / 1024
        ),
        St::dim(),
        2,
    );
    for e in f.entries.iter().take(8) {
        let web = if e.provenance.untrusted() {
            " (from outside: not in the prompt)"
        } else {
            ""
        };
        let text = match &e.key {
            Some(k) => format!("{k}: {}", e.text),
            None => e.text.clone(),
        };
        r.para(
            &format!("- {}{web}", crate::tools::one_line(&text, 100)),
            St::PLAIN,
            2,
        );
    }
    if f.entries.len() > 8 {
        r.para(&format!("… {} more", f.entries.len() - 8), St::dim(), 2);
    }
    r.done()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    match args.first().map(String::as_str) {
        Some("auto") => {
            auto(app, ui, args.get(1).map(String::as_str));
            return Flow::Continue;
        }
        Some("show" | "list") | None => {}
        Some(other) => {
            ui.error(&format!(
                "/memory {other}: try /memory, /memory show or /memory auto on|off"
            ));
            return Flow::Continue;
        }
    }
    let vault = app.agent.host.ctx.agents.dir().to_path_buf();
    let mem = Memory::open(&vault, crate::memory::NAMESPACE);
    // What the model saved, kept for this project.
    let project = crate::memory::project_namespace(&app.root);
    let model_mem = Memory::open(&vault, &project);
    let user_dir = cloak_reqwest::envfile::config_dir();
    let rows = {
        let i = app.agent.host.instructions.lock().unwrap();
        let mut entries = mem.as_ref().map(|m| m.list()).unwrap_or_default();
        entries.extend(model_mem.as_ref().map(|m| m.list()).unwrap_or_default());
        render(
            &Facts {
                instructions: &i,
                entries,
                auto: !app.agent.host.memory_off.load(Ordering::Relaxed),
                tools: app.agent.host.registry.get("memory_note").is_some(),
            },
            &ui.pal,
            width().saturating_sub(2),
        )
    };
    ui.print(&rows);
    if let Err(e) = &mem {
        ui.warning(&format!("cloak's memory: {e}"));
    }
    if !args.is_empty() {
        return Flow::Continue;
    }
    // The picker: a file to open, the memory to edit, auto memory.
    enum Pick {
        File(std::path::PathBuf),
        Memory(String),
        Auto,
    }
    let mut picks = Vec::new();
    let mut items = Vec::new();
    {
        let i = app.agent.host.instructions.lock().unwrap();
        let mut files: Vec<std::path::PathBuf> = i.all().map(|l| l.path.clone()).collect();
        files.extend(i.waiting().iter().map(|r| r.path.clone()));
        for name in ["AGENTS.md", "AGENTS.local.md"] {
            let p = app.root.join(name);
            if !files.contains(&p) {
                files.push(p);
            }
        }
        if let Some(d) = &user_dir {
            let p = d.join("AGENTS.md");
            if !files.contains(&p) {
                files.push(p);
            }
        }
        for p in files {
            let new = if p.exists() { "" } else { " (new)" };
            items.push(Item::new(
                format!("{}{new}", show(&app.root, &p)),
                "open in $EDITOR",
            ));
            picks.push(Pick::File(p));
        }
    }
    items.push(Item::new(
        "cloak's encrypted memory: yours",
        "every project · edit in $EDITOR (a private temporary file, removed after)",
    ));
    picks.push(Pick::Memory(crate::memory::NAMESPACE.to_string()));
    items.push(Item::new(
        "cloak's encrypted memory: this project's",
        "what the model saved here · edit in $EDITOR",
    ));
    picks.push(Pick::Memory(project));
    let on = !app.agent.host.memory_off.load(Ordering::Relaxed);
    items.push(Item::new(
        if on {
            "auto memory: on"
        } else {
            "auto memory: off"
        },
        if on { "turn it off" } else { "turn it on" },
    ));
    picks.push(Pick::Auto);
    let Some(n) = choose(ui, keys, List::new("Open or change", items)).await else {
        return Flow::Continue;
    };
    match &picks[n] {
        Pick::File(p) => open_file(app, ui, p),
        Pick::Memory(namespace) => edit_memory(app, ui, namespace),
        Pick::Auto => auto(app, ui, Some(if on { "off" } else { "on" })),
    }
    Flow::Continue
}

/// `/memory auto [on|off]`: auto memory for this session (the model is
/// told).
fn auto(app: &mut App, ui: &mut Ui, arg: Option<&str>) {
    let now_on = !app.agent.host.memory_off.load(Ordering::Relaxed);
    let on = match arg {
        Some("on") => true,
        Some("off") => false,
        None => !now_on,
        Some(x) => {
            ui.error(&format!("/memory auto {x}: on or off"));
            return;
        }
    };
    app.agent.host.memory_off.store(!on, Ordering::Relaxed);
    if on != now_on {
        app.agent.notes.push(if on {
            "Auto memory is on again: save notes worth keeping with memory_note.".into()
        } else {
            "Auto memory is off: don't save to memory (memory_note, memory_put) unless the user \
             asks; such calls are refused."
                .into()
        });
    }
    ui.notice(if on {
        "Auto memory is on: the model saves notes in cloak's encrypted memory, shown after each turn."
    } else {
        "Auto memory is off for this session: the model can't save notes. For good: [memory] \
         auto = false in code.toml."
    });
}

/// Opens an instruction file in `$EDITOR`. Before the first message it's
/// loaded again at once; after, from the next session (the prompt stays
/// the same all session).
fn open_file(app: &mut App, ui: &mut Ui, path: &std::path::Path) {
    let Some(cmd) = external::command() else {
        ui.error(external::NO_EDITOR);
        return;
    };
    let r = in_editor(ui, |run| external::open(&cmd, path, |c| run(c)));
    match r {
        Ok(()) if app.agent.session.messages.is_empty() => {
            *app.agent.host.instructions.lock().unwrap() = Instructions::load(&app.root);
            app.rebuild_system();
            ui.notice(&format!("Saved {}: loaded.", show(&app.root, path)));
        }
        Ok(()) => ui.notice(&format!(
            "Saved {}: the model sees it from your next session.",
            show(&app.root, path)
        )),
        Err(e) => ui.error(&e),
    }
}

/// Edits one namespace of cloak's encrypted memory in `$EDITOR`, one
/// entry a line.
fn edit_memory(app: &mut App, ui: &mut Ui, namespace: &str) {
    let Some(cmd) = external::command() else {
        ui.error(external::NO_EDITOR);
        return;
    };
    let vault = app.agent.host.ctx.agents.dir().to_path_buf();
    let mut m = match Memory::open(&vault, namespace) {
        Ok(m) => m,
        Err(e) => {
            ui.error(&e);
            return;
        }
    };
    let text = {
        let entries = m.list();
        crate::memory::edit_text(&entries)
    };
    let r = in_editor(ui, |run| external::edit(&cmd, &text, |c| run(c)));
    match r.and_then(|t| crate::memory::apply_edit(&mut m, &t)) {
        Ok((0, 0, 0)) => ui.notice("No changes."),
        Ok((a, c, g)) => ui.notice(&format!(
            "Memory saved (encrypted): {a} added, {c} changed, {g} forgotten."
        )),
        Err(e) => ui.error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_agents::memory::Provenance;
    use cloak_reqwest::style::Colors;

    #[test]
    fn lists_files_with_why_and_memory() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("p");
        std::fs::create_dir_all(root.join(".kiro/steering")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("AGENTS.md"), "Use tabs. @docs.md").unwrap();
        std::fs::write(root.join("docs.md"), "Docs").unwrap();
        std::fs::write(root.join("src/AGENTS.md"), "src rules").unwrap();
        std::fs::write(
            root.join(".kiro/steering/api.md"),
            "---\ninclusion: fileMatch\nfileMatchPattern: api/**\n---\nAPI",
        )
        .unwrap();
        std::fs::write(
            root.join(".kiro/steering/release.md"),
            "---\ninclusion: manual\n---\nR",
        )
        .unwrap();
        let mut i = Instructions::load_with(&root, None, None, &[]);
        i.on_path(&root.join("src/main.rs"));
        let mut m = Memory::open(d.path(), "code").unwrap();
        m.note("the user likes short answers", &[], Provenance::User, None)
            .unwrap();
        m.note("from a page", &[], Provenance::Web { url: None }, None)
            .unwrap();
        let entries = m.list();
        let pal = Palette::new(Colors::None, false);
        let rows = render(
            &Facts {
                instructions: &i,
                entries,
                auto: true,
                tools: true,
            },
            &pal,
            100,
        );
        let t = plain(&rows);
        assert!(t.contains("AGENTS.md"), "{t}");
        assert!(t.contains("project · always"), "{t}");
        assert!(
            t.contains("└ docs.md") && t.contains("imported by AGENTS.md"),
            "{t}"
        );
        assert!(
            t.contains("src/AGENTS.md") && t.contains("nested, for src/main.rs"),
            "{t}"
        );
        assert!(
            t.contains("when a file matching api/** is read or edited"),
            "{t}"
        );
        assert!(
            t.contains("with #release in a message, or /rules release"),
            "{t}"
        );
        assert!(t.contains("auto memory: on"), "{t}");
        assert!(t.contains("2 entries"), "{t}");
        assert!(
            t.contains("from a page (from outside: not in the prompt)"),
            "{t}"
        );
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 100));
    }
}
