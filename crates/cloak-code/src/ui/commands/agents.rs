//! `/agents`: the subagents there are and the ones running. With no
//! words, the list of this session's agents and background commands
//! under the prompt, with the keys on it (enter watches one live, `s`
//! stops, `b` sends a foreground one to the background). `manage` is a
//! picker: stop a running one, see one's details, or make a new one.
//! `list`, `show NAME`, `new NAME [user]`, `edit NAME`, `running` and
//! `cancel [ID]` do the same by name.

use std::path::Path;
use std::sync::Arc;

use super::{Command, Cx, Flow};
use crate::agents_def::{self, AgentDef, ModelChoice, RouteChoice, Source};
use crate::setup::App;
use crate::subagent::{Hub, child_tools};
use crate::ui::agents_view;
use crate::ui::dialogs::{ask_text, choose, confirm};
use crate::ui::picker::{Item, List};
use crate::ui::spinner::elapsed;
use crate::ui::state::Ui;
use crate::ui::text::{St, paint};

/// `/agents`.
pub const AGENTS: Command = Command {
    name: "agents",
    aliases: &["subagents"],
    help: "subagents and background commands: watch, stop, background; manage, new, edit",
    args: Some(choices),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn choices(app: &App) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = [
        ("manage", "pick one: details, edit, stop, or a new one"),
        ("list", "the agents there are"),
        ("running", "the ones running, to stop one"),
        ("new", "make one: /agents new NAME [user]"),
        ("edit", "change one in your editor: /agents edit NAME"),
        ("show", "one's details: /agents show NAME"),
        ("cancel", "stop one: /agents cancel ID"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    if let Some(h) = agents_view::hub(&app.agent.host) {
        for d in h.defs() {
            v.push((d.name.clone(), crate::tools::one_line(&d.description, 60)));
        }
    }
    v
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let Some(hub) = agents_view::hub(&app.agent.host) else {
        ui.error("this session has no subagents");
        return Flow::Continue;
    };
    let arg = |i: usize| args.get(i).map(String::as_str);
    match arg(0) {
        // The list with the keys on it (when there's anything in it).
        None if ui.plain() => {
            let v = list(app, &hub, ui);
            ui.say(v);
            return Flow::Continue;
        }
        None if !agents_view::items(&ui.host, true, std::time::Instant::now()).is_empty() => {
            agents_view::open(ui, true);
            return Flow::Continue;
        }
        None | Some("manage") | Some("pick") => {}
        Some("list") => {
            let v = list(app, &hub, ui);
            ui.say(v);
            return Flow::Continue;
        }
        Some("show") => {
            match (
                arg(1).and_then(|n| hub.def(n)),
                arg(1).and_then(|n| hub.transcript(n)),
            ) {
                (_, Some(t)) => ui.say(agents_view::transcript(&t)),
                (Some(d), _) => {
                    let v = details(app, &d);
                    ui.say(v);
                }
                _ => ui.error(
                    "which agent? /agents show NAME, or a finished run's ID (/agents list names \
                     them)",
                ),
            }
            return Flow::Continue;
        }
        Some("new") => {
            let name = match arg(1) {
                Some(n) => n.to_string(),
                None => match ask_text(ui, keys, "The new agent's name").await {
                    Some(n) => n,
                    None => return Flow::Continue,
                },
            };
            create(ui, &hub, &name, arg(2) != Some("user"));
            return Flow::Continue;
        }
        Some("edit") => {
            match arg(1).and_then(|n| hub.def(n)) {
                Some(d) => edit(ui, &hub, &d),
                None => ui.error("which agent? /agents edit NAME"),
            }
            return Flow::Continue;
        }
        Some("cancel") | Some("stop") => {
            match arg(1) {
                Some(id) => stop(ui, &hub, id),
                None => running(ui, keys, &hub).await,
            }
            return Flow::Continue;
        }
        Some("running") => {
            running(ui, keys, &hub).await;
            return Flow::Continue;
        }
        Some(name) => {
            if let Some(t) = hub.transcript(name) {
                ui.say(agents_view::transcript(&t));
                return Flow::Continue;
            }
            match hub.def(name) {
                Some(d) => {
                    let v = details(app, &d);
                    ui.say(v);
                }
                None => ui.error(&format!(
                    "there's no agent `{name}`: /agents list names them, /agents new {name} makes it"
                )),
            }
            return Flow::Continue;
        }
    }

    // The picker: running ones first (to stop), then the agents, then a
    // new one, then the finished runs (newest first).
    let live = hub.running();
    let defs = hub.defs();
    let mut done = hub.transcripts();
    done.reverse();
    let mut items: Vec<Item> = live
        .iter()
        .map(|s| {
            Item::new(
                format!(
                    "■ stop {}({})",
                    s.agent,
                    crate::tools::one_line(&s.description, 30)
                ),
                format!(
                    "{}running {} · {} tools",
                    if s.background { "background · " } else { "" },
                    elapsed(s.elapsed()),
                    s.calls.len()
                ),
            )
        })
        .collect();
    for d in &defs {
        let mut it = Item::new(
            d.name.clone(),
            format!(
                "{} · {}",
                d.source.label(),
                crate::tools::one_line(&d.description, 80)
            ),
        );
        it.preview = details(app, d);
        items.push(it);
    }
    items.push(Item::new(
        "+ new agent",
        "make one from a template, in your editor",
    ));
    let first_done = items.len();
    for t in &done {
        let s = &t.status;
        let mut it = Item::new(
            format!(
                "{} {}({})",
                match s.phase {
                    crate::subagent::Phase::Done => "✓",
                    _ => "✗",
                },
                s.agent,
                crate::tools::one_line(&s.description, 30)
            ),
            format!(
                "finished · {} · {} tool{} · {} tokens",
                s.id,
                s.calls.len(),
                if s.calls.len() == 1 { "" } else { "s" },
                agents_view::tokens(s.tokens())
            ),
        );
        it.preview = agents_view::transcript(t).into_iter().take(8).collect();
        items.push(it);
    }
    let Some(i) = choose(ui, keys, List::new("Subagents", items)).await else {
        return Flow::Continue;
    };
    if i >= first_done {
        ui.say(agents_view::transcript(&done[i - first_done]));
    } else if i < live.len() {
        stop(ui, &hub, &live[i].id);
    } else if let Some(d) = defs.get(i - live.len()) {
        let v = details(app, d);
        ui.say(v);
        let q = match d.source {
            Source::BuiltIn => format!("Copy {} to .cloak/agents to change it?", d.name),
            _ => format!("Edit {} in your editor?", d.name),
        };
        if confirm(ui, keys, vec![q]).await {
            edit(ui, &hub, d);
        }
    } else if let Some(name) = ask_text(ui, keys, "The new agent's name").await {
        create(ui, &hub, &name, true);
    }
    Flow::Continue
}

/// Every agent, a line each, and the running ones.
fn list(app: &App, hub: &Hub, ui: &Ui) -> Vec<String> {
    let pal = ui.pal;
    let defs = hub.defs();
    let w = defs.iter().map(|d| d.name.len()).max().unwrap_or(0);
    let mut v: Vec<String> = defs
        .iter()
        .map(|d| {
            let mut line = format!(
                "{}  {}",
                paint(&format!("{:w$}", d.name), St::PLAIN.bold(), &pal),
                paint(
                    &format!(
                        "{} · {}",
                        d.source.label(),
                        crate::tools::one_line(&d.description, 70)
                    ),
                    St::dim(),
                    &pal
                )
            );
            if let Some(p) = &d.problem {
                line.push_str(&paint(&format!("  ✗ {p}"), St::fg(pal.error()), &pal));
            }
            line
        })
        .collect();
    let live = hub.running();
    if !live.is_empty() {
        v.push(String::new());
        v.push("Running:".into());
        for s in live {
            v.push(format!(
                "  {}  {}({}) · {} · {} tools{}",
                s.id,
                s.agent,
                s.description,
                elapsed(s.elapsed()),
                s.calls.len(),
                if s.background { " · background" } else { "" }
            ));
        }
    }
    let done = hub.history();
    if !done.is_empty() {
        let tokens: u64 = done.iter().map(|s| s.tokens()).sum();
        v.push(String::new());
        v.push(paint(
            &format!(
                "{} finished this session · {} tokens (/agents show ID for one's run):",
                done.len(),
                agents_view::tokens(tokens)
            ),
            St::dim(),
            &pal,
        ));
        for s in done.iter().rev().take(10) {
            v.push(format!(
                "  {}  {}({}) · {} tools",
                s.id,
                s.agent,
                crate::tools::one_line(&s.description, 40),
                s.calls.len()
            ));
        }
    }
    v.push(String::new());
    v.push(paint(
        &format!(
            "Up to {} run at once. /agents new NAME makes one; the model starts them with its \
             task tool.",
            hub.max_parallel
        ),
        St::dim(),
        &pal,
    ));
    let _ = app;
    v
}

/// One agent's details: what it can use, which model and route.
/// `text` in lines of at most `cols` characters, broken at spaces.
fn words(text: &str, cols: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + w.chars().count() > cols {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    if !line.is_empty() || out.is_empty() {
        out.push(line);
    }
    out
}

fn details(app: &App, d: &AgentDef) -> Vec<String> {
    let host = &app.agent.host;
    let local_only = d.route == RouteChoice::Local;
    let tools = child_tools(&host.registry, d, local_only).names();
    let mut v = vec![format!("{} · {}", d.name, d.source.label())];
    v.extend(words(
        &crate::tools::one_line(&d.description, 300),
        crate::ui::state::width().saturating_sub(4).max(20),
    ));
    v.extend([
        format!(
            "tools: {}",
            if tools.is_empty() {
                "none of the session's".to_string()
            } else {
                tools.join(", ")
            }
        ),
        format!(
            "model: {}",
            match &d.model {
                ModelChoice::Inherit => "the session's".to_string(),
                ModelChoice::PreferLocal =>
                    "a local model if one answers, else the session's".into(),
                ModelChoice::Named { provider, model } => match model {
                    Some(m) => format!("{provider}/{m}"),
                    None => provider.clone(),
                },
            }
        ),
        format!(
            "route: {}",
            match &d.route {
                RouteChoice::Inherit => "the session's".to_string(),
                RouteChoice::Local => "local: nothing it does leaves this machine".into(),
                RouteChoice::Cloud(r) => r.name(),
            }
        ),
        format!(
            "mode: {}",
            match d.mode {
                Some(m) => format!("{} (or stricter, if the session is)", m.name()),
                None => "the session's".into(),
            }
        ),
    ]);
    if let Some(p) = d.source.path() {
        v.push(format!("file: {}", p.display()));
    }
    for n in &d.notes {
        v.push(format!("note: {n}"));
    }
    if let Some(p) = &d.problem {
        v.push(format!("✗ it can't start: {p}"));
    }
    v
}

/// Stops a running one.
fn stop(ui: &mut Ui, hub: &Hub, id: &str) {
    if hub.cancel(id) {
        ui.say(vec![format!("Stopping {id}.")]);
    } else {
        ui.error(&format!("no subagent {id} is running (/agents running)"));
    }
}

/// Picks a running one to stop.
async fn running(ui: &mut Ui, keys: &mut crate::ui::input::Keys, hub: &Hub) {
    let live = hub.running();
    if live.is_empty() {
        ui.say(vec!["No subagent is running.".into()]);
        return;
    }
    let items = live
        .iter()
        .map(|s| {
            Item::new(
                format!(
                    "{}({})",
                    s.agent,
                    crate::tools::one_line(&s.description, 40)
                ),
                format!(
                    "{} · {} · {} tools{}",
                    s.id,
                    elapsed(s.elapsed()),
                    s.calls.len(),
                    if s.background { " · background" } else { "" }
                ),
            )
        })
        .collect();
    if let Some(i) = choose(ui, keys, List::new("Stop which subagent?", items)).await {
        stop(ui, hub, &live[i].id);
    }
}

/// Makes a new agent's file from the template and opens it.
fn create(ui: &mut Ui, hub: &Arc<Hub>, name: &str, project: bool) {
    let name = name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        ui.error("an agent's name is letters, digits, - and _");
        return;
    }
    let Some(path) = hub.new_file(name, project) else {
        ui.error("there's no folder for agents here");
        return;
    };
    if path.exists() {
        ui.error(&format!(
            "{} exists: /agents edit {name} changes it",
            path.display()
        ));
        return;
    }
    if let Err(e) = write(&path, &agents_def::template(name)) {
        ui.error(&e);
        return;
    }
    open(ui, hub, &path);
}

/// Opens an agent's file (a built-in one is copied to the project first).
fn edit(ui: &mut Ui, hub: &Arc<Hub>, d: &AgentDef) {
    let path = match d.source.path() {
        Some(p) => p.to_path_buf(),
        None => {
            let Some(p) = hub.new_file(&d.name, true) else {
                ui.error("there's no folder for agents here");
                return;
            };
            let text = format!(
                "---\nname: {}\ndescription: {}\ntools: {}\n---\n{}\n",
                d.name,
                d.description,
                d.tools.as_deref().map(|t| t.join(", ")).unwrap_or_default(),
                d.prompt
            )
            .replace("tools: \n", "");
            if let Err(e) = write(&p, &text) {
                ui.error(&e);
                return;
            }
            p
        }
    };
    open(ui, hub, &path);
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Runs `$VISUAL` or `$EDITOR` on `path`, then reads the agents again.
fn open(ui: &mut Ui, hub: &Hub, path: &Path) {
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .ok()
        .filter(|e| !e.trim().is_empty());
    let Some(editor) = editor else {
        hub.reload();
        ui.say(vec![format!(
            "Wrote {}: edit it, and it's read again the next time an agent starts (set $EDITOR \
             to open it from here).",
            path.display()
        )]);
        return;
    };
    let mut words = editor.split_whitespace();
    let program = words.next().unwrap_or("vi").to_string();
    let rest: Vec<String> = words.map(str::to_string).collect();
    ui.screen.take_down();
    let run = || {
        std::process::Command::new(&program)
            .args(&rest)
            .arg(path)
            .status()
    };
    let status = tokio::task::block_in_place(|| match &ui.guard {
        Some(g) => g.outside(run),
        None => run(),
    });
    ui.screen.forget();
    hub.reload();
    match status {
        Ok(s) if s.success() => ui.say(vec![format!("Saved {}.", path.display())]),
        Ok(s) => ui.error(&format!("{program} exited with {s}")),
        Err(e) => ui.error(&format!("{program}: {e}")),
    }
}
