//! `/spec`: spec-driven work ([`crate::specs`]). `/spec NAME [idea]`
//! drafts requirements, design and tasks one at a time, each shown and
//! approved (or revised, or edited in `$EDITOR`) before the next;
//! `/spec run [NAME] [task N|all]` hands the tasks to subagents and ticks
//! them; `/spec` lists the specs, `/spec show NAME` shows one.

use std::collections::BTreeSet;

use super::{Command, Cx, Flow};
use crate::model::Role;
use crate::session::ago;
use crate::setup::App;
use crate::specs::{self, Approvals, Outcome, Phase, Spec, Status, Step, Tasks, Which};
use crate::ui::dialogs::{ask_text, choose};
use crate::ui::editor::external;
use crate::ui::input::Keys;
use crate::ui::memory::in_editor;
use crate::ui::picker::{Item, List};
use crate::ui::render::Markdown;
use crate::ui::state::{Ui, width};
use crate::ui::text::{St, paint, truncate};
use crate::ui::theme::Palette;
use crate::ui::turn::{self, with_events};

/// `/spec`.
pub const SPEC: Command = Command {
    name: "spec",
    aliases: &["specs"],
    help: "specs: requirements → design → tasks, each approved; then run the tasks",
    args: Some(choices),
    run: |cx, args| Box::pin(run(cx, args)),
};

fn choices(app: &App) -> Vec<(String, String)> {
    let approvals = Approvals::for_app(app);
    let mut v = vec![
        (
            "run".to_string(),
            "run the next task (or task N, or all)".to_string(),
        ),
        ("show".to_string(), "a spec's steps and tasks".to_string()),
    ];
    for s in specs::list(&app.root) {
        let d = approvals
            .status(&s)
            .map(|st| st.describe())
            .unwrap_or_default();
        v.push((s.name, d));
    }
    v
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    match args.first().map(String::as_str) {
        None | Some("list" | "status") => {
            let v = list_lines(&app.root, &Approvals::for_app(app), &ui.pal);
            ui.say(v);
            Flow::Continue
        }
        Some("show") => {
            let Some(name) = args.get(1) else {
                ui.error("/spec show NAME: which spec? (/spec lists them)");
                return Flow::Continue;
            };
            match specs::find(&app.root, name) {
                Some(spec) => match Approvals::for_app(app).status(&spec) {
                    Ok(st) => {
                        let v = show_lines(&app.root, &spec, &st, &ui.pal, width());
                        ui.say(v);
                    }
                    Err(e) => ui.error(&e),
                },
                None => ui.error(&format!(
                    "there's no spec called `{name}`: /spec {name} IDEA starts one"
                )),
            }
            Flow::Continue
        }
        Some("run") => run_tasks(app, ui, keys, &args[1..]).await,
        Some(name) => {
            let idea = args[1..].join(" ");
            flow(app, ui, keys, name, idea.trim()).await
        }
    }
}

// ---------------------------------------------------------------------------
// The guided flow

/// What the user chose at a gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    Approve,
    Revise,
    Edit,
    Later,
}

async fn gate(ui: &mut Ui, keys: &mut Keys, spec: &Spec, phase: Phase) -> Gate {
    let next = match phase {
        Phase::Requirements => "then the design is drafted".to_string(),
        Phase::Design => "then the tasks are drafted".to_string(),
        Phase::Tasks => format!("then /spec run {} runs them", spec.name),
    };
    let editor = if external::command().is_some() {
        format!("open {} in your editor", phase.file())
    } else {
        "set $VISUAL or $EDITOR first".to_string()
    };
    let list = List::new(
        &format!("{} for {}", phase.file(), spec.name),
        vec![
            Item::new("Approve", next),
            Item::new("Revise", "tell the model what to change"),
            Item::new("Edit", editor),
            Item::new(
                "Later",
                format!("keep it as a draft: /spec {} comes back here", spec.name),
            ),
        ],
    );
    match choose(ui, keys, list).await {
        Some(0) => Gate::Approve,
        Some(1) => Gate::Revise,
        Some(2) => Gate::Edit,
        _ => Gate::Later,
    }
}

/// `/spec NAME [idea]`: drafts and approves each step in turn, from the
/// first one that isn't approved.
async fn flow(app: &mut App, ui: &mut Ui, keys: &mut Keys, name: &str, idea: &str) -> Flow {
    let spec = match specs::find_or_new(&app.root, name) {
        Ok(s) => s,
        Err(e) => {
            ui.error(&e);
            return Flow::Continue;
        }
    };
    let approvals = Approvals::for_app(app);
    if !idea.is_empty() {
        app.agent.host.ctx.agents.session().note_user(idea);
        if let Err(e) = approvals.set_idea(&spec, idea) {
            ui.error(&e);
            return Flow::Continue;
        }
    }
    // Whether the current step's file was just shown (drafted, or after
    // an edit): not shown twice.
    let mut shown = false;
    loop {
        let st = match approvals.status(&spec) {
            Ok(s) => s,
            Err(e) => {
                ui.error(&e);
                return Flow::Continue;
            }
        };
        let Some(phase) = st.current() else {
            let (d, n) = st.tasks.unwrap_or((0, 0));
            ui.notice(&format!(
                "The spec {} is approved: requirements, design and tasks ({d}/{n} done). \
                 /spec run {} runs the next task, /spec run {} all the rest.",
                spec.name, spec.name, spec.name
            ));
            return Flow::Continue;
        };
        if let Err(e) = st.gate(phase) {
            // Can't happen (current() is the first not approved), but the
            // gate is the gate.
            ui.error(&e);
            return Flow::Continue;
        }
        let step = st.steps[phase as usize];
        if step == Step::Missing {
            let mut idea = st.idea.clone();
            if phase == Phase::Requirements && idea.trim().is_empty() {
                let Some(i) = ask_text(
                    ui,
                    keys,
                    &format!("What should {} do? (a sentence or two)", spec.name),
                )
                .await
                else {
                    ui.notice("No spec started.");
                    return Flow::Continue;
                };
                app.agent.host.ctx.agents.session().note_user(&i);
                if let Err(e) = approvals.set_idea(&spec, &i) {
                    ui.error(&e);
                    return Flow::Continue;
                }
                idea = i;
            }
            match draft(app, ui, keys, &spec, phase, &idea, None).await {
                Drafted::Ok => shown = true,
                Drafted::Nothing => return Flow::Continue,
                Drafted::Exit => return Flow::Exit,
            }
            continue;
        }
        if !shown {
            if step == Step::Changed {
                ui.warning(&format!(
                    "{} changed since you approved it: look it over again.",
                    phase.file()
                ));
            }
            show_file(ui, &app.root, &spec, phase);
        }
        shown = false;
        match gate(ui, keys, &spec, phase).await {
            Gate::Approve => match approvals.approve(&spec, phase) {
                Ok(()) => ui.print(&[paint(
                    &format!("  ✓ {} approved", phase.file()),
                    St::fg(ui.pal.ok()),
                    &ui.pal,
                )]),
                Err(e) => {
                    ui.error(&e);
                    return Flow::Continue;
                }
            },
            Gate::Revise => {
                let Some(feedback) = ask_text(
                    ui,
                    keys,
                    &format!("What should change in {}?", phase.file()),
                )
                .await
                else {
                    continue;
                };
                app.agent.host.ctx.agents.session().note_user(&feedback);
                let current = spec.read(phase);
                match draft(
                    app,
                    ui,
                    keys,
                    &spec,
                    phase,
                    &st.idea,
                    Some((current.as_deref().unwrap_or(""), &feedback)),
                )
                .await
                {
                    Drafted::Ok => shown = true,
                    Drafted::Nothing => {}
                    Drafted::Exit => return Flow::Exit,
                }
            }
            Gate::Edit => {
                let Some(cmd) = external::command() else {
                    ui.error(external::NO_EDITOR);
                    continue;
                };
                let path = spec.path(phase);
                if let Err(e) = in_editor(ui, |run| external::open(&cmd, &path, |c| run(c))) {
                    ui.error(&e);
                }
            }
            Gate::Later => {
                ui.notice(&format!(
                    "{} kept as a draft in {}: /spec {} carries on from here.",
                    phase.file(),
                    spec.shown(&app.root),
                    spec.name
                ));
                return Flow::Continue;
            }
        }
    }
}

enum Drafted {
    Ok,
    Nothing,
    Exit,
}

/// Has the model draft (or, with `revise` = (draft, feedback), revise)
/// `phase`'s file in plan mode, and writes its reply to the file.
async fn draft(
    app: &mut App,
    ui: &mut Ui,
    keys: &mut Keys,
    spec: &Spec,
    phase: Phase,
    idea: &str,
    revise: Option<(&str, &str)>,
) -> Drafted {
    let agents = specs::agent_names(&app.agent);
    let prompt = specs::draft_prompt(
        &app.root,
        spec,
        phase,
        idea,
        revise.map(|r| r.0),
        revise.map(|r| r.1),
        &agents,
    );
    let t = specs::template(&app.root, phase);
    ui.notice(&format!(
        "{} {} for {} in plan mode (read-only tools){}.",
        if revise.is_some() {
            "Revising"
        } else {
            "Drafting"
        },
        phase.file(),
        spec.name,
        match &t.source {
            Some(p) => format!(
                ", with your template {}",
                crate::instructions::show(&app.root, p)
            ),
            None => String::new(),
        }
    ));
    let before = app.agent.host.mode();
    app.agent.set_mode(crate::permissions::Mode::Plan);
    let exit = turn::turn(app, ui, keys, &prompt).await;
    app.agent.set_mode(before);
    if exit {
        return Drafted::Exit;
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
    let doc = if answer.starts_with("[interrupted") {
        None
    } else {
        specs::extract(&app.agent.host.scrub(&answer))
    };
    let Some(doc) = doc else {
        ui.notice(&format!(
            "No {} this time: the reply had no document in it. /spec {} tries again.",
            phase.file(),
            spec.name
        ));
        return Drafted::Nothing;
    };
    if let Err(e) = spec.write(phase, &doc) {
        ui.error(&e);
        return Drafted::Nothing;
    }
    let _ = app.save();
    ui.notice(&format!(
        "Saved {}/{} ({} lines): approve it, ask for changes, or edit it.",
        spec.shown(&app.root),
        phase.file(),
        doc.lines().count()
    ));
    Drafted::Ok
}

/// A spec's file rendered as Markdown, under a header line.
fn show_file(ui: &mut Ui, root: &std::path::Path, spec: &Spec, phase: Phase) {
    let Some(text) = spec.read(phase) else { return };
    let mut v = vec![paint(
        &format!("  ── {}/{} ", spec.shown(root), phase.file()),
        St::dim(),
        &ui.pal,
    )];
    v.extend(rendered(&text, &ui.pal, width()));
    v.push(String::new());
    ui.print(&v);
}

/// Markdown as terminal lines.
pub fn rendered(text: &str, pal: &Palette, w: usize) -> Vec<String> {
    let mut md = Markdown::new(*pal, w);
    let mut v = md.push(text);
    if !text.ends_with('\n') {
        v.extend(md.push("\n"));
    }
    v.extend(md.finish());
    v
}

// ---------------------------------------------------------------------------
// Running tasks

async fn run_tasks(app: &mut App, ui: &mut Ui, keys: &mut Keys, args: &[String]) -> Flow {
    let (name, which) = match specs::parse_run(args) {
        Ok(v) => v,
        Err(e) => {
            ui.error(&e);
            return Flow::Continue;
        }
    };
    let approvals = Approvals::for_app(app);
    let spec = match specs::resolve(&app.root, &approvals, name.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            ui.error(&e);
            return Flow::Continue;
        }
    };
    let root = app.root.clone();
    // Left out of what runs next: done in this run, or skipped.
    let mut skip: BTreeSet<String> = BTreeSet::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut ran = 0usize;
    loop {
        // Checked before every batch: an approved file changed mid-run
        // stops it.
        let st = match approvals.status(&spec) {
            Ok(s) => s,
            Err(e) => {
                ui.error(&e);
                return Flow::Continue;
            }
        };
        if let Err(e) = st.ready() {
            ui.error(&format!(
                "spec {}: {e}. /spec {} reviews it.",
                spec.name, spec.name
            ));
            return Flow::Continue;
        }
        let Some(text) = spec.read(Phase::Tasks) else {
            return Flow::Continue;
        };
        let tasks = Tasks::parse(&text);
        let batches = match tasks.select(&which, &skip) {
            Ok(b) => b,
            Err(e) => {
                ui.error(&e);
                return Flow::Continue;
            }
        };
        let Some(batch) = batches.into_iter().next() else {
            let (d, n) = tasks.progress();
            let mut msg = if ran == 0 {
                format!("Nothing to run in {}: tasks {d}/{n} done.", spec.name)
            } else {
                format!("{}: tasks {d}/{n} done.", spec.name)
            };
            if !skipped.is_empty() {
                msg.push_str(&format!(" Skipped: {}.", skipped.join(", ")));
            }
            if d < n && ran == 0 && which != Which::All {
                msg.push_str(" Optional tasks run when named: /spec run NAME task N.");
            }
            ui.notice(&msg);
            return Flow::Continue;
        };
        let mut head = Vec::new();
        for &i in &batch {
            let t = &tasks.items[i];
            let agent = t.agent.as_deref().unwrap_or(specs::DEFAULT_AGENT);
            head.push(format!(
                "  {} {}",
                paint("▶", St::fg(ui.pal.accent()), &ui.pal),
                paint(
                    &format!(
                        "task {}{}",
                        truncate(&t.label(), width().saturating_sub(30).max(20)),
                        if agent == specs::DEFAULT_AGENT {
                            String::new()
                        } else {
                            format!(" · {agent}")
                        }
                    ),
                    St::PLAIN.bold(),
                    &ui.pal
                )
            ));
        }
        if batch.len() > 1 {
            head.push(paint(
                "    (at the same time: marked [P])",
                St::dim(),
                &ui.pal,
            ));
        }
        ui.print(&head);
        let label = format!("{} · task {}", spec.name, tasks.items[batch[0]].id);
        let r = {
            let agent = &app.agent;
            let (root, spec, tasks, batch) = (&root, &spec, &tasks, &batch);
            with_events(ui, keys, &label, move |tx, cancel| async move {
                specs::run_batch(agent, root, spec, tasks, batch, &tx, &cancel).await
            })
            .await
        };
        // The model hears what was run, with your next message (not the
        // reports: they may carry text from outside).
        for o in &r.out {
            app.agent.notes.push(format!(
                "The user ran task {} of the spec `{}` ({}) in a {} subagent: {}.",
                o.label,
                spec.name,
                spec.shown(&root),
                o.agent,
                if o.ok {
                    "done, ticked in tasks.md"
                } else {
                    "it failed"
                },
            ));
        }
        if let Err(e) = app.save() {
            ui.error(&e);
        }
        ran += r.out.len();
        // Done ones aren't picked again (a task named by number is run
        // even when ticked).
        skip.extend(r.out.iter().filter(|o| o.ok).map(|o| o.id.clone()));
        let after = spec
            .read(Phase::Tasks)
            .map(|t| Tasks::parse(&t).progress())
            .unwrap_or((0, 0));
        let v = outcome_lines(&r.out, after, &ui.pal);
        ui.print(&v);
        if r.exit {
            return Flow::Exit;
        }
        if r.stopped {
            ui.notice(&format!(
                "Stopped. /spec run {} carries on; /rewind undoes the task's changes.",
                spec.name
            ));
            return Flow::Continue;
        }
        let bad: Vec<&Outcome> = r.out.iter().filter(|o| !o.ok).collect();
        if !bad.is_empty() {
            for o in &bad {
                let mut v = vec![paint(
                    &format!("  ✗ task {} failed. The agent's report:", o.id),
                    St::fg(ui.pal.error()),
                    &ui.pal,
                )];
                // Without the run's line ([explore agent: 3 tool calls, …]),
                // shown above.
                let mut lines: Vec<&str> = o.report.trim_end().lines().collect();
                if lines
                    .last()
                    .is_some_and(|l| l.starts_with('[') && l.ends_with(']'))
                {
                    lines.pop();
                }
                let report = lines.into_iter().take(30).collect::<Vec<_>>().join("\n");
                v.extend(
                    rendered(&report, &ui.pal, width().saturating_sub(4))
                        .into_iter()
                        .map(|l| format!("    {l}")),
                );
                ui.print(&v);
            }
            let list = List::new(
                "A task failed: the run stopped",
                vec![
                    Item::new("Retry", "run it again"),
                    Item::new("Skip", "leave it unticked and go on"),
                    Item::new(
                        "Stop",
                        "fix it yourself or with the model; /rewind undoes the task",
                    ),
                ],
            );
            match choose(ui, keys, list).await {
                Some(0) => continue,
                Some(1) => {
                    skip.extend(bad.iter().map(|o| o.id.clone()));
                    skipped.extend(bad.iter().map(|o| o.id.clone()));
                    continue;
                }
                _ => {
                    ui.notice(&format!(
                        "Stopped at task {}. /spec run {} carries on when it's fixed.",
                        bad[0].id, spec.name
                    ));
                    return Flow::Continue;
                }
            }
        }
        if which == Which::Next {
            return Flow::Continue;
        }
    }
}

/// What came of a batch, and the progress after it.
fn outcome_lines(out: &[Outcome], (d, n): (usize, usize), pal: &Palette) -> Vec<String> {
    let mut v = Vec::new();
    for o in out {
        let (mark, st) = if o.ok {
            ("✓", St::fg(pal.ok()))
        } else {
            ("✗", St::fg(pal.error()))
        };
        v.push(format!(
            "  {} {}",
            paint(mark, st, pal),
            paint(&format!("task {}", o.label), St::PLAIN, pal)
        ));
    }
    v.push(format!("    {}", progress(d, n, pal)));
    v.push(String::new());
    v
}

// ---------------------------------------------------------------------------
// Lists

/// `tasks 4/11 ████░░░░░░`.
pub fn progress(d: usize, n: usize, pal: &Palette) -> String {
    const W: usize = 12;
    let full = (d * W).checked_div(n).unwrap_or(0).min(W);
    format!(
        "{} {}{}",
        paint(&format!("tasks {d}/{n}"), St::dim(), pal),
        paint(&"█".repeat(full), St::fg(pal.ok()), pal),
        paint(&"░".repeat(W - full), St::dim(), pal)
    )
}

/// `/spec`: each spec, where it stands, and where it is.
pub fn list_lines(root: &std::path::Path, approvals: &Approvals, pal: &Palette) -> Vec<String> {
    let all = specs::list(root);
    if all.is_empty() {
        return vec![
            "No specs yet. /spec NAME IDEA starts one: the model drafts requirements, design \
             and tasks, and you approve each."
                .into(),
            format!(
                "They go in {}/NAME (Kiro's {} are read too).",
                specs::DIR,
                specs::KIRO_DIR
            ),
        ];
    }
    let nw = all
        .iter()
        .map(|s| s.name.chars().count())
        .max()
        .unwrap_or(0);
    let mut v = Vec::new();
    for s in &all {
        let st = approvals.status(s);
        let what = match &st {
            Ok(st) => match (st.current(), st.tasks) {
                (None, Some((d, n))) => progress(d, n, pal),
                _ => {
                    let d = st.describe();
                    let style = if st.steps.contains(&Step::Changed) {
                        St::fg(pal.warn())
                    } else {
                        St::PLAIN
                    };
                    paint(&d, style, pal)
                }
            },
            Err(e) => paint(e, St::fg(pal.error()), pal),
        };
        v.push(format!(
            "{}  {what}  {}",
            paint(&format!("{:nw$}", s.name), St::PLAIN.bold(), pal),
            paint(&s.shown(root), St::dim(), pal)
        ));
    }
    v.push(paint(
        "/spec NAME carries one on · /spec show NAME · /spec run NAME [task N|all]",
        St::dim(),
        pal,
    ));
    v
}

/// `/spec show NAME`: its three steps and its tasks.
pub fn show_lines(
    root: &std::path::Path,
    spec: &Spec,
    st: &Status,
    pal: &Palette,
    w: usize,
) -> Vec<String> {
    let mut v = vec![format!(
        "{}  {}",
        paint(&spec.name, St::PLAIN.bold(), pal),
        paint(&spec.shown(root), St::dim(), pal)
    )];
    if !st.idea.is_empty() {
        v.push(paint(
            &truncate(&st.idea, w.saturating_sub(4)),
            St::dim(),
            pal,
        ));
    }
    for p in Phase::ALL {
        let i = p as usize;
        let (mark, style, what) = match st.steps[i] {
            Step::Approved => (
                "✓",
                St::fg(pal.ok()),
                format!("approved {}", st.at[i].map(ago).unwrap_or_default()),
            ),
            Step::Draft => (
                "●",
                St::fg(pal.accent()),
                "draft, waiting for approval".into(),
            ),
            Step::Changed => (
                "!",
                St::fg(pal.warn()),
                "changed since you approved it".into(),
            ),
            Step::Missing => ("·", St::dim(), "not written yet".into()),
        };
        v.push(format!(
            "{} {:16} {}",
            paint(mark, style, pal),
            p.file(),
            paint(&what, St::dim(), pal)
        ));
    }
    if let Some(text) = spec.read(Phase::Tasks) {
        let tasks = Tasks::parse(&text);
        let (d, n) = tasks.progress();
        v.push(String::new());
        v.push(progress(d, n, pal));
        v.extend(task_rows(&tasks, pal, w));
    }
    v.push(String::new());
    v.push(paint(
        &match st.current() {
            Some(p) => format!("/spec {} continues with {}", spec.name, p.file()),
            None => format!("/spec run {} runs the next task", spec.name),
        },
        St::dim(),
        pal,
    ));
    v
}

/// The checklist: ticked or not, indented by level, with the agent and
/// `[P]`.
pub fn task_rows(tasks: &Tasks, pal: &Palette, w: usize) -> Vec<String> {
    let mut v = Vec::new();
    for t in &tasks.items {
        let mut depth = 0;
        let mut p = t.parent;
        while let Some(j) = p {
            depth += 1;
            p = tasks.items[j].parent;
        }
        let (mark, style) = if t.done {
            ("✓", St::fg(pal.ok()))
        } else {
            ("○", St::dim())
        };
        let mut extra = Vec::new();
        if let Some(a) = &t.agent {
            extra.push(a.clone());
        }
        if t.parallel {
            extra.push("[P]".into());
        }
        if t.optional {
            extra.push("optional".into());
        }
        if !t.requirements.is_empty() {
            extra.push(format!("req {}", t.requirements.join(", ")));
        }
        let lead = "  ".repeat(depth);
        let title = truncate(&t.label(), w.saturating_sub(6 + lead.len()).max(10));
        v.push(format!(
            "{lead}{} {}{}",
            paint(mark, style, pal),
            if t.done {
                paint(&title, St::dim(), pal)
            } else {
                title
            },
            if extra.is_empty() {
                String::new()
            } else {
                paint(&format!(" · {}", extra.join(" · ")), St::dim(), pal)
            }
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    #[test]
    fn lists_and_shows_specs() {
        let d = tempfile::tempdir().unwrap();
        let pal = Palette::new(Colors::None, false);
        let a = Approvals::new(None, d.path());
        assert!(list_lines(d.path(), &a, &pal)[0].starts_with("No specs yet"));
        let spec = specs::find_or_new(d.path(), "login").unwrap();
        spec.write(Phase::Requirements, "# Requirements\n\nx")
            .unwrap();
        let v = list_lines(d.path(), &a, &pal);
        assert!(
            v[0].starts_with("login  requirements: waiting for approval  .cloak/specs/login"),
            "{v:?}"
        );
        a.approve(&spec, Phase::Requirements).unwrap();
        spec.write(Phase::Design, "# Design").unwrap();
        a.approve(&spec, Phase::Design).unwrap();
        spec.write(
            Phase::Tasks,
            "# Tasks\n\n- [x] 1. One\n- [ ] 2. Two [P]\n  - agent: reviewer\n",
        )
        .unwrap();
        a.approve(&spec, Phase::Tasks).unwrap();
        let v = list_lines(d.path(), &a, &pal);
        assert!(v[0].contains("tasks 1/2 ██████░░░░░░"), "{v:?}");
        let st = a.status(&spec).unwrap();
        let v = show_lines(d.path(), &spec, &st, &pal, 80);
        let t = v.join("\n");
        assert!(t.contains("✓ requirements.md  approved just now"), "{t}");
        assert!(t.contains("✓ 1. One"), "{t}");
        assert!(t.contains("○ 2. Two · reviewer · [P]"), "{t}");
        assert!(t.ends_with("/spec run login runs the next task"), "{t}");
    }
}
