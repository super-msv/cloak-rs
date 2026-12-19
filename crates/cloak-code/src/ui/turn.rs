//! A turn: the agent runs while its events are shown and the keyboard
//! stays live (type ahead, answer a permission question, esc to stop).
//! Also `!command`, and [`Ui::while_busy`] for anything else that runs
//! with a spinner.

use std::future::Future;
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use serde_json::json;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;

use crate::agent::{Answer, UiEvent};
use crate::setup::App;
use crate::tools::interact::Reply;

use super::actions;
use super::agents_view;
use super::editor::{self, Input};
use super::events::{answer_ask, show, tool_header, tool_result};
use super::input::{In, Keys};
use super::picker::Step;
use super::question;
use super::spinner::Spinner;
use super::state::{Last, Overlay, Ui, width};
use super::text::{St, paint};
use super::usage::{self, TurnSummary};

impl Ui {
    /// Runs `fut` with a spinner saying `label`, redrawn as it turns.
    pub async fn while_busy<T>(&mut self, label: &str, fut: impl Future<Output = T>) -> T {
        self.busy(label);
        self.in_turn = true;
        let out = {
            tokio::pin!(fut);
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    o = &mut fut => break o,
                    _ = tick.tick() => self.frame(),
                }
            }
        };
        self.in_turn = false;
        self.spinner = None;
        out
    }
}

/// Runs one turn, showing it. Returns true to leave.
pub async fn turn(app: &mut App, ui: &mut Ui, keys: &mut Keys, text: &str) -> bool {
    turn_with(app, ui, keys, text, Vec::new()).await
}

/// [`turn`], with images after the text.
pub async fn turn_with(
    app: &mut App,
    ui: &mut Ui,
    keys: &mut Keys,
    text: &str,
    images: Vec<crate::images::Image>,
) -> bool {
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    ui.busy(super::spinner::WORKING);
    ui.last = Last::Nothing;
    ui.in_turn = true;
    ui.stats.begin_turn();
    ui.stats.turn_redactions_start = app.agent.host.redactions();
    ui.stats.turn_traffic_start = app.agent.host.ctx.agents.session().traffic();
    let mode_before = app.agent.host.mode();
    let mut exit = false;
    crate::checkpoint::begin(&app.agent, text);
    // Background agents' questions come up mid-turn too.
    let mut sink = ui.agents.sink.take();
    {
        let fut = app.agent.turn_with(text, images, &tx, &cancel);
        tokio::pin!(fut);
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = &mut fut => break,
                Some(ev) = rx.recv() => show(ui, ev),
                Some(ev) = agents_view::next_question(&mut sink) => show(ui, ev),
                inp = keys.next() => {
                    if turn_input(ui, inp, &cancel) {
                        exit = true;
                    }
                }
                _ = tick.tick() => agents_view::announce(ui),
            }
            ui.frame();
        }
    }
    ui.agents.sink = sink;
    drop(tx);
    while let Ok(ev) = rx.try_recv() {
        show(ui, ev);
    }
    // A question still waited for is a background agent's: it stays up
    // (the turn's own are over with the turn).
    match std::mem::replace(&mut ui.overlay, Overlay::None) {
        Overlay::Ask(ask, p) if !ask.reply.is_closed() => ui.overlay = Overlay::Ask(ask, p),
        Overlay::Ask(ask, _) => {
            let _ = ask.reply.send(Answer::No(None));
        }
        Overlay::Question(q, _) => {
            let _ = q.reply.send(Reply::Dismissed);
        }
        Overlay::None => {}
    }
    // Sent mid-turn but not read (the turn ended first): sent next, or
    // back to edit if the turn was stopped.
    let unread = app.agent.host.take_unread();
    if cancel.is_cancelled() {
        ui.queued.splice(0..0, unread);
        back_to_editor(ui);
    } else {
        ui.queued.splice(0..0, unread);
    }
    ui.asks.retain(|a| !a.reply.is_closed());
    if matches!(ui.overlay, Overlay::None) && !ui.asks.is_empty() {
        let next = ui.asks.remove(0);
        show(ui, UiEvent::Ask(next));
    }
    ui.flush_text();
    ui.flush_tool_header();
    ui.spinner = None;
    ui.in_turn = false;
    ui.running.clear();
    // Notify (if you aren't looking) before the turn's clock stops.
    let answer = app
        .agent
        .session
        .messages
        .last()
        .filter(|m| m.role == crate::model::Role::Assistant)
        .map(|m| m.text())
        .unwrap_or_default();
    // (Not when you stopped it: you're there.)
    if !cancel.is_cancelled() {
        super::notify::turn_done(ui, &answer);
    }
    ui.stats.end_turn();
    let summary = turn_summary(app, ui);
    let line = summary.line(&ui.pal, width());
    if ui.last != Last::Nothing {
        ui.print(&[String::new()]);
    }
    ui.print(&[line, String::new()]);
    super::memory::after_turn(app, ui);
    // Shift+tab during the turn: tell the model now.
    let mode = app.agent.host.mode();
    if mode != mode_before {
        app.agent.set_mode(mode);
    }
    exit
}

/// What the line after the turn says, from the numbers kept during it.
pub fn turn_summary(app: &App, ui: &Ui) -> TurnSummary {
    let s = &ui.stats;
    let usage = s.turn_usage();
    let local = ui.facts.local();
    let cost = if local {
        None
    } else {
        crate::model::prices::cost(&ui.facts.price_api, &ui.facts.model, &usage)
    };
    TurnSummary {
        stop: s.stop.clone(),
        took: s.turn_took.unwrap_or_default(),
        tools: s.tools.len(),
        usage,
        cost,
        reported: s.turn_cost,
        route: app.route.clone(),
        route_warn: app.tone == crate::net::Tone::Warning,
        sent: usage::sent_between(
            &s.turn_traffic_start,
            &app.agent.host.ctx.agents.session().traffic(),
        ),
        redactions: app
            .agent
            .host
            .redactions()
            .saturating_sub(s.turn_redactions_start),
    }
}

/// Esc stopped the turn: the queued messages come back into the editor
/// (before anything typed), to be redirected or dropped.
pub fn back_to_editor(ui: &mut Ui) {
    if ui.queued.is_empty() {
        return;
    }
    let mut parts = std::mem::take(&mut ui.queued);
    let typed = ui.editor.expanded();
    if !typed.trim().is_empty() {
        parts.push(typed);
    }
    ui.editor.set(&parts.join("\n"));
    ui.editor.hint = Some("Stopped: your queued messages are back here to edit".into());
}

/// A typed answer to the permission question (a dumb terminal): `y`;
/// `a`, `p`, `u` for don't ask again this session, project, or anywhere
/// (when `rule` can be added); for a connection (`host`) `s` for the
/// session and `a` for always; anything else is no (and why).
pub fn plain_answer(host: bool, rule: bool, line: &str) -> Answer {
    use crate::permissions::Scope;
    match (line.trim(), host) {
        ("y" | "Y" | "yes" | "1", _) => Answer::Yes,
        ("s" | "S" | "session" | "2", true) => Answer::Always(Scope::Session),
        ("a" | "A" | "always" | "3", true) => Answer::Always(Scope::User),
        ("a" | "A" | "always" | "2", false) if rule => Answer::Always(Scope::Session),
        ("p" | "P" | "project" | "3", false) if rule => Answer::Always(Scope::Project),
        ("u" | "U" | "you" | "4", false) if rule => Answer::Always(Scope::User),
        ("" | "n" | "N" | "no", _) => Answer::No(None),
        (_, true) => Answer::No(None),
        (why, false) => Answer::No(Some(why.trim_start_matches(['n', ':', ' ']).to_string())),
    }
}

/// A key between turns while a background agent's question is up: it
/// goes to the question (esc answers no; nothing else stops).
pub(super) fn idle_input(ui: &mut Ui, inp: In) {
    let spinner = ui.spinner.take();
    turn_input(ui, inp, &CancellationToken::new());
    ui.spinner = spinner;
}

/// A key (or line) while the model works. Returns true to leave.
fn turn_input(ui: &mut Ui, inp: In, cancel: &CancellationToken) -> bool {
    let stop = |ui: &mut Ui| {
        if !cancel.is_cancelled() {
            cancel.cancel();
            ui.spinner = Some(Spinner::new("Stopping…"));
        }
    };
    match inp {
        In::Eof => {
            stop(ui);
            return true;
        }
        In::CtrlC => {
            if cancel.is_cancelled() {
                return true;
            }
            stop(ui);
        }
        In::Line(l) => {
            if let Overlay::Question(q, _) = &ui.overlay {
                let r = question::plain_answer(q, &l);
                question::answer(ui, r);
            } else if let Overlay::Ask(ask, _) = &ui.overlay {
                let answer = plain_answer(
                    ask.host.is_some() || ask.egress.is_some(),
                    !ask.rule.is_empty(),
                    &l,
                );
                answer_ask(ui, answer);
            } else if !l.trim().is_empty() {
                ui.queued.push(l);
            }
        }
        In::Ev(Event::Paste(p)) => match &mut ui.overlay {
            Overlay::Ask(_, picker) => picker.paste(&p),
            Overlay::Question(_, c) => c.paste(&p),
            _ => {
                if !super::images::paste(ui, &p) {
                    ui.editor.paste(&p);
                }
            }
        },
        In::NoClipboard => {
            super::images::on_input(ui, &In::NoClipboard);
        }
        In::Ev(Event::Key(k)) if k.kind != KeyEventKind::Release => {
            if let Overlay::Ask(_, picker) = &mut ui.overlay {
                ui.viewer = None;
                match picker.key(&k) {
                    Step::Stay => {}
                    Step::Done(a) => answer_ask(ui, a),
                    Step::Cancel => {
                        answer_ask(ui, Answer::No(None));
                        stop(ui);
                    }
                }
                return false;
            }
            if let Overlay::Question(_, c) = &mut ui.overlay {
                ui.viewer = None;
                match c.key(&k) {
                    Step::Stay => {}
                    Step::Done(r) => question::answer(ui, r),
                    Step::Cancel => {
                        question::answer(ui, Reply::Dismissed);
                        stop(ui);
                    }
                }
                return false;
            }
            if agents_view::key(ui, &k) || super::viewer::key(ui, &k) {
                return false;
            }
            // Ctrl+b: the foreground agents and commands to the background
            // (else it's the editor's character left).
            if k.code == KeyCode::Char('b')
                && k.modifiers.contains(KeyModifiers::CONTROL)
                && agents_view::can_background(&ui.host)
            {
                let n = agents_view::background_now(&ui.host);
                ui.editor.hint = Some(format!(
                    "Sent {n} to the background: ↓ on an empty prompt shows {}",
                    if n == 1 { "it" } else { "them" }
                ));
                return false;
            }
            let ctrl_c =
                k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
            if ctrl_c && ui.editor.buf.is_empty() {
                if cancel.is_cancelled() {
                    return true;
                }
                stop(ui);
                return false;
            }
            if k.code == KeyCode::Esc && ui.editor.menu.is_none() && !ui.editor.searching() {
                stop(ui);
                back_to_editor(ui);
                return false;
            }
            // ↑ on an empty prompt: the last queued message, back to edit
            // (send it again with enter, or clear it to drop it).
            if k.code == KeyCode::Up
                && k.modifiers.is_empty()
                && ui.editor.buf.is_empty()
                && ui.editor.menu.is_none()
                && !ui.editor.searching()
                && let Some(t) = ui.queued.pop()
            {
                ui.editor.set(&t);
                return false;
            }
            let r = ui.editor.handle(&Event::Key(k));
            if ui.editor.completing() == Some(editor::MenuKind::File) && ui.editor.files.is_none() {
                let root = ui.host.ctx.root.clone();
                ui.editor.load_files(&root);
                ui.editor.refresh_menu();
            }
            match r {
                Input::Submit(t) if !t.trim().is_empty() => {
                    ui.save_history();
                    ui.queued.push(t);
                }
                r => {
                    if let Some(a) = r.action() {
                        actions::run(ui, None, a);
                    }
                }
            }
        }
        _ => {}
    }
    false
}

/// `!command`: runs it (sandboxed) and puts the output in the
/// conversation. Ctrl+b moves it to the background as a job.
pub async fn bang(app: &mut App, ui: &mut Ui, keys: &mut Keys, cmd: &str) {
    let Some(tool) = app.agent.host.registry.get("shell") else {
        return;
    };
    let pal = ui.pal;
    ui.print(&[tool_header(
        &format!("Shell {cmd}"),
        "!",
        St::fg(pal.warn()).bold(),
        &pal,
    )]);
    let mut ctx = app.agent.host.ctx.clone();
    // Your own commands aren't the model's changes: no checkpoint
    // records them (a restore sees what they changed as changed outside
    // cloak-code, and leaves it).
    ctx.journal = Default::default();
    let start = std::time::Instant::now();
    let out = {
        ui.busy(format!("Running {cmd}"));
        ui.in_turn = true;
        let fut = tool.run(json!({"command": cmd}), &ctx);
        tokio::pin!(fut);
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let out = loop {
            tokio::select! {
                o = &mut fut => break o,
                inp = keys.next() => match inp {
                    In::Ev(Event::Key(k))
                        if k.kind != KeyEventKind::Release
                            && k.code == KeyCode::Char('b')
                            && k.modifiers.contains(KeyModifiers::CONTROL)
                            && ctx.jobs.has_foreground(ctx.agents.egress().agent()) =>
                    {
                        ctx.jobs.background_foreground(ctx.agents.egress().agent());
                    }
                    // Typed ahead: kept in the prompt (sent ones queued).
                    In::Ev(ev @ Event::Key(_)) => {
                        if let Input::Submit(t) = ui.editor.handle(&ev)
                            && !t.trim().is_empty()
                        {
                            ui.queued.push(t);
                        }
                    }
                    _ => {}
                },
                _ = tick.tick() => {}
            }
            ui.frame();
        };
        ui.in_turn = false;
        ui.spinner = None;
        out
    };
    let scrubbed = app.agent.host.scrub(&out.content);
    // What's shown has no escape sequences; the model gets the output.
    let shown = cloak_reqwest::safe::text(&scrubbed);
    let mut lines = tool_result(&shown, None, out.is_error, Some(start.elapsed()), &pal);
    // The user ran it to see it: more lines than a tool's.
    let body: Vec<&str> = shown.trim_end().lines().collect();
    if body.len() <= 20 && !body.is_empty() {
        lines = body
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let e = if i == 0 { "  ⎿ " } else { "    " };
                format!("{}{}", paint(e, St::dim(), &pal), l.replace('\t', "    "))
            })
            .collect();
    }
    lines.push(String::new());
    ui.print(&lines);
    ui.last_output = Some((
        format!("Shell {cmd}"),
        body.iter().map(|s| s.to_string()).collect(),
    ));
    app.agent.notes.push(format!(
        "The user ran `{cmd}` in the terminal themselves; its output:\n{}",
        crate::tools::truncate_middle(&scrubbed, 20_000)
    ));
}

/// What [`with_events`] gives back.
pub struct Ran<T> {
    /// What the work gave.
    pub out: T,
    /// Esc (or Ctrl+C) stopped it.
    pub stopped: bool,
    /// The user wants to leave.
    pub exit: bool,
}

/// Runs work outside a turn the way a turn runs: its events shown (tool
/// lines, permission questions), the keys live, esc stopping it. `work`
/// gets where to send events and the token that fires on esc. Custom
/// commands' `` !`command` ``s and mentions outside the project use it.
pub async fn with_events<T, F, Fut>(ui: &mut Ui, keys: &mut Keys, label: &str, work: F) -> Ran<T>
where
    F: FnOnce(UnboundedSender<UiEvent>, CancellationToken) -> Fut,
    Fut: Future<Output = T>,
{
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    ui.busy(label);
    ui.in_turn = true;
    let mut exit = false;
    let fut = work(tx, cancel.clone());
    let out = {
        tokio::pin!(fut);
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                o = &mut fut => break o,
                Some(ev) = rx.recv() => show(ui, ev),
                inp = keys.next() => {
                    if turn_input(ui, inp, &cancel) {
                        exit = true;
                    }
                }
                _ = tick.tick() => {}
            }
            ui.frame();
        }
    };
    while let Ok(ev) = rx.try_recv() {
        show(ui, ev);
    }
    if let Overlay::Ask(ask, _) = std::mem::replace(&mut ui.overlay, Overlay::None) {
        let _ = ask.reply.send(Answer::No(None));
    }
    ui.flush_text();
    ui.spinner = None;
    ui.in_turn = false;
    ui.running.clear();
    Ran {
        out,
        stopped: cancel.is_cancelled(),
        exit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::ToolHost;
    use crate::permissions::{Mode, Rules};
    use crate::tools::interact::{Choice, Purpose, Question};

    #[test]
    fn typed_permission_answers() {
        use crate::permissions::Scope;
        assert_eq!(plain_answer(false, true, "y"), Answer::Yes);
        assert_eq!(
            plain_answer(false, true, "a"),
            Answer::Always(Scope::Session)
        );
        assert_eq!(
            plain_answer(false, true, "p"),
            Answer::Always(Scope::Project)
        );
        assert_eq!(plain_answer(false, true, "u"), Answer::Always(Scope::User));
        // No rule to keep: `p` is a reason, not a scope.
        assert_eq!(
            plain_answer(false, false, "p"),
            Answer::No(Some("p".into()))
        );
        assert_eq!(
            plain_answer(false, true, "n: use trash"),
            Answer::No(Some("use trash".into()))
        );
        // A connection: once, session, always.
        assert_eq!(plain_answer(true, false, "y"), Answer::Yes);
        assert_eq!(
            plain_answer(true, false, "s"),
            Answer::Always(Scope::Session)
        );
        assert_eq!(plain_answer(true, false, "a"), Answer::Always(Scope::User));
        assert_eq!(plain_answer(true, false, "whatever"), Answer::No(None));
    }
    use crate::tools::{Registry, testing::context};
    use crossterm::event::KeyEvent;

    fn ui(dir: &std::path::Path) -> Ui {
        let host = ToolHost::new(
            Registry::builtin(),
            context(dir),
            Rules::default(),
            Mode::Ask,
            true,
        );
        let mut ui = Ui::for_tests(host);
        ui.in_turn = true;
        ui
    }

    fn key(code: KeyCode) -> In {
        In::Ev(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
    }

    fn ctrl(c: char) -> In {
        In::Ev(Event::Key(KeyEvent::new(
            KeyCode::Char(c),
            KeyModifiers::CONTROL,
        )))
    }

    fn typed(ui: &mut Ui, cancel: &CancellationToken, t: &str) {
        for c in t.chars() {
            turn_input(ui, key(KeyCode::Char(c)), cancel);
        }
    }

    #[test]
    fn queue_keeps_order_and_up_edits() {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = ui(dir.path());
        let cancel = CancellationToken::new();
        typed(&mut ui, &cancel, "one");
        turn_input(&mut ui, key(KeyCode::Enter), &cancel);
        typed(&mut ui, &cancel, "two");
        turn_input(&mut ui, key(KeyCode::Enter), &cancel);
        assert_eq!(ui.queued, vec!["one", "two"]);
        assert!(ui.editor.buf.is_empty());
        // Up takes the last one back; edited, it's queued again, last.
        turn_input(&mut ui, key(KeyCode::Up), &cancel);
        assert_eq!(ui.editor.buf, "two");
        assert_eq!(ui.queued, vec!["one"]);
        typed(&mut ui, &cancel, "!");
        turn_input(&mut ui, key(KeyCode::Enter), &cancel);
        assert_eq!(ui.queued, vec!["one", "two!"]);
        // Taken back and cleared: removed.
        turn_input(&mut ui, key(KeyCode::Up), &cancel);
        turn_input(&mut ui, ctrl('u'), &cancel);
        assert_eq!(ui.queued, vec!["one"]);
        assert!(!cancel.is_cancelled());
        // Up with text typed is the editor's (history), not the queue's.
        typed(&mut ui, &cancel, "x");
        turn_input(&mut ui, key(KeyCode::Up), &cancel);
        assert_eq!(ui.queued, vec!["one"]);
    }

    #[test]
    fn esc_interrupts_and_puts_the_queue_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = ui(dir.path());
        let cancel = CancellationToken::new();
        ui.queued = vec!["first".into(), "second".into()];
        typed(&mut ui, &cancel, "third");
        turn_input(&mut ui, key(KeyCode::Esc), &cancel);
        assert!(cancel.is_cancelled());
        assert!(ui.queued.is_empty());
        assert_eq!(ui.editor.buf, "first\nsecond\nthird");
    }

    #[test]
    fn ctrl_s_steers_when_the_model_can_read_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = ui(dir.path());
        let cancel = CancellationToken::new();
        ui.queued = vec!["a".into()];
        // No model turn takes notes (an external agent): stays queued.
        turn_input(&mut ui, ctrl('s'), &cancel);
        assert_eq!(ui.queued, vec!["a"]);
        assert!(ui.editor.hint.as_deref().unwrap().contains("queued"));
        // A model turn: the queue and the typed text go now, in order.
        ui.host.steering.lock().unwrap().open = true;
        typed(&mut ui, &cancel, "b");
        turn_input(&mut ui, ctrl('s'), &cancel);
        assert!(ui.queued.is_empty() && ui.editor.buf.is_empty());
        assert_eq!(ui.host.steering.lock().unwrap().notes, vec!["a", "b"]);
    }

    #[test]
    fn ctrl_t_toggles_the_todo_list() {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = ui(dir.path());
        let cancel = CancellationToken::new();
        ui.host
            .ctx
            .todos
            .lock()
            .unwrap()
            .push(crate::tools::misc::Todo {
                content: "x".into(),
                status: "pending".into(),
            });
        assert_eq!(super::super::panels::rows(&ui, 60).len(), 2);
        turn_input(&mut ui, ctrl('t'), &cancel);
        assert!(!ui.show_todos);
        assert_eq!(
            super::super::panels::rows(&ui, 60),
            vec!["  ☑ To-dos 0/1 · ctrl+t shows"]
        );
        turn_input(&mut ui, ctrl('t'), &cancel);
        assert!(ui.show_todos);
        // All done and the turn over: gone.
        ui.host.ctx.todos.lock().unwrap()[0].status = "completed".into();
        ui.in_turn = false;
        assert!(super::super::panels::rows(&ui, 60).is_empty());
    }

    #[test]
    fn questions_take_keys_and_lines() {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = ui(dir.path());
        let cancel = CancellationToken::new();
        let ask = |ui: &mut Ui| {
            let (tx, rx) = tokio::sync::oneshot::channel();
            question::show(
                ui,
                Question {
                    purpose: Purpose::Ask,
                    title: "Which?".into(),
                    body: None,
                    choices: vec![Choice::new("red", ""), Choice::new("blue", "")],
                    other: Some("Other".into()),
                    reply: tx,
                },
            );
            rx
        };
        let mut rx = ask(&mut ui);
        typed(&mut ui, &cancel, "2");
        assert_eq!(rx.try_recv().unwrap(), Reply::Chose(1));
        assert!(matches!(ui.overlay, Overlay::None));
        // Typed keys went to the question, not the prompt.
        assert!(ui.editor.buf.is_empty());
        let mut rx = ask(&mut ui);
        turn_input(&mut ui, In::Line("green".into()), &cancel);
        assert_eq!(rx.try_recv().unwrap(), Reply::Typed("green".into()));
        // Ctrl+C: no answer, and the turn stops.
        let mut rx = ask(&mut ui);
        turn_input(&mut ui, ctrl('c'), &cancel);
        assert_eq!(rx.try_recv().unwrap(), Reply::Dismissed);
        assert!(cancel.is_cancelled());
    }
}
