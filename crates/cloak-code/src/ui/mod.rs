//! The terminal UI: inline, in the scrollback (no full-screen mode).
//! Answers stream in as Markdown, tools show a one-line header and a short
//! result, permission questions are a small picker, and the prompt sits at
//! the bottom with the status line under it. You can type ahead while the
//! model works: what you send then waits for the turn to end.
//!
//! On a dumb terminal (`TERM=dumb`) it falls back to plain lines: no
//! cursor movement, no colours, questions answered by typing.
//!
//! Colours and the logo come from [`cloak_reqwest::style`], shared with
//! `cloak chat` and `cloak-vpn monitor`.
//!
//! # Where things live
//!
//! | Module | What's in it |
//! |---|---|
//! | `mod.rs` | [`run`]: the loop between turns, and what a submitted line becomes (a command, `!shell`, a message) |
//! | `state.rs` | `Ui`, the session's terminal state; `Stats` (tokens, turn and tool timings) |
//! | `input.rs` | where keys come from (terminal events, or lines) |
//! | [`keymap`] | the app-wide keys as one table, the editor's keys, and the list `/help` and the `?` panel show |
//! | `actions.rs` | what those keys do |
//! | `turn.rs` | a turn (events shown, keys live), `!command`, `Ui::while_busy` |
//! | `events.rs` | each `UiEvent` shown: text, reasoning, tools, the permission question |
//! | `frame.rs` | the bottom area: live text, spinner, picker or panels + prompt + footer |
//! | [`panels`] | rows pinned above the prompt (the to-do list, queued messages) |
//! | `todo.rs` | the pinned to-do list (ctrl+t) |
//! | [`privacy`] | offline mode from shift+tab, the redaction preview (ctrl+p, `preview_redactions`) |
//! | [`agents_view`] | subagents: live rows above the prompt, the collapsed block when done, background ones finishing |
//! | `question.rs` | a tool's question mid-turn: `ask_user`, a plan to approve |
//! | [`status`] | the footer: the mode's badge row, then `Facts` with one `Segment` per part |
//! | [`statusline`] | a custom status line command (`statusline` in code.toml) in the footer |
//! | [`spinner`] | the spinner line (verb, time, tokens) and durations |
//! | [`usage`] | the session's tokens and costs per model, and the line after each turn |
//! | [`picker`] | the one picker component: lists, the permission question, text, yes/no, and the editor menus' rows |
//! | `dialogs.rs` | `pick` (any picker, driven by keys), `choose`, `ask_text`, `confirm` |
//! | `notices.rs` | notices, errors, warnings, the banner, the claude CLI's disclosure |
//! | `commands/` | the slash-command registry (`commands::ALL`), one file per command |
//! | [`editor`] | the prompt editor and its `/`, argument and `@` menus (ranking in `editor/menu.rs`) |
//! | [`mentions`] | `@` mentions attached to a message, through the rules; [`mentions::Provider`] for other things to mention |
//! | `memory.rs` | `#` to remember a line (and where), `#name` rules with a message, what auto memory saved after a turn; `/memory`, `/rules`, `/init` are in `commands/` |
//! | `commands/custom.rs` | your own commands and skills run as `/name` (files read by [`crate::slash`]) |
//! | [`render`], [`diff`], [`text`], [`theme`], [`term`] | Markdown, diffs, wrapping and colour, the palette, the terminal |
//! | [`models`], [`history`] | providers and models as people read them; prompt history |
//! | [`resume`] | the session picker (`-r`, `/resume`): filter as you type, this folder or all |
//! | [`sessions`] | background sessions: the manager (`cloak code agents`, `/sessions`), `attach`'s live view, their transcripts; `/bg` and `& task` are in `commands/bg.rs` (the rest is [`crate::bg`]) |
//! | `commands/export.rs`, `commands/copy.rs` | `/export` (Markdown, credentials redacted) and `/copy` (OSC 52) |
//! | `commands/spec.rs` | `/spec`: the guided requirements → design → tasks flow with its gates, `/spec run` (the rest is [`crate::specs`]) |
//! | `images.rs` | images in the prompt: a pasted path or ctrl+v (OSC 52) becomes a chip ([`crate::images`] strips the metadata) |
//! | `notify.rs` | notifications when a turn ends or a question waits and the terminal isn't in front (bell, OSC 9/777, the system's) |
//! | `commands/theme.rs` | `/theme`: dark, light, colour-blind, night; previewed, saved in code.toml |
//! | `editor/vim.rs` | vim mode in the prompt (`/vim`, `editor_mode`): modes, motions, operators, registers in memory |
//! | `commands/keys.rs` | `/vim`, `/keybindings` (your `keybindings.json` over [`keymap::BINDINGS`], read by [`keymap::Keymap`]) |
//! | `commands/style.rs` | `/output-style` (the styles are [`crate::styles`]) |
//! | [`autorun`] | `/loop`'s runs and `/goal`'s rounds between your messages: when they're due, the footer part, the pinned goal, stopping (the commands are `commands/repeat.rs` and `commands/goal.rs`; the timing and the goal's state are [`crate::looping`] and [`crate::goal`]) |
//! | `commands/plugin.rs` | `/plugin`: install (git through the proxy), enable, remove, marketplaces, and each plugin's approval at the start (the plugins are [`crate::plugins`]) |
//!
//! Adding to the UI: a slash command is a file in `commands/` and a line
//! in `commands::ALL`; a key is a line in [`keymap::BINDINGS`] and its
//! arm in `actions::run`; a footer part is a [`status::Segment`]; a pinned
//! panel is a function in [`panels::PANELS`]; a new picker implements
//! [`picker::View`] and [`picker::Picker`] and is shown with
//! `dialogs::pick`.

mod actions;
pub mod agents_view;
pub mod autorun;
mod commands;
mod dialogs;
pub mod diff;
pub mod editor;
mod events;
mod frame;
pub mod history;
mod images;
mod input;
pub mod keymap;
mod memory;
pub mod mentions;
pub mod models;
mod notices;
pub mod notify;
pub mod panels;
pub mod picker;
pub mod privacy;
mod question;
pub mod render;
pub mod resume;
pub mod sessions;
pub mod spinner;
mod state;
pub mod status;
pub mod statusline;
pub mod term;
pub mod text;
pub mod theme;
mod todo;
mod turn;
pub mod usage;
pub mod viewer;

pub use events::{sanitize, tool_result};

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyEventKind};

use crate::setup::App;
use commands::Flow;
use editor::{Editor, Input};
use input::{In, Keys};
use notices::{banner, cli_notice};
use render::Markdown;
use state::{Last, Overlay, Stats, Ui, width};
use status::Facts;
use term::{RawGuard, Screen};
use text::{St, paint};
use theme::Palette;

/// Runs the interactive session.
pub async fn run(mut app: App, first: Option<String>) -> Result<(), String> {
    let tty = std::io::stdout().is_terminal();
    let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
    let pal = Palette::detect(tty).with_setting(app.config.theme.as_deref());
    let fancy = tty && !dumb;
    notify::configure(&app.config.notify);
    let mut editor = Editor::new(&commands::menu());
    editor.chip_lines = app.config.paste_chip_lines;
    // Earlier prompts come back with ↑ (with --ephemeral too: read, never
    // written).
    let past = history::History::new(&app.settings.join("code").join("history"), &app.root);
    for t in past.load() {
        editor.remember(&t);
    }
    let history = app.history();
    let w = width();
    let mut ui = Ui {
        pal,
        screen: Screen::new(fancy),
        guard: None,
        editor,
        spinner: None,
        md: Markdown::new(pal, w),
        thinking: Markdown::muted(pal, w.saturating_sub(2)),
        last: Last::Nothing,
        last_interrupt: None,
        running: HashMap::new(),
        last_output: None,
        viewer: None,
        queued: Vec::new(),
        facts: Facts::from_app(&app),
        stats: Stats::default(),
        host: app.agent.host.clone(),
        overlay: Overlay::None,
        asks: Vec::new(),
        ask_timeout: app
            .config
            .ask_timeout
            .filter(|s| *s > 0)
            .map(std::time::Duration::from_secs),
        question_timeout: app
            .config
            .question_timeout
            .filter(|s| *s > 0)
            .map(std::time::Duration::from_secs),
        asked_at: None,
        show_todos: true,
        in_turn: false,
        history,
        cli: app.cli.clone(),
        audit_follow: false,
        privacy: privacy::State {
            network: Some(app.network.clone()),
            ..Default::default()
        },
        pending_tool: None,
        statusline: statusline::StatusLine::from_app(&app),
        auto: Default::default(),
        agents: agents_view::State {
            layout: app.config.ui.agents,
            ..Default::default()
        },
    };
    // Subagents run in the background here, their questions come to this
    // terminal.
    if let Some(h) = agents_view::hub(&app.agent.host) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        h.set_sink(tx);
        h.allow_background(true);
        ui.agents.sink = Some(rx);
    }
    // What the session used before (a resumed one), under its model.
    ui.stats.usage = app.agent.session.usage;
    {
        let f = &ui.facts;
        ui.stats.ledger.add(
            &f.provider_name(),
            &f.price_api,
            &f.model,
            f.local(),
            &app.agent.session.usage,
        );
    }
    commands::refresh(&app, &mut ui);
    // Your keys file, and vim mode.
    let key_warnings = commands::keys::configure(&app, &mut ui);
    if fancy {
        ui.guard = Some(RawGuard::new().map_err(|e| format!("the terminal: {e}"))?);
    }
    let mut keys = Keys::new(fancy);
    ui.print(&banner(&app, &pal));
    cli_notice(&app, &mut ui);
    for w in app.warnings.clone().into_iter().chain(key_warnings) {
        ui.warning(&w);
    }
    memory::ask_outside(&mut app, &mut ui, &mut keys).await;
    if app.ephemeral {
        ui.notice("Ephemeral: nothing of this session is written to disk.");
    }
    // `-r` with no id: pick the session first.
    if app.options.resume == crate::setup::Resume::Pick {
        match resume::pick(&app, &mut ui, &mut keys).await {
            Some(id) => {
                commands::resume::continue_in(&mut app, &mut ui, &id).await;
                if app.options.fork {
                    let name = app.options.name.clone();
                    match app.branch(name.as_deref()) {
                        Ok(_) => ui.notice(&format!(
                            "Carrying on in a copy: “{}”. The original stays as it was.",
                            app.agent.session.title()
                        )),
                        Err(e) => ui.error(&e),
                    }
                } else if let Some(n) = app.options.name.clone() {
                    app.agent.session.name = Some(n);
                }
                ui.stats.usage = app.agent.session.usage;
                commands::refresh(&app, &mut ui);
            }
            None => ui.notice("Starting a new session."),
        }
    } else if !app.agent.session.messages.is_empty() {
        ui.notice(&crate::session::continuing(&app.agent.session));
        if let Some(c) = &app.agent.session.cut {
            ui.warning(&c.notice());
        }
    }
    // Plugins' hooks, MCP servers and commands wait for approval, asked
    // about per plugin; then the project's hooks; then the session starts
    // for the hooks that may run.
    let plugins_asked = commands::plugin::ask_all(&app, &mut ui, &mut keys).await;
    commands::hooks::ask_trust(&app, &mut ui, &mut keys).await;
    if plugins_asked {
        commands::refresh(&app, &mut ui);
    }
    // So do its MCP servers (.mcp.json); approved ones start now.
    if commands::mcp::ask_approval(&app, &mut ui, &mut keys).await {
        commands::refresh(&app, &mut ui);
    }
    if app
        .agent
        .host
        .hooks()
        .is_some_and(|h| h.has(crate::hooks::Event::SessionStart))
    {
        let agent = &mut app.agent;
        turn::with_events(&mut ui, &mut keys, "hooks", |tx, cancel| async move {
            agent.start(&tx, &cancel).await
        })
        .await;
    }
    autorun::on_start(&mut app, &mut ui);
    let mut pending = first;
    let mut line_buf = String::new();
    // A CLI agent starts now, before any message and without a prompt
    // (nothing billed), so its model shows in the footer and /model.
    let warmed = std::sync::Arc::new(tokio::sync::Notify::new());
    let mut warming = false;
    if let Some(c) = app.cli.clone() {
        warming = true;
        let done = warmed.clone();
        tokio::spawn(async move {
            c.warm().await;
            done.notify_one();
        });
    }
    loop {
        ui.facts = Facts::from_app(&app);
        let input = if let Some(t) = pending.take() {
            ui.editor.remember(&t);
            ui.editor.echo = t.clone();
            Input::Submit(t)
        } else if !ui.queued.is_empty() {
            let t = ui.queued.remove(0);
            ui.editor.echo = t.clone();
            Input::Submit(t)
        } else if ui.editor.buf.is_empty() && autorun::due(&ui).is_some_and(|t| t <= Instant::now())
        {
            // A loop's run or a goal's round is due (what you're typing
            // goes first).
            if autorun::fire(&mut app, &mut ui, &mut keys).await {
                break;
            }
            commands::refresh(&app, &mut ui);
            continue;
        } else if agents_view::wake_due(&ui) {
            // A background agent finished while nothing ran: a short turn
            // hands its report to the model.
            agents_view::announce(&mut ui);
            ui.screen.take_down();
            ui.print(&[
                paint(
                    "↻ Handing the background agent's report to the model.",
                    St::dim(),
                    &pal,
                ),
                String::new(),
            ]);
            if turn::turn(&mut app, &mut ui, &mut keys, crate::subagent::WAKE).await
                && agents_view::confirm_exit(&mut ui, &mut keys).await
            {
                break;
            }
            if let Err(e) = app.save() {
                ui.error(&e);
            }
            commands::refresh(&app, &mut ui);
            continue;
        } else {
            agents_view::announce(&mut ui);
            // A background agent finished between turns: its run is saved
            // with the session now, not only at the next turn.
            if let Some(h) = agents_view::hub(&app.agent.host)
                && h.history().len() != app.agent.session.subagents.len()
                && let Err(e) = app.save()
            {
                ui.error(&e);
            }
            if ui.plain() {
                let mark = if line_buf.is_empty() { "❯ " } else { "  " };
                ui.screen.write_raw(mark.as_bytes());
            }
            ui.frame();
            // Background subagents move on (and finish) between turns too.
            let host = ui.host.clone();
            // (Not while you're typing: it waits for the prompt to be sent
            // or cleared.)
            let due = autorun::due(&ui).filter(|_| ui.editor.buf.is_empty());
            // A /loop's clock, or a question's ask_timeout, ticks.
            let countdown = (ui.auto.looping.is_some() && !ui.plain())
                || ((ui.ask_timeout.is_some() || ui.question_timeout.is_some())
                    && !matches!(ui.overlay, Overlay::None));
            // Spinners and clocks in the agents list move.
            let animate = agents_view::animating(&ui) && !ui.plain();
            let next = tokio::select! {
                k = keys.next() => Some(k),
                Some(ev) = agents_view::next_question(&mut ui.agents.sink) => {
                    // A background agent asks.
                    events::show(&mut ui, ev);
                    None
                }
                _ = tokio::time::sleep(Duration::from_millis(100)), if animate => None,
                _ = tokio::time::sleep_until(due.unwrap_or_else(Instant::now).into()), if due.is_some() => None,
                _ = tokio::time::sleep(Duration::from_secs(1)), if countdown => None,
                _ = agents_view::changed(host), if !ui.plain() => None,
                _ = warmed.notified(), if warming => {
                    warming = false;
                    None
                }
            };
            let Some(next) = next else {
                continue;
            };
            match next {
                In::Eof => break,
                // A background agent's question is up: the keys answer it.
                In::Ev(Event::Key(k))
                    if k.kind != KeyEventKind::Release && !matches!(ui.overlay, Overlay::None) =>
                {
                    turn::idle_input(&mut ui, In::Ev(Event::Key(k)));
                    continue;
                }
                In::Ev(Event::Key(k))
                    if k.kind != KeyEventKind::Release && agents_view::key(&mut ui, &k) =>
                {
                    continue;
                }
                In::CtrlC => Input::Interrupt,
                // `?` alone: the keys (as the panel shows them in a
                // terminal).
                In::Line(l) if l.trim() == "?" && line_buf.is_empty() => {
                    let lines = ui
                        .editor
                        .keymap
                        .help()
                        .into_iter()
                        .map(|(k, d)| format!("{k}  {d}"))
                        .collect();
                    ui.say(lines);
                    continue;
                }
                In::Line(l) => {
                    // A trailing backslash continues on the next line.
                    if let Some(head) = l.strip_suffix('\\') {
                        line_buf.push_str(head);
                        line_buf.push('\n');
                        continue;
                    }
                    let t = std::mem::take(&mut line_buf) + &l;
                    ui.editor.remember(&t);
                    ui.editor.echo = t.clone();
                    Input::Submit(t)
                }
                In::Ev(Event::Resize(..)) => continue,
                In::NoClipboard => {
                    images::on_input(&mut ui, &In::NoClipboard);
                    continue;
                }
                // A pasted image file's path: a chip.
                In::Ev(Event::Paste(t)) if images::paste(&mut ui, &t) => continue,
                In::Ev(Event::Key(k))
                    if k.kind != KeyEventKind::Release && viewer::key(&mut ui, &k) =>
                {
                    continue;
                }
                In::Ev(ev) => {
                    if ui.editor.completing() == Some(editor::MenuKind::File)
                        && ui.editor.files.is_none()
                    {
                        ui.editor.load_files(&app.root);
                    }
                    let r = ui.editor.handle(&ev);
                    if ui.editor.completing() == Some(editor::MenuKind::File)
                        && ui.editor.files.is_none()
                    {
                        ui.editor.load_files(&app.root);
                        ui.editor.refresh_menu();
                    }
                    r
                }
            }
        };
        if let Some(a) = input.action() {
            actions::run(&mut ui, Some(&mut app), a);
            // A key that needs a command's dialog (entering or leaving
            // offline mode).
            if let Some(c) = ui.privacy.run_next.take() {
                ui.screen.take_down();
                commands::run(&mut app, &mut ui, &mut keys, &c).await;
                commands::refresh(&app, &mut ui);
            }
            continue;
        }
        match input {
            Input::Exit => {
                if agents_view::confirm_exit(&mut ui, &mut keys).await {
                    break;
                }
            }
            Input::Interrupt => {
                if ui
                    .last_interrupt
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
                    && agents_view::confirm_exit(&mut ui, &mut keys).await
                {
                    break;
                }
                ui.last_interrupt = Some(Instant::now());
                if ui.plain() {
                    ui.print(&["".into(), "Press Ctrl+C again to exit.".into()]);
                } else {
                    ui.editor.hint = Some("Press Ctrl+C again to exit".into());
                }
            }
            Input::Submit(text) => {
                if submit(&mut app, &mut ui, &mut keys, text).await
                    && agents_view::confirm_exit(&mut ui, &mut keys).await
                {
                    break;
                }
                commands::refresh(&app, &mut ui);
            }
            // Esc twice on an empty prompt: stops a loop or goal, else
            // rewinds.
            Input::Rewind if ui.auto.active() => {
                ui.screen.take_down();
                autorun::stop(&mut app, &mut ui);
            }
            Input::Rewind => {
                ui.screen.take_down();
                commands::run(&mut app, &mut ui, &mut keys, "rewind").await;
            }
            _ => {}
        }
    }
    ui.screen.take_down();
    // Background agents end with the session.
    if let Some(h) = agents_view::hub(&app.agent.host) {
        h.cancel_all();
    }
    autorun::on_exit(&mut app, &mut ui);
    app.agent.end("prompt_input_exit").await;
    if let Some(c) = &app.cli {
        c.stop().await;
    }
    app.save()?;
    ui.guard = None;
    if let Some(id) = crate::bg::sent() {
        let mut out = std::io::stdout();
        let _ = out.write_all(
            paint(
                &format!(
                    "Carrying on in the background as {id}: `{} attach {id}` comes back to it.\n",
                    models::program(&app.options.self_prefix)
                ),
                St::dim(),
                &pal,
            )
            .as_bytes(),
        );
    } else if app.ephemeral {
        let mut out = std::io::stdout();
        let _ = out.write_all(
            paint(
                "Not saved (--ephemeral): nothing of this session was written to disk.\n",
                St::dim(),
                &pal,
            )
            .as_bytes(),
        );
    } else if !app.agent.session.messages.is_empty() {
        let mut out = std::io::stdout();
        let _ = out.write_all(
            paint(
                &format!(
                    "Saved. Continue with: cloak-code -c   (or /resume {})\n",
                    app.agent.session.id
                ),
                St::dim(),
                &pal,
            )
            .as_bytes(),
        );
    }
    Ok(())
}

/// A submitted line: echoed, then run as a command, a shell command, or
/// sent to the model. Returns true to leave.
async fn submit(app: &mut App, ui: &mut Ui, keys: &mut Keys, text: String) -> bool {
    let text = text.trim().to_string();
    if text.is_empty() {
        return false;
    }
    let pal = ui.pal;
    ui.save_history();
    ui.screen.take_down();
    let echo = std::mem::take(&mut ui.editor.echo);
    let echo = if echo.trim().is_empty() {
        text.clone()
    } else {
        echo
    };
    let mut lines = Vec::new();
    for (i, l) in echo.trim().lines().enumerate() {
        let mark = if i == 0 {
            paint("❯ ", St::fg(pal.accent()).bold(), &pal)
        } else {
            "  ".into()
        };
        lines.push(format!("{mark}{}", paint(l, St::PLAIN.bold(), &pal)));
    }
    lines.push(String::new());
    if ui.plain() {
        // The terminal echoed it already.
        ui.print(&[String::new()]);
    } else {
        ui.print(&lines);
    }
    ui.last = Last::Nothing;
    let flow = if let Some(cmd) = text.strip_prefix('/') {
        commands::run(app, ui, keys, cmd).await
    } else if let Some(task) = text.strip_prefix('&') {
        // `& task`: a new session in the background, like this one.
        commands::bg::start_new(app, ui, task.trim()).await;
        Flow::Continue
    } else if memory::is_memory_line(app, &text) {
        memory::quick_add(app, ui, keys, &text[1..]).await;
        Flow::Continue
    } else if let Some(cmd) = text.strip_prefix('!') {
        turn::bang(app, ui, keys, cmd).await;
        Flow::Continue
    } else {
        // Words you typed aren't private: the exfiltration guard lets
        // them out again (not files attached to it, nor a command's
        // text: those are read here).
        app.agent.host.ctx.agents.session().note_user(&text);
        Flow::Send(text)
    };
    match flow {
        Flow::Continue => false,
        Flow::Exit => true,
        Flow::Send(text) => {
            let pasted = ui.editor.take_images();
            memory::include_mentioned(app, ui, &text);
            let Some((text, mentioned)) = mentions::attach_all(app, ui, keys, &text).await else {
                ui.notice("Stopped: nothing was sent.");
                return false;
            };
            if !privacy::before_send(app, ui, keys, &text).await {
                ui.notice("Stopped: nothing was sent.");
                return false;
            }
            if !pasted.is_empty() || !mentioned.is_empty() {
                // Refused before anything goes (the text comes back with ↑).
                if let Err(e) = app.agent.accepts_images() {
                    ui.error(&e);
                    return false;
                }
            }
            if !pasted.is_empty() {
                let pal = ui.pal;
                let mut lines: Vec<String> = pasted
                    .iter()
                    .enumerate()
                    .map(|(i, img)| {
                        paint(
                            &format!("  ⎿ Image {}: {} · {}", i + 1, img.name, img.describe()),
                            St::dim(),
                            &pal,
                        )
                    })
                    .collect();
                lines.push(String::new());
                ui.print(&lines);
            }
            let mut images = pasted;
            images.extend(mentioned);
            if turn::turn_with(app, ui, keys, &text, images).await {
                return true;
            }
            if let Err(e) = app.save() {
                ui.error(&e);
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::commands::cost::{bar, thousands};
    use super::commands::mode::note as mode_note;
    use super::commands::unknown_command;
    use super::events::{tool_header, tool_result};
    use super::spinner::elapsed;
    use super::*;
    use crate::permissions::Mode;
    use cloak_reqwest::style::Colors;

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    #[test]
    fn tool_results() {
        let p = plain();
        let out = tool_result(
            "a\nb\nc\nd\ne\nf",
            None,
            false,
            Some(Duration::from_millis(1500)),
            &p,
        );
        assert_eq!(
            out,
            vec![
                "  ⎿ a",
                "    b",
                "    c",
                "    … +3 lines · 1.5s (ctrl+o shows all)"
            ]
        );
        // One line over isn't worth a "+1".
        let out = tool_result("a\nb\nc\nd", None, false, None, &p);
        assert_eq!(out, vec!["  ⎿ a", "    b", "    c", "    d"]);
        let out = tool_result("", None, false, Some(Duration::from_secs(12)), &p);
        assert_eq!(out, vec!["  ⎿ (no output) · 12s"]);
        let out = tool_result("failed: x", None, true, None, &p);
        assert_eq!(out, vec!["  ⎿ failed: x"]);
        let d = crate::tools::fs::diff("a.rs", "x\n", "y\nz\n");
        let out = tool_result("ok", Some(&d), false, None, &p);
        assert_eq!(
            out,
            vec!["  ⎿ +2 −1", "    1 - x", "    1 + y", "    2 + z"]
        );
    }

    #[test]
    fn headers_and_helpers() {
        let p = plain();
        assert_eq!(
            tool_header("Read src/main.rs", "●", St::PLAIN, &p),
            "● Read src/main.rs"
        );
        assert_eq!(elapsed(Duration::from_millis(400)), "0.4s");
        assert_eq!(elapsed(Duration::from_secs(185)), "3m 05s");
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(bar(0.5, 4, &p), "██░░");
        assert!(mode_note(Mode::Plan).starts_with("Mode: plan — read-only"));
    }

    #[test]
    fn unknown_commands_suggest() {
        assert_eq!(
            unknown_command("restart"),
            "there's no /restart: did you mean /resume or /new?"
        );
        assert_eq!(
            unknown_command("modle"),
            "there's no /modle: did you mean /mode or /model?"
        );
        assert_eq!(
            unknown_command("hlep"),
            "there's no /hlep: did you mean /help?"
        );
        assert_eq!(
            unknown_command("xyzzy"),
            "there's no /xyzzy: /help lists the commands"
        );
    }
}
