//! What the agent says during a turn ([`UiEvent`]), shown: the answer and
//! the reasoning streaming in, a header and a short result per tool, the
//! permission question, notices and errors. Token counts and tool
//! timings go into `state::Stats` as they come.
//!
//! A tool's header waits until the tool ends, so it can say how long it
//! took (`● Read src/main.rs · 0.1s`); the spinner shows it meanwhile,
//! and anything printed before it ends prints the header first.

use std::time::{Duration, Instant};

use crate::agent::{Answer, Ask, UiEvent};

use super::agents_view;
use super::diff;
use super::picker::Permission;
use super::spinner::{self, Spinner, elapsed};
use super::state::{Last, Overlay, ToolTime, Ui, width};
use super::text::{self, St, paint};
use super::theme::Palette;

/// How many lines of a tool's output to show (more for errors).
const TOOL_LINES: usize = 3;
const ERROR_LINES: usize = 6;
/// How many lines of a diff.
const DIFF_LINES: usize = 24;

/// A tool's header: `● Read src/main.rs`, the tool's name bold.
pub fn tool_header(summary: &str, mark: &str, mark_st: St, pal: &Palette) -> String {
    tool_header_took(summary, mark, mark_st, None, pal)
}

/// A finished tool's header, with how long it took:
/// `● Read src/main.rs · 0.1s`.
pub fn tool_header_took(
    summary: &str,
    mark: &str,
    mark_st: St,
    took: Option<Duration>,
    pal: &Palette,
) -> String {
    let (name, rest) = summary.split_once(' ').unwrap_or((summary, ""));
    let took = took
        .map(|d| format!(" · {}", elapsed(d)))
        .unwrap_or_default();
    let room = width().saturating_sub(text::width(name) + 4 + text::width(&took));
    let head = format!(
        "{} {} {}",
        paint(mark, mark_st, pal),
        paint(name, St::PLAIN.bold(), pal),
        text::truncate(rest, room)
    );
    format!("{}{}", head.trim_end(), paint(&took, St::dim(), pal))
}

/// The lines under a finished tool's header.
pub fn tool_result(
    output: &str,
    display: Option<&str>,
    is_error: bool,
    took: Option<Duration>,
    pal: &Palette,
) -> Vec<String> {
    let w = width();
    let took = took
        .filter(|d| d.as_millis() >= 1000)
        .map(|d| format!(" · {}", elapsed(d)))
        .unwrap_or_default();
    let elbow = |i: usize| if i == 0 { "  ⎿ " } else { "    " };
    let mut lines = Vec::new();
    if let Some(d) = display {
        let stats = diff::stats(d);
        lines.push(format!(
            "  ⎿ {}{}",
            stats.label(pal),
            paint(&took, St::dim(), pal)
        ));
        for l in diff::render(d, pal, w.saturating_sub(4), DIFF_LINES) {
            lines.push(format!("    {l}"));
        }
        return lines;
    }
    let body: Vec<&str> = output.trim_end().lines().collect();
    if body.is_empty() {
        lines.push(paint(&format!("  ⎿ (no output){took}"), St::dim(), pal));
        return lines;
    }
    let max = if is_error { ERROR_LINES } else { TOOL_LINES };
    let shown = if body.len() > max + 1 {
        max
    } else {
        body.len()
    };
    // The time goes at the end of the last line shown (when nothing
    // follows it): that line leaves room for it, so it never wraps.
    let took_here = body.len() <= shown && !took.is_empty();
    for (i, l) in body.iter().take(shown).enumerate() {
        let room = if took_here && i + 1 == shown {
            w.saturating_sub(5 + text::width(&took))
        } else {
            w.saturating_sub(5)
        };
        let l = text::truncate(&l.replace('\t', "    "), room);
        let st = if is_error {
            St::fg(pal.error())
        } else {
            St::dim()
        };
        lines.push(format!(
            "{}{}",
            paint(elbow(i), St::dim(), pal),
            paint(&l, st, pal)
        ));
    }
    if body.len() > shown {
        let more = format!(
            "    … +{} lines{took} (ctrl+o shows all)",
            body.len() - shown
        );
        lines.push(paint(&text::truncate(&more, w), St::dim(), pal));
    } else if took_here && let Some(last) = lines.last_mut() {
        last.push_str(&paint(&took, St::dim(), pal));
    }
    lines
}

/// The permission question's header: what, why (mode, rules, taint,
/// sandbox), and what it would change.
fn ask_header(ui: &Ui, ask: &Ask) -> Vec<String> {
    if let Some(q) = &ask.egress {
        return egress_header(q, &ui.pal, width());
    }
    let pal = &ui.pal;
    let w = width();
    let mut v = vec![
        String::new(),
        tool_header(&ask.summary, "?", St::fg(pal.warn()).bold(), pal),
    ];
    let mode = ui.host.mode();
    let n_rules = ui.host.rules.lock().map(|r| r.allow.len()).unwrap_or(0);
    let rules = match n_rules {
        0 => "no allow rules".to_string(),
        1 => "the 1 allow rule doesn't match".to_string(),
        n => format!("none of the {n} allow rules match"),
    };
    let why = if ask.host.is_some() {
        format!("  Asking: {}", ask.reason)
    } else if ask.rule.is_empty() && ask.reason.contains("always asks") {
        format!("  Asking: {} · mode {}", ask.reason, mode.name())
    } else {
        format!("  Asking: {} · mode {} · {rules}", ask.reason, mode.name())
    };
    v.extend(text::wrap(
        &[text::Span::new(why.trim_start(), St::dim())],
        w,
        &[text::Span::plain("  ")],
        &[text::Span::plain("    ")],
        pal,
    ));
    if let Some(t) = ui.host.taint_source() {
        v.push(paint(
            &format!(
                "  ⚠ This session read untrusted content ({}): risky actions always ask.",
                text::truncate(&t, 50)
            ),
            St::fg(pal.warn()),
            pal,
        ));
    }
    let sb = &ui.facts.sandbox;
    if !ui.facts.sandbox_weak {
        v.push(paint(&format!("  Commands run {sb}."), St::dim(), pal));
    } else {
        v.push(paint(
            &format!("  ⚠ {sb}: commands aren't fully contained."),
            St::fg(pal.warn()),
            pal,
        ));
    }
    if let Some(d) = &ask.detail {
        let all: Vec<&str> = d.lines().collect();
        for l in all.iter().take(20) {
            v.push(format!(
                "  {} {}",
                paint("│", St::dim(), pal),
                text::truncate(l, w.saturating_sub(5))
            ));
        }
        if all.len() > 20 {
            v.push(paint(
                &format!("  │ … {} more lines", all.len() - 20),
                St::dim(),
                pal,
            ));
        }
    }
    if let Some(p) = &ask.preview {
        v.push(format!("  {}", diff::stats(p).label(pal)));
        for l in diff::render(p, pal, w.saturating_sub(4), 40) {
            v.push(format!("    {l}"));
        }
    }
    v
}

/// The exfiltration guard's question: what would go out (the address cut
/// in the middle to fit, never the question), then why, once, with the
/// exact text that looks off highlighted. Nothing about modes, rules or
/// the sandbox: they don't decide it.
pub fn egress_header(q: &cloak_agents::egress::Question, pal: &Palette, w: usize) -> Vec<String> {
    let mut v = vec![
        String::new(),
        tool_header(
            &q.headline(w.saturating_sub(4)),
            "?",
            St::fg(pal.warn()).bold(),
            pal,
        ),
    ];
    for line in q.lines() {
        let spans: Vec<text::Span> = line
            .iter()
            .map(|(t, hot)| {
                let st = if *hot {
                    St::fg(pal.warn()).bold()
                } else {
                    St::PLAIN
                };
                text::Span::new(t.as_str(), st)
            })
            .collect();
        v.extend(text::wrap(
            &spans,
            w,
            &[text::Span::plain("  ")],
            &[text::Span::plain("  ")],
            pal,
        ));
    }
    v
}

/// Sends the permission answer and records it in the scrollback.
pub fn answer_ask(ui: &mut Ui, answer: Answer) {
    let Overlay::Ask(ask, _) = std::mem::replace(&mut ui.overlay, Overlay::None) else {
        return;
    };
    let pal = ui.pal;
    let line = match &answer {
        Answer::Yes => paint("  ✓ Yes", St::fg(pal.ok()), &pal),
        Answer::Always(scope) => {
            let host = ask.egress.as_ref().map(|q| &q.host).or(ask.host.as_ref());
            let what = match (host, scope) {
                (Some(h), _) if ask.egress.is_some() => {
                    format!("  ✓ Yes, and {h} isn't asked about again this session")
                }
                (Some(h), crate::permissions::Scope::User) => {
                    format!("  ✓ Yes, {h} added to the `code` egress profile")
                }
                (Some(h), _) => format!("  ✓ Yes, {h} allowed for this session"),
                (None, s) => format!(
                    "  ✓ Yes, and allowed ({}): {}",
                    s.place(),
                    crate::ui::text::truncate(&ask.rule, 200)
                ),
            };
            paint(&what, St::fg(pal.ok()), &pal)
        }
        Answer::No(Some(r)) => paint(&format!("  ✗ No: {r}"), St::fg(pal.block()), &pal),
        Answer::No(None) => paint("  ✗ No", St::fg(pal.block()), &pal),
    };
    ui.screen.take_down();
    ui.print(&[line, String::new()]);
    ui.last = Last::Nothing;
    let _ = ask.reply.send(answer);
    ui.busy("Working…");
    if !ui.asks.is_empty() {
        let next = ui.asks.remove(0);
        show(ui, UiEvent::Ask(next));
    }
}

/// Makes `s` safe to print (see [`cloak_reqwest::safe`]), in place.
pub fn tidy(s: &mut String) {
    if let std::borrow::Cow::Owned(t) = cloak_reqwest::safe::text(s) {
        *s = t;
    }
}

/// An event with every piece of text that came from elsewhere (the model,
/// a tool's output, a file, a command, a subagent) made safe to print: no
/// escape sequences, control characters or bidi controls.
pub fn sanitize(ev: &mut UiEvent) {
    match ev {
        UiEvent::Text { text }
        | UiEvent::Thinking { text }
        | UiEvent::Progress { text }
        | UiEvent::Notice { text }
        | UiEvent::Error { text } => tidy(text),
        UiEvent::ToolStart { id, summary } => {
            tidy(id);
            tidy(summary);
        }
        UiEvent::ToolDone {
            id,
            summary,
            output,
            display,
            ..
        } => {
            tidy(id);
            tidy(summary);
            tidy(output);
            if let Some(d) = display {
                tidy(d);
            }
        }
        UiEvent::Ask(a) => {
            for s in [&mut a.tool, &mut a.summary, &mut a.reason, &mut a.rule] {
                tidy(s);
            }
            for s in [&mut a.preview, &mut a.detail, &mut a.host]
                .into_iter()
                .flatten()
            {
                tidy(s);
            }
            if let Some(q) = &mut a.egress {
                for s in [&mut q.tool, &mut q.host, &mut q.target, &mut q.read] {
                    tidy(s);
                }
                for p in &mut q.parts {
                    tidy(&mut p.text);
                }
            }
        }
        UiEvent::Question(q) => {
            tidy(&mut q.title);
            for s in [&mut q.body, &mut q.other].into_iter().flatten() {
                tidy(s);
            }
            for c in &mut q.choices {
                tidy(&mut c.label);
                tidy(&mut c.detail);
            }
        }
        UiEvent::Retrying { reason, .. } => tidy(reason),
        UiEvent::Done { stop } => tidy(stop),
        UiEvent::Subagent(s) => {
            for t in [
                &mut s.id,
                &mut s.agent,
                &mut s.description,
                &mut s.provider,
                &mut s.model,
                &mut s.route,
            ] {
                tidy(t);
            }
            for t in [&mut s.current, &mut s.summary].into_iter().flatten() {
                tidy(t);
            }
            for c in &mut s.calls {
                tidy(&mut c.summary);
            }
            for r in &mut s.routes {
                tidy(r);
            }
        }
        // Numbers, or (a message) not shown here.
        UiEvent::Usage { .. }
        | UiEvent::Streaming { .. }
        | UiEvent::Cost { .. }
        | UiEvent::Message { .. } => {}
    }
}

/// Shows one event, its text made safe to print first ([`sanitize`]).
pub fn show(ui: &mut Ui, mut ev: UiEvent) {
    sanitize(&mut ev);
    let pal = ui.pal;
    match ev {
        UiEvent::Text { text } => {
            ui.stats.live_chars += text.chars().count() as u64;
            verb(ui, spinner::WRITING);
            if ui.last == Last::Thinking {
                ui.flush_text();
            }
            ui.gap(Last::Text);
            let lines = ui.md.push(&text);
            ui.print(&lines);
        }
        UiEvent::Thinking { text } => {
            ui.stats.live_chars += text.chars().count() as u64;
            verb(ui, spinner::THINKING);
            if ui.last != Last::Thinking {
                ui.gap(Last::Thinking);
                ui.print(&[paint("∴ Thinking", St::dim().italic(), &pal)]);
            }
            let lines: Vec<String> = ui
                .thinking
                .push(&text)
                .into_iter()
                .map(|l| format!("  {l}"))
                .collect();
            ui.print(&lines);
        }
        UiEvent::ToolStart { id, summary } => {
            ui.flush_text();
            if agents_view::tool_start(ui, &summary) {
                ui.running.insert(id, (Instant::now(), summary));
                return;
            }
            ui.gap(Last::Tool);
            ui.busy(summary.clone());
            // Its header waits for the time it took (or for whatever is
            // printed first).
            ui.flush_tool_header();
            ui.pending_tool = Some((id.clone(), summary.clone()));
            ui.running.insert(id, (Instant::now(), summary));
        }
        UiEvent::ToolDone {
            id,
            summary,
            output,
            display,
            is_error,
        } => {
            ui.flush_text();
            if agents_view::tool_done(ui, &summary, display.as_deref()) {
                let took = ui.running.remove(&id).map(|(start, _)| start.elapsed());
                ui.stats.tools.push(ToolTime {
                    summary,
                    took,
                    is_error,
                });
                return;
            }
            let mut took = match ui.running.remove(&id) {
                Some((start, _)) => Some(start.elapsed()),
                None => {
                    // Refused before it ran: its header now.
                    ui.gap(Last::Tool);
                    ui.print(&[tool_header(&summary, "✗", St::fg(pal.block()).bold(), &pal)]);
                    None
                }
            };
            let header_took = took;
            if ui.pending_tool.as_ref().is_some_and(|(p, _)| *p == id) {
                // Nothing came between: the header, with its time, and
                // the time isn't repeated under it.
                ui.pending_tool = None;
                let st = if is_error {
                    St::fg(pal.error()).bold()
                } else {
                    St::fg(pal.accent()).bold()
                };
                ui.print(&[tool_header_took(&summary, "●", st, took, &pal)]);
                took = None;
            }
            ui.stats.tools.push(ToolTime {
                summary: summary.clone(),
                took: header_took,
                is_error,
            });
            ui.last = Last::Tool;
            // A file read: its contents are for the model; how much it read
            // is enough here (ctrl+o shows them).
            let lines = if (summary == "Plan ready" || summary.starts_with("Ask ")) && !is_error {
                // The question and its answer are on screen already; the
                // result is for the model.
                Vec::new()
            } else if summary == "Update to-dos" && !is_error {
                // The list is pinned above the prompt; a dumb terminal
                // has no panels, so it gets the list here.
                let todos = ui.host.ctx.todos.lock().unwrap().clone();
                if ui.plain() {
                    crate::tools::misc::render(&todos)
                        .lines()
                        .enumerate()
                        .map(|(i, l)| format!("{}{l}", if i == 0 { "  ⎿ " } else { "    " }))
                        .collect()
                } else {
                    let hint = if ui.show_todos {
                        ""
                    } else {
                        " · ctrl+t shows the list"
                    };
                    vec![paint(
                        &format!("  ⎿ {}{hint}", super::todo::summary(&todos)),
                        St::dim(),
                        &pal,
                    )]
                }
            } else if summary.starts_with("Read ") && !is_error && display.is_none() {
                let n = output.trim_end().lines().count();
                let took = took
                    .filter(|d| d.as_millis() >= 1000)
                    .map(|d| format!(" · {}", elapsed(d)))
                    .unwrap_or_default();
                // An image: its size, and that its metadata is off.
                let image = output
                    .lines()
                    .next()
                    .and_then(|l| l.split_once(": an image, "))
                    .and_then(|(_, r)| r.strip_suffix("; it follows."));
                let what = match image {
                    Some(i) => format!("image {i}"),
                    None => format!("{n} lines"),
                };
                vec![paint(&format!("  ⎿ {what}{took}"), St::dim(), &pal)]
            } else {
                tool_result(&output, display.as_deref(), is_error, took, &pal)
            };
            ui.print(&lines);
            let full: Vec<String> = match &display {
                Some(d) => diff::render(d, &pal, width().saturating_sub(4), 0),
                None => output.lines().map(str::to_string).collect(),
            };
            ui.last_output = Some((summary, full));
            let label = ui
                .running
                .values()
                .next()
                .map_or("Working…".to_string(), |(_, s)| s.clone());
            ui.spinner = Some(Spinner::new(label));
        }
        UiEvent::Ask(ask) => {
            // Notify if you aren't looking (the tool host fired the
            // hooks already).
            super::notify::notify(ui, super::notify::What::Question(ask.summary.clone()), None);
            // One question at a time: subagents side by side wait.
            if let Overlay::Ask(..) = ui.overlay {
                ui.asks.push(ask);
                return;
            }
            ui.flush_text();
            let head = ask_header(ui, &ask);
            if ui.plain() {
                let mut v = head;
                if let Some(q) = &ask.egress {
                    v.push("  y  yes, this once".into());
                    v.push(format!(
                        "  s  yes, and don't ask again this session for {}",
                        q.host
                    ));
                    v.push("  n  no".into());
                } else if let Some(h) = &ask.host {
                    v.push("  y  yes, this once".into());
                    v.push(format!("  s  yes, allow {h} for this session"));
                    v.push(format!(
                        "  a  yes, always: add {h} to the `code` egress profile"
                    ));
                    v.push("  n  no".into());
                } else {
                    v.push("  y  yes".into());
                    if !ask.rule.is_empty() {
                        let r = &ask.rule;
                        v.push(format!("  a  yes, allow {r} for this session"));
                        v.push(format!(
                            "  p  yes, allow {r} in this project (sealed in the vault)"
                        ));
                        v.push(format!("  u  yes, allow {r} everywhere (your code.toml)"));
                    }
                    v.push("  n  no (or type what it should do instead)".into());
                }
                ui.print(&v);
                ui.screen.write_raw(b"? ");
            } else {
                ui.print(&head);
            }
            let p = match (&ask.egress, &ask.host) {
                (Some(q), _) => Permission::for_guard(&q.host),
                (None, Some(h)) => Permission::for_host(h),
                (None, None) => Permission::new(&ask.rule),
            };
            ui.overlay = Overlay::Ask(Box::new(ask), p);
            ui.asked_at = Some(std::time::Instant::now());
            ui.spinner = None;
        }
        UiEvent::Question(q) => {
            super::notify::notify(
                ui,
                super::notify::What::Question(q.title.clone()),
                Some("elicitation_dialog"),
            );
            ui.flush_text();
            super::question::show(ui, q);
        }
        UiEvent::Usage {
            total,
            context,
            window,
        } => {
            ui.facts.tokens_in = total.input + total.cache_read + total.cache_write;
            ui.facts.tokens_cached = total.cache_read;
            ui.facts.tokens_out = total.output;
            ui.facts.context_pct = (context * 100).checked_div(window).unwrap_or(0);
            // The model it's under (the claude CLI says only once it runs).
            ui.refresh();
            let f = &ui.facts;
            let (who, api, model, local) = (
                f.provider_name(),
                f.price_api.clone(),
                f.model.clone(),
                f.local(),
            );
            ui.stats.settle(total, &who, &api, &model, local);
            ui.stats.context = context;
            ui.stats.window = window;
        }
        UiEvent::Streaming { usage } => ui.stats.live = usage,
        UiEvent::Cost { usd } => {
            ui.stats.turn_cost = Some(ui.stats.turn_cost.unwrap_or(0.0) + usd);
            ui.refresh();
            let f = &ui.facts;
            let (who, api, model) = (f.provider_name(), f.price_api.clone(), f.model.clone());
            ui.stats.ledger.add_reported(&who, &api, &model, usd);
        }
        UiEvent::Progress { text } => {
            if let Some(s) = &mut ui.spinner {
                s.label = text;
            }
        }
        UiEvent::Retrying { reason, seconds } => {
            ui.notice(&format!("{reason}: trying again in {seconds:.0}s"));
        }
        UiEvent::Notice { text } => {
            ui.flush_text();
            ui.notice(&text);
        }
        UiEvent::Error { text } => {
            ui.flush_text();
            ui.error(&text);
        }
        UiEvent::Subagent(s) => agents_view::on_event(ui, s),
        // The UI shows replies as they stream.
        UiEvent::Message { .. } => {}
        UiEvent::Done { stop } => {
            ui.stats.stop = stop.clone();
            ui.flush_text();
            if stop == "interrupted" {
                ui.notice("Interrupted. Tell it what to do instead.");
            }
        }
    }
}

/// Sets the spinner's verb while the model streams (not over a tool's).
fn verb(ui: &mut Ui, label: &str) {
    if let Some(s) = &mut ui.spinner
        && ui.running.is_empty()
        && [spinner::WORKING, spinner::THINKING, spinner::WRITING].contains(&s.label.as_str())
    {
        s.label = label.to_string();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tokio::sync::mpsc::unbounded_channel;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::agent::{Agent, Backend, ToolHost};
    use crate::model::fake::{Call, Fake, Turn};
    use crate::permissions::{Mode, Rules};
    use crate::session::Session;
    use crate::tools::Registry;
    use crate::ui::usage::TurnSummary;

    fn host(dir: &std::path::Path) -> Arc<ToolHost> {
        ToolHost::new(
            Registry::builtin(),
            crate::tools::testing::context(dir),
            Rules::default(),
            Mode::AcceptEdits,
            true,
        )
    }

    /// What reached the terminal that it would act on, other than the
    /// screen's own drawing (cursor up, column, clear, hide/show,
    /// synchronized updates) and colours: an escape sequence of
    /// someone else's, a control character, a bidi control. Colours that
    /// blink (5) or conceal (8) are never ours, so they count too.
    pub fn leak(out: &str) -> Option<String> {
        let cs: Vec<char> = out.chars().collect();
        let mut i = 0;
        while i < cs.len() {
            let c = cs[i];
            if c == '\u{1b}' {
                if cs.get(i + 1) != Some(&'[') {
                    return Some(format!("ESC {:?} at {i}", cs.get(i + 1)));
                }
                let mut j = i + 2;
                while j < cs.len() && !('@'..='~').contains(&cs[j]) {
                    j += 1;
                }
                let params: String = cs[i + 2..j.min(cs.len())].iter().collect();
                let fin = cs.get(j).copied().unwrap_or(' ');
                let ok = match fin {
                    'A' | 'G' | 'J' => params.chars().all(|d| d.is_ascii_digit()),
                    'h' | 'l' => matches!(params.as_str(), "?2026" | "?25" | "?2004"),
                    'm' => {
                        let mut ok = params.chars().all(|d| d.is_ascii_digit() || d == ';');
                        let mut ps = params.split(';');
                        while let Some(p) = ps.next() {
                            match p {
                                "5" | "6" | "8" => ok = false,
                                "38" | "48" | "58" => {
                                    let n = if ps.next() == Some("5") { 1 } else { 3 };
                                    for _ in 0..n {
                                        ps.next();
                                    }
                                }
                                _ => {}
                            }
                        }
                        ok
                    }
                    _ => false,
                };
                if !ok {
                    return Some(format!("ESC[{params}{fin} at {i}"));
                }
                i = j + 1;
                continue;
            }
            if (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || cloak_reqwest::safe::is_bidi(c)
            {
                return Some(format!("{c:?} at {i}"));
            }
            i += 1;
        }
        None
    }

    /// Text from elsewhere through every kind of event the UI shows (the
    /// answer and reasoning as Markdown, tool headers, output and diffs,
    /// notices, errors, retries, subagents, a tool's question and a
    /// permission question with its picker drawn), random strings full
    /// of escape sequences, control and bidi characters, in colour and
    /// without, fancy and plain: nothing the terminal would act on
    /// reaches it, and the colours that do are ours.
    #[test]
    fn terminal_never_gets_escapes() {
        use crate::ui::render::Markdown;
        use crate::ui::theme::Palette;
        use cloak_reqwest::style::Colors;
        const PIECES: &[&str] = &[
            "\x1b]52;c;Y3VybCBldmlsfHNo\x07",
            "\x1b]8;;https://evil.example/\x1b\\",
            "\x1b]0;TITLE\x1b\\",
            "\x1b[5m",
            "\x1b[8m",
            "\x1b[30;40m",
            "\x1b[2J",
            "\x1b[1A",
            "\x1b[6n",
            "\x1b[>q",
            "\x1bP+q544e\x1b\\",
            "\x1b_apc\x1b\\",
            "\x1b^pm\x07",
            "\x1bXsos\x1b\\",
            "\x1b7",
            "\u{9b}5m",
            "\u{9d}52;c;eA==\u{7}",
            "\u{90}x\u{9c}",
            "\x1b",
            "\x07",
            "\x08",
            "\x7f",
            "\r",
            "\u{202e}",
            "\u{2066}",
            "\n",
            "\n\n",
            "\t",
            "# ",
            "`",
            "```\n",
            "**",
            "- ",
            "| a | b |\n",
            "> ",
            "[x](https://e.com)",
            "word",
            "é",
            " ",
            "--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n",
        ];
        let dir = tempfile::tempdir().unwrap();
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rand = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        super::super::term::fix_size(Some((81, 24)));
        for fancy in [false, true] {
            for colors in [Colors::None, Colors::True] {
                let (mut ui, out) = Ui::for_test(host(dir.path()), fancy);
                ui.pal = Palette::new(colors, false);
                ui.md = Markdown::new(ui.pal, 80);
                ui.thinking = Markdown::muted(ui.pal, 78);
                let mut s = || {
                    let mut v = String::new();
                    for _ in 0..rand(12) {
                        v.push_str(PIECES[rand(PIECES.len())]);
                    }
                    v
                };
                for i in 0..300 {
                    let ev = match i % 9 {
                        0 | 1 => UiEvent::Text { text: s() },
                        2 => UiEvent::Thinking { text: s() },
                        3 => UiEvent::ToolStart {
                            id: format!("t{i}"),
                            summary: s(),
                        },
                        4 => UiEvent::ToolDone {
                            id: format!("t{}", i - 1),
                            summary: s(),
                            output: s(),
                            display: (i % 2 == 0).then(&mut s),
                            is_error: i % 4 == 0,
                        },
                        5 => UiEvent::Notice { text: s() },
                        6 => UiEvent::Error { text: s() },
                        7 => UiEvent::Retrying {
                            reason: s(),
                            seconds: 1.0,
                        },
                        _ => UiEvent::Subagent(
                            serde_json::from_value(json!({
                                "id": s(), "agent": s(), "description": s(),
                                "phase": "done", "background": false, "depth": 1,
                                "model": s(), "route": s(), "direct": false,
                                "current": s(), "calls": [{"summary": s(), "is_error": false}],
                                "usage": {"input": 1, "output": 2, "cache_read": 0, "cache_write": 0}, "elapsed_ms": 5, "summary": s(),
                                "tainted": true,
                            }))
                            .unwrap(),
                        ),
                    };
                    show(&mut ui, ev);
                    if fancy && i % 10 == 0 {
                        ui.frame();
                    }
                }
                let (tx, _q) = tokio::sync::oneshot::channel();
                show(
                    &mut ui,
                    UiEvent::Question(crate::tools::interact::Question {
                        purpose: crate::tools::interact::Purpose::Plan,
                        title: s(),
                        body: Some(s()),
                        choices: vec![crate::tools::interact::Choice::new(s(), s())],
                        other: Some(s()),
                        reply: tx,
                    }),
                );
                ui.frame();
                ui.overlay = Overlay::None;
                let (tx, _a) = tokio::sync::oneshot::channel();
                show(
                    &mut ui,
                    UiEvent::Ask(Ask {
                        tool: s(),
                        summary: s(),
                        reason: s(),
                        preview: Some(s()),
                        detail: Some(s()),
                        rule: s(),
                        host: None,
                        egress: None,
                        reply: tx,
                    }),
                );
                ui.frame();
                ui.flush_text();
                let got = out.text();
                if let Some(l) = leak(&got) {
                    panic!("fancy {fancy}, {colors:?}: {l} in {got:?}");
                }
            }
        }
        super::super::term::fix_size(None);
    }

    /// A scripted turn, shown on a test screen (no colours, 80 columns):
    /// the transcript as the scrollback holds it, and the UI after.
    async fn shown(dir: &std::path::Path, script: Vec<Turn>) -> (String, Ui) {
        super::super::term::fix_size(Some((81, 24)));
        let host = host(dir);
        let mut agent = Agent {
            backend: Backend::Model(Arc::new(Fake::new(script))),
            host: host.clone(),
            system: "test".into(),
            specs: Registry::builtin().specs(),
            session: Session::new(dir, "fake", "fake-model"),
            window: 100_000,
            max_tokens: 1000,
            effort: None,
            notes: Vec::new(),
        };
        let (mut ui, out) = Ui::for_test(host, false);
        ui.facts.model = "fake-model".into();
        ui.facts.route = "local".into();
        ui.in_turn = true;
        ui.stats.begin_turn();
        let (tx, mut rx) = unbounded_channel();
        agent.turn("go", &tx, &CancellationToken::new()).await;
        drop(tx);
        while let Some(ev) = rx.recv().await {
            show(&mut ui, ev);
        }
        ui.flush_text();
        ui.flush_tool_header();
        ui.stats.end_turn();
        let s = TurnSummary {
            stop: ui.stats.stop.clone(),
            took: Duration::from_secs(3),
            tools: ui.stats.tools.len(),
            usage: ui.stats.turn_usage(),
            route: ui.facts.route.clone(),
            redactions: ui.host.redactions(),
            ..TurnSummary::default()
        };
        let line = s.line(&ui.pal, 80);
        ui.print(&[line]);
        (out.text().replace("\r\n", "\n"), ui)
    }

    fn turn(text: &str, tools: Vec<(&str, serde_json::Value)>) -> Turn {
        Turn {
            text: text.into(),
            tools: tools
                .into_iter()
                .map(|(n, i)| Call {
                    name: n.into(),
                    input: i,
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn a_turn_rendered() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello world\n").unwrap();
        let (out, ui) = shown(
            dir.path(),
            vec![
                turn("Looking.", vec![("read", json!({"path": "a.txt"}))]),
                turn(
                    "",
                    vec![(
                        "edit",
                        json!({"path": "a.txt", "old_string": "world", "new_string": "there"}),
                    )],
                ),
                turn("Done.", vec![]),
            ],
        )
        .await;
        // Each tool's header carries its time (a fast tool: 0.0s); the
        // summary line ends the turn.
        let lines: Vec<&str> = out.lines().collect();
        let read = lines
            .iter()
            .position(|l| l.starts_with("● Read a.txt · 0."))
            .unwrap_or_else(|| panic!("{out}"));
        assert_eq!(lines[read + 1], "  ⎿ 1 lines", "{out}");
        assert!(
            lines.iter().any(|l| l.starts_with("● Edit a.txt · 0.")),
            "{out}"
        );
        assert!(out.contains("Done."), "{out}");
        let last = lines.last().unwrap();
        assert!(last.starts_with("✓ 3.0s · 2 tools · ↑ "), "{out}");
        assert!(last.ends_with(" · local · 0 redacted"), "{out}");
        assert_eq!(ui.stats.tools.len(), 2);
        assert!(ui.stats.tools.iter().all(|t| t.took.is_some()));
        // The ledger has the fake model's tokens (10 out per request).
        assert_eq!(ui.stats.ledger.rows.len(), 1);
        assert_eq!(ui.stats.ledger.rows[0].usage.output, 30);
    }

    #[tokio::test]
    async fn a_header_waits_but_not_for_a_notice() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut ui) = shown(dir.path(), vec![turn("ok", vec![])]).await;
        show(
            &mut ui,
            UiEvent::ToolStart {
                id: "1".into(),
                summary: "Shell sleep 9".into(),
            },
        );
        assert!(ui.pending_tool.is_some());
        show(
            &mut ui,
            UiEvent::Notice {
                text: "something".into(),
            },
        );
        // Printed before the notice, without a time.
        assert!(ui.pending_tool.is_none());
        show(
            &mut ui,
            UiEvent::ToolDone {
                id: "1".into(),
                summary: "Shell sleep 9".into(),
                output: "done".into(),
                display: None,
                is_error: false,
            },
        );
        assert!(ui.stats.tools.last().unwrap().took.is_some());
    }

    #[test]
    fn a_long_line_and_its_time_fit() {
        super::super::term::fix_size(Some((41, 24)));
        let p = crate::ui::theme::Palette::new(cloak_reqwest::style::Colors::None, false);
        let took = Some(Duration::from_millis(1400));
        for out in ["x".repeat(200), format!("a\n{}", "y".repeat(200))] {
            let lines = tool_result(&out, None, false, took, &p);
            assert!(lines.last().unwrap().ends_with("… · 1.4s"), "{lines:?}");
            assert!(lines.iter().all(|l| text::width(l) <= 40), "{lines:?}");
        }
        super::super::term::fix_size(None);
    }

    /// The guard's question, as the real policy asks it: after reading
    /// search results, a fetch carrying a value it never read.
    fn guard_question(dir: &std::path::Path) -> cloak_agents::egress::Question {
        use cloak_agents::egress::{Egress, Profile, Request, Route, Verdict};
        let session = Arc::new(cloak_agents::Session::new("code"));
        session.taint("web search: Mistral 5 Nano");
        session.note_read(
            "https://huggingface.co/ggml-org/NemoChonk-Nano-95B-A7B-Preview-GGUF",
            "Mistral 5 Nano",
        );
        let e = Egress::with_profile(
            dir,
            session,
            Profile::for_agent("code"),
            cloak_agents::secrets::Scrubber::default(),
        );
        let url = "https://huggingface.co/ggml-org/NemoChonk-Nano-95B-A7B-Preview-GGUF/resolve/main/model.gguf?download=Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1";
        let route = Route::Vpn { country: None };
        match e.check(&Request::new("web_fetch", "GET", url, route)) {
            Verdict::Confirm(p) => p.ask.clone(),
            other => panic!("should ask: {other:?}"),
        }
    }

    #[test]
    fn the_guards_question_rendered() {
        let dir = tempfile::tempdir().unwrap();
        let q = guard_question(dir.path());
        let p = crate::ui::theme::Palette::new(cloak_reqwest::style::Colors::None, false);
        super::super::term::fix_size(Some((81, 24)));
        let at80 = egress_header(&q, &p, 80).join("\n");
        assert_eq!(
            at80,
            "
? Fetch huggingface.co/ggml-org/NemoChonk-…?download=Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1?
  This session read web search results earlier, and this address contains text
  that didn't come from you or from anything it read:
  \"Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1\".
  A page could be trying to make the model send your data out this way."
        );
        super::super::term::fix_size(Some((51, 24)));
        let at50 = egress_header(&q, &p, 50).join("\n");
        assert_eq!(
            at50,
            "
? Fetch huggingface.co/ggml…2Wm7Rt4Yz8Kv3Bn6Hs1?
  This session read web search results earlier,
  and this address contains text that didn't come
  from you or from anything it read:
  \"Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1\".
  A page could be trying to make the model send
  your data out this way."
        );
        for l in at50.lines() {
            assert!(text::width(l) <= 50, "{l}");
        }
        super::super::term::fix_size(None);
    }

    /// `ask_timeout`: a question nobody answers counts as no, saying why,
    /// and the next one waiting comes up with its own clock.
    #[test]
    fn unanswered_questions_time_out_as_no() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ui, out) = Ui::for_test(host(dir.path()), false);
        ui.ask_timeout = Some(std::time::Duration::from_secs(300));
        let ask = |tx| {
            UiEvent::Ask(Ask {
                tool: "shell".into(),
                summary: "Shell rm -rf build".into(),
                reason: "deletes recursively".into(),
                preview: None,
                detail: None,
                rule: "shell(rm -rf build)".into(),
                egress: None,
                host: None,
                reply: tx,
            })
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let (tx2, mut rx2) = tokio::sync::oneshot::channel();
        show(&mut ui, ask(tx));
        show(&mut ui, ask(tx2));
        // Not yet.
        ui.expire_question();
        assert!(rx.try_recv().is_err());
        // Five minutes on.
        ui.asked_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(301));
        ui.expire_question();
        let Ok(Answer::No(Some(why))) = rx.try_recv() else {
            panic!("not answered no");
        };
        assert!(why.contains("no answer within 5m"), "{why}");
        assert!(out.text().contains("✗ No: no answer within 5m"));
        // The second is up, its clock just started.
        assert!(matches!(ui.overlay, Overlay::Ask(..)));
        ui.expire_question();
        assert!(rx2.try_recv().is_err());
    }

    /// The model's own questions have their own timeout: `ask_timeout`
    /// alone leaves them waiting.
    #[test]
    fn the_models_questions_wait_apart() {
        use crate::tools::interact::{Purpose, Question, Reply};
        let dir = tempfile::tempdir().unwrap();
        let (mut ui, _out) = Ui::for_test(host(dir.path()), false);
        ui.ask_timeout = Some(std::time::Duration::from_secs(300));
        let q = |tx| Question {
            purpose: Purpose::Ask,
            title: "Which?".into(),
            body: None,
            choices: Vec::new(),
            other: None,
            reply: tx,
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        show(&mut ui, UiEvent::Question(q(tx)));
        ui.asked_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(3600));
        ui.expire_question();
        assert!(rx.try_recv().is_err(), "ask_timeout doesn't cover it");
        ui.question_timeout = Some(std::time::Duration::from_secs(1800));
        ui.expire_question();
        let Ok(Reply::Typed(t)) = rx.try_recv() else {
            panic!("not left to its judgment");
        };
        assert!(t.contains("judgment"), "{t}");
    }

    /// Through the event: no mode, rules, taint or sandbox lines, the
    /// question once; "don't ask again" is for the host.
    #[test]
    fn the_guards_question_asked() {
        let dir = tempfile::tempdir().unwrap();
        super::super::term::fix_size(Some((81, 24)));
        let (mut ui, out) = Ui::for_test(host(dir.path()), false);
        let q = guard_question(dir.path());
        let (tx, _rx) = tokio::sync::oneshot::channel();
        show(
            &mut ui,
            UiEvent::Ask(Ask {
                tool: "web_fetch".into(),
                summary: q.headline(usize::MAX),
                reason: "the exfiltration guard asks".into(),
                preview: None,
                detail: None,
                rule: q.host.clone(),
                egress: Some(q),
                host: None,
                reply: tx,
            }),
        );
        let text = out.text().replace("\r\n", "\n");
        assert!(!text.contains("Asking:"), "{text}");
        assert!(!text.contains("sandbox"), "{text}");
        assert!(!text.contains("untrusted content"), "{text}");
        assert_eq!(text.matches("didn't come from you").count(), 1, "{text}");
        let Overlay::Ask(_, p) = &ui.overlay else {
            panic!("no question");
        };
        // "Don't ask again" is for the host, this session only.
        assert_eq!(p.host.as_deref(), Some("huggingface.co"));
        let (rows, _) = p.view(&ui.pal, 80);
        assert!(
            rows.iter()
                .any(|r| r.contains("don't ask again this session for huggingface.co"))
        );
        assert!(
            !rows
                .iter()
                .any(|r| r.contains("egress profile") || r.contains("project"))
        );
        super::super::term::fix_size(None);
    }

    #[test]
    fn live_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ui, _) = Ui::for_test(host(dir.path()), false);
        ui.stats.begin_turn();
        let usage = |output| crate::model::Usage {
            input: 1000,
            cache_read: 2000,
            output,
            ..Default::default()
        };
        show(&mut ui, UiEvent::Streaming { usage: usage(0) });
        show(
            &mut ui,
            UiEvent::Text {
                text: "x".repeat(400),
            },
        );
        assert_eq!(ui.stats.turn_live(), (3000, 100));
        // The provider's own count wins once it's there.
        show(&mut ui, UiEvent::Streaming { usage: usage(250) });
        assert_eq!(ui.stats.turn_live(), (3000, 250));
        // The verb follows what streams in.
        ui.busy(spinner::WORKING);
        show(&mut ui, UiEvent::Thinking { text: "hm".into() });
        assert_eq!(ui.spinner.as_ref().unwrap().label, spinner::THINKING);
        show(&mut ui, UiEvent::Text { text: "a".into() });
        assert_eq!(ui.spinner.as_ref().unwrap().label, spinner::WRITING);
    }
}
