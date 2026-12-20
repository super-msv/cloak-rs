//! Subagents and background commands on screen.
//!
//! By default they're a list under the prompt (`[ui] agents = "below"`):
//! a row each, with its own spinner, what it's doing (`queued`, `waiting
//! for the model`, `streaming`, `running Grep x`, `no reply for 90s`),
//! its time, tool calls, tokens and route; finished ones stay a little
//! while, `/agents` lists them all. ↓ on an empty prompt moves the keys
//! into the list: enter opens a live view of one, over the whole screen
//! (its transcript as it comes, as `attach` shows a background session;
//! esc goes back to the session as it was), `s` stops it, `b`
//! sends a foreground agent to the background. Ctrl+b during a turn
//! sends the foreground agents and commands there.
//!
//! When a foreground agent is done its block goes into the scrollback
//! collapsed (`⎿ Done (7 tool uses · 22.9k tokens · 11s)` and the start
//! of its report), ctrl+o showing its tool calls and the whole report; a
//! background one's end is a line. `[ui] agents = "above"` shows the
//! running ones live above the prompt instead.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::agent::{ToolHost, UiEvent};
use crate::config::AgentsLayout;
use crate::subagent::{Doing, Hub, Phase, Status};
use crate::tools::shell::JobView;

use super::sessions::Transcript;
use super::spinner::{Spinner, elapsed};
use super::state::{Last, Overlay, Ui};
use super::text::{self, St, paint};
use super::theme::Palette;

/// How many lines of a report the collapsed block shows.
const REPORT_LINES: usize = 3;

/// The session's subagents, if it has them.
pub fn hub(host: &ToolHost) -> Option<Arc<Hub>> {
    host.subagents.get().map(|s| s.hub.clone())
}

/// `@agent-NAME` in a message: the user wants that subagent on it. The
/// model gets a note to start it with the `task` tool.
pub struct Mentions;

impl super::mentions::Provider for Mentions {
    fn list(&self, app: &crate::setup::App) -> Vec<(String, String)> {
        hub(&app.agent.host)
            .map(|h| {
                h.defs()
                    .into_iter()
                    .filter(|d| d.problem.is_none())
                    .map(|d| (format!("agent-{}", d.name), d.description))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn owns(&self, mention: &str) -> bool {
        mention.starts_with("agent-")
    }

    fn read<'a>(
        &'a self,
        app: &'a crate::setup::App,
        mention: &'a str,
    ) -> futures_util::future::LocalBoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let name = mention.trim_start_matches("agent-");
            let hub = hub(&app.agent.host).ok_or("no subagents in this session")?;
            if hub.def(name).is_none() {
                return Err(format!("no agent {name} (/agents lists them)"));
            }
            Ok(format!(
                "\n\n<system-note>The user asks for the {name} agent: start it with the task \
                 tool (agent \"{name}\") for this.</system-note>"
            ))
        })
    }

    fn trusted(&self) -> bool {
        true
    }
}

/// Waits until a subagent changes (never, without subagents).
pub async fn changed(host: Arc<ToolHost>) {
    match hub(&host) {
        Some(h) => h.changed().await,
        None => std::future::pending().await,
    }
}

/// Whether `summary` is the `task` tool's (`Agent explore(…)`).
pub fn is_agent(summary: &str) -> bool {
    summary.starts_with("Agent ") && summary.ends_with(')')
}

/// `22.9k`, `900`, `1.2M`.
pub fn tokens(n: u64) -> String {
    match n {
        0..1_000 => n.to_string(),
        1_000..1_000_000 => format!("{:.1}k", n as f64 / 1e3),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

/// `explore(Find callers)`, the name bold.
fn title(s: &Status, pal: &Palette, width: usize) -> String {
    let room = width.saturating_sub(text::width(&s.agent) + 2);
    format!(
        "{}({})",
        paint(&s.agent, St::PLAIN.bold(), pal),
        text::truncate(&s.description, room)
    )
}

/// The route, yellow when it's in the clear.
fn route(s: &Status, pal: &Palette) -> String {
    if s.direct {
        paint(&s.route, St::fg(pal.warn()).bold(), pal)
    } else {
        paint(&s.route, St::dim(), pal)
    }
}

/// A running agent's rows: its line and the tool it's on.
pub fn live_rows(s: &Status, pal: &Palette, w: usize) -> Vec<String> {
    let indent = "  ".repeat(s.depth.saturating_sub(1));
    let dot = paint("·", St::dim(), pal);
    if s.phase == Phase::Waiting {
        return vec![format!(
            "{indent}{} {} {}",
            paint("◇", St::dim(), pal),
            title(s, pal, w / 2),
            paint("· waiting for a free place", St::dim(), pal)
        )];
    }
    let facts = paint(
        &format!(
            "{} · {} tool{} · ↑ {} ↓ {}",
            elapsed(s.elapsed()),
            s.calls.len(),
            if s.calls.len() == 1 { "" } else { "s" },
            tokens(s.usage.input + s.usage.cache_read + s.usage.cache_write),
            tokens(s.usage.output)
        ),
        St::dim(),
        pal,
    );
    let mut v = vec![format!(
        "{indent}{} {} {dot} {} {dot} {facts}",
        paint("◆", St::fg(pal.accent()).bold(), pal),
        title(s, pal, w / 2),
        route(s, pal),
    )];
    let now = match (&s.current, s.calls.last()) {
        (Some(c), _) => c.clone(),
        (None, Some(c)) => c.summary.clone(),
        (None, None) => "thinking…".into(),
    };
    v.push(format!(
        "{indent}  {}",
        paint(
            &format!(
                "⎿ {}",
                text::truncate(&now, w.saturating_sub(6 + indent.len()))
            ),
            St::dim(),
            pal
        )
    ));
    v
}

/// A finished agent's block: its line, how it went, the start of its
/// report.
pub fn block(s: &Status, pal: &Palette, w: usize) -> Vec<String> {
    let mut head = format!(
        "{} {} {} {}",
        paint("◆", St::fg(pal.accent()).bold(), pal),
        title(s, pal, w / 2),
        paint("·", St::dim(), pal),
        route(s, pal),
    );
    if s.background {
        head.push_str(&paint(" · background", St::dim(), pal));
    }
    let (word, st) = match s.phase {
        Phase::Done => ("Done", St::dim()),
        Phase::Cancelled => ("Stopped", St::fg(pal.block())),
        _ => ("Failed", St::fg(pal.error())),
    };
    let mut v = vec![
        head,
        paint(
            &format!(
                "  ⎿ {word} ({} tool use{} · {} tokens · {})",
                s.calls.len(),
                if s.calls.len() == 1 { "" } else { "s" },
                tokens(s.tokens()),
                elapsed(s.elapsed())
            ),
            st,
            pal,
        ),
    ];
    if s.tainted {
        v.push(paint(
            "    ⚠ it read untrusted content: its report is treated as untrusted",
            St::fg(pal.warn()),
            pal,
        ));
    }
    let report: Vec<&str> = s
        .summary
        .as_deref()
        .unwrap_or("")
        .trim()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    for l in report.iter().take(REPORT_LINES) {
        v.push(paint(
            &format!("    {}", text::truncate(l, w.saturating_sub(5))),
            St::dim(),
            pal,
        ));
    }
    if report.len() > REPORT_LINES || !s.calls.is_empty() {
        let more = report.len().saturating_sub(REPORT_LINES);
        let what = match more {
            0 => "its tool calls".to_string(),
            n => format!("+{n} lines"),
        };
        v.push(paint(
            &format!("    … {what} (ctrl+o shows all)"),
            St::dim(),
            pal,
        ));
    }
    v
}

/// Everything about a finished agent, for ctrl+o: its calls, then its
/// report.
pub fn expanded(s: &Status) -> Vec<String> {
    let mut v: Vec<String> = s
        .calls
        .iter()
        .map(|c| format!("{} {}", if c.is_error { "✗" } else { "●" }, c.summary))
        .collect();
    if !v.is_empty() {
        v.push(String::new());
    }
    v.extend(
        s.summary
            .as_deref()
            .unwrap_or("")
            .lines()
            .map(str::to_string),
    );
    v
}

/// A finished agent's whole run, as `/agents` shows it (also after a
/// restart: runs are saved with the session): a line about it, the task
/// it was given, each step (its words, tool calls and their first result
/// line), and its report.
pub fn transcript(t: &crate::session::Transcript) -> Vec<String> {
    use crate::model::{Block, Role};
    let s = &t.status;
    let mut v = vec![format!(
        "{}({}) · {} · {} · {} tool call{} · {} tokens{}",
        s.agent,
        s.description,
        s.id,
        super::spinner::elapsed(std::time::Duration::from_millis(s.elapsed_ms)),
        s.calls.len(),
        if s.calls.len() == 1 { "" } else { "s" },
        tokens(s.tokens()),
        if s.tainted {
            " · read untrusted content"
        } else {
            ""
        }
    )];
    if t.messages.is_empty() {
        v.push(String::new());
        v.extend(expanded(s));
        return v;
    }
    for m in &t.messages {
        for b in &m.content {
            match b {
                Block::Text { text } if !text.trim().is_empty() => {
                    let who = if m.role == Role::User { "task" } else { "it  " };
                    for (i, l) in text.trim().lines().enumerate() {
                        v.push(format!("{} │ {l}", if i == 0 { who } else { "    " }));
                    }
                }
                Block::ToolUse { name, input, .. } => {
                    v.push(format!(
                        "  ● {name} {}",
                        crate::tools::one_line(&input.to_string(), 100)
                    ));
                }
                Block::ToolResult {
                    content, is_error, ..
                } => {
                    let n = content.lines().count();
                    v.push(format!(
                        "    ⎿ {}{}",
                        if *is_error { "✗ " } else { "" },
                        crate::tools::one_line(content, 100)
                    ));
                    if n > 1 {
                        v.push(format!("      … {} more lines", n - 1));
                    }
                }
                _ => {}
            }
        }
    }
    v
}

/// A tool started: the `task` tool's header waits for the block (on a
/// dumb terminal, a line says it started). Returns whether it was one.
pub fn tool_start(ui: &mut Ui, summary: &str) -> bool {
    if !is_agent(summary) {
        return false;
    }
    let pal = ui.pal;
    if ui.plain() {
        ui.gap(Last::Tool);
        let name = summary.trim_start_matches("Agent ");
        ui.print(&[format!("{} {name}", paint("◆", St::PLAIN, &pal))]);
    }
    ui.last = Last::Tool;
    true
}

/// A tool finished: the `task` tool's block, its numbers into the
/// stats. Returns whether it was one.
pub fn tool_done(ui: &mut Ui, summary: &str, display: Option<&str>) -> bool {
    if !is_agent(summary) {
        return false;
    }
    let Some(s) = display.and_then(|d| serde_json::from_str::<Status>(d).ok()) else {
        return false;
    };
    let pal = ui.pal;
    ui.gap(Last::Tool);
    let lines = block(&s, &pal, super::state::width());
    ui.print(&lines);
    ui.last = Last::Tool;
    ui.last_output = Some((summary.to_string(), expanded(&s)));
    count(ui, s);
    true
}

/// A finished subagent into the turn's stats, and its tokens into the
/// session's ledger (`/cost`) under its own model.
fn count(ui: &mut Ui, s: Status) {
    let api = if s.api.is_empty() {
        ui.facts.price_api.clone()
    } else {
        s.api.clone()
    };
    let provider = if s.provider.is_empty() {
        ui.facts.provider_name()
    } else {
        s.provider.clone()
    };
    ui.stats
        .ledger
        .add(&provider, &api, &s.model, s.local, &s.usage);
    ui.stats.agents.push(s);
}

/// A subagent's progress: the spinner says what the foreground ones do.
pub fn on_event(ui: &mut Ui, s: Status) {
    if s.background || !s.running() {
        return;
    }
    let label = match &s.current {
        Some(c) => format!("{}: {c}", s.agent),
        None => format!("Waiting for {}…", s.agent),
    };
    match &mut ui.spinner {
        Some(sp) => sp.label = label,
        None => ui.spinner = Some(Spinner::new(label)),
    }
}

/// Background agents that finished: a line each into the scrollback
/// (ctrl+o shows the last one's calls and report), their numbers into
/// the stats. Their reports go to the model on their own.
pub fn announce(ui: &mut Ui) {
    let Some(h) = hub(&ui.host) else {
        return;
    };
    let done = h.take_announcements();
    if done.is_empty() {
        return;
    }
    let pal = ui.pal;
    ui.flush_text();
    ui.screen.take_down();
    if ui.in_turn {
        ui.gap(Last::Tool);
    }
    for s in done {
        ui.print(&[notice_line(&s, &pal, super::state::width())]);
        ui.last_output = Some((format!("{}({})", s.agent, s.description), expanded(&s)));
        count(ui, s);
    }
    if !ui.in_turn {
        ui.print(&[String::new()]);
    }
    ui.last = Last::Tool;
}

/// The line a background agent's end gets in the scrollback.
pub fn notice_line(s: &Status, pal: &Palette, w: usize) -> String {
    let (word, st) = match s.phase {
        Phase::Done => ("finished", St::dim()),
        Phase::Cancelled => ("was stopped", St::fg(pal.block())),
        _ => ("failed", St::fg(pal.error())),
    };
    let mut facts = format!(
        " {word} · {} tool{} · {} tokens · {}",
        s.calls.len(),
        if s.calls.len() == 1 { "" } else { "s" },
        tokens(s.tokens()),
        elapsed(s.elapsed()),
    );
    if text::width(&facts) + 16 > w {
        // Narrow: the time and the tool count are enough.
        facts = format!(
            " {word} · {} tools · {}",
            s.calls.len(),
            elapsed(s.elapsed())
        );
    }
    let full = text::width(&s.agent) + text::width(&s.description) + 4;
    let more = " · its report goes to the model";
    if full + text::width(&facts) + text::width(more) <= w {
        facts.push_str(more);
    }
    let room = w.saturating_sub(text::width(&facts) + 2).max(12);
    format!(
        "{} {}{}",
        paint("◆", St::fg(pal.accent()).bold(), pal),
        title(s, pal, room),
        paint(&facts, st, pal)
    )
}

/// The panel above the prompt (`[ui] agents = "above"`): running agents,
/// the foreground ones live, the background ones a line each. In every
/// layout: the live view of one, when open.
pub fn panel(ui: &Ui, w: usize) -> Vec<String> {
    if let Some(v) = &ui.agents.watch {
        return v.rows(&ui.pal, w, super::viewer::room());
    }
    if ui.agents.layout != AgentsLayout::Above {
        return Vec::new();
    }
    let Some(h) = hub(&ui.host) else {
        return Vec::new();
    };
    let running = h.running();
    if running.is_empty() {
        return Vec::new();
    }
    let pal = &ui.pal;
    let mut v = Vec::new();
    // The foreground ones only while their turn runs.
    if ui.in_turn {
        for s in running.iter().filter(|s| !s.background) {
            v.extend(live_rows(s, pal, w));
        }
        if running.iter().any(|s| !s.background && s.depth == 1) {
            v.push(paint("    ctrl+b to background", St::dim(), pal));
        }
    }
    let bg: Vec<&Status> = running.iter().filter(|s| s.background).collect();
    for s in &bg {
        v.push(format!(
            "  {} {} {}",
            paint("⚙", St::dim(), pal),
            title(s, pal, w / 2),
            paint(
                &format!(
                    "· background · {} · {} tools{}",
                    elapsed(s.elapsed()),
                    s.calls.len(),
                    s.current
                        .as_deref()
                        .map(|c| format!(" · {}", text::truncate(c, 30)))
                        .unwrap_or_default()
                ),
                St::dim(),
                pal
            )
        ));
    }
    if !bg.is_empty() {
        v.push(paint("    /agents to see or stop them", St::dim(), pal));
    }
    v
}

// The list below the prompt.

/// How long a finished agent or command stays in the list.
const LINGER: Duration = Duration::from_secs(30);
/// Rows of agents and commands the list shows before "+N more".
const COMPACT_ROWS: usize = 4;
/// Rows `/agents` shows at once (it scrolls).
const ALL_ROWS: usize = 10;
/// After this long with nothing from the model, a row says so.
const QUIET: Duration = Duration::from_secs(30);

/// The list's state: where it is, what has the keys, the live view.
#[derive(Default)]
pub struct State {
    /// Where the list goes (`[ui] agents`).
    pub layout: AgentsLayout,
    /// The list has the keys: the selected row.
    pub focus: Option<usize>,
    /// `/agents`: every agent and command this session, not only the
    /// recent ones.
    pub all: bool,
    /// The live view of one, above the prompt.
    pub watch: Option<Watch>,
    /// Background agents' questions, from the hub.
    pub sink: Option<UnboundedReceiver<UiEvent>>,
}

/// Something in the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A subagent, by id.
    Agent(String),
    /// A background command, by job id.
    Job(u32),
}

/// A row's subject.
#[derive(Clone, Debug)]
pub enum Item {
    /// A subagent.
    Agent(Box<Status>),
    /// A background command.
    Job(JobView),
}

impl Item {
    fn target(&self) -> Target {
        match self {
            Item::Agent(s) => Target::Agent(s.id.clone()),
            Item::Job(j) => Target::Job(j.id),
        }
    }

    /// When it ended, if it did and we know.
    fn ended(&self) -> Option<Instant> {
        match self {
            Item::Agent(s) => s
                .started
                .filter(|_| !s.running())
                .map(|t| t + Duration::from_millis(s.elapsed_ms)),
            Item::Job(j) => j.ended,
        }
    }
}

/// What's in the list now: running agents and commands, then finished
/// ones (newest first) for a little while, or all of them with `all`.
pub fn items(host: &ToolHost, all: bool, now: Instant) -> Vec<Item> {
    let mut live = Vec::new();
    let mut ended = Vec::new();
    if let Some(h) = hub(host) {
        live.extend(h.running().into_iter().map(|s| Item::Agent(Box::new(s))));
        ended.extend(h.history().into_iter().map(|s| Item::Agent(Box::new(s))));
    }
    for j in host.ctx.jobs.views() {
        if j.ended.is_none() {
            live.push(Item::Job(j));
        } else {
            ended.push(Item::Job(j));
        }
    }
    let recent = |i: &Item| {
        all || i
            .ended()
            .is_some_and(|e| now.saturating_duration_since(e) < LINGER)
    };
    let mut ended: Vec<Item> = ended.into_iter().filter(recent).collect();
    ended.sort_by_key(|i| std::cmp::Reverse(i.ended()));
    live.extend(ended);
    live
}

/// A spinner frame of its own for each row (from when it started).
fn spin(started: Option<Instant>, now: Instant) -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let ms = started.map_or(0, |s| now.saturating_duration_since(s).as_millis());
    FRAMES[(ms / 100) as usize % FRAMES.len()]
}

/// What a running agent is doing, in a few words, and whether that's
/// worth a warning (nothing from the model for a long time).
pub fn doing(s: &Status, now: Instant) -> (String, bool) {
    let quiet = s
        .since
        .map(|t| now.saturating_duration_since(t))
        .unwrap_or_default();
    let stalled = |what: &str| {
        if quiet >= QUIET {
            (format!("no reply for {}", elapsed_whole(quiet)), true)
        } else {
            (what.to_string(), false)
        }
    };
    match s.phase {
        Phase::Waiting => ("queued".into(), false),
        Phase::Done => ("done".into(), false),
        Phase::Cancelled => ("stopped".into(), false),
        Phase::Failed => ("failed".into(), false),
        Phase::Running => match s.doing {
            Doing::Starting => ("starting".into(), false),
            Doing::Waiting => stalled("waiting for the model"),
            Doing::Streaming => stalled("streaming"),
            Doing::Thinking => stalled("thinking"),
            Doing::Retrying => (
                format!(
                    "retrying{}",
                    s.current
                        .as_deref()
                        .map(|c| format!(": {c}"))
                        .unwrap_or_default()
                ),
                true,
            ),
            Doing::Tool => (
                format!("running {}", s.current.as_deref().unwrap_or("a tool")),
                false,
            ),
        },
    }
}

/// `90s`, `3m 05s`.
fn elapsed_whole(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s")
    } else {
        format!("{}m {:02}s", s / 60, s % 60)
    }
}

/// One row: `❯ ⠹ explore(Find callers) · running Grep x · 12s · 3 tools
/// · 22.9k tokens · local`. What doesn't fit goes, the least important
/// first; the name and what it's doing stay.
pub fn item_row(item: &Item, selected: bool, pal: &Palette, w: usize, now: Instant) -> String {
    let sel = if selected {
        paint("❯", St::fg(pal.accent()).bold(), pal)
    } else {
        " ".into()
    };
    let (mark, mark_st, name, task, mut facts, state, warn) = match item {
        Item::Agent(s) => {
            let (mark, st) = match s.phase {
                Phase::Running => (spin(s.started, now), St::fg(pal.accent())),
                Phase::Waiting => ("◇", St::dim()),
                Phase::Done => ("✓", St::fg(pal.ok())),
                Phase::Cancelled => ("■", St::dim()),
                Phase::Failed => ("✗", St::fg(pal.error())),
            };
            let (state, warn) = doing(s, now);
            let took = match s.started {
                Some(t) if s.running() => now.saturating_duration_since(t),
                _ => s.elapsed(),
            };
            let mut facts = vec![
                elapsed(took),
                format!(
                    "{} tool{}",
                    s.calls.len(),
                    if s.calls.len() == 1 { "" } else { "s" }
                ),
                format!("{} tokens", tokens(s.tokens())),
                s.route.clone(),
            ];
            if s.background && s.running() {
                facts.push("background".into());
            }
            let indent = "  ".repeat(s.depth.saturating_sub(1));
            (
                mark,
                st,
                format!("{indent}{}", s.agent),
                s.description.clone(),
                facts,
                state,
                warn,
            )
        }
        Item::Job(j) => {
            let (mark, st) = match &j.status {
                None => (spin(Some(j.started), now), St::fg(pal.accent())),
                Some(s) if s.ends_with("code 0") => ("✓", St::fg(pal.ok())),
                Some(s) if s == "stopped" => ("■", St::dim()),
                Some(_) => ("✗", St::fg(pal.error())),
            };
            let took = j.ended.unwrap_or(now).saturating_duration_since(j.started);
            let state = match &j.status {
                None => "running".to_string(),
                Some(s) => s.replace("exited with code", "exit"),
            };
            (
                mark,
                st,
                format!("$ job {}", j.id),
                crate::tools::one_line(&j.command, 200),
                vec![elapsed(took)],
                state,
                false,
            )
        }
    };
    let task = cloak_reqwest::safe::line(&task).into_owned();
    let state = cloak_reqwest::safe::line(&state).into_owned();
    // ❯ ⠹ name(task) · state · facts…
    let fixed = 4 + text::width(&name) + 2;
    let used = |task_w: usize, facts: &[String]| {
        fixed
            + task_w
            + 3
            + text::width(&state)
            + facts.iter().map(|f| 3 + text::width(f)).sum::<usize>()
    };
    let min_task = text::width(&task).min(16);
    while !facts.is_empty() && used(min_task, &facts) > w {
        facts.pop();
    }
    let room = w.saturating_sub(used(0, &facts));
    let task = text::truncate(&task, room.max(min_task.min(room.max(1))));
    let mut state = state;
    let left = fixed + text::width(&task);
    if left + 3 + text::width(&state) > w {
        state = text::truncate(&state, w.saturating_sub(left + 3).max(1));
    }
    let state_st = if warn { St::fg(pal.warn()) } else { St::dim() };
    let dot = paint(" · ", St::dim(), pal);
    let mut row = format!(
        "{sel} {} {}({task}){dot}{}",
        paint(mark, mark_st, pal),
        paint(&name, St::PLAIN.bold(), pal),
        paint(&state, state_st, pal),
    );
    for f in &facts {
        row.push_str(&dot);
        row.push_str(&paint(f, St::dim(), pal));
    }
    row
}

/// Whether the list is drawn under the prompt now.
fn list_shown(ui: &Ui) -> bool {
    ui.agents.layout == AgentsLayout::Below || ui.agents.focus.is_some() || ui.agents.all
}

/// Something in the list moves (a spinner, a clock): the screen is drawn
/// again often.
pub fn animating(ui: &Ui) -> bool {
    if ui.agents.watch.is_some() {
        return true;
    }
    list_shown(ui)
        && (hub(&ui.host).is_some_and(|h| !h.running().is_empty())
            || ui.host.ctx.jobs.running() > 0)
}

/// Whether ctrl+b would move something to the background now: a
/// foreground agent of the main agent's, or a command it (or you, with
/// `!`) runs.
pub fn can_background(host: &ToolHost) -> bool {
    hub(host).is_some_and(|h| h.has_foreground()) || host.ctx.jobs.has_foreground(MAIN)
}

/// Who the main agent is to the jobs (its egress agent).
const MAIN: &str = "code";

/// Ctrl+b: the foreground agents and commands to the background. Returns
/// how many moved.
pub fn background_now(host: &ToolHost) -> usize {
    let agents = hub(host).map_or(0, |h| h.background_all());
    agents + host.ctx.jobs.background_foreground(MAIN)
}

/// The list under the prompt: a row per agent and command (at most four,
/// then "+N more"), and its keys.
pub fn below(ui: &Ui, w: usize) -> Vec<String> {
    if !list_shown(ui) {
        return Vec::new();
    }
    let now = Instant::now();
    let items = items(&ui.host, ui.agents.all, now);
    list_rows(
        &items,
        ui.agents.focus,
        ui.agents.all,
        ui.in_turn && can_background(&ui.host),
        ui.editor.buf.is_empty(),
        &ui.pal,
        w,
        now,
    )
}

/// The list's rows, from what's in it.
#[allow(clippy::too_many_arguments)]
pub fn list_rows(
    items: &[Item],
    focus: Option<usize>,
    all: bool,
    movable: bool,
    prompt_empty: bool,
    pal: &Palette,
    w: usize,
    now: Instant,
) -> Vec<String> {
    let mut v = Vec::new();
    if all {
        let head = if items.is_empty() {
            "Subagents and background commands: none this session"
        } else {
            "Subagents and background commands this session"
        };
        v.push(paint(&text::truncate(head, w), St::PLAIN.bold(), pal));
    }
    let max = if all { ALL_ROWS } else { COMPACT_ROWS };
    let n = items.len();
    // The window keeps the selected row in sight.
    let start = match focus {
        Some(f) if f >= max => f + 1 - max,
        _ => 0,
    };
    let shown = if n > max { max } else { n };
    let mut end = start + shown;
    // "+N more" takes a row of its own: one fewer item then.
    if n > max && focus.is_none() {
        end = start + max - 1;
    }
    for (i, item) in items.iter().enumerate().take(end).skip(start) {
        v.push(item_row(item, focus == Some(i), pal, w, now));
    }
    let more = n.saturating_sub(end - start);
    if more > 0 {
        v.push(paint(&format!("  +{more} more"), St::dim(), pal));
    }
    let keys: Vec<&str> = if focus.is_some() {
        let mut k = vec!["↑↓ select", "enter watch", "s stop"];
        if items
            .iter()
            .any(|i| matches!(i, Item::Agent(s) if s.running() && !s.background))
        {
            k.push("b background");
        }
        k.push("esc back");
        k
    } else {
        let mut k = Vec::new();
        if movable {
            k.push("ctrl+b to background");
        }
        if !items.is_empty() && prompt_empty {
            k.push("↓ to select");
        }
        k
    };
    if !keys.is_empty() {
        v.push(paint(
            &text::truncate(&format!("  {}", keys.join(" · ")), w),
            St::dim(),
            pal,
        ));
    }
    v
}

/// The live view of one agent or command: its transcript (or output) as
/// it comes, scrolled with the keys, following the end until you scroll
/// up.
pub struct Watch {
    target: Target,
    title: String,
    tr: Transcript,
    fed: usize,
    lines: Vec<String>,
    live: Vec<String>,
    top: usize,
    follow: bool,
    state: String,
}

impl Watch {
    fn new(target: Target, pal: Palette, w: usize) -> Watch {
        Watch {
            target,
            title: String::new(),
            tr: Transcript::new(pal, w.saturating_sub(2)),
            fed: 0,
            lines: Vec::new(),
            live: Vec::new(),
            top: 0,
            follow: true,
            state: String::new(),
        }
    }

    /// What it shows, caught up with what happened.
    fn refresh(&mut self, host: &ToolHost, pal: &Palette) {
        let now = Instant::now();
        match &self.target {
            Target::Agent(id) => {
                let Some(h) = hub(host) else {
                    return;
                };
                let log = h.log(id);
                // The last event again: it may have grown (streamed text).
                for (i, e) in log.iter().enumerate().skip(self.fed.saturating_sub(1)) {
                    let l = self.tr.event(i, e.clone());
                    self.lines.extend(l);
                }
                self.fed = log.len();
                self.live = self.tr.live();
                let s = h
                    .running()
                    .into_iter()
                    .chain(h.history())
                    .find(|s| &s.id == id);
                if let Some(s) = s {
                    // Saved without its conversation: its calls and report.
                    if log.is_empty() && self.lines.is_empty() {
                        self.lines = expanded(&s)
                            .iter()
                            .map(|l| cloak_reqwest::safe::text(l).into_owned())
                            .collect();
                    }
                    self.title = format!("{}({})", s.agent, s.description);
                    let (what, _) = doing(&s, now);
                    self.state = format!(
                        "{what} · {} · {} tool{} · {} tokens{}",
                        elapsed(s.elapsed()),
                        s.calls.len(),
                        if s.calls.len() == 1 { "" } else { "s" },
                        tokens(s.tokens()),
                        if s.background && s.running() {
                            " · background"
                        } else {
                            ""
                        }
                    );
                }
            }
            Target::Job(id) => {
                let out = host.ctx.jobs.peek(*id).unwrap_or_default();
                let out = cloak_reqwest::safe::text(&out).into_owned();
                self.lines = out.lines().map(|l| l.replace('\t', "    ")).collect();
                if let Some(j) = host.ctx.jobs.views().into_iter().find(|j| j.id == *id) {
                    self.title =
                        format!("$ job {}: {}", j.id, crate::tools::one_line(&j.command, 80));
                    let took = j.ended.unwrap_or(now).saturating_duration_since(j.started);
                    self.state = format!(
                        "{} · {}",
                        j.status.as_deref().unwrap_or("running"),
                        elapsed(took)
                    );
                }
            }
        }
        let _ = pal;
    }

    fn total(&self) -> usize {
        self.lines.len() + self.live.len()
    }

    /// Its rows: a title, the text (at most `room` rows), the keys.
    pub fn rows(&self, pal: &Palette, w: usize, room: usize) -> Vec<String> {
        let room = room.max(1);
        let n = self.total();
        let end_top = n.saturating_sub(room);
        let top = if self.follow {
            end_top
        } else {
            self.top.min(end_top)
        };
        let head = format!(
            "⎿ {} · {}",
            cloak_reqwest::safe::line(&self.title),
            self.state
        );
        let mut v = vec![paint(
            &text::truncate(&head, w.saturating_sub(1)),
            St::fg(pal.accent()).bold(),
            pal,
        )];
        if n == 0 {
            v.push(paint("  (nothing yet)", St::dim(), pal));
        }
        for l in self
            .lines
            .iter()
            .chain(self.live.iter())
            .skip(top)
            .take(room)
        {
            let l = format!("  {l}");
            v.push(if text::width(&l) >= w {
                text::truncate(&text::strip_ansi(&l), w.saturating_sub(1))
            } else {
                l
            });
        }
        let mut keys = String::new();
        if n > room {
            keys.push_str(&format!(
                "{}–{} of {n} · ↑↓ pgup pgdn scroll · ",
                top + 1,
                (top + room).min(n)
            ));
        }
        keys.push_str("s stop · ");
        if matches!(self.target, Target::Agent(_)) {
            keys.push_str("b background · ");
        }
        keys.push_str("esc back");
        v.push(paint(
            &text::truncate(&keys, w.saturating_sub(1)),
            St::dim(),
            pal,
        ));
        v
    }

    /// A key: scrolls, or says what to do.
    fn key(&mut self, k: &KeyEvent, room: usize) -> WatchKey {
        let n = self.total();
        let end_top = n.saturating_sub(room);
        let cur = if self.follow {
            end_top
        } else {
            self.top.min(end_top)
        };
        let next = match k.code {
            KeyCode::Esc | KeyCode::Left | KeyCode::Char('q') => return WatchKey::Close,
            KeyCode::Char('s' | 'x') => return WatchKey::Stop,
            KeyCode::Char('b') => return WatchKey::Background,
            KeyCode::Up | KeyCode::Char('k') => cur.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => cur + 1,
            KeyCode::PageUp => cur.saturating_sub(room),
            KeyCode::PageDown => cur + room,
            KeyCode::Home => 0,
            KeyCode::End => end_top,
            _ => return WatchKey::Pass,
        };
        self.top = next.min(end_top);
        self.follow = self.top >= end_top;
        WatchKey::Stay
    }
}

enum WatchKey {
    Stay,
    Close,
    Stop,
    Background,
    Pass,
}

/// Before the bottom area is drawn: the live view caught up, the
/// selection kept in the list.
pub fn refresh(ui: &mut Ui) {
    let pal = ui.pal;
    let host = ui.host.clone();
    if let Some(w) = &mut ui.agents.watch {
        w.refresh(&host, &pal);
    }
    if let Some(f) = ui.agents.focus {
        let n = items(&host, ui.agents.all, Instant::now()).len();
        if n == 0 && !ui.agents.all {
            ui.agents.focus = None;
        } else {
            ui.agents.focus = Some(f.min(n.saturating_sub(1)));
        }
    }
}

/// Opens the list with the keys on it: `/agents` (all of them) or ↓
/// (the recent ones).
pub fn open(ui: &mut Ui, all: bool) {
    ui.agents.all = all;
    ui.agents.focus = Some(0);
}

fn close(ui: &mut Ui) {
    ui.agents.focus = None;
    ui.agents.all = false;
}

/// Stops an agent or command.
fn stop(ui: &mut Ui, t: &Target) {
    let said = match t {
        Target::Agent(id) => match hub(&ui.host) {
            Some(h) if h.cancel(id) => format!("Stopping agent {id}."),
            _ => "It isn't running.".to_string(),
        },
        Target::Job(id) => match ui.host.ctx.jobs.kill(*id) {
            Ok(s) => s,
            Err(e) => e,
        },
    };
    ui.editor.hint = Some(said);
}

/// Sends a foreground agent to the background.
fn send_back(ui: &mut Ui, t: &Target) {
    let said = match t {
        Target::Agent(id) => match hub(&ui.host) {
            Some(h) if h.background(id) => format!("Agent {id} runs in the background now."),
            _ => "It isn't running in the foreground.".to_string(),
        },
        Target::Job(_) => "Commands in the list run in the background already.".to_string(),
    };
    ui.editor.hint = Some(said);
}

/// The live view's text rows: the whole screen less its title and keys.
pub fn watch_room() -> usize {
    super::term::size().1.saturating_sub(2).max(4)
}

/// A key for the list or the live view. Returns whether it took it (else
/// the editor gets it). ↓ on an empty prompt moves the keys into the
/// list.
pub fn key(ui: &mut Ui, k: &KeyEvent) -> bool {
    if k.kind == KeyEventKind::Release {
        return false;
    }
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    let room = watch_room();
    if let Some(w) = &mut ui.agents.watch {
        if ctrl {
            return false;
        }
        let target = w.target.clone();
        match w.key(k, room) {
            WatchKey::Stay => {}
            WatchKey::Close => ui.agents.watch = None,
            WatchKey::Stop => stop(ui, &target),
            WatchKey::Background => send_back(ui, &target),
            WatchKey::Pass => return false,
        }
        return true;
    }
    let now = Instant::now();
    if let Some(f) = ui.agents.focus {
        let list = items(&ui.host, ui.agents.all, now);
        let n = list.len();
        let target = list.get(f).map(Item::target);
        if ctrl && k.code == KeyCode::Char('c') {
            close(ui);
            return true;
        }
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') => close(ui),
            KeyCode::Up | KeyCode::Char('k') if f == 0 => close(ui),
            KeyCode::Up | KeyCode::Char('k') => ui.agents.focus = Some(f - 1),
            KeyCode::Down | KeyCode::Char('j') => {
                ui.agents.focus = Some((f + 1).min(n.saturating_sub(1)))
            }
            KeyCode::Enter | KeyCode::Right => {
                if let Some(t) = target {
                    let mut w = Watch::new(t, ui.pal, super::state::width());
                    w.refresh(&ui.host, &ui.pal);
                    ui.agents.watch = Some(w);
                }
            }
            KeyCode::Char('s' | 'x') => {
                if let Some(t) = target {
                    stop(ui, &t);
                }
            }
            KeyCode::Char('b') => {
                if let Some(t) = target {
                    send_back(ui, &t);
                }
            }
            // Anything else: back to the prompt, where it goes.
            _ => {
                close(ui);
                return false;
            }
        }
        return true;
    }
    if k.code == KeyCode::Down
        && k.modifiers.is_empty()
        && ui.editor.buf.is_empty()
        && ui.editor.menu.is_none()
        && !ui.editor.searching()
        && list_shown(ui)
        && !items(&ui.host, false, now).is_empty()
    {
        open(ui, false);
        return true;
    }
    false
}

/// A background agent's question, waiting on the hub: the next one.
pub async fn next_question(sink: &mut Option<UnboundedReceiver<UiEvent>>) -> Option<UiEvent> {
    match sink {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Whether a short turn should hand finished background agents' reports
/// to the model now (`[agents] wake_on_report`, nothing else going on).
pub fn wake_due(ui: &Ui) -> bool {
    matches!(ui.overlay, Overlay::None)
        && ui.editor.buf.is_empty()
        && hub(&ui.host).is_some_and(|h| h.wake_on_report && h.has_reports())
}

/// Before leaving: background agents still running are stopped, if you
/// say so. False: stay.
pub async fn confirm_exit(ui: &mut Ui, keys: &mut super::input::Keys) -> bool {
    let Some(h) = hub(&ui.host) else {
        return true;
    };
    let n = h.background_running();
    if n == 0 || ui.plain() {
        return true;
    }
    ui.screen.take_down();
    super::dialogs::confirm(
        ui,
        keys,
        vec![format!(
            "{n} background agent{} still running. Leave and stop {}?",
            if n == 1 { " is" } else { "s are" },
            if n == 1 { "it" } else { "them" }
        )],
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Usage;
    use crate::subagent::Call;
    use cloak_reqwest::style::Colors;

    fn status() -> Status {
        Status {
            id: "abc123".into(),
            agent: "explore".into(),
            description: "Find callers of Store::list".into(),
            phase: Phase::Running,
            background: false,
            depth: 1,
            provider: "ollama".into(),
            api: "openai-compatible".into(),
            local: true,
            model: "qwen3-coder".into(),
            route: "local".into(),
            direct: false,
            current: Some("Grep \"Store::list\"".into()),
            calls: vec![Call {
                summary: "Glob src/**".into(),
                is_error: false,
            }],
            usage: Usage {
                input: 22_000,
                output: 900,
                ..Usage::default()
            },
            elapsed_ms: 11_000,
            summary: None,
            tainted: false,
            routes: vec!["vpn".into()],
            started: None,
            doing: Doing::Tool,
            since: None,
        }
    }

    fn plain(s: &str) -> String {
        text::strip_ansi(s)
    }

    /// Three agents at once: each row has a spinner of its own that turns
    /// with time, its own state and its own clock.
    #[test]
    fn three_agents_each_animate_and_say_what_they_do() {
        let pal = Palette::new(Colors::None, false);
        let t0 = Instant::now();
        let mk = |id: &str, desc: &str, started_ms: u64, doing: Doing, since_ms: u64| {
            let mut s = status();
            s.id = id.into();
            s.description = desc.into();
            s.background = true;
            s.started = Some(t0 + Duration::from_millis(started_ms));
            s.doing = doing;
            s.since = Some(t0 + Duration::from_millis(since_ms));
            s.calls.clear();
            s
        };
        let a = mk("a", "Find callers", 0, Doing::Waiting, 0);
        let mut b = mk("b", "Read the docs", 130, Doing::Tool, 130);
        b.current = Some("Grep \"fn main\"".into());
        let c = mk("c", "Plan it", 260, Doing::Streaming, 260);
        let items: Vec<Item> = [a, b, c]
            .into_iter()
            .map(|s| Item::Agent(Box::new(s)))
            .collect();
        let at = |ms: u64| {
            let now = t0 + Duration::from_millis(ms);
            items
                .iter()
                .map(|i| plain(&item_row(i, false, &pal, 120, now)))
                .collect::<Vec<_>>()
        };
        let first = at(1_000);
        let later = at(1_250);
        for (i, (x, y)) in first.iter().zip(&later).enumerate() {
            // Its own spinner moved.
            let (sx, sy) = (x.chars().nth(2).unwrap(), y.chars().nth(2).unwrap());
            assert_ne!(sx, sy, "row {i} didn't animate: {x} / {y}");
        }
        // Each its own frame (they started apart).
        let marks: Vec<char> = first.iter().map(|r| r.chars().nth(2).unwrap()).collect();
        assert!(marks[0] != marks[1] && marks[1] != marks[2], "{marks:?}");
        assert!(
            first[0].contains("explore(Find callers) · waiting for the model"),
            "{}",
            first[0]
        );
        assert!(
            first[1].contains("· running Grep \"fn main\""),
            "{}",
            first[1]
        );
        assert!(first[2].contains("· streaming"), "{}", first[2]);
        // And its own clock, ticking.
        assert!(first[0].contains("· 1.0s ·"), "{}", first[0]);
        assert!(first[2].contains("· 0.7s ·"), "{}", first[2]);
        assert!(later[0].contains("· 1.2s ·"), "{}", later[0]);
        assert!(first.iter().all(|r| r.contains("· background")));
        // Long quiet: said, not taken for work.
        let quiet = at(95_000);
        assert!(quiet[0].contains("no reply for 1m 35s"), "{}", quiet[0]);
        assert!(quiet[2].contains("no reply for 1m 34s"), "{}", quiet[2]);
        assert!(quiet[1].contains("running Grep"), "{}", quiet[1]);
        // Queued past max_parallel.
        let mut q = status();
        q.phase = Phase::Waiting;
        let row = plain(&item_row(&Item::Agent(Box::new(q)), false, &pal, 120, t0));
        assert!(row.contains("· queued"), "{row}");
        assert!(row.contains('◇'), "{row}");
    }

    #[test]
    fn the_list_collapses_fits_and_says_its_keys() {
        let pal = Palette::new(Colors::None, false);
        let now = Instant::now();
        let mut items: Vec<Item> = (0..6)
            .map(|i| {
                let mut s = status();
                s.id = format!("a{i}");
                s.started = Some(now);
                Item::Agent(Box::new(s))
            })
            .collect();
        items.push(Item::Job(JobView {
            id: 1,
            command: "cargo test".into(),
            started: now,
            ended: Some(now),
            status: Some("exited with code 0".into()),
        }));
        let rows: Vec<String> = list_rows(&items, None, false, true, true, &pal, 100, now)
            .iter()
            .map(|r| plain(r))
            .collect();
        assert_eq!(rows.len(), 3 + 1 + 1, "{rows:#?}");
        assert_eq!(rows[3], "  +4 more");
        assert_eq!(rows[4], "  ctrl+b to background · ↓ to select");
        // Focused: the selected row marked, its keys, and it stays in sight.
        let rows: Vec<String> = list_rows(&items, Some(6), false, false, true, &pal, 100, now)
            .iter()
            .map(|r| plain(r))
            .collect();
        assert!(
            rows.iter()
                .any(|r| r.starts_with("❯ ✓ $ job 1(cargo test) · exit 0")),
            "{rows:#?}"
        );
        assert!(rows.last().unwrap().contains("enter watch · s stop"));
        // Narrow: the least important facts go, every row fits.
        for w in [40, 60, 80] {
            for r in list_rows(&items, Some(0), true, false, true, &pal, w, now) {
                assert!(text::width(&r) <= w, "{w}: {r}");
            }
        }
        let narrow = plain(&item_row(&items[0], false, &pal, 50, now));
        assert!(
            narrow.contains("explore(") && narrow.contains("running Grep"),
            "{narrow}"
        );
        assert!(!narrow.contains("local"), "{narrow}");
        // A background agent's end: one line, whatever the width.
        let mut done = status();
        done.phase = Phase::Done;
        for w in [50, 80, 140] {
            let l = notice_line(&done, &pal, w);
            assert!(text::width(&l) <= w, "{w}: {l}");
            assert!(plain(&l).contains("finished · 1 tool"), "{l}");
        }
        assert!(plain(&notice_line(&done, &pal, 140)).ends_with("its report goes to the model"));
    }

    #[test]
    fn keys_move_into_the_list_and_out() {
        use crate::permissions::{Mode, Rules};
        use crate::tools::{Registry, testing::context};
        let dir = tempfile::tempdir().unwrap();
        let host = ToolHost::new(
            Registry::builtin(),
            context(dir.path()),
            Rules::default(),
            Mode::Ask,
            true,
        );
        let hub = Hub::new(&Default::default(), vec![], None, None);
        crate::subagent::Spawner::new(hub.clone(), 0).attach(&host);
        let mut ui = Ui::for_tests(host);
        let k = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);
        // Nothing in it: ↓ is the editor's.
        assert!(!key(&mut ui, &k(KeyCode::Down)));
        hub.restore(&[crate::session::Transcript {
            status: {
                let mut s = status();
                s.phase = Phase::Done;
                s.summary = Some("found it".into());
                s
            },
            messages: Vec::new(),
        }]);
        // A finished one from before a restart doesn't linger...
        assert!(!key(&mut ui, &k(KeyCode::Down)));
        // ...but `/agents` lists it.
        open(&mut ui, true);
        assert_eq!(ui.agents.focus, Some(0));
        assert!(key(&mut ui, &k(KeyCode::Enter)));
        let w = ui.agents.watch.as_ref().unwrap();
        let rows: Vec<String> = w.rows(&ui.pal, 80, 10).iter().map(|r| plain(r)).collect();
        assert!(
            rows[0].starts_with("⎿ explore(Find callers of Store::list) · done"),
            "{rows:#?}"
        );
        assert!(rows.iter().any(|r| r.contains("found it")), "{rows:#?}");
        assert!(key(&mut ui, &k(KeyCode::Esc)));
        assert!(ui.agents.watch.is_none() && ui.agents.focus.is_some());
        assert!(key(&mut ui, &k(KeyCode::Esc)));
        assert!(ui.agents.focus.is_none() && !ui.agents.all);
        // Typing while focused goes back to the prompt.
        open(&mut ui, true);
        assert!(!key(&mut ui, &k(KeyCode::Char('h'))));
        assert!(ui.agents.focus.is_none());
    }

    #[test]
    fn rows_and_blocks() {
        let pal = Palette::new(Colors::None, false);
        let mut s = status();
        assert_eq!(
            live_rows(&s, &pal, 100),
            [
                "◆ explore(Find callers of Store::list) · local · 11s · 1 tool · ↑ 22.0k ↓ 900",
                "  ⎿ Grep \"Store::list\""
            ]
        );
        s.phase = Phase::Done;
        s.summary = Some("It's called from:\n\nsrc/a.rs:3\nsrc/b.rs:9\nsrc/c.rs:1".into());
        let b = block(&s, &pal, 100);
        assert_eq!(b[0], "◆ explore(Find callers of Store::list) · local");
        assert_eq!(b[1], "  ⎿ Done (1 tool use · 22.9k tokens · 11s)");
        assert_eq!(b[2], "    It's called from:");
        assert_eq!(b[5], "    … +1 lines (ctrl+o shows all)");
        assert_eq!(expanded(&s)[0], "● Glob src/**");
        s.phase = Phase::Cancelled;
        s.tainted = true;
        let b = block(&s, &pal, 100);
        assert!(b[1].starts_with("  ⎿ Stopped"));
        assert!(b[2].contains("untrusted"));
        assert!(is_agent("Agent explore(x)"));
        assert!(!is_agent("Agent of chaos"));
        assert_eq!(tokens(1_250_000), "1.2M");
    }
}
