//! The session's terminal state: what's on screen, what's running, what's
//! over the editor, and the turn's numbers (tokens, timings), plus the
//! small things every part of the UI does with it (print, refresh the
//! facts, suspend, redraw).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::agent::{Ask, ToolHost};
use crate::model::Usage;

use super::editor::Editor;
use super::history::History;
use super::models;
use super::picker::Permission;
use super::render::Markdown;
use super::spinner::Spinner;
use super::status::Facts;
use super::statusline::StatusLine;
use super::term::{self, RawGuard, Screen};
use super::text::{St, paint};
use super::theme::Palette;
use super::usage::Ledger;

/// What's over the editor while a turn runs. (Lists, text fields and
/// yes-or-no questions outside a turn are drawn by `dialogs::pick`.)
pub enum Overlay {
    /// Nothing: the editor shows.
    None,
    /// A permission question, and where its answer goes.
    Ask(Box<Ask>, Permission),
    /// A tool's question (`ask_user`, a plan to approve), and its choices.
    Question(
        Box<crate::tools::interact::Question>,
        super::question::Choices,
    ),
}

/// What was printed last, for the blank lines between kinds.
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Last {
    /// Nothing yet (or a break).
    Nothing,
    /// The answer.
    Text,
    /// Reasoning.
    Thinking,
    /// A tool.
    Tool,
}

/// A finished tool call: how long it took.
#[derive(Clone, Debug)]
pub struct ToolTime {
    /// Its one-line summary.
    pub summary: String,
    /// How long it ran (none: refused before it ran).
    pub took: Option<Duration>,
    /// It failed.
    pub is_error: bool,
}

/// The numbers of the session and of the turn running (or last run):
/// tokens, context, timings. Kept as events come in; shown by whatever
/// wants them (the footer, a turn summary).
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// The session's tokens so far.
    pub usage: Usage,
    /// Tokens in the context now.
    pub context: u64,
    /// The model's window.
    pub window: u64,
    /// When the turn started (none: no turn yet).
    pub turn_start: Option<Instant>,
    /// The session's tokens when it started.
    pub turn_usage_start: Usage,
    /// How long the last finished turn took.
    pub turn_took: Option<Duration>,
    /// The turn's finished tools, in order.
    pub tools: Vec<ToolTime>,
    /// The turn's finished subagents (and background ones that finished
    /// during it), with their tokens and durations.
    pub agents: Vec<crate::subagent::Status>,
    /// The request in flight: its tokens as reported so far.
    pub live: Usage,
    /// Characters of answer and reasoning streamed since the last
    /// finished request (an estimate of its output tokens until the
    /// provider says).
    pub live_chars: u64,
    /// The session's tokens and costs per provider and model.
    pub ledger: Ledger,
    /// What the backend said this turn cost by its own count (the claude
    /// CLI's estimate).
    pub turn_cost: Option<f64>,
    /// Secret values redacted from tool output when the turn started.
    pub turn_redactions_start: u64,
    /// The session's traffic per tool when the turn started.
    pub turn_traffic_start: std::collections::BTreeMap<String, cloak_agents::Traffic>,
    /// How the last turn ended (`end_turn`, `interrupted`, `error`...).
    pub stop: String,
}

impl Stats {
    /// A turn starts.
    pub fn begin_turn(&mut self) {
        self.turn_start = Some(Instant::now());
        self.turn_usage_start = self.usage;
        self.turn_took = None;
        self.tools.clear();
        self.agents.clear();
        self.live = Usage::default();
        self.live_chars = 0;
        self.turn_cost = None;
        self.stop.clear();
    }

    /// The turn's tokens so far, the request in flight included: (input
    /// with cache reads and writes, output). Output not yet reported is
    /// estimated from the text streamed (four characters a token).
    pub fn turn_live(&self) -> (u64, u64) {
        let t = self.turn_usage();
        let l = self.live;
        (
            t.input + t.cache_read + t.cache_write + l.input + l.cache_read + l.cache_write,
            t.output + l.output.max(self.live_chars / 4),
        )
    }

    /// A finished request's totals: the session's tokens now (what's new
    /// goes to `provider`'s `model` in the ledger).
    pub fn settle(&mut self, total: Usage, provider: &str, api: &str, model: &str, local: bool) {
        let (a, b) = (total, self.usage);
        let delta = Usage {
            input: a.input.saturating_sub(b.input),
            output: a.output.saturating_sub(b.output),
            cache_read: a.cache_read.saturating_sub(b.cache_read),
            cache_write: a.cache_write.saturating_sub(b.cache_write),
        };
        self.ledger.add(provider, api, model, local, &delta);
        self.usage = total;
        self.live = Usage::default();
        self.live_chars = 0;
    }

    /// The turn ended.
    pub fn end_turn(&mut self) {
        self.turn_took = self.turn_start.map(|s| s.elapsed());
    }

    /// Tokens used by this turn.
    pub fn turn_usage(&self) -> Usage {
        let (a, b) = (self.usage, self.turn_usage_start);
        Usage {
            input: a.input.saturating_sub(b.input),
            output: a.output.saturating_sub(b.output),
            cache_read: a.cache_read.saturating_sub(b.cache_read),
            cache_write: a.cache_write.saturating_sub(b.cache_write),
        }
    }
}

/// The session's terminal.
pub struct Ui {
    /// Colours.
    pub pal: Palette,
    /// The bottom area and the scrollback above it.
    pub screen: Screen,
    /// Raw mode, while it's on.
    pub guard: Option<RawGuard>,
    /// The prompt.
    pub editor: Editor,
    /// What's running, if anything.
    pub spinner: Option<Spinner>,
    /// The answer streaming in.
    pub md: Markdown,
    /// The reasoning streaming in.
    pub thinking: Markdown,
    /// What was printed last.
    pub last: Last,
    /// When ctrl+c was last pressed (twice leaves).
    pub last_interrupt: Option<Instant>,
    /// Tool calls running: id, when they started, their header.
    pub running: HashMap<String, (Instant, String)>,
    /// The last tool's whole output (ctrl+o).
    pub last_output: Option<(String, Vec<String>)>,
    /// That output, shown in place above the prompt (ctrl+o; again hides it).
    pub viewer: Option<super::viewer::Viewer>,
    /// Messages typed during a turn, sent after it.
    pub queued: Vec<String>,
    /// What the status line shows.
    pub facts: Facts,
    /// Tokens and timings.
    pub stats: Stats,
    /// The tools' host (mode, rules, taint, jobs).
    pub host: Arc<ToolHost>,
    /// What's over the editor.
    pub overlay: Overlay,
    /// Permission questions waiting for the one shown (subagents running
    /// side by side can ask at once).
    pub asks: Vec<Ask>,
    /// `ask_timeout`: how long a question waits before it counts as no.
    pub ask_timeout: Option<Duration>,
    /// `question_timeout`: the same for the model's own questions.
    pub question_timeout: Option<Duration>,
    /// When the question shown came up.
    pub asked_at: Option<std::time::Instant>,
    /// The to-do list is shown in full (ctrl+t), not only its count.
    pub show_todos: bool,
    /// A turn (or something like one) is running.
    pub in_turn: bool,
    /// The project's prompt history on disk.
    pub history: Option<History>,
    /// The CLI agent (claude or codex), when that's the provider (for
    /// the model it uses).
    pub cli: Option<Arc<dyn crate::cli_backend::Cli>>,
    /// `/audit follow`: the latest connections pinned above the prompt.
    pub audit_follow: bool,
    /// Offline mode, the route and the redaction preview ([`super::privacy`]).
    pub privacy: super::privacy::State,
    /// A tool's header not printed yet: its call's id and summary. It's
    /// printed when the tool ends, with how long it took, or before
    /// anything else that's printed first.
    pub pending_tool: Option<(String, String)>,
    /// The custom status line (`statusline` in code.toml), if set.
    pub statusline: Option<StatusLine>,
    /// A `/loop` or `/goal` running on its own ([`super::autorun`]).
    pub auto: super::autorun::Auto,
    /// The list of subagents and background commands, and the live view
    /// of one ([`super::agents_view`]).
    pub agents: super::agents_view::State,
}

/// The width to lay out for.
pub fn width() -> usize {
    term::size().0.saturating_sub(1).max(20)
}

impl Ui {
    /// On a dumb terminal: lines only.
    pub fn plain(&self) -> bool {
        !self.screen.fancy
    }

    /// Prints lines into the scrollback (a tool's header still waiting
    /// first).
    pub fn print(&mut self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        self.flush_tool_header();
        self.screen.print(lines);
    }

    /// Prints the waiting tool header, without its time (something else
    /// is printed before the tool ends).
    pub fn flush_tool_header(&mut self) {
        if let Some((_, summary)) = self.pending_tool.take() {
            let h = super::events::tool_header(
                &summary,
                "●",
                St::fg(self.pal.accent()).bold(),
                &self.pal,
            );
            self.screen.print(&[h]);
        }
    }

    /// A blank line when the kind of output changes.
    pub fn gap(&mut self, next: Last) {
        if self.last != Last::Nothing && self.last != next {
            self.print(&[String::new()]);
        }
        self.last = next;
    }

    /// Shows a spinner saying `label`, starting now.
    pub fn busy(&mut self, label: impl Into<String>) {
        self.spinner = Some(Spinner::new(label));
    }

    /// The facts that change under the session (mode, taint, jobs, the
    /// claude CLI's model).
    pub fn refresh(&mut self) {
        self.facts.mode = self.host.mode();
        self.facts.taint = self.host.taint_source();
        self.facts.jobs = self.host.ctx.jobs.running();
        self.facts.cost = self.stats.ledger.cost();
        if let Some(c) = &self.cli {
            self.facts.model = models::cli_model(c.as_ref(), false);
        }
    }

    /// The text so far (reasoning, then the answer) into the scrollback.
    pub fn flush_text(&mut self) {
        let t: Vec<String> = self
            .thinking
            .finish()
            .into_iter()
            .map(|l| format!("  {l}"))
            .collect();
        self.print(&t);
        let m = self.md.finish();
        self.print(&m);
    }

    /// Ctrl+O: shows the whole of the last tool's output above the
    /// prompt, or hides it again. A plain terminal can't take it back, so
    /// there it's printed.
    pub fn expand(&mut self) {
        if self.viewer.take().is_some() {
            return;
        }
        match self.last_output.clone() {
            Some((head, lines)) if !self.plain() => {
                self.viewer = Some(super::viewer::Viewer::new(head, lines));
            }
            Some((head, lines)) => {
                let mut v = vec![paint(
                    &format!("  ⎿ {head}, all of it:"),
                    St::dim(),
                    &self.pal,
                )];
                v.extend(lines.into_iter().map(|l| format!("    {l}")));
                v.push(String::new());
                self.print(&v);
            }
            None => self.editor.hint = Some("No tool output yet.".into()),
        }
    }

    /// Ctrl+Z: gives the terminal back until `fg`.
    pub fn suspend(&mut self) {
        self.screen.take_down();
        if let Some(g) = &self.guard {
            g.suspend();
        }
        self.screen.forget();
    }

    /// Ctrl+L: clears the screen.
    pub fn redraw(&mut self) {
        if self.plain() {
            return;
        }
        let _ = crossterm::execute!(
            std::io::stdout(),
            crossterm::terminal::Clear(crossterm::terminal::ClearType::All),
            crossterm::terminal::Clear(crossterm::terminal::ClearType::Purge),
            crossterm::cursor::MoveTo(0, 0)
        );
        self.screen.forget();
    }

    /// Remembers sent text in the project's history.
    pub fn save_history(&mut self) {
        if let Some(h) = &self.history
            && let Err(e) = h.save(self.editor.history())
        {
            self.history = None;
            self.error(&e);
        }
    }
}

#[cfg(test)]
impl Ui {
    /// A session terminal for tests: plain (prints only), no colours.
    pub fn for_tests(host: Arc<ToolHost>) -> Ui {
        Ui::for_test(host, false).0
    }

    /// A UI for tests: lines (or a fancy screen) into a buffer, no
    /// colours, the tools' host given.
    pub fn for_test(host: Arc<ToolHost>, fancy: bool) -> (Ui, term::Captured) {
        let (screen, out) = Screen::capture(fancy);
        let pal = super::theme::Palette::new(cloak_reqwest::style::Colors::None, false);
        let w = width();
        let ui = Ui {
            pal,
            screen,
            guard: None,
            editor: Editor::new(&super::commands::menu()),
            spinner: None,
            md: Markdown::new(pal, w),
            thinking: Markdown::muted(pal, w.saturating_sub(2)),
            last: Last::Nothing,
            last_interrupt: None,
            running: HashMap::new(),
            last_output: None,
            viewer: None,
            queued: Vec::new(),
            facts: Facts::default(),
            stats: Stats::default(),
            host,
            overlay: Overlay::None,
            asks: Vec::new(),
            ask_timeout: None,
            question_timeout: None,
            asked_at: None,
            show_todos: true,
            in_turn: false,
            history: None,
            cli: None,
            audit_follow: false,
            privacy: Default::default(),
            pending_tool: None,
            statusline: None,
            auto: Default::default(),
            agents: Default::default(),
        };
        (ui, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_numbers() {
        let mut s = Stats::default();
        s.usage.input = 100;
        s.begin_turn();
        s.usage.input = 250;
        s.usage.output = 40;
        assert_eq!(s.turn_usage().input, 150);
        assert_eq!(s.turn_usage().output, 40);
        assert!(s.turn_took.is_none());
        s.end_turn();
        assert!(s.turn_took.is_some());
    }
}
