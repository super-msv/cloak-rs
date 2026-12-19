//! Background sessions in the terminal, inline like the rest (never full
//! screen):
//!
//! - the manager (`cloak code agents`, `/sessions`): one row each with
//!   its status, what it's doing or asking, cost, route and age; enter
//!   attaches, `a` answers its waiting question right there, `t` prints
//!   its transcript, `s` stops it (or removes a finished one);
//! - `attach`'s live view: the transcript so far, then the turn as it
//!   runs, its questions as the usual pickers; esc stops the turn,
//!   ctrl+d leaves it running; once the turn is over the session carries
//!   on in the terminal UI;
//! - [`Transcript`], which turns a session's events into lines.
//!
//! Everything shown came from a session's model and tools, so all of it
//! is cleaned for the terminal first.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use cloak_reqwest::safe;
use crossterm::event::{Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::agent::Answer;
use crate::bg::client::{self, Conn};
use crate::bg::proto::{self, Ask, Asked, Event, Info, Reply, Request, Response, State, Status};
use crate::model::{Block, Message, Role};
use crate::tools::interact;

use super::diff;
use super::events::{tool_header, tool_result};
use super::input::{In, Keys};
use super::picker::{Permission, Picker, Step, View};
use super::question::{self, Choices};
use super::render::Markdown;
use super::spinner::Spinner;
use super::term::{RawGuard, Screen};
use super::text::{self, St, paint};
use super::theme::Palette;

/// A session handed over to this terminal.
pub struct Handover {
    /// How it was started.
    pub args: Vec<String>,
    /// Its folder.
    pub cwd: PathBuf,
    /// The saved session's id.
    pub session: String,
    /// An ephemeral one's conversation.
    pub adopt: Option<Box<crate::session::Session>>,
    /// What it had switched to.
    pub state: Option<State>,
    /// Print its conversation first.
    pub replay: bool,
}

fn width() -> usize {
    super::state::width()
}

/// A session's events, as lines for the scrollback. Text streams through
/// the Markdown renderer; a tool prints when it ends.
pub struct Transcript {
    pal: Palette,
    md: Markdown,
    thinking: Markdown,
    /// The events so far (the last may grow: streamed text).
    seen: Vec<Event>,
    /// Tools running: id, summary.
    running: Vec<(String, String)>,
    /// A blank line before the next kind of thing.
    gap: bool,
}

impl Transcript {
    /// A transcript in these colours, at this width.
    pub fn new(pal: Palette, w: usize) -> Transcript {
        Transcript {
            pal,
            md: Markdown::new(pal, w),
            thinking: Markdown::muted(pal, w.saturating_sub(2)),
            seen: Vec::new(),
            running: Vec::new(),
            gap: false,
        }
    }

    /// Event number `n` (sent again whole when it grew). Returns the
    /// lines it adds.
    pub fn event(&mut self, n: usize, e: Event) -> Vec<String> {
        if n < self.seen.len() {
            // The last event again: only what's new in it.
            let delta = match (&self.seen[n], &e) {
                (Event::Text { text: a }, Event::Text { text: b })
                | (Event::Thinking { text: a }, Event::Thinking { text: b })
                    if b.len() > a.len() && b.starts_with(a.as_str()) =>
                {
                    Some(b[a.len()..].to_string())
                }
                _ => None,
            };
            self.seen[n] = e.clone();
            return match (delta, e) {
                (Some(d), Event::Text { .. }) => self.show(&Event::Text { text: d }),
                (Some(d), Event::Thinking { .. }) => self.show(&Event::Thinking { text: d }),
                _ => Vec::new(),
            };
        }
        let out = self.show(&e);
        self.seen.push(e);
        out
    }

    /// How many events it has.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// The text still streaming, and the tools running, for the bottom.
    pub fn live(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .thinking
            .live()
            .into_iter()
            .map(|l| format!("  {l}"))
            .collect();
        v.extend(self.md.live());
        for (_, s) in &self.running {
            v.push(tool_header(s, "●", St::dim(), &self.pal));
        }
        v
    }

    /// What's still streaming, into the scrollback.
    pub fn finish(&mut self) -> Vec<String> {
        let mut v: Vec<String> = self
            .thinking
            .finish()
            .into_iter()
            .map(|l| format!("  {l}"))
            .collect();
        v.extend(self.md.finish());
        v
    }

    fn spaced(&mut self, mut lines: Vec<String>) -> Vec<String> {
        if self.gap && !lines.is_empty() {
            lines.insert(0, String::new());
        }
        self.gap = false;
        lines
    }

    fn show(&mut self, e: &Event) -> Vec<String> {
        let pal = self.pal;
        let w = width();
        match e {
            Event::User { text } => {
                let mut v = self.finish();
                v.push(String::new());
                v.extend(text::wrap(
                    &[text::Span::plain(safe::text(text).into_owned())],
                    w,
                    &[text::Span::new("❯ ", St::fg(pal.accent()).bold())],
                    &[text::Span::plain("  ")],
                    &pal,
                ));
                self.gap = true;
                v
            }
            Event::Text { text } => {
                let lines = self.md.push(&safe::text(text));
                self.spaced(lines)
            }
            Event::Thinking { text } => self
                .thinking
                .push(&safe::text(text))
                .into_iter()
                .map(|l| format!("  {l}"))
                .collect(),
            Event::ToolStart { id, summary } => {
                let v = self.finish();
                self.running
                    .push((id.clone(), safe::line(summary).into_owned()));
                let v = self.spaced(v);
                self.gap = !v.is_empty();
                v
            }
            Event::ToolDone {
                id,
                summary,
                output,
                display,
                is_error,
            } => {
                self.running.retain(|(i, _)| i != id);
                let mut v = self.finish();
                let (mark, st) = if *is_error {
                    ("●", St::fg(pal.error()).bold())
                } else {
                    ("●", St::fg(pal.accent()).bold())
                };
                v.push(tool_header(&safe::line(summary), mark, st, &pal));
                v.extend(tool_result(
                    &safe::text(output),
                    display
                        .as_deref()
                        .map(|d| safe::text(d).into_owned())
                        .as_deref(),
                    *is_error,
                    None,
                    &pal,
                ));
                self.gap = true;
                v
            }
            Event::Asked { asked } => {
                let mut v = self.finish();
                v.extend(asked_lines(asked, &pal, w));
                v
            }
            Event::Answered { said, .. } => {
                let st = if said.starts_with('✓') {
                    St::fg(pal.ok())
                } else {
                    St::fg(pal.block())
                };
                self.gap = true;
                vec![paint(&format!("  {}", safe::line(said)), st, &pal)]
            }
            Event::Notice { text } => {
                let mut v = self.finish();
                v.push(paint(&format!("※ {}", safe::line(text)), St::dim(), &pal));
                v
            }
            Event::Error { text } => {
                let mut v = self.finish();
                v.push(paint(
                    &format!("✗ {}", safe::line(text)),
                    St::fg(pal.error()),
                    &pal,
                ));
                v
            }
            Event::Subagent { label, done } => {
                let mut v = self.finish();
                let l = safe::line(label);
                v.push(if *done {
                    paint(&format!("◆ {l} · done"), St::dim(), &pal)
                } else {
                    format!("{} {l}", paint("◆", St::fg(pal.accent()), &pal))
                });
                v
            }
            Event::Done { stop } => {
                let mut v = self.finish();
                self.running.clear();
                if stop != "end_turn" && !stop.is_empty() {
                    v.push(paint(
                        &format!("  ({})", safe::line(&stop.replace('_', " "))),
                        St::dim(),
                        &pal,
                    ));
                }
                self.gap = true;
                v
            }
            Event::Usage { .. } | Event::Cost { .. } => Vec::new(),
        }
    }
}

/// A question's lines for the scrollback (its choices are the picker's).
pub fn asked_lines(a: &Asked, pal: &Palette, w: usize) -> Vec<String> {
    match a {
        Asked::Permission(a) => ask_lines(a, pal, w),
        Asked::Question(q) => question::header(&local_question(q).0, pal, w),
    }
}

fn ask_lines(a: &Ask, pal: &Palette, w: usize) -> Vec<String> {
    if let Some(g) = &a.guard {
        let mut v = vec![
            String::new(),
            tool_header(
                &safe::line(&g.headline),
                "?",
                St::fg(pal.warn()).bold(),
                pal,
            ),
        ];
        for line in &g.lines {
            let spans: Vec<text::Span> = line
                .iter()
                .map(|(t, hot)| {
                    let st = if *hot {
                        St::fg(pal.warn()).bold()
                    } else {
                        St::PLAIN
                    };
                    text::Span::new(safe::line(t).into_owned(), st)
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
        return v;
    }
    let mut v = vec![
        String::new(),
        tool_header(&safe::line(&a.summary), "?", St::fg(pal.warn()).bold(), pal),
    ];
    v.extend(text::wrap(
        &[text::Span::new(
            format!("Asking: {}", safe::line(&a.reason)),
            St::dim(),
        )],
        w,
        &[text::Span::plain("  ")],
        &[text::Span::plain("    ")],
        pal,
    ));
    if let Some(d) = &a.detail {
        let d = safe::text(d);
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
    if let Some(p) = &a.preview {
        let p = safe::text(p);
        v.push(format!("  {}", diff::stats(&p).label(pal)));
        for l in diff::render(&p, pal, w.saturating_sub(4), 40) {
            v.push(format!("    {l}"));
        }
    }
    v
}

/// A wire question as the terminal's own (its reply channel unused).
fn local_question(
    q: &proto::Question,
) -> (
    interact::Question,
    tokio::sync::oneshot::Receiver<interact::Reply>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    (
        interact::Question {
            purpose: if q.plan {
                interact::Purpose::Plan
            } else {
                interact::Purpose::Ask
            },
            title: safe::line(&q.title).into_owned(),
            body: q.body.as_deref().map(|b| safe::text(b).into_owned()),
            choices: q
                .choices
                .iter()
                .map(|(l, d)| interact::Choice::new(safe::line(l), safe::line(d)))
                .collect(),
            other: q.other.as_deref().map(|o| safe::line(o).into_owned()),
            reply: tx,
        },
        rx,
    )
}

/// The picker for a waiting question.
enum Pick {
    Permission(u64, Permission),
    Question(u64, Choices),
}

impl Pick {
    fn new(a: &Asked) -> Pick {
        match a {
            Asked::Permission(a) => {
                let p = match (&a.guard, &a.host) {
                    (Some(g), _) => Permission::for_guard(&g.host),
                    (None, Some(h)) => Permission::for_host(h),
                    (None, None) => Permission::new(&a.rule),
                };
                Pick::Permission(a.q, p)
            }
            Asked::Question(q) => Pick::Question(q.q, Choices::new(&local_question(q).0)),
        }
    }

    fn q(&self) -> u64 {
        match self {
            Pick::Permission(q, _) | Pick::Question(q, _) => *q,
        }
    }

    fn rows(&self, pal: &Palette, w: usize) -> (Vec<String>, Option<(usize, usize)>) {
        match self {
            Pick::Permission(_, p) => p.rows(pal, w, 8),
            Pick::Question(_, c) => c.rows(pal, w, 8),
        }
    }

    /// A key: Some(reply) once answered; Err: ctrl+c.
    fn key(&mut self, k: &KeyEvent) -> Result<Option<Reply>, ()> {
        match self {
            Pick::Permission(_, p) => match p.on_key(k) {
                Step::Stay => Ok(None),
                Step::Cancel => Err(()),
                Step::Done(a) => Ok(Some(match a {
                    Answer::Yes => Reply::Yes,
                    Answer::Always(s) => Reply::Always(s),
                    Answer::No(w) => Reply::No(w),
                })),
            },
            Pick::Question(_, c) => match c.on_key(k) {
                Step::Stay => Ok(None),
                Step::Cancel => Err(()),
                Step::Done(r) => Ok(Some(match r {
                    interact::Reply::Chose(i) => Reply::Chose(i),
                    interact::Reply::Typed(t) => Reply::Typed(t),
                    interact::Reply::Dismissed => Reply::Dismissed,
                })),
            },
        }
    }

    fn paste(&mut self, t: &str) {
        match self {
            Pick::Permission(_, p) => p.paste(t),
            Pick::Question(_, c) => c.on_paste(t),
        }
    }
}

/// A typed answer to `a`, on a dumb terminal.
fn plain_reply(a: &Asked, line: &str) -> Reply {
    match a {
        Asked::Permission(a) => {
            match super::turn::plain_answer(
                a.host.is_some() || a.guard.is_some(),
                !a.rule.is_empty(),
                line,
            ) {
                Answer::Yes => Reply::Yes,
                Answer::Always(s) => Reply::Always(s),
                Answer::No(w) => Reply::No(w),
            }
        }
        Asked::Question(q) => match question::plain_answer(&local_question(q).0, line) {
            interact::Reply::Chose(i) => Reply::Chose(i),
            interact::Reply::Typed(t) => Reply::Typed(t),
            interact::Reply::Dismissed => Reply::Dismissed,
        },
    }
}

/// The choices of `a`, numbered, for a dumb terminal.
fn plain_choices(a: &Asked) -> String {
    match a {
        Asked::Permission(a) if a.guard.is_some() => "[y]es once / [s]ession / [n]o: ".into(),
        Asked::Permission(a) if a.host.is_some() => {
            "[y]es once / [s]ession / [a]lways / [n]o: ".into()
        }
        Asked::Permission(a) if !a.rule.is_empty() => {
            "[y]es / [a] session / [p]roject / [u] everywhere / [n]o (and why): ".into()
        }
        Asked::Permission(_) => "[y]es / [n]o (and why): ".into(),
        Asked::Question(q) => {
            let mut s = String::new();
            for (i, (l, _)) in q.choices.iter().enumerate() {
                s.push_str(&format!("{}. {}  ", i + 1, safe::line(l)));
            }
            if q.other.is_some() || q.choices.is_empty() {
                s.push_str("(or type an answer)");
            }
            format!("{s}\n? ")
        }
    }
}

/// Sends one request on a connection of its own.
async fn tell(r: Request) -> Result<(), String> {
    client::once(r).await.map(|_| ())
}

/// The terminal, for these views.
struct Term {
    pal: Palette,
    screen: Screen,
    keys: Keys,
    _guard: Option<RawGuard>,
}

impl Term {
    fn open() -> Result<Term, String> {
        let tty = std::io::stdout().is_terminal() && std::io::stdin().is_terminal();
        let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let fancy = tty && !dumb;
        let pal = Palette::detect(std::io::stdout().is_terminal());
        let guard = if fancy {
            Some(RawGuard::new().map_err(|e| format!("the terminal: {e}"))?)
        } else {
            None
        };
        Ok(Term {
            pal,
            screen: Screen::new(fancy),
            keys: Keys::new(fancy),
            _guard: guard,
        })
    }
}

fn ctrl(k: &KeyEvent, c: char) -> bool {
    k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char(c)
}

/// `cloak code attach ID`: the session live until its turn is over, then
/// handed over (None: you left it running). A session the daemon doesn't
/// know is taken for a saved one, continued as `-r` would.
pub async fn attach(id: &str) -> Result<Option<Handover>, String> {
    let list = crate::bg::list().await?;
    let hits: Vec<&Info> = list.iter().filter(|i| i.matches(id)).collect();
    let info = match hits.as_slice() {
        [one] => (*one).clone(),
        [] => {
            return Ok(Some(Handover {
                args: Vec::new(),
                cwd: std::env::current_dir().map_err(|e| e.to_string())?,
                session: id.to_string(),
                adopt: None,
                state: None,
                replay: true,
            }));
        }
        many => {
            return Err(format!(
                "{} background sessions start with {id}: give more of the id",
                many.len()
            ));
        }
    };
    let mut t = Term::open()?;
    let r = follow(&mut t, &info).await;
    t.screen.take_down();
    r
}

/// Draws the bottom of the live view.
fn bottom(t: &mut Term, tr: &Transcript, info: &Info, pick: Option<&Pick>, spin: &Spinner) {
    if !t.screen.fancy {
        return;
    }
    let w = width();
    let pal = t.pal;
    let mut rows = tr.live();
    let cursor = match pick {
        Some(p) => {
            let (r, c) = p.rows(&pal, w);
            let at = rows.len();
            rows.extend(r);
            c.map(|(row, col)| (at + row, col))
        }
        None => {
            if info.status().live() && info.status() != Status::Idle {
                rows.push(spin.line(&pal, w));
            }
            rows.push(paint(&"─".repeat(w), St::dim(), &pal));
            rows.push(paint(
                &format!(
                    "  {} · {} · esc stops the turn · ctrl+d leaves it running",
                    info.short(),
                    info.status().word()
                ),
                St::dim(),
                &pal,
            ));
            None
        }
    };
    t.screen.draw(rows, cursor);
}

async fn follow(t: &mut Term, info: &Info) -> Result<Option<Handover>, String> {
    let id = info.id.clone();
    let mut watch = Conn::open(false).await?;
    watch
        .send(&Request::Watch {
            id: id.clone(),
            from: 0,
        })
        .await?;
    let mut tr = Transcript::new(t.pal, width());
    let pal = t.pal;
    t.screen.print(&[paint(
        &format!(
            "Attached to {} · {}",
            info.short(),
            crate::tools::one_line(&safe::line(&info.title), 60)
        ),
        St::dim(),
        &pal,
    )]);
    // What it showed so far (the status comes after it).
    let mut info = loop {
        match watch.next().await? {
            Response::Event { n, event } => {
                let l = tr.event(n, event);
                t.screen.print(&l);
            }
            Response::Status { info } => break *info,
            Response::Error { message } => return Err(message),
            _ => {}
        }
    };
    let mut rel = Conn::open(false).await?;
    rel.send(&Request::Release { id: id.clone() }).await?;
    let mut pick: Option<Pick> = None;
    let mut plain_asked: Option<u64> = None;
    let spin = Spinner::new("Working…");
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut last_ctrl_c: Option<std::time::Instant> = None;
    // Piped input that ended: follow to the end anyway.
    let mut keys_done = false;
    loop {
        if pick
            .as_ref()
            .is_some_and(|p| !info.waiting.iter().any(|a| a.q() == p.q()))
        {
            pick = None;
        }
        if pick.is_none()
            && let Some(a) = info.waiting.first()
        {
            if t.screen.fancy {
                pick = Some(Pick::new(a));
            } else if plain_asked != Some(a.q()) {
                plain_asked = Some(a.q());
                t.screen.write_raw(plain_choices(a).as_bytes());
            }
        }
        bottom(t, &tr, &info, pick.as_ref(), &spin);
        tokio::select! {
            r = watch.next() => match r {
                Ok(Response::Event { n, event }) => {
                    let l = tr.event(n, event);
                    t.screen.print(&l);
                }
                Ok(Response::Status { info: i }) => info = *i,
                // Handed over (the answer comes on the other connection).
                Ok(_) | Err(_) => {
                    let h = rel.next().await;
                    return handed(t, &mut tr, h);
                }
            },
            h = rel.next() => return handed(t, &mut tr, h),
            k = t.keys.next(), if !keys_done => match k {
                In::Ev(TermEvent::Key(k)) if k.kind != KeyEventKind::Release => {
                    if let Some(p) = &mut pick {
                        match p.key(&k) {
                            Ok(Some(reply)) => {
                                let q = p.q();
                                pick = None;
                                t.screen.take_down();
                                if let Err(e) = tell(Request::Answer { id: id.clone(), q, reply }).await {
                                    t.screen.print(&[paint(&format!("✗ {e}"), St::fg(pal.error()), &pal)]);
                                }
                            }
                            Ok(None) => {}
                            // Ctrl+C: leave it running, the question for later.
                            Err(()) => return detach(t, &id),
                        }
                        continue;
                    }
                    if ctrl(&k, 'd') {
                        return detach(t, &id);
                    }
                    if ctrl(&k, 'c') {
                        if last_ctrl_c.is_some_and(|l| l.elapsed() < Duration::from_secs(2)) {
                            return detach(t, &id);
                        }
                        last_ctrl_c = Some(std::time::Instant::now());
                        t.screen.print(&[paint(
                            "Press ctrl+c again (or ctrl+d) to leave it running; esc stops the turn.",
                            St::dim(),
                            &pal,
                        )]);
                        continue;
                    }
                    if k.code == KeyCode::Esc
                        && info.status().live()
                        && let Err(e) = tell(Request::Interrupt { id: id.clone() }).await
                    {
                        t.screen.print(&[paint(&format!("✗ {e}"), St::fg(pal.error()), &pal)]);
                    }
                }
                In::Ev(TermEvent::Paste(s)) => {
                    if let Some(p) = &mut pick {
                        p.paste(&s);
                    }
                }
                In::Line(l) => {
                    if let Some(a) = info.waiting.iter().find(|a| Some(a.q()) == plain_asked) {
                        let reply = plain_reply(a, &l);
                        let q = a.q();
                        if let Err(e) = tell(Request::Answer { id: id.clone(), q, reply }).await {
                            t.screen.print(&[format!("✗ {e}")]);
                        }
                    }
                }
                In::Eof if !t.screen.fancy => keys_done = true,
                In::CtrlC | In::Eof => return detach(t, &id),
                _ => {}
            },
            _ = tick.tick() => {}
        }
    }
}

/// The handover came (or didn't).
fn handed(
    t: &mut Term,
    tr: &mut Transcript,
    h: Result<Response, String>,
) -> Result<Option<Handover>, String> {
    let rest = tr.finish();
    t.screen.print(&rest);
    t.screen.take_down();
    match h? {
        Response::Handover {
            args,
            cwd,
            session,
            adopt,
            state,
        } => Ok(Some(Handover {
            args,
            cwd,
            session,
            adopt,
            state: Some(state),
            replay: false,
        })),
        Response::Error { message } => Err(message),
        other => Err(format!("the daemon said {other:?}")),
    }
}

fn detach(t: &mut Term, id: &str) -> Result<Option<Handover>, String> {
    t.screen.take_down();
    let pal = t.pal;
    t.screen.print(&[paint(
        &format!(
            "Left {} running in the background: `cloak code attach {}` comes back to it.",
            &id[..id.len().min(8)],
            &id[..id.len().min(8)]
        ),
        St::dim(),
        &pal,
    )]);
    Ok(None)
}

/// A saved conversation's messages as events (for its transcript).
pub fn events_of(messages: &[Message]) -> Vec<Event> {
    let mut v = Vec::new();
    let mut names: HashMap<String, String> = HashMap::new();
    for m in messages {
        for b in &m.content {
            match (m.role, b) {
                (Role::User, Block::Text { text }) if !text.trim().is_empty() => {
                    v.push(Event::User { text: text.clone() })
                }
                (Role::Assistant, Block::Text { text }) if !text.trim().is_empty() => {
                    v.push(Event::Text {
                        text: format!("{}\n", text.trim_end()),
                    })
                }
                (_, Block::ToolUse { id, name, input }) => {
                    let s = format!("{name} {}", crate::tools::one_line(&input.to_string(), 80));
                    names.insert(id.clone(), s.clone());
                    v.push(Event::ToolStart {
                        id: id.clone(),
                        summary: s,
                    });
                }
                (
                    _,
                    Block::ToolResult {
                        id,
                        content,
                        is_error,
                    },
                ) => v.push(Event::ToolDone {
                    id: id.clone(),
                    summary: names.get(id).cloned().unwrap_or_else(|| "tool".into()),
                    output: proto::cut(content, proto::OUTPUT_MAX),
                    display: None,
                    is_error: *is_error,
                }),
                _ => {}
            }
        }
    }
    v.push(Event::Done {
        stop: "end_turn".into(),
    });
    v
}

/// Prints a saved conversation (attaching to a session the daemon
/// didn't have).
pub fn print_messages(messages: &[Message]) {
    if messages.is_empty() {
        return;
    }
    let pal = Palette::detect(std::io::stdout().is_terminal());
    let mut tr = Transcript::new(pal, width());
    let mut out = std::io::stdout().lock();
    for (n, e) in events_of(messages).into_iter().enumerate() {
        for l in tr.event(n, e) {
            let _ = writeln!(out, "{}", safe::styled(&l));
        }
    }
    for l in tr.finish() {
        let _ = writeln!(out, "{}", safe::styled(&l));
    }
}

// The manager.

/// What a key in the manager asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Act {
    /// Nothing more.
    Stay,
    /// Attach to this one.
    Attach(String),
    /// Answer its question.
    Answer(String),
    /// Print its transcript.
    Transcript(String),
    /// Stop it (or forget it, if finished).
    Stop(String),
    /// Close the manager.
    Close,
}

/// The manager's list: one row a session.
#[derive(Default)]
pub struct Manager {
    /// The sessions.
    pub list: Vec<Info>,
    sel: usize,
    /// A line under the list (what just happened).
    pub note: Option<String>,
}

/// A status's mark and colour.
fn status_look(s: &Status, pal: &Palette) -> (String, St) {
    match s {
        Status::Starting => ("◌ starting".into(), St::dim()),
        Status::Running => ("● running".into(), St::fg(pal.accent())),
        Status::Waiting => ("? waiting".into(), St::fg(pal.warn()).bold()),
        Status::Idle => ("○ idle".into(), St::dim()),
        Status::Done => ("✓ done".into(), St::fg(pal.ok())),
        Status::Stopped => ("■ stopped".into(), St::dim()),
        Status::Failed => ("✗ failed".into(), St::fg(pal.error())),
    }
}

impl Manager {
    /// Takes a fresh list: those waiting for you first, then the newest.
    /// The selected session stays selected; at first, the first waiting.
    pub fn set(&mut self, mut list: Vec<Info>) {
        list.sort_by_key(|i| i.status() != Status::Waiting);
        let first = self.list.is_empty();
        let was = self.list.get(self.sel).map(|i| i.id.clone());
        self.list = list;
        if first {
            self.sel = 0;
        } else if let Some(w) = was
            && let Some(i) = self.list.iter().position(|i| i.id == w)
        {
            self.sel = i;
        }
        self.sel = self.sel.min(self.list.len().saturating_sub(1));
    }

    /// The session whose question `a` answers: the selected one if it
    /// waits, else the first that does (selected then).
    fn answering(&mut self) -> Option<String> {
        if self.selected()?.waiting.is_empty() {
            self.sel = self.list.iter().position(|i| !i.waiting.is_empty())?;
        }
        self.selected().map(|i| i.id.clone())
    }

    /// The selected session.
    pub fn selected(&self) -> Option<&Info> {
        self.list.get(self.sel)
    }

    /// Its rows.
    pub fn rows(&self, pal: &Palette, w: usize) -> Vec<String> {
        let mut v = vec![format!(
            "{}  {}",
            paint("Background sessions", St::PLAIN.bold(), pal),
            paint(
                "↑↓ · enter attach · a answer · t transcript · s stop · esc close",
                St::dim(),
                pal
            )
        )];
        if self.list.is_empty() {
            v.push(paint("  (none)", St::dim(), pal));
        }
        for (i, s) in self.list.iter().enumerate() {
            let (look, st) = status_look(&s.status(), pal);
            let route = if s.direct {
                paint("DIRECT", St::fg(pal.warn()).bold(), pal)
            } else {
                paint(&safe::line(&s.route), St::dim(), pal)
            };
            let right = [crate::bg::cost(s), crate::bg::age(s.started)]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            let right = format!("{route}{}", paint(&format!(" · {right}"), St::dim(), pal));
            let mark = if i == self.sel {
                paint("❯", St::fg(pal.accent()).bold(), pal)
            } else {
                " ".into()
            };
            let head = format!(
                "{mark} {}  {}  {}",
                paint(s.short(), St::dim(), pal),
                paint(&text::pad(&look, 10), st, pal),
                text::pad(&crate::tools::one_line(&safe::line(&s.title), 28), 28),
            );
            let used = text::width(&head) + text::width(&right) + 4;
            let room = w.saturating_sub(used);
            let doing = text::pad(&text::truncate(&crate::bg::doing(s), room), room);
            let doing = if s.status() == Status::Waiting {
                paint(&doing, St::fg(pal.warn()), pal)
            } else {
                paint(&doing, St::dim(), pal)
            };
            v.push(format!("{head}  {doing}  {right}"));
        }
        if let Some(n) = &self.note {
            v.push(paint(&format!("  {n}"), St::dim(), pal));
        }
        v
    }

    /// One key.
    pub fn key(&mut self, k: &KeyEvent) -> Act {
        if k.kind == KeyEventKind::Release {
            return Act::Stay;
        }
        if ctrl(k, 'c') || ctrl(k, 'd') {
            return Act::Close;
        }
        let n = self.list.len();
        let id = self.selected().map(|i| i.id.clone());
        match (k.code, id) {
            (KeyCode::Esc | KeyCode::Char('q'), _) => Act::Close,
            (KeyCode::Up | KeyCode::Char('k'), _) => {
                self.sel = super::picker::wrap(self.sel, n, -1);
                Act::Stay
            }
            (KeyCode::Down | KeyCode::Char('j'), _) => {
                self.sel = super::picker::wrap(self.sel, n, 1);
                Act::Stay
            }
            (KeyCode::Enter, Some(id)) => Act::Attach(id),
            (KeyCode::Char('a' | 'y'), Some(id)) => Act::Answer(self.answering().unwrap_or(id)),
            (KeyCode::Char('t' | 'o'), Some(id)) => Act::Transcript(id),
            (KeyCode::Char('s' | 'x'), Some(id)) => Act::Stop(id),
            _ => Act::Stay,
        }
    }
}

/// Prints session `id`'s transcript so far into the scrollback.
async fn print_transcript(screen: &mut Screen, pal: Palette, id: &str) -> Result<(), String> {
    let mut c = Conn::open(false).await?;
    c.send(&Request::Watch {
        id: id.to_string(),
        from: 0,
    })
    .await?;
    let mut tr = Transcript::new(pal, width());
    let mut v = Vec::new();
    loop {
        match c.next().await? {
            Response::Event { n, event } => v.extend(tr.event(n, event)),
            Response::Status { info } => {
                v.extend(tr.finish());
                let head = paint(
                    &format!(
                        "── {} · {} · {} ──",
                        info.short(),
                        crate::tools::one_line(&safe::line(&info.title), 50),
                        info.status().word()
                    ),
                    St::dim(),
                    &pal,
                );
                v.insert(0, head);
                if tr.is_empty() {
                    v.push(paint("  (nothing yet)", St::dim(), &pal));
                }
                v.push(String::new());
                break;
            }
            Response::Error { message } => return Err(message),
            _ => {}
        }
    }
    screen.print(&v);
    Ok(())
}

/// The manager, in `screen`'s bottom area: returns a session to attach
/// to (None: closed). Lists live; answers, stops and transcripts happen
/// in place.
pub async fn manager(
    screen: &mut Screen,
    keys: &mut Keys,
    pal: Palette,
) -> Result<Option<String>, String> {
    let mut m = Manager::default();
    m.set(crate::bg::list().await?);
    if !screen.fancy {
        for l in crate::bg::ps_lines(&m.list) {
            screen.print(&[l]);
        }
        return Ok(None);
    }
    let mut pick: Option<(String, Pick)> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let r = loop {
        let w = width();
        let (rows, cursor) = match &pick {
            Some((_, p)) => {
                let mut rows = Vec::new();
                if let Some(s) = m.selected()
                    && let Some(a) = s.waiting.iter().find(|a| a.q() == p.q())
                {
                    rows.push(paint(
                        &format!(
                            "{} · {}",
                            s.short(),
                            crate::tools::one_line(&safe::line(&s.title), 50)
                        ),
                        St::dim(),
                        &pal,
                    ));
                    rows.extend(asked_lines(a, &pal, w).into_iter().skip(1));
                }
                let at = rows.len();
                let (r, c) = p.rows(&pal, w);
                rows.extend(r);
                (rows, c.map(|(row, col)| (at + row, col)))
            }
            None => (m.rows(&pal, w), None),
        };
        screen.draw(rows, cursor);
        tokio::select! {
            _ = tick.tick() => {
                if let Ok(l) = crate::bg::list().await {
                    m.set(l);
                }
                // Answered elsewhere: nothing to pick any more.
                if let Some((id, p)) = &pick
                    && !m.list.iter().any(|i| &i.id == id && i.waiting.iter().any(|a| a.q() == p.q()))
                {
                    pick = None;
                    m.note = Some("That question was answered elsewhere.".into());
                }
            }
            k = keys.next() => {
                let k = match k {
                    In::Ev(TermEvent::Key(k)) => k,
                    In::Ev(TermEvent::Paste(s)) => {
                        if let Some((_, p)) = &mut pick {
                            p.paste(&s);
                        }
                        continue;
                    }
                    In::Ev(_) => continue,
                    _ => break None,
                };
                if let Some((id, p)) = &mut pick {
                    match p.key(&k) {
                        Ok(Some(reply)) => {
                            let q = p.q();
                            let id = id.clone();
                            pick = None;
                            m.note = Some(match tell(Request::Answer { id, q, reply }).await {
                                Ok(()) => "Answered.".into(),
                                Err(e) => e,
                            });
                        }
                        Ok(None) => {}
                        Err(()) => pick = None,
                    }
                    continue;
                }
                match m.key(&k) {
                    Act::Stay => {}
                    Act::Close => break None,
                    Act::Attach(id) => break Some(id),
                    Act::Answer(id) => {
                        match m.list.iter().find(|i| i.id == id).and_then(|i| i.waiting.first()) {
                            Some(a) => pick = Some((id, Pick::new(a))),
                            None => m.note = Some("It isn't waiting for an answer.".into()),
                        }
                    }
                    Act::Transcript(id) => {
                        screen.take_down();
                        if let Err(e) = print_transcript(screen, pal, &id).await {
                            m.note = Some(e);
                        }
                    }
                    Act::Stop(id) => {
                        m.note = Some(match crate::bg::kill(&id).await {
                            Ok(s) => s,
                            Err(e) => e,
                        });
                        if let Ok(l) = crate::bg::list().await {
                            m.set(l);
                        }
                    }
                }
            }
        }
    };
    screen.take_down();
    Ok(r)
}

/// `cloak code agents`.
pub async fn manager_main() -> Result<Option<String>, String> {
    let mut t = Term::open()?;
    let pal = t.pal;
    manager(&mut t.screen, &mut t.keys, pal).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn pal() -> Palette {
        Palette::new(Colors::None, false)
    }

    fn info(id: &str, status: Status) -> Info {
        Info {
            id: id.into(),
            title: format!("task {id}"),
            status: Some(status),
            route: "VPN ch".into(),
            step: "Read src/main.rs".into(),
            started: crate::session::now(),
            ..Info::default()
        }
    }

    #[test]
    fn transcript_streams_and_repeats_nothing() {
        let mut tr = Transcript::new(pal(), 80);
        let mut all = Vec::new();
        all.extend(tr.event(0, Event::User { text: "hi".into() }));
        all.extend(tr.event(
            1,
            Event::Text {
                text: "Hello".into(),
            },
        ));
        // The same event again, grown.
        all.extend(tr.event(
            1,
            Event::Text {
                text: "Hello there.\n".into(),
            },
        ));
        all.extend(tr.event(
            1,
            Event::Text {
                text: "Hello there.\n".into(),
            },
        ));
        all.extend(tr.event(
            2,
            Event::ToolStart {
                id: "t1".into(),
                summary: "Read src/main.rs".into(),
            },
        ));
        assert_eq!(tr.live().len(), 1, "the running tool shows below");
        all.extend(tr.event(
            3,
            Event::ToolDone {
                id: "t1".into(),
                summary: "Read src/main.rs".into(),
                output: "fn main() {}".into(),
                display: None,
                is_error: false,
            },
        ));
        all.extend(tr.event(
            4,
            Event::Done {
                stop: "end_turn".into(),
            },
        ));
        let text = all.join("\n");
        assert_eq!(text.matches("Hello there.").count(), 1, "{text}");
        assert!(text.contains("❯ hi"), "{text}");
        assert!(text.contains("● Read src/main.rs"), "{text}");
        assert!(text.contains("fn main() {}"), "{text}");
        assert!(tr.live().is_empty());
    }

    #[test]
    fn transcript_cleans_what_it_shows() {
        let mut tr = Transcript::new(pal(), 80);
        let mut v = tr.event(
            0,
            Event::Notice {
                text: "x\x1b[2Jy".into(),
            },
        );
        v.extend(tr.event(
            1,
            Event::Text {
                text: "a\x1b]52;c;Zm9v\x07b\n".into(),
            },
        ));
        v.extend(tr.finish());
        for l in &v {
            assert!(!l.contains('\x1b'), "{l:?}");
        }
    }

    #[test]
    fn saved_messages_read_the_same() {
        let messages = vec![
            Message {
                role: Role::User,
                content: vec![Block::Text {
                    text: "fix it".into(),
                }],
            },
            Message {
                role: Role::Assistant,
                content: vec![
                    Block::Text {
                        text: "Looking.".into(),
                    },
                    Block::ToolUse {
                        id: "c1".into(),
                        name: "read".into(),
                        input: serde_json::json!({"path": "a.rs"}),
                    },
                ],
            },
            Message {
                role: Role::User,
                content: vec![Block::ToolResult {
                    id: "c1".into(),
                    content: "line one".into(),
                    is_error: false,
                }],
            },
        ];
        let ev = events_of(&messages);
        assert!(matches!(&ev[0], Event::User { text } if text == "fix it"));
        assert!(matches!(&ev[3], Event::ToolDone { summary, .. } if summary.starts_with("read ")));
    }

    #[test]
    fn manager_rows_and_keys() {
        let mut waiting = info("bbbbbbbb", Status::Waiting);
        waiting.waiting.push(Asked::Permission(Ask {
            q: 1,
            tool: "shell".into(),
            summary: "Run cargo test".into(),
            reason: "mode ask".into(),
            preview: None,
            detail: None,
            rule: "shell(cargo test*)".into(),
            host: None,
            guard: None,
        }));
        let mut direct = info("cccccccc", Status::Done);
        direct.direct = true;
        direct.last = Some("All green.".into());
        direct.cost = Some(0.042);
        let mut m = Manager::default();
        m.set(vec![info("aaaaaaaa", Status::Running), waiting, direct]);
        let rows = m.rows(&pal(), 120).join("\n");
        assert!(rows.contains("● running"), "{rows}");
        assert!(rows.contains("? Run cargo test"), "{rows}");
        assert!(rows.contains("DIRECT"), "{rows}");
        assert!(rows.contains("$0.04"), "{rows}");
        assert!(rows.contains("“All green.”"), "{rows}");
        let key = |c| KeyEvent::new(c, KeyModifiers::NONE);
        assert_eq!(m.key(&key(KeyCode::Down)), Act::Stay);
        assert_eq!(
            m.key(&key(KeyCode::Char('a'))),
            Act::Answer("bbbbbbbb".into())
        );
        assert_eq!(m.key(&key(KeyCode::Enter)), Act::Attach("bbbbbbbb".into()));
        assert_eq!(
            m.key(&key(KeyCode::Char('s'))),
            Act::Stop("bbbbbbbb".into())
        );
        assert_eq!(m.key(&key(KeyCode::Esc)), Act::Close);
        // The selection follows its session when the list changes.
        let l = m.list.clone();
        m.set(l.into_iter().rev().collect());
        assert_eq!(m.selected().unwrap().id, "bbbbbbbb");
    }

    #[test]
    fn a_waiting_permission_picks_like_the_terminal() {
        let a = Asked::Permission(Ask {
            q: 7,
            tool: "shell".into(),
            summary: "Run rm -rf build".into(),
            reason: "an ask rule".into(),
            preview: None,
            detail: None,
            rule: String::new(),
            host: None,
            guard: None,
        });
        let mut p = Pick::new(&a);
        let key = |c| KeyEvent::new(c, KeyModifiers::NONE);
        // No "don't ask again" to pick.
        assert_eq!(p.key(&key(KeyCode::Char('a'))), Ok(None));
        assert_eq!(p.key(&key(KeyCode::Char('y'))), Ok(Some(Reply::Yes)));
        let lines = asked_lines(&a, &pal(), 80).join("\n");
        assert!(lines.contains("Run rm -rf build"), "{lines}");
        assert_eq!(plain_reply(&a, "a"), Reply::No(Some("a".into())));
    }
}
