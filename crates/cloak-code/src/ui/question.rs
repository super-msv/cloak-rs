//! A tool's question to the user mid-turn (`ask_user`, `exit_plan`):
//! the question (and the plan, rendered) printed into the scrollback,
//! then [`Choices`] in the editor's place: numbered choices, and a last
//! one that takes typed text ("Other", "No, keep planning"). The answer
//! stays in the scrollback under the question.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::tools::interact::{Choice, Purpose, Question, Reply};

use super::picker::{self, Picker, Row, Rows, Step, View};
use super::render::Markdown;
use super::state::{Last, Overlay, Ui, width};
use super::text::{self, St, paint};
use super::theme::Palette;

/// The question's choices, in the editor's place.
pub struct Choices {
    choices: Vec<Choice>,
    other: Option<String>,
    sel: usize,
    typing: Option<String>,
}

impl Choices {
    /// The picker for a question; a question with no choices is a text
    /// field from the start.
    pub fn new(q: &Question) -> Choices {
        let typing = q.choices.is_empty().then(String::new);
        Choices {
            choices: q.choices.clone(),
            other: q.other.clone(),
            sel: 0,
            typing,
        }
    }

    fn count(&self) -> usize {
        self.choices.len() + usize::from(self.other.is_some())
    }

    fn choose(&mut self, i: usize) -> Step<Reply> {
        self.sel = i;
        if i < self.choices.len() {
            Step::Done(Reply::Chose(i))
        } else {
            self.typing = Some(String::new());
            Step::Stay
        }
    }

    /// Whether it's reading typed text.
    pub fn typing(&self) -> bool {
        self.typing.is_some()
    }

    /// One key.
    pub fn key(&mut self, k: &KeyEvent) -> Step<Reply> {
        if k.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            return Step::Cancel;
        }
        if let Some(buf) = &mut self.typing {
            match k.code {
                KeyCode::Enter => {
                    let t = buf.trim().to_string();
                    return Step::Done(if t.is_empty() {
                        Reply::Dismissed
                    } else {
                        Reply::Typed(t)
                    });
                }
                // Back to the choices, if there are any.
                KeyCode::Esc if !self.choices.is_empty() => self.typing = None,
                KeyCode::Esc => return Step::Done(Reply::Dismissed),
                KeyCode::Char('u') if ctrl => buf.clear(),
                KeyCode::Char('w') if ctrl => {
                    let t = buf.trim_end();
                    let cut = t.rfind(' ').map_or(0, |i| i + 1);
                    buf.truncate(cut);
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !ctrl => buf.push(c),
                _ => {}
            }
            return Step::Stay;
        }
        let n = self.count();
        match k.code {
            KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k') => {
                self.sel = picker::wrap(self.sel, n, -1)
            }
            KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                self.sel = picker::wrap(self.sel, n, 1)
            }
            KeyCode::Char(d @ '1'..='9') => {
                let i = d as usize - '1' as usize;
                if i < n {
                    return self.choose(i);
                }
            }
            KeyCode::Enter => return self.choose(self.sel),
            KeyCode::Esc => return Step::Done(Reply::Dismissed),
            _ => {}
        }
        Step::Stay
    }

    /// Pasted text (into the typed answer, on one line).
    pub fn paste(&mut self, t: &str) {
        if let Some(b) = &mut self.typing {
            b.push_str(&t.replace(['\r', '\n'], " "));
        }
    }

    /// The choices, the field when typing, the keys; and the cursor.
    pub fn view(&self, pal: &Palette, width: usize) -> Rows {
        let w = width.saturating_sub(5);
        let label_w = self
            .choices
            .iter()
            .map(|c| text::width(&c.label))
            .max()
            .unwrap_or(0)
            .min(width / 2);
        let mut all: Vec<Row> = self
            .choices
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let head = text::pad(&text::truncate(&c.label, label_w), label_w);
                let row = Row::new(format!("{}. {head}", i + 1));
                if c.detail.is_empty() {
                    row
                } else {
                    row.detail(text::truncate(&c.detail, w.saturating_sub(label_w + 4)))
                }
            })
            .collect();
        if let Some(o) = &self.other {
            all.push(Row::new(text::truncate(
                &format!("{}. {o}", self.choices.len() + 1),
                w,
            )));
        }
        let mut rows = picker::rows(&all, self.sel, all.len(), "❯", pal);
        let mut cursor = None;
        if let Some(buf) = &self.typing {
            let room = width.saturating_sub(8).max(4);
            let shown = if text::width(buf) > room {
                let skip = buf.chars().count().saturating_sub(room - 1);
                format!("…{}", buf.chars().skip(skip).collect::<String>())
            } else {
                buf.clone()
            };
            let prompt = if buf.is_empty() {
                paint("type your answer", St::dim(), pal)
            } else {
                shown.clone()
            };
            rows.push(format!(
                "     {} {prompt}",
                paint("›", St::fg(pal.accent()), pal)
            ));
            cursor = Some((
                rows.len() - 1,
                7 + text::width(&shown) * usize::from(!buf.is_empty()),
            ));
            let keys = if self.choices.is_empty() {
                "     enter sends · esc skips the question"
            } else {
                "     enter sends · esc back to the choices"
            };
            rows.push(paint(&text::truncate(keys, width), St::dim(), pal));
        } else {
            rows.push(paint(
                &text::truncate(
                    "     ↑↓ enter · 1-9 · esc dismisses · ctrl+c stops the turn",
                    width,
                ),
                St::dim(),
                pal,
            ));
        }
        (rows, cursor)
    }

    /// What `r` is, one line, for the scrollback.
    pub fn describe(&self, r: &Reply) -> String {
        match r {
            Reply::Chose(i) => self
                .choices
                .get(*i)
                .map_or_else(String::new, |c| c.label.clone()),
            Reply::Typed(t) => t.clone(),
            Reply::Dismissed => String::new(),
        }
    }
}

impl View for Choices {
    fn rows(&self, pal: &Palette, width: usize, _max: usize) -> Rows {
        self.view(pal, width)
    }
}

impl Picker for Choices {
    type Out = Reply;
    fn on_key(&mut self, k: &KeyEvent) -> Step<Reply> {
        self.key(k)
    }
    fn on_paste(&mut self, text: &str) {
        self.paste(text);
    }
}

/// A plan as rows: a titled rule, the Markdown rendered inside a left
/// bar.
pub fn plan_rows(plan: &str, pal: &Palette, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4).max(20);
    let mut md = Markdown::new(*pal, inner);
    let mut body = md.push(&format!("{}\n", plan.trim_end()));
    body.extend(md.finish());
    let bar = paint("│", St::fg(pal.accent()), pal);
    let title = format!("╭─ {} ", paint("Plan", St::fg(pal.accent()).bold(), pal));
    let rule = width.saturating_sub(text::width(&title) + 2);
    let mut v = vec![format!(
        "  {}{}",
        paint(&title, St::fg(pal.accent()), pal),
        paint(&"─".repeat(rule), St::fg(pal.accent()), pal)
    )];
    v.extend(body.into_iter().map(|l| format!("  {bar} {l}")));
    v.push(format!(
        "  {}",
        paint(
            &format!("╰{}", "─".repeat(width.saturating_sub(3))),
            St::fg(pal.accent()),
            pal
        )
    ));
    v
}

/// The question's lines for the scrollback (before the choices).
pub fn header(q: &Question, pal: &Palette, width: usize) -> Vec<String> {
    let mut v = vec![String::new()];
    if let Some(body) = &q.body {
        v.extend(plan_rows(body, pal, width));
    }
    let mark = match q.purpose {
        Purpose::Plan => "⏸",
        Purpose::Ask => "?",
    };
    v.extend(text::wrap(
        &[text::Span::new(q.title.clone(), St::PLAIN.bold())],
        width,
        &[text::Span::new(
            format!("{mark} "),
            St::fg(pal.accent()).bold(),
        )],
        &[text::Span::plain("  ")],
        pal,
    ));
    v
}

/// The same, numbered, for a dumb terminal (answered by typing).
pub fn plain_header(q: &Question, pal: &Palette, width: usize) -> Vec<String> {
    let mut v = header(q, pal, width);
    for (i, c) in q.choices.iter().enumerate() {
        let d = if c.detail.is_empty() {
            String::new()
        } else {
            format!("  ({})", c.detail)
        };
        v.push(format!("  {}. {}{d}", i + 1, c.label));
    }
    if let Some(o) = &q.other {
        v.push(format!(
            "  {}. {o}: type it instead of a number",
            q.choices.len() + 1
        ));
    }
    v
}

/// A typed line as the answer, on a dumb terminal: a number picks a
/// choice; other text is the typed answer; nothing dismisses.
pub fn plain_answer(q: &Question, line: &str) -> Reply {
    let l = line.trim();
    if l.is_empty() {
        return Reply::Dismissed;
    }
    if let Ok(n) = l.parse::<usize>()
        && (1..=q.choices.len()).contains(&n)
    {
        return Reply::Chose(n - 1);
    }
    // The "other" choice's number, with nothing typed: no answer.
    if q.other.is_some() && l.parse::<usize>() == Ok(q.choices.len() + 1) {
        return Reply::Dismissed;
    }
    Reply::Typed(l.to_string())
}

/// Shows a question: its lines into the scrollback, the choices over
/// the editor.
pub fn show(ui: &mut Ui, q: Question) {
    let w = width();
    let pal = ui.pal;
    if ui.plain() {
        let v = plain_header(&q, &pal, w);
        ui.print(&v);
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = out.write_all(b"? ");
        let _ = out.flush();
    } else {
        let v = header(&q, &pal, w);
        ui.print(&v);
    }
    let c = Choices::new(&q);
    ui.overlay = Overlay::Question(Box::new(q), c);
    ui.asked_at = Some(std::time::Instant::now());
    ui.spinner = None;
}

/// Sends the answer and records it under the question.
pub fn answer(ui: &mut Ui, reply: Reply) {
    let Overlay::Question(q, c) = std::mem::replace(&mut ui.overlay, Overlay::None) else {
        return;
    };
    let pal = ui.pal;
    let line = match (&reply, q.purpose) {
        (Reply::Chose(_), Purpose::Plan) => paint(
            &format!("  ✓ {}", c.describe(&reply)),
            St::fg(pal.ok()),
            &pal,
        ),
        (Reply::Chose(_), Purpose::Ask) => paint(
            &format!("  ✓ {}", c.describe(&reply)),
            St::fg(pal.ok()),
            &pal,
        ),
        (Reply::Typed(t), Purpose::Plan) => {
            paint(&format!("  ✗ Keep planning: {t}"), St::fg(pal.warn()), &pal)
        }
        (Reply::Typed(t), Purpose::Ask) => paint(&format!("  ✓ {t}"), St::fg(pal.ok()), &pal),
        (Reply::Dismissed, Purpose::Plan) => {
            paint("  ✗ Not approved: keep planning", St::fg(pal.warn()), &pal)
        }
        (Reply::Dismissed, Purpose::Ask) => paint("  ✗ No answer", St::dim(), &pal),
    };
    ui.screen.take_down();
    ui.print(&[line, String::new()]);
    ui.last = Last::Nothing;
    let _ = q.reply.send(reply);
    ui.busy("Working…");
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;
    use tokio::sync::oneshot;

    fn k(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    fn question(purpose: Purpose, choices: &[(&str, &str)], other: Option<&str>) -> Question {
        Question {
            purpose,
            title: "Go ahead with this plan?".into(),
            body: Some("## Steps\n1. Read `a.rs`\n2. Fix it".into()),
            choices: choices.iter().map(|(l, d)| Choice::new(*l, *d)).collect(),
            other: other.map(str::to_string),
            reply: oneshot::channel().0,
        }
    }

    fn plan_q() -> Question {
        let ch: Vec<(&str, &str)> = crate::tools::interact::APPROVALS
            .iter()
            .map(|(_, l, d)| (*l, *d))
            .collect();
        question(
            Purpose::Plan,
            &ch,
            Some(crate::tools::interact::KEEP_PLANNING),
        )
    }

    #[test]
    fn plan_approval_view() {
        let q = plan_q();
        let c = Choices::new(&q);
        let (rows, cur) = c.view(&plain(), 80);
        assert_eq!(
            rows,
            vec![
                "  ❯ 1. Yes, and accept edits   edits in the project run; commands ask",
                "    2. Yes, auto               tools run without asking, except risky ones",
                "    3. Yes, and ask each time  edits and commands ask",
                "    4. No, keep planning (tell it what to change)",
                "     ↑↓ enter · 1-9 · esc dismisses · ctrl+c stops the turn",
            ]
        );
        assert_eq!(cur, None);
        let h = header(&q, &plain(), 40);
        assert_eq!(
            h,
            vec![
                "",
                "  ╭─ Plan ──────────────────────────────",
                "  │ Steps",
                "  │ 1. Read a.rs",
                "  │ 2. Fix it",
                "  ╰─────────────────────────────────────",
                "⏸ Go ahead with this plan?",
            ]
        );
        // Narrow terminals cut rows, never wrap them.
        let (rows, _) = c.view(&plain(), 40);
        assert!(rows.iter().all(|r| text::width(r) <= 40), "{rows:#?}");
    }

    #[test]
    fn plan_approval_keys() {
        let q = plan_q();
        let mut c = Choices::new(&q);
        assert_eq!(c.key(&k(KeyCode::Char('2'))), Step::Done(Reply::Chose(1)));
        let mut c = Choices::new(&q);
        c.key(&k(KeyCode::Down));
        c.key(&k(KeyCode::Down));
        assert_eq!(c.key(&k(KeyCode::Enter)), Step::Done(Reply::Chose(2)));
        // Keep planning: type feedback.
        let mut c = Choices::new(&q);
        assert_eq!(c.key(&k(KeyCode::Char('4'))), Step::Stay);
        assert!(c.typing());
        for ch in "smaller steps".chars() {
            c.key(&k(KeyCode::Char(ch)));
        }
        let (rows, cur) = c.view(&plain(), 80);
        assert_eq!(rows[4], "     › smaller steps");
        assert_eq!(cur, Some((4, 7 + 13)));
        // Esc goes back to the choices, keeping nothing chosen.
        c.key(&k(KeyCode::Esc));
        assert!(!c.typing());
        c.key(&k(KeyCode::Enter));
        c.paste("more\ntests");
        assert_eq!(
            c.key(&k(KeyCode::Enter)),
            Step::Done(Reply::Typed("more tests".into()))
        );
        let mut c = Choices::new(&q);
        assert_eq!(c.key(&k(KeyCode::Esc)), Step::Done(Reply::Dismissed));
        assert_eq!(
            c.key(&KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Step::Cancel
        );
    }

    #[test]
    fn free_text_questions() {
        let mut q = question(Purpose::Ask, &[], None);
        q.body = None;
        let mut c = Choices::new(&q);
        assert!(c.typing());
        let (rows, cur) = c.view(&plain(), 60);
        assert_eq!(
            rows,
            vec![
                "     › type your answer",
                "     enter sends · esc skips the question"
            ]
        );
        assert_eq!(cur, Some((0, 7)));
        assert_eq!(c.key(&k(KeyCode::Enter)), Step::Done(Reply::Dismissed));
        c.key(&k(KeyCode::Char('x')));
        assert_eq!(
            c.key(&k(KeyCode::Enter)),
            Step::Done(Reply::Typed("x".into()))
        );
        assert_eq!(
            header(&q, &plain(), 60),
            vec!["", "? Go ahead with this plan?"]
        );
    }

    #[test]
    fn dumb_terminal_answers() {
        let q = question(
            Purpose::Ask,
            &[("a", ""), ("b", "the second")],
            Some("Other"),
        );
        let h = plain_header(&q, &plain(), 60);
        assert!(h.contains(&"  2. b  (the second)".to_string()), "{h:?}");
        assert!(h.contains(&"  3. Other: type it instead of a number".to_string()));
        assert_eq!(plain_answer(&q, "3"), Reply::Dismissed);
        assert_eq!(plain_answer(&q, " 2 "), Reply::Chose(1));
        assert_eq!(plain_answer(&q, "9"), Reply::Typed("9".into()));
        assert_eq!(plain_answer(&q, "neither"), Reply::Typed("neither".into()));
        assert_eq!(plain_answer(&q, ""), Reply::Dismissed);
    }
}
