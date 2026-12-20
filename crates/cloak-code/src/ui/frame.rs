//! The bottom area, top to bottom: the live tail of the answer, the
//! spinner, then either a picker in the editor's place or the panels,
//! the prompt's rule, the editor, and the menu, the `?` keys or the
//! status line.

use super::keymap;
use super::panels;
use super::picker::View;
use super::state::{Overlay, Ui, width};
use super::status;
use super::term;
use super::text::{St, paint};
use crate::agent::Answer;
use crate::tools::interact::{Purpose, Reply};
use std::time::Duration;

/// What the prompt says when it's empty.
const PLACEHOLDER: &str = "Ask anything · / commands · @ files · ! shell · shift+tab mode";

impl Ui {
    /// Draws the bottom area.
    pub fn frame(&mut self) {
        self.frame_over(None);
    }

    /// Draws the bottom area with `over` (a picker) in the editor's place.
    pub fn frame_over(&mut self, over: Option<&dyn View>) {
        self.expire_question();
        if self.plain() {
            return;
        }
        self.refresh();
        super::autorun::refresh(self);
        super::agents_view::refresh(self);
        if let Some(sl) = &mut self.statusline {
            sl.poke(&self.facts, &self.stats);
        }
        let w = width();
        // An agent's live view takes the whole screen (a question for you
        // comes first: it's shown in the session, the view in its panel).
        if over.is_none()
            && matches!(self.overlay, Overlay::None)
            && let Some(v) = &self.agents.watch
        {
            let rows = v.rows(&self.pal, w, super::agents_view::watch_room());
            self.screen.draw_full(&rows);
            return;
        }
        self.md.width = w;
        self.thinking.width = w.saturating_sub(2);
        let pal = self.pal;
        let mut rows: Vec<String> = Vec::new();
        if self.in_turn {
            rows.extend(self.thinking.live().into_iter().map(|l| format!("  {l}")));
            rows.extend(self.md.live());
            if let Some(s) = &self.spinner {
                if !rows.is_empty() {
                    rows.push(String::new());
                }
                let tokens = self.stats.turn_start.map(|_| self.stats.turn_live());
                rows.push(s.line_with(&pal, w, tokens));
            }
        }
        let over: Option<&dyn View> = match (&self.overlay, over) {
            (_, Some(v)) => Some(v),
            (Overlay::Ask(_, p), None) => Some(p),
            (Overlay::Question(_, c), None) => Some(c),
            (Overlay::None, None) => None,
        };
        let cursor = match over {
            Some(v) => {
                let max = (term::size().1 / 2).clamp(3, 12);
                let (r, c) = v.rows(&pal, w, max);
                let cursor = c.map(|(row, col)| (rows.len() + row, col));
                rows.extend(r);
                if let Some(left) = self.question_left() {
                    let what = match self.overlay {
                        Overlay::Question(..) => "its own call (question_timeout)",
                        _ => "no (ask_timeout)",
                    };
                    rows.push(paint(
                        &format!("  no answer in {} → {what}", countdown(left)),
                        St::dim(),
                        &pal,
                    ));
                }
                cursor
            }
            None => {
                rows.extend(panels::rows(self, w));
                rows.push(paint(&"─".repeat(w), St::dim(), &pal));
                let placeholder = if self.in_turn {
                    "Type ahead: enter queues it for when this turn ends · esc interrupts"
                } else {
                    PLACEHOLDER
                };
                let (er, (cr, cc)) = self.editor.view(&pal, w, placeholder);
                // With the keys in the agents list, the prompt has no cursor.
                let cursor = self.agents.focus.is_none().then_some((rows.len() + cr, cc));
                rows.extend(er);
                if self.editor.menu.is_none() {
                    rows.extend(super::agents_view::below(self, w));
                }
                if self.editor.menu.is_some() {
                    rows.extend(self.editor.menu_view(&pal, w, 8));
                } else if self.editor.keys_shown() {
                    rows.extend(keymap::panel_of(&self.editor.keymap, &pal, w));
                } else {
                    let custom = self.statusline.as_ref().and_then(|s| s.text(&pal));
                    rows.extend(status::rows(
                        &self.facts,
                        self.in_turn,
                        custom.as_deref(),
                        &pal,
                        w,
                    ));
                    if let Some(h) = self.editor.hint_view(&pal) {
                        rows.push(h);
                    }
                }
                cursor
            }
        };
        self.screen.draw(rows, cursor);
    }
}

/// `4:12`, `1:02:03`.
fn countdown(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

impl Ui {
    /// How long the question shown has left before `ask_timeout` answers
    /// it, if a timeout is set and a question is up.
    fn question_left(&self) -> Option<Duration> {
        let limit = match self.overlay {
            Overlay::Ask(..) => self.ask_timeout?,
            Overlay::Question(..) => self.question_timeout?,
            Overlay::None => return None,
        };
        Some(limit.saturating_sub(self.asked_at?.elapsed()))
    }

    /// Answers the question shown when nobody did within `ask_timeout`:
    /// a permission is refused, saying why, and the model's own question
    /// is left to its judgment, so an unwatched run carries on.
    pub fn expire_question(&mut self) {
        if self.question_left() != Some(Duration::ZERO) {
            return;
        }
        let limit = match self.overlay {
            Overlay::Question(..) => self.question_timeout,
            _ => self.ask_timeout,
        };
        let limit = humanize(limit.unwrap_or_default());
        self.asked_at = None;
        match &self.overlay {
            Overlay::Ask(..) => super::events::answer_ask(
                self,
                Answer::No(Some(format!(
                    "no answer within {limit} (ask_timeout), so not approved: carry on \
                     without it, or leave it for the user to do"
                ))),
            ),
            Overlay::Question(q, _) => {
                let reply = match q.purpose {
                    Purpose::Plan => Reply::Dismissed,
                    Purpose::Ask => Reply::Typed(format!(
                        "(no answer within {limit}: the user may be away. Use your judgment, \
                         and say what you chose.)"
                    )),
                };
                super::question::answer(self, reply);
            }
            Overlay::None => {}
        }
    }
}

/// `5m`, `90s`, `1h`.
fn humanize(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}
