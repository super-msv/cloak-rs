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

/// What the prompt says when it's empty.
const PLACEHOLDER: &str = "Ask anything · / commands · @ files · ! shell · shift+tab mode";

impl Ui {
    /// Draws the bottom area.
    pub fn frame(&mut self) {
        self.frame_over(None);
    }

    /// Draws the bottom area with `over` (a picker) in the editor's place.
    pub fn frame_over(&mut self, over: Option<&dyn View>) {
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
