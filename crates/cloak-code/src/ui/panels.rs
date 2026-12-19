//! Panels: rows pinned above the prompt, redrawn with it, never in the
//! scrollback: a tool's whole output (ctrl+o), the latest connections (`/audit follow`), running
//! subagents, the to-do list (`todo.rs`) and the messages queued for
//! after the turn.
//!
//! A panel is a function from the session's state to rows; [`PANELS`]
//! lists them top to bottom. A new one is a function and a line there.
//! A panel with nothing to show gives no rows.

use super::state::Ui;
use super::text::{self, St, paint};
use super::theme::Palette;

/// A panel: its rows at `width` columns (none: hidden).
pub type Panel = fn(&Ui, usize) -> Vec<String>;

/// The panels, top to bottom.
pub const PANELS: &[Panel] = &[
    super::viewer::panel,
    super::commands::audit::panel,
    super::agents_view::panel,
    super::autorun::panel,
    super::todo::panel,
    queued,
];

/// All panels' rows.
pub fn rows(ui: &Ui, width: usize) -> Vec<String> {
    PANELS.iter().flat_map(|p| p(ui, width)).collect()
}

/// What's typed during a turn, waiting for it to end.
fn queued(ui: &Ui, w: usize) -> Vec<String> {
    let steer = ui.host.steering.lock().unwrap().open;
    queued_rows(&ui.queued, ui.editor.buf.is_empty(), steer, w, &ui.pal)
}

/// The queued messages, oldest first, then what can be done with them:
/// ↑ takes the last one back to edit (when the prompt is empty), esc
/// stops the turn and puts them all back, ctrl+s sends them now (when
/// the model can read them mid-turn).
pub fn queued_rows(
    queued: &[String],
    prompt_empty: bool,
    steer: bool,
    w: usize,
    pal: &Palette,
) -> Vec<String> {
    if queued.is_empty() {
        return Vec::new();
    }
    let mut v: Vec<String> = queued
        .iter()
        .map(|q| {
            paint(
                &format!(
                    "  ⧗ queued: {}",
                    text::truncate(&q.replace('\n', " "), w.saturating_sub(14))
                ),
                St::dim(),
                pal,
            )
        })
        .collect();
    let mut keys = Vec::new();
    if prompt_empty {
        keys.push("↑ edit");
    }
    keys.push("esc stop and edit");
    if steer {
        keys.push("ctrl+s send now");
    }
    keys.push("sent when the turn ends");
    v.push(paint(
        &text::truncate(&format!("    {}", keys.join(" · ")), w),
        St::dim(),
        pal,
    ));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    #[test]
    fn queued_panel() {
        let p = Palette::new(Colors::None, false);
        let q = vec!["first".to_string(), "second\nline".to_string()];
        assert_eq!(
            queued_rows(&q, true, true, 80, &p),
            vec![
                "  ⧗ queued: first",
                "  ⧗ queued: second line",
                "    ↑ edit · esc stop and edit · ctrl+s send now · sent when the turn ends",
            ]
        );
        assert_eq!(
            queued_rows(&q, false, false, 80, &p)[2],
            "    esc stop and edit · sent when the turn ends"
        );
        assert!(queued_rows(&[], true, true, 80, &p).is_empty());
        let r = queued_rows(&q, true, true, 30, &p);
        assert!(r.iter().all(|l| text::width(l) <= 30), "{r:?}");
    }
}
