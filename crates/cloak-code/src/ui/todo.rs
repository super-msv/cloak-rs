//! The to-do list pinned above the prompt: the `todo` tool's list,
//! redrawn live as the model updates it. `○` to do, `◐` in progress
//! (highlighted), `✓` done (dim). A long list is cut to the part being
//! worked on, with counts for the rest. Ctrl+T hides it (one summary
//! line stays) and shows it again; it goes away once everything is done
//! and the turn is over.

use crate::tools::misc::Todo;

use super::state::Ui;
use super::text::{self, St, paint};
use super::theme::Palette;

/// Most items shown before the list is cut.
pub const MAX_ITEMS: usize = 6;

/// The panel (for `panels::PANELS`).
pub fn panel(ui: &Ui, w: usize) -> Vec<String> {
    let todos = ui.host.ctx.todos.lock().unwrap().clone();
    let all_done = todos.iter().all(|t| t.status == "completed");
    if todos.is_empty() || (all_done && !ui.in_turn) {
        return Vec::new();
    }
    rows(&todos, ui.show_todos, w, &ui.pal)
}

/// The list's rows at `w` columns: a header, then the items (or only
/// the header when hidden).
pub fn rows(todos: &[Todo], shown: bool, w: usize, pal: &Palette) -> Vec<String> {
    let done = todos.iter().filter(|t| t.status == "completed").count();
    let n = todos.len();
    let toggle = if shown {
        "ctrl+t hides"
    } else {
        "ctrl+t shows"
    };
    let head = format!("  ☑ To-dos {done}/{n} · {toggle}");
    let mut v = vec![paint(&text::truncate(&head, w), St::dim(), pal)];
    if !shown {
        return v;
    }
    let (first, count) = window(todos);
    let room = w.saturating_sub(6);
    for t in &todos[first..first + count] {
        let (mark, st) = match t.status.as_str() {
            "completed" => ("✓", St::dim()),
            "in_progress" => ("◐", St::fg(pal.accent()).bold()),
            _ => ("○", St::PLAIN),
        };
        let line = text::truncate(&t.content.replace('\n', " "), room);
        v.push(format!(
            "    {} {}",
            paint(mark, st, pal),
            paint(&line, st, pal)
        ));
    }
    let above = todos[..first]
        .iter()
        .filter(|t| t.status == "completed")
        .count();
    let below = n - first - count;
    if first > 0 || below > 0 {
        let mut parts = Vec::new();
        if first > 0 {
            parts.push(format!("{above} done above"));
        }
        if below > 0 {
            parts.push(format!("{below} more"));
        }
        v.push(paint(
            &format!("    … {}", parts.join(" · ")),
            St::dim(),
            pal,
        ));
    }
    v
}

/// Which items to show: all when they fit; otherwise from the last done
/// one before the work in progress, [`MAX_ITEMS`] of them.
fn window(todos: &[Todo]) -> (usize, usize) {
    let n = todos.len();
    if n <= MAX_ITEMS + 1 {
        return (0, n);
    }
    let focus = todos
        .iter()
        .position(|t| t.status == "in_progress")
        .or_else(|| todos.iter().position(|t| t.status != "completed"))
        .unwrap_or(n - 1);
    let first = focus.saturating_sub(1).min(n - MAX_ITEMS);
    (first, MAX_ITEMS)
}

/// One line for the tool's result in the scrollback: `☑ 3/7 done`.
pub fn summary(todos: &[Todo]) -> String {
    let done = todos.iter().filter(|t| t.status == "completed").count();
    format!("☑ {done}/{} done", todos.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    fn list(spec: &[(&str, &str)]) -> Vec<Todo> {
        spec.iter()
            .map(|(c, s)| Todo {
                content: c.to_string(),
                status: s.to_string(),
            })
            .collect()
    }

    #[test]
    fn short_list() {
        let t = list(&[
            ("Read the session code", "completed"),
            ("Fix the failing test", "in_progress"),
            ("Run the tests", "pending"),
        ]);
        assert_eq!(
            rows(&t, true, 60, &plain()),
            vec![
                "  ☑ To-dos 1/3 · ctrl+t hides",
                "    ✓ Read the session code",
                "    ◐ Fix the failing test",
                "    ○ Run the tests",
            ]
        );
        assert_eq!(
            rows(&t, false, 60, &plain()),
            vec!["  ☑ To-dos 1/3 · ctrl+t shows"]
        );
        assert_eq!(summary(&t), "☑ 1/3 done");
    }

    #[test]
    fn long_list_is_compact() {
        let mut spec: Vec<(String, &str)> = Vec::new();
        for i in 0..12 {
            let s = match i {
                0..=4 => "completed",
                5 => "in_progress",
                _ => "pending",
            };
            spec.push((format!("step {i}"), s));
        }
        let spec: Vec<(&str, &str)> = spec.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        let t = list(&spec);
        assert_eq!(
            rows(&t, true, 60, &plain()),
            vec![
                "  ☑ To-dos 5/12 · ctrl+t hides",
                "    ✓ step 4",
                "    ◐ step 5",
                "    ○ step 6",
                "    ○ step 7",
                "    ○ step 8",
                "    ○ step 9",
                "    … 4 done above · 2 more",
            ]
        );
        // Near the end: the window stays full.
        let mut t2 = t.clone();
        for x in &mut t2 {
            x.status = "completed".into();
        }
        t2[11].status = "in_progress".into();
        let r = rows(&t2, true, 60, &plain());
        assert_eq!(r.len(), 1 + MAX_ITEMS + 1);
        assert_eq!(r.last().unwrap(), "    … 6 done above");
    }

    #[test]
    fn narrow_terminal_cuts() {
        let t = list(&[(
            "A very long item that does not fit in a narrow terminal at all",
            "pending",
        )]);
        let r = rows(&t, true, 30, &plain());
        assert!(r.iter().all(|l| text::width(l) <= 30), "{r:?}");
        assert!(r[1].ends_with('…'));
    }
}
