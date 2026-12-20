//! Questions outside a turn: [`pick`] shows any [`Picker`] in the
//! editor's place and feeds it keys until it's done; [`choose`],
//! [`ask_text`] and [`confirm`] are the common ones, each with its plain
//! form for a dumb terminal (a numbered list, a line to type).

use std::io::Write;

use crossterm::event::Event;

use super::input::{In, Keys};
use super::picker::{Confirm, List, Picker, Step, TextField};
use super::state::{Ui, width};
use super::text::{self, St, paint};

/// Shows `p` in the editor's place until it gives something (None:
/// cancelled, or the input ended). Not on a dumb terminal: callers ask
/// in lines there.
pub async fn pick<P: Picker>(ui: &mut Ui, keys: &mut Keys, mut p: P) -> Option<P::Out> {
    let r = loop {
        ui.frame_over(Some(&p));
        match keys.next().await {
            In::Ev(Event::Key(k)) => match p.on_key(&k) {
                Step::Stay => {}
                Step::Done(v) => break Some(v),
                Step::Cancel => break None,
            },
            In::Ev(Event::Paste(t)) => p.on_paste(&t),
            In::Ev(_) => {}
            _ => break None,
        }
    };
    ui.screen.take_down();
    r
}

/// Asks for a line of text. None: cancelled or empty.
pub async fn ask_text(ui: &mut Ui, keys: &mut Keys, prompt: &str) -> Option<String> {
    if ui.plain() {
        let mut out = std::io::stdout();
        let _ = out.write_all(format!("{prompt} (enter cancels): ").as_bytes());
        let _ = out.flush();
        return match keys.next().await {
            In::Line(l) if !l.trim().is_empty() => Some(l.trim().to_string()),
            _ => None,
        };
    }
    pick(ui, keys, TextField::new(prompt)).await.flatten()
}

/// Asks yes or no (enter or esc). The question stays in the scrollback
/// with the answer.
pub async fn confirm(ui: &mut Ui, keys: &mut Keys, lines: Vec<String>) -> bool {
    // The lines may quote a project's files (a trust question): nothing
    // in them may style or move anything.
    let lines: Vec<String> = lines
        .iter()
        .map(|l| cloak_reqwest::safe::text(l).into_owned())
        .collect();
    if ui.plain() {
        ui.print(&lines.iter().map(|l| format!("  {l}")).collect::<Vec<_>>());
        let mut out = std::io::stdout();
        let _ = out.write_all(b"  [y]es / [n]o: ");
        let _ = out.flush();
        return matches!(keys.next().await, In::Line(l) if matches!(l.trim(), "" | "y" | "Y" | "yes"));
    }
    let c = Confirm {
        lines: lines.clone(),
    };
    let yes = pick(ui, keys, c).await.unwrap_or(false);
    let mut v: Vec<String> = Vec::new();
    for l in &lines {
        v.extend(text::wrap(
            &[text::Span::plain(l.clone())],
            width(),
            &[text::Span::plain("  ")],
            &[text::Span::plain("  ")],
            &ui.pal,
        ));
    }
    v.push(if yes {
        paint("  ✓ Yes", St::fg(ui.pal.ok()), &ui.pal)
    } else {
        paint("  ✗ No", St::fg(ui.pal.block()), &ui.pal)
    });
    ui.print(&v);
    yes
}

/// Lets the user choose from a list. None: cancelled.
pub async fn choose(ui: &mut Ui, keys: &mut Keys, list: List) -> Option<usize> {
    if ui.plain() {
        let mut v = vec![format!("  {}", list.title)];
        let lw = list
            .items
            .iter()
            .map(|i| text::width(&i.label))
            .max()
            .unwrap_or(0);
        for (i, it) in list.items.iter().enumerate() {
            let now = if it.current { " (now)" } else { "" };
            let label = text::pad(&cloak_reqwest::safe::line(&it.label), lw);
            let detail = cloak_reqwest::safe::line(&it.detail);
            v.push(format!("  {:>2}. {label}  {detail}{now}", i + 1));
        }
        ui.print(&v);
        let mut out = std::io::stdout();
        let _ =
            out.write_all(format!("Choose 1-{} (enter cancels): ", list.items.len()).as_bytes());
        let _ = out.flush();
        return match keys.next().await {
            In::Line(l) => l
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=list.items.len()).contains(n))
                .map(|n| n - 1),
            _ => None,
        };
    }
    pick(ui, keys, list).await
}
