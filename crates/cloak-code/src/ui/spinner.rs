//! The spinner under the live text while something runs: a frame of the
//! braille wheel, what it's doing, for how long, and the turn's tokens
//! as they come in:
//!
//! ```text
//! ⠋ Writing… (12s · ↑ 3.2k ↓ 410 · esc to interrupt)
//! ```

use std::time::{Duration, Instant};

use super::status::short;
use super::text::{self, St, paint};
use super::theme::Palette;

/// What's running, since when.
#[derive(Clone, Debug)]
pub struct Spinner {
    /// When it started.
    pub start: Instant,
    /// What it says (`Working…`, a tool's header).
    pub label: String,
}

/// What the spinner says while the model works, before anything comes.
pub const WORKING: &str = "Working…";
/// While reasoning streams in.
pub const THINKING: &str = "Thinking…";
/// While the answer streams in.
pub const WRITING: &str = "Writing…";

impl Spinner {
    /// A spinner starting now.
    pub fn new(label: impl Into<String>) -> Spinner {
        Spinner {
            start: Instant::now(),
            label: label.into(),
        }
    }

    /// Its line, at most `width` columns.
    pub fn line(&self, pal: &Palette, width: usize) -> String {
        self.line_with(pal, width, None)
    }

    /// Its line with the turn's tokens so far (input, output), at most
    /// `width` columns.
    pub fn line_with(&self, pal: &Palette, width: usize, tokens: Option<(u64, u64)>) -> String {
        line_at(&self.label, self.start.elapsed(), tokens, pal, width)
    }
}

/// The spinner's line `el` after it started.
pub fn line_at(
    label: &str,
    el: Duration,
    tokens: Option<(u64, u64)>,
    pal: &Palette,
    width: usize,
) -> String {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let frame = FRAMES[(el.as_millis() / 100) as usize % FRAMES.len()];
    let toks = match tokens {
        Some((i, o)) if i + o > 0 => format!(" · ↑ {} ↓ {}", short(i), short(o)),
        _ => String::new(),
    };
    let mut tail = format!(" ({}{toks} · esc to interrupt)", elapsed(el));
    // Narrow: the tokens go first, then the hint.
    if text::width(&tail) + 12 > width {
        tail = format!(" ({}{toks})", elapsed(el));
    }
    if text::width(&tail) + 12 > width {
        tail = format!(" ({})", elapsed(el));
    }
    let label = text::truncate(label, width.saturating_sub(text::width(&tail) + 3));
    format!(
        "{} {}{}",
        cloak_reqwest::style::paint(frame, 0.5, pal.colors),
        label,
        paint(&tail, St::dim(), pal)
    )
}

/// `0.4s`, `12s`, `3m 05s`.
pub fn elapsed(d: Duration) -> String {
    let s = d.as_secs();
    if s < 10 {
        format!("{:.1}s", d.as_secs_f64())
    } else if s < 60 {
        format!("{s}s")
    } else {
        format!("{}m {:02}s", s / 60, s % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    #[test]
    fn spinner_lines() {
        let p = Palette::new(Colors::None, false);
        let s = Duration::from_secs(12);
        assert_eq!(
            line_at(WRITING, s, Some((3_200, 410)), &p, 80),
            "⠋ Writing… (12s · ↑ 3.2k ↓ 410 · esc to interrupt)"
        );
        // No tokens yet: just the time.
        assert_eq!(
            line_at(WORKING, Duration::from_millis(400), Some((0, 0)), &p, 80),
            "⠼ Working… (0.4s · esc to interrupt)"
        );
        // Narrow: the hint goes, then the tokens; the label is cut last.
        assert_eq!(
            line_at(WRITING, s, Some((3_200, 410)), &p, 40),
            "⠋ Writing… (12s · ↑ 3.2k ↓ 410)"
        );
        assert_eq!(
            line_at(
                "Shell cargo test --workspace",
                s,
                Some((3_200, 410)),
                &p,
                24
            ),
            "⠋ Shell cargo te… (12s)"
        );
        for w in 10..100 {
            assert!(
                text::width(&line_at(
                    "Shell cargo test",
                    s,
                    Some((99_999, 9_999)),
                    &p,
                    w
                )) <= w,
                "{w}"
            );
        }
    }
}
