//! `/theme`: the colours. Dark, light, the colour-blind variants (blue
//! and orange instead of green and red) and night; the picker shows each
//! as it's highlighted, with a sample diff and the footer. Saved in your
//! code.toml (`theme = "night"`).

use crossterm::event::KeyEvent;

use super::{Command, Cx, Flow};
use crate::setup::App;
use crate::ui::dialogs::pick;
use crate::ui::picker::{Item, List, Picker, Rows, Step, View};
use crate::ui::render::Markdown;
use crate::ui::state::width;
use crate::ui::status::{self, Facts};
use crate::ui::text::{St, paint};
use crate::ui::theme::{Palette, Theme};

/// `/theme`.
pub const THEME: Command = Command {
    name: "theme",
    aliases: &["themes"],
    help: "colours: dark, light, colour-blind, night (saved)",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(_: &App) -> Vec<(String, String)> {
    Theme::ALL
        .iter()
        .map(|t| (t.name().to_string(), t.about().to_string()))
        .collect()
}

/// The picker: the list, drawn in the highlighted theme, and a preview.
pub struct ThemePicker {
    /// The themes.
    pub list: List,
    /// The footer's facts, for the preview.
    pub facts: Facts,
}

impl ThemePicker {
    /// The themes, the one in use highlighted.
    pub fn new(current: Theme, facts: Facts) -> ThemePicker {
        let items = Theme::ALL
            .iter()
            .map(|t| {
                let mut i = Item::new(t.name(), t.about());
                i.current = *t == current;
                i
            })
            .collect();
        ThemePicker {
            list: List::new("Theme", items),
            facts,
        }
    }

    fn highlighted(&self) -> Theme {
        Theme::ALL[self.list.sel.min(Theme::ALL.len() - 1)]
    }
}

/// What a theme looks like: a sample diff, a direct route and a denied
/// call, and the footer.
pub fn preview(pal: &Palette, facts: &Facts, width: usize) -> Vec<String> {
    let d = crate::tools::fs::diff(
        "src/lib.rs",
        "fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        "fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    let mut v = vec![String::new()];
    v.push(format!(
        "  {} {}",
        paint("●", St::fg(pal.accent()).bold(), pal),
        paint("Update src/lib.rs", St::PLAIN.bold(), pal)
    ));
    let stats = crate::ui::diff::stats(&d);
    v.push(format!("  ⎿ {}", stats.label(pal)));
    for l in crate::ui::diff::render(&d, pal, width.saturating_sub(4), 6) {
        v.push(format!("    {l}"));
    }
    v.push(format!(
        "  {} {}",
        paint("●", St::fg(pal.warn()).bold(), pal),
        paint(
            "Fetch example.com · direct (in the clear)",
            St::fg(pal.warn()),
            pal
        )
    ));
    v.push(format!(
        "  {} {}",
        paint("●", St::fg(pal.block()).bold(), pal),
        paint(
            "Shell rm -rf build · denied by shell(rm*)",
            St::fg(pal.block()),
            pal
        )
    ));
    v.push(String::new());
    v.extend(status::rows(facts, false, None, pal, width));
    v
}

impl View for ThemePicker {
    fn rows(&self, pal: &Palette, width: usize, max: usize) -> Rows {
        // Drawn in the theme it would pick.
        let shown = Palette::themed(pal.colors, self.highlighted());
        let mut rows = self.list.view(&shown, width, max);
        rows.extend(preview(&shown, &self.facts, width));
        (rows, None)
    }
}

impl Picker for ThemePicker {
    type Out = Theme;
    fn on_key(&mut self, k: &KeyEvent) -> Step<Theme> {
        match self.list.key(k) {
            Step::Done(i) => Step::Done(Theme::ALL[i.min(Theme::ALL.len() - 1)]),
            Step::Cancel => Step::Cancel,
            Step::Stay => Step::Stay,
        }
    }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let theme = match args.first() {
        Some(a) => match Theme::parse(a) {
            Some(t) => t,
            None => {
                ui.error(&format!(
                    "there's no theme {a}: pick one of {}",
                    Theme::ALL.map(Theme::name).join(", ")
                ));
                return Flow::Continue;
            }
        },
        None if ui.plain() => {
            let lines = Theme::ALL
                .iter()
                .map(|t| {
                    let mark = if *t == ui.pal.theme { "✓" } else { " " };
                    format!("{mark} {:<17} {}", t.name(), t.about())
                })
                .chain(["/theme NAME picks one.".to_string()])
                .collect();
            ui.say(lines);
            return Flow::Continue;
        }
        None => {
            let p = ThemePicker::new(ui.pal.theme, ui.facts.clone());
            match pick(ui, keys, p).await {
                Some(t) => t,
                None => return Flow::Continue,
            }
        }
    };
    apply(ui, theme);
    let saved = save(app, theme);
    let pal = ui.pal;
    let mut lines = vec![format!(
        "Theme: {}{}",
        paint(theme.name(), St::fg(pal.accent()).bold(), &pal),
        match &saved {
            Ok(true) => " (saved in your code.toml)".to_string(),
            Ok(false) => " (this session: --ephemeral writes nothing)".to_string(),
            Err(e) => format!(" (this session only: {e})"),
        }
    )];
    if !pal.colored() {
        lines.push(
            "No colours show here (NO_COLOR is set, or this isn't a colour terminal): the \
             theme applies where they do."
                .into(),
        );
    }
    if std::env::var("CLOAK_THEME")
        .ok()
        .and_then(|t| Theme::parse(&t))
        .is_some()
    {
        lines.push("CLOAK_THEME is set: it picks the theme when a session starts.".into());
    }
    ui.say(lines);
    Flow::Continue
}

/// Uses `theme` from now on.
pub fn apply(ui: &mut crate::ui::state::Ui, theme: Theme) {
    let pal = Palette::themed(ui.pal.colors, theme);
    ui.pal = pal;
    let w = width();
    ui.md = Markdown::new(pal, w);
    ui.thinking = Markdown::muted(pal, w.saturating_sub(2));
}

/// Writes `theme = "NAME"` in your code.toml (false: `--ephemeral`).
fn save(app: &App, theme: Theme) -> Result<bool, String> {
    save_setting(app, "theme", theme.name())
}

/// Writes `key = "value"` at the top of your code.toml, the rest as it
/// was (false: `--ephemeral`, nothing written).
pub fn save_setting(app: &App, key: &str, value: &str) -> Result<bool, String> {
    if app.ephemeral {
        return Ok(false);
    }
    let path = app.settings.join("code.toml");
    let before = crate::config::read_user_file(&path)?.unwrap_or_default();
    let after = crate::config::set_top_level(&before, key, value);
    // Never write what wouldn't load again.
    crate::config::parse(&after).map_err(|e| format!("{}: {e}", path.display()))?;
    crate::config::write_user_file(&path, &after)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::Mode;
    use crate::ui::text::strip_ansi;
    use cloak_reqwest::style::Colors;
    use crossterm::event::KeyCode;

    fn facts() -> Facts {
        Facts {
            provider: "anthropic".into(),
            model: "claude-opus-5-5".into(),
            mode: Mode::Ask,
            sandbox: "sandboxed".into(),
            route: "VPN ch".into(),
            context_pct: 12,
            ..Facts::default()
        }
    }

    /// The picker as it draws, highlighting each theme in turn: the text
    /// is the same, the colours are the theme's.
    #[test]
    fn switching_themes_snapshots() {
        let base = Palette::themed(Colors::True, Theme::Dark);
        let mut p = ThemePicker::new(Theme::Dark, facts());
        let mut seen = Vec::new();
        for (i, t) in Theme::ALL.iter().enumerate() {
            let (rows, _) = p.rows(&base, 80, 10);
            let plain: Vec<String> = rows.iter().map(|r| strip_ansi(r)).collect();
            if i == 0 {
                let want = [
                    "  Theme",
                    "  ❯ 1. dark              cloak's colours, for a dark background ✓",
                    "    2. light             for a light background",
                    "    3. dark-colorblind   dark, blue and orange instead of green and red",
                    "    4. light-colorblind  light, blue and orange instead of green and red",
                    "    5. night             the desktop app's neon on night blue",
                ];
                for (w, got) in want.iter().zip(&plain) {
                    assert_eq!(got.trim_end(), *w);
                }
                let text = plain.join("\n");
                assert!(text.contains("● Update src/lib.rs"), "{text}");
                assert!(text.contains("a + b") && text.contains("a - b"), "{text}");
                assert!(text.contains("direct (in the clear)"));
                assert!(text.contains("denied by shell(rm*)"));
                assert!(text.contains("claude-opus-5-5"), "the footer: {text}");
            }
            // The highlighted theme's accent paints it; the rest is the
            // same text.
            let acc = t.roles().accent;
            let want = format!("\x1b[38;2;{};{};{}m", acc.0, acc.1, acc.2);
            assert!(rows.join("\n").contains(&want), "{t:?}");
            seen.push(plain);
            assert_eq!(
                p.on_key(&KeyEvent::from(KeyCode::Down)),
                Step::Stay,
                "{t:?}"
            );
        }
        // Moving changes the highlight and the colours, not the preview.
        let from = |v: &Vec<String>| v.iter().position(|l| l.contains("Update src/lib.rs"));
        let (a, b) = (from(&seen[0]).unwrap(), from(&seen[4]).unwrap());
        assert_eq!(seen[0][a..], seen[4][b..]);
        // Enter picks the highlighted one (back at the top: dark), a
        // number picks at once, esc picks nothing.
        assert_eq!(
            p.on_key(&KeyEvent::from(KeyCode::Enter)),
            Step::Done(Theme::Dark)
        );
        let mut p = ThemePicker::new(Theme::Dark, facts());
        assert_eq!(
            p.on_key(&KeyEvent::from(KeyCode::Char('5'))),
            Step::Done(Theme::Night)
        );
        assert_eq!(p.on_key(&KeyEvent::from(KeyCode::Esc)), Step::Cancel);
    }

    #[test]
    fn no_color_shows_no_colours() {
        let p = ThemePicker::new(Theme::Night, facts());
        let (rows, _) = p.rows(&Palette::themed(Colors::None, Theme::Night), 80, 10);
        assert!(rows.iter().all(|r| !r.contains('\x1b')), "{rows:?}");
    }
}
