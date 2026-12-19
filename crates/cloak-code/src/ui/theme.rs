//! The palette: cloak's colours ([`cloak_reqwest::style`]) by role, in
//! one of its themes ([`Theme`]: dark, light, the colour-blind variants,
//! night), and the matching syntax-highlighting theme for code.

use std::str::FromStr;
use std::sync::OnceLock;

pub use cloak_reqwest::style::Theme;
use cloak_reqwest::style::{self, Colors, Roles};
use crossterm::style::Color;
use syntect::highlighting::{
    Color as SColor, FontStyle, ScopeSelectors, StyleModifier, Theme as Syntax, ThemeItem,
    ThemeSettings,
};

/// Colours by role for one terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    /// What the terminal shows.
    pub colors: Colors,
    /// The background is light.
    pub light: bool,
    /// The theme.
    pub theme: Theme,
}

type Rgb = (u8, u8, u8);

impl Palette {
    /// A palette: the dark theme, or the light one.
    pub fn new(colors: Colors, light: bool) -> Palette {
        Palette::themed(colors, if light { Theme::Light } else { Theme::Dark })
    }

    /// A palette in `theme`.
    pub fn themed(colors: Colors, theme: Theme) -> Palette {
        Palette {
            colors,
            light: theme.light(),
            theme,
        }
    }

    /// For this terminal: colours as [`Colors::for_terminal`] finds them
    /// (none with NO_COLOR or TERM=dumb), the theme as
    /// [`Theme::from_env`] finds it (`CLOAK_THEME`, or the background).
    pub fn detect(is_terminal: bool) -> Palette {
        let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let colors = if dumb {
            Colors::None
        } else {
            Colors::for_terminal(is_terminal)
        };
        Palette::themed(colors, Theme::from_env())
    }

    /// This palette in `theme` (code.toml's), unless `CLOAK_THEME` names
    /// one: that wins, for one run.
    pub fn with_setting(self, theme: Option<&str>) -> Palette {
        let env = std::env::var("CLOAK_THEME")
            .ok()
            .and_then(|t| Theme::parse(&t));
        match (env, theme.and_then(Theme::parse)) {
            (None, Some(t)) => Palette::themed(self.colors, t),
            _ => self,
        }
    }

    /// Whether there are colours at all.
    pub fn colored(&self) -> bool {
        self.colors != Colors::None
    }

    fn roles(&self) -> Roles {
        self.theme.roles()
    }

    /// Routes, the usual accent.
    pub fn accent(&self) -> Rgb {
        self.roles().accent
    }

    /// Anything in the clear, or that loosens a guard.
    pub fn warn(&self) -> Rgb {
        self.roles().warn
    }

    /// Blocked, denied, removed.
    pub fn block(&self) -> Rgb {
        self.roles().block
    }

    /// Errors.
    pub fn error(&self) -> Rgb {
        self.roles().error
    }

    /// Added, done.
    pub fn ok(&self) -> Rgb {
        self.roles().ok
    }

    /// Links.
    pub fn link(&self) -> Rgb {
        self.roles().link
    }

    /// Inline code.
    pub fn code(&self) -> Rgb {
        self.roles().code
    }

    /// Background of an added line in a diff.
    pub fn added_bg(&self) -> Rgb {
        self.roles().added_bg
    }

    /// Background of a removed line in a diff.
    pub fn removed_bg(&self) -> Rgb {
        self.roles().removed_bg
    }

    /// A foreground colour as the terminal can show it.
    pub fn color(&self, c: Rgb) -> Option<Color> {
        style::rgb(c, self.colors)
    }

    /// A background colour: only on 24-bit terminals, where it can be
    /// subtle; elsewhere none.
    pub fn background(&self, c: Rgb) -> Option<Color> {
        match self.colors {
            Colors::True => style::rgb(c, self.colors),
            _ => None,
        }
    }

    /// The syntax-highlighting theme for this palette's theme.
    pub fn syntax(&self) -> &'static Syntax {
        static THEMES: OnceLock<Vec<Syntax>> = OnceLock::new();
        let all = THEMES.get_or_init(|| Theme::ALL.iter().map(|t| syntax_theme(*t)).collect());
        let i = Theme::ALL
            .iter()
            .position(|t| *t == self.theme)
            .unwrap_or(0);
        &all[i]
    }
}

/// Code colours from the theme: violet keywords, blue functions, green
/// strings, amber numbers, cyan types, grey comments (night: neon; the
/// colour-blind themes mark inserted and deleted text blue and orange).
fn syntax_theme(theme: Theme) -> Syntax {
    let c = |(r, g, b): Rgb| SColor { r, g, b, a: 0xff };
    let light = theme.light();
    let night = theme == Theme::Night;
    let pick = |d: Rgb, l: Rgb| c(if light { l } else { d });
    let neon = |n: Rgb, d: Rgb, l: Rgb| {
        c(if night {
            n
        } else if light {
            l
        } else {
            d
        })
    };
    let roles = theme.roles();
    let fg = neon((236, 235, 255), (226, 232, 240), (30, 41, 59));
    let rules: Vec<(&str, SColor, FontStyle)> = vec![
        (
            "comment, punctuation.definition.comment",
            neon((130, 128, 180), (120, 124, 150), (100, 105, 125)),
            FontStyle::ITALIC,
        ),
        (
            "keyword, storage, keyword.operator.word",
            neon((214, 140, 255), (192, 132, 252), (124, 58, 237)),
            FontStyle::empty(),
        ),
        (
            "string, string.quoted, punctuation.definition.string",
            neon((94, 234, 212), (134, 239, 172), (21, 128, 61)),
            FontStyle::empty(),
        ),
        (
            "constant.numeric, constant.language, constant.character, constant.other",
            neon((250, 214, 40), (253, 186, 116), (194, 65, 12)),
            FontStyle::empty(),
        ),
        (
            "entity.name.function, support.function, meta.function-call variable.function",
            neon((0, 236, 255), (125, 160, 255), (37, 99, 235)),
            FontStyle::empty(),
        ),
        (
            "entity.name.type, entity.name.class, entity.name.struct, entity.name.enum, \
             support.type, support.class, storage.type",
            neon((130, 170, 255), (103, 232, 249), (14, 116, 144)),
            FontStyle::empty(),
        ),
        (
            "entity.name.tag, entity.other.attribute-name, meta.attribute",
            neon((190, 140, 255), (167, 139, 250), (109, 40, 217)),
            FontStyle::empty(),
        ),
        (
            "variable.parameter, variable.language",
            neon((255, 150, 200), (244, 172, 200), (190, 24, 93)),
            FontStyle::empty(),
        ),
        (
            "markup.heading",
            pick((125, 160, 255), (37, 99, 235)),
            FontStyle::BOLD,
        ),
        ("markup.inserted", c(roles.ok), FontStyle::empty()),
        (
            "markup.deleted, invalid",
            c(roles.block),
            FontStyle::empty(),
        ),
        (
            "punctuation, keyword.operator",
            neon((154, 152, 200), (148, 163, 184), (71, 85, 105)),
            FontStyle::empty(),
        ),
    ];
    Syntax {
        name: Some(format!("cloak-{}", theme.name())),
        author: None,
        settings: ThemeSettings {
            foreground: Some(fg),
            ..Default::default()
        },
        scopes: rules
            .into_iter()
            .filter_map(|(sel, color, font)| {
                Some(ThemeItem {
                    scope: ScopeSelectors::from_str(sel).ok()?,
                    style: StyleModifier {
                        foreground: Some(color),
                        background: None,
                        font_style: Some(font),
                    },
                })
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG contrast ratio of two colours.
    fn contrast(a: Rgb, b: Rgb) -> f64 {
        let lum = |(r, g, b): Rgb| {
            let ch = |v: u8| {
                let v = v as f64 / 255.0;
                if v <= 0.03928 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn readable_on_both_backgrounds() {
        for theme in Theme::ALL {
            let bg = if theme.light() {
                (255, 255, 255)
            } else {
                (0, 0, 0)
            };
            let p = Palette::themed(Colors::True, theme);
            for (name, c) in [
                ("accent", p.accent()),
                ("warn", p.warn()),
                ("block", p.block()),
                ("error", p.error()),
                ("ok", p.ok()),
                ("link", p.link()),
                ("code", p.code()),
            ] {
                let r = contrast(c, bg);
                assert!(r >= 4.5, "{theme:?} {name} on {bg:?}: {r:.2}");
            }
            // Code colours too.
            let t = p.syntax();
            for item in &t.scopes {
                let f = item.style.foreground.unwrap();
                let r = contrast((f.r, f.g, f.b), bg);
                assert!(r >= 3.0, "{theme:?} {:?} on {bg:?}: {r:.2}", item.scope);
            }
            // Diff backgrounds keep the text on them readable.
            let fg = t.settings.foreground.unwrap();
            for b in [p.added_bg(), p.removed_bg()] {
                assert!(contrast((fg.r, fg.g, fg.b), b) >= 7.0, "{theme:?} {b:?}");
            }
        }
    }

    #[test]
    fn the_theme_parses() {
        assert_eq!(syntax_theme(Theme::Dark).scopes.len(), 12);
        assert_eq!(Palette::new(Colors::True, true).theme, Theme::Light);
        if std::env::var_os("CLOAK_THEME").is_none() {
            let p = Palette::new(Colors::True, false).with_setting(Some("night"));
            assert_eq!(p.theme, Theme::Night);
        }
        assert_eq!(Palette::new(Colors::None, false).color((1, 2, 3)), None);
        assert_eq!(
            Palette::new(Colors::Palette, false).background((1, 2, 3)),
            None
        );
    }
}
