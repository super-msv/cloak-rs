//! The look the cloak terminal tools share (`cloak chat`, `cloak monitor`,
//! `cloak code`): the logo's blue-to-violet gradient, the palette for
//! routes and verdicts, the hooded figure, and colour detection (NO_COLOR,
//! 24-bit or 256 colours).

use crossterm::style::{Color, Stylize};

/// The gradient's ends, as on the website.
pub const BLUE: (u8, u8, u8) = (79, 124, 255);
/// The gradient's other end.
pub const PURPLE: (u8, u8, u8) = (168, 85, 247);
/// The usual colour of a connection or route (VPN, Tor, local).
pub const NORMAL: (u8, u8, u8) = (167, 139, 250);
/// Anything in the clear (a direct connection): the warning yellow.
pub const WARNING: (u8, u8, u8) = (250, 204, 21);
/// Blocked or denied.
pub const BLOCK: (u8, u8, u8) = (244, 63, 94);
/// Errors.
pub const ERROR: (u8, u8, u8) = (190, 90, 90);

/// How many colours the terminal shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Colors {
    /// None (NO_COLOR, or not a terminal).
    None,
    /// The 256-colour palette.
    Palette,
    /// 24-bit colour.
    True,
}

impl Colors {
    /// From the environment: none with NO_COLOR, 24-bit where the terminal
    /// says so (or on Windows Terminal), the 256-colour palette otherwise.
    pub fn detect() -> Colors {
        if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            return Colors::None;
        }
        let truecolor = std::env::var("COLORTERM")
            .map(|v| v.contains("truecolor") || v.contains("24bit"))
            .unwrap_or(false)
            || std::env::var_os("WT_SESSION").is_some();
        if truecolor {
            Colors::True
        } else {
            Colors::Palette
        }
    }

    /// Like [`Colors::detect`], and none when the output isn't a terminal.
    pub fn for_terminal(is_terminal: bool) -> Colors {
        if is_terminal {
            Colors::detect()
        } else {
            Colors::None
        }
    }
}

/// Whether the terminal's background is light, so colours should be the
/// darker variants: `CLOAK_THEME=light` or `dark` says so, otherwise
/// `COLORFGBG` (set by many terminals, `15;0` is light text on dark) is
/// read, and dark is assumed.
pub fn light_background() -> bool {
    light_from(
        std::env::var("CLOAK_THEME").ok().as_deref(),
        std::env::var("COLORFGBG").ok().as_deref(),
    )
}

fn light_from(theme: Option<&str>, colorfgbg: Option<&str>) -> bool {
    match theme.map(|t| t.trim().to_ascii_lowercase()).as_deref() {
        Some("light") => return true,
        Some("dark") => return false,
        _ => {}
    }
    // The last field is the background's colour number: 7 and 15 are
    // white, 9 to 14 the bright colours some light themes use.
    colorfgbg
        .and_then(|v| v.rsplit(';').next())
        .and_then(|b| b.trim().parse::<u8>().ok())
        .is_some_and(|b| b == 7 || b >= 9)
}

/// A terminal theme: colours by role, for `cloak code` (and whatever else
/// wants them). The constants above ([`NORMAL`], [`WARNING`], [`BLOCK`],
/// the gradient) stay as they are: they are the dark theme's, and what
/// `cloak chat` and the monitor use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Theme {
    /// cloak's colours on a dark background.
    #[default]
    Dark,
    /// Darker variants that keep their contrast on a light background.
    Light,
    /// Dark, with blue for added and done and orange for removed and
    /// blocked, told apart without red and green.
    DarkColorblind,
    /// Light, the same way.
    LightColorblind,
    /// The desktop app's and the site's: neon cyan, violet and rose on
    /// night blue.
    Night,
}

/// Colours by role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles {
    /// Routes, the usual accent.
    pub accent: (u8, u8, u8),
    /// Anything in the clear, or that loosens a guard.
    pub warn: (u8, u8, u8),
    /// Blocked, denied, removed.
    pub block: (u8, u8, u8),
    /// Errors.
    pub error: (u8, u8, u8),
    /// Added, done.
    pub ok: (u8, u8, u8),
    /// Links.
    pub link: (u8, u8, u8),
    /// Inline code.
    pub code: (u8, u8, u8),
    /// Background of an added line in a diff.
    pub added_bg: (u8, u8, u8),
    /// Background of a removed line in a diff.
    pub removed_bg: (u8, u8, u8),
}

impl Theme {
    /// Every theme, in the order pickers list them.
    pub const ALL: [Theme; 5] = [
        Theme::Dark,
        Theme::Light,
        Theme::DarkColorblind,
        Theme::LightColorblind,
        Theme::Night,
    ];

    /// Its name in settings (`theme = "night"`).
    pub fn name(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
            Theme::DarkColorblind => "dark-colorblind",
            Theme::LightColorblind => "light-colorblind",
            Theme::Night => "night",
        }
    }

    /// What it is, in a few words.
    pub fn about(self) -> &'static str {
        match self {
            Theme::Dark => "cloak's colours, for a dark background",
            Theme::Light => "for a light background",
            Theme::DarkColorblind => "dark, blue and orange instead of green and red",
            Theme::LightColorblind => "light, blue and orange instead of green and red",
            Theme::Night => "the desktop app's neon on night blue",
        }
    }

    /// From a name (`colourblind` spelt either way; `colorblind` alone is
    /// the dark one).
    pub fn parse(s: &str) -> Option<Theme> {
        let s = s.trim().to_ascii_lowercase().replace("colour", "color");
        Some(match s.as_str() {
            "dark" => Theme::Dark,
            "light" => Theme::Light,
            "dark-colorblind" | "colorblind" => Theme::DarkColorblind,
            "light-colorblind" => Theme::LightColorblind,
            "night" => Theme::Night,
            _ => return None,
        })
    }

    /// Whether it's for a light background.
    pub fn light(self) -> bool {
        matches!(self, Theme::Light | Theme::LightColorblind)
    }

    /// `CLOAK_THEME` if it names a theme, else dark or light as
    /// [`light_background`] finds the terminal.
    pub fn from_env() -> Theme {
        std::env::var("CLOAK_THEME")
            .ok()
            .and_then(|t| Theme::parse(&t))
            .unwrap_or(if light_background() {
                Theme::Light
            } else {
                Theme::Dark
            })
    }

    /// Its colours.
    pub fn roles(self) -> Roles {
        match self {
            Theme::Dark => Roles {
                accent: NORMAL,
                warn: WARNING,
                block: BLOCK,
                error: (239, 110, 110),
                ok: (74, 222, 128),
                link: (125, 160, 255),
                code: (196, 181, 253),
                added_bg: (22, 56, 36),
                removed_bg: (66, 22, 32),
            },
            Theme::Light => Roles {
                accent: (109, 40, 217),
                warn: (161, 98, 7),
                block: (190, 18, 60),
                error: (185, 28, 28),
                ok: (21, 128, 61),
                link: (37, 99, 235),
                code: (91, 33, 182),
                added_bg: (220, 252, 231),
                removed_bg: (255, 228, 230),
            },
            Theme::DarkColorblind => Roles {
                accent: NORMAL,
                warn: (240, 228, 66),
                block: (230, 120, 20),
                error: (240, 150, 100),
                ok: (86, 180, 233),
                link: (150, 190, 255),
                code: (196, 181, 253),
                added_bg: (16, 42, 76),
                removed_bg: (74, 38, 8),
            },
            Theme::LightColorblind => Roles {
                accent: (109, 40, 217),
                warn: (130, 95, 0),
                block: (176, 64, 0),
                error: (160, 30, 90),
                ok: (0, 90, 160),
                link: (37, 99, 235),
                code: (91, 33, 182),
                added_bg: (219, 234, 254),
                removed_bg: (255, 237, 213),
            },
            Theme::Night => Roles {
                accent: (0, 236, 255),
                warn: (250, 214, 40),
                block: (251, 80, 120),
                error: (255, 130, 150),
                ok: (94, 234, 212),
                link: (120, 160, 255),
                code: (216, 180, 254),
                added_bg: (8, 52, 60),
                removed_bg: (64, 14, 40),
            },
        }
    }
}

/// An RGB colour as the terminal can show it.
pub fn rgb((r, g, b): (u8, u8, u8), colors: Colors) -> Option<Color> {
    match colors {
        Colors::None => None,
        Colors::True => Some(Color::Rgb { r, g, b }),
        Colors::Palette => Some(cube(r as f32, g as f32, b as f32)),
    }
}

/// The nearest of the 256-colour palette's 6x6x6 colour cube.
fn cube(r: f32, g: f32, b: f32) -> Color {
    let level = |v: f32| -> u8 {
        const STEPS: [f32; 6] = [0.0, 95.0, 135.0, 175.0, 215.0, 255.0];
        let mut best = 0;
        for (i, s) in STEPS.iter().enumerate() {
            if (s - v).abs() < (STEPS[best] - v).abs() {
                best = i;
            }
        }
        best as u8
    };
    Color::AnsiValue(16 + 36 * level(r) + 6 * level(g) + level(b))
}

fn mix_at(f: f32) -> (f32, f32, f32) {
    let f = f.clamp(0.0, 1.0);
    let mix = |a: u8, b: u8| a as f32 + (b as f32 - a as f32) * f;
    (
        mix(BLUE.0, PURPLE.0),
        mix(BLUE.1, PURPLE.1),
        mix(BLUE.2, PURPLE.2),
    )
}

/// The RGB colour at `f` (0 to 1) along the gradient.
pub fn gradient_rgb(f: f32) -> (u8, u8, u8) {
    let (r, g, b) = mix_at(f);
    (r as u8, g as u8, b as u8)
}

/// The colour at `f` (0 to 1) along the gradient.
pub fn gradient(f: f32, colors: Colors) -> Option<Color> {
    match colors {
        Colors::Palette => {
            let (r, g, b) = mix_at(f);
            Some(cube(r, g, b))
        }
        _ => rgb(gradient_rgb(f), colors),
    }
}

/// Text in one colour of the gradient, bold.
pub fn paint(text: &str, f: f32, colors: Colors) -> String {
    match gradient(f, colors) {
        Some(c) => text.with(c).bold().to_string(),
        None => text.to_string(),
    }
}

/// Text in a palette colour.
pub fn tint(text: &str, color: (u8, u8, u8), colors: Colors) -> String {
    match rgb(color, colors) {
        Some(c) => text.with(c).to_string(),
        None => text.to_string(),
    }
}

/// Dim text (hints, times).
pub fn dim(text: &str, colors: Colors) -> String {
    match colors {
        Colors::None => text.to_string(),
        _ => text.dark_grey().to_string(),
    }
}

/// The hooded figure, in half blocks: two pixels per character cell.
const LOGO: [&str; 8] = [
    "   ▄██████▄",
    " ▄██████████▄",
    "▄████▀  ▀████▄",
    "████      ████",
    "████ ▄▄▄▄ ████",
    "██████▀▀██████",
    "████▀    ▀████",
    "███        ███",
];

/// The figure's width in columns.
pub const LOGO_WIDTH: usize = 14;
/// Its height in lines.
pub const LOGO_HEIGHT: usize = LOGO.len();

/// The figure's lines, each [`LOGO_WIDTH`] columns wide, shaded diagonally
/// from top left to bottom right.
pub fn logo(colors: Colors) -> Vec<String> {
    shade(&LOGO, LOGO_WIDTH, colors, |x, y| {
        (x as f32 / LOGO_WIDTH as f32 + y as f32 / LOGO_HEIGHT as f32) / 2.0
    })
}

/// Lines of block letters, each padded to `width` columns, each non-space
/// character coloured by `at(column, line)` along the gradient.
pub fn shade(
    rows: &[&str],
    width: usize,
    colors: Colors,
    at: impl Fn(usize, usize) -> f32,
) -> Vec<String> {
    rows.iter()
        .enumerate()
        .map(|(y, row)| {
            let mut out = String::new();
            let mut cols = 0;
            for (x, ch) in row.chars().enumerate() {
                match (ch, gradient(at(x, y), colors)) {
                    (' ', _) | (_, None) => out.push(ch),
                    (_, Some(c)) => out += &ch.to_string().with(c).to_string(),
                }
                cols += 1;
            }
            out + &" ".repeat(width.saturating_sub(cols))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_and_colours() {
        assert!(LOGO.iter().all(|r| r.chars().count() <= LOGO_WIDTH));
        let plain = logo(Colors::None);
        assert_eq!(plain.len(), LOGO_HEIGHT);
        assert!(plain.iter().all(|l| l.chars().count() == LOGO_WIDTH));
        assert!(logo(Colors::True)[0].contains("\x1b[38;2;"));
        assert!(logo(Colors::Palette)[0].contains("\x1b[38;5;"));
        assert_eq!(gradient_rgb(0.0), BLUE);
        assert_eq!(gradient_rgb(1.0), PURPLE);
        assert_eq!(tint("x", WARNING, Colors::None), "x");
    }

    #[test]
    fn themes() {
        for t in Theme::ALL {
            assert_eq!(Theme::parse(t.name()), Some(t));
        }
        assert_eq!(Theme::parse("Colourblind"), Some(Theme::DarkColorblind));
        assert_eq!(Theme::parse("sepia"), None);
        // The dark theme is the shared tokens, unchanged.
        let d = Theme::Dark.roles();
        assert_eq!((d.accent, d.warn, d.block), (NORMAL, WARNING, BLOCK));
        assert_eq!(NORMAL, (167, 139, 250));
        assert_eq!(WARNING, (250, 204, 21));
        assert_eq!(BLOCK, (244, 63, 94));
        assert!(Theme::LightColorblind.light() && !Theme::Night.light());
    }

    #[test]
    fn background() {
        assert!(!light_from(None, None));
        assert!(!light_from(None, Some("15;0")));
        assert!(light_from(None, Some("0;15")));
        assert!(light_from(None, Some("0;default;7")));
        assert!(!light_from(Some("dark"), Some("0;15")));
        assert!(light_from(Some("Light"), None));
    }
}
