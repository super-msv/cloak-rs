//! The cloak logo (the hooded figure) for the terminal, in the logo's
//! blue-to-violet gradient.

use crossterm::style::{Color, Stylize};

/// The figure, in half blocks: two pixels per character cell.
const ROWS: [&str; 8] = [
    "   ▄██████▄",
    " ▄██████████▄",
    "▄████▀  ▀████▄",
    "████      ████",
    "████ ▄▄▄▄ ████",
    "██████▀▀██████",
    "████▀    ▀████",
    "███        ███",
];

/// Its width in columns.
pub const WIDTH: usize = 14;
/// Its height in lines.
pub const HEIGHT: usize = ROWS.len();

/// The gradient's ends, as on the website.
const FROM: (f32, f32, f32) = (79.0, 124.0, 255.0);
const TO: (f32, f32, f32) = (168.0, 85.0, 247.0);

/// How many colours the terminal shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Colors {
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
}

/// The colour at `f` (0 to 1) along the gradient.
pub fn gradient(f: f32, colors: Colors) -> Option<Color> {
    let f = f.clamp(0.0, 1.0);
    let mix = |a: f32, b: f32| a + (b - a) * f;
    let (r, g, b) = (mix(FROM.0, TO.0), mix(FROM.1, TO.1), mix(FROM.2, TO.2));
    match colors {
        Colors::None => None,
        Colors::True => Some(Color::Rgb {
            r: r as u8,
            g: g as u8,
            b: b as u8,
        }),
        Colors::Palette => {
            // The nearest of the 6x6x6 colour cube.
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
            Some(Color::AnsiValue(
                16 + 36 * level(r) + 6 * level(g) + level(b),
            ))
        }
    }
}

/// Text in one colour of the gradient.
pub fn paint(text: &str, f: f32, colors: Colors) -> String {
    match gradient(f, colors) {
        Some(c) => text.with(c).bold().to_string(),
        None => text.to_string(),
    }
}

/// The figure's lines, each [`WIDTH`] columns wide, shaded diagonally from
/// top left to bottom right.
pub fn lines(colors: Colors) -> Vec<String> {
    ROWS.iter()
        .enumerate()
        .map(|(y, row)| {
            let mut out = String::new();
            let mut cols = 0;
            for (x, ch) in row.chars().enumerate() {
                let f = (x as f32 / WIDTH as f32 + y as f32 / HEIGHT as f32) / 2.0;
                match (ch, gradient(f, colors)) {
                    (' ', _) | (_, None) => out.push(ch),
                    (_, Some(c)) => out += &ch.to_string().with(c).to_string(),
                }
                cols += 1;
            }
            out + &" ".repeat(WIDTH - cols)
        })
        .collect()
}

/// "CLOAK CHAT" in big letters.
const TITLE: [&str; 4] = [
    "▄█▀▀▀█▄ ██      ▄█▀▀▀█▄ ▄█▀▀▀█▄ ██  ▄█▀     ▄█▀▀▀█▄ ██   ██ ▄█▀▀▀█▄ ▀▀▀██▀▀",
    "██      ██      ██   ██ ██▄▄▄██ ██▄█▀       ██      ██▄▄▄██ ██▄▄▄██    ██",
    "██      ██      ██   ██ ██   ██ ██▀█▄       ██      ██   ██ ██   ██    ██",
    "▀█▄▄▄█▀ ██▄▄▄▄▄ ▀█▄▄▄█▀ ██   ██ ██  ▀█▄     ▀█▄▄▄█▀ ██   ██ ██   ██    ██",
];

/// The title's width in columns.
pub const TITLE_WIDTH: usize = 75;

/// "CLOAK CHAT" in big letters, shaded left to right, each line
/// [`TITLE_WIDTH`] columns wide.
pub fn title(colors: Colors) -> Vec<String> {
    TITLE
        .iter()
        .enumerate()
        .map(|(y, row)| {
            let mut out = String::new();
            let mut cols = 0;
            for (x, ch) in row.chars().enumerate() {
                let f = x as f32 / TITLE_WIDTH as f32 * 0.9 + y as f32 / 40.0;
                match (ch, gradient(f, colors)) {
                    (' ', _) | (_, None) => out.push(ch),
                    (_, Some(c)) => out += &ch.to_string().with(c).to_string(),
                }
                cols += 1;
            }
            out + &" ".repeat(TITLE_WIDTH - cols)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape() {
        assert!(ROWS.iter().all(|r| r.chars().count() <= WIDTH));
        let plain = lines(Colors::None);
        assert_eq!(plain.len(), HEIGHT);
        assert!(plain.iter().all(|l| l.chars().count() == WIDTH));
        assert!(lines(Colors::True)[0].contains("\x1b[38;2;"));
        assert!(lines(Colors::Palette)[0].contains("\x1b[38;5;"));
        assert!(TITLE.iter().all(|r| r.chars().count() <= TITLE_WIDTH));
        assert!(
            title(Colors::None)
                .iter()
                .all(|l| l.chars().count() == TITLE_WIDTH)
        );
    }
}
