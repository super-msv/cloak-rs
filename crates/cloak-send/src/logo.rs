//! The cloak logo (the hooded figure) for the terminal, in the logo's
//! blue-to-violet gradient: the shared style ([`cloak_reqwest::style`])
//! and chat's title.

pub use cloak_reqwest::style::{Colors, gradient, paint};

/// Its width in columns.
pub const WIDTH: usize = cloak_reqwest::style::LOGO_WIDTH;
/// Its height in lines.
pub const HEIGHT: usize = cloak_reqwest::style::LOGO_HEIGHT;

/// The figure's lines, each [`WIDTH`] columns wide, shaded diagonally from
/// top left to bottom right.
pub fn lines(colors: Colors) -> Vec<String> {
    cloak_reqwest::style::logo(colors)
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
    cloak_reqwest::style::shade(&TITLE, TITLE_WIDTH, colors, |x, y| {
        x as f32 / TITLE_WIDTH as f32 * 0.9 + y as f32 / 40.0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape() {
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
