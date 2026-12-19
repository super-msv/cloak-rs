//! Transfer codes like `7-otter-tulip`: a channel number on the relay,
//! and two words that only the two people know.

use std::fmt;
use std::sync::OnceLock;

use rand::Rng;

const WORDS_TXT: &str = include_str!("words.txt");

/// How many words a code has after its channel number.
pub const WORDS: usize = 2;

fn words() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| {
        WORDS_TXT
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

/// A transfer code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// The relay channel. The only part of the code the relay sees.
    pub channel: u32,
    /// The secret part.
    pub words: Vec<String>,
}

impl Code {
    /// A code for `channel`, with random words.
    pub fn random(channel: u32) -> Code {
        let list = words();
        let mut rng = crate::sim::rng();
        Code {
            channel,
            words: (0..WORDS)
                .map(|_| list[rng.random_range(0..list.len())].to_string())
                .collect(),
        }
    }

    /// Reads a code as people type it: `7-otter-tulip`, `7 Otter
    /// Tulip`, with stray spaces. The words must be in the word list, so a
    /// typo is caught here instead of failing the transfer.
    ///
    /// # Examples
    ///
    /// ```
    /// use cloak_send::Code;
    ///
    /// let code = Code::parse(" 7 Otter-tulip ").unwrap();
    /// assert_eq!(code.channel, 7);
    /// assert_eq!(code.to_string(), "7-otter-tulip");
    /// assert!(Code::parse("7-otter-tulpi").is_err()); // a typo is caught here
    /// ```
    pub fn parse(text: &str) -> Result<Code, String> {
        let parts: Vec<String> = text
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|p| !p.is_empty())
            .map(str::to_lowercase)
            .collect();
        let shape = || {
            format!(
                "`{}` isn't a transfer code: it looks like 7-otter-tulip (a number, then {WORDS} words)",
                text.trim()
            )
        };
        let (number, rest) = parts.split_first().ok_or_else(shape)?;
        let channel: u32 = number.parse().map_err(|_| shape())?;
        if rest.len() != WORDS || channel == 0 {
            return Err(shape());
        }
        for w in rest {
            if !words().contains(&w.as_str()) {
                return Err(format!(
                    "`{w}` isn't one of the code words: check the spelling"
                ));
            }
        }
        Ok(Code {
            channel,
            words: rest.to_vec(),
        })
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.channel)?;
        for w in &self.words {
            write!(f, "-{w}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list() {
        let list = words();
        assert_eq!(list.len(), 1295);
        assert!(
            list.iter()
                .all(|w| w.chars().all(|c| c.is_ascii_lowercase()))
        );
        let mut sorted = list.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), list.len(), "duplicates");
    }

    #[test]
    fn round_trip() {
        for _ in 0..100 {
            let code = Code::random(42);
            assert_eq!(Code::parse(&code.to_string()).unwrap(), code);
        }
    }

    #[test]
    fn typed_loosely() {
        let code = Code::parse("  7 Acid  acorn ").unwrap();
        assert_eq!(code.to_string(), "7-acid-acorn");
        assert!(Code::parse("7-acid").is_err());
        assert!(Code::parse("acid-acorn-7").is_err());
        assert!(Code::parse("0-acid-acorn").is_err());
        let typo = Code::parse("7-acid-acron").unwrap_err();
        assert!(typo.contains("acron"), "{typo}");
    }
}
