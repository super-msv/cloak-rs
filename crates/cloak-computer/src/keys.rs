//! Key names, as models write them (xdotool's: `Return`, `ctrl+s`,
//! `alt+F4`, `super`), and what each backend needs to press them: an X
//! keysym, or the DOM's `key`, `code` and virtual key code.
//!
//! ```
//! use cloak_computer::keys::{parse, Modifier};
//!
//! let combos = parse("ctrl+shift+t Return").unwrap();
//! assert_eq!(combos.len(), 2);
//! assert_eq!(combos[0].keys[0].modifier, Some(Modifier::Ctrl));
//! assert_eq!(combos[0].keys[2].key, "t");
//! assert_eq!(combos[1].keys[0].keysym, 0xff0d);
//! assert!(parse("ctrl+nosuchkey").is_err());
//! ```

/// A modifier key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Modifier {
    /// Shift.
    Shift,
    /// Control.
    Ctrl,
    /// Alt (Option).
    Alt,
    /// Super (the Windows or Command key).
    Super,
}

impl Modifier {
    /// The DevTools protocol's bit for it.
    pub fn cdp_bit(self) -> u32 {
        match self {
            Modifier::Alt => 1,
            Modifier::Ctrl => 2,
            Modifier::Super => 4,
            Modifier::Shift => 8,
        }
    }
}

/// One key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// The X keysym.
    pub keysym: u32,
    /// The DOM's `key` (`Enter`, `a`, `Control`).
    pub key: String,
    /// The DOM's `code` (`Enter`, `KeyA`, `ControlLeft`); empty if none.
    pub code: String,
    /// The Windows virtual key code (0 if none).
    pub vk: u32,
    /// It's a modifier.
    pub modifier: Option<Modifier>,
}

impl Key {
    /// The text it types, if it types any (a character; Enter's `\r`).
    pub fn text(&self) -> Option<String> {
        if self.keysym == 0xff0d {
            return Some("\r".into());
        }
        if self.keysym == 0xff09 {
            return Some("\t".into());
        }
        let mut c = self.key.chars();
        match (c.next(), c.next()) {
            (Some(ch), None) if !ch.is_control() => Some(ch.to_string()),
            _ => None,
        }
    }
}

/// Keys pressed together: the modifiers first, held while the last is
/// pressed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Combo {
    /// In the order they go down.
    pub keys: Vec<Key>,
}

impl Combo {
    /// The modifiers' DevTools bits.
    pub fn cdp_modifiers(&self) -> u32 {
        self.keys
            .iter()
            .filter_map(|k| k.modifier)
            .fold(0, |m, k| m | k.cdp_bit())
    }
}

/// Named keys: names (lowercase), X keysym, DOM key, DOM code, virtual
/// key code.
type Named = (
    &'static [&'static str],
    u32,
    &'static str,
    &'static str,
    u32,
);

const NAMED: &[Named] = &[
    (
        &["return", "enter", "kp_enter"],
        0xff0d,
        "Enter",
        "Enter",
        13,
    ),
    (&["tab"], 0xff09, "Tab", "Tab", 9),
    (&["escape", "esc"], 0xff1b, "Escape", "Escape", 27),
    (&["backspace"], 0xff08, "Backspace", "Backspace", 8),
    (&["delete", "del"], 0xffff, "Delete", "Delete", 46),
    (&["insert", "ins"], 0xff63, "Insert", "Insert", 45),
    (&["home"], 0xff50, "Home", "Home", 36),
    (&["end"], 0xff57, "End", "End", 35),
    (&["left", "arrowleft"], 0xff51, "ArrowLeft", "ArrowLeft", 37),
    (&["up", "arrowup"], 0xff52, "ArrowUp", "ArrowUp", 38),
    (
        &["right", "arrowright"],
        0xff53,
        "ArrowRight",
        "ArrowRight",
        39,
    ),
    (&["down", "arrowdown"], 0xff54, "ArrowDown", "ArrowDown", 40),
    (
        &["page_up", "pageup", "prior"],
        0xff55,
        "PageUp",
        "PageUp",
        33,
    ),
    (
        &["page_down", "pagedown", "next"],
        0xff56,
        "PageDown",
        "PageDown",
        34,
    ),
    (&["space"], 0x20, " ", "Space", 32),
    (
        &["menu", "contextmenu"],
        0xff67,
        "ContextMenu",
        "ContextMenu",
        93,
    ),
    (
        &["print", "printscreen"],
        0xff61,
        "PrintScreen",
        "PrintScreen",
        44,
    ),
    (
        &["caps_lock", "capslock"],
        0xffe5,
        "CapsLock",
        "CapsLock",
        20,
    ),
    (&["minus"], 0x2d, "-", "Minus", 189),
    (&["plus"], 0x2b, "+", "Equal", 187),
    (&["equal"], 0x3d, "=", "Equal", 187),
    (&["period"], 0x2e, ".", "Period", 190),
    (&["comma"], 0x2c, ",", "Comma", 188),
    (&["slash"], 0x2f, "/", "Slash", 191),
    (&["backslash"], 0x5c, "\\", "Backslash", 220),
    (&["semicolon"], 0x3b, ";", "Semicolon", 186),
    (&["apostrophe"], 0x27, "'", "Quote", 222),
    (&["grave"], 0x60, "`", "Backquote", 192),
    (&["bracketleft"], 0x5b, "[", "BracketLeft", 219),
    (&["bracketright"], 0x5d, "]", "BracketRight", 221),
];

/// Modifier names: names, the modifier, keysym, DOM key, code, vk.
type Mod = (
    &'static [&'static str],
    Modifier,
    u32,
    &'static str,
    &'static str,
    u32,
);

const MODIFIERS: &[Mod] = &[
    (
        &["shift", "shift_l", "shift_r"],
        Modifier::Shift,
        0xffe1,
        "Shift",
        "ShiftLeft",
        16,
    ),
    (
        &["ctrl", "control", "ctl", "control_l", "control_r"],
        Modifier::Ctrl,
        0xffe3,
        "Control",
        "ControlLeft",
        17,
    ),
    (
        &["alt", "alt_l", "alt_r", "option", "opt"],
        Modifier::Alt,
        0xffe9,
        "Alt",
        "AltLeft",
        18,
    ),
    (
        &[
            "super", "super_l", "super_r", "meta", "cmd", "command", "win", "windows",
        ],
        Modifier::Super,
        0xffeb,
        "Meta",
        "MetaLeft",
        91,
    ),
];

/// The X keysym for a character.
pub fn char_keysym(c: char) -> u32 {
    let u = c as u32;
    match u {
        0x20..=0x7e | 0xa0..=0xff => u,
        0x0a | 0x0d => 0xff0d,
        0x09 => 0xff09,
        _ => 0x0100_0000 + u,
    }
}

/// The key for a character (typed as it is).
pub fn char_key(c: char) -> Key {
    if c == '\n' || c == '\r' {
        return named("return").expect("Return is named");
    }
    if c == '\t' {
        return named("tab").expect("Tab is named");
    }
    let (code, vk) = if c.is_ascii_alphabetic() {
        (
            format!("Key{}", c.to_ascii_uppercase()),
            c.to_ascii_uppercase() as u32,
        )
    } else if c.is_ascii_digit() {
        (format!("Digit{c}"), c as u32)
    } else if c == ' ' {
        ("Space".into(), 32)
    } else {
        NAMED
            .iter()
            .find(|n| n.2.chars().eq(std::iter::once(c)))
            .map(|n| (n.3.to_string(), n.4))
            .unwrap_or_default()
    };
    Key {
        keysym: char_keysym(c),
        key: c.to_string(),
        code,
        vk,
        modifier: None,
    }
}

fn named(name: &str) -> Option<Key> {
    let lower = name.to_ascii_lowercase();
    if let Some(m) = MODIFIERS.iter().find(|m| m.0.contains(&lower.as_str())) {
        return Some(Key {
            keysym: m.2,
            key: m.3.into(),
            code: m.4.into(),
            vk: m.5,
            modifier: Some(m.1),
        });
    }
    if let Some(n) = NAMED.iter().find(|n| n.0.contains(&lower.as_str())) {
        return Some(Key {
            keysym: n.1,
            key: n.2.into(),
            code: n.3.into(),
            vk: n.4,
            modifier: None,
        });
    }
    // F1 to F24.
    if let Some(n) = lower
        .strip_prefix('f')
        .and_then(|r| r.parse::<u32>().ok())
        .filter(|n| (1..=24).contains(n))
    {
        return Some(Key {
            keysym: 0xffbe + n - 1,
            key: format!("F{n}"),
            code: format!("F{n}"),
            vk: 111 + n,
            modifier: None,
        });
    }
    None
}

/// One key by name: a named key, a modifier, or a single character.
pub fn key(name: &str) -> Result<Key, String> {
    if let Some(k) = named(name) {
        return Ok(k);
    }
    let mut c = name.chars();
    match (c.next(), c.next()) {
        (Some(ch), None) => Ok(char_key(ch)),
        _ => Err(format!(
            "`{name}` isn't a key name: use xdotool's names (Return, Tab, Escape, BackSpace, \
             Delete, Home, End, Page_Up, Page_Down, Left, Up, F5, space, ctrl, shift, alt, \
             super) or a single character"
        )),
    }
}

/// Parses key combinations: `ctrl+s`, `alt+F4`, `Return`; several
/// separated by spaces are pressed one after the other.
pub fn parse(text: &str) -> Result<Vec<Combo>, String> {
    let mut out = Vec::new();
    for word in text.split_whitespace() {
        let mut keys = Vec::new();
        // `ctrl++` is ctrl and plus.
        let mut parts: Vec<&str> = word.split('+').collect();
        if word.ends_with("++") {
            parts.truncate(parts.len() - 2);
            parts.push("+");
        } else if word == "+" {
            parts = vec!["+"];
        }
        for p in parts {
            if p.is_empty() {
                return Err(format!("`{word}` has an empty key in it"));
            }
            keys.push(key(p)?);
        }
        out.push(Combo { keys });
    }
    if out.is_empty() {
        return Err("no keys given".into());
    }
    Ok(out)
}

/// The modifiers to hold (`shift`, `ctrl+alt`) while clicking or
/// scrolling: they must all be modifiers.
pub fn modifiers(text: &str) -> Result<Vec<Key>, String> {
    let combos = parse(&text.replace(' ', "+"))?;
    let keys: Vec<Key> = combos.into_iter().flat_map(|c| c.keys).collect();
    if let Some(k) = keys.iter().find(|k| k.modifier.is_none()) {
        return Err(format!(
            "`{}` isn't a modifier: only shift, ctrl, alt and super can be held while \
             clicking or scrolling",
            k.key
        ));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_chars() {
        assert_eq!(key("Return").unwrap().keysym, 0xff0d);
        assert_eq!(key("BackSpace").unwrap().key, "Backspace");
        assert_eq!(key("F5").unwrap().keysym, 0xffc2);
        assert_eq!(key("F5").unwrap().vk, 116);
        assert_eq!(key("cmd").unwrap().modifier, Some(Modifier::Super));
        assert_eq!(key("a").unwrap().code, "KeyA");
        assert_eq!(key("A").unwrap().vk, 'A' as u32);
        assert_eq!(key("7").unwrap().code, "Digit7");
        assert_eq!(key("é").unwrap().keysym, 0xe9);
        assert_eq!(key("€").unwrap().keysym, 0x0100_20ac);
        assert_eq!(key("/").unwrap().code, "Slash");
        assert!(key("F99").is_err());
        assert!(key("hyper").is_err());
    }

    #[test]
    fn combos() {
        let c = parse("ctrl++").unwrap();
        assert_eq!(c[0].keys.len(), 2);
        assert_eq!(c[0].keys[1].key, "+");
        let c = parse("ctrl+alt+Delete").unwrap();
        assert_eq!(c[0].cdp_modifiers(), 3);
        assert_eq!(parse("+").unwrap()[0].keys[0].key, "+");
        assert!(parse("ctrl+").is_err());
        assert!(parse("   ").is_err());
        assert_eq!(parse("Down Down Return").unwrap().len(), 3);
    }

    #[test]
    fn held_modifiers() {
        assert_eq!(modifiers("shift").unwrap().len(), 1);
        assert_eq!(modifiers("ctrl+shift").unwrap().len(), 2);
        assert!(modifiers("ctrl+a").is_err());
    }

    #[test]
    fn typed_text() {
        assert_eq!(key("Return").unwrap().text().as_deref(), Some("\r"));
        assert_eq!(key("a").unwrap().text().as_deref(), Some("a"));
        assert_eq!(key("ctrl").unwrap().text(), None);
        assert_eq!(char_key('\n').keysym, 0xff0d);
    }
}
