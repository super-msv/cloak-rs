//! The keys: the app-wide bindings as one table, the editor's own keys,
//! and the list `/help` and the `?` panel show.
//!
//! [`BINDINGS`] holds the keys that do something to the session rather
//! than to the text being typed (cycle the mode, show the last output,
//! suspend, redraw, edit the prompt in your editor). The editor looks a
//! key up here before its own editing keys, so a key is bound in one
//! place; the session acts on the [`Action`] in `actions`. To add one: a
//! variant here, a line in [`BINDINGS`] (with the words `/help` shows)
//! and its arm in `actions::run`. A key the editor handles itself goes in
//! [`EDITING`]. The tests below refuse a key bound twice, one the editor
//! already uses for editing, or one missing from `/help`.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::text::{self, St, paint};
use super::theme::Palette;

/// Something a key does to the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Next permission mode (shift+tab).
    CycleMode,
    /// The last tool's whole output (ctrl+o).
    Expand,
    /// Stop and give the shell back (ctrl+z).
    Suspend,
    /// Clear and redraw (ctrl+l).
    Redraw,
    /// Show or hide the pinned to-do list (ctrl+t).
    ToggleTodos,
    /// During a turn: send the queued messages (or the prompt) to the
    /// model now, read before its next request (ctrl+s).
    SteerNow,
    /// Edit the prompt in `$VISUAL` or `$EDITOR` (ctrl+g).
    EditPrompt,
    /// Attach the image the clipboard names (ctrl+v; alt+v on Windows,
    /// where ctrl+v is the terminal's paste).
    PasteImage,
    /// What would be redacted from the prompt before it's sent (ctrl+p).
    PreviewRedactions,
}

/// Ctrl+V's modifier: alt on Windows, where the terminal pastes on ctrl.
const PASTE_MODS: KeyModifiers = if cfg!(windows) {
    KeyModifiers::ALT
} else {
    KeyModifiers::CONTROL
};

/// A key bound to an action.
#[derive(Clone, Copy, Debug)]
pub struct Binding {
    /// The key.
    pub code: KeyCode,
    /// Modifiers it needs (more may be held).
    pub mods: KeyModifiers,
    /// What it does.
    pub action: Action,
    /// The key as `/help` writes it.
    pub keys: &'static str,
    /// What it does, in a few words.
    pub help: &'static str,
}

const fn bind(
    code: KeyCode,
    mods: KeyModifiers,
    action: Action,
    keys: &'static str,
    help: &'static str,
) -> Binding {
    Binding {
        code,
        mods,
        action,
        keys,
        help,
    }
}

/// The app-wide keys.
pub const BINDINGS: &[Binding] = &[
    bind(
        KeyCode::BackTab,
        KeyModifiers::NONE,
        Action::CycleMode,
        "shift+tab",
        "cycle mode: ask, accept edits, plan, auto, nothing leaves",
    ),
    bind(
        KeyCode::Char('o'),
        KeyModifiers::CONTROL,
        Action::Expand,
        "ctrl+o",
        "the last tool's whole output, above the prompt (again hides it)",
    ),
    bind(
        KeyCode::Char('t'),
        KeyModifiers::CONTROL,
        Action::ToggleTodos,
        "ctrl+t",
        "show or hide the to-do list",
    ),
    bind(
        KeyCode::Char('s'),
        KeyModifiers::CONTROL,
        Action::SteerNow,
        "ctrl+s (while it works)",
        "send queued messages now, for its next step",
    ),
    bind(
        KeyCode::Char('g'),
        KeyModifiers::CONTROL,
        Action::EditPrompt,
        "ctrl+g",
        "edit the prompt in $VISUAL or $EDITOR",
    ),
    bind(
        KeyCode::Char('v'),
        PASTE_MODS,
        Action::PasteImage,
        if cfg!(windows) { "alt+v" } else { "ctrl+v" },
        "attach an image: the clipboard's file (or drop/paste its path)",
    ),
    bind(
        KeyCode::Char('p'),
        KeyModifiers::CONTROL,
        Action::PreviewRedactions,
        "ctrl+p",
        "what would be redacted from the prompt before it's sent",
    ),
    bind(
        KeyCode::Char('l'),
        KeyModifiers::CONTROL,
        Action::Redraw,
        "ctrl+l",
        "clear the screen and redraw",
    ),
    bind(
        KeyCode::Char('z'),
        KeyModifiers::CONTROL,
        Action::Suspend,
        "ctrl+z",
        "suspend (fg brings it back)",
    ),
];

/// The action a key is bound to, if any.
pub fn action(k: &KeyEvent) -> Option<Action> {
    BINDINGS
        .iter()
        .find(|b| b.code == k.code && k.modifiers.contains(b.mods))
        .map(|b| b.action)
}

/// Claude Code's names for the actions (`keybindings.json` uses them),
/// and cloak's own (`cloak:...`) for every action.
const NAMES: &[(&str, Action)] = &[
    ("chat:cycleMode", Action::CycleMode),
    ("app:toggleTranscript", Action::Expand),
    ("app:toggleTodos", Action::ToggleTodos),
    ("chat:externalEditor", Action::EditPrompt),
    ("chat:imagePaste", Action::PasteImage),
    ("app:redraw", Action::Redraw),
    ("app:suspend", Action::Suspend),
    ("cloak:cycleMode", Action::CycleMode),
    ("cloak:expand", Action::Expand),
    ("cloak:toggleTodos", Action::ToggleTodos),
    ("cloak:steerNow", Action::SteerNow),
    ("cloak:editPrompt", Action::EditPrompt),
    ("cloak:pasteImage", Action::PasteImage),
    ("cloak:previewRedactions", Action::PreviewRedactions),
    ("cloak:redraw", Action::Redraw),
    ("cloak:suspend", Action::Suspend),
];

/// Claude Code's actions the editor handles itself: named in the file,
/// they're reported, not bound.
const EDITOR_ACTIONS: &[&str] = &[
    "app:interrupt",
    "app:exit",
    "chat:submit",
    "chat:cancel",
    "chat:undo",
    "chat:newline",
    "chat:stash",
    "chat:modelPicker",
    "chat:thinkingToggle",
    "history:search",
    "history:previous",
    "history:next",
    "task:background",
];

/// The user's keys: [`BINDINGS`] with `keybindings.json` (in Claude
/// Code's format) over them, and what was wrong with the file.
#[derive(Clone, Debug)]
pub struct Keymap {
    /// The keys, the user's first.
    pub bound: Vec<UserBinding>,
    /// What the file got wrong, or what it changed that you should know
    /// (a default key taken over, an editing key shadowed).
    pub problems: Vec<String>,
}

/// One key of a [`Keymap`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserBinding {
    /// The key.
    pub code: KeyCode,
    /// Its modifiers.
    pub mods: KeyModifiers,
    /// What it does.
    pub action: Action,
    /// The key as `/help` writes it.
    pub keys: String,
    /// What it does, in a few words.
    pub help: &'static str,
}

impl Default for Keymap {
    fn default() -> Keymap {
        Keymap {
            bound: BINDINGS
                .iter()
                .map(|b| UserBinding {
                    code: b.code,
                    mods: b.mods,
                    action: b.action,
                    keys: b.keys.to_string(),
                    help: b.help,
                })
                .collect(),
            problems: Vec::new(),
        }
    }
}

/// The help text of an action (its default binding's).
fn help_of(a: Action) -> &'static str {
    BINDINGS
        .iter()
        .find(|b| b.action == a)
        .map_or("", |b| b.help)
}

/// Keys that always do what they do: refused in the file.
fn reserved(code: KeyCode, mods: KeyModifiers) -> bool {
    let ctrl = mods.contains(KeyModifiers::CONTROL);
    let alt = mods.contains(KeyModifiers::ALT);
    match code {
        KeyCode::Char('c' | 'd') if ctrl => true,
        KeyCode::Enter | KeyCode::Esc => mods.is_empty(),
        KeyCode::Char(_) | KeyCode::Backspace => !ctrl && !alt,
        _ => false,
    }
}

/// What the editor does with `code`+`mods`, if it's one of its editing
/// keys.
fn editing_key(code: KeyCode, mods: KeyModifiers) -> Option<&'static str> {
    let ctrl = mods.contains(KeyModifiers::CONTROL);
    let alt = mods.contains(KeyModifiers::ALT);
    let what = match code {
        KeyCode::Char('a') if ctrl => "line start",
        KeyCode::Char('e') if ctrl => "line end",
        KeyCode::Char('b') if ctrl => "character left",
        KeyCode::Char('f') if ctrl => "character right",
        KeyCode::Char('k') if ctrl => "cut to the line end",
        KeyCode::Char('u') if ctrl => "cut to the line start",
        KeyCode::Char('w') if ctrl => "delete a word back",
        KeyCode::Char('y') if ctrl => "paste what was cut",
        KeyCode::Char('h') if ctrl => "delete back",
        KeyCode::Char('n') if ctrl => "history down",
        KeyCode::Char('r') if ctrl => "history search",
        KeyCode::Char('j') if ctrl => "new line",
        KeyCode::Char('_' | '7' | '/' | '-') if ctrl => "undo",
        KeyCode::Char('b') if alt => "word left",
        KeyCode::Char('f') if alt => "word right",
        KeyCode::Char('d') if alt => "delete a word forward",
        KeyCode::Char('y') if alt => "older cuts",
        KeyCode::Tab | KeyCode::Up | KeyCode::Down if mods.is_empty() => "its own key",
        _ => return None,
    };
    Some(what)
}

/// A key as Claude Code's file writes it (`ctrl+k`, `shift+tab`,
/// `meta+p`, `escape`): the key and its modifiers, or why not.
pub fn parse_key(s: &str) -> Result<(KeyCode, KeyModifiers), String> {
    let s = s.trim();
    if s.contains(' ') {
        return Err(format!(
            "`{s}` is a chord (keys one after another): cloak-code binds single keys so far"
        ));
    }
    let parts: Vec<&str> = s.split('+').collect();
    let (last, mods_part) = match parts.split_last() {
        // `ctrl++`: the plus key.
        Some((l, m)) if l.is_empty() && !m.is_empty() => ("+", &m[..m.len() - 1]),
        Some((l, m)) => (*l, m),
        None => return Err("an empty key".into()),
    };
    if last.is_empty() {
        return Err("an empty key".into());
    }
    let mut mods = KeyModifiers::NONE;
    for m in mods_part {
        mods |= match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => KeyModifiers::CONTROL,
            "alt" | "meta" | "opt" | "option" => KeyModifiers::ALT,
            "shift" => KeyModifiers::SHIFT,
            "cmd" | "super" | "win" => KeyModifiers::SUPER,
            other => return Err(format!("`{s}`: there's no modifier `{other}`")),
        };
    }
    let lower = last.to_ascii_lowercase();
    let code = match lower.as_str() {
        "tab" if mods.contains(KeyModifiers::SHIFT) => {
            mods.remove(KeyModifiers::SHIFT);
            KeyCode::BackTab
        }
        "tab" => KeyCode::Tab,
        "enter" | "return" => KeyCode::Enter,
        "escape" | "esc" => KeyCode::Esc,
        "space" => KeyCode::Char(' '),
        "backspace" => KeyCode::Backspace,
        "delete" | "del" => KeyCode::Delete,
        "up" => KeyCode::Up,
        "down" => KeyCode::Down,
        "left" => KeyCode::Left,
        "right" => KeyCode::Right,
        "home" => KeyCode::Home,
        "end" => KeyCode::End,
        "pageup" => KeyCode::PageUp,
        "pagedown" => KeyCode::PageDown,
        f if f.len() > 1 && f.starts_with('f') && f[1..].parse::<u8>().is_ok() => {
            KeyCode::F(f[1..].parse().unwrap_or(1))
        }
        _ if last.chars().count() == 1 => {
            let c = last.chars().next().unwrap_or(' ');
            // ctrl+K is ctrl+k: terminals don't tell them apart.
            KeyCode::Char(if mods.is_empty() {
                c
            } else {
                c.to_ascii_lowercase()
            })
        }
        _ => return Err(format!("`{s}`: there's no key `{last}`")),
    };
    Ok((code, mods))
}

/// `ctrl+k`, as the file and `/help` write it.
fn show_key(code: KeyCode, mods: KeyModifiers) -> String {
    let mut s = String::new();
    for (m, n) in [
        (KeyModifiers::CONTROL, "ctrl+"),
        (KeyModifiers::ALT, "alt+"),
        (KeyModifiers::SUPER, "cmd+"),
        (KeyModifiers::SHIFT, "shift+"),
    ] {
        if mods.contains(m) {
            s.push_str(n);
        }
    }
    s.push_str(&match code {
        KeyCode::BackTab => "shift+tab".into(),
        KeyCode::Char(' ') => "space".into(),
        KeyCode::Char(c) => c.to_string(),
        KeyCode::F(n) => format!("f{n}"),
        other => format!("{other:?}").to_ascii_lowercase(),
    });
    s
}

impl Keymap {
    /// The keys with the file at `path` over the defaults (no file: the
    /// defaults).
    pub fn load(path: &std::path::Path) -> Keymap {
        // From the vault (a plaintext one is taken in).
        match crate::config::read_user_file(path) {
            Ok(Some(t)) => Keymap::parse(&t, &path.display().to_string()),
            Ok(None) => Keymap::default(),
            Err(e) => {
                let mut k = Keymap::default();
                k.problems.push(e);
                k
            }
        }
    }

    /// The keys with `text` (Claude Code's `keybindings.json`:
    /// `{"bindings": [{"context": "Chat", "bindings": {"ctrl+e":
    /// "chat:externalEditor", "ctrl+u": null}}]}`) over the defaults. `at`
    /// names the file in problems.
    pub fn parse(text: &str, at: &str) -> Keymap {
        let mut k = Keymap::default();
        let v: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(e) => {
                k.problems
                    .push(format!("{at}: not JSON ({e}): the default keys are used"));
                return k;
            }
        };
        let blocks = match v.get("bindings") {
            Some(serde_json::Value::Array(a)) => a.clone(),
            Some(_) => {
                k.problems.push(format!("{at}: `bindings` must be a list"));
                return k;
            }
            None => Vec::new(),
        };
        // What the file bound so far, to report a key bound twice.
        let mut set: Vec<(KeyCode, KeyModifiers, String)> = Vec::new();
        for b in blocks {
            let context = b
                .get("context")
                .and_then(|c| c.as_str())
                .unwrap_or("Global");
            if !matches!(context, "Global" | "Chat") {
                k.problems.push(format!(
                    "{at}: the `{context}` context is skipped: cloak-code's keys are in Global \
                     and Chat"
                ));
                continue;
            }
            let Some(map) = b.get("bindings").and_then(|m| m.as_object()) else {
                k.problems.push(format!(
                    "{at}: each entry needs `bindings`, keys to actions"
                ));
                continue;
            };
            for (key, action) in map {
                let (code, mods) = match parse_key(key) {
                    Ok(km) => km,
                    Err(e) => {
                        k.problems.push(format!("{at}: {e}"));
                        continue;
                    }
                };
                let shown = show_key(code, mods);
                if reserved(code, mods) {
                    k.problems.push(format!(
                        "{at}: {shown} can't be rebound (it types, sends, interrupts or exits)"
                    ));
                    continue;
                }
                let said = match action {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                if let Some((_, _, first)) = set.iter().find(|(c, m, _)| *c == code && *m == mods) {
                    k.problems.push(format!(
                        "{at}: {shown} is bound twice ({first}, then {said}): the last wins"
                    ));
                }
                set.push((code, mods, said));
                // The key's old meaning goes, whatever it was.
                let before: Vec<UserBinding> = k
                    .bound
                    .iter()
                    .filter(|u| u.code == code && u.mods == mods)
                    .cloned()
                    .collect();
                k.bound.retain(|u| !(u.code == code && u.mods == mods));
                let name = match action {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) => s.as_str(),
                    other => {
                        k.problems.push(format!(
                            "{at}: {shown}: the action must be a name or null, not {other}"
                        ));
                        continue;
                    }
                };
                let Some(&(_, a)) = NAMES.iter().find(|(n, _)| *n == name) else {
                    if EDITOR_ACTIONS.contains(&name) {
                        k.problems.push(format!(
                            "{at}: {shown}: {name} is the editor's own key and can't be moved yet"
                        ));
                    } else {
                        k.problems.push(format!(
                            "{at}: {shown}: there's no action {name} (there are: {})",
                            NAMES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
                        ));
                    }
                    continue;
                };
                for b in before.iter().filter(|b| b.action != a) {
                    k.problems
                        .push(format!("{at}: {shown} was “{}”, now {name}", b.help));
                }
                if let Some(what) = editing_key(code, mods) {
                    k.problems.push(format!(
                        "{at}: {shown} was the editor's ({what}), now {name}"
                    ));
                }
                k.bound.insert(
                    0,
                    UserBinding {
                        code,
                        mods,
                        action: a,
                        keys: shown,
                        help: help_of(a),
                    },
                );
            }
        }
        k
    }

    /// The action a key is bound to, if any.
    pub fn action(&self, k: &KeyEvent) -> Option<Action> {
        // An exact match first (ctrl+shift+x over ctrl+x), then one with
        // more held.
        self.bound
            .iter()
            .find(|b| b.code == k.code && k.modifiers == b.mods)
            .or_else(|| {
                self.bound
                    .iter()
                    .find(|b| b.code == k.code && k.modifiers.contains(b.mods))
            })
            .map(|b| b.action)
    }

    /// Every key and what it does, as `/help` and the `?` panel list
    /// them: the editor's, then the session's (as you bound them).
    pub fn help(&self) -> Vec<(String, &'static str)> {
        let mut v: Vec<(String, &'static str)> =
            EDITING.iter().map(|(k, d)| (k.to_string(), *d)).collect();
        // One row per action, its keys together, in the defaults' order.
        let mut rows: Vec<(Action, Vec<String>, &'static str)> = Vec::new();
        for b in BINDINGS {
            if self.bound.iter().any(|u| u.action == b.action)
                && !rows.iter().any(|r| r.0 == b.action)
            {
                rows.push((b.action, Vec::new(), b.help));
            }
        }
        for u in &self.bound {
            if let Some(r) = rows.iter_mut().find(|r| r.0 == u.action) {
                // A default keeps its words (`ctrl+s (while it works)`).
                let d = BINDINGS
                    .iter()
                    .find(|b| b.action == u.action && b.code == u.code && b.mods == u.mods);
                r.1.push(d.map_or(u.keys.clone(), |d| d.keys.to_string()));
            }
        }
        v.extend(rows.into_iter().map(|(_, k, h)| (k.join(" · "), h)));
        v
    }
}

/// What `/keybindings` starts a new file with.
pub const TEMPLATE: &str = r#"{
  "$docs": "cloak-code reads Claude Code's keybindings format. Actions: chat:cycleMode, app:toggleTranscript, app:toggleTodos, chat:externalEditor, chat:imagePaste, app:redraw, app:suspend, cloak:steerNow, cloak:previewRedactions. null unbinds a key.",
  "bindings": [
    {
      "context": "Chat",
      "bindings": {}
    }
  ]
}
"#;

/// The editor's own keys (it handles them itself), as `/help` and the
/// `?` panel write them.
pub const EDITING: &[(&str, &str)] = &[
    ("enter", "send (while it works: queue for after)"),
    (
        "↑ (while it works)",
        "take the last queued message back to edit",
    ),
    ("shift+enter · \\", "new line (also alt+enter, ctrl+j)"),
    ("↑ ↓ · ctrl+r", "history · search it (again: older)"),
    ("tab", "complete /commands and @files"),
    ("? (empty prompt)", "this list of keys"),
    (
        "esc",
        "interrupt (queued messages come back to edit) · twice: clear the prompt (empty: rewind)",
    ),
    (
        "ctrl+c",
        "clear the prompt (↑ brings it back) · twice on an empty one: exit",
    ),
    ("ctrl+d", "delete a character · on an empty prompt: exit"),
    ("alt+b/f · ctrl+←/→", "word left/right"),
    ("ctrl+w · alt+d", "delete a word back · forward"),
    ("ctrl+a/e · ctrl+u/k", "line start/end · cut to them"),
    ("ctrl+y · alt+y", "paste what was cut · then older cuts"),
    ("ctrl+_", "undo an edit"),
    (
        "↑↓ pgup/pgdn (ctrl+o open)",
        "scroll the tool output (also home/end) · esc hides it",
    ),
    (
        "↓ (empty prompt)",
        "agents list: enter watch, s stop, b background",
    ),
    (
        "ctrl+b (while it works)",
        "send agents and the command running to the background",
    ),
];

/// Every key and what it does: the editor's, then the session's. What
/// `/help` and the `?` panel list.
pub fn help() -> Vec<(&'static str, &'static str)> {
    EDITING
        .iter()
        .copied()
        .chain(BINDINGS.iter().map(|b| (b.keys, b.help)))
        .collect()
}

/// The `?` panel: every key, in two columns when there's room; no row
/// wider than `width`.
pub fn panel(pal: &Palette, width: usize) -> Vec<String> {
    panel_of(&Keymap::default(), pal, width)
}

/// The `?` panel for these keys.
pub fn panel_of(keys: &Keymap, pal: &Palette, width: usize) -> Vec<String> {
    let owned = keys.help();
    let all: Vec<(&str, &str)> = owned.iter().map(|(k, d)| (k.as_str(), *d)).collect();
    let kw = all.iter().map(|(k, _)| text::width(k)).max().unwrap_or(0);
    // One entry in `w` columns: the key padded to `kw`, then what it does.
    let entry = |(k, d): (&str, &str), kw: usize, w: usize| {
        let k = text::truncate(k, kw);
        let dw = w.saturating_sub(kw + 3);
        format!(
            "  {} {}",
            paint(&text::pad(&k, kw), St::fg(pal.accent()), pal),
            paint(&text::pad(&text::truncate(d, dw), dw), St::dim(), pal)
        )
    };
    let mut v = Vec::new();
    if width >= 2 * (kw + 30) {
        let half = all.len().div_ceil(2);
        let col = width / 2;
        for i in 0..half {
            let mut line = entry(all[i], kw, col);
            if let Some(&e) = all.get(half + i) {
                line.push_str(&entry(e, kw, width - col - 1));
            }
            v.push(line.trim_end().to_string());
        }
    } else {
        let kw = kw.min(width / 3);
        for &e in &all {
            v.push(entry(e, kw, width.saturating_sub(1)).trim_end().to_string());
        }
    }
    v.push(paint(
        &text::truncate("  any key closes this · ? again types a ?", width),
        St::dim(),
        pal,
    ));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_key_bound_once() {
        for (i, a) in BINDINGS.iter().enumerate() {
            for b in &BINDINGS[i + 1..] {
                assert!(
                    !(a.code == b.code && (a.mods.contains(b.mods) || b.mods.contains(a.mods))),
                    "{a:?} and {b:?} overlap"
                );
            }
        }
    }

    #[test]
    fn not_the_editors_keys() {
        // Keys the editor (and its menu) use for editing: ctrl+ these
        // characters (ctrl+_ comes as ctrl+7 or ctrl+/ from some
        // terminals), alt+ these, and these keys bare.
        let ctrl = "cdjaebfuwkyhnr_7/-";
        let alt = "bfdy";
        for b in BINDINGS {
            if let KeyCode::Char(c) = b.code {
                assert!(
                    !(b.mods.contains(KeyModifiers::CONTROL) && ctrl.contains(c)),
                    "{b:?} is an editing key"
                );
                assert!(
                    !(b.mods.contains(KeyModifiers::ALT) && alt.contains(c)),
                    "{b:?} is an editing key"
                );
                assert!(
                    b.mods.contains(KeyModifiers::CONTROL) || b.mods.contains(KeyModifiers::ALT),
                    "{b:?} would stop typing it"
                );
            }
            assert!(
                !matches!(
                    b.code,
                    KeyCode::Enter
                        | KeyCode::Tab
                        | KeyCode::Esc
                        | KeyCode::Backspace
                        | KeyCode::Up
                        | KeyCode::Down
                ),
                "{b:?} is an editing key"
            );
        }
    }

    #[test]
    fn lookup() {
        let k = |c, m| KeyEvent::new(c, m);
        assert_eq!(
            action(&k(KeyCode::BackTab, KeyModifiers::SHIFT)),
            Some(Action::CycleMode)
        );
        assert_eq!(
            action(&k(KeyCode::Char('l'), KeyModifiers::CONTROL)),
            Some(Action::Redraw)
        );
        assert_eq!(
            action(&k(KeyCode::Char('g'), KeyModifiers::CONTROL)),
            Some(Action::EditPrompt)
        );
        assert_eq!(action(&k(KeyCode::Char('l'), KeyModifiers::NONE)), None);
    }

    #[test]
    fn every_key_in_help_and_the_panel() {
        let p = Palette::new(cloak_reqwest::style::Colors::None, false);
        let all = help();
        for w in [50, 90, 140] {
            let panel = panel(&p, w);
            let rows = panel.join("\n");
            for b in BINDINGS {
                assert!(!b.keys.is_empty() && !b.help.is_empty(), "{b:?}");
                assert!(all.contains(&(b.keys, b.help)), "{b:?} isn't in /help");
                if w >= 90 {
                    assert!(rows.contains(b.keys), "{b:?} isn't in the panel at {w}");
                }
            }
            for (k, _) in EDITING {
                if w >= 90 {
                    assert!(rows.contains(k), "{k} isn't in the panel at {w}");
                }
            }
            assert_eq!(
                panel.len(),
                if w >= 140 {
                    all.len().div_ceil(2)
                } else {
                    all.len()
                } + 1
            );
            assert!(
                panel.iter().all(|r| text::width(r) <= w),
                "too wide at {w}: {panel:?}"
            );
        }
    }

    #[test]
    fn the_users_file_over_the_defaults() {
        let k = |c, m| KeyEvent::new(c, m);
        let ctrl = KeyModifiers::CONTROL;
        let map = Keymap::parse(
            r#"{
              "$schema": "https://www.schemastore.org/claude-code-keybindings.json",
              "bindings": [
                {"context": "Chat", "bindings": {
                  "ctrl+e": "chat:externalEditor",
                  "ctrl+o": "app:toggleTodos",
                  "ctrl+l": null,
                  "meta+p": "cloak:previewRedactions",
                  "f5": "app:redraw"
                }}
              ]
            }"#,
            "keybindings.json",
        );
        // Added, moved, unbound; the rest as they were.
        assert_eq!(
            map.action(&k(KeyCode::Char('e'), ctrl)),
            Some(Action::EditPrompt)
        );
        assert_eq!(
            map.action(&k(KeyCode::Char('g'), ctrl)),
            Some(Action::EditPrompt)
        );
        assert_eq!(
            map.action(&k(KeyCode::Char('o'), ctrl)),
            Some(Action::ToggleTodos)
        );
        assert_eq!(map.action(&k(KeyCode::Char('l'), ctrl)), None);
        assert_eq!(
            map.action(&k(KeyCode::Char('p'), KeyModifiers::ALT)),
            Some(Action::PreviewRedactions)
        );
        assert_eq!(
            map.action(&k(KeyCode::F(5), KeyModifiers::NONE)),
            Some(Action::Redraw)
        );
        assert_eq!(
            map.action(&k(KeyCode::BackTab, KeyModifiers::SHIFT)),
            Some(Action::CycleMode)
        );
        // What changed is said: ctrl+e was the editor's, ctrl+o another
        // action's.
        let all = map.problems.join("\n");
        assert!(all.contains("ctrl+e was the editor's (line end)"), "{all}");
        assert!(
            all.contains("ctrl+o was “the last tool's whole output"),
            "{all}"
        );
        // /help shows the keys as bound.
        let help = map.help();
        let edit = help
            .iter()
            .find(|(_, h)| *h == help_of(Action::EditPrompt))
            .unwrap();
        assert_eq!(edit.0, "ctrl+e · ctrl+g");
        assert!(!help.iter().any(|(_, h)| *h == help_of(Action::Expand)));
        // An editor reading the map uses it.
        let mut ed = crate::ui::editor::Editor::default();
        ed.keymap = std::sync::Arc::new(map);
        assert_eq!(
            ed.handle(&crossterm::event::Event::Key(k(KeyCode::Char('e'), ctrl))),
            crate::ui::editor::Input::EditPrompt
        );
    }

    #[test]
    fn conflicts_and_mistakes_are_reported() {
        let map = Keymap::parse(
            r#"{"bindings": [
                {"context": "Chat", "bindings": {
                  "ctrl+k": "app:toggleTodos",
                  "ctrl+c": "app:redraw",
                  "x": "app:redraw",
                  "ctrl+x ctrl+k": "app:redraw",
                  "ctrl+q": "chat:nothing",
                  "ctrl+b": "task:background",
                  "hyper+q": "app:redraw"
                }},
                {"context": "Global", "bindings": {"ctrl+k": "app:redraw"}},
                {"context": "Confirmation", "bindings": {"y": "confirm:yes"}}
            ]}"#,
            "kb.json",
        );
        let all = map.problems.join("\n");
        for want in [
            "ctrl+k is bound twice (app:toggleTodos, then app:redraw): the last wins",
            "ctrl+c can't be rebound",
            "x can't be rebound",
            "is a chord",
            "there's no action chat:nothing",
            "task:background is the editor's own key",
            "there's no modifier `hyper`",
            "the `Confirmation` context is skipped",
        ] {
            assert!(all.contains(want), "{want:?} missing from:\n{all}");
        }
        let k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL);
        assert_eq!(map.action(&k), Some(Action::Redraw));
        assert_eq!(
            map.action(&KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            None
        );
        // Not JSON: the defaults, and why.
        let bad = Keymap::parse("{", "kb.json");
        assert!(bad.problems[0].contains("not JSON"));
        assert_eq!(bad.bound.len(), BINDINGS.len());
    }
}
