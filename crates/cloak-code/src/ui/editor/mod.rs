//! The prompt editor: several lines (shift+enter, alt+enter, ctrl+j or a
//! trailing `\`), history (↑, ctrl+r to search it), readline's keys for
//! words and lines with a kill ring (ctrl+y, alt+y) and undo (ctrl+_),
//! large pastes collapsed into a chip, the `?` panel of keys, and a menu
//! that completes `/commands` (with what they do) and `@files` (fuzzy,
//! minding .gitignore) as you type. It only keeps state and lays itself
//! out; the caller draws. Ctrl+G's round trip through your own editor is
//! in [`external`].

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::keymap::{self, Action};
use super::picker;
use super::text::{self, St};
use super::theme::Palette;

pub mod external;
mod menu;
pub mod vim;

pub use menu::{
    Menu, MenuKind, files_matching, fuzzy, project_files, rank_commands, rank_files, rank_mentions,
    recent_first,
};

/// What a key did.
#[derive(Debug, PartialEq, Eq)]
pub enum Input {
    /// Nothing for the caller but a redraw.
    Edit,
    /// Send this.
    Submit(String),
    /// Ctrl+C on an empty prompt.
    Interrupt,
    /// Ctrl+D on an empty prompt.
    Exit,
    /// Shift+Tab.
    CycleMode,
    /// Ctrl+O: show the last tool's whole output.
    Expand,
    /// Ctrl+Z.
    Suspend,
    /// Ctrl+L.
    Redraw,
    /// Ctrl+T.
    ToggleTodos,
    /// Ctrl+S.
    SteerNow,
    /// Esc twice on an empty prompt: open /rewind.
    Rewind,
    /// Ctrl+G: edit the prompt in `$VISUAL` or `$EDITOR`.
    EditPrompt,
    /// Ctrl+V (alt+v on Windows): attach the clipboard's image.
    PasteImage,
    /// Ctrl+P: what would be redacted from the prompt.
    PreviewRedactions,
}

impl From<Action> for Input {
    fn from(a: Action) -> Input {
        match a {
            Action::CycleMode => Input::CycleMode,
            Action::Expand => Input::Expand,
            Action::Suspend => Input::Suspend,
            Action::Redraw => Input::Redraw,
            Action::ToggleTodos => Input::ToggleTodos,
            Action::SteerNow => Input::SteerNow,
            Action::EditPrompt => Input::EditPrompt,
            Action::PasteImage => Input::PasteImage,
            Action::PreviewRedactions => Input::PreviewRedactions,
        }
    }
}

impl Input {
    /// The session action this is, if it's one.
    pub fn action(&self) -> Option<Action> {
        match self {
            Input::CycleMode => Some(Action::CycleMode),
            Input::Expand => Some(Action::Expand),
            Input::Suspend => Some(Action::Suspend),
            Input::Redraw => Some(Action::Redraw),
            Input::ToggleTodos => Some(Action::ToggleTodos),
            Input::SteerNow => Some(Action::SteerNow),
            Input::EditPrompt => Some(Action::EditPrompt),
            Input::PasteImage => Some(Action::PasteImage),
            Input::PreviewRedactions => Some(Action::PreviewRedactions),
            _ => None,
        }
    }
}

/// The first character of the private-use area: paste chips are stored in
/// the text as one such character each.
const CHIP: u32 = 0xE000;
const CHIP_END: u32 = 0xF8FF;

/// A paste of more lines than this becomes a chip (unless
/// `paste_chip_lines` in code.toml says otherwise); so does one of this
/// many characters or more.
pub const CHIP_LINES: usize = 10;
const CHIP_CHARS: usize = 800;

/// Most cuts the kill ring keeps, and most undo steps.
const RING: usize = 16;
const UNDO: usize = 200;

/// Ctrl+R's state.
#[derive(Clone, Debug, Default)]
struct Search {
    query: String,
    hit: Option<usize>,
    before: (String, usize),
}

/// What a key did to the text, so the next one can build on it: typing
/// and deleting run together into one undo step, cuts in a row into one
/// kill, and alt+y swaps what ctrl+y just pasted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Op {
    #[default]
    Other,
    Typing,
    Deleting,
    Kill,
    /// Pasted from the kill ring: where, and which entry.
    Yank {
        start: usize,
        end: usize,
        idx: usize,
    },
}

/// The editor's state.
#[derive(Default)]
pub struct Editor {
    /// The text (with paste chips as private-use characters).
    pub buf: String,
    /// The cursor (a byte offset, on a character boundary).
    pub cursor: usize,
    chips: Vec<String>,
    /// The chips that are images (by chip), with their number.
    image_chips: std::collections::BTreeMap<usize, (usize, crate::images::Image)>,
    /// The images of the message last sent, in order, until the session
    /// takes them ([`Editor::take_images`]).
    sent_images: Vec<crate::images::Image>,
    history: Vec<String>,
    browsing: Option<usize>,
    stash: String,
    search: Option<Search>,
    /// What ctrl+k/u/w and alt+d cut, the newest last.
    kills: Vec<String>,
    /// The text and cursor before each change, for ctrl+_.
    undo: Vec<(String, usize)>,
    /// What this key and the one before did.
    op: Op,
    prev: Op,
    /// The `?` panel of keys is showing.
    keys_open: bool,
    /// Pastes of more lines than this become chips (none: [`CHIP_LINES`]).
    pub chip_lines: Option<usize>,
    esc_armed: bool,
    /// What esc twice on an empty prompt does instead of rewinding (a
    /// loop or goal running: `stop the loop`); it still returns
    /// [`Input::Rewind`], the session decides.
    pub esc_empty: Option<&'static str>,
    /// The completion menu, when open.
    pub menu: Option<Menu>,
    menu_off: bool,
    /// Slash commands and what they do, for the menu.
    pub commands: Vec<(String, String)>,
    /// The project's files, for `@` (loaded when first needed).
    pub files: Option<Vec<String>>,
    /// Commands' first arguments and what they do (`/model` → providers
    /// and models), for the menu.
    pub args: Vec<(String, Vec<(String, String)>)>,
    /// Other names commands answer to: (`/quit`, `/exit`).
    pub aliases: Vec<(String, String)>,
    /// What commands take, shown once the name is typed: (`/fix`,
    /// `<issue> [priority]`).
    pub arg_hints: Vec<(String, String)>,
    /// What else `@` can mention besides files (MCP resources as
    /// `server:resource`), with what each is.
    pub extra: Vec<(String, String)>,
    /// Files mentioned lately, the latest first: they lead the `@` menu.
    pub recent: Vec<String>,
    /// A line shown under the editor (completions, hints).
    pub hint: Option<String>,
    /// What was last sent, pastes shown as their chips: to echo it.
    pub echo: String,
    /// The session's keys (`keybindings.json` over the defaults).
    pub keymap: std::sync::Arc<keymap::Keymap>,
    /// Vim mode, when it's on (`/vim`, `editor_mode = "vim"`).
    pub vim: Option<vim::Vim>,
}

fn prev_boundary(s: &str, i: usize) -> usize {
    text::clusters(&s[..i]).last().map_or(0, |c| c.0)
}

fn next_boundary(s: &str, i: usize) -> usize {
    text::clusters(&s[i..]).first().map_or(i, |c| i + c.1)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn chip_index(c: char) -> Option<usize> {
    let u = c as u32;
    (CHIP..=CHIP_END).contains(&u).then(|| (u - CHIP) as usize)
}

impl Editor {
    /// An editor with these slash commands.
    pub fn new<S: AsRef<str>>(commands: &[(S, S)]) -> Editor {
        Editor {
            commands: commands
                .iter()
                .map(|(c, d)| (c.as_ref().to_string(), d.as_ref().to_string()))
                .collect(),
            ..Editor::default()
        }
    }

    /// Remembers sent text for ↑. Returns whether it was new.
    pub fn remember(&mut self, text: &str) -> bool {
        if text.trim().is_empty() || self.history.last().map(String::as_str) == Some(text) {
            return false;
        }
        self.history.push(text.to_string());
        for w in text.split_whitespace() {
            if let Some(p) = w.strip_prefix('@') {
                let p = p.trim_end_matches([',', '.', ';', ':', ')', '?', '!']);
                if !p.is_empty() {
                    self.recent.retain(|r| r != p);
                    self.recent.insert(0, p.to_string());
                }
            }
        }
        self.recent.truncate(50);
        true
    }

    /// Lists the project's files for `@`, the ones mentioned lately first.
    pub fn load_files(&mut self, root: &std::path::Path) {
        self.files = Some(recent_first(project_files(root), &self.recent));
    }

    /// The argument hint for the command being typed (`/fix ` shows
    /// `<issue> [priority]`), while its arguments are still empty.
    pub fn arg_hint(&self) -> Option<String> {
        let (cmd, rest) = self.buf.split_once(' ')?;
        if self.menu.is_some() || !rest.trim().is_empty() || self.cursor != self.buf.len() {
            return None;
        }
        self.arg_hints
            .iter()
            .find(|(c, _)| c == cmd)
            .map(|(c, h)| format!("{c} {h}"))
    }

    /// The history, oldest first.
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Sets the text (cursor at the end).
    pub fn set(&mut self, text: &str) {
        self.buf = text.to_string();
        self.cursor = self.buf.len();
    }

    /// The text with chips expanded: what gets sent.
    pub fn expanded(&self) -> String {
        self.buf
            .chars()
            .map(|c| match chip_index(c).and_then(|i| self.chips.get(i)) {
                Some(t) => t.clone(),
                None => c.to_string(),
            })
            .collect()
    }

    /// Whether the history search is on.
    pub fn searching(&self) -> bool {
        self.search.is_some()
    }

    /// Whether the `?` panel of keys is showing.
    pub fn keys_shown(&self) -> bool {
        self.keys_open
    }

    fn edited(&mut self) {
        self.hint = None;
        self.menu_off = false;
        self.esc_armed = false;
    }

    /// Remembers the text before a change, for ctrl+_. Typing (or
    /// deleting) in a row is one step.
    pub(super) fn checkpoint(&mut self) {
        if self.op == self.prev && matches!(self.op, Op::Typing | Op::Deleting) {
            return;
        }
        let now = (self.buf.clone(), self.cursor);
        if self.undo.last().is_some_and(|(b, _)| *b == now.0) {
            return;
        }
        self.undo.push(now);
        if self.undo.len() > UNDO {
            self.undo.remove(0);
        }
    }

    /// Ctrl+_: back to the text before the last change.
    fn undo(&mut self) {
        while let Some((b, c)) = self.undo.pop() {
            if b != self.buf {
                self.buf = b;
                self.cursor = c.min(self.buf.len());
                self.edited();
                return;
            }
        }
        self.hint = Some("Nothing to undo".into());
    }

    fn insert(&mut self, s: &str) {
        self.checkpoint();
        self.buf.insert_str(self.cursor, s);
        self.cursor += s.len();
        self.edited();
    }

    /// Removes `from..to`; `keep` puts it in the kill ring (a cut right
    /// after another joins it, in reading order).
    fn cut(&mut self, from: usize, to: usize, keep: bool) {
        if from >= to {
            return;
        }
        if keep {
            self.op = Op::Kill;
        }
        self.checkpoint();
        if keep {
            let t = self.buf[from..to].to_string();
            match self.kills.last_mut() {
                Some(last) if self.prev == Op::Kill && from == self.cursor => last.push_str(&t),
                Some(last) if self.prev == Op::Kill => last.insert_str(0, &t),
                _ => {
                    self.kills.push(t);
                    if self.kills.len() > RING {
                        self.kills.remove(0);
                    }
                }
            }
        }
        self.buf.replace_range(from..to, "");
        self.cursor = from;
        self.edited();
    }

    /// Ctrl+Y: pastes the newest cut.
    fn yank(&mut self) {
        let Some(t) = self.kills.last().cloned() else {
            self.hint = Some("Nothing cut yet: ctrl+k, ctrl+u, ctrl+w or alt+d cut".into());
            return;
        };
        let start = self.cursor;
        self.insert(&t);
        self.op = Op::Yank {
            start,
            end: self.cursor,
            idx: self.kills.len() - 1,
        };
    }

    /// Alt+Y right after ctrl+y: swaps what was pasted for the cut before
    /// it, round the ring.
    fn yank_pop(&mut self) {
        let Op::Yank { start, end, idx } = self.prev else {
            self.hint = Some("alt+y works right after ctrl+y: it swaps in older cuts".into());
            return;
        };
        let n = self.kills.len();
        let idx = (idx + n - 1) % n;
        let t = self.kills[idx].clone();
        self.buf.replace_range(start..end, &t);
        self.cursor = start + t.len();
        self.edited();
        self.op = Op::Yank {
            start,
            end: self.cursor,
            idx,
        };
    }

    /// Replaces the whole text (from `$EDITOR`), as one undo step.
    pub fn replace_all(&mut self, text: &str) {
        self.op = Op::Other;
        self.checkpoint();
        self.set(text);
        self.edited();
    }

    fn line_start(&self) -> usize {
        self.buf[..self.cursor].rfind('\n').map_or(0, |i| i + 1)
    }

    fn line_end(&self) -> usize {
        self.buf[self.cursor..]
            .find('\n')
            .map_or(self.buf.len(), |i| self.cursor + i)
    }

    fn word_left(&self) -> usize {
        let before: Vec<(usize, char)> = self.buf[..self.cursor].char_indices().collect();
        let mut i = before.len();
        while i > 0 && !is_word(before[i - 1].1) {
            i -= 1;
        }
        while i > 0 && is_word(before[i - 1].1) {
            i -= 1;
        }
        before
            .get(i)
            .map_or(if i == 0 { 0 } else { self.cursor }, |c| c.0)
    }

    fn word_right(&self) -> usize {
        let mut it = self.buf[self.cursor..].char_indices().peekable();
        while it.peek().is_some_and(|(_, c)| !is_word(*c)) {
            it.next();
        }
        while it.peek().is_some_and(|(_, c)| is_word(*c)) {
            it.next();
        }
        it.peek().map_or(self.buf.len(), |(i, _)| self.cursor + i)
    }

    /// Handles one terminal event.
    pub fn handle(&mut self, ev: &Event) -> Input {
        let out = match ev {
            Event::Paste(text) => {
                self.prev = std::mem::take(&mut self.op);
                self.keys_open = false;
                self.paste(text);
                Input::Edit
            }
            Event::Key(k) if k.kind != KeyEventKind::Release => {
                self.prev = std::mem::take(&mut self.op);
                if self.search.is_some() {
                    self.search_key(k)
                } else {
                    self.key(k)
                }
            }
            _ => Input::Edit,
        };
        self.refresh_menu();
        out
    }

    /// Pasted text: inserted as it is, or as a chip when it's long (more
    /// than [`CHIP_LINES`] lines, or 800 characters). The
    /// terminal's line ends become `\n`; nothing else changes, and a chip
    /// sends exactly what was pasted.
    pub fn paste(&mut self, text: &str) {
        let t = text.replace("\r\n", "\n").replace('\r', "\n");
        let lines = t.trim_end_matches('\n').lines().count();
        let next = CHIP + self.chips.len() as u32;
        // Text holding the characters chips are made of goes in a chip too,
        // so it can't be read as one.
        let odd = t.chars().any(|c| chip_index(c).is_some());
        let long = lines > self.chip_lines.unwrap_or(CHIP_LINES) || t.chars().count() >= CHIP_CHARS;
        if (long || odd) && next <= CHIP_END {
            self.chips.push(t);
            let c = char::from_u32(next).unwrap_or('?');
            self.insert(&c.to_string());
        } else {
            self.insert(&t);
        }
    }

    /// Adds an image as a chip at the cursor (`[Image 1: shot.png 120.0
    /// KB, metadata removed]`); the model gets it after the text, which
    /// says `[Image 1: shot.png]` where the chip was. False when there's
    /// no room for another.
    pub fn attach_image(&mut self, img: crate::images::Image) -> bool {
        let next = CHIP + self.chips.len() as u32;
        let n = self.image_chips.len() + 1;
        if next > CHIP_END || n > crate::images::MAX_PER_MESSAGE {
            return false;
        }
        let i = self.chips.len();
        self.chips.push(format!("[Image {n}: {}]", img.name));
        self.image_chips.insert(i, (n, img));
        let c = char::from_u32(next).unwrap_or('?');
        self.insert(&c.to_string());
        true
    }

    /// The images of the message just sent (taken once).
    pub fn take_images(&mut self) -> Vec<crate::images::Image> {
        std::mem::take(&mut self.sent_images)
    }

    fn chip_label(&self, i: usize) -> String {
        if let Some((n, img)) = self.image_chips.get(&i) {
            return img.chip(*n);
        }
        let Some(t) = self.chips.get(i) else {
            return "[Pasted]".into();
        };
        let lines = t.trim_end_matches('\n').lines().count();
        if lines > 1 {
            format!("[Pasted {lines} lines]")
        } else {
            format!("[Pasted {} characters]", t.chars().count())
        }
    }

    /// The text with chips as their labels.
    pub fn collapsed(&self) -> String {
        self.buf
            .chars()
            .map(|c| match chip_index(c) {
                Some(i) => self.chip_label(i),
                None => c.to_string(),
            })
            .collect()
    }

    fn submit(&mut self) -> Input {
        self.echo = self.collapsed();
        let text = self.expanded();
        // Images go in the order their chips are in the text (one
        // deleted from the text stays behind).
        let mut images: Vec<crate::images::Image> = self
            .buf
            .chars()
            .filter_map(chip_index)
            .filter_map(|i| self.image_chips.get(&i).map(|(_, img)| img.clone()))
            .collect();
        self.sent_images.append(&mut images);
        self.image_chips.clear();
        self.buf.clear();
        self.chips.clear();
        self.undo.clear();
        self.cursor = 0;
        self.browsing = None;
        self.hint = None;
        self.menu = None;
        self.files = None;
        if let Some(v) = &mut self.vim {
            v.reset();
        }
        self.remember(&text);
        Input::Submit(text)
    }

    /// Ctrl+C with text: clears it, keeping it in the history (↑ brings
    /// it back) and as an undo step.
    fn clear_draft(&mut self) {
        let draft = self.expanded();
        self.checkpoint();
        self.remember(&draft);
        self.set("");
        self.browsing = None;
        self.edited();
        self.hint = Some("Cleared · ↑ or ctrl+_ brings it back · ctrl+c twice exits".into());
    }

    fn key(&mut self, k: &KeyEvent) -> Input {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let alt = k.modifiers.contains(KeyModifiers::ALT);
        let shift = k.modifiers.contains(KeyModifiers::SHIFT);
        if k.code != KeyCode::Esc {
            self.esc_armed = false;
        }
        // Vim mode takes the keys it has (a menu open while typing keeps
        // its own).
        if let Some(mut v) = self.vim.take() {
            let r = if self.menu.is_some() && v.mode == vim::Mode::Insert {
                None
            } else {
                v.key(self, k)
            };
            self.vim = Some(v);
            if let Some(r) = r {
                return r;
            }
        }
        // `?` on an empty prompt shows the keys; any key closes them (esc
        // only closes; `?` again types one).
        if std::mem::take(&mut self.keys_open) {
            match k.code {
                KeyCode::Esc => return Input::Edit,
                KeyCode::Char('?') if !ctrl && !alt => {
                    self.insert("?");
                    return Input::Edit;
                }
                _ => {}
            }
        } else if k.code == KeyCode::Char('?') && !ctrl && !alt && self.buf.is_empty() {
            self.keys_open = true;
            self.menu = None;
            return Input::Edit;
        }
        // The menu takes ↑, ↓, tab and enter while it's open.
        if let Some(m) = &mut self.menu {
            let n = m.items.len();
            match k.code {
                KeyCode::Up => {
                    m.sel = picker::wrap(m.sel, n, -1);
                    return Input::Edit;
                }
                KeyCode::Char('p') if ctrl => {
                    m.sel = picker::wrap(m.sel, n, -1);
                    return Input::Edit;
                }
                KeyCode::Down | KeyCode::Char('n') if k.code == KeyCode::Down || ctrl => {
                    m.sel = picker::wrap(m.sel, n, 1);
                    return Input::Edit;
                }
                KeyCode::Tab => {
                    self.accept();
                    return Input::Edit;
                }
                KeyCode::Enter if !shift && !alt => {
                    let kind = m.kind;
                    // A command that wants words waits for them.
                    let wants = kind == MenuKind::Command
                        && m.items
                            .get(m.sel)
                            .is_some_and(|(c, _)| self.arg_hints.iter().any(|(h, _)| h == c));
                    self.accept();
                    if kind != MenuKind::File && !wants {
                        return self.submit();
                    }
                    return Input::Edit;
                }
                KeyCode::Esc => {
                    self.menu = None;
                    self.menu_off = true;
                    return Input::Edit;
                }
                _ => {}
            }
        }
        // The session's own keys (shift+tab, ctrl+o ...): one table.
        if let Some(a) = self.keymap.action(k) {
            return a.into();
        }
        match k.code {
            KeyCode::Char('c') if ctrl => {
                if self.buf.is_empty() {
                    return Input::Interrupt;
                }
                self.clear_draft();
            }
            KeyCode::Char('d') if ctrl => {
                if self.buf.is_empty() {
                    return Input::Exit;
                }
                let n = next_boundary(&self.buf, self.cursor);
                self.op = Op::Deleting;
                self.cut(self.cursor, n, false);
            }
            // Ctrl+_ (sent as ctrl+7 or ctrl+/ by many terminals).
            KeyCode::Char('_' | '7' | '/' | '-') if ctrl => self.undo(),
            KeyCode::Char('j') if ctrl => self.insert("\n"),
            KeyCode::Char('a') if ctrl => self.cursor = self.line_start(),
            KeyCode::Char('e') if ctrl => self.cursor = self.line_end(),
            KeyCode::Char('b') if ctrl => self.cursor = prev_boundary(&self.buf, self.cursor),
            KeyCode::Char('f') if ctrl => self.cursor = next_boundary(&self.buf, self.cursor),
            KeyCode::Char('b') if alt => self.cursor = self.word_left(),
            KeyCode::Char('f') if alt => self.cursor = self.word_right(),
            KeyCode::Char('d') if alt => {
                let e = self.word_right();
                self.cut(self.cursor, e, true);
            }
            KeyCode::Char('u') if ctrl => {
                let s = self.line_start();
                let s = if s == self.cursor && s > 0 { s - 1 } else { s };
                self.cut(s, self.cursor, true);
            }
            KeyCode::Char('k') if ctrl => {
                let e = self.line_end();
                let e = if e == self.cursor && e < self.buf.len() {
                    e + 1
                } else {
                    e
                };
                self.cut(self.cursor, e, true);
            }
            KeyCode::Char('w') if ctrl => {
                let before = &self.buf[..self.cursor];
                let trimmed = before.trim_end();
                let start = trimmed.rfind(char::is_whitespace).map_or(0, |i| {
                    i + trimmed[i..].chars().next().map_or(1, char::len_utf8)
                });
                self.cut(start, self.cursor, true);
            }
            KeyCode::Char('y') if ctrl => self.yank(),
            KeyCode::Char('y') if alt => self.yank_pop(),
            KeyCode::Char('h') if ctrl => self.backspace(),
            KeyCode::Char('n') if ctrl => self.down(),
            KeyCode::Char('r') if ctrl => {
                // Taking a match is undone back to this.
                self.checkpoint();
                self.search = Some(Search {
                    before: (self.buf.clone(), self.cursor),
                    ..Search::default()
                });
                self.menu = None;
            }
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char(c) if chip_index(c).is_some() => self.paste(&c.to_string()),
            KeyCode::Char(c) => {
                let mut b = [0u8; 4];
                // A word typed is one undo step, with the space after it.
                self.op = Op::Typing;
                self.insert(c.encode_utf8(&mut b));
                if c.is_whitespace() {
                    self.op = Op::Other;
                }
            }
            KeyCode::Enter if shift || alt || ctrl => self.insert("\n"),
            KeyCode::Enter => {
                // A trailing backslash continues on the next line.
                if self.buf[..self.cursor].ends_with('\\') {
                    self.buf.remove(self.cursor - 1);
                    self.cursor -= 1;
                    self.insert("\n");
                    return Input::Edit;
                }
                return self.submit();
            }
            KeyCode::Tab => {
                self.menu_off = false;
                self.refresh_menu();
                if self.menu.as_ref().is_some_and(|m| m.items.len() == 1) {
                    self.accept();
                }
            }
            KeyCode::Backspace if alt || ctrl => {
                let s = self.word_left();
                self.cut(s, self.cursor, true);
            }
            KeyCode::Backspace => self.backspace(),
            KeyCode::Delete => {
                let n = next_boundary(&self.buf, self.cursor);
                self.op = Op::Deleting;
                self.cut(self.cursor, n, false);
            }
            KeyCode::Left if ctrl || alt => self.cursor = self.word_left(),
            KeyCode::Right if ctrl || alt => self.cursor = self.word_right(),
            KeyCode::Left => self.cursor = prev_boundary(&self.buf, self.cursor),
            KeyCode::Right => self.cursor = next_boundary(&self.buf, self.cursor),
            KeyCode::Home if ctrl => self.cursor = 0,
            KeyCode::End if ctrl => self.cursor = self.buf.len(),
            KeyCode::Home => self.cursor = self.line_start(),
            KeyCode::End => self.cursor = self.line_end(),
            KeyCode::Up => self.up(),
            KeyCode::Down => self.down(),
            // Twice: clears the prompt, or on an empty one, opens rewind.
            KeyCode::Esc => {
                if self.esc_armed {
                    let empty = self.buf.is_empty();
                    self.checkpoint();
                    self.set("");
                    self.edited();
                    if empty {
                        return Input::Rewind;
                    }
                } else {
                    self.esc_armed = true;
                    self.hint = Some(if self.buf.is_empty() {
                        match self.esc_empty {
                            Some(what) => format!("Esc again to {what}"),
                            None => "Esc again to rewind".into(),
                        }
                    } else {
                        "Esc again to clear".into()
                    });
                }
            }
            _ => {}
        }
        Input::Edit
    }

    fn backspace(&mut self) {
        let p = prev_boundary(&self.buf, self.cursor);
        self.op = Op::Deleting;
        self.cut(p, self.cursor, false);
    }

    fn up(&mut self) {
        if self.line_start() == 0 {
            self.history_prev();
        } else {
            self.vertical(-1);
        }
    }

    fn down(&mut self) {
        if self.line_end() == self.buf.len() {
            self.history_next();
        } else {
            self.vertical(1);
        }
    }

    fn search_key(&mut self, k: &KeyEvent) -> Input {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let Some(s) = &mut self.search else {
            return Input::Edit;
        };
        match k.code {
            KeyCode::Char('r') if ctrl => {
                let from = s.hit.unwrap_or(self.history.len());
                s.hit = find(&self.history, &s.query, from).or(s.hit);
            }
            KeyCode::Char('c') | KeyCode::Char('g') if ctrl => {
                let (b, c) = s.before.clone();
                self.search = None;
                self.buf = b;
                self.cursor = c;
                return Input::Edit;
            }
            KeyCode::Esc => {
                let (b, c) = s.before.clone();
                self.search = None;
                self.buf = b;
                self.cursor = c;
                return Input::Edit;
            }
            KeyCode::Char(c) if !ctrl => {
                s.query.push(c);
                s.hit = find(&self.history, &s.query, self.history.len());
            }
            KeyCode::Backspace => {
                s.query.pop();
                s.hit = find(&self.history, &s.query, self.history.len());
            }
            KeyCode::Enter | KeyCode::Tab | KeyCode::Left | KeyCode::Right => {
                // Keep the match to edit it.
                self.search = None;
                self.cursor = self.buf.len();
                return Input::Edit;
            }
            _ => {}
        }
        if let Some(s) = &self.search {
            let text = s
                .hit
                .and_then(|i| self.history.get(i).cloned())
                .unwrap_or_default();
            let at = text
                .to_lowercase()
                .find(&s.query.to_lowercase())
                .unwrap_or(0);
            self.buf = text;
            self.cursor = at.min(self.buf.len());
            while !self.buf.is_char_boundary(self.cursor) {
                self.cursor -= 1;
            }
        }
        Input::Edit
    }

    fn vertical(&mut self, dir: i32) {
        let start = self.line_start();
        let col = text::width(&self.buf[start..self.cursor]);
        let (from, to) = if dir < 0 {
            let prev_end = start - 1;
            let prev_start = self.buf[..prev_end].rfind('\n').map_or(0, |i| i + 1);
            (prev_start, prev_end)
        } else {
            let next_start = self.line_end() + 1;
            let next_end = self.buf[next_start..]
                .find('\n')
                .map_or(self.buf.len(), |i| next_start + i);
            (next_start, next_end)
        };
        let line = &self.buf[from..to];
        let mut w = 0;
        let mut at = line.len();
        for (a, b) in text::clusters(line) {
            if w >= col {
                at = a;
                break;
            }
            w += text::cluster_width(&line[a..b]);
        }
        self.cursor = from + at;
    }

    fn history_prev(&mut self) {
        let i = match self.browsing {
            None if self.history.is_empty() => return,
            None => {
                self.stash = self.buf.clone();
                self.history.len() - 1
            }
            Some(0) => return,
            Some(i) => i - 1,
        };
        self.browsing = Some(i);
        let t = self.history[i].clone();
        self.set(&t);
        self.menu_off = true;
        self.hint = None;
    }

    fn history_next(&mut self) {
        match self.browsing {
            None => {}
            Some(i) if i + 1 >= self.history.len() => {
                self.browsing = None;
                let t = std::mem::take(&mut self.stash);
                self.set(&t);
            }
            Some(i) => {
                self.browsing = Some(i + 1);
                let t = self.history[i + 1].clone();
                self.set(&t);
            }
        }
        self.menu_off = true;
    }

    /// The prompt's mark: `!` for a shell command.
    fn mark(&self, pal: &Palette) -> String {
        if self.buf.starts_with('!') {
            text::paint("! ", St::fg(pal.warn()).bold(), pal)
        } else {
            text::paint("❯ ", St::fg(pal.accent()).bold(), pal)
        }
    }

    /// The rows to draw, at most `width` columns each, and where the
    /// cursor goes in them (row, column).
    pub fn view(
        &self,
        pal: &Palette,
        width: usize,
        placeholder: &str,
    ) -> (Vec<String>, (usize, usize)) {
        let width = width.max(8);
        let mut rows: Vec<String> = Vec::new();
        if let Some(s) = &self.search {
            let state = if s.query.is_empty() || s.hit.is_some() {
                ""
            } else {
                " (no match)"
            };
            rows.push(format!(
                "{}{}{}",
                text::paint("⌕ history: ", St::fg(pal.accent()), pal),
                s.query,
                text::paint(state, St::dim(), pal)
            ));
            let cursor = (0, 11 + text::width(&s.query));
            let hit: Vec<&str> = self.buf.lines().collect();
            for (i, l) in hit.iter().take(5).enumerate() {
                let l = text::truncate(&l.replace('\t', "    "), width - 2);
                rows.push(format!(
                    "  {}",
                    if i == 0 {
                        highlight(&l, &s.query, pal)
                    } else {
                        text::paint(&l, St::dim(), pal)
                    }
                ));
            }
            return (rows, cursor);
        }
        if self.buf.is_empty() {
            rows.push(format!(
                "{}{}",
                self.mark(pal),
                text::paint(&text::truncate(placeholder, width - 2), St::dim(), pal)
            ));
            return (rows, (0, 2));
        }
        let mut cursor = (0, 2);
        let mut offset = 0;
        let chip_st = St::fg(pal.accent()).bold();
        // Vim's visual selection, underlined.
        let sel = self.vim.as_ref().and_then(|v| v.selection(self));
        let sel_st = St {
            underline: true,
            ..St::fg(pal.accent())
        };
        for (li, line) in self.buf.split('\n').enumerate() {
            let mut row = if li == 0 {
                self.mark(pal)
            } else {
                "  ".to_string()
            };
            let mut w = 2;
            let mut plain = String::new();
            let flush = |row: &mut String, plain: &mut String| {
                row.push_str(plain);
                plain.clear();
            };
            for (a, b) in text::clusters(line) {
                let c = &line[a..b];
                if offset + a == self.cursor {
                    cursor = (rows.len(), w);
                }
                // The `!` of a shell command is the mark.
                if li == 0 && a == 0 && c == "!" {
                    continue;
                }
                let chip = c.chars().next().and_then(chip_index);
                let (shown, cw) = match chip {
                    Some(i) => {
                        let label = self.chip_label(i);
                        let lw = text::width(&label);
                        (text::paint(&label, chip_st, pal), lw)
                    }
                    None if c == "\t" => ("    ".to_string(), 4),
                    None if c.chars().all(char::is_control) => ("�".to_string(), 1),
                    None => (c.to_string(), text::cluster_width(c)),
                };
                if w + cw > width && w > 2 {
                    flush(&mut row, &mut plain);
                    rows.push(std::mem::replace(&mut row, "  ".to_string()));
                    w = 2;
                    if offset + a == self.cursor {
                        cursor = (rows.len(), w);
                    }
                }
                let selected = sel.is_some_and(|(x, y)| (x..y).contains(&(offset + a)));
                if chip.is_some() {
                    flush(&mut row, &mut plain);
                    row.push_str(&shown);
                } else if selected {
                    flush(&mut row, &mut plain);
                    row.push_str(&text::paint(&shown, sel_st, pal));
                } else {
                    plain.push_str(&shown);
                }
                w += cw;
            }
            flush(&mut row, &mut plain);
            if offset + line.len() == self.cursor {
                if w >= width {
                    rows.push(std::mem::replace(&mut row, "  ".to_string()));
                    w = 2;
                }
                cursor = (rows.len(), w);
            }
            rows.push(row);
            offset += line.len() + 1;
        }
        (rows, cursor)
    }

    /// The hint under the editor, if any (history search's keys too).
    pub fn hint_view(&self, pal: &Palette) -> Option<String> {
        if self.search.is_some() {
            return Some(text::paint(
                "  ctrl+r older · enter keeps it · esc cancels",
                St::dim(),
                pal,
            ));
        }
        self.hint
            .clone()
            .or_else(|| self.arg_hint())
            .or_else(|| {
                self.vim
                    .as_ref()
                    .map(|v| format!("-- {} --", v.mode.name()))
            })
            .map(|h| text::paint(&format!("  {h}"), St::dim(), pal))
    }
}

/// `line` with the first match of `query` (any case) underlined and
/// bold, as ctrl+r shows it.
fn highlight(line: &str, query: &str, pal: &Palette) -> String {
    let lower = line.to_lowercase();
    let q = query.to_lowercase();
    // Lowercasing can change lengths outside ASCII: then no highlight.
    let at = (!q.is_empty() && lower.len() == line.len())
        .then(|| lower.find(&q))
        .flatten()
        .filter(|&a| line.is_char_boundary(a) && line.is_char_boundary(a + q.len()));
    match at {
        Some(a) => format!(
            "{}{}{}",
            &line[..a],
            text::paint(
                &line[a..a + q.len()],
                St {
                    underline: true,
                    ..St::fg(pal.accent()).bold()
                },
                pal
            ),
            &line[a + q.len()..]
        ),
        None => line.to_string(),
    }
}

/// The newest history entry before `before` that contains `query`.
fn find(history: &[String], query: &str, before: usize) -> Option<usize> {
    let q = query.to_lowercase();
    (0..before.min(history.len()))
        .rev()
        .find(|&i| history[i].to_lowercase().contains(&q))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn ev(code: KeyCode, m: KeyModifiers) -> Event {
        Event::Key(KeyEvent::new(code, m))
    }

    /// Runs a script of keys: plain characters, and `<name>` for others
    /// (`<enter>`, `<s-enter>`, `<a-b>`, `<c-w>`, `<left>` ...).
    fn keys(e: &mut Editor, script: &str) -> Vec<Input> {
        let mut out = Vec::new();
        let mut rest = script;
        while !rest.is_empty() {
            let (event, n) = if rest.starts_with('<')
                && let Some(end) = rest.find('>')
                && end > 1
            {
                let name = &rest[1..end];
                let (m, key) = match name.split_once('-') {
                    Some(("c", k)) => (KeyModifiers::CONTROL, k),
                    Some(("a", k)) => (KeyModifiers::ALT, k),
                    Some(("s", k)) => (KeyModifiers::SHIFT, k),
                    _ => (KeyModifiers::NONE, name),
                };
                let code = match key {
                    "enter" => KeyCode::Enter,
                    "tab" => KeyCode::Tab,
                    "btab" => KeyCode::BackTab,
                    "esc" => KeyCode::Esc,
                    "bs" => KeyCode::Backspace,
                    "del" => KeyCode::Delete,
                    "left" => KeyCode::Left,
                    "right" => KeyCode::Right,
                    "up" => KeyCode::Up,
                    "down" => KeyCode::Down,
                    "home" => KeyCode::Home,
                    "end" => KeyCode::End,
                    k => KeyCode::Char(k.chars().next().unwrap()),
                };
                (ev(code, m), end + 1)
            } else {
                let c = rest.chars().next().unwrap();
                (ev(KeyCode::Char(c), KeyModifiers::NONE), c.len_utf8())
            };
            let r = e.handle(&event);
            if r != Input::Edit {
                out.push(r);
            }
            rest = &rest[n..];
        }
        out
    }

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    #[test]
    fn multiline_input() {
        let mut e = Editor::default();
        assert!(
            keys(
                &mut e,
                "one<s-enter>two<a-enter>three<c-j>four\\<enter>five"
            )
            .is_empty()
        );
        assert_eq!(e.buf, "one\ntwo\nthree\nfour\nfive");
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit("one\ntwo\nthree\nfour\nfive".into())]
        );
        assert_eq!(e.buf, "");
        // ↑ and ↓ move between lines before they reach the history.
        keys(&mut e, "ab<s-enter>cdef<up>");
        assert_eq!(e.cursor, 2);
        keys(&mut e, "<down>");
        assert_eq!(e.cursor, 5);
    }

    #[test]
    fn words_and_kills() {
        let mut e = Editor::default();
        keys(&mut e, "cargo test --workspace now");
        keys(&mut e, "<a-b>");
        assert_eq!(&e.buf[e.cursor..], "now");
        keys(&mut e, "<a-b><a-b>");
        assert_eq!(&e.buf[e.cursor..], "test --workspace now");
        keys(&mut e, "<a-f>");
        assert_eq!(&e.buf[e.cursor..], " --workspace now");
        keys(&mut e, "<a-d>");
        assert_eq!(e.buf, "cargo test now");
        keys(&mut e, "<end><c-w>");
        assert_eq!(e.buf, "cargo test ");
        keys(&mut e, "<c-y>");
        assert_eq!(e.buf, "cargo test now");
        keys(&mut e, "<a-bs>");
        assert_eq!(e.buf, "cargo test ");
        keys(&mut e, "<c-a><c-k>");
        assert_eq!(e.buf, "");
        keys(&mut e, "<c-y><c-left><c-u>");
        assert_eq!(e.buf, "test ");
        // Two escapes clear.
        keys(&mut e, "<esc>");
        assert_eq!(e.hint.as_deref(), Some("Esc again to clear"));
        keys(&mut e, "<esc>");
        assert_eq!(e.buf, "");
        // Twice more, on the empty prompt: rewind.
        assert_eq!(keys(&mut e, "<esc>"), vec![]);
        assert_eq!(e.hint.as_deref(), Some("Esc again to rewind"));
        assert_eq!(keys(&mut e, "<esc>"), vec![Input::Rewind]);
        // Typing in between disarms it.
        assert_eq!(keys(&mut e, "<esc>a<bs><esc>"), vec![]);
    }

    #[test]
    fn control_keys() {
        let mut e = Editor::default();
        assert_eq!(keys(&mut e, "<c-c>"), vec![Input::Interrupt]);
        assert_eq!(keys(&mut e, "x<c-c>"), vec![]);
        assert_eq!(e.buf, "");
        assert_eq!(keys(&mut e, "<c-d>"), vec![Input::Exit]);
        assert_eq!(keys(&mut e, "ab<left><c-d>"), vec![]);
        assert_eq!(e.buf, "a");
        assert_eq!(
            keys(&mut e, "<btab><c-o><c-z><c-l><c-g><c-t><c-s>"),
            vec![
                Input::CycleMode,
                Input::Expand,
                Input::Suspend,
                Input::Redraw,
                Input::EditPrompt,
                Input::ToggleTodos,
                Input::SteerNow,
            ]
        );
        // The app's keys leave the text alone.
        assert_eq!(e.buf, "a");
    }

    #[test]
    fn history_and_search() {
        let mut e = Editor::default();
        keys(
            &mut e,
            "fix the build<enter>run cargo test<enter>open README<enter>",
        );
        keys(&mut e, "draft<up>");
        assert_eq!(e.buf, "open README");
        keys(&mut e, "<up><up><up>");
        assert_eq!(e.buf, "fix the build");
        keys(&mut e, "<down><down><down>");
        assert_eq!(e.buf, "draft");
        // Ctrl+R: newest match first, again for older ones.
        keys(&mut e, "<c-u><c-r>t");
        assert!(e.searching());
        assert_eq!(e.buf, "run cargo test");
        keys(&mut e, "<c-r>");
        assert_eq!(e.buf, "fix the build");
        let (rows, _) = e.view(&plain(), 40, "");
        assert_eq!(rows, vec!["⌕ history: t", "  fix the build"]);
        keys(&mut e, "<enter>");
        assert!(!e.searching());
        assert_eq!(e.buf, "fix the build");
        // Esc puts back what was there.
        keys(&mut e, "<c-u>mine<c-r>zzz");
        let (rows, _) = e.view(&plain(), 40, "");
        assert_eq!(rows[0], "⌕ history: zzz (no match)");
        keys(&mut e, "<esc>");
        assert_eq!(e.buf, "mine");
    }

    #[test]
    fn images_become_chips() {
        use crate::images::{prepare, testing::with_metadata};
        let img = prepare(
            &with_metadata(image::ImageFormat::Png, 20, 10, "m"),
            "screenshot.png",
        )
        .unwrap();
        let size = crate::images::size(img.data.len());
        let mut e = Editor::default();
        keys(&mut e, "what's this ");
        assert!(e.attach_image(img.clone()));
        keys(&mut e, " and ");
        assert!(e.attach_image(img.clone()));
        let (rows, _) = e.view(&plain(), 200, "");
        assert_eq!(
            rows,
            vec![format!(
                "❯ what's this [Image 1: screenshot.png {size}, metadata removed] and [Image 2: \
                 screenshot.png {size}, metadata removed]"
            )]
        );
        // The second one deleted: only the first goes.
        keys(&mut e, "<bs>");
        assert_eq!(
            e.handle(&Event::Key(KeyEvent::from(KeyCode::Enter))),
            Input::Submit("what's this [Image 1: screenshot.png] and ".into())
        );
        assert_eq!(e.take_images(), vec![img]);
        assert!(e.take_images().is_empty());
        assert!(e.echo.contains("metadata removed"));
    }

    #[test]
    fn pastes_become_chips() {
        let mut e = Editor::default();
        keys(&mut e, "look: ");
        let pasted: String = (1..=12).map(|i| format!("line {i}\r\n")).collect();
        e.handle(&Event::Paste(pasted));
        keys(&mut e, " thanks");
        let (rows, cur) = e.view(&plain(), 80, "");
        assert_eq!(rows, vec!["❯ look: [Pasted 12 lines] thanks"]);
        assert_eq!(cur, (0, 32));
        // One backspace past the chip removes all of it.
        keys(&mut e, "<left><left><left><left><left><left><left><bs>");
        assert_eq!(e.expanded(), "look:  thanks");
        // Ten lines or fewer go in as they are.
        e.handle(&Event::Paste("x\ny".into()));
        assert_eq!(e.expanded(), "look: x\ny thanks");
        e.handle(&Event::Paste("q".repeat(900)));
        assert!(e.collapsed().ends_with("[Pasted 900 characters] thanks"));
        let sent = keys(&mut e, "<enter>");
        assert!(e.echo.ends_with("[Pasted 900 characters] thanks"));
        assert_eq!(
            sent,
            vec![Input::Submit(format!(
                "look: x\ny{} thanks",
                "q".repeat(900)
            ))]
        );
        // The history has the whole text.
        assert!(e.history()[0].len() > 900);
    }

    #[test]
    fn paste_chip_round_trip() {
        let mut e = Editor::default();
        // Tabs, trailing spaces, blank lines, a last line without a
        // newline: all sent exactly.
        let mut text: String = (1..=40)
            .map(|i| format!("\tline {i}  \n{}", if i == 20 { "\n" } else { "" }))
            .collect();
        text.push_str("end");
        assert_eq!(text.lines().count(), 42);
        keys(&mut e, "see ");
        e.handle(&Event::Paste(text.replace('\n', "\r\n")));
        assert_eq!(e.collapsed(), "see [Pasted 42 lines]");
        assert_eq!(e.view(&plain(), 40, "").0, vec!["❯ see [Pasted 42 lines]"]);
        assert_eq!(e.expanded(), format!("see {text}"));
        // Backspace on the chip takes all of it; undo puts it back, whole.
        keys(&mut e, "<bs>");
        assert_eq!(e.expanded(), "see ");
        keys(&mut e, "<c-_>");
        assert_eq!(e.expanded(), format!("see {text}"));
        // Ctrl+C clears it, and undo brings the chip back too.
        keys(&mut e, "<c-c><c-_>");
        assert_eq!(e.collapsed(), "see [Pasted 42 lines]");
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit(format!("see {text}"))]
        );
        assert_eq!(e.history().last().unwrap(), &format!("see {text}"));
        // Exactly ten lines stay text; eleven make a chip; the limit can
        // be set.
        let ten: String = (0..10).map(|i| format!("{i}\n")).collect();
        e.handle(&Event::Paste(ten.clone()));
        assert_eq!(e.buf, ten);
        keys(&mut e, "<esc><esc>");
        assert_eq!(e.buf, "");
        e.handle(&Event::Paste(format!("{ten}10")));
        assert_eq!(e.collapsed(), "[Pasted 11 lines]");
        let mut e = Editor {
            chip_lines: Some(2),
            ..Editor::default()
        };
        e.handle(&Event::Paste("a\nb\nc".into()));
        assert_eq!(e.collapsed(), "[Pasted 3 lines]");
        // Text holding the chips' own characters can't pass for a chip.
        let mut e = Editor::default();
        e.handle(&Event::Paste("odd \u{E000} char".into()));
        assert_eq!(e.expanded(), "odd \u{E000} char");
        assert_eq!(e.collapsed(), "[Pasted 10 characters]");
    }

    #[test]
    fn kill_ring() {
        let mut e = Editor::default();
        keys(&mut e, "alpha beta gamma");
        // Cuts in a row join into one.
        keys(&mut e, "<c-w><c-w>");
        assert_eq!(e.buf, "alpha ");
        assert_eq!(e.kills, vec!["beta gamma"]);
        keys(&mut e, "<c-a><c-k>");
        assert_eq!(e.kills, vec!["beta gamma", "alpha "]);
        // Ctrl+Y pastes the newest; alt+y swaps in older ones, round the
        // ring.
        keys(&mut e, "<c-y>");
        assert_eq!(e.buf, "alpha ");
        keys(&mut e, "<a-y>");
        assert_eq!(e.buf, "beta gamma");
        assert_eq!(e.cursor, e.buf.len());
        keys(&mut e, "<a-y>");
        assert_eq!(e.buf, "alpha ");
        // Only right after a paste.
        keys(&mut e, "x<a-y>");
        assert_eq!(e.buf, "alpha x");
        assert!(e.hint.as_deref().unwrap().contains("right after ctrl+y"));
        // Forward cuts in a row join in reading order.
        keys(&mut e, "<c-u>one two three<c-a><a-d><a-d>");
        assert_eq!(e.buf, " three");
        assert_eq!(e.kills.last().unwrap(), "one two");
        // Alt+B/F move by word; alt+d deletes one forward.
        keys(&mut e, "<c-e><c-u>cargo test --all<a-b><a-b>");
        assert_eq!(&e.buf[e.cursor..], "test --all");
        keys(&mut e, "<a-f>");
        assert_eq!(&e.buf[e.cursor..], " --all");
        keys(&mut e, "<a-d>");
        assert_eq!(e.buf, "cargo test");
        // Nothing cut yet: a hint.
        let mut e = Editor::default();
        keys(&mut e, "<c-y>");
        assert!(e.hint.as_deref().unwrap().contains("Nothing cut"));
        // The ring keeps the newest few.
        for i in 0..40 {
            keys(&mut e, &format!("w{i}<c-w>x"));
        }
        assert_eq!(e.kills.len(), RING);
        assert_eq!(e.kills.last().unwrap(), "xw39");
    }

    #[test]
    fn undo() {
        let mut e = Editor::default();
        // A word typed (and its space) is one step.
        keys(&mut e, "hello world");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "hello ");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "");
        keys(&mut e, "<c-_>");
        assert_eq!(e.hint.as_deref(), Some("Nothing to undo"));
        // Deleting in a row is one step; ctrl+7 and ctrl+/ are ctrl+_ too.
        keys(&mut e, "abcdef<bs><bs><bs>");
        assert_eq!(e.buf, "abc");
        keys(&mut e, "<c-7>");
        assert_eq!(e.buf, "abcdef");
        // A cut, a paste, a newline.
        keys(&mut e, "<c-w>");
        assert_eq!(e.buf, "");
        keys(&mut e, "<c-/>");
        assert_eq!(e.buf, "abcdef");
        e.handle(&Event::Paste("pasted".into()));
        keys(&mut e, "<s-enter>");
        assert_eq!(e.buf, "abcdefpasted\n");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "abcdefpasted");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "abcdef");
        // Esc twice clears; undo brings it back.
        keys(&mut e, "<esc><esc>");
        assert_eq!(e.buf, "");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "abcdef");
        // A menu's choice is a step of its own.
        let mut e = Editor::new(&[("/help", "commands")]);
        keys(&mut e, "/he<tab>");
        assert_eq!(e.buf, "/help ");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "/help");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "/he");
        // Sending forgets the steps.
        keys(&mut e, "<c-u>x<enter><c-_>");
        assert_eq!(e.buf, "");
        assert_eq!(e.hint.as_deref(), Some("Nothing to undo"));
        // From an editor: one step.
        keys(&mut e, "draft");
        e.replace_all("from vim");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "draft");
    }

    #[test]
    fn ctrl_c_clears_and_keeps_the_draft() {
        let mut e = Editor::default();
        keys(&mut e, "a long draft");
        assert_eq!(keys(&mut e, "<c-c>"), vec![]);
        assert_eq!(e.buf, "");
        assert!(e.hint.as_deref().unwrap().starts_with("Cleared"));
        // ↑ brings it back.
        keys(&mut e, "<up>");
        assert_eq!(e.buf, "a long draft");
        // On an empty prompt it's an interrupt (twice exits: the session
        // counts them).
        keys(&mut e, "<c-u>");
        assert_eq!(keys(&mut e, "<c-c>"), vec![Input::Interrupt]);
        assert_eq!(keys(&mut e, "<c-c>"), vec![Input::Interrupt]);
    }

    #[test]
    fn question_mark_shows_the_keys() {
        let mut e = Editor::default();
        assert!(keys(&mut e, "?").is_empty());
        assert!(e.keys_shown());
        assert_eq!(e.buf, "");
        // Any key closes it and does what it does.
        keys(&mut e, "x");
        assert!(!e.keys_shown());
        assert_eq!(e.buf, "x");
        // Not with text in the prompt.
        keys(&mut e, "?");
        assert_eq!(e.buf, "x?");
        assert!(!e.keys_shown());
        // `?` again types one; esc only closes.
        keys(&mut e, "<c-u>??");
        assert_eq!(e.buf, "?");
        keys(&mut e, "<c-u>?<esc>");
        assert!(!e.keys_shown());
        assert_eq!(e.hint, None);
        // An app key closes it and still works.
        keys(&mut e, "?");
        assert_eq!(keys(&mut e, "<c-t>"), vec![Input::ToggleTodos]);
        assert!(!e.keys_shown());
    }

    #[test]
    fn search_cancel_and_undo() {
        let mut e = Editor::default();
        keys(&mut e, "cargo build<enter>git status<enter>");
        // Ctrl+G cancels a search (it doesn't open the editor).
        keys(&mut e, "mine<c-r>git");
        assert_eq!(e.buf, "git status");
        assert_eq!(keys(&mut e, "<c-g>"), vec![]);
        assert!(!e.searching());
        assert_eq!(e.buf, "mine");
        // Taking a match is undone back to the draft.
        keys(&mut e, "<c-r>carg<enter>");
        assert_eq!(e.buf, "cargo build");
        keys(&mut e, "<c-_>");
        assert_eq!(e.buf, "mine");
        // Backspace widens the search again.
        keys(&mut e, "<c-r>gitx");
        let (rows, _) = e.view(&plain(), 40, "");
        assert_eq!(rows[0], "⌕ history: gitx (no match)");
        keys(&mut e, "<bs>");
        assert_eq!(e.buf, "git status");
        keys(&mut e, "<esc>");
        // Outside a search, ctrl+g edits the prompt in your editor.
        assert_eq!(keys(&mut e, "<c-g>"), vec![Input::EditPrompt]);
        assert_eq!(Input::EditPrompt.action(), Some(Action::EditPrompt));
    }

    #[test]
    fn search_highlights_the_match() {
        let pal = Palette::new(Colors::True, false);
        let h = highlight("run Cargo test", "cargo", &pal);
        assert!(h.starts_with("run \u{1b}["), "{h:?}");
        assert!(h.ends_with(" test"), "{h:?}");
        assert_eq!(text::strip_ansi(&h), "run Cargo test");
        // No match, or case folding that changes lengths: as it is.
        assert_eq!(highlight("abc", "z", &pal), "abc");
        assert_eq!(highlight("İx", "x", &pal), "İx");
    }

    #[test]
    fn wide_characters_wrap_and_place_the_cursor() {
        let mut e = Editor::default();
        keys(&mut e, "日本語のテキスト👍é");
        // Width 10: the mark, then four wide characters per row.
        let (rows, cur) = e.view(&plain(), 10, "");
        assert_eq!(rows, vec!["❯ 日本語の", "  テキスト", "  👍é"]);
        assert_eq!(cur, (2, 5));
        assert!(rows.iter().all(|r| text::width(r) <= 10));
        keys(&mut e, "<left>");
        assert_eq!(e.view(&plain(), 10, "").1, (2, 4));
        keys(&mut e, "<left>");
        assert_eq!(e.view(&plain(), 10, "").1, (2, 2));
        // A full row puts the cursor on the next.
        let mut e = Editor::default();
        keys(&mut e, "abcdefgh");
        assert_eq!(e.view(&plain(), 10, "").1, (1, 2));
        // A combining accent moves with its letter.
        let mut e = Editor::default();
        keys(&mut e, "e\u{301}<left>");
        assert_eq!(e.cursor, 0);
    }

    #[test]
    fn command_menu() {
        let mut e = Editor::new(&[
            ("/help", "this list"),
            ("/resume", "continue a session"),
            ("/permissions", "rules and sandbox"),
        ]);
        keys(&mut e, "/re");
        let m = e.menu.clone().unwrap();
        assert_eq!(m.items[0].0, "/resume");
        assert_eq!(
            e.menu_view(&plain(), 60, 5),
            vec!["  › /resume  continue a session"]
        );
        // Fuzzy: "pms" finds /permissions.
        keys(&mut e, "<c-u>/pms");
        assert_eq!(e.menu.as_ref().unwrap().items[0].0, "/permissions");
        // Enter takes the choice and sends it.
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit("/permissions ".into())]
        );
        // Esc closes it until the text changes.
        keys(&mut e, "/h");
        assert!(e.menu.is_some());
        keys(&mut e, "<esc>");
        assert!(e.menu.is_none());
        keys(&mut e, "e");
        assert!(e.menu.is_some());
        keys(&mut e, "<tab>");
        assert_eq!(e.buf, "/help ");
        assert!(e.menu.is_none());
        // Not after a space, nor in the middle of a message.
        keys(&mut e, "<c-u>say /he");
        assert!(e.menu.is_none());
    }

    #[test]
    fn file_menu() {
        let mut e = Editor {
            files: Some(vec![
                "src/".into(),
                "src/main.rs".into(),
                "src/ui/mod.rs".into(),
                "README.md".into(),
                "docs/main-notes.md".into(),
            ]),
            ..Editor::default()
        };
        keys(&mut e, "look at @smr");
        let items: Vec<String> = e
            .menu
            .as_ref()
            .unwrap()
            .items
            .iter()
            .map(|i| i.0.clone())
            .collect();
        assert_eq!(items[0], "@src/main.rs");
        keys(&mut e, "<down><tab>");
        assert_eq!(e.buf, format!("look at {} ", items[1]));
        // A folder completes without the space, and the menu stays.
        keys(&mut e, "<c-w>@sr");
        keys(&mut e, "<tab>");
        assert_eq!(e.buf, "look at @src/");
        assert!(e.menu.is_some());
    }

    #[test]
    fn fuzzy_ranking() {
        let files: Vec<String> = [
            "src/ui/editor.rs",
            "src/agent.rs",
            "docs/editing.md",
            "tests/e2e.rs",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(rank_files(&files, "uiedit", 10)[0], "src/ui/editor.rs");
        assert_eq!(rank_files(&files, "edit", 10).len(), 2);
        assert_eq!(rank_files(&files, "agnt", 10), vec!["src/agent.rs"]);
        assert!(rank_files(&files, "zzz", 10).is_empty());
        assert!(fuzzy("main.rs", "mr").unwrap() > fuzzy("format.rs", "mr").unwrap_or(i64::MIN));
    }

    #[test]
    fn finds_files_minding_gitignore() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::create_dir_all(d.path().join("target")).unwrap();
        std::fs::create_dir_all(d.path().join(".git")).unwrap();
        std::fs::write(d.path().join(".gitignore"), "target/\n").unwrap();
        std::fs::write(d.path().join("src/main.rs"), "").unwrap();
        std::fs::write(d.path().join("target/main.o"), "").unwrap();
        std::fs::write(d.path().join("main.txt"), "").unwrap();
        let m = files_matching(d.path(), "main", 10);
        assert_eq!(m, vec!["main.txt", "src/main.rs"]);
    }

    #[test]
    fn placeholder_and_shell_mark() {
        let mut e = Editor::default();
        let (rows, cur) = e.view(&plain(), 30, "Ask anything, or / for commands");
        assert_eq!(rows, vec!["❯ Ask anything, or / for comm…"]);
        assert_eq!(cur, (0, 2));
        keys(&mut e, "!ls");
        assert_eq!(e.view(&plain(), 30, "").0, vec!["! ls"]);
    }

    #[test]
    fn slash_alone_lists_every_command() {
        let mut e = Editor::new(&super::super::commands::menu());
        keys(&mut e, "/");
        let m = e.menu.clone().unwrap();
        assert_eq!(m.items.len(), super::super::commands::menu().len());
        let rows = e.menu_view(&plain(), 70, 8);
        assert_eq!(rows[0], "  › /help          commands and keys");
        assert_eq!(rows.len(), 9);
        let n = super::super::commands::menu().len();
        assert!(rows[8].contains(&format!("1 of {n}")), "{rows:?}");
        // ↓ moves, enter runs the highlighted one.
        keys(&mut e, "<down>");
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit("/model ".into())]
        );
    }

    #[test]
    fn argument_menu() {
        let mut e = Editor::new(&[("/model", "pick a model"), ("/mode", "permission mode")]);
        e.args = vec![(
            "/model".into(),
            vec![
                ("opus".into(), "model for Claude".into()),
                ("sonnet".into(), "model for Claude".into()),
                ("ollama".into(), "Ollama · qwen3-coder".into()),
            ],
        )];
        // Tab on the command goes straight on to its arguments.
        keys(&mut e, "/mode");
        assert!(e.menu.is_some());
        keys(&mut e, "<down><tab>");
        assert_eq!(e.buf, "/model ");
        assert_eq!(e.menu.as_ref().unwrap().items.len(), 3);
        keys(&mut e, "so");
        let m = e.menu.clone().unwrap();
        assert_eq!(m.kind, MenuKind::Arg);
        assert_eq!(m.items[0].0, "sonnet");
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit("/model sonnet ".into())]
        );
        // Only the first argument, and only for commands that have them.
        keys(&mut e, "/model ollama ");
        assert!(e.menu.is_none());
        keys(&mut e, "<c-u>/help ");
        assert!(e.menu.is_none());
    }

    fn names(e: &Editor) -> Vec<String> {
        e.menu
            .as_ref()
            .map(|m| m.items.iter().map(|i| i.0.clone()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn command_ranking() {
        let cmds: Vec<(String, String)> = [
            ("/help", "commands and keys"),
            ("/model", "pick a model"),
            ("/mode", "permission mode"),
            ("/compact", "summarize older turns to free context"),
            ("/exit", "leave"),
            ("/frontend:component", "make a component · project"),
            ("/deploy", "ship it · <env> · user"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let al = vec![("/quit".to_string(), "/exit".to_string())];
        let r = |q: &str| -> Vec<String> {
            rank_commands(&cmds, &al, q)
                .into_iter()
                .map(|(n, _)| n)
                .collect()
        };
        // Everything, in the list's order.
        assert_eq!(r("").len(), cmds.len());
        assert_eq!(r("")[0], "/help");
        // The exact name first, then names that start with it.
        assert_eq!(r("mode"), vec!["/mode", "/model"]);
        assert_eq!(r("mo")[..2], ["/model", "/mode"]);
        // A namespace's part.
        assert_eq!(r("comp")[0], "/compact");
        assert_eq!(r("comp")[1], "/frontend:component");
        assert_eq!(r("compo")[0], "/frontend:component");
        // Aliases, named in the description.
        let q = rank_commands(&cmds, &al, "quit");
        assert_eq!(q[0], ("/exit".into(), "leave · also /quit".into()));
        // Fuzzy, then words of the description.
        assert_eq!(r("fcmp")[0], "/frontend:component");
        assert_eq!(r("summ"), vec!["/compact"]);
        assert_eq!(r("ship"), vec!["/deploy"]);
        assert!(r("zzz").is_empty());
    }

    #[test]
    fn hinted_commands_wait_for_their_words() {
        let mut e = Editor::new(&[("/deploy", "ship it"), ("/help", "commands")]);
        e.arg_hints = vec![("/deploy".into(), "<env>".into())];
        keys(&mut e, "/dep");
        // Enter completes it and waits, showing what it takes.
        assert!(keys(&mut e, "<enter>").is_empty());
        assert_eq!(e.buf, "/deploy ");
        assert_eq!(e.hint_view(&plain()).unwrap(), "  /deploy <env>");
        keys(&mut e, "staging");
        assert!(e.hint_view(&plain()).is_none());
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit("/deploy staging".into())]
        );
        // One without a hint runs at once.
        keys(&mut e, "/he");
        assert_eq!(
            keys(&mut e, "<enter>"),
            vec![Input::Submit("/help ".into())]
        );
    }

    #[test]
    fn mention_menu_recent_first() {
        let mut e = Editor::default();
        e.remember("look at @src/b.rs and @docs/");
        e.remember("then @README.md, please");
        assert_eq!(e.recent, vec!["README.md", "docs/", "src/b.rs"]);
        let files: Vec<String> = ["src/a.rs", "src/b.rs", "README.md", "docs/", "src/"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        e.files = Some(recent_first(files, &e.recent));
        e.extra = vec![("db:schema".into(), "MCP resource".into())];
        // Just `@`: the recent ones first, folders marked.
        keys(&mut e, "@");
        let m = e.menu.clone().unwrap();
        assert_eq!(
            m.items[..3],
            [
                ("@README.md".to_string(), String::new()),
                ("@docs/".to_string(), "folder".to_string()),
                ("@src/b.rs".to_string(), String::new())
            ]
        );
        assert!(
            m.items
                .contains(&("@db:schema".into(), "MCP resource".into()))
        );
        // A query still ranks by match; recency breaks ties.
        keys(&mut e, "<c-u>@rs");
        assert_eq!(names(&e)[..2], ["@src/b.rs", "@src/a.rs"]);
        keys(&mut e, "<c-u>@schema");
        assert_eq!(names(&e), vec!["@db:schema"]);
    }
}
