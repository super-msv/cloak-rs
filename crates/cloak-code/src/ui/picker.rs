//! The one picker component: whatever takes the editor's place to choose
//! something. The permission question (yes, yes and don't ask again for
//! a rule, no and tell it why), the lists of `/model`, `/mode`,
//! `/effort` and `/resume`, a line of text, a yes-or-no question, and
//! (through [`rows`] and [`wrap`]) the editor's `/` and argument menus.
//!
//! Each kind only keeps state and lays itself out: [`View`] gives the
//! rows, [`Picker`] takes keys until it's [`Step::Done`]. The session
//! draws any of them in the editor's place and feeds it keys with one
//! loop (`dialogs::pick`). The look is shared: one highlighted row with
//! a mark (`❯`, or `›` in the editor's menus), the rest indented, details
//! dim, a window of rows around the highlighted one.
//!
//! A new picker (a rewind list, a plan approval) implements [`View`] and
//! [`Picker`] and is shown with `dialogs::pick(ui, keys, it)`.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::text::{self, St};
use super::theme::Palette;
use crate::agent::Answer;
use crate::permissions::Scope;

/// What a key did to a picker.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<T> {
    /// Still choosing.
    Stay,
    /// Chosen.
    Done(T),
    /// Ctrl+C: the user wants out of the whole turn.
    Cancel,
}

/// Rows to draw, and where the cursor goes in them (none: hidden).
pub type Rows = (Vec<String>, Option<(usize, usize)>);

/// Something drawn in the editor's place.
pub trait View {
    /// Its rows, at most `width` columns, with at most `max` choices
    /// shown; and where the cursor goes.
    fn rows(&self, pal: &Palette, width: usize, max: usize) -> Rows;
}

/// A [`View`] that takes keys until something is chosen.
pub trait Picker: View {
    /// What it gives.
    type Out;
    /// One key.
    fn on_key(&mut self, k: &KeyEvent) -> Step<Self::Out>;
    /// Pasted text (ignored unless it has a field).
    fn on_paste(&mut self, _text: &str) {}
}

/// The next index, `delta` away, wrapping around `n`.
pub fn wrap(i: usize, n: usize, delta: isize) -> usize {
    if n == 0 {
        return 0;
    }
    (i as isize + delta).rem_euclid(n as isize) as usize
}

/// The first of at most `max` rows shown so that `sel` is in view.
pub fn window(sel: usize, n: usize, max: usize) -> usize {
    sel.saturating_sub(max.max(1) - 1)
        .min(n.saturating_sub(max))
}

/// One row of a picker.
#[derive(Clone, Debug, Default)]
pub struct Row {
    /// The choice, as it's shown (already padded).
    pub head: String,
    /// More, after two spaces: dim unless highlighted.
    pub detail: Option<String>,
    /// Last, as it is (a painted `✓`).
    pub suffix: String,
}

impl Row {
    /// A row showing `head`.
    pub fn new(head: impl Into<String>) -> Row {
        Row {
            head: head.into(),
            ..Row::default()
        }
    }

    /// With a detail.
    pub fn detail(mut self, d: impl Into<String>) -> Row {
        self.detail = Some(d.into());
        self
    }

    /// With a suffix.
    pub fn suffix(mut self, s: impl Into<String>) -> Row {
        self.suffix = s.into();
        self
    }

    fn line(&self, selected: bool, mark: &str, pal: &Palette) -> String {
        let tail = match &self.detail {
            Some(d) if selected => format!("  {d}"),
            Some(d) => format!("  {}", text::paint(d, St::dim(), pal)),
            None => String::new(),
        };
        if selected {
            let st = St::fg(pal.accent()).bold();
            format!(
                "  {} {}{tail}{}",
                text::paint(mark, st, pal),
                text::paint(&self.head, st, pal),
                self.suffix
            )
        } else {
            format!("    {}{tail}{}", self.head, self.suffix)
        }
    }
}

/// At most `max` of `rows` around the highlighted one (`sel`), that one
/// marked with `mark`.
pub fn rows(rows: &[Row], sel: usize, max: usize, mark: &str, pal: &Palette) -> Vec<String> {
    let first = window(sel, rows.len(), max);
    rows.iter()
        .enumerate()
        .skip(first)
        .take(max)
        .map(|(i, r)| r.line(i == sel, mark, pal))
        .collect()
}

/// The permission question.
///
/// For a tool call that may be allowed for good: yes; yes and don't ask
/// again (`a`: this session, `p`: this project, sealed in the vault,
/// `u`: you, in code.toml); no, and why. For a connection the egress
/// profile would refuse ([`Permission::for_host`]): once, this session
/// (`s`), always (`a`: added to the `code` egress profile), no. For the
/// exfiltration guard's question ([`Permission::for_guard`]): once, this
/// session for that host (`s` or `a`), no.
pub struct Permission {
    /// The rule "don't ask again" adds (empty: there's no such choice).
    pub rule: String,
    /// The host, for a connection question.
    pub host: Option<String>,
    /// The exfiltration guard asks (about `host`): it can't be allowed
    /// beyond the session.
    guard: bool,
    sel: usize,
    typing: Option<String>,
}

/// What a row of the permission question gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Choice {
    Yes,
    Always(Scope),
    No,
}

impl Permission {
    /// A question that may offer `rule`.
    pub fn new(rule: &str) -> Permission {
        Permission {
            rule: rule.to_string(),
            host: None,
            guard: false,
            sel: 0,
            typing: None,
        }
    }

    /// The exfiltration guard's question about sending to `host`.
    pub fn for_guard(host: &str) -> Permission {
        Permission {
            guard: true,
            ..Permission::for_host(host)
        }
    }

    /// The question about a connection to `host`.
    pub fn for_host(host: &str) -> Permission {
        Permission {
            host: Some(host.to_string()),
            ..Permission::new("")
        }
    }

    fn options(&self) -> Vec<(String, Choice)> {
        if let Some(h) = &self.host
            && self.guard
        {
            return vec![
                ("Yes, this once".into(), Choice::Yes),
                (
                    format!("Yes, and don't ask again this session for {h}"),
                    Choice::Always(Scope::Session),
                ),
                ("No".into(), Choice::No),
            ];
        }
        if let Some(h) = &self.host {
            return vec![
                ("Yes, this once".into(), Choice::Yes),
                (
                    format!("Yes, allow {h} for this session"),
                    Choice::Always(Scope::Session),
                ),
                (
                    format!("Yes, always: add {h} to the `code` egress profile"),
                    Choice::Always(Scope::User),
                ),
                ("No".into(), Choice::No),
            ];
        }
        let mut v = vec![("Yes".to_string(), Choice::Yes)];
        if !self.rule.is_empty() {
            let r = &self.rule;
            v.push((
                format!("Yes, allow {r} for this session"),
                Choice::Always(Scope::Session),
            ));
            v.push((
                format!("Yes, allow {r} in this project (sealed in the vault)"),
                Choice::Always(Scope::Project),
            ));
            v.push((
                format!("Yes, allow {r} everywhere (your code.toml)"),
                Choice::Always(Scope::User),
            ));
        }
        v.push(("No, and tell it what to do instead".into(), Choice::No));
        v
    }

    fn last(&self) -> usize {
        self.options().len() - 1
    }

    /// Whether `a` is an answer this question offers (no, with or without
    /// a reason, always is): an answer from elsewhere (a background
    /// session's manager) can't get more than the picker would.
    pub fn allows(&self, a: &Answer) -> bool {
        match a {
            Answer::Yes | Answer::No(_) => true,
            Answer::Always(s) => self.row(Choice::Always(*s)).is_some(),
        }
    }

    fn choose(&mut self, i: usize) -> Step<Answer> {
        self.sel = i;
        match self.options()[i].1 {
            Choice::Yes => Step::Done(Answer::Yes),
            Choice::Always(s) => Step::Done(Answer::Always(s)),
            Choice::No if self.host.is_some() => Step::Done(Answer::No(None)),
            Choice::No => {
                self.typing = Some(String::new());
                Step::Stay
            }
        }
    }

    /// The row giving `c`, if there's one.
    fn row(&self, c: Choice) -> Option<usize> {
        self.options().iter().position(|(_, x)| *x == c)
    }

    /// Whether it's reading the "why".
    pub fn typing(&self) -> bool {
        self.typing.is_some()
    }

    /// Pasted text (into the "why", on one line).
    pub fn paste(&mut self, t: &str) {
        if let Some(b) = &mut self.typing {
            b.push_str(&t.replace(['\r', '\n'], " "));
        }
    }

    /// One key.
    pub fn key(&mut self, k: &KeyEvent) -> Step<Answer> {
        if k.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            return Step::Cancel;
        }
        if let Some(buf) = &mut self.typing {
            match k.code {
                KeyCode::Enter => {
                    let t = buf.trim().to_string();
                    return Step::Done(Answer::No((!t.is_empty()).then_some(t)));
                }
                KeyCode::Esc => return Step::Done(Answer::No(None)),
                KeyCode::Backspace if ctrl || k.modifiers.contains(KeyModifiers::ALT) => {
                    let t = buf.trim_end();
                    let cut = t.rfind(' ').map_or(0, |i| i + 1);
                    buf.truncate(cut);
                }
                KeyCode::Char('w') | KeyCode::Char('h') if ctrl => {
                    let t = buf.trim_end();
                    let cut = t.rfind(' ').map_or(0, |i| i + 1);
                    buf.truncate(cut);
                }
                KeyCode::Char('u') if ctrl => buf.clear(),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !ctrl => buf.push(c),
                _ => {}
            }
            return Step::Stay;
        }
        let last = self.last();
        let host = self.host.is_some();
        let pick = |p: &mut Permission, c: Choice| match p.row(c) {
            Some(i) => p.choose(i),
            None => Step::Stay,
        };
        match k.code {
            KeyCode::Up | KeyCode::BackTab => self.sel = wrap(self.sel, last + 1, -1),
            KeyCode::Char('k') => self.sel = wrap(self.sel, last + 1, -1),
            KeyCode::Down | KeyCode::Tab => self.sel = wrap(self.sel, last + 1, 1),
            KeyCode::Char('j') => self.sel = wrap(self.sel, last + 1, 1),
            KeyCode::Char('y') | KeyCode::Char('Y') => return self.choose(0),
            KeyCode::Char('s') | KeyCode::Char('S') if host => {
                return pick(self, Choice::Always(Scope::Session));
            }
            KeyCode::Char('a') | KeyCode::Char('A') if host => {
                let scope = if self.guard {
                    Scope::Session
                } else {
                    Scope::User
                };
                return pick(self, Choice::Always(scope));
            }
            KeyCode::Char('a') | KeyCode::Char('A') => {
                return pick(self, Choice::Always(Scope::Session));
            }
            KeyCode::Char('p') | KeyCode::Char('P') if !host => {
                return pick(self, Choice::Always(Scope::Project));
            }
            KeyCode::Char('u') | KeyCode::Char('U') if !host => {
                return pick(self, Choice::Always(Scope::User));
            }
            KeyCode::Char('n') | KeyCode::Char('N') => return Step::Done(Answer::No(None)),
            KeyCode::Char(d @ '1'..='9') => {
                let i = d as usize - '1' as usize;
                if i <= last {
                    return self.choose(i);
                }
            }
            KeyCode::Enter => return self.choose(self.sel),
            KeyCode::Esc => return Step::Done(Answer::No(None)),
            _ => {}
        }
        Step::Stay
    }

    /// The choices (and the "why" field), and the cursor when typing.
    pub fn view(&self, pal: &Palette, width: usize) -> (Vec<String>, Option<(usize, usize)>) {
        let options: Vec<Row> = self
            .options()
            .iter()
            .enumerate()
            .map(|(i, (o, _))| {
                Row::new(text::truncate(
                    &format!("{}. {o}", i + 1),
                    width.saturating_sub(5),
                ))
            })
            .collect();
        let mut rows = rows(&options, self.sel, options.len(), "❯", pal);
        let mut cursor = None;
        if let Some(buf) = &self.typing {
            let room = width.saturating_sub(8).max(4);
            // Show the end of a long answer.
            let shown: String = {
                let w = text::width(buf);
                if w <= room {
                    buf.clone()
                } else {
                    let mut s = String::new();
                    let mut acc = 0;
                    for c in buf.chars().rev() {
                        acc += unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
                        if acc + 1 > room {
                            break;
                        }
                        s.insert(0, c);
                    }
                    format!("…{s}")
                }
            };
            let prompt = if buf.is_empty() {
                text::paint("what should it do instead? (enter to skip)", St::dim(), pal)
            } else {
                shown.clone()
            };
            rows.push(format!(
                "     {} {prompt}",
                text::paint("›", St::fg(pal.accent()), pal)
            ));
            cursor = Some((
                rows.len() - 1,
                7 + text::width(&shown) * usize::from(!buf.is_empty()),
            ));
            rows.push(text::paint(
                "     enter sends · esc says no without a reason",
                St::dim(),
                pal,
            ));
        } else {
            let keys = if self.guard {
                "     ↑↓ enter · y once · s this session · n no · esc no"
            } else if self.host.is_some() {
                "     ↑↓ enter · y once · s session · a always · n no · esc no"
            } else if self.rule.is_empty() {
                "     ↑↓ enter · y yes · n no · esc no"
            } else {
                "     ↑↓ enter · y yes · a session · p project · u you · n no · esc no"
            };
            rows.push(text::paint(keys, St::dim(), pal));
        }
        (rows, cursor)
    }
}

/// One choice in a list.
#[derive(Clone, Debug, Default)]
pub struct Item {
    /// Its name.
    pub label: String,
    /// More, dim, beside it.
    pub detail: String,
    /// Lines shown under the list while it's highlighted.
    pub preview: Vec<String>,
    /// It's the one in use now.
    pub current: bool,
    /// Shown in the warning colour (it loosens something: a direct route).
    pub warn: bool,
}

impl Item {
    /// A choice.
    pub fn new(label: impl Into<String>, detail: impl Into<String>) -> Item {
        Item {
            label: label.into(),
            detail: detail.into(),
            ..Item::default()
        }
    }
}

/// A list to choose from: arrows, numbers, or typing to filter.
pub struct List {
    /// Its title.
    pub title: String,
    /// The choices.
    pub items: Vec<Item>,
    /// The highlighted one (an index into `items`).
    pub sel: usize,
    filter: String,
}

impl List {
    /// A list, the current item highlighted.
    pub fn new(title: &str, items: Vec<Item>) -> List {
        let sel = items.iter().position(|i| i.current).unwrap_or(0);
        List {
            title: title.into(),
            items,
            sel,
            filter: String::new(),
        }
    }

    /// The items the filter leaves, in order.
    pub fn visible(&self) -> Vec<usize> {
        // Matching names first, then matching details.
        let f = self.filter.to_lowercase();
        let has = |s: &str| s.to_lowercase().contains(&f);
        let mut v: Vec<usize> = (0..self.items.len())
            .filter(|&i| f.is_empty() || has(&self.items[i].label))
            .collect();
        if !f.is_empty() {
            v.extend(
                (0..self.items.len())
                    .filter(|&i| !has(&self.items[i].label) && has(&self.items[i].detail)),
            );
        }
        v
    }

    fn fix_sel(&mut self) {
        let v = self.visible();
        if !v.contains(&self.sel) {
            self.sel = v.first().copied().unwrap_or(0);
        }
    }

    /// One key.
    pub fn key(&mut self, k: &KeyEvent) -> Step<usize> {
        if k.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let v = self.visible();
        let pos = v.iter().position(|&i| i == self.sel).unwrap_or(0);
        match k.code {
            KeyCode::Char('c') if ctrl => return Step::Cancel,
            KeyCode::Esc => {
                if self.filter.is_empty() {
                    return Step::Cancel;
                }
                self.filter.clear();
            }
            KeyCode::Up | KeyCode::BackTab if !v.is_empty() => self.sel = v[wrap(pos, v.len(), -1)],
            KeyCode::Char('p') if ctrl && !v.is_empty() => self.sel = v[wrap(pos, v.len(), -1)],
            KeyCode::Down | KeyCode::Tab if !v.is_empty() => self.sel = v[wrap(pos, v.len(), 1)],
            KeyCode::Char('n') if ctrl && !v.is_empty() => self.sel = v[wrap(pos, v.len(), 1)],
            KeyCode::Enter if !v.is_empty() => return Step::Done(self.sel),
            KeyCode::Char(d @ '1'..='9') if self.filter.is_empty() => {
                let i = d as usize - '1' as usize;
                if let Some(&ix) = v.get(i) {
                    return Step::Done(ix);
                }
            }
            KeyCode::Backspace => {
                self.filter.pop();
                self.fix_sel();
            }
            KeyCode::Char(c) if !ctrl => {
                self.filter.push(c);
                self.fix_sel();
            }
            _ => {}
        }
        Step::Stay
    }

    /// The list's rows: title, at most `max` choices around the
    /// highlighted one, its preview, and the keys.
    pub fn view(&self, pal: &Palette, width: usize, max: usize) -> Vec<String> {
        let mut rows = vec![format!(
            "  {}{}",
            text::bold(&self.title, pal),
            if self.filter.is_empty() {
                String::new()
            } else {
                format!(
                    "  {}",
                    text::paint(
                        &format!("filter: {}", self.filter),
                        St::fg(pal.accent()),
                        pal
                    )
                )
            }
        )];
        let v = self.visible();
        if v.is_empty() {
            rows.push(text::paint("    (nothing matches)", St::dim(), pal));
        }
        let pos = v.iter().position(|&i| i == self.sel).unwrap_or(0);
        let max = max.max(1);
        let label_w = v
            .iter()
            .map(|&i| text::width(&self.items[i].label))
            .max()
            .unwrap_or(0)
            .min(width / 2);
        let shown: Vec<Row> = v
            .iter()
            .enumerate()
            .map(|(n, &i)| {
                let it = &self.items[i];
                let num = if n < 9 && self.filter.is_empty() {
                    format!("{}.", n + 1)
                } else {
                    "  ".into()
                };
                let label = text::pad(&text::truncate(&it.label, label_w), label_w);
                let label = if it.warn {
                    text::paint(&label, St::fg(pal.warn()).bold(), pal)
                } else {
                    label
                };
                let now = if it.current { " ✓" } else { "" };
                let room = width.saturating_sub(label_w + 12);
                Row::new(format!("{num} {label}"))
                    .detail(text::truncate(&it.detail, room))
                    .suffix(text::paint(now, St::fg(pal.ok()), pal))
            })
            .collect();
        rows.extend(self::rows(&shown, pos, max, "❯", pal));
        if v.len() > max {
            rows.push(text::paint(
                &format!("    {} of {}", pos + 1, v.len()),
                St::dim(),
                pal,
            ));
        }
        if let Some(it) = self.items.get(self.sel)
            && !it.preview.is_empty()
            && !v.is_empty()
        {
            rows.push(String::new());
            for l in &it.preview {
                rows.push(format!(
                    "    {}",
                    text::truncate(l, width.saturating_sub(5))
                ));
            }
        }
        rows.push(text::paint(
            "    ↑↓ enter · 1-9 · type to filter · esc cancels",
            St::dim(),
            pal,
        ));
        rows
    }
}

/// One line of text to type (a model id).
pub struct TextField {
    /// What it asks.
    pub prompt: String,
    /// What's typed.
    pub buf: String,
    /// Show `•` for each character (a secret's value).
    pub mask: bool,
}

impl TextField {
    /// A field.
    pub fn new(prompt: &str) -> TextField {
        TextField {
            prompt: prompt.into(),
            buf: String::new(),
            mask: false,
        }
    }

    /// Pasted text, on one line.
    pub fn paste(&mut self, t: &str) {
        self.buf
            .push_str(t.trim().replace(['\r', '\n'], " ").as_str());
    }

    /// One key: enter gives the text (none if empty), esc cancels.
    pub fn key(&mut self, k: &KeyEvent) -> Step<Option<String>> {
        if k.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('c') if ctrl => return Step::Cancel,
            KeyCode::Esc => return Step::Cancel,
            KeyCode::Enter => {
                let t = self.buf.trim().to_string();
                return Step::Done((!t.is_empty()).then_some(t));
            }
            KeyCode::Char('u') if ctrl => self.buf.clear(),
            KeyCode::Backspace => {
                self.buf.pop();
            }
            KeyCode::Char(c) if !ctrl => self.buf.push(c),
            _ => {}
        }
        Step::Stay
    }

    /// Its rows, and the cursor.
    pub fn view(&self, pal: &Palette, width: usize) -> (Vec<String>, Option<(usize, usize)>) {
        let room = width.saturating_sub(6).max(4);
        let buf = if self.mask {
            "•".repeat(self.buf.chars().count())
        } else {
            self.buf.clone()
        };
        let shown = if text::width(&buf) > room {
            let skip = buf.chars().count().saturating_sub(room - 1);
            format!("…{}", buf.chars().skip(skip).collect::<String>())
        } else {
            buf.clone()
        };
        let rows = vec![
            format!("  {}", text::bold(&self.prompt, pal)),
            format!("  {} {shown}", text::paint("›", St::fg(pal.accent()), pal)),
            text::paint("    enter to use it · esc cancels", St::dim(), pal),
        ];
        let col = 4 + text::width(&shown);
        (rows, Some((1, col)))
    }
}

/// A yes-or-no question.
pub struct Confirm {
    /// The question, one or more lines.
    pub lines: Vec<String>,
}

impl Confirm {
    /// One key: enter or `y` says yes, esc or `n` no.
    pub fn key(&self, k: &KeyEvent) -> Step<bool> {
        if k.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('c') if ctrl => Step::Cancel,
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => Step::Done(true),
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => Step::Done(false),
            _ => Step::Stay,
        }
    }

    /// Its rows.
    pub fn view(&self, pal: &Palette, width: usize) -> Vec<String> {
        let mut rows: Vec<String> = Vec::new();
        for l in &self.lines {
            rows.extend(text::wrap(
                &[text::Span::plain(l.clone())],
                width.saturating_sub(2),
                &[text::Span::plain("  ")],
                &[text::Span::plain("  ")],
                pal,
            ));
        }
        rows.push(format!(
            "  {} yes · {} no",
            text::paint("enter", St::fg(pal.accent()).bold(), pal),
            text::paint("esc", St::fg(pal.accent()).bold(), pal)
        ));
        rows
    }
}

impl View for Permission {
    fn rows(&self, pal: &Palette, width: usize, _max: usize) -> Rows {
        self.view(pal, width)
    }
}

impl Picker for Permission {
    type Out = Answer;
    fn on_key(&mut self, k: &KeyEvent) -> Step<Answer> {
        self.key(k)
    }
    fn on_paste(&mut self, text: &str) {
        self.paste(text);
    }
}

impl View for List {
    fn rows(&self, pal: &Palette, width: usize, max: usize) -> Rows {
        (self.view(pal, width, max), None)
    }
}

impl Picker for List {
    type Out = usize;
    fn on_key(&mut self, k: &KeyEvent) -> Step<usize> {
        self.key(k)
    }
}

impl View for TextField {
    fn rows(&self, pal: &Palette, width: usize, _max: usize) -> Rows {
        self.view(pal, width)
    }
}

impl Picker for TextField {
    type Out = Option<String>;
    fn on_key(&mut self, k: &KeyEvent) -> Step<Option<String>> {
        self.key(k)
    }
    fn on_paste(&mut self, text: &str) {
        self.paste(text);
    }
}

impl View for Confirm {
    fn rows(&self, pal: &Palette, width: usize, _max: usize) -> Rows {
        (self.view(pal, width), None)
    }
}

impl Picker for Confirm {
    type Out = bool;
    fn on_key(&mut self, k: &KeyEvent) -> Step<bool> {
        self.key(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn k(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    #[test]
    fn permission_keys() {
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(p.key(&k(KeyCode::Char('y'))), Step::Done(Answer::Yes));
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(
            p.key(&k(KeyCode::Char('2'))),
            Step::Done(Answer::Always(Scope::Session))
        );
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(
            p.key(&k(KeyCode::Char('a'))),
            Step::Done(Answer::Always(Scope::Session))
        );
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(
            p.key(&k(KeyCode::Char('p'))),
            Step::Done(Answer::Always(Scope::Project))
        );
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(
            p.key(&k(KeyCode::Char('u'))),
            Step::Done(Answer::Always(Scope::User))
        );
        let mut p = Permission::new("");
        assert_eq!(p.key(&k(KeyCode::Char('p'))), Step::Stay);
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(p.key(&k(KeyCode::Char('n'))), Step::Done(Answer::No(None)));
        let mut p = Permission::new("shell(cargo build*)");
        assert_eq!(p.key(&k(KeyCode::Esc)), Step::Done(Answer::No(None)));
        let mut p = Permission::new("");
        assert_eq!(p.key(&k(KeyCode::Char('a'))), Step::Stay);
        assert_eq!(
            p.key(&KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Step::Cancel
        );
        // Arrows wrap; enter takes the highlighted one.
        let mut p = Permission::new("edit(src/**)");
        p.key(&k(KeyCode::Up));
        p.key(&k(KeyCode::Up));
        assert_eq!(
            p.key(&k(KeyCode::Enter)),
            Step::Done(Answer::Always(Scope::User))
        );
    }

    #[test]
    fn the_guards_question() {
        // Once, or this host for the session: never anything kept longer.
        let p = Permission::for_guard("huggingface.co");
        let (rows, _) = p.view(&plain(), 80);
        assert_eq!(
            rows,
            vec![
                "  ❯ 1. Yes, this once",
                "    2. Yes, and don't ask again this session for huggingface.co",
                "    3. No",
                "     ↑↓ enter · y once · s this session · n no · esc no",
            ]
        );
        for c in ['s', 'a', '2'] {
            let mut p = Permission::for_guard("huggingface.co");
            assert_eq!(
                p.key(&k(KeyCode::Char(c))),
                Step::Done(Answer::Always(Scope::Session))
            );
        }
        let mut p = Permission::for_guard("huggingface.co");
        assert_eq!(p.key(&k(KeyCode::Char('3'))), Step::Done(Answer::No(None)));
        let mut p = Permission::for_guard("huggingface.co");
        assert_eq!(p.key(&k(KeyCode::Char('u'))), Step::Stay);
    }

    #[test]
    fn connection_question() {
        let p = Permission::for_host("crates.io");
        let (rows, _) = p.view(&plain(), 80);
        assert_eq!(
            rows,
            vec![
                "  ❯ 1. Yes, this once",
                "    2. Yes, allow crates.io for this session",
                "    3. Yes, always: add crates.io to the `code` egress profile",
                "    4. No",
                "     ↑↓ enter · y once · s session · a always · n no · esc no",
            ]
        );
        let mut p = Permission::for_host("crates.io");
        assert_eq!(
            p.key(&k(KeyCode::Char('s'))),
            Step::Done(Answer::Always(Scope::Session))
        );
        let mut p = Permission::for_host("crates.io");
        assert_eq!(
            p.key(&k(KeyCode::Char('a'))),
            Step::Done(Answer::Always(Scope::User))
        );
        let mut p = Permission::for_host("crates.io");
        assert_eq!(p.key(&k(KeyCode::Char('4'))), Step::Done(Answer::No(None)));
        let mut p = Permission::for_host("crates.io");
        assert_eq!(p.key(&k(KeyCode::Char('p'))), Step::Stay);
    }

    #[test]
    fn no_and_tell_it_why() {
        let mut p = Permission::new("shell(rm*)");
        assert_eq!(p.key(&k(KeyCode::Char('5'))), Step::Stay);
        assert!(p.typing());
        for c in "use trash".chars() {
            p.key(&k(KeyCode::Char(c)));
        }
        p.paste(" in\nstead");
        let (rows, cur) = p.view(&plain(), 60);
        assert_eq!(
            rows,
            vec![
                "    1. Yes",
                "    2. Yes, allow shell(rm*) for this session",
                "    3. Yes, allow shell(rm*) in this project (sealed in th…",
                "    4. Yes, allow shell(rm*) everywhere (your code.toml)",
                "  ❯ 5. No, and tell it what to do instead",
                "     › use trash in stead",
                "     enter sends · esc says no without a reason",
            ]
        );
        assert_eq!(cur, Some((5, 7 + 18)));
        assert_eq!(
            p.key(&k(KeyCode::Enter)),
            Step::Done(Answer::No(Some("use trash in stead".into())))
        );
        // An empty reason is no reason.
        let mut p = Permission::new("");
        p.key(&k(KeyCode::Down));
        p.key(&k(KeyCode::Enter));
        assert_eq!(p.key(&k(KeyCode::Enter)), Step::Done(Answer::No(None)));
    }

    #[test]
    fn permission_view() {
        let p = Permission::new("edit(src/**)");
        let (rows, cur) = p.view(&plain(), 80);
        assert_eq!(
            rows,
            vec![
                "  ❯ 1. Yes",
                "    2. Yes, allow edit(src/**) for this session",
                "    3. Yes, allow edit(src/**) in this project (sealed in the vault)",
                "    4. Yes, allow edit(src/**) everywhere (your code.toml)",
                "    5. No, and tell it what to do instead",
                "     ↑↓ enter · y yes · a session · p project · u you · n no · esc no",
            ]
        );
        assert_eq!(cur, None);
        // Narrow: cut, never wrapped.
        let (rows, _) = p.view(&plain(), 30);
        assert!(rows[..3].iter().all(|r| text::width(r) <= 30), "{rows:?}");
    }

    #[test]
    fn lists() {
        let mut items = vec![
            Item::new("ask", "edits and commands ask"),
            Item::new("accept edits", "edits run"),
            Item::new("auto", "almost everything runs"),
        ];
        items[1].current = true;
        items[2].preview = vec!["careful".into()];
        let mut l = List::new("Mode", items);
        assert_eq!(l.sel, 1);
        assert_eq!(l.key(&k(KeyCode::Down)), Step::Stay);
        assert_eq!(
            l.view(&plain(), 60, 10),
            vec![
                "  Mode",
                "    1. ask           edits and commands ask",
                "    2. accept edits  edits run ✓",
                "  ❯ 3. auto          almost everything runs",
                "",
                "    careful",
                "    ↑↓ enter · 1-9 · type to filter · esc cancels",
            ]
        );
        assert_eq!(l.key(&k(KeyCode::Enter)), Step::Done(2));
        assert_eq!(l.key(&k(KeyCode::Char('1'))), Step::Done(0));
        // Typing filters; esc clears the filter, then cancels.
        for c in "run".chars() {
            l.key(&k(KeyCode::Char(c)));
        }
        assert_eq!(l.visible(), vec![1, 2]);
        l.key(&k(KeyCode::Up));
        assert_eq!(l.sel, 1);
        l.key(&k(KeyCode::Char('s')));
        assert_eq!(l.visible(), vec![2]);
        assert_eq!(l.sel, 2);
        assert_eq!(l.key(&k(KeyCode::Esc)), Step::Stay);
        assert_eq!(l.visible().len(), 3);
        assert_eq!(l.key(&k(KeyCode::Esc)), Step::Cancel);
    }

    #[test]
    fn text_and_confirm() {
        let mut t = TextField::new("Model id");
        for c in "claude-x".chars() {
            t.key(&k(KeyCode::Char(c)));
        }
        let (rows, cur) = t.view(&plain(), 40);
        assert_eq!(rows[1], "  › claude-x");
        assert_eq!(cur, Some((1, 12)));
        assert_eq!(
            t.key(&k(KeyCode::Enter)),
            Step::Done(Some("claude-x".into()))
        );
        assert_eq!(
            TextField::new("x").key(&k(KeyCode::Enter)),
            Step::Done(None)
        );
        assert_eq!(TextField::new("x").key(&k(KeyCode::Esc)), Step::Cancel);
        let c = Confirm {
            lines: vec!["Start a new one?".into()],
        };
        assert_eq!(
            c.view(&plain(), 40),
            vec!["  Start a new one?", "  enter yes · esc no"]
        );
        assert_eq!(c.key(&k(KeyCode::Enter)), Step::Done(true));
        assert_eq!(c.key(&k(KeyCode::Char('y'))), Step::Done(true));
        assert_eq!(c.key(&k(KeyCode::Esc)), Step::Done(false));
        assert_eq!(c.key(&k(KeyCode::Char('x'))), Step::Stay);
    }

    #[test]
    fn shared_rows_and_wrapping() {
        assert_eq!(wrap(0, 3, -1), 2);
        assert_eq!(wrap(2, 3, 1), 0);
        assert_eq!(wrap(0, 0, 1), 0);
        assert_eq!(window(0, 20, 5), 0);
        assert_eq!(window(7, 20, 5), 3);
        assert_eq!(window(19, 20, 5), 15);
        let r = vec![
            Row::new("one").detail("first"),
            Row::new("two").detail("second"),
            Row::new("three"),
        ];
        assert_eq!(
            rows(&r, 1, 2, "›", &plain()),
            vec!["    one  first", "  › two  second"]
        );
        assert_eq!(
            rows(&r, 2, 2, "❯", &plain()),
            vec!["    two  second", "  ❯ three"]
        );
    }

    /// Feeds keys to any picker until it's done, as the session does.
    fn drive<P: Picker>(p: &mut P, keys: &[KeyEvent]) -> Option<Step<P::Out>> {
        for key in keys {
            match p.on_key(key) {
                Step::Stay => {}
                s => return Some(s),
            }
        }
        None
    }

    #[test]
    fn one_interface_for_all() {
        let mut l = List::new("x", vec![Item::new("a", ""), Item::new("b", "")]);
        assert_eq!(
            drive(&mut l, &[k(KeyCode::Down), k(KeyCode::Enter)]),
            Some(Step::Done(1))
        );
        let mut t = TextField::new("x");
        t.on_paste("abc\n");
        assert_eq!(
            drive(&mut t, &[k(KeyCode::Enter)]),
            Some(Step::Done(Some("abc".into())))
        );
        let mut c = Confirm { lines: vec![] };
        assert_eq!(
            drive(&mut c, &[k(KeyCode::Char('n'))]),
            Some(Step::Done(false))
        );
        let mut p = Permission::new("");
        let keys = [
            k(KeyCode::Down),
            k(KeyCode::Enter),
            k(KeyCode::Char('x')),
            k(KeyCode::Enter),
        ];
        assert_eq!(
            drive(&mut p, &keys),
            Some(Step::Done(Answer::No(Some("x".into()))))
        );
        // Through the trait, the same rows as the kind's own.
        let (r, _) = View::rows(&l, &plain(), 40, 5);
        assert_eq!(r, l.view(&plain(), 40, 5));
    }
}
