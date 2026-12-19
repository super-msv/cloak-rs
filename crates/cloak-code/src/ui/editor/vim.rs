//! Vim mode for the prompt (`/vim`, or `editor_mode = "vim"` in
//! code.toml): normal, insert and visual (`v`, `V`) modes, the common
//! motions (`h j k l w b e W B E 0 ^ $ gg G f F t T ; ,`), the operators
//! `d c y` with motions, doubled (`dd`) or text objects (`iw aw i" a( ...`),
//! `x X s S D C Y p P r J ~ u ctrl+r`, counts (`3dw`, `d2w`), dot-repeat,
//! and registers (`"a`–`"z`, `"A` appends, `"0` the last yank, `"_` drops).
//! Registers are kept in memory only: nothing goes to the system's
//! clipboard or to disk.
//!
//! The editor's own keys still work where vim has none: enter sends (in
//! any mode), ↑/↓ walk the history, ctrl+ keys bound in the keymap do what
//! they do, and esc in normal mode with nothing pending is the editor's
//! esc (twice clears, or rewinds). Each prompt starts in insert mode.

use std::collections::HashMap;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::{Editor, Input, Op, next_boundary, prev_boundary};

/// Vim's mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Typing.
    #[default]
    Insert,
    /// Moving and operating.
    Normal,
    /// Selecting: by character, or whole lines (`V`).
    Visual {
        /// `V`: whole lines.
        lines: bool,
    },
}

impl Mode {
    /// `INSERT`, `NORMAL`, `VISUAL`, `VISUAL LINE`: as the status line
    /// says it.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Insert => "INSERT",
            Mode::Normal => "NORMAL",
            Mode::Visual { lines: false } => "VISUAL",
            Mode::Visual { lines: true } => "VISUAL LINE",
        }
    }
}

/// A register's text, and whether it holds whole lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Reg {
    text: String,
    lines: bool,
}

/// What a command is waiting for.
#[derive(Clone, Debug, Default)]
struct Pending {
    /// The count typed so far (before the operator).
    count: Option<usize>,
    /// The count after the operator (`d2w`).
    count2: Option<usize>,
    /// `"x`: the register named.
    reg: Option<char>,
    /// `"` typed: the register's name comes next.
    want_reg: bool,
    /// An operator (`d`, `c`, `y`) waiting for its motion.
    op: Option<char>,
    /// `g` typed.
    g: bool,
    /// `f`, `F`, `t` or `T` typed: the character comes next.
    find: Option<char>,
    /// `r` typed: the replacement comes next.
    replace: bool,
    /// `i` or `a` after an operator (or in visual mode): the object comes
    /// next.
    object: Option<char>,
}

impl Pending {
    fn empty(&self) -> bool {
        self.count.is_none()
            && self.count2.is_none()
            && self.reg.is_none()
            && !self.want_reg
            && self.op.is_none()
            && !self.g
            && self.find.is_none()
            && !self.replace
            && self.object.is_none()
    }

    /// The whole count (`2d3w` is 6), at least 1.
    fn times(&self) -> usize {
        self.count.unwrap_or(1) * self.count2.unwrap_or(1)
    }
}

/// Where a motion goes.
#[derive(Clone, Copy, Debug)]
struct Motion {
    to: usize,
    /// The character under `to` is part of the range (`e`, `f`, `$`).
    inclusive: bool,
    /// Whole lines (`j`, `k`, `G`, `gg`).
    lines: bool,
}

/// Vim's state, kept with the editor.
#[derive(Clone, Debug, Default)]
pub struct Vim {
    /// The mode.
    pub mode: Mode,
    pending: Pending,
    /// Where visual mode started.
    anchor: usize,
    regs: HashMap<char, Reg>,
    /// The keys of the change being made (for `.`).
    rec: Vec<KeyEvent>,
    /// The last change's keys.
    last: Vec<KeyEvent>,
    /// The change being recorded goes on through insert mode.
    recording: bool,
    replaying: bool,
    /// The last `f`/`t` (for `;` and `,`).
    last_find: Option<(char, char)>,
    /// Texts undone, for ctrl+r.
    redo: Vec<(String, usize)>,
    /// Where the insert started and how many times to type it (`3ix`).
    insert_at: usize,
    insert_times: usize,
}

/// Character classes for word motions: blank, word, punctuation (or for
/// `W`: blank or not).
fn class(c: char, big: bool) -> u8 {
    if c.is_whitespace() {
        0
    } else if big || c.is_alphanumeric() || c == '_' {
        1
    } else {
        2
    }
}

fn line_start(s: &str, i: usize) -> usize {
    s[..i].rfind('\n').map_or(0, |p| p + 1)
}

fn line_end(s: &str, i: usize) -> usize {
    s[i..].find('\n').map_or(s.len(), |p| i + p)
}

fn char_at(s: &str, i: usize) -> Option<char> {
    s[i..].chars().next()
}

/// The last character's start on the line holding `i` (the line's start
/// when it's empty).
fn last_on_line(s: &str, i: usize) -> usize {
    let (a, b) = (line_start(s, i), line_end(s, i));
    if a == b { a } else { prev_boundary(s, b) }
}

/// `w`/`W` from `i`: the next word's start.
fn word_fwd(s: &str, i: usize, big: bool) -> usize {
    let mut p = i;
    if let Some(c) = char_at(s, p) {
        let k = class(c, big);
        if k != 0 {
            while let Some(c) = char_at(s, p) {
                if class(c, big) != k {
                    break;
                }
                p = next_boundary(s, p);
            }
        }
    }
    while let Some(c) = char_at(s, p) {
        if !c.is_whitespace() {
            break;
        }
        p = next_boundary(s, p);
    }
    p
}

/// `e`/`E` from `i`: the end of this word or the next.
fn word_end(s: &str, i: usize, big: bool) -> usize {
    let mut p = next_boundary(s, i);
    while let Some(c) = char_at(s, p) {
        if !c.is_whitespace() {
            break;
        }
        p = next_boundary(s, p);
    }
    let Some(c) = char_at(s, p) else {
        return prev_boundary(s, s.len());
    };
    let k = class(c, big);
    loop {
        let n = next_boundary(s, p);
        match char_at(s, n) {
            Some(c) if class(c, big) == k => p = n,
            _ => return p,
        }
    }
}

/// `b`/`B` from `i`: this word's start, or the one before.
fn word_back(s: &str, i: usize, big: bool) -> usize {
    let mut p = i;
    while p > 0 {
        let q = prev_boundary(s, p);
        if !char_at(s, q).is_some_and(char::is_whitespace) {
            break;
        }
        p = q;
    }
    if p == 0 {
        return 0;
    }
    p = prev_boundary(s, p);
    let k = char_at(s, p).map_or(0, |c| class(c, big));
    while p > 0 {
        let q = prev_boundary(s, p);
        if char_at(s, q).map_or(0, |c| class(c, big)) != k {
            break;
        }
        p = q;
    }
    p
}

/// The start of the first non-blank character on the line holding `i`.
fn first_non_blank(s: &str, i: usize) -> usize {
    let (a, b) = (line_start(s, i), line_end(s, i));
    s[a..b]
        .char_indices()
        .find(|(_, c)| !c.is_whitespace())
        .map_or(b, |(p, _)| a + p)
}

/// The column (in characters) of `i` on its line.
fn column(s: &str, i: usize) -> usize {
    s[line_start(s, i)..i].chars().count()
}

/// The position at `col` characters into the line starting at `a` (its
/// last character when the line is shorter).
fn at_column(s: &str, a: usize, col: usize) -> usize {
    let b = line_end(s, a);
    let mut p = a;
    for _ in 0..col {
        let n = next_boundary(s, p);
        if n >= b {
            break;
        }
        p = n;
    }
    p.min(b)
}

/// `f`/`F`/`t`/`T` `c` from `i`, `n` times, on this line.
fn find(s: &str, i: usize, kind: char, c: char, n: usize) -> Option<usize> {
    let (a, b) = (line_start(s, i), line_end(s, i));
    let mut at = i;
    if kind == 'f' || kind == 't' {
        let mut from = next_boundary(s, i).min(b);
        for _ in 0..n {
            at = from + s[from..b].find(c)?;
            from = next_boundary(s, at).min(b);
        }
        Some(if kind == 't' {
            prev_boundary(s, at)
        } else {
            at
        })
    } else {
        for _ in 0..n {
            at = a + s[a..at].rfind(c)?;
        }
        Some(if kind == 'T' {
            next_boundary(s, at)
        } else {
            at
        })
    }
}

/// A text object around `i`: `iw aw iW aW` and the pairs (`i" a' i( a{
/// ib aB i[ a<`...). The range, end exclusive.
fn object(s: &str, i: usize, around: bool, what: char) -> Option<(usize, usize)> {
    match what {
        'w' | 'W' => {
            let big = what == 'W';
            let (a, b) = (line_start(s, i), line_end(s, i));
            let c = char_at(s, i).filter(|_| i < b)?;
            let k = class(c, big);
            let mut start = i;
            while start > a {
                let q = prev_boundary(s, start);
                if char_at(s, q).map(|c| class(c, big)) != Some(k) {
                    break;
                }
                start = q;
            }
            let mut end = i;
            while end < b && char_at(s, end).map(|c| class(c, big)) == Some(k) {
                end = next_boundary(s, end);
            }
            if around {
                // The blanks after it, or else the ones before.
                let mut e = end;
                while e < b && char_at(s, e).is_some_and(char::is_whitespace) {
                    e = next_boundary(s, e);
                }
                if e > end {
                    end = e;
                } else {
                    while start > a {
                        let q = prev_boundary(s, start);
                        if !char_at(s, q).is_some_and(char::is_whitespace) {
                            break;
                        }
                        start = q;
                    }
                }
            }
            Some((start, end))
        }
        '"' | '\'' | '`' => {
            let (a, b) = (line_start(s, i), line_end(s, i));
            let line = &s[a..b];
            let quotes: Vec<usize> = line
                .char_indices()
                .filter(|(_, c)| *c == what)
                .map(|(p, _)| a + p)
                .collect();
            // The pair around the cursor, or the first one after it.
            let pair = quotes
                .chunks(2)
                .filter(|p| p.len() == 2)
                .find(|p| p[1] >= i)
                .map(|p| (p[0], p[1]))?;
            let (open, close) = pair;
            if around {
                Some((open, close + what.len_utf8()))
            } else {
                Some((open + what.len_utf8(), close))
            }
        }
        _ => {
            let (open, close) = match what {
                '(' | ')' | 'b' => ('(', ')'),
                '[' | ']' => ('[', ']'),
                '{' | '}' | 'B' => ('{', '}'),
                '<' | '>' => ('<', '>'),
                _ => return None,
            };
            // Back to the unmatched opening, forward to its closing.
            let mut depth = 0i32;
            let mut o = None;
            let mut p = if char_at(s, i) == Some(open) {
                next_boundary(s, i)
            } else {
                i
            };
            while p > 0 {
                p = prev_boundary(s, p);
                match char_at(s, p) {
                    Some(c) if c == close && p != i => depth += 1,
                    Some(c) if c == open => {
                        if depth == 0 {
                            o = Some(p);
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            let o = o?;
            let mut depth = 0i32;
            let mut p = next_boundary(s, o);
            while p < s.len() {
                match char_at(s, p) {
                    Some(c) if c == open => depth += 1,
                    Some(c) if c == close => {
                        if depth == 0 {
                            return Some(if around {
                                (o, p + close.len_utf8())
                            } else {
                                (o + open.len_utf8(), p)
                            });
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
                p = next_boundary(s, p);
            }
            None
        }
    }
}

/// The lines from the one holding `a` to the one holding `b`: their
/// range with a newline (the one after, or before for the last line),
/// and the text without it.
fn line_range(s: &str, a: usize, b: usize) -> ((usize, usize), String) {
    let (a, b) = (a.min(b), a.max(b));
    let start = line_start(s, a);
    let end = line_end(s, b);
    let text = s[start..end].to_string();
    if end < s.len() {
        ((start, end + 1), text)
    } else if start > 0 {
        ((start - 1, end), text)
    } else {
        ((start, end), text)
    }
}

fn plain(k: &KeyEvent) -> Option<char> {
    match k.code {
        KeyCode::Char(c)
            if !k.modifiers.contains(KeyModifiers::CONTROL)
                && !k.modifiers.contains(KeyModifiers::ALT) =>
        {
            Some(c)
        }
        _ => None,
    }
}

impl Vim {
    /// Vim mode, starting in insert mode.
    pub fn new() -> Vim {
        Vim::default()
    }

    /// What a register holds (for tests and `/vim`).
    pub fn register(&self, name: char) -> Option<&str> {
        self.regs.get(&name).map(|r| r.text.as_str())
    }

    /// Back to insert mode for a new prompt (registers stay).
    pub fn reset(&mut self) {
        self.mode = Mode::Insert;
        self.pending = Pending::default();
        self.recording = false;
        self.rec.clear();
    }

    /// The selection in visual mode: its range, end exclusive.
    pub fn selection(&self, ed: &Editor) -> Option<(usize, usize)> {
        let Mode::Visual { lines } = self.mode else {
            return None;
        };
        let s = &ed.buf;
        let (a, b) = (self.anchor.min(ed.cursor), self.anchor.max(ed.cursor));
        if lines {
            Some((line_start(s, a), line_end(s, b)))
        } else {
            Some((a.min(s.len()), next_boundary(s, b.min(s.len()))))
        }
    }

    /// One key. None: not vim's, the editor handles it as it would
    /// without vim.
    pub(super) fn key(&mut self, ed: &mut Editor, k: &KeyEvent) -> Option<Input> {
        let out = self.step(ed, k);
        if out.is_some() && self.mode != Mode::Insert {
            clamp(ed);
        }
        out
    }

    fn step(&mut self, ed: &mut Editor, k: &KeyEvent) -> Option<Input> {
        if self.mode == Mode::Insert {
            if k.code == KeyCode::Esc {
                self.leave_insert(ed);
                return Some(Input::Edit);
            }
            if self.recording && !self.replaying {
                self.rec.push(*k);
            }
            return None;
        }
        // A key that isn't vim's.
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('r') && self.pending.empty() {
            self.redo(ed);
            return Some(Input::Edit);
        }
        if k.code == KeyCode::Esc {
            if !self.pending.empty() {
                self.pending = Pending::default();
                self.rec.clear();
                return Some(Input::Edit);
            }
            if let Mode::Visual { .. } = self.mode {
                self.mode = Mode::Normal;
                return Some(Input::Edit);
            }
            return None;
        }
        let c = match k.code {
            KeyCode::Left => 'h',
            KeyCode::Right => 'l',
            KeyCode::Home => '0',
            KeyCode::End => '$',
            KeyCode::Delete if self.mode == Mode::Normal => 'x',
            KeyCode::Backspace if self.pending.empty() => 'h',
            _ => plain(k)?,
        };
        if !self.replaying {
            if self.pending.empty() {
                self.rec.clear();
            }
            self.rec.push(*k);
        }
        self.char(ed, c);
        Some(Input::Edit)
    }

    fn leave_insert(&mut self, ed: &mut Editor) {
        // `3ix<esc>` types it three times.
        if self.insert_times > 1 && ed.cursor >= self.insert_at {
            let typed = ed.buf[self.insert_at..ed.cursor].to_string();
            for _ in 1..self.insert_times {
                ed.buf.insert_str(ed.cursor, &typed);
                ed.cursor += typed.len();
            }
        }
        self.insert_times = 1;
        self.mode = Mode::Normal;
        if ed.cursor > line_start(&ed.buf, ed.cursor) {
            ed.cursor = prev_boundary(&ed.buf, ed.cursor);
        }
        if self.recording && !self.replaying {
            self.rec
                .push(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
            self.last = std::mem::take(&mut self.rec);
        }
        self.recording = false;
        ed.op = Op::Other;
    }

    /// The change just made is the one `.` repeats (unless it goes on
    /// into insert mode, which ends it).
    fn changed(&mut self, into_insert: bool) {
        if self.replaying {
            return;
        }
        if into_insert {
            self.recording = true;
        } else {
            self.last = std::mem::take(&mut self.rec);
        }
    }

    fn char(&mut self, ed: &mut Editor, c: char) {
        let p = &mut self.pending;
        if p.want_reg {
            p.want_reg = false;
            p.reg = Some(c);
            return;
        }
        if p.replace {
            let n = p.times();
            self.pending = Pending::default();
            self.replace_chars(ed, c, n);
            return;
        }
        if let Some(kind) = p.find.take() {
            let n = p.times();
            self.last_find = Some((kind, c));
            if let Some(to) = find(&ed.buf, ed.cursor, kind, c, n) {
                self.motion(
                    ed,
                    Motion {
                        to,
                        inclusive: true,
                        lines: false,
                    },
                );
            } else {
                self.abort();
            }
            return;
        }
        if let Some(io) = p.object.take() {
            self.object(ed, io == 'a', c);
            return;
        }
        if p.g {
            p.g = false;
            if c == 'g' {
                let to = match p.count {
                    Some(n) => nth_line(&ed.buf, n),
                    None => 0,
                };
                let to = first_non_blank(&ed.buf, to);
                self.motion(
                    ed,
                    Motion {
                        to,
                        inclusive: false,
                        lines: true,
                    },
                );
            } else {
                self.abort();
            }
            return;
        }
        // Counts.
        if c.is_ascii_digit() && (c != '0' || p.count.is_some() || p.count2.is_some()) {
            let d = c as usize - '0' as usize;
            let slot = if p.op.is_some() {
                &mut p.count2
            } else {
                &mut p.count
            };
            *slot = Some(
                slot.unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(d)
                    .min(9999),
            );
            return;
        }
        if c == '"' && p.op.is_none() {
            p.want_reg = true;
            return;
        }
        let visual = matches!(self.mode, Mode::Visual { .. });
        if let Some(op) = p.op {
            if c == op {
                // `dd`, `cc`, `yy`: whole lines.
                let n = p.times();
                let s = &ed.buf;
                let mut end = ed.cursor;
                for _ in 1..n {
                    let e = line_end(s, end);
                    if e >= s.len() {
                        break;
                    }
                    end = e + 1;
                }
                self.motion(
                    ed,
                    Motion {
                        to: end,
                        inclusive: false,
                        lines: true,
                    },
                );
                return;
            }
            if c == 'i' || c == 'a' {
                p.object = Some(c);
                return;
            }
        } else if visual && (c == 'i' || c == 'a') {
            p.object = Some(c);
            return;
        }
        if let Some(m) = self.motion_for(ed, c) {
            self.motion(ed, m);
            return;
        }
        if self.pending.find.is_some() || self.pending.g {
            return;
        }
        if self.pending.op.is_some() {
            self.abort();
            return;
        }
        if visual {
            self.visual_command(ed, c);
        } else {
            self.command(ed, c);
        }
    }

    fn abort(&mut self) {
        self.pending = Pending::default();
        self.rec.clear();
    }

    /// A motion key's motion (None: not a motion, or one waiting for its
    /// character).
    fn motion_for(&mut self, ed: &Editor, c: char) -> Option<Motion> {
        let s = &ed.buf;
        let i = ed.cursor;
        let n = self.pending.times();
        let op = self.pending.op;
        let ch = |to| Motion {
            to,
            inclusive: false,
            lines: false,
        };
        let m = match c {
            'h' => {
                let a = line_start(s, i);
                let mut p = i;
                for _ in 0..n {
                    if p > a {
                        p = prev_boundary(s, p);
                    }
                }
                ch(p)
            }
            'l' | ' ' => {
                let b = line_end(s, i);
                let mut p = i;
                for _ in 0..n {
                    if p < b {
                        p = next_boundary(s, p);
                    }
                }
                // Moving, it stops on the last character.
                if op.is_none() && p >= b {
                    p = last_on_line(s, i).max(i);
                }
                ch(p)
            }
            '0' => ch(line_start(s, i)),
            '^' => ch(first_non_blank(s, i)),
            '$' => {
                let mut p = i;
                for _ in 1..n {
                    let e = line_end(s, p);
                    if e < s.len() {
                        p = e + 1;
                    }
                }
                Motion {
                    to: last_on_line(s, p),
                    inclusive: line_end(s, p) > line_start(s, p),
                    lines: false,
                }
            }
            'w' | 'W' => {
                let big = c == 'W';
                // `cw` on a word is `ce`.
                if op == Some('c') && char_at(s, i).is_some_and(|c| !c.is_whitespace()) {
                    let mut p = i;
                    for k in 0..n {
                        let same = k == 0
                            && next_boundary(s, p) < s.len()
                            && char_at(s, next_boundary(s, p)).is_some_and(|x| {
                                class(x, big) == class(char_at(s, p).unwrap_or(' '), big)
                            });
                        p = if same || k > 0 {
                            word_end(s, p, big)
                        } else {
                            p
                        };
                    }
                    return Some(Motion {
                        to: p,
                        inclusive: true,
                        lines: false,
                    });
                }
                let mut p = i;
                for _ in 0..n {
                    p = word_fwd(s, p, big);
                }
                // An operator stops at the end of the line it started on.
                if op.is_some() {
                    let e = line_end(s, i);
                    if p > e {
                        p = e;
                    }
                }
                ch(p)
            }
            'b' | 'B' => {
                let mut p = i;
                for _ in 0..n {
                    p = word_back(s, p, c == 'B');
                }
                ch(p)
            }
            'e' | 'E' => {
                let mut p = i;
                for _ in 0..n {
                    p = word_end(s, p, c == 'E');
                }
                Motion {
                    to: p,
                    inclusive: true,
                    lines: false,
                }
            }
            'j' | 'k' => {
                let col = column(s, i);
                let mut a = line_start(s, i);
                for _ in 0..n {
                    if c == 'j' {
                        let e = line_end(s, a);
                        if e >= s.len() {
                            if op.is_some() && a == line_start(s, i) {
                                // `dj` on the last line does nothing.
                                return Some(Motion {
                                    to: i,
                                    inclusive: false,
                                    lines: false,
                                });
                            }
                            break;
                        }
                        a = e + 1;
                    } else {
                        if a == 0 {
                            break;
                        }
                        a = line_start(s, a - 1);
                    }
                }
                Motion {
                    to: at_column(s, a, col),
                    inclusive: false,
                    lines: true,
                }
            }
            'G' => {
                let to = match self.pending.count {
                    Some(n) => nth_line(s, n),
                    None => line_start(s, s.len()),
                };
                Motion {
                    to: first_non_blank(s, to),
                    inclusive: false,
                    lines: true,
                }
            }
            'g' => {
                self.pending.g = true;
                return None;
            }
            'f' | 'F' | 't' | 'T' => {
                self.pending.find = Some(c);
                return None;
            }
            ';' | ',' => {
                let (kind, x) = self.last_find?;
                let kind = if c == ',' {
                    match kind {
                        'f' => 'F',
                        'F' => 'f',
                        't' => 'T',
                        _ => 't',
                    }
                } else {
                    kind
                };
                let to = find(s, i, kind, x, n)?;
                Motion {
                    to,
                    inclusive: true,
                    lines: false,
                }
            }
            _ => return None,
        };
        Some(m)
    }

    /// Moves, or applies the operator waiting for this motion.
    fn motion(&mut self, ed: &mut Editor, m: Motion) {
        let p = std::mem::take(&mut self.pending);
        let Some(op) = p.op else {
            ed.cursor = m.to.min(ed.buf.len());
            if !self.replaying {
                self.rec.clear();
            }
            return;
        };
        let s = &ed.buf;
        if m.lines {
            let ((a, b), text) = line_range(s, ed.cursor, m.to);
            let reg = p.reg;
            match op {
                'y' => {
                    self.store(reg, text, true, true);
                    ed.cursor = line_start(s, ed.cursor.min(m.to));
                    self.rec.clear();
                }
                'd' => {
                    self.store(reg, text, true, false);
                    self.edit(ed, a, b, "");
                    ed.cursor = first_non_blank(&ed.buf, a.min(ed.buf.len()));
                    self.changed(false);
                }
                _ => {
                    // `cc`: the lines' text goes, the line stays.
                    let (x, y) = (
                        line_start(s, ed.cursor.min(m.to)),
                        line_end(s, ed.cursor.max(m.to)),
                    );
                    self.store(reg, text, true, false);
                    self.edit(ed, x, y, "");
                    self.insert_mode(ed, 1);
                    self.changed(true);
                }
            }
            return;
        }
        let (mut a, mut b) = (ed.cursor.min(m.to), ed.cursor.max(m.to));
        if m.inclusive {
            b = next_boundary(s, b);
        }
        a = a.min(s.len());
        b = b.min(s.len());
        self.operate(ed, op, p.reg, a, b, false);
    }

    /// `op` on `a..b`.
    fn operate(
        &mut self,
        ed: &mut Editor,
        op: char,
        reg: Option<char>,
        a: usize,
        b: usize,
        lines: bool,
    ) {
        let text = ed.buf[a..b].to_string();
        match op {
            'y' => {
                self.store(reg, text, lines, true);
                ed.cursor = a;
                self.rec.clear();
            }
            'd' => {
                self.store(reg, text, lines, false);
                self.edit(ed, a, b, "");
                self.changed(false);
            }
            _ => {
                self.store(reg, text, lines, false);
                self.edit(ed, a, b, "");
                self.insert_mode(ed, 1);
                self.changed(true);
            }
        }
    }

    fn object(&mut self, ed: &mut Editor, around: bool, what: char) {
        let Some((a, b)) = object(&ed.buf, ed.cursor, around, what) else {
            self.abort();
            return;
        };
        if let Mode::Visual { .. } = self.mode {
            self.pending = Pending::default();
            self.anchor = a;
            ed.cursor = prev_boundary(&ed.buf, b).max(a);
            return;
        }
        let p = std::mem::take(&mut self.pending);
        match p.op {
            Some(op) => self.operate(ed, op, p.reg, a, b, false),
            None => self.abort(),
        }
    }

    /// Puts text in a register: the one named (`"A` appends to `a`), or
    /// the unnamed one; a yank also goes in `0`. `"_` keeps nothing.
    fn store(&mut self, reg: Option<char>, text: String, lines: bool, yank: bool) {
        let r = Reg { text, lines };
        match reg {
            Some('_') => return,
            Some(c) if c.is_ascii_uppercase() => {
                let e = self.regs.entry(c.to_ascii_lowercase()).or_default();
                if e.lines || r.lines {
                    if !e.text.is_empty() {
                        e.text.push('\n');
                    }
                    e.lines = true;
                }
                e.text.push_str(&r.text);
                let all = e.clone();
                self.regs.insert('"', all);
                return;
            }
            Some(c) if c != '"' => {
                self.regs.insert(c, r.clone());
            }
            _ => {}
        }
        if yank {
            self.regs.insert('0', r.clone());
        }
        self.regs.insert('"', r);
    }

    /// A change to the text: one undo step, and no more redo.
    fn edit(&mut self, ed: &mut Editor, a: usize, b: usize, with: &str) {
        ed.op = Op::Other;
        ed.checkpoint();
        ed.buf.replace_range(a..b, with);
        ed.cursor = a + with.len();
        ed.edited();
        self.redo.clear();
    }

    fn insert_mode(&mut self, ed: &mut Editor, times: usize) {
        self.mode = Mode::Insert;
        self.insert_at = ed.cursor;
        self.insert_times = times.max(1);
        // What's typed now is one undo step.
        ed.op = Op::Other;
        ed.checkpoint();
        self.redo.clear();
    }

    fn replace_chars(&mut self, ed: &mut Editor, c: char, n: usize) {
        let s = &ed.buf;
        let e = line_end(s, ed.cursor);
        let mut b = ed.cursor;
        for _ in 0..n {
            if b >= e {
                // Not enough characters: nothing changes.
                self.rec.clear();
                return;
            }
            b = next_boundary(s, b);
        }
        let with: String = std::iter::repeat_n(c, n).collect();
        let a = ed.cursor;
        self.edit(ed, a, b, &with);
        ed.cursor = prev_boundary(&ed.buf, ed.cursor);
        self.changed(false);
    }

    /// Normal mode's other keys.
    fn command(&mut self, ed: &mut Editor, c: char) {
        let n = self.pending.times();
        let reg = self.pending.reg;
        let s = ed.buf.clone();
        let i = ed.cursor;
        match c {
            'd' | 'c' | 'y' => {
                self.pending.op = Some(c);
                return;
            }
            'r' => {
                self.pending.replace = true;
                return;
            }
            'i' | 'a' | 'I' | 'A' | 'o' | 'O' => {
                self.pending = Pending::default();
                match c {
                    'a' if i < line_end(&s, i) => ed.cursor = next_boundary(&s, i),
                    'I' => ed.cursor = first_non_blank(&s, i),
                    'A' => ed.cursor = line_end(&s, i),
                    'o' => {
                        let e = line_end(&s, i);
                        self.edit(ed, e, e, "\n");
                    }
                    'O' => {
                        let a = line_start(&s, i);
                        self.edit(ed, a, a, "\n");
                        ed.cursor = a;
                    }
                    _ => {}
                }
                self.insert_mode(ed, n);
                self.changed(true);
                return;
            }
            'v' => {
                self.pending = Pending::default();
                self.mode = Mode::Visual { lines: false };
                self.anchor = i;
                self.rec.clear();
                return;
            }
            'V' => {
                self.pending = Pending::default();
                self.mode = Mode::Visual { lines: true };
                self.anchor = i;
                self.rec.clear();
                return;
            }
            'u' => {
                self.pending = Pending::default();
                self.rec.clear();
                for _ in 0..n {
                    let before = (ed.buf.clone(), ed.cursor);
                    ed.undo();
                    if ed.buf == before.0 {
                        break;
                    }
                    self.redo.push(before);
                }
                return;
            }
            '.' => {
                let count = self.pending.count;
                self.pending = Pending::default();
                self.repeat(ed, count);
                return;
            }
            _ => {}
        }
        self.pending = Pending::default();
        match c {
            'x' | 'X' | 's' | 'D' | 'C' | 'S' | 'Y' => {
                let (a, b, op, lines) = match c {
                    'x' | 's' => {
                        let e = line_end(&s, i);
                        let mut b = i;
                        for _ in 0..n {
                            if b < e {
                                b = next_boundary(&s, b);
                            }
                        }
                        (i, b, if c == 'x' { 'd' } else { 'c' }, false)
                    }
                    'X' => {
                        let a0 = line_start(&s, i);
                        let mut a = i;
                        for _ in 0..n {
                            if a > a0 {
                                a = prev_boundary(&s, a);
                            }
                        }
                        (a, i, 'd', false)
                    }
                    'D' | 'C' => (i, line_end(&s, i), if c == 'D' { 'd' } else { 'c' }, false),
                    'S' => (line_start(&s, i), line_end(&s, i), 'c', false),
                    _ => {
                        let ((_, _), text) = line_range(&s, i, i);
                        self.store(reg, text, true, true);
                        self.rec.clear();
                        return;
                    }
                };
                if a == b && op == 'd' {
                    self.rec.clear();
                    return;
                }
                self.operate(ed, op, reg, a, b, lines);
            }
            'p' | 'P' => {
                let Some(r) = self.regs.get(&reg.unwrap_or('"')).cloned() else {
                    ed.hint = Some("That register is empty".into());
                    self.rec.clear();
                    return;
                };
                let text = r.text.repeat(n);
                if r.lines {
                    let lines = (0..n)
                        .map(|_| r.text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if c == 'p' {
                        let e = line_end(&s, i);
                        self.edit(ed, e, e, &format!("\n{lines}"));
                        ed.cursor = first_non_blank(&ed.buf, e + 1);
                    } else {
                        let a = line_start(&s, i);
                        self.edit(ed, a, a, &format!("{lines}\n"));
                        ed.cursor = first_non_blank(&ed.buf, a);
                    }
                } else {
                    let at = if c == 'p' && i < line_end(&s, i) {
                        next_boundary(&s, i)
                    } else {
                        i
                    };
                    self.edit(ed, at, at, &text);
                    ed.cursor = prev_boundary(&ed.buf, ed.cursor).max(at);
                }
                self.changed(false);
            }
            '~' => {
                let e = line_end(&s, i);
                let mut b = i;
                for _ in 0..n {
                    if b < e {
                        b = next_boundary(&s, b);
                    }
                }
                let flipped = flip(&s[i..b]);
                self.edit(ed, i, b, &flipped);
                if ed.cursor >= line_end(&ed.buf, ed.cursor)
                    && ed.cursor > line_start(&ed.buf, ed.cursor)
                {
                    ed.cursor = prev_boundary(&ed.buf, ed.cursor);
                }
                self.changed(false);
            }
            'J' => {
                let mut changed = false;
                for _ in 0..n.max(2) - 1 {
                    let e = line_end(&ed.buf, ed.cursor);
                    if e >= ed.buf.len() {
                        break;
                    }
                    let next = &ed.buf[e + 1..];
                    let lead = next.len() - next.trim_start_matches([' ', '\t']).len();
                    let sep = if ed.buf[..e].ends_with(' ')
                        || next[lead..].starts_with('\n')
                        || lead == next.len()
                    {
                        ""
                    } else {
                        " "
                    };
                    self.edit(ed, e, e + 1 + lead, sep);
                    ed.cursor = e;
                    changed = true;
                }
                if changed {
                    self.changed(false);
                } else {
                    self.rec.clear();
                }
            }
            _ => self.rec.clear(),
        }
    }

    /// Visual mode's operators.
    fn visual_command(&mut self, ed: &mut Editor, c: char) {
        let reg = self.pending.reg;
        self.pending = Pending::default();
        let Mode::Visual { lines } = self.mode else {
            return;
        };
        match c {
            'o' => {
                std::mem::swap(&mut self.anchor, &mut ed.cursor);
                return;
            }
            'v' | 'V' => {
                let want = c == 'V';
                self.mode = if want == lines {
                    Mode::Normal
                } else {
                    Mode::Visual { lines: want }
                };
                return;
            }
            _ => {}
        }
        let Some((a, b)) = self.selection(ed) else {
            return;
        };
        self.rec.clear();
        let op = match c {
            'd' | 'x' | 'X' | 'D' => 'd',
            'c' | 's' | 'S' | 'C' => 'c',
            'y' | 'Y' => 'y',
            '~' | 'u' | 'U' => {
                let t = &ed.buf[a..b];
                let with = match c {
                    'u' => t.to_lowercase(),
                    'U' => t.to_uppercase(),
                    _ => flip(t),
                };
                self.mode = Mode::Normal;
                self.edit(ed, a, b, &with);
                ed.cursor = a;
                return;
            }
            'p' | 'P' => {
                let Some(r) = self.regs.get(&reg.unwrap_or('"')).cloned() else {
                    return;
                };
                self.mode = Mode::Normal;
                let old = ed.buf[a..b].to_string();
                self.edit(ed, a, b, &r.text);
                // The replaced text goes in the unnamed register.
                self.store(None, old, lines, false);
                ed.cursor = a;
                return;
            }
            _ => return,
        };
        self.mode = Mode::Normal;
        if lines {
            let ((x, y), text) = line_range(&ed.buf, a, b);
            match op {
                'y' => {
                    self.store(reg, text, true, true);
                    ed.cursor = a;
                }
                'd' => {
                    self.store(reg, text, true, false);
                    self.edit(ed, x, y, "");
                    ed.cursor = first_non_blank(&ed.buf, x.min(ed.buf.len()));
                }
                _ => {
                    self.store(reg, text, true, false);
                    self.edit(ed, a, b, "");
                    self.insert_mode(ed, 1);
                }
            }
        } else {
            self.operate(ed, op, reg, a, b, false);
        }
        // Visual changes aren't repeated with `.`.
        self.recording = false;
        self.rec.clear();
    }

    /// `.`: the last change again (with a new count, if one was typed).
    fn repeat(&mut self, ed: &mut Editor, count: Option<usize>) {
        let mut keys = self.last.clone();
        if keys.is_empty() {
            return;
        }
        if let Some(n) = count {
            // The old count goes, the new one comes first.
            let digits = keys
                .iter()
                .take_while(|k| plain(k).is_some_and(|c| c.is_ascii_digit() && c != '0'))
                .count();
            let digits = if digits > 0 {
                digits
                    + keys[digits..]
                        .iter()
                        .take_while(|k| plain(k).is_some_and(|c| c.is_ascii_digit()))
                        .count()
            } else {
                0
            };
            keys.drain(..digits);
            for d in n.to_string().chars().rev() {
                keys.insert(0, KeyEvent::new(KeyCode::Char(d), KeyModifiers::NONE));
            }
        }
        self.replaying = true;
        for k in &keys {
            if self.mode == Mode::Insert && k.code != KeyCode::Esc {
                // Typed text: as the editor types it.
                let vim = ed.vim.take();
                ed.key(k);
                ed.vim = vim;
            } else {
                self.step(ed, k);
            }
        }
        if self.mode == Mode::Insert {
            self.leave_insert(ed);
        }
        self.replaying = false;
    }

    /// Ctrl+R: the change undone last, again.
    fn redo(&mut self, ed: &mut Editor) {
        match self.redo.pop() {
            Some((b, c)) => {
                ed.op = Op::Other;
                ed.checkpoint();
                ed.buf = b;
                ed.cursor = c.min(ed.buf.len());
                ed.edited();
            }
            None => ed.hint = Some("Nothing to redo".into()),
        }
    }
}

/// Swaps upper and lower case.
fn flip(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_uppercase() {
                c.to_lowercase().collect::<Vec<_>>()
            } else {
                c.to_uppercase().collect::<Vec<_>>()
            }
        })
        .collect()
}

/// The start of line `n` (from 1; past the end: the last line).
fn nth_line(s: &str, n: usize) -> usize {
    let mut a = 0;
    for _ in 1..n.max(1) {
        let e = line_end(s, a);
        if e >= s.len() {
            break;
        }
        a = e + 1;
    }
    a
}

/// In normal mode the cursor sits on a character, never past the line's
/// end.
fn clamp(ed: &mut Editor) {
    let s = &ed.buf;
    ed.cursor = ed.cursor.min(s.len());
    while !s.is_char_boundary(ed.cursor) {
        ed.cursor -= 1;
    }
    let e = line_end(s, ed.cursor);
    if ed.cursor == e && e > line_start(s, ed.cursor) {
        ed.cursor = prev_boundary(s, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys as vim writes them: `<esc>`, `<c-r>`, `<cr>`; anything else
    /// one character each.
    fn keys(s: &str) -> Vec<KeyEvent> {
        let mut v = Vec::new();
        let mut rest = s;
        while !rest.is_empty() {
            let (k, n) = if rest.starts_with("<esc>") {
                (KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), 5)
            } else if rest.starts_with("<c-r>") {
                (KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL), 5)
            } else if rest.starts_with("<bs>") {
                (KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE), 4)
            } else {
                let c = rest.chars().next().unwrap();
                (
                    KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE),
                    c.len_utf8(),
                )
            };
            v.push(k);
            rest = &rest[n..];
        }
        v
    }

    /// An editor in vim's normal mode holding `text`, the cursor where
    /// `|` is (and the `|` taken out).
    fn at(text: &str) -> Editor {
        let mut ed = Editor::default();
        let at = text.find('|').unwrap_or(0);
        ed.buf = text.replacen('|', "", 1);
        ed.cursor = at;
        let mut v = Vim::new();
        v.mode = Mode::Normal;
        ed.vim = Some(v);
        ed
    }

    fn run(ed: &mut Editor, k: &str) {
        for k in keys(k) {
            ed.handle(&crossterm::event::Event::Key(k));
        }
    }

    /// The text with `|` where the cursor is.
    fn shown(ed: &Editor) -> String {
        let mut s = ed.buf.clone();
        s.insert(ed.cursor, '|');
        s
    }

    #[test]
    fn motions_and_operators() {
        // (start, keys, expected): `|` is the cursor.
        let table: &[(&str, &str, &str)] = &[
            // Motions.
            ("|one two three", "w", "one |two three"),
            ("|one two three", "2w", "one two |three"),
            ("|one two three", "e", "on|e two three"),
            ("one two |three", "b", "one |two three"),
            ("one two |three", "2b", "|one two three"),
            ("|foo.bar baz", "w", "foo|.bar baz"),
            ("|foo.bar baz", "W", "foo.bar |baz"),
            ("one two |three", "0", "|one two three"),
            ("|  indented", "^", "  |indented"),
            ("|one two", "$", "one tw|o"),
            ("|one two", "fw", "one t|wo"),
            ("|one two", "tw", "one |two"),
            ("one tw|o", "Fo", "|one two"),
            ("|a-b-c", "f-;", "a-b|-c"),
            ("|a-b-c", "f-;,", "a|-b-c"),
            ("|abc", "lll", "ab|c"),
            ("ab|c", "hh", "|abc"),
            ("|one\ntwo\nthree", "j", "one\n|two\nthree"),
            ("|one\ntwo\nthree", "G", "one\ntwo\n|three"),
            ("one\ntwo\nthr|ee", "gg", "|one\ntwo\nthree"),
            ("one\ntwo\nthr|ee", "2G", "one\n|two\nthree"),
            ("long |line\nab", "j", "long line\na|b"),
            // Operators with motions.
            ("|one two three", "dw", "|two three"),
            ("|one two three", "d2w", "|three"),
            ("|one two three", "2dw", "|three"),
            ("|one two three", "de", "| two three"),
            ("one |two three", "d$", "one| "),
            ("one |two three", "D", "one| "),
            ("one two |three", "db", "one |three"),
            ("one |two", "dw", "one| "),
            ("|one two", "cwuno<esc>", "un|o two"),
            ("|one two", "cetres<esc>", "tre|s two"),
            ("|a, b", "dt,", "|, b"),
            ("|a, b", "df,", "| b"),
            // Doubled: lines.
            ("one\n|two\nthree", "dd", "one\n|three"),
            ("one\ntwo\n|three", "dd", "one\n|two"),
            ("|one\ntwo\nthree", "2dd", "|three"),
            ("|one\ntwo", "ccnew<esc>", "ne|w\ntwo"),
            ("|one\ntwo", "dj", "|"),
            ("one\n|two", "dk", "|"),
            // Text objects.
            ("one t|wo three", "diw", "one | three"),
            ("one t|wo three", "daw", "one |three"),
            ("say \"hi |there\" ok", "di\"", "say \"|\" ok"),
            ("say \"hi |there\" ok", "da\"", "say | ok"),
            ("f(a, |b)", "di(", "f(|)"),
            ("f(a, |b)", "da(", "|f"),
            ("f(a, (b|))", "dib", "f(a, (|))"),
            ("{ x: [1, |2] }", "di[", "{ x: [|] }"),
            ("{ x: [1, |2] }", "ci{ y <esc>", "{ y| }"),
            // Small commands.
            ("|abc", "x", "|bc"),
            ("|abc", "2x", "|c"),
            ("ab|c", "X", "a|c"),
            ("|abc", "rz", "|zbc"),
            ("|abc", "2rz", "z|zc"),
            ("|abc", "~~", "AB|c"),
            ("|abc", "sX<esc>", "|Xbc"),
            ("a|bc", "Cxy<esc>", "ax|y"),
            ("|a\nb", "J", "a| b"),
            ("|one", "ix<esc>", "|xone"),
            ("|one", "ax<esc>", "o|xne"),
            ("o|ne", "Ix<esc>", "|xone"),
            ("o|ne", "Ax<esc>", "one|x"),
            ("|one", "otwo<esc>", "one\ntw|o"),
            ("|one", "Otwo<esc>", "tw|o\none"),
            ("|ab", "3ix<esc>", "xx|xab"),
            // Yank and put.
            ("|one two", "ywP", "one| one two"),
            ("|one two", "yw$p", "one twoone| "),
            ("|one\ntwo", "yyp", "one\n|one\ntwo"),
            ("one\n|two", "ddP", "|two\none"),
            ("|abc", "xp", "b|ac"),
            ("|one two", "\"ayw\"byew\"ap", "one tone| wo"),
            ("|one two", "\"ayiww\"Ayiw\"ap", "one tonetw|owo"),
            ("|one two", "yw\"_dw\"0P", "one| two"),
            // Undo and redo.
            ("|one two", "dwu", "|one two"),
            ("|one two", "dwu<c-r>", "|two"),
            ("|one two three", "dwdwuu", "|one two three"),
            // Dot-repeat.
            ("|a b c d", "dw.", "|c d"),
            ("|a b c d e", "dw2.", "|d e"),
            ("|abcd", "x..", "|d"),
            ("|one\ntwo\nthree", "dd.", "|three"),
            ("|one two", "cwX<esc>w.", "X |X"),
            ("|ab", "ix<esc>.", "|xxab"),
            ("|a\nb", "Ay<esc>j.", "ay\nb|y"),
            // Visual.
            ("|one two", "vlld", "| two"),
            ("|one two", "vey$p", "one twoon|e"),
            ("one t|wo", "viwd", "one| "),
            ("one\n|two\nthree", "Vjd", "|one"),
            ("|one two", "veU", "|ONE two"),
            ("|one two", "vecX<esc>", "|X two"),
            ("one |two", "vhhhd", "o|wo"),
            ("|one two", "vlov<esc>", "|one two"),
            // Esc clears what's pending.
            ("|one two", "d<esc>w", "one |two"),
            // Counts too big don't panic.
            ("|ab", "99x", "|"),
            ("|ab", "99999l", "a|b"),
        ];
        let mut wrong = Vec::new();
        for (start, k, want) in table {
            let mut ed = at(start);
            run(&mut ed, k);
            if shown(&ed) != *want {
                wrong.push(format!(
                    "{start:?} then {k:?}: {:?}, not {want:?}",
                    shown(&ed)
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn registers_stay_in_memory() {
        let mut ed = at("|one two");
        run(&mut ed, "\"ayw\"zyiw");
        let v = ed.vim.as_ref().unwrap();
        assert_eq!(v.register('a'), Some("one "));
        assert_eq!(v.register('z'), Some("one"));
        assert_eq!(v.register('0'), Some("one"));
        assert_eq!(v.register('"'), Some("one"));
    }

    #[test]
    fn modes() {
        let mut ed = Editor {
            vim: Some(Vim::new()),
            ..Editor::default()
        };
        run(&mut ed, "hello");
        assert_eq!(ed.buf, "hello");
        assert_eq!(ed.vim.as_ref().unwrap().mode, Mode::Insert);
        run(&mut ed, "<esc>");
        assert_eq!(ed.vim.as_ref().unwrap().mode, Mode::Normal);
        assert_eq!(ed.cursor, 4);
        run(&mut ed, "v");
        assert_eq!(ed.vim.as_ref().unwrap().mode, Mode::Visual { lines: false });
        run(&mut ed, "<esc>");
        assert_eq!(ed.vim.as_ref().unwrap().mode, Mode::Normal);
        // Esc in normal mode with nothing pending is the editor's.
        run(&mut ed, "<esc>");
        assert!(ed.hint.as_deref().is_some_and(|h| h.contains("Esc again")));
        // Enter sends from normal mode, and the next prompt is typed.
        let r = ed.handle(&crossterm::event::Event::Key(KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        )));
        assert_eq!(r, Input::Submit("hello".into()));
        assert_eq!(ed.vim.as_ref().unwrap().mode, Mode::Insert);
    }
}
