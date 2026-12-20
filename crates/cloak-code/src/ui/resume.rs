//! The session picker (`-r` with no id, `/resume` with none): saved
//! sessions newest first, filtered as you type (every word must match the
//! title, the folder or the id), this folder's or every folder's (tab),
//! with a preview of the highlighted one: its size, model, subagents and
//! last messages. `/resume`'s argument menu reads the same rows.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::picker::{self, Picker, Row as PickRow, Rows, Step, View};
use super::text::{self, St};
use super::theme::Palette;
use crate::session::{Entry, Store, ago};

/// A saved session, as the picker and `/resume`'s menu show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Its id.
    pub id: String,
    /// Its title (name or first message).
    pub title: String,
    /// Its folder.
    pub cwd: PathBuf,
    /// When it last changed.
    pub updated: u64,
    /// How many messages (0: not known, from an older index).
    pub messages: usize,
    /// It's in the folder you're in.
    pub here: bool,
    /// It's the one in use.
    pub current: bool,
}

impl Row {
    /// Its folder, as shown: `here`, or the path with `~` for your home.
    pub fn place(&self) -> String {
        if self.here {
            return "here".into();
        }
        let p = self.cwd.to_string_lossy().into_owned();
        match std::env::var("HOME") {
            Ok(h) if !h.is_empty() && p.starts_with(&h) => format!("~{}", &p[h.len()..]),
            _ => p,
        }
    }

    /// "3 min ago · 12 msgs · here".
    pub fn detail(&self) -> String {
        let msgs = match self.messages {
            0 => String::new(),
            1 => " · 1 msg".into(),
            n => format!(" · {n} msgs"),
        };
        format!("{}{msgs} · {}", ago(self.updated), self.place())
    }

    /// Whether every word of `filter` is in its title, folder or id
    /// (case aside).
    pub fn matches(&self, filter: &str) -> bool {
        let hay = format!(
            "{} {} {}",
            self.title.to_lowercase(),
            self.cwd.to_string_lossy().to_lowercase(),
            self.id
        );
        filter
            .to_lowercase()
            .split_whitespace()
            .all(|w| hay.contains(w))
    }
}

/// The rows for `entries`, `cwd` being where you are and `current` the
/// session in use.
pub fn rows_of(entries: Vec<Entry>, cwd: &Path, current: &str) -> Vec<Row> {
    entries
        .into_iter()
        .map(|e| Row {
            here: e.cwd == cwd,
            current: e.id == current,
            id: e.id,
            title: e.title,
            cwd: e.cwd,
            updated: e.updated,
            messages: e.messages,
        })
        .collect()
}

/// The saved sessions as rows, newest first.
pub fn rows(app: &crate::setup::App) -> Vec<Row> {
    rows_of(
        app.store.list(),
        &app.agent.session.cwd,
        &app.agent.session.id,
    )
}

/// The preview of a saved session: a line about it, then its last few
/// messages.
pub fn preview(store: &Store, id: &str) -> Vec<String> {
    let Ok(s) = store.load(id) else {
        return vec!["(can't be read)".into()];
    };
    let mut head = format!(
        "{} messages · {} · {}",
        s.messages.len(),
        s.model,
        s.cwd.to_string_lossy()
    );
    if !s.subagents.is_empty() {
        let n = s.subagents.len();
        head.push_str(&format!(
            " · {n} subagent run{}",
            if n == 1 { "" } else { "s" }
        ));
    }
    if s.forked_from.is_some() {
        head.push_str(" · a fork");
    }
    let mut v = vec![head];
    let msgs: Vec<_> = s
        .messages
        .iter()
        .filter(|m| !m.text().trim().is_empty() && !m.text().starts_with("<system-note>"))
        .collect();
    for m in msgs.iter().rev().take(4).rev() {
        let who = if m.role == crate::model::Role::User {
            "you"
        } else {
            "it "
        };
        v.push(format!(
            "{who} │ {}",
            crate::tools::one_line(&m.text(), 200)
        ));
    }
    v
}

/// Loads a preview by id.
pub type Loader<'a> = Box<dyn Fn(&str) -> Vec<String> + 'a>;

/// The picker.
pub struct SessionPicker<'a> {
    rows: Vec<Row>,
    /// Every folder's, not just this one's.
    pub all: bool,
    /// What's typed.
    pub filter: String,
    /// The highlighted row (an index into all the rows).
    sel: usize,
    load: Loader<'a>,
    previews: RefCell<HashMap<String, Vec<String>>>,
}

impl<'a> SessionPicker<'a> {
    /// A picker over `rows`, loading previews with `load`. It starts with
    /// this folder's sessions if there are any.
    pub fn new(rows: Vec<Row>, load: Loader<'a>) -> SessionPicker<'a> {
        let all = !rows.iter().any(|r| r.here);
        let mut p = SessionPicker {
            rows,
            all,
            filter: String::new(),
            sel: 0,
            load,
            previews: RefCell::new(HashMap::new()),
        };
        p.fix_sel();
        p
    }

    /// The rows shown: in scope and matching, newest first.
    pub fn visible(&self) -> Vec<usize> {
        (0..self.rows.len())
            .filter(|&i| (self.all || self.rows[i].here) && self.rows[i].matches(&self.filter))
            .collect()
    }

    /// The highlighted session's id.
    pub fn selected(&self) -> Option<&str> {
        self.visible()
            .contains(&self.sel)
            .then(|| self.rows[self.sel].id.as_str())
    }

    fn fix_sel(&mut self) {
        let v = self.visible();
        if !v.contains(&self.sel) {
            self.sel = v.first().copied().unwrap_or(0);
        }
    }

    fn preview_of(&self, id: &str) -> Vec<String> {
        if let Some(p) = self.previews.borrow().get(id) {
            return p.clone();
        }
        let p = (self.load)(id);
        self.previews.borrow_mut().insert(id.to_string(), p.clone());
        p
    }
}

impl View for SessionPicker<'_> {
    fn rows(&self, pal: &Palette, width: usize, max: usize) -> Rows {
        let v = self.visible();
        let here = self.rows.iter().filter(|r| r.here).count();
        let scope = if self.all {
            format!("all folders ({})", self.rows.len())
        } else {
            format!("this folder ({here})")
        };
        let mut out = vec![format!(
            "  {}  {}",
            text::bold("Resume a session", pal),
            text::paint(
                &format!(
                    "{scope} · tab: {}",
                    if self.all {
                        "this folder"
                    } else {
                        "all folders"
                    }
                ),
                St::dim(),
                pal
            )
        )];
        let field = text::truncate(&self.filter, width.saturating_sub(8));
        out.push(format!(
            "  {} {field}",
            text::paint("›", St::fg(pal.accent()), pal)
        ));
        let cursor = Some((1, 4 + text::width(&field)));
        if v.is_empty() {
            out.push(text::paint(
                if self.filter.is_empty() {
                    "    (no saved sessions here: tab shows every folder's)"
                } else {
                    "    (nothing matches)"
                },
                St::dim(),
                pal,
            ));
        }
        let pos = v.iter().position(|&i| i == self.sel).unwrap_or(0);
        let title_w = v
            .iter()
            .map(|&i| text::width(&self.rows[i].title))
            .max()
            .unwrap_or(0)
            .min(width / 2);
        let shown: Vec<PickRow> = v
            .iter()
            .map(|&i| {
                let r = &self.rows[i];
                let room = width.saturating_sub(title_w + 8);
                PickRow::new(text::pad(&text::truncate(&r.title, title_w), title_w))
                    .detail(text::truncate(&r.detail(), room))
                    .suffix(text::paint(
                        if r.current { " ✓" } else { "" },
                        St::fg(pal.ok()),
                        pal,
                    ))
            })
            .collect();
        let max = max.max(1);
        out.extend(picker::rows(&shown, pos, max, "❯", pal));
        if v.len() > max {
            out.push(text::paint(
                &format!("    {} of {}", pos + 1, v.len()),
                St::dim(),
                pal,
            ));
        }
        if let Some(id) = self.selected() {
            out.push(String::new());
            for l in self.preview_of(id) {
                out.push(format!(
                    "    {}",
                    text::truncate(&l, width.saturating_sub(5))
                ));
            }
        }
        out.push(text::paint(
            "    type to filter · ↑↓ enter · tab this folder/all · esc cancels",
            St::dim(),
            pal,
        ));
        (out, cursor)
    }
}

impl Picker for SessionPicker<'_> {
    type Out = String;

    fn on_key(&mut self, k: &KeyEvent) -> Step<String> {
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
            KeyCode::Tab | KeyCode::BackTab => self.all = !self.all,
            KeyCode::Up if !v.is_empty() => self.sel = v[picker::wrap(pos, v.len(), -1)],
            KeyCode::Char('p') if ctrl && !v.is_empty() => {
                self.sel = v[picker::wrap(pos, v.len(), -1)]
            }
            KeyCode::Down if !v.is_empty() => self.sel = v[picker::wrap(pos, v.len(), 1)],
            KeyCode::Char('n') if ctrl && !v.is_empty() => {
                self.sel = v[picker::wrap(pos, v.len(), 1)]
            }
            KeyCode::Enter => {
                if let Some(id) = self.selected() {
                    return Step::Done(id.to_string());
                }
            }
            KeyCode::Char('u') if ctrl => self.filter.clear(),
            KeyCode::Backspace => {
                self.filter.pop();
            }
            KeyCode::Char(c) if !ctrl => self.filter.push(c),
            _ => {}
        }
        self.fix_sel();
        Step::Stay
    }

    fn on_paste(&mut self, t: &str) {
        self.filter.push_str(&t.replace(['\r', '\n'], " "));
        self.fix_sel();
    }
}

/// Lets the user pick a saved session: its id, or None (cancelled, or
/// there are none). On a dumb terminal, a numbered list.
pub async fn pick(
    app: &crate::setup::App,
    ui: &mut super::state::Ui,
    keys: &mut super::input::Keys,
) -> Option<String> {
    let rows = rows(app);
    if rows.is_empty() {
        ui.say(vec!["No saved sessions yet.".into()]);
        return None;
    }
    if ui.plain() {
        let shown: Vec<&Row> = rows.iter().take(30).collect();
        let items = shown
            .iter()
            .map(|r| {
                let mut it = picker::Item::new(crate::tools::one_line(&r.title, 50), r.detail());
                it.current = r.current;
                it
            })
            .collect();
        let n = rows.len();
        return super::dialogs::choose(
            ui,
            keys,
            picker::List::new(&format!("Resume a session ({n})"), items),
        )
        .await
        .map(|i| shown[i].id.clone());
    }
    let store = &app.store;
    super::dialogs::pick(
        ui,
        keys,
        SessionPicker::new(rows, Box::new(move |id: &str| preview(store, id))),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;

    fn row(id: &str, title: &str, cwd: &str, here: bool) -> Row {
        Row {
            id: id.into(),
            title: title.into(),
            cwd: cwd.into(),
            updated: crate::session::now(),
            messages: 4,
            here,
            current: false,
        }
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn typed(p: &mut SessionPicker, s: &str) {
        for c in s.chars() {
            assert_eq!(p.on_key(&key(KeyCode::Char(c))), Step::Stay);
        }
    }

    fn picker() -> SessionPicker<'static> {
        SessionPicker::new(
            vec![
                row("aaaa1111", "fix the login bug", "/work/web", true),
                row("bbbb2222", "release notes", "/work/web", true),
                row("cccc3333", "Login page redesign", "/work/app", false),
                row("dddd4444", "flaky tests", "/work/app", false),
            ],
            Box::new(|id: &str| vec![format!("preview of {id}")]),
        )
    }

    #[test]
    fn filters_as_you_type() {
        let mut p = picker();
        // This folder's first.
        assert!(!p.all);
        assert_eq!(p.visible(), vec![0, 1]);
        typed(&mut p, "login");
        assert_eq!(p.visible(), vec![0]);
        assert_eq!(p.selected(), Some("aaaa1111"));
        // Every folder's: case doesn't matter.
        assert_eq!(p.on_key(&key(KeyCode::Tab)), Step::Stay);
        assert_eq!(p.visible(), vec![0, 2]);
        // Every word must match: the title and the folder.
        typed(&mut p, " app");
        assert_eq!(p.visible(), vec![2]);
        assert_eq!(p.selected(), Some("cccc3333"));
        // By id.
        p.on_key(&key(KeyCode::Esc));
        assert!(p.filter.is_empty());
        typed(&mut p, "dddd");
        assert_eq!(
            p.on_key(&key(KeyCode::Enter)),
            Step::Done("dddd4444".into())
        );
        // Nothing matches: enter does nothing, backspace widens again.
        let mut p = picker();
        typed(&mut p, "zzz");
        assert!(p.visible().is_empty() && p.selected().is_none());
        assert_eq!(p.on_key(&key(KeyCode::Enter)), Step::Stay);
        for _ in 0..3 {
            p.on_key(&key(KeyCode::Backspace));
        }
        assert_eq!(p.visible(), vec![0, 1]);
        assert_eq!(p.on_key(&key(KeyCode::Down)), Step::Stay);
        assert_eq!(
            p.on_key(&key(KeyCode::Enter)),
            Step::Done("bbbb2222".into())
        );
        // Esc on an empty filter cancels.
        assert_eq!(picker().on_key(&key(KeyCode::Esc)), Step::Cancel);
    }

    #[test]
    fn shows_rows_and_preview() {
        let p = picker();
        let pal = Palette::new(cloak_reqwest::style::Colors::None, false);
        let (out, cursor) = p.rows(&pal, 100, 10);
        let all = out.join("\n");
        assert!(all.contains("Resume a session  this folder (2) · tab: all folders"));
        assert!(all.contains("❯ fix the login bug"));
        assert!(all.contains("just now · 4 msgs · here"));
        assert!(!all.contains("Login page redesign"));
        assert!(all.contains("preview of aaaa1111"));
        assert_eq!(cursor, Some((1, 4)));
        // Nothing here: it starts with every folder's.
        let p = SessionPicker::new(
            vec![row("eeee", "elsewhere", "/x", false)],
            Box::new(|_: &str| Vec::new()),
        );
        assert!(p.all);
        assert_eq!(p.selected(), Some("eeee"));
    }

    #[test]
    fn rows_from_entries() {
        let e = |id: &str, cwd: &str| Entry {
            id: id.into(),
            cwd: cwd.into(),
            title: "t".into(),
            updated: 0,
            messages: 0,
            named: false,
        };
        let r = rows_of(vec![e("a", "/p"), e("b", "/q")], Path::new("/p"), "b");
        assert!(r[0].here && !r[0].current);
        assert!(!r[1].here && r[1].current);
        assert!(!r[1].detail().contains("msg"));
    }
}
