//! The editor's completion menu: `/commands` (with what they do), a
//! command's first argument, and `@files` (fuzzy, minding .gitignore), as
//! you type. Its rows have the pickers' look ([`super::super::picker::rows`]).

use std::path::Path;

use super::super::picker::{self, Row};
use super::super::text::{self, St};
use super::super::theme::Palette;
use super::Editor;

/// What the menu completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuKind {
    /// `/command`.
    Command,
    /// `@path`.
    File,
    /// A command's argument (`/model sonnet`).
    Arg,
}

/// The completion menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Menu {
    /// What it completes.
    pub kind: MenuKind,
    /// Where the word starts (a byte offset).
    pub start: usize,
    /// The choices: what goes in, and a description.
    pub items: Vec<(String, String)>,
    /// The highlighted one.
    pub sel: usize,
    /// The word it was made for.
    pub word: String,
}

impl Editor {
    /// The word under the cursor: (start, text).
    pub fn word(&self) -> (usize, &str) {
        let before = &self.buf[..self.cursor];
        let start = before.rfind(char::is_whitespace).map_or(0, |i| {
            i + before[i..].chars().next().map_or(1, char::len_utf8)
        });
        (start, &self.buf[start..self.cursor])
    }

    /// What the menu would complete now, if anything.
    pub fn completing(&self) -> Option<MenuKind> {
        if self.search.is_some() {
            return None;
        }
        let (start, word) = self.word();
        if start == 0
            && word.starts_with('/')
            && !self.buf[..self.cursor].contains(char::is_whitespace)
        {
            Some(MenuKind::Command)
        } else if self.arg_choices().is_some() {
            Some(MenuKind::Arg)
        } else if word.starts_with('@') {
            Some(MenuKind::File)
        } else {
            None
        }
    }

    /// The first argument's choices when the cursor is on it.
    pub(super) fn arg_choices(&self) -> Option<&[(String, String)]> {
        let before = &self.buf[..self.cursor];
        if !before.starts_with('/') || before.contains('\n') {
            return None;
        }
        let (cmd, rest) = before.split_once(' ')?;
        if rest.contains(char::is_whitespace) {
            return None;
        }
        self.args
            .iter()
            .find(|(c, _)| c == cmd)
            .map(|(_, v)| v.as_slice())
    }

    /// Recomputes the menu from the word under the cursor.
    pub fn refresh_menu(&mut self) {
        let kind = match self.completing() {
            Some(k) if !self.menu_off => k,
            _ => {
                self.menu = None;
                return;
            }
        };
        let (start, word) = self.word();
        let items: Vec<(String, String)> = match kind {
            MenuKind::Command => rank_commands(&self.commands, &self.aliases, &word[1..]),
            MenuKind::Arg => {
                let all = self.arg_choices().unwrap_or(&[]);
                let mut scored: Vec<(i64, &(String, String))> = all
                    .iter()
                    .enumerate()
                    .filter_map(|(i, c)| {
                        let s = if c.0.starts_with(word) {
                            Some(1_000_000 - i as i64)
                        } else {
                            fuzzy(&c.0, word)
                        };
                        s.map(|s| (s, c))
                    })
                    .collect();
                scored.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
                scored.into_iter().map(|(_, c)| c.clone()).collect()
            }
            MenuKind::File => {
                let Some(files) = &self.files else {
                    self.menu = None;
                    return;
                };
                rank_mentions(files, &self.extra, &word[1..], 50)
            }
        };
        // An exact, complete command needs no menu.
        if items.is_empty() || (items.len() == 1 && items[0].0 == word) {
            self.menu = None;
            return;
        }
        let sel = match &self.menu {
            Some(m) if m.kind == kind && m.start == start && m.word == word => {
                let cur = m.items.get(m.sel).map(|i| &i.0);
                items.iter().position(|i| Some(&i.0) == cur).unwrap_or(0)
            }
            _ => 0,
        };
        let word = word.to_string();
        self.menu = Some(Menu {
            word,
            kind,
            start,
            items,
            sel,
        });
    }

    /// Puts the menu's choice in place of the word.
    pub(super) fn accept(&mut self) {
        let Some(m) = self.menu.take() else {
            return;
        };
        let Some((choice, _)) = m.items.get(m.sel) else {
            return;
        };
        let end = self.cursor;
        self.checkpoint();
        self.buf.replace_range(m.start..end, choice);
        self.cursor = m.start + choice.len();
        if !choice.ends_with('/') {
            self.insert(" ");
            // A command that takes arguments goes on to their menu.
            self.menu_off = !(m.kind == MenuKind::Command && self.arg_choices().is_some());
        } else {
            self.edited();
        }
    }

    /// The menu's rows (at most `max`), the highlighted one marked.
    pub fn menu_view(&self, pal: &Palette, width: usize, max: usize) -> Vec<String> {
        let Some(m) = &self.menu else {
            return Vec::new();
        };
        let n = m.items.len();
        let name_w = m
            .items
            .iter()
            .map(|(c, _)| text::width(c))
            .max()
            .unwrap_or(0)
            .min(width / 2);
        let rows: Vec<Row> = m
            .items
            .iter()
            .map(|(c, d)| {
                let name = text::pad(&text::truncate(c, name_w), name_w);
                let room = width.saturating_sub(name_w + 6);
                Row::new(name).detail(text::truncate(d, room))
            })
            .collect();
        let mut out = picker::rows(&rows, m.sel, max, "›", pal);
        if n > max {
            out.push(text::paint(
                &format!("    {} of {n} · ↑↓ to choose · tab to complete", m.sel + 1),
                St::dim(),
                pal,
            ));
        }
        out
    }
}

/// The `/` menu for `query` (the word without its slash): the exact name
/// (or alias), names that start with it in the list's order, namespaced
/// names whose part does (`/comp` finds `/frontend:component`), aliases
/// that do, then fuzzy matches of names and aliases, then commands whose
/// description has a word starting with it. An alias that matched is
/// named in the description.
pub fn rank_commands(
    commands: &[(String, String)],
    aliases: &[(String, String)],
    query: &str,
) -> Vec<(String, String)> {
    let q = query.to_lowercase();
    let mut scored: Vec<(i64, usize, String, String)> = Vec::new();
    for (i, (name, desc)) in commands.iter().enumerate() {
        let bare = name.trim_start_matches('/');
        let lower = bare.to_lowercase();
        let rank = -(i as i64);
        // (score, the alias that matched).
        let mut cands: Vec<(Option<i64>, Option<&str>)> = Vec::new();
        cands.push((
            if q.is_empty() {
                Some(rank)
            } else if lower == q {
                Some(4_000_000)
            } else if lower.starts_with(&q) {
                Some(3_000_000 + rank)
            } else if lower.split(':').skip(1).any(|p| p.starts_with(&q)) {
                Some(2_500_000 + rank)
            } else {
                fuzzy(bare, query)
            },
            None,
        ));
        for (alias, target) in aliases {
            if target != name || q.is_empty() {
                continue;
            }
            let a = alias.trim_start_matches('/');
            let s = if a == q {
                Some(3_500_000)
            } else if a.starts_with(&q) {
                Some(2_000_000 + rank)
            } else {
                fuzzy(a, query).map(|s| s - 50)
            };
            cands.push((s, Some(alias.as_str())));
        }
        let mut best: Option<i64> = None;
        let mut by_alias: Option<&str> = None;
        for (s, a) in cands {
            if let Some(s) = s
                && best.is_none_or(|b| s > b)
            {
                best = Some(s);
                by_alias = a;
            }
        }
        if best.is_none()
            && q.chars().count() >= 2
            && desc
                .to_lowercase()
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w.starts_with(&q))
        {
            best = Some(-1_000_000 + rank);
        }
        if let Some(s) = best {
            let desc = match by_alias {
                Some(a) => format!("{desc} · also {a}"),
                None => desc.clone(),
            };
            scored.push((s, i, name.clone(), desc));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, n, d)| (n, d)).collect()
}

/// The `@` menu for `query`: the project's files and folders (folders
/// end in `/`; the list's order, most recent first, breaks ties) and the
/// other things that can be mentioned (`extra`: name without the `@`,
/// and what it is), best `limit` first.
pub fn rank_mentions(
    files: &[String],
    extra: &[(String, String)],
    query: &str,
    limit: usize,
) -> Vec<(String, String)> {
    let all = files
        .iter()
        .map(|f| {
            let what = if f.ends_with('/') { "folder" } else { "" };
            (f.as_str(), what)
        })
        .chain(extra.iter().map(|(n, d)| (n.as_str(), d.as_str())));
    let mut scored: Vec<(i64, usize, &str, &str)> = all
        .enumerate()
        .filter_map(|(i, (n, d))| {
            let s = if query.is_empty() {
                Some(0)
            } else {
                fuzzy(n, query)
            };
            s.map(|s| (s, i, n, d))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, _, n, d)| (format!("@{n}"), d.to_string()))
        .collect()
}

/// `files` with the ones in `recent` (most recent first) moved to the
/// front.
pub fn recent_first(files: Vec<String>, recent: &[String]) -> Vec<String> {
    let mut front: Vec<String> = recent
        .iter()
        .filter(|r| files.contains(r))
        .cloned()
        .collect();
    front.dedup();
    let rest: Vec<String> = files.into_iter().filter(|f| !front.contains(f)).collect();
    front.extend(rest);
    front
}

/// How well `query`'s letters appear, in order, in `cand` (none: not at
/// all). Runs of letters, matches at the start of a word or path part,
/// and in the file's own name count most; long paths a little less.
pub fn fuzzy(cand: &str, query: &str) -> Option<i64> {
    if query.is_empty() {
        return Some(-(cand.len() as i64));
    }
    let c: Vec<char> = cand.chars().collect();
    let lower: Vec<char> = cand.to_lowercase().chars().collect();
    if lower.len() != c.len() {
        return cand
            .to_lowercase()
            .contains(&query.to_lowercase())
            .then_some(0);
    }
    let q: Vec<char> = query.to_lowercase().chars().collect();
    let name_start = cand.rfind('/').map_or(0, |i| cand[..=i].chars().count());
    let mut score = 0i64;
    let mut qi = 0;
    let mut prev: Option<usize> = None;
    for (i, ch) in lower.iter().enumerate() {
        if qi < q.len() && *ch == q[qi] {
            let mut s = 10;
            if prev == Some(i.wrapping_sub(1)) {
                s += 15;
            }
            let boundary = i == 0
                || matches!(c[i - 1], '/' | '_' | '-' | '.' | ' ' | ':')
                || (c[i].is_uppercase() && c[i - 1].is_lowercase());
            if boundary {
                s += 20;
            }
            if i >= name_start {
                s += 10;
            }
            score += s;
            prev = Some(i);
            qi += 1;
        }
    }
    (qi == q.len()).then(|| score * 100 - c.len() as i64)
}

/// The best `limit` of `files` for `query`.
pub fn rank_files(files: &[String], query: &str, limit: usize) -> Vec<String> {
    let mut scored: Vec<(i64, &String)> = files
        .iter()
        .filter_map(|f| fuzzy(f, query).map(|s| (s, f)))
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(a.1.len().cmp(&b.1.len()))
            .then(a.1.cmp(b.1))
    });
    scored
        .into_iter()
        .take(limit)
        .map(|(_, f)| f.clone())
        .collect()
}

/// The project's files and folders (folders end in `/`), as .gitignore
/// and .ignore leave them, `.git` left out, the most recently changed
/// first; at most 20,000.
pub fn project_files(root: &Path) -> Vec<String> {
    let mut out: Vec<(std::time::SystemTime, String)> = Vec::new();
    for e in ignore::WalkBuilder::new(root)
        .hidden(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build()
        .flatten()
        .take(20_000)
    {
        let Ok(rel) = e.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        let dir = e.file_type().is_some_and(|t| t.is_dir());
        let when = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(std::time::UNIX_EPOCH);
        out.push((when, if dir { format!("{rel}/") } else { rel }));
    }
    out.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    out.into_iter().map(|(_, f)| f).collect()
}

/// Files under `root` that match `fragment`, best first.
pub fn files_matching(root: &Path, fragment: &str, limit: usize) -> Vec<String> {
    rank_files(&project_files(root), fragment, limit)
}
