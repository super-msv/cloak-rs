//! Specs: a feature written down in three steps, each approved before the
//! next, then built task by task (the spec-driven flow of Kiro).
//!
//! A spec is a folder, `.cloak/specs/NAME/` (one in `.kiro/specs/NAME/`
//! is read and worked on where it is), with three plain Markdown files
//! the team can review and commit:
//!
//! - `requirements.md`: user stories with acceptance criteria in EARS
//!   form (`WHEN … THEN THE SYSTEM SHALL …`);
//! - `design.md`: architecture, components, data, error handling, testing;
//! - `tasks.md`: a numbered checklist, each task linked to requirements.
//!
//! The model drafts each file in plan mode (read-only tools), and you
//! approve it, ask for a revision, or edit it yourself before the next is
//! drafted. The gate ([`Status::current`], [`Approvals::approve`],
//! [`Status::ready`]) refuses to skip a step: design needs approved
//! requirements, tasks an approved design, and running needs all three.
//! An approval is of a file's content: change an approved file and it
//! needs approving again (ticking tasks doesn't count as a change).
//!
//! Approvals are not kept in the spec's folder, where anything that can
//! write to the project (a tool, a teammate's commit) could forge them:
//! they're sealed in cloak's vault (`code/specs/HASH` in the settings
//! folder, one file per project), readable only with your vault's key.
//!
//! `/spec run` hands each task to a subagent (`general`, or the agent the
//! task names with `agent: NAME`) with the three files as context, ticks
//! it in `tasks.md` when it's done, and opens a checkpoint per task, so
//! `/rewind` can undo one. Tasks whose titles end with `[P]`, next to each
//! other, run at the same time. A failed task stops the run.
//!
//! The drafting instructions are built in (`specs/*.md`, written like
//! skills); a project's `.cloak/specs/_templates/requirements.md` (and
//! `design.md`, `tasks.md`) replace them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use cloak_reqwest::vault;

use crate::agent::{Agent, UiEvent};

/// Where new specs go, under the project.
pub const DIR: &str = ".cloak/specs";
/// Kiro's specs, read too.
pub const KIRO_DIR: &str = ".kiro/specs";
/// A project's own templates, under [`DIR`].
pub const TEMPLATES: &str = "_templates";
/// The agent that runs a task that names none.
pub const DEFAULT_AGENT: &str = "general";

/// The three steps, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// `requirements.md`.
    Requirements,
    /// `design.md`.
    Design,
    /// `tasks.md`.
    Tasks,
}

impl Phase {
    /// All three, in order.
    pub const ALL: [Phase; 3] = [Phase::Requirements, Phase::Design, Phase::Tasks];

    /// Its file's name.
    pub fn file(self) -> &'static str {
        match self {
            Phase::Requirements => "requirements.md",
            Phase::Design => "design.md",
            Phase::Tasks => "tasks.md",
        }
    }

    /// Its name, as people say it.
    pub fn name(self) -> &'static str {
        match self {
            Phase::Requirements => "requirements",
            Phase::Design => "design",
            Phase::Tasks => "tasks",
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    /// The built-in drafting instructions.
    pub fn builtin_template(self) -> &'static str {
        match self {
            Phase::Requirements => include_str!("specs/requirements.md"),
            Phase::Design => include_str!("specs/design.md"),
            Phase::Tasks => include_str!("specs/tasks.md"),
        }
    }
}

/// One spec: its name and folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    /// Its name (the folder's).
    pub name: String,
    /// Its folder.
    pub dir: PathBuf,
    /// It's Kiro's (under `.kiro/specs`).
    pub kiro: bool,
}

impl Spec {
    /// One of its files.
    pub fn path(&self, phase: Phase) -> PathBuf {
        self.dir.join(phase.file())
    }

    /// One of its files' text (None: not written yet).
    pub fn read(&self, phase: Phase) -> Option<String> {
        std::fs::read_to_string(self.path(phase)).ok()
    }

    /// Writes one of its files (and its folder).
    pub fn write(&self, phase: Phase, text: &str) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let path = self.path(phase);
        let mut text = text.trim_end().to_string();
        text.push('\n');
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Its folder from the project's root, for messages (`.cloak/specs/x`).
    pub fn shown(&self, root: &Path) -> String {
        self.dir
            .strip_prefix(root)
            .unwrap_or(&self.dir)
            .to_string_lossy()
            .replace('\\', "/")
    }

    /// The key its approvals are kept under: its folder from the root.
    fn key(&self, root: &Path) -> String {
        self.shown(root)
    }
}

/// Whether `name` can name a spec: letters, digits, `-` and `_`, not
/// starting with `_` (that's [`TEMPLATES`]), and not a word `/spec` uses.
pub fn valid_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['_', '-'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        return Err(format!(
            "`{name}` can't name a spec: use letters, digits, - and _ (like `user-login`)"
        ));
    }
    if matches!(name, "run" | "show" | "list" | "status") {
        return Err(format!(
            "`{name}` is a word /spec uses: pick another name for the spec"
        ));
    }
    Ok(())
}

/// The project's specs (`.cloak/specs` first, then `.kiro/specs` ones
/// not shadowed by a `.cloak` one of the same name), by name.
pub fn list(root: &Path) -> Vec<Spec> {
    let mut out: Vec<Spec> = Vec::new();
    for (dir, kiro) in [(DIR, false), (KIRO_DIR, true)] {
        let Ok(rd) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        let mut found: Vec<Spec> = rd
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                valid_name(&name).ok()?;
                Some(Spec {
                    name,
                    dir: e.path(),
                    kiro,
                })
            })
            .filter(|s| !out.iter().any(|o| o.name == s.name))
            .collect();
        out.append(&mut found);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The spec called `name`, if there is one.
pub fn find(root: &Path, name: &str) -> Option<Spec> {
    list(root).into_iter().find(|s| s.name == name)
}

/// The spec called `name`: the one there is, or a new one in
/// `.cloak/specs` (its folder made when its first file is written).
pub fn find_or_new(root: &Path, name: &str) -> Result<Spec, String> {
    valid_name(name)?;
    Ok(find(root, name).unwrap_or_else(|| Spec {
        name: name.to_string(),
        dir: root.join(DIR).join(name),
        kiro: false,
    }))
}

// ---------------------------------------------------------------------------
// Templates

/// The drafting instructions for one step: the project's own
/// (`.cloak/specs/_templates/FILE`), else the built-in one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    /// The instructions, without front matter.
    pub body: String,
    /// The project's file it came from (None: built in).
    pub source: Option<PathBuf>,
}

/// The template for `phase` in the project at `root`.
pub fn template(root: &Path, phase: Phase) -> Template {
    let own = root.join(DIR).join(TEMPLATES).join(phase.file());
    if let Ok(text) = std::fs::read_to_string(&own)
        && !text.trim().is_empty()
    {
        return Template {
            body: crate::slash::front_matter_body(&text).trim().to_string(),
            source: Some(own),
        };
    }
    Template {
        body: crate::slash::front_matter_body(phase.builtin_template())
            .trim()
            .to_string(),
        source: None,
    }
}

// ---------------------------------------------------------------------------
// tasks.md

/// One checkbox line of `tasks.md`, with what's under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    /// Its number (`3`, `2.1`), as written or counted.
    pub id: String,
    /// What to do (the line after the number, `[P]` taken off).
    pub title: String,
    /// Ticked.
    pub done: bool,
    /// Marked optional (`- [ ]*`).
    pub optional: bool,
    /// May run beside its neighbours (`[P]` at the end of its title, or
    /// `parallel: yes` under it).
    pub parallel: bool,
    /// The agent to run it (`agent: NAME` under it, or its parent's).
    pub agent: Option<String>,
    /// The requirements it serves (`_Requirements: 1.1, 2.3_`).
    pub requirements: Vec<String>,
    /// The lines under it (not its sub-tasks), as written.
    pub details: Vec<String>,
    /// Its line (from 0).
    pub line: usize,
    /// Its checkbox's indent.
    pub indent: usize,
    /// Its parent task (an index into [`Tasks::items`]).
    pub parent: Option<usize>,
    /// Where its checkbox's mark is in the text (a byte offset).
    mark: usize,
}

impl Task {
    /// `3. Title`, or `2.1 Title` for a sub-task (as tasks.md writes them).
    pub fn label(&self) -> String {
        if self.id.contains('.') {
            format!("{} {}", self.id, self.title)
        } else {
            format!("{}. {}", self.id, self.title)
        }
    }
}

/// `tasks.md`, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tasks {
    /// Every task, in order.
    pub items: Vec<Task>,
}

/// A checkbox line: (indent, mark offset in the line, mark, optional, rest).
fn checkbox(line: &str) -> Option<(usize, usize, char, bool, &str)> {
    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = &line[indent..];
    let after_bullet = rest
        .strip_prefix("- ")
        .or_else(|| rest.strip_prefix("* "))
        .or_else(|| rest.strip_prefix("+ "))?;
    let inner = after_bullet.strip_prefix('[')?;
    let mut chars = inner.chars();
    let mark = chars.next()?;
    if !matches!(mark, ' ' | 'x' | 'X' | '-' | '~') {
        return None;
    }
    let tail = chars.as_str().strip_prefix(']')?;
    let (optional, tail) = match tail.strip_prefix('*') {
        Some(t) => (true, t),
        None => (false, tail),
    };
    if !tail.is_empty() && !tail.starts_with([' ', '\t']) {
        return None;
    }
    let offset = indent + 2 + 1;
    Some((indent, offset, mark, optional, tail.trim()))
}

/// A task's number at the start of its text (`3.`, `2.1`), and the rest.
fn number(text: &str) -> (Option<String>, &str) {
    let end = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let num = text[..end].trim_end_matches('.');
    if num.is_empty() || !num.starts_with(|c: char| c.is_ascii_digit()) {
        return (None, text);
    }
    (Some(num.to_string()), text[end..].trim_start())
}

/// `key: value` in a detail line (`- agent: x`, `- _Requirements: 1.1_`).
fn field(line: &str) -> Option<(String, String)> {
    let l = line.trim();
    let l = l
        .strip_prefix("- ")
        .or_else(|| l.strip_prefix("* "))
        .unwrap_or(l)
        .trim();
    let l = l.trim_matches(|c| c == '_' || c == '*').trim();
    let (k, v) = l.split_once(':')?;
    let k = k.trim().trim_matches(|c| c == '_' || c == '*').trim();
    if k.is_empty() || k.contains(' ') {
        return None;
    }
    Some((
        k.to_ascii_lowercase(),
        v.trim()
            .trim_matches(|c| c == '_' || c == '*' || c == '`')
            .trim()
            .to_string(),
    ))
}

impl Tasks {
    /// Reads `tasks.md`'s text. Lines that aren't checkboxes are kept as
    /// details of the task above them (when indented under it).
    pub fn parse(text: &str) -> Tasks {
        let mut items: Vec<Task> = Vec::new();
        // Top-level and per-parent counters, for tasks without numbers.
        let mut counts: BTreeMap<Option<usize>, usize> = BTreeMap::new();
        let mut offset = 0;
        let mut in_code = false;
        for (n, raw) in text.split_inclusive('\n').enumerate() {
            let line = raw.trim_end_matches(['\n', '\r']);
            let start = offset;
            offset += raw.len();
            if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
                in_code = !in_code;
                continue;
            }
            if in_code {
                continue;
            }
            if let Some((indent, mark_at, mark, optional, rest)) = checkbox(line) {
                let parent = items.iter().rposition(|t| t.indent < indent);
                let (num, title) = number(rest);
                let count = counts.entry(parent).or_insert(0);
                *count += 1;
                let id = num.unwrap_or_else(|| match parent {
                    Some(p) => format!("{}.{count}", items[p].id),
                    None => count.to_string(),
                });
                let mut title = title.trim().to_string();
                let mut parallel = false;
                for tag in ["[P]", "[p]", "(parallel)"] {
                    if let Some(t) = title.strip_suffix(tag) {
                        title = t.trim_end().to_string();
                        parallel = true;
                    }
                }
                let agent = parent.and_then(|p| items[p].agent.clone());
                items.push(Task {
                    id,
                    title,
                    done: matches!(mark, 'x' | 'X'),
                    optional,
                    parallel,
                    agent,
                    requirements: Vec::new(),
                    details: Vec::new(),
                    line: n,
                    indent,
                    parent,
                    mark: start + mark_at,
                });
                continue;
            }
            if line.trim().is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            let Some(owner) = items.iter().rposition(|t| t.indent < indent) else {
                continue;
            };
            // Only the nearest task's own lines: a line under a sub-task's
            // level belongs to that sub-task.
            let t = &mut items[owner];
            t.details.push(line.trim().to_string());
            if let Some((k, v)) = field(line) {
                match k.as_str() {
                    "requirements" | "requirement" => {
                        t.requirements = v
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    "agent" if !v.is_empty() => t.agent = Some(v),
                    "parallel" => {
                        t.parallel = matches!(v.to_ascii_lowercase().as_str(), "yes" | "true")
                    }
                    _ => {}
                }
            }
        }
        // An agent named under a parent after its sub-tasks were read
        // still goes to them.
        for i in 0..items.len() {
            if items[i].agent.is_none() {
                let mut p = items[i].parent;
                while let Some(j) = p {
                    if let Some(a) = &items[j].agent {
                        items[i].agent = Some(a.clone());
                        break;
                    }
                    p = items[j].parent;
                }
            }
        }
        Tasks { items }
    }

    /// Whether task `i` has sub-tasks.
    pub fn has_children(&self, i: usize) -> bool {
        self.items.iter().any(|t| t.parent == Some(i))
    }

    /// The tasks that are work (those without sub-tasks).
    pub fn leaves(&self) -> Vec<usize> {
        (0..self.items.len())
            .filter(|&i| !self.has_children(i))
            .collect()
    }

    /// Done and all, counting work (tasks without sub-tasks).
    pub fn progress(&self) -> (usize, usize) {
        let leaves = self.leaves();
        let done = leaves.iter().filter(|&&i| self.items[i].done).count();
        (done, leaves.len())
    }

    /// The task numbered `id`.
    pub fn by_id(&self, id: &str) -> Option<usize> {
        let id = id.trim_end_matches('.');
        self.items.iter().position(|t| t.id == id)
    }

    fn under(&self, i: usize, root: usize) -> bool {
        let mut p = Some(i);
        while let Some(j) = p {
            if j == root {
                return true;
            }
            p = self.items[j].parent;
        }
        false
    }

    /// What `which` runs, as batches in order: each batch is one task,
    /// or several next to each other marked `[P]` (run at once). Tasks in
    /// `skip` are left out; optional ones only run when named.
    pub fn select(
        &self,
        which: &Which,
        skip: &BTreeSet<String>,
    ) -> Result<Vec<Vec<usize>>, String> {
        let open = |i: &usize| !self.items[*i].done && !skip.contains(&self.items[*i].id);
        let picked: Vec<usize> = match which {
            Which::Next | Which::All => self
                .leaves()
                .into_iter()
                .filter(open)
                .filter(|&i| !self.items[i].optional)
                .collect(),
            Which::Task(id) => {
                let Some(root) = self.by_id(id) else {
                    return Err(format!(
                        "there's no task {id} in tasks.md (there are {})",
                        self.items
                            .iter()
                            .map(|t| t.id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                };
                if !self.has_children(root) {
                    // Named: run even if it's ticked or optional.
                    if skip.contains(&self.items[root].id) {
                        vec![]
                    } else {
                        vec![root]
                    }
                } else {
                    self.leaves()
                        .into_iter()
                        .filter(|&i| self.under(i, root))
                        .filter(open)
                        .collect()
                }
            }
        };
        let mut batches: Vec<Vec<usize>> = Vec::new();
        for i in picked {
            match batches.last_mut() {
                Some(b)
                    if self.items[i].parallel
                        && b.iter().all(|&j| self.items[j].parallel)
                        && b.last().is_some_and(|&j| self.adjacent(j, i)) =>
                {
                    b.push(i)
                }
                _ => batches.push(vec![i]),
            }
        }
        if matches!(which, Which::Next) {
            batches.truncate(1);
        }
        Ok(batches)
    }

    /// Whether `b` comes right after `a` among the work tasks (finished
    /// ones in between don't count).
    fn adjacent(&self, a: usize, b: usize) -> bool {
        self.leaves()
            .into_iter()
            .filter(|&i| i > a && i < b)
            .all(|i| self.items[i].done)
    }
}

/// `text` with task `i`'s box ticked (or not), and its parents ticked
/// when all their sub-tasks are. Nothing else in the file changes.
pub fn set_done(text: &str, tasks: &Tasks, i: usize, done: bool) -> String {
    let mut marks: Vec<(usize, char)> = Vec::new();
    let mut state: Vec<bool> = tasks.items.iter().map(|t| t.done).collect();
    state[i] = done;
    marks.push((tasks.items[i].mark, if done { 'x' } else { ' ' }));
    let mut p = tasks.items[i].parent;
    while let Some(j) = p {
        let all = tasks
            .items
            .iter()
            .enumerate()
            .filter(|(_, t)| t.parent == Some(j))
            .all(|(k, _)| state[k]);
        if all != state[j] {
            state[j] = all;
            marks.push((tasks.items[j].mark, if all { 'x' } else { ' ' }));
        }
        p = tasks.items[j].parent;
    }
    let mut bytes = text.as_bytes().to_vec();
    for (at, c) in marks {
        if bytes.get(at).is_some_and(|b| b" xX-~".contains(b)) {
            bytes[at] = c as u8;
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_string())
}

/// Which tasks `/spec run` runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Which {
    /// The next one not done.
    Next,
    /// This one (or, with sub-tasks, those of them not done).
    Task(String),
    /// Every one not done, in order.
    All,
}

/// `/spec run`'s words: `[NAME] [task N | N | all | next]`.
pub fn parse_run(args: &[String]) -> Result<(Option<String>, Which), String> {
    let mut name = None;
    let mut which = Which::Next;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "all" => which = Which::All,
            "next" => which = Which::Next,
            "task" => {
                let n = args
                    .get(i + 1)
                    .ok_or("`task` needs a number: /spec run NAME task 3")?;
                which = Which::Task(n.clone());
                i += 1;
            }
            _ if a.starts_with(|c: char| c.is_ascii_digit()) => which = Which::Task(a.into()),
            _ if name.is_none() => name = Some(a.to_string()),
            _ => {
                return Err(format!(
                    "/spec run doesn't know `{a}`: /spec run [NAME] [task N|all]"
                ));
            }
        }
        i += 1;
    }
    Ok((name, which))
}

// ---------------------------------------------------------------------------
// The gate and its sealed approvals

/// What one approval is of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The file's fingerprint when approved ([`digest`]).
    pub digest: String,
    /// When (seconds since 1970).
    pub at: u64,
}

/// One spec's approvals, and the idea it started from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpecState {
    /// What it's for, as first said.
    pub idea: String,
    /// By file name.
    pub approved: BTreeMap<String, Approval>,
}

/// A project's approvals, as sealed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The project's folder (to tell projects apart if a hash clashed).
    pub root: String,
    /// By spec folder (from the root).
    pub specs: BTreeMap<String, SpecState>,
}

/// A file's fingerprint for approval. For `tasks.md` the boxes' marks
/// don't count, so ticking tasks keeps it approved.
pub fn digest(phase: Phase, text: &str) -> String {
    let normal: String = if phase == Phase::Tasks {
        text.lines()
            .map(|l| match checkbox(l) {
                Some((_, at, _, _, _)) => {
                    let mut s = l.to_string();
                    s.replace_range(at..at + 1, " ");
                    s
                }
                None => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        text.lines().collect::<Vec<_>>().join("\n")
    };
    vault::hex(&Sha256::digest(normal.trim().as_bytes()))
}

/// Where one step stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Its file isn't written.
    Missing,
    /// Written, not approved.
    Draft,
    /// Approved as it is.
    Approved,
    /// Approved, then changed.
    Changed,
}

/// Where a spec stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Each step, in [`Phase::ALL`]'s order.
    pub steps: [Step; 3],
    /// When each was approved.
    pub at: [Option<u64>; 3],
    /// `tasks.md`'s progress (done, all), if it's written.
    pub tasks: Option<(usize, usize)>,
    /// The idea it started from.
    pub idea: String,
}

impl Status {
    /// The step that needs work: the first not approved as it is (None:
    /// all three are). Everything after it waits.
    pub fn current(&self) -> Option<Phase> {
        Phase::ALL
            .into_iter()
            .find(|p| self.steps[p.index()] != Step::Approved)
    }

    /// Whether `phase` may be drafted or approved now: every step before
    /// it is approved as it is.
    pub fn gate(&self, phase: Phase) -> Result<(), String> {
        for p in Phase::ALL.into_iter().take_while(|p| *p < phase) {
            match self.steps[p.index()] {
                Step::Approved => {}
                s => {
                    return Err(format!(
                        "{} {}: approve it before {} (/spec NAME takes you there)",
                        p.file(),
                        match s {
                            Step::Missing => "isn't written yet",
                            Step::Changed => "changed since you approved it",
                            _ => "isn't approved yet",
                        },
                        phase.file()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Whether its tasks may run: all three steps approved as they are.
    pub fn ready(&self) -> Result<(), String> {
        match self.current() {
            None => Ok(()),
            Some(p) => Err(format!(
                "{} {}: tasks run only once requirements, design and tasks are all approved",
                p.file(),
                match self.steps[p.index()] {
                    Step::Missing => "isn't written yet",
                    Step::Changed => "changed since you approved it",
                    _ => "isn't approved yet",
                }
            )),
        }
    }

    /// One line: where it is (`design: waiting for approval`, `tasks 4/11`).
    pub fn describe(&self) -> String {
        match self.current() {
            None => match self.tasks {
                Some((d, n)) if n > 0 && d == n => format!("done {d}/{n}"),
                Some((d, n)) => format!("tasks {d}/{n}"),
                None => "ready".into(),
            },
            Some(p) => format!(
                "{}: {}",
                p.name(),
                match self.steps[p.index()] {
                    Step::Missing => "to draft",
                    Step::Changed => "changed, approve again",
                    _ => "waiting for approval",
                }
            ),
        }
    }
}

/// In-memory approvals for `--ephemeral` sessions (nothing on disk).
fn memory() -> &'static Mutex<BTreeMap<String, State>> {
    static M: OnceLock<Mutex<BTreeMap<String, State>>> = OnceLock::new();
    M.get_or_init(Mutex::default)
}

/// Where a project's approvals are kept: sealed in the vault, or (for
/// `--ephemeral`) in memory only.
#[derive(Clone, Debug)]
pub struct Approvals {
    /// The sealed file (None: memory only).
    file: Option<PathBuf>,
    /// The project.
    root: PathBuf,
}

impl Approvals {
    /// For the project at `root`, sealed in `vault_dir/specs` (`None`:
    /// kept in memory, for `--ephemeral`).
    pub fn new(vault_dir: Option<&Path>, root: &Path) -> Approvals {
        let file = vault_dir.map(|d| {
            let hash = vault::hex(&Sha256::digest(root.to_string_lossy().as_bytes()));
            d.join("specs").join(&hash[..32])
        });
        Approvals {
            file,
            root: root.to_path_buf(),
        }
    }

    /// The session's: sealed under the settings folder, or in memory
    /// when nothing may be written.
    pub fn for_app(app: &crate::setup::App) -> Approvals {
        let dir = app.settings.join("code");
        Approvals::new((!app.ephemeral).then_some(dir.as_path()), &app.root)
    }

    /// The sealed file (None: memory only).
    pub fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// The project's approvals (none yet: empty).
    pub fn load(&self) -> Result<State, String> {
        let root = self.root.to_string_lossy().into_owned();
        let Some(path) = &self.file else {
            return Ok(memory()
                .lock()
                .unwrap()
                .get(&root)
                .cloned()
                .unwrap_or_default());
        };
        let text = match vault::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(format!("this project's spec approvals: {e}")),
        };
        let state: State = serde_json::from_str(&text)
            .map_err(|e| format!("this project's spec approvals ({}): {e}", path.display()))?;
        if state.root != root {
            return Ok(State::default());
        }
        Ok(state)
    }

    fn save(&self, mut state: State) -> Result<(), String> {
        state.root = self.root.to_string_lossy().into_owned();
        let Some(path) = &self.file else {
            memory().lock().unwrap().insert(state.root.clone(), state);
            return Ok(());
        };
        let json = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
        vault::write(path, &json)
            .map_err(|e| format!("saving the spec approvals in the vault: {e}"))
    }

    fn change(&self, spec: &Spec, f: impl FnOnce(&mut SpecState)) -> Result<(), String> {
        let mut state = self.load()?;
        f(state.specs.entry(spec.key(&self.root)).or_default());
        self.save(state)
    }

    /// Where `spec` stands: its files against its approvals.
    pub fn status(&self, spec: &Spec) -> Result<Status, String> {
        let state = self.load()?;
        let mine = state
            .specs
            .get(&spec.key(&self.root))
            .cloned()
            .unwrap_or_default();
        let mut steps = [Step::Missing; 3];
        let mut at = [None; 3];
        let mut tasks = None;
        for p in Phase::ALL {
            let Some(text) = spec.read(p) else { continue };
            if p == Phase::Tasks {
                tasks = Some(Tasks::parse(&text).progress());
            }
            steps[p.index()] = match mine.approved.get(p.file()) {
                Some(a) if a.digest == digest(p, &text) => {
                    at[p.index()] = Some(a.at);
                    Step::Approved
                }
                Some(a) => {
                    at[p.index()] = Some(a.at);
                    Step::Changed
                }
                None => Step::Draft,
            };
        }
        Ok(Status {
            steps,
            at,
            tasks,
            idea: mine.idea,
        })
    }

    /// Approves `phase`'s file as it is now. Refused unless every step
    /// before it is approved as it is (no skipping ahead).
    pub fn approve(&self, spec: &Spec, phase: Phase) -> Result<(), String> {
        let st = self.status(spec)?;
        st.gate(phase)?;
        let Some(text) = spec.read(phase) else {
            return Err(format!(
                "{} isn't written yet: there's nothing to approve",
                phase.file()
            ));
        };
        if phase == Phase::Tasks && Tasks::parse(&text).items.is_empty() {
            return Err(
                "tasks.md has no tasks in it (checkbox lines like `- [ ] 1. Do this`): \
                 revise or edit it first"
                    .into(),
            );
        }
        let a = Approval {
            digest: digest(phase, &text),
            at: now(),
        };
        self.change(spec, |s| {
            s.approved.insert(phase.file().to_string(), a);
        })
    }

    /// Keeps what the spec is for (its first words).
    pub fn set_idea(&self, spec: &Spec, idea: &str) -> Result<(), String> {
        self.change(spec, |s| s.idea = idea.to_string())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Drafting

/// The message that asks the model to draft (or revise) `phase`'s file.
/// `current`: the draft to revise, `feedback`: what to change.
pub fn draft_prompt(
    root: &Path,
    spec: &Spec,
    phase: Phase,
    idea: &str,
    current: Option<&str>,
    feedback: Option<&str>,
    agents: &[String],
) -> String {
    let file = phase.file();
    let mut p = match (current, feedback) {
        (Some(_), Some(_)) => format!("Revise {file} for the spec `{}`.", spec.name),
        _ => format!("Draft {file} for the spec `{}`.", spec.name),
    };
    p.push_str(&format!(
        "\n\nThis is spec-driven work: requirements, then design, then tasks, each approved \
         by the user before the next. You're in plan mode for this step: read and search the \
         code as you need, but don't edit files or run commands, and don't call exit_plan. \
         Reply with the complete {file} only, as Markdown starting with its `# ` title: no \
         preamble and nothing after it. cloak-code saves your reply to {}/{file} and shows it \
         to the user to approve.",
        spec.shown(root)
    ));
    if !idea.trim().is_empty() {
        p.push_str(&format!("\n\n## What the spec is for\n\n{}", idea.trim()));
    }
    for before in Phase::ALL.into_iter().take_while(|b| *b < phase) {
        if let Some(t) = spec.read(before) {
            p.push_str(&format!(
                "\n\n## The approved {}\n\n{}",
                before.file(),
                fenced(&t)
            ));
        }
    }
    if let Some(c) = current {
        p.push_str(&format!(
            "\n\n## The current draft of {file}\n\n{}",
            fenced(c)
        ));
    }
    if let Some(f) = feedback {
        p.push_str(&format!(
            "\n\n## What the user wants changed\n\n{}\n\nKeep what they didn't ask to change.",
            f.trim()
        ));
    }
    if phase == Phase::Tasks && !agents.is_empty() {
        p.push_str(&format!(
            "\n\n## Agents that can run a task\n\n{}",
            agents.join(", ")
        ));
    }
    p.push_str(&format!(
        "\n\n## How to write {file}\n\n{}",
        template(root, phase).body
    ));
    p
}

/// `text` in a code fence long enough not to be closed by fences in it.
fn fenced(text: &str) -> String {
    let mut fence = "```".to_string();
    while text.contains(&fence) {
        fence.push('`');
    }
    format!("{fence}markdown\n{}\n{fence}", text.trim_end())
}

/// The file in the model's reply: inside a ```markdown fence if it wrapped
/// it in one, else from its first `# ` heading (anything before it is
/// chatter). None: nothing usable.
pub fn extract(reply: &str) -> Option<String> {
    let lines: Vec<&str> = reply.lines().collect();
    // A whole-reply fence.
    if let Some(open) = lines.iter().position(|l| {
        let t = l.trim_start();
        t.starts_with("```markdown") || t.starts_with("```md") || t.starts_with("````markdown")
    }) {
        let fence: String = lines[open]
            .trim_start()
            .chars()
            .take_while(|c| *c == '`')
            .collect();
        if let Some(close) = lines.iter().rposition(|l| l.trim() == fence)
            && close > open
        {
            let body = lines[open + 1..close].join("\n");
            if body.trim_start().starts_with('#') {
                return Some(body.trim().to_string());
            }
        }
    }
    let start = lines.iter().position(|l| l.starts_with("# "))?;
    let body = lines[start..].join("\n");
    let body = body.trim();
    (!body.is_empty()).then(|| body.to_string())
}

// ---------------------------------------------------------------------------
// Running tasks

/// How one task went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The task's number.
    pub id: String,
    /// Its title.
    pub title: String,
    /// `3. Title` ([`Task::label`]).
    pub label: String,
    /// The agent that ran it.
    pub agent: String,
    /// It's done (and ticked).
    pub ok: bool,
    /// The agent's report (or why it couldn't start).
    pub report: String,
}

/// The subagent's description for a task: `NAME task N` (fake-model
/// scripts name subagents by it).
pub fn description(spec: &Spec, task: &Task) -> String {
    format!("{} task {}", spec.name, task.id)
}

/// The prompt a task's subagent gets: the spec's three files and its task.
pub fn task_prompt(root: &Path, spec: &Spec, tasks: &Tasks, i: usize) -> String {
    let t = &tasks.items[i];
    let mut p = format!(
        "You're carrying out task {} of the spec `{}` ({}), one task of a checklist the user \
         approved.\n\n## Your task\n\n{}",
        t.id,
        spec.name,
        spec.shown(root),
        t.label()
    );
    if let Some(parent) = t.parent {
        let pt = &tasks.items[parent];
        p.push_str(&format!("\n\n(Part of task {}.)", pt.label()));
    }
    if !t.details.is_empty() {
        p.push('\n');
        for d in &t.details {
            p.push_str(&format!("\n{d}"));
        }
    }
    p.push_str(
        "\n\nDo this task only (the others are done before or after it), as the design says, \
         and test it where you can. Don't edit the spec's files: cloak-code ticks the task \
         when you report. Finish with a short report: what you changed (paths), how you \
         checked it, anything left. If you couldn't do the task, start your report with \
         `FAILED:` and say why.",
    );
    for ph in Phase::ALL {
        if let Some(text) = spec.read(ph) {
            p.push_str(&format!("\n\n## {}\n\n{}", ph.file(), fenced(&text)));
        }
    }
    p
}

/// Whether a report says the task failed.
pub fn failed(report: &str) -> bool {
    let t = report.trim_start().trim_start_matches(['*', '_', '#', ' ']);
    t.get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("failed:"))
}

/// Runs one batch of tasks (`batch`: indexes into `tasks`, read from
/// `spec`'s `tasks.md`) through subagents, at once if there are several.
/// A checkpoint opens first (for `/rewind`); each task that's done is
/// ticked in `tasks.md`, the change recorded in that checkpoint.
pub async fn run_batch(
    agent: &Agent,
    root: &Path,
    spec: &Spec,
    tasks: &Tasks,
    batch: &[usize],
    events: &UnboundedSender<UiEvent>,
    cancel: &CancellationToken,
) -> Vec<Outcome> {
    let host = &agent.host;
    let ids: Vec<&str> = batch.iter().map(|&i| tasks.items[i].id.as_str()).collect();
    crate::checkpoint::begin(
        agent,
        &format!(
            "/spec run {} task{} {}",
            spec.name,
            if ids.len() == 1 { "" } else { "s" },
            ids.join(", ")
        ),
    );
    let Some(sp) = host.subagents.get().cloned() else {
        return batch
            .iter()
            .map(|&i| Outcome {
                id: tasks.items[i].id.clone(),
                title: tasks.items[i].title.clone(),
                label: tasks.items[i].label(),
                agent: String::new(),
                ok: false,
                report: "subagents are off in this session, and spec tasks run in subagents \
                         (turn them on with [agents] in code.toml)"
                    .into(),
            })
            .collect();
    };
    sp.set_facts(agent);
    *host.current.lock().unwrap() = Some((events.clone(), cancel.clone()));
    let runs = batch.iter().map(|&i| {
        let t = &tasks.items[i];
        let name = t.agent.clone().unwrap_or_else(|| DEFAULT_AGENT.to_string());
        let input = json!({
            "agent": name,
            "description": description(spec, t),
            "prompt": task_prompt(root, spec, tasks, i),
        });
        let id = format!("spec_{}_{}", spec.name, t.id);
        let sp = &sp;
        async move {
            let out = if sp.hub.def(&name).is_none() {
                crate::tools::Output::error(format!(
                    "there's no agent called `{name}` (tasks.md names it for task {}): /agents \
                     lists them, or make it with /agents new",
                    t.id
                ))
            } else {
                host.run(&id, crate::subagent::TOOL, input, events, cancel)
                    .await
            };
            let ok = !out.is_error && !failed(&out.content) && !cancel.is_cancelled();
            Outcome {
                id: t.id.clone(),
                title: t.title.clone(),
                label: t.label(),
                agent: name,
                ok,
                report: out.content,
            }
        }
    });
    let outcomes = futures_util::future::join_all(runs).await;
    *host.current.lock().unwrap() = None;
    // Tick what's done, in the file as it is now.
    let path = spec.path(Phase::Tasks);
    for o in outcomes.iter().filter(|o| o.ok) {
        if let Err(e) = tick(agent, &path, &o.id) {
            let _ = events.send(UiEvent::Error {
                text: format!("task {} is done, but ticking it failed: {e}", o.id),
            });
        }
    }
    outcomes
}

/// Runs `which` tasks of `spec` without asking anything (`-p`): batch by
/// batch, the gate checked before each (an approved file changed mid-run
/// stops it), stopping at the first failed task. Each batch is announced
/// with a [`UiEvent::Notice`]. Err: the gate refused before anything ran.
pub async fn run_unattended(
    agent: &Agent,
    root: &Path,
    spec: &Spec,
    approvals: &Approvals,
    which: &Which,
    events: &UnboundedSender<UiEvent>,
    cancel: &CancellationToken,
) -> Result<Vec<Outcome>, String> {
    let mut all: Vec<Outcome> = Vec::new();
    let mut ran: BTreeSet<String> = BTreeSet::new();
    loop {
        let st = approvals.status(spec)?;
        if let Err(e) = st.ready() {
            if all.is_empty() {
                return Err(format!("spec `{}`: {e}", spec.name));
            }
            let _ = events.send(UiEvent::Error {
                text: format!("stopped: {e}"),
            });
            break;
        }
        let Some(text) = spec.read(Phase::Tasks) else {
            break;
        };
        let tasks = Tasks::parse(&text);
        let Some(batch) = tasks.select(which, &ran)?.into_iter().next() else {
            break;
        };
        for &i in &batch {
            let t = &tasks.items[i];
            let _ = events.send(UiEvent::Notice {
                text: format!("task {}", t.label()),
            });
        }
        let out = run_batch(agent, root, spec, &tasks, &batch, events, cancel).await;
        let bad = out.iter().any(|o| !o.ok);
        ran.extend(out.iter().map(|o| o.id.clone()));
        all.extend(out);
        if bad || cancel.is_cancelled() || *which == Which::Next {
            break;
        }
    }
    Ok(all)
}

/// Ticks task `id` in the `tasks.md` at `path`, recording the change in
/// the open checkpoint.
fn tick(agent: &Agent, path: &Path, id: &str) -> Result<(), String> {
    let before = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&before).into_owned();
    let tasks = Tasks::parse(&text);
    let i = tasks
        .by_id(id)
        .ok_or_else(|| format!("task {id} isn't in {} any more", path.display()))?;
    let after = set_done(&text, &tasks, i, true);
    if after == text {
        return Ok(());
    }
    std::fs::write(path, &after).map_err(|e| format!("{}: {e}", path.display()))?;
    agent
        .host
        .ctx
        .journal
        .lock()
        .unwrap()
        .record(path, Some(before));
    Ok(())
}

/// The names of the agents that can run tasks.
pub fn agent_names(agent: &Agent) -> Vec<String> {
    agent
        .host
        .subagents
        .get()
        .map(|sp| {
            sp.hub
                .defs()
                .into_iter()
                .filter(|d| d.problem.is_none())
                .map(|d| d.name)
                .collect()
        })
        .unwrap_or_default()
}

/// Which spec `/spec run` means: the one named, or the only one ready
/// to run (or with tasks left).
pub fn resolve(root: &Path, approvals: &Approvals, name: Option<&str>) -> Result<Spec, String> {
    if let Some(n) = name {
        return find(root, n).ok_or_else(|| {
            format!("there's no spec called `{n}`: /spec {n} IDEA starts one, /spec lists them")
        });
    }
    let all = list(root);
    if all.is_empty() {
        return Err("there are no specs yet: /spec NAME IDEA starts one".into());
    }
    let open: Vec<&Spec> = all
        .iter()
        .filter(|s| {
            approvals
                .status(s)
                .is_ok_and(|st| st.ready().is_ok() && st.tasks.is_some_and(|(d, n)| d < n))
        })
        .collect();
    match open.as_slice() {
        [one] => Ok((*one).clone()),
        [] if all.len() == 1 => Ok(all[0].clone()),
        _ => Err(format!(
            "which spec? /spec run NAME (there are {})",
            all.iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

// ---------------------------------------------------------------------------
// -p

/// `cloak code -p "/spec …"`: lists, shows, or runs tasks without
/// asking anything. Running needs all three steps approved (in a
/// terminal session first); drafting can't happen here. Returns the exit
/// code.
pub async fn headless(
    mut app: crate::setup::App,
    args: &str,
    format: crate::headless::Format,
) -> i32 {
    use crate::headless::{Format, exit};
    use std::io::Write;
    let words: Vec<String> = args.split_whitespace().map(str::to_string).collect();
    let approvals = Approvals::for_app(&app);
    let root = app.root.clone();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let json = format != Format::Text;
    let fail = |code: i32, msg: String| {
        if json {
            println!(
                "{}",
                json!({"type": "result", "is_error": true, "error": msg})
            );
        } else {
            eprintln!("cloak-code: {msg}");
        }
        code
    };
    match words.first().map(String::as_str) {
        None | Some("list" | "status") => {
            let specs = list(&root);
            let rows: Vec<serde_json::Value> = specs
                .iter()
                .map(|s| {
                    let st = approvals
                        .status(s)
                        .map(|st| st.describe())
                        .unwrap_or_else(|e| e);
                    json!({"name": s.name, "dir": s.shown(&root), "status": st})
                })
                .collect();
            if json {
                let _ = writeln!(out, "{}", json!({"type": "result", "specs": rows}));
            } else if specs.is_empty() {
                let _ = writeln!(out, "No specs. Start one in a session: /spec NAME IDEA");
            } else {
                for r in rows {
                    let _ = writeln!(
                        out,
                        "{}\t{}\t{}",
                        r["name"].as_str().unwrap_or(""),
                        r["status"].as_str().unwrap_or(""),
                        r["dir"].as_str().unwrap_or("")
                    );
                }
            }
            0
        }
        Some("run") => {
            let (name, which) = match parse_run(&words[1..]) {
                Ok(v) => v,
                Err(e) => return fail(exit::USAGE, e),
            };
            let spec = match resolve(&root, &approvals, name.as_deref()) {
                Ok(s) => s,
                Err(e) => return fail(exit::USAGE, e),
            };
            let cancel = CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    c2.cancel();
                }
            });
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let run = {
                let agent = &app.agent;
                let (root, spec, approvals, which, cancel) =
                    (&root, &spec, &approvals, &which, &cancel);
                async move {
                    let r = run_unattended(agent, root, spec, approvals, which, &tx, cancel).await;
                    drop(tx);
                    r
                }
            };
            let show = async {
                while let Some(ev) = rx.recv().await {
                    match &ev {
                        UiEvent::Notice { text } if !json => {
                            let _ = writeln!(err, "● {text}");
                        }
                        UiEvent::Subagent(s) if !json && !s.running() => {
                            let _ = writeln!(
                                err,
                                "  ⎿ {} {:?} ({} tool uses · {} tokens · {:.0}s · {})",
                                s.agent,
                                s.phase,
                                s.calls.len(),
                                s.tokens(),
                                s.elapsed().as_secs_f64(),
                                s.route
                            );
                        }
                        UiEvent::Error { text } if !json => {
                            let _ = writeln!(err, "cloak-code: {text}");
                        }
                        _ => {}
                    }
                    if format == Format::StreamJson
                        && let Ok(line) = serde_json::to_string(&ev)
                    {
                        let _ = writeln!(out, "{line}");
                    }
                }
            };
            let (results, ()) = tokio::join!(run, show);
            let _ = app.save();
            let results = match results {
                Ok(r) => r,
                Err(e) => {
                    return fail(
                        exit::USAGE,
                        format!(
                            "{e}. Review it in a session first: cloak code, then /spec {}",
                            spec.name
                        ),
                    );
                }
            };
            let code = if cancel.is_cancelled() {
                exit::INTERRUPTED
            } else if results.iter().any(|o| !o.ok) {
                exit::ERROR
            } else {
                exit::OK
            };
            if !json {
                for o in &results {
                    let mark = if o.ok { "✓" } else { "✗" };
                    let _ = writeln!(out, "{mark} task {}", o.label);
                    if !o.ok {
                        for l in o.report.trim().lines().take(20) {
                            let _ = writeln!(out, "  {l}");
                        }
                    }
                }
            }
            let progress = spec
                .read(Phase::Tasks)
                .map(|t| Tasks::parse(&t).progress())
                .unwrap_or((0, 0));
            if json {
                let rows: Vec<serde_json::Value> = results
                    .iter()
                    .map(|o| json!({"task": o.id, "title": o.title, "agent": o.agent, "ok": o.ok, "report": o.report}))
                    .collect();
                let _ = writeln!(
                    out,
                    "{}",
                    json!({"type": "result", "spec": spec.name, "is_error": code != 0,
                           "tasks": rows, "done": progress.0, "total": progress.1})
                );
            } else {
                let _ = writeln!(out, "{}: tasks {}/{}", spec.name, progress.0, progress.1);
                if code == exit::ERROR {
                    let _ = writeln!(
                        err,
                        "cloak-code: stopped at a failed task: fix it, then /spec run {} again",
                        spec.name
                    );
                }
            }
            app.agent.end("other").await;
            let _ = app.save();
            code
        }
        Some("show") => {
            let Some(spec) = words.get(1).and_then(|n| find(&root, n)) else {
                return fail(
                    exit::USAGE,
                    "/spec show NAME: which spec? (/spec lists them)".into(),
                );
            };
            match approvals.status(&spec) {
                Ok(st) => {
                    if json {
                        let steps: Vec<String> = st
                            .steps
                            .iter()
                            .map(|s| format!("{s:?}").to_lowercase())
                            .collect();
                        let _ = writeln!(
                            out,
                            "{}",
                            json!({"type": "result", "spec": spec.name, "status": st.describe(), "steps": steps})
                        );
                    } else {
                        let _ = writeln!(out, "{}: {}", spec.name, st.describe());
                    }
                    0
                }
                Err(e) => fail(exit::ERROR, e),
            }
        }
        Some(_) => fail(
            exit::USAGE,
            "drafting a spec asks you to approve each step, so it needs a terminal: run \
             `cloak code`, then /spec NAME IDEA. In -p, /spec runs tasks once all three steps \
             are approved: -p \"/spec run NAME all\""
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests;
