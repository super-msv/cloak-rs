//! Instruction files: what the model is told about how to work here.
//!
//! Loaded at the start, in this order (a later file takes precedence over
//! an earlier one where they disagree):
//!
//! 1. yours: `~/.config/cloak/AGENTS.md`;
//! 2. the project's: `AGENTS.md`, `CLAUDE.md` (for projects set up for
//!    Claude Code) and `.cloak/AGENTS.md`;
//! 3. the project's rules that are always included: `.cloak/rules/*.md`,
//!    `.kiro/steering/*.md` and `.claude/rules/*.md`;
//! 4. your local notes for the project: `AGENTS.local.md` and
//!    `CLAUDE.local.md` (kept out of git).
//!
//! Loaded later, when they apply:
//!
//! - an `AGENTS.md` (or `CLAUDE.md`, `AGENTS.local.md`) in a subfolder,
//!   the first time a file under it is read or edited;
//! - a rule with `inclusion: fileMatch` (and a `fileMatchPattern` glob,
//!   Kiro's steering format) or Claude Code's `paths:` list, the first
//!   time a matching file is read or edited;
//! - a rule with `inclusion: manual` (or `auto`), when you write `#name`
//!   in a message or run `/rules name`.
//!
//! Those reach the model with the tool result (or your message), so the
//! system prompt stays the same all session and nothing unrelated is sent
//! to a cloud model.
//!
//! A file can pull in others with `@path` (or Kiro's `#[[file:path]]`),
//! relative to itself, up to [`IMPORT_DEPTH`] levels deep; a cycle stops.
//! A project's files can import only from the project, yours from your
//! home folder too; anything else is held back until you allow it
//! ([`Instructions::outside`]), and files that hold credentials never
//! are.
//!
//! A project's files come with the repository: they're text for the
//! model, never settings. Front matter that tries to set anything else
//! (`mode`, `allow`, `tools`...) is ignored with a warning.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::skills::front_matter;

/// How many levels of `@path` imports are followed.
pub const IMPORT_DEPTH: usize = 4;

/// The most of one file (with its imports) that's loaded, in bytes.
pub const FILE_MAX: usize = 100 * 1024;

/// Where an instruction file comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Yours (`~/.config/cloak`): you wrote it.
    User,
    /// The project's: it came with the repository.
    Project,
    /// Your local notes for the project (`AGENTS.local.md`).
    Local,
}

impl Scope {
    /// `user`, `project`, `local`.
    pub fn name(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::Project => "project",
            Scope::Local => "local",
        }
    }
}

/// Why a file was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    /// Always, at the start.
    Always,
    /// It's in a subfolder, and this file there was read or edited.
    Nested {
        /// The file, relative to the project.
        file: String,
    },
    /// Its glob matched a file read or edited.
    Matched {
        /// The glob.
        glob: String,
        /// The file, relative to the project.
        file: String,
    },
    /// You asked for it (`#name`, `/rules name`).
    Manual,
}

impl Why {
    /// In a few words: `always`, `matched src/** (src/a.rs)`.
    pub fn describe(&self) -> String {
        match self {
            Why::Always => "always".into(),
            Why::Nested { file } => format!("nested, for {file}"),
            Why::Matched { glob, file } => format!("matched {glob} ({file})"),
            Why::Manual => "asked for with #name".into(),
        }
    }
}

/// A file loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The file.
    pub path: PathBuf,
    /// Its text, with what it imports appended.
    pub text: String,
    /// Why it's loaded.
    pub why: Why,
    /// Whose it is.
    pub scope: Scope,
    /// The files it imported (at any depth), each with the file that
    /// imported it.
    pub imports: Vec<(PathBuf, PathBuf)>,
}

impl Loaded {
    /// How it reaches the model mid-session (after a tool result, or with
    /// your message): marked, with why.
    pub fn for_model(&self, root: &Path) -> String {
        format!(
            "<instructions from=\"{}\" why=\"{}\">\n{}\n</instructions>",
            show(root, &self.path),
            self.why.describe(),
            self.text.trim()
        )
    }
}

/// When a rule is included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inclusion {
    /// Always (the default).
    Always,
    /// When a file matching one of these globs is read or edited.
    FileMatch(Vec<String>),
    /// Only when asked for (`#name`).
    Manual,
    /// Kiro's `auto` (by description): here, like `manual`.
    Auto,
}

impl Inclusion {
    /// `always`, `fileMatch src/**`, `manual`.
    pub fn describe(&self) -> String {
        match self {
            Inclusion::Always => "always".into(),
            Inclusion::FileMatch(g) => format!("fileMatch {}", g.join(", ")),
            Inclusion::Manual => "manual".into(),
            Inclusion::Auto => "auto (as manual)".into(),
        }
    }
}

/// A rule (steering) file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Its name (the file's name without `.md`), for `#name`.
    pub name: String,
    /// The file.
    pub path: PathBuf,
    /// When it's included.
    pub inclusion: Inclusion,
    /// What it's about (from its front matter), if it says.
    pub description: String,
}

/// The project's instruction files: those loaded, and the rules and
/// subfolders that may load more.
#[derive(Clone, Debug, Default)]
pub struct Instructions {
    root: PathBuf,
    home: Option<PathBuf>,
    /// Loaded at the start (in the system prompt), in order.
    pub start: Vec<Loaded>,
    /// Loaded since (nested, matched, asked for), in order.
    pub later: Vec<Loaded>,
    /// Every rule file found, loaded or not.
    pub rules: Vec<Rule>,
    /// What to tell the user: imports refused, cycles, front matter
    /// ignored.
    pub warnings: Vec<String>,
    /// Imports held back because they're outside the project (and your
    /// home, for your own files): (the file, the file importing it).
    pub outside: Vec<(PathBuf, PathBuf)>,
    allowed: Vec<PathBuf>,
    dirs_seen: HashSet<PathBuf>,
}

/// The rule folders, in the order a name is looked up (the first wins).
pub const RULE_DIRS: &[&str] = &[".cloak/rules", ".kiro/steering", ".claude/rules"];

/// Front matter keys a rule may have; anything else is ignored.
const RULE_KEYS: &[&str] = &[
    "inclusion",
    "fileMatchPattern",
    "paths",
    "globs",
    "name",
    "description",
    "alwaysApply",
];

/// `path` relative to `root` when inside it, `~/…` under home.
pub fn show(root: &Path, path: &Path) -> String {
    if let Ok(r) = path.strip_prefix(root) {
        return r.to_string_lossy().replace('\\', "/");
    }
    if let Some(home) = std::env::var_os("HOME")
        && let Ok(r) = path.strip_prefix(&home)
    {
        return format!("~/{}", r.to_string_lossy());
    }
    path.to_string_lossy().into_owned()
}

impl Instructions {
    /// Loads the files for the project at `root`: yours from cloak's
    /// settings folder, home from `$HOME`.
    pub fn load(root: &Path) -> Instructions {
        Instructions::load_with(
            root,
            cloak_reqwest::envfile::config_dir().as_deref(),
            std::env::var_os("HOME").map(PathBuf::from).as_deref(),
            &[],
        )
    }

    /// Loads with your settings folder `user`, your home `home`, and the
    /// outside imports you allowed.
    pub fn load_with(
        root: &Path,
        user: Option<&Path>,
        home: Option<&Path>,
        allowed: &[PathBuf],
    ) -> Instructions {
        let mut s = Instructions {
            root: root.to_path_buf(),
            home: home.map(Path::to_path_buf),
            allowed: allowed.to_vec(),
            ..Instructions::default()
        };
        if let Some(u) = user {
            s.add_start(&u.join("AGENTS.md"), Scope::User);
        }
        for f in ["AGENTS.md", "CLAUDE.md", ".cloak/AGENTS.md"] {
            s.add_start(&root.join(f), Scope::Project);
        }
        s.rules = s.find_rules();
        for r in s.rules.clone() {
            if r.inclusion == Inclusion::Always
                && let Some(l) = s.read(&r.path, Scope::Project, Why::Always)
            {
                s.start.push(l);
            }
        }
        for f in ["AGENTS.local.md", "CLAUDE.local.md"] {
            s.add_start(&root.join(f), Scope::Local);
        }
        // The root's own files are loaded: a read there adds nothing.
        s.dirs_seen.insert(root.to_path_buf());
        s
    }

    /// The same files at the start, nothing loaded since: for a
    /// subagent, whose conversation hasn't seen what this one loaded.
    pub fn fresh(&self) -> Instructions {
        let mut i = self.clone();
        i.later.clear();
        i.dirs_seen.clear();
        i.dirs_seen.insert(i.root.clone());
        i
    }

    /// The project's root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn add_start(&mut self, path: &Path, scope: Scope) {
        if let Some(l) = self.read(path, scope, Why::Always) {
            self.start.push(l);
        }
    }

    /// Every file loaded, the start's first.
    pub fn all(&self) -> impl Iterator<Item = &Loaded> {
        self.start.iter().chain(self.later.iter())
    }

    /// Whether `path` is loaded (or imported by one that is).
    pub fn is_loaded(&self, path: &Path) -> bool {
        self.all()
            .any(|l| l.path == path || l.imports.iter().any(|(p, _)| p == path))
    }

    /// The start's files as (path, text), for the system prompt.
    pub fn for_prompt(&self) -> Vec<(PathBuf, String)> {
        self.start
            .iter()
            .map(|l| (l.path.clone(), l.text.clone()))
            .collect()
    }

    /// The rules in the project's rule folders, the first of each name
    /// winning.
    fn find_rules(&mut self) -> Vec<Rule> {
        let mut out: Vec<Rule> = Vec::new();
        for d in RULE_DIRS {
            let dir = self.root.join(d);
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut files: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "md") && p.is_file())
                .collect();
            files.sort();
            for p in files {
                let Ok(text) = std::fs::read_to_string(&p) else {
                    continue;
                };
                let rule = self.parse_rule(&p, &text);
                if !out.iter().any(|r| r.name == rule.name) {
                    out.push(rule);
                }
            }
        }
        out
    }

    fn parse_rule(&mut self, path: &Path, text: &str) -> Rule {
        let (fields, _) = front_matter(text);
        let get = |k: &str| {
            fields
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.clone())
        };
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ignored: Vec<&str> = fields
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !RULE_KEYS.iter().any(|r| r.eq_ignore_ascii_case(k)))
            .collect();
        if !ignored.is_empty() {
            self.warnings.push(format!(
                "{}: `{}` ignored: instruction files can't change permissions or settings",
                show(&self.root, path),
                ignored.join("`, `")
            ));
        }
        let globs = get("fileMatchPattern")
            .or_else(|| get("paths"))
            .or_else(|| get("globs"))
            .map(|v| list(&v))
            .unwrap_or_default();
        let inclusion = match get("inclusion").map(|v| v.to_ascii_lowercase()).as_deref() {
            Some("manual") => Inclusion::Manual,
            Some("auto") => Inclusion::Auto,
            Some("filematch") if !globs.is_empty() => Inclusion::FileMatch(globs),
            Some("filematch") => {
                self.warnings.push(format!(
                    "{}: `inclusion: fileMatch` needs a `fileMatchPattern`: it's loaded always",
                    show(&self.root, path)
                ));
                Inclusion::Always
            }
            Some("always") | None if globs.is_empty() => Inclusion::Always,
            Some("always") => Inclusion::Always,
            None => Inclusion::FileMatch(globs),
            Some(other) => {
                self.warnings.push(format!(
                    "{}: `inclusion: {other}` isn't always, fileMatch, manual or auto: it's \
                     loaded only when asked for",
                    show(&self.root, path)
                ));
                Inclusion::Manual
            }
        };
        Rule {
            name: get("name").unwrap_or(stem),
            path: path.to_path_buf(),
            inclusion,
            description: get("description").unwrap_or_default(),
        }
    }

    /// Reads `path` (none: missing or empty), its imports expanded.
    fn read(&mut self, path: &Path, scope: Scope, why: Why) -> Option<Loaded> {
        let raw = std::fs::read_to_string(path).ok()?;
        let (_, body) = if is_rule(&self.root, path) {
            front_matter(&raw)
        } else {
            (Vec::new(), raw.as_str())
        };
        if body.trim().is_empty() {
            return None;
        }
        let mut imports = Vec::new();
        let mut stack = vec![canonical(path)];
        let mut text = self.expand(body, path, scope, 1, &mut stack, &mut imports);
        if text.len() > FILE_MAX {
            let mut cut = FILE_MAX;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
            text.push_str("\n[cut: the rest is over the size limit]");
            self.warnings.push(format!(
                "{} is over {} KB with its imports: the rest was left out",
                show(&self.root, path),
                FILE_MAX / 1024
            ));
        }
        Some(Loaded {
            path: path.to_path_buf(),
            text,
            why,
            scope,
            imports,
        })
    }

    /// `text` (from `file`) with the files it imports appended, each
    /// marked; `depth` is this file's level (1 for a loaded file).
    fn expand(
        &mut self,
        text: &str,
        file: &Path,
        scope: Scope,
        depth: usize,
        stack: &mut Vec<PathBuf>,
        imports: &mut Vec<(PathBuf, PathBuf)>,
    ) -> String {
        let mut out = text.to_string();
        let dir = file.parent().unwrap_or(Path::new("."));
        for target in import_targets(text) {
            let path = self.resolve(dir, &target);
            let key = canonical(&path);
            if !path.is_file() {
                continue;
            }
            if stack.contains(&key) {
                self.warnings.push(format!(
                    "{}: importing {} again would loop: skipped",
                    show(&self.root, file),
                    show(&self.root, &path)
                ));
                continue;
            }
            if imports.iter().any(|(p, _)| canonical(p) == key) {
                continue;
            }
            if depth > IMPORT_DEPTH {
                self.warnings.push(format!(
                    "{}: imports go at most {IMPORT_DEPTH} levels deep: {} skipped",
                    show(&self.root, file),
                    show(&self.root, &path)
                ));
                continue;
            }
            if crate::permissions::protected(&key, false).is_some() {
                self.warnings.push(format!(
                    "{}: {} may hold credentials: never imported",
                    show(&self.root, file),
                    show(&self.root, &path)
                ));
                continue;
            }
            if !self.may_import(scope, &key) {
                if !self.outside.iter().any(|(p, _)| p == &key) {
                    self.outside.push((key.clone(), file.to_path_buf()));
                }
                continue;
            }
            let Ok(t) = std::fs::read_to_string(&path) else {
                continue;
            };
            imports.push((path.clone(), file.to_path_buf()));
            stack.push(key);
            let inner = self.expand(&t, &path, scope, depth + 1, stack, imports);
            stack.pop();
            out.push_str(&format!(
                "\n\n<!-- imported from {} -->\n{}",
                show(&self.root, &path),
                inner.trim()
            ));
        }
        out
    }

    fn resolve(&self, dir: &Path, target: &str) -> PathBuf {
        let p = match (target.strip_prefix("~/"), &self.home) {
            (Some(rest), Some(h)) => h.join(rest),
            _ => dir.join(target),
        };
        crate::permissions::normalize(dir, &p)
    }

    /// A project's (or local) file may import from the project; yours
    /// from your home too. Anything else only once you allowed it.
    fn may_import(&self, scope: Scope, path: &Path) -> bool {
        let root = canonical(&self.root);
        if path.starts_with(&root) {
            return true;
        }
        if scope == Scope::User
            && let Some(h) = &self.home
            && path.starts_with(canonical(h))
        {
            return true;
        }
        self.allowed.iter().any(|a| canonical(a) == path)
    }

    /// What reading or editing `path` (absolute) loads: instruction files
    /// in the folders between the project's root and it, and rules whose
    /// glob matches it, each once.
    pub fn on_path(&mut self, path: &Path) -> Vec<Loaded> {
        let Ok(rel) = path.strip_prefix(&self.root) else {
            return Vec::new();
        };
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        let mut out = Vec::new();
        // Folders from the root down to the file's own.
        let mut dirs = Vec::new();
        let mut d = path.parent();
        while let Some(x) = d {
            if !x.starts_with(&self.root) || x == self.root {
                break;
            }
            dirs.push(x.to_path_buf());
            d = x.parent();
        }
        dirs.reverse();
        for dir in dirs {
            if !self.dirs_seen.insert(dir.clone()) {
                continue;
            }
            for (f, scope) in [
                ("AGENTS.md", Scope::Project),
                ("CLAUDE.md", Scope::Project),
                ("AGENTS.local.md", Scope::Local),
                ("CLAUDE.local.md", Scope::Local),
            ] {
                let p = dir.join(f);
                if self.is_loaded(&p) {
                    continue;
                }
                let why = Why::Nested {
                    file: rel_s.clone(),
                };
                if let Some(l) = self.read(&p, scope, why) {
                    out.push(l);
                }
            }
        }
        for r in self.rules.clone() {
            let Inclusion::FileMatch(globs) = &r.inclusion else {
                continue;
            };
            if self.is_loaded(&r.path) {
                continue;
            }
            if let Some(g) = globs.iter().find(|g| glob_matches(g, &rel_s)) {
                let why = Why::Matched {
                    glob: g.clone(),
                    file: rel_s.clone(),
                };
                if let Some(l) = self.read(&r.path, Scope::Project, why) {
                    out.push(l);
                }
            }
        }
        self.later.extend(out.iter().cloned());
        out
    }

    /// Loads the rule called `name` (asked for with `#name` or `/rules
    /// name`).
    pub fn manual(&mut self, name: &str) -> Result<Loaded, String> {
        let Some(r) = self.rules.iter().find(|r| r.name == name).cloned() else {
            let names: Vec<&str> = self.rules.iter().map(|r| r.name.as_str()).collect();
            return Err(if names.is_empty() {
                format!(
                    "there's no rule `{name}`: rules are .md files in {}",
                    RULE_DIRS.join(", ")
                )
            } else {
                format!("there's no rule `{name}` (there are: {})", names.join(", "))
            });
        };
        if self.is_loaded(&r.path) {
            return Err(format!("`{name}` is loaded already"));
        }
        let l = self
            .read(&r.path, Scope::Project, Why::Manual)
            .ok_or_else(|| format!("{} is empty", show(&self.root, &r.path)))?;
        self.later.push(l.clone());
        Ok(l)
    }

    /// The rule names written as `#name` in `text` (a `#` at the start or
    /// after a space), each once, in order.
    pub fn hash_names(&self, text: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for w in text.split_whitespace() {
            let Some(n) = w.strip_prefix('#') else {
                continue;
            };
            let n = n.trim_end_matches(|c: char| ",.;:!?)".contains(c));
            if self.rules.iter().any(|r| r.name == n) && !out.iter().any(|o| o == n) {
                out.push(n.to_string());
            }
        }
        out
    }

    /// The rules not loaded yet.
    pub fn waiting(&self) -> Vec<&Rule> {
        self.rules
            .iter()
            .filter(|r| !self.is_loaded(&r.path))
            .collect()
    }

    /// Allows an import outside the project and loads again.
    pub fn allow_and_reload(&self, path: &Path, user: Option<&Path>) -> Instructions {
        let mut allowed = self.allowed.clone();
        allowed.push(path.to_path_buf());
        Instructions::load_with(&self.root, user, self.home.as_deref(), &allowed)
    }
}

/// Whether `path` is in one of the project's rule folders (front matter
/// is read only there).
fn is_rule(root: &Path, path: &Path) -> bool {
    RULE_DIRS.iter().any(|d| path.starts_with(root.join(d)))
}

/// A path with links resolved when it exists.
fn canonical(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// A front matter value as a list: `a, b`, or `["a", "b"]`.
fn list(v: &str) -> Vec<String> {
    let v = v.trim();
    let inner = v
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(v);
    let parts: Vec<&str> = if inner.len() != v.len() {
        inner.split(',').collect()
    } else {
        inner.split(", ").collect()
    };
    parts
        .into_iter()
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Whether `glob` matches `rel` (a path relative to the project). A
/// glob without a `/` matches the file's name anywhere (`*.rs`).
pub fn glob_matches(glob: &str, rel: &str) -> bool {
    let build = |g: &str| {
        globset::GlobBuilder::new(g)
            .literal_separator(true)
            .build()
            .map(|g| g.compile_matcher())
    };
    let Ok(m) = build(glob) else {
        return false;
    };
    if m.is_match(rel) {
        return true;
    }
    if !glob.contains('/')
        && let Ok(m) = build(&format!("**/{glob}"))
    {
        return m.is_match(rel);
    }
    false
}

/// The paths `text` imports: `@path` words (a `@` at the start or after
/// a space, the path with a `/` or a `.`), and `#[[file:path]]`. Not in
/// code blocks or inline code.
pub fn import_targets(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        // Inline code out.
        let mut plain = String::new();
        for (i, part) in line.split('`').enumerate() {
            if i % 2 == 0 {
                plain.push_str(part);
                plain.push(' ');
            }
        }
        let mut rest = plain.as_str();
        while let Some(i) = rest.find("#[[file:") {
            let after = &rest[i + 8..];
            if let Some(end) = after.find("]]") {
                out.push(after[..end].trim().to_string());
                rest = &after[end + 2..];
            } else {
                break;
            }
        }
        for w in plain.split_whitespace() {
            let Some(p) = w.strip_prefix('@') else {
                continue;
            };
            let p = p.trim_end_matches(|c: char| ",;:!?)\"'".contains(c));
            let p = p.strip_suffix('.').unwrap_or(p);
            if p.is_empty() || p.contains('@') || !(p.contains('/') || p.contains('.')) {
                continue;
            }
            out.push(p.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn project() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("proj");
        let user = d.path().join("cfg");
        let home = d.path().join("home");
        for p in [&root, &user, &home] {
            std::fs::create_dir_all(p).unwrap();
        }
        let root = root.canonicalize().unwrap();
        (d, root, user, home)
    }

    fn load(root: &Path, user: &Path, home: &Path) -> Instructions {
        Instructions::load_with(root, Some(user), Some(home), &[])
    }

    #[test]
    fn precedence_order() {
        let (_d, root, user, home) = project();
        write(&user.join("AGENTS.md"), "user says");
        write(&root.join("AGENTS.md"), "project says");
        write(&root.join("CLAUDE.md"), "claude says");
        write(&root.join(".cloak/AGENTS.md"), "cloak says");
        write(&root.join(".cloak/rules/style.md"), "always rule");
        write(
            &root.join(".kiro/steering/tech.md"),
            "---\ninclusion: always\n---\nkiro rule",
        );
        write(&root.join("AGENTS.local.md"), "local says");
        write(&root.join("CLAUDE.local.md"), "claude local says");
        let i = load(&root, &user, &home);
        let texts: Vec<&str> = i.start.iter().map(|l| l.text.trim()).collect();
        assert_eq!(
            texts,
            [
                "user says",
                "project says",
                "claude says",
                "cloak says",
                "always rule",
                "kiro rule",
                "local says",
                "claude local says"
            ]
        );
        let scopes: Vec<Scope> = i.start.iter().map(|l| l.scope).collect();
        assert_eq!(scopes[0], Scope::User);
        assert_eq!(scopes[1], Scope::Project);
        assert_eq!(scopes[6], Scope::Local);
        // The local notes come last: they win.
        assert!(
            i.for_prompt()
                .last()
                .unwrap()
                .0
                .ends_with("CLAUDE.local.md")
        );
    }

    #[test]
    fn imports_follow_and_stop_on_cycles_and_depth() {
        let (_d, root, user, home) = project();
        // a → b → c → d → e → f: depth 4 stops before f.
        write(&root.join("AGENTS.md"), "top @docs/b.md");
        write(&root.join("docs/b.md"), "B imports @c.md");
        write(&root.join("docs/c.md"), "C imports @./d.md");
        write(&root.join("docs/d.md"), "D imports @e.md");
        write(&root.join("docs/e.md"), "E imports @f.md");
        write(&root.join("docs/f.md"), "F too deep");
        let i = load(&root, &user, &home);
        let t = &i.start[0].text;
        for x in ["B imports", "C imports", "D imports", "E imports"] {
            assert!(t.contains(x), "{x} missing: {t}");
        }
        assert!(!t.contains("F too deep"), "{t}");
        assert!(i.warnings.iter().any(|w| w.contains("at most 4 levels")));
        assert_eq!(i.start[0].imports.len(), 4);
        assert!(i.is_loaded(&root.join("docs/e.md")));

        // A cycle: x → y → x.
        write(&root.join("AGENTS.md"), "X @y.md");
        write(&root.join("y.md"), "Y @AGENTS.md and @y.md");
        let i = load(&root, &user, &home);
        assert_eq!(i.start[0].text.matches("Y @AGENTS.md").count(), 1);
        assert!(
            i.warnings.iter().any(|w| w.contains("loop")),
            "{:?}",
            i.warnings
        );
    }

    #[test]
    fn imports_stay_inside_unless_allowed() {
        let (d, root, user, home) = project();
        let elsewhere = d.path().join("elsewhere.md");
        write(&elsewhere, "OUTSIDE TEXT");
        write(&home.join("notes.md"), "HOME TEXT");
        write(&home.join(".ssh/id_x"), "KEY");
        write(
            &root.join("AGENTS.md"),
            &format!(
                "see @{} and @~/notes.md and @~/.ssh/id_x\n```\n@in/code.md\n```\n`@x/y.md`",
                elsewhere.display()
            ),
        );
        write(&user.join("AGENTS.md"), "mine: @~/notes.md");
        let i = load(&root, &user, &home);
        // Yours may import from home; the project's may not.
        assert!(i.start[0].text.contains("HOME TEXT"));
        let p = &i.start[1].text;
        assert!(!p.contains("OUTSIDE TEXT") && !p.contains("HOME TEXT") && !p.contains("KEY"));
        let held: Vec<&PathBuf> = i.outside.iter().map(|(p, _)| p).collect();
        assert!(
            held.contains(&&elsewhere.canonicalize().unwrap()),
            "{held:?}"
        );
        // Allowed, it's loaded.
        let again = i.allow_and_reload(&elsewhere.canonicalize().unwrap(), Some(&user));
        assert!(again.start[1].text.contains("OUTSIDE TEXT"));
        assert_eq!(import_targets("a @b.md `@c.md` me@x.org @user"), ["b.md"]);
        assert_eq!(import_targets("#[[file:docs/api.md]] ok"), ["docs/api.md"]);
    }

    #[test]
    fn file_match_loads_only_on_matching_paths() {
        let (_d, root, user, home) = project();
        write(
            &root.join(".kiro/steering/rust.md"),
            "---\ninclusion: fileMatch\nfileMatchPattern: \"src/**/*.rs\"\n---\nRUST RULES",
        );
        write(
            &root.join(".claude/rules/api.md"),
            "---\npaths:\n  - \"api/**\"\n---\nAPI RULES",
        );
        let mut i = load(&root, &user, &home);
        assert!(i.start.is_empty());
        assert!(i.on_path(&root.join("README.md")).is_empty());
        assert!(i.on_path(&root.join("src/x.py")).is_empty());
        let l = i.on_path(&root.join("src/a/b.rs"));
        assert_eq!(l.len(), 1);
        assert!(l[0].text.contains("RUST RULES"));
        assert_eq!(
            l[0].why,
            Why::Matched {
                glob: "src/**/*.rs".into(),
                file: "src/a/b.rs".into()
            }
        );
        // Once.
        assert!(i.on_path(&root.join("src/c.rs")).is_empty());
        let l = i.on_path(&root.join("api/v1.json"));
        assert!(l[0].text.contains("API RULES"));
        assert_eq!(i.later.len(), 2);
        assert!(glob_matches("*.rs", "deep/x.rs"));
        assert!(!glob_matches("src/*.rs", "src/a/x.rs"));
    }

    #[test]
    fn nested_files_load_when_read_there() {
        let (_d, root, user, home) = project();
        write(&root.join("AGENTS.md"), "root");
        write(&root.join("crates/a/AGENTS.md"), "CRATE A");
        write(&root.join("crates/AGENTS.local.md"), "CRATES LOCAL");
        let mut i = load(&root, &user, &home);
        assert_eq!(i.start.len(), 1);
        assert!(i.on_path(&root.join("other/x.rs")).is_empty());
        let l = i.on_path(&root.join("crates/a/src/lib.rs"));
        let texts: Vec<&str> = l.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, ["CRATES LOCAL", "CRATE A"]);
        assert_eq!(l[0].scope, Scope::Local);
        assert!(i.on_path(&root.join("crates/a/b.rs")).is_empty());
        // Outside the project: nothing.
        assert!(i.on_path(Path::new("/etc/AGENTS.md")).is_empty());
    }

    #[test]
    fn manual_rules_and_hash_names() {
        let (_d, root, user, home) = project();
        write(
            &root.join(".cloak/rules/release.md"),
            "---\ninclusion: manual\ndescription: how to release\n---\nRELEASE STEPS",
        );
        write(
            &root.join(".kiro/steering/release.md"),
            "---\ninclusion: always\n---\nshadowed",
        );
        write(
            &root.join(".kiro/steering/db.md"),
            "---\ninclusion: auto\nmode: auto\nallow: shell\n---\nDB",
        );
        let mut i = load(&root, &user, &home);
        assert!(i.start.is_empty(), "the .cloak one wins by name");
        assert_eq!(i.rules.len(), 2);
        assert_eq!(i.rules[1].inclusion, Inclusion::Auto);
        // Settings in front matter are ignored, with a warning.
        assert!(
            i.warnings
                .iter()
                .any(|w| w.contains("`mode`, `allow` ignored"))
        );
        assert_eq!(
            i.hash_names("ship it #release, then #nope and #release"),
            ["release"]
        );
        let l = i.manual("release").unwrap();
        assert!(l.text.contains("RELEASE STEPS") && !l.text.contains("inclusion"));
        assert_eq!(l.why, Why::Manual);
        assert!(i.manual("release").unwrap_err().contains("already"));
        assert!(
            i.manual("x")
                .unwrap_err()
                .contains("there are: release, db")
        );
        assert_eq!(i.waiting().len(), 1);
        assert!(
            l.for_model(&root)
                .starts_with("<instructions from=\".cloak/rules/release.md\"")
        );
    }
}
