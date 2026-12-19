//! Custom slash commands: Markdown files that become `/name`, and skills
//! called the same way.
//!
//! A command is a `.md` file in the project's `.cloak/commands` (or
//! `.claude/commands`, read for compatibility) or the user's
//! `~/.config/cloak/commands` (or `~/.claude/commands`). Its name is the
//! file's name; a subfolder makes a namespace (`frontend/component.md` is
//! `/frontend:component`). When two have the same name, the project's wins
//! over the user's, and `.cloak` over `.claude`. Skills (see
//! [`crate::skills`]) can be called as `/skill-name` too.
//!
//! The front matter (all optional):
//!
//! ```text
//! ---
//! description: Fix a GitHub issue
//! argument-hint: <issue-number> [priority]
//! allowed-tools: Bash(git log:*), Bash(gh issue view:*)
//! model: claude-haiku-4-5
//! ---
//! Fix issue #$1 (priority $2). Recent history: !`git log --oneline -5`
//! The style guide is in @docs/style.md.
//! ```
//!
//! The body is what's sent. `$ARGUMENTS` is everything after the name,
//! `$1` to `$9` the words (quotes group), `$ARGUMENTS[0]` the first word;
//! a body with none of these gets the arguments appended as
//! `ARGUMENTS: ...`. `` !`command` `` runs the command (sandboxed, asking
//! like any shell call; `allowed-tools` pre-approves matching ones) and
//! puts its output in place; arguments are never put into these commands.
//! `@path` attaches the file, as in a message. `model` uses that model
//! for this one turn.
//!
//! A project's commands come with the repository, so they're untrusted:
//! the first time one runs (and whenever its file changes) the UI shows
//! where it comes from and what it runs, and asks. Nothing of a command
//! reaches the model until the user runs it.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::permissions::Rule;
use crate::skills::{Skill, front_matter};

/// Where a command comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The project's folder: came with the repository.
    Project,
    /// The user's own folder.
    User,
}

/// A custom command (or a skill called as one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Custom {
    /// Its name, without the slash (`frontend:component`).
    pub name: String,
    /// What it does, one line.
    pub description: String,
    /// What arguments it takes (`<issue-number> [priority]`).
    pub argument_hint: Option<String>,
    /// Tools its `` !`command` `` lines may use without asking, in Claude
    /// Code's form (`Bash(git status:*)`) or cloak's (`shell(git status*)`).
    pub allowed_tools: Vec<String>,
    /// The model for its turn.
    pub model: Option<String>,
    /// Project or user.
    pub source: Source,
    /// It's in a `.claude` folder.
    pub claude: bool,
    /// It's a skill.
    pub skill: bool,
    /// Its file.
    pub path: PathBuf,
    /// The plugin it comes with: then it's [`Source::Project`], and
    /// approving it holds for that exact plugin.
    pub plugin: Option<crate::plugins::Tag>,
}

impl Custom {
    /// What approving it covers: the file's text (and the plugin's
    /// content, for a plugin's).
    pub fn trust_text(&self, file: &str) -> String {
        match &self.plugin {
            Some(p) => format!("{file}\n\0plugin {} {}", p.name, p.hash),
            None => file.to_string(),
        }
    }

    /// "project", "user skill", "project · .claude", "plugin x" ...: for
    /// the menu.
    pub fn label(&self) -> String {
        let mut s = match (&self.plugin, self.source) {
            (Some(p), _) => format!("plugin {}", p.name),
            (None, Source::Project) => "project".to_string(),
            (None, Source::User) => "user".to_string(),
        };
        if self.skill {
            s.push_str(" skill");
        }
        if self.claude && self.plugin.is_none() {
            s.push_str(" · .claude");
        }
        s
    }

    /// The menu's description: what it does, its arguments, where it's from.
    pub fn menu_text(&self) -> String {
        let mut v = Vec::new();
        if !self.description.is_empty() {
            v.push(self.description.clone());
        }
        if let Some(h) = &self.argument_hint {
            v.push(h.clone());
        }
        v.push(self.label());
        v.join(" · ")
    }

    /// The file's text and its body (without front matter; for a skill,
    /// with the note on its folder).
    pub fn read(&self) -> Result<(String, String), String> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let body = if self.skill {
            let dir = self.path.parent().unwrap_or(Path::new("."));
            format!(
                "{}\n\n(This skill's folder: {}; files it mentions are relative to it.)",
                front_matter(&text).1.trim(),
                dir.display()
            )
        } else {
            front_matter(&text).1.trim().to_string()
        };
        Ok((text, body))
    }

    /// The rules `allowed-tools` grants, as cloak's rules.
    pub fn rules(&self) -> Vec<Rule> {
        self.allowed_tools
            .iter()
            .filter_map(|t| allowed_rule(t))
            .collect()
    }
}

/// A file's text without its front matter.
pub fn front_matter_body(text: &str) -> &str {
    front_matter(text).1
}

/// One `allowed-tools` entry as a rule: Claude Code's tool names mapped to
/// cloak's (`Bash` is `shell`), `:*` to `*`.
pub fn allowed_rule(entry: &str) -> Option<Rule> {
    let entry = entry.trim();
    let (tool, pattern) = match entry.split_once('(') {
        Some((t, rest)) => (t.trim(), Some(rest.strip_suffix(')')?)),
        None => (entry, None),
    };
    let tool = match tool {
        "Bash" => "shell",
        "Read" => "read",
        "Write" => "write",
        "Edit" | "MultiEdit" => "edit",
        "Grep" => "grep",
        "Glob" => "glob",
        "WebFetch" => "fetch",
        "WebSearch" => "search",
        t => t,
    };
    if tool.is_empty() {
        return None;
    }
    let pattern = pattern.map(|p| match p.strip_suffix(":*") {
        Some(head) => format!("{head}*"),
        None => p.to_string(),
    });
    let text = match pattern {
        Some(p) => format!("{tool}({p})"),
        None => tool.to_string(),
    };
    Rule::parse(&text).ok()
}

/// Splits `a, b(c, d), e` at commas outside parentheses (and a YAML
/// `[...]`).
fn split_list(v: &str) -> Vec<String> {
    let v = v.trim();
    let v = v
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(v);
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in v.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    out.into_iter()
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A command file read as a [`Custom`].
pub fn parse(name: &str, text: &str, path: &Path, source: Source, claude: bool) -> Custom {
    let (fields, body) = front_matter(text);
    let get = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };
    let description = get("description").unwrap_or_else(|| {
        body.lines()
            .map(|l| l.trim().trim_start_matches('#').trim())
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .chars()
            .take(100)
            .collect()
    });
    Custom {
        name: name.to_string(),
        description,
        argument_hint: get("argument-hint"),
        allowed_tools: get("allowed-tools")
            .map(|v| split_list(&v))
            .unwrap_or_default(),
        model: get("model").filter(|m| m != "inherit"),
        source,
        claude,
        skill: false,
        path: path.to_path_buf(),
        plugin: None,
    }
}

/// The commands in one folder, subfolders as namespaces.
pub fn scan(dir: &Path, source: Source, claude: bool) -> Vec<Custom> {
    let mut out = Vec::new();
    walk(dir, &mut Vec::new(), source, claude, &mut out, 0);
    out
}

fn walk(
    dir: &Path,
    ns: &mut Vec<String>,
    source: Source,
    claude: bool,
    out: &mut Vec<Custom>,
    depth: usize,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let Some(stem) = p.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
            continue;
        };
        if stem.starts_with('.') || stem.contains(char::is_whitespace) {
            continue;
        }
        if p.is_dir() {
            if depth < 4 {
                ns.push(stem);
                walk(&p, ns, source, claude, out, depth + 1);
                ns.pop();
            }
        } else if p.extension().is_some_and(|e| e == "md")
            && let Ok(text) = std::fs::read_to_string(&p)
        {
            let mut name = ns.join(":");
            if !name.is_empty() {
                name.push(':');
            }
            name.push_str(&stem);
            out.push(parse(&name, &text, &p, source, claude));
        }
    }
}

/// The folders commands are looked for in, the winning ones first:
/// the project's before the user's, `.cloak` before `.claude`.
pub fn dirs(root: &Path) -> Vec<(PathBuf, Source, bool)> {
    let mut v = vec![
        (root.join(".cloak/commands"), Source::Project, false),
        (root.join(".claude/commands"), Source::Project, true),
    ];
    if let Some(c) = cloak_reqwest::envfile::config_dir() {
        v.push((c.join("commands"), Source::User, false));
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        v.push((home.join(".claude/commands"), Source::User, true));
    }
    v
}

/// Every command in `dirs`, then the skills not already taken, the first
/// of each name winning. Names in `reserved` (the built-in commands) are
/// left out.
pub fn load(
    dirs: &[(PathBuf, Source, bool)],
    skills: &[Skill],
    root: &Path,
    reserved: &[&str],
) -> Vec<Custom> {
    let mut out: Vec<Custom> = Vec::new();
    let add = |c: Custom, out: &mut Vec<Custom>| {
        if !reserved.contains(&c.name.as_str()) && !out.iter().any(|o| o.name == c.name) {
            out.push(c);
        }
    };
    for (d, source, claude) in dirs {
        for c in scan(d, *source, *claude) {
            add(c, &mut out);
        }
    }
    for s in skills {
        if s.name.is_empty() || s.name.contains(char::is_whitespace) {
            continue;
        }
        let text = std::fs::read_to_string(&s.path).unwrap_or_default();
        let source = if s.path.starts_with(root) {
            Source::Project
        } else {
            Source::User
        };
        let claude = s.path.components().any(|c| c.as_os_str() == ".claude");
        let mut c = parse(&s.name, &text, &s.path, source, claude);
        c.description = s.description.clone();
        c.skill = true;
        add(c, &mut out);
    }
    out
}

/// A piece of a command's body: text, or a `` !`command` ``.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// Text (arguments go in here).
    Text(String),
    /// A command to run; its output goes in its place.
    Shell(String),
}

/// The body cut at its `` !`command` ``s.
pub fn parts(body: &str) -> Vec<Part> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("!`") {
        let after = &rest[i + 2..];
        let Some(end) = after.find('`') else {
            break;
        };
        let cmd = &after[..end];
        if cmd.trim().is_empty() || cmd.contains('\n') {
            out.push(Part::Text(rest[..i + 2].to_string()));
            rest = after;
            continue;
        }
        out.push(Part::Text(rest[..i].to_string()));
        out.push(Part::Shell(cmd.trim().to_string()));
        rest = &after[end + 1..];
    }
    out.push(Part::Text(rest.to_string()));
    // Neighbouring texts back together.
    let mut merged: Vec<Part> = Vec::new();
    for p in out {
        match (merged.last_mut(), p) {
            (Some(Part::Text(a)), Part::Text(b)) => a.push_str(&b),
            (_, p) => merged.push(p),
        }
    }
    merged.retain(|p| !matches!(p, Part::Text(t) if t.is_empty()));
    merged
}

/// Whether `text` has an argument placeholder.
pub fn has_placeholder(text: &str) -> bool {
    let b = text.as_bytes();
    text.contains("$ARGUMENTS")
        || (0..b.len().saturating_sub(1)).any(|i| b[i] == b'$' && (b'1'..=b'9').contains(&b[i + 1]))
}

/// Puts the arguments in: `$ARGUMENTS`, `$ARGUMENTS[N]` (from 0), `$1` to
/// `$9` (missing ones empty).
pub fn substitute(text: &str, args: &str) -> String {
    let words = crate::permissions::shell_words(args);
    let word = |i: usize| words.get(i).cloned().unwrap_or_default();
    let mut out = String::with_capacity(text.len() + args.len());
    let mut rest = text;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(a) = after.strip_prefix("ARGUMENTS") {
            if let Some(idx) = a.strip_prefix('[')
                && let Some(close) = idx.find(']')
                && let Ok(n) = idx[..close].parse::<usize>()
            {
                out.push_str(&word(n));
                rest = &idx[close + 1..];
            } else {
                out.push_str(args);
                rest = a;
            }
        } else if let Some(d) = after.chars().next().filter(|c| ('1'..='9').contains(c))
            && !after[1..].starts_with(|c: char| c.is_ascii_digit())
        {
            out.push_str(&word(d as usize - '1' as usize));
            rest = &after[1..];
        } else {
            out.push('$');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The parts with the arguments in their texts (never in the commands);
/// with no placeholder anywhere, `ARGUMENTS: ...` is appended.
pub fn with_arguments(parts: &[Part], args: &str) -> Vec<Part> {
    let any = parts
        .iter()
        .any(|p| matches!(p, Part::Text(t) if has_placeholder(t)));
    let mut out: Vec<Part> = parts
        .iter()
        .map(|p| match p {
            Part::Text(t) => Part::Text(substitute(t, args)),
            s => s.clone(),
        })
        .collect();
    if !any && !args.trim().is_empty() {
        out.push(Part::Text(format!("\n\nARGUMENTS: {}", args.trim())));
    }
    out
}

/// Which project commands the user has run (by file and content), kept
/// sealed in the vault.
pub struct Trust {
    path: Option<PathBuf>,
    /// Read-only ([`Trust::read_only`]): what's trusted now, in memory.
    kept: Option<std::sync::Mutex<Vec<String>>>,
}

impl Trust {
    /// The list in `dir` (`code`), or one that remembers nothing.
    pub fn new(dir: Option<&Path>) -> Trust {
        Trust::named(dir, "trusted-commands")
    }

    /// The same kind of list under another name in `dir` (the project
    /// hooks you approved are `trusted-hooks`).
    pub fn named(dir: Option<&Path>, file: &str) -> Trust {
        Trust {
            path: dir.map(|d| d.join(file)),
            kept: None,
        }
    }

    /// One that reads the list but keeps what's trusted from now on in
    /// memory only (`--ephemeral`: nothing is written).
    pub fn read_only(mut self) -> Trust {
        self.kept = Some(Default::default());
        self
    }

    fn key(path: &Path, text: &str) -> String {
        let mut h = Sha256::new();
        h.update(path.to_string_lossy().as_bytes());
        h.update([0]);
        h.update(text.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn all(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .path
            .as_ref()
            .and_then(|p| cloak_reqwest::vault::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if let Some(k) = &self.kept {
            v.extend(k.lock().unwrap().iter().cloned());
        }
        v
    }

    /// Whether this file, with this text, was run before.
    pub fn trusted(&self, path: &Path, text: &str) -> bool {
        self.all().contains(&Trust::key(path, text))
    }

    /// Whether some version of this file was run before (it changed since).
    pub fn seen(&self, path: &Path) -> bool {
        let tag = Trust::key(path, "");
        self.all().iter().any(|k| k == &format!("path:{tag}"))
    }

    /// Remembers this file and text.
    pub fn trust(&self, path: &Path, text: &str) -> Result<(), String> {
        let k = Trust::key(path, text);
        let tag = format!("path:{}", Trust::key(path, ""));
        if let Some(kept) = &self.kept {
            kept.lock().unwrap().extend([k, tag]);
            return Ok(());
        }
        let Some(p) = &self.path else {
            return Ok(());
        };
        let mut all = self.all();
        for k in [k, tag] {
            if !all.contains(&k) {
                all.push(k);
            }
        }
        let from = all.len().saturating_sub(2000);
        let json = serde_json::to_vec(&all[from..]).map_err(|e| e.to_string())?;
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        cloak_reqwest::vault::write(p, &json).map_err(|e| format!("remembering the command: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn front_matter_fields() {
        let c = parse(
            "fix",
            "---\ndescription: Fix an issue: fast\nargument-hint: <issue> [priority]\n\
             allowed-tools: Bash(git log:*), Bash(gh issue view:*), Read\nmodel: haiku\n---\n\
             Fix #$1.\n",
            Path::new("/p/fix.md"),
            Source::Project,
            false,
        );
        assert_eq!(c.description, "Fix an issue: fast");
        assert_eq!(c.argument_hint.as_deref(), Some("<issue> [priority]"));
        assert_eq!(
            c.allowed_tools,
            vec!["Bash(git log:*)", "Bash(gh issue view:*)", "Read"]
        );
        assert_eq!(c.model.as_deref(), Some("haiku"));
        let rules: Vec<String> = c.rules().iter().map(|r| r.to_string()).collect();
        assert_eq!(
            rules,
            vec!["shell(git log*)", "shell(gh issue view*)", "read"]
        );
        assert_eq!(
            c.menu_text(),
            "Fix an issue: fast · <issue> [priority] · project"
        );

        // A YAML list, no description (the first line), `model: inherit`.
        let c = parse(
            "x",
            "---\nallowed-tools:\n  - Bash(ls:*)\n  - \"Grep\"\nmodel: inherit\n---\n\n# Tidy up\nbody",
            Path::new("/p/x.md"),
            Source::User,
            true,
        );
        assert_eq!(c.allowed_tools, vec!["Bash(ls:*)", "Grep"]);
        assert_eq!(c.description, "Tidy up");
        assert_eq!(c.model, None);
        assert_eq!(c.label(), "user · .claude");
        // No front matter at all.
        let c = parse("y", "Just do it", Path::new("/p/y.md"), Source::User, false);
        assert_eq!(c.description, "Just do it");
        assert!(c.allowed_tools.is_empty());
    }

    #[test]
    fn arguments() {
        // The cases from Claude Code's docs.
        assert_eq!(
            substitute("Fix issue #$ARGUMENTS following our standards", "123 high"),
            "Fix issue #123 high following our standards"
        );
        assert_eq!(
            substitute(
                "Review PR #$1 with priority $2 and assign to $3",
                "456 high alice"
            ),
            "Review PR #456 with priority high and assign to alice"
        );
        assert_eq!(
            substitute("first $ARGUMENTS[0], second $ARGUMENTS[1]", "a b"),
            "first a, second b"
        );
        // Quotes group words; missing ones are empty; $ alone stays.
        assert_eq!(
            substitute("[$1] [$2] [$3] costs $5 or $ or $10", "\"two words\" x"),
            "[two words] [x] [] costs  or $ or $10"
        );
        // No placeholder: appended.
        let p = with_arguments(&parts("Tidy the code."), "src/main.rs");
        assert_eq!(
            p,
            vec![
                Part::Text("Tidy the code.".into()),
                Part::Text("\n\nARGUMENTS: src/main.rs".into())
            ]
        );
        // None given: nothing appended.
        assert_eq!(
            with_arguments(&parts("Tidy."), " "),
            vec![Part::Text("Tidy.".into())]
        );
    }

    #[test]
    fn shell_parts_never_get_arguments() {
        let p = parts("Status: !`git status --short` then $1 and !`echo $1`. Not !`` nor !` a");
        assert_eq!(
            p,
            vec![
                Part::Text("Status: ".into()),
                Part::Shell("git status --short".into()),
                Part::Text(" then $1 and ".into()),
                Part::Shell("echo $1".into()),
                Part::Text(". Not !`` nor !` a".into()),
            ]
        );
        let w = with_arguments(&p, "x; rm -rf /");
        assert_eq!(w[2], Part::Text(" then x; and ".into()));
        assert_eq!(w[3], Part::Shell("echo $1".into()));
    }

    #[test]
    fn namespaces_and_precedence() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("proj");
        let home = d.path().join("home");
        write(
            &root.join(".cloak/commands/deploy.md"),
            "---\ndescription: cloak's\n---\nA",
        );
        write(
            &root.join(".claude/commands/deploy.md"),
            "---\ndescription: claude's\n---\nB",
        );
        write(&root.join(".claude/commands/review.md"), "Review it");
        write(
            &root.join(".cloak/commands/frontend/component.md"),
            "---\ndescription: a component\n---\nMake $1",
        );
        write(&root.join(".cloak/commands/notes.txt"), "not a command");
        write(&home.join("cmds/review.md"), "user's review");
        write(&home.join("cmds/deploy.md"), "user's deploy");
        write(&home.join("cmds/mine.md"), "only mine");
        write(&home.join("cmds/help.md"), "a /help of its own");
        let dirs = vec![
            (root.join(".cloak/commands"), Source::Project, false),
            (root.join(".claude/commands"), Source::Project, true),
            (home.join("cmds"), Source::User, false),
        ];
        // A skill: called as a command unless one has its name.
        write(
            &root.join(".cloak/skills/lint/SKILL.md"),
            "---\nname: lint\ndescription: Lint it\n---\nRun the linter.",
        );
        write(&root.join(".cloak/skills/mine.md"), "a skill named mine");
        let skills = crate::skills::load(&[root.join(".cloak/skills")]);
        let all = load(&dirs, &skills, &root, &["help"]);
        let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["deploy", "frontend:component", "review", "mine", "lint"]
        );
        assert_eq!(all[0].description, "cloak's");
        assert_eq!(all[0].source, Source::Project);
        assert!(!all[0].claude);
        assert_eq!(all[2].description, "Review it");
        assert!(all[2].claude);
        assert_eq!(all[3].source, Source::User);
        assert!(!all[3].skill);
        assert!(all[4].skill);
        assert_eq!(all[4].label(), "project skill");
        let (_, body) = all[4].read().unwrap();
        assert!(body.starts_with("Run the linter."));
        let (_, body) = all[1].read().unwrap();
        assert_eq!(body, "Make $1");
    }

    #[test]
    fn trust_is_by_file_and_content() {
        let d = tempfile::tempdir().unwrap();
        let t = Trust::new(Some(d.path()));
        let p = Path::new("/proj/.cloak/commands/deploy.md");
        assert!(!t.trusted(p, "A"));
        assert!(!t.seen(p));
        t.trust(p, "A").unwrap();
        assert!(t.trusted(p, "A"));
        assert!(!t.trusted(p, "A changed"));
        assert!(t.seen(p));
        assert!(!t.trusted(Path::new("/other/deploy.md"), "A"));
        // Sealed: no path or text in the clear.
        let raw = std::fs::read(d.path().join("trusted-commands")).unwrap();
        assert!(cloak_reqwest::vault::is_sealed(&raw));
        // No folder: remembers nothing, and says so by asking again.
        let none = Trust::new(None);
        none.trust(p, "A").unwrap();
        assert!(!none.trusted(p, "A"));
        // Read-only: what was kept still counts; new ones last in memory.
        let before = std::fs::read(d.path().join("trusted-commands")).unwrap();
        let ro = Trust::new(Some(d.path())).read_only();
        assert!(ro.trusted(p, "A"));
        ro.trust(p, "B").unwrap();
        assert!(ro.trusted(p, "B"));
        assert_eq!(
            std::fs::read(d.path().join("trusted-commands")).unwrap(),
            before
        );
        assert!(!Trust::new(Some(d.path())).trusted(p, "B"));
    }
}
