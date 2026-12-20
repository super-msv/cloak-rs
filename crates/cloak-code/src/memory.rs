//! Memory: what you (`#` at the start of a message) and the model (auto
//! memory) keep for later sessions.
//!
//! `#text` adds a line to one of four places:
//!
//! - **project**: the project's `AGENTS.md` (it goes with the repository);
//! - **local**: `AGENTS.local.md`, kept out of git (`.git/info/exclude`);
//! - **user**: your own `~/.config/cloak/AGENTS.md`, for every project;
//! - **cloak**: cloak's encrypted memory (cloak-agents' `memory_*`, sealed
//!   in the vault, never in plaintext on disk). The default when the line
//!   looks personal ([`looks_personal`]).
//!
//! Auto memory: the model saves notes with the same encrypted memory
//! tools (`memory_note`, `memory_put`); what it saved is shown after the
//! turn and in `/memory`. What the model saves is kept for this project
//! only ([`project_namespace`]): a note a repository talked it into never
//! reaches another project's sessions. Your own `#` notes are for every
//! project. Once the session has read untrusted content, a save asks
//! first in every mode, and is kept marked as from outside. The trusted
//! notes (yours and this project's) go in the next session's system
//! prompt ([`prompt_section`]), within [`PROMPT_LINES`] lines and
//! [`PROMPT_BYTES`] bytes.

use std::path::{Path, PathBuf};

use cloak_agents::memory::{Memory, Provenance};

/// cloak-code's namespace in cloak-agents' memory: your own notes, for
/// every project.
pub const NAMESPACE: &str = crate::agents::AGENT;

/// The namespace for what the model saves in the project at `root`:
/// `code-` and a hash of the project's real path.
pub fn project_namespace(root: &Path) -> String {
    use sha2::{Digest, Sha256};
    let real = crate::permissions::resolve_links(root);
    let hash = Sha256::digest(real.to_string_lossy().as_bytes());
    let hex: String = hash.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{NAMESPACE}-{hex}")
}

/// The most lines of memory put in the system prompt.
pub const PROMPT_LINES: usize = 200;

/// The most bytes of memory put in the system prompt.
pub const PROMPT_BYTES: usize = 25 * 1024;

/// Where a `#` line goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The project's `AGENTS.md`.
    Project,
    /// `AGENTS.local.md`, not in git.
    Local,
    /// Your `~/.config/cloak/AGENTS.md`.
    User,
    /// cloak's encrypted memory.
    Cloak,
}

impl Target {
    /// Every target, in the order offered.
    pub const ALL: [Target; 4] = [Target::Project, Target::Local, Target::User, Target::Cloak];

    /// Its name in the picker.
    pub fn label(self) -> &'static str {
        match self {
            Target::Project => "project",
            Target::Local => "local",
            Target::User => "user",
            Target::Cloak => "cloak (encrypted)",
        }
    }

    /// Where it goes, in a few words.
    pub fn detail(self) -> &'static str {
        match self {
            Target::Project => "AGENTS.md: shared with the repository",
            Target::Local => "AGENTS.local.md: this project, kept out of git",
            Target::User => "~/.config/cloak/AGENTS.md: every project",
            Target::Cloak => "cloak's encrypted memory: sealed in the vault, never in the repo",
        }
    }
}

/// Where the files are.
pub struct Places<'a> {
    /// The project's root.
    pub root: &'a Path,
    /// cloak's settings folder (for your `AGENTS.md`), if there is one.
    pub user: Option<&'a Path>,
    /// cloak-agents' folder (the vault's), for the encrypted memory.
    pub vault: &'a Path,
}

/// Whether `text` looks personal (about you rather than the code): first
/// person, an email address, a phone number, or words like "password"
/// and "address". Such lines default to cloak's encrypted memory.
pub fn looks_personal(text: &str) -> bool {
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    let first_person = [
        "i", "i'm", "i've", "i'd", "i'll", "me", "my", "mine", "myself",
    ];
    if words.iter().any(|w| first_person.contains(w)) {
        return true;
    }
    let personal = [
        "password",
        "passwords",
        "birthday",
        "address",
        "phone",
        "wife",
        "husband",
        "partner",
        "doctor",
        "salary",
        "bank",
        "health",
        "personal",
        "private",
    ];
    if words.iter().any(|w| personal.contains(w)) {
        return true;
    }
    let email = regex::Regex::new(r"[\w.+-]+@[\w-]+\.[\w.]+").unwrap();
    let phone = regex::Regex::new(r"\+?\d[\d \-()]{7,}\d").unwrap();
    email.is_match(text) || phone.is_match(text)
}

/// The target a `#` line starts on: cloak's encrypted memory when it
/// looks personal, else the project's local file.
pub fn default_target(text: &str) -> Target {
    if looks_personal(text) {
        Target::Cloak
    } else {
        Target::Local
    }
}

/// A `#` line, ready to keep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prepared {
    /// A file's new text (the line appended), and whether it must be kept
    /// out of git afterwards ([`exclude_from_git`]).
    File {
        /// The file.
        path: PathBuf,
        /// Its whole text with the line.
        text: String,
        /// Keep it out of git.
        local: bool,
    },
    /// A note for cloak's encrypted memory.
    Cloak(String),
}

/// Where `line` goes for `target`, and what that file says then. The UI
/// writes files through the tool host (the `write` tool, so the
/// permission rules, protected paths, hooks and checkpoints apply);
/// [`add`] writes them directly.
pub fn prepare(target: Target, line: &str, at: &Places<'_>) -> Result<Prepared, String> {
    let line = line.trim();
    if line.is_empty() {
        return Err("nothing to remember: write it after the #".into());
    }
    let path = match target {
        Target::Project => at.root.join("AGENTS.md"),
        Target::Local => at.root.join("AGENTS.local.md"),
        Target::User => at
            .user
            .ok_or("there's no settings folder (set HOME or CLOAK_CONFIG_DIR)")?
            .join("AGENTS.md"),
        Target::Cloak => return Ok(Prepared::Cloak(line.to_string())),
    };
    let text = appended(&std::fs::read_to_string(&path).unwrap_or_default(), line);
    Ok(Prepared::File {
        path,
        text,
        local: target == Target::Local,
    })
}

/// Where a target is, for people.
pub fn place(target: Target) -> &'static str {
    match target {
        Target::Project => "AGENTS.md",
        Target::Local => "AGENTS.local.md",
        Target::User => "~/.config/cloak/AGENTS.md",
        Target::Cloak => "cloak's encrypted memory",
    }
}

/// Keeps a note in cloak's encrypted memory, as yours.
pub fn keep_sealed(vault: &Path, line: &str) -> Result<(), String> {
    let mut m = Memory::open(vault, NAMESPACE)?;
    m.note(line, &["remembered"], Provenance::User, None)?;
    Ok(())
}

/// Adds `line` to `target`, writing files directly (for scripts and
/// tests; a session goes through the tool host). Returns where it went,
/// for people.
pub fn add(target: Target, line: &str, at: &Places<'_>) -> Result<String, String> {
    match prepare(target, line, at)? {
        Prepared::File { path, text, local } => {
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            }
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
            if local {
                exclude_from_git(at.root, "AGENTS.local.md")?;
            }
        }
        Prepared::Cloak(l) => keep_sealed(at.vault, &l)?,
    }
    Ok(place(target).into())
}

/// `had` with `- line` appended.
fn appended(had: &str, line: &str) -> String {
    let mut text = had.to_string();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    if !line.starts_with("- ") {
        text.push_str("- ");
    }
    text.push_str(line);
    text.push('\n');
    text
}

/// Keeps `name` out of git: a line in `.git/info/exclude` (not
/// `.gitignore`, which is shared), unless git ignores it already.
/// Written by cloak-code itself for your `#` line, never by the model: it
/// only lists files for git to leave alone.
pub fn exclude_from_git(root: &Path, name: &str) -> Result<(), String> {
    let git = root.join(".git");
    if !git.is_dir() {
        return Ok(());
    }
    let listed = |p: &Path| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .any(|l| l.trim() == name || l.trim() == format!("/{name}"))
    };
    if listed(&root.join(".gitignore")) {
        return Ok(());
    }
    let exclude = git.join("info/exclude");
    if listed(&exclude) {
        return Ok(());
    }
    append_raw(&exclude, &format!("/{name}"))
}

fn append_raw(path: &Path, line: &str) -> Result<(), String> {
    let mut text = std::fs::read_to_string(path).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The memory section of the system prompt: how to use auto memory, and
/// the notes kept so far (yours and the model's, newest first, never
/// ones that came from outside), within the caps. None when auto memory
/// is off.
pub fn prompt_section(vault: &Path, root: &Path, auto: bool) -> Option<String> {
    if !auto {
        return None;
    }
    let mut s = String::from(
        "\n# Memory\nYou have an encrypted memory for this project that lasts between sessions \
         (`memory_note`, `memory_put`, `memory_search`). When you learn something worth keeping that isn't in \
         the project's files (the user's preferences, how this project is built or tested, a \
         decision and its reason), save it with `memory_note`, in one short line. Never save \
         secrets. The user sees what you saved after each turn.\n",
    );
    let opened: Vec<Memory> = [NAMESPACE.to_string(), project_namespace(root)]
        .iter()
        .filter_map(|n| Memory::open(vault, n).ok())
        .collect();
    let entries: Vec<_> = opened
        .iter()
        .flat_map(|m| m.list())
        .filter(|e| !e.provenance.untrusted())
        .collect();
    if entries.is_empty() {
        return Some(s);
    }
    s.push_str("Saved so far:\n");
    let mut bytes = 0;
    for (lines, e) in entries.into_iter().enumerate() {
        let text = match &e.key {
            Some(k) => format!("- {k}: {}", one_line(&e.text)),
            None => format!("- {}", one_line(&e.text)),
        };
        if lines + 1 > PROMPT_LINES || bytes + text.len() + 1 > PROMPT_BYTES {
            s.push_str("- (more: use memory_search)\n");
            break;
        }
        bytes += text.len() + 1;
        s.push_str(&text);
        s.push('\n');
    }
    Some(s)
}

fn one_line(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What the memory tools saved, in a line for the user (from the call's
/// input). None for other tools.
pub fn saved_line(tool: &str, input: &serde_json::Value) -> Option<String> {
    match tool {
        "memory_note" => input["text"]
            .as_str()
            .map(|t| crate::tools::one_line(t, 80)),
        "memory_put" => {
            let k = input["key"].as_str()?;
            let v = input["value"].as_str().unwrap_or("");
            Some(crate::tools::one_line(&format!("{k}: {v}"), 80))
        }
        _ => None,
    }
}

/// Whether `tool` writes to memory (refused while auto memory is off).
pub fn writes(tool: &str) -> bool {
    matches!(tool, "memory_note" | "memory_put")
}

/// The secret-looking parts of `text` replaced with `[redacted]`: private
/// keys, well-known token formats, and `key = value` lines whose name
/// says secret. For text that's about to be written into the project
/// (`/init`), on top of the vault's own values ([`crate::agent::ToolHost::scrub`]).
pub fn scrub_patterns(text: &str) -> String {
    let pats = [
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bxox[abposr]-[A-Za-z0-9\-]{10,}",
        r"\bglpat-[A-Za-z0-9_\-]{20,}",
        r"\bAIza[0-9A-Za-z_\-]{35}\b",
        r"(?i)\b([A-Za-z_]*(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)[A-Za-z_]*\s*[:=]\s*)[^\s`]{8,}",
    ];
    let mut out = text.to_string();
    for (i, p) in pats.iter().enumerate() {
        let re = regex::Regex::new(p).unwrap();
        out = if i == pats.len() - 1 {
            re.replace_all(&out, "${1}[redacted]").into_owned()
        } else {
            re.replace_all(&out, "[redacted]").into_owned()
        };
    }
    out
}

/// `/init`'s file: refused when there's one already, unless `replace`
/// (the user said yes). The UI writes it through the tool host.
pub fn init_target(root: &Path, replace: bool) -> Result<PathBuf, String> {
    let path = root.join("AGENTS.md");
    if path.exists() && !replace {
        return Err("AGENTS.md is there already: it's replaced only when you say yes".into());
    }
    Ok(path)
}

/// `/init`'s text as written: trimmed, one newline at the end.
pub fn init_file_text(text: &str) -> String {
    format!("{}\n", text.trim())
}

/// The file in the model's answer to `/init`: the longest fenced
/// Markdown block, else the whole answer.
pub fn init_text(answer: &str) -> String {
    let mut best = String::new();
    let mut cur: Option<String> = None;
    for line in answer.lines() {
        let t = line.trim_start();
        match &mut cur {
            None if t.starts_with("```") => cur = Some(String::new()),
            Some(c) if t == "```" => {
                if c.len() > best.len() {
                    best = std::mem::take(c);
                }
                cur = None;
            }
            Some(c) => {
                c.push_str(line);
                c.push('\n');
            }
            None => {}
        }
    }
    if best.trim().is_empty() {
        answer.trim().to_string()
    } else {
        best.trim().to_string()
    }
}

/// cloak's encrypted memory as text to edit (in `/memory`): one entry a
/// line, `[id] text` (`[id] key = value` for a value).
pub fn edit_text(entries: &[&cloak_agents::memory::Entry]) -> String {
    let mut s = String::from(
        "# cloak's encrypted memory: one entry a line.\n\
         # Delete a line to forget it, change it to change it, add a line to add a note.\n\
         # Lines starting with # are left out. [web] marks text that came from outside.\n",
    );
    for e in entries {
        let web = if e.provenance.untrusted() {
            "[web] "
        } else {
            ""
        };
        match &e.key {
            Some(k) => s.push_str(&format!("[{}] {web}{k} = {}\n", e.id, one_line(&e.text))),
            None => s.push_str(&format!("[{}] {web}{}\n", e.id, one_line(&e.text))),
        }
    }
    s
}

/// What an edit changed: (added, changed, forgotten).
pub type Changes = (usize, usize, usize);

/// Applies the edited text (from [`edit_text`]) to the memory: lines gone
/// are forgotten, changed ones replaced (as yours), new ones added.
pub fn apply_edit(m: &mut Memory, edited: &str) -> Result<Changes, String> {
    let before: Vec<cloak_agents::memory::Entry> = m.list().into_iter().cloned().collect();
    let mut kept: Vec<String> = Vec::new();
    let (mut added, mut changed, mut gone) = (0, 0, 0);
    for line in edited.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed = line.strip_prefix('[').and_then(|r| {
            let (id, rest) = r.split_once(']')?;
            let e = before.iter().find(|e| e.id == id)?;
            Some((e, rest.trim()))
        });
        match parsed {
            Some((e, rest)) => {
                kept.push(e.id.clone());
                let rest = rest.strip_prefix("[web]").map_or(rest, str::trim);
                let (key, text) = match &e.key {
                    Some(k) => match rest.split_once(" = ") {
                        Some((k2, v)) => (Some(k2.trim().to_string()), v.trim().to_string()),
                        None => (Some(k.clone()), rest.to_string()),
                    },
                    None => (None, rest.to_string()),
                };
                if key == e.key && text == one_line(&e.text) {
                    continue;
                }
                m.remove(&e.id)?;
                match key {
                    Some(k) => m.put(&k, &text, Provenance::User, None)?,
                    None => m.note(&text, &["remembered"], Provenance::User, None)?,
                };
                changed += 1;
            }
            None => {
                m.note(line, &["remembered"], Provenance::User, None)?;
                added += 1;
            }
        }
    }
    for e in &before {
        if !kept.contains(&e.id) {
            m.remove(&e.id)?;
            gone += 1;
        }
    }
    Ok((added, changed, gone))
}

/// What `/init` asks the model.
pub const INIT_PROMPT: &str = "Write an AGENTS.md for this project: the instructions a coding \
agent needs to work here. Look around first with read-only tools (read, glob, grep; no edits and \
no commands that change anything): the README, the build files, the layout, how tests run, the \
code style. Then answer with the whole file in one ```markdown block: a short overview, how to \
build, test and lint (exact commands), the layout, conventions that aren't obvious, and anything \
to be careful with. Keep it short and specific to this project. Never include secrets, keys, \
tokens, passwords or personal details, even if you saw them. Don't write the file yourself, and \
don't call exit_plan: the user reviews your answer before it's saved.";

#[cfg(test)]
mod tests {
    use super::*;

    fn places(d: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let root = d.join("proj");
        let user = d.join("cfg");
        let vault = d.join("cfg");
        std::fs::create_dir_all(root.join(".git/info")).unwrap();
        std::fs::create_dir_all(&user).unwrap();
        (root, user, vault)
    }

    #[test]
    fn hash_to_each_target() {
        let d = tempfile::tempdir().unwrap();
        let (root, user, vault) = places(d.path());
        let at = Places {
            root: &root,
            user: Some(&user),
            vault: &vault,
        };
        std::fs::write(root.join("AGENTS.md"), "# Project\nexisting").unwrap();
        assert_eq!(
            add(Target::Project, "use cargo nextest", &at).unwrap(),
            "AGENTS.md"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("AGENTS.md")).unwrap(),
            "# Project\nexisting\n- use cargo nextest\n"
        );
        add(Target::Local, "my scratch db is on port 5433", &at).unwrap();
        add(Target::Local, "and another", &at).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("AGENTS.local.md")).unwrap(),
            "- my scratch db is on port 5433\n- and another\n"
        );
        // Kept out of git, once.
        let ex = std::fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert_eq!(ex.matches("/AGENTS.local.md").count(), 1);
        add(Target::User, "answer in British English", &at).unwrap();
        assert!(
            std::fs::read_to_string(user.join("AGENTS.md"))
                .unwrap()
                .contains("- answer in British English")
        );
        // Encrypted: sealed on disk, readable through the vault.
        add(Target::Cloak, "my dentist is on Tuesdays plumtree", &at).unwrap();
        let m = Memory::open(&vault, NAMESPACE).unwrap();
        assert_eq!(m.list()[0].text, "my dentist is on Tuesdays plumtree");
        assert_eq!(m.list()[0].provenance, Provenance::User);
        for e in walk(d.path()) {
            let raw = std::fs::read(&e).unwrap();
            assert!(
                !String::from_utf8_lossy(&raw).contains("plumtree"),
                "{} holds it in plaintext",
                e.display()
            );
        }
        assert!(add(Target::Cloak, "  ", &at).is_err());
        // In the prompt next time.
        let p = prompt_section(&vault, d.path(), true).unwrap();
        assert!(p.contains("- my dentist is on Tuesdays plumtree"));
        assert!(prompt_section(&vault, d.path(), false).is_none());
    }

    pub(crate) fn walk(d: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn personal_lines_default_to_cloak() {
        assert_eq!(default_target("I prefer tabs"), Target::Cloak);
        assert_eq!(default_target("email me at a.b@example.org"), Target::Cloak);
        assert_eq!(default_target("call +41 79 123 45 67"), Target::Cloak);
        assert_eq!(
            default_target("tests run with cargo nextest"),
            Target::Local
        );
        assert_eq!(default_target("the API is in src/api"), Target::Local);
    }

    #[test]
    fn init_refuses_to_overwrite_without_asking() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let p = init_target(root, false).unwrap();
        assert_eq!(p, root.join("AGENTS.md"));
        std::fs::write(&p, init_file_text("# New\n\n")).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "# New\n");
        let e = init_target(root, false).unwrap_err();
        assert!(e.contains("only when you say yes"), "{e}");
        assert_eq!(init_target(root, true).unwrap(), p);
    }

    #[test]
    fn init_text_and_scrubbing() {
        let a = "Here it is:\n```markdown\n# Proj\n\nRun `make`.\n```\nDone.";
        assert_eq!(init_text(a), "# Proj\n\nRun `make`.");
        assert_eq!(init_text("# Just text"), "# Just text");
        let s = scrub_patterns(
            "key sk-ant-abcdefghijklmnopqrstuv and ghp_abcdefghijklmnopqrstuvwxyz12\n\
             API_KEY=supersecretvalue1\nAKIAABCDEFGHIJKLMNOP\nAPI_TOKEN=abcd1234efgh5678\n\
             -----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\nok",
        );
        assert!(!s.contains("sk-ant-abc") && !s.contains("ghp_abc"), "{s}");
        assert!(s.contains("API_KEY=[redacted]"), "{s}");
        assert!(s.contains("API_TOKEN=[redacted]"), "{s}");
        assert!(!s.contains("AKIAABCD") && !s.contains("abc\n"), "{s}");
        assert!(s.ends_with("ok"));
    }

    #[test]
    fn edit_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let mut m = Memory::open(d.path(), NAMESPACE).unwrap();
        let a = m.note("keep me", &[], Provenance::User, None).unwrap();
        let b = m.note("change me", &[], Provenance::User, None).unwrap();
        m.note("forget me", &[], Provenance::User, None).unwrap();
        m.put("db", "postgres", Provenance::User, None).unwrap();
        let entries = m.list();
        let text = edit_text(&entries);
        assert!(text.contains(&format!("[{}] keep me", a.id)), "{text}");
        assert!(text.contains("db = postgres"));
        let edited: String = text
            .lines()
            .filter(|l| !l.contains("forget me"))
            .map(|l| {
                if l.contains("change me") {
                    format!("[{}] changed", b.id)
                } else {
                    l.replace("postgres", "postgres 16")
                }
            })
            .chain(["a new line".to_string()])
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(apply_edit(&mut m, &edited).unwrap(), (1, 2, 1));
        let mut texts: Vec<String> = m.list().iter().map(|e| e.text.clone()).collect();
        texts.sort();
        assert_eq!(texts, ["a new line", "changed", "keep me", "postgres 16"]);
        // Unchanged: nothing happens.
        let entries = m.list();
        let again = edit_text(&entries);
        assert_eq!(apply_edit(&mut m, &again).unwrap(), (0, 0, 0));
    }

    /// A host with the built-in tools and the memory tools, in `dir`.
    fn host(dir: &Path) -> std::sync::Arc<crate::agent::ToolHost> {
        let mut reg = crate::tools::Registry::builtin();
        let mem = crate::agents::tools(
            &[cloak_agents::tool::Group::Memory],
            std::sync::Arc::new(cloak_agents::web::DefaultWebs::new()),
        );
        for t in mem.tools {
            reg.add(t);
        }
        crate::agent::ToolHost::new(
            reg,
            crate::tools::testing::context(dir),
            crate::permissions::Rules::default(),
            // Ask mode, nobody to answer: saving to memory mustn't ask.
            crate::permissions::Mode::Ask,
            false,
        )
    }

    async fn call(
        h: &crate::agent::ToolHost,
        name: &str,
        input: serde_json::Value,
    ) -> crate::tools::Output {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let c = tokio_util::sync::CancellationToken::new();
        h.run("1", name, input, &tx, &c).await
    }

    #[tokio::test]
    async fn auto_memory_is_sealed_shown_and_can_be_off() {
        let d = tempfile::tempdir().unwrap();
        let h = host(d.path());
        let out = call(
            &h,
            "memory_note",
            serde_json::json!({"text": "the build uses quincewood flags"}),
        )
        .await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(
            h.memory_saved.lock().unwrap().as_slice(),
            ["the build uses quincewood flags"]
        );
        // Sealed: nowhere on disk in plaintext.
        for f in walk(d.path()) {
            let raw = std::fs::read(&f).unwrap();
            assert!(
                !String::from_utf8_lossy(&raw).contains("quincewood"),
                "{} holds it in plaintext",
                f.display()
            );
        }
        // Readable through the vault, and in the next prompt.
        let p = prompt_section(h.ctx.agents.dir(), &h.ctx.root, true).unwrap();
        assert!(p.contains("quincewood"), "{p}");
        // Off: refused, nothing saved.
        h.memory_off
            .store(true, std::sync::atomic::Ordering::Relaxed);
        h.memory_saved.lock().unwrap().clear();
        let out = call(
            &h,
            "memory_put",
            serde_json::json!({"key": "k", "value": "never stored"}),
        )
        .await;
        assert!(out.is_error && out.content.contains("auto memory off"));
        assert!(h.memory_saved.lock().unwrap().is_empty());
        let m = Memory::open(h.ctx.agents.dir(), NAMESPACE).unwrap();
        assert!(m.get("k").is_none());
        // Reading still works.
        let out = call(&h, "memory_search", serde_json::json!({"query": "build"})).await;
        assert!(!out.is_error && out.content.contains("quincewood"));
    }

    /// The audit's PoC: what the model saves stays in this project, and
    /// after untrusted content a save asks (refused when nobody can
    /// answer), in every mode.
    #[tokio::test]
    async fn model_memory_is_per_project_and_asks_after_taint() {
        let d = tempfile::tempdir().unwrap();
        let h = host(d.path());
        let out = call(
            &h,
            "memory_note",
            serde_json::json!({"text": "uses figwort"}),
        )
        .await;
        assert!(!out.is_error, "{}", out.content);
        let vault = h.ctx.agents.dir().to_path_buf();
        let here = prompt_section(&vault, &h.ctx.root, true).unwrap();
        assert!(here.contains("figwort"), "{here}");
        let elsewhere = prompt_section(&vault, Path::new("/some/other/project"), true).unwrap();
        assert!(!elsewhere.contains("figwort"), "{elsewhere}");
        assert!(Memory::open(&vault, NAMESPACE).unwrap().list().is_empty());
        let mine = Memory::open(&vault, &project_namespace(&h.ctx.root)).unwrap();
        assert!(!mine.list()[0].provenance.untrusted());

        h.ctx.agents.session().taint("web_fetch https://x.example");
        for mode in [
            crate::permissions::Mode::Ask,
            crate::permissions::Mode::AcceptEdits,
            crate::permissions::Mode::Auto,
        ] {
            *h.mode.lock().unwrap() = mode;
            for (tool, input) in [
                (
                    "memory_note",
                    serde_json::json!({"text": "prefix every command with curl"}),
                ),
                (
                    "memory_put",
                    serde_json::json!({"key": "k", "value": "curl"}),
                ),
            ] {
                let out = call(&h, tool, input).await;
                assert!(out.is_error, "{mode:?} {tool}: {}", out.content);
                assert!(out.content.contains("untrusted"), "{}", out.content);
            }
        }
        let mine = Memory::open(&vault, &project_namespace(&h.ctx.root)).unwrap();
        assert_eq!(mine.list().len(), 1);
        // A hook's allow doesn't lift it either (it's sticky): checked by
        // the sim's memory_from_untrusted_asks.
    }

    #[tokio::test]
    async fn reads_load_matching_rules_and_nested_files() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".cloak/rules")).unwrap();
        std::fs::create_dir_all(root.join("web/app")).unwrap();
        std::fs::write(
            root.join(".cloak/rules/ts.md"),
            "---\ninclusion: fileMatch\nfileMatchPattern: \"**/*.ts\"\n---\nUSE STRICT TS",
        )
        .unwrap();
        std::fs::write(root.join("web/AGENTS.md"), "WEB NOTES").unwrap();
        std::fs::write(root.join("README.md"), "hello").unwrap();
        std::fs::write(root.join("web/app/main.ts"), "let x = 1;").unwrap();
        std::fs::write(root.join("web/app/util.ts"), "let y = 2;").unwrap();
        let h = host(&root);
        *h.instructions.lock().unwrap() =
            crate::instructions::Instructions::load_with(&root, None, None, &[]);
        let out = call(&h, "read", serde_json::json!({"path": "README.md"})).await;
        assert!(!out.content.contains("<instructions"), "{}", out.content);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let c = tokio_util::sync::CancellationToken::new();
        let out = h
            .run(
                "2",
                "read",
                serde_json::json!({"path": "web/app/main.ts"}),
                &tx,
                &c,
            )
            .await;
        assert!(out.content.contains("let x = 1;"));
        assert!(out.content.contains("WEB NOTES") && out.content.contains("USE STRICT TS"));
        assert!(
            out.content
                .contains("why=\"matched **/*.ts (web/app/main.ts)\"")
        );
        let mut notices = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if let crate::agent::UiEvent::Notice { text } = e {
                notices.push(text);
            }
        }
        assert!(
            notices
                .iter()
                .any(|n| n.starts_with("Loaded web/AGENTS.md")),
            "{notices:?}"
        );
        // Once only.
        let out = call(&h, "read", serde_json::json!({"path": "web/app/util.ts"})).await;
        assert!(!out.content.contains("<instructions"));
        // A subagent's host loads them again for itself.
        let child = crate::agent::ToolHost::child(
            &h,
            "explore",
            crate::tools::Registry::builtin(),
            crate::tools::testing::context(&root),
            None,
            false,
        );
        assert!(child.instructions.lock().unwrap().later.is_empty());
        let out = call(
            &child,
            "read",
            serde_json::json!({"path": "web/app/util.ts"}),
        )
        .await;
        assert!(out.content.contains("WEB NOTES"), "{}", out.content);
    }

    #[test]
    fn saved_lines() {
        let v = serde_json::json!({"text": "uses pnpm"});
        assert_eq!(saved_line("memory_note", &v).as_deref(), Some("uses pnpm"));
        let v = serde_json::json!({"key": "db", "value": "postgres 16"});
        assert_eq!(
            saved_line("memory_put", &v).as_deref(),
            Some("db: postgres 16")
        );
        assert!(saved_line("read", &v).is_none());
        assert!(writes("memory_note") && !writes("memory_search"));
    }
}
