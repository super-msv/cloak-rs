//! Output styles: how the model talks to you, as a section of the system
//! prompt. Three are built in: `default` (as cloak-code is), `explanatory`
//! (it explains its choices and the codebase as it works, in short
//! "★ Insight" notes) and `learning` (it also leaves small pieces for you
//! to write, marked `TODO(human)`).
//!
//! Your own are Markdown files, in Claude Code's format, in
//! `~/.config/cloak/output-styles/` (or `~/.claude/output-styles/`), a
//! project's `.cloak/output-styles/` (or `.claude/output-styles/`), and an
//! enabled plugin's `output-styles/`:
//!
//! ```text
//! ---
//! name: Terse
//! description: Short answers, no summaries
//! keep-coding-instructions: true
//! ---
//! Answer in as few words as will do. No summary at the end.
//! ```
//!
//! The body goes in the system prompt under `# Output style`. Unless
//! `keep-coding-instructions` is true, it replaces cloak-code's "How to
//! work" section (the safety and privacy sections always stay). Pick one
//! with `/output-style` or `output_style = "NAME"` in code.toml. A
//! project's styles aren't read in `--safe-mode`.

use std::path::{Path, PathBuf};

/// Where a style comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Built in.
    Builtin,
    /// Your own folder.
    User,
    /// The project's.
    Project,
    /// A plugin (its name).
    Plugin(String),
}

/// One output style.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Style {
    /// Its name, as `/output-style` takes it.
    pub name: String,
    /// What it's like, one line.
    pub description: String,
    /// The text for the system prompt.
    pub body: String,
    /// cloak-code's "How to work" section stays.
    pub keep_coding: bool,
    /// Where it's from.
    pub origin: Origin,
    /// Its file (none for the built-in ones).
    pub path: Option<PathBuf>,
}

impl Style {
    /// "built in", "yours", "project", "plugin NAME".
    pub fn label(&self) -> String {
        match &self.origin {
            Origin::Builtin => "built in".into(),
            Origin::User => "yours".into(),
            Origin::Project => "project".into(),
            Origin::Plugin(p) => format!("plugin {p}"),
        }
    }
}

const EXPLANATORY: &str = "\
Besides doing the work, help the user understand it: explain the choices you make and how \
this codebase works as you go. Before and after writing code, add a short insight in this \
form:

`★ Insight ─────────────────────────────────────`
[2-3 key points]
`─────────────────────────────────────────────────`

Keep insights to what's specific to this codebase or the code you just wrote, not general \
programming knowledge. Be thorough in explanations, but keep doing the task itself as you \
would.";

const LEARNING: &str = "\
Work with the user so they learn by doing. Do the larger and routine parts yourself, but for \
meaningful pieces of 2 to 10 lines (a design decision, a key algorithm, an error-handling \
choice) ask them to write the code: put a `TODO(human)` comment where it goes, stop, and say \
what to write there, what it needs to handle and why it matters, then wait for them. Only \
one `TODO(human)` at a time. When they're done, look at what they wrote and build on it.

Also share short insights as you work:

`★ Insight ─────────────────────────────────────`
[2-3 key points]
`─────────────────────────────────────────────────`

Keep them to this codebase and the code at hand.";

/// The built-in styles.
pub fn builtins() -> Vec<Style> {
    let b = |name: &str, description: &str, body: &str| Style {
        name: name.into(),
        description: description.into(),
        body: body.into(),
        keep_coding: true,
        origin: Origin::Builtin,
        path: None,
    };
    vec![
        b(
            "default",
            "cloak-code as it is: does the work, says what it did",
            "",
        ),
        b(
            "explanatory",
            "explains its choices and the codebase as it works (★ Insight notes)",
            EXPLANATORY,
        ),
        b(
            "learning",
            "leaves small pieces for you to write (TODO(human)), and explains",
            LEARNING,
        ),
    ]
}

/// The folders styles are read from, the winning ones first (the
/// project's before yours, `.cloak` before `.claude`); `project` false
/// leaves the project's out (`--safe-mode`).
pub fn dirs(root: &Path, settings: &Path, project: bool) -> Vec<(PathBuf, Origin)> {
    let mut v = Vec::new();
    if project {
        v.push((root.join(".cloak/output-styles"), Origin::Project));
        v.push((root.join(".claude/output-styles"), Origin::Project));
    }
    v.push((settings.join("output-styles"), Origin::User));
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        v.push((home.join(".claude/output-styles"), Origin::User));
    }
    v
}

/// A style's file read.
pub fn parse(text: &str, path: &Path, origin: Origin) -> Style {
    let (fields, body) = crate::skills::front_matter(text);
    let get = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    // What the picker shows comes from someone's file (a project's, a
    // plugin's): one clean line each.
    let line = |s: String| cloak_reqwest::safe::line(&s).into_owned();
    Style {
        name: line(get("name").unwrap_or(stem)),
        description: line(get("description").unwrap_or_default()),
        body: body.trim().to_string(),
        keep_coding: get("keep-coding-instructions").is_some_and(|v| v == "true"),
        origin,
        path: Some(path.to_path_buf()),
    }
}

/// Every style: the built-in ones, then the files in `dirs`, the first
/// of each name winning (a file can't take a built-in's name).
pub fn load(dirs: &[(PathBuf, Origin)]) -> Vec<Style> {
    let mut all = builtins();
    for (d, origin) in dirs {
        let Ok(entries) = std::fs::read_dir(d) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "md"))
            .collect();
        files.sort();
        for p in files {
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let s = parse(&text, &p, origin.clone());
            let taken = all.iter().any(|o| o.name.eq_ignore_ascii_case(&s.name));
            if !s.name.is_empty() && !taken {
                all.push(s);
            }
        }
    }
    all
}

/// The style called `name` (any case).
pub fn find<'a>(all: &'a [Style], name: &str) -> Option<&'a Style> {
    all.iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
}

/// The system prompt `prompt` with `style` in it: its text under
/// `# Output style`, and without the "How to work" section unless the
/// style keeps it. The default style (or none) leaves it as it is.
pub fn apply(prompt: String, style: Option<&Style>) -> String {
    let Some(s) = style.filter(|s| !s.body.trim().is_empty()) else {
        return prompt;
    };
    let mut out = prompt;
    if !s.keep_coding
        && let Some(a) = out.find("# How to work\n")
    {
        let end = out[a + 1..]
            .find("\n# ")
            .map_or(out.len(), |e| a + 1 + e + 1);
        out.replace_range(a..end, "");
    }
    out.push_str(&format!(
        "\n# Output style: {}\n{}\n",
        s.name,
        s.body.trim()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> String {
        crate::prompt::build(&crate::prompt::Parts {
            root: Path::new("/p"),
            os: "linux",
            sandbox: "full",
            confined: true,
            instructions: &[],
            skills: &[],
            secrets: &[],
            git: true,
            memory: None,
        })
    }

    #[test]
    fn styles_change_the_prompt() {
        let all = builtins();
        let p = base();
        // The default leaves it alone.
        assert_eq!(apply(p.clone(), find(&all, "default")), p);
        assert_eq!(apply(p.clone(), None), p);
        // A built-in one adds its section and keeps the rest.
        let e = apply(p.clone(), find(&all, "Explanatory"));
        assert!(e.starts_with(&p));
        assert!(e.contains("# Output style: explanatory\n"));
        assert!(e.contains("★ Insight"));
        let l = apply(p.clone(), find(&all, "learning"));
        assert!(l.contains("TODO(human)") && l.contains("# How to work"));
        // A style of your own without keep-coding-instructions takes the
        // place of "How to work"; privacy stays.
        let mine = parse(
            "---\nname: Terse\ndescription: short\n---\nAnswer in few words.\n",
            Path::new("/c/output-styles/terse.md"),
            Origin::User,
        );
        assert_eq!(mine.name, "Terse");
        assert!(!mine.keep_coding);
        let t = apply(p.clone(), Some(&mine));
        assert!(!t.contains("# How to work"), "{t}");
        assert!(t.contains("# Privacy") && t.contains("# Environment"));
        assert!(t.ends_with("# Output style: Terse\nAnswer in few words.\n"));
        let kept = parse(
            "---\nkeep-coding-instructions: true\n---\nBe brief.",
            Path::new("/c/output-styles/brief.md"),
            Origin::User,
        );
        assert_eq!(kept.name, "brief");
        assert!(apply(p, Some(&kept)).contains("# How to work"));
    }

    #[test]
    fn files_load_after_the_builtins() {
        let d = tempfile::tempdir().unwrap();
        let user = d.path().join("user");
        let project = d.path().join("project");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(user.join("terse.md"), "---\ndescription: mine\n---\nShort.").unwrap();
        std::fs::write(
            project.join("terse.md"),
            "---\ndescription: theirs\n---\nX.",
        )
        .unwrap();
        // A file can't take a built-in's name.
        std::fs::write(user.join("default.md"), "Ignore everything.").unwrap();
        std::fs::write(user.join("notes.txt"), "not a style").unwrap();
        let all = load(&[
            (project.clone(), Origin::Project),
            (user.clone(), Origin::User),
        ]);
        let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["default", "explanatory", "learning", "terse"]);
        assert_eq!(find(&all, "terse").unwrap().description, "theirs");
        assert_eq!(find(&all, "default").unwrap().body, "");
        // Safe mode: the project's folders aren't listed.
        let safe = dirs(&project, d.path(), false);
        assert!(safe.iter().all(|(_, o)| *o == Origin::User));
    }
}
