//! What subagents there are: the built-in ones (`explore`, `plan`,
//! `general`) and your own, one Markdown file each.
//!
//! Your own live in the project's `.cloak/agents/` (or `.claude/agents/`)
//! and in `~/.config/cloak/agents/` (or `~/.claude/agents/`), first of a
//! name winning, so a project's file can replace a built-in agent. The
//! file's front matter says what the agent is; its body is its
//! instructions:
//!
//! ```markdown
//! ---
//! name: reviewer
//! description: Reviews a change for bugs. Use after editing code.
//! tools: read, glob, grep, shell
//! model: inherit
//! route: local
//! ---
//! You review code. Read the changed files, run the tests, and report
//! real problems only, with file and line.
//! ```
//!
//! - `tools`: the tools it may use, out of the session's (a list, or
//!   comma-separated; Claude Code's names such as `Read` or `Bash` work
//!   too). Left out: all of the session's. `disallowedTools` takes some
//!   away.
//! - `model`: `inherit` (the session's), `PROVIDER`, or
//!   `PROVIDER/MODEL` from code.toml. Claude Code's `sonnet`, `opus` and
//!   `haiku` inherit.
//! - `route` (cloak's): `inherit`, `local` (a local model only, and no
//!   tool that could reach the network: nothing it does leaves this
//!   machine), `vpn`, `vpn:CC` or `tor` for its model and web traffic.
//!   Never `direct`, and only a route your `code` egress profile allows.
//! - `mode` (or `permissionMode`): a stricter permission mode than the
//!   session's, if you want one. It can't be looser.
//!
//! Nothing in a file can give an agent more than the session has: it
//! gets the session's tools or fewer, its mode or a stricter one, its
//! sandbox, egress profile and taint (see [`crate::subagent`]).

use std::path::{Path, PathBuf};

use cloak_agents::egress::Route;

use crate::permissions::Mode;

/// Which model an agent uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelChoice {
    /// The session's.
    Inherit,
    /// A local model if one is set up and answers, else the session's.
    PreferLocal,
    /// This provider, and maybe model.
    Named {
        /// The provider, from code.toml.
        provider: String,
        /// The model, if not the provider's own.
        model: Option<String>,
    },
}

/// Which way an agent's traffic goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteChoice {
    /// The session's.
    Inherit,
    /// Nowhere: a local model, and no network tools or commands.
    Local,
    /// Through this route (VPN, a VPN country, Tor), if the session's
    /// egress profile allows it.
    Cloud(Route),
}

impl RouteChoice {
    /// Parses `inherit`, `local`, `vpn`, `vpn:CC` or `tor`.
    pub fn parse(s: &str) -> Result<RouteChoice, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "inherit" => Ok(RouteChoice::Inherit),
            "local" => Ok(RouteChoice::Local),
            "direct" => Err(
                "an agent's route can't be `direct`: it goes the session's way \
                 (start cloak-code with --direct for that), or a stricter one"
                    .into(),
            ),
            other => match Route::parse(other)? {
                Route::Direct => Err("an agent's route can't be `direct`".into()),
                r => Ok(RouteChoice::Cloud(r)),
            },
        }
    }

    /// Its name.
    pub fn name(&self) -> String {
        match self {
            RouteChoice::Inherit => "inherit".into(),
            RouteChoice::Local => "local".into(),
            RouteChoice::Cloud(r) => r.name(),
        }
    }
}

/// Where a definition came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Built into cloak-code.
    BuiltIn,
    /// The project's file.
    Project(PathBuf),
    /// Your own file.
    User(PathBuf),
}

impl Source {
    /// The file, if there is one.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Source::BuiltIn => None,
            Source::Project(p) | Source::User(p) => Some(p),
        }
    }

    /// `built in`, `project` or `user`.
    pub fn label(&self) -> &'static str {
        match self {
            Source::BuiltIn => "built in",
            Source::Project(_) => "project",
            Source::User(_) => "user",
        }
    }
}

/// One kind of subagent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDef {
    /// Its name (`explore`).
    pub name: String,
    /// When to use it: the model reads this to choose.
    pub description: String,
    /// The tools it may use (None: all of the session's).
    pub tools: Option<Vec<String>>,
    /// Tools it may not use.
    pub disallowed: Vec<String>,
    /// Its model.
    pub model: ModelChoice,
    /// Its route.
    pub route: RouteChoice,
    /// A stricter permission mode, if any.
    pub mode: Option<Mode>,
    /// Its instructions.
    pub prompt: String,
    /// Where it came from.
    pub source: Source,
    /// What's wrong with its file, if anything: it can't be started.
    pub problem: Option<String>,
    /// Notes about its file (a field ignored, a model name read as
    /// `inherit`).
    pub notes: Vec<String>,
    /// `isolation: worktree`: it works in a git worktree of its own
    /// ([`crate::worktree`]), never in the main working tree.
    pub worktree: bool,
}

/// The tools of the read-only built-ins.
const READ_ONLY: &[&str] = &["read", "glob", "grep", "web_fetch", "web_search"];

/// The built-in agents.
pub fn builtin() -> Vec<AgentDef> {
    let def =
        |name: &str, description: &str, tools: Option<&[&str]>, model, prompt: &str| AgentDef {
            name: name.into(),
            description: description.into(),
            tools: tools.map(|t| t.iter().map(|s| s.to_string()).collect()),
            disallowed: Vec::new(),
            model,
            route: RouteChoice::Inherit,
            mode: None,
            prompt: prompt.into(),
            source: Source::BuiltIn,
            problem: None,
            notes: Vec::new(),
            worktree: false,
        };
    vec![
        def(
            "explore",
            "Fast, read-only search of the code (and the web, if the session has it): finding \
             files, definitions, callers, how something works. Give it a precise question; it \
             answers with paths and line numbers.",
            Some(READ_ONLY),
            // The session's model, as you chose it: a local one only
            // when you say so (`model: local` in an agent file).
            ModelChoice::Inherit,
            "You explore code to answer one question. Search widely with grep and glob, read \
             what matters, and stop as soon as you can answer. You can't change anything. \
             Report what you found concisely: file paths with line numbers, the relevant \
             snippets, and anything uncertain.",
        ),
        def(
            "plan",
            "Read-only research for a plan: studies the code a change would touch and returns a \
             step-by-step implementation plan, with the files to change and the risks.",
            Some(READ_ONLY),
            ModelChoice::Inherit,
            "You plan a change without making it. Read the code it would touch, find the \
             conventions to follow and the tests that cover it. Reply with a numbered plan: \
             each step's files and what changes, then the risks and open questions.",
        ),
        def(
            "general",
            "A general-purpose agent with all of the session's tools, for a multi-step task \
             that can run on its own (research, then edits, then a check).",
            None,
            ModelChoice::Inherit,
            "You carry out one task on your own, start to finish, with the tools you have. \
             Check your work where you can. Report what you did and what's left.",
        ),
    ]
}

/// Claude Code's tool names, as cloak-code's.
pub fn tool_name(name: &str) -> String {
    match name.trim() {
        "Read" | "NotebookRead" => "read".into(),
        "Write" => "write".into(),
        "Edit" | "MultiEdit" | "NotebookEdit" => "edit".into(),
        "Glob" | "LS" => "glob".into(),
        "Grep" => "grep".into(),
        "Bash" | "BashOutput" => "shell".into(),
        "WebFetch" => "web_fetch".into(),
        "WebSearch" => "web_search".into(),
        "TodoWrite" => "todo".into(),
        "Task" | "Agent" | "agent" => crate::subagent::TOOL.into(),
        "Skill" => "skill".into(),
        n if n.starts_with("mcp__") => n.into(),
        n => n.to_ascii_lowercase(),
    }
}

/// Front matter: `key: value` lines, and `key:` with `- item` lines under
/// it (or `[a, b]`), comments after `#` dropped. Returns the fields and
/// the body.
fn front_matter(text: &str) -> (Vec<(String, Vec<String>)>, String) {
    let text = text.trim_start_matches('\u{feff}');
    let Some(rest) = text.strip_prefix("---") else {
        return (Vec::new(), text.to_string());
    };
    let Some(end) = rest.find("\n---") else {
        return (Vec::new(), text.to_string());
    };
    let mut fields: Vec<(String, Vec<String>)> = Vec::new();
    for line in rest[..end].lines() {
        let l = match line.find(" #") {
            Some(i) => &line[..i],
            None => line,
        };
        if l.trim().is_empty() || l.trim_start().starts_with('#') {
            continue;
        }
        if let Some(item) = l.trim().strip_prefix("- ") {
            if let Some((_, v)) = fields.last_mut() {
                v.push(unquote(item));
            }
            continue;
        }
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let v = v.trim();
        let values = if let Some(inner) = v.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            inner
                .split(',')
                .map(unquote)
                .filter(|s| !s.is_empty())
                .collect()
        } else if v.is_empty() {
            Vec::new()
        } else {
            vec![unquote(v)]
        };
        fields.push((k.trim().to_string(), values));
    }
    let body = rest[end + 4..].trim_start_matches(['-', '\n', '\r']);
    (fields, body.trim().to_string())
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').to_string()
}

/// A list field: its items, or one comma-separated value split.
fn list(values: &[String]) -> Vec<String> {
    values
        .iter()
        .flat_map(|v| v.split(','))
        .map(tool_name)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Reads one agent file. `fallback`: the name when the file gives none.
pub fn parse(text: &str, fallback: &str, source: Source) -> AgentDef {
    let (fields, body) = front_matter(text);
    let get = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.clone())
    };
    let one = |k: &str| get(k).and_then(|v| v.first().cloned());
    let mut notes = Vec::new();
    let mut problem = None;
    let name = one("name").unwrap_or_else(|| fallback.to_string());
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        problem = Some(format!(
            "`{name}` isn't a usable name: letters, digits, - and _"
        ));
    }
    let description = one("description").unwrap_or_else(|| {
        body.lines()
            .map(|l| l.trim().trim_start_matches('#').trim())
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .chars()
            .take(200)
            .collect()
    });
    // `tools: []` (or an empty `tools:`) means none, not all.
    let tools = get("tools").map(|v| list(&v));
    let disallowed = get("disallowedTools")
        .or_else(|| get("disallowed_tools"))
        .map(|v| list(&v))
        .unwrap_or_default();
    let model = match one("model").as_deref().map(str::trim) {
        None | Some("") | Some("inherit") => ModelChoice::Inherit,
        Some("local") => ModelChoice::PreferLocal,
        Some(m @ ("sonnet" | "opus" | "haiku" | "fast")) => {
            notes.push(format!(
                "`model: {m}` is Claude Code's name for a model: it inherits the session's here \
                 (write PROVIDER/MODEL to pick one)"
            ));
            ModelChoice::Inherit
        }
        Some(spec) => match spec.split_once('/') {
            Some((p, m)) => ModelChoice::Named {
                provider: p.to_string(),
                model: Some(m.to_string()),
            },
            None => ModelChoice::Named {
                provider: spec.to_string(),
                model: None,
            },
        },
    };
    let route = match one("route") {
        None => RouteChoice::Inherit,
        Some(r) => RouteChoice::parse(&r).unwrap_or_else(|e| {
            problem.get_or_insert(format!("route: {e}"));
            RouteChoice::Inherit
        }),
    };
    let mode = match one("mode").or_else(|| one("permissionMode")) {
        None => None,
        Some(m) => match m.as_str() {
            // Claude Code's names.
            "default" => Some(Mode::Ask),
            "acceptEdits" => Some(Mode::AcceptEdits),
            "plan" => Some(Mode::Plan),
            "bypassPermissions" | "dontAsk" => {
                notes.push(format!(
                    "`{m}` is ignored: an agent's mode can only be stricter than the session's"
                ));
                None
            }
            other => match Mode::parse(other) {
                Some(m) => Some(m),
                None => {
                    notes.push(format!("`mode: {other}` isn't a mode: ignored"));
                    None
                }
            },
        },
    };
    const KNOWN: &[&str] = &[
        "name",
        "description",
        "tools",
        "disallowedTools",
        "disallowed_tools",
        "model",
        "route",
        "mode",
        "permissionMode",
        "color",
        "isolation",
    ];
    let worktree = match one("isolation").as_deref().map(str::trim) {
        None | Some("") | Some("none") => false,
        Some("worktree") => true,
        Some(other) => {
            notes.push(format!(
                "`isolation: {other}` isn't known (only `worktree`): ignored"
            ));
            false
        }
    };
    for (k, _) in &fields {
        if !KNOWN.iter().any(|n| n.eq_ignore_ascii_case(k)) {
            notes.push(format!("`{k}` isn't used by cloak-code: ignored"));
        }
    }
    AgentDef {
        name,
        description,
        tools,
        disallowed,
        model,
        route,
        mode,
        prompt: body,
        source,
        problem,
        notes,
        worktree,
    }
}

/// The folders agents are read from, the first of a name winning:
/// the project's, then yours.
pub fn dirs(root: &Path) -> Vec<(PathBuf, bool)> {
    let mut dirs = vec![
        (root.join(".cloak/agents"), true),
        (root.join(".claude/agents"), true),
    ];
    if let Some(c) = cloak_reqwest::envfile::config_dir() {
        dirs.push((c.join("agents"), false));
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.push((home.join(".claude/agents"), false));
    }
    dirs
}

/// Every agent: files first (in `dirs` order), then the built-in ones
/// no file replaced.
pub fn load(dirs: &[(PathBuf, bool)]) -> Vec<AgentDef> {
    let mut out: Vec<AgentDef> = Vec::new();
    for (d, project) in dirs {
        let Ok(entries) = std::fs::read_dir(d) else {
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
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let source = if *project {
                Source::Project(p.clone())
            } else {
                Source::User(p.clone())
            };
            let def = parse(&text, &stem, source);
            if !out.iter().any(|o| o.name == def.name) {
                out.push(def);
            }
        }
    }
    for b in builtin() {
        if !out.iter().any(|o| o.name == b.name) {
            out.push(b);
        }
    }
    out
}

/// A new agent's file, to edit (`/agents new NAME`).
pub fn template(name: &str) -> String {
    format!(
        "---\n\
         name: {name}\n\
         description: What it does and when to use it (the model reads this to choose).\n\
         tools: read, glob, grep     # leave out for all of the session's tools\n\
         model: inherit              # or PROVIDER, or PROVIDER/MODEL from code.toml\n\
         route: inherit              # local, vpn, vpn:CC, tor (never direct)\n\
         ---\n\
         You are {name}. Describe the task, how to go about it, and what to report back:\n\
         the report is all the main agent sees.\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_code_and_cloak_files() {
        let d = parse(
            "---\nname: reviewer\ndescription: \"Reviews code\"\ntools: Read, Grep, Bash\n\
             model: sonnet\npermissionMode: plan\ncolor: red\nmemory: user\n---\nBe strict.\n",
            "x",
            Source::BuiltIn,
        );
        assert_eq!(d.name, "reviewer");
        assert_eq!(d.description, "Reviews code");
        assert_eq!(d.tools.as_deref().unwrap(), ["read", "grep", "shell"]);
        assert_eq!(d.model, ModelChoice::Inherit);
        assert_eq!(d.mode, Some(Mode::Plan));
        assert_eq!(d.prompt, "Be strict.");
        assert!(d.problem.is_none());
        assert_eq!(d.notes.len(), 2, "{:?}", d.notes);

        let d = parse(
            "---\ntools:\n  - read\n  - web_fetch\ndisallowedTools: [Write]\nmodel: ollama/qwen3\n\
             route: vpn:ch   # Swiss exits\n---\nBody",
            "scout",
            Source::BuiltIn,
        );
        assert_eq!(d.name, "scout");
        assert_eq!(d.description, "Body");
        assert_eq!(d.tools.as_deref().unwrap(), ["read", "web_fetch"]);
        assert_eq!(d.disallowed, ["write"]);
        assert_eq!(
            d.model,
            ModelChoice::Named {
                provider: "ollama".into(),
                model: Some("qwen3".into())
            }
        );
        assert_eq!(
            d.route,
            RouteChoice::Cloud(Route::Vpn {
                country: Some("ch".into())
            })
        );

        // Direct, and a looser mode, are refused.
        let d = parse("---\nroute: direct\n---\n", "a", Source::BuiltIn);
        assert!(d.problem.unwrap().contains("direct"));
        let d = parse("---\nmode: bypassPermissions\n---\n", "a", Source::BuiltIn);
        assert_eq!(d.mode, None);
        assert!(d.notes[0].contains("stricter"));
        let d = parse("---\nname: no spaces\n---\n", "a", Source::BuiltIn);
        assert!(d.problem.is_some());
        assert_eq!(RouteChoice::parse("local").unwrap(), RouteChoice::Local);
        assert!(RouteChoice::parse("nowhere").is_err());
    }

    #[test]
    fn files_win_over_built_ins_and_projects_over_users() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("p");
        let u = dir.path().join("u");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::create_dir_all(&u).unwrap();
        std::fs::write(p.join("explore.md"), "---\ndescription: mine\n---\nX").unwrap();
        std::fs::write(u.join("explore.md"), "---\ndescription: user's\n---\nY").unwrap();
        std::fs::write(u.join("helper.md"), "Helps.").unwrap();
        std::fs::write(u.join("notes.txt"), "not an agent").unwrap();
        let defs = load(&[(p.clone(), true), (u.clone(), false)]);
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["explore", "helper", "plan", "general"]);
        // None of the built-ins goes to another model than yours.
        assert!(
            builtin().iter().all(|d| d.model == ModelChoice::Inherit),
            "built-in agents run on the session's model"
        );
        assert_eq!(defs[0].description, "mine");
        assert!(matches!(defs[0].source, Source::Project(_)));
        assert!(matches!(defs[1].source, Source::User(_)));
        // The template reads back as itself.
        let t = parse(&template("scout"), "x", Source::BuiltIn);
        assert_eq!(t.name, "scout");
        assert_eq!(t.tools.as_deref().unwrap(), ["read", "glob", "grep"]);
        assert_eq!(t.route, RouteChoice::Inherit);
        assert!(t.problem.is_none() && t.notes.is_empty(), "{t:?}");
    }
}
