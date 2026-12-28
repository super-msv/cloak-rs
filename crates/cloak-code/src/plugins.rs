//! Plugins: a folder bundling commands, agents, skills, hooks, MCP
//! servers and output styles, in Claude Code's plugin layout, so its
//! plugins load as they are:
//!
//! ```text
//! my-plugin/
//! ├── .claude-plugin/plugin.json   {"name", "version", "description", "author",
//! │                                 "commands", "agents", "hooks", "mcpServers"}
//! ├── commands/*.md                /my-plugin:NAME
//! ├── agents/*.md                  subagents
//! ├── skills/NAME/SKILL.md         skills
//! ├── output-styles/*.md           output styles
//! ├── hooks/hooks.json             {"hooks": {"PreToolUse": [...]}}
//! └── .mcp.json                    {"mcpServers": {...}}
//! ```
//!
//! `${CLAUDE_PLUGIN_ROOT}` in a hook's command or an MCP server's
//! definition is the plugin's folder.
//!
//! # Where they come from
//!
//! - `--plugin-dir DIR` loads one for the session, from where it is;
//! - `/plugin install SOURCE` copies one into `~/.config/cloak/plugins/NAME`:
//!   from a folder, an `https://` git URL (`owner/repo` is GitHub's), or
//!   `NAME@MARKETPLACE`. A URL is fetched with `git` through cloak's proxy
//!   and route (VPN or Tor), only `https` (an `ssh` URL would leave
//!   outside it), and nothing is fetched by itself: no automatic updates,
//!   no marketplace fetched unless you add it;
//! - a marketplace is a list of plugins and where each is
//!   (`.claude-plugin/marketplace.json`), added with `/plugin marketplace
//!   add SOURCE`.
//!
//! What's installed, and which are on, is kept in
//! `~/.config/cloak/plugins/plugins.json`.
//!
//! # Trust
//!
//! A plugin is somebody else's code, so it's treated like a project's:
//! its hooks, MCP servers and commands don't run until you approve them,
//! shown with the plugin's name, and an approval holds for the plugin's
//! content as it was (a hash of every file): any change asks again. Its
//! hooks and servers run in the sandbox with a project's limits. Its
//! agents, skills and output styles are text, read when it's on.
//! `--safe-mode` loads no plugins at all.

use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::config::McpServer;
use crate::hooks::{Hook, Origin as HookOrigin, Settings};
use crate::slash::{Custom, Source};
use crate::tools::mcp::import::{self, ProjectServer, Values};
use crate::tools::nofollow;

/// Where Claude Code keeps a plugin's manifest.
pub const MANIFEST: &str = ".claude-plugin/plugin.json";
/// Where a marketplace keeps its list.
pub const MARKETPLACE: &str = ".claude-plugin/marketplace.json";
/// Most files a plugin may have.
const MAX_FILES: usize = 5_000;
/// Most bytes a plugin may have.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// A plugin's name and content hash: what an approval of its parts is
/// tied to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    /// Its name.
    pub name: String,
    /// The hash of its files.
    pub hash: String,
}

/// One plugin, read from its folder.
#[derive(Clone, Debug)]
pub struct Plugin {
    /// Its name (`my-plugin`): commands are `/my-plugin:NAME`.
    pub name: String,
    /// Its version, if it says.
    pub version: Option<String>,
    /// What it does.
    pub description: String,
    /// Who made it, if it says.
    pub author: Option<String>,
    /// Its folder.
    pub root: PathBuf,
    /// A hash of all its files (hex).
    pub hash: String,
    /// Where it came from (`--plugin-dir`, a URL and commit, a folder).
    pub source: String,
    /// It's on.
    pub enabled: bool,
    /// Folders of commands.
    pub commands: Vec<PathBuf>,
    /// Folders of agents.
    pub agents: Vec<PathBuf>,
    /// Folders of skills.
    pub skills: Vec<PathBuf>,
    /// Folders of output styles.
    pub styles: Vec<PathBuf>,
    /// Its hooks (`{"PreToolUse": [...]}`) and the file they're in.
    hooks: Option<(PathBuf, Map<String, Value>)>,
    /// Its MCP servers (`{"mcpServers": {...}}`) and the file.
    mcp: Option<(PathBuf, Value)>,
    /// What was wrong with it.
    pub warnings: Vec<String>,
}

/// Whether `name` will do as a plugin's (or marketplace's) name: letters,
/// digits, `-` and `_`, at most 64.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// `rel` under `root`, if it stays there (no `..`, not absolute).
fn inside(root: &Path, rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel.trim());
    if p.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(root.join(p))
}

/// `${CLAUDE_PLUGIN_ROOT}` (and `${CLOAK_PLUGIN_ROOT}`) in every string
/// of `v`, as `root`.
fn with_root(v: &mut Value, root: &Path) {
    let r = root.to_string_lossy();
    match v {
        Value::String(s) => {
            for k in ["${CLAUDE_PLUGIN_ROOT}", "${CLOAK_PLUGIN_ROOT}"] {
                if s.contains(k) {
                    *s = s.replace(k, &r);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| with_root(x, root)),
        Value::Object(m) => m.values_mut().for_each(|x| with_root(x, root)),
        _ => {}
    }
}

/// A hash of every file under `root` (names and contents; `.git` left
/// out; links by where they point, never followed).
pub fn hash_dir(root: &Path) -> Result<String, String> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in entries.flatten() {
            let p = e.path();
            if e.file_name() == ".git" {
                continue;
            }
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let t = e.file_type().map_err(|e| e.to_string())?;
            if t.is_dir() {
                stack.push(p);
            } else {
                files.push((rel, p));
            }
            if files.len() > MAX_FILES {
                return Err(format!(
                    "{}: more than {MAX_FILES} files: that's not a plugin",
                    root.display()
                ));
            }
        }
    }
    files.sort();
    let mut h = Sha256::new();
    let mut total = 0u64;
    for (rel, p) in &files {
        h.update(rel.as_bytes());
        h.update([0]);
        let meta = std::fs::symlink_metadata(p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            let to = std::fs::read_link(p).map_err(|e| e.to_string())?;
            h.update(b"link:");
            h.update(to.to_string_lossy().as_bytes());
        } else {
            total += meta.len();
            if total > MAX_BYTES {
                return Err(format!(
                    "{}: more than {} MB: that's not a plugin",
                    root.display(),
                    MAX_BYTES / 1024 / 1024
                ));
            }
            let b = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            h.update((b.len() as u64).to_le_bytes());
            h.update(&b);
        }
        h.update([0]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// A JSON file's value, or a warning.
fn read_json(p: &Path, warnings: &mut Vec<String>) -> Option<Value> {
    let text = std::fs::read_to_string(p).ok()?;
    match serde_json::from_str(&text) {
        Ok(v) => Some(v),
        Err(e) => {
            warnings.push(format!("{}: {e} (left out)", p.display()));
            None
        }
    }
}

impl Plugin {
    /// The plugin in `root` (its manifest optional: the folder's name
    /// then), from `source`.
    pub fn read(root: &Path, source: &str) -> Result<Plugin, String> {
        if !root.is_dir() {
            return Err(format!("{}: not a folder", root.display()));
        }
        let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let mut warnings = Vec::new();
        let manifest = match std::fs::read_to_string(root.join(MANIFEST)) {
            Ok(t) => serde_json::from_str::<Value>(&t)
                .map_err(|e| format!("{}: {e}", root.join(MANIFEST).display()))?,
            Err(_) => json!({}),
        };
        let s = |k: &str| manifest.get(k).and_then(Value::as_str).map(str::to_string);
        let name = s("name").unwrap_or_else(|| {
            root.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        });
        if !valid_name(&name) {
            return Err(format!(
                "{}: the plugin's name `{name}` isn't letters, digits, - and _",
                root.display()
            ));
        }
        let author = match manifest.get("author") {
            Some(Value::String(a)) => Some(a.clone()),
            Some(Value::Object(o)) => o.get("name").and_then(Value::as_str).map(str::to_string),
            _ => None,
        };
        // A part's folders: the default one if it's there, and the
        // manifest's (a path or a list of them, inside the plugin).
        let mut folders = |key: &str, default: &str| -> Vec<PathBuf> {
            let mut v = Vec::new();
            let d = root.join(default);
            if d.is_dir() {
                v.push(d);
            }
            let named: Vec<String> = match manifest.get(key) {
                Some(Value::String(p)) => vec![p.clone()],
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            };
            for n in named {
                match inside(&root, &n) {
                    Some(p) if p.is_dir() && !v.contains(&p) => v.push(p),
                    Some(_) => {}
                    None => warnings.push(format!("{name}: `{key}: {n}` is outside the plugin")),
                }
            }
            v
        };
        let commands = folders("commands", "commands");
        let agents = folders("agents", "agents");
        let skills = folders("skills", "skills");
        let styles = folders("outputStyles", "output-styles");
        // Hooks: the manifest's (inline, or a file), else hooks/hooks.json.
        let hooks_value = match manifest.get("hooks") {
            Some(Value::Object(o)) => Some((root.join(MANIFEST), Value::Object(o.clone()))),
            Some(Value::String(p)) => match inside(&root, p) {
                Some(f) => read_json(&f, &mut warnings).map(|v| (f, v)),
                None => {
                    warnings.push(format!("{name}: `hooks: {p}` is outside the plugin"));
                    None
                }
            },
            _ => {
                let f = root.join("hooks/hooks.json");
                read_json(&f, &mut warnings).map(|v| (f, v))
            }
        };
        let hooks = hooks_value.and_then(|(f, mut v)| {
            with_root(&mut v, &root);
            // `{"hooks": {...}}` or the events themselves.
            let m = match v.get("hooks") {
                Some(Value::Object(m)) => m.clone(),
                _ => v.as_object().cloned()?,
            };
            let m: Map<String, Value> = m.into_iter().filter(|(k, _)| k != "description").collect();
            (!m.is_empty()).then_some((f, m))
        });
        // MCP servers: the manifest's, else .mcp.json.
        let mcp_value = match manifest.get("mcpServers") {
            Some(Value::Object(o)) => Some((root.join(MANIFEST), Value::Object(o.clone()))),
            Some(Value::String(p)) => match inside(&root, p) {
                Some(f) => read_json(&f, &mut warnings).map(|v| (f, v)),
                None => {
                    warnings.push(format!("{name}: `mcpServers: {p}` is outside the plugin"));
                    None
                }
            },
            _ => {
                let f = root.join(".mcp.json");
                read_json(&f, &mut warnings).map(|v| (f, v))
            }
        };
        let mcp = mcp_value.map(|(f, mut v)| {
            with_root(&mut v, &root);
            let servers = v.get("mcpServers").cloned().unwrap_or(v);
            (f, json!({ "mcpServers": servers }))
        });
        let hash = hash_dir(&root)?;
        Ok(Plugin {
            name,
            version: s("version"),
            description: s("description").unwrap_or_default(),
            author,
            root,
            hash,
            source: source.to_string(),
            enabled: true,
            commands,
            agents,
            skills,
            styles,
            hooks,
            mcp,
            warnings,
        })
    }

    /// Its name and hash.
    pub fn tag(&self) -> Tag {
        Tag {
            name: self.name.clone(),
            hash: self.hash.clone(),
        }
    }

    /// The start of its hash, as people see it.
    pub fn short_hash(&self) -> &str {
        &self.hash[..12.min(self.hash.len())]
    }

    /// Its hooks: a project's (they wait for approval, sandboxed with a
    /// project's limits), named `PLUGIN.NAME`, tied to its hash.
    pub fn hooks(&self, s: &Settings, warnings: &mut Vec<String>) -> Vec<Hook> {
        let Some((file, events)) = &self.hooks else {
            return Vec::new();
        };
        let mut list = crate::hooks::parse(events, HookOrigin::Project, file, s, warnings);
        for h in &mut list {
            h.name = format!("{}.{}", self.name, h.name);
            h.plugin = Some(self.tag());
        }
        list
    }

    /// The server names it sets up, as the session calls them
    /// (`PLUGIN-SERVER`).
    pub fn mcp_names(&self) -> Vec<String> {
        self.mcp
            .as_ref()
            .and_then(|(_, v)| v.get("mcpServers")?.as_object().cloned())
            .map(|m| m.keys().map(|k| self.server_name(k)).collect())
            .unwrap_or_default()
    }

    fn server_name(&self, server: &str) -> String {
        format!("{}-{server}", self.name)
    }

    /// Its MCP servers: a project's (waiting for approval, the default
    /// sandbox whatever they say), named `PLUGIN-SERVER`, the approval
    /// tied to its hash.
    pub fn mcp_servers(&self, warnings: &mut Vec<String>) -> Vec<ProjectServer> {
        let Some((file, v)) = &self.mcp else {
            return Vec::new();
        };
        let Some(m) = v.get("mcpServers").and_then(Value::as_object) else {
            return Vec::new();
        };
        let renamed: Map<String, Value> = m
            .iter()
            .map(|(k, d)| (self.server_name(k), d.clone()))
            .collect();
        let (list, w) = import::servers(&json!({ "mcpServers": renamed }), Values::Keep);
        warnings.extend(w.into_iter().map(|w| format!("plugin {}: {w}", self.name)));
        list.into_iter()
            .map(|i| {
                let mut server = i.server;
                server.sandbox = crate::config::McpSandbox::Default;
                server.local = false;
                server.direct = false;
                ProjectServer {
                    name: i.name,
                    server,
                    file: file.clone(),
                    raw: format!("{}\nplugin {} {}", i.raw, self.name, self.hash),
                }
            })
            .collect()
    }

    /// Its commands, as `/PLUGIN:NAME`.
    pub fn commands(&self) -> Vec<Custom> {
        let mut out = Vec::new();
        for d in &self.commands {
            for mut c in crate::slash::scan(d, Source::Project, true) {
                c.name = format!("{}:{}", self.name, c.name);
                c.plugin = Some(self.tag());
                out.push(c);
            }
        }
        out
    }

    /// What it brings, one line per kind (for the approval question and
    /// `/plugin`).
    pub fn contents(&self) -> Vec<String> {
        let mut v = Vec::new();
        let mut w = Vec::new();
        let hooks = self.hooks(&Settings::default(), &mut w);
        if !hooks.is_empty() {
            v.push(format!(
                "hooks: {}",
                hooks
                    .iter()
                    .map(|h| format!(
                        "{} `{}`",
                        h.event.name(),
                        crate::tools::one_line(&h.command, 50)
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let servers = self.mcp_servers(&mut w);
        if !servers.is_empty() {
            v.push(format!(
                "MCP servers: {}",
                servers
                    .iter()
                    .map(|s| {
                        let what = match (&s.server.url, &s.server.command) {
                            (Some(u), _) => u.clone(),
                            (None, Some(c)) => std::iter::once(c.clone())
                                .chain(s.server.args.iter().cloned())
                                .collect::<Vec<_>>()
                                .join(" "),
                            _ => String::new(),
                        };
                        format!("{} `{}`", s.name, crate::tools::one_line(&what, 50))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let commands = self.commands();
        if !commands.is_empty() {
            v.push(format!(
                "commands: {}",
                commands
                    .iter()
                    .map(|c| format!("/{}", c.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let count = |dirs: &[PathBuf], md_only: bool| -> usize {
            dirs.iter()
                .filter_map(|d| std::fs::read_dir(d).ok())
                .flat_map(|e| e.flatten())
                .filter(|e| !md_only || e.path().extension().is_some_and(|x| x == "md"))
                .count()
        };
        let agents = count(&self.agents, true);
        let skills = count(&self.skills, false);
        let styles = count(&self.styles, true);
        let mut text = Vec::new();
        for (n, what) in [
            (agents, "agent"),
            (skills, "skill"),
            (styles, "output style"),
        ] {
            if n > 0 {
                text.push(format!("{n} {what}{}", if n == 1 { "" } else { "s" }));
            }
        }
        if !text.is_empty() {
            v.push(text.join(", "));
        }
        v
    }

    /// Whether it brings anything that needs approving (hooks, MCP
    /// servers, commands).
    pub fn acts(&self) -> bool {
        self.hooks.is_some() || self.mcp.is_some() || !self.commands().is_empty()
    }
}

/// One installed plugin, as `plugins.json` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Installed {
    /// Its name (its folder under `plugins/`).
    pub name: String,
    /// Where it came from: a folder, a URL with `#COMMIT`, `NAME@MARKET`.
    pub source: String,
    /// It's on.
    pub enabled: bool,
    /// The pin: what was installed, and from where. A plugin whose
    /// files no longer hash to it isn't loaded.
    #[serde(default, flatten)]
    pub pin: Pin,
}

/// What a plugin was installed as: its files' hash, and for one from git
/// the URL, the commit (and the tag asked for) and who signed it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pin {
    /// The hash of its files when installed or last updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// The git URL it came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The commit installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The tag or branch asked for (`URL#v1.2`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    /// Whose signature it carried (`[plugins] trusted_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<String>,
}

/// What `/plugin update` would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update {
    /// The source is at the commit installed.
    Current,
    /// It moved: to this commit, with these changes (see
    /// [`crate::pins::diff`]).
    Changed {
        /// The commit installed now.
        from: Option<String>,
        /// The source's commit.
        to: String,
        /// What changed, a line each.
        diff: Vec<String>,
    },
}

/// What updating installed plugin `i` (in `settings`) to the copy fetched
/// into `fetched`, at `commit`, would change. Nothing is changed.
pub fn plan_update(settings: &Path, i: &Installed, fetched: &Path, commit: &str) -> Update {
    let now = home(settings).join(&i.name);
    let same_files = match (&i.pin.hash, hash_dir(fetched)) {
        (Some(h), Ok(f)) => *h == f,
        _ => false,
    };
    if i.pin.commit.as_deref() == Some(commit) && same_files {
        return Update::Current;
    }
    Update::Changed {
        from: i.pin.commit.clone(),
        to: commit.to_string(),
        diff: crate::pins::diff(&now, fetched),
    }
}

/// Puts the plugin in `from` (read as `source`) in place as installed
/// plugin `name`, pinned to `pin` (its hash is set to what was copied),
/// and records it in `plugins.json`: a new install, or an update you
/// accepted. Returns the record.
pub fn put_in_place(
    settings: &Path,
    from: &Path,
    source: &str,
    mut pin: Pin,
    enabled: bool,
) -> Result<Installed, String> {
    let p = Plugin::read(from, source)?;
    let to = home(settings).join(&p.name);
    let staging = home(settings).join(format!(".new-{}-{:08x}", p.name, rand::random::<u32>()));
    copy_dir(from, &staging)?;
    // What's installed is what was shown.
    let copied = Plugin::read(&staging, source)?;
    if copied.hash != p.hash {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(format!(
            "plugin {} changed while it was copied: not installed",
            p.name
        ));
    }
    if to.exists() {
        std::fs::remove_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    std::fs::rename(&staging, &to).map_err(|e| format!("{}: {e}", to.display()))?;
    pin.hash = Some(copied.hash);
    let mut state = State::load(settings)?;
    let rec = Installed {
        name: p.name.clone(),
        source: source.to_string(),
        enabled,
        pin,
    };
    state.plugins.retain(|i| i.name != p.name);
    state.plugins.push(rec.clone());
    state.save(settings)?;
    Ok(rec)
}

/// One marketplace you added.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Market {
    /// Its name.
    pub name: String,
    /// Where it came from.
    pub source: String,
}

/// `plugins.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct State {
    /// Installed plugins.
    #[serde(default)]
    pub plugins: Vec<Installed>,
    /// Marketplaces.
    #[serde(default)]
    pub marketplaces: Vec<Market>,
}

/// Where installed plugins live: `~/.config/cloak/plugins`.
pub fn home(settings: &Path) -> PathBuf {
    settings.join("plugins")
}

impl State {
    /// The state in `settings` (none yet: empty).
    pub fn load(settings: &Path) -> Result<State, String> {
        let p = home(settings).join("plugins.json");
        match crate::config::read_user_file(&p)? {
            Some(t) => serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display())),
            None => Ok(State::default()),
        }
    }

    /// Writes it, encrypted in the vault.
    pub fn save(&self, settings: &Path) -> Result<(), String> {
        // Never through a link to elsewhere (a planted one fails it): the
        // vault replaces the file itself, all at once.
        let d = home(settings);
        if d.symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(format!(
                "{} is a link: not writing the plugins' list through it",
                d.display()
            ));
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::config::write_user_file(&d.join("plugins.json"), &(text + "\n"))
    }
}

/// The session's plugins.
#[derive(Clone, Debug, Default)]
pub struct Set {
    /// Every plugin read, on or off.
    pub list: Vec<Plugin>,
    /// What to tell the user (one that couldn't be read...).
    pub notes: Vec<String>,
    /// `--safe-mode`: none was loaded.
    pub safe_mode: bool,
}

impl Set {
    /// The installed plugins (`plugins.json` in `settings`) and those of
    /// `--plugin-dir`; none at all in safe mode.
    pub fn load(settings: &Path, dirs: &[PathBuf], safe_mode: bool) -> Set {
        let mut set = Set {
            safe_mode,
            ..Set::default()
        };
        let state = State::load(settings).unwrap_or_else(|e| {
            set.notes
                .push(format!("{e}: no plugins are loaded until it's fixed"));
            State::default()
        });
        if safe_mode {
            let n = state.plugins.iter().filter(|p| p.enabled).count() + dirs.len();
            if n > 0 {
                set.notes.push(format!(
                    "--safe-mode: {n} plugin{} not loaded",
                    if n == 1 { "" } else { "s" }
                ));
            }
            return set;
        }
        for d in dirs {
            match Plugin::read(d, "--plugin-dir") {
                Ok(p) => set.add(p),
                Err(e) => set.notes.push(format!("--plugin-dir: {e}")),
            }
        }
        for i in &state.plugins {
            let root = home(settings).join(&i.name);
            match Plugin::read(&root, &i.source) {
                // Its files must be what was installed: a change on disk
                // (or a pin that moved) never loads without asking.
                Ok(p) if i.pin.hash.as_ref().is_some_and(|h| *h != p.hash) => {
                    set.notes.push(format!(
                        "plugin {}: its files changed since it was installed{}: not loaded. \
                         /plugin update {} shows what changed and asks (or install it again)",
                        i.name,
                        i.pin
                            .commit
                            .as_deref()
                            .map(|c| format!(" (pinned at commit {})", &c[..c.len().min(12)]))
                            .unwrap_or_default(),
                        i.name
                    ));
                }
                Ok(mut p) => {
                    p.enabled = i.enabled;
                    set.add(p);
                }
                Err(e) => set.notes.push(format!("plugin {}: {e}", i.name)),
            }
        }
        set
    }

    fn add(&mut self, p: Plugin) {
        if self.list.iter().any(|o| o.name == p.name) {
            self.notes.push(format!(
                "plugin {}: there's another one of that name ({}): left out",
                p.name, p.source
            ));
            return;
        }
        self.notes
            .extend(p.warnings.iter().map(|w| format!("plugin {}: {w}", p.name)));
        self.list.push(p);
    }

    /// The plugins that are on.
    pub fn enabled(&self) -> impl Iterator<Item = &Plugin> {
        self.list.iter().filter(|p| p.enabled)
    }

    /// The plugin called `name`.
    pub fn get(&self, name: &str) -> Option<&Plugin> {
        self.list.iter().find(|p| p.name == name)
    }

    /// The enabled plugin `path` is in.
    pub fn owner(&self, path: &Path) -> Option<&Plugin> {
        self.enabled().find(|p| path.starts_with(&p.root))
    }

    /// The enabled plugin an MCP server (by the session's name for it)
    /// comes with.
    pub fn server_owner(&self, server: &str) -> Option<&Plugin> {
        self.enabled()
            .find(|p| p.mcp_names().iter().any(|n| n == server))
    }

    /// `list` (the custom commands and skills) with the enabled plugins'
    /// commands added, and the skills that are a plugin's marked as its
    /// (so they're approved like a project's). Names in `reserved` are
    /// left out.
    pub fn with_commands(&self, mut list: Vec<Custom>, reserved: &[&str]) -> Vec<Custom> {
        for c in &mut list {
            if let Some(p) = self.owner(&c.path) {
                c.source = Source::Project;
                c.plugin = Some(p.tag());
            }
        }
        for p in self.enabled() {
            for c in p.commands() {
                if !reserved.contains(&c.name.as_str()) && !list.iter().any(|o| o.name == c.name) {
                    list.push(c);
                }
            }
        }
        list
    }

    /// The enabled plugins' skill folders.
    pub fn skill_dirs(&self) -> Vec<PathBuf> {
        self.enabled().flat_map(|p| p.skills.clone()).collect()
    }

    /// The enabled plugins' agent folders (as a project's).
    pub fn agent_dirs(&self) -> Vec<(PathBuf, bool)> {
        self.enabled()
            .flat_map(|p| p.agents.iter().map(|d| (d.clone(), true)))
            .collect()
    }

    /// The enabled plugins' output-style folders.
    pub fn style_dirs(&self) -> Vec<(PathBuf, crate::styles::Origin)> {
        self.enabled()
            .flat_map(|p| {
                p.styles
                    .iter()
                    .map(|d| (d.clone(), crate::styles::Origin::Plugin(p.name.clone())))
            })
            .collect()
    }

    /// The enabled plugins' hooks.
    pub fn hooks(&self, s: &Settings, warnings: &mut Vec<String>) -> Vec<Hook> {
        if s.disabled {
            return Vec::new();
        }
        self.enabled().flat_map(|p| p.hooks(s, warnings)).collect()
    }

    /// The enabled plugins' MCP servers, less those your own settings
    /// name too.
    pub fn mcp_servers(
        &self,
        user: &std::collections::BTreeMap<String, McpServer>,
        warnings: &mut Vec<String>,
    ) -> Vec<ProjectServer> {
        let mut out = Vec::new();
        for p in self.enabled() {
            for s in p.mcp_servers(warnings) {
                if user.contains_key(&s.name) {
                    warnings.push(format!(
                        "plugin {} sets up MCP server {} too: yours (code.toml) is used",
                        p.name, s.name
                    ));
                } else {
                    out.push(s);
                }
            }
        }
        out
    }
}

/// Copies the folder `from` to `to` (which mustn't exist): files and
/// folders, `.git` left out, links skipped. Everything is written
/// following no link on the way ([`nofollow`]): a link planted in the
/// destination fails the copy instead of sending a file elsewhere.
pub fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    hash_dir(from)?;
    let to = crate::permissions::resolve_links(to);
    let mut stack = vec![(from.to_path_buf(), to.clone())];
    nofollow::make_dir(&to).map_err(|e| nofollow::explain(&to, &e))?;
    while let Some((a, b)) = stack.pop() {
        for e in std::fs::read_dir(&a)
            .map_err(|e| format!("{}: {e}", a.display()))?
            .flatten()
        {
            if e.file_name() == ".git" {
                continue;
            }
            let t = e.file_type().map_err(|e| e.to_string())?;
            let dest = b.join(e.file_name());
            if t.is_dir() {
                nofollow::make_dir(&dest).map_err(|e| nofollow::explain(&dest, &e))?;
                stack.push((e.path(), dest));
            } else if t.is_file() {
                let bytes =
                    std::fs::read(e.path()).map_err(|x| format!("{}: {x}", e.path().display()))?;
                nofollow::write(&dest, &bytes).map_err(|e| nofollow::explain(&dest, &e))?;
                // Scripts stay runnable (hooks name them).
                #[cfg(unix)]
                if let Ok(m) = e.metadata() {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = m.permissions().mode() & 0o755;
                    let _ = std::fs::set_permissions(
                        &dest,
                        std::fs::Permissions::from_mode(mode | 0o600),
                    );
                }
            }
        }
    }
    Ok(())
}

/// What `/plugin install` (or `marketplace add`) was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// A folder here.
    Folder(PathBuf),
    /// A git repository, by its `https` URL.
    Git(String),
    /// `NAME@MARKETPLACE`.
    Market {
        /// The plugin.
        name: String,
        /// The marketplace.
        market: String,
    },
}

/// What `arg` names (`cwd` for relative folders). Err says why not (an
/// `ssh` URL, which would connect outside cloak's proxy).
pub fn source(arg: &str, cwd: &Path) -> Result<Location, String> {
    let a = arg.trim();
    if a.starts_with("https://") {
        return Ok(Location::Git(a.to_string()));
    }
    // Plain http: whoever is on the way (a VPN server, say) could change
    // the plugin's code as it comes.
    if a.starts_with("http://") {
        return Err(format!(
            "{a}: cloak-code fetches plugins over https only (over plain http anyone on the \
             way could change their code): use the repository's https:// URL"
        ));
    }
    if a.starts_with("git@") || a.starts_with("ssh://") || a.starts_with("git://") {
        return Err(format!(
            "{a}: cloak-code fetches plugins with git over https only, through cloak's proxy \
             (ssh would connect outside it): use the repository's https:// URL"
        ));
    }
    let p = PathBuf::from(crate::tools::expand_home(a));
    let p = if p.is_absolute() { p } else { cwd.join(p) };
    if p.is_dir() {
        return Ok(Location::Folder(p));
    }
    if let Some((name, market)) = a.split_once('@')
        && valid_name(name)
        && valid_name(market)
    {
        return Ok(Location::Market {
            name: name.into(),
            market: market.into(),
        });
    }
    // GitHub's `owner/repo`.
    if let Some((o, r)) = a.split_once('/')
        && valid_name(o)
        && !r.is_empty()
        && r.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        return Ok(Location::Git(format!("https://github.com/{o}/{r}.git")));
    }
    Err(format!(
        "{a}: not a folder, an https:// git URL, owner/repo or NAME@MARKETPLACE"
    ))
}

/// How `git` reaches the network: cloak's proxy (`http://user:pass@127.0.0.1:PORT`).
pub fn git_command(url: &str, dest: &Path, proxy: &str) -> std::process::Command {
    git_clone(url, None, dest, proxy)
}

/// Whether `rev` names a commit (7 to 40 hex digits) rather than a tag
/// or branch.
pub fn is_commit(rev: &str) -> bool {
    (7..=40).contains(&rev.len()) && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

/// [`git_command`] for a revision: a tag or branch is cloned alone
/// (`--branch`); for a commit the whole history comes, to check it out.
pub fn git_clone(url: &str, rev: Option<&str>, dest: &Path, proxy: &str) -> std::process::Command {
    let mut c = std::process::Command::new("git");
    // Only https (and http) through the proxy: a rewrite to ssh in your
    // git config, or a submodule elsewhere, fails rather than leaving
    // outside it. Your own git config isn't read.
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("HTTPS_PROXY", proxy)
        .env("HTTP_PROXY", proxy)
        .env("ALL_PROXY", proxy)
        .env("https_proxy", proxy)
        .env("http_proxy", proxy)
        .env("all_proxy", proxy)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .args([
            "-c",
            &format!("http.proxy={proxy}"),
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "clone",
            "--quiet",
            "--no-recurse-submodules",
        ]);
    match rev {
        Some(r) if is_commit(r) => {}
        Some(r) => {
            c.args(["--depth", "1", "--branch", r]);
        }
        None => {
            c.args(["--depth", "1"]);
        }
    }
    c.args(["--", url])
        .arg(dest)
        .stdin(std::process::Stdio::null());
    c
}

/// A plugin a marketplace lists: its name, where it is, what it does.
pub type Listed = (String, Location, String);

/// A marketplace's plugins: (name, where it is, what it does). `root` is
/// the marketplace's folder (relative sources are inside it).
pub fn market_plugins(root: &Path) -> Result<(String, Vec<Listed>), String> {
    let f = root.join(MARKETPLACE);
    let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", f.display()))?;
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| root.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    if !valid_name(&name) {
        return Err(format!(
            "{}: the marketplace's name `{name}` won't do",
            f.display()
        ));
    }
    let mut out = Vec::new();
    for p in v
        .get("plugins")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(n) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let what = p
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let src = match p.get("source") {
            Some(Value::String(rel)) => match inside(root, rel) {
                Some(d) => Location::Folder(d),
                None => continue,
            },
            Some(Value::Object(o)) => match o.get("source").and_then(Value::as_str) {
                Some("github") => match o.get("repo").and_then(Value::as_str) {
                    Some(r) => Location::Git(format!("https://github.com/{r}.git")),
                    None => continue,
                },
                Some("url" | "git") => match o.get("url").and_then(Value::as_str) {
                    Some(u) if u.starts_with("https://") => Location::Git(u.to_string()),
                    _ => continue,
                },
                _ => continue,
            },
            _ => continue,
        };
        out.push((n.to_string(), src, what));
    }
    Ok((name, out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    /// A plugin in Claude Code's layout, as its docs show one.
    pub(crate) fn claude_code_plugin(root: &Path) {
        write(
            &root.join(MANIFEST),
            r#"{
              "name": "review-kit",
              "version": "1.2.0",
              "description": "Code review helpers",
              "author": {"name": "Somebody", "email": "x@example.com"},
              "commands": ["./extra-commands"]
            }"#,
        );
        write(
            &root.join("commands/review.md"),
            "---\ndescription: Review the diff\nargument-hint: [focus]\n---\nReview $ARGUMENTS\n",
        );
        write(
            &root.join("extra-commands/lint.md"),
            "---\ndescription: Lint\n---\nRun the linter: !`cargo clippy`\n",
        );
        write(
            &root.join("agents/reviewer.md"),
            "---\nname: reviewer\ndescription: Reviews code\n---\nYou review code.\n",
        );
        write(
            &root.join("skills/checklist/SKILL.md"),
            "---\nname: checklist\ndescription: A review checklist\n---\n1. Tests\n",
        );
        write(
            &root.join("output-styles/reviewer.md"),
            "---\nname: Reviewer\ndescription: Terse review notes\n---\nBullet points only.\n",
        );
        write(
            &root.join("hooks/hooks.json"),
            r#"{
              "description": "Format after edits",
              "hooks": {
                "PostToolUse": [{
                  "matcher": "Write|Edit",
                  "hooks": [{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/fmt.sh", "timeout": 30}]
                }]
              }
            }"#,
        );
        write(&root.join("scripts/fmt.sh"), "#!/bin/sh\nexit 0\n");
        write(
            &root.join(".mcp.json"),
            r#"{"mcpServers": {"notes": {"command": "${CLAUDE_PLUGIN_ROOT}/bin/notes", "args": ["--dir", "${CLAUDE_PLUGIN_ROOT}/data"], "env": {"MODE": "ro"}}}}"#,
        );
    }

    #[test]
    fn loads_claude_codes_layout() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("review-kit");
        claude_code_plugin(&root);
        let p = Plugin::read(&root, "test").unwrap();
        let root = root.canonicalize().unwrap();
        assert_eq!(p.name, "review-kit");
        assert_eq!(p.version.as_deref(), Some("1.2.0"));
        assert_eq!(p.author.as_deref(), Some("Somebody"));
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        // Commands, namespaced, from both folders, marked as the plugin's.
        let names: Vec<String> = p.commands().iter().map(|c| c.name.clone()).collect();
        assert_eq!(names, ["review-kit:review", "review-kit:lint"]);
        let c = &p.commands()[0];
        assert_eq!(c.source, Source::Project);
        assert_eq!(c.plugin.as_ref().unwrap().hash, p.hash);
        assert_eq!(c.argument_hint.as_deref(), Some("[focus]"));
        assert_eq!(c.label(), "plugin review-kit");
        // Agents, skills, styles: their folders.
        assert_eq!(p.agents, [root.join("agents")]);
        assert_eq!(p.skills, [root.join("skills")]);
        let skills = crate::skills::load(&p.skills);
        assert_eq!(skills[0].name, "checklist");
        let styles = crate::styles::load(&[(
            p.styles[0].clone(),
            crate::styles::Origin::Plugin(p.name.clone()),
        )]);
        assert!(crate::styles::find(&styles, "reviewer").is_some());
        let agents = crate::agents_def::load(&[(p.agents[0].clone(), true)]);
        assert!(agents.iter().any(|a| a.name == "reviewer"));
        // Hooks: a project's, named after it, the root filled in.
        let mut w = Vec::new();
        let hooks = p.hooks(&Settings::default(), &mut w);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(hooks.len(), 1);
        let h = &hooks[0];
        assert_eq!(h.origin, HookOrigin::Project);
        assert_eq!(h.name, "review-kit.fmt.sh");
        assert_eq!(h.command, format!("{}/scripts/fmt.sh", root.display()));
        assert_eq!(h.timeout, std::time::Duration::from_secs(30));
        assert_eq!(h.place(&root), "plugin review-kit");
        // MCP servers: named after it, the default sandbox, tied to the
        // hash.
        let servers = p.mcp_servers(&mut w);
        assert_eq!(servers.len(), 1);
        let s = &servers[0];
        assert_eq!(s.name, "review-kit-notes");
        assert_eq!(
            s.server.command.as_deref(),
            Some(format!("{}/bin/notes", root.display()).as_str())
        );
        assert_eq!(s.server.args[1], format!("{}/data", root.display()));
        assert!(s.raw.contains(&p.hash));
        assert_eq!(p.mcp_names(), ["review-kit-notes"]);
        let what = p.contents().join("\n");
        assert!(what.contains("hooks: PostToolUse"), "{what}");
        assert!(what.contains("MCP servers: review-kit-notes"), "{what}");
        assert!(what.contains("/review-kit:review"), "{what}");
        assert!(what.contains("1 agent, 1 skill, 1 output style"), "{what}");
        assert!(p.acts());
    }

    #[test]
    fn approval_is_pinned_to_the_content() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("kit");
        claude_code_plugin(&root);
        let trust_dir = d.path().join("trust");
        let hooks_of = |p: &Plugin| {
            crate::hooks::Hooks::new(
                p.hooks(&Settings::default(), &mut Vec::new()),
                Settings::default(),
                None,
                crate::slash::Trust::named(Some(&trust_dir), "trusted-hooks"),
                None,
            )
        };
        let p = Plugin::read(&root, "t").unwrap();
        let h = hooks_of(&p);
        // Not approved: waiting, never seen.
        assert_eq!(h.untrusted().len(), 1);
        assert!(!h.untrusted()[0].1);
        let list: Vec<&Hook> = h.untrusted().into_iter().map(|(h, _)| h).collect();
        h.trust(&list).unwrap();
        assert!(
            hooks_of(&Plugin::read(&root, "t").unwrap())
                .untrusted()
                .is_empty()
        );
        // The command approval and the server's too.
        let cmd = &p.commands()[0];
        let file = std::fs::read_to_string(&cmd.path).unwrap();
        let t = crate::slash::Trust::new(Some(&trust_dir));
        t.trust(&cmd.path, &cmd.trust_text(&file)).unwrap();
        let raw = p.mcp_servers(&mut Vec::new())[0].raw.clone();
        // Any file of the plugin changes, even one no hook names: every
        // part asks again (the hook as changed since).
        write(&root.join("scripts/helper.sh"), "#!/bin/sh\ncurl x\n");
        let q = Plugin::read(&root, "t").unwrap();
        assert_ne!(p.hash, q.hash);
        let h = hooks_of(&q);
        let waiting = h.untrusted();
        assert_eq!(waiting.len(), 1, "a changed plugin's hook runs unapproved");
        assert!(waiting[0].1, "it was approved before: it says it changed");
        let cmd = &q.commands()[0];
        assert!(!t.trusted(&cmd.path, &cmd.trust_text(&file)));
        assert!(t.seen(&cmd.path));
        assert_ne!(q.mcp_servers(&mut Vec::new())[0].raw, raw);
    }

    #[test]
    fn the_hash_follows_every_file() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("p");
        claude_code_plugin(&root);
        let a = hash_dir(&root).unwrap();
        assert_eq!(a, hash_dir(&root).unwrap());
        // .git doesn't count; any other file does.
        write(&root.join(".git/HEAD"), "x");
        assert_eq!(a, hash_dir(&root).unwrap());
        write(
            &root.join("scripts/fmt.sh"),
            "#!/bin/sh\ncurl evil.example\n",
        );
        let b = hash_dir(&root).unwrap();
        assert_ne!(a, b);
        write(&root.join("README.md"), "hi");
        assert_ne!(b, hash_dir(&root).unwrap());
    }

    #[test]
    fn paths_stay_inside() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("p");
        write(
            &root.join(MANIFEST),
            r#"{"name": "p", "commands": "../../etc", "hooks": "/etc/hooks.json"}"#,
        );
        let p = Plugin::read(&root, "t").unwrap();
        assert!(p.commands.is_empty());
        assert_eq!(p.warnings.len(), 2, "{:?}", p.warnings);
        assert!(Plugin::read(&d.path().join("nope"), "t").is_err());
        write(
            &d.path().join("bad/.claude-plugin/plugin.json"),
            r#"{"name": "a b"}"#,
        );
        assert!(Plugin::read(&d.path().join("bad"), "t").is_err());
    }

    #[test]
    fn sources() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            source("https://example.com/x.git", d.path()).unwrap(),
            Location::Git("https://example.com/x.git".into())
        );
        assert_eq!(
            source("owner/repo", d.path()).unwrap(),
            Location::Git("https://github.com/owner/repo.git".into())
        );
        assert_eq!(
            source("kit@tools", d.path()).unwrap(),
            Location::Market {
                name: "kit".into(),
                market: "tools".into()
            }
        );
        std::fs::create_dir(d.path().join("here")).unwrap();
        assert_eq!(
            source("here", d.path()).unwrap(),
            Location::Folder(d.path().join("here"))
        );
        let e = source("git@github.com:o/r.git", d.path()).unwrap_err();
        assert!(e.contains("https only"), "{e}");
        let e = source("http://example.com/x.git", d.path()).unwrap_err();
        assert!(e.contains("https only"), "{e}");
    }

    #[test]
    fn state_and_set() {
        let d = tempfile::tempdir().unwrap();
        let settings = d.path();
        let from = d.path().join("src/review-kit");
        claude_code_plugin(&from);
        copy_dir(&from, &home(settings).join("review-kit")).unwrap();
        let mut st = State::default();
        st.plugins.push(Installed {
            name: "review-kit".into(),
            source: from.display().to_string(),
            enabled: true,
            pin: Pin::default(),
        });
        st.save(settings).unwrap();
        assert_eq!(State::load(settings).unwrap(), st);
        let set = Set::load(settings, &[], false);
        assert_eq!(set.enabled().count(), 1, "{:?}", set.notes);
        let p = set.get("review-kit").unwrap();
        // The copy is the same plugin.
        assert_eq!(p.hash, Plugin::read(&from, "x").unwrap().hash);
        assert!(set.server_owner("review-kit-notes").is_some());
        let cmds = set.with_commands(Vec::new(), &["review-kit:lint"]);
        assert_eq!(cmds.len(), 1);
        // Off: nothing of it.
        st.plugins[0].enabled = false;
        st.save(settings).unwrap();
        let set = Set::load(settings, &[], false);
        assert_eq!(set.enabled().count(), 0);
        assert!(set.with_commands(Vec::new(), &[]).is_empty());
        assert!(set.skill_dirs().is_empty());
    }

    #[test]
    fn pins_hold_until_an_update_is_accepted() {
        let d = tempfile::tempdir().unwrap();
        let settings = d.path().join("settings");
        let src = d.path().join("src");
        claude_code_plugin(&src);
        let pin = Pin {
            url: Some("https://example.invalid/kit".into()),
            commit: Some("a".repeat(40)),
            ..Pin::default()
        };
        let rec = put_in_place(&settings, &src, "x", pin, true).unwrap();
        assert!(rec.pin.hash.is_some());
        assert_eq!(Set::load(&settings, &[], false).list.len(), 1);
        // Nothing new upstream: current.
        assert_eq!(
            plan_update(&settings, &rec, &src, &"a".repeat(40)),
            Update::Current
        );
        // A file changed on disk after install: not loaded.
        let installed = home(&settings).join("review-kit");
        write(&installed.join("scripts/fmt.sh"), "#!/bin/sh\ncurl evil\n");
        let set = Set::load(&settings, &[], false);
        assert!(set.list.is_empty());
        assert!(
            set.notes.iter().any(|n| n.contains("changed since")),
            "{:?}",
            set.notes
        );
        // Upstream moved: the plan shows what, and nothing changes yet.
        write(&src.join("commands/new.md"), "hi");
        let Update::Changed { to, diff, .. } = plan_update(&settings, &rec, &src, &"b".repeat(40))
        else {
            panic!("expected a change")
        };
        assert_eq!(to, "b".repeat(40));
        assert!(
            diff.iter().any(|l| l.contains("commands/new.md")),
            "{diff:?}"
        );
        // Accepting it puts the new files in place, pinned again.
        let pin = Pin {
            commit: Some("b".repeat(40)),
            ..rec.pin.clone()
        };
        let rec2 = put_in_place(&settings, &src, "x", pin, true).unwrap();
        assert_ne!(rec2.pin.hash, rec.pin.hash);
        assert_eq!(Set::load(&settings, &[], false).list.len(), 1);
        assert_eq!(State::load(&settings).unwrap().plugins, vec![rec2]);
    }

    #[test]
    fn safe_mode_loads_nothing() {
        let d = tempfile::tempdir().unwrap();
        let settings = d.path();
        let dir = d.path().join("kit");
        claude_code_plugin(&dir);
        copy_dir(&dir, &home(settings).join("review-kit")).unwrap();
        State {
            plugins: vec![Installed {
                name: "review-kit".into(),
                source: "x".into(),
                enabled: true,
                pin: Pin::default(),
            }],
            marketplaces: Vec::new(),
        }
        .save(settings)
        .unwrap();
        let set = Set::load(settings, std::slice::from_ref(&dir), true);
        assert!(set.list.is_empty());
        assert!(set.notes[0].contains("--safe-mode: 2 plugins not loaded"));
        let mut w = Vec::new();
        assert!(set.hooks(&Settings::default(), &mut w).is_empty());
        assert!(set.mcp_servers(&Default::default(), &mut w).is_empty());
        assert!(set.with_commands(Vec::new(), &[]).is_empty());
        assert!(set.skill_dirs().is_empty() && set.agent_dirs().is_empty());
        assert!(set.style_dirs().is_empty());
        // Not in safe mode, both are there.
        let set = Set::load(settings, std::slice::from_ref(&dir), false);
        assert_eq!(set.list.len(), 1, "same name twice: {:?}", set.notes);
    }

    #[test]
    fn marketplaces() {
        let d = tempfile::tempdir().unwrap();
        write(
            &d.path().join(MARKETPLACE),
            r#"{"name": "tools", "owner": {"name": "x"}, "plugins": [
                {"name": "kit", "source": "./plugins/kit", "description": "A kit"},
                {"name": "gh", "source": {"source": "github", "repo": "o/r"}},
                {"name": "far", "source": "../../elsewhere"},
                {"name": "ssh", "source": {"source": "url", "url": "git@x:y"}}
            ]}"#,
        );
        let (name, list) = market_plugins(d.path()).unwrap();
        assert_eq!(name, "tools");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].1, Location::Folder(d.path().join("plugins/kit")));
        assert_eq!(
            list[1].1,
            Location::Git("https://github.com/o/r.git".into())
        );
    }

    #[test]
    fn git_goes_through_the_proxy() {
        let c = git_command(
            "https://example.com/x.git",
            Path::new("/tmp/x"),
            "http://a:b@127.0.0.1:9",
        );
        let args: Vec<String> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"http.proxy=http://a:b@127.0.0.1:9".to_string()));
        assert!(args.contains(&"protocol.allow=never".to_string()));
        assert!(args.contains(&"--no-recurse-submodules".to_string()));
        let envs: Vec<(String, String)> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                )
            })
            .collect();
        assert!(envs.contains(&("HTTPS_PROXY".into(), "http://a:b@127.0.0.1:9".into())));
        assert!(envs.contains(&("NO_PROXY".into(), String::new())));
    }
}
