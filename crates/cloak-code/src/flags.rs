//! Command-line flags that shape a session (Claude Code's, mostly):
//! `--settings`, `--mcp-config`, `--strict-mcp-config`, `--tools`,
//! `--allowed-tools`, `--disallowed-tools`, `--system-prompt`,
//! `--append-system-prompt(-file)`, `--agents`, `--agent`,
//! `--safe-mode`, `--offline`. [`crate::setup::build`] applies them.
//!
//! What you pass on the command line counts as your own settings, like
//! your code.toml: `--settings` and `--mcp-config` are laid over it
//! (tables merge, lists add up, single values replace). The project's
//! `.cloak/code.toml` still comes on top, and still only narrows.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::agents_def::{self, AgentDef};
use crate::config::{self, Config};
use crate::permissions::{Kind, Rule};
use crate::tools::Tool;

/// The flags.
#[derive(Clone, Debug, Default)]
pub struct Flags {
    /// `--tools`: exactly these tools (names or kinds); None: all.
    pub tools: Option<Vec<String>>,
    /// `--allowed-tools`: allow rules for the session.
    pub allowed_tools: Vec<String>,
    /// `--disallowed-tools`: deny rules; one without a pattern takes the
    /// tool away altogether.
    pub disallowed_tools: Vec<String>,
    /// `--system-prompt`: replaces cloak-code's own.
    pub system_prompt: Option<String>,
    /// `--append-system-prompt` and the files of
    /// `--append-system-prompt-file`, read.
    pub append_system_prompt: Vec<String>,
    /// `--mcp-config`: files or JSON text.
    pub mcp_config: Vec<String>,
    /// `--strict-mcp-config`: only `--mcp-config`'s servers.
    pub strict_mcp_config: bool,
    /// `--settings`: a file (TOML like code.toml, or JSON like Claude
    /// Code's settings.json) or JSON text.
    pub settings: Option<String>,
    /// `--agents`: more agents, as JSON (Claude Code's form).
    pub agents: Option<String>,
    /// `--agent`: run as this agent.
    pub agent: Option<String>,
    /// `--safe-mode`.
    pub safe_mode: bool,
    /// `--trust-untrusted`.
    pub trust_untrusted: bool,
    /// `--ask-timeout`, in seconds.
    pub ask_timeout: Option<u64>,
    /// `--question-timeout`, in seconds.
    pub question_timeout: Option<u64>,
    /// `--unattended`.
    pub unattended: bool,
    /// `--offline`.
    pub offline: bool,
    /// `--plugin-dir`: plugin folders loaded for this session.
    pub plugin_dirs: Vec<PathBuf>,
    /// `--direct-commands`: where the sandbox can't keep commands to
    /// cloak's proxy, let them run anyway.
    pub direct_commands: bool,
    /// `--computer`: computer use, and where (`sandbox`, `browser`,
    /// `desktop`, `off`).
    pub computer: Option<String>,
}

/// A flag's value: JSON text as is, else the file it names.
fn text_or_file(flag: &str, arg: &str) -> Result<(String, Option<PathBuf>), String> {
    let t = arg.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        return Ok((arg.to_string(), None));
    }
    let p = PathBuf::from(crate::tools::expand_home(arg));
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{flag} {arg}: {e}"))?;
    Ok((text, Some(p)))
}

/// Lays `over` on `base`: tables merge, lists add up, values replace.
pub fn merge(base: &mut toml::Table, over: toml::Table) {
    for (k, v) in over {
        match (base.get_mut(&k), v) {
            (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
            (Some(toml::Value::Array(b)), toml::Value::Array(o)) => b.extend(o),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

fn to_toml(flag: &str, key: &str, v: &Value) -> Result<toml::Value, String> {
    toml::Value::try_from(v).map_err(|e| format!("{flag}: `{key}`: {e}"))
}

/// code.toml's keys, also taken from JSON as they are.
const OWN_KEYS: &[&str] = &[
    "provider",
    "effort",
    "mode",
    "direct",
    "providers",
    "sandbox",
    "mcp",
    "tools",
    "agents",
    "statusline",
    "paste_chip_lines",
    "offline",
    "untrusted",
    "ask_timeout",
    "question_timeout",
    "unattended",
];

/// `--settings`: a code.toml-like table, and warnings for what it
/// can't take.
pub fn settings_table(arg: &str) -> Result<(toml::Table, Vec<String>), String> {
    let (text, path) = text_or_file("--settings", arg)?;
    let is_toml = path
        .as_ref()
        .and_then(|p| p.extension())
        .is_some_and(|e| e == "toml");
    if is_toml {
        let t = toml::from_str(&text).map_err(|e| format!("--settings {arg}: {e}"))?;
        return Ok((t, Vec::new()));
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("--settings: not JSON: {e}"))?;
    let Value::Object(map) = v else {
        return Err("--settings: expected a JSON object".into());
    };
    let flag = "--settings";
    let mut t = toml::Table::new();
    let mut warnings = Vec::new();
    for (k, v) in &map {
        match k.as_str() {
            "model" => {
                t.insert(k.clone(), to_toml(flag, k, v)?);
            }
            "permissions" => {
                let Some(p) = v.as_object() else {
                    return Err("--settings: `permissions` must be an object".into());
                };
                let mut rules = toml::Table::new();
                for (pk, pv) in p {
                    match pk.as_str() {
                        "allow" | "ask" | "deny" => {
                            rules.insert(pk.clone(), to_toml(flag, pk, pv)?);
                        }
                        "defaultMode" => match pv.as_str().map(mode_from_claude) {
                            Some(Some(m)) => {
                                t.insert("mode".into(), m.into());
                            }
                            _ => warnings.push(format!(
                                "--settings: `permissions.defaultMode` {pv} has no match here \
                                 (ask, accept-edits, auto, plan): ignored"
                            )),
                        },
                        "additionalDirectories" => warnings.push(
                            "--settings: `permissions.additionalDirectories` is ignored: use \
                             --add-dir"
                                .into(),
                        ),
                        other => {
                            warnings.push(format!("--settings: `permissions.{other}` is ignored"))
                        }
                    }
                }
                t.insert("permissions".into(), rules.into());
            }
            "hooks" => {
                let mut h = toml::Table::new();
                if let toml::Value::Table(x) = to_toml(flag, k, v)? {
                    h = x;
                }
                merge(
                    t.entry("hooks")
                        .or_insert_with(|| toml::Table::new().into())
                        .as_table_mut()
                        .expect("a table"),
                    h,
                );
            }
            "disableAllHooks" => {
                let mut h = toml::Table::new();
                h.insert("disabled".into(), v.as_bool().unwrap_or(false).into());
                merge(
                    t.entry("hooks")
                        .or_insert_with(|| toml::Table::new().into())
                        .as_table_mut()
                        .expect("a table"),
                    h,
                );
            }
            "mcpServers" => {
                let (servers, w) = mcp_servers(v)?;
                warnings.extend(w);
                merge(&mut t, servers);
            }
            k if OWN_KEYS.contains(&k) => {
                t.insert(k.to_string(), to_toml(flag, k, v)?);
            }
            "env" => warnings.push(
                "--settings: `env` is ignored: tools get no environment of yours (keep secrets \
                 with `cloak code secret set NAME`)"
                    .into(),
            ),
            other => warnings.push(format!("--settings: `{other}` is ignored")),
        }
    }
    Ok((t, warnings))
}

/// Claude Code's permission mode names, as cloak's.
fn mode_from_claude(m: &str) -> Option<&'static str> {
    Some(match m {
        "default" | "ask" => "ask",
        "acceptEdits" | "accept-edits" => "accept-edits",
        "plan" => "plan",
        "auto" => "auto",
        _ => return None,
    })
}

/// Claude Code's `mcpServers` object as `[mcp.servers]`. A secret is
/// passed by name only: an `env` value `${NAME}` (or `$NAME`) becomes
/// the vault's secret NAME; other values aren't passed (they'd be
/// secrets in a file). The same reading as `cloak code mcp import`
/// ([`crate::tools::mcp::import::servers`]): programs and URLs.
fn mcp_servers(v: &Value) -> Result<(toml::Table, Vec<String>), String> {
    use crate::tools::mcp::import;
    if !v.is_object() {
        return Err("`mcpServers` must be an object".into());
    }
    let wrapped = serde_json::json!({ "mcpServers": v });
    let (list, warnings) = import::servers(&wrapped, import::Values::Drop);
    let mut servers = toml::Table::new();
    for i in list {
        let text = import::render(&i.name, &i.server);
        let t: toml::Table =
            toml::from_str(&text).map_err(|e| format!("MCP server {}: {e}", i.name))?;
        if let Some(toml::Value::Table(s)) = t
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|s| s.get(&i.name))
        {
            servers.insert(i.name.clone(), toml::Value::Table(s.clone()));
        }
    }
    let mut mcp = toml::Table::new();
    mcp.insert("servers".into(), servers.into());
    let mut out = toml::Table::new();
    out.insert("mcp".into(), mcp.into());
    Ok((out, warnings))
}

/// `--mcp-config`: Claude Code's `{"mcpServers": {...}}` (a file or the
/// text), or code.toml's `[mcp.servers]` in a `.toml` file.
pub fn mcp_table(arg: &str) -> Result<(toml::Table, Vec<String>), String> {
    let (text, path) = text_or_file("--mcp-config", arg)?;
    if path
        .as_ref()
        .and_then(|p| p.extension())
        .is_some_and(|e| e == "toml")
    {
        let t: toml::Table =
            toml::from_str(&text).map_err(|e| format!("--mcp-config {arg}: {e}"))?;
        let mut out = toml::Table::new();
        if let Some(m) = t.get("mcp") {
            out.insert("mcp".into(), m.clone());
        }
        return Ok((out, Vec::new()));
    }
    let v: Value =
        serde_json::from_str(&text).map_err(|e| format!("--mcp-config {arg}: not JSON: {e}"))?;
    let servers = v
        .get("mcpServers")
        .ok_or_else(|| format!("--mcp-config {arg}: expected {{\"mcpServers\": {{...}}}}"))?;
    mcp_servers(servers).map_err(|e| format!("--mcp-config: {e}"))
}

/// The settings: your code.toml with `--settings` and `--mcp-config`
/// laid over it (with `--strict-mcp-config`, only the latter's servers),
/// then the project's file. Returns them and warnings.
/// `user`: your code.toml.
pub fn load_config(user: &Path, cwd: &Path, f: &Flags) -> Result<(Config, Vec<String>), String> {
    let plain = f.settings.is_none() && f.mcp_config.is_empty() && !f.strict_mcp_config;
    let (mut config, mut warnings) = if plain {
        config::load_from(user, cwd)?
    } else {
        let mut warnings = Vec::new();
        let mut table: toml::Table = match config::read_user_file(user)? {
            Some(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", user.display()))?,
            None => toml::Table::new(),
        };
        if let Some(s) = &f.settings {
            let (t, w) = settings_table(s)?;
            warnings.extend(w);
            merge(&mut table, t);
        }
        if f.strict_mcp_config
            && let Some(toml::Value::Table(m)) = table.get_mut("mcp")
        {
            m.remove("servers");
        }
        for m in &f.mcp_config {
            let (t, w) = mcp_table(m)?;
            warnings.extend(w);
            merge(&mut table, t);
        }
        let text = toml::to_string(&table).map_err(|e| e.to_string())?;
        let mut config = config::parse(&text).map_err(|e| format!("--settings: {e}"))?;
        let project = config::project_root(cwd).join(".cloak/code.toml");
        if let Ok(text) = std::fs::read_to_string(&project) {
            warnings.extend(
                config::apply_project(&mut config, &text)
                    .map_err(|e| format!("{}: {e}", project.display()))?,
            );
        }
        (config, warnings)
    };
    config.safe_mode = f.safe_mode;
    if f.trust_untrusted {
        config.untrusted = config::Untrusted::Allow;
    }
    if f.ask_timeout.is_some() {
        config.ask_timeout = f.ask_timeout;
    }
    if f.question_timeout.is_some() {
        config.question_timeout = f.question_timeout;
    }
    if f.unattended {
        config.unattended = true;
    }
    if config.unattended {
        config.untrusted = config::Untrusted::Allow;
    }
    if f.offline {
        config.offline = true;
    }
    if config.offline {
        offline(&mut config);
    }
    if f.safe_mode {
        warnings.push(
            "Safe mode: this project's hooks, commands, skills, agents, MCP servers and \
             instruction files are ignored."
                .into(),
        );
    }
    Ok((config, warnings))
}

/// What `offline` turns off in the settings: the web tools and anything
/// that sends, the sandbox's network, hooks' network. (The provider must
/// be on this machine: [`crate::setup::build`] checks.)
pub fn offline(c: &mut Config) {
    let groups: Vec<String> = match &c.tools.groups {
        Some(g) => g.clone(),
        None => vec!["seal".into(), "memory".into()],
    };
    c.tools.groups = Some(
        groups
            .into_iter()
            .filter(|g| !matches!(g.as_str(), "web" | "send" | "open"))
            .collect(),
    );
    c.sandbox.network = "none".into();
    c.hooks.insert("network".into(), false.into());
}

/// The entries of `--allowed-tools` / `--disallowed-tools`: each value
/// may hold several, split at commas and spaces outside parentheses.
pub fn entries(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for v in values {
        let mut depth = 0;
        let mut cur = String::new();
        for c in v.chars() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            if depth == 0 && (c == ',' || c.is_whitespace()) {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            } else {
                cur.push(c);
            }
        }
        if !cur.trim().is_empty() {
            out.push(cur.trim().to_string());
        }
    }
    out
}

/// Those entries as rules.
pub fn rules(values: &[String]) -> Result<Vec<Rule>, String> {
    entries(values).iter().map(|e| Rule::parse(e)).collect()
}

/// Whether a `--tools` entry (`read`, `Bash`, `web`, `mcp__gh__*`)
/// names the tool `name`: a tool's own name (or Claude Code's) means
/// just that tool, else a kind (`web`, `mcp`, `edit`) or a wildcard.
/// `all`: every tool's name.
fn names(entry: &str, name: &str, kind: Kind, all: &[String]) -> bool {
    let ours = agents_def::tool_name(entry);
    if all.contains(&ours) {
        return ours == name;
    }
    Rule::parse(entry).is_ok_and(|r| r.pattern.is_none() && r.matches(name, kind, ""))
}

impl Flags {
    /// Whether the session keeps the tool `name`: in `--tools` (if
    /// given), not taken away by a pattern-less `--disallowed-tools`.
    /// `all`: every tool's name.
    pub fn keeps(&self, name: &str, tool: &dyn Tool, all: &[String]) -> Result<bool, String> {
        let kind = tool.kind();
        if let Some(list) = &self.tools {
            let entries: Vec<String> = list
                .iter()
                .flat_map(|v| v.split([',', ' ']))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let every = entries.iter().any(|e| e == "default" || e == "*");
            if !every && !entries.iter().any(|e| names(e, name, kind, all)) {
                return Ok(false);
            }
        }
        rules(&self.disallowed_tools)?;
        for e in entries(&self.disallowed_tools) {
            if !e.contains('(') && names(&e, name, kind, all) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The system prompt with `--system-prompt` and the appended text.
    pub fn system(&self, built: String) -> String {
        let mut s = self.system_prompt.clone().unwrap_or(built);
        for a in &self.append_system_prompt {
            if !a.trim().is_empty() {
                s.push_str("\n\n");
                s.push_str(a.trim_end());
            }
        }
        s
    }

    /// The agents of `--agents`.
    pub fn agent_defs(&self) -> Result<Vec<AgentDef>, String> {
        match &self.agents {
            Some(a) => agents_json(a),
            None => Ok(Vec::new()),
        }
    }
}

/// `--agents`: Claude Code's `{"name": {"description", "prompt",
/// "tools", "disallowedTools", "model"}}` (plus cloak's `route` and
/// `mode`), as agent definitions. Text or a file.
pub fn agents_json(arg: &str) -> Result<Vec<AgentDef>, String> {
    let (text, path) = text_or_file("--agents", arg)?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("--agents: not JSON: {e}"))?;
    let Value::Object(map) = v else {
        return Err(
            "--agents: expected {\"name\": {\"description\": ..., \"prompt\": ...}}".into(),
        );
    };
    let source = agents_def::Source::User(path.unwrap_or_else(|| PathBuf::from("--agents")));
    let one_line = |v: &Value| -> String {
        match v {
            Value::String(s) => s.replace(['\n', '\r'], " "),
            Value::Array(a) => format!(
                "[{}]",
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            other => other.to_string(),
        }
    };
    let mut out = Vec::new();
    for (name, d) in map {
        let Some(d) = d.as_object() else {
            return Err(format!("--agents: {name}: expected an object"));
        };
        let mut md = format!("---\nname: {name}\n");
        for k in [
            "description",
            "tools",
            "disallowedTools",
            "model",
            "route",
            "mode",
            "permissionMode",
        ] {
            if let Some(v) = d.get(k) {
                md.push_str(&format!("{k}: {}\n", one_line(v)));
            }
        }
        let prompt = d.get("prompt").and_then(Value::as_str).unwrap_or("");
        md.push_str("---\n");
        md.push_str(prompt);
        let def = agents_def::parse(&md, &name, source.clone());
        if let Some(p) = &def.problem {
            return Err(format!("--agents: {name}: {p}"));
        }
        out.push(def);
    }
    Ok(out)
}

/// Reads `--append-system-prompt-file`s.
pub fn read_prompt_files(files: &[PathBuf]) -> Result<Vec<String>, String> {
    files
        .iter()
        .map(|p| {
            std::fs::read_to_string(p)
                .map_err(|e| format!("--append-system-prompt-file {}: {e}", p.display()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claude_settings_become_code_toml() {
        let (t, w) = settings_table(
            &json!({
                "permissions": {"allow": ["Bash(npm test:*)"], "deny": ["Read(./.env)"],
                                "defaultMode": "acceptEdits"},
                "model": "m1",
                "env": {"X": "1"},
                "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]},
                "mcpServers": {"gh": {"command": "gh-mcp", "env": {"TOKEN": "${GH}", "PLAIN": "x"}}}
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(t["mode"].as_str(), Some("accept-edits"));
        assert_eq!(t["model"].as_str(), Some("m1"));
        assert_eq!(
            t["permissions"]["allow"][0].as_str(),
            Some("Bash(npm test:*)")
        );
        assert_eq!(
            t["mcp"]["servers"]["gh"]["env"]["TOKEN"].as_str(),
            Some("GH")
        );
        assert!(t["mcp"]["servers"]["gh"]["env"].get("PLAIN").is_none());
        assert!(t["hooks"].get("Stop").is_some());
        assert!(w.iter().any(|w| w.contains("`env`")));
        assert!(w.iter().any(|w| w.contains("PLAIN")));
        // It parses as code.toml.
        config::parse(&toml::to_string(&t).unwrap()).unwrap();
    }

    #[test]
    fn merging_adds_lists_and_replaces_values() {
        let mut a: toml::Table =
            toml::from_str("model = \"a\"\n[permissions]\nallow = [\"read\"]\n").unwrap();
        let b: toml::Table =
            toml::from_str("model = \"b\"\n[permissions]\nallow = [\"edit\"]\n").unwrap();
        merge(&mut a, b);
        assert_eq!(a["model"].as_str(), Some("b"));
        assert_eq!(a["permissions"]["allow"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rule_lists_split_outside_parentheses() {
        let r = rules(&["Bash(git log:*) Read, edit(src/*.rs)".into()]).unwrap();
        let s: Vec<String> = r.iter().map(|r| r.to_string()).collect();
        assert_eq!(s, ["shell(git log*)", "read", "edit(src/*.rs)"]);
    }

    #[test]
    fn agents_from_json() {
        let d = agents_json(
            &json!({"reviewer": {"description": "Reviews: carefully", "prompt": "Review it.",
                                 "tools": ["Read", "Grep"], "model": "inherit"}})
            .to_string(),
        )
        .unwrap();
        assert_eq!(d[0].name, "reviewer");
        assert_eq!(d[0].description, "Reviews: carefully");
        assert_eq!(
            d[0].tools.as_deref(),
            Some(&["read".to_string(), "grep".into()][..])
        );
        assert_eq!(d[0].prompt, "Review it.");
        assert!(agents_json("{\"bad name\": {}}").is_err());
    }
}
