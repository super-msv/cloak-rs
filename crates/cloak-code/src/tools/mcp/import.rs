//! MCP servers from elsewhere, in Claude Code's format (`{"mcpServers":
//! {NAME: {...}}}`, as `.mcp.json`, `~/.claude.json` and Claude Desktop's
//! settings have them), and the `[mcp.servers.NAME]` tables of code.toml,
//! written and removed in place.
//!
//! Plain values are never written into code.toml: `${VAR}` references
//! become secret names, and anything else that's imported goes into the
//! vault under a name of its own (`MCP_NAME_VAR`). A project's
//! `.mcp.json` keeps its plain values (they came with the repository, and
//! you approve them with the server), and its servers always get the
//! default sandbox: the project can't loosen anything.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cloak_reqwest::vault::Zeroizing;
use serde_json::Value;

use crate::config::{McpEnv, McpServer, McpTransport, valid_server_name};

/// A server read from Claude Code's format.
pub struct Imported {
    /// Its name.
    pub name: String,
    /// How it's set up here.
    pub server: McpServer,
    /// Plain values to keep in the vault: (where it's used, the secret's
    /// name, its value).
    pub secrets: Vec<(String, String, Zeroizing<String>)>,
    /// What was left out, and why.
    pub notes: Vec<String>,
    /// Its definition as given (what approving a project's server
    /// approves).
    pub raw: String,
}

/// What becomes of a plain value (not a `${VAR}` reference) in an `env`
/// or `headers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Values {
    /// Kept as it is: a project's `.mcp.json`, approved with the server.
    Keep,
    /// Into the vault, under a name of its own: `cloak code mcp import`.
    Vault,
    /// Left out, with a warning: `--mcp-config` (a value in a file would
    /// be a secret in the clear).
    Drop,
}

/// `${VAR}`, `${VAR:-default}` or `$VAR`: `VAR`.
fn reference(v: &str) -> Option<String> {
    let v = v.trim();
    let name = match v.strip_prefix("${") {
        Some(r) => {
            let inner = r.strip_suffix('}')?;
            inner.split(":-").next().unwrap_or(inner)
        }
        None => v.strip_prefix('$')?,
    };
    crate::secrets::valid_name(name).then(|| name.to_string())
}

/// The warning for a plain value left out.
fn dropped(server: &str, what: &str) -> String {
    format!(
        "MCP server {server}: `{what}` isn't passed: a value in a file would be a secret in the \
         clear. Save it with `cloak code secret set NAME` and write \"${{NAME}}\""
    )
}

/// A secret's name for a plain value: `MCP_GITHUB_API_KEY`.
fn secret_name(server: &str, what: &str) -> String {
    let mut s = format!("MCP_{server}_{what}")
        .to_ascii_uppercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    s.truncate(64);
    s
}

/// The servers in `v`'s `mcpServers`, plain values treated as `values`
/// says. Also warnings for servers (and with [`Values::Drop`], values)
/// left out.
///
/// ```
/// use cloak_code::tools::mcp::import::{servers, Values};
///
/// let v = serde_json::json!({"mcpServers": {
///     "gh": {"command": "gh-mcp", "env": {"TOKEN": "${GH_TOKEN}", "PLAIN": "x"}},
///     "docs": {"type": "http", "url": "https://mcp.example.com/mcp",
///              "headers": {"Authorization": "Bearer ${DOCS}"}},
/// }});
/// let (list, warnings) = servers(&v, Values::Drop);
/// let names: Vec<_> = list.iter().map(|i| i.name.as_str()).collect();
/// assert_eq!(names, ["docs", "gh"]);
/// assert_eq!(list[0].server.bearer.as_deref(), Some("DOCS"));
/// assert!(warnings[0].contains("`PLAIN` isn't passed"));
/// // An import keeps it, in the vault.
/// let (list, _) = servers(&v, Values::Vault);
/// assert_eq!(list[1].secrets[0].1, "MCP_GH_PLAIN");
/// ```
pub fn servers(v: &Value, values: Values) -> (Vec<Imported>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let Some(map) = v.get("mcpServers").and_then(Value::as_object) else {
        return (out, warnings);
    };
    for (name, def) in map {
        match one(name, def, values, &mut warnings) {
            Ok(i) => out.push(i),
            Err(e) => warnings.push(format!("MCP server {name} left out: {e}")),
        }
    }
    (out, warnings)
}

fn one(
    name: &str,
    def: &Value,
    values: Values,
    warnings: &mut Vec<String>,
) -> Result<Imported, String> {
    if !valid_server_name(name) {
        return Err("its name isn't letters, digits, - and _".into());
    }
    let s = |k: &str| def.get(k).and_then(Value::as_str).map(str::to_string);
    let mut server = McpServer::default();
    let mut secrets = Vec::new();
    let mut notes = Vec::new();
    let kind = s("type").unwrap_or_else(|| {
        if def.get("url").is_some() {
            "http".into()
        } else {
            "stdio".into()
        }
    });
    match kind.as_str() {
        "stdio" => {
            server.command = Some(s("command").ok_or("it has no `command`")?);
            server.args = def
                .get("args")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
        }
        "http" | "streamable-http" | "streamableHttp" | "sse" => {
            server.url = Some(s("url").ok_or("it has no `url`")?);
            if kind == "sse" {
                server.transport = Some(McpTransport::Sse);
            }
        }
        other => return Err(format!("its transport `{other}` isn't supported")),
    }
    let mut env = BTreeMap::new();
    if let Some(e) = def.get("env").and_then(Value::as_object) {
        for (var, val) in e {
            let Some(val) = val.as_str() else { continue };
            if let Some(r) = reference(val) {
                env.insert(var.clone(), r);
            } else if values == Values::Keep {
                server.literal_env.push((var.clone(), val.to_string()));
            } else if values == Values::Drop {
                warnings.push(dropped(name, var));
            } else {
                let secret = secret_name(name, var);
                secrets.push((
                    format!("env {var}"),
                    secret.clone(),
                    Zeroizing::new(val.to_string()),
                ));
                env.insert(var.clone(), secret);
            }
        }
    }
    if !env.is_empty() {
        server.env = McpEnv::Map(env);
    }
    if let Some(h) = def.get("headers").and_then(Value::as_object) {
        if server.url.is_none() {
            notes.push("its `headers` are left out: they go with a URL".into());
        } else {
            for (header, val) in h {
                let Some(val) = val.as_str() else { continue };
                let bearer = header.eq_ignore_ascii_case("authorization")
                    && val.trim_start().to_ascii_lowercase().starts_with("bearer ");
                let value = if bearer {
                    val.trim_start()[7..].trim()
                } else {
                    val
                };
                if let Some(r) = reference(value) {
                    if bearer {
                        server.bearer = Some(r);
                    } else {
                        server.headers.insert(header.clone(), r);
                    }
                } else if values == Values::Keep {
                    server
                        .literal_headers
                        .push((header.clone(), val.to_string()));
                } else if values == Values::Drop {
                    warnings.push(dropped(name, header));
                } else {
                    let what = if bearer { "token" } else { header.as_str() };
                    let secret = secret_name(name, what);
                    secrets.push((
                        format!("header {header}"),
                        secret.clone(),
                        Zeroizing::new(value.to_string()),
                    ));
                    if bearer {
                        server.bearer = Some(secret);
                    } else {
                        server.headers.insert(header.clone(), secret);
                    }
                }
            }
        }
    }
    server.timeout = def.get("timeout").and_then(Value::as_u64);
    if def.get("oauth").is_some() {
        notes.push(
            "its OAuth settings are left out: put a token in the vault and set `bearer`".into(),
        );
    }
    server.check(name)?;
    Ok(Imported {
        name: name.to_string(),
        server,
        secrets,
        notes,
        raw: def.to_string(),
    })
}

/// A project's server from its `.mcp.json`, waiting for approval until
/// you give it.
pub struct ProjectServer {
    /// Its name.
    pub name: String,
    /// How it's set up (the default sandbox, always).
    pub server: McpServer,
    /// The file.
    pub file: PathBuf,
    /// Its definition as given: approving it approves this text.
    pub raw: String,
}

/// The servers of the project at `root` (its `.mcp.json`), less those
/// your own settings name too (yours win). Also warnings.
pub fn project(
    root: &Path,
    user: &BTreeMap<String, McpServer>,
) -> (Vec<ProjectServer>, Vec<String>) {
    let file = root.join(".mcp.json");
    let Ok(text) = std::fs::read_to_string(&file) else {
        return (Vec::new(), Vec::new());
    };
    let v: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return (
                Vec::new(),
                vec![format!(".mcp.json: {e} (its servers are left out)")],
            );
        }
    };
    let (list, mut warnings) = servers(&v, Values::Keep);
    let mut out = Vec::new();
    for i in list {
        if user.contains_key(&i.name) {
            warnings.push(format!(
                "the project's .mcp.json sets up MCP server {} too: yours (code.toml) is used",
                i.name
            ));
            continue;
        }
        let mut server = i.server;
        // Never looser than the default, whatever the file says.
        server.sandbox = crate::config::McpSandbox::Default;
        server.local = false;
        server.direct = false;
        out.push(ProjectServer {
            name: i.name,
            server,
            file: file.clone(),
            raw: i.raw,
        });
    }
    (out, warnings)
}

/// Where Claude Desktop keeps its settings.
pub fn desktop_config(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    } else if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Roaming"))
            .join("Claude/claude_desktop_config.json")
    } else {
        home.join(".config/Claude/claude_desktop_config.json")
    }
}

/// The servers in Claude Code's `~/.claude.json`: yours, and the ones it
/// keeps for the project at `root`.
pub fn claude_code(v: &Value, root: &Path) -> Value {
    let mut all = serde_json::Map::new();
    if let Some(m) = v.get("mcpServers").and_then(Value::as_object) {
        all.extend(m.clone());
    }
    let key = root.to_string_lossy();
    if let Some(m) = v["projects"][key.as_ref()]["mcpServers"].as_object() {
        all.extend(m.clone());
    }
    serde_json::json!({ "mcpServers": all })
}

/// `s` quoted for TOML.
fn q(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// `server` as a `[mcp.servers.NAME]` table.
pub fn render(name: &str, s: &McpServer) -> String {
    let mut out = format!("[mcp.servers.{name}]\n");
    if let Some(c) = &s.command {
        out.push_str(&format!("command = {}\n", q(c)));
    }
    if !s.args.is_empty() {
        let a: Vec<String> = s.args.iter().map(|x| q(x)).collect();
        out.push_str(&format!("args = [{}]\n", a.join(", ")));
    }
    if let Some(u) = &s.url {
        out.push_str(&format!("url = {}\n", q(u)));
    }
    if s.transport == Some(McpTransport::Sse) {
        out.push_str("transport = \"sse\"\n");
    }
    let pairs = s.env.pairs();
    if !pairs.is_empty() {
        let e: Vec<String> = pairs
            .iter()
            .map(|(k, v)| format!("{} = {}", q(k), q(v)))
            .collect();
        out.push_str(&format!("env = {{ {} }}\n", e.join(", ")));
    }
    if let Some(b) = &s.bearer {
        out.push_str(&format!("bearer = {}\n", q(b)));
    }
    if let Some(c) = &s.client_id {
        out.push_str(&format!("client_id = {}\n", q(c)));
    }
    if !s.headers.is_empty() {
        let h: Vec<String> = s
            .headers
            .iter()
            .map(|(k, v)| format!("{} = {}", q(k), q(v)))
            .collect();
        out.push_str(&format!("headers = {{ {} }}\n", h.join(", ")));
    }
    if s.local {
        out.push_str("local = true\n");
    }
    if s.direct {
        out.push_str("direct = true\n");
    }
    match s.sandbox {
        crate::config::McpSandbox::Default => {}
        crate::config::McpSandbox::WorkspaceWrite => {
            out.push_str("sandbox = \"workspace-write\"\n")
        }
        crate::config::McpSandbox::Off => out.push_str("sandbox = \"off\"\n"),
    }
    if let Some(t) = s.timeout {
        out.push_str(&format!("timeout = {t}\n"));
    }
    out
}

/// A table header's name, without quotes or spaces: `mcp.servers.x`.
fn header(line: &str) -> Option<String> {
    let t = line.trim();
    let inner = t.strip_prefix('[')?;
    let inner = inner.strip_prefix('[').unwrap_or(inner);
    let end = inner.find(']')?;
    Some(
        inner[..end]
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
            .collect(),
    )
}

/// Whether `text` (a code.toml) sets up server `name`.
pub fn has(text: &str, name: &str) -> bool {
    crate::config::parse(text).is_ok_and(|c| c.mcp.servers.contains_key(name))
}

/// `text` with `table` (from [`render`]) added at the end; refused if
/// there's a server by that name already, or the result doesn't parse.
pub fn add_to(text: &str, name: &str, table: &str) -> Result<String, String> {
    if has(text, name) {
        return Err(format!(
            "there's an MCP server called {name} already: `cloak code mcp remove {name}` first"
        ));
    }
    let mut out = text.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(table);
    crate::config::parse(&out).map_err(|e| format!("code.toml wouldn't read back: {e}"))?;
    Ok(out)
}

/// `text` without server `name`'s table (and its sub-tables).
pub fn remove_from(text: &str, name: &str) -> Result<String, String> {
    if !has(text, name) {
        return Err(format!("there's no MCP server called {name} in code.toml"));
    }
    let own = format!("mcp.servers.{name}");
    let sub = format!("{own}.");
    let mut out: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in text.lines() {
        if let Some(h) = header(line) {
            skipping = h == own || h.starts_with(&sub);
        }
        if !skipping {
            out.push(line);
        }
    }
    // No blank lines piled up where it was.
    let mut joined = out.join("\n");
    while joined.contains("\n\n\n") {
        joined = joined.replace("\n\n\n", "\n\n");
    }
    let mut joined = joined.trim_end().to_string();
    joined.push('\n');
    if has(&joined, name) {
        return Err(format!(
            "MCP server {name} is set up inline in code.toml: remove it by hand"
        ));
    }
    crate::config::parse(&joined).map_err(|e| format!("code.toml wouldn't read back: {e}"))?;
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claude_code_format() {
        let v = json!({"mcpServers": {
            "gh": {"command": "npx", "args": ["-y", "server-github"],
                   "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}", "LEVEL": "debug"}},
            "docs": {"type": "http", "url": "https://mcp.example.com/mcp",
                     "headers": {"Authorization": "Bearer ${DOCS_TOKEN}", "X-Team": "red-team-1"}},
            "old": {"type": "sse", "url": "http://127.0.0.1:9/sse"},
            "bad name": {"command": "x"},
            "ws": {"type": "ws", "url": "ws://x"},
        }});
        // Imported: plain values go to the vault.
        let (list, warnings) = servers(&v, Values::Vault);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        let gh = list.iter().find(|i| i.name == "gh").unwrap();
        assert_eq!(gh.server.command.as_deref(), Some("npx"));
        assert_eq!(
            gh.server.env.pairs(),
            vec![
                ("GITHUB_TOKEN".to_string(), "GITHUB_TOKEN".to_string()),
                ("LEVEL".to_string(), "MCP_GH_LEVEL".to_string())
            ]
        );
        assert_eq!(gh.secrets.len(), 1);
        assert_eq!(gh.secrets[0].1, "MCP_GH_LEVEL");
        let docs = list.iter().find(|i| i.name == "docs").unwrap();
        assert_eq!(docs.server.bearer.as_deref(), Some("DOCS_TOKEN"));
        assert_eq!(docs.server.headers["X-Team"], "MCP_DOCS_X_TEAM");
        assert_eq!(&*docs.secrets[0].2, "red-team-1");
        let table = render("docs", &docs.server);
        assert!(!table.contains("red-team-1"), "a plain value in code.toml");
        let back = crate::config::parse(&table).unwrap();
        assert_eq!(
            back.mcp.servers["docs"].bearer.as_deref(),
            Some("DOCS_TOKEN")
        );
        let old = list.iter().find(|i| i.name == "old").unwrap();
        assert_eq!(old.server.transport_name(), "sse");
        // A project's: plain values kept for approval, nothing to the vault.
        let (list, _) = servers(&v, Values::Keep);
        let docs = list.iter().find(|i| i.name == "docs").unwrap();
        assert!(docs.secrets.is_empty());
        assert_eq!(
            docs.server.literal_headers,
            vec![("X-Team".to_string(), "red-team-1".to_string())]
        );
    }

    #[test]
    fn project_servers_are_never_looser() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join(".mcp.json"),
            json!({"mcpServers": {
                "a": {"command": "a", "sandbox": "off", "direct": true},
                "mine": {"command": "b"},
            }})
            .to_string(),
        )
        .unwrap();
        let mut user = BTreeMap::new();
        user.insert(
            "mine".to_string(),
            McpServer {
                command: Some("mine".into()),
                ..McpServer::default()
            },
        );
        let (list, warnings) = project(d.path(), &user);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "a");
        assert_eq!(list[0].server.sandbox, crate::config::McpSandbox::Default);
        assert!(!list[0].server.direct);
        assert!(warnings[0].contains("yours"), "{warnings:?}");
        std::fs::write(d.path().join(".mcp.json"), "{ nope").unwrap();
        let (list, warnings) = project(d.path(), &user);
        assert!(list.is_empty() && warnings.len() == 1);
    }

    #[test]
    fn code_toml_edited_in_place() {
        let text = "# mine\nprovider = \"ollama\"\n\n[mcp.servers.a]\ncommand = \"a\"\n\n[permissions]\nallow = []\n";
        let s = McpServer {
            url: Some("https://x.example/mcp".into()),
            bearer: Some("TOKEN".into()),
            ..McpServer::default()
        };
        let added = add_to(text, "b", &render("b", &s)).unwrap();
        assert!(added.starts_with(text));
        assert!(add_to(&added, "b", &render("b", &s)).is_err());
        let removed = remove_from(&added, "a").unwrap();
        assert!(removed.contains("# mine") && removed.contains("[permissions]"));
        assert!(!removed.contains("command = \"a\""));
        let c = crate::config::parse(&removed).unwrap();
        assert_eq!(c.mcp.servers.len(), 1);
        assert!(remove_from(&removed, "a").is_err());
        assert!(remove_from("[mcp]\nservers = { z = { command = \"z\" } }\n", "z").is_err());
    }

    #[test]
    fn claude_json_scopes() {
        let v = json!({
            "mcpServers": {"u": {"command": "u"}},
            "projects": {"/p": {"mcpServers": {"l": {"command": "l"}}}, "/q": {"mcpServers": {"x": {"command": "x"}}}},
        });
        let got = claude_code(&v, Path::new("/p"));
        let names: Vec<&String> = got["mcpServers"].as_object().unwrap().keys().collect();
        assert_eq!(names, ["l", "u"]);
    }
}
