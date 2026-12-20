//! `cloak code mcp add|list|get|remove|import`: your MCP servers in
//! code.toml, edited in place (comments and the rest kept). Nothing here
//! connects to a server: `list` and `get` read the settings only.
//!
//! `import` reads Claude Code's (`~/.claude.json`, the project's
//! `.mcp.json`) or Claude Desktop's settings, or a file in that format,
//! shows what it would add, and adds it once you say yes. Plain values in
//! them (tokens in `env` or `headers`) go into the vault, and code.toml
//! gets their names only.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::config::{self, McpEnv, McpSandbox, McpServer, McpTransport};
use crate::secrets::Secrets;
use crate::slash::Trust;
use crate::tools::mcp::import::{self, Imported};

/// What `add` was given.
#[derive(Clone, Debug, Default)]
pub struct AddArgs {
    /// The server's name.
    pub name: String,
    /// A URL, or the program and its arguments.
    pub target: Vec<String>,
    /// `http` or `sse` (with a URL).
    pub transport: Option<String>,
    /// `VAR=SECRET`.
    pub env: Vec<String>,
    /// `HEADER=SECRET`.
    pub headers: Vec<String>,
    /// A secret sent as a bearer token.
    pub bearer: Option<String>,
    /// On the local network.
    pub local: bool,
    /// Not through the VPN or Tor.
    pub direct: bool,
    /// `default`, `workspace-write`, `off`.
    pub sandbox: Option<String>,
    /// Seconds a call may take.
    pub timeout: Option<u64>,
}

fn pairs(list: &[String], what: &str) -> Result<Vec<(String, String)>, String> {
    list.iter()
        .map(|p| {
            let (k, v) = p
                .split_once('=')
                .ok_or_else(|| format!("{what} `{p}`: expected NAME=SECRET"))?;
            if !crate::secrets::valid_name(v) {
                return Err(format!(
                    "{what} {k}: the value is a secret's name (letters, digits and _), never the \
                     value itself: save it with `cloak code secret set NAME`"
                ));
            }
            Ok((k.to_string(), v.to_string()))
        })
        .collect()
}

/// The server `add` describes.
pub fn server_from(a: &AddArgs) -> Result<McpServer, String> {
    let mut s = McpServer {
        timeout: a.timeout,
        ..McpServer::default()
    };
    let first = a.target.first().ok_or(
        "give a URL (`mcp add NAME https://...`) or a program (`mcp add NAME -- COMMAND ARGS`)",
    )?;
    if first.starts_with("http://") || first.starts_with("https://") {
        if a.target.len() > 1 {
            return Err("a URL takes no arguments".into());
        }
        s.url = Some(first.clone());
        s.transport = match a.transport.as_deref() {
            None | Some("http") => None,
            Some("sse") => Some(McpTransport::Sse),
            Some(t) => return Err(format!("--transport {t}: expected http or sse")),
        };
    } else {
        if a.transport.as_deref().is_some_and(|t| t != "stdio") {
            return Err("--transport http and sse need a URL".into());
        }
        s.command = Some(first.clone());
        s.args = a.target[1..].to_vec();
    }
    if !a.env.is_empty() {
        s.env = McpEnv::Map(pairs(&a.env, "--env")?.into_iter().collect());
    }
    s.headers = pairs(&a.headers, "--header")?.into_iter().collect();
    if let Some(b) = &a.bearer {
        if !crate::secrets::valid_name(b) {
            return Err(
                "--bearer is a secret's name, never the token: save it with `cloak code secret \
                 set NAME`"
                    .into(),
            );
        }
        s.bearer = Some(b.clone());
    }
    s.local = a.local;
    s.direct = a.direct;
    s.sandbox = match a.sandbox.as_deref() {
        None | Some("default") => McpSandbox::Default,
        Some("workspace-write") => McpSandbox::WorkspaceWrite,
        Some("off") => McpSandbox::Off,
        Some(x) => {
            return Err(format!(
                "--sandbox {x}: expected default, workspace-write or off"
            ));
        }
    };
    s.check(&a.name)?;
    Ok(s)
}

/// Your code.toml, from the vault.
fn read(path: &Path) -> Result<String, String> {
    Ok(crate::config::read_user_file(path)?.unwrap_or_default())
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    crate::config::write_user_file(path, text)
}

/// Adds a server to the code.toml at `path`. Returns what to say.
pub fn add(path: &Path, a: &AddArgs, secrets: &Secrets) -> Result<String, String> {
    let s = server_from(a)?;
    let text = read(path)?;
    write(
        path,
        &import::add_to(&text, &a.name, &import::render(&a.name, &s))?,
    )?;
    let mut out = format!("Added MCP server {} to {}.", a.name, path.display());
    let have = secrets.names();
    let mut missing: Vec<String> = s
        .env
        .pairs()
        .into_iter()
        .map(|(_, v)| v)
        .chain(s.headers.values().cloned())
        .chain(s.bearer.clone())
        .filter(|n| !have.contains(n))
        .collect();
    missing.dedup();
    for m in missing {
        out.push_str(&format!(
            "\nThe vault has no secret {m} yet: `cloak code secret set {m}`."
        ));
    }
    if s.sandbox == McpSandbox::Off {
        out.push_str("\nIt runs without a sandbox: it can read and change your files.");
    }
    if s.direct {
        out.push_str(
            "\nIt's reached directly, not through the VPN or Tor: it sees your IP address.",
        );
    }
    Ok(out)
}

/// Removes a server from the code.toml at `path`.
pub fn remove(path: &Path, name: &str) -> Result<String, String> {
    let text = read(path)?;
    write(path, &import::remove_from(&text, name)?)?;
    Ok(format!(
        "Removed MCP server {name} from {}.",
        path.display()
    ))
}

fn describe(s: &McpServer) -> String {
    let what = match (&s.url, &s.command) {
        (Some(u), _) => u.clone(),
        (None, Some(c)) => std::iter::once(c.clone())
            .chain(s.args.iter().cloned())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    };
    format!("{} ({})", what, s.transport_name())
}

/// Your servers and the project's (`.mcp.json`, with whether you
/// approved each).
pub fn list(path: &Path, root: &Path, trust: &Trust) -> Result<String, String> {
    let c = config::parse(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, s) in &c.mcp.servers {
        out.push(format!("{n}: {}", describe(s)));
    }
    let (project, warnings) = import::project(root, &c.mcp.servers);
    for p in &project {
        let key = PathBuf::from(format!("{}#{}", p.file.display(), p.name));
        let state = if trust.trusted(&key, &p.raw) {
            "approved"
        } else {
            "waiting for approval"
        };
        out.push(format!(
            "{}: {} · .mcp.json, {state}",
            p.name,
            describe(&p.server)
        ));
    }
    out.extend(warnings);
    if out.is_empty() {
        out.push(
            "No MCP servers. Add one with `cloak code mcp add NAME -- COMMAND ARGS` or `cloak \
             code mcp add NAME URL`."
                .into(),
        );
    }
    Ok(out.join("\n"))
}

/// One of your servers, as code.toml has it.
pub fn get(path: &Path, name: &str) -> Result<String, String> {
    let c = config::parse(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))?;
    let s = c
        .mcp
        .servers
        .get(name)
        .ok_or_else(|| format!("there's no MCP server called {name} in code.toml"))?;
    Ok(import::render(name, s).trim_end().to_string())
}

/// Where `import --from` reads, and what it finds there.
pub fn source(from: &str, home: &Path, root: &Path) -> Result<(PathBuf, Value), String> {
    let path = match from {
        "claude-code" => home.join(".claude.json"),
        "claude-desktop" => import::desktop_config(home),
        "project" => root.join(".mcp.json"),
        p => PathBuf::from(p),
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let v = if from == "claude-code" {
        // Yours, the project's own (in ~/.claude.json), and .mcp.json.
        let mut v = import::claude_code(&v, root);
        if let Ok(t) = std::fs::read_to_string(root.join(".mcp.json"))
            && let Ok(p) = serde_json::from_str::<Value>(&t)
            && let (Some(all), Some(more)) =
                (v["mcpServers"].as_object_mut(), p["mcpServers"].as_object())
        {
            for (k, x) in more {
                all.entry(k.clone()).or_insert(x.clone());
            }
        }
        v
    } else {
        v
    };
    Ok((path, v))
}

/// What `import` would do: the servers to add (those named, or all; less
/// the ones code.toml has), and the preview to show.
pub fn plan(v: &Value, text: &str, only: &[String]) -> (Vec<Imported>, String) {
    let (list, warnings) = import::servers(v, import::Values::Vault);
    let mut out = Vec::new();
    let mut lines = Vec::new();
    for i in list {
        if !only.is_empty() && !only.contains(&i.name) {
            continue;
        }
        if import::has(text, &i.name) {
            lines.push(format!("# {}: in code.toml already, skipped", i.name));
            continue;
        }
        lines.push(import::render(&i.name, &i.server).trim_end().to_string());
        for (place, secret, _) in &i.secrets {
            lines.push(format!(
                "#   {place}: its value goes into the vault as {secret}"
            ));
        }
        for n in &i.notes {
            lines.push(format!("#   {n}"));
        }
        lines.push(String::new());
        out.push(i);
    }
    for w in warnings {
        lines.push(format!("# {w}"));
    }
    (out, lines.join("\n").trim_end().to_string())
}

/// Adds what [`plan`] found: secrets into the vault, tables into code.toml.
pub fn apply(path: &Path, list: &[Imported], secrets: &Secrets) -> Result<String, String> {
    let mut text = read(path)?;
    for i in list {
        text = import::add_to(&text, &i.name, &import::render(&i.name, &i.server))?;
    }
    for i in list {
        for (_, name, value) in &i.secrets {
            secrets.set(name, value)?;
        }
    }
    write(path, &text)?;
    let names: Vec<&str> = list.iter().map(|i| i.name.as_str()).collect();
    Ok(format!(
        "Imported {} into {}. Their programs run sandboxed, their URLs through the VPN or Tor.",
        names.join(", "),
        path.display()
    ))
}

/// `import`, asking before it changes anything (unless `yes`).
pub fn import_cmd(
    path: &Path,
    from: &str,
    names: &[String],
    yes: bool,
    secrets: &Secrets,
) -> Result<String, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME isn't set")?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = config::project_root(&cwd);
    let (src, v) = source(from, &home, &root)?;
    let (list, preview) = plan(&v, &read(path)?, names);
    if list.is_empty() {
        return Ok(if preview.is_empty() {
            format!("No MCP servers to import from {}.", src.display())
        } else {
            format!("{preview}\nNothing to import from {}.", src.display())
        });
    }
    println!(
        "From {}, this would be added to {}:\n\n{preview}\n",
        src.display(),
        path.display()
    );
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err("not imported: add --yes to import without being asked".into());
        }
        print!("Import? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        if !matches!(line.trim(), "y" | "Y" | "yes") {
            return Ok("Nothing imported.".into());
        }
    }
    apply(path, &list, secrets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(name: &str, target: &[&str]) -> AddArgs {
        AddArgs {
            name: name.into(),
            target: target.iter().map(|s| s.to_string()).collect(),
            ..AddArgs::default()
        }
    }

    #[test]
    fn add_get_list_remove() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("code.toml");
        std::fs::write(&path, "# my settings\nprovider = \"ollama\"\n").unwrap();
        let secrets = Secrets::new(&d.path().join("vault"));
        let mut a = args("gh", &["github-mcp-server", "stdio"]);
        a.env = vec!["GITHUB_PERSONAL_ACCESS_TOKEN=GITHUB_TOKEN".into()];
        let said = add(&path, &a, &secrets).unwrap();
        assert!(said.contains("secret set GITHUB_TOKEN"), "{said}");
        let mut a = args("docs", &["https://mcp.example.com/mcp"]);
        a.bearer = Some("DOCS".into());
        add(&path, &a, &secrets).unwrap();
        assert!(add(&path, &a, &secrets).is_err(), "twice");
        // Encrypted now, the plain copy taken in.
        assert!(cloak_reqwest::vault::is_sealed(
            &std::fs::read(&path).unwrap()
        ));
        let text = read(&path).unwrap();
        assert!(text.starts_with("# my settings\n"));
        assert!(get(&path, "docs").unwrap().contains("bearer = \"DOCS\""));
        let trust = Trust::named(None, "t");
        let l = list(&path, d.path(), &trust).unwrap();
        assert!(l.contains("gh: github-mcp-server stdio (stdio)"), "{l}");
        assert!(
            l.contains("docs: https://mcp.example.com/mcp (http)"),
            "{l}"
        );
        remove(&path, "gh").unwrap();
        assert!(get(&path, "gh").is_err());
        // Values are refused where names go.
        let mut a = args("x", &["https://x.example"]);
        a.bearer = Some("ghp_abc-123.xyz".into());
        assert!(server_from(&a).is_err());
        a.bearer = None;
        a.headers = vec!["X-Key=sk-live/abc".into()];
        assert!(server_from(&a).is_err());
        assert!(server_from(&args("x", &[])).is_err());
        let mut a = args("x", &["prog"]);
        a.transport = Some("sse".into());
        assert!(server_from(&a).is_err());
    }

    #[test]
    fn import_moves_values_into_the_vault() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("code.toml");
        std::fs::write(&path, "[mcp.servers.have]\ncommand = \"h\"\n").unwrap();
        let secrets = Secrets::new(&d.path().join("vault"));
        let v = json!({"mcpServers": {
            "have": {"command": "h2"},
            "api": {"type": "http", "url": "https://api.example/mcp",
                    "headers": {"Authorization": "Bearer tok-SECRET-123"}},
        }});
        let (list, preview) = plan(&v, &read(&path).unwrap(), &[]);
        assert_eq!(list.len(), 1);
        assert!(preview.contains("have: in code.toml already"));
        assert!(preview.contains("goes into the vault as MCP_API_TOKEN"));
        assert!(!preview.contains("tok-SECRET-123"), "{preview}");
        apply(&path, &list, &secrets).unwrap();
        let text = read(&path).unwrap();
        assert!(!text.contains("tok-SECRET-123"));
        assert!(text.contains("bearer = \"MCP_API_TOKEN\""));
        assert_eq!(
            secrets
                .get("MCP_API_TOKEN")
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("tok-SECRET-123")
        );
        let (only, _) = plan(&v, "", &["api".into()]);
        assert_eq!(only.len(), 1);
    }
}
