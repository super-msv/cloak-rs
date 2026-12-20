//! Providers and models as people read them: "Ollama · qwen3-coder · on
//! this computer", "OpenRouter · needs an API key", "Claude · your claude
//! CLI and subscription". What's ready is checked here, locally only: a
//! loopback connection for servers on this computer, the vault for keys,
//! PATH for the claude CLI. Installed models come from a local server's
//! own list (loopback only); cloud providers offer the configured model,
//! cloak's default, and free text, so no model name is made up here.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::{Config, Kind, ProviderConfig};

/// The claude CLI's `--model` aliases, newest model of each family, and
/// what they're for. A full model id works too (typed in).
pub const CLAUDE_ALIASES: &[(&str, &str)] = &[
    ("opus", "the most capable"),
    ("sonnet", "balanced"),
    ("haiku", "the fastest"),
];

/// Models to offer for the gemini CLI (`gemini --model`), and what they're
/// for. Any other id works too (typed in).
pub const GEMINI_MODELS: &[(&str, &str)] = &[
    ("gemini-3.1-pro-preview", "Pro: for harder work"),
    ("gemini-3.8-flash", "Flash: fast and cheaper"),
];

/// How a provider is called in the UI.
pub fn label(name: &str) -> String {
    match name {
        "ollama" => "Ollama",
        "lmstudio" => "LM Studio",
        "llamacpp" => "llama.cpp",
        "vllm" => "vLLM",
        "openrouter" => "OpenRouter",
        "openai" => "OpenAI",
        "anthropic" => "Anthropic API",
        "bedrock" => "Amazon Bedrock",
        "gemini" => "Gemini API",
        "gemini-cli" => "Gemini",
        "claude-cli" => "Claude",
        "codex-cli" => "Codex",
        "fake" => "Scripted model",
        other => other,
    }
    .to_string()
}

/// A model id as a name: `claude-opus-5-5` is "Claude Opus 5.5", with
/// any date suffix dropped; an alias is "Claude Opus (latest)"; other
/// ids stay as they are.
pub fn friendly_model(id: &str) -> String {
    if let Some((alias, _)) = CLAUDE_ALIASES.iter().find(|(a, _)| *a == id) {
        return format!("Claude {} (latest)", capital(alias));
    }
    let Some(rest) = id.strip_prefix("claude-") else {
        return id.to_string();
    };
    let mut words: Vec<String> = Vec::new();
    let mut version: Vec<&str> = Vec::new();
    for part in rest.split('-') {
        if part.chars().all(|c| c.is_ascii_digit()) {
            if part.len() >= 6 {
                continue; // a date
            }
            version.push(part);
        } else {
            if !version.is_empty() {
                words.push(version.join("."));
                version.clear();
            }
            words.push(capital(part));
        }
    }
    if !version.is_empty() {
        words.push(version.join("."));
    }
    format!("Claude {}", words.join(" "))
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Whether a provider can be used now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Ready; how it's reached ("on this computer").
    Ready(String),
    /// Something to do first, said plainly with the command for it.
    Needs(String),
}

impl State {
    /// The text for the row.
    pub fn text(&self) -> &str {
        match self {
            State::Ready(s) | State::Needs(s) => s,
        }
    }

    /// Whether it's ready.
    pub fn ready(&self) -> bool {
        matches!(self, State::Ready(_))
    }
}

/// `host`, `port` and path of an `http://` address on this computer
/// (none for anything else: only loopback is probed).
pub fn loopback(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(':') => (h, p.parse().ok()?),
        _ => (authority, 80),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    matches!(host, "127.0.0.1" | "localhost" | "::1").then(|| (host.to_string(), port, path))
}

async fn connect(host: &str, port: u16) -> Option<tokio::net::TcpStream> {
    // `localhost` is both loopback addresses (RFC 6761), each tried.
    tokio::time::timeout(
        Duration::from_millis(300),
        cloak_reqwest::connect::tcp(host, port),
    )
    .await
    .ok()?
    .ok()
}

/// A GET on this computer, its JSON body (no proxy: loopback only).
async fn get_json(host: &str, port: u16, path: &str) -> Option<serde_json::Value> {
    let mut s = connect(host, port).await?;
    let req =
        format!("GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nAccept: application/json\r\n\r\n");
    s.write_all(req.as_bytes()).await.ok()?;
    let mut body = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        (&mut s).take(2_000_000).read_to_end(&mut body),
    )
    .await
    .ok()?
    .ok()?;
    let text = String::from_utf8_lossy(&body);
    let (head, json) = text.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.") || !head.split_whitespace().nth(1)?.starts_with('2') {
        return None;
    }
    serde_json::from_str(json).ok()
}

/// How the program is run, for the commands shown (`cloak code`, or
/// `cloak-code`).
pub fn program(self_prefix: &[String]) -> &'static str {
    if self_prefix.is_empty() {
        "cloak-code"
    } else {
        "cloak code"
    }
}

/// Whether a provider is ready, checked on this computer only.
pub async fn state(
    name: &str,
    p: &ProviderConfig,
    secrets: &crate::secrets::Secrets,
    program: &str,
) -> State {
    match p.kind.unwrap_or(Kind::OpenaiCompatible) {
        Kind::ClaudeCli => match crate::claude_cli::find(p.path.as_deref()) {
            Ok(_) => State::Ready("your claude CLI and subscription".into()),
            Err(_) => State::Needs(
                "the claude CLI isn't installed (or set CLOAK_CODE_CLAUDE to where it is)".into(),
            ),
        },
        Kind::CodexCli => match crate::cli_backend::codex::find(p.path.as_deref()) {
            Ok(_) => State::Ready("your codex CLI and ChatGPT sign-in".into()),
            Err(_) => State::Needs(
                "the codex CLI isn't installed (or set CLOAK_CODE_CODEX to where it is)".into(),
            ),
        },
        Kind::GeminiCli => match crate::cli_backend::gemini::find(p.path.as_deref()) {
            Ok(_) => State::Ready("your gemini CLI and Google sign-in".into()),
            Err(_) => State::Needs(
                "the gemini CLI isn't installed (or set CLOAK_CODE_GEMINI to where it is)".into(),
            ),
        },
        Kind::Bedrock => match crate::secrets::aws_credentials(secrets, p.profile.as_deref()) {
            Ok(_) => State::Ready("your AWS credentials".into()),
            Err(_) => State::Needs(format!(
                "needs AWS credentials ({program} login bedrock, or ~/.aws/credentials)"
            )),
        },
        kind => {
            let url = p.base_url.clone().unwrap_or_default();
            if let Some((host, port, _)) = loopback(&url) {
                return if connect(&host, port).await.is_some() {
                    State::Ready("on this computer".into())
                } else {
                    State::Needs(format!(
                        "not running on this computer (nothing at {host}:{port})"
                    ))
                };
            }
            if p.local {
                return State::Ready("on your network".into());
            }
            let needs_key = p.key_env.is_some()
                || matches!(kind, Kind::Openai | Kind::Anthropic | Kind::Gemini)
                || !p
                    .headers
                    .keys()
                    .any(|h| h.eq_ignore_ascii_case("authorization"));
            match secrets.key(name, p.key_env.as_deref()) {
                Ok(Some(_)) => State::Ready("key saved".into()),
                _ if needs_key => {
                    State::Needs(format!("needs an API key ({program} login {name})"))
                }
                _ => State::Ready("cloud".into()),
            }
        }
    }
}

/// The models a local server has (its own list, loopback only): Ollama's
/// `/api/tags`, or an OpenAI-compatible `/v1/models`.
pub async fn installed(name: &str, p: &ProviderConfig) -> Option<Vec<String>> {
    let url = p.base_url.clone()?;
    let (host, port, path) = loopback(&url)?;
    let ollama = name == "ollama" || port == 11434;
    let v = if ollama {
        get_json(&host, port, "/api/tags").await?
    } else {
        get_json(&host, port, &format!("{path}/models")).await?
    };
    let list = if ollama { &v["models"] } else { &v["data"] };
    let key = if ollama { "name" } else { "id" };
    let mut names: Vec<String> = list
        .as_array()?
        .iter()
        .filter_map(|m| m[key].as_str().map(str::to_string))
        .collect();
    names.sort();
    Some(names)
}

/// One model choice: the value (none: the provider's own default), its
/// name, and a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// What `--model` gets (none: nothing, the default).
    pub value: Option<String>,
    /// Shown.
    pub label: String,
    /// Beside it.
    pub note: String,
}

/// The models to offer for a provider (free text comes after these).
pub fn choices(name: &str, p: &ProviderConfig, installed: Option<&[String]>) -> Vec<Choice> {
    let c = |v: Option<&str>, label: &str, note: &str| Choice {
        value: v.map(str::to_string),
        label: label.to_string(),
        note: note.to_string(),
    };
    if p.kind == Some(Kind::ClaudeCli) {
        let mut v = vec![c(None, "default", "whatever your claude CLI uses")];
        for (a, what) in CLAUDE_ALIASES {
            v.push(c(Some(a), a, &format!("{}: {what}", friendly_model(a))));
        }
        if let Some(m) = &p.model
            && !CLAUDE_ALIASES.iter().any(|(a, _)| a == m)
        {
            v.push(c(Some(m), m, "from your settings"));
        }
        return v;
    }
    if p.kind == Some(Kind::GeminiCli) {
        let mut v = vec![c(None, "default", "whatever your gemini CLI uses")];
        for (m, what) in GEMINI_MODELS {
            v.push(c(Some(m), m, what));
        }
        if let Some(m) = &p.model
            && !GEMINI_MODELS.iter().any(|(a, _)| a == m)
        {
            v.push(c(Some(m), m, "from your settings"));
        }
        return v;
    }
    if p.kind == Some(Kind::CodexCli) {
        let mut v = vec![c(None, "default", "whatever your codex CLI uses")];
        if let Some(m) = &p.model {
            v.push(c(Some(m), m, "from your settings"));
        }
        return v;
    }
    let mut v: Vec<Choice> = Vec::new();
    let mut add = |m: &str, note: &str| {
        if !v.iter().any(|x| x.value.as_deref() == Some(m)) {
            v.push(c(Some(m), m, note));
        }
    };
    match installed {
        Some(list) => {
            for m in list {
                add(m, "installed");
            }
            if let Some(m) = &p.model
                && !list.contains(m)
            {
                add(m, "in your settings, but not installed");
            }
        }
        None => {
            if let Some(m) = &p.model {
                add(m, "from your settings");
            }
            if let Some(m) = crate::config::builtin(name).and_then(|b| b.model) {
                add(&m, "cloak's default");
            }
        }
    }
    v
}

/// The rows of `/model`'s first list: (name, label, note).
pub async fn rows(
    config: &Config,
    secrets: &crate::secrets::Secrets,
    program: &str,
) -> Vec<(String, String, State, Option<String>)> {
    let names = config.provider_names();
    let futs = names.iter().map(|n| async move {
        let p = config.provider(n).unwrap_or_default();
        let st = state(n, &p, secrets, program).await;
        (n.clone(), label(n), st, p.model.clone())
    });
    futures_util::future::join_all(futs).await
}

/// The model a CLI agent uses, by name: what it said, else what was
/// asked for, else a note that it's known after the first message.
/// `long`: with the full id too.
pub fn cli_model(c: &dyn crate::cli_backend::Cli, long: bool) -> String {
    match (c.model_in_use(), c.model()) {
        (Some(id), _) => {
            let name = friendly_model(&id);
            if long && name != id {
                format!("{name} ({id})")
            } else {
                name
            }
        }
        (None, Some(m)) => friendly_model(&m),
        (None, None) => format!(
            "{} · model shown after your first message",
            c.spec().product
        ),
    }
}

/// The provider and model, for the banner and /model.
pub fn now_using(app: &crate::setup::App) -> String {
    match &app.cli {
        Some(c) => {
            let m = cli_model(c.as_ref(), true);
            let product = c.spec().product;
            if m.starts_with(&format!("{product} ")) {
                m
            } else {
                format!("{product} · {m}")
            }
        }
        None => format!("{} · {}", label(&app.provider), app.agent.session.model),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(friendly_model("claude-opus-5-5"), "Claude Opus 5.5");
        assert_eq!(
            friendly_model("claude-sonnet-4-5-20250929"),
            "Claude Sonnet 4.5"
        );
        assert_eq!(
            friendly_model("claude-3-7-sonnet-20250219"),
            "Claude 3.7 Sonnet"
        );
        assert_eq!(friendly_model("opus"), "Claude Opus (latest)");
        assert_eq!(friendly_model("qwen3-coder"), "qwen3-coder");
        assert_eq!(label("lmstudio"), "LM Studio");
        assert_eq!(label("my-server"), "my-server");
    }

    #[test]
    fn only_loopback_is_probed() {
        assert_eq!(
            loopback("http://127.0.0.1:11434/v1"),
            Some(("127.0.0.1".into(), 11434, "/v1".into()))
        );
        assert_eq!(
            loopback("http://localhost:8080"),
            Some(("localhost".into(), 8080, String::new()))
        );
        assert_eq!(
            loopback("http://[::1]:1234/v1/"),
            Some(("::1".into(), 1234, "/v1".into()))
        );
        assert_eq!(loopback("http://192.168.1.20:8000/v1"), None);
        assert_eq!(loopback("https://openrouter.ai/api/v1"), None);
    }

    #[test]
    fn model_choices() {
        let cfg = Config::default();
        let claude = cfg.provider("claude-cli").unwrap();
        let v = choices("claude-cli", &claude, None);
        let labels: Vec<&str> = v.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["default", "opus", "sonnet", "haiku"]);
        assert_eq!(v[0].value, None);
        let ollama = cfg.provider("ollama").unwrap();
        let installed = vec!["llama3:8b".to_string(), "qwen3-coder:latest".to_string()];
        let v = choices("ollama", &ollama, Some(&installed));
        let labels: Vec<&str> = v.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(
            labels,
            vec!["llama3:8b", "qwen3-coder:latest", "qwen3-coder"]
        );
        assert_eq!(v[2].note, "in your settings, but not installed");
        // A cloud provider: the configured model and the default, once.
        let or = cfg.provider("openrouter").unwrap();
        assert_eq!(choices("openrouter", &or, None).len(), 1);
    }

    #[tokio::test]
    async fn lists_a_local_servers_models() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.starts_with("GET /v1/models ") {
                    r#"{"data":[{"id":"b-model"},{"id":"a-model"}]}"#
                } else {
                    "{}"
                };
                let _ = s
                    .write_all(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes())
                    .await;
            }
        });
        let p = ProviderConfig {
            kind: Some(Kind::OpenaiCompatible),
            base_url: Some(format!("http://127.0.0.1:{port}/v1")),
            ..ProviderConfig::default()
        };
        assert_eq!(
            installed("lmstudio", &p).await,
            Some(vec!["a-model".into(), "b-model".into()])
        );
        let d = tempfile::tempdir().unwrap();
        let secrets = crate::secrets::Secrets::new(d.path());
        assert_eq!(
            state("lmstudio", &p, &secrets, "cloak-code").await,
            State::Ready("on this computer".into())
        );
        // Nothing listening: a port held (bound, never listening) so that
        // connections are refused and no other test can take it meanwhile.
        let held = tokio::net::TcpSocket::new_v4().unwrap();
        held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = held.local_addr().unwrap().port();
        let p = ProviderConfig {
            base_url: Some(format!("http://127.0.0.1:{dead}/v1")),
            ..p
        };
        assert!(!state("lmstudio", &p, &secrets, "cloak-code").await.ready());
        // A cloud provider without a key says the command that adds one.
        let cfg = Config::default();
        let or = cfg.provider("openrouter").unwrap();
        let st = state("openrouter", &or, &secrets, "cloak code").await;
        assert_eq!(
            st,
            State::Needs("needs an API key (cloak code login openrouter)".into())
        );
    }
}
