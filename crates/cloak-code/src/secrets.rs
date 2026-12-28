//! API keys and secrets, in cloak's vault (encrypted, the key in the
//! system keychain): `code/keys/PROVIDER` and `code/secrets/NAME` in the
//! settings folder. Never in plaintext config.
//!
//! Secrets are used by reference: the model knows only their names and
//! writes `$CLOAK_SECRET_NAME` in a command; the tool host puts the value in
//! that one command's environment ([`Secrets::inject`]), and every known
//! value is scrubbed from every tool result before the model sees it
//! ([`Scrubber`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cloak_reqwest::vault::{self, Zeroizing};

use crate::model::sigv4::Credentials;

/// The vault folder for cloak-code: `code/` in the settings folder.
pub fn default_dir() -> Option<PathBuf> {
    cloak_reqwest::envfile::config_dir().map(|d| d.join("code"))
}

/// Whether a secret's name is acceptable: letters, digits, `_`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The keys and secrets in one folder.
pub struct Secrets {
    dir: PathBuf,
    /// Values read so far (also what gets scrubbed).
    cache: Mutex<BTreeMap<String, Zeroizing<String>>>,
    /// The commands each secret was put in this session (`/secrets`).
    used: Mutex<BTreeMap<String, Vec<String>>>,
}

impl Secrets {
    /// The store in `dir` (`code/` of the settings folder, or a test
    /// folder).
    pub fn new(dir: &Path) -> Arc<Secrets> {
        Arc::new(Secrets {
            dir: dir.to_path_buf(),
            cache: Mutex::new(BTreeMap::new()),
            used: Mutex::default(),
        })
    }

    fn key_path(&self, provider: &str) -> PathBuf {
        self.dir.join("keys").join(provider)
    }

    fn secret_path(&self, name: &str) -> PathBuf {
        self.dir.join("secrets").join(name)
    }

    /// Saves a provider's API key.
    pub fn set_key(&self, provider: &str, key: &str) -> Result<(), String> {
        if !valid_name(provider) {
            return Err(format!("`{provider}` isn't a provider name"));
        }
        let path = self.key_path(provider);
        vault::write(&path, key.trim().as_bytes()).map_err(|e| format!("saving the key: {e}"))?;
        self.cache.lock().unwrap().insert(
            format!("key:{provider}"),
            Zeroizing::new(key.trim().to_string()),
        );
        Ok(())
    }

    /// A provider's API key: from the vault, else `env_var` if set.
    pub fn key(
        &self,
        provider: &str,
        env_var: Option<&str>,
    ) -> Result<Option<Zeroizing<String>>, String> {
        let id = format!("key:{provider}");
        if let Some(k) = self.cache.lock().unwrap().get(&id) {
            return Ok(Some(k.clone()));
        }
        let path = self.key_path(provider);
        let value = match vault::read_to_string(&path) {
            Ok(v) => Some(Zeroizing::new(v.trim().to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => env_var
                .and_then(|v| std::env::var(v).ok())
                .filter(|v| !v.is_empty())
                .map(Zeroizing::new),
            Err(e) => return Err(format!("reading the key for {provider}: {e}")),
        };
        if let Some(v) = &value {
            self.cache.lock().unwrap().insert(id, v.clone());
        }
        Ok(value)
    }

    /// Removes a provider's key. Whether there was one.
    pub fn remove_key(&self, provider: &str) -> bool {
        self.cache
            .lock()
            .unwrap()
            .remove(&format!("key:{provider}"));
        std::fs::remove_file(self.key_path(provider)).is_ok()
    }

    /// Saves a secret for commands.
    pub fn set(&self, name: &str, value: &str) -> Result<(), String> {
        if !valid_name(name) {
            return Err(format!(
                "`{name}` can't be a secret's name: use letters, digits and _"
            ));
        }
        vault::write(&self.secret_path(name), value.as_bytes())
            .map_err(|e| format!("saving the secret: {e}"))?;
        self.cache
            .lock()
            .unwrap()
            .insert(format!("secret:{name}"), Zeroizing::new(value.to_string()));
        Ok(())
    }

    /// Removes a secret. Whether there was one.
    pub fn remove(&self, name: &str) -> bool {
        self.cache.lock().unwrap().remove(&format!("secret:{name}"));
        std::fs::remove_file(self.secret_path(name)).is_ok()
    }

    fn sign_in_path(&self, server: &str) -> Option<PathBuf> {
        crate::config::valid_server_name(server).then(|| self.dir.join("mcp-sign-in").join(server))
    }

    /// Saves an MCP server's sign-in (its tokens, as JSON). Kept apart
    /// from the secrets: the model never learns of it.
    pub fn set_sign_in(&self, server: &str, value: &str) -> Result<(), String> {
        let path = self
            .sign_in_path(server)
            .ok_or_else(|| format!("`{server}` isn't an MCP server's name"))?;
        vault::write(&path, value.as_bytes()).map_err(|e| format!("saving the sign-in: {e}"))
    }

    /// An MCP server's saved sign-in.
    pub fn sign_in(&self, server: &str) -> Result<Option<Zeroizing<String>>, String> {
        let Some(path) = self.sign_in_path(server) else {
            return Ok(None);
        };
        match vault::read_to_string(&path) {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading the sign-in for {server}: {e}")),
        }
    }

    /// Forgets an MCP server's sign-in. Whether there was one.
    pub fn remove_sign_in(&self, server: &str) -> bool {
        self.sign_in_path(server)
            .is_some_and(|p| std::fs::remove_file(p).is_ok())
    }

    /// The commands a secret was used in this session (one line each).
    pub fn uses(&self, name: &str) -> Vec<String> {
        self.used
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default()
    }

    /// The secrets' names (all the model ever learns of them).
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.join("secrets"))
            .map(|r| {
                r.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| valid_name(n))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// A secret's value.
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
        let id = format!("secret:{name}");
        if let Some(v) = self.cache.lock().unwrap().get(&id) {
            return Ok(Some(v.clone()));
        }
        if !valid_name(name) {
            return Ok(None);
        }
        match vault::read_to_string(&self.secret_path(name)) {
            Ok(v) => {
                let v = Zeroizing::new(v);
                self.cache.lock().unwrap().insert(id, v.clone());
                Ok(Some(v))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading secret {name}: {e}")),
        }
    }

    /// Loads every secret and saved key (Bedrock's AWS credentials in
    /// their parts), and the AWS credentials in the environment, so the
    /// scrubber knows all their values.
    pub fn load_all(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for n in self.names() {
            if let Err(e) = self.get(&n) {
                problems.push(e);
            }
        }
        let keys: Vec<String> = std::fs::read_dir(self.dir.join("keys"))
            .map(|r| {
                r.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| valid_name(n))
                    .collect()
            })
            .unwrap_or_default();
        for k in keys {
            let r = if k == "bedrock" {
                self.aws().map(|_| ())
            } else {
                self.key(&k, None).map(|_| ())
            };
            if let Err(e) = r {
                problems.push(e);
            }
        }
        if let Some(c) = aws_from_env() {
            self.remember_aws(&c);
        }
        problems
    }

    /// Remembers a credential cloak-code uses that isn't a saved secret
    /// or key (AWS credentials from the environment or `~/.aws`, a
    /// provider's auth header), so it's scrubbed like one, as
    /// `[credential LABEL]`.
    pub fn remember(&self, label: &str, value: &str) {
        if value.trim().is_empty() {
            return;
        }
        // One entry per value: credentials from two places both stay.
        let mut cache = self.cache.lock().unwrap();
        if cache.values().any(|v| v.as_str() == value) {
            return;
        }
        let n = cache.len();
        cache.insert(
            format!("cred:{label}\u{0}{n}"),
            Zeroizing::new(value.to_string()),
        );
    }

    /// Remembers AWS credentials' parts (see [`Secrets::remember`]).
    pub fn remember_aws(&self, c: &Credentials) {
        self.remember("AWS access key ID", &c.access_key);
        self.remember("AWS secret access key", &c.secret_key);
        if let Some(t) = &c.session_token {
            self.remember("AWS session token", t);
        }
    }

    /// The environment for a command: `CLOAK_SECRET_NAME=value` for each
    /// `$CLOAK_SECRET_NAME` (or `${CLOAK_SECRET_NAME}`) it mentions. Err:
    /// a name that isn't a secret.
    pub fn inject(&self, command: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
        let mut env = Vec::new();
        for name in referenced(command) {
            match self.get(&name)? {
                Some(v) => {
                    let mut used = self.used.lock().unwrap();
                    let list = used.entry(name.clone()).or_default();
                    let c = crate::tools::one_line(command, 60);
                    if !list.contains(&c) {
                        list.push(c);
                    }
                    env.push((format!("CLOAK_SECRET_{name}"), v))
                }
                None => {
                    let known = self.names();
                    return Err(format!(
                        "there's no secret named {name} (known: {}); the user can add one \
                         with `cloak code secret set {name}`",
                        if known.is_empty() {
                            "none".to_string()
                        } else {
                            known.join(", ")
                        }
                    ));
                }
            }
        }
        Ok(env)
    }

    /// A scrubber for every value known now.
    pub fn scrubber(&self) -> Scrubber {
        let cache = self.cache.lock().unwrap();
        Scrubber::new(
            cache
                .iter()
                .map(|(id, v)| {
                    let name = id.split_once(':').map(|x| x.1).unwrap_or(id);
                    let name = name.split('\u{0}').next().unwrap_or(name);
                    let label = if id.starts_with("key:") {
                        format!("{name} API key")
                    } else {
                        name.to_string()
                    };
                    (label, v.clone())
                })
                .collect(),
        )
    }

    /// AWS credentials saved with `cloak code login bedrock` (JSON with
    /// `access_key`, `secret_key`, optional `session_token`).
    pub fn aws(&self) -> Result<Option<Credentials>, String> {
        let Some(json) = self.key("bedrock", None)? else {
            return Ok(None);
        };
        let v: serde_json::Value = serde_json::from_str(&json).map_err(|_| {
            "the saved Bedrock credentials are damaged: `cloak code login bedrock` again"
                .to_string()
        })?;
        let s = |k: &str| v[k].as_str().map(str::to_string);
        match (s("access_key"), s("secret_key")) {
            (Some(a), Some(k)) => {
                let c = Credentials {
                    access_key: a,
                    secret_key: Zeroizing::new(k),
                    session_token: s("session_token").map(Zeroizing::new),
                };
                // The saved key is the JSON; its parts are what a
                // command could print.
                self.remember_aws(&c);
                Ok(Some(c))
            }
            _ => Ok(None),
        }
    }
}

/// What the model gets instead of the output of a command that used the
/// secrets `names`, with `[privacy] secret_output = "hide"`: how it
/// ended and how long its output was, nothing of what it said.
pub fn hidden_output(content: &str, names: &[String]) -> String {
    // The shell tool ends a failure with its own note: `[exit code 3]`,
    // `[timed out after 120s and was stopped]`, `[stopped by a signal]`.
    let (body, ended) = match content.rfind("\n[") {
        Some(i) if content.ends_with(']') => (&content[..i], content[i + 1..].to_string()),
        _ if content.starts_with("interrupted") || content.starts_with("not run") => {
            ("", content.to_string())
        }
        _ => (content, "[exit code 0]".to_string()),
    };
    let body = if body == "(no output)" { "" } else { body };
    let lines = body.lines().count();
    let which = names
        .iter()
        .map(|n| format!("${{CLOAK_SECRET_{n}}}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[output hidden from the model: this command used {which}, and the user keeps such \
         commands' output from the model ([privacy] secret_output = \"hide\"). It ended with \
         {ended}, after {lines} line{} ({} bytes) of output. The user saw the output and can \
         tell you what you need.]",
        if lines == 1 { "" } else { "s" },
        body.len()
    )
}

/// The secret names a command refers to: `$CLOAK_SECRET_NAME`,
/// `${CLOAK_SECRET_NAME}`, or Windows' `%CLOAK_SECRET_NAME%`.
pub fn referenced(command: &str) -> Vec<String> {
    let re =
        regex::Regex::new(r"\$\{?CLOAK_SECRET_([A-Za-z0-9_]+)\}?|%CLOAK_SECRET_([A-Za-z0-9_]+)%")
            .expect("valid");
    let mut out: Vec<String> = re
        .captures_iter(command)
        .filter_map(|c| {
            c.get(1)
                .or_else(|| c.get(2))
                .map(|m| m.as_str().to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The command as the shell takes it: on Windows (`cmd.exe`, which only
/// knows `%NAME%`), `$CLOAK_SECRET_NAME` and `${CLOAK_SECRET_NAME}` become
/// `%CLOAK_SECRET_NAME%`; elsewhere unchanged.
pub fn for_shell(command: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) {
        for_cmd(command)
    } else {
        std::borrow::Cow::Borrowed(command)
    }
}

fn for_cmd(command: &str) -> std::borrow::Cow<'_, str> {
    let re =
        regex::Regex::new(r"\$\{CLOAK_SECRET_([A-Za-z0-9_]+)\}|\$CLOAK_SECRET_([A-Za-z0-9_]+)")
            .expect("valid");
    re.replace_all(command, |c: &regex::Captures| {
        let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        format!("%CLOAK_SECRET_{name}%")
    })
}

/// Replaces known secret values in text with `[credential NAME]`, as is,
/// base64 and percent-encoded: cloak-agents' scrubber, over cloak-code's
/// secrets and keys.
#[derive(Clone, Default)]
pub struct Scrubber {
    inner: cloak_agents::secrets::Scrubber,
}

impl Scrubber {
    /// For these (label, value) pairs. Values shorter than 4 characters
    /// aren't scrubbed (they'd match everywhere); a value with spaces or
    /// newlines around it is scrubbed trimmed too (a key saved with a
    /// newline).
    pub fn new(values: Vec<(String, Zeroizing<String>)>) -> Scrubber {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (label, v) in values {
            let t = v.trim();
            if t.len() < 4 {
                continue;
            }
            if t.len() != v.len() {
                pairs.push((label.clone(), v.to_string()));
            }
            pairs.push((label, t.to_string()));
        }
        // Longest first, so a secret containing another goes whole.
        pairs.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
        Scrubber {
            inner: cloak_agents::secrets::Scrubber::of(pairs),
        }
    }

    /// `text` with every value replaced.
    pub fn scrub(&self, text: &str) -> String {
        self.inner.scrub(text)
    }

    /// Whether there's anything to scrub.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// AWS credentials, in order: the environment (`AWS_ACCESS_KEY_ID`,
/// `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), cloak's vault, the
/// shared credentials file (`AWS_SHARED_CREDENTIALS_FILE` or
/// `~/.aws/credentials`, profile `AWS_PROFILE` or `profile` or default).
/// Wherever they came from, their parts are scrubbed from then on
/// ([`Secrets::remember_aws`]).
pub fn aws_credentials(secrets: &Secrets, profile: Option<&str>) -> Result<Credentials, String> {
    let c = find_aws(secrets, profile)?;
    secrets.remember_aws(&c);
    Ok(c)
}

/// Whether a request header (a provider's `headers` in code.toml) carries
/// a credential: `Authorization`, `Cookie`, or a name with key, token,
/// secret, auth or password in it. Setup scrubs its value then (and the
/// token after `Bearer `).
pub fn credential_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "cookie"
        || ["auth", "key", "token", "secret", "password"]
            .iter()
            .any(|w| n.contains(w))
}

/// Whether a provider's header carries a credential, by its name
/// ([`credential_header`]) or its value: a header called anything
/// (`X-Org`, `X-Api`) whose value, or a word of it, looks like a key
/// ([`cloak_agents::guard::random_looking`]).
pub fn credential_header_value(name: &str, value: &str) -> bool {
    credential_header(name)
        || value
            .split_whitespace()
            .any(cloak_agents::guard::random_looking)
}

/// AWS credentials in the environment, if both parts are set.
fn aws_from_env() -> Option<Credentials> {
    let a = std::env::var("AWS_ACCESS_KEY_ID").ok()?;
    let k = std::env::var("AWS_SECRET_ACCESS_KEY").ok()?;
    if a.is_empty() || k.is_empty() {
        return None;
    }
    Some(Credentials {
        access_key: a,
        secret_key: Zeroizing::new(k),
        session_token: std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new),
    })
}

fn find_aws(secrets: &Secrets, profile: Option<&str>) -> Result<Credentials, String> {
    if let Some(c) = aws_from_env() {
        return Ok(c);
    }
    if let Some(c) = secrets.aws()? {
        return Ok(c);
    }
    let file = std::env::var_os("AWS_SHARED_CREDENTIALS_FILE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".aws/credentials")));
    let profile = std::env::var("AWS_PROFILE")
        .ok()
        .or(profile.map(str::to_string))
        .unwrap_or_else(|| "default".into());
    if let Some(file) = file
        && let Ok(text) = std::fs::read_to_string(&file)
        && let Some(c) = parse_credentials_file(&text, &profile)
    {
        return Ok(c);
    }
    Err(
        "no AWS credentials: run `cloak code login bedrock`, or set AWS_ACCESS_KEY_ID and \
         AWS_SECRET_ACCESS_KEY, or add them to ~/.aws/credentials"
            .into(),
    )
}

/// A profile from an AWS shared credentials file.
pub fn parse_credentials_file(text: &str, profile: &str) -> Option<Credentials> {
    let mut section = String::new();
    let (mut a, mut k, mut t) = (None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.trim().trim_start_matches("profile ").to_string();
            continue;
        }
        if section != profile {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim().to_string();
            match key.trim() {
                "aws_access_key_id" => a = Some(value),
                "aws_secret_access_key" => k = Some(value),
                "aws_session_token" => t = Some(value),
                _ => {}
            }
        }
    }
    Some(Credentials {
        access_key: a?,
        secret_key: Zeroizing::new(k?),
        session_token: t.map(Zeroizing::new),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_output_says_only_how_it_ended() {
        let names = vec!["API".to_string()];
        let h = hidden_output("token=hunter2\nline two\n[exit code 3]", &names);
        assert!(!h.contains("hunter2") && !h.contains("line two"), "{h}");
        assert!(h.contains("[exit code 3]") && h.contains("2 lines"), "{h}");
        assert!(h.contains("${CLOAK_SECRET_API}"), "{h}");
        let h = hidden_output("ok", &names);
        assert!(h.contains("[exit code 0]") && h.contains("1 line ("), "{h}");
        let h = hidden_output("(no output)", &names);
        assert!(h.contains("0 lines (0 bytes)"), "{h}");
    }

    #[test]
    fn store_inject_scrub() {
        let dir = tempfile::tempdir().unwrap();
        let s = Secrets::new(dir.path());
        s.set("GITHUB_TOKEN", "ghp_abcdef123456").unwrap();
        s.set("DB_PASS", "hunter2hunter2").unwrap();
        s.set_key("anthropic", "sk-ant-xyz789\n").unwrap();
        assert!(s.set("bad name", "x").is_err());
        // Encrypted on disk.
        let raw = std::fs::read(dir.path().join("secrets/GITHUB_TOKEN")).unwrap();
        assert!(vault::is_sealed(&raw));
        assert!(!String::from_utf8_lossy(&raw).contains("ghp_"));

        // A fresh store reads them back.
        let s = Secrets::new(dir.path());
        assert_eq!(s.names(), vec!["DB_PASS", "GITHUB_TOKEN"]);
        assert_eq!(
            s.key("anthropic", None).unwrap().unwrap().as_str(),
            "sk-ant-xyz789"
        );
        let env = s.inject("curl -H \"Authorization: $CLOAK_SECRET_GITHUB_TOKEN\" x && echo ${CLOAK_SECRET_GITHUB_TOKEN}").unwrap();
        assert_eq!(env.len(), 1);
        assert_eq!(env[0].0, "CLOAK_SECRET_GITHUB_TOKEN");
        assert_eq!(env[0].1.as_str(), "ghp_abcdef123456");
        assert_eq!(
            referenced("echo %CLOAK_SECRET_WIN% $CLOAK_SECRET_A"),
            ["A", "WIN"]
        );
        assert_eq!(
            for_cmd("curl -u $CLOAK_SECRET_A:${CLOAK_SECRET_B}x"),
            "curl -u %CLOAK_SECRET_A%:%CLOAK_SECRET_B%x"
        );
        let e = s.inject("echo $CLOAK_SECRET_NOPE").unwrap_err();
        assert!(e.contains("NOPE") && e.contains("GITHUB_TOKEN"), "{e}");

        s.load_all();
        let scrub = s.scrubber();
        let out = scrub.scrub("token=ghp_abcdef123456 key sk-ant-xyz789 pass hunter2hunter2");
        assert_eq!(
            out,
            "token=[credential GITHUB_TOKEN] key [credential anthropic API key] pass [credential DB_PASS]"
        );
        // Encoded forms too.
        assert_eq!(
            scrub.scrub("aGVsbG8 Z2hwX2FiY2RlZjEyMzQ1Ng"),
            "aGVsbG8 [credential GITHUB_TOKEN]"
        );
    }

    /// Bedrock's AWS credentials are scrubbed in their parts: saved with
    /// `login bedrock` (found by a fresh store's `load_all`, as `/export`
    /// does), or from `~/.aws/credentials`.
    #[test]
    fn aws_credentials_scrubbed() {
        let dir = tempfile::tempdir().unwrap();
        let s = Secrets::new(dir.path());
        s.set_key(
            "bedrock",
            r#"{"access_key": "AKIAFAKEFAKEFAKE1234", "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY", "session_token": "IQoJb3JpZ2luX2VjFAKETOKEN"}"#,
        )
        .unwrap();
        let s = Secrets::new(dir.path());
        s.load_all();
        let out = s.scrubber().scrub(
            "AWS_ACCESS_KEY_ID=AKIAFAKEFAKEFAKE1234\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY\nAWS_SESSION_TOKEN=IQoJb3JpZ2luX2VjFAKETOKEN",
        );
        assert_eq!(
            out,
            "AWS_ACCESS_KEY_ID=[credential AWS access key ID]\n\
             AWS_SECRET_ACCESS_KEY=[credential AWS secret access key]\n\
             AWS_SESSION_TOKEN=[credential AWS session token]"
        );
        let c = parse_credentials_file(
            "[default]\naws_access_key_id = AKIAFILEFILEFILE5678\naws_secret_access_key = fileSECRETfileSECRETfile\n",
            "default",
        )
        .unwrap();
        s.remember_aws(&c);
        assert_eq!(
            s.scrubber().scrub("fileSECRETfileSECRETfile"),
            "[credential AWS secret access key]"
        );
    }

    #[test]
    fn credential_headers() {
        for h in [
            "Authorization",
            "x-api-key",
            "X-Auth-Token",
            "Cookie",
            "api-secret",
        ] {
            assert!(credential_header(h), "{h}");
        }
        for h in ["X-Title", "HTTP-Referer", "Accept"] {
            assert!(!credential_header(h), "{h}");
        }
        // Named anything, a value that looks like a key counts too.
        assert!(credential_header_value(
            "X-Org",
            "org-Zk3vQ9xLmP2wR7tY8uB4nC6dHq"
        ));
        assert!(credential_header_value(
            "X-Pass",
            "Basic Zk3vQ9xLmP2wR7tY8uB4nC6dHq"
        ));
        assert!(!credential_header_value("Accept", "application/json"));
        assert!(!credential_header_value("X-Title", "my-coding-agent"));
    }

    #[test]
    fn short_values_are_not_scrubbed() {
        let s = Scrubber::new(vec![("X".into(), Zeroizing::new("ab".into()))]);
        assert_eq!(s.scrub("abc"), "abc");
        assert!(s.is_empty());
    }

    #[test]
    fn aws_files() {
        let text = "[default]\naws_access_key_id = AKIA1\naws_secret_access_key = s1\n\n[profile work]\naws_access_key_id=AKIA2\naws_secret_access_key=s2\naws_session_token=t2\n";
        let c = parse_credentials_file(text, "default").unwrap();
        assert_eq!(
            (c.access_key.as_str(), c.secret_key.as_str()),
            ("AKIA1", "s1")
        );
        let c = parse_credentials_file(text, "work").unwrap();
        assert_eq!(c.session_token.unwrap().as_str(), "t2");
        assert!(parse_credentials_file(text, "other").is_none());
    }
}
