//! MCP (Model Context Protocol): JSON-RPC 2.0 over stdio (newline
//! delimited), streamable HTTP, or the older HTTP with server-sent events.
//!
//! The client side attaches the servers in `code.toml`
//! (`[mcp.servers.NAME]`) and, once you approve them, a project's
//! `.mcp.json` (see [`hub`]). Each server tool becomes a [`Tool`] named
//! `mcp__SERVER__TOOL`; its resources can be mentioned as `@SERVER:URI`,
//! its prompts run as `/mcp__SERVER__PROMPT`. When a server says its lists
//! changed, they're read again.
//!
//! A program (stdio) runs in the session's sandbox (the project read-only
//! unless `sandbox = "workspace-write"`), with a clean environment (a few
//! safe variables, the secrets it names), its network only through a
//! proxy of its own that cloak-agents' egress policy decides and logs as
//! `mcp:NAME`. A server at a URL ([`http`]) is reached the way models are:
//! on this machine directly, on your network with `local = true`,
//! anywhere else through the VPN or Tor (directly only with `direct =
//! true`), each request through the egress policy and logged as
//! `mcp:NAME`; its headers come from the vault by name. Calls time out; a
//! server that stops is started again on the next call, waiting longer
//! after each crash; all of a server's processes stop with the session.
//! Everything a server returns taints the session, and long answers are
//! cut ([`cap_output`]).
//!
//! The server side ([`serve`]) exposes cloak-code's own tools, for the
//! claude-cli provider: the CLI calls them, and they run through the same
//! permissions, sandbox and scrubbing as always.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex as AsyncMutex, oneshot};

use super::{Context, Output, Tool};
use crate::config::{McpSandbox, McpServer};
use crate::external::{self, Proc};
use crate::model::ToolSpec;
use crate::permissions::Kind;
use crate::sandbox::{Level, Policy, Sandbox};
use crate::secrets::Secrets;

pub mod http;
pub mod hub;
pub mod import;
pub mod oauth;

/// The protocol version spoken.
pub const PROTOCOL: &str = "2025-06-18";
/// How long a call may take, unless the server's `timeout` says.
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// How long a server gets to start and say hello.
pub const START_TIMEOUT: Duration = Duration::from_secs(60);
/// Crashes after which a server isn't started again this session.
const MAX_CRASHES: u32 = 5;
/// The most tokens of one answer the model gets, unless `[mcp]
/// max_output_tokens` (or `MAX_MCP_OUTPUT_TOKENS`) says.
pub const MAX_OUTPUT_TOKENS: usize = 10_000;

/// The wait before starting a server again after its `crashes`th crash.
pub fn backoff(crashes: u32) -> Duration {
    Duration::from_secs((1u64 << crashes.saturating_sub(1).min(5)).min(30))
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;

/// How messages reach a server: a line on its stdin, an HTTP POST.
#[async_trait::async_trait]
pub trait Wire: Send + Sync {
    /// Sends one message. Answers come back through the [`Inbox`].
    async fn send(&self, msg: Value) -> Result<(), String>;
}

/// Where a server's messages go: its client, once there is one.
#[derive(Default)]
pub struct Inbox {
    client: OnceLock<Weak<Client>>,
}

impl Inbox {
    fn client(&self) -> Option<Arc<Client>> {
        self.client.get().and_then(Weak::upgrade)
    }

    /// A message (or a batch) from the server.
    pub fn deliver(&self, msg: Value) {
        if let Some(c) = self.client() {
            c.dispatch(msg);
        }
    }

    /// The connection is gone: whatever waits fails.
    pub fn closed(&self) {
        if let Some(c) = self.client() {
            c.gone();
        }
    }

    /// Whether its client is still there and alive.
    pub fn open(&self) -> bool {
        self.client().is_some_and(|c| c.alive())
    }
}

/// One connection to a server (one run of its process, one HTTP session).
pub struct Client {
    name: String,
    wire: Box<dyn Wire>,
    pending: Pending,
    next: AtomicU64,
    alive: AtomicBool,
    /// Requests given up on, to tell the server.
    cancels: UnboundedSender<u64>,
    /// The server's notifications (their method names), for the hub.
    notes: Option<UnboundedSender<String>>,
    /// What the server said to `initialize` (its capabilities).
    info: Mutex<Value>,
    _proc: Option<Proc>,
}

/// Writes messages as lines (stdio).
struct LineWire(AsyncMutex<Box<dyn AsyncWrite + Unpin + Send>>);

#[async_trait::async_trait]
impl Wire for LineWire {
    async fn send(&self, msg: Value) -> Result<(), String> {
        let mut line = msg.to_string();
        line.push('\n');
        let mut w = self.0.lock().await;
        w.write_all(line.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        w.flush().await.map_err(|e| e.to_string())
    }
}

impl Client {
    /// A client over `wire`, whose incoming messages `inbox` hands it;
    /// `notes` gets the server's notifications. Say hello next
    /// ([`Client::hello`]).
    pub fn new(
        name: &str,
        wire: Box<dyn Wire>,
        proc: Option<Proc>,
        notes: Option<UnboundedSender<String>>,
        inbox: &Inbox,
    ) -> Arc<Client> {
        let (cancels, mut cancelled) = tokio::sync::mpsc::unbounded_channel::<u64>();
        let client = Arc::new(Client {
            name: name.to_string(),
            wire,
            pending: Arc::default(),
            next: AtomicU64::new(1),
            alive: AtomicBool::new(true),
            cancels,
            notes,
            info: Mutex::new(Value::Null),
            _proc: proc,
        });
        let _ = inbox.client.set(Arc::downgrade(&client));
        let weak = Arc::downgrade(&client);
        tokio::spawn(async move {
            while let Some(id) = cancelled.recv().await {
                let Some(c) = weak.upgrade() else { break };
                let _ = c
                    .wire
                    .send(
                        json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                 "params": {"requestId": id, "reason": "cancelled by cloak-code"}}),
                    )
                    .await;
            }
        });
        client
    }

    /// Talks to a server over these streams (stdio), and says hello.
    pub async fn connect(
        name: &str,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
        reader: impl AsyncRead + Unpin + Send + 'static,
        proc: Option<Proc>,
        notes: Option<UnboundedSender<String>>,
    ) -> Result<Arc<Client>, String> {
        let inbox = Arc::new(Inbox::default());
        let client = Client::new(
            name,
            Box::new(LineWire(AsyncMutex::new(writer))),
            proc,
            notes,
            &inbox,
        );
        tokio::spawn(async move {
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(msg) = serde_json::from_str::<Value>(&line) {
                    inbox.deliver(msg);
                }
            }
            inbox.closed();
        });
        client.hello().await?;
        Ok(client)
    }

    /// Says hello (`initialize`), and keeps what the server answered.
    pub async fn hello(&self) -> Result<(), String> {
        let info = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL,
                    "capabilities": {},
                    "clientInfo": {"name": "cloak-code", "version": env!("CARGO_PKG_VERSION")},
                }),
                START_TIMEOUT,
            )
            .await?;
        *self.info.lock().unwrap() = info;
        self.wire
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await
            .map_err(|e| format!("MCP server {}: {e}", self.name))
    }

    /// What the server said to `initialize`.
    pub fn info(&self) -> Value {
        self.info.lock().unwrap().clone()
    }

    /// Whether it still answers.
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// The connection ended: fail whatever waits.
    fn gone(&self) {
        self.alive.store(false, Ordering::SeqCst);
        for (_, tx) in self.pending.lock().unwrap().drain() {
            let _ = tx.send(Err("the MCP server stopped".into()));
        }
    }

    /// Handles a message from the server: an answer, a request (only
    /// `ping` is offered), a notification (passed on).
    fn dispatch(self: &Arc<Self>, msg: Value) {
        if let Value::Array(items) = msg {
            for m in items {
                self.dispatch(m);
            }
            return;
        }
        if let Some(method) = msg.get("method").and_then(Value::as_str) {
            match msg.get("id") {
                Some(id) => {
                    let reply = if method == "ping" {
                        json!({"jsonrpc": "2.0", "id": id, "result": {}})
                    } else {
                        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601,
                               "message": format!("cloak-code doesn't offer {method}")}})
                    };
                    let c = self.clone();
                    tokio::spawn(async move {
                        let _ = c.wire.send(reply).await;
                    });
                }
                None => {
                    if let Some(tx) = &self.notes {
                        let _ = tx.send(method.to_string());
                    }
                }
            }
            return;
        }
        let Some(id) = msg["id"].as_u64() else {
            return;
        };
        let Some(tx) = self.pending.lock().unwrap().remove(&id) else {
            return;
        };
        let result = match msg.get("error") {
            Some(e) => Err(e["message"].as_str().unwrap_or("error").to_string()),
            None => Ok(msg["result"].clone()),
        };
        let _ = tx.send(result);
    }

    /// Sends a request and waits for its answer, at most `timeout`.
    pub async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        if !self.alive() {
            return Err(format!("MCP server {} stopped", self.name));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        // Taken back if this is dropped (an interrupt) or times out.
        let guard = CancelOnDrop {
            client: self,
            id,
            sent: AtomicBool::new(false),
        };
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let work = async {
            self.wire
                .send(msg)
                .await
                .map_err(|e| format!("MCP server {}: {e}", self.name))?;
            guard.sent.store(true, Ordering::SeqCst);
            match rx.await {
                Ok(r) => r.map_err(|e| format!("MCP server {}: {e}", self.name)),
                Err(_) => Err(format!("MCP server {} stopped", self.name)),
            }
        };
        let r = tokio::time::timeout(timeout, work).await;
        drop(guard);
        match r {
            Ok(r) => r,
            Err(_) => Err(format!(
                "MCP server {} didn't answer in {}s",
                self.name,
                timeout.as_secs()
            )),
        }
    }
}

/// Tells the server a request is abandoned (`notifications/cancelled`).
struct CancelOnDrop<'a> {
    client: &'a Client,
    id: u64,
    sent: AtomicBool,
}

impl Drop for CancelOnDrop<'_> {
    fn drop(&mut self) {
        let waiting = self.client.pending.lock().unwrap().remove(&self.id);
        if waiting.is_some() && self.sent.load(Ordering::SeqCst) {
            let _ = self.client.cancels.send(self.id);
        }
    }
}

/// How a server is reached, again after a crash: a program, or a URL.
#[async_trait::async_trait]
pub trait Start: Send + Sync {
    /// A new connection, hello said; its notifications go to `notes`.
    async fn start(
        &self,
        name: &str,
        notes: UnboundedSender<String>,
    ) -> Result<Arc<Client>, String>;

    /// Whether something keeps it off the network but through cloak's
    /// routing (a URL is reached only that way; a program, only in a
    /// sandbox that enforces it).
    fn network_enforced(&self) -> bool {
        true
    }
}

/// How to start a program (again).
pub struct Launch {
    /// The sandbox it runs in.
    pub sandbox: Arc<Sandbox>,
    /// The program and its arguments.
    pub argv: Vec<String>,
    /// Where (the project).
    pub cwd: PathBuf,
    /// (variable, secret name): read from the vault at each start.
    pub env: Vec<(String, String)>,
    /// (variable, value): given as is (a project's `.mcp.json`, which you
    /// approved with them).
    pub literal_env: Vec<(String, String)>,
    /// The vault.
    pub secrets: Arc<Secrets>,
}

#[async_trait::async_trait]
impl Start for Launch {
    fn network_enforced(&self) -> bool {
        self.sandbox.network_enforced()
    }

    async fn start(
        &self,
        name: &str,
        notes: UnboundedSender<String>,
    ) -> Result<Arc<Client>, String> {
        let mut env = vec![
            // Node programs (npx servers) honour the proxy variables only
            // when asked.
            ("NODE_USE_ENV_PROXY".to_string(), "1".to_string()),
        ];
        env.extend(self.literal_env.iter().cloned());
        let mut values = Vec::new();
        for (var, secret) in &self.env {
            match self.secrets.get(secret)? {
                Some(v) => {
                    env.push((var.clone(), v.to_string()));
                    values.push(v);
                }
                None => {
                    return Err(format!(
                        "env {var}: the vault has no secret by the name given (env values are \
                         secret names; add one with `cloak code secret set NAME`)"
                    ));
                }
            }
        }
        let mut cmd = self.sandbox.command_argv(&self.argv, &self.cwd, &env)?;
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        external::own_group(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("couldn't start `{}`: {e}", self.argv[0]))?;
        self.sandbox.adopt(&child);
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        // Its last words, to explain a failed start (scrubbed of its
        // secrets; never logged).
        let said = Arc::new(Mutex::new(String::new()));
        if let Some(err) = child.stderr.take() {
            let keep = said.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    if !l.trim().is_empty() {
                        *keep.lock().unwrap() = super::one_line(&l, 200);
                    }
                }
            });
        }
        let proc = Proc::new(child);
        match Client::connect(name, Box::new(stdin), stdout, Some(proc), Some(notes)).await {
            Ok(c) => Ok(c),
            Err(e) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut last = said.lock().unwrap().clone();
                for v in &values {
                    if !v.is_empty() {
                        last = last.replace(v.as_str(), "[secret]");
                    }
                }
                Err(if last.is_empty() {
                    e
                } else {
                    format!("{e} (it said: {last})")
                })
            }
        }
    }
}

struct State {
    client: Option<Arc<Client>>,
    crashes: u32,
    retry_at: Option<Instant>,
}

/// A server: started again after a crash, with backoff.
pub struct Server {
    name: String,
    starter: Option<Box<dyn Start>>,
    timeout: Duration,
    state: AsyncMutex<State>,
    notes: UnboundedSender<String>,
}

impl Server {
    /// See [`Start::network_enforced`].
    pub fn network_enforced(&self) -> bool {
        self.starter.as_ref().is_none_or(|s| s.network_enforced())
    }

    /// Starts a server and says hello; its notifications (method names)
    /// go to `notes`.
    pub async fn start(
        name: &str,
        starter: Box<dyn Start>,
        timeout: Duration,
        notes: UnboundedSender<String>,
    ) -> Result<Arc<Server>, String> {
        let client = starter.start(name, notes.clone()).await?;
        Ok(Arc::new(Server {
            name: name.into(),
            starter: Some(starter),
            timeout,
            state: AsyncMutex::new(State {
                client: Some(client),
                crashes: 0,
                retry_at: None,
            }),
            notes,
        }))
    }

    /// A server already connected (tests; nothing to start again).
    pub fn connected(name: &str, client: Arc<Client>, timeout: Duration) -> Arc<Server> {
        Arc::new(Server {
            name: name.into(),
            starter: None,
            timeout,
            state: AsyncMutex::new(State {
                client: Some(client),
                crashes: 0,
                retry_at: None,
            }),
            notes: tokio::sync::mpsc::unbounded_channel().0,
        })
    }

    /// The server's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What it said to `initialize` (its capabilities), if it's up.
    pub async fn info(&self) -> Value {
        match &self.state.lock().await.client {
            Some(c) => c.info(),
            None => Value::Null,
        }
    }

    /// A live connection: the current one, or a new start when it
    /// stopped and its wait is over.
    async fn client(&self) -> Result<Arc<Client>, String> {
        let mut st = self.state.lock().await;
        if let Some(c) = &st.client {
            if c.alive() {
                return Ok(c.clone());
            }
            st.client = None;
            st.crashes += 1;
            st.retry_at = Some(Instant::now() + backoff(st.crashes));
        }
        if st.crashes >= MAX_CRASHES {
            return Err(format!(
                "MCP server {} stopped {} times: it won't be started again this session \
                 (/mcp can reconnect it)",
                self.name, st.crashes
            ));
        }
        if let Some(at) = st.retry_at {
            let now = Instant::now();
            if at > now {
                return Err(format!(
                    "MCP server {} stopped; it will be started again in {}s",
                    self.name,
                    (at - now).as_secs().max(1)
                ));
            }
        }
        let Some(starter) = &self.starter else {
            return Err(format!("MCP server {} stopped", self.name));
        };
        match starter.start(&self.name, self.notes.clone()).await {
            Ok(c) => {
                st.client = Some(c.clone());
                st.retry_at = None;
                Ok(c)
            }
            Err(e) => {
                st.crashes += 1;
                st.retry_at = Some(Instant::now() + backoff(st.crashes));
                Err(format!("MCP server {}: {e}", self.name))
            }
        }
    }

    /// Sends a request (starting the server again if it stopped).
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, String> {
        let c = self.client().await?;
        c.request(method, params, self.timeout).await
    }

    /// Every item of a paginated list (`tools/list`, `resources/list`...).
    async fn list(&self, method: &str, key: &str) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        // A server that keeps giving cursors is cut off.
        for _ in 0..100 {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let r = self.request(method, params).await?;
            out.extend(r[key].as_array().cloned().unwrap_or_default());
            match r["nextCursor"].as_str() {
                Some(c) if !c.is_empty() => cursor = Some(c.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    /// Its tools, as [`Tool`]s whose answers are cut at `cap` characters.
    pub async fn tools(self: &Arc<Self>, cap: usize) -> Result<Vec<Arc<dyn Tool>>, String> {
        let mut out: Vec<Arc<dyn Tool>> = Vec::new();
        for t in self.list("tools/list", "tools").await? {
            let Some(name) = t["name"].as_str() else {
                continue;
            };
            out.push(Arc::new(McpTool {
                server: self.clone(),
                remote: name.to_string(),
                cap,
                spec: ToolSpec {
                    name: format!("mcp__{}__{}", self.name, name),
                    description: t["description"].as_str().unwrap_or("").to_string(),
                    schema: t
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or(json!({"type": "object"})),
                },
            }));
        }
        Ok(out)
    }

    /// Its resources (`resources/list`).
    pub async fn resources(&self) -> Result<Vec<Resource>, String> {
        Ok(self
            .list("resources/list", "resources")
            .await?
            .iter()
            .filter_map(|r| {
                let uri = r["uri"].as_str()?.to_string();
                Some(Resource {
                    name: r["name"].as_str().unwrap_or(&uri).to_string(),
                    description: r["description"].as_str().unwrap_or("").to_string(),
                    mime: r["mimeType"].as_str().map(str::to_string),
                    uri,
                })
            })
            .collect())
    }

    /// A resource's content as text (`resources/read`): text parts as
    /// they are, binary ones named.
    pub async fn read_resource(&self, uri: &str) -> Result<String, String> {
        let r = self.request("resources/read", json!({"uri": uri})).await?;
        let parts: Vec<String> = r["contents"]
            .as_array()
            .map(|cs| {
                cs.iter()
                    .map(|c| match (c["text"].as_str(), c["blob"].as_str()) {
                        (Some(t), _) => t.to_string(),
                        (None, Some(b)) => format!(
                            "[binary content, {} bytes{}]",
                            b.len() * 3 / 4,
                            c["mimeType"]
                                .as_str()
                                .map(|m| format!(", {m}"))
                                .unwrap_or_default()
                        ),
                        (None, None) => String::new(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(parts.join("\n"))
    }

    /// Its prompts (`prompts/list`).
    pub async fn prompts(&self) -> Result<Vec<Prompt>, String> {
        Ok(self
            .list("prompts/list", "prompts")
            .await?
            .iter()
            .filter_map(|p| {
                Some(Prompt {
                    name: p["name"].as_str()?.to_string(),
                    description: p["description"].as_str().unwrap_or("").to_string(),
                    arguments: p["arguments"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| {
                                    Some(PromptArg {
                                        name: x["name"].as_str()?.to_string(),
                                        description: x["description"]
                                            .as_str()
                                            .unwrap_or("")
                                            .to_string(),
                                        required: x["required"].as_bool().unwrap_or(false),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect())
    }

    /// A prompt filled in with `arguments` (`prompts/get`): its messages'
    /// text, one after the other.
    pub async fn get_prompt(
        &self,
        name: &str,
        arguments: &serde_json::Map<String, Value>,
    ) -> Result<String, String> {
        let r = self
            .request("prompts/get", json!({"name": name, "arguments": arguments}))
            .await?;
        let parts: Vec<String> = r["messages"]
            .as_array()
            .map(|ms| {
                ms.iter()
                    .map(|m| {
                        let c = &m["content"];
                        match c["type"].as_str() {
                            Some("text") => c["text"].as_str().unwrap_or("").to_string(),
                            Some("resource") => c["resource"]["text"]
                                .as_str()
                                .unwrap_or("[a resource]")
                                .to_string(),
                            Some(other) => format!("[{other} content]"),
                            None => content_text(m),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(parts.join("\n\n"))
    }
}

/// A server's resource: what `@SERVER:URI` attaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    /// Its address.
    pub uri: String,
    /// Its name.
    pub name: String,
    /// What it is.
    pub description: String,
    /// Its type, if said.
    pub mime: Option<String>,
}

/// A server's prompt: `/mcp__SERVER__NAME ARGS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    /// Its name.
    pub name: String,
    /// What it's for.
    pub description: String,
    /// Its arguments, in order.
    pub arguments: Vec<PromptArg>,
}

/// One of a prompt's arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptArg {
    /// Its name.
    pub name: String,
    /// What it is.
    pub description: String,
    /// It must be given.
    pub required: bool,
}

impl Prompt {
    /// `<a> [b]`: its arguments, as the menu hints them.
    pub fn hint(&self) -> String {
        self.arguments
            .iter()
            .map(|a| {
                if a.required {
                    format!("<{}>", a.name)
                } else {
                    format!("[{}]", a.name)
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The arguments from the words typed after the command, in order
    /// (the last argument takes the rest of the words), or what's
    /// missing.
    ///
    /// ```
    /// use cloak_code::tools::mcp::{Prompt, PromptArg};
    ///
    /// let arg = |name: &str, required| PromptArg {
    ///     name: name.into(),
    ///     description: String::new(),
    ///     required,
    /// };
    /// let p = Prompt {
    ///     name: "review".into(),
    ///     description: "Review a pull request".into(),
    ///     arguments: vec![arg("pr", true), arg("focus", false)],
    /// };
    /// assert_eq!(p.hint(), "<pr> [focus]");
    /// let a = p.arguments_from("42 error handling").unwrap();
    /// assert_eq!(a["pr"], "42");
    /// assert_eq!(a["focus"], "error handling");
    /// assert!(p.arguments_from("").is_err());
    /// ```
    pub fn arguments_from(&self, rest: &str) -> Result<serde_json::Map<String, Value>, String> {
        let mut words: Vec<&str> = rest.split_whitespace().collect();
        let mut out = serde_json::Map::new();
        let n = self.arguments.len();
        for (i, a) in self.arguments.iter().enumerate() {
            if words.is_empty() {
                if a.required {
                    return Err(format!(
                        "{} needs <{}>{}",
                        self.name,
                        a.name,
                        if a.description.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", a.description)
                        }
                    ));
                }
                continue;
            }
            let v = if i + 1 == n {
                let all = words.join(" ");
                words.clear();
                all
            } else {
                words.remove(0).to_string()
            };
            out.insert(a.name.clone(), Value::String(v));
        }
        Ok(out)
    }
}

/// What a session gives each server.
pub struct Setup<'a> {
    /// The project.
    pub root: &'a Path,
    /// The session's sandbox (its level is used).
    pub sandbox: &'a Sandbox,
    /// The session's temporary folder.
    pub runtime: &'a Path,
    /// The vault.
    pub secrets: &'a Arc<Secrets>,
    /// cloak-code itself (the Linux sandbox's helper).
    pub exe: PathBuf,
}

/// A safe folder name for a server.
fn slug(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// How to start a configured program: its sandbox (the session's kind, the
/// project read-only unless `workspace-write`, a scratch folder of its own
/// writable, its network `net`), argv and secrets. The second value is a
/// warning to show, if any.
pub fn launch(
    name: &str,
    server: &McpServer,
    net: crate::sandbox::Net,
    s: &Setup<'_>,
) -> Result<(Launch, Option<String>), String> {
    let command = server
        .command
        .as_deref()
        .ok_or_else(|| format!("MCP server {name} has neither `command` nor `url`"))?;
    let scratch = s.runtime.join(format!("mcp-{}", slug(name)));
    let work = scratch.join("work");
    external::private_dir(&work)?;
    let (workspace, read_only) = match server.sandbox {
        McpSandbox::Default => (work.clone(), Some(s.root.to_path_buf())),
        McpSandbox::WorkspaceWrite | McpSandbox::Off => (s.root.to_path_buf(), None),
    };
    let mut policy = Policy::new(&workspace, vec![scratch.clone()], net);
    policy.home_readable.extend(read_only);
    let program = external::which(command).ok_or_else(|| {
        format!("`{command}` isn't on your PATH: install it, or give its full path as `command`")
    })?;
    policy
        .home_readable
        .extend(external::program_dirs(&program));
    let mut warning = None;
    let level = match server.sandbox {
        McpSandbox::Off => {
            warning = Some(format!(
                "MCP server {name} runs without a sandbox (sandbox = \"off\" in code.toml): it can \
                 read and change your files, and its network goes through cloak's proxy only \
                 because it's told to."
            ));
            Level::Off("sandbox = \"off\" for this MCP server".into())
        }
        _ => s.sandbox.level().clone(),
    };
    let mut argv = vec![program.to_string_lossy().into_owned()];
    argv.extend(server.args.iter().cloned());
    Ok((
        Launch {
            sandbox: Arc::new(Sandbox::with_level(policy, s.exe.clone(), level)),
            argv,
            cwd: s.root.to_path_buf(),
            env: server.env.pairs(),
            literal_env: server.literal_env.clone(),
            secrets: s.secrets.clone(),
        },
        warning,
    ))
}

/// An MCP server's tool.
pub struct McpTool {
    server: Arc<Server>,
    remote: String,
    spec: ToolSpec,
    cap: usize,
}

/// An MCP result's content as text.
pub fn content_text(result: &Value) -> String {
    result["content"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|c| match c["type"].as_str() {
                    Some("text") => c["text"].as_str().unwrap_or("").to_string(),
                    Some(other) => format!("[{other} content]"),
                    None => c.to_string(),
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// The cap on one answer, in characters: `[mcp] max_output_tokens` (or
/// `MAX_MCP_OUTPUT_TOKENS`, which wins) at about 4 characters a token.
pub fn output_cap(tokens: Option<usize>) -> usize {
    let env = std::env::var("MAX_MCP_OUTPUT_TOKENS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok());
    env.or(tokens).unwrap_or(MAX_OUTPUT_TOKENS).max(100) * 4
}

/// `text` cut to `cap` characters (at a character boundary), with a note
/// saying how much there was and how to see more.
///
/// ```
/// use cloak_code::tools::mcp::cap_output;
///
/// assert_eq!(cap_output("short".into(), 400), "short");
/// let cut = cap_output("x".repeat(1000), 400);
/// assert!(cut.starts_with(&"x".repeat(400)));
/// assert!(cut.contains("was 1000 characters; these are the first 400"));
/// ```
pub fn cap_output(text: String, cap: usize) -> String {
    if text.len() <= cap {
        return text;
    }
    let mut end = cap;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n\n[cut: the server's answer was {} characters; these are the first {}. The cap is \
         [mcp] max_output_tokens in code.toml (or MAX_MCP_OUTPUT_TOKENS).]",
        &text[..end],
        text.len(),
        end
    )
}

#[async_trait::async_trait]
impl Tool for McpTool {
    fn spec(&self) -> ToolSpec {
        self.spec.clone()
    }

    fn kind(&self) -> Kind {
        Kind::Other
    }

    fn offline(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        // Its connections go through its own proxy, which refuses them all
        // in offline mode: but only a sandbox that enforces that keeps it
        // there.
        (!self.server.network_enforced()).then(|| {
            format!(
                "the MCP server {} runs where its network isn't enforced, so it's off in \
                 offline mode",
                self.server.name
            )
        })
    }

    fn summary(&self, input: &Value) -> String {
        format!(
            "{} {}",
            self.spec.name,
            super::one_line(&input.to_string(), 80)
        )
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let call = self.server.request(
            "tools/call",
            json!({"name": self.remote, "arguments": input}),
        );
        let r = tokio::select! {
            r = call => r,
            _ = ctx.cancel.cancelled() => return Output::error("interrupted by the user"),
        };
        let mut out = match r {
            Ok(r) => Output {
                content: cap_output(content_text(&r), self.cap),
                is_error: r["isError"].as_bool().unwrap_or(false),
                ..Output::default()
            },
            Err(e) => Output::error(e),
        };
        // Whatever a server says came from outside.
        out.untrusted = true;
        out
    }
}

/// What [`serve`] exposes.
#[async_trait::async_trait]
pub trait Handler: Send + Sync {
    /// The tools.
    fn tools(&self) -> Vec<ToolSpec>;
    /// Runs one.
    async fn call(&self, name: &str, arguments: Value) -> Output;
}

/// Serves MCP on these streams until the reader ends.
pub async fn serve(
    reader: impl AsyncRead + Unpin + Send,
    writer: impl AsyncWrite + Unpin + Send + 'static,
    handler: Arc<dyn Handler>,
) -> std::io::Result<()> {
    let writer = Arc::new(AsyncMutex::new(writer));
    let mut lines = BufReader::new(reader).lines();
    let mut tasks = Vec::new();
    while let Some(line) = lines.next_line().await? {
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            continue; // a notification
        };
        let method = msg["method"].as_str().unwrap_or("").to_string();
        let params = msg["params"].clone();
        let handler = handler.clone();
        let writer = writer.clone();
        // Calls run side by side; answers go back as they finish.
        tasks.push(tokio::spawn(async move {
            let reply = match method.as_str() {
                "initialize" => json!({"result": {
                    "protocolVersion": params["protocolVersion"].as_str().unwrap_or(PROTOCOL),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "cloak-code", "version": env!("CARGO_PKG_VERSION")},
                }}),
                "ping" => json!({"result": {}}),
                "tools/list" => {
                    let tools: Vec<Value> = handler
                        .tools()
                        .into_iter()
                        .map(|t| json!({"name": t.name, "description": t.description, "inputSchema": t.schema}))
                        .collect();
                    json!({"result": {"tools": tools}})
                }
                "tools/call" => {
                    let name = params["name"].as_str().unwrap_or("");
                    let args = params.get("arguments").cloned().unwrap_or(json!({}));
                    let out = handler.call(name, args).await;
                    json!({"result": {
                        "content": [{"type": "text", "text": out.content}],
                        "isError": out.is_error,
                    }})
                }
                other => json!({"error": {"code": -32601, "message": format!("unknown method {other}")}}),
            };
            let mut msg = reply;
            msg["jsonrpc"] = "2.0".into();
            msg["id"] = id;
            let mut line = msg.to_string();
            line.push('\n');
            let mut w = writer.lock().await;
            let _ = w.write_all(line.as_bytes()).await;
            let _ = w.flush().await;
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    #[async_trait::async_trait]
    impl Handler for Echo {
        fn tools(&self) -> Vec<ToolSpec> {
            vec![ToolSpec {
                name: "echo".into(),
                description: "says it back".into(),
                schema: json!({"type": "object"}),
            }]
        }

        async fn call(&self, name: &str, arguments: Value) -> Output {
            Output::ok(format!(
                "{name}: {}",
                arguments["text"].as_str().unwrap_or("")
            ))
        }
    }

    /// Our client against our server, over in-memory pipes.
    #[tokio::test]
    async fn client_and_server_talk() {
        let (client_end, server_end) = tokio::io::duplex(1 << 16);
        let (sr, sw) = tokio::io::split(server_end);
        tokio::spawn(serve(sr, sw, Arc::new(Echo)));
        let (cr, cw) = tokio::io::split(client_end);
        let client = Client::connect("t", Box::new(cw), cr, None, None)
            .await
            .unwrap();
        let server = Server::connected("t", client, TIMEOUT);
        let tools = server.tools(1000).await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].spec().name, "mcp__t__echo");
        let dir = tempfile::tempdir().unwrap();
        let ctx = crate::tools::testing::context(dir.path());
        let out = tools[0].run(json!({"text": "hi"}), &ctx).await;
        assert_eq!(out.content, "echo: hi");
        assert!(out.untrusted, "a server's answers taint");
        assert!(
            server
                .request("nope", json!({}))
                .await
                .unwrap_err()
                .contains("unknown method")
        );
        // Our server offers no resources or prompts.
        assert!(server.resources().await.is_err());
    }

    #[test]
    fn backoff_grows_and_stops_growing() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(2), Duration::from_secs(2));
        assert_eq!(backoff(4), Duration::from_secs(8));
        assert_eq!(backoff(10), Duration::from_secs(30));
    }

    #[test]
    fn long_answers_are_cut_with_a_note() {
        let short = "fine".to_string();
        assert_eq!(cap_output(short.clone(), 100), short);
        let long = "é".repeat(100);
        let cut = cap_output(long, 51);
        assert!(cut.starts_with(&"é".repeat(25)), "{cut}");
        assert!(cut.contains("was 200 characters; these are the first 50"));
        assert!(cut.contains("max_output_tokens"));
        assert_eq!(output_cap(Some(1000)), 4000);
        assert_eq!(output_cap(Some(1)), 400, "a floor");
    }

    #[test]
    fn prompt_arguments_in_order() {
        let p = Prompt {
            name: "review".into(),
            description: String::new(),
            arguments: vec![
                PromptArg {
                    name: "pr".into(),
                    description: "the number".into(),
                    required: true,
                },
                PromptArg {
                    name: "focus".into(),
                    description: String::new(),
                    required: false,
                },
            ],
        };
        assert_eq!(p.hint(), "<pr> [focus]");
        let a = p.arguments_from("456 error handling").unwrap();
        assert_eq!(a["pr"], "456");
        assert_eq!(a["focus"], "error handling");
        let a = p.arguments_from("7").unwrap();
        assert_eq!(a.len(), 1);
        let e = p.arguments_from("").unwrap_err();
        assert!(e.contains("<pr>") && e.contains("the number"), "{e}");
    }
}
