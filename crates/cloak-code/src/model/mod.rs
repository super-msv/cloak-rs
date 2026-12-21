//! Models: one conversation format, and a [`Provider`] per API that turns
//! it into requests, streams the answer back as [`Event`]s and assembles
//! the reply.
//!
//! Every provider sends its HTTP through a [`Transport`], which is how the
//! route is chosen (local directly, cloud through the VPN or Tor: see
//! [`crate::net`]) and how tests feed recorded streams in.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

pub mod anthropic;
pub mod bedrock;
pub mod eventstream;
pub mod fake;
pub mod gemini;
pub mod openai;
pub mod prices;
pub mod responses;
pub mod sigv4;
pub mod sse;
pub mod transport;

pub use transport::{ByteStream, HttpTransport, Meter, Transport};

/// Who said it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The person, and tool results.
    User,
    /// The model.
    Assistant,
}

/// One piece of a message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    /// Text.
    Text {
        /// The text.
        text: String,
    },
    /// The model's reasoning, kept to send back unchanged (some APIs need
    /// it, with its signature, to continue after a tool call).
    Thinking {
        /// The visible reasoning (may be empty or a summary).
        text: String,
        /// The provider's signature over it, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    /// The model asks to run a tool.
    ToolUse {
        /// The call's id, echoed in its result.
        id: String,
        /// The tool.
        name: String,
        /// Its arguments.
        input: Value,
    },
    /// What a tool returned.
    ToolResult {
        /// The call's id.
        id: String,
        /// The output, as text.
        content: String,
        /// Whether it failed.
        #[serde(default)]
        is_error: bool,
    },
    /// An image (only pixels: [`crate::images`] took its metadata off).
    /// In a user message, after any tool results.
    Image {
        /// `image/png` or `image/jpeg`.
        media_type: String,
        /// The image, base64.
        data: String,
        /// The file's name, for people (not sent to the model).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        name: String,
        /// The tool call it came from (its id), if a tool returned it:
        /// APIs that take images in tool results put it there.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool: Option<String>,
    },
}

/// A message in the conversation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Who.
    pub role: Role,
    /// What.
    pub content: Vec<Block>,
}

impl Message {
    /// A user message of plain text.
    pub fn user(text: impl Into<String>) -> Message {
        Message {
            role: Role::User,
            content: vec![Block::Text { text: text.into() }],
        }
    }

    /// An assistant message of plain text.
    pub fn assistant(text: impl Into<String>) -> Message {
        Message {
            role: Role::Assistant,
            content: vec![Block::Text { text: text.into() }],
        }
    }

    /// The text blocks, joined.
    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter_map(|b| match b {
                Block::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("")
    }

    /// Its images.
    pub fn images(&self) -> impl Iterator<Item = &Block> {
        self.content
            .iter()
            .filter(|b| matches!(b, Block::Image { .. }))
    }

    /// About how long it is as JSON, for token estimates: an image counts
    /// as [`crate::images::IMAGE_CHARS`], not its base64 length.
    pub fn approx_len(&self) -> usize {
        let json = serde_json::to_string(self).map_or(0, |s| s.len());
        self.content.iter().fold(json, |n, b| match b {
            Block::Image { data, .. } => n.saturating_sub(data.len()) + crate::images::IMAGE_CHARS,
            _ => n,
        })
    }

    /// The tool calls in it.
    pub fn tool_uses(&self) -> Vec<(String, String, Value)> {
        self.content
            .iter()
            .filter_map(|b| match b {
                Block::ToolUse { id, name, input } => {
                    Some((id.clone(), name.clone(), input.clone()))
                }
                _ => None,
            })
            .collect()
    }
}

/// A tool as the model sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    /// Its name.
    pub name: String,
    /// What it does, for the model.
    pub description: String,
    /// JSON Schema of its input.
    pub schema: Value,
}

/// How hard the model should think.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    /// Quick.
    Low,
    /// The usual.
    #[default]
    Medium,
    /// Careful.
    High,
    /// More careful (APIs without it get `high`).
    Xhigh,
    /// As much as it takes.
    Max,
}

impl Effort {
    /// Its name.
    pub fn as_str(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
            Effort::Xhigh => "xhigh",
            Effort::Max => "max",
        }
    }

    /// Parses a name.
    pub fn parse(s: &str) -> Option<Effort> {
        Some(match s.to_ascii_lowercase().as_str() {
            "low" => Effort::Low,
            "medium" | "med" => Effort::Medium,
            "high" => Effort::High,
            "xhigh" => Effort::Xhigh,
            "max" => Effort::Max,
            _ => return None,
        })
    }

    /// The three levels most APIs take (`low`, `medium`, `high`).
    pub fn three(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            _ => "high",
        }
    }
}

/// One request to a model.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The model's id.
    pub model: &'a str,
    /// The system prompt: the same for the whole session (cache friendly).
    pub system: &'a str,
    /// The tools: the same for the whole session.
    pub tools: &'a [ToolSpec],
    /// The conversation.
    pub messages: &'a [Message],
    /// Most tokens to write.
    pub max_tokens: u32,
    /// Thinking effort, where the API takes one.
    pub effort: Option<Effort>,
    /// The display size of the `computer` tool among `tools`, when the
    /// provider should offer it as its own computer tool (Anthropic's,
    /// OpenAI's) rather than as a function.
    pub computer: Option<(u32, u32)>,
}

/// Tokens used by one reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Input tokens (not counting cache reads).
    pub input: u64,
    /// Output tokens.
    pub output: u64,
    /// Input tokens read from the prompt cache.
    pub cache_read: u64,
    /// Input tokens written to the prompt cache.
    pub cache_write: u64,
}

impl Usage {
    /// Adds another's counts.
    pub fn add(&mut self, other: &Usage) {
        self.input += other.input;
        self.output += other.output;
        self.cache_read += other.cache_read;
        self.cache_write += other.cache_write;
    }

    /// Everything the model read for this reply.
    pub fn context(&self) -> u64 {
        self.input + self.cache_read + self.cache_write
    }
}

/// Why the model stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StopReason {
    /// It was done.
    #[default]
    EndTurn,
    /// It wants tools run.
    ToolUse,
    /// It hit the token limit.
    MaxTokens,
    /// It declined.
    Refusal,
    /// Something else, as the API said it.
    Other(String),
}

/// A finished reply.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    /// The assistant's message.
    pub message: Message,
    /// What it cost.
    pub usage: Usage,
    /// Why it stopped.
    pub stop: StopReason,
}

/// What streams in while the model answers.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// More text.
    Text(String),
    /// More (summarized) reasoning.
    Thinking(String),
    /// A tool call started.
    ToolStart {
        /// Its id.
        id: String,
        /// The tool.
        name: String,
    },
    /// More of a tool call's input (JSON text).
    ToolInput(String),
    /// Usage so far.
    Usage(Usage),
    /// A retry after a failure, in this long.
    Retrying {
        /// Why.
        reason: String,
        /// How long until it tries again.
        wait: Duration,
    },
}

/// Why a request failed.
#[derive(Clone, Debug, PartialEq)]
pub struct ModelError {
    /// What went wrong, for the user.
    pub message: String,
    /// Whether trying again may work (rate limits, overload, dropped
    /// connections).
    pub retryable: bool,
    /// How long the API asked us to wait.
    pub retry_after: Option<Duration>,
    /// It was cancelled (Esc).
    pub cancelled: bool,
}

impl ModelError {
    /// A failure that won't go away by retrying.
    pub fn fatal(message: impl Into<String>) -> ModelError {
        ModelError {
            message: message.into(),
            retryable: false,
            retry_after: None,
            cancelled: false,
        }
    }

    /// A failure that may.
    pub fn retryable(message: impl Into<String>) -> ModelError {
        ModelError {
            retryable: true,
            ..ModelError::fatal(message)
        }
    }

    /// Cancelled by the user.
    pub fn cancelled() -> ModelError {
        ModelError {
            cancelled: true,
            ..ModelError::fatal("interrupted")
        }
    }

    /// For an HTTP error status and its body.
    pub fn http(status: u16, body: &str, retry_after: Option<Duration>) -> ModelError {
        let detail = error_detail(body);
        let retryable = matches!(status, 408 | 409 | 425 | 429 | 500..=599);
        let hint = match status {
            401 | 403 => " (check the key: `cloak code login PROVIDER`)",
            404 => " (check the model name and the base URL)",
            _ => "",
        };
        ModelError {
            message: format!("HTTP {status}: {detail}{hint}"),
            retryable,
            retry_after,
            cancelled: false,
        }
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ModelError {}

/// The useful part of an error body: `error.message` or `message` in
/// JSON, else the start of the text.
pub fn error_detail(body: &str) -> String {
    if let Ok(mut v) = serde_json::from_str::<Value>(body) {
        // Gemini's streaming endpoint wraps its error in an array.
        if let Value::Array(a) = &mut v
            && a.len() == 1
        {
            v = a.remove(0);
        }
        let m = v
            .pointer("/error/message")
            .or_else(|| v.get("message"))
            .or_else(|| v.get("Message"))
            .or_else(|| v.get("error"));
        if let Some(Value::String(s)) = m {
            return s.clone();
        }
    }
    let t = body.trim();
    if t.is_empty() {
        "(no details)".into()
    } else {
        t.chars().take(300).collect()
    }
}

/// The messages as `provider` can take them: images become a line of
/// text for a model without vision (one picked after they were sent).
pub fn for_provider<'a>(
    messages: &'a [Message],
    provider: &dyn Provider,
) -> std::borrow::Cow<'a, [Message]> {
    let any = messages.iter().any(|m| m.images().next().is_some());
    if !any || provider.vision() {
        return std::borrow::Cow::Borrowed(messages);
    }
    std::borrow::Cow::Owned(
        messages
            .iter()
            .map(|m| Message {
                role: m.role,
                content: m
                    .content
                    .iter()
                    .map(|b| match b {
                        Block::Image { name, .. } => Block::Text {
                            text: format!("[an image ({name}) this model can't see]"),
                        },
                        b => b.clone(),
                    })
                    .collect(),
            })
            .collect(),
    )
}

/// A model API.
#[async_trait::async_trait]
pub trait Provider: Send + Sync {
    /// The provider's name in the config (`anthropic`, `ollama`, ...).
    fn name(&self) -> &str;

    /// Sends a request and streams the reply: `events` gets text and tool
    /// calls as they come; the result is the whole reply. Stops early,
    /// with a cancelled error, when `cancel` fires.
    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError>;

    /// Whether it takes images ([`Block::Image`]). Without, images are
    /// refused before anything is sent.
    fn vision(&self) -> bool {
        false
    }

    /// How many tokens `model`'s context holds, as the provider lists it
    /// (`None`: it doesn't say).
    async fn window(&self, _model: &str) -> Option<u64> {
        None
    }

    /// The model a subagent (`agent`, started for `description`) uses
    /// when it inherits this one, if that isn't this one itself: the
    /// scripted model gives agents scripts of their own.
    fn for_subagent(
        &self,
        _agent: &str,
        _description: &str,
    ) -> Option<std::sync::Arc<dyn Provider>> {
        None
    }
}

/// Builds a reply from streamed pieces: the parsers of every provider
/// share it.
#[derive(Default, Debug)]
pub struct Assembler {
    blocks: Vec<Partial>,
    /// Usage so far.
    pub usage: Usage,
    /// Why it stopped, once known.
    pub stop: Option<StopReason>,
}

#[derive(Debug)]
enum Partial {
    Text(String),
    Thinking(String, Option<String>),
    Tool {
        id: String,
        name: String,
        json: String,
    },
}

impl Assembler {
    /// Appends text, to the current text block or a new one.
    pub fn text(&mut self, s: &str) {
        match self.blocks.last_mut() {
            Some(Partial::Text(t)) => t.push_str(s),
            _ => self.blocks.push(Partial::Text(s.to_string())),
        }
    }

    /// Appends reasoning.
    pub fn thinking(&mut self, s: &str) {
        match self.blocks.last_mut() {
            Some(Partial::Thinking(t, _)) => t.push_str(s),
            _ => self.blocks.push(Partial::Thinking(s.to_string(), None)),
        }
    }

    /// Sets the signature of the current reasoning block.
    pub fn signature(&mut self, s: &str) {
        match self.blocks.last_mut() {
            Some(Partial::Thinking(_, sig)) => sig.get_or_insert_with(String::new).push_str(s),
            _ => self
                .blocks
                .push(Partial::Thinking(String::new(), Some(s.to_string()))),
        }
    }

    /// Starts a new block (so the next text doesn't join the last one).
    pub fn break_block(&mut self) {
        self.blocks.push(Partial::Text(String::new()));
    }

    /// Starts a tool call.
    pub fn tool_start(&mut self, id: &str, name: &str) {
        self.blocks.push(Partial::Tool {
            id: id.to_string(),
            name: name.to_string(),
            json: String::new(),
        });
    }

    /// Appends to the input of tool call `index` among tool calls (or the
    /// last one if `None`).
    pub fn tool_input(&mut self, index: Option<usize>, s: &str) {
        let mut tools = self
            .blocks
            .iter_mut()
            .filter_map(|b| match b {
                Partial::Tool { json, .. } => Some(json),
                _ => None,
            })
            .collect::<Vec<_>>();
        let target = match index {
            Some(i) => tools.get_mut(i).map(|j| &mut **j),
            None => tools.pop(),
        };
        if let Some(json) = target {
            json.push_str(s);
        }
    }

    /// Number of tool calls so far.
    pub fn tool_count(&self) -> usize {
        self.blocks
            .iter()
            .filter(|b| matches!(b, Partial::Tool { .. }))
            .count()
    }

    /// The finished reply. A tool call whose input isn't valid JSON (cut
    /// off at the token limit, say) gets an `_invalid_json` input, so the
    /// tool host answers with an error instead of running it.
    pub fn finish(self) -> Reply {
        let mut content = Vec::new();
        let mut has_tools = false;
        for b in self.blocks {
            match b {
                Partial::Text(t) if t.is_empty() => {}
                Partial::Text(text) => content.push(Block::Text { text }),
                Partial::Thinking(text, signature) => {
                    content.push(Block::Thinking { text, signature })
                }
                Partial::Tool { id, name, json } => {
                    has_tools = true;
                    let input = if json.trim().is_empty() {
                        Value::Object(Default::default())
                    } else {
                        serde_json::from_str(&json)
                            .unwrap_or_else(|_| serde_json::json!({ "_invalid_json": json }))
                    };
                    content.push(Block::ToolUse { id, name, input });
                }
            }
        }
        let stop = match self.stop {
            Some(s) => s,
            None if has_tools => StopReason::ToolUse,
            None => StopReason::EndTurn,
        };
        Reply {
            message: Message {
                role: Role::Assistant,
                content,
            },
            usage: self.usage,
            stop,
        }
    }
}

/// Waits before retry `attempt` (0-based): exponential from half a second,
/// with jitter, at most 30 seconds, or what the API asked for.
pub fn backoff(attempt: u32, asked: Option<Duration>) -> Duration {
    if let Some(d) = asked {
        return d.min(Duration::from_secs(60));
    }
    let base = 500u64.saturating_mul(1 << attempt.min(6));
    let jitter = rand::random::<u64>() % (base / 2 + 1);
    Duration::from_millis((base + jitter).min(30_000))
}

/// How many times a request is tried before giving up.
pub const ATTEMPTS: u32 = 5;

/// Runs `attempt` until it succeeds, fails for good, or is cancelled,
/// waiting between tries. Only failures before anything streamed are
/// retried (the closure reports that by returning a retryable error).
pub async fn with_retries<F, Fut>(
    events: &UnboundedSender<Event>,
    cancel: &CancellationToken,
    mut attempt: F,
) -> Result<Reply, ModelError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Reply, ModelError>>,
{
    let mut n = 0;
    loop {
        let result = tokio::select! {
            r = attempt() => r,
            _ = cancel.cancelled() => return Err(ModelError::cancelled()),
        };
        match result {
            Err(e) if e.retryable && !e.cancelled && n + 1 < ATTEMPTS => {
                let wait = backoff(n, e.retry_after);
                let _ = events.send(Event::Retrying {
                    reason: e.message.clone(),
                    wait,
                });
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = cancel.cancelled() => return Err(ModelError::cancelled()),
                }
                n += 1;
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembler_joins_and_parses() {
        let mut a = Assembler::default();
        a.text("Hel");
        a.text("lo");
        a.tool_start("t1", "read");
        a.tool_input(None, "{\"path\":");
        a.tool_input(None, "\"a.rs\"}");
        a.tool_start("t2", "grep");
        a.tool_input(Some(1), "{\"pattern\":\"x\"");
        let r = a.finish();
        assert_eq!(r.stop, StopReason::ToolUse);
        assert_eq!(r.message.text(), "Hello");
        let tools = r.message.tool_uses();
        assert_eq!(tools[0].2["path"], "a.rs");
        // Cut off: marked invalid, not run.
        assert!(tools[1].2.get("_invalid_json").is_some());
    }

    #[test]
    fn http_errors() {
        let e = ModelError::http(429, r#"{"error":{"message":"slow down"}}"#, None);
        assert!(e.retryable && e.message.contains("slow down"));
        let e = ModelError::http(401, "nope", None);
        assert!(!e.retryable && e.message.contains("cloak code login"));
        assert!(ModelError::http(529, "", None).retryable);
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert!(backoff(0, None) >= Duration::from_millis(500));
        assert!(backoff(20, None) <= Duration::from_secs(30));
        assert_eq!(
            backoff(0, Some(Duration::from_secs(7))),
            Duration::from_secs(7)
        );
    }
}
