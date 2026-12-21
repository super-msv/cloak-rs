//! Anthropic's Messages API, natively: streaming, tool use, prompt caching
//! on the stable prefix (tools and system prompt, then the conversation so
//! far), thinking and effort.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{
    Assembler, Block, Event, Message, ModelError, Provider, Reply, Request, Role, StopReason,
    Transport, sse, with_retries,
};
use cloak_reqwest::vault::Zeroizing;

/// The API's address.
pub const DEFAULT_BASE: &str = "https://api.anthropic.com";
/// The API version sent.
pub const VERSION: &str = "2023-06-01";

/// How the model thinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thinking {
    /// The model decides how much (current models), with a readable
    /// summary streamed.
    Adaptive,
    /// A fixed budget of tokens (older models).
    Budget(u32),
    /// Not asked for (the API's default for the model).
    Default,
}

/// The Messages API.
pub struct Anthropic {
    base_url: String,
    key: Zeroizing<String>,
    transport: Arc<dyn Transport>,
    /// How the model thinks.
    pub thinking: Thinking,
    /// Stream tool inputs as they're written (off for proxies that reject
    /// the field).
    pub eager_tools: bool,
}

impl Anthropic {
    /// The API at `base_url` with this key.
    pub fn new(base_url: &str, key: Zeroizing<String>, transport: Arc<dyn Transport>) -> Anthropic {
        Anthropic {
            base_url: base_url.trim_end_matches('/').to_string(),
            key,
            transport,
            thinking: Thinking::Adaptive,
            eager_tools: true,
        }
    }

    /// The JSON body for a request. Cache breakpoints: the system prompt
    /// (which covers the tools before it) and the last message (so the
    /// next request reads the whole conversation so far from the cache).
    pub fn body(&self, r: &Request<'_>) -> Value {
        let mut messages: Vec<Value> = r.messages.iter().filter_map(convert).collect();
        if let Some(last) = messages
            .last_mut()
            .and_then(|m| m["content"].as_array_mut())
            .and_then(|c| c.last_mut())
        {
            last["cache_control"] = json!({"type": "ephemeral"});
        }
        let mut body = json!({
            "model": r.model,
            "max_tokens": r.max_tokens,
            "stream": true,
            "system": [{"type": "text", "text": r.system, "cache_control": {"type": "ephemeral"}}],
            "messages": messages,
        });
        if !r.tools.is_empty() {
            body["tools"] = r
                .tools
                .iter()
                .map(|t| {
                    if let Some((w, h)) = r.computer
                        && t.name == crate::computer::TOOL
                    {
                        return computer_tool(r.model, w, h);
                    }
                    let mut tool = json!({
                        "name": t.name, "description": t.description, "input_schema": t.schema,
                    });
                    if self.eager_tools {
                        tool["eager_input_streaming"] = true.into();
                    }
                    tool
                })
                .collect();
        }
        match self.thinking {
            Thinking::Adaptive => {
                body["thinking"] = json!({"type": "adaptive", "display": "summarized"});
                if let Some(e) = r.effort {
                    body["output_config"] = json!({"effort": e.as_str()});
                }
            }
            Thinking::Budget(n) => {
                body["thinking"] = json!({"type": "enabled", "budget_tokens": n});
            }
            Thinking::Default => {
                if let Some(e) = r.effort {
                    body["output_config"] = json!({"effort": e.as_str()});
                }
            }
        }
        body
    }

    async fn attempt(
        &self,
        r: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        let mut headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("x-api-key".to_string(), self.key.to_string()),
            ("anthropic-version".to_string(), VERSION.to_string()),
        ];
        if r.computer.is_some() && r.tools.iter().any(|t| t.name == crate::computer::TOOL) {
            headers.push((
                "anthropic-beta".to_string(),
                computer_version(r.model).1.to_string(),
            ));
        }
        let body = serde_json::to_vec(&self.body(r)).expect("serializes");
        let url = format!("{}/v1/messages", self.base_url);
        let stream = self.transport.post(&url, &headers, body).await?;
        let mut parser = Parser::default();
        let result = sse::drive(stream, cancel, |e| parser.event(&e.event, &e.data, events)).await;
        match result {
            Err(e) if !parser.started && !e.cancelled => Err(ModelError {
                retryable: true,
                ..e
            }),
            Err(e) => Err(e),
            Ok(()) => Ok(parser.asm.finish()),
        }
    }
}

/// The version of Anthropic's computer tool for `model`, and the beta
/// header that turns it on: `computer_20251124` (with zoom) for Opus 4.5
/// and the models after it, `computer_20250124` before.
pub fn computer_version(model: &str) -> (&'static str, &'static str) {
    let lower = model.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split(['-', '.', '@', ':']).collect();
    let family = parts
        .iter()
        .position(|p| matches!(*p, "opus" | "sonnet" | "haiku"));
    let num = |s: Option<&&str>| s.and_then(|s| s.parse::<u32>().ok()).filter(|n| *n < 100);
    // `claude-opus-4-5`: the version after the family; `claude-3-7-sonnet`:
    // before it.
    let (major, minor) = match family {
        Some(i) => match num(parts.get(i + 1)) {
            Some(m) => (m, num(parts.get(i + 2)).unwrap_or(0)),
            None if i >= 2 => (
                num(parts.get(i - 2)).unwrap_or(0),
                num(parts.get(i - 1)).unwrap_or(0),
            ),
            None => (num(parts.get(i.wrapping_sub(1))).unwrap_or(0), 0),
        },
        None => (0, 0),
    };
    let opus = family.is_some_and(|i| parts[i] == "opus");
    let newer = major >= 5 || (major == 4 && (minor >= 6 || (opus && minor >= 5)));
    if newer {
        ("computer_20251124", "computer-use-2025-11-24")
    } else {
        ("computer_20250124", "computer-use-2025-01-24")
    }
}

/// Anthropic's own computer tool, for a display of `w`×`h`.
pub fn computer_tool(model: &str, w: u32, h: u32) -> Value {
    let (version, _) = computer_version(model);
    let mut t = json!({
        "type": version,
        "name": crate::computer::TOOL,
        "display_width_px": w,
        "display_height_px": h,
    });
    if version == "computer_20251124" {
        t["enable_zoom"] = true.into();
    }
    t
}

fn convert(m: &Message) -> Option<Value> {
    // A tool's images go in its result.
    let mut nested: std::collections::HashMap<&str, Vec<Value>> = Default::default();
    let results: std::collections::HashSet<&str> = m
        .content
        .iter()
        .filter_map(|b| match b {
            Block::ToolResult { id, .. } => Some(id.as_str()),
            _ => None,
        })
        .collect();
    for b in &m.content {
        if let Block::Image {
            media_type,
            data,
            tool: Some(t),
            ..
        } = b
            && results.contains(t.as_str())
        {
            nested
                .entry(t.as_str())
                .or_default()
                .push(json!({"type": "image", "source": {
                    "type": "base64", "media_type": media_type, "data": data,
                }}));
        }
    }
    let content: Vec<Value> = m
        .content
        .iter()
        .filter_map(|b| match b {
            Block::Text { text } if text.is_empty() => None,
            Block::Text { text } => Some(json!({"type": "text", "text": text})),
            // Only the API's own reasoning (signed) goes back.
            Block::Thinking {
                text,
                signature: Some(sig),
            } if !sig.starts_with(super::gemini::SIGNATURE) => {
                Some(json!({"type": "thinking", "thinking": text, "signature": sig}))
            }
            Block::Thinking { .. } => None,
            Block::ToolUse { id, name, input } => {
                Some(json!({"type": "tool_use", "id": id, "name": name, "input": input}))
            }
            Block::ToolResult {
                id,
                content,
                is_error,
            } => Some(match nested.get(id.as_str()) {
                Some(images) => {
                    let mut parts = vec![json!({"type": "text", "text": content})];
                    parts.extend(images.iter().cloned());
                    json!({
                        "type": "tool_result", "tool_use_id": id, "content": parts,
                        "is_error": is_error,
                    })
                }
                None => json!({
                    "type": "tool_result", "tool_use_id": id, "content": content,
                    "is_error": is_error,
                }),
            }),
            Block::Image { tool: Some(t), .. } if nested.contains_key(t.as_str()) => None,
            Block::Image {
                media_type, data, ..
            } => Some(json!({"type": "image", "source": {
                "type": "base64", "media_type": media_type, "data": data,
            }})),
        })
        .collect();
    if content.is_empty() {
        return None;
    }
    let role = match m.role {
        Role::User => "user",
        Role::Assistant => "assistant",
    };
    Some(json!({"role": role, "content": content}))
}

/// Parses the event stream.
#[derive(Default)]
pub struct Parser {
    /// The reply so far.
    pub asm: Assembler,
    /// Whether the message started (failures after that aren't retried).
    pub started: bool,
}

impl Parser {
    /// Takes one event.
    pub fn event(
        &mut self,
        event: &str,
        data: &str,
        events: &UnboundedSender<Event>,
    ) -> Result<bool, ModelError> {
        if data.trim().is_empty() {
            return Ok(true);
        }
        let v: Value = serde_json::from_str(data)
            .map_err(|e| ModelError::fatal(format!("unreadable stream data ({e}): {data}")))?;
        let kind = v["type"].as_str().unwrap_or(event);
        match kind {
            "message_start" => {
                self.started = true;
                let u = &v["message"]["usage"];
                self.asm.usage.input = u["input_tokens"].as_u64().unwrap_or(0);
                self.asm.usage.cache_read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                self.asm.usage.cache_write = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                self.asm.usage.output = u["output_tokens"].as_u64().unwrap_or(0);
                let _ = events.send(Event::Usage(self.asm.usage));
            }
            "content_block_start" => {
                let b = &v["content_block"];
                match b["type"].as_str() {
                    Some("tool_use") => {
                        let id = b["id"].as_str().unwrap_or_default();
                        let name = b["name"].as_str().unwrap_or_default();
                        self.asm.tool_start(id, name);
                        let _ = events.send(Event::ToolStart {
                            id: id.into(),
                            name: name.into(),
                        });
                    }
                    Some("thinking") => {
                        self.asm.thinking("");
                        if let Some(t) = b["thinking"].as_str().filter(|t| !t.is_empty()) {
                            self.asm.thinking(t);
                        }
                    }
                    Some("text") => {
                        self.asm.break_block();
                        if let Some(t) = b["text"].as_str().filter(|t| !t.is_empty()) {
                            self.asm.text(t);
                            let _ = events.send(Event::Text(t.into()));
                        }
                    }
                    // TODO(polish): redacted_thinking blocks (kept and sent
                    // back as they came).
                    _ => {}
                }
            }
            "content_block_delta" => {
                let d = &v["delta"];
                match d["type"].as_str() {
                    Some("text_delta") => {
                        let t = d["text"].as_str().unwrap_or_default();
                        self.asm.text(t);
                        let _ = events.send(Event::Text(t.into()));
                    }
                    Some("input_json_delta") => {
                        let t = d["partial_json"].as_str().unwrap_or_default();
                        self.asm.tool_input(None, t);
                        let _ = events.send(Event::ToolInput(t.into()));
                    }
                    Some("thinking_delta") => {
                        let t = d["thinking"].as_str().unwrap_or_default();
                        self.asm.thinking(t);
                        let _ = events.send(Event::Thinking(t.into()));
                    }
                    Some("signature_delta") => {
                        self.asm
                            .signature(d["signature"].as_str().unwrap_or_default());
                    }
                    _ => {}
                }
            }
            "message_delta" => {
                if let Some(r) = v["delta"]["stop_reason"].as_str() {
                    self.asm.stop = Some(match r {
                        "end_turn" | "stop_sequence" => StopReason::EndTurn,
                        "tool_use" => StopReason::ToolUse,
                        "max_tokens" => StopReason::MaxTokens,
                        "refusal" => StopReason::Refusal,
                        other => StopReason::Other(other.into()),
                    });
                }
                if let Some(n) = v["usage"]["output_tokens"].as_u64() {
                    self.asm.usage.output = n;
                    let _ = events.send(Event::Usage(self.asm.usage));
                }
            }
            "message_stop" => return Ok(false),
            "error" => {
                let kind = v["error"]["type"].as_str().unwrap_or("error");
                let msg = v["error"]["message"].as_str().unwrap_or("unknown error");
                let retryable =
                    matches!(kind, "overloaded_error" | "api_error" | "rate_limit_error");
                return Err(ModelError {
                    retryable,
                    ..ModelError::fatal(format!("{kind}: {msg}"))
                });
            }
            _ => {}
        }
        Ok(true)
    }
}

#[async_trait::async_trait]
impl Provider for Anthropic {
    fn vision(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "anthropic"
    }

    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        with_retries(events, cancel, || self.attempt(request, events, cancel)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::transport::Recorded;
    use crate::model::{Effort, ToolSpec};

    #[tokio::test]
    async fn streams_thinking_text_and_tools() {
        let fixture = include_bytes!("../../tests/fixtures/anthropic_tools.sse").to_vec();
        let t = Arc::new(Recorded::new(vec![Ok(fixture)]));
        let p = Anthropic::new(DEFAULT_BASE, Zeroizing::new("sk-test".into()), t.clone());
        let tools = vec![ToolSpec {
            name: "read".into(),
            description: "read".into(),
            schema: json!({"type": "object"}),
        }];
        let msgs = vec![Message::user("read main")];
        let req = Request {
            model: "claude-opus-5-5",
            system: "sys",
            tools: &tools,
            messages: &msgs,
            max_tokens: 64000,
            effort: Some(Effort::High),
            computer: None,
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let r = p.send(&req, &tx, &CancellationToken::new()).await.unwrap();
        assert_eq!(r.stop, StopReason::ToolUse);
        assert_eq!(r.message.text(), "I'll read it.");
        match &r.message.content[0] {
            Block::Thinking { text, signature } => {
                assert_eq!(text, "Need the file.");
                assert_eq!(signature.as_deref(), Some("sig123"));
            }
            b => panic!("{b:?}"),
        }
        assert_eq!(r.message.tool_uses()[0].2, json!({"path": "src/main.rs"}));
        assert_eq!(r.usage.input, 10);
        assert_eq!(r.usage.cache_read, 2000);
        assert_eq!(r.usage.cache_write, 5);
        assert_eq!(r.usage.output, 42);

        let sent = t.sent.lock().unwrap();
        assert_eq!(sent[0].url, "https://api.anthropic.com/v1/messages");
        assert!(
            sent[0]
                .headers
                .iter()
                .any(|(k, v)| k == "anthropic-version" && v == VERSION)
        );
        let body = sent[0].json();
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(
            body["messages"][0]["content"][0]["cache_control"]["type"],
            "ephemeral"
        );
        assert_eq!(body["thinking"]["type"], "adaptive");
        assert_eq!(body["output_config"]["effort"], "high");
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
    }

    #[test]
    fn history_keeps_signed_thinking_only() {
        let p = Anthropic::new(
            DEFAULT_BASE,
            Zeroizing::new(String::new()),
            Arc::new(Recorded::default()),
        );
        let msgs = vec![
            Message::user("x"),
            Message {
                role: Role::Assistant,
                content: vec![
                    Block::Thinking {
                        text: "a".into(),
                        signature: Some("s".into()),
                    },
                    Block::Thinking {
                        text: "local".into(),
                        signature: None,
                    },
                    Block::ToolUse {
                        id: "t".into(),
                        name: "read".into(),
                        input: json!({}),
                    },
                ],
            },
            Message {
                role: Role::User,
                content: vec![Block::ToolResult {
                    id: "t".into(),
                    content: "ok".into(),
                    is_error: false,
                }],
            },
        ];
        let mut p2 = p;
        p2.thinking = Thinking::Budget(2048);
        let body = p2.body(&Request {
            model: "m",
            system: "s",
            tools: &[],
            messages: &msgs,
            max_tokens: 8000,
            effort: Some(Effort::Low),
            computer: None,
        });
        let assistant = body["messages"][1]["content"].as_array().unwrap();
        assert_eq!(assistant.len(), 2);
        assert_eq!(assistant[0]["signature"], "s");
        assert_eq!(body["messages"][2]["content"][0]["tool_use_id"], "t");
        assert_eq!(body["thinking"]["budget_tokens"], 2048);
        assert!(body.get("output_config").is_none());
    }

    #[tokio::test]
    async fn overloaded_before_start_is_retried() {
        let overloaded = b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n".to_vec();
        let ok = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_vec();
        let t = Arc::new(Recorded::new(vec![Ok(overloaded), Ok(ok)]));
        let p = Anthropic::new(DEFAULT_BASE, Zeroizing::new("k".into()), t.clone());
        let msgs = vec![Message::user("x")];
        let req = Request {
            model: "m",
            system: "s",
            tools: &[],
            messages: &msgs,
            max_tokens: 10,
            effort: None,
            computer: None,
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let r = p.send(&req, &tx, &CancellationToken::new()).await.unwrap();
        assert_eq!(r.message.text(), "ok");
        assert_eq!(t.sent.lock().unwrap().len(), 2);
    }

    #[test]
    fn images_are_base64_blocks() {
        let mut m = Message::user("what is it?");
        m.content.push(Block::Image {
            media_type: "image/jpeg".into(),
            data: "QUJD".into(),
            name: "a.jpg".into(),
            tool: None,
        });
        let v = convert(&m).unwrap();
        assert_eq!(v["content"][1]["type"], "image");
        assert_eq!(v["content"][1]["source"]["type"], "base64");
        assert_eq!(v["content"][1]["source"]["media_type"], "image/jpeg");
        assert_eq!(v["content"][1]["source"]["data"], "QUJD");
        // The file's name stays here.
        assert!(!v.to_string().contains("a.jpg"));
    }

    #[test]
    fn computer_versions() {
        assert_eq!(computer_version("claude-opus-4-5").0, "computer_20251124");
        assert_eq!(computer_version("claude-opus-5-5").0, "computer_20251124");
        assert_eq!(computer_version("claude-sonnet-4-6").0, "computer_20251124");
        assert_eq!(computer_version("claude-sonnet-5").0, "computer_20251124");
        assert_eq!(computer_version("claude-sonnet-4-5").0, "computer_20250124");
        assert_eq!(
            computer_version("claude-3-7-sonnet-latest").0,
            "computer_20250124"
        );
        assert_eq!(
            computer_version("claude-opus-4-1-20250805").0,
            "computer_20250124"
        );
        assert_eq!(
            computer_version("claude-opus-4-5").1,
            "computer-use-2025-11-24"
        );
        let t = computer_tool("claude-opus-5-5", 1280, 800);
        assert_eq!(t["display_width_px"], 1280);
        assert_eq!(t["enable_zoom"], true);
        assert!(
            computer_tool("claude-sonnet-4-5", 1, 1)
                .get("enable_zoom")
                .is_none()
        );
    }

    /// The computer tool goes as Anthropic's own, with its beta header;
    /// its screenshot goes inside its result.
    #[tokio::test]
    async fn the_computer_tool_is_native() {
        let ok = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_vec();
        let t = Arc::new(Recorded::new(vec![Ok(ok)]));
        let p = Anthropic::new(DEFAULT_BASE, Zeroizing::new("k".into()), t.clone());
        let tools = vec![
            ToolSpec {
                name: "read".into(),
                description: "read".into(),
                schema: json!({"type": "object"}),
            },
            ToolSpec {
                name: crate::computer::TOOL.into(),
                description: "use a computer".into(),
                schema: json!({"type": "object"}),
            },
        ];
        let msgs = vec![
            Message::user("look"),
            Message {
                role: crate::model::Role::Assistant,
                content: vec![Block::ToolUse {
                    id: "c1".into(),
                    name: "computer".into(),
                    input: json!({"action": "screenshot"}),
                }],
            },
            Message {
                role: crate::model::Role::User,
                content: vec![
                    Block::ToolResult {
                        id: "c1".into(),
                        content: "1280×800".into(),
                        is_error: false,
                    },
                    Block::Image {
                        media_type: "image/png".into(),
                        data: "UE5H".into(),
                        name: "computer-screenshot.png".into(),
                        tool: Some("c1".into()),
                    },
                ],
            },
        ];
        let req = Request {
            model: "claude-opus-5-5",
            system: "s",
            tools: &tools,
            messages: &msgs,
            max_tokens: 10,
            effort: None,
            computer: Some((1280, 800)),
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let _ = p.send(&req, &tx, &CancellationToken::new()).await;
        let sent = t.sent.lock().unwrap();
        assert!(
            sent[0]
                .headers
                .iter()
                .any(|(k, v)| k == "anthropic-beta" && v == "computer-use-2025-11-24")
        );
        let body = sent[0].json();
        assert_eq!(body["tools"][0]["name"], "read");
        assert_eq!(body["tools"][1]["type"], "computer_20251124");
        assert_eq!(body["tools"][1]["display_height_px"], 800);
        let last = &body["messages"][2]["content"];
        assert_eq!(last.as_array().unwrap().len(), 1, "{last}");
        assert_eq!(last[0]["type"], "tool_result");
        assert_eq!(last[0]["content"][0]["text"], "1280×800");
        assert_eq!(last[0]["content"][1]["type"], "image");
        assert_eq!(last[0]["content"][1]["source"]["data"], "UE5H");
        // Not native: an ordinary function.
        let body = p.body(&Request {
            computer: None,
            ..req
        });
        assert_eq!(body["tools"][1]["name"], "computer");
        assert!(body["tools"][1]["input_schema"].is_object());
    }
}
