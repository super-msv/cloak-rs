//! OpenAI's Chat Completions API, which most servers speak: Ollama,
//! llama.cpp's server, LM Studio, vLLM, OpenRouter, and OpenAI itself.
//!
//! OpenAI's computer-use model, given the computer tool, goes through
//! the Responses API instead ([`super::responses`]).
//!
//! TODO(polish): the Responses API for every OpenAI model (reasoning
//! summaries, encrypted reasoning items carried between turns).

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{
    Assembler, Block, Event, Message, ModelError, Provider, Reply, Request, Role, StopReason,
    Transport, Usage, sse, with_retries,
};
use cloak_reqwest::vault::Zeroizing;

/// Which flavour of the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// A compatible server: `max_tokens`, no effort.
    Compatible,
    /// OpenAI itself: `max_completion_tokens`, `reasoning_effort`.
    OpenAi,
}

/// A Chat Completions endpoint.
pub struct OpenAi {
    name: String,
    base_url: String,
    key: Option<Zeroizing<String>>,
    transport: Arc<dyn Transport>,
    flavor: Flavor,
    headers: Vec<(String, String)>,
    vision: bool,
}

impl OpenAi {
    /// An endpoint at `base_url` (ending before `/chat/completions`).
    pub fn new(
        name: &str,
        base_url: &str,
        key: Option<Zeroizing<String>>,
        transport: Arc<dyn Transport>,
        flavor: Flavor,
    ) -> OpenAi {
        // OpenAI's models and OpenRouter take images (a text-only model
        // there answers with an error); other servers say so in
        // code.toml (`vision = true`).
        let vision = flavor == Flavor::OpenAi || base_url.contains("openrouter.ai");
        OpenAi {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            key,
            transport,
            flavor,
            headers: Vec::new(),
            vision,
        }
    }

    /// Whether the model takes images (`vision` in code.toml).
    pub fn vision(mut self, on: bool) -> OpenAi {
        self.vision = on;
        self
    }

    /// Adds a header to every request (one set under the provider's
    /// `headers` in code.toml).
    pub fn header(mut self, k: &str, v: &str) -> OpenAi {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    /// The JSON body for a request.
    pub fn body(&self, r: &Request<'_>) -> Value {
        let mut messages = vec![json!({"role": "system", "content": r.system})];
        for m in r.messages {
            messages.extend(convert(m));
        }
        let mut body = json!({
            "model": r.model,
            "stream": true,
            "stream_options": {"include_usage": true},
            "messages": messages,
        });
        if !r.tools.is_empty() {
            body["tools"] = r
                .tools
                .iter()
                .map(|t| {
                    json!({"type": "function", "function": {
                        "name": t.name, "description": t.description, "parameters": t.schema,
                    }})
                })
                .collect();
        }
        match self.flavor {
            Flavor::Compatible => body["max_tokens"] = r.max_tokens.into(),
            Flavor::OpenAi => {
                body["max_completion_tokens"] = r.max_tokens.into();
                if let Some(e) = r.effort {
                    body["reasoning_effort"] = e.three().into();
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
        let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
        if let Some(k) = &self.key {
            headers.push(("authorization".into(), format!("Bearer {}", k.as_str())));
        }
        headers.extend(self.headers.iter().cloned());
        // OpenAI's computer-use model, with its own computer tool: the
        // Responses API.
        if self.flavor == Flavor::OpenAi && super::responses::applies(r) {
            let body = serde_json::to_vec(&super::responses::body(r)).expect("serializes");
            let url = format!("{}/responses", self.base_url);
            let stream = self.transport.post(&url, &headers, body).await?;
            let mut parser = super::responses::Parser::default();
            let mut streamed = false;
            let result = sse::drive(stream, cancel, |e| {
                streamed = true;
                parser.event(&e.data, events)
            })
            .await;
            return match result {
                Err(e) if !streamed && !e.cancelled => Err(ModelError::retryable(e.message)),
                Err(e) => Err(e),
                Ok(()) => parser.finish(),
            };
        }
        let body = serde_json::to_vec(&self.body(r)).expect("serializes");
        let url = format!("{}/chat/completions", self.base_url);
        let stream = self.transport.post(&url, &headers, body).await?;
        let mut parser = Parser::default();
        let mut streamed = false;
        let result = sse::drive(stream, cancel, |e| {
            streamed = true;
            parser.event(&e.data, events)
        })
        .await;
        match result {
            // Broke before anything came: worth another try.
            Err(e) if !streamed && !e.cancelled => Err(ModelError::retryable(e.message)),
            Err(e) => Err(e),
            Ok(()) => Ok(parser.asm.finish()),
        }
    }
}

/// A message as Chat Completions messages (tool results become `tool`
/// messages of their own).
fn convert(m: &Message) -> Vec<Value> {
    let mut out = Vec::new();
    match m.role {
        Role::User => {
            let mut text = String::new();
            let mut images = Vec::new();
            for b in &m.content {
                match b {
                    Block::ToolResult {
                        id,
                        content,
                        is_error,
                    } => {
                        let content = if *is_error {
                            format!("Error: {content}")
                        } else {
                            content.clone()
                        };
                        out.push(json!({"role": "tool", "tool_call_id": id, "content": content}));
                    }
                    Block::Text { text: t } => {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(t);
                    }
                    // Tool messages hold only text: images (a tool's
                    // too) go in the user message after them.
                    Block::Image {
                        media_type, data, ..
                    } => images.push(json!({"type": "image_url", "image_url": {
                        "url": format!("data:{media_type};base64,{data}"),
                    }})),
                    _ => {}
                }
            }
            if !images.is_empty() {
                let mut parts = Vec::new();
                if !text.is_empty() {
                    parts.push(json!({"type": "text", "text": text}));
                }
                parts.extend(images);
                out.push(json!({"role": "user", "content": parts}));
            } else if !text.is_empty() {
                out.push(json!({"role": "user", "content": text}));
            }
        }
        Role::Assistant => {
            let text = m.text();
            let calls: Vec<Value> = m
                .tool_uses()
                .into_iter()
                .map(|(id, name, input)| {
                    json!({"id": id, "type": "function", "function": {
                        "name": name, "arguments": input.to_string(),
                    }})
                })
                .collect();
            let mut msg = json!({"role": "assistant", "content": if text.is_empty() { Value::Null } else { text.into() }});
            if !calls.is_empty() {
                msg["tool_calls"] = calls.into();
            }
            out.push(msg);
        }
    }
    out
}

/// Parses the stream's chunks.
#[derive(Default)]
pub struct Parser {
    /// The reply so far.
    pub asm: Assembler,
    tools: HashMap<u64, usize>,
}

impl Parser {
    /// Takes one event's data. `false` at `[DONE]`.
    pub fn event(
        &mut self,
        data: &str,
        events: &UnboundedSender<Event>,
    ) -> Result<bool, ModelError> {
        let data = data.trim();
        if data == "[DONE]" {
            return Ok(false);
        }
        if data.is_empty() {
            return Ok(true);
        }
        let v: Value = serde_json::from_str(data)
            .map_err(|e| ModelError::fatal(format!("unreadable stream data ({e}): {data}")))?;
        if let Some(err) = v.get("error") {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string());
            return Err(ModelError::fatal(msg));
        }
        if let Some(u) = v.get("usage").filter(|u| !u.is_null()) {
            let prompt = u["prompt_tokens"].as_u64().unwrap_or(0);
            let cached = u
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            self.asm.usage = Usage {
                input: prompt.saturating_sub(cached),
                output: u["completion_tokens"].as_u64().unwrap_or(0),
                cache_read: cached,
                cache_write: 0,
            };
            let _ = events.send(Event::Usage(self.asm.usage));
        }
        let Some(choice) = v.pointer("/choices/0") else {
            return Ok(true);
        };
        let delta = &choice["delta"];
        for key in ["reasoning_content", "reasoning"] {
            if let Some(t) = delta
                .get(key)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                self.asm.thinking(t);
                let _ = events.send(Event::Thinking(t.to_string()));
            }
        }
        if let Some(t) = delta
            .get("content")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            self.asm.text(t);
            let _ = events.send(Event::Text(t.to_string()));
        }
        if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            for (n, c) in calls.iter().enumerate() {
                let index = c["index"].as_u64().unwrap_or(n as u64);
                if !self.tools.contains_key(&index) {
                    let id = c["id"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("call_{index}"));
                    let name = c
                        .pointer("/function/name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    self.tools.insert(index, self.asm.tool_count());
                    self.asm.tool_start(&id, name);
                    let _ = events.send(Event::ToolStart {
                        id,
                        name: name.to_string(),
                    });
                }
                if let Some(args) = c.pointer("/function/arguments").and_then(Value::as_str) {
                    self.asm.tool_input(Some(self.tools[&index]), args);
                    let _ = events.send(Event::ToolInput(args.to_string()));
                }
            }
        }
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            self.asm.stop = Some(match reason {
                "stop" => StopReason::EndTurn,
                "tool_calls" | "function_call" => StopReason::ToolUse,
                "length" => StopReason::MaxTokens,
                "content_filter" => StopReason::Refusal,
                other => StopReason::Other(other.to_string()),
            });
        }
        Ok(true)
    }
}

#[async_trait::async_trait]
impl Provider for OpenAi {
    fn vision(&self) -> bool {
        self.vision
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// OpenRouter lists each model's `context_length` (at `/models`).
    async fn window(&self, model: &str) -> Option<u64> {
        if !self.base_url.contains("openrouter.ai") {
            return None;
        }
        let url = format!("{}/models", self.base_url);
        let body = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.transport.get(&url, &self.headers, 16 << 20),
        )
        .await
        .ok()??;
        context_length(&serde_json::from_slice(&body).ok()?, model)
    }

    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        let mut reply =
            with_retries(events, cancel, || self.attempt(request, events, cancel)).await?;
        // Some servers say "stop" even when they called tools.
        if reply.stop == StopReason::EndTurn && !reply.message.tool_uses().is_empty() {
            reply.stop = StopReason::ToolUse;
        }
        Ok(reply)
    }
}

/// `model`'s context length in a `/models` list (OpenRouter's
/// `context_length`, or vLLM's `max_model_len`).
fn context_length(list: &Value, model: &str) -> Option<u64> {
    let m = list["data"]
        .as_array()?
        .iter()
        .find(|m| m["id"].as_str() == Some(model))?;
    m["context_length"]
        .as_u64()
        .or_else(|| m["max_model_len"].as_u64())
        .or_else(|| {
            m.pointer("/top_provider/context_length")
                .and_then(Value::as_u64)
        })
        .filter(|n| *n > 0)
}

#[cfg(test)]
mod tests {

    #[test]
    fn context_lengths_from_the_model_list() {
        let list = json!({"data": [
            {"id": "deepseek/deepseek-v4", "context_length": 1_048_576},
            {"id": "local", "max_model_len": 32768},
            {"id": "nested", "top_provider": {"context_length": 65536}},
            {"id": "zero", "context_length": 0},
        ]});
        assert_eq!(
            context_length(&list, "deepseek/deepseek-v4"),
            Some(1_048_576)
        );
        assert_eq!(context_length(&list, "local"), Some(32768));
        assert_eq!(context_length(&list, "nested"), Some(65536));
        assert_eq!(context_length(&list, "zero"), None);
        assert_eq!(context_length(&list, "missing"), None);
        assert_eq!(context_length(&json!({}), "x"), None);
    }
    use super::*;
    use crate::model::ToolSpec;
    use crate::model::transport::Recorded;

    fn request<'a>(messages: &'a [Message], tools: &'a [ToolSpec]) -> Request<'a> {
        Request {
            model: "qwen3",
            system: "be brief",
            tools,
            messages,
            max_tokens: 100,
            effort: Some(crate::model::Effort::High),
            computer: None,
        }
    }

    #[tokio::test]
    async fn streams_text_and_tool_calls() {
        let fixture = include_bytes!("../../tests/fixtures/openai_tools.sse").to_vec();
        let t = Arc::new(Recorded::new(vec![Ok(fixture)]));
        let p = OpenAi::new(
            "ollama",
            "http://127.0.0.1:11434/v1/",
            None,
            t.clone(),
            Flavor::Compatible,
        );
        let tools = vec![ToolSpec {
            name: "read".into(),
            description: "read a file".into(),
            schema: json!({"type": "object"}),
        }];
        let msgs = vec![Message::user("look at main.rs")];
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let reply = p
            .send(&request(&msgs, &tools), &tx, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(reply.stop, StopReason::ToolUse);
        assert_eq!(reply.message.text(), "Let me look.");
        let calls = reply.message.tool_uses();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "call_a");
        assert_eq!(calls[0].2, json!({"path": "src/main.rs"}));
        assert_eq!(calls[1].1, "grep");
        assert_eq!(reply.usage.input, 80);
        assert_eq!(reply.usage.cache_read, 20);
        assert_eq!(reply.usage.output, 12);
        let mut texts = String::new();
        while let Ok(e) = rx.try_recv() {
            if let Event::Text(t) = e {
                texts.push_str(&t);
            }
        }
        assert_eq!(texts, "Let me look.");
        let sent = t.sent.lock().unwrap();
        assert_eq!(sent[0].url, "http://127.0.0.1:11434/v1/chat/completions");
        let body = sent[0].json();
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["max_tokens"], 100);
        assert!(body.get("reasoning_effort").is_none());
        assert_eq!(body["tools"][0]["function"]["name"], "read");
    }

    #[test]
    fn native_sends_effort_and_converts_history() {
        let t = Arc::new(Recorded::default());
        let p = OpenAi::new(
            "openai",
            "https://api.openai.com/v1",
            None,
            t,
            Flavor::OpenAi,
        );
        let msgs = vec![
            Message::user("hi"),
            Message {
                role: Role::Assistant,
                content: vec![Block::ToolUse {
                    id: "c1".into(),
                    name: "read".into(),
                    input: json!({"path": "a"}),
                }],
            },
            Message {
                role: Role::User,
                content: vec![Block::ToolResult {
                    id: "c1".into(),
                    content: "nope".into(),
                    is_error: true,
                }],
            },
        ];
        let body = p.body(&request(&msgs, &[]));
        assert_eq!(body["reasoning_effort"], "high");
        assert_eq!(body["max_completion_tokens"], 100);
        let m = body["messages"].as_array().unwrap();
        assert_eq!(
            m[2]["tool_calls"][0]["function"]["arguments"],
            "{\"path\":\"a\"}"
        );
        assert_eq!(m[2]["content"], Value::Null);
        assert_eq!(m[3]["role"], "tool");
        assert_eq!(m[3]["content"], "Error: nope");
    }

    #[tokio::test]
    async fn retries_rate_limits_then_gives_up_on_auth() {
        let ok = b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_vec();
        let t = Arc::new(Recorded::new(vec![
            Err(ModelError {
                retry_after: Some(std::time::Duration::from_millis(1)),
                ..ModelError::http(429, "busy", None)
            }),
            Ok(ok),
        ]));
        let p = OpenAi::new(
            "x",
            "http://127.0.0.1:1",
            None,
            t.clone(),
            Flavor::Compatible,
        );
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let msgs = vec![Message::user("x")];
        let r = p
            .send(&request(&msgs, &[]), &tx, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(r.message.text(), "hi");
        assert_eq!(t.sent.lock().unwrap().len(), 2);

        let t = Arc::new(Recorded::new(vec![Err(ModelError::http(
            401, "bad key", None,
        ))]));
        let p = OpenAi::new(
            "x",
            "http://127.0.0.1:1",
            None,
            t.clone(),
            Flavor::Compatible,
        );
        let e = p
            .send(&request(&msgs, &[]), &tx, &CancellationToken::new())
            .await
            .unwrap_err();
        assert!(e.message.contains("bad key"));
        assert_eq!(t.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mid_stream_error() {
        let t = Arc::new(Recorded::new(vec![Ok(
            b"data: {\"error\":{\"message\":\"model not loaded\"}}\n\n".to_vec(),
        )]));
        let p = OpenAi::new("x", "http://127.0.0.1:1", None, t, Flavor::Compatible);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let msgs = vec![Message::user("x")];
        let e = p
            .send(&request(&msgs, &[]), &tx, &CancellationToken::new())
            .await
            .unwrap_err();
        assert!(e.message.contains("model not loaded"));
    }

    #[test]
    fn images_follow_the_tool_messages() {
        let m = Message {
            role: Role::User,
            content: vec![
                Block::ToolResult {
                    id: "c1".into(),
                    content: "a.jpg: an image".into(),
                    is_error: false,
                },
                Block::Image {
                    media_type: "image/jpeg".into(),
                    data: "QUJD".into(),
                    name: "a.jpg".into(),
                    tool: None,
                },
            ],
        };
        let out = convert(&m);
        assert_eq!(out[0]["role"], "tool");
        assert_eq!(out[1]["role"], "user");
        assert_eq!(
            out[1]["content"][0]["image_url"]["url"],
            "data:image/jpeg;base64,QUJD"
        );
        let mut m = Message::user("what is it?");
        m.content.push(Block::Image {
            media_type: "image/jpeg".into(),
            data: "QUJD".into(),
            name: "a.jpg".into(),
            tool: None,
        });
        let out = convert(&m);
        assert_eq!(out[0]["content"][0]["text"], "what is it?");
        assert_eq!(out[0]["content"][1]["type"], "image_url");
        // Who takes images: OpenAI and OpenRouter; others when told.
        let t: Arc<dyn Transport> = Arc::new(Recorded::default());
        let p = |base: &str, f| OpenAi::new("x", base, None, t.clone(), f);
        assert!(p("https://api.openai.com/v1", Flavor::OpenAi).vision);
        assert!(p("https://openrouter.ai/api/v1", Flavor::Compatible).vision);
        assert!(!p("http://127.0.0.1:11434/v1", Flavor::Compatible).vision);
        assert!(
            p("http://127.0.0.1:11434/v1", Flavor::Compatible)
                .vision(true)
                .vision
        );
    }

    /// OpenAI's computer-use model with the computer tool: the Responses
    /// API, and its computer call read as cloak's action.
    #[tokio::test]
    async fn the_computer_use_model_goes_through_responses() {
        let sse = concat!(
            "event: response.completed\n",
            r#"data: {"type":"response.completed","response":{"status":"completed","output":[{"type":"computer_call","id":"cu_1","call_id":"c1","action":{"type":"screenshot"},"pending_safety_checks":[]}],"usage":{"input_tokens":3,"output_tokens":2}}}"#,
            "\n\n"
        );
        let t = Arc::new(Recorded::new(vec![Ok(sse.as_bytes().to_vec())]));
        let p = OpenAi::new(
            "openai",
            "https://api.openai.com/v1",
            Some(Zeroizing::new("k".into())),
            t.clone(),
            Flavor::OpenAi,
        );
        let tools = vec![ToolSpec {
            name: "computer".into(),
            description: "d".into(),
            schema: json!({"type": "object"}),
        }];
        let msgs = vec![Message::user("look")];
        let mut r = request(&msgs, &tools);
        r.model = "computer-use-preview";
        r.computer = Some((1280, 800));
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let reply = p.send(&r, &tx, &CancellationToken::new()).await.unwrap();
        assert_eq!(reply.stop, StopReason::ToolUse);
        let uses = reply.message.tool_uses();
        assert_eq!(uses[0].2["action"], "screenshot");
        let sent = t.sent.lock().unwrap();
        assert_eq!(sent[0].url, "https://api.openai.com/v1/responses");
        assert_eq!(sent[0].json()["tools"][0]["type"], "computer_use_preview");
    }
}
