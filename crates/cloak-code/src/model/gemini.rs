//! Google's Gemini API, natively (`generativelanguage.googleapis.com`):
//! streaming (`streamGenerateContent` as server-sent events), function
//! calling, images, and thinking with a budget (or, for Gemini 3, a
//! level) taken from the effort.
//!
//! Gemini signs its reasoning ("thought signatures") and wants the
//! signature back on the part it came with, a function call above all.
//! They are kept as [`Block::Thinking`] signatures marked `gemini:` (so no
//! other provider is sent them): one with text belongs to that reasoning,
//! an empty one to the part right after it.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{
    Assembler, Block, Effort, Event, Message, ModelError, Provider, Reply, Request, Role,
    StopReason, Transport, Usage, sse, with_retries,
};
use cloak_reqwest::vault::Zeroizing;

/// The API's address.
pub const DEFAULT_BASE: &str = "https://generativelanguage.googleapis.com";

/// The model used when none is set: the current Pro model whose thinking
/// settings cloak-code knows (Gemini 3's levels).
pub const DEFAULT_MODEL: &str = "gemini-3.1-pro-preview";

/// What marks a signature as Gemini's.
pub const SIGNATURE: &str = "gemini:";

/// How the model thinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thinking {
    /// From the effort: a budget (Gemini 2.5) or a level (Gemini 3), with
    /// summaries of the reasoning streamed.
    Effort,
    /// A fixed budget of tokens.
    Budget(u32),
    /// Not asked for (the model's default, and no summaries).
    Default,
}

/// The Gemini API.
pub struct Gemini {
    base_url: String,
    key: Zeroizing<String>,
    transport: Arc<dyn Transport>,
    /// How the model thinks.
    pub thinking: Thinking,
}

/// Whether `model` takes a thinking configuration (Gemini 2.5 and later).
pub fn thinks(model: &str) -> bool {
    let m = model.trim_start_matches("models/").to_ascii_lowercase();
    m.starts_with("gemini-2.5")
        || m.starts_with("gemini-3")
        || m.starts_with("gemini-flash")
        || m.starts_with("gemini-pro")
}

/// The thinking budget for an effort on a Gemini 2.5 model: Flash takes
/// at most 24,576 tokens, Pro 32,768.
pub fn budget(model: &str, e: Effort) -> u32 {
    let most = if model.contains("pro") {
        32_768
    } else {
        24_576
    };
    match e {
        Effort::Low => 1_024,
        Effort::Medium => 8_192,
        Effort::High => 24_576,
        Effort::Xhigh | Effort::Max => most,
    }
}

/// The thinking level for an effort on a Gemini 3 model (`low` or
/// `high`, which every Gemini 3 model takes).
pub fn level(e: Effort) -> &'static str {
    match e {
        Effort::Low => "low",
        _ => "high",
    }
}

impl Gemini {
    /// The API at `base_url` with this key.
    pub fn new(base_url: &str, key: Zeroizing<String>, transport: Arc<dyn Transport>) -> Gemini {
        Gemini {
            base_url: base_url.trim_end_matches('/').to_string(),
            key,
            transport,
            thinking: Thinking::Effort,
        }
    }

    /// The URL a request for `model` goes to.
    pub fn url(&self, model: &str) -> String {
        format!(
            "{}/v1beta/models/{}:streamGenerateContent?alt=sse",
            self.base_url,
            model.trim_start_matches("models/")
        )
    }

    /// The JSON body for a request.
    pub fn body(&self, r: &Request<'_>) -> Value {
        // Function responses name their function: the calls' names by id.
        let names: HashMap<String, String> = r
            .messages
            .iter()
            .flat_map(|m| m.tool_uses())
            .map(|(id, name, _)| (id, name))
            .collect();
        let contents: Vec<Value> = r
            .messages
            .iter()
            .filter_map(|m| convert(m, &names))
            .collect();
        let mut body = json!({
            "contents": contents,
            "generationConfig": {"maxOutputTokens": r.max_tokens},
        });
        if !r.system.is_empty() {
            body["systemInstruction"] = json!({"parts": [{"text": r.system}]});
        }
        if !r.tools.is_empty() {
            let decls: Vec<Value> = r
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "parametersJsonSchema": t.schema,
                    })
                })
                .collect();
            body["tools"] = json!([{"functionDeclarations": decls}]);
        }
        let model = r.model.trim_start_matches("models/").to_ascii_lowercase();
        let thinking = match self.thinking {
            Thinking::Default => None,
            _ if !thinks(&model) => None,
            Thinking::Budget(n) => Some(json!({"thinkingBudget": n, "includeThoughts": true})),
            Thinking::Effort => Some(match r.effort {
                None => json!({"includeThoughts": true}),
                Some(e) if model.starts_with("gemini-3") => {
                    json!({"thinkingLevel": level(e), "includeThoughts": true})
                }
                Some(e) => json!({"thinkingBudget": budget(&model, e), "includeThoughts": true}),
            }),
        };
        if let Some(t) = thinking {
            body["generationConfig"]["thinkingConfig"] = t;
        }
        body
    }

    async fn attempt(
        &self,
        r: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        // The key in a header, never in the URL (which may be logged).
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("x-goog-api-key".to_string(), self.key.to_string()),
        ];
        let body = serde_json::to_vec(&self.body(r)).expect("serializes");
        let stream = self
            .transport
            .post(&self.url(r.model), &headers, body)
            .await?;
        let mut parser = Parser::default();
        let mut streamed = false;
        let result = sse::drive(stream, cancel, |e| {
            streamed = true;
            parser.event(&e.data, events)
        })
        .await;
        match result {
            Err(e) if !streamed && !e.cancelled => Err(ModelError::retryable(e.message)),
            Err(e) => Err(e),
            Ok(()) => Ok(parser.asm.finish()),
        }
    }
}

/// A message as Gemini `contents` (none if it has nothing to send).
fn convert(m: &Message, names: &HashMap<String, String>) -> Option<Value> {
    let mut parts: Vec<Value> = Vec::new();
    // A signature for the part after it.
    let mut pending: Option<String> = None;
    let mut push = |mut part: Value, pending: &mut Option<String>| {
        if let Some(sig) = pending.take() {
            part["thoughtSignature"] = sig.into();
        }
        parts.push(part);
    };
    for b in &m.content {
        match b {
            Block::Thinking {
                text,
                signature: Some(sig),
            } if sig.starts_with(SIGNATURE) => {
                let sig = sig[SIGNATURE.len()..].to_string();
                if text.is_empty() {
                    pending = Some(sig);
                } else {
                    push(
                        json!({"text": text, "thought": true, "thoughtSignature": sig}),
                        &mut None,
                    );
                }
            }
            // Others' reasoning (another provider's) isn't Gemini's to read.
            Block::Thinking { .. } => {}
            Block::Text { text } if text.is_empty() => {}
            Block::Text { text } => push(json!({"text": text}), &mut pending),
            Block::ToolUse { id, name, input } => push(
                json!({"functionCall": {"id": id, "name": name, "args": input}}),
                &mut pending,
            ),
            Block::ToolResult {
                id,
                content,
                is_error,
            } => {
                let name = names.get(id).cloned().unwrap_or_default();
                let response = if *is_error {
                    json!({"error": content})
                } else {
                    json!({"output": content})
                };
                push(
                    json!({"functionResponse": {"id": id, "name": name, "response": response}}),
                    &mut pending,
                );
            }
            Block::Image {
                media_type, data, ..
            } => push(
                json!({"inlineData": {"mimeType": media_type, "data": data}}),
                &mut pending,
            ),
        }
    }
    if parts.is_empty() {
        return None;
    }
    let role = match m.role {
        Role::User => "user",
        Role::Assistant => "model",
    };
    Some(json!({"role": role, "parts": parts}))
}

/// Parses the stream's events (each a whole `GenerateContentResponse`).
#[derive(Default)]
pub struct Parser {
    /// The reply so far.
    pub asm: Assembler,
}

impl Parser {
    /// Takes one event's data.
    pub fn event(
        &mut self,
        data: &str,
        events: &UnboundedSender<Event>,
    ) -> Result<bool, ModelError> {
        let data = data.trim();
        if data.is_empty() {
            return Ok(true);
        }
        let v: Value = serde_json::from_str(data)
            .map_err(|e| ModelError::fatal(format!("unreadable stream data ({e}): {data}")))?;
        if let Some(err) = v.get("error") {
            let msg = err["message"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string());
            return Err(ModelError::fatal(msg));
        }
        if let Some(why) = v
            .pointer("/promptFeedback/blockReason")
            .and_then(Value::as_str)
        {
            return Err(ModelError::fatal(format!(
                "Gemini refused the prompt ({why})"
            )));
        }
        if let Some(u) = v.get("usageMetadata") {
            let n = |k: &str| u[k].as_u64().unwrap_or(0);
            let cached = n("cachedContentTokenCount");
            self.asm.usage = Usage {
                input: n("promptTokenCount").saturating_sub(cached),
                // Reasoning is billed as output.
                output: n("candidatesTokenCount") + n("thoughtsTokenCount"),
                cache_read: cached,
                cache_write: 0,
            };
            let _ = events.send(Event::Usage(self.asm.usage));
        }
        let Some(c) = v.pointer("/candidates/0") else {
            return Ok(true);
        };
        for p in c
            .pointer("/content/parts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(sig) = p["thoughtSignature"].as_str().filter(|s| !s.is_empty()) {
                // Its own block, so it stays with this part.
                self.asm.break_block();
                self.asm.signature(&format!("{SIGNATURE}{sig}"));
            }
            if let Some(f) = p.get("functionCall") {
                let id = f["id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("call_{:08x}", rand::random::<u32>()));
                let name = f["name"].as_str().unwrap_or_default();
                let args = match &f["args"] {
                    Value::Null => "{}".to_string(),
                    a => a.to_string(),
                };
                self.asm.tool_start(&id, name);
                self.asm.tool_input(None, &args);
                let _ = events.send(Event::ToolStart {
                    id,
                    name: name.to_string(),
                });
                let _ = events.send(Event::ToolInput(args));
            } else if let Some(t) = p["text"].as_str().filter(|t| !t.is_empty()) {
                if p["thought"].as_bool() == Some(true) {
                    self.asm.thinking(t);
                    let _ = events.send(Event::Thinking(t.to_string()));
                } else {
                    self.asm.text(t);
                    let _ = events.send(Event::Text(t.to_string()));
                }
            }
        }
        if let Some(reason) = c["finishReason"].as_str() {
            self.asm.stop = Some(match reason {
                "STOP" => StopReason::EndTurn,
                "MAX_TOKENS" => StopReason::MaxTokens,
                "SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII"
                | "IMAGE_SAFETY" => StopReason::Refusal,
                "FINISH_REASON_UNSPECIFIED" => StopReason::EndTurn,
                other => StopReason::Other(other.to_lowercase()),
            });
        }
        Ok(true)
    }
}

#[async_trait::async_trait]
impl Provider for Gemini {
    fn name(&self) -> &str {
        "gemini"
    }

    fn vision(&self) -> bool {
        true
    }

    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        let mut reply =
            with_retries(events, cancel, || self.attempt(request, events, cancel)).await?;
        // Gemini says STOP when it called functions too.
        if reply.stop == StopReason::EndTurn && !reply.message.tool_uses().is_empty() {
            reply.stop = StopReason::ToolUse;
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ToolSpec;
    use crate::model::transport::Recorded;

    fn request<'a>(
        model: &'a str,
        messages: &'a [Message],
        tools: &'a [ToolSpec],
        effort: Option<Effort>,
    ) -> Request<'a> {
        Request {
            model,
            system: "be brief",
            tools,
            messages,
            max_tokens: 100,
            effort,
            computer: None,
        }
    }

    fn gemini(t: Arc<Recorded>) -> Gemini {
        Gemini::new(DEFAULT_BASE, Zeroizing::new("k-123".to_string()), t)
    }

    #[tokio::test]
    async fn streams_text_thoughts_and_calls() {
        let fixture = include_bytes!("../../tests/fixtures/gemini_tools.sse").to_vec();
        let t = Arc::new(Recorded::new(vec![Ok(fixture)]));
        let p = gemini(t.clone());
        let tools = vec![ToolSpec {
            name: "read".into(),
            description: "read a file".into(),
            schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        }];
        let msgs = vec![Message::user("look at main.rs")];
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let reply = p
            .send(
                &request("gemini-2.5-pro", &msgs, &tools, Some(Effort::High)),
                &tx,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(reply.stop, StopReason::ToolUse);
        assert_eq!(reply.message.text(), "Let me look.");
        let calls = reply.message.tool_uses();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "fc-1");
        assert_eq!(calls[0].1, "read");
        assert_eq!(calls[0].2, json!({"path": "src/main.rs"}));
        assert_eq!(reply.usage.input, 80);
        assert_eq!(reply.usage.cache_read, 20);
        assert_eq!(reply.usage.output, 12 + 30);
        // The reasoning, and the call's signature just before it.
        let c = &reply.message.content;
        assert!(
            matches!(&c[0], Block::Thinking { text, signature: None } if text == "Reading the file."),
            "{c:?}"
        );
        assert!(
            matches!(&c[2], Block::Thinking { text, signature: Some(s) } if text.is_empty() && s == "gemini:c2ln"),
            "{c:?}"
        );
        assert!(matches!(&c[3], Block::ToolUse { .. }), "{c:?}");
        let mut thinking = String::new();
        while let Ok(e) = rx.try_recv() {
            if let Event::Thinking(t) = e {
                thinking.push_str(&t);
            }
        }
        assert_eq!(thinking, "Reading the file.");

        let sent = t.sent.lock().unwrap();
        assert_eq!(
            sent[0].url,
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
        );
        // The key in a header, not the URL.
        assert!(!sent[0].url.contains("k-123"));
        assert!(
            sent[0]
                .headers
                .iter()
                .any(|(k, v)| k == "x-goog-api-key" && v == "k-123")
        );
        let body = sent[0].json();
        assert_eq!(body["systemInstruction"]["parts"][0]["text"], "be brief");
        assert_eq!(body["generationConfig"]["maxOutputTokens"], 100);
        assert_eq!(
            body["generationConfig"]["thinkingConfig"]["thinkingBudget"],
            24_576
        );
        assert_eq!(
            body["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"]["type"],
            "object"
        );
    }

    #[test]
    fn history_goes_back_with_signatures_and_names() {
        let t = Arc::new(Recorded::default());
        let p = gemini(t);
        let msgs = vec![
            Message::user("hi"),
            Message {
                role: Role::Assistant,
                content: vec![
                    Block::Thinking {
                        text: "thought".into(),
                        signature: None,
                    },
                    Block::Thinking {
                        text: String::new(),
                        signature: Some("gemini:abc".into()),
                    },
                    Block::ToolUse {
                        id: "c1".into(),
                        name: "read".into(),
                        input: json!({"path": "a"}),
                    },
                    // Another provider's: not sent.
                    Block::Thinking {
                        text: "x".into(),
                        signature: Some("anthropic-sig".into()),
                    },
                ],
            },
            Message {
                role: Role::User,
                content: vec![
                    Block::ToolResult {
                        id: "c1".into(),
                        content: "nope".into(),
                        is_error: true,
                    },
                    Block::Image {
                        media_type: "image/png".into(),
                        data: "QUJD".into(),
                        name: "a.png".into(),
                        tool: None,
                    },
                ],
            },
        ];
        let body = p.body(&request(
            "gemini-3-pro-preview",
            &msgs,
            &[],
            Some(Effort::Low),
        ));
        let c = body["contents"].as_array().unwrap();
        assert_eq!(c[0]["role"], "user");
        assert_eq!(c[1]["role"], "model");
        let parts = c[1]["parts"].as_array().unwrap();
        assert_eq!(parts.len(), 1, "{parts:?}");
        assert_eq!(parts[0]["functionCall"]["name"], "read");
        assert_eq!(parts[0]["thoughtSignature"], "abc");
        let r = &c[2]["parts"];
        assert_eq!(r[0]["functionResponse"]["name"], "read");
        assert_eq!(r[0]["functionResponse"]["response"]["error"], "nope");
        assert_eq!(r[1]["inlineData"]["mimeType"], "image/png");
        // Gemini 3: a level, not a budget.
        let tc = &body["generationConfig"]["thinkingConfig"];
        assert_eq!(tc["thinkingLevel"], "low");
        assert!(tc.get("thinkingBudget").is_none());
    }

    #[test]
    fn thinking_follows_the_model_and_the_effort() {
        let t = Arc::new(Recorded::default());
        let mut p = gemini(t);
        let msgs = vec![Message::user("x")];
        let tc = |p: &Gemini, m: &str, e| {
            p.body(&request(m, &msgs, &[], e))["generationConfig"]["thinkingConfig"].clone()
        };
        assert_eq!(
            tc(&p, "gemini-2.5-flash", Some(Effort::Max))["thinkingBudget"],
            24_576
        );
        assert_eq!(
            tc(&p, "gemini-2.5-pro", Some(Effort::Max))["thinkingBudget"],
            32_768
        );
        assert_eq!(
            tc(&p, "gemini-2.5-pro", Some(Effort::Low))["thinkingBudget"],
            1_024
        );
        assert_eq!(
            tc(&p, "gemini-3-flash", Some(Effort::High))["thinkingLevel"],
            "high"
        );
        // Older models take no thinking settings.
        assert_eq!(tc(&p, "gemini-2.0-flash", Some(Effort::High)), Value::Null);
        assert_eq!(tc(&p, "gemini-2.5-pro", None)["includeThoughts"], true);
        p.thinking = Thinking::Budget(2048);
        assert_eq!(
            tc(&p, "gemini-2.5-pro", Some(Effort::Low))["thinkingBudget"],
            2048
        );
        p.thinking = Thinking::Default;
        assert_eq!(tc(&p, "gemini-2.5-pro", Some(Effort::Low)), Value::Null);
    }

    #[tokio::test]
    async fn errors_and_refusals() {
        let msgs = vec![Message::user("x")];
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let t = Arc::new(Recorded::new(vec![Ok(
            b"data: {\"promptFeedback\":{\"blockReason\":\"SAFETY\"}}\n\n".to_vec(),
        )]));
        let e = gemini(t)
            .send(
                &request("gemini-2.5-pro", &msgs, &[], None),
                &tx,
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(e.message.contains("refused the prompt (SAFETY)"), "{e}");
        let t = Arc::new(Recorded::new(vec![Ok(
            b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"no\"}]},\"finishReason\":\"SAFETY\"}]}\n\n".to_vec(),
        )]));
        let r = gemini(t)
            .send(
                &request("gemini-2.5-pro", &msgs, &[], None),
                &tx,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(r.stop, StopReason::Refusal);
        let t = Arc::new(Recorded::new(vec![Err(ModelError::http(
            400,
            r#"[{"error":{"code":400,"message":"API key not valid","status":"INVALID_ARGUMENT"}}]"#,
            None,
        ))]));
        let e = gemini(t)
            .send(
                &request("gemini-2.5-pro", &msgs, &[], None),
                &tx,
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.message, "HTTP 400: API key not valid");
    }
}
