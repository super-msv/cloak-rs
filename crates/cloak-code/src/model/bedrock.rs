//! AWS Bedrock's ConverseStream API, signed with SigV4 by hand, answers in
//! AWS's event-stream framing.
//!
//! Credentials: the environment (`AWS_ACCESS_KEY_ID`...), the shared
//! credentials file (`~/.aws/credentials`, `AWS_PROFILE`), or cloak's vault
//! (`cloak code login bedrock`). See [`crate::secrets::aws_credentials`].
//!
//! TODO(polish): effort/thinking through `additionalModelRequestFields`;
//! SSO and instance-role credentials.

use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::eventstream::Decoder;
use super::sigv4::{self, Credentials, Unsigned};
use super::{
    Assembler, Block, Event, Message, ModelError, Provider, Reply, Request, Role, StopReason,
    Transport, with_retries,
};

/// Bedrock in one region.
pub struct Bedrock {
    region: String,
    base_url: String,
    creds: Credentials,
    transport: Arc<dyn Transport>,
    /// Mark the system prompt and tools as cacheable (Claude models).
    pub prompt_cache: bool,
}

impl Bedrock {
    /// Bedrock in `region`; `base_url` overrides the endpoint (a VPC
    /// endpoint, or tests).
    pub fn new(
        region: &str,
        base_url: Option<&str>,
        creds: Credentials,
        transport: Arc<dyn Transport>,
    ) -> Bedrock {
        Bedrock {
            region: region.to_string(),
            base_url: base_url
                .map(|b| b.trim_end_matches('/').to_string())
                .unwrap_or_else(|| format!("https://bedrock-runtime.{region}.amazonaws.com")),
            creds,
            transport,
            prompt_cache: true,
        }
    }

    /// The JSON body.
    pub fn body(&self, r: &Request<'_>) -> Value {
        let mut system = vec![json!({"text": r.system})];
        if self.prompt_cache {
            system.push(json!({"cachePoint": {"type": "default"}}));
        }
        let mut body = json!({
            "messages": r.messages.iter().filter_map(convert).collect::<Vec<_>>(),
            "system": system,
            "inferenceConfig": {"maxTokens": r.max_tokens},
        });
        if !r.tools.is_empty() {
            let tools: Vec<Value> = r
                .tools
                .iter()
                .map(|t| {
                    json!({"toolSpec": {
                        "name": t.name, "description": t.description,
                        "inputSchema": {"json": t.schema},
                    }})
                })
                .collect();
            body["toolConfig"] = json!({ "tools": tools });
        }
        body
    }

    /// The URL and signed headers for a request body, at time `now`.
    pub fn signed(
        &self,
        model: &str,
        body: &[u8],
        now: SystemTime,
    ) -> Result<(String, Vec<(String, String)>), ModelError> {
        let path = format!("/model/{}/converse-stream", sigv4::uri_encode(model));
        let url = format!("{}{path}", self.base_url);
        let host = url
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .ok_or_else(|| ModelError::fatal(format!("bad Bedrock URL {url}")))?
            .to_string();
        let full_path = url[url.find("://").unwrap() + 3 + host.len()..].to_string();
        let date = sigv4::amz_date(now);
        let mut headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("host".to_string(), host),
            ("x-amz-date".to_string(), date.clone()),
        ];
        if let Some(t) = &self.creds.session_token {
            headers.push(("x-amz-security-token".into(), t.to_string()));
        }
        let auth = sigv4::authorization(
            &Unsigned {
                method: "POST",
                path: &full_path,
                query: "",
                headers: &headers,
                payload: body,
            },
            &self.creds,
            &self.region,
            "bedrock",
            &date,
        );
        // reqwest sets Host itself (to the same value).
        headers.retain(|(k, _)| k != "host");
        headers.push(("authorization".into(), auth));
        headers.push(("accept".into(), "application/vnd.amazon.eventstream".into()));
        Ok((url, headers))
    }

    async fn attempt(
        &self,
        r: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        let body = serde_json::to_vec(&self.body(r)).expect("serializes");
        let (url, headers) = self.signed(r.model, &body, SystemTime::now())?;
        let mut stream = self.transport.post(&url, &headers, body).await?;
        let mut decoder = Decoder::default();
        let mut parser = Parser::default();
        loop {
            let chunk = tokio::select! {
                c = stream.next() => c,
                _ = cancel.cancelled() => return Err(ModelError::cancelled()),
            };
            let Some(chunk) = chunk else { break };
            let frames = decoder.feed(&chunk?).map_err(ModelError::fatal)?;
            for f in frames {
                let kind = f.header(":message-type").unwrap_or("event");
                let payload: Value = serde_json::from_slice(&f.payload).unwrap_or_default();
                if kind != "event" {
                    let name = f
                        .header(":exception-type")
                        .or(f.header(":error-code"))
                        .unwrap_or("error");
                    let msg = payload["message"]
                        .as_str()
                        .or(payload["Message"].as_str())
                        .unwrap_or("(no details)");
                    let retryable = !parser.started
                        && matches!(
                            name,
                            "throttlingException"
                                | "serviceUnavailableException"
                                | "internalServerException"
                                | "modelStreamErrorException"
                        );
                    return Err(ModelError {
                        retryable,
                        ..ModelError::fatal(format!("{name}: {msg}"))
                    });
                }
                parser.event(f.header(":event-type").unwrap_or(""), &payload, events);
            }
        }
        Ok(parser.asm.finish())
    }
}

fn convert(m: &Message) -> Option<Value> {
    let content: Vec<Value> = m
        .content
        .iter()
        .filter_map(|b| match b {
            Block::Text { text } if text.is_empty() => None,
            Block::Text { text } => Some(json!({ "text": text })),
            Block::Thinking {
                text,
                signature: Some(sig),
            } if !sig.starts_with(super::gemini::SIGNATURE) => Some(
                json!({"reasoningContent": {"reasoningText": {"text": text, "signature": sig}}}),
            ),
            Block::Thinking { .. } => None,
            Block::ToolUse { id, name, input } => {
                Some(json!({"toolUse": {"toolUseId": id, "name": name, "input": input}}))
            }
            Block::ToolResult {
                id,
                content,
                is_error,
            } => Some(json!({"toolResult": {
                "toolUseId": id,
                "content": [{"text": content}],
                "status": if *is_error { "error" } else { "success" },
            }})),
            Block::Image {
                media_type, data, ..
            } => Some(json!({"image": {
                "format": media_type.trim_start_matches("image/"),
                "source": {"bytes": data},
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

/// Parses ConverseStream's events.
#[derive(Default)]
pub struct Parser {
    /// The reply so far.
    pub asm: Assembler,
    /// Whether anything came yet.
    pub started: bool,
    index: Option<u64>,
}

impl Parser {
    /// Takes one event.
    pub fn event(&mut self, kind: &str, v: &Value, events: &UnboundedSender<Event>) {
        self.started = true;
        let index = v["contentBlockIndex"].as_u64();
        if index.is_some() && index != self.index {
            self.index = index;
            if kind == "contentBlockDelta" && v["delta"].get("text").is_some() {
                self.asm.break_block();
            }
        }
        match kind {
            "contentBlockStart" => {
                if let Some(t) = v.pointer("/start/toolUse") {
                    let id = t["toolUseId"].as_str().unwrap_or_default();
                    let name = t["name"].as_str().unwrap_or_default();
                    self.asm.tool_start(id, name);
                    let _ = events.send(Event::ToolStart {
                        id: id.into(),
                        name: name.into(),
                    });
                }
            }
            "contentBlockDelta" => {
                let d = &v["delta"];
                if let Some(t) = d["text"].as_str() {
                    self.asm.text(t);
                    let _ = events.send(Event::Text(t.into()));
                } else if let Some(t) = d.pointer("/toolUse/input").and_then(Value::as_str) {
                    self.asm.tool_input(None, t);
                    let _ = events.send(Event::ToolInput(t.into()));
                } else if let Some(r) = d.get("reasoningContent") {
                    if let Some(t) = r["text"].as_str() {
                        self.asm.thinking(t);
                        let _ = events.send(Event::Thinking(t.into()));
                    }
                    if let Some(s) = r["signature"].as_str() {
                        self.asm.signature(s);
                    }
                }
            }
            "messageStop" => {
                self.asm.stop = Some(match v["stopReason"].as_str().unwrap_or("end_turn") {
                    "end_turn" | "stop_sequence" => StopReason::EndTurn,
                    "tool_use" => StopReason::ToolUse,
                    "max_tokens" => StopReason::MaxTokens,
                    "content_filtered" | "guardrail_intervened" => StopReason::Refusal,
                    other => StopReason::Other(other.into()),
                });
            }
            "metadata" => {
                let u = &v["usage"];
                self.asm.usage.input = u["inputTokens"].as_u64().unwrap_or(0);
                self.asm.usage.output = u["outputTokens"].as_u64().unwrap_or(0);
                self.asm.usage.cache_read = u["cacheReadInputTokens"].as_u64().unwrap_or(0);
                self.asm.usage.cache_write = u["cacheWriteInputTokens"].as_u64().unwrap_or(0);
                let _ = events.send(Event::Usage(self.asm.usage));
            }
            _ => {}
        }
    }
}

#[async_trait::async_trait]
impl Provider for Bedrock {
    fn vision(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        "bedrock"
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
    use crate::model::eventstream::Frame;
    use crate::model::transport::Recorded;
    use cloak_reqwest::vault::Zeroizing;

    fn frame(kind: &str, payload: Value) -> Vec<u8> {
        Frame {
            headers: vec![
                (":event-type".into(), kind.into()),
                (":content-type".into(), "application/json".into()),
                (":message-type".into(), "event".into()),
            ],
            payload: payload.to_string().into_bytes(),
        }
        .encode()
    }

    fn creds() -> Credentials {
        Credentials {
            access_key: "AKIDEXAMPLE".into(),
            secret_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            session_token: Some(Zeroizing::new("token".into())),
        }
    }

    #[tokio::test]
    async fn converse_stream() {
        let mut bytes = Vec::new();
        bytes.extend(frame("messageStart", json!({"role": "assistant"})));
        bytes.extend(frame(
            "contentBlockDelta",
            json!({"contentBlockIndex": 0, "delta": {"text": "Reading"}}),
        ));
        bytes.extend(frame(
            "contentBlockDelta",
            json!({"contentBlockIndex": 0, "delta": {"text": " it."}}),
        ));
        bytes.extend(frame("contentBlockStop", json!({"contentBlockIndex": 0})));
        bytes.extend(frame("contentBlockStart", json!({"contentBlockIndex": 1, "start": {"toolUse": {"toolUseId": "tu1", "name": "read"}}})));
        bytes.extend(frame(
            "contentBlockDelta",
            json!({"contentBlockIndex": 1, "delta": {"toolUse": {"input": "{\"path\":"}}}),
        ));
        bytes.extend(frame(
            "contentBlockDelta",
            json!({"contentBlockIndex": 1, "delta": {"toolUse": {"input": "\"a.rs\"}"}}}),
        ));
        bytes.extend(frame("messageStop", json!({"stopReason": "tool_use"})));
        bytes.extend(frame(
            "metadata",
            json!({"usage": {"inputTokens": 30, "outputTokens": 9, "cacheReadInputTokens": 100}}),
        ));
        let t = Arc::new(Recorded::new(vec![Ok(bytes)]));
        let b = Bedrock::new("eu-central-1", None, creds(), t.clone());
        let msgs = vec![Message::user("hi")];
        let req = Request {
            model: "anthropic.claude-x:0",
            system: "s",
            tools: &[],
            messages: &msgs,
            max_tokens: 100,
            effort: None,
            computer: None,
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let r = b.send(&req, &tx, &CancellationToken::new()).await.unwrap();
        assert_eq!(r.message.text(), "Reading it.");
        assert_eq!(r.stop, StopReason::ToolUse);
        assert_eq!(r.message.tool_uses()[0].2, json!({"path": "a.rs"}));
        assert_eq!(r.usage.cache_read, 100);
        let sent = t.sent.lock().unwrap();
        assert_eq!(
            sent[0].url,
            "https://bedrock-runtime.eu-central-1.amazonaws.com/model/anthropic.claude-x%3A0/converse-stream"
        );
        let auth = &sent[0]
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1;
        assert!(
            auth.contains("/eu-central-1/bedrock/aws4_request"),
            "{auth}"
        );
        assert!(
            auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token"),
            "{auth}"
        );
    }

    #[tokio::test]
    async fn exceptions() {
        let bytes = Frame {
            headers: vec![
                (":message-type".into(), "exception".into()),
                (":exception-type".into(), "validationException".into()),
            ],
            payload: br#"{"message":"bad model"}"#.to_vec(),
        }
        .encode();
        let t = Arc::new(Recorded::new(vec![Ok(bytes)]));
        let b = Bedrock::new("us-east-1", Some("http://127.0.0.1:9"), creds(), t);
        let msgs = vec![Message::user("hi")];
        let req = Request {
            model: "m",
            system: "s",
            tools: &[],
            messages: &msgs,
            max_tokens: 1,
            effort: None,
            computer: None,
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let e = b
            .send(&req, &tx, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.message, "validationException: bad model");
    }

    #[test]
    fn images_are_image_blocks() {
        let mut m = Message::user("what is it?");
        m.content.push(Block::Image {
            media_type: "image/jpeg".into(),
            data: "QUJD".into(),
            name: "a.jpg".into(),
            tool: None,
        });
        let v = convert(&m).unwrap();
        assert_eq!(v["content"][1]["image"]["format"], "jpeg");
        assert_eq!(v["content"][1]["image"]["source"]["bytes"], "QUJD");
    }
}
