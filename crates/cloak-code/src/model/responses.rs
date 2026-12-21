//! OpenAI's Responses API, for its computer-use model
//! (`computer-use-preview`) when the `computer` tool is offered: the
//! model's own computer tool (`computer_use_preview`), its
//! `computer_call`s read into cloak's actions and the screenshots sent
//! back as `computer_call_output`. Nothing is stored at OpenAI
//! (`store: false`): the model's reasoning comes back encrypted and goes
//! with the next request.
//!
//! The model's safety checks (`pending_safety_checks`: a page that looks
//! like it's trying to steer it, a sensitive site) go into the call's
//! input as `safety_checks`: the computer tool then asks the user, and an
//! action run after a yes acknowledges them.
//!
//! Every other model, and this one without the computer tool, goes
//! through Chat Completions ([`super::openai`]).

use std::collections::HashMap;

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

use super::{
    Assembler, Block, Event, Message, ModelError, Reply, Request, Role, StopReason, Usage,
};

/// What a reasoning item's signature starts with.
const REASONING: &str = "openai-reasoning:";

/// Whether `r` goes through the Responses API: OpenAI's computer-use
/// model, offered the computer tool as its own.
pub fn applies(r: &Request<'_>) -> bool {
    r.computer.is_some()
        && r.model.starts_with("computer-use")
        && r.tools.iter().any(|t| t.name == crate::computer::TOOL)
}

/// The `environment` the model is told it's in.
fn environment() -> &'static str {
    if cfg!(target_os = "macos") {
        "mac"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

/// The JSON body.
pub fn body(r: &Request<'_>) -> Value {
    let (w, h) = r.computer.unwrap_or(cloak_computer::frame::DEFAULT_SIZE);
    let tools: Vec<Value> = r
        .tools
        .iter()
        .map(|t| {
            if t.name == crate::computer::TOOL {
                json!({"type": "computer_use_preview", "display_width": w,
                       "display_height": h, "environment": environment()})
            } else {
                json!({"type": "function", "name": t.name, "description": t.description,
                       "parameters": t.schema})
            }
        })
        .collect();
    json!({
        "model": r.model,
        "instructions": r.system,
        "input": input(r.messages),
        "tools": tools,
        "truncation": "auto",
        "stream": true,
        "store": false,
        "include": ["reasoning.encrypted_content"],
        "reasoning": {"summary": "concise"},
        "max_output_tokens": r.max_tokens,
    })
}

fn data_url(media_type: &str, data: &str) -> String {
    format!("data:{media_type};base64,{data}")
}

/// The conversation as Responses input items.
pub fn input(messages: &[Message]) -> Vec<Value> {
    let mut out = Vec::new();
    // The computer calls so far: their ids and inputs.
    let mut computer_calls: HashMap<&str, &Value> = HashMap::new();
    // The latest screenshot, for a computer call that returned none (an
    // error): the API wants one with every output.
    let mut last_shot: Option<String> = None;
    for m in messages {
        match m.role {
            Role::Assistant => {
                for b in &m.content {
                    match b {
                        Block::Thinking {
                            signature: Some(s), ..
                        } if s.starts_with(REASONING) => {
                            if let Ok(item) = serde_json::from_str::<Value>(&s[REASONING.len()..]) {
                                out.push(item);
                            }
                        }
                        Block::Text { text } if !text.is_empty() => out.push(json!({
                            "type": "message", "role": "assistant",
                            "content": [{"type": "output_text", "text": text}],
                        })),
                        Block::ToolUse { id, name, input } if name == crate::computer::TOOL => {
                            computer_calls.insert(id, input);
                            let action = cloak_computer::Action::parse(input)
                                .map(|a| a.to_openai())
                                .unwrap_or_else(|_| json!({"type": "screenshot"}));
                            let mut call = json!({
                                "type": "computer_call", "call_id": id, "action": action,
                                "pending_safety_checks":
                                    input.get("safety_checks").cloned().unwrap_or(json!([])),
                                "status": "completed",
                            });
                            if let Some(item) = input.get("openai_item").and_then(Value::as_str) {
                                call["id"] = item.into();
                            }
                            out.push(call);
                        }
                        Block::ToolUse { id, name, input } => out.push(json!({
                            "type": "function_call", "call_id": id, "name": name,
                            "arguments": input.to_string(),
                        })),
                        _ => {}
                    }
                }
            }
            Role::User => {
                // The screenshots of this message's computer results.
                let mut shots: HashMap<&str, String> = HashMap::new();
                for b in &m.content {
                    if let Block::Image {
                        media_type,
                        data,
                        tool: Some(t),
                        ..
                    } = b
                        && computer_calls.contains_key(t.as_str())
                    {
                        shots.insert(t, data_url(media_type, data));
                    }
                }
                let mut parts = Vec::new();
                let mut notes = Vec::new();
                for b in &m.content {
                    match b {
                        Block::ToolResult {
                            id,
                            content,
                            is_error,
                        } => match computer_calls.get(id.as_str()) {
                            Some(call) => {
                                let shot = shots.get(id.as_str()).cloned();
                                if let Some(s) = &shot {
                                    last_shot = Some(s.clone());
                                }
                                let Some(url) = shot.or_else(|| last_shot.clone()) else {
                                    // Nothing to show yet: as text.
                                    notes.push(format!("(computer: {content})"));
                                    continue;
                                };
                                let mut o = json!({
                                    "type": "computer_call_output", "call_id": id,
                                    "output": {"type": "computer_screenshot", "image_url": url},
                                });
                                if let Some(checks) = call.get("safety_checks") {
                                    o["acknowledged_safety_checks"] = checks.clone();
                                }
                                out.push(o);
                                // What the tool said besides (errors, a
                                // zoom's or a describe's text).
                                if *is_error || !content.trim().is_empty() {
                                    notes.push(if *is_error {
                                        format!("(computer: error: {content})")
                                    } else {
                                        format!("(computer: {content})")
                                    });
                                }
                            }
                            None => out.push(json!({
                                "type": "function_call_output", "call_id": id,
                                "output": if *is_error { format!("Error: {content}") }
                                          else { content.clone() },
                            })),
                        },
                        Block::Text { text } => {
                            parts.push(json!({"type": "input_text", "text": text}))
                        }
                        Block::Image { tool: Some(t), .. } if shots.contains_key(t.as_str()) => {}
                        Block::Image {
                            media_type, data, ..
                        } => parts.push(json!({"type": "input_image",
                                               "image_url": data_url(media_type, data)})),
                        _ => {}
                    }
                }
                for n in notes {
                    parts.insert(0, json!({"type": "input_text", "text": n}));
                }
                if !parts.is_empty() {
                    out.push(json!({"role": "user", "content": parts}));
                }
            }
        }
    }
    out
}

/// Reads the stream's events into a reply.
#[derive(Default)]
pub struct Parser {
    done: Option<Reply>,
}

impl Parser {
    /// Takes one event. `false` once the response is complete.
    pub fn event(
        &mut self,
        data: &str,
        events: &UnboundedSender<Event>,
    ) -> Result<bool, ModelError> {
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            return Ok(data.is_empty());
        }
        let v: Value = serde_json::from_str(data)
            .map_err(|e| ModelError::fatal(format!("unreadable stream data ({e}): {data}")))?;
        match v["type"].as_str().unwrap_or("") {
            "response.output_text.delta" => {
                if let Some(t) = v["delta"].as_str() {
                    let _ = events.send(Event::Text(t.to_string()));
                }
            }
            "response.reasoning_summary_text.delta" => {
                if let Some(t) = v["delta"].as_str() {
                    let _ = events.send(Event::Thinking(t.to_string()));
                }
            }
            "response.completed" | "response.incomplete" => {
                let reply = reply(&v["response"])?;
                let _ = events.send(Event::Usage(reply.usage));
                self.done = Some(reply);
                return Ok(false);
            }
            "response.failed" | "error" => {
                let err = v
                    .pointer("/response/error/message")
                    .or_else(|| v.pointer("/error/message"))
                    .or_else(|| v.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("the response failed");
                return Err(ModelError::fatal(err.to_string()));
            }
            _ => {}
        }
        Ok(true)
    }

    /// The reply, once complete.
    pub fn finish(self) -> Result<Reply, ModelError> {
        self.done
            .ok_or_else(|| ModelError::retryable("the response ended before it was complete"))
    }
}

/// A complete response as a reply.
pub fn reply(r: &Value) -> Result<Reply, ModelError> {
    let mut asm = Assembler::default();
    let mut tools = false;
    let mut content = Vec::new();
    for item in r["output"].as_array().into_iter().flatten() {
        match item["type"].as_str().unwrap_or("") {
            "reasoning" => {
                let text: Vec<&str> = item["summary"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s["text"].as_str())
                    .collect();
                content.push(Block::Thinking {
                    text: text.join("\n"),
                    signature: Some(format!("{REASONING}{item}")),
                });
            }
            "message" => {
                for c in item["content"].as_array().into_iter().flatten() {
                    match c["type"].as_str() {
                        Some("output_text") => content.push(Block::Text {
                            text: c["text"].as_str().unwrap_or("").to_string(),
                        }),
                        Some("refusal") => content.push(Block::Text {
                            text: c["refusal"].as_str().unwrap_or("").to_string(),
                        }),
                        _ => {}
                    }
                }
            }
            "computer_call" => {
                tools = true;
                let id = item["call_id"].as_str().unwrap_or("").to_string();
                let mut input = match cloak_computer::Action::from_openai(&item["action"]) {
                    Ok(a) => a.to_input(),
                    // Run, it fails and says why.
                    Err(_) => json!({"action": item["action"]["type"]}),
                };
                if let Some(i) = item["id"].as_str() {
                    input["openai_item"] = i.into();
                }
                if let Some(checks) = item["pending_safety_checks"]
                    .as_array()
                    .filter(|c| !c.is_empty())
                {
                    input["safety_checks"] = checks.clone().into();
                }
                content.push(Block::ToolUse {
                    id,
                    name: crate::computer::TOOL.into(),
                    input,
                });
            }
            "function_call" => {
                tools = true;
                let args = item["arguments"].as_str().unwrap_or("{}");
                content.push(Block::ToolUse {
                    id: item["call_id"].as_str().unwrap_or("").to_string(),
                    name: item["name"].as_str().unwrap_or("").to_string(),
                    input: serde_json::from_str(args).unwrap_or(json!({})),
                });
            }
            _ => {}
        }
    }
    let u = &r["usage"];
    let cached = u
        .pointer("/input_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    asm.usage = Usage {
        input: u["input_tokens"]
            .as_u64()
            .unwrap_or(0)
            .saturating_sub(cached),
        output: u["output_tokens"].as_u64().unwrap_or(0),
        cache_read: cached,
        cache_write: 0,
    };
    let stop = if tools {
        StopReason::ToolUse
    } else if r["status"] == "incomplete" {
        match r
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
        {
            Some("max_output_tokens") => StopReason::MaxTokens,
            Some("content_filter") => StopReason::Refusal,
            other => StopReason::Other(other.unwrap_or("incomplete").to_string()),
        }
    } else {
        StopReason::EndTurn
    };
    Ok(Reply {
        message: Message {
            role: Role::Assistant,
            content,
        },
        usage: asm.usage,
        stop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ToolSpec;

    fn tools() -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "computer".into(),
                description: "d".into(),
                schema: json!({"type": "object"}),
            },
            ToolSpec {
                name: "read".into(),
                description: "r".into(),
                schema: json!({"type": "object"}),
            },
        ]
    }

    #[test]
    fn only_the_computer_use_model_with_the_tool() {
        let t = tools();
        let r = |model, computer| Request {
            model,
            system: "s",
            tools: &t,
            messages: &[],
            max_tokens: 10,
            effort: None,
            computer,
        };
        assert!(applies(&r("computer-use-preview", Some((1280, 800)))));
        assert!(!applies(&r("computer-use-preview", None)));
        assert!(!applies(&r("gpt-5", Some((1280, 800)))));
    }

    #[test]
    fn a_round_trip() {
        let response = json!({
            "status": "completed",
            "output": [
                {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "Look first."}],
                 "encrypted_content": "ENC"},
                {"type": "computer_call", "id": "cu_1", "call_id": "call_1",
                 "action": {"type": "click", "button": "left", "x": 10, "y": 20},
                 "pending_safety_checks": [{"id": "sc_1", "code": "malicious_instructions",
                                            "message": "odd page"}],
                 "status": "completed"},
            ],
            "usage": {"input_tokens": 100, "output_tokens": 5,
                      "input_tokens_details": {"cached_tokens": 40}},
        });
        let r = reply(&response).unwrap();
        assert_eq!(r.stop, StopReason::ToolUse);
        assert_eq!(r.usage.input, 60);
        assert_eq!(r.usage.cache_read, 40);
        let (id, name, input) = r.message.tool_uses()[0].clone();
        assert_eq!((id, name), ("call_1".to_string(), "computer".to_string()));
        assert_eq!(input["action"], "left_click");
        assert_eq!(input["coordinate"], json!([10, 20]));
        assert_eq!(input["safety_checks"][0]["id"], "sc_1");
        // Back: the reasoning item as it came, the call, its screenshot,
        // its safety checks acknowledged.
        let result = Message {
            role: Role::User,
            content: vec![
                Block::ToolResult {
                    id: "call_1".into(),
                    content: String::new(),
                    is_error: false,
                },
                Block::Image {
                    media_type: "image/png".into(),
                    data: "UE5H".into(),
                    name: "computer-screenshot.png".into(),
                    tool: Some("call_1".into()),
                },
            ],
        };
        let items = input_of(&[Message::user("go"), r.message, result]);
        assert_eq!(items[0]["role"], "user");
        assert_eq!(items[1]["type"], "reasoning");
        assert_eq!(items[1]["encrypted_content"], "ENC");
        assert_eq!(items[2]["type"], "computer_call");
        assert_eq!(items[2]["id"], "cu_1");
        assert_eq!(items[2]["action"]["type"], "click");
        assert_eq!(items[2]["action"]["x"], 10);
        assert_eq!(items[3]["type"], "computer_call_output");
        assert_eq!(
            items[3]["output"]["image_url"],
            "data:image/png;base64,UE5H"
        );
        assert_eq!(items[3]["acknowledged_safety_checks"][0]["id"], "sc_1");
        assert_eq!(items.len(), 4, "{items:?}");
    }

    fn input_of(m: &[Message]) -> Vec<Value> {
        input(m)
    }

    #[test]
    fn the_body() {
        let t = tools();
        let msgs = vec![Message::user("hi")];
        let b = body(&Request {
            model: "computer-use-preview",
            system: "sys",
            tools: &t,
            messages: &msgs,
            max_tokens: 100,
            effort: None,
            computer: Some((1024, 768)),
        });
        assert_eq!(b["store"], false);
        assert_eq!(b["truncation"], "auto");
        assert_eq!(b["instructions"], "sys");
        assert_eq!(b["tools"][0]["type"], "computer_use_preview");
        assert_eq!(b["tools"][0]["display_width"], 1024);
        assert_eq!(b["tools"][1]["type"], "function");
        assert_eq!(b["tools"][1]["name"], "read");
    }

    #[test]
    fn the_stream() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut p = Parser::default();
        assert!(
            p.event(r#"{"type":"response.output_text.delta","delta":"Hi"}"#, &tx)
                .unwrap()
        );
        assert!(
            !p.event(
                r#"{"type":"response.completed","response":{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Hi"}]}],"usage":{"input_tokens":1,"output_tokens":1}}}"#,
                &tx
            )
            .unwrap()
        );
        assert_eq!(rx.try_recv().unwrap(), Event::Text("Hi".into()));
        let r = p.finish().unwrap();
        assert_eq!(r.message.text(), "Hi");
        assert_eq!(r.stop, StopReason::EndTurn);
        let mut p = Parser::default();
        assert!(
            p.event(
                r#"{"type":"response.failed","response":{"error":{"message":"nope"}}}"#,
                &tx
            )
            .is_err()
        );
    }
}
