//! JSON-RPC 2.0 over newline-delimited JSON, as ACP uses it on stdio:
//! one message per line, requests both ways.
//!
//! Every message is parsed as data: a line that isn't JSON, isn't an
//! object, or isn't JSON-RPC 2.0 gets the standard error back (when it can
//! be answered) and changes nothing. Messages out are written by one
//! task, whole lines at a time, so a response never splits a
//! notification; text in them is always a JSON string (escaped), never
//! part of the framing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// JSON-RPC's error codes, and ACP's.
pub mod code {
    /// Not JSON.
    pub const PARSE: i64 = -32700;
    /// JSON, but not a request.
    pub const INVALID_REQUEST: i64 = -32600;
    /// No such method.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// The params are wrong.
    pub const INVALID_PARAMS: i64 = -32602;
    /// It failed here.
    pub const INTERNAL: i64 = -32603;
    /// ACP: no such session (or other resource).
    pub const NOT_FOUND: i64 = -32002;
}

/// An error, to send or as received.
#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    /// The code.
    pub code: i64,
    /// What went wrong, for people.
    pub message: String,
}

impl Error {
    /// An error with this code.
    pub fn new(code: i64, message: impl Into<String>) -> Error {
        Error {
            code,
            message: message.into(),
        }
    }

    /// Wrong params.
    pub fn params(message: impl Into<String>) -> Error {
        Error::new(code::INVALID_PARAMS, message)
    }

    /// It failed here.
    pub fn internal(message: impl Into<String>) -> Error {
        Error::new(code::INTERNAL, message)
    }

    fn to_json(&self) -> Value {
        json!({"code": self.code, "message": self.message})
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

/// A message that came in.
#[derive(Debug)]
pub enum Incoming {
    /// A request: answer it with [`Peer::respond`].
    Request {
        /// Its id (a number or a string), sent back as it came.
        id: Value,
        /// The method.
        method: String,
        /// The params (null when there were none).
        params: Value,
    },
    /// A notification.
    Notification {
        /// The method.
        method: String,
        /// The params.
        params: Value,
    },
}

type Pending = Arc<Mutex<HashMap<i64, oneshot::Sender<Result<Value, Error>>>>>;

/// The other side: send it requests, notifications and responses.
#[derive(Clone)]
pub struct Peer {
    out: mpsc::UnboundedSender<String>,
    pending: Pending,
    next: Arc<AtomicI64>,
    closed: Arc<AtomicBool>,
}

impl Peer {
    /// A peer writing to `w` (from a task of its own, until every [`Peer`]
    /// is dropped).
    pub fn new<W: AsyncWrite + Unpin + Send + 'static>(mut w: W) -> Peer {
        let (out, mut rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Some(mut line) = rx.recv().await {
                line.push('\n');
                if w.write_all(line.as_bytes()).await.is_err() || w.flush().await.is_err() {
                    break;
                }
            }
            let _ = w.shutdown().await;
        });
        Peer {
            out,
            pending: Arc::default(),
            next: Arc::new(AtomicI64::new(0)),
            closed: Arc::default(),
        }
    }

    fn send(&self, v: Value) {
        tracing::debug!("acp out: {v}");
        let _ = self.out.send(v.to_string());
    }

    /// Sends a notification.
    pub fn notify(&self, method: &str, params: Value) {
        self.send(json!({"jsonrpc": "2.0", "method": method, "params": params}));
    }

    /// Answers request `id`.
    pub fn respond(&self, id: Value, r: Result<Value, Error>) {
        self.send(match r {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e.to_json()}),
        });
    }

    /// Sends a request and waits for its answer. Err: the error it
    /// returned, or the connection closed first.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, Error> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(Error::internal("the connection closed"));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        rx.await
            .unwrap_or_else(|_| Err(Error::internal("the connection closed")))
    }

    /// The other side has gone: every request waiting fails now, and so
    /// does every later one.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.pending.lock().unwrap().clear();
    }

    /// Takes one line that came in: a request or notification to handle,
    /// or None (a response to one of ours, delivered; or a bad message,
    /// answered with the error).
    pub fn receive(&self, line: &str) -> Option<Incoming> {
        tracing::debug!("acp in: {line}");
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                self.respond(
                    Value::Null,
                    Err(Error::new(code::PARSE, "parse error: not JSON")),
                );
                return None;
            }
        };
        let Value::Object(m) = v else {
            let what = if v.is_array() {
                "batches aren't supported: send one message per line"
            } else {
                "a message is a JSON object"
            };
            self.respond(Value::Null, Err(Error::new(code::INVALID_REQUEST, what)));
            return None;
        };
        // An id worth answering to: a number or a string.
        let id = m
            .get("id")
            .filter(|i| i.is_number() || i.is_string())
            .cloned();
        if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            self.respond(
                id.unwrap_or(Value::Null),
                Err(Error::new(
                    code::INVALID_REQUEST,
                    "not JSON-RPC 2.0 (`\"jsonrpc\": \"2.0\"`)",
                )),
            );
            return None;
        }
        match m.get("method") {
            Some(Value::String(method)) => {
                let params = m.get("params").cloned().unwrap_or(Value::Null);
                if !(params.is_object() || params.is_array() || params.is_null()) {
                    if let Some(id) = id {
                        self.respond(id, Err(Error::params("params are an object")));
                    }
                    return None;
                }
                match (id, m.get("id")) {
                    (Some(id), _) => Some(Incoming::Request {
                        id,
                        method: method.clone(),
                        params,
                    }),
                    // An id that's neither a number nor a string.
                    (None, Some(_)) => {
                        self.respond(
                            Value::Null,
                            Err(Error::new(
                                code::INVALID_REQUEST,
                                "an id is a number or a string",
                            )),
                        );
                        None
                    }
                    (None, None) => Some(Incoming::Notification {
                        method: method.clone(),
                        params,
                    }),
                }
            }
            Some(_) => {
                self.respond(
                    id.unwrap_or(Value::Null),
                    Err(Error::new(code::INVALID_REQUEST, "a method is a string")),
                );
                None
            }
            None => {
                // A response to one of ours.
                let waiting = id
                    .as_ref()
                    .and_then(Value::as_i64)
                    .and_then(|i| self.pending.lock().unwrap().remove(&i));
                match waiting {
                    Some(tx) => {
                        let r = match (m.get("result"), m.get("error")) {
                            (_, Some(e)) => Err(Error::new(
                                e["code"].as_i64().unwrap_or(code::INTERNAL),
                                e["message"].as_str().unwrap_or("an error").to_string(),
                            )),
                            (Some(r), None) => Ok(r.clone()),
                            (None, None) => Err(Error::new(
                                code::INVALID_REQUEST,
                                "a response has a result or an error",
                            )),
                        };
                        let _ = tx.send(r);
                    }
                    // Not ours, or answered already: nothing to do, and
                    // nothing to answer.
                    None => tracing::debug!("acp: a response to no request of ours"),
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    async fn lines(r: tokio::io::DuplexStream) -> Vec<Value> {
        let mut out = Vec::new();
        let mut l = tokio::io::BufReader::new(r).lines();
        while let Ok(Some(line)) = l.next_line().await {
            out.push(serde_json::from_str(&line).unwrap());
        }
        out
    }

    #[tokio::test]
    async fn bad_messages_get_the_standard_errors() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let peer = Peer::new(a);
        for bad in [
            "{not json",
            "[1, 2]",
            "42",
            r#"{"id": 1, "method": "initialize"}"#,
            r#"{"jsonrpc": "2.0", "id": 2, "method": 7}"#,
            r#"{"jsonrpc": "2.0", "id": 3, "method": "x", "params": "a string"}"#,
            r#"{"jsonrpc": "2.0", "id": {"o": 1}, "method": "x"}"#,
            r#"{"jsonrpc": "2.0", "id": 99, "result": {}}"#,
        ] {
            assert!(peer.receive(bad).is_none(), "{bad}");
        }
        assert!(matches!(
            peer.receive(r#"{"jsonrpc": "2.0", "id": "s", "method": "m"}"#),
            Some(Incoming::Request {
                id: Value::String(_),
                ..
            })
        ));
        assert!(matches!(
            peer.receive(r#"{"jsonrpc": "2.0", "method": "n", "params": {"a": 1}}"#),
            Some(Incoming::Notification { .. })
        ));
        drop(peer);
        let got = lines(b).await;
        let codes: Vec<(Value, i64)> = got
            .iter()
            .map(|v| (v["id"].clone(), v["error"]["code"].as_i64().unwrap()))
            .collect();
        assert_eq!(
            codes,
            vec![
                (Value::Null, code::PARSE),
                (Value::Null, code::INVALID_REQUEST),
                (Value::Null, code::INVALID_REQUEST),
                (json!(1), code::INVALID_REQUEST),
                (json!(2), code::INVALID_REQUEST),
                (json!(3), code::INVALID_PARAMS),
                (Value::Null, code::INVALID_REQUEST),
            ]
        );
    }

    #[tokio::test]
    async fn requests_get_their_answers() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let peer = Peer::new(a);
        let p = peer.clone();
        let asked = tokio::spawn(async move { p.request("fs/read_text_file", json!({})).await });
        let mut r = tokio::io::BufReader::new(b).lines();
        let line = r.next_line().await.unwrap().unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["method"], "fs/read_text_file");
        let id = v["id"].clone();
        assert!(
            peer.receive(
                &json!({"jsonrpc": "2.0", "id": id, "result": {"content": "hi"}}).to_string()
            )
            .is_none()
        );
        assert_eq!(asked.await.unwrap().unwrap(), json!({"content": "hi"}));
        // An error comes back as one.
        let p = peer.clone();
        let asked = tokio::spawn(async move { p.request("x", json!({})).await });
        let line = r.next_line().await.unwrap().unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        peer.receive(
            &json!({"jsonrpc": "2.0", "id": v["id"], "error": {"code": -32601, "message": "no"}})
                .to_string(),
        );
        assert_eq!(
            asked.await.unwrap().unwrap_err().code,
            code::METHOD_NOT_FOUND
        );
    }
}
