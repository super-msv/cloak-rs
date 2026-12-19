//! The Chrome DevTools Protocol, as far as the browser tools need it:
//! JSON commands with ids, their answers matched by id, and events
//! handed on in order.
//!
//! The messages travel over a [`Wire`]: two channels of whole JSON
//! texts. A real browser's wire is its debugging pipe (file descriptors 3
//! and 4, messages ended by a NUL byte: nothing listens on a port, so no
//! other program here can drive it) or, where there's no pipe, its
//! websocket; the tests' fake browser hands over channels directly.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

/// Whole JSON messages, both ways.
pub struct Wire {
    /// To the browser.
    pub tx: mpsc::UnboundedSender<String>,
    /// From the browser; ends when it goes away.
    pub rx: mpsc::UnboundedReceiver<String>,
}

/// Something the browser said on its own.
#[derive(Clone, Debug)]
pub struct Event {
    /// `Page.loadEventFired`, `Fetch.requestPaused`...
    pub method: String,
    /// Its parameters.
    pub params: Value,
    /// The page session it's about (none: the browser's own).
    pub session: Option<String>,
}

type Waiting = Arc<Mutex<Option<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>>;

/// A connection to a browser: commands go out, answers come back to
/// whoever asked, events to the receiver [`Cdp::start`] returns.
pub struct Cdp {
    tx: mpsc::UnboundedSender<String>,
    next: AtomicU64,
    /// Answers awaited, by id; None once the browser is gone.
    waiting: Waiting,
    /// How long a command may take.
    timeout: Duration,
}

impl Cdp {
    /// Starts reading `wire`; the events come out of the receiver, in
    /// order, until the browser goes away.
    pub fn start(wire: Wire, timeout: Duration) -> (Arc<Cdp>, mpsc::UnboundedReceiver<Event>) {
        let waiting: Waiting = Arc::new(Mutex::new(Some(HashMap::new())));
        let (events_tx, events) = mpsc::unbounded_channel();
        let w = waiting.clone();
        let mut rx = wire.rx;
        tokio::spawn(async move {
            while let Some(text) = rx.recv().await {
                let Ok(v) = serde_json::from_str::<Value>(&text) else {
                    tracing::debug!("the browser sent something that isn't JSON");
                    continue;
                };
                if let Some(id) = v.get("id").and_then(Value::as_u64) {
                    let reply = match v.get("error") {
                        Some(e) => Err(e
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("an error")
                            .to_string()),
                        None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
                    };
                    let tx = w.lock().unwrap().as_mut().and_then(|m| m.remove(&id));
                    if let Some(tx) = tx {
                        let _ = tx.send(reply);
                    }
                } else if let Some(method) = v.get("method").and_then(Value::as_str) {
                    let _ = events_tx.send(Event {
                        method: method.to_string(),
                        params: v.get("params").cloned().unwrap_or(Value::Null),
                        session: v
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    });
                }
            }
            // Gone: everyone still waiting hears so.
            let left = w.lock().unwrap().take();
            for (_, tx) in left.into_iter().flatten() {
                let _ = tx.send(Err("the browser went away".into()));
            }
        });
        let cdp = Arc::new(Cdp {
            tx: wire.tx,
            next: AtomicU64::new(1),
            waiting,
            timeout,
        });
        (cdp, events)
    }

    /// Sends `method` (to the page `session`, or the browser) and waits
    /// for its answer.
    pub async fn call(
        &self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<Value, String> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut w = self.waiting.lock().unwrap();
            let Some(map) = w.as_mut() else {
                return Err("the browser went away".into());
            };
            map.insert(id, tx);
        }
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            message["sessionId"] = json!(s);
        }
        if self.tx.send(message.to_string()).is_err() {
            self.forget(id);
            return Err("the browser went away".into());
        }
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(format!("{method}: {e}")),
            Ok(Err(_)) => Err("the browser went away".into()),
            Err(_) => {
                self.forget(id);
                Err(format!(
                    "{method}: the browser didn't answer within {}s",
                    self.timeout.as_secs()
                ))
            }
        }
    }

    fn forget(&self, id: u64) {
        if let Some(m) = self.waiting.lock().unwrap().as_mut() {
            m.remove(&id);
        }
    }

    /// Whether the browser is still there.
    pub fn alive(&self) -> bool {
        self.waiting.lock().unwrap().is_some() && !self.tx.is_closed()
    }
}

/// The debugging pipe's framing: messages ended by a NUL byte. Bytes in,
/// whole messages out (and what's left of the last one kept).
#[derive(Default)]
pub struct Frames {
    buf: Vec<u8>,
}

/// The longest message taken from a browser (a full-page screenshot is
/// the biggest thing it sends).
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;

impl Frames {
    /// Adds `bytes`; the messages they finish. Err when one grows past
    /// [`MAX_MESSAGE`].
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<String>, String> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|b| *b == 0) {
            let rest = self.buf.split_off(i + 1);
            let mut msg = std::mem::replace(&mut self.buf, rest);
            msg.pop();
            out.push(String::from_utf8_lossy(&msg).into_owned());
        }
        if self.buf.len() > MAX_MESSAGE {
            return Err("the browser sent a message that's too long".into());
        }
        Ok(out)
    }
}

/// The wire over a pipe pair: `to` (the browser's fd 3) and `from` (its
/// fd 4).
pub fn pipe_wire<W, R>(mut to: W, mut from: R) -> Wire
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (tx, mut out) = mpsc::unbounded_channel::<String>();
    let (inc, rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        while let Some(m) = out.recv().await {
            let mut b = m.into_bytes();
            b.push(0);
            if to.write_all(&b).await.is_err() || to.flush().await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut frames = Frames::default();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => match frames.push(&chunk[..n]) {
                    Ok(msgs) => {
                        for m in msgs {
                            if inc.send(m).is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!("{e}");
                        return;
                    }
                },
            }
        }
    });
    Wire { tx, rx }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_split_on_nul() {
        let mut f = Frames::default();
        assert!(f.push(b"{\"a\":").unwrap().is_empty());
        let got = f.push(b"1}\0{\"b\":2}\0{\"c\"").unwrap();
        assert_eq!(got, vec!["{\"a\":1}", "{\"b\":2}"]);
        assert_eq!(f.push(b":3}\0").unwrap(), vec!["{\"c\":3}"]);
    }

    /// Answers by id, events in order, and everyone waiting hears when
    /// the browser goes away.
    #[tokio::test]
    async fn calls_and_events() {
        let (tx, mut to_browser) = mpsc::unbounded_channel();
        let (from_browser, rx) = mpsc::unbounded_channel();
        let (cdp, mut events) = Cdp::start(Wire { tx, rx }, Duration::from_secs(5));
        let browser = tokio::spawn(async move {
            let m: Value = serde_json::from_str(&to_browser.recv().await.unwrap()).unwrap();
            assert_eq!(m["method"], "Page.navigate");
            assert_eq!(m["sessionId"], "S1");
            from_browser
                .send(r#"{"method":"Page.loadEventFired","params":{},"sessionId":"S1"}"#.into())
                .unwrap();
            from_browser
                .send(format!(
                    r#"{{"id":{},"result":{{"frameId":"F"}}}}"#,
                    m["id"]
                ))
                .unwrap();
            let m: Value = serde_json::from_str(&to_browser.recv().await.unwrap()).unwrap();
            from_browser
                .send(format!(
                    r#"{{"id":{},"error":{{"message":"no such node"}}}}"#,
                    m["id"]
                ))
                .unwrap();
            // Then it goes away, with a call unanswered.
            let _ = to_browser.recv().await;
        });
        let r = cdp
            .call("Page.navigate", json!({"url": "x"}), Some("S1"))
            .await
            .unwrap();
        assert_eq!(r["frameId"], "F");
        let e = events.recv().await.unwrap();
        assert_eq!(
            (e.method.as_str(), e.session.as_deref()),
            ("Page.loadEventFired", Some("S1"))
        );
        let err = cdp.call("DOM.focus", json!({}), None).await.unwrap_err();
        assert!(err.contains("no such node"), "{err}");
        let err = cdp.call("Page.reload", json!({}), None).await.unwrap_err();
        assert!(err.contains("went away"), "{err}");
        browser.await.unwrap();
        assert!(!cdp.alive());
    }

    #[tokio::test]
    async fn a_silent_browser_times_out() {
        let (tx, _keep) = mpsc::unbounded_channel();
        let (_from, rx) = mpsc::unbounded_channel::<String>();
        let (cdp, _events) = Cdp::start(Wire { tx, rx }, Duration::from_millis(50));
        let err = cdp.call("Page.enable", json!({}), None).await.unwrap_err();
        assert!(err.contains("didn't answer"), "{err}");
    }
}
