//! Server-sent events, parsed as the bytes arrive.

use tokio_util::sync::CancellationToken;

use super::{ByteStream, ModelError};

/// One event: its name (empty if none) and its data lines joined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    /// `event:`.
    pub event: String,
    /// `data:`, lines joined by `\n`.
    pub data: String,
}

/// Turns chunks into events. Chunks may split lines (and UTF-8
/// characters) anywhere.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    event: String,
    data: Vec<String>,
}

impl SseParser {
    /// Feeds a chunk, returns the events it completed.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let line = String::from_utf8_lossy(&line).into_owned();
            self.line(&line, &mut out);
        }
        out
    }

    /// Ends the stream: an event not yet followed by a blank line counts.
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        if !self.buf.is_empty() {
            let rest = String::from_utf8_lossy(&std::mem::take(&mut self.buf)).into_owned();
            self.line(rest.trim_end_matches('\r'), &mut out);
        }
        self.line("", &mut out);
        out
    }

    fn line(&mut self, line: &str, out: &mut Vec<SseEvent>) {
        if line.is_empty() {
            if !self.data.is_empty() || !self.event.is_empty() {
                out.push(SseEvent {
                    event: std::mem::take(&mut self.event),
                    data: std::mem::take(&mut self.data).join("\n"),
                });
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event = value.to_string(),
            "data" => self.data.push(value.to_string()),
            _ => {}
        }
    }
}

/// Reads `body` to the end, handing each event to `on_event` (which
/// returns `false` to stop early). Stops with a cancelled error when
/// `cancel` fires.
pub async fn drive(
    mut body: Box<dyn ByteStream>,
    cancel: &CancellationToken,
    mut on_event: impl FnMut(SseEvent) -> Result<bool, ModelError>,
) -> Result<(), ModelError> {
    let mut parser = SseParser::default();
    loop {
        let chunk = tokio::select! {
            c = body.next() => c,
            _ = cancel.cancelled() => return Err(ModelError::cancelled()),
        };
        let events = match chunk {
            Some(Ok(bytes)) => parser.feed(&bytes),
            Some(Err(e)) => return Err(e),
            None => {
                for e in parser.finish() {
                    if !on_event(e)? {
                        break;
                    }
                }
                return Ok(());
            }
        };
        for e in events {
            if !on_event(e)? {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_anywhere() {
        let text = "event: a\r\ndata: one\ndata: two\n\n: comment\ndata:x\n\nevent: b\ndata: é\n\n";
        let whole = SseParser::default().feed(text.as_bytes());
        for size in 1..8 {
            let mut p = SseParser::default();
            let mut got = Vec::new();
            for c in text.as_bytes().chunks(size) {
                got.extend(p.feed(c));
            }
            got.extend(p.finish());
            assert_eq!(got, whole, "chunk size {size}");
        }
        assert_eq!(whole.len(), 3);
        assert_eq!(whole[0].data, "one\ntwo");
        assert_eq!(whole[1].event, "");
        assert_eq!(whole[1].data, "x");
        assert_eq!(whole[2].data, "é");
    }

    #[test]
    fn last_event_without_blank_line() {
        let mut p = SseParser::default();
        assert!(p.feed(b"data: [DONE]").is_empty());
        assert_eq!(p.finish()[0].data, "[DONE]");
    }
}
