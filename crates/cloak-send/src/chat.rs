//! A chat over a [`Session`]: lines typed on each side, shown on the other.

use crate::session::{FRAME_MAX, Kind, Session};
use crate::transfer::clean;

/// Something that happened in the chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A message from the other side, cleaned for the terminal.
    Message(String),
    /// The other side left.
    Left,
}

/// Runs a chat: sends each line from `lines` (until it ends), reports
/// what the other side says to `on_event`. Ends when either side leaves.
pub async fn run(
    session: Session,
    mut lines: tokio::sync::mpsc::Receiver<String>,
    mut on_event: impl FnMut(Event) + Send,
) -> Result<(), String> {
    let (mut tx, mut rx) = session.split();
    loop {
        tokio::select! {
            line = lines.recv() => match line {
                Some(line) => {
                    for chunk in chunks(&line) {
                        tx.send(Kind::Text, chunk.as_bytes()).await.map_err(|e| e.to_string())?;
                    }
                }
                None => {
                    let _ = tx.send(Kind::Bye, &[]).await;
                    tx.close().await;
                    return Ok(());
                }
            },
            msg = rx.recv() => match msg {
                Ok((Kind::Text, text)) => {
                    on_event(Event::Message(clean(&String::from_utf8_lossy(&text))));
                }
                Ok((Kind::Bye, _)) | Err(crate::session::Error::Gone) => {
                    on_event(Event::Left);
                    return Ok(());
                }
                Ok((k, _)) => return Err(format!("unexpected {k:?} from the other side")),
                Err(e) => return Err(e.to_string()),
            },
        }
    }
}

/// A line in pieces that fit a frame, split on character boundaries.
pub(crate) fn chunks(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = line;
    while rest.len() > FRAME_MAX {
        let mut cut = FRAME_MAX;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    out.push(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lines() {
        let line = "é".repeat(FRAME_MAX);
        let parts = chunks(&line);
        assert!(parts.iter().all(|p| p.len() <= FRAME_MAX));
        assert_eq!(parts.concat(), line);
        assert_eq!(chunks("hi"), vec!["hi"]);
    }
}
