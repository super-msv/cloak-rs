//! Mailboxes for offline delivery, speaking the protocol documented in
//! `crates/cloak-send/src/relay.rs`: one Durable Object per mailbox, its
//! items' chunks in SQLite. It only ever holds ciphertext.

use serde::Deserialize;
use worker::*;

/// Largest item, and most a mailbox holds: as in cloak-send's relay.
const ITEM_MAX: i64 = 32 << 20;
const MAILBOX_MAX: i64 = 64 << 20;
const MAILBOX_ITEMS: i64 = 100;
/// How long complete and unfinished items are kept (milliseconds).
const KEEP: i64 = 7 * 24 * 3600 * 1000;
const UNFINISHED: i64 = 3600 * 1000;

/// `/v1/box/<64 hex digits>`: the mailbox ID.
pub fn parse_path(path: &str) -> Option<String> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let id = parts.next()?;
    let ok = id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (ok && parts.next()? == "box" && parts.next()? == "v1" && parts.next()?.is_empty())
        .then(|| id.to_string())
}

fn valid_item(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> i64 {
    Date::now().as_millis() as i64
}

fn int(v: &SqlStorageValue) -> i64 {
    match v {
        SqlStorageValue::Integer(i) => *i,
        SqlStorageValue::Float(f) => *f as i64,
        _ => 0,
    }
}

const OK: &str = r#"{"ok":true}"#;

fn error(e: &str) -> String {
    serde_json::json!({ "error": e }).to_string()
}

#[derive(Deserialize)]
struct Command {
    op: String,
    #[serde(default)]
    id: String,
}

#[durable_object]
pub struct Mailbox {
    state: State,
}

impl Mailbox {
    fn sql(&self) -> SqlStorage {
        self.state.storage().sql()
    }

    fn setup(&self) -> Result<()> {
        let sql = self.sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, size INTEGER NOT NULL, \
             done INTEGER NOT NULL, created INTEGER NOT NULL)",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS chunks (seq INTEGER PRIMARY KEY, item TEXT NOT NULL, \
             data BLOB NOT NULL)",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS chunks_item ON chunks (item, seq)",
            None,
        )?;
        Ok(())
    }

    fn rows(
        &self,
        query: &str,
        bindings: Vec<SqlStorageValue>,
    ) -> Result<Vec<Vec<SqlStorageValue>>> {
        self.sql().exec(query, bindings)?.raw().collect()
    }

    fn delete(&self, id: &str) -> Result<()> {
        self.sql()
            .exec("DELETE FROM chunks WHERE item = ?", vec![id.into()])?;
        self.sql()
            .exec("DELETE FROM items WHERE id = ?", vec![id.into()])?;
        Ok(())
    }

    /// Removes expired items, and sets the alarm for the next expiry (or
    /// none, when the mailbox is empty).
    async fn expire(&self) -> Result<()> {
        let t = now();
        for row in self.rows(
            "SELECT id FROM items WHERE (done = 1 AND created < ?) OR (done = 0 AND created < ?)",
            vec![(t - KEEP).into(), (t - UNFINISHED).into()],
        )? {
            if let Some(SqlStorageValue::String(id)) = row.first() {
                self.delete(id)?;
            }
        }
        let next = self.rows(
            "SELECT MIN(CASE WHEN done = 1 THEN created + ? ELSE created + ? END) FROM items",
            vec![KEEP.into(), UNFINISHED.into()],
        )?;
        match next.first().and_then(|r| r.first()) {
            Some(v @ (SqlStorageValue::Integer(_) | SqlStorageValue::Float(_))) => {
                let at = int(v).max(t + 1000);
                self.state.storage().set_alarm(at).await?;
            }
            _ => {
                self.state.storage().delete_alarm().await?;
                if self
                    .rows("SELECT COUNT(*) FROM chunks", vec![])?
                    .first()
                    .map(|r| int(&r[0]))
                    == Some(0)
                {
                    self.state.storage().delete_all().await?;
                }
            }
        }
        Ok(())
    }

    fn totals(&self) -> Result<(i64, i64)> {
        let r = self.rows("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM items", vec![])?;
        let r = r.first().cloned().unwrap_or_default();
        Ok((
            r.first().map(int).unwrap_or(0),
            r.get(1).map(int).unwrap_or(0),
        ))
    }

    fn chunk(&self, data: &[u8]) -> Result<Option<String>> {
        if data.len() < 16 {
            return Ok(Some(error("bad chunk")));
        }
        let id = hex(&data[..16]);
        let item = self.rows(
            "SELECT size FROM items WHERE id = ? AND done = 0",
            vec![id.clone().into()],
        )?;
        let Some(size) = item.first().map(|r| int(&r[0])) else {
            return Ok(None); // dropped earlier: already answered
        };
        let len = (data.len() - 16) as i64;
        let (_, total) = self.totals()?;
        if size + len > ITEM_MAX || total + len > MAILBOX_MAX {
            self.delete(&id)?;
            return Ok(Some(error("too big for the mailbox")));
        }
        self.sql().exec(
            "INSERT INTO chunks (item, data) VALUES (?, ?)",
            vec![id.clone().into(), data[16..].to_vec().into()],
        )?;
        self.sql().exec(
            "UPDATE items SET size = size + ? WHERE id = ?",
            vec![len.into(), id.into()],
        )?;
        Ok(None)
    }

    async fn command(&self, ws: &WebSocket, c: Command) -> Result<()> {
        if c.op != "list" && !valid_item(&c.id) {
            return ws.send_with_str(error("bad item id"));
        }
        let id = c.id;
        match c.op.as_str() {
            "list" => {
                let items: Vec<_> = self
                    .rows(
                        "SELECT id, size FROM items WHERE done = 1 ORDER BY created, rowid",
                        vec![],
                    )?
                    .into_iter()
                    .filter_map(|r| match (r.first(), r.get(1)) {
                        (Some(SqlStorageValue::String(id)), Some(size)) => {
                            Some(serde_json::json!({ "id": id, "size": int(size) }))
                        }
                        _ => None,
                    })
                    .collect();
                ws.send_with_str(serde_json::json!({ "items": items }).to_string())
            }
            "put" => {
                if !self
                    .rows("SELECT 1 FROM items WHERE id = ?", vec![id.clone().into()])?
                    .is_empty()
                {
                    return ws.send_with_str(error("that item exists"));
                }
                if self.totals()?.0 >= MAILBOX_ITEMS {
                    return ws.send_with_str(error("the mailbox is full"));
                }
                self.sql().exec(
                    "INSERT INTO items (id, size, done, created) VALUES (?, 0, 0, ?)",
                    vec![id.into(), now().into()],
                )?;
                self.expire().await?;
                ws.send_with_str(OK)
            }
            "end" => {
                let open = self.rows(
                    "SELECT 1 FROM items WHERE id = ? AND done = 0",
                    vec![id.clone().into()],
                )?;
                if open.is_empty() {
                    return ws.send_with_str(error("no such upload"));
                }
                self.sql()
                    .exec("UPDATE items SET done = 1 WHERE id = ?", vec![id.into()])?;
                self.expire().await?;
                ws.send_with_str(OK)
            }
            "get" => {
                if self
                    .rows(
                        "SELECT 1 FROM items WHERE id = ? AND done = 1",
                        vec![id.clone().into()],
                    )?
                    .is_empty()
                {
                    return ws.send_with_str(error("no such item"));
                }
                for row in self.rows(
                    "SELECT data FROM chunks WHERE item = ? ORDER BY seq",
                    vec![id.into()],
                )? {
                    if let Some(SqlStorageValue::Blob(data)) = row.first() {
                        ws.send_with_bytes(data)?;
                    }
                }
                ws.send_with_str(OK)
            }
            "delete" => {
                self.delete(&id)?;
                self.expire().await?;
                ws.send_with_str(OK)
            }
            _ => ws.send_with_str(error("unknown command")),
        }
    }
}

impl DurableObject for Mailbox {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, _req: Request) -> Result<Response> {
        self.setup()?;
        let pair = WebSocketPair::new()?;
        self.state.accept_web_socket(&pair.server);
        Response::from_websocket(pair.client)
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        self.setup()?;
        match message {
            WebSocketIncomingMessage::Binary(data) => {
                if let Some(reply) = self.chunk(&data)? {
                    ws.send_with_str(reply)?;
                }
                Ok(())
            }
            WebSocketIncomingMessage::String(text) => {
                match serde_json::from_str::<Command>(&text) {
                    Ok(c) => self.command(&ws, c).await,
                    Err(_) => ws.send_with_str(error("bad command")),
                }
            }
        }
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _clean: bool,
    ) -> Result<()> {
        let _ = ws.close(Some(1000), Some("bye"));
        Ok(())
    }

    async fn alarm(&self) -> Result<Response> {
        self.setup()?;
        self.expire().await?;
        Response::ok("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let id = "ab".repeat(32);
        assert_eq!(parse_path(&format!("/v1/box/{id}")), Some(id.clone()));
        assert_eq!(parse_path(&format!("/v1/box/{id}/")), Some(id.clone()));
        assert_eq!(parse_path("/v1/box/abc"), None);
        assert_eq!(parse_path(&format!("/v1/7/{id}")), None);
        assert!(valid_item(&"0f".repeat(16)));
        assert!(!valid_item("xyz"));
    }
}
