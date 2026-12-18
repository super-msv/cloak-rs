//! Mailboxes for offline delivery, speaking the protocol documented in
//! `crates/cloak-send/src/relay.rs`: one Durable Object per mailbox, its
//! items' chunks in SQLite. It only ever holds ciphertext.

use serde::Deserialize;
use worker::*;

/// Largest item, and most a mailbox holds: as in cloak-send's relay.
const ITEM_MAX: i64 = 32 << 20;
const WATCH: &str = "watch";
const NEW: &str = r#"{"new":true}"#;
const MAILBOX_MAX: i64 = 64 << 20;
const MAILBOX_ITEMS: i64 = 100;
/// Most all mailboxes together hold (the free plan allows 5 GB): past it,
/// the oldest items anywhere are dropped.
const STORAGE_MAX: i64 = 4 << 30;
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
    env: Env,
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
        sql.exec(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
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

    /// Deletes an item, telling the storage count if it was complete.
    async fn delete(&self, id: &str) -> Result<()> {
        let done = !self
            .rows(
                "SELECT 1 FROM items WHERE id = ? AND done = 1",
                vec![id.into()],
            )?
            .is_empty();
        self.drop_item(id)?;
        if done {
            self.tell_quota("remove", id, 0, 0).await;
        }
        Ok(())
    }

    fn drop_item(&self, id: &str) -> Result<()> {
        self.sql()
            .exec("DELETE FROM chunks WHERE item = ?", vec![id.into()])?;
        self.sql()
            .exec("DELETE FROM items WHERE id = ?", vec![id.into()])?;
        Ok(())
    }

    /// This mailbox's ID (from the URL it was first opened with).
    fn name(&self) -> Option<String> {
        match self
            .rows("SELECT value FROM meta WHERE key = 'id'", vec![])
            .ok()?
            .first()?
            .first()?
        {
            SqlStorageValue::String(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// Keeps the storage count up to date; a failure only loses accuracy.
    async fn tell_quota(&self, op: &str, item: &str, size: i64, created: i64) {
        let Some(mailbox) = self.name() else { return };
        let url = format!(
            "https://quota/{op}?mailbox={mailbox}&item={item}&size={size}&created={created}"
        );
        let stub = self
            .env
            .durable_object("QUOTA")
            .and_then(|ns| ns.get_by_name("global"));
        if let Ok(stub) = stub
            && let Err(e) = stub.fetch_with_str(&url).await
        {
            console_warn!("quota {op}: {e}");
        }
    }

    /// Makes room for `need` more bytes (and one more item, with
    /// `new_item`) by dropping the oldest complete items, never `keep`.
    async fn make_room(&self, need: i64, new_item: bool, keep: &str) -> Result<bool> {
        loop {
            let (count, total) = self.totals()?;
            let items_ok = !new_item || count < MAILBOX_ITEMS;
            if items_ok && total + need <= MAILBOX_MAX {
                return Ok(true);
            }
            let oldest = self.rows(
                "SELECT id FROM items WHERE done = 1 AND id != ? ORDER BY created, rowid LIMIT 1",
                vec![keep.into()],
            )?;
            match oldest.first().and_then(|r| r.first()) {
                Some(SqlStorageValue::String(id)) => {
                    let id = id.clone();
                    self.delete(&id).await?;
                }
                _ => return Ok(false),
            }
        }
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
                self.delete(id).await?;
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

    async fn chunk(&self, data: &[u8]) -> Result<Option<String>> {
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
        if size + len > ITEM_MAX || !self.make_room(len, false, &id).await? {
            self.drop_item(&id)?;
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
                if !self.make_room(0, true, &id).await? {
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
                self.sql().exec(
                    "UPDATE items SET done = 1 WHERE id = ?",
                    vec![id.clone().into()],
                )?;
                let row = self.rows(
                    "SELECT size, created FROM items WHERE id = ?",
                    vec![id.clone().into()],
                )?;
                let (size, created) = row
                    .first()
                    .map(|r| (int(&r[0]), int(&r[1])))
                    .unwrap_or((0, now()));
                // Reply first: the count may drop older items elsewhere.
                ws.send_with_str(OK)?;
                for watcher in self.state.get_websockets_with_tag(WATCH) {
                    let _ = watcher.send_with_str(NEW);
                }
                self.tell_quota("add", &id, size, created).await;
                self.expire().await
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
                self.delete(&id).await?;
                self.expire().await?;
                ws.send_with_str(OK)
            }
            _ => ws.send_with_str(error("unknown command")),
        }
    }
}

impl DurableObject for Mailbox {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.setup()?;
        let path = req.path();
        // From the storage count (not reachable from outside: the front
        // Worker only passes /v1/box/ requests on).
        if let Some(item) = path.strip_prefix("/internal/evict/") {
            if valid_item(item) {
                self.drop_item(item)?;
                self.expire().await?;
            }
            return Response::ok("");
        }
        if let Some(id) = parse_path(&path) {
            self.sql().exec(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('id', ?)",
                vec![id.into()],
            )?;
        }
        let pair = WebSocketPair::new()?;
        // `?watch`: told `{"new":true}` when an item arrives, nothing else
        // (an idle socket hibernates, so watching costs nothing).
        if req.url()?.query() == Some("watch") {
            self.state
                .accept_websocket_with_tags(&pair.server, &[WATCH]);
        } else {
            self.state.accept_web_socket(&pair.server);
        }
        Response::from_websocket(pair.client)
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        self.setup()?;
        if self.state.get_tags(&ws).iter().any(|t| t == WATCH) {
            return Ok(()); // watchers only listen
        }
        match message {
            WebSocketIncomingMessage::Binary(data) => {
                if let Some(reply) = self.chunk(&data).await? {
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

/// The count of what all mailboxes hold: one object, told of every
/// complete item and every deletion. Past [`STORAGE_MAX`], it has the
/// oldest items dropped, wherever they are.
#[durable_object]
pub struct Quota {
    state: State,
    env: Env,
}

impl Quota {
    fn sql(&self) -> SqlStorage {
        self.state.storage().sql()
    }
}

impl DurableObject for Quota {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let sql = self.sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS items (mailbox TEXT NOT NULL, item TEXT NOT NULL, \
             size INTEGER NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (mailbox, item))",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS items_age ON items (created)",
            None,
        )?;
        let url = req.url()?;
        let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let (mailbox, item) = (get("mailbox"), get("item"));
        match url.path() {
            "/add" => {
                let size: i64 = get("size").parse().unwrap_or(0);
                let created: i64 = get("created").parse().unwrap_or_else(|_| now());
                sql.exec(
                    "INSERT OR REPLACE INTO items (mailbox, item, size, created) VALUES (?, ?, ?, ?)",
                    vec![mailbox.into(), item.into(), size.into(), created.into()],
                )?;
                // A lower limit can be set for testing.
                let max = self
                    .env
                    .var("STORAGE_MAX")
                    .ok()
                    .and_then(|v| v.to_string().parse().ok())
                    .unwrap_or(STORAGE_MAX);
                loop {
                    let total: Vec<Vec<SqlStorageValue>> = sql
                        .exec("SELECT COALESCE(SUM(size), 0) FROM items", None)?
                        .raw()
                        .collect::<Result<_>>()?;
                    if total.first().map(|r| int(&r[0])).unwrap_or(0) <= max {
                        break;
                    }
                    let oldest: Vec<Vec<SqlStorageValue>> = sql
                        .exec(
                            "SELECT mailbox, item FROM items ORDER BY created LIMIT 1",
                            None,
                        )?
                        .raw()
                        .collect::<Result<_>>()?;
                    let Some((SqlStorageValue::String(m), SqlStorageValue::String(i))) =
                        oldest.first().map(|r| (r[0].clone(), r[1].clone()))
                    else {
                        break;
                    };
                    sql.exec(
                        "DELETE FROM items WHERE mailbox = ? AND item = ?",
                        vec![m.clone().into(), i.clone().into()],
                    )?;
                    let stub = self.env.durable_object("MAILBOXES")?.get_by_name(&m)?;
                    if let Err(e) = stub
                        .fetch_with_str(&format!("https://mailbox/internal/evict/{i}"))
                        .await
                    {
                        console_warn!("evicting {i}: {e}");
                    }
                }
            }
            "/remove" => {
                sql.exec(
                    "DELETE FROM items WHERE mailbox = ? AND item = ?",
                    vec![mailbox.into(), item.into()],
                )?;
            }
            _ => return Response::error("not found", 404),
        }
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
