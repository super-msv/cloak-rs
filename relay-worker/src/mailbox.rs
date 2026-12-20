//! Mailboxes for offline delivery, speaking the protocol documented in
//! `crates/cloak-send/src/relay.rs`: one Durable Object per mailbox, its
//! items' chunks in SQLite. It only ever holds ciphertext.
//!
//! Each mailbox object is named by a hash of its ID ([`box_name`]), and
//! that hash is all the storage count ([`Quota`]) ever sees. Bytes are
//! counted as they arrive, against the storage count (so unfinished
//! uploads count too) and the mailbox's own minute: each mailbox takes so
//! many items and bytes a minute from everyone together, fewer under load
//! (`crate::guard::Level`), so a known mailbox can't be flooded from many
//! places. Nothing is counted per sender.

use serde::Deserialize;
use worker::*;

use crate::guard::Bucket;
use crate::{hex, load};

/// Largest item, and most a mailbox holds: as in cloak-send's relay.
const ITEM_MAX: i64 = 32 << 20;
const WATCH: &str = "watch";
const NEW: &str = r#"{"new":true}"#;
const MAILBOX_MAX: i64 = 64 << 20;
const MAILBOX_ITEMS: i64 = 100;
/// How long complete and unfinished items are kept (milliseconds).
const KEEP: i64 = 7 * 24 * 3600 * 1000;
const UNFINISHED: i64 = 3600 * 1000;
/// Bytes counted ahead for an upload at most, at a time: its first chunk's
/// size, then twice as much each time, up to this. A small item costs one
/// round of counting, a big one a round per MiB.
const COUNT_AHEAD: i64 = 1 << 20;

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

/// The name of mailbox `id`'s object: a hash, so neither the object nor
/// the storage count keeps the ID itself.
pub fn box_name(id: &str) -> String {
    crate::hash("cloak relay mailbox v1", id.as_bytes())
}

fn valid_item(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

use crate::now;

fn int(v: &SqlStorageValue) -> i64 {
    match v {
        SqlStorageValue::Integer(i) => *i,
        SqlStorageValue::Float(f) => *f as i64,
        _ => 0,
    }
}

fn string(v: Option<&SqlStorageValue>) -> Option<String> {
    match v {
        Some(SqlStorageValue::String(s)) => Some(s.clone()),
        _ => None,
    }
}

const OK: &str = r#"{"ok":true}"#;
const MAILBOX_BUSY: &str = "this mailbox is taking in too much right now (the relay limits \
     each one): try again in a minute";
const FULL: &str = "the relay is full; try again later";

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

    async fn setup(&self) -> Result<()> {
        let sql = self.sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            None,
        )?;
        // Objects from before mailboxes were named by a hash kept the raw
        // ID: nobody reaches them any more, so they go.
        if !self
            .rows("SELECT 1 FROM meta WHERE key = 'id'", vec![])?
            .is_empty()
        {
            self.state.storage().delete_all().await?;
            sql.exec(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                None,
            )?;
        }
        // `counted`: bytes the storage count and the client's budget have
        // been told of (at least `size` while uploading, `size` once done).
        sql.exec(
            "CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, size INTEGER NOT NULL, \
             counted INTEGER NOT NULL, done INTEGER NOT NULL, created INTEGER NOT NULL)",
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
        // What this mailbox took in this minute: items and bytes.
        sql.exec(
            "CREATE TABLE IF NOT EXISTS rate (kind TEXT PRIMARY KEY, used REAL NOT NULL, \
             at INTEGER NOT NULL)",
            None,
        )?;
        Ok(())
    }

    /// Takes `amount` of this mailbox's minute of `kind` ("items" or
    /// "bytes"), at the isolate's last known level; false if it's used up.
    /// Awaits nothing, so messages are handled in order.
    fn take(&self, kind: &str, amount: f64) -> Result<bool> {
        let level = load::cached();
        let per_minute = if kind == "items" {
            level.mailbox_items()
        } else {
            level.mailbox_bytes()
        };
        let row = self.rows(
            "SELECT used, at FROM rate WHERE kind = ?",
            vec![kind.into()],
        )?;
        let mut bucket = match row.first() {
            Some(r) => Bucket {
                used: match r.first() {
                    Some(SqlStorageValue::Float(f)) => *f,
                    Some(v) => int(v) as f64,
                    None => 0.0,
                },
                at: r.get(1).map(int).unwrap_or(0),
            },
            None => Bucket::default(),
        };
        let ok = bucket.take(now(), amount, per_minute);
        self.sql().exec(
            "INSERT OR REPLACE INTO rate (kind, used, at) VALUES (?, ?, ?)",
            vec![kind.into(), bucket.used.into(), bucket.at.into()],
        )?;
        Ok(ok)
    }

    fn rows(
        &self,
        query: &str,
        bindings: Vec<SqlStorageValue>,
    ) -> Result<Vec<Vec<SqlStorageValue>>> {
        self.sql().exec(query, bindings)?.raw().collect()
    }

    /// Drops an item; whether the storage count knows of it (then it must
    /// be told, with [`Self::release`]).
    fn remove(&self, id: &str) -> Result<bool> {
        let counted = self
            .rows("SELECT counted FROM items WHERE id = ?", vec![id.into()])?
            .first()
            .is_some_and(|r| int(&r[0]) > 0);
        self.drop_item(id)?;
        Ok(counted)
    }

    /// Tells the storage count these items are gone.
    async fn release(&self, ids: &[String]) {
        for id in ids {
            self.tell_quota("remove", id, 0, 0).await;
        }
    }

    async fn delete(&self, id: &str) -> Result<()> {
        if self.remove(id)? {
            self.release(&[id.to_string()]).await;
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

    /// This mailbox's object name (a hash of its ID).
    fn name(&self) -> Option<String> {
        let rows = self
            .rows("SELECT value FROM meta WHERE key = 'box'", vec![])
            .ok()?;
        string(rows.first()?.first())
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
    /// The dropped items to [`Self::release`], or `None` if there's no room.
    /// Awaits nothing, so messages are handled in order.
    fn make_room(&self, need: i64, new_item: bool, keep: &str) -> Result<Option<Vec<String>>> {
        let mut dropped = Vec::new();
        loop {
            let (count, total) = self.totals()?;
            let items_ok = !new_item || count < MAILBOX_ITEMS;
            if items_ok && total + need <= MAILBOX_MAX {
                return Ok(Some(dropped));
            }
            let oldest = self.rows(
                "SELECT id FROM items WHERE done = 1 AND id != ? ORDER BY created, rowid LIMIT 1",
                vec![keep.into()],
            )?;
            match string(oldest.first().and_then(|r| r.first())) {
                Some(id) => {
                    if self.remove(&id)? {
                        dropped.push(id);
                    }
                }
                None => return Ok(None),
            }
        }
    }

    /// Removes expired items, and sets the alarm for the next expiry (or
    /// none, when the mailbox is empty).
    async fn expire(&self) -> Result<()> {
        let t = now();
        let mut gone = Vec::new();
        for row in self.rows(
            "SELECT id FROM items WHERE (done = 1 AND created < ?) OR (done = 0 AND created < ?)",
            vec![(t - KEEP).into(), (t - UNFINISHED).into()],
        )? {
            if let Some(id) = string(row.first())
                && self.remove(&id)?
            {
                gone.push(id);
            }
        }
        // An unfinished upload that expires gives its bytes back here.
        self.release(&gone).await;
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
            "SELECT size, counted, created FROM items WHERE id = ? AND done = 0",
            vec![id.clone().into()],
        )?;
        let Some((size, counted, created)) =
            item.first().map(|r| (int(&r[0]), int(&r[1]), int(&r[2])))
        else {
            return Ok(None); // dropped earlier: already answered
        };
        let len = (data.len() - 16) as i64;
        load::passed(len as u64);
        if !self.take("bytes", len as f64)? {
            self.delete(&id).await?;
            return Ok(Some(error(MAILBOX_BUSY)));
        }
        let room = if size + len > ITEM_MAX {
            None
        } else {
            self.make_room(len, false, &id)?
        };
        let Some(dropped) = room else {
            self.delete(&id).await?;
            return Ok(Some(error("too big for the mailbox")));
        };
        // Stored and counted ahead before anything is awaited, so the next
        // chunk can't overtake this one.
        let ahead = if size + len > counted {
            (size + len - counted).max(counted.min(COUNT_AHEAD))
        } else {
            0
        };
        self.sql().exec(
            "INSERT INTO chunks (item, data) VALUES (?, ?)",
            vec![id.clone().into(), data[16..].to_vec().into()],
        )?;
        self.sql().exec(
            "UPDATE items SET size = size + ?, counted = counted + ? WHERE id = ?",
            vec![len.into(), ahead.into(), id.clone().into()],
        )?;
        self.release(&dropped).await;
        if ahead == 0 {
            return Ok(None);
        }
        self.tell_quota("add", &id, ahead, created).await;
        // The count may have dropped this very item to stay under the
        // relay's limit (and then forgot it); if it went some other way
        // meanwhile, the count must forget it too.
        if self
            .rows("SELECT 1 FROM items WHERE id = ?", vec![id.clone().into()])?
            .is_empty()
        {
            self.release(std::slice::from_ref(&id)).await;
            return Ok(Some(error(FULL)));
        }
        Ok(None)
    }

    async fn command(&self, ws: &WebSocket, c: Command) -> Result<()> {
        if c.op == "put"
            && valid_item(&c.id)
            && self
                .rows(
                    "SELECT 1 FROM items WHERE id = ?",
                    vec![c.id.clone().into()],
                )?
                .is_empty()
            && !self.take("items", 1.0)?
        {
            return ws.send_with_str(error(MAILBOX_BUSY));
        }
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
                let Some(dropped) = self.make_room(0, true, &id)? else {
                    return ws.send_with_str(error("the mailbox is full"));
                };
                self.sql().exec(
                    "INSERT INTO items (id, size, counted, done, created) VALUES (?, 0, 0, 0, ?)",
                    vec![id.into(), now().into()],
                )?;
                ws.send_with_str(OK)?;
                self.release(&dropped).await;
                self.expire().await
            }
            "end" => {
                let row = self.rows(
                    "SELECT size, counted, created FROM items WHERE id = ? AND done = 0",
                    vec![id.clone().into()],
                )?;
                let Some((size, counted, created)) =
                    row.first().map(|r| (int(&r[0]), int(&r[1]), int(&r[2])))
                else {
                    return ws.send_with_str(error("no such upload"));
                };
                self.sql().exec(
                    "UPDATE items SET done = 1, counted = size WHERE id = ?",
                    vec![id.clone().into()],
                )?;
                // Reply first: the count may drop older items elsewhere.
                ws.send_with_str(OK)?;
                for watcher in self.state.get_websockets_with_tag(WATCH) {
                    let _ = watcher.send_with_str(NEW);
                }
                // Gives back what was counted ahead and not used.
                if counted > size {
                    self.tell_quota("add", &id, size - counted, created).await;
                }
                self.expire().await
            }
            "get" => {
                let row = self.rows(
                    "SELECT size FROM items WHERE id = ? AND done = 1",
                    vec![id.clone().into()],
                )?;
                let Some(size) = row.first().map(|r| int(&r[0])) else {
                    return ws.send_with_str(error("no such item"));
                };
                load::passed(size.max(0) as u64);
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
                let counted = self.remove(&id)?;
                ws.send_with_str(OK)?;
                if counted {
                    self.release(&[id]).await;
                }
                self.expire().await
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
        self.setup().await?;
        let path = req.path();
        // From the storage count (not reachable from outside: the front
        // Worker only passes /v1/box/ requests on). The count has already
        // forgotten the item.
        if let Some(item) = path.strip_prefix("/internal/evict/") {
            if valid_item(item) {
                self.drop_item(item)?;
                self.expire().await?;
            }
            return Response::ok("");
        }
        if let Some(id) = parse_path(&path) {
            self.sql().exec(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('box', ?)",
                vec![box_name(&id).into()],
            )?;
        }
        // Brings the isolate's level up to date for the limits below.
        load::level(&self.env).await;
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
        self.setup().await?;
        if self.state.get_tags(&ws).iter().any(|t| t == WATCH) {
            return Ok(()); // watchers only listen
        }
        match message {
            WebSocketIncomingMessage::Binary(data) => {
                if let Some(reply) = self.chunk(&data).await? {
                    ws.send_with_str(reply)?;
                }
            }
            WebSocketIncomingMessage::String(text) => {
                match serde_json::from_str::<Command>(&text) {
                    Ok(c) => self.command(&ws, c).await?,
                    Err(_) => ws.send_with_str(error("bad command"))?,
                }
            }
        }
        // Reports what was counted, at most once a second, and refreshes
        // the level: after this message is done with.
        load::level(&self.env).await;
        Ok(())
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
        self.setup().await?;
        self.expire().await?;
        Response::ok("")
    }
}

/// The count of what all mailboxes hold, uploads under way included: one
/// object, told of bytes as they arrive and of every deletion. Past
/// [`STORAGE_MAX`], it has the biggest mailbox's oldest items dropped, so
/// whoever stores the most loses first. It knows mailboxes only by
/// [`box_name`].
#[durable_object]
pub struct Quota {
    state: State,
    env: Env,
}

impl Quota {
    fn sql(&self) -> SqlStorage {
        self.state.storage().sql()
    }

    fn rows(
        &self,
        query: &str,
        bindings: Vec<SqlStorageValue>,
    ) -> Result<Vec<Vec<SqlStorageValue>>> {
        self.sql().exec(query, bindings)?.raw().collect()
    }

    fn setup(&self) -> Result<()> {
        let sql = self.sql();
        // The old table, keyed by raw mailbox IDs.
        sql.exec("DROP TABLE IF EXISTS items", None)?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS stored (mailbox TEXT NOT NULL, item TEXT NOT NULL, \
             size INTEGER NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (mailbox, item))",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS stored_age ON stored (mailbox, created)",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS boxes (mailbox TEXT PRIMARY KEY, size INTEGER NOT NULL)",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS boxes_size ON boxes (size)",
            None,
        )?;
        Ok(())
    }

    /// Adds `delta` bytes to an item (only ever lowering one it knows).
    fn add(&self, mailbox: &str, item: &str, delta: i64, created: i64) -> Result<()> {
        let row = self.rows(
            "SELECT size FROM stored WHERE mailbox = ? AND item = ?",
            vec![mailbox.into(), item.into()],
        )?;
        let old = row.first().map(|r| int(&r[0]));
        if delta < 0 && old.is_none() {
            return Ok(());
        }
        let old = old.unwrap_or(0);
        let new = (old + delta).max(0);
        self.sql().exec(
            "INSERT INTO stored (mailbox, item, size, created) VALUES (?, ?, ?, ?) \
             ON CONFLICT (mailbox, item) DO UPDATE SET size = excluded.size",
            vec![mailbox.into(), item.into(), new.into(), created.into()],
        )?;
        self.sql().exec(
            "INSERT INTO boxes (mailbox, size) VALUES (?, ?) \
             ON CONFLICT (mailbox) DO UPDATE SET size = size + excluded.size",
            vec![mailbox.into(), (new - old).into()],
        )?;
        Ok(())
    }

    /// Forgets an item.
    fn remove(&self, mailbox: &str, item: &str) -> Result<()> {
        let row = self.rows(
            "SELECT size FROM stored WHERE mailbox = ? AND item = ?",
            vec![mailbox.into(), item.into()],
        )?;
        let Some(size) = row.first().map(|r| int(&r[0])) else {
            return Ok(());
        };
        self.sql().exec(
            "DELETE FROM stored WHERE mailbox = ? AND item = ?",
            vec![mailbox.into(), item.into()],
        )?;
        self.sql().exec(
            "UPDATE boxes SET size = size - ? WHERE mailbox = ?",
            vec![size.into(), mailbox.into()],
        )?;
        self.forget_if_empty(mailbox)
    }

    fn forget_if_empty(&self, mailbox: &str) -> Result<()> {
        self.sql().exec(
            "DELETE FROM boxes WHERE mailbox = ? AND NOT EXISTS \
             (SELECT 1 FROM stored WHERE mailbox = ?)",
            vec![mailbox.into(), mailbox.into()],
        )?;
        Ok(())
    }

    /// Drops the biggest mailbox's oldest item until all fit in `max`.
    async fn evict(&self, max: i64) -> Result<()> {
        loop {
            let total = self.rows("SELECT COALESCE(SUM(size), 0) FROM boxes", vec![])?;
            if total.first().map(|r| int(&r[0])).unwrap_or(0) <= max {
                return Ok(());
            }
            let biggest = self.rows(
                "SELECT mailbox FROM boxes ORDER BY size DESC LIMIT 1",
                vec![],
            )?;
            let Some(m) = string(biggest.first().and_then(|r| r.first())) else {
                return Ok(());
            };
            let oldest = self.rows(
                "SELECT item FROM stored WHERE mailbox = ? ORDER BY created, rowid LIMIT 1",
                vec![m.clone().into()],
            )?;
            let Some(i) = string(oldest.first().and_then(|r| r.first())) else {
                self.forget_if_empty(&m)?;
                continue;
            };
            // Forgotten before the mailbox is told, so that a count running
            // meanwhile doesn't pick the same item.
            self.remove(&m, &i)?;
            let stub = self.env.durable_object("MAILBOXES")?.get_by_name(&m)?;
            if let Err(e) = stub
                .fetch_with_str(&format!("https://mailbox/internal/evict/{i}"))
                .await
            {
                console_warn!("evicting an item: {e}");
            }
        }
    }
}

impl DurableObject for Quota {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.setup()?;
        let url = req.url()?;
        let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let (mailbox, item) = (get("mailbox"), get("item"));
        if !valid_name(&mailbox) || !valid_item(&item) {
            return Response::error("bad mailbox or item", 400);
        }
        match url.path() {
            "/add" => {
                let delta: i64 = get("size").parse().unwrap_or(0);
                let created: i64 = get("created").parse().unwrap_or_else(|_| now());
                self.add(&mailbox, &item, delta, created)?;
                // A lower limit can be set for testing.
                let max = self
                    .env
                    .var("STORAGE_MAX")
                    .ok()
                    .and_then(|v| v.to_string().parse().ok())
                    .unwrap_or(load::STORAGE_MAX);
                self.evict(max).await?;
            }
            "/remove" => self.remove(&mailbox, &item)?,
            _ => return Response::error("not found", 404),
        }
        // What all mailboxes hold now, for the load.
        let total = self.rows("SELECT COALESCE(SUM(size), 0) FROM boxes", vec![])?;
        load::stored(total.first().map(|r| int(&r[0])).unwrap_or(0).max(0) as u64);
        load::level(&self.env).await;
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

    #[test]
    fn box_names_hide_the_id() {
        let id = "ab".repeat(32);
        let name = box_name(&id);
        assert!(valid_name(&name));
        assert_ne!(name, id);
        assert_eq!(name, box_name(&id));
        assert_ne!(name, box_name(&"ac".repeat(32)));
    }
}
