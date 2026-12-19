//! The relay's load, in one Durable Object (`Load`, named "global"), and
//! what each isolate keeps of it.
//!
//! Every part of the relay counts what it does in its isolate (requests
//! arriving, bytes passed, the storage count's total) and reports it to
//! the `Load` object at most once a second, getting back the difficulty
//! to ask for (see `crate::guard`) and the key challenges are MACed with.
//! So a flood costs one report a second per isolate, not a call per
//! request. The object also spends solved challenges (once each, kept in
//! its SQLite until they'd have expired) and leases live channels, to cap
//! how many there are.
//!
//! Nothing here is about a caller: only counts, challenges' random parts
//! and channels' random lease IDs.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use worker::js_sys;
use worker::*;

use crate::guard::{self, Level};
use crate::{hex, now};

/// How often an isolate reports, and refreshes the level (milliseconds).
const REPORT_EVERY: i64 = 1_000;
/// How long a channel's lease lasts unless renewed (milliseconds).
pub const LEASE: i64 = 15 * 60 * 1000;
/// How often a live channel renews its lease.
pub const RENEW: i64 = 5 * 60 * 1000;
/// Most all mailboxes hold (the free plan allows 5 GB): past it, the
/// biggest mailbox's oldest items are dropped. See `crate::mailbox`.
pub const STORAGE_MAX: i64 = 4 << 30;

/// What the `Load` object answers a report with.
#[derive(Serialize, Deserialize, Default, Clone)]
struct State {
    bits: u8,
    /// The challenges' key, in hex.
    key: String,
}

/// This isolate's view: counts not yet reported, and the last answer.
#[derive(Default)]
struct Local {
    arrived: u64,
    bytes: u64,
    storage: Option<u64>,
    state: State,
    key: Vec<u8>,
    /// When it last reported.
    reported: i64,
}

thread_local! {
    static LOCAL: RefCell<Local> = RefCell::new(Local::default());
    static SPENDS: Cell<u32> = const { Cell::new(0) };
}

/// Counts a request arriving.
pub fn arrived() {
    LOCAL.with(|l| l.borrow_mut().arrived += 1);
}

/// Counts `n` bytes passed on.
pub fn passed(n: u64) {
    LOCAL.with(|l| l.borrow_mut().bytes += n);
}

/// What all mailboxes hold now (from the storage count).
pub fn stored(total: u64) {
    LOCAL.with(|l| l.borrow_mut().storage = Some(total));
}

/// The isolate's last known level, without asking (for handlers that
/// mustn't await).
pub fn cached() -> Level {
    LOCAL.with(|l| {
        let l = l.borrow();
        Level {
            bits: if l.key.is_empty() { 0 } else { l.state.bits },
        }
    })
}

fn stub(env: &Env) -> Result<Stub> {
    env.durable_object("LOAD")?.get_by_name("global")
}

/// The level now, and the challenges' key: this isolate's last answer
/// from the `Load` object, or a new one (with what it counted meanwhile)
/// if that's a second old. If the object can't be reached, the last
/// answer stands (and with none yet, nothing is asked).
pub async fn level(env: &Env) -> (Level, Vec<u8>) {
    let t = now();
    let due = LOCAL.with(|l| {
        let mut l = l.borrow_mut();
        if t - l.reported < REPORT_EVERY && !l.key.is_empty() {
            return None;
        }
        // Marked now, so only one report is under way at a time.
        l.reported = t;
        Some((
            std::mem::take(&mut l.arrived),
            std::mem::take(&mut l.bytes),
            l.storage.take(),
        ))
    });
    if let Some((arrived, bytes, storage)) = due {
        let mut url = format!("https://load/report?arrived={arrived}&bytes={bytes}");
        if let Some(s) = storage {
            url.push_str(&format!("&storage={s}"));
        }
        let answer = async { stub(env)?.fetch_with_str(&url).await?.json::<State>().await };
        match answer.await {
            Ok(state) => LOCAL.with(|l| {
                let mut l = l.borrow_mut();
                l.key = unhex(&state.key);
                l.state = state;
            }),
            Err(e) => {
                console_warn!("load report: {e}");
                // Counted again next time.
                LOCAL.with(|l| {
                    let mut l = l.borrow_mut();
                    l.arrived += arrived;
                    l.bytes += bytes;
                    l.storage = l.storage.or(storage);
                });
            }
        }
    }
    LOCAL.with(|l| {
        let l = l.borrow();
        // Without a key there's no challenge to send.
        let bits = if l.key.is_empty() { 0 } else { l.state.bits };
        (Level { bits }, l.key.clone())
    })
}

/// Uses a solved challenge: false if it was used before.
pub async fn spend(env: &Env, proof: &guard::Proof) -> Result<bool> {
    let url = format!(
        "https://load/spend?id={}&expires={}",
        proof.id, proof.expires
    );
    let res = stub(env)?.fetch_with_str(&url).await?;
    Ok(res.status_code() == 200)
}

/// Asks for a live channel's lease: false if there are too many.
pub async fn lease(env: &Env, id: &str, op: &str) -> Result<bool> {
    let url = format!("https://load/channel/{op}?lease={id}");
    let res = stub(env)?.fetch_with_str(&url).await?;
    Ok(res.status_code() == 200)
}

/// Random bytes, from the platform's CSPRNG.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    use worker::wasm_bindgen::JsCast;
    let crypto = js_sys::Reflect::get(&js_sys::global(), &"crypto".into())
        .map_err(|_| Error::RustError("no crypto".into()))?;
    let get = js_sys::Reflect::get(&crypto, &"getRandomValues".into())
        .ok()
        .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| Error::RustError("no getRandomValues".into()))?;
    let array = js_sys::Uint8Array::new_with_length(N as u32);
    get.call1(&crypto, &array)
        .map_err(|_| Error::RustError("getRandomValues failed".into()))?;
    let mut out = [0u8; N];
    array.copy_to(&mut out);
    Ok(out)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .filter_map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

/// The relay's load (see the module docs).
#[durable_object]
pub struct Load {
    state: worker::State,
    load: RefCell<guard::Load>,
    /// Live channels' leases, until when.
    leases: RefCell<HashMap<String, i64>>,
    key: RefCell<Option<String>>,
}

impl Load {
    fn sql(&self) -> SqlStorage {
        self.state.storage().sql()
    }

    fn setup(&self) -> Result<()> {
        let sql = self.sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS spent (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS spent_expires ON spent (expires)",
            None,
        )?;
        Ok(())
    }

    /// The challenges' key: made once, kept in storage.
    fn key(&self) -> Result<String> {
        if let Some(k) = self.key.borrow().clone() {
            return Ok(k);
        }
        let rows: Vec<Vec<SqlStorageValue>> = self
            .sql()
            .exec("SELECT value FROM meta WHERE key = 'key'", None)?
            .raw()
            .collect::<Result<_>>()?;
        let key = match rows.first().and_then(|r| r.first()) {
            Some(SqlStorageValue::String(k)) => k.clone(),
            _ => {
                let k = hex(&random::<32>()?);
                self.sql().exec(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('key', ?)",
                    vec![k.clone().into()],
                )?;
                k
            }
        };
        *self.key.borrow_mut() = Some(key.clone());
        Ok(key)
    }

    /// The level now, with live channels counted.
    fn level(&self, t: i64) -> Level {
        let mut leases = self.leases.borrow_mut();
        leases.retain(|_, &mut until| until > t);
        let mut load = self.load.borrow_mut();
        load.channels = leases.len() as u64;
        load.level(t)
    }
}

impl DurableObject for Load {
    fn new(state: worker::State, env: Env) -> Self {
        // A lower storage limit can be set for testing.
        let max = env
            .var("STORAGE_MAX")
            .ok()
            .and_then(|v| v.to_string().parse().ok())
            .unwrap_or(STORAGE_MAX);
        Self {
            state,
            load: RefCell::new(guard::Load::new(max as u64)),
            leases: RefCell::default(),
            key: RefCell::default(),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.setup()?;
        let url = req.url()?;
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let num = |k: &str| q.get(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
        let t = now();
        match url.path() {
            "/report" => {
                {
                    let mut load = self.load.borrow_mut();
                    load.arrived(t, num("arrived").max(0) as u64);
                    load.passed(t, num("bytes").max(0) as u64);
                    if q.contains_key("storage") {
                        load.storage = num("storage").max(0) as u64;
                    }
                }
                let bits = self.level(t).bits;
                Response::from_json(&State {
                    bits,
                    key: self.key()?,
                })
            }
            "/spend" => {
                let id = q.get("id").cloned().unwrap_or_default();
                if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Response::error("bad id", 400);
                }
                let spends = SPENDS.with(|s| {
                    s.set(s.get().wrapping_add(1));
                    s.get()
                });
                if spends.is_multiple_of(64) {
                    self.sql()
                        .exec("DELETE FROM spent WHERE expires < ?", vec![t.into()])?;
                }
                let used: Vec<Vec<SqlStorageValue>> = self
                    .sql()
                    .exec(
                        "SELECT 1 FROM spent WHERE id = ? AND expires >= ?",
                        vec![id.clone().into(), t.into()],
                    )?
                    .raw()
                    .collect::<Result<_>>()?;
                if !used.is_empty() {
                    return Response::error("spent", 409);
                }
                self.sql().exec(
                    "INSERT OR REPLACE INTO spent (id, expires) VALUES (?, ?)",
                    vec![id.into(), num("expires").into()],
                )?;
                Response::ok("")
            }
            "/channel/open" | "/channel/renew" | "/channel/close" => {
                let lease = q.get("lease").cloned().unwrap_or_default();
                if lease.len() != 32 {
                    return Response::error("bad lease", 400);
                }
                let op = url.path().trim_start_matches("/channel/").to_string();
                if op == "close" {
                    self.leases.borrow_mut().remove(&lease);
                    return Response::ok("");
                }
                if op == "open" {
                    let level = self.level(t);
                    if self.leases.borrow().len() as u64 >= level.channels() {
                        return Response::error("too many channels", 503);
                    }
                }
                self.leases.borrow_mut().insert(lease, t + LEASE);
                Response::ok("")
            }
            _ => Response::error("not found", 404),
        }
    }
}
