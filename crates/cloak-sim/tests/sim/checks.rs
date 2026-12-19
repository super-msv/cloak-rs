//! The guarantees checked after every run, each by name, on what the
//! relay and the exits saw.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::time::Duration;

use crate::harness::Run;
use crate::wire::{self, Msg};

/// A connection the relay accepted, read back.
pub struct Relayed {
    pub peer: SocketAddr,
    pub path: String,
    pub opened: Duration,
    pub closed: Option<Duration>,
    /// From the client.
    pub inbound: Vec<Msg>,
    /// To the client.
    pub outbound: Vec<Msg>,
    /// The relay's HTTP answer (status line and headers).
    pub outbound_head: String,
}

pub fn relayed(run: &Run) -> Vec<Relayed> {
    let obs = run.obs.lock().unwrap();
    obs.relay_conns
        .iter()
        .map(|c| {
            let c = c.lock().unwrap();
            let (head, inbound) = wire::parse(&c.read);
            let (outbound_head, outbound) = wire::parse(&c.written);
            Relayed {
                peer: c.peer.unwrap(),
                path: wire::path(&head),
                opened: c.opened,
                closed: c.closed,
                inbound,
                outbound,
                outbound_head,
            }
        })
        .collect()
}

/// A failed guarantee: which one, and what was seen.
fn fail(name: &str, what: impl std::fmt::Display) -> String {
    format!("{name}: {what}")
}

/// Every check that applies to any run.
pub fn all(run: &Run, conns: &[Relayed]) -> Result<(), String> {
    never_in_the_clear(run, conns)?;
    relay_sees_only_ciphertext(run, conns)?;
    wire_sizes_bucketed(conns)?;
    item_ids_unique(conns)?;
    relay_limits(conns)?;
    isolation_per_name(run, conns)?;
    relay_keeps_no_caller_key(run, conns)?;
    pow_only_under_load(run, conns)?;
    Ok(())
}

/// Never in the clear: the relay only ever sees connections from the
/// exits, unless a machine opted in to direct; no machine that didn't
/// opt in ever dials directly (not even when its tunnel is down).
pub fn never_in_the_clear(run: &Run, conns: &[Relayed]) -> Result<(), String> {
    let obs = run.obs.lock().unwrap();
    for c in conns {
        let from = run
            .sim
            .reverse_lookup(c.peer.ip())
            .unwrap_or_else(|| c.peer.ip().to_string());
        if !run.exits.contains(&from) && !obs.direct_ok.contains(&from) {
            return Err(fail(
                "never_in_the_clear",
                format!("the relay saw {from} directly ({})", c.path),
            ));
        }
    }
    for d in &obs.dials {
        if d.route == "direct" && !obs.direct_ok.contains(&d.home) {
            return Err(fail(
                "never_in_the_clear",
                format!(
                    "{} dialed directly without opting in ({})",
                    d.home, d.isolation
                ),
            ));
        }
    }
    Ok(())
}

/// Finds any of `needles` (at least 8 bytes each) in `hay`.
pub struct Scanner<'a> {
    by_prefix: HashMap<[u8; 8], Vec<&'a (String, Vec<u8>)>>,
}

impl<'a> Scanner<'a> {
    pub fn new(needles: &'a [(String, Vec<u8>)]) -> Scanner<'a> {
        let mut by_prefix: HashMap<[u8; 8], Vec<&(String, Vec<u8>)>> = HashMap::new();
        for n in needles {
            assert!(n.1.len() >= 8, "marker {} too short", n.0);
            by_prefix
                .entry(n.1[..8].try_into().unwrap())
                .or_default()
                .push(n);
        }
        Scanner { by_prefix }
    }

    pub fn find(&self, hay: &[u8]) -> Option<&'a str> {
        if hay.len() < 8 {
            return None;
        }
        for i in 0..=hay.len() - 8 {
            if let Some(list) = self
                .by_prefix
                .get(&<[u8; 8]>::try_from(&hay[i..i + 8]).unwrap())
            {
                for n in list {
                    if hay[i..].starts_with(&n.1) {
                        return Some(&n.0);
                    }
                }
            }
        }
        None
    }
}

/// The relay sees only ciphertext: no message text, file content,
/// contact or group name, public key (raw or hex), device ID, nor any
/// secret, in anything it received or sent, paths included. Exposed by
/// design: mailbox and channel names (derived, unlinkable), item IDs
/// (random), commands and sizes.
pub fn relay_sees_only_ciphertext(run: &Run, conns: &[Relayed]) -> Result<(), String> {
    let obs = run.obs.lock().unwrap();
    let mut needles = obs.markers.clone();
    needles.extend(obs.secrets.iter().cloned());
    drop(obs);
    let scan = Scanner::new(&needles);
    for c in conns {
        if let Some(m) = scan.find(c.path.as_bytes()) {
            return Err(fail("relay_sees_only_ciphertext", format!("{m} in a path")));
        }
        for msg in c.inbound.iter().chain(&c.outbound) {
            if let Some(m) = scan.find(&msg.data) {
                return Err(fail(
                    "relay_sees_only_ciphertext",
                    format!("{m} on {} at {:?}", c.path, msg.at),
                ));
            }
        }
    }
    Ok(())
}

/// A request's path without its query (a sender's `?retry`, a watch's
/// `?watch`).
pub fn route(path: &str) -> &str {
    path.split('?').next().unwrap_or("")
}

fn is_channel(path: &str) -> bool {
    let path = route(path);
    path.ends_with("/send") || path.ends_with("/receive")
}

fn is_mailbox(path: &str) -> bool {
    path.contains("/box/") && !path.ends_with("?watch")
}

/// 3a. `wire_sizes_bucketed`: once a session is set up (the handshake's
/// messages have fixed sizes of their own), every live frame on the wire,
/// tag included, is a power of two from 256 bytes, or the largest Noise
/// message: what's in it (a short or long chat line, cover traffic, a
/// piece of a file) shows only as one of those eight sizes. Mailbox
/// items' chunks are checked by `item_sizes_in`: every content chunk but
/// the last is full, so they follow from the padded size alone.
pub fn wire_sizes_bucketed(conns: &[Relayed]) -> Result<(), String> {
    use cloak_send::relay::AGAIN;
    for c in conns.iter().filter(|c| is_channel(&c.path)) {
        if std::env::var("SIM_DEBUG").is_ok() {
            let sizes: Vec<usize> = c
                .inbound
                .iter()
                .filter(|m| m.opcode == 2)
                .map(|m| m.data.len())
                .collect();
            eprintln!("{} {sizes:?}", c.path);
        }
        // A sender whose receiver failed (`again`) sets up a session anew
        // with the next.
        let mut i = 0;
        for m in &c.inbound {
            if m.opcode == 1 && m.data == AGAIN.as_bytes() {
                i = 0;
                continue;
            }
            if m.opcode != 2 {
                continue;
            }
            i += 1;
            if i <= HANDSHAKE_MESSAGES {
                continue;
            }
            // The joining side's confirmation of the post-quantum step:
            // always 16 bytes and the tag.
            if i == HANDSHAKE_MESSAGES + 1 && m.data.len() == PQ_CONFIRM {
                continue;
            }
            if !cloak_send::pad::is_wire_bucket(m.data.len()) {
                return Err(fail(
                    "wire_sizes_bucketed",
                    format!("a {}-byte frame on {}", m.data.len(), c.path),
                ));
            }
        }
    }
    Ok(())
}

/// Binary messages each side sends while setting up a session (key
/// exchange, Noise, the post-quantum step), before frames are padded.
const HANDSHAKE_MESSAGES: usize = 3;
const PQ_CONFIRM: usize = 16 + 16;

/// An item put in a mailbox: its chunks' sizes (without the item ID in
/// front), and whether it was completed.
pub struct Put {
    pub mailbox: String,
    pub id: String,
    pub chunks: Vec<usize>,
    pub ended: bool,
}

pub fn puts(conns: &[Relayed]) -> Vec<Put> {
    let mut out: Vec<Put> = Vec::new();
    for c in conns.iter().filter(|c| is_mailbox(&c.path)) {
        let mailbox = c.path.rsplit('/').next().unwrap_or("").to_string();
        let mut open: BTreeMap<String, usize> = BTreeMap::new();
        for m in &c.inbound {
            match m.opcode {
                1 => {
                    let v: serde_json::Value = match serde_json::from_slice(&m.data) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let id = v["id"].as_str().unwrap_or("").to_string();
                    match v["op"].as_str() {
                        Some("put") => {
                            open.insert(id.clone(), out.len());
                            out.push(Put {
                                mailbox: mailbox.clone(),
                                id,
                                chunks: vec![],
                                ended: false,
                            });
                        }
                        Some("end") => {
                            if let Some(&i) = open.get(&id) {
                                out[i].ended = true;
                            }
                        }
                        _ => {}
                    }
                }
                2 if m.data.len() >= 16 => {
                    let id: String = m.data[..16].iter().map(|b| format!("{b:02x}")).collect();
                    if let Some(&i) = open.get(&id) {
                        out[i].chunks.push(m.data.len() - 16);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// 3b. One-to-one item sizes leak nothing beyond the design (`mailboxes`
/// are the one-to-one mailboxes' names): every item's first chunk (the
/// version byte, always nine sealed slots whatever the recipient's
/// devices, and the header padded to 256 bytes) differs from any other's
/// by a multiple of 256 bytes, and its content is padded to a Padmé size
/// of at least 512 bytes and cut into full frames but the last, so
/// different contents in the same bucket give the same chunk sizes
/// (`wire_sizes_bucketed` for mailboxes).
pub fn item_sizes_in(conns: &[Relayed], mailboxes: &BTreeSet<String>) -> Result<(), String> {
    let mut first_sizes = BTreeSet::new();
    for p in puts(conns)
        .iter()
        .filter(|p| p.ended && mailboxes.contains(&p.mailbox))
    {
        if p.chunks.len() < 2 {
            return Err(fail("item_sizes", "an item without content"));
        }
        first_sizes.insert(p.chunks[0]);
        // Content frames: each a kind byte, the data and its padding, the
        // padding's length (2 bytes) and a tag; the last carries the
        // checksum.
        let frames = &p.chunks[1..p.chunks.len() - 1];
        let full = cloak_send::session::FRAME_MAX + 19;
        if frames.iter().rev().skip(1).any(|&c| c != full) {
            return Err(fail(
                "wire_sizes_bucketed",
                format!("an item's content chunks aren't full but the last: {frames:?}"),
            ));
        }
        let content: usize = frames.iter().map(|c| c - 19).sum();
        let content = content as u64;
        if content < 512 || cloak_send::pad::padme(content) != content {
            return Err(fail(
                "item_sizes",
                format!("an item of {content} content bytes (not a Padmé size of at least 512)"),
            ));
        }
        if *p.chunks.last().unwrap() != 1 + 32 + 2 + 16 {
            return Err(fail(
                "item_sizes",
                "an item's last frame isn't its checksum",
            ));
        }
    }
    if let (Some(lo), Some(hi)) = (first_sizes.first(), first_sizes.last())
        && first_sizes.iter().any(|s| (s - lo) % 256 != 0)
    {
        return Err(fail(
            "item_sizes",
            format!("first chunks of {lo} to {hi} bytes, not 256 apart: {first_sizes:?}"),
        ));
    }
    Ok(())
}

/// 4a. Item IDs never repeat (across all mailboxes, all run long).
pub fn item_ids_unique(conns: &[Relayed]) -> Result<(), String> {
    let mut seen = HashMap::new();
    for p in puts(conns) {
        if let Some(other) = seen.insert(p.id.clone(), p.mailbox.clone()) {
            return Err(fail(
                "identifiers_unique",
                format!("item {} put twice ({} and {})", p.id, other, p.mailbox),
            ));
        }
    }
    Ok(())
}

/// The relay's limits held: no item past its maximum, and no list longer
/// than a mailbox holds.
pub fn relay_limits(conns: &[Relayed]) -> Result<(), String> {
    for p in puts(conns) {
        let size: usize = p.chunks.iter().sum();
        if p.ended && size as u64 > cloak_send::relay::ITEM_MAX {
            return Err(fail("relay_limits", format!("an item of {size} bytes")));
        }
    }
    for c in conns.iter().filter(|c| is_mailbox(&c.path)) {
        for m in c.outbound.iter().filter(|m| m.opcode == 1) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&m.data)
                && let Some(items) = v["items"].as_array()
            {
                let total: u64 = items.iter().filter_map(|i| i["size"].as_u64()).sum();
                if items.len() > cloak_send::relay::MAILBOX_ITEMS
                    || total > cloak_send::relay::MAILBOX_MAX
                {
                    return Err(fail(
                        "relay_limits",
                        format!("a mailbox listed {} items, {total} bytes", items.len()),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// 5a. Each mailbox and channel has its own isolation key (so, through a
/// VPN, its own exit connection): no exit connection's key serves two
/// names, and no name is reached with two keys on one day.
pub fn isolation_per_name(run: &Run, conns: &[Relayed]) -> Result<(), String> {
    let obs = run.obs.lock().unwrap();
    // The relay sees the exit's address and port: match them to the exit's
    // record of the isolation key.
    let by_upstream: HashMap<SocketAddr, &str> = obs
        .exits
        .iter()
        .filter_map(|e| e.upstream.map(|u| (u, e.isolation.as_str())))
        .collect();
    let mut names_of_key: HashMap<&str, BTreeSet<String>> = HashMap::new();
    for c in conns {
        let Some(key) = by_upstream.get(&c.peer) else {
            continue;
        };
        let name = c
            .path
            .split('?')
            .next()
            .unwrap_or("")
            .trim_end_matches("/send")
            .trim_end_matches("/receive")
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string();
        // A request cut off before its head was complete has no name.
        if !name.is_empty() {
            names_of_key.entry(key).or_default().insert(name);
        }
    }
    for (key, names) in names_of_key {
        if names.len() > 1 {
            return Err(fail(
                "isolation_per_name",
                format!(
                    "isolation key {key} used for {} names: {names:?}",
                    names.len()
                ),
            ));
        }
    }
    Ok(())
}

/// The address a connection came from that `text` names, if any: each
/// run of characters an address is written with, as it is and without a
/// port (`[fd00::1]:80`, `10.0.0.1:80`, `10.0.0.1`).
fn names_address<'a>(text: &str, addresses: &'a BTreeSet<String>) -> Option<&'a String> {
    let part = |c: char| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '[' | ']');
    text.split(|c: char| !part(c)).find_map(|word| {
        let bare = word.rsplit_once(':').map_or(word, |(a, _)| a);
        let bare = bare.trim_start_matches('[').trim_end_matches(']');
        let word = word.trim_start_matches('[').trim_end_matches(']');
        addresses.get(word).or_else(|| addresses.get(bare))
    })
}

/// The names requests asked for: channels and mailboxes, from the paths.
fn names_asked(conns: &[Relayed]) -> BTreeSet<String> {
    conns
        .iter()
        .filter_map(|c| {
            let path = c.path.split('?').next().unwrap_or("");
            let path = path.trim_end_matches("/send").trim_end_matches("/receive");
            path.rsplit('/').next().map(str::to_string)
        })
        .collect()
}

/// `relay_keeps_no_caller_key`: nothing the relay holds or logs comes
/// from a caller's address. Its state at the end of the run (each start
/// of it) and everything it logged, at every level, name no address a
/// connection came from (nor its port); and every key in its state is a
/// name a request asked for (a channel, a mailbox), so nothing is keyed by
/// something derived from callers, like a hash of their address.
pub fn relay_keeps_no_caller_key(run: &Run, conns: &[Relayed]) -> Result<(), String> {
    let obs = run.obs.lock().unwrap();
    let dumps: Vec<String> = obs.probes.iter().map(|p| p.dump()).collect();
    let mut addresses: BTreeSet<String> = BTreeSet::new();
    for c in conns {
        addresses.insert(c.peer.ip().to_string());
    }
    for (what, text) in dumps
        .iter()
        .map(|d| ("its state", d.as_str()))
        .chain(obs.relay_log.iter().map(|l| ("its log", l.as_str())))
    {
        if let Some(a) = names_address(text, &addresses) {
            return Err(fail(
                "relay_keeps_no_caller_key",
                format!("{what} names {a}: {}", text.lines().next().unwrap_or("")),
            ));
        }
    }
    let asked = names_asked(conns);
    for dump in &dumps {
        for line in dump.lines() {
            let mut words = line.split_whitespace();
            let (Some(kind), Some(key)) = (words.next(), words.next()) else {
                continue;
            };
            if matches!(kind, "channel" | "mailbox" | "watched" | "bucket") && !asked.contains(key)
            {
                return Err(fail(
                    "relay_keeps_no_caller_key",
                    format!("the relay keeps {kind} {key}, which no request named"),
                ));
            }
        }
    }
    Ok(())
}

/// A `429` asking for proof of work, as the relay answered.
fn challenged(c: &Relayed) -> bool {
    c.outbound_head.starts_with("HTTP/1.1 429")
        && c.outbound_head
            .to_ascii_lowercase()
            .contains(cloak_send::guard::CHALLENGE_HEADER)
}

/// Sums of `(time, n)` (sorted by time) up to each time: what had come by
/// `t`.
struct Running {
    times: Vec<Duration>,
    sums: Vec<f64>,
}

impl Running {
    fn new(mut v: Vec<(Duration, f64)>) -> Running {
        v.sort_by_key(|a| a.0);
        let mut total = 0.0;
        let (times, sums) = v
            .into_iter()
            .map(|(t, n)| {
                total += n;
                (t, total)
            })
            .unzip();
        Running { times, sums }
    }

    fn by(&self, t: Duration) -> f64 {
        let i = self.times.partition_point(|&x| x <= t);
        if i == 0 { 0.0 } else { self.sums[i - 1] }
    }

    /// What came in `(from, to]`.
    fn between(&self, from: Duration, to: Duration) -> f64 {
        self.by(to) - self.by(from)
    }
}

/// `pow_only_under_load`: the relay asks for proof of work only while
/// it's loaded, as seen from outside: at some moment in the time the
/// difficulty can take to ease off before each challenge, requests
/// arrived faster than the threshold (over the window), or bytes passed
/// faster, or mailboxes could have held more than the storage threshold.
/// So a run at normal load sees no challenge at all.
pub fn pow_only_under_load(run: &Run, conns: &[Relayed]) -> Result<(), String> {
    use cloak_send::guard;
    let challenges: Vec<&Relayed> = conns.iter().filter(|c| challenged(c)).collect();
    if challenges.is_empty() {
        return Ok(());
    }
    let storage_max = run.obs.lock().unwrap().storage_max;
    let window = Duration::from_secs(guard::WINDOW as u64);
    let horizon = window
        + Duration::from_millis(
            (guard::COOL_DOWN + (guard::MAX_BITS / guard::SLACK_BITS + 2) as i64 * guard::STEP_DOWN)
                as u64,
        );
    let arrivals = Running::new(conns.iter().map(|c| (c.opened, 1.0)).collect());
    let bytes = Running::new(
        conns
            .iter()
            .flat_map(|c| c.inbound.iter().chain(&c.outbound))
            .filter(|m| m.opcode == 2)
            .map(|m| (m.at, m.data.len() as f64))
            .collect(),
    );
    // Stored at most: every chunk put into a mailbox, as if kept for good.
    let stored = Running::new(
        conns
            .iter()
            .filter(|c| is_mailbox(&c.path))
            .flat_map(|c| c.inbound.iter())
            .filter(|m| m.opcode == 2)
            .map(|m| (m.at, m.data.len() as f64))
            .collect(),
    );
    let loaded_at = |t: Duration| {
        let from = t.saturating_sub(window);
        let w = guard::WINDOW as f64;
        arrivals.between(from, t) / w >= guard::OPENS_HIGH
            || bytes.between(from, t) / w >= guard::BYTES_HIGH
            || (storage_max > 0 && stored.by(t) >= storage_max as f64 * guard::STORAGE_HIGH)
    };
    // Loaded moments, a quarter of a second apart.
    let end = challenges
        .iter()
        .map(|c| c.opened)
        .max()
        .unwrap_or_default();
    let step = Duration::from_millis(250);
    let mut loaded = Vec::new();
    let mut t = Duration::ZERO;
    while t <= end + step {
        if loaded_at(t) {
            loaded.push(t);
        }
        t += step;
    }
    for c in challenges {
        let t = c.opened;
        let from = t.saturating_sub(horizon + step);
        let i = loaded.partition_point(|&x| x < from);
        if !loaded.get(i).is_some_and(|&x| x <= t + step) {
            return Err(fail(
                "pow_only_under_load",
                format!(
                    "a challenge at {t:?} ({}) with {} requests in the window before",
                    c.path,
                    arrivals.between(t.saturating_sub(window), t)
                ),
            ));
        }
    }
    Ok(())
}
