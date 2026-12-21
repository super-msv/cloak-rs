//! What each request to a model carried, for `/audit sent` and `cloak
//! code audit`: when, to which provider, model and host, how many bytes
//! and tokens, the system prompt (by hash, its text on demand), the
//! messages and tool results exactly as sent (after redaction and
//! placeholders), which files and images went with it, and what was
//! redacted or swapped out.
//!
//! It's kept with the session, encrypted in the vault (in memory only with
//! `--ephemeral`), and cheap: each message is stored once, by the hash of
//! what was sent (an image by its hash and size, not its pixels), and a
//! request names the earlier request it carries on from and only the
//! messages it added, so a long session doesn't store its conversation
//! once per request.
//!
//! ```
//! use cloak_code::model::Message;
//! use cloak_code::sent::{Log, Outgoing};
//!
//! let mut log = Log::default();
//! let first = vec![Message::user("hello")];
//! log.record(Outgoing::new("anthropic", "claude-x", "be brief", &first));
//! let second = vec![
//!     Message::user("hello"),
//!     Message::assistant("hi"),
//!     Message::user("more"),
//! ];
//! log.record(Outgoing::new("anthropic", "claude-x", "be brief", &second));
//! // Each message and the system prompt are stored once.
//! assert_eq!(log.stored(), 4);
//! assert_eq!(log.messages(1).unwrap(), second);
//! assert_eq!(log.system(0).as_deref(), Some("be brief"));
//! ```

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::transport::Post;
use crate::model::{Block, Message, Role, Usage};
use crate::placeholders::Kind;

/// One request to a model, as recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Request {
    /// When (Unix seconds).
    pub at: u64,
    /// The subagent that sent it (none: the session itself).
    pub agent: Option<String>,
    /// What for: `turn`, `summary` (compaction), `cli` (a message to a CLI
    /// agent, which sends it on itself).
    pub purpose: String,
    /// The provider.
    pub provider: String,
    /// The model.
    pub model: String,
    /// The model is off this machine.
    pub cloud: bool,
    /// What went on the wire: one per attempt (retries), with the host,
    /// the size and a hash of the body. Empty where cloak doesn't post it
    /// itself (the scripted model, a CLI agent).
    pub wire: Vec<Post>,
    /// The bytes of the request as cloak built it (the wire's last body,
    /// else the messages and system prompt as JSON).
    pub bytes: u64,
    /// The tokens the provider counted (none yet, or it failed).
    pub usage: Usage,
    /// The system prompt's hash (its text: [`Log::system`]).
    pub system: String,
    /// The tools offered, by name.
    pub tools: Vec<String>,
    /// The earlier request whose messages this one starts with, and how
    /// many of them.
    pub base: Option<(usize, usize)>,
    /// The messages it added after those, by hash.
    pub added: Vec<String>,
    /// Files whose contents went with it for the first time (read by a
    /// tool, or mentioned with `@`).
    pub files: Vec<String>,
    /// Images that went with it for the first time: name, type and size.
    pub images: Vec<String>,
    /// What redaction replaced in what it added, by kind, with counts.
    pub redacted: Vec<(String, usize)>,
    /// The placeholders in it (`[privacy] placeholders`), and their
    /// kinds; their values are in the session's map.
    pub swapped: Vec<(String, Kind)>,
    /// It failed: why.
    pub failed: Option<String>,
}

/// A request about to be recorded: what [`Log::record`] needs.
#[derive(Clone, Debug)]
pub struct Outgoing<'a> {
    /// The provider.
    pub provider: &'a str,
    /// The model.
    pub model: &'a str,
    /// The system prompt as sent.
    pub system: &'a str,
    /// The messages as sent.
    pub messages: &'a [Message],
    /// The rest, filled in as known.
    pub request: Request,
}

impl<'a> Outgoing<'a> {
    /// A request to `provider`'s `model` with this system prompt and
    /// these messages, the rest empty.
    pub fn new(
        provider: &'a str,
        model: &'a str,
        system: &'a str,
        messages: &'a [Message],
    ) -> Outgoing<'a> {
        Outgoing {
            provider,
            model,
            system,
            messages,
            request: Request {
                purpose: "turn".into(),
                ..Request::default()
            },
        }
    }
}

/// A session's sent requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Log {
    /// The requests, oldest first.
    pub requests: Vec<Request>,
    /// Every message and system prompt sent, once, by hash: messages as
    /// JSON, system prompts as text.
    blobs: BTreeMap<String, String>,
}

/// A short hash of `text`: 32 hex digits of its SHA-256.
pub fn hash(text: &str) -> String {
    let d = Sha256::digest(text.as_bytes());
    cloak_reqwest::vault::hex(&d[..16])
}

/// `m` as the log stores it: an image as its hash and size, not its
/// pixels.
fn stored_form(m: &Message) -> Message {
    Message {
        role: m.role,
        content: m
            .content
            .iter()
            .map(|b| match b {
                Block::Image {
                    media_type,
                    data,
                    name,
                    tool,
                } => Block::Image {
                    media_type: media_type.clone(),
                    data: format!(
                        "sha256:{} ({} bytes of base64)",
                        cloak_reqwest::vault::hex(&Sha256::digest(data.as_bytes())),
                        data.len()
                    ),
                    name: name.clone(),
                    tool: tool.clone(),
                },
                b => b.clone(),
            })
            .collect(),
    }
}

impl Log {
    /// How many messages and system prompts are stored.
    pub fn stored(&self) -> usize {
        self.blobs.len()
    }

    /// How many requests.
    pub fn len(&self) -> usize {
        self.requests.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    fn put(&mut self, text: String) -> String {
        let h = hash(&text);
        self.blobs.entry(h.clone()).or_insert(text);
        h
    }

    /// The message hashes request `i` carried, in order.
    pub fn hashes(&self, i: usize) -> Option<Vec<String>> {
        // Follow the bases back (each strictly earlier), then lay them out.
        let mut chain = Vec::new();
        let mut j = i;
        loop {
            let r = self.requests.get(j)?;
            chain.push(j);
            match r.base {
                Some((b, _)) if b < j => j = b,
                _ => break,
            }
        }
        let mut out: Vec<String> = Vec::new();
        for j in chain.into_iter().rev() {
            let r = &self.requests[j];
            match r.base.filter(|(b, _)| *b < j) {
                Some((_, n)) => out.truncate(n),
                None => out.clear(),
            }
            out.extend(r.added.iter().cloned());
        }
        Some(out)
    }

    /// The messages request `i` carried, as sent (images as their hash).
    pub fn messages(&self, i: usize) -> Option<Vec<Message>> {
        self.hashes(i)?
            .iter()
            .map(|h| self.blobs.get(h).and_then(|j| serde_json::from_str(j).ok()))
            .collect()
    }

    /// Request `i`'s system prompt as sent.
    pub fn system(&self, i: usize) -> Option<String> {
        let r = self.requests.get(i)?;
        self.blobs.get(&r.system).cloned()
    }

    /// Records a request; returns its number (for [`Log::finish`]).
    pub fn record(&mut self, o: Outgoing<'_>) -> usize {
        let mut r = o.request;
        r.provider = o.provider.to_string();
        r.model = o.model.to_string();
        if r.at == 0 {
            r.at = crate::session::now();
        }
        r.system = self.put(o.system.to_string());
        let hashes: Vec<String> = o
            .messages
            .iter()
            .map(|m| self.put(serde_json::to_string(&stored_form(m)).unwrap_or_default()))
            .collect();
        // Carry on from the latest earlier request (of the same sender)
        // that this one starts with the most of.
        let mut best: Option<(usize, usize)> = None;
        for j in (0..self.requests.len()).rev().take(8) {
            if self.requests[j].agent != r.agent {
                continue;
            }
            let Some(theirs) = self.hashes(j) else {
                continue;
            };
            let common = theirs
                .iter()
                .zip(&hashes)
                .take_while(|(a, b)| a == b)
                .count();
            if common > 0 && best.is_none_or(|(_, c)| common > c) {
                best = Some((j, common));
            }
        }
        let skip = best.map_or(0, |(_, c)| c);
        r.base = best;
        r.added = hashes[skip..].to_vec();
        // What went with it for the first time.
        for m in &o.messages[skip..] {
            r.files.extend(files_in(m, o.messages));
            for b in &m.content {
                if let Block::Image {
                    media_type,
                    data,
                    name,
                    ..
                } = b
                {
                    r.images.push(format!(
                        "{} ({media_type}, {} KB)",
                        if name.is_empty() { "image" } else { name },
                        data.len() * 3 / 4 / 1024
                    ));
                }
            }
        }
        r.files.dedup();
        if r.bytes == 0 {
            r.bytes = (o.system.len()
                + o.messages
                    .iter()
                    .map(|m| serde_json::to_string(m).map(|s| s.len()).unwrap_or(0))
                    .sum::<usize>()) as u64;
        }
        self.requests.push(r);
        self.requests.len() - 1
    }

    /// Fills in how request `i` went: the bodies on the wire, the tokens,
    /// or why it failed.
    pub fn finish(
        &mut self,
        i: usize,
        wire: Vec<Post>,
        usage: Option<Usage>,
        failed: Option<String>,
    ) {
        if let Some(r) = self.requests.get_mut(i) {
            if let Some(last) = wire.last() {
                r.bytes = last.bytes;
            }
            r.wire = wire;
            if let Some(u) = usage {
                r.usage = u;
            }
            r.failed = failed;
        }
    }

    /// The requests from number `from` on, with the stored text they name:
    /// what a session's turn file keeps of the log, so saving after each
    /// step doesn't write the whole log again ([`Log::put_back`] undoes it).
    pub fn since(&self, from: usize) -> Log {
        let requests = self.requests.get(from..).unwrap_or_default().to_vec();
        let mut blobs = BTreeMap::new();
        for r in &requests {
            for k in std::iter::once(&r.system).chain(&r.added) {
                if let Some(v) = self.blobs.get(k) {
                    blobs.insert(k.clone(), v.clone());
                }
            }
        }
        Log { requests, blobs }
    }

    /// Puts [`Log::since`]`(from)`'s part back: the requests from `from` on
    /// become the part's.
    pub fn put_back(&mut self, from: usize, part: Log) {
        self.requests.truncate(from);
        self.requests.extend(part.requests);
        for (k, v) in part.blobs {
            self.blobs.entry(k).or_insert(v);
        }
    }

    /// Adds `other`'s requests (a subagent's), their messages with them.
    pub fn absorb(&mut self, other: &Log) {
        let off = self.requests.len();
        for (k, v) in &other.blobs {
            self.blobs.entry(k.clone()).or_insert_with(|| v.clone());
        }
        for r in &other.requests {
            let mut r = r.clone();
            r.base = r.base.map(|(b, n)| (b + off, n));
            self.requests.push(r);
        }
    }
}

/// A size for people: `812 B`, `4.2 KB`, `1.3 MB`.
fn size(bytes: u64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} B"),
        b if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
    }
}

/// `t` (Unix seconds) as `2026-12-19 14:03:07 UTC`.
pub fn when(t: u64) -> String {
    let (days, secs) = (t / 86_400, t % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

impl Request {
    /// Where it went: the wire's host, else how it was sent.
    pub fn host(&self) -> String {
        match self.wire.last() {
            Some(p) if !p.host.is_empty() => p.host.clone(),
            _ if self.purpose == "cli" => "the CLI agent".into(),
            _ => "(not over HTTP)".into(),
        }
    }
}

impl Log {
    /// The list `/audit sent` shows: a line per request, newest last.
    pub fn list_lines(&self) -> Vec<String> {
        if self.requests.is_empty() {
            return vec!["Nothing was sent to a model in this session yet.".into()];
        }
        let mut out = vec![format!(
            "{} request{} to models (/audit sent N shows one in full):",
            self.requests.len(),
            if self.requests.len() == 1 { "" } else { "s" }
        )];
        for (i, r) in self.requests.iter().enumerate() {
            let mut notes = Vec::new();
            if let Some(a) = &r.agent {
                notes.push(format!("subagent {a}"));
            }
            if r.purpose != "turn" {
                notes.push(r.purpose.clone());
            }
            if !r.files.is_empty() {
                notes.push(format!("{} file{}", r.files.len(), plural(r.files.len())));
            }
            if !r.images.is_empty() {
                notes.push(format!(
                    "{} image{}",
                    r.images.len(),
                    plural(r.images.len())
                ));
            }
            let red: usize = r.redacted.iter().map(|(_, n)| n).sum();
            if red > 0 {
                notes.push(format!("{red} redacted"));
            }
            if !r.swapped.is_empty() {
                notes.push(format!(
                    "{} placeholder{}",
                    r.swapped.len(),
                    plural(r.swapped.len())
                ));
            }
            if r.failed.is_some() {
                notes.push("failed".into());
            }
            out.push(format!(
                "  {:>3}  {}  {}/{}  {}  {}, {} in / {} out tokens{}",
                i + 1,
                when(r.at),
                r.provider,
                r.model,
                r.host(),
                size(r.bytes),
                r.usage.input + r.usage.cache_read + r.usage.cache_write,
                r.usage.output,
                if notes.is_empty() {
                    String::new()
                } else {
                    format!("  ({})", notes.join(", "))
                }
            ));
        }
        out
    }

    /// Request `n` (counted from 1) in full, as `/audit sent N` shows it:
    /// its facts, what was taken out and swapped (with the values, from
    /// `map`: they're yours, shown only here), and every message as sent.
    /// The system prompt's text only with `system`.
    pub fn detail_lines(
        &self,
        n: usize,
        map: &crate::placeholders::Map,
        system: bool,
    ) -> Result<Vec<String>, String> {
        let i = n
            .checked_sub(1)
            .filter(|i| *i < self.requests.len())
            .ok_or_else(|| {
                format!(
                    "there's no request {n}: this session has {} (/audit sent lists them)",
                    self.requests.len()
                )
            })?;
        let r = &self.requests[i];
        let mut out = vec![format!("Request {n} of {}", self.requests.len())];
        let row = |k: &str, v: String| format!("  {k:<14}{v}");
        out.push(row("when", when(r.at)));
        if let Some(a) = &r.agent {
            out.push(row("from", format!("subagent {a}")));
        }
        out.push(row("for", r.purpose.clone()));
        out.push(row(
            "to",
            format!(
                "{} / {} at {}{}",
                r.provider,
                r.model,
                r.host(),
                if r.cloud { "" } else { " (on this machine)" }
            ),
        ));
        out.push(row("size", size(r.bytes)));
        for (k, p) in r.wire.iter().enumerate() {
            out.push(row(
                if k == 0 { "on the wire" } else { "" },
                format!("{} to {}, sha256 {}", size(p.bytes), p.host, p.sha256),
            ));
        }
        out.push(row(
            "tokens",
            format!(
                "{} in ({} from the cache), {} out",
                r.usage.input + r.usage.cache_read + r.usage.cache_write,
                r.usage.cache_read,
                r.usage.output
            ),
        ));
        if let Some(f) = &r.failed {
            out.push(row("failed", f.clone()));
        }
        out.push(row(
            "system",
            format!(
                "{} ({}){}",
                r.system,
                size(self.system(i).map_or(0, |s| s.len() as u64)),
                if system {
                    ""
                } else {
                    "; /audit sent N system shows it"
                }
            ),
        ));
        out.push(row("tools", r.tools.join(", ")));
        let list = |v: &[String]| {
            if v.is_empty() {
                "none".into()
            } else {
                v.join(", ")
            }
        };
        out.push(row("files", list(&r.files)));
        out.push(row("images", list(&r.images)));
        out.push(row(
            "redacted",
            if r.redacted.is_empty() {
                "nothing".into()
            } else {
                r.redacted
                    .iter()
                    .map(|(k, n)| format!("{k} ×{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ));
        if r.swapped.is_empty() {
            out.push(row("placeholders", "none".into()));
        } else {
            for (k, (p, kind)) in r.swapped.iter().enumerate() {
                out.push(row(
                    if k == 0 { "placeholders" } else { "" },
                    format!(
                        "{p} = {} ({})",
                        map.value_of(p).unwrap_or("?"),
                        kind.label()
                    ),
                ));
            }
        }
        if system {
            out.push(String::new());
            out.push("── system prompt, as sent ──".into());
            out.extend(
                self.system(i)
                    .unwrap_or_default()
                    .lines()
                    .map(str::to_string),
            );
        }
        let msgs = self.messages(i).unwrap_or_default();
        let new_from = r.base.map_or(0, |(_, k)| k);
        out.push(String::new());
        out.push(format!(
            "── {} message{}, as sent ({} new) ──",
            msgs.len(),
            plural(msgs.len()),
            msgs.len().saturating_sub(new_from)
        ));
        for (k, m) in msgs.iter().enumerate() {
            let who = match m.role {
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            out.push(format!(
                "[{}] {who}{}",
                k + 1,
                if k >= new_from { " (new)" } else { "" }
            ));
            for b in &m.content {
                match b {
                    Block::Text { text } => out.extend(text.lines().map(|l| format!("  {l}"))),
                    Block::Thinking { text, .. } => {
                        out.extend(text.lines().map(|l| format!("  (thinking) {l}")))
                    }
                    Block::ToolUse { name, input, .. } => out.push(format!("  → {name} {input}")),
                    Block::ToolResult {
                        content, is_error, ..
                    } => {
                        out.push(format!(
                            "  ← result{}:",
                            if *is_error { " (error)" } else { "" }
                        ));
                        out.extend(content.lines().map(|l| format!("    {l}")));
                    }
                    Block::Image {
                        media_type,
                        data,
                        name,
                        ..
                    } => out.push(format!("  [image {name} ({media_type}), {data}]")),
                }
            }
        }
        Ok(out)
    }

    /// Request `n` (from 1) as JSON, for `/audit sent N export FILE`:
    /// its record, the system prompt and the messages as sent.
    pub fn export(&self, n: usize) -> Result<serde_json::Value, String> {
        let i = n
            .checked_sub(1)
            .filter(|i| *i < self.requests.len())
            .ok_or_else(|| format!("there's no request {n}"))?;
        Ok(serde_json::json!({
            "request": self.requests[i],
            "system": self.system(i),
            "messages": self.messages(i),
        }))
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// The files whose contents `m` brings: a tool's result for a call that
/// named a path, and `@` mentions (`<file path="...">`).
fn files_in(m: &Message, all: &[Message]) -> Vec<String> {
    let mut out = Vec::new();
    for b in &m.content {
        match b {
            Block::Text { text } => {
                for (i, _) in text.match_indices("<file path=\"") {
                    let rest = &text[i + 12..];
                    if let Some(end) = rest.find('"') {
                        out.push(rest[..end].to_string());
                    }
                }
            }
            Block::ToolResult { id, .. } if m.role == Role::User => {
                // The call it answers, in the message before.
                let call = all
                    .iter()
                    .flat_map(|x| x.content.iter())
                    .find_map(|c| match c {
                        Block::ToolUse { id: cid, input, .. } if cid == id => Some(input),
                        _ => None,
                    });
                if let Some(input) = call {
                    for k in ["path", "file_path", "file", "notebook_path"] {
                        if let Some(p) = input.get(k).and_then(|v| v.as_str()) {
                            out.push(p.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn turn(log: &mut Log, msgs: &[Message]) -> usize {
        log.record(Outgoing::new("p", "m", "sys", msgs))
    }

    #[test]
    fn stores_once_and_rebuilds_each_request() {
        let mut log = Log::default();
        let mut msgs = vec![Message::user("one")];
        let mut seen = Vec::new();
        for k in 0..20 {
            turn(&mut log, &msgs);
            seen.push(msgs.clone());
            msgs.push(Message::assistant(format!("a{k}")));
            msgs.push(Message::user(format!("u{k}")));
        }
        for (i, want) in seen.iter().enumerate() {
            assert_eq!(&log.messages(i).unwrap(), want, "request {i}");
        }
        // The system prompt once, every message once.
        assert_eq!(log.stored(), 1 + msgs.len() - 2);
        // Each request names only what it added.
        assert!(log.requests.iter().skip(1).all(|r| r.added.len() == 2));
        // Compaction: a request that starts differently stands alone, and
        // one that drops the tail keeps only the common part.
        let compacted = vec![Message::user("summary"), Message::user("u19")];
        let i = turn(&mut log, &compacted);
        assert_eq!(log.requests[i].base, None);
        assert_eq!(log.messages(i).unwrap(), compacted);
        let rewound = seen[5][..3].to_vec();
        let i = turn(&mut log, &rewound);
        assert_eq!(log.messages(i).unwrap(), rewound);
        assert!(log.requests[i].added.is_empty());
        // Through serde.
        let back: Log = serde_json::from_str(&serde_json::to_string(&log).unwrap()).unwrap();
        assert_eq!(back, log);
    }

    #[test]
    fn files_images_and_sizes() {
        let mut log = Log::default();
        let msgs = vec![
            Message::user("look\n\n<file path=\"src/a.rs\">\nfn a() {}\n</file>"),
            Message {
                role: Role::Assistant,
                content: vec![Block::ToolUse {
                    id: "t1".into(),
                    name: "read".into(),
                    input: json!({"path": "src/b.rs"}),
                }],
            },
            Message {
                role: Role::User,
                content: vec![
                    Block::ToolResult {
                        id: "t1".into(),
                        content: "fn b() {}".into(),
                        is_error: false,
                    },
                    Block::Image {
                        media_type: "image/png".into(),
                        data: "A".repeat(4096),
                        name: "shot.png".into(),
                        tool: None,
                    },
                ],
            },
        ];
        let i = turn(&mut log, &msgs);
        let r = &log.requests[i];
        assert_eq!(r.files, vec!["src/a.rs", "src/b.rs"]);
        assert_eq!(r.images, vec!["shot.png (image/png, 3 KB)"]);
        assert!(r.bytes > 4096);
        // The image is kept by its hash, not its data.
        let back = log.messages(i).unwrap();
        let Block::Image { data, .. } = &back[2].content[1] else {
            panic!()
        };
        assert!(data.starts_with("sha256:") && data.len() < 120, "{data}");
        // The wire's body counts once it's known.
        log.finish(
            i,
            vec![Post {
                host: "api.example".into(),
                bytes: 77,
                sha256: "00".into(),
            }],
            Some(Usage {
                input: 5,
                output: 2,
                ..Usage::default()
            }),
            None,
        );
        assert_eq!(log.requests[i].bytes, 77);
        assert_eq!(log.requests[i].usage.input, 5);
    }

    #[test]
    fn reports() {
        assert_eq!(when(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(when(1_798_000_000), "2026-12-23 04:26:40 UTC");
        let mut log = Log::default();
        assert!(log.list_lines()[0].contains("Nothing was sent"));
        let mut map = crate::placeholders::Map::default();
        let s = crate::placeholders::Settings {
            on: true,
            ..Default::default()
        };
        let (t, swapped) = map.hide("mail ann@x.example", &s);
        let msgs = [Message::user(t)];
        let mut o = Outgoing::new("anthropic", "m1", "the system", &msgs);
        o.request.swapped = swapped;
        o.request.redacted = vec![("credential API".into(), 2)];
        log.record(o);
        let list = log.list_lines().join("\n");
        assert!(list.contains("anthropic/m1"), "{list}");
        assert!(list.contains("2 redacted, 1 placeholder"), "{list}");
        let d = log.detail_lines(1, &map, false).unwrap().join("\n");
        assert!(
            d.contains("<EMAIL_1> = ann@x.example (email address)"),
            "{d}"
        );
        assert!(d.contains("credential API ×2"), "{d}");
        assert!(d.contains("  mail <EMAIL_1>"), "{d}");
        assert!(!d.contains("the system"), "{d}");
        let d = log.detail_lines(1, &map, true).unwrap().join("\n");
        assert!(d.contains("the system"), "{d}");
        assert!(log.detail_lines(2, &map, false).is_err());
        assert!(log.detail_lines(0, &map, false).is_err());
        let e = log.export(1).unwrap();
        assert_eq!(e["system"], "the system");
        assert_eq!(e["messages"][0]["content"][0]["text"], "mail <EMAIL_1>");
    }

    #[test]
    fn a_subagents_requests_join() {
        let mut a = Log::default();
        turn(&mut a, &[Message::user("x")]);
        turn(&mut a, &[Message::user("x"), Message::user("y")]);
        let mut b = Log::default();
        let mut o = Outgoing::new("p", "m", "sub", &[]);
        o.request.agent = Some("explore".into());
        let msgs = [Message::user("task")];
        o.messages = &msgs;
        b.record(o);
        b.record({
            let mut o = Outgoing::new("p", "m", "sub", &[]);
            o.request.agent = Some("explore".into());
            o
        });
        a.absorb(&b);
        assert_eq!(a.len(), 4);
        assert_eq!(a.messages(2).unwrap(), msgs);
        assert_eq!(a.system(3).as_deref(), Some("sub"));
        assert_eq!(a.messages(1).unwrap().len(), 2);
    }
}
