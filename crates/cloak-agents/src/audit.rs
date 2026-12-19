//! The audit log: one encrypted record of every outbound request an agent
//! asked for, allowed or not, and of every message it sent and sealed file
//! it opened. `cloak agent log` reads it.
//!
//! It's `agents/audit.log` in the settings folder: one line per record,
//! each encrypted on its own with the vault's key for cloak-agents
//! (XChaCha20-Poly1305), and appended, never rewritten, except to drop
//! what is past its retention. Each record carries its number and a digest
//! of the one before, so a record taken out of the middle or changed shows
//! when the log is read. (Records taken off the start look like retention
//! at work.)
//!
//! Nothing in it is in the clear, not even the hosts. A query string is
//! never recorded (they carry tokens); with a profile's `hosts_only`, the
//! path isn't either.

use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::store::{self, now};

const FILE: &str = "audit.log";
const MAGIC: &[u8] = b"CLOAK-AUDIT1\n";
/// How often (in records) the log drops what's past its retention.
pub(crate) const COMPACT_EVERY: u64 = 200;

/// What was decided about a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// Allowed by the profile.
    Allow,
    /// Allowed after you said yes.
    Approved,
    /// Refused by the profile or the guard.
    Deny,
    /// You said no (or couldn't be asked).
    Refused,
}

impl Decision {
    /// Whether the request went ahead.
    pub fn allowed(self) -> bool {
        matches!(self, Decision::Allow | Decision::Approved)
    }

    /// Its name, as in the log.
    pub fn name(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Approved => "approved",
            Decision::Deny => "deny",
            Decision::Refused => "refused",
        }
    }
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// When (seconds since 1970).
    pub time: u64,
    /// The agent (its profile).
    pub agent: String,
    /// The session.
    pub session: String,
    /// The tool that asked (`web_fetch`, `send`, `tunnel`).
    pub tool: String,
    /// The host, if it went somewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The path, without its query (not with `hosts_only`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The method (`GET`), or what was done (`send`, `open`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Bytes sent and received.
    #[serde(default)]
    pub bytes: u64,
    /// The route: `vpn`, `vpn:ch`, `tor`, `direct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// The exit it left from, when known (a VPN server, "tor").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    /// What was decided.
    pub decision: Decision,
    /// Why, for refusals; what went wrong, for failures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Entry {
    /// A record of `tool` doing something now, for `session`.
    pub fn new(agent: &str, session: &str, tool: &str, decision: Decision) -> Entry {
        Entry {
            time: now(),
            agent: agent.to_string(),
            session: session.to_string(),
            tool: tool.to_string(),
            host: None,
            path: None,
            method: None,
            bytes: 0,
            route: None,
            exit: None,
            decision,
            reason: None,
        }
    }

    /// One line for a person.
    pub fn line(&self) -> String {
        let mut s = format!(
            "{} {:<8} {:<10} {:<12} {}",
            store::rfc3339(self.time),
            self.decision.name(),
            self.agent,
            self.tool,
            self.method.as_deref().unwrap_or("-"),
        );
        if let Some(h) = &self.host {
            s.push(' ');
            s.push_str(h);
            if let Some(p) = &self.path {
                s.push_str(p);
            }
        }
        if self.bytes > 0 {
            s.push_str(&format!(" {}B", self.bytes));
        }
        if let Some(r) = &self.route {
            s.push_str(&format!(" via {r}"));
            if let Some(e) = &self.exit {
                s.push_str(&format!(" ({e})"));
            }
        }
        if let Some(r) = &self.reason {
            s.push_str(&format!(": {r}"));
        }
        s
    }
}

/// A record as written: with its number and the digest of the one before.
#[derive(Serialize, Deserialize)]
struct Sealed {
    seq: u64,
    prev: String,
    #[serde(flatten)]
    entry: Entry,
}

/// How long records are kept, and how many.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Days to keep a record.
    pub days: u32,
    /// Records kept at most (the oldest go first).
    pub max: u64,
}

impl Default for Retention {
    fn default() -> Retention {
        Retention {
            days: 90,
            max: 50_000,
        }
    }
}

/// Which records to read.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// Only this agent's, and its subagents' (`code` matches `code` and
    /// `code/explore`, not `coder`).
    pub agent: Option<String>,
    /// Only this session's.
    pub session: Option<String>,
    /// Only from this time on (seconds since 1970).
    pub since: Option<u64>,
    /// The last this many.
    pub limit: Option<usize>,
}

/// Whether a record by `agent` is `wanted`'s: the agent itself, or one
/// of its subagents (`wanted/NAME`, at any depth).
///
/// ```
/// use cloak_agents::audit::agent_matches;
///
/// assert!(agent_matches("code", "code"));
/// assert!(agent_matches("code", "code/explore"));
/// assert!(agent_matches("code/explore", "code/explore/deep"));
/// assert!(!agent_matches("code", "coder"));
/// assert!(!agent_matches("code/explore", "code"));
/// ```
pub fn agent_matches(wanted: &str, agent: &str) -> bool {
    agent == wanted
        || agent
            .strip_prefix(wanted)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// What [`AuditLog::read`] found.
#[derive(Debug, Default)]
pub struct Records {
    /// The records, oldest first.
    pub entries: Vec<Entry>,
    /// Signs of tampering or damage, for a person.
    pub problems: Vec<String>,
}

/// The audit log of a settings folder.
#[derive(Clone, Debug)]
pub struct AuditLog {
    path: PathBuf,
    retention: Retention,
    /// Nothing is written or read (a session that leaves no files).
    off: bool,
}

impl AuditLog {
    /// The log in `dir` (the settings folder).
    pub fn new(dir: &Path) -> AuditLog {
        AuditLog {
            path: store::file(dir, FILE),
            retention: Retention::default(),
            off: false,
        }
    }

    /// A log that writes nothing and reads as empty: for a session that
    /// must leave no files behind (cloak-code's `--ephemeral`). What was
    /// decided still shows in the session's own records
    /// ([`crate::Session::recent`]), in memory.
    pub fn off(mut self) -> AuditLog {
        self.off = true;
        self
    }

    /// Whether it writes nothing ([`AuditLog::off`]).
    pub fn is_off(&self) -> bool {
        self.off
    }

    /// Keeps records as long as this.
    pub fn retention(mut self, retention: Retention) -> AuditLog {
        self.retention = retention;
        self
    }

    /// How long it keeps records.
    pub fn keeps(&self) -> Retention {
        self.retention
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a record. The query is cut off its path; long fields are
    /// shortened.
    pub fn append(&self, entry: &Entry) -> io::Result<()> {
        if self.off {
            return Ok(());
        }
        let mut entry = entry.clone();
        if let Some(p) = &mut entry.path {
            if let Some(i) = p.find(['?', '#']) {
                p.truncate(i);
            }
            *p = store::truncate(p, 300);
        }
        if let Some(r) = &mut entry.reason {
            *r = store::truncate(r, 500);
        }
        let (key, name) = cloak_reqwest::vault::key_for_file(&self.path)?;
        let _lock = store::lock(&self.path)?;
        if !self.path.exists() {
            // Made private (only you; on Windows, its access list) first.
            cloak_reqwest::vault::write_private(&self.path, b"")?;
        }
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .read(true)
            .open(&self.path)?;
        let last = last_line(&mut file)?;
        let (seq, prev) = match last.as_deref().and_then(|l| parse_line(l)) {
            Some((seq, sealed)) => (seq + 1, digest(sealed)),
            None => (1, String::new()),
        };
        let line = seal_line(&key, &name, seq, &prev, entry)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        drop(file);
        if seq % COMPACT_EVERY == 0 {
            self.compact(&key, &name)?;
        }
        Ok(())
    }

    /// Reads the records that pass `filter`.
    pub fn read(&self, filter: &Filter) -> io::Result<Records> {
        let mut out = Records::default();
        if self.off {
            return Ok(out);
        }
        let file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        let (key, name) = cloak_reqwest::vault::key_for_file(&self.path)?;
        let mut expect: Option<(u64, String)> = None;
        for (i, line) in io::BufReader::new(file).lines().enumerate() {
            let line = line?;
            let Some((seq, sealed)) = parse_line(&line) else {
                out.problems.push(format!("line {}: not a record", i + 1));
                continue;
            };
            let Some(rec) = open_line(&key, &name, seq, sealed) else {
                out.problems.push(format!(
                    "record {seq}: changed, or encrypted with another key"
                ));
                expect = None;
                continue;
            };
            if let Some((want, prev)) = &expect
                && (rec.seq != *want || rec.prev != *prev)
            {
                out.problems.push(format!(
                    "records before {seq} were removed or changed (expected {want})"
                ));
            }
            expect = Some((seq + 1, digest(sealed)));
            let e = rec.entry;
            if filter
                .agent
                .as_ref()
                .is_some_and(|a| !agent_matches(a, &e.agent))
                || filter.session.as_ref().is_some_and(|s| *s != e.session)
                || filter.since.is_some_and(|t| e.time < t)
            {
                continue;
            }
            out.entries.push(e);
        }
        if let Some(n) = filter.limit
            && out.entries.len() > n
        {
            out.entries.drain(..out.entries.len() - n);
        }
        Ok(out)
    }

    /// Drops records past their retention, keeping the rest chained. The
    /// caller holds the lock.
    fn compact(&self, key: &[u8; 32], name: &str) -> io::Result<()> {
        let read = self.read(&Filter::default())?;
        let oldest = now().saturating_sub(u64::from(self.retention.days) * 86_400);
        let keep: Vec<&Entry> = read.entries.iter().filter(|e| e.time >= oldest).collect();
        let skip = keep.len().saturating_sub(self.retention.max as usize);
        if skip == 0 && keep.len() == read.entries.len() {
            return Ok(());
        }
        // Numbers go on from where they were, so the next append follows.
        let mut seq = last_seq(&self.path)?.saturating_sub(keep.len() as u64 - skip as u64);
        let mut prev = String::new();
        let mut text = String::new();
        for e in &keep[skip..] {
            seq += 1;
            let line = seal_line(key, name, seq, &prev, (*e).clone())?;
            prev = digest(parse_line(line.trim_end()).map(|(_, s)| s).unwrap_or(""));
            text.push_str(&line);
        }
        cloak_reqwest::vault::write_private(&self.path, text.as_bytes())
    }
}

fn last_seq(path: &Path) -> io::Result<u64> {
    let mut f = std::fs::File::open(path)?;
    Ok(last_line(&mut f)?
        .as_deref()
        .and_then(parse_line)
        .map_or(0, |(s, _)| s))
}

/// The digest of a sealed record, for the next one to carry.
fn digest(sealed: &str) -> String {
    cloak_reqwest::vault::hex(&Sha256::digest(sealed.as_bytes())[..12])
}

/// `SEQ BASE64`.
fn parse_line(line: &str) -> Option<(u64, &str)> {
    let (seq, rest) = line.trim_end().split_once(' ')?;
    Some((seq.parse().ok()?, rest))
}

fn aad(name: &str, seq: u64) -> Vec<u8> {
    [MAGIC, name.as_bytes(), &seq.to_be_bytes()].concat()
}

fn seal_line(key: &[u8; 32], name: &str, seq: u64, prev: &str, entry: Entry) -> io::Result<String> {
    let rec = Sealed {
        seq,
        prev: prev.to_string(),
        entry,
    };
    let plain = serde_json::to_vec(&rec).map_err(io::Error::other)?;
    let nonce: [u8; 24] = rand::random();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad(name, seq),
            },
        )
        .map_err(|_| io::Error::other("encrypting a record"))?;
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode([&nonce[..], &ct].concat());
    Ok(format!("{seq} {b64}\n"))
}

fn open_line(key: &[u8; 32], name: &str, seq: u64, sealed: &str) -> Option<Sealed> {
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(sealed)
        .ok()?;
    if bytes.len() < 24 {
        return None;
    }
    let (nonce, ct) = bytes.split_at(24);
    let plain = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &aad(name, seq),
            },
        )
        .ok()?;
    let rec: Sealed = serde_json::from_slice(&plain).ok()?;
    (rec.seq == seq).then_some(rec)
}

/// The file's last line, read from the end.
fn last_line(f: &mut std::fs::File) -> io::Result<Option<String>> {
    let len = f.seek(SeekFrom::End(0))?;
    if len == 0 {
        return Ok(None);
    }
    let mut back = 0u64;
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let step = 4096.min(len - back);
        back += step;
        f.seek(SeekFrom::Start(len - back))?;
        let mut chunk = vec![0; step as usize];
        f.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&tail);
        tail = chunk;
        let body = tail.strip_suffix(b"\n").unwrap_or(&tail);
        if let Some(i) = body.iter().rposition(|&b| b == b'\n') {
            return Ok(Some(String::from_utf8_lossy(&body[i + 1..]).into_owned()));
        }
        if back == len {
            return Ok(Some(String::from_utf8_lossy(body).into_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tool: &str, host: &str) -> Entry {
        let mut e = Entry::new("coder", "s1", tool, Decision::Allow);
        e.host = Some(host.into());
        e.path = Some("/a?token=xyz".into());
        e.method = Some("GET".into());
        e
    }

    #[test]
    fn append_read_and_tamper() {
        let dir = store::test_dir("audit");
        let log = AuditLog::new(&dir);
        for i in 0..5 {
            log.append(&entry("web_fetch", &format!("h{i}.example")))
                .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(log.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        let raw = std::fs::read_to_string(log.path()).unwrap();
        assert!(!raw.contains("h1.example") && !raw.contains("token"));
        let r = log.read(&Filter::default()).unwrap();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.entries.len(), 5);
        assert_eq!(r.entries[0].path.as_deref(), Some("/a"));
        let last2 = log
            .read(&Filter {
                limit: Some(2),
                ..Filter::default()
            })
            .unwrap();
        assert_eq!(last2.entries[1].host.as_deref(), Some("h4.example"));
        assert!(
            log.read(&Filter {
                agent: Some("other".into()),
                ..Filter::default()
            })
            .unwrap()
            .entries
            .is_empty()
        );

        // A record taken out shows.
        let lines: Vec<&str> = raw.lines().collect();
        let cut = [lines[0], lines[1], lines[3], lines[4]].join("\n") + "\n";
        std::fs::write(log.path(), cut).unwrap();
        let r = log.read(&Filter::default()).unwrap();
        assert_eq!(r.entries.len(), 4);
        assert_eq!(r.problems.len(), 1, "{:?}", r.problems);
        // A changed one can't be read.
        let mut bad = lines[0].to_string();
        bad.replace_range(10..12, "AA");
        std::fs::write(log.path(), format!("{bad}\n{}\n", lines[1])).unwrap();
        let r = log.read(&Filter::default()).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert!(!r.problems.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn retention_keeps_the_newest() {
        let dir = store::test_dir("audit-ret");
        let log = AuditLog::new(&dir).retention(Retention { days: 1, max: 50 });
        for i in 0..COMPACT_EVERY + 3 {
            let mut e = entry("t", &format!("h{i}.example"));
            if i < 10 {
                e.time = 1000; // long past
            }
            log.append(&e).unwrap();
        }
        let r = log.read(&Filter::default()).unwrap();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.entries.len(), 53);
        assert_eq!(
            r.entries.last().unwrap().host.as_deref(),
            Some(format!("h{}.example", COMPACT_EVERY + 2).as_str())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
