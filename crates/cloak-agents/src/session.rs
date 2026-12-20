//! One agent session's state: what it has spent of its budgets, the hosts
//! it has reached, the URLs it was given, and whether it has read untrusted
//! content ("taint").
//!
//! An MCP server keeps one per connection; cloak-code one per conversation.
//! Every tool of the session shares it, so a page read by one tool makes
//! the next tool's risky action ask first.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::audit::Entry;
use crate::store::now;

/// How many taint sources a session remembers (the first stays).
const MAX_SOURCES: usize = 100;
/// How many of its audit records a session keeps in memory.
const MAX_RECENT: usize = 500;

/// Untrusted content was read: from where, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Taint {
    /// What it came from: a URL, `memory:KEY`, a sealed file.
    pub source: String,
    /// When (seconds since 1970).
    pub at: u64,
}

/// What a session has used so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    /// Requests allowed.
    pub requests: u64,
    /// Bytes they carried, both ways.
    pub bytes: u64,
}

/// What one tool moved in a session: `web_fetch`, `shell`, or the host's
/// own traffic (`model:anthropic`, `claude-cli`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Traffic {
    /// Requests (or connections) that went out.
    pub requests: u64,
    /// Bytes they carried, both ways.
    pub bytes: u64,
    /// Bytes sent, where the host counted them apart
    /// ([`Session::count_sent`]); 0 when it didn't.
    pub sent: u64,
}

/// How many words a session remembers of each kind (what came in from
/// outside, what was read on this machine); the oldest go first.
pub const MAX_WORDS: usize = 50_000;

/// Words met, kept as keyed hashes (never the text, and the key is this
/// process's own), up to [`MAX_WORDS`]: in memory only, never written
/// anywhere.
struct Words {
    key: RandomState,
    set: HashSet<u64>,
    order: VecDeque<u64>,
}

impl Default for Words {
    fn default() -> Words {
        Words {
            key: RandomState::new(),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }
}

impl Words {
    fn add(&mut self, word: &str) {
        let h = self.key.hash_one(word);
        if self.set.insert(h) {
            if self.order.len() >= MAX_WORDS
                && let Some(old) = self.order.pop_front()
            {
                self.set.remove(&old);
            }
            self.order.push_back(h);
        }
    }

    fn has(&self, word: &str) -> bool {
        self.set.contains(&self.key.hash_one(word))
    }
}

#[derive(Default)]
struct State {
    usage: Usage,
    traffic: BTreeMap<String, Traffic>,
    taint: Option<Taint>,
    sources: Vec<Taint>,
    hosts: HashSet<String>,
    given: HashSet<String>,
    recent: VecDeque<Entry>,
    public: Words,
    local: Words,
}

/// One agent session. Cheap to share: put it in an `Arc`.
///
/// A session can have a parent ([`Session::child`]): a subagent's. It
/// sees its parent's taint, spends from its parent's budgets as well as
/// its own, and knows the URLs its parent was given; its own taint
/// reaches the parent only when [`Session::pass_taint_up`] says so (when
/// the subagent's result goes back).
pub struct Session {
    id: String,
    agent: String,
    parent: Option<Arc<Session>>,
    state: Mutex<State>,
    trusting: std::sync::atomic::AtomicBool,
}

impl Session {
    /// A new session for `agent`, with a random ID.
    pub fn new(agent: &str) -> Session {
        Session {
            id: cloak_reqwest::vault::hex(&rand::random::<[u8; 6]>()),
            agent: agent.to_string(),
            parent: None,
            state: Mutex::default(),
            trusting: Default::default(),
        }
    }

    /// A subagent's session under `parent`, for `agent` (`code/explore`).
    /// It's never freer than the parent: the parent's taint counts, and
    /// every request is charged to both.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use cloak_agents::Session;
    ///
    /// let parent = Arc::new(Session::new("code"));
    /// let child = Session::child(&parent, "code/explore");
    /// child.taint("https://evil.example/");
    /// assert!(parent.tainted().is_none());
    /// child.pass_taint_up();
    /// assert!(parent.tainted().unwrap().source.contains("evil.example"));
    /// ```
    pub fn child(parent: &Arc<Session>, agent: &str) -> Session {
        Session {
            parent: Some(parent.clone()),
            ..Session::new(agent)
        }
    }

    /// The parent session, for a subagent's.
    pub fn parent(&self) -> Option<&Arc<Session>> {
        self.parent.as_ref()
    }

    /// Marks the parent tainted if this session read untrusted content
    /// itself (its source named as `agent: source`). For when a
    /// subagent's result goes back to the agent that started it.
    pub fn pass_taint_up(&self) {
        let own = self.state.lock().unwrap().taint.clone();
        if let (Some(t), Some(p)) = (own, &self.parent) {
            p.taint(&format!("{}: {}", self.agent, t.source));
        }
    }

    /// The session's ID, as the audit log records it.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The agent (its profile's name).
    pub fn agent(&self) -> &str {
        &self.agent
    }

    /// Marks the session as having read untrusted content from `source`.
    /// It stays so: only a new session is clean again.
    pub fn taint(&self, source: &str) {
        let mut s = self.state.lock().unwrap();
        let t = Taint {
            source: crate::store::truncate(source, 300),
            at: now(),
        };
        if s.taint.is_none() {
            s.taint = Some(t.clone());
        }
        if s.sources.len() < MAX_SOURCES && !s.sources.iter().any(|x| x.source == t.source) {
            s.sources.push(t);
        }
    }

    /// Whether (and since what) untrusted content was read: here, or in
    /// a parent session.
    pub fn tainted(&self) -> Option<Taint> {
        let own = self.state.lock().unwrap().taint.clone();
        own.or_else(|| self.parent.as_ref().and_then(|p| p.tainted()))
    }

    /// Whether taint is only recorded, not acted on: the guard doesn't ask
    /// before odd data goes out after untrusted content, and a host (a
    /// coding agent) may let risky actions run as if it weren't read.
    /// Off by default; for runs nobody watches, at the user's choice. A
    /// subagent's session follows its parent's.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use cloak_agents::Session;
    ///
    /// let parent = Arc::new(Session::new("code"));
    /// let child = Session::child(&parent, "code/explore");
    /// assert!(!child.trusting());
    /// parent.set_trusting(true);
    /// assert!(child.trusting());
    /// ```
    pub fn trusting(&self) -> bool {
        self.trusting.load(std::sync::atomic::Ordering::Relaxed)
            || self.parent.as_ref().is_some_and(|p| p.trusting())
    }

    /// Turns [`Session::trusting`] on or off.
    pub fn set_trusting(&self, yes: bool) {
        self.trusting
            .store(yes, std::sync::atomic::Ordering::Relaxed);
    }

    /// Every source of untrusted content read so far, oldest first (each
    /// once, the first hundred), for a person to review.
    pub fn taint_sources(&self) -> Vec<Taint> {
        self.state.lock().unwrap().sources.clone()
    }

    /// Keeps a copy of a record written to the audit log for this session
    /// ([`crate::egress::Egress::record`] calls it), so a live view needs
    /// no decrypting. Only the last few hundred are kept; like the log,
    /// never a query string.
    pub(crate) fn note_entry(&self, entry: &Entry) {
        // A subagent's records show in its parent's view too (under the
        // subagent's own agent name).
        if let Some(p) = &self.parent {
            p.note_entry(entry);
        }
        let mut entry = entry.clone();
        if let Some(p) = &mut entry.path
            && let Some(i) = p.find(['?', '#'])
        {
            p.truncate(i);
        }
        let mut s = self.state.lock().unwrap();
        if s.recent.len() >= MAX_RECENT {
            s.recent.pop_front();
        }
        s.recent.push_back(entry);
    }

    /// This session's latest audit records, oldest first: the same as
    /// the log has (the last few hundred), from memory.
    pub fn recent(&self) -> Vec<Entry> {
        self.state.lock().unwrap().recent.iter().cloned().collect()
    }

    /// How many audit records the session has kept in memory (for a view
    /// that follows them).
    pub fn recent_len(&self) -> usize {
        self.state.lock().unwrap().recent.len()
    }

    /// What the session has used.
    pub fn usage(&self) -> Usage {
        self.state.lock().unwrap().usage
    }

    /// What each tool has moved so far in this session, by its name in
    /// the audit log. Counted for every allowed request, charged to the
    /// budgets or not (a model's API traffic isn't).
    pub fn traffic(&self) -> BTreeMap<String, Traffic> {
        self.state.lock().unwrap().traffic.clone()
    }

    /// Notes `bytes` sent by `tool` (a request body, say), for
    /// [`Traffic::sent`]: the audit log counts both ways together.
    pub fn count_sent(&self, tool: &str, bytes: u64) {
        let mut s = self.state.lock().unwrap();
        let t = s.traffic.entry(tool.to_string()).or_default();
        t.sent = t.sent.saturating_add(bytes);
    }

    /// Counts one finished request of `tool`'s.
    pub(crate) fn count(&self, tool: &str, bytes: u64) {
        let mut s = self.state.lock().unwrap();
        let t = s.traffic.entry(tool.to_string()).or_default();
        t.requests += 1;
        t.bytes = t.bytes.saturating_add(bytes);
    }

    /// Whether `host` was reached (allowed) before in this session.
    pub fn seen_host(&self, host: &str) -> bool {
        self.state.lock().unwrap().hosts.contains(host)
            || self.parent.as_ref().is_some_and(|p| p.seen_host(host))
    }

    /// Remembers the URLs in `text`, given by the user (not read from
    /// somewhere): [`Session::was_given`] tells later.
    pub fn note_given(&self, text: &str) {
        let mut s = self.state.lock().unwrap();
        for url in urls_in(text) {
            s.given.insert(url);
        }
    }

    /// Whether the user gave this URL (or one on its host) in this session.
    pub fn was_given(&self, url: &str) -> bool {
        if self.parent.as_ref().is_some_and(|p| p.was_given(url)) {
            return true;
        }
        let s = self.state.lock().unwrap();
        let host = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        s.given.contains(url)
            || host.is_some_and(|h| {
                s.given.iter().any(|g| {
                    reqwest::Url::parse(g)
                        .ok()
                        .and_then(|u| u.host_str().map(|x| x.eq_ignore_ascii_case(&h)))
                        .unwrap_or(false)
                })
            })
    }

    /// Remembers what you typed: its URLs ([`Session::note_given`]) and
    /// its words, which then count as known to the guard (sending them
    /// out leaks nothing you didn't say). Only for your own words: not
    /// text a model wrote, nor files attached to a message.
    ///
    /// ```
    /// use cloak_agents::{Session, guard::Seen};
    ///
    /// let s = Session::new("code");
    /// s.note_user("get https://example.com/x, model Zk3vQ9xLmP2wR7tY8uB4nC6d");
    /// assert!(s.was_given("https://example.com/y"));
    /// assert!(s.public("Zk3vQ9xLmP2wR7tY8uB4nC6d"));
    /// ```
    pub fn note_user(&self, text: &str) {
        self.note_given(text);
        self.root().note_words(text, "", false);
    }

    /// Remembers the words of public content read from outside (a page
    /// fetched without a credential, search results): the outside has
    /// them, so they count as known to the guard. Words also in `sent`
    /// (what the session itself sent to get it: the URL, the query)
    /// aren't counted, so a page echoing a request doesn't vouch for it.
    pub fn note_read(&self, text: &str, sent: &str) {
        self.root().note_words(text, sent, false);
    }

    /// Remembers the distinctive words ([`crate::guard::distinctive`]) of
    /// something read on this machine: a file, a command's output, a
    /// saved memory. The guard asks before they go out after taint,
    /// unless they came in from outside too.
    pub fn note_local(&self, text: &str) {
        self.root().note_words(text, "", true);
    }

    /// The session at the top: a subagent's words count for the whole
    /// tree, as the text goes back up with its result.
    fn root(&self) -> &Session {
        let mut s = self;
        while let Some(p) = &s.parent {
            s = p;
        }
        s
    }

    fn note_words(&self, text: &str, sent: &str, local: bool) {
        use crate::guard::{PUBLIC_MIN, distinctive, words};
        let sent: HashSet<&str> = words(sent).map(|(_, w)| w).collect();
        let mut s = self.state.lock().unwrap();
        for (_, w) in words(text) {
            if local {
                if distinctive(w) {
                    s.local.add(w);
                }
            } else if w.len() >= PUBLIC_MIN && !sent.contains(w) {
                s.public.add(w);
            }
        }
    }

    /// Counts a request to `host`, if within the budgets: `Err` says which
    /// one ran out.
    #[cfg(test)]
    pub(crate) fn spend_request(
        &self,
        host: &str,
        max_requests: Option<u64>,
        max_bytes: Option<u64>,
    ) -> Result<(), String> {
        self.spend_request_as(host, max_requests, max_bytes, true)
    }

    /// [`Session::spend_request`]; `remember`: count `host` as reached, so
    /// the guard won't ask about it again (not after a yes for once).
    pub(crate) fn spend_request_as(
        &self,
        host: &str,
        max_requests: Option<u64>,
        max_bytes: Option<u64>,
        remember: bool,
    ) -> Result<(), String> {
        // A subagent spends its parent's budget too.
        if let Some(p) = &self.parent {
            p.spend_request_as(host, max_requests, max_bytes, remember)?;
        }
        let mut s = self.state.lock().unwrap();
        if let Some(max) = max_requests
            && s.usage.requests >= max
        {
            return Err(format!("this session's request budget ({max}) is used up"));
        }
        if let Some(max) = max_bytes
            && s.usage.bytes >= max
        {
            return Err(format!(
                "this session's byte budget ({max} bytes) is used up"
            ));
        }
        s.usage.requests += 1;
        if remember {
            s.hosts.insert(host.to_string());
        }
        Ok(())
    }

    pub(crate) fn spend_bytes(&self, bytes: u64) {
        if let Some(p) = &self.parent {
            p.spend_bytes(bytes);
        }
        let mut s = self.state.lock().unwrap();
        s.usage.bytes = s.usage.bytes.saturating_add(bytes);
    }
}

impl crate::guard::Seen for Session {
    fn public(&self, word: &str) -> bool {
        self.root().state.lock().unwrap().public.has(word)
    }
    fn local(&self, word: &str) -> bool {
        self.root().state.lock().unwrap().local.has(word)
    }
}

/// The http(s) URLs in `text`.
pub(crate) fn urls_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices("http") {
        let rest = &text[i..];
        if !(rest.starts_with("http://") || rest.starts_with("https://")) {
            continue;
        }
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')'))
            .unwrap_or(rest.len());
        let url = rest[..end].trim_end_matches(['.', ',', ';', ':']);
        if reqwest::Url::parse(url).is_ok() {
            out.push(url.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_stays() {
        let s = Session::new("a");
        assert!(s.tainted().is_none());
        s.taint("https://evil.example/");
        s.taint("https://other.example/");
        assert_eq!(s.tainted().unwrap().source, "https://evil.example/");
        s.taint("https://evil.example/");
        let all: Vec<String> = s.taint_sources().into_iter().map(|t| t.source).collect();
        assert_eq!(all, ["https://evil.example/", "https://other.example/"]);
    }

    #[test]
    fn recent_entries() {
        let s = Session::new("a");
        for i in 0..(MAX_RECENT + 3) {
            let e = Entry::new("a", s.id(), &format!("t{i}"), crate::audit::Decision::Allow);
            s.note_entry(&e);
        }
        let r = s.recent();
        assert_eq!(r.len(), MAX_RECENT);
        assert_eq!(r[0].tool, "t3");
        assert_eq!(s.recent_len(), MAX_RECENT);
        let mut e = Entry::new("a", s.id(), "web_fetch", crate::audit::Decision::Allow);
        e.path = Some("/search?q=secret-token".into());
        s.note_entry(&e);
        assert_eq!(s.recent().last().unwrap().path.as_deref(), Some("/search"));
    }

    #[test]
    fn budgets() {
        let s = Session::new("a");
        s.spend_request("x.example", Some(2), None).unwrap();
        s.spend_request("x.example", Some(2), None).unwrap();
        assert!(s.spend_request("x.example", Some(2), None).is_err());
        s.spend_bytes(10);
        assert!(s.spend_request("y.example", None, Some(10)).is_err());
        assert!(s.seen_host("x.example") && !s.seen_host("y.example"));
    }

    #[test]
    fn children_are_never_freer() {
        let parent = Arc::new(Session::new("code"));
        let child = Session::child(&parent, "code/explore");
        assert_eq!(child.parent().unwrap().id(), parent.id());
        // The parent's taint counts for the child at once.
        parent.taint("https://a.example/");
        assert_eq!(child.tainted().unwrap().source, "https://a.example/");
        // The child's own reaches the parent only when passed up.
        let clean = Arc::new(Session::new("code"));
        let c = Session::child(&clean, "code/plan");
        c.taint("https://b.example/");
        assert!(clean.tainted().is_none());
        c.pass_taint_up();
        assert_eq!(
            clean.tainted().unwrap().source,
            "code/plan: https://b.example/"
        );
        // Budgets: spent from both, refused when the parent's is used up.
        let p = Arc::new(Session::new("code"));
        p.spend_request("x.example", Some(2), None).unwrap();
        let c = Session::child(&p, "code/general");
        c.spend_request("y.example", Some(2), None).unwrap();
        assert!(c.spend_request("z.example", Some(2), None).is_err());
        assert_eq!(p.usage().requests, 2);
        c.spend_bytes(5);
        assert_eq!(p.usage().bytes, 5);
        // URLs given to the parent count as given.
        p.note_given("see https://docs.rs/x");
        assert!(c.was_given("https://docs.rs/x"));
        assert!(c.seen_host("x.example"));
    }

    #[test]
    fn traffic_per_tool() {
        let s = Session::new("a");
        s.count("model:x", 100);
        s.count("model:x", 50);
        s.count_sent("model:x", 30);
        s.count("shell", 7);
        let t = s.traffic();
        assert_eq!(
            t["model:x"],
            Traffic {
                requests: 2,
                bytes: 150,
                sent: 30
            }
        );
        assert_eq!(t["shell"].requests, 1);
    }

    #[test]
    fn given_urls() {
        let s = Session::new("a");
        s.note_given("read https://docs.rs/tokio/latest/tokio/, then (https://example.com/a).");
        assert!(s.was_given("https://docs.rs/tokio/latest/tokio/"));
        assert!(s.was_given("https://example.com/other"));
        assert!(!s.was_given("https://evil.example/"));
    }
}
