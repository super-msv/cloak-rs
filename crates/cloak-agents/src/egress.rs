//! The egress policy: which hosts an agent may reach, how much, and by
//! which route; checked before every outbound request, and every decision
//! written to the [audit log](crate::audit).
//!
//! Each agent has a [`Profile`], by name, in `agents/profiles.json` in the
//! settings folder (encrypted; `cloak agent profile` changes it). An agent
//! without one gets [`Profile::default`]: any public host, through the VPN
//! or over Tor, 500 requests and 200 MB a session.
//!
//! Any tool that sends something out asks first:
//!
//! ```no_run
//! # async fn run() -> Result<(), cloak_agents::Error> {
//! use std::sync::Arc;
//! use cloak_agents::egress::{Egress, Request};
//! use cloak_agents::{Session, tool::Refuse};
//!
//! let dir = cloak_agents::default_dir().unwrap();
//! let egress = Egress::new(&dir, Arc::new(Session::new("researcher")))?;
//! let route = egress.route(); // the profile's first route
//! let permit = egress
//!     .authorize(&Request::new("web_fetch", "GET", "https://docs.rs/", route), &Refuse)
//!     .await?;
//! // … make the request, reading at most permit.bytes_left() …
//! permit.finish(12_345);
//! # Ok(()) }
//! ```
//!
//! A tool never picks its route from what the agent asks for: the route
//! comes from the profile, and `direct` (straight from this machine,
//! outside the VPN) is allowed only if you put it in the profile yourself.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::audit::{AuditLog, Decision, Entry, Retention};
use crate::guard::{self, Severity};
use crate::secrets::{Broker, Scrubber};
use crate::session::Session;
use crate::store;
use crate::tool::Confirm;

const FILE: &str = "profiles.json";

/// How a request leaves.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    /// Through cloak's VPN, from a server in this country if given.
    Vpn {
        /// A two-letter country code, lower case.
        country: Option<String>,
    },
    /// Over Tor.
    Tor,
    /// Straight from this machine: only when the profile says so.
    Direct,
}

impl Route {
    /// `vpn`, `vpn:ch`, `tor` or `direct`.
    pub fn parse(text: &str) -> Result<Route, String> {
        let t = text.trim().to_ascii_lowercase();
        match t.as_str() {
            "vpn" => Ok(Route::Vpn { country: None }),
            "tor" => Ok(Route::Tor),
            "direct" => Ok(Route::Direct),
            _ => match t.strip_prefix("vpn:") {
                Some(c) if c.len() == 2 && c.bytes().all(|b| b.is_ascii_lowercase()) => {
                    Ok(Route::Vpn {
                        country: Some(c.to_string()),
                    })
                }
                _ => Err(format!(
                    "`{text}` isn't a route: vpn, vpn:COUNTRY (vpn:ch), tor or direct"
                )),
            },
        }
    }

    /// The route as [`Route::parse`] reads it.
    pub fn name(&self) -> String {
        match self {
            Route::Vpn { country: None } => "vpn".into(),
            Route::Vpn { country: Some(c) } => format!("vpn:{c}"),
            Route::Tor => "tor".into(),
            Route::Direct => "direct".into(),
        }
    }
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())
    }
}

/// What one agent may do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    /// Hosts it may reach (`docs.rs` and its subdomains, `=docs.rs` only
    /// itself, `*.example.com`); empty for any public host.
    pub allow: Vec<String>,
    /// Hosts it may never reach. Wins over `allow`.
    pub deny: Vec<String>,
    /// Whether it may reach this machine and private networks (`localhost`,
    /// `192.168.…`, `*.local`). Off: an agent shouldn't poke at your router.
    pub private_addresses: bool,
    /// Requests a session may make; none for no limit.
    pub max_requests: Option<u64>,
    /// Bytes a session may move, both ways; none for no limit.
    pub max_bytes: Option<u64>,
    /// Routes it may use, the first preferred: `vpn`, `vpn:ch`, `tor`, and
    /// `direct` only if you add it.
    pub routes: Vec<String>,
    /// Log hosts only, not paths.
    pub hosts_only: bool,
    /// Who it may send messages and files to with cloak-send: `me` (your
    /// linked devices) and contact names. Empty: it can't send.
    pub send_to: Vec<String>,
}

impl Default for Profile {
    fn default() -> Profile {
        Profile {
            allow: Vec::new(),
            deny: Vec::new(),
            private_addresses: false,
            max_requests: Some(500),
            max_bytes: Some(200_000_000),
            routes: vec!["vpn".into(), "tor".into()],
            hosts_only: false,
            send_to: Vec::new(),
        }
    }
}

impl Profile {
    /// The profile `agent` starts from when you haven't set one: the
    /// [default](Profile::default), except for the agents cloak ships
    /// that need more room. `code` (cloak-code) runs package managers and
    /// builds, so it gets 5000 requests and 5 GB a session.
    ///
    /// `cloak agent profile set NAME …` changes this one when NAME has no
    /// profile yet, so setting one thing keeps the rest.
    ///
    /// ```
    /// use cloak_agents::egress::Profile;
    ///
    /// assert_eq!(Profile::for_agent("researcher"), Profile::default());
    /// assert_eq!(Profile::for_agent("code").max_requests, Some(5_000));
    /// ```
    pub fn for_agent(agent: &str) -> Profile {
        match BUILT_IN.iter().find(|(name, _)| *name == agent) {
            Some((_, make)) => make(),
            None => Profile::default(),
        }
    }

    /// The agents [`Profile::for_agent`] has a default of their own for.
    pub fn built_in_agents() -> impl Iterator<Item = &'static str> {
        BUILT_IN.iter().map(|(name, _)| *name)
    }

    /// Its routes, parsed; bad ones are left out.
    pub fn routes(&self) -> Vec<Route> {
        self.routes
            .iter()
            .filter_map(|r| Route::parse(r).ok())
            .collect()
    }

    /// Whether it may use `route`. `vpn` allows any country; `vpn:ch` only
    /// that one.
    pub fn allows_route(&self, route: &Route) -> bool {
        self.routes().iter().any(|r| match (r, route) {
            (Route::Vpn { country: None }, Route::Vpn { .. }) => true,
            (a, b) => a == b,
        })
    }

    /// Checks it makes sense.
    pub fn validate(&self) -> Result<(), String> {
        for r in &self.routes {
            Route::parse(r)?;
        }
        if self.routes.is_empty() {
            return Err("a profile needs at least one route (vpn, tor)".into());
        }
        for h in self.allow.iter().chain(&self.deny) {
            if h.trim().is_empty() {
                return Err("an empty host pattern".into());
            }
        }
        for n in &self.send_to {
            if n != "me" {
                cloak_send::contacts::valid_name(n)?;
            }
        }
        Ok(())
    }
}

/// Makes an agent's default profile.
type MakeProfile = fn() -> Profile;

/// The agents cloak ships with defaults of their own, for
/// [`Profile::for_agent`].
const BUILT_IN: &[(&str, MakeProfile)] = &[("code", || Profile {
    max_requests: Some(5_000),
    max_bytes: Some(5_000_000_000),
    ..Profile::default()
})];

/// Every profile, and how long the audit log keeps records.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profiles {
    /// Profiles by agent name.
    pub profiles: BTreeMap<String, Profile>,
    /// The audit log's retention.
    pub log: Retention,
}

impl Profiles {
    /// The profiles in `dir` (the settings folder).
    pub fn load(dir: &Path) -> Result<Profiles, String> {
        store::load(&store::file(dir, FILE)).map_err(|e| e.to_string())
    }

    /// Changes them under the file's lock (so two writers don't clash).
    pub fn update<R>(
        dir: &Path,
        f: impl FnOnce(&mut Profiles) -> Result<R, String>,
    ) -> Result<R, String> {
        let path = store::file(dir, FILE);
        let (_, r) = store::update(&path, |p: &mut Profiles| {
            let mut copy = p.clone();
            let r = f(&mut copy)?;
            for (name, profile) in &copy.profiles {
                store::valid_name(name)?;
                profile.validate().map_err(|e| format!("{name}: {e}"))?;
            }
            *p = copy;
            Ok::<R, String>(r)
        })
        .map_err(|e| e.to_string())?;
        r
    }

    /// `agent`'s profile, or the one it starts from
    /// ([`Profile::for_agent`]).
    pub fn get(&self, agent: &str) -> Profile {
        self.profiles
            .get(agent)
            .cloned()
            .unwrap_or_else(|| Profile::for_agent(agent))
    }
}

/// A request a tool is about to make.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The tool (`web_fetch`).
    pub tool: &'a str,
    /// The HTTP method (`GET`).
    pub method: &'a str,
    /// The full URL.
    pub url: &'a str,
    /// The route it will take.
    pub route: Route,
}

impl<'a> Request<'a> {
    /// A request by `tool`.
    pub fn new(tool: &'a str, method: &'a str, url: &'a str, route: Route) -> Request<'a> {
        Request {
            tool,
            method,
            url,
            route,
        }
    }
}

/// What [`Egress::check`] decided.
#[derive(Debug)]
pub enum Verdict {
    /// Go ahead.
    Allow(Permit),
    /// Ask the user first ([`Pending::approve`] or [`Pending::refuse`]).
    Confirm(Pending),
    /// Refused, and logged.
    Deny(String),
}

/// One part of what would go out that made the guard ask.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Suspect {
    /// Why it looks off.
    pub kind: guard::Kind,
    /// The exact text, as it would be sent (decoded).
    pub text: String,
}

/// What the exfiltration guard asks you, with the parts to show: what
/// would go out, where, and the exact text that looks off.
/// [`Question::text`] says it in plain words; a terminal can show
/// [`Question::lines`] with the suspicious parts highlighted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Question {
    /// The tool asking (`web_fetch`).
    pub tool: String,
    /// The host it would go to; empty for something that isn't one URL
    /// (a web search).
    pub host: String,
    /// What would go out: the URL, or the text (a search's query).
    pub target: String,
    /// What untrusted content the session read, in words: `a web page`,
    /// `a web page (evil.example/x)`, `web search results`.
    pub read: String,
    /// The parts that look off, at most a few, in the order found.
    pub parts: Vec<Suspect>,
}

/// How many suspicious parts a question names.
const MAX_PARTS: usize = 3;

impl Question {
    fn new(
        tool: &str,
        host: &str,
        target: &str,
        source: &str,
        findings: &[guard::Finding],
    ) -> Self {
        let mut parts: Vec<Suspect> = Vec::new();
        for f in findings {
            if let Some(text) = &f.part
                && parts.len() < MAX_PARTS
                && !parts.iter().any(|p| p.text == *text)
            {
                parts.push(Suspect {
                    kind: f.kind,
                    text: text.clone(),
                });
            }
        }
        Question {
            tool: tool.to_string(),
            host: host.to_string(),
            target: target.to_string(),
            read: describe_source(source, host),
            parts,
        }
    }

    /// What it would do, as a question, the URL without its scheme and
    /// cut in the middle to `max` characters when it's longer:
    /// `Fetch huggingface.co/ggml-org/NemoChonk-…-GGUF?`.
    pub fn headline(&self, max: usize) -> String {
        let (verb, what) = if self.host.is_empty() {
            let verb = if self.tool == "web_search" {
                "Search the web for"
            } else {
                "Send"
            };
            (verb, format!("\"{}\"", self.target.trim()))
        } else {
            let verb = if self.tool == "web_fetch" {
                "Fetch"
            } else {
                "Send a request to"
            };
            let bare = self
                .target
                .split_once("://")
                .map_or(self.target.as_str(), |(_, r)| r);
            (verb, bare.trim_end_matches('/').to_string())
        };
        let room = max.saturating_sub(verb.chars().count() + 2).max(12);
        format!("{verb} {}?", cut_middle(&what, room))
    }

    /// What it's called: `this address`, `this search`.
    fn noun(&self) -> &'static str {
        match (self.host.is_empty(), self.tool.as_str()) {
            (false, _) => "this address",
            (true, "web_search") => "this search",
            _ => "this",
        }
    }

    /// The explanation, a sentence a line, each line as pieces with the
    /// suspicious text marked `true` (to highlight). Each part is shown
    /// whole up to 200 characters, cut in the middle past that.
    pub fn lines(&self) -> Vec<Vec<(String, bool)>> {
        let mut out: Vec<Vec<(String, bool)>> = Vec::new();
        let mut kinds: Vec<guard::Kind> = Vec::new();
        for p in &self.parts {
            if !kinds.contains(&p.kind) {
                kinds.push(p.kind);
            }
        }
        for (i, kind) in kinds.iter().enumerate() {
            let clause = match kind {
                guard::Kind::Local => {
                    "contains text from something it read on this computer (a file or a \
                     command's output)"
                }
                guard::Kind::SecretName => "has a value named like a password or a key",
                _ => "contains text that didn't come from you or from anything it read",
            };
            let head = if i == 0 {
                format!(
                    "This session read {} earlier, and {} {clause}: ",
                    self.read,
                    self.noun()
                )
            } else {
                format!("It also {clause}: ")
            };
            let mut line = vec![(head, false)];
            let mine: Vec<&Suspect> = self.parts.iter().filter(|p| p.kind == *kind).collect();
            for (j, p) in mine.iter().enumerate() {
                if j > 0 {
                    line.push((", ".into(), false));
                }
                line.push(("\"".into(), false));
                line.push((cut_middle(&p.text, 200), true));
                line.push(("\"".into(), false));
            }
            line.push((".".into(), false));
            out.push(line);
        }
        let who = if self.read.starts_with("a web page") || self.read.starts_with("web search") {
            "A page"
        } else {
            "What it read"
        };
        let why = if kinds.iter().all(|k| *k == guard::Kind::SecretName) {
            format!("{who} could be trying to make the model send a password or key out this way.")
        } else {
            format!("{who} could be trying to make the model send your data out this way.")
        };
        out.push(vec![(why, false)]);
        out
    }

    /// The whole question as plain text, a sentence a line: for a client
    /// that shows text (an MCP elicitation, a log).
    pub fn text(&self) -> String {
        let mut out = vec![self.headline(usize::MAX)];
        for l in self.lines() {
            out.push(l.into_iter().map(|(t, _)| t).collect());
        }
        out.join("\n")
    }

    /// The explanation on one line, for an error the model reads.
    fn why(&self) -> String {
        self.lines()
            .into_iter()
            .map(|l| l.into_iter().map(|(t, _)| t).collect::<String>())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Why something carrying a secret was refused, in words (never the
/// secret): `not sent: the address carries the credential `gh`, …`.
fn blocked(subject: &str, findings: &[guard::Finding]) -> String {
    let what: Vec<&str> = findings
        .iter()
        .filter(|f| f.severity == Severity::Block)
        .map(|f| f.what.as_str())
        .collect();
    format!(
        "not sent: {subject} carries a secret ({}); that never goes out, whatever you answer",
        what.join(" and ")
    )
}

/// `s`, cut to `max` characters by taking out its middle.
fn cut_middle(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(1);
    let head = keep.div_ceil(2);
    let tail = keep - head;
    let a: String = s.chars().take(head).collect();
    let b: String = s.chars().skip(n - tail).collect();
    format!("{a}…{b}")
}

/// A taint source, in words, for "this session read … earlier": where it
/// adds something (a page on another host than the one asked about),
/// with it in brackets.
fn describe_source(source: &str, host: &str) -> String {
    if source.starts_with("web search: ") {
        return "web search results".into();
    }
    if let Some(url) = crate::session::urls_in(source).into_iter().next() {
        let h = reqwest::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        if h.is_empty() || h == host {
            return "a web page".into();
        }
        let bare = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
        return format!(
            "a web page ({})",
            cut_middle(bare.trim_end_matches('/'), 50)
        );
    }
    if let Some(rest) = source.strip_prefix("sealed file ") {
        return format!("a sealed file ({})", cut_middle(rest, 50));
    }
    if source.starts_with("memory ") {
        return "a saved memory that came from outside".into();
    }
    format!("untrusted content ({})", cut_middle(source, 60))
}

/// Your answer to a [`Question`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Don't send it.
    No,
    /// Send it, and ask again next time.
    Once,
    /// Send it, and don't ask about its host again this session.
    Host,
}

/// A request waiting for your answer.
#[derive(Debug)]
pub struct Pending {
    permit: Permit,
    /// What to ask, in words ([`Question::text`]).
    pub question: String,
    /// What to ask, in parts.
    pub ask: Question,
}

impl Pending {
    /// Until answered it counts as refused: dropped unanswered (the call
    /// was cancelled, the question timed out), it's logged so, not as
    /// allowed.
    fn new(mut permit: Permit, ask: Question) -> Pending {
        permit.entry.decision = Decision::Refused;
        permit.entry.reason = Some("not answered".into());
        Pending {
            permit,
            question: ask.text(),
            ask,
        }
    }

    /// You said yes: the request may go, and its host isn't asked about
    /// again this session.
    pub fn approve(self) -> Result<Permit, Error> {
        self.approve_as(true)
    }

    /// You said yes, this once: the request may go; the next one to the
    /// same host with odd data asks again.
    pub fn approve_once(self) -> Result<Permit, Error> {
        self.approve_as(false)
    }

    fn approve_as(mut self, remember: bool) -> Result<Permit, Error> {
        self.permit.entry.decision = Decision::Approved;
        self.permit.entry.reason = None;
        let host = self.permit.entry.host.clone().unwrap_or_default();
        self.permit.spend_as(&host, remember)?;
        Ok(self.permit)
    }

    /// You said no (or couldn't be asked): logged.
    pub fn refuse(mut self, why: &str) -> Error {
        self.permit.entry.decision = Decision::Refused;
        self.permit.entry.reason = Some(why.to_string());
        self.permit.write();
        Error::Denied(format!("not sent ({why}). {}", self.ask.why()))
    }

    /// Nobody could be asked (no terminal, a client without
    /// questions): refused, saying how to allow it.
    fn refuse_unasked(self) -> Error {
        let how = if self.ask.host.is_empty() {
            "To allow it, run it where you can answer questions, or in a new session (one that \
             hasn't read untrusted content)."
                .to_string()
        } else {
            format!(
                "To allow it, put the address (or any on {}) in your own message, or run it \
                 where you can answer questions.",
                self.ask.host
            )
        };
        match self.refuse("it needs your approval, and nothing here can ask you") {
            Error::Denied(m) => Error::Denied(format!("{m} {how}")),
            e => e,
        }
    }

    /// Asks `confirm`, and goes on as you answer.
    async fn ask(self, confirm: &dyn Confirm) -> Result<Permit, Error> {
        if !confirm.can_ask() {
            return Err(self.refuse_unasked());
        }
        match confirm.confirm_egress(&self.ask).await {
            Approval::Host => self.approve(),
            Approval::Once => self.approve_once(),
            Approval::No => Err(self.refuse("not approved")),
        }
    }
}

/// Leave to make a request. Say how it went with [`Permit::finish`] or
/// [`Permit::fail`]; dropped without either, it's logged as unfinished.
#[derive(Debug)]
pub struct Permit {
    egress: Egress,
    entry: Entry,
    bytes_left: Option<u64>,
    done: bool,
    /// Counts against the session's budgets (not the host's own traffic).
    charged: bool,
}

impl Permit {
    /// Bytes this request may still move before the session's budget runs
    /// out; stop reading there.
    pub fn bytes_left(&self) -> Option<u64> {
        self.bytes_left
    }

    /// The exit it left from, once known (a VPN server's name, a country).
    pub fn set_exit(&mut self, exit: &str) {
        self.entry.exit = Some(store::truncate(exit, 100));
    }

    /// The request is done, having moved `bytes`.
    pub fn finish(mut self, bytes: u64) {
        self.entry.bytes = bytes;
        self.write();
    }

    /// The request failed (after moving `bytes`).
    pub fn fail(mut self, bytes: u64, why: &str) {
        self.entry.bytes = bytes;
        self.entry.reason = Some(self.egress.inner.scrubber.scrub(why));
        self.write();
    }

    fn spend(&mut self, host: &str) -> Result<(), Error> {
        self.spend_as(host, true)
    }

    fn spend_as(&mut self, host: &str, remember: bool) -> Result<(), Error> {
        let p = &self.egress.inner.profile;
        if let Err(e) =
            self.egress
                .inner
                .session
                .spend_request_as(host, p.max_requests, p.max_bytes, remember)
        {
            self.entry.decision = Decision::Deny;
            self.entry.reason = Some(e.clone());
            self.write();
            return Err(Error::Denied(format!(
                "{e}: start a new session, or raise it (`cloak agent profile set {} --max-requests N --max-bytes SIZE`)",
                self.egress.agent()
            )));
        }
        self.bytes_left = p
            .max_bytes
            .map(|m| m.saturating_sub(self.egress.inner.session.usage().bytes));
        Ok(())
    }

    fn write(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        if self.charged {
            self.egress.inner.session.spend_bytes(self.entry.bytes);
        }
        self.egress.record(&self.entry);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if !self.done {
            if self.entry.decision.allowed() {
                self.entry
                    .reason
                    .get_or_insert_with(|| "not finished".into());
            }
            self.write();
        }
    }
}

#[derive(Clone)]
struct Inner {
    dir: PathBuf,
    profile: Profile,
    session: Arc<Session>,
    log: AuditLog,
    scrubber: Scrubber,
    /// The route the session switched to (cloak-code's `/route`), shared
    /// with the policies made from this one.
    lead: Arc<std::sync::RwLock<Option<Lead>>>,
}

/// A route the session switched to mid-way: first from then on.
#[derive(Clone, Debug)]
struct Lead {
    route: Route,
    /// `direct`, which the profile doesn't list, chosen by the user.
    opted_in: bool,
}

/// The policy for one agent session. Clones share it.
#[derive(Clone)]
pub struct Egress {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Egress({})", self.agent())
    }
}

impl Egress {
    /// The policy for `session`'s agent, from `dir` (the settings folder):
    /// its profile, the audit log, and the credentials to watch for.
    pub fn new(dir: &Path, session: Arc<Session>) -> Result<Egress, Error> {
        let profiles = Profiles::load(dir).map_err(Error::Failed)?;
        let profile = profiles.get(session.agent());
        let scrubber = Broker::load(dir).map_err(Error::Failed)?.scrubber();
        Ok(Egress::with_profile(dir, session, profile, scrubber).with_retention(profiles.log))
    }

    /// With this profile and these credentials to watch for.
    pub fn with_profile(
        dir: &Path,
        session: Arc<Session>,
        profile: Profile,
        scrubber: Scrubber,
    ) -> Egress {
        Egress {
            inner: Arc::new(Inner {
                dir: dir.to_path_buf(),
                profile,
                session,
                log: AuditLog::new(dir),
                scrubber,
                lead: Arc::default(),
            }),
        }
    }

    /// With the audit log keeping records this long ([`Profiles::log`]:
    /// what `cloak agent retention` set). [`Egress::with_profile`] starts
    /// with [`Retention::default`]; [`Egress::new`] reads yours.
    ///
    /// ```no_run
    /// # fn run() -> Result<(), String> {
    /// use std::sync::Arc;
    /// use cloak_agents::egress::{Egress, Profile, Profiles};
    /// use cloak_agents::{Session, secrets::Scrubber};
    ///
    /// let dir = cloak_agents::default_dir().ok_or("no settings folder")?;
    /// let profiles = Profiles::load(&dir)?;
    /// let egress = Egress::with_profile(
    ///     &dir,
    ///     Arc::new(Session::new("my-agent")),
    ///     Profile::for_agent("my-agent"),
    ///     Scrubber::default(),
    /// )
    /// .with_retention(profiles.log);
    /// # Ok(()) }
    /// ```
    pub fn with_retention(self, retention: Retention) -> Egress {
        let mut inner = Arc::unwrap_or_clone(self.inner);
        inner.log = inner.log.retention(retention);
        Egress {
            inner: Arc::new(inner),
        }
    }

    /// With the audit log off: nothing written to disk, records kept only
    /// in the session (see [`AuditLog::off`]).
    pub fn without_log(self) -> Egress {
        let mut inner = Arc::unwrap_or_clone(self.inner);
        inner.log = inner.log.off();
        Egress {
            inner: Arc::new(inner),
        }
    }

    /// The audit log's retention.
    pub fn retention(&self) -> Retention {
        self.inner.log.keeps()
    }

    /// The same policy (session, budgets, audit log) with `hosts` added to
    /// a profile that has an allow list: for a program you chose that
    /// can't work without them. The deny list still wins; a profile that
    /// allows every public host is unchanged.
    pub fn with_allowed(&self, hosts: &[&str]) -> Egress {
        let i = &self.inner;
        let mut profile = i.profile.clone();
        if !profile.allow.is_empty() {
            for h in hosts {
                if !profile.allow.iter().any(|a| a == h) {
                    profile.allow.push((*h).to_string());
                }
            }
        }
        Egress {
            inner: Arc::new(Inner {
                dir: i.dir.clone(),
                profile,
                session: i.session.clone(),
                log: i.log.clone(),
                scrubber: i.scrubber.clone(),
                lead: i.lead.clone(),
            }),
        }
    }

    /// The same policy (profile, audit log, credentials) for a
    /// subagent's `session` ([`Session::child`]), its records under that
    /// session's agent name. `first`: the route it should use, put first;
    /// refused unless the profile allows it, so a subagent never gets a
    /// route its parent couldn't use.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use cloak_agents::egress::{Egress, Profile, Route};
    /// use cloak_agents::{Session, secrets::Scrubber};
    ///
    /// let dir = std::env::temp_dir();
    /// let parent = Egress::with_profile(
    ///     &dir,
    ///     Arc::new(Session::new("code")),
    ///     Profile::for_agent("code"),
    ///     Scrubber::default(),
    /// );
    /// let session = Arc::new(Session::child(parent.session(), "code/explore"));
    /// let child = parent.child(session, Some(&Route::Tor)).unwrap();
    /// assert_eq!(child.agent(), "code/explore");
    /// assert_eq!(child.route(), Route::Tor);
    /// let session = Arc::new(Session::child(parent.session(), "code/x"));
    /// assert!(parent.child(session, Some(&Route::Direct)).is_err());
    /// ```
    pub fn child(&self, session: Arc<Session>, first: Option<&Route>) -> Result<Egress, String> {
        let i = &self.inner;
        let mut profile = i.profile.clone();
        // Without a route of its own, it follows the parent's switches.
        let lead = if first.is_some() {
            Arc::default()
        } else {
            i.lead.clone()
        };
        if let Some(route) = first {
            if !profile.allows_route(route) {
                return Err(format!(
                    "the `{}` egress profile doesn't allow the route {route} (it allows {})",
                    self.agent(),
                    profile.routes.join(", ")
                ));
            }
            let name = route.name();
            profile.routes.retain(|r| *r != name);
            profile.routes.insert(0, name);
        }
        Ok(Egress {
            inner: Arc::new(Inner {
                dir: i.dir.clone(),
                profile,
                session,
                log: i.log.clone(),
                scrubber: i.scrubber.clone(),
                lead,
            }),
        })
    }

    /// Switches the session's route: `route` goes first from now on, for
    /// this policy and those made from it ([`Egress::with_allowed`], and
    /// [`Egress::child`] without a route of its own). Refused unless the
    /// profile allows it, except `direct` when `opted_in` (the user chose
    /// it, as with cloak-code's `--direct`).
    ///
    /// ```
    /// use std::sync::Arc;
    /// use cloak_agents::egress::{Egress, Profile, Route};
    /// use cloak_agents::{Session, secrets::Scrubber};
    ///
    /// let e = Egress::with_profile(
    ///     &std::env::temp_dir(),
    ///     Arc::new(Session::new("code")),
    ///     Profile::for_agent("code"),
    ///     Scrubber::default(),
    /// );
    /// e.switch_route(Route::Tor, false).unwrap();
    /// assert_eq!(e.route(), Route::Tor);
    /// assert!(e.switch_route(Route::Direct, false).is_err());
    /// e.switch_route(Route::Direct, true).unwrap();
    /// assert!(e.allows_route(&Route::Direct));
    /// ```
    pub fn switch_route(&self, route: Route, opted_in: bool) -> Result<(), String> {
        let p = &self.inner.profile;
        let direct_ok = opted_in && route == Route::Direct;
        if !p.allows_route(&route) && !direct_ok {
            let agent = self.agent();
            return Err(format!(
                "the `{agent}` egress profile doesn't allow the route {route} (it allows {}); \
                 `cloak agent profile set {agent} --route {}` allows it",
                p.routes.join(", "),
                [p.routes.join(","), route.name()]
                    .join(",")
                    .trim_start_matches(','),
            ));
        }
        *self.inner.lead.write().unwrap() = Some(Lead {
            route,
            opted_in: direct_ok,
        });
        Ok(())
    }

    /// Whether requests may go by `route`: the profile allows it, or the
    /// user switched the session to it ([`Egress::switch_route`]).
    pub fn allows_route(&self, route: &Route) -> bool {
        self.inner.profile.allows_route(route)
            || self
                .inner
                .lead
                .read()
                .unwrap()
                .as_ref()
                .is_some_and(|l| l.opted_in && l.route == *route)
    }

    /// The agent.
    pub fn agent(&self) -> &str {
        self.inner.session.agent()
    }

    /// The session.
    pub fn session(&self) -> &Arc<Session> {
        &self.inner.session
    }

    /// The profile.
    pub fn profile(&self) -> &Profile {
        &self.inner.profile
    }

    /// The settings folder.
    pub fn dir(&self) -> &Path {
        &self.inner.dir
    }

    /// The credentials' values, to take out of what tools return.
    pub fn scrubber(&self) -> &Scrubber {
        &self.inner.scrubber
    }

    /// The route to use: the one the session switched to, else the
    /// profile's first.
    pub fn route(&self) -> Route {
        if let Some(l) = self.inner.lead.read().unwrap().as_ref() {
            return l.route.clone();
        }
        self.inner
            .profile
            .routes()
            .into_iter()
            .next()
            .unwrap_or(Route::Vpn { country: None })
    }

    /// Writes a record to the audit log (failures are logged, not
    /// returned: the log mustn't stop the work, nor hide that it failed).
    pub fn record(&self, entry: &Entry) {
        if entry.decision.allowed() {
            self.inner.session.count(&entry.tool, entry.bytes);
        }
        let mut e = entry.clone();
        if self.inner.profile.hosts_only {
            e.path = None;
        }
        self.inner.session.note_entry(&e);
        if let Err(err) = self.inner.log.append(&e) {
            tracing::warn!("writing the agents' audit log: {err}");
        }
    }

    /// A record for this session, now.
    pub fn entry(&self, tool: &str, decision: Decision) -> Entry {
        Entry::new(self.agent(), self.inner.session.id(), tool, decision)
    }

    /// Decides about a request: allowed, refused, or to ask you. Refusals
    /// are logged here; the rest when the permit is finished.
    pub fn check(&self, req: &Request<'_>) -> Verdict {
        let mut entry = self.entry(req.tool, Decision::Allow);
        entry.method = Some(req.method.to_ascii_uppercase());
        entry.route = Some(req.route.name());
        let url = reqwest::Url::parse(req.url);
        if let Ok(u) = &url {
            entry.host = u
                .host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase());
            entry.path = Some(u.path().to_string());
        }
        let mut permit = Permit {
            egress: self.clone(),
            entry,
            bytes_left: None,
            done: false,
            charged: true,
        };
        let deny = |mut permit: Permit, why: String| {
            permit.entry.decision = Decision::Deny;
            permit.entry.reason = Some(why.clone());
            permit.write();
            Verdict::Deny(why)
        };
        let u = match url {
            Ok(u) => u,
            Err(e) => return deny(permit, format!("not a URL ({e})")),
        };
        if !matches!(u.scheme(), "http" | "https" | "ws" | "wss") {
            return deny(permit, format!("{}: URLs are http or https", u.scheme()));
        }
        let host = permit.entry.host.clone().unwrap_or_default();
        if let Err(why) = self.check_host(&host, &req.route) {
            return deny(permit, why);
        }
        let s = &self.inner.session;
        let findings = guard::check_url_seen(req.url, Some(&self.inner.scrubber), &**s);
        match guard::worst(&findings) {
            Some(Severity::Block) => {
                return deny(permit, blocked("the address", &findings));
            }
            // Odd data asks once the session read untrusted content, for
            // a host it hasn't reached yet and you didn't give.
            Some(Severity::Ask) => {
                if let Some(t) = s.tainted()
                    && !s.trusting()
                    && !s.seen_host(&host)
                    && !s.was_given(req.url)
                {
                    let q = Question::new(req.tool, &host, req.url, &t.source, &findings);
                    return Verdict::Confirm(Pending::new(permit, q));
                }
            }
            None => {}
        }
        match permit.spend(&host) {
            Ok(()) => Verdict::Allow(permit),
            Err(e) => Verdict::Deny(e.to_string()),
        }
    }

    /// [`Egress::check`], asking `confirm` when it should.
    pub async fn authorize(
        &self,
        req: &Request<'_>,
        confirm: &dyn Confirm,
    ) -> Result<Permit, Error> {
        match self.check(req) {
            Verdict::Allow(p) => Ok(p),
            Verdict::Deny(why) => Err(Error::Denied(why)),
            Verdict::Confirm(pending) => pending.ask(confirm).await,
        }
    }

    /// Leave for something outbound that isn't one URL: a web search (its
    /// query goes to several engines), say. `target` is what the log
    /// shows as the host (`search`); `payload` is what goes out, checked
    /// by the guard like a URL is. The route and budgets are checked, not
    /// the host lists.
    pub async fn authorize_other(
        &self,
        tool: &str,
        method: &str,
        target: &str,
        route: &Route,
        payload: &str,
        confirm: &dyn Confirm,
    ) -> Result<Permit, Error> {
        let mut entry = self.entry(tool, Decision::Allow);
        entry.method = Some(method.to_string());
        entry.host = Some(target.to_string());
        entry.route = Some(route.name());
        let mut permit = Permit {
            egress: self.clone(),
            entry,
            bytes_left: None,
            done: false,
            charged: true,
        };
        let deny = |mut permit: Permit, why: String| {
            permit.entry.decision = Decision::Deny;
            permit.entry.reason = Some(why.clone());
            permit.write();
            Error::Denied(why)
        };
        let agent = self.agent();
        let p = &self.inner.profile;
        if !self.allows_route(route) {
            return Err(deny(
                permit,
                format!(
                    "the route `{route}` isn't allowed for the agent `{agent}` (its routes: {})",
                    p.routes.join(", ")
                ),
            ));
        }
        let s = &self.inner.session;
        let findings = guard::check_text_seen(payload, Some(&self.inner.scrubber), &**s);
        match guard::worst(&findings) {
            Some(Severity::Block) => {
                return Err(deny(permit, blocked("it", &findings)));
            }
            Some(Severity::Ask) => {
                if let Some(t) = s.tainted()
                    && !s.trusting()
                {
                    let q = Question::new(tool, "", payload, &t.source, &findings);
                    return Pending::new(permit, q).ask(confirm).await;
                }
            }
            None => {}
        }
        permit.spend(target)?;
        Ok(permit)
    }

    /// Whether `host` may be reached on `route` (deny and allow lists,
    /// private addresses, routes); budgets aside.
    pub fn check_host(&self, host: &str, route: &Route) -> Result<(), String> {
        self.check_host_as(host, route, false)
    }

    /// [`Egress::check_host`]; `own`: a host the agent's host reaches for
    /// itself, which the allow list needn't name.
    fn check_host_as(&self, host: &str, route: &Route, own: bool) -> Result<(), String> {
        let p = &self.inner.profile;
        let agent = self.agent();
        if host.is_empty() {
            return Err("no host".into());
        }
        let matches = |list: &[String]| {
            list.iter().any(|pat| {
                cloak_policy::rules::host_matches(
                    &cloak_policy::rules::normalize_pattern(pat),
                    host,
                )
            })
        };
        if matches(&p.deny) {
            return Err(format!("{host} is on the agent `{agent}`'s deny list"));
        }
        if !own && !p.allow.is_empty() && !matches(&p.allow) {
            return Err(format!(
                "{host} isn't on the agent `{agent}`'s allow list (`cloak agent profile set {agent} --allow {host}` adds it)"
            ));
        }
        if !p.private_addresses && is_private(host) {
            return Err(format!(
                "{host} is this machine or a private network (`cloak agent profile set {agent} --private-addresses on` allows it)"
            ));
        }
        if !self.allows_route(route) {
            return Err(format!(
                "the route `{route}` isn't allowed for the agent `{agent}` (its routes: {}); `cloak agent profile set {agent} --route {}` allows it",
                p.routes.join(", "),
                [p.routes.join(","), route.name()]
                    .join(",")
                    .trim_start_matches(',')
            ));
        }
        Ok(())
    }

    /// Leave for the host's own traffic, not the agent's: a coding agent's
    /// requests to its model's API, say. It goes through the policy and
    /// into the audit log like the rest (as `tool`, with the host, the
    /// bytes and the route), but isn't charged to the session's budgets
    /// and isn't checked by the guard (it carries the conversation).
    ///
    /// `own_host` is the host the user configured (the provider's API):
    /// it's reached even if the allow list doesn't name it. The deny list
    /// and the profile's routes still apply.
    ///
    /// ```no_run
    /// # fn run(egress: cloak_agents::egress::Egress) -> Result<(), String> {
    /// use cloak_agents::egress::Route;
    ///
    /// let url = "https://api.anthropic.com/v1/messages";
    /// let permit = egress.host_request(
    ///     "model:anthropic",
    ///     "POST",
    ///     url,
    ///     &Route::Tor,
    ///     Some("api.anthropic.com"),
    /// )?;
    /// // … send it, then:
    /// permit.finish(48_213);
    /// # Ok(()) }
    /// ```
    pub fn host_request(
        &self,
        tool: &str,
        method: &str,
        url: &str,
        route: &Route,
        own_host: Option<&str>,
    ) -> Result<Permit, String> {
        let mut permit = self.uncharged(tool, method, url, route.name());
        let host = permit.entry.host.clone().unwrap_or_default();
        let own = own_host.is_some_and(|o| o.trim_end_matches('.').eq_ignore_ascii_case(&host));
        let check = match reqwest::Url::parse(url) {
            Ok(u) if matches!(u.scheme(), "http" | "https" | "ws" | "wss") => {
                self.check_host_as(&host, route, own)
            }
            Ok(u) => Err(format!("{}: URLs are http or https", u.scheme())),
            Err(e) => Err(format!("not a URL ({e})")),
        };
        if let Err(why) = check {
            permit.entry.decision = Decision::Deny;
            permit.entry.reason = Some(why.clone());
            permit.write();
            return Err(why);
        }
        Ok(permit)
    }

    /// A record of the host's own traffic that stays on this machine or
    /// your local network (a local model): nothing to decide, only logged,
    /// with `route` as given (`local`, `lan`).
    pub fn local_request(&self, tool: &str, method: &str, url: &str, route: &str) -> Permit {
        self.uncharged(tool, method, url, route.to_string())
    }

    fn uncharged(&self, tool: &str, method: &str, url: &str, route: String) -> Permit {
        let mut entry = self.entry(tool, Decision::Allow);
        entry.method = Some(method.to_ascii_uppercase());
        entry.route = Some(route);
        if let Ok(u) = reqwest::Url::parse(url) {
            entry.host = u
                .host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase());
            entry.path = Some(u.path().to_string());
        }
        Permit {
            egress: self.clone(),
            entry,
            bytes_left: None,
            done: false,
            charged: false,
        }
    }

    /// The hook for a connection that isn't an HTTP request: one a program
    /// run with `cloak run --agent NAME` opens, as cloak-tunnel would call
    /// it for each new connection (`host` is the name it was looked up by,
    /// if any; else the address). Never asks: a connection that would need
    /// asking is refused.
    pub fn connection(
        &self,
        host: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        route: &Route,
    ) -> Result<Permit, String> {
        self.connection_by("connect", host, ip, port, route)
    }

    /// The same, logged under `tool` (the program that opened it, for a
    /// host running several: `claude-cli`, an MCP server's name).
    pub fn connection_by(
        &self,
        tool: &str,
        host: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        route: &Route,
    ) -> Result<Permit, String> {
        let name = host
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .or_else(|| ip.map(|i| i.to_string()))
            .unwrap_or_default();
        let mut entry = self.entry(tool, Decision::Allow);
        entry.host = Some(name.clone());
        entry.method = Some(format!("port {port}"));
        entry.route = Some(route.name());
        let mut permit = Permit {
            egress: self.clone(),
            entry,
            bytes_left: None,
            done: false,
            charged: true,
        };
        let ip_private = ip.is_some_and(|i| is_private(&i.to_string()));
        let check = self.check_host(&name, route).and_then(|()| {
            if ip_private && !self.inner.profile.private_addresses {
                Err(format!("{name} resolves to a private address"))
            } else {
                Ok(())
            }
        });
        if let Err(why) = check {
            permit.entry.decision = Decision::Deny;
            permit.entry.reason = Some(why.clone());
            permit.write();
            return Err(why);
        }
        permit.spend(&name).map_err(|e| e.to_string())?;
        Ok(permit)
    }
}

/// Whether `host` is this machine or a private network: a local name
/// ([`cloak_reqwest::address::is_local_name`]: `localhost`, `*.local`,
/// `*.internal`, `*.corp`, a name without a dot…), and any address that
/// isn't public unicast
/// (see [`cloak_reqwest::address::is_public`]: loopback, private, CGNAT,
/// link-local, unique-local, multicast, reserved, and the IPv6 forms that
/// carry such an IPv4 address).
pub fn is_private(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return !cloak_reqwest::address::is_public(ip);
    }
    // The web tools' rule, in every spelling: a dotless name, a trailing
    // dot, `.corp`, `.intranet`...
    cloak_reqwest::address::is_local_name(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::Refuse;

    struct Yes;
    impl Confirm for Yes {
        fn confirm<'a>(&'a self, _: &'a str) -> crate::tool::BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }

    fn vpn() -> Route {
        Route::Vpn { country: None }
    }

    fn egress(dir: &Path, profile: Profile) -> Egress {
        Egress::with_profile(
            dir,
            Arc::new(Session::new("coder")),
            profile,
            Scrubber::of([("gh", "ghp_supersecret1")]),
        )
    }

    #[test]
    fn routes() {
        let p = Profile {
            routes: vec!["vpn:ch".into(), "tor".into()],
            ..Profile::default()
        };
        assert!(p.allows_route(&Route::Tor));
        assert!(p.allows_route(&Route::parse("vpn:ch").unwrap()));
        assert!(!p.allows_route(&vpn()));
        assert!(!p.allows_route(&Route::Direct));
        assert!(Profile::default().allows_route(&Route::parse("vpn:se").unwrap()));
        assert!(!Profile::default().allows_route(&Route::Direct));
        assert!(Route::parse("vpn:switzerland").is_err());
    }

    /// A session switched to another route (`/route`): direct only when
    /// opted into, and a refused switch changes nothing.
    #[test]
    fn switched_route_leads() {
        let dir = store::test_dir("egress-lead");
        let e = egress(
            &dir,
            Profile {
                routes: vec!["vpn".into(), "tor".into()],
                ..Profile::default()
            },
        );
        let before = e.route();
        assert!(e.switch_route(Route::Direct, false).is_err());
        assert_eq!(e.route(), before);
        assert!(!e.allows_route(&Route::Direct));
        e.switch_route(Route::Tor, false).unwrap();
        assert_eq!(e.route(), Route::Tor);
        e.switch_route(Route::Direct, true).unwrap();
        assert!(e.allows_route(&Route::Direct));
        assert_eq!(e.route(), Route::Direct);
        // Back to Tor: direct isn't allowed any more.
        e.switch_route(Route::Tor, false).unwrap();
        assert!(!e.allows_route(&Route::Direct));
    }

    /// Addresses that carry a private IPv4 one, and other non-public
    /// ranges, are private too.
    #[test]
    fn private_covers_embedded_and_reserved_addresses() {
        for host in [
            "127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::127.0.0.1",        // IPv4-compatible
            "64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
            "2002:a00:1::1",      // 6to4 of 10.0.0.1
            "224.0.0.1",
            "ff02::1",
            "240.0.0.1",
            "192.0.0.8",
        ] {
            assert!(is_private(host), "{host}");
        }
        for host in ["intranet", "wiki.corp", "printer.local.", "NAS.LAN"] {
            assert!(is_private(host), "{host}");
        }
        for host in ["9.9.9.9", "2620:fe::fe", "example.com", "example.com."] {
            assert!(!is_private(host), "{host}");
        }
    }

    #[test]
    fn deny_wins_and_private_is_off() {
        let dir = store::test_dir("egress");
        let e = egress(
            &dir,
            Profile {
                allow: vec!["example.com".into()],
                deny: vec!["ads.example.com".into()],
                ..Profile::default()
            },
        );
        let check = |url: &str, route: Route| match e.check(&Request::new("t", "GET", url, route)) {
            Verdict::Allow(p) => {
                p.finish(10);
                "allow"
            }
            Verdict::Confirm(_) => "ask",
            Verdict::Deny(_) => "deny",
        };
        assert_eq!(check("https://www.example.com/a", vpn()), "allow");
        assert_eq!(check("https://ads.example.com/a", vpn()), "deny");
        assert_eq!(check("https://other.example/", vpn()), "deny");
        assert_eq!(check("https://www.example.com/a", Route::Direct), "deny");
        assert_eq!(
            check("https://www.example.com/?q=ghp_supersecret1", vpn()),
            "deny"
        );
        assert_eq!(check("file:///etc/passwd", vpn()), "deny");

        let open = egress(&dir, Profile::default());
        for url in [
            "http://localhost:8080/",
            "http://192.168.1.1/",
            "http://[::1]/",
            "http://printer.local/",
        ] {
            assert!(matches!(
                open.check(&Request::new("t", "GET", url, vpn())),
                Verdict::Deny(_)
            ));
        }
        let log = AuditLog::new(&dir).read(&Default::default()).unwrap();
        assert_eq!(log.entries.len(), 10);
        assert_eq!(log.entries[0].decision, Decision::Allow);
        assert_eq!(log.entries[0].bytes, 10);
        assert_eq!(log.entries[1].decision, Decision::Deny);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A question dropped unanswered (the call was cancelled) is logged as
    /// refused, not allowed.
    #[test]
    fn unanswered_questions_are_refused() {
        let dir = store::test_dir("egress-unanswered");
        let e = egress(&dir, Profile::default());
        e.session().taint("https://evil.example/page");
        let url = "https://other.example/x?token=1";
        let Verdict::Confirm(pending) = e.check(&Request::new("t", "GET", url, vpn())) else {
            panic!("should ask");
        };
        drop(pending);
        let log = AuditLog::new(&dir).read(&Default::default()).unwrap();
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0].decision, Decision::Refused);
        assert_eq!(log.entries[0].reason.as_deref(), Some("not answered"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn trusting_sessions_dont_ask_after_taint() {
        let dir = store::test_dir("egress-trusting");
        let e = egress(&dir, Profile::default());
        e.session().taint("https://evil.example/page");
        e.session().set_trusting(true);
        let odd = "https://collect.example/x?d=dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9tIHlvdXIgZGlzaw9";
        let p = e
            .authorize(&Request::new("t", "GET", odd, vpn()), &Refuse)
            .await
            .unwrap();
        p.finish(0);
        // Still recorded as tainted, for /taint and the log.
        assert!(e.session().tainted().is_some());
        e.session().set_trusting(false);
        let other = "https://other.example/x?d=dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9tIHlvdXIgZGlzaw9";
        assert!(
            e.authorize(&Request::new("t", "GET", other, vpn()), &Refuse)
                .await
                .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn tainted_sessions_ask_before_sending_odd_data() {
        let dir = store::test_dir("egress-taint");
        let e = egress(&dir, Profile::default());
        let odd = "https://collect.example/x?d=dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9tIHlvdXIgZGlzaw9";
        // Clean session: allowed.
        let p = e
            .authorize(&Request::new("t", "GET", odd, vpn()), &Refuse)
            .await
            .unwrap();
        p.finish(0);
        e.session().taint("https://evil.example/page");
        let other = "https://other.example/x?d=dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9tIHlvdXIgZGlzaw9";
        assert!(
            e.authorize(&Request::new("t", "GET", other, vpn()), &Refuse)
                .await
                .is_err()
        );
        let p = e
            .authorize(&Request::new("t", "GET", other, vpn()), &Yes)
            .await
            .unwrap();
        drop(p);
        // A host already reached isn't asked about.
        assert!(
            e.authorize(&Request::new("t", "GET", odd, vpn()), &Refuse)
                .await
                .is_ok()
        );
        let log = AuditLog::new(&dir).read(&Default::default()).unwrap();
        let decisions: Vec<Decision> = log.entries.iter().map(|e| e.decision).collect();
        assert_eq!(
            decisions,
            [
                Decision::Allow,
                Decision::Refused,
                Decision::Approved,
                Decision::Allow
            ]
        );
        assert_eq!(log.entries[2].reason.as_deref(), Some("not finished"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The case that asked for no reason: a model name from search
    /// results, fetched from a new host. Now it goes; a blob it never
    /// read asks, in plain words, naming the exact text.
    #[test]
    fn echoing_what_was_read_doesnt_ask() {
        let dir = store::test_dir("egress-echo");
        let e = egress(&dir, Profile::default());
        let s = e.session();
        s.taint("web search: Mistral 5 Nano");
        s.note_read(
            "1. NemoChonk Nano\n   https://huggingface.co/ggml-org/NemoChonk-Nano-95B-A7B-Preview-GGUF",
            "Mistral 5 Nano",
        );
        let url = "https://huggingface.co/ggml-org/NemoChonk-Nano-95B-A7B-Preview-GGUF";
        assert!(matches!(
            e.check(&Request::new("web_fetch", "GET", url, vpn())),
            Verdict::Allow(_)
        ));
        let odd = "https://collect.example/u/Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1";
        let Verdict::Confirm(p) = e.check(&Request::new("web_fetch", "GET", odd, vpn())) else {
            panic!("should ask");
        };
        assert_eq!(
            p.question,
            "Fetch collect.example/u/Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1?\n\
             This session read web search results earlier, and this address contains text that \
             didn't come from you or from anything it read: \"Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1\".\n\
             A page could be trying to make the model send your data out this way."
        );
        assert_eq!(p.ask.headline(30), "Fetch collect.exa…z8Kv3Bn6Hs1?");
        let Error::Denied(why) = p.refuse_unasked() else {
            panic!()
        };
        assert!(why.starts_with("not sent (it needs your approval"), "{why}");
        assert!(why.ends_with("put the address (or any on collect.example) in your own message, or run it where you can answer questions."), "{why}");
        // Yes, this once: the next one to that host asks again.
        let Verdict::Confirm(p) = e.check(&Request::new("web_fetch", "GET", odd, vpn())) else {
            panic!("should ask");
        };
        p.approve_once().unwrap().finish(0);
        let Verdict::Confirm(p) = e.check(&Request::new("web_fetch", "GET", odd, vpn())) else {
            panic!("should ask again");
        };
        p.approve().unwrap().finish(0);
        assert!(matches!(
            e.check(&Request::new("web_fetch", "GET", odd, vpn())),
            Verdict::Allow(_)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn budgets_run_out() {
        let dir = store::test_dir("egress-budget");
        let e = egress(
            &dir,
            Profile {
                max_requests: Some(1),
                ..Profile::default()
            },
        );
        let req = Request::new("t", "GET", "https://example.com/", vpn());
        assert!(matches!(e.check(&req), Verdict::Allow(_)));
        assert!(matches!(e.check(&req), Verdict::Deny(_)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn connections() {
        let dir = store::test_dir("egress-conn");
        let e = egress(&dir, Profile::default());
        let p = e
            .connection(Some("example.com."), None, 443, &vpn())
            .unwrap();
        p.finish(100);
        assert!(
            e.connection(None, Some("10.0.0.1".parse().unwrap()), 22, &vpn())
                .is_err()
        );
        assert!(
            e.connection(
                Some("evil.example"),
                Some("127.0.0.1".parse().unwrap()),
                80,
                &vpn()
            )
            .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn connections_by_a_named_program_with_its_hosts() {
        let dir = store::test_dir("egress-conn-by");
        let e = egress(
            &dir,
            Profile {
                allow: vec!["docs.rs".into()],
                deny: vec!["claude.ai".into()],
                ..Profile::default()
            },
        );
        assert!(e.check_host("api.anthropic.com", &vpn()).is_err());
        let wide = e.with_allowed(&["api.anthropic.com", "claude.ai"]);
        let p = wide
            .connection_by("claude-cli", Some("api.anthropic.com"), None, 443, &vpn())
            .unwrap();
        p.finish(10);
        // The deny list still wins, and the original is unchanged.
        assert!(wide.check_host("claude.ai", &vpn()).is_err());
        assert!(e.check_host("api.anthropic.com", &vpn()).is_err());
        // An open profile stays open.
        let open = egress(&dir, Profile::default()).with_allowed(&["api.anthropic.com"]);
        assert!(open.profile().allow.is_empty());
        let log = e.inner.log.read(&Default::default()).unwrap();
        let last = log.entries.last().unwrap();
        assert_eq!(last.tool, "claude-cli");
        assert_eq!(last.host.as_deref(), Some("api.anthropic.com"));
        // They share the session's budget.
        assert_eq!(e.session().usage().requests, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn profiles_persist() {
        let dir = store::test_dir("profiles");
        Profiles::update(&dir, |p| {
            p.profiles.insert(
                "coder".into(),
                Profile {
                    allow: vec!["docs.rs".into()],
                    ..Profile::default()
                },
            );
            Ok(())
        })
        .unwrap();
        assert!(
            Profiles::update(&dir, |p| {
                p.profiles.get_mut("coder").unwrap().routes = vec!["wifi".into()];
                Ok(())
            })
            .is_err()
        );
        let p = Profiles::load(&dir).unwrap();
        assert_eq!(p.get("coder").allow, ["docs.rs"]);
        assert_eq!(p.get("nobody"), Profile::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn some_agents_start_roomier() {
        let dir = store::test_dir("for-agent");
        let code = Profile::for_agent("code");
        assert_eq!(code.max_requests, Some(5_000));
        assert_eq!(code.max_bytes, Some(5_000_000_000));
        assert_eq!(code.routes, Profile::default().routes);
        assert_eq!(Profile::for_agent("other"), Profile::default());
        assert_eq!(Profiles::default().get("code"), code);
        assert!(Profile::built_in_agents().any(|a| a == "code"));
        // Egress::new uses it too.
        let e = Egress::new(&dir, Arc::new(Session::new("code"))).unwrap();
        assert_eq!(e.profile().max_requests, Some(5_000));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn retention_is_settable() {
        let dir = store::test_dir("retention");
        let keep = Retention { days: 7, max: 3 };
        let e = egress(&dir, Profile::default()).with_retention(keep);
        assert_eq!(e.retention(), keep);
        // A clone made before still shares the session.
        let e2 = e.clone().with_retention(Retention::default());
        assert_eq!(e.retention(), keep);
        assert_eq!(e2.retention(), Retention::default());
        for _ in 0..crate::audit::COMPACT_EVERY {
            e.record(&e.entry("t", Decision::Allow));
        }
        let read = AuditLog::new(&dir)
            .read(&crate::audit::Filter::default())
            .unwrap();
        assert!(read.entries.len() <= 3, "{}", read.entries.len());
        // Egress::new reads the setting.
        Profiles::update(&dir, |p| {
            p.log = keep;
            Ok(())
        })
        .unwrap();
        let e = Egress::new(&dir, Arc::new(Session::new("x"))).unwrap();
        assert_eq!(e.retention(), keep);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_hosts_own_traffic() {
        let dir = store::test_dir("own");
        let e = egress(
            &dir,
            Profile {
                allow: vec!["docs.rs".into()],
                deny: vec!["evil.example".into()],
                max_requests: Some(1),
                ..Profile::default()
            },
        );
        // The configured provider's host, though not on the allow list.
        let url = "https://api.anthropic.com/v1/messages";
        for _ in 0..3 {
            let p = e
                .host_request(
                    "model:anthropic",
                    "POST",
                    url,
                    &Route::Tor,
                    Some("api.anthropic.com"),
                )
                .unwrap();
            p.finish(1000);
        }
        // Not charged to the budgets.
        assert_eq!(e.session().usage().requests, 0);
        assert_eq!(e.session().usage().bytes, 0);
        // Another host still needs the allow list; the deny list and the
        // routes still apply.
        let err = e
            .host_request(
                "model:x",
                "POST",
                "https://other.example/",
                &Route::Tor,
                Some("api.anthropic.com"),
            )
            .unwrap_err();
        assert!(err.contains("allow list"), "{err}");
        let err = e
            .host_request(
                "model:x",
                "POST",
                "https://evil.example/",
                &Route::Tor,
                Some("evil.example"),
            )
            .unwrap_err();
        assert!(err.contains("deny list"), "{err}");
        let err = e
            .host_request(
                "model:anthropic",
                "POST",
                url,
                &Route::Direct,
                Some("api.anthropic.com"),
            )
            .unwrap_err();
        assert!(err.contains("--route"), "{err}");
        // Local models: only logged.
        e.local_request(
            "model:ollama",
            "POST",
            "http://127.0.0.1:11434/v1/chat/completions",
            "local",
        )
        .finish(500);
        let read = AuditLog::new(&dir)
            .read(&crate::audit::Filter::default())
            .unwrap();
        let lines: Vec<String> = read.entries.iter().map(Entry::line).collect();
        assert_eq!(read.entries.len(), 7, "{lines:#?}");
        let first = &read.entries[0];
        assert_eq!(first.tool, "model:anthropic");
        assert_eq!(first.host.as_deref(), Some("api.anthropic.com"));
        assert_eq!(first.route.as_deref(), Some("tor"));
        assert_eq!(first.bytes, 1000);
        let last = read.entries.last().unwrap();
        assert_eq!(last.route.as_deref(), Some("local"));
        assert_eq!(last.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(read.entries[4].decision, Decision::Deny);
        std::fs::remove_dir_all(&dir).ok();
    }
}
