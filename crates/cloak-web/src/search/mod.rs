//! Metasearch: several engines read the way a browser would (no API keys),
//! each query on an exit of its own, results merged by reciprocal rank
//! fusion.
//!
//! Politeness: each engine gets one request at a time with a gap between
//! them, and an engine that pushes back (HTTP 429, a challenge page…) is
//! left alone for a while, longer each time, while the others carry the
//! search. Exits are never rotated to get past a block.
//!
//! Stragglers: a search doesn't wait for its slowest engine. Once
//! [`ENOUGH_ENGINES`] engines have answered with results, the rest get
//! [`STRAGGLER_GRACE`] more, and those still going then are left out
//! ("too slow (skipped)"); their requests are dropped, connections
//! included.
//!
//! Privacy: every engine query in every search has its own isolation key
//! (its own VPN server or Tor circuits), so neither the engines nor the
//! exits can link one search to the next, and pages fetched from the
//! results later use keys of their own. No cookies are kept: engines that
//! want a setting in a cookie get it set here, without a round trip.

mod engines;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// tokio's clock: a simulation drives it (see `crate::sim`).
use tokio::time::Instant;

use serde::{Deserialize, Serialize};

use futures_util::StreamExt;

use crate::Exit;
use crate::clean::{canonical_key, strip_tracking};
use crate::error::{Error, Result};
use crate::http::{Http, Limits, Request};

pub use engines::ENGINES;
pub(crate) use engines::{Engine, Hit, Parsed};

/// The constant in reciprocal rank fusion: a result's score from one
/// engine is `weight / (K + rank)`.
pub const RRF_K: f64 = 60.0;

/// Engines that must have answered with results before a search stops
/// waiting for the rest (or all of them, if fewer were asked).
pub const ENOUGH_ENGINES: usize = 2;

/// How long the other engines still get once [`ENOUGH_ENGINES`] have
/// answered; those still going then are reported "too slow (skipped)".
pub const STRAGGLER_GRACE: Duration = Duration::from_secs(2);

/// How far a search has got: see
/// [`Web::search_with_progress`](crate::Web::search_with_progress).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SearchProgress {
    /// Engines asked (not those skipped or resting).
    pub asked: usize,
    /// Engines that have come back so far, with results or not.
    pub answered: usize,
}

/// How recent results must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimeRange {
    /// The last day.
    Day,
    /// The last week.
    Week,
    /// The last month.
    Month,
    /// The last year.
    Year,
}

impl std::str::FromStr for TimeRange {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "day" | "d" => Ok(TimeRange::Day),
            "week" | "w" => Ok(TimeRange::Week),
            "month" | "m" => Ok(TimeRange::Month),
            "year" | "y" => Ok(TimeRange::Year),
            other => Err(format!(
                "unknown time range `{other}`: use day, week, month or year"
            )),
        }
    }
}

/// Safe search, where engines have it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SafeSearch {
    /// No filtering.
    Off,
    /// The engines' usual filtering.
    #[default]
    Moderate,
    /// Strict filtering.
    Strict,
}

impl std::str::FromStr for SafeSearch {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(SafeSearch::Off),
            "moderate" => Ok(SafeSearch::Moderate),
            "strict" => Ok(SafeSearch::Strict),
            other => Err(format!(
                "unknown safe search `{other}`: use off, moderate or strict"
            )),
        }
    }
}

/// Options for [`Web::search`](crate::Web::search). In JSON, missing fields
/// take their defaults (only `query` is needed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchOptions {
    /// What to search for.
    pub query: String,
    /// Results to return at most (default 10).
    pub max_results: usize,
    /// Result pages to read from each engine (default 1, at most 5).
    pub pages: usize,
    /// Which engines to ask (names from [`ENGINES`]); default: all of them.
    pub engines: Option<Vec<String>>,
    /// Only results from this site (`example.com`).
    pub site: Option<String>,
    /// Only recent results; engines that can't filter by date are skipped.
    pub time_range: Option<TimeRange>,
    /// A country to favour (`us`, `de`…).
    pub region: Option<String>,
    /// A language to favour (`en`, `de`…).
    pub language: Option<String>,
    /// Safe search.
    pub safe_search: SafeSearch,
    /// Seconds the whole search may take (default 30).
    pub timeout_secs: Option<u64>,
    /// Search again even if the answer is in the cache.
    pub fresh: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            query: String::new(),
            max_results: 10,
            pages: 1,
            engines: None,
            site: None,
            time_range: None,
            region: None,
            language: None,
            safe_search: SafeSearch::Moderate,
            timeout_secs: None,
            fresh: false,
        }
    }
}

impl SearchOptions {
    /// The defaults, searching for `query`.
    pub fn new(query: impl Into<String>) -> Self {
        SearchOptions {
            query: query.into(),
            ..Default::default()
        }
    }
}

/// One result, merged from every engine that found it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchResult {
    /// The title.
    pub title: String,
    /// The address (tracking parameters removed).
    pub url: String,
    /// The best snippet an engine gave.
    pub snippet: String,
    /// The engines that found it, best-ranked first.
    pub engines: Vec<String>,
    /// Its reciprocal rank fusion score.
    pub score: f64,
    /// A date, when an engine gave one.
    pub published: Option<String>,
}

/// How one engine did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStatus {
    /// It answered with results.
    Ok,
    /// It answered: nothing found.
    NoResults,
    /// It pushed back (a challenge page, too many requests): it is left
    /// alone for a while.
    Blocked,
    /// Still resting after pushing back earlier: not asked.
    BackingOff,
    /// It didn't answer in time.
    Timeout,
    /// It couldn't be reached, or its page couldn't be read.
    Error,
    /// Not asked: it can't do what the options ask (a time range, a
    /// site).
    Skipped,
}

/// How one engine did, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EngineReport {
    /// The engine's name.
    pub engine: String,
    /// How it did.
    pub status: EngineStatus,
    /// Results it gave.
    pub results: usize,
    /// Why, in a few words, when there's something to say: "timed out",
    /// "no connection", "too slow (skipped)", "blocked (a challenge
    /// page), resting 60s", "rate limited, resting 40s", "HTTP 503,
    /// resting 60s"…
    pub detail: Option<String>,
    /// Where its requests left from.
    pub exit: Exit,
}

impl EngineReport {
    /// How it did, in one short phrase: `duckduckgo ok (5)`, `brave:
    /// rate limited, resting 60s`, `mojeek: too slow (skipped)`. The
    /// reason, when there is one, says it; otherwise the status does.
    ///
    /// # Examples
    ///
    /// ```
    /// use cloak_web::{EngineReport, EngineStatus, Exit};
    ///
    /// let mut report = EngineReport {
    ///     engine: "mojeek".into(),
    ///     status: EngineStatus::Timeout,
    ///     results: 0,
    ///     detail: Some("too slow (skipped)".into()),
    ///     exit: Exit::Unknown,
    /// };
    /// assert_eq!(report.summary(), "mojeek: too slow (skipped)");
    /// report.status = EngineStatus::NoResults;
    /// report.detail = None;
    /// assert_eq!(report.summary(), "mojeek no results");
    /// ```
    pub fn summary(&self) -> String {
        let status = serde_json::to_value(self.status)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.replace('_', " ")))
            .unwrap_or_default();
        match (&self.detail, self.status) {
            (None, EngineStatus::Ok) => format!("{} ok ({})", self.engine, self.results),
            (None, _) => format!("{} {status}", self.engine),
            (Some(d), EngineStatus::Ok) => format!("{} ok ({}): {d}", self.engine, self.results),
            (Some(d), _) => format!("{}: {d}", self.engine),
        }
    }
}

/// What a search found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchResults {
    /// Always true: titles and snippets came from the web.
    pub untrusted: bool,
    /// The query.
    pub query: String,
    /// The merged results, best first.
    pub results: Vec<SearchResult>,
    /// How each engine did.
    pub engines: Vec<EngineReport>,
    /// When the search ran (RFC 3339, UTC).
    pub searched_at: String,
}

/// Each engine's pacing and backoff, shared by every search of a
/// [`Web`](crate::Web).
#[derive(Default)]
pub(crate) struct Engines {
    pub states: Mutex<HashMap<&'static str, Arc<EngineState>>>,
    /// Tests: send every engine's requests to `BASE/ENGINE/PATH` instead.
    pub test_base: Option<String>,
}

#[derive(Default)]
pub(crate) struct EngineState {
    /// When the last request went out; held while one is under way, so an
    /// engine gets one request at a time.
    last: tokio::sync::Mutex<Option<Instant>>,
    backoff: Mutex<Backoff>,
}

#[derive(Default, Debug, Clone)]
struct Backoff {
    strikes: u32,
    until: Option<Instant>,
    /// What the last pushback was ("rate limited"…).
    reason: String,
}

/// The first rest after pushback; it doubles with each strike, up to
/// [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(3600);

impl Backoff {
    fn resting(&self, now: Instant) -> Option<Duration> {
        self.until.and_then(|u| u.checked_duration_since(now))
    }

    /// Another pushback, for `reason`: returns how long the engine rests.
    fn strike(&mut self, now: Instant, reason: &str) -> Duration {
        self.strikes += 1;
        let factor = 2u32.saturating_pow(self.strikes.saturating_sub(1).min(16));
        let rest = FIRST_BACKOFF.saturating_mul(factor).min(MAX_BACKOFF);
        self.until = Some(now + rest);
        self.reason = reason.to_string();
        rest
    }

    fn success(&mut self) {
        self.strikes = 0;
        self.until = None;
        self.reason.clear();
    }
}

impl Engines {
    fn state(&self, name: &'static str) -> Arc<EngineState> {
        self.states.lock().unwrap().entry(name).or_default().clone()
    }
}

/// The query engines see: the words, and `site:` when asked.
pub(crate) struct Query<'a> {
    pub text: String,
    pub options: &'a SearchOptions,
}

/// Runs a search; `progress` hears each time an engine comes back.
pub(crate) async fn run(
    http: &Http,
    engines: &Engines,
    options: &SearchOptions,
    progress: Option<&(dyn Fn(SearchProgress) + Send + Sync)>,
) -> Result<SearchResults> {
    let query = options.query.trim();
    if query.is_empty() {
        return Err(Error::Config(
            "nothing to search for: the query is empty".into(),
        ));
    }
    if let Some(wanted) = &options.engines {
        for name in wanted {
            if !ENGINES
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(name.trim()))
            {
                let names: Vec<&str> = ENGINES.iter().map(|e| e.name).collect();
                return Err(Error::Config(format!(
                    "unknown search engine `{name}`: use {}",
                    names.join(", ")
                )));
            }
        }
    }
    let site = options
        .site
        .as_deref()
        .map(|s| {
            s.trim()
                .trim_start_matches("site:")
                .trim_matches('/')
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty());
    let text = match &site {
        Some(site) => format!("{query} site:{site}"),
        None => query.to_string(),
    };
    let q = Query { text, options };
    let timeout = Duration::from_secs(options.timeout_secs.unwrap_or(30));

    let chosen: Vec<&'static Engine> = ENGINES
        .iter()
        .filter(|e| match &options.engines {
            Some(wanted) => wanted.iter().any(|w| w.trim().eq_ignore_ascii_case(e.name)),
            None => e.default,
        })
        .collect();
    let mut reports = Vec::new();
    let mut slots = Vec::new();
    for engine in chosen {
        if options.time_range.is_some() && !engine.time_range {
            reports.push(report(
                engine,
                EngineStatus::Skipped,
                0,
                Some("can't filter by date"),
                Exit::Unknown,
            ));
            continue;
        }
        if let Some(site) = &site
            && let Some(only) = engine.only_site
            && !site.ends_with(only)
        {
            reports.push(report(
                engine,
                EngineStatus::Skipped,
                0,
                Some("only searches its own site"),
                Exit::Unknown,
            ));
            continue;
        }
        let state = engines.state(engine.name);
        let resting = {
            let backoff = state.backoff.lock().unwrap();
            backoff
                .resting(Instant::now())
                .map(|rest| (rest, backoff.reason.clone()))
        };
        if let Some((rest, reason)) = resting {
            let reason = if reason.is_empty() {
                "pushed back".to_string()
            } else {
                reason
            };
            reports.push(report(
                engine,
                EngineStatus::BackingOff,
                0,
                Some(&format!("{reason}, resting {}s", rest.as_secs().max(1))),
                Exit::Unknown,
            ));
            continue;
        }
        slots.push(Slot {
            engine,
            state,
            hits: Mutex::new(Vec::new()),
            exit: Mutex::new(Exit::Unknown),
            done: Mutex::new(None),
        });
    }

    // Every engine at once; once enough have answered with results, the
    // rest get a short grace, and those still going are dropped.
    let started = Instant::now();
    let asked = slots.len();
    let mut pending: futures_util::stream::FuturesUnordered<_> = slots
        .iter()
        .map(|slot| ask(http, slot, &q, timeout, engines.test_base.as_deref()))
        .collect();
    let mut answered = 0;
    let mut with_results = 0;
    let mut cutoff: Option<Instant> = None;
    loop {
        let next = match cutoff {
            Some(at) => match tokio::time::timeout_at(at, pending.next()).await {
                Ok(next) => next,
                Err(_) => break,
            },
            None => pending.next().await,
        };
        let Some((status, results)) = next else {
            break;
        };
        answered += 1;
        if status == EngineStatus::Ok && results > 0 {
            with_results += 1;
        }
        if let Some(progress) = progress {
            progress(SearchProgress { asked, answered });
        }
        if cutoff.is_none() && with_results >= ENOUGH_ENGINES && answered < asked {
            cutoff = Some(Instant::now() + STRAGGLER_GRACE);
        }
    }
    // Dropping the rest cancels their requests (and the connections
    // being made for them).
    drop(pending);

    let mut lists = Vec::new();
    for slot in slots {
        let hits = slot.hits.into_inner().unwrap();
        let exit = slot.exit.into_inner().unwrap();
        let rep = match slot.done.into_inner().unwrap() {
            Some((status, detail)) => {
                report(slot.engine, status, hits.len(), detail.as_deref(), exit)
            }
            None => {
                tracing::debug!(
                    engine = slot.engine.name,
                    ms = started.elapsed().as_millis() as u64,
                    results = hits.len(),
                    "search engine too slow: left out"
                );
                if hits.is_empty() {
                    report(slot.engine, EngineStatus::Timeout, 0, Some(TOO_SLOW), exit)
                } else {
                    report(
                        slot.engine,
                        EngineStatus::Ok,
                        hits.len(),
                        Some("too slow for more pages (skipped)"),
                        exit,
                    )
                }
            }
        };
        reports.push(rep);
        if !hits.is_empty() {
            lists.push((slot.engine, hits));
        }
    }
    // In the engines' own order, however they came back.
    reports.sort_by_key(|r| ENGINES.iter().position(|e| e.name == r.engine));
    let mut results = merge(lists);
    if let Some(site) = &site {
        results.retain(|r| {
            url::Url::parse(&r.url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .is_some_and(|h| h == *site || h.ends_with(&format!(".{site}")))
        });
    }
    results.truncate(options.max_results.max(1));
    let answered = reports
        .iter()
        .any(|r| matches!(r.status, EngineStatus::Ok | EngineStatus::NoResults));
    if !answered {
        return Err(Error::Search(nobody_answered(
            &reports,
            http.network().name(),
        )));
    }
    Ok(SearchResults {
        untrusted: true,
        query: query.to_string(),
        results,
        engines: reports,
        searched_at: crate::now_rfc3339(),
    })
}

/// An engine's reason when it was left out for being slow.
pub const TOO_SLOW: &str = "too slow (skipped)";
/// An engine's reason when its connection couldn't be made.
pub const NO_CONNECTION: &str = "no connection";

/// The error when no engine answered: each engine's reason in a few
/// words, engines with the same reason together, short enough for a line
/// or two. When every engine asked failed to connect, it's the way out
/// that's failing, not the engines, and it says so.
fn nobody_answered(reports: &[EngineReport], network: &str) -> String {
    let asked: Vec<&EngineReport> = reports
        .iter()
        .filter(|r| !matches!(r.status, EngineStatus::Skipped | EngineStatus::BackingOff))
        .collect();
    if !asked.is_empty()
        && asked
            .iter()
            .all(|r| r.detail.as_deref() == Some(NO_CONNECTION))
    {
        return match network {
            "vpn" => "no search engine could be reached: connections through the VPN are \
                      failing; check `cloak doctor`"
                .into(),
            "tor" => "no search engine could be reached: connections over Tor are failing; \
                      check `cloak doctor`"
                .into(),
            _ => "no search engine could be reached: connections are failing; check your \
                  network connection"
                .into(),
        };
    }
    let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
    for r in reports {
        let why = r.detail.clone().unwrap_or_else(|| {
            serde_json::to_value(r.status)
                .ok()
                .and_then(|v| v.as_str().map(|s| s.replace('_', " ")))
                .unwrap_or_default()
        });
        match groups.iter_mut().find(|(w, _)| *w == why) {
            Some((_, names)) => names.push(&r.engine),
            None => groups.push((why, vec![&r.engine])),
        }
    }
    let groups: Vec<String> = groups
        .into_iter()
        .map(|(why, names)| format!("{}: {why}", names.join(", ")))
        .collect();
    format!("no search engine answered ({})", groups.join("; "))
}

/// A failed request's reason, in a few words (the whole error goes to
/// the debug log).
fn short_reason(e: &Error) -> String {
    match e {
        Error::Timeout(_) => "timed out".into(),
        Error::Local(_) => "refused (a local address)".into(),
        Error::Network(m) if m.contains(crate::http::CONNECT_FAILED) => NO_CONNECTION.into(),
        Error::Network(m) if m.contains("local proxy") => NO_CONNECTION.into(),
        Error::Network(m) if m.contains("redirects") => "too many redirects".into(),
        Error::Network(_) => "connection dropped".into(),
        Error::InvalidUrl(_) | Error::Config(_) | Error::Search(_) => "refused".into(),
    }
}

fn report(
    engine: &Engine,
    status: EngineStatus,
    results: usize,
    detail: Option<&str>,
    exit: Exit,
) -> EngineReport {
    EngineReport {
        engine: engine.name.to_string(),
        status,
        results,
        detail: detail.map(str::to_string),
        exit,
    }
}

/// One engine's part in a search: what it found so far (kept when the
/// search stops waiting for it), and how it ended, once it has.
struct Slot {
    engine: &'static Engine,
    state: Arc<EngineState>,
    hits: Mutex<Vec<Hit>>,
    exit: Mutex<Exit>,
    done: Mutex<Option<(EngineStatus, Option<String>)>>,
}

/// Asks one engine for its result pages, paced, under its own isolation
/// key; its results go into `slot` page by page. Returns its status and
/// how many results it gave.
async fn ask(
    http: &Http,
    slot: &Slot,
    query: &Query<'_>,
    timeout: Duration,
    test_base: Option<&str>,
) -> (EngineStatus, usize) {
    let (engine, state) = (slot.engine, &slot.state);
    let isolation = crate::isolation_key(&format!("search:{}", engine.name));
    let mut next: Option<Request> = None;
    let pages = query.options.pages.clamp(1, 5);
    let started = Instant::now();
    let deadline = started + timeout;
    let mut outcome: (EngineStatus, Option<String>) = (EngineStatus::NoResults, None);
    let mut pushed_back = false;
    let mut got = 0;
    for page in 0..pages {
        let mut request = match next.take() {
            Some(r) => r,
            None => match (engine.request)(query, page) {
                Some(r) => r,
                None => break,
            },
        };
        if let Some(base) = test_base {
            let local = format!("{base}/{}{}", engine.name, request.url.path());
            if let Ok(mut url) = url::Url::parse(&local) {
                url.set_query(request.url.query());
                request.url = url;
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        // Out of time before asking (still waiting its turn): timed out,
        // unless an earlier page gave results.
        let timed_out = (EngineStatus::Timeout, Some("timed out".to_string()));
        if left.is_zero() {
            if got == 0 {
                outcome = timed_out;
            }
            break;
        }
        // One request at a time per engine, with a gap.
        let waiting = Instant::now();
        let Ok(mut last) = tokio::time::timeout_at(deadline, state.last.lock()).await else {
            if got == 0 {
                outcome = timed_out;
            }
            break;
        };
        if let Some(at) = *last {
            let wait = engine.min_gap.saturating_sub(at.elapsed());
            if wait >= deadline.saturating_duration_since(Instant::now()) {
                if got == 0 {
                    outcome = timed_out;
                }
                break;
            }
            tokio::time::sleep(wait).await;
        }
        let limits = Limits {
            max_body: 4 * 1024 * 1024,
            max_redirects: 3,
            timeout: deadline.saturating_duration_since(Instant::now()),
        };
        let sending = Instant::now();
        // Counted from now too, should the search stop waiting for it.
        *last = Some(sending);
        let sent = http.send(request, &isolation, limits).await;
        *last = Some(Instant::now());
        drop(last);
        tracing::debug!(
            engine = engine.name,
            page,
            paced_ms = (sending - waiting).as_millis() as u64,
            ms = sending.elapsed().as_millis() as u64,
            ok = sent.is_ok(),
            "search engine page"
        );
        let response = match sent {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(engine = engine.name, error = %e, "search engine failed");
                if got == 0 {
                    let status = match e {
                        Error::Timeout(_) => EngineStatus::Timeout,
                        _ => EngineStatus::Error,
                    };
                    outcome = (status, Some(short_reason(&e)));
                }
                break;
            }
        };
        if let Some(e) = response.exit.clone() {
            *slot.exit.lock().unwrap() = e;
        }
        let body = crate::extract::decode(&response.body, &response.content_type(), true);
        let parsed = match response.status {
            429 => Parsed::Blocked(RATE_LIMITED.into()),
            403 | 503 if !engine.parses_errors => {
                Parsed::Blocked(format!("HTTP {}", response.status))
            }
            200 => (engine.parse)(&body, &response.url),
            202 if engine.name == "duckduckgo" => Parsed::Blocked("a challenge page".into()),
            s if engine.parses_errors => match (engine.parse)(&body, &response.url) {
                Parsed::Results(..) | Parsed::NoResults => Parsed::Blocked(format!("HTTP {s}")),
                blocked => blocked,
            },
            s => Parsed::Blocked(format!("HTTP {s}")),
        };
        match parsed {
            Parsed::Results(found, more) => {
                outcome = (EngineStatus::Ok, None);
                got += found.len();
                slot.hits.lock().unwrap().extend(found);
                next = more;
            }
            Parsed::NoResults => {
                if got == 0 {
                    outcome = (EngineStatus::NoResults, None);
                }
                break;
            }
            Parsed::Blocked(why) => {
                pushed_back = true;
                // "rate limited" and "HTTP 503" say it; anything else is
                // a block of some kind.
                let why = if why == RATE_LIMITED || why.starts_with("HTTP ") {
                    why
                } else {
                    format!("blocked ({why})")
                };
                let rest = state.backoff.lock().unwrap().strike(Instant::now(), &why);
                let why = format!("{why}, resting {}s", rest.as_secs());
                if got == 0 {
                    outcome = (EngineStatus::Blocked, Some(why));
                } else {
                    outcome = (
                        EngineStatus::Ok,
                        Some(format!("stopped after pushback: {why}")),
                    );
                }
                break;
            }
        }
    }
    // Results before pushback still count, but the engine rests all the
    // same.
    if matches!(outcome.0, EngineStatus::Ok | EngineStatus::NoResults) && !pushed_back {
        state.backoff.lock().unwrap().success();
    }
    tracing::debug!(
        engine = engine.name,
        ms = started.elapsed().as_millis() as u64,
        status = ?outcome.0,
        results = got,
        "search engine done"
    );
    let status = outcome.0;
    *slot.done.lock().unwrap() = Some(outcome);
    (status, got)
}

const RATE_LIMITED: &str = "rate limited";

/// Merges engines' result lists by reciprocal rank fusion: each engine
/// adds `weight / (RRF_K + rank)` to a result's score; the same page from
/// several engines (by [`canonical_key`]) is one result.
pub(crate) fn merge(lists: Vec<(&Engine, Vec<Hit>)>) -> Vec<SearchResult> {
    let mut lists = lists;
    // Higher-weight engines first: their titles win ties.
    lists.sort_by(|a, b| b.0.weight.total_cmp(&a.0.weight));
    let mut order: Vec<String> = Vec::new();
    let mut merged: HashMap<String, (SearchResult, Vec<f64>)> = HashMap::new();
    for (engine, hits) in lists {
        let mut seen_here = std::collections::HashSet::new();
        for (i, hit) in hits.into_iter().enumerate() {
            let Ok(url) = url::Url::parse(&hit.url) else {
                continue;
            };
            if !matches!(url.scheme(), "http" | "https") {
                continue;
            }
            let url = strip_tracking(url).to_string();
            let key = canonical_key(&url);
            if !seen_here.insert(key.clone()) {
                continue;
            }
            let contribution = engine.weight / (RRF_K + (i + 1) as f64);
            let entry = merged.entry(key.clone()).or_insert_with(|| {
                order.push(key.clone());
                (
                    SearchResult {
                        title: String::new(),
                        url: url.clone(),
                        snippet: String::new(),
                        engines: Vec::new(),
                        score: 0.0,
                        published: None,
                    },
                    Vec::new(),
                )
            });
            let r = &mut entry.0;
            r.score += contribution;
            entry.1.push(contribution);
            r.engines.push(engine.name.to_string());
            if r.title.is_empty() {
                r.title = hit.title;
            }
            if hit.snippet.chars().count() > r.snippet.chars().count() {
                r.snippet = hit.snippet;
            }
            if r.url.starts_with("http:") && url.starts_with("https:") {
                r.url = url;
            }
            if r.published.is_none() {
                r.published = hit.published;
            }
        }
    }
    let mut results: Vec<SearchResult> = order
        .into_iter()
        .filter_map(|k| merged.remove(&k))
        .map(|(mut r, contributions)| {
            // Engines listed best-ranked first.
            let mut pairs: Vec<(String, f64)> = r.engines.drain(..).zip(contributions).collect();
            pairs.sort_by(|a, b| b.1.total_cmp(&a.1));
            r.engines = pairs.into_iter().map(|(e, _)| e).collect();
            if r.title.is_empty() {
                r.title = r.url.clone();
            }
            r
        })
        .collect();
    results.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(b.engines.len().cmp(&a.engines.len()))
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(name: &'static str, weight: f64) -> &'static Engine {
        Box::leak(Box::new(Engine {
            name,
            weight,
            ..engines::ENGINES[0].clone()
        }))
    }

    fn hit(title: &str, url: &str, snippet: &str) -> Hit {
        Hit {
            title: title.into(),
            url: url.into(),
            snippet: snippet.into(),
            published: None,
        }
    }

    #[test]
    fn reciprocal_rank_fusion() {
        let a = engine("a", 1.0);
        let b = engine("b", 1.0);
        let c = engine("c", 0.5);
        let merged = merge(vec![
            (
                a,
                vec![
                    hit("One", "https://one.example/", "short"),
                    hit("Two", "https://two.example/x", ""),
                ],
            ),
            (
                b,
                vec![
                    hit(
                        "Two again",
                        "http://www.two.example/x/?utm_source=b#top",
                        "a longer snippet",
                    ),
                    hit("Three", "https://three.example/", ""),
                ],
            ),
            (c, vec![hit("Two", "https://two.example/x", "")]),
        ]);
        // Two: found by all three; ranks 2, 1 and 1.
        assert_eq!(merged[0].url, "https://two.example/x");
        assert_eq!(merged[0].engines, vec!["b", "a", "c"]);
        let expected = 1.0 / 62.0 + 1.0 / 61.0 + 0.5 / 61.0;
        assert!((merged[0].score - expected).abs() < 1e-12);
        assert_eq!(merged[0].title, "Two");
        assert_eq!(merged[0].snippet, "a longer snippet");
        assert_eq!(merged[1].url, "https://one.example/");
        assert_eq!(merged[2].url, "https://three.example/");
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn same_engine_duplicates_count_once() {
        let a = engine("a", 1.0);
        let merged = merge(vec![(
            a,
            vec![
                hit("X", "https://x.example/", ""),
                hit("X", "https://x.example/#again", ""),
                hit("bad", "javascript:alert(1)", ""),
            ],
        )]);
        assert_eq!(merged.len(), 1);
        assert!((merged[0].score - 1.0 / 61.0).abs() < 1e-12);
    }

    #[test]
    fn backoff_doubles_and_resets() {
        let now = Instant::now();
        let mut b = Backoff::default();
        assert!(b.resting(now).is_none());
        assert_eq!(b.strike(now, "rate limited"), FIRST_BACKOFF);
        assert_eq!(b.resting(now), Some(FIRST_BACKOFF));
        b.strike(now, "rate limited");
        assert_eq!(b.resting(now), Some(FIRST_BACKOFF * 2));
        for _ in 0..20 {
            b.strike(now, "rate limited");
        }
        assert_eq!(b.resting(now), Some(MAX_BACKOFF));
        b.success();
        assert!(b.resting(now).is_none());
    }

    fn failed(name: &str, status: EngineStatus, detail: &str) -> EngineReport {
        EngineReport {
            engine: name.into(),
            status,
            results: 0,
            detail: Some(detail.into()),
            exit: Exit::Unknown,
        }
    }

    #[test]
    fn reasons_are_short() {
        let chain = "https://html.duckduckgo.com/html/?q=x: couldn't connect: error sending \
                     request for url (https://html.duckduckgo.com/html/?q=x): client error \
                     (Connect): socks connect error";
        assert_eq!(short_reason(&Error::Network(chain.into())), "no connection");
        assert_eq!(
            short_reason(&Error::Timeout("https://x/ took longer than 30s".into())),
            "timed out"
        );
        assert_eq!(
            short_reason(&Error::Network("https://x/: connection reset".into())),
            "connection dropped"
        );
    }

    /// Every engine asked failed to connect: the way out is failing, and
    /// the error says what to do; engines resting or skipped don't change
    /// that.
    #[test]
    fn all_connections_failing() {
        let reports = vec![
            failed("duckduckgo", EngineStatus::Error, NO_CONNECTION),
            failed("brave", EngineStatus::Error, NO_CONNECTION),
            failed(
                "mojeek",
                EngineStatus::BackingOff,
                "rate limited, resting 40s",
            ),
            failed("wikipedia", EngineStatus::Skipped, "can't filter by date"),
        ];
        assert_eq!(
            nobody_answered(&reports, "vpn"),
            "no search engine could be reached: connections through the VPN are failing; \
             check `cloak doctor`"
        );
        assert!(nobody_answered(&reports, "tor").contains("over Tor are failing"));
    }

    /// Otherwise each reason once, with the engines that gave it: a line
    /// or two even with every engine listed.
    #[test]
    fn nobody_answered_groups_reasons() {
        let reports = vec![
            failed("duckduckgo", EngineStatus::Error, NO_CONNECTION),
            failed("brave", EngineStatus::Timeout, "timed out"),
            failed(
                "startpage",
                EngineStatus::Blocked,
                "blocked (a challenge page), resting 60s",
            ),
            failed("mojeek", EngineStatus::Timeout, "timed out"),
            failed("marginalia", EngineStatus::Blocked, "HTTP 503, resting 60s"),
            failed(
                "wikipedia",
                EngineStatus::BackingOff,
                "rate limited, resting 40s",
            ),
        ];
        let e = nobody_answered(&reports, "vpn");
        assert_eq!(
            e,
            "no search engine answered (duckduckgo: no connection; brave, mojeek: timed out; \
             startpage: blocked (a challenge page), resting 60s; marginalia: HTTP 503, resting \
             60s; wikipedia: rate limited, resting 40s)"
        );
        // Two lines of a 120-column terminal, with every engine failing
        // a different way.
        assert!(e.len() < 240, "{}", e.len());
    }

    #[test]
    fn options_from_json() {
        let o: SearchOptions =
            serde_json::from_str(r#"{"query":"rust","time_range":"week"}"#).unwrap();
        assert_eq!(o.query, "rust");
        assert_eq!(o.time_range, Some(TimeRange::Week));
        assert_eq!(o.max_results, 10);
    }
}
