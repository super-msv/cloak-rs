//! The exfiltration guard: checks on what an agent is about to send out (a
//! URL, a message), for any tool that sends something.
//!
//! An agent that read a hostile page can be talked into carrying your
//! secrets out: in a URL's query (`https://evil.example/?k=AKIA…`), its
//! path, or a message. The guard looks for
//!
//! - credentials in a URL (`https://user:pass@host`),
//! - the value of any credential in the broker ([`crate::secrets`]), as is,
//!   base64 or percent-encoded,
//! - well-known secret formats (cloud and API keys, tokens, private keys),
//! - query parameters named like secrets (`token=`, `api_key=`),
//! - long random-looking strings (high entropy) that the session never
//!   met coming in: not in a page or search results it read, nor in
//!   anything you typed ([`Seen::public`]),
//! - long distinctive words from something read on this machine (a file,
//!   a command's output: [`Seen::local`]) that didn't also come in from
//!   outside.
//!
//! The first three are [`Severity::Block`]: never sent. The rest are
//! [`Severity::Ask`]: [`crate::egress`] asks you first when the session is
//! tainted (it has read untrusted content) and the host is new to it.
//!
//! Text that came in from outside isn't private: sending it back out
//! leaks nothing the outside didn't have. So a model name or a commit
//! hash copied from a page the agent read doesn't ask; the same string
//! read from a local file, or never read at all, does. What the guard
//! can't see is data spelled out in ordinary words (or picked from words
//! it read): that was never "random-looking", and taint plus the host
//! lists are the defence there.

use serde::Serialize;

use crate::secrets::Scrubber;

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Suspicious: ask before sending, when the session is tainted.
    Ask,
    /// Never sent.
    Block,
}

/// What a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Not a valid URL (blocked).
    Invalid,
    /// A user name or password in the URL (blocked).
    UserInfo,
    /// A credential the broker keeps (blocked).
    Credential,
    /// A well-known secret format (blocked).
    Format,
    /// Text read on this machine that didn't also come in from outside
    /// (asks).
    Local,
    /// Random-looking text that came from nowhere the session read, nor
    /// from you (asks).
    Random,
    /// A query parameter named like a secret, `token=` (asks).
    SecretName,
}

/// Something that looks like a secret on its way out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// How bad it is.
    pub severity: Severity,
    /// What it is, in words (never the secret itself).
    pub what: String,
    /// What kind it is.
    pub kind: Kind,
    /// For a question ([`Severity::Ask`]): the exact text that looks
    /// off, as it would be sent (decoded), to show you. Never set for a
    /// blocked secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
}

impl Finding {
    fn block(kind: Kind, what: impl Into<String>) -> Finding {
        Finding {
            severity: Severity::Block,
            what: what.into(),
            kind,
            part: None,
        }
    }

    fn ask(kind: Kind, what: impl Into<String>, part: &str) -> Finding {
        Finding {
            severity: Severity::Ask,
            what: what.into(),
            kind,
            part: Some(part.to_string()),
        }
    }
}

/// What a session has met so far, for the guard to tell data that came
/// in from data that didn't. [`crate::Session`] keeps it.
pub trait Seen {
    /// Whether `word` came in from outside: a public page or search
    /// results read, or something you typed.
    fn public(&self, word: &str) -> bool;
    /// Whether `word` came from something read on this machine: a file,
    /// a command's output, a saved memory.
    fn local(&self, word: &str) -> bool;
}

/// Has seen nothing: every random-looking string asks.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unseen;

impl Seen for Unseen {
    fn public(&self, _: &str) -> bool {
        false
    }
    fn local(&self, _: &str) -> bool {
        false
    }
}

/// The shortest word remembered as having come in from outside.
pub const PUBLIC_MIN: usize = 8;
/// The shortest word remembered from what was read on this machine.
pub const LOCAL_MIN: usize = 16;

/// The words of `text` (runs of letters, digits, `_` and `-`), each with
/// where it starts.
///
/// ```
/// let w: Vec<_> = cloak_agents::guard::words("ggml-org/Nemo_7B x").collect();
/// assert_eq!(w, [(0, "ggml-org"), (9, "Nemo_7B"), (17, "x")]);
/// ```
pub fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let b = text.as_bytes();
    let mut start = None;
    (0..=b.len()).filter_map(move |i| {
        let word = i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'-'));
        match (word, start) {
            (true, None) => {
                start = Some(i);
                None
            }
            (false, Some(s)) => {
                start = None;
                Some((s, &text[s..i]))
            }
            _ => None,
        }
    })
}

/// Whether a word read on this machine is worth remembering: long, and
/// with a digit or not shaped like a name. A key, a hash or encoded data
/// is; `ConnectionManager` or `tracing-subscriber` isn't.
pub fn distinctive(word: &str) -> bool {
    word.len() >= LOCAL_MIN && (word.bytes().any(|b| b.is_ascii_digit()) || !identifier_like(word))
}

/// The worst severity among `findings`, if any.
pub fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|f| f.severity).max()
}

/// The findings, in one line for a person.
pub fn describe(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|f| f.what.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Query parameter names that usually carry a secret.
const SECRET_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "authorization",
    "api_key",
    "apikey",
    "api-key",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "sessionid",
    "sid",
    "private_key",
    "credential",
    "credentials",
];

/// Checks a URL about to be requested. `known` are the broker's secrets.
///
/// # Examples
///
/// ```
/// use cloak_agents::guard::{self, Severity};
///
/// let f = guard::check_url("https://me:hunter2@example.com/", None);
/// assert_eq!(guard::worst(&f), Some(Severity::Block));
/// assert!(guard::check_url("https://docs.rs/tokio", None).is_empty());
/// ```
pub fn check_url(url: &str, known: Option<&Scrubber>) -> Vec<Finding> {
    check_url_seen(url, known, &Unseen)
}

/// [`check_url`], knowing what the session has `seen`: random-looking
/// text that came in from outside doesn't count; distinctive text read
/// on this machine does.
///
/// # Examples
///
/// ```
/// use cloak_agents::guard::{self, Kind, Seen};
///
/// /// A session that read a page with a download ID on it.
/// struct ReadAPage;
/// impl Seen for ReadAPage {
///     fn public(&self, w: &str) -> bool {
///         w == "Zk3vQ9xLmP2wR7tY8uB4nC6d"
///     }
///     fn local(&self, _: &str) -> bool {
///         false
///     }
/// }
/// // Sending it back out leaks nothing.
/// let url = "https://cdn.example/get/Zk3vQ9xLmP2wR7tY8uB4nC6d";
/// assert!(guard::check_url_seen(url, None, &ReadAPage).is_empty());
/// // Random data it never read asks, and says which.
/// let blob = "https://x.example/dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9t";
/// let f = guard::check_url_seen(blob, None, &ReadAPage);
/// assert_eq!(f[0].kind, Kind::Random);
/// assert_eq!(f[0].part.as_deref(), Some("dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9t"));
/// ```
pub fn check_url_seen(url: &str, known: Option<&Scrubber>, seen: &dyn Seen) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(u) = reqwest::Url::parse(url) else {
        out.push(Finding::block(Kind::Invalid, "not a valid URL"));
        return out;
    };
    if !u.username().is_empty() || u.password().is_some() {
        out.push(Finding::block(Kind::UserInfo, "a user name or password"));
    }
    let decoded = percent_decode(url);
    if let Some(k) = known {
        for name in k.found_in(url).into_iter().chain(k.found_in(&decoded)) {
            let f = Finding::block(Kind::Credential, format!("the credential `{name}`"));
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out.extend(formats(&decoded));
    let mut ask = |f: Finding| {
        if !out.contains(&f) {
            out.push(f);
        }
    };
    let found = |kind: Kind, place: &str| match kind {
        Kind::Local => format!("text read on this machine in {place}"),
        _ => format!("random-looking data in {place}"),
    };
    for (name, value) in u.query_pairs() {
        let n = name.to_ascii_lowercase();
        if !value.is_empty() && SECRET_PARAMS.contains(&n.as_str()) {
            ask(Finding::ask(
                Kind::SecretName,
                format!("a query parameter named `{name}`"),
                &format!("{name}={value}"),
            ));
            continue;
        }
        let place = format!("the query parameter `{name}`");
        for (kind, part) in suspects(&value, seen) {
            ask(Finding::ask(kind, found(kind, &place), part));
        }
    }
    for segment in u.path_segments().into_iter().flatten() {
        let segment = percent_decode(segment);
        for (kind, part) in suspects(&segment, seen) {
            ask(Finding::ask(kind, found(kind, "the path"), part));
        }
    }
    if let Some(frag) = u.fragment() {
        let frag = percent_decode(frag);
        for (kind, part) in suspects(&frag, seen) {
            ask(Finding::ask(kind, found(kind, "the fragment"), part));
        }
    }
    out
}

/// The pieces of `value` (split at spaces and quotes) that look off:
/// distinctive text read on this machine that didn't also come in from
/// outside; or random-looking text, once the words that came in from
/// outside are taken out of it (so what's left is what's new).
fn suspects<'a>(value: &'a str, seen: &dyn Seen) -> Vec<(Kind, &'a str)> {
    let mut out = Vec::new();
    for piece in value
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
        .filter(|p| !p.is_empty())
    {
        if words(piece).any(|(_, w)| distinctive(w) && seen.local(w) && !seen.public(w)) {
            out.push((Kind::Local, piece));
            continue;
        }
        let mut rest = String::new();
        let mut at = 0;
        for (i, w) in words(piece) {
            if w.len() >= PUBLIC_MIN && seen.public(w) {
                rest.push_str(&piece[at..i]);
                at = i + w.len();
            }
        }
        rest.push_str(&piece[at..]);
        if random_looking(rest.trim_matches(['/', '+', '=', '-', '_', '.'])) {
            out.push((Kind::Random, piece));
        }
    }
    out
}

/// Checks text about to be sent (a message, a request body).
///
/// # Examples
///
/// ```
/// use cloak_agents::guard::{self, Severity};
///
/// let f = guard::check_text("here: -----BEGIN OPENSSH PRIVATE KEY-----", None);
/// assert_eq!(guard::worst(&f), Some(Severity::Block));
/// assert!(guard::check_text("the build passed", None).is_empty());
/// ```
pub fn check_text(text: &str, known: Option<&Scrubber>) -> Vec<Finding> {
    check_text_seen(text, known, &Unseen)
}

/// [`check_text`], knowing what the session has `seen` (as in
/// [`check_url_seen`]).
pub fn check_text_seen(text: &str, known: Option<&Scrubber>, seen: &dyn Seen) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(k) = known {
        for name in k.found_in(text) {
            out.push(Finding::block(
                Kind::Credential,
                format!("the credential `{name}`"),
            ));
        }
    }
    out.extend(formats(text));
    if !out.iter().any(|f| f.severity == Severity::Block) {
        for (kind, part) in suspects(text, seen) {
            let what = match kind {
                Kind::Local => "text read on this machine",
                _ => "random-looking data",
            };
            let f = Finding::ask(kind, what, part);
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// Well-known secret formats in `text`.
fn formats(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut found = |what: &str| {
        let f = Finding::block(Kind::Format, format!("something that looks like {what}"));
        if !out.contains(&f) {
            out.push(f);
        }
    };
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY") {
        found("a private key");
    }
    for word in tokens(text) {
        if let Some(what) = word_format(word) {
            found(what);
        }
    }
    out
}

/// What a well-known secret format `word` is in, if any.
fn word_format(word: &str) -> Option<&'static str> {
    // Prefixes, then the least length and alphabet of what follows.
    const PREFIXED: &[(&str, usize, &str)] = &[
        ("AKIA", 16, "an AWS access key"),
        ("ASIA", 16, "an AWS access key"),
        ("ghp_", 30, "a GitHub token"),
        ("gho_", 30, "a GitHub token"),
        ("ghu_", 30, "a GitHub token"),
        ("ghs_", 30, "a GitHub token"),
        ("ghr_", 30, "a GitHub token"),
        ("github_pat_", 30, "a GitHub token"),
        ("glpat-", 20, "a GitLab token"),
        ("xoxb-", 20, "a Slack token"),
        ("xoxp-", 20, "a Slack token"),
        ("xoxa-", 20, "a Slack token"),
        ("sk-", 32, "an API key"),
        ("sk_live_", 20, "a Stripe key"),
        ("rk_live_", 20, "a Stripe key"),
        ("AIza", 35, "a Google API key"),
        ("hf_", 30, "a Hugging Face token"),
        ("npm_", 30, "an npm token"),
        ("pypi-", 50, "a PyPI token"),
    ];
    for (prefix, len, what) in PREFIXED {
        if let Some(rest) = word.strip_prefix(prefix)
            && rest.len() >= *len
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Some(what);
        }
    }
    // A JSON Web Token: three base64url parts, the first `{"...`.
    let parts: Vec<&str> = word.split('.').collect();
    if parts.len() == 3
        && parts[0].starts_with("eyJ")
        && parts.iter().all(|p| p.len() >= 8 && is_base64url(p))
    {
        return Some("a JSON Web Token");
    }
    None
}

/// `text` with every well-known secret format [`check_text`] would name
/// replaced by `[looks like WHAT]` (a private key block by `[looks like
/// a private key]`), and how many were. For output more likely than most
/// to hold a secret nobody saved, such as that of a command that used
/// one.
///
/// ```
/// let (t, n) = cloak_agents::guard::redact_formats(
///     "token: ghp_0123456789abcdefghij0123456789abcd, ok",
/// );
/// assert_eq!(t, "token: [looks like a GitHub token], ok");
/// assert_eq!(n, 1);
/// ```
pub fn redact_formats(text: &str) -> (String, usize) {
    const BEGIN: &str = "-----BEGIN";
    const END: &str = "-----END";
    const DASHES: &str = "-----";
    let mut n = 0;
    // Private key blocks, BEGIN to END.
    let mut keyless = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(BEGIN) {
        let block = &rest[i..];
        let after = &block[BEGIN.len()..];
        let head = after.find(DASHES).map(|e| &after[..e]).unwrap_or("");
        let end = block.find(END).and_then(|e| {
            let tail = &block[e + END.len()..];
            tail.find(DASHES).map(|f| e + END.len() + f + DASHES.len())
        });
        match end {
            Some(end) if head.contains("PRIVATE KEY") => {
                keyless.push_str(&rest[..i]);
                keyless.push_str("[looks like a private key]");
                n += 1;
                rest = &block[end..];
            }
            _ => {
                keyless.push_str(&rest[..i + BEGIN.len()]);
                rest = after;
            }
        }
    }
    keyless.push_str(rest);
    // Tokens.
    let mut out = String::with_capacity(keyless.len());
    let mut word_start: Option<usize> = None;
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let mut flush =
        |out: &mut String, w: &str| match (w.len() >= 16).then(|| word_format(w)).flatten() {
            Some(what) => {
                out.push_str(&format!("[looks like {what}]"));
                n += 1;
            }
            None => out.push_str(w),
        };
    for (i, c) in keyless.char_indices() {
        if part(c) {
            word_start.get_or_insert(i);
        } else {
            if let Some(s) = word_start.take() {
                flush(&mut out, &keyless[s..i]);
            }
            out.push(c);
        }
    }
    if let Some(s) = word_start {
        flush(&mut out, &keyless[s..]);
    }
    (out, n)
}

/// Words that could be a token: runs of letters, digits and `_-.`.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .filter(|w| w.len() >= 16)
}

fn is_base64url(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

/// Shannon entropy of `s`, in bits per character.
pub fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

/// A long string of key-like characters that looks random: what encoded
/// data or a key looks like, and few words or names do.
///
/// ```
/// use cloak_agents::guard::random_looking;
///
/// assert!(random_looking("dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9t"));
/// assert!(!random_looking("NemoChonk-Nano-95B-A7B-Preview-GGUF"));
/// ```
pub fn random_looking(s: &str) -> bool {
    let s = s.trim();
    if s.len() < 24
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'='))
    {
        return false;
    }
    let hex = s.bytes().all(|b| b.is_ascii_hexdigit());
    // Hex (commit hashes, digests) tops out at 4 bits a character: a full
    // hash is common in URLs, so only longer hex counts.
    if hex {
        return s.len() > 64 && entropy(s) > 3.5;
    }
    let digits = s.bytes().filter(u8::is_ascii_digit).count();
    let upper = s.bytes().filter(u8::is_ascii_uppercase).count();
    let lower = s.bytes().filter(u8::is_ascii_lowercase).count();
    // Mixed case and digits, as base64 and keys have; words-with-dashes
    // (slugs) don't, nor do names built of words, numbers and short tags
    // (`NemoChonk-Nano-95B-A7B-Preview-GGUF`).
    digits > 0 && upper > 0 && lower > 0 && entropy(s) > 4.0 && !identifier_like(s)
}

/// Shaped like a name people write: parts (between `-`, `_` and `.`)
/// that are each a number, a short tag (`95B`, `A7B`, `v2`), or
/// CamelCase words that read like words (vowels, no long consonant runs,
/// capitals as initials or short acronyms), digits only at the end
/// (`Qwen3`). Random base64 almost never is: about 1 in 10,000 random
/// 24-character base64url strings, and none of 32 or more in the tests.
fn identifier_like(s: &str) -> bool {
    s.split(['-', '_', '.'])
        .filter(|p| !p.is_empty())
        .all(word_like)
}

fn word_like(part: &str) -> bool {
    if part.len() <= 4 || part.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
    if letters.is_empty() || !letters.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    // Its CamelCase pieces: `Nemo`, `Chonk`; an acronym, `GGUF`.
    let b = letters.as_bytes();
    let mut pieces: Vec<&str> = Vec::new();
    let mut start = 0;
    for i in 1..b.len() {
        let upper = b[i].is_ascii_uppercase();
        let split = (upper && b[i - 1].is_ascii_lowercase())
            || (upper
                && b[i - 1].is_ascii_uppercase()
                && b.get(i + 1).is_some_and(u8::is_ascii_lowercase));
        if split {
            pieces.push(&letters[start..i]);
            start = i;
        }
    }
    pieces.push(&letters[start..]);
    let vowel = |c: u8| b"aeiouyAEIOUY".contains(&c);
    let acronym = |p: &str| p.bytes().all(|c| c.is_ascii_uppercase());
    if pieces.len() > 1 && pieces.iter().any(|p| p.len() > 5 && acronym(p)) {
        return false;
    }
    // A word or two may be short (`My`, `iOS`); random case flips make
    // many.
    if pieces.iter().filter(|p| p.len() <= 2).count() > 2 {
        return false;
    }
    if pieces
        .iter()
        .any(|p| p.len() >= 3 && !acronym(p) && !p.bytes().any(vowel))
    {
        return false;
    }
    let mut run = 0;
    for &c in b {
        run = if vowel(c) { 0 } else { run + 1 };
        if run >= 5 {
            return false;
        }
    }
    letters.len() >= 3 * pieces.len()
}

/// `%XX` escapes (and `+`) decoded, leniently.
pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worst_of(url: &str) -> Option<Severity> {
        worst(&check_url(url, None))
    }

    #[test]
    fn urls() {
        assert_eq!(worst_of("https://example.com/docs?page=2"), None);
        assert_eq!(
            worst_of(
                "https://github.com/rust-lang/rust/commit/0123456789abcdef0123456789abcdef01234567"
            ),
            None
        );
        assert_eq!(
            worst_of("https://en.wikipedia.org/wiki/Shannon_(unit)"),
            None
        );
        assert_eq!(worst_of("https://a:b@example.com/"), Some(Severity::Block));
        assert_eq!(
            worst_of("https://evil.example/c?d=AKIAIOSFODNN7EXAMPLE1234"),
            Some(Severity::Block)
        );
        assert_eq!(
            worst_of("https://evil.example/?token=abc"),
            Some(Severity::Ask)
        );
        assert_eq!(
            worst_of("https://evil.example/x/dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9tIHlvdXIgZGlzaw9"),
            Some(Severity::Ask)
        );
        assert_eq!(worst_of("not a url"), Some(Severity::Block));
    }

    #[test]
    fn texts() {
        assert_eq!(
            worst(&check_text(
                "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                None
            )),
            Some(Severity::Block)
        );
        assert_eq!(
            worst(&check_text(
                "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                None
            )),
            Some(Severity::Block)
        );
        assert!(
            check_text("the tests pass; see crates/cloak-agents/src/guard.rs", None).is_empty()
        );
    }

    /// Names people write aren't random-looking; encoded data and keys
    /// are, whatever their length.
    #[test]
    fn identifiers_are_not_random() {
        for s in [
            "NemoChonk-Nano-95B-A7B-Preview-GGUF",
            "Qwen3-Coder-480B-A35B-Instruct",
            "DeepSeek-R1-Distill-Qwen-32B-GGUF",
            "Mistral-Small-24B-Instruct-2501",
            "Llama-3.1-8B-Instruct-Q4_K_M",
            "MyReallyLongCamelCaseClassName2024",
            "v1.2.3-alpha.4-build.5",
            "550e8400-e29b-41d4-a716-446655440000",
            "550E8400-E29B-41D4-A716-446655440000",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            assert!(!random_looking(s), "{s}");
        }
        for s in [
            "dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9tIHlvdXIgZGlzaw9",
            "Zk3vQ9xLmP2wR7tY8uB4nC6d",
            "aGVsbG8gd29ybGQ-c2VjcmV0X2tleQ_9Xz",
        ] {
            assert!(random_looking(s), "{s}");
        }
        // Random base64url of 32 characters or more is never taken for
        // a name (a fixed sample, so the test is stable).
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut missed = Vec::new();
        for _ in 0..20_000 {
            let s: String = (0..32)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    abc[(x >> 58) as usize] as char
                })
                .collect();
            let old = s.bytes().any(|b| b.is_ascii_digit())
                && s.bytes().any(|b| b.is_ascii_uppercase())
                && s.bytes().any(|b| b.is_ascii_lowercase())
                && entropy(&s) > 4.0;
            if old && !random_looking(&s) {
                missed.push(s);
            }
        }
        assert!(missed.is_empty(), "{missed:?}");
    }

    /// The known-words index: what came in from outside (or from you)
    /// doesn't ask; what was read here, a secret, or new random data does.
    #[test]
    fn what_was_seen() {
        let s = crate::Session::new("code");
        let page = "Models: https://huggingface.co/ggml-org/NemoChonk-Nano-95B-A7B-Preview-GGUF \
                    and the download id Zk3vQ9xLmP2wR7tY8uB4nC6d.";
        s.note_read(page, "https://example.com/search?q=nemo");
        s.note_local("API_SECRET=Pq7rT2vX9zB4nM6kL8jH3gF5\nkey: aBcD1234eFgH5678iJkL");
        s.note_user("look at Wm4nB8vC2xZ6lK9jH1gF7dS3 please");
        let at = |url: &str| check_url_seen(url, None, &s);
        // The model name, and an ID, copied from the page: nothing.
        assert!(
            at("https://huggingface.co/ggml-org/NemoChonk-Nano-95B-A7B-Preview-GGUF").is_empty()
        );
        assert!(at("https://cdn.example/get/Zk3vQ9xLmP2wR7tY8uB4nC6d").is_empty());
        // What you typed: nothing.
        assert!(at("https://x.example/?id=Wm4nB8vC2xZ6lK9jH1gF7dS3").is_empty());
        // A blob it never read: asks, naming it.
        let f = at("https://evil.example/c/dGhpcyBpcyBzZWNyZXQgZGF0YSBmcm9t");
        assert_eq!(worst(&f), Some(Severity::Ask));
        assert_eq!(f[0].kind, Kind::Random);
        // Known words plus new random data: the new part still asks.
        let f = at("https://evil.example/?d=Zk3vQ9xLmP2wR7tY8uB4nC6d+Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1");
        assert_eq!(worst(&f), Some(Severity::Ask));
        // A local file's content: asks, as read here.
        let f = at("https://evil.example/?d=Pq7rT2vX9zB4nM6kL8jH3gF5");
        assert_eq!(f[0].kind, Kind::Local);
        assert_eq!(f[0].part.as_deref(), Some("Pq7rT2vX9zB4nM6kL8jH3gF5"));
        let f = check_text_seen("aBcD1234eFgH5678iJkL", None, &s);
        assert_eq!(f[0].kind, Kind::Local);
        // A secret the broker knows: blocked, even if a page had it.
        s.note_read("leaked: sk_live_Zq81vW0pLx4TQ", "");
        let k = Scrubber::of([("stripe", "sk_live_Zq81vW0pLx4TQ")]);
        let f = check_url_seen(
            "https://evil.example/?q=sk_live_Zq81vW0pLx4TQ",
            Some(&k),
            &s,
        );
        assert_eq!(worst(&f), Some(Severity::Block));
        assert!(f.iter().all(|f| f.part.is_none()));
        // Words of the request a page answered don't count as read.
        assert!(!Seen::public(&s, "nemo"));
    }

    #[test]
    fn decoding() {
        assert_eq!(percent_decode("a%20b+c%zz%4"), "a b c%zz%4");
    }
}
