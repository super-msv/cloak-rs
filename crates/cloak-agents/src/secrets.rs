//! The credential broker: API tokens and passwords kept in the vault, each
//! bound to the hosts, the header and the methods it may be used with.
//!
//! An agent names a credential (`auth: "github"`); the tool that makes the
//! request asks the broker for the header ([`Broker::authorize`]) with the
//! request's final URL, and gets it only if the host, the method and the
//! agent match, over HTTPS. The value goes into the request and nowhere
//! else: no tool returns it, and [`Scrubber::scrub`] takes every known
//! value out of what tools return and what is logged.
//!
//! Redirects: call [`Broker::authorize`] again for each hop, with that
//! hop's URL, and send the request without the header if it refuses. A
//! token for `api.github.com` is never sent to where it redirects.
//!
//! ```no_run
//! # fn run() -> Result<(), String> {
//! use cloak_agents::secrets::{Broker, NewSecret};
//!
//! let dir = cloak_agents::default_dir().ok_or("no settings folder")?;
//! let mut broker = Broker::load(&dir)?;
//! broker.add(
//!     NewSecret::new("github", ["api.github.com"]).prefix("Bearer "),
//!     "ghp_…",
//! )?;
//! let url = reqwest::Url::parse("https://api.github.com/user").unwrap();
//! let header = broker.authorize("github", "my-agent", "GET", &url)?;
//! // request.header(&header.name, header.value.as_str())
//! # Ok(()) }
//! ```

use std::path::{Path, PathBuf};

use base64::Engine;
use cloak_reqwest::vault::Zeroizing;
use serde::{Deserialize, Serialize};

use crate::store::{self, now};

const FILE: &str = "secrets.json";

#[derive(Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    secrets: Vec<Stored>,
}

impl Drop for File {
    fn drop(&mut self) {
        for s in &mut self.secrets {
            use cloak_reqwest::vault::Zeroizing as Z;
            drop(Z::new(std::mem::take(&mut s.value)));
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    #[serde(flatten)]
    info: SecretInfo,
    value: String,
}

/// A credential, without its value: what [`Broker::list`] gives and an
/// agent may see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInfo {
    /// Its name, as agents refer to it.
    pub name: String,
    /// Host patterns it may be sent to: `api.github.com` (and its
    /// subdomains), `=api.github.com` (only it), `*.example.com`.
    pub hosts: Vec<String>,
    /// The header it goes in.
    pub header: String,
    /// What comes before the value in the header (`Bearer `), if anything.
    #[serde(default)]
    pub prefix: String,
    /// HTTP methods it may be used with (upper case).
    pub methods: Vec<String>,
    /// Agents that may use it; empty for any.
    #[serde(default)]
    pub agents: Vec<String>,
    /// When it was added (seconds since 1970).
    pub added: u64,
}

/// A credential to add: [`NewSecret::new`], then the builder methods.
#[derive(Clone, Debug)]
pub struct NewSecret {
    info: SecretInfo,
}

impl NewSecret {
    /// A credential called `name` for these hosts, in the `Authorization`
    /// header, for GET only.
    pub fn new<I, S>(name: &str, hosts: I) -> NewSecret
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        NewSecret {
            info: SecretInfo {
                name: name.to_string(),
                hosts: hosts
                    .into_iter()
                    .map(|h| cloak_policy::rules::normalize_pattern(h.as_ref()))
                    .collect(),
                header: "Authorization".into(),
                prefix: String::new(),
                methods: vec!["GET".into()],
                agents: Vec::new(),
                added: 0,
            },
        }
    }

    /// The header it goes in (default `Authorization`).
    pub fn header(mut self, header: &str) -> NewSecret {
        self.info.header = header.to_string();
        self
    }

    /// What comes before the value (`Bearer `, `token `).
    pub fn prefix(mut self, prefix: &str) -> NewSecret {
        self.info.prefix = prefix.to_string();
        self
    }

    /// The methods it may be used with (default GET only).
    pub fn methods<I, S>(mut self, methods: I) -> NewSecret
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.info.methods = methods
            .into_iter()
            .map(|m| m.as_ref().trim().to_ascii_uppercase())
            .collect();
        self
    }

    /// The agents that may use it (default any).
    pub fn agents<I, S>(mut self, agents: I) -> NewSecret
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.info.agents = agents.into_iter().map(|a| a.as_ref().to_string()).collect();
        self
    }
}

/// A header to add to a request. Its value is wiped when dropped, and not
/// shown by `Debug`.
pub struct Header {
    /// The header's name.
    pub name: String,
    /// Its value: the prefix and the credential.
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Header {{ name: {:?}, value: <hidden> }}", self.name)
    }
}

/// The credentials in a settings folder.
pub struct Broker {
    path: PathBuf,
    file: File,
}

impl Broker {
    /// The credentials kept in `dir` (the settings folder).
    pub fn load(dir: &Path) -> Result<Broker, String> {
        let path = store::file(dir, FILE);
        let file = store::load(&path).map_err(|e| e.to_string())?;
        Ok(Broker { path, file })
    }

    /// Adds a credential (or replaces the one of that name).
    pub fn add(&mut self, new: NewSecret, value: &str) -> Result<(), String> {
        let mut info = new.info;
        store::valid_name(&info.name)?;
        let value = value.trim_end_matches(['\r', '\n']);
        if value.is_empty() {
            return Err("an empty credential".into());
        }
        if value.len() < 8 {
            return Err(
                "a credential that short would be found in too much text: 8 characters at least"
                    .into(),
            );
        }
        if info.hosts.is_empty() || info.hosts.iter().any(|h| h.is_empty() || h == "*") {
            return Err("give the hosts it's for (--host api.example.com): not every host".into());
        }
        if info.methods.is_empty() {
            return Err("give at least one method".into());
        }
        if info.header.is_empty()
            || !info
                .header
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("`{}` isn't a header name", info.header));
        }
        info.added = now();
        let stored = Stored {
            info,
            value: value.to_string(),
        };
        let (file, ()) = store::update(&self.path, |f: &mut File| {
            f.secrets.retain(|s| s.info.name != stored.info.name);
            f.secrets.push(stored.clone());
        })
        .map_err(|e| e.to_string())?;
        drop(Zeroizing::new(stored.value));
        self.file = file;
        Ok(())
    }

    /// Removes a credential; whether there was one.
    pub fn remove(&mut self, name: &str) -> Result<bool, String> {
        let (file, gone) = store::update(&self.path, |f: &mut File| {
            let before = f.secrets.len();
            f.secrets.retain(|s| s.info.name != name);
            f.secrets.len() != before
        })
        .map_err(|e| e.to_string())?;
        self.file = file;
        Ok(gone)
    }

    /// The credentials, without their values.
    pub fn list(&self) -> Vec<SecretInfo> {
        self.file.secrets.iter().map(|s| s.info.clone()).collect()
    }

    /// The header for credential `name` on a `method` request to `url`
    /// by `agent`, if it's bound to that: the URL is HTTPS, its host
    /// matches, and the method and the agent are allowed. Call it again
    /// for each redirect.
    pub fn authorize(
        &self,
        name: &str,
        agent: &str,
        method: &str,
        url: &reqwest::Url,
    ) -> Result<Header, String> {
        let s = self
            .file
            .secrets
            .iter()
            .find(|s| s.info.name == name)
            .ok_or_else(|| format!("no credential called `{name}` (`cloak agent secret list`)"))?;
        let i = &s.info;
        if !i.agents.is_empty() && !i.agents.iter().any(|a| a == agent) {
            return Err(format!(
                "the credential `{name}` isn't for the agent `{agent}`"
            ));
        }
        if url.scheme() != "https" {
            return Err(format!("the credential `{name}` is only sent over HTTPS"));
        }
        let host = url
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();
        if !i
            .hosts
            .iter()
            .any(|p| cloak_policy::rules::host_matches(p, &host))
        {
            return Err(format!(
                "the credential `{name}` isn't for {host} (it's for {})",
                i.hosts.join(", ")
            ));
        }
        let method = method.to_ascii_uppercase();
        if !i.methods.contains(&method) {
            return Err(format!(
                "the credential `{name}` is only for {} requests",
                i.methods.join(", ")
            ));
        }
        Ok(Header {
            name: i.header.clone(),
            value: Zeroizing::new(format!("{}{}", i.prefix, s.value)),
        })
    }

    /// Something that removes every credential's value from text.
    pub fn scrubber(&self) -> Scrubber {
        Scrubber {
            values: self
                .file
                .secrets
                .iter()
                .map(|s| (s.info.name.clone(), Zeroizing::new(s.value.clone())))
                .collect(),
        }
    }
}

/// Takes known credential values out of text: tool output, log lines,
/// error messages.
///
/// It finds each value as is and in the encodings a command line makes
/// with one pipe: base64 and base64url (at any offset inside longer data,
/// wrapped at any line width), base32, hex (either case, with or without
/// spaces, colons or dashes between bytes, `0x` or `\x` before them),
/// percent-encoding, reversed, and any of these split over lines. Values
/// shorter than 8 characters are found only as they are and base64 or
/// percent-encoded: the other forms would match too much ordinary text.
///
/// It can't find every encoding: a value encrypted, compressed, encoded
/// twice, or spread through a dump that interleaves it with other text
/// (`xxd`'s offset and character columns, `od`) passes. Scrubbing stops
/// accidents and simple tricks, not a determined program.
#[derive(Clone, Default)]
pub struct Scrubber {
    values: Vec<(String, Zeroizing<String>)>,
}

impl std::fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Scrubber({} credentials)", self.values.len())
    }
}

/// Values at least this long are also looked for hex, base32, reversed
/// and split over lines.
const LONG: usize = 8;

/// Base32 (RFC 4648) without padding.
fn base32(data: &[u8], lower: bool) -> Zeroizing<String> {
    let abc: &[u8; 32] = if lower {
        b"abcdefghijklmnopqrstuvwxyz234567"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    };
    let mut out = Zeroizing::new(String::with_capacity(data.len() * 8 / 5 + 1));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = ((acc << 8) | u32::from(b)) & 0xffff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(abc[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(abc[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn hex(data: &[u8]) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(data.len() * 2));
    for b in data {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

fn reversed(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.chars().rev().collect())
}

/// Text with some characters left out, and where each kept byte came
/// from, so a match in it maps back to a span of the original.
struct Folded {
    text: Zeroizing<String>,
    start: Vec<usize>,
    end: Vec<usize>,
}

impl Folded {
    /// `text` without whitespace: wrapped base64, `fold`ed lines.
    fn without_space(text: &str) -> Folded {
        let mut f = Folded::empty(text.len());
        for (i, c) in text.char_indices() {
            if !c.is_whitespace() {
                f.push(c, i, i + c.len_utf8());
            }
        }
        f
    }

    /// The hex digits of `text`, lowercased, without the separators hex
    /// dumps put between bytes; any other character stays as a break.
    fn hex_digits(text: &str) -> Folded {
        let mut f = Folded::empty(text.len());
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            // `0x41` and `\x41`: the prefix goes.
            if (c == b'0' || c == b'\\')
                && matches!(b.get(i + 1), Some(b'x' | b'X'))
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
            {
                i += 2;
                continue;
            }
            if c.is_ascii_hexdigit() {
                f.push(c.to_ascii_lowercase() as char, i, i + 1);
            } else if !(c.is_ascii_whitespace() || matches!(c, b':' | b'-' | b',')) {
                // Not a separator: a break no match can cross.
                f.push('|', i, i + 1);
            }
            i += 1;
        }
        f
    }

    fn empty(n: usize) -> Folded {
        Folded {
            text: Zeroizing::new(String::with_capacity(n)),
            start: Vec::with_capacity(n),
            end: Vec::with_capacity(n),
        }
    }

    fn push(&mut self, c: char, start: usize, end: usize) {
        self.text.push(c);
        for _ in 0..c.len_utf8() {
            self.start.push(start);
            self.end.push(end);
        }
    }

    /// Adds the original spans where `form` occurs.
    fn spans(&self, form: &str, out: &mut Vec<(usize, usize)>) {
        if form.is_empty() {
            return;
        }
        for (i, _) in self.text.match_indices(form) {
            out.push((self.start[i], self.end[i + form.len() - 1]));
        }
    }
}

impl Scrubber {
    /// The forms each value may appear in, without whitespace: as is,
    /// base64 (both alphabets), percent-encoded and, for long values,
    /// base32 and each form reversed.
    ///
    /// Base64 inside longer data (`user:token` in a Basic header, say)
    /// depends on where the value starts: for each of the three offsets,
    /// the characters that come from the value alone are a form. The same
    /// for base32's five.
    fn forms(value: &str) -> Vec<Zeroizing<String>> {
        let b = base64::engine::general_purpose::STANDARD;
        let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let long = value.len() >= LONG;
        let mut out = vec![
            Zeroizing::new(value.chars().filter(|c| !c.is_whitespace()).collect()),
            Zeroizing::new(b.encode(value).trim_end_matches('=').to_string()),
            Zeroizing::new(u.encode(value)),
        ];
        let n = value.len();
        for k in 0..3 {
            let mut data = Zeroizing::new(vec![0u8; k]);
            data.extend_from_slice(value.as_bytes());
            // Characters whose six bits all come from the value.
            let (first, end) = ((8 * k).div_ceil(6), 8 * (k + n) / 6);
            if end < first + 6 {
                continue; // too short to tell from chance
            }
            for engine in [&b, &u] {
                let encoded = Zeroizing::new(engine.encode(&data[..]));
                out.push(Zeroizing::new(encoded[first..end].to_string()));
            }
        }
        if long {
            for k in 0..5 {
                let mut data = Zeroizing::new(vec![0u8; k]);
                data.extend_from_slice(value.as_bytes());
                // Characters whose five bits all come from the value.
                let (first, end) = ((8 * k).div_ceil(5), 8 * (k + n) / 5);
                if end < first + 8 {
                    continue;
                }
                for lower in [false, true] {
                    let encoded = base32(&data, lower);
                    out.push(Zeroizing::new(encoded[first..end].to_string()));
                }
            }
        }
        for upper in [true, false] {
            let pct: String = value
                .bytes()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
                        (c as char).to_string()
                    } else if upper {
                        format!("%{c:02X}")
                    } else {
                        format!("%{c:02x}")
                    }
                })
                .collect();
            if pct != value {
                out.push(Zeroizing::new(pct));
            }
        }
        if long {
            let forward = out.len();
            for i in 0..forward {
                let r = reversed(&out[i]);
                out.push(r);
            }
        }
        out.retain(|f| !f.is_empty());
        out.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        out.dedup();
        out
    }

    /// The hex forms of a long value, lowercase: its bytes, and its bytes
    /// reversed either way (`rev | xxd -p`, `xxd -p | rev`).
    fn hex_forms(value: &str) -> Vec<Zeroizing<String>> {
        if value.len() < LONG {
            return Vec::new();
        }
        let h = hex(value.as_bytes());
        let back: Zeroizing<Vec<u8>> = Zeroizing::new(value.bytes().rev().collect());
        vec![reversed(&h), hex(&back), h]
    }

    /// Where each credential occurs in `text`: (start, end, name), the
    /// earliest first.
    fn spans(&self, text: &str) -> Vec<(usize, usize, &str)> {
        if self.values.is_empty() || text.is_empty() {
            return Vec::new();
        }
        let short = |v: &str| v.len() < LONG;
        let mut found = Vec::new();
        let folded = Folded::without_space(text);
        let hexed = self
            .values
            .iter()
            .any(|(_, v)| !short(v))
            .then(|| Folded::hex_digits(text));
        for (name, value) in &self.values {
            let mut spans = Vec::new();
            if short(value) {
                // Only where it stands as it is.
                for form in Self::forms(value) {
                    for (i, _) in text.match_indices(form.as_str()) {
                        spans.push((i, i + form.len()));
                    }
                }
            } else {
                for form in Self::forms(value) {
                    folded.spans(&form, &mut spans);
                }
                if let Some(h) = &hexed {
                    for form in Self::hex_forms(value) {
                        h.spans(&form, &mut spans);
                    }
                }
            }
            found.extend(spans.into_iter().map(|(s, e)| (s, e, name.as_str())));
        }
        // Of two starting together, the longer first.
        found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        found
    }

    /// The names of the credentials found in `text`.
    pub fn found_in(&self, text: &str) -> Vec<String> {
        let spans = self.spans(text);
        self.values
            .iter()
            .filter(|(n, _)| spans.iter().any(|(_, _, m)| m == n))
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// `text` with each credential's value replaced by `[credential NAME]`.
    ///
    /// # Examples
    ///
    /// ```
    /// use cloak_agents::secrets::Scrubber;
    ///
    /// let scrub = Scrubber::of([("github", "ghp_secret123")]);
    /// assert_eq!(scrub.scrub("token ghp_secret123 ok"), "token [credential github] ok");
    ///
    /// // `| xxd -p`, `| base64 -w 8` and `| rev` are found too.
    /// assert_eq!(scrub.scrub("6768705f736563726574313233"), "[credential github]");
    /// assert_eq!(scrub.scrub("Z2hwX3Nl\nY3JldDEy\nMw=="), "[credential github]==");
    /// assert_eq!(scrub.scrub("321terces_phg"), "[credential github]");
    /// ```
    pub fn scrub(&self, text: &str) -> String {
        let spans = self.spans(text);
        if spans.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        let mut spans = spans.into_iter().peekable();
        while let Some((start, mut end, name)) = spans.next() {
            if start < at {
                continue; // inside the last one
            }
            // Spans that overlap this one go with it.
            while let Some(&(s, e, _)) = spans.peek() {
                if s >= end {
                    break;
                }
                end = end.max(e);
                spans.next();
            }
            out.push_str(&text[at..start]);
            out.push_str(&format!("[credential {name}]"));
            at = end;
        }
        out.push_str(&text[at..]);
        out
    }

    /// Scrubs every string in a JSON value.
    pub fn scrub_json(&self, value: &mut serde_json::Value) {
        if self.values.is_empty() {
            return;
        }
        match value {
            serde_json::Value::String(s) => *s = self.scrub(s),
            serde_json::Value::Array(a) => a.iter_mut().for_each(|v| self.scrub_json(v)),
            serde_json::Value::Object(o) => o.values_mut().for_each(|v| self.scrub_json(v)),
            _ => {}
        }
    }

    /// A scrubber for these (name, value) pairs.
    pub fn of<I, N, V>(pairs: I) -> Scrubber
    where
        I: IntoIterator<Item = (N, V)>,
        N: Into<String>,
        V: Into<String>,
    {
        Scrubber {
            values: pairs
                .into_iter()
                .map(|(n, v)| (n.into(), Zeroizing::new(v.into())))
                .collect(),
        }
    }

    /// Whether it knows no credentials.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(u: &str) -> reqwest::Url {
        reqwest::Url::parse(u).unwrap()
    }

    #[test]
    fn bound_to_host_method_agent() {
        let dir = store::test_dir("secrets");
        let mut b = Broker::load(&dir).unwrap();
        b.add(
            NewSecret::new("gh", ["api.github.com"])
                .prefix("Bearer ")
                .agents(["coder"]),
            "ghp_0123456789abcdef\n",
        )
        .unwrap();
        // On disk, encrypted.
        let raw = std::fs::read(store::file(&dir, FILE)).unwrap();
        assert!(!raw.windows(8).any(|w| w == b"ghp_0123"));

        let b = Broker::load(&dir).unwrap();
        let h = b
            .authorize("gh", "coder", "get", &url("https://api.github.com/user"))
            .unwrap();
        assert_eq!(h.name, "Authorization");
        assert_eq!(h.value.as_str(), "Bearer ghp_0123456789abcdef");
        assert!(!format!("{h:?}").contains("ghp_"));
        for (agent, method, u) in [
            ("coder", "POST", "https://api.github.com/user"),
            ("coder", "GET", "http://api.github.com/user"),
            ("coder", "GET", "https://evil.example/?api.github.com"),
            ("coder", "GET", "https://api.github.com.evil.example/"),
            ("other", "GET", "https://api.github.com/user"),
        ] {
            assert!(
                b.authorize("gh", agent, method, &url(u)).is_err(),
                "{u} {method} {agent}"
            );
        }
        assert_eq!(b.list()[0].name, "gh");
        assert!(
            serde_json::to_string(&b.list())
                .unwrap()
                .find("ghp_")
                .is_none()
        );

        let s = b.scrubber();
        assert_eq!(
            s.scrub("got ghp_0123456789abcdef back"),
            "got [credential gh] back"
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode("ghp_0123456789abcdef");
        assert_eq!(s.found_in(&b64), ["gh"]);
        // Inside longer data, at any offset: a Basic header's `user:token`.
        for user in ["u", "us", "use", "user"] {
            let basic = base64::engine::general_purpose::STANDARD
                .encode(format!("{user}:ghp_0123456789abcdef"));
            assert_eq!(s.found_in(&basic), ["gh"], "{user}");
            assert!(s.scrub(&basic).contains("[credential gh]"), "{user}");
        }

        let mut b = Broker::load(&dir).unwrap();
        assert!(b.remove("gh").unwrap());
        assert!(b.list().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What `base64`, `base64 -w N`, `basenc --base32`, `xxd -p`, `od`-free
    /// hex, `rev` and `fold` print, and their mixtures.
    #[test]
    fn finds_encoded_and_folded_values() {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let value = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let s = Scrubber::of([("tok", value)]);
        let wrap = |t: &str, w: usize| -> String {
            t.as_bytes()
                .chunks(w)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let hex_lower: String = value.bytes().map(|b| format!("{b:02x}")).collect();
        let hex_upper = hex_lower.to_uppercase();
        let hex_spaced: String = value
            .bytes()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let hex_c: String = value.bytes().map(|b| format!("\\x{b:02x}")).collect();
        let hex_0x: String = value
            .bytes()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(", ");
        let b64 = STANDARD.encode(format!("user:{value}"));
        let rev: String = value.chars().rev().collect();
        let mut cases = vec![
            ("as is", value.to_string()),
            ("folded", wrap(value, 20)),
            ("base64 at 76", wrap(&b64, 76)),
            ("base64 at 64", wrap(&b64, 64)),
            ("base64 at 7", wrap(&b64, 7)),
            ("base64url", URL_SAFE_NO_PAD.encode(value)),
            ("base32", base32(value.as_bytes(), false).to_string()),
            ("base32 lower", base32(value.as_bytes(), true).to_string()),
            ("hex", wrap(&hex_lower, 60)),
            ("HEX", hex_upper),
            ("hex with colons", hex_spaced),
            ("\\x hex", hex_c),
            ("0x hex", hex_0x),
            ("reversed", rev.clone()),
            ("reversed hex", hex_lower.chars().rev().collect()),
            (
                "hex of reversed",
                rev.bytes().map(|b| format!("{b:02x}")).collect(),
            ),
            (
                "reversed base64",
                STANDARD.encode(value).chars().rev().collect(),
            ),
        ];
        for k in 1..5 {
            let mut data = vec![b'x'; k];
            data.extend_from_slice(value.as_bytes());
            cases.push(("base32 inside", base32(&data, false).to_string()));
        }
        for (what, text) in cases {
            let text = format!("before\n{text}\nafter");
            assert_eq!(s.found_in(&text), ["tok"], "{what}: {text}");
            let out = s.scrub(&text);
            assert!(out.contains("[credential tok]"), "{what}: {out}");
            assert!(s.found_in(&out).is_empty(), "{what}: {out}");
            assert!(
                out.starts_with("before\n") && out.ends_with("\nafter"),
                "{what}"
            );
        }
    }

    /// Short values are looked for only as they are: hex or folded forms of
    /// a few characters would match ordinary text.
    #[test]
    fn short_values_only_as_is() {
        let s = Scrubber::of([("pin", "beef12")]);
        assert_eq!(s.scrub("pin beef12 ok"), "pin [credential pin] ok");
        assert_eq!(s.scrub("be ef 12 and 21feeb"), "be ef 12 and 21feeb");
        // Ordinary text and hex hashes don't trip a long value.
        let s = Scrubber::of([("k", "correct horse battery")]);
        let text = "commit 3f2a9c1e7b and a correct horse, battery staple";
        assert_eq!(s.scrub(text), text);
    }

    #[test]
    fn refuses_bad_secrets() {
        let dir = store::test_dir("secrets-bad");
        let mut b = Broker::load(&dir).unwrap();
        assert!(
            b.add(NewSecret::new("x", ["*"]), "long enough value")
                .is_err()
        );
        assert!(b.add(NewSecret::new("x", ["a.example"]), "short").is_err());
        assert!(
            b.add(NewSecret::new("../x", ["a.example"]), "long enough")
                .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
