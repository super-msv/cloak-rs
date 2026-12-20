//! DNS blocklists: domains whose lookups are answered "no such domain", the
//! way Pi-hole and NextDNS block ads, trackers and whole companies.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::rules::{host_matches, normalize_pattern};

/// A named, maintained list.
pub struct Preset {
    /// Its short name, as used in `block.lists` (e.g. `"ads"`).
    pub name: &'static str,
    /// One line on what it blocks.
    pub description: &'static str,
    /// Where it's downloaded from.
    pub url: &'static str,
}

macro_rules! presets {
    ($($name:literal, $base:ident, $file:literal, $desc:literal;)*) => {
        /// The built-in lists, by name.
        pub const PRESETS: &[Preset] = &[$(Preset {
            name: $name,
            description: $desc,
            url: concat_base!($base, $file),
        }),*];
    };
}
macro_rules! concat_base {
    (HAGEZI, $file:literal) => {
        concat!(
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/",
            $file
        )
    };
    (CORPS, $file:literal) => {
        concat!(
            "https://raw.githubusercontent.com/jmdugan/blocklists/master/corporations/",
            $file
        )
    };
    (OISD, $file:literal) => {
        concat!("https://big.oisd.nl/", $file)
    };
}

presets! {
    "ads", HAGEZI, "pro-onlydomains.txt", "Ads, trackers, telemetry, malware (HaGeZi Pro). The recommended start.";
    "ads-light", HAGEZI, "light-onlydomains.txt", "A smaller ads and trackers list that almost never breaks sites (HaGeZi Light).";
    "ads-strict", HAGEZI, "pro.plus-onlydomains.txt", "More aggressive than `ads`; occasionally breaks a site (HaGeZi Pro++).";
    "ads-ultimate", HAGEZI, "ultimate-onlydomains.txt", "The most aggressive ads list; expect some breakage (HaGeZi Ultimate).";
    "oisd", OISD, "domainswild", "Ads and trackers, tuned for no false positives (OISD big).";
    "threats", HAGEZI, "tif.medium-onlydomains.txt", "Malware, phishing, scams, crypto-jacking (HaGeZi Threat Intelligence).";
    "fake", HAGEZI, "fake-onlydomains.txt", "Fake shops, fake news and other scam sites (HaGeZi Fake).";
    "popups", HAGEZI, "popupads-onlydomains.txt", "Pop-up and pop-under ad networks (HaGeZi).";
    "doh", HAGEZI, "doh-onlydomains.txt", "Encrypted DNS (DoH) servers, so apps can't get around the blocking.";
    "gambling", HAGEZI, "gambling-onlydomains.txt", "Gambling sites.";
    "porn", HAGEZI, "nsfw-onlydomains.txt", "Adult sites.";
    "social", HAGEZI, "social-onlydomains.txt", "Social networks (Facebook, TikTok, X, Instagram, …).";
    "native-apple", HAGEZI, "native.apple-onlydomains.txt", "Apple devices' built-in tracking and telemetry.";
    "native-amazon", HAGEZI, "native.amazon-onlydomains.txt", "Amazon devices' (Echo, Fire TV, Kindle) tracking.";
    "native-windows", HAGEZI, "native.winoffice-onlydomains.txt", "Windows and Office telemetry.";
    "native-samsung", HAGEZI, "native.samsung-onlydomains.txt", "Samsung devices' tracking.";
    "native-xiaomi", HAGEZI, "native.xiaomi-onlydomains.txt", "Xiaomi devices' tracking.";
    "native-huawei", HAGEZI, "native.huawei-onlydomains.txt", "Huawei devices' tracking.";
    "native-tiktok", HAGEZI, "native.tiktok-onlydomains.txt", "TikTok's tracking (the app keeps working).";
    "native-lg", HAGEZI, "native.lgwebos-onlydomains.txt", "LG webOS TVs' tracking.";
    "native-roku", HAGEZI, "native.roku-onlydomains.txt", "Roku devices' tracking.";
    "google", CORPS, "google/all", "All of Google: Search, YouTube, Gmail, Maps, Android services, ads.";
    "facebook", CORPS, "facebook/all", "All of Meta: Facebook, Instagram, WhatsApp, Messenger.";
    "amazon", CORPS, "amazon/all", "All of Amazon, AWS-hosted Amazon services, Twitch, IMDb.";
    "microsoft", CORPS, "microsoft/all", "All of Microsoft: Bing, Outlook, LinkedIn, GitHub, Skype, Xbox.";
    "apple", CORPS, "apple/all", "All of Apple: iCloud, App Store, iTunes.";
}

/// Names that stand for several presets.
pub const GROUPS: &[(&str, &[&str], &str)] = &[
    (
        "default",
        &["ads", "threats"],
        "Ads, trackers and malware: what cloak-vpn blocks out of the box.",
    ),
    (
        "gafam",
        &["google", "apple", "facebook", "amazon", "microsoft"],
        "Google, Apple, Facebook (Meta), Amazon and Microsoft entirely.",
    ),
    (
        "native",
        &[
            "native-apple",
            "native-amazon",
            "native-windows",
            "native-samsung",
            "native-xiaomi",
            "native-huawei",
            "native-tiktok",
            "native-lg",
            "native-roku",
        ],
        "Every device maker's built-in tracking.",
    ),
];

/// Where a list comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Downloaded from this URL (and cached).
    Url(String),
    /// Read from this file.
    File(PathBuf),
}

/// A list to load: its label (preset name, URL or path) and source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// How the list is named in messages: its preset name, URL or path.
    pub label: String,
    /// Where it comes from.
    pub source: Source,
}

/// Turns names (presets, groups, URLs, file paths) into lists, in order,
/// without duplicates.
pub fn resolve(names: &[String]) -> Result<Vec<List>, String> {
    let mut out: Vec<List> = Vec::new();
    let mut push = |list: List| {
        if !out.contains(&list) {
            out.push(list);
        }
    };
    for name in names {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        if name.starts_with("http://") {
            return Err(format!(
                "`{name}`: use https, so nobody on the way can change the list"
            ));
        }
        if name.starts_with("https://") {
            push(List {
                label: name.to_string(),
                source: Source::Url(name.to_string()),
            });
        } else if name.contains(['/', '\\']) || std::path::Path::new(name).is_absolute() {
            push(List {
                label: name.to_string(),
                source: Source::File(name.into()),
            });
        } else if let Some((_, members, _)) =
            GROUPS.iter().find(|(g, _, _)| g.eq_ignore_ascii_case(name))
        {
            for m in *members {
                let p = PRESETS.iter().find(|p| p.name == *m).expect("group member");
                push(List {
                    label: p.name.into(),
                    source: Source::Url(p.url.into()),
                });
            }
        } else if let Some(p) = PRESETS.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
            push(List {
                label: p.name.into(),
                source: Source::Url(p.url.into()),
            });
        } else {
            return Err(format!(
                "unknown blocklist `{name}`; use a preset ({}), a group ({}), a URL or a file path",
                PRESETS
                    .iter()
                    .map(|p| p.name)
                    .collect::<Vec<_>>()
                    .join(", "),
                GROUPS.iter().map(|g| g.0).collect::<Vec<_>>().join(", "),
            ));
        }
    }
    Ok(out)
}

/// A table of presets and groups for `--list-blocklists`.
pub fn describe() -> String {
    let mut s = String::from("Blocklists (combine with commas; URLs and file paths work too):\n\n");
    for p in PRESETS {
        s += &format!("  {:<15} {}\n", p.name, p.description);
    }
    s += "\nGroups:\n\n";
    for (name, members, desc) in GROUPS {
        s += &format!("  {:<15} {} ({})\n", name, desc, members.join(", "));
    }
    s
}

/// The domain a blocklist line names, if any. Understands plain domain
/// lists, hosts files (`0.0.0.0 example.com`), wildcard lists
/// (`*.example.com`) and adblock-style lines (`||example.com^`).
pub fn parse_line(line: &str) -> Option<String> {
    let line = line.split('#').next()?.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let mut word = fields.next()?;
    if word.parse::<std::net::IpAddr>().is_ok() {
        word = fields.next()?;
    }
    let word = word
        .strip_prefix("||")
        .map(|w| w.trim_end_matches('^'))
        .unwrap_or(word)
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.');
    if !word.contains('.')
        || word.contains(['/', '*', '$', '@', ':'])
        || word.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    Some(word.to_ascii_lowercase())
}

/// Blocked domains (each with its subdomains), remembering which list named
/// each one.
#[derive(Default)]
pub struct Blocklist {
    domains: HashMap<Box<str>, u16>,
    labels: Vec<String>,
    counts: Vec<usize>,
}

impl Blocklist {
    /// Adds a list's text; returns how many domains it named.
    pub fn add(&mut self, label: &str, text: &str) -> usize {
        let index = self.labels.len() as u16;
        self.labels.push(label.to_string());
        let mut n = 0;
        for domain in text.lines().filter_map(parse_line) {
            n += 1;
            self.domains.entry(domain.into_boxed_str()).or_insert(index);
        }
        self.counts.push(n);
        n
    }

    /// The label of the list that blocks `host` (lowercase, no trailing dot).
    pub fn lookup(&self, host: &str) -> Option<&str> {
        let mut rest = host;
        loop {
            if let Some(&i) = self.domains.get(rest) {
                return Some(&self.labels[i as usize]);
            }
            rest = rest.split_once('.')?.1;
        }
    }

    /// Distinct blocked domains.
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    /// Whether no domain is blocked.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Each list's label and how many domains it named.
    pub fn lists(&self) -> impl Iterator<Item = (&str, usize)> {
        self.labels
            .iter()
            .map(String::as_str)
            .zip(self.counts.iter().copied())
    }
}

/// The folder a user's cloak caches live in (blocklists, VPN server lists,
/// each in a subfolder): `$CLOAK_CACHE_DIR`, else
/// `$XDG_CACHE_HOME/cloak`, else `~/.cache/cloak` (on Windows,
/// `%LOCALAPPDATA%\cloak`). `None` with none of these set.
pub fn cache_root() -> Option<PathBuf> {
    root_from(cfg!(windows), |v| std::env::var_os(v))
}

/// [`cache_root`] from the environment `var`.
fn root_from(windows: bool, var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let base = |name: &str| var(name).filter(|d| !d.is_empty()).map(PathBuf::from);
    base("CLOAK_CACHE_DIR").or_else(|| {
        // Windows has no HOME: its local app data folder.
        windows
            .then(|| base("LOCALAPPDATA"))
            .flatten()
            .or_else(|| base("XDG_CACHE_HOME"))
            .or_else(|| base("HOME").map(|h| h.join(".cache")))
            .map(|d| d.join("cloak"))
    })
}

/// Where a user's lists are cached, from the environment (`var`): in
/// [`cache_root`], else the temp folder.
fn user_dir(windows: bool, var: impl Fn(&str) -> Option<std::ffi::OsString>) -> PathBuf {
    root_from(windows, var)
        .unwrap_or_else(|| std::env::temp_dir().join("cloak"))
        .join("blocklists")
}

/// How lists are cached on disk.
pub struct Cache {
    /// The folder downloaded lists are kept in.
    pub dir: PathBuf,
    /// Downloaded lists older than this are fetched again.
    pub max_age: Duration,
}

impl Cache {
    /// `blocklists` in [`cache_root`]: `$CLOAK_CACHE_DIR/blocklists`, else
    /// `$XDG_CACHE_HOME/cloak/blocklists` or `~/.cache/cloak/blocklists`
    /// (on Windows, `%LOCALAPPDATA%\cloak\blocklists`).
    pub fn user_default() -> Cache {
        Cache {
            dir: user_dir(cfg!(windows), |v| std::env::var_os(v)),
            max_age: Duration::from_secs(24 * 3600),
        }
    }

    fn path(&self, url: &str) -> PathBuf {
        // FNV-1a: stable across Rust versions, unlike DefaultHasher.
        let mut h: u64 = 0xcbf29ce484222325;
        for b in url.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        let tail: String = url
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("list")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .take(40)
            .collect();
        self.dir.join(format!("{h:016x}-{tail}"))
    }

    fn fresh(&self, path: &Path) -> bool {
        std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age < self.max_age)
    }
}

/// The result of loading lists.
pub struct Loaded {
    /// Every domain from the lists that loaded.
    pub blocklist: Blocklist,
    /// One line for each list that couldn't be loaded (the rest still are).
    pub warnings: Vec<String>,
    /// Lists that weren't available, or are out of date, and need a download.
    pub stale: usize,
}

/// The largest list read or downloaded (the biggest presets are ~20 MB).
pub const LIST_MAX: u64 = 64 * 1024 * 1024;

/// Whether `name` is a file path rather than a preset, a group or a URL:
/// lists from files only come from the system's own config.
pub fn is_file(name: &str) -> bool {
    let name = name.trim();
    !name.starts_with("https://")
        && !name.starts_with("http://")
        && (name.contains(['/', '\\']) || std::path::Path::new(name).is_absolute())
}

/// Reads a list file: a regular file (not a device or a pipe), and not
/// past [`LIST_MAX`].
async fn read_list(path: &std::path::Path) -> std::io::Result<String> {
    let meta = tokio::fs::metadata(path).await?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if meta.len() > LIST_MAX {
        return Err(std::io::Error::other("too big"));
    }
    tokio::fs::read_to_string(path).await
}

/// Loads lists. Downloads, with `client` (give a VPN client, so list
/// downloads don't reveal you), whatever isn't cached or is out of date;
/// without one, uses the cache however old it is.
pub async fn load(lists: &[List], cache: &Cache, client: Option<&reqwest::Client>) -> Loaded {
    let mut blocklist = Blocklist::default();
    let mut warnings = Vec::new();
    let mut stale = 0;
    for list in lists {
        let text = match &list.source {
            Source::File(path) => match read_list(path).await {
                Ok(text) => text,
                Err(e) => {
                    warnings.push(format!("blocklist {}: {e}", path.display()));
                    continue;
                }
            },
            Source::Url(url) => {
                let path = cache.path(url);
                let cached = tokio::fs::read_to_string(&path).await.ok();
                if cached.is_some() && cache.fresh(&path) {
                    cached.unwrap_or_default()
                } else if let Some(client) = client {
                    match download(client, url).await {
                        Ok(text) => {
                            let _ = tokio::fs::create_dir_all(&cache.dir).await;
                            // A new file of our own (never one already there,
                            // or a link someone left), then renamed over.
                            let nanos = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.subsec_nanos());
                            let tmp =
                                path.with_extension(format!("{}-{nanos}.part", std::process::id()));
                            let written = async {
                                use tokio::io::AsyncWriteExt;
                                let mut f = tokio::fs::OpenOptions::new()
                                    .write(true)
                                    .create_new(true)
                                    .open(&tmp)
                                    .await?;
                                f.write_all(text.as_bytes()).await?;
                                f.flush().await
                            }
                            .await;
                            if written.is_ok() {
                                let _ = tokio::fs::rename(&tmp, &path).await;
                            } else {
                                let _ = tokio::fs::remove_file(&tmp).await;
                            }
                            text
                        }
                        Err(e) => {
                            stale += 1;
                            match cached {
                                Some(text) => {
                                    warnings.push(format!(
                                        "blocklist {}: {e}; using the copy from before",
                                        list.label
                                    ));
                                    text
                                }
                                None => {
                                    warnings.push(format!(
                                        "blocklist {}: {e}; not blocking it",
                                        list.label
                                    ));
                                    continue;
                                }
                            }
                        }
                    }
                } else {
                    stale += 1;
                    match cached {
                        Some(text) => text,
                        None => continue,
                    }
                }
            }
        };
        let n = blocklist.add(&list.label, &text);
        if n == 0 {
            warnings.push(format!("blocklist {} has no domains in it", list.label));
        }
    }
    Loaded {
        blocklist,
        warnings,
        stale,
    }
}

async fn download(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let response = client
        .get(url)
        .timeout(Duration::from_secs(120))
        .send()
        .await
        .map_err(|e| format!("downloading: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("downloading: HTTP {}", response.status()));
    }
    if response.content_length().is_some_and(|n| n > LIST_MAX) {
        return Err("downloading: the list is too big".into());
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("downloading: {e}"))?
    {
        body.extend_from_slice(&chunk);
        if body.len() as u64 > LIST_MAX {
            return Err("downloading: the list is too big".into());
        }
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Blocklists plus your own allow and deny patterns.
#[derive(Default)]
pub struct Filter {
    /// The blocklists.
    pub lists: std::sync::Arc<Blocklist>,
    allow: Vec<String>,
    deny: Vec<String>,
}

impl Filter {
    /// Blocks what `lists` has, except `allow`ed hosts (and their subdomains),
    /// plus `deny`ed ones.
    pub fn new(lists: std::sync::Arc<Blocklist>, allow: &[String], deny: &[String]) -> Filter {
        Filter {
            lists,
            allow: allow.iter().map(|p| normalize_pattern(p)).collect(),
            deny: deny.iter().map(|p| normalize_pattern(p)).collect(),
        }
    }

    /// Why `host` is blocked (a list's label, or "denylist"), or `None`.
    /// Allowed patterns win over everything.
    pub fn check(&self, host: &str) -> Option<String> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.allow.iter().any(|p| host_matches(p, &host)) {
            return None;
        }
        if self.deny.iter().any(|p| host_matches(p, &host)) {
            return Some("denylist".into());
        }
        self.lists.lookup(&host).map(str::to_string)
    }

    /// Whether nothing would be blocked.
    pub fn is_empty(&self) -> bool {
        self.deny.is_empty() && self.lists.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_formats() {
        assert_eq!(
            parse_line("ads.example.com").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            parse_line("0.0.0.0 Ads.Example.com # comment").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(parse_line("127.0.0.1\tlocalhost"), None);
        assert_eq!(
            parse_line("*.ads.example.com").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            parse_line("||ads.example.com^").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(parse_line("# comment"), None);
        assert_eq!(parse_line("! adblock comment"), None);
        assert_eq!(parse_line("[Adblock Plus]"), None);
        assert_eq!(parse_line("0.0.0.0 0.0.0.0"), None);
    }

    #[test]
    fn subdomains_are_blocked_too() {
        let mut b = Blocklist::default();
        b.add("ads", "doubleclick.net\ntracker.example.org\n");
        b.add("more", "doubleclick.net\nother.com\n");
        assert_eq!(b.lookup("doubleclick.net"), Some("ads"));
        assert_eq!(b.lookup("ad.g.doubleclick.net"), Some("ads"));
        assert_eq!(b.lookup("example.org"), None);
        assert_eq!(b.lookup("a.tracker.example.org"), Some("ads"));
        assert_eq!(b.lookup("other.com"), Some("more"));
        assert_eq!(b.len(), 3);
    }

    #[test]
    fn allow_beats_lists_and_deny() {
        let mut b = Blocklist::default();
        b.add("ads", "ads.example.com\n");
        let f = Filter::new(
            b.into(),
            &["good.ads.example.com".into()],
            &["Annoying.com".into()],
        );
        assert_eq!(f.check("x.ads.example.com").as_deref(), Some("ads"));
        assert_eq!(f.check("good.ads.example.com"), None);
        assert_eq!(f.check("www.annoying.com.").as_deref(), Some("denylist"));
        assert_eq!(f.check("example.com"), None);
    }

    #[test]
    fn names_resolve_to_lists() {
        let l = resolve(&[
            "ads".into(),
            "gafam".into(),
            "google".into(),
            "/etc/my.list".into(),
        ])
        .unwrap();
        assert_eq!(l.len(), 7, "google is not repeated");
        assert_eq!(resolve(&["default".into()]).unwrap().len(), 2);
        assert_eq!(l[0].label, "ads");
        assert_eq!(l[6].source, Source::File("/etc/my.list".into()));
        assert!(
            resolve(&["nope".into()])
                .unwrap_err()
                .contains("unknown blocklist")
        );
        for p in PRESETS {
            assert!(p.url.starts_with("https://"), "{}", p.name);
        }
    }

    #[test]
    fn user_cache_folders() {
        let env = |vars: &'static [(&str, &str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        };
        let windows = &[("LOCALAPPDATA", "C:\\Users\\a\\AppData\\Local")][..];
        assert_eq!(
            user_dir(true, env(windows)),
            Path::new("C:\\Users\\a\\AppData\\Local")
                .join("cloak")
                .join("blocklists")
        );
        let unix = &[("HOME", "/home/a"), ("LOCALAPPDATA", "/ignored")][..];
        assert_eq!(
            user_dir(false, env(unix)),
            Path::new("/home/a/.cache/cloak/blocklists")
        );
        let xdg = &[("HOME", "/home/a"), ("XDG_CACHE_HOME", "/c")][..];
        assert_eq!(user_dir(false, env(xdg)), Path::new("/c/cloak/blocklists"));
        assert_eq!(
            user_dir(true, env(&[])),
            std::env::temp_dir().join("cloak").join("blocklists")
        );
        // CLOAK_CACHE_DIR wins everywhere, as for the server lists.
        let set = &[
            ("CLOAK_CACHE_DIR", "/mine"),
            ("HOME", "/home/a"),
            ("XDG_CACHE_HOME", "/c"),
            ("LOCALAPPDATA", "C:\\L"),
        ][..];
        for windows in [false, true] {
            assert_eq!(
                user_dir(windows, env(set)),
                Path::new("/mine").join("blocklists")
            );
            assert_eq!(root_from(windows, env(set)), Some("/mine".into()));
        }
        // Empty is unset.
        let empty = &[("CLOAK_CACHE_DIR", ""), ("HOME", "/home/a")][..];
        assert_eq!(
            root_from(false, env(empty)),
            Some("/home/a/.cache/cloak".into())
        );
        assert_eq!(root_from(false, env(&[])), None);
    }

    #[tokio::test]
    async fn files_and_offline_cache() {
        let dir = std::env::temp_dir().join(format!("cloak-policy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("mine.txt");
        std::fs::write(&file, "blocked.test\n").unwrap();
        let cache = Cache {
            dir: dir.join("cache"),
            max_age: Duration::from_secs(60),
        };
        let lists = resolve(&[file.display().to_string(), "ads".into()]).unwrap();
        let loaded = load(&lists, &cache, None).await;
        assert_eq!(
            loaded.blocklist.lookup("x.blocked.test"),
            Some(file.to_str().unwrap())
        );
        assert_eq!(
            loaded.stale, 1,
            "the preset isn't cached and there's no client"
        );
        std::fs::create_dir_all(&cache.dir).unwrap();
        std::fs::write(cache.path(PRESETS[0].url), "ad.test\n").unwrap();
        let loaded = load(&lists, &cache, None).await;
        assert_eq!(loaded.blocklist.lookup("ad.test"), Some("ads"));
        assert_eq!(loaded.stale, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
