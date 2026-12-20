//! Matching connections against the configured rules.

#[cfg(unix)]
use std::ffi::CString;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Route names with a fixed meaning; anything else names a VPN profile.
pub const DIRECT: &str = "direct";
/// The route name that drops a connection.
pub const BLOCK: &str = "block";

/// One `[[rule]]`. Every condition given must match (and any one value of a
/// list); a rule without conditions matches everything.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// A label for logs and `explain`.
    pub name: Option<String>,
    /// Host names: `github.com` matches it and its subdomains;
    /// `=github.com` only that exact name; `*` is a wildcard
    /// (`*.github.com`: subdomains only; `telemetry.*`).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Programs: an executable's file name (`firefox`) or full path.
    #[serde(default)]
    pub programs: Vec<String>,
    /// Users, by name or uid.
    #[serde(default)]
    pub users: Vec<UserRef>,
    /// systemd units (from the program's cgroup), wildcards allowed:
    /// `docker.service`, `app-firefox-*.scope`.
    #[serde(default)]
    pub units: Vec<String>,
    /// Destination addresses or ranges (`192.0.2.0/24`), for connections
    /// made to an IP address rather than a host name.
    #[serde(default)]
    pub ips: Vec<String>,
    /// Destination ports: `22` or `"8000-8100"`.
    #[serde(default)]
    pub ports: Vec<PortRef>,
    /// Where matching connections go: a profile, "direct" or "block".
    pub route: String,
}

/// A user in a rule: a numeric uid or a user name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UserRef {
    /// A numeric user ID.
    Uid(u32),
    /// A user name, looked up when the rule is compiled.
    Name(String),
}

/// A port in a rule: one port, or a range such as `"8000-8999"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortRef {
    /// One port.
    Port(u16),
    /// A range, `"low-high"`, both included.
    Range(String),
}

/// What a connection is known to be.
#[derive(Debug, Default, Clone)]
pub struct Subject {
    /// The host name it was looked up by (None for a connection to an IP).
    pub host: Option<String>,
    /// The address it goes to, when known.
    pub ip: Option<Ipv4Addr>,
    /// The destination port.
    pub port: u16,
    /// The process that opened it, when known (only looked up if a rule needs it).
    pub owner: Option<Owner>,
}

/// The process that opened a connection.
#[derive(Debug, Default, Clone)]
pub struct Owner {
    /// The process's user ID.
    pub uid: u32,
    /// The process ID, if it could be found.
    pub pid: Option<u32>,
    /// Full path of the executable.
    pub exe: Option<String>,
    /// The systemd unit from its cgroup, e.g. `app-firefox-1234.scope`.
    pub unit: Option<String>,
    /// The SHA-256 of its executable, in hex (looked up only when an app
    /// rule needs it).
    pub sha256: Option<String>,
    /// The app it belongs to, when its sandbox or bundle says:
    /// `flatpak:org.mozilla.firefox`, `snap:firefox` (Linux) or
    /// `bundle:org.mozilla.firefox` (macOS).
    pub app_id: Option<String>,
}

impl Owner {
    /// The executable's file name.
    pub fn program(&self) -> Option<&str> {
        self.exe
            .as_deref()
            .map(|e| e.rsplit(['/', '\\']).next().unwrap_or(e))
    }

    /// Whether a rule's program (a file name or a full path) is this one.
    /// Windows and macOS file names are compared ignoring case, and on
    /// Windows `firefox` also means `firefox.exe`.
    pub fn is_program(&self, pattern: &str) -> bool {
        let fold = cfg!(any(windows, target_os = "macos"));
        let same = |a: &str, b: &str| {
            if fold {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        let strip = |s: &'_ str| -> String {
            let s = s.to_string();
            if cfg!(windows) && s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".exe") {
                s[..s.len() - 4].to_string()
            } else {
                s
            }
        };
        if pattern.contains(['/', '\\']) {
            self.exe.as_deref().is_some_and(|e| same(e, pattern))
        } else {
            self.program()
                .is_some_and(|p| same(&strip(p), &strip(pattern)))
        }
    }
}

/// Where a connection goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Through the VPN, with this profile's settings (`"vpn"` is the default one).
    Profile(String),
    /// Directly, outside the VPN, from your real address.
    Direct,
    /// Dropped.
    Block,
}

impl Route {
    /// `"direct"` and `"block"` are themselves; any other name is a profile.
    pub fn parse(name: &str) -> Route {
        match name {
            DIRECT => Route::Direct,
            BLOCK => Route::Block,
            profile => Route::Profile(profile.to_string()),
        }
    }

    /// The name it was parsed from.
    pub fn name(&self) -> &str {
        match self {
            Route::Profile(p) => p,
            Route::Direct => DIRECT,
            Route::Block => BLOCK,
        }
    }
}

/// A rule ready for matching.
#[derive(Debug, Clone)]
pub struct Rule {
    /// How the rule is named in logs and the monitor.
    pub label: String,
    hosts: Vec<String>,
    programs: Vec<String>,
    uids: Vec<u32>,
    units: Vec<String>,
    nets: Vec<(u32, u32)>,
    ports: Vec<(u16, u16)>,
    app: Option<AppMatch>,
    /// Where matching connections go.
    pub route: Route,
}

/// One app, as `cloak-vpn app` keeps it (and `[[app]]` in vpn.toml): where
/// its connections go, and how it's recognised.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// What it's called in lists, logs and the monitor.
    pub name: String,
    /// Its executable's full path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The SHA-256 of the executable when it was added, in hex: a renamed
    /// or copied binary is still recognised, and a direct app whose binary
    /// was swapped no longer goes direct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The app's id: `flatpak:ID`, `snap:NAME` or `bundle:ID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Where its connections go: a profile, "direct" or "block".
    pub route: String,
}

impl AppConfig {
    /// Checks it says how to recognise the app.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("an app needs a name".into());
        }
        if self.path.is_none() && self.id.is_none() && self.sha256.is_none() {
            return Err(format!(
                "app `{}`: give its path, its id (flatpak:…, snap:…, bundle:…) or its sha256",
                self.name
            ));
        }
        if let Some(h) = &self.sha256
            && (h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!("app `{}`: sha256 must be 64 hex digits", self.name));
        }
        if let Some(id) = &self.id {
            let ok = ["flatpak:", "snap:", "bundle:"]
                .iter()
                .any(|p| id.strip_prefix(p).is_some_and(|rest| !rest.is_empty()));
            if !ok {
                return Err(format!(
                    "app `{}`: id `{id}` must start with flatpak:, snap: or bundle:",
                    self.name
                ));
            }
        }
        Ok(())
    }
}

/// How an app rule recognises a process.
#[derive(Debug, Clone)]
struct AppMatch {
    path: Option<String>,
    sha256: Option<String>,
    id: Option<String>,
}

/// Which of an app's marks a process carries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppMarks {
    /// The same executable path.
    pub path: bool,
    /// The same app id (flatpak, snap, bundle).
    pub id: bool,
    /// The same executable, byte for byte.
    pub hash: bool,
    /// The app has a hash on record, and this process's executable isn't
    /// known to be that one.
    pub hash_differs: bool,
}

impl AppMatch {
    fn marks(&self, owner: &Owner) -> AppMarks {
        let fold = cfg!(any(windows, target_os = "macos"));
        let same = |a: &str, b: &str| {
            if fold {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        let hash = match (&self.sha256, &owner.sha256) {
            (Some(want), Some(got)) => Some(want.eq_ignore_ascii_case(got)),
            _ => None,
        };
        AppMarks {
            path: matches!((&self.path, &owner.exe), (Some(p), Some(e)) if same(p, e)),
            id: matches!((&self.id, &owner.app_id), (Some(a), Some(b)) if a == b),
            hash: hash == Some(true),
            hash_differs: self.sha256.is_some() && hash != Some(true),
        }
    }

    /// Blocked and VPN apps are recognised by any mark: a renamed or copied
    /// binary is still the app. Direct apps (around the VPN, an explicit
    /// opt-in) need their path or id, and the very binary that was opted
    /// in when its hash was recorded.
    fn matches(&self, owner: &Owner, route: &Route) -> bool {
        let m = self.marks(owner);
        match route {
            Route::Direct => (m.path || m.id) && !m.hash_differs,
            _ => m.path || m.id || m.hash,
        }
    }
}

impl Rule {
    /// Checks and compiles the `index`th rule of a config (user names are
    /// looked up here).
    pub fn compile(index: usize, r: &RuleConfig) -> Result<Rule, String> {
        let label = r
            .name
            .clone()
            .unwrap_or_else(|| format!("rule {}", index + 1));
        let err = |e: String| format!("{label}: {e}");
        Ok(Rule {
            hosts: r.hosts.iter().map(|h| normalize_pattern(h)).collect(),
            programs: r.programs.clone(),
            uids: r
                .users
                .iter()
                .map(uid)
                .collect::<Result<_, _>>()
                .map_err(err)?,
            units: r.units.clone(),
            nets: r
                .ips
                .iter()
                .map(|s| cidr(s))
                .collect::<Result<_, _>>()
                .map_err(err)?,
            ports: r
                .ports
                .iter()
                .map(port_range)
                .collect::<Result<_, _>>()
                .map_err(err)?,
            app: None,
            route: Route::parse(&r.route),
            label,
        })
    }

    /// Compiles an app's entry, labelled `app NAME`; it's tried like any
    /// rule.
    pub fn from_app(a: &AppConfig) -> Result<Rule, String> {
        a.validate()?;
        Ok(Rule {
            label: format!("app {}", a.name),
            hosts: Vec::new(),
            programs: Vec::new(),
            uids: Vec::new(),
            units: Vec::new(),
            nets: Vec::new(),
            ports: Vec::new(),
            app: Some(AppMatch {
                path: a.path.clone(),
                sha256: a.sha256.as_ref().map(|h| h.to_ascii_lowercase()),
                id: a.id.clone(),
            }),
            route: Route::parse(&a.route),
        })
    }

    /// Which of this app rule's marks `owner` carries (`None` for other
    /// rules): for lists that say an app changed since it was added.
    pub fn app_marks(&self, owner: &Owner) -> Option<AppMarks> {
        self.app.as_ref().map(|a| a.marks(owner))
    }

    /// Whether matching needs the executable's hash.
    pub fn needs_hash(&self) -> bool {
        self.app.as_ref().is_some_and(|a| a.sha256.is_some())
    }

    /// Whether matching needs the owning process's executable or unit
    /// (expensive to find), not just its uid.
    pub fn needs_process(&self) -> bool {
        !self.programs.is_empty() || !self.units.is_empty() || self.app.is_some()
    }

    /// Whether matching needs to know which process opened the connection.
    pub fn needs_owner(&self) -> bool {
        self.needs_process() || !self.uids.is_empty()
    }

    /// Whether a connection matches every condition the rule has.
    pub fn matches(&self, s: &Subject) -> bool {
        if !self.hosts.is_empty() {
            let Some(host) = &s.host else { return false };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if !self.hosts.iter().any(|p| host_matches(p, &host)) {
                return false;
            }
        }
        if !self.nets.is_empty() {
            let Some(ip) = s.ip else { return false };
            let ip = u32::from(ip);
            if !self.nets.iter().any(|&(net, mask)| ip & mask == net) {
                return false;
            }
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|&(a, b)| (a..=b).contains(&s.port)) {
            return false;
        }
        if self.needs_owner() {
            let Some(owner) = &s.owner else { return false };
            if !self.uids.is_empty() && !self.uids.contains(&owner.uid) {
                return false;
            }
            if !self.programs.is_empty() {
                let matched = self.programs.iter().any(|p| owner.is_program(p));
                if !matched {
                    return false;
                }
            }
            if !self.units.is_empty() {
                let Some(unit) = &owner.unit else {
                    return false;
                };
                if !self.units.iter().any(|p| glob(p, unit)) {
                    return false;
                }
            }
            if let Some(app) = &self.app
                && !app.matches(owner, &self.route)
            {
                return false;
            }
        }
        true
    }
}

/// Matches a host pattern (lowercase) against a host (lowercase, no
/// trailing dot): `example.com` matches it and its subdomains,
/// `=example.com` only itself, and patterns with `*` are globs.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    if let Some(exact) = pattern.strip_prefix('=') {
        exact == host
    } else if pattern.contains('*') {
        glob(pattern, host)
    } else {
        host == pattern
            || (host.len() > pattern.len()
                && host.ends_with(pattern)
                && host.as_bytes()[host.len() - pattern.len() - 1] == b'.')
    }
}

/// Lowercases a host pattern and drops a trailing dot.
pub fn normalize_pattern(p: &str) -> String {
    p.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `*` matches any run of characters (dots included); everything else is
/// literal.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

fn uid(user: &UserRef) -> Result<u32, String> {
    match user {
        UserRef::Uid(uid) => Ok(*uid),
        UserRef::Name(name) => {
            if let Ok(uid) = name.parse() {
                return Ok(uid);
            }
            uid_of(name)
        }
    }
}

#[cfg(unix)]
fn uid_of(name: &str) -> Result<u32, String> {
    let c = CString::new(name).map_err(|_| format!("bad user name `{name}`"))?;
    // SAFETY: getpwnam with a valid C string; the result is read at once.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        Err(format!("no such user `{name}`"))
    } else {
        Ok(unsafe { (*pw).pw_uid })
    }
}

#[cfg(not(unix))]
fn uid_of(name: &str) -> Result<u32, String> {
    Err(format!(
        "user `{name}`: rules by user aren't supported on this system yet"
    ))
}

fn cidr(s: &str) -> Result<(u32, u32), String> {
    let (addr, len) = s.split_once('/').unwrap_or((s, "32"));
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| format!("`{s}` is not an IPv4 address or range"))?;
    let len: u32 = len
        .parse()
        .ok()
        .filter(|l| *l <= 32)
        .ok_or_else(|| format!("bad prefix in `{s}`"))?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Ok((u32::from(addr) & mask, mask))
}

fn port_range(p: &PortRef) -> Result<(u16, u16), String> {
    match p {
        PortRef::Port(p) => Ok((*p, *p)),
        PortRef::Range(s) => {
            let bad = || format!("bad port range `{s}`: use \"8000-8100\"");
            let (a, b) = s.split_once('-').unwrap_or((s, s));
            let (a, b): (u16, u16) = (
                a.trim().parse().map_err(|_| bad())?,
                b.trim().parse().map_err(|_| bad())?,
            );
            if a > b { Err(bad()) } else { Ok((a, b)) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct File {
        rule: Vec<RuleConfig>,
    }

    fn configs(toml: &str) -> Vec<RuleConfig> {
        toml::from_str::<File>(toml).unwrap().rule
    }

    fn rules(toml: &str) -> Vec<Rule> {
        configs(toml)
            .iter()
            .enumerate()
            .map(|(i, r)| Rule::compile(i, r).unwrap())
            .collect()
    }

    fn host(h: &str) -> Subject {
        Subject {
            host: Some(h.into()),
            port: 443,
            ..Default::default()
        }
    }

    #[test]
    fn globs() {
        assert!(glob("*.github.com", "api.github.com"));
        assert!(glob("*.github.com", "a.b.github.com"));
        assert!(!glob("*.github.com", "github.com"));
        assert!(!glob("*.github.com", "evilgithub.com"));
        assert!(glob("telemetry.*", "telemetry.example.org"));
        assert!(glob("app-firefox-*.scope", "app-firefox-1234.scope"));
        assert!(glob("*", "anything"));
        assert!(!glob("github.com", "github.co"));
    }

    #[test]
    fn host_patterns() {
        assert!(host_matches("github.com", "github.com"));
        assert!(host_matches("github.com", "api.github.com"));
        assert!(!host_matches("github.com", "evilgithub.com"));
        assert!(host_matches("=github.com", "github.com"));
        assert!(!host_matches("=github.com", "api.github.com"));
        assert!(!host_matches("*.github.com", "github.com"));
    }

    #[test]
    fn hosts_case_and_trailing_dot() {
        let r =
            &rules("[[rule]]\nhosts = [\"GitHub.com\", \"*.github.com\"]\nroute = \"direct\"")[0];
        assert!(r.matches(&host("github.com")));
        assert!(r.matches(&host("API.GitHub.com.")));
        assert!(!r.matches(&host("gitlab.com")));
        // A connection made to an IP has no host name to match.
        assert!(!r.matches(&Subject {
            ip: Some(Ipv4Addr::new(1, 2, 3, 4)),
            ..Default::default()
        }));
    }

    #[test]
    fn all_conditions_must_match() {
        let r = &rules(
            "[[rule]]\nhosts = [\"*.example.com\"]\nports = [22, \"8000-8100\"]\nprograms = [\"git\"]\nroute = \"swiss\"",
        )[0];
        let git = Owner {
            uid: 1000,
            exe: Some("/usr/bin/git".into()),
            ..Default::default()
        };
        let mut s = Subject {
            host: Some("a.example.com".into()),
            port: 8080,
            owner: Some(git.clone()),
            ..Default::default()
        };
        assert!(r.matches(&s));
        s.port = 443;
        assert!(!r.matches(&s));
        s.port = 22;
        s.owner = Some(Owner {
            exe: Some("/usr/bin/curl".into()),
            ..git
        });
        assert!(!r.matches(&s));
        s.owner = None;
        assert!(
            !r.matches(&s),
            "owner unknown: a program condition can't match"
        );
        assert_eq!(r.route, Route::Profile("swiss".into()));
    }

    #[test]
    fn programs_by_name_or_path_and_units_and_users() {
        let r = rules(
            "[[rule]]\nprograms = [\"/opt/app/bin/app\"]\nroute = \"block\"\n\
             [[rule]]\nunits = [\"app-firefox-*.scope\"]\nroute = \"swiss\"\n\
             [[rule]]\nusers = [0, \"1234\"]\nroute = \"direct\"",
        );
        let owner = |exe: &str, unit: &str, uid: u32| Subject {
            owner: Some(Owner {
                uid,
                pid: Some(1),
                exe: Some(exe.into()),
                unit: Some(unit.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(r[0].matches(&owner("/opt/app/bin/app", "x.service", 5)));
        assert!(!r[0].matches(&owner("/usr/bin/app", "x.service", 5)));
        assert!(r[1].matches(&owner(
            "/usr/lib/firefox/firefox",
            "app-firefox-77.scope",
            5
        )));
        assert!(r[2].matches(&owner("/x", "y", 1234)));
        assert!(!r[2].matches(&owner("/x", "y", 1000)));
    }

    fn app(route: &str, path: Option<&str>, hash: Option<&str>, id: Option<&str>) -> Rule {
        Rule::from_app(&AppConfig {
            name: "firefox".into(),
            path: path.map(Into::into),
            sha256: hash.map(Into::into),
            id: id.map(Into::into),
            route: route.into(),
        })
        .unwrap()
    }

    fn process(exe: &str, hash: Option<&str>, id: Option<&str>) -> Subject {
        Subject {
            host: Some("example.com".into()),
            port: 443,
            owner: Some(Owner {
                uid: 1000,
                pid: Some(7),
                exe: Some(exe.into()),
                sha256: hash.map(Into::into),
                app_id: id.map(Into::into),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    const FF: &str = "/usr/lib/firefox/firefox";
    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn blocked_apps_by_path_hash_or_id() {
        let r = app("block", Some(FF), Some(H1), None);
        assert_eq!(r.label, "app firefox");
        assert!(r.needs_process() && r.needs_hash());
        assert!(r.matches(&process(FF, Some(H1), None)));
        // Renamed or copied: the same bytes.
        assert!(r.matches(&process("/tmp/notfirefox", Some(H1), None)));
        // Updated in place: the same path.
        assert!(r.matches(&process(FF, Some(H2), None)));
        assert!(!r.matches(&process("/usr/bin/curl", Some(H2), None)));
        let flatpak = app("block", None, None, Some("flatpak:org.mozilla.firefox"));
        assert!(flatpak.matches(&process(
            "/app/lib/firefox/firefox",
            None,
            Some("flatpak:org.mozilla.firefox")
        )));
        assert!(!flatpak.matches(&process(
            "/app/lib/firefox/firefox",
            None,
            Some("flatpak:org.example.Other")
        )));
        // Unknown owner: nothing to match.
        assert!(!r.matches(&host("example.com")));
    }

    #[test]
    fn direct_apps_need_the_very_binary_opted_in() {
        let r = app("direct", Some(FF), Some(H1), None);
        assert_eq!(r.route, Route::Direct);
        assert!(r.matches(&process(FF, Some(H1), None)));
        // A copy elsewhere isn't opted in.
        assert!(!r.matches(&process("/tmp/firefox", Some(H1), None)));
        // Something else put in its place isn't either.
        assert!(!r.matches(&process(FF, Some(H2), None)));
        // Nor one whose hash couldn't be read.
        assert!(!r.matches(&process(FF, None, None)));
        // Without a recorded hash, the path decides.
        let r = app("direct", Some(FF), None, None);
        assert!(r.matches(&process(FF, None, None)));
        let vpn = app("ch", Some(FF), Some(H1), None);
        assert!(vpn.matches(&process("/tmp/renamed", Some(H1), None)));
    }

    #[test]
    fn app_marks_say_what_changed() {
        let r = app("direct", Some(FF), Some(H1), None);
        let Subject { owner: Some(o), .. } = process(FF, Some(H2), None) else {
            unreachable!()
        };
        let m = r.app_marks(&o).unwrap();
        assert!(m.path && !m.hash && m.hash_differs);
        assert!(
            rules("[[rule]]\nroute = \"direct\"")[0]
                .app_marks(&o)
                .is_none()
        );
    }

    #[test]
    fn app_entries_are_checked_and_round_trip() {
        let a = AppConfig {
            name: "steam".into(),
            path: Some("/usr/bin/steam".into()),
            sha256: Some(H1.into()),
            id: Some("flatpak:com.valvesoftware.Steam".into()),
            route: "direct".into(),
        };
        let text = toml::to_string(&a).unwrap();
        assert_eq!(toml::from_str::<AppConfig>(&text).unwrap(), a);
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<AppConfig>(&json).unwrap(), a);
        let bad = |f: &dyn Fn(&mut AppConfig)| {
            let mut b = a.clone();
            f(&mut b);
            b.validate().unwrap_err()
        };
        assert!(bad(&|b| b.name.clear()).contains("name"));
        assert!(bad(&|b| b.sha256 = Some("xyz".into())).contains("64 hex"));
        assert!(bad(&|b| b.id = Some("org.x".into())).contains("flatpak:"));
        assert!(
            bad(&|b| {
                b.path = None;
                b.sha256 = None;
                b.id = None
            })
            .contains("give its path")
        );
    }

    #[test]
    fn ip_ranges() {
        let r =
            &rules("[[rule]]\nips = [\"192.0.2.0/24\", \"198.51.100.7\"]\nroute = \"direct\"")[0];
        let ip = |a, b, c, d| Subject {
            ip: Some(Ipv4Addr::new(a, b, c, d)),
            ..Default::default()
        };
        assert!(r.matches(&ip(192, 0, 2, 200)));
        assert!(r.matches(&ip(198, 51, 100, 7)));
        assert!(!r.matches(&ip(198, 51, 100, 8)));
        assert!(!r.matches(&host("example.com")));
    }

    #[test]
    fn bad_values_are_errors() {
        let c = configs("[[rule]]\nips = [\"300.1.1.1\"]\nroute = \"direct\"");
        assert!(Rule::compile(0, &c[0]).unwrap_err().contains("not an IPv4"));
        let c = configs("[[rule]]\nports = [\"9-1\"]\nroute = \"direct\"");
        assert!(Rule::compile(0, &c[0]).is_err());
        let c = configs("[[rule]]\nusers = [\"no-such-user-zz\"]\nroute = \"direct\"");
        assert!(
            Rule::compile(0, &c[0])
                .unwrap_err()
                .contains(if cfg!(unix) {
                    "no such user"
                } else {
                    "aren't supported"
                })
        );
    }
}
