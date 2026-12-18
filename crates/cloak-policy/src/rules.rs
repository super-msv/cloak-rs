//! Matching connections against the configured rules.

#[cfg(unix)]
use std::ffi::CString;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Route names with a fixed meaning; anything else names a VPN profile.
pub const DIRECT: &str = "direct";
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UserRef {
    Uid(u32),
    Name(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortRef {
    Port(u16),
    Range(String),
}

/// What a connection is known to be.
#[derive(Debug, Default, Clone)]
pub struct Subject {
    /// The host name it was looked up by (None for a connection to an IP).
    pub host: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub port: u16,
    pub owner: Option<Owner>,
}

/// The process that opened a connection.
#[derive(Debug, Default, Clone)]
pub struct Owner {
    pub uid: u32,
    pub pid: Option<u32>,
    /// Full path of the executable.
    pub exe: Option<String>,
    /// The systemd unit from its cgroup, e.g. `app-firefox-1234.scope`.
    pub unit: Option<String>,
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
    Profile(String),
    Direct,
    Block,
}

impl Route {
    pub fn parse(name: &str) -> Route {
        match name {
            DIRECT => Route::Direct,
            BLOCK => Route::Block,
            profile => Route::Profile(profile.to_string()),
        }
    }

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
    pub label: String,
    hosts: Vec<String>,
    programs: Vec<String>,
    uids: Vec<u32>,
    units: Vec<String>,
    nets: Vec<(u32, u32)>,
    ports: Vec<(u16, u16)>,
    pub route: Route,
}

impl Rule {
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
            route: Route::parse(&r.route),
            label,
        })
    }

    /// Whether matching needs the owning process's executable or unit
    /// (expensive to find), not just its uid.
    pub fn needs_process(&self) -> bool {
        !self.programs.is_empty() || !self.units.is_empty()
    }

    pub fn needs_owner(&self) -> bool {
        self.needs_process() || !self.uids.is_empty()
    }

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
