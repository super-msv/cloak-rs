//! What's taken out of a message before it leaves for the model, and the
//! preview that shows it (`ctrl+p`, `[privacy] preview_redactions`).
//!
//! Every message goes through [`redact`] on its way to the model
//! ([`crate::agent::ToolHost::redact_outgoing`]):
//!
//! - the value of every credential cloak knows (cloak-code's secrets and
//!   provider keys, and the credentials cloak-agents keeps), as is,
//!   base64 or percent-encoded, becomes `[credential NAME]`, for any
//!   model;
//! - for a model off this machine, paths under your home folder become
//!   `~/...` (`[privacy] redact_home`, on by default), so your user name
//!   doesn't go with them. The tools read `~/...` back as your home. With
//!   it, this machine's name, its machine ID and your user name
//!   ([`Identity`]) become `sandbox`, `[machine id]` and `user`, the way
//!   commands in the sandbox see them.
//!
//! The same goes for what tools return to a cloud model, and for the
//! system prompt (whose paths are always written `~/...`, see
//! [`shown_path`]).
//!
//! The preview lists what [`redact`] found, by name: a credential shows as
//! `[credential NAME]`, never its value.

use std::path::Path;

/// `path` as the model is shown it: under your home as `~/...`, else as
/// it is. Never your home folder's own name.
pub fn shown_path(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME").filter(|h| h.len() > 1)
        && let Ok(r) = path.strip_prefix(&home)
    {
        return if r.as_os_str().is_empty() {
            "~".into()
        } else {
            format!("~/{}", r.to_string_lossy())
        };
    }
    path.to_string_lossy().into_owned()
}

/// What names you or this machine in text: your home folder, user name,
/// host name and machine ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// Your home folder (`HOME`).
    pub home: Option<String>,
    /// Your user name.
    pub user: Option<String>,
    /// This machine's name.
    pub host: Option<String>,
    /// This machine's ID (`/etc/machine-id`).
    pub machine_id: Option<String>,
}

/// User names too common to say who anyone is, and too common a word to
/// take out of text.
const COMMON_USERS: &[&str] = &[
    "root", "user", "admin", "test", "dev", "ubuntu", "debian", "fedora", "pi", "build", "runner",
    "vagrant", "guest", "node", "app", "docker", "ec2-user", "centos", "alpine", "nobody", "home",
    "src", "code", "main",
];

impl Identity {
    /// This machine's and your own, as cloak-code runs.
    pub fn this_machine() -> Identity {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let file = |p: &str| {
            std::fs::read_to_string(p)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        Identity {
            home: env("HOME"),
            user: env("USER")
                .or_else(|| env("LOGNAME"))
                .or_else(|| env("USERNAME")),
            host: file("/proc/sys/kernel/hostname")
                .or_else(|| file("/etc/hostname"))
                .or_else(|| env("HOSTNAME"))
                .or_else(|| env("COMPUTERNAME")),
            machine_id: file("/etc/machine-id").or_else(|| file("/var/lib/dbus/machine-id")),
        }
    }
}

/// `text` with `word` (standing alone: not inside a longer name) written
/// `with`, case-insensitively, and how many times.
fn replace_word(text: &str, word: &str, with: &str) -> (String, usize) {
    if word.is_empty() {
        return (text.to_string(), 0);
    }
    let lower = text.to_ascii_lowercase();
    let w = word.to_ascii_lowercase();
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let mut out = String::with_capacity(text.len());
    let mut n = 0;
    let mut at = 0;
    while let Some(i) = lower[at..].find(&w).map(|i| i + at) {
        let end = i + w.len();
        let before = text[..i].chars().next_back().is_none_or(|c| !part(c));
        let after = text[end..].chars().next().is_none_or(|c| !part(c));
        out.push_str(&text[at..i]);
        if before && after {
            out.push_str(with);
            n += 1;
        } else {
            out.push_str(&text[i..end]);
        }
        at = end;
    }
    out.push_str(&text[at..]);
    (out, n)
}

/// How outgoing messages are treated now: set by the session when the
/// model or the settings change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outgoing {
    /// The model is off this machine (cloud, or a CLI agent).
    pub cloud: bool,
    /// Paths under home become `~/...` for a cloud model.
    pub redact_home: bool,
}

impl Default for Outgoing {
    fn default() -> Outgoing {
        Outgoing {
            cloud: false,
            redact_home: true,
        }
    }
}

/// One kind of thing taken out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// A credential's value: shown by its name only.
    Credential(String),
    /// Your home folder in a path (shown as `~`).
    Home,
    /// Your user name (shown as `user`).
    User,
    /// This machine's name (shown as `sandbox`).
    Host,
    /// This machine's ID.
    MachineId,
    /// Something that looks like a secret (the exfiltration guard's
    /// well-known formats: a private key, an API key...) but isn't a
    /// credential cloak knows, so it isn't replaced: said, by kind only.
    LooksLike(String),
}

impl Found {
    /// As the preview lists it: `[credential NAME]`, `/home/… → ~`.
    pub fn label(&self) -> String {
        match self {
            Found::Credential(n) => format!("[credential {n}]"),
            Found::Home => "your home folder in paths → ~".into(),
            Found::User => "your user name → user".into(),
            Found::Host => "this machine's name → sandbox".into(),
            Found::MachineId => "this machine's ID → [machine id]".into(),
            Found::LooksLike(what) => format!(
                "⚠ not redacted: {what} (not a credential cloak knows: /secrets add NAME \
                 stores it, then it's replaced)"
            ),
        }
    }
}

/// A message after [`redact`], and what was taken out of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redacted {
    /// What goes to the model.
    pub text: String,
    /// What was found, each with how many times.
    pub found: Vec<(Found, usize)>,
}

impl Redacted {
    /// How many credential values were replaced.
    pub fn credentials(&self) -> usize {
        self.found
            .iter()
            .filter(|(f, _)| matches!(f, Found::Credential(_)))
            .map(|(_, n)| n)
            .sum()
    }
}

/// `text` with credentials taken out (by `scrub`, which writes each as
/// `[credential NAME]`) and, if `home` is given, the home folder in
/// paths.
pub fn redact(text: &str, scrub: impl Fn(&str) -> String, home: Option<&str>) -> Redacted {
    let id = home.map(|h| Identity {
        home: Some(h.to_string()),
        ..Identity::default()
    });
    redact_with(text, scrub, id.as_ref())
}

/// `text` with what names you or this machine (`id`, when given) taken
/// out, besides credentials: see [`redact`].
pub fn redact_with(text: &str, scrub: impl Fn(&str) -> String, id: Option<&Identity>) -> Redacted {
    let mut r = redact_credentials(text, scrub);
    if let Some(id) = id {
        let (t, found) = mask(&r.text, id);
        r.text = t;
        r.found.extend(found);
    }
    r
}

/// `text` with `id`'s home folder as `~`, its machine ID, host name and
/// user name as the sandbox shows them; and what was found.
pub fn mask(text: &str, id: &Identity) -> (String, Vec<(Found, usize)>) {
    let mut out = text.to_string();
    let mut found = Vec::new();
    if let Some(home) = id
        .home
        .as_deref()
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| h.len() > 1)
    {
        let (t, n) = home_to_tilde(&out, home);
        if n > 0 {
            out = t;
            found.push((Found::Home, n));
        }
    }
    if let Some(m) = id.machine_id.as_deref().filter(|m| m.len() >= 16) {
        let (t, n) = replace_word(&out, m, "[machine id]");
        if n > 0 {
            out = t;
            found.push((Found::MachineId, n));
        }
    }
    if let Some(h) = id.host.as_deref().filter(|h| {
        h.len() >= 3
            && !h.eq_ignore_ascii_case("localhost")
            && !h.eq_ignore_ascii_case(crate::sandbox::NEUTRAL_HOST)
    }) {
        // `laptop.lan` as well as `laptop`.
        let mut n = 0;
        for name in [Some(h), h.split('.').next().filter(|s| *s != h)]
            .into_iter()
            .flatten()
            .filter(|s| s.len() >= 3)
        {
            let (t, k) = replace_word(&out, name, crate::sandbox::NEUTRAL_HOST);
            out = t;
            n += k;
        }
        if n > 0 {
            found.push((Found::Host, n));
        }
    }
    if let Some(u) = id.user.as_deref().filter(|u| {
        u.len() >= 3
            && !COMMON_USERS.contains(&u.to_ascii_lowercase().as_str())
            && !u.eq_ignore_ascii_case(crate::sandbox::NEUTRAL_USER)
    }) {
        let (t, n) = replace_word(&out, u, crate::sandbox::NEUTRAL_USER);
        if n > 0 {
            out = t;
            found.push((Found::User, n));
        }
    }
    (out, found)
}

fn redact_credentials(text: &str, scrub: impl Fn(&str) -> String) -> Redacted {
    let out = scrub(text);
    let mut found = credentials_found(text, &out);
    // What the guard would call a secret that no scrubber knew.
    for f in cloak_agents::guard::check_text(&out, None) {
        if f.kind == cloak_agents::guard::Kind::Format {
            found.push((Found::LooksLike(f.what), 1));
        }
    }
    Redacted { text: out, found }
}

/// The credentials a scrubber took out of `before` to make `after`: each
/// `[credential NAME]` that wasn't there already, by name, with counts.
pub fn credentials_found(before: &str, after: &str) -> Vec<(Found, usize)> {
    let (text, out) = (before, after);
    let mut found: Vec<(Found, usize)> = Vec::new();
    // Each `[credential NAME]` that wasn't in the text already.
    let mark = "[credential ";
    let mut names: Vec<(String, usize)> = Vec::new();
    for (i, _) in out.match_indices(mark) {
        let rest = &out[i + mark.len()..];
        if let Some(end) = rest.find(']') {
            let name = rest[..end].to_string();
            match names.iter_mut().find(|(n, _)| *n == name) {
                Some((_, c)) => *c += 1,
                None => names.push((name, 1)),
            }
        }
    }
    for (name, n) in names {
        let before = text.matches(&format!("{mark}{name}]")).count();
        if n > before {
            found.push((Found::Credential(name), n - before));
        }
    }
    found
}

/// `text` with `home` at the start of a path (followed by `/` or the
/// path's end) written `~`, and how many times.
fn home_to_tilde(text: &str, home: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut n = 0;
    let mut rest = text;
    while let Some(i) = rest.find(home) {
        let after = &rest[i + home.len()..];
        let ends = after
            .chars()
            .next()
            .is_none_or(|c| c == '/' || c.is_whitespace() || "\"'`),;:]>".contains(c));
        let starts = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric() && c != '/' && c != '.' && c != '_');
        out.push_str(&rest[..i]);
        if ends && starts {
            out.push('~');
            n += 1;
        } else {
            out.push_str(home);
        }
        rest = after;
    }
    out.push_str(rest);
    (out, n)
}

/// The preview's lines (plain text): what will be taken out of a message
/// to `provider` (`route`: how it travels), by name only.
pub fn preview_lines(r: &Redacted, provider: &str, route: &str) -> Vec<String> {
    let mut v = vec![format!("Before this goes to {provider} ({route}):")];
    if r.found.is_empty() {
        v.push("  nothing to redact: no credential cloak knows, no home-folder path".into());
    }
    for (f, n) in &r.found {
        let times = if *n == 1 {
            String::new()
        } else {
            format!(" ×{n}")
        };
        v.push(format!("  {}{times}", f.label()));
    }
    v.push(format!(
        "  {} characters go, {} credential value{} replaced",
        r.text.chars().count(),
        r.credentials(),
        if r.credentials() == 1 { "" } else { "s" }
    ));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::Scrubber;
    use cloak_reqwest::vault::Zeroizing;

    fn scrubber(pairs: &[(&str, &str)]) -> Scrubber {
        Scrubber::new(
            pairs
                .iter()
                .map(|(n, v)| (n.to_string(), Zeroizing::new(v.to_string())))
                .collect(),
        )
    }

    #[test]
    fn credentials_by_name_never_value() {
        let s = scrubber(&[
            ("GITHUB_TOKEN", "ghp_abcdef123456"),
            ("DB", "hunter2hunter2"),
        ]);
        let r = redact(
            "use ghp_abcdef123456 and ghp_abcdef123456, db hunter2hunter2",
            |t| s.scrub(t),
            None,
        );
        assert_eq!(
            r.text,
            "use [credential GITHUB_TOKEN] and [credential GITHUB_TOKEN], db [credential DB]"
        );
        assert_eq!(
            r.found,
            vec![
                (Found::Credential("GITHUB_TOKEN".into()), 2),
                (Found::Credential("DB".into()), 1)
            ]
        );
        assert_eq!(r.credentials(), 3);
        let lines = preview_lines(&r, "Anthropic", "VPN ch").join("\n");
        assert!(lines.contains("[credential GITHUB_TOKEN] ×2"), "{lines}");
        assert!(
            !lines.contains("ghp_") && !lines.contains("hunter2"),
            "{lines}"
        );
        // A secret format no scrubber knows is said, not replaced.
        let r = redact(
            "key ghp_0123456789abcdefghij0123456789abcd",
            |t| s.scrub(t),
            None,
        );
        assert_eq!(r.credentials(), 0);
        assert!(matches!(&r.found[0].0, Found::LooksLike(w) if w.contains("GitHub token")));
        // A marker already typed isn't counted.
        let r = redact("[credential DB] is fine", |t| s.scrub(t), None);
        assert!(r.found.is_empty());
    }

    #[test]
    fn home_paths() {
        let r = redact(
            "see /home/ann/Code/x.rs and /home/ann, not /home/anna/y or /x/home/ann",
            str::to_string,
            Some("/home/ann"),
        );
        assert_eq!(
            r.text,
            "see ~/Code/x.rs and ~, not /home/anna/y or /x/home/ann"
        );
        assert_eq!(r.found, vec![(Found::Home, 2)]);
        assert!(redact("/home/ann/x", str::to_string, None).found.is_empty());
        assert!(redact("/x", str::to_string, Some("/")).found.is_empty());
    }

    #[test]
    fn identity_is_masked() {
        let id = Identity {
            home: Some("/home/zqxann".into()),
            user: Some("zqxann".into()),
            host: Some("zqx-laptop.lan".into()),
            machine_id: Some("0123456789abcdef0123456789abcdef".into()),
        };
        let text = "uid=1000(zqxann) zqxann@zqx-laptop /home/zqxann/p zqx-laptop.lan \
                    0123456789ABCDEF0123456789ABCDEF zqxanna zqx-laptops";
        let (t, found) = mask(text, &id);
        assert_eq!(
            t,
            "uid=1000(user) user@sandbox ~/p sandbox [machine id] zqxanna zqx-laptops"
        );
        let kinds: Vec<&Found> = found.iter().map(|(f, _)| f).collect();
        for k in [Found::Home, Found::MachineId, Found::Host, Found::User] {
            assert!(kinds.contains(&&k), "{found:?}");
        }
        // Common names aren't words to take out (nor do they say who).
        let common = Identity {
            user: Some("dev".into()),
            host: Some("localhost".into()),
            ..Identity::default()
        };
        assert_eq!(mask("dev on localhost", &common).0, "dev on localhost");
        // Through redact_with, after credentials.
        let r = redact_with("zqxann", str::to_string, Some(&id));
        assert_eq!(r.text, "user");
        assert_eq!(redact_with("zqxann", str::to_string, None).text, "zqxann");
    }

    #[test]
    fn paths_shown_from_home() {
        if let Some(h) = std::env::var_os("HOME").filter(|h| h.len() > 1) {
            let p = Path::new(&h).join("Code/x");
            assert_eq!(shown_path(&p), "~/Code/x");
            assert_eq!(shown_path(Path::new(&h)), "~");
        }
        assert_eq!(shown_path(Path::new("/srv/x")), "/srv/x");
    }
}
