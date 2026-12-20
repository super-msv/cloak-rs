//! `cloak setup`: asks which VPN you have, takes the WireGuard file you
//! downloaded from it (or the values by hand), and writes the credentials
//! to a `.env` file that every cloak tool reads.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::Key;

enum Kind {
    /// A WireGuard config download: private key and address, maybe a
    /// preshared key.
    Conf {
        psk: Psk,
        address: Option<&'static str>,
    },
    /// An access token or a private key.
    Nord,
    /// Username and password.
    Pia,
}

#[derive(PartialEq)]
enum Psk {
    No,
    Optional,
    Required,
}

struct Provider {
    name: &'static str,
    /// The env file's name and the variables' prefix (upper-cased).
    id: &'static str,
    how: &'static str,
    kind: Kind,
}

const PROVIDERS: &[Provider] = &[
    Provider {
        name: "Mullvad",
        id: "mullvad",
        how: "Log in at https://mullvad.net/en/account/wireguard-config, generate a key,\n\
              pick any server and download the configuration file.",
        kind: Kind::Conf {
            psk: Psk::No,
            address: None,
        },
    },
    Provider {
        name: "Proton VPN",
        id: "proton",
        how: "At https://account.protonvpn.com/downloads, under WireGuard configuration,\n\
              create a config for any server and download it.",
        kind: Kind::Conf {
            psk: Psk::No,
            address: Some("10.2.0.2"),
        },
    },
    Provider {
        name: "IVPN",
        id: "ivpn",
        how: "In the IVPN Client Area, open WireGuard, add a key, then download a\n\
              config file (or note the private key and the IP address it shows).",
        kind: Kind::Conf {
            psk: Psk::Optional,
            address: None,
        },
    },
    Provider {
        name: "NordVPN",
        id: "nordvpn",
        how: "In Nord Account, open NordVPN → Access tokens\n\
              (https://my.nordaccount.com/dashboard/nordvpn/access-tokens/) and create one.",
        kind: Kind::Nord,
    },
    Provider {
        name: "Surfshark",
        id: "surfshark",
        how: "In Surfshark, open VPN → Manual setup → WireGuard, generate a key pair,\n\
              and download a config for any location (or copy the private key).",
        kind: Kind::Conf {
            psk: Psk::No,
            address: Some("10.14.0.2"),
        },
    },
    Provider {
        name: "Windscribe",
        id: "windscribe",
        how: "At https://windscribe.com/getconfig/wireguard, generate and download a\n\
              config for any location.",
        kind: Kind::Conf {
            psk: Psk::Required,
            address: None,
        },
    },
    Provider {
        name: "AirVPN",
        id: "airvpn",
        how: "In AirVPN's Client Area, open the Config Generator, choose WireGuard and\n\
              any server, and download the file.",
        kind: Kind::Conf {
            psk: Psk::Required,
            address: None,
        },
    },
    Provider {
        name: "OVPN",
        id: "ovpn",
        how: "In your OVPN account, download a WireGuard config for any server.",
        kind: Kind::Conf {
            psk: Psk::No,
            address: None,
        },
    },
    Provider {
        name: "AzireVPN",
        id: "azirevpn",
        how: "At https://www.azirevpn.com/cfg/wireguard, download a config for any\n\
              location.",
        kind: Kind::Conf {
            psk: Psk::No,
            address: None,
        },
    },
    Provider {
        name: "Private Internet Access",
        id: "pia",
        how: "You only need your PIA username (p1234567) and password.",
        kind: Kind::Pia,
    },
];

/// The prompts and answers: a terminal, or text in tests.
pub struct Prompt<R, W> {
    input: R,
    output: W,
}

impl Prompt<std::io::StdinLock<'static>, std::io::Stderr> {
    /// Questions on the terminal: read from stdin, written to stderr.
    pub fn terminal() -> Self {
        Prompt {
            input: std::io::stdin().lock(),
            output: std::io::stderr(),
        }
    }
}

impl<R: BufRead, W: Write> Prompt<R, W> {
    /// Questions read from `input` and written to `output` (tests, GUIs).
    pub fn new(input: R, output: W) -> Self {
        Prompt { input, output }
    }

    fn say(&mut self, text: &str) {
        let _ = writeln!(self.output, "{text}");
    }

    /// One trimmed answer; an error at the end of input.
    fn ask(&mut self, question: &str) -> Result<String, String> {
        let _ = write!(self.output, "{question} ");
        let _ = self.output.flush();
        let mut line = String::new();
        if self.input.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("cancelled".into());
        }
        Ok(line.trim().to_string())
    }

    fn yes(&mut self, question: &str, default: bool) -> Result<bool, String> {
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        let answer = self
            .ask(&format!("{question} {hint}"))?
            .to_ascii_lowercase();
        Ok(match answer.as_str() {
            "" => default,
            a => a.starts_with('y'),
        })
    }
}

/// A file dragged into a terminal arrives quoted, or with `\ ` escapes.
fn dragged_path(text: &str) -> Option<PathBuf> {
    let text = text.trim();
    let unquoted = ['"', '\'']
        .iter()
        .find_map(|q| text.strip_prefix(*q).and_then(|t| t.strip_suffix(*q)))
        .unwrap_or(text);
    let unquoted = unquoted.strip_prefix("file://").unwrap_or(unquoted);
    let path = PathBuf::from(unquoted);
    if path.is_file() || path.is_dir() {
        return Some(path);
    }
    let unescaped = PathBuf::from(unquoted.replace("\\ ", " "));
    (unescaped.is_file() || unescaped.is_dir()).then_some(unescaped)
}

/// The parts of a wg-quick file setup needs, without resolving anything.
#[derive(Default, PartialEq)]
pub struct Conf {
    /// `PrivateKey`.
    pub private_key: Option<String>,
    /// `Address`, each address without its prefix length.
    pub addresses: Vec<String>,
    /// `PresharedKey`.
    pub preshared_key: Option<String>,
    /// `Endpoint`.
    pub endpoint: Option<String>,
}

/// Shows whether a secret is there, never the secret itself.
fn redacted(v: &Option<String>) -> Option<&'static str> {
    v.as_ref().map(|_| "<redacted>")
}

// By hand, so the keys never reach a log or panic message.
impl std::fmt::Debug for Conf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conf")
            .field("private_key", &redacted(&self.private_key))
            .field("addresses", &self.addresses)
            .field("preshared_key", &redacted(&self.preshared_key))
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

/// Reads the values setup needs from a WireGuard (`wg-quick`) config file.
pub fn parse_conf(text: &str) -> Conf {
    let mut conf = Conf::default();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim().to_string());
        match (section.as_str(), key.as_str()) {
            ("[interface]", "privatekey") => conf.private_key = Some(value),
            ("[interface]", "address") => conf.addresses.extend(
                value
                    .split(',')
                    .map(|a| a.trim().split('/').next().unwrap_or("").to_string())
                    .filter(|a| !a.is_empty()),
            ),
            ("[peer]", "presharedkey") => conf.preshared_key = Some(value),
            ("[peer]", "endpoint") => conf.endpoint = Some(value),
            _ => {}
        }
    }
    conf
}

/// Marks the comment [`pin_endpoints`] keeps a server's name in.
const PINNED: &str = "# cloak setup looked up: Endpoint = ";

/// Writes the server's address in place of each `[Peer] Endpoint` given
/// as a name, keeping the name in a comment above it. Setup runs while the
/// network works; connecting may not: with a kill switch blocking
/// everything until the VPN is up, a name could only be looked up in the
/// clear, which it (rightly) blocks. Run again on a file it wrote, it
/// looks the name up afresh; if that fails, the old address stays.
///
/// `lookup` finds `host:port`'s address. Returns the new text and a line
/// for each name: what it became, or (an error) why it couldn't be looked
/// up.
pub fn pin_endpoints(
    text: &str,
    lookup: impl Fn(&str) -> Option<std::net::SocketAddr>,
) -> (String, Vec<Result<String, String>>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let mut section = String::new();
    // The name from our comment, for the Endpoint line after it.
    let mut pinned: Option<String> = None;
    for line in text.lines() {
        let bare = line.split('#').next().unwrap_or("").trim();
        if bare.starts_with('[') {
            section = bare.to_ascii_lowercase();
            pinned = None;
        }
        if let Some(name) = line.trim().strip_prefix(PINNED) {
            pinned = Some(name.trim().to_string());
            continue;
        }
        let value = bare
            .split_once('=')
            .filter(|(k, _)| section == "[peer]" && k.trim().eq_ignore_ascii_case("endpoint"))
            .map(|(_, v)| v.trim());
        let Some(value) = value else {
            if let Some(name) = pinned.take() {
                // Our comment, not followed by its Endpoint: keep it.
                out.push(format!("{PINNED}{name}"));
            }
            out.push(line.to_string());
            continue;
        };
        let name = match pinned.take() {
            Some(name) => name,
            None if value.parse::<std::net::SocketAddr>().is_ok() => {
                out.push(line.to_string());
                continue;
            }
            None => value.to_string(),
        };
        match lookup(&name) {
            Some(addr) => {
                notes.push(Ok(format!("{name} is {}", addr.ip())));
                out.push(format!("{PINNED}{name}"));
                out.push(format!("Endpoint = {addr}"));
            }
            None => {
                let kept = value.parse::<std::net::SocketAddr>().is_ok();
                notes.push(Err(if kept {
                    format!("couldn't look up {name}: keeping its address from before, {value}")
                } else {
                    format!(
                        "couldn't look up {name}: connecting will need a name lookup, which \
                         a kill switch blocks; write the server's IP address in Endpoint, \
                         or run setup again while online"
                    )
                }));
                if kept {
                    out.push(format!("{PINNED}{name}"));
                }
                out.push(line.to_string());
            }
        }
    }
    if let Some(name) = pinned {
        out.push(format!("{PINNED}{name}"));
    }
    let mut text_out = out.join("\n");
    if text.ends_with('\n') {
        text_out.push('\n');
    }
    (text_out, notes)
}

/// Looks `host:port` up as cloak's other lookups before a tunnel are made
/// (DNS over HTTPS unless `CLOAK_BOOTSTRAP_DNS=system`), an IPv4 address
/// first (what the tunnels' bootstrap uses, and what works on networks
/// without IPv6).
#[cfg(not(test))]
fn system_lookup(endpoint: &str) -> Option<std::net::SocketAddr> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let dns = crate::doh::BootstrapDns::from_env().ok()?;
    let addrs = crate::doh::lookup_blocking(host, &dns).ok()?;
    let ip = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first())?;
    Some(std::net::SocketAddr::new(*ip, port))
}

/// Tests look nothing up: `*.example` names are 192.0.2.1, others fail.
#[cfg(test)]
fn system_lookup(endpoint: &str) -> Option<std::net::SocketAddr> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    host.ends_with(".example")
        .then(|| std::net::SocketAddr::from(([192, 0, 2, 1], port)))
}

fn check_key(what: &str, key: &str) -> Result<(), String> {
    key.parse::<Key>()
        .map(|_| ())
        .map_err(|_| format!("that isn't a WireGuard {what} (44 characters ending in `=`)"))
}

/// Runs the questions and writes the answers into `dir`. Returns the
/// file written.
pub fn run<R: BufRead, W: Write>(p: &mut Prompt<R, W>, dir: &Path) -> Result<PathBuf, String> {
    p.say("Which VPN do you have?");
    for (i, provider) in PROVIDERS.iter().enumerate() {
        p.say(&format!("  {:>2}  {}", i + 1, provider.name));
    }
    p.say(&format!(
        "  {:>2}  Another provider: WireGuard .conf files you downloaded",
        PROVIDERS.len() + 1
    ));
    let choice: usize = loop {
        match p.ask(">")?.parse::<usize>() {
            Ok(n) if (1..=PROVIDERS.len() + 1).contains(&n) => break n,
            _ => p.say(&format!("Type a number from 1 to {}.", PROVIDERS.len() + 1)),
        }
    };
    if choice == PROVIDERS.len() + 1 {
        return conf_files(p, dir);
    }
    let provider = &PROVIDERS[choice - 1];
    let prefix = provider.id.to_ascii_uppercase();
    p.say("");
    p.say(provider.how);
    p.say("");

    let mut vars: Vec<(String, String)> = Vec::new();
    match &provider.kind {
        Kind::Conf { psk, address } => {
            let answer = p.ask(
                "Drag the downloaded .conf file into this window and press Enter\n\
                 (or paste the private key):",
            )?;
            let from_file = dragged_path(&answer).is_some();
            let conf = match dragged_path(&answer) {
                Some(path) if path.is_file() => {
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    let conf = parse_conf(&text);
                    if conf.private_key.is_none() {
                        return Err(format!(
                            "{} has no [Interface] PrivateKey: is it a WireGuard config?",
                            path.display()
                        ));
                    }
                    conf
                }
                Some(path) => return Err(format!("{} is a folder; drag one file", path.display())),
                None => Conf {
                    private_key: Some(answer),
                    ..Conf::default()
                },
            };
            let key = conf.private_key.unwrap_or_default();
            check_key("private key", &key)?;
            vars.push((format!("{prefix}_PRIVATE_KEY"), key));

            let mut addresses = conf.addresses.join(",");
            if addresses.is_empty() {
                addresses = match address {
                    Some(default) => {
                        let a =
                            p.ask(&format!("The address it gave you (Enter for {default}):"))?;
                        if a.is_empty() { default.to_string() } else { a }
                    }
                    None => p.ask("The IP address it gave you (Address, e.g. 10.64.1.2):")?,
                };
            }
            for a in addresses.split(',') {
                let a = a.trim().split('/').next().unwrap_or("");
                a.parse::<std::net::IpAddr>()
                    .map_err(|_| format!("`{a}` isn't an IP address"))?;
            }
            vars.push((format!("{prefix}_ADDRESS"), addresses));

            let mut preshared = conf.preshared_key;
            if preshared.is_none() && (!from_file || *psk == Psk::Required) {
                match psk {
                    Psk::Required => preshared = Some(p.ask("The preshared key (PresharedKey):")?),
                    Psk::Optional => {
                        let k = p.ask("The preshared key, if it shows one (Enter for none):")?;
                        preshared = (!k.is_empty()).then_some(k);
                    }
                    Psk::No => {}
                }
            }
            if let Some(k) = preshared.filter(|_| *psk != Psk::No) {
                check_key("preshared key", &k)?;
                vars.push((format!("{prefix}_PRESHARED_KEY"), k));
            }
        }
        Kind::Nord => {
            let token = p.ask("Paste the access token:")?;
            if token.len() < 20 || token.contains(char::is_whitespace) {
                return Err("that doesn't look like an access token".into());
            }
            vars.push(("NORDVPN_TOKEN".into(), token));
        }
        Kind::Pia => {
            let user = p.ask("Username:")?;
            if user.is_empty() {
                return Err("no username".into());
            }
            let pass = p.ask("Password (it shows as you type):")?;
            vars.push(("PIA_USER".into(), user));
            vars.push(("PIA_PASS".into(), pass));
        }
    }

    let countries =
        p.ask("Only use servers in some countries? Codes like ch,se (Enter for all):")?;
    if !countries.is_empty() {
        vars.push((format!("{prefix}_COUNTRY"), countries.to_ascii_lowercase()));
    }

    let file = dir.join(format!("{}.env", provider.id));
    if file.exists() && !p.yes(&format!("{} exists. Replace it?", file.display()), false)? {
        return Err("left it as it was".into());
    }
    write_env(&file, provider, &vars)?;
    Ok(file)
}

fn write_env(file: &Path, provider: &Provider, vars: &[(String, String)]) -> Result<(), String> {
    let mut text = format!(
        "# {} credentials, written by `cloak setup`. Keep this file private.\n",
        provider.name
    );
    for (k, v) in vars {
        text.push_str(&format!("{k}={v}\n"));
    }
    write_private(file, &text)
}

/// A provider setup knows, for a form (the desktop app's).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProviderInfo {
    /// Its ID, as used for its `.env` file name.
    pub id: &'static str,
    /// Its name, for people.
    pub name: &'static str,
    /// Where to get what it needs.
    pub how: &'static str,
    /// "conf" (a WireGuard file, or its private key), "token" or "login".
    pub needs: &'static str,
    /// Whether a preshared key is "no", "optional" or "required".
    pub preshared: &'static str,
    /// The address to assume when the file doesn't give one.
    pub default_address: Option<&'static str>,
    /// The `--obfuscate` modes its servers take ("tcp", "port").
    pub obfuscate: &'static [&'static str],
}

/// Every provider setup knows.
pub fn providers() -> Vec<ProviderInfo> {
    PROVIDERS
        .iter()
        .map(|p| {
            let (needs, preshared, default_address) = match &p.kind {
                Kind::Conf { psk, address } => (
                    "conf",
                    match psk {
                        Psk::No => "no",
                        Psk::Optional => "optional",
                        Psk::Required => "required",
                    },
                    *address,
                ),
                Kind::Nord => ("token", "no", None),
                Kind::Pia => ("login", "no", None),
            };
            ProviderInfo {
                id: p.id,
                name: p.name,
                how: p.how,
                needs,
                preshared,
                default_address,
                obfuscate: crate::cli::obfuscation_modes(p.id),
            }
        })
        .collect()
}

/// Settings for every provider at once, kept in `options.env`: multihop
/// across providers (`CLOAK_ENTRY`) and obfuscation (`CLOAK_OBFUSCATE`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Options {
    /// Enter through this provider: "ivpn", or "ivpn:ch,se" for those
    /// countries.
    pub entry: Option<String>,
    /// "tcp" or "port".
    pub obfuscate: Option<String>,
}

const OPTIONS_FILE: &str = "options.env";

/// The options saved in `dir` (none when there's no file).
pub fn options(dir: &Path) -> Options {
    let mut out = Options::default();
    let Ok(text) = crate::vault::read_to_string(&dir.join(OPTIONS_FILE)) else {
        return out;
    };
    for (k, v) in crate::envfile::parse(&text) {
        let v = Some(v).filter(|v| !v.is_empty());
        match k.as_str() {
            "CLOAK_ENTRY" => out.entry = v,
            "CLOAK_OBFUSCATE" => out.obfuscate = v,
            _ => {}
        }
    }
    out
}

/// Saves the options in `dir` (removing the file when there are none).
/// The tools read them at their next start.
pub fn save_options(dir: &Path, o: &Options) -> Result<(), String> {
    let entry = given(&o.entry).map(|e| e.to_ascii_lowercase());
    if let Some(e) = &entry {
        let (provider, countries) = e.split_once(':').unwrap_or((e, ""));
        let word = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        };
        if !word(provider.trim()) {
            return Err(format!("`{e}` isn't a provider, like ivpn or ivpn:ch"));
        }
        if !countries.is_empty() && !countries.split(',').all(|c| word(c.trim())) {
            return Err(format!(
                "`{countries}` isn't a list of countries, like ch,se"
            ));
        }
    }
    let obfuscate = given(&o.obfuscate).map(|m| m.to_ascii_lowercase());
    if let Some(m) = &obfuscate
        && !matches!(m.as_str(), "tcp" | "port")
    {
        return Err(format!("no obfuscation called `{m}`: tcp or port"));
    }
    let file = dir.join(OPTIONS_FILE);
    if entry.is_none() && obfuscate.is_none() {
        return match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    let mut text = String::from("# Options for every VPN provider, written by cloak.\n");
    if let Some(e) = entry {
        text.push_str(&format!("CLOAK_ENTRY={e}\n"));
    }
    if let Some(m) = obfuscate {
        text.push_str(&format!("CLOAK_OBFUSCATE={m}\n"));
    }
    write_private(&file, &text)
}

/// What a form gives for one provider.
#[derive(Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct Answers {
    /// A downloaded WireGuard config's text.
    pub conf: Option<String>,
    /// Or its parts.
    pub private_key: Option<String>,
    /// The in-tunnel address.
    pub address: Option<String>,
    /// The preshared key.
    pub preshared_key: Option<String>,
    /// NordVPN.
    pub token: Option<String>,
    /// Private Internet Access.
    pub user: Option<String>,
    /// Private Internet Access password.
    pub password: Option<String>,
    /// Only servers in these countries, like "ch,se".
    pub countries: Option<String>,
}

// By hand, so the secrets never reach a log or panic message.
impl std::fmt::Debug for Answers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answers")
            .field("conf", &redacted(&self.conf))
            .field("private_key", &redacted(&self.private_key))
            .field("address", &self.address)
            .field("preshared_key", &redacted(&self.preshared_key))
            .field("token", &redacted(&self.token))
            .field("user", &self.user)
            .field("password", &redacted(&self.password))
            .field("countries", &self.countries)
            .finish()
    }
}

fn given(v: &Option<String>) -> Option<String> {
    v.as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Saves a provider's credentials without asking (what [`run`] does in a
/// terminal), replacing what was there. Returns the file written.
pub fn save(dir: &Path, id: &str, a: &Answers) -> Result<PathBuf, String> {
    let provider = PROVIDERS
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("no provider `{id}`"))?;
    let prefix = provider.id.to_ascii_uppercase();
    let mut vars: Vec<(String, String)> = Vec::new();
    match &provider.kind {
        Kind::Conf { psk, address } => {
            let conf = given(&a.conf).map(|t| parse_conf(&t)).unwrap_or_default();
            let key = given(&a.private_key)
                .or(conf.private_key)
                .ok_or("that has no private key: is it a WireGuard config?")?;
            check_key("private key", &key)?;
            vars.push((format!("{prefix}_PRIVATE_KEY"), key));
            let addresses = given(&a.address)
                .or_else(|| (!conf.addresses.is_empty()).then(|| conf.addresses.join(",")))
                .or_else(|| address.map(str::to_string))
                .ok_or("the address it gave you is missing (Address, like 10.64.1.2)")?;
            for addr in addresses.split(',') {
                let addr = addr.trim().split('/').next().unwrap_or("");
                addr.parse::<std::net::IpAddr>()
                    .map_err(|_| format!("`{addr}` isn't an IP address"))?;
            }
            vars.push((format!("{prefix}_ADDRESS"), addresses));
            let preshared = given(&a.preshared_key).or(conf.preshared_key);
            match (psk, preshared) {
                (Psk::Required, None) => {
                    return Err("it needs the preshared key (PresharedKey) too".into());
                }
                (Psk::No, _) | (_, None) => {}
                (_, Some(k)) => {
                    check_key("preshared key", &k)?;
                    vars.push((format!("{prefix}_PRESHARED_KEY"), k));
                }
            }
        }
        Kind::Nord => {
            let token = given(&a.token).ok_or("paste the access token")?;
            if token.len() < 20 || token.contains(char::is_whitespace) {
                return Err("that doesn't look like an access token".into());
            }
            vars.push(("NORDVPN_TOKEN".into(), token));
        }
        Kind::Pia => {
            let user = given(&a.user).ok_or("no username")?;
            let pass = a.password.clone().unwrap_or_default();
            if pass.is_empty() {
                return Err("no password".into());
            }
            vars.push(("PIA_USER".into(), user));
            vars.push(("PIA_PASS".into(), pass));
        }
    }
    if let Some(c) = given(&a.countries) {
        vars.push((format!("{prefix}_COUNTRY"), c.to_ascii_lowercase()));
    }
    let file = dir.join(format!("{}.env", provider.id));
    write_env(&file, provider, &vars)?;
    Ok(file)
}

/// What's set up in `dir`: provider IDs with their names, and the
/// WireGuard config folders by name (as "wireguard:NAME").
pub fn configured(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for p in PROVIDERS {
        if dir.join(format!("{}.env", p.id)).is_file() {
            out.push((p.id.to_string(), p.name.to_string()));
        }
    }
    for name in wireguard_entries(dir)
        .iter()
        .filter_map(|e| e.split_once('=').map(|(n, _)| n.to_string()))
    {
        out.push((format!("wireguard:{name}"), name));
    }
    out
}

fn wireguard_entries(dir: &Path) -> Vec<String> {
    crate::vault::read_to_string(&dir.join("wireguard.env"))
        .ok()
        .and_then(|t| {
            crate::envfile::parse(&t)
                .into_iter()
                .find(|(k, _)| k == "CLOAK_WG_CONFIG")
                .map(|(_, v)| v.split(';').map(str::to_string).collect())
        })
        .unwrap_or_default()
}

/// Removes what [`save`] or [`save_configs`] wrote for `id` (from
/// [`configured`]).
pub fn forget(dir: &Path, id: &str) -> Result<(), String> {
    if let Some(name) = id.strip_prefix("wireguard:") {
        // A name `save_configs` would have made, so nothing outside the
        // folder can be named.
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("no provider `{id}`"));
        }
        let mut entries = wireguard_entries(dir);
        entries.retain(|e| !e.starts_with(&format!("{name}=")) && !e.is_empty());
        let _ = std::fs::remove_dir_all(dir.join("wireguard").join(name));
        let file = dir.join("wireguard.env");
        if entries.is_empty() {
            let _ = std::fs::remove_file(&file);
            return Ok(());
        }
        return write_wireguard_env(&file, &entries);
    }
    if !PROVIDERS.iter().any(|p| p.id == id) {
        return Err(format!("no provider `{id}`"));
    }
    match std::fs::remove_file(dir.join(format!("{id}.env"))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

fn write_wireguard_env(file: &Path, entries: &[String]) -> Result<(), String> {
    write_private(
        file,
        &format!(
            "# WireGuard config folders, written by `cloak setup`.\nCLOAK_WG_CONFIG={}\n",
            entries.join(";")
        ),
    )
}

/// Another provider, without asking: keeps these WireGuard configs (file
/// name and text) under `name`. Returns how many were complete.
pub fn save_configs(dir: &Path, name: &str, files: &[(String, String)]) -> Result<usize, String> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("a name of letters, digits, - and _".into());
    }
    let good: Vec<&(String, String)> = files
        .iter()
        .filter(|(_, text)| {
            let c = parse_conf(text);
            c.private_key.is_some() && c.endpoint.is_some() && !c.addresses.is_empty()
        })
        .collect();
    if good.is_empty() {
        return Err("no complete WireGuard configs among those".into());
    }
    let target = dir.join("wireguard").join(&name);
    std::fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    for (file, text) in &good {
        let file = Path::new(file)
            .file_name()
            .ok_or("a config without a file name")?;
        let (text, notes) = pin_endpoints(text, system_lookup);
        for note in notes {
            match note {
                Ok(n) => tracing::info!("{}: {n}", file.to_string_lossy()),
                Err(n) => tracing::warn!("{}: {n}", file.to_string_lossy()),
            }
        }
        write_private(&target.join(file), &text)?;
    }
    let mut entries = wireguard_entries(dir);
    entries.retain(|e| !e.starts_with(&format!("{name}=")) && !e.is_empty());
    entries.push(format!("{name}={}", target.display()));
    write_wireguard_env(&dir.join("wireguard.env"), &entries)?;
    Ok(good.len())
}

/// Another provider: copies its .conf files and points CLOAK_WG_CONFIG at
/// them.
fn conf_files<R: BufRead, W: Write>(p: &mut Prompt<R, W>, dir: &Path) -> Result<PathBuf, String> {
    p.say("");
    p.say(
        "Download your provider's WireGuard config files (docs/providers.md says\n\
         where for each provider).",
    );
    let answer = p.ask("Drag a .conf file, or a folder of them, into this window:")?;
    let source =
        dragged_path(&answer).ok_or_else(|| format!("`{answer}` isn't a file or folder"))?;
    let mut files = Vec::new();
    if source.is_dir() {
        for entry in std::fs::read_dir(&source).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
            {
                files.push(path);
            }
        }
    } else {
        files.push(source.clone());
    }
    files.sort();
    let mut good = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        let conf = parse_conf(&text);
        if conf.private_key.is_some() && conf.endpoint.is_some() && !conf.addresses.is_empty() {
            good.push((f, text));
        } else {
            p.say(&format!(
                "skipping {}: not a complete WireGuard config",
                f.display()
            ));
        }
    }
    if good.is_empty() {
        return Err("no WireGuard configs there".into());
    }
    let name = loop {
        let n = p.ask("A short name for this provider (letters, e.g. torguard):")?;
        let n = n.to_ascii_lowercase();
        if !n.is_empty()
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            break n;
        }
        p.say("Letters, digits, - and _ only.");
    };

    let target = dir.join("wireguard").join(&name);
    std::fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    for (f, text) in &good {
        let file_name = f.file_name().unwrap_or_default();
        // Server names become addresses, so connecting needs no lookup.
        let (text, notes) = pin_endpoints(text, system_lookup);
        for note in notes {
            let (Ok(n) | Err(n)) = note;
            p.say(&format!("{}: {n}", file_name.to_string_lossy()));
        }
        write_private(&target.join(file_name), &text)?;
    }

    // One variable lists every provider set up this way.
    let file = dir.join("wireguard.env");
    let mut entries: Vec<String> = crate::vault::read_to_string(&file)
        .ok()
        .and_then(|t| {
            crate::envfile::parse(&t)
                .into_iter()
                .find(|(k, _)| k == "CLOAK_WG_CONFIG")
                .map(|(_, v)| v.split(';').map(str::to_string).collect())
        })
        .unwrap_or_default();
    entries.retain(|e| !e.starts_with(&format!("{name}=")) && !e.is_empty());
    entries.push(format!("{name}={}", target.display()));
    write_private(
        &file,
        &format!(
            "# WireGuard config folders, written by `cloak setup`.\nCLOAK_WG_CONFIG={}\n",
            entries.join(";")
        ),
    )?;
    p.say(&format!(
        "Copied {} config(s) to {}",
        good.len(),
        target.display()
    ));
    Ok(file)
}

/// Writes a file only its owner can read, encrypted (see [`crate::vault`]).
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    crate::vault::write(path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PSK: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";

    #[test]
    fn debug_hides_secrets() {
        let a = Answers {
            private_key: Some(KEY.into()),
            preshared_key: Some(PSK.into()),
            token: Some("tok-secret".into()),
            user: Some("p123".into()),
            password: Some("hunter2".into()),
            ..Answers::default()
        };
        let shown = format!("{a:?}");
        for secret in [KEY, PSK, "tok-secret", "hunter2"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("p123"));
        let conf = parse_conf(&format!("[Interface]\nPrivateKey = {KEY}\n"));
        assert!(!format!("{conf:?}").contains(KEY));
    }

    #[test]
    fn saves_from_a_form() {
        let d = dir("form");
        let conf = format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.64.1.2/32\n[Peer]\nEndpoint = 1.2.3.4:51820\n"
        );
        let a = Answers {
            conf: Some(conf.clone()),
            countries: Some("CH,se".into()),
            ..Answers::default()
        };
        let file = save(&d, "mullvad", &a).unwrap();
        let text = crate::vault::read_to_string(&file).unwrap();
        assert!(text.contains(&format!("MULLVAD_PRIVATE_KEY={KEY}")));
        assert!(text.contains("MULLVAD_ADDRESS=10.64.1.2"));
        assert!(text.contains("MULLVAD_COUNTRY=ch,se"));
        // Windscribe needs the preshared key.
        assert!(
            save(
                &d,
                "windscribe",
                &Answers {
                    conf: Some(conf.clone()),
                    ..Answers::default()
                }
            )
            .is_err()
        );
        let with_psk = Answers {
            conf: Some(conf.clone()),
            preshared_key: Some(PSK.into()),
            ..Answers::default()
        };
        save(&d, "windscribe", &with_psk).unwrap();
        // Proton has a default address.
        let key_only = Answers {
            private_key: Some(KEY.into()),
            ..Answers::default()
        };
        assert!(
            crate::vault::read_to_string(&save(&d, "proton", &key_only).unwrap())
                .unwrap()
                .contains("PROTON_ADDRESS=10.2.0.2")
        );
        assert!(
            save(
                &d,
                "mullvad",
                &Answers {
                    private_key: Some("nope".into()),
                    ..Answers::default()
                }
            )
            .is_err()
        );
        assert_eq!(
            save_configs(
                &d,
                "TorGuard",
                &[
                    ("a.conf".into(), conf.clone()),
                    ("b.conf".into(), "junk".into())
                ]
            )
            .unwrap(),
            1
        );
        let ids: Vec<String> = configured(&d).into_iter().map(|(id, _)| id).collect();
        assert_eq!(
            ids,
            ["mullvad", "proton", "windscribe", "wireguard:torguard"]
        );
        forget(&d, "wireguard:torguard").unwrap();
        forget(&d, "proton").unwrap();
        let ids: Vec<String> = configured(&d).into_iter().map(|(id, _)| id).collect();
        assert_eq!(ids, ["mullvad", "windscribe"]);
        assert!(
            providers()
                .iter()
                .any(|p| p.id == "pia" && p.needs == "login")
        );
    }

    #[test]
    fn options_round_trip() {
        let d = dir("options");
        assert_eq!(options(&d), Options::default());
        let o = Options {
            entry: Some("IVPN:ch,se".into()),
            obfuscate: Some("port".into()),
        };
        save_options(&d, &o).unwrap();
        let text = crate::vault::read_to_string(&d.join("options.env")).unwrap();
        assert!(text.contains("CLOAK_ENTRY=ivpn:ch,se\n"), "{text}");
        let back = options(&d);
        assert_eq!(back.entry.as_deref(), Some("ivpn:ch,se"));
        assert_eq!(back.obfuscate.as_deref(), Some("port"));
        for bad in [
            Options {
                obfuscate: Some("stealth".into()),
                ..Options::default()
            },
            Options {
                entry: Some(":ch".into()),
                ..Options::default()
            },
            Options {
                entry: Some("ivpn\nLD_PRELOAD=x".into()),
                ..Options::default()
            },
        ] {
            assert!(save_options(&d, &bad).is_err(), "{bad:?}");
        }
        save_options(&d, &Options::default()).unwrap();
        assert!(!d.join("options.env").exists());
        assert!(
            providers()
                .iter()
                .any(|p| p.id == "mullvad" && p.obfuscate == ["tcp", "port"])
        );
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-setup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn answer(dir: &Path, answers: &str) -> Result<(PathBuf, String), String> {
        let mut out = Vec::new();
        let mut p = Prompt::new(answers.as_bytes(), &mut out);
        let file = run(&mut p, dir)?;
        let text = crate::vault::read_to_string(&file).unwrap();
        Ok((file, text))
    }

    #[test]
    fn a_dragged_config() {
        let d = dir("drag");
        let conf = d.join("my wg.conf");
        std::fs::write(
            &conf,
            format!(
                "[Interface]\nPrivateKey = {KEY}\nAddress = 10.64.1.2/32,fc00::2/128\n\
                 [Peer]\nPublicKey = {KEY}\nPresharedKey = {PSK}\nEndpoint = 1.2.3.4:51820\n"
            ),
        )
        .unwrap();
        // Windscribe (6) wants the preshared key; the path comes quoted.
        let (file, text) = answer(&d, &format!("6\n'{}'\nch,SE\n", conf.display())).unwrap();
        assert_eq!(file, d.join("windscribe.env"));
        assert!(text.contains(&format!("WINDSCRIBE_PRIVATE_KEY={KEY}\n")));
        assert!(text.contains("WINDSCRIBE_ADDRESS=10.64.1.2,fc00::2\n"));
        assert!(text.contains(&format!("WINDSCRIBE_PRESHARED_KEY={PSK}\n")));
        assert!(text.contains("WINDSCRIBE_COUNTRY=ch,se\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Read back the way the tools do.
        let vars = crate::envfile::parse(&text);
        assert_eq!(vars.len(), 4);
    }

    #[test]
    fn a_pasted_key_with_a_default_address() {
        let d = dir("paste");
        // Surfshark (5): key pasted, Enter for the usual address.
        let (_, text) = answer(&d, &format!("x\n5\n{KEY}\n\n\n")).unwrap();
        assert!(text.contains("SURFSHARK_ADDRESS=10.14.0.2\n"));
        assert!(!text.contains("COUNTRY"));
        // IVPN (3) asks for its optional preshared key.
        let (_, text) = answer(&d, &format!("3\n{KEY}\n10.0.0.9\n{PSK}\n\n")).unwrap();
        assert!(text.contains(&format!("IVPN_PRESHARED_KEY={PSK}\n")));
        // A bad key is refused.
        assert!(
            answer(&d, "1\nnot-a-key\n")
                .unwrap_err()
                .contains("private key")
        );
        // An existing file is kept unless you say so.
        assert!(answer(&d, &format!("5\n{KEY}\n\n\nn\n")).is_err());
    }

    #[test]
    fn other_providers_files() {
        let d = dir("files");
        let src = d.join("downloads");
        std::fs::create_dir_all(&src).unwrap();
        for n in ["a", "b"] {
            std::fs::write(
                src.join(format!("{n}.conf")),
                format!(
                    "[Interface]\nPrivateKey={KEY}\nAddress=10.0.0.2/32\n\
                     [Peer]\nPublicKey={KEY}\nEndpoint=vpn-{n}.example:51820\n"
                ),
            )
            .unwrap();
        }
        std::fs::write(src.join("notes.conf"), "hello").unwrap();
        let conf_dir = d.join("cfg");
        let (file, text) =
            answer(&conf_dir, &format!("11\n{}\nTorGuard\n", src.display())).unwrap();
        assert_eq!(file, conf_dir.join("wireguard.env"));
        let target = conf_dir.join("wireguard").join("torguard");
        assert!(target.join("a.conf").is_file() && target.join("b.conf").is_file());
        assert!(!target.join("notes.conf").exists());
        assert!(text.contains(&format!("CLOAK_WG_CONFIG=torguard={}\n", target.display())));
        // Server names were looked up then, so connecting needs no lookup.
        let saved = crate::vault::read_to_string(&target.join("a.conf")).unwrap();
        assert!(saved.contains("\nEndpoint = 192.0.2.1:51820\n"), "{saved}");
        assert!(saved.contains(&format!("{PINNED}vpn-a.example:51820\n")));
        // A second provider is added to the same list.
        let (_, text) = answer(
            &conf_dir,
            &format!("11\n{}\nother\n", src.join("a.conf").display()),
        )
        .unwrap();
        let value = crate::envfile::parse(&text).remove(0).1;
        assert_eq!(value.split(';').count(), 2);
    }

    #[test]
    fn endpoint_names_become_addresses() {
        let conf = "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n\n\
                    [Peer]\nPublicKey = p\nEndpoint = vpn.example:51820 # main\n";
        let to = |a: &'static str| move |_: &str| Some(a.parse().unwrap());
        let (text, notes) = pin_endpoints(conf, to("192.0.2.5:51820"));
        assert_eq!(notes, [Ok("vpn.example:51820 is 192.0.2.5".to_string())]);
        assert!(text.ends_with(&format!(
            "[Peer]\nPublicKey = p\n{PINNED}vpn.example:51820\nEndpoint = 192.0.2.5:51820\n"
        )));
        // Both parsers read the address, and ignore the comment.
        assert_eq!(
            parse_conf(&text).endpoint.as_deref(),
            Some("192.0.2.5:51820")
        );

        // Again (`cloak setup` on its own copy): looked up afresh.
        let (again, notes) = pin_endpoints(&text, to("192.0.2.9:51820"));
        assert_eq!(notes, [Ok("vpn.example:51820 is 192.0.2.9".to_string())]);
        assert_eq!(again, text.replace("192.0.2.5", "192.0.2.9"));
        // Offline: the old address stays, with its name.
        let (offline, notes) = pin_endpoints(&text, |_| None);
        assert_eq!(offline, text);
        assert!(
            notes[0]
                .as_ref()
                .unwrap_err()
                .contains("keeping its address")
        );

        // A name that can't be looked up stays, and says what to do.
        let (kept, notes) = pin_endpoints(conf, |_| None);
        assert_eq!(kept, conf);
        assert!(
            notes[0]
                .as_ref()
                .unwrap_err()
                .contains("IP address in Endpoint")
        );

        // Addresses, and Endpoint outside [Peer], are left alone.
        let plain = "[Interface]\nEndpoint = x.example:1\n[Peer]\nEndpoint = [2001:db8::1]:51820";
        let (same, notes) = pin_endpoints(plain, |_| panic!("no lookup"));
        assert_eq!((same.as_str(), notes.len()), (plain, 0));
    }
}
