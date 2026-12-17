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
    pub fn terminal() -> Self {
        Prompt {
            input: std::io::stdin().lock(),
            output: std::io::stderr(),
        }
    }
}

impl<R: BufRead, W: Write> Prompt<R, W> {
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
#[derive(Debug, Default, PartialEq)]
pub struct Conf {
    pub private_key: Option<String>,
    pub addresses: Vec<String>,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
}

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
    let mut text = format!(
        "# {} credentials, written by `cloak setup`. Keep this file private.\n",
        provider.name
    );
    for (k, v) in &vars {
        text.push_str(&format!("{k}={v}\n"));
    }
    write_private(&file, &text)?;
    Ok(file)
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
        write_private(&target.join(file_name), text)?;
    }

    // One variable lists every provider set up this way.
    let file = dir.join("wireguard.env");
    let mut entries: Vec<String> = std::fs::read_to_string(&file)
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

/// Writes a file only its owner (and, on Windows, administrators) can read.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(fail)?;
    }
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(fail)?;
    file.write_all(text.as_bytes()).map_err(fail)?;
    drop(file);
    #[cfg(windows)]
    restrict(path)?;
    Ok(())
}

/// Windows: no inherited access; the current user, SYSTEM and
/// Administrators only.
#[cfg(windows)]
fn restrict(path: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let user = std::env::var("USERNAME").unwrap_or_default();
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path).args([
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:F",
        "/grant:r",
        "*S-1-5-32-544:F",
    ]);
    if !user.is_empty() {
        cmd.args(["/grant:r", &format!("{user}:F")]);
    }
    let out = cmd
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| format!("icacls: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "restricting {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stdout).trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PSK: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";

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
        let text = std::fs::read_to_string(&file).unwrap();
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
        // A second provider is added to the same list.
        let (_, text) = answer(
            &conf_dir,
            &format!("11\n{}\nother\n", src.join("a.conf").display()),
        )
        .unwrap();
        let value = crate::envfile::parse(&text).remove(0).1;
        assert_eq!(value.split(';').count(), 2);
    }
}
