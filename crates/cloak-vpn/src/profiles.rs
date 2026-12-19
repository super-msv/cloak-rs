//! VPN profiles: TOML tables (and `cloak-vpn set` changes) turned into the
//! same options the command line tools take.

use std::collections::BTreeMap;

use clap::Parser;
use cloak_reqwest::Connector;
use cloak_reqwest::cli::VpnArgs;

/// Option name (dashes) → values. A flag is `["true"]`.
pub type Options = BTreeMap<String, Vec<String>>;

#[derive(Parser)]
#[command(no_binary_name = true, name = "profile")]
struct ProfileArgs {
    #[command(flatten)]
    vpn: VpnArgs,
}

/// Reads a `[profiles.NAME]` table.
pub fn from_table(table: &toml::Table) -> Result<Options, String> {
    let mut out = Options::new();
    for (key, value) in table {
        let key = key.replace('_', "-");
        let values = match value {
            toml::Value::Array(items) => items.iter().map(scalar).collect::<Result<_, _>>(),
            v => scalar(v).map(|s| vec![s]),
        }
        .map_err(|e| format!("{key}: {e}"))?;
        out.insert(key, values);
    }
    Ok(out)
}

fn scalar(v: &toml::Value) -> Result<String, String> {
    match v {
        toml::Value::String(s) => Ok(s.clone()),
        toml::Value::Integer(i) => Ok(i.to_string()),
        toml::Value::Float(f) => Ok(f.to_string()),
        toml::Value::Boolean(b) => Ok(b.to_string()),
        _ => Err("expected a string, number, true/false or a list of them".into()),
    }
}

/// Reads command-line style options: `--country ch`, `--country=ch,de`,
/// `--sticky`.
pub fn from_args(args: &[String]) -> Result<Options, String> {
    let mut out = Options::new();
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args[i].strip_prefix("--") else {
            return Err(format!(
                "unexpected `{}`: options look like --country ch",
                args[i]
            ));
        };
        let (key, value) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => match args.get(i + 1).filter(|n| !n.starts_with("--")) {
                Some(v) => {
                    i += 1;
                    (arg.to_string(), v.clone())
                }
                None => (arg.to_string(), "true".into()),
            },
        };
        out.entry(key).or_default().push(value);
        i += 1;
    }
    Ok(out)
}

/// Options `set` may change over the control socket (which control_group
/// members can use): which servers, not credentials, nor other files for
/// root to read.
const SETTABLE: &[&str] = &[
    "country",
    "provider",
    "entry",
    "obfuscate",
    "provider-weight",
    "strategy",
    "sticky",
    "no-shuffle",
    "tor",
    "tor-over-vpn",
    "quantum-resistant",
    "pq",
];
/// Provider options settable the same way, by their ending
/// (`ivpn-country`, `mullvad-multihop`, …).
const SETTABLE_ENDINGS: &[&str] = &[
    "-country",
    "-entry-country",
    "-port",
    "-multihop",
    "-secure-core",
    "-free-only",
    "-owned-only",
    "-p2p",
    "-port-forward-only",
];
/// Options naming files: only inside `env_dir`, as in its *.env files.
const PATHS: &[&str] = &["wg-config", "proton-dir"];

/// Checks changes that came over the control socket: only `SETTABLE`
/// options, and files only inside `env_dir` (/etc/cloak), which only root
/// can change.
pub fn check_settable(changes: &Options, env_dir: &std::path::Path) -> Result<(), String> {
    let root = env_dir.canonicalize().ok();
    for (key, values) in changes {
        if PATHS.contains(&key.as_str()) {
            for value in values.iter().flat_map(|v| v.split(';')) {
                let path = value.split_once('=').map_or(value, |(_, p)| p);
                let inside = std::path::Path::new(path)
                    .canonicalize()
                    .ok()
                    .zip(root.as_ref())
                    .is_some_and(|(p, root)| p.starts_with(root));
                if !inside {
                    return Err(format!(
                        "--{key} {path}: the system VPN only reads files inside {}",
                        env_dir.display()
                    ));
                }
            }
        } else if !SETTABLE.contains(&key.as_str())
            && !SETTABLE_ENDINGS.iter().any(|e| key.ends_with(e))
        {
            return Err(format!(
                "--{key} can't be changed with `set`: put it in the config's \
                 [profiles] or, for credentials, in {}/*.env",
                env_dir.display()
            ));
        }
    }
    Ok(())
}

/// The profile's options with changes applied: a changed option replaces
/// the profile's value entirely.
pub fn merge(base: &Options, changes: &Options) -> Options {
    let mut out = base.clone();
    for (k, v) in changes {
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Turns options into arguments for clap.
pub fn to_args(options: &Options) -> Vec<String> {
    let mut args = Vec::new();
    for (key, values) in options {
        for v in values {
            match v.as_str() {
                "true" => args.push(format!("--{key}")),
                "false" => {}
                _ => args.push(format!("--{key}={v}")),
            }
        }
    }
    args
}

/// Checks options without connecting anywhere.
pub fn parse(options: &Options) -> Result<VpnArgs, String> {
    ProfileArgs::try_parse_from(to_args(options))
        .map(|p| p.vpn)
        .map_err(|e| {
            e.to_string()
                .lines()
                .next()
                .unwrap_or("bad option")
                .trim_start_matches("error: ")
                .to_string()
        })
}

/// Fetches the profile's servers and makes its connector. Its tunnels'
/// packets get `bypass`, so they go around cloak-vpn's own routing.
pub async fn build(
    options: &Options,
    bypass: Option<cloak_reqwest::Bypass>,
    bootstrap: Option<cloak_reqwest::Bootstrap>,
    api_through: Option<Connector>,
    lookups: &cloak_reqwest::doh::BootstrapDns,
) -> Result<Connector, String> {
    let args = parse(options)?;
    let mut builder = args.builder()?;
    // `[dns] bootstrap`, unless the profile says otherwise.
    if args.bootstrap_dns.is_empty() {
        builder = builder.bootstrap_dns(lookups.clone());
    }
    if let Some(bypass) = bypass {
        builder = builder.bypass(bypass);
    }
    if let Some(bootstrap) = bootstrap {
        builder = builder.bootstrap(bootstrap);
    }
    if let Some(connector) = api_through {
        builder = builder.api_through(connector);
    }
    builder.build_connector().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_and_args() {
        let table: toml::Table =
            toml::from_str("country = [\"ch\", \"de\"]\nsticky = 600\nivpn_multihop = true\nproton_free_only = false").unwrap();
        let base = from_table(&table).unwrap();
        assert_eq!(base["country"], ["ch", "de"]);
        let changes =
            from_args(&["--country".into(), "us".into(), "--strategy=random".into()]).unwrap();
        let merged = merge(&base, &changes);
        assert_eq!(
            to_args(&merged),
            [
                "--country=us",
                "--ivpn-multihop",
                "--sticky=600",
                "--strategy=random"
            ]
        );
        assert!(from_args(&["ch".into()]).is_err());
    }

    #[test]
    fn only_server_choices_are_settable() {
        let env = std::env::temp_dir().join(format!("cloak-settable-{}", std::process::id()));
        std::fs::create_dir_all(env.join("wg")).unwrap();
        let ok = from_args(&[
            "--country=ch".into(),
            "--mullvad-multihop".into(),
            "--ivpn-entry-country=se".into(),
            "--strategy".into(),
            "random".into(),
            format!("--wg-config=warp={}", env.join("wg").display()),
        ])
        .unwrap();
        check_settable(&ok, &env).unwrap();
        for bad in [
            "--ivpn-key=abc",
            "--pia-pass=x",
            "--nordvpn-token=x",
            "--wg-config=/etc/shadow",
            "--proton-dir=/root",
            "--list-endpoints",
        ] {
            let changes = from_args(&[bad.into()]).unwrap();
            assert!(check_settable(&changes, &env).is_err(), "{bad}");
        }
        // Out of the folder through `..`.
        let sneaky = from_args(&[format!("--wg-config={}/../..", env.display())]).unwrap();
        assert!(check_settable(&sneaky, &env).is_err());
        std::fs::remove_dir_all(&env).unwrap();
    }

    #[test]
    fn options_are_checked() {
        let ok = from_args(&["--country".into(), "ch".into()]).unwrap();
        assert_eq!(parse(&ok).unwrap().country, ["ch"]);
        let bad = from_args(&["--contry".into(), "ch".into()]).unwrap();
        assert!(parse(&bad).unwrap_err().contains("--contry"));
    }

    #[test]
    fn post_quantum_in_a_profile() {
        for line in ["pq = true", "quantum_resistant = true"] {
            let table: toml::Table = toml::from_str(line).unwrap();
            assert!(
                parse(&from_table(&table).unwrap())
                    .unwrap()
                    .quantum_resistant,
                "{line}"
            );
        }
        let table: toml::Table = toml::from_str("pq = false").unwrap();
        assert!(
            !parse(&from_table(&table).unwrap())
                .unwrap()
                .quantum_resistant
        );
    }
}
