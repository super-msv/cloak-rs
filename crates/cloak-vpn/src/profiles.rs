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
) -> Result<Connector, String> {
    let args = parse(options)?;
    let mut builder = args.builder()?;
    if let Some(bypass) = bypass {
        builder = builder.bypass(bypass);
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
    fn options_are_checked() {
        let ok = from_args(&["--country".into(), "ch".into()]).unwrap();
        assert_eq!(parse(&ok).unwrap().country, ["ch"]);
        let bad = from_args(&["--contry".into(), "ch".into()]).unwrap();
        assert!(parse(&bad).unwrap_err().contains("--contry"));
    }
}
