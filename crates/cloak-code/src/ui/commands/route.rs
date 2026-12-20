//! `/route`: switch the way cloud traffic leaves, mid-session: the VPN (in
//! a country from your cloak-vpn settings, or one you type), Tor, directly
//! (in the warning colour, after a question that says what it exposes), or
//! not at all (offline mode). The model, the sandbox's proxy, the web
//! tools, MCP servers, hooks and messages through the relay all follow;
//! the footer and `/status` show it.

use super::{Command, Cx, Flow};
use crate::net::CloudPlan;
use crate::setup::App;
use crate::ui::dialogs::{ask_text, choose};
use crate::ui::picker::{Item, List};
use crate::ui::status::Facts;
use crate::ui::text::{St, paint};

/// `/route`.
pub const ROUTE: Command = Command {
    name: "route",
    aliases: &[],
    help: "switch the way cloud traffic goes: VPN country, Tor, direct, local only",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

/// What a row of the picker does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// This cloud plan.
    Plan(CloudPlan),
    /// The VPN in a country to type.
    OtherCountry,
    /// Offline mode.
    LocalOnly,
}

/// What exposes what, for each row: who sees what.
pub fn sees(c: &Choice) -> &'static str {
    match c {
        Choice::Plan(CloudPlan::Vpn(_)) | Choice::OtherCountry => {
            "providers and sites see a VPN exit's address, not yours"
        }
        Choice::Plan(CloudPlan::Tor) => "providers and sites see a Tor exit (slower)",
        Choice::Plan(CloudPlan::Direct) => "providers and sites see your IP address",
        Choice::LocalOnly => "nothing leaves this machine: a local model only",
    }
}

/// The picker's rows: the VPN (any country, then each of `countries`),
/// another country, Tor, direct, local only.
pub fn choices(countries: &[String]) -> Vec<(String, Choice)> {
    let mut v = vec![("VPN".to_string(), Choice::Plan(CloudPlan::Vpn(Vec::new())))];
    for c in countries {
        v.push((
            format!("VPN {c}"),
            Choice::Plan(CloudPlan::Vpn(vec![c.clone()])),
        ));
    }
    v.push(("VPN, another country…".into(), Choice::OtherCountry));
    v.push(("Tor".into(), Choice::Plan(CloudPlan::Tor)));
    v.push(("Direct".into(), Choice::Plan(CloudPlan::Direct)));
    v.push(("Local only".into(), Choice::LocalOnly));
    v
}

/// Countries named in your settings: the command line's `--country`, and
/// every `…country` in cloak-vpn's profiles (`cloak-vpn` config).
pub fn countries(app: &App) -> Vec<String> {
    let mut v: Vec<String> = app.network.vpn_args().country;
    if let Ok(c) = cloak_vpn::config::Config::load(&cloak_vpn::config::default_path()) {
        for table in c.profiles.values() {
            for (k, val) in table {
                if !k.ends_with("country") {
                    continue;
                }
                let vals: Vec<String> = match val {
                    toml::Value::String(s) => vec![s.clone()],
                    toml::Value::Array(a) => a
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                };
                v.extend(vals);
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for c in v {
        for c in c.split(',') {
            let c = c.trim().to_ascii_lowercase();
            if !c.is_empty() && !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

fn args(app: &App) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = countries(app)
        .into_iter()
        .map(|c| (format!("vpn:{c}"), format!("the VPN, exit in {c}")))
        .collect();
    v.insert(0, ("vpn".into(), "the VPN".into()));
    v.push(("tor".into(), "Tor".into()));
    v.push(("direct".into(), "directly: your IP address shows".into()));
    v.push(("local".into(), "nothing leaves this machine".into()));
    v
}

/// A route by name: `vpn`, `vpn:ch`, `tor`, `direct`, `local`.
pub fn parse(s: &str) -> Option<Choice> {
    let s = s.trim().to_ascii_lowercase();
    Some(match s.as_str() {
        "vpn" => Choice::Plan(CloudPlan::Vpn(Vec::new())),
        "tor" => Choice::Plan(CloudPlan::Tor),
        "direct" => Choice::Plan(CloudPlan::Direct),
        "local" | "local-only" | "offline" => Choice::LocalOnly,
        _ => {
            let c = s.strip_prefix("vpn:").or_else(|| s.strip_prefix("vpn "))?;
            if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_alphabetic()) {
                return None;
            }
            Choice::Plan(CloudPlan::Vpn(vec![c.to_string()]))
        }
    })
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let pal = ui.pal;
    let now = if app.network.is_offline() {
        Choice::LocalOnly
    } else {
        match app.network.plan() {
            Ok(p) => Choice::Plan(p),
            Err(_) => Choice::OtherCountry,
        }
    };
    let choice = match args.first() {
        Some(a) => match parse(&args.join(" ")) {
            Some(c) => c,
            None => {
                ui.error(&format!(
                    "`{a}` isn't a route: vpn, vpn:CC (a country code), tor, direct, local"
                ));
                return Flow::Continue;
            }
        },
        None => {
            let rows = choices(&countries(app));
            let items = rows
                .iter()
                .map(|(label, c)| {
                    let mut it = Item::new(label.clone(), sees(c));
                    it.current = *c == now;
                    it.warn = *c == Choice::Plan(CloudPlan::Direct);
                    it
                })
                .collect();
            let title = format!(
                "Route for cloud traffic (now {})",
                if app.network.is_offline() {
                    "local only".to_string()
                } else {
                    app.network
                        .plan()
                        .map(|p| crate::net::plan_label(&p))
                        .unwrap_or_else(|e| format!("none: {e}"))
                }
            );
            let Some(i) = choose(ui, keys, List::new(&title, items)).await else {
                return Flow::Continue;
            };
            rows[i].1.clone()
        }
    };
    let choice = match choice {
        Choice::OtherCountry => {
            let Some(c) = ask_text(ui, keys, "Exit country (a two-letter code, e.g. ch)").await
            else {
                return Flow::Continue;
            };
            match parse(&format!("vpn:{c}")) {
                Some(c) => c,
                None => {
                    ui.error(&format!(
                        "`{c}` isn't a country code (two letters, e.g. ch)"
                    ));
                    return Flow::Continue;
                }
            }
        }
        c => c,
    };
    if choice == now {
        ui.say(vec!["That's the route already.".into()]);
        return Flow::Continue;
    }
    let plan = match choice {
        Choice::LocalOnly => {
            return super::run(app, ui, keys, "offline on").await;
        }
        Choice::Plan(p) => p,
        Choice::OtherCountry => return Flow::Continue,
    };
    if app.network.is_offline() {
        ui.error("offline mode is on: /offline off first (it asks), then /route");
        return Flow::Continue;
    }
    if plan == CloudPlan::Direct {
        let warn = |s: &str| paint(s, St::fg(pal.warn()).bold(), &pal);
        ui.say(vec![
            warn("Directly, nothing hides your address:"),
            "  the model's provider, the sites the web tools fetch and the servers commands".into(),
            "  connect to see your IP address; your network and ISP see which hosts you reach."
                .into(),
        ]);
        let items = vec![Item::new("Keep the current route", "nothing changes"), {
            let mut it = Item::new("Connect directly", "your IP address shows");
            it.warn = true;
            it
        }];
        if choose(ui, keys, List::new("Connect directly?", items)).await != Some(1) {
            ui.say(vec!["The route stays as it was.".into()]);
            return Flow::Continue;
        }
    }
    match app.reroute(&plan) {
        Ok(()) => {
            ui.facts = Facts::from_app(app);
            let label = crate::net::plan_label(&plan);
            let st = if plan == CloudPlan::Direct {
                St::fg(pal.warn()).bold()
            } else {
                St::fg(pal.accent())
            };
            let model = if app.route.starts_with("local") {
                " (the model stays on this machine)"
            } else {
                ""
            };
            ui.say(vec![format!(
                "{} Cloud traffic now goes {}{model}: {}",
                paint("✓", St::fg(pal.ok()), &pal),
                paint(&format!("⇄ {label}"), st, &pal),
                sees(&Choice::Plan(plan.clone()))
            )]);
        }
        Err(e) => ui.error(&format!("the route didn't change: {e}")),
    }
    Flow::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_by_name() {
        assert_eq!(parse("vpn"), Some(Choice::Plan(CloudPlan::Vpn(vec![]))));
        assert_eq!(
            parse("vpn:CH"),
            Some(Choice::Plan(CloudPlan::Vpn(vec!["ch".into()])))
        );
        assert_eq!(parse("tor"), Some(Choice::Plan(CloudPlan::Tor)));
        assert_eq!(parse("direct"), Some(Choice::Plan(CloudPlan::Direct)));
        assert_eq!(parse("local"), Some(Choice::LocalOnly));
        assert_eq!(parse("vpn:switzerland"), None);
        assert_eq!(parse("nowhere"), None);
        let rows = choices(&["ch".into(), "se".into()]);
        let labels: Vec<&str> = rows.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            labels,
            [
                "VPN",
                "VPN ch",
                "VPN se",
                "VPN, another country…",
                "Tor",
                "Direct",
                "Local only"
            ]
        );
        assert!(sees(&Choice::Plan(CloudPlan::Direct)).contains("your IP address"));
    }
}
