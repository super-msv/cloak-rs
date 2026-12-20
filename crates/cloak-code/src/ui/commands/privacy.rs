//! `/privacy`: what's kept from a cloud model in this session, and the
//! switches for it. `/privacy on|off` turns placeholders for personal
//! data on or off ([`crate::placeholders`]), `/privacy map` lists the
//! values swapped so far and their placeholders, `/privacy secret-output
//! hide|redact|show` sets what the model gets of a command that used a
//! saved secret. Each lasts for the session; `[privacy]` in code.toml
//! sets them for good.

use super::{Command, Cx, Flow};
use crate::config::SecretOutput;
use crate::setup::App;

/// `/privacy`.
pub const PRIVACY: Command = Command {
    name: "privacy",
    aliases: &["placeholders"],
    help: "personal data as placeholders for cloud models, secret commands' output",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(_: &App) -> Vec<(String, String)> {
    vec![
        (
            "on".into(),
            "swap emails, phones, IPs, IBANs, cards, addresses for placeholders".into(),
        ),
        ("off".into(), "send them as they are".into()),
        ("map".into(), "the values swapped so far".into()),
        (
            "secret-output".into(),
            "hide|redact|show: a secret-using command's output".into(),
        ),
    ]
}

/// The lines `/privacy` shows.
pub fn report(
    hide: &crate::placeholders::Settings,
    cloud: bool,
    swapped: usize,
    secret: SecretOutput,
) -> Vec<String> {
    let mut v = vec![format!(
        "Placeholders: {}{}",
        if hide.on { "on" } else { "off" },
        match (hide.on, cloud) {
            (true, true) => format!(
                " — emails, phone numbers, IP addresses, IBANs, card numbers, street addresses{} \
                 go to the model as <EMAIL_1>... ({swapped} value{} swapped so far: /privacy map)",
                if hide.names.is_empty() && hide.terms.is_empty() {
                    String::new()
                } else {
                    let n = hide.names.len() + hide.terms.len();
                    format!(" and {n} name{} or term{} you listed", plural(n), plural(n))
                },
                plural(swapped)
            ),
            (true, false) => " (the model is on this machine: nothing is swapped)".into(),
            (false, _) => " — /privacy on swaps personal data for placeholders".into(),
        }
    )];
    v.push(format!(
        "A command that used a saved secret: {}",
        match secret {
            SecretOutput::Hide => "hide (the model gets only how it ended and its length)",
            SecretOutput::Redact => "redact (secret values and what looks like a secret taken out)",
            SecretOutput::Show => "show (saved secret values taken out, the rest as it is)",
        }
    ));
    v.push(
        "Pattern matching can't find a name you didn't list, an address in an unusual form, \
         a date of birth or an ID number: [privacy] names and terms in code.toml add yours."
            .into(),
    );
    v
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let host = app.agent.host.clone();
    match args.first().map(String::as_str) {
        None => {
            let hide = host.hide.lock().unwrap().clone();
            let cloud = host.outgoing.lock().unwrap().cloud;
            let n = host.placeholders.lock().unwrap().len();
            let secret = *host.secret_output.lock().unwrap();
            ui.say(report(&hide, cloud, n, secret));
        }
        Some(w @ ("on" | "off")) => {
            host.hide.lock().unwrap().on = w == "on";
            ui.notice(if w == "on" {
                "Placeholders on for this session: personal data goes to a cloud model as \
                 <EMAIL_1>..., and comes back as the real values. ([privacy] placeholders = \
                 true keeps it on.)"
            } else {
                "Placeholders off for this session: personal data goes as it is."
            });
        }
        Some("map") => {
            let map = host.placeholders.lock().unwrap().clone();
            if map.is_empty() {
                ui.say(vec![
                    "No value has been swapped for a placeholder yet.".into(),
                ]);
            } else {
                let mut lines = vec![format!(
                    "{} value{} swapped (kept with the session, never sent):",
                    map.len(),
                    if map.len() == 1 { "" } else { "s" }
                )];
                for e in &map.entries {
                    lines.push(
                        cloak_reqwest::safe::line(&format!(
                            "  {:<14} {} ({})",
                            e.placeholder(),
                            e.value,
                            e.kind.label()
                        ))
                        .into_owned(),
                    );
                }
                ui.say(lines);
            }
        }
        Some("secret-output" | "secret_output") => {
            let o = match args.get(1).map(String::as_str) {
                Some("hide") => SecretOutput::Hide,
                Some("redact") => SecretOutput::Redact,
                Some("show") => SecretOutput::Show,
                _ => {
                    ui.error("usage: /privacy secret-output hide|redact|show");
                    return Flow::Continue;
                }
            };
            *host.secret_output.lock().unwrap() = o;
            ui.notice(&format!(
                "For this session, a command that used a saved secret: {}.",
                args[1]
            ));
        }
        Some(other) => ui.error(&format!(
            "/privacy takes on, off, map or secret-output, not `{other}`"
        )),
    }
    Flow::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_says_what_and_what_not() {
        let mut hide = crate::placeholders::Settings::default();
        let r = report(&hide, true, 0, SecretOutput::Redact).join("\n");
        assert!(r.contains("Placeholders: off"), "{r}");
        assert!(r.contains("can't find"), "{r}");
        hide.on = true;
        hide.names = vec!["Ann".into()];
        let r = report(&hide, true, 3, SecretOutput::Hide).join("\n");
        assert!(
            r.contains("1 name or term you listed") && r.contains("3 values"),
            "{r}"
        );
        assert!(r.contains("hide (the model"), "{r}");
        let r = report(&hide, false, 0, SecretOutput::Show).join("\n");
        assert!(r.contains("on this machine"), "{r}");
    }
}
