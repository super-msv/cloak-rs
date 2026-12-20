//! `/model`: pick a provider, then its model; or name them. Moving is in
//! place when it can be, with a new conversation (after asking) when a
//! CLI agent (the claude or codex CLI) is on either side. A CLI agent's
//! row shows its disclosure: your account identifies you to its vendor.

use super::{Command, Cx, Flow};
use crate::net::Tone;
use crate::setup::App;
use crate::ui::dialogs::{ask_text, choose, confirm};
use crate::ui::input::Keys;
use crate::ui::models::{self, cli_model, now_using};
use crate::ui::notices::cli_notice;
use crate::ui::picker::{Item, List};
use crate::ui::state::Ui;
use crate::ui::status::Facts;
use crate::ui::text::{St, paint};

/// `/model`.
pub const MODEL: Command = Command {
    name: "model",
    aliases: &[],
    help: "pick a provider and model",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

/// Providers, and the current provider's models.
fn args(app: &App) -> Vec<(String, String)> {
    let mut model = Vec::new();
    if let Some(p) = app.config.provider(&app.provider) {
        for c in models::choices(&app.provider, &p, None) {
            if let Some(v) = c.value {
                model.push((
                    v,
                    format!("model for {} · {}", models::label(&app.provider), c.note),
                ));
            }
        }
    }
    for n in app.config.provider_names() {
        let p = app.config.provider(&n).unwrap_or_default();
        let m = if let Some(s) = p.kind.and_then(crate::cli_backend::spec) {
            format!("your {} CLI", s.program)
        } else {
            p.model.unwrap_or_default()
        };
        model.push((n.clone(), format!("{} · {m}", models::label(&n))));
    }
    model
}

/// `/model ARGS`: a provider and maybe a model, or a model of this
/// provider. Anything else says what would work.
async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Some(bad) = args.iter().find(|a| a.starts_with('-')) {
        ui.error(&format!(
            "unknown option `{bad}`: try /model to pick, or /model PROVIDER [MODEL] (e.g. /model ollama qwen3-coder)"
        ));
        return Flow::Continue;
    }
    match args.as_slice() {
        [] => pick_model(app, ui, keys).await,
        [p, rest @ ..] if rest.len() <= 1 && app.config.provider(p).is_some() => {
            let p = p.to_string();
            use_model(app, ui, keys, &p, rest.first().map(|m| m.to_string())).await;
        }
        [m] => {
            let p = app.provider.clone();
            use_model(app, ui, keys, &p, Some(m.to_string())).await;
        }
        _ => ui.error(&format!(
            "/model takes a provider and a model, e.g. /model ollama qwen3-coder (`{}` isn't a provider: /model lists them)",
            args[0]
        )),
    }
    Flow::Continue
}

/// Puts a rebuilt app in place of the current one (saved first), and
/// tells the user what changed.
pub fn replace_app(app: &mut App, ui: &mut Ui, new: App) {
    let _ = app.save();
    let old_warnings = app.warnings.clone();
    let same = new.provider == app.provider;
    *app = new;
    ui.host = app.agent.host.clone();
    ui.cli = app.cli.clone();
    ui.privacy.network = Some(app.network.clone());
    ui.facts = Facts::from_app(app);
    ui.editor.args = super::arg_menu(app);
    if !same {
        cli_notice(app, ui);
    }
    for w in app.warnings.clone() {
        if !old_warnings.contains(&w) {
            ui.warning(&w);
        }
    }
}

/// "Now Claude · Claude Opus 5.5 (claude-opus-5-5) · VPN ch".
fn say_now(app: &App, ui: &mut Ui) {
    let pal = ui.pal;
    let route_st = if app.tone == Tone::Warning {
        St::fg(pal.warn()).bold()
    } else {
        St::fg(pal.accent())
    };
    ui.say(vec![format!(
        "{} Now {} · {}",
        paint("✓", St::fg(pal.ok()), &pal),
        now_using(app),
        paint(&app.route, route_st, &pal)
    )]);
    // A cloud provider's privacy label, the first time it's used.
    if !app.route.starts_with("local") && !ui.privacy.labelled.contains(&app.provider) {
        ui.privacy.labelled.push(app.provider.clone());
        if let Some(p) = app.config.provider(&app.provider) {
            let l = crate::config::privacy_label(&app.provider, &p, app.tone == Tone::Warning);
            ui.say(vec![paint(&format!("Privacy: {l}"), St::dim(), &pal)]);
        }
    }
}

/// Moves to a provider and model: in place when it can, with a new
/// conversation (after asking) when the claude CLI is on either side.
async fn use_model(
    app: &mut App,
    ui: &mut Ui,
    keys: &mut Keys,
    provider: &str,
    model: Option<String>,
) {
    // Offline mode: only a model on this machine.
    let local = app
        .config
        .provider(provider)
        .is_some_and(|p| crate::setup::is_local(&p));
    if app.network.is_offline() && !local && provider != "fake" {
        ui.error(&format!(
            "{} leaves this machine, and offline mode is on: /offline off first (it asks), or \
             pick a local model",
            models::label(provider)
        ));
        return;
    }
    // The same CLI agent, another model: it carries on with its own
    // conversation.
    if provider == app.provider
        && let Some(c) = app.cli.clone()
    {
        c.set_model(model.clone()).await;
        app.agent.session.model = model.clone().unwrap_or_else(|| "default".into());
        ui.facts = Facts::from_app(app);
        say_now(app, ui);
        return;
    }
    if app.needs_new_conversation(provider) {
        let to = app
            .config
            .provider(provider)
            .and_then(|p| p.kind)
            .and_then(crate::cli_backend::spec);
        let q = match (to, &app.cli) {
            (Some(s), _) => format!(
                "The {} CLI runs its own conversation, so this starts a new one. The current one is saved: /resume brings it back.",
                s.program
            ),
            (None, Some(c)) => format!(
                "Leaving the {} CLI starts a new conversation. The current one is saved: /resume brings it back.",
                c.spec().program
            ),
            (None, None) => {
                "This starts a new conversation. The current one is saved: /resume brings it back."
                    .to_string()
            }
        };
        if !confirm(ui, keys, vec![q, "Start the new conversation?".into()]).await {
            return;
        }
        ui.busy(format!("Starting {}…", models::label(provider)));
        ui.in_turn = true;
        ui.frame();
        let r = app
            .rebuild(Some(provider), model.as_deref(), crate::setup::Resume::New)
            .await;
        ui.in_turn = false;
        ui.spinner = None;
        match r {
            Ok(new) => {
                replace_app(app, ui, new);
                check_ready(app, ui).await;
                say_now(app, ui);
            }
            Err(e) => ui.error(&format!("couldn't start {}: {e}", models::label(provider))),
        }
        return;
    }
    match app.switch(provider, model.as_deref()).await {
        Ok(()) => {
            ui.facts = Facts::from_app(app);
            ui.editor.args = super::arg_menu(app);
            check_ready(app, ui).await;
            say_now(app, ui);
        }
        Err(e) => ui.error(&e),
    }
}

/// After moving to a provider: what it still needs, if anything.
async fn check_ready(app: &App, ui: &mut Ui) {
    let Some(p) = app.config.provider(&app.provider) else {
        return;
    };
    let program = models::program(&app.options.self_prefix);
    if let models::State::Needs(what) =
        models::state(&app.provider, &p, &app.secrets, program).await
    {
        ui.warning(&format!("{}: {what}.", models::label(&app.provider)));
    }
}

/// `/model` with nothing after it: a provider, then its model.
async fn pick_model(app: &mut App, ui: &mut Ui, keys: &mut Keys) {
    let program = models::program(&app.options.self_prefix);
    ui.busy("Checking what's ready…");
    ui.in_turn = true;
    ui.frame();
    let rows = models::rows(&app.config, &app.secrets, program).await;
    ui.in_turn = false;
    ui.spinner = None;
    let items: Vec<Item> = rows
        .iter()
        .map(|(name, label, st, model)| {
            let mut detail = Vec::new();
            if name == &app.provider {
                match &app.cli {
                    Some(c) => detail.push(cli_model(c.as_ref(), false)),
                    None => detail.push(app.agent.session.model.clone()),
                }
            } else if let Some(m) = model
                && st.ready()
            {
                detail.push(m.clone());
            }
            detail.push(st.text().to_string());
            let pconf = app.config.provider(name).unwrap_or_default();
            let local = crate::setup::is_local(&pconf) || name == "fake";
            if app.network.is_offline() && !local {
                detail.push("(leaves this machine)".into());
            }
            let mut it = Item::new(label.clone(), detail.join(" · "));
            it.current = name == &app.provider;
            // What the provider sees, in a sentence (yours, if you wrote one).
            it.preview = vec![format!(
                "Privacy: {}",
                crate::config::privacy_label(name, &pconf, app.network.is_direct())
            )];
            if let Some(s) = pconf.kind.and_then(crate::cli_backend::spec) {
                it.preview.push(s.disclosure.to_string());
            }
            it
        })
        .collect();
    let title = format!("Model provider (now {})", now_using(app));
    let Some(i) = choose(ui, keys, List::new(&title, items)).await else {
        return;
    };
    let (name, label, st, _) = rows[i].clone();
    if !st.ready() {
        ui.error(&format!("{label} {}. Then /model again.", st.text()));
        return;
    }
    let p = app.config.provider(&name).unwrap_or_default();
    let installed = models::installed(&name, &p).await;
    let mut choices = models::choices(&name, &p, installed.as_deref());
    // What the running CLI agent offers (the codex CLI lists its models).
    if name == app.provider
        && let Some(c) = &app.cli
    {
        for (id, note) in c.models().await {
            if !choices
                .iter()
                .any(|x| x.value.as_deref() == Some(id.as_str()))
            {
                choices.push(models::Choice {
                    value: Some(id.clone()),
                    label: id,
                    note,
                });
            }
        }
    }
    let current: Option<String> = if name == app.provider {
        match &app.cli {
            Some(c) => c.model(),
            None => Some(app.agent.session.model.clone()),
        }
    } else {
        None
    };
    let mut items: Vec<Item> = choices
        .iter()
        .map(|c| {
            let mut it = Item::new(c.label.clone(), c.note.clone());
            it.current = name == app.provider && c.value == current;
            it
        })
        .collect();
    let other = match p.kind {
        Some(crate::config::Kind::ClaudeCli) => "a full model id, as `claude --model` takes it",
        Some(crate::config::Kind::CodexCli) => "a model id, as `codex --model` takes it",
        Some(crate::config::Kind::GeminiCli) => "a model id, as `gemini --model` takes it",
        _ => "type its name",
    };
    items.push(Item::new("other…", other));
    if installed.as_ref().is_some_and(|l| l.is_empty()) {
        ui.notice(&format!("{label} has no models installed yet."));
    }
    let Some(j) = choose(
        ui,
        keys,
        List::new(&format!("{label}: which model?"), items),
    )
    .await
    else {
        return;
    };
    let model = if j == choices.len() {
        match ask_text(ui, keys, &format!("{label}: the model's name")).await {
            Some(m) => Some(m),
            None => return,
        }
    } else {
        choices[j].value.clone()
    };
    if name == app.provider && model == current {
        say_now(app, ui);
        return;
    }
    use_model(app, ui, keys, &name, model).await;
}
