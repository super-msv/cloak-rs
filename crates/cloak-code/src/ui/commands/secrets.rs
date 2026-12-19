//! `/secrets`: the credentials cloak-code knows, by name only (never a
//! value), and where each is used; add one to the vault (typed hidden),
//! remove one, or test a string: would it be redacted before it leaves?

use super::{Command, Cx, Flow};
use crate::setup::App;
use crate::ui::dialogs::{confirm, pick};
use crate::ui::picker::TextField;
use crate::ui::text::{self, St, paint};

/// `/secrets`.
pub const SECRETS: Command = Command {
    name: "secrets",
    aliases: &["secret"],
    help: "credentials by name and where they're used; add, remove, test a string",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(app: &App) -> Vec<(String, String)> {
    let mut v = vec![
        (
            "add".to_string(),
            "add a secret to the vault (typed hidden)".to_string(),
        ),
        ("test".into(), "would this text be redacted?".into()),
    ];
    for n in app.secrets.names() {
        v.push((format!("remove {n}"), format!("delete {n} from the vault")));
    }
    v
}

/// The listing: each credential by name with where it's used.
pub fn listing(app: &App) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for n in app.secrets.names() {
        let mut where_ = Vec::new();
        for (server, conf) in &app.config.mcp.servers {
            if conf.env.pairs().iter().any(|(_, s)| *s == n) {
                where_.push(format!("MCP server {server}"));
            }
        }
        let used = app.secrets.uses(&n);
        if used.is_empty() {
            where_.push(format!("commands, as $CLOAK_SECRET_{n} (not used yet)"));
        } else {
            where_.push(format!("used in: {}", used.join(" · ")));
        }
        rows.push((n, where_.join("; ")));
    }
    for p in app.config.provider_names() {
        let env = app.config.provider(&p).and_then(|c| c.key_env);
        if app.secrets.key(&p, None).ok().flatten().is_some() {
            rows.push((format!("{p} API key"), format!("requests to {p}")));
        } else if env
            .as_deref()
            .is_some_and(|e| std::env::var(e).is_ok_and(|v| !v.is_empty()))
        {
            rows.push((
                format!("{p} API key"),
                format!("requests to {p} (from ${})", env.unwrap_or_default()),
            ));
        }
    }
    if let Some(dir) = cloak_agents::default_dir()
        && let Ok(b) = cloak_agents::secrets::Broker::load(&dir)
    {
        for s in b.list() {
            rows.push((
                s.name.clone(),
                format!("cloak-agents' broker: sent only to {}", s.hosts.join(", ")),
            ));
        }
    }
    rows
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let pal = ui.pal;
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let rows = listing(app);
            let mut v = vec![text::bold(
                "Credentials cloak-code knows (names only)",
                &pal,
            )];
            if rows.is_empty() {
                v.push(paint("  none yet: /secrets add NAME", St::dim(), &pal));
            }
            let w = rows.iter().map(|(n, _)| text::width(n)).max().unwrap_or(0);
            for (n, where_) in &rows {
                v.push(format!(
                    "  {}  {}",
                    paint(&text::pad(n, w), St::fg(pal.accent()), &pal),
                    paint(where_, St::dim(), &pal)
                ));
            }
            let r = app.agent.host.redactions();
            v.push(paint(
                &format!(
                    "  {r} value{} redacted this session · /secrets test TEXT checks a string",
                    if r == 1 { "" } else { "s" }
                ),
                St::dim(),
                &pal,
            ));
            ui.say(v);
        }
        Some("add") => {
            let name = match args.get(1) {
                Some(n) => n.clone(),
                None => match crate::ui::dialogs::ask_text(ui, keys, "Secret's name (A-Z, 0-9, _)")
                    .await
                {
                    Some(n) => n,
                    None => return Flow::Continue,
                },
            };
            if !crate::secrets::valid_name(&name) {
                ui.error(&format!(
                    "`{name}` can't be a secret's name: use letters, digits and _"
                ));
                return Flow::Continue;
            }
            if ui.plain() {
                ui.error(&format!(
                    "this terminal would show what you type: run `cloak code secret set {name}` \
                     instead"
                ));
                return Flow::Continue;
            }
            let mut f = TextField::new(&format!("{name}'s value (hidden)"));
            f.mask = true;
            let Some(Some(value)) = pick(ui, keys, f).await else {
                return Flow::Continue;
            };
            match app.secrets.set(&name, &value) {
                Ok(()) => ui.say(vec![format!(
                    "{} {name} is in the vault: commands use it as $CLOAK_SECRET_{name}, and its \
                     value is redacted from everything the model sees.",
                    paint("✓", St::fg(pal.ok()), &pal)
                )]),
                Err(e) => ui.error(&e),
            }
        }
        Some("remove" | "rm") => {
            let Some(name) = args.get(1) else {
                ui.error("/secrets remove NAME");
                return Flow::Continue;
            };
            if !app.secrets.names().contains(name) {
                ui.error(&format!(
                    "there's no secret named {name}: /secrets lists them"
                ));
                return Flow::Continue;
            }
            if confirm(ui, keys, vec![format!("Delete {name} from the vault?")]).await {
                app.secrets.remove(name);
                ui.say(vec![format!("{name} is gone from the vault.")]);
            }
        }
        Some("test") => {
            let t = args[1..].join(" ");
            let t = if t.is_empty() {
                match crate::ui::dialogs::ask_text(ui, keys, "Text to test").await {
                    Some(t) => t,
                    None => return Flow::Continue,
                }
            } else {
                t
            };
            let r = app.agent.host.preview_outgoing(&t);
            let mut v = Vec::new();
            if r.found.is_empty() {
                v.push("Nothing in it would be redacted.".to_string());
            } else {
                v.push("Before it leaves:".to_string());
                for (f, n) in &r.found {
                    let times = if *n > 1 {
                        format!(" ×{n}")
                    } else {
                        String::new()
                    };
                    let st = if matches!(f, crate::privacy::Found::LooksLike(_)) {
                        St::fg(pal.warn())
                    } else {
                        St::fg(pal.accent())
                    };
                    v.push(paint(&format!("  {}{times}", f.label()), st, &pal));
                }
            }
            ui.say(v);
        }
        Some(other) => ui.error(&format!(
            "/secrets takes add, remove NAME or test TEXT, not `{other}`"
        )),
    }
    Flow::Continue
}
