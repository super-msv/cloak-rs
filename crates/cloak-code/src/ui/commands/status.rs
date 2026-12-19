//! `/status`: the session at a glance: version, provider and model with
//! what the provider can see, the route, the sandbox, the mode, the
//! project, the session, the settings files, MCP servers and the
//! instruction files loaded.

use super::view::{Report, route, tilde};
use super::{Command, Cx, Flow};
use crate::permissions::Mode;
use crate::setup::App;
use crate::ui::state::width;
use crate::ui::status::mode_label;
use crate::ui::text::{St, paint};
use crate::ui::theme::Palette;

/// `/status`.
pub const STATUS: Command = Command {
    name: "status",
    aliases: &[],
    help: "version, model, route, sandbox, session, settings",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

/// What `/status` shows.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// cloak-code's version.
    pub version: String,
    /// The provider and model.
    pub model: String,
    /// What the provider can see.
    pub privacy: String,
    /// The route.
    pub route: String,
    /// The route is in the clear.
    pub direct: bool,
    /// The sandbox, in a few words.
    pub sandbox: String,
    /// The sandbox is weaker than full.
    pub sandbox_weak: bool,
    /// The permission mode.
    pub mode: Mode,
    /// The project folder.
    pub project: String,
    /// The session's id, and its id in the agents' audit log.
    pub session: (String, String),
    /// Settings files, and whether each is there.
    pub config: Vec<(String, bool)>,
    /// MCP servers: name, and its tools or why it didn't start.
    pub mcp: Vec<(String, Result<usize, String>)>,
    /// Instruction files in the system prompt.
    pub memory: Vec<String>,
    /// Skills found.
    pub skills: usize,
    /// What made the session untrusted, if anything.
    pub taint: Option<String>,
}

/// The facts from the session.
pub fn gather(app: &App) -> Facts {
    let home = std::env::var("HOME").unwrap_or_default();
    let t = |p: &std::path::Path| tilde(&p.display().to_string(), &home);
    let pconf = app.config.provider(&app.provider).unwrap_or_default();
    let direct = app.network.is_direct() && !matches!(app.route.as_str(), "local" | "local (LAN)");
    let mut config = Vec::new();
    if let Some(p) = crate::config::user_path() {
        config.push((t(&p), p.is_file()));
    }
    let project = app.root.join(".cloak/code.toml");
    config.push((t(&project), project.is_file()));
    let b = app.agent.context_breakdown();
    Facts {
        version: env!("CARGO_PKG_VERSION").into(),
        model: crate::ui::models::now_using(app),
        privacy: crate::config::privacy_label(&app.provider, &pconf, direct),
        route: if app.network.is_offline() {
            "local only: nothing leaves this machine (offline mode)".into()
        } else if app.route.starts_with("local") {
            // The model stays here; the rest (web, commands) goes this way.
            match app.network.plan() {
                Ok(p) => format!(
                    "{} (other traffic: {})",
                    app.route,
                    crate::net::plan_label(&p)
                ),
                Err(_) => app.route.clone(),
            }
        } else {
            app.route.clone()
        },
        direct,
        sandbox: app.sandbox.headline(),
        sandbox_weak: !matches!(
            app.sandbox.level(),
            crate::sandbox::Level::Full | crate::sandbox::Level::MacProfile
        ),
        mode: app.agent.host.mode(),
        project: t(&app.root),
        session: (
            app.agent.session.id.clone(),
            app.agent.host.ctx.agents.session().id().to_string(),
        ),
        config,
        mcp: app
            .mcp
            .views()
            .into_iter()
            .map(|v| {
                let r = match v.status {
                    crate::tools::mcp::hub::Status::Connected => Ok(v.tools),
                    crate::tools::mcp::hub::Status::Failed(e) => Err(e),
                    s => Err(s.word().to_string()),
                };
                (v.name, r)
            })
            .collect(),
        memory: b.files.iter().map(|(f, _)| tilde(f, &home)).collect(),
        skills: app.agent.host.ctx.skills.len(),
        taint: app.agent.host.taint_source(),
    }
}

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let f = gather(app);
    ui.say(render(&f, width().saturating_sub(2), &ui.pal));
    Flow::Continue
}

/// The view, `w` columns wide.
pub fn render(f: &Facts, w: usize, pal: &Palette) -> Vec<String> {
    let mut r = Report::new(pal, w, 10);
    let dim = St::dim();
    r.raw(format!(
        "{} {}",
        crate::ui::text::bold("cloak-code", pal),
        paint(&f.version, dim, pal)
    ));
    r.gap();
    r.kv("model", &f.model, St::PLAIN);
    r.kv(
        "sees",
        &f.privacy,
        if f.direct { St::fg(pal.warn()) } else { dim },
    );
    let route_text = if f.direct {
        format!("{} (in the clear)", f.route)
    } else {
        f.route.clone()
    };
    // The route, in its colour (wrapping isn't needed: it's short).
    r.raw(format!(
        "{} {}",
        paint(&crate::ui::text::pad("route", 10), dim, pal),
        route(&route_text, f.direct, pal)
    ));
    r.kv(
        "sandbox",
        &f.sandbox,
        if f.sandbox_weak {
            St::fg(pal.warn())
        } else {
            St::PLAIN
        },
    );
    r.raw(format!(
        "{} {}",
        paint(&crate::ui::text::pad("mode", 10), dim, pal),
        mode_label(f.mode, pal)
    ));
    match &f.taint {
        Some(t) => r.kv(
            "trust",
            &format!("⚠ untrusted content read ({t}): /taint"),
            St::fg(pal.warn()),
        ),
        None => r.kv("trust", "nothing untrusted read", dim),
    }
    r.gap();
    r.kv("project", &f.project, St::PLAIN);
    r.kv("session", &f.session.0, St::PLAIN);
    r.kv(
        "audit id",
        &format!("{} (cloak agent log)", f.session.1),
        dim,
    );
    r.kv(
        "storage",
        "sessions and keys encrypted in cloak's vault",
        dim,
    );
    r.heading("Settings");
    for (p, there) in &f.config {
        if *there {
            r.check(super::view::Mark::Ok, p, None);
        } else {
            r.check(super::view::Mark::Info, &format!("{p} (none)"), None);
        }
    }
    r.heading("Instructions and skills");
    if f.memory.is_empty() {
        r.raw(paint(
            "· no AGENTS.md or CLAUDE.md in the project",
            dim,
            pal,
        ));
    }
    for m in &f.memory {
        r.check(super::view::Mark::Ok, m, None);
    }
    r.raw(paint(
        &format!(
            "· {} skill{} (the skill tool loads them)",
            f.skills,
            if f.skills == 1 { "" } else { "s" }
        ),
        dim,
        pal,
    ));
    r.heading("MCP servers");
    if f.mcp.is_empty() {
        r.raw(paint(
            "· none: add them under [mcp.servers.NAME] in code.toml",
            dim,
            pal,
        ));
    }
    for (n, s) in &f.mcp {
        match s {
            Ok(k) => r.check(super::view::Mark::Ok, &format!("{n}: {k} tools"), None),
            Err(e) => r.check(super::view::Mark::Fail, &format!("{n}: {e}"), None),
        }
    }
    r.done()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Kind, ProviderConfig, privacy_label};
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;

    fn fake() -> Facts {
        Facts {
            version: "0.8.0".into(),
            model: "Anthropic API · claude-opus-5-5".into(),
            privacy: "Anthropic sees your prompts (its API terms apply); your IP address hidden \
                      by the VPN or Tor"
                .into(),
            route: "VPN ch".into(),
            direct: false,
            sandbox: "full (Linux namespaces, Landlock 5, seccomp)".into(),
            sandbox_weak: false,
            mode: Mode::Ask,
            project: "~/Code/app".into(),
            session: ("0f9c-…".into(), "a1b2c3d4e5f6".into()),
            config: vec![
                ("~/.config/cloak/code.toml".into(), true),
                ("~/Code/app/.cloak/code.toml".into(), false),
            ],
            mcp: vec![
                ("github".into(), Ok(12)),
                ("broken".into(), Err("didn't start".into())),
            ],
            memory: vec!["~/Code/app/AGENTS.md".into()],
            skills: 2,
            taint: None,
        }
    }

    #[test]
    fn snapshot() {
        let pal = Palette::new(Colors::None, false);
        let rows = render(&fake(), 78, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 78));
        assert_eq!(
            plain(&rows),
            "cloak-code 0.8.0

model      Anthropic API · claude-opus-5-5
sees       Anthropic sees your prompts (its API terms apply); your IP address
           hidden by the VPN or Tor
route      VPN ch
sandbox    full (Linux namespaces, Landlock 5, seccomp)
mode       ask before edits
trust      nothing untrusted read

project    ~/Code/app
session    0f9c-…
audit id   a1b2c3d4e5f6 (cloak agent log)
storage    sessions and keys encrypted in cloak's vault

Settings
✓ ~/.config/cloak/code.toml
· ~/Code/app/.cloak/code.toml (none)

Instructions and skills
✓ ~/Code/app/AGENTS.md
· 2 skills (the skill tool loads them)

MCP servers
✓ github: 12 tools
✗ broken: didn't start"
        );
    }

    #[test]
    fn direct_is_said_and_narrow_fits() {
        let pal = Palette::new(Colors::None, false);
        let mut f = fake();
        f.direct = true;
        f.route = "direct".into();
        f.taint = Some("web_fetch https://x.example".into());
        let t = plain(&render(&f, 40, &pal));
        assert!(t.contains("direct (in the clear)"), "{t}");
        assert!(t.contains("⚠ untrusted content read"));
        assert!(
            render(&f, 40, &pal)
                .iter()
                .all(|l| crate::ui::text::width(l) <= 40)
        );
    }

    #[test]
    fn privacy_labels() {
        let p = |kind, url: &str| ProviderConfig {
            kind: Some(kind),
            base_url: Some(url.into()),
            ..Default::default()
        };
        let local = p(Kind::OpenaiCompatible, "http://127.0.0.1:11434/v1");
        assert_eq!(
            privacy_label("ollama", &local, false),
            "local: nothing leaves this machine"
        );
        let or = p(Kind::OpenaiCompatible, "https://openrouter.ai/api/v1");
        assert!(privacy_label("openrouter", &or, false).contains("model's host"));
        assert!(privacy_label("openrouter", &or, true).contains("direct connection"));
        let cli = p(Kind::ClaudeCli, "");
        assert!(privacy_label("claude-cli", &cli, false).contains("subscription identifies you"));
        let lan = ProviderConfig {
            local: true,
            ..p(Kind::OpenaiCompatible, "http://192.168.1.5:8000/v1")
        };
        assert!(privacy_label("box", &lan, false).starts_with("your network"));
        let other = p(Kind::OpenaiCompatible, "https://llm.example.com/v1");
        assert!(privacy_label("x", &other, false).starts_with("llm.example.com sees"));
    }
}
