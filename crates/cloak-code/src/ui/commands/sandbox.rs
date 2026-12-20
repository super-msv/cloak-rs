//! `/sandbox`: what the sandbox enforces for commands right now, as a
//! checklist; what it doesn't here, in yellow, with the fix; where their
//! network goes; the devices they may use; the MCP servers' sandboxes;
//! and how to change it.
//!
//! `/sandbox allow gpu` (any group, or a `/dev` path) lets commands use
//! devices for the rest of the session, `/sandbox deny gpu` takes them
//! away again, and `/sandbox allow project` approves what the project's
//! `.cloak/code.toml` asks for.

use super::view::{Mark, Report, route_st};
use super::{Command, Cx, Flow};
use crate::config::McpSandbox;
use crate::sandbox::Guarantee;
use crate::sandbox::devices::{self, Allow, Group};
use crate::ui::state::width;
use crate::ui::text::{St, paint};
use crate::ui::theme::Palette;

/// `/sandbox`.
pub const SANDBOX: Command = Command {
    name: "sandbox",
    aliases: &[],
    help: "what the sandbox enforces, and how to change it; allow gpu (devices)",
    args: Some(|_| {
        let mut v = vec![
            (
                "allow".into(),
                "let commands use a device group or /dev path".into(),
            ),
            ("deny".into(), "take an allowed device away again".into()),
            (
                "allow project".into(),
                "allow the devices this project's .cloak/code.toml asks for".into(),
            ),
        ];
        for g in Group::ALL {
            v.push((format!("allow {}", g.name()), g.about().into()));
        }
        v
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

/// What `/sandbox` shows.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The level, in a few words.
    pub headline: String,
    /// What holds and what doesn't.
    pub guarantees: Vec<Guarantee>,
    /// Commands' network goes through the proxy (else none).
    pub proxy: bool,
    /// cloak-agents' profile deciding their connections.
    pub profile: String,
    /// The route they leave by.
    pub route: String,
    /// It's in the clear.
    pub direct: bool,
    /// MCP servers and their sandboxes.
    pub mcp: Vec<(String, McpSandbox)>,
    /// The CLI agent (claude, codex) runs sandboxed too (when it's the
    /// provider): its name and how.
    pub claude: Option<String>,
    /// The devices commands may use now.
    pub devices: Vec<Allow>,
    /// What the project asks for and you haven't approved.
    pub project_asks: Vec<Allow>,
    /// Where allowing devices doesn't decide it: what holds.
    pub devices_note: Option<String>,
}

/// `/sandbox allow …`, `/sandbox deny …`: what it did, or why not.
pub fn change(
    sandbox: &crate::sandbox::Sandbox,
    words: &[String],
    project: Option<&devices::ProjectAsk>,
    trust: &crate::slash::Trust,
) -> Result<String, String> {
    let (verb, rest) = words.split_first().ok_or("allow or deny what?")?;
    if rest.is_empty() {
        return Err(format!(
            "/sandbox {verb} what? A group ({}), or a path under /dev",
            Group::ALL.map(Group::name).join(", ")
        ));
    }
    if verb == "allow" && rest.len() == 1 && rest[0] == "project" {
        let ask = project.ok_or("this project's .cloak/code.toml asks for no devices")?;
        ask.approve(trust)?;
        sandbox.allow(&ask.list);
        return Ok(format!(
            "Commands may use {} from now on (this project's request, approved: remembered \
             until it changes).{}",
            devices::names(&ask.list),
            shows(&ask.list)
        ));
    }
    let list = devices::parse_all(rest)?;
    match verb.as_str() {
        "allow" => {
            sandbox.allow(&list);
            let note = sandbox
                .devices_note()
                .map(|n| format!(" Note: {n}."))
                .unwrap_or_default();
            Ok(format!(
                "Commands may use {} for the rest of this session (`allow = [...]` under \
                 [sandbox] in code.toml keeps it).{}{note}",
                devices::names(&list),
                shows(&list)
            ))
        }
        "deny" => {
            sandbox.disallow(&list);
            Ok(format!(
                "Commands no longer see {}. Allowed now: {}.",
                devices::names(&list),
                devices::names(&sandbox.allowed())
            ))
        }
        other => Err(format!("/sandbox {other}? Use allow or deny")),
    }
}

/// " They show: …" for what a list exposes.
fn shows(list: &[Allow]) -> String {
    let v: Vec<String> = list
        .iter()
        .filter_map(Allow::group)
        .map(|g| format!("{}: {}", g.name(), g.shows()))
        .collect();
    if v.is_empty() {
        String::new()
    } else {
        format!(" They show {}.", v.join("; "))
    }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let project =
        devices::ProjectAsk::new(&app.root, &app.config.sandbox.project_allow).unwrap_or(None);
    if !args.is_empty() {
        let trust = devices::project_trust(Some(&app.settings.join("code")), app.ephemeral);
        match change(&app.sandbox, &args, project.as_ref(), &trust) {
            Ok(said) => ui.say(vec![said]),
            Err(e) => ui.say(vec![paint(&e, St::fg(ui.pal.error()), &ui.pal)]),
        }
        return Flow::Continue;
    }
    let devices_now = app.sandbox.allowed();
    let egress = app.agent.host.ctx.agents.egress();
    let route = egress.route().name();
    let proxy = matches!(
        app.sandbox.policy().map(|p| &p.net),
        Some(crate::sandbox::Net::Proxy { .. })
    );
    let f = Facts {
        headline: app.sandbox.headline(),
        guarantees: app.sandbox.guarantees(),
        proxy,
        profile: crate::agents::AGENT.into(),
        direct: route == "direct",
        route,
        mcp: app
            .config
            .mcp
            .servers
            .iter()
            .filter(|(_, s)| s.url.is_none())
            .map(|(n, s)| (n.clone(), s.sandbox))
            .collect(),
        claude: app.cli.as_ref().map(|c| {
            format!(
                "{} CLI (its own sandbox: the project read-only, home staged)",
                c.spec().program
            )
        }),
        project_asks: project
            .map(|p| {
                p.list
                    .into_iter()
                    .filter(|a| !devices_now.contains(a))
                    .collect()
            })
            .unwrap_or_default(),
        devices: devices_now,
        devices_note: app.sandbox.devices_note(),
    };
    ui.say(render(&f, width().saturating_sub(2), &ui.pal));
    Flow::Continue
}

/// The view, `w` columns wide.
pub fn render(f: &Facts, w: usize, pal: &Palette) -> Vec<String> {
    let mut r = Report::new(pal, w, 10);
    let weak = f.guarantees.iter().any(|g| !g.held);
    r.raw(format!(
        "{} {}",
        crate::ui::text::bold("Sandbox:", pal),
        paint(
            &f.headline,
            if weak {
                St::fg(pal.warn())
            } else {
                St::fg(pal.ok())
            },
            pal
        )
    ));
    for g in &f.guarantees {
        let mark = if g.held { Mark::Ok } else { Mark::Warn };
        r.check(mark, &g.what, g.fix.as_deref());
    }
    if f.proxy {
        r.raw(format!(
            "{} {}",
            paint("·", St::dim(), pal),
            paint(
                &format!("connections: cloak's proxy → profile `{}` → ", f.profile),
                St::dim(),
                pal
            ) + &paint(&f.route, route_st(f.direct, pal), pal)
        ));
    }
    let dev_text = if f.devices.is_empty() {
        "none (the GPU, sound, cameras, USB... are hidden)".to_string()
    } else {
        devices::names(&f.devices)
    };
    r.kv(
        "Devices",
        &dev_text,
        if f.devices.is_empty() {
            St::PLAIN
        } else {
            St::fg(pal.warn())
        },
    );
    for a in &f.devices {
        if let Some(g) = a.group() {
            r.para(&format!("{} shows {}", g.name(), g.shows()), St::dim(), 11);
        }
    }
    if !f.project_asks.is_empty() {
        r.check(
            Mark::Warn,
            &format!(
                "this project asks for {} (not allowed)",
                devices::names(&f.project_asks)
            ),
            Some("/sandbox allow project"),
        );
    }
    if let Some(n) = &f.devices_note {
        r.para(n, St::fg(pal.warn()), 11);
    }
    if !f.mcp.is_empty() || f.claude.is_some() {
        let mut v: Vec<String> = f
            .mcp
            .iter()
            .map(|(n, s)| {
                let how = match s {
                    McpSandbox::Default => "sandboxed, project read-only",
                    McpSandbox::WorkspaceWrite => "sandboxed, project writable",
                    McpSandbox::Off => "NOT sandboxed",
                };
                format!("{n} ({how})")
            })
            .collect();
        if let Some(c) = &f.claude {
            v.push(c.clone());
        }
        let off = f.mcp.iter().any(|(_, s)| *s == McpSandbox::Off);
        r.kv(
            "MCP",
            &v.join(" · "),
            if off { St::fg(pal.warn()) } else { St::PLAIN },
        );
    }
    r.heading("Changing it");
    r.para(
        "[sandbox] in code.toml: `network = \"none\"` cuts commands off the network; \
         `allow_write = [\"~/dir\"]` lets them write there; `enabled = false` (or \
         --no-sandbox for one session) turns it off; `allow = [\"gpu\"]` lets commands \
         use devices (gpu, audio, camera, serial, usb, display, kvm, or a /dev path), and \
         `/sandbox allow gpu` does for this session. An MCP server's own: `sandbox = \
         \"default\" | \"workspace-write\" | \"off\"` under [mcp.servers.NAME].",
        St::dim(),
        0,
    );
    r.done()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{Level, Net, Policy, guarantees_at, headline_at};
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;
    use std::path::Path;

    fn facts(level: Level, abi: i64) -> Facts {
        let mut p = Policy::new(
            Path::new("/home/u/Code/app"),
            Vec::new(),
            Net::Proxy {
                port: 1,
                socket: None,
                auth: String::new(),
            },
        );
        p.home = "/home/u".into();
        p.home_readable = vec!["/home/u/.cargo".into(), "/home/u/.rustup".into()];
        p.protected = vec!["/home/u/Code/app/.git/hooks".into()];
        Facts {
            headline: headline_at(&level, abi),
            guarantees: guarantees_at(&level, Some(&p), abi),
            proxy: true,
            profile: "code".into(),
            route: "vpn:ch".into(),
            direct: false,
            mcp: vec![("github".into(), McpSandbox::Default)],
            claude: None,
            devices: Vec::new(),
            project_asks: Vec::new(),
            devices_note: None,
        }
    }

    #[test]
    fn snapshot_full() {
        let pal = Palette::new(Colors::None, false);
        let rows = render(&facts(Level::Full, 5), 80, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 80));
        let t = plain(&rows);
        let head: Vec<&str> = t.lines().take(11).collect();
        assert_eq!(
            head.join("\n"),
            "Sandbox: full (Linux namespaces, Landlock 5, seccomp)
✓ project writable: /home/u/Code/app
✓ system read-only
✓ home hidden (read-only: ~/.cargo, ~/.rustup)
✓ git hooks and settings read-only in the project
✓ network: only through cloak's proxy
✓ other processes hidden (own PID namespace)
✓ no new privileges · no mounts, bpf, io_uring, keyrings
· connections: cloak's proxy → profile `code` → vpn:ch
Devices    none (the GPU, sound, cameras, USB... are hidden)
MCP        github (sandboxed, project read-only)"
        );
        assert!(t.contains("Changing it"));
    }

    #[test]
    #[cfg(unix)]
    fn allow_and_deny_devices() {
        let sb = crate::sandbox::Sandbox::with_level(
            Policy::new(Path::new("/p"), Vec::new(), Net::None),
            "/x".into(),
            Level::Full,
        );
        let trust = crate::slash::Trust::named(None, "t");
        let w = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
        let said = change(&sb, &w("allow gpu /dev/ttyUSB0"), None, &trust).unwrap();
        assert!(
            said.contains("gpu, /dev/ttyUSB0") && said.contains("UUID"),
            "{said}"
        );
        assert_eq!(devices::names(&sb.allowed()), "gpu, /dev/ttyUSB0");
        // Subagents' copies share it.
        let child = sb.with_auth("a:b");
        assert!(child.is_none(), "no proxy here");
        change(&sb, &w("deny gpu"), None, &trust).unwrap();
        assert_eq!(devices::names(&sb.allowed()), "/dev/ttyUSB0");
        assert!(change(&sb, &w("allow everything"), None, &trust).is_err());
        assert!(change(&sb, &w("allow"), None, &trust).is_err());
        // The project's request: only when there is one.
        assert!(change(&sb, &w("allow project"), None, &trust).is_err());
        let ask = devices::ProjectAsk::new(Path::new("/p"), &["kvm".into()])
            .unwrap()
            .unwrap();
        assert!(!ask.approved(&trust));
        change(&sb, &w("allow project"), Some(&ask), &trust).unwrap();
        assert!(sb.allowed().contains(&Allow::Group(Group::Kvm)));
    }

    #[test]
    fn devices_show_what_they_expose() {
        let pal = Palette::new(Colors::None, false);
        let mut f = facts(Level::Full, 5);
        f.devices = vec![Allow::Group(Group::Gpu)];
        f.project_asks = vec![Allow::Group(Group::Usb)];
        let t = plain(&render(&f, 80, &pal)).replace("\n           ", " ");
        assert!(t.contains("Devices    gpu"), "{t}");
        assert!(t.contains("gpu shows the GPU's model"), "{t}");
        assert!(t.contains("this project asks for usb"), "{t}");
        assert!(t.contains("/sandbox allow project"), "{t}");
    }

    #[test]
    fn weak_levels_show_the_fix() {
        let pal = Palette::new(Colors::None, false);
        let why = "AppArmor restricts unprivileged user namespaces: \
                   kernel.apparmor_restrict_unprivileged_userns=1";
        let rows = render(&facts(Level::Restricted(why.into()), 3), 60, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 60));
        let t = plain(&rows).replace("\n    ", " ");
        assert!(t.contains("! home hidden"), "{t}");
        assert!(t.contains("→ sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"));
        assert!(t.contains("NOT enforced"));
    }
}
