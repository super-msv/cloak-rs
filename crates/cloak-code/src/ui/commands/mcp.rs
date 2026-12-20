//! `/mcp`: the MCP servers, each with its status (connected, failed,
//! waiting for approval, off), how many tools, resources and prompts it
//! gives, how it runs and how it's reached; then a list to pick one and
//! reconnect it, turn it off or on for the session, or approve it (a
//! project's), or sign in to it or out (a server at a URL that wants a
//! sign-in: [`super::mcp_login`]). `/mcp
//! reconnect|enable|disable|approve|login|logout NAME` do the same
//! directly. Also: the question at the start of a session when a
//! project's `.mcp.json` has servers you haven't approved, `@SERVER:URI`
//! mentions ([`Resources`]), and prompts as `/mcp__SERVER__PROMPT`
//! ([`run_prompt`]).

use std::sync::Arc;

use futures_util::future::LocalBoxFuture;

use super::view::{Mark, Report};
use super::{Command, Cx, Flow};
use crate::net::Tone;
use crate::setup::App;
use crate::tools::mcp::Prompt;
use crate::tools::mcp::hub::{Hub, Origin, Status, View};
use crate::ui::dialogs::{choose, confirm};
use crate::ui::input::Keys;
use crate::ui::picker::{Item, List};
use crate::ui::state::{Ui, width};
use crate::ui::text::{Span, St, paint};
use crate::ui::theme::Palette;

/// `/mcp`.
pub const MCP: Command = Command {
    name: "mcp",
    aliases: &[],
    help: "MCP servers: status, tools, reconnect, turn off or on, approve",
    args: Some(|_| {
        vec![
            ("reconnect".into(), "start a server again".into()),
            (
                "disable".into(),
                "turn a server off for this session".into(),
            ),
            ("enable".into(), "turn it on again".into()),
            (
                "approve".into(),
                "approve the project's servers (.mcp.json)".into(),
            ),
            ("login".into(), "sign in to a server at a URL".into()),
            ("logout".into(), "forget a server's sign-in".into()),
        ]
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let hub = app.mcp.clone();
    let action = args.first().map(String::as_str);
    match action {
        Some(a @ ("login" | "logout")) => {
            let Some(name) = args.get(1) else {
                ui.error(&format!("/mcp {a} NAME: which server? /mcp lists them"));
                return Flow::Continue;
            };
            if a == "login" {
                let pasted = args.get(2).map(String::as_str);
                super::mcp_login::login(&hub, ui, keys, name, pasted).await;
            } else {
                super::mcp_login::logout(&hub, ui, name);
            }
            return Flow::Continue;
        }
        Some(a @ ("reconnect" | "enable" | "disable" | "approve")) => {
            let names: Vec<String> = match args.get(1) {
                Some(n) => vec![n.clone()],
                None if a == "approve" => hub.pending().into_iter().map(|p| p.0).collect(),
                None => {
                    ui.error(&format!("/mcp {a} NAME: which server? /mcp lists them"));
                    return Flow::Continue;
                }
            };
            if names.is_empty() {
                ui.notice("No project server is waiting for approval.");
            }
            for n in names {
                act(&hub, ui, keys, a, &n).await;
            }
            return Flow::Continue;
        }
        Some(name) if hub.names().iter().any(|n| n == name) => {
            let name = name.to_string();
            details(&hub, ui, &name);
            actions(&hub, ui, keys, &name).await;
            return Flow::Continue;
        }
        Some(other) => {
            ui.error(&format!(
                "/mcp {other}: there's no such server or action (reconnect, disable, enable, \
                 approve, login, logout)"
            ));
            return Flow::Continue;
        }
        None => {}
    }
    let views = hub.views();
    ui.say(render(&views, width().saturating_sub(2), &ui.pal));
    if views.is_empty() {
        return Flow::Continue;
    }
    // Pick one to act on (esc: done).
    let items = views
        .iter()
        .map(|v| Item::new(v.name.clone(), summary(v)))
        .collect();
    if let Some(i) = choose(ui, keys, List::new("MCP server (esc: done)", items)).await {
        let name = views[i].name.clone();
        details(&hub, ui, &name);
        actions(&hub, ui, keys, &name).await;
    }
    Flow::Continue
}

/// "connected · signed in · 3 tools · 1 resource".
pub(super) fn summary(v: &View) -> String {
    let mut parts = vec![v.status.word().to_string()];
    match v.signed_in {
        Some(true) => parts.push("signed in".into()),
        Some(false) if v.status != Status::SignIn => parts.push("needs sign-in".into()),
        _ => {}
    }
    if v.status == Status::Connected {
        parts.push(count(v.tools, "tool"));
        if v.resources > 0 {
            parts.push(count(v.resources, "resource"));
        }
        if v.prompts > 0 {
            parts.push(count(v.prompts, "prompt"));
        }
    }
    parts.join(" · ")
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// What can be done to a server now, asked in a list.
async fn actions(hub: &Arc<Hub>, ui: &mut Ui, keys: &mut Keys, name: &str) {
    let Some(v) = hub.views().into_iter().find(|v| v.name == name) else {
        return;
    };
    let mut choices: Vec<(&str, &str)> = match v.status {
        Status::Pending => vec![("approve", "approve it and start it (remembered)")],
        Status::Disabled => vec![("enable", "turn it on again")],
        Status::SignIn => vec![
            ("login", "sign in (you open the address in a browser)"),
            ("disable", "turn it off for this session"),
        ],
        _ => vec![
            ("reconnect", "start it again"),
            ("disable", "turn it off for this session"),
        ],
    };
    match (v.signed_in, &v.status) {
        (Some(true), Status::Pending | Status::Disabled) => {}
        (Some(true), _) => choices.push(("logout", "forget its sign-in")),
        (Some(false), s) if *s != Status::SignIn && *s != Status::Pending => {
            choices.insert(0, ("login", "sign in (you open the address in a browser)"))
        }
        _ => {}
    }
    let items = choices.iter().map(|(a, d)| Item::new(*a, *d)).collect();
    if let Some(i) = choose(ui, keys, List::new(&format!("{name} (esc: done)"), items)).await {
        act(hub, ui, keys, choices[i].0, name).await;
    }
}

/// Does `action` to server `name`, saying how it went.
pub async fn act(hub: &Arc<Hub>, ui: &mut Ui, keys: &mut Keys, action: &str, name: &str) {
    match action {
        "login" => return super::mcp_login::login(hub, ui, keys, name, None).await,
        "logout" => return super::mcp_login::logout(hub, ui, name),
        _ => {}
    }
    if action == "disable" {
        match hub.disable(name) {
            Ok(()) => ui.notice(&format!(
                "MCP server {name} is off for this session: its tools are gone (/mcp enable {name})."
            )),
            Err(e) => ui.error(&e),
        }
        return;
    }
    // Approving: each vault secret it asks for is a question of its own.
    let grants = if action == "approve" {
        grants(hub, ui, keys, name).await
    } else {
        Vec::new()
    };
    let h = hub.clone();
    let (a, n) = (action.to_string(), name.to_string());
    let ran = crate::ui::turn::with_events(
        ui,
        keys,
        &format!("Starting {name}"),
        |_tx, cancel| async move {
            let work = async {
                match a.as_str() {
                    "approve" => h.approve(&n, &grants).await,
                    "enable" => h.enable(&n).await,
                    _ => h.reconnect(&n).await,
                }
            };
            tokio::select! {
                r = work => r,
                _ = cancel.cancelled() => Err("stopped".to_string()),
            }
        },
    )
    .await;
    match ran.out {
        Ok(warning) => {
            if let Some(w) = warning {
                ui.warning(&w);
            }
            let v = hub.views().into_iter().find(|v| v.name == name);
            ui.notice(&format!(
                "MCP server {name}: {}.",
                v.map(|v| summary(&v)).unwrap_or_default()
            ));
        }
        Err(e) => ui.error(&format!("MCP server {name}: {e}")),
    }
}

/// One server in full: the report's rows, and its tools, resources and
/// prompts by name.
fn details(hub: &Hub, ui: &mut Ui, name: &str) {
    let Some(v) = hub.views().into_iter().find(|v| v.name == name) else {
        return;
    };
    let pal = ui.pal;
    let w = width().saturating_sub(2);
    let mut rows = render(std::slice::from_ref(&v), w, &pal);
    rows.remove(0);
    let mut r = Report::new(&pal, w, 10);
    let tools: Vec<String> = hub
        .tools()
        .iter()
        .map(|t| t.spec().name)
        .filter(|t| t.starts_with(&format!("mcp__{name}__")))
        .collect();
    if !tools.is_empty() {
        r.kv("tools", &tools.join(", "), St::dim());
    }
    let res: Vec<String> = hub
        .resources()
        .into_iter()
        .filter(|(s, _)| s == name)
        .map(|(s, x)| format!("@{s}:{}", x.uri))
        .collect();
    if !res.is_empty() {
        r.kv("resources", &res.join(", "), St::dim());
    }
    let prompts: Vec<String> = hub
        .prompts()
        .into_iter()
        .filter(|(s, _)| s == name)
        .map(|(s, p)| format!("/mcp__{s}__{}", p.name))
        .collect();
    if !prompts.is_empty() {
        r.kv("prompts", &prompts.join(", "), St::dim());
    }
    rows.extend(r.done());
    ui.say(rows);
}

/// The view, `w` columns wide.
pub fn render(views: &[View], w: usize, pal: &Palette) -> Vec<String> {
    let mut r = Report::new(pal, w, 8);
    if views.is_empty() {
        r.raw(crate::ui::text::bold("No MCP servers.", pal));
        r.para(
            "Add one with `cloak code mcp add NAME -- COMMAND ARGS` (a program, sandboxed) or \
             `cloak code mcp add NAME URL` (reached through your VPN or Tor), or under \
             [mcp.servers.NAME] in code.toml. `cloak code mcp import` brings Claude Code's and \
             Claude Desktop's. A project's .mcp.json is read too, once you approve it.",
            St::dim(),
            0,
        );
        return r.done();
    }
    r.raw(format!(
        "{} {}",
        crate::ui::text::bold("MCP servers", pal),
        paint(&format!("({})", views.len()), St::dim(), pal)
    ));
    for v in views {
        let mark = match &v.status {
            Status::Connected => Mark::Ok,
            Status::Failed(_) => Mark::Fail,
            Status::Pending | Status::SignIn => Mark::Warn,
            Status::Starting | Status::Disabled => Mark::Info,
        };
        let mut head = format!("{} · {} · {}", v.name, v.transport, summary(v));
        if let Origin::Project(_) = v.origin {
            head.push_str(" · .mcp.json");
        }
        let fix = match &v.status {
            Status::Pending => Some(format!("/mcp approve {}", v.name)),
            Status::Disabled => Some(format!("/mcp enable {}", v.name)),
            Status::SignIn => Some(format!("/mcp login {}", v.name)),
            Status::Failed(_) => Some(format!("/mcp reconnect {}", v.name)),
            _ => None,
        };
        r.check(mark, &head, fix.as_deref());
        r.para(&v.what, St::dim(), 4);
        let mut spans = Vec::new();
        if !v.sandbox.is_empty() {
            spans.push(Span::new(format!("{} · ", v.sandbox), St::dim()));
        }
        if let Some((route, tone)) = &v.route {
            spans.push(Span::new("route: ", St::dim()));
            spans.push(Span::new(
                route.clone(),
                super::view::route_st(*tone == Tone::Warning, pal),
            ));
        }
        if !spans.is_empty() {
            let pad = [Span::plain("    ")];
            for row in crate::ui::text::wrap(&spans, r.width(), &pad, &pad, pal) {
                r.raw(row);
            }
        }
        if let Status::Failed(e) = &v.status {
            r.para(e, St::fg(pal.block()), 4);
        }
    }
    r.done()
}

/// Asks, one by one, whether to give project server `name` each vault
/// secret it asks for and hasn't been given (the answer is no unless you
/// say yes). The secrets given.
pub async fn grants(hub: &Hub, ui: &mut Ui, keys: &mut Keys, name: &str) -> Vec<String> {
    let Ok((_, missing)) = hub.asks(name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (how, secret) in missing {
        ui.notice(&format!(
            "MCP server {name} (from the project) asks for your secret {secret} ({how}). Given, \
             it can send it anywhere it reaches."
        ));
        let items = vec![
            Item::new("no", format!("don't give it {secret}")),
            Item::new(
                "yes",
                format!("give it {secret} (remembered for this definition)"),
            ),
        ];
        let title = format!("Give MCP server {name} your secret {secret}?");
        if choose(ui, keys, List::new(&title, items)).await == Some(1) {
            out.push(secret);
        }
    }
    out
}

/// Approval lines for project server `name`: everything it would run or
/// reach and be given, in full (never cut short).
pub fn approval_lines(hub: &Hub, name: &str) -> Vec<String> {
    let Ok((all, _)) = hub.asks(name) else {
        return Vec::new();
    };
    all.into_iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                format!("│ {name}: {l}")
            } else {
                format!("│   {l}")
            }
        })
        .collect()
}

/// Asks to approve the project's servers that aren't (all at once,
/// showing each in full), then each vault secret they ask for. Returns
/// whether there were any.
pub async fn ask_approval(app: &App, ui: &mut Ui, keys: &mut Keys) -> bool {
    let hub = app.mcp.clone();
    // A plugin's are asked about with the plugin (`/plugin approve`).
    let waiting: Vec<(String, String, bool)> = hub
        .pending()
        .into_iter()
        .filter(|(n, _, _)| app.plugins.server_owner(n).is_none())
        .collect();
    if waiting.is_empty() {
        return false;
    }
    let changed = waiting.iter().any(|(_, _, seen)| *seen);
    let mut lines = vec![if changed {
        "This project's MCP servers (.mcp.json) changed since you approved them.".to_string()
    } else {
        format!(
            "This project sets up {} MCP server{} in .mcp.json (it came with the repository):",
            waiting.len(),
            if waiting.len() == 1 { "" } else { "s" }
        )
    }];
    for (name, _, _) in &waiting {
        lines.extend(approval_lines(&hub, name));
    }
    lines.push(
        "A program would run sandboxed (the project read-only, its network only through \
         cloak's proxy); a URL would be reached through your VPN or Tor. What they return goes \
         to the model. Approve them? (Each secret they ask for is asked about next.)"
            .into(),
    );
    if confirm(ui, keys, lines).await {
        for (name, _, _) in waiting {
            act(&hub, ui, keys, "approve", &name).await;
        }
    } else {
        ui.notice("Not approved: they won't run. /mcp approve asks again.");
    }
    true
}

/// `@SERVER:URI`: an MCP server's resource, attached to the message
/// (from outside: it taints the session, and secrets are scrubbed).
pub struct Resources(pub Arc<Hub>);

impl Resources {
    fn split(mention: &str) -> Option<(&str, &str)> {
        mention.split_once(':')
    }
}

impl crate::ui::mentions::Provider for Resources {
    fn list(&self, _app: &App) -> Vec<(String, String)> {
        self.0
            .resources()
            .into_iter()
            .map(|(s, r)| {
                let what = if r.description.is_empty() {
                    format!("{} (MCP {s})", r.name)
                } else {
                    format!("{}: {} (MCP {s})", r.name, r.description)
                };
                (format!("{s}:{}", r.uri), what)
            })
            .collect()
    }

    fn owns(&self, mention: &str) -> bool {
        let Some((server, uri)) = Resources::split(mention) else {
            return false;
        };
        self.0
            .resources()
            .iter()
            .any(|(s, r)| s == server && r.uri == uri)
    }

    fn read<'a>(
        &'a self,
        _app: &'a App,
        mention: &'a str,
    ) -> LocalBoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let (server, uri) = Resources::split(mention).ok_or("not a resource")?;
            self.0.read(server, uri).await
        })
    }
}

/// Runs an MCP prompt: its arguments from the words after the command,
/// the server fills it in, and it's sent as your message (from outside:
/// the session is tainted, secrets are scrubbed).
pub async fn run_prompt(
    app: &App,
    ui: &mut Ui,
    keys: &mut Keys,
    server: &str,
    prompt: &Prompt,
    rest: &str,
) -> Flow {
    let command = format!("/mcp__{server}__{}", prompt.name);
    let args = match prompt.arguments_from(rest) {
        Ok(a) => a,
        Err(e) => {
            ui.error(&format!("{e}: {command} {}", prompt.hint()));
            return Flow::Continue;
        }
    };
    let hub = app.mcp.clone();
    let (s, p) = (server.to_string(), prompt.name.clone());
    let ran = crate::ui::turn::with_events(
        ui,
        keys,
        &format!("Asking {server} for {}", prompt.name),
        |_tx, cancel| async move {
            tokio::select! {
                r = hub.prompt(&s, &p, &args) => r,
                _ = cancel.cancelled() => Err("stopped".to_string()),
            }
        },
    )
    .await;
    if ran.exit {
        return Flow::Exit;
    }
    let text = match ran.out {
        Ok(t) if !t.trim().is_empty() => t,
        Ok(_) => {
            ui.error(&format!("{command}: the server gave nothing to send"));
            return Flow::Continue;
        }
        Err(e) => {
            ui.error(&format!("{command}: {e}"));
            return Flow::Continue;
        }
    };
    let ctx = &app.agent.host.ctx;
    let _ = ctx.secrets.load_all();
    let text = ctx
        .agents
        .egress()
        .scrubber()
        .scrub(&ctx.secrets.scrubber().scrub(&text));
    let (text, cut) = crate::ui::mentions::cap_text(&text, crate::ui::mentions::FILE_CAP);
    let session = ctx.agents.session();
    session.taint(&format!("MCP prompt {command}"));
    // The arguments are your words; the rest is the server's.
    session.note_user(rest);
    app.mcp.note(session, server, text, rest);
    let lines = text.lines().count();
    let pal = ui.pal;
    ui.print(&[
        paint(
            &format!(
                "  ⎿ {command}: {lines} line{} from {server}{}",
                if lines == 1 { "" } else { "s" },
                if cut { " (cut)" } else { "" }
            ),
            St::dim(),
            &pal,
        ),
        String::new(),
    ]);
    Flow::Send(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;
    use std::path::PathBuf;

    fn view(name: &str, status: Status, route: Option<(&str, Tone)>) -> View {
        View {
            name: name.into(),
            origin: if status == Status::Pending {
                Origin::Project(PathBuf::from("/p/.mcp.json"))
            } else {
                Origin::User
            },
            transport: if route.is_some() { "http" } else { "stdio" },
            what: format!("{name}-server --stdio"),
            tools: 3,
            resources: 1,
            prompts: if name == "github" { 2 } else { 0 },
            route: route.map(|(r, t)| (r.to_string(), t)),
            signed_in: match name {
                "docs" => Some(true),
                "wiki" => Some(false),
                _ => None,
            },
            sandbox: if name == "github" {
                "sandboxed (full)".into()
            } else {
                String::new()
            },
            status,
        }
    }

    #[test]
    fn snapshot() {
        let pal = Palette::new(Colors::None, false);
        let views = vec![
            view(
                "github",
                Status::Connected,
                Some(("cloak's proxy, VPN", Tone::Normal)),
            ),
            view(
                "docs",
                Status::Failed("HTTP 401".into()),
                Some(("direct", Tone::Warning)),
            ),
            view("repo", Status::Pending, None),
            view("old", Status::Disabled, None),
            view("wiki", Status::SignIn, Some(("Tor", Tone::Normal))),
        ];
        let rows = render(&views, 80, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 80));
        assert_eq!(
            plain(&rows),
            "MCP servers (5)
✓ github · http · connected · 3 tools · 1 resource · 2 prompts
    github-server --stdio
    sandboxed (full) · route: cloak's proxy, VPN
✗ docs · http · failed · signed in
  → /mcp reconnect docs
    docs-server --stdio
    route: direct
    HTTP 401
! repo · stdio · waiting for approval · .mcp.json
  → /mcp approve repo
    repo-server --stdio
· old · stdio · off
  → /mcp enable old
    old-server --stdio
! wiki · http · needs sign-in
  → /mcp login wiki
    wiki-server --stdio
    route: Tor"
        );
        assert!(plain(&render(&[], 60, &pal)).starts_with("No MCP servers."));
        // The direct route in the warning colour.
        let pal = Palette::new(Colors::Palette, false);
        let rows = render(&views[1..2], 80, &pal);
        let direct = rows.iter().find(|r| r.contains("direct")).unwrap();
        assert!(direct.contains("\u{1b}["), "{direct:?}");
    }
}
