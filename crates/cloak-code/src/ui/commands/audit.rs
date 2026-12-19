//! `/audit`: this session's connections as cloak-agents' audit log has
//! them (the agent `code`): the model's API requests, commands' and MCP
//! servers' connections through the sandbox's proxy, the claude CLI's, the
//! web tools'. Each with who, where, the route, the bytes and the
//! decision. `/audit denied`, `/audit model`, `/audit shell`, `/audit
//! HOST` filter; `/audit follow` pins the latest above the prompt while
//! turns run. In `/audit denied`, `a` (or enter) on a refused row opens
//! its host: for this session, or always (added to the `code` egress
//! profile); `/audit allow HOST [always]` does the same in words.
//!
//! The rows come from the session's own copy in memory (the same records
//! the encrypted log on disk gets), so nothing is decrypted to show them.
//! The sandbox proxy's own refusals (this machine, the local network, a
//! route that won't start) are logged there too.

use cloak_agents::audit::Entry;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::view::{Report, route_st};
use super::{Command, Cx, Flow};
use crate::agents::HostAnswer;

use crate::setup::App;
use crate::ui::input::Keys;
use crate::ui::picker::{self, Item, List, Row, Rows, Step, View};
use crate::ui::state::{Ui, width};
use crate::ui::text::{self, St, paint};
use crate::ui::theme::Palette;

/// `/audit`.
pub const AUDIT: Command = Command {
    name: "audit",
    aliases: &["egress"],
    help: "this session's connections: who, where, route, allowed or not",
    args: Some(|_| {
        vec![
            (
                "sent".into(),
                "what each request to the model carried (sent N: one in full)".into(),
            ),
            ("denied".into(), "only what was refused".into()),
            ("model".into(), "only the model's requests".into()),
            ("shell".into(), "only commands' connections".into()),
            ("mcp".into(), "only MCP servers' connections".into()),
            ("web".into(), "only the web tools' requests".into()),
            (
                "allow".into(),
                "allow HOST [always]: let a refused host through".into(),
            ),
            (
                "follow".into(),
                "show the latest above the prompt (again: stop)".into(),
            ),
        ]
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

/// How many rows `/audit` shows at most.
const SHOWN: usize = 40;
/// The route column's width.
const ROUTE_W: usize = 8;
/// How many rows the follow panel shows.
const FOLLOWED: usize = 4;

/// Which rows to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only refused ones.
    pub denied: bool,
    /// Only from this kind of caller.
    pub who: Option<Who>,
    /// Only to hosts containing this.
    pub host: Option<String>,
}

/// A kind of caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The model's API.
    Model,
    /// Commands (through the sandbox's proxy).
    Shell,
    /// An MCP server.
    Mcp,
    /// The web tools.
    Web,
    /// The claude CLI.
    Claude,
    /// The codex CLI.
    Codex,
    /// The gemini CLI.
    Gemini,
    /// Anything else (sends, memory, opens).
    Other,
}

impl Filter {
    /// From `/audit`'s words (and whether `follow` was among them).
    pub fn parse(args: &[String]) -> (Filter, bool) {
        let mut f = Filter::default();
        let mut follow = false;
        for a in args {
            match a.as_str() {
                "denied" | "refused" | "blocked" => f.denied = true,
                "model" => f.who = Some(Who::Model),
                "shell" | "commands" | "bash" => f.who = Some(Who::Shell),
                "mcp" => f.who = Some(Who::Mcp),
                "web" => f.who = Some(Who::Web),
                "claude" | "claude-cli" => f.who = Some(Who::Claude),
                "codex" | "codex-cli" => f.who = Some(Who::Codex),
                "gemini" | "gemini-cli" => f.who = Some(Who::Gemini),
                "follow" | "-f" | "--follow" => follow = true,
                other => f.host = Some(other.to_ascii_lowercase()),
            }
        }
        (f, follow)
    }

    fn keeps(&self, e: &Entry, mcp: &[String]) -> bool {
        (!self.denied || !e.decision.allowed())
            && self.who.is_none_or(|w| who(e, mcp).0 == w)
            && self
                .host
                .as_ref()
                .is_none_or(|h| e.host.as_deref().is_some_and(|x| x.contains(h.as_str())))
    }
}

/// Who made a request, and how to call it in a row: a subagent's with its
/// name first (`explore/shell`).
pub fn who(e: &Entry, mcp: &[String]) -> (Who, String) {
    let (w, name) = caller(e, mcp);
    match e.agent.split_once('/') {
        Some((_, sub)) => (w, format!("{sub}/{name}")),
        None => (w, name),
    }
}

fn caller(e: &Entry, mcp: &[String]) -> (Who, String) {
    let t = e.tool.as_str();
    if t.starts_with("model:") {
        (Who::Model, t.to_string())
    } else if t == "connect" {
        (Who::Shell, "shell".into())
    } else if t == crate::claude_cli::TOOL {
        (Who::Claude, t.to_string())
    } else if t == crate::cli_backend::codex::TOOL {
        (Who::Codex, t.to_string())
    } else if t == crate::cli_backend::gemini::TOOL {
        (Who::Gemini, t.to_string())
    } else if t.starts_with("mcp:") {
        (Who::Mcp, t.to_string())
    } else if mcp.iter().any(|m| m == t) {
        (Who::Mcp, format!("mcp:{t}"))
    } else if t.starts_with("web_") {
        (Who::Web, t.to_string())
    } else {
        (Who::Other, t.to_string())
    }
}

/// `12 KB`.
pub fn bytes(n: u64) -> String {
    match n {
        0 => String::new(),
        1..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.0} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

/// Where a request went: `host/path` or `host:port`.
fn place(e: &Entry) -> String {
    let host = e.host.clone().unwrap_or_else(|| "-".into());
    match (&e.path, &e.method) {
        (Some(p), _) if p != "/" => format!("{host}{p}"),
        (_, Some(m)) if m.starts_with("port ") => format!("{host}:{}", &m[5..]),
        _ => host,
    }
}

/// One record as a row (and, when refused, why under it).
pub fn row(e: &Entry, mcp: &[String], w: usize, pal: &Palette) -> Vec<String> {
    let ok = e.decision.allowed();
    let mark = if ok {
        paint("✓", St::fg(pal.ok()), pal)
    } else {
        paint("✗", St::fg(pal.block()), pal)
    };
    let (_, name) = who(e, mcp);
    let route = e.route.clone().unwrap_or_default();
    let route = match &e.exit {
        Some(x) if !x.is_empty() && *x != route => format!("{route} ({x})"),
        _ => route,
    };
    let direct = route.starts_with("direct");
    let size = bytes(e.bytes);
    // time, mark, who, where, route, size: all but where are fixed.
    let who_w = if w >= 70 { 16 } else { 10 };
    let fixed = 8 + 3 + who_w + 1 + 1 + ROUTE_W + 1 + 7;
    let room = w.saturating_sub(fixed).max(8);
    let where_ = text::truncate(&place(e), room);
    let mut out = vec![
        format!(
            "{} {mark} {} {} {} {}",
            paint(&super::taint::clock(e.time), St::dim(), pal),
            text::pad(&text::truncate(&name, who_w), who_w),
            paint(
                &text::pad(&where_, room),
                if ok { St::PLAIN } else { St::fg(pal.block()) },
                pal
            ),
            paint(
                &text::pad(&text::truncate(&route, ROUTE_W), ROUTE_W),
                route_st(direct, pal),
                pal
            ),
            paint(&format!("{size:>7}"), St::dim(), pal)
        )
        .trim_end()
        .to_string(),
    ];
    if !ok && let Some(r) = &e.reason {
        out.extend(text::wrap(
            &[text::Span::new(
                format!("{} ({})", r, e.decision.name()),
                St::fg(pal.block()),
            )],
            w,
            &[text::Span::plain("           ")],
            &[text::Span::plain("           ")],
            pal,
        ));
    }
    out
}

/// The view, `w` columns wide: the records that pass `f`, newest last.
pub fn render(
    entries: &[Entry],
    f: &Filter,
    mcp: &[String],
    w: usize,
    pal: &Palette,
) -> Vec<String> {
    let mut r = Report::new(pal, w, 10);
    let kept: Vec<&Entry> = entries.iter().filter(|e| f.keeps(e, mcp)).collect();
    let denied = entries.iter().filter(|e| !e.decision.allowed()).count();
    let sent: u64 = entries.iter().map(|e| e.bytes).sum();
    r.spans(
        &[
            text::Span::new("Connections this session", St::PLAIN.bold()),
            text::Span::new(
                format!(
                    "  {} in all · {} refused · {} moved · times UTC",
                    entries.len(),
                    denied,
                    if sent == 0 { "0 B".into() } else { bytes(sent) }
                ),
                St::dim(),
            ),
        ],
        2,
    );
    if kept.is_empty() {
        r.para(
            if entries.is_empty() {
                "None yet: the model's requests, commands' and MCP servers' connections and \
                 the web tools' requests show here as they happen."
            } else {
                "None match: /audit alone shows them all."
            },
            St::dim(),
            0,
        );
        return r.done();
    }
    let skip = kept.len().saturating_sub(SHOWN);
    if skip > 0 {
        r.raw(paint(
            &format!("… {skip} earlier (cloak agent log --agent code shows all)"),
            St::dim(),
            pal,
        ));
    }
    for e in &kept[skip..] {
        for l in row(e, mcp, w, pal) {
            r.raw(l);
        }
    }
    if kept.iter().any(|e| !e.decision.allowed()) {
        r.gap();
        r.para(
            "To let cloak-code reach a host: cloak agent profile set code --allow HOST \
             (cloak agent profile show code shows its rules).",
            St::dim(),
            0,
        );
    }
    r.done()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    if args.first().map(String::as_str) == Some("sent") {
        sent(app, ui, keys, &args[1..]).await;
        return Flow::Continue;
    }
    if args.first().map(String::as_str) == Some("allow") {
        let always = args.iter().skip(2).any(|a| a == "always");
        match args.get(1) {
            Some(h) => {
                let how = if always {
                    HostAnswer::Always
                } else {
                    HostAnswer::Session
                };
                open_host(app, ui, h, how);
            }
            None => ui.error("usage: /audit allow HOST [always]"),
        }
        return Flow::Continue;
    }
    let (f, follow) = Filter::parse(&args);
    if follow {
        ui.audit_follow = !ui.audit_follow;
        ui.notice(if ui.audit_follow {
            "Following connections above the prompt: /audit follow again stops."
        } else {
            "Stopped following connections."
        });
        return Flow::Continue;
    }
    let entries = app.agent.host.ctx.agents.session().recent();
    let mcp: Vec<String> = app.mcp.names();
    ui.say(render(
        &entries,
        &f,
        &mcp,
        width().saturating_sub(2),
        &ui.pal,
    ));
    if f.denied && !ui.plain() {
        let egress = app.agent.host.ctx.agents.egress().clone();
        let rows = openable(&entries, &mcp, |h| {
            crate::agents::approvable(&egress, h).is_some() && !app.hosts.allowed(h)
        });
        if !rows.is_empty() {
            pick_refused(app, ui, keys, rows, &mcp).await;
        }
    }
    Flow::Continue
}

/// `/audit sent`: the requests to the model; `/audit sent N [system]`
/// one in full; `/audit sent N export FILE` it as JSON.
async fn sent(app: &mut App, ui: &mut Ui, keys: &mut Keys, args: &[String]) {
    let log = app.agent.host.sent.lock().unwrap().clone();
    let clean = |lines: Vec<String>| -> Vec<String> {
        lines
            .into_iter()
            .map(|l| cloak_reqwest::safe::line(&l).into_owned())
            .collect()
    };
    let Some(n) = args.first() else {
        ui.say(clean(log.list_lines()));
        return;
    };
    let Ok(n) = n.parse::<usize>() else {
        ui.error("usage: /audit sent [N [system | export FILE]]");
        return;
    };
    match args.get(1).map(String::as_str) {
        Some("export") => {
            let Some(file) = args.get(2) else {
                ui.error("usage: /audit sent N export FILE");
                return;
            };
            let p = std::path::PathBuf::from(crate::tools::expand_home(file));
            let p = if p.is_absolute() {
                p
            } else {
                app.agent.session.cwd.join(p)
            };
            let json = match log.export(n) {
                Ok(j) => j,
                Err(e) => return ui.error(&e),
            };
            if p.exists()
                && !crate::ui::dialogs::confirm(
                    ui,
                    keys,
                    vec![format!("{} is there already. Replace it?", p.display())],
                )
                .await
            {
                return;
            }
            let text = serde_json::to_string_pretty(&json).unwrap_or_default() + "\n";
            match crate::tools::nofollow::write(&p, text.as_bytes()) {
                Ok(()) => ui.notice(&format!(
                    "Wrote request {n} to {} (plain JSON: what went to the provider).",
                    p.display()
                )),
                Err(e) => ui.error(&format!("{}: {e}", p.display())),
            }
        }
        rest => {
            let system = matches!(rest, Some("system" | "--system"));
            let map = app.agent.host.placeholders.lock().unwrap().clone();
            match log.detail_lines(n, &map, system) {
                Ok(lines) => ui.say(clean(lines)),
                Err(e) => ui.error(&e),
            }
        }
    }
}

/// The refused records whose host the user may let through (newest
/// first, one per host).
fn openable(entries: &[Entry], _mcp: &[String], ok: impl Fn(&str) -> bool) -> Vec<Entry> {
    let mut seen = std::collections::BTreeSet::new();
    entries
        .iter()
        .rev()
        .filter(|e| !e.decision.allowed())
        .filter(|e| {
            e.host
                .as_deref()
                .is_some_and(|h| ok(h) && seen.insert(h.to_string()))
        })
        .cloned()
        .collect()
}

/// The refused rows, to open one: `a` or enter.
struct Refused {
    rows: Vec<Entry>,
    mcp: Vec<String>,
    sel: usize,
}

impl View for Refused {
    fn rows(&self, pal: &Palette, w: usize, max: usize) -> Rows {
        let mut v = vec![format!(
            "  {}",
            text::bold("Refused hosts you can let through", pal)
        )];
        let shown: Vec<Row> = self
            .rows
            .iter()
            .map(|e| {
                let (_, who) = who(e, &self.mcp);
                Row::new(text::truncate(
                    &format!("{}  {}", place(e), who),
                    w.saturating_sub(6),
                ))
            })
            .collect();
        v.extend(picker::rows(&shown, self.sel, max.max(1), "❯", pal));
        v.push(paint(
            "    ↑↓ · a or enter opens it · esc leaves",
            St::dim(),
            pal,
        ));
        (v, None)
    }
}

impl picker::Picker for Refused {
    type Out = usize;
    fn on_key(&mut self, k: &KeyEvent) -> Step<usize> {
        if k.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        let n = self.rows.len();
        match k.code {
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => Step::Cancel,
            KeyCode::Esc | KeyCode::Char('q') => Step::Cancel,
            KeyCode::Up | KeyCode::Char('k') => {
                self.sel = picker::wrap(self.sel, n, -1);
                Step::Stay
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.sel = picker::wrap(self.sel, n, 1);
                Step::Stay
            }
            KeyCode::Char('a') | KeyCode::Char('A') | KeyCode::Enter => Step::Done(self.sel),
            _ => Step::Stay,
        }
    }
}

/// Lets the user open refused hosts, one at a time.
async fn pick_refused(
    app: &mut App,
    ui: &mut Ui,
    keys: &mut Keys,
    mut rows: Vec<Entry>,
    mcp: &[String],
) {
    while !rows.is_empty() {
        let list = Refused {
            rows: rows.clone(),
            mcp: mcp.to_vec(),
            sel: 0,
        };
        let Some(i) = crate::ui::dialogs::pick(ui, keys, list).await else {
            return;
        };
        let host = rows[i].host.clone().unwrap_or_default();
        let choices = vec![
            Item::new(
                "this session",
                format!("let {host} through until you leave"),
            ),
            Item::new(
                "always",
                format!("add {host} to the `code` egress profile's allow list"),
            ),
        ];
        let title = format!("Let {host} through");
        let Some(c) = crate::ui::dialogs::choose(ui, keys, List::new(&title, choices)).await else {
            continue;
        };
        let how = if c == 0 {
            HostAnswer::Session
        } else {
            HostAnswer::Always
        };
        open_host(app, ui, &host, how);
        rows.remove(i);
    }
}

/// Lets `host` through as `how` says, if the profile refuses it only for
/// its allow list.
fn open_host(app: &App, ui: &mut Ui, host: &str, how: HostAnswer) {
    let egress = app.agent.host.ctx.agents.egress();
    if crate::agents::approvable(egress, host).is_none() {
        match egress.check_host(host, &egress.route()) {
            Ok(()) => ui.notice(&format!("{host} isn't refused: nothing to do.")),
            Err(why) => ui.error(&format!(
                "{why}. Only a host missing from the allow list can be let through here."
            )),
        }
        return;
    }
    match app.hosts.allow(host, how) {
        Ok(()) if how == HostAnswer::Always => ui.notice(&format!(
            "{host} added to the `code` egress profile (cloak agent profile show code)."
        )),
        Ok(()) => ui.notice(&format!("{host} let through for this session.")),
        Err(e) => ui.error(&format!("{host} let through for this session only: {e}")),
    }
}

/// The follow panel: the latest few connections, while `/audit follow`
/// is on.
pub fn panel(ui: &Ui, w: usize) -> Vec<String> {
    if !ui.audit_follow {
        return Vec::new();
    }
    let s = ui.host.ctx.agents.session();
    let entries = s.recent();
    let mut v = vec![paint(
        &format!("  connections ({}) · /audit follow stops", entries.len()),
        St::dim(),
        &ui.pal,
    )];
    let from = entries.len().saturating_sub(FOLLOWED);
    for e in &entries[from..] {
        // One line each here: the first.
        if let Some(l) = row(e, &[], w.saturating_sub(2), &ui.pal).into_iter().next() {
            v.push(format!("  {l}"));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_agents::audit::Decision;
    use cloak_reqwest::style::Colors;

    /// 2026-12-18 14:02:11 UTC.
    const T0: u64 = 1_797_602_531;

    fn entry(tool: &str, host: &str, d: Decision) -> Entry {
        let mut e = Entry::new("code", "s1", tool, d);
        e.time = T0;
        e.host = Some(host.into());
        e
    }

    pub fn fake() -> Vec<Entry> {
        let mut model = entry("model:anthropic", "api.anthropic.com", Decision::Allow);
        model.path = Some("/v1/messages".into());
        model.method = Some("POST".into());
        model.route = Some("vpn:ch".into());
        model.bytes = 48_213;
        let mut shell = entry("connect", "crates.io", Decision::Allow);
        shell.method = Some("port 443".into());
        shell.route = Some("vpn:ch".into());
        shell.bytes = 2_400_000;
        shell.time += 5;
        let mut denied = entry("connect", "evil.example", Decision::Deny);
        denied.method = Some("port 443".into());
        denied.route = Some("vpn:ch".into());
        denied.reason = Some("evil.example isn't in code's allow list".into());
        denied.time += 9;
        let mut mcp = entry("github", "api.github.com", Decision::Allow);
        mcp.method = Some("port 443".into());
        mcp.route = Some("direct".into());
        mcp.time += 20;
        vec![model, shell, denied, mcp]
    }

    #[test]
    fn snapshot() {
        let pal = Palette::new(Colors::None, false);
        let mcp = vec!["github".to_string()];
        let rows = render(&fake(), &Filter::default(), &mcp, 80, &pal);
        assert!(
            rows.iter().all(|l| text::width(l) <= 80),
            "{}",
            plain(&rows)
        );
        assert_eq!(
            plain(&rows),
            "Connections this session  4 in all · 1 refused · 2.3 MB moved · times UTC
14:02:11 ✓ model:anthropic  api.anthropic.com/v1/messages       vpn:ch     47 KB
14:02:16 ✓ shell            crates.io:443                       vpn:ch    2.3 MB
14:02:20 ✗ shell            evil.example:443                    vpn:ch
           evil.example isn't in code's allow list (deny)
14:02:31 ✓ mcp:github       api.github.com:443                  direct

To let cloak-code reach a host: cloak agent profile set code --allow HOST (cloak
agent profile show code shows its rules)."
        );
    }

    #[test]
    fn filters() {
        let pal = Palette::new(Colors::None, false);
        let mcp = vec!["github".to_string()];
        let (f, follow) = Filter::parse(&["denied".into()]);
        assert!(!follow);
        let t = plain(&render(&fake(), &f, &mcp, 80, &pal));
        assert!(
            t.contains("evil.example") && !t.contains("crates.io"),
            "{t}"
        );
        let (f, _) = Filter::parse(&["model".into()]);
        let t = plain(&render(&fake(), &f, &mcp, 80, &pal));
        assert!(t.contains("api.anthropic.com") && !t.contains("crates.io:443"));
        let (f, _) = Filter::parse(&["mcp".into()]);
        let t = plain(&render(&fake(), &f, &mcp, 80, &pal));
        assert!(t.contains("mcp:github") && !t.contains("anthropic.com/"));
        let (f, _) = Filter::parse(&["crates".into()]);
        let t = plain(&render(&fake(), &f, &mcp, 80, &pal));
        assert!(t.contains("crates.io") && !t.contains("evil"));
        let (_, follow) = Filter::parse(&["follow".into()]);
        assert!(follow);
        // A subagent's commands, under its name.
        let mut sub = entry("connect", "crates.io", Decision::Allow);
        sub.agent = "code/explore".into();
        assert_eq!(who(&sub, &mcp), (Who::Shell, "explore/shell".to_string()));
        // The refused rows `a` can open: one per host, newest first.
        let rows = openable(&fake(), &mcp, |h| h != "nope");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host.as_deref(), Some("evil.example"));
        assert!(openable(&fake(), &mcp, |_| false).is_empty());
        let t = plain(&render(&[], &Filter::default(), &mcp, 80, &pal));
        assert!(t.contains("None yet"));
        // Narrow terminals: rows still fit.
        let rows = render(&fake(), &Filter::default(), &mcp, 50, &pal);
        assert!(
            rows.iter().all(|l| text::width(l) <= 50),
            "{}",
            plain(&rows)
        );
    }
}
