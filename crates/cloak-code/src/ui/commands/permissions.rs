//! `/permissions`: the rules by scope, editable, and a way to test an
//! action against them; plus the mode, taint, what the sandbox enforces
//! and its recent connections.
//!
//! - `/permissions` opens the editor (a list: pick a rule to remove it,
//!   or add one, or test an action); on a dumb terminal it prints;
//! - `/permissions list` prints the rules and the rest;
//! - `/permissions add LIST RULE [SCOPE]`: `/permissions add ask
//!   shell(git push*) project`;
//! - `/permissions remove [LIST] RULE`;
//! - `/permissions test ACTION`: would `shell(git push)` ask?
//!
//! Scopes: `session` (this session only), `project` (sealed in cloak's
//! vault for this project, never in a file the repository carries),
//! `you` (your code.toml). Rules from the project's own
//! `.cloak/code.toml` are shown as `repo` and changed only there.

use serde_json::{Value, json};

use super::{Command, Cx, Flow};
use crate::agent::ToolHost;
use crate::permissions::{self, Call, Decision, Kind, List, Rule, Scope};
use crate::setup::App;
use crate::ui::dialogs::{ask_text, choose, confirm};
use crate::ui::picker::{Item, List as Picker};
use crate::ui::state::{Ui, width};
use crate::ui::status;
use crate::ui::text::{self, St, paint};
use crate::ui::theme::Palette;

/// `/permissions`.
pub const PERMISSIONS: Command = Command {
    name: "permissions",
    aliases: &["allowed-tools"],
    help: "rules by scope (add, remove, test an action), mode, sandbox",
    args: Some(|_| {
        vec![
            ("list".into(), "print the rules, mode and sandbox".into()),
            (
                "add".into(),
                "add LIST RULE [SCOPE]: add ask shell(git push*) project".into(),
            ),
            ("remove".into(), "remove [LIST] RULE".into()),
            (
                "test".into(),
                "test ACTION: would shell(git push) ask?".into(),
            ),
        ]
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let rest = args.get(1..).unwrap_or_default().join(" ");
    match args.first().map(String::as_str) {
        None if !ui.plain() => editor(app, ui, keys).await,
        None | Some("list" | "show") => {
            let lines = report(app, &ui.pal);
            ui.say(lines);
        }
        Some("add") => match parse_add(&rest) {
            Ok((list, rule, scope)) => {
                let lines = add(&app.agent.host, list, rule, scope, &ui.pal);
                ui.say(lines);
            }
            Err(e) => ui.error(&e),
        },
        Some("remove" | "rm" | "delete") => match remove(&app.agent.host, &rest) {
            Ok(line) => ui.say(vec![line]),
            Err(e) => ui.error(&e),
        },
        Some("test" | "check" | "try") => match test(&app.agent.host, &rest) {
            Ok(line) => ui.say(vec![line]),
            Err(e) => ui.error(&e),
        },
        Some(other) => ui.error(&format!(
            "/permissions {other}: try list, add, remove or test (or /permissions alone)"
        )),
    }
    Flow::Continue
}

/// The interactive editor.
async fn editor(app: &mut App, ui: &mut Ui, keys: &mut crate::ui::input::Keys) {
    let mut first = true;
    loop {
        let entries = app.agent.host.rules.lock().unwrap().entries();
        let mut items: Vec<Item> = Vec::new();
        items.push(Item::new(
            "+ add a rule",
            "allow, ask or deny; this session, this project or you",
        ));
        items.push(Item::new(
            "? test an action",
            "would shell(git push) ask? would edit(.git/config)?",
        ));
        let lw = entries
            .iter()
            .map(|(_, r, _)| text::width(&r.to_string()))
            .max()
            .unwrap_or(0);
        for (list, rule, scope) in &entries {
            let mut it = Item::new(
                format!(
                    "{} {}",
                    text::pad(list.name(), 5),
                    text::pad(&rule.to_string(), lw)
                ),
                format!("{} · enter removes", scope.place()),
            );
            it.preview = vec![describe(*list)];
            items.push(it);
        }
        items.push(Item::new(
            "  mode, sandbox and connections",
            "what /permissions list prints",
        ));
        let title = if first {
            format!(
                "Permissions · mode {} · {} rules · deny > ask > allow",
                app.agent.host.mode().name(),
                entries.len()
            )
        } else {
            "Permissions".to_string()
        };
        first = false;
        let Some(i) = choose(ui, keys, Picker::new(&title, items)).await else {
            return;
        };
        let n = entries.len();
        match i {
            0 => {
                let lists = vec![
                    Item::new(
                        "allow",
                        "runs without asking (unless protected or asked about)",
                    ),
                    Item::new("ask", "always asks, in every mode"),
                    Item::new("deny", "never runs"),
                ];
                let Some(l) = choose(ui, keys, Picker::new("Which list?", lists)).await else {
                    continue;
                };
                let list = [List::Allow, List::Ask, List::Deny][l];
                let Some(text) = ask_text(
                    ui,
                    keys,
                    "Rule: shell(git push*), edit(src/**), read(~/notes/**), web(domain:docs.rs), mcp(github:*)",
                )
                .await
                else {
                    continue;
                };
                let rule = match Rule::parse(&text) {
                    Ok(r) => r,
                    Err(e) => {
                        ui.error(&e);
                        continue;
                    }
                };
                let scopes: Vec<Item> = Scope::OFFERED
                    .iter()
                    .map(|s| Item::new(s.name(), s.place()))
                    .collect();
                let Some(s) = choose(ui, keys, Picker::new("Keep it where?", scopes)).await else {
                    continue;
                };
                let lines = add(&app.agent.host, list, rule, Scope::OFFERED[s], &ui.pal);
                ui.say(lines);
            }
            1 => {
                let Some(action) = ask_text(
                    ui,
                    keys,
                    "Action: shell(git push), edit(.git/config), read(~/x), web(docs.rs), mcp(github:search)",
                )
                .await
                else {
                    continue;
                };
                match test(&app.agent.host, &action) {
                    Ok(line) => ui.say(vec![line]),
                    Err(e) => ui.error(&e),
                }
            }
            i if i == n + 2 => {
                let lines = report(app, &ui.pal);
                ui.say(lines);
                return;
            }
            i => {
                let (list, rule, scope) = &entries[i - 2];
                if *scope == Scope::Repo {
                    ui.error(&format!(
                        "{rule} comes from the project's .cloak/code.toml: change it there"
                    ));
                    continue;
                }
                let yes = confirm(
                    ui,
                    keys,
                    vec![format!(
                        "Remove the {} rule {rule} ({})?",
                        list.name(),
                        scope.place()
                    )],
                )
                .await;
                if yes {
                    match app.agent.host.forget(*list, rule) {
                        Ok(_) => ui.notice(&format!("Removed {} {rule}.", list.name())),
                        Err(e) => ui.error(&format!(
                            "Removed {rule} for this session, but not where it's kept: {e}"
                        )),
                    }
                }
            }
        }
    }
}

/// What a list does, in words.
fn describe(list: List) -> String {
    match list {
        List::Allow => "Runs without asking (protected paths and ask rules still ask).".into(),
        List::Ask => "Always asks, in every mode; \"don't ask again\" isn't offered.".into(),
        List::Deny => "Never runs; wins over ask and allow.".into(),
    }
}

/// `LIST RULE [SCOPE]`.
fn parse_add(rest: &str) -> Result<(List, Rule, Scope), String> {
    let usage = "usage: /permissions add allow|ask|deny RULE [session|project|you]";
    let rest = rest.trim();
    let (l, rule) = rest.split_once(' ').ok_or(usage)?;
    let list = List::parse(l).ok_or(usage)?;
    let rule = rule.trim();
    let (rule, scope) = match rule.rsplit_once(' ') {
        Some((r, s)) if !s.contains(')') && Scope::parse(s).is_some() => {
            (r.trim(), Scope::parse(s).unwrap_or(Scope::Session))
        }
        _ => (rule, Scope::Session),
    };
    if scope == Scope::Repo {
        return Err("rules in the project's .cloak/code.toml are added by hand".into());
    }
    Ok((list, Rule::parse(rule)?, scope))
}

/// Adds a rule, and says what happened.
fn add(host: &ToolHost, list: List, rule: Rule, scope: Scope, pal: &Palette) -> Vec<String> {
    let text = rule.to_string();
    // An allow rule with a `*` for a program with options that run code
    // covers less than it seems: say so.
    let note = (list == List::Allow)
        .then(|| crate::permissions::wide_rule_note(&rule))
        .flatten();
    let mut out = match host.remember(list, rule, scope) {
        Ok(()) => vec![paint(
            &format!("Added {} {text} ({}).", list.name(), scope.place()),
            St::fg(pal.ok()),
            pal,
        )],
        Err(e) => vec![paint(
            &format!("Added {} {text} for this session only: {e}", list.name()),
            St::fg(pal.warn()),
            pal,
        )],
    };
    if let Some(n) = note {
        out.push(paint(&format!("Note: {n}."), St::fg(pal.warn()), pal));
    }
    out
}

/// `[LIST] RULE`: takes it out.
fn remove(host: &ToolHost, rest: &str) -> Result<String, String> {
    let rest = rest.trim();
    let (lists, rule) = match rest.split_once(' ') {
        Some((l, r)) if List::parse(l).is_some() => (vec![List::parse(l).unwrap()], r),
        _ => (List::ALL.to_vec(), rest),
    };
    if rule.is_empty() {
        return Err("usage: /permissions remove [allow|ask|deny] RULE".into());
    }
    let rule = Rule::parse(rule)?;
    for list in lists {
        let scope = {
            let rules = host.rules.lock().unwrap();
            rules
                .list(list)
                .contains(&rule)
                .then(|| rules.scope(list, &rule))
        };
        match scope {
            Some(Scope::Repo) => {
                return Err(format!(
                    "{rule} comes from the project's .cloak/code.toml: change it there"
                ));
            }
            Some(scope) => {
                host.forget(list, &rule)?;
                return Ok(format!(
                    "Removed {} {rule} ({}).",
                    list.name(),
                    scope.place()
                ));
            }
            None => {}
        }
    }
    Err(format!("there's no rule {rule}"))
}

/// What the rules would do with `action` (`shell(git push)`,
/// `edit(.git/config)`, `read(~/notes.txt)`, `web(docs.rs)`,
/// `mcp(github:search)`, or a tool's name), in one line.
pub fn test(host: &ToolHost, action: &str) -> Result<String, String> {
    let action = action.trim();
    if action.is_empty() {
        return Err("usage: /permissions test ACTION, like shell(git push)".into());
    }
    let (tool, arg) = match action.split_once('(') {
        Some((t, rest)) => (
            t.trim().to_ascii_lowercase(),
            rest.strip_suffix(')')
                .ok_or_else(|| format!("`{action}`: write tool(what), like shell(git push)"))?
                .to_string(),
        ),
        None => (action.to_ascii_lowercase(), String::new()),
    };
    let (name, input): (String, Value) = match tool.as_str() {
        "shell" | "bash" => ("shell".into(), json!({ "command": arg })),
        "read" => ("read".into(), json!({ "path": arg })),
        "edit" => (
            "edit".into(),
            json!({"path": arg, "old_string": "", "new_string": ""}),
        ),
        "write" => ("write".into(), json!({"path": arg, "content": ""})),
        "glob" | "grep" => (tool.clone(), json!({"pattern": "*", "path": arg})),
        "web" | "web_fetch" | "webfetch" | "fetch" => {
            let a = arg.strip_prefix("domain:").unwrap_or(&arg);
            let url = if a.contains("://") {
                a.to_string()
            } else {
                format!("https://{a}")
            };
            ("web_fetch".into(), json!({ "url": url }))
        }
        "mcp" => {
            let (s, t) = arg
                .split_once(':')
                .ok_or("write mcp(server:tool), like mcp(github:search)")?;
            (format!("mcp__{s}__{t}"), json!({}))
        }
        other => (other.to_string(), json!({})),
    };
    let ctx = &host.ctx;
    let (kind, subject, risky, protected) = match host.registry.get(&name) {
        Some(t) => (
            t.kind(),
            t.subject(&input, ctx),
            t.risky(&input, ctx),
            t.protected(&input, ctx),
        ),
        None => {
            let kind = match name.as_str() {
                "web_fetch" => Kind::Network,
                _ => Kind::Other,
            };
            let subject = input["url"].as_str().unwrap_or("").to_string();
            (kind, subject, None, None)
        }
    };
    let call = Call {
        tool: &name,
        kind,
        subject: &subject,
        risky,
        protected,
    };
    let mode = host.mode();
    let w = permissions::explain(mode, &host.rules_now(), host.is_tainted(), &call);
    let rules = host.rules.lock().unwrap();
    let by = |r: &Option<(List, Rule)>| match r {
        Some((l, r)) => format!(
            " (the {} rule {r}, {})",
            l.name(),
            rules.scope(*l, r).place()
        ),
        None => String::new(),
    };
    Ok(match &w.decision {
        Decision::Allow => format!(
            "{action}: runs without asking{}",
            match &w.rule {
                Some(_) => by(&w.rule),
                None => format!(" (mode {})", mode.name()),
            }
        ),
        Decision::Ask(_) if matches!(w.rule, Some((List::Ask, _))) => {
            let (_, r) = w.rule.as_ref().expect("matched");
            format!(
                "{action}: asks every time: the ask rule {r}, {} (\"don't ask again\" isn't \
                 offered)",
                rules.scope(List::Ask, r).place()
            )
        }
        Decision::Ask(why) => format!(
            "{action}: asks{}: {why}{}",
            if w.sticky { " every time" } else { "" },
            by(&w.rule),
        ),
        Decision::Deny(why) => format!("{action}: refused: {why}"),
    })
}

/// The printed view: the mode, the rules by list and scope, taint, the
/// sandbox and its recent connections.
fn report(app: &App, pal: &Palette) -> Vec<String> {
    let pal = *pal;
    let ok = |s: &str| paint(s, St::fg(pal.ok()), &pal);
    let rules = app.agent.host.rules.lock().unwrap().clone();
    let k = |s: &str| paint(&text::pad(s, 8), St::dim(), &pal);
    let mut v = vec![format!(
        "{} {}",
        k("mode"),
        status::mode_label(app.agent.host.mode(), &pal)
    )];
    for list in List::ALL {
        let rs = rules.list(list);
        let st = match list {
            List::Allow => St::fg(pal.ok()),
            List::Ask => St::fg(pal.warn()),
            List::Deny => St::fg(pal.block()),
        };
        if rs.is_empty() {
            v.push(format!(
                "{} {}",
                k(list.name()),
                paint("(none)", St::dim(), &pal)
            ));
            continue;
        }
        for (i, r) in rs.iter().enumerate() {
            v.push(format!(
                "{} {}  {}",
                if i == 0 { k(list.name()) } else { k("") },
                paint(&r.to_string(), st, &pal),
                paint(rules.scope(list, r).name(), St::dim(), &pal)
            ));
        }
    }
    v.push(paint(
        "         deny > ask > allow · .git, .claude, rc files, credentials \
         always ask",
        St::dim(),
        &pal,
    ));
    let dirs = &app.agent.host.ctx.dirs;
    if !dirs.is_empty() {
        v.push(format!(
            "{} {}",
            k("folders"),
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let hosts = app.hosts.hosts();
    if !hosts.is_empty() {
        v.push(format!(
            "{} {}  {}",
            k("hosts"),
            ok(&hosts.join(", ")),
            paint("let through this session", St::dim(), &pal)
        ));
    }
    if let Some(t) = app.agent.host.taint_source() {
        v.push(paint(
            &format!("⚠ This session read untrusted content ({t}): risky actions always ask."),
            St::fg(pal.warn()),
            &pal,
        ));
    }
    v.push(String::new());
    for d in app.sandbox.details() {
        v.extend(text::wrap(
            &[text::Span::plain(d)],
            width().saturating_sub(2),
            &[],
            &[text::Span::plain("  ")],
            &pal,
        ));
    }
    let recs = app.egress.records();
    if !recs.is_empty() {
        v.push(String::new());
        v.push(text::bold("The sandbox's recent connections", &pal));
        for r in recs.iter().rev().take(10) {
            let mark = if r.allowed {
                ok("✓")
            } else {
                paint("✗", St::fg(pal.block()), &pal)
            };
            v.push(format!(
                "{mark} {}:{}  {}",
                r.host,
                r.port,
                paint(&r.note, St::dim(), &pal)
            ));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::{Mode, Rules};

    fn host(dir: &std::path::Path, mode: Mode, rules: Rules) -> std::sync::Arc<ToolHost> {
        ToolHost::new(
            crate::tools::Registry::builtin(),
            crate::tools::testing::context(dir),
            rules,
            mode,
            true,
        )
    }

    #[test]
    fn testing_actions() {
        let d = tempfile::tempdir().unwrap();
        let rules = Rules::lists(
            &["shell(git *)".into()],
            &["shell(git push*)".into()],
            &["shell(rm -rf /*)".into()],
        )
        .unwrap();
        let h = host(d.path(), Mode::Ask, rules);
        let t = |a: &str| test(&h, a).unwrap();
        let s = t("shell(git push origin main)");
        assert!(
            s.contains("asks") && s.contains("shell(git push*)") && s.contains("every time"),
            "{s}"
        );
        let s = t("shell(git status)");
        assert!(
            s.contains("runs without asking") && s.contains("allow rule shell(git *)"),
            "{s}"
        );
        assert!(t("shell(rm -rf /x)").contains("refused"));
        assert!(t("shell(make)").contains("asks: runs a command"));
        let s = t("edit(.git/config)");
        assert!(s.contains("protected") && s.contains("every time"), "{s}");
        assert!(t("read(src/a.rs)").contains("runs without asking (mode ask)"));
        assert!(t("read(/etc/hosts)").contains("reads outside the project"));
        assert!(t("web(docs.rs)").contains("asks"));
        assert!(t("mcp(github:search)").contains("asks: runs a tool"));
        assert!(test(&h, "shell(oops").is_err());
        // In auto mode, ask rules and protected paths still ask.
        let h = host(
            d.path(),
            Mode::Auto,
            Rules::lists(&["*".into()], &["web".into()], &[]).unwrap(),
        );
        assert!(test(&h, "web(docs.rs)").unwrap().contains("asks"));
        assert!(
            test(&h, "edit(.claude/settings.json)")
                .unwrap()
                .contains("asks")
        );
        assert!(
            test(&h, "edit(src/x.rs)")
                .unwrap()
                .contains("runs without asking")
        );
    }

    #[test]
    fn adding_and_removing() {
        let d = tempfile::tempdir().unwrap();
        let h = host(d.path(), Mode::Ask, Rules::default());
        let (l, r, s) = parse_add("ask shell(git push*) project").unwrap();
        assert_eq!(
            (l, r.to_string(), s),
            (List::Ask, "shell(git push*)".into(), Scope::Project)
        );
        let (l, r, s) = parse_add("allow shell(echo a b)").unwrap();
        assert_eq!(
            (l, r.to_string(), s),
            (List::Allow, "shell(echo a b)".into(), Scope::Session)
        );
        assert!(parse_add("maybe x").is_err());
        assert!(parse_add("deny x repo").is_err());
        // No store here: a project rule holds for the session, and says so.
        let pal = Palette::new(cloak_reqwest::style::Colors::None, false);
        let out = add(
            &h,
            List::Ask,
            Rule::parse("web").unwrap(),
            Scope::Project,
            &pal,
        );
        assert!(out[0].contains("this session only"), "{out:?}");
        assert!(
            test(&h, "web(x.org)")
                .unwrap()
                .contains("asks every time: the ask rule web")
        );
        assert!(remove(&h, "web").unwrap().starts_with("Removed ask web"));
        assert!(remove(&h, "web").is_err());
    }
}
