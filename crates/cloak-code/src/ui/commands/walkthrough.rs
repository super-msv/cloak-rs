//! `/walkthrough`: what a turn did, as one view to check it by: what you
//! asked, the files it changed, the commands it ran (the checks among
//! them, with how they ended), the secrets it used by reference, and what
//! left this machine during it.
//!
//! Made from what the session already keeps (the checkpoint journal and
//! the conversation), so nothing new is stored; it stays in the session
//! (encrypted) unless you copy it out. `/walkthrough 2` shows the turn
//! before the last.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use cloak_agents::Traffic;

use super::view::{Mark, Report};
use super::{Command, Cx, Flow};
use crate::checkpoint::{Before, Checkpoint};
use crate::model::{Block, Message};
use crate::setup::App;
use crate::ui::state::{ToolTime, width};
use crate::ui::text::St;
use crate::ui::theme::Palette;

/// `/walkthrough`.
pub const WALKTHROUGH: Command = Command {
    name: "walkthrough",
    aliases: &["changes"],
    help: "what the last turn changed and ran, and what left this machine (/walkthrough 2: the one before)",
    args: Some(choices),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn choices(_: &App) -> Vec<(String, String)> {
    vec![
        ("1".into(), "the last turn".into()),
        ("2".into(), "the turn before it".into()),
    ]
}

/// A command the turn ran: what, and whether it failed (none: no result).
pub type Ran = (String, Option<bool>);

/// The session's traffic, per tool.
pub type PerTool = BTreeMap<String, Traffic>;

/// What the turn did, gathered.
#[derive(Debug, Default, Clone)]
pub struct Turn {
    /// What you asked.
    pub prompt: String,
    /// Each file changed, once: (path, "new" / "changed" / "deleted", the
    /// command that did it, if one did).
    pub files: Vec<(String, &'static str, Option<String>)>,
    /// Commands whose changes couldn't be tracked.
    pub untracked: Vec<String>,
    /// The commands run, in order.
    pub commands: Vec<Ran>,
    /// The other tools called, with how many times.
    pub tools: Vec<(String, usize)>,
    /// Secrets the commands used by reference (`$CLOAK_SECRET_NAME`).
    pub secrets: Vec<String>,
    /// What went out during the turn, per destination: (who, requests,
    /// bytes, whether it was the model). None: not known for this turn.
    pub sent: Option<Vec<(String, u64, u64, bool)>>,
    /// The model is on this machine or your network (its requests never
    /// left).
    pub local_model: bool,
}

/// Whether a command looks like a check: tests, builds, linters.
pub fn is_check(cmd: &str) -> bool {
    const WORDS: &[&str] = &[
        "test", "check", "build", "clippy", "lint", "fmt", "vet", "tsc", "pytest", "mypy", "ruff",
        "eslint", "verify",
    ];
    cmd.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .any(|w| WORDS.contains(&w))
}

/// The secrets a command names (`$CLOAK_SECRET_NAME`, `${CLOAK_SECRET_NAME}`).
pub fn secrets_in(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in cmd.split("CLOAK_SECRET_").skip(1) {
        let name: String = part
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Gathers turn `cp` from the conversation (`messages`, up to `until`,
/// where the next turn starts) and, when given, the session's traffic
/// when it started and now, and the tools it finished (`done`: a CLI
/// agent's calls aren't in the conversation).
pub fn gather(
    cp: &Checkpoint,
    until: Option<usize>,
    messages: &[Message],
    root: &Path,
    traffic: Option<(&PerTool, &PerTool)>,
    done: Option<&[ToolTime]>,
) -> Turn {
    let mut t = Turn {
        prompt: cp.prompt.clone(),
        untracked: cp.untracked.clone(),
        ..Turn::default()
    };
    for path in cp.files() {
        let all: Vec<_> = cp.changes.iter().filter(|c| c.path == path).collect();
        let (first, last) = (all[0], all[all.len() - 1]);
        let what = match (&first.before, &last.after) {
            (Before::Missing, Some(_)) => "new",
            (_, None) => "deleted",
            _ => "changed",
        };
        let shown = path.strip_prefix(root).unwrap_or(path);
        t.files.push((
            shown.to_string_lossy().into_owned(),
            what,
            all.iter().find_map(|c| c.command.clone()),
        ));
    }
    // The turn's messages: after yours, up to the next of yours.
    if let Some(pos) = cp.position {
        let end = until.unwrap_or(messages.len()).min(messages.len());
        let turn = messages.get(pos + 1..end).unwrap_or_default();
        let mut failed: HashMap<&str, bool> = HashMap::new();
        for m in turn {
            for b in &m.content {
                if let Block::ToolResult { id, is_error, .. } = b {
                    failed.insert(id, *is_error);
                }
            }
        }
        let mut tools: Vec<(String, usize)> = Vec::new();
        for m in turn {
            for b in &m.content {
                let Block::ToolUse { id, name, input } = b else {
                    continue;
                };
                match input["command"].as_str() {
                    Some(cmd) if name == "shell" || name == "bash" => {
                        for s in secrets_in(cmd) {
                            if !t.secrets.contains(&s) {
                                t.secrets.push(s);
                            }
                        }
                        t.commands
                            .push((cmd.to_string(), failed.get(id.as_str()).copied()));
                    }
                    _ => match tools.iter_mut().find(|(n, _)| n == name) {
                        Some((_, k)) => *k += 1,
                        None => tools.push((name.clone(), 1)),
                    },
                }
            }
        }
        t.tools = tools;
    }
    if let Some(done) = done.filter(|_| t.commands.is_empty() && t.tools.is_empty()) {
        for d in done {
            for s in secrets_in(&d.summary) {
                if !t.secrets.contains(&s) {
                    t.secrets.push(s);
                }
            }
            // Refused before it ran counts as failed.
            t.commands
                .push((d.summary.clone(), Some(d.is_error || d.took.is_none())));
        }
    }
    if let Some((before, now)) = traffic {
        let mut sent = Vec::new();
        for (who, n) in now {
            let b = before.get(who).copied().unwrap_or_default();
            let (reqs, bytes) = (
                n.requests.saturating_sub(b.requests),
                n.bytes.saturating_sub(b.bytes),
            );
            if reqs > 0 || bytes > 0 {
                let (who, model) = match who.strip_prefix("model:") {
                    Some(m) => (m.to_string(), true),
                    None => (who.clone(), false),
                };
                sent.push((who, reqs, bytes, model));
            }
        }
        t.sent = Some(sent);
    }
    t
}

/// `t` with every piece the model, a command or a server chose (the
/// prompt, paths, commands, tool and host names) safe for the terminal:
/// no escape sequences, control or bidi characters.
pub fn shown(t: &Turn) -> Turn {
    let s = |x: &str| cloak_reqwest::safe::line(x).into_owned();
    let mut t = t.clone();
    t.prompt = s(&t.prompt);
    for (path, _, by) in &mut t.files {
        *path = s(path);
        if let Some(b) = by {
            *b = s(b);
        }
    }
    for u in &mut t.untracked {
        *u = s(u);
    }
    for (c, _) in &mut t.commands {
        *c = s(c);
    }
    for (n, _) in &mut t.tools {
        *n = s(n);
    }
    for n in &mut t.secrets {
        *n = s(n);
    }
    for (who, ..) in t.sent.iter_mut().flatten() {
        *who = s(who);
    }
    t
}

/// `t` with `scrub` applied to what you or the model wrote: the prompt,
/// the commands and the commands that changed files.
pub fn scrubbed(t: &mut Turn, scrub: &dyn Fn(&str) -> String) {
    t.prompt = scrub(&t.prompt);
    for (c, _) in &mut t.commands {
        *c = scrub(c);
    }
    for (_, _, by) in &mut t.files {
        if let Some(b) = by {
            *b = scrub(b);
        }
    }
}

/// The view, `w` columns wide. `route`: how the model is reached
/// (`direct`: in the clear, shown in the warning colour).
pub fn render(t: &Turn, route: &str, direct: bool, w: usize, pal: &Palette) -> Vec<String> {
    let t = &shown(t);
    let mut r = Report::new(pal, w, 9);
    r.heading("Walkthrough");
    let asked = if t.prompt.is_empty() {
        "(changes made before any message)".to_string()
    } else {
        crate::tools::one_line(&t.prompt, w.saturating_sub(12).max(20))
    };
    r.kv("asked", &asked, St::PLAIN);

    r.heading("What changed");
    if t.files.is_empty() {
        r.para("No files changed.", St::dim(), 2);
    }
    for (path, what, by) in &t.files {
        let by = by
            .as_ref()
            .map(|c| format!(" (by `{}`)", crate::tools::one_line(c, 40)))
            .unwrap_or_default();
        r.check(Mark::Info, &format!("{what:<8} {path}{by}"), None);
    }
    for u in &t.untracked {
        r.check(
            Mark::Warn,
            &format!("not tracked: {u}"),
            Some("/rewind can't put these back"),
        );
    }

    r.heading("What ran");
    if t.commands.is_empty() && t.tools.is_empty() {
        r.para("No commands or tools.", St::dim(), 2);
    }
    for (cmd, failed) in &t.commands {
        let mark = match failed {
            Some(true) => Mark::Fail,
            Some(false) => Mark::Ok,
            None => Mark::Info,
        };
        r.check(mark, &crate::tools::one_line(cmd, 200), None);
    }
    if !t.tools.is_empty() {
        let list: Vec<String> = t
            .tools
            .iter()
            .map(|(n, k)| {
                if *k > 1 {
                    format!("{n} ×{k}")
                } else {
                    n.clone()
                }
            })
            .collect();
        r.kv("tools", &list.join(", "), St::PLAIN);
    }

    r.heading("How to check it");
    let checks: Vec<&Ran> = t.commands.iter().filter(|(c, _)| is_check(c)).collect();
    if checks.is_empty() {
        r.para(
            "Nothing was tested or built this turn: ask for it, or run your checks.",
            St::dim(),
            2,
        );
    }
    for (cmd, failed) in checks {
        let (mark, said) = match failed {
            Some(true) => (Mark::Fail, "failed"),
            Some(false) => (Mark::Ok, "passed"),
            None => (Mark::Info, "no result"),
        };
        r.check(
            mark,
            &format!("{} {said}", crate::tools::one_line(cmd, 80)),
            None,
        );
    }

    r.heading("What left this machine");
    r.kv("route", route, super::view::route_st(direct, pal));
    match &t.sent {
        None => r.para(
            "Only kept for the last turn: /audit lists every connection.",
            St::dim(),
            2,
        ),
        Some(s) if s.is_empty() => r.para("Nothing.", St::dim(), 2),
        Some(s) => {
            for (who, reqs, bytes, model) in s {
                let n = if *reqs == 1 {
                    "1 request".to_string()
                } else {
                    format!("{reqs} requests")
                };
                let here = if *model && t.local_model {
                    " (stayed on this machine or your network)"
                } else {
                    ""
                };
                r.kv(
                    who,
                    &format!("{n}, {}{here}", crate::ui::usage::bytes(*bytes)),
                    St::PLAIN,
                );
            }
        }
    }
    if !t.secrets.is_empty() {
        r.kv(
            "secrets",
            &format!(
                "{} (by reference: their values never left)",
                t.secrets.join(", ")
            ),
            St::PLAIN,
        );
    }
    r.done()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let back: usize = match args.first() {
        None => 1,
        Some(a) => match a.parse::<usize>() {
            Ok(n) if n >= 1 => n,
            _ => {
                ui.error("/walkthrough takes how many turns back: 1 (the last), 2...");
                return Flow::Continue;
            }
        },
    };
    let journal = app.agent.host.ctx.journal.clone();
    if let Err(e) = journal.lock().unwrap().attach(&app.agent.session.id) {
        ui.error(&e);
    }
    let cps = journal.lock().unwrap().checkpoints().to_vec();
    let Some(i) = cps.len().checked_sub(back) else {
        ui.error(if cps.is_empty() {
            "no turns yet"
        } else {
            "there aren't that many turns"
        });
        return Flow::Continue;
    };
    // The traffic is known for the last turn only (from when it began).
    let now = app.agent.host.ctx.agents.session().traffic();
    let last = i + 1 == cps.len() && !ui.in_turn;
    let traffic = last.then_some((&ui.stats.turn_traffic_start, &now));
    let until = cps.get(i + 1).and_then(|c| c.position);
    let mut t = gather(
        &cps[i],
        until,
        &app.agent.session.messages,
        &app.root,
        traffic,
        last.then_some(ui.stats.tools.as_slice()),
    );
    t.local_model = matches!(app.route.as_str(), "local" | "local (LAN)");
    // Saved secrets out of what's shown, as `/export` takes them out: a
    // value you pasted into the prompt, or one a command spelled out.
    let scrub = super::export::scrubber(app);
    scrubbed(&mut t, &scrub);
    let direct = app.tone == crate::net::Tone::Warning;
    let rows = render(&t, &app.route, direct, width().saturating_sub(2), &ui.pal);
    ui.say(rows);
    Flow::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::Change;
    use crate::model::Role;
    use cloak_reqwest::style::Colors;
    use serde_json::json;

    fn cp(position: Option<usize>) -> Checkpoint {
        Checkpoint {
            at: 0,
            prompt: "fix the parser".into(),
            position,
            fingerprint: None,
            changes: vec![
                Change {
                    path: "/p/src/new.rs".into(),
                    before: Before::Missing,
                    after: Some("h1".into()),
                    command: None,
                    exact: false,
                },
                Change {
                    path: "/p/src/lib.rs".into(),
                    before: Before::Kept { hash: "a".into() },
                    after: Some("b".into()),
                    command: None,
                    exact: false,
                },
                Change {
                    path: "/p/old.txt".into(),
                    before: Before::Kept { hash: "a".into() },
                    after: None,
                    command: Some("rm old.txt".into()),
                    exact: false,
                },
            ],
            untracked: vec![],
        }
    }

    fn conversation() -> Vec<Message> {
        let call = |id: &str, name: &str, input| Block::ToolUse {
            id: id.into(),
            name: name.into(),
            input,
        };
        let result = |id: &str, is_error| Block::ToolResult {
            id: id.into(),
            content: String::new(),
            is_error,
        };
        vec![
            Message::user("earlier"),
            Message::assistant("ok"),
            Message::user("fix the parser"),
            Message {
                role: Role::Assistant,
                content: vec![
                    call("1", "edit", json!({})),
                    call("2", "shell", json!({"command": "cargo test -p x"})),
                    call(
                        "3",
                        "shell",
                        json!({"command": "curl -H \"Authorization: $CLOAK_SECRET_GH\" x"}),
                    ),
                    call("4", "edit", json!({})),
                ],
            },
            Message {
                role: Role::User,
                content: vec![result("1", false), result("2", true), result("3", false)],
            },
        ]
    }

    #[test]
    fn saved_secrets_are_scrubbed() {
        let mut t = Turn {
            prompt: "use hunter2hunter2 for the login".into(),
            ..Turn::default()
        };
        t.commands
            .push(("curl -u me:hunter2hunter2 x".into(), Some(false)));
        let scrub = |s: &str| s.replace("hunter2hunter2", "[credential X]");
        scrubbed(&mut t, &scrub);
        assert!(!t.prompt.contains("hunter2"), "{}", t.prompt);
        assert!(!t.commands[0].0.contains("hunter2"), "{}", t.commands[0].0);
    }

    #[test]
    fn gathers_a_turn() {
        let before = BTreeMap::from([(
            "model:anthropic".to_string(),
            Traffic {
                requests: 2,
                bytes: 1000,
                sent: 0,
            },
        )]);
        let now = BTreeMap::from([
            (
                "model:anthropic".to_string(),
                Traffic {
                    requests: 5,
                    bytes: 4000,
                    sent: 0,
                },
            ),
            ("web_fetch".to_string(), Traffic::default()),
        ]);
        let t = gather(
            &cp(Some(2)),
            None,
            &conversation(),
            Path::new("/p"),
            Some((&before, &now)),
            None,
        );
        assert_eq!(
            t.files,
            [
                ("src/new.rs".to_string(), "new", None),
                ("src/lib.rs".to_string(), "changed", None),
                (
                    "old.txt".to_string(),
                    "deleted",
                    Some("rm old.txt".to_string())
                ),
            ]
        );
        assert_eq!(t.commands[0], ("cargo test -p x".to_string(), Some(true)));
        assert_eq!(t.tools, [("edit".to_string(), 2)]);
        assert_eq!(t.secrets, ["GH"]);
        assert_eq!(t.sent, Some(vec![("anthropic".to_string(), 3, 3000, true)]));

        let pal = Palette::new(Colors::None, false);
        let text = super::super::view::plain(&render(&t, "vpn (ch)", false, 80, &pal));
        for want in [
            "fix the parser",
            "new      src/new.rs",
            "deleted  old.txt (by `rm old.txt`)",
            "cargo test -p x failed",
            "edit ×2",
            "anthropic 3 requests",
            "GH (by reference",
            "vpn (ch)",
        ] {
            assert!(text.contains(want), "{want:?} in\n{text}");
        }
        // The secret's value isn't anywhere: only its name.
        assert!(!text.contains("Authorization: ghp"), "{text}");
        // What a command or the model chose can't drive the terminal.
        let mut evil = t.clone();
        evil.commands
            .push(("echo \x1b]52;c;aGk=\x07 \u{202e}x".into(), Some(false)));
        evil.files.push(("a\x1b[2Jb".into(), "new", None));
        let rows = render(&evil, "vpn", false, 100, &pal);
        let text = super::super::view::plain(&rows);
        assert!(!text.contains("]52;") && !text.contains("[2J"), "{text}");
        assert!(!text.contains('\u{202e}'), "{text}");
        // A model on this machine: its requests never left.
        let mut t = t;
        t.local_model = true;
        let text = super::super::view::plain(&render(&t, "local", false, 100, &pal));
        assert!(text.contains("stayed on this machine"), "{text}");
        // An older turn ends where the next began.
        let t = gather(
            &cp(Some(0)),
            Some(2),
            &conversation(),
            Path::new("/p"),
            None,
            None,
        );
        assert!(t.commands.is_empty() && t.tools.is_empty(), "{t:?}");
    }

    #[test]
    fn a_cli_agents_tools_come_from_the_turn() {
        let done = [
            ToolTime {
                summary: "Write NOTES.md".into(),
                took: Some(std::time::Duration::from_millis(5)),
                is_error: false,
            },
            ToolTime {
                summary: "cargo test".into(),
                took: None,
                is_error: false,
            },
        ];
        let t = gather(
            &cp(Some(0)),
            None,
            &[Message::user("x")],
            Path::new("/p"),
            None,
            Some(&done),
        );
        assert_eq!(
            t.commands,
            [
                ("Write NOTES.md".to_string(), Some(false)),
                // Refused before it ran.
                ("cargo test".to_string(), Some(true)),
            ]
        );
    }

    #[test]
    fn an_older_turn_or_a_quiet_one() {
        let t = gather(
            &Checkpoint {
                changes: vec![],
                ..cp(None)
            },
            None,
            &[],
            Path::new("/p"),
            None,
            None,
        );
        let pal = Palette::new(Colors::None, false);
        let text = super::super::view::plain(&render(&t, "local", false, 60, &pal));
        assert!(text.contains("No files changed."), "{text}");
        assert!(text.contains("Nothing was tested"), "{text}");
        assert!(text.contains("/audit lists every"), "{text}");
        // Narrow terminals still fit.
        for row in render(&t, "local", true, 30, &pal) {
            assert!(
                crate::ui::text::strip_ansi(&row).chars().count() <= 30,
                "{row}"
            );
        }
    }

    #[test]
    fn checks_and_secrets() {
        assert!(is_check("cargo test --workspace"));
        assert!(is_check("npm run lint"));
        assert!(is_check("go vet ./..."));
        assert!(!is_check("ls -la"));
        assert!(!is_check("cat testdata.txt"));
        assert_eq!(
            secrets_in("a $CLOAK_SECRET_A_B ${CLOAK_SECRET_C} $CLOAK_SECRET_A_B"),
            ["A_B", "C"]
        );
    }
}
