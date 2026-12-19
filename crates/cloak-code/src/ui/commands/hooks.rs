//! `/hooks`: the hooks set for this session, by event, with where each
//! comes from, whether it may run (a project's waits for your approval),
//! what it's allowed (network, writing the project) and how its last run
//! went. `/hooks trust` approves the project's. Also the question at the
//! start of a session when a project has hooks you haven't approved.

use std::time::{Duration, SystemTime};

use super::view::{Mark, Report};
use super::{Command, Cx, Flow};
use crate::hooks::{Event, Hook, Hooks, LastRun, Origin};
use crate::setup::App;
use crate::ui::dialogs::confirm;
use crate::ui::input::Keys;
use crate::ui::spinner::elapsed;
use crate::ui::state::{Ui, width};
use crate::ui::text::{St, paint};
use crate::ui::theme::Palette;

/// `/hooks`.
pub const HOOKS: Command = Command {
    name: "hooks",
    aliases: &[],
    help: "the hooks set for this session, and how they last ran",
    args: Some(|_| vec![("trust".into(), "approve this project's hooks".into())]),
    run: |cx, args| Box::pin(run(cx, args)),
};

/// One hook as `/hooks` shows it.
#[derive(Clone, Debug)]
pub struct Row {
    /// When it runs.
    pub event: Event,
    /// Its name.
    pub name: String,
    /// Its matcher ("" for all).
    pub matcher: String,
    /// The command.
    pub command: String,
    /// Where it's set (`~/.config/cloak/code.toml`, `.claude/settings.json`).
    pub place: String,
    /// The project's.
    pub project: bool,
    /// It may run (yours, or approved).
    pub trusted: bool,
    /// It may connect.
    pub network: bool,
    /// It may change the project.
    pub write: bool,
    /// Its time limit.
    pub timeout: Duration,
    /// Its last run, and how long ago.
    pub last: Option<(LastRun, Duration)>,
}

/// What `/hooks` shows.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The hooks.
    pub rows: Vec<Row>,
    /// They run sandboxed here.
    pub sandboxed: bool,
    /// Problems with the settings.
    pub warnings: Vec<String>,
}

/// The facts from the session's hooks.
pub fn facts(hooks: Option<&Hooks>, root: &std::path::Path) -> Facts {
    let Some(h) = hooks else {
        return Facts {
            sandboxed: true,
            ..Facts::default()
        };
    };
    let now = SystemTime::now();
    let last = h.last_runs();
    let rows = h
        .list()
        .iter()
        .enumerate()
        .map(|(i, k)| Row {
            event: k.event,
            name: k.name.clone(),
            matcher: k.matcher.clone(),
            command: k.command.clone(),
            place: k.place(root),
            project: k.origin == Origin::Project,
            trusted: h.trusted(k),
            network: k.network,
            write: k.write,
            timeout: k.timeout,
            last: last.get(i).cloned().flatten().map(|l| {
                let ago = now.duration_since(l.at).unwrap_or_default();
                (l, ago)
            }),
        })
        .collect();
    Facts {
        rows,
        sandboxed: h.sandboxed(),
        warnings: h.warnings.clone(),
    }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    if args.first().map(String::as_str) == Some("trust") {
        let any = ask_trust(app, ui, keys).await;
        if !any {
            ui.notice("Every hook here may run: none is waiting for approval.");
        }
        return Flow::Continue;
    }
    let hooks = app.agent.host.hooks();
    let f = facts(hooks.as_deref(), &app.root);
    ui.say(render(&f, width().saturating_sub(2), &ui.pal));
    Flow::Continue
}

/// "2m ago".
fn ago(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s ago")
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

/// The view, `w` columns wide.
pub fn render(f: &Facts, w: usize, pal: &Palette) -> Vec<String> {
    let mut r = Report::new(pal, w, 8);
    if f.rows.is_empty() {
        r.raw(crate::ui::text::bold("No hooks.", pal));
        r.para(
            "Hooks run your commands when something happens: before a tool runs (they can \
             block it), after it, when you send a message, when the model stops. Set them \
             under [hooks] in code.toml; Claude Code's settings.json hooks are read too.",
            St::dim(),
            0,
        );
        return r.done();
    }
    let sandbox = if f.sandboxed {
        paint(
            "sandboxed: the project read-only, no network (unless allowed)",
            St::fg(pal.ok()),
            pal,
        )
    } else {
        paint(
            "NOT sandboxed here: only yours run, as `unsandboxed = true` allows",
            St::fg(pal.warn()),
            pal,
        )
    };
    r.raw(format!(
        "{} {} {sandbox}",
        crate::ui::text::bold("Hooks", pal),
        paint(&format!("({})", f.rows.len()), St::dim(), pal),
    ));
    for e in Event::ALL {
        let rows: Vec<&Row> = f.rows.iter().filter(|r| r.event == *e).collect();
        if rows.is_empty() {
            continue;
        }
        r.heading(e.name());
        for row in rows {
            let mark = if !row.trusted {
                Mark::Warn
            } else if row.last.as_ref().is_some_and(|(l, _)| !l.ok) {
                Mark::Fail
            } else {
                Mark::Ok
            };
            let matcher = if row.matcher.is_empty() {
                String::new()
            } else {
                format!(" [{}]", row.matcher)
            };
            let mut head = format!("{}{matcher} · {}", row.name, row.place);
            if row.project && !row.trusted {
                head.push_str(" · not approved (/hooks trust)");
            }
            r.check(mark, &head, None);
            let mut what = vec![row.command.clone()];
            let mut allows = Vec::new();
            if row.network {
                allows.push("network (proxy)");
            }
            if row.write {
                allows.push("writes the project");
            }
            if !allows.is_empty() {
                what.push(allows.join(", "));
            }
            what.push(format!("{}s", row.timeout.as_secs()));
            r.para(&what.join(" · "), St::dim(), 4);
            if let Some((l, a)) = &row.last {
                let took = if l.took.is_zero() {
                    String::new()
                } else {
                    format!(" in {}", elapsed(l.took))
                };
                let st = if l.ok { St::dim() } else { St::fg(pal.block()) };
                r.para(&format!("last: {}{took}, {}", l.result, ago(*a)), st, 4);
            }
        }
    }
    for w in &f.warnings {
        r.check(Mark::Warn, w, None);
    }
    r.done()
}

/// Asks to approve the project's hooks that aren't (all at once, showing
/// each). Returns whether
/// there were any.
pub async fn ask_trust(app: &App, ui: &mut Ui, keys: &mut Keys) -> bool {
    let Some(hooks) = app.agent.host.hooks() else {
        return false;
    };
    // A plugin's are asked about with the plugin (`/plugin approve`).
    let waiting: Vec<(&Hook, bool)> = hooks
        .untrusted()
        .into_iter()
        .filter(|(h, _)| h.plugin.is_none())
        .collect();
    if waiting.is_empty() {
        return false;
    }
    let changed = waiting.iter().any(|(_, seen)| *seen);
    let theirs = waiting
        .iter()
        .any(|(h, _)| h.origin == crate::hooks::Origin::UserClaude);
    let mut lines = vec![if theirs {
        "These hooks aren't approved yet, as they are now (from the project, or your \
         ~/.claude/settings.json, which other programs can change too):"
            .to_string()
    } else if changed {
        "This project's hooks changed since you approved them.".to_string()
    } else {
        format!(
            "This project sets {} hook{} (they came with the repository):",
            waiting.len(),
            if waiting.len() == 1 { "" } else { "s" }
        )
    }];
    for (h, _) in &waiting {
        lines.push(describe(h, &app.root));
    }
    lines.push(
        "They'd run sandboxed (the project read-only, no network), but they see your \
         prompts and tool calls and can block them. Approve them?"
            .into(),
    );
    let list: Vec<&Hook> = waiting.iter().map(|(h, _)| *h).collect();
    if confirm(ui, keys, lines).await {
        match hooks.trust(&list) {
            Ok(()) => ui.notice("Approved: they run from now on (a change asks again)."),
            Err(e) => ui.warning(&e),
        }
    } else {
        ui.notice("Not approved: they won't run. /hooks trust asks again.");
    }
    true
}

/// One line for a hook in the question.
fn describe(h: &Hook, root: &std::path::Path) -> String {
    let matcher = if h.matcher.is_empty() {
        String::new()
    } else {
        format!(" [{}]", h.matcher)
    };
    format!(
        "│ {}{matcher}: {}  ({})",
        h.event.name(),
        crate::tools::one_line(&h.command, 60),
        h.place(root)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;

    fn row(event: Event, name: &str, trusted: bool, last: Option<(&str, bool)>) -> Row {
        Row {
            event,
            name: name.into(),
            matcher: if event == Event::PreToolUse {
                "Bash".into()
            } else {
                String::new()
            },
            command: format!("~/hooks/{name}"),
            place: if trusted {
                "~/.config/cloak/code.toml".into()
            } else {
                ".claude/settings.json".into()
            },
            project: !trusted,
            trusted,
            network: false,
            write: name == "fmt",
            timeout: Duration::from_secs(60),
            last: last.map(|(r, ok)| {
                (
                    LastRun {
                        at: SystemTime::now(),
                        event,
                        result: r.into(),
                        ok,
                        took: Duration::from_millis(120),
                    },
                    Duration::from_secs(125),
                )
            }),
        }
    }

    #[test]
    fn snapshot() {
        let pal = Palette::new(Colors::None, false);
        let f = Facts {
            rows: vec![
                row(
                    Event::PreToolUse,
                    "guard.sh",
                    true,
                    Some(("blocked (exit 2)", true)),
                ),
                row(Event::PreToolUse, "check.sh", false, None),
                row(Event::PostToolUse, "fmt", true, Some(("timed out", false))),
            ],
            sandboxed: true,
            warnings: vec![],
        };
        let rows = render(&f, 80, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 80));
        assert_eq!(
            plain(&rows),
            "Hooks (3) sandboxed: the project read-only, no network (unless allowed)

PreToolUse
✓ guard.sh [Bash] · ~/.config/cloak/code.toml
    ~/hooks/guard.sh · 60s
    last: blocked (exit 2) in 0.1s, 2m ago
! check.sh [Bash] · .claude/settings.json · not approved (/hooks trust)
    ~/hooks/check.sh · 60s

PostToolUse
✗ fmt · ~/.config/cloak/code.toml
    ~/hooks/fmt · writes the project · 60s
    last: timed out in 0.1s, 2m ago"
        );
        let rows = render(&Facts::default(), 40, &pal);
        assert!(plain(&rows).starts_with("No hooks."));
        let f = Facts {
            sandboxed: false,
            ..f
        };
        assert!(plain(&render(&f, 100, &pal)).contains("NOT sandboxed"));
    }
}
