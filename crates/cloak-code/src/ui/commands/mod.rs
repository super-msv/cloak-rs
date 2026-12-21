//! The slash commands: one [`Command`] each, in its own file, listed once
//! in [`ALL`]. The `/` menu, the argument menus, `/help` and "did you
//! mean" all read this list; [`run`] finds the command and calls it.
//!
//! A new command:
//!
//! ```ignore
//! // ui/commands/hello.rs
//! use super::{Command, Cx, Flow};
//!
//! pub const HELLO: Command = Command {
//!     name: "hello",
//!     aliases: &["hi"],
//!     help: "say hello",
//!     args: None,
//!     run: |cx, args| Box::pin(run(cx, args)),
//! };
//!
//! async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
//!     cx.ui.say(vec![format!("Hello, {}", args.join(" "))]);
//!     Flow::Continue
//! }
//! ```
//!
//! then `mod hello;` and `hello::HELLO,` in [`ALL`] below, where it
//! goes in the menu and in /help.

use futures_util::future::LocalBoxFuture;

use crate::setup::App;

use super::input::Keys;
use super::state::Ui;

mod agents;
pub mod audit;
pub mod bg;
mod branch;
mod compact;
pub mod computer;
pub(crate) mod context;
mod copy;
pub mod cost;
pub mod custom;
mod doctor;
mod effort;
mod exit;
mod export;
mod goal;
mod help;
pub mod hooks;
mod init;
mod jobs;
pub mod keys;
pub mod mcp;
mod mcp_login;
mod memory;
pub mod mode;
pub mod model;
mod new;
mod offline;
mod permissions;
mod plan;
pub mod plugin;
mod privacy;
mod rename;
mod repeat;
pub mod resume;
mod rewind;
mod route;
mod rules;
mod sandbox;
mod secrets;
mod spec;
mod status;
mod style;
mod taint;
pub mod theme;
mod tools;
mod unattended;
mod undo;
mod view;
pub mod walkthrough;

/// What the session does after a command (or a message).
pub enum Flow {
    /// Back to the prompt.
    Continue,
    /// Leave.
    Exit,
    /// Send this to the model.
    Send(String),
}

/// What a command works with.
pub struct Cx<'a> {
    /// The session.
    pub app: &'a mut App,
    /// The terminal.
    pub ui: &'a mut Ui,
    /// Keys, for pickers.
    pub keys: &'a mut Keys,
}

/// A command's handler: the context and its words after the name.
pub type Run = for<'a> fn(Cx<'a>, Vec<String>) -> LocalBoxFuture<'a, Flow>;

/// A command's argument completer: each choice and what it does.
pub type Choices = fn(&App) -> Vec<(String, String)>;

/// One slash command.
pub struct Command {
    /// Its name, without the `/`.
    pub name: &'static str,
    /// Other names it answers to (not listed).
    pub aliases: &'static [&'static str],
    /// What it does, one line, for the menu and /help.
    pub help: &'static str,
    /// The choices for its first argument, with what each does (for the
    /// argument menu).
    pub args: Option<Choices>,
    /// What it does.
    pub run: Run,
}

/// Every command, in the order the menu and /help list them.
pub const ALL: &[Command] = &[
    help::HELP,
    model::MODEL,
    mode::MODE,
    offline::OFFLINE,
    computer::COMPUTER,
    route::ROUTE,
    privacy::PRIVACY,
    plan::PLAN,
    spec::SPEC,
    goal::GOAL,
    repeat::LOOP,
    effort::EFFORT,
    new::NEW,
    new::CLEAR,
    resume::RESUME,
    rename::RENAME,
    branch::BRANCH,
    export::EXPORT,
    copy::COPY,
    compact::COMPACT,
    context::CONTEXT,
    memory::MEMORY,
    rules::RULES,
    init::INIT,
    cost::COST,
    status::STATUS,
    doctor::DOCTOR,
    mcp::MCP,
    plugin::PLUGIN,
    tools::TOOLS,
    agents::AGENTS,
    permissions::PERMISSIONS,
    secrets::SECRETS,
    sandbox::SANDBOX,
    hooks::HOOKS,
    audit::AUDIT,
    taint::TAINT,
    unattended::UNATTENDED,
    theme::THEME,
    style::OUTPUT_STYLE,
    keys::VIM,
    keys::KEYBINDINGS,
    jobs::JOBS,
    bg::BG,
    bg::SESSIONS,
    rewind::REWIND,
    undo::UNDO,
    walkthrough::WALKTHROUGH,
    exit::EXIT,
];

/// The command called `name` (or by an alias).
pub fn find(name: &str) -> Option<&'static Command> {
    ALL.iter()
        .find(|c| c.name == name || c.aliases.contains(&name))
}

/// The menu's entries: `/name` and what it does.
pub fn menu() -> Vec<(String, String)> {
    ALL.iter()
        .map(|c| (format!("/{}", c.name), c.help.to_string()))
        .collect()
}

/// Other names commands answer to: (`/quit`, `/exit`).
pub fn aliases() -> Vec<(String, String)> {
    ALL.iter()
        .flat_map(|c| {
            c.aliases
                .iter()
                .map(move |a| (format!("/{a}"), format!("/{}", c.name)))
        })
        .collect()
}

/// Fills the editor's menus: the built-in commands, then the custom
/// commands and skills (marked by where they come from), aliases,
/// argument choices and hints. Called at the start and after each line
/// sent, so new command files show up.
pub fn refresh(app: &App, ui: &mut Ui) {
    let customs = custom::load(app);
    let mut m = menu();
    m.extend(
        customs
            .iter()
            .map(|c| (format!("/{}", c.name), c.menu_text())),
    );
    // MCP servers' prompts: `/mcp__SERVER__PROMPT`.
    let prompts = app.mcp.prompts();
    m.extend(prompts.iter().map(|(s, p)| {
        let what = if p.description.is_empty() {
            format!("(MCP {s})")
        } else {
            format!("{} (MCP {s})", p.description)
        };
        (format!("/mcp__{s}__{}", p.name), what)
    }));
    ui.editor.commands = m;
    ui.editor.aliases = aliases();
    ui.editor.args = arg_menu(app);
    ui.editor.arg_hints = customs
        .iter()
        .filter_map(|c| c.argument_hint.clone().map(|h| (format!("/{}", c.name), h)))
        .chain(
            prompts
                .iter()
                .filter(|(_, p)| !p.arguments.is_empty())
                .map(|(s, p)| (format!("/mcp__{s}__{}", p.name), p.hint())),
        )
        .collect();
    ui.editor.extra = super::mentions::menu(app);
}

/// The argument menus: `/name` and its first argument's choices.
pub fn arg_menu(app: &App) -> Vec<(String, Vec<(String, String)>)> {
    ALL.iter()
        .filter_map(|c| c.args.map(|f| (format!("/{}", c.name), f(app))))
        .collect()
}

/// Runs `/cmd` (the text after the slash).
pub async fn run(app: &mut App, ui: &mut Ui, keys: &mut Keys, cmd: &str) -> Flow {
    let mut words = cmd.split_whitespace();
    let name = words.next().unwrap_or("");
    let args: Vec<String> = words.map(str::to_string).collect();
    if let Some(c) = find(name) {
        return (c.run)(Cx { app, ui, keys }, args).await;
    }
    if let Some((server, prompt)) = app.mcp.find_prompt(name) {
        let rest = cmd.trim_start()[name.len()..].trim();
        return mcp::run_prompt(app, ui, keys, &server, &prompt, rest).await;
    }
    let customs = custom::load(app);
    match customs.iter().find(|c| c.name == name) {
        Some(c) => {
            let rest = cmd.trim_start()[name.len()..].trim();
            custom::run(app, ui, keys, c, rest).await
        }
        None => {
            let names: Vec<&str> = customs.iter().map(|c| c.name.as_str()).collect();
            ui.error(&unknown_among(name, &names));
            Flow::Continue
        }
    }
}

/// The closest commands to a mistyped one (built-in, or in `extra`),
/// for "did you mean".
fn closest(name: &str, extra: &[&str]) -> Vec<String> {
    // Words people use for a fresh start.
    if matches!(name, "restart" | "reset" | "newchat" | "new-chat" | "fresh") {
        let mut v = vec!["/new".to_string()];
        if name == "restart" {
            v.insert(0, "/resume".into());
        }
        return v;
    }
    let dist = |a: &str, b: &str| {
        let b: Vec<char> = b.chars().collect();
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.chars().enumerate() {
            let mut cur = vec![i + 1];
            for (j, cb) in b.iter().enumerate() {
                let sub = prev[j] + usize::from(ca != *cb);
                cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
            }
            prev = cur;
        }
        prev[b.len()]
    };
    let mut scored: Vec<(usize, String)> = ALL
        .iter()
        .map(|c| c.name)
        .chain(extra.iter().copied())
        .map(|bare| {
            let d = if bare.starts_with(name) || name.starts_with(bare) {
                0
            } else {
                dist(name, bare)
            };
            (d, format!("/{bare}"))
        })
        .filter(|(d, _)| *d <= 2.max(name.len() / 3))
        .collect();
    scored.sort();
    scored.into_iter().take(2).map(|(_, c)| c).collect()
}

/// "there's no /restart: did you mean /resume or /new?"
#[cfg(test)]
pub fn unknown_command(name: &str) -> String {
    unknown_among(name, &[])
}

/// [`unknown_command`], custom commands (`extra`) included.
pub fn unknown_among(name: &str, extra: &[&str]) -> String {
    match closest(name, extra).as_slice() {
        [] => format!("there's no /{name}: /help lists the commands"),
        [one] => format!("there's no /{name}: did you mean {one}?"),
        [a, b, ..] => format!("there's no /{name}: did you mean {a} or {b}?"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_described() {
        let mut seen: Vec<&str> = Vec::new();
        for c in ALL {
            assert!(!c.help.trim().is_empty(), "/{} has no help", c.name);
            for n in std::iter::once(&c.name).chain(c.aliases) {
                assert!(!n.is_empty(), "an empty name");
                assert!(
                    !n.starts_with('/') && !n.contains(char::is_whitespace),
                    "/{n}: no slash or spaces in names"
                );
                assert!(!seen.contains(n), "/{n} is there twice");
                seen.push(n);
            }
        }
    }

    #[test]
    fn found_by_name_and_alias() {
        assert_eq!(find("help").map(|c| c.name), Some("help"));
        assert_eq!(find("?").map(|c| c.name), Some("help"));
        assert_eq!(find("quit").map(|c| c.name), Some("exit"));
        assert_eq!(find("clear").map(|c| c.name), Some("clear"));
        assert!(find("nope").is_none());
        assert_eq!(menu()[0], ("/help".into(), "commands and keys".into()));
        assert_eq!(menu().len(), ALL.len());
        assert!(aliases().contains(&("/quit".into(), "/exit".into())));
    }

    #[test]
    fn did_you_mean_knows_custom_commands() {
        let extra = ["deploy", "frontend:component"];
        assert_eq!(
            unknown_among("deplyo", &extra),
            "there's no /deplyo: did you mean /deploy?"
        );
        assert_eq!(
            unknown_among("frontend:componet", &extra),
            "there's no /frontend:componet: did you mean /frontend:component?"
        );
        assert_eq!(
            unknown_among("modle", &extra),
            "there's no /modle: did you mean /mode or /model?"
        );
    }
}
