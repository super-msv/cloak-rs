//! `/help`: the commands, the keys, and what a message can hold;
//! `/help NAME`: one command.

use super::{ALL, Command, Cx, Flow, custom};
use crate::setup::App;
use crate::slash::Custom;
use crate::ui::keymap;
use crate::ui::text::{self, St};
use crate::ui::theme::Palette;

/// `/help`.
pub const HELP: Command = Command {
    name: "help",
    aliases: &["?"],
    help: "commands and keys",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

/// Every command's name, for `/help NAME`.
fn args(app: &App) -> Vec<(String, String)> {
    ALL.iter()
        .map(|c| (c.name.to_string(), c.help.to_string()))
        .chain(
            custom::load(app)
                .into_iter()
                .map(|c| (c.name.clone(), c.menu_text())),
        )
        .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let pal = cx.ui.pal;
    let customs = custom::load(cx.app);
    let v = match args.first() {
        None => {
            let keys = cx.ui.editor.keymap.clone();
            let mut v = help(&pal, &keys);
            v.extend(custom_lines(&customs, &pal));
            v
        }
        Some(name) => {
            let name = name.trim_start_matches('/');
            if let Some(c) = super::find(name) {
                let mut v = vec![format!(
                    "{} {}",
                    text::paint(&format!("/{}", c.name), St::fg(pal.accent()), &pal),
                    c.help
                )];
                if !c.aliases.is_empty() {
                    let a: Vec<String> = c.aliases.iter().map(|a| format!("/{a}")).collect();
                    v.push(format!("  also {}", a.join(", ")));
                }
                if let Some(f) = c.args {
                    let choices: Vec<String> =
                        f(cx.app).into_iter().map(|(a, _)| a).take(12).collect();
                    v.push(format!("  takes: {}", choices.join(", ")));
                }
                v
            } else if let Some(c) = customs.iter().find(|c| c.name == name) {
                describe(cx.app, c, &pal)
            } else {
                let names: Vec<&str> = customs.iter().map(|c| c.name.as_str()).collect();
                cx.ui.error(&super::unknown_among(name, &names));
                return Flow::Continue;
            }
        }
    };
    cx.ui.say(v);
    Flow::Continue
}

/// One custom command, in full: what it does and takes, where its file
/// is, what it runs and may use, its model.
fn describe(app: &App, c: &Custom, pal: &Palette) -> Vec<String> {
    let mut v = vec![format!(
        "{} {}",
        text::paint(&format!("/{}", c.name), St::fg(pal.accent()), pal),
        c.description
    )];
    if let Some(h) = &c.argument_hint {
        v.push(format!("  takes: {h}"));
    }
    v.push(format!("  from: {} ({})", custom::place(app, c), c.label()));
    if !c.allowed_tools.is_empty() {
        v.push(format!(
            "  may use without asking: {}",
            c.allowed_tools.join(", ")
        ));
    }
    if let Some(m) = &c.model {
        v.push(format!("  model: {m}"));
    }
    v
}

/// The custom commands and skills, for /help.
fn custom_lines(customs: &[Custom], pal: &Palette) -> Vec<String> {
    if customs.is_empty() {
        return Vec::new();
    }
    let mut v = vec![
        String::new(),
        text::paint("Your commands and skills", St::PLAIN.bold(), pal),
    ];
    for c in customs {
        v.push(format!(
            "  {} {}",
            text::paint(
                &text::pad(&format!("/{}", c.name), 13),
                St::fg(pal.accent()),
                pal
            ),
            c.menu_text()
        ));
    }
    v
}

/// The lines of /help.
pub fn help(pal: &Palette, keymap: &keymap::Keymap) -> Vec<String> {
    let head = |s: &str| text::paint(s, St::PLAIN.bold(), pal);
    let mut v = vec![head("Commands")];
    for c in ALL {
        v.push(format!(
            "  {} {}",
            text::paint(
                &text::pad(&format!("/{}", c.name), 13),
                St::fg(pal.accent()),
                pal
            ),
            c.help
        ));
    }
    v.push(String::new());
    v.push(head("Keys"));
    let keys = keymap.help();
    let kw = keys.iter().map(|(k, _)| text::width(k)).max().unwrap_or(0);
    for (k, d) in keys {
        v.push(format!(
            "  {} {}",
            text::paint(&text::pad(&k, kw), St::fg(pal.accent()), pal),
            d
        ));
    }
    v.push(String::new());
    v.push(head("In a message"));
    v.push(format!(
        "  {} run a command yourself (sandboxed); the model sees its output",
        text::paint("!cmd ", St::fg(pal.accent()), pal)
    ));
    v.push(format!(
        "  {} attach a file or a folder's listing (as you type, a menu shows them)",
        text::paint("@path", St::fg(pal.accent()), pal)
    ));
    v.push(String::new());
    v.push(head("Your own commands"));
    v.push(
        "  Markdown files in .cloak/commands (this project) or ~/.config/cloak/commands \
         (yours; .claude/commands is read too) become /name; /help NAME shows one."
            .into(),
    );
    v
}
