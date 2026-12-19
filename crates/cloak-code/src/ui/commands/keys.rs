//! `/vim`: vim's modes and keys in the prompt, on or off (saved as
//! `editor_mode` in your code.toml); see [`crate::ui::editor::vim`].
//!
//! `/keybindings`: your keys file, `~/.config/cloak/keybindings.json` in
//! Claude Code's format, opened in `$VISUAL` or `$EDITOR` (made from a
//! template the first time) and read again when the editor closes; see
//! [`crate::ui::keymap::Keymap`].

use std::sync::Arc;

use super::{Command, Cx, Flow};
use crate::setup::App;
use crate::ui::editor::external;
use crate::ui::editor::vim::Vim;
use crate::ui::keymap::{Keymap, TEMPLATE};
use crate::ui::state::Ui;

/// `/vim`.
pub const VIM: Command = Command {
    name: "vim",
    aliases: &[],
    help: "vim keys in the prompt (normal, insert, visual), on or off (saved)",
    args: Some(|_| {
        vec![
            ("on".into(), "vim's modes and keys".into()),
            ("off".into(), "the usual keys (readline's)".into()),
        ]
    }),
    run: |cx, a| Box::pin(vim(cx, a)),
};

/// `/keybindings`.
pub const KEYBINDINGS: Command = Command {
    name: "keybindings",
    aliases: &["keys"],
    help: "your keys: keybindings.json (Claude Code's format) in your editor",
    args: None,
    run: |cx, a| Box::pin(keybindings(cx, a)),
};

/// The keys file.
pub fn keys_file(app: &App) -> std::path::PathBuf {
    app.settings.join("keybindings.json")
}

/// Sets up the editor at the start: your keys file, and vim mode if
/// `editor_mode` says. Returns what to warn about.
pub fn configure(app: &App, ui: &mut Ui) -> Vec<String> {
    let map = Keymap::load(&keys_file(app));
    let mut warnings = map.problems.clone();
    ui.editor.keymap = Arc::new(map);
    match app.config.editor_mode.as_deref() {
        None | Some("normal" | "emacs" | "default") => {}
        Some("vim") => ui.editor.vim = Some(Vim::new()),
        Some(other) => warnings.push(format!(
            "editor_mode = \"{other}\" in code.toml: it's `normal` or `vim` (using normal)"
        )),
    }
    warnings
}

async fn vim(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let on = match args.first().map(String::as_str) {
        Some("on") => true,
        Some("off") => false,
        None => ui.editor.vim.is_none(),
        Some(a) => {
            ui.error(&format!(
                "/vim {a}: it's /vim on, /vim off, or /vim to switch"
            ));
            return Flow::Continue;
        }
    };
    if on && ui.editor.vim.is_none() {
        ui.editor.vim = Some(Vim::new());
    } else if !on {
        ui.editor.vim = None;
    }
    let saved = super::theme::save_setting(app, "editor_mode", if on { "vim" } else { "normal" });
    let note = match &saved {
        Ok(true) => " (saved in your code.toml)".to_string(),
        Ok(false) => " (this session: --ephemeral writes nothing)".to_string(),
        Err(e) => format!(" (this session only: {e})"),
    };
    ui.notice(&if on {
        format!(
            "Vim mode{note}: each prompt starts in insert mode; esc for normal mode, v or V to \
             select, enter sends. Registers stay in memory."
        )
    } else {
        format!("Vim mode off{note}: the usual keys.")
    });
    Flow::Continue
}

async fn keybindings(cx: Cx<'_>, _args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let path = keys_file(app);
    if !path.exists() {
        if app.ephemeral {
            ui.notice(&format!(
                "There's no {} yet, and --ephemeral writes nothing: start it in a normal \
                 session, or write it yourself (Claude Code's keybindings.json format).",
                path.display()
            ));
            return Flow::Continue;
        }
        // Encrypted in the vault, as your other settings.
        if let Err(e) = crate::config::write_user_file(&path, TEMPLATE) {
            ui.error(&e);
            return Flow::Continue;
        }
    }
    match external::command() {
        Some(cmd) => {
            let r = crate::ui::memory::in_editor(ui, |run| {
                external::open_sealed(&cmd, &path, |c| run(c))
            });
            if let Err(e) = r {
                ui.error(&e);
                return Flow::Continue;
            }
        }
        None => {
            ui.notice(&format!(
                "Your keys are in {}, encrypted: `cloak vault edit keybindings.json` changes \
                 them, then /keybindings reads it again. (Set $VISUAL or $EDITOR and \
                 /keybindings opens it.)",
                path.display()
            ));
        }
    }
    let map = Keymap::load(&path);
    let mine = map
        .bound
        .iter()
        .filter(|b| {
            !crate::ui::keymap::BINDINGS
                .iter()
                .any(|d| d.code == b.code && d.mods == b.mods && d.action == b.action)
        })
        .count();
    let problems = map.problems.clone();
    ui.editor.keymap = Arc::new(map);
    if problems.is_empty() {
        ui.notice(&format!(
            "Keys read: {mine} of yours on top of the defaults (/help lists them all)."
        ));
    } else {
        ui.notice(&format!(
            "Keys read: {mine} of yours on top of the defaults."
        ));
        for p in problems {
            ui.warning(&p);
        }
    }
    Flow::Continue
}
