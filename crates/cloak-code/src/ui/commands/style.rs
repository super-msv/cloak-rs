//! `/output-style`: how the model talks to you (see [`crate::styles`]):
//! the built-in default, explanatory and learning styles, and your own
//! Markdown files. Picked from a list or by name, saved in your code.toml
//! (`output_style = "NAME"`), and in the system prompt from the next
//! request.

use super::{Command, Cx, Flow};
use crate::setup::App;
use crate::ui::dialogs::choose;
use crate::ui::picker::{Item, List};
use crate::ui::text::{St, paint};

/// `/output-style`.
pub const OUTPUT_STYLE: Command = Command {
    name: "output-style",
    aliases: &["style"],
    help: "how it talks to you: default, explanatory, learning, yours (saved)",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(app: &App) -> Vec<(String, String)> {
    app.styles()
        .into_iter()
        .map(|s| (s.name.clone(), s.description.clone()))
        .collect()
}

/// The style in use's name.
fn current(app: &App) -> String {
    app.output_style
        .as_ref()
        .map_or("default".to_string(), |s| s.name.clone())
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let all = app.styles();
    let now = current(app);
    let style = match args.first() {
        Some(a) => match crate::styles::find(&all, &args.join(" ")) {
            Some(s) => s.clone(),
            None => {
                ui.error(&format!(
                    "there's no output style {a}: pick one of {} (yours go in {})",
                    all.iter()
                        .map(|s| s.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    app.settings.join("output-styles").display()
                ));
                return Flow::Continue;
            }
        },
        None if ui.plain() => {
            let mut lines: Vec<String> = all
                .iter()
                .map(|s| {
                    let mark = if s.name == now { "✓" } else { " " };
                    format!("{mark} {:<14} {} ({})", s.name, s.description, s.label())
                })
                .collect();
            lines.push("/output-style NAME picks one.".into());
            ui.say(lines);
            return Flow::Continue;
        }
        None => {
            let items = all
                .iter()
                .map(|s| {
                    let mut i = Item::new(&s.name, format!("{} · {}", s.description, s.label()));
                    i.current = s.name == now;
                    i
                })
                .collect();
            match choose(ui, keys, List::new("Output style", items)).await {
                Some(i) => all[i].clone(),
                None => return Flow::Continue,
            }
        }
    };
    let name = style.name.clone();
    let changed = name != now;
    app.output_style = (name != "default").then_some(style.clone());
    app.rebuild_system();
    if changed {
        app.agent.notes.push(if name == "default" {
            "The user switched the output style back to the default.".to_string()
        } else {
            format!(
                "The user switched the output style to {name}: follow the system prompt's \
                 \"Output style\" section from now on."
            )
        });
    }
    let saved = super::theme::save_setting(app, "output_style", &name);
    let pal = ui.pal;
    let mut lines = vec![format!(
        "Output style: {}{}",
        paint(&name, St::fg(pal.accent()).bold(), &pal),
        match &saved {
            Ok(true) => " (saved in your code.toml)".to_string(),
            Ok(false) => " (this session: --ephemeral writes nothing)".to_string(),
            Err(e) => format!(" (this session only: {e})"),
        }
    )];
    if !style.description.is_empty() {
        lines.push(paint(&format!("  {}", style.description), St::dim(), &pal));
    }
    if changed && !app.agent.session.messages.is_empty() {
        lines.push(paint(
            "  The system prompt changed, so the model's prompt cache starts over.",
            St::dim(),
            &pal,
        ));
    }
    ui.say(lines);
    Flow::Continue
}
