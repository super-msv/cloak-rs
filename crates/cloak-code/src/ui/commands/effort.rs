//! `/effort`: how hard the model thinks.

use super::{Command, Cx, Flow};
use crate::model::Effort;
use crate::setup::App;
use crate::ui::dialogs::choose;
use crate::ui::picker::{Item, List};
use crate::ui::text::{St, paint};

/// `/effort`.
pub const EFFORT: Command = Command {
    name: "effort",
    aliases: &[],
    help: "thinking effort: low, medium, high, xhigh, max",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

const ALL: [Effort; 5] = [
    Effort::Low,
    Effort::Medium,
    Effort::High,
    Effort::Xhigh,
    Effort::Max,
];

fn args(_: &App) -> Vec<(String, String)> {
    ["low", "medium", "high", "xhigh", "max", "default"]
        .iter()
        .map(|e| (e.to_string(), String::new()))
        .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let e = match args.first().map(String::as_str) {
        Some("default") => Some(None),
        Some(a) => match Effort::parse(a) {
            Some(e) => Some(Some(e)),
            None => {
                ui.error("usage: /effort low|medium|high|xhigh|max|default");
                return Flow::Continue;
            }
        },
        None => {
            let mut items: Vec<Item> = vec![Item::new("default", "what the provider does")];
            items[0].current = app.agent.effort.is_none();
            for e in ALL {
                let mut it = Item::new(e.as_str(), "");
                it.current = app.agent.effort == Some(e);
                items.push(it);
            }
            choose(ui, keys, List::new("Thinking effort", items))
                .await
                .map(|i| if i == 0 { None } else { Some(ALL[i - 1]) })
        }
    };
    if let Some(e) = e {
        app.agent.effort = e;
        let pal = ui.pal;
        ui.say(vec![format!(
            "Effort: {}",
            paint(
                e.map_or("default", |e| e.as_str()),
                St::fg(pal.accent()),
                &pal
            )
        )]);
    }
    Flow::Continue
}
