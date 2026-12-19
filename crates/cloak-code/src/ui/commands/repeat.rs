//! `/loop [INTERVAL] PROMPT`: run a prompt or a slash command again and
//! again while the session is open (the timing is [`crate::looping`];
//! the runs, [`crate::ui::autorun`]). `/loop` shows it, `/loop stop`
//! ends it (so does esc twice on an empty prompt).

use std::time::Instant;

use super::{Command, Cx, Flow};
use crate::looping::{self, Loop};
use crate::setup::App;

/// `/loop`.
pub const LOOP: Command = Command {
    name: "loop",
    aliases: &[],
    help: "run a prompt or /command again on an interval, or self-paced",
    args: Some(choices),
    run: |cx, args| Box::pin(run(cx, args)),
};

fn choices(_: &App) -> Vec<(String, String)> {
    [
        ("5m", "every 5 minutes, then the prompt"),
        ("1h", "every hour, then the prompt"),
        ("stop", "stop the loop"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let text = args.join(" ");
    match text.trim() {
        "" => {
            let lines = match &ui.auto.looping {
                Some(l) => vec![
                    format!(
                        "Looping {}: {}",
                        l.describe(),
                        cloak_reqwest::safe::line(&l.prompt)
                    ),
                    format!(
                        "{} run{} so far; next in {}. /loop stop (or esc twice) ends it.",
                        l.runs,
                        if l.runs == 1 { "" } else { "s" },
                        looping::short(l.until(Instant::now()))
                    ),
                ],
                None => vec![
                    "No loop. Start one with:".into(),
                    "  /loop 5m check the CI run       every 5 minutes".into(),
                    "  /loop 1h /cost                  a command, hourly".into(),
                    "  /loop watch the deploy logs     self-paced: the model says when".into(),
                    "It runs while this session is open, nowhere else. For runs when it isn't, \
                     `cloak code schedule add`."
                        .into(),
                ],
            };
            ui.say(lines);
        }
        "stop" | "off" | "end" => {
            if !crate::ui::autorun::stop_loop_now(ui) {
                ui.say(vec!["No loop is running.".into()]);
            }
        }
        t => {
            if ui.auto.goal.is_some() {
                ui.error("A goal is being worked on: /goal stop first, then start the loop.");
                return Flow::Continue;
            }
            let (pace, prompt) = match looping::parse_args(t) {
                Ok(v) => v,
                Err(e) => {
                    ui.error(&e);
                    return Flow::Continue;
                }
            };
            // Your words, for the exfiltration guard.
            if !prompt.starts_with('/') {
                app.agent.host.ctx.agents.session().note_user(&prompt);
            }
            let replaced = ui.auto.looping.is_some();
            let l = Loop::new(&prompt, pace, Instant::now());
            let what = match pace {
                looping::Pace::Every(_) => l.describe(),
                looping::Pace::SelfPaced => format!(
                    "self-paced (the model says when, {} to {})",
                    looping::short(looping::SELF_MIN),
                    looping::short(looping::SELF_MAX)
                ),
            };
            ui.say(vec![format!(
                "{}Looping {what}, starting now. Esc twice on an empty prompt (or /loop stop) \
                 ends it.",
                if replaced {
                    "The old loop is replaced. "
                } else {
                    ""
                }
            )]);
            ui.auto.looping = Some(l);
        }
    }
    Flow::Continue
}
