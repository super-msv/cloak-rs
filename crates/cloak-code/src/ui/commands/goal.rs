//! `/goal [--max-turns N] [--max-cost USD] [--max-egress BYTES] TEXT`:
//! work on an objective round after round until it's done (see
//! [`crate::goal`]; the rounds are [`crate::ui::autorun`]). `/goal`
//! shows it, `/goal stop` pauses it, `/goal resume` carries on,
//! `/goal clear` forgets it.

use super::{Command, Cx, Flow};
use crate::goal::{self, Goal, Status};
use crate::setup::App;
use crate::ui::autorun;

/// `/goal`.
pub const GOAL: Command = Command {
    name: "goal",
    aliases: &[],
    help: "work on an objective on its own until it's done, within a budget",
    args: Some(choices),
    run: |cx, args| Box::pin(run(cx, args)),
};

fn choices(app: &App) -> Vec<(String, String)> {
    let mut v = vec![(
        "--max-cost".to_string(),
        "a budget in US dollars, then the goal".to_string(),
    )];
    if let Some(g) = &app.agent.session.goal {
        if g.status.resumable() {
            v.insert(0, ("resume".into(), "carry on with the paused goal".into()));
        }
        if g.status == Status::Working {
            v.insert(0, ("stop".into(), "pause the goal".into()));
        }
        v.push(("clear".into(), "forget the goal".into()));
    }
    v
}

/// The goal as `/goal` shows it.
pub fn describe(g: &Goal) -> Vec<String> {
    let safe = cloak_reqwest::safe::line;
    let mut v = vec![
        format!("Goal: {}", safe(&g.text)),
        format!(
            "{} · {} round{} · started {}",
            g.status.describe(),
            g.rounds,
            if g.rounds == 1 { "" } else { "s" },
            crate::session::ago(g.started)
        ),
    ];
    let mut used = vec![format!("{} requests", g.used.turns)];
    if let Some(c) = g.used.cost {
        used.push(format!("${c:.2}"));
    }
    used.push(format!("{} out", goal::bytes(g.used.egress)));
    v.push(format!("Used: {}", used.join(" · ")));
    v.push(format!("Budget: {}", g.budget.describe()));
    if !g.todos.is_empty() {
        v.push(String::new());
        v.extend(
            crate::tools::misc::render(&g.todos)
                .lines()
                .map(|l| safe(l).into_owned()),
        );
    }
    if !g.last.is_empty() {
        v.push(String::new());
        v.push("Last:".into());
        v.extend(g.last.lines().map(|l| format!("  {}", safe(l))));
    }
    v
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let text = args.join(" ");
    match text.trim() {
        "" => match &app.agent.session.goal {
            Some(g) => ui.say(describe(g)),
            None => ui.say(vec![
                "No goal. Set one, and the agent works on it round after round until it's \
                 done, needs you, or the budget is spent:"
                    .into(),
                "  /goal make every test in crates/parser pass".into(),
                "  /goal --max-cost 2 --max-turns 40 port the CLI to clap 4".into(),
                format!(
                    "The default budget: {}. Esc stops it.",
                    goal::Budget::default().describe()
                ),
            ]),
        },
        "stop" | "pause" => {
            if !autorun::pause_goal(app, ui) {
                ui.say(vec!["No goal is being worked on.".into()]);
            }
        }
        "clear" | "forget" => {
            autorun::pause_goal(app, ui);
            if app.agent.session.goal.take().is_some() {
                ui.say(vec!["Goal forgotten (the conversation stays).".into()]);
                let _ = app.save();
            } else {
                ui.say(vec!["There's no goal.".into()]);
            }
        }
        t if t == "resume" || t.starts_with("resume ") => {
            let more = t.strip_prefix("resume").unwrap_or("").trim();
            let budget = match goal::parse_args(more) {
                Ok((b, rest)) if rest.is_empty() => (!more.is_empty()).then_some(b),
                Ok(_) => {
                    ui.error("/goal resume takes only --max-turns, --max-cost, --max-egress");
                    return Flow::Continue;
                }
                Err(e) => {
                    ui.error(&e);
                    return Flow::Continue;
                }
            };
            if ui.auto.looping.is_some() {
                ui.error("A loop is running: /loop stop first.");
                return Flow::Continue;
            }
            let Some(g) = &mut app.agent.session.goal else {
                ui.say(vec![
                    "There's no goal to resume: /goal TEXT sets one.".into(),
                ]);
                return Flow::Continue;
            };
            if !g.status.resumable() {
                ui.say(vec![format!("The goal is {}.", g.status.describe())]);
                return Flow::Continue;
            }
            if let Some(b) = budget {
                // More budget: on top of what's been used.
                g.budget = goal::Budget {
                    max_turns: b.max_turns.map(|t| t + g.used.turns),
                    max_cost: b.max_cost.map(|c| c + g.used.cost.unwrap_or(0.0)),
                    max_egress: b.max_egress.map(|e| e + g.used.egress),
                };
            }
            if let Some(why) = g.spent() {
                ui.error(&format!(
                    "The goal's budget is spent ({why}): /goal resume --max-turns 20 (or \
                     --max-cost, --max-egress) gives it more."
                ));
                return Flow::Continue;
            }
            g.status = Status::Working;
            ui.say(vec![format!(
                "Carrying on with the goal (left: {}). Esc stops it.",
                g.left().describe()
            )]);
            ui.auto.goal = Some(g.clone());
        }
        t => {
            if ui.auto.looping.is_some() {
                ui.error("A loop is running: /loop stop first, then set the goal.");
                return Flow::Continue;
            }
            if ui.auto.goal.is_some() {
                ui.error("A goal is being worked on: /goal stop (or /goal clear) first.");
                return Flow::Continue;
            }
            let (budget, text) = match goal::parse_args(t) {
                Ok(v) => v,
                Err(e) => {
                    ui.error(&e);
                    return Flow::Continue;
                }
            };
            if text.trim().is_empty() {
                ui.error("What's the goal? /goal make every test pass");
                return Flow::Continue;
            }
            app.agent.host.ctx.agents.session().note_user(&text);
            let g = Goal::new(&text, budget);
            let mut lines = vec![format!(
                "Goal set. Budget: {} (--max-turns, --max-cost, --max-egress to change). The \
                 to-do list shows progress; esc stops it.",
                g.budget.describe()
            )];
            let priced = crate::model::prices::find(&app.price_api(), &app.agent.session.model)
                .is_some()
                || app.cli.is_some();
            if g.budget.max_cost.is_some() && !priced {
                lines.push(format!(
                    "There's no price for {}, so the cost can't be counted: the requests and \
                     bytes limits still hold.",
                    app.agent.session.model
                ));
            }
            ui.say(lines);
            app.agent.session.goal = Some(g.clone());
            ui.auto.goal = Some(g);
        }
    }
    Flow::Continue
}
