//! `/plan`: the plans presented this session (with `exit_plan` in plan
//! mode), kept encrypted with the session. `/plan` shows the latest,
//! `/plan N` an earlier one.

use super::{Command, Cx, Flow};
use crate::session::ago;
use crate::setup::App;
use crate::tools::interact::Plan;
use crate::ui::question::plan_rows;
use crate::ui::state::width;
use crate::ui::text::{St, paint};
use crate::ui::theme::Palette;

/// `/plan`.
pub const PLAN: Command = Command {
    name: "plan",
    aliases: &[],
    help: "show the plan (from plan mode)",
    args: Some(choices),
    run: |cx, args| Box::pin(run(cx, args)),
};

fn choices(app: &App) -> Vec<(String, String)> {
    app.agent
        .session
        .plans
        .iter()
        .enumerate()
        .rev()
        .map(|(i, p)| {
            let first = p.text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            (
                (i + 1).to_string(),
                crate::tools::one_line(first.trim_start_matches('#').trim(), 50),
            )
        })
        .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let plans = &app.agent.session.plans;
    let v = lines(plans, args.first().map(String::as_str), &ui.pal, width());
    match v {
        Ok(v) => ui.print(&v),
        Err(e) => ui.say(vec![e]),
    }
    Flow::Continue
}

/// The plan asked for (`arg`: its number from 1; none: the latest), with
/// what came of it.
pub fn lines(
    plans: &[Plan],
    arg: Option<&str>,
    pal: &Palette,
    w: usize,
) -> Result<Vec<String>, String> {
    if plans.is_empty() {
        return Err(
            "No plan yet. Switch to plan mode (shift+tab, or /mode plan) and ask for one: \
             the model presents it for you to approve."
                .into(),
        );
    }
    let n = match arg {
        None => plans.len(),
        Some(a) => match a.parse::<usize>() {
            Ok(n) if (1..=plans.len()).contains(&n) => n,
            _ => {
                return Err(format!(
                    "There are plans 1 to {}: /plan N shows one.",
                    plans.len()
                ));
            }
        },
    };
    let p = &plans[n - 1];
    let mut v = plan_rows(&p.text, pal, w);
    let st = if p.outcome.starts_with("approved") {
        St::fg(pal.ok())
    } else {
        St::dim()
    };
    let more = if plans.len() > 1 {
        format!(" · plan {n} of {} (/plan N)", plans.len())
    } else {
        String::new()
    };
    v.push(format!(
        "  {}{}",
        paint(&p.outcome, st, pal),
        paint(&format!(" · {}{more}", ago(p.at)), St::dim(), pal)
    ));
    v.push(String::new());
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    #[test]
    fn shows_plans() {
        let pal = Palette::new(Colors::None, false);
        assert!(
            lines(&[], None, &pal, 60)
                .unwrap_err()
                .contains("plan mode")
        );
        let plans = vec![
            Plan {
                text: "# First\nold".into(),
                at: 0,
                outcome: "keep planning: smaller".into(),
            },
            Plan {
                text: "# Second\nnew".into(),
                at: 0,
                outcome: "approved: auto".into(),
            },
        ];
        let v = lines(&plans, None, &pal, 40).unwrap();
        assert!(v.iter().any(|l| l.contains("new")), "{v:?}");
        assert!(v[v.len() - 2].starts_with("  approved: auto · "), "{v:?}");
        assert!(v[v.len() - 2].ends_with("plan 2 of 2 (/plan N)"));
        let v = lines(&plans, Some("1"), &pal, 40).unwrap();
        assert!(v.iter().any(|l| l.contains("old")));
        assert!(lines(&plans, Some("3"), &pal, 40).is_err());
    }
}
