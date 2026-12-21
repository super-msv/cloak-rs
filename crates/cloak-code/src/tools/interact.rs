//! Tools that put a question to the user mid-turn: `ask_user` (a
//! multiple-choice or free-text question) and `exit_plan` (a plan to
//! approve, which switches the mode). Both go through a [`Question`]
//! event the frontend answers; with nobody at the terminal (`-p`) they
//! say so instead of waiting.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::{Context, Output, Tool, field};
use crate::agent::UiEvent;
use crate::model::ToolSpec;
use crate::permissions::{Kind, Mode};

/// What a question is for: the frontend shows a plan differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// `ask_user`.
    Ask,
    /// `exit_plan`: the plan to approve.
    Plan,
}

/// One choice offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// Its name.
    pub label: String,
    /// What it means, dim beside it (may be empty).
    pub detail: String,
}

impl Choice {
    /// A choice.
    pub fn new(label: impl Into<String>, detail: impl Into<String>) -> Choice {
        Choice {
            label: label.into(),
            detail: detail.into(),
        }
    }
}

/// The user's answer to a [`Question`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// One of the choices, by index.
    Chose(usize),
    /// A typed answer (the "other" choice, or a free-text question).
    Typed(String),
    /// Dismissed without an answer (esc).
    Dismissed,
}

/// A question a tool puts to the user, with where the answer goes.
#[derive(Debug)]
pub struct Question {
    /// What it's for.
    pub purpose: Purpose,
    /// The question, one line.
    pub title: String,
    /// More to read first, as Markdown (the plan).
    pub body: Option<String>,
    /// The choices (none: a free-text question).
    pub choices: Vec<Choice>,
    /// The label of a last choice that takes typed text ("Other"), if
    /// there is one.
    pub other: Option<String>,
    /// Where the answer goes.
    pub reply: oneshot::Sender<Reply>,
}

/// Puts a question to the user and waits. Err: nobody can answer, or the
/// user interrupted the turn.
pub async fn ask(
    ctx: &Context,
    purpose: Purpose,
    title: String,
    body: Option<String>,
    choices: Vec<Choice>,
    other: Option<String>,
) -> Result<Reply, Output> {
    if crate::unattended::on() {
        return Ok(crate::unattended::reply(purpose));
    }
    let Some(events) = &ctx.events else {
        return Err(Output::error(NOBODY));
    };
    let (tx, rx) = oneshot::channel();
    let q = Question {
        purpose,
        title,
        body,
        choices,
        other,
        reply: tx,
    };
    if events.send(UiEvent::Question(q)).is_err() {
        return Err(Output::error(NOBODY));
    }
    tokio::select! {
        r = rx => Ok(r.unwrap_or(Reply::Dismissed)),
        _ = ctx.cancel.cancelled() => Err(Output::error("interrupted by the user")),
    }
}

/// Why a question can't be asked without a terminal.
pub const NOBODY: &str = "nobody can answer questions in this mode (cloak-code -p runs without \
    a person at the terminal): decide yourself, say what you assumed, and go on; or stop and \
    say what you need to know";

/// A plan presented with `exit_plan`, kept in the session (`/plan`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// The plan, as Markdown.
    pub text: String,
    /// When (Unix seconds).
    pub at: u64,
    /// What came of it: `approved: accept edits`, `keep planning: …`,
    /// `not asked (-p)`.
    pub outcome: String,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The modes a plan's approval can switch to, in the order offered.
pub const APPROVALS: &[(Mode, &str, &str)] = &[
    (
        Mode::AcceptEdits,
        "Yes, and accept edits",
        "edits in the project run; commands ask",
    ),
    (
        Mode::Auto,
        "Yes, auto",
        "tools run without asking, except risky ones",
    ),
    (
        Mode::Ask,
        "Yes, and ask each time",
        "edits and commands ask",
    ),
];

/// The "keep planning" choice: typed feedback.
pub const KEEP_PLANNING: &str = "No, keep planning (tell it what to change)";

/// `exit_plan`: presents the plan and asks to go ahead.
pub struct ExitPlan;

#[async_trait::async_trait]
impl Tool for ExitPlan {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "exit_plan".into(),
            description: "In plan mode, when your plan is ready: present it (Markdown, the \
                steps and the files involved) for the user to approve. If they approve, plan \
                mode ends and you carry it out; otherwise you get their feedback. Use it only \
                in plan mode, and only for plans to change things (not to answer questions)."
                .into(),
            schema: json!({"type": "object", "properties": {
                "plan": {"type": "string", "description": "The plan, as Markdown."},
            }, "required": ["plan"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, _input: &Value) -> String {
        "Plan ready".into()
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let plan = match field(&input, "plan") {
            Ok(p) => p.trim().to_string(),
            Err(e) => return e,
        };
        if plan.is_empty() {
            return Output::error("the plan is empty");
        }
        let mode = *ctx.mode.lock().unwrap();
        if mode != Mode::Plan {
            return Output::error(format!(
                "not in plan mode (the mode is {}): no approval needed, go ahead within the \
                 mode's limits",
                mode.name()
            ));
        }
        let record = |outcome: String| {
            ctx.plans.lock().unwrap().push(Plan {
                text: plan.clone(),
                at: now(),
                outcome,
            });
        };
        if ctx.events.is_none() && !crate::unattended::on() {
            record("not asked: nobody at the terminal (-p)".into());
            return Output::ok(
                "Nobody can approve a plan in this mode (cloak-code -p): it's saved with the \
                 session. Stay in plan mode: end your turn by presenting the plan as your answer.",
            );
        }
        let choices = APPROVALS
            .iter()
            .map(|(_, l, d)| Choice::new(*l, *d))
            .collect();
        let reply = ask(
            ctx,
            Purpose::Plan,
            "Go ahead with this plan?".into(),
            Some(plan.clone()),
            choices,
            Some(KEEP_PLANNING.into()),
        )
        .await;
        match reply {
            Err(e) => {
                record("interrupted".into());
                e
            }
            Ok(Reply::Chose(i)) if i < APPROVALS.len() => {
                let to = APPROVALS[i].0;
                *ctx.mode.lock().unwrap() = to;
                let (by, who) = if crate::unattended::on() {
                    (" (unattended)", "It was approved unattended")
                } else {
                    ("", "The user approved the plan")
                };
                record(format!("approved{by}: {}", to.name()));
                Output::ok(format!(
                    "{who} and switched to {} mode ({}). Plan mode is over: carry the plan \
                     out now, keeping the to-do list current.",
                    to.name(),
                    APPROVALS[i].2
                ))
            }
            Ok(Reply::Typed(feedback)) if !feedback.trim().is_empty() => {
                record(format!("keep planning: {}", feedback.trim()));
                Output::ok(format!(
                    "The user wants changes before approving: {}\nStay in plan mode, revise \
                     the plan, and present it again with exit_plan.",
                    feedback.trim()
                ))
            }
            Ok(_) => {
                record("keep planning".into());
                Output::ok(
                    "The user didn't approve the plan yet. Stay in plan mode: ask what they \
                     want changed, or wait for them.",
                )
            }
        }
    }
}

/// `ask_user`: a multiple-choice or free-text question.
pub struct AskUser;

#[async_trait::async_trait]
impl Tool for AskUser {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "ask_user".into(),
            description: "Ask the user a question when you need a decision or a fact only they \
                have: give 2-6 short `options` for a multiple choice (they can always type \
                something else), or none for a free-text answer. Don't ask what you can find \
                out by reading the project, and don't ask for secrets."
                .into(),
            schema: json!({"type": "object", "properties": {
                "question": {"type": "string"},
                "options": {"type": "array", "items": {"type": "object", "properties": {
                    "label": {"type": "string"},
                    "description": {"type": "string"},
                }, "required": ["label"]}},
            }, "required": ["question"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, input: &Value) -> String {
        format!(
            "Ask {}",
            super::one_line(input["question"].as_str().unwrap_or("?"), 80)
        )
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let question = match field(&input, "question") {
            Ok(q) => q.trim().to_string(),
            Err(e) => return e,
        };
        let choices: Vec<Choice> = input["options"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|o| {
                        let label = o["label"].as_str().or_else(|| o.as_str())?.trim();
                        (!label.is_empty()).then(|| {
                            Choice::new(label, o["description"].as_str().unwrap_or("").trim())
                        })
                    })
                    .take(9)
                    .collect()
            })
            .unwrap_or_default();
        let other = (!choices.is_empty()).then(|| "Other (type an answer)".to_string());
        match ask(ctx, Purpose::Ask, question, None, choices.clone(), other).await {
            Err(e) => e,
            Ok(Reply::Chose(i)) => match choices.get(i) {
                Some(c) => Output::ok(format!("The user chose: {}", c.label)),
                None => Output::error("the answer wasn't one of the options"),
            },
            Ok(Reply::Typed(t)) if !t.trim().is_empty() => {
                ctx.agents.session().note_user(&t);
                Output::ok(format!("The user answered: {}", t.trim()))
            }
            Ok(_) => Output::ok(
                "The user dismissed the question without answering: don't assume an answer; \
                 go on with what doesn't depend on it, or stop and say what you need.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::testing::context;
    use tokio::sync::mpsc::unbounded_channel;

    /// A context with someone answering `reply` to every question;
    /// returns the questions asked.
    async fn answered(
        ctx: &mut Context,
        reply: Reply,
        tool: &dyn Tool,
        input: Value,
    ) -> (Output, Vec<(Purpose, String, Option<String>, Vec<Choice>)>) {
        let (tx, mut rx) = unbounded_channel();
        ctx.events = Some(tx);
        let run = tool.run(input, ctx);
        tokio::pin!(run);
        let mut asked = Vec::new();
        let out = loop {
            tokio::select! {
                o = &mut run => break o,
                Some(e) = rx.recv() => if let UiEvent::Question(q) = e {
                    asked.push((q.purpose, q.title.clone(), q.body.clone(), q.choices.clone()));
                    let _ = q.reply.send(reply.clone());
                },
            }
        };
        (out, asked)
    }

    #[tokio::test]
    async fn ask_user_choices_and_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        let input = json!({"question": "Which database?", "options": [
            {"label": "SQLite", "description": "a file"}, {"label": "Postgres"}]});
        let (out, asked) = answered(&mut ctx, Reply::Chose(1), &AskUser, input.clone()).await;
        assert_eq!(out.content, "The user chose: Postgres");
        assert_eq!(asked[0].1, "Which database?");
        assert_eq!(asked[0].3[0], Choice::new("SQLite", "a file"));
        let (out, _) = answered(&mut ctx, Reply::Typed("DuckDB".into()), &AskUser, input).await;
        assert_eq!(out.content, "The user answered: DuckDB");
        let (out, asked) = answered(
            &mut ctx,
            Reply::Typed("blue".into()),
            &AskUser,
            json!({"question": "Colour?"}),
        )
        .await;
        assert_eq!(out.content, "The user answered: blue");
        assert!(asked[0].3.is_empty());
        let (out, _) = answered(
            &mut ctx,
            Reply::Dismissed,
            &AskUser,
            json!({"question": "Colour?"}),
        )
        .await;
        assert!(out.content.contains("dismissed") && !out.is_error);
    }

    #[tokio::test]
    async fn ask_user_headless_fails_clearly() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let out = AskUser.run(json!({"question": "Which?"}), &ctx).await;
        assert!(out.is_error);
        assert!(out.content.contains("-p"), "{}", out.content);
    }

    #[tokio::test]
    async fn plans_switch_mode_or_keep_planning() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        let plan = json!({"plan": "1. Fix it\n2. Test it"});
        // Not in plan mode: refused.
        let out = ExitPlan.run(plan.clone(), &ctx).await;
        assert!(out.is_error && out.content.contains("not in plan mode"));

        *ctx.mode.lock().unwrap() = Mode::Plan;
        let (out, asked) = answered(
            &mut ctx,
            Reply::Typed("add a test".into()),
            &ExitPlan,
            plan.clone(),
        )
        .await;
        assert!(out.content.contains("add a test"));
        assert_eq!(asked[0].0, Purpose::Plan);
        assert_eq!(asked[0].2.as_deref(), Some("1. Fix it\n2. Test it"));
        assert_eq!(asked[0].3.len(), 3);
        assert_eq!(*ctx.mode.lock().unwrap(), Mode::Plan);

        for (i, (to, ..)) in APPROVALS.iter().enumerate() {
            *ctx.mode.lock().unwrap() = Mode::Plan;
            let (out, _) = answered(&mut ctx, Reply::Chose(i), &ExitPlan, plan.clone()).await;
            assert!(out.content.contains("approved"), "{}", out.content);
            assert_eq!(*ctx.mode.lock().unwrap(), *to);
        }
        let plans = ctx.plans.lock().unwrap().clone();
        assert_eq!(plans.len(), 4);
        assert_eq!(plans[0].outcome, "keep planning: add a test");
        assert_eq!(plans[1].outcome, "approved: accept edits");
        assert_eq!(plans[2].outcome, "approved: auto");
        assert_eq!(plans[3].outcome, "approved: ask");
    }

    #[tokio::test]
    async fn plans_headless_are_saved_not_asked() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        *ctx.mode.lock().unwrap() = Mode::Plan;
        let out = ExitPlan.run(json!({"plan": "do it"}), &ctx).await;
        assert!(!out.is_error && out.content.contains("-p"));
        assert_eq!(*ctx.mode.lock().unwrap(), Mode::Plan);
        assert_eq!(ctx.plans.lock().unwrap().len(), 1);
    }
}
