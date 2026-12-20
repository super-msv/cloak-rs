//! Work that runs on its own between your messages: a `/loop`'s runs
//! and a `/goal`'s rounds. The session's loop asks [`due`] when the next
//! one is and calls [`fire`] then; what you type still goes first.
//!
//! Either shows in the footer's first row with how to stop it: esc
//! during a run stops the run and the loop or goal with it; esc twice
//! on an empty prompt stops it between runs (`/loop stop`, `/goal stop`
//! too). A stopped goal is kept, paused: `/goal resume` carries on.

use std::sync::Arc;
use std::time::Instant;

use crate::agent::Backend;
use crate::goal::{self, Goal, Status, Used};
use crate::limits::Limits;
use crate::looping::{self, Loop, Next};
use crate::setup::App;

use super::commands::{self, Flow};
use super::input::Keys;
use super::state::Ui;
use super::text::{self, St, paint};
use super::turn;

/// What's running on its own.
#[derive(Default)]
pub struct Auto {
    /// A `/loop`.
    pub looping: Option<Loop>,
    /// The goal being worked on, as of its last round (the session keeps
    /// the real one); None: no goal is working.
    pub goal: Option<Goal>,
}

impl Auto {
    /// Something runs on its own.
    pub fn active(&self) -> bool {
        self.looping.is_some() || self.goal.is_some()
    }

    /// When the next run or round is due: a goal's at once, a loop's at
    /// its time.
    pub fn due(&self) -> Option<Instant> {
        if self.goal.is_some() {
            return Some(Instant::now());
        }
        self.looping.as_ref().map(|l| l.next)
    }

    /// The footer's words for it.
    pub fn footer(&self, now: Instant) -> Option<String> {
        if let Some(g) = &self.goal {
            return Some(format!("◎ goal · round {}", g.rounds + 1));
        }
        let l = self.looping.as_ref()?;
        let when = if l.due(now) {
            "running".to_string()
        } else {
            format!("next in {}", looping::short(round_up(l.until(now))))
        };
        Some(format!("↻ loop {} · {when}", l.describe()))
    }
}

/// Whole seconds, rounded up (a countdown never shows 0s early).
fn round_up(d: std::time::Duration) -> std::time::Duration {
    std::time::Duration::from_secs(d.as_secs() + u64::from(d.subsec_nanos() > 0))
}

/// When the next run or round is due, if one is.
pub fn due(ui: &Ui) -> Option<Instant> {
    ui.auto.due()
}

/// The pinned goal, above the prompt: what it is and its budget so far.
pub fn panel(ui: &Ui, w: usize) -> Vec<String> {
    let Some(g) = &ui.auto.goal else {
        return Vec::new();
    };
    let pal = &ui.pal;
    let mut used = vec![format!("round {}", g.rounds + 1)];
    if let Some(t) = g.budget.max_turns {
        used.push(format!("{} of {t} requests", g.used.turns));
    }
    if let (Some(c), Some(u)) = (g.budget.max_cost, g.used.cost) {
        used.push(format!("${u:.2} of ${c:.2}"));
    }
    if let Some(e) = g.budget.max_egress {
        used.push(format!(
            "{} of {} out",
            goal::bytes(g.used.egress),
            goal::bytes(e)
        ));
    }
    vec![
        paint(
            &text::truncate(&format!("  ◎ Goal: {}", g.text.replace('\n', " ")), w),
            St::fg(pal.accent()).bold(),
            pal,
        ),
        paint(
            &text::truncate(&format!("    {}", used.join(" · ")), w),
            St::dim(),
            pal,
        ),
    ]
}

/// Before the frame is drawn: the footer's part and esc's hint.
pub fn refresh(ui: &mut Ui) {
    ui.facts.autorun = ui.auto.footer(Instant::now());
    ui.editor.esc_empty = if ui.auto.goal.is_some() {
        Some("stop the goal")
    } else if ui.auto.looping.is_some() {
        Some("stop the loop")
    } else {
        None
    };
}

/// Stops the loop and the goal (kept, paused). Returns whether anything
/// was running.
pub fn stop(app: &mut App, ui: &mut Ui) -> bool {
    let a = stop_loop_now(ui);
    let b = pause_goal(app, ui);
    a || b
}

/// Stops the loop. Whether there was one.
pub fn stop_loop_now(ui: &mut Ui) -> bool {
    let Some(l) = ui.auto.looping.take() else {
        return false;
    };
    ui.notice(&format!(
        "Loop stopped after {} run{}.",
        l.runs,
        if l.runs == 1 { "" } else { "s" }
    ));
    refresh(ui);
    true
}

/// Pauses the goal being worked on (`/goal resume` carries on). Whether
/// one was.
pub fn pause_goal(app: &mut App, ui: &mut Ui) -> bool {
    if ui.auto.goal.take().is_none() {
        return false;
    }
    if let Some(g) = &mut app.agent.session.goal
        && g.status == Status::Working
    {
        g.status = Status::Paused;
    }
    ui.notice("Goal paused: /goal resume carries on.");
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    refresh(ui);
    true
}

/// The run's limits (set up if they weren't, for goals' ceilings).
fn limits(app: &App) -> Arc<Limits> {
    if let Some(l) = app.agent.host.limits() {
        return l;
    }
    let _ = app.agent.host.limits.set(Arc::new(
        Limits::new(None, None, None, Default::default(), &app.price_api())
            .with_settings(crate::limits::CompactSettings::from_config(&app.config)),
    ));
    app.agent.host.limits().expect("just set")
}

/// What the run has used so far.
fn used(app: &App, l: &Limits) -> Used {
    Used {
        turns: l.turns(),
        cost: l.cost(&app.agent.session.model, &app.agent.session.usage),
        egress: l.egress(app.agent.host.ctx.agents.session()),
    }
}

/// The model's last answer, if the conversation ends with one.
fn last_answer(app: &App) -> String {
    app.agent
        .session
        .messages
        .last()
        .filter(|m| m.role == crate::model::Role::Assistant)
        .map(|m| m.text())
        .unwrap_or_default()
}

/// Runs what's due: the goal's next round, or the loop's next run.
/// Returns true to leave.
pub async fn fire(app: &mut App, ui: &mut Ui, keys: &mut Keys) -> bool {
    if ui.auto.goal.is_some() {
        return round(app, ui, keys).await;
    }
    if ui
        .auto
        .looping
        .as_ref()
        .is_some_and(|l| l.due(Instant::now()))
    {
        return loop_run(app, ui, keys).await;
    }
    false
}

/// A line in the scrollback before a run or round: what it is.
fn header(ui: &mut Ui, what: &str, text_: &str) {
    let pal = ui.pal;
    let line = format!(
        "{} {}",
        paint(&format!("{what} ·"), St::fg(pal.accent()).bold(), &pal),
        paint(
            &cloak_reqwest::safe::line(&crate::tools::one_line(text_, 200)),
            St::PLAIN.bold(),
            &pal
        )
    );
    ui.screen.take_down();
    ui.print(&[line, String::new()]);
}

/// One run of the loop.
async fn loop_run(app: &mut App, ui: &mut Ui, keys: &mut Keys) -> bool {
    let Some(l) = ui.auto.looping.clone() else {
        return false;
    };
    header(ui, &format!("↻ loop · run {}", l.runs + 1), &l.prompt);
    let mut reply = None;
    if let Some(cmd) = l.prompt.strip_prefix('/') {
        match commands::run(app, ui, keys, cmd).await {
            Flow::Exit => return true,
            Flow::Continue => {}
            Flow::Send(text) => {
                if turn::turn(app, ui, keys, &text).await {
                    return true;
                }
                reply = Some(last_answer(app));
            }
        }
    } else {
        if let Some(n) = l.note() {
            app.agent.notes.push(n);
        }
        if turn::turn(app, ui, keys, &l.prompt).await {
            return true;
        }
        reply = Some(last_answer(app));
    }
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    // Stopped by you, or by a limit: the loop ends too.
    let stop = ui.stats.stop.clone();
    if reply.is_some() && (stop == "interrupted" || crate::limits::Stop::from_code(&stop).is_some())
    {
        if ui.auto.looping.is_some() {
            stop_loop(ui, &format!("the run ended ({stop})"));
        }
        return false;
    }
    let Some(lp) = ui.auto.looping.as_mut() else {
        return false;
    };
    // The loop may have been replaced or stopped by its own command.
    if lp.prompt != l.prompt {
        return false;
    }
    match lp.ran(Instant::now(), reply.as_deref()) {
        Next::At(_) => {
            let wait = lp.last_wait.map(looping::short).unwrap_or_default();
            ui.notice(&format!("Next run in {wait} (esc twice to stop the loop)."));
        }
        Next::Stop(why) => stop_loop(ui, &why),
    }
    false
}

fn stop_loop(ui: &mut Ui, why: &str) {
    if let Some(l) = ui.auto.looping.take() {
        ui.notice(&format!(
            "Loop ended after {} run{}: {why}.",
            l.runs + 1,
            if l.runs == 0 { "" } else { "s" }
        ));
    }
}

/// One round of the goal.
async fn round(app: &mut App, ui: &mut Ui, keys: &mut Keys) -> bool {
    let Some(mut g) = app.agent.session.goal.clone() else {
        ui.auto.goal = None;
        return false;
    };
    if g.status != Status::Working {
        ui.auto.goal = None;
        return false;
    }
    let l = limits(app);
    if let Some(spent) = g.spent() {
        g.status = Status::Limit(spent);
        return ended(app, ui, g);
    }
    // Between rounds: room to work.
    if g.rounds > 0 {
        compact_between(app, ui).await;
    }
    let before = used(app, &l);
    l.set_cap(Some(g.cap(before)));
    app.agent.notes.push(g.note());
    header(ui, &format!("◎ goal · round {}", g.rounds + 1), &g.prompt());
    let exit = turn::turn(app, ui, keys, &g.prompt()).await;
    l.set_cap(None);
    let spent = Used::since(used(app, &l), before);
    let stop = ui.stats.stop.clone();
    let reply = last_answer(app);
    let next = g.after_round(spent, &stop, &reply);
    g.todos = app.agent.host.ctx.todos.lock().unwrap().clone();
    app.agent.session.goal = Some(g.clone());
    if exit {
        if let Some(s) = &mut app.agent.session.goal
            && s.status == Status::Working
        {
            s.status = Status::Paused;
        }
        return true;
    }
    match next {
        goal::Next::Continue => {
            ui.auto.goal = Some(g);
            if let Err(e) = app.save() {
                ui.error(&e);
            }
            false
        }
        goal::Next::Ended => ended(app, ui, g),
    }
}

/// The goal ended (the status says how): said, saved.
fn ended(app: &mut App, ui: &mut Ui, g: Goal) -> bool {
    ui.auto.goal = None;
    let pal = ui.pal;
    let rounds = format!(
        "{} round{}, {} requests",
        g.rounds,
        if g.rounds == 1 { "" } else { "s" },
        g.used.turns
    );
    let line = match &g.status {
        Status::Done => paint(
            &format!("✓ Goal done ({rounds})."),
            St::fg(pal.ok()).bold(),
            &pal,
        ),
        Status::NeedsUser(why) => paint(
            &format!(
                "◎ The goal needs you: {} ({rounds}). Answer, then /goal resume.",
                cloak_reqwest::safe::line(why)
            ),
            St::fg(pal.warn()).bold(),
            &pal,
        ),
        Status::Limit(why) => paint(
            &format!(
                "■ Goal stopped: {why} ({rounds}). /goal resume carries on (with \
                 --max-turns, --max-cost or --max-egress for more)."
            ),
            St::fg(pal.warn()),
            &pal,
        ),
        Status::Failed(why) => paint(
            &format!("✗ Goal stopped: {why} ({rounds})."),
            St::fg(pal.error()),
            &pal,
        ),
        Status::Paused => paint(
            &format!("■ Goal paused ({rounds}): /goal resume carries on."),
            St::dim(),
            &pal,
        ),
        Status::Working => String::new(),
    };
    ui.print(&[line, String::new()]);
    app.agent.session.goal = Some(g);
    if let Err(e) = app.save() {
        ui.error(&e);
    }
    false
}

/// Summarizes older turns between rounds once the context is past
/// [`goal::COMPACT_AT`] (unless `--autocompact off`).
async fn compact_between(app: &mut App, ui: &mut Ui) {
    let Some(at) = app.agent.compact_at_most(goal::COMPACT_AT) else {
        return;
    };
    if (app.agent.context_tokens() as f64) <= app.agent.window as f64 * at {
        return;
    }
    let Backend::Model(p) = app.agent.backend.clone() else {
        return;
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let cancel = tokio_util::sync::CancellationToken::new();
    let r = ui
        .while_busy(
            "Summarizing older turns before the next round…",
            app.agent.compact(p.as_ref(), &tx, &cancel),
        )
        .await;
    drop(tx);
    while let Ok(crate::agent::UiEvent::Notice { text }) = rx.try_recv() {
        ui.notice(&text);
    }
    match r {
        Ok(()) => ui.notice("Summarized older turns to keep room for the goal."),
        Err(e) => ui.error(&e),
    }
}

/// At the start: a goal left working (the session ended mid-goal) is
/// paused, and said so.
pub fn on_start(app: &mut App, ui: &mut Ui) {
    if let Some(g) = &mut app.agent.session.goal {
        if g.status == Status::Working {
            g.status = Status::Paused;
        }
        if g.status.resumable() {
            let t = crate::tools::one_line(&g.text, 60);
            ui.notice(&format!(
                "This session has a goal, {}: “{t}”. /goal shows it.",
                g.status.describe()
            ));
        }
    }
}

/// At the end: a working goal is kept, paused.
pub fn on_exit(app: &mut App, ui: &mut Ui) {
    ui.auto = Auto::default();
    if let Some(g) = &mut app.agent.session.goal
        && g.status == Status::Working
    {
        g.status = Status::Paused;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::{Options, Resume};

    #[derive(clap::Parser)]
    struct Net {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }

    /// A session with a scripted model, in a temporary folder.
    async fn app(d: &std::path::Path, script: &str) -> App {
        // SAFETY: tests here set it to the same value.
        unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
        let work = d.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let fake = if script == "echo" {
            "echo".to_string()
        } else {
            let p = d.join("script.json");
            std::fs::write(&p, script).unwrap();
            p.to_string_lossy().into_owned()
        };
        let net = <Net as clap::Parser>::parse_from(["t"]);
        let o = Options {
            provider: None,
            model: None,
            effort: None,
            mode: None,
            direct: false,
            vpn: net.vpn,
            tor: net.tor,
            fake_model: Some(fake),
            no_sandbox: true,
            cwd: work,
            interactive: true,
            resume: Resume::New,
            self_prefix: Vec::new(),
            fork: false,
            name: None,
            ephemeral: false,
            settings: Some(d.join("config")),
            add_dirs: Vec::new(),
            flags: Default::default(),
        };
        crate::setup::build(o).await.unwrap()
    }

    /// Runs `/cmd`, then every round that's due at once.
    async fn goal(app: &mut App, ui: &mut Ui, cmd: &str) {
        let mut keys = Keys::Idle;
        commands::run(app, ui, &mut keys, cmd).await;
        let mut n = 0;
        while ui.auto.goal.is_some() {
            assert!(!fire(app, ui, &mut keys).await);
            n += 1;
            assert!(n < 20, "the goal never ended");
        }
    }

    fn status(app: &App) -> Status {
        app.agent.session.goal.as_ref().unwrap().status.clone()
    }

    #[tokio::test]
    async fn a_goal_runs_until_done() {
        let d = tempfile::tempdir().unwrap();
        let mut app = app(
            d.path(),
            r#"[{"text": "Fixed the parser.\nGOAL: CONTINUE"},
                {"text": "All tests pass.\nGOAL: DONE"},
                {"text": "never sent"}]"#,
        )
        .await;
        let (mut ui, out) = Ui::for_test(app.agent.host.clone(), false);
        goal(&mut app, &mut ui, "goal make the tests pass").await;
        assert_eq!(status(&app), Status::Done);
        let g = app.agent.session.goal.clone().unwrap();
        assert_eq!(g.rounds, 2);
        assert_eq!(g.used.turns, 2);
        // The first round carried the goal, the second "carry on", each
        // with the note on how to report.
        let users: Vec<String> = app
            .agent
            .session
            .messages
            .iter()
            .filter(|m| m.role == crate::model::Role::User)
            .map(|m| m.text())
            .collect();
        assert!(users[0].contains("GOAL: DONE") && users[0].contains("Goal: make the tests pass"));
        assert!(users[1].contains("Carry on with the goal."));
        let text = out.text();
        assert!(text.contains("◎ goal · round 1"), "{text}");
        assert!(
            text.contains("✓ Goal done (2 rounds, 2 requests)."),
            "{text}"
        );
        // Its cap is gone once it ended.
        assert!(app.agent.host.limits().unwrap().cap().is_none());
        // Kept with the session.
        let saved = app.store.load(&app.agent.session.id).unwrap();
        assert_eq!(saved.goal.unwrap().status, Status::Done);
    }

    #[tokio::test]
    async fn a_goal_stops_at_its_budget() {
        let d = tempfile::tempdir().unwrap();
        let more = r#"{"text": "More to do.\nGOAL: CONTINUE"}"#;
        let mut app = app(d.path(), &format!("[{more}, {more}, {more}, {more}]")).await;
        let (mut ui, out) = Ui::for_test(app.agent.host.clone(), false);
        goal(&mut app, &mut ui, "goal --max-turns 2 port it").await;
        assert!(matches!(status(&app), Status::Limit(w) if w.contains("2 requests")));
        assert_eq!(app.agent.session.goal.as_ref().unwrap().used.turns, 2);
        assert!(out.text().contains("Goal stopped"));
        // More budget, and it carries on (and stops again).
        goal(&mut app, &mut ui, "goal resume --max-turns 1").await;
        assert!(matches!(status(&app), Status::Limit(_)));
        assert_eq!(app.agent.session.goal.as_ref().unwrap().used.turns, 3);
    }

    #[tokio::test]
    async fn a_goal_stops_for_the_user() {
        let d = tempfile::tempdir().unwrap();
        let mut app = app(
            d.path(),
            r#"[{"text": "Which region?\nGOAL: NEEDS USER: the region to deploy to"},
                {"text": "Done, I think."}]"#,
        )
        .await;
        let (mut ui, out) = Ui::for_test(app.agent.host.clone(), false);
        goal(&mut app, &mut ui, "goal deploy it").await;
        assert_eq!(
            status(&app),
            Status::NeedsUser("the region to deploy to".into())
        );
        assert!(
            out.text()
                .contains("The goal needs you: the region to deploy to")
        );
        // A reply that says nothing stops it too.
        goal(&mut app, &mut ui, "goal resume").await;
        assert!(matches!(status(&app), Status::NeedsUser(w) if w.contains("didn't say")));
    }

    /// A self-paced loop: the first run at once, the next one the
    /// default wait later (the model didn't say); esc twice stops it.
    #[tokio::test]
    async fn a_loop_runs_and_stops() {
        let d = tempfile::tempdir().unwrap();
        let mut app = app(d.path(), "echo").await;
        let (mut ui, out) = Ui::for_test(app.agent.host.clone(), false);
        let mut keys = Keys::Idle;
        commands::run(&mut app, &mut ui, &mut keys, "loop check the build").await;
        assert!(ui.auto.active());
        assert!(due(&ui).unwrap() <= Instant::now());
        let before = Instant::now();
        assert!(!fire(&mut app, &mut ui, &mut keys).await);
        let l = ui.auto.looping.clone().unwrap();
        assert_eq!(l.runs, 1);
        assert!(l.next >= before + looping::SELF_DEFAULT);
        // Not due yet: nothing runs.
        assert!(!fire(&mut app, &mut ui, &mut keys).await);
        assert_eq!(ui.auto.looping.as_ref().unwrap().runs, 1);
        refresh(&mut ui);
        assert!(
            ui.facts
                .autorun
                .as_deref()
                .unwrap()
                .starts_with("↻ loop self-paced · next in")
        );
        assert_eq!(ui.editor.esc_empty, Some("stop the loop"));
        assert!(stop(&mut app, &mut ui));
        assert!(!ui.auto.active());
        let text = out.text();
        assert!(text.contains("↻ loop · run 1"), "{text}");
        // (The echo model says back the note on pacing too.)
        assert!(
            text.contains("You said:") && text.contains("check the build"),
            "{text}"
        );
        assert!(text.contains("Loop stopped after 1 run."), "{text}");
    }
}
