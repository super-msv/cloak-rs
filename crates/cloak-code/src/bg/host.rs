//! A background session's own process: the daemon starts one per
//! session (`cloak-code --bg-host ARGS`, the arguments you typed), so a
//! session runs exactly as it would in your terminal: the same settings,
//! provider, route, sandbox and permission rules, its own vault reads.
//! Only the terminal is missing: what it shows goes to the daemon as
//! [`Event`]s, and its questions wait there until someone answers them.
//!
//! [`Bridge`] is that seam: it turns the agent's events into wire events,
//! parks each question with its reply channel, and takes an answer only
//! if the terminal's own picker would have offered it. Nothing is ever
//! answered for you.

use std::collections::{BTreeMap, BTreeSet};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio_util::sync::CancellationToken;

use super::proto::{
    self, Ask, Asked, Event, FromHost, Guard, Plan, Question, Reply, State, ToHost,
};
use crate::agent::{self, Answer, UiEvent};
use crate::permissions::{Mode, Scope};
use crate::setup::App;
use crate::tools::interact;
use crate::ui::picker::Permission;

/// The agent's events, turned into wire events; its questions parked
/// until answered.
#[derive(Default)]
pub struct Bridge {
    next: u64,
    asks: BTreeMap<u64, (agent::Ask, Permission)>,
    questions: BTreeMap<u64, interact::Question>,
    agents: BTreeSet<String>,
}

/// The permission picker the terminal would show for `a`.
pub fn picker_for(a: &agent::Ask) -> Permission {
    match (&a.egress, &a.host) {
        (Some(q), _) => Permission::for_guard(&q.host),
        (None, Some(h)) => Permission::for_host(h),
        (None, None) => Permission::new(&a.rule),
    }
}

impl Bridge {
    /// `ev` as the daemon gets it (None: nothing to show). Questions are
    /// kept until [`Bridge::answer`].
    pub fn take(&mut self, mut ev: UiEvent) -> Option<Event> {
        crate::ui::sanitize(&mut ev);
        Some(match ev {
            UiEvent::Text { text } => Event::Text { text },
            UiEvent::Thinking { text } => Event::Thinking { text },
            UiEvent::ToolStart { id, summary } => Event::ToolStart { id, summary },
            UiEvent::ToolDone {
                id,
                summary,
                output,
                display,
                is_error,
            } => Event::ToolDone {
                id,
                summary,
                output: proto::cut(&output, proto::OUTPUT_MAX),
                display: display.map(|d| proto::cut(&d, proto::OUTPUT_MAX)),
                is_error,
            },
            UiEvent::Ask(a) => {
                self.next += 1;
                let q = self.next;
                let wire = Ask {
                    q,
                    tool: a.tool.clone(),
                    summary: a.summary.clone(),
                    reason: a.reason.clone(),
                    preview: a.preview.clone(),
                    detail: a.detail.clone(),
                    rule: a.rule.clone(),
                    host: a.host.clone(),
                    guard: a.egress.as_ref().map(|g| Guard {
                        host: g.host.clone(),
                        headline: g.headline(96),
                        lines: g.lines(),
                    }),
                };
                let p = picker_for(&a);
                self.asks.insert(q, (a, p));
                Event::Asked {
                    asked: Asked::Permission(wire),
                }
            }
            UiEvent::Question(question) => {
                self.next += 1;
                let q = self.next;
                let wire = Question {
                    q,
                    plan: question.purpose == interact::Purpose::Plan,
                    title: question.title.clone(),
                    body: question.body.clone(),
                    choices: question
                        .choices
                        .iter()
                        .map(|c| (c.label.clone(), c.detail.clone()))
                        .collect(),
                    other: question.other.clone(),
                };
                self.questions.insert(q, question);
                Event::Asked {
                    asked: Asked::Question(wire),
                }
            }
            UiEvent::Usage { total, .. } => Event::Usage { total },
            UiEvent::Cost { usd } => Event::Cost { usd },
            UiEvent::Retrying { reason, seconds } => Event::Notice {
                text: format!("trying again in {seconds:.0}s: {reason}"),
            },
            UiEvent::Notice { text } => Event::Notice { text },
            UiEvent::Error { text } => Event::Error { text },
            UiEvent::Done { stop } => Event::Done { stop },
            UiEvent::Subagent(s) => {
                // When it starts and when it ends, not every step.
                let first = self.agents.insert(s.id.clone());
                if !first && s.running() {
                    return None;
                }
                Event::Subagent {
                    label: format!("{}({})", s.agent, s.description),
                    done: !s.running(),
                }
            }
            UiEvent::Streaming { .. } | UiEvent::Progress { .. } | UiEvent::Message { .. } => {
                return None;
            }
        })
    }

    /// Answers question `q` with `r`, if it's waiting and the answer is
    /// one its terminal picker offers. Returns the answer in words.
    pub fn answer(&mut self, q: u64, r: Reply) -> Result<String, String> {
        if let Some((ask, p)) = self.asks.get(&q) {
            let a = match &r {
                Reply::Yes => Answer::Yes,
                Reply::Always(s) => Answer::Always(*s),
                Reply::No(why) => Answer::No(why.clone()),
                _ => return Err("a permission question takes yes or no".into()),
            };
            if !p.allows(&a) {
                return Err(match &a {
                    Answer::Always(_) if ask.rule.is_empty() && ask.host.is_none() => {
                        "this question can't be allowed for good: it asks every time".into()
                    }
                    Answer::Always(s) => format!("this question doesn't offer “{}”", s.name()),
                    _ => "not an answer to this question".into(),
                });
            }
            let said = said_permission(ask, &a);
            let (ask, _) = self.asks.remove(&q).expect("checked above");
            let _ = ask.reply.send(a);
            return Ok(said);
        }
        if let Some(question) = self.questions.get(&q) {
            let typed_ok = question.other.is_some() || question.choices.is_empty();
            let (reply, said) = match r {
                Reply::Chose(i) if i < question.choices.len() => (
                    interact::Reply::Chose(i),
                    format!("✓ {}", question.choices[i].label),
                ),
                Reply::Typed(t) if typed_ok && !t.trim().is_empty() => {
                    let said = format!("✓ {}", t.trim());
                    (interact::Reply::Typed(t.trim().to_string()), said)
                }
                Reply::Dismissed => (interact::Reply::Dismissed, "✗ No answer".into()),
                _ => return Err("not an answer to this question".into()),
            };
            let question = self.questions.remove(&q).expect("checked above");
            let _ = question.reply.send(reply);
            return Ok(said);
        }
        Err(format!(
            "question {q} isn't waiting (answered already, or its turn ended)"
        ))
    }

    /// The questions waiting.
    pub fn waiting(&self) -> Vec<u64> {
        self.asks
            .keys()
            .chain(self.questions.keys())
            .copied()
            .collect()
    }

    /// The turn ended: questions still waiting are refused (as the
    /// terminal does when a turn stops).
    pub fn dismiss_all(&mut self) {
        for (_, (a, _)) in std::mem::take(&mut self.asks) {
            let _ = a.reply.send(Answer::No(None));
        }
        for (_, q) in std::mem::take(&mut self.questions) {
            let _ = q.reply.send(interact::Reply::Dismissed);
        }
    }
}

/// A permission answer in words, as the terminal puts it under the
/// question.
pub fn said_permission(a: &agent::Ask, answer: &Answer) -> String {
    match answer {
        Answer::Yes => "✓ Yes".into(),
        Answer::Always(scope) => {
            let host = a.egress.as_ref().map(|q| &q.host).or(a.host.as_ref());
            match (host, scope) {
                (Some(h), _) if a.egress.is_some() => {
                    format!("✓ Yes, and {h} isn't asked about again this session")
                }
                (Some(h), Scope::User) => format!("✓ Yes, {h} added to the `code` egress profile"),
                (Some(h), _) => format!("✓ Yes, {h} allowed for this session"),
                (None, s) => format!(
                    "✓ Yes, and allowed ({}): {}",
                    s.place(),
                    crate::ui::text::truncate(&a.rule, 200)
                ),
            }
        }
        Answer::No(Some(r)) => format!("✗ No: {r}"),
        Answer::No(None) => "✗ No".into(),
    }
}

/// What the session has switched to, to carry on the same way.
pub fn state(app: &App) -> State {
    let offline = app.network.is_offline();
    State {
        provider: Some(app.agent.session.provider.clone()).filter(|p| !p.is_empty()),
        model: Some(app.agent.session.model.clone()).filter(|m| !m.is_empty()),
        mode: Some(app.agent.host.mode().name().to_string()),
        route: if offline {
            None
        } else {
            app.network.plan().ok().map(|p| Plan::from_cloud(&p))
        },
        offline,
    }
}

/// Before the session is built: what `state` and a continued session
/// change in its options.
pub fn prepare(
    o: &mut crate::setup::Options,
    resume: Option<&str>,
    fresh: bool,
    state: Option<&State>,
) {
    if fresh {
        o.resume = crate::setup::Resume::New;
        o.fork = false;
        o.name = None;
    }
    if let Some(id) = resume {
        o.resume = crate::setup::Resume::Id(id.to_string());
        o.fork = false;
    }
    if let Some(s) = state {
        if s.provider.is_some() {
            o.provider = s.provider.clone();
        }
        if s.model.is_some() {
            o.model = s.model.clone();
        }
        o.flags.offline = s.offline;
    }
}

/// A new session's id starts with its background id (8 hex digits), so
/// `attach ID` finds it among the saved ones once the daemon has gone.
/// One already said something to keeps its id.
pub fn seed_id(app: &mut App, id: &str) {
    let s = &mut app.agent.session;
    if s.messages.is_empty()
        && id.len() == 8
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && s.id.len() > 8
        && s.id.is_char_boundary(8)
    {
        s.id = format!("{id}{}", &s.id[8..]);
    }
}

/// After it's built: the mode and the route it had. Returns what
/// couldn't be carried over.
pub fn restore(app: &mut App, state: Option<&State>) -> Vec<String> {
    let mut said = Vec::new();
    let Some(s) = state else {
        return said;
    };
    if let Some(m) = s.mode.as_deref().and_then(Mode::parse) {
        *app.agent.host.mode.lock().unwrap() = m;
    }
    if let Some(plan) = &s.route
        && !s.offline
        && app
            .network
            .plan()
            .ok()
            .map(|p| Plan::from_cloud(&p))
            .as_ref()
            != Some(plan)
        && let Err(e) = app.reroute(&plan.cloud())
    {
        said.push(format!("couldn't take the same route again: {e}"));
    }
    said
}

/// Where the host's messages go.
struct Out<W> {
    w: W,
}

impl<W: AsyncWrite + Unpin> Out<W> {
    async fn send(&mut self, m: &FromHost) -> bool {
        let l = proto::line(m);
        self.w.write_all(l.as_bytes()).await.is_ok() && self.w.flush().await.is_ok()
    }
}

/// Runs the session: `first` as its first message, then waits as the
/// daemon says (`cmds`), telling it everything on `out`. Returns the
/// exit code.
pub async fn serve<W: AsyncWrite + Unpin>(
    mut app: App,
    first: Option<String>,
    mut cmds: UnboundedReceiver<ToHost>,
    out: W,
) -> i32 {
    let mut out = Out { w: out };
    let s = &app.agent.session;
    let ready = FromHost::Ready {
        session: s.id.clone(),
        // None yet for a new session: the daemon has the prompt's.
        title: if s.messages.is_empty() && s.name.is_none() {
            String::new()
        } else {
            s.title()
        },
        provider: app.provider.clone(),
        model: s.model.clone(),
        route: if app.network.is_offline() {
            "local only".into()
        } else {
            app.route.clone()
        },
        direct: app.tone == crate::net::Tone::Warning,
        offline: app.network.is_offline(),
        ephemeral: app.ephemeral,
        mode: app.agent.host.mode().name().into(),
        usage: s.usage,
    };
    if !out.send(&ready).await {
        return 1;
    }
    for w in app.warnings.clone() {
        let e = FromHost::Event {
            event: Event::Notice { text: w },
            cost: None,
        };
        out.send(&e).await;
    }
    if let Some(c) = &app.agent.session.cut {
        let e = FromHost::Event {
            event: Event::Notice { text: c.notice() },
            cost: None,
        };
        out.send(&e).await;
    }
    // SIGTERM or SIGHUP: the turn stops and saves, then the host ends.
    crate::quit::watch(|| {});
    let notify = app.config.notify.clone();
    let mut stop = false;
    let mut release = false;
    let mut extra_cost = 0.0;
    if let Some(text) = first.filter(|t| !t.trim().is_empty()) {
        out.send(&FromHost::Event {
            event: Event::User { text: text.clone() },
            cost: None,
        })
        .await;
        let (tx, mut rx) = unbounded_channel();
        let cancel = CancellationToken::new();
        let mut bridge = Bridge::default();
        crate::checkpoint::begin(&app.agent, &text);
        let price_api = app.price_api();
        let model = app.agent.session.model.clone();
        let local = app.route.starts_with("local");
        let host = app.agent.host.clone();
        {
            let agent = &mut app.agent;
            if agent
                .host
                .hooks()
                .is_some_and(|h| h.has(crate::hooks::Event::SessionStart))
            {
                agent.start(&tx, &cancel).await;
            }
            let fut = agent.turn(&text, &tx, &cancel);
            tokio::pin!(fut);
            let mut ended = false;
            loop {
                tokio::select! {
                    _ = &mut fut, if !ended => ended = true,
                    ev = rx.recv() => {
                        let Some(ev) = ev else { break };
                        let usage = match &ev {
                            UiEvent::Usage { total, .. } => Some(*total),
                            _ => None,
                        };
                        if let UiEvent::Cost { usd } = &ev {
                            extra_cost += usd;
                        }
                        let question = match &ev {
                            UiEvent::Ask(a) => Some((a.summary.clone(), false)),
                            UiEvent::Question(q) => Some((q.title.clone(), true)),
                            _ => None,
                        };
                        if let Some(event) = bridge.take(ev) {
                            let cost = usage
                                .filter(|_| !local)
                                .and_then(|u| crate::model::prices::cost(&price_api, &model, &u))
                                .map(|c| c + extra_cost)
                                .or((extra_cost > 0.0).then_some(extra_cost));
                            out.send(&FromHost::Event { event, cost }).await;
                        }
                        if let Some((what, tool_question)) = question {
                            let what = crate::ui::notify::What::Question(what);
                            if tool_question {
                                let (t, b) = crate::ui::notify::content(&what, notify.detail);
                                host.notify("elicitation_dialog", &format!("{t}: {b}"));
                            }
                            crate::ui::notify::background(&notify, what);
                        }
                    }
                    c = cmds.recv() => match c {
                        Some(ToHost::Answer { q, reply }) => {
                            let event = match bridge.answer(q, reply) {
                                Ok(said) => Event::Answered { q, said },
                                Err(e) => Event::Notice { text: format!("answer refused: {e}") },
                            };
                            out.send(&FromHost::Event { event, cost: None }).await;
                        }
                        Some(ToHost::Interrupt) => cancel.cancel(),
                        Some(ToHost::Release) => release = true,
                        Some(ToHost::Stop) | None => {
                            stop = true;
                            cancel.cancel();
                        }
                    },
                }
                if ended && rx.is_empty() {
                    break;
                }
            }
        }
        bridge.dismiss_all();
        if !cancel.is_cancelled() {
            crate::ui::notify::background(&notify, crate::ui::notify::What::Done(String::new()));
        }
    }
    if let Err(e) = app.save() {
        let event = Event::Error {
            text: format!("couldn't save the session: {e}"),
        };
        out.send(&FromHost::Event { event, cost: None }).await;
    }
    // Kept in memory: wait for the terminal that takes it, or a stop.
    if app.ephemeral && !stop && !release {
        out.send(&FromHost::Idle).await;
        loop {
            match cmds.recv().await {
                Some(ToHost::Release) => {
                    release = true;
                    break;
                }
                Some(ToHost::Stop) | None => {
                    stop = true;
                    break;
                }
                Some(_) => {}
            }
        }
    }
    app.agent.end("background").await;
    if let Some(c) = &app.cli {
        c.stop().await;
    }
    let st = state(&app);
    let msg = if release && !stop {
        FromHost::Released {
            session: app.agent.session.id.clone(),
            adopt: app.ephemeral.then(|| Box::new(app.agent.session.clone())),
            state: st,
        }
    } else {
        FromHost::Ended {
            stopped: stop,
            error: None,
            state: Some(st),
        }
    };
    out.send(&msg).await;
    0
}

/// The daemon's messages, from the host's stdin (after the spec line).
pub fn commands<R: AsyncBufRead + Unpin + Send + 'static>(r: R) -> UnboundedReceiver<ToHost> {
    let (tx, rx) = unbounded_channel();
    tokio::spawn(async move {
        let mut lines = r.lines();
        while let Ok(Some(l)) = lines.next_line().await {
            if let Ok(c) = proto::parse::<ToHost>(&l)
                && tx.send(c).is_err()
            {
                break;
            }
        }
    });
    rx
}

/// Reads the spec line from stdin (blocking: before the runtime starts).
pub fn read_spec() -> Result<proto::Spec, String> {
    let mut l = String::new();
    std::io::stdin()
        .read_line(&mut l)
        .map_err(|e| e.to_string())?;
    proto::parse(&l)
}

/// The host's channel to the daemon: stdout, moved aside so nothing else
/// printing there (a library, a stray child) can mix into it: stdout
/// itself then goes to stderr.
pub fn channel() -> std::io::Result<tokio::fs::File> {
    #[cfg(unix)]
    {
        use std::os::fd::FromRawFd;
        // SAFETY: dup and dup2 on the process's own standard descriptors;
        // the new descriptor is owned by the File from here on.
        unsafe {
            let fd = libc::dup(1);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::dup2(2, 1);
            Ok(tokio::fs::File::from_std(std::fs::File::from_raw_fd(fd)))
        }
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        // The handle stays open for the process's life: stdout isn't
        // written by anything else here.
        let h = std::io::stdout().as_raw_handle();
        // SAFETY: the process's own stdout handle, never closed elsewhere.
        Ok(tokio::fs::File::from_std(unsafe {
            std::fs::File::from_raw_handle(h)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    fn ask(rule: &str, host: Option<&str>) -> (agent::Ask, oneshot::Receiver<Answer>) {
        let (tx, rx) = oneshot::channel();
        (
            agent::Ask {
                tool: "shell".into(),
                summary: "Run make".into(),
                reason: "mode ask".into(),
                preview: None,
                detail: None,
                rule: rule.into(),
                host: host.map(str::to_string),
                egress: None,
                reply: tx,
            },
            rx,
        )
    }

    #[test]
    fn answers_only_what_the_picker_offers() {
        let mut b = Bridge::default();
        // An ask rule's question: no "don't ask again".
        let (a, mut rx) = ask("", None);
        let Some(Event::Asked { asked }) = b.take(UiEvent::Ask(a)) else {
            panic!()
        };
        let q = asked.q();
        let e = b.answer(q, Reply::Always(Scope::User)).unwrap_err();
        assert!(e.contains("asks every time"), "{e}");
        assert!(rx.try_recv().is_err(), "nothing was answered");
        assert!(b.answer(q, Reply::Chose(0)).is_err());
        assert_eq!(b.answer(q, Reply::Yes).unwrap(), "✓ Yes");
        assert_eq!(rx.try_recv().unwrap(), Answer::Yes);
        assert!(b.answer(q, Reply::Yes).is_err(), "answered once only");

        // A host question: session or always, never "project".
        let (a, mut rx) = ask("", Some("example.org"));
        let Some(Event::Asked { asked }) = b.take(UiEvent::Ask(a)) else {
            panic!()
        };
        assert!(b.answer(asked.q(), Reply::Always(Scope::Project)).is_err());
        b.answer(asked.q(), Reply::Always(Scope::Session)).unwrap();
        assert_eq!(rx.try_recv().unwrap(), Answer::Always(Scope::Session));

        // A rule: any of the three scopes.
        let (a, mut rx) = ask("shell(make*)", None);
        let Some(Event::Asked { asked }) = b.take(UiEvent::Ask(a)) else {
            panic!()
        };
        let said = b.answer(asked.q(), Reply::Always(Scope::Project)).unwrap();
        assert!(said.contains("shell(make*)"), "{said}");
        assert_eq!(rx.try_recv().unwrap(), Answer::Always(Scope::Project));
    }

    #[test]
    fn a_turn_ending_refuses_what_waits() {
        let mut b = Bridge::default();
        let (a, mut rx) = ask("shell(make*)", None);
        b.take(UiEvent::Ask(a));
        let (tx, mut qrx) = oneshot::channel();
        b.take(UiEvent::Question(interact::Question {
            purpose: interact::Purpose::Ask,
            title: "Which?".into(),
            body: None,
            choices: vec![
                interact::Choice::new("a", ""),
                interact::Choice::new("b", ""),
            ],
            other: None,
            reply: tx,
        }));
        assert_eq!(b.waiting().len(), 2);
        b.dismiss_all();
        assert_eq!(rx.try_recv().unwrap(), Answer::No(None));
        assert_eq!(qrx.try_recv().unwrap(), interact::Reply::Dismissed);
        assert!(b.waiting().is_empty());
    }

    #[test]
    fn tool_questions_take_their_choices() {
        let mut b = Bridge::default();
        let (tx, mut rx) = oneshot::channel();
        let Some(Event::Asked { asked }) = b.take(UiEvent::Question(interact::Question {
            purpose: interact::Purpose::Ask,
            title: "Which?".into(),
            body: None,
            choices: vec![
                interact::Choice::new("a", ""),
                interact::Choice::new("b", ""),
            ],
            other: None,
            reply: tx,
        })) else {
            panic!()
        };
        let q = asked.q();
        assert!(b.answer(q, Reply::Chose(5)).is_err());
        assert!(b.answer(q, Reply::Typed("c".into())).is_err(), "no Other");
        assert!(b.answer(q, Reply::Yes).is_err());
        assert_eq!(b.answer(q, Reply::Chose(1)).unwrap(), "✓ b");
        assert_eq!(rx.try_recv().unwrap(), interact::Reply::Chose(1));
    }

    #[test]
    fn text_is_cleaned_and_cut() {
        let mut b = Bridge::default();
        let Some(Event::Text { text }) = b.take(UiEvent::Text {
            text: "hi\x1b]0;title\x07 there".into(),
        }) else {
            panic!()
        };
        assert!(!text.contains('\x1b'), "{text:?}");
        let Some(Event::ToolDone { output, .. }) = b.take(UiEvent::ToolDone {
            id: "1".into(),
            summary: "Read x".into(),
            output: "x".repeat(proto::OUTPUT_MAX * 2),
            display: None,
            is_error: false,
        }) else {
            panic!()
        };
        assert!(output.len() < proto::OUTPUT_MAX + 20);
        assert!(b.take(UiEvent::Progress { text: "x".into() }).is_none());
    }
}
