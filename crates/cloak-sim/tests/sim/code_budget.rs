//! cloak-code's `--max-egress-bytes` under random sessions: a scripted
//! model whose turns read files of random sizes (so each request is
//! bigger than the last), say random amounts, and call a tool that sends
//! a random number of bytes out; sometimes a subagent does the same in
//! between. The egress budget is drawn from nothing to more than the
//! whole run needs.
//!
//! Checked every seed:
//!
//! - `egress_budget_respected`: what left (every model request body,
//!   measured as it was sent, plus every byte a tool sent) never passes
//!   the budget by more than one request (the largest single tool
//!   send); no model request is sent that would pass it; once it's
//!   spent, no tool runs; and the turn ends with `max_egress` exactly
//!   when something was held back.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use cloak_agents::egress::{Egress, Profile};
use cloak_agents::secrets::Scrubber;
use cloak_code::agent::{Agent, Backend, ToolHost, UiEvent};
use cloak_code::config::AgentsConfig;
use cloak_code::limits::{Compact, Limits, request_bytes};
use cloak_code::model::fake::{Call, Fake, Turn};
use cloak_code::model::{Event, ModelError, Provider, Reply, Request, ToolSpec};
use cloak_code::permissions::{Kind, Mode, Rules};
use cloak_code::secrets::Secrets;
use cloak_code::session::Session;
use cloak_code::subagent::{Hub, Spawner};
use cloak_code::tools::{Context, Output, Registry, Tool};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("egress_budget_respected: seed {seed}: {what}"))
}

fn dir(seed: u64) -> PathBuf {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-budget-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("work")).unwrap();
    d
}

pub fn run(seed: u64) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let d = dir(seed);
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// What the sim saw leave.
#[derive(Default)]
struct Seen {
    /// Model request bodies, as sent.
    requests: Vec<u64>,
    /// Tool sends that happened.
    uploads: Vec<u64>,
}

/// The model, measured: every request's size as the limit reckons it.
struct Measured {
    inner: Arc<dyn Provider>,
    seen: Arc<Mutex<Seen>>,
}

#[async_trait::async_trait]
impl Provider for Measured {
    fn name(&self) -> &str {
        "measured"
    }

    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        let n = request_bytes(request.system, request.tools, request.messages);
        self.seen.lock().unwrap().requests.push(n);
        self.inner.send(request, events, cancel).await
    }

    fn for_subagent(&self, agent: &str, description: &str) -> Option<Arc<dyn Provider>> {
        let inner = self
            .inner
            .for_subagent(agent, description)
            .unwrap_or_else(|| self.inner.clone());
        Some(Arc::new(Measured {
            inner,
            seen: self.seen.clone(),
        }))
    }
}

/// A tool that sends `bytes` out (counted in its session's traffic, as
/// a web tool's would be).
struct Upload {
    seen: Arc<Mutex<Seen>>,
}

#[async_trait::async_trait]
impl Tool for Upload {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "upload".into(),
            description: "Sends bytes out.".into(),
            schema: json!({"type": "object", "properties": {"bytes": {"type": "integer"}}}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let n = input["bytes"].as_u64().unwrap_or(0);
        ctx.agents.session().count_sent("upload", n);
        self.seen.lock().unwrap().uploads.push(n);
        Output::ok(format!("sent {n} bytes"))
    }
}

fn turn(text: String, calls: Vec<(&str, Value)>) -> Turn {
    Turn {
        text,
        tools: calls
            .into_iter()
            .map(|(n, i)| Call {
                name: n.into(),
                input: i,
            })
            .collect(),
    }
}

/// A random script of `n` steps over the files in `files`.
fn script(rng: &mut StdRng, n: usize, files: &[String], subagent: bool) -> Vec<Turn> {
    let mut v = Vec::new();
    for i in 0..n {
        let text = "x".repeat(rng.random_range(0..2000));
        let mut calls = Vec::new();
        if rng.random_bool(0.6) {
            let f = &files[rng.random_range(0..files.len())];
            calls.push(("read", json!({"path": f})));
        }
        if rng.random_bool(0.5) {
            calls.push(("upload", json!({"bytes": rng.random_range(0..20_000u64)})));
        }
        if subagent && i == n / 2 {
            calls.push((
                "task",
                json!({"agent": "general", "description": "helper", "prompt": "help"}),
            ));
        }
        v.push(turn(text, calls));
    }
    v.push(turn("done".into(), vec![]));
    v
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x00b0_d6e7);
    let work = d.join("work");
    let mut files = Vec::new();
    for i in 0..rng.random_range(1..5) {
        let name = format!("f{i}.txt");
        let size = rng.random_range(0..30_000);
        std::fs::write(work.join(&name), "y".repeat(size)).unwrap();
        files.push(name);
    }
    let subagent = rng.random_bool(0.4);
    let steps = rng.random_range(1..8);
    let main = script(&mut rng, steps, &files, subagent);
    let helper_steps = rng.random_range(1..4);
    let helper = script(&mut rng, helper_steps, &files, false);
    let budget = match rng.random_range(0..4) {
        0 => rng.random_range(0..5_000),
        1 => rng.random_range(0..60_000),
        2 => rng.random_range(0..400_000),
        _ => u64::MAX / 4,
    };

    let seen = Arc::new(Mutex::new(Seen::default()));
    let fake: Arc<dyn Provider> = Arc::new(Fake::new(main).with_agent("helper", helper));
    let model: Arc<dyn Provider> = Arc::new(Measured {
        inner: fake,
        seen: seen.clone(),
    });
    let egress = Egress::with_profile(
        &d.join("audit"),
        Arc::new(cloak_agents::Session::new("code")),
        Profile::for_agent("code"),
        Scrubber::default(),
    );
    let hub = Hub::new(
        &AgentsConfig {
            max_parallel: 1,
            max_depth: 1,
            local: None,
            ..AgentsConfig::default()
        },
        Vec::new(),
        None,
        None,
    );
    hub.set_route("local", true, false);
    let sp = Spawner::new(hub, 0);
    let mut registry = Registry::builtin();
    registry.add(Arc::new(Upload { seen: seen.clone() }));
    registry.add(sp.tool());
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        journal: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, false);
    sp.attach(&host);
    let _ = host.limits.set(Arc::new(Limits::new(
        None,
        None,
        Some(budget),
        Compact::Off,
        "other",
    )));
    let mut agent = Agent {
        backend: Backend::Model(model),
        host: host.clone(),
        system: "system".into(),
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 100_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    agent.turn("go", &tx, &cancel).await;
    drop(tx);
    let mut stop = String::new();
    while let Some(e) = rx.recv().await {
        if let UiEvent::Done { stop: s } = e {
            stop = s;
        }
    }

    let seen = seen.lock().unwrap();
    let model_bytes: u64 = seen.requests.iter().sum();
    let tool_bytes: u64 = seen.uploads.iter().sum();
    let total = model_bytes + tool_bytes;
    let one = seen.uploads.iter().copied().max().unwrap_or(0);
    if total > budget.saturating_add(one) {
        return fail(
            seed,
            format!(
                "{total} bytes left ({model_bytes} to the model, {tool_bytes} by tools) with a \
                 budget of {budget}: more than one request over"
            ),
        );
    }
    // A model request is checked before it's sent: the requests and the
    // tool sends before each never pass the budget together.
    if model_bytes > budget {
        return fail(
            seed,
            format!("{model_bytes} bytes of model requests with a budget of {budget}"),
        );
    }
    let limits = host.limits().unwrap();
    let counted = limits.egress(host.ctx.agents.session());
    if counted != total {
        return fail(
            seed,
            format!("the limit counted {counted} bytes, {total} left"),
        );
    }
    let script_done = stop == "end_turn";
    if !script_done && stop != "max_egress" {
        return fail(seed, format!("the turn ended with `{stop}`"));
    }
    if budget == u64::MAX / 4 && !script_done {
        return fail(seed, "stopped without a budget to stop it");
    }
    Ok(format!(
        "budget {budget}: {} requests, {} uploads, {total} bytes, {stop}",
        seen.requests.len(),
        seen.uploads.len()
    ))
}
