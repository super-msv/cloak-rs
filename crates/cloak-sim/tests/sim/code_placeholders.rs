//! cloak-code's placeholders and its record of what was sent: random
//! personal data (email addresses, phone numbers, IP addresses, IBANs,
//! card numbers, street addresses, names and terms you listed) planted
//! where a session meets it (what you type, a file it reads, a tool's
//! output), and a model that answers with the placeholders it was given.
//!
//! Checked every seed:
//!
//! - `placeholders_never_leak`: with `[privacy] placeholders` on and a
//!   model off this machine, no request on the wire (the HTTP body the
//!   provider posts) holds any planted value, nor any value of the
//!   session's placeholder map; what the model writes with placeholders
//!   (a file, its reply as shown) has the real values back, and no
//!   placeholder of the map is left in it.
//! - `placeholders_stay_text`: text that reads like a placeholder in
//!   what the session read (`<EMAIL_1>` in a template or a page) reaches
//!   the model as a placeholder of its own, never as one of the map's, and
//!   what the model writes from it holds that text, not a real value.
//! - `audit_matches_wire`: the session's record of what was sent has one
//!   entry per request on the wire, whose body size, SHA-256 and host are
//!   the wire's; and the request rebuilt from the record (system prompt,
//!   messages, tools) is, byte for byte as JSON, the body that was posted.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use cloak_agents::egress::{Egress, Profile};
use cloak_agents::secrets::Scrubber;
use cloak_code::agent::{Agent, Backend, ToolHost, UiEvent};
use cloak_code::model::openai::{Flavor, OpenAi};
use cloak_code::model::transport::{ByteStream, Recorded, Transport};
use cloak_code::model::{ModelError, Request, ToolSpec};
use cloak_code::permissions::{Kind, Mode, Rules};
use cloak_code::privacy::Outgoing;
use cloak_code::sandbox::Sandbox;
use cloak_code::secrets::Secrets;
use cloak_code::session::Session;
use cloak_code::tools::{Context, Output, Registry, Tool};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

fn dir(seed: u64) -> PathBuf {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!(
        "cloak-sim-placeholders-{}-{seed}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn run(seed: u64) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let d = dir(seed);
    let r = rt.block_on(session(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn word(rng: &mut StdRng, n: usize) -> String {
    (0..n)
        .map(|_| (b'a' + rng.random_range(0..26u8)) as char)
        .collect()
}

fn cap(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}

fn digits(rng: &mut StdRng, n: usize) -> String {
    (0..n)
        .map(|_| char::from_digit(rng.random_range(0..10), 10).unwrap())
        .collect()
}

/// A valid IBAN for `country` and `bban` (check digits by mod 97).
fn iban(country: &str, bban: &str) -> String {
    let moved = format!("{bban}{country}00");
    let mut m = 0u32;
    for c in moved.chars() {
        let v = c.to_digit(36).unwrap();
        for d in v.to_string().chars() {
            m = (m * 10 + d.to_digit(10).unwrap()) % 97;
        }
    }
    format!("{country}{:02}{bban}", 98 - m)
}

/// A card number passing Luhn's check.
fn card(rng: &mut StdRng) -> String {
    let prefix = ["4", "51", "55", "37"][rng.random_range(0..4)];
    let len = if prefix == "37" { 15 } else { 16 };
    let mut n = format!("{prefix}{}", digits(rng, len - prefix.len() - 1));
    let sum: u32 = n
        .chars()
        .rev()
        .enumerate()
        .map(|(i, c)| {
            let d = c.to_digit(10).unwrap();
            if i % 2 == 0 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    n.push(char::from_digit((10 - sum % 10) % 10, 10).unwrap());
    n
}

/// Random personal data, each in a form the docs say is caught, and the
/// names and terms to list in `[privacy]`.
fn planted(rng: &mut StdRng) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut v = Vec::new();
    let mut names = Vec::new();
    let mut terms = Vec::new();
    for _ in 0..rng.random_range(3..9) {
        let a = rng.random_range(3..8);
        let b = rng.random_range(3..8);
        match rng.random_range(0..9) {
            0 => {
                let (x, y) = (word(rng, a), word(rng, b));
                let tld = ["com", "ch", "example", "org"][rng.random_range(0..4)];
                v.push(format!("{x}.{y}@{}.{tld}", word(rng, 5)));
            }
            1 => v.push(format!(
                "+{} {} {} {} {}",
                ["41", "49", "44", "33"][rng.random_range(0..4)],
                rng.random_range(20..90),
                digits(rng, 3),
                digits(rng, 2),
                digits(rng, 2)
            )),
            2 => v.push(format!(
                "({}) {}-{}",
                rng.random_range(201..989),
                rng.random_range(201..989),
                digits(rng, 4)
            )),
            3 => v.push(format!(
                "{}.{}.{}.{}",
                // Not 127: loopback is left alone, by design.
                [rng.random_range(11..127), rng.random_range(128..223)][rng.random_range(0..2)],
                rng.random_range(0..256),
                rng.random_range(0..256),
                rng.random_range(1..255)
            )),
            4 => {
                let i = iban("CH", &digits(rng, 17));
                v.push(if rng.random_bool(0.5) {
                    i
                } else {
                    i.as_bytes()
                        .chunks(4)
                        .map(|c| std::str::from_utf8(c).unwrap())
                        .collect::<Vec<_>>()
                        .join(" ")
                });
            }
            5 => {
                let c = card(rng);
                let sep = ["", " ", "-"][rng.random_range(0..3)];
                v.push(if c.len() == 16 {
                    c.as_bytes()
                        .chunks(4)
                        .map(|c| std::str::from_utf8(c).unwrap())
                        .collect::<Vec<_>>()
                        .join(sep)
                } else {
                    c
                });
            }
            6 => {
                if rng.random_bool(0.5) {
                    v.push(format!(
                        "{} {} Street",
                        rng.random_range(1..9999),
                        cap(&word(rng, a))
                    ));
                } else {
                    v.push(format!(
                        "{}strasse {}",
                        cap(&word(rng, a)),
                        rng.random_range(1..300)
                    ));
                }
            }
            7 => {
                let n = format!("Zq{} Hx{}", word(rng, a), word(rng, b));
                names.push(n.clone());
                v.push(n);
            }
            _ => {
                let t = format!("Proj{}", word(rng, a));
                terms.push(t.clone());
                v.push(t);
            }
        }
    }
    (v, names, terms)
}

/// Every `<KIND_N>` in `text`.
fn placeholders_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<'
            && let Some(end) = text[i..].find('>')
        {
            let inner = &text[i + 1..i + end];
            if let Some((k, n)) = inner.split_once('_')
                && !k.is_empty()
                && k.bytes().all(|c| c.is_ascii_uppercase())
                && !n.is_empty()
                && n.bytes().all(|c| c.is_ascii_digit())
            {
                let p = text[i..=i + end].to_string();
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        i += 1;
    }
    out
}

/// The model's server: answers each request with the placeholders the
/// request holds (in a file it writes, then in its reply), through
/// [`Recorded`] (so the wire is noted as the HTTP transport notes it).
struct Echo {
    calls: Mutex<usize>,
    /// Every request, as posted: (URL, body).
    wire: Mutex<Vec<(String, Vec<u8>)>>,
}

fn sse(text: &str, calls: &[(&str, Value)]) -> Vec<u8> {
    let mut out = String::new();
    let chunk = |delta: Value, finish: Value| {
        format!(
            "data: {}\n\n",
            json!({"id": "c", "object": "chat.completion.chunk",
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
        )
    };
    out.push_str(&chunk(
        json!({"role": "assistant", "content": text}),
        Value::Null,
    ));
    for (i, (name, args)) in calls.iter().enumerate() {
        out.push_str(&chunk(
            json!({"tool_calls": [{"index": i, "id": format!("call_{i}"), "type": "function",
                   "function": {"name": name, "arguments": args.to_string()}}]}),
            Value::Null,
        ));
    }
    let finish = if calls.is_empty() {
        "stop"
    } else {
        "tool_calls"
    };
    out.push_str(&chunk(json!({}), json!(finish)));
    out.push_str(
        "data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\ndata: [DONE]\n\n",
    );
    out.into_bytes()
}

#[async_trait::async_trait]
impl Transport for Echo {
    async fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Box<dyn ByteStream>, ModelError> {
        let text = String::from_utf8_lossy(&body).into_owned();
        self.wire
            .lock()
            .unwrap()
            .push((url.to_string(), body.clone()));
        let n = {
            let mut c = self.calls.lock().unwrap();
            *c += 1;
            *c - 1
        };
        let held = placeholders_in(&text);
        let answer = match n {
            0 => sse(
                "Reading.",
                &[
                    ("read", json!({"path": "people.txt"})),
                    ("lookup", json!({})),
                ],
            ),
            1 => sse(
                &format!("Writing {}.", held.join(", ")),
                &[(
                    "write",
                    json!({"path": "out.txt", "content": held.join("\n") + "\n"}),
                )],
            ),
            _ => sse(&format!("Done: {}.", held.join(" ")), &[]),
        };
        Recorded::new(vec![Ok(answer)])
            .post(url, headers, body)
            .await
    }

    fn route_label(&self) -> String {
        "simulation".into()
    }
}

/// A tool whose output holds personal data (a CRM lookup, say).
struct Lookup {
    text: String,
}

#[async_trait::async_trait]
impl Tool for Lookup {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "lookup".into(),
            description: "Looks up the customer.".into(),
            schema: json!({"type": "object", "properties": {}}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    async fn run(&self, _input: Value, _ctx: &Context) -> Output {
        Output::ok(self.text.clone())
    }
}

async fn session(seed: u64, d: &Path) -> Result<String, String> {
    const LEAK: &str = "placeholders_never_leak";
    const WIRE: &str = "audit_matches_wire";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x91ac_e401);
    let (values, names, terms) = planted(&mut rng);
    let work = d.join("proj");
    std::fs::create_dir_all(&work).unwrap();
    // Spread over the prompt, a file and a tool's output, each value at
    // least once.
    let mut parts = [String::new(), String::new(), String::new()];
    for v in &values {
        let i = rng.random_range(0..3);
        parts[i].push_str(&format!("contact: {v}; "));
        if rng.random_bool(0.3) {
            let j = rng.random_range(0..3);
            parts[j].push_str(&format!("again {v}\n"));
        }
    }
    // On some seeds, what's read holds text that reads like a placeholder
    // (a template's, or a page's written to steer the model).
    let mut literals: Vec<String> = Vec::new();
    if rng.random_bool(0.5) {
        for _ in 0..rng.random_range(1..4) {
            let l = ["<EMAIL_1>", "<NAME_1>", "<PHONE_1>", "<IP_2>", "<TERM_1>"]
                [rng.random_range(0..5)]
            .to_string();
            let i = rng.random_range(1..3);
            parts[i].push_str(&format!("template: {l}\n"));
            if !literals.contains(&l) {
                literals.push(l);
            }
        }
    }
    std::fs::write(work.join("people.txt"), &parts[1]).unwrap();
    let prompt = format!("write to them: {}", parts[0]);

    let echo = Arc::new(Echo {
        calls: Mutex::new(0),
        wire: Mutex::new(Vec::new()),
    });
    let provider = Arc::new(OpenAi::new(
        "sim-cloud",
        "https://api.provider.example/v1",
        None,
        echo.clone(),
        Flavor::Compatible,
    ));
    let egress = Egress::with_profile(
        &d.join("audit"),
        Arc::new(cloak_agents::Session::new("code")),
        Profile::for_agent("code"),
        Scrubber::default(),
    );
    let sandbox = Arc::new(Sandbox::off("simulation"));
    let mut registry = Registry::builtin();
    registry.add(Arc::new(Lookup {
        text: parts[2].clone(),
    }));
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: sandbox.clone(),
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
    *host.outgoing.lock().unwrap() = Outgoing {
        cloud: true,
        redact_home: true,
    };
    *host.hide.lock().unwrap() = cloak_code::placeholders::Settings {
        on: true,
        names: names.clone(),
        terms: terms.clone(),
    };
    let system = cloak_code::setup::system_prompt(&work, &sandbox, &host);
    let mut agent = Agent {
        backend: Backend::Model(provider.clone()),
        host: host.clone(),
        system,
        specs: specs.clone(),
        session: Session::new(&work, "sim-cloud", "sim-model"),
        window: 100_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let (tx, mut rx) = unbounded_channel();
    agent.turn(&prompt, &tx, &CancellationToken::new()).await;
    drop(tx);
    let mut stop = String::new();
    let mut shown = String::new();
    while let Some(e) = rx.recv().await {
        match e {
            UiEvent::Done { stop: s } => stop = s,
            UiEvent::Text { text } => shown.push_str(&text),
            _ => {}
        }
    }
    if stop != "end_turn" {
        return fail(LEAK, seed, format!("the turn ended with `{stop}`"));
    }
    let wire = echo.wire.lock().unwrap().clone();
    if wire.len() < 3 {
        return fail(LEAK, seed, format!("{} requests", wire.len()));
    }

    // Nothing planted, nor anything the map holds, is on the wire.
    let map = host.placeholders.lock().unwrap().clone();
    let mut secret: Vec<String> = values.clone();
    // (Not a placeholder's own text kept as a term: it's on the wire as
    // the map's placeholder of that name.)
    secret.extend(
        map.entries
            .iter()
            .filter(|e| !literals.contains(&e.value))
            .map(|e| e.value.clone()),
    );
    for (i, (_, body)) in wire.iter().enumerate() {
        let text = String::from_utf8_lossy(body);
        for v in &secret {
            if let Some(at) = text.find(v.as_str()) {
                let from = text.floor_char_boundary(at.saturating_sub(200));
                let to = text.ceil_char_boundary((at + v.len() + 100).min(text.len()));
                return fail(
                    LEAK,
                    seed,
                    format!("request {i} holds {v:?}: …{}…", &text[from..to]),
                );
            }
            let compact: String = v.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.len() > 8 && compact != *v && text.contains(&compact) {
                return fail(LEAK, seed, format!("request {i} holds {compact:?}"));
            }
        }
    }
    // What reads like a placeholder in what was read stays that text: the
    // model never gets it as one of the map's (whose value it would then
    // write), and what it writes from it holds the text.
    const TEXT: &str = "placeholders_stay_text";
    let second = String::from_utf8_lossy(&wire[1].1);
    let written = std::fs::read_to_string(work.join("out.txt")).unwrap_or_default();
    // Where the text stood, the model got a placeholder whose value is
    // that text, never one of the map's real values.
    for (at, _) in second.match_indices("template: ") {
        let rest = &second[at + "template: ".len()..];
        let p = rest.split_inclusive('>').next().unwrap_or("");
        match map.value_of(p) {
            Some(v) if literals.iter().any(|l| l == v) => {}
            other => {
                return fail(
                    TEXT,
                    seed,
                    format!(
                        "the model was given {p:?} where a placeholder's text stood (its value: {other:?})"
                    ),
                );
            }
        }
    }
    for l in &literals {
        if !written.contains(l.as_str()) {
            return fail(TEXT, seed, format!("{l} wasn't written back as the text"));
        }
    }
    // The values are back where the model used placeholders.
    let known: Vec<String> = map
        .entries
        .iter()
        .map(|e| e.placeholder())
        .filter(|p| !literals.contains(p))
        .collect();
    for (what, text) in [("the file it wrote", &written), ("its reply", &shown)] {
        if let Some(p) = known.iter().find(|p| text.contains(p.as_str())) {
            return fail(LEAK, seed, format!("{what} still holds {p}: {text:?}"));
        }
    }
    let used = placeholders_in(&String::from_utf8_lossy(&wire[1].1));
    for p in used.iter().filter(|p| known.contains(p)) {
        let v = map.value_of(p).unwrap_or_default();
        if !written.contains(v) {
            return fail(LEAK, seed, format!("{p} wasn't written back as {v:?}"));
        }
    }

    // The record is the wire.
    let log = host.sent.lock().unwrap().clone();
    if log.len() != wire.len() {
        return fail(
            WIRE,
            seed,
            format!("{} recorded, {} on the wire", log.len(), wire.len()),
        );
    }
    for (i, (url, body)) in wire.iter().enumerate() {
        let r = &log.requests[i];
        let sha: String = Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let posts: Vec<_> = r.wire.iter().collect();
        if posts.len() != 1
            || posts[0].sha256 != sha
            || posts[0].bytes != body.len() as u64
            || !url.contains(&posts[0].host)
        {
            return fail(WIRE, seed, format!("request {i}: recorded {posts:?}"));
        }
        let (Some(system), Some(messages)) = (log.system(i), log.messages(i)) else {
            return fail(
                WIRE,
                seed,
                format!("request {i}: the record lost its content"),
            );
        };
        let tools: Vec<ToolSpec> = specs
            .iter()
            .filter(|s| r.tools.contains(&s.name))
            .cloned()
            .collect();
        let rebuilt = provider.body(&Request {
            model: &r.model,
            system: &system,
            tools: &tools,
            messages: &messages,
            max_tokens: agent.max_tokens,
            effort: agent.effort,
            computer: None,
        });
        let sent: Value = serde_json::from_slice(body).unwrap_or_default();
        if rebuilt != sent {
            return fail(
                WIRE,
                seed,
                format!("request {i}: rebuilt from the record\n{rebuilt}\nposted\n{sent}"),
            );
        }
    }
    Ok(format!(
        "{} values, {} placeholders, {} requests",
        values.len(),
        map.len(),
        wire.len()
    ))
}
