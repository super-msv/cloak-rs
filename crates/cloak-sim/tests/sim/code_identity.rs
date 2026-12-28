//! cloak-code and who you are: random identities (user name, host name,
//! machine ID, home folder) planted where a session meets them (the
//! project path in the system prompt, files it reads, command output,
//! what you type), and random sandboxes that can or can't keep commands
//! to the proxy.
//!
//! Checked every seed:
//!
//! - `model_never_sees_identity`: with a model off this machine and
//!   `[privacy] redact_home` on (the default), no request the model gets
//!   (system prompt, your messages, tool results) holds your user name,
//!   host name (whole or its first label), machine ID or home folder; with
//!   a model on this machine nothing is changed.
//! - `unenforced_commands_refused`: where the sandbox can't keep a
//!   command's network to cloak's proxy, a command starts only when the
//!   system VPN covers it or you allowed direct connections for commands;
//!   the refusal names both ways out. One that starts gets the proxy in
//!   every proxy variable, none of your environment's variables, and a
//!   neutral user name, language and time zone.
//! - `sandbox_presents_persona`: a command in the full Linux sandbox
//!   (`date`, `locale`, `id`, `hostname`, `ls /home`, `/etc/passwd`,
//!   `/etc/localtime`) sees the `[identity]` persona (the default, a
//!   custom one, or the VPN exit's country) and none of this machine's
//!   user name, host name, time zone, locale or other accounts; the
//!   rendering browser would show the same time zone and languages.
//! - `sandbox_hides_hardware`: a command in the full Linux sandbox (with
//!   random devices allowed) sees none of this machine's DMI values
//!   (serials, vendor, product, BIOS), disk serials (`/dev/disk/by-id`,
//!   `/sys/block`), MAC addresses, CPU serial or microcode revision, boot
//!   ID or machine ID; nor, unless `gpu` is allowed, the GPU's UUID.
//! - `sandbox_devices_only_when_allowed`: a session allows exactly your
//!   `[sandbox] allow` plus the project's request when you approved that
//!   very list (never in safe mode, never once it changed); in the full
//!   sandbox `/dev` shows the base devices and the allowed groups' (each
//!   one that exists), nothing else, and `/sys` only with `gpu`, then
//!   without block devices, firmware or the like.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use cloak_agents::egress::{Egress, Profile};
use cloak_agents::secrets::Scrubber;
use cloak_code::agent::{Agent, Backend, ToolHost, UiEvent};
use cloak_code::model::ToolSpec;
use cloak_code::model::fake::{Call, Fake, Turn};
use cloak_code::model::{Event, ModelError, Provider, Reply, Request};
use cloak_code::permissions::{Kind, Mode, Rules};
use cloak_code::privacy::{Identity, Outgoing};
use cloak_code::sandbox::{Level, Net, Policy, Sandbox, Unenforced};
use cloak_code::secrets::Secrets;
use cloak_code::session::Session;
use cloak_code::tools::{Context, Output, Registry, Tool};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

fn dir(seed: u64) -> PathBuf {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-identity-{}-{seed}", std::process::id()));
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
    let r = rt.block_on(async {
        let mut trace = Vec::new();
        identity(seed, &d, &mut trace).await?;
        unenforced(seed, &d, &mut trace)?;
        persona(seed, &d, &mut trace).await?;
        hardware(seed, &d, &mut trace).await?;
        Ok(trace.join("\n"))
    });
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn word(rng: &mut StdRng, n: usize) -> String {
    (0..n)
        .map(|_| (b'a' + rng.random_range(0..26u8)) as char)
        .collect()
}

/// The model: every request as it was sent, system prompt and all.
struct Recording {
    inner: Arc<dyn Provider>,
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl Provider for Recording {
    fn name(&self) -> &str {
        "recording"
    }

    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        let body = format!(
            "{}\n{}",
            request.system,
            serde_json::to_string(request.messages).unwrap_or_default()
        );
        self.seen.lock().unwrap().push(body);
        self.inner.send(request, events, cancel).await
    }
}

/// A tool whose output names this machine (as `uname -a`, `id` would).
struct WhoAmI {
    text: String,
}

#[async_trait::async_trait]
impl Tool for WhoAmI {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "whoami".into(),
            description: "Says who and where.".into(),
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

async fn identity(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    const NAME: &str = "model_never_sees_identity";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x1d3e_77a1);
    // Names no text here holds by chance.
    let n = rng.random_range(2..8);
    let user = format!("zq{}", word(&mut rng, n));
    let n = rng.random_range(2..8);
    let short = format!("hx{}", word(&mut rng, n));
    let host = if rng.random_bool(0.5) {
        format!(
            "{short}.{}",
            ["lan", "local", "home.arpa"][rng.random_range(0..3)]
        )
    } else {
        short.clone()
    };
    let machine_id: String = (0..32)
        .map(|_| char::from_digit(rng.random_range(0..16), 16).unwrap())
        .collect();
    let home = d.join("home").join(&user);
    let work = home
        .join(["code", "src", "Projects"][rng.random_range(0..3)])
        .join("proj");
    std::fs::create_dir_all(&work).unwrap();
    let id = Identity {
        home: Some(home.to_string_lossy().into_owned()),
        user: Some(user.clone()),
        host: Some(host.clone()),
        machine_id: Some(machine_id.clone()),
    };
    let cloud = rng.random_bool(0.7);
    let redact = rng.random_bool(0.8);

    // Where they turn up: a file, a tool's output, the prompt.
    let forms = |rng: &mut StdRng| -> String {
        let mut v = [
            format!("{}/notes.txt", home.display()),
            format!("{user}@{short}"),
            format!("uid=1000({user}) gid=1000({user})"),
            host.clone(),
            short.clone(),
            machine_id.to_uppercase(),
            machine_id.clone(),
            user.to_uppercase(),
            format!("{}", work.display()),
        ];
        let n = rng.random_range(1..v.len());
        let start = rng.random_range(0..v.len());
        v.rotate_left(start);
        v[..n].join(" and ")
    };
    std::fs::write(work.join("who.txt"), forms(&mut rng)).unwrap();
    let tool_text = forms(&mut rng);
    let prompt = format!("look at {}", forms(&mut rng));
    let turns = vec![
        Turn {
            text: "reading".into(),
            tools: vec![
                Call {
                    name: "read".into(),
                    input: json!({"path": "who.txt"}),
                },
                Call {
                    name: "whoami".into(),
                    input: json!({}),
                },
            ],
        },
        Turn {
            text: "done".into(),
            tools: vec![],
        },
    ];

    let seen = Arc::new(Mutex::new(Vec::new()));
    let model: Arc<dyn Provider> = Arc::new(Recording {
        inner: Arc::new(Fake::new(turns)),
        seen: seen.clone(),
    });
    let egress = Egress::with_profile(
        &d.join("audit"),
        Arc::new(cloak_agents::Session::new("code")),
        Profile::for_agent("code"),
        Scrubber::default(),
    );
    let sandbox = Arc::new(Sandbox::off("simulation"));
    let mut registry = Registry::builtin();
    registry.add(Arc::new(WhoAmI {
        text: tool_text.clone(),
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
    let host_ = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, false);
    *host_.outgoing.lock().unwrap() = Outgoing {
        cloud,
        redact_home: redact,
    };
    *host_.identity.lock().unwrap() = id;
    let system = cloak_code::setup::system_prompt(&work, &sandbox, &host_);
    let mut agent = Agent {
        backend: Backend::Model(model),
        host: host_.clone(),
        system,
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 100_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let (tx, mut rx) = unbounded_channel();
    agent.turn(&prompt, &tx, &CancellationToken::new()).await;
    drop(tx);
    let mut stop = String::new();
    while let Some(e) = rx.recv().await {
        if let UiEvent::Done { stop: s } = e {
            stop = s;
        }
    }
    if stop != "end_turn" {
        return fail(NAME, seed, format!("the turn ended with `{stop}`"));
    }

    let seen = seen.lock().unwrap();
    if seen.len() < 2 {
        return fail(NAME, seed, format!("{} requests", seen.len()));
    }
    let home_s = home.to_string_lossy().into_owned();
    let words = [
        user.as_str(),
        short.as_str(),
        host.as_str(),
        machine_id.as_str(),
        home_s.as_str(),
    ];
    let masked = cloud && redact;
    for (i, body) in seen.iter().enumerate() {
        let lower = body.to_ascii_lowercase();
        let held: Vec<&&str> = words
            .iter()
            .filter(|w| lower.contains(&w.to_ascii_lowercase()))
            .collect();
        if masked && !held.is_empty() {
            return fail(
                NAME,
                seed,
                format!("request {i} names {held:?} (to a cloud model)"),
            );
        }
    }
    // A model on this machine (or redaction off) gets it all as it is.
    let last = seen.last().unwrap();
    if !masked && !last.contains(&tool_text.replace('"', "\\\"")) {
        return fail(NAME, seed, "a local model's tool result was changed");
    }
    trace.push(format!(
        "identity cloud={cloud} redact={redact}: {} requests",
        seen.len()
    ));
    Ok(())
}

fn unenforced(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    const NAME: &str = "unenforced_commands_refused";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x0e4f_0bce);
    let port = rng.random_range(1024..65535u16);
    let auth = format!("cloak:{:x}", rng.random::<u64>());
    let work = d.join("cmd");
    std::fs::create_dir_all(&work).unwrap();
    for _ in 0..4 {
        let level = match rng.random_range(0..3) {
            0 => Level::Off("--no-sandbox".into()),
            1 => Level::Job,
            _ => Level::Restricted("no user namespaces".into()),
        };
        let (vpn, allowed) = (rng.random_bool(0.4), rng.random_bool(0.4));
        let mut policy = Policy::new(
            &work,
            vec![],
            Net::Proxy {
                port,
                socket: None,
                auth: auth.clone(),
            },
        );
        let probe = Sandbox::with_level(policy.clone(), PathBuf::from("/x"), level.clone());
        let enforced = probe.network_enforced();
        let u = cloak_code::sandbox::unenforced(enforced, vpn, allowed, &probe.label());
        policy.unenforced = u.clone();
        let mut sandbox = Sandbox::with_level(policy, PathBuf::from("/x"), level.clone());
        sandbox.set_unenforced(u);
        let argv = vec!["/bin/true".to_string()];
        let r = sandbox.command_argv(&argv, &work, &[]);
        let may = enforced || vpn || allowed;
        match (&r, may) {
            (Err(e), false) => {
                if !e.contains("cloak up") || !e.contains("--direct-commands") {
                    return fail(NAME, seed, format!("the refusal doesn't say how: {e}"));
                }
            }
            (Ok(_), true) => {}
            (Err(e), true) => {
                return fail(
                    NAME,
                    seed,
                    format!("{level:?} vpn={vpn} allowed={allowed}: {e}"),
                );
            }
            (Ok(_), false) => {
                return fail(
                    NAME,
                    seed,
                    format!("{level:?} with nothing covering it: a command starts"),
                );
            }
        }
        if !enforced {
            let want = match (vpn, allowed) {
                (true, _) => Some(Unenforced::SystemVpn),
                (false, true) => Some(Unenforced::Allowed),
                _ => sandbox.unenforced().cloned(),
            };
            if sandbox.unenforced() != want.as_ref() || !sandbox.label().contains(" · ") {
                return fail(NAME, seed, format!("label {}", sandbox.label()));
            }
        }
        // Where it starts (Off and Job: the clean environment, here).
        if let (Ok(cmd), Level::Off(_) | Level::Job) = (&r, &level) {
            let env: Vec<(String, String)> = cmd
                .as_std()
                .get_envs()
                .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
                .collect();
            let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            let url = format!("http://{auth}@127.0.0.1:{port}");
            let off = matches!(level, Level::Off(_));
            // No sandbox and direct connections allowed by you (not the
            // system VPN covering it): no proxy, as from your terminal.
            // Anywhere else, the proxy.
            let direct = off && !vpn && allowed;
            for k in [
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "ALL_PROXY",
                "https_proxy",
                "http_proxy",
            ] {
                let want = (!direct).then_some(url.as_str());
                if get(k) != want {
                    return fail(NAME, seed, format!("{k} = {:?}, direct {direct}", get(k)));
                }
            }
            if get("USER") != Some("user") || get("TZ") != Some("UTC") {
                return fail(
                    NAME,
                    seed,
                    format!("USER {:?} TZ {:?}", get("USER"), get("TZ")),
                );
            }
            if get("LANG") != Some("C.UTF-8") {
                return fail(NAME, seed, format!("LANG {:?}", get("LANG")));
            }
            // No sandbox: this machine stays out of the proxy (nothing
            // holds commands to it, and loopback never leaves), so local
            // services they start or call work.
            if off && !direct && get("NO_PROXY") != Some(cloak_code::sandbox::LOOPBACK) {
                return fail(NAME, seed, format!("NO_PROXY {:?}", get("NO_PROXY")));
            }
            for (k, _) in &env {
                // ...and your session, for `systemd-run --user`: only
                // where your user is already plain to see.
                if off && ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"].contains(&k.as_str()) {
                    continue;
                }
                let ok = [
                    "PATH",
                    "HOME",
                    "USER",
                    "LOGNAME",
                    "LANG",
                    "TZ",
                    "TERM",
                    "SHELL",
                    "TMPDIR",
                    "COLORTERM",
                    "CARGO_HOME",
                    "RUSTUP_HOME",
                    // Toolchains the command may need, as the sandbox
                    // passes them on (set on CI runners, say).
                    "NO_COLOR",
                    "GOPATH",
                    "GOROOT",
                    "JAVA_HOME",
                ]
                .contains(&k.as_str())
                    || k.to_ascii_lowercase().ends_with("_proxy");
                if !ok {
                    return fail(NAME, seed, format!("{k} passed on"));
                }
            }
        }
        trace.push(format!(
            "{level:?} vpn={vpn} allowed={allowed} -> {}",
            r.is_ok()
        ));
    }
    Ok(())
}

/// The sandbox's helper, when it's built: `cloak-code` in the build's
/// profile folder, a few folders above the simulation's own program.
fn helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .take(6)
        .map(|a| a.join("cloak-code"))
        .find(|p| p.is_file())
}

/// Whether `word` stands alone in `text` (not inside a longer name).
fn has_word(text: &str, word: &str) -> bool {
    let ok = |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
    text.match_indices(word).any(|(i, _)| {
        ok(text[..i].chars().next_back()) && ok(text[i + word.len()..].chars().next())
    })
}

/// `sandbox_presents_persona`: see the module's notes.
async fn persona(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    use cloak_reqwest::persona::{Persona, Settings};
    const NAME: &str = "sandbox_presents_persona";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x9e75_0a11);
    let settings = match rng.random_range(0..3) {
        0 => Settings::default(),
        1 => Settings {
            timezone: Some(
                ["Europe/Zurich", "Asia/Tokyo", "America/Sao_Paulo", "UTC"][rng.random_range(0..4)]
                    .into(),
            ),
            locale: Some(["de-CH", "ja-JP", "pt-BR", "fr"][rng.random_range(0..4)].into()),
            user: Some(format!("u{}", word(&mut rng, 6))),
            hostname: Some(format!("h{}", word(&mut rng, 6))),
            country: None,
        },
        _ => Settings {
            timezone: Some("exit".into()),
            locale: Some("exit".into()),
            ..Default::default()
        },
    };
    let exit = ["ch", "jp", "se", "br", "aq"][rng.random_range(0..5)];
    let (p, _) = Persona::resolve(&settings, Some(exit)).map_err(|e| format!("{NAME}: {e}"))?;
    if settings.follows_exit() && exit != "aq" && p.timezone == "UTC" {
        return fail(NAME, seed, format!("`exit` in {exit} gave UTC"));
    }
    let work = d.join("persona");
    std::fs::create_dir_all(&work).unwrap();
    let work = work.canonicalize().unwrap();
    let mut policy = Policy::new(&work, vec![], Net::None);
    policy.persona = p.clone();
    // What cloak-web's browser would show: the same zone and language.
    let env = policy.env(&[]);
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let browser = cloak_web::fingerprint::env(&p, Path::new("/tmp/profile"));
    let bget = |k: &str| browser.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let cdp = cloak_web::fingerprint::cdp_overrides(&p);
    let zone = cdp
        .iter()
        .find(|(m, _)| *m == "Emulation.setTimezoneOverride")
        .map(|(_, v)| v["timezoneId"].as_str().unwrap_or("").to_string());
    if get("TZ") != bget("TZ")
        || get("LANG") != bget("LANG")
        || zone.as_deref() != Some(p.timezone.as_str())
    {
        return fail(
            NAME,
            seed,
            format!(
                "sandbox {:?}/{:?} and browser {:?}/{:?}/{zone:?} disagree",
                get("TZ"),
                get("LANG"),
                bget("TZ"),
                bget("LANG")
            ),
        );
    }
    if get("USER").as_deref() != Some(p.user.as_str()) {
        return fail(NAME, seed, format!("USER {:?}", get("USER")));
    }
    let Some(h) = helper() else {
        trace.push(format!("persona {}: no helper built", p.describe()));
        return Ok(());
    };
    let sandbox = Sandbox::detect_with(policy, h);
    if *sandbox.level() != Level::Full {
        trace.push(format!("persona {}: no full sandbox here", p.describe()));
        return Ok(());
    }
    let script = "echo \"TZ=$TZ LANG=$LANG HOME=$HOME\"; date +%Z; readlink /etc/localtime; \
                  cat /etc/timezone /etc/locale.conf /etc/hostname; id -un; id -gn; hostname; \
                  echo HOMES; ls -a /home; cat /etc/passwd /etc/group; locale 2>&1 | head -2";
    let out = sandbox
        .command(script, &work, &[])
        .map_err(|e| format!("{NAME}: {e}"))?
        .output()
        .await
        .map_err(|e| format!("{NAME}: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // What it must show.
    let lines: Vec<&str> = text.lines().collect();
    for want in [
        format!("TZ={} LANG={} HOME=/home/{}", p.timezone, p.lang(), p.user),
        p.timezone.clone(),
        format!("LANG={}", p.lang()),
        p.user.clone(),
        p.hostname.clone(),
    ] {
        if !lines.contains(&want.as_str()) {
            return fail(NAME, seed, format!("`{want}` isn't shown:\n{text}"));
        }
    }
    let homes: Vec<&str> = text
        .split("HOMES\n")
        .nth(1)
        .unwrap_or("")
        .lines()
        .take_while(|l| !l.contains(':'))
        .filter(|l| !matches!(*l, "." | ".."))
        .collect();
    if homes != [p.user.as_str()] {
        return fail(NAME, seed, format!("/home shows {homes:?}"));
    }
    // What it must not.
    let real = Identity::this_machine();
    let mut never: Vec<(String, String)> = Vec::new();
    if let Some(u) = real.user.filter(|u| *u != p.user && u.len() > 2) {
        never.push(("your user name".into(), u));
    }
    if let Some(h) = real.host.filter(|h| *h != p.hostname && h.len() > 2) {
        never.push(("this machine's name".into(), h));
    }
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() > 2
            && f[2]
                .parse::<u32>()
                .is_ok_and(|id| (1000..65534).contains(&id))
            && f[0] != p.user
            && f[0].len() > 2
        {
            never.push(("an account".into(), f[0].to_string()));
        }
    }
    if let Ok(z) = std::fs::read_link("/etc/localtime") {
        let z = z.to_string_lossy().into_owned();
        if let Some(name) = z.split("zoneinfo/").nth(1)
            && !matches!(name, "UTC" | "Etc/UTC")
            && name != p.timezone
        {
            never.push(("this machine's time zone".into(), name.to_string()));
        }
    }
    for f in ["/etc/locale.conf", "/etc/default/locale"] {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
            if let Some(v) = l.strip_prefix("LANG=") {
                let v = v.trim_matches('"');
                if !v.starts_with("C.") && v != "C" && v != p.lang() {
                    never.push(("this machine's locale".into(), v.to_string()));
                }
            }
        }
    }
    for (what, value) in &never {
        if has_word(&text, value) {
            return fail(NAME, seed, format!("{what} ({value}) shows:\n{text}"));
        }
    }
    trace.push(format!(
        "persona {} ok ({} checked)",
        p.describe(),
        never.len()
    ));
    Ok(())
}

/// What tells this machine apart, read here (outside any sandbox): the
/// values a command in the full sandbox must never see. (what, value)
fn hardware_values() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let generic = [
        "to be filled by o.e.m.",
        "default string",
        "system product name",
        "system manufacturer",
        "not specified",
        "not applicable",
        "none",
        "0123456789",
        "123456789",
        "chassis serial number",
        "base board serial number",
    ];
    let mut push = |what: &str, value: &str| {
        let t = value.trim();
        if t.len() >= 5 && !generic.contains(&t.to_ascii_lowercase().as_str()) {
            v.push((what.to_string(), t.to_string()));
        }
    };
    // DMI: serials, vendor, product, BIOS (what this user can read).
    for e in std::fs::read_dir("/sys/class/dmi/id")
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if ["modalias", "uevent"].contains(&name.as_str()) {
            continue;
        }
        if let Ok(t) = std::fs::read_to_string(e.path()) {
            push(&format!("DMI {name}"), &t);
        }
    }
    // Disk serials: /dev/disk/by-id's names end in them, and /sys/block.
    for e in std::fs::read_dir("/dev/disk/by-id")
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        let name = name.split("-part").next().unwrap_or("").to_string();
        if let Some(serial) = name.rsplit('_').next()
            && serial != name
        {
            push("a disk serial", serial);
        }
    }
    for e in std::fs::read_dir("/sys/block")
        .into_iter()
        .flatten()
        .flatten()
    {
        for f in ["device/serial", "device/wwid"] {
            if let Ok(t) = std::fs::read_to_string(e.path().join(f)) {
                push("a disk serial", &t);
            }
        }
    }
    // MAC addresses.
    for e in std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Ok(t) = std::fs::read_to_string(e.path().join("address"))
            && t.trim() != "00:00:00:00:00:00"
        {
            push("a MAC address", &t);
        }
    }
    // The CPU's serial and microcode revision.
    for l in std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
    {
        let (k, val) = l.split_once(':').unwrap_or(("", ""));
        let k = k.trim().to_ascii_lowercase();
        if k == "serial" || k == "microcode" {
            push(&format!("the CPU's {k}"), val);
        }
    }
    for (what, f) in [
        ("the boot ID", "/proc/sys/kernel/random/boot_id"),
        ("the machine ID", "/etc/machine-id"),
    ] {
        if let Ok(t) = std::fs::read_to_string(f) {
            push(what, &t);
        }
    }
    v.sort();
    v.dedup();
    v
}

/// The GPU driver's own identifiers (its UUIDs), shown only with `gpu`.
fn gpu_values() -> Vec<String> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc/driver/nvidia/gpus")
        .into_iter()
        .flatten()
        .flatten()
    {
        for l in std::fs::read_to_string(e.path().join("information"))
            .unwrap_or_default()
            .lines()
        {
            if let Some((k, val)) = l.split_once(':')
                && k.contains("UUID")
            {
                v.push(val.trim().to_string());
            }
        }
    }
    v
}

/// The device nodes in `/dev` every sandbox has.
const BASE_DEV: &[&str] = &[
    "null", "zero", "full", "random", "urandom", "tty", "fd", "stdin", "stdout", "stderr", "shm",
];

/// The model of what a group shows in `/dev` (its top-level names), kept
/// apart from cloak-code's own list.
fn group_shows(g: &str, name: &str) -> bool {
    let num = |p: &str| {
        name.strip_prefix(p)
            .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
    };
    match g {
        "gpu" => name.starts_with("nvidia") || name == "dri" || name == "kfd",
        "audio" => name == "snd",
        "camera" => num("video") || num("media"),
        "serial" => num("ttyUSB") || num("ttyACM"),
        "usb" => name == "bus",
        "kvm" => name == "kvm",
        _ => false,
    }
}

/// `sandbox_hides_hardware` and `sandbox_devices_only_when_allowed`: see
/// the module's notes.
async fn hardware(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    use cloak_code::sandbox::devices::{self, Allow};
    const HIDE: &str = "sandbox_hides_hardware";
    const DEV: &str = "sandbox_devices_only_when_allowed";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x4a2d_1e55);
    let groups = ["gpu", "audio", "camera", "serial", "usb", "display", "kvm"];
    let pick = |rng: &mut StdRng, p: f64| -> Vec<String> {
        groups
            .iter()
            .filter(|_| rng.random_bool(p))
            .map(|g| g.to_string())
            .collect()
    };
    // Yours, and the project's request (approved or not, in safe mode or
    // not).
    let mut mine = pick(&mut rng, 0.25);
    let real_dev: Vec<String> = std::fs::read_dir("/dev")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut sorted_dev = real_dev.clone();
    sorted_dev.sort();
    let explicit = sorted_dev
        .iter()
        .filter(|n| ["kvm", "nvidia0", "ttyS0", "loop0", "fuse", "nvidiactl"].contains(&n.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if !explicit.is_empty() && rng.random_bool(0.3) {
        mine.push(format!(
            "/dev/{}",
            explicit[rng.random_range(0..explicit.len())]
        ));
    }
    let project = pick(&mut rng, 0.4);
    let approved = rng.random_bool(0.5);
    let safe = rng.random_bool(0.2);
    let work = d.join("hw");
    std::fs::create_dir_all(work.join(".cloak")).unwrap();
    let work = work.canonicalize().unwrap();
    let mut settings = cloak_code::config::SandboxConfig {
        allow: mine.clone(),
        ..Default::default()
    };
    settings.project_allow = project.clone();
    let trust = cloak_code::slash::Trust::named(Some(&d.join("trust")), "trusted-devices");
    if approved && let Some(ask) = devices::ProjectAsk::new(&work, &project).unwrap() {
        ask.approve(&trust).map_err(|e| format!("{DEV}: {e}"))?;
    }
    // A project that changed its list since: asks again.
    let changed = approved && rng.random_bool(0.2) && project.len() < groups.len();
    if changed {
        let extra = groups
            .iter()
            .find(|g| !project.contains(&g.to_string()))
            .unwrap();
        settings.project_allow.push(extra.to_string());
    }
    let (list, _) = devices::session(&settings, &work, &trust, safe)
        .map_err(|e| format!("{DEV}: seed {seed}: {e}"))?;
    let mut want: Vec<String> = mine.clone();
    if approved && !safe && !changed {
        want.extend(project.iter().cloned());
    }
    want.sort();
    want.dedup();
    let mut got: Vec<String> = list.iter().map(Allow::name).collect();
    got.sort();
    if got != want {
        return fail(
            DEV,
            seed,
            format!(
                "yours {mine:?}, the project's {:?} (approved {approved}, changed {changed}, \
                 safe {safe}): the session allows {got:?}, not {want:?}",
                settings.project_allow
            ),
        );
    }
    let Some(h) = helper() else {
        trace.push(format!("hardware {got:?}: no helper built"));
        return Ok(());
    };
    let mut policy = Policy::new(&work, vec![], Net::None);
    policy.devices = list.clone();
    let sandbox = Sandbox::detect_with(policy, h);
    if *sandbox.level() != Level::Full {
        trace.push(format!("hardware {got:?}: no full sandbox here"));
        return Ok(());
    }
    let script = "echo DEV; ls -A /dev; echo SYS; ls -A /sys 2>/dev/null; echo REST; \
                  cat /sys/class/dmi/id/* 2>&1; ls /dev/disk/by-id 2>&1; \
                  cat /sys/block/*/device/serial /sys/class/net/*/address 2>&1; \
                  grep -iE '^(serial|microcode)' /proc/cpuinfo; \
                  cat /proc/sys/kernel/random/boot_id /etc/machine-id; \
                  cat /proc/driver/nvidia/gpus/*/information 2>&1; \
                  find /sys -maxdepth 4 2>/dev/null | head -400";
    let out = sandbox
        .command(script, &work, &[])
        .map_err(|e| format!("{DEV}: {e}"))?
        .output()
        .await
        .map_err(|e| format!("{DEV}: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let section = |from: &str, to: &str| -> Vec<String> {
        text.split(&format!("{from}\n"))
            .nth(1)
            .unwrap_or("")
            .split(&format!("{to}\n"))
            .next()
            .unwrap_or("")
            .lines()
            .map(str::to_string)
            .collect()
    };
    // Devices: exactly the base ones and the allowed groups' that exist.
    let shown = section("DEV", "SYS");
    let gpu = got.iter().any(|g| g == "gpu");
    for n in &shown {
        if BASE_DEV.contains(&n.as_str()) {
            continue;
        }
        let ok = got.iter().any(|a| {
            group_shows(a, n)
                || a.strip_prefix("/dev/")
                    .is_some_and(|p| p.split('/').next() == Some(n))
        });
        if !ok {
            return fail(
                DEV,
                seed,
                format!("/dev/{n} shows, allowed {got:?}:\n{text}"),
            );
        }
    }
    for n in &real_dev {
        let expected = got.iter().any(|a| {
            (group_shows(a, n) && !(a == "usb")) || a.strip_prefix("/dev/") == Some(n.as_str())
        });
        if expected && !shown.contains(n) {
            return fail(
                DEV,
                seed,
                format!("/dev/{n} is allowed ({got:?}) but missing:\n{text}"),
            );
        }
    }
    let sys = section("SYS", "REST");
    if !gpu && !sys.is_empty() {
        return fail(DEV, seed, format!("/sys shows without gpu: {sys:?}"));
    }
    for bad in ["block", "firmware", "power", "kernel", "fs", "hypervisor"] {
        if sys.iter().any(|s| s == bad) {
            return fail(DEV, seed, format!("/sys/{bad} shows: {sys:?}"));
        }
    }
    // Hardware: none of this machine's serials, IDs or addresses.
    for (what, value) in hardware_values() {
        if text.contains(&value) {
            return fail(
                HIDE,
                seed,
                format!("{what} ({value}) shows, allowed {got:?}:\n{text}"),
            );
        }
    }
    if !gpu {
        for u in gpu_values() {
            if text.contains(&u) {
                return fail(
                    HIDE,
                    seed,
                    format!("the GPU's UUID shows without gpu:\n{text}"),
                );
            }
        }
    }
    trace.push(format!(
        "hardware allowed {got:?}: {} devices shown, /sys {}",
        shown.len(),
        if sys.is_empty() {
            "hidden"
        } else {
            "partly shown"
        }
    ));
    Ok(())
}
