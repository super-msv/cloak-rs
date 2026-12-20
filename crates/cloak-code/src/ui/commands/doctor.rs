//! `/doctor`: what's working and what isn't, each with the fix. It looks
//! only at this machine: the settings files, the providers (local servers
//! probed on loopback, keys in the vault, the claude CLI on PATH), what
//! the sandbox can use here, whether a route is set up for the cloud, the
//! kill switch, and the terminal. Nothing goes on the network, unless you
//! ask with `/doctor net`: then the route is started for real.
//!
//! When the route can't work, it says the way out (memory: stuck-user
//! recovery): set the VPN up, use a model on this machine, or connect
//! directly as an explicit choice.

use std::io::IsTerminal;
use std::time::Duration;

use cloak_vpn::Notice;

use super::view::{Mark, Report};
use super::{Command, Cx, Flow};
use crate::net::CloudPlan;
use crate::sandbox::Level;
use crate::setup::App;
use crate::ui::models::{self, State};
use crate::ui::state::width;
use crate::ui::text::St;
use crate::ui::theme::Palette;

/// `/doctor`.
pub const DOCTOR: Command = Command {
    name: "doctor",
    aliases: &[],
    help: "check settings, providers, sandbox, route, kill switch",
    args: Some(|_| {
        vec![(
            "net".into(),
            "also start the route for real (goes on the network)".into(),
        )]
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

/// One provider, as found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// Its name.
    pub name: String,
    /// It's the one in use.
    pub current: bool,
    /// Ready, or what it needs.
    pub state: State,
    /// It's in the cloud (needs the route).
    pub cloud: bool,
    /// Its program's version (the claude CLI).
    pub version: Option<String>,
}

/// What the sandbox can use here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxFacts {
    /// The level in force.
    pub level: Level,
    /// The operating system.
    pub os: String,
    /// Why user namespaces can't be used, if the kernel says.
    pub userns_off: Option<String>,
    /// Landlock's version (0: none).
    pub landlock: i64,
    /// Seccomp filters are there (Linux; none: can't tell).
    pub seccomp: Option<bool>,
    /// The devices commands may use (`gpu`, `/dev/ttyUSB0`...).
    pub devices: Vec<String>,
}

/// The terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Term {
    /// `TERM`.
    pub term: String,
    /// The colours shown: "24-bit", "256", "none".
    pub colors: String,
    /// `NO_COLOR` is set.
    pub no_color: bool,
    /// Columns and rows.
    pub size: (usize, usize),
    /// Output is a terminal.
    pub tty: bool,
}

/// Everything `/doctor` looks at, gathered first (tests make them up).
#[derive(Clone, Debug)]
pub struct Inputs {
    /// How the program is run (`cloak-code`, `cloak code`).
    pub program: String,
    /// The settings files read again: warnings, or what's wrong.
    pub config: Result<Vec<String>, String>,
    /// The providers.
    pub providers: Vec<Provider>,
    /// The sandbox.
    pub sandbox: SandboxFacts,
    /// The way cloud connections would go, or why they can't.
    pub plan: Result<CloudPlan, String>,
    /// This build has Tor.
    pub tor_built_in: bool,
    /// `/doctor net`: the route started (or why not).
    pub route_test: Option<Result<(), String>>,
    /// The kill switch (none: off, or can't tell).
    pub kill_switch: Option<Notice>,
    /// The terminal.
    pub term: Term,
    /// Empty placeholder folders in the project that no session holds
    /// ([`crate::leftovers::stray_placeholders`]).
    pub strays: Vec<String>,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Which part.
    pub area: &'static str,
    /// How it went.
    pub mark: Mark,
    /// What was found.
    pub text: String,
    /// What to do.
    pub fix: Option<String>,
}

fn check(area: &'static str, mark: Mark, text: impl Into<String>, fix: Option<String>) -> Check {
    Check {
        area,
        mark,
        text: text.into(),
        fix,
    }
}

/// The ways out when cloud traffic can't go through a route: set it up,
/// use a model on this machine, or go direct as a choice.
pub fn stuck_fix(program: &str, tor_built_in: bool) -> String {
    let mut v = vec![
        "set up the VPN: `cloak setup` (or start it: `sudo cloak up`)".to_string(),
        "use a model on this machine, nothing leaves it: `/model ollama`".into(),
    ];
    if tor_built_in {
        v.push(format!("go over Tor: `{program} --tor`"));
    }
    v.push(format!(
        "connect directly, in the clear (the provider sees your IP): `{program} --direct` or \
         CLOAK_CODE_DIRECT=1"
    ));
    v.push("all of it, offline: `cloak help kill-switch`".into());
    v.join("; or ")
}

/// The findings, in order.
pub fn checks(i: &Inputs) -> Vec<Check> {
    let mut v = Vec::new();
    let p = i.program.as_str();

    // Settings.
    match &i.config {
        Ok(w) if w.is_empty() => v.push(check("settings", Mark::Ok, "code.toml reads fine", None)),
        Ok(w) => {
            for x in w {
                v.push(check("settings", Mark::Warn, x.clone(), None));
            }
        }
        Err(e) => v.push(check(
            "settings",
            Mark::Fail,
            e.clone(),
            Some(format!(
                "correct the file (`{p} config-example` shows every setting); until then new \
                 sessions won't start"
            )),
        )),
    }

    // Providers.
    let needs_route = i.providers.iter().any(|x| x.current && x.cloud);
    for x in &i.providers {
        let name = if x.current {
            format!("{} (in use)", x.name)
        } else {
            x.name.clone()
        };
        let mut text = format!("{name}: {}", x.state.text());
        if let Some(ver) = &x.version {
            text.push_str(&format!(" · {ver}"));
        }
        let mark = match (&x.state, x.current) {
            (State::Ready(_), _) => Mark::Ok,
            (State::Needs(_), true) => Mark::Fail,
            (State::Needs(_), false) => Mark::Info,
        };
        v.push(check("providers", mark, text, None));
    }

    // Sandbox.
    let s = &i.sandbox;
    match &s.level {
        Level::Full => v.push(check(
            "sandbox",
            Mark::Ok,
            "full: user namespaces, Landlock and seccomp",
            None,
        )),
        Level::Restricted(why) => v.push(check(
            "sandbox",
            Mark::Warn,
            format!("restricted, no user namespaces ({why}): commands can read your files"),
            Some(crate::sandbox::userns_fix(why)),
        )),
        Level::MacProfile => v.push(check("sandbox", Mark::Ok, "macOS sandbox profile", None)),
        Level::Job => v.push(check(
            "sandbox",
            Mark::Warn,
            "Windows job object only: no file or network isolation",
            Some("run cloak-code in WSL 2 for the full Linux sandbox".into()),
        )),
        Level::Off(why) => v.push(check(
            "sandbox",
            Mark::Fail,
            format!("off ({why}): commands run with all your rights"),
            Some(if why.contains("--no-sandbox") {
                "start without --no-sandbox".into()
            } else if why.contains("code.toml") {
                "set `enabled = true` under [sandbox] in code.toml".into()
            } else {
                "allow unprivileged user namespaces, or use a kernel with Landlock".into()
            }),
        )),
    }
    // Devices and hardware details: hidden only where the sandbox can.
    let devices = if s.devices.is_empty() {
        "none".to_string()
    } else {
        s.devices.join(", ")
    };
    match crate::sandbox::devices_note_at(&s.level) {
        None => v.push(check(
            "sandbox",
            if s.devices.is_empty() {
                Mark::Ok
            } else {
                Mark::Info
            },
            format!(
                "devices: {devices} allowed; hardware serials, MAC addresses and the machine \
                 and boot IDs hidden{}",
                if s.devices.iter().any(|d| d == "gpu") {
                    " (the GPU's own identifiers show: gpu is allowed)"
                } else {
                    ""
                }
            ),
            None,
        )),
        Some(note) => v.push(check(
            "sandbox",
            Mark::Warn,
            format!("devices: {devices} allowed, but {note}"),
            match &s.level {
                Level::Restricted(why) => Some(crate::sandbox::userns_fix(why)),
                Level::Job => Some("run cloak-code in WSL 2 for the full Linux sandbox".into()),
                _ => None,
            },
        )),
    }
    if s.os == "linux" {
        match &s.userns_off {
            None => v.push(check("sandbox", Mark::Ok, "user namespaces allowed", None)),
            Some(why) => v.push(check(
                "sandbox",
                Mark::Warn,
                why.clone(),
                Some(crate::sandbox::userns_fix(why)),
            )),
        }
        v.push(match s.landlock {
            0 => check(
                "sandbox",
                Mark::Warn,
                "no Landlock in this kernel",
                Some("a Linux kernel 5.13 or newer, with Landlock on (lsm=landlock,...)".into()),
            ),
            n if n < 4 => check(
                "sandbox",
                Mark::Info,
                format!("Landlock {n} (4+ limits TCP without namespaces)"),
                None,
            ),
            n => check("sandbox", Mark::Ok, format!("Landlock {n}"), None),
        });
        match s.seccomp {
            Some(true) => v.push(check("sandbox", Mark::Ok, "seccomp filters", None)),
            Some(false) => v.push(check(
                "sandbox",
                Mark::Warn,
                "no seccomp in this kernel",
                Some("a kernel built with CONFIG_SECCOMP_FILTER".into()),
            )),
            None => {}
        }
    }

    // What commands and the browser show of you.
    let persona = crate::sandbox::presented();
    if matches!(s.level, Level::Full) {
        v.push(check(
            "identity",
            Mark::Ok,
            format!("commands and the browser show {}", persona.describe()),
            None,
        ));
    } else {
        v.push(check(
            "identity",
            Mark::Info,
            format!(
                "commands and the browser show {}, but only in TZ, LANG and USER: without the \
                 full sandbox, /etc/localtime, /etc/passwd, the host name and your home folder's \
                 path are this machine's (a cloud model gets them redacted)",
                persona.describe()
            ),
            None,
        ));
    }

    // The project: empty placeholder folders older versions may have left.
    if !i.strays.is_empty() {
        let names = i.strays.join(" ");
        v.push(check(
            "project",
            Mark::Info,
            format!(
                "empty folders an older cloak-code may have left here (its sandbox made them \
                 to hold protected folders read-only, and a session that was killed didn't \
                 take them away): {}",
                i.strays.join(", ")
            ),
            Some(format!(
                "if you didn't make them, remove them in the project's folder: `rmdir {names}` \
                 (rmdir only removes empty folders; nothing is removed for you)"
            )),
        ));
    }

    // Route.
    let fix = Some(stuck_fix(p, i.tor_built_in));
    match &i.plan {
        Ok(CloudPlan::Vpn(c)) => v.push(check(
            "route",
            Mark::Ok,
            if c.is_empty() {
                "the VPN is set up for cloud traffic".to_string()
            } else {
                format!("the VPN is set up for cloud traffic ({})", c.join(", "))
            },
            None,
        )),
        Ok(CloudPlan::Tor) => v.push(check(
            "route",
            Mark::Ok,
            "cloud traffic goes over Tor",
            None,
        )),
        Ok(CloudPlan::Direct) => v.push(check(
            "route",
            Mark::Warn,
            "cloud traffic goes DIRECT, in the clear: providers see your IP address",
            Some(
                "drop --direct (and CLOAK_CODE_DIRECT, `direct = true` in code.toml) to go \
                 through the VPN or Tor"
                    .into(),
            ),
        )),
        Err(e) => v.push(check(
            "route",
            if needs_route { Mark::Fail } else { Mark::Warn },
            format!("no route for cloud traffic: {e}"),
            fix.clone(),
        )),
    }
    if !needs_route && i.plan.is_ok() {
        v.push(check(
            "route",
            Mark::Info,
            "the model in use is on this machine or your network: it needs no route",
            None,
        ));
    }
    match &i.route_test {
        None => v.push(check(
            "route",
            Mark::Info,
            "not tried (`/doctor net` starts it for real)",
            None,
        )),
        Some(Ok(())) => v.push(check("route", Mark::Ok, "started: it works", None)),
        Some(Err(e)) => v.push(check(
            "route",
            Mark::Fail,
            format!("couldn't start it: {e}"),
            fix.clone(),
        )),
    }

    // Kill switch.
    match &i.kill_switch {
        None => v.push(check("kill switch", Mark::Info, "off", None)),
        Some(n) if !n.blocking() => v.push(check(
            "kill switch",
            Mark::Ok,
            "on, and the VPN is up",
            None,
        )),
        Some(n) => {
            let lines = n.lines();
            let head = lines.iter().take(2).cloned().collect::<Vec<_>>().join(" ");
            let rest = lines
                .iter()
                .skip(2)
                .map(|l| l.trim().to_string())
                .collect::<Vec<_>>()
                .join("; ");
            v.push(check("kill switch", Mark::Fail, head, Some(rest)));
        }
    }

    // Terminal.
    let t = &i.term;
    let mut what = format!(
        "{} · {} colours · {}×{}",
        if t.term.is_empty() {
            "no TERM"
        } else {
            &t.term
        },
        t.colors,
        t.size.0,
        t.size.1
    );
    if t.no_color {
        what.push_str(" · NO_COLOR");
    }
    if t.term == "dumb" || !t.tty {
        v.push(check(
            "terminal",
            Mark::Info,
            format!("{what}: plain lines, no prompt editor"),
            None,
        ));
    } else if t.size.0 < 60 {
        v.push(check(
            "terminal",
            Mark::Warn,
            format!("{what}: narrow, parts of the status line are left out"),
            Some("a window at least 80 columns wide".into()),
        ));
    } else {
        v.push(check("terminal", Mark::Ok, what, None));
    }
    v
}

/// The view, `w` columns wide.
pub fn render(checks: &[Check], w: usize, pal: &Palette) -> Vec<String> {
    let mut r = Report::new(pal, w, 10);
    let fails = checks.iter().filter(|c| c.mark == Mark::Fail).count();
    let warns = checks.iter().filter(|c| c.mark == Mark::Warn).count();
    let mut area = "";
    for c in checks {
        if c.area != area {
            area = c.area;
            r.heading(&capitalized(area));
        }
        r.check(c.mark, &c.text, c.fix.as_deref());
    }
    r.gap();
    let (st, t) = match (fails, warns) {
        (0, 0) => (St::fg(pal.ok()), "All good.".to_string()),
        (0, n) => (
            St::fg(pal.warn()),
            format!(
                "{n} warning{}: see the → lines.",
                if n == 1 { "" } else { "s" }
            ),
        ),
        (n, _) => (
            St::fg(pal.block()),
            format!(
                "{n} problem{}: the → lines say how to fix {}.",
                if n == 1 { "" } else { "s" },
                if n == 1 { "it" } else { "them" }
            ),
        ),
    };
    r.para(&t, st, 0);
    r.done()
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// A CLI agent's version (`claude --version`, `codex --version`; a few
/// seconds at most). It gets none of your environment: only `PATH`, an
/// empty home of its own, the persona's language, time zone and name, and
/// a proxy that answers nothing, so anything it tries to reach (an update
/// check) fails instead of going out directly.
async fn claude_version(exe: &std::path::Path) -> Option<String> {
    let home =
        std::env::temp_dir().join(format!("cloak-code-version-{:016x}", rand::random::<u64>()));
    crate::external::private_dir(&home).ok()?;
    let persona = crate::sandbox::presented();
    let mut cmd = tokio::process::Command::new(exe);
    cmd.arg("--version")
        .env_clear()
        .env("HOME", &home)
        .env("USER", &persona.user)
        .env("LOGNAME", &persona.user)
        .env("TZ", &persona.timezone)
        .env("LANG", persona.lang())
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    // Port 9 (discard) on this machine: nothing there answers.
    for k in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
    ] {
        cmd.env(k, "http://127.0.0.1:9");
    }
    for k in [
        "DISABLE_AUTOUPDATER",
        "DISABLE_TELEMETRY",
        "NO_UPDATE_NOTIFIER",
    ] {
        cmd.env(k, "1");
    }
    if cfg!(windows) {
        for k in [
            "SystemRoot",
            "SystemDrive",
            "windir",
            "ComSpec",
            "PATHEXT",
            "TEMP",
            "TMP",
        ] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        cmd.env("USERPROFILE", &home);
    }
    let out = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await;
    let _ = std::fs::remove_dir_all(&home);
    let out = out.ok()?.ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    let line = s.lines().next()?.trim();
    // A version: short, starting with a digit or a letter, with a digit in it.
    let looks = line.len() <= 80
        && line.starts_with(|c: char| c.is_ascii_alphanumeric())
        && line.contains(|c: char| c.is_ascii_digit());
    looks.then(|| crate::tools::one_line(line, 40))
}

fn sandbox_facts(app: &App) -> SandboxFacts {
    #[cfg(target_os = "linux")]
    let (userns_off, seccomp) = (
        crate::sandbox::linux::userns_reason(),
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .map(|s| s.lines().any(|l| l.starts_with("Seccomp:"))),
    );
    #[cfg(not(target_os = "linux"))]
    let (userns_off, seccomp) = (None, None);
    SandboxFacts {
        level: app.sandbox.level().clone(),
        os: std::env::consts::OS.into(),
        userns_off,
        landlock: crate::sandbox::landlock_abi(),
        seccomp,
        devices: app
            .sandbox
            .allowed()
            .iter()
            .map(crate::sandbox::devices::Allow::name)
            .collect(),
    }
}

/// Gathers the inputs: on this machine only, unless `net`.
pub async fn gather(app: &App, pal: &Palette, net: bool) -> Inputs {
    let program = models::program(&app.options.self_prefix).to_string();
    let config = crate::config::load(&app.options.cwd).map(|(_, w)| w);
    let mut providers = Vec::new();
    for name in app.config.provider_names() {
        let Some(p) = app.config.provider(&name) else {
            continue;
        };
        let current = name == app.provider;
        // Built-in cloud providers you haven't set up are left out.
        let state = models::state(&name, &p, &app.secrets, &program).await;
        let kind = p.kind.unwrap_or(crate::config::Kind::OpenaiCompatible);
        let local = models::loopback(p.base_url.as_deref().unwrap_or("")).is_some() || p.local;
        if !current && !state.ready() && !local && !app.config.providers.contains_key(&name) {
            continue;
        }
        let version = match crate::cli_backend::spec(kind) {
            Some(s) if state.ready() => match crate::cli_backend::find(s, p.path.as_deref()) {
                Ok(exe) => claude_version(&exe).await,
                Err(_) => None,
            },
            _ => None,
        };
        providers.push(Provider {
            name,
            current,
            state,
            cloud: !local,
            version,
        });
    }
    if app.provider == "fake" {
        providers.insert(
            0,
            Provider {
                name: "fake".into(),
                current: true,
                state: State::Ready("scripted, on this computer".into()),
                cloud: false,
                version: None,
            },
        );
    }
    let route_test = if net {
        Some(app.network.connector().await.map(|_| ()))
    } else {
        None
    };
    // It asks the VPN's daemon briefly, on its own runtime: off this one.
    let kill_switch = tokio::task::spawn_blocking(cloak_vpn::kill_switch_notice)
        .await
        .ok()
        .flatten();
    let (cols, rows) = crate::ui::term::size();
    Inputs {
        program,
        config,
        providers,
        sandbox: sandbox_facts(app),
        plan: app.network.plan(),
        tor_built_in: cfg!(feature = "tor"),
        route_test,
        kill_switch,
        term: Term {
            term: std::env::var("TERM").unwrap_or_default(),
            colors: match pal.colors {
                cloak_reqwest::style::Colors::True => "24-bit",
                cloak_reqwest::style::Colors::Palette => "256",
                cloak_reqwest::style::Colors::None => "no",
            }
            .into(),
            no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            size: (cols, rows),
            tty: std::io::stdout().is_terminal(),
        },
        strays: crate::leftovers::stray_placeholders(&app.root),
    }
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let net = args.iter().any(|a| matches!(a.as_str(), "net" | "--net"));
    let pal = ui.pal;
    let label = if net {
        "Checking (and starting the route)…"
    } else {
        "Checking…"
    };
    let inputs = ui.while_busy(label, gather(app, &pal, net)).await;
    ui.say(render(&checks(&inputs), width().saturating_sub(2), &pal));
    Flow::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;

    fn healthy() -> Inputs {
        Inputs {
            program: "cloak-code".into(),
            config: Ok(Vec::new()),
            providers: vec![
                Provider {
                    name: "anthropic".into(),
                    current: true,
                    state: State::Ready("key saved".into()),
                    cloud: true,
                    version: None,
                },
                Provider {
                    name: "ollama".into(),
                    current: false,
                    state: State::Needs(
                        "not running on this computer (nothing at 127.0.0.1:11434)".into(),
                    ),
                    cloud: false,
                    version: None,
                },
                Provider {
                    name: "claude-cli".into(),
                    current: false,
                    state: State::Ready("your claude CLI and subscription".into()),
                    cloud: true,
                    version: Some("2.3.1 (Claude Code)".into()),
                },
            ],
            sandbox: SandboxFacts {
                level: Level::Full,
                os: "linux".into(),
                userns_off: None,
                landlock: 6,
                seccomp: Some(true),
                devices: Vec::new(),
            },
            plan: Ok(CloudPlan::Vpn(vec!["ch".into()])),
            tor_built_in: true,
            route_test: None,
            kill_switch: None,
            term: Term {
                term: "xterm-256color".into(),
                colors: "24-bit".into(),
                no_color: false,
                size: (100, 40),
                tty: true,
            },
            strays: Vec::new(),
        }
    }

    /// Empty placeholder folders an older version left: listed, with how
    /// to remove them, and nothing more (no warning: they're harmless).
    #[test]
    fn stray_placeholders_are_listed_not_removed() {
        let pal = Palette::new(Colors::None, false);
        let mut i = healthy();
        i.strays = vec![".idea".into(), ".git/hooks".into()];
        let c = checks(&i);
        let p: Vec<&Check> = c.iter().filter(|c| c.area == "project").collect();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].mark, Mark::Info);
        assert!(p[0].text.contains(".idea, .git/hooks"), "{}", p[0].text);
        let fix = p[0].fix.as_deref().unwrap();
        assert!(fix.contains("`rmdir .idea .git/hooks`"), "{fix}");
        let t = plain(&render(&c, 80, &pal));
        assert!(t.contains("All good."), "{t}");
        // None: no line at all.
        assert!(!checks(&healthy()).iter().any(|c| c.area == "project"));
    }

    #[test]
    fn snapshot_healthy() {
        let pal = Palette::new(Colors::None, false);
        let rows = render(&checks(&healthy()), 80, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 80));
        assert_eq!(
            plain(&rows),
            "Settings
✓ code.toml reads fine

Providers
✓ anthropic (in use): key saved
· ollama: not running on this computer (nothing at 127.0.0.1:11434)
✓ claude-cli: your claude CLI and subscription · 2.3.1 (Claude Code)

Sandbox
✓ full: user namespaces, Landlock and seccomp
✓ devices: none allowed; hardware serials, MAC addresses and the machine and
  boot IDs hidden
✓ user namespaces allowed
✓ Landlock 6
✓ seccomp filters

Identity
✓ commands and the browser show time zone UTC, language en-US (C.UTF-8), user
  user, host sandbox

Route
✓ the VPN is set up for cloud traffic (ch)
· not tried (`/doctor net` starts it for real)

Kill switch
· off

Terminal
✓ xterm-256color · 24-bit colours · 100×40

All good."
        );
    }

    #[test]
    fn route_down_says_how_to_get_unstuck() {
        let pal = Palette::new(Colors::None, false);
        let mut i = healthy();
        i.plan = Err("no VPN is set up (`cloak setup`) and this build can't use Tor".into());
        i.route_test = Some(Err("couldn't start the VPN".into()));
        let c = checks(&i);
        let route: Vec<&Check> = c.iter().filter(|c| c.area == "route").collect();
        assert_eq!(route[0].mark, Mark::Fail);
        let fix = route[0].fix.as_deref().unwrap();
        assert!(fix.contains("cloak setup"), "{fix}");
        assert!(fix.contains("/model ollama"));
        assert!(fix.contains("--direct"));
        assert!(fix.contains("cloak help kill-switch"));
        assert_eq!(route[1].mark, Mark::Fail);
        let t = plain(&render(&c, 80, &pal));
        assert!(t.contains("2 problems"), "{t}");
        // A local model needs no route: only a warning then.
        i.providers[0].cloud = false;
        let c = checks(&i);
        assert_eq!(
            c.iter().find(|c| c.area == "route").unwrap().mark,
            Mark::Warn
        );
    }

    #[test]
    fn kill_switch_and_weak_things() {
        let pal = Palette::new(Colors::None, false);
        let mut i = healthy();
        i.kill_switch = Some(Notice::Held);
        i.plan = Ok(CloudPlan::Direct);
        i.sandbox.level = Level::Restricted(
            "unprivileged user namespaces are turned off: kernel.unprivileged_userns_clone=0"
                .into(),
        );
        i.sandbox.userns_off = Some(
            "unprivileged user namespaces are turned off: kernel.unprivileged_userns_clone=0"
                .into(),
        );
        i.config = Err("code.toml: unknown field `providr`".into());
        i.term.size = (50, 20);
        let c = checks(&i);
        let ks = c.iter().find(|c| c.area == "kill switch").unwrap();
        assert_eq!(ks.mark, Mark::Fail);
        assert!(ks.text.contains("nothing can reach"), "{}", ks.text);
        assert!(ks.fix.as_deref().unwrap().contains("Start the VPN"));
        let direct = c.iter().find(|c| c.area == "route").unwrap();
        assert_eq!(direct.mark, Mark::Warn);
        assert!(direct.text.contains("DIRECT"));
        assert!(
            c.iter()
                .any(|c| c.fix.as_deref() == Some("sudo sysctl kernel.unprivileged_userns_clone=1"))
        );
        assert_eq!(c[0].mark, Mark::Fail);
        let rows = render(&c, 50, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 50));
        // A dumb terminal is fine, just plain.
        i.term.term = "dumb".into();
        let c = checks(&i);
        assert_eq!(c.last().unwrap().mark, Mark::Info);
    }
}
