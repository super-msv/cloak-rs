//! Computer use: the `computer` tool, over a sandboxed desktop by
//! default, your own only when you allow it ([`cloak_computer`] does the
//! driving).
//!
//! - **`sandbox`** (Linux): a virtual X display of its own (Xvfb, or
//!   Xephyr), a browser on it, everything on it run in cloak code's full
//!   sandbox: none of your files, its network only through a proxy of its
//!   own that goes by the session's egress policy, over the VPN or Tor
//!   (logged as `computer`). Without Xvfb it says how to install it.
//! - **`browser`**: no display server needed: the session's private
//!   headless browser ([`crate::browser`]), its pages shown and driven
//!   through the DevTools protocol. Pages open with `browser_navigate`.
//! - **`desktop`**: your own screen (X11, or Wayland through the desktop
//!   portal). The first use each session asks you (every screenshot goes
//!   to the model's provider), unless `[computer] real_desktop = "allow"`
//!   (for runs you set up to go unattended), or `"never"`.
//!
//! What the screen shows is untrusted: it marks the session (risky
//! actions then ask), and text typed into the sandbox goes through the
//! exfiltration guard like any request leaving it. Models with a
//! computer tool of their own get it (Anthropic's, OpenAI's computer-use
//! model); every other model gets a `computer` function tool with the
//! same actions.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cloak_computer::{Action, Computer, Control, Format, Kind as ScreenKind, Options, Screen};
use serde_json::Value;

use crate::model::{Block, Message, ToolSpec};
use crate::net::Network;
use crate::permissions::Kind;
use crate::proxy;
use crate::tools::{Context, Output, Tool};

pub mod browser;
#[cfg(target_os = "linux")]
pub mod desktop;
#[cfg(target_os = "linux")]
pub mod mcp;

/// The tool's name.
pub const TOOL: &str = "computer";

/// Where the computer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A virtual desktop of its own, sandboxed (Linux).
    Sandbox,
    /// The private headless browser only.
    Browser,
    /// Your own desktop.
    Desktop,
}

impl Mode {
    /// By name: `sandbox`, `browser`, `desktop`.
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sandbox" | "on" | "true" => Some(Mode::Sandbox),
            "browser" => Some(Mode::Browser),
            "desktop" | "real" => Some(Mode::Desktop),
            _ => None,
        }
    }

    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Sandbox => "sandbox",
            Mode::Browser => "browser",
            Mode::Desktop => "desktop",
        }
    }
}

/// What the real desktop takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RealDesktop {
    /// The first use each session asks (every time, until you say yes).
    #[default]
    Ask,
    /// No question (for runs you set up to go unattended).
    Allow,
    /// Never.
    Never,
}

impl RealDesktop {
    /// By name: `ask`, `allow`, `never`.
    pub fn parse(s: &str) -> Option<RealDesktop> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ask" => Some(RealDesktop::Ask),
            "allow" => Some(RealDesktop::Allow),
            "never" | "off" => Some(RealDesktop::Never),
            _ => None,
        }
    }
}

/// `[computer]`, checked.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Where.
    pub mode: Mode,
    /// The display size the model is shown.
    pub size: (u32, u32),
    /// `xvfb` or `xephyr` (unset: whichever is installed, Xvfb first).
    pub server: Option<String>,
    /// Your own desktop's monitor, by name (`DP-1`), on Hyprland, Sway
    /// and the like (None: the biggest).
    pub monitor: Option<String>,
    /// What the sandboxed desktop starts: `browser` (a Chrome or Chromium
    /// of yours, with a throwaway profile), or commands.
    pub apps: Vec<String>,
    /// What your own desktop takes.
    pub real_desktop: RealDesktop,
    /// Use a provider's own computer tool where it has one.
    pub native: bool,
    /// Screenshots as JPEG of this quality (unset: PNG).
    pub jpeg: Option<u8>,
    /// How many of the latest screenshots the model is sent again (older
    /// ones are left out, to save the context).
    pub keep_screenshots: usize,
    /// Offer a live view (cloak's desktop app: watch, pause, take over).
    pub live_view: bool,
    /// The browser (unset: `[browser] path`, `CLOAK_CODE_BROWSER`, else
    /// the first found).
    pub browser: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            mode: Mode::Sandbox,
            size: cloak_computer::frame::DEFAULT_SIZE,
            server: None,
            monitor: None,
            apps: vec!["browser".into()],
            real_desktop: RealDesktop::Ask,
            native: true,
            jpeg: None,
            keep_screenshots: 3,
            live_view: true,
            browser: None,
        }
    }
}

/// What the real desktop's question says.
pub const REAL_ASK: &str = "lets the model see and control your own screen: every screenshot \
     (whatever is on it: messages, documents, passwords shown) goes to the model's provider, \
     and it can type and click anywhere. Once you say yes it holds for this session \
     ([computer] real_desktop = \"allow\" skips this question)";

/// A running computer.
struct Running {
    computer: Arc<Computer>,
    browser: Option<Arc<browser::BrowserScreen>>,
    #[cfg(target_os = "linux")]
    _desktop: Option<desktop::Desktop>,
    #[cfg(unix)]
    _live: Option<cloak_computer::live::Live>,
}

/// The session's computer: started when first used.
pub struct Computers {
    settings: Mutex<Settings>,
    network: Arc<Network>,
    egress: Arc<dyn proxy::Egress>,
    runtime: PathBuf,
    browser: Option<Arc<crate::browser::Browser>>,
    running: tokio::sync::Mutex<Option<Running>>,
    granted: AtomicBool,
    off: AtomicBool,
    control: Mutex<Option<Arc<Control>>>,
}

impl Computers {
    /// The session's: `egress` decides the sandboxed desktop's
    /// connections; `browser` is the private browser (for `browser`
    /// mode).
    pub fn new(
        settings: Settings,
        network: Arc<Network>,
        egress: Arc<dyn proxy::Egress>,
        runtime: PathBuf,
        browser: Option<Arc<crate::browser::Browser>>,
    ) -> Arc<Computers> {
        Arc::new(Computers {
            settings: Mutex::new(settings),
            network,
            egress,
            runtime,
            browser,
            running: tokio::sync::Mutex::default(),
            granted: AtomicBool::new(false),
            off: AtomicBool::new(false),
            control: Mutex::default(),
        })
    }

    /// Over a screen already there (tests).
    pub fn with_screen(
        settings: Settings,
        network: Arc<Network>,
        screen: Arc<dyn Screen>,
    ) -> Arc<Computers> {
        let c = Computers::new(
            settings.clone(),
            network,
            Arc::new(proxy::AuditLog::default()),
            std::env::temp_dir(),
            None,
        );
        let computer = Arc::new(Computer::new(screen, options(&settings)));
        *c.control.lock().unwrap() = Some(computer.control().clone());
        *c.running.try_lock().expect("new") = Some(Running {
            computer,
            browser: None,
            #[cfg(target_os = "linux")]
            _desktop: None,
            #[cfg(unix)]
            _live: None,
        });
        c
    }

    /// The settings now.
    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    /// The mode now.
    pub fn mode(&self) -> Mode {
        self.settings.lock().unwrap().mode
    }

    /// Whether the user allowed their own desktop this session.
    pub fn granted(&self) -> bool {
        self.granted.load(Ordering::Relaxed)
    }

    /// Pause, resume and the live picture, once it runs.
    pub fn control(&self) -> Option<Arc<Control>> {
        self.control.lock().unwrap().clone()
    }

    /// Whether `/computer off` turned it off.
    pub fn is_off(&self) -> bool {
        self.off.load(Ordering::Relaxed)
    }

    /// Turns it off (it stops) or on again.
    pub async fn set_off(&self, off: bool) {
        if off {
            self.stop().await;
            self.granted.store(false, Ordering::Relaxed);
        }
        self.off.store(off, Ordering::Relaxed);
    }

    /// Whether `mode` can be switched to here (browser mode needs the
    /// private browser, set up at the start).
    pub fn can_switch(&self, mode: Mode) -> Result<(), String> {
        if mode == Mode::Browser && self.browser.is_none() {
            return Err(
                "the browser-only computer needs the private browser, set up at the \
                 start: start with --computer browser (or [browser] enabled = true)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Switches to `mode` (what ran stops).
    pub async fn switch(&self, mode: Mode) {
        self.stop().await;
        self.settings.lock().unwrap().mode = mode;
        if mode != Mode::Desktop {
            self.granted.store(false, Ordering::Relaxed);
        }
    }

    /// Stops it (the desktop and its apps, the live view). Whether it
    /// ran.
    pub async fn stop(&self) -> bool {
        *self.control.lock().unwrap() = None;
        self.running.lock().await.take().is_some()
    }

    /// One line on it, for `/computer`.
    pub async fn status(&self) -> String {
        let s = self.settings();
        if self.is_off() {
            return format!(
                "computer: off for this session (/computer on turns it on: {})",
                s.mode.name()
            );
        }
        let running = self.running.lock().await;
        let what = match s.mode {
            Mode::Sandbox => "a sandboxed virtual desktop",
            Mode::Browser => "the private headless browser",
            Mode::Desktop => "your own desktop",
        };
        let state = match running.as_ref() {
            Some(r) => {
                let paused = if r.computer.control().is_paused() {
                    ", paused"
                } else {
                    ""
                };
                format!("running: {}{paused}", r.computer.screen().label())
            }
            None => "not started (it starts when the model first uses it)".into(),
        };
        let mut line = format!(
            "computer: {} ({what}), {}×{} for the model; {state}",
            s.mode.name(),
            s.size.0,
            s.size.1
        );
        if s.mode == Mode::Desktop {
            line.push_str(match (s.real_desktop, self.granted()) {
                (RealDesktop::Never, _) => "; your desktop is off (real_desktop = \"never\")",
                (RealDesktop::Allow, _) => "; allowed without asking (real_desktop = \"allow\")",
                (_, true) => "; you allowed it this session",
                _ => "; asks you first",
            });
        }
        line
    }

    /// The computer, started if it isn't: its apps in `sandbox`'s kind of
    /// sandbox; `ctx` is the tool call's (the browser-only computer needs
    /// it).
    pub async fn ensure(
        &self,
        sandbox: &crate::sandbox::Sandbox,
        ctx: Option<&Context>,
    ) -> Result<Arc<Computer>, String> {
        let mut running = self.running.lock().await;
        if let Some(r) = running.as_ref() {
            if let (Some(b), Some(ctx)) = (&r.browser, ctx) {
                b.set_context(ctx.clone());
            }
            return Ok(r.computer.clone());
        }
        let settings = self.settings();
        let r = self.start(&settings, sandbox, ctx).await?;
        let computer = r.computer.clone();
        *self.control.lock().unwrap() = Some(computer.control().clone());
        *running = Some(r);
        Ok(computer)
    }

    async fn start(
        &self,
        s: &Settings,
        sandbox: &crate::sandbox::Sandbox,
        ctx: Option<&Context>,
    ) -> Result<Running, String> {
        let opts = options(s);
        let (computer, browser_screen, desktop_held) = match s.mode {
            Mode::Desktop => {
                if s.real_desktop == RealDesktop::Never {
                    return Err(NEVER.into());
                }
                let screen = cloak_computer::real_desktop(s.monitor.as_deref()).await?;
                (Arc::new(Computer::new(screen, opts)), None, None)
            }
            Mode::Browser => {
                let b = self.browser.clone().ok_or(
                    "the private browser isn't set up in this session (it needs Chrome or \
                     Chromium)",
                )?;
                let screen = Arc::new(browser::BrowserScreen::new(b, s.size));
                screen.set_context(
                    ctx.ok_or("the browser-only computer runs only in cloak code")?
                        .clone(),
                );
                (
                    Arc::new(Computer::new(screen.clone(), opts)),
                    Some(screen),
                    None,
                )
            }
            Mode::Sandbox => {
                #[cfg(target_os = "linux")]
                {
                    let (d, screen) = desktop::start(
                        s,
                        self.network.clone(),
                        self.egress.clone(),
                        &self.runtime,
                        sandbox,
                    )
                    .await?;
                    (Arc::new(Computer::new(screen, opts)), None, Some(d))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    // What the Linux desktop is started with.
                    let _ = (sandbox, &self.egress, &self.runtime);
                    return Err(
                        "the sandboxed virtual desktop is Linux only for now: use the \
                         browser-only sandbox (`--computer browser`)"
                            .into(),
                    );
                }
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _: Option<()> = desktop_held;
        #[cfg(unix)]
        let live = if s.live_view && computer.kind() != ScreenKind::Real {
            match cloak_computer::live::serve(
                computer.clone(),
                &cloak_computer::live::dir(),
                "cloak code",
            ) {
                Ok(l) => Some(l),
                Err(e) => {
                    tracing::warn!("the computer's live view: {e}");
                    None
                }
            }
        } else {
            None
        };
        Ok(Running {
            computer,
            browser: browser_screen,
            #[cfg(target_os = "linux")]
            _desktop: desktop_held,
            #[cfg(unix)]
            _live: live,
        })
    }
}

const NEVER: &str = "the computer tool can't use your own desktop: [computer] real_desktop = \
     \"never\" in your code.toml (use the sandboxed desktop: --computer sandbox)";

const UNATTENDED: &str = "the computer tool doesn't use your own desktop in an unattended \
     run unless you said so beforehand: [computer] real_desktop = \"allow\" in your code.toml, \
     or --computer sandbox for a desktop of its own. Carry on without it";

fn options(s: &Settings) -> Options {
    Options {
        size: s.size,
        format: match s.jpeg {
            Some(q) => Format::Jpeg(q),
            None => Format::Png,
        },
        ..Options::default()
    }
}

/// The `computer` tool.
pub struct ComputerTool(pub Arc<Computers>);

impl ComputerTool {
    fn description(&self) -> String {
        let s = self.0.settings();
        let kind = if s.mode == Mode::Desktop {
            ScreenKind::Real
        } else {
            ScreenKind::Sandbox
        };
        let mut d = format!(
            "Use a computer: look at its screen and drive it with the mouse and keyboard. {} \
             Start with a screenshot; after each action you get a new one. Click the middle of \
             what you want; use `key` for shortcuts (ctrl+l focuses a browser's address bar), \
             `type` for text, `zoom` to read small print. If you can't see images, `describe` \
             gives the screen as text where it can.",
            cloak_computer::describe_display(s.size, kind)
        );
        if s.mode == Mode::Browser {
            d.push_str(
                " The screen is one page of a private browser, without an address bar: open \
                 pages with browser_navigate.",
            );
        }
        d
    }
}

#[async_trait::async_trait]
impl Tool for ComputerTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: TOOL.into(),
            description: self.description(),
            schema: cloak_computer::action::schema(),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Other
    }

    fn native_computer(&self) -> Option<(u32, u32)> {
        let s = self.0.settings();
        s.native.then_some(s.size)
    }

    fn keep_screenshots(&self) -> Option<usize> {
        Some(self.0.settings().keep_screenshots.max(1))
    }

    fn subject(&self, input: &Value, _ctx: &Context) -> String {
        input["action"].as_str().unwrap_or("").to_string()
    }

    fn risky(&self, input: &Value, _ctx: &Context) -> Option<String> {
        let typing = Action::parse(input).is_ok_and(|a| a.types());
        (self.0.mode() == Mode::Desktop && typing).then(|| "types on your own desktop".to_string())
    }

    fn always_asks(&self, input: &Value, _ctx: &Context) -> Option<String> {
        // The provider's own safety checks (OpenAI's computer-use model
        // flags a page that seems to steer it, or a sensitive site): the
        // action waits for you.
        if let Some(checks) = input["safety_checks"].as_array().filter(|c| !c.is_empty()) {
            let what: Vec<String> = checks
                .iter()
                .map(|c| {
                    cloak_reqwest::safe::line(
                        c["message"]
                            .as_str()
                            .or(c["code"].as_str())
                            .unwrap_or("a safety check"),
                    )
                    .into_owned()
                })
                .collect();
            return Some(format!(
                "the model's provider flagged this action: {}",
                what.join("; ")
            ));
        }
        let s = self.0.settings();
        (s.mode == Mode::Desktop && s.real_desktop == RealDesktop::Ask && !self.0.granted())
            .then(|| REAL_ASK.to_string())
    }

    fn offline(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        (self.0.mode() != Mode::Desktop).then(|| {
            "the sandboxed computer's apps reach the internet, and nothing leaves this machine \
             in offline mode"
                .to_string()
        })
    }

    fn summary(&self, input: &Value) -> String {
        match Action::parse(input) {
            Ok(a) => format!("Computer {}", a.summary()),
            Err(_) => "Computer".into(),
        }
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        if self.0.is_off() {
            return Output::error(
                "the computer is off for this session (/computer off): the user can turn it on \
                 again with /computer on",
            );
        }
        let settings = self.0.settings();
        if settings.mode == Mode::Desktop && settings.real_desktop == RealDesktop::Never {
            return Output::error(NEVER);
        }
        // Unattended, nobody can agree to their own screen: it's refused,
        // not granted, unless the setting allows it.
        if settings.mode == Mode::Desktop
            && settings.real_desktop == RealDesktop::Ask
            && !self.0.granted()
            && crate::unattended::on()
        {
            return Output::error(UNATTENDED);
        }
        let action = match Action::parse(&input) {
            Ok(a) => a,
            Err(e) => return Output::error(e),
        };
        let computer = match self.0.ensure(&ctx.sandbox, Some(ctx)).await {
            Ok(c) => c,
            Err(e) => return Output::error(format!("the computer didn't start: {e}")),
        };
        if settings.mode == Mode::Desktop {
            // Asked (or allowed by the setting): it holds for the session.
            self.0.granted.store(true, Ordering::Relaxed);
        }
        // Text typed into the sandbox can leave through its pages: the
        // guard checks it as it does what the web tools send.
        if let Action::Type { text } = &action
            && settings.mode != Mode::Desktop
            && let Err(e) = guard_typing(&self.0.network, text, ctx).await
        {
            return Output::error(format!("not typed: {e}"));
        }
        let ran = tokio::select! {
            r = computer.run(&action) => r,
            _ = ctx.cancel.cancelled() => return Output::error("interrupted by the user"),
        };
        let notes = computer.screen().take_notes();
        let out = match ran {
            Ok(o) => o,
            Err(e) => {
                return Output {
                    content: e,
                    is_error: true,
                    // A page's words may be in it.
                    untrusted: settings.mode == Mode::Browser,
                    ..Output::default()
                };
            }
        };
        let mut content = out.text;
        for n in &notes {
            content.push_str(&format!("\nNote: {n}"));
        }
        let looked = out.shot.is_some() || action == Action::Describe;
        let images = out
            .shot
            .map(|s| {
                let ext = if s.media_type == "image/jpeg" {
                    "jpg"
                } else {
                    "png"
                };
                vec![crate::images::Image {
                    name: format!("{SCREENSHOT}.{ext}"),
                    media_type: s.media_type,
                    original: (s.width, s.height),
                    original_bytes: s.data.len(),
                    width: s.width,
                    height: s.height,
                    data: s.data,
                }]
            })
            .unwrap_or_default();
        Output {
            content: cloak_reqwest::safe::text(&content).into_owned(),
            is_error: false,
            // What a screen shows is someone else's words.
            untrusted: looked,
            display: None,
            images,
        }
    }
}

/// The name screenshots go by (with `.png` or `.jpg`).
pub const SCREENSHOT: &str = "computer-screenshot";

/// Checks text about to be typed into the sandboxed computer, as the
/// guard checks what leaves: it may end up in a page's form.
async fn guard_typing(network: &Network, text: &str, ctx: &Context) -> Result<(), String> {
    let (_, route) = proxy::route(network).await?;
    let confirm: Box<dyn cloak_agents::tool::Confirm> = match &ctx.events {
        Some(events) => Box::new(crate::agents::Asker {
            tool: TOOL.into(),
            events: events.clone(),
            cancel: ctx.cancel.clone(),
        }),
        None => Box::new(cloak_agents::tool::Refuse),
    };
    let permit = ctx
        .agents
        .egress()
        .authorize_other(TOOL, "TYPE", "computer", &route, text, &*confirm)
        .await
        .map_err(|e| e.to_string())?;
    permit.finish(text.len() as u64);
    Ok(())
}

/// `messages` with only the last `keep` computer screenshots: older ones
/// become a line of text (they'd fill the context, and the model needs
/// only what the screen looks like now).
pub fn trim_screenshots(messages: &[Message], keep: usize) -> Cow<'_, [Message]> {
    let is_shot =
        |b: &Block| matches!(b, Block::Image { name, .. } if name.starts_with(SCREENSHOT));
    let total: usize = messages
        .iter()
        .map(|m| m.content.iter().filter(|b| is_shot(b)).count())
        .sum();
    if total <= keep {
        return Cow::Borrowed(messages);
    }
    let mut drop = total - keep;
    Cow::Owned(
        messages
            .iter()
            .map(|m| Message {
                role: m.role,
                content: m
                    .content
                    .iter()
                    .map(|b| {
                        if drop > 0 && is_shot(b) {
                            drop -= 1;
                            Block::Text {
                                text: "[an earlier screenshot, left out]".into(),
                            }
                        } else {
                            b.clone()
                        }
                    })
                    .collect(),
            })
            .collect(),
    )
}

#[cfg(test)]
pub(crate) mod tests;
