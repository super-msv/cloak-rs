//! `/plugin`: list, install, enable, disable, remove and approve plugins,
//! and add marketplaces (see [`crate::plugins`]).
//!
//! ```text
//! /plugin                         what's installed, on, and approved
//! /plugin install SOURCE          a folder, an https:// git URL (URL#TAG or URL#COMMIT), owner/repo, NAME@MARKET
//! /plugin update NAME [REV]       fetch a git plugin again: shows what changed, asks
//! /plugin enable|disable NAME     on or off (from the next session)
//! /plugin remove NAME             uninstall
//! /plugin approve NAME            approve its hooks, MCP servers and commands as it is now
//! /plugin marketplace add SOURCE  a list of plugins (a folder or a git URL)
//! /plugin marketplace [list]      the marketplaces and their plugins
//! /plugin marketplace remove NAME
//! ```
//!
//! A URL is fetched with git through cloak's proxy and route; nothing is
//! fetched unless you ask. A plugin from git is pinned to the commit it
//! was installed at (and its files to their hash): a moved branch or tag
//! changes nothing until `/plugin update` shows the change and you accept
//! it. With `[plugins] trusted_keys`, its commit (or the tag named) must
//! be signed by one of them ([`crate::pins`]). What a plugin brings that acts (hooks, MCP
//! servers, commands) waits for approval, which holds for its content as
//! it is: a session start asks for each enabled plugin that has anything
//! waiting.

use std::path::{Path, PathBuf};

use super::{Command, Cx, Flow};
use crate::plugins::{self, Location, Market, Plugin, State};
use crate::sandbox::Net;
use crate::setup::App;
use crate::slash::{Custom, Trust};
use crate::ui::dialogs::confirm;
use crate::ui::input::Keys;
use crate::ui::state::Ui;
use crate::ui::text::{St, paint};

/// `/plugin`.
pub const PLUGIN: Command = Command {
    name: "plugin",
    aliases: &["plugins"],
    help: "plugins: list, install, enable, disable, remove, approve; marketplaces",
    args: Some(args),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn args(_: &App) -> Vec<(String, String)> {
    [
        ("list", "what's installed, on and approved"),
        (
            "install",
            "a folder, https:// git URL, owner/repo or NAME@MARKETPLACE",
        ),
        ("enable", "turn one on (next session)"),
        ("disable", "turn one off (next session)"),
        ("remove", "uninstall one"),
        (
            "update",
            "fetch a git plugin again: shows what changed and asks",
        ),
        ("approve", "approve its hooks, MCP servers and commands"),
        ("marketplace", "add, list or remove a list of plugins"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match a.as_slice() {
        [] | ["list"] => {
            list(app, ui);
            Ok(())
        }
        ["install" | "add", src] => install(app, ui, keys, src).await,
        ["enable", name] => set_enabled(app, ui, name, true),
        ["disable", name] => set_enabled(app, ui, name, false),
        ["remove" | "uninstall", name] => remove(app, ui, keys, name).await,
        ["update", name] => update(app, ui, keys, name, None).await,
        ["update", name, rev] => update(app, ui, keys, name, Some(rev)).await,
        ["approve", name] => match app.plugins.get(name).filter(|p| p.enabled) {
            Some(p) => {
                let p = p.clone();
                if !ask(app, ui, keys, &p).await {
                    ui.notice(&format!("Plugin {name}: nothing is waiting for approval."));
                }
                super::refresh(app, ui);
                Ok(())
            }
            None => Err(format!(
                "plugin {name} isn't on in this session: /plugin lists them (one installed now \
                 loads in the next session)"
            )),
        },
        ["marketplace" | "marketplaces"] | ["marketplace", "list"] => {
            markets(app, ui);
            Ok(())
        }
        ["marketplace", "add", src] => add_market(app, ui, src).await,
        ["marketplace", "remove", name] => remove_market(app, ui, name),
        _ => Err(
            "it's /plugin [list], /plugin install SOURCE, /plugin enable|disable|remove|approve \
             NAME, /plugin update NAME [REV], /plugin marketplace add SOURCE|list|remove NAME"
                .into(),
        ),
    };
    if let Err(e) = r {
        ui.error(&e);
    }
    Flow::Continue
}

/// What's waiting for approval of plugin `p` in this session: hooks, MCP
/// servers (by name and what they run), commands.
struct Waiting {
    hooks: Vec<crate::hooks::Hook>,
    servers: Vec<(String, String)>,
    commands: Vec<(Custom, String)>,
    /// An earlier version was approved.
    changed: bool,
}

impl Waiting {
    fn empty(&self) -> bool {
        self.hooks.is_empty() && self.servers.is_empty() && self.commands.is_empty()
    }
}

fn waiting(app: &App, p: &Plugin) -> Waiting {
    let mut w = Waiting {
        hooks: Vec::new(),
        servers: Vec::new(),
        commands: Vec::new(),
        changed: false,
    };
    if let Some(h) = app.agent.host.hooks() {
        for (hook, seen) in h.untrusted() {
            if hook.plugin.as_ref().is_some_and(|t| t.name == p.name) {
                w.changed |= seen;
                w.hooks.push(hook.clone());
            }
        }
    }
    for (name, what, seen) in app.mcp.pending() {
        if app
            .plugins
            .server_owner(&name)
            .is_some_and(|o| o.name == p.name)
        {
            w.changed |= seen;
            w.servers.push((name, what));
        }
    }
    let trust = Trust::new(Some(&app.settings.join("code")));
    for c in super::custom::load(app) {
        if c.plugin.as_ref().is_none_or(|t| t.name != p.name) {
            continue;
        }
        let Ok((file, _)) = c.read() else {
            continue;
        };
        if !trust.trusted(&c.path, &super::custom::trust_text(&c, &file, &app.root)) {
            w.changed |= trust.seen(&c.path);
            w.commands.push((c, file));
        }
    }
    w
}

/// Asks to approve what plugin `p` brings that's waiting (all at once,
/// shown with its name). False: nothing was waiting.
pub async fn ask(app: &App, ui: &mut Ui, keys: &mut Keys, p: &Plugin) -> bool {
    let w = waiting(app, p);
    if w.empty() {
        return false;
    }
    let version = p
        .version
        .as_deref()
        .map(|v| format!(" {v}"))
        .unwrap_or_default();
    let mut lines = vec![if w.changed {
        format!(
            "Plugin {}{version} changed since you approved it (now {}).",
            p.name,
            p.short_hash()
        )
    } else {
        format!(
            "Plugin {}{version} ({}, from {}) brings:",
            p.name,
            p.short_hash(),
            p.source
        )
    }];
    for h in &w.hooks {
        let m = if h.matcher.is_empty() {
            String::new()
        } else {
            format!(" [{}]", h.matcher)
        };
        lines.push(format!(
            "│ hook {}{m}: {}",
            h.event.name(),
            crate::tools::one_line(&h.command, 60)
        ));
    }
    for (name, _) in &w.servers {
        // In full: what it runs and every value and secret it asks for.
        for l in super::mcp::approval_lines(&app.mcp, name) {
            lines.push(l.replacen("│ ", "│ MCP server ", 1));
        }
    }
    for (c, file) in &w.commands {
        let shells: Vec<String> = crate::slash::parts(crate::slash::front_matter_body(file))
            .into_iter()
            .filter_map(|p| match p {
                crate::slash::Part::Shell(s) => Some(format!("`{s}`")),
                _ => None,
            })
            .collect();
        let runs = if shells.is_empty() {
            String::new()
        } else {
            format!(" (runs {})", shells.join(", "))
        };
        lines.push(format!("│ command /{}{runs}", c.name));
    }
    lines.push(
        "Hooks and servers would run sandboxed with a project's limits (the project read-only, \
         network only through cloak's proxy where your [hooks] allows it); commands go to the \
         model as your message. Approve them for this version of the plugin?"
            .into(),
    );
    if !confirm(ui, keys, clean_all(lines)).await {
        ui.notice(&format!(
            "Not approved: plugin {}'s hooks, MCP servers and commands stay off. /plugin approve \
             {} asks again.",
            p.name, p.name
        ));
        return true;
    }
    let mut problems = Vec::new();
    if !w.hooks.is_empty()
        && let Some(h) = app.agent.host.hooks()
    {
        let refs: Vec<&crate::hooks::Hook> = w.hooks.iter().collect();
        if let Err(e) = h.trust(&refs) {
            problems.push(e);
        }
    }
    if !app.ephemeral {
        let trust = Trust::new(Some(&app.settings.join("code")));
        for (c, file) in &w.commands {
            if let Err(e) = trust.trust(&c.path, &super::custom::trust_text(c, file, &app.root)) {
                problems.push(e);
            }
        }
    }
    for (name, _) in &w.servers {
        super::mcp::act(&app.mcp, ui, keys, "approve", name).await;
    }
    for e in problems {
        ui.warning(&e);
    }
    ui.notice(&format!(
        "Approved plugin {} as it is now: a change to it asks again.",
        p.name
    ));
    true
}

/// At a session's start: asks about each enabled plugin with something
/// waiting. Returns whether any was asked about.
pub async fn ask_all(app: &App, ui: &mut Ui, keys: &mut Keys) -> bool {
    let list: Vec<Plugin> = app.plugins.enabled().cloned().collect();
    let mut any = false;
    for p in &list {
        any |= ask(app, ui, keys, p).await;
    }
    any
}

fn list(app: &App, ui: &mut Ui) {
    let pal = ui.pal;
    let mut lines = vec![paint("Plugins", St::PLAIN.bold(), &pal)];
    if app.plugins.safe_mode {
        lines.push(paint(
            "  --safe-mode: no plugins are loaded in this session.",
            St::fg(pal.warn()),
            &pal,
        ));
    }
    let state = State::load(&app.settings).unwrap_or_default();
    let mut shown = 0;
    for p in &app.plugins.list {
        shown += 1;
        let (mark, st) = if p.enabled {
            ("●", St::fg(pal.accent()))
        } else {
            ("○", St::dim())
        };
        let status = if !p.enabled {
            paint("off", St::dim(), &pal)
        } else if !waiting(app, p).empty() {
            paint("waiting for approval", St::fg(pal.warn()), &pal)
        } else if p.acts() {
            paint("on · approved", St::fg(pal.ok()), &pal)
        } else {
            paint("on", St::fg(pal.ok()), &pal)
        };
        let version = p
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        let version = clean(&version);
        lines.push(format!(
            "  {} {}{version}  {status}  {}",
            paint(mark, st, &pal),
            paint(&p.name, St::PLAIN.bold(), &pal),
            paint(
                &format!("{} · {}", p.short_hash(), clean(&p.source)),
                St::dim(),
                &pal
            )
        ));
        if !p.description.is_empty() {
            lines.push(format!("    {}", clean(&p.description)));
        }
        for c in p.contents() {
            lines.push(paint(&format!("    {}", clean(&c)), St::dim(), &pal));
        }
    }
    // Installed since this session started.
    for i in &state.plugins {
        if app.plugins.get(&i.name).is_none() && !app.plugins.safe_mode {
            shown += 1;
            lines.push(format!(
                "  {} {}  {}",
                paint("○", St::dim(), &pal),
                paint(&i.name, St::PLAIN.bold(), &pal),
                paint("loads in the next session", St::dim(), &pal)
            ));
        }
    }
    if shown == 0 {
        lines.push("  None yet. /plugin install SOURCE adds one; --plugin-dir DIR loads one for a session.".into());
    }
    if !state.marketplaces.is_empty() {
        lines.push(String::new());
        lines.push(paint("Marketplaces", St::PLAIN.bold(), &pal));
        for m in &state.marketplaces {
            lines.push(format!(
                "  {}  {}",
                m.name,
                paint(&clean(&m.source), St::dim(), &pal)
            ));
        }
    }
    lines.push(paint(
        "/plugin install SOURCE · enable, disable, remove, approve NAME · marketplace add SOURCE",
        St::dim(),
        &pal,
    ));
    ui.say(lines);
}

fn set_enabled(app: &App, ui: &mut Ui, name: &str, on: bool) -> Result<(), String> {
    if app.ephemeral {
        return Err(
            "--ephemeral writes nothing: turn plugins on or off in a normal session".into(),
        );
    }
    let mut state = State::load(&app.settings)?;
    let Some(i) = state.plugins.iter_mut().find(|i| i.name == name) else {
        if app.plugins.get(name).is_some() {
            return Err(format!(
                "plugin {name} is loaded with --plugin-dir for this session only: leave the flag \
                 out to drop it"
            ));
        }
        return Err(format!(
            "there's no plugin {name} installed: /plugin lists them"
        ));
    };
    i.enabled = on;
    state.save(&app.settings)?;
    ui.notice(&format!(
        "Plugin {name} is {} from the next session (start cloak code again).",
        if on { "on" } else { "off" }
    ));
    Ok(())
}

async fn remove(app: &App, ui: &mut Ui, keys: &mut Keys, name: &str) -> Result<(), String> {
    if app.ephemeral {
        return Err("--ephemeral writes nothing: remove plugins in a normal session".into());
    }
    let mut state = State::load(&app.settings)?;
    if !state.plugins.iter().any(|i| i.name == name) {
        return Err(format!(
            "there's no plugin {name} installed: /plugin lists them"
        ));
    }
    if !confirm(
        ui,
        keys,
        vec![format!(
            "Remove plugin {name}? Its folder ({}) is deleted.",
            plugins::home(&app.settings).join(name).display()
        )],
    )
    .await
    {
        return Ok(());
    }
    state.plugins.retain(|i| i.name != name);
    state.save(&app.settings)?;
    let dir = plugins::home(&app.settings).join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    ui.notice(&format!(
        "Removed plugin {name} (this session keeps what it loaded until it ends)."
    ));
    Ok(())
}

/// A temporary folder under the plugins' folder, removed when dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(app: &App) -> Result<Scratch, String> {
    let d = plugins::home(&app.settings).join(format!(".fetch-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    Ok(Scratch(d))
}

/// The host of an `https://` URL.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let hostport = rest.split('/').next().unwrap_or("");
    let host = hostport.rsplit('@').next().unwrap_or(hostport);
    host.split(':').next().unwrap_or(host).to_string()
}

/// What a fetch with git got.
struct Fetched {
    /// The commit checked out.
    commit: String,
    /// The tag or branch asked for (`URL#REV`), if one was.
    rev: Option<String>,
    /// The URL without the revision.
    url: String,
    /// Whose signature it carries, if `[plugins] trusted_keys` asks for
    /// one.
    signed: Option<String>,
}

/// `URL#REV` split: the URL, and the revision if one was given.
fn split_rev(url: &str) -> (String, Option<String>) {
    match url.split_once('#') {
        Some((u, r)) if !r.is_empty() => (u.to_string(), Some(r.to_string())),
        _ => (url.trim_end_matches('#').to_string(), None),
    }
}

/// Clones `url` (`URL#TAG`, `URL#COMMIT`) into `dest` with git, through a
/// proxy of its own (cloak's route, the egress profile, logged as
/// `plugin`), checks the signature `[plugins] trusted_keys` asks for, and
/// leaves the files without `.git`.
async fn fetch(app: &App, ui: &mut Ui, url: &str, dest: &Path) -> Result<Fetched, String> {
    if app.network.is_offline() {
        return Err(
            "offline mode: nothing may leave this machine, so a plugin can't be fetched. \
             Install it from a folder, or turn offline mode off (/offline off)"
                .into(),
        );
    }
    let (url, rev) = split_rev(url);
    if rev.as_deref().is_some_and(|r| r.starts_with('-')) {
        return Err(format!(
            "`{}` won't do as a revision",
            rev.unwrap_or_default()
        ));
    }
    // Read the keys first: a bad entry fails before anything is fetched.
    let keys = crate::pins::read_keys(&app.config.plugins.trusted_keys)?;
    let host = host_of(&url);
    let egress = app.agent.host.ctx.agents.egress().with_allowed(&[&host]);
    let dir = app
        .runtime_dir()
        .join(format!("proxy-plugin-{:08x}", rand::random::<u32>()));
    crate::external::private_dir(&dir)?;
    let net = crate::external::proxy_for(
        app.network.clone(),
        egress,
        "plugin",
        app.egress.clone(),
        &dir,
    )
    .await?;
    let Net::Proxy { port, auth, .. } = net else {
        return Err("no proxy for git".into());
    };
    let proxy = format!("http://{auth}@127.0.0.1:{port}");
    ui.notice(&format!(
        "Fetching {url}{} with git, through cloak's proxy ({}).",
        rev.as_deref()
            .map(|r| format!(" at {r}"))
            .unwrap_or_default(),
        app.route
    ));
    let mut cmd = plugins::git_clone(&url, rev.as_deref(), dest, &proxy);
    let out = tokio::task::spawn_blocking(move || cmd.output())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("running git: {e} (is git installed?)"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).replace(&auth, "***");
        return Err(format!(
            "git couldn't fetch {url}: {}",
            crate::tools::one_line(err.trim(), 300)
        ));
    }
    let git = |args: &[&str]| {
        crate::worktree::git(dest)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    if let Some(r) = rev.as_deref().filter(|r| plugins::is_commit(r)) {
        git(&["checkout", "--quiet", "--detach", r])
            .ok_or_else(|| format!("{url} has no commit {r}"))?;
    }
    let commit = git(&["rev-parse", "HEAD"]).unwrap_or_default();
    if let Some(r) = rev.as_deref().filter(|r| plugins::is_commit(r))
        && !commit.starts_with(&r.to_ascii_lowercase())
    {
        return Err(format!("{url}: asked for commit {r}, got {commit}"));
    }
    let signed = if keys.is_empty() {
        None
    } else {
        let tag = rev.as_deref().filter(|r| !plugins::is_commit(r));
        Some(crate::pins::verify(dest, tag, &keys).map_err(|e| {
            format!(
                "{url} isn't signed by a key you trust ({e}): not installed. [plugins] \
                 trusted_keys asks for a signature on the commit or the tag you name"
            )
        })?)
    };
    let _ = std::fs::remove_dir_all(dest.join(".git"));
    Ok(Fetched {
        commit,
        rev,
        url,
        signed,
    })
}

/// Gets what `loc` names into a folder of its own: (the folder, where it
/// came from as `plugins.json` keeps it, its pin, the scratch to drop
/// after).
async fn materialize(
    app: &App,
    ui: &mut Ui,
    loc: &Location,
) -> Result<(PathBuf, String, plugins::Pin, Option<Scratch>), String> {
    match loc {
        Location::Folder(p) => Ok((
            p.clone(),
            p.display().to_string(),
            plugins::Pin::default(),
            None,
        )),
        Location::Git(url) => {
            let s = scratch(app)?;
            let dest = s.0.join("repo");
            let f = fetch(app, ui, url, &dest).await?;
            let source = if f.commit.is_empty() {
                f.url.clone()
            } else {
                format!("{}#{}", f.url, f.commit)
            };
            let pin = plugins::Pin {
                hash: None,
                url: Some(f.url),
                commit: Some(f.commit).filter(|c| !c.is_empty()),
                rev: f.rev,
                signed: f.signed,
            };
            Ok((dest, source, pin, Some(s)))
        }
        Location::Market { name, market } => {
            let root = plugins::home(&app.settings).join(".markets").join(market);
            let (_, list) = plugins::market_plugins(&root).map_err(|_| {
                format!("there's no marketplace {market}: /plugin marketplace add SOURCE adds one")
            })?;
            let Some((_, loc, _)) = list.into_iter().find(|(n, _, _)| n == name) else {
                return Err(format!(
                    "marketplace {market} has no plugin {name}: /plugin marketplace lists them"
                ));
            };
            let (dir, from, pin, s) = Box::pin(materialize(app, ui, &loc)).await?;
            Ok((dir, format!("{name}@{market} ({from})"), pin, s))
        }
    }
}

async fn install(app: &App, ui: &mut Ui, keys: &mut Keys, src: &str) -> Result<(), String> {
    if app.ephemeral {
        return Err(
            "--ephemeral writes nothing: install plugins in a normal session, or load one for \
             this session with --plugin-dir DIR"
                .into(),
        );
    }
    let loc = plugins::source(src, &app.options.cwd)?;
    let (dir, from, pin, _scratch) = materialize(app, ui, &loc).await?;
    let p = Plugin::read(&dir, &from)?;
    let state = State::load(&app.settings)?;
    if state.plugins.iter().any(|i| i.name == p.name) || app.plugins.get(&p.name).is_some() {
        return Err(format!(
            "plugin {} is there already: /plugin remove {} first",
            p.name, p.name
        ));
    }
    let version = p
        .version
        .as_deref()
        .map(|v| format!(" {v}"))
        .unwrap_or_default();
    let mut lines = vec![format!(
        "Install plugin {}{version} ({}, from {from})?",
        p.name,
        p.short_hash()
    )];
    if !p.description.is_empty() {
        lines.push(format!("│ {}", p.description));
    }
    for c in p.contents() {
        lines.push(format!("│ {c}"));
    }
    for w in &p.warnings {
        lines.push(format!("│ ! {w}"));
    }
    if let Some(c) = &pin.commit {
        lines.push(format!(
            "│ pinned to commit {c}: a moved branch or tag changes nothing until /plugin update"
        ));
    }
    if let Some(k) = &pin.signed {
        lines.push(format!("│ ✓ {k}"));
    }
    lines.push(
        "It's on from your next session; its hooks, MCP servers and commands wait for your \
         approval there."
            .into(),
    );
    if !confirm(ui, keys, clean_all(lines)).await {
        return Ok(());
    }
    let to = plugins::home(&app.settings).join(&p.name);
    let rec = plugins::put_in_place(&app.settings, &dir, &from, pin, true)?;
    if rec.pin.hash.as_deref() != Some(p.hash.as_str()) {
        return Err(format!("plugin {} changed while it was installed", p.name));
    }
    ui.notice(&format!(
        "Installed plugin {} in {}. It loads in your next session (start cloak code again).",
        p.name,
        to.display()
    ));
    Ok(())
}

/// `/plugin update NAME [REV]`: fetches a plugin installed from git again
/// (at REV, else what it was installed from), shows what changed since
/// the pinned commit and asks before anything changes.
async fn update(
    app: &App,
    ui: &mut Ui,
    keys: &mut Keys,
    name: &str,
    rev: Option<&str>,
) -> Result<(), String> {
    if app.ephemeral {
        return Err("--ephemeral writes nothing: update plugins in a normal session".into());
    }
    let state = State::load(&app.settings)?;
    let i = state
        .plugins
        .iter()
        .find(|i| i.name == name)
        .cloned()
        .ok_or_else(|| format!("there's no installed plugin {name}: /plugin lists them"))?;
    let Some(url) = i.pin.url.clone() else {
        return Err(format!(
            "plugin {name} wasn't installed from git, so there's nothing to fetch: install it \
             again from its folder (/plugin remove {name}, then /plugin install FOLDER)"
        ));
    };
    let want = rev.map(str::to_string).or(i.pin.rev.clone());
    let s = scratch(app)?;
    let dest = s.0.join("repo");
    let target = match &want {
        Some(r) => format!("{url}#{r}"),
        None => url.clone(),
    };
    let f = fetch(app, ui, &target, &dest).await?;
    let p = Plugin::read(&dest, &url)?;
    if p.name != name {
        return Err(format!(
            "{url} is now plugin {}, not {name}: not updated",
            p.name
        ));
    }
    match plugins::plan_update(&app.settings, &i, &dest, &f.commit) {
        plugins::Update::Current => {
            ui.notice(&format!(
                "Plugin {name} is up to date (commit {}).",
                short(&f.commit)
            ));
            Ok(())
        }
        plugins::Update::Changed { from, to, diff } => {
            let mut lines = vec![format!(
                "Update plugin {name} from commit {} to {}?",
                from.as_deref().map(short).unwrap_or("(unknown)"),
                short(&to)
            )];
            if diff.is_empty() {
                lines.push("│ (no file changed)".into());
            }
            for d in diff.iter().take(40) {
                lines.push(format!("│ {d}"));
            }
            if diff.len() > 40 {
                lines.push(format!("│ … and {} more", diff.len() - 40));
            }
            if let Some(k) = &f.signed {
                lines.push(format!("│ ✓ {k}"));
            }
            lines.push(
                "Its hooks, MCP servers and commands wait for your approval again in your next \
                 session."
                    .into(),
            );
            if !confirm(ui, keys, clean_all(lines)).await {
                ui.notice(&format!(
                    "Not updated: plugin {name} stays at commit {}.",
                    from.as_deref().map(short).unwrap_or("(unknown)")
                ));
                return Ok(());
            }
            let pin = plugins::Pin {
                hash: None,
                url: Some(f.url.clone()),
                commit: Some(f.commit.clone()),
                rev: f.rev.clone(),
                signed: f.signed.clone(),
            };
            plugins::put_in_place(
                &app.settings,
                &dest,
                &format!("{}#{}", f.url, f.commit),
                pin,
                i.enabled,
            )?;
            ui.notice(&format!(
                "Updated plugin {name} to commit {}. It loads in your next session.",
                short(&f.commit)
            ));
            Ok(())
        }
    }
}

/// The first 12 digits of a commit.
fn short(c: &str) -> &str {
    &c[..c.len().min(12)]
}

async fn add_market(app: &App, ui: &mut Ui, src: &str) -> Result<(), String> {
    if app.ephemeral {
        return Err("--ephemeral writes nothing: add marketplaces in a normal session".into());
    }
    let loc = plugins::source(src, &app.options.cwd)?;
    if let Location::Market { .. } = loc {
        return Err(format!("{src}: a marketplace is a folder or a git URL"));
    }
    let (dir, from, _pin, _scratch) = materialize(app, ui, &loc).await?;
    let (name, list) = plugins::market_plugins(&dir)?;
    let mut state = State::load(&app.settings)?;
    if state.marketplaces.iter().any(|m| m.name == name) {
        return Err(format!(
            "marketplace {name} is there already: /plugin marketplace remove {name} first"
        ));
    }
    let to = plugins::home(&app.settings).join(".markets").join(&name);
    if to.exists() {
        std::fs::remove_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    plugins::copy_dir(&dir, &to)?;
    state.marketplaces.push(Market {
        name: name.clone(),
        source: from,
    });
    state.save(&app.settings)?;
    let mut lines = vec![format!(
        "Added marketplace {name}: {} plugin{}. Install one with /plugin install NAME@{name}.",
        list.len(),
        if list.len() == 1 { "" } else { "s" }
    )];
    for (n, _, what) in list.iter().take(20) {
        lines.push(format!("  {n}  {what}"));
    }
    ui.say(lines);
    Ok(())
}

fn markets(app: &App, ui: &mut Ui) {
    let pal = ui.pal;
    let state = State::load(&app.settings).unwrap_or_default();
    if state.marketplaces.is_empty() {
        ui.notice(
            "No marketplaces: /plugin marketplace add SOURCE adds one (a folder or git URL).",
        );
        return;
    }
    let mut lines = Vec::new();
    for m in &state.marketplaces {
        lines.push(format!(
            "{}  {}",
            paint(&m.name, St::PLAIN.bold(), &pal),
            paint(&clean(&m.source), St::dim(), &pal)
        ));
        let root = plugins::home(&app.settings).join(".markets").join(&m.name);
        match plugins::market_plugins(&root) {
            Ok((_, list)) => {
                for (n, _, what) in list {
                    let have = if state.plugins.iter().any(|i| i.name == n) {
                        " (installed)"
                    } else {
                        ""
                    };
                    lines.push(format!(
                        "  {}@{}{have}  {}",
                        clean(&n),
                        m.name,
                        paint(&clean(&what), St::dim(), &pal)
                    ));
                }
            }
            Err(e) => lines.push(format!("  {}", clean(&e))),
        }
    }
    ui.say(lines);
}

fn remove_market(app: &App, ui: &mut Ui, name: &str) -> Result<(), String> {
    if app.ephemeral {
        return Err("--ephemeral writes nothing".into());
    }
    let mut state = State::load(&app.settings)?;
    if !state.marketplaces.iter().any(|m| m.name == name) {
        return Err(format!("there's no marketplace {name}"));
    }
    state.marketplaces.retain(|m| m.name != name);
    state.save(&app.settings)?;
    let _ = std::fs::remove_dir_all(plugins::home(&app.settings).join(".markets").join(name));
    ui.notice(&format!(
        "Removed marketplace {name} (plugins installed from it stay)."
    ));
    Ok(())
}

/// A plugin's text (its description, version, hooks' commands, a
/// marketplace's list...) for the terminal: escape sequences, control
/// characters and bidi controls removed, on one line.
fn clean(s: &str) -> String {
    cloak_reqwest::safe::line(s).into_owned()
}

/// [`clean`] for each line of a question.
fn clean_all(lines: Vec<String>) -> Vec<String> {
    lines.iter().map(|l| clean(l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plugin's text can't move the cursor, retitle the terminal or
    /// turn the line around.
    #[test]
    fn plugin_text_is_cleaned() {
        let shown = clean_all(vec![
            "│ hook Stop: ./x.sh\x1b[2K\x1b[1A\rApprove? yes".into(),
            "Review helpers\x1b]0;title\x07 \u{202e}evil".into(),
        ]);
        for l in &shown {
            assert!(
                !l.contains('\x1b') && !l.contains('\r') && !l.contains('\u{202e}'),
                "{l:?}"
            );
        }
        assert!(shown[0].starts_with("│ hook Stop: ./x.sh"));
    }

    #[test]
    fn hosts() {
        assert_eq!(host_of("https://github.com/o/r.git"), "github.com");
        assert_eq!(host_of("https://u:p@git.example:8443/x"), "git.example");
    }
}
