//! `@` mentions: what a message mentions goes along with it.
//!
//! A file's text is attached (up to [`FILE_CAP`] bytes each and
//! [`TOTAL_CAP`] in all, with a note saying what was left out), a
//! folder's listing, and anything a [`Provider`] owns (MCP resources, as
//! `@server:resource`). Secrets are scrubbed as in tool results. Each
//! mention goes through the permission rules as a `read`: a deny rule
//! refuses it, and one outside the project, or of a file that may hold
//! credentials, asks first (unless an allow rule covers it). An image
//! (`@shot.png`) goes as an image, its metadata (EXIF, GPS) taken off.

use std::path::{Path, PathBuf};

use futures_util::future::LocalBoxFuture;
use serde_json::json;
use tokio::sync::oneshot;

use crate::agent::{Answer, Ask, ToolHost, UiEvent};
use crate::images::Image;
use crate::permissions::{self, Call, Decision, Kind};
use crate::setup::App;

use super::input::Keys;
use super::state::Ui;
use super::text::{St, paint};
use super::turn::with_events;

/// Most bytes of one file attached.
pub const FILE_CAP: usize = 100_000;
/// Most bytes attached to one message in all.
pub const TOTAL_CAP: usize = 400_000;
/// Most entries of a folder listed.
const DIR_CAP: usize = 200;

/// Something else `@` can mention, besides files: MCP resources
/// (`@server:resource`), and whatever comes next. Providers are listed in
/// [`providers`]; the `@` menu shows what [`Provider::list`] gives.
pub trait Provider {
    /// What it offers: the name without `@`, and what it is.
    fn list(&self, app: &App) -> Vec<(String, String)>;
    /// Whether `mention` (without `@`) is one of its own.
    fn owns(&self, mention: &str) -> bool;
    /// Its text, to attach. It came from outside: the session is tainted.
    fn read<'a>(
        &'a self,
        app: &'a App,
        mention: &'a str,
    ) -> LocalBoxFuture<'a, Result<String, String>>;
    /// Its text is cloak's own (a note for the model, not content from
    /// outside): attached as is, without tainting the session.
    fn trusted(&self) -> bool {
        false
    }
}

/// The mention providers for a session's `host`: subagents, and the
/// MCP servers' resources.
pub fn providers(host: &ToolHost) -> Vec<Box<dyn Provider>> {
    let mut v: Vec<Box<dyn Provider>> = vec![Box::new(super::agents_view::Mentions)];
    if let Some(hub) = host.registry.mcp() {
        v.push(Box::new(super::commands::mcp::Resources(hub.clone())));
    }
    v
}

/// What the `@` menu offers besides files.
pub fn menu(app: &App) -> Vec<(String, String)> {
    providers(&app.agent.host)
        .iter()
        .flat_map(|p| p.list(app))
        .collect()
}

/// The words of `text` that mention something (`@x`, trailing
/// punctuation off), each once.
pub fn mentioned(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in text.split_whitespace() {
        let Some(p) = w.strip_prefix('@') else {
            continue;
        };
        let p = p.trim_end_matches([',', '.', ';', ':', ')', '?', '!', '"', '\'']);
        if !p.is_empty() && !out.iter().any(|o| o == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// A file's text cut to `cap` bytes at a line end, and whether it was cut.
pub fn cap_text(text: &str, cap: usize) -> (&str, bool) {
    if text.len() <= cap {
        return (text, false);
    }
    let mut end = cap;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let end = text[..end].rfind('\n').map_or(end, |i| i + 1);
    (&text[..end], true)
}

/// "1.2 KB", "3.4 MB".
pub fn size(n: usize) -> String {
    match n {
        n if n < 1000 => format!("{n} bytes"),
        n if n < 1_000_000 => format!("{:.1} KB", n as f64 / 1000.0),
        n => format!("{:.1} MB", n as f64 / 1_000_000.0),
    }
}

/// What happened to one mention, for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    /// Attached.
    Ok(String),
    /// Attached in part, or left out for its size or kind.
    Note(String),
    /// Not attached: refused, said no to, or unreadable.
    Refused(String),
}

/// What the rules say about reading `path` for a mention, as a `read`
/// whose risk is the read tool's (files with credentials) or being
/// outside the project; and the subject rules match.
pub fn decide(host: &ToolHost, path: &Path) -> (Decision, String) {
    let (w, subject) = explain(host, path);
    (w.decision, subject)
}

/// [`decide`], saying what decided it (and so whether "don't ask
/// again" can lift it).
pub fn explain(host: &ToolHost, path: &Path) -> (permissions::Why, String) {
    let ctx = &host.ctx;
    let input = json!({"path": path.to_string_lossy()});
    let (subject, mut risky, protected) = match host.registry.get("read") {
        Some(t) => (
            t.subject(&input, ctx),
            t.risky(&input, ctx),
            t.protected(&input, ctx),
        ),
        None => (
            ctx.relative(path),
            None,
            permissions::protected(path, false),
        ),
    };
    if risky.is_none() && !ctx.inside(path) {
        risky = Some(format!("reads outside the project ({})", path.display()));
    }
    let call = Call {
        tool: "read",
        kind: Kind::Read,
        subject: &subject,
        risky,
        protected,
    };
    let w = permissions::explain(host.mode(), &host.rules_now(), host.taint_asks(), &call);
    (w, subject)
}

/// A mentioned file or folder that exists, and what the rules say.
pub struct Mention {
    /// The word, without `@`.
    pub word: String,
    /// Where it is.
    pub path: PathBuf,
    /// Allowed, asked about, or refused.
    pub decision: Decision,
    /// What rules match it against.
    pub subject: String,
    /// It asks for a reason "don't ask again" can't lift (a protected
    /// path, an ask rule).
    pub sticky: bool,
}

/// The files and folders `text` mentions that exist (other words with an
/// `@` aren't mentions), and what the rules say about each.
pub fn files(host: &ToolHost, text: &str) -> Vec<Mention> {
    let provs = providers(host);
    mentioned(text)
        .into_iter()
        .filter(|w| !provs.iter().any(|p| p.owns(w)))
        .filter_map(|word| {
            let path = host.ctx.resolve(&word);
            std::fs::metadata(&path).ok()?;
            let (w, subject) = explain(host, &path);
            Some(Mention {
                word,
                path,
                decision: w.decision,
                subject,
                sticky: w.sticky,
            })
        })
        .collect()
}

/// Asks about one mention. None: stopped (esc), or the user wants to
/// leave.
async fn ask(
    ui: &mut Ui,
    keys: &mut Keys,
    host: &ToolHost,
    m: &Mention,
    why: &str,
) -> Option<bool> {
    if crate::unattended::on() {
        return Some(true);
    }
    let rule = permissions::suggest("read", Kind::Read, &m.subject);
    let summary = format!("Attach @{}", m.word);
    let rule_text = if m.sticky {
        String::new()
    } else {
        rule.to_string()
    };
    let why = why.to_string();
    let ran = with_events(
        ui,
        keys,
        &format!("Asking about @{}", m.word),
        |tx, cancel| async move {
            let (reply, rx) = oneshot::channel();
            let _ = tx.send(UiEvent::Ask(Ask {
                tool: "read".into(),
                summary,
                reason: why,
                preview: None,
                detail: None,
                rule: rule_text,
                host: None,
                egress: None,
                reply,
            }));
            tokio::select! {
                a = rx => a.unwrap_or(Answer::No(None)),
                _ = cancel.cancelled() => Answer::No(None),
            }
        },
    )
    .await;
    if ran.stopped || ran.exit {
        return None;
    }
    match ran.out {
        Answer::Yes => Some(true),
        Answer::Always(_) if m.sticky => Some(true),
        Answer::Always(scope) => {
            if let Err(e) = host.remember(permissions::List::Allow, rule, scope) {
                ui.notice(&format!("Allowed for this session only: {e}"));
            }
            Some(true)
        }
        Answer::No(_) => Some(false),
    }
}

/// The message: `text` with the files and folders it mentions attached
/// where the rules allow it, or they ask and `yes` has the word; secrets
/// scrubbed, sizes capped. Also a line for each mention, for the user.
pub fn build(host: &ToolHost, text: &str, yes: &[String]) -> (String, Vec<Shown>) {
    let (out, shown, _) = build_all(host, text, yes);
    (out, shown)
}

/// [`build`], and the images mentioned (`@shot.png`), ready to send:
/// re-encoded with their metadata (EXIF, GPS) off.
pub fn build_all(host: &ToolHost, text: &str, yes: &[String]) -> (String, Vec<Shown>, Vec<Image>) {
    let ctx = &host.ctx;
    let mut images: Vec<Image> = Vec::new();
    let _ = ctx.secrets.load_all();
    let ours = ctx.secrets.scrubber();
    let theirs = ctx.agents.egress().scrubber().clone();
    let scrub = |t: &str| theirs.scrub(&ours.scrub(t));
    let mut out = text.to_string();
    let mut total = 0usize;
    let mut shown: Vec<Shown> = Vec::new();
    for m in files(host, text) {
        let word = &m.word;
        match &m.decision {
            Decision::Allow => {}
            Decision::Ask(_) if yes.contains(word) => {}
            Decision::Ask(_) => {
                shown.push(Shown::Refused(format!(
                    "@{word} · not attached: you said no"
                )));
                continue;
            }
            Decision::Deny(why) => {
                shown.push(Shown::Refused(format!("@{word} · not attached: {why}")));
                continue;
            }
        }
        if total >= TOTAL_CAP {
            shown.push(Shown::Note(format!(
                "@{word} · not attached: this message already carries {} (the model can read it)",
                size(total)
            )));
            continue;
        }
        if crate::tools::fs::from_outside(&m.path) {
            ctx.agents.session().taint(&format!("@{word}"));
        }
        if m.path.is_dir() {
            let mut names: Vec<String> = ignore::WalkBuilder::new(&m.path)
                .hidden(false)
                .max_depth(Some(1))
                .filter_entry(|e| e.file_name() != ".git")
                .build()
                .flatten()
                .filter(|e| e.depth() == 1)
                .map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if e.file_type().is_some_and(|t| t.is_dir()) {
                        format!("{n}/")
                    } else {
                        n
                    }
                })
                .collect();
            names.sort();
            let n = names.len();
            let more = n.saturating_sub(DIR_CAP);
            names.truncate(DIR_CAP);
            let mut list = names.join("\n");
            if more > 0 {
                list.push_str(&format!("\n… and {more} more"));
            }
            total += list.len();
            out.push_str(&format!(
                "\n\n<folder path=\"{word}\">\n{}\n</folder>",
                scrub(&list)
            ));
            let e = if n == 1 { "entry" } else { "entries" };
            shown.push(Shown::Ok(format!("@{word} · folder, {n} {e}")));
            continue;
        }
        let bytes = match std::fs::read(&m.path) {
            Ok(b) => b,
            Err(e) => {
                shown.push(Shown::Refused(format!("@{word} · can't be read: {e}")));
                continue;
            }
        };
        if crate::images::sniff(&bytes).is_some() {
            if images.len() >= crate::images::MAX_PER_MESSAGE {
                shown.push(Shown::Note(format!(
                    "@{word} · not attached: {} images is the most for one message",
                    crate::images::MAX_PER_MESSAGE
                )));
                continue;
            }
            let name = m
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| word.clone());
            match crate::images::prepare(&bytes, &name) {
                Ok(img) => {
                    out.push_str(&format!("\n\n[Image: {word}, attached]"));
                    shown.push(Shown::Ok(format!("@{word} · image, {}", img.describe())));
                    images.push(img);
                }
                Err(e) => shown.push(Shown::Refused(format!("@{word} · not attached: {e}"))),
            }
            continue;
        }
        if bytes.iter().take(8000).any(|&b| b == 0) {
            shown.push(Shown::Note(format!(
                "@{word} · binary ({}), not attached",
                size(bytes.len())
            )));
            continue;
        }
        let all = String::from_utf8_lossy(&bytes);
        let (t, cut) = cap_text(&all, FILE_CAP.min(TOTAL_CAP - total));
        total += t.len();
        if cut {
            out.push_str(&format!(
                "\n\n<file path=\"{word}\" note=\"the first {} of {}; read the rest with the read tool\">\n{}\n</file>",
                size(t.len()),
                size(all.len()),
                scrub(t)
            ));
            shown.push(Shown::Note(format!(
                "@{word} · the first {} of {} (the model can read the rest)",
                size(t.len()),
                size(all.len())
            )));
        } else {
            out.push_str(&format!(
                "\n\n<file path=\"{word}\">\n{}\n</file>",
                scrub(t)
            ));
            let lines = t.lines().count();
            let l = if lines == 1 { "line" } else { "lines" };
            shown.push(Shown::Ok(format!("@{word} · {lines} {l}")));
        }
    }
    (out, shown, images)
}

/// Attaches `text`, from outside (an MCP resource) for the mention
/// `word`, to `out`: the session is tainted, secrets scrubbed, the text
/// cut to what `room` leaves (which shrinks). Returns the line to show.
pub fn outside(
    host: &ToolHost,
    word: &str,
    text: &str,
    room: &mut usize,
    out: &mut String,
) -> Shown {
    let ctx = &host.ctx;
    let _ = ctx.secrets.load_all();
    let ours = ctx.secrets.scrubber();
    let theirs = ctx.agents.egress().scrubber().clone();
    let (t, cut) = cap_text(text, FILE_CAP.min(*room));
    *room -= t.len();
    ctx.agents.session().taint(&format!("@{word}"));
    let clean = theirs.scrub(&ours.scrub(t));
    if let (Some(hub), Some((server, uri))) = (host.registry.mcp(), word.split_once(':')) {
        hub.note(ctx.agents.session(), server, &clean, uri);
    }
    out.push_str(&format!(
        "\n\n<resource name=\"{word}\">\n{clean}\n</resource>"
    ));
    if cut {
        Shown::Note(format!("@{word} · cut to {}", size(t.len())))
    } else {
        Shown::Ok(format!("@{word} · {}", size(t.len())))
    }
}

/// `text` with what it mentions attached (asking where the rules say
/// to), and a line shown for each. None: the user stopped it (esc) or
/// wants to leave; nothing is sent.
pub async fn attach(app: &App, ui: &mut Ui, keys: &mut Keys, text: &str) -> Option<String> {
    attach_all(app, ui, keys, text).await.map(|(t, _)| t)
}

/// [`attach`], and the images mentioned.
pub async fn attach_all(
    app: &App,
    ui: &mut Ui,
    keys: &mut Keys,
    text: &str,
) -> Option<(String, Vec<Image>)> {
    if mentioned(text).is_empty() {
        return Some((text.to_string(), Vec::new()));
    }
    let host = app.agent.host.clone();
    let mut yes = Vec::new();
    for m in files(&host, text) {
        if let Decision::Ask(why) = &m.decision
            && ask(ui, keys, &host, &m, why).await?
        {
            yes.push(m.word.clone());
        }
    }
    let (mut out, mut shown, images) = build_all(&host, text, &yes);
    // Other things mentioned (MCP resources): from outside, so tainting.
    let mut room = TOTAL_CAP.saturating_sub(out.len().saturating_sub(text.len()));
    let provs = providers(&host);
    for word in mentioned(text) {
        let Some(p) = provs.iter().find(|p| p.owns(&word)) else {
            continue;
        };
        match p.read(app, &word).await {
            Ok(t) if p.trusted() => {
                out.push_str(&t);
                shown.push(Shown::Ok(format!("@{word}")));
            }
            Ok(t) => shown.push(outside(&host, &word, &t, &mut room, &mut out)),
            Err(e) => shown.push(Shown::Refused(format!("@{word} · {e}"))),
        }
    }
    if !shown.is_empty() {
        let pal = ui.pal;
        let mut v: Vec<String> = shown
            .into_iter()
            .map(|s| match s {
                Shown::Ok(t) => paint(&format!("  ⎿ Attached {t}"), St::dim(), &pal),
                Shown::Note(t) => paint(&format!("  ⎿ {t}"), St::fg(pal.warn()), &pal),
                Shown::Refused(t) => paint(&format!("  ⎿ {t}"), St::fg(pal.block()), &pal),
            })
            .collect();
        v.push(String::new());
        ui.print(&v);
    }
    Some((out, images))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_and_caps() {
        assert_eq!(
            mentioned("see @src/main.rs, and @README.md. me@example.com @ @src/main.rs"),
            vec!["src/main.rs", "README.md"]
        );
        let text = "one\ntwo\nthree\n";
        assert_eq!(cap_text(text, 100), (text, false));
        assert_eq!(cap_text(text, 9), ("one\ntwo\n", true));
        assert_eq!(cap_text("é".repeat(10).as_str(), 3).0, "é");
        assert_eq!(size(999), "999 bytes");
        assert_eq!(size(1234), "1.2 KB");
        assert_eq!(size(3_200_000), "3.2 MB");
    }

    #[test]
    fn mentions_go_through_the_rules() {
        use crate::permissions::{Mode, Rules};
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("proj");
        std::fs::create_dir_all(&root).unwrap();
        let host = |allow: &[&str], deny: &[&str]| {
            let allow: Vec<String> = allow.iter().map(|s| s.to_string()).collect();
            let deny: Vec<String> = deny.iter().map(|s| s.to_string()).collect();
            ToolHost::new(
                crate::tools::Registry::builtin(),
                crate::tools::testing::context(&root),
                Rules::new(&allow, &deny).unwrap(),
                Mode::Ask,
                true,
            )
        };
        let inside = root.join("src/main.rs");
        let outside = d.path().join("elsewhere/notes.txt");
        let h = host(&[], &[]);
        assert!(matches!(decide(&h, &inside).0, Decision::Allow));
        match decide(&h, &outside) {
            (Decision::Ask(why), _) => assert!(why.starts_with("reads outside the project")),
            _ => panic!("a mention outside the project should ask"),
        }
        // An allow rule covers it; a deny rule refuses, inside too.
        let out = format!("{}/**", d.path().join("elsewhere").display());
        let h = host(&[&format!("read({out})")], &["read(src/**)"]);
        assert!(matches!(decide(&h, &outside).0, Decision::Allow));
        assert!(matches!(decide(&h, &inside).0, Decision::Deny(_)));
    }

    #[test]
    fn attachments_are_capped_scrubbed_and_asked_for() {
        use crate::permissions::{Mode, Rules};
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("proj");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("big.log"), "line\n".repeat(50_000)).unwrap();
        std::fs::write(root.join("blob.bin"), [0u8, 1, 2]).unwrap();
        std::fs::write(root.join("secret.env"), "TOKEN=sk-planted-value-123456\n").unwrap();
        std::fs::create_dir_all(d.path().join("else")).unwrap();
        std::fs::write(d.path().join("else/out.txt"), "outside text\n").unwrap();
        let ctx = crate::tools::testing::context(&root);
        ctx.secrets.set("TOKEN", "sk-planted-value-123456").unwrap();
        let host = ToolHost::new(
            crate::tools::Registry::builtin(),
            ctx,
            Rules::new(&[], &["read(blob.bin)".to_string()]).unwrap(),
            Mode::Ask,
            true,
        );
        let out = d.path().join("else/out.txt").display().to_string();
        let text = format!("see @src/main.rs @big.log @blob.bin @secret.env @src/ @{out} me@x.org");
        let (msg, shown) = build(&host, &text, &[]);
        assert!(msg.starts_with(&text));
        assert!(msg.contains("<file path=\"src/main.rs\">\nfn main() {}\n"));
        assert!(msg.contains("<file path=\"big.log\" note=\"the first 100.0 KB of 250.0 KB"));
        assert!(msg.contains("<folder path=\"src/\">\nmain.rs\n</folder>"));
        assert!(
            !msg.contains("sk-planted-value"),
            "a secret's value went out"
        );
        assert!(
            !msg.contains("outside text"),
            "outside the project without a yes"
        );
        assert_eq!(
            shown,
            vec![
                Shown::Ok("@src/main.rs · 1 line".into()),
                Shown::Note(
                    "@big.log · the first 100.0 KB of 250.0 KB (the model can read the rest)"
                        .into()
                ),
                Shown::Refused(
                    "@blob.bin · not attached: denied by the rule read(blob.bin)".into()
                ),
                Shown::Ok("@secret.env · 1 line".into()),
                Shown::Ok("@src/ · folder, 1 entry".into()),
                Shown::Refused(format!("@{out} · not attached: you said no")),
            ]
        );
        // A yes attaches it.
        let (msg, _) = build(&host, &text, std::slice::from_ref(&out));
        assert!(msg.contains("outside text"));
    }
}
