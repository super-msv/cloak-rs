//! `/export [FILE] [--full | --no-tools] [--plain | --passphrase | --to
//! age1...]`: the conversation as a Markdown file ([`crate::export`]):
//! credentials as `[credential NAME]`, tool output cut to its first lines
//! (`--full`: all of it; `--no-tools`: none). The file is sealed
//! ([`crate::sealed`], `.md.age`): to your own key in cloak's vault (or
//! `[privacy] export_recipient`), to a recipient you name, or with a
//! passphrase; `--plain` writes plain Markdown. A place outside the
//! project, a plain file, or a file that's there already, is asked about
//! first.

use std::path::{Path, PathBuf};

use super::{Command, Cx, Flow};
use crate::export::{self, Tools};
use crate::setup::App;
use crate::ui::dialogs::confirm;
use crate::ui::text::{St, paint};

/// `/export`.
pub const EXPORT: Command = Command {
    name: "export",
    aliases: &[],
    help: "save the conversation as Markdown, sealed (credentials redacted)",
    args: Some(choices),
    run: |cx, a| Box::pin(run(cx, a)),
};

fn choices(_: &App) -> Vec<(String, String)> {
    vec![
        ("--full".into(), "with all of each tool's output".into()),
        ("--no-tools".into(), "without tool output".into()),
        (
            "--passphrase".into(),
            "sealed with a passphrase (else to your own key)".into(),
        ),
        (
            "--to".into(),
            "--to age1...: sealed to someone's age key".into(),
        ),
        ("--plain".into(), "plain Markdown, not sealed".into()),
    ]
}

/// How the file is written.
#[derive(Clone, Debug, PartialEq, Eq)]
enum How {
    /// Sealed to your key, or the configured recipient.
    Own,
    /// Sealed with a passphrase, asked for.
    Passphrase,
    /// Sealed to this recipient.
    To(String),
    /// Plain Markdown.
    Plain,
}

/// The scrubber for everything known: every saved secret and key
/// cloak-code holds, and cloak-agents' credentials.
pub fn scrubber(app: &App) -> impl Fn(&str) -> String + use<> {
    export::scrubber(&app.secrets, app.agent.host.ctx.agents.egress().scrubber())
}

/// What the words say: the file (if any) and the tool output.
fn parse(args: &[String]) -> Result<(Option<String>, Tools, How), String> {
    let mut file = None;
    let mut tools = Tools::Cut(export::CUT_LINES);
    let mut how = How::Own;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--full" | "--tools" => tools = Tools::Full,
            "--no-tools" => tools = Tools::Leave,
            "--plain" => how = How::Plain,
            "--passphrase" => how = How::Passphrase,
            "--to" => match it.next() {
                Some(k) => how = How::To(k.clone()),
                None => return Err("--to needs an age recipient (age1...)".into()),
            },
            f if f.starts_with("--") => {
                return Err(format!(
                    "/export doesn't know {f}: --full, --no-tools, --plain, --passphrase or --to"
                ));
            }
            f if file.is_none() => file = Some(f.to_string()),
            _ => return Err("/export takes one file name".into()),
        }
    }
    Ok((file, tools, how))
}

/// Where `file` goes: relative to the folder you're in, `~` expanded;
/// with no name, a name from the title there.
fn target(app: &App, file: Option<&str>, scrub: &dyn Fn(&str) -> String) -> PathBuf {
    let cwd = &app.agent.session.cwd;
    let name = || export::file_name(&app.agent.session, scrub);
    match file {
        Some(f) => {
            let p = PathBuf::from(crate::tools::expand_home(f));
            let p = if p.is_absolute() { p } else { cwd.join(p) };
            if p.is_dir() { p.join(name()) } else { p }
        }
        None => cwd.join(name()),
    }
}

/// Whether `p` is inside `root` (its folder resolved, so `..` and links
/// don't fool it).
fn inside(p: &Path, root: &Path) -> bool {
    let dir = p.parent().unwrap_or(p);
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    dir.starts_with(root)
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, keys } = cx;
    let (file, tools, how) = match parse(&args) {
        Ok(x) => x,
        Err(e) => {
            ui.error(&e);
            return Flow::Continue;
        }
    };
    if app.agent.session.messages.is_empty() {
        ui.error("there's nothing to export yet");
        return Flow::Continue;
    }
    let scrub = scrubber(app);
    let mut path = target(app, file.as_deref(), &scrub);
    let plain = how == How::Plain;
    if !plain && path.extension().is_none_or(|e| e != "age") {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".age");
        path.set_file_name(name);
    }
    let to = match how {
        How::Plain => None,
        How::To(k) => Some(crate::sealed::To::Recipient(k)),
        How::Own => Some(match app.config.privacy.export_recipient.clone() {
            Some(k) => crate::sealed::To::Recipient(k),
            None => crate::sealed::To::Own,
        }),
        How::Passphrase => {
            if ui.plain() {
                ui.error(
                    "this terminal would show what you type: export to your own key (no option) \
                     or --to age1..., and open it with `cloak code export-open FILE`",
                );
                return Flow::Continue;
            }
            let mut f = crate::ui::picker::TextField::new("passphrase for the file (hidden)");
            f.mask = true;
            let Some(Some(p1)) = crate::ui::dialogs::pick(ui, keys, f).await else {
                return Flow::Continue;
            };
            let mut f = crate::ui::picker::TextField::new("the same again (hidden)");
            f.mask = true;
            let Some(Some(p2)) = crate::ui::dialogs::pick(ui, keys, f).await else {
                return Flow::Continue;
            };
            if p1 != p2 {
                ui.error("the passphrases differ: not exported");
                return Flow::Continue;
            }
            Some(crate::sealed::To::Passphrase(p1))
        }
    };
    if to == Some(crate::sealed::To::Own)
        && app.ephemeral
        && !crate::sealed::key_path(&app.settings).exists()
    {
        ui.error(
            "--ephemeral writes nothing to the settings folder, so there's no key of yours to \
             seal to yet: use --passphrase or --to age1..., or export once in a normal session",
        );
        return Flow::Continue;
    }
    if plain || !inside(&path, &app.root) {
        let mut q = vec![format!(
            "Write the conversation {}to {}?",
            if inside(&path, &app.root) {
                ""
            } else {
                "outside the project, "
            },
            path.display()
        )];
        q.push(if plain {
            "It's plain Markdown, not encrypted (credentials are redacted): anyone who can read \
             the file reads the conversation."
                .into()
        } else {
            "It's sealed (credentials are redacted too).".into()
        });
        if !confirm(ui, keys, q).await {
            ui.notice("Not exported.");
            return Flow::Continue;
        }
    }
    if path.exists()
        && !confirm(
            ui,
            keys,
            vec![format!("{} is there already: replace it?", path.display())],
        )
        .await
    {
        ui.notice("Not exported.");
        return Flow::Continue;
    }
    let md = export::markdown(&app.agent.session, tools, &scrub);
    let bytes = match &to {
        None => md.clone().into_bytes(),
        Some(t) => match crate::sealed::seal(md.as_bytes(), t, &app.settings) {
            Ok(b) => b,
            Err(e) => {
                ui.error(&format!("not exported: {e}"));
                return Flow::Continue;
            }
        },
    };
    if let Some(parent) = path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        ui.error(&format!("{}: {e}", parent.display()));
        return Flow::Continue;
    }
    match crate::tools::nofollow::write_private(&path, &bytes) {
        Ok(()) => {
            let pal = ui.pal;
            let shown = path
                .strip_prefix(&app.agent.session.cwd)
                .map(|p| p.to_path_buf())
                .unwrap_or(path.clone());
            ui.say(vec![
                format!(
                    "{} Exported to {} ({} lines, credentials redacted, {}).",
                    paint("✓", St::fg(pal.ok()), &pal),
                    shown.display(),
                    md.lines().count(),
                    match &to {
                        None => "plain Markdown".to_string(),
                        Some(crate::sealed::To::Own) =>
                            "sealed to your key: cloak code export-open FILE opens it".into(),
                        Some(crate::sealed::To::Recipient(_)) =>
                            "sealed to the recipient: `age -d` with their key opens it".into(),
                        Some(crate::sealed::To::Passphrase(_)) =>
                            "sealed with the passphrase: cloak code export-open FILE or `age -d` \
                             opens it"
                                .into(),
                    }
                ),
                paint(
                    &match tools {
                        Tools::Full => "With all tool output.".to_string(),
                        Tools::Cut(n) => {
                            format!(
                                "Tool output cut to {n} lines: --full for all, --no-tools for none."
                            )
                        }
                        Tools::Leave => "Without tool output.".to_string(),
                    },
                    St::dim(),
                    &pal,
                ),
            ]);
        }
        Err(e) => ui.error(&format!("{}: {e}", path.display())),
    }
    Flow::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse(&[]).unwrap(),
            (None, Tools::Cut(export::CUT_LINES), How::Own)
        );
        assert_eq!(
            parse(&s(&["out.md", "--full"])).unwrap(),
            (Some("out.md".into()), Tools::Full, How::Own)
        );
        assert_eq!(parse(&s(&["--plain"])).unwrap().2, How::Plain);
        assert_eq!(parse(&s(&["--passphrase"])).unwrap().2, How::Passphrase);
        assert_eq!(
            parse(&s(&["--to", "age1x"])).unwrap().2,
            How::To("age1x".into())
        );
        assert!(parse(&s(&["--to"])).is_err());
        assert_eq!(parse(&s(&["--no-tools"])).unwrap().1, Tools::Leave);
        assert!(parse(&s(&["--nope"])).is_err());
        assert!(parse(&s(&["a", "b"])).is_err());
    }

    #[test]
    fn inside_the_project() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("proj");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        assert!(inside(&root.join("x.md"), &root));
        assert!(inside(&root.join("sub/x.md"), &root));
        assert!(!inside(&root.join("../x.md"), &root));
        assert!(!inside(&d.path().join("x.md"), &root));
    }
}
