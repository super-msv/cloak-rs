//! A conversation as Markdown, for `/export`: your messages, the
//! answers, the tool calls with their output (whole, cut, or left out),
//! and the subagents' reports. Credentials never come out: every piece is
//! passed through the session's scrubber before it's cut or placed, and
//! the whole document once more, so a secret's value (as is, base64 or
//! percent-encoded) shows as `[credential NAME]`.
//!
//! ```
//! use std::path::Path;
//! use cloak_code::export::{self, Tools};
//! use cloak_code::model::Message;
//! use cloak_code::session::Session;
//!
//! let mut s = Session::new(Path::new("/work"), "ollama", "qwen3-coder");
//! s.messages.push(Message::user("deploy with token sk-live-12345678"));
//! s.messages.push(Message::assistant("Done."));
//! let scrub = |t: &str| t.replace("sk-live-12345678", "[credential DEPLOY]");
//! let md = export::markdown(&s, Tools::Cut(20), &scrub);
//! assert!(md.contains("deploy with token [credential DEPLOY]"));
//! assert!(!md.contains("sk-live"));
//! ```

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::model::{Block, Role};
use crate::session::Session;

/// What to do with tool output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tools {
    /// All of it.
    Full,
    /// At most this many lines of each.
    Cut(usize),
    /// None: only which tools ran.
    Leave,
}

/// The lines of tool output kept by default.
pub const CUT_LINES: usize = 20;

/// A fence for `text`: longer than any run of backticks in it.
fn fence(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

fn fenced(out: &mut String, text: &str, lang: &str) {
    let f = fence(text);
    let _ = writeln!(out, "{f}{lang}\n{}\n{f}\n", text.trim_end_matches('\n'));
}

/// `text` cut to `n` lines, with a note of how many more there were.
fn cut(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= n {
        return text.to_string();
    }
    format!(
        "{}\n… {} more lines",
        lines[..n].join("\n"),
        lines.len() - n
    )
}

/// A day as YYYY-MM-DD (UTC), from Unix seconds.
pub fn date(t: u64) -> String {
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = (t / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The scrubber `/export` and `/copy` use: every secret and key
/// cloak-code keeps (all loaded first), then cloak-agents' credentials
/// (`theirs`, the session's egress scrubber).
pub fn scrubber(
    secrets: &crate::secrets::Secrets,
    theirs: &cloak_agents::secrets::Scrubber,
) -> impl Fn(&str) -> String + use<> {
    let _ = secrets.load_all();
    let ours = secrets.scrubber();
    let theirs = theirs.clone();
    move |t: &str| theirs.scrub(&ours.scrub(t))
}

/// The session's title, scrubbed before it's shortened (so a secret cut
/// in two can't slip through).
pub fn title(s: &Session, scrub: &dyn Fn(&str) -> String) -> String {
    let mut clean = s.clone();
    clean.name = s.name.as_deref().map(scrub);
    if let Some(m) = clean
        .messages
        .iter_mut()
        .find(|m| m.role == Role::User && !m.text().starts_with("<system-note>"))
    {
        for b in &mut m.content {
            if let Block::Text { text } = b {
                *text = scrub(text);
            }
        }
    }
    clean.title()
}

/// A file name for the export: `cloak-code-TITLE-DATE.md`.
pub fn file_name(s: &Session, scrub: &dyn Fn(&str) -> String) -> String {
    let mut slug: String = title(s, scrub)
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug: String = slug.trim_matches('-').chars().take(40).collect();
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        format!("cloak-code-{}.md", date(s.updated))
    } else {
        format!("cloak-code-{slug}-{}.md", date(s.updated))
    }
}

/// The conversation `s` as Markdown, each piece passed through `scrub`
/// first (and the whole at the end).
pub fn markdown(s: &Session, tools: Tools, scrub: &dyn Fn(&str) -> String) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", title(s, scrub));
    let _ = writeln!(out, "- Session: `{}`", s.id);
    let _ = writeln!(out, "- Folder: `{}`", scrub(&s.cwd.to_string_lossy()));
    let _ = writeln!(out, "- Model: {} / {}", scrub(&s.provider), scrub(&s.model));
    let _ = writeln!(
        out,
        "- Started: {}, last changed {}",
        date(s.created),
        date(s.updated)
    );
    if let Some(f) = &s.forked_from {
        let _ = writeln!(out, "- Forked from: `{f}`");
    }
    let _ = writeln!(
        out,
        "- Credentials are shown as `[credential NAME]`, never their values.\n"
    );
    // Tool names by call id, for the results.
    let mut names: HashMap<&str, &str> = HashMap::new();
    for m in &s.messages {
        let text = m.text();
        if m.role == Role::User && text.starts_with("<system-note>") {
            continue;
        }
        let mut wrote_head = false;
        let mut head = |out: &mut String| {
            if !wrote_head {
                let who = match m.role {
                    Role::User => "You",
                    _ => "Assistant",
                };
                let _ = writeln!(out, "## {who}\n");
                wrote_head = true;
            }
        };
        for b in &m.content {
            match b {
                Block::Text { text } => {
                    let t = if m.role == Role::User {
                        crate::checkpoint::without_attachments(text)
                    } else {
                        text.clone()
                    };
                    if t.trim().is_empty() || t.starts_with("<system-note>") {
                        continue;
                    }
                    head(&mut out);
                    let _ = writeln!(out, "{}\n", scrub(t.trim_end()));
                    let attached: Vec<&str> = text
                        .match_indices("<file path=\"")
                        .filter_map(|(i, _)| {
                            let rest = &text[i + 12..];
                            rest.find('"').map(|e| &rest[..e])
                        })
                        .collect();
                    if !attached.is_empty() {
                        let _ = writeln!(out, "_Attached: {}_\n", scrub(&attached.join(", ")));
                    }
                }
                Block::Thinking { .. } => {}
                // The pixels stay out of the transcript: only the name.
                Block::Image { name, .. } => {
                    head(&mut out);
                    let name = if name.is_empty() { "image" } else { name };
                    let _ = writeln!(out, "_Image: {}_\n", scrub(name));
                }
                Block::ToolUse { id, name, input } => {
                    names.insert(id, name);
                    head(&mut out);
                    let args = scrub(&input.to_string());
                    let _ = writeln!(out, "**Tool: {name}**\n");
                    if tools != Tools::Leave {
                        fenced(&mut out, &args, "json");
                    }
                }
                Block::ToolResult {
                    id,
                    content,
                    is_error,
                } => {
                    // Under the call it answers: no heading of its own.
                    if tools == Tools::Leave {
                        continue;
                    }
                    let name = names.get(id.as_str()).copied().unwrap_or("tool");
                    let clean = scrub(content);
                    let shown = match tools {
                        Tools::Cut(n) => cut(&clean, n),
                        _ => clean,
                    };
                    let _ = writeln!(
                        out,
                        "_{name} {}:_\n",
                        if *is_error { "failed" } else { "returned" }
                    );
                    fenced(&mut out, &shown, "");
                }
            }
        }
    }
    if !s.subagents.is_empty() {
        let _ = writeln!(out, "## Subagents\n");
        for t in &s.subagents {
            let st = &t.status;
            let _ = writeln!(
                out,
                "### {} ({}): {}\n",
                st.agent,
                st.id,
                scrub(&st.description)
            );
            let report = scrub(st.summary.as_deref().unwrap_or("(no report)"));
            let report = match tools {
                Tools::Full => report,
                _ => cut(&report, 40),
            };
            let _ = writeln!(out, "{}\n", report.trim_end());
        }
    }
    scrub(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Message;
    use serde_json::json;
    use std::path::Path;

    fn session() -> Session {
        let mut s = Session::new(Path::new("/work"), "fake", "scripted");
        s.messages.push(Message::user(
            "use key ABCD-SECRET-9999 please\n\n<file path=\"notes.txt\">\nABCD-SECRET-9999\n</file>",
        ));
        s.messages.push(Message {
            role: Role::Assistant,
            content: vec![
                Block::Text {
                    text: "Running it.".into(),
                },
                Block::ToolUse {
                    id: "t1".into(),
                    name: "shell".into(),
                    input: json!({"command": "echo ABCD-SECRET-9999"}),
                },
            ],
        });
        let long: Vec<String> = (0..50).map(|i| format!("line {i}")).collect();
        s.messages.push(Message {
            role: Role::User,
            content: vec![Block::ToolResult {
                id: "t1".into(),
                content: format!("ABCD-SECRET-9999\n```\n{}", long.join("\n")),
                is_error: false,
            }],
        });
        s.messages
            .push(Message::user("<system-note>hidden</system-note>"));
        s.messages
            .push(Message::assistant("All [credential OLD] done."));
        s
    }

    #[test]
    fn credentials_stay_redacted() {
        let s = session();
        let scrub = |t: &str| t.replace("ABCD-SECRET-9999", "[credential DEPLOY]");
        for tools in [Tools::Full, Tools::Cut(5), Tools::Leave] {
            let md = markdown(&s, tools, &scrub);
            assert!(!md.contains("ABCD-SECRET"), "{tools:?}: {md}");
            assert!(md.contains("use key [credential DEPLOY] please"));
            assert!(md.contains("All [credential OLD] done."));
            assert!(!md.contains("hidden"));
            assert!(md.contains("_Attached: notes.txt_"));
        }
    }

    #[test]
    fn tool_output_options() {
        let s = session();
        let id = |t: &str| t.to_string();
        let full = markdown(&s, Tools::Full, &id);
        assert!(full.contains("line 49") && full.contains("**Tool: shell**"));
        // A fence longer than the backticks inside.
        assert!(full.contains("````\nABCD"));
        let cut = markdown(&s, Tools::Cut(5), &id);
        assert!(cut.contains("line 2") && !cut.contains("line 49"));
        assert!(cut.contains("… 47 more lines"));
        let none = markdown(&s, Tools::Leave, &id);
        assert!(none.contains("**Tool: shell**") && !none.contains("line 2"));
        assert!(!none.contains("echo"));
    }

    #[test]
    fn names_and_dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_798_000_000), "2026-12-23");
        let mut s = session();
        s.updated = 0;
        s.name = Some("Fix: the build!".into());
        let id = |t: &str| t.to_string();
        assert_eq!(file_name(&s, &id), "cloak-code-fix-the-build-1970-01-01.md");
        // A secret is scrubbed before the title is shortened: no half of
        // it is left.
        let mut s = session();
        s.messages[0] = Message::user(format!("{}SECRETSECRETSECRET", "x".repeat(55)));
        let scrub = |t: &str| t.replace("SECRETSECRETSECRET", "[credential S]");
        assert!(!markdown(&s, Tools::Leave, &scrub).contains("SECRET"));
        assert!(!file_name(&s, &scrub).contains("secret"));
    }
}
