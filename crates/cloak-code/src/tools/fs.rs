//! Files: read, write, edit, glob, grep (pure Rust, .gitignore
//! respected).

use std::path::Path;

use serde_json::{Value, json};

use super::{Context, Output, Tool, editor, field, nofollow, truncate_middle};
use crate::model::ToolSpec;
use crate::permissions::{Kind, protected_under};

/// Most lines `read` returns at once.
const READ_LINES: usize = 2000;
/// Longest line `read` returns whole.
const LINE_CHARS: usize = 2000;
/// Most results `glob` and `grep` return.
const RESULTS: usize = 200;

fn spec(name: &str, description: &str, schema: Value) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: description.into(),
        schema,
    }
}

/// A unified diff of a change, with paths.
pub fn diff(path: &str, before: &str, after: &str) -> String {
    similar::TextDiff::from_lines(before, after)
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{path}"), &format!("b/{path}"))
        .to_string()
}

/// Whether bytes look like a binary file.
fn binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8000).any(|&b| b == 0)
}

/// Whether a file came from outside (a downloads folder): reading it
/// taints the session.
pub(crate) fn from_outside(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        s == "downloads" || s == "téléchargements"
    })
}

/// Reads a file, with line numbers and ranges.
pub struct Read;

#[async_trait::async_trait]
impl Tool for Read {
    fn spec(&self) -> ToolSpec {
        spec(
            "read",
            "Read a text file. Lines come numbered (number, tab, line). Give `offset` (first \
             line, from 1) and `limit` for long files; at most 2000 lines at a time.",
            json!({"type": "object", "properties": {
                "path": {"type": "string", "description": "The file (relative to the project, or absolute)"},
                "offset": {"type": "integer", "description": "First line to read, from 1"},
                "limit": {"type": "integer", "description": "How many lines"},
            }, "required": ["path"]}),
        )
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn subject(&self, input: &Value, ctx: &Context) -> String {
        let p = input["path"].as_str().unwrap_or("");
        ctx.relative(&ctx.resolve(p))
    }

    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        outside_read(&ctx.resolve(input["path"].as_str().unwrap_or("")), ctx)
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        protected_under(
            &ctx.roots(),
            &ctx.resolve(input["path"].as_str().unwrap_or("")),
            false,
        )
    }

    // The file it really reads is pinned when it's checked: a link
    // swapped in afterwards (by a background job, say) can't send the
    // read elsewhere.
    fn pin(&self, input: &Value, ctx: &Context) -> Option<String> {
        Write.pin(input, ctx)
    }

    fn summary(&self, input: &Value) -> String {
        format!("Read {}", input["path"].as_str().unwrap_or("?"))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let path = match field(&input, "path") {
            Ok(p) => ctx.resolve(p),
            Err(e) => return e,
        };
        // Read where it was checked, following no link on the way: one
        // put there since fails the read.
        let real = target(&input, ctx);
        let bytes = match tokio::task::spawn_blocking(move || super::nofollow::read(&real)).await {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Output::error(super::nofollow::explain(&path, &e)),
            Err(e) => return Output::error(format!("{}: {e}", path.display())),
        };
        // An image goes to the model as one (pixels only: its metadata
        // is taken off), for models that take images.
        if crate::images::sniff(&bytes).is_some() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            return match crate::images::prepare(&bytes, &name) {
                Ok(img) => Output {
                    untrusted: from_outside(&path),
                    ..Output::ok(format!(
                        "{}: an image, {}×{} ({}); it follows.",
                        ctx.relative(&path),
                        img.original.0,
                        img.original.1,
                        img.describe()
                    ))
                }
                .with_images(vec![img]),
                Err(e) => Output::error(e),
            };
        }
        if binary(&bytes) {
            return Output::error(format!(
                "{} is a binary file ({} bytes)",
                path.display(),
                bytes.len()
            ));
        }
        // An editor driving the session: what it shows (unsaved changes).
        let bytes = editor::text_of(&path, bytes).await;
        let text = String::from_utf8_lossy(&bytes);
        let offset = input["offset"].as_u64().unwrap_or(1).max(1) as usize;
        let limit = (input["limit"].as_u64().unwrap_or(READ_LINES as u64) as usize).min(READ_LINES);
        let total = text.lines().count();
        let mut out = String::new();
        for (i, line) in text.lines().enumerate().skip(offset - 1).take(limit) {
            let line: String = if line.chars().count() > LINE_CHARS {
                line.chars().take(LINE_CHARS).collect::<String>() + "…"
            } else {
                line.to_string()
            };
            out.push_str(&format!("{:>6}\t{line}\n", i + 1));
        }
        if total == 0 {
            out = "(empty file)".into();
        } else if offset - 1 + limit < total {
            out.push_str(&format!(
                "\n({} of {total} lines shown; read on with offset {})",
                limit,
                offset + limit
            ));
        }
        Output {
            untrusted: from_outside(&path),
            ..Output::ok(out)
        }
    }
}

/// Why reading `p` asks: it's outside the project and the folders added
/// with `--add-dir` (secrets live in the home folder).
pub(crate) fn outside_read(p: &Path, ctx: &Context) -> Option<String> {
    (!ctx.inside(p)).then(|| format!("reads outside the project ({})", p.display()))
}

/// The folder a `glob` or `grep` searches (the project by default).
fn searched(input: &Value, ctx: &Context) -> std::path::PathBuf {
    match input["path"].as_str() {
        Some(p) if !p.is_empty() => ctx.resolve(p),
        _ => ctx.cwd.clone(),
    }
}

/// Where a write or edit of `input`'s path really lands: the target
/// pinned at the permission check ([`Tool::pin`], kept beside the input
/// where nothing the model sends can set it), or, without one, where the
/// path leads now (links followed).
fn target(input: &Value, ctx: &Context) -> std::path::PathBuf {
    match super::pinned_target() {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            crate::permissions::resolve_links(&ctx.resolve(input["path"].as_str().unwrap_or("")))
        }
    }
}

/// Why changing `input`'s path is protected: as written, or where it
/// really leads.
fn protected_edit(input: &Value, ctx: &Context) -> Option<String> {
    let roots = ctx.roots();
    protected_under(
        &roots,
        &ctx.resolve(input["path"].as_str().unwrap_or("")),
        true,
    )
    .or_else(|| protected_under(&roots, &target(input, ctx), true))
}

/// Writes a whole file.
pub struct Write;

#[async_trait::async_trait]
impl Tool for Write {
    fn spec(&self) -> ToolSpec {
        spec(
            "write",
            "Write a whole file, creating it (and its folders) or replacing it. For changes to an \
             existing file, prefer `edit`; read a file before replacing it.",
            json!({"type": "object", "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            }, "required": ["path", "content"]}),
        )
    }

    fn kind(&self) -> Kind {
        Kind::Edit
    }

    fn subject(&self, input: &Value, ctx: &Context) -> String {
        ctx.relative(&ctx.resolve(input["path"].as_str().unwrap_or("")))
    }

    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        let p = ctx.resolve(input["path"].as_str().unwrap_or(""));
        let t = target(input, ctx);
        if !ctx.inside(&p) {
            return Some(format!("writes outside the project ({})", p.display()));
        }
        (!ctx.inside(&t)).then(|| {
            format!(
                "writes outside the project ({}, through a link at {})",
                t.display(),
                p.display()
            )
        })
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        protected_edit(input, ctx)
    }

    fn pin(&self, input: &Value, ctx: &Context) -> Option<String> {
        input["path"].as_str()?;
        Some(target(input, ctx).to_string_lossy().into_owned())
    }

    fn summary(&self, input: &Value) -> String {
        format!("Write {}", input["path"].as_str().unwrap_or("?"))
    }

    fn preview(&self, input: &Value, ctx: &Context) -> Option<String> {
        let p = ctx.resolve(input["path"].as_str()?);
        // The file that would change (the pinned target).
        let before = std::fs::read_to_string(target(input, ctx)).unwrap_or_default();
        Some(diff(&ctx.relative(&p), &before, input["content"].as_str()?))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let (shown, content) = match (field(&input, "path"), field(&input, "content")) {
            (Ok(p), Ok(c)) => (ctx.resolve(p), c.to_string()),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        // Exactly where the check decided, no link followed on the way.
        let path = target(&input, ctx);
        let before = nofollow::read(&path).ok();
        if let Err(e) = editor::write(&path, content.as_bytes()).await {
            return Output::error(nofollow::explain(&shown, &e));
        }
        let rel = ctx.relative(&shown);
        let old = before
            .as_deref()
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        let shown = diff(&rel, &old, &content);
        editor::changed(&path, before.as_deref(), &content);
        ctx.journal.lock().unwrap().record(&path, before.clone());
        let verb = if before.is_some() {
            "replaced"
        } else {
            "created"
        };
        Output::ok(format!("{verb} {rel} ({} lines)", content.lines().count())).show(shown)
    }
}

/// Replaces an exact string in a file.
pub struct Edit;

impl Edit {
    /// The file's new text, or why the edit can't be made.
    pub(crate) fn apply(text: &str, input: &Value) -> Result<String, String> {
        let old = input["old_string"].as_str().ok_or("missing `old_string`")?;
        let new = input["new_string"].as_str().ok_or("missing `new_string`")?;
        let all = input["replace_all"].as_bool().unwrap_or(false);
        if old.is_empty() {
            return Err("`old_string` is empty: use `write` to create a file".into());
        }
        if old == new {
            return Err("`old_string` and `new_string` are the same".into());
        }
        let n = text.matches(old).count();
        match (n, all) {
            (0, _) => Err(
                "`old_string` isn't in the file: read it again and copy the text exactly \
                 (spaces and indentation included)"
                    .into(),
            ),
            (1, _) | (_, true) => Ok(text.replace(old, new)),
            (n, false) => Err(format!(
                "`old_string` is in the file {n} times: include more of the surrounding text \
                 so it's unique, or set `replace_all`"
            )),
        }
    }
}

#[async_trait::async_trait]
impl Tool for Edit {
    fn spec(&self) -> ToolSpec {
        spec(
            "edit",
            "Replace exact text in a file. `old_string` must appear exactly once (include \
             enough context to make it unique), unless `replace_all` is set. Read the file \
             first; match its indentation exactly.",
            json!({"type": "object", "properties": {
                "path": {"type": "string"},
                "old_string": {"type": "string"},
                "new_string": {"type": "string"},
                "replace_all": {"type": "boolean"},
            }, "required": ["path", "old_string", "new_string"]}),
        )
    }

    fn kind(&self) -> Kind {
        Kind::Edit
    }

    fn subject(&self, input: &Value, ctx: &Context) -> String {
        ctx.relative(&ctx.resolve(input["path"].as_str().unwrap_or("")))
    }

    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        Write.risky(input, ctx)
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        Write.protected(input, ctx)
    }

    fn pin(&self, input: &Value, ctx: &Context) -> Option<String> {
        Write.pin(input, ctx)
    }

    fn summary(&self, input: &Value) -> String {
        format!("Edit {}", input["path"].as_str().unwrap_or("?"))
    }

    fn preview(&self, input: &Value, ctx: &Context) -> Option<String> {
        let p = ctx.resolve(input["path"].as_str()?);
        let before = std::fs::read_to_string(target(input, ctx)).ok()?;
        let after = Edit::apply(&before, input).ok()?;
        Some(diff(&ctx.relative(&p), &before, &after))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let shown = match field(&input, "path") {
            Ok(p) => ctx.resolve(p),
            Err(e) => return e,
        };
        let path = target(&input, ctx);
        let disk = match nofollow::read(&path) {
            Ok(b) => b,
            Err(e) => return Output::error(nofollow::explain(&shown, &e)),
        };
        // An editor that writes the file has its text edited (unsaved
        // changes kept); the checkpoint keeps what was on disk.
        let before = match editor::current() {
            Some(e) if e.writes() => editor::text_of(&path, disk.clone()).await,
            _ => disk.clone(),
        };
        let Ok(text) = String::from_utf8(before) else {
            return Output::error(format!("{} isn't UTF-8 text", path.display()));
        };
        let after = match Edit::apply(&text, &input) {
            Ok(a) => a,
            Err(e) => return Output::error(e),
        };
        if let Err(e) = editor::write(&path, after.as_bytes()).await {
            return Output::error(nofollow::explain(&shown, &e));
        }
        editor::changed(&path, Some(text.as_bytes()), &after);
        ctx.journal.lock().unwrap().record(&path, Some(disk));
        let rel = ctx.relative(&shown);
        Output::ok(format!("edited {rel}")).show(diff(&rel, &text, &after))
    }
}

/// A walk of `dir` that respects .gitignore (and skips `.git`).
fn walk(dir: &Path) -> ignore::Walk {
    ignore::WalkBuilder::new(dir)
        .hidden(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build()
}

/// Finds files by glob.
pub struct Glob;

#[async_trait::async_trait]
impl Tool for Glob {
    fn spec(&self) -> ToolSpec {
        spec(
            "glob",
            "Find files by name pattern (like `**/*.rs` or `src/**/test_*.py`), newest first. \
             Files ignored by .gitignore are left out.",
            json!({"type": "object", "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string", "description": "Folder to search (default: the project)"},
            }, "required": ["pattern"]}),
        )
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn subject(&self, input: &Value, ctx: &Context) -> String {
        ctx.relative(&searched(input, ctx))
    }

    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        outside_read(&searched(input, ctx), ctx)
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        protected_under(&ctx.roots(), &searched(input, ctx), false)
    }

    fn summary(&self, input: &Value) -> String {
        format!("Glob {}", input["pattern"].as_str().unwrap_or("?"))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let pattern = match field(&input, "pattern") {
            Ok(p) => p.to_string(),
            Err(e) => return e,
        };
        let dir = ctx.resolve(input["path"].as_str().unwrap_or("."));
        let matcher = match globset::GlobBuilder::new(&pattern)
            .literal_separator(true)
            .build()
        {
            Ok(g) => g.compile_matcher(),
            Err(e) => return Output::error(format!("bad pattern: {e}")),
        };
        let cancel = ctx.cancel.clone();
        let found = tokio::task::spawn_blocking(move || {
            let mut found = Vec::new();
            for entry in walk(&dir).flatten() {
                if cancel.is_cancelled() {
                    break;
                }
                if !entry.file_type().is_some_and(|t| t.is_file()) {
                    continue;
                }
                let rel = entry.path().strip_prefix(&dir).unwrap_or(entry.path());
                if matcher.is_match(rel) {
                    let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
                    found.push((mtime, entry.path().to_path_buf()));
                }
            }
            found
        })
        .await
        .unwrap_or_default();
        let mut found = found;
        found.sort_by_key(|f| std::cmp::Reverse(f.0));
        let total = found.len();
        let mut out: Vec<String> = found
            .into_iter()
            .take(RESULTS)
            .map(|(_, p)| ctx.relative(&p))
            .collect();
        if out.is_empty() {
            return Output::ok("no files match");
        }
        if total > RESULTS {
            out.push(format!("({total} files match; the first {RESULTS} shown)"));
        }
        Output::ok(out.join("\n"))
    }
}

/// Searches file contents with a regular expression.
pub struct Grep;

#[async_trait::async_trait]
impl Tool for Grep {
    fn spec(&self) -> ToolSpec {
        spec(
            "grep",
            "Search file contents with a regular expression (Rust regex syntax). Files ignored \
             by .gitignore are left out. `output`: `content` (matching lines with numbers, the \
             default), `files` (just file names) or `count`.",
            json!({"type": "object", "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string", "description": "File or folder (default: the project)"},
                "glob": {"type": "string", "description": "Only files matching this, like `*.rs`"},
                "ignore_case": {"type": "boolean"},
                "output": {"type": "string", "enum": ["content", "files", "count"]},
                "context": {"type": "integer", "description": "Lines of context around matches"},
            }, "required": ["pattern"]}),
        )
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn subject(&self, input: &Value, ctx: &Context) -> String {
        ctx.relative(&searched(input, ctx))
    }

    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        outside_read(&searched(input, ctx), ctx)
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        protected_under(&ctx.roots(), &searched(input, ctx), false)
    }

    fn summary(&self, input: &Value) -> String {
        format!("Grep {}", input["pattern"].as_str().unwrap_or("?"))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let pattern = match field(&input, "pattern") {
            Ok(p) => p.to_string(),
            Err(e) => return e,
        };
        let re = match regex::RegexBuilder::new(&pattern)
            .case_insensitive(input["ignore_case"].as_bool().unwrap_or(false))
            .build()
        {
            Ok(r) => r,
            Err(e) => return Output::error(format!("bad pattern: {e}")),
        };
        let glob = match input["glob"].as_str() {
            Some(g) => match globset::Glob::new(g) {
                Ok(g) => Some(g.compile_matcher()),
                Err(e) => return Output::error(format!("bad glob: {e}")),
            },
            None => None,
        };
        let mode = input["output"].as_str().unwrap_or("content").to_string();
        let context = input["context"].as_u64().unwrap_or(0).min(10) as usize;
        let start = ctx.resolve(input["path"].as_str().unwrap_or("."));
        let ctx2 = ctx.clone();
        let cancel = ctx.cancel.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut lines: Vec<String> = Vec::new();
            let mut more = false;
            for entry in walk(&start).flatten() {
                if cancel.is_cancelled() || lines.len() >= RESULTS {
                    more = more || lines.len() >= RESULTS;
                    break;
                }
                if !entry.file_type().is_some_and(|t| t.is_file()) {
                    continue;
                }
                let p = entry.path();
                if let Some(g) = &glob
                    && !g.is_match(p.file_name().unwrap_or_default())
                    && !g.is_match(p.strip_prefix(&start).unwrap_or(p))
                {
                    continue;
                }
                let Ok(bytes) = std::fs::read(p) else {
                    continue;
                };
                if binary(&bytes) {
                    continue;
                }
                let text = String::from_utf8_lossy(&bytes);
                let rel = ctx2.relative(p);
                let file_lines: Vec<&str> = text.lines().collect();
                let hits: Vec<usize> = file_lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| re.is_match(l))
                    .map(|(i, _)| i)
                    .collect();
                if hits.is_empty() {
                    continue;
                }
                match mode.as_str() {
                    "files" => lines.push(rel),
                    "count" => lines.push(format!("{rel}:{}", hits.len())),
                    _ => {
                        let mut shown = std::collections::BTreeSet::new();
                        for &h in &hits {
                            for i in
                                h.saturating_sub(context)..(h + context + 1).min(file_lines.len())
                            {
                                shown.insert(i);
                            }
                        }
                        for i in shown {
                            let sep = if hits.contains(&i) { ':' } else { '-' };
                            let l: String = file_lines[i].chars().take(500).collect();
                            lines.push(format!("{rel}{sep}{}{sep}{l}", i + 1));
                            if lines.len() >= RESULTS {
                                more = true;
                                break;
                            }
                        }
                    }
                }
            }
            (lines, more)
        })
        .await;
        let (lines, more) = out.unwrap_or_default();
        if lines.is_empty() {
            return Output::ok("no matches");
        }
        let mut text = lines.join("\n");
        if more {
            text.push_str(&format!(
                "\n(stopped at {RESULTS} results: narrow the search)"
            ));
        }
        Output::ok(truncate_middle(&text, 30_000))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::testing::context;

    /// A link swapped between the check and the read (a background job
    /// can do that) doesn't send the read elsewhere: it reads the file
    /// checked, or fails.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_swapped_after_the_check_isnt_followed() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "SECRET").unwrap();
        std::fs::create_dir_all(outside.path().join("dir")).unwrap();
        std::fs::write(outside.path().join("dir/a.txt"), "SECRET").unwrap();
        std::fs::write(root.join("ok.txt"), "fine").unwrap();
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/a.txt"), "fine").unwrap();
        symlink(root.join("ok.txt"), root.join("l")).unwrap();
        let ctx = context(&root);
        // The link itself is swapped.
        let input = json!({"path": "l"});
        let pin = Read.pin(&input, &ctx);
        assert_eq!(
            pin.as_deref(),
            Some(&*root.join("ok.txt").to_string_lossy())
        );
        std::fs::remove_file(root.join("l")).unwrap();
        symlink(outside.path().join("secret"), root.join("l")).unwrap();
        let out = crate::tools::run_pinned(pin, Read.run(input, &ctx)).await;
        assert!(!out.content.contains("SECRET"), "{}", out.content);
        assert!(out.content.contains("fine"), "{}", out.content);
        // A folder on the way becomes a link.
        let input = json!({"path": "dir/a.txt"});
        let pin = Read.pin(&input, &ctx);
        std::fs::rename(root.join("dir"), root.join("dir.old")).unwrap();
        symlink(outside.path().join("dir"), root.join("dir")).unwrap();
        let out = crate::tools::run_pinned(pin, Read.run(input, &ctx)).await;
        assert!(!out.content.contains("SECRET"), "{}", out.content);
        assert!(
            out.is_error && out.content.contains("link"),
            "{}",
            out.content
        );
    }

    #[tokio::test]
    async fn read_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let text: String = (1..=10).map(|i| format!("line {i}\n")).collect();
        std::fs::write(dir.path().join("f.txt"), text).unwrap();
        let ctx = context(dir.path());
        let out = Read
            .run(json!({"path": "f.txt", "offset": 3, "limit": 2}), &ctx)
            .await;
        assert!(!out.is_error);
        assert!(
            out.content.starts_with("     3\tline 3\n     4\tline 4\n"),
            "{}",
            out.content
        );
        assert!(out.content.contains("offset 5"));
        let out = Read.run(json!({"path": "nope"}), &ctx).await;
        assert!(out.is_error);
        std::fs::write(dir.path().join("b"), [0u8, 1, 2]).unwrap();
        assert!(Read.run(json!({"path": "b"}), &ctx).await.is_error);
    }

    #[tokio::test]
    async fn edit_needs_a_unique_match_and_shows_a_diff() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.rs");
        std::fs::write(&f, "fn a() {}\nfn b() {}\nfn a() {}\n").unwrap();
        let ctx = context(dir.path());
        let out = Edit
            .run(
                json!({"path": "a.rs", "old_string": "fn a() {}", "new_string": "fn c() {}"}),
                &ctx,
            )
            .await;
        assert!(
            out.is_error && out.content.contains("2 times"),
            "{}",
            out.content
        );
        let out = Edit
            .run(
                json!({"path": "a.rs", "old_string": "fn x", "new_string": "y"}),
                &ctx,
            )
            .await;
        assert!(out.is_error && out.content.contains("isn't in the file"));
        let input = json!({"path": "a.rs", "old_string": "fn b() {}", "new_string": "fn bee() {}"});
        let preview = Edit.preview(&input, &ctx).unwrap();
        let out = Edit.run(input, &ctx).await;
        assert!(!out.is_error, "{}", out.content);
        let d = out.display.unwrap();
        assert_eq!(d, preview);
        assert!(d.contains("-fn b() {}") && d.contains("+fn bee() {}") && d.contains("a/a.rs"));
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "fn a() {}\nfn bee() {}\nfn a() {}\n"
        );
        let out = Edit
            .run(json!({"path": "a.rs", "old_string": "fn a", "new_string": "fn z", "replace_all": true}), &ctx)
            .await;
        assert!(!out.is_error);
        assert_eq!(ctx.journal.lock().unwrap().len(), 2);
        ctx.journal.lock().unwrap().undo().unwrap();
        ctx.journal.lock().unwrap().undo().unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "fn a() {}\nfn b() {}\nfn a() {}\n"
        );
    }

    #[tokio::test]
    async fn write_creates_folders() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let out = Write
            .run(json!({"path": "x/y/z.txt", "content": "hi\n"}), &ctx)
            .await;
        assert!(!out.is_error && out.content.starts_with("created x/y/z.txt"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("x/y/z.txt")).unwrap(),
            "hi\n"
        );
        assert!(Write.risky(&json!({"path": "/etc/x"}), &ctx).is_some());
        assert!(Write.risky(&json!({"path": "a"}), &ctx).is_none());
    }

    #[tokio::test]
    async fn glob_and_grep_respect_gitignore() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("target")).unwrap();
        std::fs::create_dir(d.join(".git")).unwrap();
        std::fs::write(d.join(".gitignore"), "target/\n").unwrap();
        std::fs::write(d.join("src/main.rs"), "fn main() {\n    hello();\n}\n").unwrap();
        std::fs::write(d.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
        std::fs::write(d.join("target/out.rs"), "fn hello() {}\n").unwrap();
        let ctx = context(d);
        let out = Glob.run(json!({"pattern": "**/*.rs"}), &ctx).await;
        assert!(
            out.content.contains("src/main.rs") && !out.content.contains("target"),
            "{}",
            out.content
        );
        let out = Grep.run(json!({"pattern": "hel+o"}), &ctx).await;
        assert!(
            out.content.contains("src/main.rs:2:    hello();"),
            "{}",
            out.content
        );
        assert!(!out.content.contains("target"));
        let out = Grep
            .run(
                json!({"pattern": "hello", "output": "files", "glob": "lib.rs"}),
                &ctx,
            )
            .await;
        assert_eq!(out.content, "src/lib.rs");
        let out = Grep.run(json!({"pattern": "("}), &ctx).await;
        assert!(out.is_error);
    }

    #[test]
    fn sensitive_and_outside_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        let extra = dir.path().join("extra");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&extra).unwrap();
        let mut ctx = context(&root);
        if let Ok(home) = std::env::var("HOME") {
            let key = json!({"path": format!("{home}/.ssh/id_ed25519")});
            assert!(Read.protected(&key, &ctx).is_some());
            assert!(Grep.protected(&key, &ctx).is_some());
        }
        let inside = json!({"path": "src/a.rs"});
        let out = json!({"path": extra.join("b.rs").display().to_string()});
        assert!(Read.risky(&inside, &ctx).is_none());
        assert!(
            Read.risky(&out, &ctx)
                .unwrap()
                .starts_with("reads outside the project")
        );
        assert!(
            Glob.risky(&json!({"pattern": "*", "path": "/etc"}), &ctx)
                .is_some()
        );
        assert!(Glob.risky(&json!({"pattern": "*"}), &ctx).is_none());
        // --add-dir makes a folder part of the session's.
        ctx.dirs = std::sync::Arc::new(vec![extra.clone()]);
        assert!(Read.risky(&out, &ctx).is_none());
        assert!(Write.risky(&out, &ctx).is_none());
        // Protected paths: edits in .git and friends.
        assert!(
            Write
                .protected(&json!({"path": ".git/hooks/pre-commit"}), &ctx)
                .is_some()
        );
        assert!(
            Edit.protected(&json!({"path": ".claude/settings.json"}), &ctx)
                .is_some()
        );
        assert!(
            Write
                .protected(&json!({"path": "src/x.rs"}), &ctx)
                .is_none()
        );
        assert!(from_outside(Path::new("/home/u/Downloads/x.txt")));
    }

    #[cfg(unix)]
    fn host(dir: &Path, mode: crate::permissions::Mode) -> std::sync::Arc<crate::agent::ToolHost> {
        crate::agent::ToolHost::new(
            crate::tools::Registry::builtin(),
            context(dir),
            crate::permissions::Rules::default(),
            mode,
            false,
        )
    }

    #[cfg_attr(not(unix), allow(dead_code))] // its tests run on Unix
    async fn call(h: &crate::agent::ToolHost, name: &str, input: Value) -> Output {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let c = tokio_util::sync::CancellationToken::new();
        h.run("1", name, input, &tx, &c).await
    }

    /// The audit's PoC 1: a link `g -> .git` doesn't get `write g/config`
    /// past the protected-path question, in any mode (nobody can answer
    /// here, so it's refused); nor does a case variant or an edit.
    #[cfg(unix)]
    #[tokio::test]
    async fn links_and_case_variants_dont_reach_protected_files() {
        use crate::permissions::Mode;
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        std::os::unix::fs::symlink(".git", root.join("g")).unwrap();
        for mode in [Mode::AcceptEdits, Mode::Auto] {
            let h = host(&root, mode);
            for (tool, input) in [
                (
                    "write",
                    json!({"path": "g/config", "content": "[core]\n\tfsmonitor = x\n"}),
                ),
                (
                    "edit",
                    json!({"path": "g/config", "old_string": "[core]", "new_string": "[core]\n\tfsmonitor = x"}),
                ),
                ("write", json!({"path": ".GIT/config", "content": "x"})),
                (
                    "write",
                    json!({"path": "g/hooks/pre-commit", "content": "x"}),
                ),
            ] {
                let out = call(&h, tool, input).await;
                assert!(
                    out.is_error && out.content.contains("not run"),
                    "{mode:?} {tool}: {}",
                    out.content
                );
            }
            // An ordinary file still goes through.
            let out = call(
                &h,
                "write",
                json!({"path": "src/a.rs", "content": "fn a() {}"}),
            )
            .await;
            assert!(!out.is_error, "{}", out.content);
        }
        assert_eq!(
            std::fs::read_to_string(root.join(".git/config")).unwrap(),
            "[core]\n"
        );
        assert!(!root.join(".git/hooks/pre-commit").exists());
    }

    /// A pinned target can't come from the model: `_pinned_target` (or
    /// any internal `_` key) in a write's input is dropped, so the file
    /// written is the one the rules, the summary and the preview name.
    #[tokio::test]
    async fn a_pin_from_the_model_is_ignored() {
        use crate::permissions::{Mode, Rules};
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/y.rs"), "keep").unwrap();
        let target = root.join("src/y.rs").to_string_lossy().into_owned();
        let rules = Rules::new(&[], &["edit(src/**)".to_string()]).unwrap();
        let h = crate::agent::ToolHost::new(
            crate::tools::Registry::builtin(),
            context(&root),
            rules,
            Mode::AcceptEdits,
            false,
        );
        for (tool, input) in [
            (
                "write",
                json!({"path": "docs/x.md", "content": "new", "_pinned_target": target}),
            ),
            (
                "edit",
                json!({"path": "docs/x.md", "old_string": "new", "new_string": "newer",
                       "_pinned_target": target, "_other": 1}),
            ),
        ] {
            let out = call(&h, tool, input).await;
            assert!(!out.is_error, "{tool}: {}", out.content);
        }
        assert_eq!(
            std::fs::read_to_string(root.join("src/y.rs")).unwrap(),
            "keep"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("docs/x.md")).unwrap(),
            "newer"
        );
        // The deny rule still holds for the file itself.
        let out = call(
            &h,
            "write",
            json!({"path": "src/y.rs", "content": "x", "_pinned_target": root.join("docs/x.md")}),
        )
        .await;
        assert!(
            out.is_error && out.content.contains("not run"),
            "{}",
            out.content
        );
        assert_eq!(
            std::fs::read_to_string(root.join("src/y.rs")).unwrap(),
            "keep"
        );
        // Internal keys go; ones the tool's schema names stay.
        let spec = crate::model::ToolSpec {
            name: "t".into(),
            description: String::new(),
            schema: json!({"properties": {"_meta": {}}}),
        };
        let v = crate::tools::without_internal(
            json!({"_meta": 1, "_pinned_target": "/x", "a": 2}),
            &spec,
        );
        assert_eq!(v, json!({"_meta": 1, "a": 2}));
    }

    /// A link swapped in after the check: the write goes where the check
    /// decided, or fails; never through the new link.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_swapped_in_after_the_check_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let base = crate::permissions::resolve_links(d.path());
        let (root, outside) = (base.join("proj"), base.join("outside"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("rc"), "safe").unwrap();
        let ctx = context(&root);
        let input = json!({"path": "out", "content": "pwned"});
        // Checked while `out` didn't exist: pinned to root/out.
        let pin = Write.pin(&input, &ctx);
        crate::tools::with_pin(pin.clone(), || {
            assert!(Write.protected(&input, &ctx).is_none());
            assert!(Write.risky(&input, &ctx).is_none());
        });
        // Then a link appears.
        std::os::unix::fs::symlink(outside.join("rc"), root.join("out")).unwrap();
        let out = crate::tools::run_pinned(pin, Write.run(input.clone(), &ctx)).await;
        assert!(
            out.is_error && out.content.contains("link"),
            "{}",
            out.content
        );
        assert_eq!(std::fs::read_to_string(outside.join("rc")).unwrap(), "safe");
        // Without a pin (resolved now), it's seen as outside.
        assert!(Write.risky(&input, &ctx).is_some());
    }
}
