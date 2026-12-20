//! Checkpoints: what each of your messages changed in the project, so
//! `/rewind` (or Esc Esc on an empty prompt) can put the files, the
//! conversation or both back to how they were before it, and `/undo` can
//! take back the last turn's file changes.
//!
//! A checkpoint opens when you send a message ([`Journal::begin`]). It
//! keeps where the conversation was and, for every file a tool then
//! writes, edits, creates or deletes, the file's content before and a
//! fingerprint (SHA-256) after. The fingerprint is how a restore notices
//! a file changed outside cloak-code since: such files are left alone.
//!
//! Commands can't be followed write by write. Around each one the project
//! is scanned (sizes and modification times, respecting `.gitignore`;
//! small files' contents are held in memory between commands), and what
//! changed is recorded too, as well as it can be: a file the scan hadn't
//! read before can't be put back, which is why rewinding says that
//! changes made by commands may not be fully restorable.
//!
//! Checkpoints are stored encrypted in cloak's vault, next to the session
//! (`code/checkpoints/SESSION/`, under the `code` key), so they survive
//! `/resume` and `-c`. Each distinct content is stored once, under a
//! random name; files outside the project, binary files and files over
//! [`MAX_FILE`] are noted, not stored. A session keeps at most
//! [`MAX_CHECKPOINTS`] checkpoints and [`MAX_BYTES`] of contents (the
//! oldest go first), and only the newest [`MAX_SESSIONS`] sessions (of
//! the last 30 days) keep theirs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use cloak_reqwest::vault;

use crate::model::{Block, Message, Role};

/// The biggest file whose earlier content is kept.
pub const MAX_FILE: u64 = 2 << 20;
/// The most file content a session's checkpoints keep (and that one turn
/// may add).
pub const MAX_BYTES: u64 = 64 << 20;
/// The most checkpoints a session keeps.
pub const MAX_CHECKPOINTS: usize = 100;
/// The most sessions that keep checkpoints.
pub const MAX_SESSIONS: usize = 50;
/// Sessions older than this lose their checkpoints (seconds).
const MAX_AGE: u64 = 30 * 86_400;
/// A project with more files than this isn't scanned around commands.
pub const SCAN_FILES: usize = 20_000;
/// The most file content held in memory between commands.
const CACHE_BYTES: u64 = 64 << 20;
/// Files bigger than this are fingerprinted by size and time, not read.
const HASH_MAX: u64 = 64 << 20;

/// What a file was before a change.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Before {
    /// It didn't exist.
    Missing,
    /// This content (its SHA-256), kept.
    Kept {
        /// The content's SHA-256, hex.
        hash: String,
    },
    /// It existed, but its content wasn't kept: why.
    NotKept {
        /// Why ("binary", "too big to keep (3.1 MB)").
        why: String,
    },
}

/// One file changed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    /// The file.
    pub path: PathBuf,
    /// What it was before.
    pub before: Before,
    /// Its fingerprint after (`None`: it was gone).
    pub after: Option<String>,
    /// The command that changed it, when it wasn't a file tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// A command's change captured exactly (overlay rewind), not found
    /// by a scan: its earlier content is known for certain.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exact: bool,
}

/// One of your messages, and what changed in the project after it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    /// When (Unix seconds).
    pub at: u64,
    /// The message, without attached files.
    pub prompt: String,
    /// Where it is in the conversation (the number of messages before
    /// it). `None` when the conversation can't go back here (changes
    /// made before any message, or a conversation already rewound).
    pub position: Option<usize>,
    /// The message's SHA-256, to find it again after `/compact`.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// The files changed, in order.
    pub changes: Vec<Change>,
    /// Commands whose changes couldn't be tracked, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked: Vec<String>,
}

impl Checkpoint {
    /// Whether any change came from a command.
    pub fn by_commands(&self) -> bool {
        self.changes.iter().any(|c| c.command.is_some())
    }

    /// The distinct files changed.
    pub fn files(&self) -> Vec<&Path> {
        let mut seen = BTreeSet::new();
        self.changes
            .iter()
            .filter(|c| seen.insert(c.path.as_path()))
            .map(|c| c.path.as_path())
            .collect()
    }
}

/// Stored content: its file in the vault, or (until saved) its bytes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Blob {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    size: u64,
    #[serde(skip)]
    bytes: Option<Arc<Vec<u8>>>,
}

/// What's stored for a session.
#[derive(Default, Serialize, Deserialize)]
struct Index {
    checkpoints: Vec<Checkpoint>,
    blobs: BTreeMap<String, Blob>,
}

/// What restoring puts in a file's place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// This content.
    Content(Arc<Vec<u8>>),
    /// Nothing: the file goes.
    Absent,
    /// It can't: why.
    Lost(String),
}

/// One file in a restore.
#[derive(Clone, Debug)]
pub struct Step {
    /// The file.
    pub path: PathBuf,
    /// What it becomes.
    pub to: Target,
    /// It changed outside cloak-code since: it's left as it is.
    pub changed_outside: bool,
    /// A command changed it (so it may not be fully restorable).
    pub by_command: bool,
    /// Every command's change to it was captured exactly (overlay
    /// rewind), so restoring it is as sure as a file tool's.
    pub exact: bool,
}

/// What a restore would do, file by file (files already as they should
/// be are left out).
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// The files.
    pub steps: Vec<Step>,
}

impl Plan {
    /// Whether there's nothing to do.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The files changed outside cloak-code since.
    pub fn conflicts(&self) -> Vec<&Step> {
        self.steps.iter().filter(|s| s.changed_outside).collect()
    }

    /// Whether any file was changed by a command.
    pub fn by_commands(&self) -> bool {
        self.steps.iter().any(|s| s.by_command)
    }

    /// Whether any file was changed by a command whose changes were only
    /// found by a scan (so it may not be fully restorable).
    pub fn scanned_commands(&self) -> bool {
        self.steps.iter().any(|s| s.by_command && !s.exact)
    }
}

/// One file's state in a scan.
#[derive(Clone)]
struct Seen {
    size: u64,
    mtime: Option<SystemTime>,
    content: Option<Arc<Vec<u8>>>,
}

/// The project's files, as last scanned.
#[derive(Clone, Default)]
struct Snapshot {
    files: HashMap<PathBuf, Seen>,
    held: u64,
    complete: bool,
}

/// The checkpoints of the current session, for `/rewind` and `/undo`.
#[derive(Default)]
pub struct Journal {
    dir: Option<PathBuf>,
    root: Option<PathBuf>,
    session: Option<String>,
    checkpoints: Vec<Checkpoint>,
    blobs: BTreeMap<String, Blob>,
    /// Stored contents no longer needed, deleted at the next save.
    removed: Vec<String>,
    /// Bytes kept by the newest checkpoint.
    turn_bytes: u64,
    dirty: bool,
    snapshot: Option<Snapshot>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SHA-256, hex.
pub fn sha256(bytes: &[u8]) -> String {
    vault::hex(&Sha256::digest(bytes))
}

/// A file's fingerprint: its SHA-256, or for a huge one its size and
/// time. `None`: it isn't there (or isn't a file).
pub fn fingerprint(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    if meta.len() > HASH_MAX {
        let t = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        return Some(format!("size {} time {t}", meta.len()));
    }
    std::fs::read(path).ok().map(|b| sha256(&b))
}

fn binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8000).any(|&b| b == 0)
}

/// Sets a file's or folder's permissions (no set-id bits).
#[cfg(target_os = "linux")]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink()) {
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode & 0o777));
    }
}

/// "3.1 MB".
fn megabytes(n: u64) -> String {
    format!("{:.1} MB", n as f64 / 1_000_000.0)
}

/// The text of a message as sent: its last text block (notes come first).
fn sent_text(m: &Message) -> Option<&str> {
    m.content.iter().rev().find_map(|b| match b {
        Block::Text { text } => Some(text.as_str()),
        _ => None,
    })
}

/// A message without the files `@mentions` attached to it.
pub fn without_attachments(input: &str) -> String {
    match input.find("\n\n<file path=\"") {
        Some(i) => input[..i].to_string(),
        None => input.to_string(),
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// Opens a checkpoint for `input`, about to be sent to `agent` (by the
/// UI or `-p`; not for subagents' prompts).
pub fn begin(agent: &crate::agent::Agent, input: &str) {
    agent.host.ctx.journal.lock().unwrap().begin(
        &agent.session.id,
        agent.session.messages.len(),
        input,
    );
}

impl Journal {
    /// A journal that stores its checkpoints in `dir` (`None`: in memory
    /// only), for the project at `root` (files outside it are noted, not
    /// kept).
    pub fn new(dir: Option<PathBuf>, root: &Path) -> Journal {
        let mut j = Journal::default();
        j.dir = dir;
        // Where it really is (macOS's /var and /tmp are links), so a
        // command's changes, found by scanning, and a tool's, recorded by
        // the path it was given, name a file the same way.
        j.root = Some(crate::permissions::resolve_links(root));
        j
    }

    /// The checkpoints, oldest first.
    pub fn checkpoints(&self) -> &[Checkpoint] {
        &self.checkpoints
    }

    /// How many file changes there are to undo.
    pub fn len(&self) -> usize {
        self.checkpoints.iter().map(|c| c.changes.len()).sum()
    }

    /// Whether there's nothing to undo.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn folder(&self) -> Option<PathBuf> {
        let (d, s) = (self.dir.as_ref()?, self.session.as_ref()?);
        valid_id(s).then(|| d.join(s))
    }

    /// Switches to `session`'s checkpoints (saving the current ones):
    /// after `/resume`, `/new` or `-c`.
    pub fn attach(&mut self, session: &str) -> Result<(), String> {
        if self.session.as_deref() == Some(session) {
            return Ok(());
        }
        let saved = self.save();
        self.checkpoints.clear();
        self.blobs.clear();
        self.removed.clear();
        self.turn_bytes = 0;
        self.dirty = false;
        self.session = Some(session.to_string());
        saved?;
        let Some(index) = self.folder().map(|f| f.join("index")) else {
            return Ok(());
        };
        if !index.exists() {
            return Ok(());
        }
        let bytes = vault::read(&index).map_err(|e| format!("checkpoints: {e}"))?;
        let ix: Index =
            serde_json::from_slice(&bytes).map_err(|e| format!("checkpoints are damaged: {e}"))?;
        self.checkpoints = ix.checkpoints;
        self.blobs = ix.blobs;
        Ok(())
    }

    /// Keeps these checkpoints, now as `session`'s: a fork of a session
    /// whose checkpoints are in memory only (`--ephemeral`).
    pub fn carry_to(&mut self, session: &str) {
        self.session = Some(session.to_string());
    }

    /// Opens a checkpoint for a message about to be sent in `session`,
    /// where the conversation has `position` messages.
    pub fn begin(&mut self, session: &str, position: usize, input: &str) {
        if let Err(e) = self.attach(session) {
            tracing::warn!("{e}");
        }
        self.checkpoints.push(Checkpoint {
            at: now(),
            prompt: without_attachments(input),
            position: Some(position),
            fingerprint: Some(sha256(input.as_bytes())),
            changes: Vec::new(),
            untracked: Vec::new(),
        });
        self.turn_bytes = 0;
        self.dirty = true;
        self.prune();
    }

    /// The open checkpoint (one without a message, if none is open).
    fn current(&mut self) -> &mut Checkpoint {
        if self.checkpoints.is_empty() {
            self.checkpoints.push(Checkpoint {
                at: now(),
                prompt: String::new(),
                position: None,
                fingerprint: None,
                changes: Vec::new(),
                untracked: Vec::new(),
            });
        }
        self.dirty = true;
        self.checkpoints.last_mut().unwrap()
    }

    /// Keeps `bytes` (once per content) and says how.
    fn keep(&mut self, bytes: Arc<Vec<u8>>) -> Before {
        let n = bytes.len() as u64;
        if n > MAX_FILE {
            return Before::NotKept {
                why: format!("too big to keep ({})", megabytes(n)),
            };
        }
        if binary(&bytes) {
            return Before::NotKept {
                why: "binary".into(),
            };
        }
        let hash = sha256(&bytes);
        if !self.blobs.contains_key(&hash) {
            if self.turn_bytes + n > MAX_BYTES {
                return Before::NotKept {
                    why: "over the checkpoint size limit".into(),
                };
            }
            self.turn_bytes += n;
            self.blobs.insert(
                hash.clone(),
                Blob {
                    file: None,
                    size: n,
                    bytes: Some(bytes),
                },
            );
        }
        Before::Kept { hash }
    }

    fn outside(&self, path: &Path) -> bool {
        self.root
            .as_ref()
            .is_some_and(|r| !crate::permissions::inside(r, path))
    }

    /// Records a file tool's change to `path`, already made: its content
    /// before (`None`: it didn't exist).
    pub fn record(&mut self, path: &Path, before: Option<Vec<u8>>) {
        let path = &real_path(path);
        let before = match before {
            None => Before::Missing,
            Some(_) if self.outside(path) => Before::NotKept {
                why: "outside the project".into(),
            },
            Some(b) => self.keep(Arc::new(b)),
        };
        let after = fingerprint(path);
        self.current().changes.push(Change {
            path: path.to_path_buf(),
            before,
            after,
            command: None,
            exact: false,
        });
    }

    /// Scans the project before a command runs.
    pub fn before_command(&mut self) {
        if let Some(root) = self.root.clone() {
            self.snapshot = Some(scan(&root, self.snapshot.as_ref()));
        }
    }

    /// Scans the project after `command` ran, and records what changed.
    pub fn after_command(&mut self, command: &str) {
        let (Some(root), Some(before)) = (self.root.clone(), self.snapshot.take()) else {
            return;
        };
        let after = scan(&root, Some(&before));
        let cmd = crate::tools::one_line(command, 120);
        if !(before.complete && after.complete) {
            let note = format!(
                "{cmd} (the project has more than {SCAN_FILES} files, so it isn't scanned)"
            );
            self.current().untracked.push(note);
            self.snapshot = Some(after);
            return;
        }
        let mut paths: Vec<&PathBuf> = before
            .files
            .keys()
            .chain(
                after
                    .files
                    .keys()
                    .filter(|p| !before.files.contains_key(*p)),
            )
            .collect();
        paths.sort();
        let mut changes = Vec::new();
        for p in paths {
            let (b, a) = (before.files.get(p), after.files.get(p));
            let same = match (b, a) {
                (Some(b), Some(a)) => b.size == a.size && b.mtime == a.mtime,
                _ => false,
            };
            if same {
                continue;
            }
            changes.push((p.clone(), b.cloned(), a.cloned()));
        }
        for (path, b, a) in changes {
            let before = match b {
                None => Before::Missing,
                Some(Seen {
                    content: Some(c), ..
                }) => self.keep(c),
                Some(s) if s.size > MAX_FILE => Before::NotKept {
                    why: format!("too big to keep ({})", megabytes(s.size)),
                },
                Some(_) => Before::NotKept {
                    why: "a command changed it, and its earlier content wasn't kept".into(),
                },
            };
            let after = match a {
                None => None,
                Some(Seen {
                    content: Some(c), ..
                }) => Some(sha256(&c)),
                Some(_) => fingerprint(&path),
            };
            self.current().changes.push(Change {
                path,
                before,
                after,
                command: Some(cmd.clone()),
                exact: false,
            });
        }
        self.snapshot = Some(after);
    }

    /// Applies what `command` changed over its overlay to the project
    /// (overlay rewind, Linux), recording each change exactly: the
    /// earlier content is read from the project itself just before it's
    /// replaced. Writes follow no link on the way. Returns the problems,
    /// if any part couldn't be applied (that part is lost, as said).
    #[cfg(target_os = "linux")]
    pub fn apply_overlay(&mut self, t: &crate::sandbox::Tracked, command: &str) -> Vec<String> {
        use crate::sandbox::overlay::{Entry, entries};
        use crate::tools::nofollow;
        let cmd = crate::tools::one_line(command, 120);
        let mut problems = Vec::new();
        let skipped = |p: &Path| t.skip.iter().any(|s| p.starts_with(s));
        for e in entries(&t.upper) {
            let rel = match &e {
                Entry::Removed(r) | Entry::File { rel: r, .. } | Entry::Link { rel: r, .. } => r,
                Entry::Dir { rel, .. } => rel,
            };
            let real = t.root.join(rel);
            if skipped(&real) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&real).ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let r = match &e {
                Entry::Removed(_) => self.remove_recorded(&real, &cmd),
                Entry::Dir { rel, opaque, mode } => (|| {
                    if meta.is_some() && !is_dir {
                        self.remove_recorded(&real, &cmd)?;
                    }
                    if *opaque && is_dir {
                        let kept = t.upper.join(rel);
                        for c in std::fs::read_dir(&real)
                            .map_err(|e| e.to_string())?
                            .flatten()
                        {
                            if std::fs::symlink_metadata(kept.join(c.file_name())).is_err() {
                                self.remove_recorded(&c.path(), &cmd)?;
                            }
                        }
                    }
                    nofollow::make_dir(&real).map_err(|e| nofollow::explain(&real, &e))?;
                    set_mode(&real, *mode);
                    Ok(())
                })(),
                Entry::File { rel, mode } => (|| {
                    if is_dir {
                        self.remove_recorded(&real, &cmd)?;
                    }
                    let src = t.upper.join(rel);
                    let size = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
                    let small = size <= MAX_FILE;
                    let new = small.then(|| std::fs::read(&src).ok()).flatten();
                    let before = self.before_of(&real, meta.as_ref());
                    // The same content (only its time or permissions
                    // changed): nothing to record.
                    let same = match (&before, &new) {
                        (Before::Kept { hash }, Some(n)) => *hash == sha256(n),
                        _ => false,
                    };
                    let mut f =
                        nofollow::create(&real).map_err(|e| nofollow::explain(&real, &e))?;
                    match &new {
                        Some(n) => std::io::Write::write_all(&mut f, n),
                        None => std::fs::File::open(&src)
                            .and_then(|mut s| std::io::copy(&mut s, &mut f).map(drop)),
                    }
                    .map_err(|e| format!("{}: {e}", real.display()))?;
                    drop(f);
                    set_mode(&real, *mode);
                    if !same {
                        let after = match &new {
                            Some(n) => Some(sha256(n)),
                            None => fingerprint(&real),
                        };
                        self.exact_change(&real, before, after, &cmd);
                    }
                    Ok(())
                })(),
                Entry::Link { target, .. } => (|| {
                    if meta.is_some() {
                        self.remove_recorded(&real, &cmd)?;
                    }
                    nofollow::symlink(target, &real).map_err(|e| nofollow::explain(&real, &e))
                })(),
            };
            if let Err(e) = r {
                problems.push(e);
            }
        }
        problems
    }

    /// What `real` is before a command changes it, read from the project.
    #[cfg(target_os = "linux")]
    fn before_of(&mut self, real: &Path, meta: Option<&std::fs::Metadata>) -> Before {
        match meta {
            None => Before::Missing,
            Some(m) if !m.is_file() => Before::NotKept {
                why: "it wasn't a plain file".into(),
            },
            Some(m) if m.len() > MAX_FILE => Before::NotKept {
                why: format!("too big to keep ({})", megabytes(m.len())),
            },
            Some(_) => match crate::tools::nofollow::read(real) {
                Ok(b) => self.keep(Arc::new(b)),
                Err(e) => Before::NotKept {
                    why: format!("it couldn't be read: {e}"),
                },
            },
        }
    }

    #[cfg(target_os = "linux")]
    fn exact_change(&mut self, path: &Path, before: Before, after: Option<String>, cmd: &str) {
        self.current().changes.push(Change {
            path: real_path(path),
            before,
            after,
            command: Some(cmd.to_string()),
            exact: true,
        });
    }

    /// Removes `real` (a folder with everything in it) for a command,
    /// recording each file's content first.
    #[cfg(target_os = "linux")]
    fn remove_recorded(&mut self, real: &Path, cmd: &str) -> Result<(), String> {
        let Ok(meta) = std::fs::symlink_metadata(real) else {
            return Ok(());
        };
        if meta.is_dir() {
            let mut kids: Vec<PathBuf> = std::fs::read_dir(real)
                .map_err(|e| e.to_string())?
                .flatten()
                .map(|e| e.path())
                .collect();
            kids.sort();
            for k in kids {
                self.remove_recorded(&k, cmd)?;
            }
        } else if meta.is_file() {
            let before = self.before_of(real, Some(&meta));
            self.exact_change(real, before, None, cmd);
        }
        crate::tools::nofollow::remove(real).map_err(|e| crate::tools::nofollow::explain(real, &e))
    }

    /// Notes a command whose changes can't be tracked (one left running
    /// in the background).
    pub fn untracked(&mut self, command: &str, why: &str) {
        let note = format!("{} ({why})", crate::tools::one_line(command, 120));
        self.current().untracked.push(note);
    }

    /// Where checkpoint `i`'s message is in `messages`, if the
    /// conversation can go back there.
    pub fn position(&self, i: usize, messages: &[Message]) -> Option<usize> {
        let c = self.checkpoints.get(i)?;
        let (hint, fp) = (c.position?, c.fingerprint.as_ref()?);
        let is_it = |m: &Message| {
            m.role == Role::User && sent_text(m).is_some_and(|t| &sha256(t.as_bytes()) == fp)
        };
        if messages.get(hint).is_some_and(is_it) {
            return Some(hint);
        }
        // Compacted since: earlier turns became a summary; it may still be
        // there, further up.
        let upto = hint.min(messages.len().saturating_sub(1));
        (0..=upto)
            .rev()
            .find(|&j| messages.get(j).is_some_and(is_it))
    }

    /// The content stored as `hash`.
    fn content(&self, hash: &str) -> Result<Arc<Vec<u8>>, String> {
        let b = self
            .blobs
            .get(hash)
            .ok_or_else(|| "its earlier content is missing".to_string())?;
        if let Some(bytes) = &b.bytes {
            return Ok(bytes.clone());
        }
        let (Some(dir), Some(file)) = (self.folder(), &b.file) else {
            return Err("its earlier content is missing".into());
        };
        let bytes = vault::read(&dir.join(file)).map_err(|e| e.to_string())?;
        if sha256(&bytes) != hash {
            return Err("its stored earlier content is damaged".into());
        }
        Ok(Arc::new(bytes))
    }

    /// What undoing `changes` (oldest first) would do.
    fn plan_of<'a>(&self, changes: impl Iterator<Item = &'a Change>) -> Plan {
        let mut order: Vec<PathBuf> = Vec::new();
        let mut first: HashMap<PathBuf, &Change> = HashMap::new();
        let mut last: HashMap<PathBuf, &Change> = HashMap::new();
        let mut by_command: HashMap<PathBuf, bool> = HashMap::new();
        let mut scanned: HashMap<PathBuf, bool> = HashMap::new();
        for c in changes {
            if !first.contains_key(&c.path) {
                order.push(c.path.clone());
                first.insert(c.path.clone(), c);
            }
            last.insert(c.path.clone(), c);
            *by_command.entry(c.path.clone()).or_default() |= c.command.is_some();
            *scanned.entry(c.path.clone()).or_default() |= c.command.is_some() && !c.exact;
        }
        let mut plan = Plan::default();
        for path in order {
            let now = fingerprint(&path);
            let to = match &first[&path].before {
                Before::Missing => Target::Absent,
                Before::Kept { hash } => match self.content(hash) {
                    Ok(b) => Target::Content(b),
                    Err(e) => Target::Lost(e),
                },
                Before::NotKept { why } => Target::Lost(why.clone()),
            };
            let already = match &to {
                Target::Absent => now.is_none(),
                Target::Content(b) => now.as_deref() == Some(sha256(b).as_str()),
                Target::Lost(_) => false,
            };
            if already {
                continue;
            }
            plan.steps.push(Step {
                changed_outside: now != last[&path].after,
                by_command: by_command[&path],
                exact: !scanned[&path],
                path,
                to,
            });
        }
        plan
    }

    /// What restoring the files to before checkpoint `from` would do.
    pub fn plan(&self, from: usize) -> Plan {
        self.plan_of(
            self.checkpoints
                .iter()
                .skip(from)
                .flat_map(|c| c.changes.iter()),
        )
    }

    /// `path` as people read it: relative to the project.
    fn show(&self, path: &Path) -> String {
        match self.root.as_ref().and_then(|r| path.strip_prefix(r).ok()) {
            Some(r) if !r.as_os_str().is_empty() => r.to_string_lossy().replace('\\', "/"),
            _ => path.display().to_string(),
        }
    }

    /// Does `plan`, leaving alone the files changed outside cloak-code
    /// and those that can't be restored. Returns a line per file: done,
    /// or why not.
    pub fn apply(&self, plan: &Plan) -> Vec<Result<String, String>> {
        let mut out = Vec::new();
        for s in &plan.steps {
            let p = self.show(&s.path);
            if s.changed_outside {
                out.push(Err(format!(
                    "{p}: changed outside cloak-code since, so it's left as it is"
                )));
                continue;
            }
            let r = match &s.to {
                Target::Lost(why) => Err(format!("{p}: can't be restored ({why})")),
                Target::Absent => std::fs::remove_file(&s.path)
                    .map(|_| format!("removed {p} (it was new)"))
                    .map_err(|e| format!("{p}: {e}")),
                Target::Content(b) => {
                    let existed = s.path.exists();
                    // Never through a link: the folders resolved now must
                    // stay in the project, and the file itself (and any
                    // folder swapped for a link meanwhile) isn't followed.
                    let real = s.path.parent().map(|d| {
                        crate::permissions::resolve_links(d)
                            .join(s.path.file_name().unwrap_or_default())
                    });
                    let real = match real {
                        Some(r) if self.outside(&r) => {
                            out.push(Err(format!(
                                "{p}: a link now leads it out of the project, so it's left as it is"
                            )));
                            continue;
                        }
                        Some(r) => r,
                        None => s.path.clone(),
                    };
                    crate::tools::nofollow::write(&real, b.as_slice())
                        .map(|_| {
                            if existed {
                                format!("restored {p}")
                            } else {
                                format!("put back {p}")
                            }
                        })
                        .map_err(|e| crate::tools::nofollow::explain(Path::new(&p), &e))
                }
            };
            out.push(r);
        }
        out
    }

    /// Forgets the file changes from checkpoint `from` on (they were
    /// undone), keeping the checkpoints.
    pub fn forget_changes(&mut self, from: usize) {
        for c in self.checkpoints.iter_mut().skip(from) {
            c.changes.clear();
            c.untracked.clear();
        }
        self.dirty = true;
        self.collect();
    }

    /// Drops checkpoints from `from` on (the conversation went back
    /// before them).
    pub fn truncate(&mut self, from: usize) {
        self.checkpoints.truncate(from);
        self.dirty = true;
        self.collect();
    }

    /// The conversation went back before checkpoint `from`, the files
    /// didn't: later checkpoints stay, for their file changes, but can't
    /// take the conversation anywhere.
    pub fn conversation_rewound(&mut self, from: usize) {
        for c in self.checkpoints.iter_mut().skip(from) {
            c.position = None;
            c.fingerprint = None;
        }
        self.checkpoints
            .retain(|c| c.position.is_some() || !c.changes.is_empty() || !c.untracked.is_empty());
        self.dirty = true;
    }

    /// The newest checkpoint with file changes.
    pub fn last_with_changes(&self) -> Option<usize> {
        self.checkpoints.iter().rposition(|c| !c.changes.is_empty())
    }

    /// Undoes the last file change alone (`/undo edit`).
    pub fn undo(&mut self) -> Result<String, String> {
        let i = self
            .last_with_changes()
            .ok_or_else(|| "nothing to undo".to_string())?;
        let change = self.checkpoints[i].changes.last().cloned().unwrap();
        let plan = self.plan_of(std::iter::once(&change));
        let results = self.apply(&plan);
        if let Some(Err(e)) = results.iter().find(|r| r.is_err()) {
            return Err(e.clone());
        }
        self.checkpoints[i].changes.pop();
        self.dirty = true;
        self.collect();
        Ok(results
            .into_iter()
            .next()
            .and_then(Result::ok)
            .unwrap_or_else(|| format!("{} is already as it was", change.path.display())))
    }

    /// Drops the oldest checkpoints over the limits.
    fn prune(&mut self) {
        let mut dropped = false;
        while self.checkpoints.len() > 1
            && (self.checkpoints.len() > MAX_CHECKPOINTS || self.kept_bytes() > MAX_BYTES)
        {
            self.checkpoints.remove(0);
            dropped = true;
        }
        if dropped {
            self.collect();
        }
    }

    fn kept_bytes(&self) -> u64 {
        self.blobs.values().map(|b| b.size).sum()
    }

    /// Forgets contents no checkpoint needs.
    fn collect(&mut self) {
        let used: BTreeSet<&String> = self
            .checkpoints
            .iter()
            .flat_map(|c| c.changes.iter())
            .filter_map(|c| match &c.before {
                Before::Kept { hash } => Some(hash),
                _ => None,
            })
            .collect();
        let gone: Vec<String> = self
            .blobs
            .keys()
            .filter(|h| !used.contains(h))
            .cloned()
            .collect();
        for h in gone {
            if let Some(f) = self.blobs.remove(&h).and_then(|b| b.file) {
                self.removed.push(f);
            }
        }
    }

    /// Stores what changed (encrypted), and drops other sessions'
    /// checkpoints past the limits.
    pub fn save(&mut self) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        let Some(folder) = self.folder() else {
            self.dirty = false;
            return Ok(());
        };
        if self.checkpoints.is_empty() {
            let _ = std::fs::remove_dir_all(&folder);
            self.removed.clear();
            self.dirty = false;
            return Ok(());
        }
        let err = |e: std::io::Error| format!("saving checkpoints: {e}");
        for b in self.blobs.values_mut() {
            if b.file.is_some() {
                continue;
            }
            let Some(bytes) = b.bytes.take() else {
                continue;
            };
            let name = vault::hex(&rand::random::<[u8; 16]>());
            vault::write(&folder.join(&name), &bytes).map_err(err)?;
            b.file = Some(name);
        }
        for f in std::mem::take(&mut self.removed) {
            let _ = std::fs::remove_file(folder.join(f));
        }
        let ix = Index {
            checkpoints: self.checkpoints.clone(),
            blobs: self.blobs.clone(),
        };
        let json = serde_json::to_vec(&ix).map_err(|e| e.to_string())?;
        vault::write(&folder.join("index"), &json).map_err(err)?;
        self.dirty = false;
        if let (Some(dir), Some(s)) = (&self.dir, &self.session) {
            prune_sessions(dir, s);
        }
        Ok(())
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        if let Err(e) = self.save() {
            tracing::warn!("{e}");
        }
    }
}

/// Drops the checkpoints of sessions past [`MAX_SESSIONS`] or older than
/// 30 days (never `keep`'s).
fn prune_sessions(dir: &Path, keep: &str) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut v: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_name() != keep && e.path().is_dir())
        .map(|e| {
            let t = std::fs::metadata(e.path().join("index"))
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            (t, e.path())
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.0));
    let cutoff = SystemTime::now() - std::time::Duration::from_secs(MAX_AGE);
    for (i, (t, p)) in v.into_iter().enumerate() {
        if i + 1 >= MAX_SESSIONS || t < cutoff {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

/// Copies session `from`'s checkpoints to `to` (a fork: `/branch`,
/// `--fork`), each file opened and sealed again (a sealed file is bound
/// to its name). Its stored contents keep their names, so the copy's
/// index points at its own. Nothing to copy is fine.
pub fn copy_folder(dir: &Path, from: &str, to: &str) -> Result<(), String> {
    if !valid_id(from) || !valid_id(to) {
        return Err("bad session id".into());
    }
    let (src, dst) = (dir.join(from), dir.join(to));
    let Ok(rd) = std::fs::read_dir(&src) else {
        return Ok(());
    };
    for e in rd.flatten() {
        if !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let name = e.file_name();
        // Only what the vault sealed (not a folder's own key file).
        if !std::fs::read(e.path()).is_ok_and(|raw| vault::is_sealed(&raw)) {
            continue;
        }
        let bytes =
            vault::read(&e.path()).map_err(|err| format!("copying the checkpoints: {err}"))?;
        vault::write(&dst.join(&name), &bytes)
            .map_err(|err| format!("copying the checkpoints: {err}"))?;
    }
    Ok(())
}

/// `path` with its folders' links resolved (the file itself isn't
/// followed), as scans name it.
fn real_path(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(d), Some(n)) if !d.as_os_str().is_empty() => {
            crate::permissions::resolve_links(d).join(n)
        }
        _ => path.to_path_buf(),
    }
}

/// Scans `root` (respecting `.gitignore`, skipping `.git`), reusing what
/// `old` read of files that haven't changed and reading small changed
/// ones.
fn scan(root: &Path, old: Option<&Snapshot>) -> Snapshot {
    let mut s = Snapshot {
        complete: true,
        ..Snapshot::default()
    };
    let walk = ignore::WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build();
    for e in walk.flatten() {
        if !e.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        if s.files.len() >= SCAN_FILES {
            s.complete = false;
            break;
        }
        let Ok(meta) = e.metadata() else {
            continue;
        };
        let (size, mtime) = (meta.len(), meta.modified().ok());
        let path = e.into_path();
        let prev = old
            .and_then(|o| o.files.get(&path))
            .filter(|p| p.size == size && p.mtime == mtime);
        let content = match prev {
            Some(p) => p.content.clone(),
            None if size <= MAX_FILE && s.held + size <= CACHE_BYTES => std::fs::read(&path)
                .ok()
                .filter(|b| !binary(b))
                .map(Arc::new),
            None => None,
        };
        let content = content.filter(|c| s.held + c.len() as u64 <= CACHE_BYTES);
        if let Some(c) = &content {
            s.held += c.len() as u64;
        }
        s.files.insert(
            path,
            Seen {
                size,
                mtime,
                content,
            },
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, s: &str) {
        std::fs::write(p, s).unwrap();
    }

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    /// A tool's write: the content before is recorded after the change.
    fn tool_write(j: &mut Journal, p: &Path, s: &str) {
        let before = std::fs::read(p).ok();
        write(p, s);
        j.record(p, before);
    }

    #[test]
    fn restores_a_turn_and_later_ones() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (a, b) = (root.join("a.txt"), root.join("b.txt"));
        write(&a, "one\n");
        let mut j = Journal::new(None, root);
        j.begin("s1", 0, "first");
        tool_write(&mut j, &a, "two\n");
        j.begin("s1", 2, "second");
        tool_write(&mut j, &a, "three\n");
        tool_write(&mut j, &b, "new\n");
        assert_eq!(j.checkpoints().len(), 2);
        assert_eq!(j.checkpoints()[1].files().len(), 2);

        // Back to before the second message: a is "two", b is gone.
        let plan = j.plan(1);
        assert_eq!(plan.steps.len(), 2);
        assert!(plan.conflicts().is_empty());
        let r = j.apply(&plan);
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        assert_eq!(read(&a), "two\n");
        assert!(!b.exists());
        j.truncate(1);

        // And before the first.
        let r = j.apply(&j.plan(0));
        assert!(r.iter().all(Result::is_ok));
        assert_eq!(read(&a), "one\n");
        j.forget_changes(0);
        assert!(j.plan(0).is_empty() && j.is_empty());
    }

    /// Restoring never writes through a link put in the file's place (or
    /// a folder's) since, even when what it leads to looks unchanged.
    #[cfg(unix)]
    #[test]
    fn restore_does_not_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let base = crate::permissions::resolve_links(dir.path());
        let (root, outside) = (base.join("proj"), base.join("outside"));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let (a, b) = (root.join("a.txt"), root.join("sub/b.txt"));
        write(&a, "one\n");
        write(&b, "one\n");
        let mut j = Journal::new(None, &root);
        j.begin("s1", 0, "first");
        tool_write(&mut j, &a, "two\n");
        tool_write(&mut j, &b, "two\n");
        // The file swapped for a link to a file outside with the same text.
        write(&outside.join("rc"), "two\n");
        std::fs::remove_file(&a).unwrap();
        std::os::unix::fs::symlink(outside.join("rc"), &a).unwrap();
        // A folder swapped for a link to one outside.
        write(&outside.join("b.txt"), "two\n");
        std::fs::rename(root.join("sub"), base.join("sub-old")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        let r = j.apply(&j.plan(0));
        assert!(r.iter().all(Result::is_err), "{r:?}");
        assert_eq!(read(&outside.join("rc")), "two\n");
        assert_eq!(read(&outside.join("b.txt")), "two\n");
    }

    #[test]
    fn deleted_files_come_back_and_undo_takes_one_change() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = root.join("a.txt");
        write(&a, "keep me\n");
        let mut j = Journal::new(None, root);
        j.begin("s1", 0, "delete it");
        let before = std::fs::read(&a).ok();
        std::fs::remove_file(&a).unwrap();
        j.record(&a, before);
        let plan = j.plan(0);
        assert_eq!(plan.steps.len(), 1);
        let r = j.apply(&plan);
        assert_eq!(r[0].as_deref(), Ok("put back a.txt"));
        assert_eq!(read(&a), "keep me\n");

        // /undo edit: the last change only.
        let mut j = Journal::new(None, root);
        j.begin("s1", 0, "edit twice");
        tool_write(&mut j, &a, "x\n");
        tool_write(&mut j, &a, "y\n");
        j.undo().unwrap();
        assert_eq!(read(&a), "x\n");
        j.undo().unwrap();
        assert_eq!(read(&a), "keep me\n");
        assert!(j.undo().is_err());
    }

    #[test]
    fn external_changes_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (a, b) = (root.join("a.txt"), root.join("b.txt"));
        write(&a, "a0\n");
        write(&b, "b0\n");
        let mut j = Journal::new(None, root);
        j.begin("s1", 0, "change both");
        tool_write(&mut j, &a, "a1\n");
        tool_write(&mut j, &b, "b1\n");
        // Someone edits b in their editor.
        write(&b, "mine\n");
        let plan = j.plan(0);
        let c = plan.conflicts();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].path, crate::permissions::resolve_links(&b));
        let r = j.apply(&plan);
        assert!(
            r.iter()
                .any(|r| r.as_ref().is_err_and(|e| e.contains("outside")))
        );
        assert_eq!(read(&a), "a0\n");
        assert_eq!(read(&b), "mine\n");
        // /undo edit refuses too.
        let mut j = Journal::new(None, root);
        j.begin("s1", 0, "again");
        tool_write(&mut j, &a, "a2\n");
        write(&a, "theirs\n");
        assert!(j.undo().unwrap_err().contains("outside"));
        assert_eq!(read(&a), "theirs\n");
    }

    #[test]
    fn commands_changes_are_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (a, b, c) = (root.join("a.txt"), root.join("b.txt"), root.join("c.txt"));
        write(&a, "a0\n");
        write(&b, "b0\n");
        std::fs::write(root.join("bin"), [0u8, 1, 2]).unwrap();
        write(&root.join(".gitignore"), "ignored/\n");
        std::fs::create_dir(root.join("ignored")).unwrap();
        let mut j = Journal::new(None, root);
        j.begin("s1", 0, "run it");
        j.before_command();
        // "The command": edits a, deletes b, creates c, touches ignored.
        std::thread::sleep(std::time::Duration::from_millis(20));
        write(&a, "a1 longer\n");
        std::fs::remove_file(&b).unwrap();
        write(&c, "c1\n");
        write(&root.join("ignored/x"), "x\n");
        std::fs::write(root.join("bin"), [0u8, 9, 9, 9]).unwrap();
        j.after_command("./mess.sh");
        let cp = &j.checkpoints()[0];
        assert_eq!(cp.changes.len(), 4, "{:?}", cp.changes);
        assert!(cp.by_commands());
        let plan = j.plan(0);
        assert!(plan.by_commands());
        let r = j.apply(&plan);
        assert_eq!(read(&a), "a0\n");
        assert_eq!(read(&b), "b0\n");
        assert!(!c.exists());
        // The binary file wasn't kept: said so, left as it is.
        assert!(r.iter().any(|r| {
            r.as_ref()
                .is_err_and(|e| e.contains("bin") && e.contains("can't"))
        }));
    }

    #[test]
    fn stored_encrypted_and_survives_a_restart() {
        let cfg = tempfile::tempdir().unwrap();
        let proj = tempfile::tempdir().unwrap();
        let store = cfg.path().join("checkpoints");
        let a = proj.path().join("secret.txt");
        write(&a, "the plaintext tomato\n");
        let id = "0123abcd-0000-4000-a000-000000000000";
        {
            let mut j = Journal::new(Some(store.clone()), proj.path());
            j.begin(id, 0, "rewrite the tomato file");
            tool_write(&mut j, &a, "changed\n");
            j.save().unwrap();
        }
        // Nothing in the store is readable without the key.
        let mut files = 0;
        for e in walkdir(&store) {
            // (Outside the settings folder, as here, a folder keeps its
            // own key file.)
            if e.file_name().is_some_and(|n| n == "vault.key") {
                continue;
            }
            let raw = std::fs::read(&e).unwrap();
            assert!(vault::is_sealed(&raw), "{} isn't encrypted", e.display());
            let s = String::from_utf8_lossy(&raw);
            assert!(!s.contains("tomato") && !s.contains("secret.txt"));
            files += 1;
        }
        assert_eq!(files, 2, "the index and one content");
        // A new journal (a restart, -c) finds it.
        let mut j = Journal::new(Some(store.clone()), proj.path());
        j.attach(id).unwrap();
        assert_eq!(j.checkpoints().len(), 1);
        assert_eq!(j.checkpoints()[0].prompt, "rewrite the tomato file");
        let r = j.apply(&j.plan(0));
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        assert_eq!(read(&a), "the plaintext tomato\n");
        j.truncate(0);
        j.save().unwrap();
        assert!(!store.join(id).exists());
    }

    #[test]
    fn a_fork_has_its_own_checkpoints() {
        use crate::session::{Session, Store};
        let cfg = tempfile::tempdir().unwrap();
        let proj = tempfile::tempdir().unwrap();
        let cps = cfg.path().join("checkpoints");
        let store = Store::new(&cfg.path().join("sessions")).with_checkpoints(&cps);
        let a = proj.path().join("a.txt");
        write(&a, "one\n");
        let mut s = Session::new(proj.path(), "fake", "m");
        s.messages.push(Message::user("change a"));
        s.messages.push(Message::assistant("changed"));
        {
            let mut j = Journal::new(Some(cps.clone()), proj.path());
            j.begin(&s.id, 0, "change a");
            tool_write(&mut j, &a, "two\n");
            j.save().unwrap();
        }
        store.save(&s).unwrap();
        let mut f = store.fork(&s).unwrap();
        assert_eq!(f.forked_from.as_deref(), Some(s.id.as_str()));
        assert_eq!(f.messages, s.messages);
        // In the fork: one more turn, then a rewind of everything and the
        // conversation edited.
        {
            let mut j = Journal::new(Some(cps.clone()), proj.path());
            j.attach(&f.id).unwrap();
            assert_eq!(j.checkpoints().len(), 1, "copied");
            j.begin(&f.id, 2, "change it again");
            tool_write(&mut j, &a, "three\n");
            let r = j.apply(&j.plan(0));
            assert!(r.iter().all(Result::is_ok), "{r:?}");
            assert_eq!(read(&a), "one\n");
            j.truncate(0);
            j.save().unwrap();
        }
        f.messages.clear();
        f.messages.push(Message::user("something else"));
        store.save(&f).unwrap();
        // The original is as it was: its conversation and checkpoint.
        let back = store.load(&s.id).unwrap();
        assert_eq!(back.messages, s.messages);
        let mut j = Journal::new(Some(cps.clone()), proj.path());
        j.attach(&s.id).unwrap();
        assert_eq!(j.checkpoints().len(), 1);
        assert_eq!(j.checkpoints()[0].prompt, "change a");
        // And can still put its file back.
        write(&a, "two\n");
        let r = j.apply(&j.plan(0));
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        assert_eq!(read(&a), "one\n");
        // Purging the fork removes its checkpoints, not the original's.
        assert_eq!(store.remove(std::slice::from_ref(&f.id)).unwrap(), 1);
        assert!(!cps.join(&f.id).exists() && cps.join(&s.id).exists());
        assert!(store.load(&f.id).is_err());
    }

    fn walkdir(d: &Path) -> Vec<PathBuf> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                v.extend(walkdir(&e.path()));
            } else {
                v.push(e.path());
            }
        }
        v
    }

    #[test]
    fn pruning_keeps_the_newest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = root.join("a.txt");
        write(&a, "0\n");
        let mut j = Journal::new(None, root);
        for i in 0..MAX_CHECKPOINTS + 5 {
            j.begin("s1", i * 2, &format!("message {i}"));
            tool_write(&mut j, &a, &format!("{}\n", i + 1));
        }
        assert_eq!(j.checkpoints().len(), MAX_CHECKPOINTS);
        assert_eq!(j.checkpoints()[0].prompt, "message 5");
        // Only the contents still needed are kept.
        assert_eq!(j.blobs.len(), MAX_CHECKPOINTS);
        // Too big, binary, or outside the project: noted, not kept.
        let big = root.join("big");
        std::fs::write(&big, vec![b'x'; MAX_FILE as usize + 1]).unwrap();
        j.record(&big, Some(vec![b'x'; MAX_FILE as usize + 1]));
        let other = tempfile::tempdir().unwrap();
        let out = other.path().join("o.txt");
        write(&out, "o\n");
        j.record(&out, Some(b"o\n".to_vec()));
        let ch = &j.checkpoints().last().unwrap().changes;
        assert!(matches!(&ch[1].before, Before::NotKept { why } if why.starts_with("too big")));
        assert!(matches!(&ch[2].before, Before::NotKept { why } if why == "outside the project"));
    }

    #[test]
    fn finds_the_message_after_compacting() {
        let mut j = Journal::new(None, Path::new("/p"));
        j.begin("s1", 4, "fix it\n\n<file path=\"a\">\nx\n</file>");
        assert_eq!(j.checkpoints()[0].prompt, "fix it");
        let mut msgs = vec![
            Message::user("a"),
            Message::assistant("b"),
            Message::user("c"),
            Message::assistant("d"),
            Message {
                role: Role::User,
                content: vec![
                    Block::Text {
                        text: "<system-note>mode</system-note>".into(),
                    },
                    Block::Text {
                        text: "fix it\n\n<file path=\"a\">\nx\n</file>".into(),
                    },
                ],
            },
        ];
        assert_eq!(j.position(0, &msgs), Some(4));
        msgs.drain(0..2);
        assert_eq!(j.position(0, &msgs), Some(2));
        msgs.truncate(2);
        assert_eq!(j.position(0, &msgs), None);
    }

    /// A scripted model edits, creates and (by a command) deletes files
    /// over two turns; the checkpoints, stored and read back as after a
    /// restart, take the files and the conversation back.
    #[cfg(unix)]
    #[tokio::test]
    async fn scripted_turns_rewind() {
        use crate::agent::{Agent, Backend, ToolHost};
        use crate::model::fake::{Call, Fake, Turn};
        use crate::permissions::{Mode, Rules};
        use crate::session::Session;
        use crate::tools::Registry;
        use serde_json::json;
        use tokio::sync::mpsc::unbounded_channel;
        use tokio_util::sync::CancellationToken;

        let cfg = tempfile::tempdir().unwrap();
        let proj = tempfile::tempdir().unwrap();
        let root = proj.path().canonicalize().unwrap();
        let store = cfg.path().join("checkpoints");
        let (a, b, c, n) = (
            root.join("a.txt"),
            root.join("b.txt"),
            root.join("c.txt"),
            root.join("new.txt"),
        );
        write(&a, "hello world\n");
        write(&b, "bee\n");
        let call = |name: &str, input| Call {
            name: name.into(),
            input,
        };
        let turn = |tools: Vec<Call>| Turn {
            text: String::new(),
            tools,
        };
        let done = Turn {
            text: "Done.".into(),
            tools: vec![],
        };
        let fake = Arc::new(Fake::new(vec![
            turn(vec![
                call(
                    "edit",
                    json!({"path": "a.txt", "old_string": "world", "new_string": "there"}),
                ),
                call("write", json!({"path": "new.txt", "content": "fresh\n"})),
            ]),
            done.clone(),
            turn(vec![call("shell", json!({"command": "mv b.txt c.txt"}))]),
            done,
        ]));
        let mut ctx = crate::tools::testing::context(&root);
        ctx.journal = Arc::new(std::sync::Mutex::new(Journal::new(
            Some(store.clone()),
            &root,
        )));
        let registry = Registry::builtin();
        let specs = registry.specs();
        let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, false);
        let mut agent = Agent {
            backend: Backend::Model(fake),
            host,
            system: "test".into(),
            specs,
            session: Session::new(&root, "fake", "fake-model"),
            window: 100_000,
            max_tokens: 1000,
            effort: None,
            notes: Vec::new(),
        };
        for msg in ["change world to there", "move b to c"] {
            super::begin(&agent, msg);
            let (tx, _rx) = unbounded_channel();
            agent.turn(msg, &tx, &CancellationToken::new()).await;
        }
        assert_eq!(read(&a), "hello there\n");
        assert_eq!(read(&n), "fresh\n");
        assert!(!b.exists() && read(&c) == "bee\n");
        agent.host.ctx.journal.lock().unwrap().save().unwrap();
        let messages = agent.session.messages.clone();

        // As after `-c`: a new journal for the same session.
        let mut j = Journal::new(Some(store), &root);
        j.attach(&agent.session.id).unwrap();
        assert_eq!(j.checkpoints().len(), 2);
        assert_eq!(j.checkpoints()[0].files().len(), 2);
        assert!(j.checkpoints()[1].by_commands());

        // Code only, to before the second message: b is back, c is gone.
        let plan = j.plan(1);
        assert!(plan.by_commands() && plan.conflicts().is_empty());
        let r = j.apply(&plan);
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        assert_eq!(read(&b), "bee\n");
        assert!(!c.exists());
        j.forget_changes(1);

        // Code and conversation, to before the first.
        let pos = j.position(0, &messages).unwrap();
        assert_eq!(pos, 0);
        assert_eq!(j.position(1, &messages), Some(4));
        let r = j.apply(&j.plan(0));
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        assert_eq!(read(&a), "hello world\n");
        assert!(!n.exists());
        j.truncate(0);
        assert!(j.checkpoints().is_empty());
    }
}
