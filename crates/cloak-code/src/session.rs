//! Sessions, saved encrypted in cloak's vault (`code/sessions/ID`), so
//! `-c` continues the last one in a folder and `/resume` picks one.
//!
//! A session has a title: the name you gave it (`--name`, `/rename`), or
//! its first message. It can be forked (`--fork`, `/branch`): the copy
//! has a new id and its own copy of the checkpoints, so changing one
//! never changes the other. Old ones go by `[sessions] keep_days` and
//! `max` in code.toml, or `cloak code sessions purge`, their checkpoints
//! with them. A read-only store ([`Store::read_only`], `--ephemeral`)
//! loads but never writes.
//!
//! # Saved as it goes
//!
//! A session is saved as soon as you send a message, after each reply
//! of the model and each tool's result, and whole at the end of a turn,
//! so a crash, a kill or a power cut loses at most the step that was
//! running. To keep that cheap on a long session, the steps of the turn
//! that's running go to a second file beside it (`ID.turn`), rewritten
//! after each step with only what changed since the session's own file
//! was written; the end of the turn writes the session's file whole and
//! removes it. Both are encrypted by the vault and written whole, never
//! in place (a new file, flushed to disk, renamed over the old one), so
//! a crash leaves the old version or the new one. A turn file names the
//! exact session file it goes with (by hash): one left over from before
//! the session's file was last written is never used.
//!
//! A turn still open when a session is loaded was cut off:
//! [`Session::recover`] gives its unanswered tool calls a result saying
//! so, closes the turn, and says how far it got ([`CutOff`]).

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use cloak_reqwest::vault;

use crate::model::{Block, Message, Role, Usage};

/// A conversation and its bookkeeping.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    /// Its id.
    pub id: String,
    /// The folder it's about.
    pub cwd: PathBuf,
    /// The provider.
    pub provider: String,
    /// The model.
    pub model: String,
    /// When it started (Unix seconds).
    pub created: u64,
    /// When it last changed.
    pub updated: u64,
    /// The conversation.
    pub messages: Vec<Message>,
    /// Tokens used in all.
    pub usage: Usage,
    /// Tokens in the context after the last reply.
    #[serde(default)]
    pub context: u64,
    /// An external agent's own session id (claude-cli).
    #[serde(default)]
    pub external_id: Option<String>,
    /// Plans presented with `exit_plan`, oldest first (`/plan`).
    #[serde(default)]
    pub plans: Vec<crate::tools::interact::Plan>,
    /// The name you gave it (`--name`, `/rename`); else the title is its
    /// first message.
    #[serde(default)]
    pub name: Option<String>,
    /// The session it was forked from (`--fork`, `/branch`).
    #[serde(default)]
    pub forked_from: Option<String>,
    /// Its subagents' runs: what they were asked, did and said, so
    /// `/agents` shows them after `/resume` or `-c`.
    #[serde(default)]
    pub subagents: Vec<Transcript>,
    /// Its goal (`/goal`), if it has one: what, how far, what's left.
    #[serde(default)]
    pub goal: Option<crate::goal::Goal>,
    /// Its values and their placeholders (`[privacy] placeholders`),
    /// never sent.
    #[serde(default, skip_serializing_if = "crate::placeholders::Map::is_empty")]
    pub placeholders: crate::placeholders::Map,
    /// What each request to the model carried (`/audit sent`).
    #[serde(default, skip_serializing_if = "crate::sent::Log::is_empty")]
    pub sent: crate::sent::Log,
    /// The last turn: where it starts, and whether it ended. One still
    /// open when the session is loaded was cut off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<TurnMark>,
    /// How the last turn was cut off, found when the session was loaded
    /// ([`Session::recover`]); not saved.
    #[serde(skip)]
    pub cut: Option<CutOff>,
}

/// The turn that runs, or ran last.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnMark {
    /// Its first message (the prompt), by position.
    pub at: usize,
    /// When it started (Unix seconds).
    pub started: u64,
    /// It hasn't ended.
    pub open: bool,
}

/// A turn that stopped part way: the computer or cloak-code stopped
/// before it ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutOff {
    /// The steps it got through: the model's replies and the tools'
    /// results.
    pub steps: usize,
    /// Tool calls left without a result (given one now that says so).
    pub unanswered: usize,
}

impl CutOff {
    fn how_far(&self) -> String {
        match self.steps {
            0 => "before the model answered".to_string(),
            1 => "after 1 step".to_string(),
            n => format!("after {n} steps"),
        }
    }

    /// What to tell the user, in a sentence or two.
    pub fn notice(&self) -> String {
        let calls = match self.unanswered {
            0 => String::new(),
            1 => " 1 tool call never finished: it's marked as interrupted.".into(),
            n => format!(" {n} tool calls never finished: they're marked as interrupted."),
        };
        format!(
            "The last turn stopped {} (the computer or cloak-code stopped).{calls} Type \
             “continue” to pick it up.",
            self.how_far()
        )
    }
}

/// The result an unanswered tool call gets when its turn was cut off.
pub const INTERRUPTED: &str =
    "interrupted: no result (cloak-code stopped before this finished; it may or may not have run)";

/// A finished subagent's run, kept with its session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transcript {
    /// How it ended: agent, task, calls, report, tokens.
    pub status: crate::subagent::Status,
    /// Its conversation: the task, its tool calls and results, its
    /// replies.
    #[serde(default)]
    pub messages: Vec<Message>,
}

/// Now, in Unix seconds.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A random id: 32 hex digits, UUID-shaped where one is needed.
pub fn new_id() -> String {
    let b: [u8; 16] = rand::random();
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

impl Session {
    /// A new, empty session.
    pub fn new(cwd: &Path, provider: &str, model: &str) -> Session {
        let t = now();
        Session {
            id: new_id(),
            cwd: cwd.to_path_buf(),
            provider: provider.into(),
            model: model.into(),
            created: t,
            updated: t,
            messages: Vec::new(),
            usage: Usage::default(),
            context: 0,
            external_id: None,
            plans: Vec::new(),
            name: None,
            forked_from: None,
            subagents: Vec::new(),
            goal: None,
            placeholders: Default::default(),
            sent: Default::default(),
            turn: None,
            cut: None,
        }
    }

    /// Where the last turn starts: its mark, or else the last message of
    /// yours that isn't tool results (sessions from before the mark).
    fn last_turn_start(&self) -> Option<usize> {
        if let Some(t) = &self.turn {
            return Some(t.at.min(self.messages.len()));
        }
        self.messages.iter().rposition(|m| {
            m.role == Role::User
                && !m
                    .content
                    .iter()
                    .any(|b| matches!(b, Block::ToolResult { .. }))
        })
    }

    /// The last tool calls without a result: the last assistant message's
    /// calls that the message after it (if any) doesn't answer. With the
    /// assistant message's position.
    fn unanswered(&self) -> (usize, Vec<String>) {
        let Some(i) = self
            .messages
            .iter()
            .rposition(|m| m.role == Role::Assistant)
        else {
            return (0, Vec::new());
        };
        // Only when nothing but its results came after.
        if i + 2 < self.messages.len() {
            return (i, Vec::new());
        }
        let answered: Vec<&str> = self
            .messages
            .get(i + 1)
            .filter(|m| m.role == Role::User)
            .map(|m| {
                m.content
                    .iter()
                    .filter_map(|b| match b {
                        Block::ToolResult { id, .. } => Some(id.as_str()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let missing = self.messages[i]
            .content
            .iter()
            .filter_map(|b| match b {
                Block::ToolUse { id, .. } if !answered.contains(&id.as_str()) => Some(id.clone()),
                _ => None,
            })
            .collect();
        (i, missing)
    }

    /// Whether the last turn was cut off, and how far it got: its mark is
    /// still open (or, in a session from before the mark, a tool call has
    /// no result). A turn whose last reply came in whole wasn't, though
    /// its end may not have been saved.
    pub fn cut_off(&self) -> Option<CutOff> {
        let (_, missing) = self.unanswered();
        let open = self.turn.as_ref().is_some_and(|t| t.open);
        if !open && missing.is_empty() {
            return None;
        }
        let last = self.messages.last()?;
        if missing.is_empty()
            && last.role == Role::Assistant
            && !last
                .content
                .iter()
                .any(|b| matches!(b, Block::ToolUse { .. }))
        {
            return None;
        }
        let at = self.last_turn_start().unwrap_or(0);
        let steps = self
            .messages
            .iter()
            .skip(at + 1)
            .map(|m| match m.role {
                Role::Assistant => 1,
                _ => m
                    .content
                    .iter()
                    .filter(|b| matches!(b, Block::ToolResult { .. }))
                    .count(),
            })
            .sum();
        Some(CutOff {
            steps,
            unanswered: missing.len(),
        })
    }

    /// Makes a cut-off last turn one the model can carry on from: every
    /// tool call gets a result ([`INTERRUPTED`] for the ones that had
    /// none), a note ends the turn, and its mark is closed. Says how far
    /// it got (also kept in [`Session::cut`]); None if it wasn't cut off.
    pub fn recover(&mut self) -> Option<CutOff> {
        let Some(cut) = self.cut_off() else {
            // A whole last reply with its end unsaved: just closed.
            if let Some(t) = &mut self.turn {
                t.open = false;
            }
            return None;
        };
        let (i, missing) = self.unanswered();
        if !missing.is_empty() {
            let results: Vec<Block> = missing
                .into_iter()
                .map(|id| Block::ToolResult {
                    id,
                    content: INTERRUPTED.into(),
                    is_error: true,
                })
                .collect();
            match self.messages.get_mut(i + 1) {
                // With the results there are, before what follows them
                // (images, notes).
                Some(m) if m.role == Role::User => {
                    let at = m
                        .content
                        .iter()
                        .take_while(|b| matches!(b, Block::ToolResult { .. }))
                        .count();
                    m.content.splice(at..at, results);
                }
                _ => self.messages.push(Message {
                    role: Role::User,
                    content: results,
                }),
            }
        }
        self.messages.push(Message::assistant(format!(
            "[the turn was cut off {}: cloak-code or the computer stopped]",
            cut.how_far()
        )));
        if let Some(t) = &mut self.turn {
            t.open = false;
        }
        self.cut = Some(cut.clone());
        Some(cut)
    }

    /// Marks it changed.
    pub fn touch(&mut self) {
        self.updated = now();
    }

    /// Its title: its name, or its first message, shortened.
    pub fn title(&self) -> String {
        match self.name.as_deref().map(str::trim) {
            Some(n) if !n.is_empty() => crate::tools::one_line(n, 60),
            _ => self.auto_title(),
        }
    }

    /// Its first user message, shortened (the title when it has no name).
    pub fn auto_title(&self) -> String {
        self.messages
            .iter()
            .find(|m| m.role == Role::User && !m.text().starts_with("<system-note>"))
            .map(|m| crate::tools::one_line(&m.text(), 60))
            .unwrap_or_else(|| "(empty)".into())
    }
}

/// A saved session, as listed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    /// Its id.
    pub id: String,
    /// Its folder.
    pub cwd: PathBuf,
    /// Its title.
    pub title: String,
    /// When it last changed.
    pub updated: u64,
    /// How many messages it has (0 in entries from before it was kept).
    #[serde(default)]
    pub messages: usize,
    /// It has a name (the title is it).
    #[serde(default)]
    pub named: bool,
}

/// How many sessions to keep, and how long (`[sessions]` in code.toml).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keep {
    /// Sessions unchanged for longer than this many days go.
    pub days: Option<u64>,
    /// At most this many are kept (the oldest go first).
    pub max: usize,
}

impl Default for Keep {
    fn default() -> Keep {
        Keep {
            days: None,
            max: MAX_SESSIONS,
        }
    }
}

/// The most sessions kept unless `[sessions] max` says otherwise.
pub const MAX_SESSIONS: usize = 500;

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// The sessions folder in the vault (`code/sessions`). Clones share what
/// they know of the files written ([`Store::save_turn`] needs it).
#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
    checkpoints: Option<PathBuf>,
    read_only: bool,
    /// Each session file as this process last wrote or read it.
    bases: Arc<Mutex<HashMap<String, Base>>>,
}

/// A session's file as written: what a turn file builds on.
#[derive(Clone, Debug, Default)]
struct Base {
    /// The hash of its text.
    hash: String,
    /// Its size.
    bytes: usize,
    /// How many messages, requests (`sent`) and subagent runs it holds.
    messages: usize,
    requests: usize,
    subagents: usize,
}

impl Base {
    fn of(s: &Session, json: &[u8]) -> Base {
        Base {
            hash: crate::checkpoint::sha256(json),
            bytes: json.len(),
            messages: s.messages.len(),
            requests: s.sent.requests.len(),
            subagents: s.subagents.len(),
        }
    }
}

/// What a turn file holds: the steps since its session file was written.
#[derive(Serialize, Deserialize)]
struct Tail<'a> {
    /// The hash of the session file it goes with.
    base: String,
    /// The messages from this position on are these.
    from: usize,
    messages: Cow<'a, [Message]>,
    /// The requests (`sent`) from this one on are these.
    requests_from: usize,
    sent: crate::sent::Log,
    /// The subagent runs from this one on are these.
    subagents_from: usize,
    subagents: Cow<'a, [Transcript]>,
    /// The rest, small, whole.
    updated: u64,
    usage: Usage,
    context: u64,
    turn: Option<TurnMark>,
    name: Option<String>,
    external_id: Option<String>,
    plans: Cow<'a, [crate::tools::interact::Plan]>,
    goal: Option<crate::goal::Goal>,
    placeholders: Cow<'a, crate::placeholders::Map>,
}

impl Tail<'_> {
    fn apply(self, s: &mut Session) {
        s.messages.truncate(self.from);
        s.messages.extend(self.messages.into_owned());
        s.sent.put_back(self.requests_from, self.sent);
        s.subagents.truncate(self.subagents_from);
        s.subagents.extend(self.subagents.into_owned());
        s.updated = self.updated;
        s.usage = self.usage;
        s.context = self.context;
        s.turn = self.turn;
        s.name = self.name;
        s.external_id = self.external_id;
        s.plans = self.plans.into_owned();
        s.goal = self.goal;
        s.placeholders = self.placeholders.into_owned();
    }
}

/// A turn file past this size (and past half its session file's) means
/// the session file is written whole instead, and the turn file starts
/// again small.
const TAIL_MAX: usize = 256 * 1024;

impl Store {
    /// The store in `dir` (`code/sessions` of the settings folder).
    pub fn new(dir: &Path) -> Store {
        Store {
            dir: dir.to_path_buf(),
            checkpoints: None,
            read_only: false,
            bases: Arc::default(),
        }
    }

    /// Where session `id`'s turn file is.
    fn tail_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.turn"))
    }

    /// With the sessions' checkpoints in `dir` (`code/checkpoints`): a
    /// fork copies them, removing a session removes them.
    pub fn with_checkpoints(mut self, dir: &Path) -> Store {
        self.checkpoints = Some(dir.to_path_buf());
        self
    }

    /// A store that reads but never writes (`--ephemeral`): saving,
    /// forking and removing write nothing.
    pub fn read_only(mut self) -> Store {
        self.read_only = true;
        self
    }

    /// Whether it never writes.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index")
    }

    /// Every saved session, newest first.
    pub fn list(&self) -> Vec<Entry> {
        let mut v: Vec<Entry> = vault::read(&self.index_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        v.sort_by_key(|e| std::cmp::Reverse(e.updated));
        v
    }

    fn write_index(&self, index: &[Entry]) -> Result<(), String> {
        let json = serde_json::to_vec(index).map_err(|e| e.to_string())?;
        vault::write(&self.index_path(), &json).map_err(|e| format!("saving the session list: {e}"))
    }

    /// Saves one whole (encrypted) and updates the index; its turn file
    /// goes. Nothing is written if it hasn't changed since this store
    /// last wrote it. Past [`MAX_SESSIONS`], the oldest go, checkpoints
    /// too.
    pub fn save(&self, s: &Session) -> Result<(), String> {
        if s.messages.is_empty() || self.read_only {
            return Ok(());
        }
        if !valid_id(&s.id) {
            return Err("bad session id".into());
        }
        let json = serde_json::to_vec(s).map_err(|e| e.to_string())?;
        let base = Base::of(s, &json);
        let tail = self.tail_path(&s.id);
        let same = self
            .bases
            .lock()
            .unwrap()
            .get(&s.id)
            .is_some_and(|b| b.hash == base.hash);
        if same && !tail.exists() {
            return Ok(());
        }
        vault::write(&self.dir.join(&s.id), &json)
            .map_err(|e| format!("saving the session: {e}"))?;
        self.bases.lock().unwrap().insert(s.id.clone(), base);
        // It holds the turn now. (Were this lost to a crash, the turn file
        // names the file before, so it isn't used again.)
        let _ = std::fs::remove_file(&tail);
        self.index(s)
    }

    /// Saves a turn as it runs: only what changed since the session's
    /// file was last written, in its turn file (see the module's notes).
    /// The session's file is written whole instead the first time, and
    /// when the turn file would be big.
    pub fn save_turn(&self, s: &Session) -> Result<(), String> {
        if s.messages.is_empty() || self.read_only {
            return Ok(());
        }
        if !valid_id(&s.id) {
            return Err("bad session id".into());
        }
        let Some(base) = self.bases.lock().unwrap().get(&s.id).cloned() else {
            return self.save(s);
        };
        if base.messages > s.messages.len()
            || base.requests > s.sent.requests.len()
            || base.subagents > s.subagents.len()
        {
            // Shorter than its file (rewound, compacted): whole.
            return self.save(s);
        }
        // The last message of the file may have grown since (tool results
        // coming in, notes added to them): it's in the turn file again.
        let from = base.messages.saturating_sub(1);
        let requests_from = base.requests.saturating_sub(1);
        let tail = Tail {
            base: base.hash.clone(),
            from,
            messages: Cow::Borrowed(&s.messages[from..]),
            requests_from,
            sent: s.sent.since(requests_from),
            subagents_from: base.subagents,
            subagents: Cow::Borrowed(&s.subagents[base.subagents..]),
            updated: s.updated,
            usage: s.usage,
            context: s.context,
            turn: s.turn.clone(),
            name: s.name.clone(),
            external_id: s.external_id.clone(),
            plans: Cow::Borrowed(&s.plans),
            goal: s.goal.clone(),
            placeholders: Cow::Borrowed(&s.placeholders),
        };
        let json = serde_json::to_vec(&tail).map_err(|e| e.to_string())?;
        if json.len() > TAIL_MAX.max(base.bytes / 2) {
            return self.save(s);
        }
        vault::write(&self.tail_path(&s.id), &json).map_err(|e| format!("saving the session: {e}"))
    }

    /// Puts `s` in the index (its title, when, how many messages).
    fn index(&self, s: &Session) -> Result<(), String> {
        let mut index = self.list();
        index.retain(|e| e.id != s.id);
        index.push(Entry {
            id: s.id.clone(),
            cwd: s.cwd.clone(),
            title: s.title(),
            updated: s.updated,
            messages: s.messages.len(),
            named: s.name.is_some(),
        });
        index.sort_by_key(|e| std::cmp::Reverse(e.updated));
        let over = index.split_off(index.len().min(MAX_SESSIONS));
        self.write_index(&index)?;
        for e in over {
            self.remove_files(&e.id);
        }
        Ok(())
    }

    /// Deletes a session's file and checkpoints (not its index entry).
    fn remove_files(&self, id: &str) -> bool {
        if !valid_id(id) {
            return false;
        }
        let file = std::fs::remove_file(self.dir.join(id)).is_ok();
        let tail = std::fs::remove_file(self.tail_path(id)).is_ok();
        self.bases.lock().unwrap().remove(id);
        let checkpoints = self
            .checkpoints
            .as_ref()
            .is_some_and(|c| std::fs::remove_dir_all(c.join(id)).is_ok());
        file || tail || checkpoints
    }

    /// Removes these sessions: their files, checkpoints and index
    /// entries. Returns how many there were.
    pub fn remove(&self, ids: &[String]) -> Result<usize, String> {
        if self.read_only || ids.is_empty() {
            return Ok(0);
        }
        let mut index = self.list();
        let before = index.len();
        index.retain(|e| !ids.contains(&e.id));
        let listed = before - index.len();
        if listed > 0 {
            self.write_index(&index)?;
        }
        let found = ids.iter().filter(|id| self.remove_files(id)).count();
        Ok(found.max(listed))
    }

    /// Which sessions `keep` lets go at `now` (Unix seconds), newest
    /// first; never `except` (the one in use).
    pub fn expired(&self, keep: Keep, now: u64, except: Option<&str>) -> Vec<Entry> {
        let list = self.list();
        let mut out = Vec::new();
        // The one in use counts first.
        let mut kept = usize::from(list.iter().any(|e| except == Some(e.id.as_str())));
        for e in list {
            if except == Some(e.id.as_str()) {
                continue;
            }
            let old = keep
                .days
                .is_some_and(|d| now.saturating_sub(e.updated) > d.saturating_mul(86_400));
            if old || kept >= keep.max {
                out.push(e);
            } else {
                kept += 1;
            }
        }
        out
    }

    /// Removes what `keep` lets go (see [`Store::expired`]); returns
    /// how many went.
    pub fn prune(&self, keep: Keep, except: Option<&str>) -> Result<usize, String> {
        if self.read_only {
            return Ok(0);
        }
        let ids: Vec<String> = self
            .expired(keep, now(), except)
            .into_iter()
            .map(|e| e.id)
            .collect();
        self.remove(&ids)
    }

    /// A copy of `s` to carry on in: a new id, its own copy of the
    /// checkpoints (so restoring in one never touches the other's), and
    /// the original's id in `forked_from`. The copy is saved when it's
    /// next saved; a read-only store copies nothing to disk.
    pub fn fork(&self, s: &Session) -> Result<Session, String> {
        let mut f = s.clone();
        f.id = new_id();
        f.forked_from = Some(s.id.clone());
        // The claude CLI's own conversation can't be shared.
        f.external_id = None;
        f.created = now();
        f.updated = f.created;
        if let Some(n) = &s.name {
            f.name = Some(format!("{n} (fork)"));
        }
        if !self.read_only
            && let Some(c) = &self.checkpoints
        {
            crate::checkpoint::copy_folder(c, &s.id, &f.id)?;
        }
        Ok(f)
    }

    /// The sessions whose id starts with `prefix`.
    pub fn find(&self, prefix: &str) -> Vec<Entry> {
        self.list()
            .into_iter()
            .filter(|e| e.id.starts_with(prefix))
            .collect()
    }

    /// Loads one, with the steps of a turn that ran after its file was
    /// written (its turn file). A turn cut off shows in
    /// [`Session::cut_off`]; [`Session::recover`] closes it.
    pub fn load(&self, id: &str) -> Result<Session, String> {
        if !valid_id(id) {
            return Err(format!("no session {id}"));
        }
        let bytes = vault::read(&self.dir.join(id)).map_err(|e| format!("session {id}: {e}"))?;
        let mut s: Session =
            serde_json::from_slice(&bytes).map_err(|e| format!("session {id} is damaged: {e}"))?;
        let base = Base::of(&s, &bytes);
        if let Some(tail) = self.tail(id, &base) {
            tail.apply(&mut s);
        }
        self.bases.lock().unwrap().insert(id.to_string(), base);
        Ok(s)
    }

    /// Session `id`'s turn file, if it goes with its file as it is
    /// (`base`) and can be read.
    fn tail(&self, id: &str, base: &Base) -> Option<Tail<'static>> {
        let path = self.tail_path(id);
        if !path.exists() {
            return None;
        }
        let bytes = vault::read(&path)
            .map_err(|e| tracing::warn!("session {id}'s last turn: {e}"))
            .ok()?;
        let t: Tail = serde_json::from_slice(&bytes)
            .map_err(|e| tracing::warn!("session {id}'s last turn is damaged: {e}"))
            .ok()?;
        (t.base == base.hash
            && t.from <= base.messages
            && t.requests_from <= base.requests
            && t.subagents_from <= base.subagents)
            .then_some(t)
    }

    /// When session `e` was last written to: its file or its turn file,
    /// whichever is newer (Unix seconds); what the index says if that's
    /// later.
    pub fn last_write(&self, e: &Entry) -> u64 {
        self.written_at(e).as_secs()
    }

    /// [`Store::last_write`], to the nanosecond where the files say: two
    /// sessions written in the same second are told apart.
    fn written_at(&self, e: &Entry) -> std::time::Duration {
        let mtime = |p: PathBuf| {
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .unwrap_or_default()
        };
        let listed = std::time::Duration::from_secs(e.updated);
        if !valid_id(&e.id) {
            return listed;
        }
        listed
            .max(mtime(self.dir.join(&e.id)))
            .max(mtime(self.tail_path(&e.id)))
    }

    /// The session last active in `cwd`: the one written to last (not the
    /// one started last), a turn cut off part way included.
    pub fn last_in(&self, cwd: &Path) -> Option<Entry> {
        self.list()
            .into_iter()
            .filter(|e| e.cwd == cwd)
            .map(|e| (self.written_at(&e), e))
            // The first of equals: the index's newest.
            .fold(
                None,
                |best: Option<(std::time::Duration, Entry)>, (t, e)| match best {
                    Some((bt, _)) if bt >= t => best,
                    _ => Some((t, e)),
                },
            )
            .map(|(_, e)| e)
    }
}

/// Which session carries on (`-c`, `--resume`, `/resume`): its title, how
/// many messages, when it was last active.
pub fn continuing(s: &Session) -> String {
    format!(
        "Continuing “{}” ({} message{}, last active {}).",
        s.title(),
        s.messages.len(),
        if s.messages.len() == 1 { "" } else { "s" },
        ago(s.updated)
    )
}

/// "3 minutes ago".
pub fn ago(t: u64) -> String {
    let d = now().saturating_sub(t);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86_399 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86_400),
    }
}

/// An age as `--older-than` takes it: `30d`, `12h`, `2w`, `90m`, or a
/// number of days. In seconds.
pub fn parse_age(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (n, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => (&s[..i], &s[i..]),
        None => (s, "d"),
    };
    let n: u64 = n
        .parse()
        .map_err(|_| format!("`{s}` isn't an age: try 30d, 12h or 2w"))?;
    let mul = match unit.trim() {
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => return Err(format!("`{s}` isn't an age: try 30d, 12h or 2w")),
    };
    Ok(n.saturating_mul(mul))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_list_load() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let mut s = Session::new(Path::new("/proj"), "ollama", "qwen");
        s.messages.push(Message::user("fix the build please"));
        s.messages.push(Message::assistant("done"));
        store.save(&s).unwrap();
        let raw = std::fs::read(dir.path().join(&s.id)).unwrap();
        assert!(vault::is_sealed(&raw) && !String::from_utf8_lossy(&raw).contains("fix the build"));
        let list = store.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].title, "fix the build please");
        assert_eq!(list[0].messages, 2);
        assert_eq!(store.last_in(Path::new("/proj")).unwrap().id, s.id);
        assert!(store.last_in(Path::new("/other")).is_none());
        let back = store.load(&s.id).unwrap();
        assert_eq!(back.messages, s.messages);
        assert!(store.load("../etc").is_err());
        assert_eq!(new_id().len(), 36);
    }

    #[test]
    fn names_are_titles() {
        let mut s = Session::new(Path::new("/p"), "fake", "m");
        assert_eq!(s.title(), "(empty)");
        s.messages.push(Message::user("first words"));
        assert_eq!(s.title(), "first words");
        s.name = Some("  release prep ".into());
        assert_eq!(s.title(), "release prep");
        s.name = Some(" ".into());
        assert_eq!(s.title(), "first words");
    }

    #[test]
    fn read_only_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(&dir.path().join("sessions"))
            .with_checkpoints(&dir.path().join("checkpoints"))
            .read_only();
        let mut s = Session::new(Path::new("/p"), "fake", "m");
        s.messages.push(Message::user("hello"));
        store.save(&s).unwrap();
        let f = store.fork(&s).unwrap();
        assert_ne!(f.id, s.id);
        assert_eq!(store.remove(std::slice::from_ref(&s.id)).unwrap(), 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn keep_and_prune() {
        let dir = tempfile::tempdir().unwrap();
        let cps = dir.path().join("checkpoints");
        let store = Store::new(&dir.path().join("sessions")).with_checkpoints(&cps);
        let t = now();
        let mut ids = Vec::new();
        for (i, age_days) in [0u64, 1, 10, 40, 100].iter().enumerate() {
            let mut s = Session::new(Path::new("/p"), "fake", "m");
            s.messages.push(Message::user(format!("session {i}")));
            s.updated = t - age_days * 86_400 - 5;
            store.save(&s).unwrap();
            std::fs::create_dir_all(cps.join(&s.id)).unwrap();
            std::fs::write(cps.join(&s.id).join("index"), b"x").unwrap();
            ids.push(s.id);
        }
        let keep = Keep {
            days: Some(30),
            max: 500,
        };
        let gone: Vec<String> = store
            .expired(keep, t, None)
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(gone, vec![ids[3].clone(), ids[4].clone()]);
        // At most two, never the one in use.
        let keep = Keep { days: None, max: 2 };
        let gone: Vec<String> = store
            .expired(keep, t, Some(&ids[4]))
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(gone, vec![ids[1].clone(), ids[2].clone(), ids[3].clone()]);
        assert_eq!(store.prune(keep, Some(&ids[4])).unwrap(), 3);
        let left: Vec<String> = store.list().into_iter().map(|e| e.id).collect();
        assert_eq!(left, vec![ids[0].clone(), ids[4].clone()]);
        for id in &ids[1..4] {
            assert!(!dir.path().join("sessions").join(id).exists());
            assert!(!cps.join(id).exists(), "its checkpoints went too");
        }
        assert!(cps.join(&ids[0]).exists());
    }

    fn call(id: &str) -> Block {
        Block::ToolUse {
            id: id.into(),
            name: "read".into(),
            input: serde_json::json!({"path": "a.txt"}),
        }
    }

    fn result(id: &str) -> Block {
        Block::ToolResult {
            id: id.into(),
            content: "ok".into(),
            is_error: false,
        }
    }

    /// A session with one whole turn, saved, and a second one started.
    fn with_turn(store: &Store) -> Session {
        let mut s = Session::new(Path::new("/proj"), "fake", "m");
        s.messages.push(Message::user("hello"));
        s.messages.push(Message::assistant("hi"));
        store.save(&s).unwrap();
        s.turn = Some(TurnMark {
            at: s.messages.len(),
            started: now(),
            open: true,
        });
        s.messages.push(Message::user("fix the build"));
        s
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// Each step goes to the turn file (encrypted), the session's own
    /// file untouched; loading puts them together; a whole save takes the
    /// turn file in.
    #[test]
    fn steps_go_to_the_turn_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let mut s = with_turn(&store);
        let file = dir.path().join(&s.id);
        let before = std::fs::read(&file).unwrap();
        store.save_turn(&s).unwrap();
        s.messages.push(Message {
            role: Role::Assistant,
            content: vec![call("c1"), call("c2")],
        });
        store.save_turn(&s).unwrap();
        // One result in, the other still running.
        s.messages.push(Message {
            role: Role::User,
            content: vec![result("c1")],
        });
        store.save_turn(&s).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), before, "untouched");
        let tail = dir.path().join(format!("{}.turn", s.id));
        let raw = std::fs::read(&tail).unwrap();
        assert!(vault::is_sealed(&raw) && !String::from_utf8_lossy(&raw).contains("fix the"));
        // As another process finds it.
        let back = Store::new(dir.path()).load(&s.id).unwrap();
        assert_eq!(back.messages, s.messages);
        assert_eq!(back.turn, s.turn);
        assert_eq!(
            back.cut_off(),
            Some(CutOff {
                steps: 2,
                unanswered: 1
            })
        );
        // The turn ends: whole, and the turn file goes.
        s.messages.last_mut().unwrap().content.push(result("c2"));
        s.messages.push(Message::assistant("fixed"));
        s.turn.as_mut().unwrap().open = false;
        store.save(&s).unwrap();
        assert!(!tail.exists());
        let back = Store::new(dir.path()).load(&s.id).unwrap();
        assert_eq!(back.messages, s.messages);
        assert_eq!(back.cut_off(), None);
        // Nothing changed: nothing written.
        let t = std::fs::metadata(&file).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        store.save(&s).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), t);
    }

    /// A crash after the session's file was written whole but before its
    /// turn file went: the turn file names the file before, and isn't
    /// used again (no message twice).
    #[test]
    fn an_old_turn_file_is_never_used() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let mut s = with_turn(&store);
        s.messages.push(Message::assistant("working on it"));
        store.save_turn(&s).unwrap();
        let tail = dir.path().join(format!("{}.turn", s.id));
        let old = std::fs::read(&tail).unwrap();
        s.messages.push(Message::user("and the tests"));
        s.turn.as_mut().unwrap().open = false;
        store.save(&s).unwrap();
        std::fs::write(&tail, &old).unwrap();
        let back = Store::new(dir.path()).load(&s.id).unwrap();
        assert_eq!(back.messages, s.messages);
        // A damaged one is passed over too.
        std::fs::write(&tail, b"garbage").unwrap();
        assert_eq!(
            Store::new(dir.path()).load(&s.id).unwrap().messages,
            s.messages
        );
    }

    /// Writes are whole: a crash mid-write leaves a temporary file beside
    /// the old one, which is still what's read; nothing temporary is left
    /// after a write; a read-only store writes no turn file.
    #[test]
    fn writes_are_whole() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let mut s = with_turn(&store);
        store.save_turn(&s).unwrap();
        let mut names = files_in(dir.path());
        names.retain(|n| n.ends_with(".tmp"));
        assert!(names.is_empty(), "{names:?}");
        // What a crash mid-write leaves: half a new file, not renamed.
        let half = dir.path().join(format!("{}.0123456789abcdef.tmp", s.id));
        std::fs::write(&half, b"half a fi").unwrap();
        let back = Store::new(dir.path()).load(&s.id).unwrap();
        assert_eq!(back.messages, s.messages);
        assert_eq!(store.list().len(), 1);
        s.messages.push(Message::assistant("more"));
        store.save(&s).unwrap();
        assert_eq!(store.load(&s.id).unwrap().messages, s.messages);
        let ro = tempfile::tempdir().unwrap();
        Store::new(ro.path()).read_only().save_turn(&s).unwrap();
        assert!(files_in(ro.path()).is_empty());
    }

    /// A long turn's steps don't make the turn file ever bigger: past
    /// its limit the session's file is written whole, and the turn file
    /// starts again.
    #[test]
    fn a_big_turn_is_written_whole() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let mut s = with_turn(&store);
        let tail = dir.path().join(format!("{}.turn", s.id));
        for i in 0..40 {
            s.messages
                .push(Message::assistant("x".repeat(20_000) + &i.to_string()));
            store.save_turn(&s).unwrap();
            let size = std::fs::metadata(&tail).map_or(0, |m| m.len() as usize);
            let whole = std::fs::metadata(dir.path().join(&s.id)).unwrap().len() as usize;
            assert!(size < TAIL_MAX.max(whole / 2) + 25_000, "{size} {whole}");
        }
        assert_eq!(
            Store::new(dir.path()).load(&s.id).unwrap().messages,
            s.messages
        );
    }

    /// Cut off part way through the tools: each call without a result
    /// gets one that says so (after the results there are, before images),
    /// a note ends the turn, and the history is one a provider takes.
    #[test]
    fn a_cut_off_turn_is_closed() {
        let mut s = Session::new(Path::new("/p"), "fake", "m");
        s.messages.push(Message::user("one"));
        s.messages.push(Message::assistant("done"));
        s.turn = Some(TurnMark {
            at: 2,
            started: 0,
            open: true,
        });
        s.messages.push(Message::user("two"));
        s.messages.push(Message {
            role: Role::Assistant,
            content: vec![call("a")],
        });
        s.messages.push(Message {
            role: Role::User,
            content: vec![result("a")],
        });
        s.messages.push(Message {
            role: Role::Assistant,
            content: vec![Block::Text { text: "and".into() }, call("b"), call("c")],
        });
        s.messages.push(Message {
            role: Role::User,
            content: vec![
                result("b"),
                Block::Image {
                    media_type: "image/png".into(),
                    data: "AA==".into(),
                    name: "x.png".into(),
                    tool: None,
                },
            ],
        });
        let cut = s.recover().unwrap();
        assert_eq!(
            cut,
            CutOff {
                steps: 4,
                unanswered: 1
            }
        );
        assert_eq!(s.cut.as_ref(), Some(&cut));
        assert!(!s.turn.as_ref().unwrap().open);
        let last = &s.messages[s.messages.len() - 2];
        assert!(
            matches!(&last.content[1], Block::ToolResult { id, content, is_error: true }
            if id == "c" && content == INTERRUPTED)
        );
        assert!(matches!(last.content[2], Block::Image { .. }));
        assert_eq!(
            s.messages.last().unwrap().text(),
            "[the turn was cut off after 4 steps: cloak-code or the computer stopped]"
        );
        valid_history(&s.messages);
        // Once only.
        assert_eq!(s.recover(), None);
        assert!(
            cut.notice().contains("stopped after 4 steps"),
            "{}",
            cut.notice()
        );
        assert!(cut.notice().contains("Type “continue”"));
    }

    /// Every tool call has its result in the next message, and the
    /// history ends with the model (so "continue" can come next).
    fn valid_history(m: &[Message]) {
        for (i, msg) in m.iter().enumerate() {
            let calls = msg.tool_uses();
            if calls.is_empty() {
                continue;
            }
            let next = &m[i + 1];
            for (id, _, _) in calls {
                assert!(
                    next.content
                        .iter()
                        .any(|b| matches!(b, Block::ToolResult { id: r, .. } if *r == id)),
                    "{id} has no result"
                );
            }
        }
        assert_eq!(m.last().unwrap().role, Role::Assistant);
    }

    /// The other ways a turn stops: before any answer (just the prompt),
    /// right after calls (no results at all), in a session from before
    /// the mark, and not at all (the last reply whole, its end unsaved).
    #[test]
    fn cut_off_or_not() {
        let base = || {
            let mut s = Session::new(Path::new("/p"), "fake", "m");
            s.turn = Some(TurnMark {
                at: 0,
                started: 0,
                open: true,
            });
            s.messages.push(Message::user("go"));
            s
        };
        let mut s = base();
        assert_eq!(
            s.recover(),
            Some(CutOff {
                steps: 0,
                unanswered: 0
            })
        );
        valid_history(&s.messages);
        assert!(
            s.cut
                .unwrap()
                .notice()
                .contains("before the model answered")
        );

        let mut s = base();
        s.messages.push(Message {
            role: Role::Assistant,
            content: vec![call("x"), call("y")],
        });
        assert_eq!(s.recover().unwrap().unanswered, 2);
        valid_history(&s.messages);
        assert_eq!(s.messages.len(), 4);

        let mut s = base();
        s.turn = None;
        s.messages.push(Message {
            role: Role::Assistant,
            content: vec![call("x")],
        });
        assert_eq!(
            s.cut_off(),
            Some(CutOff {
                steps: 1,
                unanswered: 1
            })
        );

        let mut s = base();
        s.messages.push(Message::assistant("all done"));
        assert_eq!(s.recover(), None);
        assert!(!s.turn.as_ref().unwrap().open);
        assert_eq!(s.messages.len(), 2);
        // Closed turns, whole: nothing to do.
        let mut s = base();
        s.turn.as_mut().unwrap().open = false;
        s.messages.push(Message::assistant("ok"));
        assert_eq!(s.recover(), None);
    }

    /// `-c` takes the session last written to in the folder, a turn cut
    /// off part way included: not the one started last, nor the one the
    /// index lists first.
    #[test]
    fn continue_takes_the_last_written() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let t = now();
        let set_time = |p: &Path, secs: u64| {
            let f = std::fs::File::options().write(true).open(p).unwrap();
            f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(secs))
                .unwrap();
        };
        // The work in progress: started first, its turn's steps written
        // last (its whole file older).
        let mut work = Session::new(Path::new("/proj"), "fake", "m");
        work.messages.push(Message::user("refactor the parser"));
        work.created = t - 7200;
        work.updated = t - 7000;
        store.save(&work).unwrap();
        set_time(&dir.path().join(&work.id), t - 7000);
        // A short "hello" session, started and saved later.
        let mut hello = Session::new(Path::new("/proj"), "fake", "m");
        hello.messages.push(Message::user("hello"));
        hello.messages.push(Message::assistant("hi"));
        hello.created = t - 3600;
        hello.updated = t - 3600;
        store.save(&hello).unwrap();
        set_time(&dir.path().join(&hello.id), t - 3600);
        // Elsewhere, newer still.
        let mut other = Session::new(Path::new("/elsewhere"), "fake", "m");
        other.messages.push(Message::user("x"));
        store.save(&other).unwrap();
        assert_eq!(store.last_in(Path::new("/proj")).unwrap().id, hello.id);
        // The work's turn goes on (cut off later): it's the one.
        work.turn = Some(TurnMark {
            at: 1,
            started: t - 60,
            open: true,
        });
        work.messages.push(Message {
            role: Role::Assistant,
            content: vec![call("r")],
        });
        store.save_turn(&work).unwrap();
        set_time(&dir.path().join(format!("{}.turn", work.id)), t - 30);
        assert_eq!(store.list()[0].id, other.id);
        let e = store.last_in(Path::new("/proj")).unwrap();
        assert_eq!(e.id, work.id);
        assert_eq!(store.last_write(&e), t - 30);
        let back = store.load(&e.id).unwrap();
        assert!(back.cut_off().is_some());
        assert!(
            continuing(&back)
                .starts_with("Continuing “refactor the parser” (2 messages, last active")
        );
    }

    #[test]
    fn ages() {
        assert_eq!(parse_age("30d").unwrap(), 30 * 86_400);
        assert_eq!(parse_age("12h").unwrap(), 12 * 3600);
        assert_eq!(parse_age("2w").unwrap(), 14 * 86_400);
        assert_eq!(parse_age("7").unwrap(), 7 * 86_400);
        assert!(parse_age("soon").is_err());
        assert!(parse_age("3y").is_err());
    }
}
