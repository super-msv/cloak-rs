//! What the app keeps: who you are, settings, the relay link, message
//! history, and what's running.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use clap::Parser;
use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::net::Plan;
use cloak_send::timer;
use cloak_send::transfer::Target;
use cloak_send::{Link, Offer, RelayUrl, Route, Session, What};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{Notify, mpsc};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Result<PublicKey, String> {
    let bad = || "not a key".to_string();
    if text.len() != 64 || !text.is_ascii() {
        return Err(bad());
    }
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(key)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The app's settings, kept in `desktop.json` next to the contacts.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub relay: String,
    /// Reach the relay through cloak's VPN tunnels (when set up).
    pub vpn: bool,
    /// Never reach the relay directly, even with `direct` on.
    pub vpn_only: bool,
    /// Without a VPN, reach the relay directly instead of over Tor: it then
    /// sees your address (never your content).
    pub direct: bool,
    /// Desktop notifications (they name the sender, never the content).
    pub notify: bool,
    /// Keep message history on this device.
    pub history: bool,
    /// Cover traffic in live chats (see [`cloak_send::cover`]).
    pub cover: bool,
    /// Where received files go (the Downloads folder if unset).
    pub downloads: Option<PathBuf>,
    /// The look: one of the themes in the settings ("night" by default).
    pub theme: String,
    /// Keep running in the tray (and receiving) when the window closes.
    pub tray: bool,
    /// Send and seal files as they are, with their metadata (GPS
    /// position, camera, author...): off by default (see
    /// `cloak_send::strip`).
    pub keep_metadata: bool,
    /// The width of the conversation list and of the thread pane, as
    /// last dragged.
    pub rail_width: Option<u32>,
    pub thread_width: Option<u32>,
    /// With the vault locked by a passphrase: lock the app after this many
    /// minutes without input (0: never; see [`crate::idle::CHOICES`]).
    pub idle_lock: u32,
    /// Hide the window from screenshots, recordings and screen sharing
    /// (Windows and macOS). Unset: on when the vault is locked with a
    /// passphrase.
    pub capture_protect: Option<bool>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            relay: cloak_send::net::DEFAULT_RELAY.into(),
            vpn: true,
            vpn_only: false,
            direct: false,
            notify: true,
            history: true,
            cover: false,
            downloads: None,
            theme: "night".into(),
            tray: true,
            keep_metadata: false,
            rail_width: None,
            thread_width: None,
            idle_lock: crate::idle::DEFAULT_MINUTES,
            capture_protect: None,
        }
    }
}

/// A file in a message.
#[derive(Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub size: Option<u64>,
    /// Where it is on this device.
    pub path: Option<String>,
    pub folder: bool,
}

/// A line in a conversation.
#[derive(Clone, Serialize, Deserialize)]
pub struct Msg {
    pub id: String,
    pub at: u64,
    pub mine: bool,
    /// Who sent it, as you know them.
    pub from: String,
    /// "text", "file" or "system".
    pub kind: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub file: Option<FileInfo>,
    /// "", "sending", "waiting" (for them to come online), "sent", "failed".
    #[serde(default)]
    pub state: String,
    /// Bytes so far, while sending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<u64>,
    /// Emoji people put on it.
    #[serde(default)]
    pub reactions: Vec<Reacted>,
    /// In a thread: the message it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Left in your mailbox while you were away: whether it was sent to a
    /// prekey (forward secret) or only to your long-term key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_secret: Option<bool>,
    /// Left in your mailbox: whether it came through your prekeys, so only
    /// the sender could have made it (false: whoever has your identity key
    /// could have).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_verified: Option<bool>,
    /// A disappearing message: when it's deleted from the history (Unix
    /// seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// In a group: the sender's key (hex), so only they can delete it for
    /// everyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Someone's reaction to a message.
#[derive(Clone, Serialize, Deserialize)]
pub struct Reacted {
    /// Their key (hex).
    pub key: String,
    pub name: String,
    pub emoji: String,
}

impl Msg {
    pub fn new(kind: &str, mine: bool, from: &str) -> Msg {
        Msg {
            id: hex(&rand::random::<[u8; 12]>()),
            at: now(),
            mine,
            from: from.to_string(),
            kind: kind.into(),
            text: String::new(),
            file: None,
            state: String::new(),
            progress: None,
            reactions: Vec::new(),
            reply_to: None,
            forward_secret: None,
            sender_verified: None,
            expires_at: None,
            key: None,
        }
    }

    pub fn system(text: &str) -> Msg {
        let mut m = Msg::new("system", false, "");
        m.text = text.to_string();
        m
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Conv {
    pub msgs: Vec<Msg>,
    pub unread: u32,
}

/// Conversations by ID: `c:<key>` for a contact, `g:<id>` for a group,
/// `x:<job>` for a chat on a code (never kept).
#[derive(Default, Serialize, Deserialize)]
pub struct History {
    pub convs: BTreeMap<String, Conv>,
}

const KEEP_PER_CONV: usize = 3000;

/// What happens while the app is locked, kept sealed in its queue
/// ([`crate::idle::Queue`]) until it's unlocked.
#[derive(Serialize, Deserialize)]
pub enum Queued {
    /// A live chat's conversation as it was when the app locked (live
    /// chats are never saved).
    Conv { id: String, conv: Conv },
    Post {
        conv: String,
        msg: Box<Msg>,
        unread: bool,
    },
    React {
        conv: String,
        id: String,
        key: String,
        name: String,
        emoji: String,
    },
    /// Messages deleted (see [`Core::unsend`]).
    Unsend {
        conv: String,
        ids: Vec<String>,
        by: By,
        key: String,
    },
}

/// Whose messages a deletion may take.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum By {
    /// Yours, and theirs: you deleting from your own history.
    You,
    /// Only the sender's own: a contact deleting theirs for everyone.
    Them,
    /// Only those from a group member with this key (hex): one deleting
    /// theirs for everyone.
    Member,
}

/// Overwrites what a message says (best effort: copies made before, by
/// the window or the allocator, aren't reached).
fn wipe(m: &mut Msg) {
    use zeroize::Zeroize;
    m.text.zeroize();
    m.from.zeroize();
    if let Some(f) = &mut m.file {
        f.name.zeroize();
        if let Some(p) = &mut f.path {
            p.zeroize();
        }
    }
    for r in &mut m.reactions {
        r.name.zeroize();
        r.emoji.zeroize();
    }
}

/// Seals what happened into the locked queue.
fn push(queue: &mut crate::idle::Queue, q: &Queued) {
    queue.push(&zeroize::Zeroizing::new(
        serde_json::to_vec(q).expect("json"),
    ));
}

impl History {
    /// Adds (or replaces, by ID) a message.
    fn put(&mut self, conv: &str, msg: Msg, unread: bool) {
        let c = self.convs.entry(conv.to_string()).or_default();
        match c.msgs.iter_mut().find(|m| m.id == msg.id) {
            Some(m) => *m = msg,
            None => {
                c.msgs.push(msg);
                if unread {
                    c.unread += 1;
                }
                let extra = c.msgs.len().saturating_sub(KEEP_PER_CONV);
                c.msgs.drain(..extra);
            }
        }
    }

    /// Deletes messages: those of `ids` that `by` may (see [`By`]; a
    /// member's are told by `key`). Returns the IDs deleted.
    fn unsend(&mut self, conv: &str, ids: &[String], by: By, key: &str) -> Vec<String> {
        let Some(c) = self.convs.get_mut(conv) else {
            return Vec::new();
        };
        let may = |m: &Msg| {
            ids.contains(&m.id)
                && m.kind != "system"
                && match by {
                    By::You => true,
                    By::Them => !m.mine,
                    By::Member => !m.mine && m.key.as_deref() == Some(key),
                }
        };
        let mut gone = Vec::new();
        for m in c.msgs.iter_mut().filter(|m| may(m)) {
            gone.push(m.id.clone());
            wipe(m);
        }
        c.msgs.retain(|m| !gone.contains(&m.id));
        let theirs = c
            .msgs
            .iter()
            .filter(|m| !m.mine && m.kind != "system")
            .count();
        c.unread = c.unread.min(theirs as u32);
        gone
    }

    /// Sets (or with an empty emoji, takes back) someone's reaction.
    fn react(&mut self, conv: &str, id: &str, key: &str, name: &str, emoji: &str) -> Option<Msg> {
        let m = self
            .convs
            .get_mut(conv)?
            .msgs
            .iter_mut()
            .find(|m| m.id == id)?;
        m.reactions.retain(|r| r.key != key);
        if !emoji.is_empty() {
            m.reactions.push(Reacted {
                key: key.into(),
                name: name.into(),
                emoji: emoji.into(),
            });
        }
        Some(m.clone())
    }

    /// Empties it for the idle lock: the live chats' conversations (never
    /// saved) go into `queue`, sealed; every message is overwritten, then
    /// dropped. The rest is on disk, in the vault.
    pub fn put_away(&mut self, queue: &mut crate::idle::Queue) {
        for (id, c) in &self.convs {
            if id.starts_with("x:") {
                let mut item = Queued::Conv {
                    id: id.clone(),
                    conv: Conv {
                        msgs: c.msgs.clone(),
                        unread: c.unread,
                    },
                };
                push(queue, &item);
                if let Queued::Conv { conv, .. } = &mut item {
                    conv.msgs.iter_mut().for_each(wipe);
                }
            }
        }
        for c in self.convs.values_mut() {
            c.msgs.iter_mut().for_each(wipe);
        }
        self.convs.clear();
    }

    /// Applies what was queued while locked.
    pub fn apply(&mut self, q: Queued) {
        match q {
            Queued::Conv { id, conv } => {
                self.convs.insert(id, conv);
            }
            Queued::Post { conv, msg, unread } => {
                if !timer::expired(msg.expires_at, now()) {
                    self.put(&conv, *msg, unread);
                }
            }
            Queued::React {
                conv,
                id,
                key,
                name,
                emoji,
            } => {
                self.react(&conv, &id, &key, &name, &emoji);
            }
            Queued::Unsend { conv, ids, by, key } => {
                self.unsend(&conv, &ids, by, &key);
            }
        }
    }

    /// Deletes the disappearing messages due at `now`: their IDs, by
    /// conversation.
    fn expire(&mut self, now: u64) -> Vec<(String, Vec<String>)> {
        let mut gone = Vec::new();
        for (id, c) in &mut self.convs {
            let due: Vec<String> = c
                .msgs
                .iter()
                .filter(|m| timer::expired(m.expires_at, now))
                .map(|m| m.id.clone())
                .collect();
            if due.is_empty() {
                continue;
            }
            c.msgs.retain(|m| !timer::expired(m.expires_at, now));
            let theirs = c.msgs.iter().filter(|m| !m.mine).count();
            c.unread = c.unread.min(theirs as u32);
            gone.push((id.clone(), due));
        }
        gone
    }
}

pub enum Running {
    /// A session joined with a code, its offer not yet taken.
    Offered(Box<Session>, Offer),
    /// Something going on; lines go to it if it's a chat.
    Task(tokio::task::AbortHandle, Option<mpsc::Sender<String>>),
}

pub struct Core {
    pub app: AppHandle,
    /// The contacts folder (shared with the command line).
    pub dir: PathBuf,
    me: Mutex<Identity>,
    settings: Mutex<Settings>,
    link: tokio::sync::Mutex<Option<Link>>,
    history: Mutex<History>,
    pub vault: crate::vault::Vault,
    pub jobs: Mutex<HashMap<u64, Running>>,
    next_job: AtomicU64,
    /// Tells the inbox to look again (contacts, groups or settings changed).
    pub kick: Notify,
    /// Tells the inbox the identity changed: open every mailbox afresh.
    pub fresh: AtomicBool,
    status: Mutex<Status>,
    /// The conversation shown in the window (see [`Core::viewing`]).
    open_conv: Mutex<Option<String>>,
    /// Locked after idling (see [`crate::idle`]): what arrived since.
    locked: Mutex<Option<Locked>>,
    /// Held by the inbox while it collects: the idle lock waits for it
    /// (a while), so no mailbox is left half-read.
    pub pass: tokio::sync::Mutex<()>,
}

/// While locked: what arrived, sealed, and the new messages among it (only
/// their number is shown).
pub struct Locked {
    queue: crate::idle::Queue,
    counted: std::collections::HashSet<String>,
}

/// The name the locked queue's key is the vault's for (a history key; no
/// such file is ever written).
const QUEUE_NAME: &str = "desktop-history.queue";

/// The vault key the locked queue's secret is encrypted with: there only
/// while the vault is open.
pub fn queue_key(dir: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    cloak_reqwest::vault::key_for_file(&dir.join(QUEUE_NAME))
        .map(|(k, _)| k)
        .map_err(|e| e.to_string())
}

/// How the connection is, for the UI.
#[derive(Clone, Serialize, Default)]
pub struct Status {
    /// "vpn", "tor", "direct", "connecting" or "offline".
    pub route: String,
    /// Why, when it's not as wanted.
    pub note: String,
    /// The VPN is set up (`cloak setup`).
    pub vpn_ready: bool,
}

#[derive(Parser)]
struct VpnOnly {
    #[command(flatten)]
    vpn: cloak_reqwest::cli::VpnArgs,
}

/// What loading the settings folder warned about at startup (for the leak
/// check).
pub static LOAD_WARNINGS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The VPN options: the environment's, with the ones the window sets
/// (`options.env`) read again, so a change counts without a restart. A
/// variable set outside cloak still wins.
pub fn vpn_args() -> Result<cloak_reqwest::cli::VpnArgs, String> {
    use clap::ValueEnum;
    let mut vpn = VpnOnly::try_parse_from(["cloak"])
        .map_err(|e| e.to_string())?
        .vpn;
    if let Some(dir) = cloak_reqwest::envfile::config_dir() {
        let o = cloak_reqwest::setup::options(&dir);
        let loaded = cloak_reqwest::envfile::loaded();
        let ours = |k: &str| std::env::var_os(k).is_none() || loaded.iter().any(|l| l == k);
        if ours("CLOAK_ENTRY") {
            vpn.entry = o.entry;
        }
        if ours("CLOAK_OBFUSCATE") {
            vpn.obfuscate = o
                .obfuscate
                .and_then(|m| cloak_reqwest::cli::ObfuscateArg::from_str(&m, true).ok());
        }
    }
    Ok(vpn)
}

/// Which way messages would reach the relay with these settings, for the
/// leak check: "ok", "warn" or "fail", and what to say.
pub fn messaging_check(s: &Settings) -> (&'static str, String) {
    let builder = if s.vpn || s.vpn_only {
        vpn_builder()
    } else {
        Err("no VPN configured: turned off in Settings".to_string())
    };
    if s.vpn_only
        && let Err(e) = &builder
    {
        return (
            "fail",
            format!(
                "messages won't connect without your VPN (Never connect without your VPN): {e}"
            ),
        );
    }
    match cloak_send::net::plan(s.direct, builder, cloak_reqwest::envfile::locked()) {
        Ok(Plan::Direct) => (
            "warn",
            "messages connect to the relay directly (Settings): it sees your address, never \
             your messages"
                .into(),
        ),
        Ok(Plan::Configured(_)) => (
            "ok",
            "messages reach the relay through your VPN, each mailbox from its own server".into(),
        ),
        Ok(Plan::Tor) => (
            "ok",
            "no VPN set up: messages reach the relay over Tor, each mailbox on its own circuits"
                .into(),
        ),
        Err(e) => (
            "fail",
            format!("messages won't connect: {}", desktop_hint(&e)),
        ),
    }
}

/// An error that says how to opt in to connecting directly, in the
/// app's words.
pub fn desktop_hint(e: &str) -> String {
    e.replace(
        cloak_send::net::DIRECT_HINT,
        "to connect to the relay directly instead (it then sees your address, never your \
         content), turn on \u{201c}Connect to the relay directly when no VPN is set up\u{201d} in \
         Settings",
    )
}

fn vpn_builder() -> Result<cloak_reqwest::ClientBuilder, String> {
    vpn_args()?.builder()
}

pub fn vpn_ready() -> bool {
    vpn_builder().is_ok()
}

impl Core {
    pub fn new(app: AppHandle) -> Result<Core, String> {
        let dir = cloak_send::contacts::default_dir()
            .ok_or("no folder for settings: set CLOAK_CONFIG_DIR")?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let me = Identity::load_or_create(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // In the vault; a plaintext one (from before) is encrypted now.
        let settings: Settings =
            match cloak_reqwest::vault::read_settings_to_string(&dir.join("desktop.json")) {
                Ok(t) => t.and_then(|t| serde_json::from_str(&t).ok()),
                Err(e) => {
                    tracing::warn!("your app settings: {e}");
                    None
                }
            }
            .unwrap_or_default();
        let vault = crate::vault::Vault::open(&dir);
        let history = if settings.history {
            let mut h: History = vault
                .load()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
            // What disappeared while the app was closed.
            if !h.expire(now()).is_empty()
                && let Err(e) = vault.save(&serde_json::to_string(&h).expect("json"))
            {
                tracing::warn!("saving history: {e}");
            }
            h
        } else {
            vault.remove();
            History::default()
        };
        Ok(Core {
            app,
            dir,
            me: Mutex::new(me),
            settings: Mutex::new(settings),
            link: tokio::sync::Mutex::new(None),
            history: Mutex::new(history),
            vault,
            jobs: Mutex::new(HashMap::new()),
            next_job: AtomicU64::new(1),
            kick: Notify::new(),
            fresh: AtomicBool::new(false),
            open_conv: Mutex::new(None),
            locked: Mutex::new(None),
            pass: tokio::sync::Mutex::new(()),
            status: Mutex::new(Status {
                route: "connecting".into(),
                note: String::new(),
                vpn_ready: vpn_ready(),
            }),
        })
    }

    pub fn me(&self) -> Identity {
        self.me.lock().unwrap().clone()
    }

    pub fn set_me(&self, me: Identity) {
        // Kept in the settings folder, where it numbers what it leaves.
        *self.me.lock().unwrap() = me.in_dir(&self.dir);
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub async fn set_settings(&self, new: Settings) -> Result<(), String> {
        RelayUrl::parse(&new.relay)?;
        if !crate::idle::valid(new.idle_lock) {
            return Err(format!(
                "the idle lock is off or one of {:?} minutes",
                &crate::idle::CHOICES[1..]
            ));
        }
        let old = self.settings();
        cloak_reqwest::vault::write(
            &self.dir.join("desktop.json"),
            serde_json::to_string_pretty(&new).expect("json").as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        *self.settings.lock().unwrap() = new.clone();
        if old.relay != new.relay
            || old.vpn != new.vpn
            || old.vpn_only != new.vpn_only
            || old.direct != new.direct
        {
            *self.link.lock().await = None;
            self.kick.notify_one();
        }
        if !new.history {
            self.vault.remove();
        } else if !old.history {
            self.save_history();
        }
        Ok(())
    }

    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }

    pub fn set_status(&self, route: &str, note: &str) {
        let s = {
            let mut s = self.status.lock().unwrap();
            if s.route == route && s.note == note {
                return;
            }
            s.route = route.into();
            s.note = note.into();
            s.vpn_ready = vpn_ready();
            s.clone()
        };
        let _ = self.app.emit("status", s);
    }

    /// The relay link, set up on first use: through the VPN when it's on
    /// and set up, else over Tor, and directly only when the settings say
    /// so ("Connect to the relay directly when no VPN is set up").
    pub async fn link(&self) -> Result<Link, String> {
        let mut slot = self.link.lock().await;
        if let Some(l) = &*slot {
            return Ok(l.clone());
        }
        let s = self.settings();
        let relay = RelayUrl::parse(&s.relay)?;
        let offline = |e: String| {
            self.set_status("offline", &e);
            Err(e)
        };
        let builder = if s.vpn || s.vpn_only {
            vpn_builder()
        } else {
            Err("no VPN configured: turned off in Settings".to_string())
        };
        if s.vpn_only
            && let Err(e) = &builder
        {
            return offline(format!(
                "not connecting without your VPN (Settings: Never connect directly): {e}"
            ));
        }
        let locked = cloak_reqwest::envfile::locked();
        let plan = match cloak_send::net::plan(s.direct, builder, locked) {
            Ok(p) => p,
            Err(e) => return offline(desktop_hint(&e)),
        };
        let route = match plan {
            Plan::Direct => Route::Direct,
            Plan::Configured(b) => {
                self.set_status("connecting", "starting the VPN tunnels");
                match b.build_connector().await {
                    Ok(c) => Route::Vpn(Arc::new(c)),
                    Err(e) => return offline(format!("the VPN: {e}")),
                }
            }
            Plan::Tor => {
                self.set_status("connecting", "starting Tor");
                match Route::tor().await {
                    Ok(r) => r,
                    Err(e) => return offline(desktop_hint(&e)),
                }
            }
        };
        let link = Link::new(relay, route);
        *slot = Some(link.clone());
        Ok(link)
    }

    /// The link went bad: set it up again next time.
    pub async fn drop_link(&self) {
        *self.link.lock().await = None;
    }

    /// "vpn", "tor" or "direct".
    pub fn route_name(link: &Link) -> &'static str {
        link.route.name()
    }

    pub fn downloads(&self) -> PathBuf {
        self.settings()
            .downloads
            .or_else(|| self.app.path().download_dir().ok())
            .unwrap_or_else(|| self.dir.clone())
    }

    pub fn contacts(&self) -> Vec<Contact> {
        Contacts::load(&self.dir)
            .map(|c| c.list)
            .unwrap_or_default()
    }

    pub fn contact(&self, name: &str) -> Result<Contact, String> {
        self.contacts()
            .into_iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no contact named {name}"))
    }

    pub fn job_id(&self) -> u64 {
        self.next_job.fetch_add(1, Ordering::Relaxed)
    }

    // ---------------------------------------------------------- history

    /// Adds (or replaces, by ID) a message and tells the UI. One that
    /// has disappeared already is left out.
    pub fn post(&self, conv: &str, msg: Msg, unread: bool) {
        if timer::expired(msg.expires_at, now()) {
            return;
        }
        if self.queue_if_locked(conv, &msg, unread) {
            return;
        }
        self.history.lock().unwrap().put(conv, msg.clone(), unread);
        if msg.progress.is_none() && !conv.starts_with("x:") {
            self.save_history();
        }
        self.allow_media(&msg);
        let _ = self.app.emit(
            "msg",
            serde_json::json!({ "conv": conv, "msg": msg, "unread": unread }),
        );
    }

    /// Sets (or with an empty emoji, takes back) someone's reaction to a
    /// message. Returns the message if it's there.
    pub fn react(&self, conv: &str, id: &str, key: &str, name: &str, emoji: &str) -> Option<Msg> {
        if let Some(l) = self.locked.lock().unwrap().as_mut() {
            let q = Queued::React {
                conv: conv.into(),
                id: id.into(),
                key: key.into(),
                name: name.into(),
                emoji: emoji.into(),
            };
            push(&mut l.queue, &q);
            return None;
        }
        let msg = self
            .history
            .lock()
            .unwrap()
            .react(conv, id, key, name, emoji)?;
        self.post(conv, msg.clone(), false);
        Some(msg)
    }

    /// Deletes messages from a conversation's history (see [`By`]), and
    /// tells the UI. Returns the IDs deleted (none while locked: queued).
    pub fn unsend(&self, conv: &str, ids: &[String], by: By, key: &str) -> Vec<String> {
        if let Some(l) = self.locked.lock().unwrap().as_mut() {
            let q = Queued::Unsend {
                conv: conv.into(),
                ids: ids.to_vec(),
                by,
                key: key.into(),
            };
            push(&mut l.queue, &q);
            return Vec::new();
        }
        let gone = self.history.lock().unwrap().unsend(conv, ids, by, key);
        if !gone.is_empty() && !conv.starts_with("x:") {
            self.save_history();
        }
        if !gone.is_empty() {
            let _ = self
                .app
                .emit("gone", serde_json::json!({ "conv": conv, "ids": gone }));
        }
        gone
    }

    // ------------------------------------------------------- idle lock

    /// Whether the app is locked after idling.
    pub fn is_locked(&self) -> bool {
        self.locked.lock().unwrap().is_some()
    }

    /// How many new messages arrived since the app locked.
    pub fn locked_count(&self) -> usize {
        self.locked
            .lock()
            .unwrap()
            .as_ref()
            .map_or(0, |l| l.counted.len())
    }

    /// While locked: seals the message into the queue (progress updates
    /// aside: the final one comes) and tells the window only how many
    /// new messages there are. Whether it was locked.
    fn queue_if_locked(&self, conv: &str, msg: &Msg, unread: bool) -> bool {
        let count = {
            let mut locked = self.locked.lock().unwrap();
            let Some(l) = locked.as_mut() else {
                return false;
            };
            if msg.progress.is_some() {
                return true;
            }
            let q = Queued::Post {
                conv: conv.into(),
                msg: Box::new(msg.clone()),
                unread,
            };
            push(&mut l.queue, &q);
            if !msg.mine && msg.kind != "system" {
                l.counted.insert(msg.id.clone());
            }
            l.counted.len()
        };
        let _ = self
            .app
            .emit("locked", serde_json::json!({ "count": count }));
        true
    }

    /// Locks the app: the history is saved, then taken out of memory (the
    /// live chats' sealed into the queue), and from now on what arrives
    /// is queued. The caller then forgets the vault's key.
    pub fn put_away(&self) -> Result<(), String> {
        let mut locked = self.locked.lock().unwrap();
        if locked.is_some() {
            return Ok(());
        }
        let key = queue_key(&self.dir)?;
        let mut queue = crate::idle::Queue::new(&key);
        drop(key);
        let mut h = self.history.lock().unwrap();
        if self.settings().history
            && let Err(e) = self.vault.save(&saved_json(&h))
        {
            tracing::warn!("saving history: {e}");
        }
        h.put_away(&mut queue);
        *locked = Some(Locked {
            queue,
            counted: Default::default(),
        });
        Ok(())
    }

    /// Unlocked again (the vault is open): the history comes back from
    /// disk, then what was queued. Returns `true` when the vault isn't the
    /// one that was locked (the duress passphrase was entered): then the
    /// app starts over with what's there now.
    pub fn take_back(&self) -> Result<bool, String> {
        let now_me = Identity::load_or_create(&self.dir).map_err(|e| e.to_string())?;
        if now_me.public() != self.me().public() {
            self.start_over(now_me);
            return Ok(true);
        }
        let Some(l) = self.locked.lock().unwrap().take() else {
            return Ok(false);
        };
        let mut h: History = if self.settings().history {
            self.vault
                .load()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default()
        } else {
            History::default()
        };
        match queue_key(&self.dir).and_then(|k| l.queue.open(&k)) {
            Ok(items) => {
                for item in items {
                    if let Ok(q) = serde_json::from_slice::<Queued>(&item) {
                        h.apply(q);
                    }
                }
            }
            Err(e) => tracing::warn!("what arrived while locked: {e}"),
        }
        h.expire(now());
        *self.history.lock().unwrap() = h;
        self.save_history();
        self.kick.notify_one();
        Ok(false)
    }

    /// The vault was replaced while locked (the duress passphrase): drops
    /// everything of the one before and goes on with what's there now.
    fn start_over(&self, me: Identity) {
        *self.locked.lock().unwrap() = None;
        for (_, r) in self.jobs.lock().unwrap().drain() {
            if let Running::Task(task, _) = r {
                task.abort();
            }
        }
        let settings: Settings =
            cloak_reqwest::vault::read_settings_to_string(&self.dir.join("desktop.json"))
                .ok()
                .flatten()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
        *self.settings.lock().unwrap() = settings;
        self.history.lock().unwrap().convs.clear();
        self.set_me(me);
        if let Ok(mut link) = self.link.try_lock() {
            *link = None;
        }
        self.fresh.store(true, Ordering::Relaxed);
        self.kick.notify_one();
    }

    /// Lets the window show this message's picture or video.
    pub fn allow_media(&self, msg: &Msg) {
        if let Some(path) = msg.file.as_ref().and_then(|f| f.path.as_deref())
            && is_media(path)
        {
            let _ = self.app.asset_protocol_scope().allow_file(path);
        }
    }

    pub fn messages(&self, conv: &str) -> Vec<Msg> {
        self.history
            .lock()
            .unwrap()
            .convs
            .get(conv)
            .map(|c| c.msgs.clone())
            .unwrap_or_default()
    }

    /// The last message and the unread count.
    pub fn summary(&self, conv: &str) -> (Option<Msg>, u32) {
        let h = self.history.lock().unwrap();
        match h.convs.get(conv) {
            Some(c) => (c.msgs.last().cloned(), c.unread),
            None => (None, 0),
        }
    }

    pub fn conv_ids(&self) -> Vec<String> {
        self.history.lock().unwrap().convs.keys().cloned().collect()
    }

    /// Sets the conversation shown in the window (None: none).
    pub fn set_open_conv(&self, conv: Option<String>) {
        *self.open_conv.lock().unwrap() = conv;
    }

    /// The conversation someone is looking at: shown, in a window in front.
    /// Its news is fetched within seconds (see
    /// [`cloak_send::mailbox::Pace::Chat`]).
    pub fn viewing(&self) -> Option<String> {
        let focused = self
            .app
            .get_webview_window("main")
            .and_then(|w| w.is_focused().ok())
            .unwrap_or(false);
        if !focused {
            return None;
        }
        self.open_conv.lock().unwrap().clone()
    }

    pub fn mark_read(&self, conv: &str) {
        let changed = {
            let mut h = self.history.lock().unwrap();
            match h.convs.get_mut(conv) {
                Some(c) if c.unread > 0 => {
                    c.unread = 0;
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.save_history();
        }
    }

    /// Moves a conversation to a new ID (a contact's key changed): its
    /// messages go before any already there.
    pub fn rename(&self, old: &str, new: &str) {
        {
            let mut h = self.history.lock().unwrap();
            let Some(mut c) = h.convs.remove(old) else {
                return;
            };
            if let Some(there) = h.convs.remove(new) {
                c.msgs.extend(there.msgs);
                c.unread += there.unread;
                let extra = c.msgs.len().saturating_sub(KEEP_PER_CONV);
                c.msgs.drain(..extra);
            }
            h.convs.insert(new.to_string(), c);
        }
        self.save_history();
        let _ = self.app.emit("convs", ());
    }

    pub fn forget(&self, conv: &str) {
        self.history.lock().unwrap().convs.remove(conv);
        self.save_history();
    }

    /// The disappearing-messages timer of a conversation (`c:KEY` or
    /// `g:ID`), in seconds; 0: off.
    pub fn timer(&self, conv: &str) -> u64 {
        if conv.starts_with("c:") || conv.starts_with("g:") {
            timer::get(&self.dir, conv)
        } else {
            0
        }
    }

    /// When a message sent now in `conv` disappears, by its timer.
    pub fn expiry(&self, conv: &str, at: u64) -> Option<u64> {
        let secs = self.timer(conv);
        (secs > 0).then(|| at.saturating_add(secs))
    }

    /// Deletes the disappearing messages that are due, and tells the UI.
    pub fn expire(&self) {
        let gone = self.history.lock().unwrap().expire(now());
        if gone.is_empty() {
            return;
        }
        self.save_history();
        for (conv, ids) in gone {
            let _ = self
                .app
                .emit("gone", serde_json::json!({ "conv": conv, "ids": ids }));
        }
    }

    pub fn clear_history(&self) {
        self.history.lock().unwrap().convs.clear();
        self.vault.remove();
    }

    /// Messages whose text or file name holds every word of `query`
    /// (case ignored), newest first: (conversation, message).
    pub fn search(&self, query: &str, limit: usize) -> Vec<(String, Msg)> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        if words.is_empty() {
            return Vec::new();
        }
        let history = self.history.lock().unwrap();
        let mut found: Vec<(String, Msg)> = Vec::new();
        for (id, conv) in &history.convs {
            for m in &conv.msgs {
                if m.kind == "system" {
                    continue;
                }
                let mut hay = m.text.to_lowercase();
                if let Some(f) = &m.file {
                    hay.push(' ');
                    hay.push_str(&f.name.to_lowercase());
                }
                if words.iter().all(|w| hay.contains(w.as_str())) {
                    found.push((id.clone(), m.clone()));
                }
            }
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.1.at));
        found.truncate(limit);
        found
    }

    fn save_history(&self) {
        // Locked, the history in memory is empty: never saved over the
        // one on disk.
        if !self.settings().history || self.is_locked() {
            return;
        }
        let text = saved_json(&self.history.lock().unwrap());
        if let Err(e) = self.vault.save(&text) {
            tracing::warn!("saving history: {e}");
        }
    }

    /// A desktop notification, when the window isn't in front. While the
    /// app is locked it doesn't say who.
    pub fn notify(&self, text: &str) {
        if !self.settings().notify {
            return;
        }
        let text = if self.is_locked() {
            "Something new arrived"
        } else {
            text
        };
        let focused = self
            .app
            .get_webview_window("main")
            .and_then(|w| w.is_focused().ok())
            .unwrap_or(false);
        if focused {
            return;
        }
        use tauri_plugin_notification::NotificationExt;
        let _ = self
            .app
            .notification()
            .builder()
            .title("cloak")
            .body(text)
            .show();
    }
}

/// The history as saved: without the live chats (never kept).
fn saved_json(h: &History) -> String {
    let kept = History {
        convs: h
            .convs
            .iter()
            .filter(|(k, _)| !k.starts_with("x:"))
            .map(|(k, c)| {
                (
                    k.clone(),
                    Conv {
                        msgs: c.msgs.clone(),
                        unread: c.unread,
                    },
                )
            })
            .collect(),
    };
    serde_json::to_string(&kept).expect("json")
}

/// A free place for a received file or folder in `dir`.
pub fn target_in(dir: &Path, offer: &Offer) -> Target {
    let name = offer.safe_name().unwrap_or_else(|| match offer.what {
        What::Folder => "received".into(),
        _ => "received.bin".into(),
    });
    let mut path = dir.join(&name);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && offer.what != What::Folder => {
            (s.to_string(), format!(".{e}"))
        }
        _ => (name.clone(), String::new()),
    };
    let mut n = 2;
    while path.symlink_metadata().is_ok() || part_of(&path).symlink_metadata().is_ok() {
        path = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    match offer.what {
        What::Folder => Target::Folder(path),
        _ => Target::File(path),
    }
}

/// Where an unfinished file waits (so a new name doesn't collide with it).
fn part_of(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.cloak-part"))
}

/// Pictures and videos the window shows in place.
pub fn is_media(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "avif"
                | "bmp"
                | "mp4"
                | "webm"
                | "mov"
                | "m4v"
                | "ogv"
        )
    )
}

/// A conversation's ID for a contact.
pub fn conv_of(key: &PublicKey) -> String {
    format!("c:{}", hex(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// You delete anything from your own history; a contact, only their
    /// messages; a group member, only theirs (told by key).
    #[test]
    fn deletions_take_only_what_the_sender_may() {
        let mut h = History::default();
        let msg = |mine: bool, key: Option<&str>| {
            let mut m = Msg::new("text", mine, if mine { "you" } else { "sam" });
            m.key = key.map(str::to_string);
            m
        };
        let (yours, theirs) = (msg(true, None), msg(false, None));
        h.put("c:sam", yours.clone(), false);
        h.put("c:sam", theirs.clone(), true);
        h.put("c:sam", Msg::system("a note"), false);
        let all: Vec<String> = h.convs["c:sam"].msgs.iter().map(|m| m.id.clone()).collect();
        // Sam can't take yours (nor the notes), only theirs.
        assert_eq!(
            h.unsend("c:sam", &all, By::Them, ""),
            vec![theirs.id.clone()]
        );
        assert_eq!(h.convs["c:sam"].msgs.len(), 2);
        assert_eq!(h.convs["c:sam"].unread, 0);
        assert_eq!(
            h.unsend("c:sam", std::slice::from_ref(&yours.id), By::You, ""),
            vec![yours.id]
        );

        let (alex, bo) = (msg(false, Some("aa")), msg(false, Some("bb")));
        h.put("g:1", alex.clone(), false);
        h.put("g:1", bo.clone(), false);
        let ids = vec![alex.id.clone(), bo.id.clone()];
        assert_eq!(h.unsend("g:1", &ids, By::Member, "aa"), vec![alex.id]);
        assert_eq!(h.convs["g:1"].msgs[0].id, bo.id);
        assert!(h.unsend("g:2", &ids, By::You, "").is_empty());
    }

    #[test]
    fn disappearing_messages_go_when_due() {
        let mut h = History::default();
        let msg = |id: &str, expires_at: Option<u64>| {
            let mut m = Msg::new("text", false, "sam");
            m.id = id.into();
            m.expires_at = expires_at;
            m
        };
        h.convs.insert(
            "c:x".into(),
            Conv {
                msgs: vec![msg("a", Some(100)), msg("b", None), msg("c", Some(200))],
                unread: 3,
            },
        );
        assert!(h.expire(99).is_empty());
        assert_eq!(h.expire(150), vec![("c:x".into(), vec!["a".into()])]);
        let c = &h.convs["c:x"];
        let left: Vec<&str> = c.msgs.iter().map(|m| m.id.as_str()).collect();
        assert_eq!((left, c.unread), (vec!["b", "c"], 2));
        // Kept in the history file, and read back.
        let text = serde_json::to_string(&h).unwrap();
        let back: History = serde_json::from_str(&text).unwrap();
        assert_eq!(back.convs["c:x"].msgs[1].expires_at, Some(200));
    }

    fn text(id: &str, words: &str) -> Msg {
        let mut m = Msg::new("text", false, "sam");
        m.id = id.into();
        m.text = words.into();
        m
    }

    /// The idle lock, as the app does it, on a vault of its own: the
    /// history is saved and emptied, the live chat's messages and what
    /// arrives meanwhile wait sealed, the key is wiped and nothing opens;
    /// after the passphrase everything is back, in order.
    #[test]
    fn locking_forgets_the_key_and_unlocking_brings_it_all_back() {
        use cloak_reqwest::vault::lock;
        let d = std::env::temp_dir().join(format!("cloak-idle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pass = "correct horse battery";
        // As the app: a locked vault never asks on a terminal.
        lock::set_prompt(Box::new(|_| None));
        let store = crate::vault::Vault::open(&d);
        let mut h = History::default();
        h.put("c:sam", text("a", "kept on disk"), true);
        h.put("x:7", text("b", "live and never saved"), false);
        store.save(&saved_json(&h)).unwrap();
        lock::lock(&d, pass).unwrap();
        assert!(lock::holds_key(&d));

        // Locking.
        let key = queue_key(&d).unwrap();
        let mut queue = crate::idle::Queue::new(&key);
        drop(key);
        h.put_away(&mut queue);
        assert!(h.convs.is_empty());
        assert!(lock::relock(&d));
        assert!(!lock::holds_key(&d), "a key is still held after locking");
        assert!(store.load().is_none(), "the history opens while locked");
        assert!(
            queue_key(&d).is_err(),
            "the queue's key is there while locked"
        );
        // Meanwhile: a live chat's message and a reaction arrive.
        push(
            &mut queue,
            &Queued::Post {
                conv: "x:7".into(),
                msg: Box::new(text("c", "while locked")),
                unread: true,
            },
        );
        push(
            &mut queue,
            &Queued::React {
                conv: "x:7".into(),
                id: "b".into(),
                key: "k".into(),
                name: "sam".into(),
                emoji: "+1".into(),
            },
        );
        assert!(!lock::holds_key(&d), "queueing needed the key");

        // A wrong passphrase opens nothing; the right one, all of it.
        assert!(lock::unlock(&d, "wrong horse battery").is_err());
        assert!(!lock::holds_key(&d));
        lock::unlock(&d, pass).unwrap();
        let mut back: History = serde_json::from_str(&store.load().unwrap()).unwrap();
        for item in queue.open(&queue_key(&d).unwrap()).unwrap() {
            back.apply(serde_json::from_slice(&item).unwrap());
        }
        assert_eq!(back.convs["c:sam"].msgs[0].text, "kept on disk");
        let live: Vec<&str> = back.convs["x:7"]
            .msgs
            .iter()
            .map(|m| m.text.as_str())
            .collect();
        assert_eq!(live, ["live and never saved", "while locked"]);
        assert_eq!(back.convs["x:7"].msgs[0].reactions[0].emoji, "+1");
        assert_eq!(back.convs["x:7"].unread, 1);
        lock::forget(&d);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
