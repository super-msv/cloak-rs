//! What the app keeps: who you are, settings, the relay link, message
//! history, and what's running.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use clap::Parser;
use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey, write_private};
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
    /// Never reach the relay directly: without a VPN, stay offline rather
    /// than show it your address.
    pub vpn_only: bool,
    /// Desktop notifications (they name the sender, never the content).
    pub notify: bool,
    /// Keep message history on this device.
    pub history: bool,
    /// Where received files go (the Downloads folder if unset).
    pub downloads: Option<PathBuf>,
    /// The look: one of the themes in the settings ("night" by default).
    pub theme: String,
    /// Keep running in the tray (and receiving) when the window closes.
    pub tray: bool,
    /// The width of the conversation list and of the thread pane, as
    /// last dragged.
    pub rail_width: Option<u32>,
    pub thread_width: Option<u32>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            relay: cloak_send::net::DEFAULT_RELAY.into(),
            vpn: true,
            vpn_only: false,
            notify: true,
            history: true,
            downloads: None,
            theme: "night".into(),
            tray: true,
            rail_width: None,
            thread_width: None,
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
    /// A disappearing message: when it's deleted from the history (Unix
    /// seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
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
            expires_at: None,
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

impl History {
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
}

/// How the connection is, for the UI.
#[derive(Clone, Serialize, Default)]
pub struct Status {
    /// "vpn", "direct", "connecting" or "offline".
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
        let settings: Settings = std::fs::read_to_string(dir.join("desktop.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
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
        let old = self.settings();
        write_private(
            &self.dir.join("desktop.json"),
            &serde_json::to_string_pretty(&new).expect("json"),
        )
        .map_err(|e| e.to_string())?;
        *self.settings.lock().unwrap() = new.clone();
        if old.relay != new.relay || old.vpn != new.vpn {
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

    /// The relay link, set up on first use (through the VPN when it's on).
    pub async fn link(&self) -> Result<Link, String> {
        let mut slot = self.link.lock().await;
        if let Some(l) = &*slot {
            return Ok(l.clone());
        }
        let s = self.settings();
        let relay = RelayUrl::parse(&s.relay)?;
        let refuse = || {
            "not connecting directly (Settings: Never connect directly): set up your VPN under System VPN".to_string()
        };
        let route = if s.vpn || s.vpn_only {
            match vpn_builder() {
                Ok(b) => {
                    self.set_status("connecting", "starting the VPN tunnels");
                    match b.build_connector().await {
                        Ok(c) => Route::Vpn(Arc::new(c)),
                        Err(e) => {
                            let e = format!("the VPN: {e}");
                            self.set_status("offline", &e);
                            return Err(e);
                        }
                    }
                }
                // Settings that couldn't be opened aren't "none": never
                // fall back to connecting directly then.
                Err(e)
                    if e.starts_with("no VPN configured") && cloak_reqwest::envfile::locked() =>
                {
                    let e = "your VPN settings couldn't be decrypted (is your keychain locked?): \
                             not connecting directly; quit and reopen cloak once it's unlocked"
                        .to_string();
                    self.set_status("offline", &e);
                    return Err(e);
                }
                Err(e) if e.starts_with("no VPN configured") && !s.vpn_only => Route::Direct,
                Err(e) if e.starts_with("no VPN configured") => {
                    self.set_status("offline", &refuse());
                    return Err(refuse());
                }
                Err(e) => {
                    self.set_status("offline", &e);
                    return Err(e);
                }
            }
        } else {
            Route::Direct
        };
        let link = Link::new(relay, route);
        *slot = Some(link.clone());
        Ok(link)
    }

    /// The link went bad: set it up again next time.
    pub async fn drop_link(&self) {
        *self.link.lock().await = None;
    }

    pub fn route_name(link: &Link) -> &'static str {
        match link.route {
            Route::Vpn(_) => "vpn",
            Route::Direct => "direct",
        }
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
        {
            let mut h = self.history.lock().unwrap();
            let c = h.convs.entry(conv.to_string()).or_default();
            match c.msgs.iter_mut().find(|m| m.id == msg.id) {
                Some(m) => *m = msg.clone(),
                None => {
                    c.msgs.push(msg.clone());
                    if unread {
                        c.unread += 1;
                    }
                    let extra = c.msgs.len().saturating_sub(KEEP_PER_CONV);
                    c.msgs.drain(..extra);
                }
            }
        }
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
        let msg = {
            let mut h = self.history.lock().unwrap();
            let m = h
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
            m.clone()
        };
        self.post(conv, msg.clone(), false);
        Some(msg)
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
        if !self.settings().history {
            return;
        }
        let text = {
            let h = self.history.lock().unwrap();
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
        };
        if let Err(e) = self.vault.save(&text) {
            tracing::warn!("saving history: {e}");
        }
    }

    /// A desktop notification, when the window isn't in front.
    pub fn notify(&self, text: &str) {
        if !self.settings().notify {
            return;
        }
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
}
