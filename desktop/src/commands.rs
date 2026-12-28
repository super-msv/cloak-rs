//! What the window can ask for.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use cloak_send::contacts::{Contact, Contacts, Identity, safety_number, valid_name};
use cloak_send::group::{self, Groups};
use cloak_send::mailbox::{self, Content};
use cloak_send::transfer::{self, Source, Target};
use cloak_send::{Code, Offer, Session, What, share};
use serde::Serialize;
use serde_json::{Value, json};
use tauri::{Emitter, State};
use tokio::sync::mpsc;

use crate::core::{Core, FileInfo, Msg, Running, Settings, conv_of, hex, target_in, unhex};
use crate::inbox;

type Shared<'a> = State<'a, Arc<Core>>;
type Res<T> = Result<T, String>;

// ------------------------------------------------------------------ overview

#[derive(Serialize)]
struct Member {
    name: String,
    key: String,
    verified: bool,
    me: bool,
}

#[tauri::command]
pub fn overview(core: Shared) -> Res<Value> {
    if core.is_locked() {
        return Err("cloak is locked".into());
    }
    let me = core.me();
    let contacts = Contacts::load(&core.dir).map_err(|e| e.to_string())?;
    let groups = Groups::load(&core.dir).map(|g| g.list).unwrap_or_default();
    let mut convs = Vec::new();
    for c in &contacts.list {
        let id = conv_of(&c.key);
        let (last, unread) = core.summary(&id);
        convs.push(json!({
            "id": id, "kind": "contact", "name": c.name, "key": hex(&c.key),
            "safety": safety_number(me.public(), &c.key),
            "last": last, "unread": unread, "timer": core.timer(&id),
        }));
    }
    for g in &groups {
        let id = format!("g:{}", g.id);
        let (last, unread) = core.summary(&id);
        let members: Vec<Member> = g
            .members()
            .iter()
            .map(|m| Member {
                name: group::describe(m, &contacts, &me),
                key: hex(&m.key),
                verified: group::verified(m, &contacts, &me),
                me: &m.key == me.public(),
            })
            .collect();
        convs.push(json!({
            "id": id, "kind": "group", "name": g.name, "members": members,
            "last": last, "unread": unread, "timer": core.timer(&id),
        }));
    }
    // Others who wrote to you: members of your groups, your other devices.
    let known: Vec<String> = convs
        .iter()
        .filter_map(|c| c["id"].as_str().map(String::from))
        .collect();
    let people = group::people(&core.dir, &me).unwrap_or_default();
    for id in core.conv_ids() {
        if known.contains(&id) || !id.starts_with("c:") {
            continue;
        }
        let Some(p) = people.iter().find(|p| conv_of(&p.key) == id) else {
            continue;
        };
        let (last, unread) = core.summary(&id);
        let mine = &p.key == me.public();
        convs.push(json!({
            "id": id, "kind": if mine { "self" } else { "stranger" },
            "name": if mine { "Your other devices".to_string() } else { p.name.clone() },
            "key": hex(&p.key), "last": last, "unread": unread,
        }));
    }
    Ok(json!({
        "me": {
            "key": hex(me.public()),
            "age": cloak_send::seal::recipient(me.public()),
            "age_pq": cloak_send::seal::pq_recipient(&me),
            "linked": me.linked(),
        },
        "convs": convs,
        "settings": core.settings(),
        "status": core.status(),
        "downloads": core.downloads(),
        "version": env!("CARGO_PKG_VERSION"),
        "history_key": core.vault.keeper,
        "history_problem": core.vault.problem,
    }))
}

#[tauri::command]
pub fn history(core: Shared, conv: String) -> Vec<Msg> {
    let msgs = core.messages(&conv);
    for m in &msgs {
        core.allow_media(m);
    }
    msgs
}

#[derive(Serialize)]
pub struct Found {
    conv: String,
    msg: Msg,
}

/// Searches every conversation's messages kept on this device.
#[tauri::command]
pub fn search(core: Shared, query: String) -> Vec<Found> {
    core.search(&query, 60)
        .into_iter()
        .map(|(conv, msg)| Found { conv, msg })
        .collect()
}

#[tauri::command]
pub fn mark_read(core: Shared, conv: String) {
    core.mark_read(&conv);
}

/// The conversation the window shows (None: another view).
#[tauri::command]
pub fn viewing(core: Shared, conv: Option<String>) {
    core.set_open_conv(conv);
}

#[tauri::command]
pub fn clear_history(core: Shared) {
    core.clear_history();
    let _ = core.app.emit("convs", ());
}

#[tauri::command]
pub async fn set_settings(core: Shared<'_>, settings: Settings) -> Res<()> {
    core.set_settings(settings).await?;
    crate::lock::protect(&core.app);
    let _ = core.app.emit("convs", ());
    Ok(())
}

/// Whether the app starts when you log in.
#[tauri::command]
pub fn autostart(core: Shared, on: Option<bool>) -> Res<bool> {
    use tauri_plugin_autostart::ManagerExt;
    let launcher = core.app.autolaunch();
    match on {
        Some(true) => launcher.enable().map_err(|e| e.to_string())?,
        Some(false) => launcher.disable().map_err(|e| e.to_string())?,
        None => {}
    }
    launcher.is_enabled().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn reveal(core: Shared, path: String) -> Res<()> {
    use tauri_plugin_opener::OpenerExt;
    core.app
        .opener()
        .reveal_item_in_dir(&path)
        .map_err(|e| e.to_string())
}

/// File types opened directly: pictures, plain text, PDFs, sound and
/// video. Anything else (programs, scripts, shortcuts, web pages,
/// documents with macros, types not known here) is shown in its folder
/// instead, to open there if you trust it. Not SVG (it can hold scripts
/// and load things), nor .doc, .xls, .ppt or the macro-enabled .docm,
/// .xlsm, .pptm.
const SAFE: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "heic", "heif", "avif", "tif", "tiff", "txt",
    "log", "pdf", "mp3", "m4a", "aac", "wav", "flac", "ogg", "oga", "opus", "mp4", "m4v", "mov",
    "webm", "mkv", "avi",
];

/// Documents without macros that can still load something from the
/// internet as they open (a Markdown picture, a Word template or linked
/// image, an ODF link), which would go out without the VPN and tell the
/// sender when and from where you opened it. Opened directly only while
/// the system-wide VPN covers this machine; otherwise shown in the folder.
const REMOTE: &[&str] = &[
    "md", "markdown", "docx", "xlsx", "pptx", "odt", "ods", "odp",
];

#[tauri::command]
pub fn open_file(core: Shared, path: String) -> Res<()> {
    let ext = std::path::Path::new(&path)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    // Asked on a thread of its own: it runs a small runtime of its own.
    let covered = || {
        std::thread::spawn(cloak_vpn::notice::system_vpn_covers)
            .join()
            .unwrap_or(false)
    };
    if REMOTE.contains(&ext.as_str()) && !covered() {
        reveal(core, path)?;
        return Err(format!(
            "a .{ext} file can load pictures or other content from the internet when \
             it opens, which would go out without the VPN and tell the sender when \
             and from where you opened it; so it's shown in its folder instead. Open it \
             there if you trust it, or start the system-wide VPN first"
        ));
    }
    if !SAFE.contains(&ext.as_str()) && !REMOTE.contains(&ext.as_str()) {
        reveal(core, path)?;
        let kind = if ext.is_empty() {
            "a file without a type".to_string()
        } else {
            format!("a .{ext} file")
        };
        return Err(format!(
            "{kind} could run something or reach the internet outside the VPN, \
             so it's shown in its folder instead: open it there if you trust it"
        ));
    }
    // Started here rather than by the opener plugin, so the program that
    // opens it doesn't get your VPN credentials.
    #[cfg(target_os = "linux")]
    let mut cmd = std::process::Command::new("xdg-open");
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(windows)]
    let mut cmd = std::process::Command::new("explorer");
    cloak_reqwest::envfile::scrub(&mut cmd)
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|mut child| {
            std::thread::spawn(move || child.wait());
        })
        .map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ sending

enum To {
    Contact(Contact),
    Group(group::Group),
}

fn to(core: &Core, conv: &str) -> Res<To> {
    if let Some(key) = conv.strip_prefix("c:") {
        let key = unhex(key)?;
        let me = core.me();
        return group::people(&core.dir, &me)?
            .into_iter()
            .find(|c| c.key == key)
            .map(To::Contact)
            .ok_or_else(|| "that contact is gone".into());
    }
    if let Some(id) = conv.strip_prefix("g:") {
        return Groups::load(&core.dir)?
            .list
            .into_iter()
            .find(|g| g.id == id)
            .map(To::Group)
            .ok_or_else(|| "you're no longer in that group".into());
    }
    Err("not a conversation".into())
}

#[tauri::command]
pub async fn send_text(
    core: Shared<'_>,
    conv: String,
    text: String,
    reply_to: Option<String>,
) -> Res<()> {
    let reply_to = reply_to.filter(|r| mailbox::valid_id(r));
    let text = text.trim_end().to_string();
    if text.is_empty() {
        return Ok(());
    }
    if let Some(job) = conv.strip_prefix("x:") {
        return chat_line(&core, job, text);
    }
    let target = to(&core, &conv)?;
    let mut msg = Msg::new("text", true, "you");
    msg.text = text.clone();
    msg.state = "sending".into();
    msg.reply_to = reply_to.clone();
    msg.expires_at = core.expiry(&conv, msg.at);
    core.post(&conv, msg.clone(), false);
    let core = core.inner().clone();
    tokio::spawn(async move {
        let result = async {
            let link = core.link().await?;
            let me = core.me();
            match &target {
                To::Contact(c) => {
                    let content = match &reply_to {
                        Some(r) => Content::Reply(&text, r),
                        None => Content::Message(&text),
                    };
                    let id = Some(msg.id.as_str());
                    let d =
                        mailbox::leave_checked(&link, &me, c, content, id, false, &mut |_, _| {})
                            .await?;
                    warn_delivery(&core, &d, &c.name);
                    Ok(())
                }
                To::Group(g) => {
                    let data = text.as_bytes();
                    let (id, r) = (Some(msg.id.as_str()), reply_to.as_deref());
                    group::post_reply_as(&link, &core.dir, g, What::Message, "", data, id, r).await
                }
            }
        }
        .await;
        match result {
            Ok(()) => msg.state = "sent".into(),
            Err(e) => {
                msg.state = "failed".into();
                let _ = core.app.emit("toast", format!("Not sent: {e}"));
            }
        }
        core.post(&conv, msg, false);
    });
    Ok(())
}

#[tauri::command]
pub async fn send_files(core: Shared<'_>, conv: String, paths: Vec<String>) -> Res<()> {
    let target = to(&core, &conv)?;
    let keep_metadata = core.settings().keep_metadata;
    for path in paths {
        let source = source(&core, &path)?;
        // Without its metadata, from a copy (the file stays as it is).
        let source = if keep_metadata {
            source
        } else {
            let (stripped, reports) = tokio::task::spawn_blocking(move || source.stripped())
                .await
                .map_err(|e| e.to_string())??;
            let lines = cloak_send::strip::lines(&reports);
            if !lines.is_empty() {
                let _ = core.app.emit("toast", lines.join("\n"));
            }
            stripped
        };
        let offer = source.offer().map_err(|e| e.to_string())?;
        let mut msg = Msg::new("file", true, "you");
        msg.file = Some(FileInfo {
            name: offer.name.clone(),
            size: offer.size,
            path: Some(path.clone()),
            folder: offer.what == What::Folder,
        });
        msg.state = "sending".into();
        msg.progress = Some(0);
        msg.expires_at = core.expiry(&conv, msg.at);
        core.post(&conv, msg.clone(), false);
        let core = core.inner().clone();
        let conv = conv.clone();
        let target = match &target {
            To::Contact(c) => To::Contact(c.clone()),
            To::Group(g) => To::Group(g.clone()),
        };
        tokio::spawn(async move {
            let result = send_one(&core, &conv, &target, &source, &offer, &mut msg).await;
            msg.progress = None;
            match result {
                Ok(()) => msg.state = "sent".into(),
                Err(e) => {
                    msg.state = "failed".into();
                    let _ = core
                        .app
                        .emit("toast", format!("{} not sent: {e}", offer.name));
                }
            }
            core.post(&conv, msg, false);
        });
    }
    Ok(())
}

async fn send_one(
    core: &Arc<Core>,
    conv: &str,
    target: &To,
    source: &Source,
    offer: &Offer,
    msg: &mut Msg,
) -> Res<()> {
    let link = core.link().await?;
    let me = core.me();
    let mut last = std::time::Instant::now();
    let shown = msg.clone();
    let mut progress = |done: u64, _total: Option<u64>| {
        if last.elapsed().as_millis() >= 120 {
            last = std::time::Instant::now();
            let mut m = shown.clone();
            m.progress = Some(done);
            core.post(conv, m, false);
        }
    };
    match target {
        To::Group(g) => {
            if offer.size.unwrap_or(0) > mailbox::CONTENT_MAX {
                return Err(format!(
                    "too big for a group (at most {} MB)",
                    mailbox::CONTENT_MAX / 1_000_000
                ));
            }
            let data = match source {
                Source::File(p) => tokio::fs::read(p).await.map_err(|e| e.to_string())?,
                Source::Bytes { data, .. } => data.to_vec(),
                _ => return Err("a folder can't go to a group yet: zip it first".into()),
            };
            let id = Some(msg.id.as_str());
            group::post_as(&link, &core.dir, g, What::File, &offer.name, &data, id).await
        }
        To::Contact(c) => {
            // Live if they're waiting for it right now.
            if let Some((mut session, _)) = link.meet_now(&me, c).await? {
                transfer::send(&mut session, source, &mut progress).await?;
                session.close().await;
                return Ok(());
            }
            let fits = offer.size.is_some_and(|s| s <= mailbox::CONTENT_MAX);
            if fits || offer.what == What::Folder {
                let content = Content::Source(source);
                let id = Some(msg.id.as_str());
                match mailbox::leave_checked(&link, &me, c, content, id, false, &mut progress).await
                {
                    Ok(d) => {
                        warn_delivery(core, &d, &c.name);
                        return Ok(());
                    }
                    Err(e) if !e.starts_with("too big") => return Err(e),
                    Err(_) => {}
                }
            }
            // Too big to leave: wait for them to take it live.
            let mut m = msg.clone();
            m.state = "waiting".into();
            m.progress = None;
            core.post(conv, m, false);
            let (mut session, _) = link.meet(&me, c).await?;
            msg.state = "sending".into();
            transfer::send(&mut session, source, &mut progress).await?;
            session.close().await;
            Ok(())
        }
    }
}

/// Says so when something left for `name` isn't forward secret though it
/// should have been (their prekeys expired).
fn warn_delivery(core: &Core, d: &mailbox::Delivery, name: &str) {
    if let Some(w) = d.warning(name) {
        let _ = core.app.emit("toast", format!("Sent, but {w}."));
    }
}

fn chat_line(core: &Core, job: &str, text: String) -> Res<()> {
    let id: u64 = job.parse().map_err(|_| "no such chat")?;
    let tx = match core.jobs.lock().unwrap().get(&id) {
        Some(Running::Task(_, Some(tx))) => tx.clone(),
        _ => return Err("the chat has ended".into()),
    };
    let mut msg = Msg::new("text", true, "you");
    msg.text = text.clone();
    core.post(&format!("x:{id}"), msg, false);
    tx.try_send(text)
        .map_err(|_| "the chat has ended".to_string())
}

/// Puts your emoji on a message (an empty one takes it back), and tells
/// the others.
#[tauri::command]
pub async fn react(core: Shared<'_>, conv: String, id: String, emoji: String) -> Res<()> {
    let reaction = cloak_send::reaction::Reaction::new(&id, &emoji)?;
    let target = to(&core, &conv)?;
    let me = core.me();
    core.react(&conv, &id, &hex(me.public()), "you", &emoji)
        .ok_or("that message is gone")?;
    let link = core.link().await?;
    match &target {
        To::Contact(c) => {
            mailbox::leave(&link, &me, c, Content::Reaction(&reaction), &mut |_, _| {}).await
        }
        To::Group(g) => {
            let data = reaction.to_bytes();
            group::post(&link, &core.dir, g, What::Reaction, "", &data).await
        }
    }
}

/// Deletes messages from your history; with `everyone`, your own ones from
/// the others' too (they're told to: see [`cloak_send::unsend`]).
#[tauri::command]
pub async fn delete_messages(
    core: Shared<'_>,
    conv: String,
    ids: Vec<String>,
    everyone: bool,
) -> Res<()> {
    let mine: Vec<String> = core
        .messages(&conv)
        .into_iter()
        .filter(|m| m.mine && m.kind != "system" && ids.contains(&m.id))
        .map(|m| m.id)
        .collect();
    // Told first: if that fails, nothing is gone yet and it can be tried
    // again.
    if everyone && !mine.is_empty() && !conv.starts_with("x:") {
        let target = to(&core, &conv)?;
        let link = core.link().await?;
        for chunk in mine.chunks(cloak_send::unsend::MAX) {
            let note = cloak_send::unsend::Unsend::new(chunk)?;
            match &target {
                To::Contact(c) => {
                    mailbox::leave(&link, &core.me(), c, Content::Unsend(&note), &mut |_, _| {})
                        .await?
                }
                To::Group(g) => {
                    group::post(&link, &core.dir, g, What::Delete, "", &note.to_bytes()).await?
                }
            }
        }
    }
    core.unsend(&conv, &ids, crate::core::By::You, "");
    Ok(())
}

/// Sets how long a conversation's messages last (0: for good), here and
/// on the other side, and says so in it.
#[tauri::command]
pub async fn set_timer(core: Shared<'_>, conv: String, secs: u64) -> Res<()> {
    let target = to(&core, &conv)?;
    let link = core.link().await?;
    let result = match &target {
        To::Contact(c) => mailbox::set_timer(&link, &core.me(), c, &core.dir, secs).await,
        To::Group(g) => group::set_timer(&link, &core.dir, g, secs).await,
    };
    let _ = core.app.emit("convs", ());
    let set = core.timer(&conv) == secs;
    if set {
        let text = cloak_send::timer::notice("you", secs);
        core.post(&conv, Msg::system(&text), false);
    }
    match result {
        // It's set here before they're told: setting it again tells them.
        Err(e) if set => Err(format!(
            "set on this device, but the others weren't told ({e}): try again"
        )),
        r => r,
    }
}

/// Keeps a pasted picture as a file (to send it): its path. The body is
/// the picture; the `name` header its file name.
#[tauri::command]
pub fn save_paste(core: Shared, request: tauri::ipc::Request) -> Res<String> {
    let tauri::ipc::InvokeBody::Raw(data) = request.body() else {
        return Err("no picture".into());
    };
    let name = request
        .headers()
        .get("name")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("pasted.png");
    let ext = match name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()) {
        Some(e) if ["png", "jpg", "jpeg", "gif", "webp"].contains(&e.as_str()) => e,
        _ => "png".into(),
    };
    let dir = core.dir.join("pasted");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let stamp = chrono_name();
    let path = free_path(dir.join(format!("picture-{stamp}.{ext}")));
    // Encrypted, as everything in the settings folder: it's opened again
    // to send it (`source`).
    cloak_reqwest::vault::write(&path, data).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

/// What to send for `path`: a pasted picture (encrypted in the vault) is
/// opened into memory; anything else is read from where it is.
fn source(core: &Core, path: &str) -> Res<Source> {
    let p = std::path::Path::new(path);
    if p.starts_with(core.dir.join("pasted")) {
        let data = cloak_reqwest::vault::read(p).map_err(|e| e.to_string())?;
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "pasted.png".into());
        return Ok(Source::Bytes {
            name,
            data: data.into(),
        });
    }
    Source::from_arg(path).map_err(|e| e.to_string())
}

fn chrono_name() -> String {
    let secs = crate::core::now();
    format!("{secs}")
}

// ------------------------------------------------------------------ jobs

fn job(core: &Core, id: u64, state: &str, extra: Value) {
    let mut v = json!({ "id": id, "state": state });
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    let _ = core.app.emit("job", v);
}

fn spawn_job<F>(core: &Arc<Core>, id: u64, lines: Option<mpsc::Sender<String>>, f: F)
where
    F: Future<Output = Res<()>> + Send + 'static,
{
    let c = core.clone();
    let task = tokio::spawn(async move {
        let result = f.await;
        c.jobs.lock().unwrap().remove(&id);
        match result {
            Ok(()) => {}
            Err(e) => job(&c, id, "error", json!({ "error": e })),
        }
    });
    core.jobs
        .lock()
        .unwrap()
        .insert(id, Running::Task(task.abort_handle(), lines));
}

#[tauri::command]
pub fn cancel(core: Shared, id: u64) {
    match core.jobs.lock().unwrap().remove(&id) {
        Some(Running::Task(task, _)) => task.abort(),
        Some(Running::Offered(..)) | None => {}
    }
}

/// Opens a code for: "files" (`paths`), "chat", "pair", "share" (`port`)
/// or "device". Returns the job and the code; the rest comes as events.
#[tauri::command]
pub async fn code_open(
    core: Shared<'_>,
    kind: String,
    paths: Option<Vec<String>>,
    port: Option<String>,
) -> Res<Value> {
    let core = core.inner().clone();
    let link = core.link().await?;
    let source = match kind.as_str() {
        "files" => {
            let p = paths.unwrap_or_default();
            let [path] = p.as_slice() else {
                return Err("one file or folder per code".into());
            };
            Some(source(&core, path)?)
        }
        "chat" | "pair" | "device" => None,
        "share" => {
            share_address(port.as_deref().unwrap_or(""))?;
            None
        }
        _ => return Err("unknown kind".into()),
    };
    let (code, waiting) = link.open().await?;
    let id = core.job_id();
    let c = core.clone();
    let (tx, rx) = mpsc::channel::<String>(64);
    let lines = (kind == "chat").then_some(tx);
    spawn_job(&core, id, lines, async move {
        let mut session = waiting.establish().await?;
        job(&c, id, "connected", json!({}));
        match kind.as_str() {
            "files" => {
                let source = source.expect("a source");
                let total = source.offer().ok().and_then(|o| o.size);
                let mut last = std::time::Instant::now();
                let mut progress = |done: u64, t: Option<u64>| {
                    if last.elapsed().as_millis() >= 100 {
                        last = std::time::Instant::now();
                        job(
                            &c,
                            id,
                            "progress",
                            json!({ "done": done, "total": t.or(total) }),
                        );
                    }
                };
                transfer::send(&mut session, &source, &mut progress).await?;
                session.close().await;
                job(&c, id, "done", json!({}));
            }
            "chat" => {
                cloak_send::offer_chat(&mut session).await?;
                run_chat(&c, id, session, rx).await?;
            }
            "pair" => {
                let me = c.me();
                let key = cloak_send::pair(&mut session, &me, true).await?;
                session.close().await;
                paired(&c, id, &me, key)?;
            }
            "share" => {
                let port = port.unwrap_or_default();
                cloak_send::offer_share(&mut session, &port).await?;
                job(&c, id, "sharing", json!({ "port": port }));
                run_share(&c, id, session, share::Side::Sharer(share_address(&port)?)).await?;
            }
            "device" => {
                let me = c.me();
                let list = c.contacts();
                cloak_send::give_device(&mut session, &me, &list).await?;
                session.close().await;
                if !me.linked() {
                    let linked = me.as_linked();
                    linked.save(&c.dir).map_err(|e| e.to_string())?;
                    c.set_me(linked);
                }
                job(&c, id, "done", json!({}));
                c.kick.notify_one();
            }
            _ => {}
        }
        Ok(())
    });
    Ok(json!({ "id": id, "code": code.to_string() }))
}

fn paired(core: &Core, id: u64, me: &Identity, key: [u8; 32]) -> Res<()> {
    if &key == me.public() {
        return Err("that's your own key: pair with someone else".into());
    }
    let known = core.contacts().into_iter().find(|c| c.key == key);
    job(
        core,
        id,
        "paired",
        json!({
            "key": hex(&key),
            "safety": safety_number(me.public(), &key),
            "known": known.map(|c| c.name),
        }),
    );
    Ok(())
}

/// "8080", ":8080" or "host:port".
fn share_address(port: &str) -> Res<String> {
    let port = port.trim();
    if port.is_empty() {
        return Err("which port?".into());
    }
    let addr = if port.chars().all(|c| c.is_ascii_digit()) {
        format!("127.0.0.1:{port}")
    } else if let Some(p) = port.strip_prefix(':') {
        format!("127.0.0.1:{p}")
    } else {
        port.to_string()
    };
    let (_, p) = addr.rsplit_once(':').ok_or("use PORT or HOST:PORT")?;
    p.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or("not a port number")?;
    // Only this machine and your network: a host on the internet would be
    // reached from your own address (the app has no opt-in for that).
    share::target(&addr, false)
        .map(|(a, _)| a)
        .map_err(|e| format!("{e} (in a terminal, with `cloak share`)"))
}

async fn run_chat(
    core: &Arc<Core>,
    id: u64,
    session: Session,
    lines: mpsc::Receiver<String>,
) -> Res<()> {
    let conv = format!("x:{id}");
    job(core, id, "chat", json!({ "conv": conv }));
    let c = core.clone();
    let cv = conv.clone();
    let cover = core
        .settings()
        .cover
        .then_some(cloak_send::cover::DEFAULT_EVERY);
    cloak_send::chat::run_with(session, lines, cover, move |ev| match ev {
        cloak_send::chat::Event::Message(text) => {
            let mut m = Msg::new("text", false, "them");
            m.text = text;
            c.post(&cv, m, true);
            c.notify("A chat message");
        }
        cloak_send::chat::Event::Left => {
            c.post(&cv, Msg::system("they left the chat"), false);
        }
        cloak_send::chat::Event::Note(note) => {
            c.post(&cv, Msg::system(&note), false);
        }
    })
    .await?;
    job(core, id, "done", json!({}));
    Ok(())
}

async fn run_share(core: &Arc<Core>, id: u64, session: Session, side: share::Side) -> Res<()> {
    let c = core.clone();
    let mut event = move |e: share::Event| match e {
        share::Event::Opened(n) | share::Event::Closed(n) => {
            job(&c, id, "connections", json!({ "open": n }));
        }
        share::Event::Refused(why) => job(&c, id, "refused", json!({ "error": why })),
    };
    share::run(session, side, &mut event).await?;
    job(core, id, "done", json!({}));
    Ok(())
}

/// Joins a code: what's offered, to take with [`code_accept`].
#[tauri::command]
pub async fn code_join(core: Shared<'_>, code: String) -> Res<Value> {
    let code = Code::parse(code.trim())?;
    let link = core.link().await?;
    let (session, offer) = link.join(&code).await?;
    let id = core.job_id();
    let what = what_name(&offer.what);
    let v = json!({ "id": id, "what": what, "name": offer.name, "size": offer.size });
    core.jobs
        .lock()
        .unwrap()
        .insert(id, Running::Offered(Box::new(session), offer));
    Ok(v)
}

fn what_name(w: &What) -> &'static str {
    match w {
        What::File => "file",
        What::Folder => "folder",
        What::Stream => "stream",
        What::Chat => "chat",
        What::Pair => "pair",
        What::Message => "message",
        What::Share => "share",
        What::Device => "device",
        What::Group => "group",
        What::Reaction => "reaction",
        What::Timer => "timer",
        What::Rotate => "rotate",
        What::Delete => "delete",
    }
}

#[tauri::command]
pub async fn code_decline(core: Shared<'_>, id: u64) -> Res<()> {
    let taken = core.jobs.lock().unwrap().remove(&id);
    if let Some(Running::Offered(mut session, _)) = taken {
        let _ = cloak_send::decline(&mut session).await;
        session.close().await;
    }
    Ok(())
}

/// Takes what a joined code offers. `port`: where to open a share here.
#[tauri::command]
pub async fn code_accept(core: Shared<'_>, id: u64, port: Option<u16>) -> Res<()> {
    let core = core.inner().clone();
    let taken = core.jobs.lock().unwrap().remove(&id);
    let Some(Running::Offered(session, offer)) = taken else {
        return Err("that offer has gone".into());
    };
    let mut session = *session;
    let c = core.clone();
    let (tx, rx) = mpsc::channel::<String>(64);
    let lines = (offer.what == What::Chat).then_some(tx);
    spawn_job(&core, id, lines, async move {
        match offer.what {
            What::File | What::Folder | What::Stream => {
                let dir = c.downloads();
                tokio::fs::create_dir_all(&dir)
                    .await
                    .map_err(|e| e.to_string())?;
                let target = target_in(&dir, &offer);
                let mut last = std::time::Instant::now();
                let mut progress = |done: u64, t: Option<u64>| {
                    if last.elapsed().as_millis() >= 100 {
                        last = std::time::Instant::now();
                        job(&c, id, "progress", json!({ "done": done, "total": t }));
                    }
                };
                transfer::receive(&mut session, &offer, &target, &mut progress).await?;
                session.close().await;
                let path = match &target {
                    Target::File(p) | Target::Folder(p) => p.display().to_string(),
                    Target::Stdout => String::new(),
                };
                job(&c, id, "done", json!({ "path": path }));
            }
            What::Chat => {
                cloak_send::accept_chat(&mut session).await?;
                run_chat(&c, id, session, rx).await?;
            }
            What::Pair => {
                let me = c.me();
                let key = cloak_send::pair(&mut session, &me, false).await?;
                session.close().await;
                paired(&c, id, &me, key)?;
            }
            What::Share => {
                let port = port.unwrap_or_else(|| offer.name.parse().unwrap_or(0));
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                    .await
                    .map_err(|e| format!("port {port} here: {e}"))?;
                let port = listener.local_addr().map_err(|e| e.to_string())?.port();
                cloak_send::accept_chat(&mut session).await?;
                job(&c, id, "visiting", json!({ "port": port }));
                run_share(&c, id, session, share::Side::Visitor(listener)).await?;
            }
            What::Device => {
                let (me, list) = cloak_send::take_device(&mut session).await?;
                session.close().await;
                me.save(&c.dir).map_err(|e| e.to_string())?;
                let mut contacts = Contacts::load(&c.dir).map_err(|e| e.to_string())?;
                contacts.list.clear();
                for x in list {
                    contacts.add(x);
                }
                contacts.save().map_err(|e| e.to_string())?;
                c.set_me(me);
                c.clear_history();
                c.fresh.store(true, Ordering::Relaxed);
                c.drop_link().await;
                c.kick.notify_one();
                let _ = c.app.emit("convs", ());
                job(&c, id, "done", json!({}));
            }
            _ => {
                let _ = cloak_send::decline(&mut session).await;
                return Err("nothing this app can take".into());
            }
        }
        Ok(())
    });
    Ok(())
}

// ------------------------------------------------------------------ contacts

#[tauri::command]
pub fn contact_save(core: Shared, key: String, name: String) -> Res<()> {
    let name = name.trim().to_string();
    valid_name(&name)?;
    let key = unhex(&key)?;
    let mut list = Contacts::load(&core.dir).map_err(|e| e.to_string())?;
    if list
        .list
        .iter()
        .any(|c| c.name.eq_ignore_ascii_case(&name) && c.key != key)
    {
        return Err(format!("you already have a contact called {name}"));
    }
    let new = !list.list.iter().any(|c| c.key == key);
    list.list.retain(|c| c.key != key);
    let contact = Contact { name, key };
    list.add(contact.clone());
    list.save().map_err(|e| e.to_string())?;
    let _ = core.app.emit("convs", ());
    if !new {
        core.kick.notify_one();
        return Ok(());
    }
    // Prekeys for them right away, so what they leave you is forward
    // secret from the first message (checking the mailbox tops them up
    // later).
    let core = core.inner().clone();
    tauri::async_runtime::spawn(async move {
        let me = core.me();
        let left = match core.link().await {
            Ok(link) => mailbox::publish_prekeys(&link, &me, &contact, &core.dir).await,
            Err(e) => Err(e),
        };
        if let Err(e) = left {
            tracing::warn!("leaving prekeys for {}: {e}", contact.name);
        }
        core.kick.notify_one();
    });
    Ok(())
}

#[tauri::command]
pub fn contact_remove(core: Shared, key: String) -> Res<()> {
    let key = unhex(&key)?;
    let mut list = Contacts::load(&core.dir).map_err(|e| e.to_string())?;
    list.list.retain(|c| c.key != key);
    list.save().map_err(|e| e.to_string())?;
    core.forget(&conv_of(&key));
    cloak_send::timer::forget(&core.dir, &conv_of(&key));
    core.kick.notify_one();
    let _ = core.app.emit("convs", ());
    Ok(())
}

// ------------------------------------------------------------------ groups

fn by_names(core: &Core, names: &[String]) -> Res<Vec<Contact>> {
    names.iter().map(|n| core.contact(n)).collect()
}

fn group_done(core: &Core, g: &group::Group, text: &str) {
    core.post(&format!("g:{}", g.id), Msg::system(text), false);
    core.kick.notify_one();
    let _ = core.app.emit("convs", ());
}

#[tauri::command]
pub async fn group_new(core: Shared<'_>, name: String, members: Vec<String>) -> Res<String> {
    let members = by_names(&core, &members)?;
    if members.is_empty() {
        return Err("choose at least one contact".into());
    }
    let link = core.link().await?;
    let g = group::create(&link, &core.dir, &core.me(), name.trim(), &members).await?;
    let names: Vec<&str> = members.iter().map(|c| c.name.as_str()).collect();
    group_done(
        &core,
        &g,
        &format!("you started the group with {}", names.join(", ")),
    );
    Ok(format!("g:{}", g.id))
}

#[tauri::command]
pub async fn group_add(core: Shared<'_>, group: String, members: Vec<String>) -> Res<()> {
    let add = by_names(&core, &members)?;
    let link = core.link().await?;
    let g = group::change(&link, &core.dir, &core.me(), &group, &add, &[]).await?;
    let names: Vec<&str> = add.iter().map(|c| c.name.as_str()).collect();
    group_done(&core, &g, &format!("you added {}", names.join(", ")));
    Ok(())
}

#[tauri::command]
pub async fn group_remove(core: Shared<'_>, group: String, keys: Vec<String>) -> Res<()> {
    let keys = keys.iter().map(|k| unhex(k)).collect::<Res<Vec<_>>>()?;
    let link = core.link().await?;
    let g = group::change(&link, &core.dir, &core.me(), &group, &[], &keys).await?;
    group_done(&core, &g, "you removed a member: the group has new keys");
    Ok(())
}

#[tauri::command]
pub async fn group_leave(core: Shared<'_>, group: String) -> Res<()> {
    let id = Groups::load(&core.dir)?.get(&group).map(|g| g.id.clone());
    let link = core.link().await?;
    let result = group::leave(&link, &core.dir, &core.me(), &group).await;
    if let Some(id) = id {
        core.forget(&format!("g:{id}"));
    }
    core.kick.notify_one();
    let _ = core.app.emit("convs", ());
    result
}

/// Reads group invites and changes now.
#[tauri::command]
pub async fn sync(core: Shared<'_>) -> Res<()> {
    let link = core.link().await?;
    for c in group::sync(&link, &core.dir, &core.me()).await? {
        inbox::group_change(&core, &c);
    }
    core.kick.notify_one();
    let _ = core.app.emit("convs", ());
    Ok(())
}

/// This identity's devices, as this one knows them: this one first.
#[tauri::command]
pub fn devices(core: Shared<'_>) -> Res<Value> {
    let list = cloak_send::prekey::devices(&core.dir)?;
    Ok(json!(
        list.iter()
            .map(|d| json!({ "id": d.id, "this": d.this, "seen": d.seen }))
            .collect::<Vec<_>>()
    ))
}

/// Unlinks one of your other devices (by its ID): your contacts stop
/// sending to it once they've read your new prekeys, left now.
#[tauri::command]
pub async fn device_remove(core: Shared<'_>, id: String) -> Res<()> {
    cloak_send::prekey::remove_device(&core.dir, &id)?;
    let link = core.link().await?;
    let me = core.me();
    for p in group::people(&core.dir, &me)? {
        if let Err(e) = mailbox::publish_prekeys(&link, &me, &p, &core.dir).await {
            tracing::warn!("prekeys for {}: {e}", p.name);
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ sharing with contacts

/// Shares a port with a contact: they open it from their side (`cloak
/// receive --from you`, or Connect in the app). Runs until stopped.
#[tauri::command]
pub async fn share_to(core: Shared<'_>, name: String, port: String) -> Res<u64> {
    let them = core.contact(&name)?;
    let addr = share_address(&port)?;
    let core = core.inner().clone();
    let link = core.link().await?;
    let id = core.job_id();
    let c = core.clone();
    spawn_job(&core, id, None, async move {
        loop {
            job(&c, id, "waiting", json!({ "port": port, "to": them.name }));
            let me = c.me();
            let (mut session, _) = match link.meet(&me, &them).await {
                Ok(s) => s,
                Err(e) if e.contains("didn't come") => continue,
                Err(e) => return Err(e),
            };
            cloak_send::offer_share(&mut session, &port).await?;
            job(&c, id, "sharing", json!({ "port": port, "to": them.name }));
            let side = share::Side::Sharer(addr.clone());
            let c2 = c.clone();
            let mut event = move |e: share::Event| match e {
                share::Event::Opened(n) | share::Event::Closed(n) => {
                    job(&c2, id, "connections", json!({ "open": n }));
                }
                share::Event::Refused(why) => job(&c2, id, "refused", json!({ "error": why })),
            };
            let _ = share::run(session, side, &mut event).await;
        }
    });
    Ok(id)
}

/// Opens a contact's shared port here.
#[tauri::command]
pub async fn share_visit(core: Shared<'_>, name: String, port: Option<u16>) -> Res<u64> {
    let them = core.contact(&name)?;
    let core = core.inner().clone();
    let link = core.link().await?;
    let id = core.job_id();
    let c = core.clone();
    spawn_job(&core, id, None, async move {
        job(&c, id, "waiting", json!({ "from": them.name }));
        let (mut session, _) = link.meet(&c.me(), &them).await?;
        let offer = cloak_send::read_offer(&mut session).await?;
        if offer.what != What::Share {
            let _ = cloak_send::decline(&mut session).await;
            return Err(format!("{} isn't sharing a port right now", them.name));
        }
        let port = port.unwrap_or_else(|| offer.name.parse().unwrap_or(0));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| format!("port {port} here: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        cloak_send::accept_chat(&mut session).await?;
        job(
            &c,
            id,
            "visiting",
            json!({ "port": port, "from": them.name }),
        );
        run_share(&c, id, session, share::Side::Visitor(listener)).await
    });
    Ok(id)
}

// ------------------------------------------------------------------ sealing

fn free_path(path: PathBuf) -> PathBuf {
    if path.symlink_metadata().is_err() {
        return path;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = match name.split_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    (2..)
        .map(|n| path.with_file_name(format!("{stem} ({n}){ext}")))
        .find(|p| p.symlink_metadata().is_err())
        .expect("a free name")
}

/// Seals files for contacts (and you, with `me`) or with a passphrase:
/// `NAME.age` next to each. For people, their post-quantum keys when all
/// are known. Returns the new paths.
#[tauri::command]
pub async fn seal(
    core: Shared<'_>,
    paths: Vec<String>,
    to: Vec<String>,
    me: bool,
    passphrase: Option<String>,
) -> Res<Vec<String>> {
    let you = core.me();
    let mut keys: Vec<_> = by_names(&core, &to)?.iter().map(|c| c.key).collect();
    if me {
        keys.push(*you.public());
    }
    let (recipients, post_quantum) = cloak_send::seal::recipients_for(&core.dir, &you, &keys);
    let pass = passphrase.filter(|p| !p.is_empty());
    // Said once it's sealed, as `cloak seal` says it, rather than quietly
    // classical.
    let classical = pass.is_none() && !recipients.is_empty() && !post_quantum;
    if recipients.is_empty() && pass.is_none() {
        return Err("choose who can open it, or a passphrase".into());
    }
    let keep_metadata = core.settings().keep_metadata;
    let app = core.app.clone();
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for p in paths {
            let src = PathBuf::from(&p);
            if src.is_dir() {
                return Err(format!("{p} is a folder: zip it first"));
            }
            let dest = free_path(PathBuf::from(format!("{p}.age")));
            let tmp = dest.with_extension("age.part");
            let mut input: Box<dyn std::io::Read> =
                Box::new(std::fs::File::open(&src).map_err(|e| format!("{p}: {e}"))?);
            // Without its metadata, from a copy (the file stays as it is).
            if !keep_metadata {
                let name = src
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let (data, report) = cloak_send::strip::file(&src, &name)?;
                if let Some(line) = report.line() {
                    let _ = app.emit("toast", line);
                }
                if let Some(data) = data {
                    input = Box::new(std::io::Cursor::new(data));
                }
            }
            let mut output = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            let r = match &pass {
                Some(pass) => cloak_send::seal::seal_with_passphrase(pass, &mut input, &mut output),
                None => cloak_send::seal::seal_for(&recipients, &mut input, &mut output),
            };
            drop(output);
            if let Err(e) = r {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
            out.push(dest.display().to_string());
        }
        if classical {
            let _ = app.emit(
                "toast",
                "Sealed with X25519 keys, which a future quantum computer could break: a \
                 contact's post-quantum key comes with their prekeys, once you've sent them \
                 something.",
            );
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ------------------------------------------------------------------ backups

fn backed_up(s: &cloak_send::backup::Summary) -> Value {
    json!({ "contacts": s.contacts, "groups": s.groups, "linked": s.linked, "made": s.made })
}

/// Backs up your identity, contacts and groups to `path`, encrypted with
/// `passphrase` (the history isn't in it).
#[tauri::command]
pub async fn backup_write(core: Shared<'_>, path: String, passphrase: String) -> Res<Value> {
    if passphrase.is_empty() {
        return Err("choose a passphrase".into());
    }
    let dir = core.dir.clone();
    tokio::task::spawn_blocking(move || {
        let dest = PathBuf::from(&path);
        let tmp = dest.with_file_name(format!(
            ".{}.part",
            dest.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        ));
        // Only you can read it, from the start (it's your identity, if
        // only behind a passphrase).
        let _ = std::fs::remove_file(&tmp);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut out = options.open(&tmp).map_err(|e| format!("{path}: {e}"))?;
        let r = cloak_send::backup::write(&dir, &passphrase, &mut out)
            .and_then(|s| out.sync_all().map(|()| s).map_err(|e| e.to_string()));
        drop(out);
        match r {
            Ok(s) => {
                std::fs::rename(&tmp, &dest).map_err(|e| format!("{path}: {e}"))?;
                Ok(backed_up(&s))
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Restores a backup over this device's identity, contacts and groups
/// (`replace`: there's always one in the app, so it must be said), and
/// starts again with it. The history goes if the identity is another.
#[tauri::command]
pub async fn backup_restore(
    core: Shared<'_>,
    path: String,
    passphrase: String,
    replace: bool,
) -> Res<Value> {
    let dir = core.dir.clone();
    let summary = tokio::task::spawn_blocking(move || {
        let mut input = std::fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
        cloak_send::backup::restore(&dir, &passphrase, &mut input, replace).map_err(|e| {
            if e.contains("--force") {
                "there's an identity on this device already: restoring replaces it".to_string()
            } else {
                e
            }
        })
    })
    .await
    .map_err(|e| e.to_string())??;
    let old = core.me();
    let me = Identity::load_or_create(&core.dir).map_err(|e| e.to_string())?;
    if me.public() != old.public() {
        core.clear_history();
    }
    core.set_me(me);
    core.fresh.store(true, Ordering::Relaxed);
    core.drop_link().await;
    core.kick.notify_one();
    let _ = core.app.emit("convs", ());
    Ok(backed_up(&summary))
}

/// Opens a sealed file next to it. Fails with "passphrase" when it needs
/// one and none was given.
#[tauri::command]
pub async fn unseal(core: Shared<'_>, path: String, passphrase: Option<String>) -> Res<String> {
    let me = core.me();
    tokio::task::spawn_blocking(move || {
        let src = PathBuf::from(&path);
        let dest = free_path(match path.strip_suffix(".age") {
            Some(p) => PathBuf::from(p),
            None => PathBuf::from(format!("{path}.opened")),
        });
        let tmp = dest.with_file_name(format!(
            ".{}.part",
            dest.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        ));
        let mut input = std::fs::File::open(&src).map_err(|e| format!("{path}: {e}"))?;
        let mut output = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        let mut ask = || {
            passphrase
                .clone()
                .filter(|p| !p.is_empty())
                .ok_or("passphrase".to_string())
        };
        let r = cloak_send::seal::open(&me, &mut ask, &mut input, &mut output);
        drop(output);
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
        cloak_send::transfer::mark_received(&dest);
        Ok(dest.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
