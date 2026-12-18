//! Watches every contact's and group's mailbox, and turns what arrives
//! into messages.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use cloak_send::contacts::{Contact, Identity};
use cloak_send::group::{self, Change, Groups};
use cloak_send::mailbox::{self, Choice, Collected, Header, Watcher};
use cloak_send::reaction::Reaction;
use cloak_send::transfer::Target;
use cloak_send::{Link, What};
use tauri::Emitter;

use crate::core::{Core, FileInfo, Msg, conv_of, hex, target_in};

pub async fn run(core: Arc<Core>) {
    let mut watchers: HashMap<String, Watcher> = HashMap::new();
    loop {
        let link = match core.link().await {
            Ok(l) => l,
            Err(e) => {
                core.set_status("offline", &e);
                wait(&core, Duration::from_secs(20)).await;
                continue;
            }
        };
        let me = core.me();
        let people = group::people(&core.dir, &me).unwrap_or_default();
        let groups = Groups::load(&core.dir).map(|g| g.list).unwrap_or_default();
        let mut failed: Option<String> = None;
        let mut wanted = Vec::new();
        // Opened before collecting: nothing left meanwhile is missed.
        for p in &people {
            let key = format!("c:{}", hex(&p.key));
            wanted.push(key.clone());
            if watchers.get(&key).is_some_and(|w| w.is_open()) {
                continue;
            }
            match Watcher::open(&link, &me, p).await {
                Ok(w) => {
                    watchers.insert(key, w);
                }
                Err(e) => failed = Some(e),
            }
        }
        for g in &groups {
            let id = g.mailbox_id();
            let key = format!("g:{id}");
            wanted.push(key.clone());
            if watchers.get(&key).is_some_and(|w| w.is_open()) {
                continue;
            }
            match Watcher::open_id(&link, &id).await {
                Ok(w) => {
                    watchers.insert(key, w);
                }
                Err(e) => failed = Some(e),
            }
        }
        watchers.retain(|k, _| wanted.contains(k));
        let mut changed_groups = false;
        for p in &people {
            match collect(&core, &link, &me, p).await {
                Ok(c) => changed_groups |= c,
                Err(e) => failed = Some(e),
            }
        }
        if let Err(e) = collect_groups(&core, &link, &me).await {
            failed = Some(e);
        }
        if changed_groups {
            let _ = core.app.emit("convs", ());
            // New groups and members: watch them too, now.
            continue;
        }
        match &failed {
            Some(e) => {
                core.set_status("offline", e);
                core.drop_link().await;
                watchers.clear();
                wait(&core, Duration::from_secs(15)).await;
                continue;
            }
            None => core.set_status(Core::route_name(&link), ""),
        }
        let open: Vec<_> = watchers
            .values_mut()
            .map(|w| Box::pin(w.changed(mailbox::RECHECK)))
            .collect();
        if open.is_empty() {
            drop(open);
            wait(&core, mailbox::RECHECK).await;
        } else {
            tokio::select! {
                _ = futures_util::future::select_all(open) => {}
                _ = core.kick.notified() => {}
            }
        }
    }
}

async fn wait(core: &Core, d: Duration) {
    tokio::select! {
        _ = tokio::time::sleep(d) => {}
        _ = core.kick.notified() => {}
    }
}

/// Collects from one person; whether groups changed.
async fn collect(core: &Core, link: &Link, me: &Identity, from: &Contact) -> Result<bool, String> {
    let downloads = core.downloads();
    let _ = std::fs::create_dir_all(&downloads);
    let mut choose = |h: &Header| -> Result<Choice, String> {
        Ok(match h.offer.what {
            What::Message | What::Group => Choice::Memory(mailbox::CONTENT_MAX),
            What::Reaction => Choice::Memory(4096),
            What::File | What::Folder | What::Stream => {
                Choice::Save(target_in(&downloads, &h.offer))
            }
            _ => Choice::Discard,
        })
    };
    let got = mailbox::collect(link, me, from, &core.dir, &mut choose, &mut |_, _| {}).await?;
    if got.is_empty() {
        return Ok(false);
    }
    let (changes, rest) = group::take(link, &core.dir, me, &from.key, got).await;
    let groups_changed = !changes.is_empty();
    for c in &changes {
        group_change(core, c);
    }
    let conv = conv_of(&from.key);
    let name = if &from.key == me.public() {
        "your other device".to_string()
    } else {
        from.name.clone()
    };
    for item in rest {
        if item.header.offer.what == What::Reaction {
            let r = item.data.as_deref().and_then(Reaction::parse);
            if let Some(r) = r {
                reacted(core, &conv, &r, &hex(&from.key), &name);
            }
            continue;
        }
        let msg = to_msg(&item, &name);
        let note = match msg.kind.as_str() {
            "file" => format!("{name} sent you a file"),
            _ => format!("A message from {name}"),
        };
        core.post(&conv, msg, true);
        core.notify(&note);
    }
    Ok(groups_changed)
}

fn to_msg(item: &Collected, from: &str) -> Msg {
    let offer = &item.header.offer;
    let mut msg;
    match (&item.data, &item.saved) {
        (Some(data), _) => {
            msg = Msg::new("text", false, from);
            msg.text = String::from_utf8_lossy(data).into_owned();
        }
        (_, saved) => {
            msg = Msg::new("file", false, from);
            let path = match saved {
                Some(Target::File(p) | Target::Folder(p)) => Some(p.display().to_string()),
                _ => None,
            };
            msg.file = Some(FileInfo {
                name: path
                    .as_deref()
                    .and_then(|p| std::path::Path::new(p).file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| offer.name.clone()),
                size: offer.size,
                path,
                folder: offer.what == What::Folder,
            });
        }
    }
    msg.id = item.header.id.clone();
    msg.reply_to = offer.reply_to.clone().filter(|r| mailbox::valid_id(r));
    msg.at = item.header.at;
    msg
}

fn reacted(core: &Core, conv: &str, r: &Reaction, key: &str, name: &str) {
    if let Some(m) = core.react(conv, &r.to, key, name, &r.emoji)
        && m.mine
        && !r.emoji.is_empty()
    {
        core.notify(&format!("{name} reacted {}", r.emoji));
    }
}

/// A group change, shown in the group (or as a toast, when you're out).
pub fn group_change(core: &Core, c: &Change) {
    let (name, text) = match c {
        Change::Joined(g, by) => (g, format!("{by} added you to the group")),
        Change::Members(g) => (g, "the members changed".to_string()),
        Change::Left(g, who) => (g, format!("{who} left the group")),
        Change::Removed(g) => {
            let _ = core
                .app
                .emit("toast", format!("You were removed from @{g}."));
            core.notify(&format!("You were removed from @{g}"));
            return;
        }
        Change::Quiet | Change::Ignored => return,
    };
    if let Ok(groups) = Groups::load(&core.dir)
        && let Some(g) = groups.get(name)
    {
        core.post(
            &format!("g:{}", g.id),
            Msg::system(&text),
            matches!(c, Change::Joined(..)),
        );
        if matches!(c, Change::Joined(..)) {
            core.notify(&format!("You were added to @{name}"));
        }
    }
}

async fn collect_groups(core: &Core, link: &Link, me: &Identity) -> Result<(), String> {
    let posts = group::collect(link, &core.dir, me, None, false).await?;
    let downloads = core.downloads();
    for p in posts {
        let conv = format!("g:{}", p.group_id);
        if p.header.offer.what == What::Reaction {
            if let Some(r) = Reaction::parse(&p.content) {
                reacted(core, &conv, &r, &hex(&p.from_key), &p.from);
            }
            continue;
        }
        let mut msg;
        if p.header.offer.what == What::Message {
            msg = Msg::new("text", false, &p.from);
            msg.text = String::from_utf8_lossy(&p.content).into_owned();
            core.notify(&format!("A message in @{} from {}", p.group, p.from));
        } else {
            msg = Msg::new("file", false, &p.from);
            let path = match target_in(&downloads, &p.header.offer) {
                Target::File(path) => {
                    let _ = std::fs::create_dir_all(&downloads);
                    std::fs::write(&path, &p.content)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    Some(path)
                }
                _ => None,
            };
            msg.file = Some(FileInfo {
                name: path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.header.offer.name.clone()),
                size: Some(p.content.len() as u64),
                path: path.map(|p| p.display().to_string()),
                folder: false,
            });
            core.notify(&format!("{} sent a file to @{}", p.from, p.group));
        }
        msg.id = p.header.id.clone();
        msg.reply_to = p
            .header
            .offer
            .reply_to
            .clone()
            .filter(|r| mailbox::valid_id(r));
        msg.at = p.header.at;
        core.post(&conv, msg, true);
    }
    Ok(())
}
