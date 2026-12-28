//! Watches every contact's and group's mailbox, and turns what arrives
//! into messages.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity};
use cloak_send::group::{self, Change, Groups};
use cloak_send::mailbox::{self, Choice, Collected, Header, Watcher};
use cloak_send::reaction::Reaction;
use cloak_send::timer::{self, Setting};
use cloak_send::transfer::Target;
use cloak_send::unsend::Unsend;
use cloak_send::{Link, What};
use tauri::Emitter;

use crate::core::{By, Core, FileInfo, Msg, conv_of, hex, now, target_in};

/// What a watcher watches.
enum Watched<'a> {
    Contact(&'a Contact),
    Group(&'a group::Group),
}

pub async fn run(core: Arc<Core>) {
    // By what they watch: `c:KEY` or `g:ID:EPOCH`.
    let mut watchers: HashMap<String, Watcher> = HashMap::new();
    // What to check: everything (None), or what the relay said changed.
    let mut due: Option<HashSet<String>> = None;
    // The watcher that said something came: only its recent mailboxes
    // need a look (see `mailbox::Options::recent`).
    let mut woke: Option<String> = None;
    loop {
        // Locked after idling: the vault's key is gone, so nothing is
        // collected; what's left in the mailboxes waits there, encrypted,
        // until it's unlocked.
        while core.is_locked() {
            core.kick.notified().await;
        }
        // While collecting: the idle lock waits for this (a while).
        let pass = core.pass.lock().await;
        // A new identity (a restored backup, a linked device): its own
        // mailboxes.
        if core.fresh.swap(false, std::sync::atomic::Ordering::Relaxed) {
            watchers.clear();
            due = None;
        }
        let link = match core.link().await {
            Ok(l) => l,
            Err(e) => {
                core.set_status("offline", &e);
                drop(pass);
                wait(&core, jittered(20)).await;
                continue;
            }
        };
        let me = core.me();
        let people = group::people(&core.dir, &me).unwrap_or_default();
        let groups = Groups::load(&core.dir).map(|g| g.list).unwrap_or_default();
        let mut failed: Option<String> = None;
        // In a random order, with pauses: not every mailbox at once.
        let mut all: Vec<(String, Watched)> = people
            .iter()
            .map(|p| (format!("c:{}", hex(&p.key)), Watched::Contact(p)))
            .chain(
                groups
                    .iter()
                    // A new epoch (members changed): new mailboxes, a new
                    // watcher.
                    .map(|g| {
                        let key = format!("g:{}:{}", g.id, g.epoch_number());
                        (key, Watched::Group(g))
                    }),
            )
            .collect();
        mailbox::shuffle(&mut all);
        let mut paused = true;
        // Watchers reopened: what came while they were closed is looked
        // for everywhere.
        let mut reopened = HashSet::new();
        // Opened before collecting: nothing left meanwhile is missed. One
        // by one, with pauses; meanwhile, on a full pass, the tunnels of
        // every mailbox to be opened come up at once.
        let warm = async {
            if due.is_none() {
                mailbox::prepare(&link, &me, &people, &core.dir).await;
            }
        };
        let open = async {
            for (key, what) in &all {
                if watchers.get(key).is_some_and(|w| w.is_open()) {
                    continue;
                }
                if !std::mem::take(&mut paused) {
                    mailbox::gap().await;
                }
                let opened = match what {
                    Watched::Contact(p) => Watcher::open(&link, &me, p).await,
                    Watched::Group(g) => Watcher::open_group(&link, g).await,
                };
                match opened {
                    Ok(w) => {
                        watchers.insert(key.clone(), w);
                    }
                    Err(e) => failed = Some(e),
                }
                reopened.insert(key.clone());
            }
        };
        tokio::join!(warm, open);
        if let Some(due) = due.as_mut() {
            due.extend(reopened.iter().cloned());
        }
        watchers.retain(|k, _| all.iter().any(|(key, _)| key == k));
        let mut changed_groups = false;
        for (key, what) in &all {
            if due.as_ref().is_some_and(|d| !d.contains(key)) {
                continue;
            }
            if !std::mem::take(&mut paused) {
                mailbox::gap().await;
            }
            let recent = woke.as_ref() == Some(key) && !reopened.contains(key);
            let got = match what {
                Watched::Contact(p) => collect(&core, &link, &me, p, recent).await,
                Watched::Group(g) => collect_groups(&core, &link, &me, g).await.map(|()| false),
            };
            match got {
                Ok(c) => changed_groups |= c,
                Err(e) => failed = Some(e),
            }
        }
        woke = None;
        if changed_groups {
            let _ = core.app.emit("convs", ());
            // New groups and members: watch them too, now.
            due = Some(HashSet::new());
            continue;
        }
        due = None;
        match &failed {
            Some(e) => {
                core.set_status("offline", e);
                core.drop_link().await;
                watchers.clear();
                drop(pass);
                wait(&core, jittered(15)).await;
                continue;
            }
            None => core.set_status(Core::route_name(&link), ""),
        }
        drop(pass);
        if watchers.is_empty() {
            wait(&core, mailbox::recheck()).await;
            continue;
        }
        // Until the relay says something arrived for one of them (then
        // that one), or a while passes, or the app asks (then all).
        // The conversation on screen is fetched within seconds; the rest
        // after a longer random wait (see `mailbox::Pace`).
        let viewing = core.viewing();
        let open: Vec<_> = watchers
            .iter_mut()
            .map(|(key, w)| {
                let pace = pace_of(key, viewing.as_deref());
                Box::pin(async move { (key.clone(), w.changed(2 * mailbox::RECHECK, pace).await) })
            })
            .collect();
        let news = tokio::time::timeout(mailbox::recheck(), futures_util::future::select_all(open));
        tokio::select! {
            news = news => {
                if let Ok(((key, _), _, _)) = news {
                    due = Some(HashSet::from([key.clone()]));
                    woke = Some(key);
                }
            }
            _ = core.kick.notified() => {}
        }
    }
}

/// How soon news on the watcher with this key is fetched: in seconds for
/// the conversation `viewing` (`c:KEY` or `g:ID`), else in the background.
fn pace_of(key: &str, viewing: Option<&str>) -> mailbox::Pace {
    let shown = viewing.is_some_and(|conv| {
        key == conv
            || (conv.starts_with("g:")
                && key.strip_prefix(conv).is_some_and(|e| e.starts_with(':')))
    });
    if shown {
        mailbox::Pace::Chat
    } else {
        mailbox::Pace::Background
    }
}

/// About `secs` seconds, randomly up to a half more or less.
fn jittered(secs: u64) -> Duration {
    Duration::from_secs(secs).mul_f64(rand::random_range(0.5..1.5))
}

async fn wait(core: &Core, d: Duration) {
    tokio::select! {
        _ = tokio::time::sleep(d) => {}
        _ = core.kick.notified() => {}
    }
}

/// Collects from one person (only from the mailboxes that can still get
/// something, when `recent`); whether groups changed.
async fn collect(
    core: &Core,
    link: &Link,
    me: &Identity,
    from: &Contact,
    recent: bool,
) -> Result<bool, String> {
    let downloads = core.downloads();
    let _ = std::fs::create_dir_all(&downloads);
    let mut choose = |h: &Header| -> Result<Choice, String> {
        // Past its timer while it waited: not shown, nor saved.
        if timer::expired(h.expires_at(), now()) && h.offer.what != What::Timer {
            return Ok(Choice::Discard);
        }
        Ok(match h.offer.what {
            What::Message | What::Group => Choice::Memory(mailbox::CONTENT_MAX),
            What::Reaction | What::Delete => Choice::Memory(4096),
            What::File | What::Folder | What::Stream => {
                Choice::Save(target_in(&downloads, &h.offer))
            }
            _ => Choice::Discard,
        })
    };
    let options = mailbox::Options {
        recent,
        ..Default::default()
    };
    let got = mailbox::collect_with(
        link,
        me,
        from,
        &core.dir,
        &mut choose,
        &mut |_, _| {},
        &options,
    )
    .await?;
    let conv = conv_of(&from.key);
    let lost = mailbox::missing(&core.dir, &from.key);
    if lost > 0 {
        core.post(&conv, Msg::system(&missing_text(lost)), true);
    }
    if got.is_empty() {
        return Ok(false);
    }
    let (changes, rest) = group::take(link, &core.dir, me, &from.key, got).await;
    let groups_changed = !changes.is_empty();
    for c in &changes {
        group_change(core, c);
    }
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
        if item.header.offer.what == What::Delete {
            if let Some(u) = item.data.as_deref().and_then(Unsend::parse) {
                // Your other device deletes as you would; a contact, only
                // theirs.
                let by = if &from.key == me.public() {
                    By::You
                } else {
                    By::Them
                };
                core.unsend(&conv, &u.ids, by, "");
            }
            continue;
        }
        if item.header.offer.what == What::Rotate {
            // Taken (or not) already; its data says what became of it.
            let text = String::from_utf8_lossy(item.data.as_deref().unwrap_or_default());
            if text.is_empty() {
                continue;
            }
            // A contact's new key: the conversation follows it.
            let moved = Contacts::load(&core.dir)
                .ok()
                .and_then(|l| l.get(&from.name).map(|c| c.key))
                .filter(|k| k != &from.key && &from.key != me.public());
            let there = match moved {
                Some(k) => {
                    let new = conv_of(&k);
                    core.rename(&conv, &new);
                    new
                }
                None => conv.clone(),
            };
            core.post(&there, Msg::system(&text), true);
            let _ = core.app.emit("convs", ());
            continue;
        }
        if item.header.offer.what == What::Timer {
            let s = item.data.as_deref().and_then(Setting::parse);
            if let Some(s) = s {
                // From your other device: for the conversation it names.
                let (there, who) = match &s.scope {
                    Some(scope) if &from.key == me.public() && scope.starts_with("c:") => {
                        (scope.clone(), "you")
                    }
                    _ => (conv.clone(), name.as_str()),
                };
                core.post(&there, Msg::system(&timer::notice(who, s.secs)), true);
                let _ = core.app.emit("convs", ());
            }
            continue;
        }
        // Gone already (it waited longer than its timer).
        if timer::expired(item.expires_at(), now()) {
            continue;
        }
        let msg = to_msg(&item, &name);
        let mut note = match msg.kind.as_str() {
            "file" => format!("{name} sent you a file"),
            _ => format!("A message from {name}"),
        };
        // Not the same as any other: whoever has your identity key could
        // have made it.
        if !item.sender_verified {
            note.push_str(" (sender unverified)");
        }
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
    msg.forward_secret = Some(item.forward_secret);
    msg.sender_verified = Some(item.sender_verified);
    msg.expires_at = item.expires_at();
    msg
}

fn reacted(core: &Core, conv: &str, r: &Reaction, key: &str, name: &str) {
    if let Some(m) = core.react(conv, &r.to, key, name, &r.emoji)
        && m.mine
        && !r.emoji.is_empty()
    {
        // Who, never what: the emoji is content.
        core.notify(&format!("{name} reacted to your message"));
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
            core.notify("You were removed from a group");
            return;
        }
        Change::Unverified(who) => {
            let _ = core.app.emit(
                "toast",
                format!(
                    "A group change said to be from {who} wasn't taken: it didn't come through \
                     your prekeys, so whoever has your identity key could have made it."
                ),
            );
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
            // Not the group's name: someone else chose it.
            core.notify("You were added to a group");
        }
    }
}

/// Says that `n` items never arrived (see [`mailbox::missing`]).
fn missing_text(n: u64) -> String {
    format!("Some messages may be missing: {n} didn't arrive (the relay may have dropped them).")
}

async fn collect_groups(
    core: &Core,
    link: &Link,
    me: &Identity,
    g: &group::Group,
) -> Result<(), String> {
    let posts = group::collect(link, &core.dir, me, Some(&g.name), false).await?;
    let lost = group::missing(&core.dir, &g.id);
    if lost > 0 {
        core.post(
            &format!("g:{}", g.id),
            Msg::system(&missing_text(lost)),
            true,
        );
    }
    let downloads = core.downloads();
    for p in posts {
        let conv = format!("g:{}", p.group_id);
        if p.header.offer.what == What::Reaction {
            if let Some(r) = Reaction::parse(&p.content) {
                reacted(core, &conv, &r, &hex(&p.from_key), &p.from);
            }
            continue;
        }
        if p.header.offer.what == What::Delete {
            if let Some(u) = Unsend::parse(&p.content) {
                core.unsend(&conv, &u.ids, By::Member, &hex(&p.from_key));
            }
            continue;
        }
        if p.header.offer.what == What::Timer {
            if let Some(s) = Setting::parse(&p.content) {
                core.post(&conv, Msg::system(&timer::notice(&p.from, s.secs)), true);
                let _ = core.app.emit("convs", ());
            }
            continue;
        }
        // Gone already (it waited longer than its timer): not saved either.
        if timer::expired(p.expires_at(), now()) {
            continue;
        }
        let mut msg;
        if p.header.offer.what == What::Message {
            msg = Msg::new("text", false, &p.from);
            msg.text = String::from_utf8_lossy(&p.content).into_owned();
            core.notify(&format!("A group message from {}", p.from));
        } else {
            msg = Msg::new("file", false, &p.from);
            let path = match target_in(&downloads, &p.header.offer) {
                Target::File(path) => {
                    let _ = std::fs::create_dir_all(&downloads);
                    std::fs::write(&path, &p.content)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    cloak_send::transfer::mark_received(&path);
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
            core.notify(&format!("{} sent a file to a group", p.from));
        }
        msg.id = p.header.id.clone();
        msg.key = Some(hex(&p.from_key));
        msg.reply_to = p
            .header
            .offer
            .reply_to
            .clone()
            .filter(|r| mailbox::valid_id(r));
        msg.at = p.header.at;
        msg.expires_at = p.expires_at();
        core.post(&conv, msg, true);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_conversation_on_screen_is_fetched_quickly() {
        use mailbox::Pace::{Background, Chat};
        assert_eq!(pace_of("c:ab", Some("c:ab")), Chat);
        assert_eq!(pace_of("c:ab", Some("c:abc")), Background);
        assert_eq!(pace_of("g:12:3", Some("g:12")), Chat);
        assert_eq!(pace_of("g:123:3", Some("g:12")), Background);
        assert_eq!(pace_of("c:ab", None), Background);
    }
}
