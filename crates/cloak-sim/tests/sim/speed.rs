//! How long contact messaging takes to get going, in simulated time:
//! through a VPN whose tunnels take a while to come up (1.5 s each, the
//! first time) and a slow route (100 to 200 ms each way), as from the
//! other side of the world, at 22:00 UTC (near midnight: two days'
//! mailboxes and channels in play).
//!
//! Each case runs twice, in a world of its own: as cloak did before
//! (`Before`: no tunnel started ahead, and the steps one after another,
//! as the command line did them) and as it does now (`After`: the same
//! library calls the command line makes now). `CLOAK_SIM_SPEED=1` prints
//! the times.
//!
//! - `chat`: `cloak chat sam` while sam is offline, with two messages
//!   from sam waiting: how long until the chat screen takes input, and
//!   until sam's messages are on it.
//! - `receive`: `cloak receive --from sam` while sam waits to send
//!   (`cloak send --to alex --wait`), with an old message in the mailbox
//!   (`receive_old`) or none: how long until the transfer starts.
//! - `send_wait`: `cloak send --to alex --wait` a few seconds after alex
//!   started `cloak receive --from sam`: how long the sender takes to
//!   meet alex.
//!
//! Invariants, besides the privacy checks in `checks` (never in the clear,
//! a mailbox or channel per isolation key, so per exit, and only
//! ciphertext at the relay):
//! - `faster`: each case gets going sooner than before.
//! - `sender_met`: a sender who's waiting is met, even when the mailbox
//!   had something (before, the old item sent the receiver away).
//! - `nothing_lost`: every message left is collected, once.
//! - `mailboxes_apart`: one collect opens a person's mailboxes one at a
//!   time, at least 200 ms apart (`mailbox::gap`), however many tunnels
//!   came up at once.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity};
use cloak_send::mailbox::{self, Choice, Content, Watcher};
use cloak_send::transfer::{self, Source, Target};
use cloak_send::{Link, read_offer};
use rand::Rng;

use crate::checks;
use crate::harness::{Net, Run, Tunnels, Via, homed, note};
use crate::wire::sim_now;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Before,
    After,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Chat,
    Receive { old: bool },
    SendWait,
}

/// What a case measured, from its start.
#[derive(Default, Debug, Clone)]
struct Times {
    /// The first thing the user waits for: the chat taking input, the
    /// transfer starting, the sender meeting the receiver.
    ready: Option<Duration>,
    /// Messages from the mailbox shown, when that comes later.
    messages: Option<Duration>,
    /// Message texts collected.
    got: Vec<String>,
    /// The live transfer arrived.
    live: bool,
    /// When the measured part started (simulated time).
    start: Duration,
    /// When alex's command started.
    alex_start: Option<Duration>,
    /// Set up done (old items left, a sender waiting).
    set_up: bool,
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut digests = Vec::new();
    let mut lines = Vec::new();
    for case in [
        Case::Chat,
        Case::Receive { old: true },
        Case::Receive { old: false },
        Case::SendWait,
    ] {
        let (before, d1) = measure(seed, case, Mode::Before)?;
        let (after, d2) = measure(seed, case, Mode::After)?;
        digests.push(d1);
        digests.push(d2);
        let secs =
            |d: Option<Duration>| d.map_or("never".into(), |d| format!("{:.1}s", d.as_secs_f64()));
        lines.push(format!(
            "{case:?}: ready {} -> {}, messages {} -> {}, live {} -> {}",
            secs(before.ready),
            secs(after.ready),
            secs(before.messages),
            secs(after.messages),
            before.live,
            after.live
        ));
        // faster: sooner than before (a case that never got going before
        // counts as slower).
        let (Some(a), b) = (after.ready, before.ready) else {
            return Err(format!("faster: {case:?} never got going ({after:?})"));
        };
        if b.is_some_and(|b| a >= b) {
            return Err(format!("faster: {case:?} took {a:?}, before {b:?}"));
        }
        match case {
            Case::Receive { .. } if !after.live => {
                return Err(format!(
                    "sender_met: {case:?}: the waiting sender wasn't met"
                ));
            }
            Case::Chat | Case::Receive { old: true } => {
                let want = if case == Case::Chat { 2 } else { 1 };
                for t in [&before, &after] {
                    if t.got.len() != want {
                        return Err(format!("nothing_lost: {case:?}: collected {:?}", t.got));
                    }
                }
            }
            _ => {}
        }
    }
    if std::env::var("CLOAK_SIM_SPEED").is_ok_and(|v| v == "1") {
        eprintln!("speed, seed {seed}:\n  {}", lines.join("\n  "));
    }
    Ok(digests.join(""))
}

/// The case in a world of its own: what it measured, and the run's digest.
fn measure(seed: u64, case: Case, mode: Mode) -> Result<(Times, String), String> {
    let mut run = Run::new(
        "speed",
        seed,
        Net {
            latency: (Duration::from_millis(100), Duration::from_millis(200)),
            exits: 24,
            tick: Duration::from_millis(10),
        },
        Duration::from_secs(3600),
    );
    run.tunnels = Tunnels {
        setup: Duration::from_millis(1500),
        prepared: mode == Mode::After,
    };
    run.relay(cloak_send::relay::STORAGE_MAX);
    let alex_id = Identity::from_secret(run.rng.random(), false);
    let sam_id = Identity::from_secret(run.rng.random(), false);
    let (alex_dir, sam_dir) = (run.home_dir("alex"), run.home_dir("sam"));
    let sam = Contact {
        name: "samantha".into(),
        key: *sam_id.public(),
    };
    let alex = Contact {
        name: "alexandra".into(),
        key: *alex_id.public(),
    };
    for (dir, id, other) in [(&alex_dir, &alex_id, &sam), (&sam_dir, &sam_id, &alex)] {
        id.save(dir).unwrap();
        let mut contacts = Contacts::load(dir).unwrap();
        contacts.add(other.clone());
        contacts.save().unwrap();
    }
    {
        let mut obs = run.obs.lock().unwrap();
        for (what, bytes) in [
            ("alex's name", b"alexandra".to_vec()),
            ("sam's name", b"samantha".to_vec()),
            ("alex's key", alex.key.to_vec()),
            ("sam's key", sam.key.to_vec()),
        ] {
            obs.markers.push((what.into(), bytes));
        }
    }
    let times: Arc<Mutex<Times>> = Arc::default();
    let file = vec![7u8; 4000];
    run.obs
        .lock()
        .unwrap()
        .markers
        .push(("the file".into(), file.clone()));

    // sam: leaves what the case wants, then (as `send --wait`) waits to
    // send, or (`send_wait`) comes when alex is waiting.
    let (link, t, obs, dir) = (
        run.link("sam", Via::Vpn),
        times.clone(),
        run.obs.clone(),
        sam_dir.clone(),
    );
    let to = alex.clone();
    run.sim.client(
        "sam",
        homed("sam", async move {
            let me = Identity::load_or_create(&dir)?;
            let left = match case {
                Case::Chat => 2,
                Case::Receive { old: true } => 1,
                _ => 0,
            };
            for i in 0..left {
                let text = format!("LEFT-{seed}-{i} while you were away");
                obs.lock()
                    .unwrap()
                    .markers
                    .push((text.clone(), text.clone().into_bytes()));
                mailbox::leave(&link, &me, &to, Content::Message(&text), &mut |_, _| {}).await?;
            }
            if case == Case::Chat {
                t.lock().unwrap().set_up = true;
                return Ok(());
            }
            t.lock().unwrap().set_up = true;
            if case == Case::SendWait {
                // Just after alex started waiting.
                while t.lock().unwrap().alex_start.is_none() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                t.lock().unwrap().start = sim_now();
            }
            let met = tokio::time::timeout(Duration::from_secs(300), send_wait(&link, &me, &to));
            let mut session = match met.await {
                Ok(Ok(session)) => session,
                // Nobody came (before: the old item sent alex away).
                _ => return Ok(()),
            };
            if case == Case::SendWait {
                let mut t = t.lock().unwrap();
                t.ready = Some(sim_now() - t.start);
            }
            let source = Source::Bytes {
                name: "file.bin".into(),
                data: file.into(),
            };
            transfer::send(&mut session, &source, &mut |_, _| {}).await?;
            session.close().await;
            Ok(())
        }),
    );

    // alex: the command, once sam is set up.
    let (link, t, obs, dir) = (
        run.link("alex", Via::Vpn),
        times.clone(),
        run.obs.clone(),
        alex_dir.clone(),
    );
    let them = sam.clone();
    run.sim.client(
        "alex",
        homed("alex", async move {
            let me = Identity::load_or_create(&dir)?;
            while !t.lock().unwrap().set_up {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            if case != Case::SendWait {
                // sam on the channel by now.
                tokio::time::sleep(Duration::from_secs(5)).await;
                t.lock().unwrap().start = sim_now();
            }
            t.lock().unwrap().alex_start = Some(sim_now());
            note(&obs, format!("alex starts {case:?} {mode:?}"));
            let r = match case {
                Case::Chat => chat(&link, &me, &them, &dir, mode, &t).await,
                Case::Receive { .. } | Case::SendWait => {
                    receive(&link, &me, &them, &dir, mode, case, &t).await
                }
            };
            note(&obs, format!("alex done: {:?}", r.as_ref().err()));
            r.map_err(|e| e.into())
        }),
    );
    run.run(vec![])?;

    let conns = checks::relayed(&run);
    checks::all(&run, &conns)?;
    let start = times.lock().unwrap().alex_start.unwrap_or_default();
    mailboxes_apart(&conns, start)?;
    let t = times.lock().unwrap().clone();
    Ok((t, run.digest()))
}

/// `cloak send --to alex --wait`: meets alex.
async fn send_wait(
    link: &Link,
    me: &Identity,
    to: &Contact,
) -> Result<cloak_send::Session, String> {
    Ok(link.meet(me, to).await?.0)
}

/// Messages only, as the chat collects.
fn messages(h: &mailbox::Header) -> Result<Choice, String> {
    Ok(match h.offer.what {
        transfer::What::Message => Choice::Memory(1 << 20),
        _ => Choice::Leave,
    })
}

fn texts(items: &[mailbox::Collected]) -> Vec<String> {
    items
        .iter()
        .filter_map(|c| c.data.as_ref())
        .map(|d| String::from_utf8_lossy(d).into_owned())
        .collect()
}

/// `cloak chat sam` with sam offline.
async fn chat(
    link: &Link,
    me: &Identity,
    them: &Contact,
    dir: &std::path::Path,
    mode: Mode,
    t: &Mutex<Times>,
) -> Result<(), String> {
    let since = |t: &Mutex<Times>| sim_now() - t.lock().unwrap().start;
    match mode {
        Mode::Before => {
            // What was left first (shown before the screen), then a look
            // for them, then the screen: the watcher, and everything
            // collected again.
            let got = mailbox::collect(link, me, them, dir, &mut messages, &mut |_, _| {}).await?;
            t.lock().unwrap().messages = Some(since(t));
            t.lock().unwrap().got.extend(texts(&got));
            if link.meet_now(me, them).await?.is_some() {
                return Err("sam was online".into());
            }
            let _watcher = Watcher::open(link, me, them).await?;
            let again =
                mailbox::collect(link, me, them, dir, &mut messages, &mut |_, _| {}).await?;
            t.lock().unwrap().got.extend(texts(&again));
            t.lock().unwrap().ready = Some(since(t));
        }
        Mode::After => {
            // As `chat_screen`: a look for them and the watcher at once,
            // then the screen; what was left comes on it.
            let (met, watcher) =
                tokio::join!(link.meet_now(me, them), Watcher::open(link, me, them));
            if met?.is_some() {
                return Err("sam was online".into());
            }
            let _watcher = watcher?;
            t.lock().unwrap().ready = Some(since(t));
            let options = mailbox::Options {
                recent: false,
                stop: Some(mailbox::Stop::new()),
            };
            let got =
                mailbox::collect_with(link, me, them, dir, &mut messages, &mut |_, _| {}, &options)
                    .await?;
            t.lock().unwrap().messages = Some(since(t));
            t.lock().unwrap().got.extend(texts(&got));
        }
    }
    Ok(())
}

/// `cloak receive --from sam`.
async fn receive(
    link: &Link,
    me: &Identity,
    them: &Contact,
    dir: &std::path::Path,
    mode: Mode,
    case: Case,
    t: &Mutex<Times>,
) -> Result<(), String> {
    let since = |t: &Mutex<Times>| sim_now() - t.lock().unwrap().start;
    let target = Target::File(dir.join("file.bin"));
    let (left, live, more) = match mode {
        Mode::Before => {
            // The watcher, everything collected, and only with nothing
            // there, a meeting.
            let _watcher = Watcher::open(link, me, them).await?;
            let got = mailbox::collect(link, me, them, dir, &mut messages, &mut |_, _| {}).await?;
            if !got.is_empty() {
                (got, None, false)
            } else {
                let (mut session, _) = link.meet(me, them).await?;
                let offer = read_offer(&mut session).await?;
                (got, Some((Box::new(session), offer)), false)
            }
        }
        Mode::After => {
            let got = link
                .wait_for(me, them, dir, &mut messages, &mut |_, _| {}, &mut || {})
                .await?;
            (got.left, got.live, got.more)
        }
    };
    t.lock().unwrap().got.extend(texts(&left));
    if let Some((mut session, offer)) = live {
        if case != Case::SendWait {
            t.lock().unwrap().ready = Some(since(t));
        }
        t.lock().unwrap().live = true;
        transfer::receive(&mut session, &offer, &target, &mut |_, _| {}).await?;
        session.close().await;
    }
    // As the command line: the rest of the mailbox, after the transfer.
    if more {
        let rest = mailbox::collect(link, me, them, dir, &mut messages, &mut |_, _| {}).await?;
        t.lock().unwrap().got.extend(texts(&rest));
    }
    Ok(())
}

/// `mailboxes_apart`: after `start`, alex's mailbox connections (not its
/// watches) open one at a time, at least 200 ms apart.
fn mailboxes_apart(conns: &[checks::Relayed], start: Duration) -> Result<(), String> {
    let mut opened: Vec<Duration> = conns
        .iter()
        .filter(|c| c.opened >= start)
        .filter(|c| c.path.contains("/box/") && !c.path.ends_with("?watch"))
        .map(|c| c.opened)
        .collect();
    opened.sort();
    for w in opened.windows(2) {
        if w[1] - w[0] < Duration::from_millis(200) {
            return Err(format!(
                "mailboxes_apart: two mailboxes opened {:?} apart at {:?}",
                w[1] - w[0],
                w[0]
            ));
        }
    }
    Ok(())
}
