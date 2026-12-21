//! Watching mailboxes across midnight: one person watches several
//! contacts' mailboxes at once (as `cloak receive --watch` does) from
//! 22:00 to past 02:00 UTC, collecting when told something arrived, while
//! the contacts leave items at random times.
//!
//! Invariants, besides the privacy checks in `checks`:
//! - `rollover_spread`: the watches move to the next day's mailboxes at
//!   times of their own, not in one burst the relay could link (opening
//!   and closing alike).
//! - `fetch_after_delay`: after the relay says something arrived, the
//!   watcher waits its random delay (3 to 60 seconds) before collecting:
//!   never sooner, never much later.
//! - `delivered`: with no faults, everything left is collected.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::mailbox::{self, Choice, Content, EPOCH, Watcher};
use cloak_send::sim;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::checks;
use crate::harness::{Net, Run, START, Via, homed, note};
use crate::wire::sim_now;

const NAMES: &[&str] = &["kassandra", "leopoldine", "maximilian", "nathaniel"];

#[derive(Default)]
struct Ledger {
    sent: Vec<String>,
    got: Vec<String>,
    /// When a watcher said to collect, by contact.
    triggers: Vec<(usize, Duration)>,
    /// When a watcher was listening again after collecting, by contact:
    /// a notice that came while it collected is read only then.
    listening: Vec<(usize, Duration)>,
    senders_done: usize,
    done: bool,
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "watchers",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(300)),
            exits: 3,
            tick: Duration::from_millis(250),
        },
        Duration::from_secs(8 * 3600),
    );
    run.relay(cloak_send::relay::STORAGE_MAX);
    let mut ids = Vec::new();
    for _ in NAMES {
        let secret: [u8; 32] = run.rng.random();
        ids.push(Identity::from_secret(secret, false));
    }
    let people: Vec<(String, PublicKey)> = NAMES
        .iter()
        .zip(&ids)
        .map(|(n, id)| (n.to_string(), *id.public()))
        .collect();
    let mut dirs = Vec::new();
    for (p, id) in ids.iter().enumerate() {
        let dir = run.home_dir(NAMES[p]);
        id.save(&dir).unwrap();
        let mut contacts = Contacts::load(&dir).unwrap();
        // The first watches the others; the others know only the first.
        for (q, (name, key)) in people.iter().enumerate() {
            if q != p && (p == 0 || q == 0) {
                contacts.add(Contact {
                    name: name.clone(),
                    key: *key,
                });
            }
        }
        contacts.save().unwrap();
        dirs.push(dir);
    }
    {
        let mut obs = run.obs.lock().unwrap();
        for (name, key) in &people {
            obs.markers
                .push((format!("{name}'s name"), name.as_bytes().to_vec()));
            obs.markers.push((format!("{name}'s key"), key.to_vec()));
        }
    }
    let ledger: Arc<Mutex<Ledger>> = Arc::default();
    let rng = Arc::new(Mutex::new(StdRng::seed_from_u64(run.rng.random())));
    let end = Duration::from_secs(4 * 3600 + 1800);

    // The contacts: leave items now and then until 02:30.
    for p in 1..NAMES.len() {
        let (dir, link, ledger, rng, obs) = (
            dirs[p].clone(),
            run.link(NAMES[p], Via::Vpn),
            ledger.clone(),
            rng.clone(),
            run.obs.clone(),
        );
        let to = Contact {
            name: NAMES[0].into(),
            key: people[0].1,
        };
        run.sim.client(
            NAMES[p],
            homed(NAMES[p], async move {
                let me = Identity::load_or_create(&dir)?;
                let mut n = 0;
                while sim_now() < end {
                    let pause = rng.lock().unwrap().random_range(60..1800);
                    tokio::time::sleep(Duration::from_secs(pause)).await;
                    let text = format!("NOTE-{seed}-{p}-{n} for the watcher");
                    obs.lock()
                        .unwrap()
                        .markers
                        .push((text.clone(), text.clone().into_bytes()));
                    n += 1;
                    let r =
                        mailbox::leave(&link, &me, &to, Content::Message(&text), &mut |_, _| {})
                            .await;
                    note(&obs, format!("{p} leaves {n}: {:?}", r.as_ref().err()));
                    if r.is_ok() {
                        ledger.lock().unwrap().sent.push(text);
                    }
                }
                ledger.lock().unwrap().senders_done += 1;
                Ok(())
            }),
        );
    }

    // The watcher: one watch per contact, collecting when told.
    let (dir, link, l2, obs) = (
        dirs[0].clone(),
        run.link(NAMES[0], Via::Vpn),
        ledger.clone(),
        run.obs.clone(),
    );
    let contacts: Vec<Contact> = (1..NAMES.len())
        .map(|q| Contact {
            name: NAMES[q].into(),
            key: people[q].1,
        })
        .collect();
    let senders = NAMES.len() - 1;
    run.sim.client(
        NAMES[0],
        homed(NAMES[0], async move {
            let me = Identity::load_or_create(&dir)?;
            // One collect at a time on this machine.
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            for c in &contacts {
                let _ = mailbox::publish_prekeys(&link, &me, c, &dir).await;
            }
            let mut tasks = Vec::new();
            for (k, c) in contacts.iter().cloned().enumerate() {
                let (link, me, dir, l2, lock, obs) = (
                    link.clone(),
                    me.clone(),
                    dir.clone(),
                    l2.clone(),
                    lock.clone(),
                    obs.clone(),
                );
                tasks.push(tokio::task::spawn_local(async move {
                    let mut watcher: Option<Watcher> = None;
                    loop {
                        if l2.lock().unwrap().done {
                            return;
                        }
                        if watcher.as_ref().is_none_or(|w| !w.is_open()) {
                            watcher = Watcher::open(&link, &me, &c).await.ok();
                            if watcher.is_none() {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                continue;
                            }
                        }
                        let w = watcher.as_mut().unwrap();
                        if !w
                            .changed(
                                Duration::from_secs(3 * 3600),
                                cloak_send::mailbox::Pace::Background,
                            )
                            .await
                        {
                            continue;
                        }
                        l2.lock().unwrap().triggers.push((k + 1, sim_now()));
                        let _g = lock.lock().await;
                        let got = mailbox::collect(
                            &link,
                            &me,
                            &c,
                            &dir,
                            &mut |_| Ok(Choice::Memory(1 << 20)),
                            &mut |_, _| {},
                        )
                        .await;
                        note(
                            &obs,
                            format!(
                                "watcher collects from {k}: {:?}",
                                got.as_ref().map(|g| g.len())
                            ),
                        );
                        let mut l = l2.lock().unwrap();
                        for item in got.unwrap_or_default() {
                            let text =
                                String::from_utf8_lossy(item.data.as_deref().unwrap_or_default());
                            l.got.push(text.into_owned());
                        }
                        l.listening.push((k + 1, sim_now()));
                    }
                }));
            }
            // Until the contacts are done, then a last look.
            while l2.lock().unwrap().senders_done < senders {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            tokio::time::sleep(Duration::from_secs(120)).await;
            {
                let _g = lock.lock().await;
                for c in &contacts {
                    let got = mailbox::collect(
                        &link,
                        &me,
                        c,
                        &dir,
                        &mut |_| Ok(Choice::Memory(1 << 20)),
                        &mut |_, _| {},
                    )
                    .await;
                    for item in got.unwrap_or_default() {
                        let text =
                            String::from_utf8_lossy(item.data.as_deref().unwrap_or_default());
                        l2.lock().unwrap().got.push(text.into_owned());
                    }
                }
            }
            l2.lock().unwrap().done = true;
            for t in tasks {
                t.abort();
            }
            Ok(())
        }),
    );
    run.run(vec![])?;

    let conns = checks::relayed(&run);
    let l = ledger.lock().unwrap();
    // delivered: everything, once.
    let mut got = l.got.clone();
    got.sort();
    let mut sent = l.sent.clone();
    sent.sort();
    if got != sent {
        return Err(format!(
            "delivered: sent {} items, collected {} ({} distinct)",
            sent.len(),
            got.len(),
            got.iter().collect::<std::collections::BTreeSet<_>>().len()
        ));
    }
    // The watcher's view of each contact's mailboxes, by name.
    let me = &ids[0];
    let mut whose: BTreeMap<String, usize> = BTreeMap::new();
    let first_day = START / EPOCH;
    for (q, (_, key)) in people.iter().enumerate().skip(1) {
        for day in first_day..first_day + 2 {
            whose.insert(sim::pair_names(me, key, day)[1].clone(), q);
        }
    }
    let watches: Vec<(&checks::Relayed, usize)> = conns
        .iter()
        .filter(|c| c.path.ends_with("?watch"))
        .filter_map(|c| {
            let id = c.path.trim_end_matches("?watch").rsplit('/').next()?;
            Some((c, *whose.get(id)?))
        })
        .collect();

    // rollover_spread: next-day watches open, and last-day ones close, at
    // different times (more than a second apart, at least two of them).
    let midnight = Duration::from_secs((first_day + 1) * EPOCH - START);
    let window = |t: Duration| {
        t + Duration::from_secs(3 * 3600) > midnight && t < midnight + Duration::from_secs(3 * 3600)
    };
    let opens: Vec<Duration> = watches
        .iter()
        .map(|(c, _)| c.opened)
        .filter(|&t| window(t) && t > Duration::from_secs(60))
        .collect();
    let closes: Vec<Duration> = watches
        .iter()
        .filter_map(|(c, _)| c.closed)
        .filter(|&t| window(t))
        .collect();
    for (what, times) in [("open", &opens), ("close", &closes)] {
        if times.len() >= 2 {
            let lo = times.iter().min().unwrap();
            let hi = times.iter().max().unwrap();
            if *hi - *lo < Duration::from_secs(1) {
                return Err(format!(
                    "rollover_spread: {} watches {what} within a second at {lo:?}",
                    times.len()
                ));
            }
        }
    }

    // fetch_after_delay: the first collect after each notice comes 3 to
    // 60 seconds after it (give or take the network), unless it's a new
    // day's look (a watch just ended). A notice that came while the
    // watcher was collecting is read when it's listening again: timed
    // from then.
    let fetch_max = mailbox::FETCH_DELAY + Duration::from_secs(3);
    let mut timed = 0;
    for (c, q) in &watches {
        for m in c
            .outbound
            .iter()
            .filter(|m| m.opcode == 1 && m.data == br#"{"new":true}"#)
        {
            let Some(&(_, t)) = l.triggers.iter().find(|(k, t)| k == q && *t >= m.at) else {
                continue;
            };
            let rollover = watches.iter().any(|(w, k)| {
                k == q
                    && w.closed.is_some_and(|x| {
                        x <= t + Duration::from_secs(1) && x + Duration::from_secs(1) >= t
                    })
            });
            if rollover {
                continue;
            }
            // Listening again since: the end of the last collect before
            // this trigger, if the notice came during it.
            let heard = l
                .listening
                .iter()
                .filter(|(k, at)| k == q && *at >= m.at && *at <= t)
                .map(|&(_, at)| at)
                .min()
                .unwrap_or(m.at);
            let wait = t - heard;
            timed += 1;
            if wait < Duration::from_millis(2500) || wait > fetch_max {
                return Err(format!(
                    "fetch_after_delay: {} collected {wait:?} after a notice at {:?}",
                    NAMES[0], m.at
                ));
            }
        }
    }
    // Not vacuous: every contact's watch moved to the next day, and
    // notices were timed.
    if opens.len() < senders || closes.len() < senders || timed == 0 {
        return Err(format!(
            "the run checked too little: {} watches opened and {} closed around midnight, \
             {timed} notices timed",
            opens.len(),
            closes.len()
        ));
    }
    drop(l);
    checks::all(&run, &conns)?;
    Ok(run.digest())
}
