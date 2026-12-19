//! Groups: one person starts a group of everyone; members post, sync and
//! collect; the founder removes a member (and sometimes adds them back);
//! days and weeks pass (new sender keys each week), with cut and held
//! links, relay restarts and machines crashing.
//!
//! Invariants, besides the privacy checks in `checks`:
//! - `no_duplicates`: no device is shown a post twice.
//! - `right_sender`: every post is shown as from the member who posted it.
//! - `groups_converge`: once faults heal, every member who was never
//!   removed has every post that another such member made after the
//!   group reached them (unless the relay lost it: a restart, expiry).
//! - `removed_cannot_read`: a removed member never reads a post made by
//!   a member who already knew of the removal (and wasn't re-added since).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::group::{self, Change, Groups};
use cloak_send::transfer::What;
use cloak_send::{Link, mailbox, sim};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::checks;
use crate::harness::{Net, Run, START, Via, homed, note, random_faults};
use crate::wire::sim_now;

const NAMES: &[&str] = &["fernando", "gabriela", "henrietta", "isabella", "jeremiah"];
const GROUP: &str = "sailing-club";

#[derive(Clone)]
struct Dev {
    host: String,
    dir: PathBuf,
    link: Link,
}

struct Post {
    text: String,
    from: usize,
    at: Duration,
    /// Whether the poster knew of the latest removal when it posted.
    knew_removal: bool,
}

#[derive(Default)]
struct Ledger {
    posts: Vec<Post>,
    /// Posts shown: (person, text, shown as from).
    shown: Vec<(usize, String, PublicKey)>,
    /// When each person first had the group.
    joined: BTreeMap<usize, Duration>,
    /// Who was removed, and when the founder did it; re-added later?
    removed: Option<(usize, Duration)>,
    readded: bool,
    /// Who has taken the removal.
    knows_removal: BTreeSet<usize>,
    in_flight: BTreeMap<usize, String>,
    unknown: BTreeSet<String>,
    crashed_collecting: BTreeSet<usize>,
    collecting: BTreeSet<usize>,
    active_done: BTreeSet<usize>,
    /// When each person sent the others their sender key (on joining, or
    /// taking a change of members).
    key_sent: BTreeMap<usize, Vec<Duration>>,
    done: BTreeSet<usize>,
    end_wall: u64,
}

#[derive(Clone)]
struct Ctx {
    seed: u64,
    devs: Arc<Vec<Dev>>,
    people: Arc<Vec<(String, PublicKey)>>,
    ledger: Arc<Mutex<Ledger>>,
    rng: Arc<Mutex<StdRng>>,
    warp: Arc<Mutex<Duration>>,
    active_end: Duration,
    obs: crate::harness::Shared,
}

impl Ctx {
    fn roll(&self, n: u32) -> u32 {
        self.rng.lock().unwrap().random_range(0..n)
    }

    fn wall(&self) -> u64 {
        turmoil::since_epoch()
            .unwrap_or(Duration::from_secs(START))
            .as_secs()
            + self.warp.lock().unwrap().as_secs()
    }
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "groups",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(300)),
            exits: 3,
            tick: Duration::from_millis(250),
        },
        Duration::from_secs(12 * 3600),
    );
    run.relay(cloak_send::relay::STORAGE_MAX);
    let n = run.rng.random_range(3..=NAMES.len());
    let mut people = Vec::new();
    let mut secrets = Vec::new();
    for name in &NAMES[..n] {
        let secret: [u8; 32] = run.rng.random();
        people.push((
            name.to_string(),
            *Identity::from_secret(secret, false).public(),
        ));
        secrets.push(secret);
    }
    let mut devs = Vec::new();
    for (p, (name, _)) in people.iter().enumerate() {
        let dir = run.home_dir(name);
        Identity::from_secret(secrets[p], false).save(&dir).unwrap();
        let mut contacts = Contacts::load(&dir).unwrap();
        for (q, (other, key)) in people.iter().enumerate().filter(|(q, _)| *q != p) {
            let _ = q;
            contacts.add(Contact {
                name: other.clone(),
                key: *key,
            });
        }
        contacts.save().unwrap();
        let via = if run.rng.random_bool(0.3) {
            Via::Tor
        } else {
            Via::Vpn
        };
        devs.push(Dev {
            host: name.clone(),
            link: run.link(name, via),
            dir,
        });
    }
    {
        let mut obs = run.obs.lock().unwrap();
        obs.markers
            .push(("the group's name".into(), GROUP.as_bytes().to_vec()));
        for (p, (name, key)) in people.iter().enumerate() {
            obs.markers
                .push((format!("{name}'s name"), name.as_bytes().to_vec()));
            obs.markers.push((format!("{name}'s key"), key.to_vec()));
            obs.secrets
                .push((format!("{name}'s secret"), secrets[p].to_vec()));
        }
    }
    let span = Duration::from_secs(9000);
    let longest = Duration::from_secs(600);
    let ctx = Ctx {
        seed,
        devs: Arc::new(devs.clone()),
        people: Arc::new(people.clone()),
        ledger: Arc::default(),
        rng: Arc::new(Mutex::new(StdRng::seed_from_u64(run.rng.random()))),
        warp: Arc::default(),
        active_end: span + longest + Duration::from_secs(120),
        obs: run.obs.clone(),
    };
    for (i, d) in devs.iter().enumerate() {
        let ctx = ctx.clone();
        let host = d.host.clone();
        run.sim.host(d.host.as_str(), move || {
            homed(&host, member(ctx.clone(), i))
        });
    }
    let mut warps: Vec<(Duration, Duration)> = (0..run.rng.random_range(0..4))
        .map(|_| {
            (
                Duration::from_secs(run.rng.random_range(7500..span.as_secs())),
                Duration::from_secs(run.rng.random_range(3600..60 * 3600)),
            )
        })
        .collect();
    warps.sort();
    let hosts: Vec<String> = devs.iter().map(|d| d.host.clone()).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    // The founder isn't crashed (it holds the plan for membership).
    let faults = random_faults(&mut run, span, longest, &hosts, &hosts[1..], true);

    let (c2, count) = (ctx.clone(), devs.len());
    run.sim.client("director", async move {
        let started = tokio::time::Instant::now();
        for (at, by) in warps {
            tokio::time::sleep_until(started + at).await;
            note(&c2.obs, format!("warp {by:?}"));
            *c2.warp.lock().unwrap() += by;
            sim::warp(by);
        }
        let deadline = started + c2.active_end + Duration::from_secs(4 * 3600);
        while c2.ledger.lock().unwrap().done.len() < count {
            if tokio::time::Instant::now() > deadline {
                let done = c2.ledger.lock().unwrap().done.clone();
                return Err(format!("liveness: only {done:?} finished").into());
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        c2.ledger.lock().unwrap().end_wall = c2.wall();
        Ok(())
    });
    run.run(faults)?;

    // The group's ID, now known: it mustn't reach the relay either.
    if let Some(g) = Groups::load(&devs[0].dir)
        .ok()
        .and_then(|g| g.get(GROUP).cloned())
    {
        run.obs
            .lock()
            .unwrap()
            .markers
            .push(("the group's ID".into(), g.id.into_bytes()));
    }
    let conns = checks::relayed(&run);
    check_ledger(&run, &ctx)?;
    checks::all(&run, &conns)?;
    Ok(run.digest())
}

async fn member(ctx: Ctx, i: usize) -> turmoil::Result {
    let d = ctx.devs[i].clone();
    {
        let mut l = ctx.ledger.lock().unwrap();
        if let Some(t) = l.in_flight.remove(&i) {
            l.unknown.insert(t);
        }
        if l.collecting.remove(&i) {
            l.crashed_collecting.insert(i);
        }
    }
    let me = Identity::load_or_create(&d.dir)?;
    let contacts: Vec<Contact> = Contacts::load(&d.dir)?.list;
    // Prekeys first, so the group's keys travel forward secret.
    for c in &contacts {
        let _ = mailbox::publish_prekeys(&d.link, &me, c, &d.dir).await;
    }
    if i == 0 && Groups::load(&d.dir)?.get(GROUP).is_none() {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let r = group::create(&d.link, &d.dir, &me, GROUP, &contacts).await;
        note(&ctx.obs, format!("created: {:?}", r.as_ref().err()));
        let mut l = ctx.ledger.lock().unwrap();
        l.joined.insert(0, sim_now());
        l.key_sent.entry(0).or_default().push(sim_now());
    }
    while sim_now() < ctx.active_end {
        tokio::time::sleep(Duration::from_secs(ctx.roll(240) as u64 + 5)).await;
        if sim_now() >= ctx.active_end {
            break;
        }
        match ctx.roll(12) {
            0..=4 => post(&ctx, i, &d).await,
            5..=6 => sync(&ctx, i, &d, &me).await,
            7..=10 => collect(&ctx, i, &d, &me).await,
            _ if i == 0 => change(&ctx, &d, &me).await,
            _ => {}
        }
    }
    ctx.ledger.lock().unwrap().active_done.insert(i);
    for _ in 0..360 {
        if ctx.ledger.lock().unwrap().active_done.len() == ctx.devs.len() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    for _ in 0..2 {
        sync(&ctx, i, &d, &me).await;
        collect(&ctx, i, &d, &me).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    ctx.ledger.lock().unwrap().done.insert(i);
    std::future::pending::<()>().await;
    Ok(())
}

async fn post(ctx: &Ctx, i: usize, d: &Dev) {
    let Some(g) = Groups::load(&d.dir)
        .ok()
        .and_then(|g| g.get(GROUP).cloned())
    else {
        return;
    };
    let n = ctx.ledger.lock().unwrap().posts.len();
    let text = format!(
        "POST-{}-{}-{n}: {}",
        ctx.seed,
        d.host,
        "y".repeat(ctx.roll(2000) as usize)
    );
    ctx.obs
        .lock()
        .unwrap()
        .markers
        .push((format!("post {n}"), text.as_bytes().to_vec()));
    let knew_removal = {
        let mut l = ctx.ledger.lock().unwrap();
        l.in_flight.insert(i, text.clone());
        l.knows_removal.contains(&i) && !l.readded
    };
    let r = group::post(&d.link, &d.dir, &g, What::Message, "", text.as_bytes()).await;
    note(
        &ctx.obs,
        format!("{} posts {n}: {:?}", d.host, r.as_ref().err()),
    );
    let mut l = ctx.ledger.lock().unwrap();
    l.in_flight.remove(&i);
    if r.is_ok() {
        l.posts.push(Post {
            text,
            from: i,
            at: sim_now(),
            knew_removal,
        });
    }
}

async fn sync(ctx: &Ctx, i: usize, d: &Dev, me: &Identity) {
    let r = group::sync(&d.link, &d.dir, me).await;
    note(&ctx.obs, format!("{} syncs: {r:?}", d.host));
    let mut l = ctx.ledger.lock().unwrap();
    for c in r.unwrap_or_default() {
        match c {
            Change::Joined(..) => {
                l.joined.entry(i).or_insert(sim_now());
                l.key_sent.entry(i).or_default().push(sim_now());
            }
            Change::Members(_) | Change::Removed(_) if l.removed.is_some() => {
                l.knows_removal.insert(i);
                l.key_sent.entry(i).or_default().push(sim_now());
            }
            _ => {}
        }
    }
}

async fn collect(ctx: &Ctx, i: usize, d: &Dev, me: &Identity) {
    ctx.ledger.lock().unwrap().collecting.insert(i);
    let r = group::collect(&d.link, &d.dir, me, None, false).await;
    let what: Result<Vec<String>, &String> = r.as_ref().map(|v| {
        v.iter()
            .map(|p| {
                let text = String::from_utf8_lossy(&p.content);
                match text.split_once(':') {
                    Some((head, _)) if text.starts_with("POST-") => head.to_string(),
                    _ => format!("{:?}", p.header.offer.what),
                }
            })
            .collect()
    });
    note(&ctx.obs, format!("{} collects: {what:?}", d.host));
    let mut l = ctx.ledger.lock().unwrap();
    l.collecting.remove(&i);
    for p in r.unwrap_or_default() {
        if p.header.offer.what == What::Message {
            l.shown.push((
                i,
                String::from_utf8_lossy(&p.content).into_owned(),
                p.from_key,
            ));
        }
    }
}

/// The founder removes the last person, or adds them back.
async fn change(ctx: &Ctx, d: &Dev, me: &Identity) {
    let last = ctx.people.len() - 1;
    let (removed, readded) = {
        let l = ctx.ledger.lock().unwrap();
        (l.removed, l.readded)
    };
    match (removed, readded) {
        (None, _) => {
            let key = ctx.people[last].1;
            let r = group::change(&d.link, &d.dir, me, GROUP, &[], &[key]).await;
            note(&ctx.obs, format!("removes {last}: {:?}", r.as_ref().err()));
            let mut l = ctx.ledger.lock().unwrap();
            // Taken as done even when telling everyone failed: the founder
            // is on the new epoch from now on.
            if Groups::load(&d.dir)
                .ok()
                .and_then(|g| {
                    g.get(GROUP)
                        .map(|g| g.members().iter().all(|m| m.key != key))
                })
                .unwrap_or(false)
            {
                l.removed = Some((last, sim_now()));
                l.knows_removal.insert(0);
                l.key_sent.entry(0).or_default().push(sim_now());
            }
        }
        (Some(_), false) if ctx.roll(3) == 0 => {
            let c = Contact {
                name: ctx.people[last].0.clone(),
                key: ctx.people[last].1,
            };
            let r = group::change(&d.link, &d.dir, me, GROUP, std::slice::from_ref(&c), &[]).await;
            note(
                &ctx.obs,
                format!("adds {last} back: {:?}", r.as_ref().err()),
            );
            // Done here (and maybe told to some) even when telling everyone
            // failed.
            if Groups::load(&d.dir)
                .ok()
                .and_then(|g| {
                    g.get(GROUP)
                        .map(|g| g.members().iter().any(|m| m.key == c.key))
                })
                .unwrap_or(false)
            {
                ctx.ledger.lock().unwrap().readded = true;
            }
        }
        _ => {}
    }
}

fn check_ledger(run: &Run, ctx: &Ctx) -> Result<(), String> {
    let l = ctx.ledger.lock().unwrap();
    let starts = run.obs.lock().unwrap().relay_starts.clone();
    let mut seen = BTreeSet::new();
    for (who, text, from) in &l.shown {
        if !seen.insert((who, text)) {
            return Err(format!(
                "no_duplicates: {} was shown {text:.40}… twice",
                ctx.people[*who].0
            ));
        }
        let Some(p) = l.posts.iter().find(|p| &p.text == text) else {
            if l.unknown.contains(text) {
                continue;
            }
            return Err(format!("right_sender: a post nobody made: {text:.40}"));
        };
        if &ctx.people[p.from].1 != from {
            return Err(format!(
                "right_sender: {text:.40}… shown as from someone else"
            ));
        }
        if let Some((gone, _)) = l.removed
            && gone == *who
            && p.knew_removal
            && p.from != gone
        {
            return Err(format!(
                "removed_cannot_read: {} (removed) read {text:.40}…, posted after {} knew",
                ctx.people[gone].0, ctx.people[p.from].0
            ));
        }
    }
    // Convergence among those never removed.
    let stable: Vec<usize> = (0..ctx.people.len())
        .filter(|p| l.removed.is_none_or(|(r, _)| r != *p))
        .collect();
    let lossy =
        |at: Duration| starts.iter().any(|&t| t > at) || l.end_wall > START + 7 * 86_400 - 86_400;
    // Known gap (see the crate docs): a sender key is sent once, in a
    // one-to-one item; if the relay loses that (a restart), the member's
    // posts can't be read until its next new key, and aren't reported
    // missing.
    let key_lost = |from: usize, at: Duration| {
        let sent = l
            .key_sent
            .get(&from)
            .and_then(|v| v.iter().rev().find(|&&t| t <= at).copied())
            .unwrap_or_default();
        starts.iter().any(|&t| t > sent && t <= at)
    };
    for p in l.posts.iter().filter(|p| stable.contains(&p.from)) {
        for &who in stable.iter().filter(|&&w| w != p.from) {
            let had_group = l.joined.get(&who).is_some_and(|&t| t < p.at);
            if !had_group
                || lossy(p.at)
                || key_lost(p.from, p.at)
                || l.crashed_collecting.contains(&who)
            {
                continue;
            }
            if !seen.contains(&(&who, &p.text)) {
                return Err(format!(
                    "groups_converge: {} never got {:.40}… from {}",
                    ctx.people[who].0, p.text, ctx.people[p.from].0
                ));
            }
        }
    }
    Ok(())
}
