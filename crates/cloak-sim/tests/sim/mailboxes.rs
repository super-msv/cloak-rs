//! Contacts and mailboxes over simulated days: people leave messages for
//! each other and collect them, set disappearing-message timers, link a
//! second device, back up and restore; meanwhile links are cut and held,
//! the relay restarts (losing what it held) or runs short of room,
//! machines crash and start again from their files, and the clock jumps
//! ahead by hours or days (as after a laptop's sleep), across mailbox
//! days and prekey weeks.
//!
//! Invariants, besides the privacy checks in `checks`:
//! - `no_duplicates`: no device is shown an item twice.
//! - `right_sender`: every item collected from a contact is one that
//!   contact sent, to this person.
//! - `delivered_or_reported`: an item accepted for delivery reaches every
//!   one of the recipient's original devices, unless something could
//!   lose it (a relay restart, eviction, expiry, a restore); and items
//!   lost between two that arrived are reported missing (no more than
//!   could have been lost).
//! - `no_silent_long_term_fallback`: an item is forward secret unless
//!   the sender says why not, and never for lack of prekeys once the
//!   sender has used the recipient's (within their weekly prekey's life).
//! - `verified_through_prekeys`: an item sent through prekeys is read as
//!   forward secret and from a verified sender.
//! - `timers_agree`: a timer change reaches the other side as set.
//! - `identifiers_unique`: the names of mailboxes, prekey boxes and
//!   channels never collide across pairs, directions and days, and the
//!   relay sees no other names.
//! - `secrets_stay_home`: no identity secret is written in the clear.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::mailbox::{self, Choice, Content};
use cloak_send::prekey::Why;
use cloak_send::transfer::What;
use cloak_send::{Link, sim};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::checks;
use crate::harness::{Fault, Net, Run, START, Via, homed, note, random_faults};
use crate::wire::sim_now;

const NAMES: &[&str] = &[
    "annabelle",
    "benedikt",
    "catherine",
    "dominika",
    "evangeline",
];

/// A machine: whose, where its files are, how it connects.
#[derive(Clone)]
struct Dev {
    host: String,
    person: usize,
    dir: PathBuf,
    link: Link,
    /// Its person's first device (the one checked for completeness).
    primary: bool,
}

struct Sent {
    text: String,
    from_dev: String,
    /// The sending device and its restores: one numbering.
    stream: String,
    from: usize,
    to: usize,
    wall: u64,
    at: Duration,
    accepted: bool,
    fs: bool,
    why: Option<Why>,
}

struct Got {
    dev: String,
    from: usize,
    text: String,
    fs: bool,
    verified: bool,
    at: Duration,
}

#[derive(Default)]
struct Ledger {
    sent: Vec<Sent>,
    got: Vec<Got>,
    /// Reported missing, by device and sender.
    missing: BTreeMap<(String, usize), u64>,
    /// A leave under way, by device: if the device crashes meanwhile, the
    /// item may or may not have gone.
    in_flight: BTreeMap<String, String>,
    unknown: BTreeSet<String>,
    /// Devices that crashed while collecting.
    cut_collecting: BTreeMap<String, u32>,
    collecting: BTreeSet<String>,
    /// Timers set: (from, to, secs, wall).
    timers: Vec<(usize, usize, u64)>,

    /// When a device was restored from a backup (wall time; 0: not yet).
    restored: BTreeMap<String, u64>,
    /// ...and in simulated time.
    restored_at: BTreeMap<String, Duration>,
    /// How many times each device was restored: each time, it numbers
    /// what it sends afresh, as a new sender stream.
    generation: BTreeMap<String, u32>,
    /// Devices done with their active phase, and done altogether.
    active_done: BTreeSet<String>,
    done: BTreeSet<String>,
    /// The wall clock when the run ended.
    end_wall: u64,
    /// When a device first collected from (so left prekeys for) a contact.
    published: BTreeMap<(String, usize), Duration>,
}

/// What every device's software shares.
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
    /// Where backups go (outside the device folders), by device.
    backups: PathBuf,
    /// The code the first person's first device opens for their second.
    code: Arc<Mutex<Option<String>>>,
}

impl Ctx {
    /// The wall clock cloak-send sees (Unix seconds).
    fn wall(&self) -> u64 {
        turmoil::since_epoch()
            .unwrap_or(Duration::from_secs(START))
            .as_secs()
            + self.warp.lock().unwrap().as_secs()
    }

    fn roll(&self, n: u32) -> u32 {
        self.rng.lock().unwrap().random_range(0..n)
    }
}

fn contact(ctx: &Ctx, person: usize) -> Contact {
    Contact {
        name: ctx.people[person].0.clone(),
        key: ctx.people[person].1,
    }
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "mailboxes",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(300)),
            exits: 3,
            tick: Duration::from_millis(1000),
        },
        Duration::from_secs(12 * 3600),
    );
    // Sometimes the relay is short of room, and drops the oldest items.
    let tight = run.rng.random_bool(0.25);
    let storage = if tight {
        run.rng.random_range(200_000..600_000)
    } else {
        cloak_send::relay::STORAGE_MAX
    };
    run.relay(storage);

    // People, paired with each other (their identities from the seed).
    let n = run.rng.random_range(3..=NAMES.len());
    let mut people = Vec::new();
    let mut secrets = Vec::new();
    for name in &NAMES[..n] {
        let secret: [u8; 32] = run.rng.random();
        let id = Identity::from_secret(secret, false);
        people.push((name.to_string(), *id.public()));
        secrets.push(secret);
    }
    let mut devs = Vec::new();
    for (p, (name, _)) in people.iter().enumerate() {
        let via = if run.rng.random_bool(0.2) {
            Via::Direct
        } else if run.rng.random_bool(0.3) {
            Via::Tor
        } else {
            Via::Vpn
        };
        let dir = run.home_dir(name);
        let me = Identity::from_secret(secrets[p], false);
        me.save(&dir).unwrap();
        let mut contacts = Contacts::load(&dir).unwrap();
        for (q, (other, key)) in people.iter().enumerate() {
            if q != p {
                contacts.add(Contact {
                    name: other.clone(),
                    key: *key,
                });
            }
        }
        contacts.save().unwrap();
        devs.push(Dev {
            host: name.clone(),
            person: p,
            dir,
            link: run.link(name, via),
            primary: true,
        });
    }
    // Sometimes the first person links a second device.
    let linked = run.rng.random_bool(0.4);
    if linked {
        let host = format!("{}-second", people[0].0);
        let dir = run.home_dir(&host);
        devs.push(Dev {
            link: run.link(&host, Via::Vpn),
            host,
            person: 0,
            dir,
            primary: false,
        });
    }
    {
        let mut obs = run.obs.lock().unwrap();
        for (p, (name, key)) in people.iter().enumerate() {
            obs.markers
                .push((format!("{name}'s name"), name.as_bytes().to_vec()));
            obs.markers.push((format!("{name}'s key"), key.to_vec()));
            obs.markers
                .push((format!("{name}'s key in hex"), hex(key).into_bytes()));
            obs.secrets
                .push((format!("{name}'s secret"), secrets[p].to_vec()));
            obs.secrets.push((
                format!("{name}'s secret in hex"),
                hex(&secrets[p]).into_bytes(),
            ));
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
        backups: run.home_dir("backups"),
        code: Arc::default(),
    };
    for (i, d) in devs.iter().enumerate() {
        let ctx = ctx.clone();
        let host = d.host.clone();
        run.sim.host(d.host.as_str(), move || {
            homed(&host, device(ctx.clone(), i))
        });
    }

    // Days pass: the clock jumps ahead now and then, after the first
    // midnight (two hours in).
    let mut warps: Vec<(Duration, Duration)> = (0..run.rng.random_range(0..5))
        .map(|_| {
            let at = Duration::from_secs(run.rng.random_range(7500..span.as_secs()));
            let by = Duration::from_secs(run.rng.random_range(3600..40 * 3600));
            (at, by)
        })
        .collect();
    warps.sort();
    let dev_hosts: Vec<String> = devs.iter().map(|d| d.host.clone()).collect();
    let crashable: Vec<&str> = dev_hosts.iter().map(String::as_str).collect();
    let mut faults = random_faults(&mut run, span, longest, &crashable, &crashable, true);
    // A restore, now and then: the device is stopped, its folder replaced
    // by its last backup, and started again.
    let restore = run.rng.random_bool(0.3);
    if restore {
        let at = Duration::from_secs(run.rng.random_range(5000..span.as_secs()));
        let host = devs[0].host.clone();
        faults.push((at, Fault::Crash(host.clone())));
        faults.push((at + Duration::from_secs(1), Fault::Bounce(host.clone())));
        ctx.ledger.lock().unwrap().restored.insert(host, 0);
    }

    // The director: moves the clock, and ends the run once every device
    // is done.
    let (c2, devs_n) = (ctx.clone(), devs.len());
    run.sim.client("director", async move {
        let started = tokio::time::Instant::now();
        for (at, by) in warps {
            tokio::time::sleep_until(started + at).await;
            note(&c2.obs, format!("warp {by:?}"));
            *c2.warp.lock().unwrap() += by;
            sim::warp(by);
        }
        let deadline = started + c2.active_end + Duration::from_secs(4 * 3600);
        while c2.ledger.lock().unwrap().done.len() < devs_n {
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

    let conns = checks::relayed(&run);
    if std::env::var("SIM_DEBUG").is_ok() {
        for c in &conns {
            let cmds: Vec<String> = c
                .inbound
                .iter()
                .filter(|m| m.opcode == 1)
                .map(|m| format!("{:?} {}", m.at, String::from_utf8_lossy(&m.data)))
                .collect();
            let replies: Vec<String> = c
                .outbound
                .iter()
                .filter(|m| m.opcode == 1)
                .map(|m| format!("{:?} {:.120}", m.at, String::from_utf8_lossy(&m.data)))
                .collect();
            eprintln!(
                "CONN {} {:?}-{:?}\n  > {}\n  < {}",
                c.path,
                c.opened,
                c.closed,
                cmds.join("\n  > "),
                replies.join("\n  < ")
            );
        }
    }
    check_ledger(&run, &ctx, tight)?;
    identifiers(&run, &ctx, &conns, &secrets)?;
    checks::all(&run, &conns)?;
    secrets_stay_home(&run, &secrets)?;
    Ok(run.digest())
}

/// One device's software, from its files: on its own for a while (leaving,
/// collecting, setting timers, backing up), then, once everyone is, it
/// collects everything.
async fn device(ctx: Ctx, i: usize) -> turmoil::Result {
    let d = ctx.devs[i].clone();
    {
        let mut l = ctx.ledger.lock().unwrap();
        if let Some(text) = l.in_flight.remove(&d.host) {
            l.unknown.insert(text);
        }
        if l.collecting.remove(&d.host) {
            *l.cut_collecting.entry(d.host.clone()).or_default() += 1;
        }
        // A restore: the folder goes back to its last backup.
        if let Some(t) = l.restored.get_mut(&d.host)
            && *t == 0
            && ctx.backups.join(&d.host).exists()
        {
            *t = ctx.wall();
            l.restored_at.insert(d.host.clone(), sim_now());
            // It numbers what it sends afresh.
            *l.generation.entry(d.host.clone()).or_default() += 1;
            let file = std::fs::read(ctx.backups.join(&d.host))?;
            cloak_send::backup::restore(&d.dir, "pass phrase", &mut &file[..], true)?;
            note(&ctx.obs, format!("{} restored", d.host));
        }
    }
    if !d.primary && !d.dir.join("identity.json").exists() {
        link_second_device(&ctx, i).await?;
    }
    if d.primary && d.person == 0 && ctx.devs.iter().any(|x| !x.primary) {
        // The first device opens the code for the second.
        give_second_device(&ctx, i).await;
    }
    let me = Identity::load_or_create(&d.dir)?;
    let contacts = Contacts::load(&d.dir)?.list;
    let me_n = d.person;
    let others: Vec<usize> = contacts
        .iter()
        .filter_map(|c| ctx.people.iter().position(|p| p.1 == c.key))
        .filter(|&q| q != me_n)
        .collect();

    while sim_now() < ctx.active_end {
        let pause = Duration::from_secs(ctx.roll(240) as u64 + 5);
        tokio::time::sleep(pause).await;
        if sim_now() >= ctx.active_end {
            break;
        }
        let them = others[ctx.roll(others.len() as u32) as usize];
        match ctx.roll(20) {
            0..=8 => leave(&ctx, &d, &me, them).await,
            9..=16 => collect(&ctx, &d, &me, them).await,
            // (Not from a second device: the first doesn't collect from
            // its own identity here, so wouldn't hear of it.)
            17 if d.primary => set_timer(&ctx, &d, &me, them).await,
            // A backup, kept for a restore later: now and then (age's
            // passphrase encryption is slow on purpose).
            18 if i == 0 && ctx.roll(4) == 0 => {
                let mut out = Vec::new();
                if cloak_send::backup::write(&d.dir, "pass phrase", &mut out).is_ok() {
                    std::fs::write(ctx.backups.join(&d.host), out)?;
                }
            }
            _ => {
                let _ = mailbox::publish_prekeys(&d.link, &me, &contact(&ctx, them), &d.dir).await;
            }
        }
    }
    ctx.ledger
        .lock()
        .unwrap()
        .active_done
        .insert(d.host.clone());
    // Everyone done sending (or a while passed): collect everything.
    for _ in 0..360 {
        if ctx.ledger.lock().unwrap().active_done.len() == ctx.devs.len() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    for _ in 0..2 {
        for &them in &others {
            collect(&ctx, &d, &me, them).await;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    ctx.ledger.lock().unwrap().done.insert(d.host.clone());
    std::future::pending::<()>().await;
    Ok(())
}

async fn leave(ctx: &Ctx, d: &Dev, me: &Identity, them: usize) {
    let n = ctx.ledger.lock().unwrap().sent.len();
    let filler = "z".repeat(ctx.roll(3000) as usize);
    let text = format!(
        "MSG-{}-{}-{}-{n}: {filler}",
        ctx.seed, d.host, ctx.people[them].0
    );
    ctx.obs
        .lock()
        .unwrap()
        .markers
        .push((format!("message {n}"), text.as_bytes().to_vec()));
    ctx.ledger
        .lock()
        .unwrap()
        .in_flight
        .insert(d.host.clone(), text.clone());
    let (wall, started) = (ctx.wall(), sim_now());
    let to = contact(ctx, them);
    let r = mailbox::leave_checked(
        &d.link,
        me,
        &to,
        Content::Message(&text),
        None,
        false,
        &mut |_, _| {},
    )
    .await;
    note(
        &ctx.obs,
        format!(
            "{} leaves {n} for {}: {:?}",
            d.host,
            to.name,
            r.as_ref().err()
        ),
    );
    let mut l = ctx.ledger.lock().unwrap();
    l.in_flight.remove(&d.host);
    let stream = format!(
        "{}#{}",
        d.host,
        l.generation.get(&d.host).copied().unwrap_or(0)
    );
    l.sent.push(Sent {
        text,
        stream,
        from_dev: d.host.clone(),
        from: d.person,
        to: them,
        wall,
        // From when it started: the relay may have stored it, and then
        // lost it, before the sender heard back.
        at: started,
        accepted: r.is_ok(),
        fs: r.as_ref().is_ok_and(|d| d.forward_secret),
        why: r.ok().and_then(|d| d.why),
    });
}

async fn collect(ctx: &Ctx, d: &Dev, me: &Identity, them: usize) {
    let from = contact(ctx, them);
    ctx.ledger.lock().unwrap().collecting.insert(d.host.clone());
    let r = mailbox::collect(
        &d.link,
        me,
        &from,
        &d.dir,
        &mut |_| Ok(Choice::Memory(1 << 20)),
        &mut |_, _| {},
    )
    .await;
    let missing = mailbox::missing(&d.dir, &from.key);
    note(
        &ctx.obs,
        format!(
            "{} collects from {}: {:?}",
            d.host,
            from.name,
            r.as_ref().map(|v| v.len())
        ),
    );
    let mut l = ctx.ledger.lock().unwrap();
    l.collecting.remove(&d.host);
    if r.is_ok() {
        l.published
            .entry((d.host.clone(), them))
            .or_insert(sim_now());
    }
    *l.missing.entry((d.host.clone(), them)).or_default() += missing;
    for c in r.unwrap_or_default() {
        let text = String::from_utf8_lossy(c.data.as_deref().unwrap_or_default()).into_owned();
        if c.header.offer.what == What::Message {
            l.got.push(Got {
                dev: d.host.clone(),
                from: them,
                text,
                fs: c.forward_secret,
                verified: c.sender_verified,
                at: sim_now(),
            });
        }
    }
}

async fn set_timer(ctx: &Ctx, d: &Dev, me: &Identity, them: usize) {
    let secs = [0, 3600, 86_400, 7 * 86_400][ctx.roll(4) as usize];
    let to = contact(ctx, them);
    let r = mailbox::set_timer(&d.link, me, &to, &d.dir, secs).await;
    note(
        &ctx.obs,
        format!(
            "{} sets a timer of {secs}s for {}: {:?}",
            d.host,
            to.name,
            r.as_ref().err()
        ),
    );
    if r.is_ok() {
        ctx.ledger
            .lock()
            .unwrap()
            .timers
            .push((d.person, them, secs));
    }
}

async fn give_second_device(ctx: &Ctx, i: usize) {
    let d = &ctx.devs[i];
    if d.dir.join("gave").exists() {
        return;
    }
    let r = async {
        let me = Identity::load_or_create(&d.dir).map_err(|e| e.to_string())?;
        let contacts = Contacts::load(&d.dir).map_err(|e| e.to_string())?;
        let (code, waiting) = d.link.open().await?;
        *ctx.code.lock().unwrap() = Some(code.to_string());
        let mut session = waiting.establish().await?;
        cloak_send::give_device(&mut session, &me, &contacts.list).await?;
        me.as_linked().save(&d.dir).map_err(|e| e.to_string())?;
        Ok::<_, String>(())
    };
    let r = tokio::time::timeout(Duration::from_secs(900), r).await;
    note(&ctx.obs, format!("{} gives a device: {r:?}", d.host));
    let _ = std::fs::write(d.dir.join("gave"), b"");
}

async fn link_second_device(ctx: &Ctx, i: usize) -> Result<(), String> {
    let d = &ctx.devs[i];
    let code = loop {
        if let Some(c) = ctx.code.lock().unwrap().clone() {
            break c;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let code = cloak_send::Code::parse(&code)?;
    let r = async {
        let (mut session, _offer) = d.link.join(&code).await?;
        let (me, list) = cloak_send::take_device(&mut session).await?;
        me.save(&d.dir).map_err(|e| e.to_string())?;
        let mut contacts = Contacts::load(&d.dir).map_err(|e| e.to_string())?;
        for c in list {
            contacts.add(c);
        }
        contacts.save().map_err(|e| e.to_string())
    };
    let r = tokio::time::timeout(Duration::from_secs(900), r).await;
    note(&ctx.obs, format!("{} linked: {r:?}", d.host));
    match r {
        Ok(Ok(())) => Ok(()),
        // Not linked: a device of its own then, with no contacts.
        _ => {
            Identity::load_or_create(&d.dir).map_err(|e| e.to_string())?;
            Ok(())
        }
    }
}

/// How long a sender may go on without knowing of a device that just left
/// its first prekeys: it reads the recipient's prekeys again every
/// `RECHECK` (an hour) while sending, and then sends there too.
const LEARN: Duration = Duration::from_secs(3600 + 120);

/// Whether a person has more than one device.
fn linked_person(ctx: &Ctx, person: usize) -> bool {
    ctx.devs.iter().filter(|d| d.person == person).count() > 1
}

fn primary(ctx: &Ctx, person: usize) -> &Dev {
    ctx.devs
        .iter()
        .find(|d| d.primary && d.person == person)
        .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn check_ledger(run: &Run, ctx: &Ctx, tight: bool) -> Result<(), String> {
    let l = ctx.ledger.lock().unwrap();
    let relay_starts: Vec<Duration> = run.obs.lock().unwrap().relay_starts.clone();
    let by_text: HashMap<&str, &Sent> = l.sent.iter().map(|s| (s.text.as_str(), s)).collect();

    // no_duplicates, right_sender, verified_through_prekeys.
    let mut shown = BTreeMap::new();
    for g in &l.got {
        if let Some(first) = shown.insert((&g.dev, &g.text), g.at) {
            // A restore puts back what had been seen at the backup: a
            // linked identity's items (still on the relay) come again.
            let restored = l
                .restored_at
                .get(&g.dev)
                .is_some_and(|&t| first < t && t < g.at);
            if restored {
                continue;
            }
            return Err(format!(
                "no_duplicates: {} was shown {:.40}… twice (at {first:?} and {:?})",
                g.dev, g.text, g.at
            ));
        }
        let Some(s) = by_text.get(g.text.as_str()) else {
            if l.unknown.contains(&g.text) {
                continue;
            }
            return Err(format!(
                "right_sender: {} got a message nobody sent: {:.40}",
                g.dev, g.text
            ));
        };
        let dev = ctx.devs.iter().find(|d| d.host == g.dev).unwrap();
        if s.from != g.from || s.to != dev.person {
            return Err(format!(
                "right_sender: {} read {:.40}… as from {}",
                g.dev, g.text, ctx.people[g.from].0
            ));
        }
        if s.fs && !(g.fs && g.verified) && dev.primary {
            return Err(format!(
                "verified_through_prekeys: {} read {:.40}… (sent through prekeys) as \
                 forward secret {}, sender verified {}",
                g.dev, g.text, g.fs, g.verified
            ));
        }
    }

    // no_silent_long_term_fallback.
    for (i, s) in l
        .sent
        .iter()
        .enumerate()
        .filter(|(_, s)| s.accepted && !s.fs)
    {
        let Some(why) = s.why else {
            return Err(format!(
                "no_silent_long_term_fallback: item {i} not forward secret, no reason"
            ));
        };
        if why == Why::NoPrekeys {
            let earlier = l.sent[..i].iter().any(|e| {
                e.accepted
                    && e.fs
                    && e.from_dev == s.from_dev
                    && e.to == s.to
                    && s.wall < e.wall + 7 * 86_400
            });
            let restored = l.restored.values().any(|&t| t != 0);
            if earlier && !restored {
                return Err(format!(
                    "no_silent_long_term_fallback: {} sent item {i} to {} without prekeys, \
                     though it had used theirs within the week",
                    s.from_dev, ctx.people[s.to].0
                ));
            }
        }
    }

    // timers_agree: once everything is collected, both sides of a pair
    // have the same timer (the latest change wins on both).
    let calm = !tight
        && relay_starts.len() <= 1
        && l.restored.values().all(|&t| t == 0)
        && l.cut_collecting.is_empty()
        && l.unknown.is_empty();
    if calm {
        for &(p, q, _) in &l.timers {
            let (dp, dq) = (primary(ctx, p), primary(ctx, q));
            let a = cloak_send::timer::for_contact(&dp.dir, &ctx.people[q].1);
            let b = cloak_send::timer::for_contact(&dq.dir, &ctx.people[p].1);
            if a != b {
                return Err(format!(
                    "timers_agree: {} has {a}s for {}, who has {b}s",
                    dp.host, dq.host
                ));
            }
        }
    }

    // delivered_or_reported, for each person's first device.
    let restart_after = |at: Duration| relay_starts.iter().any(|&t| t > at);
    for d in ctx.devs.iter().filter(|d| d.primary) {
        let restored = l.restored.get(&d.host).copied().filter(|&t| t != 0);
        for (q, _) in ctx
            .people
            .iter()
            .enumerate()
            .filter(|(q, _)| *q != d.person)
        {
            let mut lost = 0u64;
            let mut lost_between = 0u64;
            // Per sending device, in sending order.
            let senders: BTreeSet<&str> = l
                .sent
                .iter()
                .filter(|s| s.from == q && s.to == d.person)
                .map(|s| s.stream.as_str())
                .collect();
            for sender in senders {
                let items: Vec<&Sent> = l
                    .sent
                    .iter()
                    .filter(|s| s.accepted && s.stream == sender && s.to == d.person)
                    .collect();
                let arrived: Vec<bool> = items
                    .iter()
                    .map(|s| shown.contains_key(&(&d.host, &s.text)))
                    .collect();
                let first = arrived.iter().position(|&a| a);
                let last = arrived.iter().rposition(|&a| a);
                for (k, s) in items.iter().enumerate() {
                    if arrived[k] {
                        continue;
                    }
                    lost += 1;
                    if first.is_some_and(|f| f < k) && last.is_some_and(|z| k < z) {
                        lost_between += 1;
                    }
                    let expired = l.end_wall + 3600 > s.wall + 7 * 86_400;
                    // Known gap (see the crate docs): a device that hasn't
                    // left prekeys for the sender yet, while a device it
                    // linked has, isn't known to the sender at all, and
                    // misses what's sent only to the other.
                    let unknown_device = linked_person(ctx, d.person)
                        && l.published
                            .get(&(d.host.clone(), q))
                            .is_none_or(|&t| t + LEARN > s.at);
                    let excused = unknown_device
                        || tight
                        || restart_after(s.at)
                        || expired
                        || restored.is_some()
                        || l.cut_collecting.contains_key(&d.host);
                    if !excused {
                        let elsewhere: Vec<&str> = l
                            .got
                            .iter()
                            .filter(|g| g.text == s.text)
                            .map(|g| g.dev.as_str())
                            .collect();
                        return Err(format!(
                            "delivered_or_reported: {:.48}… (accepted at {:?}, forward secret \
                             {}, {:?}; read by {elsewhere:?}) never reached {}, with nothing \
                             to lose it",
                            s.text, s.at, s.fs, s.why, d.host
                        ));
                    }
                }
            }
            let reported = l.missing.get(&(d.host.clone(), q)).copied().unwrap_or(0);
            let unknown_from_q = l
                .unknown
                .iter()
                .filter(|t| t.contains(&format!("-{}-", ctx.people[q].0)))
                .count() as u64;
            let crashed_sender = l.unknown.iter().any(|t| t.contains(&ctx.people[q].0));
            if reported < lost_between && !crashed_sender && restored.is_none() {
                return Err(format!(
                    "delivered_or_reported: {} lost {lost_between} item(s) from {} between \
                     ones that came, but {reported} were reported missing",
                    d.host, ctx.people[q].0
                ));
            }
            if reported > lost + unknown_from_q + 64 {
                return Err(format!(
                    "delivered_or_reported: {} was told {reported} item(s) from {} were \
                     missing, but at most {} were",
                    d.host,
                    ctx.people[q].0,
                    lost + unknown_from_q
                ));
            }
        }
    }
    Ok(())
}

impl Ctx {
    /// The wall clock at the end of the run.
    fn wall_end(&self) -> u64 {
        self.ledger.lock().unwrap().end_wall
    }
}

/// `identifiers_unique`: every name two people's things go by (mailboxes
/// each way, prekey boxes each way, the meeting channel), for every pair
/// and every day of the run, is different from every other; and the relay
/// was asked for no name outside them.
fn identifiers(
    run: &Run,
    ctx: &Ctx,
    conns: &[checks::Relayed],
    secrets: &[[u8; 32]],
) -> Result<(), String> {
    let first_day = START / 86_400 - 9;
    let last_day = ctx.wall_end() / 86_400 + 1;
    let mut names: HashMap<String, String> = HashMap::new();
    let mut one_to_one = BTreeSet::new();
    for (p, (pn, _)) in ctx.people.iter().enumerate() {
        let me = Identity::from_secret(secrets[p], false);
        for (q, (qn, qk)) in ctx.people.iter().enumerate().filter(|(q, _)| *q > p) {
            let _ = q;
            for day in first_day..=last_day {
                for (k, name) in sim::pair_names(&me, qk, day).into_iter().enumerate() {
                    let what = format!("{pn}/{qn} day {day} kind {k}");
                    if k < 2 {
                        one_to_one.insert(name.clone());
                    }
                    if let Some(other) = names.insert(name.clone(), what.clone()) {
                        // Prekey boxes are weekly: the same name all week.
                        let weekly = (2..4).contains(&k)
                            && other.starts_with(&format!("{pn}/{qn}"))
                            && other.ends_with(&format!("kind {k}"));
                        if !weekly {
                            return Err(format!(
                                "identifiers_unique: {what} and {other} share a name"
                            ));
                        }
                    }
                }
            }
        }
    }
    // The linked device's own mailboxes (to its own identity) and code
    // channels are the rest.
    for c in conns {
        let name = c.path.split('?').next().unwrap_or("");
        let last = name
            .trim_end_matches("/send")
            .trim_end_matches("/receive")
            .rsplit('/')
            .next()
            .unwrap_or("");
        let numbered = last.parse::<u32>().is_ok();
        // A request cut off before its head was complete.
        if name.is_empty() {
            continue;
        }
        if !numbered && !names.contains_key(last) && !own_names(ctx, secrets, last) {
            return Err(format!(
                "identifiers_unique: the relay was asked for an unknown name {name}"
            ));
        }
    }
    let _ = run;
    checks::item_sizes_in(conns, &one_to_one)
}

/// Whether `name` is one of a person's names for their own other devices.
fn own_names(ctx: &Ctx, secrets: &[[u8; 32]], name: &str) -> bool {
    let first_day = START / 86_400 - 9;
    let last_day = ctx.wall_end() / 86_400 + 1;
    for (p, (_, key)) in ctx.people.iter().enumerate() {
        let me = Identity::from_secret(secrets[p], false);
        for day in first_day..=last_day {
            if sim::pair_names(&me, key, day).iter().any(|n| n == name) {
                return true;
            }
        }
    }
    false
}

/// `secrets_stay_home`: no identity secret, raw or in hex, in any file any
/// device wrote (they're all in the vault, encrypted).
fn secrets_stay_home(run: &Run, secrets: &[[u8; 32]]) -> Result<(), String> {
    let needles: Vec<(String, Vec<u8>)> = secrets
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            [
                (format!("secret {i}"), s.to_vec()),
                (format!("secret {i} in hex"), hex(s).into_bytes()),
            ]
        })
        .collect();
    let scan = checks::Scanner::new(&needles);
    let mut stack = vec![run.dir.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = std::fs::read(&p)
                && let Some(m) = scan.find(&bytes)
            {
                return Err(format!("secrets_stay_home: {m} in {}", p.display()));
            }
        }
    }
    Ok(())
}
