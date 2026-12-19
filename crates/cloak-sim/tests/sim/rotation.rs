//! Changing an identity key (`cloak identity rotate`): three people,
//! paired with each other and in a group, leave each other messages and
//! post; at some point the first changes their key. A fourth, paired with
//! the second only, keeps sending the second key changes said to be the
//! first's, made without the first's key. Cut and held links, relay
//! restarts.
//!
//! Invariants, besides the privacy checks in `checks` (the new secret
//! among the secrets that must never leave a machine):
//! - `rotation_keeps_trust_only_when_signed`: a contact's key only ever
//!   changes to the key its holder really changed to, and only after a key
//!   change that came through the receiver's prekeys (made with the old
//!   key); never to the forger's; contacts aren't added or lost on the
//!   way; once taken, the person is still the same verified contact and
//!   the same member of the group, under their new key; and messages from
//!   the new key are shown as theirs, sender verified.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::group::{self, Groups};
use cloak_send::mailbox::{self, Choice, Content};
use cloak_send::transfer::What;
use cloak_send::{Link, rotate};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::checks;
use crate::harness::{Net, Run, Via, homed, note, random_faults};
use crate::wire::sim_now;

/// The one who changes their key, two contacts, and the forger.
const NAMES: &[&str] = &["nathaniel", "octavia", "penelope", "quentin"];
const ROTATES: usize = 0;
const TARGET: usize = 1;
const FORGER: usize = 3;
const GROUP: &str = "book-club";

#[derive(Clone)]
struct Dev {
    host: String,
    dir: PathBuf,
    link: Link,
}

#[derive(Default)]
struct Ledger {
    /// The key change made: (old, new), when.
    rotated: Option<(PublicKey, PublicKey, Duration)>,
    /// Key changes collected: (by, from (name), sender verified, taken).
    notices: Vec<(usize, String, bool, bool)>,
    /// Messages shown: (by, from (name), its key then, sender verified,
    /// text).
    shown: Vec<(usize, String, PublicKey, bool, String)>,
    /// Keys the forger tried to pass off.
    forged: Vec<PublicKey>,
    active_done: BTreeSet<usize>,
    done: BTreeSet<usize>,
}

#[derive(Clone)]
struct Ctx {
    seed: u64,
    devs: Arc<Vec<Dev>>,
    people: Arc<Vec<(String, PublicKey)>>,
    ledger: Arc<Mutex<Ledger>>,
    rng: Arc<Mutex<StdRng>>,
    active_end: Duration,
    rotate_at: Duration,
    obs: crate::harness::Shared,
}

impl Ctx {
    fn roll(&self, n: u32) -> u32 {
        self.rng.lock().unwrap().random_range(0..n)
    }
}

/// Who knows whom: the first three each other; the forger the target.
fn knows(p: usize, q: usize) -> bool {
    p != q && (p.max(q) < FORGER || (p.min(q) == TARGET && p.max(q) == FORGER))
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "rotation",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(300)),
            exits: 2,
            tick: Duration::from_millis(1000),
        },
        Duration::from_secs(8 * 3600),
    );
    run.relay(cloak_send::relay::STORAGE_MAX);
    let mut people = Vec::new();
    let mut secrets = Vec::new();
    for name in NAMES {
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
        for (q, (other, key)) in people.iter().enumerate() {
            if knows(p, q) {
                contacts.add(Contact {
                    name: other.clone(),
                    key: *key,
                });
            }
        }
        contacts.save().unwrap();
        let via = if run.rng.random_bool(0.3) {
            Via::Tor
        } else {
            Via::Vpn
        };
        devs.push(Dev {
            host: name.to_string(),
            link: run.link(name, via),
            dir,
        });
    }
    {
        let mut obs = run.obs.lock().unwrap();
        for (p, (name, key)) in people.iter().enumerate() {
            obs.markers.push((format!("{name}'s key"), key.to_vec()));
            obs.secrets
                .push((format!("{name}'s secret"), secrets[p].to_vec()));
        }
    }
    let span = Duration::from_secs(4 * 3600);
    let rotate_at = Duration::from_secs(run.rng.random_range(1800..3 * 3600));
    let ctx = Ctx {
        seed,
        devs: Arc::new(devs.clone()),
        people: Arc::new(people.clone()),
        ledger: Arc::default(),
        rng: Arc::new(Mutex::new(StdRng::seed_from_u64(run.rng.random()))),
        active_end: span,
        rotate_at,
        obs: run.obs.clone(),
    };
    for (i, d) in devs.iter().enumerate() {
        let ctx = ctx.clone();
        let host = d.host.clone();
        run.sim.host(d.host.as_str(), move || {
            homed(&host, person(ctx.clone(), i))
        });
    }
    let hosts: Vec<&str> = NAMES.to_vec();
    // Nobody crashes (a crash in the middle of a change is for `cloak
    // identity rotate` again, not modelled here).
    let faults = random_faults(&mut run, span, Duration::from_secs(300), &hosts, &[], true);
    let (c2, count) = (ctx.clone(), devs.len());
    run.sim.client("director", async move {
        let started = tokio::time::Instant::now();
        let deadline = started + c2.active_end + Duration::from_secs(3 * 3600);
        while c2.ledger.lock().unwrap().done.len() < count {
            if tokio::time::Instant::now() > deadline {
                let done = c2.ledger.lock().unwrap().done.clone();
                return Err(format!("liveness: only {done:?} finished").into());
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        Ok(())
    });
    run.run(faults)?;

    // The new secret mustn't leave the machine either; nor the new key
    // reach the relay.
    if let Ok(text) = cloak_send::contacts::read_secret(&devs[ROTATES].dir.join("identity.json"))
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(s) = v["secret"].as_str()
    {
        let bytes: Vec<u8> = (0..s.len() / 2)
            .filter_map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
            .collect();
        let mut obs = run.obs.lock().unwrap();
        obs.secrets.push(("the new secret".into(), bytes));
        if let Some((_, new, _)) = ctx.ledger.lock().unwrap().rotated {
            obs.markers.push(("the new key".into(), new.to_vec()));
        }
    }
    let conns = checks::relayed(&run);
    let restarts = run.obs.lock().unwrap().relay_starts.clone();
    rotation_keeps_trust_only_when_signed(&ctx, &restarts)?;
    checks::all(&run, &conns)?;
    Ok(run.digest())
}

async fn person(ctx: Ctx, i: usize) -> turmoil::Result {
    let d = ctx.devs[i].clone();
    {
        let me = Identity::load_or_create(&d.dir)?;
        for c in Contacts::load(&d.dir)?.list {
            let _ = mailbox::publish_prekeys(&d.link, &me, &c, &d.dir).await;
        }
        if i == ROTATES && Groups::load(&d.dir)?.get(GROUP).is_none() {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let contacts = Contacts::load(&d.dir)?.list;
            let r = group::create(&d.link, &d.dir, &me, GROUP, &contacts).await;
            note(&ctx.obs, format!("created: {:?}", r.as_ref().err()));
        }
    }
    while sim_now() < ctx.active_end {
        tokio::time::sleep(Duration::from_secs(ctx.roll(400) as u64 + 30)).await;
        if i == ROTATES
            && sim_now() >= ctx.rotate_at
            && ctx.ledger.lock().unwrap().rotated.is_none()
        {
            change(&ctx, &d).await;
        }
        // Collecting takes group updates too (`group::sync` would also
        // take key changes, unseen here: they're always taken).
        match (i, ctx.roll(6)) {
            (FORGER, 0..=2) => forge(&ctx, &d).await,
            (_, 0..=1) => say(&ctx, i, &d).await,
            (ROTATES, 2) => post(&ctx, &d).await,
            (_, 2) => posts(&ctx, i, &d).await,
            _ => collect(&ctx, i, &d).await,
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
        if i == ROTATES {
            change(&ctx, &d).await;
        }
        collect(&ctx, i, &d).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    ctx.ledger.lock().unwrap().done.insert(i);
    std::future::pending::<()>().await;
    Ok(())
}

/// Changes the key (once), or tells whoever wasn't told yet.
async fn change(ctx: &Ctx, d: &Dev) {
    // Once changed, this only tells whoever wasn't told (or refuses).
    let r = rotate::rotate(&d.link, &d.dir).await;
    note(
        &ctx.obs,
        format!(
            "rotates: {:?}",
            r.as_ref().map(|r| (r.told.len(), r.untold.len(), r.again))
        ),
    );
    if let Ok(r) = r
        && !r.again
    {
        ctx.ledger.lock().unwrap().rotated = Some((r.old, r.new, sim_now()));
    }
}

/// A post in the group (sending new sender keys first after a change).
async fn post(ctx: &Ctx, d: &Dev) {
    let Some(g) = Groups::load(&d.dir)
        .ok()
        .and_then(|g| g.get(GROUP).cloned())
    else {
        return;
    };
    let text = format!("POST-{}-{}", ctx.seed, ctx.roll(1 << 30));
    ctx.obs
        .lock()
        .unwrap()
        .markers
        .push(("a post".into(), text.as_bytes().to_vec()));
    let r = group::post(&d.link, &d.dir, &g, What::Message, "", text.as_bytes()).await;
    note(&ctx.obs, format!("posts: {:?}", r.err()));
}

/// Reads the group's posts.
async fn posts(ctx: &Ctx, i: usize, d: &Dev) {
    let Ok(me) = Identity::load_or_create(&d.dir) else {
        return;
    };
    let r = group::collect(&d.link, &d.dir, &me, None, false).await;
    note(
        &ctx.obs,
        format!("{i} reads posts: {:?}", r.as_ref().map(Vec::len)),
    );
    let mut l = ctx.ledger.lock().unwrap();
    for p in r.unwrap_or_default() {
        if p.header.offer.what == What::Message {
            let text = String::from_utf8_lossy(&p.content).into_owned();
            l.shown.push((i, p.from.clone(), p.from_key, true, text));
        }
    }
}

async fn say(ctx: &Ctx, i: usize, d: &Dev) {
    let Ok(me) = Identity::load_or_create(&d.dir) else {
        return;
    };
    let Ok(contacts) = Contacts::load(&d.dir) else {
        return;
    };
    let list = contacts.list;
    if list.is_empty() {
        return;
    }
    let to = list[ctx.roll(list.len() as u32) as usize].clone();
    let text = format!("MSG-{}-{}-{}", ctx.seed, d.host, ctx.roll(1 << 30));
    ctx.obs
        .lock()
        .unwrap()
        .markers
        .push((format!("{}'s message", d.host), text.as_bytes().to_vec()));
    let r = mailbox::leave(&d.link, &me, &to, Content::Message(&text), &mut |_, _| {}).await;
    note(&ctx.obs, format!("{i} says to {}: {:?}", to.name, r.err()));
}

/// The forger's attempts on the target: key changes claimed to be from the
/// one who changes keys, to a key of the forger's.
async fn forge(ctx: &Ctx, d: &Dev) {
    let Ok(me) = Identity::load_or_create(&d.dir) else {
        return;
    };
    let target = Contact {
        name: ctx.people[TARGET].0.clone(),
        key: ctx.people[TARGET].1,
    };
    let fake = Identity::from_secret(ctx.rng.lock().unwrap().random(), false);
    // The best the forger can make: proofs from its own key (it hasn't
    // the victim's), relabelled as the victim's change.
    let notice = rotate::notice_for_tests(&me, &fake, &target.key);
    let mut v: serde_json::Value = serde_json::from_slice(&notice).unwrap();
    let victim: String = ctx.people[ROTATES]
        .1
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    v["old"] = serde_json::Value::String(victim);
    let data = serde_json::to_vec(&v).unwrap();
    ctx.ledger.lock().unwrap().forged.push(*fake.public());
    let r = mailbox::leave(
        &d.link,
        &me,
        &target,
        Content::Rotate(&data),
        &mut |_, _| {},
    )
    .await;
    note(&ctx.obs, format!("forges: {:?}", r.err()));
}

async fn collect(ctx: &Ctx, i: usize, d: &Dev) {
    let Ok(me) = Identity::load_or_create(&d.dir) else {
        return;
    };
    let Ok(people) = group::people(&d.dir, &me) else {
        return;
    };
    for from in people {
        let r = mailbox::collect(
            &d.link,
            &me,
            &from,
            &d.dir,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await;
        note(
            &ctx.obs,
            format!(
                "{i} collects from {}: {:?}",
                from.name,
                r.as_ref().map(Vec::len)
            ),
        );
        let Ok(got) = r else { continue };
        // The key it was collected under (a key change may follow).
        let key = from.key;
        let (_, rest) = group::take(&d.link, &d.dir, &me, &from.key, got).await;
        let mut l = ctx.ledger.lock().unwrap();
        for c in rest {
            let data = c.data.clone().unwrap_or_default();
            let text = String::from_utf8_lossy(&data).into_owned();
            if c.header.offer.what == What::Rotate {
                note(
                    &ctx.obs,
                    format!(
                        "{i}: key change from {}: {} {text:.60}",
                        from.name, c.sender_verified
                    ),
                );
            }
            match c.header.offer.what {
                What::Rotate => l.notices.push((
                    i,
                    from.name.clone(),
                    c.sender_verified,
                    text.contains("still your verified contact"),
                )),
                What::Message => l
                    .shown
                    .push((i, from.name.clone(), key, c.sender_verified, text)),
                _ => {}
            }
        }
    }
}

fn rotation_keeps_trust_only_when_signed(ctx: &Ctx, restarts: &[Duration]) -> Result<(), String> {
    let fail = |what: String| Err(format!("rotation_keeps_trust_only_when_signed: {what}"));
    let l = ctx.ledger.lock().unwrap();
    let victim = &ctx.people[ROTATES];
    let rotated = l.rotated;
    for (p, d) in ctx.devs.iter().enumerate() {
        let Ok(list) = Contacts::load(&d.dir) else {
            return fail(format!("{}'s contacts unreadable", d.host));
        };
        // Nobody added or lost.
        let names: BTreeSet<&str> = list.list.iter().map(|c| c.name.as_str()).collect();
        let want: BTreeSet<&str> = (0..ctx.people.len())
            .filter(|&q| knows(p, q))
            .map(|q| ctx.people[q].0.as_str())
            .collect();
        if names != want {
            return fail(format!("{}'s contacts became {names:?}", d.host));
        }
        if p == ROTATES || p == FORGER {
            continue;
        }
        let key = list.get(&victim.0).unwrap().key;
        if l.forged.contains(&key) {
            return fail(format!("{} took the forger's key", d.host));
        }
        let taken = match rotated {
            _ if key == victim.1 => false,
            Some((_, new, _)) if key == new => true,
            _ => return fail(format!("{} has a key for {} nobody made", d.host, victim.0)),
        };
        // And it does reach them, unless the relay lost it, or the prekeys
        // it should have come through (restarted: it keeps them in memory).
        // Then it isn't applied: they're told to pair again.
        if rotated.is_some() && !taken && restarts.len() <= 1 {
            return fail(format!("{} never took {}'s new key", d.host, victim.0));
        }
        // Taken only through their prekeys.
        let verified_notice = l
            .notices
            .iter()
            .any(|(by, from, verified, ok)| *by == p && from == &victim.0 && *verified && *ok);
        if taken && !verified_notice {
            return fail(format!(
                "{} took the new key without a checked key change",
                d.host
            ));
        }
        if l.notices
            .iter()
            .any(|(by, _, verified, ok)| *by == p && *ok && !*verified)
        {
            return fail(format!(
                "{} took a key change that wasn't sender verified",
                d.host
            ));
        }
        // The same member of the group, verified, under their key now.
        if let Some(g) = Groups::load(&d.dir)
            .ok()
            .and_then(|g| g.get(GROUP).cloned())
        {
            let me = Identity::load_or_create(&d.dir).unwrap();
            if g.members().iter().any(|m| l.forged.contains(&m.key)) {
                return fail(format!("the forger's key is in {}'s group", d.host));
            }
            if taken {
                let Some(m) = g.members().iter().find(|m| m.key == key) else {
                    return fail(format!(
                        "{} isn't in {}'s group under the new key",
                        victim.0, d.host
                    ));
                };
                if !group::verified(m, &list, &me) {
                    return fail(format!(
                        "{} no longer verified in {}'s group",
                        victim.0, d.host
                    ));
                }
                if g.members().iter().any(|m| m.key == victim.1) {
                    return fail(format!(
                        "{}'s old key still in {}'s group",
                        victim.0, d.host
                    ));
                }
            }
        }
        // Messages from the new key: theirs, sender verified.
        if let Some((_, new, _)) = rotated {
            for (by, from, k, verified, text) in &l.shown {
                if *by == p && *k == new && (from != &victim.0 || !verified) {
                    return fail(format!(
                        "{} was shown {text:.30} from the new key as from {from}, verified {verified}",
                        d.host
                    ));
                }
            }
        }
    }
    // The forger's own target never took the forger's changes.
    if l.notices
        .iter()
        .any(|(by, from, _, ok)| *by == TARGET && from == &ctx.people[FORGER].0 && *ok)
    {
        return fail("the target took a key change from the forger".into());
    }
    Ok(())
}
