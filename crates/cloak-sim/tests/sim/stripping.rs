//! Files without their metadata: people leave each other photos, PDFs and
//! office files (each carrying an author, a GPS position, a camera, all
//! with a marker) in mailboxes, stripped first as `cloak send` does, or
//! now and then sent as they are (`--keep-metadata`); the others collect.
//! Cut and held links, relay restarts.
//!
//! Invariants, besides the privacy checks in `checks`:
//! - `sent_files_without_metadata`: no stripped file that arrives carries
//!   the marker, and each still opens (stripping it again finds nothing,
//!   after decoding it); every original file on disk is unchanged; and a
//!   file sent as it is arrives as it was (the check isn't vacuous).
//! - `folders_without_owners`: a folder's tar stream, stripped or sent as
//!   it is, never carries a uid, gid, user or group name; stripped, every
//!   time is 0; sent as it is, the planted times stay.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::mailbox::{self, Choice, Content};
use cloak_send::strip::testing::{MARK, find, samples};
use cloak_send::transfer::{Source, What};
use cloak_send::{Link, strip};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::checks;
use crate::harness::{Net, Run, Via, homed, note, random_faults};
use crate::wire::sim_now;

const NAMES: &[&str] = &["kassandra", "leopold", "marguerite"];

#[derive(Clone)]
struct Dev {
    host: String,
    dir: PathBuf,
    link: Link,
}

#[derive(Default)]
struct Ledger {
    /// Files left: (from, to, name, kept as it was).
    sent: Vec<(usize, usize, String, bool)>,
    /// Files collected: (by, name, bytes).
    got: Vec<(usize, String, Vec<u8>)>,
    /// Problems seen on the way (a strip that failed).
    errors: Vec<String>,
    active_done: BTreeSet<usize>,
    done: BTreeSet<usize>,
}

#[derive(Clone)]
struct Ctx {
    devs: Arc<Vec<Dev>>,
    people: Arc<Vec<(String, PublicKey)>>,
    ledger: Arc<Mutex<Ledger>>,
    rng: Arc<Mutex<StdRng>>,
    active_end: Duration,
    obs: crate::harness::Shared,
}

impl Ctx {
    fn roll(&self, n: u32) -> u32 {
        self.rng.lock().unwrap().random_range(0..n)
    }
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "stripping",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(300)),
            exits: 2,
            tick: Duration::from_millis(1000),
        },
        Duration::from_secs(6 * 3600),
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
        for (other, key) in people.iter().filter(|(n, _)| n != name) {
            contacts.add(Contact {
                name: other.clone(),
                key: *key,
            });
        }
        contacts.save().unwrap();
        // Their files, with metadata, where they keep them.
        let files = dir.join("files");
        std::fs::create_dir_all(&files).unwrap();
        for (file, data) in samples() {
            std::fs::write(files.join(file), data).unwrap();
        }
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
        obs.markers
            .push(("the files' metadata".into(), MARK.as_bytes().to_vec()));
        for (p, (name, key)) in people.iter().enumerate() {
            obs.markers.push((format!("{name}'s key"), key.to_vec()));
            obs.secrets
                .push((format!("{name}'s secret"), secrets[p].to_vec()));
        }
    }
    let span = Duration::from_secs(3 * 3600);
    let ctx = Ctx {
        devs: Arc::new(devs.clone()),
        people: Arc::new(people),
        ledger: Arc::default(),
        rng: Arc::new(Mutex::new(StdRng::seed_from_u64(run.rng.random()))),
        active_end: span,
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
    let faults = random_faults(&mut run, span, Duration::from_secs(300), &hosts, &[], true);
    let (c2, count) = (ctx.clone(), devs.len());
    run.sim.client("director", async move {
        let started = tokio::time::Instant::now();
        let deadline = started + c2.active_end + Duration::from_secs(2 * 3600);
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
    let conns = checks::relayed(&run);
    sent_files_without_metadata(&ctx)?;
    folders_without_owners(&ctx)?;
    checks::all(&run, &conns)?;
    Ok(run.digest())
}

async fn person(ctx: Ctx, i: usize) -> turmoil::Result {
    let d = ctx.devs[i].clone();
    let me = Identity::load_or_create(&d.dir)?;
    while sim_now() < ctx.active_end {
        tokio::time::sleep(Duration::from_secs(ctx.roll(600) as u64 + 30)).await;
        if ctx.roll(2) == 0 {
            leave(&ctx, i, &d, &me).await;
        } else {
            collect(&ctx, i, &d, &me).await;
        }
    }
    ctx.ledger.lock().unwrap().active_done.insert(i);
    for _ in 0..360 {
        if ctx.ledger.lock().unwrap().active_done.len() == ctx.devs.len() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    collect(&ctx, i, &d, &me).await;
    ctx.ledger.lock().unwrap().done.insert(i);
    std::future::pending::<()>().await;
    Ok(())
}

async fn leave(ctx: &Ctx, i: usize, d: &Dev, me: &Identity) {
    let to = (i + 1 + ctx.roll(ctx.people.len() as u32 - 1) as usize) % ctx.people.len();
    let all = samples();
    let name = all[ctx.roll(all.len() as u32) as usize].0;
    let keep = ctx.roll(8) == 0;
    let path = d.dir.join("files").join(name);
    // As `cloak send --to` does: a stripped copy, unless asked not to.
    let source = if keep {
        Source::File(path)
    } else {
        match Source::File(path).stripped() {
            Ok((s, _)) => s,
            Err(e) => {
                ctx.ledger
                    .lock()
                    .unwrap()
                    .errors
                    .push(format!("{name}: {e}"));
                return;
            }
        }
    };
    let contact = Contact {
        name: ctx.people[to].0.clone(),
        key: ctx.people[to].1,
    };
    let r = mailbox::leave(
        &d.link,
        me,
        &contact,
        Content::Source(&source),
        &mut |_, _| {},
    )
    .await;
    note(
        &ctx.obs,
        format!(
            "{} leaves {name} (kept: {keep}) for {to}: {:?}",
            d.host,
            r.as_ref().err()
        ),
    );
    if r.is_ok() {
        ctx.ledger
            .lock()
            .unwrap()
            .sent
            .push((i, to, name.to_string(), keep));
    }
}

async fn collect(ctx: &Ctx, i: usize, d: &Dev, me: &Identity) {
    for (p, (name, key)) in ctx.people.iter().enumerate() {
        if p == i {
            continue;
        }
        let from = Contact {
            name: name.clone(),
            key: *key,
        };
        let r = mailbox::collect(
            &d.link,
            me,
            &from,
            &d.dir,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await;
        note(
            &ctx.obs,
            format!(
                "{} collects from {p}: {:?}",
                d.host,
                r.as_ref().map(Vec::len)
            ),
        );
        let mut l = ctx.ledger.lock().unwrap();
        for c in r.unwrap_or_default() {
            if c.header.offer.what == What::File
                && let Some(data) = c.data
            {
                l.got.push((i, c.header.offer.name.clone(), data));
            }
        }
    }
}

/// Each person's folder, dated at random, sent stripped (the default) and
/// as it is (`--keep-metadata`): the tar stream never names an owner, and
/// the stripped one no time either. The kept one keeps its times, so the
/// check isn't vacuous.
fn folders_without_owners(ctx: &Ctx) -> Result<(), String> {
    let fail = |what: String| Err(format!("folders_without_owners: {what}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for d in ctx.devs.iter() {
        let folder = d.dir.join("album");
        std::fs::create_dir_all(folder.join("inner")).unwrap();
        let mut dated = Vec::new();
        for (i, rel) in ["a.txt", "inner/b.txt"].into_iter().enumerate() {
            let path = folder.join(rel);
            std::fs::write(&path, format!("{} {i}", d.host)).unwrap();
            let secs = 1_000_000_000 + ctx.roll(500_000_000) as u64;
            let f = std::fs::File::options().write(true).open(&path).unwrap();
            f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
            dated.push((rel, secs));
        }
        let (stripped, _) = Source::Folder(folder.clone()).stripped()?;
        for (source, keep) in [(Source::Folder(folder.clone()), true), (stripped, false)] {
            let bytes = rt.block_on(async {
                use tokio::io::AsyncReadExt;
                let mut r = source.reader().await.unwrap();
                let mut out = Vec::new();
                r.read_to_end(&mut out).await.unwrap();
                out
            });
            let mut archive = tar::Archive::new(&bytes[..]);
            let mut seen = 0;
            for entry in archive.entries().unwrap() {
                let entry = entry.unwrap();
                let h = entry.header();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                let named = |n: Option<&[u8]>| n.is_some_and(|n| !n.is_empty());
                if h.uid().unwrap() != 0
                    || h.gid().unwrap() != 0
                    || named(h.username_bytes())
                    || named(h.groupname_bytes())
                {
                    return fail(format!(
                        "{}'s {path} (kept: {keep}) names its owner: uid {:?} gid {:?}",
                        d.host,
                        h.uid(),
                        h.gid()
                    ));
                }
                let mtime = h.mtime().unwrap();
                let planted = dated.iter().find(|(r, _)| path.ends_with(*r));
                match (keep, planted) {
                    (false, _) if mtime != 0 => {
                        return fail(format!("{}'s {path} went dated {mtime}", d.host));
                    }
                    (true, Some((_, secs))) if mtime != *secs => {
                        return fail(format!(
                            "{}'s {path} sent as it is lost its time ({mtime}, not {secs})",
                            d.host
                        ));
                    }
                    _ => {}
                }
                seen += usize::from(planted.is_some());
            }
            if seen != dated.len() {
                return fail(format!("{}'s folder arrived with {seen} files", d.host));
            }
        }
    }
    Ok(())
}

fn sent_files_without_metadata(ctx: &Ctx) -> Result<(), String> {
    let fail = |what: String| Err(format!("sent_files_without_metadata: {what}"));
    let l = ctx.ledger.lock().unwrap();
    if let Some(e) = l.errors.first() {
        return fail(format!("a file couldn't be stripped: {e}"));
    }
    let originals = samples();
    for (by, name, data) in &l.got {
        let original = &originals.iter().find(|(n, _)| n == name).unwrap().1;
        // Sent as it was, on purpose: arrives as it was, metadata and all
        // (so what's checked below would find it).
        let kept = l
            .sent
            .iter()
            .any(|(_, to, n, keep)| to == by && n == name && *keep);
        if kept && data == original {
            if strip::strip(name, data).map_or(true, |s| s.report.removed.is_empty()) {
                return fail(format!("the sample {name} carries no metadata"));
            }
            continue;
        }
        // The marker in plain sight (photos, PDFs), or anything stripping
        // again would find (inside the zip of an office file).
        if find(data, MARK.as_bytes()) {
            return fail(format!(
                "{} got {name} with its metadata",
                ctx.people[*by].0
            ));
        }
        match strip::strip(name, data) {
            Ok(again) if again.report.removed.is_empty() => {}
            Ok(again) => {
                return fail(format!(
                    "{name} arrived with {:?} still in it",
                    again.report.removed
                ));
            }
            Err(e) => return fail(format!("{name} arrived broken: {e}")),
        }
    }
    for d in ctx.devs.iter() {
        for (name, data) in &originals {
            let now = std::fs::read(d.dir.join("files").join(name)).unwrap_or_default();
            if &now != data {
                return fail(format!("{}'s {name} changed on disk", d.host));
            }
        }
    }
    Ok(())
}
