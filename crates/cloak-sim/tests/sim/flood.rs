//! Floods: for half a minute or so, flooders hammer the relay from many
//! sources: scripts that never do the proof of work (or come from before
//! 0.8), and a few that do it, at the speed of a modelled CPU. They scan
//! code channels to burn codes, squat channel numbers, and pour items into
//! a mailbox whose name they know; one saw the honest code's number (not
//! its words) and joins it before the receiver. Meanwhile two people keep using the
//! relay as usual: messages left in each other's mailboxes and a file
//! sent with a code.
//!
//! Invariants, besides the checks in `checks` (`relay_keeps_no_caller_key`
//! and `pow_only_under_load` among them):
//! - `flood_never_starves_others`: every honest send and collect works,
//!   each within [`BOUND`] of simulated time, and the proof of work they
//!   did averages at most twice the most the relay asks per connection to
//!   it; a code isn't burned by the flood; every message left arrives.
//!   (The flooded mailbox, someone else's, is the flooders' own target:
//!   what it takes a minute is limited, and its owner shares that limit.)
//! - The flood is real: the relay asked for proof of work during it (and,
//!   by `pow_only_under_load`, only around it).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey};
use cloak_send::guard;
use cloak_send::mailbox::{self, Choice, Content};
use cloak_send::transfer::{self, Source};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::checks;
use crate::harness::{Net, RELAY, RELAY_PORT, Run, START, Via, homed, note};
use crate::wire::sim_now;

const PEOPLE: [&str; 2] = ["philippina", "bartholomew"];
/// How long any one honest send or collect may take, flood or not.
const BOUND: Duration = Duration::from_secs(120);
/// Hashes a second a proof-of-work flooder's CPU does: a modest core's
/// SHA-256 (a fast one does about ten times more: the limits per mailbox
/// and channel, not the work, bound what that buys).
const RATE: f64 = 1024.0 * 1024.0;

#[derive(Default)]
struct Ledger {
    /// Honest operations: what, how long, and how it ended.
    ops: Vec<(String, Duration, Result<(), String>)>,
    left: Vec<String>,
    got: Vec<String>,
    code: Option<String>,
    file: Option<Vec<u8>>,
    received: Option<Vec<u8>>,
    floods: u64,
    done: usize,
}

/// A WebSocket handshake by hand, as a script would: the status, the
/// challenge if any, and the stream.
async fn ask(
    path: &str,
    pow: Option<&str>,
) -> std::io::Result<(turmoil::net::TcpStream, u16, Option<String>)> {
    let connect = turmoil::net::TcpStream::connect((RELAY, RELAY_PORT));
    let mut s = tokio::time::timeout(Duration::from_secs(10), connect)
        .await
        .map_err(|_| std::io::Error::other("no answer"))??;
    let mut head = format!(
        "GET {path} HTTP/1.1\r\nHost: {RELAY}:{RELAY_PORT}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(p) = pow {
        head.push_str(&format!("{}: {p}\r\n", guard::POW_HEADER));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).await?;
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") && got.len() < 8192 {
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut b))
            .await
            .map_err(|_| std::io::Error::other("no answer"))??;
        if n == 0 {
            break;
        }
        got.push(b[0]);
    }
    let text = String::from_utf8_lossy(&got).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let challenge = text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(guard::CHALLENGE_HEADER)
            .then(|| v.trim().to_string())
    });
    Ok((s, status, challenge))
}

/// A client's (masked) WebSocket frame.
fn frame(opcode: u8, data: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0x80 | opcode];
    if data.len() < 126 {
        f.push(0x80 | data.len() as u8);
    } else {
        f.push(0x80 | 126);
        f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    }
    f.extend_from_slice(&mask);
    f.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

/// One flooder until `until`: `smart` ones do the work (taking the time
/// their CPU would), the others never do. A `burner` has seen the honest
/// code's channel number (not its words) and joins it first, once.
async fn flooder(
    smart: bool,
    burner: bool,
    mut rng: StdRng,
    until: Duration,
    gap: (u64, u64),
    victim: String,
    ledger: Arc<Mutex<Ledger>>,
) -> Result<(), String> {
    let mut burned = false;
    while sim_now() < until {
        let seen = ledger.lock().unwrap().code.clone();
        let channel = seen
            .as_deref()
            .and_then(|c| c.split('-').next().map(str::to_string));
        let path = match rng.random_range(0..10) {
            // Getting to a code seen over a shoulder before its receiver.
            _ if burner && !burned && channel.is_some() => {
                burned = true;
                format!("/v1/{}/receive", channel.unwrap_or_default())
            }
            // Scanning for codes: whoever is waiting gets a wrong receiver.
            0..5 => format!("/v1/{}/receive", rng.random_range(1..1000)),
            // Squatting channel numbers.
            5..8 => format!("/v1/{}/send", rng.random_range(1..1000)),
            // Pouring into a known mailbox.
            _ => format!("/v1/box/{victim}"),
        };
        let mut pow = None;
        for _ in 0..3 {
            let Ok((mut s, status, challenge)) = ask(&path, pow.as_deref()).await else {
                break;
            };
            match (status, challenge) {
                (101, _) => {
                    let mask: [u8; 4] = rng.random();
                    if path.ends_with("/receive") {
                        let junk: Vec<u8> = (0..rng.random_range(32..200))
                            .map(|_| rng.random())
                            .collect();
                        let _ = s.write_all(&frame(2, &junk, mask)).await;
                    } else if path.contains("/box/") {
                        for _ in 0..rng.random_range(1..4) {
                            let id: [u8; 16] = rng.random();
                            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
                            let put = format!(r#"{{"op":"put","id":"{hex}"}}"#);
                            let _ = s.write_all(&frame(1, put.as_bytes(), mask)).await;
                            let mut chunk = id.to_vec();
                            chunk.extend(
                                (0..rng.random_range(1000..8000)).map(|_| rng.random::<u8>()),
                            );
                            let _ = s.write_all(&frame(2, &chunk, mask)).await;
                            let end = format!(r#"{{"op":"end","id":"{hex}"}}"#);
                            let _ = s.write_all(&frame(1, end.as_bytes(), mask)).await;
                        }
                    }
                    // Held a while (a squatter longer), then dropped.
                    let hold = if path.ends_with("/send") {
                        rng.random_range(1_000..15_000)
                    } else {
                        rng.random_range(10..1_000)
                    };
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(hold)).await;
                        drop(s);
                    });
                    break;
                }
                (429, Some(c)) if smart => {
                    let Some(bits) = guard::Challenge::parse(&c).map(|c| c.bits) else {
                        break;
                    };
                    // The time its CPU takes for 2^bits hashes.
                    let secs = (1u64 << bits) as f64 / RATE;
                    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                    let (nonce, _) = guard::solve(&c, bits, rng.random(), 1 << (bits as u32 + 6));
                    let Some(nonce) = nonce else { break };
                    pow = Some(format!("{c}.{nonce}"));
                }
                _ => break,
            }
        }
        ledger.lock().unwrap().floods += 1;
        tokio::time::sleep(Duration::from_millis(rng.random_range(gap.0..gap.1))).await;
    }
    Ok(())
}

/// Runs an honest operation, noting how long it took and how it ended.
async fn timed<T>(
    ledger: &Mutex<Ledger>,
    obs: &crate::harness::Shared,
    what: String,
    op: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let start = sim_now();
    let r = op.await;
    let took = sim_now() - start;
    note(obs, format!("{what}: {:?} in {took:?}", r.as_ref().err()));
    ledger
        .lock()
        .unwrap()
        .ops
        .push((what, took, r.as_ref().map(|_| ()).map_err(Clone::clone)));
    r
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "flood",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(100)),
            exits: 3,
            tick: Duration::from_millis(50),
        },
        Duration::from_secs(3600),
    );
    run.relay(cloak_send::relay::STORAGE_MAX);
    let ledger: Arc<Mutex<Ledger>> = Arc::default();
    let start = Duration::from_secs(run.rng.random_range(10..30));
    let until = start + Duration::from_secs(run.rng.random_range(25..45));
    let dumb = run.rng.random_range(8..12);
    let smart = run.rng.random_range(1..3);
    note(
        &run.obs,
        format!("flood from {start:?} to {until:?}: {dumb} scripts, {smart} doing the work"),
    );

    // Two people, each the other's contact.
    let ids: Vec<Identity> = PEOPLE
        .iter()
        .map(|_| Identity::from_secret(run.rng.random(), false))
        .collect();
    let keys: Vec<PublicKey> = ids.iter().map(|i| *i.public()).collect();
    let mut dirs = Vec::new();
    for (p, id) in ids.iter().enumerate() {
        let dir = run.home_dir(PEOPLE[p]);
        id.save(&dir).unwrap();
        let mut contacts = Contacts::load(&dir).unwrap();
        contacts.add(Contact {
            name: PEOPLE[1 - p].into(),
            key: keys[1 - p],
        });
        contacts.save().unwrap();
        dirs.push(dir);
    }
    {
        let mut obs = run.obs.lock().unwrap();
        for (p, name) in PEOPLE.iter().enumerate() {
            obs.markers
                .push((format!("{name}'s name"), name.as_bytes().to_vec()));
            obs.markers
                .push((format!("{name}'s key"), keys[p].to_vec()));
        }
    }
    // The flooders know one mailbox's name: today's from the first person
    // to someone else.
    let other = Identity::from_secret(run.rng.random(), false);
    let day = cloak_send::contacts::epoch(START);
    let victim = cloak_send::sim::pair_names(&ids[0], other.public(), day)[0].clone();

    for i in 0..dumb + smart {
        let name = format!("flood{i}");
        run.obs.lock().unwrap().direct_ok.push(name.clone());
        let rng = StdRng::seed_from_u64(run.rng.random());
        let gap = (run.rng.random_range(5..20), run.rng.random_range(20..60));
        let (victim, ledger) = (victim.clone(), ledger.clone());
        run.sim.client(
            name.as_str(),
            homed(&name, async move {
                tokio::time::sleep(start).await;
                flooder(i >= dumb, i == dumb, rng, until, gap, victim, ledger).await?;
                Ok(())
            }),
        );
    }

    let mut rng = StdRng::seed_from_u64(run.rng.random());
    let file: Vec<u8> = (0..rng.random_range(1000..100_000))
        .map(|_| rng.random())
        .collect();
    let file_at = start + Duration::from_secs(rng.random_range(5..20));
    for p in 0..2 {
        let name = PEOPLE[p];
        let (dir, link, ledger, obs) = (
            dirs[p].clone(),
            run.link(name, Via::Vpn),
            ledger.clone(),
            run.obs.clone(),
        );
        let them = Contact {
            name: PEOPLE[1 - p].into(),
            key: keys[1 - p],
        };
        let times: Vec<Duration> = (0..rng.random_range(2..5))
            .map(|_| Duration::from_millis(rng.random_range(0..until.as_millis() as u64)))
            .collect();
        let file = file.clone();
        run.sim.client(
            name,
            homed(name, async move {
                let me = Identity::load_or_create(&dir)?;
                let mut times = times;
                times.sort();
                // Messages left for the other, at random times through the
                // flood.
                for (n, at) in times.into_iter().enumerate() {
                    tokio::time::sleep_until(
                        tokio::time::Instant::now() + at.saturating_sub(sim_now()),
                    )
                    .await;
                    let text = format!("NOTE-{seed}-{p}-{n}");
                    obs.lock()
                        .unwrap()
                        .markers
                        .push((text.clone(), text.clone().into_bytes()));
                    let mut quiet = |_, _| {};
                    let leave =
                        mailbox::leave(&link, &me, &them, Content::Message(&text), &mut quiet);
                    if timed(&ledger, &obs, format!("{p} leaves {n}"), leave)
                        .await
                        .is_ok()
                    {
                        ledger.lock().unwrap().left.push(text);
                    }
                }
                // A file with a code, during the flood: the first opens,
                // the second joins.
                tokio::time::sleep_until(
                    tokio::time::Instant::now() + file_at.saturating_sub(sim_now()),
                )
                .await;
                if p == 0 {
                    let l2 = ledger.clone();
                    let send = async {
                        let (code, waiting) = link.open().await?;
                        l2.lock().unwrap().code = Some(code.to_string());
                        let mut s = waiting.establish().await?;
                        let source = Source::Bytes {
                            name: "f.bin".into(),
                            data: file.clone().into(),
                        };
                        transfer::send(&mut s, &source, &mut |_, _| {}).await
                    };
                    let _ = timed(&ledger, &obs, "send a file".into(), send).await;
                } else {
                    let code = loop {
                        if let Some(c) = ledger.lock().unwrap().code.clone() {
                            break c;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    };
                    let l2 = ledger.clone();
                    let receive = async {
                        let (mut s, offer) = link.join(&cloak_send::Code::parse(&code)?).await?;
                        let got =
                            transfer::receive_to_memory(&mut s, &offer, 1 << 20, &mut |_, _| {})
                                .await?;
                        l2.lock().unwrap().received = Some(got);
                        Ok(())
                    };
                    let _ = timed(&ledger, &obs, "receive a file".into(), receive).await;
                }
                if p == 0 {
                    ledger.lock().unwrap().file = Some(file);
                }
                // Once both are done leaving, and the flood is over:
                // collect what the other left.
                ledger.lock().unwrap().done += 1;
                while ledger.lock().unwrap().done < 2 || sim_now() < until {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                let mut choose = |_: &mailbox::Header| Ok(Choice::Memory(1 << 20));
                let mut quiet = |_, _| {};
                let collect = mailbox::collect(&link, &me, &them, &dir, &mut choose, &mut quiet);
                if let Ok(got) = timed(&ledger, &obs, format!("{p} collects"), collect).await {
                    for item in got {
                        let text =
                            String::from_utf8_lossy(item.data.as_deref().unwrap_or_default());
                        ledger.lock().unwrap().got.push(text.into_owned());
                    }
                }
                Ok(())
            }),
        );
    }
    let work_before = cloak_send::net::work_done();
    run.run(vec![])?;
    let work = cloak_send::net::work_done() - work_before;

    let conns = checks::relayed(&run);
    let demanded: u64 = run
        .obs
        .lock()
        .unwrap()
        .probes
        .iter()
        .map(|p| p.demanded())
        .sum();
    let l = ledger.lock().unwrap();
    note(
        &run.obs,
        format!(
            "{} flood requests, {demanded} challenges, {work} hashes",
            l.floods
        ),
    );
    if demanded == 0 {
        return Err(format!(
            "flood_never_starves_others: the flood ({} requests) never loaded the relay",
            l.floods
        ));
    }
    for (what, took, r) in &l.ops {
        if let Err(e) = r {
            return Err(format!("flood_never_starves_others: {what} failed: {e}"));
        }
        if *took > BOUND {
            return Err(format!(
                "flood_never_starves_others: {what} took {took:?}, over {BOUND:?}"
            ));
        }
    }
    if l.received.is_none() || l.received != l.file {
        return Err("flood_never_starves_others: the file didn't arrive".into());
    }
    let mut left = l.left.clone();
    let mut got = l.got.clone();
    left.sort();
    got.sort();
    if left != got {
        return Err(format!(
            "flood_never_starves_others: {} messages left, {} collected",
            left.len(),
            got.len()
        ));
    }
    // The honest side's connections: through the exits.
    let honest = conns
        .iter()
        .filter(|c| {
            run.sim
                .reverse_lookup(c.peer.ip())
                .is_some_and(|h| run.exits.contains(&h))
        })
        .count()
        .max(1) as u64;
    let most = 2 * (1u64 << guard::MAX_BITS);
    if work / honest > most {
        return Err(format!(
            "flood_never_starves_others: {work} hashes over {honest} connections"
        ));
    }
    drop(l);
    // The rest of the checks, once the flood's own verdict is in.
    checks::all(&run, &conns)?;
    Ok(run.digest())
}
