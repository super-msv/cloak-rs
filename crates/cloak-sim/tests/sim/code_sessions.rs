//! Code sessions: one side opens a code, the other joins; files and chats
//! over the relay, with cut and held links and relay restarts.
//!
//! Invariants: what arrives is exactly what was sent (a file whole, chat
//! lines in order, none twice, none made up); with no faults, everything
//! arrives; plus the privacy checks in `checks`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::chat::{self, Event};
use cloak_send::transfer::{self, Source};
use cloak_send::{Code, What};
use rand::Rng;

use crate::checks;
use crate::harness::{Net, Run, Via, homed, note, random_faults};

#[derive(Clone)]
enum Round {
    File(Vec<u8>),
    Chat(Vec<String>),
}

#[derive(Default)]
struct Outcome {
    /// What the receiver got in each round.
    files: Vec<(usize, Vec<u8>)>,
    lines: Vec<(usize, Vec<String>)>,
    /// Rounds that failed, on either side, and why.
    failed: Vec<(usize, &'static str, String)>,
}

const LIMIT: Duration = Duration::from_secs(15 * 60);

pub fn run(seed: u64) -> Result<String, String> {
    let latency = Duration::from_millis(1);
    let mut run = Run::new(
        "code",
        seed,
        Net {
            latency: (latency, Duration::from_millis(400)),
            exits: 2,
            tick: Duration::from_millis(50),
        },
        Duration::from_secs(4 * 3600),
    );
    run.relay(cloak_send::relay::STORAGE_MAX);
    let bob_via = match run.rng.random_range(0..3) {
        0 => Via::Vpn,
        1 => Via::Tor,
        _ => Via::Direct,
    };
    let alice = run.link("alice", Via::Vpn);
    let bob = run.link("bob", bob_via);

    let rounds: Vec<Round> = (0..run.rng.random_range(2..8))
        .map(|r| {
            if run.rng.random_bool(0.5) {
                let marker = format!("FILE-{seed}-{r}-the content itself ");
                let size = run.rng.random_range(0..200_000);
                let data: Vec<u8> = marker.bytes().cycle().take(size).collect();
                Round::File(data)
            } else {
                let n = run.rng.random_range(1..20);
                let lines = (0..n)
                    .map(|i| {
                        let len = run.rng.random_range(0..600);
                        format!("LINE-{seed}-{r}-{i}:{}", "x".repeat(len))
                    })
                    .collect();
                Round::Chat(lines)
            }
        })
        .collect();
    {
        let mut obs = run.obs.lock().unwrap();
        for (r, round) in rounds.iter().enumerate() {
            match round {
                Round::File(d) if d.len() >= 40 => {
                    obs.markers.push((format!("file {r}"), d[..40].to_vec()))
                }
                Round::File(_) => {}
                Round::Chat(lines) => {
                    for (i, l) in lines.iter().enumerate() {
                        obs.markers
                            .push((format!("chat line {r}/{i}"), l.as_bytes().to_vec()));
                    }
                }
            }
        }
    }

    let gaps: Vec<u64> = rounds.iter().map(|_| run.rng.random_range(0..20)).collect();
    let codes: Arc<Mutex<Vec<Option<Code>>>> = Arc::new(Mutex::new(vec![None; rounds.len()]));
    let outcome: Arc<Mutex<Outcome>> = Arc::default();

    // Alice opens a code each round, and sends.
    let (r2, c2, o2, obs) = (
        rounds.clone(),
        codes.clone(),
        outcome.clone(),
        run.obs.clone(),
    );
    run.sim.client(
        "alice",
        homed("alice", async move {
            for (i, (round, gap)) in r2.into_iter().zip(gaps).enumerate() {
                let result = tokio::time::timeout(LIMIT, async {
                    let (code, waiting) = alice.open().await?;
                    c2.lock().unwrap()[i] = Some(code);
                    let mut session = waiting.establish().await?;
                    match round {
                        Round::File(data) => {
                            let source = Source::Bytes {
                                name: format!("f{i}.bin"),
                                data: data.into(),
                            };
                            transfer::send(&mut session, &source, &mut |_, _| {}).await
                        }
                        Round::Chat(lines) => {
                            cloak_send::offer_chat(&mut session).await?;
                            let (tx, rx) = tokio::sync::mpsc::channel(64);
                            let chat = chat::run(session, rx, |_| {});
                            let feed = async move {
                                for l in lines {
                                    let _ = tx.send(l).await;
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                }
                            };
                            let (r, ()) = tokio::join!(chat, feed);
                            r
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| Err("timed out".into()));
                note(
                    &obs,
                    format!("alice round {i}: {:?}", result.as_ref().err()),
                );
                if let Err(e) = result {
                    o2.lock().unwrap().failed.push((i, "alice", e));
                }
                tokio::time::sleep(Duration::from_secs(gap)).await;
            }
            Ok(())
        }),
    );

    // Bob joins each round's code, and receives.
    let (c3, o3, obs, n) = (codes, outcome.clone(), run.obs.clone(), rounds.len());
    run.sim.client(
        "bob",
        homed("bob", async move {
            for i in 0..n {
                let result = tokio::time::timeout(LIMIT, async {
                    let code = loop {
                        if let Some(c) = c3.lock().unwrap()[i].clone() {
                            break c;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    };
                    let (mut session, offer) = bob.join(&code).await?;
                    match offer.what {
                        What::File => {
                            let data = transfer::receive_to_memory(
                                &mut session,
                                &offer,
                                1 << 20,
                                &mut |_, _| {},
                            )
                            .await?;
                            o3.lock().unwrap().files.push((i, data));
                            Ok(())
                        }
                        What::Chat => {
                            cloak_send::accept_chat(&mut session).await?;
                            let (_tx, rx) = tokio::sync::mpsc::channel(1);
                            let got = Arc::new(Mutex::new(Vec::new()));
                            let g = got.clone();
                            let r = chat::run(session, rx, move |e| {
                                if let Event::Message(m) = e {
                                    g.lock().unwrap().push(m);
                                }
                            })
                            .await;
                            let lines = got.lock().unwrap().clone();
                            o3.lock().unwrap().lines.push((i, lines));
                            r
                        }
                        w => Err(format!("unexpected offer {w:?}")),
                    }
                })
                .await
                .unwrap_or_else(|_| Err("timed out".into()));
                note(&obs, format!("bob round {i}: {:?}", result.as_ref().err()));
                if let Err(e) = result {
                    o3.lock().unwrap().failed.push((i, "bob", e));
                }
            }
            Ok(())
        }),
    );

    let faults = random_faults(
        &mut run,
        Duration::from_secs(90),
        Duration::from_secs(40),
        &["alice", "bob"],
        &[],
        true,
    );
    let calm = faults.is_empty();
    run.run(faults)?;

    // What arrived is what was sent.
    let outcome = outcome.lock().unwrap();
    for (i, data) in &outcome.files {
        match &rounds[*i] {
            Round::File(sent) if sent == data => {}
            _ => return Err(format!("exactly_what_was_sent: round {i}'s file differs")),
        }
    }
    for (i, got) in &outcome.lines {
        let Round::Chat(sent) = &rounds[*i] else {
            return Err(format!("exactly_what_was_sent: round {i} wasn't a chat"));
        };
        if got.len() > sent.len() || got[..] != sent[..got.len()] {
            return Err(format!(
                "exactly_what_was_sent: round {i}'s chat lines differ (got {}, sent {})",
                got.len(),
                sent.len()
            ));
        }
        let complete = !outcome.failed.iter().any(|(r, _, _)| r == i);
        if calm && complete && got.len() != sent.len() {
            return Err(format!(
                "liveness: round {i} lost chat lines with no faults"
            ));
        }
    }
    if calm && !outcome.failed.is_empty() {
        return Err(format!("liveness: with no faults, {:?}", outcome.failed));
    }
    drop(outcome);
    if std::env::var("SIM_DEBUG").is_ok() {
        for l in &run.obs.lock().unwrap().trace {
            eprintln!("{l}");
        }
    }
    checks::all(&run, &checks::relayed(&run))?;
    Ok(run.digest())
}
