//! Traffic analysis: a live chat with a code, with cover traffic on
//! either side or both (at a random rate), lines typed at random moments,
//! some longer than a small frame holds; then, now and then, a file sent
//! with its total padded (`cloak send --pad`).
//!
//! Invariants, besides the privacy checks in `checks` (among them
//! `wire_sizes_bucketed`: every frame on the relay is one of the wire
//! sizes):
//! - `cover_discarded`: each side hears exactly the other's lines, in
//!   order: no cover frame comes out as a message.
//! - `cover_indistinguishable`: with cover traffic on, a side's frames
//!   are all 256 bytes but one per long line (over 237 bytes, the limit
//!   the docs give), and there are more of them than lines (the cover);
//!   without it, exactly one per line, besides the offer and leaving.
//! - `padded_total`: a padded file arrives whole, and the frames it took
//!   follow from its Padmé size alone.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_send::chat::{self, Event};
use cloak_send::transfer::{self, Source};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::checks;
use crate::harness::{Net, Run, Via, homed, note};

#[derive(Default)]
struct Ledger {
    code: Option<String>,
    /// Lines typed, by side (0 the host, 1 the guest).
    typed: [Vec<String>; 2],
    /// Lines heard, by side.
    heard: [Vec<String>; 2],
    /// The file's code, and what was sent and received.
    file_code: Option<String>,
    file: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

/// Lines a side types: short mostly, now and then over a small frame.
fn lines(rng: &mut StdRng, seed: u64, side: usize) -> Vec<(Duration, String)> {
    (0..rng.random_range(1..12))
        .map(|i| {
            let at = Duration::from_millis(rng.random_range(0..120_000));
            let long = rng.random_bool(0.15);
            let pad = if long {
                rng.random_range(240..3000)
            } else {
                rng.random_range(0..200)
            };
            (at, format!("LINE-{seed}-{side}-{i} {}", "z".repeat(pad)))
        })
        .collect()
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut run = Run::new(
        "traffic",
        seed,
        Net {
            latency: (Duration::from_millis(1), Duration::from_millis(200)),
            exits: 3,
            tick: Duration::from_millis(20),
        },
        Duration::from_secs(3600),
    );
    run.relay(cloak_send::relay::STORAGE_MAX);
    let ledger: Arc<Mutex<Ledger>> = Arc::default();
    let mut rng = StdRng::seed_from_u64(run.rng.random());
    let cover: [Option<Duration>; 2] = [0, 1].map(|_| {
        rng.random_bool(0.8)
            .then(|| Duration::from_millis(rng.random_range(300..3000)))
    });
    let typed = [lines(&mut rng, seed, 0), lines(&mut rng, seed, 1)];
    let file = rng.random_bool(0.5).then(|| {
        (0..rng.random_range(1..300_000))
            .map(|i| (i % 253) as u8)
            .collect::<Vec<u8>>()
    });
    {
        let mut obs = run.obs.lock().unwrap();
        for side in &typed {
            for (_, t) in side {
                let marker = t.split(' ').next().unwrap().to_string();
                obs.markers.push((marker.clone(), marker.into_bytes()));
            }
        }
    }
    note(&run.obs, format!("cover {cover:?}"));

    for side in 0..2 {
        let name = ["ana", "ben"][side];
        let (link, ledger, obs) = (run.link(name, Via::Vpn), ledger.clone(), run.obs.clone());
        let mine = typed[side].clone();
        let theirs = typed[1 - side].len();
        let every = cover[side];
        let file = file.clone();
        run.sim.client(
            name,
            homed(name, async move {
                let session = if side == 0 {
                    let (code, waiting) = link.open().await?;
                    ledger.lock().unwrap().code = Some(code.to_string());
                    let mut s = waiting.establish().await?;
                    cloak_send::offer_chat(&mut s).await?;
                    s
                } else {
                    let code = loop {
                        if let Some(c) = ledger.lock().unwrap().code.clone() {
                            break c;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    };
                    let (mut s, _) = link.join(&cloak_send::Code::parse(&code)?).await?;
                    cloak_send::accept_chat(&mut s).await?;
                    s
                };
                let (tx, rx) = tokio::sync::mpsc::channel(64);
                let l2 = ledger.clone();
                tokio::spawn(async move {
                    let start = tokio::time::Instant::now();
                    let mut mine = mine;
                    mine.sort();
                    for (at, line) in mine {
                        tokio::time::sleep_until(start + at).await;
                        l2.lock().unwrap().typed[side].push(line.clone());
                        if tx.send(line).await.is_err() {
                            return;
                        }
                    }
                    // The host leaves once it has heard everything; the
                    // guest stays until then.
                    loop {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        if side == 0 && l2.lock().unwrap().heard[0].len() >= theirs {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                    }
                });
                let l3 = ledger.clone();
                chat::run_with(session, rx, every, move |e| {
                    if let Event::Message(m) = e {
                        l3.lock().unwrap().heard[side].push(m);
                    }
                })
                .await?;
                note(&obs, format!("{name} left the chat"));
                // Then a padded file, from the host.
                let Some(content) = file else { return Ok(()) };
                if side == 0 {
                    let (code, waiting) = link.open().await?;
                    ledger.lock().unwrap().file_code = Some(code.to_string());
                    let mut s = waiting.establish().await?;
                    s.pad_total(true);
                    let source = Source::Bytes {
                        name: "f.bin".into(),
                        data: content.clone().into(),
                    };
                    transfer::send(&mut s, &source, &mut |_, _| {}).await?;
                    ledger.lock().unwrap().file = Some((content, None));
                } else {
                    let code = loop {
                        if let Some(c) = ledger.lock().unwrap().file_code.clone() {
                            break c;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    };
                    let (mut s, offer) = link.join(&cloak_send::Code::parse(&code)?).await?;
                    let got = transfer::receive_to_memory(&mut s, &offer, 1 << 20, &mut |_, _| {})
                        .await?;
                    let mut got = Some(got);
                    while got.is_some() {
                        if let Some((_, r)) = &mut ledger.lock().unwrap().file {
                            *r = got.take();
                        }
                        if got.is_some() {
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                    }
                }
                Ok(())
            }),
        );
    }
    run.run(vec![])?;

    let conns = checks::relayed(&run);
    checks::all(&run, &conns)?;
    let l = ledger.lock().unwrap();
    for side in 0..2 {
        if l.heard[side] != l.typed[1 - side] {
            return Err(format!(
                "cover_discarded: side {side} heard {} lines of {}",
                l.heard[side].len(),
                l.typed[1 - side].len()
            ));
        }
    }
    // The chat's channel: the first one; the host's frames are inbound on
    // its connection, the guest's on the other.
    let chats: Vec<&checks::Relayed> = conns
        .iter()
        .filter(|c| {
            let path = checks::route(&c.path);
            path.ends_with("/send") || path.ends_with("/receive")
        })
        .take(2)
        .collect();
    for c in &chats {
        let side = usize::from(checks::route(&c.path).ends_with("/receive"));
        let frames: Vec<usize> = c
            .inbound
            .iter()
            .filter(|m| m.opcode == 2)
            .map(|m| m.data.len())
            .skip_while(|&n| !cloak_send::pad::is_wire_bucket(n))
            .collect();
        let typed = &l.typed[side];
        let long = typed.iter().filter(|t| t.len() > 237).count();
        let big = frames.iter().filter(|&&n| n != 256).count();
        if big != long {
            return Err(format!(
                "cover_indistinguishable: side {side}: {big} frames over 256 bytes for {long} long lines: {frames:?}"
            ));
        }
        // Besides the lines: the offer and leaving (the host), the answer
        // (the guest, who doesn't say it leaves when the host has).
        let besides = if side == 0 { 2 } else { 1 };
        let covers = frames.len() as i64 - (typed.len() + besides) as i64;
        match cover[side] {
            Some(_) if covers < 1 => {
                return Err(format!(
                    "cover_indistinguishable: side {side} sent no cover ({} frames, {} lines)",
                    frames.len(),
                    typed.len()
                ));
            }
            None if covers != 0 => {
                return Err(format!(
                    "cover_indistinguishable: side {side} sent {} frames for {} lines without cover",
                    frames.len(),
                    typed.len()
                ));
            }
            _ => {}
        }
    }
    if let Some((sent, got)) = &l.file {
        if got.as_ref() != Some(sent) {
            return Err("padded_total: the file didn't arrive whole".into());
        }
        let file_conn = conns
            .iter()
            .filter(|c| checks::route(&c.path).ends_with("/send"))
            .nth(1)
            .ok_or("padded_total: no channel for the file")?;
        let frames: Vec<usize> = file_conn
            .inbound
            .iter()
            .filter(|m| m.opcode == 2)
            .map(|m| m.data.len())
            .skip_while(|&n| !cloak_send::pad::is_wire_bucket(n))
            .collect();
        // The offer, the content and its padding, the checksum.
        let target = cloak_send::pad::item_size(sent.len() as u64, u64::MAX) as usize;
        let max = cloak_send::session::FRAME_MAX;
        let mut expect = vec![256];
        expect.extend(std::iter::repeat_n(cloak_send::pad::WIRE_MAX, target / max));
        if !target.is_multiple_of(max) {
            expect.push(cloak_send::pad::wire_bucket(1 + target % max + 2 + 16));
        }
        expect.push(256);
        if frames != expect {
            return Err(format!(
                "padded_total: {} bytes went as {frames:?}, not {expect:?}",
                sent.len()
            ));
        }
    }
    drop(l);
    Ok(run.digest())
}
