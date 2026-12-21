//! Two sides and a relay, on this machine.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cloak_send::chat::{self, Event};
use cloak_send::transfer::{self, Source, Target};
use cloak_send::{Code, Link, RelayUrl, Route, What};

async fn relay() -> (Link, Arc<Mutex<Vec<u8>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tap = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(cloak_send::relay::serve_tapped(listener, Some(tap.clone())));
    let url = RelayUrl::parse(&format!("ws://{addr}")).unwrap();
    (Link::new(url, Route::Direct), tap)
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cloak-send-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Sends `source`; the receiver saves it to `output`. Both results.
async fn transfer(
    link: &Link,
    source: Source,
    output: &Path,
) -> (Result<(), String>, Result<(), String>) {
    let (code, waiting) = link.open().await.unwrap();
    let sender = tokio::spawn(async move {
        let mut session = waiting.establish().await?;
        transfer::send(&mut session, &source, &mut |_, _| {}).await
    });
    let (mut session, offer) = link.join(&code).await.unwrap();
    let target = Target::for_offer(&offer, Some(output)).unwrap();
    let received = transfer::receive(&mut session, &offer, &target, &mut |_, _| {}).await;
    (sender.await.unwrap(), received)
}

#[tokio::test]
async fn a_file() {
    let (link, tap) = relay().await;
    let dir = temp("file");
    let content = b"MARKER-the quick brown fox ".repeat(100);
    std::fs::write(dir.join("in.txt"), &content).unwrap();
    let (sent, received) = transfer(
        &link,
        Source::File(dir.join("in.txt")),
        &dir.join("out.txt"),
    )
    .await;
    sent.unwrap();
    received.unwrap();
    assert_eq!(std::fs::read(dir.join("out.txt")).unwrap(), content);
    assert!(!dir.join(".out.txt.cloak-part").exists());
    // The relay passed messages, none of them readable.
    let seen = tap.lock().unwrap();
    assert!(seen.len() > content.len());
    assert!(
        !seen.windows(6).any(|w| w == b"MARKER"),
        "plaintext through the relay"
    );
    assert!(
        !seen.windows(6).any(|w| w == b"in.txt"),
        "file name through the relay"
    );
}

#[tokio::test]
async fn a_big_file() {
    let (link, _) = relay().await;
    let dir = temp("big");
    let content: Vec<u8> = (0..5_000_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(dir.join("in.bin"), &content).unwrap();
    let (sent, received) = transfer(
        &link,
        Source::File(dir.join("in.bin")),
        &dir.join("out.bin"),
    )
    .await;
    sent.unwrap();
    received.unwrap();
    assert!(std::fs::read(dir.join("out.bin")).unwrap() == content);
}

#[tokio::test]
async fn bytes_in_memory() {
    let (link, _) = relay().await;
    for (limit, ok) in [(1 << 20, true), (10, false)] {
        let (code, waiting) = link.open().await.unwrap();
        let sender = tokio::spawn(async move {
            let mut session = waiting.establish().await?;
            let source = Source::Bytes {
                name: "note.txt".into(),
                data: bytes::Bytes::from_static(b"kept in memory"),
            };
            transfer::send(&mut session, &source, &mut |_, _| {}).await
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        assert_eq!((offer.name.as_str(), offer.size), ("note.txt", Some(14)));
        let got = transfer::receive_to_memory(&mut session, &offer, limit, &mut |_, _| {}).await;
        let sent = sender.await.unwrap();
        if ok {
            assert_eq!(got.unwrap(), b"kept in memory");
            sent.unwrap();
        } else {
            assert!(got.unwrap_err().contains("allowed in memory"));
            assert!(sent.unwrap_err().contains("declined"));
        }
    }
}

#[tokio::test]
async fn a_folder() {
    let (link, _) = relay().await;
    let dir = temp("folder");
    let src = dir.join("photos");
    std::fs::create_dir_all(src.join("2026/december")).unwrap();
    std::fs::write(src.join("a.txt"), "first").unwrap();
    std::fs::write(src.join("2026/december/b.txt"), "second").unwrap();
    let (sent, received) = transfer(&link, Source::Folder(src), &dir.join("copy")).await;
    sent.unwrap();
    received.unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("copy/a.txt")).unwrap(),
        "first"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("copy/2026/december/b.txt")).unwrap(),
        "second"
    );
}

#[tokio::test]
async fn the_wrong_code() {
    let (link, _) = relay().await;
    let (code, waiting) = link.open().await.unwrap();
    let sender = tokio::spawn(async move { waiting.establish().await.map(|_| ()) });
    let mut wrong = Code::random(code.channel);
    while wrong == code {
        wrong = Code::random(code.channel);
    }
    // Each wrong try is dropped, and the next one may try: after the
    // last, the code is spent.
    for _ in 0..cloak_send::guard::JOINS {
        let joined = link
            .join(&wrong)
            .await
            .err()
            .expect("joining with the wrong code works");
        assert!(joined.contains("don't match"), "{joined}");
    }
    let sent = sender.await.unwrap();
    let sent = sent.expect_err("sending to the wrong code works");
    assert!(sent.contains("don't match"), "{sent}");
}

/// Someone joining first with the wrong code (a typo, or a stranger
/// trying codes) doesn't burn it: the right receiver still gets through.
#[tokio::test]
async fn a_wrong_try_doesnt_burn_the_code() {
    let (link, _) = relay().await;
    let dir = temp("burn");
    let (code, waiting) = link.open().await.unwrap();
    let sender = tokio::spawn(async move {
        let mut session = waiting.establish().await?;
        let source = Source::Bytes {
            name: "a.txt".into(),
            data: b"still here".to_vec().into(),
        };
        transfer::send(&mut session, &source, &mut |_, _| {}).await
    });
    let mut wrong = Code::random(code.channel);
    while wrong == code {
        wrong = Code::random(code.channel);
    }
    let e = link.join(&wrong).await.err().unwrap();
    assert!(e.contains("don't match"), "{e}");
    // A stranger who joins and leaves at once doesn't burn it either.
    let url = RelayUrl::parse(&format!("ws://{}:{}", link.relay.host, link.relay.port)).unwrap();
    let ws = cloak_send::net::connect(
        &url,
        &Route::Direct,
        code.channel,
        cloak_send::relay::Role::Receive,
    )
    .await
    .unwrap();
    drop(ws);
    let (mut session, offer) = link.join(&code).await.unwrap();
    let target = Target::for_offer(&offer, Some(&dir.join("a.txt"))).unwrap();
    transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
        .await
        .unwrap();
    sender.await.unwrap().unwrap();
    assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"still here");
}

#[tokio::test]
async fn nobody_there() {
    let (link, _) = relay().await;
    let err = link.join(&Code::random(4242)).await.err().unwrap();
    assert!(err.contains("nobody is waiting"), "{err}");
}

#[tokio::test]
async fn declined() {
    let (link, _) = relay().await;
    let dir = temp("declined");
    std::fs::write(dir.join("in.txt"), "x").unwrap();
    let source = Source::File(dir.join("in.txt"));
    let (code, waiting) = link.open().await.unwrap();
    let sender = tokio::spawn(async move {
        let mut session = waiting.establish().await?;
        transfer::send(&mut session, &source, &mut |_, _| {}).await
    });
    let (mut session, offer) = link.join(&code).await.unwrap();
    assert_eq!(offer.what, What::File);
    assert_eq!(offer.name, "in.txt");
    assert_eq!(offer.size, Some(1));
    cloak_send::decline(&mut session).await.unwrap();
    let err = sender.await.unwrap().unwrap_err();
    assert!(err.contains("declined"), "{err}");
}

#[tokio::test]
async fn a_chat() {
    let (link, tap) = relay().await;
    let (code, waiting) = link.open().await.unwrap();
    let (host_tx, host_lines) = tokio::sync::mpsc::channel(4);
    let host = tokio::spawn(async move {
        let mut session = waiting.establish().await.unwrap();
        cloak_send::offer_chat(&mut session).await.unwrap();
        let mut heard = Vec::new();
        chat::run(session, host_lines, |e| heard.push(e))
            .await
            .unwrap();
        heard
    });
    let (mut session, offer) = link.join(&code).await.unwrap();
    assert_eq!(offer.what, What::Chat);
    cloak_send::accept_chat(&mut session).await.unwrap();
    let (guest_tx, guest_lines) = tokio::sync::mpsc::channel(4);
    let (heard_tx, mut heard_rx) = tokio::sync::mpsc::unbounded_channel();
    let guest = tokio::spawn(chat::run(session, guest_lines, move |e| {
        let _ = heard_tx.send(e);
    }));

    host_tx
        .send("SECRET hello from the host".into())
        .await
        .unwrap();
    assert_eq!(
        heard_rx.recv().await.unwrap(),
        Event::Message("SECRET hello from the host".into())
    );
    guest_tx.send("hi back \x1b[31m".into()).await.unwrap();
    // The guest leaves: the host hears its message, then that it left.
    drop(guest_tx);
    guest.await.unwrap().unwrap();
    let heard = host.await.unwrap();
    assert_eq!(
        heard,
        // The escape sequence is gone, payload and all.
        vec![Event::Message("hi back ".into()), Event::Left]
    );
    drop(host_tx);
    assert!(!tap.lock().unwrap().windows(6).any(|w| w == b"SECRET"));
}

/// What the relay passes on, by size only.
async fn measured() -> (Link, cloak_send::relay::Sizes) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sizes = cloak_send::relay::Sizes::default();
    tokio::spawn(cloak_send::relay::serve_measured(listener, sizes.clone()));
    let url = RelayUrl::parse(&format!("ws://{addr}")).unwrap();
    (Link::new(url, Route::Direct), sizes)
}

/// The messages that set up a session have fixed sizes of their own: the
/// key exchange (one each way), Noise's two, and the post-quantum
/// step's three.
const SETUP: usize = 7;

/// The sizes after the session's setup; panics if one isn't a wire
/// bucket.
fn after_setup(sizes: &cloak_send::relay::Sizes) -> Vec<usize> {
    let sizes = sizes.lock().unwrap().clone();
    let odd: Vec<usize> = sizes
        .iter()
        .copied()
        .filter(|&n| !cloak_send::pad::is_wire_bucket(n))
        .collect();
    assert_eq!(odd.len(), SETUP, "sizes that aren't buckets: {odd:?}");
    sizes
        .into_iter()
        .filter(|&n| cloak_send::pad::is_wire_bucket(n))
        .collect()
}

/// A chat with cover traffic on both sides: the relay sees only bucket
/// sizes, as many dummy messages as real ones look alike, and only the
/// real ones come out the other end.
#[tokio::test]
async fn a_chat_with_cover_traffic() {
    use std::time::Duration;
    let (link, sizes) = measured().await;
    let every = Some(Duration::from_millis(20));
    let (code, waiting) = link.open().await.unwrap();
    let (host_tx, host_lines) = tokio::sync::mpsc::channel(4);
    let host = tokio::spawn(async move {
        let mut session = waiting.establish().await.unwrap();
        cloak_send::offer_chat(&mut session).await.unwrap();
        let mut heard = Vec::new();
        chat::run_with(session, host_lines, every, |e| heard.push(e))
            .await
            .unwrap();
        heard
    });
    let (mut session, _) = link.join(&code).await.unwrap();
    cloak_send::accept_chat(&mut session).await.unwrap();
    let (guest_tx, guest_lines) = tokio::sync::mpsc::channel(4);
    let (heard_tx, mut heard_rx) = tokio::sync::mpsc::unbounded_channel();
    let guest = tokio::spawn(chat::run_with(session, guest_lines, every, move |e| {
        let _ = heard_tx.send(e);
    }));
    tokio::time::sleep(Duration::from_millis(300)).await;
    host_tx.send("first".into()).await.unwrap();
    assert_eq!(
        heard_rx.recv().await.unwrap(),
        Event::Message("first".into())
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    host_tx.send("second".into()).await.unwrap();
    assert_eq!(
        heard_rx.recv().await.unwrap(),
        Event::Message("second".into())
    );
    drop(guest_tx);
    guest.await.unwrap().unwrap();
    assert_eq!(host.await.unwrap(), vec![Event::Left]);
    let after = after_setup(&sizes);
    // The offer and its answer, then many frames: all of 256 bytes.
    let small = after.iter().filter(|&&n| n == 256).count();
    assert!(small > 10, "{after:?}");
    assert!(after.iter().all(|&n| n == 256), "{after:?}");
}

/// With `--pad`, two files of different sizes in one Padmé bucket look
/// the same on the wire, frame for frame; each arrives whole.
#[tokio::test]
async fn padded_totals_look_alike() {
    let dir = temp("padded");
    let mut seen = Vec::new();
    for len in [100_000usize, 100_300] {
        let (link, sizes) = measured().await;
        let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.join("in.bin"), &content).unwrap();
        let (code, waiting) = link.open().await.unwrap();
        let source = Source::File(dir.join("in.bin"));
        let sender = tokio::spawn(async move {
            let mut session = waiting.establish().await?;
            session.pad_total(true);
            assert!(session.pads_total());
            transfer::send(&mut session, &source, &mut |_, _| {}).await
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        let out = dir.join(format!("out-{len}.bin"));
        let target = Target::for_offer(&offer, Some(&out)).unwrap();
        transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
            .await
            .unwrap();
        sender.await.unwrap().unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), content);
        // The offer's frame says the name (the same) and the size, padded.
        seen.push(after_setup(&sizes));
    }
    assert_eq!(seen[0], seen[1]);
    // Padded to 100,352 bytes: one full frame, and the 34,836 left over in
    // the next, which is over 32 KiB so the largest size too.
    let full = seen[0]
        .iter()
        .filter(|&&n| n == cloak_send::pad::WIRE_MAX)
        .count();
    assert_eq!(full, 2);
}

mod contacts {
    use super::*;
    use cloak_send::contacts::{Contact, Identity};
    use std::time::Duration;

    /// Pairs two new identities over a code; each side's view of the other.
    async fn paired(link: &Link) -> (Identity, Contact, Identity, Contact) {
        let (alex, sam) = (Identity::generate(), Identity::generate());
        let (code, waiting) = link.open().await.unwrap();
        let alex2 = alex.clone();
        let opener = tokio::spawn(async move {
            let mut session = waiting.establish().await.unwrap();
            cloak_send::pair(&mut session, &alex2, true).await.unwrap()
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        assert_eq!(offer.what, What::Pair);
        let sam_saw = cloak_send::pair(&mut session, &sam, false).await.unwrap();
        let alex_saw = opener.await.unwrap();
        assert_eq!(&sam_saw, alex.public());
        assert_eq!(&alex_saw, sam.public());
        (
            alex,
            Contact {
                name: "sam".into(),
                key: alex_saw,
            },
            sam,
            Contact {
                name: "alex".into(),
                key: sam_saw,
            },
        )
    }

    #[tokio::test]
    async fn pair_then_send_without_a_code() {
        let (link, tap) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = paired(&link).await;
        let dir = temp("contact-send");
        std::fs::write(dir.join("notes.txt"), "PRIVATE notes").unwrap();

        // The receiver comes first and waits; the sender arrives later.
        let l = link.clone();
        let receiver = tokio::spawn(async move {
            let (mut session, _) = l.meet(&sam, &alex_contact).await.unwrap();
            let offer = cloak_send::read_offer(&mut session).await.unwrap();
            let out = temp("contact-recv").join("notes.txt");
            let target = Target::for_offer(&offer, Some(&out)).unwrap();
            transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
                .await
                .unwrap();
            std::fs::read_to_string(out).unwrap()
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (mut session, _) = link.meet(&alex, &sam_contact).await.unwrap();
        transfer::send(
            &mut session,
            &Source::File(dir.join("notes.txt")),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(receiver.await.unwrap(), "PRIVATE notes");
        assert!(!tap.lock().unwrap().windows(7).any(|w| w == b"PRIVATE"));
    }

    #[tokio::test]
    async fn chat_as_contacts() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = paired(&link).await;
        // Both run `cloak chat <name>` at about the same time.
        let l = link.clone();
        let other = tokio::spawn(async move { l.meet(&sam, &alex_contact).await.unwrap() });
        let (mut mine, i_lead) = link.meet(&alex, &sam_contact).await.unwrap();
        let (mut theirs, they_lead) = other.await.unwrap();
        assert_ne!(i_lead, they_lead, "exactly one side leads");
        let (leader, follower) = if i_lead {
            (&mut mine, &mut theirs)
        } else {
            (&mut theirs, &mut mine)
        };
        let offered = cloak_send::offer_chat(leader);
        let followed = async {
            let offer = cloak_send::read_offer(follower).await.unwrap();
            assert_eq!(offer.what, What::Chat);
            cloak_send::accept_chat(follower).await
        };
        let (a, b) = tokio::join!(offered, followed);
        a.unwrap();
        b.unwrap();
    }

    #[tokio::test]
    async fn an_impostor_is_refused() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, _) = paired(&link).await;
        // Mallory somehow learned their channel (it takes their shared
        // secret), and waits there pretending to be sam with her own key.
        let mallory = Identity::generate();
        let channel = cloak_send::contacts::channel(&alex, sam.public());
        let mut ws = cloak_send::net::connect_named(
            &link.relay,
            &link.route,
            &channel,
            cloak_send::relay::Role::Send,
        )
        .await
        .unwrap();
        let alex_key = *alex.public();
        // She takes the role sam would (the lower key leads), so neither
        // side waits on the other.
        let leads = sam.public() < alex.public();
        let impostor = tokio::spawn(async move {
            cloak_send::session::wait_paired(&mut ws, Duration::from_secs(10))
                .await
                .unwrap();
            cloak_send::Session::establish_known(ws, &mallory, &alex_key, leads)
                .await
                .map(|_| ())
        });
        let real = tokio::time::timeout(Duration::from_secs(20), link.meet(&alex, &sam_contact))
            .await
            .expect("alex waited forever")
            .map(|_| ());
        let err = real.expect_err("alex accepted mallory");
        assert!(err.contains("couldn't verify"), "{err}");
        assert!(impostor.await.unwrap().is_err());
    }

    /// A side that waited, then vanished without the relay knowing (its
    /// tunnel ended with its process), doesn't keep two contacts apart:
    /// whoever pairs with it gives up on it, and they meet.
    #[tokio::test]
    async fn a_side_that_vanished_doesnt_keep_them_apart() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = paired(&link).await;
        let channel = cloak_send::contacts::channel(&alex, sam.public());
        // Never read from or closed while they meet.
        let ghost = cloak_send::net::connect_named(
            &link.relay,
            &link.route,
            &channel,
            cloak_send::relay::Role::Send,
        )
        .await
        .unwrap();
        let l = link.clone();
        let other = tokio::spawn(async move { l.meet(&sam, &alex_contact).await });
        let mine = tokio::time::timeout(Duration::from_secs(90), link.meet(&alex, &sam_contact))
            .await
            .expect("they never met");
        mine.unwrap();
        other.await.unwrap().unwrap();
        drop(ghost);
    }
}

mod mailbox {
    use super::*;
    use cloak_send::contacts::{Contact, Identity};
    use cloak_send::mailbox::{self, Choice, Content};
    use std::time::Duration;

    fn two() -> (Identity, Contact, Identity, Contact) {
        let (alex, sam) = (Identity::generate(), Identity::generate());
        let sam_contact = Contact {
            name: "sam".into(),
            key: *sam.public(),
        };
        let alex_contact = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        (alex, sam_contact, sam, alex_contact)
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-mailbox-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn linked_devices_each_get_it() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        // sam's second device, linked over a code.
        let (code, waiting) = link.open().await.unwrap();
        let giver = tokio::spawn({
            let sam = sam.clone();
            let alex_contact = alex_contact.clone();
            async move {
                let mut session = waiting.establish().await.unwrap();
                cloak_send::give_device(&mut session, &sam, &[alex_contact]).await
            }
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        assert_eq!(offer.what, What::Device);
        let (sam2, contacts) = cloak_send::take_device(&mut session).await.unwrap();
        giver.await.unwrap().unwrap();
        assert_eq!(sam2.public(), sam.public());
        assert_eq!(contacts, std::slice::from_ref(&alex_contact));
        // The first device, now linked too (as `cloak devices link` saves it).
        let d1 = dir("device-1");
        sam2.save(&d1).unwrap();
        let sam1 = Identity::load_or_create(&d1).unwrap();
        assert!(sam1.linked());
        let d2 = dir("device-2");
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("for every device"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let mut memory = |_: &mailbox::Header| Ok(mailbox::Choice::Memory(1 << 20));
        for (me, d) in [(&sam1, &d1), (&sam2, &d2)] {
            let got = mailbox::collect(&link, me, &alex_contact, d, &mut memory, &mut |_, _| {})
                .await
                .unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data.as_deref(), Some(&b"for every device"[..]));
        }
        // Once each.
        let again = mailbox::collect(
            &link,
            &sam1,
            &alex_contact,
            &d1,
            &mut memory,
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(again.is_empty());
    }

    #[tokio::test]
    async fn the_relay_says_when_something_arrives() {
        use std::time::Duration;
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        // A notification waits a random while before it's acted on: here
        // at most 2 seconds, at least one.
        mailbox::set_fetch_delay(Duration::from_secs(2));
        let started = std::time::Instant::now();
        let mut watcher = mailbox::Watcher::open(&link, &sam, &alex_contact)
            .await
            .unwrap();
        let wait = tokio::spawn(async move {
            assert!(
                watcher
                    .changed(Duration::from_secs(60), mailbox::Pace::Background)
                    .await
            )
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!wait.is_finished(), "nothing has arrived yet");
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("hi"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let left = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("told at once")
            .unwrap();
        assert!(left.elapsed() >= Duration::from_millis(900));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// News isn't lost when a wait is given up while its fetch delay runs
    /// (a chat screen waits on other things too).
    #[tokio::test]
    async fn news_survives_a_dropped_wait() {
        use std::time::Duration;
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        mailbox::set_fetch_delay(Duration::from_secs(2));
        let mut watcher = mailbox::Watcher::open(&link, &sam, &alex_contact)
            .await
            .unwrap();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("hi"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        // Long enough to hear the news, too short for its delay.
        let first = tokio::time::timeout(
            Duration::from_millis(500),
            watcher.changed(Duration::from_secs(60), mailbox::Pace::Background),
        )
        .await;
        assert!(first.is_err(), "the delay is at least a second");
        let again = tokio::time::timeout(
            Duration::from_secs(5),
            watcher.changed(Duration::from_secs(60), mailbox::Pace::Background),
        )
        .await
        .expect("the news was kept");
        assert!(again);
    }

    #[tokio::test]
    async fn replies_name_the_message_they_answer() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        let d = dir("replies");
        mailbox::leave_as(
            &link,
            &alex,
            &sam_contact,
            Content::Message("plan?"),
            Some("root1"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Reply("in the thread", "root1"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(
            mailbox::leave(
                &link,
                &alex,
                &sam_contact,
                Content::Reply("x", "not an id!"),
                &mut |_, _| {}
            )
            .await
            .is_err()
        );
        let got = mailbox::collect(
            &link,
            &sam,
            &alex_contact,
            &d,
            &mut |_| Ok(Choice::Memory(65_536)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].header.id, "root1");
        assert_eq!(got[0].header.offer.reply_to, None);
        assert_eq!(got[1].header.offer.reply_to.as_deref(), Some("root1"));
        assert_eq!(got[1].data.as_deref(), Some(&b"in the thread"[..]));
    }

    #[tokio::test]
    async fn leave_then_collect() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        let d = dir("collect");
        let file = Source::Bytes {
            name: "notes.txt".into(),
            data: vec![7u8; 200_000].into(),
        };
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("are you there?"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Source(&file),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        // Nothing for alex from sam; and sam's own mailbox to alex is separate.
        let none = mailbox::collect(
            &link,
            &alex,
            &sam_contact,
            &d,
            &mut |_| Ok(Choice::Discard),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(none.is_empty());

        let saved = d.join("notes.txt");
        let target = saved.clone();
        let got = mailbox::collect(
            &link,
            &sam,
            &alex_contact,
            &d,
            &mut |h| {
                Ok(match h.offer.what {
                    What::Message => Choice::Memory(65_536),
                    _ => Choice::Save(Target::File(target.clone())),
                })
            },
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].data.as_deref(), Some(&b"are you there?"[..]));
        assert_eq!(got[1].header.offer.name, "notes.txt");
        assert_eq!(std::fs::read(&saved).unwrap(), vec![7u8; 200_000]);
        // Collected items are gone.
        let again = mailbox::collect(
            &link,
            &sam,
            &alex_contact,
            &d,
            &mut |_| Ok(Choice::Discard),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(again.is_empty());
    }

    #[tokio::test]
    async fn left_for_later() {
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        let d = dir("later");
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("one"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let first = mailbox::collect(
            &link,
            &sam,
            &alex_contact,
            &d,
            &mut |_| Ok(Choice::Leave),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(first.is_empty());
        let second = mailbox::collect(
            &link,
            &sam,
            &alex_contact,
            &d,
            &mut |_| Ok(Choice::Memory(100)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(second[0].data.as_deref(), Some(&b"one"[..]));
    }

    #[tokio::test]
    async fn only_the_recipient_can_read_it() {
        let (link, tap) = relay().await;
        let (alex, sam_contact, _sam, _) = two();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("PRIVATE"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        // Someone else with alex as a contact finds nothing: the mailbox is
        // named by sam's and alex's shared secret.
        let mallory = Identity::generate();
        let alex_contact = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        let got = mailbox::collect(
            &link,
            &mallory,
            &alex_contact,
            &dir("mallory"),
            &mut |_| Ok(Choice::Memory(100)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(got.is_empty());
        assert!(!tap.lock().unwrap().windows(7).any(|w| w == b"PRIVATE"));
    }

    #[tokio::test]
    async fn forward_secret_once_prekeys_are_left() {
        let (link, tap) = relay().await;
        let (da, ds) = (dir("fs-alex"), dir("fs-sam"));
        let alex = Identity::load_or_create(&da).unwrap();
        let sam = Identity::load_or_create(&ds).unwrap();
        let sam_contact = Contact {
            name: "sam".into(),
            key: *sam.public(),
        };
        let alex_contact = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        let mut memory = |_: &mailbox::Header| Ok(Choice::Memory(1 << 20));
        let mut send_and_read = async |text: &str| {
            mailbox::leave(
                &link,
                &alex,
                &sam_contact,
                Content::Message(text),
                &mut |_, _| {},
            )
            .await
            .unwrap();
            let got =
                mailbox::collect(&link, &sam, &alex_contact, &ds, &mut memory, &mut |_, _| {})
                    .await
                    .unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data.as_deref(), Some(text.as_bytes()));
            got[0].forward_secret
        };
        // Before sam has left any prekeys: the long-term key alone.
        assert!(!send_and_read("SECRET one").await);
        // That collect left them (as pairing does): from now on, forward
        // secret.
        assert!(send_and_read("SECRET two").await);
        assert!(send_and_read("SECRET three").await);
        assert!(!tap.lock().unwrap().windows(6).any(|w| w == b"SECRET"));
    }

    /// `cloak receive --from`, as the library does it: what came, and
    /// how long it took.
    async fn wait_for(
        link: &Link,
        me: &Identity,
        from: &Contact,
        d: &Path,
    ) -> (cloak_send::Incoming, Duration, bool) {
        let started = std::time::Instant::now();
        let mut waited = false;
        let got = link
            .wait_for(
                me,
                from,
                d,
                &mut |_| Ok(Choice::Memory(1 << 20)),
                &mut |_, _| {},
                &mut || waited = true,
            )
            .await
            .unwrap();
        (got, started.elapsed(), waited)
    }

    fn texts(items: &[mailbox::Collected]) -> Vec<String> {
        items
            .iter()
            .map(|c| String::from_utf8_lossy(c.data.as_deref().unwrap_or_default()).into_owned())
            .collect()
    }

    /// A sender waiting with `send --wait` is met even with something old
    /// in the mailbox (it used to send the receiver away, leaving the
    /// sender waiting), and first: the mailbox after the transfer.
    #[tokio::test]
    async fn a_waiting_sender_goes_first_even_with_an_old_item() {
        let (link, _) = relay().await;
        let (alex, sam_contact, _, sam, alex_contact, ds) = two_in("wait-for-old");
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("old news"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let l = link.clone();
        let sender = tokio::spawn(async move {
            let (mut session, _) = l.meet(&alex, &sam_contact).await.unwrap();
            let source = Source::Bytes {
                name: "big.bin".into(),
                data: vec![1u8; 100_000].into(),
            };
            transfer::send(&mut session, &source, &mut |_, _| {}).await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (got, _, waited) = wait_for(&link, &sam, &alex_contact, &ds).await;
        assert!(!waited);
        let (mut session, offer) = got.live.expect("the waiting sender");
        assert_eq!(offer.name, "big.bin");
        let out = dir("wait-for-old-out").join("big.bin");
        let target = Target::for_offer(&offer, Some(&out)).unwrap();
        transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
            .await
            .unwrap();
        sender.await.unwrap().unwrap();
        assert_eq!(std::fs::read(out).unwrap().len(), 100_000);
        // Then the rest of the mailbox: nothing lost.
        assert!(got.more);
        let mut all = texts(&got.left);
        all.extend(texts(&collect_all(&link, &sam, &alex_contact, &ds).await));
        assert_eq!(all, ["old news"]);
    }

    /// With something in the mailbox and nobody sending, it returns what
    /// was there, without waiting for them.
    #[tokio::test]
    async fn something_left_and_nobody_sending_returns_it() {
        let (link, _) = relay().await;
        let (alex, sam_contact, _, sam, alex_contact, ds) = two_in("wait-for-left");
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("left"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let (got, took, waited) = wait_for(&link, &sam, &alex_contact, &ds).await;
        assert!(!waited && got.live.is_none() && !got.more);
        assert_eq!(texts(&got.left), ["left"]);
        // Its mailboxes and pauses, not the sender grace (30 s).
        assert!(took < Duration::from_secs(20), "{took:?}");
    }

    /// With nothing, it waits (saying so) for whichever comes: here, a
    /// sender who comes later.
    #[tokio::test]
    async fn with_nothing_it_waits_for_them() {
        let (link, _) = relay().await;
        let (alex, sam_contact, _, sam, alex_contact, ds) = two_in("wait-for-later");
        let l = link.clone();
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (mut session, _) = l.meet(&alex, &sam_contact).await.unwrap();
            let source = Source::Bytes {
                name: "later.txt".into(),
                data: b"later".to_vec().into(),
            };
            transfer::send(&mut session, &source, &mut |_, _| {}).await
        });
        let (got, _, waited) = wait_for(&link, &sam, &alex_contact, &ds).await;
        let (mut session, offer) = got.live.expect("the sender");
        assert!(got.left.is_empty());
        let out = dir("wait-for-later-out").join("later.txt");
        let target = Target::for_offer(&offer, Some(&out)).unwrap();
        transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
            .await
            .unwrap();
        sender.await.unwrap().unwrap();
        // Either the collect was done and it said it waits, or the sender
        // came while it collected (and the rest is for later).
        assert!(waited || got.more);
    }

    /// Two people with folders, each the other's contact.
    fn two_in(name: &str) -> (Identity, Contact, PathBuf, Identity, Contact, PathBuf) {
        let (da, ds) = (dir(&format!("{name}-alex")), dir(&format!("{name}-sam")));
        let alex = Identity::load_or_create(&da).unwrap();
        let sam = Identity::load_or_create(&ds).unwrap();
        let sam_contact = Contact {
            name: "sam".into(),
            key: *sam.public(),
        };
        let alex_contact = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        (alex, sam_contact, da, sam, alex_contact, ds)
    }

    async fn collect_all(
        link: &Link,
        me: &Identity,
        from: &Contact,
        d: &Path,
    ) -> Vec<mailbox::Collected> {
        mailbox::collect(
            link,
            me,
            from,
            d,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await
        .unwrap()
    }

    /// Deleting for everyone: the note arrives, saying which messages,
    /// from whom.
    #[tokio::test]
    async fn deleting_for_everyone_says_which() {
        use cloak_send::unsend::Unsend;
        let (link, _) = relay().await;
        let (alex, sam_contact, sam, alex_contact) = two();
        let d = dir("unsend");
        let id = "a1b2c3d4".to_string();
        let note = Unsend::new(std::slice::from_ref(&id)).unwrap();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Unsend(&note),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let got = collect_all(&link, &sam, &alex_contact, &d).await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].header.offer.what, cloak_send::What::Delete);
        let read = Unsend::parse(got[0].data.as_deref().unwrap()).unwrap();
        assert_eq!(read.ids, vec![id]);
    }

    #[tokio::test]
    async fn disappearing_messages_are_agreed_in_band() {
        use cloak_send::timer;
        let (link, _) = relay().await;
        let (alex, sam_contact, da, sam, alex_contact, ds) = two_in("timer");
        mailbox::set_timer(&link, &alex, &sam_contact, &da, 3600)
            .await
            .unwrap();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("gone in an hour"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        // Even when told to leave everything, the change is taken.
        let got = mailbox::collect(
            &link,
            &sam,
            &alex_contact,
            &ds,
            &mut |_| Ok(Choice::Leave),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].header.offer.what, What::Timer);
        let s = timer::Setting::parse(got[0].data.as_deref().unwrap()).unwrap();
        assert_eq!(
            timer::notice("alex", s.secs),
            "alex set messages to disappear after 1 hour"
        );
        assert_eq!(timer::for_contact(&ds, alex.public()), 3600);
        let got = collect_all(&link, &sam, &alex_contact, &ds).await;
        assert_eq!(got[0].header.timer, 3600);
        assert_eq!(got[0].expires_at(), Some(got[0].header.at + 3600));
        // sam's replies carry it too; sam turns it off for both.
        mailbox::leave(
            &link,
            &sam,
            &alex_contact,
            Content::Message("ok"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        mailbox::set_timer(&link, &sam, &alex_contact, &ds, 0)
            .await
            .unwrap();
        let got = collect_all(&link, &alex, &sam_contact, &da).await;
        assert_eq!(got[0].expires_at(), Some(got[0].header.at + 3600));
        assert_eq!(got[1].header.offer.what, What::Timer);
        assert_eq!(timer::for_contact(&da, sam.public()), 0);
        assert!(
            mailbox::set_timer(&link, &sam, &alex_contact, &ds, 5)
                .await
                .is_err()
        );
    }

    /// Linking a device from one in use: until the new one has prekeys,
    /// items also have a slot for the long-term key; then each device has
    /// its own prekeys, and items are forward secret on both.
    #[tokio::test]
    async fn linked_devices_get_their_own_prekeys() {
        let (link, _) = relay().await;
        let (alex, sam_contact, da, sam1, alex_contact, d1) = two_in("linked-fs");
        collect_all(&link, &sam1, &alex_contact, &d1).await;
        let (code, waiting) = link.open().await.unwrap();
        let giver = tokio::spawn({
            let sam1 = sam1.clone();
            let alex_contact = alex_contact.clone();
            async move {
                let mut session = waiting.establish().await.unwrap();
                cloak_send::give_device(&mut session, &sam1, &[alex_contact]).await
            }
        });
        let (mut session, _) = link.join(&code).await.unwrap();
        let (sam2, _) = cloak_send::take_device(&mut session).await.unwrap();
        giver.await.unwrap().unwrap();
        let d2 = dir("linked-fs-2");
        sam2.save(&d2).unwrap();
        let sam2 = Identity::load_or_create(&d2).unwrap();
        let sam1 = sam1.as_linked();
        sam1.save(&d1).unwrap();
        // The first device says a device is being linked.
        collect_all(&link, &sam1, &alex_contact, &d1).await;
        let say = async |me: &Identity, text: &str| {
            mailbox::leave(
                &link,
                me,
                &sam_contact,
                Content::Message(text),
                &mut |_, _| {},
            )
            .await
            .unwrap()
        };
        say(&alex, "meanwhile").await;
        for (me, d) in [(&sam1, &d1), (&sam2, &d2)] {
            let got = collect_all(&link, me, &alex_contact, d).await;
            assert_eq!(got[0].data.as_deref(), Some(&b"meanwhile"[..]));
            assert!(!got[0].forward_secret);
        }
        // Each has prekeys now, and the first device knows the second.
        collect_all(&link, &sam1, &alex_contact, &d1).await;
        let alex = alex.in_dir(&dir("linked-fs-alex-again"));
        let _ = da;
        say(&alex, "now").await;
        for (me, d) in [(&sam1, &d1), (&sam2, &d2)] {
            let got = collect_all(&link, me, &alex_contact, d).await;
            assert_eq!(got[0].data.as_deref(), Some(&b"now"[..]));
            assert!(got[0].forward_secret);
        }
    }

    /// A backup restored elsewhere is the same person: it reads what was
    /// left for them, prekeys and all.
    #[tokio::test]
    async fn a_restored_backup_reads_what_was_left() {
        let (link, _) = relay().await;
        let (alex, sam_contact, _, sam, alex_contact, ds) = two_in("backup");
        collect_all(&link, &sam, &alex_contact, &ds).await;
        let mut contacts = cloak_send::contacts::Contacts::load(&ds).unwrap();
        contacts.add(alex_contact.clone());
        contacts.save().unwrap();
        let mut file = Vec::new();
        cloak_send::backup::write(&ds, "correct horse battery staple", &mut file).unwrap();
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("after the backup"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let elsewhere = dir("backup-restored");
        let got = cloak_send::backup::restore(
            &elsewhere,
            "correct horse battery staple",
            &mut &file[..],
            false,
        )
        .unwrap();
        assert_eq!(got.contacts, 1);
        let sam_again = Identity::load_or_create(&elsewhere).unwrap();
        assert_eq!(sam_again.public(), sam.public());
        let got = collect_all(&link, &sam_again, &alex_contact, &elsewhere).await;
        assert_eq!(got[0].data.as_deref(), Some(&b"after the backup"[..]));
        assert!(got[0].forward_secret);
    }

    /// Once alex has sent sam something, alex knows sam's post-quantum
    /// age key (it came with sam's prekeys), and seals with it.
    #[tokio::test]
    async fn sealed_post_quantum_for_a_contact() {
        use cloak_send::seal;
        let (link, _) = relay().await;
        let (alex, sam_contact, da, sam, alex_contact, ds) = two_in("seal-pq");
        let (_, pq) = seal::recipients_for(&da, &alex, &[sam_contact.key]);
        assert!(!pq, "not known yet");
        collect_all(&link, &sam, &alex_contact, &ds).await;
        mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Message("hi"),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let (to, pq) = seal::recipients_for(&da, &alex, &[sam_contact.key, *alex.public()]);
        assert!(pq);
        assert_eq!(to[0], seal::pq_recipient(&sam));
        let mut sealed = Vec::new();
        seal::seal_for(&to, &mut &b"quantum-safe"[..], &mut sealed).unwrap();
        for who in [&sam, &alex] {
            let mut out = Vec::new();
            seal::open(who, &mut || unreachable!(), &mut &sealed[..], &mut out).unwrap();
            assert_eq!(out, b"quantum-safe");
        }
    }

    #[tokio::test]
    async fn too_big() {
        let (link, _) = relay().await;
        let (alex, sam_contact, _, _) = two();
        let big = Source::Bytes {
            name: "big".into(),
            data: vec![0u8; mailbox::CONTENT_MAX as usize + 1].into(),
        };
        let err = mailbox::leave(
            &link,
            &alex,
            &sam_contact,
            Content::Source(&big),
            &mut |_, _| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("too big"), "{err}");
    }
}

mod share {
    use super::*;
    use cloak_send::share::{self, Event as ShareEvent, Side};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// An echo server; how many connections it got.
    async fn echo() -> (String, Arc<Mutex<usize>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let count = Arc::new(Mutex::new(0));
        let c = count.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                *c.lock().unwrap() += 1;
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        (addr, count)
    }

    /// A share of `target` between two sessions: the visitor's local port.
    async fn shared(link: &Link, target: String) -> (u16, Arc<Mutex<Vec<ShareEvent>>>) {
        let (code, waiting) = link.open().await.unwrap();
        tokio::spawn(async move {
            let mut session = waiting.establish().await.unwrap();
            cloak_send::offer_share(&mut session, "test").await.unwrap();
            share::run(session, Side::Sharer(target), &mut |_| {}).await
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        assert_eq!(offer.what, What::Share);
        cloak_send::accept_chat(&mut session).await.unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        tokio::spawn(async move {
            share::run(session, Side::Visitor(l), &mut move |e| {
                ev.lock().unwrap().push(e)
            })
            .await
        });
        (port, events)
    }

    #[tokio::test]
    async fn connections_go_both_ways_at_once() {
        let (link, _) = relay().await;
        let (target, count) = echo().await;
        let (port, _) = shared(&link, target).await;
        let mut clients = Vec::new();
        for i in 0..8u8 {
            clients.push(tokio::spawn(async move {
                let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                // Large enough for many frames, and different per connection.
                let data: Vec<u8> = (0..300_000u32).map(|n| (n as u8) ^ i).collect();
                let (mut r, mut w) = s.split();
                let writing = async {
                    w.write_all(&data).await.unwrap();
                    w.shutdown().await.unwrap(); // half-close: the echo still answers
                };
                let mut back = Vec::new();
                let reading = r.read_to_end(&mut back);
                let (_, read) = tokio::join!(writing, reading);
                read.unwrap();
                assert_eq!(back, data, "connection {i}");
            }));
        }
        for c in clients {
            c.await.unwrap();
        }
        assert_eq!(*count.lock().unwrap(), 8);
    }

    #[tokio::test]
    async fn nothing_listening_is_a_closed_connection() {
        let (link, _) = relay().await;
        // A port nothing listens on: one just let go. (Holding it bound
        // without listening refuses connections on Linux, but on macOS a
        // connection to it can hang.)
        let target = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let (port, _) = shared(&link, target).await;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = Vec::new();
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut buf))
                .await
                .expect("closed, not hanging");
        assert!(read.is_err() || buf.is_empty());
    }
}

mod resume {
    use super::*;
    use cloak_send::session::Kind;

    fn content() -> Vec<u8> {
        (0..3_000_000u32).map(|n| (n % 251) as u8).collect()
    }

    /// Receives into `out`; the first progress report.
    async fn receive_into(link: &Link, source: Source, out: &Path) -> Result<u64, String> {
        let (code, waiting) = link.open().await.unwrap();
        let sender = tokio::spawn(async move {
            let mut session = waiting.establish().await?;
            transfer::send(&mut session, &source, &mut |_, _| {}).await
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        assert!(offer.resume);
        let target = Target::File(out.to_path_buf());
        let mut first = None;
        transfer::receive(&mut session, &offer, &target, &mut |n, _| {
            first.get_or_insert(n);
        })
        .await?;
        sender.await.unwrap()?;
        Ok(first.unwrap_or(0))
    }

    #[tokio::test]
    async fn continues_where_it_stopped() {
        let (link, _) = relay().await;
        let dir = temp("resume");
        let data = content();
        std::fs::write(dir.join("big.bin"), &data).unwrap();
        std::fs::write(dir.join(".out.bin.cloak-part"), &data[..1_000_000]).unwrap();
        let first = receive_into(
            &link,
            Source::File(dir.join("big.bin")),
            &dir.join("out.bin"),
        )
        .await
        .unwrap();
        assert_eq!(first, 1_000_000, "it started at what was there");
        assert_eq!(std::fs::read(dir.join("out.bin")).unwrap(), data);
        assert!(!dir.join(".out.bin.cloak-part").exists());
    }

    #[tokio::test]
    async fn a_different_part_starts_over() {
        let (link, _) = relay().await;
        let dir = temp("resume-other");
        let data = content();
        std::fs::write(dir.join("big.bin"), &data).unwrap();
        std::fs::write(dir.join(".out.bin.cloak-part"), vec![7u8; 1_000_000]).unwrap();
        let first = receive_into(
            &link,
            Source::File(dir.join("big.bin")),
            &dir.join("out.bin"),
        )
        .await
        .unwrap();
        assert!(first < 1_000_000);
        assert_eq!(std::fs::read(dir.join("out.bin")).unwrap(), data);
    }

    #[tokio::test]
    async fn a_dropped_connection_keeps_what_arrived() {
        let (link, _) = relay().await;
        let dir = temp("resume-drop");
        let data = content();
        // A sender that stops partway.
        let (code, waiting) = link.open().await.unwrap();
        let partial = data[..500_000].to_vec();
        let sender = tokio::spawn(async move {
            let mut session = waiting.establish().await.unwrap();
            let offer = serde_json::json!({ "what": "file", "name": "big.bin", "size": 3_000_000, "resume": true });
            session
                .send(Kind::Offer, offer.to_string().as_bytes())
                .await
                .unwrap();
            let _ = session.recv().await.unwrap();
            for chunk in partial.chunks(50_000) {
                session.send(Kind::Data, chunk).await.unwrap();
            }
            session.close().await;
        });
        let (mut session, offer) = link.join(&code).await.unwrap();
        let target = Target::File(dir.join("out.bin"));
        let e = transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
            .await
            .unwrap_err();
        sender.await.unwrap();
        assert!(e.contains("receive it again"), "{e}");
        assert_eq!(
            std::fs::read(dir.join(".out.bin.cloak-part")).unwrap(),
            &data[..500_000]
        );
        // Again, from the real sender: it continues.
        std::fs::write(dir.join("big.bin"), &data).unwrap();
        let first = receive_into(
            &link,
            Source::File(dir.join("big.bin")),
            &dir.join("out.bin"),
        )
        .await
        .unwrap();
        assert_eq!(first, 500_000);
        assert_eq!(std::fs::read(dir.join("out.bin")).unwrap(), data);
    }
}

mod groups {
    use super::*;
    use cloak_send::contacts::{Contact, Contacts, Identity};
    use cloak_send::group::{self, Change};
    use cloak_send::mailbox;

    struct Person {
        me: Identity,
        dir: PathBuf,
    }

    fn person(name: &str) -> Person {
        let dir = temp(&format!("group-{name}"));
        Person {
            me: Identity::load_or_create(&dir).unwrap(),
            dir,
        }
    }

    fn knows(a: &Person, name: &str, b: &Person) {
        let mut list = Contacts::load(&a.dir).unwrap();
        list.add(Contact {
            name: name.into(),
            key: *b.me.public(),
        });
        list.save().unwrap();
    }

    async fn sync(link: &Link, p: &Person) -> Vec<Change> {
        group::sync(link, &p.dir, &p.me).await.unwrap()
    }

    async fn read(link: &Link, p: &Person) -> Vec<(String, String)> {
        group::collect(link, &p.dir, &p.me, None, false)
            .await
            .unwrap()
            .into_iter()
            .map(|i| (i.from, String::from_utf8(i.content).unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn members_introduced_by_whoever_adds_them() {
        let (link, _) = relay().await;
        let (alex, sam, jo) = (person("alex"), person("sam"), person("jo"));
        // alex knows both; sam and jo only know alex.
        knows(&alex, "sam", &sam);
        knows(&alex, "jo", &jo);
        knows(&sam, "alex", &alex);
        knows(&jo, "alex", &alex);
        let contacts = Contacts::load(&alex.dir).unwrap().list;
        group::create(&link, &alex.dir, &alex.me, "team", &contacts)
            .await
            .unwrap();
        assert_eq!(
            sync(&link, &sam).await,
            [Change::Joined("team".into(), "alex".into())]
        );
        assert_eq!(
            sync(&link, &jo).await,
            [Change::Joined("team".into(), "alex".into())]
        );
        for p in [&alex, &sam, &jo] {
            sync(&link, p).await;
        }
        let team = group::Groups::load(&sam.dir)
            .unwrap()
            .get("@team")
            .unwrap()
            .clone();
        group::post(&link, &sam.dir, &team, What::Message, "", b"hi all")
            .await
            .unwrap();
        assert_eq!(
            read(&link, &jo).await,
            [("sam (via alex)".to_string(), "hi all".to_string())]
        );
        assert_eq!(
            read(&link, &alex).await,
            [("sam".to_string(), "hi all".to_string())]
        );
        assert!(read(&link, &sam).await.is_empty(), "not your own back");
        assert!(read(&link, &jo).await.is_empty(), "once");

        // jo is removed: a new epoch, without jo.
        group::change(&link, &alex.dir, &alex.me, "team", &[], &[*jo.me.public()])
            .await
            .unwrap();
        assert_eq!(sync(&link, &sam).await, [Change::Members("team".into())]);
        assert_eq!(sync(&link, &jo).await, [Change::Removed("team".into())]);
        sync(&link, &alex).await;
        let team = group::Groups::load(&sam.dir)
            .unwrap()
            .get("team")
            .unwrap()
            .clone();
        assert_eq!(team.members().len(), 2);
        group::post(&link, &sam.dir, &team, What::Message, "", b"just us")
            .await
            .unwrap();
        assert_eq!(
            read(&link, &alex).await,
            [("sam".to_string(), "just us".to_string())]
        );
        assert!(read(&link, &jo).await.is_empty());
        assert!(group::Groups::load(&jo.dir).unwrap().get("team").is_none());
    }

    /// Two members of a group, each with the other's keys.
    async fn a_pair_group(link: &Link, name: &str) -> (Person, Person, group::Group) {
        let (alex, sam) = (person(&format!("{name}-a")), person(&format!("{name}-s")));
        knows(&alex, "sam", &sam);
        knows(&sam, "alex", &alex);
        let contacts = Contacts::load(&alex.dir).unwrap().list;
        group::create(link, &alex.dir, &alex.me, "pair", &contacts)
            .await
            .unwrap();
        sync(link, &sam).await;
        sync(link, &alex).await;
        let g = group::Groups::load(&alex.dir)
            .unwrap()
            .get("pair")
            .unwrap()
            .clone();
        (alex, sam, g)
    }

    /// Within an epoch, each item has its own key, deleted once read: a
    /// copy of a member's keys taken afterwards can't read it again.
    #[tokio::test]
    async fn read_items_cant_be_read_with_keys_taken_later() {
        let (link, _) = relay().await;
        let (alex, sam, g) = a_pair_group(&link, "ratchet").await;
        for text in ["one", "two"] {
            group::post(&link, &alex.dir, &g, What::Message, "", text.as_bytes())
                .await
                .unwrap();
        }
        let got: Vec<String> = read(&link, &sam).await.into_iter().map(|m| m.1).collect();
        assert_eq!(got, ["one", "two"]);
        // Someone copies sam's folder now, but for what sam remembers
        // having read: the keys for those are gone.
        std::fs::remove_file(sam.dir.join("seen.json")).unwrap();
        assert!(read(&link, &sam).await.is_empty());
        // What comes later still reads.
        group::post(&link, &alex.dir, &g, What::Message, "", b"three")
            .await
            .unwrap();
        let got: Vec<String> = read(&link, &sam).await.into_iter().map(|m| m.1).collect();
        assert_eq!(got, ["three"]);
    }

    /// A group's watcher hears a post (in an open chat, within seconds).
    #[tokio::test]
    async fn the_relay_says_when_a_group_post_arrives() {
        use std::time::Duration;
        let (link, _) = relay().await;
        let (alex, sam, _) = a_pair_group(&link, "watch").await;
        let g = group::Groups::load(&sam.dir)
            .unwrap()
            .get("pair")
            .unwrap()
            .clone();
        let mut watcher = mailbox::Watcher::open_group(&link, &g).await.unwrap();
        let g = group::Groups::load(&alex.dir)
            .unwrap()
            .get("pair")
            .unwrap()
            .clone();
        group::post(&link, &alex.dir, &g, What::Message, "", b"hi")
            .await
            .unwrap();
        let told = tokio::time::timeout(
            Duration::from_secs(5),
            watcher.changed(Duration::from_secs(60), mailbox::Pace::Chat),
        )
        .await
        .expect("told within seconds");
        assert!(told);
        assert!(watcher.is_open());
    }

    #[tokio::test]
    async fn a_group_timer_reaches_every_member() {
        use cloak_send::timer;
        let (link, _) = relay().await;
        let (alex, sam, g) = a_pair_group(&link, "timer").await;
        group::set_timer(&link, &alex.dir, &g, 86_400)
            .await
            .unwrap();
        assert_eq!(timer::for_group(&alex.dir, &g.id), 86_400);
        group::post(&link, &alex.dir, &g, What::Message, "", b"soon gone")
            .await
            .unwrap();
        let got = group::collect(&link, &sam.dir, &sam.me, None, true)
            .await
            .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].header.offer.what, What::Timer);
        let s = timer::Setting::parse(&got[0].content).unwrap();
        assert_eq!(
            timer::notice(&got[0].from, s.secs),
            "alex set messages to disappear after 1 day"
        );
        assert_eq!(timer::for_group(&sam.dir, &g.id), 86_400);
        assert_eq!(got[1].expires_at(), Some(got[1].header.at + 86_400));
    }

    #[tokio::test]
    async fn invites_only_from_contacts() {
        let (link, _) = relay().await;
        let (alex, sam) = (person("stranger"), person("target"));
        // alex has sam's key, but sam never paired with alex.
        knows(&alex, "sam", &sam);
        let contacts = Contacts::load(&alex.dir).unwrap().list;
        group::create(&link, &alex.dir, &alex.me, "spam", &contacts)
            .await
            .unwrap();
        assert!(sync(&link, &sam).await.is_empty());
        assert!(group::Groups::load(&sam.dir).unwrap().list.is_empty());
    }
}

/// Metadata removed from what's sent (`cloak send`, without
/// `--keep-metadata`): the receiver gets none of it, the relay sees none
/// of it, and the sender's own file stays as it was.
mod metadata {
    use super::*;
    use cloak_send::contacts::{Contact, Identity};
    use cloak_send::mailbox::{self, Choice, Content};
    use cloak_send::strip::testing::{MARK, docx, find, pdf_file, photo};

    #[tokio::test]
    async fn a_photo_arrives_without_its_metadata() {
        let (link, tap) = relay().await;
        let dir = temp("strip-photo");
        let original = photo(image::ImageFormat::Jpeg);
        let path = dir.join("IMG_2041.jpg");
        std::fs::write(&path, &original).unwrap();
        let (source, reports) = Source::File(path.clone()).stripped().unwrap();
        let line = reports[0].line().unwrap();
        assert!(
            line.starts_with("IMG_2041.jpg: removed ") && line.contains("GPS position"),
            "{line}"
        );
        let (sent, received) = transfer(&link, source, &dir.join("got.jpg")).await;
        sent.unwrap();
        received.unwrap();
        let got = std::fs::read(dir.join("got.jpg")).unwrap();
        assert!(!find(&got, MARK.as_bytes()), "metadata arrived");
        assert!(!find(&got, b"MarkCam"), "the camera arrived");
        // It still opens, with the same pixels.
        let decoded = image::load_from_memory(&got).unwrap();
        assert_eq!(decoded, image::load_from_memory(&original).unwrap());
        // The sender's file is untouched.
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(!find(&tap.lock().unwrap(), MARK.as_bytes()));
    }

    #[tokio::test]
    async fn kept_when_asked() {
        let (link, _) = relay().await;
        let dir = temp("strip-kept");
        let original = photo(image::ImageFormat::Png);
        std::fs::write(dir.join("a.png"), &original).unwrap();
        // --keep-metadata: the source as it is.
        let (sent, received) =
            transfer(&link, Source::File(dir.join("a.png")), &dir.join("b.png")).await;
        sent.unwrap();
        received.unwrap();
        assert_eq!(std::fs::read(dir.join("b.png")).unwrap(), original);
    }

    #[tokio::test]
    async fn a_folder_without_times_owners_or_metadata() {
        let (link, _) = relay().await;
        let dir = temp("strip-folder");
        let src = dir.join("trip");
        std::fs::create_dir_all(src.join("day-2")).unwrap();
        std::fs::write(src.join("beach.jpg"), photo(image::ImageFormat::Jpeg)).unwrap();
        std::fs::write(src.join("day-2/plan.pdf"), pdf_file()).unwrap();
        std::fs::write(src.join("day-2/notes.txt"), "just notes").unwrap();
        // An old file, to see its time isn't sent.
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(src.join("day-2/notes.txt"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        let (source, reports) = Source::Folder(src.clone()).stripped().unwrap();
        assert_eq!(reports.len(), 2, "{reports:?}");
        let (sent, received) = transfer(&link, source, &dir.join("copy")).await;
        sent.unwrap();
        received.unwrap();
        for f in ["beach.jpg", "day-2/plan.pdf"] {
            let got = std::fs::read(dir.join("copy").join(f)).unwrap();
            assert!(!find(&got, MARK.as_bytes()), "{f}");
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("copy/day-2/notes.txt")).unwrap(),
            "just notes"
        );
        // Dated when received, not when written (nor 1970).
        let t = std::fs::metadata(dir.join("copy/day-2/notes.txt"))
            .unwrap()
            .modified()
            .unwrap();
        assert!(t.elapsed().unwrap() < std::time::Duration::from_secs(600));
        let pdf = lopdf::Document::load(dir.join("copy/day-2/plan.pdf")).unwrap();
        assert_eq!(pdf.get_pages().len(), 2);
    }

    #[tokio::test]
    async fn left_in_a_mailbox_without_metadata() {
        let (link, tap) = relay().await;
        let (alex, sam) = (Identity::generate(), Identity::generate());
        let to_sam = Contact {
            name: "sam".into(),
            key: *sam.public(),
        };
        let from_alex = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        let dir = temp("strip-mailbox");
        std::fs::write(dir.join("offer.docx"), docx()).unwrap();
        let (source, _) = Source::File(dir.join("offer.docx")).stripped().unwrap();
        mailbox::leave(
            &link,
            &alex,
            &to_sam,
            Content::Source(&source),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let got = mailbox::collect(
            &link,
            &sam,
            &from_alex,
            &temp("strip-mailbox-sam"),
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(got[0].header.offer.name, "offer.docx", "the name as chosen");
        let data = got[0].data.as_deref().unwrap();
        let again = cloak_send::strip::strip("offer.docx", data).unwrap();
        assert!(again.report.removed.is_empty(), "{:?}", again.report);
        assert!(!find(&tap.lock().unwrap(), MARK.as_bytes()));
        assert_eq!(std::fs::read(dir.join("offer.docx")).unwrap(), docx());
    }
}

/// `cloak identity rotate`: a new key, learned by contacts and group
/// members from the old one, who keep the person as verified.
mod rotation {
    use super::*;
    use cloak_send::contacts::{Contact, Contacts, Identity, PublicKey, safety_number};
    use cloak_send::group::{self, Groups};
    use cloak_send::mailbox::{self, Choice, Content};
    use cloak_send::rotate;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct Person {
        name: &'static str,
        dir: PathBuf,
    }

    impl Person {
        fn new(name: &'static str) -> Person {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = temp(&format!("rotate-{name}-{n}"));
            Identity::load_or_create(&dir).unwrap();
            Person { name, dir }
        }

        fn me(&self) -> Identity {
            Identity::load_or_create(&self.dir).unwrap()
        }

        fn key(&self) -> PublicKey {
            *self.me().public()
        }

        fn knows(&self, other: &Person) {
            let mut list = Contacts::load(&self.dir).unwrap();
            list.add(Contact {
                name: other.name.into(),
                key: other.key(),
            });
            list.save().unwrap();
        }

        fn contact(&self, name: &str) -> Contact {
            Contacts::load(&self.dir)
                .unwrap()
                .get(name)
                .unwrap()
                .clone()
        }

        /// Everything waiting from everyone, as `cloak receive` collects
        /// it (a second round for keys learned in the first).
        async fn collect(&self, link: &Link) -> Vec<(String, mailbox::Collected)> {
            let mut out = Vec::new();
            let mut done: Vec<(PublicKey, PublicKey)> = Vec::new();
            for _ in 0..2 {
                let me = self.me();
                for p in group::people(&self.dir, &me).unwrap() {
                    if done.contains(&(*me.public(), p.key)) {
                        continue;
                    }
                    done.push((*me.public(), p.key));
                    let got = mailbox::collect(
                        link,
                        &me,
                        &p,
                        &self.dir,
                        &mut |_| Ok(Choice::Memory(1 << 20)),
                        &mut |_, _| {},
                    )
                    .await
                    .unwrap();
                    let (_, rest) = group::take(link, &self.dir, &me, &p.key, got).await;
                    out.extend(rest.into_iter().map(|c| (p.name.clone(), c)));
                }
            }
            out
        }

        async fn say(&self, link: &Link, to: &str, text: &str) {
            let d = mailbox::leave_checked(
                link,
                &self.me(),
                &self.contact(to),
                Content::Message(text),
                None,
                false,
                &mut |_, _| {},
            )
            .await
            .unwrap();
            assert!(d.warning(to).is_none(), "{:?}", d.warning(to));
        }
    }

    fn texts(got: &[(String, mailbox::Collected)]) -> Vec<(String, String, bool)> {
        got.iter()
            .filter(|(_, c)| c.header.offer.what == What::Message)
            .map(|(from, c)| {
                (
                    from.clone(),
                    String::from_utf8_lossy(c.data.as_deref().unwrap()).into_owned(),
                    c.sender_verified,
                )
            })
            .collect()
    }

    fn notices(got: &[(String, mailbox::Collected)]) -> Vec<String> {
        got.iter()
            .filter(|(_, c)| c.header.offer.what == What::Rotate)
            .map(|(_, c)| String::from_utf8_lossy(c.data.as_deref().unwrap()).into_owned())
            .collect()
    }

    /// alex, sam and jo: alex has paired with both, they each with alex
    /// only; prekeys all round; a group of the three, made by alex.
    async fn three(link: &Link) -> (Person, Person, Person) {
        let (alex, sam, jo) = (Person::new("alex"), Person::new("sam"), Person::new("jo"));
        alex.knows(&sam);
        alex.knows(&jo);
        sam.knows(&alex);
        jo.knows(&alex);
        let contacts = Contacts::load(&alex.dir).unwrap().list;
        group::create(link, &alex.dir, &alex.me(), "team", &contacts)
            .await
            .unwrap();
        for p in [&sam, &jo, &alex] {
            group::sync(link, &p.dir, &p.me()).await.unwrap();
        }
        for p in [&alex, &sam, &jo] {
            for c in group::people(&p.dir, &p.me()).unwrap() {
                mailbox::publish_prekeys(link, &p.me(), &c, &p.dir)
                    .await
                    .unwrap();
            }
        }
        (alex, sam, jo)
    }

    #[tokio::test]
    async fn contacts_and_members_keep_trusting_the_new_key() {
        let (link, tap) = relay().await;
        let (alex, sam, jo) = three(&link).await;
        let old = alex.key();
        let old_safety = safety_number(&sam.key(), &old);
        // Left before the change, collected after it.
        alex.say(&link, "sam", "before, from alex").await;
        sam.say(&link, "alex", "before, from sam").await;

        let r = rotate::rotate(&link, &alex.dir).await.unwrap();
        assert_eq!(r.old, old);
        assert_ne!(r.new, old);
        assert_eq!(alex.key(), r.new);
        let mut told = r.told.clone();
        told.sort();
        assert_eq!(told, ["jo", "sam"]);
        assert!(r.untold.is_empty(), "{:?}", r.untold);
        // Kept for the grace period, then deleted (see the unit tests).
        assert_eq!(alex.me().previous().unwrap().public(), &old);
        assert!(r.until > unix_now() + 7 * 86_400 - 60);
        // Once only, while the old key is kept.
        assert!(rotate::rotate(&link, &alex.dir).await.is_err());

        // sam: what alex left before, and the change, taken.
        let got = sam.collect(&link).await;
        assert_eq!(
            texts(&got),
            [("alex".to_string(), "before, from alex".to_string(), true)]
        );
        let n = notices(&got);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("still your verified contact"), "{}", n[0]);
        // Still a contact, under the same name: the new key, verified.
        let a = sam.contact("alex");
        assert_eq!(a.key, r.new);
        assert_ne!(safety_number(&sam.key(), &a.key), old_safety);
        assert!(n[0].contains(&safety_number(&sam.key(), &r.new)));
        assert_eq!(Contacts::load(&sam.dir).unwrap().list.len(), 1);
        assert!(rotate::recent(&sam.dir, &r.new).is_some());
        // And in the group, a member you paired with.
        let g = Groups::load(&sam.dir)
            .unwrap()
            .get("team")
            .cloned()
            .unwrap();
        let m = g.members().iter().find(|m| m.key == r.new).unwrap();
        let sam_contacts = Contacts::load(&sam.dir).unwrap();
        assert!(group::verified(m, &sam_contacts, &sam.me()));
        assert!(!g.members().iter().any(|m| m.key == old));

        // Both ways on the new key, through prekeys.
        sam.say(&link, "alex", "after, from sam").await;
        let got = alex.collect(&link).await;
        let mut t = texts(&got);
        t.sort();
        assert_eq!(
            t,
            [
                ("sam".to_string(), "after, from sam".to_string(), true),
                // Left for the old key: still read, in the grace period.
                ("sam".to_string(), "before, from sam".to_string(), true),
            ]
        );
        alex.say(&link, "sam", "after, from alex").await;
        assert_eq!(
            texts(&sam.collect(&link).await),
            [("alex".to_string(), "after, from alex".to_string(), true)]
        );

        // jo (in the group, paired with alex): takes it too; then a post
        // from alex's new key reads as alex's, in both.
        let n = notices(&jo.collect(&link).await);
        assert_eq!(n.len(), 1, "{n:?}");
        assert_eq!(jo.contact("alex").key, r.new);
        for p in [&sam, &jo] {
            group::sync(&link, &p.dir, &p.me()).await.unwrap();
        }
        let g = Groups::load(&alex.dir)
            .unwrap()
            .get("team")
            .cloned()
            .unwrap();
        assert!(g.members().iter().any(|m| m.key == r.new));
        group::post(
            &link,
            &alex.dir,
            &g,
            What::Message,
            "",
            b"new key, same alex",
        )
        .await
        .unwrap();
        for p in [&sam, &jo] {
            group::sync(&link, &p.dir, &p.me()).await.unwrap();
            let posts = group::collect(&link, &p.dir, &p.me(), None, false)
                .await
                .unwrap();
            let post = posts
                .iter()
                .find(|i| i.content == b"new key, same alex")
                .unwrap_or_else(|| panic!("{} didn't get the post", p.name));
            assert_eq!((post.from.as_str(), post.from_key), ("alex", r.new));
        }
        // The relay saw neither key.
        let seen = tap.lock().unwrap();
        for k in [old, r.new] {
            assert!(!seen.windows(32).any(|w| w == k));
        }
    }

    #[tokio::test]
    async fn a_linked_device_gets_the_new_key() {
        let (link, _) = relay().await;
        let (laptop, sam) = (Person::new("laptop"), Person::new("sam"));
        // The same identity on a second device.
        let linked = laptop.me().as_linked();
        linked.save(&laptop.dir).unwrap();
        let phone = Person::new("phone");
        linked.save(&phone.dir).unwrap();
        assert_eq!(phone.key(), laptop.key());
        for p in [&laptop, &phone] {
            p.knows(&sam);
        }
        sam.knows(&laptop);
        for p in [&laptop, &phone, &sam] {
            for c in group::people(&p.dir, &p.me()).unwrap() {
                mailbox::publish_prekeys(&link, &p.me(), &c, &p.dir)
                    .await
                    .unwrap();
            }
        }
        let old = laptop.key();
        let r = rotate::rotate(&link, &laptop.dir).await.unwrap();
        assert!(r.untold.is_empty(), "{:?}", r.untold);
        assert!(
            r.told.iter().any(|t| t == "your other devices"),
            "{:?}",
            r.told
        );

        let n = notices(&phone.collect(&link).await);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("another of your devices"), "{}", n[0]);
        // The same new key, and the old one kept for the grace period.
        assert_eq!(phone.key(), r.new);
        assert_eq!(phone.me().previous().unwrap().public(), &old);
        assert!(phone.me().linked());
        // sam's message to the new key reads on the phone too.
        sam.collect(&link).await;
        assert_eq!(sam.contact("laptop").key, r.new);
        sam.say(&link, "laptop", "to both").await;
        assert_eq!(
            texts(&phone.collect(&link).await),
            [("sam".to_string(), "to both".to_string(), true)]
        );
    }

    #[tokio::test]
    async fn a_forged_change_is_refused() {
        let (link, _) = relay().await;
        let (alex, sam, _jo) = three(&link).await;
        let mallory = Identity::generate();
        // alex's old key, handing over to a key whose holder never took
        // part (the proof for the new key is someone else's): refused.
        let other = Identity::generate();
        let mut forged: serde_json::Value =
            serde_json::from_slice(&rotate::notice_for_tests(&alex.me(), &other, &sam.key()))
                .unwrap();
        forged["new"] = serde_json::Value::String(hex(mallory.public()));
        let forged = serde_json::to_vec(&forged).unwrap();
        mailbox::leave(
            &link,
            &alex.me(),
            &alex.contact("sam"),
            Content::Rotate(&forged),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let n = notices(&sam.collect(&link).await);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("not taken"), "{}", n[0]);
        assert_eq!(sam.contact("alex").key, alex.key());

        // Someone else (a contact of sam's) passing off a change of alex's
        // key, with proofs of their own: not from alex, not taken.
        let m = Person::new("mallory");
        sam.knows(&m);
        m.knows(&sam);
        mailbox::publish_prekeys(&link, &sam.me(), &sam.contact("mallory"), &sam.dir)
            .await
            .unwrap();
        let claim = rotate::notice_for_tests(&m.me(), &mallory, &sam.key());
        let mut v: serde_json::Value = serde_json::from_slice(&claim).unwrap();
        v["old"] = serde_json::Value::String(hex(&alex.key()));
        m.say(&link, "sam", "hi").await;
        mailbox::leave(
            &link,
            &m.me(),
            &m.contact("sam"),
            Content::Rotate(&serde_json::to_vec(&v).unwrap()),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        let n = notices(&sam.collect(&link).await);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("not taken"), "{}", n[0]);
        assert_eq!(sam.contact("alex").key, alex.key());
        assert_eq!(sam.contact("mallory").key, m.key());
        assert!(rotate::changes(&sam.dir).is_empty());
    }
}
