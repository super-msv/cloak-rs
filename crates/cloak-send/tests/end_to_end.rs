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
    let joined = link.join(&wrong).await;
    let sent = sender.await.unwrap();
    let joined = joined.err().expect("joining with the wrong code works");
    assert!(joined.contains("don't match"), "{joined}");
    let sent = sent.expect_err("sending to the wrong code works");
    assert!(sent.contains("don't match"), "{sent}");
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
        vec![Event::Message("hi back \u{FFFD}[31m".into()), Event::Left]
    );
    drop(host_tx);
    assert!(!tap.lock().unwrap().windows(6).any(|w| w == b"SECRET"));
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
        // Mallory somehow knows both public keys, so finds their channel,
        // and waits there pretending to be sam with her own key.
        let mallory = Identity::generate();
        let channel = cloak_send::contacts::channel(alex.public(), sam.public());
        let mut ws = cloak_send::net::connect(
            &link.relay,
            &link.route,
            channel,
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
}
