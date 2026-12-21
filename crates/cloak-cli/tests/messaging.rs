//! Contacts on the command line, two people on this machine and a relay
//! here too (`--direct` to it: nothing leaves the machine).

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// A relay on this machine: its address.
async fn relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(cloak_send::relay::serve(listener));
    format!("ws://{addr}")
}

fn temp(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-messaging-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// `cloak` as someone whose files are in `home`, reaching `relay`.
fn cloak(home: &Path, relay: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cloak"));
    c.env("CLOAK_CONFIG_DIR", home.join("config"))
        .env("CLOAK_CACHE_DIR", home.join("cache"))
        .env("CLOAK_KEYCHAIN", "off")
        .env("CLOAK_RELAY", relay)
        .env("CLOAK_SEND_DIRECT", "1")
        .env("CLOAK_SEND_FETCH_DELAY", "0")
        .stdin(Stdio::null());
    for v in [
        "IVPN_PRIVATE_KEY",
        "IVPN_ADDRESS",
        "PROTON_PRIVATE_KEY",
        "CLOAK_COUNTRY",
        "CLOAK_PROVIDER",
        "CLOAK_TOR",
    ] {
        c.env_remove(v);
    }
    c
}

/// Starts `cmd` with its stderr read line by line into the channel (and
/// kept for the end).
fn spawn(mut cmd: Command) -> (Child, mpsc::Receiver<String>) {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    (child, rx)
}

/// Waits for a line with `text` (at most `secs`), and returns it.
fn line_with(rx: &mpsc::Receiver<String>, text: &str, secs: u64, child: &mut Child) -> String {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) if line.contains(text) => return line,
            Ok(_) => {}
            Err(_) => {
                let _ = child.kill();
                panic!("no line with {text:?} within {secs}s");
            }
        }
    }
}

/// Waits for `child` to end (at most `secs`): its stdout, and whether it
/// succeeded.
fn finish(mut child: Child, secs: u64) -> (String, bool) {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut out = String::new();
            if let Some(mut o) = child.stdout.take() {
                std::io::Read::read_to_string(&mut o, &mut out).unwrap();
            }
            return (out, status.success());
        }
        if std::time::Instant::now() > end {
            let _ = child.kill();
            panic!("still running after {secs}s");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn check(o: Output) -> String {
    assert!(o.status.success(), "{o:?}");
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// alex and sam pair, each saving the other by name.
fn pair(alex: &Path, sam: &Path, relay: &str) {
    let mut cmd = cloak(alex, relay);
    cmd.args(["pair", "--name", "sam"]);
    let (mut opener, rx) = spawn(cmd);
    let line = line_with(&rx, "cloak pair ", 30, &mut opener);
    let code = line.split_whitespace().last().unwrap().to_string();
    check(
        cloak(sam, relay)
            .args(["pair", &code, "--name", "alex"])
            .output()
            .unwrap(),
    );
    let (_, ok) = finish(opener, 30);
    assert!(ok);
}

/// Something too big for a mailbox, to someone offline: it waits for
/// them (as --wait does) instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_big_for_the_mailbox_waits_for_them() {
    let relay = relay().await;
    let (alex, sam) = (temp("big-alex"), temp("big-sam"));
    pair(&alex, &sam, &relay);
    let file = alex.join("big.bin");
    let size = cloak_send::mailbox::CONTENT_MAX as usize + 1_000_000;
    std::fs::write(&file, vec![42u8; size]).unwrap();
    let mut cmd = cloak(&alex, &relay);
    cmd.arg("send").arg(&file).args(["--to", "sam"]);
    let (mut sender, rx) = spawn(cmd);
    line_with(&rx, "waiting for them to receive it", 60, &mut sender);
    let out = sam.join("got.bin");
    let o = cloak(&sam, &relay)
        .args(["receive", "--from", "alex", "--yes", "-o"])
        .arg(&out)
        .output()
        .unwrap();
    check(o);
    let (_, ok) = finish(sender, 120);
    assert!(ok);
    assert_eq!(std::fs::metadata(&out).unwrap().len(), size as u64);
}

/// `cloak receive --from` while they wait to send (`send --wait`), with
/// an old message in the mailbox: the file comes (the old message used
/// to send the receiver away, and the sender waited for nothing), and
/// the message too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_from_takes_a_waiting_sender_and_what_was_left() {
    let relay = relay().await;
    let (alex, sam) = (temp("both-alex"), temp("both-sam"));
    pair(&alex, &sam, &relay);
    check(
        cloak(&alex, &relay)
            .args(["message", "sam", "an old note"])
            .output()
            .unwrap(),
    );
    let file = alex.join("notes.txt");
    std::fs::write(&file, "the file").unwrap();
    let mut cmd = cloak(&alex, &relay);
    cmd.arg("send").arg(&file).args(["--to", "sam", "--wait"]);
    let (mut sender, rx) = spawn(cmd);
    line_with(&rx, "Waiting for them to receive it", 30, &mut sender);
    // On the channel by now.
    std::thread::sleep(Duration::from_secs(1));
    let out = sam.join("notes.txt");
    let stdout = check(
        cloak(&sam, &relay)
            .args(["receive", "--from", "alex", "--yes", "-o"])
            .arg(&out)
            .output()
            .unwrap(),
    );
    let (_, ok) = finish(sender, 60);
    assert!(ok);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "the file");
    assert!(stdout.contains("an old note"), "{stdout}");
}
