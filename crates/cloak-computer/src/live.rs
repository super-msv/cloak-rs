//! The live view: watch an agent's screen as it works, pause it, take
//! over. cloak's desktop app is the viewer; any program of yours can be.
//!
//! Each computer session that offers a view listens on a Unix socket in
//! your runtime folder (`$XDG_RUNTIME_DIR/cloak/computer/`, only you can
//! open it; sandboxed commands can't reach it), with a small file beside
//! it saying what it is ([`Endpoint`]). The protocol is JSON, one message
//! a line:
//!
//! - the viewer sends [`Request`]s: `{"op": "watch", "fps": 3}`,
//!   `{"op": "pause"}`, `{"op": "resume"}`, `{"op": "input", "events":
//!   [...]}` (taking over: clicks, keys and text, in the picture's
//!   pixels; they go through even while the agent is paused);
//! - the session answers with [`Message`]s: one `info`, then a `frame`
//!   (a JPEG of what the model sees) at the rate asked for, and `state`
//!   when it's paused or resumed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::action::Button;

/// What a viewer asks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Send frames, this many a second (1 to 10).
    Watch {
        /// Frames a second.
        #[serde(default = "default_fps")]
        fps: u32,
    },
    /// Pause the agent (its next action waits).
    Pause,
    /// Let it go on.
    Resume,
    /// Take over: do these (the agent should be paused first).
    Input {
        /// What to do, in the picture's pixels.
        events: Vec<UserEvent>,
    },
}

fn default_fps() -> u32 {
    3
}

/// A person's input from the live view.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UserEvent {
    /// Click.
    Click {
        /// Across.
        x: i32,
        /// Down.
        y: i32,
        /// Which button (`left` if not said).
        #[serde(default = "left")]
        button: Button,
        /// How many times (1 to 3).
        #[serde(default = "one")]
        count: u8,
    },
    /// Move the pointer.
    Move {
        /// Across.
        x: i32,
        /// Down.
        y: i32,
    },
    /// Scroll at a point (`dy` steps down, negative up).
    Scroll {
        /// Across.
        x: i32,
        /// Down.
        y: i32,
        /// Steps down.
        #[serde(default)]
        dy: i32,
        /// Steps right.
        #[serde(default)]
        dx: i32,
    },
    /// Press keys (`ctrl+l`, `Return`).
    Key {
        /// xdotool names.
        keys: String,
    },
    /// Type text.
    Text {
        /// What.
        text: String,
    },
}

fn left() -> Button {
    Button::Left
}

fn one() -> u8 {
    1
}

/// What the session tells a viewer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// What it is.
    Info {
        /// `a sandboxed desktop (Xvfb :12)`.
        label: String,
        /// `sandbox` or `real`.
        kind: String,
        /// Who drives it (`cloak code`, `cloak mcp`).
        agent: String,
        /// The picture's width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// What the screen looks like.
    Frame {
        /// `image/jpeg`.
        media_type: String,
        /// The picture, base64.
        data: String,
        /// Whether the agent is paused.
        paused: bool,
        /// The agent's last action.
        last: String,
    },
    /// Paused or not.
    State {
        /// Whether the agent is paused.
        paused: bool,
    },
    /// Something went wrong with a request.
    Error {
        /// What.
        message: String,
    },
}

/// A session offering a view, as the file beside its socket says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Its id (the socket's name without `.sock`).
    pub id: String,
    /// What it shows.
    pub label: String,
    /// `sandbox` or `real`.
    pub kind: String,
    /// Who drives it.
    pub agent: String,
    /// The process offering it.
    pub pid: u32,
    /// When it started (seconds since 1970).
    pub started: u64,
    /// The socket.
    #[serde(default)]
    pub socket: PathBuf,
}

/// The folder the sockets are in: `$XDG_RUNTIME_DIR/cloak/computer`
/// (else a folder of yours under the temporary folder).
pub fn dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join("cloak/computer"),
        None => {
            #[cfg(unix)]
            // SAFETY: getuid can't fail.
            let uid = unsafe { libc_getuid() };
            #[cfg(not(unix))]
            let uid = 0;
            std::env::temp_dir().join(format!("cloak-{uid}/computer"))
        }
    }
}

#[cfg(unix)]
unsafe fn libc_getuid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    unsafe { getuid() }
}

/// Whether a process is still there.
fn alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

/// The sessions offering a view now, newest first (those whose process
/// is gone are left out, and their files removed).
pub fn list(dir: &Path) -> Vec<Endpoint> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(mut ep) = serde_json::from_str::<Endpoint>(&text) else {
            continue;
        };
        ep.socket = p.with_extension("sock");
        if !alive(ep.pid) || !ep.socket.exists() {
            let _ = std::fs::remove_file(&p);
            let _ = std::fs::remove_file(&ep.socket);
            continue;
        }
        out.push(ep);
    }
    out.sort_by_key(|e| std::cmp::Reverse(e.started));
    out
}

#[cfg(unix)]
pub use server::{Live, serve};

#[cfg(unix)]
mod server {
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::sync::mpsc;

    use super::{Endpoint, Message, Request, UserEvent};
    use crate::computer::Computer;
    use crate::frame::Format;
    use crate::keys;
    use crate::screen::{Input, Kind};

    /// A view on offer: stops (and removes its files) when dropped.
    pub struct Live {
        socket: PathBuf,
        info: PathBuf,
        task: tokio::task::JoinHandle<()>,
    }

    impl Live {
        /// Its socket.
        pub fn socket(&self) -> &Path {
            &self.socket
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            self.task.abort();
            let _ = std::fs::remove_file(&self.socket);
            let _ = std::fs::remove_file(&self.info);
        }
    }

    /// Offers a view of `computer` in `dir`, as `agent` (`cloak code`).
    pub fn serve(computer: Arc<Computer>, dir: &Path, agent: &str) -> Result<Live, String> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let id = format!("{}-{:08x}", std::process::id(), rand::random::<u32>());
        let socket = dir.join(format!("{id}.sock"));
        let info = dir.join(format!("{id}.json"));
        let listener =
            UnixListener::bind(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        let kind = match computer.kind() {
            Kind::Real => "real",
            _ => "sandbox",
        };
        let ep = Endpoint {
            id: id.clone(),
            label: computer.screen().label(),
            kind: kind.into(),
            agent: agent.into(),
            pid: std::process::id(),
            started: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            socket: PathBuf::new(),
        };
        std::fs::write(&info, serde_json::to_vec(&ep).unwrap_or_default())
            .map_err(|e| format!("{}: {e}", info.display()))?;
        let task = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                let c = computer.clone();
                let ep = ep.clone();
                tokio::spawn(async move {
                    let _ = viewer(conn, c, ep).await;
                });
            }
        });
        Ok(Live { socket, info, task })
    }

    async fn viewer(
        conn: tokio::net::UnixStream,
        computer: Arc<Computer>,
        ep: Endpoint,
    ) -> std::io::Result<()> {
        let (r, mut w) = conn.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let mut line = serde_json::to_vec(&m).unwrap_or_default();
                line.push(b'\n');
                if w.write_all(&line).await.is_err() {
                    break;
                }
            }
        });
        let (mw, mh) = computer.display();
        let _ = tx.send(Message::Info {
            label: ep.label.clone(),
            kind: ep.kind.clone(),
            agent: ep.agent.clone(),
            width: mw,
            height: mh,
        });
        let mut frames: Option<tokio::task::JoinHandle<()>> = None;
        let mut pauses = computer.control().pauses();
        let mut lines = BufReader::new(r).lines();
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Some(line) = line? else { break };
                    let req: Request = match serde_json::from_str(&line) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = tx.send(Message::Error { message: format!("not a request: {e}") });
                            continue;
                        }
                    };
                    match req {
                        Request::Watch { fps } => {
                            if let Some(f) = frames.take() {
                                f.abort();
                            }
                            frames = Some(tokio::spawn(stream(computer.clone(), tx.clone(), fps.clamp(1, 10))));
                        }
                        Request::Pause => computer.control().pause("the live view"),
                        Request::Resume => computer.control().resume(),
                        Request::Input { events } => {
                            if let Err(e) = take_over(&computer, &events).await {
                                let _ = tx.send(Message::Error { message: e });
                            }
                        }
                    }
                }
                changed = pauses.changed() => {
                    if changed.is_err() { break; }
                    let paused = *pauses.borrow_and_update();
                    let _ = tx.send(Message::State { paused });
                }
            }
        }
        if let Some(f) = frames {
            f.abort();
        }
        drop(tx);
        let _ = writer.await;
        Ok(())
    }

    async fn stream(computer: Arc<Computer>, tx: mpsc::UnboundedSender<Message>, fps: u32) {
        let every = Duration::from_millis(1000 / fps as u64);
        loop {
            let started = tokio::time::Instant::now();
            let shot = async {
                let scale = computer.scale().await?;
                let frame = computer.screen().capture().await?;
                scale.render(&frame, Format::Jpeg(70))
            }
            .await;
            let msg = match shot {
                Ok(s) => Message::Frame {
                    media_type: s.media_type.into(),
                    data: s.base64(),
                    paused: computer.control().is_paused(),
                    last: computer.control().last_action(),
                },
                Err(e) => Message::Error { message: e },
            };
            if tx.send(msg).is_err() {
                return;
            }
            tokio::time::sleep_until(started + every).await;
        }
    }

    /// A person's input, in the picture's pixels.
    async fn take_over(computer: &Computer, events: &[UserEvent]) -> Result<(), String> {
        let mut inputs = Vec::new();
        for e in events {
            match e {
                UserEvent::Click {
                    x,
                    y,
                    button,
                    count,
                } => {
                    inputs.push(Input::Move(crate::Point::new(*x, *y)));
                    for _ in 0..(*count).clamp(1, 3) {
                        inputs.push(Input::Press(*button));
                        inputs.push(Input::Release(*button));
                    }
                }
                UserEvent::Move { x, y } => inputs.push(Input::Move(crate::Point::new(*x, *y))),
                UserEvent::Scroll { x, y, dx, dy } => {
                    inputs.push(Input::Move(crate::Point::new(*x, *y)));
                    inputs.push(Input::Wheel {
                        dx: (*dx).clamp(-50, 50),
                        dy: (*dy).clamp(-50, 50),
                    });
                }
                UserEvent::Key { keys: k } => {
                    for combo in keys::parse(k)? {
                        inputs.extend(combo.keys.iter().cloned().map(Input::KeyDown));
                        inputs.extend(combo.keys.into_iter().rev().map(Input::KeyUp));
                    }
                }
                UserEvent::Text { text } => inputs.push(Input::Text(text.clone())),
            }
        }
        computer.user_input(&inputs).await
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{Computer, FakeScreen, Options, Point};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn requests_read_as_written() {
        let r: Request = serde_json::from_str(r#"{"op":"watch"}"#).unwrap();
        assert_eq!(r, Request::Watch { fps: 3 });
        let r: Request = serde_json::from_str(
            r#"{"op":"input","events":[{"type":"click","x":1,"y":2},{"type":"key","keys":"ctrl+l"}]}"#,
        )
        .unwrap();
        assert_eq!(
            r,
            Request::Input {
                events: vec![
                    UserEvent::Click {
                        x: 1,
                        y: 2,
                        button: Button::Left,
                        count: 1
                    },
                    UserEvent::Key {
                        keys: "ctrl+l".into()
                    }
                ]
            }
        );
        let _ = Point::new(0, 0);
    }

    #[tokio::test]
    async fn watch_pause_and_take_over() {
        let dir = std::env::temp_dir().join(format!("cloak-live-{}", std::process::id()));
        let screen = Arc::new(FakeScreen::new(2560, 1600));
        let computer = Arc::new(Computer::new(screen.clone(), Options::default()));
        let live = serve(computer.clone(), &dir, "test").unwrap();
        let eps = list(&dir);
        assert_eq!(eps.len(), 1);
        assert_eq!(eps[0].agent, "test");
        assert_eq!(eps[0].kind, "sandbox");
        let conn = tokio::net::UnixStream::connect(live.socket())
            .await
            .unwrap();
        let (r, mut w) = conn.into_split();
        let mut lines = BufReader::new(r).lines();
        let first: Message =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            first,
            Message::Info {
                width: 1280,
                height: 800,
                ..
            }
        ));
        w.write_all(b"{\"op\":\"watch\",\"fps\":10}\n{\"op\":\"pause\"}\n")
            .await
            .unwrap();
        let mut saw_frame = false;
        let mut saw_pause = false;
        while !(saw_frame && saw_pause) {
            let m: Message =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            match m {
                Message::Frame { media_type, .. } => {
                    assert_eq!(media_type, "image/jpeg");
                    saw_frame = true;
                }
                Message::State { paused } => {
                    assert!(paused);
                    saw_pause = true;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(computer.control().is_paused());
        // Taking over: the picture's (100, 100) is the screen's (200, 200).
        w.write_all(b"{\"op\":\"input\",\"events\":[{\"type\":\"click\",\"x\":100,\"y\":100}]}\n")
            .await
            .unwrap();
        for _ in 0..100 {
            if !screen.inputs().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(screen.inputs()[0], crate::Input::Move(Point::new(200, 200)));
        w.write_all(b"{\"op\":\"resume\"}\n").await.unwrap();
        for _ in 0..100 {
            if !computer.control().is_paused() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!computer.control().is_paused());
        let sock = live.socket().to_path_buf();
        drop(live);
        assert!(!sock.exists());
        assert!(list(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
