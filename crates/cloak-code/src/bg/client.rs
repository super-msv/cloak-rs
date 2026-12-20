//! `cloak code`'s side: a connection to the daemon, starting it first
//! when it isn't running (and the command needs it).

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines, ReadHalf, WriteHalf};

use super::proto::{self, Request, Response, VERSION};
use super::transport::{self, Stream};

/// A connection to the daemon.
pub struct Conn {
    lines: Lines<BufReader<ReadHalf<Stream>>>,
    w: WriteHalf<Stream>,
}

/// Starts the daemon in the background: detached from this terminal,
/// so closing it doesn't end the daemon (or its sessions).
pub fn spawn_daemon() -> Result<(), String> {
    let (program, prefix) = super::program()?;
    let mut cmd = std::process::Command::new(program);
    cmd.args(prefix)
        .arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid is async-signal-safe and touches nothing else.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("couldn't start the daemon: {e}"))?;
    // Reaped when it ends (it outlives this process, usually).
    std::thread::spawn(move || child.wait());
    Ok(())
}

impl Conn {
    /// Connects; with `start`, starts the daemon first if it isn't
    /// running. Err: none runs (and `start` wasn't asked), or it's another
    /// version.
    pub async fn open(start: bool) -> Result<Conn, String> {
        // A runtime folder that isn't private: say so, start nothing.
        transport::address()?;
        let s = match transport::connect().await {
            Ok(s) => s,
            Err(_) if start => {
                spawn_daemon()?;
                let mut tries = 0;
                loop {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    match transport::connect().await {
                        Ok(s) => break s,
                        Err(e) if tries > 100 => {
                            return Err(format!("the daemon didn't start: {e}"));
                        }
                        Err(_) => tries += 1,
                    }
                }
            }
            Err(_) => return Err(NOT_RUNNING.into()),
        };
        let (r, w) = tokio::io::split(s);
        let mut c = Conn {
            lines: BufReader::new(r).lines(),
            w,
        };
        match c.ask(&Request::Hello { version: VERSION }).await? {
            Response::Hello { version, .. } if version == VERSION => Ok(c),
            Response::Hello { version, pid } => Err(format!(
                "the daemon running (pid {pid}) speaks version {version}, this is {VERSION}: \
                 stop it (`kill {pid}`) and try again"
            )),
            other => Err(format!("the daemon said {other:?}")),
        }
    }

    /// Sends `r`.
    pub async fn send(&mut self, r: &Request) -> Result<(), String> {
        self.w
            .write_all(proto::line(r).as_bytes())
            .await
            .map_err(|e| format!("the daemon: {e}"))?;
        self.w.flush().await.map_err(|e| format!("the daemon: {e}"))
    }

    /// The next answer. Err: the connection closed.
    pub async fn next(&mut self) -> Result<Response, String> {
        match self.lines.next_line().await {
            Ok(Some(l)) => proto::parse(&l),
            Ok(None) => Err("the daemon closed the connection".into()),
            Err(e) => Err(format!("the daemon: {e}")),
        }
    }

    /// Sends `r` and reads the answer; an `Error` answer is an Err.
    pub async fn ask(&mut self, r: &Request) -> Result<Response, String> {
        self.send(r).await?;
        match self.next().await? {
            Response::Error { message } => Err(message),
            other => Ok(other),
        }
    }
}

/// What's said when there's no daemon.
pub const NOT_RUNNING: &str = "no background sessions (the daemon isn't running)";

/// One request on a connection of its own (the daemon started only for
/// `Start`).
pub async fn once(r: Request) -> Result<Response, String> {
    let start = matches!(r, Request::Start { .. });
    let mut c = Conn::open(start).await?;
    c.ask(&r).await
}
