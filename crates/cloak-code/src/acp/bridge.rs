//! The editor's files and terminals, over ACP (`fs/*`, `terminal/*`), as a
//! [`crate::tools::editor::Editor`]. The checks are all made before a
//! tool gets here: see [`crate::tools::editor`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::rpc::{Error, Peer};
use crate::tools::editor::{Command, Editor, Ran};

/// What the editor said it offers (`clientCapabilities`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offered {
    /// `fs.readTextFile`.
    pub read: bool,
    /// `fs.writeTextFile`.
    pub write: bool,
    /// `terminal`.
    pub terminal: bool,
}

impl Offered {
    /// From `initialize`'s `clientCapabilities`.
    pub fn from(caps: &Value) -> Offered {
        Offered {
            read: caps["fs"]["readTextFile"] == true,
            write: caps["fs"]["writeTextFile"] == true,
            terminal: caps["terminal"] == true,
        }
    }
}

/// Terminals made in a turn: the call each ran for, and its id.
pub(super) type Terminals = Arc<Mutex<Vec<(Option<String>, String)>>>;

/// One session's editor.
pub struct Bridge {
    pub(super) peer: Peer,
    pub(super) session: String,
    pub(super) offered: Offered,
    /// The tool call running now (set as calls start), to show a
    /// terminal in.
    pub(super) running: Arc<Mutex<Option<String>>>,
    /// Terminals made this turn, by the call they ran for.
    pub(super) terminals: Terminals,
    /// Files the tools changed this turn: the pinned path, the text
    /// before (none: new) and after.
    pub(super) changes: Mutex<Vec<(PathBuf, Option<String>, String)>>,
}

impl Bridge {
    async fn call(&self, method: &str, mut params: Value) -> Result<Value, String> {
        // The turn's events so far go first (the call this is for, as
        // started), so the editor hears of a call before what it does.
        tokio::task::yield_now().await;
        params["sessionId"] = self.session.clone().into();
        self.peer
            .request(method, params)
            .await
            .map_err(|e: Error| e.message)
    }
}

#[async_trait::async_trait]
impl Editor for Bridge {
    fn reads(&self) -> bool {
        self.offered.read
    }

    fn writes(&self) -> bool {
        self.offered.write
    }

    fn terminal(&self) -> bool {
        self.offered.terminal
    }

    async fn read_text(&self, path: &Path) -> Result<String, String> {
        let r = self
            .call(
                "fs/read_text_file",
                json!({"path": super::updates::for_editor(path)}),
            )
            .await?;
        r["content"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "the editor's answer has no content".to_string())
    }

    async fn write_text(&self, path: &Path, text: &str) -> Result<(), String> {
        self.call(
            "fs/write_text_file",
            json!({"path": super::updates::for_editor(path), "content": text}),
        )
        .await
        .map(drop)
    }

    fn changed(&self, path: &Path, before: Option<&str>, after: &str) {
        self.changes.lock().unwrap().push((
            path.to_path_buf(),
            before.map(str::to_string),
            after.to_string(),
        ));
    }

    async fn run(&self, c: Command, cancel: &CancellationToken) -> Result<Ran, String> {
        let (program, args) = c.argv.split_first().ok_or("no command")?;
        let env: Vec<Value> = c
            .env
            .iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let made = self
            .call(
                "terminal/create",
                json!({"command": program, "args": args, "env": env, "cwd": c.cwd,
                       "outputByteLimit": c.output_limit}),
            )
            .await?;
        let id = made["terminalId"]
            .as_str()
            .ok_or("the editor's answer has no terminalId")?
            .to_string();
        // Shown in the call as it runs.
        let call = self.running.lock().unwrap().clone();
        if let Some(call) = &call {
            self.peer.notify(
                "session/update",
                json!({"sessionId": self.session, "update": {
                    "sessionUpdate": "tool_call_update", "toolCallId": call,
                    "content": [{"type": "terminal", "terminalId": id}],
                }}),
            );
        }
        self.terminals.lock().unwrap().push((call, id.clone()));
        let t = json!({"terminalId": id});
        let mut ran = Ran::default();
        let exit = tokio::select! {
            r = self.call("terminal/wait_for_exit", t.clone()) => Some(r),
            _ = tokio::time::sleep(c.timeout) => {
                ran.timed_out = true;
                None
            }
            _ = cancel.cancelled() => {
                ran.interrupted = true;
                None
            }
        };
        if exit.is_none() {
            let _ = self.call("terminal/kill", t.clone()).await;
        }
        let out = self.call("terminal/output", t.clone()).await;
        let _ = self.call("terminal/release", t).await;
        let out = out?;
        ran.output = out["output"].as_str().unwrap_or("").to_string();
        let status = match exit {
            Some(r) => r?,
            None => out["exitStatus"].clone(),
        };
        ran.code = status["exitCode"].as_i64().map(|c| c as i32);
        ran.signal = status["signal"].as_str().map(str::to_string);
        Ok(ran)
    }
}
