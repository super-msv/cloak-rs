//! The live view of an agent's computer (cloak code's or `cloak mcp`'s
//! computer tool): which are running, and one watched at a time. Its
//! frames come as `live` events; pause, resume and taking over go back
//! (see [`cloak_computer::live`] for the protocol).

use std::sync::Mutex;

use cloak_computer::live::{self, Endpoint, Request, UserEvent};
use serde_json::Value;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::mpsc;

/// The view open now: where to send requests.
#[derive(Default)]
pub struct Viewer {
    open: Mutex<Option<(String, mpsc::UnboundedSender<Request>)>>,
}

type Res<T> = Result<T, String>;

/// The computers offering a live view.
#[tauri::command]
pub fn live_list() -> Vec<Endpoint> {
    live::list(&live::dir())
}

/// Watches `id` (any other view stops): `live` events, each a message
/// of the protocol with `id` beside it; `{"type": "closed"}` at the end.
#[tauri::command]
pub async fn live_watch(app: AppHandle, viewer: State<'_, Viewer>, id: String) -> Res<()> {
    #[cfg(unix)]
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let ep = live_list()
            .into_iter()
            .find(|e| e.id == id)
            .ok_or("that computer has stopped")?;
        let stream = tokio::net::UnixStream::connect(&ep.socket)
            .await
            .map_err(|e| format!("{}: {e}", ep.socket.display()))?;
        let (read, mut write) = stream.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Request>();
        tx.send(Request::Watch { fps: 4 }).ok();
        *viewer.open.lock().unwrap() = Some((id.clone(), tx));
        tokio::spawn(async move {
            while let Some(r) = rx.recv().await {
                let mut line = serde_json::to_vec(&r).unwrap_or_default();
                line.push(b'\n');
                if write.write_all(&line).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(mut v) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                v["id"] = id.clone().into();
                let _ = app.emit("live", v);
            }
            let _ = app.emit("live", serde_json::json!({"type": "closed", "id": id}));
        });
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (app, viewer, id);
        Err("the live view is on Linux and macOS only for now".into())
    }
}

fn send(viewer: &Viewer, r: Request) -> Res<()> {
    let open = viewer.open.lock().unwrap();
    let (_, tx) = open.as_ref().ok_or("no computer is being watched")?;
    tx.send(r)
        .map_err(|_| "that computer has stopped".to_string())
}

/// Pauses the watched agent (`true`) or lets it go on.
#[tauri::command]
pub fn live_pause(viewer: State<'_, Viewer>, paused: bool) -> Res<()> {
    send(
        &viewer,
        if paused {
            Request::Pause
        } else {
            Request::Resume
        },
    )
}

/// Takes over: a click, a key, text (in the picture's pixels).
#[tauri::command]
pub fn live_input(viewer: State<'_, Viewer>, event: UserEvent) -> Res<()> {
    send(
        &viewer,
        Request::Input {
            events: vec![event],
        },
    )
}

/// Stops watching.
#[tauri::command]
pub fn live_close(viewer: State<'_, Viewer>) {
    viewer.open.lock().unwrap().take();
}
