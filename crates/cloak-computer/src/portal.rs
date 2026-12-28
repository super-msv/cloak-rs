//! Your Wayland desktop, through the xdg-desktop-portal, over D-Bus
//! (zbus, pure Rust): what a Wayland compositor offers apps that want to
//! see the screen and control it, and what makes it ask you first.
//!
//! - **Control**: the RemoteDesktop portal, with a ScreenCast source so
//!   the pointer can be placed absolutely. Starting it shows the
//!   compositor's dialog: you pick the screen and allow control, or say
//!   no. Input goes as pointer motion, buttons, wheel steps and keysyms.
//! - **Screenshots**: the Screenshot portal (non-interactive). It saves a
//!   PNG, which is read and deleted at once.
//!
//! Limits: on several monitors, the one you pick is driven, and
//! screenshots are assumed to show it (one monitor is what's tested
//! for); every session asks again (no restore token is kept).

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use futures_util::StreamExt;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant as OwnedValue, Variant as Value};

use crate::action::{Button, Point};
use crate::frame::Frame;
use crate::keys::char_keysym;
use crate::screen::{Input, Kind, Screen};

const DEST: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";
const REMOTE: &str = "org.freedesktop.portal.RemoteDesktop";
const CAST: &str = "org.freedesktop.portal.ScreenCast";
const SHOT: &str = "org.freedesktop.portal.Screenshot";

/// The evdev code for a button.
pub fn evdev_button(b: Button) -> i32 {
    match b {
        Button::Left => 0x110,
        Button::Right => 0x111,
        Button::Middle => 0x112,
        Button::Back => 0x113,
        Button::Forward => 0x114,
    }
}

/// The path a request's answer comes on: the portal's rule, from our
/// unique name and the token we chose.
pub fn request_path(unique: &str, token: &str) -> String {
    let sender = unique.trim_start_matches(':').replace('.', "_");
    format!("/org/freedesktop/portal/desktop/request/{sender}/{token}")
}

/// A point on the screenshot, on the stream (whose size the portal said):
/// in proportion.
pub fn to_stream(p: Point, shot: (u32, u32), stream: (i32, i32)) -> (f64, f64) {
    let fx = stream.0 as f64 / shot.0.max(1) as f64;
    let fy = stream.1 as f64 / shot.1.max(1) as f64;
    (p.x as f64 * fx, p.y as f64 * fy)
}

/// Your desktop, through the portal.
pub struct PortalScreen {
    conn: zbus::Connection,
    session: OwnedObjectPath,
    stream: u32,
    stream_size: (i32, i32),
    size: Mutex<(u32, u32)>,
    pointer: Mutex<Point>,
}

/// A value from the portal's answer, as `T`.
fn conv<T: TryFrom<Value<'static>>>(v: &OwnedValue) -> Option<T> {
    T::try_from(Value::from(v.try_clone().ok()?)).ok()
}

fn token() -> String {
    format!("cloak{:08x}", rand::random::<u32>())
}

fn err(e: impl std::fmt::Display) -> String {
    format!("the desktop portal: {e}")
}

impl PortalScreen {
    /// Whether the desktop portal can control the screen here (it has
    /// RemoteDesktop: GNOME and KDE do; Hyprland's, Sway's and the GTK
    /// one don't).
    pub async fn available() -> bool {
        let Ok(conn) = zbus::Connection::session().await else {
            return false;
        };
        conn.call_method(
            Some(DEST),
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(REMOTE, "version"),
        )
        .await
        .is_ok()
    }

    /// Asks the portal for control of your desktop: the compositor shows
    /// its dialog. Fails if you say no, or there's no portal.
    pub async fn open() -> Result<PortalScreen, String> {
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| format!("the session D-Bus isn't reachable ({e}): no desktop portal"))?;
        let session_token = token();
        let r = request(&conn, REMOTE, "CreateSession", |t| {
            (HashMap::from([
                ("handle_token", Value::from(t.to_string())),
                ("session_handle_token", Value::from(session_token.clone())),
            ]),)
        })
        .await?;
        let session: String = r
            .get("session_handle")
            .and_then(conv::<String>)
            .ok_or("the desktop portal made no session")?;
        let session = OwnedObjectPath::try_from(session).map_err(err)?;
        let s = session.clone();
        request(&conn, REMOTE, "SelectDevices", |t| {
            (
                s.clone(),
                HashMap::from([
                    ("handle_token", Value::from(t.to_string())),
                    // Keyboard and pointer.
                    ("types", Value::from(3u32)),
                ]),
            )
        })
        .await?;
        request(&conn, CAST, "SelectSources", |t| {
            (
                s.clone(),
                HashMap::from([
                    ("handle_token", Value::from(t.to_string())),
                    // A monitor.
                    ("types", Value::from(1u32)),
                    ("multiple", Value::from(false)),
                ]),
            )
        })
        .await?;
        let started = request(&conn, REMOTE, "Start", |t| {
            (
                s.clone(),
                "",
                HashMap::from([("handle_token", Value::from(t.to_string()))]),
            )
        })
        .await?;
        let streams: Vec<(u32, HashMap<String, OwnedValue>)> = started
            .get("streams")
            .and_then(conv::<Vec<(u32, HashMap<String, OwnedValue>)>>)
            .ok_or("the desktop portal shared no screen")?;
        let (stream, props) = streams
            .into_iter()
            .next()
            .ok_or("the desktop portal shared no screen")?;
        let stream_size: (i32, i32) = props
            .get("size")
            .and_then(conv::<(i32, i32)>)
            .ok_or("the desktop portal didn't say the screen's size")?;
        let screen = PortalScreen {
            conn,
            session,
            stream,
            stream_size,
            size: Mutex::new((stream_size.0.max(1) as u32, stream_size.1.max(1) as u32)),
            pointer: Mutex::new(Point::new(0, 0)),
        };
        // The screenshot's size (physical pixels) may differ from the
        // stream's (logical, with scaling): learn it now.
        let first = screen.capture().await?;
        *screen.size.lock().unwrap() = (first.width, first.height);
        Ok(screen)
    }

    async fn notify<B>(&self, method: &str, body: &B) -> Result<(), String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.conn
            .call_method(Some(DEST), PATH, Some(REMOTE), method, body)
            .await
            .map_err(err)?;
        Ok(())
    }

    fn opts() -> HashMap<&'static str, Value<'static>> {
        HashMap::new()
    }

    async fn keysym(&self, sym: u32, down: bool) -> Result<(), String> {
        self.notify(
            "NotifyKeyboardKeysym",
            &(
                self.session.as_ref(),
                Self::opts(),
                sym as i32,
                u32::from(down),
            ),
        )
        .await
    }
}

/// Calls a portal method that answers through a Request object, and
/// waits for the answer (the user may take a while in the dialog).
async fn request<B, F>(
    conn: &zbus::Connection,
    iface: &str,
    method: &str,
    body: F,
) -> Result<HashMap<String, OwnedValue>, String>
where
    F: Fn(&str) -> B,
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let t = token();
    let unique = conn
        .unique_name()
        .ok_or("no name on the session bus")?
        .to_string();
    let path = request_path(&unique, &t);
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.portal.Request")
        .member("Response")
        .path(ObjectPath::try_from(path.as_str()).map_err(err)?)
        .build()
        .map_err(err)?;
    let mut answers = zbus::MessageStream::for_match_rule(rule, conn, NonZeroUsize::new(4))
        .await
        .map_err(err)?;
    conn.call_method(Some(DEST), PATH, Some(iface), method, &body(&t))
        .await
        .map_err(err)?;
    // The dialog may stay up a while; five minutes at most.
    let msg = tokio::time::timeout(std::time::Duration::from_secs(300), answers.next())
        .await
        .map_err(|_| "the desktop portal's dialog wasn't answered in five minutes".to_string())?
        .ok_or("the desktop portal went away")?
        .map_err(err)?;
    let (code, results): (u32, HashMap<String, OwnedValue>) =
        msg.body().deserialize().map_err(err)?;
    match code {
        0 => Ok(results),
        1 => Err("you said no in the desktop portal's dialog".into()),
        _ => Err(format!("the desktop portal refused {method}")),
    }
}

#[async_trait::async_trait]
impl Screen for PortalScreen {
    fn label(&self) -> String {
        "your desktop (Wayland, through the desktop portal)".into()
    }

    fn kind(&self) -> Kind {
        Kind::Real
    }

    async fn size(&self) -> Result<(u32, u32), String> {
        Ok(*self.size.lock().unwrap())
    }

    async fn capture(&self) -> Result<Frame, String> {
        let r = request(&self.conn, SHOT, "Screenshot", |t| {
            (
                "",
                HashMap::from([
                    ("handle_token", Value::from(t.to_string())),
                    ("interactive", Value::from(false)),
                ]),
            )
        })
        .await?;
        let uri: String = r
            .get("uri")
            .and_then(conv::<String>)
            .ok_or("the desktop portal gave no screenshot")?;
        let path = uri
            .strip_prefix("file://")
            .map(percent_decode)
            .ok_or("the desktop portal's screenshot isn't a file")?;
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| format!("{path}: {e}"));
        // It saved it among your pictures: gone at once.
        let _ = tokio::fs::remove_file(&path).await;
        Frame::decode(&bytes?)
    }

    async fn send(&self, inputs: &[Input]) -> Result<(), String> {
        let shot = *self.size.lock().unwrap();
        for i in inputs {
            match i {
                Input::Move(p) => {
                    let (x, y) = to_stream(*p, shot, self.stream_size);
                    self.notify(
                        "NotifyPointerMotionAbsolute",
                        &(self.session.as_ref(), Self::opts(), self.stream, x, y),
                    )
                    .await?;
                    *self.pointer.lock().unwrap() = *p;
                }
                Input::Press(b) | Input::Release(b) => {
                    let down = matches!(i, Input::Press(_));
                    self.notify(
                        "NotifyPointerButton",
                        &(
                            self.session.as_ref(),
                            Self::opts(),
                            evdev_button(*b),
                            u32::from(down),
                        ),
                    )
                    .await?;
                }
                Input::Wheel { dx, dy } => {
                    for (axis, steps) in [(0u32, *dy), (1u32, *dx)] {
                        if steps != 0 {
                            self.notify(
                                "NotifyPointerAxisDiscrete",
                                &(self.session.as_ref(), Self::opts(), axis, steps),
                            )
                            .await?;
                        }
                    }
                }
                Input::KeyDown(k) => self.keysym(k.keysym, true).await?,
                Input::KeyUp(k) => self.keysym(k.keysym, false).await?,
                Input::Text(t) => {
                    for c in t.chars() {
                        let s = char_keysym(c);
                        self.keysym(s, true).await?;
                        self.keysym(s, false).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn pointer(&self) -> Result<Point, String> {
        // The portal doesn't tell: where it was last put.
        Ok(*self.pointer.lock().unwrap())
    }
}

impl Drop for PortalScreen {
    fn drop(&mut self) {
        // Closing the session ends control (the compositor's indicator
        // goes away).
        let conn = self.conn.clone();
        let session = self.session.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = conn
                    .call_method(
                        Some(DEST),
                        session.as_ref(),
                        Some("org.freedesktop.portal.Session"),
                        "Close",
                        &(),
                    )
                    .await;
            });
        }
    }
}

/// `%20` and the like in a file URI.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_paths() {
        assert_eq!(
            request_path(":1.42", "cloak1"),
            "/org/freedesktop/portal/desktop/request/1_42/cloak1"
        );
    }

    #[test]
    fn points_on_a_scaled_screen() {
        // A 2× screen: the screenshot is 2560×1600, the stream 1280×800.
        assert_eq!(
            to_stream(Point::new(1000, 500), (2560, 1600), (1280, 800)),
            (500.0, 250.0)
        );
        assert_eq!(evdev_button(Button::Left), 0x110);
    }

    #[test]
    fn file_uris() {
        assert_eq!(
            percent_decode("/home/u/Pictures/Screenshot%20from%202026.png"),
            "/home/u/Pictures/Screenshot from 2026.png"
        );
        assert_eq!(percent_decode("/a%2"), "/a%2");
    }
}
