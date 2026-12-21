//! Your Wayland desktop on compositors whose desktop portal can't control
//! it (Hyprland, Sway, river, Wayfire, niri): their own protocols, over
//! wayland-client (pure Rust), the way `grim` and `wtype` work.
//!
//! - **Screenshots**: `zwlr_screencopy_manager_v1` copies the monitor into
//!   shared memory (with the pointer drawn in).
//! - **Pointer**: `zwlr_virtual_pointer_manager_v1`, moved absolutely on
//!   that monitor.
//! - **Keys**: `zwp_virtual_keyboard_manager_v1`. A virtual keyboard
//!   types through a keymap of its own; cloak gives it one holding just
//!   the keys it has needed so far, so any character can be typed
//!   whatever your layout, and your own keyboard's layout is untouched.
//!
//! These compositors don't ask you anything: cloak's own question (or
//! `real_desktop = "allow"`) is the only gate. On several monitors, one
//! is shown and driven: the one named (`[computer] monitor = "DP-1"`),
//! else the biggest.

use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_client::protocol::wl_pointer;
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum, delegate_noop};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1;
use wayland_protocols_wlr::screencopy::v1::client::zwlr_screencopy_frame_v1::{
    self, ZwlrScreencopyFrameV1,
};
use wayland_protocols_wlr::screencopy::v1::client::zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1;
use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1;
use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1;

use crate::action::{Button, Point};
use crate::frame::Frame;
use crate::keys::{Modifier, char_keysym};
use crate::screen::{Input, Kind, Screen};

/// The most keys one keymap holds (X keycodes stop at 255); past it the
/// keymap starts again.
const MAX_KEYS: usize = 240;

fn err(e: impl std::fmt::Display) -> String {
    format!("the Wayland compositor: {e}")
}

/// The keymap for these keysyms: key `i` is X keycode `i + 9` (evdev
/// `i + 1`), one level, so a keysym types as itself without Shift.
pub fn keymap(keysyms: &[u32]) -> String {
    let mut codes = String::new();
    let mut symbols = String::new();
    for (i, k) in keysyms.iter().enumerate() {
        codes.push_str(&format!("<K{i}> = {};\n", i + 9));
        symbols.push_str(&format!("key <K{i}> {{[ 0x{k:x} ]}};\n"));
    }
    format!(
        "xkb_keymap {{\nxkb_keycodes \"cloak\" {{\nminimum = 8;\nmaximum = {};\n{codes}}};\n\
         xkb_types \"cloak\" {{ include \"complete\" }};\n\
         xkb_compatibility \"cloak\" {{ include \"complete\" }};\n\
         xkb_symbols \"cloak\" {{\n{symbols}}};\n}};\n",
        keysyms.len() + 9
    )
}

/// The modifier mask bit (Shift, Control, Mod1, Mod4 in the standard
/// keymap) a modifier holds down.
pub fn modifier_bit(m: Modifier) -> u32 {
    match m {
        Modifier::Shift => 1,
        Modifier::Ctrl => 4,
        Modifier::Alt => 8,
        Modifier::Super => 64,
    }
}

/// Screen-copy pixels (`stride` bytes a row, 4 bytes a pixel) as RGB.
/// `bgr`: blue first in memory (wl_shm's ARGB/XRGB, little-endian).
pub fn to_rgb(data: &[u8], (w, h): (u32, u32), stride: u32, bgr: bool, flip: bool) -> Vec<u8> {
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        let row = if flip { h - 1 - y } else { y };
        let start = (row * stride) as usize;
        for px in data[start..start + (w * 4) as usize].as_chunks::<4>().0 {
            if bgr {
                rgb.extend_from_slice(&[px[2], px[1], px[0]]);
            } else {
                rgb.extend_from_slice(&px[..3]);
            }
        }
    }
    rgb
}

/// The evdev code for a button.
fn button_code(b: Button) -> u32 {
    match b {
        Button::Left => 0x110,
        Button::Right => 0x111,
        Button::Middle => 0x112,
        Button::Back => 0x113,
        Button::Forward => 0x114,
    }
}

/// One screenshot's events so far.
#[derive(Default)]
struct Copy {
    buffers: Vec<(wl_shm::Format, u32, u32, u32)>,
    listed: bool,
    flip: bool,
    ready: bool,
    failed: bool,
}

/// A monitor the compositor told of.
struct Monitor {
    output: WlOutput,
    name: Option<String>,
    pixels: u64,
}

#[derive(Default)]
struct State {
    monitors: Vec<Monitor>,
    copy: Copy,
}

/// Which monitor: the one named, else the biggest (the first of equals).
pub fn choose(monitors: &[(Option<String>, u64)], named: Option<&str>) -> Result<usize, String> {
    if let Some(n) = named {
        return monitors
            .iter()
            .position(|m| m.0.as_deref() == Some(n))
            .ok_or_else(|| {
                let names: Vec<_> = monitors.iter().filter_map(|m| m.0.clone()).collect();
                format!("there's no monitor `{n}` (there are: {})", names.join(", "))
            });
    }
    let mut best: Option<usize> = None;
    for (i, m) in monitors.iter().enumerate() {
        if best.is_none_or(|b| m.1 > monitors[b].1) {
            best = Some(i);
        }
    }
    best.ok_or_else(|| "there's no monitor".into())
}

struct Wl {
    conn: Connection,
    queue: EventQueue<State>,
    qh: QueueHandle<State>,
    state: State,
    shm: WlShm,
    output: WlOutput,
    label: String,
    copier: ZwlrScreencopyManagerV1,
    pointer: ZwlrVirtualPointerV1,
    keyboard: ZwpVirtualKeyboardV1,
    keys: Vec<u32>,
    mods: u32,
    start: Instant,
    size: (u32, u32),
}

/// Memory to share with the compositor.
fn memfd(name: &std::ffi::CStr, len: u64) -> Result<std::fs::File, String> {
    // SAFETY: a plain syscall with a valid C string; the fd is ours.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(err(std::io::Error::last_os_error()));
    }
    // SAFETY: just opened, owned by nothing else.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    file.set_len(len).map_err(err)?;
    Ok(file)
}

impl Wl {
    fn open(monitor: Option<&str>) -> Result<Wl, String> {
        let conn = Connection::connect_to_env().map_err(err)?;
        let (globals, queue) = registry_queue_init::<State>(&conn).map_err(err)?;
        let qh = queue.handle();
        let missing = |what: &str| {
            format!(
                "it doesn't offer {what}, which controlling it needs (Sway, Hyprland, river \
                 and Wayfire do)"
            )
        };
        let copier: ZwlrScreencopyManagerV1 = globals
            .bind(&qh, 1..=3, ())
            .map_err(|_| missing("screen copying (wlr-screencopy)"))?;
        let pointers: ZwlrVirtualPointerManagerV1 = globals
            .bind(&qh, 1..=2, ())
            .map_err(|_| missing("a virtual pointer (wlr-virtual-pointer)"))?;
        let keyboards: ZwpVirtualKeyboardManagerV1 = globals
            .bind(&qh, 1..=1, ())
            .map_err(|_| missing("a virtual keyboard (virtual-keyboard-unstable-v1)"))?;
        let shm: WlShm = globals.bind(&qh, 1..=1, ()).map_err(err)?;
        let seat: WlSeat = globals
            .bind(&qh, 1..=1, ())
            .map_err(|_| err("it has no seat"))?;
        let mut state = State::default();
        for g in globals.contents().clone_list() {
            if g.interface == "wl_output" {
                let i = state.monitors.len();
                let output = globals.registry().bind(g.name, g.version.min(4), &qh, i);
                state.monitors.push(Monitor {
                    output,
                    name: None,
                    pixels: 0,
                });
            }
        }
        let mut queue = queue;
        queue.roundtrip(&mut state).map_err(err)?;
        let found: Vec<_> = state
            .monitors
            .iter()
            .map(|m| (m.name.clone(), m.pixels))
            .collect();
        let pick = choose(&found, monitor).map_err(err)?;
        let output = state.monitors[pick].output.clone();
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "Wayland".into());
        let label = match &state.monitors[pick].name {
            Some(o) => format!("your desktop ({desktop}, {o})"),
            None => format!("your desktop ({desktop})"),
        };
        let pointer = if pointers.version() >= 2 {
            pointers.create_virtual_pointer_with_output(Some(&seat), Some(&output), &qh, ())
        } else {
            pointers.create_virtual_pointer(Some(&seat), &qh, ())
        };
        let keyboard = keyboards.create_virtual_keyboard(&seat, &qh, ());
        let mut wl = Wl {
            conn,
            queue,
            qh,
            state,
            shm,
            output,
            label,
            copier,
            pointer,
            keyboard,
            keys: Vec::new(),
            mods: 0,
            start: Instant::now(),
            size: (0, 0),
        };
        wl.upload_keymap()?;
        wl.queue.roundtrip(&mut wl.state).map_err(err)?;
        Ok(wl)
    }

    fn time(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    fn dispatch_until(&mut self, done: impl Fn(&Copy) -> bool) -> Result<(), String> {
        while !done(&self.state.copy) {
            self.queue.blocking_dispatch(&mut self.state).map_err(err)?;
        }
        Ok(())
    }

    fn capture(&mut self) -> Result<Frame, String> {
        self.state.copy = Copy::default();
        let frame = self.copier.capture_output(1, &self.output, &self.qh, ());
        let v3 = self.copier.version() >= 3;
        self.dispatch_until(|c| c.failed || if v3 { c.listed } else { !c.buffers.is_empty() })?;
        let Some(&(format, w, h, stride)) = self.state.copy.buffers.iter().find(|b| {
            matches!(
                b.0,
                wl_shm::Format::Argb8888
                    | wl_shm::Format::Xrgb8888
                    | wl_shm::Format::Abgr8888
                    | wl_shm::Format::Xbgr8888
            )
        }) else {
            frame.destroy();
            return Err(err(if self.state.copy.failed {
                "it wouldn't copy the screen".to_string()
            } else {
                format!(
                    "its screen pixels come in a format cloak doesn't read ({:?})",
                    self.state.copy.buffers.first().map(|b| b.0)
                )
            }));
        };
        let len = stride as u64 * h as u64;
        let file = memfd(c"cloak-screen", len)?;
        let pool = self.shm.create_pool(file.as_fd(), len as i32, &self.qh, ());
        let buffer = pool.create_buffer(0, w as i32, h as i32, stride as i32, format, &self.qh, ());
        frame.copy(&buffer);
        let copied = self.dispatch_until(|c| c.ready || c.failed);
        frame.destroy();
        buffer.destroy();
        pool.destroy();
        copied?;
        if !self.state.copy.ready {
            return Err(err("it wouldn't copy the screen"));
        }
        let mut data = vec![0u8; len as usize];
        file.read_exact_at(&mut data, 0).map_err(err)?;
        let bgr = matches!(format, wl_shm::Format::Argb8888 | wl_shm::Format::Xrgb8888);
        self.size = (w, h);
        Ok(Frame {
            width: w,
            height: h,
            rgb: to_rgb(&data, (w, h), stride, bgr, self.state.copy.flip),
        })
    }

    fn upload_keymap(&mut self) -> Result<(), String> {
        let mut text = keymap(&self.keys).into_bytes();
        text.push(0);
        let file = memfd(c"cloak-keymap", text.len() as u64)?;
        file.write_all_at(&text, 0).map_err(err)?;
        // 1: XKB_V1.
        self.keyboard.keymap(1, file.as_fd(), text.len() as u32);
        self.queue.roundtrip(&mut self.state).map_err(err)?;
        Ok(())
    }

    /// The evdev code typing this keysym (added to the keymap if new).
    fn code(&mut self, keysym: u32) -> Result<u32, String> {
        if let Some(i) = self.keys.iter().position(|&k| k == keysym) {
            return Ok(i as u32 + 1);
        }
        if self.keys.len() >= MAX_KEYS {
            self.keys.clear();
        }
        self.keys.push(keysym);
        self.upload_keymap()?;
        Ok(self.keys.len() as u32)
    }

    fn key(&mut self, keysym: u32, modifier: Option<Modifier>, down: bool) -> Result<(), String> {
        if let Some(m) = modifier {
            let bit = modifier_bit(m);
            self.mods = if down {
                self.mods | bit
            } else {
                self.mods & !bit
            };
            self.keyboard.modifiers(self.mods, 0, 0, 0);
            return Ok(());
        }
        let code = self.code(keysym)?;
        let t = self.time();
        self.keyboard.key(t, code, u32::from(down));
        Ok(())
    }

    fn send(&mut self, inputs: &[Input]) -> Result<Option<Point>, String> {
        if self.size == (0, 0) {
            self.capture()?;
        }
        let mut moved = None;
        for i in inputs {
            let t = self.time();
            match i {
                Input::Move(p) => {
                    let (w, h) = self.size;
                    let x = (p.x.max(0) as u32).min(w.saturating_sub(1));
                    let y = (p.y.max(0) as u32).min(h.saturating_sub(1));
                    self.pointer.motion_absolute(t, x, y, w, h);
                    self.pointer.frame();
                    moved = Some(*p);
                }
                Input::Press(b) | Input::Release(b) => {
                    let state = if matches!(i, Input::Press(_)) {
                        wl_pointer::ButtonState::Pressed
                    } else {
                        wl_pointer::ButtonState::Released
                    };
                    self.pointer.button(t, button_code(*b), state);
                    self.pointer.frame();
                }
                Input::Wheel { dx, dy } => {
                    for (axis, steps) in [
                        (wl_pointer::Axis::VerticalScroll, *dy),
                        (wl_pointer::Axis::HorizontalScroll, *dx),
                    ] {
                        if steps != 0 {
                            self.pointer.axis_source(wl_pointer::AxisSource::Wheel);
                            self.pointer
                                .axis_discrete(t, axis, 15.0 * steps as f64, steps);
                            self.pointer.frame();
                        }
                    }
                }
                Input::KeyDown(k) => self.key(k.keysym, k.modifier, true)?,
                Input::KeyUp(k) => self.key(k.keysym, k.modifier, false)?,
                Input::Text(text) => {
                    for c in text.chars() {
                        let s = char_keysym(c);
                        self.key(s, None, true)?;
                        self.key(s, None, false)?;
                        self.conn.flush().map_err(err)?;
                    }
                }
            }
        }
        self.queue.roundtrip(&mut self.state).map_err(err)?;
        Ok(moved)
    }
}

impl Drop for Wl {
    fn drop(&mut self) {
        // Nothing left held down.
        if self.mods != 0 {
            self.keyboard.modifiers(0, 0, 0, 0);
        }
        self.pointer.destroy();
        let _ = self.conn.flush();
    }
}

/// Your desktop, through the compositor's own protocols.
pub struct WlrScreen {
    wl: Arc<Mutex<Wl>>,
    label: String,
    size: Mutex<(u32, u32)>,
    pointer: Mutex<Point>,
}

impl WlrScreen {
    /// Connects to the compositor (`WAYLAND_DISPLAY`) and takes a first
    /// screenshot of `monitor` (its name, like `DP-1`; None: the
    /// biggest), to know the size. Errors say what it lacks.
    pub async fn open(monitor: Option<String>) -> Result<WlrScreen, String> {
        tokio::task::spawn_blocking(move || {
            let mut wl = Wl::open(monitor.as_deref())?;
            wl.capture()?;
            let label = wl.label.clone();
            let size = wl.size;
            Ok(WlrScreen {
                wl: Arc::new(Mutex::new(wl)),
                label,
                size: Mutex::new(size),
                pointer: Mutex::new(Point::new(0, 0)),
            })
        })
        .await
        .map_err(|e| e.to_string())?
    }

    async fn with<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Wl) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let wl = self.wl.clone();
        tokio::task::spawn_blocking(move || f(&mut wl.lock().unwrap_or_else(|p| p.into_inner())))
            .await
            .map_err(|e| e.to_string())?
    }
}

#[async_trait::async_trait]
impl Screen for WlrScreen {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn kind(&self) -> Kind {
        Kind::Real
    }

    async fn size(&self) -> Result<(u32, u32), String> {
        Ok(*self.size.lock().unwrap())
    }

    async fn capture(&self) -> Result<Frame, String> {
        let f = self.with(|wl| wl.capture()).await?;
        *self.size.lock().unwrap() = (f.width, f.height);
        Ok(f)
    }

    async fn send(&self, inputs: &[Input]) -> Result<(), String> {
        let inputs = inputs.to_vec();
        if let Some(p) = self.with(move |wl| wl.send(&inputs)).await? {
            *self.pointer.lock().unwrap() = p;
        }
        Ok(())
    }

    async fn pointer(&self) -> Result<Point, String> {
        Ok(*self.pointer.lock().unwrap())
    }
}

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlOutput, usize> for State {
    fn event(
        state: &mut Self,
        _: &WlOutput,
        event: wl_output::Event,
        i: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let Some(m) = state.monitors.get_mut(*i) else {
            return;
        };
        match event {
            wl_output::Event::Name { name } => m.name = Some(name),
            wl_output::Event::Mode {
                flags: WEnum::Value(f),
                width,
                height,
                ..
            } if f.contains(wl_output::Mode::Current) => {
                m.pixels = width.max(0) as u64 * height.max(0) as u64;
            }
            _ => {}
        }
    }
}

impl Dispatch<ZwlrScreencopyFrameV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use zwlr_screencopy_frame_v1::Event as E;
        let c = &mut state.copy;
        match event {
            E::Buffer {
                format: WEnum::Value(f),
                width,
                height,
                stride,
            } => c.buffers.push((f, width, height, stride)),
            E::BufferDone => c.listed = true,
            E::Flags {
                flags: WEnum::Value(f),
            } => c.flip = f.contains(zwlr_screencopy_frame_v1::Flags::YInvert),
            E::Ready { .. } => c.ready = true,
            E::Failed => c.failed = true,
            _ => {}
        }
    }
}

delegate_noop!(State: ignore WlShm);
delegate_noop!(State: ignore WlShmPool);
delegate_noop!(State: ignore WlBuffer);
delegate_noop!(State: ignore WlSeat);
delegate_noop!(State: ZwlrScreencopyManagerV1);
delegate_noop!(State: ZwlrVirtualPointerManagerV1);
delegate_noop!(State: ZwlrVirtualPointerV1);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);
delegate_noop!(State: ZwpVirtualKeyboardV1);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keymap_types_each_keysym_as_itself() {
        let k = keymap(&[0x41, 0x0100_20ac]);
        assert!(k.contains("<K0> = 9;") && k.contains("<K1> = 10;"), "{k}");
        assert!(k.contains("key <K0> {[ 0x41 ]};"), "{k}");
        assert!(k.contains("key <K1> {[ 0x10020ac ]};"), "{k}");
        assert!(k.contains("maximum = 11;"), "{k}");
        assert!(keymap(&[]).contains("maximum = 9;"));
    }

    #[test]
    fn pixels_come_out_rgb_whichever_way_up() {
        // Two rows of one pixel, padded to 8 bytes a row; blue first.
        let data = [3, 2, 1, 0, 9, 9, 9, 9, 6, 5, 4, 0, 9, 9, 9, 9];
        assert_eq!(to_rgb(&data, (1, 2), 8, true, false), [1, 2, 3, 4, 5, 6]);
        assert_eq!(to_rgb(&data, (1, 2), 8, true, true), [4, 5, 6, 1, 2, 3]);
        assert_eq!(to_rgb(&data, (1, 2), 8, false, false), [3, 2, 1, 6, 5, 4]);
    }

    #[test]
    fn the_monitor_is_the_one_named_else_the_biggest() {
        let m = [
            (Some("HDMI-A-1".to_string()), 1920 * 1080),
            (Some("DP-3".to_string()), 3840 * 2160),
            (None, 3840 * 2160),
        ];
        assert_eq!(choose(&m, None), Ok(1));
        assert_eq!(choose(&m, Some("HDMI-A-1")), Ok(0));
        let e = choose(&m, Some("DP-9")).unwrap_err();
        assert!(e.contains("DP-9") && e.contains("HDMI-A-1, DP-3"), "{e}");
        assert!(choose(&[], None).is_err());
    }

    #[test]
    fn modifiers_are_the_standard_bits() {
        assert_eq!(modifier_bit(Modifier::Shift), 1);
        assert_eq!(modifier_bit(Modifier::Ctrl), 4);
        assert_eq!(modifier_bit(Modifier::Alt), 8);
        assert_eq!(modifier_bit(Modifier::Super), 64);
    }
}
