//! An X11 display, over x11rb (pure Rust): screenshots with `GetImage`,
//! input with the XTEST extension, the pointer with `QueryPointer`.
//!
//! It works against any X server: the sandbox's virtual one
//! ([`crate::virt`]), or your own X11 session (only when you allow it).
//! Under Wayland, an X server (XWayland) sees only X11 apps: your desktop
//! is reached through the portal instead ([`crate::portal`]).
//!
//! Characters the keyboard map has no key for (`é` on a US map, emoji)
//! are typed by mapping a spare key code to them for the moment, as
//! xdotool does.

use std::collections::HashMap;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use x11rb::connection::{Connection, RequestConnection};
use x11rb::protocol::xproto::{self, ConnectionExt as _, ImageFormat, ImageOrder};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::{DefaultStream, RustConnection};

use crate::action::{Button, Point};
use crate::frame::Frame;
use crate::keys::char_keysym;
use crate::screen::{Input, Kind, Screen};
use crate::xauth::{Cookie, MIT};

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION: u8 = 6;
const SHIFT_L: u32 = 0xffe1;

/// How pixels are laid out in the server's images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixelFormat {
    /// Bits a pixel takes (24 or 32).
    pub bits_per_pixel: u8,
    /// Rows are padded to this many bits.
    pub scanline_pad: u8,
    /// The colour masks.
    pub red: u32,
    /// Green.
    pub green: u32,
    /// Blue.
    pub blue: u32,
    /// Most significant byte first.
    pub msb_first: bool,
}

impl PixelFormat {
    /// RGB pixels from an image's bytes (`width` × `height`).
    pub fn to_rgb(&self, data: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
        let bpp = self.bits_per_pixel as usize;
        if bpp != 24 && bpp != 32 {
            return Err(format!(
                "the display uses {bpp} bits a pixel: only 24 and 32 are read (start it with \
                 a depth of 24)"
            ));
        }
        let bytes = bpp / 8;
        let pad = (self.scanline_pad as usize).max(8);
        let stride = (width as usize * bpp).div_ceil(pad) * pad / 8;
        if data.len() < stride * height as usize {
            return Err("the display sent a picture smaller than the screen".into());
        }
        let shift = |m: u32| m.trailing_zeros();
        let (rs, gs, bs) = (shift(self.red), shift(self.green), shift(self.blue));
        let scale = |v: u32, m: u32, s: u32| -> u8 {
            let max = m >> s;
            if max == 0 {
                0
            } else if max == 255 {
                v as u8
            } else {
                ((v as u64 * 255) / max as u64) as u8
            }
        };
        let mut out = Vec::with_capacity((width * height * 3) as usize);
        for y in 0..height as usize {
            let row = &data[y * stride..];
            for x in 0..width as usize {
                let p = &row[x * bytes..x * bytes + bytes];
                let mut v: u32 = 0;
                if self.msb_first {
                    for b in p {
                        v = (v << 8) | *b as u32;
                    }
                } else {
                    for b in p.iter().rev() {
                        v = (v << 8) | *b as u32;
                    }
                }
                out.push(scale((v & self.red) >> rs, self.red, rs));
                out.push(scale((v & self.green) >> gs, self.green, gs));
                out.push(scale((v & self.blue) >> bs, self.blue, bs));
            }
        }
        Ok(out)
    }
}

/// The X button number for a button, and for wheel steps.
pub fn button_number(b: Button) -> u8 {
    match b {
        Button::Left => 1,
        Button::Middle => 2,
        Button::Right => 3,
        Button::Back => 8,
        Button::Forward => 9,
    }
}

/// The keyboard map: which key code (and shift level) gives a keysym.
#[derive(Clone, Debug, Default)]
pub struct Keymap {
    min: u8,
    per: usize,
    syms: Vec<u32>,
}

impl Keymap {
    /// From `GetKeyboardMapping`'s answer for codes from `min`.
    pub fn new(min: u8, per: usize, syms: Vec<u32>) -> Keymap {
        Keymap { min, per, syms }
    }

    /// The code and level (0 plain, 1 shifted) that type `keysym`. For a
    /// letter, its case's level.
    pub fn find(&self, keysym: u32) -> Option<(u8, u8)> {
        if self.per == 0 {
            return None;
        }
        for (i, chunk) in self.syms.chunks(self.per).enumerate() {
            for (level, sym) in chunk.iter().take(2).enumerate() {
                if *sym == keysym {
                    return Some((self.min + i as u8, level as u8));
                }
            }
            // A lowercase-only entry still types the uppercase letter
            // shifted (X's default rule).
            if chunk.len() == 1 || chunk.get(1) == Some(&0) {
                let lower = chunk[0];
                if (0x61..=0x7a).contains(&lower) && keysym == lower - 0x20 {
                    return Some((self.min + i as u8, 1));
                }
            }
        }
        None
    }

    /// A key code with nothing on it (to borrow for an unmapped
    /// character), the last one first.
    pub fn spare(&self) -> Option<u8> {
        if self.per == 0 {
            return None;
        }
        self.syms
            .chunks(self.per)
            .enumerate()
            .rev()
            .find(|(_, c)| c.iter().all(|s| *s == 0))
            .map(|(i, _)| self.min + i as u8)
    }

    /// Sets a code's keysyms (after borrowing it).
    pub fn set(&mut self, code: u8, keysym: u32) {
        let i = (code - self.min) as usize * self.per;
        for s in &mut self.syms[i..i + self.per] {
            *s = keysym;
        }
    }
}

struct Inner {
    conn: RustConnection,
    root: xproto::Window,
    width: u16,
    height: u16,
    format: PixelFormat,
    keymap: Mutex<Keymap>,
    /// Keys pressed with shift added for them (released together).
    shifted: Mutex<HashMap<u32, bool>>,
}

/// An X display.
#[derive(Clone)]
pub struct X11Screen {
    inner: Arc<Inner>,
    label: String,
    kind: Kind,
}

impl X11Screen {
    /// Connects to `display` (`:5`), with this cookie if given (else the
    /// usual `XAUTHORITY`). `kind`: whose screen it is.
    pub fn connect(
        display: &str,
        cookie: Option<&Cookie>,
        kind: Kind,
        label: &str,
    ) -> Result<X11Screen, String> {
        let fail =
            |e: &dyn std::fmt::Display| format!("connecting to the X display {display}: {e}");
        let conn = match (cookie, local_number(display)) {
            (Some(c), Some(n)) => {
                let path = format!("/tmp/.X11-unix/X{n}");
                let stream = UnixStream::connect(&path).map_err(|e| fail(&e))?;
                let (stream, _) = DefaultStream::from_unix_stream(stream).map_err(|e| fail(&e))?;
                RustConnection::connect_to_stream_with_auth_info(
                    stream,
                    0,
                    MIT.as_bytes().to_vec(),
                    c.bytes().to_vec(),
                )
                .map_err(|e| fail(&e))?
            }
            _ => {
                RustConnection::connect(Some(display))
                    .map_err(|e| fail(&e))?
                    .0
            }
        };
        Self::from_connection(conn, kind, label)
    }

    fn from_connection(conn: RustConnection, kind: Kind, label: &str) -> Result<X11Screen, String> {
        let setup = conn.setup();
        let screen = setup.roots.first().ok_or("the X display has no screen")?;
        let depth = screen.root_depth;
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| d.visuals.iter())
            .find(|v| v.visual_id == screen.root_visual)
            .ok_or("the X display's visual wasn't found")?;
        let pix = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == depth)
            .ok_or("the X display's pixel format wasn't found")?;
        let format = PixelFormat {
            bits_per_pixel: pix.bits_per_pixel,
            scanline_pad: pix.scanline_pad,
            red: visual.red_mask,
            green: visual.green_mask,
            blue: visual.blue_mask,
            msb_first: setup.image_byte_order == ImageOrder::MSB_FIRST,
        };
        let (root, width, height) = (screen.root, screen.width_in_pixels, screen.height_in_pixels);
        let (min, max) = (setup.min_keycode, setup.max_keycode);
        if conn
            .extension_information(x11rb::protocol::xtest::X11_EXTENSION_NAME)
            .map_err(|e| e.to_string())?
            .is_none()
        {
            return Err(
                "the X display has no XTEST extension, so it can't be driven (Xvfb and Xephyr \
                 have it unless started with -extension XTEST)"
                    .into(),
            );
        }
        let km = conn
            .get_keyboard_mapping(min, max - min + 1)
            .map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| e.to_string())?;
        let keymap = Keymap::new(min, km.keysyms_per_keycode as usize, km.keysyms);
        Ok(X11Screen {
            inner: Arc::new(Inner {
                conn,
                root,
                width,
                height,
                format,
                keymap: Mutex::new(keymap),
                shifted: Mutex::default(),
            }),
            label: label.to_string(),
            kind,
        })
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Inner) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || f(&inner))
            .await
            .map_err(|e| format!("the X connection's worker failed: {e}"))?
    }
}

/// The number of a local display (`:5`, `:5.0`, `unix:5`).
pub fn local_number(display: &str) -> Option<u32> {
    let rest = display
        .strip_prefix(':')
        .or_else(|| display.strip_prefix("unix:"))?;
    rest.split('.').next()?.parse().ok()
}

impl Inner {
    fn x(&self, e: impl std::fmt::Display) -> String {
        format!("the X display: {e}")
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) -> Result<(), String> {
        self.conn
            .xtest_fake_input(kind, detail, 0, self.root, x, y, 0)
            .map_err(|e| self.x(e))?;
        Ok(())
    }

    fn sync(&self) -> Result<(), String> {
        self.conn
            .get_input_focus()
            .map_err(|e| self.x(e))?
            .reply()
            .map_err(|e| self.x(e))?;
        Ok(())
    }

    /// The code (and whether shift is needed) for a keysym, borrowing a
    /// spare code for one the map hasn't got.
    fn code(&self, keysym: u32) -> Result<(u8, bool), String> {
        let mut km = self.keymap.lock().unwrap();
        if let Some((code, level)) = km.find(keysym) {
            return Ok((code, level == 1));
        }
        let code = km
            .spare()
            .ok_or("the keyboard map has no spare key for this character")?;
        let per = km.per;
        self.conn
            .change_keyboard_mapping(1, code, per as u8, &vec![keysym; per])
            .map_err(|e| self.x(e))?;
        self.sync()?;
        km.set(code, keysym);
        drop(km);
        // Apps read the new map when they're told it changed.
        std::thread::sleep(std::time::Duration::from_millis(20));
        Ok((code, false))
    }

    fn key(&self, keysym: u32, down: bool) -> Result<(), String> {
        let (code, shift) = self.code(keysym)?;
        let (shift_code, _) = self.code(SHIFT_L)?;
        if down {
            if shift {
                self.fake(KEY_PRESS, shift_code, 0, 0)?;
            }
            self.fake(KEY_PRESS, code, 0, 0)?;
            self.shifted.lock().unwrap().insert(keysym, shift);
        } else {
            self.fake(KEY_RELEASE, code, 0, 0)?;
            if self.shifted.lock().unwrap().remove(&keysym) == Some(true) {
                self.fake(KEY_RELEASE, shift_code, 0, 0)?;
            }
        }
        Ok(())
    }

    fn input(&self, i: &Input) -> Result<(), String> {
        match i {
            Input::Move(p) => self.fake(
                MOTION,
                0,
                p.x.clamp(0, self.width as i32 - 1) as i16,
                p.y.clamp(0, self.height as i32 - 1) as i16,
            )?,
            Input::Press(b) => self.fake(BUTTON_PRESS, button_number(*b), 0, 0)?,
            Input::Release(b) => self.fake(BUTTON_RELEASE, button_number(*b), 0, 0)?,
            Input::KeyDown(k) => self.key(k.keysym, true)?,
            Input::KeyUp(k) => self.key(k.keysym, false)?,
            Input::Text(t) => {
                for c in t.chars() {
                    let sym = char_keysym(c);
                    self.key(sym, true)?;
                    self.key(sym, false)?;
                    self.conn.flush().map_err(|e| self.x(e))?;
                    // Some apps drop keys sent faster than they read.
                    std::thread::sleep(std::time::Duration::from_millis(4));
                }
            }
            Input::Wheel { dx, dy } => {
                let steps = [
                    (if *dy < 0 { 4 } else { 5 }, dy.unsigned_abs()),
                    (if *dx < 0 { 6 } else { 7 }, dx.unsigned_abs()),
                ];
                for (button, n) in steps {
                    for _ in 0..n {
                        self.fake(BUTTON_PRESS, button, 0, 0)?;
                        self.fake(BUTTON_RELEASE, button, 0, 0)?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Screen for X11Screen {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn kind(&self) -> Kind {
        self.kind
    }

    async fn size(&self) -> Result<(u32, u32), String> {
        Ok((self.inner.width as u32, self.inner.height as u32))
    }

    async fn capture(&self) -> Result<Frame, String> {
        self.blocking(|i| {
            let r = i
                .conn
                .get_image(ImageFormat::Z_PIXMAP, i.root, 0, 0, i.width, i.height, !0)
                .map_err(|e| i.x(e))?
                .reply()
                .map_err(|e| i.x(e))?;
            let (w, h) = (i.width as u32, i.height as u32);
            Ok(Frame {
                width: w,
                height: h,
                rgb: i.format.to_rgb(&r.data, w, h)?,
            })
        })
        .await
    }

    async fn send(&self, inputs: &[Input]) -> Result<(), String> {
        let inputs = inputs.to_vec();
        self.blocking(move |i| {
            for input in &inputs {
                i.input(input)?;
            }
            i.conn.flush().map_err(|e| i.x(e))?;
            i.sync()
        })
        .await
    }

    async fn pointer(&self) -> Result<Point, String> {
        self.blocking(|i| {
            let r = i
                .conn
                .query_pointer(i.root)
                .map_err(|e| i.x(e))?
                .reply()
                .map_err(|e| i.x(e))?;
            Ok(Point::new(r.root_x as i32, r.root_y as i32))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixels_of_the_usual_formats() {
        // 32 bits, BGRX little endian (what Xvfb and Xorg use).
        let f = PixelFormat {
            bits_per_pixel: 32,
            scanline_pad: 32,
            red: 0xff0000,
            green: 0xff00,
            blue: 0xff,
            msb_first: false,
        };
        let data = [0x30, 0x20, 0x10, 0x00, 0xff, 0xfe, 0xfd, 0x00];
        assert_eq!(
            f.to_rgb(&data, 2, 1).unwrap(),
            vec![0x10, 0x20, 0x30, 0xfd, 0xfe, 0xff]
        );
        // Big endian.
        let be = PixelFormat {
            msb_first: true,
            ..f
        };
        assert_eq!(
            be.to_rgb(&[0x00, 0x10, 0x20, 0x30], 1, 1).unwrap(),
            vec![0x10, 0x20, 0x30]
        );
        // 16 bits: refused, saying what to do.
        let s = PixelFormat {
            bits_per_pixel: 16,
            ..f
        };
        assert!(s.to_rgb(&[0; 4], 2, 1).unwrap_err().contains("depth of 24"));
        // Padded rows: 3 pixels of 24 bits are 9 bytes, padded to 12.
        let p = PixelFormat {
            bits_per_pixel: 24,
            ..f
        };
        let mut data = vec![0u8; 24];
        data[12] = 0xff; // row 2, pixel 1, blue
        let rgb = p.to_rgb(&data, 3, 2).unwrap();
        assert_eq!(&rgb[9..12], &[0, 0, 0xff]);
        assert!(p.to_rgb(&data[..20], 3, 2).is_err());
    }

    #[test]
    fn keymap_lookups() {
        // Codes 8 to 11: a/A, 1/!, nothing, lowercase-only b.
        let km = Keymap::new(8, 2, vec![0x61, 0x41, 0x31, 0x21, 0, 0, 0x62, 0]);
        assert_eq!(km.find(0x61), Some((8, 0)));
        assert_eq!(km.find(0x41), Some((8, 1)));
        assert_eq!(km.find(0x21), Some((9, 1)));
        assert_eq!(km.find(0x42), Some((11, 1)));
        assert_eq!(km.find(0xe9), None);
        assert_eq!(km.spare(), Some(10));
        let mut km = km;
        km.set(10, 0xe9);
        assert_eq!(km.find(0xe9), Some((10, 0)));
        assert_eq!(km.spare(), None);
    }

    #[test]
    fn display_numbers() {
        assert_eq!(local_number(":5"), Some(5));
        assert_eq!(local_number(":12.0"), Some(12));
        assert_eq!(local_number("unix:3"), Some(3));
        assert_eq!(local_number("host:0"), None);
        assert_eq!(button_number(Button::Right), 3);
    }
}
