//! The terminal itself: raw mode undone however the session ends (panics
//! and ctrl+z included), and the redrawable area at the bottom (editor,
//! spinner, pickers) under the scrollback, drawn in one synchronized
//! update so it doesn't flicker.
//!
//! Everything the UI writes goes through [`Screen`]'s writer (the
//! terminal, or a buffer in tests: [`Screen::capture`]), at the size
//! [`size`] gives (fixed in tests with [`fix_size`]).
//!
//! Every line printed or drawn keeps only its colours: any other escape
//! sequence, control character or bidi control in it is dropped
//! ([`cloak_reqwest::safe::styled`]). Text from elsewhere is cleaned of
//! colours too before it's styled (`events::sanitize`, `text::Span::new`);
//! this is the second guard. Only [`Screen::write_raw`] (the `/copy`
//! clipboard sequence, a plain prompt's mark) writes as is.

use std::cell::Cell;
use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use crossterm::cursor::{Hide, MoveToColumn, MoveUp, Show};
use crossterm::event::{
    DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste, EnableFocusChange,
    KeyboardEnhancementFlags, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use crossterm::terminal::{self, BeginSynchronizedUpdate, Clear, ClearType, EndSynchronizedUpdate};

use super::text;

thread_local! {
    static FIXED: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

/// The terminal's size (columns, rows), with sane floors.
pub fn size() -> (usize, usize) {
    if let Some(s) = FIXED.with(Cell::get) {
        return s;
    }
    terminal::size()
        .map(|(w, h)| (w as usize, h as usize))
        .unwrap_or((80, 24))
}

/// Fixes the size [`size`] gives on this thread (none: the terminal's
/// again), so a test renders at a known width.
pub fn fix_size(size: Option<(usize, usize)>) {
    FIXED.with(|f| f.set(size));
}

/// A writer into a shared buffer: what a [`Screen::capture`] wrote.
#[derive(Clone, Default)]
pub struct Captured(pub Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// What was written, as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Raw mode, bracketed paste, focus events and (where the terminal has
/// it) the keyboard protocol that tells shift+enter from enter; all undone on drop, on a
/// panic, around ctrl+z, and on SIGTERM or SIGHUP.
pub struct RawGuard {
    enhanced: bool,
}

/// The terminal's state now: 0 as it was, 1 raw, 2 raw with the keyboard
/// protocol. What [`restore`] undoes from anywhere (a signal's task).
static RAW: AtomicU8 = AtomicU8::new(0);

/// Puts the terminal back as it was, if it's raw now.
pub fn restore() {
    match RAW.load(Ordering::SeqCst) {
        0 => {}
        n => leave(n == 2),
    }
}

/// The signal (SIGTERM or SIGHUP; on Windows, the window closing or
/// logging off) that asked the session to end, if one did: the exit code
/// is 128 plus it. See [`crate::quit`].
pub fn quit_signal() -> Option<i32> {
    crate::quit::signal()
}

/// Returns once SIGTERM or SIGHUP has come: input ends then, so the
/// session saves and leaves the usual way (a turn that runs stops first,
/// and saves).
pub async fn quitting() {
    crate::quit::quitting().await
}

/// Watches for SIGTERM and SIGHUP ([`crate::quit::watch`]): if the
/// session hasn't left within the grace time, the terminal is put back
/// and the process ends anyway.
fn watch_signals() {
    crate::quit::watch(|| {
        restore();
        let _ = std::io::stdout().write_all(b"\r\n");
    });
}

fn enter(enhanced: bool) -> std::io::Result<()> {
    terminal::enable_raw_mode()?;
    RAW.store(if enhanced { 2 } else { 1 }, Ordering::SeqCst);
    let mut out = std::io::stdout();
    // Focus events tell notifications whether you're looking.
    let _ = crossterm::execute!(out, EnableBracketedPaste, EnableFocusChange);
    if enhanced {
        let _ = crossterm::execute!(
            out,
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
        );
    }
    Ok(())
}

fn leave(enhanced: bool) {
    let mut out = std::io::stdout();
    if enhanced {
        let _ = crossterm::execute!(out, PopKeyboardEnhancementFlags);
    }
    let _ = crossterm::execute!(out, DisableBracketedPaste, DisableFocusChange, Show);
    let _ = terminal::disable_raw_mode();
    RAW.store(0, Ordering::SeqCst);
}

impl RawGuard {
    /// Takes over the terminal.
    pub fn new() -> std::io::Result<RawGuard> {
        terminal::enable_raw_mode()?;
        let enhanced = terminal::supports_keyboard_enhancement().unwrap_or(false);
        enter(enhanced)?;
        // A panic puts the terminal back before the message is printed.
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            leave(enhanced);
            let _ = std::io::stdout().write_all(b"\r\n");
            prev(info);
        }));
        watch_signals();
        Ok(RawGuard { enhanced })
    }

    /// Gives the terminal back while `f` runs (an editor), then takes it
    /// again.
    pub fn outside<T>(&self, f: impl FnOnce() -> T) -> T {
        leave(self.enhanced);
        let _ = std::io::stdout().flush();
        let out = f();
        let _ = enter(self.enhanced);
        out
    }

    /// Ctrl+Z: gives the terminal back and stops; on `fg`, takes it again.
    pub fn suspend(&self) {
        #[cfg(unix)]
        {
            leave(self.enhanced);
            let _ = std::io::stdout().flush();
            // SAFETY: raising a signal on our own process.
            unsafe {
                libc::raise(libc::SIGTSTP);
            }
            let _ = enter(self.enhanced);
        }
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        leave(self.enhanced);
        let _ = std::panic::take_hook();
    }
}

/// The bottom area, as last drawn.
pub struct Screen {
    /// Draw at all (not on a dumb terminal).
    pub fancy: bool,
    /// Where it all goes: the terminal, or a buffer in tests.
    out: Box<dyn Write + Send>,
    /// Each drawn row's width.
    widths: Vec<usize>,
    /// The cursor's row in them.
    cursor_row: usize,
    /// Its column.
    cursor_col: usize,
    /// The width they were drawn at.
    drawn_at: usize,
    /// What's drawn, to draw again after printing above it.
    frame: Vec<String>,
    frame_cursor: Option<(usize, usize)>,
}

impl Screen {
    /// A screen; `fancy` false prints only, never moves the cursor.
    pub fn new(fancy: bool) -> Screen {
        Screen::to(fancy, Box::new(std::io::stdout()))
    }

    /// A screen writing to `out`.
    pub fn to(fancy: bool, out: Box<dyn Write + Send>) -> Screen {
        Screen {
            fancy,
            out,
            widths: Vec::new(),
            cursor_row: 0,
            cursor_col: 0,
            drawn_at: 0,
            frame: Vec::new(),
            frame_cursor: None,
        }
    }

    /// A screen writing into a buffer, and the buffer: for tests.
    pub fn capture(fancy: bool) -> (Screen, Captured) {
        let c = Captured::default();
        (Screen::to(fancy, Box::new(c.clone())), c)
    }

    /// Writes straight to the output (a plain terminal's `? ` prompt).
    pub fn write_raw(&mut self, bytes: &[u8]) {
        let _ = self.out.write_all(bytes);
        let _ = self.out.flush();
    }

    /// What's drawn at the bottom now (rows, as given to [`Screen::draw`]).
    pub fn frame(&self) -> &[String] {
        &self.frame
    }

    /// Queues what clears the bottom area. When the terminal got
    /// narrower, rows it re-wrapped take more lines: they're counted.
    fn clear(&mut self, buf: &mut Vec<u8>, width: usize) {
        if self.widths.is_empty() {
            return;
        }
        let w = width.max(1);
        let up: usize = if width < self.drawn_at {
            self.widths[..self.cursor_row]
                .iter()
                .map(|r| r.max(&1).div_ceil(w))
                .sum::<usize>()
                + self.cursor_col / w
        } else {
            self.cursor_row
        };
        if up > 0 {
            let _ = crossterm::queue!(buf, MoveUp(up as u16));
        }
        let _ = crossterm::queue!(buf, MoveToColumn(0), Clear(ClearType::FromCursorDown));
        self.widths.clear();
    }

    /// Prints lines into the scrollback, above the bottom area, which is
    /// drawn again under them.
    pub fn print(&mut self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let mut buf = Vec::new();
        if self.fancy {
            let _ = crossterm::queue!(buf, BeginSynchronizedUpdate, Hide);
            self.clear(&mut buf, size().0);
        }
        for l in lines {
            buf.extend_from_slice(cloak_reqwest::safe::styled(l).as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        if self.fancy {
            let frame = std::mem::take(&mut self.frame);
            let cur = self.frame_cursor;
            self.queue_frame(&mut buf, frame, cur);
            let _ = crossterm::queue!(buf, EndSynchronizedUpdate);
        }
        let _ = self.out.write_all(&buf);
        let _ = self.out.flush();
    }

    /// Draws the bottom area: rows (each at most the width less one) and
    /// the cursor's place in them (none: hidden). Rows past the screen's
    /// height are cut, keeping the cursor's row in view.
    pub fn draw(&mut self, rows: Vec<String>, cursor: Option<(usize, usize)>) {
        if !self.fancy {
            return;
        }
        let mut buf = Vec::new();
        let _ = crossterm::queue!(buf, BeginSynchronizedUpdate, Hide);
        self.clear(&mut buf, size().0);
        self.queue_frame(&mut buf, rows, cursor);
        let _ = crossterm::queue!(buf, EndSynchronizedUpdate);
        let _ = self.out.write_all(&buf);
        let _ = self.out.flush();
    }

    fn queue_frame(
        &mut self,
        buf: &mut Vec<u8>,
        rows: Vec<String>,
        cursor: Option<(usize, usize)>,
    ) {
        let (w, h) = size();
        let max = h.saturating_sub(1).max(1);
        let (mut shown, mut cur) = (rows.clone(), cursor);
        if shown.len() > max {
            let row = cursor.map_or(shown.len() - 1, |c| c.0);
            let start = (shown.len() - max).min(row);
            shown = shown[start..start + max].to_vec();
            cur = cursor.map(|(r, c)| (r - start, c));
        }
        let shown: Vec<String> = shown
            .into_iter()
            .map(|r| {
                let r = cloak_reqwest::safe::styled(&r).into_owned();
                if text::width(&r) >= w {
                    text::truncate(&text::strip_ansi(&r), w.saturating_sub(1))
                } else {
                    r
                }
            })
            .collect();
        self.widths = shown.iter().map(|r| text::width(r)).collect();
        if self.widths.is_empty() {
            self.frame = rows;
            self.frame_cursor = cursor;
            return;
        }
        buf.extend_from_slice(shown.join("\r\n").as_bytes());
        let last = shown.len() - 1;
        let (row, col) = cur.unwrap_or((last, self.widths[last]));
        let up = last.saturating_sub(row);
        if up > 0 {
            let _ = crossterm::queue!(buf, MoveUp(up as u16));
        }
        let _ = crossterm::queue!(buf, MoveToColumn(col as u16));
        if cur.is_some() {
            let _ = crossterm::queue!(buf, Show);
        }
        self.cursor_row = row.min(last);
        self.cursor_col = col;
        self.drawn_at = w;
        self.frame = rows;
        self.frame_cursor = cursor;
    }

    /// Clears the bottom area and forgets it.
    pub fn take_down(&mut self) {
        if !self.fancy {
            return;
        }
        let mut buf = Vec::new();
        self.clear(&mut buf, size().0);
        self.frame.clear();
        self.frame_cursor = None;
        let _ = crossterm::queue!(buf, Show);
        let _ = self.out.write_all(&buf);
        let _ = self.out.flush();
    }

    /// Forgets the bottom area without clearing it (the screen was
    /// cleared, or the shell drew over it).
    pub fn forget(&mut self) {
        self.widths.clear();
    }
}
