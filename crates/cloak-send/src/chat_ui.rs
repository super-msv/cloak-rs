//! The `cloak chat` screen in a terminal: the history scrolls by as usual
//! (and stays in the scrollback after), with an input line kept at the
//! bottom that incoming messages never overwrite.

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossterm::cursor::MoveToColumn;
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event as TermEvent, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers,
};
use crossterm::style::{Print, Stylize};
use crossterm::terminal::{self, Clear, ClearType};
use crossterm::{execute, queue};
use tokio::sync::mpsc;

use crate::Link;
use crate::chat::chunks;
use crate::contacts::{Contact, Identity};
use crate::logo;
use crate::mailbox::{self, Choice, Content};
use crate::session::{Error, Kind, Session};
use crate::transfer::What;
use crate::transfer::clean;

/// The error a chat ends with when it has shown the real one already.
pub const SHOWN: &str = "(the chat ended with an error)";

const PROMPT: &str = "  › ";
const PROMPT_W: usize = 4;
/// Before each history line: the margin, the time, and gaps.
const MARGIN: &str = "  ";

/// Chats with the other side (called `peer` on screen) in the terminal.
/// `note` is a line for the header, like how the chat was set up.
pub async fn run(session: Session, peer: &str, note: &str) -> Result<(), String> {
    start(peer, note, Start::Live(Box::new(session))).await
}

/// A contact, for [`run_contact`].
pub struct Offline<'a> {
    pub link: &'a Link,
    pub me: &'a Identity,
    pub them: &'a Contact,
    /// The contacts folder (where collected items are remembered).
    pub dir: &'a std::path::Path,
    /// A watcher on their mailbox, opened before anything was collected
    /// from it (None: opened here, first).
    pub watcher: Option<mailbox::Watcher>,
}

/// Chats with a contact: live on `session` (a chat already agreed on), or
/// while they aren't online (None) what you type is left in their
/// mailbox, what they leave shows up, and it goes live when they join.
/// What they left before shows up as it's collected, meanwhile.
pub async fn run_contact(
    offline: Offline<'_>,
    session: Option<Session>,
    note: &str,
) -> Result<(), String> {
    let peer = offline.them.name.clone();
    match session {
        Some(session) => start(&peer, note, Start::Contact(offline, Box::new(session))).await,
        None => start(&peer, note, Start::Offline(offline)).await,
    }
}

enum Start<'a> {
    Live(Box<Session>),
    Contact(Offline<'a>, Box<Session>),
    Offline(Offline<'a>),
    Group(GroupChat<'a>),
}

/// A group, for [`run_group`].
pub struct GroupChat<'a> {
    pub link: &'a Link,
    pub me: &'a Identity,
    /// The contacts folder.
    pub dir: &'a std::path::Path,
    /// The group's name.
    pub name: String,
    /// The widest member name, to line messages up.
    pub name_w: usize,
}

/// Chats in a group: what you type goes to every member (now, or when
/// they're next online), and what they send shows up as it arrives.
pub async fn run_group(chat: GroupChat<'_>, note: &str) -> Result<(), String> {
    let title = format!("@{}", chat.name);
    start(&title, note, Start::Group(chat)).await
}

async fn start(peer: &str, note: &str, how: Start<'_>) -> Result<(), String> {
    let offset = std::thread::spawn(local_offset);
    let raw = Raw::enable().map_err(|e| e.to_string())?;
    let mut ui = Ui::new(peer, offset);
    ui.header(note).map_err(|e| e.to_string())?;

    let (events_tx, mut events) = mpsc::channel(64);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = read_events(events_tx, stop.clone());
    let mut backlog = Backlog::none();
    let result = match how {
        Start::Live(session) => ui.chat(*session, &mut events, &mut backlog).await,
        Start::Group(g) => {
            ui.name_w = ui.name_w.max(g.name_w.min(24));
            ui.group(&g, &mut events).await
        }
        Start::Contact(mut o, session) => {
            backlog = ui.backlog(&mut o).await;
            ui.chat(*session, &mut events, &mut backlog).await
        }
        Start::Offline(mut o) => {
            backlog = ui.backlog(&mut o).await;
            match ui.offline(&mut o, &mut events, &mut backlog).await {
                Ok(Some(session)) => ui.chat(session, &mut events, &mut backlog).await,
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            }
        }
    };
    // What was being collected: never left halfway (what's fetched is
    // gone from the relay), and shown.
    if let Some(got) = backlog.finish().await {
        let _ = ui.show_left(got);
    }
    stop.store(true, Ordering::Relaxed);
    drop(events);
    let _ = tokio::task::spawn_blocking(move || reader.join()).await;
    drop(raw);
    result
}

/// Raw mode, undone on drop (and by the panic hook).
struct Raw;

static RAW: AtomicBool = AtomicBool::new(false);

/// Debug output (`-v`) to stderr, lined up while the chat screen is in raw
/// mode (where a newline doesn't go back to the start of the line).
pub struct LogWriter;

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut err = io::stderr().lock();
        if RAW.load(Ordering::Relaxed) {
            let text = String::from_utf8_lossy(buf).replace('\n', "\r\n");
            err.write_all(b"\r\x1b[2K")?;
            err.write_all(text.as_bytes())?;
        } else {
            err.write_all(buf)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

impl Raw {
    fn enable() -> io::Result<Raw> {
        static HOOK: std::sync::Once = std::sync::Once::new();
        HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore();
                previous(info);
            }));
        });
        terminal::enable_raw_mode()?;
        RAW.store(true, Ordering::SeqCst);
        // Not on old Windows consoles; pasting is typing there.
        let _ = execute!(io::stdout(), EnableBracketedPaste);
        Ok(Raw)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        restore();
    }
}

fn restore() {
    if RAW.swap(false, Ordering::SeqCst) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        let _ = terminal::disable_raw_mode();
    }
}

/// Reads terminal events on a thread of its own (reads block), until
/// `stop` or the receiver goes.
fn read_events(tx: mpsc::Sender<TermEvent>, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match event::poll(Duration::from_millis(100)) {
                Ok(true) => match event::read() {
                    Ok(ev) => {
                        if tx.blocking_send(ev).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                Ok(false) => {}
                Err(_) => break,
            }
        }
    })
}

#[derive(Clone, Copy)]
enum Paint {
    Plain,
    Dim,
    Peer,
    You,
    Lock,
    Bad,
}

#[derive(Clone)]
enum Who {
    Peer,
    You,
    /// Someone in a group.
    Member(String),
}

enum Offset {
    Pending(Option<JoinHandle<i64>>),
    Known(i64),
}

struct Ui {
    out: io::Stdout,
    color: bool,
    peer: String,
    name_w: usize,
    width: usize,
    line: Line,
    offset: Offset,
}

enum Action {
    None,
    Send(String),
    Leave,
}

impl Ui {
    fn new(peer: &str, offset: JoinHandle<i64>) -> Ui {
        let peer = clean(peer);
        Ui {
            out: io::stdout(),
            color: std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
            name_w: width(&peer).max(3),
            peer,
            width: terminal::size().map(|(w, _)| w as usize).unwrap_or(80),
            line: Line::default(),
            offset: Offset::Pending(Some(offset)),
        }
    }

    fn paint(&self, text: &str, paint: Paint) -> String {
        if !self.color {
            return text.to_string();
        }
        match paint {
            Paint::Plain => text.to_string(),
            Paint::Dim => text.dark_grey().to_string(),
            Paint::Peer => text.magenta().bold().to_string(),
            Paint::You => text.cyan().bold().to_string(),
            Paint::Lock => text.green().bold().to_string(),
            Paint::Bad => text.red().bold().to_string(),
        }
    }

    /// Local time, like 14:02.
    fn clock(&mut self) -> String {
        self.clock_at(None)
    }

    /// Local time of `at` (Unix seconds), or now.
    fn clock_at(&mut self, at: Option<u64>) -> String {
        if let Offset::Pending(handle) = &mut self.offset {
            let off = handle.take().and_then(|h| h.join().ok()).unwrap_or(0);
            self.offset = Offset::Known(off);
        }
        let Offset::Known(off) = self.offset else {
            unreachable!()
        };
        let now = at.map(|t| t as i64).unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        let minutes = (now + off).div_euclid(60).rem_euclid(24 * 60);
        format!("{:02}:{:02}", minutes / 60, minutes % 60)
    }

    /// The top: the logo, "CLOAK CHAT" in big letters, who it's with, the
    /// note and the keys, laid out for the terminal's width; the box below
    /// on narrow terminals.
    fn header(&mut self, note: &str) -> io::Result<()> {
        let colors = if self.color {
            logo::Colors::detect()
        } else {
            logo::Colors::None
        };
        let keys = "Enter sends · ↑ history · Ctrl-D leaves";
        let with = format!(
            "{}{}{}",
            self.paint("end-to-end encrypted", Paint::Lock),
            " chat with ",
            self.paint(&self.peer, Paint::Peer)
        );
        let with_w = width("end-to-end encrypted chat with ") + width(&self.peer);
        let info = [
            with,
            self.paint(&clean(note), Paint::Dim),
            self.paint(keys, Paint::Dim),
        ];
        let info_w = with_w.max(width(&clean(note))).max(width(keys));
        let figure = logo::lines(colors);
        let gap = "   ";
        let beside = MARGIN.len() + logo::WIDTH + gap.len();
        let mut rows: Vec<String> = Vec::new();
        if self.width > beside + logo::TITLE_WIDTH.max(info_w) {
            // The figure, with the title and then the rest beside it.
            let title = logo::title(colors);
            for (i, fig) in figure.iter().enumerate() {
                let right = match i {
                    0..=3 => title[i].clone(),
                    5..=7 => info[i - 5].clone(),
                    _ => String::new(),
                };
                rows.push(format!("{MARGIN}{fig}{gap}{right}"));
            }
        } else if self.width > MARGIN.len() + logo::TITLE_WIDTH && self.width > beside + info_w {
            // The title on top, then the figure with the rest beside it.
            for line in logo::title(colors) {
                rows.push(format!("{MARGIN}{line}"));
            }
            rows.push(String::new());
            for (i, fig) in figure.iter().enumerate() {
                let right = if (3..6).contains(&i) {
                    info[i - 3].clone()
                } else {
                    String::new()
                };
                rows.push(format!("{MARGIN}{fig}{gap}{right}"));
            }
        } else if self.width > beside + info_w {
            // The figure with a small title and the rest beside it.
            let name = logo::paint("C l o a k   C h a t", 0.3, colors);
            for (i, fig) in figure.iter().enumerate() {
                let right = match i {
                    2 => name.clone(),
                    4..=6 => info[i - 4].clone(),
                    _ => String::new(),
                };
                rows.push(format!("{MARGIN}{fig}{gap}{right}"));
            }
        } else {
            return self.boxed_header(note);
        }
        let text = format!(
            "\r\n{}\r\n\r\n",
            rows.iter()
                .map(|r| r.trim_end())
                .collect::<Vec<_>>()
                .join("\r\n")
        );
        queue!(self.out, Print(text))?;
        self.out.flush()
    }

    /// The header as a box, for narrow terminals.
    fn boxed_header(&mut self, note: &str) -> io::Result<()> {
        let keys = "Enter sends · ↑ history · Ctrl-D leaves";
        // (text, its paint) pieces per line; the first starts with the lock.
        let lines: Vec<Vec<(String, Paint)>> = vec![
            vec![
                ("🔒  ".into(), Paint::Plain),
                ("end-to-end encrypted".into(), Paint::Lock),
                (" chat with ".into(), Paint::Plain),
                (self.peer.clone(), Paint::Peer),
            ],
            vec![("    ".into(), Paint::Plain), (clean(note), Paint::Dim)],
            vec![("    ".into(), Paint::Plain), (keys.into(), Paint::Dim)],
        ];
        let widths: Vec<usize> = lines
            .iter()
            .map(|l| l.iter().map(|(t, _)| width(t)).sum())
            .collect();
        let inner = widths.iter().copied().max().unwrap_or(0) + 4;
        let boxed = MARGIN.len() + inner + 2 < self.width;
        let mut text = String::from("\r\n");
        if boxed {
            let rule = "─".repeat(inner);
            text += &format!(
                "{MARGIN}{}\r\n",
                self.paint(&format!("╭{rule}╮"), Paint::Dim)
            );
        }
        for (pieces, w) in lines.iter().zip(&widths) {
            let body: String = pieces.iter().map(|(t, p)| self.paint(t, *p)).collect();
            if boxed {
                let bar = self.paint("│", Paint::Dim);
                let pad = " ".repeat(inner - 2 - w);
                text += &format!("{MARGIN}{bar}  {body}{pad}{bar}\r\n");
            } else {
                text += &format!("{MARGIN}{body}\r\n");
            }
        }
        if boxed {
            let rule = "─".repeat(inner);
            text += &format!(
                "{MARGIN}{}\r\n",
                self.paint(&format!("╰{rule}╯"), Paint::Dim)
            );
        }
        text += "\r\n";
        queue!(self.out, Print(text))?;
        self.out.flush()
    }

    /// A message in the history, above the input line.
    fn message(&mut self, who: Who, text: &str) -> io::Result<()> {
        self.message_at(who, text, None)
    }

    /// A message sent at `at` (Unix seconds), or now.
    fn message_at(&mut self, who: Who, text: &str, at: Option<u64>) -> io::Result<()> {
        let (name, paint) = match who {
            Who::Peer => (self.peer.clone(), Paint::Peer),
            Who::You => ("you".to_string(), Paint::You),
            Who::Member(name) => (clean(&name), Paint::Peer),
        };
        let time = self.clock_at(at);
        let indent = MARGIN.len() + 5 + 2 + self.name_w + 2;
        let room = self.width.saturating_sub(indent + 1).max(10);
        let text = text.replace('\t', "    ");
        let mut out = String::new();
        for (i, row) in wrap(&text, room).iter().enumerate() {
            if i == 0 {
                let pad = " ".repeat(self.name_w.saturating_sub(width(&name)));
                out += &format!(
                    "{MARGIN}{}  {}{pad}  {row}\r\n",
                    self.paint(&time, Paint::Dim),
                    self.paint(&name, paint)
                );
            } else {
                out += &format!("{}{row}\r\n", " ".repeat(indent));
            }
        }
        self.above(&out)
    }

    /// A line about the chat itself (someone left, an error).
    fn status(&mut self, text: &str, paint: Paint) -> io::Result<()> {
        let time = self.clock();
        let line = format!(
            "{MARGIN}{}  {}\r\n",
            self.paint(&time, Paint::Dim),
            self.paint(text, paint)
        );
        self.above(&line)
    }

    /// Prints over the input line (it's drawn again after).
    fn above(&mut self, text: &str) -> io::Result<()> {
        queue!(
            self.out,
            MoveToColumn(0),
            Clear(ClearType::CurrentLine),
            Print(text)
        )?;
        self.out.flush()
    }

    fn prompt(&mut self) -> io::Result<()> {
        let room = self.width.saturating_sub(PROMPT_W + 1).max(1);
        let (text, cursor) = self.line.view(room);
        let prompt = self.paint(PROMPT, Paint::You);
        queue!(
            self.out,
            MoveToColumn(0),
            Clear(ClearType::CurrentLine),
            Print(prompt),
            Print(text),
            MoveToColumn((PROMPT_W + cursor) as u16)
        )?;
        self.out.flush()
    }

    fn input(&mut self, ev: TermEvent) -> Action {
        match ev {
            TermEvent::Key(key) => self.key(key),
            TermEvent::Paste(text) => {
                let text: String = text
                    .chars()
                    .filter(|c| *c != '\r')
                    .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
                    .filter(|c| !c.is_control())
                    .collect();
                self.line.insert(&text);
                Action::None
            }
            TermEvent::Resize(w, _) => {
                self.width = w as usize;
                Action::None
            }
            _ => Action::None,
        }
    }

    fn key(&mut self, key: KeyEvent) -> Action {
        if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
            return Action::None;
        }
        let line = &mut self.line;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => return Action::Leave,
            KeyCode::Char('d') if ctrl => {
                if line.chars.is_empty() {
                    return Action::Leave;
                }
                line.delete();
            }
            KeyCode::Char('u') if ctrl => line.clear(),
            KeyCode::Char('w') if ctrl => line.delete_word(),
            KeyCode::Char('a') if ctrl => line.cursor = 0,
            KeyCode::Char('e') if ctrl => line.cursor = line.chars.len(),
            KeyCode::Char('h') if ctrl => line.backspace(),
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char(c) if !c.is_control() => line.insert(&c.to_string()),
            KeyCode::Tab => line.insert(" "),
            KeyCode::Backspace => line.backspace(),
            KeyCode::Delete => line.delete(),
            KeyCode::Left if ctrl => line.word_left(),
            KeyCode::Right if ctrl => line.word_right(),
            KeyCode::Left => line.cursor = line.cursor.saturating_sub(1),
            KeyCode::Right => line.cursor = (line.cursor + 1).min(line.chars.len()),
            KeyCode::Home => line.cursor = 0,
            KeyCode::End => line.cursor = line.chars.len(),
            KeyCode::Up => line.older(),
            KeyCode::Down => line.newer(),
            KeyCode::Enter => {
                if let Some(text) = line.enter() {
                    return Action::Send(text);
                }
            }
            _ => {}
        }
        Action::None
    }

    async fn chat(
        &mut self,
        session: Session,
        events: &mut mpsc::Receiver<TermEvent>,
        backlog: &mut Backlog<'_>,
    ) -> Result<(), String> {
        let (tx, mut rx) = session.split();
        let (mut tx, note) = crate::cover::Pacer::new(tx, crate::cover::configured());
        let io = |e: io::Error| e.to_string();
        if let Some(note) = note {
            self.status(note, Paint::Dim).map_err(io)?;
        } else if tx.covering() {
            self.status(
                "cover traffic on: messages go out at random moments, among dummy ones",
                Paint::Dim,
            )
            .map_err(io)?;
        }
        self.prompt().map_err(io)?;
        loop {
            tokio::select! {
                () = tx.due() => {
                    if let Err(e) = tx.fire().await {
                        return self.fail(e.to_string());
                    }
                }
                got = backlog.next() => {
                    self.show_left(got).map_err(io)?;
                    self.prompt().map_err(io)?;
                }
                ev = events.recv() => {
                    match ev.map_or(Action::Leave, |ev| self.input(ev)) {
                        Action::None => {}
                        Action::Send(text) => {
                            self.message(Who::You, &text).map_err(io)?;
                            for chunk in chunks(&text) {
                                if let Err(e) = tx.send(Kind::Text, chunk.as_bytes()).await {
                                    return self.fail(e.to_string());
                                }
                            }
                        }
                        Action::Leave => {
                            self.status("you left the chat", Paint::Dim).map_err(io)?;
                            tx.leave().await;
                            return Ok(());
                        }
                    }
                    self.prompt().map_err(io)?;
                }
                msg = rx.recv() => match msg {
                    Ok((Kind::Text, text)) => {
                        let text = clean(&String::from_utf8_lossy(&text));
                        self.message(Who::Peer, &text).map_err(io)?;
                        self.prompt().map_err(io)?;
                    }
                    Ok((Kind::Bye, _)) | Err(Error::Gone) => {
                        let left = format!("{} left the chat", self.peer);
                        self.status(&left, Paint::Dim).map_err(io)?;
                        return Ok(());
                    }
                    Ok((k, _)) => return self.fail(format!("unexpected {k:?} from the other side")),
                    Err(e) => return self.fail(e.to_string()),
                },
            }
        }
    }

    /// While the contact isn't online: leaves what you type in their
    /// mailbox and shows what they leave, until they join (the live
    /// session) or you leave (None).
    async fn offline(
        &mut self,
        o: &mut Offline<'_>,
        events: &mut mpsc::Receiver<TermEvent>,
        backlog: &mut Backlog<'_>,
    ) -> Result<Option<Session>, String> {
        let io = |e: io::Error| e.to_string();
        let away = format!(
            "{} isn't online: what you type is left in their mailbox, and the chat goes live if they join",
            self.peer
        );
        self.status(&away, Paint::Dim).map_err(io)?;
        let mut watcher = o.watcher.take();
        let o: &Offline<'_> = o;
        let mut joining = Box::pin(join(o, Duration::ZERO));
        self.prompt().map_err(io)?;
        loop {
            tokio::select! {
                ev = events.recv() => {
                    match ev.map_or(Action::Leave, |ev| self.input(ev)) {
                        Action::None => {}
                        Action::Send(text) => {
                            self.message(Who::You, &text).map_err(io)?;
                            let left = mailbox::leave(
                                o.link, o.me, o.them, Content::Message(&text), &mut |_, _| {},
                            )
                            .await;
                            if let Err(e) = left {
                                self.status(&format!("✗ not left: {e}"), Paint::Bad).map_err(io)?;
                            }
                        }
                        Action::Leave => {
                            self.status("you left the chat", Paint::Dim).map_err(io)?;
                            return Ok(None);
                        }
                    }
                    self.prompt().map_err(io)?;
                }
                joined = &mut joining => {
                    match joined {
                        Ok(session) => {
                            let live = format!("{} joined: the chat is live", self.peer);
                            self.status(&live, Paint::Lock).map_err(io)?;
                            return Ok(Some(session));
                        }
                        Err(e) => {
                            if !e.contains("didn't come within") {
                                self.status(&format!("({e}; trying again)"), Paint::Dim).map_err(io)?;
                            }
                            joining = Box::pin(join(o, Duration::from_secs(10)));
                        }
                    }
                    self.prompt().map_err(io)?;
                }
                got = backlog.next() => {
                    self.show_left(got).map_err(io)?;
                    self.prompt().map_err(io)?;
                }
                open = mailbox::changed(&mut watcher, mailbox::recheck(), mailbox::Pace::Chat) => {
                    if !open {
                        watcher = mailbox::Watcher::open(o.link, o.me, o.them).await.ok();
                    }
                    // What can have come since: today's mailbox (and
                    // around midnight, the other day's).
                    backlog.collect(true);
                }
            }
        }
    }

    /// Starts collecting what the contact left, in the background, once
    /// their mailbox is watched (so nothing left meanwhile is missed).
    async fn backlog<'a>(&mut self, o: &mut Offline<'a>) -> Backlog<'a> {
        if o.watcher.is_none() {
            o.watcher = mailbox::Watcher::open(o.link, o.me, o.them).await.ok();
        }
        let mut backlog = Backlog {
            from: Some((o.link, o.me, o.them, o.dir)),
            stop: mailbox::Stop::new(),
            running: None,
            again: false,
            told: Default::default(),
        };
        backlog.collect(false);
        backlog
    }

    /// A group chat (see [`run_group`]).
    async fn group(
        &mut self,
        g: &GroupChat<'_>,
        events: &mut mpsc::Receiver<TermEvent>,
    ) -> Result<(), String> {
        let io = |e: io::Error| e.to_string();
        let current = || {
            crate::group::Groups::load(g.dir)?
                .get(&g.name)
                .cloned()
                .ok_or_else(|| format!("you're no longer in @{}", g.name))
        };
        let mut group = current()?;
        let mut watcher = mailbox::Watcher::open_group(g.link, &group).await.ok();
        let mut synced = crate::contacts::epoch(crate::mailbox::now());
        self.show_group(g).await.map_err(io)?;
        self.prompt().map_err(io)?;
        loop {
            tokio::select! {
                ev = events.recv() => {
                    match ev.map_or(Action::Leave, |ev| self.input(ev)) {
                        Action::None => {}
                        Action::Send(text) => {
                            self.message(Who::You, &text).map_err(io)?;
                            let posted = crate::group::post(
                                g.link, g.dir, &group, What::Message, "", text.as_bytes(),
                            )
                            .await;
                            if let Err(e) = posted {
                                self.status(&format!("✗ not sent: {e}"), Paint::Bad).map_err(io)?;
                            }
                        }
                        Action::Leave => {
                            self.status("you left the chat", Paint::Dim).map_err(io)?;
                            return Ok(());
                        }
                    }
                    self.prompt().map_err(io)?;
                }
                open = mailbox::changed(&mut watcher, mailbox::recheck(), mailbox::Pace::Chat) => {
                    // The connection ended, or a day passed: members may
                    // have changed too.
                    let today = crate::contacts::epoch(crate::mailbox::now());
                    if !open || today != synced {
                        synced = today;
                        if let Ok(changes) = crate::group::sync(g.link, g.dir, g.me).await {
                            for c in changes {
                                self.status(&change_text(&c), Paint::Dim).map_err(io)?;
                            }
                        }
                    }
                    let now = match current() {
                        Ok(now) => now,
                        Err(e) => return self.fail(e),
                    };
                    // A new epoch (members changed): its new mailboxes.
                    if !open || now.epoch_number() != group.epoch_number() {
                        watcher = mailbox::Watcher::open_group(g.link, &now).await.ok();
                    }
                    group = now;
                    self.show_group(g).await.map_err(io)?;
                    self.prompt().map_err(io)?;
                }
            }
        }
    }

    /// Shows the group's new messages (files wait for `cloak receive`).
    async fn show_group(&mut self, g: &GroupChat<'_>) -> io::Result<()> {
        let got = crate::group::collect(g.link, g.dir, g.me, Some(&g.name), true).await;
        for item in got.unwrap_or_default() {
            if item.header.offer.what == What::Reaction {
                if let Some(r) = crate::reaction::Reaction::parse(&item.content) {
                    self.status(
                        &clean(&format!("{} {}", item.from, r.describe())),
                        Paint::Dim,
                    )?;
                }
                continue;
            }
            if item.header.offer.what == What::Timer {
                if let Some(s) = crate::timer::Setting::parse(&item.content) {
                    let notice = crate::timer::notice(&item.from, s.secs);
                    self.status(&clean(&notice), Paint::Dim)?;
                }
                continue;
            }
            // For the app's history: a chat here shows only what's new.
            if item.header.offer.what == What::Delete {
                continue;
            }
            let text = clean(&String::from_utf8_lossy(&item.content));
            self.message_at(Who::Member(item.from), &text, Some(item.header.at))?;
        }
        if let Ok(groups) = crate::group::Groups::load(g.dir)
            && let Some(group) = groups.get(&g.name)
        {
            let lost = crate::group::missing(g.dir, &group.id);
            if lost > 0 {
                self.status(&missing_text(lost), Paint::Bad)?;
            }
        }
        Ok(())
    }

    /// Shows what [`Backlog`] collected: messages, and group changes
    /// (a failed check is tried again at the next).
    fn show_left(&mut self, got: Left) -> io::Result<()> {
        let Left {
            items,
            changes,
            files,
            missing,
        } = got;
        let name = self.peer.clone();
        for c in &changes {
            let line = change_text(c);
            if !line.is_empty() {
                self.status(&clean(&line), Paint::Dim)?;
            }
        }
        for item in items {
            if let Some(data) = item.data {
                if item.header.offer.what == What::Reaction {
                    if let Some(r) = crate::reaction::Reaction::parse(&data) {
                        let line = format!("{name} {}", r.describe());
                        self.status(&clean(&line), Paint::Dim)?;
                    }
                    continue;
                }
                if item.header.offer.what == What::Timer {
                    if let Some(s) = crate::timer::Setting::parse(&data) {
                        let line = crate::timer::notice(&name, s.secs);
                        self.status(&clean(&line), Paint::Dim)?;
                    }
                    continue;
                }
                if item.header.offer.what == What::Rotate {
                    if !data.is_empty() {
                        self.status(&clean(&String::from_utf8_lossy(&data)), Paint::Dim)?;
                    }
                    continue;
                }
                let text = clean(&String::from_utf8_lossy(&data));
                self.message_at(Who::Peer, &text, Some(item.header.at))?;
                if !item.sender_verified {
                    self.status(
                        "↑ sender unverified: it didn't come through your prekeys, so whoever \
                         has your identity key could have made it",
                        Paint::Bad,
                    )?;
                }
            }
        }
        if missing > 0 {
            self.status(&missing_text(missing), Paint::Bad)?;
        }
        if files > 0 {
            let line = format!(
                "{name} also left you {files} file(s): `cloak receive --from {name}` after the chat"
            );
            self.status(&clean(&line), Paint::Dim)?;
        }
        Ok(())
    }

    fn fail(&mut self, e: String) -> Result<(), String> {
        if self.status(&format!("✗ {e}"), Paint::Bad).is_err() {
            return Err(e);
        }
        Err(SHOWN.to_string())
    }
}

/// Says that `n` items never arrived (see [`mailbox::missing`]).
pub fn missing_text(n: u64) -> String {
    format!("some messages may be missing ({n} didn't arrive: the relay may have dropped them)")
}

/// A group change, as a line.
pub fn change_text(c: &crate::group::Change) -> String {
    use crate::group::Change;
    match c {
        Change::Joined(g, by) => format!("{by} added you to the group @{g}"),
        Change::Members(g) => format!("the members of @{g} changed"),
        Change::Removed(g) => format!("you were removed from @{g}"),
        Change::Left(g, who) => format!("{who} left @{g}"),
        Change::Unverified(who) => format!(
            "a group change said to be from {who} wasn't taken: it didn't come through your \
             prekeys, so whoever has your key could have made it"
        ),
        Change::Quiet | Change::Ignored => String::new(),
    }
}

/// What a contact left, collected in the background while the chat is on
/// screen: all of their mailboxes first, then (as their watcher says
/// something came) the recent ones, one collect at a time.
struct Backlog<'a> {
    from: Option<(&'a Link, &'a Identity, &'a Contact, &'a std::path::Path)>,
    stop: mailbox::Stop,
    running: Option<std::pin::Pin<Box<dyn std::future::Future<Output = Left> + 'a>>>,
    /// Asked for again while one was running: once it ends.
    again: bool,
    /// The files they left that were mentioned already.
    told: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

/// What a [`Backlog`] collect got.
#[derive(Default)]
struct Left {
    items: Vec<mailbox::Collected>,
    changes: Vec<crate::group::Change>,
    /// Files, left for `cloak receive`.
    files: usize,
    /// Items that never arrived (see [`mailbox::missing`]).
    missing: u64,
}

impl<'a> Backlog<'a> {
    /// Nothing to collect (a chat with a code).
    fn none() -> Backlog<'a> {
        Backlog {
            from: None,
            stop: mailbox::Stop::new(),
            running: None,
            again: false,
            told: Default::default(),
        }
    }

    /// Collects (only the `recent` mailboxes, or all), now or once the
    /// one running ends.
    fn collect(&mut self, recent: bool) {
        let Some((link, me, them, dir)) = self.from else {
            return;
        };
        if self.running.is_some() || self.stop.is_stopped() {
            self.again |= self.running.is_some();
            return;
        }
        let (stop, told) = (self.stop.clone(), self.told.clone());
        self.running = Some(Box::pin(async move {
            let mut files = 0;
            let mut choose = |h: &mailbox::Header| {
                Ok(match h.offer.what {
                    What::Message => Choice::Memory(mailbox::CONTENT_MAX),
                    What::Reaction => Choice::Memory(4096),
                    What::Group => Choice::Memory(1 << 20),
                    What::File | What::Folder | What::Stream => {
                        if told.lock().unwrap().insert(h.id.clone()) {
                            files += 1;
                        }
                        Choice::Leave
                    }
                    _ => Choice::Leave,
                })
            };
            let options = mailbox::Options {
                recent,
                stop: Some(stop),
            };
            let got =
                mailbox::collect_with(link, me, them, dir, &mut choose, &mut |_, _| {}, &options)
                    .await
                    .unwrap_or_default();
            let (changes, items) = crate::group::take(link, dir, me, &them.key, got).await;
            Left {
                items,
                changes,
                files,
                missing: mailbox::missing(dir, &them.key),
            }
        }));
    }

    /// What the running collect got, once it ends (never, while none
    /// runs). Can be dropped and called again: the collect goes on.
    async fn next(&mut self) -> Left {
        let Some(running) = self.running.as_mut() else {
            return std::future::pending().await;
        };
        let got = running.await;
        self.running = None;
        if std::mem::take(&mut self.again) {
            self.collect(true);
        }
        got
    }

    /// Stops it, after the item it's on, and returns what it got (None:
    /// none was running).
    async fn finish(&mut self) -> Option<Left> {
        self.stop.stop();
        let running = self.running.take()?;
        Some(running.await)
    }
}

/// Meets the contact (after `delay`) and sets up a chat.
async fn join(o: &Offline<'_>, delay: Duration) -> Result<Session, String> {
    tokio::time::sleep(delay).await;
    let (mut session, leads) = o.link.meet(o.me, o.them).await?;
    if leads {
        crate::offer_chat(&mut session).await?;
    } else {
        let offer = crate::read_offer(&mut session).await?;
        if offer.what != What::Chat {
            let _ = crate::decline(&mut session).await;
            return Err(format!(
                "{} sent something else: run `cloak receive --from {}` after the chat",
                o.them.name, o.them.name
            ));
        }
        crate::accept_chat(&mut session).await?;
    }
    Ok(session)
}

/// The line being typed, and what was sent before.
#[derive(Default)]
struct Line {
    chars: Vec<char>,
    cursor: usize,
    /// The first character shown, when the line is wider than the screen.
    scroll: usize,
    history: Vec<String>,
    /// Where in `history` Up and Down are, and what was being typed.
    recalled: Option<usize>,
    draft: String,
}

impl Line {
    fn text(&self) -> String {
        self.chars.iter().collect()
    }

    fn set(&mut self, text: &str) {
        self.chars = text.chars().collect();
        self.cursor = self.chars.len();
    }

    fn insert(&mut self, text: &str) {
        for c in text.chars() {
            self.chars.insert(self.cursor, c);
            self.cursor += 1;
        }
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
    }

    fn delete(&mut self) {
        if self.cursor < self.chars.len() {
            self.chars.remove(self.cursor);
        }
    }

    fn clear(&mut self) {
        self.chars.clear();
        self.cursor = 0;
    }

    fn word_start(&self) -> usize {
        let mut i = self.cursor;
        while i > 0 && self.chars[i - 1].is_whitespace() {
            i -= 1;
        }
        while i > 0 && !self.chars[i - 1].is_whitespace() {
            i -= 1;
        }
        i
    }

    fn delete_word(&mut self) {
        let start = self.word_start();
        self.chars.drain(start..self.cursor);
        self.cursor = start;
    }

    fn word_left(&mut self) {
        self.cursor = self.word_start();
    }

    fn word_right(&mut self) {
        let n = self.chars.len();
        while self.cursor < n && self.chars[self.cursor].is_whitespace() {
            self.cursor += 1;
        }
        while self.cursor < n && !self.chars[self.cursor].is_whitespace() {
            self.cursor += 1;
        }
    }

    fn older(&mut self) {
        let i = match self.recalled {
            _ if self.history.is_empty() => return,
            None => {
                self.draft = self.text();
                self.history.len() - 1
            }
            Some(i) => i.saturating_sub(1),
        };
        self.recalled = Some(i);
        self.set(&self.history[i].clone());
    }

    fn newer(&mut self) {
        match self.recalled {
            None => {}
            Some(i) if i + 1 < self.history.len() => {
                self.recalled = Some(i + 1);
                self.set(&self.history[i + 1].clone());
            }
            Some(_) => {
                self.recalled = None;
                let draft = std::mem::take(&mut self.draft);
                self.set(&draft);
            }
        }
    }

    /// The line to send, if there's anything in it; the input starts over.
    fn enter(&mut self) -> Option<String> {
        let text = self.text();
        if text.trim().is_empty() {
            return None;
        }
        if self.history.last() != Some(&text) {
            self.history.push(text.clone());
        }
        self.recalled = None;
        self.draft.clear();
        self.clear();
        self.scroll = 0;
        Some(text)
    }

    /// What to show in `room` columns, and the cursor's column in it:
    /// scrolled sideways to keep the cursor in view.
    fn view(&mut self, room: usize) -> (String, usize) {
        self.scroll = self.scroll.min(self.cursor);
        let w = |cs: &[char]| cs.iter().map(|c| char_width(*c)).sum::<usize>();
        while self.scroll < self.cursor && w(&self.chars[self.scroll..self.cursor]) >= room {
            self.scroll += 1;
        }
        let mut shown = String::new();
        let mut used = 0;
        for &c in &self.chars[self.scroll..] {
            let cw = char_width(c);
            if used + cw > room {
                break;
            }
            shown.push(c);
            used += cw;
        }
        (shown, w(&self.chars[self.scroll..self.cursor]))
    }
}

/// Columns a character takes in a terminal: 2 for wide (East Asian and
/// most emoji), 0 for combining marks, 1 otherwise. Close enough without
/// the full tables.
fn char_width(c: char) -> usize {
    let c = c as u32;
    match c {
        0x0300..=0x036F
        | 0x0483..=0x0489
        | 0x0591..=0x05BD
        | 0x064B..=0x065F
        | 0x200B..=0x200F
        | 0x20D0..=0x20FF
        | 0xFE00..=0xFE0F
        | 0xFE20..=0xFE2F
        | 0xE0100..=0xE01EF => 0,
        0x1100..=0x115F
        | 0x231A..=0x231B
        | 0x23E9..=0x23EC
        | 0x2E80..=0x303E
        | 0x3041..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE4F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1F64F
        | 0x1F680..=0x1F6FF
        | 0x1F900..=0x1F9FF
        | 0x1FA70..=0x1FAFF
        | 0x20000..=0x3FFFD => 2,
        _ => 1,
    }
}

fn width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

/// `text` in rows of at most `room` columns, broken at spaces where it can.
fn wrap(text: &str, room: usize) -> Vec<String> {
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0;
    // The last space in `row`: its byte index, and the width before it.
    let mut space: Option<(usize, usize)> = None;
    for c in text.chars() {
        let cw = char_width(c);
        if c == ' ' && used + cw > room {
            rows.push(std::mem::take(&mut row));
            used = 0;
            space = None;
            continue;
        }
        while used + cw > room && !row.is_empty() {
            match space.take() {
                Some((at, before)) if at > 0 => {
                    let rest = row[at + 1..].to_string();
                    row.truncate(at);
                    rows.push(std::mem::replace(&mut row, rest));
                    used -= before + 1;
                }
                _ => {
                    rows.push(std::mem::take(&mut row));
                    used = 0;
                }
            }
        }
        if c == ' ' {
            if row.is_empty() && !rows.is_empty() {
                continue;
            }
            space = Some((row.len(), used));
        }
        row.push(c);
        used += cw;
    }
    rows.push(row);
    rows
}

/// Seconds east of UTC here, asked of the system once (std has no local
/// time). UTC if that fails.
fn local_offset() -> i64 {
    use std::process::{Command, Stdio};
    #[cfg(windows)]
    let (cmd, args, scale) = (
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[int][TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now).TotalMinutes",
        ][..],
        60,
    );
    #[cfg(not(windows))]
    let (cmd, args, scale) = ("date", &["+%z"][..], 1);
    let Ok(out) = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return 0;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let text = text.trim();
    if scale == 60 {
        return text.parse::<i64>().map(|m| m * 60).unwrap_or(0);
    }
    parse_z(text).unwrap_or(0)
}

/// `+0130` as seconds.
fn parse_z(z: &str) -> Option<i64> {
    let (sign, digits) = match z.as_bytes().first()? {
        b'+' => (1, &z[1..]),
        b'-' => (-1, &z[1..]),
        _ => return None,
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i64 = digits[..2].parse().ok()?;
    let m: i64 = digits[2..].parse().ok()?;
    Some(sign * (h * 3600 + m * 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps() {
        assert_eq!(wrap("hello world", 20), vec!["hello world"]);
        assert_eq!(wrap("hello world", 7), vec!["hello", "world"]);
        assert_eq!(wrap("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        assert_eq!(
            wrap("one two three four", 9),
            vec!["one two", "three", "four"]
        );
        assert_eq!(wrap("界界界", 4), vec!["界界", "界"]);
        assert_eq!(wrap("", 4), vec![""]);
        assert_eq!(wrap("ab cd ef", 5), vec!["ab cd", "ef"]);
        for row in wrap(&"word ".repeat(50), 13) {
            assert!(width(&row) <= 13);
        }
    }

    #[test]
    fn editing() {
        let mut l = Line::default();
        l.insert("héllo wörld");
        l.delete_word();
        assert_eq!(l.text(), "héllo ");
        l.backspace();
        l.cursor = 0;
        l.insert("> ");
        assert_eq!(l.text(), "> héllo");
        l.word_right();
        l.word_right();
        assert_eq!(l.cursor, 7);
        assert_eq!(l.enter().as_deref(), Some("> héllo"));
        assert_eq!(l.text(), "");
        assert_eq!(l.enter(), None);
        l.insert("second");
        l.enter();
        l.insert("draft");
        l.older();
        assert_eq!(l.text(), "second");
        l.older();
        assert_eq!(l.text(), "> héllo");
        l.older();
        assert_eq!(l.text(), "> héllo");
        l.newer();
        l.newer();
        assert_eq!(l.text(), "draft");
    }

    #[test]
    fn scrolls_sideways() {
        let mut l = Line::default();
        l.insert("abcdefghij");
        let (shown, cursor) = l.view(5);
        assert_eq!((shown.as_str(), cursor), ("ghij", 4));
        l.cursor = 0;
        let (shown, cursor) = l.view(5);
        assert_eq!((shown.as_str(), cursor), ("abcde", 0));
    }

    #[test]
    fn offsets() {
        assert_eq!(parse_z("+0130"), Some(5400));
        assert_eq!(parse_z("-0800"), Some(-28800));
        assert_eq!(parse_z("UTC"), None);
    }
}
