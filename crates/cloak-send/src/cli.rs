//! `cloak send`, `cloak receive`, `cloak chat` and `cloak relay`.

use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use cloak_reqwest::cli::VpnArgs;

use crate::chat::{self, Event};
use crate::contacts::{Contact, Contacts, Identity, safety_number, valid_name};
use crate::mailbox::{self, Choice, Content};
use crate::transfer::{self, Source, Target};
use crate::{Code, Link, RelayUrl, Route, What, net};

#[derive(Parser)]
#[command(name = "cloak", disable_version_flag = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send a file, a folder, or stdin (`-`), end to end encrypted
    #[command(
        after_help = "The other side runs `cloak receive CODE` with the code this prints. \
        Only the two of you can read what's sent: the relay in the middle sees \
        encrypted bytes, and through the VPN, neither side sees the other's address.\n\n\
        With --to, it goes straight to them if they're waiting (`cloak receive`), and \
        otherwise into their mailbox on the relay (encrypted, up to 32 MB, kept 7 days) \
        for `cloak receive` to collect."
    )]
    Send {
        /// What to send: a file, a folder, or `-` for stdin.
        path: String,
        /// Send to a contact (see `cloak pair`): no code needed.
        #[arg(long, value_name = "NAME")]
        to: Option<String>,
        /// With --to: wait for them to come online, rather than leaving it
        /// in their mailbox.
        #[arg(long, requires = "to")]
        wait: bool,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Receive what someone sends you: with their code, or what your
    /// contacts left for you
    #[command(
        after_help = "Without a code, collects what your contacts left in your mailboxes \
        (`cloak send --to`, `cloak message`). With --from, then waits for them to send \
        if they haven't."
    )]
    Receive {
        /// The code the sender gave you, like 7-otter-tulip.
        code: Vec<String>,
        /// Receive from this contact (see `cloak pair`).
        #[arg(long, value_name = "NAME", conflicts_with = "code")]
        from: Option<String>,
        /// Where to save it (`-` for stdout). Default: its own name, here.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Accept without asking.
        #[arg(short, long)]
        yes: bool,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Start an end-to-end encrypted chat, or join one with its code
    #[command(
        after_help = "Without a code, prints one for the other person to join with. \
        Type a line and press Enter to send it; Ctrl-D leaves. Nothing is stored anywhere."
    )]
    Chat {
        /// The code of a chat to join, or a contact's name.
        code: Vec<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Leave an end-to-end encrypted message for a contact
    #[command(
        visible_alias = "msg",
        after_help = "It waits in their mailbox on the relay (kept 7 days) until they \
        run `cloak receive` or `cloak chat`. Without TEXT, reads it from stdin."
    )]
    Message {
        /// The contact (see `cloak pair`).
        name: String,
        /// The message.
        text: Vec<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Pair with someone once, so later you can send and chat without codes
    #[command(
        after_help = "Without a code, prints one for the other person to pair with \
        (`cloak pair CODE`). Afterwards: `cloak send --to NAME FILE`, \
        `cloak receive --from NAME`, `cloak chat NAME`."
    )]
    Pair {
        /// The code to pair with.
        code: Vec<String>,
        /// The name to save them as (asked otherwise).
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// List your contacts, or remove one (`cloak contacts remove NAME`)
    Contacts {
        #[command(subcommand)]
        action: Option<ContactsAction>,
    },
    /// Run your own relay (plain WebSockets; put TLS in front for wss://)
    Relay {
        /// Address to listen on.
        #[arg(long, env = "CLOAK_RELAY_LISTEN", default_value = "127.0.0.1:4000")]
        listen: String,
    },
}

#[derive(Subcommand)]
enum ContactsAction {
    /// Forget a contact.
    Remove { name: String },
}

#[derive(Args)]
struct LinkArgs {
    /// The relay to use.
    #[arg(long, env = "CLOAK_RELAY", default_value = net::DEFAULT_RELAY)]
    relay: String,
    /// Reach the relay directly, not through the VPN.
    #[arg(long)]
    direct: bool,
    /// Show what's going on.
    #[arg(short, long)]
    verbose: bool,
    #[command(flatten)]
    vpn: VpnArgs,
}

impl LinkArgs {
    async fn link(&self) -> Result<Link, String> {
        let relay = RelayUrl::parse(&self.relay)?;
        if self.verbose {
            tracing_subscriber::fmt()
                .with_env_filter("cloak_reqwest=debug,cloak_send=debug")
                .with_writer(io::stderr)
                .without_time()
                .with_target(false)
                .try_init()
                .ok();
        }
        if self.direct {
            return Ok(Link::new(relay, Route::Direct));
        }
        let builder = match self.vpn.builder() {
            Ok(b) => b,
            Err(e) if e.starts_with("no VPN configured") => {
                eprintln!(
                    "note: no VPN set up (`cloak setup`), so the relay sees your address. \
                     The content is end to end encrypted either way."
                );
                return Ok(Link::new(relay, Route::Direct));
            }
            Err(e) => return Err(e),
        };
        let connector = builder.build_connector().await.map_err(|e| e.to_string())?;
        Ok(Link::new(relay, Route::Vpn(Arc::new(connector))))
    }
}

/// Runs the command line: `args` is `cloak <send|receive|chat|relay> …`.
pub fn main_from(args: Vec<OsString>) -> ExitCode {
    let warnings = cloak_reqwest::envfile::load_default();
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    for warning in warnings {
        eprintln!("cloak: warning: {warning}");
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak: {e}");
            return ExitCode::from(2);
        }
    };
    match runtime.block_on(run(cli.command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cloak: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Send {
            path,
            to,
            wait,
            link,
        } => send(&path, to.as_deref(), wait, &link).await,
        Command::Receive {
            code,
            from: Some(name),
            output,
            yes,
            link,
        } if code.is_empty() => {
            let (me, them) = (me()?, contact(&name)?);
            let link = link.link().await?;
            if collect(&link, &me, &them, output.as_deref(), yes, false).await? > 0 {
                return Ok(());
            }
            eprintln!("Waiting for {} to send (Ctrl-C to cancel)...", them.name);
            let meet = link.meet(&me, &them);
            tokio::pin!(meet);
            loop {
                tokio::select! {
                    met = &mut meet => {
                        let (mut session, _) = met?;
                        let offer = crate::read_offer(&mut session).await?;
                        return receive_offer(session, offer, output, yes).await;
                    }
                    // Left in the mailbox just as you started waiting.
                    () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                        if collect(&link, &me, &them, output.as_deref(), yes, false).await? > 0 {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Command::Receive {
            code,
            output,
            yes,
            link,
            ..
        } if code.is_empty() => {
            let me = me()?;
            let list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
            if list.list.is_empty() {
                return Err(
                    "give the code the sender gave you (or pair with someone: `cloak pair`)".into(),
                );
            }
            let link = link.link().await?;
            let mut got = 0;
            for them in &list.list {
                got += collect(&link, &me, them, output.as_deref(), yes, false).await?;
            }
            if got == 0 {
                eprintln!(
                    "Nothing waiting for you. (To receive with a code: `cloak receive CODE`.)"
                );
            }
            Ok(())
        }
        Command::Message { name, text, link } => {
            let text = if text.is_empty() {
                if io::stdin().is_terminal() {
                    return Err("type the message after the name, or pipe it in".into());
                }
                let mut t = String::new();
                io::Read::read_to_string(&mut io::stdin(), &mut t).map_err(|e| e.to_string())?;
                t.trim_end().to_string()
            } else {
                text.join(" ")
            };
            if text.is_empty() {
                return Err("an empty message".into());
            }
            let (me, them) = (me()?, contact(&name)?);
            let link = link.link().await?;
            mailbox::leave(&link, &me, &them, Content::Message(&text), &mut |_, _| {}).await?;
            eprintln!("Left for {}, end to end encrypted.", them.name);
            Ok(())
        }
        Command::Receive {
            code,
            output,
            yes,
            link,
            ..
        } => receive(&code.join("-"), output, yes, &link).await,
        Command::Chat { code, link } if code.is_empty() => host_chat(&link).await,
        Command::Chat { code, link } => {
            let arg = code.join("-");
            match Code::parse(&arg) {
                Ok(_) => receive(&arg, None, true, &link).await,
                Err(e) if code.len() > 1 || arg.starts_with(|c: char| c.is_ascii_digit()) => Err(e),
                Err(_) => contact_chat(&arg, &link).await,
            }
        }
        Command::Pair { code, name, link } => pair(&code.join("-"), name, &link).await,
        Command::Contacts { action: None } => list_contacts(),
        Command::Contacts {
            action: Some(ContactsAction::Remove { name }),
        } => {
            let mut list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
            if !list.remove(&name) {
                return Err(format!("no contact named {name}"));
            }
            list.save().map_err(|e| e.to_string())?;
            eprintln!("Removed {name}.");
            Ok(())
        }
        Command::Relay { listen } => {
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .map_err(|e| format!("{listen}: {e}"))?;
            eprintln!(
                "cloak relay: listening on ws://{}",
                listener.local_addr().map_err(|e| e.to_string())?
            );
            crate::relay::serve(listener)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1000.0 && unit < UNITS.len() - 1 {
        v /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

fn describe(offer: &crate::Offer) -> String {
    let name = offer.safe_name().unwrap_or_else(|| "(no name)".into());
    match (&offer.what, offer.size) {
        (What::Folder, _) => format!("the folder {name}"),
        (What::Stream, _) => "a stream of data".into(),
        (_, Some(s)) => format!("{name} ({})", size(s)),
        _ => name,
    }
}

/// A progress line on stderr, when it's a terminal.
fn progress() -> impl FnMut(u64, Option<u64>) + Send {
    let tty = io::stderr().is_terminal();
    let mut last = std::time::Instant::now();
    move |done, total| {
        if !tty || last.elapsed().as_millis() < 200 && total != Some(done) {
            return;
        }
        last = std::time::Instant::now();
        match total {
            Some(t) if t > 0 => eprint!("\r\x1b[2K  {}% of {}", done * 100 / t, size(t)),
            _ => eprint!("\r\x1b[2K  {}", size(done)),
        }
    }
}

fn end_progress() {
    if io::stderr().is_terminal() {
        eprint!("\r\x1b[2K");
    }
}

async fn send(path: &str, to: Option<&str>, wait: bool, args: &LinkArgs) -> Result<(), String> {
    let source = Source::from_arg(path).map_err(|e| e.to_string())?;
    let offer = source.offer().map_err(|e| e.to_string())?;
    let mut session = match to {
        Some(name) if !wait => {
            let (me, them) = (me()?, contact(name)?);
            let link = args.link().await?;
            match link.meet_now(&me, &them).await? {
                Some((session, _)) => session,
                None => {
                    if offer.size.is_some_and(|s| s > mailbox::CONTENT_MAX) {
                        return Err(format!(
                            "{} isn't online, and {} is too big to leave in a mailbox (at most {} MB): \
                             use --wait to wait for them",
                            them.name,
                            describe(&offer),
                            mailbox::CONTENT_MAX / 1_000_000
                        ));
                    }
                    let mut progress = progress();
                    let result =
                        mailbox::leave(&link, &me, &them, Content::Source(&source), &mut progress)
                            .await;
                    end_progress();
                    result?;
                    eprintln!(
                        "{} isn't online, so it's waiting in their mailbox (end to end encrypted, kept 7 days) \
                         until they run `cloak receive`.",
                        them.name
                    );
                    return Ok(());
                }
            }
        }
        Some(name) => {
            let (me, them) = (me()?, contact(name)?);
            let link = args.link().await?;
            eprintln!(
                "Sending {} to {}. Waiting for them to receive it (Ctrl-C to cancel)...",
                describe(&offer),
                them.name
            );
            link.meet(&me, &them).await?.0
        }
        None => {
            let link = args.link().await?;
            let (code, waiting) = link.open().await?;
            eprintln!(
                "Sending {}. On the other computer, run:\n\n    cloak receive {code}\n\nWaiting for them (Ctrl-C to cancel)...",
                describe(&offer)
            );
            waiting.establish().await?
        }
    };
    eprintln!("Connected, end to end encrypted.");
    let mut progress = progress();
    let result = transfer::send(&mut session, &source, &mut progress).await;
    end_progress();
    result?;
    session.close().await;
    eprintln!("Sent, and the other side verified the checksum.");
    Ok(())
}

fn confirm(question: &str) -> Result<bool, String> {
    if !io::stdin().is_terminal() {
        return Err("not asking without a terminal: pass --yes to accept".into());
    }
    eprint!("{question} [Y/n] ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    let a = answer.trim().to_lowercase();
    Ok(a.is_empty() || a == "y" || a == "yes")
}

async fn receive(
    code: &str,
    output: Option<PathBuf>,
    yes: bool,
    args: &LinkArgs,
) -> Result<(), String> {
    let code = Code::parse(code)?;
    let link = args.link().await?;
    let (session, offer) = link.join(&code).await?;
    receive_offer(session, offer, output, yes).await
}

async fn receive_offer(
    mut session: crate::Session,
    offer: crate::Offer,
    output: Option<PathBuf>,
    yes: bool,
) -> Result<(), String> {
    if offer.what == What::Chat {
        crate::accept_chat(&mut session).await?;
        return talk(
            session,
            "them",
            "joined with a one-time code · nothing is stored",
        )
        .await;
    }
    let target = match Target::for_offer(&offer, output.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            let _ = crate::decline(&mut session).await;
            return Err(e);
        }
    };
    if !yes && !confirm(&format!("Receive {}?", describe(&offer)))? {
        let _ = crate::decline(&mut session).await;
        session.close().await;
        return Err("declined".into());
    }
    let mut progress = progress();
    let result = transfer::receive(&mut session, &offer, &target, &mut progress).await;
    end_progress();
    result?;
    session.close().await;
    match target {
        Target::File(p) | Target::Folder(p) => {
            eprintln!("Received {}, checksum verified.", p.display())
        }
        Target::Stdout => eprintln!("Received, checksum verified."),
    }
    Ok(())
}

async fn host_chat(args: &LinkArgs) -> Result<(), String> {
    let link = args.link().await?;
    let (code, waiting) = link.open().await?;
    eprintln!(
        "Starting a chat. The other person runs:\n\n    cloak chat {code}\n\nWaiting for them (Ctrl-C to cancel)..."
    );
    let mut session = waiting.establish().await?;
    crate::offer_chat(&mut session).await?;
    talk(session, "them", &format!("code {code} · nothing is stored")).await
}

/// Chats: in the terminal with [`chat_ui`](crate::chat_ui), calling the
/// other side `peer` (with `note` in the header), or line by line when
/// stdin or stdout isn't a terminal.
async fn talk(session: crate::Session, peer: &str, note: &str) -> Result<(), String> {
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        return crate::chat_ui::run(session, peer, note).await;
    }
    eprintln!("Connected, end to end encrypted. Type a message and press Enter; Ctrl-D leaves.");
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    chat::run(session, rx, |event| match event {
        Event::Message(text) => println!("them: {text}"),
        Event::Left => eprintln!("The other side left."),
    })
    .await
}

fn store() -> Result<PathBuf, String> {
    crate::contacts::default_dir()
        .ok_or_else(|| "no folder for settings: set CLOAK_CONFIG_DIR".to_string())
}

fn me() -> Result<Identity, String> {
    let dir = store()?;
    Identity::load_or_create(&dir).map_err(|e| format!("{}: {e}", dir.display()))
}

fn contact(name: &str) -> Result<Contact, String> {
    let list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
    list.get(name).cloned().ok_or_else(|| {
        format!(
            "no contact named {name}: pair with them first (`cloak pair`), or see `cloak contacts`"
        )
    })
}

fn list_contacts() -> Result<(), String> {
    let me = me()?;
    let list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
    if list.list.is_empty() {
        eprintln!("No contacts yet: pair with someone with `cloak pair`.");
        return Ok(());
    }
    let width = list
        .list
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!("{:width$}  safety number", "name");
    for c in &list.list {
        println!("{:width$}  {}", c.name, safety_number(me.public(), &c.key));
    }
    Ok(())
}

fn ask_name() -> Result<String, String> {
    if !io::stdin().is_terminal() {
        return Err("not asking without a terminal: pass --name".into());
    }
    loop {
        eprint!("Save them as (a name, like sam): ");
        let _ = io::stderr().flush();
        let mut name = String::new();
        if io::stdin()
            .lock()
            .read_line(&mut name)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("no name given".into());
        }
        let name = name.trim().to_string();
        match valid_name(&name) {
            Ok(()) => return Ok(name),
            Err(e) => eprintln!("{e}"),
        }
    }
}

async fn pair(code: &str, name: Option<String>, args: &LinkArgs) -> Result<(), String> {
    if let Some(n) = &name {
        valid_name(n)?;
    }
    let me = me()?;
    let link = args.link().await?;
    let (session, key) = if code.is_empty() {
        let (code, waiting) = link.open().await?;
        eprintln!(
            "To pair, the other person runs:\n\n    cloak pair {code}\n\nWaiting for them (Ctrl-C to cancel)..."
        );
        let mut session = waiting.establish().await?;
        let key = crate::pair(&mut session, &me, true).await?;
        (session, key)
    } else {
        let (mut session, offer) = link.join(&Code::parse(code)?).await?;
        if offer.what != What::Pair {
            let _ = crate::decline(&mut session).await;
            return Err("that code isn't for pairing: use `cloak receive` or `cloak chat`".into());
        }
        let key = crate::pair(&mut session, &me, false).await?;
        (session, key)
    };
    session.close().await;
    if &key == me.public() {
        return Err("that's your own key: pair with someone else".into());
    }
    eprintln!(
        "Paired. Safety number: {}\nIt's the same on both screens: compare it with them (in person or on a call) \
         to be sure nobody was in the middle.",
        safety_number(me.public(), &key)
    );
    let name = match name {
        Some(n) => n,
        None => ask_name()?,
    };
    let mut list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
    list.add(Contact {
        name: name.clone(),
        key,
    });
    list.save().map_err(|e| e.to_string())?;
    eprintln!("Saved as {name}. Now: `cloak send --to {name} FILE`, `cloak chat {name}`.");
    Ok(())
}

/// How long ago, roughly.
fn ago(at: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = now.saturating_sub(at);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86_400 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

/// Collects what `them` left for you: messages are printed; files are
/// saved (asking first, unless `yes`), or left for later with
/// `messages_only`. Returns how many items it collected.
async fn collect(
    link: &Link,
    me: &Identity,
    them: &Contact,
    output: Option<&std::path::Path>,
    yes: bool,
    messages_only: bool,
) -> Result<usize, String> {
    let mut left = 0;
    let mut choose = |h: &mailbox::Header| -> Result<Choice, String> {
        let offer = &h.offer;
        if offer.what == What::Message {
            return Ok(Choice::Memory(mailbox::CONTENT_MAX));
        }
        if messages_only || !matches!(offer.what, What::File | What::Folder | What::Stream) {
            left += 1;
            return Ok(Choice::Leave);
        }
        let target = Target::for_offer(offer, output)?;
        let question = format!(
            "{} left you {} {}. Save it?",
            them.name,
            describe(offer),
            ago(h.at)
        );
        if !yes && !confirm(&question)? {
            eprintln!("Left in the mailbox for later.");
            left += 1;
            return Ok(Choice::Leave);
        }
        Ok(Choice::Save(target))
    };
    let mut progress = progress();
    let result = mailbox::collect(link, me, them, &store()?, &mut choose, &mut progress).await;
    end_progress();
    let collected = result?;
    for c in &collected {
        match (&c.data, &c.saved) {
            (Some(data), _) => println!(
                "{} ({}): {}",
                them.name,
                ago(c.header.at),
                transfer::clean(&String::from_utf8_lossy(data))
            ),
            (_, Some(Target::File(p) | Target::Folder(p))) => eprintln!(
                "Saved {} from {}, checksum verified.",
                p.display(),
                them.name
            ),
            _ => {}
        }
    }
    if messages_only && left > 0 {
        eprintln!(
            "{} also left you {left} file(s): `cloak receive --from {}`.",
            them.name, them.name
        );
    }
    Ok(collected.len())
}

async fn contact_chat(name: &str, args: &LinkArgs) -> Result<(), String> {
    let (me, them) = (me()?, contact(name)?);
    let link = args.link().await?;
    // Messages left while you were away first; the chat goes ahead without.
    if let Err(e) = collect(&link, &me, &them, None, true, true).await {
        eprintln!("(couldn't check for messages from {}: {e})", them.name);
    }
    eprintln!(
        "Waiting for {} to join the chat (Ctrl-C to cancel)...",
        them.name
    );
    let (mut session, leads) = link.meet(&me, &them).await?;
    if leads {
        crate::offer_chat(&mut session).await?;
    } else {
        let offer = crate::read_offer(&mut session).await?;
        if offer.what != What::Chat {
            let _ = crate::decline(&mut session).await;
            return Err(format!(
                "{} is sending you something: run `cloak receive --from {}`",
                them.name, them.name
            ));
        }
        crate::accept_chat(&mut session).await?;
    }
    let note = format!(
        "safety number {} · nothing is stored",
        safety_number(me.public(), &them.key)
    );
    talk(session, &them.name, &note).await
}
