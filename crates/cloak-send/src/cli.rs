//! `cloak send`, `cloak receive`, `cloak chat` and `cloak relay`.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use cloak_reqwest::cli::{TorArgs, VpnArgs};

use crate::chat::{self, Event};
use crate::contacts::{Contact, Contacts, Identity, safety_number, valid_name};
use crate::mailbox::{self, Choice, Content};
use crate::share::{Event as ShareEvent, Side};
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
        for `cloak receive` to collect.\n\n\
        Metadata is removed from a copy first (your file stays as it is): GPS position, \
        camera and times from photos, author and software from PDFs and office files; a \
        folder goes without its files' times, owners and permissions. It says what was \
        removed; --keep-metadata sends everything as it is."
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
        /// With --to: don't leave it in their mailbox unless it's forward
        /// secret (only their prekeys can open it).
        #[arg(long, requires = "to")]
        require_fs: bool,
        /// Send it as it is: don't remove metadata (GPS position, camera,
        /// author...), file times or permissions.
        #[arg(long)]
        keep_metadata: bool,
        /// Pad what's sent live to one of a few sizes (Padmé: at most 12%
        /// more), so its size on the wire says less about what it is. Items
        /// left in a mailbox always are.
        #[arg(long)]
        pad: bool,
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
        /// Keep watching for messages and files from your contacts (or the
        /// one given with --from), showing them as they arrive.
        #[arg(short, long, conflicts_with = "code")]
        watch: bool,
        /// With --watch: a desktop notification for each one (it says who
        /// from, not what).
        #[arg(long, requires = "watch")]
        notify: bool,
        /// For a shared port: the port to open it on here (default: the
        /// same number, or any free one).
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,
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
        /// Cover traffic: send at random moments, SECONDS apart on average
        /// (default 1), dummy messages when you aren't typing, so nobody
        /// watching can tell when you write. Costs about 1 MB an hour each
        /// way at the default, and a message waits for its moment. It
        /// doesn't hide that you're in a chat.
        #[arg(
            long,
            value_name = "SECONDS",
            num_args = 0..=1,
            default_missing_value = "1",
            env = "CLOAK_COVER"
        )]
        cover: Option<f64>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Share a local port (a web server, SSH...) with someone, end to end encrypted
    #[command(after_help = "Without --to, prints a code for them; they run \
        `cloak receive CODE` and get the port on their own localhost. With --to, \
        your contact runs `cloak receive --from` with your name, and can come back \
        while this keeps running. Only this one port is reachable, nothing else.")]
    Share {
        /// The port to share, like 8080 (or HOST:PORT on your network, like
        /// 192.168.1.5:22).
        port: String,
        /// Share with this contact (see `cloak pair`) instead of with a code.
        #[arg(long, value_name = "NAME")]
        to: Option<String>,
        /// Allow a HOST:PORT outside your network: it's looked up and
        /// reached from your own address, not through the VPN.
        #[arg(long)]
        direct_target: bool,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Groups: messages, files and chat with several contacts at once
    #[command(
        after_help = "Then: `cloak msg @team TEXT`, `cloak send FILE --to @team`, \
        `cloak chat @team`; what members send shows up in `cloak receive`. You add your \
        own contacts; members someone else added show as \"NAME (via WHO)\" until you \
        pair with them yourself. Removing someone gives the group new keys."
    )]
    Group {
        #[command(subcommand)]
        action: Option<GroupAction>,
    },
    /// Use the same identity and contacts on more than one device
    #[command(after_help = "On the device you've been using: `cloak devices link` \
        prints a code. On the new one: `cloak devices link CODE`. Your contacts then \
        reach you on either; messages and files left while you're away go to every \
        device (they stay on the relay until they expire, 7 days, instead of until \
        collected). Live sends and chats reach one device at a time.")]
    Devices {
        #[command(subcommand)]
        action: Option<DevicesAction>,
    },
    /// Encrypt a file for contacts or with a passphrase, to send any way you like
    #[command(
        after_help = "The result is a standard age file (age-encryption.org): \
        `cloak open` opens it, and so does the age tool. `--to me` seals it for \
        yourself. Your age keys, for people who use age, are in `cloak contacts`. \
        It's sealed with post-quantum keys (age1pq1...) when everyone's is known: a \
        contact's comes with their prekeys, once you've sent them something.\n\n\
        Metadata (GPS position, camera, author...) is removed from what's sealed, not \
        from your file; --keep-metadata seals it as it is."
    )]
    Seal {
        /// The file to seal (`-` for stdin).
        file: String,
        /// Who can open it: a contact, `me`, or an age key (age1...). Repeat
        /// for several.
        #[arg(long, value_name = "NAME|KEY", required_unless_present = "passphrase")]
        to: Vec<String>,
        /// Seal it with a passphrase instead (asked for, or $CLOAK_PASSPHRASE).
        #[arg(short, long, conflicts_with = "to")]
        passphrase: bool,
        /// Where to write it (`-` for stdout). Default: FILE.age.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Seal it as it is: don't remove metadata (GPS position, camera,
        /// author...).
        #[arg(long)]
        keep_metadata: bool,
    },
    /// Open a file sealed for you (or with a passphrase)
    Open {
        /// The sealed file (`-` for stdin).
        file: String,
        /// Where to write it (`-` for stdout). Default: its name without .age.
        #[arg(short, long)]
        output: Option<PathBuf>,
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
        /// Don't leave it unless it's forward secret (only their prekeys
        /// can open it).
        #[arg(long)]
        require_fs: bool,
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
    /// List your contacts, remove one, or set disappearing messages
    Contacts {
        #[command(subcommand)]
        action: Option<ContactsAction>,
    },
    /// Your identity key: show it, or change it (`cloak identity rotate`)
    Identity {
        #[command(subcommand)]
        action: Option<IdentityAction>,
    },
    /// Back up your identity, contacts and groups to a file, encrypted with a passphrase
    #[command(after_help = "The passphrase is asked for (or $CLOAK_PASSPHRASE). \
        `cloak restore FILE` puts it back, here or on a new computer. Whoever has the \
        file and the passphrase is you: keep it as safe as this device.")]
    Backup {
        /// Where to write it (`-` for stdout).
        file: PathBuf,
    },
    /// Restore a backup made with `cloak backup`
    #[command(
        after_help = "Restoring the same identity on two computers in use makes \
        them share keys, so each can read and delete what's left for the other: to use \
        one identity on two devices, link them instead (`cloak devices link`)."
    )]
    Restore {
        /// The backup (`-` for stdin).
        file: String,
        /// Replace the identity (and contacts, groups...) already here.
        #[arg(long)]
        force: bool,
    },
    /// Run your own relay (plain WebSockets; put TLS in front for wss://)
    Relay {
        /// Address to listen on.
        #[arg(long, env = "CLOAK_RELAY_LISTEN", default_value = "127.0.0.1:4000")]
        listen: String,
        /// Most the mailboxes hold together, in MB (in memory); past it,
        /// the biggest mailbox's oldest items are dropped.
        #[arg(long, value_name = "MB", default_value_t = 1024)]
        storage: u64,
    },
}

#[derive(Subcommand)]
enum GroupAction {
    /// Start a group with some of your contacts
    New {
        name: String,
        /// Contacts to add.
        #[arg(required = true)]
        members: Vec<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Add contacts to a group
    Add {
        group: String,
        #[arg(required = true)]
        members: Vec<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Remove members from a group (they can't read what comes after)
    Remove {
        group: String,
        #[arg(required = true)]
        members: Vec<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Leave a group
    Leave {
        group: String,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// Who's in a group
    Show { group: String },
    /// Disappearing messages in a group: show the timer, or set it for everyone
    Timer {
        group: String,
        /// How long messages last, like 1h, 1d or 1w, or `off`.
        time: Option<String>,
        #[command(flatten)]
        link: LinkArgs,
    },
}

#[derive(Subcommand)]
enum DevicesAction {
    /// Link another device: without a code here (prints one), with it on
    /// the new device
    Link {
        /// The code printed on your other device.
        code: Vec<String>,
        /// Replace this device's own identity and contacts.
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        link: LinkArgs,
    },
    /// This identity's devices, as this one knows them
    List,
    /// Unlink one of your other devices: your contacts stop sending to it
    #[command(
        after_help = "It still has your identity key, so it could still read what's \
        sent to your long-term key, and pose as you: if it's lost or stolen, start a new \
        identity (and pair again) rather than rely on this."
    )]
    Remove {
        /// The device's ID, or the start of it (see `cloak devices list`).
        id: String,
        #[command(flatten)]
        link: LinkArgs,
    },
}

#[derive(Subcommand)]
enum IdentityAction {
    /// Change your identity key, keeping your contacts and groups
    #[command(after_help = "Each contact (and group member) gets the new key in a \
        message from the old one, and keeps you as the contact they verified, with a new \
        safety number; your linked devices get it too. The old key reads what was sent \
        to it for 7 days more, then it's deleted. Run it again to reach anyone it \
        couldn't. Do it when you fear your key leaked: whoever has the old key can no \
        longer read what's sent to you once your contacts have the new one.")]
    Rotate {
        #[command(flatten)]
        link: LinkArgs,
    },
}

#[derive(Subcommand)]
enum ContactsAction {
    /// Forget a contact.
    Remove { name: String },
    /// Disappearing messages: show the timer, or set it (for both of you)
    #[command(
        after_help = "Messages sent after this disappear that long after they \
        were sent, from the history kept on both sides (the desktop app's; the command \
        line keeps none). They see that you changed it. It's a courtesy, not a defence: \
        it doesn't reach screenshots, copies or a changed app."
    )]
    Timer {
        /// The contact (or @group).
        name: String,
        /// How long messages last, like 1h, 1d or 1w, or `off`.
        time: Option<String>,
        #[command(flatten)]
        link: Box<LinkArgs>,
    },
}

#[derive(Args)]
struct LinkArgs {
    /// The relay to use.
    #[arg(long, env = "CLOAK_RELAY", default_value = net::DEFAULT_RELAY)]
    relay: String,
    /// Reach the relay directly, not through the VPN or Tor: the relay
    /// then sees your address (never your content). Without it and with no
    /// VPN set up, messaging goes over Tor.
    #[arg(
        long,
        env = "CLOAK_SEND_DIRECT",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    direct: bool,
    /// Show what's going on.
    #[arg(short, long)]
    verbose: bool,
    #[command(flatten)]
    vpn: VpnArgs,
    #[command(flatten)]
    tor: TorArgs,
}

impl LinkArgs {
    async fn link(&self) -> Result<Link, String> {
        let relay = RelayUrl::parse(&self.relay)?;
        if self.verbose {
            tracing_subscriber::fmt()
                .with_env_filter("cloak_reqwest=debug,cloak_send=debug")
                .with_writer(|| crate::chat_ui::LogWriter)
                // Seconds since the start, to see where the time goes.
                .with_timer(tracing_subscriber::fmt::time::uptime())
                .with_target(false)
                .try_init()
                .ok();
        }
        if self.direct && self.tor.enabled() {
            return Err("--direct and --tor don't go together: pick one".into());
        }
        let builder = self.tor.builder(&self.vpn);
        // Asked for Tor over the VPN, without one: an error, not Tor alone.
        if let Err(e) = &builder
            && self.tor.enabled()
            && !self.direct
        {
            return Err(e.clone());
        }
        let route = match net::plan(self.direct, builder, cloak_reqwest::envfile::locked())? {
            net::Plan::Direct => Route::Direct,
            net::Plan::Configured(builder) => {
                let connector = builder.build_connector().await.map_err(|e| e.to_string())?;
                Route::Vpn(Arc::new(connector))
            }
            net::Plan::Tor => {
                if self.verbose {
                    eprintln!(
                        "note: no VPN set up (`cloak setup`), so reaching the relay over Tor \
                         (--direct connects directly)"
                    );
                }
                Route::tor().await?
            }
        };
        Ok(Link::new(relay, route))
    }
}

/// Which way messaging (send, receive, chat) would reach the relay with
/// these VPN settings and the environment (`CLOAK_TOR`,
/// `CLOAK_SEND_DIRECT`), for `cloak doctor`: a description, and whether it
/// hides your address from the relay. Err: it wouldn't connect.
pub fn messaging_path(vpn: &VpnArgs) -> Result<(String, bool), String> {
    #[derive(Parser)]
    struct Env {
        #[arg(
            long,
            env = "CLOAK_SEND_DIRECT",
            action = clap::ArgAction::SetTrue,
            value_parser = clap::builder::FalseyValueParser::new()
        )]
        direct: bool,
        #[command(flatten)]
        tor: TorArgs,
    }
    let env = Env::try_parse_from(["cloak"]).map_err(|e| e.to_string())?;
    let builder = env.tor.builder(vpn);
    if let Err(e) = &builder
        && env.tor.enabled()
        && !env.direct
    {
        return Err(format!("messaging won't connect: {e}"));
    }
    match net::plan(env.direct, builder, cloak_reqwest::envfile::locked()) {
        Ok(net::Plan::Direct) => Ok((
            "messaging connects to the relay directly (CLOAK_SEND_DIRECT is set): the relay \
             sees your address, never your content"
                .into(),
            false,
        )),
        Ok(net::Plan::Configured(_)) if env.tor.enabled() => Ok((
            "messaging reaches the relay over Tor (CLOAK_TOR or CLOAK_TOR_OVER_VPN is set)".into(),
            true,
        )),
        Ok(net::Plan::Configured(_)) => Ok((
            "messaging reaches the relay through your VPN, each mailbox from its own endpoint"
                .into(),
            true,
        )),
        Ok(net::Plan::Tor) if cfg!(feature = "tor") => Ok((
            "no VPN set up: messaging reaches the relay over Tor, each mailbox on its own \
             circuits (--direct or CLOAK_SEND_DIRECT=1 connects directly)"
                .into(),
            true,
        )),
        Ok(net::Plan::Tor) => Err(format!(
            "no VPN set up and no Tor in this build: messaging won't connect; {}",
            net::DIRECT_HINT
        )),
        Err(e) => Err(format!("messaging won't connect: {e}")),
    }
}

/// The names (and aliases) of the commands [`main_from`] takes, so a
/// command line that hands them on can check it hands on all of them.
#[doc(hidden)]
pub fn command_names() -> Vec<String> {
    use clap::CommandFactory;
    Cli::command()
        .get_subcommands()
        .flat_map(|c| {
            std::iter::once(c.get_name().to_string()).chain(c.get_all_aliases().map(String::from))
        })
        .collect()
}

/// The result of a command stopped with Ctrl-C.
const INTERRUPTED: &str = "interrupted";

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
    let result = runtime.block_on(async {
        let result = tokio::select! {
            r = run(cli.command) => r,
            _ = tokio::signal::ctrl_c() => Err(INTERRUPTED.into()),
        };
        // What the command dropped (on Ctrl-C, everything) closes before
        // the program ends, so the relay knows we left.
        net::settle(std::time::Duration::from_secs(1)).await;
        result
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e == INTERRUPTED => ExitCode::from(130),
        // Already shown (by the chat screen).
        Err(e) if e == crate::chat_ui::SHOWN => ExitCode::FAILURE,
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
            require_fs,
            keep_metadata,
            pad,
            link,
        } => {
            send(
                &path,
                to.as_deref(),
                wait,
                require_fs,
                keep_metadata,
                pad,
                &link,
            )
            .await
        }
        Command::Receive {
            watch: true,
            from,
            output,
            yes,
            notify,
            link,
            ..
        } => receive_watch(from, output, yes, notify, &link).await,
        Command::Receive {
            code,
            from: Some(name),
            output,
            yes,
            port,
            link,
            ..
        } if code.is_empty() => receive_from(&name, output, yes, port, &link).await,
        Command::Receive {
            code,
            output,
            yes,
            link,
            ..
        } if code.is_empty() => {
            let me = me()?;
            let people = crate::group::people(&store()?, &me)?;
            if people.is_empty() {
                return Err(
                    "give the code the sender gave you (or pair with someone: `cloak pair`)".into(),
                );
            }
            let link = link.link().await?;
            let mut got = 0;
            for them in &people {
                got += collect(
                    &link,
                    &me,
                    them,
                    &mut Collect::files(output.as_deref(), yes),
                )
                .await?;
            }
            // People introduced by a group just now, and the groups.
            for them in crate::group::people(&store()?, &me)? {
                if !people.iter().any(|p| p.key == them.key) {
                    got += collect(
                        &link,
                        &me,
                        &them,
                        &mut Collect::files(output.as_deref(), yes),
                    )
                    .await?;
                }
            }
            got += collect_groups(&link, &me, None, output.as_deref(), yes, false).await?;
            if got == 0 {
                eprintln!(
                    "Nothing waiting for you. (To receive with a code: `cloak receive CODE`.)"
                );
            }
            Ok(())
        }
        Command::Message {
            name,
            text,
            require_fs,
            link,
        } => {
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
            if let Some(g) = name.strip_prefix('@') {
                let link = link.link().await?;
                let group = group_named(g)?;
                crate::group::post(&link, &store()?, &group, What::Message, "", text.as_bytes())
                    .await?;
                eprintln!(
                    "Sent to @{}, end to end encrypted: members who are offline get it later.",
                    group.name
                );
                return Ok(());
            }
            let (me, them) = (me()?, contact(&name)?);
            let link = link.link().await?;
            let d = mailbox::leave_checked(
                &link,
                &me,
                &them,
                Content::Message(&text),
                None,
                require_fs,
                &mut |_, _| {},
            )
            .await?;
            warn_delivery(&d, &them.name);
            eprintln!("Left for {}, end to end encrypted.", them.name);
            eprintln!("{MAILBOX_NOTE}");
            Ok(())
        }
        Command::Receive {
            code,
            output,
            yes,
            port,
            link,
            ..
        } => receive(&code.join("-"), output, yes, port, &link).await,
        Command::Share {
            port,
            to,
            direct_target,
            link,
        } => share(&port, to.as_deref(), direct_target, &link).await,
        Command::Chat { cover, .. } if cover.is_some_and(|s| !(s.is_finite() && s > 0.0)) => {
            Err("--cover takes a number of seconds, like 1 or 0.5".into())
        }
        Command::Chat { code, link, cover } if code.is_empty() => {
            crate::cover::configure(cover.map(std::time::Duration::from_secs_f64));
            host_chat(&link).await
        }
        Command::Chat { code, link, cover } => {
            crate::cover::configure(cover.map(std::time::Duration::from_secs_f64));
            let arg = code.join("-");
            match Code::parse(&arg) {
                Ok(_) => receive(&arg, None, true, None, &link).await,
                Err(e) if code.len() > 1 || arg.starts_with(|c: char| c.is_ascii_digit()) => Err(e),
                Err(_) if arg.starts_with('@') => group_chat(&arg[1..], &link).await,
                Err(_) => contact_chat(&arg, &link).await,
            }
        }
        Command::Pair { code, name, link } => pair(&code.join("-"), name, &link).await,
        Command::Seal {
            file,
            to,
            passphrase,
            output,
            keep_metadata,
        } => seal(&file, &to, passphrase, output, keep_metadata),
        Command::Open { file, output } => open_sealed(&file, output),
        Command::Group { action } => group_command(action).await,
        Command::Devices { action: None } => {
            let me = me()?;
            if me.linked() {
                eprintln!(
                    "This identity is linked to other devices: items left in mailboxes go to \
                     each of them, and stay on the relay until they expire (7 days)."
                );
            } else {
                eprintln!(
                    "This identity is only on this device. To use it on another too: \
                     `cloak devices link` here, then `cloak devices link CODE` there."
                );
            }
            Ok(())
        }
        Command::Devices {
            action:
                Some(DevicesAction::Link {
                    code,
                    replace,
                    link,
                }),
        } => link_device(&code.join("-"), replace, &link).await,
        Command::Devices {
            action: Some(DevicesAction::List),
        } => {
            for d in crate::prekey::devices(&store()?)? {
                if d.this {
                    println!("{}  this device", d.id);
                } else {
                    println!("{}  last seen {}", d.id, ago(d.seen));
                }
            }
            Ok(())
        }
        Command::Devices {
            action: Some(DevicesAction::Remove { id, link }),
        } => {
            let dir = store()?;
            let id = crate::prekey::remove_device(&dir, &id)?;
            // New prekeys that say so, now.
            let me = me()?;
            let link = link.link().await?;
            for p in crate::group::people(&dir, &me)? {
                if let Err(e) = mailbox::publish_prekeys(&link, &me, &p, &dir).await {
                    eprintln!("cloak: warning: telling {}: {e}", p.name);
                }
            }
            eprintln!(
                "Unlinked {id}: your contacts stop sending to it once they next send you \
                 something. It still has your identity key: if it's lost or stolen, start a \
                 new identity rather than rely on this."
            );
            Ok(())
        }
        Command::Contacts { action: None } => list_contacts(),
        Command::Contacts {
            action: Some(ContactsAction::Remove { name }),
        } => {
            let mut list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
            let key = list.get(&name).map(|c| c.key);
            if !list.remove(&name) {
                return Err(format!("no contact named {name}"));
            }
            list.save().map_err(|e| e.to_string())?;
            if let Some(key) = key {
                crate::timer::forget(&store()?, &mailbox::contact_scope(&key));
            }
            eprintln!("Removed {name}.");
            Ok(())
        }
        Command::Contacts {
            action: Some(ContactsAction::Timer { name, time, link }),
        } => match name.strip_prefix('@') {
            Some(g) => group_timer(g, time.as_deref(), &link).await,
            None => contact_timer(&name, time.as_deref(), &link).await,
        },
        Command::Identity { action: None } => {
            let me = me()?;
            println!("{}", mailbox::hex(me.public()));
            eprintln!(
                "(your identity key; for sealing with the age tool: {})",
                crate::seal::recipient(me.public())
            );
            if let Some(until) = me.previous_until() {
                eprintln!(
                    "Your key changed: the old one reads what was sent to it until {}, then \
                     it's deleted.",
                    crate::rotate::date(until)
                );
            }
            Ok(())
        }
        Command::Identity {
            action: Some(IdentityAction::Rotate { link }),
        } => rotate_identity(&link).await,
        Command::Backup { file } => backup(&file),
        Command::Restore { file, force } => restore(&file, force),
        Command::Relay { listen, storage } => {
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .map_err(|e| format!("{listen}: {e}"))?;
            eprintln!(
                "cloak relay: listening on ws://{}",
                listener.local_addr().map_err(|e| e.to_string())?
            );
            crate::relay::serve_with(listener, storage.saturating_mul(1 << 20))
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

/// Warns when something left for `name` isn't forward secret though it
/// should have been (their prekeys expired).
fn warn_delivery(d: &mailbox::Delivery, name: &str) {
    if let Some(w) = d.warning(name) {
        eprintln!(
            "cloak: warning: {w}. (--require-fs refuses to send in that case: wait until \
             they've been online.)"
        );
    }
}

/// How an item that was left for you came, when it's worth saying: not
/// forward secret, or from a sender it can't be sure of.
fn how_it_came(c: &mailbox::Collected) -> &'static str {
    match (c.forward_secret, c.sender_verified) {
        (true, _) => "",
        (false, true) => ", not forward secret",
        (false, false) => ", not forward secret, sender unverified",
    }
}

/// `source` with its metadata removed (unless `keep`), saying what was.
fn without_metadata(source: Source, keep: bool) -> Result<Source, String> {
    if keep {
        return Ok(source);
    }
    let (out, reports) = source.stripped()?;
    for line in crate::strip::lines(&reports) {
        eprintln!("{line}");
    }
    if reports.iter().any(|r| !r.removed.is_empty()) {
        eprintln!("(from a copy: your file is unchanged. --keep-metadata sends it as it is.)");
    }
    Ok(out)
}

async fn send(
    path: &str,
    to: Option<&str>,
    wait: bool,
    require_fs: bool,
    keep_metadata: bool,
    pad: bool,
    args: &LinkArgs,
) -> Result<(), String> {
    let source = Source::from_arg(path).map_err(|e| e.to_string())?;
    let source = without_metadata(source, keep_metadata)?;
    let offer = source.offer().map_err(|e| e.to_string())?;
    if let Some(g) = to.and_then(|t| t.strip_prefix('@')) {
        let group = group_named(g)?;
        let data = match &source {
            Source::File(p) => std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?,
            Source::Stdin => {
                let mut d = Vec::new();
                io::Read::read_to_end(&mut io::stdin(), &mut d).map_err(|e| e.to_string())?;
                d
            }
            Source::Bytes { data, .. } => data.to_vec(),
            Source::Folder(_) | Source::StrippedFolder(_) => {
                return Err("a folder can't go to a group yet: zip it, or send it to each".into());
            }
        };
        let link = args.link().await?;
        crate::group::post(&link, &store()?, &group, What::File, &offer.name, &data).await?;
        eprintln!(
            "Sent {} to @{}, end to end encrypted: members who are offline get it later.",
            describe(&offer),
            group.name
        );
        return Ok(());
    }
    let mut session = match to {
        Some(name) if !wait => {
            let (me, them) = (me()?, contact(name)?);
            let link = args.link().await?;
            match link.meet_now(&me, &them).await? {
                Some((session, _)) => session,
                // Too big for their mailbox: it waits for them, as
                // --wait would.
                None if too_big_to_leave(&offer) => {
                    eprintln!(
                        "{} isn't online, and {} is too big to leave in a mailbox (at most {} MB): \
                         waiting for them to receive it (`cloak receive --from` with your name; \
                         Ctrl-C to cancel)...",
                        them.name,
                        describe(&offer),
                        mailbox::CONTENT_MAX / 1_000_000
                    );
                    link.meet(&me, &them).await?.0
                }
                None => {
                    let mut progress = progress();
                    let content = Content::Source(&source);
                    let result = mailbox::leave_checked(
                        &link,
                        &me,
                        &them,
                        content,
                        None,
                        require_fs,
                        &mut progress,
                    )
                    .await;
                    end_progress();
                    warn_delivery(&result?, &them.name);
                    eprintln!(
                        "{} isn't online, so it's waiting in their mailbox (end to end encrypted) \
                         until they run `cloak receive`.",
                        them.name
                    );
                    eprintln!("{MAILBOX_NOTE}");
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
    session.pad_total(pad);
    if pad && !session.pads_total() {
        eprintln!("(not padded: the other side's cloak is older than 0.8)");
    }
    let mut progress = progress();
    let result = transfer::send(&mut session, &source, &mut progress).await;
    end_progress();
    result.map_err(|e| {
        if offer.resume {
            format!("{e} (send it again: it continues where it stopped)")
        } else {
            e
        }
    })?;
    session.close().await;
    eprintln!("Sent, and the other side verified the checksum.");
    Ok(())
}

/// Whether `offer` is too big for a mailbox: it can only go live.
fn too_big_to_leave(offer: &crate::Offer) -> bool {
    offer.size.is_some_and(|s| s > mailbox::CONTENT_MAX)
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
    port: Option<u16>,
    args: &LinkArgs,
) -> Result<(), String> {
    let code = Code::parse(code)?;
    let link = args.link().await?;
    let (session, offer) = link.join(&code).await?;
    receive_offer(session, offer, output, yes, port).await
}

/// `cloak receive --from NAME`: what they left, and what they're sending
/// live (both, if there's both); with neither, waits for them.
async fn receive_from(
    name: &str,
    output: Option<PathBuf>,
    yes: bool,
    port: Option<u16>,
    args: &LinkArgs,
) -> Result<(), String> {
    let (me, them) = (me()?, contact(name)?);
    let link = args.link().await?;
    let mut how = Collect::files(output.as_deref(), yes);
    let mut left = 0;
    let got = {
        let mut choose = chooser(&them, &mut how, &mut left);
        let mut progress = progress();
        let mut waiting = || {
            end_progress();
            eprintln!("Waiting for {} to send (Ctrl-C to cancel)...", them.name);
        };
        let got = link
            .wait_for(
                &me,
                &them,
                &store()?,
                &mut choose,
                &mut progress,
                &mut waiting,
            )
            .await;
        end_progress();
        got?
    };
    show(&link, &me, &them, got.left, &how, left).await?;
    if let Some((session, offer)) = got.live {
        let output = how.output.map(|p| p.to_path_buf());
        receive_offer(*session, offer, output, yes, port).await?;
    }
    // What the live transfer came before.
    if got.more {
        collect(&link, &me, &them, &mut how).await?;
    }
    Ok(())
}

/// `cloak share`: offers a port, to a contact (again each time they come)
/// or with a code (once).
async fn share(
    port: &str,
    to: Option<&str>,
    direct_target: bool,
    args: &LinkArgs,
) -> Result<(), String> {
    // Only this machine and your network, unless --direct-target: a host on the
    // internet would be reached from your own address.
    let (target, label) = crate::share::target(port, direct_target)?;
    if tokio::net::TcpStream::connect(&target).await.is_err() {
        eprintln!("(nothing answers on {target} yet: start it, the share is ready when you do)");
    }
    let link = args.link().await?;
    let Some(name) = to else {
        let (code, waiting) = link.open().await?;
        eprintln!(
            "Sharing {target}. On the other computer, run:\n\n    cloak receive {code}\n\nWaiting for them (Ctrl-C to cancel)..."
        );
        let mut session = waiting.establish().await?;
        crate::offer_share(&mut session, &label).await?;
        eprintln!("Connected, end to end encrypted. Ctrl-C stops sharing.");
        let result = crate::share::run(session, Side::Sharer(target), &mut share_events()).await;
        end_progress();
        result?;
        eprintln!("They left: the share is over.");
        return Ok(());
    };
    let (me, them) = (me()?, contact(name)?);
    eprintln!(
        "Sharing {target} with {}: they run `cloak receive --from` with your name. \
         Ctrl-C stops sharing.",
        them.name
    );
    loop {
        let mut session = match link.meet(&me, &them).await {
            Ok((session, _)) => session,
            Err(e) if e.contains("didn't come within") => continue,
            Err(e) => return Err(e),
        };
        if let Err(e) = crate::offer_share(&mut session, &label).await {
            eprintln!("({}: {e})", them.name);
            continue;
        }
        eprintln!("{} connected, end to end encrypted.", them.name);
        let result =
            crate::share::run(session, Side::Sharer(target.clone()), &mut share_events()).await;
        end_progress();
        match result {
            Ok(()) => eprintln!("{} left; still sharing.", them.name),
            Err(e) => eprintln!("({} left: {e}; still sharing)", them.name),
        }
    }
}

/// Shows a share's connections: a line kept up to date on a terminal.
fn share_events() -> impl FnMut(ShareEvent) + Send {
    let tty = io::stderr().is_terminal();
    let mut last_refused = String::new();
    move |e| match e {
        ShareEvent::Opened(n) | ShareEvent::Closed(n) if tty => {
            eprint!(
                "\r\x1b[2K{n} connection{} open",
                if n == 1 { "" } else { "s" }
            );
            let _ = io::stderr().flush();
        }
        ShareEvent::Refused(why) if why != last_refused => {
            if tty {
                eprint!("\r\x1b[2K");
            }
            eprintln!("couldn't connect to {why} (is it running?)");
            last_refused = why;
        }
        _ => {}
    }
}

async fn receive_offer(
    mut session: crate::Session,
    offer: crate::Offer,
    output: Option<PathBuf>,
    yes: bool,
    port: Option<u16>,
) -> Result<(), String> {
    if offer.what == What::Share {
        return visit(session, &offer, yes, port).await;
    }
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

/// Opens a shared port here.
async fn visit(
    mut session: crate::Session,
    offer: &crate::Offer,
    yes: bool,
    port: Option<u16>,
) -> Result<(), String> {
    let label = transfer::clean(&offer.name);
    if !yes
        && !confirm(&format!(
            "The other side is sharing {label}. Open it on this computer?"
        ))?
    {
        let _ = crate::decline(&mut session).await;
        session.close().await;
        return Err("declined".into());
    }
    let wanted = port.or_else(|| label.rsplit(':').next().and_then(|p| p.parse().ok()));
    let listener = match wanted {
        Some(p) => match tokio::net::TcpListener::bind(("127.0.0.1", p)).await {
            Ok(l) => l,
            Err(e) if port.is_some() => {
                let _ = crate::decline(&mut session).await;
                return Err(format!("port {p}: {e}"));
            }
            Err(_) => tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| e.to_string())?,
        },
        None => tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| e.to_string())?,
    };
    let here = listener.local_addr().map_err(|e| e.to_string())?.port();
    crate::accept_chat(&mut session).await?;
    eprintln!(
        "Connected, end to end encrypted. {label} is open here as localhost:{here} \
         (in a browser: http://localhost:{here}). Ctrl-C stops."
    );
    let result = crate::share::run(session, Side::Visitor(listener), &mut share_events()).await;
    end_progress();
    result?;
    eprintln!("The share is over.");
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
        Event::Note(note) => eprintln!("({note})"),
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
    eprintln!(
        "Your key, for sealing with the age tool: {}",
        crate::seal::recipient(me.public())
    );
    eprintln!(
        "Your post-quantum age key, for age tools that have them: {}",
        crate::seal::pq_recipient(&me)
    );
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
    let dir = store()?;
    for c in &list.list {
        let timer = match crate::timer::for_contact(&dir, &c.key) {
            0 => String::new(),
            t => format!("  (messages disappear after {})", crate::timer::describe(t)),
        };
        let rotated = match crate::rotate::recent(&dir, &c.key) {
            Some(r) => format!(
                "  (new key since {}: they changed it, confirmed by their old key)",
                crate::rotate::date(r.at)
            ),
            None => String::new(),
        };
        println!(
            "{:width$}  {}{timer}{rotated}",
            c.name,
            safety_number(me.public(), &c.key)
        );
    }
    Ok(())
}

/// `cloak identity rotate`.
async fn rotate_identity(args: &LinkArgs) -> Result<(), String> {
    let dir = store()?;
    let link = args.link().await?;
    let r = crate::rotate::rotate(&link, &dir).await?;
    if !r.again {
        eprintln!(
            "Your new identity key: {}\nThe old one reads what was sent to it until {}, then \
             it's deleted.",
            mailbox::hex(&r.new),
            crate::rotate::date(r.until)
        );
    }
    if !r.told.is_empty() {
        eprintln!(
            "Told, from your old key: {}. They keep you as the contact they verified, with \
             a new safety number (`cloak contacts`).",
            r.told
                .iter()
                .map(|n| transfer::clean(n))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if r.untold.is_empty() {
        if r.told.is_empty() && !r.again {
            eprintln!("(No contacts to tell.)");
        }
        return Ok(());
    }
    for u in &r.untold {
        eprintln!("cloak: not told yet: {}", transfer::clean(u));
    }
    Err(format!(
        "run `cloak identity rotate` again to tell them, before {} (after that they'd have \
         to pair with you again)",
        crate::rotate::date(r.until)
    ))
}

/// For a chat's header line: the conversation's timer, if set.
fn timer_note(secs: u64) -> String {
    match secs {
        0 => String::new(),
        t => format!(" · messages disappear after {}", crate::timer::describe(t)),
    }
}

/// `cloak contacts timer NAME [TIME]`.
async fn contact_timer(name: &str, time: Option<&str>, args: &LinkArgs) -> Result<(), String> {
    let (me, them, dir) = (me()?, contact(name)?, store()?);
    let Some(time) = time else {
        match crate::timer::for_contact(&dir, &them.key) {
            0 => eprintln!("Messages with {} don't disappear.", them.name),
            t => eprintln!(
                "Messages with {} disappear after {}.",
                them.name,
                crate::timer::describe(t)
            ),
        }
        return Ok(());
    };
    let secs = crate::timer::parse(time)?;
    let link = args.link().await?;
    mailbox::set_timer(&link, &me, &them, &dir, secs).await?;
    eprintln!(
        "{}. {} sees that you changed it.",
        crate::timer::notice("You", secs),
        them.name
    );
    Ok(())
}

/// `cloak group timer GROUP [TIME]`.
async fn group_timer(name: &str, time: Option<&str>, args: &LinkArgs) -> Result<(), String> {
    let (dir, group) = (store()?, group_named(name)?);
    let Some(time) = time else {
        match crate::timer::for_group(&dir, &group.id) {
            0 => eprintln!("Messages in @{} don't disappear.", group.name),
            t => eprintln!(
                "Messages in @{} disappear after {}.",
                group.name,
                crate::timer::describe(t)
            ),
        }
        return Ok(());
    };
    let secs = crate::timer::parse(time)?;
    let link = args.link().await?;
    crate::group::set_timer(&link, &dir, &group, secs).await?;
    eprintln!(
        "{} in @{}. Members see that you changed it.",
        crate::timer::notice("You", secs),
        group.name
    );
    Ok(())
}

/// `cloak backup FILE`.
fn backup(file: &std::path::Path) -> Result<(), String> {
    let dir = store()?;
    if file.as_os_str() == "-" && io::stdout().is_terminal() {
        return Err("not writing a backup to the terminal: give a file name".into());
    }
    let pass = ask_passphrase_checked(true, crate::backup::check_passphrase)?;
    let mut made = None;
    write_output(file, |w| {
        made = Some(crate::backup::write(&dir, &pass, w)?);
        Ok(())
    })?;
    let made = made.expect("written");
    eprintln!(
        "Backed up your identity, {} contact(s) and {} group(s) to {}, encrypted with the \
         passphrase. Keep it as safe as this device: with the passphrase, it's you. \
         `cloak restore {}` puts it back.",
        made.contacts,
        made.groups,
        file.display(),
        file.display()
    );
    Ok(())
}

/// `cloak restore FILE`.
fn restore(file: &str, force: bool) -> Result<(), String> {
    let dir = store()?;
    if dir.join("identity.json").exists() && !force {
        return Err(format!(
            "there's an identity here already ({}): restoring replaces it, its contacts and \
             groups. Pass --force to go ahead.",
            dir.display()
        ));
    }
    let pass = ask_passphrase(false)?;
    let mut input = open_input(file)?;
    let got = crate::backup::restore(&dir, &pass, &mut input, force)?;
    eprintln!(
        "Restored your identity, {} contact(s) and {} group(s), from a backup made {}.",
        got.contacts,
        got.groups,
        ago(got.made)
    );
    eprintln!(
        "If the computer it came from is still in use, both now share the same keys, and \
         each can read and delete what's left for the other: stop using it there, or use \
         `cloak devices link` instead, which gives each device its own keys."
    );
    Ok(())
}

/// `cloak seal`.
fn seal(
    file: &str,
    to: &[String],
    passphrase: bool,
    output: Option<PathBuf>,
    keep_metadata: bool,
) -> Result<(), String> {
    // Age keys as given; contacts (and you) by their post-quantum keys
    // when they're all known, and when no classical key was given.
    let mut recipients = Vec::new();
    let mut keys = Vec::new();
    for t in to {
        if t.starts_with("age1") {
            recipients.push(t.clone());
            continue;
        }
        let me_too = t == "me" && contact(t).is_err();
        keys.push(if me_too {
            *me()?.public()
        } else {
            contact(t)?.key
        });
    }
    let classical_given = recipients.iter().any(|r| !r.starts_with("age1pq1"));
    let mut post_quantum = !classical_given;
    if !keys.is_empty() {
        let (list, pq) = crate::seal::recipients_for(&store()?, &me()?, &keys);
        if pq && !classical_given {
            recipients.extend(list);
        } else {
            post_quantum = false;
            recipients.extend(keys.iter().map(crate::seal::recipient));
        }
    }
    let pass = if passphrase {
        Some(ask_passphrase(true)?)
    } else {
        None
    };
    let output = output.unwrap_or_else(|| {
        if file == "-" {
            PathBuf::from("-")
        } else {
            PathBuf::from(format!("{file}.age"))
        }
    });
    if output.as_os_str() == "-" && io::stdout().is_terminal() {
        return Err("not writing a sealed file to the terminal: give -o FILE".into());
    }
    let mut input = open_input(file)?;
    if !keep_metadata && file != "-" {
        let name = std::path::Path::new(file)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (data, report) = crate::strip::file(std::path::Path::new(file), &name)?;
        if let Some(line) = report.line() {
            eprintln!("{line}");
        }
        if let Some(data) = data {
            eprintln!("(from a copy: your file is unchanged. --keep-metadata seals it as it is.)");
            input = Box::new(io::Cursor::new(data));
        }
    }
    write_output(&output, |w| match &pass {
        Some(p) => crate::seal::seal_with_passphrase(p, &mut input, w),
        None => crate::seal::seal_for(&recipients, &mut input, w),
    })?;
    if output.as_os_str() != "-" {
        let who = if passphrase {
            "with the passphrase".to_string()
        } else {
            format!("for {}", to.join(", "))
        };
        eprintln!(
            "Sealed {who}: {}. Send it any way you like; `cloak open` opens it.",
            output.display()
        );
        if !passphrase && !post_quantum {
            eprintln!(
                "(With X25519 keys, which a future quantum computer could break: a contact's \
                 post-quantum key comes with their prekeys, once you've sent them something.)"
            );
        }
    }
    Ok(())
}

/// `cloak open`.
fn open_sealed(file: &str, output: Option<PathBuf>) -> Result<(), String> {
    let me = me()?;
    let output = match output {
        Some(o) => o,
        None if file == "-" => PathBuf::from("-"),
        None => match file.strip_suffix(".age") {
            Some(name) if !name.is_empty() => PathBuf::from(name),
            _ => return Err(format!("{file}: where to? Give -o FILE")),
        },
    };
    let mut input = open_input(file)?;
    let mut lock = None;
    write_output(&output, |w| {
        lock = Some(crate::seal::open(
            &me,
            &mut || ask_passphrase(false),
            &mut input,
            w,
        )?);
        Ok(())
    })?;
    if output.as_os_str() != "-" {
        crate::transfer::mark_received(&output);
        eprintln!("Opened: {}.", output.display());
    }
    Ok(())
}

fn open_input(file: &str) -> Result<Box<dyn io::Read>, String> {
    if file == "-" {
        return Ok(Box::new(io::stdin().lock()));
    }
    let f = std::fs::File::open(file).map_err(|e| format!("{file}: {e}"))?;
    Ok(Box::new(io::BufReader::new(f)))
}

/// Writes to `output` (`-`: stdout) through a temporary file, so a failure
/// leaves nothing half-written; never over an existing file.
fn write_output(
    output: &std::path::Path,
    write: impl FnOnce(&mut dyn io::Write) -> Result<(), String>,
) -> Result<(), String> {
    if output.as_os_str() == "-" {
        let mut out = io::stdout().lock();
        write(&mut out)?;
        return out.flush().map_err(|e| e.to_string());
    }
    if output.exists() {
        return Err(format!(
            "{} exists: give another name with -o",
            output.display()
        ));
    }
    let name = output
        .file_name()
        .ok_or_else(|| format!("{}: not a file name", output.display()))?;
    let part = output.with_file_name(format!(".{}.cloak-part", name.to_string_lossy()));
    let file = std::fs::File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
    let mut w = io::BufWriter::new(file);
    let result = write(&mut w).and_then(|()| w.flush().map_err(|e| e.to_string()));
    drop(w);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    std::fs::rename(&part, output).map_err(|e| format!("{}: {e}", output.display()))
}

/// A passphrase from $CLOAK_PASSPHRASE or the terminal (twice, when
/// choosing one).
fn ask_passphrase(choosing: bool) -> Result<String, String> {
    ask_passphrase_checked(choosing, |_| Ok(()))
}

/// [`ask_passphrase`], with a check a chosen one must pass (a backup's
/// strength): asked again, up to three times, when it doesn't.
fn ask_passphrase_checked(
    choosing: bool,
    check: impl Fn(&str) -> Result<(), String>,
) -> Result<String, String> {
    if let Ok(p) = std::env::var("CLOAK_PASSPHRASE") {
        if p.is_empty() {
            return Err("CLOAK_PASSPHRASE is empty".into());
        }
        check(&p).map_err(|e| format!("CLOAK_PASSPHRASE: {e}"))?;
        return Ok(p);
    }
    let ask = |q: &str| {
        rpassword::prompt_password(q)
            .map_err(|e| format!("couldn't ask for the passphrase ({e}): set CLOAK_PASSPHRASE"))
    };
    let mut tries = 0;
    let p = loop {
        let p = ask("Passphrase: ")?;
        if p.is_empty() {
            return Err("an empty passphrase".into());
        }
        match check(&p) {
            Ok(()) => break p,
            Err(e) if tries < 2 => {
                eprintln!("{e}.");
                tries += 1;
            }
            Err(e) => return Err(e),
        }
    };
    if choosing {
        if p.chars().count() < 8 {
            eprintln!(
                "(that's short: anyone with the file can try passphrases as fast as they like)"
            );
        }
        if ask("Again: ")? != p {
            return Err("the two passphrases differ".into());
        }
    }
    Ok(p)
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

/// `cloak devices link`.
async fn link_device(code: &str, replace: bool, args: &LinkArgs) -> Result<(), String> {
    let dir = store()?;
    let link = args.link().await?;
    if code.is_empty() {
        let me = me()?;
        let list = Contacts::load(&dir).map_err(|e| e.to_string())?;
        let (code, waiting) = link.open().await?;
        eprintln!(
            "On your other device, run:\n\n    cloak devices link {code}\n\n\
             It gets your identity: type the code only on a device of yours. \
             Waiting (Ctrl-C to cancel)..."
        );
        let mut session = waiting.establish().await?;
        crate::give_device(&mut session, &me, &list.list).await?;
        session.close().await;
        if !me.linked() {
            Identity::from_secret(*me.secret(), true)
                .save(&dir)
                .map_err(|e| e.to_string())?;
        }
        eprintln!(
            "Linked: the other device is you too now, with your {} contact(s).",
            list.list.len()
        );
        return Ok(());
    }
    let mine = Contacts::load(&dir).map_err(|e| e.to_string())?;
    if !mine.list.is_empty() && !replace {
        return Err(format!(
            "this device has {} contact(s) of its own: linking replaces them (and its \
             identity). Pass --replace to go ahead.",
            mine.list.len()
        ));
    }
    let (mut session, offer) = link.join(&Code::parse(code)?).await?;
    if offer.what != What::Device {
        let _ = crate::decline(&mut session).await;
        return Err("that code isn't for linking a device".into());
    }
    let (me, contacts) = crate::take_device(&mut session).await?;
    session.close().await;
    me.save(&dir).map_err(|e| e.to_string())?;
    let mut list = mine;
    list.list = contacts;
    list.save().map_err(|e| e.to_string())?;
    eprintln!(
        "Linked: this device is you now, with {} contact(s). Messages left for you \
         reach every linked device.",
        list.list.len()
    );
    Ok(())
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
    let contact = Contact {
        name: name.clone(),
        key,
    };
    list.add(contact.clone());
    list.save().map_err(|e| e.to_string())?;
    // So what they leave you is forward secret from the first item.
    if let Err(e) = mailbox::publish_prekeys(&link, &me, &contact, &store()?).await {
        tracing::warn!("leaving prekeys for {name}: {e}");
    }
    eprintln!("Saved as {name}. Now: `cloak send --to {name} FILE`, `cloak chat {name}`.");
    Ok(())
}

/// Printed when something is left in a mailbox.
const MAILBOX_NOTE: &str = "Note: mailboxes are best effort. Items are kept up to 7 days, and if \
    a mailbox or the relay runs out of room, the oldest items are dropped first. \
    For something important, send it while they're online (--wait).";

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

/// How [`collect`] treats what it finds.
struct Collect<'a> {
    output: Option<&'a std::path::Path>,
    yes: bool,
    messages_only: bool,
    /// While watching: items already asked about (not asked again), and
    /// whether to show a desktop notification for each new one.
    watching: Option<(&'a mut HashSet<String>, bool)>,
}

impl<'a> Collect<'a> {
    fn files(output: Option<&'a std::path::Path>, yes: bool) -> Self {
        Collect {
            output,
            yes,
            messages_only: false,
            watching: None,
        }
    }

    fn messages() -> Self {
        Collect {
            output: None,
            yes: true,
            messages_only: true,
            watching: None,
        }
    }
}

/// Collects what `them` left for you: messages are printed; files are
/// saved (asking first, unless `yes`), or left for later with
/// `messages_only`. Returns how many items it collected.
async fn collect(
    link: &Link,
    me: &Identity,
    them: &Contact,
    how: &mut Collect<'_>,
) -> Result<usize, String> {
    let mut left = 0;
    let result = {
        let mut choose = chooser(them, how, &mut left);
        let mut progress = progress();
        let result = mailbox::collect(link, me, them, &store()?, &mut choose, &mut progress).await;
        end_progress();
        result
    };
    show(link, me, them, result?, how, left).await
}

/// What [`collect`] does with each item, as `how` says: `left` counts
/// the files left for later.
fn chooser<'a>(
    them: &'a Contact,
    how: &'a mut Collect<'_>,
    left: &'a mut usize,
) -> impl FnMut(&mailbox::Header) -> Result<Choice, String> + Send + 'a {
    let (output, yes, messages_only) = (how.output, how.yes, how.messages_only);
    let notify = how.watching.as_ref().is_some_and(|(_, n)| *n);
    let mut asked = how.watching.as_mut().map(|(a, _)| &mut **a);
    move |h: &mailbox::Header| -> Result<Choice, String> {
        let offer = &h.offer;
        if offer.what == What::Group {
            return Ok(Choice::Memory(1 << 20));
        }
        if offer.what == What::Reaction || offer.what == What::Delete {
            return Ok(Choice::Memory(4096));
        }
        if offer.what == What::Message {
            return Ok(Choice::Memory(mailbox::CONTENT_MAX));
        }
        if messages_only || !matches!(offer.what, What::File | What::Folder | What::Stream) {
            *left += 1;
            return Ok(Choice::Leave);
        }
        if let Some(asked) = asked.as_deref_mut() {
            if asked.contains(&h.id) {
                return Ok(Choice::Leave);
            }
            asked.insert(h.id.clone());
            if notify {
                // The sender only: a file's name and size would show on
                // a lock screen.
                desktop_notification(&format!("{} sent you a file", them.name));
            }
            if !yes && !io::stdin().is_terminal() {
                eprintln!(
                    "{} left you {} {}: `cloak receive --from {}` saves it.",
                    them.name,
                    describe(offer),
                    ago(h.at),
                    them.name
                );
                return Ok(Choice::Leave);
            }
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
            *left += 1;
            return Ok(Choice::Leave);
        }
        Ok(Choice::Save(target))
    }
}

/// Shows what [`collect`] got (messages printed, files said where they
/// were saved) and returns how many there were; `left` files were left
/// for later.
async fn show(
    link: &Link,
    me: &Identity,
    them: &Contact,
    collected: Vec<mailbox::Collected>,
    how: &Collect<'_>,
    left: usize,
) -> Result<usize, String> {
    let messages_only = how.messages_only;
    let notify = how.watching.as_ref().is_some_and(|(_, n)| *n);
    let (changes, collected) = crate::group::take(link, &store()?, me, &them.key, collected).await;
    for c in &changes {
        eprintln!("{}.", crate::chat_ui::change_text(c));
        if notify && let Some(t) = change_notification(c) {
            desktop_notification(&t);
        }
    }
    for c in &collected {
        if notify && c.data.is_some() {
            desktop_notification(&format!("A message from {}", them.name));
        }
        match (&c.data, &c.saved) {
            (Some(data), _) if c.header.offer.what == What::Reaction => {
                if let Some(r) = crate::reaction::Reaction::parse(data) {
                    println!(
                        "{} {} ({})",
                        them.name,
                        transfer::clean(&r.describe()),
                        ago(c.header.at)
                    );
                }
            }
            // The command line keeps no history: nothing to delete.
            (Some(_), _) if c.header.offer.what == What::Delete => {}
            (Some(data), _) if c.header.offer.what == What::Rotate => {
                if !data.is_empty() {
                    eprintln!("{}.", transfer::clean(&String::from_utf8_lossy(data)));
                }
            }
            (Some(data), _) if c.header.offer.what == What::Timer => {
                if let Some(s) = crate::timer::Setting::parse(data) {
                    let who = if &them.key == me.public() {
                        "You (on another device)"
                    } else {
                        &them.name
                    };
                    eprintln!(
                        "{} ({}).",
                        crate::timer::notice(who, s.secs),
                        ago(c.header.at)
                    );
                }
            }
            (Some(data), _) => println!(
                "{} ({}{}): {}",
                them.name,
                ago(c.header.at),
                how_it_came(c),
                transfer::clean(&String::from_utf8_lossy(data))
            ),
            (_, Some(Target::File(p) | Target::Folder(p))) => eprintln!(
                "Saved {} from {}, checksum verified{}.",
                p.display(),
                them.name,
                how_it_came(c)
            ),
            _ => {}
        }
    }
    if collected.iter().any(|c| !c.sender_verified) {
        eprintln!(
            "(\"Sender unverified\": it didn't come through your prekeys, so whoever has your \
             identity key could have made it. Expected only right after pairing or linking, or \
             after a week offline.)"
        );
    }
    let lost = mailbox::missing(&store()?, &them.key);
    if lost > 0 {
        eprintln!(
            "From {}: {}.",
            them.name,
            crate::chat_ui::missing_text(lost)
        );
    }
    if messages_only && left > 0 {
        eprintln!(
            "{} also left you {left} file(s): `cloak receive --from {}`.",
            them.name, them.name
        );
    }
    Ok(collected.len() + changes.len())
}

/// Shows (and saves the files of) what's new in your groups, or one.
async fn collect_groups(
    link: &Link,
    me: &Identity,
    only: Option<&str>,
    output: Option<&std::path::Path>,
    yes: bool,
    notify: bool,
) -> Result<usize, String> {
    let posts = crate::group::collect(link, &store()?, me, only, false).await?;
    for p in &posts {
        let when = ago(p.header.at);
        // Names others chose: nothing in them may reach the terminal.
        let (from, group) = (transfer::clean(&p.from), transfer::clean(&p.group));
        if p.header.offer.what == What::Reaction {
            if let Some(r) = crate::reaction::Reaction::parse(&p.content) {
                let r = transfer::clean(&r.describe());
                println!("{from} {r} in @{group} ({when})");
            }
            continue;
        }
        if p.header.offer.what == What::Timer {
            if let Some(s) = crate::timer::Setting::parse(&p.content) {
                let notice = crate::timer::notice(&from, s.secs);
                eprintln!("In @{group}: {notice} ({when}).");
            }
            continue;
        }
        if p.header.offer.what == What::Delete {
            continue;
        }
        if p.header.offer.what == What::Message {
            println!(
                "{from} in @{group} ({when}): {}",
                transfer::clean(&String::from_utf8_lossy(&p.content))
            );
            if notify {
                desktop_notification(&format!("A group message from {from}"));
            }
            continue;
        }
        if notify {
            desktop_notification(&format!("{from} sent a file to a group"));
        }
        let what = describe(&p.header.offer);
        let save = yes
            || (io::stdin().is_terminal()
                && confirm(&format!("{from} sent {what} to @{group} {when}. Save it?"))?);
        if !save {
            eprintln!(
                "{from} sent {what} to @{group} {when}: not saved (--yes saves group files as they come)."
            );
            continue;
        }
        let path = match Target::for_offer(&p.header.offer, output)? {
            Target::File(path) => path,
            Target::Stdout => {
                io::stdout()
                    .write_all(&p.content)
                    .map_err(|e| e.to_string())?;
                continue;
            }
            Target::Folder(_) => continue,
        };
        std::fs::write(&path, &p.content).map_err(|e| format!("{}: {e}", path.display()))?;
        crate::transfer::mark_received(&path);
        eprintln!("Saved {} from {from} in @{group}.", path.display());
    }
    let dir = store()?;
    let groups = crate::group::Groups::load(&dir)?;
    for g in &groups.list {
        if only.is_some_and(|n| groups.get(n).map(|x| &x.id) != Some(&g.id)) {
            continue;
        }
        let lost = crate::group::missing(&dir, &g.id);
        if lost > 0 {
            eprintln!("In @{}: {}.", g.name, crate::chat_ui::missing_text(lost));
        }
    }
    Ok(posts.len())
}

fn group_named(name: &str) -> Result<crate::group::Group, String> {
    crate::group::Groups::load(&store()?)?
        .get(name)
        .cloned()
        .ok_or_else(|| format!("no group called {name} (see `cloak group`)"))
}

/// `cloak group ...`.
async fn group_command(action: Option<GroupAction>) -> Result<(), String> {
    use crate::group;
    let dir = store()?;
    let me = me()?;
    let keys = |names: &[String]| -> Result<Vec<Contact>, String> {
        names.iter().map(|n| contact(n)).collect()
    };
    match action {
        None => {
            let groups = group::Groups::load(&dir)?;
            if groups.list.is_empty() {
                eprintln!("No groups yet: `cloak group new NAME CONTACT...`.");
            }
            for g in &groups.list {
                println!("@{}  ({} members)", g.name, g.members().len());
            }
            Ok(())
        }
        Some(GroupAction::Show { group: name }) => {
            let g = group_named(&name)?;
            let contacts = Contacts::load(&dir).map_err(|e| e.to_string())?;
            println!("@{}", g.name);
            for m in g.members() {
                let tick = if group::verified(m, &contacts, &me) {
                    ""
                } else {
                    "   (not paired with you: compare safety numbers to be sure)"
                };
                println!("  {}{tick}", group::describe(m, &contacts, &me));
            }
            Ok(())
        }
        Some(GroupAction::New {
            name,
            members,
            link: args,
        }) => {
            let members = keys(&members)?;
            let link = args.link().await?;
            let g = group::create(&link, &dir, &me, &name, &members).await?;
            eprintln!(
                "Started @{} with {}. They see it at their next `cloak receive` (or as it happens, \
                 with --watch). Now: `cloak chat @{}`.",
                g.name,
                members
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                g.name
            );
            Ok(())
        }
        Some(GroupAction::Add {
            group: name,
            members,
            link: args,
        }) => {
            let add = keys(&members)?;
            let link = args.link().await?;
            let g = group::change(&link, &dir, &me, &name, &add, &[]).await?;
            eprintln!("Added to @{}: now {} members.", g.name, g.members().len());
            Ok(())
        }
        Some(GroupAction::Remove {
            group: name,
            members,
            link: args,
        }) => {
            let g = group_named(&name)?;
            let contacts = Contacts::load(&dir).map_err(|e| e.to_string())?;
            let mut remove = Vec::new();
            for n in &members {
                let n = n.trim_start_matches('@');
                let m = g
                    .members()
                    .iter()
                    .find(|m| {
                        &m.key != me.public()
                            && (group::describe(m, &contacts, &me).eq_ignore_ascii_case(n)
                                || m.name.eq_ignore_ascii_case(n))
                    })
                    .ok_or_else(|| format!("no member {n} in @{}", g.name))?;
                remove.push(m.key);
            }
            let link = args.link().await?;
            let g = group::change(&link, &dir, &me, &name, &[], &remove).await?;
            eprintln!(
                "Removed from @{}: the group has new keys, so they can't read what comes next.",
                g.name
            );
            Ok(())
        }
        Some(GroupAction::Timer {
            group: name,
            time,
            link: args,
        }) => group_timer(name.trim_start_matches('@'), time.as_deref(), &args).await,
        Some(GroupAction::Leave {
            group: name,
            link: args,
        }) => {
            let link = args.link().await?;
            group::leave(&link, &dir, &me, &name).await?;
            eprintln!("You left @{}.", name.trim_start_matches('@'));
            Ok(())
        }
    }
}

/// `cloak chat @group`.
async fn group_chat(name: &str, args: &LinkArgs) -> Result<(), String> {
    let dir = store()?;
    let me = me()?;
    let link = args.link().await?;
    let _ = crate::group::sync(&link, &dir, &me).await;
    let group = group_named(name)?;
    if !(io::stdin().is_terminal() && io::stdout().is_terminal()) {
        return Err("a group chat needs a terminal: `cloak msg @group TEXT` sends one".into());
    }
    let contacts = Contacts::load(&dir).map_err(|e| e.to_string())?;
    let names: Vec<String> = group
        .members()
        .iter()
        .map(|m| crate::group::describe(m, &contacts, &me))
        .collect();
    let note = format!(
        "{} members · offline members get it later (kept up to 7 days){}",
        names.len(),
        timer_note(crate::timer::for_group(&dir, &group.id))
    );
    crate::chat_ui::run_group(
        crate::chat_ui::GroupChat {
            link: &link,
            me: &me,
            dir: &dir,
            name: group.name.clone(),
            name_w: names.iter().map(|n| n.chars().count()).max().unwrap_or(3),
        },
        &note,
    )
    .await
}

/// `cloak receive --watch`: shows what contacts and groups leave as it
/// arrives.
async fn receive_watch(
    from: Option<String>,
    output: Option<PathBuf>,
    yes: bool,
    notify: bool,
    args: &LinkArgs,
) -> Result<(), String> {
    let me = me()?;
    let dir = store()?;
    let fixed = match &from {
        Some(name) => Some(vec![contact(name)?]),
        None => None,
    };
    let everyone = || -> Result<Vec<Contact>, String> {
        match &fixed {
            Some(list) => Ok(list.clone()),
            None => crate::group::people(&dir, &me),
        }
    };
    let first = everyone()?;
    let groups = crate::group::Groups::load(&dir)?;
    if first.is_empty() && groups.list.is_empty() {
        return Err("no contacts to watch: pair with someone first (`cloak pair`)".into());
    }
    let link = args.link().await?;
    let mut names: Vec<String> = first.iter().map(|c| c.name.clone()).collect();
    if fixed.is_none() {
        names.extend(groups.list.iter().map(|g| format!("@{}", g.name)));
    }
    eprintln!(
        "Watching for messages and files from {} (Ctrl-C to stop)...",
        names.join(", ")
    );
    let mut asked = HashSet::new();
    let mut unreachable = false;
    // By what they watch: `contact:KEY` or `group:ID`.
    let mut watchers: HashMap<String, mailbox::Watcher> = HashMap::new();
    // What to check: everything (None), or what the relay said changed.
    let mut due: Option<HashSet<String>> = None;
    enum Watched<'a> {
        Contact(&'a Contact),
        Group(&'a crate::group::Group),
    }
    loop {
        let mut failed = false;
        let report = |e: String, failed: &mut bool| {
            if !unreachable && !*failed {
                eprintln!("({e}: trying again)");
            }
            *failed = true;
        };
        let people = everyone()?;
        let groups = if fixed.is_none() {
            crate::group::Groups::load(&dir)?.list
        } else {
            Vec::new()
        };
        // In a random order, with pauses: not every mailbox at once.
        let mut all: Vec<(String, Watched)> = people
            .iter()
            .map(|c| {
                (
                    format!("contact:{}", mailbox::hex(&c.key)),
                    Watched::Contact(c),
                )
            })
            .chain(
                groups
                    .iter()
                    // A new epoch (members changed): new mailboxes, a new watcher.
                    .map(|g| {
                        let key = format!("group:{}:{}", g.id, g.epoch_number());
                        (key, Watched::Group(g))
                    }),
            )
            .collect();
        mailbox::shuffle(&mut all);
        let mut paused = true;
        // Opened before collecting: nothing left meanwhile is missed.
        for (key, what) in &all {
            if watchers.get(key).is_some_and(|w| w.is_open()) {
                continue;
            }
            if !std::mem::take(&mut paused) {
                mailbox::gap().await;
            }
            let opened = match what {
                Watched::Contact(them) => mailbox::Watcher::open(&link, &me, them).await,
                Watched::Group(g) => mailbox::Watcher::open_group(&link, g).await,
            };
            match opened {
                Ok(w) => {
                    watchers.insert(key.clone(), w);
                }
                Err(e) => report(e, &mut failed),
            }
            if let Some(due) = due.as_mut() {
                due.insert(key.clone());
            }
        }
        watchers.retain(|k, _| all.iter().any(|(key, _)| key == k));
        for (key, what) in &all {
            if due.as_ref().is_some_and(|d| !d.contains(key)) {
                continue;
            }
            if !std::mem::take(&mut paused) {
                mailbox::gap().await;
            }
            let got = match what {
                Watched::Contact(them) => {
                    let mut how = Collect {
                        output: output.as_deref(),
                        yes,
                        messages_only: false,
                        watching: Some((&mut asked, notify)),
                    };
                    collect(&link, &me, them, &mut how).await
                }
                Watched::Group(g) => {
                    let out = output.as_deref();
                    collect_groups(&link, &me, Some(&g.name), out, yes, notify).await
                }
            };
            if let Err(e) = got {
                report(e, &mut failed);
            }
        }
        unreachable = failed;
        // Until the relay says something arrived for one of them (then
        // that one), or a while passes (then all).
        due = None;
        if failed || watchers.is_empty() {
            let secs = rand::random_range(20..40);
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            continue;
        }
        let open: Vec<_> = watchers
            .iter_mut()
            .map(|(key, w)| {
                Box::pin(async move {
                    (
                        key.clone(),
                        w.changed(2 * mailbox::RECHECK, mailbox::Pace::Background)
                            .await,
                    )
                })
            })
            .collect();
        let woke = tokio::time::timeout(mailbox::recheck(), futures_util::future::select_all(open));
        if let Ok(((key, _), _, _)) = woke.await {
            due = Some(HashSet::from([key]));
        }
    }
}

/// What a desktop notification says about a group change: who, never
/// the group's name (someone else chose it, and it would show on a lock
/// screen). None: nothing to say.
fn change_notification(c: &crate::group::Change) -> Option<String> {
    use crate::group::Change;
    Some(match c {
        Change::Joined(_, by) => format!("{by} added you to a group"),
        Change::Members(_) => "A group's members changed".into(),
        Change::Removed(_) => "You were removed from a group".into(),
        Change::Left(_, who) => format!("{who} left a group"),
        Change::Unverified(who) => format!("A group change said to be from {who} wasn't taken"),
        Change::Quiet | Change::Ignored => return None,
    })
}

/// A desktop notification, if the system has a way (best effort). It
/// names the sender, never the content (no file name or size, no
/// message, no group name); escape and control characters are removed.
fn desktop_notification(text: &str) {
    let mut cmd = notification_command(&cloak_reqwest::safe::line(text));
    std::thread::spawn(move || {
        let _ = cmd.status();
    });
}

/// The program that shows a desktop notification: without the credentials
/// loaded from your settings, like every program cloak starts.
fn notification_command(text: &str) -> std::process::Command {
    let mut cmd;
    #[cfg(target_os = "macos")]
    {
        cmd = std::process::Command::new("osascript");
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 1 of argv) with title \"cloak\"",
            "-e",
            "end run",
            text,
        ]);
    }
    #[cfg(windows)]
    {
        cmd = std::process::Command::new("powershell");
        cmd.env("CLOAK_NOTE", text).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Add-Type -AssemblyName System.Windows.Forms; \
             $n = New-Object System.Windows.Forms.NotifyIcon; \
             $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; \
             $n.ShowBalloonTip(8000, 'cloak', $env:CLOAK_NOTE, 'Info'); Start-Sleep 9; $n.Dispose()",
        ]);
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        cmd = std::process::Command::new("notify-send");
        cmd.args(["--app-name=cloak", "cloak", text]);
    }
    cloak_reqwest::envfile::scrub(&mut cmd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd
}

async fn contact_chat(name: &str, args: &LinkArgs) -> Result<(), String> {
    let (me, them) = (me()?, contact(name)?);
    let link = args.link().await?;
    let note = format!(
        "safety number {} · nothing is stored",
        safety_number(me.public(), &them.key)
    );
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        return chat_screen(&link, &me, &them, note).await;
    }
    // Messages left while you were away, while looking for them online
    // (each on its own connection): the chat goes ahead without the first.
    let mut messages = Collect::messages();
    let (left, met) = tokio::join!(
        collect(&link, &me, &them, &mut messages),
        link.meet_now(&me, &them)
    );
    if let Err(e) = left {
        eprintln!("(couldn't check for messages from {}: {e})", them.name);
    }
    let (mut session, leads) = match met? {
        Some(met) => met,
        None => {
            eprintln!(
                "Waiting for {} to join the chat (Ctrl-C to cancel)...",
                them.name
            );
            link.meet(&me, &them).await?
        }
    };
    agree_on_chat(&mut session, leads, &them).await?;
    talk(session, &them.name, &note).await
}

/// A contact chat on the terminal's chat screen, which comes up as soon
/// as it's known whether they're online: looking for them, and watching
/// their mailbox, at once. What they left is collected on the screen
/// meanwhile (once the watcher is open: nothing left in between is
/// missed), and shows up there.
async fn chat_screen(
    link: &Link,
    me: &Identity,
    them: &Contact,
    note: String,
) -> Result<(), String> {
    let dir = store()?;
    let (met, watcher) = tokio::join!(
        link.meet_now(me, them),
        mailbox::Watcher::open(link, me, them)
    );
    let offline = crate::chat_ui::Offline {
        link,
        me,
        them,
        dir: &dir,
        watcher: watcher.ok(),
    };
    match met? {
        Some((mut session, leads)) => {
            agree_on_chat(&mut session, leads, them).await?;
            crate::chat_ui::run_contact(offline, Some(session), &note).await
        }
        None => {
            let note = format!(
                "safety number {} · messages left while they're away stay in their mailbox up to 7 days{}",
                safety_number(me.public(), &them.key),
                timer_note(crate::timer::for_contact(&dir, &them.key))
            );
            crate::chat_ui::run_contact(offline, None, &note).await
        }
    }
}

/// Agrees on a chat with a contact just met: the side that `leads` offers
/// it, the other takes it (and turns down anything else).
async fn agree_on_chat(
    session: &mut crate::Session,
    leads: bool,
    them: &Contact,
) -> Result<(), String> {
    if leads {
        return crate::offer_chat(session).await;
    }
    let offer = crate::read_offer(session).await?;
    if offer.what != What::Chat {
        let _ = crate::decline(session).await;
        return Err(format!(
            "{} is sending you something: run `cloak receive --from {}`",
            them.name, them.name
        ));
    }
    crate::accept_chat(session).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A group change's notification names who, never the group (its
    /// name was chosen by someone else and would show on a lock screen).
    #[test]
    fn notifications_name_the_sender_only() {
        use crate::group::Change;
        let g = "taxes-2026-secret".to_string();
        for c in [
            Change::Joined(g.clone(), "sam".into()),
            Change::Members(g.clone()),
            Change::Removed(g.clone()),
            Change::Left(g.clone(), "sam".into()),
            Change::Unverified("sam".into()),
        ] {
            let t = change_notification(&c).unwrap();
            assert!(!t.contains("taxes"), "{t}");
        }
        assert!(change_notification(&Change::Quiet).is_none());
    }

    /// The notification program doesn't get the credentials loaded from
    /// the settings folder.
    #[test]
    fn notifications_go_without_credentials() {
        let cmd = notification_command("hi");
        let removed: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for key in cloak_reqwest::envfile::loaded() {
            assert!(removed.contains(&key), "{key} reaches it");
        }
    }
}
