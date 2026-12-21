#![doc = include_str!("../README.md")]
//!
//! # Common tasks
//!
//! ## Reaching the relay through the VPN
//!
//! A [`Link`] is a relay and a [`Route`] to it. [`Route::Vpn`] takes a
//! `cloak_reqwest` connector, so the relay sees a VPN server's address (or
//! a Tor exit's, if the connector is built with Tor) rather than yours.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::Proton;
//! use cloak_send::{Link, RelayUrl, Route, net::DEFAULT_RELAY};
//!
//! let connector = Client::builder()
//!     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
//!     .build_connector()
//!     .await?;
//! let link = Link::new(RelayUrl::parse(DEFAULT_RELAY)?, Route::Vpn(Arc::new(connector)));
//! # Ok(()) }
//! ```
//!
//! ## Contacts and mailboxes
//!
//! An [`Identity`](contacts::Identity) is your long-term key. Two people
//! pair once over a code session ([`pair`]); after that each can leave
//! items in the other's mailbox ([`mailbox::leave`]) and collect what was
//! left for them ([`mailbox::collect`]), each side online or not.
//!
//! ```no_run
//! # async fn run(link: cloak_send::Link) -> Result<(), String> {
//! use std::path::Path;
//! use cloak_send::contacts::{Contacts, Identity};
//! use cloak_send::mailbox::{self, Choice, Content};
//!
//! let dir = Path::new("/home/me/.config/cloak/send");
//! let me = Identity::load_or_create(dir).map_err(|e| e.to_string())?;
//! let contacts = Contacts::load(dir).map_err(|e| e.to_string())?;
//! let sam = contacts.get("sam").ok_or("no contact called sam")?;
//!
//! mailbox::leave(&link, &me, sam, Content::Message("plans are in"), &mut |_, _| {}).await?;
//!
//! let items = mailbox::collect(&link, &me, sam, dir, &mut |_| Ok(Choice::Memory(1 << 20)), &mut |_, _| {})
//!     .await?;
//! for item in items {
//!     println!("{:?}: {} bytes", item.header.offer.what, item.data.map_or(0, |d| d.len()));
//! }
//! # Ok(()) }
//! ```
//!
//! ## Choosing the route as the `cloak` command does
//!
//! [`net::plan`] is the rule the command line, the desktop app and the
//! Python package follow: through the VPN when one is set up, over Tor
//! when none is, directly only when asked, and not at all when the
//! settings exist but can't be decrypted. Errors end with
//! [`net::DIRECT_HINT`], which says how to opt in to a direct connection.
//!
//! ```no_run
//! # async fn run(builder: Result<cloak_reqwest::ClientBuilder, String>) -> Result<(), String> {
//! use std::sync::Arc;
//! use cloak_send::{Link, RelayUrl, Route, net::{self, DEFAULT_RELAY, Plan}};
//!
//! let locked = cloak_reqwest::envfile::locked();
//! let route = match net::plan(false, builder, locked)? {
//!     Plan::Configured(b) => Route::Vpn(Arc::new(b.build_connector().await.map_err(|e| e.to_string())?)),
//!     Plan::Tor => Route::tor().await?,
//!     Plan::Direct => Route::Direct,
//! };
//! let link = Link::new(RelayUrl::parse(DEFAULT_RELAY)?, route);
//! # Ok(()) }
//! ```
//!
//! ## Forward secrecy, and who sent it
//!
//! [`mailbox::leave_checked`] says whether an item could only be opened
//! with the recipient's prekeys ([`mailbox::Delivery`]), and with
//! `require_fs` leaves nothing if not. On the other side, each
//! [`mailbox::Collected`] says whether it was `forward_secret`, and
//! whether the sender is verified (`sender_verified`: false when whoever
//! holds your identity key could have made it).
//!
//! ```no_run
//! # async fn run(link: cloak_send::Link, me: cloak_send::contacts::Identity, sam: cloak_send::contacts::Contact) -> Result<(), String> {
//! use cloak_send::mailbox::{self, Choice, Content};
//!
//! let sent = mailbox::leave_checked(&link, &me, &sam, Content::Message("hi"), None, false, &mut |_, _| {})
//!     .await?;
//! if let Some(warning) = sent.warning(&sam.name) {
//!     eprintln!("{warning}");
//! }
//!
//! let dir = std::path::Path::new("/home/me/.config/cloak/send");
//! for item in mailbox::collect(&link, &me, &sam, dir, &mut |_| Ok(Choice::Memory(1 << 20)), &mut |_, _| {}).await? {
//!     if !item.sender_verified {
//!         eprintln!("sender unverified");
//!     }
//! }
//! # Ok(()) }
//! ```
//!
//! ## Hiding sizes and timing
//!
//! Every frame is padded to one of eight sizes
//! ([`pad::is_wire_bucket`]), always. On top of that, a file's total can
//! be padded to a Padmé size ([`Session::pad_total`], `cloak send --pad`),
//! and a live chat can send cover traffic: dummy frames at random moments,
//! with real lines waiting for the next one ([`chat::run_with`],
//! [`cover`]), so the relay can't tell when anyone types. Both need the
//! other side on 0.8 or later ([`Session::peer_version`]); with an older
//! one they're left out, and the chat says so.
//!
//! ```no_run
//! # async fn run(link: cloak_send::Link) -> Result<(), String> {
//! use std::time::Duration;
//! use cloak_send::chat::{self, Event};
//!
//! let (code, waiting) = link.open().await?;
//! println!("cloak chat {code}");
//! let mut session = waiting.establish().await?;
//! cloak_send::offer_chat(&mut session).await?;
//! let (lines, typed) = tokio::sync::mpsc::channel(16);
//! lines.send("hello".to_string()).await.ok();
//! // A dummy frame every 2 seconds on average: about 150 bytes a second
//! // each way, with framing.
//! chat::run_with(session, typed, Some(Duration::from_secs(2)), |e| {
//!     if let Event::Message(m) = e {
//!         println!("> {m}");
//!     }
//! })
//! .await
//! # }
//! ```
//!
//! ## Sealing a file
//!
//! [`seal`] writes standard [age](https://age-encryption.org/) files, for
//! a contact's key or a passphrase, to send any way you like.
//!
//! ```no_run
//! # fn run() -> Result<(), String> {
//! let mut input = std::fs::File::open("taxes.pdf").map_err(|e| e.to_string())?;
//! let mut output = std::fs::File::create("taxes.pdf.age").map_err(|e| e.to_string())?;
//! cloak_send::seal::seal_with_passphrase("correct horse battery staple", &mut input, &mut output)?;
//! # Ok(()) }
//! ```
//!
//! ## Running a relay
//!
//! [`relay::serve`] is the whole relay; put a TLS proxy in front of it for
//! `wss://`.
//!
//! ```no_run
//! # async fn run() -> std::io::Result<()> {
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:4000").await?;
//! cloak_send::relay::serve(listener).await
//! # }
//! ```
//!
//! # Errors
//!
//! Most functions return `Result<_, String>`: the message is meant for
//! people, and says what went wrong and, where it can, what to do.
//! [`session::Error`] is the exception, for the encrypted channel itself.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod backup;
pub mod chat;
pub mod code;
pub mod contacts;
pub mod cover;
pub mod group;
pub mod guard;
pub mod mailbox;
pub mod net;
pub mod pad;
mod pq;
pub mod prekey;
pub mod reaction;
pub mod relay;
pub mod rotate;
pub mod seal;
pub mod session;
pub mod share;
#[doc(hidden)]
pub mod sim;
pub mod strip;
pub mod timer;
pub mod transfer;
pub mod unsend;

#[cfg(feature = "cli")]
mod chat_ui;
#[cfg(feature = "cli")]
mod cli;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub use cli::command_names;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod logo;
#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub use cli::{main_from, messaging_path};

use std::time::Duration;

pub use code::Code;
pub use net::{RelayUrl, Route};
pub use session::Session;
pub use transfer::{Offer, What};

use futures_util::{SinkExt, StreamExt};
use net::{ConnectError, Ws};
use relay::Role;
use session::Kind;
use tokio_tungstenite::tungstenite::Message;

/// How long joining a code's channel keeps trying while someone else is
/// on it (they may have the wrong code, and be dropped).
const JOIN_RETRY: Duration = Duration::from_secs(30);

/// A relay, and how to reach it.
#[derive(Clone)]
pub struct Link {
    /// Where the relay is.
    pub relay: RelayUrl,
    /// How to reach it: through the VPN, over Tor, or directly.
    pub route: Route,
}

/// An open channel, waiting for the other side to join.
pub struct Waiting {
    ws: Ws,
    code: Code,
}

impl Link {
    /// A relay reached by `route`.
    pub fn new(relay: RelayUrl, route: Route) -> Link {
        Link { relay, route }
    }

    /// The hosted relay, reached directly: it sees your address (never
    /// your content). See [`Route`] for the other ways.
    pub fn default_relay_direct() -> Result<Link, String> {
        Ok(Link::new(
            RelayUrl::parse(net::DEFAULT_RELAY)?,
            Route::Direct,
        ))
    }

    /// Opens a channel with a fresh code. Short channel numbers first;
    /// longer ones if those are busy.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(link: cloak_send::Link) -> Result<(), String> {
    /// let (code, waiting) = link.open().await?;
    /// println!("tell the other side: {code}");
    /// let session = waiting.establish().await?; // once they've joined
    /// # Ok(()) }
    /// ```
    pub async fn open(&self) -> Result<(Code, Waiting), String> {
        for attempt in 0..12 {
            let max = if attempt < 6 { 999 } else { 99_999 };
            let channel = sim::random_range(1..=max);
            match net::open_code(&self.relay, &self.route, channel).await {
                Ok(ws) => {
                    let code = Code::random(channel);
                    return Ok((code.clone(), Waiting { ws, code }));
                }
                Err(ConnectError::Taken) => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("the relay is too busy: try again in a moment".into())
    }

    /// Joins the channel of `code`, sets up the encrypted session, and
    /// reads what the other side offers (a transfer or a chat).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(link: cloak_send::Link) -> Result<(), String> {
    /// use cloak_send::Code;
    ///
    /// let (session, offer) = link.join(&Code::parse("7-otter-tulip")?).await?;
    /// println!("they offer {:?} {}", offer.what, offer.name);
    /// # Ok(()) }
    /// ```
    pub async fn join(&self, code: &Code) -> Result<(Session, Offer), String> {
        // Someone else on the channel (a mistyped code, or a stranger
        // trying codes) may be dropped soon: the channel then takes the
        // next receiver.
        let deadline = tokio::time::Instant::now() + JOIN_RETRY;
        let mut ws = loop {
            match net::connect(&self.relay, &self.route, code.channel, Role::Receive).await {
                Ok(ws) => break ws,
                Err(ConnectError::Taken) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        session::wait_paired(&mut ws, Duration::from_secs(30))
            .await
            .map_err(|e| e.to_string())?;
        let mut session = Session::establish(ws, code, false)
            .await
            .map_err(|e| e.to_string())?;
        let offer = read_offer(&mut session).await?;
        Ok((session, offer))
    }

    /// Meets a contact on your private channel (no code), waiting up to
    /// [`relay::WAIT`] for them. Either side may come first. Returns the
    /// session, and whether this side leads (the lower key: it makes the
    /// offer when both sides run the same command, like a chat).
    pub async fn meet(
        &self,
        me: &contacts::Identity,
        them: &contacts::Contact,
    ) -> Result<(Session, bool), String> {
        self.meet_saying(me, them, None).await
    }

    /// [`meet`](Link::meet), saying in `alone` whether it's waiting on the
    /// channel with nobody there (they weren't waiting when it looked).
    async fn meet_saying(
        &self,
        me: &contacts::Identity,
        them: &contacts::Contact,
        alone: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(Session, bool), String> {
        let deadline = tokio::time::Instant::now() + relay::WAIT;
        // Their channel's tunnels (two around midnight) come up at once.
        let channels = contacts::channels_at(me, &them.key, mailbox::now());
        net::prepare_channels(&self.relay, &self.route, &channels).await;
        let late = || format!("{} didn't come within 10 minutes", them.name);
        let leads = me.public() < &them.key;
        // How long to wait before asking again while the channel is taken:
        // longer each time, so a channel nobody answers on isn't hammered.
        let mut pause = TAKEN_PAUSE;
        loop {
            if tokio::time::Instant::now() > deadline {
                return Err(late());
            }
            let ws = match self.meet_once(me, them, deadline, alone).await? {
                Met::Paired(ws) => *ws,
                Met::Taken => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(TAKEN_PAUSE_MAX);
                    continue;
                }
                Met::Again => continue,
                Met::Late => return Err(late()),
            };
            match Session::establish_known_within(ws, me, &them.key, leads, ANSWER).await {
                Ok(session) => return Ok((session, leads)),
                // Paired with a side that never answered: one that left
                // without the relay knowing (its process ended, and its
                // tunnel with it), which the relay keeps waiting. Leaving
                // ends that channel: meet again.
                Err(session::Error::Timeout | session::Error::Gone) => {
                    tracing::debug!("paired, but nobody answered: meeting again");
                    pause = TAKEN_PAUSE;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// One try at meeting: joining the side waiting on one of today's
    /// channels, else waiting on it ourselves.
    async fn meet_once(
        &self,
        me: &contacts::Identity,
        them: &contacts::Contact,
        deadline: tokio::time::Instant,
        alone: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Met, String> {
        use std::sync::atomic::Ordering;
        // The channel changes at midnight (UTC): near it, theirs may be the
        // other day's.
        let t = mailbox::now();
        let channels = contacts::channels_at(me, &them.key, t);
        if let Some(mut ws) = self.waiting_on(&channels).await? {
            tracing::debug!("meeting {}: they're waiting", them.name);
            return match session::wait_paired(&mut ws, Duration::from_secs(30)).await {
                Ok(()) => Ok(Met::Paired(Box::new(ws))),
                Err(_) => Ok(Met::Again),
            };
        }
        match net::connect_named(&self.relay, &self.route, &channels[0], Role::Send).await {
            Ok(mut ws) => {
                tracing::debug!("meeting {}: waiting for them", them.name);
                // Until midnight at most, then on the new day's.
                let midnight = (contacts::epoch(t) + 1) * contacts::EPOCH;
                let today = Duration::from_secs(midnight.saturating_sub(t).max(1));
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if let Some(alone) = alone {
                    alone.store(true, Ordering::SeqCst);
                }
                let paired = session::wait_paired(&mut ws, left.min(today)).await;
                if let Some(alone) = alone {
                    alone.store(false, Ordering::SeqCst);
                }
                match paired {
                    Ok(()) => Ok(Met::Paired(Box::new(ws))),
                    Err(session::Error::Timeout) if today < left => Ok(Met::Again),
                    Err(session::Error::Timeout) => Ok(Met::Late),
                    // The relay ended the channel: wait on a new one.
                    Err(_) => Ok(Met::Again),
                }
            }
            // They opened it meanwhile, or a meeting (or a side that left
            // without the relay knowing) still holds it.
            Err(ConnectError::Taken) => Ok(Met::Taken),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Waits for something from a contact: what they left in your mailbox,
    /// and a live transfer if they're sending (`cloak send --to`) or send
    /// while you wait. `choose` and `progress` are as for
    /// [`mailbox::collect`]; `dir` is the contacts folder; `waiting` is
    /// called when there was nothing, and it starts to wait for them.
    ///
    /// It looks for them on your channel first (while it opens a watcher
    /// on their mailbox): a sender who's waiting there goes first, before
    /// the mailbox is collected, so the transfer starts at once; then
    /// [`more`](Incoming::more) says to collect after it. If they aren't
    /// there, their mailbox is collected while it waits for them on the
    /// channel; with something in it, it returns that (an old item doesn't
    /// keep it waiting), else it waits. A sender who comes while the
    /// mailbox is collected stops the collect after the item it's on. With nothing either
    /// way, it waits (up to [`relay::WAIT`]) for whichever comes first:
    /// them online, or something in the mailbox.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(link: cloak_send::Link, me: cloak_send::contacts::Identity, sam: cloak_send::contacts::Contact) -> Result<(), String> {
    /// use cloak_send::mailbox::Choice;
    ///
    /// let dir = std::path::Path::new("/home/me/.config/cloak/send");
    /// let mut choose = |_: &cloak_send::mailbox::Header| Ok(Choice::Memory(1 << 20));
    /// let got = link
    ///     .wait_for(&me, &sam, dir, &mut choose, &mut |_, _| {}, &mut || println!("waiting for sam..."))
    ///     .await?;
    /// println!("{} left in the mailbox", got.left.len());
    /// if let Some((session, offer)) = got.live {
    ///     println!("and live: {} ({:?})", offer.name, offer.what);
    /// #   drop(session);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn wait_for(
        &self,
        me: &contacts::Identity,
        them: &contacts::Contact,
        dir: &std::path::Path,
        choose: &mut (dyn FnMut(&mailbox::Header) -> Result<mailbox::Choice, String> + Send),
        progress: transfer::Progress<'_>,
        waiting: &mut (dyn FnMut() + Send),
    ) -> Result<Incoming, String> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let alone = AtomicBool::new(false);
        let meet = self.meet_saying(me, them, Some(&alone));
        tokio::pin!(meet);
        let stop = mailbox::Stop::new();
        let options = mailbox::Options {
            recent: false,
            stop: Some(stop.clone()),
        };
        let live = |met: Result<(Session, bool), String>| async {
            let (mut session, _) = met?;
            let offer = read_offer(&mut session).await?;
            Ok::<_, String>((Box::new(session), offer))
        };
        // First whether they're waiting to send (the meeting finds them,
        // or starts waiting alone), while the watcher opens: a sender
        // waiting goes first, and the mailbox after (`more`).
        let opening = mailbox::Watcher::open(self, me, them);
        tokio::pin!(opening);
        let mut watcher = None;
        let mut opened = false;
        let looked = tokio::time::sleep(LOOK);
        tokio::pin!(looked);
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        while !opened || !(alone.load(Ordering::SeqCst) || looked.is_elapsed()) {
            tokio::select! {
                met = &mut meet => {
                    return Ok(Incoming { left: Vec::new(), live: Some(live(met).await?), more: true });
                }
                w = &mut opening, if !opened => {
                    watcher = w.ok();
                    opened = true;
                }
                () = &mut looked => {}
                _ = tick.tick() => {}
            }
        }
        // Then the mailbox, while the meeting waits. A collect is never
        // dropped halfway: asked to stop, it ends after the item it's on.
        let (mut watcher, left) = {
            // The watcher is open: nothing left meanwhile is missed.
            let first = async {
                let got =
                    mailbox::collect_with(self, me, them, dir, choose, progress, &options).await;
                (watcher, got)
            };
            tokio::pin!(first);
            tokio::select! {
                met = &mut meet => {
                    stop.stop();
                    let (_, got) = first.await;
                    return match (live(met).await, got) {
                        // The live transfer first: the rest of the mailbox
                        // after it (`more`).
                        (Ok(live), got) => Ok(Incoming { left: got.unwrap_or_default(), live: Some(live), more: true }),
                        (Err(_), Ok(left)) if !left.is_empty() => Ok(Incoming { left, live: None, more: true }),
                        (Err(e), _) => Err(e),
                    };
                }
                (watcher, got) = &mut first => (watcher, got?),
            }
        };
        if !left.is_empty() {
            // A sender who's waiting is met in a moment; one who isn't
            // (it's waiting on the channel alone) isn't waited for.
            let grace = tokio::time::sleep(SENDER_GRACE);
            tokio::pin!(grace);
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    met = &mut meet => {
                        let live = match live(met).await {
                            Ok(live) => Some(live),
                            Err(e) => {
                                tracing::debug!("meeting {}: {e}", them.name);
                                None
                            }
                        };
                        return Ok(Incoming { left, live, more: false });
                    }
                    () = &mut grace => return Ok(Incoming { left, live: None, more: false }),
                    _ = tick.tick() => {
                        if alone.load(Ordering::SeqCst) {
                            return Ok(Incoming { left, live: None, more: false });
                        }
                    }
                }
            }
        }
        waiting();
        let recent = mailbox::Options {
            recent: true,
            stop: None,
        };
        loop {
            tokio::select! {
                met = &mut meet => {
                    return Ok(Incoming { left: Vec::new(), live: Some(live(met).await?), more: false });
                }
                // Left in the mailbox (they found nobody waiting).
                open = mailbox::changed(&mut watcher, mailbox::recheck(), mailbox::Pace::Background) => {
                    if !open {
                        watcher = mailbox::Watcher::open(self, me, them).await.ok();
                    }
                    let left = mailbox::collect_with(self, me, them, dir, choose, progress, &recent).await?;
                    if !left.is_empty() {
                        return Ok(Incoming { left, live: None, more: false });
                    }
                }
            }
        }
    }

    /// Like [`meet`](Link::meet), but only if the contact is waiting right
    /// now (they ran `cloak receive --from` you, say): `None` otherwise.
    pub async fn meet_now(
        &self,
        me: &contacts::Identity,
        them: &contacts::Contact,
    ) -> Result<Option<(Session, bool)>, String> {
        let channels = contacts::channels_at(me, &them.key, mailbox::now());
        net::prepare_channels(&self.relay, &self.route, &channels).await;
        let Some(mut ws) = self.waiting_on(&channels).await? else {
            return Ok(None);
        };
        if session::wait_paired(&mut ws, Duration::from_secs(30))
            .await
            .is_err()
        {
            return Ok(None);
        }
        let leads = me.public() < &them.key;
        match Session::establish_known_within(ws, me, &them.key, leads, ANSWER).await {
            Ok(session) => Ok(Some((session, leads))),
            // Someone who left without the relay knowing: not online.
            Err(session::Error::Timeout | session::Error::Gone) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

impl Link {
    /// Joins whoever is waiting on one of `channels` (one, or around
    /// midnight two: today's and the other day's), asking on all of them
    /// at once, each on its own connection. None: nobody is.
    async fn waiting_on(&self, channels: &[String]) -> Result<Option<Ws>, String> {
        let asked = channels
            .iter()
            .map(|c| net::connect_named(&self.relay, &self.route, c, Role::Receive));
        let mut error = None;
        for answer in futures_util::future::join_all(asked).await {
            match answer {
                Ok(ws) => return Ok(Some(ws)),
                Err(ConnectError::NotFound) | Err(ConnectError::Taken) => {}
                Err(e) => error = error.or(Some(e.to_string())),
            }
        }
        error.map_or(Ok(None), Err)
    }
}

/// How [`Link::meet_once`] went.
enum Met {
    /// Paired with the other side (or with one that left: see
    /// [`ANSWER`]).
    Paired(Box<Ws>),
    /// The channel is taken: ask again in a moment.
    Taken,
    /// Try again now (the day changed, or the relay ended the channel).
    Again,
    /// Waited until the deadline.
    Late,
}

/// How long a contact has to answer once paired. Longer only on a very
/// slow route: a side that's really there answers in a few round trips.
/// One that doesn't left without the relay knowing.
const ANSWER: Duration = Duration::from_secs(20);

/// The first pause before asking again for a taken channel, and the
/// longest.
const TAKEN_PAUSE: Duration = Duration::from_millis(500);
const TAKEN_PAUSE_MAX: Duration = Duration::from_secs(5);

/// How long [`Link::wait_for`] looks for a sender who's waiting before it
/// collects anyway, if the meeting neither finds them nor starts waiting
/// alone (a channel that's taken, say).
const LOOK: Duration = Duration::from_secs(15);

/// How long [`Link::wait_for`], having found something in the mailbox,
/// gives the meeting it started at the same time to find a sender who's
/// waiting: they're found in a few round trips, and one who isn't there
/// is known sooner (the meeting waits alone).
const SENDER_GRACE: Duration = Duration::from_secs(30);

/// What [`Link::wait_for`] got: items from the mailbox, a live transfer,
/// or both.
pub struct Incoming {
    /// Items from the mailbox.
    pub left: Vec<mailbox::Collected>,
    /// A live transfer: the session and its offer (not yet accepted).
    pub live: Option<(Box<Session>, Offer)>,
    /// The mailbox wasn't looked through to the end (the live transfer
    /// came first, and a sender shouldn't wait for it): collect again
    /// after it ([`mailbox::collect`]).
    pub more: bool,
}

/// Reads the other side's offer.
pub async fn read_offer(session: &mut Session) -> Result<Offer, String> {
    match session.recv().await.map_err(|e| e.to_string())? {
        (Kind::Offer, json) => serde_json::from_slice::<Offer>(&json)
            .map_err(|e| format!("a bad offer from the other side: {e}")),
        (k, _) => Err(format!("unexpected {k:?} from the other side")),
    }
}

/// Pairing, on a code session: offers it (the side that opened the
/// channel) or takes it (the side that joined and read the offer), and
/// swaps long-term keys. Returns the other side's key. Over a code
/// session, the key is whoever typed the code's.
pub async fn pair(
    session: &mut Session,
    me: &contacts::Identity,
    opener: bool,
) -> Result<contacts::PublicKey, String> {
    let fail = |e: session::Error| e.to_string();
    if opener {
        let offer = Offer {
            what: What::Pair,
            name: String::new(),
            size: None,
            resume: false,
            reply_to: None,
        };
        session
            .send(Kind::Offer, &serde_json::to_vec(&offer).expect("json"))
            .await
            .map_err(fail)?;
    }
    session
        .send(Kind::Identity, me.public())
        .await
        .map_err(fail)?;
    match session.recv().await.map_err(fail)? {
        (Kind::Identity, key) => key
            .try_into()
            .map_err(|_| "a bad key from the other side".to_string()),
        (Kind::Decline, _) => Err("the other side declined".into()),
        (k, _) => Err(format!("unexpected {k:?} from the other side")),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DeviceBundle {
    secret: String,
    contacts: Vec<contacts::Contact>,
}

/// Linking a device, on a code session (the side that opened it): sends
/// this identity and its contacts to the new device. Mark yours linked
/// afterwards (see [`contacts`]).
pub async fn give_device(
    session: &mut Session,
    me: &contacts::Identity,
    list: &[contacts::Contact],
) -> Result<(), String> {
    let fail = |e: session::Error| e.to_string();
    offer_kind(session, What::Device, String::new()).await?;
    let bundle = DeviceBundle {
        secret: me.secret().iter().map(|b| format!("{b:02x}")).collect(),
        contacts: list.to_vec(),
    };
    let json = serde_json::to_vec(&bundle).expect("json");
    if json.len() > session::FRAME_MAX {
        return Err("too many contacts to send in one go".into());
    }
    session.send(Kind::Data, &json).await.map_err(fail)?;
    match session.recv().await.map_err(fail)? {
        (Kind::Done, _) => {}
        (k, _) => return Err(format!("unexpected {k:?} from the other side")),
    }
    // Until the new device has prekeys of its own, senders also give it a
    // slot for the long-term key (see [`prekey`]).
    if let Some(dir) = me.dir()
        && let Err(e) = prekey::linking(dir)
    {
        tracing::warn!("prekeys: {e}");
    }
    Ok(())
}

/// The new device's side of [`give_device`], once its offer is read: the
/// identity (marked linked) and contacts.
pub async fn take_device(
    session: &mut Session,
) -> Result<(contacts::Identity, Vec<contacts::Contact>), String> {
    let fail = |e: session::Error| e.to_string();
    let bad = || "a bad identity from the other side".to_string();
    accept_chat(session).await?;
    let bundle: DeviceBundle = match session.recv().await.map_err(fail)? {
        (Kind::Data, json) => serde_json::from_slice(&json).map_err(|_| bad())?,
        (k, _) => return Err(format!("unexpected {k:?} from the other side")),
    };
    if bundle.secret.len() != 64 || !bundle.secret.is_ascii() {
        return Err(bad());
    }
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = u8::from_str_radix(&bundle.secret[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    session.send(Kind::Done, &[]).await.map_err(fail)?;
    Ok((
        contacts::Identity::from_secret(secret, true),
        bundle.contacts,
    ))
}

impl Waiting {
    /// The code to give the other side.
    pub fn code(&self) -> &Code {
        &self.code
    }

    /// Waits (up to [`relay::WAIT`]) for the other side, then sets up the
    /// encrypted session. Someone joining with the wrong code (a typo, or
    /// a stranger trying codes) is dropped and the next one may try, up to
    /// [`guard::JOINS`] in all; then the code is spent.
    pub async fn establish(mut self) -> Result<Session, String> {
        let deadline = tokio::time::Instant::now() + relay::WAIT;
        let mut tries = 0;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            session::wait_paired(&mut self.ws, left)
                .await
                .map_err(|e| match e {
                    session::Error::Timeout => "nobody joined within 10 minutes".to_string(),
                    e => e.to_string(),
                })?;
            tries += 1;
            let limit = Duration::from_secs(60);
            match Session::key_exchange(&mut self.ws, &self.code, true, limit).await {
                Ok((noise, peer)) => {
                    // From now on either side leaving ends the channel. A
                    // relay from before 0.8 ignores it.
                    let _ = self.ws.send(Message::text(relay::CONFIRMED)).await;
                    return Ok(Session::from_parts(self.ws, noise, peer));
                }
                Err(session::Error::Unpaired) if tries < guard::JOINS => {}
                Err(
                    e @ (session::Error::WrongCode
                    | session::Error::Timeout
                    | session::Error::Protocol(_)),
                ) if tries < guard::JOINS => {
                    // The relay drops that receiver and says so; one from
                    // before 0.8 doesn't, and the code is spent.
                    if !self.next_receiver().await {
                        return Err(e.to_string());
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// Asks the relay for the next receiver: whether it agreed.
    async fn next_receiver(&mut self) -> bool {
        if self.ws.send(Message::text(relay::AGAIN)).await.is_err() {
            return false;
        }
        let answer = async {
            while let Some(Ok(m)) = self.ws.next().await {
                match m {
                    Message::Text(t) if t.as_str() == relay::WAITING => return true,
                    Message::Close(_) => return false,
                    _ => {}
                }
            }
            false
        };
        tokio::time::timeout(Duration::from_secs(10), answer)
            .await
            .unwrap_or(false)
    }
}

/// Offers a chat on an established session (the side that opened the
/// channel), and waits for the other side to take it.
pub async fn offer_chat(session: &mut Session) -> Result<(), String> {
    offer_kind(session, What::Chat, String::new()).await
}

/// Offers a shared port (`name` says which, like `8080`), and waits for the
/// other side to take it; then run [`share::run`].
pub async fn offer_share(session: &mut Session, name: &str) -> Result<(), String> {
    offer_kind(session, What::Share, name.to_string()).await
}

async fn offer_kind(session: &mut Session, what: What, name: String) -> Result<(), String> {
    let offer = Offer {
        what,
        name,
        size: None,
        resume: false,
        reply_to: None,
    };
    session
        .send(Kind::Offer, &serde_json::to_vec(&offer).expect("json"))
        .await
        .map_err(|e| e.to_string())?;
    match session.recv().await.map_err(|e| e.to_string())? {
        (Kind::Accept, _) => Ok(()),
        (Kind::Decline, _) => Err("the other side declined".into()),
        (k, _) => Err(format!("unexpected {k:?} from the other side")),
    }
}

/// Takes a chat offered with [`offer_chat`] (the joining side), or a share
/// offered with [`offer_share`].
pub async fn accept_chat(session: &mut Session) -> Result<(), String> {
    session
        .send(Kind::Accept, &[])
        .await
        .map_err(|e| e.to_string())
}

/// Turns down an offer.
pub async fn decline(session: &mut Session) -> Result<(), String> {
    session
        .send(Kind::Decline, &[])
        .await
        .map_err(|e| e.to_string())
}
