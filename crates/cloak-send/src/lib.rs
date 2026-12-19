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
        let deadline = tokio::time::Instant::now() + relay::WAIT;
        let late = || format!("{} didn't come within 10 minutes", them.name);
        let ws = 'meet: loop {
            if tokio::time::Instant::now() > deadline {
                return Err(late());
            }
            // The channel changes at midnight (UTC): near it, theirs may
            // be the other day's.
            let t = mailbox::now();
            let channels = contacts::channels_at(me, &them.key, t);
            for channel in &channels {
                match net::connect_named(&self.relay, &self.route, channel, Role::Receive).await {
                    Ok(mut ws) => {
                        session::wait_paired(&mut ws, Duration::from_secs(30))
                            .await
                            .map_err(|e| e.to_string())?;
                        break 'meet ws;
                    }
                    Err(ConnectError::NotFound) | Err(ConnectError::Taken) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            match net::connect_named(&self.relay, &self.route, &channels[0], Role::Send).await {
                Ok(mut ws) => {
                    // Until midnight at most, then on the new day's.
                    let midnight = (contacts::epoch(t) + 1) * contacts::EPOCH;
                    let today = Duration::from_secs(midnight.saturating_sub(t).max(1));
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    match session::wait_paired(&mut ws, left.min(today)).await {
                        Ok(()) => break ws,
                        Err(session::Error::Timeout) if today < left => continue,
                        Err(session::Error::Timeout) => return Err(late()),
                        Err(e) => return Err(e.to_string()),
                    }
                }
                // They opened it meanwhile (or a meeting is still ending).
                Err(ConnectError::Taken) => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        let leads = me.public() < &them.key;
        let session = Session::establish_known(ws, me, &them.key, leads)
            .await
            .map_err(|e| e.to_string())?;
        Ok((session, leads))
    }

    /// Waits for something from a contact: what they left in your mailbox
    /// (checked first, then every few seconds), or a live transfer if they
    /// send while you wait. `choose` and `progress` are as for
    /// [`mailbox::collect`]; `dir` is the contacts folder.
    pub async fn wait_for(
        &self,
        me: &contacts::Identity,
        them: &contacts::Contact,
        dir: &std::path::Path,
        choose: &mut (dyn FnMut(&mailbox::Header) -> Result<mailbox::Choice, String> + Send),
        progress: transfer::Progress<'_>,
    ) -> Result<Incoming, String> {
        // Opened first: nothing left meanwhile is missed.
        let mut watcher = mailbox::Watcher::open(self, me, them).await.ok();
        let got = mailbox::collect(self, me, them, dir, choose, progress).await?;
        if !got.is_empty() {
            return Ok(Incoming::Left(got));
        }
        let meet = self.meet(me, them);
        tokio::pin!(meet);
        loop {
            tokio::select! {
                met = &mut meet => {
                    let (mut session, _) = met?;
                    let offer = read_offer(&mut session).await?;
                    return Ok(Incoming::Live(Box::new(session), offer));
                }
                // Left in the mailbox (they found nobody waiting).
                open = mailbox::changed(&mut watcher, mailbox::recheck(), mailbox::Pace::Background) => {
                    if !open {
                        watcher = mailbox::Watcher::open(self, me, them).await.ok();
                    }
                    let got = mailbox::collect(self, me, them, dir, choose, progress).await?;
                    if !got.is_empty() {
                        return Ok(Incoming::Left(got));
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
        let mut found = None;
        for channel in contacts::channels_at(me, &them.key, mailbox::now()) {
            match net::connect_named(&self.relay, &self.route, &channel, Role::Receive).await {
                Ok(ws) => {
                    found = Some(ws);
                    break;
                }
                Err(ConnectError::NotFound) | Err(ConnectError::Taken) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        let Some(mut ws) = found else {
            return Ok(None);
        };
        session::wait_paired(&mut ws, Duration::from_secs(30))
            .await
            .map_err(|e| e.to_string())?;
        let leads = me.public() < &them.key;
        let session = Session::establish_known(ws, me, &them.key, leads)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some((session, leads)))
    }
}

/// What [`Link::wait_for`] got.
pub enum Incoming {
    /// Items from the mailbox.
    Left(Vec<mailbox::Collected>),
    /// A live transfer: the session and its offer (not yet accepted).
    Live(Box<Session>, Offer),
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
