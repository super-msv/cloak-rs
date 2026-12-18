//! End-to-end encrypted file transfer and chat between two people, with a
//! short code like `7-otter-tulip`, through a relay that only ever sees
//! ciphertext, and through cloak's VPN tunnels when there are any.
//!
//! ```no_run
//! # async fn demo() -> Result<(), String> {
//! use cloak_send::{Link, transfer};
//!
//! // Sender.
//! let link = Link::default_relay()?;
//! let (code, waiting) = link.open().await?;
//! println!("tell the other side: {code}");
//! let mut session = waiting.establish().await?;
//! let source = transfer::Source::from_arg("report.pdf").map_err(|e| e.to_string())?;
//! transfer::send(&mut session, &source, &mut |_, _| {}).await?;
//!
//! // Receiver, elsewhere.
//! let code = cloak_send::Code::parse("7-otter-tulip")?;
//! let (mut session, offer) = link.join(&code).await?;
//! let target = transfer::Target::for_offer(&offer, None)?;
//! transfer::receive(&mut session, &offer, &target, &mut |_, _| {}).await?;
//! # Ok(()) }
//! ```
//!
//! How it's built (all standard parts): SPAKE2 turns the code into a
//! key, a Noise `NNpsk0` handshake on that key encrypts the session, and
//! an ML-KEM-768 exchange inside it adds post-quantum keys; see
//! [`session`]. The relay protocol is in [`relay`].

pub mod backup;
pub mod chat;
pub mod code;
pub mod contacts;
pub mod group;
pub mod mailbox;
pub mod net;
pub mod pad;
mod pq;
pub mod prekey;
pub mod reaction;
pub mod relay;
pub mod seal;
pub mod session;
pub mod share;
pub mod timer;
pub mod transfer;

#[cfg(feature = "cli")]
mod chat_ui;
#[cfg(feature = "cli")]
mod cli;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod logo;
#[cfg(feature = "cli")]
pub use cli::main_from;

use std::time::Duration;

pub use code::Code;
pub use net::{RelayUrl, Route};
pub use session::Session;
pub use transfer::{Offer, What};

use net::{ConnectError, Ws};
use relay::Role;
use session::Kind;

/// A relay, and how to reach it.
#[derive(Clone)]
pub struct Link {
    pub relay: RelayUrl,
    pub route: Route,
}

/// An open channel, waiting for the other side to join.
pub struct Waiting {
    ws: Ws,
    code: Code,
}

impl Link {
    pub fn new(relay: RelayUrl, route: Route) -> Link {
        Link { relay, route }
    }

    /// The hosted relay, reached directly.
    pub fn default_relay() -> Result<Link, String> {
        Ok(Link::new(
            RelayUrl::parse(net::DEFAULT_RELAY)?,
            Route::Direct,
        ))
    }

    /// Opens a channel with a fresh code. Short channel numbers first;
    /// longer ones if those are busy.
    pub async fn open(&self) -> Result<(Code, Waiting), String> {
        use rand::Rng;
        for attempt in 0..12 {
            let max = if attempt < 6 { 999 } else { 99_999 };
            let channel = rand::rng().random_range(1..=max);
            match net::connect(&self.relay, &self.route, channel, Role::Send).await {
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
    pub async fn join(&self, code: &Code) -> Result<(Session, Offer), String> {
        let mut ws = net::connect(&self.relay, &self.route, code.channel, Role::Receive)
            .await
            .map_err(|e| e.to_string())?;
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
            for &channel in &channels {
                match net::connect(&self.relay, &self.route, channel, Role::Receive).await {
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
            match net::connect(&self.relay, &self.route, channels[0], Role::Send).await {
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
                open = mailbox::changed(&mut watcher, mailbox::recheck()) => {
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
            match net::connect(&self.relay, &self.route, channel, Role::Receive).await {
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
    pub fn code(&self) -> &Code {
        &self.code
    }

    /// Waits (up to [`relay::WAIT`]) for the other side, then sets up the
    /// encrypted session. A wrong code fails here.
    pub async fn establish(mut self) -> Result<Session, String> {
        session::wait_paired(&mut self.ws, relay::WAIT)
            .await
            .map_err(|e| match e {
                session::Error::Timeout => "nobody joined within 10 minutes".to_string(),
                e => e.to_string(),
            })?;
        Session::establish(self.ws, &self.code, true)
            .await
            .map_err(|e| e.to_string())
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
