//! "Send to me": an agent leaves a message or a file, end-to-end
//! encrypted with cloak-send, for your other linked devices or a contact
//! its profile allows. Off until you allow it:
//!
//! ```console
//! $ cloak agent profile set coder --send-to me,sam
//! ```
//!
//! What's sent is checked by the [guard] (a credential or a
//! private key is never sent), and once the session has read untrusted
//! content, you're asked first (the host's [`Confirm`](crate::tool::Confirm):
//! an MCP client's elicitation, cloak-code's prompt). Every send is in
//! the [audit log](crate::audit). It reaches the relay the way `cloak send`
//! does: through the VPN, over Tor without one, never directly unless you
//! set that up.

use std::path::Path;

use cloak_send::mailbox::{self, Content};
use cloak_send::transfer::Source;
use cloak_send::{Link, Route as SendRoute};
use serde::Serialize;

use crate::Error;
use crate::audit::Decision;
use crate::egress::{Route, is_private};
use crate::guard::{self, Severity};
use crate::tool::Context;

/// Who to send to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// Your own linked devices.
    Me,
    /// A contact, by name.
    Contact(String),
}

impl Recipient {
    /// `me`, or a contact's name.
    pub fn parse(name: &str) -> Recipient {
        match name.trim() {
            "me" => Recipient::Me,
            n => Recipient::Contact(n.to_string()),
        }
    }

    /// `me`, or the contact's name.
    pub fn name(&self) -> &str {
        match self {
            Recipient::Me => "me",
            Recipient::Contact(n) => n,
        }
    }
}

/// What to send.
#[derive(Clone, Copy, Debug)]
pub enum Payload<'a> {
    /// A text message.
    Text(&'a str),
    /// A file (up to cloak-send's mailbox limit, about 100 MB).
    File(&'a Path),
}

/// What was sent.
#[derive(Clone, Debug, Serialize)]
pub struct Sent {
    /// To whom.
    pub to: String,
    /// Bytes sent.
    pub bytes: u64,
    /// Only their prekeys can open it (forward secret).
    pub forward_secret: bool,
}

/// The route a link takes, in the egress policy's terms.
fn route_of(link: &Link) -> Route {
    match &link.route {
        SendRoute::Direct => Route::Direct,
        SendRoute::Vpn(c) if c.is_tor() => Route::Tor,
        SendRoute::Vpn(_) => Route::Vpn { country: None },
        // cloak-send's simulation route (its `sim` feature): a modelled VPN.
        #[allow(unreachable_patterns)]
        _ => Route::Vpn { country: None },
    }
}

/// Sends `what` to `to`, if the agent's profile allows it, asking you
/// first when the session is tainted.
pub async fn send(ctx: &Context, to: &Recipient, what: Payload<'_>) -> Result<Sent, Error> {
    let egress = ctx.egress();
    let agent = egress.agent().to_string();
    let tool = match what {
        Payload::Text(_) => "send_message",
        Payload::File(_) => "send_file",
    };
    let mut entry = egress.entry(tool, Decision::Allow);
    entry.method = Some("send".into());
    entry.path = Some(format!("to {}", to.name()));
    let refuse = |mut entry: crate::audit::Entry, decision: Decision, why: String| {
        entry.decision = decision;
        entry.reason = Some(why.clone());
        egress.record(&entry);
        Error::Denied(why)
    };

    let allowed = &egress.profile().send_to;
    if allowed.is_empty() {
        return Err(refuse(
            entry,
            Decision::Deny,
            format!(
                "sending is off for the agent `{agent}`: `cloak agent profile set {agent} --send-to me` turns it on (and names who it may send to)"
            ),
        ));
    }
    if !allowed.iter().any(|a| a == to.name()) {
        return Err(refuse(
            entry,
            Decision::Deny,
            format!(
                "the agent `{agent}` may send only to {}: `cloak agent profile set {agent} --send-to {},{}` adds {}",
                allowed.join(", "),
                allowed.join(","),
                to.name(),
                to.name()
            ),
        ));
    }

    // What goes out, checked.
    let (source, bytes) = match what {
        Payload::Text(t) => {
            if t.is_empty() {
                return Err(Error::Invalid("an empty message".into()));
            }
            (None, t.len() as u64)
        }
        Payload::File(p) => {
            let meta = std::fs::metadata(p)
                .map_err(|e| Error::Invalid(format!("{}: {e}", p.display())))?;
            if !meta.is_file() {
                return Err(Error::Invalid(format!("{} isn't a file", p.display())));
            }
            if meta.len() > mailbox::CONTENT_MAX {
                return Err(Error::Invalid(format!(
                    "{} is too big to leave in a mailbox ({} MB at most)",
                    p.display(),
                    mailbox::CONTENT_MAX / 1_000_000
                )));
            }
            // Without its metadata (where a photo was taken, who wrote a
            // document), as `cloak send` sends it.
            let (stripped, _) = Source::File(p.to_path_buf())
                .stripped()
                .map_err(Error::Invalid)?;
            (Some(stripped), meta.len())
        }
    };
    let text_to_check = match what {
        Payload::Text(t) => Some(t.to_string()),
        // Any file, text or not: a key inside an archive or a document
        // is still readable text among the rest.
        Payload::File(p) => std::fs::read(p)
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned()),
    };
    let findings = text_to_check
        .as_deref()
        .map(|t| guard::check_text(t, Some(egress.scrubber())))
        .unwrap_or_default();
    if guard::worst(&findings) == Some(Severity::Block) {
        return Err(refuse(
            entry,
            Decision::Deny,
            format!(
                "not sending: it looks like it carries a secret ({})",
                guard::describe(&findings)
            ),
        ));
    }
    if let Some(t) = egress.session().tainted()
        && !egress.session().trusting()
    {
        let what = match what {
            Payload::Text(t) => format!("this message: \"{}\"", crate::store::truncate(t, 400)),
            Payload::File(p) => format!("the file {}", p.display()),
        };
        let q = format!(
            "The agent `{agent}` read untrusted content ({}) and now wants to send {} to {}. Send it?",
            t.source,
            what,
            to.name()
        );
        if !ctx.confirm(&q).await {
            return Err(refuse(
                entry,
                Decision::Refused,
                "you didn't approve it".into(),
            ));
        }
        entry.decision = Decision::Approved;
    }

    // The relay, the way the profile allows.
    let link = ctx.link().await?;
    let route = route_of(&link);
    entry.host = Some(link.relay.host.clone());
    entry.route = Some(route.name());
    let local = route == Route::Direct && is_private(&link.relay.host);
    if !local && !egress.allows_route(&route) {
        return Err(refuse(
            entry,
            Decision::Deny,
            format!("the route `{route}` to the relay isn't allowed for the agent `{agent}`"),
        ));
    }

    let dir = ctx.dir().join("send");
    let me = cloak_send::contacts::Identity::load_or_create(&dir)
        .map_err(|e| Error::Failed(format!("{}: {e}", dir.display())))?;
    let contact = match to {
        Recipient::Me => {
            if !me.linked() {
                return Err(refuse(
                    entry,
                    Decision::Deny,
                    "your identity is only on this device, so there's no other device of yours to send to: link one first (`cloak devices link`)".into(),
                ));
            }
            cloak_send::contacts::Contact {
                name: "you".into(),
                key: *me.public(),
            }
        }
        Recipient::Contact(n) => cloak_send::contacts::Contacts::load(&dir)
            .map_err(|e| Error::Failed(e.to_string()))?
            .get(n)
            .cloned()
            .ok_or_else(|| Error::Invalid(format!("no contact called {n} (`cloak contacts`)")))?,
    };
    let content = match (&source, what) {
        (Some(s), _) => Content::Source(s),
        (None, Payload::Text(t)) => Content::Message(t),
        (None, Payload::File(_)) => unreachable!("files have a source"),
    };
    let mut progress = |done: u64, total: Option<u64>| {
        ctx.progress(done as f64, total.map(|t| t as f64), None);
    };
    match mailbox::leave_checked(&link, &me, &contact, content, None, false, &mut progress).await {
        Ok(d) => {
            entry.bytes = bytes;
            egress.record(&entry);
            Ok(Sent {
                to: to.name().to_string(),
                bytes,
                forward_secret: d.forward_secret,
            })
        }
        Err(e) => {
            entry.reason = Some(e.clone());
            egress.record(&entry);
            Err(Error::Failed(e))
        }
    }
}
