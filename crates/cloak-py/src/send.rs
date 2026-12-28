//! End-to-end encrypted transfers, chat and contacts (`cloak-send`), for
//! the Python layer in `python/cloak/e2e.py`.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use clap::Parser;
use cloak_send::contacts::{self, Contact, Contacts, Identity};
use cloak_send::mailbox::{self, Choice, Content};
use cloak_send::net::Plan;
use cloak_send::session::{Kind, SessionRx, SessionTx};
use cloak_send::transfer::{self, Source, Target};
use cloak_send::{Code, Incoming, Link, RelayUrl, Route, What};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use tokio::runtime::Runtime;

use crate::{CloakError, ConfigError, Options, Timeout, clean_clap};

/// Largest message a chat carries.
const MESSAGE_MAX: usize = cloak_send::session::FRAME_MAX;

fn runtime() -> PyResult<Arc<Runtime>> {
    static RT: OnceLock<Arc<Runtime>> = OnceLock::new();
    if let Some(rt) = RT.get() {
        return Ok(rt.clone());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| CloakError::new_err(e.to_string()))?;
    Ok(RT.get_or_init(|| Arc::new(rt)).clone())
}

/// Runs `fut` without the GIL, staying responsive to Ctrl-C.
pub(crate) fn wait<T: Send + 'static>(
    py: Python<'_>,
    fut: impl Future<Output = Result<T, String>> + Send + 'static,
) -> PyResult<T> {
    let rt = runtime()?;
    let mut handle = rt.spawn(fut);
    loop {
        let done = py.detach(|| {
            rt.block_on(async {
                tokio::time::timeout(Duration::from_millis(100), &mut handle).await
            })
        });
        match done {
            Ok(Ok(result)) => return result.map_err(CloakError::new_err),
            Ok(Err(e)) => return Err(CloakError::new_err(e.to_string())),
            Err(_) => {
                if let Err(e) = py.check_signals() {
                    handle.abort();
                    return Err(e);
                }
            }
        }
    }
}

/// The relay and the way to it: through the VPN configured in `args`,
/// over Tor when there's none, or directly when `direct` (or
/// `CLOAK_SEND_DIRECT`) asks for it.
fn link(py: Python<'_>, args: Vec<String>, relay: Option<String>, direct: bool) -> PyResult<Link> {
    let relay = relay
        .or_else(|| std::env::var("CLOAK_RELAY").ok().filter(|r| !r.is_empty()))
        .unwrap_or_else(|| cloak_send::net::DEFAULT_RELAY.to_string());
    let relay = RelayUrl::parse(&relay).map_err(ConfigError::new_err)?;
    let direct = direct || env_flag("CLOAK_SEND_DIRECT");
    let options =
        Options::try_parse_from(&args).map_err(|e| ConfigError::new_err(clean_clap(&e)))?;
    let locked = cloak_reqwest::envfile::locked();
    let plan = cloak_send::net::plan(direct, options.vpn.builder(), locked)
        .map_err(ConfigError::new_err)?;
    let route = match plan {
        Plan::Direct => Route::Direct,
        Plan::Configured(builder) => {
            let connector = wait(py, async move {
                builder.build_connector().await.map_err(|e| e.to_string())
            })?;
            Route::Vpn(Arc::new(connector))
        }
        Plan::Tor => wait(py, Route::tor())?,
    };
    Ok(Link::new(relay, route))
}

/// Whether an environment variable is set to something other than
/// nothing, 0, false, no or off.
fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        let v = v.trim().to_ascii_lowercase();
        !matches!(v.as_str(), "" | "0" | "false" | "no" | "off")
    })
}

fn store() -> Result<std::path::PathBuf, String> {
    contacts::default_dir()
        .ok_or_else(|| "no folder for settings: set CLOAK_CONFIG_DIR".to_string())
}

/// Your identity, made on first use. It may wait on the system keychain
/// (which can ask the user to unlock it): call it with the GIL released.
fn me() -> Result<Identity, String> {
    let dir = store()?;
    Identity::load_or_create(&dir).map_err(|e| format!("{}: {e}", dir.display()))
}

fn contact(name: &str) -> Result<Contact, String> {
    let list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
    list.get(name)
        .cloned()
        .ok_or_else(|| format!("no contact named {name}: pair with them first"))
}

/// Calls the Python `on_code` callback (if any) with the code.
fn tell(on_code: &Option<Py<PyAny>>, code: &Code) -> Result<(), String> {
    match on_code {
        Some(cb) => Python::attach(|py| cb.call1(py, (code.to_string(),)).map(|_| ()))
            .map_err(|e| format!("on_code: {e}")),
        None => Ok(()),
    }
}

/// Sends a file or folder (`path`) or bytes (`data`, named `name`), with a
/// code (given to `on_code`) or to a contact (`to`). To a contact who isn't
/// online, it's left in their mailbox, unless `stay` (then it waits for
/// them). Metadata is removed first (see [`cloak_send::strip`]) unless
/// `keep_metadata`. Returns whether it was delivered live.
#[pyfunction]
#[pyo3(signature = (args, relay, direct, path=None, data=None, name=None, to=None, on_code=None, stay=false, keep_metadata=false))]
#[allow(clippy::too_many_arguments)]
pub fn e2e_send(
    py: Python<'_>,
    args: Vec<String>,
    relay: Option<String>,
    direct: bool,
    path: Option<String>,
    data: Option<Vec<u8>>,
    name: Option<String>,
    to: Option<String>,
    on_code: Option<Py<PyAny>>,
    stay: bool,
    keep_metadata: bool,
) -> PyResult<bool> {
    let source = match (path, data) {
        (Some(p), None) => Source::from_arg(&p).map_err(|e| ConfigError::new_err(e.to_string()))?,
        (None, Some(d)) => Source::Bytes {
            name: name.unwrap_or_else(|| "data".into()),
            data: d.into(),
        },
        _ => return Err(ConfigError::new_err("give a path or data")),
    };
    let source = if keep_metadata {
        source
    } else {
        py.detach(|| source.stripped())
            .map_err(ConfigError::new_err)?
            .0
    };
    let them = to
        .map(|n| contact(&n))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let me = them
        .as_ref()
        .map(|_| me())
        .transpose()
        .map_err(ConfigError::new_err)?;
    let link = link(py, args, relay, direct)?;
    wait(py, async move {
        let mut session = match (me, them) {
            (Some(me), Some(them)) if stay => link.meet(&me, &them).await?.0,
            (Some(me), Some(them)) => match link.meet_now(&me, &them).await? {
                Some((session, _)) => session,
                None => {
                    mailbox::leave(&link, &me, &them, Content::Source(&source), &mut |_, _| {})
                        .await?;
                    return Ok(false);
                }
            },
            _ => {
                let (code, waiting) = link.open().await?;
                tell(&on_code, &code)?;
                waiting.establish().await?
            }
        };
        transfer::send(&mut session, &source, &mut |_, _| {}).await?;
        session.close().await;
        Ok(true)
    })
}

/// Leaves a message in a contact's mailbox.
#[pyfunction]
pub fn e2e_message(
    py: Python<'_>,
    args: Vec<String>,
    relay: Option<String>,
    direct: bool,
    name: String,
    text: String,
) -> PyResult<()> {
    if text.is_empty() {
        return Err(ConfigError::new_err("an empty message"));
    }
    let them = contact(&name).map_err(ConfigError::new_err)?;
    let me = py.detach(me).map_err(ConfigError::new_err)?;
    let link = link(py, args, relay, direct)?;
    wait(py, async move {
        mailbox::leave(&link, &me, &them, Content::Message(&text), &mut |_, _| {}).await
    })
}

/// Removes metadata from `data` (named `name`, which says what an office
/// file is): the stripped bytes, and a line saying what was removed (or
/// why it wasn't), if there's anything to say.
#[pyfunction]
#[pyo3(signature = (data, name=None))]
pub fn e2e_strip<'py>(
    py: Python<'py>,
    data: Vec<u8>,
    name: Option<String>,
) -> PyResult<(Bound<'py, PyBytes>, Option<String>)> {
    let name = name.unwrap_or_else(|| "data".into());
    let s = py
        .detach(|| cloak_send::strip::strip(&name, &data))
        .map_err(ConfigError::new_err)?;
    Ok((PyBytes::new(py, &s.data), s.report.line()))
}

/// Seals `data` for contacts (names, `me`, or `age1…` keys) or with a
/// passphrase: a standard age file. Metadata is removed first unless
/// `keep_metadata` (`name` says what an office file is).
#[pyfunction]
#[pyo3(signature = (data, to=Vec::new(), passphrase=None, name=None, keep_metadata=false))]
pub fn e2e_seal<'py>(
    py: Python<'py>,
    data: Vec<u8>,
    to: Vec<String>,
    passphrase: Option<String>,
    name: Option<String>,
    keep_metadata: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let data = if keep_metadata {
        data
    } else {
        let name = name.unwrap_or_else(|| "data".into());
        py.detach(|| cloak_send::strip::strip(&name, &data))
            .map_err(ConfigError::new_err)?
            .data
    };
    // As `cloak seal` does: cloak keys sealed for with their post-quantum
    // age keys when every one is known and no classical age1… key is
    // given alongside (which would let a classical break open it anyway).
    let recipients = (|| -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut keys = Vec::new();
        for t in &to {
            if t.starts_with("age1") {
                out.push(t.clone());
            } else if t == "me" && contact(t).is_err() {
                keys.push(*me()?.public());
            } else {
                keys.push(contact(t)?.key);
            }
        }
        if !keys.is_empty() {
            let classical_given = out.iter().any(|r| !r.starts_with("age1pq1"));
            let (pq, all_pq) = cloak_send::seal::recipients_for(&store()?, &me()?, &keys);
            if all_pq && !classical_given {
                out.extend(pq);
            } else {
                out.extend(keys.iter().map(cloak_send::seal::recipient));
            }
        }
        Ok(out)
    })()
    .map_err(ConfigError::new_err)?;
    if recipients.is_empty() == passphrase.is_none() {
        return Err(ConfigError::new_err(
            "give `to` or `passphrase` (one of them)",
        ));
    }
    let sealed = py
        .detach(|| {
            let mut out = Vec::new();
            match &passphrase {
                Some(p) => cloak_send::seal::seal_with_passphrase(p, &mut &data[..], &mut out),
                None => cloak_send::seal::seal_for(&recipients, &mut &data[..], &mut out),
            }
            .map(|()| out)
        })
        .map_err(ConfigError::new_err)?;
    Ok(PyBytes::new(py, &sealed))
}

/// Opens what [`e2e_seal`] (or the age tool) sealed for you, or with a
/// passphrase.
#[pyfunction]
#[pyo3(signature = (data, passphrase=None))]
pub fn e2e_unseal<'py>(
    py: Python<'py>,
    data: Vec<u8>,
    passphrase: Option<String>,
) -> PyResult<Bound<'py, PyBytes>> {
    let me = py.detach(me).map_err(ConfigError::new_err)?;
    let opened = py
        .detach(|| {
            let mut out = Vec::new();
            let mut ask = || {
                passphrase
                    .clone()
                    .ok_or_else(|| "it needs a passphrase".to_string())
            };
            cloak_send::seal::open(&me, &mut ask, &mut &data[..], &mut out).map(|_| out)
        })
        .map_err(ConfigError::new_err)?;
    Ok(PyBytes::new(py, &opened))
}

/// One collected item, for Python.
struct Item {
    from: String,
    what: &'static str,
    name: String,
    at: u64,
    data: Option<Vec<u8>>,
    path: Option<String>,
    forward_secret: bool,
    sender_verified: bool,
}

fn what_name(w: &What) -> &'static str {
    match w {
        What::File => "file",
        What::Folder => "folder",
        What::Stream => "stream",
        What::Message => "message",
        What::Chat => "chat",
        What::Pair => "pair",
        What::Share => "share",
        What::Device => "device",
        What::Group => "group",
        What::Reaction => "reaction",
        What::Timer => "timer",
        What::Rotate => "rotate",
        What::Delete => "delete",
    }
}

/// Collects what contacts (all, or `from_`) left: messages and (with
/// `as_bytes`) files and streams in memory, files and folders otherwise
/// saved in `folder` under their own names (never overwriting).
#[pyfunction]
#[pyo3(signature = (args, relay, direct, from_=None, folder=None, as_bytes=false, limit=1<<30))]
#[allow(clippy::too_many_arguments)]
pub fn e2e_inbox(
    py: Python<'_>,
    args: Vec<String>,
    relay: Option<String>,
    direct: bool,
    from_: Option<String>,
    folder: Option<String>,
    as_bytes: bool,
    limit: u64,
) -> PyResult<Vec<Py<PyAny>>> {
    let me = py.detach(me).map_err(ConfigError::new_err)?;
    let who: Vec<Contact> = match from_ {
        Some(n) => vec![contact(&n).map_err(ConfigError::new_err)?],
        None => {
            Contacts::load(&store().map_err(ConfigError::new_err)?)
                .map_err(|e| ConfigError::new_err(e.to_string()))?
                .list
        }
    };
    let folder = std::path::PathBuf::from(folder.unwrap_or_else(|| ".".into()));
    let link = link(py, args, relay, direct)?;
    let items = wait(py, async move {
        let dir = store()?;
        let mut items = Vec::new();
        for them in who {
            let mut choose = |h: &mailbox::Header| -> Result<Choice, String> {
                Ok(match h.offer.what {
                    What::Message => Choice::Memory(limit),
                    What::Stream => Choice::Memory(limit),
                    What::File if as_bytes => Choice::Memory(limit),
                    What::File | What::Folder => {
                        let name = h.offer.safe_name().ok_or("an item with no usable name")?;
                        Choice::Save(Target::for_offer(&h.offer, Some(&folder.join(name)))?)
                    }
                    _ => Choice::Discard,
                })
            };
            for c in mailbox::collect(&link, &me, &them, &dir, &mut choose, &mut |_, _| {}).await? {
                items.push(Item {
                    from: them.name.clone(),
                    what: what_name(&c.header.offer.what),
                    name: c.header.offer.safe_name().unwrap_or_default(),
                    at: c.header.at,
                    forward_secret: c.forward_secret,
                    sender_verified: c.sender_verified,
                    data: c.data,
                    path: match c.saved {
                        Some(Target::File(p) | Target::Folder(p)) => Some(p.display().to_string()),
                        _ => None,
                    },
                });
            }
        }
        Ok(items)
    })?;
    items
        .into_iter()
        .map(|i| {
            let d = pyo3::types::PyDict::new(py);
            d.set_item("from", i.from)?;
            d.set_item("kind", i.what)?;
            d.set_item("name", i.name)?;
            d.set_item("at", i.at)?;
            d.set_item("forward_secret", i.forward_secret)?;
            d.set_item("sender_verified", i.sender_verified)?;
            match (i.what, i.data, i.path) {
                ("message", Some(data), _) => d.set_item("text", String::from_utf8_lossy(&data))?,
                (_, Some(data), _) => d.set_item("data", PyBytes::new(py, &data))?,
                (_, None, Some(path)) => d.set_item("path", path)?,
                _ => {}
            }
            Ok(d.into_any().unbind())
        })
        .collect()
}

/// Receives with a code or from a contact (`from_`): into memory
/// (`in_memory`, up to `limit` bytes; streams always), or as a file or
/// folder at `output` (default: its own name, in the current folder).
/// Returns the bytes, or the path.
#[pyfunction]
#[pyo3(signature = (args, relay, direct, code=None, from_=None, output=None, in_memory=false, limit=1<<30))]
#[allow(clippy::too_many_arguments)]
pub fn e2e_receive(
    py: Python<'_>,
    args: Vec<String>,
    relay: Option<String>,
    direct: bool,
    code: Option<String>,
    from_: Option<String>,
    output: Option<String>,
    in_memory: bool,
    limit: u64,
) -> PyResult<Py<PyAny>> {
    let code = code
        .map(|c| Code::parse(&c))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let them = from_
        .map(|n| contact(&n))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let me = them
        .as_ref()
        .map(|_| me())
        .transpose()
        .map_err(ConfigError::new_err)?;
    if code.is_none() && them.is_none() {
        return Err(ConfigError::new_err("give a code or a contact"));
    }
    let link = link(py, args, relay, direct)?;
    let received = wait(py, async move {
        let (mut session, offer) = match (me, them, code) {
            (Some(me), Some(them), _) => {
                // What they're sending, if they're waiting to; else the
                // oldest file they left in your mailbox, if any (the rest,
                // and messages, stay for inbox()); otherwise wait for them.
                let mut taken = false;
                let mut choose = |h: &mailbox::Header| -> Result<Choice, String> {
                    let file = matches!(h.offer.what, What::File | What::Folder | What::Stream);
                    if taken || !file {
                        return Ok(Choice::Leave);
                    }
                    taken = true;
                    let memory = in_memory || (h.offer.what == What::Stream && output.is_none());
                    Ok(if memory {
                        Choice::Memory(limit)
                    } else {
                        Choice::Save(Target::for_offer(
                            &h.offer,
                            output.as_deref().map(std::path::Path::new),
                        )?)
                    })
                };
                let dir = store()?;
                let Incoming { left, live, .. } = link
                    .wait_for(&me, &them, &dir, &mut choose, &mut |_, _| {}, &mut || {})
                    .await?;
                match (left.into_iter().next(), live) {
                    // One thing: a file taken from the mailbox goes first
                    // (it's taken already); a sender who came meanwhile is
                    // turned down, and can send it again.
                    (Some(c), live) => {
                        if let Some((mut session, _)) = live {
                            let _ = cloak_send::decline(&mut session).await;
                            session.close().await;
                        }
                        return Ok(match (c.data, c.saved) {
                            (Some(data), _) => Got::Bytes(data),
                            (_, Some(Target::File(p) | Target::Folder(p))) => {
                                Got::Path(p.display().to_string())
                            }
                            _ => Got::Path("-".into()),
                        });
                    }
                    (None, Some((session, offer))) => (*session, offer),
                    (None, None) => return Err("nothing received".into()),
                }
            }
            (_, _, Some(code)) => link.join(&code).await?,
            _ => unreachable!(),
        };
        if matches!(offer.what, What::Chat | What::Pair) {
            let _ = cloak_send::decline(&mut session).await;
            return Err("that's not a transfer (a chat or pairing)".into());
        }
        let result = if in_memory || (offer.what == What::Stream && output.is_none()) {
            transfer::receive_to_memory(&mut session, &offer, limit, &mut |_, _| {})
                .await
                .map(Got::Bytes)
        } else {
            match Target::for_offer(&offer, output.as_deref().map(std::path::Path::new)) {
                Ok(target) => transfer::receive(&mut session, &offer, &target, &mut |_, _| {})
                    .await
                    .map(|()| match target {
                        Target::File(p) | Target::Folder(p) => Got::Path(p.display().to_string()),
                        Target::Stdout => Got::Path("-".into()),
                    }),
                Err(e) => {
                    let _ = cloak_send::decline(&mut session).await;
                    Err(e)
                }
            }
        };
        session.close().await;
        result
    })?;
    Ok(match received {
        Got::Bytes(bytes) => PyBytes::new(py, &bytes).into_any().unbind(),
        Got::Path(path) => path.into_pyobject(py)?.into_any().unbind(),
    })
}

/// What a receive produced.
enum Got {
    Bytes(Vec<u8>),
    Path(String),
}

/// Pairs with someone (a new code, given to `on_code`, or theirs) and
/// saves them as `name`. Returns the safety number.
#[pyfunction]
#[pyo3(signature = (args, relay, direct, name, code=None, on_code=None))]
pub fn e2e_pair(
    py: Python<'_>,
    args: Vec<String>,
    relay: Option<String>,
    direct: bool,
    name: String,
    code: Option<String>,
    on_code: Option<Py<PyAny>>,
) -> PyResult<String> {
    contacts::valid_name(&name).map_err(ConfigError::new_err)?;
    let code = code
        .map(|c| Code::parse(&c))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let me = py.detach(me).map_err(ConfigError::new_err)?;
    let link = link(py, args, relay, direct)?;
    wait(py, async move {
        let (session, key) = match code {
            None => {
                let (code, waiting) = link.open().await?;
                tell(&on_code, &code)?;
                let mut session = waiting.establish().await?;
                let key = cloak_send::pair(&mut session, &me, true).await?;
                (session, key)
            }
            Some(code) => {
                let (mut session, offer) = link.join(&code).await?;
                if offer.what != What::Pair {
                    let _ = cloak_send::decline(&mut session).await;
                    return Err("that code isn't for pairing".into());
                }
                let key = cloak_send::pair(&mut session, &me, false).await?;
                (session, key)
            }
        };
        session.close().await;
        if &key == me.public() {
            return Err("that's your own key".into());
        }
        let mut list = Contacts::load(&store()?).map_err(|e| e.to_string())?;
        let contact = Contact { name, key };
        list.add(contact.clone());
        list.save().map_err(|e| e.to_string())?;
        // So what they leave you is forward secret from the first item. If
        // the relay can't be reached now, collecting leaves them later.
        let _ = mailbox::publish_prekeys(&link, &me, &contact, &store()?).await;
        Ok(contacts::safety_number(me.public(), &key))
    })
}

/// Your contacts: `(name, safety number)`.
#[pyfunction]
pub fn e2e_contacts(py: Python<'_>) -> PyResult<Vec<(String, String)>> {
    let me = py.detach(me).map_err(ConfigError::new_err)?;
    let list = Contacts::load(&store().map_err(ConfigError::new_err)?)
        .map_err(|e| ConfigError::new_err(e.to_string()))?;
    Ok(list
        .list
        .iter()
        .map(|c| (c.name.clone(), contacts::safety_number(me.public(), &c.key)))
        .collect())
}

/// Forgets a contact; whether there was one.
#[pyfunction]
pub fn e2e_forget(name: &str) -> PyResult<bool> {
    let mut list = Contacts::load(&store().map_err(ConfigError::new_err)?)
        .map_err(|e| ConfigError::new_err(e.to_string()))?;
    let removed = list.remove(name);
    list.save()
        .map_err(|e| ConfigError::new_err(e.to_string()))?;
    Ok(removed)
}

/// An end-to-end encrypted chat: messages of up to 64 KB, in order.
#[pyclass(frozen, module = "cloak._cloak")]
pub struct Chat {
    tx: Arc<tokio::sync::Mutex<Option<SessionTx>>>,
    rx: Arc<tokio::sync::Mutex<SessionRx>>,
}

/// Starts a chat (a new code, given to `on_code`), joins one (`code`), or
/// meets a contact (`contact`).
#[pyfunction]
#[pyo3(signature = (args, relay, direct, code=None, contact=None, on_code=None))]
pub fn e2e_chat(
    py: Python<'_>,
    args: Vec<String>,
    relay: Option<String>,
    direct: bool,
    code: Option<String>,
    contact: Option<String>,
    on_code: Option<Py<PyAny>>,
) -> PyResult<Chat> {
    let code = code
        .map(|c| Code::parse(&c))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let them = contact
        .map(|n| self::contact(&n))
        .transpose()
        .map_err(ConfigError::new_err)?;
    let me = them
        .as_ref()
        .map(|_| me())
        .transpose()
        .map_err(ConfigError::new_err)?;
    let link = link(py, args, relay, direct)?;
    let session = wait(py, async move {
        let mut session = match (me, them, code) {
            (Some(me), Some(them), _) => {
                let (mut session, leads) = link.meet(&me, &them).await?;
                if leads {
                    cloak_send::offer_chat(&mut session).await?;
                } else {
                    let offer = cloak_send::read_offer(&mut session).await?;
                    if offer.what != What::Chat {
                        let _ = cloak_send::decline(&mut session).await;
                        return Err(format!("{} is sending something, not chatting", them.name));
                    }
                    cloak_send::accept_chat(&mut session).await?;
                }
                return Ok(session);
            }
            (_, _, Some(code)) => {
                let (mut session, offer) = link.join(&code).await?;
                if offer.what != What::Chat {
                    let _ = cloak_send::decline(&mut session).await;
                    return Err("that code isn't for a chat".into());
                }
                session
            }
            _ => {
                let (code, waiting) = link.open().await?;
                tell(&on_code, &code)?;
                let mut session = waiting.establish().await?;
                cloak_send::offer_chat(&mut session).await?;
                return Ok(session);
            }
        };
        cloak_send::accept_chat(&mut session).await?;
        Ok(session)
    })?;
    let (tx, rx) = session.split();
    Ok(Chat {
        tx: Arc::new(tokio::sync::Mutex::new(Some(tx))),
        rx: Arc::new(tokio::sync::Mutex::new(rx)),
    })
}

#[pymethods]
impl Chat {
    /// Sends one message (bytes, up to 64 KB).
    fn send(&self, py: Python<'_>, data: Vec<u8>) -> PyResult<()> {
        if data.len() > MESSAGE_MAX {
            return Err(ConfigError::new_err(format!(
                "a message is at most {MESSAGE_MAX} bytes"
            )));
        }
        let tx = self.tx.clone();
        wait(py, async move {
            match tx.lock().await.as_mut() {
                Some(tx) => tx.send(Kind::Text, &data).await.map_err(|e| e.to_string()),
                None => Err("the chat is closed".into()),
            }
        })
    }

    /// The next message, or None once the other side has left. Raises
    /// Timeout after `timeout` seconds.
    #[pyo3(signature = (timeout=None))]
    fn recv<'py>(
        &self,
        py: Python<'py>,
        timeout: Option<f64>,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let limit = timeout
            .map(Duration::try_from_secs_f64)
            .transpose()
            .map_err(|_| ConfigError::new_err("timeout must be a positive number"))?;
        let rx = self.rx.clone();
        let got = wait(py, async move {
            let mut rx = rx.lock().await;
            let next = async {
                loop {
                    match rx.recv().await {
                        Ok((Kind::Text, data)) => return Ok(Some(data)),
                        Ok((Kind::Bye, _)) | Err(cloak_send::session::Error::Gone) => {
                            return Ok(None);
                        }
                        Ok(_) => continue,
                        Err(e) => return Err(e.to_string()),
                    }
                }
            };
            // Ok(None): the timeout passed.
            match limit {
                Some(l) => match tokio::time::timeout(l, next).await {
                    Ok(r) => r.map(Some),
                    Err(_) => Ok(None),
                },
                None => next.await.map(Some),
            }
        })?;
        match got {
            Some(data) => Ok(data.map(|d| PyBytes::new(py, &d))),
            None => Err(Timeout::new_err("no message within the timeout")),
        }
    }

    /// Leaves the chat (the other side's recv() returns None).
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let tx = self.tx.clone();
        wait(py, async move {
            if let Some(mut tx) = tx.lock().await.take() {
                let _ = tx.send(Kind::Bye, &[]).await;
                tx.close().await;
            }
            Ok(())
        })
    }
}

/// Runs a relay in the background on `listen` (like `cloak relay`);
/// returns its address, e.g. `ws://127.0.0.1:4000`.
#[pyfunction]
pub fn e2e_relay(py: Python<'_>, listen: String) -> PyResult<String> {
    let rt = runtime()?;
    let listener = py
        .detach(|| rt.block_on(tokio::net::TcpListener::bind(&listen)))
        .map_err(|e| ConfigError::new_err(format!("{listen}: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| CloakError::new_err(e.to_string()))?;
    rt.spawn(async move {
        let _ = cloak_send::relay::serve(listener).await;
    });
    Ok(format!("ws://{addr}"))
}
