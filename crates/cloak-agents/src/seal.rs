//! Sealing and opening files with [age](https://age-encryption.org/), as
//! `cloak seal` and `cloak open` do.
//!
//! Sealing for you and your contacts is safe for an agent: it only makes
//! a file that you (or the contacts named) can open. Sealing for an
//! `age1…` key could be for anyone, so the tool asks you first
//! ([`approve`]); every seal is in the audit log. Opening is not safe: what's inside comes from
//! whoever sealed it, and could be anything you've been sent. So
//! [`open`] is a tool only when you turn it on (`cloak mcp --tools open`),
//! asks you every time, refuses files sealed with a passphrase, and
//! taints the session.

use std::io::{Read, Write};
use std::path::Path;

use crate::Error;
use crate::audit::Decision;
use crate::tool::Context;

/// Seals `input` into `output` for `to`: `me` (all your devices), contact
/// names, or age keys (`age1…`). Returns who it's for, in words.
///
/// ```no_run
/// # fn run() -> Result<(), cloak_agents::Error> {
/// let dir = cloak_agents::default_dir().unwrap();
/// let mut out = Vec::new();
/// cloak_agents::seal::seal(&dir, &["me".into()], &mut &b"notes"[..], &mut out)?;
/// # Ok(()) }
/// ```
pub fn seal(
    dir: &Path,
    to: &[String],
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<String, Error> {
    if to.is_empty() {
        return Err(Error::Invalid(
            "say who to seal it for: me, a contact, or an age1… key".into(),
        ));
    }
    let send_dir = dir.join("send");
    let mut recipients = Vec::new();
    let mut keys = Vec::new();
    let mut me = None;
    let mut get_me = || -> Result<cloak_send::contacts::Identity, Error> {
        if me.is_none() {
            me = Some(
                cloak_send::contacts::Identity::load_or_create(&send_dir)
                    .map_err(|e| Error::Failed(format!("{}: {e}", send_dir.display())))?,
            );
        }
        Ok(me.clone().expect("set"))
    };
    let contacts = cloak_send::contacts::Contacts::load(&send_dir)
        .map_err(|e| Error::Failed(e.to_string()))?;
    for t in to {
        if t.starts_with("age1") {
            recipients.push(t.clone());
        } else if let Some(c) = contacts.get(t) {
            keys.push(c.key);
        } else if t == "me" {
            keys.push(*get_me()?.public());
        } else {
            return Err(Error::Invalid(format!(
                "no contact called {t} (`cloak contacts`)"
            )));
        }
    }
    let classical_given = recipients.iter().any(|r| !r.starts_with("age1pq1"));
    if !keys.is_empty() {
        let (list, pq) = cloak_send::seal::recipients_for(&send_dir, &get_me()?, &keys);
        if pq && !classical_given {
            recipients.extend(list);
        } else {
            recipients.extend(keys.iter().map(cloak_send::seal::recipient));
        }
    }
    cloak_send::seal::seal_for(&recipients, input, output).map_err(Error::Failed)?;
    Ok(to.join(", "))
}

/// Before the `seal` tool seals anything: records it in the audit log,
/// and asks you first when it's for an `age1…` key, which could be
/// anyone's (a prompt-injected model could name its own and seal your
/// files for it). Sealing for `me` and your contacts doesn't ask: only
/// you and they can open what it makes.
pub async fn approve(ctx: &Context, to: &[String], path: Option<&str>) -> Result<(), Error> {
    let egress = ctx.egress();
    let mut entry = egress.entry("seal", Decision::Allow);
    entry.method = Some("seal".into());
    entry.path = Some(match path {
        Some(p) => format!("{p} for {}", to.join(", ")),
        None => format!("a text for {}", to.join(", ")),
    });
    let keys: Vec<&str> = to
        .iter()
        .filter(|t| t.starts_with("age1"))
        .map(String::as_str)
        .collect();
    if !keys.is_empty() {
        let what = path.map_or_else(|| "a text".to_string(), |p| format!("the file {p}"));
        let q = format!(
            "The agent `{}` wants to seal {what} for {}, which isn't you or one of your \
             contacts: whoever has that key can open it. Allow it?",
            egress.agent(),
            keys.join(", ")
        );
        if !ctx.confirm(&q).await {
            entry.decision = Decision::Refused;
            entry.reason = Some("you didn't approve it".into());
            egress.record(&entry);
            return Err(Error::Denied(
                "sealing for an age1… key wasn't approved (an MCP client that can't ask can \
                 seal only for me and contacts)"
                    .into(),
            ));
        }
        entry.decision = Decision::Approved;
    }
    egress.record(&entry);
    Ok(())
}

/// Opens a file sealed for you, after asking you (every time). Files
/// sealed with a passphrase are refused: open those yourself
/// (`cloak open FILE`). The session is tainted: what's inside is untrusted.
pub async fn open(ctx: &Context, path: &Path) -> Result<Vec<u8>, Error> {
    let egress = ctx.egress();
    let mut entry = egress.entry("open_sealed", Decision::Approved);
    entry.method = Some("open".into());
    entry.path = Some(
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    let data =
        std::fs::read(path).map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    let q = format!(
        "The agent `{}` wants to open the sealed file {} and read what's inside. Allow it?",
        egress.agent(),
        path.display()
    );
    if !ctx.confirm(&q).await {
        entry.decision = Decision::Refused;
        entry.reason = Some("you didn't approve it".into());
        egress.record(&entry);
        return Err(Error::Denied(format!(
            "opening {} wasn't approved (an MCP client that can't ask can't open sealed files)",
            path.display()
        )));
    }
    let send_dir = ctx.dir().join("send");
    let me = cloak_send::contacts::Identity::load_or_create(&send_dir)
        .map_err(|e| Error::Failed(format!("{}: {e}", send_dir.display())))?;
    let mut out = Vec::new();
    let mut no_pass = || {
        Err::<String, String>(
            "it was sealed with a passphrase: open it yourself (`cloak open FILE`)".into(),
        )
    };
    let result = cloak_send::seal::open(&me, &mut no_pass, &mut &data[..], &mut out);
    ctx.session()
        .taint(&format!("sealed file {}", path.display()));
    match result {
        Ok(_) => {
            entry.bytes = out.len() as u64;
            egress.record(&entry);
            Ok(out)
        }
        Err(e) => {
            entry.reason = Some(e.clone());
            egress.record(&entry);
            Err(Error::Failed(e))
        }
    }
}
