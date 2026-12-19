//! Which way a program's connections go, decided the same way by every
//! cloak tool (`cloak fetch`, `cloak send`, `cloak code`, the agents'
//! tools): through the VPN the settings describe, over Tor when no VPN is
//! set up, and directly only when asked. Never directly unless asked: with
//! settings that couldn't be decrypted, not at all.
//!
//! ```
//! use cloak_reqwest::plan::{Plan, plan};
//!
//! let hint = "to connect directly instead, pass --direct";
//! let none = || Err::<(), String>("no VPN configured: …".into());
//! assert_eq!(plan(false, none(), false, hint), Ok(Plan::Tor));
//! assert_eq!(plan(true, none(), false, hint), Ok(Plan::Direct));
//! assert_eq!(plan(false, Ok(()), false, hint), Ok(Plan::Configured(())));
//! // Settings that couldn't be decrypted: an error that says how to opt in.
//! assert!(plan(false, none(), true, hint).unwrap_err().contains("--direct"));
//! ```

/// Which way to go: see [`plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan<B> {
    /// Directly, as asked.
    Direct,
    /// The way the settings say: through the VPN (or over Tor, if asked
    /// with `--tor`).
    Configured(B),
    /// Over Tor: no VPN is set up.
    Tor,
}

/// Picks the way out. `direct`: asked to connect directly; `configured`:
/// the VPN (or Tor) settings' builder (from `TorArgs::builder` with the
/// `cli` feature, say), or why there is none; `locked`: the settings
/// couldn't be decrypted ([`envfile::locked`](crate::envfile::locked));
/// `direct_hint`: how to opt in to connecting directly, for the error
/// (`to connect directly instead, pass --direct or set
/// CLOAK_WEB_DIRECT=1`).
pub fn plan<B>(
    direct: bool,
    configured: Result<B, String>,
    locked: bool,
    direct_hint: &str,
) -> Result<Plan<B>, String> {
    if direct {
        return Ok(Plan::Direct);
    }
    match configured {
        Ok(b) => Ok(Plan::Configured(b)),
        Err(e) if no_vpn(&e) && locked => Err(format!(
            "your VPN settings couldn't be decrypted (see the warnings above), so not \
             connecting: unlock them (is your keychain locked?), or pass --tor to go over Tor; \
             {direct_hint}"
        )),
        Err(e) if no_vpn(&e) => Ok(Plan::Tor),
        Err(e) => Err(e),
    }
}

/// Whether a builder's error means no VPN is set up (rather than one set
/// up wrong).
pub fn no_vpn(error: &str) -> bool {
    error.starts_with("no VPN configured")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_direct_unless_asked() {
        let none = || Err::<(), String>("no VPN configured: set ...".into());
        assert_eq!(plan(false, none(), false, "H"), Ok(Plan::Tor));
        assert_eq!(plan(true, none(), false, "H"), Ok(Plan::Direct));
        assert_eq!(plan(true, none(), true, "H"), Ok(Plan::Direct));
        assert_eq!(plan(false, Ok(1), true, "H"), Ok(Plan::Configured(1)));
        let e = plan(false, none(), true, "pass --direct").unwrap_err();
        assert!(
            e.contains("decrypted") && e.ends_with("pass --direct"),
            "{e}"
        );
        assert_eq!(
            plan(false, Err::<(), _>("bad key".into()), false, "H"),
            Err("bad key".into())
        );
    }
}
