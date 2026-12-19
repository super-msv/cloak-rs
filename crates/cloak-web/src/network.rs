//! Which way requests leave: through cloak's VPN tunnels or Tor, or
//! directly when asked to. Never directly unless asked.

use std::sync::Arc;

use cloak_reqwest::{ClientBuilder, Connector};

use crate::error::{DIRECT_HINT, Error, Result};

/// How fetches and searches reach the web.
#[derive(Clone)]
pub enum Network {
    /// Through cloak's VPN tunnels, or over Tor if the connector was built
    /// with Tor. Each site (and each search engine query) gets its own
    /// isolation key, so it leaves from its own endpoint or circuits.
    Cloak(Arc<Connector>),
    /// Straight from this machine: sites see your address. Only when asked
    /// for (`--direct`, `CLOAK_WEB_DIRECT=1`, `direct=True`). Names are
    /// looked up here, and their addresses checked before connecting.
    Direct,
    /// Tests: connections only to this machine, nothing else.
    #[doc(hidden)]
    LocalOnly,
    /// Simulation tests: a network the test provides (feature `sim`).
    #[cfg(feature = "sim")]
    #[doc(hidden)]
    Sim(Arc<dyn crate::sim::Net>),
}

impl std::fmt::Debug for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Network {
    /// "vpn", "tor" or "direct".
    pub fn name(&self) -> &'static str {
        match self {
            Network::Cloak(c) if c.is_tor() => "tor",
            Network::Cloak(_) => "vpn",
            Network::Direct => "direct",
            Network::LocalOnly => "local",
            #[cfg(feature = "sim")]
            Network::Sim(net) => net.name(),
        }
    }

    /// Through a connector: a VPN pool, or Tor.
    pub fn from_connector(connector: Connector) -> Network {
        Network::Cloak(Arc::new(connector))
    }

    /// Builds the connector `builder` describes (VPN providers, or Tor).
    pub async fn from_builder(builder: ClientBuilder) -> Result<Network> {
        let connector = builder
            .build_connector()
            .await
            .map_err(|e| Error::Config(e.to_string()))?;
        Ok(Network::from_connector(connector))
    }

    /// Over Tor (Arti, with the `tor` feature): what the tools use when no
    /// VPN is set up. Without the feature, an error that says how to opt in
    /// to connecting directly.
    pub async fn tor() -> Result<Network> {
        #[cfg(feature = "tor")]
        {
            let builder = cloak_reqwest::Client::builder().tor(cloak_reqwest::tor::Tor::new());
            Network::from_builder(builder)
                .await
                .map_err(|e| Error::Config(format!("starting Tor: {e}; {DIRECT_HINT}")))
        }
        #[cfg(not(feature = "tor"))]
        {
            Err(Error::Config(format!(
                "no VPN is set up (`cloak setup`), and this build can't use Tor, so not \
                 connecting; {DIRECT_HINT}"
            )))
        }
    }

    /// The network for the usual settings: directly if `direct`; else the
    /// VPN (or Tor) `configured` describes; with no VPN set up, Tor. See
    /// [`plan`].
    pub async fn connect(
        direct: bool,
        configured: std::result::Result<ClientBuilder, String>,
        locked: bool,
    ) -> Result<Network> {
        match plan(direct, configured, locked)? {
            Plan::Direct => Ok(Network::Direct),
            Plan::Configured(builder) => Network::from_builder(builder).await,
            Plan::Tor => Network::tor().await,
        }
    }
}

pub use cloak_reqwest::plan::Plan;

/// Picks the way out. `direct`: asked to connect directly; `configured`:
/// the VPN (or Tor) settings' builder, or why there is none; `locked`: the
/// settings couldn't be decrypted. Never directly unless asked: with no
/// VPN set up, over Tor; with settings that couldn't be read, not at all.
///
/// # Examples
///
/// ```
/// use cloak_web::network::{Plan, plan};
///
/// let none = || Err::<(), String>("no VPN configured: …".into());
/// assert_eq!(plan(false, none(), false), Ok(Plan::Tor));
/// assert_eq!(plan(true, none(), false), Ok(Plan::Direct));
/// ```
pub fn plan<B>(
    direct: bool,
    configured: std::result::Result<B, String>,
    locked: bool,
) -> Result<Plan<B>> {
    cloak_reqwest::plan::plan(direct, configured, locked, DIRECT_HINT).map_err(Error::Config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_direct_unless_asked() {
        let none = || Err::<(), String>("no VPN configured: set ...".into());
        assert_eq!(plan(false, none(), false), Ok(Plan::Tor));
        assert_eq!(plan(true, none(), false), Ok(Plan::Direct));
        assert_eq!(plan(true, none(), true), Ok(Plan::Direct));
        assert_eq!(plan(false, Ok(()), false), Ok(Plan::Configured(())));
        let e = plan(false, none(), true).unwrap_err().to_string();
        assert!(
            e.contains("--direct") && e.contains("CLOAK_WEB_DIRECT"),
            "{e}"
        );
        let e = plan(false, Err::<(), _>("bad key".into()), false).unwrap_err();
        assert_eq!(e, Error::Config("bad key".into()));
    }

    /// Without Tor there's nothing to fall back on: an error that says how
    /// to connect directly, never a direct connection.
    #[cfg(not(feature = "tor"))]
    #[tokio::test]
    async fn no_tor_is_an_error() {
        let e = Network::tor().await.unwrap_err().to_string();
        assert!(
            e.contains("--direct") && e.contains("CLOAK_WEB_DIRECT"),
            "{e}"
        );
    }
}
