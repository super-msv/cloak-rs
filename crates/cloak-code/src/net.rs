//! Which way each connection goes.
//!
//! - A model on this machine (`127.0.0.0/8`, `::1`, `localhost`) is
//!   reached directly: nothing leaves the machine, so it takes no VPN or
//!   Tor route and needs no opt-in. `localhost` is resolved here and
//!   refused unless every address it has is loopback.
//! - A model elsewhere on your network (`192.168.x.x`, `*.local`...) is
//!   reached directly only with `local = true` in its provider's settings;
//!   without it, the error says so.
//! - Everything else (cloud APIs, the sandbox's proxy) goes through your
//!   VPN, or over Tor when no VPN is set up, and directly only with
//!   `--direct` (`CLOAK_CODE_DIRECT=1`). Never silently in the clear.
//!
//! The clients for models and MCP servers follow a redirect only on the
//! same origin (scheme, host and port), at most [`MAX_REDIRECTS`] times
//! ([`api_redirects`]): one to another host is refused with an error
//! naming it, so no API key, token or credential header ever goes there.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cloak_reqwest::cli::{TorArgs, VpnArgs};
use tokio::sync::OnceCell;

/// How to opt in to connecting directly, for error messages.
pub const DIRECT_HINT: &str = "to connect directly instead (the provider then sees your \
     address), pass --direct or set CLOAK_CODE_DIRECT=1";

/// How to leave offline mode, for error messages.
pub const OFFLINE_HINT: &str = "offline mode is on (nothing leaves this machine): shift+tab or \
     `/offline off` in cloak-code ends it, or start it without --offline (and without `offline = \
     true` in code.toml)";

/// How cloud connections travel. One per session, shared by everything
/// that connects (the model, the sandbox's proxy, the web tools, MCP
/// servers, hooks); `/route` switches it in place ([`Network::adopt`]) so
/// they all follow, and offline mode ([`Network::set_offline`]) stops them
/// all.
pub struct Network {
    way: std::sync::RwLock<Arc<Way>>,
    /// Bumped on every switch, so what was built over the old way is
    /// built again.
    generation: AtomicU64,
    /// Offline mode: no cloud connection at all. Shared with the networks
    /// made from this one ([`Network::rerouted`]), so subagents' too.
    offline: Arc<AtomicBool>,
    gate: std::sync::RwLock<Option<Arc<dyn crate::proxy::Gate>>>,
}

/// One way out: the options it was made from and its client.
struct Way {
    direct: bool,
    vpn: VpnArgs,
    tor: TorArgs,
    client: OnceCell<cloak_reqwest::Client>,
}

/// The way a cloud connection goes, for the status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudPlan {
    /// Through the VPN (with these countries, if narrowed).
    Vpn(Vec<String>),
    /// Over Tor.
    Tor,
    /// Directly, as asked.
    Direct,
}

impl Network {
    /// From the command line's VPN options and `--direct`.
    pub fn new(direct: bool, vpn: VpnArgs, tor: TorArgs) -> Arc<Network> {
        Network::with_offline(direct, vpn, tor, Arc::default())
    }

    fn with_offline(
        direct: bool,
        vpn: VpnArgs,
        tor: TorArgs,
        offline: Arc<AtomicBool>,
    ) -> Arc<Network> {
        Arc::new(Network {
            way: std::sync::RwLock::new(Arc::new(Way {
                direct,
                vpn,
                tor,
                client: OnceCell::new(),
            })),
            generation: AtomicU64::new(0),
            offline,
            gate: Default::default(),
        })
    }

    fn way(&self) -> Arc<Way> {
        self.way.read().unwrap().clone()
    }

    /// Sets the check every connection through cloak's proxies passes
    /// first (`PreEgress` hooks).
    pub fn set_gate(&self, gate: Arc<dyn crate::proxy::Gate>) {
        *self.gate.write().unwrap() = Some(gate);
    }

    /// That check, if set.
    pub fn gate(&self) -> Option<Arc<dyn crate::proxy::Gate>> {
        self.gate.read().unwrap().clone()
    }

    /// Turns offline mode on or off: while on, nothing connects anywhere
    /// but this machine (every cloud plan is refused, and so is the local
    /// network), for this network and the ones made from it.
    pub fn set_offline(&self, on: bool) {
        self.offline.store(on, Ordering::SeqCst);
    }

    /// Whether offline mode is on.
    pub fn is_offline(&self) -> bool {
        self.offline.load(Ordering::SeqCst)
    }

    /// Changes every time the way out changes ([`Network::adopt`]).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// The way cloud connections would go, or why they can't. Never
    /// directly unless asked: with no VPN set up, over Tor; with settings
    /// that couldn't be decrypted, not at all; in offline mode, never.
    pub fn plan(&self) -> Result<CloudPlan, String> {
        if self.is_offline() {
            return Err(OFFLINE_HINT.into());
        }
        self.plan_online()
    }

    /// The way cloud connections would go once offline mode is off (for
    /// saying so before it is).
    pub fn plan_online(&self) -> Result<CloudPlan, String> {
        let w = self.way();
        plan(
            w.direct,
            w.tor.enabled(),
            w.tor.builder(&w.vpn).map(|_| ()),
            cloak_reqwest::envfile::locked(),
            cfg!(feature = "tor"),
            &w.vpn.country,
        )
    }

    /// The HTTP client for cloud requests: built on first use (Tor takes a
    /// few seconds to start), then shared until the route changes.
    pub async fn cloud_client(&self) -> Result<reqwest::Client, String> {
        if self.is_offline() {
            return Err(OFFLINE_HINT.into());
        }
        let w = self.way();
        if w.direct {
            return reqwest::Client::builder()
                .no_proxy()
                // Direct as asked, but an onion address still never reaches DNS.
                .dns_resolver(Arc::new(cloak_reqwest::onion::SystemResolver))
                .redirect(api_redirects())
                .build()
                .map_err(|e| e.to_string());
        }
        let client = w
            .client
            .get_or_try_init(|| async {
                let builder = match self.plan()? {
                    CloudPlan::Tor if !w.tor.enabled() => tor_builder(&w.tor)?,
                    _ => w.tor.builder(&w.vpn)?,
                };
                builder
                    .reqwest(|b| b.redirect(api_redirects()))
                    .build()
                    .await
                    .map_err(|e| format!("couldn't start the VPN or Tor route: {e}; {DIRECT_HINT}"))
            })
            .await?;
        Ok(client.reqwest().clone())
    }

    /// The connector for raw connections (the sandbox's proxy), once the
    /// cloud client exists. `None`: direct.
    pub async fn connector(&self) -> Result<Option<cloak_reqwest::Connector>, String> {
        if self.is_offline() {
            return Err(OFFLINE_HINT.into());
        }
        let w = self.way();
        if w.direct {
            return Ok(None);
        }
        self.cloud_client().await?;
        Ok(w.client.get().map(|c| c.connector().clone()))
    }

    /// The same VPN settings, but connecting directly: for one endpoint
    /// the user set `direct = true` on (an MCP server).
    pub fn direct_twin(&self) -> Arc<Network> {
        // Offline mode is shared: it refuses this one too.
        let n = Network::with_offline(
            true,
            self.way().vpn.clone(),
            TorArgs::default(),
            self.offline.clone(),
        );
        if let Some(g) = self.gate() {
            n.set_gate(g);
        }
        n
    }

    /// Whether cloud connections go directly (`--direct`, or `/route`).
    pub fn is_direct(&self) -> bool {
        self.way().direct
    }

    /// The VPN options the command line gave (`--provider`, `--country`,
    /// multihop…), for whatever else connects: the web tools.
    pub fn vpn_args(&self) -> VpnArgs {
        self.way().vpn.clone()
    }

    /// The same VPN settings going `plan`'s way instead (a subagent's
    /// own route): the VPN (in these countries), or Tor. Never direct;
    /// and refused if that way can't be taken here (no VPN set up, a
    /// build without Tor) rather than falling back to another.
    pub fn rerouted(&self, plan: &CloudPlan) -> Result<Arc<Network>, String> {
        if *plan == CloudPlan::Direct {
            return Err("a subagent can't be routed directly".into());
        }
        self.route_to(plan)
    }

    /// The same VPN settings going `plan`'s way, direct included (the
    /// user's explicit choice in `/route`); refused if that way can't be
    /// taken here rather than falling back to another. Shares offline
    /// mode with this network.
    pub fn route_to(&self, plan: &CloudPlan) -> Result<Arc<Network>, String> {
        let w = self.way();
        let off = self.offline.clone();
        let n = match plan {
            CloudPlan::Direct => {
                Network::with_offline(true, w.vpn.clone(), TorArgs::default(), off)
            }
            CloudPlan::Vpn(countries) => {
                let mut vpn = w.vpn.clone();
                if !countries.is_empty() {
                    vpn.country = countries.clone();
                }
                Network::with_offline(false, vpn, TorArgs::default(), off)
            }
            CloudPlan::Tor => {
                #[allow(unused_mut)] // set only with Tor
                let mut tor = TorArgs::default();
                #[cfg(feature = "tor")]
                {
                    tor.tor = true;
                    // The same bridges, if any.
                    tor.tor_bridge = w.tor.tor_bridge.clone();
                    tor.tor_transport = w.tor.tor_transport.clone();
                }
                Network::with_offline(false, w.vpn.clone(), tor, off)
            }
        };
        let got = n.plan()?;
        let same = matches!(
            (plan, &got),
            (CloudPlan::Vpn(_), CloudPlan::Vpn(_))
                | (CloudPlan::Tor, CloudPlan::Tor)
                | (CloudPlan::Direct, CloudPlan::Direct)
        );
        if !same {
            return Err(format!(
                "this route can't be taken here (it would go {} instead): {}",
                plan_label(&got),
                match plan {
                    CloudPlan::Vpn(_) => "set up the VPN with `cloak setup`",
                    _ => "this build has no Tor",
                }
            ));
        }
        Ok(n)
    }

    /// Takes `other`'s way out (from [`Network::route_to`]) in place:
    /// everything holding this network goes that way from its next
    /// connection. Offline mode and the gate stay as they are.
    pub fn adopt(&self, other: &Network) {
        *self.way.write().unwrap() = other.way();
        self.generation.fetch_add(1, Ordering::SeqCst);
    }
}

/// Tor when no VPN is set up, with the bridges `--tor-bridge` or
/// CLOAK_TOR_BRIDGES give.
#[cfg(feature = "tor")]
fn tor_builder(tor: &TorArgs) -> Result<cloak_reqwest::ClientBuilder, String> {
    Ok(cloak_reqwest::ClientBuilder::default().tor(tor.settings()?))
}

#[cfg(not(feature = "tor"))]
fn tor_builder(_: &TorArgs) -> Result<cloak_reqwest::ClientBuilder, String> {
    Err(format!(
        "no VPN is set up (`cloak setup`) and this build can't use Tor; {DIRECT_HINT}"
    ))
}

/// The decision behind [`Network::plan`], apart from the environment for
/// tests: cloak's shared rule ([`cloak_reqwest::plan`], as `cloak fetch`
/// and `cloak send` decide), with `--tor` and whether this build has Tor.
/// `configured`: the VPN (or Tor) settings, or why there are none.
pub fn plan(
    direct: bool,
    tor_asked: bool,
    configured: Result<(), String>,
    locked: bool,
    tor_built_in: bool,
    countries: &[String],
) -> Result<CloudPlan, String> {
    use cloak_reqwest::plan::Plan;
    match cloak_reqwest::plan::plan(direct, configured, locked, DIRECT_HINT)? {
        Plan::Direct => Ok(CloudPlan::Direct),
        Plan::Configured(()) if tor_asked => Ok(CloudPlan::Tor),
        Plan::Configured(()) => Ok(CloudPlan::Vpn(countries.to_vec())),
        Plan::Tor if tor_built_in => Ok(CloudPlan::Tor),
        Plan::Tor => Err(format!(
            "no VPN is set up (`cloak setup`) and this build can't use Tor, so not \
             connecting; {DIRECT_HINT}"
        )),
    }
}

/// Where an endpoint is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// This machine (a name such as `localhost` pinned to its loopback
    /// addresses, each tried in turn; empty for an address).
    Loopback(Vec<SocketAddr>),
    /// The local network: needs `local = true`.
    Lan,
    /// The internet.
    Internet,
}

/// Whether an address is on the local network (private, link-local,
/// unique local, CGNAT...).
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || v6.is_unspecified()
        }
    }
}

/// Whether a host name is a local network name.
fn is_lan_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    !h.contains('.')
        || [".local", ".lan", ".home.arpa", ".internal", ".localdomain"]
            .iter()
            .any(|s| h.ends_with(s))
}

/// Whether `url`'s host is on this machine or the local network, judged
/// without a lookup (an address, `localhost`, or a local name such as
/// `nas.local`): what `local = true` is for.
pub fn is_lan_url(url: &str) -> bool {
    let Ok((host, _)) = host_port(url) else {
        return false;
    };
    let h = host.trim_start_matches('[').trim_end_matches(']');
    match h.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || is_lan(ip),
        Err(_) => {
            let l = h.trim_end_matches('.').to_ascii_lowercase();
            l == "localhost" || l.ends_with(".localhost") || is_lan_name(h)
        }
    }
}

/// The host and port of an `http(s)://` URL.
pub fn host_port(url: &str) -> Result<(String, u16), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("`{url}` isn't a URL (http://... or https://...)"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let default = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r
            .split_once(']')
            .ok_or_else(|| format!("bad address in `{url}`"))?;
        let port = after.strip_prefix(':').map(str::parse).transpose();
        (
            h.to_string(),
            port.map_err(|_| format!("bad port in `{url}`"))?,
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                Some(p.parse().map_err(|_| format!("bad port in `{url}`"))?),
            ),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err(format!("no host in `{url}`"));
    }
    Ok((host, port.unwrap_or(default)))
}

/// Where `url`'s host is. `localhost` (and names under `.localhost`) is
/// this machine per RFC 6761: never looked up, both `127.0.0.1` and `::1`,
/// pinned, so a server listening on only one of them is still reached
/// (the client tries each) and no hosts file can send it elsewhere.
pub async fn place(url: &str) -> Result<Place, String> {
    let (host, port) = host_port(url)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(if ip.is_loopback() {
            Place::Loopback(Vec::new())
        } else if is_lan(ip) {
            Place::Lan
        } else {
            Place::Internet
        });
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(ips) = cloak_reqwest::connect::localhost(&lower) {
        let addrs: Vec<SocketAddr> = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        return check_localhost(&host, &addrs);
    }
    Ok(if is_lan_name(&host) {
        Place::Lan
    } else {
        Place::Internet
    })
}

/// `localhost` resolved to `addrs`: loopback only, or refused.
pub fn check_localhost(host: &str, addrs: &[SocketAddr]) -> Result<Place, String> {
    if addrs.is_empty() {
        return Err(format!("{host} doesn't resolve to anything"));
    }
    if let Some(bad) = addrs.iter().find(|a| !a.ip().is_loopback()) {
        return Err(format!(
            "{host} resolves to {}, which isn't this machine: not connecting (check your \
             hosts file, or use 127.0.0.1)",
            bad.ip()
        ));
    }
    Ok(Place::Loopback(addrs.to_vec()))
}

/// The most redirects an API request follows.
pub const MAX_REDIRECTS: usize = 5;

/// Why a redirect from `from` to `to` (after `hops` of them) isn't
/// followed, if it isn't: only the same origin, at most
/// [`MAX_REDIRECTS`] times.
///
/// ```
/// use cloak_code::net::redirect_refused;
/// use reqwest::Url;
///
/// let from = Url::parse("https://api.example.com/v1/messages").unwrap();
/// let same = Url::parse("https://api.example.com/v2/messages").unwrap();
/// let away = Url::parse("https://elsewhere.example/steal?k=1").unwrap();
/// assert!(redirect_refused(&from, &same, 1).is_none());
/// let why = redirect_refused(&from, &away, 1).unwrap();
/// assert!(why.contains("https://elsewhere.example/steal") && !why.contains("k=1"));
/// assert!(redirect_refused(&from, &same, 6).is_some());
/// ```
pub fn redirect_refused(from: &reqwest::Url, to: &reqwest::Url, hops: usize) -> Option<String> {
    let shown = |u: &reqwest::Url| format!("{}{}", u.origin().ascii_serialization(), u.path());
    if from.origin() != to.origin() {
        return Some(format!(
            "the server redirected to {}, another origin than {}: not following it, so no key \
             or token goes there (if the service moved, set its new address in code.toml)",
            shown(to),
            from.origin().ascii_serialization()
        ));
    }
    (hops > MAX_REDIRECTS).then(|| {
        format!(
            "the server redirected more than {MAX_REDIRECTS} times (last to {}): not following",
            shown(to)
        )
    })
}

/// Redirects for API requests (models, MCP servers), on every route:
/// followed only on the same origin, a few times; anything else is an
/// error naming the target. Credentials (`Authorization`, the vault's
/// headers) are therefore only ever sent where they were meant for, and
/// a local server can't send a request off this machine in the clear.
pub fn api_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let hops = attempt.previous().len();
        let why = attempt
            .previous()
            .first()
            .and_then(|from| redirect_refused(from, attempt.url(), hops));
        match why {
            Some(why) => attempt.error(why),
            None => attempt.follow(),
        }
    })
}

/// How one endpoint is reached.
pub enum Route {
    /// Directly, staying on this machine.
    Loopback {
        /// `localhost` pinned to these addresses (each tried in turn).
        pin: Option<(String, Vec<SocketAddr>)>,
        /// Built on first use.
        client: OnceCell<reqwest::Client>,
    },
    /// Directly on the local network (`local = true`).
    Lan {
        /// Built on first use.
        client: OnceCell<reqwest::Client>,
        /// The session's offline mode: the local network is off then too.
        offline: Arc<AtomicBool>,
        /// The host, when it isn't on the local network at all (`local =
        /// true` on a public address, allowed only with `--direct`):
        /// labelled "direct to HOST", in the warning colour.
        public: Option<String>,
    },
    /// The cloud way: VPN, Tor, or direct if asked.
    Cloud(Arc<Network>),
}

/// The colour a route is shown in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Private: local, VPN, Tor.
    Normal,
    /// In the clear: direct.
    Warning,
}

impl Route {
    /// The route for an endpoint at `url`; `local`: the provider's `local =
    /// true` (and `name`, for the hint).
    pub async fn for_url(
        url: &str,
        local: bool,
        name: &str,
        network: &Arc<Network>,
    ) -> Result<Route, String> {
        Route::for_url_in(url, local, &format!("providers.{name}"), network).await
    }

    /// [`Route::for_url`] for an endpoint set under `[section]` in
    /// code.toml (`mcp.servers.NAME`), named in the hint.
    pub async fn for_url_in(
        url: &str,
        local: bool,
        section: &str,
        network: &Arc<Network>,
    ) -> Result<Route, String> {
        match place(url).await? {
            Place::Loopback(pin) => {
                let (host, _) = host_port(url)?;
                Ok(Route::Loopback {
                    pin: (!pin.is_empty()).then_some((host, pin)),
                    client: OnceCell::new(),
                })
            }
            p @ (Place::Lan | Place::Internet) if local => {
                if network.is_offline() {
                    let (host, _) = host_port(url)?;
                    return Err(format!("{host} is on your local network: {OFFLINE_HINT}"));
                }
                // `local = true` is for your network: a public host would
                // be reached directly, which only `--direct` allows.
                let public = if p == Place::Internet {
                    let (host, _) = host_port(url)?;
                    if !network.is_direct() {
                        return Err(format!(
                            "{host} isn't on your local network, so `local = true` under \
                             [{section}] would connect to it directly, from your IP \
                             address. To do that, also pass --direct (or set `direct = true` in \
                             code.toml); or drop `local = true` and it goes through the VPN or \
                             Tor"
                        ));
                    }
                    Some(host)
                } else {
                    None
                };
                Ok(Route::Lan {
                    client: OnceCell::new(),
                    offline: network.offline.clone(),
                    public,
                })
            }
            Place::Lan => {
                let (host, _) = host_port(url)?;
                Err(format!(
                    "{host} is on your local network, not the internet, so it can't go \
                     through the VPN or Tor. To connect to it directly, add `local = true` \
                     under [{section}] in code.toml"
                ))
            }
            Place::Internet => {
                network.plan()?;
                Ok(Route::Cloud(network.clone()))
            }
        }
    }

    /// The HTTP client.
    pub async fn client(&self) -> Result<reqwest::Client, String> {
        match self {
            Route::Loopback { pin, client } => client
                .get_or_try_init(|| async {
                    let mut b = reqwest::Client::builder()
                        .no_proxy()
                        .redirect(api_redirects());
                    if let Some((host, addrs)) = pin {
                        b = b.resolve_to_addrs(host, addrs);
                    }
                    b.build().map_err(|e| e.to_string())
                })
                .await
                .cloned(),
            Route::Lan { offline, .. } if offline.load(Ordering::SeqCst) => {
                Err(format!("the local network: {OFFLINE_HINT}"))
            }
            Route::Lan { client, .. } => client
                .get_or_try_init(|| async {
                    reqwest::Client::builder()
                        .no_proxy()
                        .redirect(api_redirects())
                        .build()
                        .map_err(|e| e.to_string())
                })
                .await
                .cloned(),
            Route::Cloud(n) => n.cloud_client().await,
        }
    }

    /// For the status line: "local", "local (LAN)", "VPN ch", "Tor",
    /// "direct".
    pub fn label(&self) -> String {
        match self {
            Route::Loopback { .. } => "local".into(),
            Route::Lan {
                public: Some(h), ..
            } => format!("direct to {h}"),
            Route::Lan { .. } => "local (LAN)".into(),
            Route::Cloud(n) => match n.plan() {
                Ok(p) => plan_label(&p),
                Err(_) if n.is_offline() => "offline".into(),
                Err(_) => "no route".into(),
            },
        }
    }

    /// Why it can't be used now, offline mode being on (checked before a
    /// request is let through and logged): the local network and the
    /// cloud are off then; this machine isn't.
    pub fn offline(&self) -> Option<String> {
        match self {
            Route::Loopback { .. } => None,
            Route::Lan { offline, .. } => offline
                .load(Ordering::SeqCst)
                .then(|| format!("the local network: {OFFLINE_HINT}")),
            Route::Cloud(n) => n.is_offline().then(|| OFFLINE_HINT.to_string()),
        }
    }

    /// Its colour.
    pub fn tone(&self) -> Tone {
        match self {
            Route::Cloud(n) if n.is_direct() => Tone::Warning,
            Route::Lan {
                public: Some(_), ..
            } => Tone::Warning,
            _ => Tone::Normal,
        }
    }
}

/// A plan's name for the status line.
pub fn plan_label(p: &CloudPlan) -> String {
    match p {
        CloudPlan::Vpn(c) if c.is_empty() => "VPN".into(),
        CloudPlan::Vpn(c) => format!("VPN {}", c.join(",")),
        CloudPlan::Tor => "Tor".into(),
        CloudPlan::Direct => "direct".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(direct: bool) -> Arc<Network> {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: VpnArgs,
            #[command(flatten)]
            tor: TorArgs,
        }
        let a = A::try_parse_from(["x"]).unwrap();
        Network::new(direct, a.vpn, a.tor)
    }

    #[test]
    fn never_direct_unless_asked() {
        let none = || Err("no VPN configured: set ...".to_string());
        assert_eq!(
            plan(false, false, none(), false, true, &[]),
            Ok(CloudPlan::Tor)
        );
        assert_eq!(
            plan(true, false, none(), false, true, &[]),
            Ok(CloudPlan::Direct)
        );
        let e = plan(false, false, none(), false, false, &[]).unwrap_err();
        assert!(
            e.contains("--direct") && e.contains("CLOAK_CODE_DIRECT"),
            "{e}"
        );
        let e = plan(false, false, none(), true, true, &[]).unwrap_err();
        assert!(e.contains("decrypted") && e.contains("--direct"), "{e}");
        assert_eq!(
            plan(false, false, Ok(()), false, true, &["ch".into()]),
            Ok(CloudPlan::Vpn(vec!["ch".into()]))
        );
        assert_eq!(
            plan(false, true, Ok(()), false, true, &[]),
            Ok(CloudPlan::Tor)
        );
        assert_eq!(
            plan(false, false, Err("bad key".into()), false, true, &[]),
            Err("bad key".into())
        );
    }

    #[test]
    fn urls() {
        assert_eq!(
            host_port("http://127.0.0.1:11434/v1").unwrap(),
            ("127.0.0.1".into(), 11434)
        );
        assert_eq!(
            host_port("https://api.anthropic.com").unwrap(),
            ("api.anthropic.com".into(), 443)
        );
        assert_eq!(
            host_port("http://[::1]:8080/x").unwrap(),
            ("::1".into(), 8080)
        );
        assert!(host_port("api.example.com").is_err());
    }

    #[tokio::test]
    async fn loopback_is_direct_without_opt_in() {
        let n = network(false);
        for url in [
            "http://127.0.0.1:11434/v1",
            "http://127.8.9.10/v1",
            "http://[::1]:1234",
        ] {
            let r = Route::for_url(url, false, "ollama", &n).await.unwrap();
            assert!(matches!(r, Route::Loopback { pin: None, .. }), "{url}");
            assert_eq!(r.label(), "local");
            assert_eq!(r.tone(), Tone::Normal);
        }
    }

    /// A provider at `http://localhost:PORT/v1` whose server listens on
    /// IPv4 only is reached, whatever order the system would list ::1
    /// and 127.0.0.1 in (curl tries both; so does cloak).
    #[tokio::test]
    async fn localhost_reaches_an_ipv4_only_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Nothing on ::1 at this port (where there's IPv6 at all).
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let n = network(false);
        let base = format!("http://localhost:{port}/v1");
        let r = Route::for_url(&base, false, "llama", &n).await.unwrap();
        let Route::Loopback {
            pin: Some((_, addrs)),
            ..
        } = &r
        else {
            panic!("localhost isn't pinned to loopback");
        };
        assert_eq!(addrs.len(), 2);
        let client = r.client().await.unwrap();
        let ok = client.get(format!("{base}/models")).send().await.unwrap();
        assert_eq!(ok.status(), 200);
        assert_eq!(ok.text().await.unwrap(), "ok");
    }

    /// A local server's redirect off the machine isn't followed (that
    /// request would go out directly): it's an error naming the target.
    #[tokio::test]
    async fn local_redirects_stay_local() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let answer = if req.starts_with("GET /here") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_string()
                } else if req.starts_with("GET /same") {
                    format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{port}/here\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://api.invalid:9/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
        let n = network(false);
        let base = format!("http://127.0.0.1:{port}");
        let r = Route::for_url(&base, false, "ollama", &n).await.unwrap();
        let client = r.client().await.unwrap();
        let off = client.get(format!("{base}/away")).send().await.unwrap_err();
        let why = crate::model::transport::chain(&off);
        assert!(why.contains("http://api.invalid:9/"), "{why}");
        let on = client.get(format!("{base}/same")).send().await.unwrap();
        assert_eq!(on.status(), 200);
    }

    #[test]
    fn localhost_must_resolve_to_loopback() {
        let lo: SocketAddr = "127.0.0.1:11434".parse().unwrap();
        let v6: SocketAddr = "[::1]:11434".parse().unwrap();
        assert_eq!(
            check_localhost("localhost", &[lo, v6]),
            Ok(Place::Loopback(vec![lo, v6]))
        );
        let evil: SocketAddr = "93.184.216.34:11434".parse().unwrap();
        let e = check_localhost("localhost", &[lo, evil]).unwrap_err();
        assert!(
            e.contains("93.184.216.34") && e.contains("isn't this machine"),
            "{e}"
        );
        assert!(check_localhost("localhost", &[]).is_err());
    }

    #[tokio::test]
    async fn localhost_resolves_here() {
        // The hosts file maps it to loopback on any sane machine.
        // RFC 6761: both loopback addresses, IPv4 first, no lookup.
        let Ok(Place::Loopback(a)) = place("http://LocalHost.:11434").await else {
            panic!("localhost isn't loopback");
        };
        assert_eq!(
            a,
            [
                "127.0.0.1:11434".parse::<SocketAddr>().unwrap(),
                "[::1]:11434".parse().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn lan_needs_local_true() {
        let n = network(false);
        for url in [
            "http://192.168.1.20:11434/v1",
            "http://10.0.0.5:8000",
            "http://gpu-box.local:1234",
            "http://[fd00::5]:80",
        ] {
            let e = Route::for_url(url, false, "lab", &n).await.err().unwrap();
            assert!(
                e.contains("local = true") && e.contains("[providers.lab]"),
                "{e}"
            );
            let r = Route::for_url(url, true, "lab", &n).await.unwrap();
            assert_eq!(r.label(), "local (LAN)");
            assert_eq!(r.tone(), Tone::Normal);
            assert!(is_lan_url(url));
        }
    }

    #[tokio::test]
    async fn local_true_on_a_public_host_is_direct_and_said() {
        // Not your network: refused unless direct is allowed, and then
        // shown as what it is.
        for url in ["http://8.8.8.8:11434/v1", "https://models.example.com/v1"] {
            assert!(!is_lan_url(url));
            let e = Route::for_url(url, true, "lab", &network(false))
                .await
                .err()
                .unwrap();
            assert!(
                e.contains("isn't on your local network") && e.contains("--direct"),
                "{e}"
            );
            let r = Route::for_url(url, true, "lab", &network(true))
                .await
                .unwrap();
            assert!(r.label().starts_with("direct to "), "{}", r.label());
            assert_eq!(r.tone(), Tone::Warning);
        }
    }

    #[tokio::test]
    async fn cloud_direct_is_a_warning() {
        let r = Route::for_url(
            "https://api.anthropic.com",
            false,
            "anthropic",
            &network(true),
        )
        .await
        .unwrap();
        assert_eq!(r.label(), "direct");
        assert_eq!(r.tone(), Tone::Warning);
    }

    #[test]
    fn lan_addresses() {
        for a in [
            "192.168.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "fe80::1",
            "fc00::1",
        ] {
            assert!(is_lan(a.parse().unwrap()), "{a}");
        }
        for a in ["1.1.1.1", "2606:4700::1111", "100.128.0.1"] {
            assert!(!is_lan(a.parse().unwrap()), "{a}");
        }
    }

    /// `/route`: switching a running session's network in place, with a
    /// fake network (no VPN set up, so the VPN is refused rather than
    /// falling back).
    #[tokio::test]
    async fn route_switches_in_place() {
        let n = network(false);
        let g = n.generation();
        // The VPN isn't set up here: refused, the way unchanged.
        assert!(n.route_to(&CloudPlan::Vpn(vec!["se".into()])).is_err());
        assert_eq!(n.generation(), g);
        // Direct, only as an explicit choice: never for a subagent.
        assert!(n.rerouted(&CloudPlan::Direct).is_err());
        let d = n.route_to(&CloudPlan::Direct).unwrap();
        n.adopt(&d);
        assert!(n.is_direct());
        assert_eq!(n.plan(), Ok(CloudPlan::Direct));
        assert!(n.generation() > g);
        #[cfg(feature = "tor")]
        {
            n.adopt(&n.route_to(&CloudPlan::Tor).unwrap());
            assert_eq!(n.plan(), Ok(CloudPlan::Tor));
            assert!(!n.is_direct());
        }
        // Offline mode is shared with a switched-to network and outlasts
        // the switch: nothing is planned while it's on.
        let other = n.route_to(&CloudPlan::Direct).unwrap();
        n.set_offline(true);
        assert!(other.is_offline());
        assert!(other.plan().unwrap_err().contains("offline"));
        n.adopt(&other);
        assert!(n.plan().is_err() && n.connector().await.is_err());
        assert_eq!(n.plan_online(), Ok(CloudPlan::Direct));
        // The local network is off too.
        let r = Route::for_url("http://192.168.1.2:11434/v1", true, "m", &n).await;
        assert!(r.is_err() || r.unwrap().offline().is_some());
        n.set_offline(false);
        assert_eq!(n.plan(), Ok(CloudPlan::Direct));
    }
}
