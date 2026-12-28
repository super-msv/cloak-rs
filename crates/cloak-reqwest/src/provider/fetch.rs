//! How providers reach their APIs, and the cache of public server lists.
//!
//! Server lists are public and change slowly, so they are kept on disk
//! (see [`cache_dir`]) and reused: a run only fetches one when there is no
//! copy yet. A copy older than [`FRESH`] is still used, and refreshed
//! through the VPN once its tunnels are up (see
//! [`ClientBuilder`](crate::ClientBuilder)), so after the first run your
//! address isn't shown to the provider's API again. Logins and keys
//! (NordVPN's credentials, PIA's token and key registration) are never
//! cached.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::de::DeserializeOwned;

use crate::doh::{BootstrapDns, Names};
use crate::socks::{SocksAuth, SocksServer};
use crate::{Error, Result};

/// A cached server list younger than this is used without asking.
pub const FRESH: Duration = Duration::from_secs(12 * 3600);
/// A cached server list older than this is refreshed before the client is
/// ready (through the VPN); a younger one in the background.
pub const STALE: Duration = Duration::from_secs(3 * 24 * 3600);
/// How long an API call may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Where server lists are cached: `$CLOAK_CACHE_DIR/servers`, else
/// `$XDG_CACHE_HOME/cloak/servers`, else `~/.cache/cloak/servers` (on
/// Windows, `%LOCALAPPDATA%\cloak\servers`): `servers` in
/// [`cloak_policy::cache_root`], next to the blocklists.
pub fn cache_dir() -> Option<PathBuf> {
    cloak_policy::cache_root().map(|d| d.join("servers"))
}

/// A server list to fetch again later: its cache name and URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stale {
    pub name: String,
    pub url: String,
    /// Older than [`STALE`]: refresh before going on.
    pub urgent: bool,
}

/// What a provider uses to reach its API: a plain HTTP client, which goes
/// directly or through a tunnel (for multihop, the exit providers' calls
/// go through the entry), and the server-list cache.
pub struct Fetch {
    http: reqwest::Client,
    /// The local SOCKS proxy calls go through: into a tunnel, or around a
    /// kill switch ([`Bootstrap`](crate::Bootstrap)).
    proxy: Option<(Arc<SocksServer>, SocksAuth)>,
    tunnelled: bool,
    /// Where server names are looked up, around a kill switch.
    bootstrap: Option<crate::Bootstrap>,
    /// How names are looked up otherwise: over DNS over HTTPS, unless the
    /// system's resolver was asked for.
    names: Names,
    cache: Option<PathBuf>,
    /// Lists served from a stale copy, to refresh.
    stale: Mutex<Vec<Stale>>,
}

impl Fetch {
    /// Straight from this machine, with server lists cached in `cache`.
    /// Names are looked up over DNS over HTTPS to the default resolvers;
    /// see [`direct_with`](Self::direct_with).
    pub fn direct(cache: Option<PathBuf>) -> Result<Fetch> {
        Fetch::direct_with(cache, &BootstrapDns::default())
    }

    /// Straight from this machine, names looked up as `dns` says.
    pub fn direct_with(cache: Option<PathBuf>, dns: &BootstrapDns) -> Result<Fetch> {
        let names = Names::new(dns)?;
        // `no_proxy`: provider logins must not go to an inherited HTTPS_PROXY.
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(names.resolver())
            .timeout(TIMEOUT)
            .build()?;
        Ok(Fetch {
            http,
            proxy: None,
            tunnelled: false,
            bootstrap: None,
            names,
            cache,
            stale: Mutex::default(),
        })
    }

    /// From this machine, around a system-wide VPN route and its kill
    /// switch: see [`Bootstrap`](crate::Bootstrap).
    pub async fn bootstrapped(
        bootstrap: &crate::Bootstrap,
        cache: Option<PathBuf>,
    ) -> Result<Fetch> {
        let (server, auth) = bootstrap.serve().await?;
        let mut fetch =
            Fetch::via_proxy(server, auth, cache, Names::new(bootstrap.lookup_mode())?)?;
        fetch.tunnelled = false;
        fetch.bootstrap = Some(bootstrap.clone());
        Ok(fetch)
    }

    /// Through `connector`'s tunnels, with server lists cached in `cache`.
    pub async fn through(connector: &crate::Connector, cache: Option<PathBuf>) -> Result<Fetch> {
        let auth = SocksAuth::random();
        let server = connector
            .serve_socks(
                (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                Some(auth.clone()),
            )
            .await?;
        Fetch::via_proxy(server, auth, cache, Names::new(&BootstrapDns::default())?)
    }

    /// Through a local SOCKS proxy that resolves names itself. `names`
    /// looks up servers' names outside it.
    fn via_proxy(
        server: SocksServer,
        auth: SocksAuth,
        cache: Option<PathBuf>,
        names: Names,
    ) -> Result<Fetch> {
        let proxy = reqwest::Proxy::all(format!("socks5h://{}", server.addr()))?
            .basic_auth(&auth.username, &auth.password);
        let http = reqwest::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .timeout(TIMEOUT)
            .build()?;
        Ok(Fetch {
            http,
            proxy: Some((Arc::new(server), auth)),
            tunnelled: true,
            bootstrap: None,
            names,
            cache,
            stale: Mutex::default(),
        })
    }

    /// Looks server names up with `bootstrap` (around a kill switch), or
    /// as `dns` says.
    pub(crate) fn resolving_with(
        mut self,
        bootstrap: Option<crate::Bootstrap>,
        dns: &BootstrapDns,
    ) -> Result<Fetch> {
        self.names = Names::new(match &bootstrap {
            Some(b) => b.lookup_mode(),
            None => dns,
        })?;
        self.bootstrap = bootstrap;
        Ok(self)
    }

    /// Whether calls go through a tunnel.
    pub fn is_tunnelled(&self) -> bool {
        self.tunnelled
    }

    /// Resolves VPN servers' hostnames (outside any tunnel, like `wg-quick`
    /// does), concurrently: over DNS over HTTPS (around the kill switch
    /// when there's a bootstrap), or, only when asked for, in the clear.
    /// Prefers an IPv4 address. Names that do not resolve are left out,
    /// with a warning.
    pub(crate) async fn resolve_hosts(
        &self,
        hosts: impl IntoIterator<Item = String>,
    ) -> std::collections::HashMap<String, std::net::IpAddr> {
        let lookup = match &self.bootstrap {
            Some(b) => super::Lookup::Bootstrap(b.clone()),
            None => super::Lookup::Names(self.names.clone()),
        };
        super::resolve_hosts_with(hosts, lookup).await
    }

    /// The HTTP client for API calls (logins, keys): not cached.
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// A client of the caller's own making, sent the same way as
    /// [`http`](Self::http). Names are looked up on this machine, with the
    /// builder's `resolve` overrides (give one for every name it will
    /// use), and only the address goes to the tunnel.
    pub fn client_by_address(&self, builder: reqwest::ClientBuilder) -> Result<reqwest::Client> {
        // A name without an override is looked up as the others are, never
        // with the system's resolver unasked.
        let builder = builder.no_proxy().dns_resolver(self.names.resolver());
        Ok(match &self.proxy {
            Some((server, auth)) => builder
                .proxy(
                    reqwest::Proxy::all(format!("socks5://{}", server.addr()))?
                        .basic_auth(&auth.username, &auth.password),
                )
                .build()?,
            None => builder.build()?,
        })
    }

    /// A public server list as JSON, from the cache when there is a copy;
    /// see [`text`](Self::text).
    pub async fn json<T: DeserializeOwned>(&self, name: &str, url: &str) -> Result<T> {
        let text = self.text(name, url).await?;
        serde_json::from_str(&text).map_err(|e| {
            // A bad copy isn't used again.
            self.forget(name);
            Error::Config(format!("{name} server list: {e}"))
        })
    }

    /// A public server list: the cached copy named `name` if there is one
    /// (remembered for a refresh when stale), else fetched from `url` and
    /// cached.
    pub async fn text(&self, name: &str, url: &str) -> Result<String> {
        if let Some((text, age)) = self.cache.as_deref().and_then(|d| read(d, name)) {
            if age >= FRESH {
                self.stale.lock().unwrap().push(Stale {
                    name: name.into(),
                    url: url.into(),
                    urgent: age >= STALE,
                });
            }
            return Ok(text);
        }
        self.refresh(name, url).await
    }

    /// Fetches `url` and caches it as `name`.
    pub async fn refresh(&self, name: &str, url: &str) -> Result<String> {
        let text = self
            .http
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        if let Some(dir) = &self.cache
            && let Err(e) = write(dir, name, &text)
        {
            tracing::debug!("caching the {name} server list: {e}");
        }
        Ok(text)
    }

    /// The lists served from stale copies so far.
    pub(crate) fn take_stale(&self) -> Vec<Stale> {
        std::mem::take(&mut self.stale.lock().unwrap())
    }

    fn forget(&self, name: &str) {
        if let Some(dir) = &self.cache {
            let _ = std::fs::remove_file(path(dir, name));
        }
    }
}

/// A cache name for a list at a URL of the user's choosing.
pub(crate) fn named_after(prefix: &str, url: &str) -> String {
    // FNV-1a: stable across Rust versions, unlike DefaultHasher.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in url.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{prefix}-{h:016x}")
}

fn path(dir: &Path, name: &str) -> PathBuf {
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    dir.join(format!("{name}.json"))
}

/// The cached copy and its age.
fn read(dir: &Path, name: &str) -> Option<(String, Duration)> {
    let path = path(dir, name);
    let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
    let age = SystemTime::now()
        .duration_since(modified)
        .unwrap_or(Duration::ZERO);
    let text = std::fs::read_to_string(&path).ok()?;
    (!text.is_empty()).then_some((text, age))
}

/// Writes a copy whole or not at all. The temporary file is made new (a
/// link already there is never followed), and the rename replaces the
/// name itself, not what a link there points to.
fn write(dir: &Path, name: &str, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    std::fs::create_dir_all(dir)?;
    let path = path(dir, name);
    let tmp = path.with_extension(format!("tmp{:x}", rand::random::<u64>()));
    std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Fetches the stale lists again through `connector` (the VPN), keeping
/// the old copies if that fails.
pub(crate) async fn refresh_through(
    connector: &crate::Connector,
    cache: Option<PathBuf>,
    stale: Vec<Stale>,
) {
    let fetch = match Fetch::through(connector, cache).await {
        Ok(f) => f,
        Err(e) => {
            tracing::debug!("refreshing server lists: {e}");
            return;
        }
    };
    for s in stale {
        match fetch.refresh(&s.name, &s.url).await {
            Ok(_) => tracing::debug!("refreshed the {} server list through the VPN", s.name),
            Err(e) => tracing::debug!("refreshing the {} server list: {e}", s.name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("cloak-servers-{:x}", rand::random::<u64>()))
    }

    fn age(dir: &Path, name: &str, by: Duration) {
        let file = std::fs::File::options()
            .write(true)
            .open(path(dir, name))
            .unwrap();
        file.set_modified(SystemTime::now() - by).unwrap();
    }

    /// A cached list is used without the network (the URL here can't be
    /// reached), whatever its age; a stale one is noted for a refresh.
    #[tokio::test]
    async fn cached_lists_are_used_and_stale_ones_noted() {
        let dir = temp();
        write(&dir, "mullvad", r#"{"a":1}"#).unwrap();
        let fetch = Fetch::direct(Some(dir.clone())).unwrap();
        let unreachable = "http://127.0.0.1:9/list";
        let v: serde_json::Value = fetch.json("mullvad", unreachable).await.unwrap();
        assert_eq!(v["a"], 1);
        assert!(fetch.take_stale().is_empty());

        age(&dir, "mullvad", FRESH + Duration::from_secs(60));
        fetch.text("mullvad", unreachable).await.unwrap();
        let stale = fetch.take_stale();
        assert_eq!(stale.len(), 1);
        assert!(!stale[0].urgent);

        age(&dir, "mullvad", STALE + Duration::from_secs(60));
        fetch.text("mullvad", unreachable).await.unwrap();
        assert!(fetch.take_stale()[0].urgent);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a copy the list is fetched and cached; a failed fetch is an
    /// error; a copy that doesn't parse is dropped.
    #[tokio::test]
    async fn missing_lists_are_fetched_and_cached() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = temp();
        let fetch = Fetch::direct(Some(dir.clone())).unwrap();
        assert!(fetch.text("x", "http://127.0.0.1:9/list").await.is_err());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = r#"{"servers":[]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(reply.as_bytes()).await.unwrap();
        });
        let v: serde_json::Value = fetch.json("ivpn", &url).await.unwrap();
        assert!(v["servers"].is_array());
        assert!(read(&dir, "ivpn").is_some());
        // Now from the cache: the server is gone.
        let _: serde_json::Value = fetch.json("ivpn", &url).await.unwrap();

        write(&dir, "bad", "not json").unwrap();
        assert!(fetch.json::<serde_json::Value>("bad", &url).await.is_err());
        assert!(read(&dir, "bad").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_names_stay_in_the_directory() {
        let dir = Path::new("/c");
        assert_eq!(
            path(dir, "windscribe-free"),
            Path::new("/c/windscribe-free.json")
        );
        assert_eq!(path(dir, "../x"), Path::new("/c/___x.json"));
    }
}
