use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use boringtun::x25519::{PublicKey, StaticSecret};
use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Error, Key, Result, WireGuard};

/// Exchanges a PIA username and password for a token valid 24 hours
/// (`get_token.sh` in <https://github.com/pia-foss/manual-connections>).
const TOKEN_URL: &str = "https://www.privateinternetaccess.com/api/client/v2/token";

/// PIA's public server list (`get_region.sh`). The first line is JSON; a
/// signature follows it.
const SERVERS_URL: &str = "https://serverlist.piaservers.net/vpninfo/servers/v6";

/// The CA that signs the certificates of PIA's WireGuard API servers
/// (`ca.rsa.4096.crt` from pia-foss/manual-connections, MIT licence).
const CA: &str = include_str!("pia_ca.rsa.4096.crt");

/// Port of the WireGuard key API on every PIA WireGuard server.
const ADD_KEY_PORT: u16 = 1337;

/// Private Internet Access over WireGuard.
///
/// PIA has no static WireGuard configs: each key is registered on one server
/// through that server's API. This provider does what PIA's official
/// `manual-connections` scripts do, when it loads:
///
/// 1. log in with your PIA username (`p1234567`) and password to get a token;
/// 2. fetch the public server list;
/// 3. for one WireGuard server in each selected region, generate a fresh key
///    pair and register the public key at `https://<server>:1337/addKey`
///    (TLS checked against PIA's own CA), which returns the server's key and
///    port and our in-tunnel address and DNS.
///
/// That is one request per region (about 200 without a
/// [`country`](Self::country) filter), each time the client is built. Regions
/// whose server does not answer are skipped with a warning.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::provider::Pia;
///
/// // Registers a fresh key on one server per region at build time; keep it small.
/// let pia = Pia::new("p1234567", "<password>").country("DE").country("NL");
/// ```
#[derive(Clone)]
pub struct Pia {
    username: String,
    password: String,
    countries: Vec<String>,
    port_forward_only: bool,
}

impl fmt::Debug for Pia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pia")
            .field("username", &self.username)
            .field("countries", &self.countries)
            .field("port_forward_only", &self.port_forward_only)
            .finish_non_exhaustive()
    }
}

impl Pia {
    /// Your PIA account username (e.g. `p1234567`) and password.
    pub fn new(username: &str, password: &str) -> Self {
        Pia {
            username: username.trim().to_string(),
            password: password.to_string(),
            countries: Vec::new(),
            port_forward_only: false,
        }
    }

    /// Only use regions in these countries (ISO codes, e.g. `"DE"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// Only use regions that support port forwarding.
    pub fn port_forward_only(mut self) -> Self {
        self.port_forward_only = true;
        self
    }

    /// The WireGuard server to register with in each selected region.
    pub(crate) fn select(&self, list: ServerList) -> Vec<(Region, Server)> {
        list.regions
            .into_iter()
            .filter(|r| !r.offline && (!self.port_forward_only || r.port_forward))
            .filter(|r| country_matches(&self.countries, Some(&iso_country(&r.country))))
            .filter_map(|mut r| {
                let server = std::mem::take(&mut r.servers.wg).into_iter().next()?;
                Some((r, server))
            })
            .collect()
    }

    async fn token(&self, http: &reqwest::Client) -> Result<String> {
        // The official script posts multipart form data (`curl --form`).
        let boundary = format!("cloak{:016x}", rand::random::<u64>());
        let mut body = String::new();
        for (name, value) in [("username", &self.username), ("password", &self.password)] {
            body.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            ));
        }
        body.push_str(&format!("--{boundary}--\r\n"));
        let response = http
            .post(TOKEN_URL)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(Error::Config(format!(
                "PIA login failed ({}): check the username and password",
                response.status()
            )));
        }
        let token: Token = response.json().await?;
        Ok(token.token)
    }
}

/// An HTTP client for the WireGuard key API of these servers: trusts only
/// PIA's CA, and reaches each server by its certificate name (`cn`) at its
/// IP (through `fetch`'s tunnel, if any). Servers without an IP must have
/// been left out: their names would be looked up.
fn add_key_client(fetch: &Fetch, servers: &[(Region, Server)]) -> Result<reqwest::Client> {
    let ca = reqwest::Certificate::from_pem(CA.as_bytes())?;
    let mut builder = reqwest::Client::builder()
        .tls_certs_only([ca])
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15));
    for (_, server) in servers {
        if let Ok(ip) = server.ip.parse::<IpAddr>() {
            builder = builder.resolve(&server.cn, SocketAddr::new(ip, ADD_KEY_PORT));
        }
    }
    fetch.client_by_address(builder)
}

/// Registers a fresh key on one server (`connect_to_wireguard_with_token.sh`).
async fn add_key(
    client: &reqwest::Client,
    token: &str,
    region: &Region,
    server: &Server,
) -> Result<Endpoint> {
    let secret_bytes: [u8; 32] = rand::random();
    let public = PublicKey::from(&StaticSecret::from(secret_bytes));
    let public = Key::from_bytes(public.to_bytes()).to_base64();
    let url = reqwest::Url::parse_with_params(
        &format!("https://{}:{ADD_KEY_PORT}/addKey", server.cn),
        [("pt", token), ("pubkey", public.as_str())],
    )
    .map_err(|e| Error::Config(format!("PIA server name `{}`: {e}", server.cn)))?;
    // Errors come back as JSON with a non-OK status (and HTTP 401), so read
    // the body either way.
    let reply: AddKey = client.get(url).send().await?.json().await?;
    if reply.status != "OK" {
        return Err(Error::Config(format!(
            "PIA {} ({}): {}",
            region.name,
            server.cn,
            reply.message.as_deref().unwrap_or(&reply.status)
        )));
    }
    let bad = |what: &str| Error::Config(format!("PIA {}: invalid {what} in reply", server.cn));
    let ip: IpAddr = server.ip.parse().map_err(|_| bad("server IP"))?;
    Ok(Endpoint {
        provider: "pia".into(),
        name: format!("{} ({})", region.name, server.cn),
        country: Some(iso_country(&region.country)),
        city: None,
        wireguard: WireGuard {
            private_key: Key::from_bytes(secret_bytes),
            peer_public_key: reply.server_key.parse()?,
            preshared_key: None,
            server: SocketAddr::new(ip, reply.server_port),
            addresses: parse_addresses("PIA", &reply.peer_ip).map_err(|_| bad("peer_ip"))?,
            dns: reply
                .dns_servers
                .iter()
                .filter_map(|d| d.parse().ok())
                .collect(),
            mtu: 1420,
            keepalive: Some(25),
            obfuscation: Default::default(),
            quantum: Default::default(),
        },
    })
}

impl Provider for Pia {
    fn name(&self) -> Option<&str> {
        Some("pia")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let token = self.token(fetch.http()).await?;
            let text = fetch.text("pia", SERVERS_URL).await?;
            let list: ServerList = serde_json::from_str(text.lines().next().unwrap_or(""))
                .map_err(|e| Error::Config(format!("PIA server list: {e}")))?;
            let mut servers = self.select(list);
            servers.retain(|(_, s)| s.ip.parse::<IpAddr>().is_ok());
            let client = add_key_client(fetch, &servers)?;

            let mut tasks = tokio::task::JoinSet::new();
            for (region, server) in servers {
                let (client, token) = (client.clone(), token.clone());
                tasks.spawn(async move { add_key(&client, &token, &region, &server).await });
            }
            let mut endpoints = Vec::new();
            let mut first_error = None;
            while let Some(joined) = tasks.join_next().await {
                match joined {
                    Ok(Ok(endpoint)) => endpoints.push(endpoint),
                    Ok(Err(e)) => {
                        tracing::warn!("skipping PIA region: {e}");
                        first_error.get_or_insert(e);
                    }
                    Err(e) => tracing::warn!("PIA key registration task failed: {e}"),
                }
            }
            match (endpoints.is_empty(), first_error) {
                (true, Some(e)) => Err(e),
                _ => {
                    endpoints.sort_by(|a, b| a.name.cmp(&b.name));
                    Ok(endpoints)
                }
            }
        })
    }
}

#[derive(Deserialize)]
struct Token {
    token: String,
}

#[derive(Deserialize)]
pub(crate) struct ServerList {
    regions: Vec<Region>,
}

#[derive(Deserialize)]
pub(crate) struct Region {
    name: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    port_forward: bool,
    #[serde(default)]
    servers: Servers,
}

#[derive(Deserialize, Default)]
struct Servers {
    #[serde(default)]
    wg: Vec<Server>,
}

#[derive(Deserialize)]
pub(crate) struct Server {
    ip: String,
    cn: String,
}

#[derive(Deserialize)]
struct AddKey {
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    server_key: String,
    #[serde(default)]
    server_port: u16,
    #[serde(default)]
    peer_ip: String,
    #[serde(default)]
    dns_servers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{"groups":{"wg":[{"name":"wireguard","ports":[1337]}]},"regions":[
      {"id":"al","name":"Albania","country":"AL","auto_region":true,"dns":"albania.pvt.site","port_forward":true,"geo":false,"offline":false,"servers":{"meta":[{"ip":"31.171.155.145","cn":"Server-12197-7a"}],"wg":[{"ip":"31.171.155.158","cn":"Server-12197-7a"},{"ip":"31.171.155.151","cn":"Server-12196-6a"}]}},
      {"id":"uk","name":"UK London","country":"GB","port_forward":false,"offline":false,"servers":{"wg":[{"ip":"192.0.2.1","cn":"london401"}]}},
      {"id":"de","name":"DE Berlin","country":"DE","port_forward":true,"offline":true,"servers":{"wg":[{"ip":"192.0.2.2","cn":"berlin1"}]}},
      {"id":"x","name":"No WireGuard","country":"FR","servers":{"ovpnudp":[{"ip":"192.0.2.3","cn":"x"}]}}
    ]}"#;

    fn names(pia: &Pia) -> Vec<String> {
        pia.select(serde_json::from_str(JSON).unwrap())
            .into_iter()
            .map(|(_, s)| s.cn)
            .collect()
    }

    #[test]
    fn one_wireguard_server_per_online_region() {
        let pia = Pia::new("p1234567", "pw");
        assert_eq!(names(&pia), ["Server-12197-7a", "london401"]);
        assert_eq!(names(&pia.clone().port_forward_only()), ["Server-12197-7a"]);
        assert_eq!(names(&pia.country("gb")), ["london401"]);
    }

    #[test]
    fn debug_hides_password() {
        assert!(!format!("{:?}", Pia::new("p1", "hunter2")).contains("hunter2"));
    }

    #[test]
    fn ca_parses() {
        reqwest::Certificate::from_pem(CA.as_bytes()).unwrap();
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let text = reqwest::get(SERVERS_URL)
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let list: ServerList = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let servers = Pia::new("x", "y").select(list);
        assert!(servers.len() > 100, "{}", servers.len());
    }

    /// Reaches the key API of live servers over TLS pinned to PIA's CA, with a
    /// bogus token: the server must answer (not a TLS or connect error) and
    /// refuse the login.
    #[tokio::test]
    #[ignore = "network"]
    async fn add_key_api_answers() {
        let text = reqwest::get(SERVERS_URL)
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let list: ServerList = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let servers = Pia::new("x", "y").country("US").select(list);
        let client = add_key_client(&Fetch::direct(None).unwrap(), &servers).unwrap();
        let mut errors = Vec::new();
        for (region, server) in servers.iter().take(10) {
            match add_key(&client, "invalid-token", region, server).await {
                Err(Error::Config(msg)) if msg.contains("Login failed") => return,
                other => errors.push(format!("{}: {:?}", server.cn, other.map(|e| e.name))),
            }
        }
        panic!("no PIA server refused the token cleanly: {errors:#?}");
    }
}
