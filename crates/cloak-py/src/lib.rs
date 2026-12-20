//! The compiled core of the `cloak` Python package (`cloak._cloak`). The
//! Python layer in `python/cloak` adds the friendly API on top.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use cloak_reqwest::cli::VpnArgs;
use cloak_reqwest::{Connector, Impersonate, SocksAuth, SocksServer};
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use tokio::runtime::Runtime;

mod agents;
mod send;
mod web;

create_exception!(
    _cloak,
    CloakError,
    PyException,
    "Base class of every cloak error."
);
create_exception!(
    _cloak,
    ConfigError,
    CloakError,
    "The VPN options are invalid or missing."
);
create_exception!(
    _cloak,
    VpnError,
    CloakError,
    "No working VPN tunnel could be established: the VPN side failed."
);
create_exception!(
    _cloak,
    DestinationError,
    CloakError,
    "The VPN worked but the destination failed."
);
create_exception!(
    _cloak,
    NameNotFound,
    DestinationError,
    "The host name doesn't exist."
);
create_exception!(
    _cloak,
    ConnectionRefused,
    DestinationError,
    "The destination refused the connection."
);
create_exception!(
    _cloak,
    DestinationTimeout,
    DestinationError,
    "The destination didn't respond, over a working tunnel."
);
create_exception!(
    _cloak,
    Timeout,
    CloakError,
    "The request took longer than its timeout."
);
create_exception!(
    _cloak,
    RequestError,
    CloakError,
    "Any other failure of a request."
);

create_exception!(
    _cloak,
    RefusedUrl,
    RequestError,
    "The URL was refused: not http or https, or on this machine or a private network."
);

/// The VPN options, parsed exactly like the command-line tools' options.
#[derive(Parser)]
#[command(name = "cloak", no_binary_name = true)]
struct Options {
    #[command(flatten)]
    vpn: VpnArgs,
}

/// A pool of VPN endpoints, the local SOCKS proxy into it, and two HTTP
/// clients that use the proxy: one follows redirects (and, if asked, keeps
/// cookies), the other leaves both to its caller (the requests adapter).
#[pyclass(frozen, module = "cloak._cloak")]
struct Pool {
    runtime: Arc<Runtime>,
    connector: Connector,
    following: Http,
    manual: Http,
    impersonate: Impersonate,
    _server: SocksServer,
}

/// reqwest with rustls, or wreq looking like a browser.
enum Http {
    Plain(reqwest::Client),
    #[cfg(feature = "impersonate")]
    Browser(cloak_reqwest::BrowserClient),
}

#[pymethods]
impl Pool {
    /// `args` are command-line style options (`--country=ch`). Returns
    /// warnings about the env files as `(pool, warnings)` via `create`.
    #[new]
    #[pyo3(signature = (args, reuse_connections = false, user_agent = None, cookies = false, impersonate = None))]
    fn new(
        py: Python<'_>,
        args: Vec<String>,
        reuse_connections: bool,
        user_agent: Option<String>,
        cookies: bool,
        impersonate: Option<String>,
    ) -> PyResult<Self> {
        let options =
            Options::try_parse_from(&args).map_err(|e| ConfigError::new_err(clean_clap(&e)))?;
        let builder = options.vpn.builder().map_err(ConfigError::new_err)?;
        let impersonate = match impersonate {
            Some(name) => name.parse(),
            None => Impersonate::from_env(),
        }
        .map_err(ConfigError::new_err)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| CloakError::new_err(e.to_string()))?;

        // Random credentials, so other local programs can't use the proxy.
        let auth = SocksAuth::random();
        let (connector, server) = py
            .detach(|| {
                runtime.block_on(async {
                    let connector = builder.build_connector().await?;
                    let server = connector
                        .serve_socks((Ipv4Addr::LOCALHOST, 0).into(), Some(auth.clone()))
                        .await?;
                    Ok::<_, cloak_reqwest::Error>((connector, server))
                })
            })
            .map_err(|e| ConfigError::new_err(e.to_string()))?;

        #[cfg(feature = "impersonate")]
        if impersonate != Impersonate::None {
            let client = |follow: bool, cookies: bool| -> PyResult<Http> {
                let user_agent = user_agent.clone();
                let configure = move |mut b: cloak_reqwest::wreq::ClientBuilder| {
                    use cloak_reqwest::wreq::redirect::Policy;
                    b = b
                        .cookie_store(cookies)
                        // Browsers always ask for compressed responses.
                        .gzip(true)
                        .brotli(true)
                        .deflate(true)
                        .zstd(true)
                        .redirect(if follow {
                            Policy::default()
                        } else {
                            Policy::none()
                        });
                    if let Some(ua) = user_agent {
                        b = b.user_agent(ua);
                    }
                    if !reuse_connections {
                        // A fresh connection, and so the next VPN endpoint, per request.
                        b = b.pool_max_idle_per_host(0);
                    }
                    b
                };
                py.detach(|| runtime.block_on(connector.browser_client(impersonate, configure)))
                    .map(Http::Browser)
                    .map_err(|e| CloakError::new_err(e.to_string()))
            };
            return Ok(Pool {
                following: client(true, cookies)?,
                manual: client(false, false)?,
                runtime: Arc::new(runtime),
                connector,
                impersonate,
                _server: server,
            });
        }

        // A browser's, never this package's name and version.
        let user_agent =
            user_agent.unwrap_or_else(|| cloak_reqwest::persona::BROWSER_UA.to_string());
        let client = |follow: bool, cookies: bool| -> PyResult<Http> {
            let proxy = reqwest::Proxy::all(format!("socks5h://{}", server.addr()))
                .map_err(|e| CloakError::new_err(e.to_string()))?
                .basic_auth(&auth.username, &auth.password);
            let mut b = reqwest::Client::builder()
                // `no_proxy` drops system proxies, so nothing bypasses the VPN.
                .no_proxy()
                .proxy(proxy)
                .user_agent(user_agent.clone())
                .cookie_store(cookies)
                .redirect(if follow {
                    reqwest::redirect::Policy::default()
                } else {
                    reqwest::redirect::Policy::none()
                });
            if !reuse_connections {
                // A fresh connection, and so a fresh pick (unless sticky), per request.
                b = b.pool_max_idle_per_host(0);
            }
            b.build()
                .map(Http::Plain)
                .map_err(|e| CloakError::new_err(e.to_string()))
        };
        Ok(Pool {
            following: client(true, cookies)?,
            manual: client(false, false)?,
            runtime: Arc::new(runtime),
            connector,
            impersonate,
            _server: server,
        })
    }

    /// The browser requests look like (`chrome`, `firefox`), or `none`.
    #[getter]
    fn impersonate(&self) -> String {
        self.impersonate.to_string()
    }

    /// Sends one request; the GIL is released while it runs.
    #[pyo3(signature = (method, url, headers, body, timeout, follow_redirects = true))]
    #[allow(clippy::too_many_arguments)]
    fn request(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout: Option<f64>,
        follow_redirects: bool,
    ) -> PyResult<Response> {
        let method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .map_err(|_| ConfigError::new_err(format!("invalid HTTP method `{method}`")))?;
        let client = if follow_redirects {
            &self.following
        } else {
            &self.manual
        };
        let timeout = timeout
            .map(|t| {
                Duration::try_from_secs_f64(t)
                    .map_err(|_| ConfigError::new_err("timeout must be a positive number"))
            })
            .transpose()?;

        // Both clients' builders and responses have the same shape.
        macro_rules! send {
            ($client:expr, $url:ident, $error:ty) => {{
                let mut request = $client.request(method, url);
                for (name, value) in headers {
                    request = request.header(name, value);
                }
                if let Some(body) = body {
                    request = request.body(body);
                }
                if let Some(t) = timeout {
                    request = request.timeout(t);
                }
                py.detach(|| {
                    self.runtime.block_on(async {
                        let response = request.send().await?;
                        let status = response.status();
                        let url = response.$url().to_string();
                        let headers = response
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into())
                            })
                            .collect();
                        let content = response.bytes().await?.to_vec();
                        Ok::<_, $error>(Response {
                            status: status.as_u16(),
                            reason: status.canonical_reason().unwrap_or("").to_string(),
                            url,
                            headers,
                            content,
                        })
                    })
                })
                .map_err(|e| request_error(e.to_string(), &e, e.is_timeout()))
            }};
        }
        match client {
            Http::Plain(c) => send!(c, url, reqwest::Error),
            #[cfg(feature = "impersonate")]
            Http::Browser(c) => send!(c, uri, cloak_reqwest::wreq::Error),
        }
    }

    /// Every endpoint in the pool, as dicts.
    fn endpoints<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        self.connector
            .endpoints()
            .iter()
            .map(|e| {
                let d = PyDict::new(py);
                d.set_item("provider", &e.provider)?;
                d.set_item("name", &e.name)?;
                d.set_item("country", &e.country)?;
                d.set_item("city", &e.city)?;
                d.set_item("server", e.wireguard.remote_label())?;
                Ok(d)
            })
            .collect()
    }

    /// Starts a SOCKS5 proxy on localhost into the pool. `port` 0 picks a
    /// free one. Random credentials keep other local programs out.
    #[pyo3(signature = (port = 0))]
    fn proxy(&self, py: Python<'_>, port: u16) -> PyResult<Proxy> {
        let auth = SocksAuth::random();
        let connector = self.connector.clone();
        let server = py
            .detach(|| {
                self.runtime.block_on(
                    connector.serve_socks((Ipv4Addr::LOCALHOST, port).into(), Some(auth.clone())),
                )
            })
            .map_err(|e| CloakError::new_err(e.to_string()))?;
        let url = format!(
            "socks5h://{}:{}@{}",
            auth.username,
            auth.password,
            server.addr()
        );
        Ok(Proxy {
            url,
            server: Mutex::new(Some(server)),
            _runtime: self.runtime.clone(),
        })
    }
}

/// A running local SOCKS5 proxy into the pool.
#[pyclass(frozen, module = "cloak._cloak")]
struct Proxy {
    url: String,
    server: Mutex<Option<SocksServer>>,
    /// Keeps the runtime serving the proxy alive.
    _runtime: Arc<Runtime>,
}

#[pymethods]
impl Proxy {
    /// `socks5h://user:pass@127.0.0.1:port`: remote DNS, with credentials.
    #[getter]
    fn url(&self) -> &str {
        &self.url
    }

    /// Stops the proxy. Connections already open keep running.
    fn close(&self) {
        self.server.lock().unwrap().take();
    }

    #[getter]
    fn closed(&self) -> bool {
        self.server.lock().unwrap().is_none()
    }
}

/// A complete HTTP response.
#[pyclass(frozen, module = "cloak._cloak")]
struct Response {
    #[pyo3(get)]
    status: u16,
    #[pyo3(get)]
    reason: String,
    #[pyo3(get)]
    url: String,
    #[pyo3(get)]
    headers: Vec<(String, String)>,
    content: Vec<u8>,
}

#[pymethods]
impl Response {
    #[getter]
    fn content<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.content)
    }
}

/// Turns a request failure (`message`, from `e`) into the matching Python
/// exception. The local SOCKS proxy's reply code says which side failed (see
/// cloak-reqwest's socks module): reqwest words it "SOCKS error: network
/// unreachable", wreq "Network unreachable".
fn request_error(mut message: String, e: &dyn std::error::Error, timeout: bool) -> PyErr {
    let mut source = e.source();
    while let Some(s) = source {
        message = format!("{message}: {s}");
        source = s.source();
    }
    let lower = message.to_ascii_lowercase();
    let socks = |needle: &str| lower.contains("socks") && lower.contains(needle);
    if socks("network unreachable") {
        VpnError::new_err(format!(
            "no working VPN tunnel could be established ({message})"
        ))
    } else if socks("host unreachable") {
        NameNotFound::new_err(format!("the host name doesn't exist ({message})"))
    } else if socks("connection refused") {
        ConnectionRefused::new_err(format!(
            "the destination refused the connection ({message})"
        ))
    } else if socks("ttl expired") {
        DestinationTimeout::new_err(format!("the destination did not respond ({message})"))
    } else if timeout {
        Timeout::new_err(message)
    } else {
        RequestError::new_err(message)
    }
}

/// clap's message without its usage footer.
fn clean_clap(e: &clap::Error) -> String {
    let text = e.to_string();
    let first = text.lines().next().unwrap_or("").trim();
    first.strip_prefix("error: ").unwrap_or(first).to_string()
}

/// Reads `~/.config/cloak/*.env` (variables already set win). Returns
/// warnings, e.g. about file permissions.
#[pyfunction]
fn load_env_files() -> Vec<String> {
    cloak_reqwest::envfile::load_default()
}

#[pymodule]
fn _cloak(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<Pool>()?;
    m.add_class::<Proxy>()?;
    m.add_class::<Response>()?;
    m.add_function(wrap_pyfunction!(load_env_files, m)?)?;
    m.add_class::<send::Chat>()?;
    m.add_class::<web::Web>()?;
    m.add_function(wrap_pyfunction!(send::e2e_send, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_receive, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_pair, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_contacts, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_forget, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_chat, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_relay, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_message, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_seal, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_unseal, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_strip, m)?)?;
    m.add_function(wrap_pyfunction!(send::e2e_inbox, m)?)?;
    agents::register(m)?;
    for (name, error) in [
        ("CloakError", py.get_type::<CloakError>()),
        ("ConfigError", py.get_type::<ConfigError>()),
        ("VpnError", py.get_type::<VpnError>()),
        ("DestinationError", py.get_type::<DestinationError>()),
        ("NameNotFound", py.get_type::<NameNotFound>()),
        ("ConnectionRefused", py.get_type::<ConnectionRefused>()),
        ("DestinationTimeout", py.get_type::<DestinationTimeout>()),
        ("Timeout", py.get_type::<Timeout>()),
        ("RequestError", py.get_type::<RequestError>()),
        ("RefusedUrl", py.get_type::<RefusedUrl>()),
    ] {
        m.add(name, error)?;
    }
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
