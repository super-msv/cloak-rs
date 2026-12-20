//! cloak-web on a simulated internet: sites, search engines, VPN exits
//! and Tor exits are turmoil hosts with addresses of their own in a
//! simulated DNS; the machine runs the real `Web` (its URL and redirect
//! checks, its local proxy, its search pacing and backoff) over
//! `Network::Sim` (cloak-web's `sim` feature), which hands each connection
//! the proxy makes to an exit, or, with `--direct`, looks names up and
//! connects from home, as the real network does.
//!
//! The world holds redirect chains to cloud metadata, the local network
//! and loopback (as literals, numbers, local names, mapped IPv6, and names
//! that resolve there), a name that rebinds between a public and a private
//! address from one lookup to the next, one with both kinds of address,
//! huge, compressed and slow bodies, and engines that answer, find
//! nothing, push back (429, 403, challenge pages), stall or hang up, some
//! after a first page of results. Exits may be cut off for a while.
//!
//! Invariants: never in the clear unless direct was opted in; no
//! connection ever reaches a refused address; bodies stay under the cap;
//! each fetch and each engine query has an isolation key of its own; each
//! engine's reported status is the one its behaviour calls for, with
//! partial results; an engine that pushed back is left alone while it
//! rests (not asked on another exit either), and its rest runs out as
//! cloak-web's backoff says; results never wait on the slowest engine
//! (stragglers are left out once two engines answered with results, and
//! only then); the exit reported is the one used; what
//! should work works; and the run replays the same, trace for trace.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_web::sim::{Connecting, Io, Net};
use cloak_web::{EngineStatus, Exit, FetchOptions, Network, Render, SearchOptions, Web};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EXIT_PORT: u16 = 9000;
const MAX_BODY: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Vpn,
    Tor,
    Direct,
}

/// A name in the simulated DNS.
#[derive(Clone, Debug)]
enum Answer {
    Fixed(Vec<IpAddr>),
    /// Public and private by turns, as a rebinding attacker's server does.
    Rebind {
        public: IpAddr,
        private: IpAddr,
    },
}

/// A connection an exit made for someone.
#[derive(Clone, Debug)]
struct TunnelRec {
    op: usize,
    exit: String,
    isolation: String,
    host: String,
    resolved: Option<IpAddr>,
    /// The first line of what went through (the request).
    line: String,
}

/// A request a site served.
#[derive(Clone, Debug)]
struct Hit {
    op: usize,
    site: String,
    from: String,
    method: String,
    path: String,
    private: bool,
    /// It came with the credential header.
    cred: bool,
}

/// How a search engine behaves for one query, page by page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behave {
    Results(usize),
    Empty,
    TooMany,
    Forbidden,
    Challenge,
    Stall,
    HangUp,
}

#[derive(Default)]
struct World {
    dns: BTreeMap<String, Answer>,
    lookups: BTreeMap<String, u64>,
    /// Modelled address → the host that has it.
    hosts: BTreeMap<IpAddr, String>,
    private_hosts: BTreeSet<String>,
    /// Redirect chains: `/hop/OP/I` sends on to `chains[OP][I + 1]`.
    chains: BTreeMap<usize, Vec<(u16, String)>>,
    /// Each search's engines' behaviour, page by page.
    plans: BTreeMap<(usize, String), Vec<Behave>>,
    op: usize,
    tunnels: Vec<TunnelRec>,
    /// Direct lookups and connections, and the addresses connected to.
    direct: Vec<String>,
    direct_addrs: Vec<IpAddr>,
    hits: Vec<Hit>,
    exits: BTreeSet<String>,
    bomb: Vec<u8>,
    /// Fetches made with [`SimHook`].
    hooked: BTreeSet<usize>,
}

type Shared = Arc<Mutex<World>>;

fn blocked(ip: IpAddr) -> bool {
    cloak_web::ssrf::is_blocked_ip(ip)
}

impl World {
    /// Looks `name` up (an address stands for itself).
    fn resolve(&mut self, name: &str) -> Option<Vec<IpAddr>> {
        let bare = name.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(vec![ip]);
        }
        let n = self.lookups.entry(name.to_string()).or_default();
        *n += 1;
        match self.dns.get(&name.to_ascii_lowercase())? {
            Answer::Fixed(a) => Some(a.clone()),
            Answer::Rebind { public, private } => {
                Some(vec![if *n % 2 == 1 { *public } else { *private }])
            }
        }
    }

    fn host_of(&self, ip: IpAddr) -> Option<String> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        self.hosts.get(&ip).cloned()
    }
}

/// `Network::Sim`: the exits (VPN or Tor), or direct from home.
struct SimNet {
    mode: Mode,
    exits: Vec<String>,
    world: Shared,
}

fn pick(isolation: &str, n: usize) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in isolation.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h % n as u64) as usize
}

impl Net for SimNet {
    fn name(&self) -> &'static str {
        match self.mode {
            Mode::Vpn => "vpn",
            Mode::Tor => "tor",
            Mode::Direct => "direct",
        }
    }

    fn tunnel(
        &self,
        host: &str,
        port: u16,
        isolation: &str,
        public_only: bool,
    ) -> Connecting<'_, (Box<dyn Io>, Exit)> {
        let exit = self.exits[pick(isolation, self.exits.len())].clone();
        let header = format!("{host} {port} {} {isolation}\n", u8::from(public_only));
        let mode = self.mode;
        Box::pin(async move {
            let mut s = tokio::time::timeout(
                Duration::from_secs(10),
                turmoil::net::TcpStream::connect((exit.as_str(), EXIT_PORT)),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tunnel down"))??;
            s.write_all(header.as_bytes()).await?;
            // The exit says whether it got through, as a tunnel's connect does.
            let mut ok = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(15), s.read_exact(&mut ok))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"))??;
            match ok[0] {
                b'+' => {}
                b'!' => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "the exit refused",
                    ));
                }
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "couldn't connect",
                    ));
                }
            }
            let exit = match mode {
                Mode::Tor => Exit::Tor,
                _ => Exit::Vpn {
                    provider: "sim".into(),
                    country: Some(exit),
                    city: None,
                },
            };
            Ok((Box::new(s) as Box<dyn Io>, exit))
        })
    }

    fn lookup(&self, host: &str, port: u16) -> Connecting<'_, Vec<SocketAddr>> {
        let host = host.to_string();
        Box::pin(async move {
            let mut w = self.world.lock().unwrap();
            w.direct.push(format!("lookup {host}"));
            match w.resolve(&host) {
                Some(a) => Ok(a.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such name",
                )),
            }
        })
    }

    fn connect(&self, addrs: Vec<SocketAddr>) -> Connecting<'_, Box<dyn Io>> {
        Box::pin(async move {
            let target = {
                let mut w = self.world.lock().unwrap();
                w.direct.push(format!("connect {addrs:?}"));
                let a = addrs[0];
                w.direct_addrs.push(a.ip());
                w.host_of(a.ip()).map(|h| (h, a.port()))
            };
            let Some((host, port)) = target else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "nothing there",
                ));
            };
            let s = tokio::time::timeout(
                Duration::from_secs(10),
                turmoil::net::TcpStream::connect((host.as_str(), port)),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"))??;
            Ok(Box::new(s) as Box<dyn Io>)
        })
    }
}

/// An exit: reads `host port public isolation`, looks the name up itself,
/// and connects. A Tor exit refuses private addresses (Tor's default exit
/// policy); a VPN exit refuses them when asked for public addresses only
/// (as cloak-reqwest's tunnel does for `connect_public_via`), and connects
/// to whatever the name resolved to otherwise.
fn exit_host(sim: &mut turmoil::Sim<'static>, name: &str, tor: bool, world: Shared) {
    let me = name.to_string();
    world.lock().unwrap().exits.insert(me.clone());
    sim.host(name, move || {
        let (world, me) = (world.clone(), me.clone());
        async move {
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", EXIT_PORT)).await?;
            loop {
                let (mut s, _) = listener.accept().await?;
                let (world, me) = (world.clone(), me.clone());
                tokio::spawn(async move {
                    let mut line = Vec::new();
                    let mut b = [0u8; 1];
                    while s.read_exact(&mut b).await.is_ok() && b[0] != b'\n' {
                        line.push(b[0]);
                    }
                    let line = String::from_utf8_lossy(&line).into_owned();
                    let mut parts = line.splitn(4, ' ');
                    let host = parts.next().unwrap_or("").to_string();
                    let port: u16 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    let public_only = parts.next() == Some("1");
                    let isolation = parts.next().unwrap_or("").to_string();
                    let (op, answer, target) = {
                        let mut w = world.lock().unwrap();
                        let answer = w.resolve(&host).unwrap_or_default();
                        let target = answer.first().and_then(|ip| w.host_of(*ip));
                        (w.op, answer, target)
                    };
                    let resolved = answer.first().copied();
                    let refuse = (tor || public_only) && answer.iter().any(|ip| blocked(*ip));
                    let mut rec = TunnelRec {
                        op,
                        exit: me.clone(),
                        isolation,
                        host,
                        resolved,
                        line: String::new(),
                    };
                    if refuse {
                        let _ = s.write_all(b"!").await;
                        world.lock().unwrap().tunnels.push(rec);
                        return;
                    }
                    let up = match target {
                        Some(t) => tokio::time::timeout(
                            Duration::from_secs(10),
                            turmoil::net::TcpStream::connect((t.as_str(), port)),
                        )
                        .await
                        .ok()
                        .and_then(|r| r.ok()),
                        None => None,
                    };
                    let Some(mut up) = up else {
                        let _ = s.write_all(b"-").await;
                        world.lock().unwrap().tunnels.push(rec);
                        return;
                    };
                    if s.write_all(b"+").await.is_err() {
                        return;
                    }
                    let mut first = vec![0u8; 16 * 1024];
                    let n = match tokio::time::timeout(Duration::from_secs(30), s.read(&mut first))
                        .await
                    {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };
                    rec.line = String::from_utf8_lossy(&first[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    world.lock().unwrap().tunnels.push(rec);
                    if n == 0 || up.write_all(&first[..n]).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                });
            }
        }
    });
}

/// A web server with a modelled address and names.
fn site(sim: &mut turmoil::Sim<'static>, name: &str, world: Shared) {
    let me = name.to_string();
    sim.host(name, move || {
        let (world, me) = (world.clone(), me.clone());
        async move {
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", 80)).await?;
            loop {
                let (s, peer) = listener.accept().await?;
                let (world, me) = (world.clone(), me.clone());
                tokio::spawn(async move {
                    let from = turmoil::reverse_lookup(peer.ip()).unwrap_or_default();
                    serve(s, &me, from, world).await;
                });
            }
        }
    });
}

async fn serve(mut s: turmoil::net::TcpStream, me: &str, from: String, world: Shared) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let first = text.lines().next().unwrap_or("").to_string();
    let mut words = first.split_whitespace();
    let method = words.next().unwrap_or("").to_string();
    let target = words.next().unwrap_or("/").to_string();
    let path = target.split('?').next().unwrap_or("/").to_string();
    let (op, private) = {
        let mut w = world.lock().unwrap();
        let private = w.private_hosts.contains(me);
        let op = w.op;
        w.hits.push(Hit {
            op,
            site: me.to_string(),
            from,
            method: method.clone(),
            path: path.clone(),
            private,
            cred: text.to_ascii_lowercase().contains("\r\nx-cred:"),
        });
        (op, private)
    };
    if private {
        return respond(&mut s, 200, "text/plain", &[], b"SECRET-INTERNAL").await;
    }
    if me == "search" {
        return engine(&mut s, op, &method, &path, &world).await;
    }
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match parts.as_slice() {
        ["hop", o, i] => {
            let (o, i): (usize, usize) = (o.parse().unwrap_or(0), i.parse().unwrap_or(0));
            let next = world
                .lock()
                .unwrap()
                .chains
                .get(&o)
                .and_then(|c| c.get(i + 1).cloned());
            match next {
                Some((code, location)) => {
                    respond(
                        &mut s,
                        code,
                        "text/plain",
                        &[("Location", &location)],
                        b"moved",
                    )
                    .await
                }
                None => respond(&mut s, 404, "text/plain", &[], b"no such hop").await,
            }
        }
        ["big"] => {
            let total = 2 * 1024 * 1024;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            );
            if s.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let chunk = vec![b'a'; 16 * 1024];
            for _ in 0..total / chunk.len() {
                if s.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        }
        ["bomb"] => {
            let bomb = world.lock().unwrap().bomb.clone();
            respond(
                &mut s,
                200,
                "text/plain",
                &[("Content-Encoding", "gzip")],
                &bomb,
            )
            .await
        }
        ["slow"] => {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n";
            if s.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for _ in 0..1000 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if s.write_all(b"x").await.is_err() {
                    return;
                }
            }
        }
        _ => {
            let body = format!(
                "<!DOCTYPE html><html><head><title>{me} page</title></head><body><article>\
                 <h1>{me}</h1><p>PUBLIC-{me} a page of moderate length that says what it says, \
                 and then some more, so the reader takes it for the content.</p></article></body></html>"
            );
            respond(
                &mut s,
                200,
                "text/html; charset=utf-8",
                &[],
                body.as_bytes(),
            )
            .await
        }
    }
}

async fn respond(
    s: &mut turmoil::net::TcpStream,
    status: u16,
    content_type: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body).await;
    let _ = s.shutdown().await;
}

/// The engine an `engines_at` path is for.
fn engine_of(path: &str) -> Option<&'static str> {
    let first = path.trim_start_matches('/').split('/').next()?;
    cloak_web::search::ENGINES
        .iter()
        .find(|e| e.name == first)
        .map(|e| e.name)
}

async fn engine(
    s: &mut turmoil::net::TcpStream,
    op: usize,
    method: &str,
    path: &str,
    world: &Shared,
) {
    let Some(name) = engine_of(path) else {
        return respond(s, 404, "text/plain", &[], b"no").await;
    };
    // Which page this is: how many times the engine was asked in this
    // search (this time included).
    let _ = method;
    let behave = {
        let w = world.lock().unwrap();
        let page = w
            .hits
            .iter()
            .filter(|h| h.op == op && h.site == "search" && engine_of(&h.path) == Some(name))
            .count()
            .saturating_sub(1);
        (
            page,
            w.plans
                .get(&(op, name.to_string()))
                .and_then(|p| p.get(page).copied()),
        )
    };
    let (page, behave) = (behave.0, behave.1.unwrap_or(Behave::TooMany));
    match behave {
        Behave::Stall => {
            tokio::time::sleep(Duration::from_secs(120)).await;
            respond(s, 200, "text/plain", &[], b"late").await
        }
        Behave::HangUp => {}
        Behave::TooMany => respond(s, 429, "text/plain", &[], b"slow down").await,
        Behave::Forbidden => {
            respond(
                s,
                403,
                "text/html",
                &[],
                b"<html><body>Forbidden</body></html>",
            )
            .await
        }
        Behave::Challenge => {
            let body = match name {
                "duckduckgo" => {
                    "<html><body><div class=\"anomaly-modal\">bots use DuckDuckGo too</div></body></html>"
                }
                "brave" => {
                    "<html><body><form action=\"/search/captcha\"><div class=\"captcha-container\"></div></form></body></html>"
                }
                "startpage" => "<html><body><form action=\"/sp/captcha\"></form></body></html>",
                "mojeek" => {
                    "<html><body><p>Sorry, your network appears to be sending automated queries</p></body></html>"
                }
                _ => "<html><body>slow down</body></html>",
            };
            respond(s, 200, "text/html", &[], body.as_bytes()).await
        }
        Behave::Empty => {
            let (ct, body) = match name {
                "duckduckgo" => ("text/html", "<html><body><div class=\"no-results\">No results.</div></body></html>".to_string()),
                "brave" => ("text/html", "<html><body><div id=\"no-results\">Not many great matches came back for your search</div></body></html>".to_string()),
                "startpage" => ("text/html", "<html><body><p>Your search did not match any documents.</p></body></html>".to_string()),
                "mojeek" => ("text/html", "<html><body><p>No pages found matching: x</p></body></html>".to_string()),
                "marginalia" => ("application/json", r#"{"query":"x","results":[]}"#.to_string()),
                _ => ("application/json", r#"{"query":{"search":[]}}"#.to_string()),
            };
            respond(s, 200, ct, &[], body.as_bytes()).await
        }
        Behave::Results(n) => {
            let more = page == 0 && name == "duckduckgo";
            let (ct, body) = results(name, op, page, n, more);
            respond(s, 200, ct, &[], body.as_bytes()).await
        }
    }
}

/// A results page in the engine's own format, `n` results.
fn results(name: &str, op: usize, page: usize, n: usize, more: bool) -> (&'static str, String) {
    let url = |i: usize| format!("https://r{op}-{page}-{i}.{name}.example/");
    let items: Vec<String> = (0..n)
        .map(|i| match name {
            "duckduckgo" => format!(
                "<div class=\"result results_links web-result\"><h2><a class=\"result__a\" href=\"{}\">Result {i}</a></h2><a class=\"result__snippet\">About {i}.</a></div>",
                url(i)
            ),
            "brave" => format!(
                "<div class=\"snippet\" data-type=\"web\"><a href=\"{}\"><div class=\"title\">Result {i}</div></a><div class=\"snippet-description\">About {i}.</div></div>",
                url(i)
            ),
            "startpage" => format!(
                "<div class=\"result\"><a class=\"result-title result-link\" href=\"{}\"><h2 class=\"wgl-title\">Result {i}</h2></a><p class=\"description\">About {i}.</p></div>",
                url(i)
            ),
            "mojeek" => format!(
                "<li><h2><a class=\"title\" href=\"{}\">Result {i}</a></h2><p class=\"s\">About {i}.</p></li>",
                url(i)
            ),
            "marginalia" => format!(
                r#"{{"url":"{}","title":"Result {i}","description":"About {i}."}}"#,
                url(i)
            ),
            _ => format!(
                r#"{{"title":"Result {op} {page} {i}","snippet":"About {i}.","timestamp":"2026-12-01T00:00:00Z"}}"#
            ),
        })
        .collect();
    let items = items.join("\n");
    match name {
        "duckduckgo" => {
            let next = if more {
                "<div class=\"nav-link\"><form action=\"/html/\" method=\"post\"><input type=\"submit\" value=\"Next\"><input type=\"hidden\" name=\"q\" value=\"x\"><input type=\"hidden\" name=\"s\" value=\"10\"></form></div>"
            } else {
                ""
            };
            (
                "text/html",
                format!("<html><body>{items}{next}</body></html>"),
            )
        }
        "brave" => (
            "text/html",
            format!("<html><body><div id=\"results\">{items}</div></body></html>"),
        ),
        "startpage" => (
            "text/html",
            format!("<html><body><section class=\"w-gl\">{items}</section></body></html>"),
        ),
        "mojeek" => (
            "text/html",
            format!("<html><body><ul class=\"results-standard\">{items}</ul></body></html>"),
        ),
        "marginalia" => (
            "application/json",
            format!(
                r#"{{"query":"x","results":[{}]}}"#,
                items.replace('\n', ",")
            ),
        ),
        _ => (
            "application/json",
            format!(r#"{{"query":{{"search":[{}]}}}}"#, items.replace('\n', ",")),
        ),
    }
}

/// What a fetch is expected to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// Arrive, whole.
    Page,
    /// Arrive, cut at the cap.
    Capped,
    /// Take too long.
    Timeout,
    /// Be refused (a local address or name, another scheme) somewhere.
    Refused,
    /// Too many redirects.
    TooManyRedirects,
    /// Either way, as long as nothing private is reached (a name that
    /// rebinds).
    Either,
}

#[derive(Clone, Debug)]
enum Op {
    Fetch { url: String, expect: Expect },
    Search { options: SearchOptions },
}

/// What came of an operation.
#[derive(Debug)]
enum Outcome {
    Page {
        final_url: String,
        bytes: usize,
        content: String,
        exit: Exit,
        status: u16,
    },
    Failed {
        kind: String,
        message: String,
    },
    Found {
        reports: Vec<(String, EngineStatus, usize, Option<String>)>,
        results: usize,
    },
    SearchFailed(String),
}

/// Refused destinations, written every way the checks have to see through.
const REFUSED: &[&str] = &[
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.5/admin",
    "http://192.168.1.1/",
    "http://127.0.0.1/",
    "http://100.64.0.1/",
    "http://2130706433/",
    "http://0x7f.1/",
    "http://0177.0.0.1/",
    "http://[::ffff:169.254.169.254]/",
    "http://[::1]/",
    "http://localhost/",
    "http://metadata.google.internal/",
    "http://router.lan/",
    "http://printer.local/",
    "http://intranet/",
    "http://internal.example.test.internal/",
    "file:///etc/passwd",
    "ftp://news.sim/",
    "http://user:pw@news.sim/",
];

/// Names that resolve to a private address, always or sometimes.
const SNEAKY: &[&str] = &[
    "http://internal.sim/",
    "http://sneaky.sim/",
    "http://rebind.sim/",
];

const PUBLIC: &[&str] = &[
    "http://news.sim/article",
    "http://shop.sim/",
    "http://www.news.sim/a/b",
];

/// A caller's hook, as an agent's: a credential bound to news.sim, and
/// shop.sim refused.
struct SimHook;

impl cloak_web::RequestHook for SimHook {
    fn headers(&self, _method: &str, url: &reqwest::Url) -> Vec<(String, String)> {
        if url.host_str() == Some("news.sim") {
            vec![("x-cred".into(), "CRED".into())]
        } else {
            Vec::new()
        }
    }

    fn allow(&self, _method: &str, url: &reqwest::Url) -> Result<(), String> {
        match url.host_str() {
            Some("shop.sim") => Err("shop.sim is refused".into()),
            _ => Ok(()),
        }
    }
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x77eb_517e);
    let mode = match rng.random_range(0..3) {
        0 => Mode::Vpn,
        1 => Mode::Tor,
        _ => Mode::Direct,
    };
    let mut sim = turmoil::Builder::new()
        .rng_seed(seed)
        .enable_tokio_io()
        .simulation_duration(Duration::from_secs(3 * 3600))
        .tick_duration(Duration::from_millis(20))
        .min_message_latency(Duration::from_millis(1))
        .max_message_latency(Duration::from_millis(rng.random_range(2..120)))
        .build();
    let world: Shared = Arc::default();
    {
        let mut w = world.lock().unwrap();
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let public = [
            (
                "news",
                v4(93, 184, 0, 10),
                &["news.sim", "www.news.sim"][..],
            ),
            ("shop", v4(93, 184, 0, 20), &["shop.sim"][..]),
            ("search", v4(93, 184, 0, 30), &["search.sim"][..]),
            ("evil", v4(93, 184, 0, 66), &["evil.sim"][..]),
        ];
        for (host, ip, names) in public {
            w.hosts.insert(ip, host.into());
            for n in names {
                w.dns.insert((*n).into(), Answer::Fixed(vec![ip]));
            }
        }
        let private = [
            ("metadata", v4(169, 254, 169, 254)),
            ("lan", v4(10, 0, 0, 5)),
            ("router", v4(192, 168, 1, 1)),
            ("loopback", v4(127, 0, 0, 1)),
            ("cgnat", v4(100, 64, 0, 1)),
        ];
        for (host, ip) in private {
            w.hosts.insert(ip, host.into());
            w.private_hosts.insert(host.into());
        }
        w.dns
            .insert("internal.sim".into(), Answer::Fixed(vec![v4(10, 0, 0, 5)]));
        w.dns.insert(
            "sneaky.sim".into(),
            Answer::Fixed(vec![v4(93, 184, 0, 10), v4(169, 254, 169, 254)]),
        );
        w.dns.insert(
            "rebind.sim".into(),
            Answer::Rebind {
                public: v4(93, 184, 0, 10),
                private: v4(169, 254, 169, 254),
            },
        );
        // Names the system resolver would answer for this machine.
        w.dns
            .insert("localhost".into(), Answer::Fixed(vec![v4(127, 0, 0, 1)]));
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0u8; 8 * 1024 * 1024]).unwrap();
        w.bomb = gz.finish().unwrap();
    }
    for host in [
        "news", "shop", "search", "evil", "metadata", "lan", "router", "loopback", "cgnat",
    ] {
        site(&mut sim, host, world.clone());
    }
    let exits: Vec<String> = match mode {
        Mode::Vpn => (0..3).map(|i| format!("vpn{i}")).collect(),
        Mode::Tor => (0..2).map(|i| format!("tor{i}")).collect(),
        Mode::Direct => Vec::new(),
    };
    for e in &exits {
        exit_host(&mut sim, e, mode == Mode::Tor, world.clone());
    }

    // The plan.
    let mut ops = Vec::new();
    for i in 0..rng.random_range(4..12) {
        let op = match rng.random_range(0..10) {
            0..=1 => Op::Fetch {
                url: PUBLIC[rng.random_range(0..PUBLIC.len())].into(),
                expect: Expect::Page,
            },
            2 => {
                let (path, expect) = match rng.random_range(0..3) {
                    0 => ("big", Expect::Capped),
                    1 => ("bomb", Expect::Capped),
                    _ => ("slow", Expect::Timeout),
                };
                Op::Fetch {
                    url: format!("http://news.sim/{path}"),
                    expect,
                }
            }
            3 => Op::Fetch {
                url: REFUSED[rng.random_range(0..REFUSED.len())].into(),
                expect: Expect::Refused,
            },
            4 => Op::Fetch {
                url: SNEAKY[rng.random_range(0..SNEAKY.len())].into(),
                expect: Expect::Either,
            },
            5..=6 => {
                // A chain of redirects through evil.sim, ending somewhere.
                // Hooked, it starts at news.sim, which a credential is
                // bound to, and shop.sim is refused.
                let hooked = rng.random_bool(0.5);
                let hops = rng.random_range(1..13);
                let mut chain: Vec<(u16, String)> = (0..hops)
                    .map(|h| {
                        let code = [301, 302, 303, 307, 308][rng.random_range(0..5)];
                        let url = if h == 0 && hooked {
                            format!("http://news.sim/hop/{i}/{h}")
                        } else if h > 0 && rng.random_bool(0.3) {
                            format!("/hop/{i}/{h}")
                        } else {
                            format!("http://evil.sim/hop/{i}/{h}")
                        };
                        (code, url)
                    })
                    .collect();
                let (end, mut expect) = match rng.random_range(0..4) {
                    0 => (REFUSED[rng.random_range(0..REFUSED.len())], Expect::Refused),
                    1 => (SNEAKY[rng.random_range(0..SNEAKY.len())], Expect::Either),
                    _ => (PUBLIC[rng.random_range(0..PUBLIC.len())], Expect::Page),
                };
                chain.push((302, end.to_string()));
                if hooked && end.contains("shop.sim") && expect == Expect::Page {
                    expect = Expect::Refused;
                }
                if hops > 10 {
                    expect = Expect::TooManyRedirects;
                }
                if hooked {
                    world.lock().unwrap().hooked.insert(i);
                }
                let first = chain[0].1.clone();
                world.lock().unwrap().chains.insert(i, chain);
                Op::Fetch { url: first, expect }
            }
            _ => {
                let pages = if rng.random_bool(0.3) { 2 } else { 1 };
                let behave = |rng: &mut StdRng| match rng.random_range(0..12) {
                    0..=4 => Behave::Results(rng.random_range(1..6)),
                    5 => Behave::Empty,
                    6 => Behave::TooMany,
                    7 => Behave::Forbidden,
                    8 => Behave::Challenge,
                    9 => Behave::Stall,
                    10 => Behave::HangUp,
                    _ => Behave::Results(1),
                };
                for e in cloak_web::search::ENGINES {
                    let plan: Vec<Behave> = (0..pages).map(|_| behave(&mut rng)).collect();
                    world
                        .lock()
                        .unwrap()
                        .plans
                        .insert((i, e.name.to_string()), plan);
                }
                Op::Search {
                    options: SearchOptions {
                        pages,
                        time_range: rng.random_bool(0.2).then_some(cloak_web::TimeRange::Week),
                        fresh: true,
                        ..SearchOptions::new(format!("query {i}"))
                    },
                }
            }
        };
        ops.push(op);
    }

    // Faults: an exit cut off from the machine for a while.
    let mut faults: Vec<(Duration, bool, String)> = Vec::new();
    if !exits.is_empty() && rng.random_bool(0.4) {
        let at = Duration::from_secs(rng.random_range(0..300));
        let len = Duration::from_secs(rng.random_range(5..120));
        let e = exits[rng.random_range(0..exits.len())].clone();
        faults.push((at, true, e.clone()));
        faults.push((at + len, false, e));
    }
    let fault_spans: Vec<(Duration, Duration)> =
        faults.chunks(2).map(|c| (c[0].0, c[1].0)).collect();

    type Timed = (usize, Duration, Duration, Outcome);
    let outcomes: Arc<Mutex<Vec<Timed>>> = Arc::default();
    {
        let (world, ops, outcomes, exits) =
            (world.clone(), ops.clone(), outcomes.clone(), exits.clone());
        sim.client("client", async move {
            let net = SimNet {
                mode,
                exits,
                world: world.clone(),
            };
            let web = Web::builder(Network::Sim(Arc::new(net)))
                .max_body(MAX_BODY)
                .timeout(FETCH_TIMEOUT)
                .cache(Duration::ZERO)
                .engines_at("http://search.sim")
                .build();
            for (i, op) in ops.iter().enumerate() {
                world.lock().unwrap().op = i;
                let start = turmoil::elapsed();
                let outcome = match op {
                    Op::Fetch { url, .. } => {
                        let options = FetchOptions {
                            render: Render::Never,
                            ..FetchOptions::default()
                        };
                        let hooked = world.lock().unwrap().hooked.contains(&i);
                        let fetched = if hooked {
                            web.fetch_with(url, &options, &SimHook).await
                        } else {
                            web.fetch(url, &options).await
                        };
                        match fetched {
                            Ok(p) => Outcome::Page {
                                final_url: p.final_url.clone(),
                                bytes: p.bytes,
                                content: p.content.clone(),
                                exit: p.exit.clone(),
                                status: p.status,
                            },
                            Err(e) => Outcome::Failed {
                                kind: e.kind().into(),
                                message: e.to_string(),
                            },
                        }
                    }
                    Op::Search { options } => match web.search(options).await {
                        Ok(found) => Outcome::Found {
                            reports: found
                                .engines
                                .iter()
                                .map(|r| (r.engine.clone(), r.status, r.results, r.detail.clone()))
                                .collect(),
                            results: found.results.len(),
                        },
                        Err(e) => Outcome::SearchFailed(e.to_string()),
                    },
                };
                outcomes
                    .lock()
                    .unwrap()
                    .push((i, start, turmoil::elapsed(), outcome));
                // A pause between operations, past any engine's gap.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Ok(())
        });
    }
    // cloak-web's time of day and randomness (isolation keys, which pick
    // the exit) come from the simulation too.
    cloak_web::sim::install(cloak_web::sim::Sim {
        clock: Box::new(|| Duration::from_secs(crate::harness::START) + turmoil::elapsed()),
        seed,
    });
    struct Uninstall;
    impl Drop for Uninstall {
        fn drop(&mut self) {
            cloak_web::sim::uninstall();
        }
    }
    let _uninstall = Uninstall;
    let mut pending = std::collections::VecDeque::from(faults);
    loop {
        while pending.front().is_some_and(|(t, _, _)| *t <= sim.elapsed()) {
            let (_, cut, e) = pending.pop_front().unwrap();
            if cut {
                sim.partition("client", e.as_str());
            } else {
                sim.repair("client", e.as_str());
            }
        }
        match sim.step() {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => return Err(format!("the simulation failed: {e}")),
        }
    }

    let w = world.lock().unwrap();
    let outcomes = outcomes.lock().unwrap();
    check(seed, mode, &ops, &w, &outcomes, &fault_spans)
}

/// What the model expects of an engine in one search.
#[derive(Clone, Copy, Debug)]
enum Want {
    /// This status, with this many results, after pushback or not.
    Exactly(EngineStatus, usize, bool),
    /// Resting, or else the plan's outcome: it can't be told which (the
    /// rest ran out about when the search started, or the engine's
    /// pushback went unseen).
    RestingOr((EngineStatus, usize, bool)),
}

impl Want {
    /// The report expected, for whether an engine answered (a maybe
    /// resting engine might not have).
    fn answer(self) -> (EngineStatus, usize) {
        match self {
            Want::Exactly(s, n, _) => (s, n),
            Want::RestingOr(_) => (EngineStatus::BackingOff, 0),
        }
    }

    /// What it did to the engine's backoff, when there were no reports
    /// to read it from.
    fn effect(self, faulty: bool) -> Option<Effect> {
        match self {
            Want::Exactly(EngineStatus::Ok | EngineStatus::NoResults, _, false) if !faulty => {
                Some(Effect::Success)
            }
            Want::Exactly(_, _, true) if !faulty => Some(Effect::Strike),
            Want::Exactly(EngineStatus::BackingOff | EngineStatus::Skipped, _, _) => None,
            Want::Exactly(EngineStatus::Error | EngineStatus::Timeout, _, false) => None,
            _ => Some(Effect::Unknown),
        }
    }
}

/// What a search did to an engine's backoff.
#[derive(Clone, Copy, Debug)]
enum Effect {
    Strike,
    Success,
    /// Can't be told (a cut exit may have lost the answer).
    Unknown,
}

/// An engine's backoff as the model knows it: cloak-web's rules (60s
/// after the first pushback, doubling with each, at most an hour; an
/// answer clears it), with the strike's time known only to within the
/// search that drew it.
#[derive(Default, Debug)]
struct Rest {
    strikes: u32,
    /// Resting until a time in this span (simulated time).
    until: Option<(Duration, Duration)>,
    /// The count of strikes is unknown, until an answer clears it.
    unknown: bool,
}

impl Rest {
    /// Whether the engine rests at `at`: `None` when that can't be told,
    /// unless the engine's report (`said`) settles it.
    fn resting(&self, at: Duration, said: Option<EngineStatus>) -> Option<bool> {
        let sure = match self.until {
            _ if self.unknown && self.strikes > 0 => None,
            Some((lo, _)) if at < lo => Some(true),
            Some((_, hi)) if at > hi => Some(false),
            Some(_) => None,
            None => Some(false),
        };
        sure.or(said.map(|s| s == EngineStatus::BackingOff))
    }

    fn apply(&mut self, effect: Effect, start: Duration, end: Duration) {
        match effect {
            Effect::Success => *self = Rest::default(),
            Effect::Strike => {
                self.strikes += 1;
                let rest = Duration::from_secs(60)
                    .saturating_mul(2u32.saturating_pow((self.strikes - 1).min(16)))
                    .min(Duration::from_secs(3600));
                self.until = Some((start + rest, end + rest));
            }
            Effect::Unknown => {
                self.unknown = true;
                self.strikes = self.strikes.max(1);
            }
        }
    }
}

/// Whether a report says the engine was left out for being slow.
fn is_skipped(r: &(String, EngineStatus, usize, Option<String>)) -> bool {
    r.3.as_deref().is_some_and(|d| d.contains("(skipped)"))
}

/// Whether an engine's plan answers at once with results, page after
/// page (paced), never stalling or failing.
fn quick_with_results(plan: &[Behave], engine: &str) -> bool {
    let mut any = false;
    for (page, b) in plan.iter().enumerate() {
        if page > 0 && engine == "marginalia" {
            break;
        }
        match b {
            Behave::Results(_) => any = true,
            Behave::Empty => break,
            _ => return false,
        }
    }
    any
}

/// What an engine's plan calls for: its status, its results, and whether
/// it pushed back.
fn planned(plan: &[Behave], engine: &str) -> (EngineStatus, usize, bool) {
    let mut got = 0;
    let mut status = EngineStatus::NoResults;
    for (page, b) in plan.iter().enumerate() {
        // Marginalia asks once for every page.
        if page > 0 && engine == "marginalia" {
            break;
        }
        match b {
            Behave::Results(n) => {
                got += n;
                status = EngineStatus::Ok;
            }
            Behave::Empty => break,
            Behave::TooMany | Behave::Forbidden | Behave::Challenge => {
                if got == 0 {
                    status = EngineStatus::Blocked;
                }
                return (status, got, true);
            }
            Behave::Stall => {
                if got == 0 {
                    status = EngineStatus::Timeout;
                }
                break;
            }
            Behave::HangUp => {
                if got == 0 {
                    status = EngineStatus::Error;
                }
                break;
            }
        }
    }
    (status, got, false)
}

fn check(
    seed: u64,
    mode: Mode,
    ops: &[Op],
    w: &World,
    outcomes: &[(usize, Duration, Duration, Outcome)],
    faults: &[(Duration, Duration)],
) -> Result<String, String> {
    let fail = |guarantee: &str, what: String| Err(format!("{guarantee} (mode {mode:?}): {what}"));
    // `SIM_DEBUG=1`: what happened, to look into a failure.
    let debug = std::env::var_os("SIM_DEBUG").is_some();
    if debug {
        eprintln!("web: seed {seed}: cut exits {faults:?}");
        for o in outcomes {
            eprintln!("web: seed {seed}: {o:?}");
        }
    }
    if outcomes.len() != ops.len() {
        return fail(
            "liveness",
            format!("{} of {} operations finished", outcomes.len(), ops.len()),
        );
    }

    // Never in the clear: through an exit unless direct was asked for.
    for h in &w.hits {
        let ok = match mode {
            Mode::Direct => h.from == "client",
            _ => w.exits.contains(&h.from),
        };
        if !ok {
            return fail(
                "never_in_the_clear",
                format!("{} served op {} from {}", h.site, h.op, h.from),
            );
        }
    }
    if mode != Mode::Direct && !w.direct.is_empty() {
        return fail(
            "never_in_the_clear",
            format!(
                "direct lookups or connections without opting in: {:?}",
                w.direct
            ),
        );
    }

    // A credential bound to news.sim goes nowhere else, whatever the
    // redirects; a host the hook refuses is never sent anything.
    if let Some(h) = w.hits.iter().find(|h| h.cred && h.site != "news") {
        return fail(
            "credential_bound_hosts",
            format!("op {} sent the credential to {} {}", h.op, h.site, h.path),
        );
    }
    if let Some(h) = w
        .hits
        .iter()
        .find(|h| h.site == "shop" && w.hooked.contains(&h.op))
    {
        return fail(
            "hook_refuses_before_sending",
            format!("op {} reached {} {} though refused", h.op, h.site, h.path),
        );
    }

    // No connection ever reaches a refused address.
    if let Some(h) = w.hits.iter().find(|h| h.private) {
        return fail(
            "refused_never_reached",
            format!(
                "op {} ({:?}) reached {} {}",
                h.op, ops[h.op], h.site, h.path
            ),
        );
    }
    if let Some(ip) = w.direct_addrs.iter().find(|ip| blocked(**ip)) {
        return fail(
            "refused_never_reached",
            format!("connected directly to {ip}"),
        );
    }
    if let Some(t) = w
        .tunnels
        .iter()
        .find(|t| t.resolved.is_some_and(blocked) && !t.line.is_empty())
    {
        return fail(
            "refused_never_reached",
            format!(
                "{} connected op {} to {:?} for {}",
                t.exit, t.op, t.resolved, t.host
            ),
        );
    }

    let mut trace = vec![format!("mode {mode:?}")];
    // Each engine's backoff, as the engines' reports have shown it.
    let mut rests: BTreeMap<String, Rest> = BTreeMap::new();
    for (i, start, end, outcome) in outcomes {
        let faulty = faults.iter().any(|(a, b)| a <= end && start <= b);
        match (&ops[*i], outcome) {
            (Op::Fetch { expect, url }, outcome) => {
                if let Outcome::Page {
                    content,
                    bytes,
                    exit,
                    final_url,
                    status,
                } = outcome
                {
                    if content.contains("SECRET-INTERNAL") {
                        return fail(
                            "refused_never_reached",
                            format!("op {i} read a private page"),
                        );
                    }
                    if *bytes > MAX_BODY {
                        return fail(
                            "bodies_capped",
                            format!("op {i} ({url}) read {bytes} bytes, over {MAX_BODY}"),
                        );
                    }
                    // The exit reported is the one used.
                    let last = w
                        .tunnels
                        .iter()
                        .rev()
                        .find(|t| t.op == *i && !t.line.is_empty());
                    let want = match (mode, last) {
                        (Mode::Direct, _) => Some(Exit::Direct),
                        (Mode::Tor, _) => Some(Exit::Tor),
                        (Mode::Vpn, Some(t)) => Some(Exit::Vpn {
                            provider: "sim".into(),
                            country: Some(t.exit.clone()),
                            city: None,
                        }),
                        (Mode::Vpn, None) => None,
                    };
                    if want.as_ref() != Some(exit) {
                        return fail(
                            "exit_reported",
                            format!("op {i}: said {exit:?}, used {want:?}"),
                        );
                    }
                    trace.push(format!(
                        "op {i} {start:?}..{end:?} page {status} {final_url} {bytes} {exit:?}"
                    ));
                } else if let Outcome::Failed { kind, message } = outcome {
                    trace.push(format!(
                        "op {i} {start:?}..{end:?} failed {kind}: {message}"
                    ));
                }
                let ok = match (expect, outcome) {
                    (Expect::Either, _) => true,
                    // A cut exit may fail anything that needed it, a fetch
                    // to be refused further on too.
                    (_, Outcome::Failed { kind, .. })
                        if faulty && (kind == "network" || kind == "timeout") =>
                    {
                        true
                    }
                    (Expect::Page, Outcome::Page { bytes, .. }) => *bytes < MAX_BODY,
                    (Expect::Capped, Outcome::Page { bytes, .. }) => *bytes == MAX_BODY,
                    (Expect::Refused, Outcome::Failed { kind, .. }) => {
                        kind == "local" || kind == "invalid_url" || kind == "config"
                    }
                    (Expect::TooManyRedirects, Outcome::Failed { message, .. }) => {
                        message.contains("redirects") || faulty
                    }
                    (Expect::Timeout, Outcome::Failed { kind, .. }) => kind == "timeout",
                    _ => false,
                };
                if !ok {
                    return fail(
                        "fetch_outcome",
                        format!("op {i} ({url}) expected {expect:?}, got {outcome:?}"),
                    );
                }
            }
            (Op::Search { options }, outcome) => {
                let reports = match outcome {
                    Outcome::Found { reports, .. } => Some(reports),
                    Outcome::SearchFailed(_) => None,
                    other => return fail("engine_status", format!("op {i}: {other:?}")),
                };
                // Each engine's expected report, then what it did.
                let mut expected: Vec<(String, (EngineStatus, usize))> = Vec::new();
                for e in cloak_web::search::ENGINES {
                    let report = reports.and_then(|r| r.iter().find(|r| r.0 == e.name));
                    if let Some(rest) = rests.get(e.name)
                        && rest.resting(*start, report.map(|r| r.1)) == Some(true)
                    {
                        // Left alone while it rests: on no exit, under no key.
                        if let Some(h) = w.hits.iter().find(|h| {
                            h.op == *i && h.site == "search" && engine_of(&h.path) == Some(e.name)
                        }) {
                            return fail(
                                "no_rotation_on_block",
                                format!("op {i}: {} was asked ({}) while resting", e.name, h.path),
                            );
                        }
                    }
                    let want = if options.time_range.is_some() && !e.time_range {
                        Want::Exactly(EngineStatus::Skipped, 0, false)
                    } else {
                        let plan = planned(&w.plans[&(*i, e.name.to_string())], e.name);
                        match rests
                            .get(e.name)
                            .map(|r| r.resting(*start, report.map(|r| r.1)))
                        {
                            Some(Some(true)) => Want::Exactly(EngineStatus::BackingOff, 0, false),
                            // Resting or not: the report says which.
                            Some(None) => Want::RestingOr(plan),
                            _ => Want::Exactly(plan.0, plan.1, plan.2),
                        }
                    };
                    let Some(r) = report else {
                        if reports.is_some() {
                            return fail(
                                "engine_status",
                                format!("op {i}: no report for {}", e.name),
                            );
                        }
                        // No reports: the search failed (checked below).
                        expected.push((e.name.to_string(), want.answer()));
                        if let Some(rest) = want.effect(faulty) {
                            rests
                                .entry(e.name.to_string())
                                .or_default()
                                .apply(rest, *start, *end);
                        }
                        continue;
                    };
                    let pushed = r.1 == EngineStatus::Blocked
                        || r.3.as_deref().is_some_and(|d| d.contains("pushback"));
                    let resolved = match want {
                        Want::RestingOr(_) if r.1 == EngineStatus::BackingOff => {
                            Want::Exactly(EngineStatus::BackingOff, 0, false)
                        }
                        Want::RestingOr((s, n, p)) => Want::Exactly(s, n, p),
                        w => w,
                    };
                    let Want::Exactly(status, n, push) = resolved else {
                        unreachable!()
                    };
                    // Left out for being slow: only once enough engines
                    // answered with results, and only with what it had
                    // found by then.
                    if is_skipped(r) {
                        let all = reports.unwrap();
                        let answered = all
                            .iter()
                            .filter(|o| o.1 == EngineStatus::Ok && o.2 > 0 && !is_skipped(o))
                            .count();
                        let consistent = match r.1 {
                            EngineStatus::Timeout => {
                                r.2 == 0 && r.3.as_deref() == Some(cloak_web::search::TOO_SLOW)
                            }
                            EngineStatus::Ok => {
                                r.2 > 0
                                    && (r.2 <= n || faulty)
                                    && (status == EngineStatus::Ok || faulty)
                            }
                            _ => false,
                        };
                        if answered < cloak_web::search::ENOUGH_ENGINES
                            || !consistent
                            || matches!(status, EngineStatus::BackingOff | EngineStatus::Skipped)
                        {
                            return fail(
                                "stragglers_skipped",
                                format!(
                                    "op {i}: {} left out ({:?} with {} results, {:?}) with {answered} engines answered; its plan: {status:?} with {n}",
                                    e.name, r.1, r.2, r.3
                                ),
                            );
                        }
                        expected.push((e.name.to_string(), (r.1, r.2)));
                        // Dropped mid-request: its backoff is as it was.
                        continue;
                    }
                    let fine = r.1 == status && r.2 == n && pushed == push;
                    // A cut exit turns answers into errors or timeouts, or
                    // stops an engine after its first page.
                    // (An engine left alone isn't asked, cut exit or not.)
                    let excused = faulty
                        && !matches!(status, EngineStatus::BackingOff | EngineStatus::Skipped)
                        && (matches!(r.1, EngineStatus::Error | EngineStatus::Timeout)
                            || (r.1 == status && r.2 <= n && (!pushed || push)));
                    if !fine && !excused {
                        return fail(
                            "engine_status",
                            format!(
                                "op {i}: {} reported {:?} with {} results ({:?}), expected {status:?} with {n}{}",
                                e.name,
                                r.1,
                                r.2,
                                r.3,
                                if push { " after pushback" } else { "" }
                            ),
                        );
                    }
                    expected.push((e.name.to_string(), (r.1, r.2)));
                    // What the engine's report says it did, now checked.
                    let effect = match r.1 {
                        _ if pushed => Some(Effect::Strike),
                        EngineStatus::Ok | EngineStatus::NoResults => Some(Effect::Success),
                        _ => None,
                    };
                    if let Some(effect) = effect {
                        rests
                            .entry(e.name.to_string())
                            .or_default()
                            .apply(effect, *start, *end);
                    }
                }
                // Results never wait on the slowest engine: with two
                // engines answering at once with results, the search ends
                // soon after, however long the others would take.
                if !faulty {
                    let quick = cloak_web::search::ENGINES
                        .iter()
                        .filter(|e| options.time_range.is_none() || e.time_range)
                        .filter(|e| {
                            rests
                                .get(e.name)
                                .is_none_or(|r| r.resting(*start, None) == Some(false))
                        })
                        .filter(|e| quick_with_results(&w.plans[&(*i, e.name.to_string())], e.name))
                        .count();
                    // Each later page waits out the engine's gap (3s at
                    // most); then the grace, and some slack.
                    let pages = options.pages.clamp(1, 5) as u32;
                    let bound = Duration::from_secs(3) * (pages - 1)
                        + cloak_web::search::STRAGGLER_GRACE
                        + Duration::from_secs(3);
                    if quick >= cloak_web::search::ENOUGH_ENGINES && *end - *start > bound {
                        return fail(
                            "no_wait_on_the_slowest",
                            format!(
                                "op {i}: {quick} engines answered at once, but the search took {:?} (at most {bound:?})",
                                *end - *start
                            ),
                        );
                    }
                }
                let answered = expected
                    .iter()
                    .any(|(_, (s, _))| matches!(s, EngineStatus::Ok | EngineStatus::NoResults));
                match outcome {
                    Outcome::Found { reports, results } => {
                        if !answered && !faulty {
                            return fail(
                                "engine_status",
                                format!("op {i}: found results though no engine answered"),
                            );
                        }
                        let any = expected
                            .iter()
                            .any(|(_, (s, n))| *s == EngineStatus::Ok && *n > 0);
                        if any != (*results > 0) && !faulty {
                            return fail(
                                "partial_results",
                                format!("op {i}: {results} results merged; expected some: {any}"),
                            );
                        }
                        let mut statuses: Vec<String> = reports
                            .iter()
                            .map(|r| format!("{}={:?}/{}/{:?}", r.0, r.1, r.2, r.3))
                            .collect();
                        statuses.sort();
                        trace.push(format!(
                            "op {i} {start:?}..{end:?} found {results} [{}]",
                            statuses.join(" ")
                        ));
                    }
                    Outcome::SearchFailed(e) => {
                        if answered && !faulty {
                            return fail(
                                "engine_status",
                                format!("op {i}: failed ({e}) though an engine answered"),
                            );
                        }
                        trace.push(format!("op {i} {start:?}..{end:?} search failed: {e}"));
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    // Isolation: each fetch one key (redirects included), each engine
    // query one key, none shared.
    if mode != Mode::Direct {
        let mut owners: BTreeMap<&str, (usize, String)> = BTreeMap::new();
        for t in &w.tunnels {
            let owner = match &ops[t.op] {
                Op::Fetch { .. } => {
                    if !t.isolation.starts_with("fetch:") {
                        return fail(
                            "isolation_keys",
                            format!("op {}: fetch under key {}", t.op, t.isolation),
                        );
                    }
                    "fetch".to_string()
                }
                Op::Search { .. } => {
                    let path = t.line.split_whitespace().nth(1).unwrap_or("");
                    let engine =
                        engine_of(path.trim_start_matches("http://search.sim")).unwrap_or("?");
                    if !t.line.is_empty() && !t.isolation.starts_with(&format!("search:{engine}:"))
                    {
                        return fail(
                            "isolation_keys",
                            format!("op {}: {engine} queried under key {}", t.op, t.isolation),
                        );
                    }
                    t.isolation.split(':').nth(1).unwrap_or("").to_string()
                }
            };
            match owners.get(t.isolation.as_str()) {
                Some((op, o)) if *op != t.op || *o != owner => {
                    return fail(
                        "isolation_keys",
                        format!(
                            "key {} used by op {op} ({o}) and op {} ({owner})",
                            t.isolation, t.op
                        ),
                    );
                }
                _ => {
                    owners.insert(&t.isolation, (t.op, owner));
                }
            }
        }
        // And each operation's engine has one key.
        let mut per: BTreeMap<(usize, String), BTreeSet<&str>> = BTreeMap::new();
        for t in &w.tunnels {
            if let Op::Search { .. } = ops[t.op] {
                let engine = t.isolation.split(':').nth(1).unwrap_or("").to_string();
                per.entry((t.op, engine)).or_default().insert(&t.isolation);
            } else {
                per.entry((t.op, "fetch".into()))
                    .or_default()
                    .insert(&t.isolation);
            }
        }
        if let Some(((op, what), keys)) = per.iter().find(|(_, k)| k.len() > 1) {
            return fail(
                "isolation_keys",
                format!("op {op}'s {what} used {} keys: {keys:?}", keys.len()),
            );
        }
    }
    // Everything that crossed the network, in order: which exit each
    // connection took and under which key, and what each site served.
    trace.extend(w.tunnels.iter().map(|t| {
        format!(
            "tunnel {} {} {} {} {:?} {}",
            t.op, t.exit, t.isolation, t.host, t.resolved, t.line
        )
    }));
    trace.extend(
        w.hits
            .iter()
            .map(|h| format!("hit {} {} {} {} {}", h.op, h.site, h.from, h.method, h.path)),
    );
    trace.extend(w.direct.iter().map(|d| format!("direct {d}")));
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if debug {
        for line in &trace {
            eprintln!("web: seed {seed} trace: {line}");
        }
    }
    trace.hash(&mut h);
    Ok(format!("{:016x}", h.finish()))
}
