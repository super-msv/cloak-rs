//! The command line: `cloak fetch URL…` and `cloak search QUERY`.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use cloak_reqwest::cli::{TorArgs, VpnArgs};
use cloak_reqwest::persona::{Persona, Settings};
use cloak_reqwest::safe;

use crate::network::{Plan, plan};
use crate::{
    FetchOptions, Format, Network, Page, Render, SafeSearch, SearchOptions, SearchResults,
    TimeRange, Web,
};

#[derive(Parser)]
#[command(
    name = "cloak",
    about = "Private web fetch and search, through your VPN or Tor",
    disable_version_flag = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read web pages: the main content as Markdown (or text, cleaned HTML,
    /// the raw body), through your VPN or Tor.
    Fetch(FetchArgs),
    /// Search the web with several engines at once, each over its own exit,
    /// results merged.
    Search(SearchArgs),
}

#[derive(Args)]
struct NetArgs {
    /// Connect directly, not through the VPN or Tor: sites then see your
    /// address. Without it and with no VPN set up, requests go over Tor.
    #[arg(
        long,
        env = "CLOAK_WEB_DIRECT",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    direct: bool,
    /// Say which way requests go.
    #[arg(short, long)]
    verbose: bool,
    /// The browser to render pages with (Firefox or Chrome); default: the
    /// first one installed.
    #[arg(long, env = "CLOAK_WEB_BROWSER", value_name = "PATH")]
    browser: Option<std::path::PathBuf>,
    /// The time zone the rendering browser shows: UTC (the default, the
    /// same for every cloak user), an IANA name (Europe/Zurich), or `exit`
    /// for the VPN exit's country (with one --country).
    #[arg(long, env = "CLOAK_IDENTITY_TIMEZONE", value_name = "ZONE")]
    timezone: Option<String>,
    /// The language requests and the browser ask for: en-US (the
    /// default), a tag (de-CH), or `exit`.
    #[arg(long, env = "CLOAK_IDENTITY_LOCALE", value_name = "TAG")]
    locale: Option<String>,
    #[command(flatten)]
    vpn: VpnArgs,
    #[command(flatten)]
    tor: TorArgs,
}

#[derive(Args)]
struct FetchArgs {
    /// The URLs to read (`https://` is assumed when left out).
    #[arg(required = true, value_name = "URL")]
    urls: Vec<String>,
    /// Output format: markdown, text, html (cleaned) or raw.
    #[arg(short, long, default_value = "markdown")]
    format: Format,
    /// The body exactly as received, not cleaned (images and other binary
    /// bodies too): the same as --format raw.
    #[arg(long)]
    raw: bool,
    /// Characters to print at most (default 30000; everything for raw);
    /// the rest with --start-index.
    #[arg(long, value_name = "N")]
    max_length: Option<usize>,
    /// The character to start from.
    #[arg(long, default_value_t = 0, value_name = "N")]
    start_index: usize,
    /// Seconds the whole fetch may take.
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    timeout: u64,
    /// Render the page in a browser first: auto (when it needs
    /// JavaScript), never or always.
    #[arg(long, default_value = "auto")]
    render: Render,
    /// List the page's links at the end.
    #[arg(long)]
    links: bool,
    /// Keep images (as links).
    #[arg(long)]
    images: bool,
    /// With --json, also include the raw body next to the cleaned content.
    #[arg(long)]
    include_raw: bool,
    /// Redirects to follow at most.
    #[arg(long, default_value_t = 10, value_name = "N")]
    max_redirects: usize,
    /// Bytes of body to read at most (default 10 MB).
    #[arg(long, value_name = "BYTES")]
    max_body: Option<usize>,
    /// Also fetch addresses on this machine and private networks (refused
    /// by default, so a page can't steer an agent to internal services).
    #[arg(long)]
    allow_local: bool,
    /// Print JSON: the page with where it came from (one object, or an
    /// array for several URLs).
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    net: NetArgs,
}

#[derive(Args)]
struct SearchArgs {
    /// What to search for.
    #[arg(required = true, value_name = "QUERY")]
    query: Vec<String>,
    /// Results to show.
    #[arg(short = 'n', long, default_value_t = 10)]
    max_results: usize,
    /// Result pages to read from each engine (1 to 5).
    #[arg(long, default_value_t = 1)]
    pages: usize,
    /// Engines to ask, comma-separated: duckduckgo, brave, startpage,
    /// mojeek, marginalia, wikipedia (default: all).
    #[arg(long, value_delimiter = ',')]
    engines: Vec<String>,
    /// Only results from this site.
    #[arg(long, value_name = "DOMAIN")]
    site: Option<String>,
    /// Only recent results: day, week, month or year.
    #[arg(long)]
    time: Option<TimeRange>,
    /// A country to favour (us, de…).
    #[arg(long)]
    region: Option<String>,
    /// A language to favour (en, de…).
    #[arg(long)]
    language: Option<String>,
    /// Safe search: off, moderate or strict.
    #[arg(long, default_value = "moderate")]
    safe: SafeSearch,
    /// Seconds the search may take.
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    timeout: u64,
    /// Print JSON: the results and how each engine did.
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    net: NetArgs,
}

/// The network for these options: the VPN, Tor when there's none, directly
/// only when asked.
async fn network(net: &NetArgs) -> Result<Network, String> {
    if net.direct && net.tor.enabled() {
        return Err("--direct and --tor don't go together: pick one".into());
    }
    let builder = net.tor.builder(&net.vpn);
    // Asked for Tor over the VPN, without one: an error, not Tor alone.
    if let Err(e) = &builder
        && net.tor.enabled()
        && !net.direct
    {
        return Err(e.clone());
    }
    let network = match plan(net.direct, builder, cloak_reqwest::envfile::locked())
        .map_err(|e| e.to_string())?
    {
        Plan::Direct => {
            if net.verbose {
                eprintln!("cloak: connecting directly (--direct): sites see your address");
            }
            Network::Direct
        }
        Plan::Configured(builder) => Network::from_builder(builder)
            .await
            .map_err(|e| e.to_string())?,
        Plan::Tor => {
            if net.verbose {
                eprintln!(
                    "cloak: no VPN set up (`cloak setup`), so going over Tor (--direct connects \
                     directly)"
                );
            }
            Network::tor().await.map_err(|e| e.to_string())?
        }
    };
    if net.verbose && !matches!(network, Network::Direct) {
        eprintln!("cloak: requests go through {}", network.name());
    }
    Ok(network)
}

fn web(
    network: Network,
    net: &NetArgs,
    allow_local: bool,
    max_body: Option<usize>,
) -> Result<Web, String> {
    // `exit` is the one country asked for, when going through the VPN.
    let exit = match (net.vpn.country.as_slice(), &network) {
        ([one], Network::Cloak(_)) => Some(one.as_str()),
        _ => None,
    };
    let settings = Settings {
        timezone: net.timezone.clone(),
        locale: net.locale.clone(),
        ..Default::default()
    }
    .over(Settings::from_env());
    let (persona, note) = Persona::resolve(&settings, exit)?;
    if let Some(n) = note {
        eprintln!("cloak: identity: {n}");
    }
    if net.verbose {
        eprintln!("cloak: the browser shows {}", persona.describe());
    }
    let mut builder = Web::builder(network)
        .allow_local(allow_local)
        .persona(persona);
    if let Some(b) = max_body {
        builder = builder.max_body(b);
    }
    if let Some(path) = &net.browser {
        builder = builder.browser(path);
    }
    Ok(builder.build())
}

/// A page for people: a short header, then the content.
fn human_page(page: &Page) -> String {
    let mut out = String::new();
    let markdown = page.format == Format::Markdown;
    if page.format == Format::Raw {
        return page.content.clone();
    }
    if let Some(title) = &page.title {
        out.push_str(&if markdown {
            format!("# {title}\n\n")
        } else {
            format!("{title}\n\n")
        });
    }
    let mut meta = vec![page.final_url.clone()];
    if let Some(b) = &page.byline {
        meta.push(format!("by {b}"));
    }
    if let Some(p) = &page.published {
        meta.push(p.clone());
    }
    meta.push(format!("via {}", page.exit));
    if page.status >= 400 {
        meta.push(format!("HTTP {}", page.status));
    }
    out.push_str(&meta.join(" · "));
    out.push_str("\n\n");
    out.push_str(&page.content);
    if !page.links.is_empty() {
        out.push_str("\n\nLinks:\n");
        for l in &page.links {
            out.push_str(&format!("- {} <{}>\n", l.text, l.url));
        }
    }
    out
}

fn human_search(found: &SearchResults) -> String {
    let mut out = String::new();
    for (i, r) in found.results.iter().enumerate() {
        out.push_str(&format!("{}. {}\n   {}\n", i + 1, r.title, r.url));
        if !r.snippet.is_empty() {
            out.push_str(&format!("   {}\n", r.snippet));
        }
        let mut tail = r.engines.join(", ");
        if let Some(p) = &r.published {
            tail.push_str(&format!("; {p}"));
        }
        out.push_str(&format!("   ({tail})\n\n"));
    }
    if found.results.is_empty() {
        out.push_str("No results.\n");
    }
    out
}

/// How each engine did, for stderr, when one didn't answer.
fn engine_summary(found: &SearchResults) -> Option<String> {
    use crate::EngineStatus::*;
    let trouble: Vec<String> = found
        .engines
        .iter()
        .filter(|e| !matches!(e.status, Ok | NoResults))
        .map(|e| e.summary())
        .collect();
    (!trouble.is_empty()).then(|| format!("cloak search: {}", trouble.join("; ")))
}

async fn fetch(args: FetchArgs) -> Result<bool, String> {
    let network = network(&args.net).await?;
    let web = web(network, &args.net, args.allow_local, args.max_body)?;
    let format = if args.raw { Format::Raw } else { args.format };
    let options = FetchOptions {
        format,
        max_length: args.max_length,
        start_index: args.start_index,
        timeout_secs: Some(args.timeout),
        render: args.render,
        include_links: args.links,
        include_images: args.images,
        include_raw: args.include_raw,
        raw_bytes: args.raw,
        max_redirects: args.max_redirects,
        ..FetchOptions::default()
    };
    let several = args.urls.len() > 1;
    let mut pages = Vec::new();
    let mut ok = true;
    let mut stdout = std::io::stdout().lock();
    for (i, url) in args.urls.iter().enumerate() {
        match web.fetch(url, &options).await {
            Result::Ok(page) => {
                for note in &page.notes {
                    eprintln!("cloak fetch: {url}: {}", safe::line(note));
                }
                if page.status >= 400 {
                    ok = false;
                }
                if args.json {
                    pages.push(serde_json::to_value(&page).unwrap_or_default());
                    continue;
                }
                if several && i > 0 {
                    let _ = stdout.write_all(b"\n\n---\n\n");
                }
                // Raw bytes go out exactly as received.
                match (&page.raw_bytes, args.raw) {
                    (Some(bytes), true) => {
                        let _ = stdout.write_all(bytes);
                    }
                    _ => {
                        let _ = writeln!(stdout, "{}", safe::text(&human_page(&page)));
                    }
                }
            }
            Err(e) => {
                ok = false;
                eprintln!("cloak fetch: {}", safe::text(&e.to_string()));
                if args.json {
                    pages.push(serde_json::json!({"source_url": url, "error": e.to_string(), "kind": e.kind()}));
                }
            }
        }
    }
    if args.json {
        let value = if several {
            serde_json::Value::Array(pages)
        } else {
            pages.pop().unwrap_or_default()
        };
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    }
    Ok(ok)
}

async fn search(args: SearchArgs) -> Result<bool, String> {
    let network = network(&args.net).await?;
    let web = web(network, &args.net, false, None)?;
    let options = SearchOptions {
        query: args.query.join(" "),
        max_results: args.max_results,
        pages: args.pages,
        engines: (!args.engines.is_empty()).then_some(args.engines),
        site: args.site,
        time_range: args.time,
        region: args.region,
        language: args.language,
        safe_search: args.safe,
        timeout_secs: Some(args.timeout),
        fresh: true,
    };
    let found = web.search(&options).await.map_err(|e| e.to_string())?;
    if let Some(summary) = engine_summary(&found) {
        eprintln!("{}", safe::text(&summary));
    }
    let out = if args.json {
        serde_json::to_string_pretty(&found).unwrap_or_default() + "\n"
    } else {
        safe::text(&human_search(&found)).into_owned()
    };
    print!("{out}");
    Ok(true)
}

/// The names of the commands [`main_from`] takes.
pub fn command_names() -> Vec<String> {
    use clap::CommandFactory;
    Cli::command()
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .collect()
}

/// Runs the command line: `args` is `cloak <fetch|search> …`.
pub fn main_from(args: Vec<OsString>) -> ExitCode {
    let warnings = cloak_reqwest::envfile::load_default();
    let cli = match Cli::try_parse_from(args) {
        Result::Ok(c) => c,
        Err(e) => e.exit(),
    };
    for warning in warnings {
        eprintln!("cloak: warning: {warning}");
    }
    // `RUST_LOG=cloak_web=debug`: what took how long (each engine, page
    // and connection), on stderr.
    if let Ok(filter) = std::env::var("RUST_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(false)
            .try_init();
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Result::Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak: {e}");
            return ExitCode::from(2);
        }
    };
    let result = runtime.block_on(async move {
        match cli.command {
            Command::Fetch(a) => fetch(a).await,
            Command::Search(a) => search(a).await.map_err(|e| format!("cloak search: {e}")),
        }
    });
    match result {
        Result::Ok(true) => ExitCode::SUCCESS,
        Result::Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!(
                "{}",
                if e.starts_with("cloak") {
                    e
                } else {
                    format!("cloak: {e}")
                }
            );
            ExitCode::from(1)
        }
    }
}
