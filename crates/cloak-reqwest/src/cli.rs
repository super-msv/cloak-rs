//! Command-line VPN options shared by the cloak tools (feature `cli`).
//!
//! Flatten [`VpnArgs`] into a clap parser and call [`VpnArgs::builder`].

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, ValueEnum};

use crate::ClientBuilder;
use crate::provider::{
    AirVpn, AzireVpn, Ivpn, Mullvad, NordVpn, Ovpn, Pia, Proton, ProviderExt, Surfshark, WgQuick,
    Windscribe,
};
use crate::strategy::{ProviderWeighted, Random, RoundRobin, Sequential, Sticky, Strategy};

/// VPN providers, credentials and strategy. Every option can also be set
/// through the environment variable shown in `--help`.
///
/// # Examples
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use clap::Parser;
/// use cloak_reqwest::cli::VpnArgs;
///
/// #[derive(Parser)]
/// struct Args {
///     #[command(flatten)]
///     vpn: VpnArgs,
///     url: String,
/// }
///
/// // The settings files first, so they count as environment variables.
/// for warning in cloak_reqwest::envfile::load_default() {
///     eprintln!("{warning}");
/// }
/// let args = Args::parse();
/// let client = args.vpn.builder()?.build().await?;
/// let body = client.get(&args.url).send().await?.text().await?;
/// # Ok(()) }
/// ```
#[derive(Args, Debug, Clone)]
pub struct VpnArgs {
    /// IVPN WireGuard private key (base64).
    #[arg(
        long,
        env = "IVPN_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub ivpn_key: Option<String>,

    /// Preshared key that IVPN pairs with the private key, if any (base64).
    #[arg(
        long,
        env = "IVPN_PRESHARED_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub ivpn_preshared_key: Option<String>,

    /// IP address IVPN assigned to the key.
    #[arg(
        long,
        env = "IVPN_ADDRESS",
        requires = "ivpn_key",
        help_heading = "VPN"
    )]
    pub ivpn_address: Option<String>,

    /// Only use IVPN servers in these countries (exit countries with multi-hop).
    #[arg(
        long,
        env = "IVPN_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub ivpn_country: Vec<String>,

    /// UDP port for IVPN servers (single-hop): e.g. 53, 80, 443, 2049.
    #[arg(long, env = "IVPN_PORT", default_value_t = 2049, help_heading = "VPN")]
    pub ivpn_port: u16,

    /// Route IVPN traffic through two servers in different countries.
    #[arg(
        long,
        env = "IVPN_MULTIHOP",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub ivpn_multihop: bool,

    /// With --ivpn-multihop, only enter through these countries.
    #[arg(
        long,
        env = "IVPN_ENTRY_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub ivpn_entry_country: Vec<String>,

    /// Proton WireGuard private key (base64), usable on every Proton server.
    #[arg(
        long,
        env = "PROTON_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub proton_key: Option<String>,

    /// The Address from the Proton config the key came from (usually 10.2.0.2).
    #[arg(
        long,
        env = "PROTON_ADDRESS",
        default_value = "10.2.0.2",
        help_heading = "VPN"
    )]
    pub proton_address: String,

    /// Directory of Proton VPN WireGuard .conf files.
    #[arg(long, env = "PROTON_CONFIG_DIR", help_heading = "VPN")]
    pub proton_dir: Option<PathBuf>,

    /// Only use Proton servers that exit in these countries.
    #[arg(
        long,
        env = "PROTON_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub proton_country: Vec<String>,

    /// Use Proton's Secure Core servers (enter via CH/IS/SE, exit elsewhere).
    #[arg(
        long,
        env = "PROTON_SECURE_CORE",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub proton_secure_core: bool,

    /// Use only servers on Proton's free plan.
    #[arg(
        long,
        env = "PROTON_FREE_ONLY",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub proton_free_only: bool,

    /// Mullvad WireGuard private key (base64), from its WireGuard config generator.
    #[arg(
        long,
        env = "MULLVAD_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub mullvad_key: Option<String>,

    /// The Address from the Mullvad config the key came from.
    #[arg(
        long,
        env = "MULLVAD_ADDRESS",
        requires = "mullvad_key",
        help_heading = "VPN"
    )]
    pub mullvad_address: Option<String>,

    /// Only use Mullvad servers in these countries (exit countries with multi-hop).
    #[arg(
        long,
        env = "MULLVAD_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub mullvad_country: Vec<String>,

    /// UDP port for Mullvad servers (single-hop): 51820, 53, 123, or most of 4000-60000.
    #[arg(
        long,
        env = "MULLVAD_PORT",
        default_value_t = 51820,
        help_heading = "VPN"
    )]
    pub mullvad_port: u16,

    /// Use only servers Mullvad owns (not rented).
    #[arg(
        long,
        env = "MULLVAD_OWNED_ONLY",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub mullvad_owned_only: bool,

    /// Route Mullvad traffic through two servers in different countries (needs --mullvad-entry-country).
    #[arg(
        long,
        env = "MULLVAD_MULTIHOP",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub mullvad_multihop: bool,

    /// With --mullvad-multihop, enter through these countries.
    #[arg(
        long,
        env = "MULLVAD_ENTRY_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub mullvad_entry_country: Vec<String>,

    /// NordVPN NordLynx private key (base64).
    #[arg(
        long,
        env = "NORDVPN_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub nordvpn_key: Option<String>,

    /// NordVPN access token, used to fetch the NordLynx private key instead of --nordvpn-key.
    #[arg(
        long,
        env = "NORDVPN_TOKEN",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub nordvpn_token: Option<String>,

    /// In-tunnel address for NordVPN (the same for everyone).
    #[arg(
        long,
        env = "NORDVPN_ADDRESS",
        default_value = "10.5.0.2",
        help_heading = "VPN"
    )]
    pub nordvpn_address: String,

    /// Only use NordVPN servers in these countries.
    #[arg(
        long,
        env = "NORDVPN_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub nordvpn_country: Vec<String>,

    /// Use NordVPN's P2P servers instead of its standard ones.
    #[arg(
        long,
        env = "NORDVPN_P2P",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub nordvpn_p2p: bool,

    /// Surfshark WireGuard private key (base64), from Manual setup.
    #[arg(
        long,
        env = "SURFSHARK_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub surfshark_key: Option<String>,

    /// The Address from a Surfshark WireGuard config.
    #[arg(
        long,
        env = "SURFSHARK_ADDRESS",
        default_value = "10.14.0.2",
        help_heading = "VPN"
    )]
    pub surfshark_address: String,

    /// Only use Surfshark servers in these countries.
    #[arg(
        long,
        env = "SURFSHARK_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub surfshark_country: Vec<String>,

    /// Windscribe WireGuard private key (base64), from its config generator.
    #[arg(
        long,
        env = "WINDSCRIBE_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub windscribe_key: Option<String>,

    /// The PresharedKey from the same Windscribe config.
    #[arg(
        long,
        env = "WINDSCRIBE_PRESHARED_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub windscribe_preshared_key: Option<String>,

    /// The Address from the same Windscribe config.
    #[arg(long, env = "WINDSCRIBE_ADDRESS", help_heading = "VPN")]
    pub windscribe_address: Option<String>,

    /// Only use Windscribe servers in these countries.
    #[arg(
        long,
        env = "WINDSCRIBE_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub windscribe_country: Vec<String>,

    /// UDP port for Windscribe servers: 53, 80, 123, 443, 1194 or 65142.
    #[arg(
        long,
        env = "WINDSCRIBE_PORT",
        default_value_t = 443,
        help_heading = "VPN"
    )]
    pub windscribe_port: u16,

    /// Use only the locations on Windscribe's free plan.
    #[arg(
        long,
        env = "WINDSCRIBE_FREE_ONLY",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub windscribe_free_only: bool,

    /// AirVPN WireGuard private key (base64), from the Config Generator.
    #[arg(
        long,
        env = "AIRVPN_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub airvpn_key: Option<String>,

    /// The PresharedKey from the same AirVPN config.
    #[arg(
        long,
        env = "AIRVPN_PRESHARED_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub airvpn_preshared_key: Option<String>,

    /// The Address from the same AirVPN config.
    #[arg(long, env = "AIRVPN_ADDRESS", help_heading = "VPN")]
    pub airvpn_address: Option<String>,

    /// Only use AirVPN servers in these countries.
    #[arg(
        long,
        env = "AIRVPN_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub airvpn_country: Vec<String>,

    /// UDP port for AirVPN servers: 1637 or 47107.
    #[arg(
        long,
        env = "AIRVPN_PORT",
        default_value_t = 1637,
        help_heading = "VPN"
    )]
    pub airvpn_port: u16,

    /// OVPN WireGuard private key (base64), from a downloaded OVPN WireGuard config.
    #[arg(
        long,
        env = "OVPN_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub ovpn_key: Option<String>,

    /// The Address from the same OVPN config.
    #[arg(
        long,
        env = "OVPN_ADDRESS",
        requires = "ovpn_key",
        help_heading = "VPN"
    )]
    pub ovpn_address: Option<String>,

    /// Only use OVPN servers in these countries.
    #[arg(
        long,
        env = "OVPN_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub ovpn_country: Vec<String>,

    /// AzireVPN WireGuard private key (base64), from a downloaded AzireVPN config.
    #[arg(
        long,
        env = "AZIREVPN_PRIVATE_KEY",
        hide_env_values = true,
        help_heading = "VPN"
    )]
    pub azirevpn_key: Option<String>,

    /// The Address from the same AzireVPN config.
    #[arg(
        long,
        env = "AZIREVPN_ADDRESS",
        requires = "azirevpn_key",
        help_heading = "VPN"
    )]
    pub azirevpn_address: Option<String>,

    /// Only use AzireVPN locations in these countries.
    #[arg(
        long,
        env = "AZIREVPN_COUNTRY",
        value_delimiter = ',',
        help_heading = "VPN"
    )]
    pub azirevpn_country: Vec<String>,

    /// Private Internet Access username (p1234567); registers a key on one server per region at startup.
    #[arg(long, env = "PIA_USER", help_heading = "VPN")]
    pub pia_user: Option<String>,

    /// Private Internet Access password.
    #[arg(long, env = "PIA_PASS", hide_env_values = true, help_heading = "VPN")]
    pub pia_pass: Option<String>,

    /// Only use PIA regions in these countries (fewer key registrations).
    #[arg(long, env = "PIA_COUNTRY", value_delimiter = ',', help_heading = "VPN")]
    pub pia_country: Vec<String>,

    /// Use only PIA regions that support port forwarding.
    #[arg(
        long,
        env = "PIA_PORT_FORWARD_ONLY",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub pia_port_forward_only: bool,

    /// Any WireGuard (wg-quick) .conf file, or a directory of them. Repeatable.
    /// Prefix with a provider name to label the endpoints, e.g.
    /// `warp=./wgcf-profile.conf` (default label: `wireguard`). In the
    /// environment, separate several with `;`.
    #[arg(
        long = "wg-config",
        env = "CLOAK_WG_CONFIG",
        value_name = "[NAME=]PATH",
        value_delimiter = ';',
        help_heading = "VPN"
    )]
    pub wg_config: Vec<PathBuf>,

    /// Only use servers whose traffic exits in these countries, across all
    /// providers (ISO codes, comma-separated, e.g. "us,ch"). For multi-hop
    /// routes this is the exit country.
    #[arg(
        long,
        value_delimiter = ',',
        env = "CLOAK_COUNTRY",
        help_heading = "VPN"
    )]
    pub country: Vec<String>,

    /// Only use these providers' servers (comma-separated names as in
    /// --list-endpoints, e.g. "proton,mullvad", or --wg-config labels).
    #[arg(
        long,
        value_delimiter = ',',
        env = "CLOAK_PROVIDER",
        help_heading = "VPN"
    )]
    pub provider: Vec<String>,

    /// Multihop across providers: reach every exit through a tunnel to this
    /// provider, e.g. "ivpn", or "ivpn:ch,se" to enter in those countries.
    /// It sees your address, the exit sees your destinations, neither sees
    /// both. Its credentials must be set too; its servers then serve only as
    /// entries.
    #[arg(
        long,
        env = "CLOAK_ENTRY",
        value_name = "PROVIDER[:COUNTRY]",
        help_heading = "VPN"
    )]
    pub entry: Option<String>,

    /// Disguise WireGuard on networks that block or flag it. `tcp`: wrap it
    /// in TCP to port 443 (Mullvad). `port`: use UDP port 443 (IVPN,
    /// Windscribe) or 53 (Mullvad). It applies to the servers this machine
    /// connects to (with --entry, the entry provider's); other providers'
    /// servers there are an error.
    #[arg(long, env = "CLOAK_OBFUSCATE", value_enum, help_heading = "VPN")]
    pub obfuscate: Option<ObfuscateArg>,

    /// Provider weights for --strategy provider-weighted, e.g. "ivpn=2,proton=1".
    /// Unlisted providers weigh 1; 0 excludes one.
    #[arg(long, value_delimiter = ',', help_heading = "VPN")]
    pub provider_weight: Vec<String>,

    /// How a new site (or, with --sticky 0, each connection) picks its VPN
    /// endpoint. `round-robin` takes the next one; `sequential` stays on one
    /// until it fails; `random` picks uniformly among all endpoints;
    /// `provider-weighted` first picks a provider (evenly, or by
    /// --provider-weight), then a random endpoint within it.
    #[arg(long, env = "CLOAK_STRATEGY", value_enum, default_value_t = StrategyArg::RoundRobin, help_heading = "VPN")]
    pub strategy: StrategyArg,

    /// Keep each site (example.com, with all its subdomains) on the same VPN
    /// endpoint until it goes unused for this many seconds; different sites
    /// still get different endpoints. 0 gives every connection a fresh pick,
    /// which sites can notice: one visitor from many addresses is rare.
    #[arg(
        long,
        env = "CLOAK_STICKY",
        default_value_t = crate::strategy::DEFAULT_STICKY.as_secs(),
        value_name = "SECONDS",
        help_heading = "VPN"
    )]
    pub sticky: u64,

    /// Keep providers' servers in listing order instead of shuffling them.
    #[arg(long, help_heading = "VPN")]
    pub no_shuffle: bool,

    /// Add a post-quantum key exchange (ML-KEM-1024) to WireGuard's, on
    /// servers that offer one (Mullvad's), and leave out every server that
    /// doesn't: traffic recorded today then stays secret even from a
    /// future quantum computer. If the exchange fails, the server counts
    /// as down; nothing falls back to WireGuard alone. Also `pq`.
    #[arg(
        long,
        alias = "pq",
        env = "CLOAK_QUANTUM_RESISTANT",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "VPN"
    )]
    pub quantum_resistant: bool,

    /// How the names needed before a tunnel is up (providers' API hosts,
    /// servers' names) are looked up. By default over DNS over HTTPS to
    /// quad9, then mullvad, then cloudflare, at addresses built into cloak:
    /// your network sees a TLS connection to the resolver, not the names.
    /// Name resolvers (quad9, mullvad, cloudflare, or
    /// https://HOST/PATH@ADDRESS[+ADDRESS]) to use others, or `system` for
    /// the system's resolver, in the clear. Lookups inside the VPN don't
    /// change.
    #[arg(
        long,
        env = "CLOAK_BOOTSTRAP_DNS",
        value_delimiter = ',',
        value_name = "RESOLVER|system",
        help_heading = "VPN"
    )]
    pub bootstrap_dns: Vec<String>,

    /// Print the VPN endpoints that would be used, then exit.
    #[arg(long, help_heading = "VPN")]
    pub list_endpoints: bool,
}

/// `--strategy`: how a new site picks its endpoint.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum StrategyArg {
    /// Each new site takes the next endpoint in turn.
    RoundRobin,
    /// The first working endpoint, always.
    Sequential,
    /// A random endpoint.
    Random,
    /// A random provider by `--provider-weight`, then a random endpoint of it.
    ProviderWeighted,
}

/// `--obfuscate`: how to get WireGuard past networks that block it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ObfuscateArg {
    /// WireGuard inside TCP, with Mullvad's udp-over-tcp.
    Tcp,
    /// WireGuard on a port that's rarely blocked (443 or 53).
    Port,
}

/// The TCP port udp-over-tcp connects to: Mullvad also listens on 80 and
/// 5001, but 443 is the one networks leave open.
const UDP_OVER_TCP_PORT: u16 = 443;

impl VpnArgs {
    /// Every environment variable these options read, e.g. for tests that
    /// must run without the user's VPN credentials.
    pub fn env_vars() -> Vec<String> {
        use clap::Args as _;
        VpnArgs::augment_args(clap::Command::new("cloak"))
            .get_arguments()
            .filter_map(|a| a.get_env())
            .map(|e| e.to_string_lossy().into_owned())
            .collect()
    }

    /// A builder with the configured providers and strategy. Errors are
    /// messages meant for the user.
    pub fn builder(&self) -> Result<ClientBuilder, String> {
        let args = self;
        if !args.provider_weight.is_empty()
            && !matches!(args.strategy, StrategyArg::ProviderWeighted)
        {
            return Err("--provider-weight needs --strategy provider-weighted".into());
        }
        let strategy: Box<dyn Strategy> = match args.strategy {
            StrategyArg::RoundRobin => Box::new(RoundRobin::default()),
            StrategyArg::Sequential => Box::new(Sequential::default()),
            StrategyArg::Random => Box::new(Random),
            StrategyArg::ProviderWeighted => {
                let mut strategy = ProviderWeighted::new();
                for pair in &args.provider_weight {
                    let bad = || format!("bad --provider-weight `{pair}`: use name=number");
                    let (name, weight) = pair.split_once('=').ok_or_else(bad)?;
                    let weight: f64 = weight.trim().parse().map_err(|_| bad())?;
                    if !weight.is_finite() || weight < 0.0 {
                        return Err(bad());
                    }
                    strategy = strategy.weight(name.trim(), weight);
                }
                Box::new(strategy)
            }
        };
        let strategy: Box<dyn Strategy> = if args.sticky > 0 {
            Box::new(Sticky::new(strategy, Duration::from_secs(args.sticky)))
        } else {
            strategy
        };
        let mut builder = ClientBuilder::default()
            .strategy_boxed(strategy)
            .quantum_resistant(args.quantum_resistant);
        if !args.bootstrap_dns.is_empty() {
            builder =
                builder.bootstrap_dns(crate::doh::BootstrapDns::parse_list(&args.bootstrap_dns)?);
        }
        let mut any = false;
        // Providers whose servers --obfuscate applies to but can't do it.
        let mut unobfuscated: Vec<&str> = Vec::new();
        let obfuscate = |name: &'static str, unobfuscated: &mut Vec<&str>| {
            let mode = args.obfuscate.filter(|_| self.on_network(name))?;
            if !obfuscation_modes(name).contains(&mode.name()) {
                unobfuscated.push(name);
                return None;
            }
            Some(mode)
        };

        if let (Some(key), Some(address)) = (&args.ivpn_key, &args.ivpn_address) {
            let mut ivpn = Ivpn::new(key, address)
                .map_err(|e| e.to_string())?
                .port(args.ivpn_port);
            if let Some(psk) = &args.ivpn_preshared_key {
                ivpn = ivpn.preshared_key(psk).map_err(|e| e.to_string())?;
            }
            for c in &args.ivpn_country {
                ivpn = ivpn.country(c);
            }
            if obfuscate("ivpn", &mut unobfuscated).is_some() {
                if args.ivpn_multihop {
                    return Err("--obfuscate port doesn't work with --ivpn-multihop, which \
                         uses a fixed port per exit server"
                        .into());
                }
                ivpn = ivpn.port(443);
            }
            if args.ivpn_multihop {
                ivpn = ivpn.multihop();
                for c in &args.ivpn_entry_country {
                    ivpn = ivpn.entry_country(c);
                }
            }
            builder = add(builder, ivpn, args.no_shuffle);
            any = true;
        } else if args.ivpn_key.is_some() {
            return Err("--ivpn-key needs --ivpn-address (or IVPN_ADDRESS)".into());
        }

        if args.proton_key.is_some() || args.proton_dir.is_some() {
            let mut proton = Proton::new();
            if let Some(key) = &args.proton_key {
                proton = proton
                    .key(key, &args.proton_address)
                    .map_err(|e| e.to_string())?;
            }
            if let Some(dir) = &args.proton_dir {
                proton = proton.config_dir(dir).map_err(|e| e.to_string())?;
            }
            for c in &args.proton_country {
                proton = proton.country(c);
            }
            if args.proton_secure_core {
                proton = proton.secure_core();
            }
            if args.proton_free_only {
                proton = proton.free_only();
            }
            obfuscate("proton", &mut unobfuscated);
            builder = add(builder, proton, args.no_shuffle);
            any = true;
        }

        if let Some(key) = &args.mullvad_key {
            let address = args.mullvad_address.as_deref().ok_or(
                "--mullvad-key needs --mullvad-address (or MULLVAD_ADDRESS): the Address line \
                 of the config the key came from",
            )?;
            let mut mullvad = Mullvad::new(key, address)
                .map_err(|e| e.to_string())?
                .port(args.mullvad_port);
            for c in &args.mullvad_country {
                mullvad = mullvad.country(c);
            }
            if args.mullvad_owned_only {
                mullvad = mullvad.owned_only();
            }
            if let Some(mode) = obfuscate("mullvad", &mut unobfuscated) {
                if args.mullvad_multihop {
                    return Err(format!(
                        "--obfuscate {} doesn't work with --mullvad-multihop; enter through \
                         Mullvad with --entry mullvad instead",
                        mode.name()
                    ));
                }
                mullvad = match mode {
                    ObfuscateArg::Tcp => mullvad.udp_over_tcp(UDP_OVER_TCP_PORT),
                    // Mullvad's WireGuard ports: 53, 123 and most from 4000 up.
                    ObfuscateArg::Port => mullvad.port(53),
                };
            }
            if args.mullvad_multihop {
                if args.mullvad_entry_country.is_empty() {
                    return Err("--mullvad-multihop needs --mullvad-entry-country".into());
                }
                mullvad = mullvad.multihop();
                for c in &args.mullvad_entry_country {
                    mullvad = mullvad.entry_country(c);
                }
            }
            builder = add(builder, mullvad, args.no_shuffle);
            any = true;
        }

        if args.nordvpn_key.is_some() || args.nordvpn_token.is_some() {
            let mut nord = match (&args.nordvpn_key, &args.nordvpn_token) {
                (Some(key), _) => NordVpn::new(key).map_err(|e| e.to_string())?,
                (None, Some(token)) => NordVpn::with_token(token),
                (None, None) => unreachable!(),
            };
            nord = nord
                .address(&args.nordvpn_address)
                .map_err(|e| e.to_string())?;
            for c in &args.nordvpn_country {
                nord = nord.country(c);
            }
            if args.nordvpn_p2p {
                nord = nord.p2p();
            }
            obfuscate("nordvpn", &mut unobfuscated);
            builder = add(builder, nord, args.no_shuffle);
            any = true;
        }

        if let Some(key) = &args.surfshark_key {
            let mut surfshark = Surfshark::new(key)
                .and_then(|s| s.address(&args.surfshark_address))
                .map_err(|e| e.to_string())?;
            for c in &args.surfshark_country {
                surfshark = surfshark.country(c);
            }
            obfuscate("surfshark", &mut unobfuscated);
            builder = add(builder, surfshark, args.no_shuffle);
            any = true;
        }

        if let Some(key) = &args.windscribe_key {
            let (Some(psk), Some(address)) =
                (&args.windscribe_preshared_key, &args.windscribe_address)
            else {
                return Err("--windscribe-key needs --windscribe-preshared-key and \
                     --windscribe-address (or WINDSCRIBE_PRESHARED_KEY and WINDSCRIBE_ADDRESS)"
                    .into());
            };
            let mut windscribe = Windscribe::new(key, psk, address)
                .map_err(|e| e.to_string())?
                .port(args.windscribe_port);
            for c in &args.windscribe_country {
                windscribe = windscribe.country(c);
            }
            if args.windscribe_free_only {
                windscribe = windscribe.free_only();
            }
            if obfuscate("windscribe", &mut unobfuscated).is_some() {
                windscribe = windscribe.port(443);
            }
            builder = add(builder, windscribe, args.no_shuffle);
            any = true;
        }

        if let Some(key) = &args.airvpn_key {
            let (Some(psk), Some(address)) = (&args.airvpn_preshared_key, &args.airvpn_address)
            else {
                return Err(
                    "--airvpn-key needs --airvpn-preshared-key and --airvpn-address \
                     (or AIRVPN_PRESHARED_KEY and AIRVPN_ADDRESS)"
                        .into(),
                );
            };
            let mut airvpn = AirVpn::new(key, psk, address)
                .map_err(|e| e.to_string())?
                .port(args.airvpn_port);
            for c in &args.airvpn_country {
                airvpn = airvpn.country(c);
            }
            obfuscate("airvpn", &mut unobfuscated);
            builder = add(builder, airvpn, args.no_shuffle);
            any = true;
        }

        if let Some(key) = &args.ovpn_key {
            let address = args
                .ovpn_address
                .as_deref()
                .ok_or("--ovpn-key needs --ovpn-address (or OVPN_ADDRESS)")?;
            let mut ovpn = Ovpn::new(key, address).map_err(|e| e.to_string())?;
            for c in &args.ovpn_country {
                ovpn = ovpn.country(c);
            }
            obfuscate("ovpn", &mut unobfuscated);
            builder = add(builder, ovpn, args.no_shuffle);
            any = true;
        }

        if let Some(key) = &args.azirevpn_key {
            let address = args
                .azirevpn_address
                .as_deref()
                .ok_or("--azirevpn-key needs --azirevpn-address (or AZIREVPN_ADDRESS)")?;
            let mut azire = AzireVpn::new(key, address).map_err(|e| e.to_string())?;
            for c in &args.azirevpn_country {
                azire = azire.country(c);
            }
            obfuscate("azirevpn", &mut unobfuscated);
            builder = add(builder, azire, args.no_shuffle);
            any = true;
        }

        match (&args.pia_user, &args.pia_pass) {
            (Some(user), Some(pass)) => {
                let mut pia = Pia::new(user, pass);
                for c in &args.pia_country {
                    pia = pia.country(c);
                }
                if args.pia_port_forward_only {
                    pia = pia.port_forward_only();
                }
                obfuscate("pia", &mut unobfuscated);
                builder = add(builder, pia, args.no_shuffle);
                any = true;
            }
            (Some(_), None) => return Err("--pia-user needs --pia-pass (or PIA_PASS)".into()),
            _ => {}
        }

        if !args.wg_config.is_empty() {
            // Several labels may be given; each becomes its own provider.
            let mut configs: Vec<(String, WgQuick)> = Vec::new();
            for arg in &args.wg_config {
                let (name, path) = split_wg_config(arg);
                let wg = match configs.iter().position(|(n, _)| *n == name) {
                    Some(i) => configs.remove(i).1,
                    None => WgQuick::new(),
                };
                let wg = if path.is_dir() {
                    wg.dir(&name, &path)
                } else {
                    wg.file(&name, &path)
                }
                .map_err(|e| e.to_string())?;
                configs.push((name, wg));
            }
            for (name, wg) in configs {
                if args.obfuscate.is_some() && self.on_network(&name) {
                    unobfuscated.push("--wg-config files");
                }
                builder = add(builder, wg, args.no_shuffle);
            }
            any = true;
        }

        if !any {
            return Err("no VPN configured: set a provider's credentials (e.g. \
                 MULLVAD_PRIVATE_KEY and MULLVAD_ADDRESS) or pass --wg-config; see --help \
                 for every provider's options"
                .into());
        }
        if let (Some(mode), false) = (args.obfuscate, unobfuscated.is_empty()) {
            unobfuscated.dedup();
            let supported = match mode {
                ObfuscateArg::Tcp => "only Mullvad's servers take WireGuard over TCP",
                ObfuscateArg::Port => {
                    "only Mullvad, IVPN and Windscribe offer WireGuard on 443 or 53 (for a \
                     --wg-config, change the port in the file)"
                }
            };
            return Err(format!(
                "--obfuscate {} isn't available for {}: {supported}. Leave them out with \
                 --provider, or enter through a provider that has it with --entry",
                mode.name(),
                unobfuscated.join(", ")
            ));
        }
        let mut builder = builder
            .countries(&args.country)
            .only_providers(&args.provider);
        if let Some(entry) = &args.entry {
            let (provider, countries) = entry.split_once(':').unwrap_or((entry, ""));
            if provider.trim().is_empty() {
                return Err("--entry needs a provider name, e.g. ivpn or ivpn:ch".into());
            }
            builder = builder.entry(provider, countries.split(','));
        }
        Ok(builder)
    }
}

impl VpnArgs {
    /// Whether this machine talks to `provider`'s servers directly: with
    /// --entry only the entry provider's, else every provider --provider
    /// lets through.
    fn on_network(&self, provider: &str) -> bool {
        match &self.entry {
            Some(entry) => {
                let name = entry.split_once(':').map_or(entry.as_str(), |(p, _)| p);
                name.trim().eq_ignore_ascii_case(provider)
            }
            None => {
                self.provider.is_empty()
                    || self
                        .provider
                        .iter()
                        .any(|p| p.trim().eq_ignore_ascii_case(provider))
            }
        }
    }
}

/// The `--obfuscate` modes a provider's servers take: "tcp", "port", both
/// or none.
pub fn obfuscation_modes(provider: &str) -> &'static [&'static str] {
    match provider {
        "mullvad" => &["tcp", "port"],
        "ivpn" | "windscribe" => &["port"],
        _ => &[],
    }
}

impl ObfuscateArg {
    fn name(self) -> &'static str {
        match self {
            ObfuscateArg::Tcp => "tcp",
            ObfuscateArg::Port => "port",
        }
    }
}

/// `--wg-config` takes `PATH` or `NAME=PATH`. An existing path always wins,
/// so a file whose name contains `=` still works.
fn split_wg_config(arg: &std::path::Path) -> (String, PathBuf) {
    let text = arg.to_string_lossy();
    if !arg.exists()
        && let Some((name, path)) = text.split_once('=')
        && !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return (name.to_ascii_lowercase(), PathBuf::from(path));
    }
    ("wireguard".into(), arg.to_path_buf())
}

/// Options to send connections over Tor instead (with the `tor` feature;
/// without it, none). Flatten next to [`VpnArgs`] and call
/// [`TorArgs::builder`] instead of [`VpnArgs::builder`].
#[derive(Args, Debug, Clone, Default)]
pub struct TorArgs {
    /// Send connections over Tor instead of out of a VPN server: they leave
    /// from Tor exit relays, each site on its own circuits, and names are
    /// looked up by the exit. Your network and the first Tor relay see your
    /// address; see --tor-over-vpn. Slower than a VPN, and many sites block
    /// or challenge Tor.
    #[cfg(feature = "tor")]
    #[arg(
        long,
        env = "CLOAK_TOR",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "Tor"
    )]
    pub tor: bool,

    /// Like --tor, reaching Tor through the VPN: the first Tor relay sees a
    /// VPN address instead of yours, and your network sees only WireGuard.
    #[cfg(feature = "tor")]
    #[arg(
        long,
        env = "CLOAK_TOR_OVER_VPN",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new(),
        help_heading = "Tor"
    )]
    pub tor_over_vpn: bool,

    /// Enter Tor through this bridge (repeat for more), for networks that
    /// block Tor: `ADDRESS:PORT FINGERPRINT`, or `TRANSPORT ADDRESS:PORT
    /// FINGERPRINT KEY=VALUE...` for one behind a pluggable transport (see
    /// --tor-transport). Get bridges from `bridges.torproject.org`.
    /// Implies --tor. With bridges, Tor is never entered any other way.
    /// Set them for every tool with CLOAK_TOR_BRIDGES (lines separated by
    /// `;`) in a settings file.
    #[cfg(feature = "tor")]
    #[arg(long = "tor-bridge", value_name = "LINE", help_heading = "Tor")]
    pub tor_bridge: Vec<String>,

    /// The program for a pluggable transport, as NAME=PATH (repeatable):
    /// obfs4=/usr/bin/lyrebird, snowflake=/usr/bin/snowflake-client. Not
    /// bundled: install lyrebird or snowflake-client yourself. Needs a
    /// build with the tor-pt feature (release builds have it). For every
    /// tool: CLOAK_TOR_TRANSPORTS.
    #[cfg(feature = "tor")]
    #[arg(long = "tor-transport", value_name = "NAME=PATH", help_heading = "Tor")]
    pub tor_transport: Vec<String>,
}

impl TorArgs {
    /// Whether connections go over Tor: --tor, --tor-over-vpn, or a
    /// --tor-bridge.
    pub fn enabled(&self) -> bool {
        #[cfg(feature = "tor")]
        {
            self.tor || self.tor_over_vpn || !self.tor_bridge.is_empty()
        }
        #[cfg(not(feature = "tor"))]
        {
            false
        }
    }

    /// The builder for these options: `vpn`'s, with Tor on top when asked.
    /// Plain --tor needs no VPN settings and ignores them; --sticky sets
    /// how long a site keeps its circuits.
    pub fn builder(&self, vpn: &VpnArgs) -> Result<ClientBuilder, String> {
        #[cfg(feature = "tor")]
        if self.enabled() {
            let tor = self.settings()?.isolation(Duration::from_secs(vpn.sticky));
            return Ok(if self.tor_over_vpn {
                vpn.builder()?.tor(tor.over_vpn())
            } else {
                ClientBuilder::default().tor(tor)
            });
        }
        vpn.builder()
    }
}

#[cfg(feature = "tor")]
impl TorArgs {
    /// Tor's settings: the bridges and transports given here, else those
    /// of CLOAK_TOR_BRIDGES and CLOAK_TOR_TRANSPORTS. For anything that
    /// falls back to Tor on its own, so it uses the same bridges.
    pub fn settings(&self) -> Result<crate::tor::Tor, String> {
        let mut tor = crate::tor::Tor::new();
        if !self.tor_bridge.is_empty() {
            tor = tor.bridges(
                self.tor_bridge
                    .iter()
                    .flat_map(|l| crate::tor::split_list(l)),
            );
        }
        if !self.tor_transport.is_empty() {
            tor = tor.transports(
                self.tor_transport
                    .iter()
                    .flat_map(|l| crate::tor::split_list(l)),
            )?;
        }
        Ok(tor)
    }
}

fn add(builder: ClientBuilder, provider: impl crate::Provider, no_shuffle: bool) -> ClientBuilder {
    if no_shuffle {
        builder.provider(provider)
    } else {
        builder.provider(provider.shuffled())
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        vpn: VpnArgs,
        #[command(flatten)]
        tor: TorArgs,
    }

    fn parse(args: &[&str]) -> VpnArgs {
        Cli::try_parse_from(std::iter::once("x").chain(args.iter().copied()))
            .unwrap()
            .vpn
    }

    #[test]
    fn clap_definitions_are_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn lists_env_vars() {
        let vars = VpnArgs::env_vars();
        for want in [
            "IVPN_PRIVATE_KEY",
            "MULLVAD_PRIVATE_KEY",
            "PIA_PASS",
            "NORDVPN_TOKEN",
        ] {
            assert!(vars.iter().any(|v| v == want), "{want}");
        }
    }

    #[cfg(feature = "tor")]
    #[test]
    fn tor_needs_no_vpn_but_tor_over_vpn_does() {
        let cli = Cli::try_parse_from(["x", "--tor"]).unwrap();
        assert!(cli.tor.enabled());
        assert!(cli.tor.builder(&cli.vpn).is_ok());

        let cli = Cli::try_parse_from(["x", "--tor-over-vpn"]).unwrap();
        assert!(cli.tor.enabled());
        let err = cli.tor.builder(&cli.vpn).err().unwrap();
        assert!(err.starts_with("no VPN configured"), "{err}");

        let cli = Cli::try_parse_from(["x"]).unwrap();
        assert!(!cli.tor.enabled());
    }

    #[test]
    fn wg_config_labels() {
        let (name, path) = split_wg_config(std::path::Path::new("warp=./wgcf-profile.conf"));
        assert_eq!(
            (name.as_str(), path),
            ("warp", PathBuf::from("./wgcf-profile.conf"))
        );
        let (name, _) = split_wg_config(std::path::Path::new("./plain.conf"));
        assert_eq!(name, "wireguard");
    }

    #[test]
    fn missing_companion_options_are_reported() {
        const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let err = parse(&["--windscribe-key", KEY]).builder().err().unwrap();
        assert!(err.contains("--windscribe-preshared-key"), "{err}");
        let err = parse(&["--pia-user", "p1"]).builder().err().unwrap();
        assert!(err.contains("--pia-pass"), "{err}");
        let err = parse(&[
            "--mullvad-key",
            KEY,
            "--mullvad-address",
            "10.64.0.2",
            "--mullvad-multihop",
        ])
        .builder()
        .err()
        .unwrap();
        assert!(err.contains("--mullvad-entry-country"), "{err}");
        assert!(
            parse(&["--nordvpn-token", "t"]).builder().is_ok(),
            "a token alone configures NordVPN"
        );
        let err = parse(&["--nordvpn-token", "t", "--entry", ":ch"])
            .builder()
            .err()
            .unwrap();
        assert!(err.contains("--entry needs a provider"), "{err}");
        assert!(
            parse(&["--nordvpn-token", "t", "--entry", "ivpn:ch"])
                .builder()
                .is_ok()
        );
    }

    #[test]
    fn obfuscation_only_where_the_provider_has_it() {
        const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let with = |extra: &[&str]| {
            let mut args = vec!["--mullvad-key", KEY, "--mullvad-address", "10.64.0.2"];
            args.extend_from_slice(extra);
            parse(&args).builder().err()
        };
        assert_eq!(with(&["--obfuscate", "tcp"]), None);
        assert_eq!(with(&["--obfuscate", "port"]), None);

        let err = with(&["--nordvpn-token", "t", "--obfuscate", "tcp"]).unwrap();
        assert!(err.contains("isn't available for nordvpn"), "{err}");
        assert!(err.contains("only Mullvad's servers"), "{err}");
        // Left out by --provider, or only reached through a Mullvad entry.
        let only = [
            "--nordvpn-token",
            "t",
            "--obfuscate",
            "tcp",
            "--provider",
            "mullvad",
        ];
        assert_eq!(with(&only), None);
        let entry = [
            "--nordvpn-token",
            "t",
            "--obfuscate",
            "tcp",
            "--entry",
            "mullvad:se",
        ];
        assert_eq!(with(&entry), None);
        // An entry provider without it is the one that counts.
        let entry = [
            "--nordvpn-token",
            "t",
            "--obfuscate",
            "tcp",
            "--entry",
            "nordvpn",
        ];
        assert!(with(&entry).unwrap().contains("nordvpn"));

        let ivpn = [
            "--ivpn-key",
            KEY,
            "--ivpn-address",
            "172.27.0.2",
            "--obfuscate",
            "port",
        ];
        assert_eq!(with(&ivpn), None);
        let err = with(&[
            "--ivpn-key",
            KEY,
            "--ivpn-address",
            "172.27.0.2",
            "--obfuscate",
            "tcp",
        ])
        .unwrap();
        assert!(err.contains("ivpn"), "{err}");

        let err = with(&[
            "--mullvad-multihop",
            "--mullvad-entry-country",
            "se",
            "--obfuscate",
            "tcp",
        ])
        .unwrap();
        assert!(err.contains("--entry mullvad"), "{err}");
    }
}
