//! Command-line options for blocking (clap), shared by the cloak tools.

use clap::Args;

/// The blocking options of `cloak run` and `cloak socks` (`--block`,
/// `--block-list`, `--allow`, `--deny`), for clap.
#[derive(Args, Debug, Clone, Default)]
pub struct BlockArgs {
    /// Block lookups of domains on these lists: `default` (ads, trackers,
    /// malware), presets such as gafam or google (see --list-blocklists),
    /// URLs or files, comma-separated. Downloaded through the VPN, cached a day.
    #[arg(
        long,
        value_delimiter = ',',
        env = "CLOAK_BLOCK",
        help_heading = "Blocking"
    )]
    pub block: Vec<String>,

    /// Also block these hosts (with their subdomains; `*` wildcards work).
    #[arg(
        long,
        value_delimiter = ',',
        env = "CLOAK_BLOCK_HOST",
        help_heading = "Blocking"
    )]
    pub block_host: Vec<String>,

    /// Never block these hosts, whatever the lists say.
    #[arg(
        long,
        value_delimiter = ',',
        env = "CLOAK_ALLOW_HOST",
        help_heading = "Blocking"
    )]
    pub allow_host: Vec<String>,

    /// List the blocklist presets and exit.
    #[arg(long, help_heading = "Blocking")]
    pub list_blocklists: bool,
}

impl BlockArgs {
    /// Whether any blocking was asked for.
    pub fn enabled(&self) -> bool {
        !self.block.is_empty() || !self.block_host.is_empty()
    }
}
