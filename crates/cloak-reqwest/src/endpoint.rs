use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::Error;

/// A 32-byte WireGuard key. `Debug` never prints the key material.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub(crate) [u8; 32]);

impl Key {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Key(bytes)
    }

    /// The key in the base64 form WireGuard configs use.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }
}

impl FromStr for Key {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let bytes = STANDARD.decode(s.trim()).map_err(|_| Error::InvalidKey)?;
        Ok(Key(bytes.try_into().map_err(|_| Error::InvalidKey)?))
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Everything needed to bring up one WireGuard tunnel.
#[derive(Clone, Debug)]
pub struct WireGuard {
    pub private_key: Key,
    pub peer_public_key: Key,
    pub preshared_key: Option<Key>,
    /// The VPN server's public UDP address.
    pub server: SocketAddr,
    /// Our addresses inside the tunnel (at most one IPv4 and one IPv6 are used).
    pub addresses: Vec<IpAddr>,
    /// Resolvers reachable inside the tunnel. The first one is used.
    pub dns: Vec<IpAddr>,
    pub mtu: usize,
    pub keepalive: Option<u16>,
}

/// One VPN server that connections can be routed through.
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// Provider that produced this endpoint, e.g. `"ivpn"`.
    pub provider: String,
    /// Server name, e.g. `"ch1.wg.ivpn.net"`.
    pub name: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub wireguard: WireGuard,
}
