use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::Error;

/// A 32-byte WireGuard key. `Debug` never prints the key material.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::Key;
///
/// let key: Key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".parse().unwrap();
/// assert_eq!(key.to_base64(), "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub(crate) [u8; 32]);

impl Key {
    /// A key from its 32 raw bytes.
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
    /// Your private key.
    pub private_key: Key,
    /// The server's public key.
    pub peer_public_key: Key,
    /// The preshared key, if the provider uses one.
    pub preshared_key: Option<Key>,
    /// The VPN server's public UDP address.
    pub server: SocketAddr,
    /// Our addresses inside the tunnel (at most one IPv4 and one IPv6 are used).
    pub addresses: Vec<IpAddr>,
    /// Resolvers reachable inside the tunnel. The first one is used.
    pub dns: Vec<IpAddr>,
    /// MTU inside the tunnel.
    pub mtu: usize,
    /// Persistent keepalive interval, in seconds.
    pub keepalive: Option<u16>,
    /// How the datagrams travel to the server. Ignored when this tunnel
    /// runs inside another one (multihop): only the outer tunnel is on the
    /// network.
    pub obfuscation: Obfuscation,
    /// A post-quantum key exchange the server offers on top of
    /// WireGuard's, used with
    /// [`ClientBuilder::quantum_resistant`](crate::ClientBuilder::quantum_resistant).
    pub quantum: Quantum,
}

/// A post-quantum key exchange a server offers on top of WireGuard's own
/// (Curve25519, which a large enough quantum computer could break, and
/// traffic recorded today could be decrypted then).
///
/// WireGuard has a slot for it: the preshared key, mixed into every
/// handshake. An exchange agrees on one with a post-quantum KEM, so the
/// tunnel stays secret as long as either the KEM or Curve25519 holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Quantum {
    /// None offered.
    #[default]
    None,
    /// Mullvad's: once the tunnel is up, a gRPC call to this address inside
    /// it registers a fresh ("ephemeral") WireGuard key and agrees on a
    /// preshared key with ML-KEM-1024; the tunnel then switches to both.
    /// See [`crate::quantum`].
    EphemeralPeer(SocketAddr),
}

impl WireGuard {
    /// The address this machine sends to: the server's UDP address, or the
    /// TCP one when obfuscated.
    pub fn remote(&self) -> SocketAddr {
        match self.obfuscation {
            Obfuscation::None => self.server,
            Obfuscation::UdpOverTcp(addr) => addr,
        }
    }

    /// [`remote`](Self::remote) for people: `1.2.3.4:51820`, or
    /// `1.2.3.4:443/tcp`.
    pub fn remote_label(&self) -> String {
        match self.obfuscation {
            Obfuscation::None => self.server.to_string(),
            Obfuscation::UdpOverTcp(addr) => format!("{addr}/tcp"),
        }
    }
}

/// Ways of carrying WireGuard past networks that block or flag it. They
/// change what the network sees, not what the VPN provider sees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Obfuscation {
    /// Plain WireGuard over UDP to `server`.
    #[default]
    None,
    /// Mullvad's udp-over-tcp (<https://github.com/mullvad/udp-over-tcp>):
    /// one TCP connection to this address, each datagram preceded by its
    /// length as two big-endian bytes. The server unwraps them and hands
    /// them to its WireGuard.
    UdpOverTcp(SocketAddr),
}

/// One VPN server that connections can be routed through.
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// Provider that produced this endpoint, e.g. `"ivpn"`.
    pub provider: String,
    /// Server name, e.g. `"ch1.wg.ivpn.net"`.
    pub name: String,
    /// ISO 3166 code of the country traffic leaves in (`"CH"`), if known.
    pub country: Option<String>,
    /// City, if the provider says.
    pub city: Option<String>,
    /// How to reach the server.
    pub wireguard: WireGuard,
}
