//! VPN servers that recently failed, remembered for a few minutes in the
//! cache folder, so the next program (every `cloak` command is one)
//! doesn't wait for the same dead server's handshake timeout again.
//!
//! A line per server: until when it's skipped (Unix seconds), its address
//! and its public key. Only the VPN servers' own public details: nothing
//! about you, what you did or where you went.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Endpoint;

/// The file's name, in the server cache folder.
pub(crate) const FILE: &str = "unreachable";

/// At most this many servers are remembered.
const MAX: usize = 512;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A server, as remembered: its address and public key.
fn id(endpoint: &Endpoint) -> (SocketAddr, String) {
    (
        endpoint.wireguard.server,
        endpoint.wireguard.peer_public_key.to_base64(),
    )
}

/// The servers remembered in `file`, with how long each is still skipped.
fn read(file: &Path) -> Vec<(u64, SocketAddr, String)> {
    let Ok(text) = std::fs::read_to_string(file) else {
        return Vec::new();
    };
    let now = now();
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let until: u64 = parts.next()?.parse().ok()?;
            let addr: SocketAddr = parts.next()?.parse().ok()?;
            let key = parts.next()?.to_string();
            (until > now).then_some((until, addr, key))
        })
        .collect()
}

/// For each of `endpoints`, how long it's still skipped (zero: not), by
/// what `file` remembers. If every one of them would be skipped, none is:
/// then it was more likely this machine's network that was down.
pub(crate) fn load(file: &Path, endpoints: &[Endpoint]) -> Vec<Duration> {
    let known = read(file);
    let now = now();
    let left: Vec<Duration> = endpoints
        .iter()
        .map(|e| {
            let (addr, key) = id(e);
            known
                .iter()
                .filter(|(_, a, k)| *a == addr && *k == key)
                .map(|(until, _, _)| Duration::from_secs(until - now))
                .max()
                .unwrap_or_default()
        })
        .collect();
    if left.iter().all(|d| !d.is_zero()) {
        return vec![Duration::ZERO; endpoints.len()];
    }
    left
}

/// Remembers that `endpoint`'s server is skipped for `cooldown` from now.
/// Best effort: a folder that can't be written is no reason to fail.
pub(crate) fn remember(file: &Path, endpoint: &Endpoint, cooldown: Duration) {
    let (addr, key) = id(endpoint);
    let until = now() + cooldown.as_secs().max(1);
    let mut all = read(file);
    all.retain(|(_, a, k)| !(*a == addr && *k == key));
    all.push((until, addr, key));
    if all.len() > MAX {
        all.sort_by_key(|(until, _, _)| std::cmp::Reverse(*until));
        all.truncate(MAX);
    }
    let text: String = all
        .iter()
        .map(|(until, addr, key)| format!("{until} {addr} {key}\n"))
        .collect();
    if let Err(e) = write(file, &text) {
        tracing::debug!(
            "remembering an unreachable server in {}: {e}",
            file.display()
        );
    }
}

/// Writes `text` to `file` whole (another program may be reading it).
fn write(file: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp: PathBuf = file.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, WireGuard};

    fn endpoint(port: u16, key: u8) -> Endpoint {
        Endpoint {
            provider: "test".into(),
            name: format!("e{port}"),
            country: None,
            city: None,
            wireguard: WireGuard {
                private_key: Key::from_bytes([0; 32]),
                peer_public_key: Key::from_bytes([key; 32]),
                preshared_key: None,
                server: SocketAddr::from(([192, 0, 2, 1], port)),
                addresses: Vec::new(),
                dns: Vec::new(),
                mtu: 1420,
                keepalive: None,
                obfuscation: Default::default(),
                quantum: Default::default(),
            },
        }
    }

    #[test]
    fn remembered_for_a_while_by_address_and_key() {
        let dir = std::env::temp_dir().join(format!("cloak-unreachable-{}", std::process::id()));
        let file = dir.join(FILE);
        let _ = std::fs::remove_file(&file);
        let (a, b, c) = (endpoint(1, 1), endpoint(2, 2), endpoint(1, 3));
        assert_eq!(load(&file, &[a.clone(), b.clone()]), [Duration::ZERO; 2]);
        remember(&file, &a, Duration::from_secs(300));
        let left = load(&file, &[a.clone(), b.clone(), c.clone()]);
        assert!(left[0] > Duration::from_secs(290), "{left:?}");
        // Another server (or the same address with another key): not it.
        assert_eq!(left[1..], [Duration::ZERO; 2]);
        // When every one would be skipped, none is.
        assert_eq!(load(&file, std::slice::from_ref(&a)), [Duration::ZERO]);
        // Remembered again: once, with the later time.
        remember(&file, &a, Duration::from_secs(600));
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(load(&file, &[a, b])[0] > Duration::from_secs(590));
        // Only the servers' public details.
        assert!(
            text.contains("192.0.2.1:1") && !text.contains("AAAA"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_and_damaged_lines_are_ignored() {
        let dir = std::env::temp_dir().join(format!("cloak-unreachable2-{}", std::process::id()));
        let file = dir.join(FILE);
        std::fs::create_dir_all(&dir).unwrap();
        let a = endpoint(1, 1);
        let key = a.wireguard.peer_public_key.to_base64();
        std::fs::write(
            &file,
            format!(
                "1 192.0.2.1:1 {key}\nnonsense\n{} 192.0.2.1:1\n",
                now() + 99
            ),
        )
        .unwrap();
        assert_eq!(load(&file, &[a, endpoint(2, 2)]), [Duration::ZERO; 2]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
