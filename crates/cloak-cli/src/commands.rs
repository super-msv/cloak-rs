//! The commands `cloak` takes (also read by the tests).

/// Commands `cloak` runs itself, or hands on to cloak-curl and
/// cloak-tunnel (listed for the tests).
#[allow(dead_code)]
pub const OWN: &[&str] = &[
    "curl", "setup", "vault", "doctor", "tunnel", "run", "socks", "connect", "vpn", "agent", "mcp",
    "code",
];

/// Commands handed on to cloak-send.
pub const SEND: &[&str] = &[
    "send", "receive", "chat", "pair", "message", "msg", "share", "seal", "open", "group",
    "devices", "contacts", "identity", "relay", "backup", "restore",
];

/// Commands handed on to cloak-web.
pub const WEB: &[&str] = &["fetch", "search"];

/// Commands handed on to cloak-vpn.
pub const VPN: &[&str] = &[
    "up",
    "down",
    "status",
    "set",
    "reset",
    "pause",
    "resume",
    "block",
    "allow",
    "deny",
    "unlist",
    "explain",
    "monitor",
    "reload",
    "blocklists",
    "check",
    "config-example",
    "service",
    "app",
];
