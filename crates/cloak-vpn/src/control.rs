//! The control socket's protocol: one JSON request per connection, answered
//! by one JSON response (or, for `monitor`, a stream of events).

use std::io;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::ipc::{self, Conn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Vpn,
    Blocking,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Status,
    /// Change VPN options of a profile (all profiles when `None`), e.g.
    /// `["--country", "ch"]`; or the default route.
    Set {
        profile: Option<String>,
        args: Vec<String>,
        route: Option<String>,
    },
    Reset {
        profile: Option<String>,
    },
    Pause {
        what: What,
        seconds: Option<u64>,
    },
    Resume {
        what: What,
    },
    BlockOn,
    BlockOff,
    BlockAdd {
        lists: Vec<String>,
    },
    BlockRemove {
        lists: Vec<String>,
    },
    BlockRefresh,
    Allow {
        hosts: Vec<String>,
        seconds: Option<u64>,
    },
    Deny {
        hosts: Vec<String>,
    },
    Unlist {
        hosts: Vec<String>,
    },
    Explain {
        host: String,
        port: u16,
        program: Option<String>,
        uid: Option<u32>,
    },
    Monitor {
        history: usize,
    },
    /// Replaces the rules added at runtime (tried before the config's).
    Rules {
        rules: Vec<cloak_policy::RuleConfig>,
    },
    /// Adds an app, or changes where it goes (by its name).
    App {
        app: cloak_policy::AppConfig,
    },
    /// Takes an app off the list.
    AppRemove {
        name: String,
    },
    /// The apps and where they go.
    Apps,
    /// What `cloak doctor --leaks` asks the system VPN: whether its
    /// firewall rules are in place, and its own direct DNS servers.
    Leaks,
    /// Network settings for the next start; `None` is the config's.
    Advanced {
        kill_switch: Option<bool>,
        block_ipv6: Option<bool>,
        udp: Option<crate::config::Udp>,
    },
    Reload,
    Shutdown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    /// For people.
    #[serde(default)]
    pub text: String,
    /// For programs (`status --json`).
    #[serde(default)]
    pub data: serde_json::Value,
}

impl Response {
    pub fn ok(text: impl Into<String>) -> Response {
        Response {
            ok: true,
            text: text.into(),
            data: serde_json::Value::Null,
        }
    }

    pub fn error(text: impl Into<String>) -> Response {
        Response {
            ok: false,
            text: text.into(),
            data: serde_json::Value::Null,
        }
    }
}

/// One thing that happened to a connection or a lookup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Event {
    /// Unix time in milliseconds.
    pub time: u64,
    /// "connect", "block" (refused connection), "dns-block" (blocked lookup)
    /// or "error" (failed connection).
    pub kind: String,
    pub host: String,
    #[serde(default)]
    pub port: u16,
    /// A profile, "direct" or "block".
    #[serde(default)]
    pub route: String,
    /// The VPN server used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Why: the rule, the blocklist, "default", "paused", …
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The app's flatpak, snap or bundle id, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Connects to the daemon.
pub async fn connect(runtime_dir: &Path) -> io::Result<impl Conn> {
    ipc::connect(runtime_dir).await.map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => io::Error::new(
            e.kind(),
            "cloak-vpn isn't running (start it with `cloak up`)",
        ),
        io::ErrorKind::PermissionDenied => io::Error::new(
            e.kind(),
            format!(
                "no permission to use {} ({})",
                ipc::endpoint(runtime_dir),
                if cfg!(windows) {
                    "run from an Administrator terminal"
                } else {
                    "run with sudo, or set control_group in the config"
                }
            ),
        ),
        _ => e,
    })
}

/// Whether the daemon answers.
pub async fn is_up(runtime_dir: &Path) -> bool {
    request(runtime_dir, &Request::Status).await.is_ok()
}

/// Sends one request and reads the response.
pub async fn request(runtime_dir: &Path, request: &Request) -> io::Result<Response> {
    let stream = connect(runtime_dir).await?;
    let (read, mut write) = tokio::io::split(stream);
    let mut line = serde_json::to_string(request).expect("serializable");
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    let mut reader = BufReader::new(read);
    let mut reply = String::new();
    // `set` and `reload` may fetch server lists: allow them time.
    tokio::time::timeout(Duration::from_secs(120), reader.read_line(&mut reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "cloak-vpn didn't answer"))??;
    serde_json::from_str(&reply).map_err(|e| io::Error::other(format!("bad reply: {e}")))
}

/// Parses "30s", "10m", "2h", "1d" or plain seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num
        .parse()
        .map_err(|_| format!("bad duration `{s}`: use e.g. 30s, 10m, 2h, 1d"))?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(format!("bad duration `{s}`: use e.g. 30s, 10m, 2h, 1d")),
    };
    Ok(n * mult)
}

/// "5m 3s"-style text for a number of seconds.
pub fn human_duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m{:02}s", secs / 60, secs % 60),
        3600..86400 => format!("{}h{:02}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d{:02}h", secs / 86400, secs % 86400 / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("10m").unwrap(), 600);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        assert!(parse_duration("5 parsecs").is_err());
        assert_eq!(human_duration(65), "1m05s");
    }

    #[test]
    fn requests_round_trip() {
        let r = Request::Set {
            profile: None,
            args: vec!["--country".into(), "ch".into()],
            route: None,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"cmd\":\"set\""), "{json}");
        assert!(matches!(
            serde_json::from_str(&json).unwrap(),
            Request::Set { .. }
        ));
    }
}
