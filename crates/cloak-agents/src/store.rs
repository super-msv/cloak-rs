//! Where cloak-agents keeps its files, and reading and writing them through
//! the vault, one writer at a time.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cloak_reqwest::vault;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The settings folder (`CLOAK_CONFIG_DIR`, else `~/.config/cloak`):
/// cloak-agents' files are in its `agents/` folder.
pub fn default_dir() -> Option<PathBuf> {
    cloak_reqwest::envfile::config_dir()
}

/// `dir/agents/name`.
pub(crate) fn file(dir: &Path, name: &str) -> PathBuf {
    dir.join(vault::AGENTS_DIR).join(name)
}

/// Reads an encrypted JSON file; the default if there's none yet.
pub(crate) fn load<T: DeserializeOwned + Default>(path: &Path) -> io::Result<T> {
    match vault::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Writes an encrypted JSON file.
pub(crate) fn save<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let text = vault::Zeroizing::new(serde_json::to_vec_pretty(value).map_err(io::Error::other)?);
    vault::write(path, &text)
}

/// Holds `path`'s lock file (`path.lock`) until dropped, so two processes
/// (an MCP server and a command) don't write over each other's changes.
pub(crate) struct Lock(#[allow(dead_code)] File);

pub(crate) fn lock(path: &Path) -> io::Result<Lock> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(PathBuf::from(name))?;
    f.lock()?;
    Ok(Lock(f))
}

/// Reads `path`, changes it with `f` and writes it back, under its lock.
pub(crate) fn update<T, R>(path: &Path, f: impl FnOnce(&mut T) -> R) -> io::Result<(T, R)>
where
    T: DeserializeOwned + Serialize + Default,
{
    let _lock = lock(path)?;
    let mut value: T = load(path)?;
    let r = f(&mut value);
    save(path, &value)?;
    Ok((value, r))
}

/// Seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `secs` as an RFC 3339 time in UTC (`2026-12-18T09:30:00Z`).
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// Days since 1970 to a date (Howard Hinnant's algorithm).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// A date to days since 1970.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A length of time: `90s`, `30m`, `12h`, `7d`, `2w` (a number alone is
/// seconds).
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (num, unit) = t
        .find(|c: char| !c.is_ascii_digit())
        .map_or((t, ""), |i| t.split_at(i));
    let n: u64 = num
        .parse()
        .map_err(|_| format!("`{text}` isn't a length of time (like 30m, 12h, 7d)"))?;
    let unit = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => return Err(format!("`{text}`: use s, m, h, d or w")),
    };
    Ok(n.saturating_mul(unit))
}

/// A point in time: a length of time ago (`1h`, `7d`), a date
/// (`2026-12-01`, midnight UTC) or an RFC 3339 time in UTC.
pub fn parse_since(text: &str, now: u64) -> Result<u64, String> {
    let t = text.trim();
    if let Ok(ago) = parse_duration(t) {
        return Ok(now.saturating_sub(ago));
    }
    let bad = || format!("`{text}`: give a time ago (1h, 7d) or a date (2026-12-01)");
    let (date, time) = t.split_once('T').unwrap_or((t, ""));
    let mut parts = date.split('-');
    let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let (y, m, d): (i64, u32, u32) = (
        y.parse().map_err(|_| bad())?,
        m.parse().map_err(|_| bad())?,
        d.parse().map_err(|_| bad())?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || y < 1970 {
        return Err(bad());
    }
    let mut secs = days_from_civil(y, m, d) as u64 * 86_400;
    let time = time.trim_end_matches('Z');
    if !time.is_empty() {
        let hms: Vec<u64> = time
            .split(':')
            .map(|p| p.split('.').next().unwrap_or("").parse())
            .collect::<Result<_, _>>()
            .map_err(|_| bad())?;
        let at = |i: usize| hms.get(i).copied().unwrap_or(0);
        secs += at(0) * 3600 + at(1) * 60 + at(2);
    }
    Ok(secs)
}

/// A size: `500`, `64k`, `50M`, `2G` (powers of 1000; `KiB`, `MiB` and
/// `GiB` for 1024).
pub fn parse_size(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (num, unit) = t
        .find(|c: char| !c.is_ascii_digit())
        .map_or((t, ""), |i| t.split_at(i));
    let n: u64 = num
        .parse()
        .map_err(|_| format!("`{text}` isn't a size (like 50M)"))?;
    let unit = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "kib" => 1 << 10,
        "mib" => 1 << 20,
        "gib" => 1 << 30,
        _ => return Err(format!("`{text}`: use k, M or G")),
    };
    Ok(n.saturating_mul(unit))
}

/// Cuts `text` to at most `max` bytes, on a character boundary.
pub(crate) fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Whether `name` can name an agent, a memory namespace or a credential:
/// 1 to 64 letters, digits, `-`, `_` or `.`, not starting with `.`.
pub fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "`{name}`: a name is 1 to 64 letters, digits, -, _ or ."
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "cloak-agents-{name}-{}-{:x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_797_595_200), "2026-12-18T12:00:00Z");
        let now = 1_797_595_200;
        assert_eq!(parse_since("1h", now).unwrap(), now - 3600);
        assert_eq!(parse_since("2026-12-18", now).unwrap(), now - 12 * 3600);
        assert_eq!(parse_since("2026-12-18T12:00:00Z", now).unwrap(), now);
        assert!(parse_since("yesterday", now).is_err());
        assert_eq!(parse_duration("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_size("50M").unwrap(), 50_000_000);
        assert_eq!(parse_size("1KiB").unwrap(), 1024);
    }

    #[test]
    fn names() {
        assert!(valid_name("my-coder_2").is_ok());
        assert!(valid_name("../x").is_err());
        assert!(valid_name("").is_err());
        assert!(valid_name(".hidden").is_err());
    }
}
