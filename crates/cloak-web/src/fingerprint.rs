//! What a browser that renders for cloak shows of itself, so it matches
//! the plain requests: the same Chrome-on-Windows User-Agent and client
//! hints, and the [`Persona`]'s languages and time zone (English and UTC
//! by default).
//!
//! Chrome and Chromium take all of it ([`cdp_overrides`], [`chromium_args`]).
//! Firefox takes the User-Agent, platform, languages and time zone
//! ([`firefox_prefs`]) but stays Firefox underneath: a script that tests
//! for Chrome-only features (`navigator.userAgentData`) can tell.
//!
//! ```
//! use cloak_web::fingerprint;
//! use cloak_reqwest::persona::Persona;
//!
//! let p = Persona::default();
//! let cdp = fingerprint::cdp_overrides(&p);
//! assert!(cdp.iter().any(|(m, v)| *m == "Emulation.setTimezoneOverride" && v["timezoneId"] == "UTC"));
//! let env = fingerprint::env(&p, std::path::Path::new("/tmp/profile"));
//! assert!(env.contains(&("TZ".into(), "UTC".into())));
//! ```

use std::path::Path;

pub use cloak_reqwest::persona::Persona;
use serde_json::{Value, json};

use crate::http::CHROME_UA;

/// Chrome's full and major version, from [`CHROME_UA`].
fn chrome_version() -> (&'static str, &'static str) {
    let full = CHROME_UA
        .split("Chrome/")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .unwrap_or("149.0.0.0");
    (full, full.split('.').next().unwrap_or("149"))
}

/// DevTools protocol calls that make a Chrome tab look like the plain
/// requests: the User-Agent and client hints (Chrome on Windows), the
/// persona's languages and time zone, a common window size. Send each to
/// the tab's session before it navigates.
pub fn cdp_overrides(persona: &Persona) -> Vec<(&'static str, Value)> {
    let (full, major) = chrome_version();
    vec![
        (
            "Emulation.setUserAgentOverride",
            json!({
                "userAgent": CHROME_UA,
                "acceptLanguage": persona.accept_language(),
                "platform": "Win32",
                "userAgentMetadata": {
                    "brands": [
                        {"brand": "Chromium", "version": major},
                        {"brand": "Google Chrome", "version": major},
                        {"brand": "Not.A/Brand", "version": "99"},
                    ],
                    "fullVersion": full,
                    "platform": "Windows",
                    "platformVersion": "10.0.0",
                    "architecture": "x86",
                    "bitness": "64",
                    "model": "",
                    "mobile": false,
                    "wow64": false,
                },
            }),
        ),
        (
            "Emulation.setTimezoneOverride",
            json!({"timezoneId": persona.timezone}),
        ),
        (
            "Emulation.setLocaleOverride",
            json!({"locale": persona.locale}),
        ),
        (
            "Emulation.setDeviceMetricsOverride",
            json!({"width": 1280, "height": 800, "deviceScaleFactor": 1, "mobile": false}),
        ),
    ]
}

/// Chrome's flags for the persona's languages (before any page loads).
pub fn chromium_args(persona: &Persona) -> Vec<String> {
    vec![
        format!("--lang={}", persona.locale),
        format!("--accept-lang={}", persona.languages().join(",")),
        format!("--user-agent={CHROME_UA}"),
    ]
}

/// Firefox preferences (`user.js` lines' name and value) for the same:
/// the User-Agent and platform overridden, the persona's languages.
///
/// `privacy.resistFingerprinting` would put Firefox's own User-Agent and
/// the real OS back, so the fingerprinting protection used is the
/// targeted one, with everything on except what's overridden here (the
/// User-Agent, platform, time zone and language).
pub fn firefox_prefs(persona: &Persona) -> Vec<(&'static str, String)> {
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    vec![
        ("privacy.resistFingerprinting", "false".into()),
        ("privacy.fingerprintingProtection", "true".into()),
        (
            "privacy.fingerprintingProtection.overrides",
            q(
                "+AllTargets,-NavigatorUserAgent,-HttpUserAgent,-NavigatorPlatform,\
               -NavigatorAppVersion,-NavigatorOscpu,-JSDateTimeUTC,-JSLocale",
            ),
        ),
        ("general.useragent.override", q(CHROME_UA)),
        ("general.platform.override", q("Win32")),
        (
            "general.appversion.override",
            q(CHROME_UA.trim_start_matches("Mozilla/")),
        ),
        ("general.oscpu.override", q("Windows NT 10.0; Win64; x64")),
        ("intl.accept_languages", q(&persona.languages().join(","))),
        ("intl.locale.requested", q(&persona.locale)),
        ("intl.regional_prefs.use_os_locales", "false".into()),
        (
            "javascript.use_us_english_locale",
            (persona.locale == cloak_reqwest::persona::DEFAULT_LOCALE).to_string(),
        ),
    ]
}

/// The browser's whole environment: nothing of yours (no `LANG`, `LC_*`,
/// `TZ`, `HOME` or proxy settings), the persona's time zone and language,
/// `HOME` the throwaway `profile`. Only what a browser needs to start is
/// kept: `PATH`, and on Windows the system folders.
pub fn env(persona: &Persona, profile: &Path) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut keep: Vec<&str> = vec!["PATH"];
    if cfg!(windows) {
        keep.extend([
            "SystemRoot",
            "SystemDrive",
            "windir",
            "ComSpec",
            "PATHEXT",
            "TEMP",
            "TMP",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
            "LOCALAPPDATA",
            "APPDATA",
        ]);
    } else {
        // Where the browser's own temporary files go: in the profile.
        v.push(("TMPDIR".into(), profile.to_string_lossy().into_owned()));
    }
    for k in keep {
        if let Ok(val) = std::env::var(k) {
            v.push((k.to_string(), val));
        }
    }
    let home = profile.to_string_lossy().into_owned();
    v.push(("HOME".into(), home.clone()));
    if cfg!(windows) {
        v.push(("USERPROFILE".into(), home));
    }
    v.push(("TZ".into(), persona.timezone.clone()));
    v.push(("LANG".into(), persona.lang()));
    v.push(("LANGUAGE".into(), persona.locale.replace('-', "_")));
    v.push(("LC_ALL".into(), persona.lang()));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_persona() {
        let p = Persona {
            timezone: "Europe/Zurich".into(),
            locale: "de-CH".into(),
            ..Persona::default()
        };
        let cdp = cdp_overrides(&p);
        let get = |m: &str| cdp.iter().find(|(n, _)| *n == m).unwrap().1.clone();
        assert_eq!(
            get("Emulation.setTimezoneOverride")["timezoneId"],
            "Europe/Zurich"
        );
        assert_eq!(get("Emulation.setLocaleOverride")["locale"], "de-CH");
        let ua = get("Emulation.setUserAgentOverride");
        assert_eq!(ua["userAgent"], CHROME_UA);
        assert_eq!(ua["acceptLanguage"], p.accept_language());
        let prefs = firefox_prefs(&p);
        assert!(prefs.contains(&("intl.accept_languages", "\"de-CH,de,en-US,en\"".into())));
        assert!(prefs.contains(&("general.platform.override", "\"Win32\"".into())));
        let env = env(&p, Path::new("/tmp/prof"));
        assert!(env.contains(&("TZ".into(), "Europe/Zurich".into())));
        assert!(env.contains(&("HOME".into(), "/tmp/prof".into())));
        assert!(!env.iter().any(|(k, _)| k.contains("PROXY") || k == "USER"));
    }
}
