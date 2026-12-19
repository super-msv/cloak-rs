//! The identity cloak presents: the time zone, language, user name and
//! machine name that programs and web pages see in place of yours.
//!
//! One setting serves every place that shows them, so they never
//! disagree: cloak-code's sandbox (`TZ`, `LANG`, and in the full Linux
//! sandbox `/etc/localtime`, `/etc/locale.conf`, `/etc/passwd` and the host
//! name), and cloak-web's browser and HTTP requests (`Accept-Language`,
//! `navigator.languages`, the time zone scripts read).
//!
//! The default is the same for everyone: UTC, `en-US` (`C.UTF-8` for
//! programs), user `user` on host `sandbox`. That blends in with other
//! cloak users. Matching the VPN exit's country instead (`"exit"`, or a
//! country code) avoids the mismatch some sites flag between an IP address
//! in Switzerland and a browser in UTC. Your real values are never used
//! unless you name them yourself.
//!
//! ```
//! use cloak_reqwest::persona::{Persona, Settings};
//!
//! // The default.
//! let p = Persona::resolve(&Settings::default(), None).unwrap().0;
//! assert_eq!((p.timezone.as_str(), p.lang().as_str()), ("UTC", "C.UTF-8"));
//! assert_eq!(p.accept_language(), "en-US,en;q=0.9");
//!
//! // Follow the VPN exit's country, when it's known.
//! let exit = Settings { timezone: Some("exit".into()), locale: Some("exit".into()), ..Default::default() };
//! let p = Persona::resolve(&exit, Some("ch")).unwrap().0;
//! assert_eq!((p.timezone.as_str(), p.locale.as_str()), ("Europe/Zurich", "de-CH"));
//! assert_eq!(p.lang(), "de_CH.UTF-8");
//!
//! // Unknown: the defaults, and a note saying so.
//! let (p, note) = Persona::resolve(&exit, None).unwrap();
//! assert_eq!(p.timezone, "UTC");
//! assert!(note.is_some());
//!
//! // Mistakes are refused.
//! let bad = Settings { timezone: Some("Mars/Olympus".into()), ..Default::default() };
//! assert!(Persona::resolve(&bad, None).is_err());
//! ```

use serde::{Deserialize, Serialize};

mod zones;

/// The User-Agent cloak's plain (not impersonating) requests send:
/// Chrome on Windows, the same browser and version the `impersonate`
/// feature copies, so cloak's users look alike either way, and never the
/// tool's own name and version.
pub const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
     AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

/// The default time zone.
pub const DEFAULT_TIMEZONE: &str = "UTC";
/// The default language tag (`C.UTF-8` for programs).
pub const DEFAULT_LOCALE: &str = "en-US";
/// The default user name.
pub const DEFAULT_USER: &str = "user";
/// The default machine name.
pub const DEFAULT_HOSTNAME: &str = "sandbox";

/// What you asked for (`[identity]` in a settings file, `CLOAK_IDENTITY_*`
/// variables, flags). Unset fields take the defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// `UTC` (the default), an IANA name (`Europe/Zurich`), or `exit`: the
    /// VPN exit country's main time zone.
    pub timezone: Option<String>,
    /// `en-US` (the default), a language tag (`de-CH`), or `exit`.
    pub locale: Option<String>,
    /// A country code (`CH`): its main time zone and language, for both
    /// fields left unset.
    pub country: Option<String>,
    /// The user name (default `user`).
    pub user: Option<String>,
    /// The machine name (default `sandbox`).
    pub hostname: Option<String>,
}

impl Settings {
    /// From `CLOAK_IDENTITY_TIMEZONE`, `_LOCALE`, `_COUNTRY`, `_USER` and
    /// `_HOSTNAME`.
    pub fn from_env() -> Settings {
        let var = |k: &str| {
            std::env::var(format!("CLOAK_IDENTITY_{k}"))
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Settings {
            timezone: var("TIMEZONE"),
            locale: var("LOCALE"),
            country: var("COUNTRY"),
            user: var("USER"),
            hostname: var("HOSTNAME"),
        }
    }

    /// These, with `under`'s for the fields left unset (the environment
    /// over a settings file, say).
    pub fn over(self, under: Settings) -> Settings {
        Settings {
            timezone: self.timezone.or(under.timezone),
            locale: self.locale.or(under.locale),
            country: self.country.or(under.country),
            user: self.user.or(under.user),
            hostname: self.hostname.or(under.hostname),
        }
    }

    /// Whether anything follows the VPN exit.
    pub fn follows_exit(&self) -> bool {
        [&self.timezone, &self.locale, &self.country]
            .iter()
            .any(|v| v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("exit")))
    }
}

/// The identity presented.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persona {
    /// An IANA time zone name.
    pub timezone: String,
    /// A language tag (`en-US`, `de-CH`).
    pub locale: String,
    /// The user name.
    pub user: String,
    /// The machine name.
    pub hostname: String,
}

impl Default for Persona {
    fn default() -> Persona {
        Persona {
            timezone: DEFAULT_TIMEZONE.into(),
            locale: DEFAULT_LOCALE.into(),
            user: DEFAULT_USER.into(),
            hostname: DEFAULT_HOSTNAME.into(),
        }
    }
}

impl Persona {
    /// What `settings` ask for, with `exit` the VPN exit's country when
    /// it's known (an ISO code). The note says what fell back to the
    /// default (an exit country that isn't known, or not in cloak's
    /// table). Unknown zones and malformed names are refused.
    pub fn resolve(
        settings: &Settings,
        exit: Option<&str>,
    ) -> Result<(Persona, Option<String>), String> {
        let mut p = Persona::default();
        let mut notes: Vec<String> = Vec::new();
        let is_exit = |v: &str| v.eq_ignore_ascii_case("exit");
        // The country the "exit" or `country` settings name.
        let mut from_country = |which: &str| -> Option<&'static Country> {
            let code = if is_exit(which) {
                match exit {
                    Some(c) => c,
                    None => {
                        notes.push("the VPN exit's country isn't known".into());
                        return None;
                    }
                }
            } else {
                which
            };
            let found = country(code);
            if found.is_none() {
                notes.push(format!(
                    "no time zone or language known for country `{code}`"
                ));
            }
            found
        };
        let country_wide = match settings.country.as_deref() {
            Some(c) if !is_exit(c) && !valid_country(c) => {
                return Err(format!(
                    "`{c}` isn't a country code: two letters (CH), or \"exit\""
                ));
            }
            Some(c) => from_country(c),
            None => None,
        };
        match settings.timezone.as_deref() {
            Some(t) if is_exit(t) => {
                if let Some(c) = from_country("exit") {
                    p.timezone = c.zone.into();
                }
            }
            Some(t) => {
                if !valid_zone(t) {
                    return Err(format!(
                        "`{t}` isn't a time zone: an IANA name (Europe/Zurich), UTC, or \"exit\""
                    ));
                }
                p.timezone = t.into();
            }
            None => {
                if let Some(c) = country_wide {
                    p.timezone = c.zone.into();
                }
            }
        }
        match settings.locale.as_deref() {
            Some(l) if is_exit(l) => {
                if let Some(c) = from_country("exit") {
                    p.locale = c.locale.into();
                }
            }
            Some(l) => p.locale = parse_locale(l)?,
            None => {
                if let Some(c) = country_wide {
                    p.locale = c.locale.into();
                }
            }
        }
        if let Some(u) = &settings.user {
            if !valid_name(u, 32) {
                return Err(format!(
                    "`{u}` can't be a user name: lowercase letters, digits, - and _, starting \
                     with a letter"
                ));
            }
            p.user = u.clone();
        }
        if let Some(h) = &settings.hostname {
            if !valid_name(h, 63) {
                return Err(format!(
                    "`{h}` can't be a machine name: lowercase letters, digits and -, starting \
                     with a letter"
                ));
            }
            p.hostname = h.clone();
        }
        notes.dedup();
        let note = (!notes.is_empty()).then(|| format!("{}: using the defaults", notes.join("; ")));
        Ok((p, note))
    }

    /// The `CLOAK_IDENTITY_*` variables' persona (`exit` isn't known
    /// here), or the default when they're unset or wrong (said in the
    /// log).
    pub fn from_env() -> Persona {
        match Persona::resolve(&Settings::from_env(), None) {
            Ok((p, _)) => p,
            Err(e) => {
                tracing::warn!("CLOAK_IDENTITY_*: {e}; using the default identity");
                Persona::default()
            }
        }
    }

    /// `LANG` for programs: `C.UTF-8` for the default, else `de_CH.UTF-8`.
    pub fn lang(&self) -> String {
        if self.locale == DEFAULT_LOCALE {
            return "C.UTF-8".into();
        }
        match self.locale.split_once('-') {
            Some((l, r)) => format!("{l}_{r}.UTF-8"),
            None => format!("{}.UTF-8", self.locale),
        }
    }

    /// The languages a browser lists (`navigator.languages`): the tag,
    /// then its language alone, then English.
    pub fn languages(&self) -> Vec<String> {
        let mut v = vec![self.locale.clone()];
        if let Some((l, _)) = self.locale.split_once('-') {
            v.push(l.to_string());
        }
        for e in ["en-US", "en"] {
            if !v.iter().any(|x| x == e) {
                v.push(e.into());
            }
        }
        // The default stays the two Chrome sends.
        if self.locale == DEFAULT_LOCALE {
            v.truncate(2);
        }
        v
    }

    /// The `Accept-Language` header, Chrome's way: `de-CH,de;q=0.9,...`.
    pub fn accept_language(&self) -> String {
        self.languages()
            .iter()
            .enumerate()
            .map(|(i, l)| {
                if i == 0 {
                    l.clone()
                } else {
                    format!("{l};q=0.{}", 10 - i.min(9))
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Whether it's the default for the time zone and language (what most
    /// cloak users show).
    pub fn is_default_place(&self) -> bool {
        self.timezone == DEFAULT_TIMEZONE && self.locale == DEFAULT_LOCALE
    }

    /// One line for `/doctor`, `/identity` and `--verbose`.
    pub fn describe(&self) -> String {
        format!(
            "time zone {}, language {} ({}), user {}, host {}",
            self.timezone,
            self.locale,
            self.lang(),
            self.user,
            self.hostname
        )
    }
}

/// Whether `name` is an IANA time zone (or `UTC`).
pub fn valid_zone(name: &str) -> bool {
    zones::ZONES.binary_search(&name).is_ok()
}

fn valid_country(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic())
}

fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// `de-CH`, `de_CH`, `de_CH.UTF-8` or `de` → a tag (`de-CH`, `de`).
fn parse_locale(s: &str) -> Result<String, String> {
    let bad = || {
        format!(
            "`{s}` isn't a language: a tag like de-CH or en-US, a language like fr, or \"exit\""
        )
    };
    let base = s.split('.').next().unwrap_or("").replace('_', "-");
    if base.eq_ignore_ascii_case("C") || base.eq_ignore_ascii_case("POSIX") {
        return Ok(DEFAULT_LOCALE.into());
    }
    let mut parts = base.split('-');
    let lang = parts.next().ok_or_else(bad)?;
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(bad());
    }
    let mut tag = lang.to_ascii_lowercase();
    match (parts.next(), parts.next()) {
        (None, _) => {}
        (Some(r), None) if r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()) => {
            tag.push('-');
            tag.push_str(&r.to_ascii_uppercase());
        }
        _ => return Err(bad()),
    }
    Ok(tag)
}

/// A country's main time zone and language.
struct Country {
    code: &'static str,
    zone: &'static str,
    locale: &'static str,
}

/// The countries VPN providers have exits in, and more: for those spread
/// over several zones, the one where most people live.
const COUNTRIES: &[Country] = &[
    c("ad", "Europe/Andorra", "ca-AD"),
    c("ae", "Asia/Dubai", "ar-AE"),
    c("al", "Europe/Tirane", "sq-AL"),
    c("am", "Asia/Yerevan", "hy-AM"),
    c("ar", "America/Argentina/Buenos_Aires", "es-AR"),
    c("at", "Europe/Vienna", "de-AT"),
    c("au", "Australia/Sydney", "en-AU"),
    c("az", "Asia/Baku", "az-AZ"),
    c("ba", "Europe/Sarajevo", "bs-BA"),
    c("bd", "Asia/Dhaka", "bn-BD"),
    c("be", "Europe/Brussels", "nl-BE"),
    c("bg", "Europe/Sofia", "bg-BG"),
    c("bo", "America/La_Paz", "es-BO"),
    c("br", "America/Sao_Paulo", "pt-BR"),
    c("by", "Europe/Minsk", "be-BY"),
    c("ca", "America/Toronto", "en-CA"),
    c("ch", "Europe/Zurich", "de-CH"),
    c("cl", "America/Santiago", "es-CL"),
    c("cn", "Asia/Shanghai", "zh-CN"),
    c("co", "America/Bogota", "es-CO"),
    c("cr", "America/Costa_Rica", "es-CR"),
    c("cy", "Asia/Nicosia", "el-CY"),
    c("cz", "Europe/Prague", "cs-CZ"),
    c("de", "Europe/Berlin", "de-DE"),
    c("dk", "Europe/Copenhagen", "da-DK"),
    c("do", "America/Santo_Domingo", "es-DO"),
    c("dz", "Africa/Algiers", "ar-DZ"),
    c("ec", "America/Guayaquil", "es-EC"),
    c("ee", "Europe/Tallinn", "et-EE"),
    c("eg", "Africa/Cairo", "ar-EG"),
    c("es", "Europe/Madrid", "es-ES"),
    c("fi", "Europe/Helsinki", "fi-FI"),
    c("fr", "Europe/Paris", "fr-FR"),
    c("gb", "Europe/London", "en-GB"),
    c("ge", "Asia/Tbilisi", "ka-GE"),
    c("gr", "Europe/Athens", "el-GR"),
    c("gt", "America/Guatemala", "es-GT"),
    c("hk", "Asia/Hong_Kong", "zh-HK"),
    c("hr", "Europe/Zagreb", "hr-HR"),
    c("hu", "Europe/Budapest", "hu-HU"),
    c("id", "Asia/Jakarta", "id-ID"),
    c("ie", "Europe/Dublin", "en-IE"),
    c("il", "Asia/Jerusalem", "he-IL"),
    c("in", "Asia/Kolkata", "en-IN"),
    c("is", "Atlantic/Reykjavik", "is-IS"),
    c("it", "Europe/Rome", "it-IT"),
    c("jp", "Asia/Tokyo", "ja-JP"),
    c("ke", "Africa/Nairobi", "en-KE"),
    c("kh", "Asia/Phnom_Penh", "km-KH"),
    c("kr", "Asia/Seoul", "ko-KR"),
    c("kz", "Asia/Almaty", "kk-KZ"),
    c("li", "Europe/Vaduz", "de-LI"),
    c("lt", "Europe/Vilnius", "lt-LT"),
    c("lu", "Europe/Luxembourg", "fr-LU"),
    c("lv", "Europe/Riga", "lv-LV"),
    c("ma", "Africa/Casablanca", "ar-MA"),
    c("md", "Europe/Chisinau", "ro-MD"),
    c("me", "Europe/Podgorica", "sr-ME"),
    c("mk", "Europe/Skopje", "mk-MK"),
    c("mn", "Asia/Ulaanbaatar", "mn-MN"),
    c("mt", "Europe/Malta", "mt-MT"),
    c("mx", "America/Mexico_City", "es-MX"),
    c("my", "Asia/Kuala_Lumpur", "ms-MY"),
    c("ng", "Africa/Lagos", "en-NG"),
    c("nl", "Europe/Amsterdam", "nl-NL"),
    c("no", "Europe/Oslo", "nb-NO"),
    c("np", "Asia/Kathmandu", "ne-NP"),
    c("nz", "Pacific/Auckland", "en-NZ"),
    c("pa", "America/Panama", "es-PA"),
    c("pe", "America/Lima", "es-PE"),
    c("ph", "Asia/Manila", "en-PH"),
    c("pk", "Asia/Karachi", "ur-PK"),
    c("pl", "Europe/Warsaw", "pl-PL"),
    c("pt", "Europe/Lisbon", "pt-PT"),
    c("py", "America/Asuncion", "es-PY"),
    c("ro", "Europe/Bucharest", "ro-RO"),
    c("rs", "Europe/Belgrade", "sr-RS"),
    c("ru", "Europe/Moscow", "ru-RU"),
    c("sa", "Asia/Riyadh", "ar-SA"),
    c("se", "Europe/Stockholm", "sv-SE"),
    c("sg", "Asia/Singapore", "en-SG"),
    c("si", "Europe/Ljubljana", "sl-SI"),
    c("sk", "Europe/Bratislava", "sk-SK"),
    c("th", "Asia/Bangkok", "th-TH"),
    c("tr", "Europe/Istanbul", "tr-TR"),
    c("tw", "Asia/Taipei", "zh-TW"),
    c("ua", "Europe/Kyiv", "uk-UA"),
    c("us", "America/New_York", "en-US"),
    c("uy", "America/Montevideo", "es-UY"),
    c("ve", "America/Caracas", "es-VE"),
    c("vn", "Asia/Ho_Chi_Minh", "vi-VN"),
    c("za", "Africa/Johannesburg", "en-ZA"),
];

const fn c(code: &'static str, zone: &'static str, locale: &'static str) -> Country {
    Country { code, zone, locale }
}

fn country(code: &str) -> Option<&'static Country> {
    let code = code.to_ascii_lowercase();
    // `uk` is what people (and some providers) write for Britain.
    let code = if code == "uk" { "gb".to_string() } else { code };
    COUNTRIES.iter().find(|c| c.code == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_country_has_a_real_zone() {
        for c in COUNTRIES {
            assert!(valid_zone(c.zone), "{}: {}", c.code, c.zone);
            assert_eq!(parse_locale(c.locale).unwrap(), c.locale, "{}", c.code);
        }
        let codes: Vec<&str> = COUNTRIES.iter().map(|c| c.code).collect();
        let mut sorted = codes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(codes, sorted);
    }

    #[test]
    fn settings_resolve() {
        let s = |tz: Option<&str>, loc: Option<&str>, country: Option<&str>| Settings {
            timezone: tz.map(Into::into),
            locale: loc.map(Into::into),
            country: country.map(Into::into),
            ..Default::default()
        };
        let p = Persona::resolve(&s(None, None, Some("CH")), None)
            .unwrap()
            .0;
        assert_eq!(
            (p.timezone.as_str(), p.locale.as_str()),
            ("Europe/Zurich", "de-CH")
        );
        // A field set wins over the country.
        let p = Persona::resolve(&s(Some("UTC"), None, Some("fr")), None)
            .unwrap()
            .0;
        assert_eq!((p.timezone.as_str(), p.locale.as_str()), ("UTC", "fr-FR"));
        let p = Persona::resolve(&s(None, Some("fr_CA.UTF-8"), None), None)
            .unwrap()
            .0;
        assert_eq!(p.locale, "fr-CA");
        assert_eq!(p.lang(), "fr_CA.UTF-8");
        assert_eq!(p.accept_language(), "fr-CA,fr;q=0.9,en-US;q=0.8,en;q=0.7");
        // `exit`, known, unknown and not in the table.
        let p = Persona::resolve(&s(None, None, Some("exit")), Some("se")).unwrap();
        assert_eq!(p.0.timezone, "Europe/Stockholm");
        assert!(p.1.is_none());
        let p = Persona::resolve(&s(Some("exit"), None, None), Some("aq")).unwrap();
        assert_eq!(p.0.timezone, "UTC");
        assert!(p.1.unwrap().contains("aq"));
        for bad in [
            s(Some("Europe/Nowhere"), None, None),
            s(None, Some("english"), None),
            s(None, Some("de-CHE-x"), None),
            s(None, None, Some("CHE")),
        ] {
            assert!(Persona::resolve(&bad, None).is_err(), "{bad:?}");
        }
        let named = Settings {
            user: Some("Root!".into()),
            ..Default::default()
        };
        assert!(Persona::resolve(&named, None).is_err());
    }
}
