//! Cleaning text and URLs for agents: invisible characters out, tracking
//! parameters off, long text cut on a paragraph boundary.

use url::Url;

/// Query parameters that only track who clicked what.
const TRACKING: &[&str] = &[
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "mc_eid",
    "mc_cid",
    "igshid",
    "yclid",
    "ttclid",
    "twclid",
    "li_fat_id",
    "_hsenc",
    "_hsmi",
    "__hssc",
    "__hstc",
    "__hsfp",
    "hsctatracking",
    "mkt_tok",
    "oly_anon_id",
    "oly_enc_id",
    "rb_clickid",
    "s_cid",
    "vero_id",
    "vero_conv",
    "wickedid",
    "epik",
    "_ga",
    "_gl",
    "srsltid",
    "ref_src",
    "spm",
    "scid",
    "cmpid",
    "zanpid",
    "irclickid",
    "_openstat",
    "trk",
    "trkcampaign",
    "sc_cid",
];

/// Whether a query parameter is a tracking one.
fn is_tracking(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("utm_")
        || name.starts_with("pk_")
        || name.starts_with("mtm_")
        || TRACKING.contains(&name.as_str())
}

/// `url` without tracking parameters (utm_*, fbclid, gclid, mc_eid…).
///
/// # Examples
///
/// ```
/// use cloak_web::clean::strip_tracking;
///
/// let url = "https://example.com/a?id=7&utm_source=x&fbclid=y#top".parse().unwrap();
/// assert_eq!(strip_tracking(url).as_str(), "https://example.com/a?id=7#top");
/// ```
pub fn strip_tracking(mut url: Url) -> Url {
    if url.query().is_none() {
        return url;
    }
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| !is_tracking(k))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.len() == url.query_pairs().count() {
        return url;
    }
    if kept.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(kept);
    }
    url
}

/// A URL reduced to what identifies the page, to find the same result from
/// several engines: no scheme, no `www.`, no fragment, no tracking
/// parameters, no trailing slash, the host in lower case.
///
/// # Examples
///
/// ```
/// use cloak_web::clean::canonical_key;
///
/// assert_eq!(
///     canonical_key("https://www.Example.com/docs/?utm_medium=x#intro"),
///     canonical_key("http://example.com/docs"),
/// );
/// ```
pub fn canonical_key(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return url.trim().to_ascii_lowercase();
    };
    let mut parsed = strip_tracking(parsed);
    parsed.set_fragment(None);
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = parsed.path().trim_end_matches('/');
    let path = path
        .strip_suffix("/index.html")
        .or_else(|| path.strip_suffix("/index.htm"))
        .unwrap_or(path);
    match parsed.query() {
        Some(q) if !q.is_empty() => format!("{host}{port}{path}?{q}"),
        _ => format!("{host}{port}{path}"),
    }
}

/// Whether `c` is invisible or reorders text: zero-width characters, bidi
/// controls, soft hyphens, Unicode tag characters, other controls. Pages
/// use them to hide instructions from people that an agent would still
/// read.
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e007f}'
        | '\u{1d173}'..='\u{1d17a}')
        || (c.is_control() && c != '\n' && c != '\t')
}

/// `text` without invisible characters (see [`is_invisible`]).
///
/// # Examples
///
/// ```
/// use cloak_web::clean::strip_invisible;
///
/// assert_eq!(strip_invisible("ig\u{200b}nore\u{202e} me\u{e0041}"), "ignore me");
/// ```
pub fn strip_invisible(text: &str) -> String {
    text.chars().filter(|c| !is_invisible(*c)).collect()
}

/// Runs of whitespace as one space (newlines included).
pub fn collapse_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            space = true;
        } else {
            if space && !out.is_empty() {
                out.push(' ');
            }
            space = false;
            out.push(c);
        }
    }
    if space && !out.is_empty() {
        out.push(' ');
    }
    out
}

/// Tidies the lines of converted text: no trailing spaces, at most one
/// blank line in a row, none at the start or end.
pub fn tidy_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = 0;
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            blank += 1;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank > 0 { "\n\n" } else { "\n" });
        }
        blank = 0;
        out.push_str(line);
    }
    out
}

/// A window on a long text: what is returned now, and where the next call
/// starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// The text from `start`, cut to fit, with a note at the end when there
    /// is more.
    pub text: String,
    /// Characters in the whole text.
    pub total: usize,
    /// Where the next window starts, when there's more.
    pub next: Option<usize>,
}

/// The part of `text` from character `start`, at most `max` characters
/// (`None`: all of it), cut on a paragraph boundary (else a line, else a
/// space) when it doesn't all fit, with "[truncated: N more characters…]"
/// at the end.
///
/// # Examples
///
/// ```
/// use cloak_web::clean::window;
///
/// let text = "First paragraph.\n\nSecond paragraph, which is longer.";
/// let w = window(text, 0, Some(30));
/// assert!(w.text.starts_with("First paragraph.\n\n[truncated: "));
/// assert_eq!(w.next, Some(18));
/// let rest = window(text, 18, Some(100));
/// assert_eq!(rest.text, "Second paragraph, which is longer.");
/// ```
pub fn window(text: &str, start: usize, max: Option<usize>) -> Window {
    let total = text.chars().count();
    let start = start.min(total);
    let rest: String = text.chars().skip(start).collect();
    let rest_len = total - start;
    let max = match max {
        Some(m) if m < rest_len => m.max(1),
        _ => {
            return Window {
                text: rest,
                total,
                next: None,
            };
        }
    };
    // Byte offset of the max-th character.
    let limit = rest.char_indices().nth(max).map_or(rest.len(), |(i, _)| i);
    let head = &rest[..limit];
    let cut = [("\n\n", 2), ("\n", 1), (" ", 1)]
        .iter()
        .find_map(|(sep, len)| {
            head.rfind(sep)
                .filter(|&i| i >= limit / 2)
                .map(|i| (i, i + len))
        })
        .unwrap_or((limit, limit));
    let kept = rest[..cut.0].trim_end();
    let next = start + rest[..cut.1].chars().count();
    let more = total - next;
    Window {
        text: format!(
            "{kept}\n\n[truncated: {more} more characters; call again with start_index={next} \
             for the rest]"
        ),
        total,
        next: Some(next),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracking_parameters() {
        let url = |s: &str| strip_tracking(s.parse().unwrap()).to_string();
        assert_eq!(
            url("https://a.example/p?utm_source=n&utm_campaign=c"),
            "https://a.example/p"
        );
        assert_eq!(
            url("https://a.example/p?q=rust&gclid=1&mc_eid=2&MSCLKID=3&page=2"),
            "https://a.example/p?q=rust&page=2"
        );
        assert_eq!(url("https://a.example/p?q=1"), "https://a.example/p?q=1");
        assert_eq!(url("https://a.example/"), "https://a.example/");
    }

    #[test]
    fn canonical_keys() {
        assert_eq!(
            canonical_key("https://www.a.example/x/"),
            canonical_key("http://a.example/x#frag")
        );
        assert_ne!(
            canonical_key("https://a.example/x?id=1"),
            canonical_key("https://a.example/x?id=2")
        );
        assert_eq!(
            canonical_key("https://a.example/index.html"),
            canonical_key("https://a.example/")
        );
    }

    #[test]
    fn invisible_characters() {
        let hidden =
            "a\u{200b}b\u{200d}c\u{2066}d\u{2069}e\u{feff}f\u{00ad}g\u{e0049}\u{e0067}h\u{7}";
        assert_eq!(strip_invisible(hidden), "abcdefgh");
        assert_eq!(
            strip_invisible("tab\tand\nnewline é 字"),
            "tab\tand\nnewline é 字"
        );
    }

    #[test]
    fn whitespace() {
        assert_eq!(collapse_spaces("  a \n\t b  "), "a b ");
        assert_eq!(tidy_lines("\n\na  \n\n\n\nb\nc\n\n"), "a\n\nb\nc");
    }

    #[test]
    fn windows_page_through_everything() {
        let text = (0..50)
            .map(|i| format!("Paragraph {i} has some words in it."))
            .collect::<Vec<_>>()
            .join("\n\n");
        let mut start = 0;
        let mut seen = String::new();
        loop {
            let w = window(&text, start, Some(200));
            match w.next {
                Some(next) => {
                    let (body, note) = w.text.split_once("\n\n[truncated: ").unwrap();
                    assert!(note.contains(&format!("start_index={next}")));
                    assert!(body.ends_with('.'), "cut on a boundary: {body:?}");
                    seen.push_str(body);
                    seen.push_str("\n\n");
                    start = next;
                }
                None => {
                    seen.push_str(&w.text);
                    break;
                }
            }
        }
        assert_eq!(seen, text);
        // Past the end: nothing, no next.
        let w = window(&text, 1_000_000, Some(10));
        assert_eq!((w.text.as_str(), w.next), ("", None));
        // No limit: everything.
        assert_eq!(window("abc", 0, None).text, "abc");
    }

    #[test]
    fn windows_count_characters_not_bytes() {
        let text = "ééééé ééééé ééééé";
        let w = window(text, 0, Some(8));
        assert!(w.text.starts_with("ééééé\n\n[truncated: 11 more"));
        assert_eq!(w.next, Some(6));
    }
}
