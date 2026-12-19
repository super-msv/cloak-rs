//! A response body into a [`Page`]: decoded with the right charset, its
//! kind worked out (HTML, PDF, JSON, feed, text, image…), and written out
//! in the format asked for.

pub(crate) mod html;
mod pdf;

use encoding_rs::{Encoding, UTF_8, WINDOWS_1252};
use url::Url;

use crate::clean::{strip_invisible, strip_tracking, window};
use crate::{Exit, FetchOptions, Format, Kind, Page};

/// Characters of cleaned text returned at once unless asked otherwise.
pub const DEFAULT_MAX_LENGTH: usize = 30_000;

/// What was fetched, for [`build`].
pub(crate) struct Fetched<'a> {
    pub source_url: &'a str,
    pub final_url: &'a Url,
    pub status: u16,
    pub content_type: &'a str,
    pub body: &'a [u8],
    pub body_truncated: bool,
    pub body_skipped: bool,
    /// The rendered DOM's HTML, when a browser rendered the page.
    pub rendered_html: Option<&'a str>,
    pub redirects: Vec<String>,
    pub exit: Exit,
}

/// The page, and whether it looks like it needs JavaScript to show
/// anything.
pub(crate) fn build(f: Fetched<'_>, options: &FetchOptions) -> (Page, bool) {
    let kind = kind_of(f.content_type, f.body);
    let mut notes = Vec::new();
    let mut needs_javascript = false;
    let decoded = || match f.rendered_html {
        Some(html) => html.to_string(),
        None => decode(f.body, f.content_type, kind == Kind::Html),
    };
    let mut page = Page {
        untrusted: true,
        source_url: f.source_url.to_string(),
        final_url: strip_tracking(f.final_url.clone()).to_string(),
        redirects: f.redirects,
        fetched_at: crate::now_rfc3339(),
        exit: f.exit,
        sha256: crate::sha256_hex(f.body),
        status: f.status,
        content_type: f
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string(),
        kind,
        format: options.format,
        title: None,
        description: None,
        byline: None,
        published: None,
        site_name: None,
        language: None,
        canonical_url: None,
        content: String::new(),
        total_length: 0,
        start_index: options.start_index,
        next_start_index: None,
        links: Vec::new(),
        images: Vec::new(),
        raw: None,
        raw_bytes: None,
        bytes: f.body.len(),
        body_truncated: f.body_truncated,
        rendered: f.rendered_html.is_some(),
        notes: Vec::new(),
    };
    if f.body_truncated {
        notes.push(format!(
            "the body was cut at {} bytes (the size limit)",
            f.body.len()
        ));
    }

    let binary = matches!(kind, Kind::Image | Kind::Binary);
    let full = if options.format == Format::Raw {
        if binary {
            if !options.raw_bytes {
                notes.push("not text: ask for raw_bytes to get the bytes".into());
            }
            String::new()
        } else {
            decoded()
        }
    } else {
        match kind {
            Kind::Html => {
                let html = decoded();
                let out = html::extract(&html, f.final_url, options.format, options.include_images);
                needs_javascript = out.needs_javascript;
                page.title = out.title;
                page.description = out.description;
                page.byline = out.byline;
                page.published = out.published;
                page.site_name = out.site_name;
                page.language = out.language;
                page.canonical_url = out.canonical_url;
                if options.include_links {
                    page.links = out.links;
                }
                if options.include_images {
                    page.images = out.images;
                }
                out.content
            }
            Kind::Pdf => match pdf::text(f.body) {
                Ok(pdf) => {
                    page.title = pdf.title;
                    page.byline = pdf.author;
                    if pdf.text.trim().is_empty() {
                        notes.push(
                            "the PDF has no text layer (scanned pages?); nothing to read".into(),
                        );
                    }
                    strip_invisible(&pdf.text)
                }
                Err(e) => {
                    notes.push(format!("couldn't read the PDF's text: {e}"));
                    String::new()
                }
            },
            Kind::Json => {
                let text = decoded();
                let pretty = serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| serde_json::to_string_pretty(&v).ok())
                    .unwrap_or(text);
                let pretty = strip_invisible(&pretty);
                if options.format == Format::Markdown {
                    format!("```json\n{pretty}\n```")
                } else {
                    pretty
                }
            }
            Kind::Text | Kind::Xml | Kind::Feed => strip_invisible(&decoded()),
            Kind::Image | Kind::Binary => {
                let size = if f.body_skipped {
                    "size not read".to_string()
                } else {
                    format!("{} bytes", f.body.len())
                };
                format!(
                    "[{}, {size}: not text. Ask for format raw with raw_bytes to get the bytes.]",
                    if page.content_type.is_empty() {
                        "binary"
                    } else {
                        &page.content_type
                    }
                )
            }
        }
    };

    let max = match (options.max_length, options.format) {
        (Some(m), _) => Some(m),
        (None, Format::Raw) => None,
        (None, _) => Some(DEFAULT_MAX_LENGTH),
    };
    let w = window(&full, options.start_index, max);
    page.content = w.text;
    page.total_length = w.total;
    page.next_start_index = w.next;
    if options.start_index > 0 && options.start_index >= w.total {
        notes.push(format!(
            "start_index {} is past the end ({} characters)",
            options.start_index, w.total
        ));
    }
    if options.include_raw && !binary {
        page.raw = Some(decoded());
    }
    if options.raw_bytes && !f.body_skipped {
        page.raw_bytes = Some(f.body.to_vec());
    }
    page.notes = notes;
    (page, needs_javascript)
}

/// What a body is, from its content type and first bytes.
pub(crate) fn kind_of(content_type: &str, body: &[u8]) -> Kind {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let head: String = String::from_utf8_lossy(&body[..body.len().min(512)])
        .trim_start_matches('\u{feff}')
        .trim_start()
        .chars()
        .take(200)
        .collect::<String>()
        .to_ascii_lowercase();
    if ct == "application/pdf" || ct == "application/x-pdf" || body.starts_with(b"%PDF-") {
        return Kind::Pdf;
    }
    if ct.contains("html") {
        return Kind::Html;
    }
    if ct.contains("json") {
        return Kind::Json;
    }
    if ct.contains("rss") || ct.contains("atom") {
        return Kind::Feed;
    }
    if ct.contains("xml") {
        return if head.contains("<rss") || head.contains("<feed") {
            Kind::Feed
        } else {
            Kind::Xml
        };
    }
    if ct.starts_with("image/") {
        return Kind::Image;
    }
    if ct.starts_with("text/") {
        return Kind::Text;
    }
    if ct.is_empty() || ct == "application/octet-stream" {
        if head.starts_with("<!doctype html") || head.starts_with("<html") {
            return Kind::Html;
        }
        if body.starts_with(b"\x89PNG")
            || body.starts_with(b"\xff\xd8\xff")
            || body.starts_with(b"GIF8")
            || (body.starts_with(b"RIFF") && body.get(8..12) == Some(b"WEBP"))
        {
            return Kind::Image;
        }
        if ct.is_empty() && std::str::from_utf8(&body[..body.len().min(4096)]).is_ok() {
            return Kind::Text;
        }
    }
    Kind::Binary
}

/// The body as text: the charset from a byte order mark, the content type,
/// or (for HTML) a `<meta charset>` near the start; else UTF-8 if it is,
/// else Windows-1252 (what browsers assume).
pub(crate) fn decode(body: &[u8], content_type: &str, html: bool) -> String {
    let declared = || {
        let ct = content_type.to_ascii_lowercase();
        let from_header = ct
            .split(';')
            .filter_map(|p| p.trim().strip_prefix("charset="))
            .next()
            .map(|c| c.trim_matches(['"', '\'', ' ']).to_string());
        let from_meta = || {
            if !html {
                return None;
            }
            let head = String::from_utf8_lossy(&body[..body.len().min(4096)]).to_ascii_lowercase();
            let at = head.find("charset=")?;
            let rest = &head[at + 8..];
            let rest = rest.trim_start_matches(['"', '\'']);
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(rest.len());
            Some(rest[..end].to_string())
        };
        from_header
            .or_else(from_meta)
            .and_then(|label| Encoding::for_label(label.as_bytes()))
    };
    let encoding = Encoding::for_bom(body)
        .map(|(e, _)| e)
        .or_else(declared)
        .unwrap_or_else(|| {
            if std::str::from_utf8(body).is_ok() {
                UTF_8
            } else {
                WINDOWS_1252
            }
        });
    // A page can't really be UTF-16 if it declared so in ASCII.
    let encoding =
        if html && encoding.name().starts_with("UTF-16") && Encoding::for_bom(body).is_none() {
            UTF_8
        } else {
            encoding
        };
    encoding.decode(body).0.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charsets() {
        // "café" in Latin-1, declared in the header.
        assert_eq!(
            decode(b"caf\xe9", "text/plain; charset=ISO-8859-1", false),
            "café"
        );
        // Declared in a meta tag.
        let html = b"<html><head><meta charset=\"windows-1251\"></head><body>\xcf\xf0\xe8\xe2\xe5\xf2</body></html>";
        assert!(decode(html, "text/html", true).contains("Привет"));
        let html = b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=shift_jis\">\x93\xfa\x96\x7b";
        assert!(decode(html, "text/html", true).contains("日本"));
        // A BOM wins.
        assert_eq!(
            decode(b"\xef\xbb\xbfhi", "text/plain; charset=latin1", false),
            "hi"
        );
        // Nothing declared: UTF-8 if it is, else Windows-1252.
        assert_eq!(decode("naïve".as_bytes(), "", false), "naïve");
        assert_eq!(decode(b"na\xefve", "", false), "naïve");
    }

    #[test]
    fn kinds() {
        assert_eq!(kind_of("text/html; charset=utf-8", b""), Kind::Html);
        assert_eq!(kind_of("", b"%PDF-1.7"), Kind::Pdf);
        assert_eq!(kind_of("application/json", b"{}"), Kind::Json);
        assert_eq!(
            kind_of("application/xml", b"<?xml version='1.0'?><rss>"),
            Kind::Feed
        );
        assert_eq!(kind_of("application/atom+xml", b""), Kind::Feed);
        assert_eq!(kind_of("text/xml", b"<a/>"), Kind::Xml);
        assert_eq!(kind_of("image/png", b""), Kind::Image);
        assert_eq!(kind_of("", b"\x89PNG\r\n"), Kind::Image);
        assert_eq!(kind_of("", b"  <!DOCTYPE html><p>"), Kind::Html);
        assert_eq!(kind_of("text/plain", b"hi"), Kind::Text);
        assert_eq!(kind_of("application/zip", b"PK"), Kind::Binary);
    }
}
