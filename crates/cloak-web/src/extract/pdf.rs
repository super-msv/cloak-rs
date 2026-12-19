//! PDF text, page by page (lopdf, pure Rust), within bounds.
//!
//! A PDF is untrusted input: a few megabytes of compressed streams can
//! claim gigabytes, and deeply nested arrays make a recursive parser
//! overflow its stack (an abort nothing can catch). lopdf has no limits
//! of its own, so before it sees a document:
//!
//! - every compressed stream in the file is decoded here first, with a
//!   budget ([`MAX_DECODED`] for all of them together), and arrays and
//!   dictionaries may nest only [`MAX_NESTING`] deep (in the file and in
//!   object streams);
//! - an encrypted PDF that keeps objects in compressed object streams is
//!   refused (their size can't be checked before lopdf decrypts them);
//! - after loading, the (decrypted) streams are checked again, with each
//!   page's content nesting;
//! - it all runs on a thread of its own with a large stack, a panic is an
//!   error, and pages stop being read after [`MAX_TIME`].
//!
//! A document past a bound gives an error that says which.

use std::io::Read;
use std::time::{Duration, Instant};

/// A PDF's text and what its info dictionary says.
pub(crate) struct PdfText {
    pub text: String,
    pub title: Option<String>,
    pub author: Option<String>,
}

/// Pages read at most: enough for any document an agent reads in one go.
const MAX_PAGES: usize = 2_000;

/// Decoded stream bytes at most, all streams together.
pub(crate) const MAX_DECODED: usize = 64 << 20;

/// How deep arrays and dictionaries may nest.
pub(crate) const MAX_NESTING: usize = 200;

/// How long reading the pages may take (the pages read by then are
/// kept, with a note).
pub(crate) const MAX_TIME: Duration = Duration::from_secs(20);

/// The parsing thread's stack.
const STACK: usize = 64 << 20;

/// The text of every page, each starting with `[page N]`.
pub(crate) fn text(body: &[u8]) -> Result<PdfText, String> {
    check_file(body)?;
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("pdf".into())
            .stack_size(STACK)
            .spawn_scoped(s, || read(body))
            .map_err(|e| format!("couldn't start reading it: {e}"))?
            .join()
            .unwrap_or_else(|_| Err("it's malformed (the PDF reader failed on it)".into()))
    })
}

/// The file before lopdf sees it: its compressed streams decode within
/// the budget, nothing nests too deep, and an encrypted file has no
/// object streams.
fn check_file(body: &[u8]) -> Result<(), String> {
    if contains(body, b"/Encrypt") && contains(body, b"/ObjStm") {
        return Err(
            "it's encrypted and packs its objects in compressed streams, so its size can't be \
             checked before it's opened: not read"
                .into(),
        );
    }
    let mut room = MAX_DECODED;
    let mut outside = Vec::new();
    let mut at = 0;
    while let Some(i) = find(&body[at..], b"stream").map(|i| at + i) {
        let after = &body[i + 6..];
        let start = if after.starts_with(b"\r\n") {
            i + 8
        } else if after.starts_with(b"\n") || after.starts_with(b"\r") {
            i + 7
        } else {
            at = i + 6;
            continue;
        };
        if body[..i].ends_with(b"end") {
            at = i + 6;
            continue;
        }
        outside.extend_from_slice(&body[at..i]);
        let dict = stream_dict(&body[..i]);
        let filters = filter_names(dict);
        let end = find(&body[start..], b"endstream").map_or(body.len(), |e| start + e);
        // lopdf decodes object and cross-reference streams as it loads;
        // the rest are checked after (decrypted).
        let loaded = contains(dict, b"/ObjStm") || contains(dict, b"/XRef");
        if loaded && !filters.is_empty() {
            let names: Vec<&[u8]> = filters.iter().map(Vec::as_slice).collect();
            let decoded = decode(&names, &body[start..end], room)?;
            room -= decoded.len();
            if contains(dict, b"/ObjStm") {
                nesting(&decoded)?;
            }
        }
        at = end;
    }
    outside.extend_from_slice(&body[at.min(body.len())..]);
    nesting(&outside)
}

/// The document, loaded and read, on the parsing thread.
fn read(body: &[u8]) -> Result<PdfText, String> {
    let doc = lopdf::Document::load_mem(body).map_err(|e| e.to_string())?;
    // Decrypted now: the streams reading text decodes (not images), and
    // what each page's content parses.
    let mut room = MAX_DECODED;
    let mut decoded = std::collections::HashMap::new();
    for (id, o) in &doc.objects {
        if let lopdf::Object::Stream(s) = o
            && !unread(&s.dict)
            && let Ok(filters) = s.filters()
        {
            let d = decode(&filters, &s.content, room)?;
            room -= d.len();
            decoded.insert(*id, d);
        }
    }
    let pages = doc.get_pages();
    for id in pages.values().take(MAX_PAGES) {
        for c in doc.get_page_contents(*id) {
            match (decoded.get(&c), doc.get_object(c)) {
                (Some(d), _) => nesting(d)?,
                (None, Ok(lopdf::Object::Stream(s))) => nesting(&s.content)?,
                _ => {}
            }
        }
    }
    drop(decoded);
    let start = Instant::now();
    let mut text = String::new();
    for (n, _) in pages.into_iter().take(MAX_PAGES) {
        if start.elapsed() > MAX_TIME {
            text.push_str(&format!(
                "\n\n[stopped before page {n}: reading took more than {}s]",
                MAX_TIME.as_secs()
            ));
            break;
        }
        let page = doc.extract_text(&[n]).unwrap_or_default();
        let page = crate::clean::tidy_lines(&page);
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(&format!("[page {n}]\n\n{page}"));
    }
    let info = |key: &[u8]| -> Option<String> {
        let info = doc.trailer.get(b"Info").ok()?;
        let dict = match info {
            lopdf::Object::Reference(id) => doc.get_dictionary(*id).ok()?,
            lopdf::Object::Dictionary(d) => d,
            _ => return None,
        };
        let bytes = dict.get(key).ok()?.as_str().ok()?;
        let s = decode_text_string(bytes);
        let s = crate::clean::collapse_spaces(&crate::clean::strip_invisible(&s));
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    };
    Ok(PdfText {
        text,
        title: info(b"Title"),
        author: info(b"Author"),
    })
}

/// Streams reading text never decodes: images and embedded font programs.
fn unread(dict: &lopdf::Dictionary) -> bool {
    let subtype = dict.get(b"Subtype").and_then(|t| t.as_name()).ok();
    matches!(
        subtype,
        Some(b"Image" | b"Type1C" | b"CIDFontType0C" | b"OpenType")
    ) || dict.has(b"Length1")
        || dict.has(b"Length2")
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    find(hay, needle).is_some()
}

/// The dictionary before a `stream` keyword (from its `obj`, at most a
/// few kilobytes back).
fn stream_dict(before: &[u8]) -> &[u8] {
    let from = before.len().saturating_sub(4096);
    let window = &before[from..];
    let start = window
        .windows(3)
        .rposition(|w| w == b"obj")
        .map_or(0, |i| i + 3);
    &window[start..]
}

/// The names after `/Filter` in a dictionary's text: one name, or an
/// array of them.
fn filter_names(dict: &[u8]) -> Vec<Vec<u8>> {
    let Some(i) = find(dict, b"/Filter") else {
        return Vec::new();
    };
    let mut rest = dict[i + 7..]
        .iter()
        .copied()
        .skip_while(u8::is_ascii_whitespace);
    let mut names = Vec::new();
    let array = match rest.next() {
        Some(b'[') => true,
        Some(b'/') => {
            names.push(Vec::new());
            false
        }
        _ => return names,
    };
    for c in rest {
        match c {
            b'/' => names.push(Vec::new()),
            b']' if array => break,
            c if c.is_ascii_whitespace() || b"<>[]()/%".contains(&c) => {
                if !array {
                    break;
                }
            }
            c => match names.last_mut() {
                Some(n) => n.push(c),
                None => break,
            },
        }
    }
    names.retain(|n| !n.is_empty());
    names
}

/// A stream's bytes through its filters, as lopdf decodes them, but
/// never more than `room` bytes: past it, an error. An unknown filter
/// ends it (lopdf refuses those).
fn decode(filters: &[&[u8]], data: &[u8], room: usize) -> Result<Vec<u8>, String> {
    let mut out = data.to_vec();
    for f in filters {
        out = match *f {
            b"FlateDecode" | b"Fl" => inflate(&out, room)?,
            b"LZWDecode" | b"LZW" => lzw(&out, room)?,
            b"ASCII85Decode" | b"A85" => ascii85(&out),
            _ => break,
        };
        if out.len() > room {
            return Err(too_big());
        }
    }
    Ok(out)
}

fn too_big() -> String {
    format!(
        "its compressed streams decode to more than {} MB: not read",
        MAX_DECODED >> 20
    )
}

/// zlib, or raw deflate after the two header bytes when that fails with
/// nothing out (lopdf's fallback), at most `room` bytes.
fn inflate(data: &[u8], room: usize) -> Result<Vec<u8>, String> {
    let limit = room as u64 + 1;
    let mut out = Vec::new();
    let failed = flate2::read::ZlibDecoder::new(data)
        .take(limit)
        .read_to_end(&mut out)
        .is_err();
    if failed && out.is_empty() && data.len() > 2 {
        let _ = flate2::read::DeflateDecoder::new(&data[2..])
            .take(limit)
            .read_to_end(&mut out);
    }
    if out.len() > room {
        return Err(too_big());
    }
    Ok(out)
}

/// LZW (early change, as lopdf assumes by default), at most `room` bytes.
fn lzw(data: &[u8], room: usize) -> Result<Vec<u8>, String> {
    let mut d = weezl::decode::Decoder::with_tiff_size_switch(weezl::BitOrder::Msb, 8);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut input = data;
    loop {
        let r = d.decode_bytes(input, &mut buf);
        out.extend_from_slice(&buf[..r.consumed_out]);
        input = &input[r.consumed_in..];
        if out.len() > room {
            return Err(too_big());
        }
        match r.status {
            Ok(weezl::LzwStatus::Ok) => {}
            _ => return Ok(out),
        }
    }
}

/// ASCII85: at most four bytes for each one in.
fn ascii85(data: &[u8]) -> Vec<u8> {
    let data = data.strip_suffix(b"~>").unwrap_or(data);
    let mut out = Vec::with_capacity(data.len());
    let (mut acc, mut n) = (0u32, 0);
    for &c in data {
        match c {
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            c if c.is_ascii_whitespace() => {}
            b'!'..=b'u' => {
                acc = acc.wrapping_mul(85).wrapping_add(u32::from(c - b'!'));
                n += 1;
                if n == 5 {
                    out.extend_from_slice(&acc.to_be_bytes());
                    (acc, n) = (0, 0);
                }
            }
            _ => break,
        }
    }
    if n > 0 {
        for _ in n..5 {
            acc = acc.wrapping_mul(85).wrapping_add(84);
        }
        out.extend_from_slice(&acc.to_be_bytes()[..n - 1]);
    }
    out
}

/// Arrays and dictionaries nest at most [`MAX_NESTING`] deep (strings
/// and comments skipped).
fn nesting(data: &[u8]) -> Result<(), String> {
    let (mut depth, mut i) = (0usize, 0);
    while i < data.len() {
        match data[i] {
            b'(' => {
                // A string: balanced parentheses, backslash escapes.
                let mut open = 1;
                i += 1;
                while i < data.len() && open > 0 {
                    match data[i] {
                        b'\\' => i += 1,
                        b'(' => open += 1,
                        b')' => open -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                continue;
            }
            b'%' => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'[' => depth += 1,
            b'<' if data.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 1;
            }
            b']' => depth = depth.saturating_sub(1),
            b'>' if data.get(i + 1) == Some(&b'>') => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => {}
        }
        if depth > MAX_NESTING {
            return Err(format!(
                "its arrays or dictionaries nest more than {MAX_NESTING} deep: not read"
            ));
        }
        i += 1;
    }
    Ok(())
}

/// A PDF text string: UTF-16BE with a byte order mark, UTF-8 with one, or
/// PDFDocEncoding (close enough to Latin-1 for titles).
fn decode_text_string(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(b"\xfe\xff") {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(b"\xef\xbb\xbf") {
        return String::from_utf8_lossy(rest).into_owned();
    }
    bytes.iter().map(|&b| b as char).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use lopdf::content::{Content, Operation};
    use lopdf::{Document, Object, Stream, dictionary};

    /// A small PDF with one line of text on each page.
    pub(crate) fn make_pdf(pages: &[&str]) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
        });
        let mut kids = Vec::new();
        for text in pages {
            let content = Content {
                operations: vec![
                    Operation::new("BT", vec![]),
                    Operation::new("Tf", vec!["F1".into(), 24.into()]),
                    Operation::new("Td", vec![72.into(), 700.into()]),
                    Operation::new("Tj", vec![Object::string_literal(*text)]),
                    Operation::new("ET", vec![]),
                ],
            };
            let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => content_id,
            });
            kids.push(page_id.into());
        }
        let count = kids.len() as i64;
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => count,
                "Resources" => resources_id,
                "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        let info_id = doc.add_object(dictionary! {
            "Title" => Object::string_literal("A Test Document"),
            "Author" => Object::string_literal("Ada"),
        });
        doc.trailer.set("Root", catalog_id);
        doc.trailer.set("Info", info_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    #[test]
    fn pages_and_info() {
        let pdf = make_pdf(&["Hello from page one", "And page two"]);
        let got = super::text(&pdf).unwrap();
        assert!(got.text.contains("[page 1]"), "{}", got.text);
        assert!(got.text.contains("Hello from page one"), "{}", got.text);
        assert!(
            got.text.contains("[page 2]\n\nAnd page two"),
            "{}",
            got.text
        );
        assert_eq!(got.title.as_deref(), Some("A Test Document"));
        assert_eq!(got.author.as_deref(), Some("Ada"));
        assert!(super::text(b"%PDF-1.4 not really").is_err());
    }

    /// `len` zero bytes, zlib-compressed (a thousandfold smaller).
    fn zeros(len: usize) -> Vec<u8> {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        let chunk = vec![0u8; 1 << 20];
        for _ in 0..len >> 20 {
            z.write_all(&chunk).unwrap();
        }
        z.finish().unwrap()
    }

    /// A one-page PDF whose content stream is `content`, with `filter`.
    fn with_content(content: Vec<u8>, filter: Option<&str>) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let dict = match filter {
            Some(f) => dictionary! { "Filter" => f },
            None => dictionary! {},
        };
        let content_id = doc.add_object(Stream::new(dict, content).with_compression(false));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages_id, "Contents" => content_id,
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    /// A zip bomb: 256 MB of zeros in a quarter of a megabyte of content
    /// stream. A clean error, quickly, never the gigabytes.
    #[test]
    fn a_zip_bomb_is_refused() {
        let bomb = zeros(256 << 20);
        assert!(bomb.len() < 1 << 20);
        let pdf = with_content(bomb, Some("FlateDecode"));
        let start = std::time::Instant::now();
        let e = super::text(&pdf).err().expect("refused");
        assert!(e.contains("decode to more than 64 MB"), "{e}");
        assert!(start.elapsed() < std::time::Duration::from_secs(30));
        // Under the budget it reads.
        let ok = with_content(zeros(1 << 20), Some("FlateDecode"));
        assert!(super::text(&ok).is_ok());
    }

    /// The same in an object stream, which lopdf decodes as it loads: the
    /// file is refused before it gets that far.
    #[test]
    fn an_object_stream_bomb_is_refused_before_loading() {
        let mut pdf =
            b"%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode >>\nstream\n"
                .to_vec();
        pdf.extend_from_slice(&zeros(128 << 20));
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let e = super::check_file(&pdf).unwrap_err();
        assert!(e.contains("decode to more than"), "{e}");
        // Encrypted with object streams: not even tried.
        let enc = b"%PDF-1.5\n<< /Type /ObjStm >>\ntrailer << /Encrypt 5 0 R >>";
        assert!(super::check_file(enc).unwrap_err().contains("encrypted"));
    }

    /// Arrays nested a million deep (which would overflow the parser's
    /// stack): refused, in the file and in a page's content.
    #[test]
    fn deep_nesting_is_refused() {
        let deep = format!("{}1{}", "[".repeat(1_000_000), "]".repeat(1_000_000));
        let mut pdf = b"%PDF-1.4\n1 0 obj\n".to_vec();
        pdf.extend_from_slice(deep.as_bytes());
        pdf.extend_from_slice(b"\nendobj\n");
        let e = super::text(&pdf).err().expect("refused");
        assert!(e.contains("nest more than"), "{e}");
        let content = format!("BT {} ET", deep).into_bytes();
        let e = super::text(&with_content(content, None))
            .err()
            .expect("refused");
        assert!(e.contains("nest more than"), "{e}");
        // Strings and ordinary nesting are fine.
        assert!(super::nesting(b"[ (((((([[[[[[) [[1]] ] << /A << /B 1 >> >>").is_ok());
    }

    #[test]
    fn filters_and_decoders() {
        assert_eq!(
            super::filter_names(b"<< /Length 5 /Filter [/ASCII85Decode /FlateDecode] >>"),
            vec![b"ASCII85Decode".to_vec(), b"FlateDecode".to_vec()]
        );
        assert_eq!(
            super::filter_names(b"<< /Filter /FlateDecode /Length 5 >>"),
            vec![b"FlateDecode".to_vec()]
        );
        assert!(super::filter_names(b"<< /Length 5 >>").is_empty());
        assert_eq!(super::ascii85(b"87cURD]i,\"Ebo80~>"), b"Hello World!");
        let mut lzw = weezl::encode::Encoder::with_tiff_size_switch(weezl::BitOrder::Msb, 8);
        let packed = lzw.encode(&[7u8; 10_000]).unwrap();
        assert_eq!(super::lzw(&packed, 1 << 20).unwrap(), vec![7u8; 10_000]);
        assert!(super::lzw(&packed, 100).is_err());
        assert!(super::inflate(&zeros(2 << 20), 1 << 20).is_err());
    }

    #[test]
    fn text_strings() {
        assert_eq!(super::decode_text_string(b"\xfe\xff\x00H\x00i"), "Hi");
        assert_eq!(super::decode_text_string(b"caf\xe9"), "café");
    }
}
