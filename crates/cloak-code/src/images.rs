//! Images for the model: pasted (a file's path, or ctrl+v), mentioned
//! with `@shot.png`, or read by the read tool.
//!
//! Every image is decoded and encoded again before it goes anywhere, with
//! pure-Rust codecs (PNG, JPEG, WebP, GIF in; PNG or JPEG out). Only the
//! pixels survive: EXIF (GPS position, camera, time), XMP, ICC profiles,
//! PNG text chunks and JPEG comments are all left behind. The EXIF
//! orientation is applied first, so a phone photo stays upright. Big
//! images are scaled down to [`MAX_EDGE`] pixels on their long side and
//! kept under [`MAX_BYTES`]. What comes out is checked with
//! [`metadata_free`] before it's used.
//!
//! ```
//! use cloak_code::images::{self, ImageFormat, testing::with_metadata};
//!
//! // A JPEG carrying EXIF with a GPS position and a comment.
//! let photo = with_metadata(ImageFormat::Jpeg, 64, 48, "taken at home");
//! let img = images::prepare(&photo, "photo.jpg")?;
//! assert_eq!(img.media_type, "image/jpeg");
//! assert_eq!((img.width, img.height), (64, 48));
//! images::metadata_free(&img.data)?;
//! assert!(!img.data.windows(4).any(|w| w == b"Exif"));
//! assert!(img.chip(1).ends_with("metadata removed]"));
//! # Ok::<(), String>(())
//! ```

use std::io::Cursor;
use std::path::{Path, PathBuf};

use base64::Engine;
use image::{
    DynamicImage, ImageDecoder, ImageEncoder, ImageReader, Limits, codecs::jpeg::JpegEncoder,
    codecs::png::PngEncoder, imageops::FilterType,
};

use crate::model::Block;

/// The image formats, as [`sniff`] names them.
pub use image::ImageFormat;

/// Biggest file read as an image.
pub const MAX_FILE: usize = 20_000_000;
/// The long side, in pixels, images are scaled down to (what vision
/// models read at full detail anyway).
pub const MAX_EDGE: u32 = 1568;
/// Most bytes of one image sent (its base64 form stays under 5 MB, the
/// strictest provider's limit).
pub const MAX_BYTES: usize = 3_750_000;
/// Most images with one message.
pub const MAX_PER_MESSAGE: usize = 20;
/// Biggest image decoded, per side (larger ones are refused, not read).
const MAX_DECODE: u32 = 16_384;
/// About what an image costs in the context, in characters (some 1,500
/// tokens), for estimates.
pub const IMAGE_CHARS: usize = 6_000;
/// File name endings read as images.
pub const EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "webp", "gif"];

/// An image ready to send: pixels only, metadata gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// The file's name (no folders): for chips and the model.
    pub name: String,
    /// `image/png` or `image/jpeg`.
    pub media_type: &'static str,
    /// The encoded image.
    pub data: Vec<u8>,
    /// Its size now, in pixels.
    pub width: u32,
    /// Its height now.
    pub height: u32,
    /// The size it had (before scaling down).
    pub original: (u32, u32),
    /// The file's size.
    pub original_bytes: usize,
}

impl Image {
    /// It was scaled down.
    pub fn scaled(&self) -> bool {
        (self.width, self.height) != self.original
    }

    /// "120.0 KB, metadata removed", and the size it was scaled to.
    pub fn describe(&self) -> String {
        let mut s = format!("{}, metadata removed", size(self.data.len()));
        if self.scaled() {
            s.push_str(&format!(", scaled to {}×{}", self.width, self.height));
        }
        s
    }

    /// The chip in the prompt: `[Image 1: shot.png 120.0 KB, metadata
    /// removed]`.
    pub fn chip(&self, n: usize) -> String {
        format!("[Image {n}: {} {}]", self.name, self.describe())
    }

    /// As a message block.
    pub fn block(&self) -> Block {
        Block::Image {
            media_type: self.media_type.to_string(),
            data: base64::engine::general_purpose::STANDARD.encode(&self.data),
            name: self.name.clone(),
            tool: None,
        }
    }
}

/// "999 bytes", "1.2 KB", "3.4 MB".
pub fn size(n: usize) -> String {
    match n {
        n if n < 1000 => format!("{n} bytes"),
        n if n < 1_000_000 => format!("{:.1} KB", n as f64 / 1000.0),
        n => format!("{:.1} MB", n as f64 / 1_000_000.0),
    }
}

/// Whether `path`'s name says it's an image.
pub fn has_image_name(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

/// The format these bytes start like, if it's one read here.
pub fn sniff(bytes: &[u8]) -> Option<ImageFormat> {
    match bytes {
        [0x89, b'P', b'N', b'G', ..] => Some(ImageFormat::Png),
        [0xFF, 0xD8, 0xFF, ..] => Some(ImageFormat::Jpeg),
        [b'G', b'I', b'F', b'8', ..] => Some(ImageFormat::Gif),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some(ImageFormat::WebP),
        _ => None,
    }
}

/// Reads and prepares the image at `path`.
pub fn load(path: &Path) -> Result<Image, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image".into());
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len as usize > MAX_FILE {
        return Err(format!(
            "{name} is {}: images over {} aren't read",
            size(len as usize),
            size(MAX_FILE)
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    prepare(&bytes, &name)
}

/// Decodes `bytes` and encodes the pixels again: metadata left behind,
/// orientation applied, scaled down to [`MAX_EDGE`] and under
/// [`MAX_BYTES`]. JPEG stays JPEG; the rest becomes PNG.
pub fn prepare(bytes: &[u8], name: &str) -> Result<Image, String> {
    if bytes.len() > MAX_FILE {
        return Err(format!(
            "{name} is {}: images over {} aren't read",
            size(bytes.len()),
            size(MAX_FILE)
        ));
    }
    let format =
        sniff(bytes).ok_or_else(|| format!("{name} isn't a PNG, JPEG, WebP or GIF image"))?;
    let mut reader = ImageReader::new(Cursor::new(bytes));
    reader.set_format(format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DECODE);
    limits.max_image_height = Some(MAX_DECODE);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let bad = |e: image::ImageError| format!("{name} can't be read as an image: {e}");
    let mut decoder = reader.into_decoder().map_err(bad)?;
    let orientation = decoder.orientation().ok();
    let mut img = DynamicImage::from_decoder(decoder).map_err(bad)?;
    if let Some(o) = orientation {
        img.apply_orientation(o);
    }
    let original = (img.width(), img.height());
    if img.width() > MAX_EDGE || img.height() > MAX_EDGE {
        img = img.resize(MAX_EDGE, MAX_EDGE, FilterType::Triangle);
    }
    let jpeg = format == ImageFormat::Jpeg;
    let (mut data, mut media_type) = encode(&img, jpeg)?;
    // Too big: JPEG, then smaller, until it fits.
    while data.len() > MAX_BYTES {
        if media_type == "image/png" {
            (data, media_type) = encode(&img, true)?;
            continue;
        }
        let (w, h) = (img.width() * 3 / 4, img.height() * 3 / 4);
        if w < 64 || h < 64 {
            return Err(format!("{name} can't be made small enough to send"));
        }
        img = img.resize(w, h, FilterType::Triangle);
        (data, media_type) = encode(&img, true)?;
    }
    metadata_free(&data).map_err(|e| format!("{name}: {e}: not sent"))?;
    Ok(Image {
        name: name.to_string(),
        media_type,
        data,
        width: img.width(),
        height: img.height(),
        original,
        original_bytes: bytes.len(),
    })
}

/// The pixels as JPEG (alpha flattened onto white) or PNG.
fn encode(img: &DynamicImage, jpeg: bool) -> Result<(Vec<u8>, &'static str), String> {
    let mut out = Vec::new();
    let err = |e: image::ImageError| format!("encoding the image: {e}");
    if jpeg {
        let rgb = if img.color().has_alpha() {
            let mut bg = image::RgbaImage::from_pixel(
                img.width(),
                img.height(),
                image::Rgba([255, 255, 255, 255]),
            );
            image::imageops::overlay(&mut bg, &img.to_rgba8(), 0, 0);
            DynamicImage::ImageRgba8(bg).to_rgb8()
        } else {
            img.to_rgb8()
        };
        JpegEncoder::new_with_quality(&mut out, 88)
            .write_image(
                rgb.as_raw(),
                rgb.width(),
                rgb.height(),
                image::ExtendedColorType::Rgb8,
            )
            .map_err(err)?;
        Ok((out, "image/jpeg"))
    } else {
        let img = match img {
            DynamicImage::ImageLuma8(_)
            | DynamicImage::ImageLumaA8(_)
            | DynamicImage::ImageRgb8(_)
            | DynamicImage::ImageRgba8(_) => img.clone(),
            i if i.color().has_alpha() => DynamicImage::ImageRgba8(i.to_rgba8()),
            i => DynamicImage::ImageRgb8(i.to_rgb8()),
        };
        PngEncoder::new(&mut out)
            .write_image(
                img.as_bytes(),
                img.width(),
                img.height(),
                img.color().into(),
            )
            .map_err(err)?;
        Ok((out, "image/png"))
    }
}

/// Checks an encoded PNG or JPEG for anything but pixels: a PNG may hold
/// only its image chunks (`IHDR`, `PLTE`, `tRNS`, `IDAT`, `IEND`), a JPEG
/// only its coding segments and the plain `JFIF` header (no `APP1`
/// EXIF/XMP, `APP2` ICC, comments or other application data). Also used
/// by the tests and the simulation.
pub fn metadata_free(data: &[u8]) -> Result<(), String> {
    match sniff(data) {
        Some(ImageFormat::Png) => {
            let mut at = 8;
            while at + 8 <= data.len() {
                let len = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
                let kind = &data[at + 4..at + 8];
                if !matches!(kind, b"IHDR" | b"PLTE" | b"tRNS" | b"IDAT" | b"IEND") {
                    return Err(format!(
                        "the image still holds a {} chunk",
                        String::from_utf8_lossy(kind)
                    ));
                }
                at += 12 + len;
            }
            Ok(())
        }
        Some(ImageFormat::Jpeg) => {
            let mut at = 2;
            while at + 4 <= data.len() {
                if data[at] != 0xFF {
                    return Err("the image isn't a well-formed JPEG".into());
                }
                let marker = data[at + 1];
                // Start of scan: entropy-coded data follows, then EOI.
                if marker == 0xDA {
                    return Ok(());
                }
                let len = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
                let body = data.get(at + 4..at + 2 + len).unwrap_or(&[]);
                match marker {
                    0xE0 if body.starts_with(b"JFIF\0") => {}
                    0xE0..=0xEF => {
                        return Err(format!(
                            "the image still holds an APP{} segment",
                            marker - 0xE0
                        ));
                    }
                    0xFE => return Err("the image still holds a comment".into()),
                    _ => {}
                }
                at += 2 + len;
            }
            Ok(())
        }
        _ => Err("only PNG and JPEG are sent".into()),
    }
}

/// The image files a paste names, when it names nothing else: terminals
/// paste a dropped file as its path (quoted, with `\ ` for spaces, or as
/// a `file://` URI), and several as paths with spaces between. Empty when
/// any part isn't an existing image file (it's text, then).
pub fn paths_in(text: &str, cwd: &Path) -> Vec<PathBuf> {
    let words = split_words(text.trim());
    if words.is_empty() || words.len() > MAX_PER_MESSAGE {
        return Vec::new();
    }
    let mut out = Vec::new();
    for w in words {
        let w = match w.strip_prefix("file://") {
            Some(rest) => percent_decode(rest),
            None => w,
        };
        let p = PathBuf::from(crate::tools::expand_home(&w));
        let p = if p.is_absolute() { p } else { cwd.join(p) };
        if !(has_image_name(&p) && p.is_file()) {
            return Vec::new();
        }
        out.push(p);
    }
    out
}

/// Words as a shell would split them: quotes, and (not on Windows, where
/// it separates folders) backslash escapes.
fn split_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut any = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (None, '\\') if !cfg!(windows) => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            (None, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            let v = (h * 16 + l) as u8;
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// For tests (here and in the simulation): images that carry metadata.
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// A small EXIF block (big-endian TIFF) with `marker` as the image's
    /// description and a GPS position (47° 22' N, 8° 32' E).
    pub fn exif_with_gps(marker: &str) -> Vec<u8> {
        let mut desc = marker.as_bytes().to_vec();
        desc.push(0);
        // Header, then IFD0 at 8: two entries (description, GPS pointer).
        let ifd0 = 8u32;
        let ifd0_len = 2 + 2 * 12 + 4;
        let desc_at = ifd0 + ifd0_len;
        let gps_at = desc_at + desc.len() as u32;
        let gps_len = 2 + 4 * 12 + 4;
        let lat_at = gps_at + gps_len;
        let lon_at = lat_at + 24;
        let mut t = b"MM\0\x2A".to_vec();
        t.extend(ifd0.to_be_bytes());
        let entry = |t: &mut Vec<u8>, tag: u16, kind: u16, count: u32, value: [u8; 4]| {
            t.extend(tag.to_be_bytes());
            t.extend(kind.to_be_bytes());
            t.extend(count.to_be_bytes());
            t.extend(value);
        };
        t.extend(2u16.to_be_bytes());
        entry(&mut t, 0x010E, 2, desc.len() as u32, desc_at.to_be_bytes());
        entry(&mut t, 0x8825, 4, 1, gps_at.to_be_bytes());
        t.extend(0u32.to_be_bytes());
        t.extend(&desc);
        t.extend(4u16.to_be_bytes());
        entry(&mut t, 0x0001, 2, 2, *b"N\0\0\0");
        entry(&mut t, 0x0002, 5, 3, lat_at.to_be_bytes());
        entry(&mut t, 0x0003, 2, 2, *b"E\0\0\0");
        entry(&mut t, 0x0004, 5, 3, lon_at.to_be_bytes());
        t.extend(0u32.to_be_bytes());
        for (d, m) in [(47u32, 22u32), (8, 32)] {
            for (n, den) in [(d, 1u32), (m, 1), (0, 1)] {
                t.extend(n.to_be_bytes());
                t.extend(den.to_be_bytes());
            }
        }
        t
    }

    /// A `w`×`h` image of some colours, as `format` (PNG, JPEG, WebP or
    /// GIF), carrying EXIF with GPS and `marker`, and (in PNG and JPEG) a
    /// text chunk or comment with `marker` too.
    pub fn with_metadata(format: ImageFormat, w: u32, h: u32, marker: &str) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([
                (x * 7 % 256) as u8,
                (y * 5 % 256) as u8,
                ((x + y) % 256) as u8,
            ])
        });
        let exif = exif_with_gps(marker);
        let mut out = Vec::new();
        match format {
            ImageFormat::Png => {
                let mut e = PngEncoder::new(&mut out);
                e.set_exif_metadata(exif).unwrap();
                e.write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .unwrap();
                // A tEXt chunk before IEND.
                let mut body = b"Comment\0".to_vec();
                body.extend(marker.as_bytes());
                let at = out.len() - 12;
                out.splice(at..at, chunk(b"tEXt", &body));
            }
            ImageFormat::Jpeg => {
                let mut e = JpegEncoder::new_with_quality(&mut out, 90);
                e.set_exif_metadata(exif).unwrap();
                e.write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .unwrap();
                // A comment after SOI.
                let mut seg = vec![0xFF, 0xFE];
                seg.extend(((marker.len() + 2) as u16).to_be_bytes());
                seg.extend(marker.as_bytes());
                out.splice(2..2, seg);
            }
            ImageFormat::WebP => {
                let mut e = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
                e.set_exif_metadata(exif).unwrap();
                e.write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .unwrap();
            }
            ImageFormat::Gif => {
                let rgba = DynamicImage::ImageRgb8(img).to_rgba8();
                image::codecs::gif::GifEncoder::new(&mut out)
                    .encode(rgba.as_raw(), w, h, image::ExtendedColorType::Rgba8)
                    .unwrap();
                // A comment extension before the trailer.
                let mut ext = vec![0x21, 0xFE];
                for c in marker.as_bytes().chunks(255) {
                    ext.push(c.len() as u8);
                    ext.extend(c);
                }
                ext.push(0);
                let at = out.len() - 1;
                out.splice(at..at, ext);
            }
            f => panic!("no test images as {f:?}"),
        }
        out
    }

    fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut c = (body.len() as u32).to_be_bytes().to_vec();
        c.extend(kind);
        c.extend(body);
        let mut h = crc32fast::Hasher::new();
        h.update(kind);
        h.update(body);
        c.extend(h.finalize().to_be_bytes());
        c
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn find(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_planted_gps_tag_is_gone() {
        let marker = "planted-marker-4711";
        for f in [
            ImageFormat::Png,
            ImageFormat::Jpeg,
            ImageFormat::WebP,
            ImageFormat::Gif,
        ] {
            let src = with_metadata(f, 40, 30, marker);
            // The test image really carries it.
            let gps = &exif_with_gps(marker)[..];
            if f != ImageFormat::Gif {
                assert!(find(&src, gps), "{f:?}: no EXIF planted");
            }
            assert!(find(&src, marker.as_bytes()), "{f:?}: no marker planted");
            let img = prepare(&src, "shot").unwrap();
            for needle in [
                marker.as_bytes(),
                b"Exif\0\0".as_slice(),
                b"MM\0\x2A".as_slice(),
                &[0x88, 0x25, 0x00, 0x04],
                b"tEXt",
                b"eXIf",
            ] {
                assert!(!find(&img.data, needle), "{f:?}: {needle:?} survived");
            }
            metadata_free(&img.data).unwrap();
            assert_eq!((img.width, img.height), (40, 30));
            let want = if f == ImageFormat::Jpeg {
                "image/jpeg"
            } else {
                "image/png"
            };
            assert_eq!(img.media_type, want);
            // It still decodes, at the same size.
            let back = image::load_from_memory(&img.data).unwrap();
            assert_eq!((back.width(), back.height()), (40, 30));
        }
    }

    #[test]
    fn the_checker_catches_metadata() {
        let src = with_metadata(ImageFormat::Png, 8, 8, "m");
        assert!(metadata_free(&src).unwrap_err().contains("eXIf"));
        let src = with_metadata(ImageFormat::Jpeg, 8, 8, "m");
        assert!(metadata_free(&src).is_err());
        assert!(metadata_free(b"GIF89a").is_err());
    }

    #[test]
    fn big_images_are_scaled_and_capped() {
        let src = with_metadata(ImageFormat::Png, 3000, 1000, "m");
        let img = prepare(&src, "wide.png").unwrap();
        assert_eq!((img.width, img.height), (MAX_EDGE, 523));
        assert_eq!(img.original, (3000, 1000));
        assert!(img.data.len() <= MAX_BYTES);
        assert!(
            img.describe()
                .ends_with("metadata removed, scaled to 1568×523")
        );
        assert!(img.chip(2).starts_with("[Image 2: wide.png "));
        assert!(prepare(b"not an image", "x.png").is_err());
        assert!(prepare(&[0x89, b'P', b'N', b'G', 0, 0], "x.png").is_err());
    }

    #[test]
    fn pasted_paths() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("My Shot.png");
        let b = d.path().join("b.jpg");
        std::fs::write(&a, b"x").unwrap();
        std::fs::write(&b, b"x").unwrap();
        std::fs::write(d.path().join("notes.txt"), b"x").unwrap();
        let ap = a.display().to_string();
        let bp = b.display().to_string();
        assert_eq!(paths_in(&format!("'{ap}'"), d.path()), vec![a.clone()]);
        if !cfg!(windows) {
            let escaped = ap.replace(' ', "\\ ");
            assert_eq!(
                paths_in(&format!("{escaped} {bp}\n"), d.path()),
                vec![a.clone(), b.clone()]
            );
            let uri = format!("file://{}", ap.replace(' ', "%20"));
            assert_eq!(paths_in(&uri, d.path()), vec![a.clone()]);
        }
        assert_eq!(paths_in("b.jpg", d.path()), vec![b.clone()]);
        // Anything else in it: it's text.
        assert!(paths_in(&format!("look at {bp}"), d.path()).is_empty());
        assert!(paths_in("notes.txt", d.path()).is_empty());
        assert!(paths_in("missing.png", d.path()).is_empty());
        assert!(paths_in("", d.path()).is_empty());
    }
}
