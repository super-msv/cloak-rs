//! Removing metadata from files before they're sent or sealed: where a
//! photo was taken, with which camera, who wrote a document and with what.
//!
//! [`source`] is what `cloak send`, `cloak seal`, the desktop app and the
//! Python package use: on by default, off with `--keep-metadata`. The
//! file you chose is never changed: a copy is stripped, in memory, and
//! that copy is what goes.
//!
//! - **Photos**: JPEG, PNG, WebP and GIF lose EXIF (GPS position, camera,
//!   serial numbers, time), XMP, IPTC, ICC colour profiles, comments, text
//!   chunks and embedded previews. Only the segments that carry metadata
//!   are dropped: the pixels are the same bytes, so nothing is lost to
//!   re-encoding. A JPEG's orientation is kept (alone), so a phone photo
//!   stays upright.
//! - **PDF**: the Info dictionary (author, title, the software that made
//!   it, dates), XMP metadata streams, editing apps' private data and the
//!   document ID go; so do earlier revisions' copies (the file is written
//!   afresh).
//! - **Office files** (`.docx`, `.xlsx`, `.pptx` and their kin) lose the
//!   author, last modified by, company, manager, revision, editing time
//!   and dates in `docProps`; **OpenDocument** files (`.odt`, `.ods`...)
//!   their `meta.xml` and printer settings. The zip is written afresh,
//!   without the times of the files inside.
//! - **Audio and video**, and HEIC, AVIF and TIFF/raw photos, aren't
//!   stripped: their [`Report`] says so.
//! - Every stripped file is opened again before it's used (decoded, for
//!   photos; parsed, for PDFs and office files): one that wouldn't open is
//!   an error, not something sent.
//!
//! Folders go file by file, and their tar stream carries no times, owners
//! or permissions ([`Source::StrippedFolder`]).
//!
//! # Examples
//!
//! What to send instead of a file, and what to tell the user:
//!
//! ```no_run
//! use cloak_send::transfer::Source;
//!
//! let (source, reports) = Source::from_arg("IMG_2041.jpg")
//!     .map_err(|e| e.to_string())?
//!     .stripped()?;
//! for line in cloak_send::strip::lines(&reports) {
//!     // "IMG_2041.jpg: removed GPS position, camera, date and time"
//!     eprintln!("{line}");
//! }
//! // Then send `source` as usual: the stripped copy, under the same name.
//! # Ok::<(), String>(())
//! ```
//!
//! Bytes in memory, and a kind that isn't stripped:
//!
//! ```
//! use cloak_send::strip::{self, Kind};
//!
//! assert_eq!(strip::sniff("photo.jpg", &[0xFF, 0xD8, 0xFF, 0xE0]), Kind::Jpeg);
//! assert_eq!(strip::sniff("notes.txt", b"hello"), Kind::Other);
//!
//! let mut video = vec![0, 0, 0, 0x18];
//! video.extend(b"ftypisom");
//! let s = strip::strip("clip.mp4", &video)?;
//! assert!(!s.changed);
//! assert_eq!(
//!     s.report.line().unwrap(),
//!     "clip.mp4: not stripped: audio and video keep their tags \
//!      (titles, names, sometimes a GPS position)"
//! );
//! # Ok::<(), String>(())
//! ```

use std::io::{Read, Write};
use std::path::Path;

use crate::transfer::Source;

/// Biggest file stripped (it's read into memory to do so). Larger ones
/// are refused, with how to send them as they are.
pub const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// What was done to one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The file's name (in a folder: its path in the folder).
    pub name: String,
    /// What it is ("JPEG", "PDF"...), when it's a kind that's looked at.
    pub format: Option<&'static str>,
    /// What was removed, in plain words ("GPS position", "author"...).
    pub removed: Vec<&'static str>,
    /// Why it wasn't stripped, when it's a kind that can't be.
    pub not_stripped: Option<&'static str>,
}

impl Report {
    fn new(name: &str) -> Report {
        Report {
            name: name.to_string(),
            ..Report::default()
        }
    }

    fn removed(&mut self, what: &'static str) {
        if !self.removed.contains(&what) {
            self.removed.push(what);
        }
    }

    /// One line to show: "photo.jpg: removed GPS position, camera", or why
    /// it wasn't stripped. None when there was nothing to say.
    pub fn line(&self) -> Option<String> {
        let name = crate::transfer::clean(&self.name);
        if let Some(why) = self.not_stripped {
            return Some(format!("{name}: not stripped: {why}"));
        }
        (!self.removed.is_empty()).then(|| format!("{name}: removed {}", self.removed.join(", ")))
    }
}

/// A stripped copy, and what was done.
#[derive(Debug, Clone)]
pub struct Stripped {
    /// The copy (the original bytes when there was nothing to remove).
    pub data: Vec<u8>,
    /// What was removed.
    pub report: Report,
    /// Whether `data` differs from the original.
    pub changed: bool,
}

/// What a file is, for stripping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// JPEG.
    Jpeg,
    /// PNG.
    Png,
    /// WebP.
    WebP,
    /// GIF.
    Gif,
    /// PDF.
    Pdf,
    /// An Office Open XML file: `.docx`, `.xlsx`, `.pptx`...
    Office,
    /// An OpenDocument file: `.odt`, `.ods`, `.odp`...
    OpenDocument,
    /// Audio or video (not stripped).
    Media,
    /// A photo format not stripped here: HEIC, AVIF, TIFF and raw.
    OtherImage,
    /// Anything else: sent as it is.
    Other,
}

const OFFICE: &[&str] = &[
    "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "potm",
    "ppsx", "ppsm",
];
const OPEN_DOCUMENT: &[&str] = &[
    "odt", "ods", "odp", "odg", "odf", "ott", "ots", "otp", "otg", "odm",
];

const MEDIA: &str = "audio and video keep their tags (titles, names, sometimes a GPS position)";
const OTHER_IMAGE: &str = "HEIC, AVIF, TIFF and raw photos keep their metadata (GPS position, camera): save it as JPEG first";

/// What `head` (a file's first bytes, 64 are plenty) and `name` say the
/// file is.
pub fn sniff(name: &str, head: &[u8]) -> Kind {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let at = |i: usize, s: &[u8]| head.get(i..i + s.len()) == Some(s);
    match head {
        [0xFF, 0xD8, 0xFF, ..] => Kind::Jpeg,
        [0x89, b'P', b'N', b'G', ..] => Kind::Png,
        [b'G', b'I', b'F', b'8', ..] => Kind::Gif,
        _ if at(0, b"RIFF") && at(8, b"WEBP") => Kind::WebP,
        _ if at(0, b"%PDF-") => Kind::Pdf,
        _ if at(0, b"PK\x03\x04") && OFFICE.contains(&ext.as_str()) => Kind::Office,
        _ if at(0, b"PK\x03\x04") && OPEN_DOCUMENT.contains(&ext.as_str()) => Kind::OpenDocument,
        _ if at(4, b"ftyp") => {
            let brand = head.get(8..12).unwrap_or_default();
            if [
                b"heic", b"heix", b"mif1", b"msf1", b"avif", b"heim", b"heis",
            ]
            .iter()
            .any(|b| brand == *b)
            {
                Kind::OtherImage
            } else {
                Kind::Media
            }
        }
        _ if at(0, b"II*\0") || at(0, b"MM\0*") => Kind::OtherImage,
        _ if at(0, b"ID3")
            || at(0, b"fLaC")
            || at(0, b"OggS")
            || at(0, b"\x1A\x45\xDF\xA3")
            || (at(0, b"RIFF") && (at(8, b"WAVE") || at(8, b"AVI ")))
            || (at(0, b"FORM") && at(8, b"AIFF")) =>
        {
            Kind::Media
        }
        [0xFF, b, ..] if b & 0xE0 == 0xE0 && matches!(ext.as_str(), "mp3" | "aac") => Kind::Media,
        _ => Kind::Other,
    }
}

/// Strips a copy of `data` (named `name`), and checks that the copy still
/// opens. An error for a file of a kind that's stripped but couldn't be
/// (damaged, encrypted): it says how to send it as it is.
pub fn strip(name: &str, data: &[u8]) -> Result<Stripped, String> {
    let kind = sniff(name, data.get(..64).unwrap_or(data));
    strip_as(kind, name, data)
}

fn strip_as(kind: Kind, name: &str, data: &[u8]) -> Result<Stripped, String> {
    let mut report = Report::new(name);
    let fail = |e: String| {
        format!(
            "{}: couldn't remove its metadata ({e}): --keep-metadata sends it as it is",
            crate::transfer::clean(name)
        )
    };
    let out = match kind {
        Kind::Media | Kind::OtherImage => {
            report.not_stripped = Some(if kind == Kind::Media {
                MEDIA
            } else {
                OTHER_IMAGE
            });
            None
        }
        Kind::Other => None,
        Kind::Jpeg => Some(jpeg(data, &mut report).map_err(fail)?),
        Kind::Png => Some(png(data, &mut report).map_err(fail)?),
        Kind::WebP => Some(webp(data, &mut report).map_err(fail)?),
        Kind::Gif => Some(gif(data, &mut report).map_err(fail)?),
        Kind::Pdf => Some(pdf(data, &mut report).map_err(fail)?),
        Kind::Office | Kind::OpenDocument => Some(zipped(kind, data, &mut report).map_err(fail)?),
    };
    report.format = match kind {
        Kind::Jpeg => Some("JPEG"),
        Kind::Png => Some("PNG"),
        Kind::WebP => Some("WebP"),
        Kind::Gif => Some("GIF"),
        Kind::Pdf => Some("PDF"),
        Kind::Office => Some("Office document"),
        Kind::OpenDocument => Some("OpenDocument file"),
        Kind::Media => Some("audio or video"),
        Kind::OtherImage => Some("photo"),
        Kind::Other => None,
    };
    let Some(out) = out else {
        return Ok(Stripped {
            data: data.to_vec(),
            report,
            changed: false,
        });
    };
    let changed = out != data;
    if changed {
        check(kind, data, &out).map_err(|e| fail(format!("the stripped copy {e}")))?;
    }
    Ok(Stripped {
        data: out,
        report,
        changed,
    })
}

/// The stripped bytes of the file at `path` (named `name`), when there
/// was something to remove, and what was done. Only files of a kind
/// that's stripped are read whole.
pub fn file(path: &Path, name: &str) -> Result<(Option<Vec<u8>>, Report), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = std::fs::File::open(path).map_err(err)?;
    let mut head = Vec::with_capacity(64);
    (&mut f).take(64).read_to_end(&mut head).map_err(err)?;
    let kind = sniff(name, &head);
    if matches!(kind, Kind::Other | Kind::Media | Kind::OtherImage) {
        return Ok((None, strip_as(kind, name, &head)?.report));
    }
    let len = f.metadata().map_err(err)?.len();
    if len > MAX_BYTES {
        return Err(format!(
            "{}: too big to remove its metadata (over {} MB): --keep-metadata sends it as it is",
            crate::transfer::clean(name),
            MAX_BYTES / 1_000_000
        ));
    }
    let mut data = head;
    f.read_to_end(&mut data).map_err(err)?;
    let s = strip_as(kind, name, &data)?;
    Ok((s.changed.then_some(s.data), s.report))
}

/// Most lines [`source`] reports for a folder; the rest are counted.
pub const FOLDER_LINES: usize = 20;

/// What to send instead of `source`, stripped: a file's stripped copy
/// (in memory, under the same name), a folder to be stripped file by file
/// as it's sent, or `source` itself (stdin, or nothing to remove). And the
/// reports worth showing.
pub fn source(source: &Source) -> Result<(Source, Vec<Report>), String> {
    match source {
        Source::File(p) => {
            let name = name_of(p);
            let (data, report) = file(p, &name)?;
            let out = match data {
                Some(data) => Source::Bytes {
                    name,
                    data: data.into(),
                },
                None => source.clone(),
            };
            Ok((out, worth(vec![report])))
        }
        Source::Bytes { name, data } => {
            let s = strip(name, data)?;
            let out = if s.changed {
                Source::Bytes {
                    name: name.clone(),
                    data: s.data.into(),
                }
            } else {
                source.clone()
            };
            Ok((out, worth(vec![s.report])))
        }
        Source::Folder(p) | Source::StrippedFolder(p) => {
            let mut reports = Vec::new();
            walk(p, Path::new(""), &mut |path, rel| {
                let name = rel.to_string_lossy().into_owned();
                reports.push(file(path, &name)?.1);
                Ok(())
            })?;
            Ok((Source::StrippedFolder(p.clone()), worth(reports)))
        }
        Source::Stdin => Ok((Source::Stdin, Vec::new())),
    }
}

fn worth(reports: Vec<Report>) -> Vec<Report> {
    reports.into_iter().filter(|r| r.line().is_some()).collect()
}

/// The lines to show for `reports` (at most [`FOLDER_LINES`], then how
/// many more).
pub fn lines(reports: &[Report]) -> Vec<String> {
    let mut out: Vec<String> = reports
        .iter()
        .filter_map(Report::line)
        .take(FOLDER_LINES)
        .collect();
    if reports.len() > FOLDER_LINES {
        out.push(format!(
            "...and {} more files",
            reports.len() - FOLDER_LINES
        ));
    }
    out
}

fn name_of(p: &Path) -> String {
    std::fs::canonicalize(p)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "file".into())
}

/// Calls `f` with each file under `dir` (its path, and its path relative
/// to the folder), in name order. Links aren't followed (nor sent).
pub(crate) fn walk(
    dir: &Path,
    rel: &Path,
    f: &mut dyn FnMut(&Path, &Path) -> Result<(), String>,
) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Ok(meta) = e.path().symlink_metadata() else {
            continue;
        };
        let rel = rel.join(e.file_name());
        if meta.is_dir() {
            walk(&e.path(), &rel, f)?;
        } else if meta.is_file() {
            f(&e.path(), &rel)?;
        }
    }
    Ok(())
}

/// Writes the folder `dir` as a tar stream to `w`, each file stripped,
/// with no times, owners or permissions: every entry dated 0 (the
/// receiver doesn't set it), files `rw-r--r--`, folders `rwxr-xr-x`.
///
/// With `keep` (`--keep-metadata`), files go as they are, with their
/// times and permissions, and symbolic links as links. Owners never go:
/// uid and gid are 0 and the user and group names empty, either way.
pub(crate) fn tar_folder(dir: &Path, w: impl Write, keep: bool) -> Result<(), String> {
    let mut tar = tar::Builder::new(w);
    let header = |kind: tar::EntryType, size: u64, meta: Option<&std::fs::Metadata>| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(size);
        #[cfg_attr(not(unix), allow(unused_mut))] // kept as it is only on Unix
        let mut mode = if kind == tar::EntryType::Directory {
            0o755
        } else {
            0o644
        };
        let mut mtime = 0;
        if let Some(meta) = meta {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                mode = meta.permissions().mode() & 0o7777;
            }
            mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
        }
        h.set_mode(mode);
        h.set_mtime(mtime);
        h.set_uid(0);
        h.set_gid(0);
        h
    };
    type Head<'a> = &'a dyn Fn(tar::EntryType, u64, Option<&std::fs::Metadata>) -> tar::Header;
    fn dirs(
        tar: &mut tar::Builder<impl Write>,
        dir: &Path,
        rel: &Path,
        header: Head<'_>,
        keep: bool,
    ) -> Result<(), String> {
        let err = |e: std::io::Error| format!("{}: {e}", dir.display());
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(err)?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let Ok(meta) = e.path().symlink_metadata() else {
                continue;
            };
            let kept = keep.then_some(&meta);
            let rel = rel.join(e.file_name());
            if meta.is_dir() {
                let mut h = header(tar::EntryType::Directory, 0, kept);
                tar.append_data(&mut h, &rel, std::io::empty())
                    .map_err(err)?;
                dirs(tar, &e.path(), &rel, header, keep)?;
            } else if meta.is_file() {
                let name = rel.to_string_lossy().into_owned();
                let stripped = if keep {
                    None
                } else {
                    file(&e.path(), &name)?.0
                };
                match stripped {
                    Some(data) => {
                        let mut h = header(tar::EntryType::Regular, data.len() as u64, kept);
                        tar.append_data(&mut h, &rel, &data[..]).map_err(err)?;
                    }
                    None => {
                        let f = std::fs::File::open(e.path()).map_err(err)?;
                        let len = f.metadata().map_err(err)?.len();
                        let mut h = header(tar::EntryType::Regular, len, kept);
                        tar.append_data(&mut h, &rel, f.take(len)).map_err(err)?;
                    }
                }
            } else if keep && meta.file_type().is_symlink() {
                let target = std::fs::read_link(e.path()).map_err(err)?;
                let mut h = header(tar::EntryType::Symlink, 0, kept);
                tar.append_link(&mut h, &rel, &target).map_err(err)?;
            }
        }
        Ok(())
    }
    dirs(&mut tar, dir, Path::new(""), &header, keep)?;
    tar.finish().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------
// Checking that a stripped copy still opens.

/// Opens `stripped` as a `kind` file: decodes a photo (to the same pixels
/// as `original`, when that decodes), parses a PDF (with as many pages),
/// reads every part of an office file (the same parts, every checksum
/// right).
pub fn check(kind: Kind, original: &[u8], stripped: &[u8]) -> Result<(), String> {
    match kind {
        Kind::Jpeg | Kind::Png | Kind::WebP | Kind::Gif => {
            let format = match kind {
                Kind::Jpeg => image::ImageFormat::Jpeg,
                Kind::Png => image::ImageFormat::Png,
                Kind::WebP => image::ImageFormat::WebP,
                _ => image::ImageFormat::Gif,
            };
            let after = decode(stripped, format).map_err(|e| format!("doesn't open: {e}"))?;
            if let Ok(before) = decode(original, format)
                && before != after
            {
                return Err("doesn't show the same picture".into());
            }
            Ok(())
        }
        Kind::Pdf => {
            let after =
                lopdf::Document::load_mem(stripped).map_err(|e| format!("doesn't open: {e}"))?;
            if let Ok(before) = lopdf::Document::load_mem(original)
                && before.get_pages().len() != after.get_pages().len()
            {
                return Err("lost pages".into());
            }
            Ok(())
        }
        Kind::Office | Kind::OpenDocument => {
            let names = |data: &[u8]| -> Result<Vec<Vec<u8>>, String> {
                let entries = zip::read(data)?;
                for e in &entries {
                    e.inflate()?;
                }
                Ok(entries.into_iter().map(|e| e.name).collect())
            };
            let after = names(stripped).map_err(|e| format!("doesn't open: {e}"))?;
            if names(original).is_ok_and(|before| before != after) {
                return Err("lost parts".into());
            }
            Ok(())
        }
        Kind::Media | Kind::OtherImage | Kind::Other => Ok(()),
    }
}

/// The pixels (and size) of an image.
fn decode(data: &[u8], format: image::ImageFormat) -> Result<image::DynamicImage, String> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(data));
    reader.set_format(format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(30_000);
    limits.max_image_height = Some(30_000);
    limits.max_alloc = Some(2 * 1024 * 1024 * 1024);
    reader.limits(limits);
    reader.decode().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------
// EXIF: what's in it (to say what was removed), and the orientation.

/// Reads a TIFF-structured EXIF block: notes what it holds in `r`, and
/// returns the orientation (1: upright, or none given).
fn exif(tiff: &[u8], r: &mut Report) -> u16 {
    let big = match tiff.get(..4) {
        Some(b"MM\0*") => true,
        Some(b"II*\0") => false,
        _ => {
            r.removed("EXIF data");
            return 1;
        }
    };
    let u16_at = |i: usize| -> Option<u16> {
        let b: [u8; 2] = tiff.get(i..i + 2)?.try_into().ok()?;
        Some(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    let u32_at = |i: usize| -> Option<u32> {
        let b: [u8; 4] = tiff.get(i..i + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    // Each IFD's tags, and where the next one is.
    let ifd = |at: u32| -> (Vec<(u16, usize)>, u32) {
        let at = at as usize;
        let Some(n) = u16_at(at) else {
            return (Vec::new(), 0);
        };
        let tags = (0..n.min(500) as usize)
            .filter_map(|i| {
                let e = at + 2 + i * 12;
                Some((u16_at(e)?, e))
            })
            .collect();
        let next = u32_at(at + 2 + n as usize * 12).unwrap_or(0);
        (tags, next)
    };
    let before = r.removed.len();
    let mut orientation = 1;
    let (tags, next) = ifd(u32_at(4).unwrap_or(0));
    let mut sub = Vec::new();
    for (tag, e) in tags {
        match tag {
            0x010F | 0x0110 => r.removed("camera"),
            0x8825 => r.removed("GPS position"),
            0x0132 => r.removed("date and time"),
            0x013B => r.removed("author"),
            0x8298 => r.removed("copyright"),
            0x0131 => r.removed("software"),
            0x010E => r.removed("description"),
            0x9C9B..=0x9C9F => r.removed("title and comments"),
            0x0112 => orientation = u16_at(e + 8).unwrap_or(1),
            0x8769 => sub.push(u32_at(e + 8).unwrap_or(0)),
            _ => {}
        }
    }
    for at in sub.into_iter().filter(|&a| a != 0) {
        for (tag, _) in ifd(at).0 {
            match tag {
                0x9003 | 0x9004 | 0x9010..=0x9012 => r.removed("date and time"),
                0x927C | 0xA433 | 0xA434 => r.removed("camera"),
                0xA430 => r.removed("owner name"),
                0xA431 | 0xA435 => r.removed("serial number"),
                0x9286 => r.removed("comment"),
                0xA420 => r.removed("photo ID"),
                _ => {}
            }
        }
    }
    if next != 0 {
        r.removed("thumbnail");
    }
    if r.removed.len() == before {
        r.removed("EXIF data");
    }
    if (1..=8).contains(&orientation) {
        orientation
    } else {
        1
    }
}

/// The smallest EXIF block that gives an orientation, and nothing else.
fn orientation_only(orientation: u16) -> Vec<u8> {
    let mut t = b"Exif\0\0MM\0*".to_vec();
    t.extend(8u32.to_be_bytes());
    t.extend(1u16.to_be_bytes());
    t.extend(0x0112u16.to_be_bytes());
    t.extend(3u16.to_be_bytes());
    t.extend(1u32.to_be_bytes());
    t.extend(orientation.to_be_bytes());
    t.extend([0, 0]);
    t.extend(0u32.to_be_bytes());
    t
}

// ---------------------------------------------------------------------
// JPEG: keep the coding segments, drop application data and comments.

fn jpeg(data: &[u8], r: &mut Report) -> Result<Vec<u8>, String> {
    let short = || "it ends early".to_string();
    if !data.starts_with(&[0xFF, 0xD8]) {
        return Err("not a JPEG".into());
    }
    let mut out = vec![0xFF, 0xD8];
    let mut at = 2;
    let mut orientation = 1;
    let mut placed = false;
    loop {
        if data.get(at) != Some(&0xFF) {
            return Err(short());
        }
        while data.get(at) == Some(&0xFF) {
            at += 1;
        }
        let marker = *data.get(at).ok_or_else(short)?;
        at += 1;
        match marker {
            0xD9 => {
                out.extend([0xFF, 0xD9]);
                if data.len() > at {
                    // Previews (and makers' data) after the image.
                    r.removed("embedded preview images");
                }
                return Ok(out);
            }
            0x01 | 0xD0..=0xD7 => {
                out.extend([0xFF, marker]);
                continue;
            }
            _ => {}
        }
        let len = u16::from_be_bytes(data.get(at..at + 2).ok_or_else(short)?.try_into().unwrap())
            as usize;
        if len < 2 {
            return Err("a damaged segment".into());
        }
        let seg = data.get(at + 2..at + len).ok_or_else(short)?;
        let keep = match marker {
            0xE0 if seg.starts_with(b"JFIF\0") => true,
            0xE0 => {
                r.removed("thumbnail");
                false
            }
            0xE1 if seg.starts_with(b"Exif\0\0") => {
                orientation = exif(&seg[6..], &mut Report::default());
                // Not worth a word if it's what's put back anyway.
                if seg != orientation_only(orientation) {
                    exif(&seg[6..], r);
                }
                false
            }
            0xE1 if seg.starts_with(b"http://ns.adobe.com/") => {
                r.removed("XMP metadata");
                false
            }
            0xE2 if seg.starts_with(b"ICC_PROFILE\0") => {
                r.removed("colour profile");
                false
            }
            0xE2 if seg.starts_with(b"MPF\0") => {
                r.removed("embedded preview images");
                false
            }
            0xED => {
                r.removed("IPTC data (captions, names, places)");
                false
            }
            // Adobe's: how the colours are coded, needed to show them.
            0xEE if seg.starts_with(b"Adobe") => true,
            0xE1..=0xEF => {
                r.removed("camera maker data");
                false
            }
            0xFE => {
                r.removed("comment");
                false
            }
            _ => true,
        };
        if keep {
            // The orientation, alone, before the first coding segment.
            if !placed && !(0xE0..=0xEF).contains(&marker) {
                placed = true;
                if orientation != 1 {
                    let block = orientation_only(orientation);
                    out.extend([0xFF, 0xE1]);
                    out.extend(((block.len() + 2) as u16).to_be_bytes());
                    out.extend(block);
                }
            }
            out.extend([0xFF, marker]);
            out.extend(&data[at..at + len]);
        }
        at += len;
        if marker == 0xDA {
            // The coded data, up to the next marker (not a stuffed 0xFF
            // or a restart).
            let start = at;
            loop {
                at += data
                    .get(at..)
                    .and_then(|rest| rest.iter().position(|&b| b == 0xFF))
                    .ok_or_else(short)?;
                match data.get(at + 1) {
                    Some(0x00 | 0xD0..=0xD7) => at += 2,
                    Some(_) => break,
                    None => return Err(short()),
                }
            }
            out.extend(&data[start..at]);
        }
    }
}

// ---------------------------------------------------------------------
// PNG: keep the chunks that draw the picture.

fn png(data: &[u8], r: &mut Report) -> Result<Vec<u8>, String> {
    const KEEP: &[&[u8; 4]] = &[
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"bKGD",
        b"pHYs", b"acTL", b"fcTL", b"fdAT",
    ];
    if data.len() < 8 {
        return Err("not a PNG".into());
    }
    let mut out = data[..8].to_vec();
    let mut at = 8;
    loop {
        let head = data.get(at..at + 8).ok_or("it ends early")?;
        let len = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
        let kind: [u8; 4] = head[4..8].try_into().unwrap();
        let end = at.checked_add(12 + len).ok_or("a damaged chunk")?;
        let chunk = data.get(at..end).ok_or("it ends early")?;
        if KEEP.contains(&&kind) {
            out.extend(chunk);
        } else {
            match &kind {
                b"tEXt" | b"zTXt" | b"iTXt" => r.removed("text (author, comments, software)"),
                b"eXIf" => {
                    exif(&chunk[8..8 + len], r);
                }
                b"iCCP" => r.removed("colour profile"),
                b"tIME" => r.removed("date and time"),
                _ => r.removed("other data"),
            }
        }
        at = end;
        if &kind == b"IEND" {
            if data.len() > at {
                r.removed("other data");
            }
            return Ok(out);
        }
    }
}

// ---------------------------------------------------------------------
// WebP: a RIFF file; drop the EXIF, XMP and ICC chunks.

fn webp(data: &[u8], r: &mut Report) -> Result<Vec<u8>, String> {
    const KEEP: &[&[u8; 4]] = &[b"VP8X", b"VP8 ", b"VP8L", b"ALPH", b"ANIM", b"ANMF"];
    if data.len() < 12 {
        return Err("not a WebP image".into());
    }
    let mut body = Vec::new();
    let mut at = 12;
    let mut vp8x = None;
    while at + 8 <= data.len() {
        let kind: [u8; 4] = data[at..at + 4].try_into().unwrap();
        let len = u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap()) as usize;
        let end = at + 8 + len + (len & 1);
        let chunk = data
            .get(at..end)
            .or_else(|| data.get(at..at + 8 + len))
            .ok_or("it ends early")?;
        if KEEP.contains(&&kind) {
            if &kind == b"VP8X" {
                vp8x = Some(body.len());
            }
            body.extend(chunk);
            if chunk.len() & 1 == 1 {
                body.push(0);
            }
        } else {
            match &kind {
                b"EXIF" => {
                    let b = &chunk[8..8 + len];
                    exif(b.strip_prefix(b"Exif\0\0").unwrap_or(b), r);
                }
                b"XMP " => r.removed("XMP metadata"),
                b"ICCP" => r.removed("colour profile"),
                _ => r.removed("other data"),
            }
        }
        at = end;
    }
    // The flags say no ICC, EXIF or XMP any more.
    if let Some(i) = vp8x
        && let Some(flags) = body.get_mut(i + 8)
    {
        *flags &= !(0x20 | 0x08 | 0x04);
    }
    let mut out = b"RIFF".to_vec();
    out.extend(((body.len() + 4) as u32).to_le_bytes());
    out.extend(b"WEBP");
    out.extend(body);
    Ok(out)
}

// ---------------------------------------------------------------------
// GIF: drop comments, and application blocks but for looping.

fn gif(data: &[u8], r: &mut Report) -> Result<Vec<u8>, String> {
    let short = || "it ends early".to_string();
    if data.len() < 13 {
        return Err("not a GIF".into());
    }
    let table = |flags: u8| {
        if flags & 0x80 != 0 {
            3 * (1usize << ((flags & 7) + 1))
        } else {
            0
        }
    };
    let mut at = 13 + table(data[10]);
    let mut out = data.get(..at).ok_or_else(short)?.to_vec();
    // Sub-blocks from `i`: where they end (after the terminator).
    let blocks = |mut i: usize| -> Result<usize, String> {
        loop {
            let n = *data.get(i).ok_or_else(short)? as usize;
            i += 1 + n;
            if n == 0 {
                return Ok(i);
            }
        }
    };
    loop {
        match *data.get(at).ok_or_else(short)? {
            0x3B => {
                out.push(0x3B);
                return Ok(out);
            }
            0x2C => {
                let flags = *data.get(at + 9).ok_or_else(short)?;
                let start = at;
                at += 10 + table(flags) + 1;
                at = blocks(at)?;
                out.extend(data.get(start..at).ok_or_else(short)?);
            }
            0x21 => {
                let label = *data.get(at + 1).ok_or_else(short)?;
                let end = blocks(at + 2)?;
                let first = data.get(at + 3..).unwrap_or_default();
                let keep = match label {
                    0xFE => {
                        r.removed("comment");
                        false
                    }
                    0xFF if first.starts_with(b"NETSCAPE2.0")
                        || first.starts_with(b"ANIMEXTS1.0") =>
                    {
                        true
                    }
                    0xFF if first.starts_with(b"XMP DataXMP") => {
                        r.removed("XMP metadata");
                        false
                    }
                    0xFF if first.starts_with(b"ICCRGBG1012") => {
                        r.removed("colour profile");
                        false
                    }
                    0xFF => {
                        r.removed("other data");
                        false
                    }
                    _ => true,
                };
                if keep {
                    out.extend(data.get(at..end).ok_or_else(short)?);
                }
                at = end;
            }
            _ => return Err("a damaged block".into()),
        }
    }
}

// ---------------------------------------------------------------------
// PDF: the Info dictionary, XMP streams, private data, the ID.

fn pdf(data: &[u8], r: &mut Report) -> Result<Vec<u8>, String> {
    use lopdf::Object;
    let mut doc = lopdf::Document::load_mem(data).map_err(|e| e.to_string())?;
    if doc.is_encrypted() {
        return Err("it's encrypted".into());
    }
    let info = doc.trailer.remove(b"Info");
    let info_dict = match &info {
        Some(Object::Reference(id)) => doc.get_dictionary(*id).ok().cloned(),
        Some(Object::Dictionary(d)) => Some(d.clone()),
        _ => None,
    };
    for (key, value) in info_dict.iter().flat_map(|d| d.iter()) {
        let empty = matches!(value, Object::String(s, _) if s.is_empty());
        if empty {
            continue;
        }
        r.removed(match key.as_slice() {
            b"Author" => "author",
            b"Creator" | b"Producer" => "software",
            b"Title" => "title",
            b"Subject" => "subject",
            b"Keywords" => "keywords",
            b"CreationDate" | b"ModDate" => "date and time",
            _ => "other document properties",
        });
    }
    if doc.trailer.remove(b"ID").is_some() {
        r.removed("document ID");
    }
    let ids: Vec<_> = doc.objects.keys().copied().collect();
    for id in ids {
        let dict = match doc.objects.get_mut(&id) {
            Some(Object::Dictionary(d)) => d,
            Some(Object::Stream(s)) => &mut s.dict,
            _ => continue,
        };
        if dict.remove(b"Metadata").is_some() {
            r.removed("XMP metadata");
        }
        if dict.remove(b"PieceInfo").is_some() {
            r.removed("editing app data");
        }
    }
    // What's no longer referred to: the Info dictionary, the XMP streams,
    // earlier revisions' leftovers.
    doc.prune_objects();
    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

// ---------------------------------------------------------------------
// Office and OpenDocument: rewrite the zip.

fn zipped(kind: Kind, data: &[u8], r: &mut Report) -> Result<Vec<u8>, String> {
    let mut entries = zip::read(data)?;
    let is = |e: &zip::Entry, n: &str| e.name == n.as_bytes();
    let office = entries.iter().any(|e| is(e, "[Content_Types].xml"));
    let odf = entries
        .iter()
        .find(|e| is(e, "mimetype"))
        .and_then(|e| e.inflate().ok())
        .is_some_and(|m| m.starts_with(b"application/vnd.oasis.opendocument"));
    if (kind == Kind::Office && !office) || (kind == Kind::OpenDocument && !odf) {
        return Err("its parts aren't where they should be".into());
    }
    if entries.iter().any(|e| e.dated) {
        r.removed("file times inside");
    }
    for e in &mut entries {
        let name = String::from_utf8_lossy(&e.name).into_owned();
        let new = match (kind, name.as_str()) {
            (Kind::Office, "docProps/core.xml") => Some(office_core(&text(e)?, r)),
            (Kind::Office, "docProps/app.xml") => Some(office_app(&text(e)?, r)),
            (Kind::Office, "docProps/custom.xml") => Some(office_custom(&text(e)?, r)),
            (Kind::OpenDocument, "meta.xml") => Some(odf_meta(&text(e)?, r)),
            (Kind::OpenDocument, "settings.xml") => Some(odf_settings(&text(e)?, r)),
            _ => None,
        };
        if let Some(new) = new
            && new.as_bytes() != e.inflate()?
        {
            e.replace(new.as_bytes());
        }
    }
    Ok(zip::write(&entries))
}

fn text(e: &zip::Entry) -> Result<String, String> {
    String::from_utf8(e.inflate()?).map_err(|_| "a part isn't text".into())
}

/// A tag in XML text: where it starts and ends (after `>`), its name, and
/// whether it's an end tag or closes itself.
struct Tag<'a> {
    start: usize,
    end: usize,
    name: &'a str,
    closing: bool,
    empty: bool,
}

impl Tag<'_> {
    fn local(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(self.name)
    }
}

/// The tags in `xml`, in order (no declarations, comments or CDATA).
fn tags(xml: &str) -> Vec<Tag<'_>> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = xml[at..].find('<') {
        let start = at + i;
        let Some(len) = xml[start..].find('>') else {
            break;
        };
        let end = start + len + 1;
        let inner = &xml[start + 1..end - 1];
        at = end;
        if inner.starts_with('?') || inner.starts_with('!') {
            continue;
        }
        let closing = inner.starts_with('/');
        let body = inner.trim_start_matches('/');
        let name = body
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default();
        out.push(Tag {
            start,
            end,
            name,
            closing,
            empty: inner.ends_with('/'),
        });
    }
    out
}

/// The root element: where its start tag starts and ends, and its name.
type Root = Option<(usize, usize, String)>;

/// The elements directly in the root (their local names, and whether
/// they hold anything), and the root.
fn children(xml: &str) -> (Vec<(String, bool)>, Root) {
    let tags = tags(xml);
    let Some(root) = tags.first() else {
        return (Vec::new(), None);
    };
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut open: Option<(String, usize)> = None;
    for t in &tags[1..] {
        if t.closing {
            depth -= 1;
            if depth == 0
                && let Some((name, after)) = open.take()
            {
                out.push((name, !xml[after..t.start].trim().is_empty()));
            }
        } else if t.empty {
            if depth == 0 {
                out.push((t.local().to_string(), false));
            }
        } else {
            if depth == 0 {
                open = Some((t.local().to_string(), t.end));
            }
            depth += 1;
        }
    }
    (out, Some((root.start, root.end, root.name.to_string())))
}

/// `docProps/core.xml`: emptied (the root, with its namespaces, alone).
fn office_core(xml: &str, r: &mut Report) -> String {
    let (kids, root) = children(xml);
    for (name, full) in kids {
        if !full {
            continue;
        }
        r.removed(match name.as_str() {
            "creator" => "author",
            "lastModifiedBy" => "last modified by",
            "revision" => "revision",
            "created" | "modified" | "lastPrinted" => "date and time",
            "title" => "title",
            "subject" => "subject",
            "keywords" => "keywords",
            "description" => "comments",
            _ => "other document properties",
        });
    }
    empty_root(xml, root)
}

/// The XML declaration and an empty root element.
fn empty_root(xml: &str, root: Root) -> String {
    let Some((start, end, name)) = root else {
        return xml.to_string();
    };
    let open = &xml[start..end];
    if open.ends_with("/>") {
        return xml.to_string();
    }
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n{open}</{name}>")
}

/// `docProps/app.xml`: the names, company and times go; the rest (the
/// parts' titles, counts) stays.
fn office_app(xml: &str, r: &mut Report) -> String {
    let mut out = xml.to_string();
    for (name, what) in [
        ("Company", "company"),
        ("Manager", "manager"),
        ("Template", "template"),
        ("TotalTime", "editing time"),
        ("Application", "software"),
        ("AppVersion", "software"),
        ("HyperlinkBase", "other document properties"),
    ] {
        if remove_element(&mut out, name) {
            r.removed(what);
        }
    }
    out
}

/// `docProps/custom.xml`: emptied.
fn office_custom(xml: &str, r: &mut Report) -> String {
    let (kids, root) = children(xml);
    if !kids.is_empty() {
        r.removed("custom properties");
    }
    empty_root(xml, root)
}

/// Removes every element called `local` (with any prefix) that holds
/// something; whether one did.
fn remove_element(xml: &mut String, local: &str) -> bool {
    let mut any = false;
    loop {
        let found = {
            let tags = tags(xml);
            let mut found = None;
            for (i, t) in tags.iter().enumerate() {
                if t.closing || t.local() != local {
                    continue;
                }
                if t.empty {
                    found = Some((t.start, t.end, false));
                    break;
                }
                if let Some(close) = tags[i + 1..].iter().find(|c| c.closing && c.name == t.name) {
                    let full = !xml[t.end..close.start].trim().is_empty();
                    found = Some((t.start, close.end, full));
                    break;
                }
            }
            found
        };
        match found {
            Some((start, end, full)) => {
                xml.replace_range(start..end, "");
                any |= full;
            }
            None => return any,
        }
    }
}

/// OpenDocument's `meta.xml`: `office:meta` emptied.
fn odf_meta(xml: &str, r: &mut Report) -> String {
    let tags = tags(xml);
    let Some(i) = tags
        .iter()
        .position(|t| !t.closing && t.name == "office:meta")
    else {
        return xml.to_string();
    };
    let open = &tags[i];
    if open.empty {
        return xml.to_string();
    }
    let Some(close) = tags[i + 1..]
        .iter()
        .find(|t| t.closing && t.name == "office:meta")
    else {
        return xml.to_string();
    };
    for t in tags[i + 1..].iter().take_while(|t| t.start < close.start) {
        if t.closing {
            continue;
        }
        r.removed(match t.local() {
            "initial-creator" | "creator" => "author",
            "printed-by" => "printed by",
            "date" | "creation-date" | "print-date" => "date and time",
            "generator" => "software",
            "editing-cycles" => "revision",
            "editing-duration" => "editing time",
            "user-defined" => "custom properties",
            "title" => "title",
            "subject" => "subject",
            "keyword" => "keywords",
            "description" => "comments",
            "template" => "template",
            "document-statistic" => continue,
            _ => "other document properties",
        });
    }
    format!("{}{}", &xml[..open.end], &xml[close.start..])
}

/// OpenDocument's `settings.xml`: the printer's name and setup blanked.
fn odf_settings(xml: &str, r: &mut Report) -> String {
    let mut out = xml.to_string();
    for item in ["PrinterName", "PrinterSetup", "PrinterPaperFromSetup"] {
        let needle = format!("config:name=\"{item}\"");
        let Some(at) = out.find(&needle) else {
            continue;
        };
        let Some(open_end) = out[at..].find('>').map(|i| at + i + 1) else {
            continue;
        };
        if out[..open_end].ends_with("/>") {
            continue;
        }
        let Some(close) = out[open_end..].find("</").map(|i| open_end + i) else {
            continue;
        };
        if item != "PrinterPaperFromSetup" && !out[open_end..close].trim().is_empty() {
            r.removed("printer");
            out.replace_range(open_end..close, "");
        }
    }
    out
}

/// Just enough zip to rewrite an office file: entries stored or deflated,
/// no encryption, no zip64.
mod zip {
    use std::io::{Read, Write};

    /// An entry, as it is in the file (its data still compressed).
    pub struct Entry {
        pub name: Vec<u8>,
        pub method: u16,
        flags: u16,
        crc: u32,
        size: u32,
        data: Vec<u8>,
        /// It had a time other than zip's earliest, or extra fields
        /// (which hold times and owners).
        pub dated: bool,
    }

    fn u16_at(d: &[u8], i: usize) -> Result<u16, String> {
        Ok(u16::from_le_bytes(
            d.get(i..i + 2).ok_or("it ends early")?.try_into().unwrap(),
        ))
    }

    fn u32_at(d: &[u8], i: usize) -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            d.get(i..i + 4).ok_or("it ends early")?.try_into().unwrap(),
        ))
    }

    /// The entries, by the central directory.
    pub fn read(d: &[u8]) -> Result<Vec<Entry>, String> {
        let eocd = (0..d.len().saturating_sub(21))
            .rev()
            .take(65_557)
            .find(|&i| d[i..].starts_with(b"PK\x05\x06"))
            .ok_or("no zip directory")?;
        let count = u16_at(d, eocd + 10)? as usize;
        let mut at = u32_at(d, eocd + 16)? as usize;
        if at == 0xFFFF_FFFF || count == 0xFFFF {
            return Err("zip64 isn't handled".into());
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if !d.get(at..).is_some_and(|r| r.starts_with(b"PK\x01\x02")) {
                return Err("a damaged zip directory".into());
            }
            let flags = u16_at(d, at + 8)?;
            let method = u16_at(d, at + 10)?;
            let time = u16_at(d, at + 12)?;
            let date = u16_at(d, at + 14)?;
            let crc = u32_at(d, at + 16)?;
            let csize = u32_at(d, at + 20)?;
            let size = u32_at(d, at + 24)?;
            let name_len = u16_at(d, at + 28)? as usize;
            let extra_len = u16_at(d, at + 30)? as usize;
            let comment_len = u16_at(d, at + 32)? as usize;
            let local = u32_at(d, at + 42)? as usize;
            if flags & 1 != 0 {
                return Err("it's encrypted".into());
            }
            if csize == 0xFFFF_FFFF || size == 0xFFFF_FFFF || local == 0xFFFF_FFFF {
                return Err("zip64 isn't handled".into());
            }
            if method != 0 && method != 8 {
                return Err(format!("compression method {method} isn't handled"));
            }
            let name = d
                .get(at + 46..at + 46 + name_len)
                .ok_or("it ends early")?
                .to_vec();
            if !d.get(local..).is_some_and(|r| r.starts_with(b"PK\x03\x04")) {
                return Err("a damaged zip entry".into());
            }
            let skip = 30 + u16_at(d, local + 26)? as usize + u16_at(d, local + 28)? as usize;
            let local_extra = u16_at(d, local + 28)?;
            let data = d
                .get(local + skip..local + skip + csize as usize)
                .ok_or("it ends early")?
                .to_vec();
            out.push(Entry {
                name,
                method,
                flags,
                crc,
                size,
                data,
                dated: (date, time) != (0x21, 0) || extra_len > 0 || local_extra > 0,
            });
            at += 46 + name_len + extra_len + comment_len;
        }
        Ok(out)
    }

    impl Entry {
        /// The content, checked against its checksum.
        pub fn inflate(&self) -> Result<Vec<u8>, String> {
            let out = match self.method {
                0 => self.data.clone(),
                _ => {
                    let mut out = Vec::with_capacity(self.size as usize);
                    flate2::read::DeflateDecoder::new(&self.data[..])
                        .take(super::MAX_BYTES)
                        .read_to_end(&mut out)
                        .map_err(|e| format!("a damaged part: {e}"))?;
                    out
                }
            };
            if crc32fast::hash(&out) != self.crc || out.len() != self.size as usize {
                return Err("a part's checksum doesn't match".into());
            }
            Ok(out)
        }

        /// Gives it new content (deflated, unless it was stored).
        pub fn replace(&mut self, content: &[u8]) {
            self.crc = crc32fast::hash(content);
            self.size = content.len() as u32;
            self.data = if self.method == 0 {
                content.to_vec()
            } else {
                let mut e =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(content).expect("in memory");
                e.finish().expect("in memory")
            };
        }
    }

    /// The zip, with every entry dated zip's earliest time (1 January
    /// 1980), no extra fields or comments, made "by MS-DOS" (no owners or
    /// permissions).
    pub fn write(entries: &[Entry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut dir = Vec::new();
        for e in entries {
            let offset = out.len() as u32;
            // Only: names in UTF-8, and the deflate level bits.
            let flags = e.flags & 0x0806;
            let common = |v: &mut Vec<u8>| {
                v.extend(20u16.to_le_bytes());
                v.extend(flags.to_le_bytes());
                v.extend(e.method.to_le_bytes());
                v.extend(0u16.to_le_bytes());
                v.extend(0x21u16.to_le_bytes());
                v.extend(e.crc.to_le_bytes());
                v.extend((e.data.len() as u32).to_le_bytes());
                v.extend(e.size.to_le_bytes());
                v.extend((e.name.len() as u16).to_le_bytes());
                v.extend(0u16.to_le_bytes());
            };
            out.extend(b"PK\x03\x04");
            common(&mut out);
            out.extend(&e.name);
            out.extend(&e.data);
            dir.extend(b"PK\x01\x02");
            dir.extend(20u16.to_le_bytes());
            common(&mut dir);
            dir.extend(0u16.to_le_bytes());
            dir.extend(0u16.to_le_bytes());
            dir.extend(0u16.to_le_bytes());
            dir.extend(0u32.to_le_bytes());
            dir.extend(offset.to_le_bytes());
            dir.extend(&e.name);
        }
        let at = out.len() as u32;
        out.extend(&dir);
        out.extend(b"PK\x05\x06");
        out.extend([0u8; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((dir.len() as u32).to_le_bytes());
        out.extend(at.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    /// For tests: a zip of `parts` (deflated), with times and an extra
    /// field, as a word processor might write it.
    pub fn make(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let entries: Vec<Entry> = parts
            .iter()
            .map(|(name, content)| {
                let mut e = Entry {
                    name: name.as_bytes().to_vec(),
                    method: if *name == "mimetype" { 0 } else { 8 },
                    flags: 0,
                    crc: 0,
                    size: 0,
                    data: Vec::new(),
                    dated: false,
                };
                e.replace(content);
                e
            })
            .collect();
        let mut z = write(&entries);
        // A time on the first entry: 2024-03-05 14:30.
        let date: u16 = ((2024 - 1980) << 9) | (3 << 5) | 5;
        let time: u16 = (14 << 11) | (30 << 5);
        z[10..12].copy_from_slice(&time.to_le_bytes());
        z[12..14].copy_from_slice(&date.to_le_bytes());
        let cd = u32::from_le_bytes(z[z.len() - 6..z.len() - 2].try_into().unwrap()) as usize;
        z[cd + 12..cd + 14].copy_from_slice(&time.to_le_bytes());
        z[cd + 14..cd + 16].copy_from_slice(&date.to_le_bytes());
        z
    }
}

/// For tests (here, in the end-to-end tests and in the simulation):
/// files that carry metadata, with [`testing::MARK`] in it.
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// Whether `needle` is anywhere in `hay`.
    pub fn find(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// What the test files carry as their metadata (an author, a camera's
    /// description...).
    pub const MARK: &str = "Mallory-Marker-4711";

    /// One file of each kind that's stripped, carrying `MARK` in its
    /// metadata: (name, bytes).
    pub fn samples() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("beach.jpg", photo(image::ImageFormat::Jpeg)),
            ("map.png", photo(image::ImageFormat::Png)),
            ("cat.webp", photo(image::ImageFormat::WebP)),
            ("wave.gif", photo(image::ImageFormat::Gif)),
            ("plan.pdf", pdf_file()),
            ("offer.docx", docx()),
            ("notes.odt", odt()),
        ]
    }

    /// EXIF (big-endian TIFF) with the camera, a GPS position, an author
    /// and `MARK` as the description, and orientation 6.
    pub fn exif_block() -> Vec<u8> {
        let mut desc = MARK.as_bytes().to_vec();
        desc.push(0);
        let entries = 5u16;
        let ifd_len = 2 + entries as u32 * 12 + 4;
        let desc_at = 8 + ifd_len;
        let make_at = desc_at + desc.len() as u32;
        let gps_at = make_at + 8;
        let mut t = b"MM\0*".to_vec();
        t.extend(8u32.to_be_bytes());
        t.extend(entries.to_be_bytes());
        let mut entry = |tag: u16, kind: u16, count: u32, value: [u8; 4]| {
            t.extend(tag.to_be_bytes());
            t.extend(kind.to_be_bytes());
            t.extend(count.to_be_bytes());
            t.extend(value);
        };
        entry(0x010E, 2, desc.len() as u32, desc_at.to_be_bytes());
        entry(0x010F, 2, 8, make_at.to_be_bytes());
        entry(0x0112, 3, 1, [0, 6, 0, 0]);
        entry(0x013B, 2, 4, *b"Sam\0");
        entry(0x8825, 4, 1, gps_at.to_be_bytes());
        t.extend(0u32.to_be_bytes());
        t.extend(&desc);
        t.extend(b"MarkCam\0");
        t.extend(1u16.to_be_bytes());
        t.extend(0x0001u16.to_be_bytes());
        t.extend(2u16.to_be_bytes());
        t.extend(2u32.to_be_bytes());
        t.extend(*b"N\0\0\0");
        t.extend(0u32.to_be_bytes());
        t
    }

    /// Some pixels.
    pub fn pixels() -> image::RgbImage {
        image::RgbImage::from_fn(40, 24, |x, y| {
            image::Rgb([(x * 6) as u8, (y * 9) as u8, ((x + y) * 3) as u8])
        })
    }

    /// A PNG chunk, with its checksum.
    pub fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut c = (body.len() as u32).to_be_bytes().to_vec();
        c.extend(kind);
        c.extend(body);
        let mut h = crc32fast::Hasher::new();
        h.update(kind);
        h.update(body);
        c.extend(h.finalize().to_be_bytes());
        c
    }

    /// A photo of `format` carrying EXIF (GPS, camera, `MARK`) and, where
    /// the format has them, XMP, an ICC profile and a comment with `MARK`.
    pub fn photo(format: image::ImageFormat) -> Vec<u8> {
        use image::ImageEncoder;
        let img = pixels();
        let (w, h) = img.dimensions();
        let mut out = Vec::new();
        let xmp = format!("<x:xmpmeta><dc:creator>{MARK}</dc:creator></x:xmpmeta>");
        match format {
            image::ImageFormat::Jpeg => {
                image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90)
                    .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .unwrap();
                let mut segs = Vec::new();
                let mut seg = |marker: u8, body: &[u8]| {
                    segs.extend([0xFF, marker]);
                    segs.extend(((body.len() + 2) as u16).to_be_bytes());
                    segs.extend(body);
                };
                seg(0xE1, &[b"Exif\0\0".as_slice(), &exif_block()].concat());
                seg(
                    0xE1,
                    &[b"http://ns.adobe.com/xap/1.0/\0".as_slice(), xmp.as_bytes()].concat(),
                );
                seg(
                    0xE2,
                    &[b"ICC_PROFILE\0\x01\x01".as_slice(), MARK.as_bytes()].concat(),
                );
                seg(
                    0xED,
                    &[b"Photoshop 3.0\0".as_slice(), MARK.as_bytes()].concat(),
                );
                seg(0xFE, MARK.as_bytes());
                // After the JFIF header.
                let jfif = 4 + u16::from_be_bytes([out[4], out[5]]) as usize;
                out.splice(jfif..jfif, segs);
                // And a preview after the end.
                out.extend(b"\xFF\xD8\xFF\xFE\x00\x15");
                out.extend(MARK.as_bytes());
                out.extend(b"\xFF\xD9");
            }
            image::ImageFormat::Png => {
                image::codecs::png::PngEncoder::new(&mut out)
                    .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .unwrap();
                let mut extra = png_chunk(b"eXIf", &exif_block());
                extra.extend(png_chunk(
                    b"tEXt",
                    &[b"Author\0".as_slice(), MARK.as_bytes()].concat(),
                ));
                extra.extend(png_chunk(
                    b"iTXt",
                    &[b"XML:com.adobe.xmp\0\0\0\0\0".as_slice(), xmp.as_bytes()].concat(),
                ));
                extra.extend(png_chunk(b"tIME", &[0x07, 0xE8, 3, 5, 14, 30, 0]));
                // After IHDR (8 + 25 bytes).
                out.splice(33..33, extra);
            }
            image::ImageFormat::WebP => {
                image::codecs::webp::WebPEncoder::new_lossless(&mut out)
                    .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .unwrap();
                // VP8X with EXIF and XMP flags, then the image, then both.
                let image_chunk = out[12..].to_vec();
                let mut vp8x = vec![0x08 | 0x04, 0, 0, 0];
                vp8x.extend(&(w - 1).to_le_bytes()[..3]);
                vp8x.extend(&(h - 1).to_le_bytes()[..3]);
                let riff = |kind: &[u8; 4], body: &[u8]| {
                    let mut c = kind.to_vec();
                    c.extend((body.len() as u32).to_le_bytes());
                    c.extend(body);
                    if body.len() % 2 == 1 {
                        c.push(0);
                    }
                    c
                };
                let mut body = riff(b"VP8X", &vp8x);
                body.extend(image_chunk);
                body.extend(riff(b"EXIF", &exif_block()));
                body.extend(riff(b"XMP ", xmp.as_bytes()));
                out = b"RIFF".to_vec();
                out.extend(((body.len() + 4) as u32).to_le_bytes());
                out.extend(b"WEBP");
                out.extend(body);
            }
            image::ImageFormat::Gif => {
                let rgba = image::DynamicImage::ImageRgb8(img).to_rgba8();
                image::codecs::gif::GifEncoder::new(&mut out)
                    .encode(rgba.as_raw(), w, h, image::ExtendedColorType::Rgba8)
                    .unwrap();
                let mut ext = vec![0x21, 0xFE, MARK.len() as u8];
                ext.extend(MARK.as_bytes());
                ext.push(0);
                ext.extend([0x21, 0xFF, 11]);
                ext.extend(b"XMP DataXMP");
                ext.push(MARK.len() as u8);
                ext.extend(MARK.as_bytes());
                ext.push(0);
                let at = out.len() - 1;
                out.splice(at..at, ext);
            }
            f => panic!("no test photos as {f:?}"),
        }
        out
    }

    /// A PDF with an Info dictionary (author, producer: `MARK`), an XMP
    /// stream, an ID, two pages.
    pub fn pdf_file() -> Vec<u8> {
        use lopdf::{Object, Stream, dictionary};
        let mut doc = lopdf::Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let content = doc.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf 72 712 Td (hello) Tj ET".to_vec(),
        ));
        let kids: Vec<Object> = (0..2)
            .map(|_| {
                doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "Contents" => content,
                    "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
                })
                .into()
            })
            .collect();
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => 2,
            }),
        );
        let xmp = doc.add_object(Stream::new(
            dictionary! { "Type" => "Metadata", "Subtype" => "XML" },
            format!("<x:xmpmeta><dc:creator>{MARK}</dc:creator></x:xmpmeta>").into_bytes(),
        ));
        let catalog = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
            "Metadata" => xmp,
        });
        let info = doc.add_object(dictionary! {
            "Author" => Object::string_literal(MARK),
            "Producer" => Object::string_literal("MarkWriter 9"),
            "CreationDate" => Object::string_literal("D:20240305143000Z"),
        });
        doc.trailer.set("Root", catalog);
        doc.trailer.set("Info", info);
        doc.trailer.set(
            "ID",
            vec![
                Object::string_literal("MarkID-0123456789"),
                Object::string_literal("MarkID-0123456789"),
            ],
        );
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    /// A Word document whose properties (author, last modified by,
    /// company...) carry `MARK`.
    pub fn docx() -> Vec<u8> {
        let core = format!(
            "<?xml version=\"1.0\"?><cp:coreProperties xmlns:cp=\"x\" xmlns:dc=\"y\">\
             <dc:creator>{MARK}</dc:creator><cp:lastModifiedBy>{MARK}</cp:lastModifiedBy>\
             <cp:revision>7</cp:revision><dcterms:created>2024-03-05T14:30:00Z</dcterms:created>\
             </cp:coreProperties>"
        );
        let app = format!(
            "<?xml version=\"1.0\"?><Properties xmlns=\"z\"><Template>Normal.dotm</Template>\
             <TotalTime>42</TotalTime><Pages>1</Pages><Company>{MARK} Ltd</Company>\
             <Application>Microsoft Office Word</Application></Properties>"
        );
        zip::make(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/document.xml", b"<w:document>hello</w:document>"),
            ("docProps/core.xml", core.as_bytes()),
            ("docProps/app.xml", app.as_bytes()),
        ])
    }

    /// An OpenDocument text whose meta.xml and printer settings carry
    /// `MARK`.
    pub fn odt() -> Vec<u8> {
        let meta = format!(
            "<?xml version=\"1.0\"?><office:document-meta office:version=\"1.3\">\
             <office:meta><meta:initial-creator>{MARK}</meta:initial-creator>\
             <dc:creator>{MARK}</dc:creator><meta:generator>LibreOffice</meta:generator>\
             <meta:editing-cycles>3</meta:editing-cycles>\
             <meta:document-statistic meta:page-count=\"1\"/></office:meta>\
             </office:document-meta>"
        );
        let settings = format!(
            "<office:settings><config:config-item config:name=\"PrinterName\" \
             config:type=\"string\">{MARK}-Printer</config:config-item>\
             <config:config-item config:name=\"PrinterSetup\" \
             config:type=\"base64Binary\">TWFya0V4YW1wbGU=</config:config-item></office:settings>"
        );
        zip::make(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                b"<office:document-content>hello</office:document-content>",
            ),
            ("meta.xml", meta.as_bytes()),
            ("settings.xml", settings.as_bytes()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn photos_lose_their_metadata_and_keep_their_pixels() {
        for (format, name) in [
            (image::ImageFormat::Jpeg, "photo.jpg"),
            (image::ImageFormat::Png, "photo.png"),
            (image::ImageFormat::WebP, "photo.webp"),
            (image::ImageFormat::Gif, "photo.gif"),
        ] {
            let src = photo(format);
            assert!(find(&src, MARK.as_bytes()), "{name}: nothing planted");
            // The original decodes (the planted metadata is well formed).
            decode(&src, format).unwrap();
            let s = strip(name, &src).unwrap();
            assert!(s.changed, "{name}");
            assert!(
                !find(&s.data, MARK.as_bytes()),
                "{name}: the marker is still there"
            );
            assert!(
                !find(&s.data, b"MarkCam"),
                "{name}: the camera is still there"
            );
            assert!(!find(&s.data, b"XMP"), "{name}: XMP is still there");
            // The same pixels.
            assert_eq!(
                decode(&src, format).unwrap(),
                decode(&s.data, format).unwrap(),
                "{name}"
            );
            let line = s.report.line().unwrap();
            if format != image::ImageFormat::Gif {
                assert!(line.contains("GPS position"), "{line}");
                assert!(line.contains("camera"), "{line}");
            }
            assert!(line.starts_with(&format!("{name}: removed ")), "{line}");
            // Stripped twice: nothing more to do.
            let again = strip(name, &s.data).unwrap();
            assert_eq!(again.data, s.data, "{name}");
            assert!(
                again.report.removed.is_empty(),
                "{name}: {:?}",
                again.report
            );
        }
    }

    #[test]
    fn a_jpegs_orientation_stays() {
        let src = photo(image::ImageFormat::Jpeg);
        let s = strip("photo.jpg", &src).unwrap();
        assert!(find(&s.data, &orientation_only(6)));
        // That's the only application segment left, but for JFIF.
        let mut reader = image::ImageReader::new(std::io::Cursor::new(&s.data));
        reader.set_format(image::ImageFormat::Jpeg);
        use image::ImageDecoder;
        let mut d = reader.into_decoder().unwrap();
        assert_eq!(
            d.orientation().unwrap(),
            image::metadata::Orientation::Rotate90
        );
        for r in [
            "GPS position",
            "camera",
            "author",
            "XMP metadata",
            "colour profile",
            "comment",
            "embedded preview images",
        ] {
            assert!(s.report.removed.contains(&r), "{r}: {:?}", s.report.removed);
        }
    }

    #[test]
    fn damaged_photos_are_refused_not_sent() {
        let mut src = photo(image::ImageFormat::Jpeg);
        src.truncate(src.len() / 2);
        let e = strip("photo.jpg", &src).unwrap_err();
        assert!(e.contains("--keep-metadata"), "{e}");
        let e = strip("photo.png", b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR").unwrap_err();
        assert!(e.contains("photo.png"), "{e}");
    }

    #[test]
    fn deeply_nested_pdfs_are_refused_not_a_crash() {
        // RUSTSEC-2026-0187: lopdf before 0.42 recursed without bound, and a
        // small file of nested arrays overflowed the stack (an abort, not a
        // panic). Now it's an error like any other unreadable file.
        let depth = 20_000;
        let mut data = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /X ".to_vec();
        data.extend(std::iter::repeat_n(b'[', depth));
        data.extend(std::iter::repeat_n(b']', depth));
        data.extend_from_slice(b" >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        let mut r = Report::default();
        let _ = pdf(&data, &mut r);
    }

    #[test]
    fn pdfs_lose_their_metadata() {
        let src = pdf_file();
        assert!(find(&src, MARK.as_bytes()) && find(&src, b"MarkWriter"));
        let s = strip("report.pdf", &src).unwrap();
        assert!(!find(&s.data, MARK.as_bytes()));
        assert!(!find(&s.data, b"MarkWriter"));
        assert!(!find(&s.data, b"MarkID"));
        assert!(!find(&s.data, b"/Metadata"));
        let doc = lopdf::Document::load_mem(&s.data).unwrap();
        assert_eq!(doc.get_pages().len(), 2);
        for r in [
            "author",
            "software",
            "date and time",
            "document ID",
            "XMP metadata",
        ] {
            assert!(s.report.removed.contains(&r), "{r}: {:?}", s.report.removed);
        }
    }

    #[test]
    fn office_files_lose_their_metadata() {
        let src = docx();
        let s = strip("letter.docx", &src).unwrap();
        let entries = zip::read(&s.data).unwrap();
        let all: Vec<u8> = entries.iter().flat_map(|e| e.inflate().unwrap()).collect();
        assert!(!find(&all, MARK.as_bytes()));
        assert!(!find(&all, b"Microsoft Office Word"));
        assert!(find(&all, b"<Pages>1</Pages>"), "the rest stays");
        assert!(find(&all, b"hello"));
        assert!(entries.iter().all(|e| !e.dated), "times inside remain");
        for r in [
            "author",
            "last modified by",
            "revision",
            "company",
            "editing time",
            "template",
            "file times inside",
        ] {
            assert!(s.report.removed.contains(&r), "{r}: {:?}", s.report.removed);
        }

        let src = odt();
        let s = strip("letter.odt", &src).unwrap();
        let entries = zip::read(&s.data).unwrap();
        assert_eq!(entries[0].name, b"mimetype", "mimetype stays first");
        assert_eq!(entries[0].method, 0, "and stored");
        let all: Vec<u8> = entries.iter().flat_map(|e| e.inflate().unwrap()).collect();
        assert!(!find(&all, MARK.as_bytes()));
        assert!(!find(&all, b"TWFya0V4YW1wbGU="));
        assert!(find(&all, b"<office:meta></office:meta>"));
        for r in ["author", "software", "revision", "printer"] {
            assert!(s.report.removed.contains(&r), "{r}: {:?}", s.report.removed);
        }
        // A zip that only says it's a document: refused.
        let fake = zip::make(&[("hello.txt", b"hi")]);
        assert!(strip("fake.docx", &fake).is_err());
    }

    #[test]
    fn media_is_reported_not_stripped() {
        let mut mp4 = vec![0, 0, 0, 0x18];
        mp4.extend(b"ftypisom\0\0\0\0isommp42");
        let s = strip("clip.mp4", &mp4).unwrap();
        assert!(!s.changed);
        assert!(
            s.report
                .line()
                .unwrap()
                .contains("not stripped: audio and video")
        );
        let mut heic = vec![0, 0, 0, 0x18];
        heic.extend(b"ftypheic");
        assert!(
            strip("IMG_0001.HEIC", &heic)
                .unwrap()
                .report
                .line()
                .unwrap()
                .contains("save it as JPEG")
        );
        assert!(
            strip("notes.txt", b"hello")
                .unwrap()
                .report
                .line()
                .is_none()
        );
    }

    #[test]
    fn the_original_file_is_never_changed() {
        let dir = std::env::temp_dir().join(format!("cloak-strip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("album/inner")).unwrap();
        let src = photo(image::ImageFormat::Jpeg);
        let path = dir.join("photo.jpg");
        std::fs::write(&path, &src).unwrap();
        std::fs::write(dir.join("album/a.jpg"), &src).unwrap();
        std::fs::write(dir.join("album/inner/b.pdf"), pdf_file()).unwrap();
        std::fs::write(dir.join("album/notes.txt"), MARK).unwrap();
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();

        let (out, reports) = source(&Source::File(path.clone())).unwrap();
        let Source::Bytes { name, data } = &out else {
            panic!("not stripped")
        };
        assert_eq!(name, "photo.jpg");
        assert!(!find(data, MARK.as_bytes()));
        assert_eq!(reports.len(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), src);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );

        // A folder: file by file, no times, owners or permissions.
        let (out, reports) = source(&Source::Folder(dir.join("album"))).unwrap();
        assert!(matches!(out, Source::StrippedFolder(_)));
        let names: Vec<&str> = reports.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        let mut tar = Vec::new();
        tar_folder(&dir.join("album"), &mut tar, false).unwrap();
        let mut archive = tar::Archive::new(&tar[..]);
        let mut files = 0;
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            let h = e.header();
            assert_eq!(h.mtime().unwrap(), 0);
            assert_eq!((h.uid().unwrap(), h.gid().unwrap()), (0, 0));
            assert!(h.username().unwrap().unwrap_or_default().is_empty());
            assert!(matches!(h.mode().unwrap(), 0o644 | 0o755));
            let path = e.path().unwrap().into_owned();
            let mut content = Vec::new();
            e.read_to_end(&mut content).unwrap();
            if path.ends_with("notes.txt") {
                assert_eq!(content, MARK.as_bytes(), "other files go as they are");
            } else if e.header().entry_type().is_file() {
                files += 1;
                assert!(!find(&content, MARK.as_bytes()), "{}", path.display());
            }
        }
        assert_eq!(files, 2);
        assert_eq!(std::fs::read(dir.join("album/a.jpg")).unwrap(), src);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
