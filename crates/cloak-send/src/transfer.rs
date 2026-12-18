//! Sending and receiving files, folders and streams over a [`Session`].

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::runtime::Handle;

use crate::session::{FRAME_MAX, Kind, Session};

/// What's on offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    File,
    /// A folder, sent as a tar stream.
    Folder,
    /// A stream of bytes (from a pipe), with no name of its own.
    Stream,
    /// A chat, not a transfer.
    Chat,
    /// Pairing: exchanging long-term keys.
    Pair,
    /// A text message, left in a mailbox.
    Message,
    /// A shared TCP port (the name says which, like `8080`).
    Share,
}

/// The sender's first message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub what: What,
    /// File or folder name (no path), as the sender has it.
    #[serde(default)]
    pub name: String,
    /// Size in bytes, when known (not for folders and streams).
    #[serde(default)]
    pub size: Option<u64>,
}

impl Offer {
    /// The name, made safe to show and to create in a folder: no path,
    /// no control characters, nothing that means "here" or "up".
    pub fn safe_name(&self) -> Option<String> {
        let last = self.name.rsplit(['/', '\\']).next().unwrap_or_default();
        let name: String = clean(last)
            .chars()
            .map(|c| if ":*?\"<>|".contains(c) { '_' } else { c })
            .collect();
        let name = name.trim().to_string();
        (!name.is_empty() && name != "." && name != "..").then_some(name)
    }
}

/// Text from the other side, made safe to print: no terminal control
/// sequences, no right-to-left overrides.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            let bidi = matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
            if (c.is_control() && c != '\t') || bidi {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// What to send.
#[derive(Debug, Clone)]
pub enum Source {
    File(PathBuf),
    Folder(PathBuf),
    Stdin,
    /// Data in memory, offered as a file with this name.
    Bytes {
        name: String,
        data: bytes::Bytes,
    },
}

impl Source {
    /// A path (file or folder), or `-` for stdin.
    pub fn from_arg(arg: &str) -> io::Result<Source> {
        if arg == "-" {
            return Ok(Source::Stdin);
        }
        let path = PathBuf::from(arg);
        let meta = std::fs::metadata(&path)
            .map_err(|e| io::Error::new(e.kind(), format!("{arg}: {e}")))?;
        Ok(if meta.is_dir() {
            Source::Folder(path)
        } else {
            Source::File(path)
        })
    }

    pub fn offer(&self) -> io::Result<Offer> {
        let name = |p: &Path| {
            std::fs::canonicalize(p)
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "files".into())
        };
        Ok(match self {
            Source::File(p) => Offer {
                what: What::File,
                name: name(p),
                size: Some(std::fs::metadata(p)?.len()),
            },
            Source::Folder(p) => Offer {
                what: What::Folder,
                name: name(p),
                size: None,
            },
            Source::Stdin => Offer {
                what: What::Stream,
                name: String::new(),
                size: None,
            },
            Source::Bytes { name, data } => Offer {
                what: What::File,
                name: name.clone(),
                size: Some(data.len() as u64),
            },
        })
    }

    pub(crate) async fn reader(&self) -> io::Result<Pin<Box<dyn AsyncRead + Send>>> {
        Ok(match self {
            Source::File(p) => Box::pin(tokio::fs::File::open(p).await?),
            Source::Stdin => Box::pin(tokio::io::stdin()),
            Source::Bytes { data, .. } => Box::pin(io::Cursor::new(data.clone())),
            Source::Folder(p) => {
                let (writer, reader) = tokio::io::duplex(256 * 1024);
                let dir = p.clone();
                let handle = Handle::current();
                tokio::task::spawn_blocking(move || {
                    let mut tar = tar::Builder::new(BlockingWriter {
                        inner: writer,
                        handle,
                    });
                    tar.follow_symlinks(false);
                    let result = tar.append_dir_all(".", &dir).and_then(|()| tar.finish());
                    if let Err(e) = result {
                        tracing::warn!("reading {}: {e}", dir.display());
                    }
                });
                Box::pin(reader)
            }
        })
    }
}

/// An async writer used from blocking code.
struct BlockingWriter<W> {
    inner: W,
    handle: Handle,
}

impl<W: AsyncWrite + Unpin> Write for BlockingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.handle.block_on(self.inner.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.handle.block_on(self.inner.flush())
    }
}

/// An async reader used from blocking code.
struct BlockingReader<R> {
    inner: R,
    handle: Handle,
}

impl<R: AsyncRead + Unpin> Read for BlockingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.handle.block_on(self.inner.read(buf))
    }
}

/// Progress: bytes so far, and the total when known.
pub type Progress<'a> = &'a mut (dyn FnMut(u64, Option<u64>) + Send);

fn proto(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Sends `source` over an established session (the sender's side).
pub async fn send(
    session: &mut Session,
    source: &Source,
    progress: Progress<'_>,
) -> Result<(), String> {
    let offer = source.offer().map_err(proto)?;
    let total = offer.size;
    session
        .send(Kind::Offer, &serde_json::to_vec(&offer).expect("json"))
        .await
        .map_err(proto)?;
    match session.recv().await.map_err(proto)? {
        (Kind::Accept, _) => {}
        (Kind::Decline, _) => return Err("the other side declined".into()),
        (k, _) => return Err(format!("unexpected {k:?} from the other side")),
    }
    let mut reader = source.reader().await.map_err(proto)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; FRAME_MAX];
    let mut sent = 0u64;
    loop {
        let n = read_full(&mut reader, &mut buf).await.map_err(proto)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        session.send(Kind::Data, &buf[..n]).await.map_err(proto)?;
        sent += n as u64;
        progress(sent, total);
    }
    if let Some(total) = total
        && sent != total
    {
        return Err(format!(
            "the file changed while sending ({sent} of {total} bytes)"
        ));
    }
    session
        .send(Kind::End, &hash.finalize())
        .await
        .map_err(proto)?;
    match session.recv().await.map_err(proto)? {
        (Kind::Done, _) => Ok(()),
        (k, _) => Err(format!("unexpected {k:?} from the other side")),
    }
}

/// Fills `buf` as far as the reader allows (fewer bytes only at the end).
pub(crate) async fn read_full(
    r: &mut (impl AsyncRead + Unpin + ?Sized),
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]).await? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Where received content goes.
#[derive(Debug, Clone)]
pub enum Target {
    /// A file at this path (must not exist).
    File(PathBuf),
    /// A folder at this path (must not exist).
    Folder(PathBuf),
    Stdout,
}

impl Target {
    /// Where an offer goes by default, or with `-o PATH`. Errors before
    /// anything is accepted if the destination already exists.
    pub fn for_offer(offer: &Offer, output: Option<&Path>) -> Result<Target, String> {
        let target = match (&offer.what, output) {
            (What::Chat, _) => return Err("that's a chat: use `cloak chat`".into()),
            (What::Pair, _) => return Err("that's for pairing: use `cloak pair`".into()),
            (What::Message, _) => return Err("that's a message, not a file".into()),
            (What::Share, _) => return Err("that's a shared port, not a file".into()),
            (What::Stream, None) => return Ok(Target::Stdout),
            (_, Some(p)) if p == Path::new("-") => return Ok(Target::Stdout),
            (What::Folder, out) => Target::Folder(match out {
                Some(p) => p.to_path_buf(),
                None => PathBuf::from(offer.safe_name().ok_or("the folder has no usable name")?),
            }),
            (_, Some(p)) => Target::File(p.to_path_buf()),
            (What::File, None) => Target::File(PathBuf::from(
                offer
                    .safe_name()
                    .ok_or("the file has no usable name; use -o PATH")?,
            )),
        };
        if let Target::File(p) | Target::Folder(p) = &target
            && p.symlink_metadata().is_ok()
        {
            return Err(format!(
                "{} already exists: use -o to save it elsewhere",
                p.display()
            ));
        }
        Ok(target)
    }
}

/// Where content is written until it's complete and verified.
fn part_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.cloak-part"))
}

pub(crate) enum Sink {
    File(tokio::fs::File, PathBuf, PathBuf),
    Folder(
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<io::Result<()>>,
        PathBuf,
        PathBuf,
    ),
    Stdout(tokio::io::Stdout),
    /// In memory, up to a limit.
    Memory(Vec<u8>, u64),
}

impl Sink {
    pub(crate) async fn open(target: &Target) -> io::Result<Sink> {
        Ok(match target {
            Target::Stdout => Sink::Stdout(tokio::io::stdout()),
            Target::File(path) => {
                let part = part_path(path);
                let file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&part)
                    .await?;
                Sink::File(file, part, path.clone())
            }
            Target::Folder(path) => {
                let part = part_path(path);
                if part.exists() {
                    std::fs::remove_dir_all(&part)?;
                }
                std::fs::create_dir_all(&part)?;
                let (writer, reader) = tokio::io::duplex(256 * 1024);
                let handle = Handle::current();
                let dir = part.clone();
                let task = tokio::task::spawn_blocking(move || {
                    let mut archive = tar::Archive::new(BlockingReader {
                        inner: reader,
                        handle,
                    });
                    archive.set_preserve_permissions(false);
                    archive.set_unpack_xattrs(false);
                    archive.set_overwrite(false);
                    // unpack() keeps every entry inside `dir` (no `..`,
                    // absolute paths or writes through links).
                    archive.unpack(&dir)?;
                    // Read to the end so the writer never blocks.
                    let mut rest = archive.into_inner();
                    io::copy(&mut rest, &mut io::sink())?;
                    Ok(())
                });
                Sink::Folder(writer, task, part, path.clone())
            }
        })
    }

    pub(crate) async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Sink::File(f, ..) => f.write_all(data).await,
            Sink::Folder(w, ..) => w.write_all(data).await,
            Sink::Stdout(s) => s.write_all(data).await,
            Sink::Memory(v, limit) => {
                if (v.len() + data.len()) as u64 > *limit {
                    return Err(io::Error::other(format!(
                        "more than the {limit} bytes allowed in memory"
                    )));
                }
                v.extend_from_slice(data);
                Ok(())
            }
        }
    }

    /// Done: keeps the content if `ok`, removes it otherwise.
    pub(crate) async fn finish(self, ok: bool) -> io::Result<()> {
        match self {
            Sink::Stdout(mut s) => s.flush().await,
            Sink::Memory(..) => Ok(()),
            Sink::File(mut f, part, path) => {
                f.flush().await?;
                f.sync_all().await?;
                drop(f);
                if !ok {
                    return tokio::fs::remove_file(&part).await;
                }
                if path.symlink_metadata().is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "{} appeared meanwhile; the file is in {}",
                            path.display(),
                            part.display()
                        ),
                    ));
                }
                tokio::fs::rename(&part, &path).await
            }
            Sink::Folder(mut w, task, part, path) => {
                let _ = w.shutdown().await;
                drop(w);
                let unpacked = task.await.map_err(io::Error::other)?;
                if !ok || unpacked.is_err() {
                    let _ = std::fs::remove_dir_all(&part);
                    return unpacked;
                }
                if path.symlink_metadata().is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "{} appeared meanwhile; the folder is in {}",
                            path.display(),
                            part.display()
                        ),
                    ));
                }
                std::fs::rename(&part, &path)
            }
        }
    }
}

/// Receives content offered in `offer` (already read) into `target`.
pub async fn receive(
    session: &mut Session,
    offer: &Offer,
    target: &Target,
    progress: Progress<'_>,
) -> Result<(), String> {
    let mut sink = Sink::open(target).await.map_err(proto)?;
    session.send(Kind::Accept, &[]).await.map_err(proto)?;
    let result = pump(session, offer, &mut sink, progress).await;
    let finished = sink.finish(result.is_ok()).await;
    result?;
    finished.map_err(proto)?;
    session.send(Kind::Done, &[]).await.map_err(proto)?;
    Ok(())
}

/// Receives content offered in `offer` (already read) into memory, up to
/// `limit` bytes (more fails the transfer).
pub async fn receive_to_memory(
    session: &mut Session,
    offer: &Offer,
    limit: u64,
    progress: Progress<'_>,
) -> Result<Vec<u8>, String> {
    if offer.size.is_some_and(|s| s > limit) {
        let _ = session.send(Kind::Decline, &[]).await;
        return Err(format!(
            "it's larger than the {limit} bytes allowed in memory"
        ));
    }
    let mut sink = Sink::Memory(Vec::new(), limit);
    session.send(Kind::Accept, &[]).await.map_err(proto)?;
    pump(session, offer, &mut sink, progress).await?;
    session.send(Kind::Done, &[]).await.map_err(proto)?;
    match sink {
        Sink::Memory(data, _) => Ok(data),
        _ => unreachable!(),
    }
}

/// Reads the content, checking its size and checksum.
async fn pump(
    session: &mut Session,
    offer: &Offer,
    sink: &mut Sink,
    progress: Progress<'_>,
) -> Result<(), String> {
    let mut hash = Sha256::new();
    let mut got = 0u64;
    loop {
        match session.recv().await.map_err(proto)? {
            (Kind::Data, data) => {
                hash.update(&data);
                sink.write(&data).await.map_err(proto)?;
                got += data.len() as u64;
                if offer.size.is_some_and(|s| got > s) {
                    return Err("the sender sent more than it offered".into());
                }
                progress(got, offer.size);
            }
            (Kind::End, sum) => {
                if sum.as_slice() != hash.clone().finalize().as_slice() {
                    return Err("the checksum doesn't match: the content was damaged".into());
                }
                if offer.size.is_some_and(|s| got != s) {
                    return Err("the transfer ended early".into());
                }
                return Ok(());
            }
            (k, _) => return Err(format!("unexpected {k:?} from the other side")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(name: &str) -> Offer {
        Offer {
            what: What::File,
            name: name.into(),
            size: None,
        }
    }

    #[test]
    fn safe_names() {
        assert_eq!(offer("report.pdf").safe_name().unwrap(), "report.pdf");
        assert_eq!(offer("../../etc/passwd").safe_name().unwrap(), "passwd");
        assert_eq!(offer("C:\\x\\a.txt").safe_name().unwrap(), "a.txt");
        assert_eq!(offer("a\x1b[2Jb").safe_name().unwrap(), "a\u{FFFD}[2Jb");
        assert_eq!(offer("x:y").safe_name().unwrap(), "x_y");
        assert!(offer("..").safe_name().is_none());
        assert!(offer("dir/").safe_name().is_none());
        assert!(offer("").safe_name().is_none());
    }

    #[test]
    fn cleaned_text() {
        assert_eq!(clean("hi\tthere"), "hi\tthere");
        assert_eq!(clean("a\x1b]0;x\x07b"), "a\u{FFFD}]0;x\u{FFFD}b");
        assert_eq!(clean("abc\u{202E}def"), "abc\u{FFFD}def");
    }
}
