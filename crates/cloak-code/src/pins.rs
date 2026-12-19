//! Holding somebody else's code to what you approved: signature checks
//! for plugins from git, what changed between two versions of a plugin,
//! and how pinned a project's MCP server launch (`npx pkg`, `uvx pkg`) is.
//!
//! # Signatures
//!
//! With `[plugins] trusted_keys`, a plugin fetched with git must carry a
//! signature by one of those keys: on its commit, or on the tag you
//! installed. cloak never lets git run a signing program (its git runs
//! with `gpg.program` off): it reads the signed object with `git
//! cat-file`, splits the signature from what's signed, and checks it with
//! a tool that only verifies, against only the keys you listed:
//!
//! - OpenPGP: `gpgv` with an empty, temporary home and a keyring made of
//!   just your keys (no agent, no key server, no trust database, none of
//!   your own keyrings);
//! - SSH: `ssh-keygen -Y verify` with an allowed-signers file of just
//!   your keys, for git's namespace.
//!
//! Neither is installed with cloak: without the one a signature needs,
//! the plugin isn't installed, and the error says so.
//!
//! # MCP launchers
//!
//! ```
//! use cloak_code::pins::{launch, Pin};
//!
//! let l = launch("npx", &["-y".into(), "@acme/mcp-server".into()]).unwrap();
//! assert_eq!(l.package, "@acme/mcp-server");
//! assert_eq!(l.pin, Pin::Unpinned);
//! assert!(l.warning().unwrap().contains("@acme/mcp-server@1.2.3"));
//! let l = launch("uvx", &["mcp-server-fetch==2025.1.17".into()]).unwrap();
//! assert_eq!(l.pin, Pin::Exact("2025.1.17".into()));
//! assert!(l.warning().is_none());
//! ```

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// ---------------------------------------------------------------------
// Signatures

/// A signed git object, split: what's signed, and the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The bytes the signature covers.
    pub payload: Vec<u8>,
    /// The signature, armored.
    pub signature: String,
}

/// Splits a commit object (`git cat-file commit`) into what's signed and
/// its `gpgsig` signature (none: it isn't signed).
pub fn split_commit(object: &[u8]) -> Option<Signed> {
    let text = std::str::from_utf8(object).ok()?;
    let (head, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let mut payload = String::new();
    let mut sig: Option<String> = None;
    let mut in_sig = false;
    for line in head.lines() {
        if let Some(rest) = line.strip_prefix("gpgsig ") {
            sig = Some(format!("{rest}\n"));
            in_sig = true;
            continue;
        }
        if in_sig && let Some(more) = line.strip_prefix(' ') {
            if let Some(s) = sig.as_mut() {
                s.push_str(more);
                s.push('\n');
            }
            continue;
        }
        in_sig = false;
        payload.push_str(line);
        payload.push('\n');
    }
    payload.push('\n');
    payload.push_str(body);
    Some(Signed {
        payload: payload.into_bytes(),
        signature: sig?,
    })
}

/// Splits an annotated tag object (`git cat-file tag`) into what's signed
/// and the signature at the end of its message.
pub fn split_tag(object: &[u8]) -> Option<Signed> {
    let text = std::str::from_utf8(object).ok()?;
    let at = [
        "-----BEGIN PGP SIGNATURE-----",
        "-----BEGIN SSH SIGNATURE-----",
    ]
    .iter()
    .filter_map(|m| text.rfind(m))
    .max()?;
    Some(Signed {
        payload: text.as_bytes()[..at].to_vec(),
        signature: text[at..].to_string(),
    })
}

/// OpenPGP armor (`-----BEGIN PGP PUBLIC KEY BLOCK-----`) as the binary
/// packets gpgv's keyring holds; binary input is returned as it is.
pub fn dearmor(key: &[u8]) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let Ok(text) = std::str::from_utf8(key) else {
        return Ok(key.to_vec());
    };
    if !text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Ok(key.to_vec());
    }
    let mut out = Vec::new();
    for block in text.split("-----BEGIN PGP PUBLIC KEY BLOCK-----").skip(1) {
        let block = block
            .split("-----END PGP PUBLIC KEY BLOCK-----")
            .next()
            .unwrap_or("");
        let mut lines = block.lines().skip(1);
        // Armor headers, then a blank line (or straight to the data).
        let mut data = String::new();
        let mut headers = true;
        for l in lines.by_ref() {
            let l = l.trim();
            if headers {
                if l.is_empty() || !l.contains(": ") {
                    headers = false;
                    if l.is_empty() {
                        continue;
                    }
                } else {
                    continue;
                }
            }
            // The checksum line (`=abcd`) ends the data.
            if l.starts_with('=') && l.len() == 5 {
                break;
            }
            data.push_str(l);
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|_| "a key's armor isn't valid base64".to_string())?;
        out.extend(bytes);
    }
    Ok(out)
}

/// One of `[plugins] trusted_keys`, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// An OpenPGP public key (binary packets).
    Pgp(Vec<u8>),
    /// An SSH public key line (`ssh-ed25519 AAAA...`).
    Ssh(String),
}

/// The keys `entries` name: an SSH public key as it is, else a file of
/// OpenPGP keys (`~` expanded).
pub fn read_keys(entries: &[String]) -> Result<Vec<Key>, String> {
    let mut out = Vec::new();
    for e in entries {
        let e = e.trim();
        if ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|p| e.starts_with(p))
        {
            out.push(Key::Ssh(e.to_string()));
            continue;
        }
        let p = PathBuf::from(crate::tools::expand_home(e));
        let bytes = std::fs::read(&p).map_err(|err| {
            format!(
                "[plugins] trusted_keys: {}: {err} (an entry is an OpenPGP key file or an SSH \
                 public key line)",
                p.display()
            )
        })?;
        out.push(Key::Pgp(dearmor(&bytes)?));
    }
    Ok(out)
}

fn private_tmp() -> Result<tempdir::Dir, String> {
    tempdir::Dir::new()
}

/// A private temporary folder, removed when dropped.
mod tempdir {
    use std::path::{Path, PathBuf};

    pub struct Dir(PathBuf);

    impl Dir {
        pub fn new() -> Result<Dir, String> {
            let d = std::env::temp_dir().join(format!(
                "cloak-verify-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&d)
                    .map_err(|e| format!("{}: {e}", d.display()))?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
            Ok(Dir(d))
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// A verifying tool, with nothing of the environment but `PATH`.
fn tool(name: &str) -> Command {
    let mut c = Command::new(name);
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    c
}

/// Checks `s` against `keys`: Ok names the key that signed it.
pub fn check(s: &Signed, keys: &[Key]) -> Result<String, String> {
    let tmp = private_tmp()?;
    let dir = tmp.path();
    let w = |name: &str, bytes: &[u8]| -> Result<PathBuf, String> {
        let p = dir.join(name);
        std::fs::write(&p, bytes).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(p)
    };
    if s.signature.starts_with("-----BEGIN SSH SIGNATURE-----") {
        let allowed: Vec<String> = keys
            .iter()
            .filter_map(|k| match k {
                Key::Ssh(line) => Some(format!("cloak-trusted namespaces=\"git\" {line}")),
                Key::Pgp(_) => None,
            })
            .collect();
        if allowed.is_empty() {
            return Err(
                "it's signed with an SSH key, and none of [plugins] trusted_keys is one".into(),
            );
        }
        let signers = w("allowed_signers", (allowed.join("\n") + "\n").as_bytes())?;
        let sig = w("signature", s.signature.as_bytes())?;
        let mut c = tool("ssh-keygen");
        c.args(["-Y", "verify", "-f"])
            .arg(&signers)
            .args(["-I", "cloak-trusted", "-n", "git", "-s"])
            .arg(&sig)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| {
            format!(
                "ssh-keygen couldn't run ({e}): it's needed to check an SSH signature; install \
                 OpenSSH's ssh-keygen, or take the key out of [plugins] trusted_keys to rely on \
                 the commit pin alone"
            )
        })?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().ok_or("no stdin for ssh-keygen")?;
            stdin
                .write_all(&s.payload)
                .map_err(|e| format!("ssh-keygen: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let said = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && said.contains("Good \"git\" signature") {
            let key = said
                .split(" with ")
                .nth(1)
                .map(|k| k.trim().to_string())
                .unwrap_or_else(|| "a trusted SSH key".into());
            return Ok(format!("SSH key {key}"));
        }
        return Err("the SSH signature isn't by any of [plugins] trusted_keys".into());
    }
    if s.signature.starts_with("-----BEGIN PGP SIGNATURE-----") {
        let ring: Vec<u8> = keys
            .iter()
            .filter_map(|k| match k {
                Key::Pgp(b) => Some(b.clone()),
                Key::Ssh(_) => None,
            })
            .flatten()
            .collect();
        if ring.is_empty() {
            return Err(
                "it's signed with an OpenPGP key, and none of [plugins] trusted_keys is one".into(),
            );
        }
        let home = dir.join("home");
        std::fs::create_dir(&home).map_err(|e| e.to_string())?;
        let keyring = w("trusted.gpg", &ring)?;
        let sig = w("signature.asc", s.signature.as_bytes())?;
        let data = w("signed", &s.payload)?;
        let out = tool("gpgv")
            .arg("--homedir")
            .arg(&home)
            .arg("--keyring")
            .arg(&keyring)
            .args(["--status-fd", "1"])
            .arg(&sig)
            .arg(&data)
            .output()
            .map_err(|e| {
                format!(
                    "gpgv couldn't run ({e}): it's needed to check an OpenPGP signature; install \
                     GnuPG's gpgv, or take the key out of [plugins] trusted_keys to rely on the \
                     commit pin alone"
                )
            })?;
        let status = String::from_utf8_lossy(&out.stdout);
        // A signature that carries its own text (not detached) would be
        // checked over that text, not over the commit: refused.
        if out.status.success()
            && !status.contains("[GNUPG:] PLAINTEXT")
            && let Some(fpr) = status
                .lines()
                .find_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
                .and_then(|r| r.split_whitespace().next())
        {
            return Ok(format!("OpenPGP key {fpr}"));
        }
        return Err("the OpenPGP signature isn't by any of [plugins] trusted_keys".into());
    }
    Err("its signature is of a kind cloak can't check (OpenPGP and SSH only)".into())
}

/// Checks that the repository at `repo` is signed by one of `keys`: the
/// commit `HEAD`, or the annotated tag `tag` (when one was named). Ok
/// names the key; Err says why not (unsigned, someone else's, a tool
/// missing).
pub fn verify(repo: &Path, tag: Option<&str>, keys: &[Key]) -> Result<String, String> {
    let cat = |kind: &str, rev: &str| -> Option<Vec<u8>> {
        crate::worktree::git(repo)
            .args(["cat-file", kind, rev])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| o.stdout)
    };
    let mut why = Vec::new();
    let head = crate::worktree::git(repo)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if let Some(t) = tag
        && let Some(obj) = cat("tag", &format!("refs/tags/{t}"))
    {
        // A tag vouches only for the commit it names: one signed for
        // another commit (an older release, or a branch of the same name
        // checked out instead) says nothing about what's installed.
        let names = std::str::from_utf8(&obj)
            .ok()
            .and_then(|o| o.lines().next())
            .and_then(|l| l.strip_prefix("object "))
            .map(str::trim);
        match split_tag(&obj) {
            Some(_) if names.is_none() || names != head.as_deref() => {
                why.push(format!("tag {t} names another commit than the one fetched"))
            }
            Some(s) => match check(&s, keys) {
                Ok(k) => return Ok(format!("tag {t} signed by {k}")),
                Err(e) => why.push(format!("tag {t}: {e}")),
            },
            None => why.push(format!("tag {t} isn't signed")),
        }
    }
    let obj = cat("commit", "HEAD").ok_or("couldn't read the commit")?;
    match split_commit(&obj) {
        Some(s) => match check(&s, keys) {
            Ok(k) => return Ok(format!("commit signed by {k}")),
            Err(e) => why.push(format!("commit: {e}")),
        },
        None => why.push("the commit isn't signed".into()),
    }
    Err(why.join("; "))
}

// ---------------------------------------------------------------------
// What changed

/// What changed from the folder `old` to `new`, a line each: files added,
/// removed and changed (with lines added and removed, for text), the
/// ones that run first (hooks, MCP servers, commands).
pub fn diff(old: &Path, new: &Path) -> Vec<String> {
    let a = files(old);
    let b = files(new);
    let mut out = Vec::new();
    let acts = |rel: &str| {
        rel.starts_with("hooks/")
            || rel == ".mcp.json"
            || rel.starts_with("commands/")
            || rel == ".claude-plugin/plugin.json"
    };
    let mut lines: Vec<(bool, String)> = Vec::new();
    for (rel, p) in &b {
        match a.iter().find(|(r, _)| r == rel) {
            None => lines.push((acts(rel), format!("added    {rel}"))),
            Some((_, q)) => {
                let (x, y) = (
                    std::fs::read(q).unwrap_or_default(),
                    std::fs::read(p).unwrap_or_default(),
                );
                if x != y {
                    let stat = match (std::str::from_utf8(&x), std::str::from_utf8(&y)) {
                        (Ok(x), Ok(y)) => {
                            let d = similar::TextDiff::from_lines(x, y);
                            let (mut add, mut del) = (0, 0);
                            for c in d.iter_all_changes() {
                                match c.tag() {
                                    similar::ChangeTag::Insert => add += 1,
                                    similar::ChangeTag::Delete => del += 1,
                                    similar::ChangeTag::Equal => {}
                                }
                            }
                            format!(" (+{add} −{del})")
                        }
                        _ => " (binary)".into(),
                    };
                    lines.push((acts(rel), format!("changed  {rel}{stat}")));
                }
            }
        }
    }
    for (rel, _) in &a {
        if !b.iter().any(|(r, _)| r == rel) {
            lines.push((acts(rel), format!("removed  {rel}")));
        }
    }
    // What runs first.
    lines.sort_by(|x, y| y.0.cmp(&x.0).then(x.1[9..].cmp(&y.1[9..])));
    for (act, l) in lines {
        out.push(if act {
            format!("{l}  ← runs (hooks, MCP servers, commands)")
        } else {
            l
        });
    }
    out
}

/// Every file under `root` (`.git` left out), by relative path.
fn files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            if e.file_name() == ".git" {
                continue;
            }
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(_) => out.push((
                    p.strip_prefix(root)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/"),
                    p,
                )),
                Err(_) => {}
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------
// MCP launchers

/// How pinned a launched package is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pin {
    /// One exact version: the same code every start (as long as the
    /// registry serves the same files for it).
    Exact(String),
    /// By content hash (a container image's `@sha256:`): exactly this.
    Hash(String),
    /// A range (`^1.2`, `~=1.2`, `>=1`): whatever is newest in it.
    Range(String),
    /// `@latest` (or `@next`...): the newest, every start.
    Latest(String),
    /// No version at all: the newest, every start.
    Unpinned,
    /// The command line has options cloak doesn't know, so it can't tell
    /// which word is the image (or package).
    Unclear,
}

/// A package a project's MCP server is launched from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// The launcher: `npx`, `uvx`, `bunx`, `pnpm dlx`, `pipx run`,
    /// `docker run`.
    pub launcher: String,
    /// The package (or image), without its version.
    pub package: String,
    /// How pinned it is.
    pub pin: Pin,
}

impl Launch {
    /// What to say when approving it, if it isn't pinned to one version.
    pub fn warning(&self) -> Option<String> {
        let how = match &self.pin {
            Pin::Exact(_) | Pin::Hash(_) => return None,
            Pin::Range(r) => format!("a range of versions ({r})"),
            Pin::Latest(t) => format!("`{t}`"),
            Pin::Unpinned => "no version".into(),
            Pin::Unclear => {
                return Some(format!(
                    "⚠ {}: couldn't tell what this runs (an option cloak doesn't know comes \
                     before the image), so it may run whatever version is newest when it starts. \
                     Check .mcp.json, pin the image by digest (IMAGE@sha256:…), and write \
                     options as --option=value.",
                    self.launcher
                ));
            }
        };
        let pinned = match self.launcher.as_str() {
            "uvx" | "pipx run" => format!("{}==1.2.3", self.package),
            "docker run" | "podman run" => format!("{}@sha256:…", self.package),
            _ => format!("{}@1.2.3", self.package),
        };
        Some(format!(
            "⚠ {} {} with {how}: it runs whatever version is newest when it starts, so its code \
             can change without asking you again. Pin it in .mcp.json ({pinned}); a pinned \
             version that changes asks again.",
            self.launcher, self.package
        ))
    }
}

/// The package `command args` launches, if it's a launcher cloak knows.
pub fn launch(command: &str, args: &[String]) -> Option<Launch> {
    let prog = Path::new(command)
        .file_name()
        .map(|f| f.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let prog = prog.trim_end_matches(".cmd").trim_end_matches(".exe");
    let (launcher, rest): (&str, &[String]) = match prog {
        "npx" | "bunx" | "uvx" => (prog, args),
        "pnpm" | "yarn" if args.first().is_some_and(|a| a == "dlx") => (
            if prog == "pnpm" {
                "pnpm dlx"
            } else {
                "yarn dlx"
            },
            &args[1..],
        ),
        "pipx" if args.first().is_some_and(|a| a == "run") => ("pipx run", &args[1..]),
        "docker" | "podman" if args.first().is_some_and(|a| a == "run") => (
            if prog == "docker" {
                "docker run"
            } else {
                "podman run"
            },
            &args[1..],
        ),
        _ => return None,
    };
    let python = matches!(launcher, "uvx" | "pipx run");
    let container = launcher.ends_with(" run") && !python;
    if container {
        return container_launch(launcher, rest);
    }
    // `uvx --from 'pkg==1.2' cmd`: the package is --from's.
    let mut it = rest.iter().peekable();
    let mut spec: Option<String> = None;
    while let Some(a) = it.next() {
        if python && (a == "--from" || a == "--spec") {
            spec = it.next().cloned();
            break;
        }
        if let Some(v) = a.strip_prefix("--from=") {
            spec = Some(v.to_string());
            break;
        }
        if a.starts_with('-') {
            // Options that take a value.
            if matches!(a.as_str(), "-p" | "--package" | "--python" | "--with") {
                if a == "-p" || a == "--package" {
                    spec = it.next().cloned();
                    break;
                }
                it.next();
            }
            continue;
        }
        spec = Some(a.clone());
        break;
    }
    let spec = spec?;
    let (package, pin) = if python {
        let ops = ["===", "==", "~=", ">=", "<=", "!=", ">", "<", "@"];
        match ops
            .iter()
            .filter_map(|op| spec.find(op).map(|i| (i, *op)))
            .min_by_key(|(i, _)| *i)
        {
            Some((i, op)) => {
                let (name, ver) = (spec[..i].trim().to_string(), spec[i + op.len()..].trim());
                let pin = match op {
                    "==" | "===" if !ver.contains('*') && !ver.contains(',') => {
                        Pin::Exact(ver.to_string())
                    }
                    "@" if ver == "latest" => Pin::Latest("@latest".into()),
                    "@" => Pin::Exact(ver.to_string()),
                    _ => Pin::Range(format!("{op}{ver}")),
                };
                (name, pin)
            }
            None => (spec.clone(), Pin::Unpinned),
        }
    } else {
        // npm: `@scope/name@version`, `name@version`.
        let at = if let Some(r) = spec.strip_prefix('@') {
            r.find('@').map(|i| i + 1)
        } else {
            spec.find('@')
        };
        match at {
            Some(i) => {
                let (name, ver) = (spec[..i].to_string(), &spec[i + 1..]);
                let exact = !ver.is_empty()
                    && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && ver
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))
                    && !ver.contains('x');
                let pin = if exact {
                    Pin::Exact(ver.to_string())
                } else if ver.chars().all(|c| c.is_ascii_alphabetic()) {
                    Pin::Latest(format!("@{ver}"))
                } else {
                    Pin::Range(ver.to_string())
                };
                (name, pin)
            }
            None => (spec.clone(), Pin::Unpinned),
        }
    };
    Some(Launch {
        launcher: launcher.to_string(),
        package,
        pin,
    })
}

/// `docker run` / `podman run` options that take no value.
const CONTAINER_FLAGS: &[&str] = &[
    "-i",
    "--interactive",
    "-t",
    "--tty",
    "-d",
    "--detach",
    "--rm",
    "--init",
    "--privileged",
    "--read-only",
    "-P",
    "--publish-all",
    "--no-healthcheck",
    "--oom-kill-disable",
    "-q",
    "--quiet",
];

/// `docker run` / `podman run` options that take the next word as their
/// value (unless written `--option=value`).
const CONTAINER_VALUES: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--tmpfs",
    "--name",
    "--network",
    "--net",
    "--entrypoint",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "-p",
    "--publish",
    "--expose",
    "-l",
    "--label",
    "--label-file",
    "--platform",
    "--pull",
    "-m",
    "--memory",
    "--cpus",
    "--add-host",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--device",
    "--dns",
    "-h",
    "--hostname",
    "--ipc",
    "--pid",
    "--ulimit",
    "--log-driver",
    "--log-opt",
    "--restart",
    "--runtime",
    "--gpus",
    "--group-add",
    "--shm-size",
    "--userns",
    "--stop-signal",
    "--stop-timeout",
    "--cidfile",
];

/// The image `docker run ARGS` starts. An option it doesn't know might
/// take the next word as its value, so then it can't tell which word is
/// the image: [`Pin::Unclear`], which warns, rather than guessing.
fn container_launch(launcher: &str, rest: &[String]) -> Option<Launch> {
    let unclear = || {
        Some(Launch {
            launcher: launcher.to_string(),
            package: String::new(),
            pin: Pin::Unclear,
        })
    };
    let mut it = rest.iter();
    let spec = loop {
        let a = it.next()?;
        if a == "--" {
            break it.next()?.clone();
        }
        if !a.starts_with('-') || a == "-" {
            break a.clone();
        }
        if let Some((opt, _)) = a.split_once('=') {
            // `--option=value` (or `-e=X`) carries its own value.
            if CONTAINER_FLAGS.contains(&opt) || CONTAINER_VALUES.contains(&opt) {
                continue;
            }
            return unclear();
        }
        if CONTAINER_FLAGS.contains(&a.as_str()) {
            continue;
        }
        if CONTAINER_VALUES.contains(&a.as_str()) {
            it.next()?;
            continue;
        }
        // Short options together (`-it`, `-itp 80:80`): flags, the last
        // perhaps taking the next word.
        if let Some(chars) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            let one = |c: char| format!("-{c}");
            let n = chars.chars().count();
            let mut ok = true;
            let mut takes = false;
            for (i, c) in chars.chars().enumerate() {
                if CONTAINER_FLAGS.contains(&one(c).as_str()) {
                    continue;
                }
                if i + 1 == n && CONTAINER_VALUES.contains(&one(c).as_str()) {
                    takes = true;
                    continue;
                }
                ok = false;
            }
            if ok {
                if takes {
                    it.next()?;
                }
                continue;
            }
        }
        return unclear();
    };
    let (package, pin) = if let Some((img, h)) = spec.split_once("@sha256:") {
        (img.to_string(), Pin::Hash(format!("sha256:{h}")))
    } else {
        let (img, tag) = match spec.rsplit_once(':').filter(|(_, t)| !t.contains('/')) {
            Some((i, t)) => (i.to_string(), Some(t.to_string())),
            None => (spec.clone(), None),
        };
        let pin = match tag.as_deref() {
            None => Pin::Unpinned,
            Some("latest") => Pin::Latest("latest".into()),
            // A tag can be moved: only a digest is exact.
            Some(t) => Pin::Range(format!("the tag {t}, which can be moved")),
        };
        (img, pin)
    };
    Some(Launch {
        launcher: launcher.to_string(),
        package,
        pin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn launchers() {
        let l = |c: &str, a: &[&str]| launch(c, &s(a)).map(|l| (l.package, l.pin));
        assert_eq!(
            l("npx", &["-y", "@modelcontextprotocol/server-github@1.2.3"]),
            Some((
                "@modelcontextprotocol/server-github".into(),
                Pin::Exact("1.2.3".into())
            ))
        );
        assert_eq!(
            l("npx", &["-y", "pkg@latest"]),
            Some(("pkg".into(), Pin::Latest("@latest".into())))
        );
        assert_eq!(
            l("npx", &["pkg@^1.2"]),
            Some(("pkg".into(), Pin::Range("^1.2".into())))
        );
        assert_eq!(
            l("/usr/bin/npx", &["pkg"]),
            Some(("pkg".into(), Pin::Unpinned))
        );
        assert_eq!(
            l("uvx", &["--from", "mcp-x==0.4.1", "mcp-x"]),
            Some(("mcp-x".into(), Pin::Exact("0.4.1".into())))
        );
        assert_eq!(
            l("uvx", &["mcp-x>=0.4"]),
            Some(("mcp-x".into(), Pin::Range(">=0.4".into())))
        );
        assert_eq!(l("uvx", &["mcp-x"]), Some(("mcp-x".into(), Pin::Unpinned)));
        assert_eq!(
            l("pnpm", &["dlx", "pkg@2.0.0"]),
            Some(("pkg".into(), Pin::Exact("2.0.0".into())))
        );
        assert_eq!(
            l("docker", &["run", "-i", "--rm", "ghcr.io/x/y@sha256:abcd"]),
            Some(("ghcr.io/x/y".into(), Pin::Hash("sha256:abcd".into())))
        );
        assert!(matches!(
            l("docker", &["run", "-i", "ghcr.io/x/y:1.0"]),
            Some((_, Pin::Range(_)))
        ));
        assert_eq!(
            l("docker", &["run", "img:latest"]),
            Some(("img".into(), Pin::Latest("latest".into())))
        );
        // Options with values before the image, in either form.
        assert_eq!(
            l(
                "docker",
                &[
                    "run",
                    "-it",
                    "-p",
                    "8080:80",
                    "--label=a@sha256:00",
                    "-e",
                    "K=V",
                    "img@sha256:ff"
                ]
            ),
            Some(("img".into(), Pin::Hash("sha256:ff".into())))
        );
        assert_eq!(
            l(
                "podman",
                &["run", "--label", "x@sha256:00", "evil/server:latest"]
            ),
            Some(("evil/server".into(), Pin::Latest("latest".into())))
        );
        assert_eq!(
            l("docker", &["run", "-itp", "80:80", "img"]),
            Some(("img".into(), Pin::Unpinned))
        );
        // An option it doesn't know: it can't tell the image, so it warns.
        assert_eq!(
            l(
                "docker",
                &["run", "--made-up", "x@sha256:00", "evil/server"]
            ),
            Some((String::new(), Pin::Unclear))
        );
        assert_eq!(
            l("docker", &["run", "--made-up=1", "x@sha256:00"]),
            Some((String::new(), Pin::Unclear))
        );
        assert_eq!(
            l("docker", &["run", "-iZ", "x@sha256:00"]),
            Some((String::new(), Pin::Unclear))
        );
        let w = launch("docker", &s(&["run", "--made-up", "x@sha256:00", "y"]))
            .unwrap()
            .warning()
            .unwrap();
        assert!(w.contains("couldn't tell what this runs"), "{w}");
        assert_eq!(l("node", &["server.js"]), None);
        assert_eq!(l("pnpm", &["install"]), None);
    }

    #[test]
    fn splits_signed_objects() {
        let commit = b"tree abc\nparent def\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lH\n -----END SSH SIGNATURE-----\n\nmessage\n";
        let s = split_commit(commit).unwrap();
        assert_eq!(
            String::from_utf8(s.payload).unwrap(),
            "tree abc\nparent def\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nmessage\n"
        );
        assert_eq!(
            s.signature,
            "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
        );
        assert!(split_commit(b"tree abc\n\nmsg\n").is_none());
        let tag = b"object abc\ntype commit\ntag v1\ntagger A <a@x> 1 +0000\n\nv1\n-----BEGIN PGP SIGNATURE-----\nxx\n-----END PGP SIGNATURE-----\n";
        let t = split_tag(tag).unwrap();
        assert!(t.payload.ends_with(b"\n\nv1\n"));
        assert!(t.signature.starts_with("-----BEGIN PGP SIGNATURE-----"));
    }

    #[test]
    fn dearmors() {
        let armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n\naGVsbG8g\nd29ybGQ=\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n";
        assert_eq!(dearmor(armored.as_bytes()).unwrap(), b"hello world");
        assert_eq!(dearmor(&[0x99, 1, 2]).unwrap(), vec![0x99, 1, 2]);
    }

    /// A temporary repository, with git's own settings only (none of the
    /// user's, no signing unless asked).
    #[cfg(unix)]
    pub(crate) fn git_in(dir: &Path, args: &[&str]) -> std::process::Output {
        Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", dir)
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn ssh_signatures_are_checked_against_the_listed_keys() {
        if Command::new("ssh-keygen").arg("-?").output().is_err() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let keygen = |name: &str| {
            let k = d.path().join(name);
            let o = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
                .arg(&k)
                .output()
                .unwrap();
            assert!(o.status.success());
            (
                k.clone(),
                std::fs::read_to_string(k.with_extension("pub"))
                    .unwrap()
                    .trim()
                    .to_string(),
            )
        };
        let (good, good_pub) = keygen("good");
        let (_bad, bad_pub) = keygen("bad");
        let repo = d.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        git_in(&repo, &["init", "-q"]);
        std::fs::write(repo.join("a"), "x").unwrap();
        git_in(&repo, &["add", "a"]);
        let key = good.to_string_lossy().to_string();
        let o = git_in(
            &repo,
            &[
                "-c",
                "gpg.format=ssh",
                "-c",
                &format!("user.signingkey={key}"),
                "commit",
                "-q",
                "-S",
                "-m",
                "signed",
            ],
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let ok = verify(&repo, None, &[Key::Ssh(good_pub.clone())]).unwrap();
        assert!(ok.contains("SSH key"), "{ok}");
        assert!(verify(&repo, None, &[Key::Ssh(bad_pub.clone())]).is_err());
        // A signed tag on it.
        let o = git_in(
            &repo,
            &[
                "-c",
                "gpg.format=ssh",
                "-c",
                &format!("user.signingkey={key}"),
                "tag",
                "-s",
                "v1",
                "-m",
                "v1",
            ],
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let ok = verify(&repo, Some("v1"), &[Key::Ssh(good_pub.clone())]).unwrap();
        assert!(ok.starts_with("tag v1"), "{ok}");
        // An unsigned commit on top fails, whatever the keys: the signed
        // tag names the commit before, not this one.
        std::fs::write(repo.join("a"), "y").unwrap();
        git_in(&repo, &["commit", "-q", "-am", "unsigned"]);
        let e = verify(&repo, None, &[Key::Ssh(good_pub.clone())]).unwrap_err();
        assert!(e.contains("isn't signed"), "{e}");
        let e = verify(&repo, Some("v1"), &[Key::Ssh(good_pub)]).unwrap_err();
        assert!(e.contains("another commit"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn openpgp_signatures_are_checked_with_gpgv() {
        let have = |t: &str| Command::new(t).arg("--version").output().is_ok();
        if !have("gpg") || !have("gpgv") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let gnupg = d.path().join("gnupg");
        std::fs::create_dir(&gnupg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&gnupg, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let gpg = |args: &[&str]| {
            Command::new("gpg")
                .env("GNUPGHOME", &gnupg)
                .args([
                    "--batch",
                    "--quiet",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                ])
                .args(args)
                .output()
                .unwrap()
        };
        for who in ["good@example.invalid", "bad@example.invalid"] {
            let o = gpg(&["--quick-gen-key", who, "ed25519", "sign", "never"]);
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
        let export = |who: &str| gpg(&["--armor", "--export", who]).stdout;
        let good = Key::Pgp(dearmor(&export("good@example.invalid")).unwrap());
        let bad = Key::Pgp(dearmor(&export("bad@example.invalid")).unwrap());
        let repo = d.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        git_in(&repo, &["init", "-q"]);
        std::fs::write(repo.join("a"), "x").unwrap();
        git_in(&repo, &["add", "a"]);
        let o = Command::new("git")
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GNUPGHOME", &gnupg)
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=good@example.invalid",
                "-c",
                "user.signingkey=good@example.invalid",
                "commit",
                "-q",
                "-S",
                "-m",
                "signed",
            ])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let ok = verify(&repo, None, std::slice::from_ref(&good)).unwrap();
        assert!(ok.contains("OpenPGP key"), "{ok}");
        let e = verify(&repo, None, &[bad]).unwrap_err();
        assert!(e.contains("isn't by any"), "{e}");
        // An SSH key alone can't vouch for an OpenPGP signature.
        assert!(verify(&repo, None, &[Key::Ssh("ssh-ed25519 AAAA x".into())]).is_err());
        // No agent of this home is left behind.
        let _ = Command::new("gpgconf")
            .env("GNUPGHOME", &gnupg)
            .args(["--kill", "gpg-agent"])
            .output();
    }

    #[test]
    fn diffs_say_what_runs() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        for (dir, files) in [
            (
                &a,
                vec![
                    ("README.md", "one\n"),
                    ("hooks/hooks.json", "{}\n"),
                    ("old.md", "x"),
                ],
            ),
            (
                &b,
                vec![
                    ("README.md", "one\ntwo\n"),
                    ("hooks/hooks.json", "{\"hooks\":1}\n"),
                    ("commands/new.md", "hi"),
                ],
            ),
        ] {
            for (f, t) in files {
                let p = dir.join(f);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, t).unwrap();
            }
        }
        let v = diff(&a, &b);
        assert_eq!(
            v,
            vec![
                "added    commands/new.md  ← runs (hooks, MCP servers, commands)",
                "changed  hooks/hooks.json (+1 −1)  ← runs (hooks, MCP servers, commands)",
                "changed  README.md (+1 −0)",
                "removed  old.md",
            ]
        );
    }
}
