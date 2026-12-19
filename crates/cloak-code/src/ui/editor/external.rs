//! Ctrl+G: the prompt edited in your own editor (`$VISUAL`, else
//! `$EDITOR`). The text goes to a file only you can read, in a folder
//! only you can open (under `$XDG_RUNTIME_DIR` where there is one, which
//! is usually memory, not disk), and the folder is removed as soon as
//! the editor exits.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

/// What to say when neither `$VISUAL` nor `$EDITOR` is set.
pub const NO_EDITOR: &str = "Set $VISUAL or $EDITOR to edit the prompt in your editor (for example \
     `export EDITOR=nano` in your shell's profile), then ctrl+g again";

/// The editor to run: `$VISUAL`, else `$EDITOR` (none: neither is set).
pub fn command() -> Option<String> {
    ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|e| !e.trim().is_empty())
}

/// A private folder for the prompt's file.
fn private_folder() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| cfg!(unix) && p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    // Where it really is (on macOS the temporary folder is behind a
    // link): the prompt is written without following links.
    let base = base.canonicalize().unwrap_or(base);
    let dir = base.join(format!("cloak-code-prompt-{:016x}", rand::random::<u64>()));
    crate::external::private_dir(&dir)?;
    Ok(dir)
}

/// Removes the folder when dropped, however the edit ends.
struct Gone(PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Edits `text` with `editor` (a command line: the program and its
/// arguments, split on spaces; the file's path goes last). `run` runs
/// the command, outside raw mode. The edited text comes back without
/// the newline editors add at the end.
pub fn edit(
    editor: &str,
    text: &str,
    run: impl FnOnce(&mut Command) -> std::io::Result<ExitStatus>,
) -> Result<String, String> {
    let mut words = editor.split_whitespace();
    let program = words.next().ok_or(NO_EDITOR)?.to_string();
    let dir = Gone(private_folder()?);
    let file = dir.0.join("prompt.md");
    write(&file, text)?;
    let mut cmd = Command::new(&program);
    cmd.args(words).arg(&file);
    let status = run(&mut cmd).map_err(|e| format!("{program}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "{program} exited with {status}: the prompt is as it was"
        ));
    }
    let back = std::fs::read_to_string(&file).map_err(|e| format!("reading it back: {e}"))?;
    let back = back.strip_suffix('\n').unwrap_or(&back);
    Ok(back.strip_suffix('\r').unwrap_or(back).to_string())
}

/// Opens the file `path` itself in `editor` (`/memory`: an instruction
/// file is edited in place), made (with its folders) if it isn't there.
pub fn open(
    editor: &str,
    path: &Path,
    run: impl FnOnce(&mut Command) -> std::io::Result<ExitStatus>,
) -> Result<(), String> {
    let mut words = editor.split_whitespace();
    let program = words.next().ok_or(NO_EDITOR)?.to_string();
    if !path.exists() {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(path, "").map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let mut cmd = Command::new(&program);
    cmd.args(words).arg(path);
    let status = run(&mut cmd).map_err(|e| format!("{program}: {e}"))?;
    if !status.success() {
        return Err(format!("{program} exited with {status}"));
    }
    Ok(())
}

/// Edits a file kept encrypted in cloak's vault (`/keybindings`): its
/// text goes to a private folder as the prompt's does (removed when the
/// editor exits), and what's saved is encrypted back. Made if it isn't
/// there.
pub fn open_sealed(
    editor: &str,
    path: &Path,
    run: impl FnOnce(&mut Command) -> std::io::Result<ExitStatus>,
) -> Result<(), String> {
    let text = crate::config::read_user_file(path)?.unwrap_or_default();
    let mut new = edit(editor, &text, run)?;
    if !new.is_empty() {
        new.push('\n');
    }
    if new.trim_end() != text.trim_end() || !path.exists() {
        crate::config::write_user_file(path, &new)?;
    }
    Ok(())
}

fn write(file: &Path, text: &str) -> Result<(), String> {
    cloak_reqwest::vault::write_private(file, text.as_bytes())
        .map_err(|e| format!("{}: {e}", file.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn round_trip_through_an_editor() {
        let d = tempfile::tempdir().unwrap();
        // An "editor" that checks the file is private, notes where it was,
        // and appends a line.
        let script = d.path().join("ed.sh");
        let seen = d.path().join("seen");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n(stat -c %a \"$1\" 2>/dev/null || stat -f %Lp \"$1\") > {seen}\necho \"$1\" >> {seen}\nprintf 'and more\\n' >> \"$1\"\n",
                seen = seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = edit(&script.to_string_lossy(), "first line\n", |c| c.status()).unwrap();
        assert_eq!(out, "first line\nand more");
        let seen = std::fs::read_to_string(&seen).unwrap();
        let mut l = seen.lines();
        assert_eq!(l.next(), Some("600"));
        // The folder is gone afterwards.
        let path = PathBuf::from(l.next().unwrap());
        assert!(!path.parent().unwrap().exists());
    }

    #[test]
    fn a_failed_editor_keeps_the_prompt() {
        let e = edit("false", "keep me", |c| c.status()).unwrap_err();
        assert!(e.contains("false exited"), "{e}");
        let e = edit("/no/such/editor", "keep me", |c| c.status()).unwrap_err();
        assert!(e.contains("/no/such/editor"), "{e}");
    }
}
