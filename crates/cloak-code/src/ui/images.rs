//! Images in the prompt: a pasted (or dropped) image file's path, or
//! ctrl+v for the one the clipboard names, becomes a chip
//! (`[Image 1: shot.png 120.0 KB, metadata removed]`); the image goes
//! after the message's text, re-encoded without its metadata.

use crate::permissions::Decision;

use super::input::{self, In};
use super::mentions;
use super::state::Ui;

/// A paste: the image files it names become chips (true); anything else
/// isn't for here (false), and is pasted as text.
pub fn paste(ui: &mut Ui, text: &str) -> bool {
    let paths = crate::images::paths_in(text, &ui.host.ctx.cwd);
    if paths.is_empty() {
        return false;
    }
    let mut notes = Vec::new();
    for p in paths {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // You pasted it, so it's yours to send; a deny rule still wins.
        if let (Decision::Deny(why), _) = mentions::decide(&ui.host, &p) {
            notes.push(format!("{name}: not attached: {why}"));
            continue;
        }
        match crate::images::load(&p) {
            Ok(img) => {
                if crate::tools::fs::from_outside(&p) {
                    ui.host.ctx.agents.session().taint(&format!("image {name}"));
                }
                if !ui.editor.attach_image(img) {
                    notes.push(format!(
                        "{name}: not attached: {} images is the most for one message",
                        crate::images::MAX_PER_MESSAGE
                    ));
                }
            }
            Err(e) => notes.push(e),
        }
    }
    ui.editor.hint = Some(if notes.is_empty() {
        "Image attached: its metadata (EXIF, GPS, camera) is removed before sending".into()
    } else {
        notes.join(" · ")
    });
    true
}

/// Ctrl+V: asks the terminal for its clipboard (OSC 52). Its answer
/// comes back as a paste: an image file's path becomes a chip, other
/// text is pasted.
pub fn ask_clipboard(ui: &mut Ui) {
    if ui.plain() {
        ui.editor.hint = Some(NO_CLIPBOARD.into());
        return;
    }
    ui.editor.hint = Some("Asking the terminal for its clipboard…".into());
    input::ask_clipboard(&mut ui.screen);
}

/// What to say when the terminal doesn't share its clipboard.
pub const NO_CLIPBOARD: &str = "The terminal didn't share its clipboard (OSC 52): paste or drop \
     the image file instead (its path attaches it), or mention it as @path";

/// An input that's about the clipboard: handled (true), or not.
pub fn on_input(ui: &mut Ui, inp: &In) -> bool {
    if let In::NoClipboard = inp {
        ui.editor.hint = Some(NO_CLIPBOARD.into());
        return true;
    }
    false
}
