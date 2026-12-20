//! `/exit`.

use super::{Command, Flow};

/// `/exit`.
pub const EXIT: Command = Command {
    name: "exit",
    aliases: &["quit"],
    help: "leave (also ctrl+c twice, or ctrl+d)",
    args: None,
    run: |_, _| Box::pin(async { Flow::Exit }),
};
