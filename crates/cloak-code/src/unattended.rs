//! Unattended runs: nothing waits for you. `--unattended`, `unattended =
//! true` in your own code.toml, or `/unattended on` turn it on for the
//! process, and then:
//!
//! - a permission question is answered "yes, this once", whatever asked
//!   it: a tool call (risky commands, protected paths and `ask` rules
//!   included), a connection the egress profile refuses, the
//!   exfiltration guard, an MCP server, a subagent;
//! - a plan presented with `exit_plan` is approved, switching to auto
//!   mode;
//! - the model's own questions (`ask_user`) are left to its judgment;
//! - the session starts in auto mode (plan and "nothing leaves" are
//!   kept), and untrusted content is only recorded, as with
//!   `--trust-untrusted`.
//!
//! One question is answered no instead: your own desktop for computer
//! use (`--computer desktop`), unless `[computer] real_desktop =
//! "allow"` agreed to it beforehand, since nobody is there to see what
//! the model does with it.
//!
//! What still holds: your `deny` rules, plan mode's read-only limit until
//! a plan is approved, "nothing leaves this machine", the sandbox, the
//! egress profile's tunnel (connections still go through cloak, never in
//! the clear), and secret scrubbing. Nothing is remembered: each yes is
//! for that one call, so turning it off asks again as before.
//!
//! A project's `.cloak/code.toml` can't turn it on.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::permissions::Mode;
use crate::tools::interact::{APPROVALS, Purpose, Reply};

static ON: AtomicBool = AtomicBool::new(false);

/// Whether this process runs unattended.
pub fn on() -> bool {
    ON.load(Ordering::Relaxed) || test_on()
}

#[cfg(test)]
thread_local! {
    /// A test's own switch: tests run side by side in one process.
    static TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn test_on() -> bool {
    TEST.with(|t| t.get())
}

#[cfg(not(test))]
fn test_on() -> bool {
    false
}

/// For tests: unattended on this thread only (a current-thread runtime).
#[cfg(test)]
pub fn set_for_test(on: bool) {
    TEST.with(|t| t.set(on));
}

/// Turns it on or off for the process.
pub fn set(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

/// The mode a session starts in when unattended: auto, unless it's
/// plan or "nothing leaves", which are kept.
pub fn start_mode(mode: Option<Mode>) -> Mode {
    match mode {
        Some(m @ (Mode::Plan | Mode::Offline)) => m,
        _ => Mode::Auto,
    }
}

/// What the model is told when nobody will answer its question.
pub const JUDGMENT: &str = "(running unattended: nobody will answer questions. Use your \
    judgment, say what you chose and why, and carry on.)";

/// The answer to a question of the model's own when unattended: a plan
/// is approved in auto mode, anything else is left to its judgment.
pub fn reply(purpose: Purpose) -> Reply {
    match purpose {
        Purpose::Plan => Reply::Chose(
            APPROVALS
                .iter()
                .position(|(m, ..)| *m == Mode::Auto)
                .unwrap_or(0),
        ),
        Purpose::Ask => Reply::Typed(JUDGMENT.into()),
    }
}

/// What the model is told about running unattended, for the system
/// prompt.
pub const PROMPT: &str = "This session runs unattended: nobody is watching or will answer. \
    Tools run without asking (only the user's deny rules refuse), plans are approved as \
    presented, and questions get no answer. Work through the task to the end on your own \
    judgment; don't stop to ask or to wait for confirmation. Be careful with what can't be \
    undone: prefer reversible steps, don't delete what you didn't make, and don't push, \
    publish or send anything the task didn't ask for. When done, say what you did and any \
    choices you made.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_are_approved_in_auto_and_questions_left_to_judgment() {
        let Reply::Chose(i) = reply(Purpose::Plan) else {
            panic!("a plan is approved");
        };
        assert_eq!(APPROVALS[i].0, Mode::Auto);
        assert_eq!(reply(Purpose::Ask), Reply::Typed(JUDGMENT.into()));
    }

    #[test]
    fn starts_in_auto_unless_plan_or_offline() {
        assert_eq!(start_mode(None), Mode::Auto);
        assert_eq!(start_mode(Some(Mode::Ask)), Mode::Auto);
        assert_eq!(start_mode(Some(Mode::AcceptEdits)), Mode::Auto);
        assert_eq!(start_mode(Some(Mode::Plan)), Mode::Plan);
        assert_eq!(start_mode(Some(Mode::Offline)), Mode::Offline);
    }
}
