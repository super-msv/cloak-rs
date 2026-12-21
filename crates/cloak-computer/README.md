# cloak-computer

Computer use for agents, privately. A model looks at a screen and drives
it with the mouse and keyboard; this crate is the part of
[cloak](https://cloak-rs.com) that does it without handing over your
computer:

- **A sandboxed desktop by default**: a virtual X display of its own
  (Xvfb, or Xephyr to watch it in a window), whose apps run in cloak
  code's sandbox (none of your files, the network only through cloak's
  VPN or Tor, every connection in the audit log). Without Xvfb, a
  browser-only sandbox: cloak code's private headless browser.
- **Your own desktop only when you allow it**: X11 directly; Wayland
  through the xdg-desktop-portal on GNOME and KDE (the compositor asks you
  to share the screen and allow control), or through the compositor's own
  protocols on Hyprland, Sway, river and Wayfire (feature `wlr`).
- **One action vocabulary** (`screenshot`, `left_click`, `type`, `key`,
  `scroll`, `left_click_drag`, `zoom`...), read from Anthropic's computer
  tool, OpenAI's computer-use tool, or a plain `computer` function tool
  for any other model.
- **Screenshots scaled** to the model's display (1280×800 by default,
  the screen's shape kept), and its coordinates mapped back.
- **A live view** for a person: watch, pause, take over (cloak's desktop
  app speaks its protocol).

Nothing extra is needed to build it: x11rb and zbus are pure Rust. At run
time the sandboxed desktop needs Xvfb (or Xephyr) installed, and says how
to install it if it isn't.

```rust
# #[tokio::main(flavor = "current_thread")] async fn main() -> Result<(), String> {
use std::sync::Arc;
use cloak_computer::{Action, Computer, FakeScreen, Options};

// A test screen; a real one is a virtual display (`virt`), your X11
// session or the portal (`real_desktop`).
let screen = Arc::new(FakeScreen::new(1920, 1080));
let computer = Computer::new(screen, Options::default());
let action = Action::parse(&serde_json::json!({"action": "screenshot"}))?;
let out = computer.run(&action).await?;
let shot = out.shot.expect("a screenshot");
assert_eq!((shot.width, shot.height), (1280, 800));
# Ok(()) }
```

See [docs/computer.md](https://github.com/super-msv/cloak-rs/blob/main/docs/computer.md)
for the design and how cloak code (`--computer`) and `cloak mcp` use it.
