# Computer use

A model that sees a screen and drives the mouse and keyboard: it clicks
through a web app, fills in a form, checks how your site looks. cloak
gives any model in [cloak code](code.md) a `computer` tool, and any MCP
client one through [`cloak mcp --computer`](agents.md#computer-use). It
works on a **sandboxed desktop of its own** by default, with its own
display, its own browser, and every connection through cloak. Your own
screen is used only when you allow it, each session.

```sh
cloak code --computer                 # a sandboxed virtual desktop (Linux, needs Xvfb)
cloak code --computer browser         # the private headless browser only (needs Chrome or Chromium)
cloak code --computer desktop         # your own screen: asks first
cloak mcp --computer                  # the sandboxed desktop, for any MCP client
```

In a session, `/computer` says where it is and lets you switch (`/computer
sandbox|browser|desktop`), pause the model (`/computer pause`, `resume`),
stop the desktop (`stop`) or take the tool away (`off`, `on`). The
[desktop app](desktop.md#an-agents-computer-live) shows the screen live,
pauses the model and lets you take over.

## Where it runs

| | `sandbox` (default) | `browser` | `desktop` |
|---|---|---|---|
| What the model sees | a virtual X display of its own, with a browser | one page of the private headless browser | your own screen |
| Systems | Linux | Linux, macOS, Windows | Linux (X11; Wayland: GNOME and KDE through the desktop portal, Hyprland, Sway, river and Wayfire directly) |
| Needs | Xvfb (or Xephyr), Chrome or Chromium, the full sandbox | Chrome, Chromium, Edge or Brave | your permission, each session |
| Its network | only through a proxy of its own: the session's egress policy, over the VPN or Tor | cloak code's proxy, each site apart, as the [browser tools](code.md#the-browser) | yours (it's your desktop) |
| Your files | none: an empty home, a throwaway profile | none | everything on screen |
| Live view | yes | yes | no |

### The sandboxed desktop

1. A virtual X server starts on a free display number: Xvfb if you have
   it, else Xephyr (`[computer] server` picks). It listens on its own
   socket only (`-nolisten tcp`), and only holders of its own random
   cookie may connect.
2. Its apps start in cloak code's full sandbox, each with a policy of its
   own:
   - its only writable folder is a throwaway one (the browser's profile);
   - your home is replaced by an empty one;
   - its only window system is that display (its socket and cookie): never
     your Wayland or X11 session, so it can't see or type into your apps;
   - its network reaches only a proxy started for the desktop. That proxy
     decides every connection by the session's egress policy (profiles,
     approvals, `web(domain:...)` rules), sends it over the session's route
     (VPN, multihop, Tor) and logs it as `computer`. No name is looked up
     on this machine.
3. cloak code connects to the display with the cookie, takes screenshots
   and sends input (XTEST), all in pure Rust.
4. When the session ends (or `/computer stop`), the apps are killed, then
   the display, then its folder is deleted.

The default app is `browser`: a Chrome or Chromium of yours, with a
throwaway profile and cloak's private flags (no QUIC, no prefetching, no
background traffic, no lookups of its own), in a window the size of the
display. `[computer] apps` can start other programs too, each run by the
shell in the same sandbox.

It needs the full sandbox (Linux namespaces): that's what holds its
network to the proxy. Where the sandbox is restricted or off, it doesn't
start, and says to use `--computer browser`.

Without Xvfb it says how to install it:

| System | Command |
|---|---|
| Arch | `sudo pacman -S xorg-server-xvfb` |
| Debian, Ubuntu | `sudo apt install xvfb` |
| Fedora | `sudo dnf install xorg-x11-server-Xvfb` |
| openSUSE | `sudo zypper install xorg-x11-server-Xvfb` |

### The browser-only sandbox

Needs no display server: the computer is the session's private headless
browser (the one the [browser tools](code.md#the-browser) drive), its page
the screen. Screenshots come from the browser and input goes as DevTools
input events, so everything the browser tools promise holds: a new
profile each session, each site in a context of its own with its own
circuit, every connection through cloak's proxy and the egress policy, a
link to another site stopped. There's no address bar: the model opens
pages with `browser_navigate` (which asks like `web_fetch`).

### Your own desktop

`--computer desktop` (or `/computer desktop`) lets the model see and
drive your own screen:

- **X11**: directly.
- **GNOME, KDE**: through the desktop portal (RemoteDesktop for input,
  Screenshot for pictures), so your desktop asks you too, in its own
  dialog.
- **Hyprland, Sway, river, Wayfire** and other wlroots-style compositors,
  whose portals can't control the screen: through the compositor's own
  protocols, the way `grim` and `wtype` work (screen copying, a virtual
  pointer, a virtual keyboard with a keymap of its own, so your keyboard
  layout is untouched). These compositors don't ask anything themselves:
  cloak's question is the only gate. On several monitors the biggest is
  used; `[computer] monitor = "DP-1"` picks another (`hyprctl monitors`
  or `swaymsg -t get_outputs` lists the names).

Nothing to install for any of them. On macOS and Windows it isn't there
yet: use `--computer browser`.

The first use each session asks you, and says what it means: **every
screenshot goes to the model's provider**, whatever is on your screen
(messages, documents, passwords shown), and it can type and click
anywhere. A yes holds for that session; switching away and back asks
again. Typing on your own desktop counts as risky, so once the session
has read untrusted content it asks each time too.

For runs you set up to go unattended, `[computer] real_desktop =
"allow"` skips the question, and `"never"` refuses your desktop
altogether (whatever `--computer` says). A project's `.cloak/code.toml`
can't set either: `[computer]` is yours only. In an unattended run
(`--unattended`, where nothing asks) your own desktop is refused unless
`real_desktop = "allow"` says otherwise; with it, the questions about
typing after untrusted content are answered yes like every other.

## How models use it

One set of actions, whatever the model:

| Action | What it does |
|---|---|
| `screenshot` | the screen now |
| `left_click`, `right_click`, `middle_click`, `double_click`, `triple_click` | at `coordinate` [x, y] (or where the pointer is); `text` holds modifiers (`shift`) |
| `mouse_move` | moves the pointer |
| `left_click_drag` | from `start_coordinate` to `coordinate` |
| `left_mouse_down`, `left_mouse_up` | for drags in steps |
| `scroll` | `scroll_direction` (up, down, left, right), `scroll_amount` steps |
| `type` | types `text` |
| `key` | presses keys: `ctrl+l`, `Return`, `ctrl+shift+t` (xdotool names) |
| `hold_key` | holds keys for `duration` seconds |
| `wait` | waits `duration` seconds (30 at most), then a screenshot |
| `cursor_position` | where the pointer is |
| `zoom` | a `region` [x1, y1, x2, y2] at full resolution, to read small print |
| `describe` | the screen as text, where it can: the page's text and elements in the browser-only sandbox |

The model sees a fixed-size screen (1280×800 unless you set `[computer]
width` and `height`, up to 1920×1200). A bigger or differently shaped
screen is scaled to fit inside it, keeping its shape (with bars at the
edges), and the model's coordinates are scaled back, so a click lands
where it pointed whatever your screen's size.

- **Anthropic's models** get Anthropic's own computer tool
  (`computer_20251124`, with zoom, for Opus 4.5 and newer and Sonnet 4.6
  and newer; `computer_20250124` before), with its beta header. The
  screenshot goes inside the tool's result.
- **OpenAI's computer-use model** (`computer-use-preview`) gets OpenAI's
  own `computer_use_preview` tool, through the Responses API, with
  nothing stored at OpenAI (`store: false`; its reasoning comes back
  encrypted and goes with the next request). When OpenAI flags an action
  (a page that seems to be steering the model, a sensitive site), the
  computer tool asks you first, and the action is sent as acknowledged
  only after a yes.
- **Every other model** gets an ordinary `computer` function tool with the
  same actions. Screenshots go in the tool's result where the API takes
  images there, and in the next message where it doesn't (Chat
  Completions).
- **Models that don't take images** are told so, and pointed at
  `describe`.

`[computer] native = false` gives Anthropic's and OpenAI's models the
function tool instead.

Only the latest screenshots are sent again (3 unless `[computer]
keep_screenshots` says otherwise); older ones become a line of text, so a
long session doesn't fill the context with pictures.

## What holds

- **The screen is untrusted.** What it shows is someone else's words: the
  first screenshot marks the session as having read untrusted content
  (`/taint` shows it), so risky actions ask afterwards, as after a web
  page.
- **Typing into the sandbox goes through the guard.** Text the model types
  into the sandboxed desktop or browser may end up in a page's form, so
  it's checked like anything sent out: the egress policy, and the
  exfiltration guard's question if it looks like your data.
- **Permissions.** The tool is of the *other* kind: ask mode asks before
  each action, auto mode allows them, plan mode refuses. `/permissions`
  rules (`computer`) work as for any tool. Every question respects
  `ask_timeout`.
- **Offline mode** refuses the sandboxed computers (their apps reach the
  internet).
- **Pause and take over.** `/computer pause`, or the desktop app's Pause,
  holds the model's next action until you resume; while it's paused you
  can drive the screen yourself.
- **What's kept.** Screenshots are part of the session like any image
  (encrypted with it, removed with it); nothing else is written outside
  the desktop's throwaway folder.

## Settings

```toml
[computer]
mode = "sandbox"             # off (default), sandbox, browser or desktop
real_desktop = "ask"         # your own screen: ask (once a session), allow, never
# monitor = "DP-1"          # your own screen's monitor on Hyprland, Sway... (unset: the biggest)
width = 1280                 # the screen the model sees
height = 800
apps = ["browser"]           # what the sandboxed desktop starts
# server = "xvfb"            # or xephyr
# browser = "/usr/bin/chromium"
native = true                # the provider's own computer tool where it has one
# jpeg_quality = 80          # screenshots as JPEG (unset: PNG)
keep_screenshots = 3
live_view = true             # watch, pause and take over in the desktop app
```

`--computer` overrides `mode` for a run (`--computer off` too).

## The live view

Each running computer (except your own desktop) offers a live view: a
Unix socket in `$XDG_RUNTIME_DIR/cloak/computer/` only you can open
(sandboxed commands can't reach it), with a small JSON file beside it
saying what it is. The [desktop app](desktop.md#an-agents-computer-live)
lists them in its sidebar: Watch shows the screen a few times a second,
Pause holds the model, Take over pauses it and sends your clicks, scrolls
and keys.

The protocol is JSON, one message a line, so any program of yours can be
a viewer:

```text
→ {"op": "watch", "fps": 3}
← {"type": "info", "label": "a sandboxed desktop (Xvfb :12)", "kind": "sandbox", "agent": "cloak code", "width": 1280, "height": 800}
← {"type": "frame", "media_type": "image/jpeg", "data": "…", "paused": false, "last": "left_click (640, 400)"}
→ {"op": "pause"}
← {"type": "state", "paused": true}
→ {"op": "input", "events": [{"type": "click", "x": 640, "y": 400}, {"type": "text", "text": "hello"}]}
→ {"op": "resume"}
```

## For contributors

The design, in the code:

- `crates/cloak-computer`: the actions and their parsing (Anthropic's and
  OpenAI's shapes), key names, scaling, the `Screen` trait and its
  backends (X11 over x11rb, the Wayland portal over zbus, wlroots-style
  compositors over wayland-client, a fake for tests), the virtual display launcher, and the live view. Pure Rust:
  Xvfb is a program found at run time, never built against.
- `crates/cloak-code/src/computer/`: the tool, the sandboxed desktop
  (`desktop.rs`), the browser-only screen (`browser.rs`), and the MCP
  tool (`mcp.rs`).
- `crates/cloak-code/src/model/anthropic.rs` and `responses.rs`: the
  providers' own computer tools.
- `desktop/src/live.rs` and `desktop/ui/app.js`: the live view.

Not there yet: an accessibility-tree description (AT-SPI) of the
sandboxed desktop and your own (`describe` says it can't), your own
desktop on macOS and Windows, and the sandboxed desktop outside Linux.
