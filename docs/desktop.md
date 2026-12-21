# The desktop app

`desktop/` is cloak in a window (Tauri), for Linux, macOS and Windows. It
uses the same identity, contacts and groups as the `cloak` command, from
the same settings folder, and it can run the system-wide VPN for you.

- [Install](#install)
- [Messages, files and groups](#messages-files-and-groups)
- [The system-wide VPN](#the-system-wide-vpn)
- [Settings](#settings)
- [An agent's computer, live](#an-agents-computer-live)
- [What it keeps](#what-it-keeps)
- [Build it yourself](#build-it-yourself)

## Install

Release pages have installers, unsigned for now: a `.deb` and an AppImage
for Linux (x86_64), a `.dmg` for each kind of Mac, and an installer for
Windows (x86_64). [building.md](building.md#verifying-a-download) shows how
to check them. macOS and Windows will warn about an unknown developer.

Once it's installed, `cloak desktop` opens it from a terminal. It looks in
`CLOAK_DESKTOP` (a path), next to `cloak`, on your `PATH`, then where the
installers put it. An AppImage is found when `CLOAK_DESKTOP` names it.

## Messages, files and groups

Everything [send.md](send.md) describes, in a window:

- Conversations with contacts and groups, with threads, reactions and
  search. Pictures and videos are shown in place.
- Delete a message (the trash button beside it, or right-click): from
  your history, or, for your own, for everyone. Their app removes it from
  its history next time it checks; a copy they already made (a
  screenshot, a file they saved) stays theirs.
- Drag and drop files to send them: photos, PDFs and office files go
  without their metadata (GPS position, camera, author), and a note says
  what was removed ([send.md](send.md#files-go-without-their-metadata)).
  Received files are marked as
  downloaded from the internet (Mark of the Web on Windows,
  `com.apple.quarantine` on macOS). Open only opens pictures, audio,
  video, plain text, PDF and macro-free Office documents (png jpg jpeg gif
  webp bmp heic heif avif tif tiff txt md log pdf mp3 m4a aac wav flac ogg
  oga opus mp4 m4v mov webm mkv avi docx xlsx pptx odt ods odp); anything
  else (web pages, programs, SVG, RTF, CSV, older Office formats) is shown
  in its folder instead.
- Codes for files, chats and pairing, for people who aren't contacts yet.
- Sharing a port, sealing files (post-quantum for contacts whose key is
  known), linking devices.
- Disappearing messages: the timer button in a conversation's header.
- Items that weren't forward secret (sent to your long-term key alone) are
  marked with an open lock, and those whose sender couldn't be verified
  say so ([send.md](send.md#forward-secrecy-and-who-sent-it)). Sending
  warns when a contact's prekeys have expired. "Some messages may be
  missing" shows when a numbered item never arrived.
- Your devices: link another, see the list, or unlink one (contacts stop
  sending to it; it keeps your identity key, so change that with `cloak
  identity rotate`). When a contact changes their key, their conversation
  says so and carries on under the new one.
- Desktop notifications that name the sender, never the content.
- It watches every contact's and group's mailbox while it runs, and keeps
  running in the tray when the window closes (unless turned off), so it
  keeps receiving. It can start at login, hidden in the tray. On a full
  check it brings up every mailbox's VPN tunnel at once (the mailboxes
  themselves are still opened one at a time, with pauses), and when the
  relay says something came for a contact, it looks only in that
  contact's recent mailboxes.

Run the app or `cloak receive` for one identity at a time: whichever
collects a mailbox item first gets it.

## The system-wide VPN

The app also runs `cloak up` for you: it carries the same daemon, started
as `cloak-desktop vpn …`, so nothing else needs installing.

- Set up your provider in the app (the same files as `cloak setup`).
- Turn it on: your system asks for an administrator's password. The app
  starts the VPN with your settings folder (`--credentials`), lets you
  control and watch it (`--control-user`), and hands it the vault's key
  through a pipe, never on disk.
- From there: where unmatched connections go and which countries; block
  or allow hosts; pick blocklists; write rules ("this host or program
  goes direct, or is blocked"); the kill switch, IPv6 and UDP settings;
  multihop across providers ([`--entry`](system-vpn.md#multihop-across-providers));
  getting past networks that block VPNs
  ([`--obfuscate`](system-vpn.md#networks-that-block-vpns), offering only
  what your providers support).
- These settings work while the VPN is off too; they're passed on when it
  starts (`--runtime`). Changes made in the app are kept by the VPN across
  restarts and come before its config file.
- The entry and obfuscation settings are kept in `options.env`, so the
  command line tools and the app's own connection to the relay use them
  too.
- **Check for leaks** runs the same checks as
  [`cloak doctor`](troubleshooting.md#cloak-doctor), and shows which way
  messages reach the relay.
- Watch every connection live, as `cloak monitor` does.
- Reading the VPN's settings while it's off needs `control_group`
  membership (its files are root's).

The tray icon shows the window, starts or stops the VPN, and quits.

**When the kill switch blocks the internet** (the VPN isn't running, or
can't connect), the app says so: a banner with what to do, a warning on
the tray icon, and a notification; the VPN's row and screen agree with
it. Removing the app lifts the kill switch it set up (the `.deb`'s
pre-remove script, the `.rpm`'s when you build one yourself, and the
Windows uninstaller run `cloak-desktop vpn down`), unless a `cloak
service install` service owns it. On macOS, and for the AppImage on
Linux, deleting the app runs nothing, so stop the VPN first (in the app,
or `sudo cloak down`).
[troubleshooting.md](troubleshooting.md#internet-blocked-the-kill-switch)
has the steps for when there's no app left.

## Settings

| Setting | Default | What it does |
|---|---|---|
| Relay | `wss://relay.cloak-rs.com` | The relay for messages and files |
| Connect through your VPN | on | Reach the relay through your VPN tunnels, when set up |
| Connect to the relay directly when no VPN is set up | off | Faster than Tor, but the relay sees your address (never your messages). Off: without your VPN, messages go over Tor |
| Never connect without your VPN | off | Without your VPN, stay offline: not over Tor, not directly |
| Send files with their metadata | off | Off: photos, PDFs and office files you send or seal lose their metadata first, from a copy |
| Notifications | on | Desktop notifications (sender only; while the app is locked, not even that) |
| Hide cloak from screen capture | on with a passphrase, else off | Screenshots, screen recording and screen sharing show an empty window instead of cloak's (Windows and macOS). Linux has no such control: there it does nothing ([below](#locking-and-screen-capture)) |
| Keep history on this device | on | Keep message history on this device, encrypted. Off: nothing is kept |
| Save received files in | your Downloads folder | Where received files go |
| Theme | Night | Night, Cyberwave, Diva, Dusk, Aurora, Deep Sea, Ember, Terminal, Daylight, Lavender, Mint, Contrast |
| Keep running in the tray | on | Keep receiving after the window closes |
| Start cloak when you log in | off | Starts hidden in the tray |
| Backup | | Back up identity and contacts, or restore from a backup: one passphrase-encrypted file, as `cloak backup` (message history isn't in it) |
| Lock with a passphrase | off | As `cloak vault lock`: the app (and every cloak command) asks for it when it starts, on its unlock screen. A duress passphrase can be set too ([security.md](security.md#a-passphrase-a-duress-passphrase-and-wiping)) |
| Lock when idle | 15 minutes | With a passphrase: lock after this long without input (off, 1, 5, 15 or 60 minutes), and when the computer sleeps or its screen locks ([below](#locking-and-screen-capture)) |
| Lock now | | With a passphrase: lock at once (the lock button by Settings, or Ctrl+L, ⌘L on a Mac) |
| Wipe everything now | | As `cloak wipe --now` (shortcut Ctrl+Shift+Delete, on the unlock screen too) |
| What's encrypted | | As `cloak vault status`: how many files are encrypted, what's left unencrypted on purpose and why (instructions you wrote, plugins, Tor's public cache, public server lists), anything that shouldn't be, and whether a duress passphrase is set (shown only after you unlocked with your real passphrase) |

Every split in the window can be dragged; the widths are remembered.

## An agent's computer, live

When cloak code (`--computer`) or `cloak mcp --computer` runs a computer
for a model, it shows in the sidebar while it runs, with what it is and
who drives it. **Watch** opens its screen, a few pictures a second:

- **Pause** holds the model: its next action waits until you resume.
- **Take over** pauses it and sends your own clicks, right-clicks,
  scrolling and keys to that screen, in its own pixels. Stop taking over,
  then Resume, to hand it back.

Only computers on this machine, of your own user, can be watched: each
offers a socket in your runtime folder that only you can open, and your
own desktop (`--computer desktop`) offers none. [computer.md](computer.md#the-live-view)
has the protocol, for a viewer of your own.

## Locking and screen capture

With a passphrase set (Settings, Lock and wipe), the app locks itself:

- after the minutes set without input in its window (Lock when idle: off,
  1, 5, 15 or 60; 15 by default). Time the computer spends asleep counts;
- when the computer goes to sleep, or the screen or session locks, where
  the system tells apps: on Linux through logind (`PrepareForSleep`, the
  session's `Lock` and `LockedHint`, which desktops with a lock screen
  set), on macOS through the workspace's sleep and session notifications
  and the screen lock's, on Windows through the session's lock and the
  power notifications. Without logind (or D-Bus) a Linux desktop locks
  on idling only;
- when you ask: the lock button next to Settings, or Ctrl+L (⌘L).

Locked, the app wipes the vault's key from its memory (and the history it
had decrypted), and shows only the unlock screen: no conversation, name,
or file in the window. Until you give the passphrase again nothing of the
vault opens. Meanwhile:

- Live chats (on a code) keep their connections. What they bring is
  sealed as it arrives (to a key whose secret half is itself encrypted
  with a vault key) and shown when you unlock; the lock shows only how
  many new messages are waiting.
- Your contacts' and groups' mailboxes aren't read: what they send waits
  on the relay, encrypted, as when the app is closed, and comes in when
  you unlock.
- Notifications don't say who sent something, only that something
  arrived.
- The duress passphrase works on this screen as on the first one: the app
  then starts over with the empty cloak.

Without a passphrase there's nothing to lock with (the key would be read
from the keychain again), so the idle lock and Lock now need one.

**Screen capture.** "Hide cloak from screen capture" (on by default when
a passphrase is set, otherwise off until you turn it on) asks the system
to leave cloak's window out of screenshots, screen recordings and screen
sharing: on Windows with `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
(Windows 10 2004 or later; older versions show a black window), on macOS
with the window's sharing type set to none. **Linux has no such control**:
X11 lets any program read any window, and Wayland's screen sharing asks
you but can't exclude one window, so there the setting does nothing.

What neither does:

- A program with administrator or root access, or one that hooks into the
  system's drawing, can still capture the screen; a camera pointed at it
  can too. Accessibility tools (screen readers) still read the window.
- The idle lock doesn't wipe the identity key the app needs to keep live
  chats going, nor everything the window's engine may still hold in its
  memory; see [security.md](security.md#locking-the-desktop-app).

## What it keeps

In the `send/` folder of your settings ([configuration.md](configuration.md#whats-in-the-settings-folder)):

- `desktop.json`: the settings above, in the vault (under its settings
  key). One from an older version, in plaintext, is encrypted when the
  app starts.
- `pasted/`: pictures you paste into a chat, kept in the vault until
  they're sent (they're opened into memory to send).
- `../vpn-changes.json`: changes to the system VPN's settings made while
  it's off, in the vault under the VPN's key; the VPN gets that key (and
  only that one) when the app starts it.
- `desktop-history.enc`: message history, a [vault](configuration.md#the-vault-encrypted-settings)
  file under its own History key (derived from the settings folder's
  key, in the system's keychain or `vault.key`). Each save replaces the
  whole file. If it can't be opened (a locked keychain, say), the app
  keeps no history and says why, rather than quietly starting a new one
  over it. History from older versions (with its own key, in the keychain
  service `cloak-desktop` or `desktop-history.key`) is moved in.
  Disappearing messages are deleted from it when they're due (checked
  twice a minute, and at start). A file you received stays where it was
  saved.

The app never opens links in your browser (a link opened from here would
go out without the VPN), and its window can't navigate away from the app.

## Build it yourself

You need Rust and [Tauri](https://tauri.app)'s command
(`cargo install tauri-cli`); on Linux, WebKitGTK
(`libwebkit2gtk-4.1-dev` on Debian and Ubuntu, `webkit2gtk-4.1` on Arch).

```sh
cd desktop && cargo tauri build
```

`desktop/` is a workspace of its own, so the GUI libraries stay out of the
command line builds.
