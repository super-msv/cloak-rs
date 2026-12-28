# Sending files and chatting, end to end encrypted

`cloak send`, `receive`, `chat` and the commands around them move files,
folders, streams, messages and TCP ports between people, encrypted so only
they can read them. There's nothing to sign up for. The commands and their
options are listed in [cli.md](cli.md#end-to-end-encrypted-send-receive-chat-);
the cryptography is in [security.md](security.md#cloak-send) and, in full,
[design/cloak-send.md](design/cloak-send.md).

- [With a code](#with-a-code)
- [Files go without their metadata](#files-go-without-their-metadata)
- [Contacts](#contacts)
- [When they're offline: mailboxes](#when-theyre-offline-mailboxes)
- [Forward secrecy, and who sent it](#forward-secrecy-and-who-sent-it)
- [Chat](#chat)
- [What the relay can tell: sizes and timing](#what-the-relay-can-tell-sizes-and-timing)
- [Watching for new things](#watching-for-new-things)
- [Groups](#groups)
- [Sharing a port](#sharing-a-port)
- [Sealing a file](#sealing-a-file)
- [Your other devices](#your-other-devices)
- [Changing your key](#changing-your-key)
- [Disappearing messages](#disappearing-messages)
- [Backups](#backups)
- [The relay](#the-relay)
- [How it reaches the relay](#how-it-reaches-the-relay)
- [Limits](#limits)

## With a code

```console
$ cloak send report.pdf
Sending report.pdf (2.4 MB). On the other computer, run:

    cloak receive 7-otter-tulip

$ cloak receive 7-otter-tulip          # on the other computer
Receive report.pdf (2.4 MB)? [Y/n]
Received report.pdf, checksum verified.
```

- `cloak send photos/` sends a folder (as a tar stream).
- `pg_dump db | cloak send -` sends a stream; `cloak receive CODE > db.sql`
  (or `-o -`) on the other side.
- `cloak receive CODE -o DIR/NAME` saves elsewhere; `-y` doesn't ask.

The code is a channel number on the relay and two words from the EFF short
word list. The code turns into a key with SPAKE2, so someone who guesses
gets one try. A wrong code doesn't end the transfer: the relay drops that
receiver and the sender waits for the next, up to 3 tries per code, so a
typo can be fixed and a stranger trying codes can't burn yours (each try
is still just one guess at the words).

What you receive is written to a temporary file (`.NAME.cloak-part`) and
only gets its name once the checksum matches. Existing files are never
overwritten: if the name is taken, it stops and asks for `-o` instead. Names that would be hidden
files, Windows device names, or paths outside the folder are refused, and
folders can't carry links.

**Interrupted? Send it again.** If the connection drops partway through a
file, what arrived is kept. Sending and receiving it again into the same
folder continues where it stopped, when it's the same file: the receiver
sends a checksum of what it has, the sender compares it with its own first
bytes, and the final checksum still covers the whole file.

## Files go without their metadata

Photos and documents carry more than you see: where a photo was taken, the
camera and its serial number, who wrote a document and on which company's
computer. `cloak send`, `cloak seal`, chat attachments and the desktop app
remove it first, from a copy, and say what went:

```console
$ cloak send --to sam holiday.jpg plan.pdf
holiday.jpg: removed description, camera, author, GPS position, XMP metadata, colour profile, comment
plan.pdf: removed author, software, date and time, document ID, XMP metadata
(from a copy: your file is unchanged. --keep-metadata sends it as it is.)
```

| Files | Removed | Kept |
|---|---|---|
| JPEG, PNG, WebP, GIF | EXIF (GPS, camera, serial numbers, times, author), XMP, IPTC, ICC colour profiles, comments, text chunks, embedded previews, anything after the image | The pixels, untouched (nothing is re-encoded); a JPEG's orientation, so it stays upright; animation |
| PDF | The Info dictionary (author, creator, producer, dates, title), XMP streams, the document ID, application data | Pages and their content |
| Word, Excel, PowerPoint (`.docx` and the like) | Author, last modified by, company, manager, revision, editing time, template, dates, custom properties; the zip entries' times | The content (the zip is written afresh) |
| OpenDocument (`.odt` and the like) | `meta.xml` (author, dates, editing cycles, generator); printer settings; the zip entries' times | The content |
| Audio, video, HEIC, TIFF, others | Nothing: reported as "not stripped" | Everything |

- **Every stripped copy is opened again** before it goes (decoded, for
  images, to the same pixels; its pages counted, for a PDF; every part's
  checksum, for an office file). A file that can't be read is refused
  rather than sent half-stripped; `--keep-metadata` sends it as it is.
- **The original is never changed.** The copy is made in memory, or as the
  folder is streamed.
- **File names are kept**: rename the file if its name says too much.
- **Folders** go as a tar stream without times, owners or permissions,
  each file stripped. The receiver dates the files when it saves them.
- **`--keep-metadata`** (on `send` and `seal`) sends files as they are
  (a folder with its files' times and permissions, never their owners:
  uid and gid 0, no user or group names); so
  does "Send files with their metadata" in the desktop app's Privacy
  settings, and `keep_metadata=True` in Python. `cloak send -` (a stream)
  is never changed.

## Contacts

Pair once, then no more codes:

```console
$ cloak pair                         # prints a code; asks what to call them
$ cloak pair 4-acme-zebra            # the other person, with that code
```

Each of you saves the other under a name (`--name` sets it without asking).
Both screens show the same safety number: eight groups of five digits.
Compare it with them once, in person or over a call, to rule out anyone in
the middle. After that:

```console
$ cloak send --to sam plans.pdf      # sam runs: cloak receive --from alex
$ cloak chat sam                     # sam runs: cloak chat alex
$ cloak contacts                     # names, safety numbers, your age keys
$ cloak contacts remove sam
$ cloak identity                     # your identity key
```

Pairing swaps long-term keys over the code's encrypted session, so what you
save is the key of whoever typed the code. Later meetings need both keys to
find each other on the relay and to get through the handshake, so nobody
else can join or pose as either of you. The channel two contacts meet on
is computed from the secret only the two of them share, changes daily,
and is 256 bits long (64 hex digits), so nobody can guess it or sit on
it. Your identity and contacts live in
the `send/` folder of your settings ([configuration.md](configuration.md#whats-in-the-settings-folder)),
encrypted.

## When they're offline: mailboxes

`cloak send --to sam FILE` goes straight to sam if sam is waiting for it
(`cloak receive --from alex`), and otherwise leaves it in sam's mailbox on
the relay and returns. Messages work the same way:

```console
$ cloak send --to sam plans.pdf
sam isn't online, so it's waiting in their mailbox (end to end encrypted, kept 7 days) until they run `cloak receive`.
$ cloak message sam "plans are in, call me"          # or: echo ... | cloak msg sam

$ cloak receive                                      # sam, later: from all contacts and groups
alex left you plans.pdf (2.4 MB) 3 h ago. Save it? [Y/n]
Saved plans.pdf from alex, checksum verified.
alex (3 h ago): plans are in, call me
```

- `cloak receive --from alex` takes a live send from alex if alex is
  waiting to send (`send --wait`), and collects what alex left (after the
  live one, if there's both); with nothing either way, it waits for alex.
  It looks on the meeting channel and in the mailboxes at the same time,
  each on its own connection.
- `cloak send --to sam --wait FILE` waits for sam instead of leaving it.
- Items are up to 32 MB; bigger things need you both online: sent
  `--to` someone offline, it waits for them as with `--wait`, and says so.
- `cloak chat sam` comes up as soon as it knows whether sam is online;
  what sam left shows up on it as it's collected.
- The relay deletes items once collected, or after 7 days.
- **Mailboxes are best effort.** A mailbox holds up to 64 MB or 100 items:
  a new item pushes out the oldest. When all mailboxes together reach the
  relay's limit (4 GB on the hosted relay, 1 GB by default for
  `cloak relay`), the biggest mailbox's oldest items go first. For
  anything that matters, send it live (`--wait`).
- Each sending device numbers what it leaves you. If a number never
  arrives (the relay dropped it, or holds it back), `cloak receive`, the
  chat and the desktop app say "some messages may be missing", whichever
  order the items are read in (a gap below the first one read counts
  too; an item that turns up later takes it back). The newest items held
  back with nothing after them can't be noticed.
- A relay that stops answering (a tunnel that moved, a relay gone without
  a word) is given up on after a minute, with an error that says so, and
  tried again as after any other failure: nothing waits on it for good.
- Each mailbox (and channel) is reached from its own VPN endpoint or Tor
  circuit, so the relay can't link your mailboxes by your exit address.
  Mailboxes are opened one at a time, with a short random pause between
  them, so the relay doesn't see them all in one burst; their VPN tunnels
  come up all at once beforehand (only the VPN servers see that), so the
  pauses don't wait on a tunnel each. A VPN server that didn't answer is
  remembered for a few minutes (its address, in the cache folder), so the
  next command doesn't wait for it again.
  Mailboxes are named anew every UTC day: watchers move to the next day's
  at a random time in the last 2 hours of the day, and leave the old one at
  a random time in the first 2 hours of the next, rather than all at
  midnight. Group mailboxes do the same, and also move when the group's
  membership changes.
- When the relay says something arrived, a watcher fetches it after a
  random 3 to 60 seconds (an open chat: within 3 seconds), so the fetch
  can't be matched to the watching connection by its timing.
  `CLOAK_SEND_FETCH_DELAY` caps it, in seconds (`0`: at once).

Run the desktop app or `cloak receive` for one identity, not both at once
on the same device: whichever collects an item first gets it.

## Forward secrecy, and who sent it

Every item has the same number of encrypted key slots (nine), used or
not, so the relay can't tell how many devices you have (it costs about
11 KB per item).

- **Forward secret, with prekeys.** Each device leaves its contacts
  prekeys: one-time ones, and one made again each week. An item sent to a
  prekey is forward secret once it's collected (one-time) or once that
  prekey is deleted (weekly, within about 17 days), and post-quantum
  (ML-KEM-768). Someone who records it and later steals your device, or
  builds a quantum computer, can't read it. When a device has none (it
  hasn't checked for mail in over a week, or it's being linked and has
  none yet), items also go to your long-term key: no forward secrecy, not
  post-quantum. A sender remembers that your devices leave prekeys and
  keeps using the last weekly one until it expires, so the relay can't
  take forward secrecy away by deleting them. When they've expired,
  `cloak send --to` and `cloak msg` warn (`--require-fs` refuses), and so
  does the desktop app. `cloak receive` marks those items "not forward
  secret", the desktop app shows an open lock, and the Python `inbox()`
  and the library say so (`forward_secret`).
- **Who sent it.** An item sent through your prekeys can only have been
  made by the sender (or someone with that prekey's secret). An item only
  your long-term key opens could also have been made by someone holding
  your identity key; those are marked "sender unverified" (`cloak
  receive`, chat, the desktop app, `sender_verified` in the library and
  Python). They're expected only right after pairing or linking, or after
  a week offline. Once a device has had prekeys out for a contact for more
  than about 8 days, it refuses such items, and group changes that came
  that way are refused after a day. So a stolen identity key alone can't
  pose as a contact to a device in regular use; someone with the whole
  device (prekeys included) can.
- **Deniable.** One-to-one items aren't signed: your contact knows you
  sent it, but can't prove it to anyone else. Group items are signed
  (Ed25519), so a member can show others what you posted.

The details are in [security.md](security.md#cloak-send) and
[design/cloak-send.md](design/cloak-send.md).

## Chat

```console
$ cloak chat                 # prints a code; the other person runs: cloak chat CODE
$ cloak chat sam             # with a contact
$ cloak chat @team           # with a group
```

Type a line and press Enter to send it; Ctrl-D leaves. The command line
keeps no history.

With a contact, `cloak chat sam` first shows what sam left you, then
starts the chat. If sam isn't online, what you type goes to sam's mailbox,
what sam leaves meanwhile shows up within seconds, and the chat goes live
the moment sam runs `cloak chat alex`.

## What the relay can tell: sizes and timing

Everything is encrypted end to end, but the relay (and anyone watching
your connection) still sees how big each frame is and when it goes.
cloak narrows both:

- **Every frame is one of eight sizes**: 256, 512, 1024, ... 32768
  bytes, or 65535. A chat line of up to about 230 bytes, a reaction, a
  typing notice and a read receipt all look alike; a file's chunks are
  all 65535 but the last.
- **`cloak send --pad`** pads a file's total to a Padmé size (at most
  about 12% more): files of nearly the same size, a 100,000-byte one and
  a 100,300-byte one say, look the same on the wire. Mailbox items are
  always padded this way.
- **`cloak chat --cover`** (desktop: Settings, "Cover traffic in live
  chats") hides when you type. Both sides send dummy frames at random
  moments, about once a second, which the other side drops unread; your
  messages wait for the next one. Every frame is then 256 bytes at
  random times, whether you're typing or not (longer lines are still
  bigger).

  ```console
  $ cloak chat sam --cover          # about once a second
  $ cloak chat sam --cover 5        # every 5 seconds on average
  ```

  It costs about 300 bytes a second each way, roughly 1 MB an hour, and
  messages wait up to a few seconds. It doesn't hide that you're in a
  chat, with whom or for how long. Both sides need cloak 0.8 or later;
  with an older one the chat says so and goes on without it.
  `CLOAK_COVER=1` turns it on for every chat.

The details and limits are in
[security.md](security.md#cover-traffic).

## Watching for new things

`cloak receive --watch` stays running and shows messages and files from
your contacts as they arrive. The relay tells it the moment something
lands, so it isn't polling (it also rechecks every 7.5 to 12.5 minutes, at
random). `--notify` adds a desktop notification (it names the sender, never
the content), and `--from sam` watches one contact. Files are asked about
once; with `--yes`, saved.

## Groups

```console
$ cloak group new team sam jo        # your contacts
$ cloak msg @team "standup in 5"
$ cloak send notes.pdf --to @team
$ cloak chat @team                   # live, and members who are offline get it later
$ cloak receive                      # jo: alex added you to @team, then what's new
$ cloak group show team
$ cloak group add team kim
$ cloak group remove team jo         # new keys: jo can't read what comes next
$ cloak group leave team
```

- Up to 50 members. You add your own contacts.
- Members someone else added show as "sam (via alex)" until you pair with
  them yourself: you have their key from alex, so `cloak group show`
  marks them until you've compared safety numbers. "Via" is whoever told
  you of them, whatever the update says.
- A group invite is taken only from one of your contacts (or your own
  linked device); changes only from a current member.
- Each member signs what they send (Ed25519, so group posts aren't
  deniable), and each member's key is bound to them, so nobody in the
  group can pose as another or claim someone else's posts.
- Each device makes itself new group keys every week (or every 500
  posts) and sends them to the members, so someone who stole a member's
  group keys stops being able to read that device's new posts. If a
  member couldn't be reached with them (the relay unreachable for a
  moment), they're sent again before the device's next post.
- Removing someone gives the group new keys. A member who leaves sends a
  notice, and the others start new keys on their own.
- Group items stay on the relay for every member until they expire
  (7 days), up to 32 MB each, best effort like all mailboxes.
- Reactions (an emoji on a message, from the desktop app) show up in
  `cloak receive` as "sam reacted 👍".

## Sharing a port

`cloak share 3000` shows someone your dev server (or SSH, or anything on
TCP) without opening it to the internet:

```console
$ cloak share 3000 --to sam          # or without --to: prints a code
$ cloak receive --from alex          # sam: http://localhost:3000 now reaches it
```

- They get the same port on their own localhost (or `--port N`, or any free
  one if it's taken).
- It all goes through one end-to-end encrypted session, however many
  connections they open (up to 256 at once; a slow one holds up the others).
- Only the port you named is reachable, never anything else on your machine
  or network.
- With `--to`, it keeps running so they can come back.
- `HOST:PORT` shares something on your LAN: `cloak share 192.168.1.5:22`.
  Only this machine and your own network are allowed: loopback, private
  and link-local addresses, and names that stay local (`localhost`,
  `.local`, `.lan`, `.home.arpa`, `.internal`), looked up once at the
  start, with every address they have on your network. A host on the
  internet would be looked up and reached from your own address, outside
  the VPN, so it's refused and the error says how to allow it:
  `--direct-target` (the desktop app has no such option).
- Whoever you share with can do anything that port allows. Share a dev
  server, not your router's admin page.

## Sealing a file

To send something by email, a USB stick or a cloud folder instead, seal it:

```console
$ cloak seal taxes.pdf --to sam      # taxes.pdf.age: only sam can open it
$ cloak seal notes.txt --passphrase  # or anyone with the passphrase
$ cloak open taxes.pdf.age           # sam
```

- `--to` can be repeated, and `--to me` includes you. `--to age1…` takes
  anyone's age key.
- Sealed files are standard [age](https://age-encryption.org) files. A
  contact's cloak key works as an age key (yours is in `cloak contacts`),
  so people using the `age` tool can seal for you and open what you seal for
  them.
- Each identity also has a post-quantum age key (`age1pq1…`, ML-KEM-768
  with X25519). Your contacts learn yours from your prekeys once you've
  sent them something. When every recipient's post-quantum key is known,
  `--to` uses them; otherwise it seals with X25519 for everyone (age can't
  mix the two) and says so.
- Changed files are caught, and nothing half-opened is left behind.
- Sealing doesn't touch the relay or the network.
- A sealed file isn't forward secret: the recipient's key opens it whenever.

## Your other devices

To be you on a second computer too, link it once:

```console
$ cloak devices link                 # on the device you've been using: prints a code
$ cloak devices link 5-ivory-plume   # on the new one
```

This copies your identity and contacts over an end-to-end encrypted
session. Type that code only on your own device: it carries your key.
`--replace` replaces an identity the new device already has.

Then:

- Contacts reach you on either device.
- What's left for you while you're away goes to every linked device: items
  stay on the relay until they expire (7 days) instead of until collected,
  and each device shows each one once.
- Live sends and chats reach whichever device answers first.
- Each device leaves your contacts prekeys of its own, so what they leave
  you stays forward secret on every device. While a new device has none
  yet, senders also address your long-term key, so it can read; those
  items aren't forward secret.

```console
$ cloak devices list                 # your devices, with their IDs
$ cloak devices remove 3f9c          # unlink one (its ID, or the start of it)
```

Unlinking (also under Your devices in the desktop app) makes your other
devices list it as removed, so contacts stop sending to it. It still has
your identity key, though, so for a lost or stolen device this isn't
enough: anyone with it can still read what's left for your long-term key,
and pose as you. Unlink it, then [change your key](#changing-your-key).

## Changing your key

If you fear your identity key leaked (a lost laptop, a backup in the wrong
hands), change it. Your contacts don't have to pair with you again:

```console
$ cloak identity rotate
Your new identity key: 32ec0fb6...
The old one reads what was sent to it until 2026-12-26, then it's deleted.
Told, from your old key: jo, sam. They keep you as the contact they verified, with a new safety number (`cloak contacts`).
```

On their side, at their next `cloak receive` (or in the app):

```console
$ cloak receive --from alex
alex (just now): before the change
alex changed their key (confirmed by their old one): still your verified contact. New safety number: 47114 88222 03664 78723 75499 86732 45264 30232.
$ cloak contacts
name  safety number
alex  47114 88222 03664 78723 75499 86732 45264 30232  (new key since 2026-12-19: they changed it, confirmed by their old key)
```

- **Each contact, and each group member,** gets the change in their
  mailbox from your old key, with proofs made by both keys. It's taken
  only when it came through their prekeys, so only you (the holder of the
  old key) could have made it, not someone who stole *their* key. Then you
  stay the contact they verified, under the same name, and the same
  member of every group; only the safety number changes. If they can't
  check it that way (they haven't been online for a while), it isn't
  taken: they're told to pair with you again and compare safety numbers.
- **Your linked devices** get the new key the same way, through their
  prekeys only. A device offline for longer than the grace period has to
  be linked again.
- **The grace period**: for 7 days (as long as the relay keeps items, and
  two hours more), your old key still reads what was sent to it, and
  your contacts still read what you left from it; then it's deleted from
  your identity file. One change at a time: you can change it again after
  that.
- **Groups** keep their epoch: your member key changes in each, and your
  device makes itself new group keys, sent to the members before your
  next post.
- **Anyone not reached** (an unreachable relay) is listed: run
  `cloak identity rotate` again within the grace period to tell them.
- What the old key protected stays as it was: someone who already had it
  can still read what they recorded being sent to it (not what went
  through prekeys). From the change on, it opens nothing new, once your
  contacts have the new key.

## Disappearing messages

```console
$ cloak contacts timer sam 1d        # or 1h, 1w, 30m, off
$ cloak contacts timer sam           # show it
$ cloak group timer team 1w          # for a group (also: contacts timer @team 1w)
```

The timer is for both of you (everyone, in a group): sam sees "alex set
messages to disappear after 1 day", and either of you can change it. It
changes only once the change is on its way: if the relay can't be
reached, nothing changes on either side, and the command says so. From
30 seconds to a year. Each message then disappears that long after it was
sent from the history the desktop app keeps (the command line keeps none).
It's a courtesy between people who trust each other, not a defence: it
doesn't reach screenshots, copies, files already saved, or an app that
ignores it.

## Backups

```console
$ cloak backup cloak.backup          # asks for a passphrase (or $CLOAK_PASSPHRASE)
$ cloak restore cloak.backup         # on a new or reinstalled computer
```

The desktop app has the same in Settings → Backup.

The backup holds your identity (and a replaced key, during its grace period), contacts, groups, prekeys, the record of
what you've collected, and timers, in one file encrypted with your
passphrase (age, scrypt). `restore` refuses to replace an identity that's
already there without `--force`. A restored device makes itself new group
keys, sent to the members before its next post, and drops the contacts'
one-time prekeys it had taken (they may have been used since the backup
was made), taking fresh ones before its next item.

Keep the file as safe as the device: with the passphrase, it is you.
Restored on a second computer while the first is still in use, the two
share every key and may read (and delete) what's left for each other. To be
you on two devices, link them instead.

## The relay

The relay passes encrypted messages between two people and keeps
mailboxes. It can't read anything; what it can see is listed in
[security.md](security.md#what-the-relay-sees).

**The hosted relay** at `wss://relay.cloak-rs.com` is the default. It runs
on Cloudflare Workers (Rust compiled to WebAssembly, in
[`relay-worker/`](../relay-worker)), with one Durable Object per channel
and per mailbox. Its limits:

| | Limit |
|---|---|
| An item | 32 MB |
| A mailbox | 64 MB or 100 items; the oldest go first |
| All mailboxes | 4 GB; past it, the biggest mailbox's oldest items go first |
| Kept | 7 days (unfinished uploads: 1 hour) |
| Into one mailbox | 30 items and 64 MB a minute, from everyone together (10 items and 32 MB under load) |
| A live channel | 16 GB and 24 hours (2 GB and 6 hours if opened under load); forgotten when the transfer ends, or after 10 minutes waiting (3 under load) |
| Paired channels | 2000 at once (500 under load) |
| Per caller | nothing: the relay keeps nothing about who connects, not even a hash of the address |

Under load it asks each new connection for proof of work first, which
cloak does without you noticing (a fraction of a second at most on a
laptop). How floods are handled, and what that doesn't stop:
[security.md](security.md#floods). cloak before 0.8 can't do the work,
so under load it's refused with "the relay is over its daily limit: try
again later".

It's on Cloudflare's free plan: past its daily limits it refuses
connections until the next day.

**Your own relay**:

```sh
cloak relay --listen 0.0.0.0:4000          # plain WebSockets
cloak send --relay ws://your.host:4000 FILE
```

Put a TLS proxy (Caddy, nginx) in front for `wss://`, and set
`CLOAK_RELAY=wss://your.host` in a settings file so every command uses it.
`cloak relay` keeps mailboxes in memory (lost when it stops), 1 GB by
default (`--storage MB`), gives a connection 10 seconds to finish its
handshake, and takes at most 4096 connections at once (none counted by
address). Its flood protection is the hosted relay's, from the same code.
Both sides must use the same relay.

Python can run one inside a process: `cloak.run_relay()`.

## How it reaches the relay

Never directly unless you ask, so neither the other person nor the relay
sees your address:

- **With a VPN set up**, through it (any
  [VPN option](cli.md#vpn-options) applies), each mailbox and channel from
  its own endpoint.
- **With no VPN set up, over Tor**, built in (each mailbox on its own
  circuits). The first time, Tor takes a while to start. `--tor` or
  `--tor-over-vpn` asks for Tor with a VPN set up too.
- **Directly** only when asked: `--direct` or `CLOAK_SEND_DIRECT=1`, in
  Python `direct=True`, in the desktop app the setting "Connect to the
  relay directly when no VPN is set up" (off by default). The relay then
  sees your address, never your content.
- If Tor can't be reached, the error says exactly that, and how to opt in
  to a direct connection.
- If your settings exist but can't be decrypted (a locked keychain), it
  doesn't connect at all, rather than guess: unlock them, or pass `--tor`.
- A relay on this machine (`localhost`) is reached directly; nothing
  leaves the machine. Only loopback addresses are used: if `localhost`
  resolves elsewhere, it doesn't connect.
- The desktop app's "Never connect without your VPN" keeps it offline
  without your VPN: not over Tor, not directly.

`cloak doctor` says which way it would go.

## Limits

- Live transfers have no size limit; mailbox items are up to 32 MB.
- Mailboxes are best effort: a full mailbox or relay drops the oldest
  items, and a relay can hold items back. Missing numbers are noticed;
  the newest withheld ones aren't.
- Unlinking a device doesn't take your identity key back from it: after
  unlinking one you don't trust, [change your key](#changing-your-key).
