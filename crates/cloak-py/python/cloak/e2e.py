"""End-to-end encrypted transfers and chat between two people, with a short
code or with a contact you've paired with. Only the two of you can read
what's sent: the relay in the middle passes encrypted bytes, and through the
VPN (when one is set up) nobody sees anyone's address.

    import cloak

    # Sender: a file, a folder, or bytes.
    cloak.send("report.pdf", on_code=lambda code: print("tell them:", code))

    # Receiver, elsewhere.
    path = cloak.receive("7-otter-tulip")               # saved here
    data = cloak.receive("7-otter-tulip", as_bytes=True)

    # Pair once, then no codes.
    cloak.pair(name="sam", on_code=print)                  # they: cloak.pair("CODE", name="alex")
    cloak.send(b"hi", name="note.txt", to="sam")           # they: cloak.receive(from_="alex")

    # Contacts who are offline: it waits in their mailbox (7 days).
    cloak.message("sam", "call me")
    for item in cloak.inbox():                             # sam, later
        print(item["from"], item.get("text") or item.get("path"))

    with cloak.Chat.start(on_code=print) as chat:          # they: cloak.Chat.join("CODE")
        chat.send("hello")
        for message in chat:                               # bytes, until they leave
            print(message.decode())

VPN options are the same keyword arguments as for cloak.Session; with none
set up, the relay is reached over Tor (so it never sees your address).
`relay=` picks another relay; `direct=True` (or CLOAK_SEND_DIRECT=1) connects
to it directly instead of through the VPN or Tor, and it then sees your
address (never your content).
"""

from __future__ import annotations

import os
import sys
import warnings
from pathlib import Path
from typing import Any, Callable, Iterator, List, Optional, Sequence, Union

from . import _cloak

__all__ = [
    "send", "receive", "message", "seal", "unseal", "inbox", "pair", "contacts", "forget", "Chat",
    "run_relay",
]

OnCode = Callable[[str], Any]


def _default_on_code(kind: str) -> OnCode:
    def show(code: str) -> None:
        print(f"On the other side: cloak {kind} {code}", file=sys.stderr)

    return show


def _vpn_args(vpn: dict) -> list:
    from . import _flags

    for warning in _cloak.load_env_files():
        warnings.warn(warning, stacklevel=3)
    return _flags(vpn)


def send(
    what: Union[str, os.PathLike, bytes],
    *,
    to: Optional[str] = None,
    name: Optional[str] = None,
    on_code: Optional[OnCode] = None,
    wait: bool = False,
    relay: Optional[str] = None,
    direct: bool = False,
    keep_metadata: bool = False,
    **vpn: Any,
) -> bool:
    """Send a file or folder (a path) or bytes (named `name`). With a code,
    `on_code` gets the code to pass on (printed by default), and it returns
    once the other side has it, checksum verified. With `to`, to a contact:
    straight to them if they're waiting for it, otherwise left in their
    mailbox on the relay (up to 32 MB, kept 7 days), unless `wait` (then it
    waits for them). Returns True if it was delivered live, False if left.
    Mailboxes are best effort: when one, or the relay, runs out of room, the
    oldest items are dropped first.

    Metadata is removed from a copy first (GPS position and camera from
    photos, author and software from PDFs and office files; a folder goes
    without its files' times and permissions): `strip_metadata()` shows
    what. `keep_metadata=True` sends it as it is."""
    if isinstance(what, (bytes, bytearray, memoryview)):
        path, data = None, bytes(what)
    else:
        path, data = os.fspath(what), None
    if to is None and on_code is None:
        on_code = _default_on_code("receive")
    return _cloak.e2e_send(
        _vpn_args(vpn), relay, direct, path, data, name, to, on_code, wait, keep_metadata
    )


def strip_metadata(data: bytes, name: Optional[str] = None) -> "tuple[bytes, Optional[str]]":
    """What send() and seal() do to `data` (named `name`, which says what an
    office file is): returns the stripped bytes, and a line saying what was
    removed ("photo.jpg: removed GPS position, camera"), or why it wasn't
    (audio and video), or None. Raises ConfigError for a damaged file of a
    kind that's stripped."""
    return _cloak.e2e_strip(bytes(data), name)


def message(
    to: str, text: str, *, relay: Optional[str] = None, direct: bool = False, **vpn: Any
) -> None:
    """Leave a message in a contact's mailbox, for them to collect with
    inbox() (or `cloak receive` / `cloak chat`)."""
    _cloak.e2e_message(_vpn_args(vpn), relay, direct, to, text)


def seal(
    data: bytes,
    to: Union[str, Sequence[str], None] = None,
    *,
    passphrase: Optional[str] = None,
    name: Optional[str] = None,
    keep_metadata: bool = False,
) -> bytes:
    """Encrypt `data` so only these contacts can open it (names, "me", or
    age1... keys), or anyone with `passphrase`. Returns the bytes of a
    standard age file, to send any way you like; unseal() (or `cloak open`,
    or the age tool) opens it. Metadata is removed first, as by
    strip_metadata() (`name` says what an office file is), unless
    `keep_metadata=True`."""
    names = [to] if isinstance(to, str) else list(to or [])
    return _cloak.e2e_seal(bytes(data), names, passphrase, name, keep_metadata)


def unseal(data: bytes, *, passphrase: Optional[str] = None) -> bytes:
    """Open what seal() (or `cloak seal`, or the age tool) sealed for you,
    or with `passphrase`. Raises ConfigError if it wasn't for you, the
    passphrase is wrong, or it was changed."""
    return _cloak.e2e_unseal(bytes(data), passphrase)


def inbox(
    from_: Optional[str] = None,
    *,
    folder: Union[str, os.PathLike, None] = None,
    as_bytes: bool = False,
    max_bytes: int = 1 << 30,
    relay: Optional[str] = None,
    direct: bool = False,
    **vpn: Any,
) -> List[dict]:
    """Collect what contacts (all, or `from_`) left in your mailboxes, oldest
    first. Each item is a dict with "from", "kind" ("message", "file",
    "folder" or "stream"), "name", "at" (Unix time), "forward_secret" (False
    when it was sent before you'd left them prekeys), "sender_verified" (False
    when it didn't come through your prekeys, so whoever has your identity key
    could have made it), and "text" (messages),
    "data" (streams, and files with `as_bytes`) or "path" (files and folders,
    saved in `folder`, default here, never overwriting)."""
    return _cloak.e2e_inbox(
        _vpn_args(vpn),
        relay,
        direct,
        from_,
        None if folder is None else os.fspath(folder),
        as_bytes,
        max_bytes,
    )


def receive(
    code: Optional[str] = None,
    *,
    from_: Optional[str] = None,
    output: Union[str, os.PathLike, None] = None,
    as_bytes: bool = False,
    max_bytes: int = 1 << 30,
    relay: Optional[str] = None,
    direct: bool = False,
    **vpn: Any,
) -> Union[Path, bytes]:
    """Receive with a `code`, or from a contact (`from_`). Returns the saved
    path (at `output`, or under its own name here; never overwriting), or the
    content as bytes with `as_bytes` (up to `max_bytes`; also for streams)."""
    got = _cloak.e2e_receive(
        _vpn_args(vpn),
        relay,
        direct,
        code,
        from_,
        None if output is None else os.fspath(output),
        as_bytes,
        max_bytes,
    )
    return got if isinstance(got, bytes) else Path(got)


def pair(
    code: Optional[str] = None,
    *,
    name: str,
    on_code: Optional[OnCode] = None,
    relay: Optional[str] = None,
    direct: bool = False,
    **vpn: Any,
) -> str:
    """Pair with someone and save them as `name`: without a code, `on_code`
    gets one for them (they call pair(code, ...)). Returns the safety number,
    the same on both sides: compare it with them once."""
    if code is None and on_code is None:
        on_code = _default_on_code("pair")
    return _cloak.e2e_pair(_vpn_args(vpn), relay, direct, name, code, on_code)


def contacts() -> List[dict]:
    """Who you've paired with: [{"name": ..., "safety_number": ...}]."""
    return [{"name": n, "safety_number": s} for n, s in _cloak.e2e_contacts()]


def forget(name: str) -> bool:
    """Remove a contact. Whether there was one."""
    return _cloak.e2e_forget(name)


class Chat:
    """An end-to-end encrypted conversation: messages (bytes or str, up to
    64 KB each) both ways, in order. Iterate for incoming messages (bytes)
    until the other side leaves; close() (or the with block) leaves."""

    def __init__(self, inner: "_cloak.Chat"):
        self._inner = inner

    @classmethod
    def start(
        cls,
        *,
        on_code: Optional[OnCode] = None,
        relay: Optional[str] = None,
        direct: bool = False,
        **vpn: Any,
    ) -> "Chat":
        """A new chat: `on_code` gets the code for the other side (printed
        by default); returns once they've joined."""
        on_code = on_code or _default_on_code("chat")
        return cls(_cloak.e2e_chat(_vpn_args(vpn), relay, direct, None, None, on_code))

    @classmethod
    def join(cls, code: str, *, relay: Optional[str] = None, direct: bool = False, **vpn: Any) -> "Chat":
        """Joins the chat with this code."""
        return cls(_cloak.e2e_chat(_vpn_args(vpn), relay, direct, code, None, None))

    @classmethod
    def with_contact(
        cls, name: str, *, relay: Optional[str] = None, direct: bool = False, **vpn: Any
    ) -> "Chat":
        """A chat with a contact: both sides call this; whoever's first waits."""
        return cls(_cloak.e2e_chat(_vpn_args(vpn), relay, direct, None, name, None))

    def send(self, message: Union[str, bytes]) -> None:
        if isinstance(message, str):
            message = message.encode()
        self._inner.send(bytes(message))

    def recv(self, timeout: Optional[float] = None) -> Optional[bytes]:
        """The next message, or None once the other side has left. Raises
        cloak.Timeout after `timeout` seconds."""
        return self._inner.recv(timeout)

    def __iter__(self) -> Iterator[bytes]:
        while True:
            message = self.recv()
            if message is None:
                return
            yield message

    def close(self) -> None:
        self._inner.close()

    def __enter__(self) -> "Chat":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def run_relay(listen: str = "127.0.0.1:0") -> str:
    """Run a relay in the background of this process (like `cloak relay`);
    returns its address for `relay=`."""
    return _cloak.e2e_relay(listen)
