"""End-to-end encrypted transfers, chat and contacts, against a relay run
in this process (no network, no VPN needed)."""

import os
import queue
import subprocess
import sys
import threading

import pytest

import cloak


@pytest.fixture(scope="module")
def relay():
    return cloak.run_relay("127.0.0.1:0")


@pytest.fixture(autouse=True)
def own_config(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOAK_CONFIG_DIR", str(tmp_path / "config"))


def in_thread(fn, *args, **kwargs):
    """Runs fn in a thread; returns a function giving its result (or raising)."""
    out = queue.Queue()

    def run():
        try:
            out.put((True, fn(*args, **kwargs)))
        except BaseException as e:  # noqa: BLE001
            out.put((False, e))

    threading.Thread(target=run, daemon=True).start()

    def result():
        ok, value = out.get(timeout=60)
        if not ok:
            raise value
        return value

    return result


def code_from(codes):
    return codes.get(timeout=30)


def test_bytes(relay):
    codes = queue.Queue()
    sent = in_thread(cloak.send, b"secret bytes", name="note.txt", on_code=codes.put, relay=relay, direct=True)
    got = cloak.receive(code_from(codes), as_bytes=True, relay=relay, direct=True)
    sent()
    assert got == b"secret bytes"


def test_file_to_a_path(relay, tmp_path):
    src = tmp_path / "report.txt"
    src.write_bytes(b"line\n" * 1000)
    codes = queue.Queue()
    sent = in_thread(cloak.send, src, on_code=codes.put, relay=relay, direct=True)
    path = cloak.receive(code_from(codes), output=tmp_path / "copy.txt", relay=relay, direct=True)
    sent()
    assert path == tmp_path / "copy.txt"
    assert path.read_bytes() == src.read_bytes()


def test_wrong_code(relay):
    codes = queue.Queue()
    sent = in_thread(cloak.send, b"x", on_code=codes.put, relay=relay, direct=True)
    code = code_from(codes)
    channel = code.split("-")[0]
    with pytest.raises(cloak.CloakError, match="don't match"):
        cloak.receive(f"{channel}-acid-acorn", relay=relay, direct=True)
    # A wrong code doesn't end the transfer: the right one still works
    # (a code takes 3 tries, each one guess at the words).
    assert cloak.receive(code, as_bytes=True, relay=relay, direct=True) == b"x"
    sent()


def test_chat(relay):
    codes = queue.Queue()
    host = in_thread(cloak.Chat.start, on_code=codes.put, relay=relay, direct=True)
    guest = cloak.Chat.join(code_from(codes), relay=relay, direct=True)
    host = host()
    host.send("hello from the host")
    assert guest.recv(timeout=10) == b"hello from the host"
    guest.send(b"\x00binary\xff")
    assert host.recv(timeout=10) == b"\x00binary\xff"
    with pytest.raises(cloak.Timeout):
        host.recv(timeout=0.2)
    guest.send("bye")
    guest.close()
    assert list(host) == [b"bye"]
    host.close()


OTHER_SIDE = """
import sys, cloak
relay, code = sys.argv[1], sys.argv[2]
print(cloak.pair(code, name="alex", relay=relay, direct=True), flush=True)
print(cloak.receive(from_="alex", as_bytes=True, relay=relay, direct=True).decode(), flush=True)
"""


def test_pair_then_send_by_name(relay, tmp_path):
    codes = queue.Queue()
    paired = in_thread(cloak.pair, name="sam", on_code=codes.put, relay=relay, direct=True)
    code = code_from(codes)
    env = dict(os.environ, CLOAK_CONFIG_DIR=str(tmp_path / "sam"))
    sam = subprocess.Popen(
        [sys.executable, "-c", OTHER_SIDE, relay, code], env=env, stdout=subprocess.PIPE, text=True
    )
    mine = paired()
    assert [c["name"] for c in cloak.contacts()] == ["sam"]
    cloak.send(b"no code needed", name="m.txt", to="sam", relay=relay, direct=True)
    out, _ = sam.communicate(timeout=60)
    theirs, message = out.strip().splitlines()
    assert theirs == mine, "safety numbers differ"
    assert message == "no code needed"
    assert cloak.forget("sam") and not cloak.contacts()


OFFLINE_SAM = """
import sys, cloak
relay, code = sys.argv[1], sys.argv[2]
cloak.pair(code, name="alex", relay=relay, direct=True)
"""


def test_offline_mailbox(relay, tmp_path):
    codes = queue.Queue()
    paired = in_thread(cloak.pair, name="sam", on_code=codes.put, relay=relay, direct=True)
    env = dict(os.environ, CLOAK_CONFIG_DIR=str(tmp_path / "sam"))
    subprocess.run([sys.executable, "-c", OFFLINE_SAM, relay, code_from(codes)], env=env, check=True, timeout=60)
    paired()
    # sam is offline: both wait in sam's mailbox.
    assert cloak.send(b"left for you", name="note.txt", to="sam", relay=relay, direct=True) is False
    cloak.message("sam", "call me", relay=relay, direct=True)
    collect = f"""
import json, cloak
items = cloak.inbox(relay={relay!r}, direct=True, folder={str(tmp_path)!r})
print(json.dumps([{{k: v for k, v in i.items() if k != "at"}} for i in items]))
"""
    out = subprocess.run([sys.executable, "-c", collect], env=env, capture_output=True, text=True, timeout=60, check=True)
    items = __import__("json").loads(out.stdout)
    assert [i["kind"] for i in items] == ["file", "message"]
    assert items[0]["from"] == "alex" and items[0]["name"] == "note.txt"
    assert open(items[0]["path"], "rb").read() == b"left for you"
    assert items[1]["text"] == "call me"


def test_seal_and_unseal(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOAK_CONFIG_DIR", str(tmp_path / "me"))
    sealed = cloak.seal(b"for me only", to="me")
    assert sealed.startswith(b"age-encryption.org/v1\n")
    assert cloak.unseal(sealed) == b"for me only"
    locked = cloak.seal(b"anyone with it", passphrase="correct horse")
    assert cloak.unseal(locked, passphrase="correct horse") == b"anyone with it"
    with pytest.raises(cloak.ConfigError, match="wrong passphrase"):
        cloak.unseal(locked, passphrase="nope")
    monkeypatch.setenv("CLOAK_CONFIG_DIR", str(tmp_path / "someone else"))
    with pytest.raises(cloak.ConfigError, match="wasn't sealed for you"):
        cloak.unseal(sealed)


def test_everything_is_exported():
    import typing

    from cloak import e2e

    for name in e2e.__all__:
        assert hasattr(e2e, name), name
        assert getattr(cloak, name) is getattr(e2e, name), name
    assert {"seal", "unseal"} <= set(e2e.__all__)
    # The annotations resolve (every name in them is imported).
    for name in e2e.__all__:
        obj = getattr(e2e, name)
        if callable(obj) and not isinstance(obj, type):
            typing.get_type_hints(obj)
