"""Tools for agents (MCP clients, coding agents) that keep to cloak's rules (cloak-agents).

    from cloak import agents

    # Every agent tool, inside the agent's policy, as an MCP client sees them.
    tools = agents.Tools("coder", tools="memory,seal", confirm=lambda q: input(q + " [y/N] ") == "y")
    tools.call("memory_note", text="the release steps are in RELEASING.md")
    hits = tools.call("memory_search", query="release")["hits"]

    # Your own requests, checked and logged like the tools' own.
    egress = agents.Egress("coder")
    permit = egress.check("https://docs.rs/tokio")    # raises agents.Refused
    ...                                               # make it, via egress.route
    permit.finish(bytes=12_345)

    agents.log(agent="coder", since="1h")             # the encrypted audit log
    agents.guard(url="https://x.example/?k=AKIA...")  # secrets on their way out
    agents.add_secret("github", value, hosts=["api.github.com"], prefix="Bearer ")
    agents.scrub(text)                                # credential values taken out
    mem = agents.Memory("coder")                      # encrypted memory, with provenance

Profiles (what each agent may reach, budgets, routes, who it may send to)
are shared with `cloak agent profile` and `cloak mcp`; everything is kept
encrypted in cloak's settings folder.
"""

from __future__ import annotations

import json as _json
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import _cloak
from ._cloak import Refused

__all__ = [
    "Tools",
    "Egress",
    "Permit",
    "Memory",
    "Refused",
    "log",
    "guard",
    "profile",
    "set_profile",
    "add_secret",
    "secrets",
    "remove_secret",
    "secret_header",
    "scrub",
]

Confirm = Callable[[str], bool]


class Tools:
    """An agent session and its tools: the same tools, schemas and policy
    as `cloak mcp`. `tools` names the groups ("web,send,seal,open,memory,
    secrets", "all" or "default"); `confirm(question) -> bool` is asked
    before risky actions (without it, they're refused)."""

    def __init__(self, agent: str = "default", *, tools: str = "default", confirm: Optional[Confirm] = None):
        self._inner = _cloak.AgentTools(agent, tools, confirm)

    def list(self) -> List[Dict[str, Any]]:
        """The tools, as MCP's tools/list describes them."""
        return _json.loads(self._inner.list())

    def call(self, name: str, args: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        """Runs a tool; returns its result. Raises Refused when the policy
        (or the user) says no, ConfigError for bad arguments."""
        merged = dict(args or {}, **kwargs)
        return _json.loads(self._inner.call(name, _json.dumps(merged)))

    def session(self) -> Dict[str, Any]:
        """The session's ID, what it used, and whether it read untrusted content."""
        return _json.loads(self._inner.session())

    def taint(self, source: str) -> None:
        """Marks the session as having read untrusted content from `source`."""
        self._inner.taint(source)

    def note_given(self, text: str) -> None:
        """URLs in `text` came from the user: they aren't treated as new hosts."""
        self._inner.note_given(text)


Permit = _cloak.AgentPermit


class Egress:
    """An agent session's egress policy, for requests your own code makes:
    check() before each one, then finish() the permit with the bytes moved.
    Requests go by `route` ("vpn", "vpn:ch", "tor"): the profile's, never
    straight from this machine unless the profile allows "direct"."""

    def __init__(self, agent: str = "default", *, confirm: Optional[Confirm] = None):
        self._inner = _cloak.AgentEgress(agent, confirm)

    @property
    def route(self) -> str:
        return self._inner.route

    def check(self, url: str, method: str = "GET", tool: str = "python") -> "_cloak.AgentPermit":
        """Leave for one request; raises Refused."""
        return self._inner.check(url, method, tool)

    def taint(self, source: str) -> None:
        self._inner.taint(source)

    def scrub(self, text: str) -> str:
        return self._inner.scrub(text)


class Memory:
    """An agent's encrypted memory: values by key, and notes, each with
    where it came from (source "user", "tool" or "web": untrusted)."""

    def __init__(self, agent: str = "default"):
        self._inner = _cloak.AgentMemory(agent)

    def put(self, key: str, value: str, *, source: str = "user", source_url: Optional[str] = None,
            ttl: Optional[str] = None) -> Dict[str, Any]:
        return _json.loads(self._inner.put(key, value, source, source_url, ttl))

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        got = self._inner.get(key)
        return None if got is None else _json.loads(got)

    def note(self, text: str, *, tags: Sequence[str] = (), source: str = "user",
             source_url: Optional[str] = None, ttl: Optional[str] = None) -> Dict[str, Any]:
        return _json.loads(self._inner.note(text, list(tags), source, source_url, ttl))

    def search(self, query: str, limit: int = 10) -> List[Dict[str, Any]]:
        return _json.loads(self._inner.search(query, limit))

    def list(self) -> List[Dict[str, Any]]:
        return _json.loads(self._inner.list())

    def remove(self, key_or_id: str) -> bool:
        return self._inner.remove(key_or_id)

    def clear(self) -> int:
        return self._inner.clear()


def log(*, agent: Optional[str] = None, since: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    """The audit log's records, oldest first. `since`: "1h", "7d" or a date.
    Signs of tampering are raised as warnings."""
    got = _json.loads(_cloak.agents_log(agent, since, limit))
    if got["problems"]:
        import warnings

        for p in got["problems"]:
            warnings.warn(f"audit log: {p}", stacklevel=2)
    return got["entries"]


def guard(*, url: Optional[str] = None, text: Optional[str] = None) -> List[Dict[str, str]]:
    """What looks like a secret in `url` or `text`: [{"severity": "block"|"ask", "what": ...}]."""
    return _json.loads(_cloak.agents_guard(url, text))


def profile(agent: str) -> Dict[str, Any]:
    """An agent's profile (the default one if it has none)."""
    return _json.loads(_cloak.agents_profile(agent))


def set_profile(agent: str, profile: Dict[str, Any]) -> None:
    """Sets an agent's profile; missing fields take the defaults."""
    _cloak.agents_set_profile(agent, _json.dumps(profile))


def add_secret(name: str, value: str, *, hosts: Sequence[str], header: str = "Authorization",
               prefix: str = "", methods: Sequence[str] = ("GET",), agents: Sequence[str] = ()) -> None:
    """Keeps a credential in the vault, bound to these hosts, header and methods."""
    _cloak.agents_secret_add(name, value, list(hosts), header, prefix, list(methods), list(agents))


def secrets() -> List[Dict[str, Any]]:
    """The credentials, without their values."""
    return _json.loads(_cloak.agents_secret_list())


def remove_secret(name: str) -> bool:
    return _cloak.agents_secret_remove(name)


def secret_header(name: str, url: str, method: str = "GET", agent: str = "default") -> Tuple[str, str]:
    """(header, value) for a request, if the credential is bound to its
    host, method and agent; raises Refused otherwise. Call it again for each
    redirect. For your code, never for the agent to see."""
    return _cloak.agents_secret_header(name, url, method, agent)


def scrub(text: str) -> str:
    """`text` with every known credential's value replaced."""
    return _cloak.agents_scrub(text)
