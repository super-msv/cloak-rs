"""Send Python's HTTP traffic through rotating VPN tunnels.

    import cloak

    vpn = cloak.Pool(country="ch")
    print(vpn.get("https://ipinfo.io/ip").text)   # a new VPN endpoint per request

    with vpn.proxy() as url:                       # a SOCKS5 proxy for other libraries
        requests.get("https://example.com", proxies={"https": url})

VPN credentials come from ~/.config/cloak/*.env, environment variables, or
keyword arguments, exactly as for the cloak-curl and cloak-tunnel tools.
"""

from __future__ import annotations

import asyncio
import json as _json
import warnings
from typing import Any, Iterable, Mapping, Optional, Sequence, Union
from urllib.parse import urlencode, urlsplit, urlunsplit

from . import _cloak
from ._cloak import (
    CloakError,
    ConfigError,
    ConnectionRefused,
    DestinationError,
    DestinationTimeout,
    NameNotFound,
    RequestError,
    Timeout,
    VpnError,
)

__version__: str = _cloak.__version__

__all__ = [
    "Pool",
    "Response",
    "Proxy",
    "HTTPError",
    "CloakError",
    "ConfigError",
    "VpnError",
    "DestinationError",
    "NameNotFound",
    "ConnectionRefused",
    "DestinationTimeout",
    "Timeout",
    "RequestError",
]

Headers = Union[Mapping[str, str], Iterable[tuple]]
Params = Union[Mapping[str, Any], Iterable[tuple], str]


class HTTPError(CloakError):
    """Raised by :meth:`Response.raise_for_status` for 4xx and 5xx answers."""

    def __init__(self, message: str, response: "Response"):
        super().__init__(message)
        self.response = response


class Response:
    """A complete HTTP response, read into memory."""

    __slots__ = ("_inner", "_headers")

    def __init__(self, inner: "_cloak.Response"):
        self._inner = inner
        self._headers: Optional[dict] = None

    @property
    def status_code(self) -> int:
        return self._inner.status

    @property
    def reason(self) -> str:
        return self._inner.reason

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    @property
    def url(self) -> str:
        """The final URL, after redirects."""
        return self._inner.url

    @property
    def headers(self) -> dict:
        """Response headers, keys lowercased. Repeated headers are joined with ", "."""
        if self._headers is None:
            merged: dict = {}
            for name, value in self._inner.headers:
                merged[name] = f"{merged[name]}, {value}" if name in merged else value
            self._headers = merged
        return self._headers

    @property
    def content(self) -> bytes:
        return self._inner.content

    @property
    def encoding(self) -> str:
        content_type = self.headers.get("content-type", "")
        for part in content_type.split(";")[1:]:
            key, _, value = part.strip().partition("=")
            if key.lower() == "charset" and value:
                return value.strip('"')
        return "utf-8"

    @property
    def text(self) -> str:
        try:
            return self.content.decode(self.encoding, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return _json.loads(self.content, **kwargs)

    def raise_for_status(self) -> "Response":
        if not self.ok:
            raise HTTPError(f"{self.status_code} {self.reason} for {self.url}", self)
        return self

    def __repr__(self) -> str:
        return f"<cloak.Response [{self.status_code}]>"


class Proxy:
    """A local SOCKS5 proxy into the pool. Use it as a context manager, or
    call :meth:`close`. ``url`` carries random credentials and uses remote DNS
    (``socks5h://``), so host names are resolved inside the VPN.

    With requests: ``pip install "requests[socks]"``, then
    ``requests.get(u, proxies={"http": proxy.url, "https": proxy.url})``.
    With httpx: ``pip install "httpx[socks]"``, then
    ``httpx.Client(proxy=proxy.url)``.
    """

    __slots__ = ("_inner",)

    def __init__(self, inner: "_cloak.Proxy"):
        self._inner = inner

    @property
    def url(self) -> str:
        return self._inner.url

    @property
    def closed(self) -> bool:
        return self._inner.closed

    def close(self) -> None:
        self._inner.close()

    def __enter__(self) -> str:
        return self.url

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"<cloak.Proxy {state}>"


def _flags(options: Mapping[str, Any]) -> list:
    """Keyword arguments as command-line options: ``ivpn_key="..."`` becomes
    ``--ivpn-key=...``; ``True`` is a bare flag; lists are comma-separated,
    except ``wg_config``, which repeats."""
    args = []
    for name, value in options.items():
        if value is None or value is False:
            continue
        flag = "--" + name.replace("_", "-")
        if value is True:
            args.append(flag)
        elif isinstance(value, (list, tuple, set)):
            items = [str(v) for v in value]
            if name == "wg_config":
                args.extend(f"{flag}={item}" for item in items)
            elif name == "provider_weight" and isinstance(value, Mapping):
                args.append(f"{flag}=" + ",".join(f"{k}={v}" for k, v in value.items()))
            elif items:
                args.append(f"{flag}=" + ",".join(items))
        elif isinstance(value, Mapping) and name == "provider_weight":
            args.append(f"{flag}=" + ",".join(f"{k}={v}" for k, v in value.items()))
        else:
            args.append(f"{flag}={value}")
    return args


def _with_params(url: str, params: Optional[Params]) -> str:
    if not params:
        return url
    query = params if isinstance(params, str) else urlencode(params, doseq=True)
    parts = urlsplit(url)
    joined = f"{parts.query}&{query}" if parts.query else query
    return urlunsplit(parts._replace(query=joined))


class Pool:
    """A pool of VPN endpoints. Every request (by default) opens a new
    connection, through the endpoint the strategy picks next.

    Keyword arguments are the command-line tools' VPN options, with ``-``
    written as ``_``: for example ``country="ch"`` or ``["ch", "se"]``,
    ``strategy="random"``, ``sticky=600``, ``ivpn_multihop=True``,
    ``wg_config=["warp=./wgcf-profile.conf"]``,
    ``provider_weight={"ivpn": 2, "proton": 1}``. Run ``cloak-curl --help`` to
    see them all. Anything not given falls back to the environment variables
    and ``~/.config/cloak/*.env`` files.

    ``reuse_connections=True`` keeps connections open between requests (faster,
    but consecutive requests to a host then share an endpoint).
    """

    def __init__(
        self,
        *,
        reuse_connections: bool = False,
        user_agent: Optional[str] = None,
        load_env_files: bool = True,
        **options: Any,
    ):
        if load_env_files:
            for warning in _cloak.load_env_files():
                warnings.warn(warning, stacklevel=2)
        self._inner = _cloak.Pool(_flags(options), reuse_connections, user_agent)

    @property
    def endpoints(self) -> list:
        """The endpoints in the pool: dicts with provider, name, country,
        city and server."""
        return self._inner.endpoints()

    def proxy(self, port: int = 0) -> Proxy:
        """Starts a local SOCKS5 proxy into the pool (port 0: any free one)."""
        return Proxy(self._inner.proxy(port))

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Params] = None,
        headers: Optional[Headers] = None,
        data: Union[bytes, str, Mapping[str, Any], None] = None,
        json: Any = None,
        timeout: Optional[float] = None,
    ) -> Response:
        """Sends a request and reads the whole response. Redirects are
        followed. ``data`` may be bytes, text or a dict (sent as a form)."""
        header_list = list(headers.items() if isinstance(headers, Mapping) else headers or [])
        names = {name.lower() for name, _ in header_list}
        body: Optional[bytes] = None
        if json is not None:
            body = _json.dumps(json).encode()
            if "content-type" not in names:
                header_list.append(("content-type", "application/json"))
        elif isinstance(data, Mapping):
            body = urlencode(data, doseq=True).encode()
            if "content-type" not in names:
                header_list.append(("content-type", "application/x-www-form-urlencoded"))
        elif isinstance(data, str):
            body = data.encode()
        elif data is not None:
            body = bytes(data)
        inner = self._inner.request(
            method, _with_params(url, params), header_list, body, timeout
        )
        return Response(inner)

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> Response:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Response:
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        return self.request("DELETE", url, **kwargs)

    # asyncio versions. The network work runs in Rust without holding the
    # GIL, so many of these can be in flight at once.

    async def arequest(self, method: str, url: str, **kwargs: Any) -> Response:
        return await asyncio.to_thread(self.request, method, url, **kwargs)

    async def aget(self, url: str, **kwargs: Any) -> Response:
        return await self.arequest("GET", url, **kwargs)

    async def apost(self, url: str, **kwargs: Any) -> Response:
        return await self.arequest("POST", url, **kwargs)

    def __repr__(self) -> str:
        return f"<cloak.Pool {len(self.endpoints)} endpoints>"
