"""Send Python's HTTP traffic through rotating VPN tunnels, requests-style.

    import cloak

    cloak.get("https://ipinfo.io/ip").text         # like requests.get, via the VPN

    vpn = cloak.Session(country="ch")              # options; one endpoint per site
    vpn.post("https://httpbin.org/post", json={"a": 1})

    session = cloak.mount(requests.Session())      # existing requests code, via the VPN

    with vpn.proxy() as url:                       # a SOCKS5 proxy for other libraries
        httpx.get("https://example.com", proxy=url)

    cloak.fetch("https://example.com/")["content"] # a page as clean Markdown
    cloak.search("rust web frameworks")["results"] # several engines, merged

VPN credentials come from ~/.config/cloak/*.env, environment variables, or
keyword arguments, exactly as for the cloak-curl and cloak-tunnel tools.
"""

from __future__ import annotations

import asyncio
import json as _json
import threading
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
    RefusedUrl,
    RequestError,
    Timeout,
    VpnError,
)

__version__: str = _cloak.__version__

from .e2e import (  # noqa: E402
    Chat,
    contacts,
    forget,
    inbox,
    message,
    pair,
    receive,
    run_relay,
    seal,
    send,
    strip_metadata,
    unseal,
)
from . import agents  # noqa: E402

from .web import ENGINES, Web, afetch, asearch, fetch, search  # noqa: E402

__all__ = [
    "agents",
    "fetch",
    "search",
    "afetch",
    "asearch",
    "Web",
    "ENGINES",
    "send",
    "receive",
    "message",
    "inbox",
    "seal",
    "unseal",
    "strip_metadata",
    "pair",
    "contacts",
    "forget",
    "Chat",
    "run_relay",
    "request",
    "get",
    "head",
    "post",
    "put",
    "patch",
    "delete",
    "options",
    "mount",
    "Pool",
    "Session",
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
    "RefusedUrl",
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
    connection; each site keeps one endpoint while in use (``sticky``, 20
    minutes idle by default; ``sticky=0`` picks anew every time), and new
    sites get the endpoint the strategy picks next.

    Keyword arguments are the command-line tools' VPN options, with ``-``
    written as ``_``: for example ``country="ch"`` or ``["ch", "se"]``,
    ``strategy="random"``, ``sticky=600``, ``ivpn_multihop=True``,
    ``wg_config=["warp=./wgcf-profile.conf"]``,
    ``provider_weight={"ivpn": 2, "proton": 1}``. Run ``cloak-curl --help`` to
    see them all. Anything not given falls back to the environment variables
    and ``~/.config/cloak/*.env`` files.

    Like a ``requests.Session``, a pool keeps cookies the server sets and
    sends them back on later requests (``cookies=False`` turns that off). Keep
    in mind that cookies link your requests together, whichever VPN endpoint
    they leave from. ``reuse_connections=True`` keeps connections open between
    requests (faster, but consecutive requests to a host then share an
    endpoint).

    Requests look like they come from a browser: ``impersonate="chrome"``
    (the default) or ``"firefox"`` copies its TLS handshake, HTTP/2 settings
    and headers, User-Agent included unless ``user_agent`` is given.
    ``impersonate="none"`` sends them as a plain Rust client. The
    ``CLOAK_IMPERSONATE`` environment variable sets the default.
    """

    def __init__(
        self,
        *,
        cookies: bool = True,
        reuse_connections: bool = False,
        user_agent: Optional[str] = None,
        impersonate: Optional[str] = None,
        load_env_files: bool = True,
        **options: Any,
    ):
        if load_env_files:
            for warning in _cloak.load_env_files():
                warnings.warn(warning, stacklevel=2)
        self._inner = _cloak.Pool(
            _flags(options), reuse_connections, user_agent, cookies, impersonate
        )

    @property
    def impersonate(self) -> str:
        """The browser requests look like (``"chrome"``, ``"firefox"``), or
        ``"none"``."""
        return self._inner.impersonate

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

    def options(self, url: str, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, **kwargs)

    def mount(self, session: Any, prefixes: Sequence[str] = ("http://", "https://")) -> Any:
        """Sends a ``requests.Session``'s traffic through this pool. See
        :func:`cloak.mount`."""
        return mount(session, pool=self, prefixes=prefixes)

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


#: ``cloak.Session`` reads like ``requests.Session``: it's a :class:`Pool`.
Session = Pool


# Module-level shortcuts, like requests.get(). They share one default pool,
# built on first use from the environment and ~/.config/cloak/*.env.

_default: Optional[Pool] = None
_default_lock = threading.Lock()


def _default_pool() -> Pool:
    global _default
    with _default_lock:
        if _default is None:
            # Like requests.get(): no cookies carried from one call to the next.
            _default = Pool(cookies=False)
        return _default


def request(method: str, url: str, **kwargs: Any) -> Response:
    """Like ``requests.request``, through the default pool."""
    return _default_pool().request(method, url, **kwargs)


def get(url: str, **kwargs: Any) -> Response:
    return request("GET", url, **kwargs)


def head(url: str, **kwargs: Any) -> Response:
    return request("HEAD", url, **kwargs)


def post(url: str, **kwargs: Any) -> Response:
    return request("POST", url, **kwargs)


def put(url: str, **kwargs: Any) -> Response:
    return request("PUT", url, **kwargs)


def patch(url: str, **kwargs: Any) -> Response:
    return request("PATCH", url, **kwargs)


def delete(url: str, **kwargs: Any) -> Response:
    return request("DELETE", url, **kwargs)


def options(url: str, **kwargs: Any) -> Response:
    return request("OPTIONS", url, **kwargs)


def mount(
    session: Any,
    pool: Optional[Pool] = None,
    prefixes: Sequence[str] = ("http://", "https://"),
) -> Any:
    """Makes a ``requests.Session`` send its HTTP and HTTPS traffic through
    the VPN pool (the default one unless ``pool`` is given), and returns it::

        session = cloak.mount(requests.Session())
        session.get("https://example.com")

    Everything else about the session works as usual: cookies, auth,
    headers, hooks, redirects and ``allow_redirects``. Responses are read
    whole, so ``stream=True`` has no effect. When the pool impersonates a
    browser, the headers requests adds by default (``python-requests``
    User-Agent, Accept, Accept-Encoding, Connection) are left out, so the
    browser's own go instead. VPN errors
    arrive as ``requests.ConnectionError`` / ``requests.Timeout``, with the
    cloak exception (e.g. ``cloak.VpnError``) as their ``__cause__``.
    """
    adapter = _requests_adapter()(pool)
    for prefix in prefixes:
        session.mount(prefix, adapter)
    return session


_adapter_class: Any = None


def _requests_adapter() -> Any:
    """The transport adapter class, built on first use so that requests is
    only needed by those who use it."""
    global _adapter_class
    if _adapter_class is not None:
        return _adapter_class
    try:
        import requests
        from requests.adapters import BaseAdapter
        from requests.structures import CaseInsensitiveDict
        from requests.utils import get_encoding_from_headers
    except ImportError as e:  # pragma: no cover
        raise ImportError("cloak.mount needs requests: pip install requests") from e
    from email.message import Message

    class _Original:
        """Enough of http.client's response for requests' cookie handling."""

        def __init__(self, headers: list):
            self.msg = Message()
            for name, value in headers:
                self.msg[name] = value

    class _Raw:
        def __init__(self, headers: list):
            self._original_response = _Original(headers)

        def release_conn(self) -> None:
            pass

        def close(self) -> None:
            pass

    class CloakAdapter(BaseAdapter):
        def __init__(self, pool: Optional[Pool] = None):
            super().__init__()
            self._pool = pool

        @property
        def pool(self) -> Pool:
            return self._pool or _default_pool()

        def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
            headers = list(request.headers.items())
            if self.pool.impersonate != "none":
                # requests' own defaults would give the browser away.
                defaults = {k.lower(): v for k, v in requests.utils.default_headers().items()}
                headers = [(k, v) for k, v in headers if defaults.get(k.lower()) != v]
            if isinstance(timeout, tuple):
                timeout = sum(t for t in timeout if t is not None) or None
            body = request.body
            if hasattr(body, "read"):
                body = body.read()
            elif body is not None and not isinstance(body, (bytes, str)):
                body = b"".join(c.encode() if isinstance(c, str) else c for c in body)
            try:
                inner = self.pool._inner.request(
                    request.method,
                    request.url,
                    headers,
                    body.encode() if isinstance(body, str) else body,
                    timeout,
                    False,  # requests follows redirects itself, cookies and all
                )
            except Timeout as e:
                raise requests.exceptions.Timeout(str(e), request=request) from e
            except DestinationTimeout as e:
                raise requests.exceptions.ConnectTimeout(str(e), request=request) from e
            except CloakError as e:
                raise requests.exceptions.ConnectionError(str(e), request=request) from e

            response = requests.Response()
            response.status_code = inner.status
            response.reason = inner.reason
            response.url = inner.url
            headers = CaseInsensitiveDict()
            for name, value in inner.headers:
                headers[name] = f"{headers[name]}, {value}" if name in headers else value
            response.headers = headers
            response.encoding = get_encoding_from_headers(headers)
            response._content = inner.content
            response._content_consumed = True
            response.raw = _Raw(inner.headers)
            response.request = request
            response.connection = self
            return response

        def close(self) -> None:
            pass

    _adapter_class = CloakAdapter
    return CloakAdapter
