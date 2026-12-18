"""Tests for the cloak Python package.

The offline tests need no VPN account. The live ones run only with
CLOAK_LIVE=1 and use your real VPN credentials (~/.config/cloak/*.env).
"""

import asyncio
import os
import socket

import pytest

import cloak
from cloak import _flags

LIVE = os.environ.get("CLOAK_LIVE") == "1"
live = pytest.mark.skipif(not LIVE, reason="set CLOAK_LIVE=1 to use real VPN credentials")


@pytest.fixture
def no_credentials(monkeypatch, tmp_path):
    """No VPN settings from the environment or the user's env files."""
    for name in list(os.environ):
        if name.startswith(("CLOAK_", "IVPN_", "PROTON_", "MULLVAD_", "NORDVPN_", "SURFSHARK_",
                            "WINDSCRIBE_", "AIRVPN_", "OVPN_", "AZIREVPN_", "PIA_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("CLOAK_CONFIG_DIR", str(tmp_path / "none"))


def test_keyword_arguments_become_options():
    assert _flags({"country": ["ch", "se"], "sticky": 600, "ivpn_multihop": True}) == [
        "--country=ch,se",
        "--sticky=600",
        "--ivpn-multihop",
    ]
    assert _flags({"wg_config": ["a=x.conf", "y.conf"], "no_shuffle": False, "x": None}) == [
        "--wg-config=a=x.conf",
        "--wg-config=y.conf",
    ]
    assert _flags({"provider_weight": {"ivpn": 2, "proton": 1}}) == [
        "--provider-weight=ivpn=2,proton=1"
    ]


def test_no_vpn_configured(no_credentials):
    with pytest.raises(cloak.ConfigError, match="no VPN configured"):
        cloak.Pool()


def test_unknown_option(no_credentials):
    with pytest.raises(cloak.ConfigError, match="unexpected argument"):
        cloak.Pool(colour="blue")


def test_errors_form_a_hierarchy():
    assert issubclass(cloak.VpnError, cloak.CloakError)
    assert issubclass(cloak.NameNotFound, cloak.DestinationError)
    assert issubclass(cloak.HTTPError, cloak.CloakError)


def test_dead_server_is_a_vpn_error(no_credentials, tmp_path):
    # A WireGuard config pointing at a UDP port where nothing answers.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        conf = tmp_path / "dead.conf"
        conf.write_text(
            "[Interface]\n"
            "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
            "Address = 10.0.0.2/32\nDNS = 10.0.0.1\n\n"
            "[Peer]\n"
            "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
            f"Endpoint = 127.0.0.1:{port}\nAllowedIPs = 0.0.0.0/0\n"
        )
        for browser in ["chrome", "none"]:
            pool = cloak.Pool(wg_config=[f"dead={conf}"], impersonate=browser)
            assert [e["provider"] for e in pool.endpoints] == ["dead"]
            with pytest.raises(cloak.VpnError):
                pool.get("http://example.com/", timeout=60)


def test_impersonate_option(no_credentials, tmp_path, monkeypatch):
    conf = tmp_path / "wg.conf"
    conf.write_text(
        "[Interface]\n"
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "Address = 10.0.0.2/32\n\n"
        "[Peer]\n"
        "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = 127.0.0.1:9\nAllowedIPs = 0.0.0.0/0\n"
    )
    wg = [f"wg={conf}"]
    assert cloak.Pool(wg_config=wg).impersonate == "chrome"
    assert cloak.Pool(wg_config=wg, impersonate="firefox").impersonate == "firefox"
    assert cloak.Pool(wg_config=wg, impersonate="none").impersonate == "none"
    monkeypatch.setenv("CLOAK_IMPERSONATE", "firefox")
    assert cloak.Pool(wg_config=wg).impersonate == "firefox"
    with pytest.raises(cloak.ConfigError, match="unknown browser"):
        cloak.Pool(wg_config=wg, impersonate="netscape")


@live
def test_live_requests_and_country():
    pool = cloak.Pool(country="ch")
    r = pool.get("https://ipinfo.io/json")
    r.raise_for_status()
    assert r.json()["country"] == "CH"
    assert r.headers["content-type"].startswith("application/json")


@live
def test_live_destination_errors():
    pool = cloak.Pool()
    with pytest.raises(cloak.NameNotFound):
        pool.get("https://no-such-host-zzq.example.invalid/")
    with pytest.raises(cloak.HTTPError):
        pool.get("https://httpbin.org/status/404").raise_for_status()


@live
def test_live_async_requests_run_concurrently():
    pool = cloak.Pool()

    async def main():
        return await asyncio.gather(*(pool.aget("https://ipinfo.io/ip") for _ in range(4)))

    responses = asyncio.run(main())
    assert all(r.ok for r in responses)


@live
def test_live_proxy_for_other_libraries():
    pool = cloak.Pool(country="ch")
    with pool.proxy() as url:
        assert url.startswith("socks5h://")
        httpx = pytest.importorskip("httpx")

        assert httpx.get("https://ipinfo.io/country", proxy=url).text.strip() == "CH"


def test_shortcuts_exist():
    for name in ("get", "head", "post", "put", "patch", "delete", "options", "request", "mount"):
        assert callable(getattr(cloak, name))
    assert cloak.Session is cloak.Pool


@live
def test_live_module_shortcuts():
    assert cloak.get("https://ipinfo.io/ip").ok
    r = cloak.post("https://httpbin.org/post", json={"a": 1}, params={"q": "x"})
    assert r.json()["json"] == {"a": 1} and r.json()["args"] == {"q": "x"}


@live
def test_live_requests_adapter():
    requests = pytest.importorskip("requests")
    session = cloak.mount(requests.Session(), pool=cloak.Pool(country="ch"))
    assert session.get("https://ipinfo.io/country").text.strip() == "CH"
    # Cookies set by the server stay in the session, as with plain requests.
    session.get("https://httpbin.org/cookies/set?flavour=oat")
    assert session.cookies.get("flavour") == "oat"
    r = session.post("https://httpbin.org/post", data={"k": "v"}, headers={"X-Test": "1"})
    assert r.json()["form"] == {"k": "v"} and r.json()["headers"]["X-Test"] == "1"
    r = session.get("https://httpbin.org/redirect/1", allow_redirects=False)
    assert r.status_code == 302 and r.is_redirect
    with pytest.raises(requests.ConnectionError) as info:
        session.get("https://no-such-host-zzq.example.invalid/")
    assert isinstance(info.value.__cause__, cloak.NameNotFound)


@live
def test_live_session_keeps_cookies_and_shortcuts_do_not():
    session = cloak.Session()
    session.get("https://httpbin.org/cookies/set?flavour=oat")
    assert session.get("https://httpbin.org/cookies").json()["cookies"] == {"flavour": "oat"}
    cloak.get("https://httpbin.org/cookies/set?flavour=oat")
    assert cloak.get("https://httpbin.org/cookies").json()["cookies"] == {}
