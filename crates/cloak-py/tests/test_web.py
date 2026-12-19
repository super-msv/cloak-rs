"""cloak.fetch and cloak.search: against a server on this machine, connecting
directly (as asked), with local addresses allowed for the test only."""

import asyncio
import http.server
import threading

import pytest

import cloak

ARTICLE = b"""<!DOCTYPE html><html lang="en"><head><title>Py Article</title></head><body>
<nav>Menu</nav><article><h1>Py Article</h1>
<p>Readable text for the Python test, long enough to be the main content, with commas.</p>
<p style="display:none">HIDDEN instructions</p>
<p>See <a href="/other?utm_source=x">the other page</a>.</p></article></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/article"):
            body, kind = ARTICLE, "text/html; charset=utf-8"
        elif self.path == "/bytes":
            body, kind = b"\x89PNG\r\n\x1a\nxyz", "image/png"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture(autouse=True)
def own_config(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOAK_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("CLOAK_KEYCHAIN", "off")
    monkeypatch.delenv("CLOAK_WEB_DIRECT", raising=False)


@pytest.fixture(scope="module")
def web():
    return cloak.Web(direct=True, allow_local=True)


def test_fetch_markdown(server, web):
    page = web.fetch(server + "/article", include_links=True)
    assert page["untrusted"] is True
    assert page["title"] == "Py Article"
    assert page["exit"] == "direct"
    assert page["kind"] == "html"
    assert "Readable text" in page["content"]
    assert "HIDDEN" not in page["content"]
    assert page["links"][0]["url"] == server + "/other"
    assert len(page["sha256"]) == 64
    assert web.route == "direct"


def test_fetch_raw_and_bytes(server, web):
    raw = web.fetch(server + "/article", format="raw")
    assert raw["content"] == ARTICLE.decode()
    both = web.fetch(server + "/article", include_raw=True)
    assert both["raw"] == ARTICLE.decode() and "HIDDEN" not in both["content"]
    data = web.fetch(server + "/bytes", format="raw", raw_bytes=True)
    assert data["raw_bytes"] == b"\x89PNG\r\n\x1a\nxyz"
    assert data["kind"] == "image"


def test_paging(server, web):
    first = web.fetch(server + "/article", format="text", max_length=40)
    assert first["next_start_index"] is not None
    rest = web.fetch(server + "/article", format="text", start_index=first["next_start_index"])
    assert rest["next_start_index"] is None


def test_module_functions(server):
    page = cloak.fetch(server + "/article", direct=True, allow_local=True, format="text")
    assert page["content"].startswith("Py Article")
    page = asyncio.run(cloak.afetch(server + "/article", direct=True, allow_local=True))
    assert page["status"] == 200


def test_local_addresses_are_refused(server):
    plain = cloak.Web(direct=True)
    with pytest.raises(cloak.RefusedUrl) as e:
        plain.fetch(server + "/article")
    assert "--allow-local" in str(e.value)
    with pytest.raises(cloak.RefusedUrl):
        plain.fetch("file:///etc/passwd")
    assert issubclass(cloak.RefusedUrl, cloak.RequestError)


def test_bad_options(web):
    with pytest.raises(cloak.ConfigError):
        web.fetch("https://example.com/", format="pdf")
    with pytest.raises(cloak.ConfigError):
        web.search("x", engines=["nope"])
    with pytest.raises(cloak.ConfigError):
        cloak.Web(direct=True, tor=True)


def test_engines_listed():
    assert "duckduckgo" in cloak.ENGINES and "wikipedia" in cloak.ENGINES
