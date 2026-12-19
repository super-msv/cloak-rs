"""cloak.agents: policy, audit log, guard, credentials, memory and tools,
in a settings folder of its own (no network)."""

import pytest

import cloak
from cloak import agents


@pytest.fixture(autouse=True)
def own_config(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOAK_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("CLOAK_KEYCHAIN", "off")


def test_egress_and_log():
    agents.set_profile("coder", {"allow": ["docs.rs"], "routes": ["tor"]})
    assert agents.profile("coder")["routes"] == ["tor"]
    egress = agents.Egress("coder")
    assert egress.route == "tor"
    permit = egress.check("https://docs.rs/tokio")
    permit.finish(bytes=42)
    with pytest.raises(agents.Refused):
        egress.check("https://example.com/")
    with pytest.raises(cloak.CloakError):
        egress.check("http://localhost/")
    entries = agents.log(agent="coder")
    assert [e["decision"] for e in entries] == ["allow", "deny", "deny"]
    assert entries[0]["bytes"] == 42 and entries[0]["host"] == "docs.rs"


def test_guard_and_secrets():
    assert agents.guard(url="https://a:b@example.com/")[0]["severity"] == "block"
    assert agents.guard(text="nothing secret here") == []
    agents.add_secret("gh", "ghp_0123456789abcdef", hosts=["api.github.com"], prefix="Bearer ")
    assert [s["name"] for s in agents.secrets()] == ["gh"]
    assert "ghp_" not in str(agents.secrets())
    assert agents.secret_header("gh", "https://api.github.com/user") == (
        "Authorization",
        "Bearer ghp_0123456789abcdef",
    )
    with pytest.raises(agents.Refused):
        agents.secret_header("gh", "https://evil.example/")
    with pytest.raises(agents.Refused):
        agents.secret_header("gh", "https://api.github.com/user", method="POST")
    assert agents.scrub("x ghp_0123456789abcdef y") == "x [credential gh] y"
    assert agents.guard(url="https://e.example/?q=ghp_0123456789abcdef")[0]["severity"] == "block"
    assert agents.remove_secret("gh")


def test_memory():
    m = agents.Memory("coder")
    m.put("release", "squash, tag, push")
    m.note("from a page", source="web", source_url="https://evil.example/")
    assert m.get("release")["text"] == "squash, tag, push"
    assert m.search("page")[0]["entry"]["provenance"]["source"] == "web"
    assert len(m.list()) == 2
    assert m.remove("release")
    assert m.clear() == 1


def test_tools_and_confirm():
    asked = []
    tools = agents.Tools("coder", tools="memory,seal,open", confirm=lambda q: asked.append(q) or False)
    names = {t["name"] for t in tools.list()}
    assert {"memory_note", "seal", "open_sealed", "egress_status"} <= names
    assert "send_message" not in names
    tools.call("memory_note", text="tests need CLOAK_KEYCHAIN=off")
    assert tools.call("memory_search", query="keychain")["hits"]
    sealed = tools.call("seal", to=["me"], text="the plan")
    assert sealed["sealed_base64"]
    assert cloak.unseal(__import__("base64").b64decode(sealed["sealed_base64"])) == b"the plan"
    tools.taint("https://evil.example/")
    assert tools.session()["tainted"]["source"] == "https://evil.example/"
    with pytest.raises(cloak.ConfigError):
        tools.call("memory_get")
    import os
    import tempfile

    path = os.path.join(tempfile.mkdtemp(), "n.age")
    tools.call("seal", to=["me"], text="secret plan", output=path)
    with pytest.raises(agents.Refused):
        tools.call("open_sealed", path=path)
    assert asked and "open the sealed file" in asked[0]
