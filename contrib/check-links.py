#!/usr/bin/env python3
"""Checks the documentation's links.

1. In README.md, docs/ and the crates' READMEs: every relative link leads to
   a file that exists, and every #anchor to a heading in it (GitHub's rules
   for turning headings into anchors).
2. In every README that a published crate ships (crates.io and docs.rs show
   it, where relative links lead nowhere): every link and image is
   absolute, and docs.rs links go to a crate's own API pages, not inside
   another crate's page (docs.rs/crate/NAME/...).
3. In the website (site/): every local href and src leads to a file that
   exists and every #anchor to an id in that page, nothing is loaded from
   another site, every page is in sitemap.xml, and every page has the same
   header and footer, with its own nav entry marked as the current page.

Run from the repository root: python3 contrib/check-links.py
"""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK = re.compile(r"!?\[(?:[^\]\[]|\[[^\]]*\])*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_SRC = re.compile(r"""(?:src|href)=["']([^"']+)["']""")
FENCE = re.compile(r"^(```|~~~)")


def strip_code(text):
    """The text without fenced code blocks and inline code."""
    out, fenced = [], False
    for line in text.splitlines():
        if FENCE.match(line.strip()):
            fenced = not fenced
            out.append("")
            continue
        out.append("" if fenced else re.sub(r"`[^`]*`", "", line))
    return "\n".join(out)


def anchors(path):
    """GitHub's anchors for a markdown file's headings."""
    seen, result = {}, set()
    fenced = False
    for line in open(path, encoding="utf-8"):
        if FENCE.match(line.strip()):
            fenced = not fenced
            continue
        m = None if fenced else re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not m:
            continue
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m.group(1))
        slug = re.sub(r"[^\w\- ]", "", text.lower().replace("`", "")).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        result.add(slug if n == 0 else f"{slug}-{n}")
    return result


def links(path):
    text = strip_code(open(path, encoding="utf-8").read())
    return LINK.findall(text) + HTML_SRC.findall(text)


def check_relative(path, problems):
    base = os.path.dirname(path)
    for target in links(path):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("//"):
            continue
        file, _, anchor = target.partition("#")
        dest = os.path.normpath(os.path.join(base, file)) if file else path
        if not os.path.exists(dest):
            problems.append(f"{rel(path)}: {target}: no such file")
            continue
        if anchor and dest.endswith(".md") and anchor not in anchors(dest):
            problems.append(f"{rel(path)}: {target}: no such heading")


NAMES = set()


def published_readmes():
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
            cwd=ROOT,
            capture_output=True,
            check=True,
            text=True,
        ).stdout
    )
    found = []
    NAMES.update(pkg["name"] for pkg in meta["packages"])
    for pkg in meta["packages"]:
        if pkg.get("publish") == [] or not pkg.get("readme"):
            continue
        readme = os.path.join(os.path.dirname(pkg["manifest_path"]), pkg["readme"])
        found.append((pkg["name"], os.path.normpath(readme)))
    return found


def check_absolute(name, path, problems):
    if os.path.normpath(path) == os.path.join(ROOT, "README.md"):
        problems.append(f"{name} ships the repository's README.md, whose links are relative: give it its own")
        return
    for target in links(path):
        if not target.startswith(("https://", "http://", "mailto:")):
            problems.append(f"{rel(path)} (shipped by {name}): {target}: use an absolute URL")
            continue
        m = re.match(r"https://docs\.rs/crate/([^/]+)/[^/]+/(.+)", target)
        if m and not m.group(2).startswith(("source", "features")):
            problems.append(f"{rel(path)}: {target}: points inside a crate's page; use https://docs.rs/NAME/latest/NAME_/")
        m = re.match(r"https://docs\.rs/([^/]+)/[^/]+/([^/#]+)", target)
        if m and m.group(1) != "crate" and m.group(2) != m.group(1).replace("-", "_"):
            problems.append(f"{rel(path)}: {target}: the path should start with {m.group(1).replace('-', '_')}/")
        if m and m.group(1).startswith("cloak-") and m.group(1) not in NAMES:
            problems.append(f"{rel(path)}: {target}: no crate called {m.group(1)} here")


SITE = os.path.join(ROOT, "site")
ATTR = re.compile(r"""\s(href|src)=["']([^"']*)["']""")
IDS = re.compile(r"""\sid=["']([^"']+)["']""")
CHROME = re.compile(r"<(header|footer)\b.*?</\1>", re.S)
NAV_PAGES = {
    "network.html", "system-vpn.html", "messaging.html", "desktop.html", "libraries.html",
    "security.html", "agents.html", "code.html", "install.html",
}


def site_target(page, target):
    """The file a local link on a page leads to, or None for another site's."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("//"):
        return None
    file = target.partition("#")[0].partition("?")[0]
    if not file:
        return page
    if file.startswith("/"):  # 404.html is served at any depth
        dest = os.path.join(SITE, file.lstrip("/"))
    else:
        dest = os.path.join(os.path.dirname(page), file)
    if file.endswith("/") or os.path.isdir(dest):
        dest = os.path.join(dest, "index.html")
    return os.path.normpath(dest)


def check_site(problems):
    pages = sorted(os.path.join(SITE, n) for n in os.listdir(SITE) if n.endswith(".html"))
    texts = {p: open(p, encoding="utf-8").read() for p in pages}
    ids = {p: set(IDS.findall(t)) for p, t in texts.items()}
    chrome = {}
    for page, text in texts.items():
        name = os.path.basename(page)
        for kind, target in ATTR.findall(text):
            if kind == "src" and re.match(r"^(https?:)?//", target):
                problems.append(f"{rel(page)}: {target}: loads something from another site")
            dest = site_target(page, target)
            if dest is None:
                continue
            if not os.path.exists(dest):
                problems.append(f"{rel(page)}: {target}: no such file")
                continue
            anchor = target.partition("#")[2]
            if anchor and dest.endswith(".html") and anchor not in ids.get(dest, set()):
                problems.append(f"{rel(page)}: {target}: no such id")
        for tag in re.findall(r"<link\b[^>]*>", text):
            if re.search(r"""href=["'](https?:)?//""", tag) and "canonical" not in tag:
                problems.append(f"{rel(page)}: {tag}: loads something from another site")
        blocks = [m.group(0) for m in CHROME.finditer(text)]
        if [m.group(1) for m in CHROME.finditer(text)] != ["header", "footer"]:
            problems.append(f"{rel(page)}: needs one <header> and then one <footer>")
            continue
        current = re.findall(r"""<a href="([^"]+)" aria-current="page">""", blocks[0])
        if current != ([name] if name in NAV_PAGES else []):
            problems.append(f"{rel(page)}: only its own nav entry may have aria-current")
        # the same header and footer everywhere, once aria-current and the
        # 404 page's root-absolute links are taken out
        same = "".join(blocks).replace(' aria-current="page"', "")
        same = re.sub(r'(href|src)="/"', r'\1="./"', same)
        same = re.sub(r'(href|src)="/', r'\1="', same)
        chrome.setdefault(same, []).append(name)
    if len(chrome) > 1:
        odd = sorted(chrome.values(), key=len)[:-1]
        problems.append(f"site: the header or footer differs on {', '.join(sum(odd, []))}")
    sitemap = open(os.path.join(SITE, "sitemap.xml"), encoding="utf-8").read()
    listed = {u.rsplit("/", 1)[1] or "index.html" for u in re.findall(r"<loc>([^<]+)</loc>", sitemap)}
    names = {os.path.basename(p) for p in pages}
    for name in sorted(names - listed - {"404.html"}):
        problems.append(f"site/sitemap.xml: {name} is missing")
    for name in sorted(listed - names):
        problems.append(f"site/sitemap.xml: {name}: no such page")
    return len(pages)


def check_llms_full(problems):
    """site/llms-full.txt must be what contrib/llms-full.py makes now."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "llms_full", os.path.join(ROOT, "contrib", "llms-full.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = os.path.join(ROOT, "site", "llms-full.txt")
    current = open(out, encoding="utf-8").read() if os.path.exists(out) else ""
    if current != module.build():
        problems.append("site/llms-full.txt is out of date: run python3 contrib/llms-full.py")


def rel(path):
    return os.path.relpath(path, ROOT)


def main():
    problems = []
    files = [os.path.join(ROOT, "README.md")]
    for d in ["docs", "crates"]:
        for dirpath, _, names in os.walk(os.path.join(ROOT, d)):
            files += [os.path.join(dirpath, n) for n in names if n.endswith(".md")]
    for f in sorted(files):
        check_relative(f, problems)
    for name, path in published_readmes():
        check_absolute(name, path, problems)
    pages = check_site(problems)
    check_llms_full(problems)
    for p in problems:
        print(p)
    if problems:
        sys.exit(1)
    print(f"links ok in {len(files)} files and {pages} web pages")


if __name__ == "__main__":
    main()
