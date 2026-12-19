#!/usr/bin/env python3
"""Builds site/llms-full.txt: every website page and every document in one file.

llms.txt is the short index for language models; llms-full.txt is the whole
text, so a model (or a person) can read everything about cloak at once: the
website's pages turned into Markdown, then the README, every page in docs/,
the changelog and each crate's README. Relative links become absolute.

    python3 contrib/llms-full.py           # write site/llms-full.txt
    python3 contrib/llms-full.py --check   # exit 1 if it's out of date

The output depends only on the files in the repository, so the same tree
always gives the same file. CI (through contrib/check-links.py) fails when the
checked-in copy is stale.
"""

import html
import os
import posixpath
import re
import sys
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "site", "llms-full.txt")
SITE_URL = "https://cloak-rs.com/"
REPO_URL = "https://github.com/super-msv/cloak-rs/blob/main/"

# Website pages in the order the site's navigation gives them.
# In the site's own order: the home page, then the nav's.
PAGES = [
    "index.html", "network.html", "messaging.html", "agents.html", "code.html",
    "system-vpn.html", "desktop.html", "security.html", "libraries.html", "install.html",
]

# Documents in reading order; any other .md in docs/ follows, by name.
DOCS = [
    "README.md", "docs/README.md", "docs/providers.md", "docs/cli.md", "docs/configuration.md",
    "docs/agent-tools.md", "docs/send.md", "docs/desktop.md", "docs/code.md", "docs/agents.md",
    "docs/system-vpn.md", "docs/security.md", "docs/troubleshooting.md", "docs/python.md",
    "docs/library.md", "docs/building.md", "docs/testing.md", "docs/design/cloak-send.md",
    "CHANGELOG.md",
]

SKIP_TAGS = {"script", "style", "svg", "canvas", "noscript", "template", "button"}
VOID = {"br", "hr", "img", "input", "link", "meta", "source", "wbr", "col", "area", "base"}
# Inline elements the pages set side by side without a space between them.
SPACED = {"span", "small", "i", "b"}
# Links that wrap a whole card rather than a few words.
BLOCK_LINK = {"door", "dl", "panel"}
BLOCK = {"p", "div", "section", "article", "ul", "ol", "li", "table", "tr", "details",
         "summary", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "figure", "main"}


class PageText(HTMLParser):
    """Turns one page's <main> into Markdown-ish text."""

    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.page = page
        self.out = []          # finished blocks
        self.line = []         # the block being built
        self.in_main = False
        self.skip = 0          # depth inside something left out
        self.stack = []        # open tags: (tag, skipped)
        self.pre = 0
        self.links = []        # open <a>: (href, start in self.line)
        self.list_depth = 0
        self.row = None        # cells of the current table row
        self.cell = None
        self.head_row = False
        self.rows = 0

    # -- helpers
    def flush(self, prefix=""):
        text = "".join(self.line)
        self.line = []
        if self.pre:
            return
        text = re.sub(r"[ \t\r\n]+", " ", text).strip()
        if text:
            self.out.append(prefix + text)

    def emit(self, text):
        if self.cell is not None:
            self.cell.append(text)
        else:
            self.line.append(text)

    def absolute(self, href):
        if re.match(r"^[a-z][a-z0-9+.-]*:", href):
            return href
        if href.startswith("#"):
            return SITE_URL + ("" if self.page == "index.html" else self.page) + href
        if href in ("./", ""):
            return SITE_URL
        return SITE_URL + posixpath.normpath(href.lstrip("/"))

    # -- parser callbacks
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "main":
            self.in_main = True
        if tag in VOID:
            if tag == "br" and self.in_main and not self.skip:
                self.emit("\n" if self.pre else " ")
            return
        cls = (a.get("class") or "").split()
        hidden = (
            tag in SKIP_TAGS
            or a.get("aria-hidden") == "true"
            or a.get("hidden") is not None
            or tag == "nav"
            or "pager" in cls
            or "hud" in cls
        )
        self.stack.append((tag, hidden))
        if hidden:
            self.skip += 1
        if not self.in_main or self.skip:
            return
        if tag in ("ul", "ol"):
            self.flush()
            self.list_depth += 1
        elif tag == "li":
            self.flush()
        elif tag == "pre":
            self.flush()
            self.pre += 1
            self.line = []
        elif tag == "table":
            self.flush()
            self.rows = 0
        elif tag == "tr":
            self.row = []
            self.head_row = False
        elif tag in ("td", "th"):
            self.cell = []
            if tag == "th":
                self.head_row = True
        elif tag == "a" and a.get("href") and BLOCK_LINK & set(cls):
            # a card that links somewhere: its text, then where it leads
            self.flush()
            self.links.append((self.absolute(a["href"]), None))
        elif tag == "a" and a.get("href"):
            target = self.cell if self.cell is not None else self.line
            self.links.append((self.absolute(a["href"]), len(target)))
        elif tag == "code" and not self.pre:
            self.emit("`")
        elif tag in BLOCK:
            self.flush()

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        # pop to the matching tag (tolerates unclosed <p> and the like)
        while self.stack:
            t, hidden = self.stack.pop()
            if hidden:
                self.skip -= 1
            if t == tag:
                break
        else:
            return
        if tag == "main":
            self.flush()
            self.in_main = False
            return
        if not self.in_main or self.skip:
            return
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = min(int(tag[1]) + 1, 6)
            self.flush("#" * level + " ")
        elif tag == "li":
            self.flush("  " * (self.list_depth - 1) + "- ")
        elif tag in ("ul", "ol"):
            self.flush()
            self.list_depth -= 1
        elif tag == "pre":
            text = "".join(self.line).strip("\n")
            self.line = []
            self.pre -= 1
            self.out.append("```\n" + html.unescape(text) + "\n```")
        elif tag in ("td", "th"):
            text = re.sub(r"\s+", " ", "".join(self.cell)).strip().replace("|", "\\|")
            self.row.append(text)
            self.cell = None
        elif tag == "tr":
            if self.row:
                self.out.append("| " + " | ".join(self.row) + " |")
                if self.head_row and self.rows == 0:
                    self.out.append("|" + "---|" * len(self.row))
                self.rows += 1
            self.row = None
        elif tag == "table":
            self.out.append("")
        elif tag == "a" and self.links and self.links[-1][1] is None:
            href, _ = self.links.pop()
            self.flush()
            self.out.append(f"More: {href}")
        elif tag == "a" and self.links:
            href, start = self.links.pop()
            target = self.cell if self.cell is not None else self.line
            text = "".join(target[start:]).strip()
            del target[start:]
            if text and not href.startswith("mailto:"):
                target.append(f"[{text}]({href})")
            else:
                target.append(text)
        elif tag == "code" and not self.pre:
            self.emit("`")
        elif tag in SPACED and not self.pre:
            self.emit(" ")
        elif tag in BLOCK:
            self.flush()

    def handle_data(self, data):
        if not self.in_main or self.skip:
            return
        self.emit(data)

    def text(self):
        blocks = []
        for b in self.out:
            # a table row follows the row before it, everything else gets a blank line
            if blocks and b.startswith("|") and blocks[-1].startswith("|"):
                blocks[-1] += "\n" + b
            else:
                blocks.append(b)
        text = "\n\n".join(x for x in blocks if x.strip())
        return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"


def page_title(source):
    m = re.search(r"<title>(.*?)</title>", source, re.S)
    return html.unescape(m.group(1).strip()) if m else ""


def site_page(name):
    source = open(os.path.join(ROOT, "site", name), encoding="utf-8").read()
    parser = PageText(name)
    parser.feed(source)
    parser.close()
    url = SITE_URL + ("" if name == "index.html" else name)
    return f"# {page_title(source)}\n\nWebsite page: {url}\n\n{parser.text()}"


FENCE = re.compile(r"^\s*(```|~~~)")
MD_LINK = re.compile(r"(!?\[(?:[^\]\[]|\[[^\]]*\])*\]\()([^)\s]+)(\))")


def doc(path):
    text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    base = posixpath.dirname(path)
    out, fenced = [], False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
        if not fenced:
            line = MD_LINK.sub(lambda m: m.group(1) + absolute_doc_link(base, m.group(2)) + m.group(3), line)
        out.append(line.rstrip())
    body = "\n".join(out).strip() + "\n"
    return f"Source: {REPO_URL}{path}\n\n{body}"


def absolute_doc_link(base, target):
    if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
        return target
    return REPO_URL + posixpath.normpath(posixpath.join(base, target))


def sources():
    docs = list(DOCS)
    for dirpath, _, names in sorted(os.walk(os.path.join(ROOT, "docs"))):
        for n in sorted(names):
            rel = os.path.relpath(os.path.join(dirpath, n), ROOT).replace(os.sep, "/")
            if n.endswith(".md") and rel not in docs:
                docs.append(rel)
    crates = sorted(
        f"crates/{c}/README.md" for c in os.listdir(os.path.join(ROOT, "crates"))
        if os.path.exists(os.path.join(ROOT, "crates", c, "README.md"))
    )
    for extra in ["relay-worker/README.md", "desktop/README.md"]:
        if os.path.exists(os.path.join(ROOT, extra)):
            crates.append(extra)
    return docs, crates


def build():
    docs, crates = sources()
    parts = [
        "# cloak: everything, in one file\n\n"
        "This is the full text of cloak's website and documentation, merged for "
        "language models and anyone who wants it all at once: first the website's "
        "pages, then the README and every document, the changelog, and each crate's "
        "README. The short index is https://cloak-rs.com/llms.txt. It's generated "
        "from the repository (https://github.com/super-msv/cloak-rs) by "
        "contrib/llms-full.py; where it and the code disagree, the code is right.\n\n"
        "The warrant canary isn't copied here, since it changes monthly and is only "
        "worth anything with its signature: https://cloak-rs.com/canary.txt, signed "
        "by 3996EED660E2695DB052258D6A6E2EF9D8801F24 (https://cloak-rs.com/pubkey.txt).\n"
    ]
    parts.append("# Part 1: the website\n")
    parts += [site_page(p) for p in PAGES]
    parts.append("# Part 2: the documentation\n")
    parts += [doc(d) for d in docs]
    parts.append("# Part 3: the crates' READMEs\n")
    parts += [doc(c) for c in crates]
    sep = "\n" + "=" * 78 + "\n\n"
    return sep.join(p.rstrip() + "\n" for p in parts)


def main():
    text = build()
    if "--check" in sys.argv[1:]:
        current = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        if current != text:
            print("site/llms-full.txt is out of date: run python3 contrib/llms-full.py")
            sys.exit(1)
        print("site/llms-full.txt is current")
        return
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"wrote site/llms-full.txt ({len(text) // 1024} KB)")


if __name__ == "__main__":
    main()
