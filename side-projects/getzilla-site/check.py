"""Check both site variants, and optionally compare release notes to upstream."""

import argparse
import json
import re
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit
from http.client import HTTPSConnection
from build import ORIGINAL, SITE, localize
from layout import VERSION


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.refs = []
        self.ids = set()
        self.canonical = []
        self.h1 = 0
        self.path = path
        self.doc = path.read_text("utf-8")
        self.feed(self.doc)
        self.close()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            assert a["id"] not in self.ids, (self.path, "duplicate", a["id"])
            self.ids.add(a["id"])
        if tag == "h1":
            self.h1 += 1
        if tag == "link" and a.get("rel") == "canonical":
            self.canonical.append(a["href"])
        for key in ("href", "src"):
            if key in a:
                self.refs.append(a[key])


def check(out, preview=False):
    out = out.resolve()
    sitemap = ORIGINAL / "sitemap.xml" if preview else out / "sitemap.xml"
    routes = set(re.findall(r"<loc>https://getzilla\.app(/[^<]*)</loc>", sitemap.read_text("utf-8")))
    found = {"/" + f.parent.relative_to(out).as_posix().strip(".") for f in out.rglob("index.html")}
    assert routes == found and len(found) == 96, (found - routes, routes - found)
    docs = {out / route[1:] / "index.html": Page(out / route[1:] / "index.html") for route in sorted(routes)}
    refs = 0
    for target, page in docs.items():
        rel = target.relative_to(out)
        route = "/" + rel.parent.as_posix().strip(".")
        assert page.canonical == [SITE + route] and page.h1 == 1, (route, page.canonical, page.h1)
        assert not re.search(r"@[a-z]+@|v2\.3\.0|AI speed\. Engineering discipline\.|Vibe first\.", page.doc), route
        graph = json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', page.doc, re.S)[1])
        assert graph["@context"] == "https://schema.org"
        original = (ORIGINAL / rel).read_text("utf-8")
        if preview:
            assert not re.search("googletagmanager|mc.yandex.ru|G-V2LPCG0E3X|113486449", page.doc)
            assert "noindex,nofollow" in page.doc
        else:
            for pattern in ["<!-- Google tag.+?<!-- /Yandex.Metrika counter -->", "<noscript>.*?</noscript>"]:
                assert re.search(pattern, page.doc, re.S)[0] == re.search(pattern, original, re.S)[0], route
        if route in {"/cookies", "/privacy", "/terms"}:
            old = re.search("<article.*?</article>", original, re.S)[0]
            assert re.search("<article.*?</article>", page.doc, re.S)[0] == (localize(old, route) if preview else old)
        if route.count("/") > 1:
            assert page.doc.count('class="next-step"') == 1
            assert 'class="lib-jump"' in page.doc
        for url in page.refs:
            parts = urlsplit(url)
            if parts.scheme or parts.netloc:
                assert parts.scheme in ("https", "http", "mailto"), (route, url)
                continue
            refs += 1
            if preview:
                assert not url.startswith("/"), (route, url)
            dest = (
                target
                if not parts.path
                else out / parts.path[1:]
                if parts.path.startswith("/")
                else target.parent / parts.path
            ).resolve()
            if dest.is_dir():
                dest = dest / "index.html"
            assert dest.is_relative_to(out) and dest.is_file(), (route, url, dest)
            if parts.fragment:
                assert dest in docs and parts.fragment in docs[dest].ids, (route, url, dest)
    csvs = sorted((out / "downloads").glob("*.csv"))
    assert len(csvs) == 89
    catalog = docs[out / "templates/index.html"].doc
    for file in csvs:
        assert file.name in catalog and file.read_bytes() == (ORIGINAL / "downloads" / file.name).read_bytes(), file
    if not preview:
        for name in ["robots.txt", "sitemap.xml", ".htaccess"]:
            assert (out / name).read_bytes() == (ORIGINAL / name).read_bytes()
    print(
        f"PASS {out.name}: {len(docs)} URLs, {refs} internal references, 89 identical CSV files, legal content, analytics, metadata"
    )


def upstream(out):
    def get(path):
        server = HTTPSConnection("raw.githubusercontent.com", timeout=20)
        try:
            server.request("GET", "/Dimkox/Getzilla/main/" + path)
            response = server.getresponse()
            if response.status != 200:
                raise RuntimeError(f"{path} returned {response.status}")
            return response.read().decode("utf-8")
        finally:
            server.close()

    readme = get("README.md")
    version = re.search(r"Latest published: \[(v[0-9.]+)\]", readme)[1]
    assert version == VERSION, (version, "Update the release notice in home.html and VERSION in layout.py")
    quick = get("QUICKSTART.md")
    assert all(t in quick for t in (f"Known issue in {VERSION}", "6.12.4", "7.0.0–7.1.0"))
    home = (out / "index.html").read_text("utf-8")
    checks = json.loads(get(".getzilla/demo/sample/verification-report.json"))["checks"]
    assert len(checks) == 5
    for row in checks:
        assert row["status"] in {"pass", "skip"}
        status = "passed" if row["status"] == "pass" else "skipped"
        assert re.search(f'data-check="{row["name"]}">[^<]+<span class="{status}">', home), row
    print("PASS GitHub release and bundled report", version)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--published", action="store_true", help="Compare every file with the publication manifest.")
    parser.add_argument(
        "--upstream",
        action="store_true",
        help="Also check the current README, Quickstart, and demo fixtures on GitHub.",
    )
    opts = parser.parse_args()
    if not __debug__:
        parser.error("Checks require Python without -O")
    if opts.published:
        from hashlib import sha256

        expected = {
            line[66:]: line[:64]
            for line in Path(__file__).with_name("published.sha256").read_text("utf-8").splitlines()
        }
        actual = {
            file.relative_to(opts.destination).as_posix(): sha256(file.read_bytes()).hexdigest()
            for file in opts.destination.rglob("*")
            if file.is_file()
        }
        changed = [key for key in sorted(expected.keys() | actual.keys()) if expected.get(key) != actual.get(key)]
        if changed:
            raise SystemExit("Published build differs: " + ", ".join(changed))
        print(f"PASS all {len(expected)} published file hashes")
    check(opts.destination, opts.preview)
    if opts.upstream:
        upstream(opts.destination)
