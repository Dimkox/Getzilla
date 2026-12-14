"""Build the static site. Only the standard library is needed."""

from html import escape, unescape
import argparse
import base64
import hashlib
import json
from pathlib import Path
import posixpath
import re
import shutil
from layout import NAV, FOOTER, expand, tokens, HERE

ORIGINAL = HERE / "content"
SITE = "https://getzilla.app"
DESCRIPTIONS = {
    "/": "Getzilla checks AI-written code before merge. See which tests ran, what independent reviewers found, and which commit each result covers.",
    "/guides": "Find engineering guides on tests, code review, refactoring, and technical debt. Each guide includes a worksheet for your repository.",
    "/services": "Scope a change to an existing codebase. Use a task brief to define the work, what to test, and how to review the result.",
    "/templates": "Download CSV templates for tests, code reviews, technical debt, refactoring, and other engineering tasks. Each worksheet comes with a practical guide.",
}


def metadata(original, route, main, preview):
    head = original.split('<script type="application/ld+json">')[0]
    graph = json.loads(original.split('<script type="application/ld+json">')[1].split("</script>")[0])
    if preview:
        head = re.sub(r'<link rel="preload"[^>]+as="font"[^>]*>', "", head)
        head = re.sub("<!-- Google tag.+?<!-- /Yandex.Metrika counter -->", "", head, flags=re.S)
        head = re.sub(r'<meta name="robots" content="[^"]*">', '<meta name="robots" content="noindex,nofollow">', head)
    title = re.sub(r"<[^>]+>", " ", re.search(r"<h1[^>]*>(.*?)</h1>", main, re.S)[1]).strip()
    if route in DESCRIPTIONS or route.startswith("/services/"):
        oldtitle = re.search(r"<title>(.*?)</title>", head)[1]
        newtitle = "Getzilla — Quality gates for AI-written code" if route == "/" else title + " | Getzilla"
        head = head.replace(oldtitle, newtitle)
        olddesc = re.search(r'<meta name="description" content="([^"]+)">', head)[1]
        description = escape(DESCRIPTIONS.get(route, unescape(olddesc)))
        head = head.replace(olddesc, description)
        if route == "/":
            graph["@graph"][1]["description"] = unescape(description)
        elif route in DESCRIPTIONS:
            graph["@graph"] = [
                {
                    "@type": "CollectionPage",
                    "name": unescape(title),
                    "url": SITE + route,
                    "description": unescape(description),
                    "isPartOf": {"@id": SITE + "/#website"},
                }
            ]
        else:
            for entry in graph["@graph"]:
                if entry["@type"] == "WebPage":
                    entry["name"] = unescape(title)
                if entry["@type"] == "BreadcrumbList":
                    entry["itemListElement"][1]["name"] = "Task briefs"
                    entry["itemListElement"][-1]["name"] = unescape(title)
    ld = json.dumps(graph, ensure_ascii=False).replace("<", "\\u003c")
    return head + '<script type="application/ld+json">' + ld + "</script>\n"


def localize(doc, route):
    """Make every internal link work over file:// from any directory."""

    def relative(match):
        attr, url = match.groups()
        path, _, frag = url.partition("#")
        if path == route and frag:
            return attr + '="#' + frag + '"'
        if not Path(path).suffix:
            path = path.rstrip("/") + "/index.html"
        path = posixpath.relpath(path, route)
        if frag:
            path += "#" + frag
        return attr + '="' + path + '"'

    return re.sub(r'(href|src)="(/[^"]*)"', relative, doc)


def build(out, preview=False, only_home=False):
    if not only_home:
        import library
    out = out.resolve()
    out.mkdir(exist_ok=True, parents=True)
    for name in ["favicon.ico", "apple-touch-icon.png", "favicon.png", "icon-512.png"] + (
        [] if preview else [".htaccess", "sitemap.xml", "robots.txt"]
    ):
        shutil.copyfile(ORIGINAL / name, out / name)
    if preview:
        (out / "robots.txt").write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")
    for folder in ["assets/fonts", "downloads"]:
        shutil.copytree(ORIGINAL / folder, out / folder, dirs_exist_ok=True)
    for path in (ORIGINAL / "assets/brand").glob("*"):
        if path.name.startswith(("getzilla-wordmark-", "favicon-", "getzilla-social-card-")):
            (out / "assets/brand").mkdir(exist_ok=True)
            shutil.copyfile(path, out / "assets/brand" / path.name)
    shutil.copyfile(HERE / "icons/LICENSE", out / "assets/LobeIcons-LICENSE.txt")

    def asset(name):
        data = (HERE / name).read_bytes()
        if name == "site.css":
            data += b"\n" + (HERE / "responsive.css").read_bytes()
            if preview:
                # Chrome blocks preloaded local fonts from a file URL.
                font = "fonts/onest-latin-052df7453325.woff2"
                encoded = base64.b64encode((ORIGINAL / "assets" / font).read_bytes())
                data = data.replace(font.encode(), b"data:font/woff2;base64," + encoded, 1)
        dest = name.replace(".", "-" + hashlib.sha256(data).hexdigest()[:10] + ".")
        (out / "assets" / dest).write_bytes(data)
        return "/assets/" + dest

    mainstyle = asset("site.css")
    common = asset("site.js")
    if not only_home:
        library_css = asset("library.css")
        library_js = asset("library.js")
    values = tokens()
    nav = expand(NAV, values)
    footer = expand(FOOTER, values)
    homepage = expand((HERE / "home.html").read_text("utf-8"), values)
    pages = sorted(ORIGINAL.rglob("index.html")) if not only_home else [ORIGINAL / "index.html"]
    for path in pages:
        rel = path.relative_to(ORIGINAL)
        route = "/" + rel.parent.as_posix().strip(".")
        original = path.read_text("utf-8")
        original_main = re.search(r"<main.*?</main>", original, re.S)[0]
        main = homepage if route == "/" else library.render(route, original_main)
        head = metadata(original, route, main, preview)
        head += f'<link rel="stylesheet" href="{mainstyle}">\n<script defer src="{common}"></script>'
        if route != "/":
            head += f'\n<link rel="stylesheet" href="{library_css}">\n<script defer src="{library_js}"></script>'
        nose = "" if preview else original.split("<body>")[1].split("<main")[0]
        doc = head + "</head><body>" + nose + nav + "\n" + main + "\n" + footer + "\n</body></html>\n"
        if route == "/":
            doc = doc.replace('href="/#', 'href="#')
        if preview:
            doc = localize(doc, route)
        target = out / rel
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_text(doc, encoding="utf-8", newline="\n")
    print(f"{len(pages)} pages built in {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--preview", action="store_true", help="Relative links and no tracking")
    parser.add_argument("--home-only", action="store_true")
    args = parser.parse_args()
    build(args.destination, args.preview, args.home_only)
