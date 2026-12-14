from pathlib import Path
import re
from stack import stack

HERE = Path(__file__).resolve().parent
REPO = "https://github.com/Dimkox/Getzilla"
VERSION = "v2.3.1"
AGENTS = [
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("gemini", "Gemini CLI"),
    ("githubcopilot", "GitHub Copilot CLI"),
    ("qwen", "Qwen Code"),
    ("grok", "Grok Build"),
]
ICONS = {
    "arrow": "M4 12h16m-7-7 7 7-7 7",
    "ext": "M6 18 18 6M7 6h11v11",
    "down": "m6 9 6 6 6-6",
    "copy": "M10 8h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2zM4 15H3V3h12v1",
    "branch": "M6 3v12m0 0a3 3 0 1 1 0 6 3 3 0 1 1 0-6Zm12-6a3 3 0 1 1 0-6 3 3 0 1 1 0 6ZM6 15c7 0 12-1 12-6",
    "file": "M5 2h9l5 5v15H5zM14 2v6h5M9 12h6M9 16h6",
    "code": "m7 6-6 6 6 6M17 6l6 6-6 6M14 3l-4 18",
    "clipboard": "M9 5H5v16h14V5h-4M9 3h6v4H9zM8 12h8M8 16h5",
    "grid": "M3 4h18v16H3zM3 10h18M3 15h18M10 10v10",
    "checkcircle": "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM8 12l3 3 5-6",
    "skip": "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM8 12h8",
    "alert": "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM12 7v6m0 3v.2",
    "lock": "M5 10h14q1 0 1 1v9q0 1-1 1H5q-1 0-1-1v-9q0-1 1-1ZM7 10V7a5 5 0 0 1 10 0v3M12 14v3",
    "archive": "M3 4h18v5H3zM5 9v11h14V9M10 13h4",
    "globe": "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-9 10 0 20 9-10 0-20Z",
    "server": "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h.3M7 17.5h.3",
    "menu": "M3 7h18M3 17h18",
    "close": "M5 5l14 14m0-14L5 19",
}
NAV = """
<a class="skip-link" href="#main">Skip to main content</a>
<header class="site-header"><div class="shell top-row">
  <a aria-label="Getzilla home" class="brand" href="/">@logo@</a>
  <nav class="desktop" aria-label="Main">
    <a href="/#how">How it works</a><a href="/#enterprise">Enterprise</a><a href="/#pricing">Pricing</a>
    <details class="dropdown">
      <summary>Resources @down@</summary>
      <div class="popover">
        <a href="/guides">@file@ Engineering guides</a>
        <a href="/services">@clipboard@ Task briefs</a>
        <a href="/templates">@grid@ CSV templates</a>
        <a href="@repo@/blob/main/QUICKSTART.md">@ext@ Quickstart</a>
        <a href="@repo@/blob/main/docs/SECURITY.md">@ext@ Security model</a>
      </div>
    </details>
  </nav>
  <div class="top-actions">
    <a class="doc-link" href="@repo@/blob/main/QUICKSTART.md">Docs @ext@</a>
    <a class="btn small" href="/#install">Get started @arrow@</a>
    <details class="dropdown mobile">
      <summary aria-label="Menu">@menu@ @close@</summary>
      <nav class="popover" aria-label="Mobile">
        <a href="/#how">How it works</a><a href="/#enterprise">Enterprise</a><a href="/#pricing">Pricing</a>
        <a href="/guides">Engineering guides</a><a href="/services">Task briefs</a><a href="/templates">CSV templates</a>
        <a href="@repo@/blob/main/QUICKSTART.md">Quickstart @ext@</a>
        <a href="@repo@">GitHub @ext@</a>
      </nav>
    </details>
  </div>
</div></header>"""
FOOTER = """
<footer class="site-footer"><div class="shell">
  <div class="footer-top">
    <a aria-label="Getzilla home" class="brand" href="/">@logo@</a>
    <nav aria-label="Footer"><a href="/#how">How it works</a><a href="/#enterprise">Enterprise</a><a href="/#pricing">Pricing</a><a href="/guides">Guides</a><a href="/services">Task briefs</a><a href="/templates">Templates</a><a href="@repo@">@github@ GitHub</a></nav>
  </div>
  <div class="footer-bottom">
    <p>© 2026 Vinokurov D. Pugin E.</p>
    <nav aria-label="Legal"><a href="/privacy">Privacy Policy</a><a href="/terms">Terms of Use</a><a href="/cookies">Cookie Policy</a></nav>
  </div>
</div></footer>"""


def mark(name):
    svg = (HERE / "icons" / (name + ".svg")).read_text(encoding="utf-8")
    assert re.fullmatch(r"<svg [^>]+>(?:<title>[^<]+</title>)?(?:<path [^>]+>(?:</path>)?)+</svg>", svg.strip())
    svg = re.sub(r"<title>.*?</title>", "", svg)
    return svg.strip().replace("<svg ", '<svg class="symbol" aria-hidden="true" focusable="false" ')


def tokens():
    items = {
        "repo": REPO,
        "version": VERSION,
        "stack": stack(),
        "github": mark("github"),
        "logo": '<img width="400" height="133" src="/assets/brand/getzilla-wordmark-0c93b1585250.webp" alt="Getzilla">',
        "agents": "".join(f"<li>{mark(name)} {text}</li>" for name, text in AGENTS),
    }
    for name, d in ICONS.items():
        items[name] = (
            f'<svg class="ic ic-{name}" aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="{d}"/></svg>'
        )
    # Display names follow .getzilla/demo/sample/verification-report.json, in fixture order.
    checks = [
        ("route-selection", "Task routing"),
        ("typed-spec", "Specification"),
        ("architecture", "Architecture"),
        ("governance", "Governance"),
        ("portable-browser-e2e", "Browser test (optional)"),
    ]
    items["results"] = "".join(
        f'<li data-check="{key}">{label}<span class="passed">{items["checkcircle"]} Passed</span></li>'
        if key != "portable-browser-e2e"
        else f'<li data-check="{key}">{label}<span class="skipped">{items["skip"]} Skipped</span></li>'
        for key, label in checks
    )
    return items


def expand(source, values):
    return re.sub(r"@([a-z]+)@", lambda m: values[m[1]], source)
