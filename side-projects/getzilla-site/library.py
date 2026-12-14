"""Build Getzilla's library from the exported articles and their actual CSV files."""

from dataclasses import dataclass
from functools import lru_cache
from html import escape, unescape
from pathlib import Path
import csv
import re


ORIGINAL = Path(__file__).resolve().with_name("content")
DIRECTORIES = {
    "/guides": (
        "Engineering guides",
        "Pick a change you’re working on. Each guide includes a worked example "
        "and a worksheet you can adapt to your own repository.",
    ),
    "/templates": (
        "CSV templates",
        "Download a worksheet or open its companion article to see how to use it. "
        "Replace the sample rows with evidence from your own project.",
    ),
    "/services": (
        "Task briefs",
        "Use these briefs to agree on scope, tests and acceptance criteria before work starts. "
        "Each one covers a specific change to an existing codebase.",
    ),
}

BRIEFS = {
    "ai-code-cleanup": (
        "Clean up AI-generated code",
        "Pick one problem in a working prototype, reproduce it and define what a reviewer should verify after the fix.",
    ),
    "bug-fixing": (
        "Fix a reproducible bug",
        "Capture the smallest failing example and keep it as a regression test for the repaired code.",
    ),
    "test-automation": (
        "Automate a critical test",
        "Choose a user journey, make its test data repeatable and decide what a failure in CI should show.",
    ),
    "code-refactoring": (
        "Refactor without changing behavior",
        "Identify the code that slows development, document the behavior to preserve and set a stopping point.",
    ),
    "unit-testing": (
        "Add unit tests to existing code",
        "Turn a business rule into boundary cases, expected results and a test command the next maintainer can run.",
    ),
    "legacy-modernization": (
        "Plan a legacy migration",
        "Map dependencies, choose the first piece to migrate and agree on how to verify and roll back the change.",
    ),
    "software-maintenance": (
        "Define maintenance responsibilities",
        "Separate the current backlog from ongoing support. Record who owns each fix, release decision and handover.",
    ),
}

TOPICS = {
    "ac": "AI development",
    "aq": "AI development",
    "vc": "AI development",
    "as": "Security",
    "bf": "Bug fixes",
    "cr": "Code review",
    "lc": "Legacy systems",
    "lm": "Legacy systems",
    "rf": "Refactoring",
    "sm": "Maintenance",
    "ta": "Test automation",
    "td": "Technical debt",
    "ut": "Unit testing",
}

# Each article ends with one concrete way to use the worksheet on the next change.
PROMPTS = {
    "ac-01": "Pick one cleanup item and show that its original failure can no longer be reproduced.",
    "ac-02": "Choose one release risk and make its test result part of the pull request.",
    "ac-03": "Save a reproducer for the original failure and run it against the proposed fix.",
    "aq-01": "List the behaviors your agent changed and identify a check for each one.",
    "aq-02": "Choose a quality concern and record the result a reviewer should expect.",
    "as-01": "Describe which users should have access to the changed behavior and test both outcomes.",
    "as-02": "Pair a remediation item with a regression check and assign a reviewer.",
    "as-04": "Replace one prototype shortcut and show how the new behavior handles unexpected input.",
    "as-05": "Select an item from the checklist and agree on the result that would satisfy it.",
    "bf-01": "Include the original failure, expected behavior and regression test in the task brief.",
    "bf-02": "Capture the failing test before the fix and compare its result on the final commit.",
    "cr-01": "Pick a behavior from the review sheet and point the reviewer to a test that covers it.",
    "cr-02": "Ask a second reviewer to trace an AI-written change back to the original requirement.",
    "cr-03": "Decide which checks report findings and which your repository must require before merge.",
    "cr-04": "Use a past defect as a benchmark when comparing reviewers on the same diff.",
    "cr-05": "Document where code, prompts and review reports may be processed before selecting a deployment.",
    "cr-08": "Choose a known issue and compare how each reviewer explains its impact and proposed fix.",
    "lc-01": "Record how a legacy component behaves today before changing its implementation.",
    "lc-02": "Add a characterization test for the behavior you want the refactor to preserve.",
    "lm-01": "Define a first migration step with its own acceptance test and rollback plan.",
    "lm-02": "Ask each provider for a sample change with reproducible test and review results.",
    "lm-03": "Define how to compare the old and new implementations on the same input.",
    "lm-04": "Give the first migration increment an owner and a measurable acceptance condition.",
    "lm-05": "Try one migration pattern on a small module and record what the comparison shows.",
    "lm-06": "Test both routes through the migration boundary before switching traffic.",
    "rf-01": "Name one behavior that must stay the same and capture its output before the refactor.",
    "rf-02": "Ask a provider to demonstrate how it verifies preserved behavior on a sample change.",
    "rf-03": "Keep the behavior change and the structural cleanup in separate pull requests.",
    "rf-04": "Pick one refactoring technique and run the same checks before and after the edit.",
    "rf-05": "Exercise a Java caller that depends on the method’s return value or exception behavior.",
    "rf-06": "Compare the order of asynchronous callbacks before and after the JavaScript refactor.",
    "rf-07": "Test whether the refactored Python function still handles mutation and exceptions as expected.",
    "rf-08": "Give the agent an example of behavior to preserve and ask an independent reviewer to check the diff.",
    "sm-01": "Give each maintenance item an owner and an explicit condition for closing it.",
    "sm-02": "Take one maintenance request and write down which existing behavior it might affect.",
    "sm-04": "Use one recent maintenance task to compare estimated work with the checks and review it needed.",
    "sm-05": "Link a maintenance request to the checks and review that support closing it.",
    "ta-01": "Choose a critical user journey and show that the automated test detects a meaningful failure.",
    "ta-03": "Ask each provider to demonstrate a repeatable check on the same representative journey.",
    "ta-04": "Choose the smallest test that can detect the failure you care about.",
    "ta-05": "Pick the highest-risk behavior in the plan and define the result a reviewer should see.",
    "ta-06": "Separate fast feedback from required CI checks and record which ones must pass before merge.",
    "ta-07": "Run the same example through each framework and compare how easy it is to diagnose failures.",
    "ta-09": "Include the commit, failing behavior and reproduction steps in a test report.",
    "ta-10": "Repeat a Selenium scenario with isolated test data and inspect its failure output.",
    "ta-11": "Use a Playwright assertion that checks the user-visible outcome of the changed flow.",
    "ta-12": "Identify the final user-visible outcome and verify it across the full journey.",
    "ta-13": "Choose a representative device and record how the changed flow handles a permission decision.",
    "ta-17": "Compare two automation tools using one known failure and the same expected outcome.",
    "ta-18": "Verify that an AI-generated test fails when the behavior it protects is missing.",
    "ta-20": "Review the assertions in a recorded flow and confirm they catch a wrong outcome.",
    "ta-21": "Test a small UI change and inspect how the tool reports and handles a changed selector.",
    "ta-23": "Document which parts of the automated flow need code review and who owns them.",
    "td-01": "Select one debt item, document its effect and define the smallest change that would resolve it.",
    "td-02": "Replace an illustrative debt item with a real example and its acceptance check.",
    "td-03": "Record a baseline before the repair so a reviewer can compare the same measure afterward.",
    "td-04": "Pair the most costly source of change friction with a testable improvement.",
    "td-05": "Turn one register entry into a pull request and link the results back to that row.",
    "td-06": "Give one debt item an owner, a proposed repair and a check for closing it.",
    "td-07": "Compare the original symptom with the result observed after the repair.",
    "td-09": "Bring a debt item into the sprint with a test your team can use to accept the change.",
    "td-10": "Choose a duplicated rule left by an AI agent and verify that both callers still agree after cleanup.",
    "td-14": "Identify the kind of debt involved and choose a check that measures its practical effect.",
    "ut-01": "Specify a business rule, a boundary case and the expected value before asking for a test.",
    "ut-02": "Change a boundary input and check the exact output the rule should produce.",
    "ut-03": "Strengthen one weak assertion and show that it catches a wrong result.",
    "ut-04": "Choose which behavior to check in isolation and which needs a real dependency.",
    "ut-05": "Trace one functional requirement to the unit tests that cover its underlying rules.",
    "ut-06": "Test one rule in isolation and one visible outcome through the component.",
    "ut-07": "Use the original defect to choose the right boundary for a regression check.",
    "ut-08": "Try the same boundary cases with each tool and compare the failure messages.",
    "ut-10": "Check a generated assertion against an independently calculated expected result.",
    "ut-13": "Use a Python fixture that isolates the changed behavior from shared state.",
    "ut-14": "Verify both the response status and body for the changed FastAPI endpoint.",
    "ut-15": "Add a table-driven Go case for the input that triggered the change.",
    "ut-16": "Cover the Java method’s boundary values and expected exceptions in a focused test.",
    "ut-17": "Add a parameterized xUnit case for a boundary in the changed C# rule.",
    "ut-18": "Await the JavaScript result before checking the value or expected rejection.",
    "ut-19": "Isolate the Node.js module’s dependencies and assert the behavior its caller observes.",
    "ut-21": "Check the visible React state after a user action completes.",
    "ut-22": "Decide which Angular behavior needs a component fixture and which can run in isolation.",
    "ut-23": "Use a Flutter widget test for a visible outcome and a unit test for its underlying rule.",
    "ut-24": "Document which AEM behavior the mock covers and which needs a runtime check.",
    "ut-25": "Use Cypress to verify one outcome at the component boundary.",
    "ut-26": "Supply a small dbt fixture and compare the output rows with the expected transformation.",
    "ut-27": "Record which Terraform assertions can run in a plan and which need a separate environment.",
    "ut-28": "Reset the C fixture between µnit cases and verify the function’s boundary behavior.",
    "ut-29": "Reset Jest mocks between cases and assert the observable result of the changed function.",
    "vc-01": "Turn a working demo into a task with one example of success and one expected failure.",
}

ARROW = (
    '<svg class="lib-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.8"><path d="M4 12h16m-7-7 7 7-7 7"/></svg>'
)
DOWNLOAD = (
    '<svg class="lib-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.8"><path d="M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5"/></svg>'
)
SEARCH = (
    '<svg class="lib-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.8"><circle cx="10.5" cy="10.5" r="7"/>'
    '<path d="m16 16 5 5"/></svg>'
)


@dataclass(frozen=True)
class Entry:
    route: str
    title: str
    description: str
    topic: str
    code: str
    download: str
    fields: str


@lru_cache(maxsize=1)
def catalog():
    """Keep the original editorial order within each directory."""
    entries = {}
    for folder in ("/templates", "/guides", "/services"):
        page = (ORIGINAL / folder[1:] / "index.html").read_text(encoding="utf-8")
        for route, title, description in re.findall(r'<h2><a href="(/[^"]+)">([^<]+)</a></h2><p>(.*?)</p>', page, re.S):
            article = (ORIGINAL / route[1:] / "index.html").read_text(encoding="utf-8")
            download, code = re.search(r'href="(/downloads/([\w-]+)-worksheet\.csv)"', article).groups()
            with (ORIGINAL / download[1:]).open(encoding="utf-8-sig", newline="") as stream:
                fields = " · ".join(next(csv.reader(stream)))
            if folder == "/services":
                title, description = BRIEFS[route.split("/")[-1]]
            topic = TOPICS[code.split("-")[0]]
            entries[route] = Entry(route, unescape(title), unescape(description), topic, code, download, fields)
    if not entries:
        raise ValueError("No worksheets found in the exported library")
    return entries


def controls(entries, noun):
    options = "".join(
        f'<option value="{escape(topic)}">{escape(topic)}</option>'
        for topic in sorted({item.topic for item in entries})
    )
    return f"""
    <div class="lib-filter" role="search" aria-label="Filter {noun}" hidden>
      <label class="lib-search">{SEARCH}
        <input type="search" placeholder="Search {noun}…" aria-label="Search {noun}"
               autocomplete="off" aria-controls="lib-results">
      </label>
      <select aria-label="Filter by topic" aria-controls="lib-results">
        <option value="">All topics</option>{options}
      </select>
      <button type="button" class="lib-reset" disabled>Reset</button>
    </div>
    <p class="lib-count" role="status" aria-atomic="true" data-label="{noun}">{len(entries)} {noun}</p>
    <p class="lib-empty" hidden>Try a shorter search or choose a different topic.</p>"""


def result(item, csv_mode):
    topic, title = escape(item.topic), escape(item.title)
    if csv_mode:
        return f"""
        <li class="lib-file" data-topic="{topic}">
          <span class="lib-topic">{topic}</span>
          <div><h2><a href="{item.route}">{title}</a></h2><p>{escape(item.fields)}</p></div>
          <a class="lib-csv" href="{item.download}" download aria-label="Download {title} as CSV">
            {DOWNLOAD} CSV
          </a>
        </li>"""
    return f"""
        <li class="lib-guide" data-topic="{topic}">
          <span class="lib-topic">{topic}</span>
          <h2><a href="{item.route}">{title}{ARROW}</a></h2>
          <p>{escape(item.description)}</p>
        </li>"""


def directory(route):
    title, intro = DIRECTORIES[route]
    csv_mode = route == "/templates"
    entries = [item for path, item in catalog().items() if csv_mode or path.startswith(route + "/")]
    noun = "worksheets" if csv_mode else "guides"
    toolbar = controls(entries, noun) if route != "/services" else ""
    links = "".join(
        f'<a href="{path}"' + (' aria-current="page"' if path == route else "") + f">{label}</a>"
        for path, label in [("/guides", "Guides"), ("/templates", "Templates"), ("/services", "Task briefs")]
    )
    return f"""<main id="main" tabindex="-1" class="library listing">
    <div class="shell">
      <nav class="breadcrumbs" aria-label="Breadcrumb"><ol><li><a href="/">Home</a></li>
        <li aria-current="page">Library</li></ol></nav>
      <nav class="lib-nav" aria-label="Library">{links}</nav>
      <h1>{title}</h1>
      <p class="lead">{intro}</p>
      {toolbar}
      <ul class="{"lib-files" if csv_mode else "lib-guides"}" id="lib-results">
        {"".join(result(item, csv_mode) for item in entries)}
      </ul>
    </div>
    </main>"""


def article(route, main):
    item = catalog()[route]
    label = {"/services": "Task brief", "/guides": "Guide", "/templates": "Template"}[route.rsplit("/", 1)[0]]
    main = re.sub(r"<main[^>]*>", '<main id="main" tabindex="-1" class="library reading">', main, count=1)
    main = main.replace('<a href="/services">Services</a>', '<a href="/services">Task briefs</a>')
    main = re.sub(
        r'<span class="eyebrow">.*?</span>',
        f'<span class="eyebrow">{label} &nbsp;/&nbsp; {escape(item.topic)}</span>',
        main,
        count=1,
    )
    if route.startswith("/services/"):
        main = re.sub(
            r'<li aria-current="page">.*?</li>', f'<li aria-current="page">{escape(item.title)}</li>', main, count=1
        )
        main = re.sub(r"<h1>.*?</h1>", f"<h1>{escape(item.title)}</h1>", main, count=1)
    main = re.sub(
        r'<h3><a href="(/services/[^"]+)">.*?</a></h3>',
        lambda m: f'<h3><a href="{m[1]}">{escape(catalog()[m[1]].title)}</a></h3>',
        main,
    )
    main = re.sub(r"<h2>Questions about .*?</h2>", "<h2>Common questions</h2>", main)
    main = main.replace("Continue with a related task", "Related reading")
    main = main.replace("Download this worksheet (CSV)", DOWNLOAD + " Download CSV")
    main = main.replace("Working sheet", "Worksheet")
    main = main.replace(
        "</header>", '<a class="lib-jump" href="#working-sheet">View worksheet ' + ARROW + "</a></header>", 1
    )
    next_step = f"""<section class="next-step">
      <span class="eyebrow">{escape(item.topic)} &nbsp;/&nbsp; Getzilla</span>
      <h2>Apply this to a pull request</h2>
      <p>{escape(PROMPTS[item.code])}</p>
      <p>Getzilla selects checks for the change and records test results and independent review
      for the version they cover. Your repository rules determine which checks must pass before merge.</p>
      <div class="lib-actions"><a class="btn" href="/#how">How it works {ARROW}</a>
      <a class="btn secondary" href="/#install">Get started</a>
      <a class="lib-price" href="/#pricing">Pricing</a></div>
    </section>"""
    main = re.sub(r'<section class="next-step">.*?</section>', next_step, main, count=1, flags=re.S)
    # Put the contents first for keyboard users, and collapse them on narrow screens with JS.
    toc = re.search(r'<aside class="toc".*?</aside>', main, re.S)[0]
    main = main.replace(toc, "")
    toc = toc.replace("<strong>On this page</strong>", "<details open><summary>On this page</summary>")
    toc = toc.replace("</aside>", "</details></aside>")
    return main.replace('<div class="reading-layout">', '<div class="reading-layout">' + toc, 1)


def render(route: str, original_main: str) -> str:
    if route in DIRECTORIES:
        return directory(route)
    if route in ("/privacy", "/terms", "/cookies"):
        return re.sub(r"<main[^>]*>", '<main id="main" tabindex="-1" class="library legal">', original_main, count=1)
    return article(route, original_main)
