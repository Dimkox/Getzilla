# getzilla.app

Source for the [Getzilla website](https://getzilla.app/) published on 14 December 2026. The static build includes the homepage, an engineering library, 89 CSV worksheets and the legal pages. The [previous one-page template](../getzilla-landing/) stays available for regression tests.

## Build and verify

Run these commands from this directory with Python 3.10 or later. The build and local checks use only the standard library. Use an empty output directory for each release so that obsolete assets cannot enter the manifest.

```sh
python build.py site
python check.py site --published
python build.py preview --preview
python check.py preview --preview
```

Open `preview/index.html` to navigate locally. Preview links are relative, the font is embedded, and tracking and indexing are disabled. The production build uses canonical root-relative URLs. Serve it from the domain root on a host that supports the rewrite rules in `content/.htaccess`.

[Published SHA-256 values](published.sha256) cover 203 files, including the server configuration. The 202 publicly served files were compared to the HTTPS responses. The server configuration was verified separately. The `--published` option compares the complete directory with that snapshot. For a future release, review the differences and update the manifest only after checking the new publication.

## Edit the site

| File | Purpose |
| --- | --- |
| [home.html](home.html) | Product, sample reports, Enterprise deployment, CI pricing and installation notes |
| [layout.py](layout.py) | Shared navigation, footer, release, agent icons and report labels |
| [stack.py](stack.py) | SVG illustration of the verification process |
| [library.py](library.py) | Directories, category mapping, article layout and one suggested action per worksheet |
| [content/](content/) | Page metadata, analytics, article text, directory entries, legal copy, worksheets and local assets |
| [site.css](site.css), [responsive.css](responsive.css), [site.js](site.js) | Shared styles, homepage, mobile menu, report selection and demo command controls |
| [library.css](library.css), [library.js](library.js) | Search, topic filters and article navigation |

The homepage uses `home.html` for the body and `content/index.html` for metadata and tracking. Directory pages use the entries in their respective content files. To change an article, edit its body and the corresponding listing. Keep the route and worksheet filename stable. For additions, update the sitemap, topics, prompts and expected counts in the checks.

The [product README](../../README.md), [Quickstart](../../QUICKSTART.md) and [demo fixtures](../../.getzilla/demo/sample/) supply the product facts. The third example describes [PR #647](https://github.com/Dimkox/Getzilla/pull/647) and its [historical run](https://github.com/Dimkox/Getzilla/actions/runs/46376248371). Run `python check.py site --upstream` to check the release, BMAD notice and bundled report against GitHub. That optional check requires network access. Revisit the installation notice when the published release changes.

## Browser checks

Use Chrome and Node.js 22.12 or later. Set `CHROME_PATH` for a nonstandard installation. The local browser checks use the built files and intercept analytics requests.

```sh
npm ci --ignore-scripts
node browser.cjs site
```

The test covers ten page types, sixteen viewport widths, the menu, sample reports, command selection, search, filters, accessibility rules and a JavaScript-disabled fallback. Pass `--live` to test the published URLs.

## Publishing

Back up the current document root outside the public directory. Upload changed assets first, then the interior pages, then the homepage. Preserve host-managed files and domain verification records. Verify HTTPS responses, redirect behavior and checksums. Restore the backed-up HTML if a release must be rolled back. Deploy only the production build. This source directory includes no hosting credentials or deployment jobs.

The brand artwork and [Onest font](content/assets/fonts/OFL.txt) come from getzilla.app. [Lobe Icons](https://github.com/lobehub/lobe-icons) supplies the agent and GitHub marks under the [MIT license](icons/LICENSE).
