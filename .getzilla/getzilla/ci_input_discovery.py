"""Non-gating official discovery; never installs or mutates committed pins."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import tempfile
from pathlib import Path

from . import current_workflows, latest_releases as releases
from .ci_inputs import _git_url, load_path
from .skill_preflight import canonical, digest


def _discover_bmad(home, fetch, previous):
    spec = current_workflows.components()['bmad']
    release = releases.github_release(spec['repository'], fetch)
    tag = release['tag_name']
    commit = current_workflows._commit(spec['repository'], tag, fetch)
    if (tag, commit) == (previous['tag'], previous['commit']):
        return previous
    source = current_workflows._source(home, spec['repository'], commit,
                                       current_workflows._BMAD_DEFAULT_SOURCES,
                                       version=release['version'])
    inventory = digest(canonical([[name, digest(body)] for name, body in sorted(source.items())]))
    # Validate the same bounded data-only payload as acceptance. Publishing a
    # candidate is not authority: the new digest/source needs independent review.
    current_workflows._bmad_v7_payload(source, 'qwen', dict(tag=tag, commit=commit,
        version=release['version'], metadata_sha256=release['metadata_sha256']),
        pinned_inventory=inventory)
    return dict(tag=tag, commit=commit, inventory_sha256=inventory)


def discover(current, home, fetch):
    candidate = copy.deepcopy(current)
    refusals = {}
    resolvers = {'linux': lambda: releases.git_source(fetch),
                 'windows-x64': lambda: releases.git_windows(fetch, 'x64'),
                 'windows-arm64': lambda: releases.git_windows(fetch, 'arm64')}
    for key, resolve in resolvers.items():
        try:
            target = resolve()
            if target.requirements.get('checksum_lag'):
                announced = target.requirements.get('announced_version')
                refusals[key] = f'unqualified upstream {announced}; published checksum missing'
                continue
            row = dict(version=target.version, filename=target.filename, sha256=target.sha256)
            expected_url = _git_url(key, row)
            if row != current['git'][key]:
                if expected_url != target.url:
                    raise ValueError('official artifact identity mismatch')
                target.verify(fetch(target.url))
                candidate['git'][key] = row
        except (OSError, ValueError, KeyError, TypeError) as error:
            refusals[key] = type(error).__name__
    try:
        candidate['bmad'] = _discover_bmad(home, fetch, current['bmad'])
    except (OSError, ValueError, KeyError, TypeError) as error:
        refusals['bmad'] = type(error).__name__
    status = 'refused' if refusals else 'unchanged' if candidate == current else 'review_required'
    report = dict(status=status, refusals=refusals,
                  candidate=candidate if status == 'review_required' else None)
    # Include observed proposal identities in a refusal fingerprint too.
    report['drift_key'] = hashlib.sha256(canonical(dict(current=current, observed=candidate,
                                                         refusals=refusals))).hexdigest()
    return report


def main():
    from .release_transport import _release_fetch
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    current, _, _ = load_path(args.manifest.resolve())
    with tempfile.TemporaryDirectory(prefix='getzilla-ci-discovery-') as home:
        report = discover(current, Path(home), _release_fetch)
    with args.report.open('x', encoding='utf-8') as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write('\n')
    print(report['status'], report['drift_key'])


if __name__ == '__main__':
    main()
