"""Collect the trusted security snapshots of the base branch for the cache action (GZDEV-422).

build: the valid snapshots of a refreshed store as one bundle directory. The save step of the
workflow uploads the directory; only a push run of the pinned branch builds. The command prints
one closed JSON line and never a verdict of the run: the step that calls it only warns.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import sys
from collections.abc import Mapping

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla.security_data import SecurityDataError  # noqa: E402
from getzilla.security_snapshot_cache import RUN_IDENTITY, build_bundle, release_bundle  # noqa: E402


def job_identity(environ: Mapping[str, str]) -> dict:
    """The identity of the running workflow as the runner reports it, plus the checker that ran."""
    return {'event': environ.get('GITHUB_EVENT_NAME'), 'ref': environ.get('GITHUB_REF'),
            'run_id': environ.get('GITHUB_RUN_ID'), 'run_attempt': environ.get('GITHUB_RUN_ATTEMPT'),
            'head_sha': environ.get('GITHUB_SHA'), 'checker_commit': environ.get('GETZILLA_CHECKER_SHA')}


def emit(record: dict) -> int:
    print(json.dumps(record, sort_keys=True))
    return 0 if record['status'] == 'pass' else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Collect the trusted security snapshots of the base branch.')
    parser.add_argument('command', choices=('build',))
    parser.add_argument('--root', type=pathlib.Path, default=ROOT,
                        help='the checkout of the trusted checker (default: the checkout of this script)')
    parser.add_argument('--database', type=pathlib.Path, required=True, help='the refreshed snapshot store')
    parser.add_argument('--tools', type=pathlib.Path, required=True, help='the tools directory of the refreshed run')
    parser.add_argument('--out', type=pathlib.Path, required=True, help='the new directory of the bundle')
    parser.add_argument('--uid', type=int, required=True, help='the user of the job: the save step reads the bundle as this user')
    parser.add_argument('--gid', type=int, required=True, help='the group of the job')
    args = parser.parse_args(argv)
    args.out = args.out.absolute()
    existed = args.out.exists()
    try:
        manifest = build_bundle(args.database, args.tools, args.root, args.out, job=job_identity(os.environ))
        size = release_bundle(args.out, args.uid, args.gid)
    except (SecurityDataError, OSError) as exc:
        # The save step runs only after a complete record, so nothing half-made stays behind.
        if not existed:
            shutil.rmtree(args.out, ignore_errors=True)
        return emit({'kind': 'trusted-snapshot-cache-build', 'status': 'fail',
                     'reason': (str(exc) or type(exc).__name__)[:160]})
    return emit({'kind': 'trusted-snapshot-cache-build', 'status': 'pass', 'cache': 'built', 'bytes': size,
                 'sources': sorted(manifest['snapshots']), 'trivy_db': manifest['trivy_db'] is not None,
                 **{name: manifest[name] for name in RUN_IDENTITY}})


if __name__ == '__main__':
    sys.exit(main())
