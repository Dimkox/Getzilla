"""Restore and publish the trusted security snapshots of the base branch (GZDEV-422).

restore: the newest bundle of the base scope into a new directory, or a plain miss.
publish: the valid snapshots of a refreshed store as one cache entry; only a push run of the
pinned branch publishes. Each command prints one closed JSON line. The token of the cache
service is read from the environment of the job and never appears in an output.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import tempfile
from collections.abc import Mapping

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla.security_data import SecurityDataError  # noqa: E402
from getzilla.security_snapshot_cache import CacheService, publish, restore  # noqa: E402


def job_identity(environ: Mapping[str, str]) -> dict:
    """The identity of the running workflow as the runner reports it, plus the checker that ran."""
    return {'event': environ.get('GITHUB_EVENT_NAME'), 'ref': environ.get('GITHUB_REF'),
            'run_id': environ.get('GITHUB_RUN_ID'), 'run_attempt': environ.get('GITHUB_RUN_ATTEMPT'),
            'head_sha': environ.get('GITHUB_SHA'), 'checker_commit': environ.get('GETZILLA_CHECKER_SHA')}


def emit(record: dict) -> int:
    print(json.dumps(record, sort_keys=True))
    return 0 if record['status'] == 'pass' else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Restore or publish the trusted security snapshots of the base branch.')
    parser.add_argument('command', choices=('restore', 'publish'))
    parser.add_argument('--root', type=pathlib.Path, default=ROOT,
                        help='the checkout of the trusted checker (default: the checkout of this script)')
    parser.add_argument('--out', type=pathlib.Path, help='restore: the new directory of the bundle')
    parser.add_argument('--run-id', help='restore: the id of this run (default: GITHUB_RUN_ID)')
    parser.add_argument('--database', type=pathlib.Path, help='publish: the refreshed snapshot store')
    parser.add_argument('--tools', type=pathlib.Path, help='publish: the tools directory of the refreshed run')
    parser.add_argument('--scratch', type=pathlib.Path, help='publish: a private directory for the bundle')
    args = parser.parse_args(argv)
    service = CacheService.from_environment()
    if args.command == 'restore':
        if args.out is None:
            parser.error('--out is required')
        try:
            record = restore(service, args.run_id or os.environ.get('GITHUB_RUN_ID'), args.out)
        except SecurityDataError as exc:
            record = {'kind': 'trusted-snapshot-cache-restore', 'status': 'pass', 'cache': 'absent', 'reason': str(exc)[:160]}
        return emit(record)
    if args.database is None or args.tools is None or args.scratch is None:
        parser.error('--database, --tools and --scratch are required')
    if service is None:
        return emit({'kind': 'trusted-snapshot-cache-publish', 'status': 'pass', 'cache': 'unconfigured'})
    args.scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix='security-snapshot-', dir=args.scratch) as scratch:
            record = publish(service, args.database, args.tools, args.root, scratch, job=job_identity(os.environ))
    except SecurityDataError as exc:
        record = {'kind': 'trusted-snapshot-cache-publish', 'status': 'fail', 'reason': str(exc)[:160]}
    return emit(record)


if __name__ == '__main__':
    sys.exit(main())
