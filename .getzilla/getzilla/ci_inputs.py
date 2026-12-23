"""Candidate-owned, CI-only pinned dependency inputs.

Ordinary installers and updates continue resolving verified current releases.
The platform acceptance harness selects the manifest from its clean candidate.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from .latest_releases import Target, metadata


ENV = 'GETZILLA_CI_PIN_MANIFEST'
MANIFEST = 'scripts/ci-inputs.json'


def _hex(value, size):
    return isinstance(value, str) and re.fullmatch(f'[a-f0-9]{{{size}}}', value) is not None


def load():
    if ENV not in os.environ:
        return None
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        raise ValueError('CI input pins require Actions acceptance')
    pins = load_path(Path(os.environ[ENV]))
    if not _hex(os.environ.get('GETZILLA_CI_PIN_SHA256'), 64) or pins[2] != os.environ['GETZILLA_CI_PIN_SHA256']:
        raise ValueError('CI manifest digest differs from selected candidate')
    return pins


def load_path(path):
    if not path.is_absolute():
        raise ValueError('CI input manifest must be absolute')
    with path.open('rb') as handle:
        raw = handle.read(16385)
    if not 0 < len(raw) <= 16384:
        raise ValueError('CI input manifest size')
    source = path.as_uri()
    data = metadata(lambda _: raw, source)
    if (type(data) is not dict or set(data) != {'schema', 'git', 'bmad'}
            or data['schema'] != 'getzilla-ci-inputs-v1' or type(data['git']) is not dict
            or set(data['git']) != {'linux', 'windows-x64', 'windows-arm64'}):
        raise ValueError('CI input manifest schema')
    bmad = data['bmad']
    if (type(bmad) is not dict or set(bmad) != {'tag', 'commit', 'inventory_sha256'}
            or not isinstance(bmad['tag'], str) or not re.fullmatch(r'v\d+\.\d+\.\d+', bmad['tag'])
            or not _hex(bmad['commit'], 40) or not _hex(bmad['inventory_sha256'], 64)):
        raise ValueError('CI BMAD pin malformed')
    for key, row in data['git'].items():
        _git_url(key, row)
    return data, source, hashlib.sha256(raw).hexdigest()


def _git_url(key, row):
    if (type(row) is not dict or set(row) != {'version', 'filename', 'sha256'}
            or not isinstance(row['version'], str) or not isinstance(row['filename'], str)
            or not _hex(row['sha256'], 64)):
        raise ValueError('CI Git pin malformed')
    version, name = row['version'], row['filename']
    if key == 'linux':
        if not re.fullmatch(r'\d+\.\d+\.\d+', version) or name != f'git-{version}.tar.gz':
            raise ValueError('CI Git source identity mismatch')
        return 'https://www.kernel.org/pub/software/scm/git/' + name
    match = re.fullmatch(r'(\d+\.\d+\.\d+)\.windows\.(\d+)', version)
    suffix = {'windows-x64': '64-bit', 'windows-arm64': 'arm64'}.get(key)
    if (not match or not suffix or name not in
            {f'MinGit-{match[1]}-{suffix}.zip', f'MinGit-{match[1]}.{match[2]}-{suffix}.zip'}):
        raise ValueError('CI Git Windows artifact identity mismatch')
    return f'https://github.com/git-for-windows/git/releases/download/v{version}/{name}'


def git_target(system, arch, installed):
    pins = load()
    if pins is None:
        return None
    data, source, metadata_digest = pins
    key = f'windows-{arch}' if system == 'windows' else system
    row = data['git'].get(key)
    url = _git_url(key, row)
    if installed is not None and installed != (row['version'], row['sha256']):
        raise ValueError('CI Git install resolution differs from committed pin')
    return Target('git', row['version'], url, sha256=row['sha256'], filename=row['filename'],
                  metadata_url=source, metadata_sha256=metadata_digest)


def bmad_identity():
    pins = load()
    if pins is None:
        return None
    data, _, metadata_digest = pins
    row = data['bmad']
    return dict(tag=row['tag'], version=row['tag'][1:], commit=row['commit'],
                metadata_sha256=metadata_digest), row['inventory_sha256']
