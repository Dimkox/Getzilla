"""Disposable Linux source delivery proof. No public release or lifecycle authority."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import fsx  # noqa: E402
from getzilla.manifest import render_manifest, verify_manifest  # noqa: E402
from scripts import install_into, package_stack  # noqa: E402


class LabError(RuntimeError):
    pass


def verify_target(root, plan, *, empty_directories=()):
    expected = {}
    for row in plan['entries']:
        name = row['path']
        if row['action'] != 'create' or name in expected:
            raise LabError('target_inventory_mismatch')
        expected[name] = row
    expected_dirs = {part.as_posix() for name in expected for part in Path(name).parents if part != Path('.')}
    for name in empty_directories:
        expected_dirs.update(part.as_posix() for part in (Path(name), *Path(name).parents) if part != Path('.'))
    observed = set()
    observed_dirs = set()
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            path = Path(directory) / name
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise LabError('target_inventory_mismatch')
            observed_dirs.add(path.relative_to(root).as_posix())
        for name in files:
            observed.add((Path(directory) / name).relative_to(root).as_posix())
    if not expected or observed != set(expected) or observed_dirs != expected_dirs:
        raise LabError('target_inventory_mismatch')
    with fsx.ReadOnlyBoundRoot(root) as bound:
        for name, row in expected.items():
            value = bound.read(name, limit=row['size'])
            if value is None or (value.sha256, len(value.content), value.mode) != (
                    row['sha256'], row['size'], row['mode']):
                raise LabError('target_content_mismatch')
        bound.check()
    return len(expected)


def _extract_verified(archive, target, snapshot):
    entries = {item.relative_path: item for item in snapshot.entries}
    modes = dict(snapshot.member_modes)
    manifest = render_manifest(ROOT, entries=list(snapshot.entries))
    with zipfile.ZipFile(archive) as source:
        names = source.namelist()
        expected = set(entries) | {'MANIFEST.sha256'}
        if len(names) != len(expected) or set(names) != {'getzilla/' + name for name in expected}:
            raise LabError('artifact_inventory_mismatch')
        for name in sorted(expected):
            info = source.getinfo('getzilla/' + name)
            if name == 'MANIFEST.sha256':
                size, digest, mode = len(manifest), hashlib.sha256(manifest).hexdigest(), 0o100644
            else:
                value = entries[name]
                size, digest, mode = value.identity.size, value.digest, modes[name]
            if info.file_size != size or info.external_attr >> 16 != mode:
                raise LabError('artifact_content_mismatch')
            content = source.read(info)
            if hashlib.sha256(content).hexdigest() != digest:
                raise LabError('artifact_content_mismatch')
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(content)
            path.chmod(stat.S_IMODE(mode))
    if verify_manifest(target):
        raise LabError('artifact_manifest_mismatch')


def deliver_local(source_commit, source_tree):
    if sys.platform != 'linux' or (source_commit, source_tree) != package_stack._capture_release_head(ROOT):
        raise LabError('source_identity_mismatch')
    snapshot = package_stack._release_snapshot_from_tracked_head(ROOT)
    if (source_commit, source_tree) != (snapshot.head_oid, snapshot.tree_oid):
        raise LabError('source_identity_mismatch')
    # mkdtemp creates a private directory atomically in the process's selected temp root.
    lab = Path(tempfile.mkdtemp(prefix='getzilla-local-delivery-'))
    archive, unpacked, target, home = (lab / name for name in ('candidate.zip', 'source', 'app', 'home'))
    digest = package_stack.write_release_archive(ROOT, archive, snapshot)
    size = archive.stat().st_size
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
            raise LabError('artifact_content_mismatch')
    unpacked.mkdir(mode=0o700)
    home.mkdir(mode=0o700)
    _extract_verified(archive, unpacked, snapshot)
    selection = install_into.PayloadSelection((), engine_archive=True)
    plan = install_into.materialize_new(unpacked, target, selection=selection)
    files = verify_target(target, plan, empty_directories=install_into.EMPTY_DIRECTORIES)
    result = subprocess.run([sys.executable, '-I', '-B', str(unpacked / 'scripts/getzilla_components.py'),
                             'status', '--project', str(target)], cwd=target, check=True,
                            capture_output=True, timeout=30,
                            env={'HOME': str(home), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TMPDIR': str(lab)})
    status = json.loads(result.stdout)
    if status.get('agents') != [] or status.get('selection_state') != 'selected':
        raise LabError('target_status_mismatch')
    if verify_target(target, plan, empty_directories=install_into.EMPTY_DIRECTORIES) != files:
        raise LabError('target_inventory_mismatch')
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != digest or archive.stat().st_size != size:
            raise LabError('artifact_content_mismatch')
    package_stack._require_release_head(ROOT, package_stack._ReleaseHead(source_commit, source_tree))
    return {'state': 'local_delivery_observed', 'scope': 'disposable_linux_lab', 'source_commit': source_commit,
            'source_tree': source_tree, 'artifact_sha256': digest, 'artifact_size': size, 'target_files': files,
            'lab_path': str(lab), 'target_component_status': status['selection_state'],
            'public_release': 'not_run', 'production_target': 'not_run', 'factory_qualification': 'not_run'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-head', required=True)
    parser.add_argument('--expected-tree', required=True)
    args = parser.parse_args()
    print(json.dumps(deliver_local(args.expected_head, args.expected_tree), sort_keys=True))


if __name__ == '__main__':
    main()
