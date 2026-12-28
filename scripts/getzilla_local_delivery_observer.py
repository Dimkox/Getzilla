"""Observe one explicitly enrolled fresh Linux merge, then deliver locally once.

Uses the existing operator's read-only GitHub observations and successful
normal automerge journal. Never initiates review, merge, or public release.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from uuid import UUID

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import gz_automerge  # noqa: E402

REPOSITORY = 'Dimkox/Getzilla'
BRANCH = 'l5/linux-only-20261225'
LAB_MOUNT = '/delivery-lab'
URL = 'https://github.com/Dimkox/Getzilla.git'
SHA = re.compile(r'[0-9a-f]{40}')
DIGEST = re.compile(r'[0-9a-f]{64}')


class ObserverError(RuntimeError):
    pass


def _oid(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ObserverError('invalid_git_identity')
    return value


def _private_dir(path):
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ObserverError('untrusted_observer_directory')


def _read(path, *, missing=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if missing:
            return None
        raise
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 1048576):
            raise ObserverError('untrusted_observer_record')
        content = stream.read(1048577)
        if len(content) != info.st_size or os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns:
            raise ObserverError('changing_observer_record')
        return json.loads(content, object_pairs_hook=gz_automerge.unique_object)


def _save_once(root, name, value):
    # Exclusive durable marker: interrupted creation blocks a blind retry.
    fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _pull(api, number, expected_head):
    pull = api(f'repos/{REPOSITORY}/pulls/{number}')
    if (type(number) is not int or number <= 0 or pull.get('number') != number
            or pull['head']['sha'] != expected_head or pull['head']['repo']['full_name'] != REPOSITORY
            or pull['base']['repo']['full_name'] != REPOSITORY or pull['base']['ref'] != BRANCH):
        raise ObserverError('pull_binding_mismatch')
    return pull


def _tip(api):
    reply = api(f'repos/{REPOSITORY}/git/ref/heads/{BRANCH}')
    if reply.get('ref') != 'refs/heads/' + BRANCH or reply['object']['type'] != 'commit':
        raise ObserverError('branch_binding_mismatch')
    return _oid(reply['object']['sha'])


def arm(root, number, head, automerge_state, api):
    _private_dir(root)
    _oid(head)
    if (not gz_automerge.valid_state(automerge_state) or f'__merge_attempt__:{number}' in automerge_state
            or str(automerge_state.get(str(number), '')).startswith(f'# {number}: слит SHA ')):
        raise ObserverError('prior_merge_or_attempt')
    pull = _pull(api, number, head)
    base = _oid(pull['base']['sha'])
    if pull.get('state') != 'open' or pull.get('merged') is not False or pull.get('draft') is not False or _tip(api) != base:
        raise ObserverError('fresh_open_pull_required')
    record = {'number': number, 'head': head, 'base': base}
    _save_once(root, 'selected.json', record)
    return {'state': 'armed', **record}


def auto_arm(root, publisher, issue, base, automerge_state, api, manifest_identity, candidate_branch):
    """Enroll only the root-selected issue/base from its canonical operator journal."""
    _private_dir(root)
    _oid(base)
    if type(issue) is not int or issue <= 0 or not gz_automerge.valid_state(automerge_state):
        raise ObserverError('invalid_selected_mission')
    if not publisher.exists():
        return {'state': 'awaiting_publication'}
    _private_dir(publisher)
    matches = []
    for index, path in enumerate(publisher.iterdir()):
        if index >= 16384:
            raise ObserverError('publisher_inventory_unbounded')
        if not re.fullmatch(r'[0-9a-f-]{36}\.json', path.name):
            continue
        entry = _read(path)
        meta = entry.get('manifest', {})
        if meta.get('issue') != issue or meta.get('base') != base or entry.get('base_ref') != BRANCH:
            continue
        if (set(entry) != {'stage', 'number', 'manifest', 'base_ref'} or meta.get('base_ref') != BRANCH
                or str(UUID(meta['run_id'])) + '.json' != path.name):
            raise ObserverError('publisher_journal_mismatch')
        manifest_identity(meta)
        matches.append((entry, meta))
    if not matches:
        return {'state': 'awaiting_publication'}
    if len(matches) != 1:
        raise ObserverError('publisher_journal_ambiguous')
    entry, meta = matches[0]
    if entry['stage'] != 'reviewed':
        return {'state': 'awaiting_publication'}
    number, head, run = entry['number'], _oid(meta['head']), meta['run_id']
    pull = _pull(api, number, head)
    title = f"Factory #{issue} task {meta['task_id']} run {run} base {base} model {meta['model']}"
    body = title + f"\n\nReview the changes for #{issue} at {head}."
    if (pull['head']['ref'] != candidate_branch(meta, BRANCH) or pull['base']['sha'] != base
            or pull.get('title') != title):
        raise ObserverError('publisher_pull_mismatch')
    if pull.get('body') != body:
        from scripts.gz_publish import verified_trail_link
        if not verified_trail_link(api, pull, body, base):
            raise ObserverError('publisher_pull_mismatch')
    selected = {'number': number, 'head': head, 'base': base, 'issue': issue, 'run_id': run}
    if pull.get('state') == 'open' and pull.get('merged') is False and pull.get('draft') is False:
        if _tip(api) != base:
            raise ObserverError('fresh_open_pull_required')
    elif (automerge_state.get(str(number)) == f'# {number}: слит SHA {head}'
          and f'__merge_attempt__:{number}' not in automerge_state):
        _binding(api, selected)
    else:
        # A merge may have occurred just before its genuine journal readback.
        return {'state': 'awaiting_automerge'}
    _save_once(root, 'selected.json', selected)
    return {'state': 'armed', **selected}


def _profile():
    path = Path('/etc/systemd/system/getzilla-packet.conf')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o644 or not 0 < info.st_size <= 320):
            raise ObserverError('untrusted_linux_profile')
        data = stream.read(321)
        if len(data) != info.st_size or os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns:
            raise ObserverError('changing_linux_profile')
    match = re.fullmatch(rb'FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2\.json\n'
                         rb'FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\nFACTORY_PACKET_BASE=([0-9a-f]{40})\n'
                         rb'FACTORY_PACKET_BASE_REF=l5/linux-only-20261225\nFACTORY_LINUX_ONLY_ISSUE=([1-9][0-9]{0,18})\n', data)
    if match is None or int(match[2]) > 2**63 - 1:
        raise ObserverError('explicit_linux_profile_required')
    return int(match[2]), match[1].decode('ascii')


def _binding(api, selected):
    pull = _pull(api, selected['number'], selected['head'])
    merge = _oid(pull.get('merge_commit_sha'))
    if (pull.get('state') != 'closed' or pull.get('merged') is not True or pull.get('draft') is not False
            or pull['base']['sha'] != selected['base'] or _tip(api) != merge):
        raise ObserverError('fresh_merged_tip_required')
    commit = api(f'repos/{REPOSITORY}/git/commits/{merge}')
    head = api(f'repos/{REPOSITORY}/git/commits/{selected["head"]}')
    tree = _oid(commit['tree']['sha'])
    if (commit['sha'] != merge or head['sha'] != selected['head'] or head['tree']['sha'] != tree
            or [item['sha'] for item in commit['parents']] != [selected['base'], selected['head']]):
        raise ObserverError('merge_tree_or_parents_mismatch')
    return merge, tree


def _validate_receipt(receipt, merge, tree):
    fields = {'state', 'scope', 'source_commit', 'source_tree', 'artifact_sha256', 'artifact_size',
              'target_files', 'lab_path', 'target_component_status', 'public_release', 'production_target',
              'factory_qualification'}
    if (type(receipt) is not dict or set(receipt) != fields
            or receipt['state'] != 'local_delivery_observed' or receipt['scope'] != 'disposable_linux_lab'
            or (receipt['source_commit'], receipt['source_tree']) != (merge, tree)
            or not isinstance(receipt['artifact_sha256'], str) or not DIGEST.fullmatch(receipt['artifact_sha256'])
            or type(receipt['artifact_size']) is not int or receipt['artifact_size'] <= 0
            or type(receipt['target_files']) is not int or receipt['target_files'] <= 0
            or not isinstance(receipt['lab_path'], str) or not Path(receipt['lab_path']).is_absolute()
            or receipt['target_component_status'] != 'selected'
            or any(receipt[key] != 'not_run' for key in ('public_release', 'production_target', 'factory_qualification'))):
        raise ObserverError('local_delivery_receipt_mismatch')


def observe(root, automerge_state, api, delivery):
    _private_dir(root)
    selected = _read(root / 'selected.json', missing=True)
    if selected is None:
        return {'state': 'not_armed'}
    if (type(selected) is not dict or set(selected) not in ({'number', 'head', 'base'}, {'number', 'head', 'base', 'issue', 'run_id'})
            or type(selected['number']) is not int or selected['number'] <= 0):
        raise ObserverError('invalid_selection')
    _oid(selected['head'])
    _oid(selected['base'])
    saved = _read(root / 'result.json', missing=True)
    started = _read(root / 'started.json', missing=True)
    if saved is not None:
        if (type(started) is not dict or set(started) != set(selected) | {'merge', 'tree'}
                or any(started[key] != value for key, value in selected.items())):
            raise ObserverError('local_delivery_started_binding_mismatch')
        _validate_receipt(saved, _oid(started['merge']), _oid(started['tree']))
        return {'state': 'already_observed', 'receipt': saved}
    if started is not None:
        raise ObserverError('uncertain_local_delivery_no_redispatch')
    number, head = selected['number'], selected['head']
    if not gz_automerge.valid_state(automerge_state):
        raise ObserverError('automerge_state_invalid')
    if automerge_state.get(str(number)) != f'# {number}: слит SHA {head}' or f'__merge_attempt__:{number}' in automerge_state:
        return {'state': 'awaiting_automerge'}
    merge, tree = _binding(api, selected)
    _save_once(root, 'started.json', {'merge': merge, 'tree': tree, **selected})
    receipt = delivery(root, selected, merge, tree)
    _validate_receipt(receipt, merge, tree)
    if _binding(api, selected) != (merge, tree):
        raise ObserverError('local_delivery_receipt_mismatch')
    _save_once(root, 'result.json', receipt)
    return receipt


def drive(root, read_state, api, merge_one, delivery):
    """Use the unchanged normal merge gates, pinned to this selected head only."""
    state = read_state()
    result = observe(root, state, api, delivery)
    if result['state'] != 'awaiting_automerge':
        return result
    selected = _read(root / 'selected.json')
    number, head = selected['number'], selected['head']
    pull = _pull(api, number, head)
    if pull['base']['sha'] != selected['base']:
        raise ObserverError('selected_base_changed')
    if pull.get('state') == 'open':
        if _tip(api) != selected['base']:
            raise ObserverError('selected_base_changed')
    elif state.get(f'__merge_attempt__:{number}') != {'sha': head}:
        return result
    elif pull.get('merged') is True:
        _binding(api, selected)
    # The existing merger performs the exact Jira, CI, owner and thread checks.
    # A missing or unsuitable verdict is a normal wait, never a grant here.
    merge_one(number, head, selected['base'], selected.get('issue'))
    return observe(root, read_state(), api, delivery)


def _merge_one(number, head, base, issue):
    if _profile() != (issue, base):
        raise ObserverError('selected_mission_changed')
    env = dict(os.environ)
    env[gz_automerge.BASE_REF_ENV] = BRANCH
    subprocess.run([sys.executable, '-IB', str(Path(__file__).with_name('gz_automerge.py')), '--execute',
                    '--pr', str(number), '--expected-head', head, '--expected-base-sha', base], env=env, check=True, timeout=180)
    if _profile() != (issue, base):
        raise ObserverError('selected_mission_changed')


def _sandbox(work, labs, argv, *, network=False, readonly=False):
    network_args = ['--share-net', '--ro-bind', '/etc/resolv.conf', '/etc/resolv.conf',
                    '--ro-bind', '/etc/ssl/certs', '/etc/ssl/certs',
                    '--ro-bind-try', '/etc/nsswitch.conf', '/etc/nsswitch.conf'] if network else []
    command = ['/usr/bin/bwrap', '--unshare-all', '--unshare-user', *network_args, '--disable-userns',
               '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
               '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind-try', '/lib64', '/lib64',
               '--dev', '/dev', '--proc', '/proc', '--bind', str(labs), LAB_MOUNT,
               '--ro-bind' if readonly else '--bind', str(work), '/work', '--chdir', '/work',
               '--setenv', 'HOME', '/nonexistent', '--setenv', 'PATH', '/usr/bin:/bin',
               '--setenv', 'TMPDIR', LAB_MOUNT,
               '--setenv', 'GIT_CONFIG_NOSYSTEM', '1', '--setenv', 'GIT_CONFIG_GLOBAL', '/dev/null',
               '--setenv', 'GIT_TERMINAL_PROMPT', '0', '--setenv', 'GIT_ALLOW_PROTOCOL', 'https', '--', *argv]
    result = subprocess.run(command, env={}, cwd='/', stdin=subprocess.DEVNULL, capture_output=True,
                            check=True, timeout=300)
    if len(result.stdout) > 1048576:
        raise ObserverError('delivery_response_unbounded')
    return result.stdout


def _deliver(root, selected, merge, tree):
    if _profile() != (selected['issue'], selected['base']):
        raise ObserverError('selected_mission_changed')
    work, labs = root / 'checkout', root / 'labs'
    work.mkdir(mode=0o700)
    labs.mkdir(mode=0o700)
    git = ['/usr/bin/git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null', '-c', 'credential.helper=',
           '-c', 'http.followRedirects=false', '-c', 'fetch.fsckObjects=true', '-c', 'core.fsmonitor=false',
           '-c', 'submodule.recurse=false']
    def run_git(*args, network=False):
        return _sandbox(work, labs, [*git, *args], network=network).decode('ascii').strip()
    run_git('init', '-q', '--template=')
    # This isolated delivery checkout is NOT the full-history intake clone.
    run_git('fetch', '--depth=2', '--no-tags', '--no-recurse-submodules', URL,
            'refs/heads/' + BRANCH + ':refs/remotes/origin/linux-delivery', network=True)
    if (run_git('rev-parse', 'refs/remotes/origin/linux-delivery') != merge
            or run_git('rev-parse', merge + '^{tree}') != tree
            or run_git('rev-list', '--parents', '-n', '1', merge).split() != [merge, selected['base'], selected['head']]):
        raise ObserverError('checkout_binding_mismatch')
    run_git('checkout', '--detach', merge)
    output = _sandbox(work, labs, ['/usr/bin/python3', '-IB', '/work/scripts/getzilla_local_delivery.py',
                                   '--expected-head', merge, '--expected-tree', tree], readonly=True)
    receipt = json.loads(output, object_pairs_hook=gz_automerge.unique_object)
    path = Path(receipt['lab_path'])
    if path.parent != Path(LAB_MOUNT) or not re.fullmatch(r'getzilla-local-delivery-[A-Za-z0-9_-]+', path.name):
        raise ObserverError('target_location_invalid')
    local = labs / path.name
    _private_dir(local)
    parent = os.open(local, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        artifact = os.open('candidate.zip', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(artifact, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                    or not 0 < info.st_size <= 268435456 or info.st_size != receipt['artifact_size']
                    or hashlib.file_digest(stream, 'sha256').hexdigest() != receipt['artifact_sha256']
                    or os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns):
                raise ObserverError('artifact_readback_mismatch')
    finally:
        os.close(parent)
    receipt['lab_path'] = str(local)
    if _profile() != (selected['issue'], selected['base']):
        raise ObserverError('selected_mission_changed')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--run', action='store_true')
    mode.add_argument('--drive', action='store_true')
    args = parser.parse_args()
    issue, base = _profile()
    state_path = gz_automerge.STATE_FILE
    _private_dir(state_path.parent)
    missions = state_path.parent / 'linux-local-delivery'
    missions.mkdir(mode=0o700, exist_ok=True)
    _private_dir(missions)
    root = missions / f'{issue}-{base}'
    root.mkdir(mode=0o700, exist_ok=True)
    _private_dir(root)
    fd = os.open(root / 'observer.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        def read_state():
            value = _read(state_path, missing=True)
            return {} if value is None else value
        state = read_state()
        api = gz_automerge.gh_api
        selected = _read(root / 'selected.json', missing=True)
        if selected is None:
            from scripts import getzilla_factory_publish as publisher, gz_publish
            receipt = auto_arm(root, publisher.journal_for(BRANCH), issue, base, state, api,
                               lambda meta: publisher.identity(meta, base_ref=BRANCH), gz_publish.candidate_branch)
            if receipt['state'] != 'armed':
                print(json.dumps(receipt, sort_keys=True))
                return
            selected = _read(root / 'selected.json')
        if (selected.get('issue'), selected.get('base')) != (issue, base):
            raise ObserverError('selected_mission_changed')
        result = drive(root, read_state, api, _merge_one, _deliver) if args.drive else observe(root, state, api, _deliver)
        print(json.dumps(result, sort_keys=True))
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('local_delivery_observer_unavailable', file=sys.stderr)
        raise SystemExit(2) from None
