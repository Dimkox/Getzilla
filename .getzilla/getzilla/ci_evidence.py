"""Export a narrow set of actual CI observations, never local authorization."""
from __future__ import annotations
import hashlib
import json
import os
import re
import statistics
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from .util import dump_json, git_head, git_output, now_utc, tree_fingerprint
from . import verification_journal as diagnostics

_LOGS = ('core-tests.log', 'trust-ci-tests.log', 'factory-unit.log', 'factory-unit.json', 'smoke.log', 'install.log')


def _journal_binding(root, report, head):
    """Match a selected report/run to current source; this is not authority."""
    if report is None:
        return None  # Bare CLI history remains explicitly unbound.
    invalid = {'run_id': None, 'source': None, 'session_id': None}
    try:
        reference = report['diagnostics']
        identity = reference['run_id']
        if (type(identity) is not str or not diagnostics._RUN.fullmatch(identity)
                or reference.get('index') != f'.getzilla/runtime/verification-history/{identity}/index.json'
                or report.get('git_head') != head or type(report.get('tree_fingerprint')) is not str
                or not diagnostics._DIGEST.fullmatch(report['tree_fingerprint'])
                or report['tree_fingerprint'] != tree_fingerprint(root)):
            return invalid
        from .state import get_active_route
        session = (get_active_route(root) or {}).get('session_id')
        if type(session) is not str or not diagnostics._SESSION.fullmatch(session):
            session = None
        return {'run_id': identity, 'source': report['tree_fingerprint'], 'session_id': session}
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return invalid


def _source_problem(head, dirty) -> str:
    """Name the observed difference (bounded) so a CI failure is diagnosable."""
    expected = os.environ.get('GETZILLA_EXPECTED_HEAD')
    parts = []
    if head != expected:
        parts.append(f'head {head} differs from expected {expected}')
    if dirty:
        lines = dirty.splitlines()
        shown = '; '.join(line[:200] for line in lines[:20])
        parts.append(f'{len(lines)} changed path(s): {shown}')
    return (': ' + ' | '.join(parts))[:4096] if parts else ''


def export_evidence(root: Path, output: Path, *, logs: Path, job: str, status: str, run_id: str) -> None:
    output.mkdir(parents=True, exist_ok=False)
    if output.is_symlink():
        raise ValueError('artifact directory must not be a symlink')
    head = git_head(root)
    if not head:
        raise ValueError('CI evidence requires an exact Git HEAD')
    if job == 'linux-core' and status == 'success':
        dirty = git_output(root, 'status', '--porcelain', '--untracked-files=all')
        if head != os.environ.get('GETZILLA_EXPECTED_HEAD') or dirty:
            raise ValueError('successful core evidence requires a clean exact expected source'
                             + _source_problem(head, dirty))
    surface = {}
    if job == 'linux-core':
        from time import monotonic
        from .security_corresponding_source import MAX_SECONDS, surface_digest
        from .security_osv_snapshot import VulnerabilityError, _tracked_files

        try:
            surface['source_surface_sha256'] = surface_digest(
                root, _tracked_files(root), deadline=monotonic() + MAX_SECONDS)
        except (OSError, ValueError, VulnerabilityError):
            if status == 'success':
                raise
            surface['source_surface_sha256'] = None
    inventory = []
    journal_report = None
    for name in _LOGS:
        path = logs / name
        if path.is_file() and not path.is_symlink():
            content = path.read_bytes()
            if len(content) > 16 * 1024 * 1024:
                raise ValueError('CI log exceeds artifact bound')
            (output / name).write_bytes(content)
            inventory.append({'path': name, 'sha256': hashlib.sha256(content).hexdigest()})
    for name, source in (
        ('verification.json', root / '.getzilla/runtime/evidence/verification.json'),
        ('startup-capacity.json', root / '.getzilla/runtime/startup-capacity.json'),
    ):
        if not source.is_file() or source.is_symlink():
            continue
        content = source.read_bytes()
        record = json.loads(content)
        if name == 'verification.json':
            journal_report = record if record.get('ci_run_id') == run_id else {}
        if record.get('ci_run_id') != run_id or record.get('git_head') != head:
            continue
        (output / name).write_bytes(content)
        inventory.append({'path': name, 'sha256': hashlib.sha256(content).hexdigest()})
    dump_json(output / 'state.json', {'schema_version': 1, 'job': job, 'job_status': status,
        'local_reviews': 'not_available_in_ci', 'local_analysis': 'not_available_in_ci',
        'authority': 'CI run observations only; local approval grants are never exported'})
    journal_state = {'status': 'unavailable'}
    if (root / '.getzilla/runtime/verification-history').exists():
        candidates = diagnostics.export_entries(root, binding=_journal_binding(root, journal_report, head))
        journal_state = json.loads(candidates[0][1])
        remaining = 10_485_760 - sum(p.stat().st_size for p in output.iterdir() if p.is_file())
        for name, content in candidates:
            if len(inventory) >= 126 or len(content) > 1_048_576 or len(content) > remaining:
                journal_state['subset'] = True
                continue
            target = output / name
            target.parent.mkdir(mode=0o700, exist_ok=True)
            target.write_bytes(content)
            remaining -= len(content)
            inventory.append({'path': name, 'sha256': hashlib.sha256(content).hexdigest(),
                              'journal_association': journal_state['association']})
    dump_json(output / 'provenance.json', {'schema_version': 1, 'source': 'github-actions',
        'head': head, 'tree': git_output(root, 'rev-parse', 'HEAD^{tree}'), 'job': job,
        'run_id': run_id, 'attempt': os.environ.get('GITHUB_RUN_ATTEMPT', ''),
        'event_sha': os.environ.get('GITHUB_SHA'), 'base_sha': os.environ.get('GETZILLA_BASE_SHA'),
        'workflow_sha': os.environ.get('GITHUB_WORKFLOW_SHA'), 'workflow_ref': os.environ.get('GITHUB_WORKFLOW_REF'),
        'observed_at': now_utc(), 'files': inventory, 'diagnostics': journal_state, **surface})


def export_live_evidence(source: Path, output: Path) -> None:
    from .ci_admission import _bytes, _read, _verify_files
    from .live_acceptance import evidence_name
    if not (source / 'manifest.json').is_file():
        raise ValueError('live acceptance manifest is missing')
    manifest = _read(source / 'manifest.json')
    if manifest.get('schema') != 'getzilla-live-acceptance-v1':
        raise ValueError('unknown live evidence schema')
    _verify_files(source, manifest, maximum=128)
    # Export retains the original decision; the required aggregator independently
    # derives source/job expectations and validates it. Export never measures parser state.
    if not isinstance(manifest.get('binding'), dict):
        raise ValueError('live invocation binding is absent')
    names = [entry['path'] for entry in manifest['files']]
    if not all(evidence_name(name) for name in names):
        raise ValueError('unselected file in live evidence inventory')
    output.mkdir(parents=True, exist_ok=False)
    for name in ['manifest.json', *names]:
        (output / name).write_bytes(_bytes(source / name))


def export_local_evidence(root: Path, output: Path) -> None:
    """Portable observations for PR attachment; extraction never activates receipts or grants."""
    from .trace_storage import native_root
    with native_root(root) as anchor:
        _export_local_evidence(root, output, anchor)


_LEGACY_ROUTE_TEXT = frozenset({'route_id', 'created_at', 'updated_at', 'session_id', 'task', 'intent',
    'risk', 'complexity', 'base_commit', 'base_fingerprint', 'primary_skill', 'write_agent', 'status',
    'delivery_lane', 'logical_task_id', 'origin_session_id', 'workspace', 'change_id'})
_LEGACY_ROUTE_NUMBERS = frozenset({'schema_version', 'task_context_version', 'authority_epoch', 'state_revision'})
_LEGACY_ROUTE_LISTS = frozenset({'domains', 'task_domains', 'workflow_skills', 'analysis_agents',
    'review_agents', 'allowed_agents', 'quality_profiles', 'required_evidence', 'human_gates', 'rationale'})


def _primitive_legacy_record(value):
    if type(value) is not dict or any(type(item) not in {str, int, bool, type(None)} for item in value.values()):
        raise ValueError('legacy context projection unavailable')


def _legacy_route_projection(value):
    try:
        return _legacy_route_data(value)
    except (KeyError, TypeError, AttributeError):
        raise ValueError('legacy route projection unavailable') from None


def _legacy_route_data(value):
    """Closed legacy fields only; future additions cannot auto-export traces."""
    if not isinstance(value, dict):
        raise ValueError('legacy route projection unavailable')
    result = {}
    for key in _LEGACY_ROUTE_TEXT & value.keys():
        if value[key] is not None and not isinstance(value[key], str):
            raise ValueError('legacy route projection unavailable')
        result[key] = value[key]
    for key in _LEGACY_ROUTE_NUMBERS & value.keys():
        if type(value[key]) is not int:
            raise ValueError('legacy route projection unavailable')
        result[key] = value[key]
    for key in _LEGACY_ROUTE_LISTS & value.keys():
        if not isinstance(value[key], list) or any(not isinstance(item, str) for item in value[key]):
            raise ValueError('legacy route projection unavailable')
        result[key] = value[key]
    if 'delivery_expected' in value:
        if type(value['delivery_expected']) is not bool:
            raise ValueError('legacy route projection unavailable')
        result['delivery_expected'] = value['delivery_expected']
    # Preserve original pending/acknowledged scope through its frozen closed v1
    # shape, not a generic recursively copied metadata object.
    context = value.get('context')
    if context is not None:
        if (type(context) is not dict or context.get('version') != 1
                or value.get('task_context_version') != 1 or not isinstance(context.get('pending'), list)
                or any(type(context[key]) is not int for key in ('version', 'revision', 'pending_bytes'))
                or type(context.get('legacy_compatible')) is not bool
                or set(context) != {'version', 'revision', 'pending', 'pending_bytes', 'rejected', 'last_ack', 'legacy_compatible'}):
            raise ValueError('legacy context projection unavailable')
        for item in context['pending']:
            _primitive_legacy_record(item)
            if set(item) != {'id', 'event_id', 'text', 'digest', 'bytes', 'at'}:
                raise ValueError('legacy context projection unavailable')
        if context['rejected'] is not None:
            _primitive_legacy_record(context['rejected'])
            if set(context['rejected']) != {'id', 'event_id', 'digest', 'bytes', 'reason', 'at'}:
                raise ValueError('legacy context projection unavailable')
        ack = context['last_ack']
        if ack is not None:
            from .continuity import _validate_ack
            _validate_ack(value, ack)
            if set(ack) != {'version', 'operation_id', 'transaction_digest', 'route_id', 'logical_task_id',
                    'authority_epoch', 'previous_revision', 'revision', 'spec_digest', 'requirements_digest',
                    'items', 'acknowledged', 'rejected_resolution'}:
                raise ValueError('legacy context projection unavailable')
            for item in ack['acknowledged']:
                if set(item) != {'id', 'event_id', 'digest', 'bytes'}:
                    raise ValueError('legacy context projection unavailable')
            resolution = ack['rejected_resolution']
            if resolution is not None:
                keys = {'id', 'action', 'digest', 'bytes'} | ({'targets'} if resolution.get('action') == 'incorporated' else {'user_event_id', 'decision'})
                if set(resolution) != keys:
                    raise ValueError('legacy context projection unavailable')
        result['context'] = context
    return result


def _export_local_evidence(root: Path, output: Path, anchor) -> None:
    import re
    import zipfile
    from . import fsx
    from .review_source import REVIEW_REPORT_NAMES
    from .state import get_active_change, get_active_route
    from .workflow_storage import valid_package_path
    route, active = get_active_route(root, anchor=anchor) or {}, get_active_change(root, anchor=anchor) or {}
    route_id = route.get('route_id')
    if not isinstance(route_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', route_id):
        raise ValueError('a selected route is required')
    candidates = [(Path('.getzilla/runtime/active-route.json'), 'route.json')]
    if active:
        if not valid_package_path(active.get('path'), active.get('change_id')):
            raise ValueError('invalid selected package')
        package = Path(str(active['path']))
        for name in ('state.json', 'route.json', 'change-spec.yaml', 'brief.md', 'requirements.md',
                     'architecture.md', 'test-plan.md', 'tasks.md', 'decisions.md', 'release.md', 'rollback.md'):
            candidates.append((package / name, 'change/' + name))
        try:
            with anchor.parent(package / 'evidence/.inventory', private=False) as (directory, _):
                names = []
                with fsx.scandir(directory) as inventory:
                    for index, entry in enumerate(inventory):
                        if index >= 4096:
                            raise ValueError('portable evidence inventory limit')
                        names.append(entry.name)
                for name in sorted(names):
                    if name in REVIEW_REPORT_NAMES | {'startup-capacity.json'} or re.fullmatch(r'analysis-[A-Za-z0-9_-]+\.md', name):
                        candidates.append((package / 'evidence' / name, 'change/evidence/' + name))
        except FileNotFoundError:
            pass
    for name in REVIEW_REPORT_NAMES:
        candidates.append((Path(f'.getzilla/runtime/reviews/{route_id}/{name}'), 'reviews/' + name))
    for name in ('verification', 'code_review', 'test_review', 'bitrix_review', 'security_review', 'data_review', 'release_review'):
        receipt = Path(f'.getzilla/runtime/receipts/{route_id}/{name}.json')
        candidates.append((receipt, 'receipts/' + name + '.json'))
        if name == 'verification' and anchor.exists(receipt):
            envelope = json.loads(anchor.read(receipt))
            reference = (envelope.get('details') or {}).get('_verification_report')
            if isinstance(reference, dict):
                digest = reference.get('sha256')
                expected = f'.getzilla/runtime/receipts/{route_id}/reports/{digest}.json'
                if isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest) and reference.get('path') == expected:
                    candidates.append((Path(expected), f'receipts/reports/{digest}.json'))
    candidates.extend([(Path('.getzilla/runtime/startup-capacity.json'), 'startup-capacity.json'),
                       (Path('.getzilla/runtime/evidence/verification.json'), 'verification.json')])
    entries, total = [], 0
    journal_report = None
    for relative, destination in candidates:
        if not anchor.exists(relative, private=False):
            continue
        content = anchor.read(relative, private=False)
        if destination in {'route.json', 'change/route.json'}:
            content = json.dumps(_legacy_route_projection(json.loads(content)), sort_keys=True, indent=2).encode()
        if destination == 'verification.json':
            try:
                journal_report = json.loads(content)
            except ValueError:
                journal_report = {}
        total += len(content)
        if len(content) > 1_048_576 or total > 10_485_760 or len(entries) >= 128:
            raise ValueError('portable evidence exceeds size limits')
        entries.append((destination, content))
    source = anchor.git_source()
    head = source["head"]
    journal_state = {'status': 'unavailable'}
    if (root / '.getzilla/runtime/verification-history').exists():
        selected = diagnostics.export_entries(root, binding=_journal_binding(root, journal_report, head))
        journal_state = json.loads(selected[0][1])
        for name, content in selected:
            if len(content) > 1_048_576 or total + len(content) > 10_485_760 or len(entries) >= 128:
                journal_state['subset'] = True
                continue
            entries.append((name, content))
            total += len(content)
    manifest = {'schema_version': 1, 'source': 'local-workflow-observations', **source, 'route_id': route_id,
        'change_id': active.get('change_id'), 'observed_at': now_utc(),
        'route_projection': 'closed-legacy-v1', 'trace_metadata': 'excluded',
        'authority': 'Archive only; historical observations retain their original bindings, never merge authority',
        'files': [{'path': name, 'sha256': hashlib.sha256(content).hexdigest()} for name, content in entries], 'diagnostics': journal_state}
    anchor.check()
    def write_archive(destination):
        with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            anchor.check()
            archive.writestr('manifest.json', json.dumps(manifest, sort_keys=True, indent=2))
            for name, content in entries:
                anchor.check()
                archive.writestr(name, content)
    try:
        relative_output = output.relative_to(root) if output.is_absolute() else output
    except ValueError:
        # Existing explicit local destinations outside the source root retain
        # their legacy behavior; the anchor grants no authority over them.
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('xb') as destination:
            write_archive(destination)
        return
    with anchor.parent(relative_output, private=False, create=True) as (parent, leaf):
        descriptor = fsx.open_at(parent, leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | fsx.O_NOFOLLOW | fsx.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(descriptor, 'wb') as destination:
                descriptor = None
                write_archive(destination)
                destination.flush()
                os.fsync(destination.fileno())
            anchor.check_parent(parent)
            fsx.fsync_dir(parent)
        finally:
            # Failed output remains unavailable at the caller-selected name.
            # O_EXCL bounds same-path retries; pathname deletion cannot CAS
            # an expected inode and could remove a foreign replacement.
            if descriptor is not None:
                os.close(descriptor)


# --- GZDEV-336 throwaway scaffolding: check review marks and the local age report ---
# Disposable inventory for the ten-day rule (GZDEV-336). Everything here is
# read-only: no check is removed, disabled or re-scoped by this code. Delete the
# registry (.getzilla/check-review.json) and this section together once the
# owner decisions on the candidate list are applied.
CHECK_REVIEW_MARKS_RELPATH = '.getzilla/check-review.json'
_REVIEW_DATE = re.compile(r'\d{4}-\d{2}-\d{2}\Z')
_SECURITY_SCANNER = 'security-scanner'
_REQUIRED_MARK_FIELDS = ('owner', 'review_date', 'catches')


def load_check_review_marks(root: Path) -> dict:
    """Load the GZDEV-336 review registry, reporting problems instead of raising."""
    path = root / CHECK_REVIEW_MARKS_RELPATH
    try:
        marks = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {'marks': None, 'problems': [f'check-review marks are missing: {path}']}
    except (OSError, ValueError) as exc:
        return {'marks': None, 'problems': [f'check-review marks are unreadable: {exc}']}
    problems: list[str] = []
    if not isinstance(marks, dict) or marks.get('schema_version') != 1:
        return {'marks': None, 'problems': ['check-review marks need schema_version 1']}
    for row in marks.get('checks') or []:
        name = row.get('name') if isinstance(row, dict) else None
        for field in _REQUIRED_MARK_FIELDS:
            value = row.get(field) if isinstance(row, dict) else None
            if not isinstance(value, str) or not value:
                problems.append(f'check mark {name!r} misses {field}')
        if isinstance(row, dict) and not _REVIEW_DATE.fullmatch(row.get('review_date') or ''):
            problems.append(f'check mark {name!r} has a non-ISO review_date')
    for row in marks.get('pending_decisions') or []:
        key = row.get('id') if isinstance(row, dict) else None
        for field in ('created', 'review_date', 'source'):
            value = row.get(field) if isinstance(row, dict) else None
            if not isinstance(value, str) or not value:
                problems.append(f'pending decision {key!r} misses {field}')
    return {'marks': marks, 'problems': problems}


def _mark_is_stale(review_date: object, today: date) -> bool:
    if not isinstance(review_date, str):
        return True
    try:
        return datetime.fromisoformat(review_date).date() < today
    except ValueError:
        return True


def _accumulate_check_events(events_path: Path, checks: dict[str, dict[str, object]],
                             window_start: datetime, moment: datetime, max_events_bytes: int) -> None:
    try:
        raw = events_path.read_bytes()[:max_events_bytes]
    except OSError:
        return
    starts: dict[tuple, datetime] = {}
    for line in raw.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get('stage') != 'check':
            continue
        name = event.get('step')
        if not isinstance(name, str) or not name:
            continue
        utc = event.get('utc')
        when = None
        if isinstance(utc, str):
            try:
                when = datetime.fromisoformat(utc)
            except ValueError:
                when = None
        if when is None or not window_start <= when <= moment:
            continue
        # 'passed'/'failed' rather than 'pass'/'fail': bandit B105 treats a 'pass'
        # key as a hardcoded-password candidate for its literal value.
        stat = checks.setdefault(name, {'runs': 0, 'ends': 0, 'passed': 0, 'failed': 0,
                                        'unknown': 0, 'median_seconds': None, 'last_seen': None,
                                        '_durations': [], '_last_when': None})
        if event.get('state') == 'start':
            stat['runs'] += 1
        if event.get('state') == 'end':
            stat['ends'] += 1
            outcome = event.get('outcome')
            if outcome == 'pass':
                stat['passed'] += 1
            elif outcome == 'fail':
                stat['failed'] += 1
            else:
                stat['unknown'] += 1
            started = starts.pop((name, event.get('actor'), event.get('invocation')), None)
            if started is not None:
                stat['_durations'].append((when - started).total_seconds())
        elif event.get('state') == 'start':
            starts[(name, event.get('actor'), event.get('invocation'))] = when
        seen_when = stat.get('_last_when')
        if seen_when is None or when > seen_when:
            stat['_last_when'] = when
            stat['last_seen'] = utc


def check_age_report(root: Path, *, now: datetime | None = None, window_days: int = 10,
                     min_runs: int = 3, max_runs_scanned: int = 400,
                     max_events_bytes: int = 4_000_000) -> dict:
    """Read-only ten-day-rule inventory (GZDEV-336): runs, firings and review marks.

    Candidates are listed for the owner; nothing is removed or disabled here.
    Security scanners are reported as insurance because zero firings alone never
    justify their removal (the GZDEV-336 exception, owner decision only).
    """
    moment = now or datetime.now(timezone.utc)
    window_start = moment - timedelta(days=window_days)
    checks: dict[str, dict[str, object]] = {}
    runs_scanned = 0
    runs_truncated = False
    history = root / '.getzilla' / 'runtime' / 'verification-history'
    if history.is_dir():
        try:
            run_dirs = sorted((item for item in history.iterdir() if item.is_dir()),
                              key=lambda item: item.stat().st_mtime, reverse=True)
        except OSError:
            run_dirs = []
        if len(run_dirs) > max_runs_scanned:
            run_dirs = run_dirs[:max_runs_scanned]
            runs_truncated = True
        runs_scanned = len(run_dirs)
        for run_dir in run_dirs:
            for events_path in sorted(run_dir.glob('controller*.jsonl')):
                _accumulate_check_events(events_path, checks, window_start, moment, max_events_bytes)
    for stat in checks.values():
        durations = stat.pop('_durations', [])
        stat.pop('_last_when', None)
        stat['median_seconds'] = round(statistics.median(durations), 3) if durations else None
    loaded = load_check_review_marks(root)
    marks = loaded['marks'] or {}
    mark_rows = {row.get('name'): row for row in marks.get('checks') or []
                 if isinstance(row, dict) and isinstance(row.get('name'), str)}
    today = moment.date()
    unmarked: list[str] = []
    removal_candidates: list[str] = []
    insurance: list[str] = []
    for name, stat in checks.items():
        mark = mark_rows.get(name)
        stat['owner'] = mark.get('owner') if mark else None
        stat['review_date'] = mark.get('review_date') if mark else None
        exception = mark.get('exception') if mark else None
        stat['exception'] = exception
        if mark is None:
            stat['review_state'] = 'unmarked'
            unmarked.append(name)
        else:
            stat['review_state'] = 'stale' if _mark_is_stale(mark.get('review_date'), today) else 'ok'
        if stat['runs'] >= min_runs and stat['failed'] == 0:
            if exception == _SECURITY_SCANNER:
                insurance.append(name)
            else:
                removal_candidates.append(name)
    stale_marks = sorted(name for name, mark in mark_rows.items()
                         if _mark_is_stale(mark.get('review_date'), today))
    due_pending = []
    for row in marks.get('pending_decisions') or []:
        if isinstance(row, dict) and _mark_is_stale(row.get('review_date'), today):
            due_pending.append(str(row.get('id')))
    return {
        'schema_version': 1,
        'window_days': window_days,
        'window_start': window_start.isoformat(),
        'now': moment.isoformat(),
        'runs_scanned': runs_scanned,
        'runs_truncated': runs_truncated,
        'checks': checks,
        'removal_candidates': sorted(removal_candidates),
        'insurance': sorted(insurance),
        'unmarked_checks': sorted(unmarked),
        'stale_marks': stale_marks,
        'due_pending_decisions': sorted(due_pending),
        'marks_problems': loaded['problems'],
        'authority': 'Read-only GZDEV-336 inventory; this report removes and disables nothing.',
    }
