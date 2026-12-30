"""Exact-source CI caller context and primary phase selection, without scan authority."""
import hashlib
import re


def selected_run_environment(environ, source_head):
    event_sha = environ.get('GETZILLA_EVENT_SHA', environ.get('GITHUB_SHA'))
    if (not isinstance(source_head, str) or not re.fullmatch('[0-9a-f]{40}', source_head)
            or not isinstance(event_sha, str) or not re.fullmatch('[0-9a-f]{40}', event_sha)
            or environ.get('GITHUB_EVENT_NAME') not in ('pull_request', 'push', 'workflow_dispatch')
            or any(not re.fullmatch('[1-9][0-9]{0,19}', environ.get(k, ''))
                   for k in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))
            or environ.get('GITHUB_REPOSITORY') != 'Dimkox/Getzilla'):
        raise ValueError('Exact source and original CI event/run context required')
    selected = dict(environ, GITHUB_SHA=source_head)
    provenance = dict(event_sha=event_sha, source_head=source_head,
                      event=environ['GITHUB_EVENT_NAME'], repository=environ['GITHUB_REPOSITORY'],
                      run_id=environ['GITHUB_RUN_ID'], attempt=environ['GITHUB_RUN_ATTEMPT'])
    return selected, provenance


def primary_report(scan, declaration, preparation):
    if isinstance(scan, dict):
        return 'scan', scan
    for phase, report in (('preparation', preparation), ('declaration', declaration)):
        if isinstance(report, dict) and report.get('status') in ('fail', 'unavailable'):
            return phase, report
    return 'bootstrap', {'status': 'fail', 'reason': 'trusted checker missing or bootstrap blocked'}


# The closed gap vocabulary of the public input preparation (security_cli.preparation_result).
PREPARATION_GAPS = frozenset({
    'input-preparation-unavailable', 'input-worker-unavailable', 'source-changed',
    'required-source-plan-incomplete', 'source-applicability-unknown', 'source-plan-binding-mismatch',
    'source-inputs-unavailable', 'required-source-set-mismatch', 'required-source-unavailable',
    'required-source-stale', 'source-applicability-mismatch', 'acquisition-incomplete',
    'artifact-license-input-unverified'})
_IDENTIFIER = re.compile('[A-Za-z0-9:._-]{1,64}')


def _identifier(value):
    """Keep a closed code or source identifier; never another report value."""
    return value if isinstance(value, str) and _IDENTIFIER.fullmatch(value) else 'non-identifier'


def _acquisitions(report):
    """Name the stage and source of each acquisition with its gap codes only."""
    rows = report.get('acquisitions')
    if not isinstance(rows, list):
        return []
    output = []
    for row in rows[:64]:
        if isinstance(row, dict):
            items = row.get('gaps')
            codes = sorted({_identifier(gap.get('code')) for gap in (items if isinstance(items, list) else [])
                            if isinstance(gap, dict)})[:24]
            output.append({'kind': _identifier(row.get('kind')), 'status': _identifier(row.get('status')),
                           **({'source_id': _identifier(row['source_id'])} if 'source_id' in row else {}),
                           'gaps': codes})
    return output


def closed_phase_report(report, raw):
    """Retain a bounded primary refusal without exporting arbitrary report values."""
    gaps = report.get('gaps')
    gaps = gaps if isinstance(gaps, list) else []
    selected = sorted({v for v in gaps if isinstance(v, str) and v in PREPARATION_GAPS})
    reason = report.get('reason')
    retained_reason = reason == 'selected public input/profile/source validation refused'
    return {'kind': 'public-security-input-refusal', 'status': 'fail', 'qualification': 'UNVERIFIED',
            'reason': reason if retained_reason else 'primary trusted phase refused', 'gaps': selected,
            'original_sha256': hashlib.sha256(raw).hexdigest(),
            'omitted': {'gap_values': len(gaps) - sum(isinstance(v, str) and v in PREPARATION_GAPS for v in gaps),
                        'reason': not retained_reason},
            **({'acquisitions': _acquisitions(report)} if 'acquisitions' in report else {})}
