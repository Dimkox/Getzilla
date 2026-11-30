from __future__ import annotations

import sys
sys.dont_write_bytecode = True
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

import argparse
import json
import os

from getzilla.continuity import ack_scope, finish_task, submit, unavailable_authority_notice, update_intent
from getzilla.package_status import read_package_file
from getzilla.router import route_context
from getzilla.state import bind_session, get_active_route, require_route_owner
from getzilla.util import find_root

parser = argparse.ArgumentParser(description='Create, continue or inspect an exact task route.')
parser.add_argument('task', nargs='?', help='Same-session unfinished task amendment; otherwise an initial task')
# Codex hooks use the shared root session; older clients expose only the thread.
# An invalid present root identity must not fall through to a different thread.
parser.add_argument('--session', default=(os.environ.get('GETZILLA_SESSION_ID')
    or os.environ.get('CLAUDE_CODE_SESSION_ID')
    or os.environ.get('CODEX_SESSION_ID', os.environ.get('CODEX_THREAD_ID', 'manual'))))
actions = parser.add_mutually_exclusive_group()
actions.add_argument('--show', action='store_true')
actions.add_argument('--new-task', metavar='TEXT', help='Deliberate fresh task; refuses open packages and active workers')
actions.add_argument('--continue', dest='continue_route', metavar='ROUTE_ID', help='Exact task selection/handoff')
actions.add_argument('--ack-scope', metavar='JSON_PATH', help='Repository-relative bounded acknowledgment request')
actions.add_argument('--intent', metavar='JSON_PATH', help='Record a scoped semantic question or exact human answer')
actions.add_argument('--reconcile', action='store_true', help='Derive reviews from the exact committed diff')
parser.add_argument('--add-reviewer', action='append', default=[], help='With --reconcile, retain this explicitly selected reviewer in future plans')
actions.add_argument('--complete', action='store_true')
actions.add_argument('--cancel', action='store_true')
actions.add_argument('--sprint-select', metavar='UTC_START', help='Explicit current-task 14-day sprint selection')
actions.add_argument('--trace-enroll', action='store_true', help='Enroll closed local observations for the current owned task')
actions.add_argument('--trace-deliver', metavar='ROUTE_ID', help='Retry acknowledgment of stored observations once')
parser.add_argument('--event-id', help='Trusted stable input event ID (not a session ID)')
parser.add_argument('--request-id', help='Idempotent cross-session handoff request ID')
parser.add_argument('--expected-epoch', type=int)
parser.add_argument('--expected-revision', type=int)
parser.add_argument('--json', action='store_true')
args = parser.parse_args()
root = find_root()
bind_session(args.session)
if args.task is not None and any((args.show, args.new_task is not None, args.continue_route, args.ack_scope, args.intent,
                                  args.reconcile, args.complete, args.cancel, args.sprint_select, args.trace_enroll, args.trace_deliver)):
    parser.error('positional task cannot be combined with an explicit route action')
if args.add_reviewer and not args.reconcile:
    parser.error('--add-reviewer requires --reconcile')
if args.request_id is not None and not args.continue_route:
    parser.error('handoff expectations require --continue')
if any(value is not None for value in (args.expected_epoch, args.expected_revision)) and not (args.continue_route or args.sprint_select or args.trace_enroll):
    parser.error('revision expectations require --continue or --sprint-select')
if (args.sprint_select or args.trace_enroll) and (args.expected_epoch is None or args.expected_revision is None):
    parser.error('sprint selection requires exact owner epoch and state revision')
try:
    if args.trace_deliver is not None:
        from getzilla.sprint_lifecycle import deliver
        if not deliver(root, args.trace_deliver):
            raise ValueError('observation batch acknowledgment unavailable')
        print(json.dumps({'batch_acknowledged': True}) if args.json else 'Observation batch acknowledged.')
        raise SystemExit(0)
    if args.trace_enroll:
        from getzilla.sprint_lifecycle import enroll_trace
        data = enroll_trace(root, expected_epoch=args.expected_epoch, expected_revision=args.expected_revision)
    elif args.sprint_select:
        from getzilla.sprint_lifecycle import select_sprint
        data = select_sprint(root, args.sprint_select, expected_epoch=args.expected_epoch,
                             expected_revision=args.expected_revision)
    elif args.reconcile:
        require_route_owner(root)
        from getzilla.review_plan import reconcile_route
        data = reconcile_route(root, additional_reviewers=tuple(args.add_reviewer))
    elif args.complete or args.cancel:
        data = finish_task(root, cancel=args.cancel)
    elif args.ack_scope or args.intent:
        request_path = args.intent or args.ack_scope
        raw = read_package_file(root, request_path, 262144)
        from getzilla.spec import _parse_canonical_json
        action = update_intent if args.intent else ack_scope
        data = action(root, _parse_canonical_json(raw, root / request_path))
    elif args.continue_route or args.new_task is not None or args.task is not None:
        data = submit(root, args.new_task if args.new_task is not None else args.task or '', args.session,
                      new_task=args.new_task is not None, continue_route=args.continue_route,
                      event_id=args.event_id, expected_epoch=args.expected_epoch,
                      expected_revision=args.expected_revision, request_id=args.request_id)
    else:
        data = get_active_route(root)
except (ValueError, RuntimeError, OSError) as exc:
    raise SystemExit(f'Route operation refused: {exc}') from exc
if not data:
    notice = unavailable_authority_notice(root) or 'Supply an explicit session and task route.'
    raise SystemExit(f'No owned active route. {notice}')
if not args.show and any((args.task is not None, args.new_task is not None, args.continue_route,
                          args.ack_scope, args.reconcile, args.complete, args.cancel,
                          args.sprint_select, args.trace_enroll)) and data.get('observation_publication'):
    from getzilla.sprint_lifecycle import flush_after_scope
    current = flush_after_scope(root, data['route_id'])
    if current is not None:
        data = current
    else:
        # Never disclose cached restricted rows after current access was lost.
        data = {'action_succeeded': True, 'current_state_revision': None,
                'observation_delivery': 'unavailable'}
print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else
      'Route action succeeded; current observation access is unavailable.' if 'action_succeeded' in data else route_context(data, root))
