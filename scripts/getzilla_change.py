from __future__ import annotations

import sys
sys.dont_write_bytecode = True
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

import argparse
import json
import os

from getzilla.change import TRANSITIONS, start_change, transition
from getzilla.state import bind_session, get_active_change
from getzilla.util import find_root
from getzilla.workflow_storage import change_directory

# The same order as getzilla_route.py (#834): Codex hooks use the shared root session, older clients
# expose only the thread, and a root identity that is present and invalid does not fall through to a
# different thread. An unbound command found no session in a Codex shell and lost the route of its owner.
SESSION_DEFAULT = (os.environ.get('GETZILLA_SESSION_ID')
                   or os.environ.get('CLAUDE_CODE_SESSION_ID')
                   or os.environ.get('CODEX_SESSION_ID', os.environ.get('CODEX_THREAD_ID', 'manual')))
parser = argparse.ArgumentParser(description='Manage durable engineering change packages.')
parser.add_argument('--session', default=SESSION_DEFAULT)
sub = parser.add_subparsers(dest='command', required=True)
start = sub.add_parser('start')
start.add_argument('--title')
move = sub.add_parser('transition')
move.add_argument('change_id')
move.add_argument('target')
move.add_argument('--reason', required=True)
move.add_argument('--requirement', action='append', help='Stable typed ID of the independent implementation scope')
sub.add_parser('show')
args = parser.parse_args()
root = find_root()
bind_session(args.session)
if args.command == 'start':
    result = start_change(root, args.title)
elif args.command == 'transition':
    try:
        scope = {'requirement_ids': tuple(args.requirement)} if args.requirement else {}
        result = transition(root, args.change_id, args.target, args.reason, **scope)
    except (ValueError, FileNotFoundError) as exc:
        # A refused transition is a usage answer, not a crash (#186): name the allowed next states.
        try:
            state = json.loads((change_directory(root, args.change_id) / 'state.json').read_text(encoding='utf-8'))['status']
        except (OSError, ValueError, KeyError, TypeError):
            state = None
        moves = TRANSITIONS.get(state, set()) if state else set()
        # Name the allowed states only for an invalid move, not when a gate refused an allowed one.
        hint = f'; allowed from {state}: {", ".join(sorted(moves)) or "none"}' if state and args.target not in moves else ''
        print(f'getzilla change: {exc}{hint}', file=sys.stderr)
        raise SystemExit(2)
else:
    result = get_active_change(root)
if args.command != 'show' and isinstance(result, dict) and result.get('route_id'):
    from getzilla.sprint_lifecycle import flush_after_scope
    flush_after_scope(root, result['route_id'])
print(json.dumps(result, ensure_ascii=False, indent=2))
