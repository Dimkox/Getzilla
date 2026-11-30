#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
sys.dont_write_bytecode = True

try:
    from _lib import agent_id, agent_type, bound_agent_generation, emit, read_native_payload as read_payload, root_from, run_hook
    from getzilla.state import get_agent_state, record_agent_stop
except Exception:
    if os.name != 'nt':
        raise
    # Windows commandWindows has no `|| python3 -c "print('{}')"` fallback chain.
    import traceback
    traceback.print_exc()
    sys.stdout.write('{}\n')
    raise SystemExit(0)


def main() -> None:
    payload = read_payload()
    root = root_from(payload)
    try:
        child, kind = agent_id(payload), agent_type(payload)
        generation = bound_agent_generation(root, payload)
        if kind == 'unknown' and generation is not None:
            record = get_agent_state(root).get('active', {}).get(child, {})
            if record.get('native_instance') and record.get('generation') == generation:
                kind = record['agent_type']
        record_agent_stop(root, child, kind, generation=generation)
    except (OSError, ValueError, TimeoutError):
        pass
    # Empty payload: additionalContext retriggers Grok's SubagentStop (~8 retries).
    emit({})


if __name__ == '__main__':
    run_hook(main, {})
