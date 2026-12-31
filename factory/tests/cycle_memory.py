"""An in-memory answer to the three statements of getzilla_factory.continuation, shaped like psycopg.

Tests of the coordinator, of the intake guard and of the contract replace
continuation.connection_factory with MemoryStore.connect: the state row, the append-only events
and the refusals behave like factory.cycle_record_v1 without a database. The record branch keeps
the rules of the function in its order and with its codes; the function itself is proved against
PostgreSQL (test_execution_persistence_postgres with a disposable database) and on a copy of the
stand database before a release uses it.
"""

import re

from getzilla_factory import continuation

TASK = re.compile(r"[a-z0-9-]{1,80}")

COLUMNS = ("schema_version", "stage", "target", "previous", "previous_issue", "issue", "attempt", "since", "reason")
EVENTS = ("seq", "ts", "task_id", "run_id", "stage", "status", "exact_sha", "previous_sha", "issue", "attempt",
          "evidence_ref", "reason_code", "action", "duration")


class Refused(Exception):
    """A refusal of the record function as psycopg raises it: the code in diag.message_primary."""

    def __init__(self, code):
        self.diag = type("Diagnostic", (), {"message_primary": code})()
        super().__init__(code)


class Cursor:
    def __init__(self, rows):
        self._rows = list(rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class Connection:
    def __init__(self, store):
        self._store = store

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        return False

    def execute(self, sql, params=None):
        store = self._store
        if sql == continuation.READ:
            return Cursor([] if store.state is None else [store.state])
        if sql == continuation.RECORD:
            (expected, stage, target, previous, previous_issue, issue, attempt, since, reason, status,
             run_id, evidence_ref, ts, task_id, action, duration, event_reason) = params
            current = None if store.state is None else store.state[0]
            if store.stale:
                raise Refused("cycle_seq_mismatch")
            # The rules of factory.cycle_record_v1, in its order and with its codes.
            if (current is None and expected not in (None, 0)) or (current is not None and current != expected):
                raise Refused("cycle_seq_mismatch")
            if stage not in continuation.STAGES:
                raise Refused("cycle_stage_invalid")
            if status not in continuation.STATUSES:
                raise Refused("cycle_status_invalid")
            if stage == "idle":
                if (target is not None or previous is not None or previous_issue is not None or issue is not None
                        or attempt != 0 or reason is not None):
                    raise Refused("cycle_idle_shape")
            elif (target is None or previous is None or attempt is None
                  or not continuation.MAX_ATTEMPTS >= attempt >= 1
                  or not continuation._HEX40.fullmatch(target) or not continuation._HEX40.fullmatch(previous)):
                raise Refused("cycle_active_shape")
            elif stage == "blocked" and reason is None:
                raise Refused("cycle_blocked_reason")
            if since is None or ts is None or since < 0 or since > ts:
                raise Refused("cycle_since_invalid")
            if task_id is None or not TASK.fullmatch(task_id):
                raise Refused("cycle_task_invalid")
            if event_reason is None or not continuation._REASON.fullmatch(event_reason):
                raise Refused("cycle_reason_invalid")
            # The check constraints of the tables: a violation is a check error, not a code of the function.
            if ((run_id is not None and run_id <= 0) or (duration is not None and duration < 0)
                    or len(event_reason) > continuation.MAX_REASON
                    or (evidence_ref is not None and len(evidence_ref.encode()) > 512)
                    or (action is not None and not re.fullmatch(r"[a-z_]{1,40}", action))
                    or (issue is not None and issue <= 0) or (previous_issue is not None and previous_issue <= 0)):
                raise Refused('new row in relation "cycle_events" violates check constraint')
            store.seq += 1
            store.state = (store.seq, 1, stage, target, previous, previous_issue, issue, attempt, since, reason)
            store.events.append(dict(zip(EVENTS, (store.seq, ts, task_id, run_id, stage, status, target, previous,
                                                   issue, attempt, evidence_ref, event_reason, action, duration))))
            return Cursor([(store.seq,)])
        if sql == continuation.EVENTS:
            return Cursor([tuple(event[name] for name in EVENTS) for event in reversed(store.events[-params[0]:])])
        raise AssertionError("statement of another store")


class MemoryStore:
    """One store per test: state (the row), events (oldest first), refuse (the store is down)."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.state = None
        self.events = []
        self.seq = 0
        self.refuse = False
        # True answers every record with the refusal of a stale sequence (another writer came first).
        self.stale = False

    def connect(self):
        if self.refuse:
            raise OSError("store down")
        return Connection(self)

    def seed(self, document):
        """Store one document as an earlier step could have left it; no event is appended."""
        return self.seed_raw(*(continuation.check(document, now=2**62)[name] for name in COLUMNS))

    def seed_raw(self, *values):
        """Store one row as it is, valid or not."""
        self.seq += 1
        self.state = (self.seq, *values)
        return dict(zip(COLUMNS, values))

    def hold(self, now, kind="intake"):
        return continuation.hold(now=now, kind=kind, connect=self.connect)

    def read(self, now):
        return continuation.read(now=now, connect=self.connect)[1]

    def journal(self):
        """The events oldest first."""
        return list(reversed(continuation.events(1000, connect=self.connect)))
