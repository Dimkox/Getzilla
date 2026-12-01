"""Temporary, non-qualifying timing evidence for one real retirement test.

No clocks, deadlines, permissions, results or database operations are replaced.
Only numeric timings and closed error codes leave the target test. Observation
adds overhead; these timings cannot establish an uninstrumented performance SLA.
"""
from contextlib import contextmanager
from functools import wraps
import hashlib
import inspect
import json
import math
import sys
import threading
import time

_NATIVE_CODES = frozenset({
    'native_access_unavailable', 'native_access_denied', 'native_access_stale',
    'native_access_expired', 'native_access_conflict', 'native_access_already_used',
    'native_access_outcome_unknown', 'invalid_native_query',
})
_ACCESS_CODES = frozenset({
    'access_expired', 'access_denied', 'access_authority_unavailable',
    'access_queue_unavailable', 'access_already_used', 'access_conflict',
    'access_profile_unavailable', 'access_scope_denied', 'invalid_access_authority',
    'invalid_access_request', 'invalid_source_registration', 'retirement_unavailable',
    'source_unavailable', 'stale_access_revision', 'stale_credential_generation',
})
_STAGES = frozenset({
    'broker.bind', 'broker.load', 'broker.prepare', 'broker.admit',
    'receiver.arm', 'host.current', 'host.admit', 'authority.queue_cut',
})
_STATUSES = frozenset({'queued', 'issued', 'unknown', 'denied', 'unavailable'})
_QUEUE_SOURCE = '0222197951606f5abb40adc2d5a3f95ef219e276a6ca7e2386beddfaa14d5e5c'


class AdmissionProbe:
    def __init__(self, native_error, access_error):
        self.native_error, self.access_error = native_error, access_error
        self.events = []
        self.omitted = 0
        self.started_ns = time.monotonic_ns()
        self.thread = threading.get_ident()
        self.deadline = None

    def _error_code(self, error):
        if type(error) is self.native_error:
            code = error.__dict__.get('code')
            return code if type(code) is str and code in _NATIVE_CODES else 'other'
        if type(error) is self.access_error and len(error.args) == 1:
            code = error.args[0]
            return code if type(code) is str and code in _ACCESS_CODES else 'other'
        return 'other'

    @staticmethod
    def _queue_details(error, code):
        # Inspect only the direct guard's scalar facts after SOURCE has unwound.
        # No frame, tuple value, principal, credential or exception text is kept.
        node = error.__traceback__
        while node is not None:
            if node.tb_frame.f_code is code and node.tb_next is None:
                values = node.tb_frame.f_locals
                current = values.get('current')
                def valid(item):
                    return (type(item) is tuple and len(item) == 4
                            and all(type(value) in (str, int) for value in item))

                # A guard that rejected the type never obtained an authority tuple.
                if not valid(current):
                    return {}
                prepared = values.get('prepared')
                authority = vars(prepared).get('authority')
                if valid(authority):
                    same = current == authority
                    details = {'queue_authority_unchanged': same}
                    if same:
                        details['queue_time_guard_exceeded'] = True
                    started = values.get('started')
                    if type(started) is float and math.isfinite(started):
                        details['queue_guard_upper_bound_ms'] = round(
                            max(0, time.monotonic() - started) * 1000, 6)
                    return details
            node = node.tb_next
        return {}

    def _remember_deadline(self, stage, instance, args, result=None):
        if not stage.startswith('broker.'):
            return
        handle = result if stage == 'broker.bind' else (args[0] if args else None)
        try:
            requests = vars(instance).get('_requests')
            if type(requests) is not dict:
                return
            # Identity lookup leaves invalid caller handles to the original broker.
            request = next((value for key, value in requests.items() if key is handle), None)
            deadline = vars(request).get('deadline')
        except (AttributeError, TypeError, RuntimeError):
            return
        if type(deadline) is float and math.isfinite(deadline):
            self.deadline = deadline

    def _wrapper(self, original, stage):
        queue_code = None
        if stage == 'authority.queue_cut':
            try:
                source = inspect.getsource(original).encode()
            except (OSError, TypeError):
                source = None
            if source is not None and hashlib.sha256(source).hexdigest() == _QUEUE_SOURCE:
                queue_code = original.__code__

        @wraps(original)
        def observed(instance, *args, **kwargs):
            if threading.get_ident() != self.thread:
                return original(instance, *args, **kwargs)
            self._remember_deadline(stage, instance, args)
            started = time.monotonic_ns()
            row = {'stage': stage, 'start_ms': round((started - self.started_ns) / 1e6, 6)}
            if self.deadline is not None:
                row['remaining_before_ms'] = round((self.deadline - started / 1e9) * 1000, 6)
            try:
                result = original(instance, *args, **kwargs)
            except BaseException as error:
                row['error_code'] = self._error_code(error)
                if queue_code is not None and row['error_code'] == 'access_denied':
                    row.update(self._queue_details(error, queue_code))
                raise
            else:
                self._remember_deadline(stage, instance, args, result)
                if stage == 'broker.admit':
                    status = getattr(result, 'status', None)
                    if type(status) is str and status in _STATUSES:
                        row['result_status'] = status
                return result
            finally:
                ended = time.monotonic_ns()
                row['elapsed_ms'] = round((ended - started) / 1e6, 6)
                if self.deadline is not None:
                    row['remaining_after_ms'] = round((self.deadline - ended / 1e9) * 1000, 6)
                if len(self.events) < 96:
                    self.events.append(row)
                else:
                    self.omitted += 1
        return observed

    @contextmanager
    def observe(self, targets):
        originals = []
        try:
            for owner, name, stage in targets:
                if stage not in _STAGES:
                    raise ValueError('unknown diagnostic stage')
                original = getattr(owner, name)
                wrapper = self._wrapper(original, stage)
                setattr(owner, name, wrapper)
                originals.append((owner, name, original))
            yield
        finally:
            for owner, name, original in reversed(originals):
                setattr(owner, name, original)

    def document(self):
        return {'schema': 'gzdev290-native-admission-diagnostic-v1',
                'authority': 'diagnostic-only; not acceptance',
                'events': self.events, 'omitted_events': self.omitted}

    def emit(self, stream):
        wire = json.dumps(self.document(), sort_keys=True, separators=(',', ':'), allow_nan=False)
        if len(wire.encode()) > 65000:
            return
        stream.write('GZDEV290_DIAGNOSTIC ' + wire + '\n')
        stream.flush()


def trace_retirement_case(case):
    @wraps(case)
    def observed(*args, **kwargs):
        from getzilla.native_access import NativeAccessBroker, NativeAccessError
        from getzilla_factory.access_authority import AccessAuthority, AccessError
        from getzilla_factory.native_access import FactoryNativeAccessHost
        from getzilla_factory.retrieval_receiver import OwnedRetrievalReceiver
        probe = AdmissionProbe(NativeAccessError, AccessError)
        targets = [
            (NativeAccessBroker, 'bind_native_request', 'broker.bind'),
            (NativeAccessBroker, 'load_authorized_cut', 'broker.load'),
            (NativeAccessBroker, 'prepare_owned_response', 'broker.prepare'),
            (NativeAccessBroker, 'admit_response', 'broker.admit'),
            (OwnedRetrievalReceiver, 'arm', 'receiver.arm'),
            (FactoryNativeAccessHost, 'check_current', 'host.current'),
            (FactoryNativeAccessHost, 'admit_response', 'host.admit'),
            (AccessAuthority, '_queue_cut', 'authority.queue_cut'),
        ]
        try:
            with probe.observe(targets):
                return case(*args, **kwargs)
        finally:
            # Flush after all original work and locks, preserving test exceptions.
            try:
                probe.emit(sys.stderr)
            except Exception:
                pass
    return observed
