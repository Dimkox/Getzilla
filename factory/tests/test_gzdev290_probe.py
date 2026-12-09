"""The temporary admission probe preserves results and exports only bounded facts."""
import io
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '.getzilla'))
sys.path.insert(0, str(ROOT / 'factory/src'))

from factory.tests.gzdev290_probe import AdmissionProbe, trace_retirement_case


class NativeError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__('PRIVATE_EXCEPTION_MESSAGE')


class AccessError(ValueError):
    pass


class AdmissionProbeTests(unittest.TestCase):
    def make_probe(self):
        return AdmissionProbe(NativeError, AccessError)

    def test_return_identity_arguments_and_original_method_are_preserved(self):
        probe = self.make_probe()
        sentinel, argument = object(), object()

        class Host:
            def operation(self, value, *, option):
                self.observed = value, option
                return sentinel

        original = Host.operation
        host = Host()
        with probe.observe([(Host, 'operation', 'broker.admit')]):
            self.assertIs(host.operation(argument, option=argument), sentinel)
        self.assertIs(Host.operation, original)
        self.assertEqual(host.observed, (argument, argument))
        self.assertEqual(len(probe.events), 1)
        self.assertGreaterEqual(probe.events[0]['elapsed_ms'], 0)

    def test_same_exception_survives_and_no_message_or_arguments_escape(self):
        probe = self.make_probe()
        error = NativeError('native_access_expired')

        class Host:
            def operation(self, value):
                raise error

        original = Host.operation
        with self.assertRaises(NativeError) as caught:
            with probe.observe([(Host, 'operation', 'broker.admit')]):
                Host().operation('PRIVATE_ARGUMENT')
        self.assertIs(caught.exception, error)
        self.assertIs(Host.operation, original)
        document = probe.document()
        self.assertEqual(document['events'][0]['error_code'], 'native_access_expired')
        wire = json.dumps(document)
        self.assertNotIn('PRIVATE', wire)

    def test_untrusted_access_or_native_codes_and_subclasses_are_redacted(self):
        class Derived(AccessError):
            pass

        errors = [AccessError('PRIVATE_SECRET'), NativeError('PRIVATE_SECRET'),
                  Derived('access_denied'), ValueError('PRIVATE_SECRET')]
        for error in errors:
            with self.subTest(kind=type(error).__name__):
                probe = self.make_probe()

                class Host:
                    def operation(self):
                        raise error

                with self.assertRaises(type(error)):
                    with probe.observe([(Host, 'operation', 'host.admit')]):
                        Host().operation()
                self.assertEqual(probe.events[0]['error_code'], 'other')
                self.assertNotIn('PRIVATE', json.dumps(probe.document()))

    def test_access_code_is_retained_before_outer_native_reclassification(self):
        probe = self.make_probe()

        class Host:
            def admission(self):
                raise AccessError('access_authority_unavailable')

            def broker(self):
                try:
                    return self.admission()
                except AccessError:
                    raise NativeError('native_access_outcome_unknown') from None

        with self.assertRaises(NativeError):
            with probe.observe([(Host, 'admission', 'host.admit'), (Host, 'broker', 'broker.admit')]):
                Host().broker()
        self.assertEqual([row['error_code'] for row in probe.events],
                         ['access_authority_unavailable', 'native_access_outcome_unknown'])

    def test_observation_is_bounded_and_other_threads_are_not_recorded(self):
        probe = self.make_probe()

        class Host:
            def operation(self):
                return 7

        with probe.observe([(Host, 'operation', 'host.current')]):
            thread = threading.Thread(target=Host().operation)
            thread.start()
            thread.join()
            self.assertEqual(probe.events, [])
            for _ in range(150):
                self.assertEqual(Host().operation(), 7)
        self.assertEqual(len(probe.events), 96)
        self.assertEqual(probe.document()['omitted_events'], 54)

    def test_emit_is_one_bounded_json_line_after_observation(self):
        probe = self.make_probe()
        stream = io.StringIO()
        probe.emit(stream)
        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('GZDEV290_DIAGNOSTIC '))
        self.assertLess(len(lines[0].encode()), 65536)
        document = json.loads(lines[0].split(' ', 1)[1])
        self.assertEqual(document['authority'], 'diagnostic-only; not acceptance')

    def test_deadline_is_read_without_renewal_and_late_result_is_preserved(self):
        probe = self.make_probe()
        deadline = time.monotonic() - 0.1
        handle = object()
        disposition = SimpleNamespace(status='unknown')

        class Broker:
            def __init__(self):
                self._requests = {handle: SimpleNamespace(deadline=deadline)}

            def admission(self, reference):
                return disposition

        broker = Broker()
        with probe.observe([(Broker, 'admission', 'broker.admit')]):
            self.assertIs(broker.admission(handle), disposition)
        self.assertEqual(broker._requests[handle].deadline, deadline)
        self.assertLess(probe.events[0]['remaining_before_ms'], 0)
        self.assertEqual(probe.events[0]['result_status'], 'unknown')

    def test_unavailable_source_cannot_stop_real_decorator_or_replace_case_error(self):
        from getzilla.native_access import NativeAccessBroker
        from getzilla_factory.access_authority import AccessAuthority
        from getzilla_factory.native_access import FactoryNativeAccessHost
        from getzilla_factory.retrieval_receiver import OwnedRetrievalReceiver

        originals = (NativeAccessBroker.admit_response, AccessAuthority._queue_cut,
                     FactoryNativeAccessHost.admit_response, OwnedRetrievalReceiver.arm)
        sentinel = ValueError('PRIVATE_CASE_ERROR')
        calls = []

        @trace_retirement_case
        def case():
            calls.append(1)
            raise sentinel

        for source_error in (OSError, TypeError):
            with self.subTest(source_error=source_error.__name__):
                stream = io.StringIO()
                with patch('factory.tests.gzdev290_probe.inspect.getsource', side_effect=source_error):
                    with patch('factory.tests.gzdev290_probe.sys.stderr', stream):
                        with self.assertRaises(ValueError) as caught:
                            case()
                self.assertIs(caught.exception, sentinel)
                self.assertEqual(len(stream.getvalue().splitlines()), 1)
                self.assertNotIn('PRIVATE', stream.getvalue())
                self.assertEqual(originals, (NativeAccessBroker.admit_response, AccessAuthority._queue_cut,
                                            FactoryNativeAccessHost.admit_response, OwnedRetrievalReceiver.arm))
        self.assertEqual(calls, [1, 1])

    def test_real_broker_preserves_invalid_unhashable_handle_denial(self):
        from getzilla.native_access import NativeAccessBroker, NativeAccessError

        probe = AdmissionProbe(NativeAccessError, AccessError)
        broker = NativeAccessBroker()
        with probe.observe([(NativeAccessBroker, 'admit_response', 'broker.admit')]):
            with self.assertRaises(NativeAccessError) as caught:
                broker.admit_response([], object())
        self.assertEqual(caught.exception.code, 'native_access_denied')
        self.assertEqual(probe.events[0]['error_code'], 'native_access_denied')

    def test_real_queue_guard_reports_only_evaluated_time_predicate(self):
        from getzilla.native_access import NativeAccessError
        from getzilla_factory import access_authority
        from getzilla_factory.access_release import _NativeQueue, _Prepared

        authority = object.__new__(access_authority.AccessAuthority)
        authority._source = threading.RLock()
        prepared = object.__new__(_Prepared)
        for name, value in {'session': None, 'lineage': (), 'destination': None,
                            'authority': (1, 'PRIVATE_DIGEST', 1, 'PRIVATE_PRINCIPAL')}.items():
            object.__setattr__(prepared, name, value)
        queue = _NativeQueue()
        self.enterContext(patch.object(authority, '_live', return_value=None))
        self.enterContext(patch.object(authority, '_credential_live', return_value=None))
        for same in (True, False):
            with self.subTest(authority_unchanged=same):
                current = prepared.authority if same else (2, 'PRIVATE_CHANGED', 1, 'PRIVATE_PRINCIPAL')
                readings = [1.0, 1.006, 1.007] if same else [1.0, 1.007]
                probe = AdmissionProbe(NativeAccessError, access_authority.AccessError)
                with patch.object(authority, '_release_binding', return_value=current):
                    with probe.observe([(access_authority.AccessAuthority, '_queue_cut', 'authority.queue_cut')]):
                        with patch.object(access_authority.time, 'monotonic', side_effect=readings) as clock:
                            with self.assertRaises(access_authority.AccessError):
                                authority._queue_cut(prepared, queue)
                row = probe.events[0]
                self.assertEqual(row['error_code'], 'access_denied')
                self.assertIs(row['queue_authority_unchanged'], same)
                if same:
                    self.assertIs(row['queue_time_guard_exceeded'], True)
                else:
                    self.assertNotIn('queue_time_guard_exceeded', row)
                self.assertEqual(clock.call_count, len(readings))
                self.assertNotIn('PRIVATE', json.dumps(probe.document()))

    def test_real_queue_guard_rejects_bad_type_without_reading_its_attributes(self):
        from getzilla.native_access import NativeAccessError
        from getzilla_factory.access_authority import AccessAuthority, AccessError as RealAccessError
        from getzilla_factory.access_release import _NativeQueue

        class InvalidPreparation:
            @property
            def __dict__(self):
                raise ValueError('PRIVATE_PROPERTY_MUST_NOT_BE_READ')

        authority = object.__new__(AccessAuthority)
        probe = AdmissionProbe(NativeAccessError, RealAccessError)
        with probe.observe([(AccessAuthority, '_queue_cut', 'authority.queue_cut')]):
            with self.assertRaises(RealAccessError) as caught:
                authority._queue_cut(InvalidPreparation(), _NativeQueue())
        self.assertEqual(caught.exception.args, ('access_denied',))
        self.assertEqual(probe.events[0]['error_code'], 'access_denied')
        self.assertNotIn('queue_authority_unchanged', probe.events[0])
        self.assertNotIn('PRIVATE', json.dumps(probe.document()))

    def test_nested_exception_cannot_be_misreported_as_direct_queue_guard(self):
        probe = self.make_probe()

        def child(current):
            raise AccessError('access_denied')

        def outer(prepared):
            current = prepared.authority
            child(current)

        try:
            outer(SimpleNamespace(authority=(1, 'PRIVATE', 1, 'PRIVATE')))
        except AccessError as error:
            self.assertEqual(probe._queue_details(error, outer.__code__), {})


if __name__ == '__main__':
    unittest.main()
