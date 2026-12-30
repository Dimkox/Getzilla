"""Per-image TAR entry measurement reaches the report; the limit itself is not touched."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))
from getzilla import security_oci as oci, security_image_producer as producer, security_cli as cli


def supervisor_fault(worker_detail, cgroup='/sys/fs/cgroup/system.slice/getzilla-image-job-' + 'a' * 32
                     + '.scope/getzilla-images-' + 'a' * 32):
    """The fault line of the supervisor around a worker fault, in its largest shape."""
    line = oci.canonical({'fault': worker_detail})
    return {'fault': dict(phase='job-scope', command_id='owned-supervisor', errno=None, exit_code=1,
                          owned_cgroup=cgroup,
                          stderr={'captured_bytes': len(line), 'captured_sha256': 'a' * 64,
                                  'first': 'x' * 512, 'last': 'x' * 512},
                          worker_fault=worker_detail)}


def records(count):
    names = ['postgres', 'python', 'docker'] + ['build-' + format(index, '064x') for index in range(count - 3)]
    return [{'reference': name + '@sha256:' + format(index + 1, '064x')} for index, name in enumerate(names[:count])]


def budget():
    return oci._Budget(dict(oci.LIMITS, images=[], platform='linux/amd64'))


def charge(value, image, count):
    value.image_ordinal = image
    for _ in range(count):
        value.charge('entries', 1, phase='tar-entries')


class EntryMeasurementTests(unittest.TestCase):
    def setUp(self):
        effects = ExitStack()
        self.addCleanup(effects.close)
        for port in ("socket.socket", "socket.getaddrinfo", "subprocess.Popen", "subprocess.run"):
            effects.enter_context(mock.patch(port, side_effect=AssertionError("outside effects denied")))

    def test_unpacked_fault_keeps_crossing_image_and_reconciles_omitted_bytes(self):
        value = budget()
        inputs = records(512)
        with self.assertRaises(oci.OCIError) as caught, oci._entry_job(value):
            with oci._measure_import_entries(value, inputs, True):
                for value.image_ordinal in range(512):
                    value.charge("unpacked", 123, phase="layer-cached-unpacked")
                    value.charge("unpacked", 1, phase="attestation-bytes")
                value.charge("unpacked", value.profile["max_unpacked_bytes"], phase="layer-decoded")
        detail = oci.bound_fault(caught.exception)
        report = detail["unpacked_measurement"]
        self.assertEqual(report["stages"], {"import": 512 * 124})
        self.assertEqual(report["phases"], {"layer-cached-unpacked": 512 * 123, "attestation-bytes": 512})
        self.assertEqual(len(report["images"]) + report["omitted"], 512)
        self.assertEqual(sum(sum(row[3:]) for row in report["images"]) + report["omitted_bytes"], detail["before"])
        self.assertIn(["import", 511, inputs[-1]["reference"].split("@")[1], 124, 0, 0], report["images"])
        self.assertLessEqual(len(oci.canonical(report)), 2048)
        with mock.patch.object(producer.os, "write") as write:
            producer._fault(caught.exception)
        worker = json.loads(write.call_args.args[1])["fault"]
        self.assertEqual(worker["unpacked_measurement"], report)
        self.assertLessEqual(len(oci.canonical(supervisor_fault(worker))) + 1, 4096)
        worker["preparation"] = {"error_kind": "oci", "stage": "package-artifacts"}
        self.assertLessEqual(len(json.dumps(supervisor_fault(worker)).encode()) + 1, 4096)
        for change in (dict(stage="private/path"), dict(phases={"secret": 1}), dict(omitted=True),
                       dict(omitted_bytes=0), dict(stages={"import": 0}), dict(extra="private"),
                       dict(images=[]), dict(images=[report["images"][0]] * 512)):
            with self.subTest(field=list(change)), self.assertRaises(oci.OCIError):
                oci.OCIError("bad", detail=dict(detail, unpacked_measurement=dict(report, **change)))

    def test_partial_entry_refusal_survives_later_unpack_limit_in_same_import(self):
        value = budget()
        with self.assertRaises(oci.OCIError) as caught, oci._entry_job(value):
            with oci._measure_import_entries(value, records(2), True):
                charge(value, 0, 100001)
                value.image_ordinal = 1
                value.charge("unpacked", value.profile["max_unpacked_bytes"] + 1, phase="layer-cached-unpacked")
        detail = oci.bound_fault(caught.exception)
        self.assertEqual((detail["dimension"], detail["image_ordinal"], detail["attempted"]), ("entries", 0, 100001))
        self.assertEqual(detail["entry_measurement"]["status"], "partial")
        self.assertEqual(detail["entry_measurement"]["stages"], {"import": 100001})
        self.assertEqual(value.totals["unpacked"], 0)

    def test_cli_exposes_only_validated_unpack_measurements(self):
        value = budget()
        with self.assertRaises(oci.OCIError) as caught, oci._entry_job(value):
            with oci._measure_import_entries(value, records(1), True, "declare"):
                value.image_ordinal = 0
                value.charge("unpacked", 1, phase="layer-decoded")
                value.charge("unpacked", value.profile["max_unpacked_bytes"], phase="layer-cached-unpacked")
        worker = dict(oci.bound_fault(caught.exception), phase="declare", command_id="worker")
        fault = dict(inner_fault=dict(worker_fault=worker))
        refused = producer.BackendUnavailable("image producer refused", detail=fault)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            arguments = ["--root", directory, "--database", directory, "--artifacts", directory, "--tools", directory,
                         "--produce-images", "--backend-tool-pins", directory, "--input-profile", directory,
                         "--json-out", str(output)]
            with mock.patch.object(producer, "run_pipeline", side_effect=refused), mock.patch.object(
                cli, "ci_run_context", return_value={}
            ):
                self.assertEqual(cli.main(arguments), 1)
                report = json.loads(output.read_bytes())
                self.assertEqual(report["image_unpacked_measurement"]["stages"], {"declare": 1})
                self.assertEqual(report["qualification"], "UNVERIFIED")
                worker["unpacked_measurement"]["images"][0][2] = "not-a-digest"
                fault["inner_fault"]["stderr"] = {"first": "not-a-digest"}
                self.assertEqual(cli.main(arguments), 1)
                self.assertNotIn("image_unpacked_measurement", json.loads(output.read_bytes()))
                self.assertNotIn(b"not-a-digest", output.read_bytes())

    def test_the_limit_and_the_counting_order_are_unchanged(self):
        self.assertEqual(oci._MAX_TAR_ENTRIES, 100000)
        value = budget()
        value.totals['entries'] = 100000
        with self.assertRaises(oci.OCIError) as caught:
            value.charge('entries', 1, phase='tar-entries')
        self.assertEqual(oci.bound_fault(caught.exception)['attempted'], 100001)
        self.assertNotIn('entry_measurement', oci.bound_fault(caught.exception))

    def test_every_record_is_measured_and_the_complete_measurement_is_kept_for_the_report(self):
        value = budget()
        with oci._measure_import_entries(value, records(20), True) as observation:
            self.assertEqual(len(observation['images']), 20)
            self.assertEqual(observation['status'], 'partial')
            for image in range(20):
                charge(value, image, image + 1)
        self.assertEqual(observation['status'], 'complete')
        expected = dict(status='complete', prior=0, omitted=0, images=[
            ['postgres', 'sha256:' + format(1, '064x'), 1],
            ['python', 'sha256:' + format(2, '064x'), 2],
            ['docker', 'sha256:' + format(3, '064x'), 3]])
        expected['images'] += [['build-' + format(index, '064x')[:16], 'sha256:' + format(index + 1, '064x'), index + 1]
                               for index in range(3, 20)]
        self.assertEqual(value.entry_report, expected)
        self.assertIsNone(value.entry_measurement)
        self.assertIsNone(value.entry_refusal)
        self.assertEqual(value.totals['entries'], sum(range(1, 21)))

    def test_refusal_by_the_entry_limit_carries_the_measurement_in_the_fault_detail(self):
        value = budget()
        with self.assertRaises(oci.OCIError) as caught:
            with oci._measure_import_entries(value, records(24), True):
                charge(value, 0, 40000)
                charge(value, 1, 40000)
                charge(value, 2, 20000)
                charge(value, 3, 1)
        detail = oci.bound_fault(caught.exception)
        self.assertEqual((detail['before'], detail['attempted'], detail['image_ordinal']), (100000, 100001, 3))
        measurement = detail['entry_measurement']
        self.assertEqual((measurement['status'], measurement['prior'], measurement['omitted']), ('complete', 0, 20))
        self.assertEqual(value.totals['entries'], 100001)
        self.assertEqual([row[2] for row in measurement['images']], [40000, 40000, 20000, 1])
        self.assertEqual(measurement['images'][3][0], 'build-0000000000000000')
        # The fault line of the worker and the supervisor line around it share one IPC bound.
        self.assertLessEqual(len(oci.canonical({'fault': detail})), 4096)
        self.assertLessEqual(len(oci.canonical(supervisor_fault(detail))), 4096)
        self.assertIsNone(value.entry_report)
        # The CLI lifts the measurement out of the worker fault to the top level of the report.
        self.assertIs(cli._refused_entry_measurement({'inner_fault': {'worker_fault': detail}}),
                      detail['entry_measurement'])

    def test_a_measurement_that_cannot_fit_its_share_is_left_out_of_the_fault(self):
        for carrying, present in ((16, True), (26, False), (200, False)):
            with self.subTest(carrying=carrying):
                value = budget()
                value.totals['entries'] = 99999
                with self.assertRaises(oci.OCIError) as caught:
                    with oci._measure_import_entries(value, records(200), True):
                        charge(value, 0, 1)
                        for image in range(1, carrying + 1):
                            charge(value, image, 1)
                detail = oci.bound_fault(caught.exception)
                self.assertEqual((detail['before'], detail['attempted']), (100000, 100001))
                self.assertEqual('entry_measurement' in detail, present)
                self.assertLessEqual(len(oci.canonical({'fault': detail})), 4096)
                self.assertLessEqual(len(oci.canonical(supervisor_fault(detail))), 4096)
                if present:
                    measurement = detail['entry_measurement']
                    self.assertEqual(measurement['omitted'], 200 - carrying - 1)
                    self.assertEqual(sum(row[2] for row in measurement['images']), carrying + 1)

    def test_bound_detail_refuses_an_invalid_or_oversized_measurement(self):
        value = budget()
        value.totals['entries'] = 100000
        with self.assertRaises(oci.OCIError) as caught:
            with oci._measure_import_entries(value, records(4), True):
                charge(value, 2, 1)
        good = oci.bound_fault(caught.exception)
        self.assertIn('entry_measurement', good)
        row = good['entry_measurement']['images'][0]
        self.assertEqual(row[0], 'docker')
        broken = [
            {k: v for k, v in good['entry_measurement'].items() if k != 'omitted'},
            dict(good['entry_measurement'], omitted=-1),
            dict(good['entry_measurement'], images=[]),
            dict(good['entry_measurement'], images=[[row[0], row[1], 1, 'extra']]),
            dict(good['entry_measurement'], images=[['dockerx', row[1], row[2]]]),
            dict(good['entry_measurement'], images=[['postgres', 'sha256:' + 'a' * 16, row[2]]]),
            dict(good['entry_measurement'], images=[[row[0], row[1], 0]]),
            dict(good['entry_measurement'], prior=100001),
        ]
        for measurement in broken:
            with self.subTest(measurement=str(measurement)[:60]):
                # The closed fault constructor refuses an invalid observation itself.
                with self.assertRaises(oci.OCIError):
                    oci.OCIError('x', detail=dict(good, entry_measurement=measurement))
                self.assertEqual(oci.bound_fault(oci.OCIError.__new__(oci.OCIError)), {})
        # Disabled measurement: nothing is kept, nothing is charged differently.
        value = budget()
        with oci._measure_import_entries(value, records(2), False) as observation:
            self.assertIsNone(observation)
            charge(value, 0, 3)
        self.assertIsNone(value.entry_report)

    def test_complete_measurement_is_the_observation_after_the_import_exits(self):
        value = budget()
        with oci._measure_import_entries(value, records(3), True) as observation:
            self.assertEqual(observation['status'], 'partial')
            charge(value, 1, 4)
            self.assertIsNone(value.entry_report)
        # The caller of the producer reads the third value after the producer exited.
        self.assertEqual(value.entry_report, observation)
        self.assertIsNone(value.entry_measurement)
        self.assertEqual(observation['status'], 'complete')
        self.assertEqual([row[2] for row in observation['images']], [0, 4, 0])

    def test_pipeline_report_carries_the_complete_measurement(self):
        # The producer yields an observation that is complete only after its exit.
        # The real import context stands around the yield, as in produce(): the context
        # writes entry_report of the budget on exit, and the pipeline reads it there.
        value = budget()

        @contextmanager
        def produce(*arguments):
            with oci._measure_import_entries(value, records(3), True):
                charge(value, 1, 12)
                yield {}, {}, value

        written = {}

        def atomic(path, raw):
            written[Path(path).name] = json.loads(raw)

        request = dict(root=str(ROOT), database=str(ROOT / 'db'), artifacts=str(ROOT / 'artifacts'),
                       tools=str(ROOT / 'tools'), profile=str(ROOT / 'profile'),
                       preparation=str(ROOT / 'preparation'), report=str(ROOT / 'report.json'), run={})
        evaluated = {'kind': 'image-kernel-control', 'status': 'fail', 'qualification': 'UNVERIFIED'}
        with mock.patch.object(producer, 'produce', produce), \
                mock.patch.object(producer, '_pipeline_tools', return_value=ROOT / 'tools'), \
                mock.patch('getzilla.security_python_target.observe_target', return_value='descriptor'), \
                mock.patch.object(cli, 'source_binding', return_value={}), \
                mock.patch.object(cli, 'validate_selection_authority'), \
                mock.patch('getzilla.security_license_scope.activate', return_value={}), \
                mock.patch.object(cli, 'prepare_inputs', side_effect=[{}, {'status': 'prepared'}]), \
                mock.patch.object(cli, 'evaluate', return_value=evaluated), \
                mock.patch.object(cli, '_atomic', side_effect=atomic), \
                mock.patch.object(producer, '_write'), redirect_stdout(io.StringIO()):
            report = producer._pipeline(request, ROOT, object())
        rows = [[name, 'sha256:' + format(index, '064x'), 12 * (name == 'python')]
                for index, name in enumerate(('postgres', 'python', 'docker'), 1)]
        complete = dict(status='complete', prior=0, omitted=0, images=rows)
        # The preparation without acquisitions and a run that publishes nothing give an empty list.
        self.assertEqual(written['report.json'], dict(evaluated, image_entry_measurement=complete, acquisitions=[]))
        self.assertEqual(report, written['report.json'])

    def test_cli_report_of_a_refused_image_job_carries_the_measurement(self):
        # The pipeline of the CLI refuses; the report on disk keeps the measurement of the job.
        measurement = dict(status='partial', prior=0, omitted=3, images=[['postgres', 'sha256:' + 'a' * 64, 90000]])
        fault = dict(phase='job-scope', inner_fault=dict(worker_fault=dict(phase='prepare',
                                                                           entry_measurement=measurement)))
        refused = producer.BackendUnavailable('image producer refused', detail=fault)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'security-expanded.json'
            arguments = ['--root', str(root), '--database', str(root / 'db'), '--artifacts', str(root / 'artifacts'),
                         '--tools', str(root / 'tools'), '--produce-images', '--backend-tool-pins', str(root / 'pins'),
                         '--input-profile', str(root / 'profile'), '--json-out', str(output)]
            with mock.patch.object(producer, 'run_pipeline', side_effect=refused) as run, \
                    mock.patch.object(cli, 'ci_run_context', return_value={}), redirect_stdout(io.StringIO()):
                code = cli.main(arguments)
            self.assertEqual(run.call_count, 1)
            report = json.loads(output.read_text(encoding='utf-8'))
        self.assertEqual(code, 1)
        self.assertEqual((report['status'], report['qualification']), ('fail', 'UNVERIFIED'))
        self.assertEqual(report['image_entry_measurement'], measurement)
        self.assertEqual(report['fault'], fault)

    def test_the_worker_report_carries_the_measurement_and_grants_nothing_else(self):
        # No module state: two jobs cannot see the measurement of each other.
        self.assertFalse(hasattr(producer, '_ENTRY_MEASUREMENT'))
        report = {'kind': 'image-kernel-control', 'status': 'fail', 'qualification': 'UNVERIFIED'}
        self.assertIs(producer._with_entry_measurement(report, None), report)
        self.assertIs(producer._with_entry_measurement('not a report', {'images': []}), 'not a report')
        measurement = dict(status='complete', prior=0, omitted=0, images=[['postgres', 'sha256:' + 'a' * 64, 12]])
        result = producer._with_entry_measurement(report, measurement)
        self.assertEqual(result, dict(report, image_entry_measurement=measurement))
        self.assertEqual(report, {'kind': 'image-kernel-control', 'status': 'fail', 'qualification': 'UNVERIFIED'})
        for detail in (None, 'text', {}, {'inner_fault': 'text'}, {'inner_fault': {'worker_fault': []}},
                       {'inner_fault': {'worker_fault': {'entry_measurement': 'text'}}}):
            with self.subTest(detail=detail):
                self.assertIsNone(cli._refused_entry_measurement(detail))
        self.assertEqual(result['status'], 'fail')


if __name__ == '__main__':
    unittest.main()
