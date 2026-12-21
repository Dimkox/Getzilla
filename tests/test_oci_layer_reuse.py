"""Real owned TAR work only; no project graphs, network, processes or kernel jobs."""

from contextlib import ExitStack, contextmanager
import gzip
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))
from getzilla import security_oci as oci
from getzilla import security_ci_inputs, security_image_producer as producer, security_tools


@unittest.skipUnless(os.name == "posix", "existing OCI importer requires held POSIX descriptors")
class LayerReuseControls(unittest.TestCase):
    def setUp(self):
        effects = ExitStack()
        self.addCleanup(effects.close)
        for port in ("socket.socket", "socket.getaddrinfo", "subprocess.Popen", "subprocess.run"):
            effects.enter_context(mock.patch(port, side_effect=AssertionError("outside effects denied")))
        temporary = tempfile.TemporaryDirectory(dir=ROOT / ".getzilla/runtime")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.profile = dict(oci.LIMITS, images=[], platform="linux/amd64")
        self.ledger = oci._Budget(self.profile)

    def layer(self, name="owned", *, count=1, link=None, extra_files=False):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            for _ in range(count):
                member = tarfile.TarInfo(name)
                if link is not None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = link
                payload = b"owned" if count == 1 and link is None else b""
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            if extra_files:
                for filename, body in (("x" * 150, b"a" * 70000), ("next", b"b" * 70001)):
                    info = tarfile.TarInfo(filename)
                    info.size = len(body)
                    archive.addfile(info, io.BytesIO(body))
        decoded = raw.getvalue()
        compressed = gzip.compress(decoded, mtime=0)
        path = self.root / ("layer-" + str(len(list(self.root.iterdir()))))
        path.write_bytes(compressed)
        expected = "sha256:" + hashlib.sha256(decoded).hexdigest()
        key = (hashlib.sha256(compressed).hexdigest(), len(compressed), oci.GZIP, expected)
        return path, expected, key, len(decoded)

    def test_hit_avoids_tar_and_gzip_but_preserves_byte_and_layer_weights(self):
        path, expected, _key, decoded = self.layer()
        other = self.root / "independent-copy"
        other.write_bytes(path.read_bytes())
        real_tar, real_gzip = tarfile.open, gzip.GzipFile
        with (
            mock.patch.object(oci.tarfile, "open", wraps=real_tar) as parser,
            mock.patch.object(oci.gzip, "GzipFile", wraps=real_gzip) as decompress,
        ):
            oci._layer(path, oci.GZIP, expected, self.ledger)
            first = dict(self.ledger.totals)
            oci._layer(other, oci.GZIP, expected, self.ledger)
            self.assertEqual(parser.call_count, 1, "hit must do no second TAR parse")
            self.assertEqual(decompress.call_count, 1, "hit must do no second gzip decode")
        self.assertEqual(self.ledger.totals["entries"], 1)
        self.assertEqual(self.ledger.totals["layers"], 2)
        self.assertEqual(self.ledger.totals["unpacked"], 2 * decoded)
        self.assertGreater(first["expanded"], 0)
        self.assertEqual(self.ledger.totals["expanded"], 2 * first["expanded"])

    def test_changed_current_bytes_and_wrong_diffid_cannot_hit(self):
        path, expected, _key, _decoded = self.layer()
        oci._layer(path, oci.GZIP, expected, self.ledger)
        original = path.read_bytes()
        path.write_bytes(original[:-8] + b"changed!")
        with self.assertRaises((oci.OCIError, EOFError, OSError)):
            oci._layer(path, oci.GZIP, expected, self.ledger)
        path.write_bytes(original)
        with self.assertRaisesRegex(oci.OCIError, "digest differs"):
            oci._layer(path, oci.GZIP, "sha256:" + "0" * 64, self.ledger)

    def test_exact_media_and_failed_or_poisoned_facts_are_not_reused(self):
        self.assertTrue(hasattr(self.ledger, "_layer_facts"))
        path, expected, key, _decoded = self.layer()
        unsafe, bad_expected, bad_key, _n = self.layer("escape", link="../../outside")
        real = tarfile.open
        with mock.patch.object(oci.tarfile, "open", wraps=real) as parser:
            oci._layer(path, oci.GZIP, expected, self.ledger)
            fact = self.ledger._layer_facts[key]
            self.ledger._layer_facts[bad_key] = fact
            with self.assertRaisesRegex(oci.OCIError, "escapes"):
                oci._layer(unsafe, oci.GZIP, bad_expected, self.ledger)
            self.assertNotIn(bad_key, self.ledger._layer_facts)
            oci._layer(path, oci.DOCKER_GZIP, expected, self.ledger)
            self.assertEqual(parser.call_count, 3, "different media must parse independently")
        with self.assertRaises(tarfile.TarError):
            oci._layer(path, oci.TAR, expected, self.ledger)
        self.assertNotIn((key[0], key[1], oci.TAR, expected), self.ledger._layer_facts)
        forged = self.layer("another")
        self.ledger._layer_facts[forged[2]] = (None, forged[2], 0, 0, 0)
        before = self.ledger.totals["entries"]
        oci._layer(forged[0], oci.GZIP, forged[1], self.ledger)
        self.assertEqual(self.ledger.totals["entries"], before + 1)

    def test_uncompressed_owner_miss_hit_and_stability(self):
        from contextlib import contextmanager

        path, expected, _key, _decoded = self.layer()
        raw = gzip.decompress(path.read_bytes())
        path.write_bytes(raw)
        real_file, real_parse, real_tar = oci._Root.file, oci._parse_layer, tarfile.open
        active = []

        @contextmanager
        def owner(root, *args, **kwargs):
            with real_file(root, *args, **kwargs) as value:
                active.append(value[0])
                yield value
                self.assertFalse(value[0].closed, "parser must not close borrowed uncompressed FD")

        def parse(stream, *args):
            self.assertIs(stream, active[-1], "hash and parser must share held FD")
            self.assertEqual(stream.tell(), 0)
            return real_parse(stream, *args)

        with (
            mock.patch.object(oci._Root, "file", owner),
            mock.patch.object(oci, "_parse_layer", side_effect=parse),
            mock.patch.object(oci.tarfile, "open", wraps=real_tar) as parser,
        ):
            oci._layer(path, oci.TAR, expected, self.ledger)
            oci._layer(path, oci.TAR, expected, self.ledger)
            self.assertEqual(parser.call_count, 1)
        self.assertEqual(self.ledger.totals["entries"], 1)
        fresh = oci._Budget(self.profile)

        @contextmanager
        def unstable(root, *args, **kwargs):
            with real_file(root, *args, **kwargs) as value:
                yield value
                path.write_bytes(raw + b"owned-change")

        with mock.patch.object(oci._Root, "file", unstable), self.assertRaises(oci.OCIError):
            oci._layer(path, oci.TAR, expected, fresh)
        self.assertFalse(fresh._layer_facts)

    def test_full_cache_falls_back_to_actual_parse_without_truncation(self):
        self.assertTrue(hasattr(oci, "_LAYER_CACHE_MAX"))
        first = self.layer("first")
        second = self.layer("second")
        real = tarfile.open
        with (
            mock.patch.object(oci, "_LAYER_CACHE_MAX", 1),
            mock.patch.object(oci.tarfile, "open", wraps=real) as parser,
        ):
            for value in (first, second, second):
                oci._layer(value[0], oci.GZIP, value[1], self.ledger)
        self.assertEqual(parser.call_count, 3)
        self.assertEqual(self.ledger.totals["entries"], 3)
        self.assertEqual(len(self.ledger._layer_facts), 1)

    def test_failed_and_unstable_validation_never_populates_cache(self):
        self.assertTrue(hasattr(self.ledger, "_layer_facts"))
        path, expected, key, _decoded = self.layer()
        with self.assertRaisesRegex(oci.OCIError, "digest differs"):
            oci._layer(path, oci.GZIP, "sha256:" + "0" * 64, self.ledger)
        self.assertFalse(self.ledger._layer_facts)
        original = path.read_bytes()
        path.write_bytes(original[:-3])
        with self.assertRaises((oci.OCIError, EOFError, OSError)):
            oci._layer(path, oci.GZIP, expected, self.ledger)
        self.assertFalse(self.ledger._layer_facts)
        path.write_bytes(original)
        real = oci._Root.file
        from contextlib import contextmanager

        @contextmanager
        def unstable(root, *args, **kwargs):
            with real(root, *args, **kwargs) as value:
                yield value
                path.write_bytes(path.read_bytes() + b"owned-change")

        with mock.patch.object(oci._Root, "file", unstable), self.assertRaises(oci.OCIError):
            oci._layer(path, oci.GZIP, expected, self.ledger)
        self.assertNotIn(key, self.ledger._layer_facts)

    def world(self, mutation=None, *, name="owned", count=1):
        path, expected, _key, _size = self.layer(name, count=count, link="next" if mutation == "typed" else None,
                                                extra_files=mutation == "typed")
        source = self.root / ("layout-" + str(len(list(self.root.iterdir()))))
        blobs = source / "blobs/sha256"
        blobs.mkdir(parents=True)

        def blob(raw, media):
            raw = raw if type(raw) is bytes else oci.canonical(raw)
            digest = hashlib.sha256(raw).hexdigest()
            (blobs / digest).write_bytes(raw)
            return dict(mediaType=media, digest="sha256:" + digest, size=len(raw))

        layer = (blob(gzip.decompress(path.read_bytes()), oci.TAR) if mutation == "plain"
                 else blob(path.read_bytes(), oci.GZIP))
        manifests = []
        records = []
        uses = []
        images = []
        configs = []
        for index in range(2):
            config = blob(
                dict(
                    architecture="arm64" if mutation == "platform" and index == 1 else "amd64",
                    os="linux",
                    config=dict(Env=["OWNED=" + str(index)]),
                    rootfs=dict(
                        type="layers",
                        diff_ids=["sha256:" + "0" * 64 if mutation == "diffid" and index == 1 else expected],
                    ),
                ),
                oci.CONFIG,
            )
            configs.append(config)
            manifest = blob(dict(schemaVersion=2, mediaType=oci.MANIFEST, config=config, layers=[layer]), oci.MANIFEST)
            manifest["platform"] = dict(os="linux", architecture="amd64")
            manifests.append(manifest)
            reference = "owned/" + str(index) + "@" + manifest["digest"]
            records.append(dict(reference=reference, platform="linux/amd64", layout=str(source)))
            use = dict(
                manifest="compose.yaml",
                line=index + 1,
                source_sha256="a" * 64,
                source_reference="${OWNED}",
                reference=reference,
                platform="linux/amd64",
            )
            uses.append(use)
            images.append(
                dict(
                    use,
                    image_id="sha256:" + "0" * 64 if mutation == "pin" and index == 1 else config["digest"],
                    source_selection_sha256="0" * 64
                    if mutation == "use" and index == 1
                    else hashlib.sha256(oci.canonical(use)).hexdigest(),
                )
            )
        (source / "oci-layout").write_bytes(oci.canonical(dict(imageLayoutVersion="1.0.0")))
        (source / "index.json").write_bytes(
            oci.canonical(dict(schemaVersion=2, mediaType=oci.INDEX, manifests=manifests))
        )
        if mutation == "missing-current-config":
            (blobs / configs[1]["digest"][7:]).unlink()
        inventory = dict(complete=True, gaps=[], digest="a" * 64, images=images)
        catalog = dict(schema_version=1, inventory_sha256=inventory["digest"], records=records, source_bindings=uses)
        return catalog, inventory, dict(self.profile, images=[row["reference"] for row in records])

    @contextmanager
    def producer_job(self, world, *, observer=None):
        """Real job lifetime and imports with owned registry and build outputs."""
        catalog, inventory, profile = world
        layout = Path(catalog["records"][0]["layout"])
        manifest = oci.document((layout / "index.json").read_bytes())["manifests"][0]
        base = profile["images"][0]
        ci = dict(schema_version=1, platform="linux/amd64", python=dict(reference=base), postgres=dict(reference=base))
        use = dict(catalog["source_bindings"][0], source_reference="${PYTHON_BASE_IMAGE}")
        recipes = [
            dict(use, service=service, line=i, recipe_sha256="b" * 64, build_sha256=str(i),
                 arguments=dict(PYTHON_BASE_IMAGE=base), dockerfile="trust-ci/Dockerfile.api")
            for i, service in enumerate(("api", "worker", "runner-image", "postgres-integration", "extra"), 2)
        ]
        builder = object.__new__(producer.BuildKit)
        builder.deadline = 0
        registry = mock.Mock(blobs={"sha256:" + p.name: p.read_bytes() for p in (layout / "blobs/sha256").iterdir()})
        registry.resolve.return_value = base, manifest
        declared = dict(inventory, builds=recipes)

        def collect(root, *, image_bindings=None):
            if not image_bindings:
                return dict(images=[use], gaps=[])
            declared["images"] = [
                dict(row, source_selection_sha256=hashlib.sha256(oci.canonical(row)).hexdigest())
                for row in image_bindings
            ]
            return declared

        def observe(builder, reference, volume, budget):
            self.job_budget = budget
            source, current, limits = observer or world
            ref = "getzilla.local/python-base-observer@" + limits["images"][0].split("@")[1]
            record = dict(source["records"][0], reference=ref)
            observed = dict(schema_version=1, inventory_sha256=current["digest"], records=[record])
            pinned = dict(current, images=[dict(reference=ref, platform=record["platform"])])
            with oci.import_layouts(observed, pinned, dict(limits, images=[ref]), volume, _budget=budget) as images:
                self.assertEqual(oci.read_members(images[0], ["owned"]), {"owned": b"owned"})
            return {}

        with (
            tempfile.TemporaryDirectory(dir=self.root) as volume,
            mock.patch.object(producer, "read_file", side_effect=[
                oci.canonical(ci), b"TRUST_CI_DIND_IMAGE=docker@sha256:REPLACE_WITH_DIND_DIGEST", b"same", b"same"]),
            mock.patch.object(producer, "collect_inventory", side_effect=collect),
            mock.patch.object(producer, "declared_inventory", return_value=declared),
            mock.patch.object(producer, "Registry", return_value=registry),
            mock.patch.object(producer, "_build_recipe", return_value=manifest),
            mock.patch.object(security_ci_inputs, "observe_base", side_effect=observe),
            producer.produce(self.root, {}, {}, Path(volume), builder) as (_, projected, budget),
        ):
            self.assertIs(budget, self.job_budget)
            image = oci.authority._LIVE["images"][sorted(oci.authority._LIVE["images"])[0]]
            yield budget, image, projected, declared

    def consume_job(self, world):
        with self.producer_job(world) as (budget, image, catalog, inventory):
            self.assertEqual(oci.read_members(image, ["owned"]), {"owned": b"owned"})
            self.assertEqual(oci.observe_final_files(image, lambda name: True)["owned"]["body"], b"owned")
            profile = dict(self.profile, images=sorted(row["reference"] for row in catalog["records"]))
            path = self.root / "catalog.json"
            path.write_bytes(oci.canonical(catalog))
            before = dict(budget.totals)
            for binding in (None, {"source": "owned"}):
                security_tools.refresh_images(inventory, self.root, profile=profile, image_artifacts=path, binding=binding)
            self.scan(path, inventory, profile).assert_called_once()
            self.assertEqual(budget.totals, before, "reimports retain independent byte ledgers")
        self.assertIsNone(image._proof)
        self.assertFalse(budget._layer_facts)
        return budget

    def scan(self, path, inventory, profile):
        env = dict(GETZILLA_SECURITY_IMAGE_ARTIFACTS=str(path), GETZILLA_SECURITY_TOOLS=str(self.root),
                   GETZILLA_SECURITY_IMAGE_PROFILE=oci.canonical(profile).decode())
        with (
            mock.patch.object(security_tools, "pinned_tool", return_value=self.root / "unused"),
            mock.patch.object(security_tools, "trivy_database_source", return_value={}),
            mock.patch.object(security_tools, "_process", return_value=mock.Mock(returncode=1)) as denied,
        ):
            self.assertEqual(security_tools.scan_images(inventory, environ=env)["outcome"], "blocked")
            return denied

    def test_job_parses_and_charges_one_layer_once_across_all_readers_and_reimports(self):
        for variant in (None, "plain"):
            world = self.world(variant)
            with self.subTest(variant=variant), mock.patch.object(oci.tarfile, "open", wraps=tarfile.open) as parser:
                budget = self.consume_job(world)
                self.assertEqual((parser.call_count, budget.totals["entries"]), (1, 1))
                self.assertEqual(budget.totals["layers"], 3)
                self.assertEqual(budget.totals["unpacked"], 6 * 10240)
                self.assertEqual(budget.totals["expanded"], 6 * len(b"owned"))

    def test_job_rejects_same_length_gzip_substitution_with_unchanged_diff_id(self):
        with self.producer_job(self.world()) as (budget, image, *_):
            blobs = image.layout / "blobs/sha256"
            layer = oci.document((blobs / image.manifest_digest[7:]).read_bytes())["layers"][0]
            held = blobs / layer["digest"][7:]
            original = held.read_bytes()
            changed = bytearray(original)
            changed[4] ^= 1  # gzip MTIME only
            decoded = gzip.decompress(original)
            self.assertEqual(decoded, gzip.decompress(changed))
            self.assertTrue(budget._layer_facts)
            expected = "sha256:" + hashlib.sha256(decoded).hexdigest()
            held.write_bytes(changed)
            with self.assertRaisesRegex(oci.OCIError, "digest"):
                oci._layer(held, oci.GZIP, expected, budget)
            with self.assertRaises(oci.OCIError):
                oci.read_members(image, ["owned"])
            with self.assertRaises(oci.OCIError):
                oci.observe_final_files(image, lambda name: True)
            held.write_bytes(original)
            for size in (len(original) - 1, len(original) + 1):
                with self.subTest(size=size), self.assertRaisesRegex(oci.OCIError, "descriptor size"):
                    oci._layer(held, oci.GZIP, expected, budget, descriptor_size=size)
            self.assertEqual(budget.totals["entries"], 1)

    def test_job_index_keeps_links_and_streams_across_pax_offsets(self):
        with self.producer_job(self.world("typed"), observer=self.world()) as (budget, image, *_):
            with mock.patch.object(oci.tarfile, "open", wraps=tarfile.open) as parser:
                with self.assertRaisesRegex(oci.OCIError, "link"):
                    oci.read_members(image, ["owned"])
                self.assertEqual(oci.read_members(image, ["next"]), {"next": b"b" * 70001})
                files = oci.observe_final_files(image, lambda name: name == "next")
                self.assertEqual((files["owned"]["kind"], files["owned"]["target"]), ("symlink", "next"))
                self.assertEqual(files["x" * 150]["sha256"], hashlib.sha256(b"a" * 70000).hexdigest())
                self.assertEqual(files["next"]["body"], b"b" * 70001)
                self.assertEqual((parser.call_count, budget.totals["entries"]), (0, 4))

    def test_job_measurement_includes_base_catalog_reimports_and_zero_charge_reads(self):
        report = self.consume_job(self.world()).entry_report
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report.get("stages"), {
            "base": 1, "import": 0, "declare": 0, "refresh": 0, "evaluate": 0,
            "member-read": 0, "component-read": 0,
        })
        self.assertEqual(report["prior"], 0)
        self.assertEqual(sum(row[2] for row in report["images"]), 1)

    def scan_conflicting_diff_id(self):
        catalog, inventory, profile = self.world("diffid", name="distinct")
        path = self.root / "conflict.json"
        path.write_bytes(oci.canonical(catalog))
        self.scan(path, inventory, profile).assert_not_called()

    def test_job_retry_after_unstable_read_never_reparses_or_admits_failed_layer(self):
        parse = oci._parse_layer

        def unstable(raw, *args):
            result = parse(raw, *args)
            info = os.fstat(raw.fileno())
            os.utime(raw.fileno(), ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
            return result

        catalog, inventory, profile = self.world(name="fresh")
        path = self.root / "retry.json"
        path.write_bytes(oci.canonical(catalog))
        with self.producer_job(self.world()) as (budget, *_), mock.patch.object(
            oci.tarfile, "open", wraps=tarfile.open
        ) as parser:
            with mock.patch.object(oci, "_parse_layer", side_effect=unstable):
                self.scan(path, inventory, profile).assert_not_called()
            retry = self.scan(path, inventory, profile)
            self.assertEqual((parser.call_count, budget.totals["entries"]), (1, 2))
            retry.assert_not_called()
        self.assertEqual(budget.entry_report["status"], "partial")
        self.assertEqual(budget.entry_report["stages"]["evaluate"], 1)
        with self.producer_job(self.world()):
            self.scan(path, inventory, profile).assert_called_once()

    def test_job_retry_after_invalid_member_charges_one_attempt(self):
        catalog, inventory, profile = self.world(name="../invalid")
        path = self.root / "invalid.json"
        path.write_bytes(oci.canonical(catalog))
        with self.producer_job(self.world()) as (budget, *_), mock.patch.object(
            oci.tarfile, "open", wraps=tarfile.open
        ) as parser:
            for _ in range(2):
                self.scan(path, inventory, profile).assert_not_called()
            self.assertEqual((parser.call_count, budget.totals["entries"]), (1, 2))
        self.assertEqual(budget.entry_report["stages"]["evaluate"], 1)

    def test_job_selection_abort_records_zero_and_stays_partial_after_success(self):
        world = self.world()
        catalog, inventory, profile = world
        path = self.root / "stale.json"
        path.write_bytes(oci.canonical(dict(catalog, inventory_sha256="b" * 64)))
        with self.producer_job(world) as (budget, *_):
            self.scan(path, inventory, profile).assert_not_called()
            with oci.import_layouts(*world, self.root) as images:
                self.assertEqual(len(images), 2)
        report = budget.entry_report
        self.assertEqual((report["status"], report.get("stages", {}).get("evaluate")), ("partial", 0))
        self.assertEqual(report["stages"]["reimport"], 0)
        self.assertEqual(sum(report["stages"].values()), 1)

    def test_job_profile_abort_before_selection_marks_reimport_partial(self):
        world = self.world()
        catalog, inventory, profile = world
        with self.producer_job(world) as (budget, *_):
            with self.assertRaises(oci.OCIError), oci.import_layouts(
                catalog, inventory, dict(profile, max_layers=0), self.root
            ):
                self.fail("invalid profile yielded images")
        report = budget.entry_report
        self.assertEqual((report["status"], report.get("stages", {}).get("reimport")), ("partial", 0))

    def test_job_partial_scan_survives_successful_reimport(self):
        world = self.world()
        with self.producer_job(world) as (budget, *_):
            self.scan_conflicting_diff_id()
            with oci.import_layouts(*world, self.root) as images:
                self.assertEqual(len(images), 2)
        report = budget.entry_report
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["stages"]["evaluate"], 1)
        self.assertEqual(report["stages"]["reimport"], 0)
        self.assertEqual(sum(row[2] for row in report["images"]), 2)

    def test_job_partial_scan_survives_later_bounded_refusal(self):
        with self.assertRaises(oci.OCIError) as caught, self.producer_job(self.world()) as (budget, _, catalog, _):
            self.scan_conflicting_diff_id()
            with oci._measure_import_entries(budget, catalog["records"], True):
                budget.image_ordinal = 0
                while budget.totals["entries"] <= 100000:
                    budget.charge("entries", 1, phase="tar-entries")
        detail = oci.bound_fault(caught.exception)
        self.assertEqual(detail["attempted"], 100001)
        measurement = detail["entry_measurement"]
        self.assertEqual(measurement["status"], "partial")
        self.assertEqual(measurement["stages"]["evaluate"], 1)
        self.assertEqual(sum(measurement["stages"].values()), 100001)
        self.assertLessEqual(len(oci.canonical(measurement)), 2048)

    def test_job_base_refusal_has_bounded_measurement_before_yield(self):
        from tests.test_security_oci_entry_measurement import supervisor_fault

        with self.assertRaises(oci.OCIError) as caught:
            with self.producer_job(self.world(), observer=self.world(count=100001)):
                self.fail("over-budget observer yielded images")
        detail = oci.bound_fault(caught.exception)
        self.assertEqual((detail["attempted"], detail["image_ordinal"]), (100001, 0))
        self.assertIn("entry_measurement", detail)
        measurement = detail["entry_measurement"]
        self.assertEqual(measurement["stages"], {"base": 100001})
        self.assertLessEqual(len(oci.canonical(measurement)), 2048)
        self.assertLessEqual(len(oci.canonical(supervisor_fault(detail))), 4096)
        self.assertFalse(self.job_budget._layer_facts)

    def test_job_scanner_cannot_suppress_an_over_budget_reimport(self):
        catalog, inventory, profile = self.world(name="distinct", count=100000)
        path = self.root / "fresh.json"
        path.write_bytes(oci.canonical(catalog))
        with self.assertRaises(oci.OCIError) as caught:
            with self.producer_job(self.world()) as (budget, *_):
                scanner = self.scan(path, inventory, profile)
        scanner.assert_not_called()
        detail = oci.bound_fault(caught.exception)
        self.assertEqual((detail["attempted"], detail["image_ordinal"]), (100001, 0))
        self.assertEqual(detail["entry_measurement"]["stages"],
                         {"base": 1, "member-read": 0, "import": 0, "evaluate": 100000})
        self.assertFalse(budget._layer_facts)
        self.assertIsNone(budget.entry_report)

    def test_job_full_catalog_refusal_keeps_crossing_digest_and_counts(self):
        from tests.test_security_oci_entry_measurement import records, supervisor_fault

        for carrying in (0, 25):
            with self.subTest(carrying=carrying):
                with self.assertRaises(oci.OCIError) as caught, self.producer_job(self.world()) as (budget, _, catalog, _):
                    full = catalog["records"] + records(510)
                    crossing = full[-1]["reference"].split("@")[1]
                    with oci._measure_import_entries(budget, full, True):
                        for budget.image_ordinal in range(carrying):
                            budget.charge("entries", 1, phase="tar-entries")
                        budget.image_ordinal = 511
                        while budget.totals["entries"] <= 100000:
                            budget.charge("entries", 1, phase="tar-entries")
                detail = oci.bound_fault(caught.exception)
                self.assertEqual(detail["image_ordinal"], 511)
                self.assertIn("entry_measurement", detail)
                measurement = detail["entry_measurement"]
                self.assertEqual(measurement.get("stages"), {"base": 1, "member-read": 0, "import": 100000})
                self.assertIn(crossing, [row[1] for row in measurement["images"]])
                self.assertLessEqual(len(oci.canonical(measurement)), 2048)
                self.assertLessEqual(len(oci.canonical(supervisor_fault(detail))), 4096)

    def test_job_refuses_conflicting_media_for_a_verified_digest(self):
        with self.producer_job(self.world()) as (budget, *_):
            path, expected, _, _ = self.layer()
            with self.assertRaises(oci.OCIError):
                oci._layer(path, oci.DOCKER_GZIP, expected, budget)
            self.assertEqual(budget.totals["entries"], 1)

    def test_job_index_survives_small_standalone_cache_and_expires_on_failure_and_success(self):
        world = self.world()
        with mock.patch.object(oci, "_LAYER_CACHE_MAX", 0), mock.patch.object(oci.tarfile, "open", wraps=tarfile.open) as parser:
            with self.assertRaisesRegex(RuntimeError, "stop"):
                with self.producer_job(world) as (failed, *_):
                    raise RuntimeError("stop")
            self.assertFalse(failed._layer_facts)
            with self.producer_job(world) as (fresh, *_):
                self.assertIsNot(fresh, failed)
            self.assertFalse(fresh._layer_facts)
            self.assertEqual((parser.call_count, failed.totals["entries"], fresh.totals["entries"]), (2, 1, 1))

    def test_job_reader_fault_uses_requested_image_ordinal(self):
        with self.assertRaises(oci.OCIError) as caught:
            with self.producer_job(self.world()) as (budget, image, *_):
                budget.profile["max_unpacked_bytes"] = budget.totals["unpacked"]
                # Installation evidence may catch ValueError to try a second site-packages root.
                with self.assertRaises(oci.OCIError):
                    oci.read_members(image, ["owned"])
        detail = oci.bound_fault(caught.exception)
        self.assertEqual((detail["dimension"], detail["image_ordinal"]), ("unpacked", 0))
        report = detail["unpacked_measurement"]
        self.assertEqual(report["stage"], "member-read")
        self.assertEqual(report["origin"], "import")
        self.assertEqual(report["stages"], {"base": 10240, "import": 20480, "member-read": 10240})
        self.assertEqual(report["phases"], {"layer-decoded": 20480, "layer-cached-unpacked": 20480})
        self.assertEqual(sum(sum(row[3:]) for row in report["images"]), detail["before"])
        self.assertEqual({tuple(row[:2]) for row in report["images"]}, {("base", 0), ("import", 0), ("import", 1)})

    def test_components_reuse_first_decode_across_images_and_recheck_blobs(self):
        from getzilla import security_image_licenses as licenses

        for variant in (None, "plain"):
            with self.subTest(variant=variant), self.producer_job(
                self.world(variant, name="LICENSE"), observer=self.world()
            ) as (budget, image, *_):
                before = dict(budget.totals)
                with mock.patch.object(oci, "_decoded_layer", side_effect=AssertionError("second inflation")):
                    for current in oci.authority._LIVE["images"].values():
                        files = oci.observe_final_files(current, licenses._retain)
                        self.assertEqual(files["LICENSE"]["body"], b"owned")
                        self.assertEqual(files["LICENSE"]["sha256"], hashlib.sha256(b"owned").hexdigest())
                    self.assertEqual(budget.totals["unpacked"], before["unpacked"])
                    self.assertEqual(budget.totals["expanded"], before["expanded"])
                    self.assertGreater(budget.totals["compressed"], before["compressed"])
                    self.assertEqual(budget._component_proof_bytes, 10)
                    blobs = image.layout / "blobs/sha256"
                    layer = oci.document((blobs / image.manifest_digest[7:]).read_bytes())["layers"][0]
                    held = blobs / layer["digest"][7:]
                    changed = bytearray(held.read_bytes())
                    changed[4] ^= 1
                    held.write_bytes(changed)
                    with self.assertRaisesRegex(oci.OCIError, "blob changed"):
                        oci.observe_final_files(image, licenses._retain)

    def test_complete_records_keep_all_bytes_and_fresh_identity_validation(self):
        catalog, inventory, profile = self.world()
        real_budget, real_tar = oci._Budget, tarfile.open
        budgets = []

        def ledger(selected):
            value = real_budget(selected)
            budgets.append(value)
            return value

        totals = []
        for maximum in (1024, 0):
            with (
                mock.patch.object(oci, "_Budget", side_effect=ledger),
                mock.patch.object(oci, "_LAYER_CACHE_MAX", maximum),
                mock.patch.object(oci.tarfile, "open", wraps=real_tar) as parser,
            ):
                with oci.import_layouts(catalog, inventory, profile, self.root) as images:
                    self.assertEqual(len(images), 2)
                    self.assertNotEqual(images[0].config_digest, images[1].config_digest)
                    totals.append(dict(budgets[-1].totals))
                self.assertEqual(parser.call_count, 1 if maximum else 2)
                self.assertFalse(budgets[-1]._layer_facts, "all facts expire at context exit")
                self.assertTrue(all(image._proof is None for image in images))
        self.assertEqual(totals[0]["entries"], 1)
        self.assertEqual(totals[1]["entries"], 2)
        for key in ("storage", "compressed", "unpacked", "expanded", "layers"):
            self.assertEqual(totals[0][key], totals[1][key], key)
        for mutation in ("platform", "pin", "diffid", "use", "missing-current-config"):
            with self.subTest(mutation=mutation):
                values = self.world(mutation)
                with mock.patch.object(oci, "_Budget", side_effect=ledger), self.assertRaises(oci.OCIError):
                    with oci.import_layouts(*values, self.root):
                        self.fail("invalid current record gained credit")
                self.assertFalse(budgets[-1]._layer_facts, "failed import must clear all facts")

    def test_fixed_entry_ceiling_is_not_a_caller_profile_setting(self):
        self.assertEqual(oci._MAX_TAR_ENTRIES, 100000)
        with self.assertRaises(oci.OCIError):
            oci._Budget(dict(self.profile, max_tar_entries=200000))

    def test_real_new_header_boundary_still_refuses_100001(self):
        # One exact-bound synthetic stream (~49MiB decoded, small gzip), not a project graph.
        path, expected, _key, _decoded = self.layer(count=100000)
        real = tarfile.open
        with mock.patch.object(oci.tarfile, "open", wraps=real) as parser:
            oci._layer(path, oci.GZIP, expected, self.ledger)
            self.assertEqual(self.ledger.totals["entries"], 100000)
            oci._layer(path, oci.GZIP, expected, self.ledger)
            self.assertEqual(parser.call_count, 1)
            self.assertEqual(self.ledger.totals["entries"], 100000)
            distinct = self.layer("genuinely-new")
            with self.assertRaises(oci.OCIError) as caught:
                oci._layer(distinct[0], oci.GZIP, distinct[1], self.ledger)
        self.assertEqual(caught.exception.detail["dimension"], "entries")
        self.assertEqual(caught.exception.detail["attempted"], 100001)

    def test_hit_still_obeys_remaining_byte_budget_and_deadline(self):
        path, expected, _key, decoded = self.layer()
        self.profile["max_unpacked_bytes"] = decoded
        oci._layer(path, oci.GZIP, expected, self.ledger)
        with self.assertRaises(oci.OCIError) as caught:
            oci._layer(path, oci.GZIP, expected, self.ledger)
        self.assertEqual(caught.exception.detail["dimension"], "unpacked")
        self.assertEqual(self.ledger.totals["entries"], 1)
        self.ledger.deadline = 0
        with self.assertRaisesRegex(oci.OCIError, "deadline"):
            oci._layer(path, oci.GZIP, expected, self.ledger)
