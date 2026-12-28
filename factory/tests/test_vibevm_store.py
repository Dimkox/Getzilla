import errno
import fcntl
import hashlib
import io
import json
import multiprocessing
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import unittest
from unittest import mock
import warnings
import zipfile

from getzilla_factory.vibevm_store import (
    UPSTREAM_ADAPTER_COMMIT,
    UPSTREAM_ADAPTER_TREE,
    StaticPackageRegistry,
    VibeVMStore,
    VibeVMStoreError,
    reconcile_boot_block,
)
from getzilla_factory import vibevm_store
_PROCFS_AVAILABLE = vibevm_store.procfs_descriptor_reopen()


def archive(entries):
    stream = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(stream, "w") as output:
        warnings.simplefilter("ignore", UserWarning)
        for name, value in entries:
            output.writestr(value if isinstance(value, zipfile.ZipInfo) else name,
                            b"x" if isinstance(value, zipfile.ZipInfo) else value)
    return stream.getvalue()


def package(name, version, payload, **changes):
    value = {"name": name, "version": version, "sha256": hashlib.sha256(payload).hexdigest(),
             "origin": "registry.example", "dependencies": {}, "qualified": True, "revoked": False}
    value.update(changes)
    return value


def publish_process(root, item, lock, queue):
    store = VibeVMStore(root, tenant_id="tenant-a", repository_id="owner/project",
                        registry=StaticPackageRegistry([item]))
    try:
        queue.put(store.materialize(lock, "owner\n", "managed"))
    except Exception as error:
        queue.put(_publish_failure(error))


def _publish_failure(error):
    return (type(error).__name__, error.code if isinstance(error, VibeVMStoreError) else None)


def _convergence_outcome(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
        return {"kind": "generation", "digest": value}
    if isinstance(value, tuple) and len(value) == 2:
        name, code = value
        safe_name = name if isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) else "redacted"
        # Codes may contain input data; only this fixture's coordinates are public.
        safe_code = code if code is None or (isinstance(code, str) and re.fullmatch(
            r"[a-z_]{1,64}(?::rules@1|:rule[.]md)?", code)) else "redacted"
        return {"kind": "error", "type": safe_name, "code": safe_code}
    return {"kind": "invalid"}


class CallbackRegistry(StaticPackageRegistry):
    callback = None

    def get_package(self, name, version):
        result = super().get_package(name, version)
        if self.callback is not None:
            callback, self.callback = self.callback, None
            callback()
        return result


class VibeVMStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.registry = CallbackRegistry()
        self.store = VibeVMStore(self.base, tenant_id="tenant-a", repository_id="owner/project",
                                 registry=self.registry)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def trust(self, item):
        self.registry.register(item)
        return item

    def lock(self, item):
        return self.store.resolve([self.trust(item)])

    def assert_code(self, code, operation):
        with self.assertRaises(VibeVMStoreError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_provenance_is_exact_and_data_only(self):
        self.assertEqual(UPSTREAM_ADAPTER_COMMIT, "b0c6d28eaed20586a8406ada7eea2424589e2b38")
        self.assertEqual(UPSTREAM_ADAPTER_TREE, "e2c1e6f7394965c0fde8a22da93bde1d910f5b1a")
        self.assertEqual(self.store.capability, "factory_package_store_v1")
        self.assertFalse(hasattr(self.store, "execute_adapter"))

    def test_missing_procfs_refuses_before_registry_callback_or_data_writes(self):
        payload = archive([("readme.md", "public fixture")])
        item = self.trust(package("public", "1", payload))
        lock = self.store.resolve([item])
        before = sorted(path.relative_to(self.base).as_posix() for path in self.base.rglob("*"))
        self.registry.callback = lambda: self.fail("registry callback reached before capability refusal")
        operations = (
            lambda: self.store.admit(item, payload),
            lambda: self.store.materialize(lock, "owner\n", "managed"), self.store.reconcile,
        )
        with mock.patch.object(vibevm_store, "procfs_descriptor_reopen", return_value=False, create=True):
            for operation in operations:
                with self.subTest(operation=operation), self.assertRaisesRegex(VibeVMStoreError, "^procfs_unavailable$"):
                    operation()
                self.assertEqual(sorted(path.relative_to(self.base).as_posix() for path in self.base.rglob("*")), before)

    def test_procfs_probe_closes_owned_descriptors_and_refuses_wrong_identity(self):
        probe = getattr(vibevm_store, "procfs_descriptor_reopen", None)
        self.assertTrue(callable(probe), "a measured descriptor-reopen predicate is required")
        opened, actual_open = [], os.open
        def track(*args, **kwargs):
            descriptor = actual_open(*args, **kwargs)
            opened.append(descriptor)
            return descriptor
        with mock.patch.object(vibevm_store.os, "open", side_effect=track):
            supported = probe()
        self.assertIs(type(supported), bool)
        for descriptor in set(opened):
            with self.assertRaises(OSError):
                os.fstat(descriptor)
        with mock.patch.object(vibevm_store.os, "open", side_effect=FileNotFoundError):
            self.assertFalse(probe())
        opened.clear()
        def wrong_reopen(path, *args, **kwargs):
            descriptor = actual_open(self.base if str(path).startswith("/proc/self/fd/") else path, *args, **kwargs)
            opened.append(descriptor)
            return descriptor
        with mock.patch.object(vibevm_store.os, "open", side_effect=wrong_reopen):
            self.assertFalse(probe())
        for descriptor in set(opened):
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_resolve_rechecks_authoritative_graph(self):
        a = self.trust(package("a", "1", archive([("a", "A")]), dependencies={"b": "1"}))
        b = self.trust(package("b", "1", archive([("b", "B")])))
        lock = self.store.resolve([a, b])
        self.assertEqual([value["name"] for value in lock["packages"]], ["b", "a"])
        self.assertEqual(lock, self.store.resolve([b, a]))
        self.assert_code("registry_mismatch:a@1", lambda: self.store.resolve([{**a, "sha256": "0" * 64}, b]))
        changed = {**a, "dependencies": {"b": "2"}}
        self.registry.register(changed)
        self.assert_code("version_conflict:a->b:2!=1", lambda: self.store.resolve([changed, b]))
        self.registry.register(a)
        cycled = {**b, "dependencies": {"a": "1"}}
        self.registry.register(cycled)
        self.assert_code("dependency_cycle:a->b->a", lambda: self.store.resolve([a, cycled]))

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_replay_rechecks_digest_origin_and_lifecycle_authority(self):
        payload = archive([("rules/a.md", "canonical")])
        item = package("rules", "1", payload)
        lock = self.lock(item)
        path = self.store.admit(item, payload)
        self.assertEqual(self.store.replay(lock), {"rules@1": payload})
        for forged in ({**item, "sha256": "0" * 64}, {**item, "qualified": False}, {**item, "revoked": True}):
            self.assert_code("registry_mismatch:rules@1", lambda forged=forged: self.store.admit(forged, payload))
        self.registry.register({**item, "revoked": True})
        self.assert_code("package_revoked:rules@1", lambda: self.store.replay(lock))
        self.registry.register({**item, "revoked": False, "qualified": False})
        self.assert_code("package_unqualified:rules@1", lambda: self.store.replay(lock))
        self.registry.register(item)
        forged = json.loads(json.dumps(lock))
        forged["packages"][0]["sha256"] = "0" * 64
        graph = {"packages": forged["packages"], "overrides": forged["overrides"]}
        forged["graph_digest"] = hashlib.sha256(
            json.dumps(graph, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()
        self.assert_code("registry_mismatch:rules@1", lambda: self.store.replay(forged))
        forged = json.loads(json.dumps(lock))
        forged["packages"][0]["qualified"] = True
        graph = {"packages": forged["packages"], "overrides": forged["overrides"]}
        forged["graph_digest"] = hashlib.sha256(
            json.dumps(graph, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()
        self.assert_code("invalid_lock_package", lambda: self.store.replay(forged))
        path.chmod(0o600)
        path.write_bytes(b"poison")
        self.assert_code("digest_mismatch:rules@1", lambda: self.store.replay(lock))

    def test_boot_marker_injection_and_corruption_fail(self):
        owner = "# Owner\nKeep bytes.\n"
        once = reconcile_boot_block(owner, "managed")
        self.assertEqual(reconcile_boot_block(once, "managed"), once)
        for owner_text, managed, code in (
            (once.replace("<!-- /adaptive-vibevm -->", ""), "x", "boot_block_corrupt"),
            (once + once[len(owner):], "x", "boot_block_conflict"),
            (owner, "<!-- adaptive-vibevm -->", "boot_block_injection"),
            (owner, "<!-- /adaptive-vibevm -->", "boot_block_injection"),
        ):
            self.assert_code(code, lambda o=owner_text, m=managed: reconcile_boot_block(o, m))

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_hostile_zip_matrix_preserves_old_active(self):
        good = archive([("rule.md", "ok")])
        good_item = package("good", "1", good)
        good_lock = self.lock(good_item)
        self.store.admit(good_item, good)
        old = self.store.materialize(good_lock, "owner\n", "managed")
        link, fifo = zipfile.ZipInfo("link"), zipfile.ZipInfo("fifo")
        link.external_attr, fifo.external_attr = stat.S_IFLNK << 16, stat.S_IFIFO << 16
        cases = {
            "invalid_archive:bad@1": b"not zip",
            "path_escape": archive([("../escape", "x")]),
            "noncanonical_member": archive([("a\\b", "x")]),
            "member_alias:A": archive([("a", "x"), ("A", "y")]),
            "member_alias:é": archive([("é", "x"), ("é", "y")]),
            "duplicate_member:dup": archive([("dup", "one"), ("dup", "two")]),
            "non_regular_member:link": archive([("link", link)]),
            "non_regular_member:fifo": archive([("fifo", fifo)]),
            "lifecycle_hook_forbidden": archive([("Scripts/BUILD.SH", "x")]),
            "path_depth_exceeded": archive([("a/b/c/d", "x")]),
            "expanded_size_exceeded": archive([("large", "123456789")]),
            "file_count_exceeded": archive([("a", "1"), ("b", "2")]),
            "path_collision:a": archive([("a", "x"), ("a/b", "y")]),
            "invalid_xml:bad.xml": archive([("bad.xml", "<x>")]),
            "xml_dtd_forbidden:dtd.xml": archive([("dtd.xml", "<?xml version='1.0' encoding='UTF-16'?><!DOCTYPE x><x/>".encode("utf-16"))]),
            "xml_entity_forbidden:entity.xml": archive([("entity.xml", "<!DOCTYPE x [<!ENTITY e 'v'>]><x>&e;</x>")]),
        }
        for expected, payload in cases.items():
            with self.subTest(expected=expected):
                item = package("bad", "1", payload)
                self.registry.register(item)
                lock = self.store.resolve([item])
                self.store.admit(item, payload)
                self.store.max_files = 1 if expected == "file_count_exceeded" else 128
                self.store.max_bytes = 8 if expected == "expanded_size_exceeded" else 262_144
                self.store.max_depth = 3 if expected == "path_depth_exceeded" else 12
                self.assert_code(expected, lambda: self.store.materialize(lock, "owner\n", "bad"))
                self.assertEqual(self.store.active_generation(), old)

        for raw_path in ("a//b", "a/./b", "./a"):
            with self.subTest(raw_path=raw_path):
                payload = archive([(raw_path, "x")])
                item = package("raw-alias", hashlib.sha256(raw_path.encode()).hexdigest()[:8], payload)
                self.registry.register(item)
                lock = self.store.resolve([item])
                self.store.admit(item, payload)
                self.assert_code("noncanonical_member", lambda: self.store.materialize(lock, "owner\n", "bad"))
                self.assertEqual(self.store.active_generation(), old)

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_crc_and_encrypted_members_fail_closed(self):
        good = archive([("good", "ok")])
        good_item = package("good", "1", good)
        good_lock = self.lock(good_item)
        self.store.admit(good_item, good)
        old = self.store.materialize(good_lock, "owner\n", "old")
        damaged = bytearray(archive([("a", "payload")]))
        damaged[damaged.find(b"payload")] ^= 1
        item = package("crc", "1", bytes(damaged))
        lock = self.lock(item)
        self.store.admit(item, bytes(damaged))
        self.assert_code("archive_crc_mismatch:a", lambda: self.store.materialize(lock, "owner\n", "x"))
        self.assertEqual(self.store.active_generation(), old)
        encrypted = bytearray(archive([("a", "x")]))
        encrypted[6] |= 1
        encrypted[encrypted.find(b"PK\x01\x02") + 8] |= 1
        item = package("encrypted", "1", bytes(encrypted))
        lock = self.lock(item)
        self.store.admit(item, bytes(encrypted))
        self.assert_code("encrypted_member:a", lambda: self.store.materialize(lock, "owner\n", "x"))
        self.assertEqual(self.store.active_generation(), old)

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_manifest_tamper_and_generation_symlink_are_rejected(self):
        payload = archive([("rule.md", "ok")])
        item = package("rules", "1", payload)
        lock = self.lock(item)
        self.store.admit(item, payload)
        generation = self.store.materialize(lock, "owner\n", "managed")
        target = self.store.generations / generation
        original_boot = (target / "boot.md").read_bytes()
        (target / "boot.md").write_text("tampered")
        self.assert_code("active_generation_corrupt", lambda: self.store.materialize(lock, "owner\n", "managed"))
        self.assertEqual(self.store.active_path.read_text().strip(), generation)
        (target / "boot.md").write_bytes(original_boot)
        link = self.store.generations / ("f" * 64)
        link.symlink_to(target, target_is_directory=True)
        self.store.active_path.write_text("f" * 64 + "\n")
        self.assert_code("active_generation_corrupt", self.store.active_generation)

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_external_hardlinks_in_object_generation_manifest_and_active_fail_closed(self):
        payload = archive([("rule.md", "ok")])
        item = package("rules", "1", payload)
        lock = self.lock(item)
        object_path = self.store.admit(item, payload)
        generation = self.store.materialize(lock, "owner\n", "managed")
        external = self.base / "external-link"
        os.link(object_path, external)
        self.assert_code("object_authority_mismatch:rules@1", lambda: self.store.replay(lock))
        external.unlink()
        generation_file = self.store.generations / generation / "boot.md"
        os.link(generation_file, external)
        self.assert_code("active_generation_corrupt", self.store.active_generation)
        self.assert_code("active_generation_corrupt", lambda: self.store.materialize(lock, "owner\n", "managed"))
        self.assertEqual(self.store.active_path.read_text().strip(), generation)
        external.unlink()
        manifest = self.store.generations / generation / "manifest.json"
        os.link(manifest, external)
        self.assert_code("active_generation_corrupt", self.store.active_generation)
        external.unlink()
        os.link(self.store.active_path, external)
        self.assert_code("active_generation_corrupt", self.store.active_generation)
        with self.store._locked_root() as writer:
            fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_registry_callback_cannot_redirect_object_writes_or_reads(self):
        payload = archive([("rule.md", "ok")])
        item = package("rules", "1", payload)
        lock = self.lock(item)
        self.store.admit(item, payload)
        outside = self.base / "outside"
        outside.mkdir(mode=0o700)
        moved = self.base / "objects-moved"

        def swap_objects():
            self.store.objects.rename(moved)
            self.store.objects.symlink_to(outside, target_is_directory=True)

        self.registry.callback = swap_objects
        self.assert_code("store_path_changed", lambda: self.store.replay(lock))
        self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_descriptor_lifecycle_close_constructor_rollback_and_hostile_replay_are_bounded(self):
        def descriptor_count():
            return len(list(Path("/proc/self/fd").iterdir()))

        baseline = descriptor_count()
        with VibeVMStore(self.base, tenant_id="context", repository_id="repo", registry=self.registry) as scoped:
            self.assertGreater(descriptor_count(), baseline)
            self.assertIsNone(scoped.active_generation())
        self.assertEqual(descriptor_count(), baseline)
        scoped.close()
        self.assert_code("store_closed", scoped.active_generation)
        self.assert_code("store_closed", lambda: scoped.object_path("0" * 64))

        unsafe = self.base / "partial"
        unsafe.mkdir(mode=0o700)
        outside = self.base / "partial-outside"
        outside.mkdir(mode=0o700)
        (unsafe / "tenants").symlink_to(outside, target_is_directory=True)
        before_failure = descriptor_count()
        self.assert_code(
            "store_path_unsafe",
            lambda: VibeVMStore(unsafe, tenant_id="tenant", repository_id="repo", registry=self.registry),
        )
        self.assertEqual(descriptor_count(), before_failure)

        disappearing = self.base / "disappearing"
        disappearing.mkdir(mode=0o700)
        original_lstat = Path.lstat

        def disappear_after_open(path):
            if path == disappearing / "tenants":
                raise FileNotFoundError(path)
            return original_lstat(path)

        before_disappearance = descriptor_count()
        with mock.patch("getzilla_factory.vibevm_store.Path.lstat", new=disappear_after_open):
            self.assert_code(
                "store_path_missing",
                lambda: VibeVMStore(
                    disappearing, tenant_id="tenant", repository_id="repo", registry=self.registry
                ),
            )
        self.assertEqual(descriptor_count(), before_disappearance)

        payload = archive([("rule.md", "ok")])
        item = package("leak", "1", payload)
        lock = self.lock(item)
        object_path = self.store.admit(item, payload)
        hardlink = self.base / "object-hardlink"
        os.link(object_path, hardlink)
        before_replays = descriptor_count()
        for _ in range(100):
            self.assert_code("object_authority_mismatch:leak@1", lambda: self.store.replay(lock))
        self.assertEqual(descriptor_count(), before_replays)

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_restart_and_tenant_repository_symlink_isolation(self):
        payload = archive([("rule.md", "ok")])
        item = package("rules", "1", payload)
        lock = self.lock(item)
        self.store.admit(item, payload)
        generation = self.store.materialize(lock, "owner\n", "managed")
        restarted = VibeVMStore(self.base, tenant_id="tenant-a", repository_id="owner/project", registry=self.registry)
        self.assertEqual(restarted.active_generation(), generation)
        other = VibeVMStore(self.base, tenant_id="tenant-b", repository_id="owner/project", registry=self.registry)
        self.assert_code("missing_package:rules@1", lambda: other.replay(lock))
        alias = VibeVMStore(self.base, tenant_id="tenant-a", repository_id="owner_project", registry=self.registry)
        self.assertNotEqual(alias.root, self.store.root)
        moved = self.base / "moved"
        self.store.root.rename(moved)
        self.store.root.symlink_to(moved, target_is_directory=True)
        self.assert_code("store_path_changed", lambda: self.store.replay(lock))

    def test_root_must_be_owner_pinned_and_not_writable_by_others(self):
        unsafe = self.base / "unsafe"
        unsafe.mkdir(mode=0o700)
        unsafe.chmod(0o777)
        self.assert_code(
            "store_root_unsafe",
            lambda: VibeVMStore(unsafe, tenant_id="tenant", repository_id="repo", registry=self.registry),
        )
        real = self.base / "real"
        real.mkdir(mode=0o700)
        (real / "root").mkdir(mode=0o700)
        alias = self.base / "alias"
        alias.symlink_to(real, target_is_directory=True)
        self.assert_code(
            "store_path_unsafe",
            lambda: VibeVMStore(alias / "root", tenant_id="tenant", repository_id="repo", registry=self.registry),
        )

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_exact_archive_bounds_are_admitted(self):
        bounded = VibeVMStore(self.base, tenant_id="bounded", repository_id="repo", registry=self.registry,
                              max_files=1, max_bytes=8, max_depth=3)
        payload = archive([("a/b/c", "12345678")])
        item = package("bounded", "1", payload)
        self.registry.register(item)
        lock = bounded.resolve([item])
        bounded.admit(item, payload)
        self.assertEqual(bounded.active_generation(), None)
        self.assertEqual(bounded.materialize(lock, "owner\n", "managed"), bounded.active_generation())

    def test_empty_and_non_regular_active_pointers_do_not_create_locks(self):
        self.assertIsNone(self.store.active_generation())
        self.store.active_path.symlink_to(self.base / "missing")
        self.assert_code("active_generation_corrupt", self.store.active_generation)
        self.store.active_path.unlink()
        self.store.active_path.mkdir()
        self.assert_code("active_generation_corrupt", self.store.active_generation)
        self.assertFalse((self.store.root / ".generation.lock").exists())

    def test_active_pointer_changed_to_directory_releases_descriptor_and_lock(self):
        active = self.store.active_path
        original_open = os.open
        opened = []

        def change_before_open(name, *args, **kwargs):
            if name != "active":
                return original_open(name, *args, **kwargs)
            active.unlink()
            active.mkdir()
            descriptor = original_open(name, *args, **kwargs)
            opened.append(descriptor)
            return descriptor

        for attempt in range(3):
            active.write_text("a" * 64, encoding="utf-8")
            with mock.patch.object(os, "open", side_effect=change_before_open):
                self.assert_code("active_generation_corrupt", self.store.active_generation)
            self.assertEqual(len(opened), attempt + 1)
            with self.assertRaises(OSError) as caught:
                os.fstat(opened[-1])
            self.assertEqual(caught.exception.errno, errno.EBADF)
            with self.store._locked_root() as writer:
                fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            active.rmdir()

    def test_active_pointer_rejects_wrong_owner_and_digest_before_generation_lookup(self):
        active = self.store.active_path
        active.write_text("a" * 64, encoding="utf-8")
        pointer = active.stat()
        original_fstat = os.fstat

        def foreign_owner(descriptor):
            value = original_fstat(descriptor)
            if os.path.samestat(value, pointer):
                return mock.Mock(st_mode=value.st_mode, st_nlink=value.st_nlink, st_uid=os.geteuid() + 1)
            return value

        with mock.patch.object(self.store, "_validate_generation") as lookup:
            with mock.patch.object(os, "fstat", side_effect=foreign_owner):
                self.assert_code("active_generation_corrupt", self.store.active_generation)
            for digest in ("a" * 63, "g" * 64):
                active.write_text(digest, encoding="utf-8")
                self.assert_code("active_generation_corrupt", self.store.active_generation)
            lookup.assert_not_called()

    def test_missing_publication_lock_error_is_not_an_empty_store(self):
        self.store.active_path.write_text("a" * 64, encoding="utf-8")
        with mock.patch.object(fcntl, "flock", side_effect=FileNotFoundError):
            self.assert_code("active_generation_corrupt", self.store.active_generation)

    @unittest.skipUnless(_PROCFS_AVAILABLE, "requires Linux procfs descriptor reopening")
    def test_thread_and_process_competitors_converge_and_reconcile(self):
        payload = archive([("rule.md", "ok")])
        item = package("rules", "1", payload)
        lock = self.lock(item)
        self.store.admit(item, payload)
        barrier, outcomes, original = threading.Barrier(2), [], os.replace

        def synchronized(source, destination, *args, **kwargs):
            if Path(source).name.startswith(".generation-"):
                barrier.wait()
            return original(source, destination, *args, **kwargs)

        def publish_thread():
            try:
                outcomes.append(self.store.materialize(lock, "owner\n", "managed"))
            except Exception as error:
                outcomes.append(_publish_failure(error))

        with mock.patch("getzilla_factory.vibevm_store.os.replace", side_effect=synchronized):
            threads = [threading.Thread(target=publish_thread) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        processes, process_results = [], []
        try:
            self.assertEqual(len(outcomes), 2)
            self.assertEqual(len(set(outcomes)), 1)
            self.assertIsInstance(outcomes[0], str)
            self.assertRegex(outcomes[0], r"\A[0-9a-f]{64}\Z")
            context, queue = multiprocessing.get_context("fork"), multiprocessing.get_context("fork").Queue()
            processes = [context.Process(target=publish_process, args=(self.base, item, lock, queue)) for _ in range(2)]
            for process in processes:
                process.start()
            process_results.append(queue.get(timeout=5))
            process_results.append(queue.get(timeout=5))
            process_outcomes = set(process_results)
            for process in processes:
                process.join(5)
                self.assertFalse(process.is_alive())
            self.assertEqual(process_outcomes, {outcomes[0]})
        except Exception:
            # The live suite suppresses assertion operands; stdout retains safe fixture facts.
            try:
                print("VIBEVM_CONVERGENCE_DIAGNOSTICS " + json.dumps({
                    "thread_outcomes": [_convergence_outcome(value) for value in outcomes[:2]],
                    "process_outcomes": [_convergence_outcome(value) for value in process_results[:2]],
                    "child_exit_codes": [process.exitcode for process in processes[:2]],
                }, sort_keys=True, separators=(",", ":")), flush=True)
            except Exception:
                # Diagnostic output must not replace the original test failure.
                pass
            raise
        stale = self.store.generations / ".generation-stale"
        stale.mkdir()
        self.assertEqual(self.store.reconcile(), 1)
        self.assert_pointer_read_excludes_replacement(outcomes[0])

    def assert_pointer_read_excludes_replacement(self, generation):
        # A writer replacing active between open and fstat unlinks the reader's inode.
        replacement = self.store.root / ".active-next"
        replacement.write_text(generation + "\n", encoding="utf-8")
        original_open = os.open
        blocked = False

        def compete_after_open(name, *args, **kwargs):
            nonlocal blocked
            descriptor = original_open(name, *args, **kwargs)
            if name == "active":
                try:
                    fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    blocked = True
                else:
                    os.replace(replacement, self.store.active_path)
            return descriptor

        with self.store._locked_root() as writer:
            with mock.patch.object(os, "open", side_effect=compete_after_open):
                self.assertEqual(self.store.active_generation(), generation)
            self.assertTrue(blocked)
            fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.replace(replacement, self.store.active_path)
        (self.store.root / ".generation.lock").chmod(0o400)
        self.assertEqual(self.store.active_generation(), generation)


class StoreRootPathTests(unittest.TestCase):
    def test_null_byte_in_the_root_is_refused_with_store_error(self):
        try:
            VibeVMStore(Path(tempfile.gettempdir()) / "a\0b", tenant_id="tenant", repository_id="repo",
                        registry=StaticPackageRegistry())
        except VibeVMStoreError:
            pass
        except Exception:
            # No chained context: the printed failure starts with the frame of this method.
            raise AssertionError("VibeVMStore did not raise VibeVMStoreError") from None
        else:
            raise AssertionError("VibeVMStore did not raise")


class ManifestDepthTests(unittest.TestCase):
    def test_deep_or_over_long_manifest_is_refused_with_store_error(self):
        payloads = ["[" * 20000 + "]" * 20000,
                    '{"schema_version": 1, "generation_id": "' + "f" * 64 + '", "entries": [], "x": '
                    + "9" * 5000 + "}"]
        for payload in payloads:
            with tempfile.TemporaryDirectory() as directory:
                registry = CallbackRegistry()
                store = vibevm_store.VibeVMStore(Path(directory), tenant_id="tenant-a",
                                                 repository_id="owner/project", registry=registry)
                try:
                    data = archive([("rule.md", "ok")])
                    item = package("rules", "1", data)
                    registry.register(item)
                    lock = store.resolve([item])
                    store.admit(item, data)
                    generation = store.materialize(lock, "owner\n", "managed")
                    (store.generations / generation / "manifest.json").write_text(payload, encoding="utf-8")
                    try:
                        store.active_generation()
                    except vibevm_store.VibeVMStoreError:
                        pass
                    except Exception:
                        # No chained context: the printed failure starts with the frame of this method.
                        raise AssertionError("active_generation did not raise VibeVMStoreError") from None
                    else:
                        raise AssertionError("active_generation did not raise")
                finally:
                    store.close()

if __name__ == "__main__":
    unittest.main()
