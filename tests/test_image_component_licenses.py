"""Tiny held image component data; no registry, daemon or executable images."""

from contextlib import contextmanager
import hashlib
import sys
from pathlib import Path
import unittest
from unittest import mock

from tests.test_ci_image_license_inputs import RequestedImageMembersTests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))

import json

MIT = json.loads((Path(__file__).parent / "fixtures/security-license-texts.json").read_text())["MIT"]["text"].encode()
COPY = (
    b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nCopyright: Example\nLicense: MIT\n"
    + b"".join(b" " + (line or b".") + b"\n" for line in MIT.splitlines())
)


class ImageComponentTests(unittest.TestCase):
    setUp = RequestedImageMembersTests.setUp
    blob = RequestedImageMembersTests.blob
    image = RequestedImageMembersTests.image

    def api(self):
        from getzilla import security_oci

        return security_oci

    @contextmanager
    def held_observation(self, layers):
        from getzilla import security_image_licenses as license_api

        api = self.api()
        inv, cat = self.image(layers)
        with api.import_layouts(cat, inv, self.profile, self.stage) as images:
            yield license_api.observe_components(images[0])

    def observe(self, layers):
        with self.held_observation(layers) as result:
            return result.document()

    def debian(self, copyright_body=COPY):
        return [
            (
                "var/lib/dpkg/status",
                b"Package: tiny\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n",
            ),
            ("var/lib/dpkg/info/tiny.list", b"/usr/bin/tiny\n/usr/share/doc/tiny/copyright\n"),
            ("usr/bin/tiny", b"\x7fELFtiny"),
            ("usr/share/doc/tiny/copyright", copyright_body),
        ]

    def required_terms(self):
        """Opt in to the strict policy where license terms refuse an image."""
        from getzilla import security_image_licenses as license_api

        return self.enterContext(mock.patch.object(license_api, "IMAGE_LICENSE_TERMS_REQUIRED", True))

    def test_job_preserves_streamed_components_and_proof_limits_without_redecode(self):
        from unittest.mock import patch
        from getzilla import security_image_licenses as licenses

        a = self.api()
        rows = self.debian()
        rows.append(("usr/bin/old", b"removed"))
        inv, cat = self.image([rows, [("usr/bin/.wh.old", b""), ("usr/share/doc/tiny/copyright", COPY)]])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            expected = licenses.observe_components(images[0]).document()
        budget = a._Budget(self.profile)
        with a._entry_job(budget), a.import_layouts(cat, inv, self.profile, self.stage, _budget=budget) as images:
            with patch.object(a, "_decoded_layer", side_effect=AssertionError("second inflation")):
                self.assertEqual(licenses.observe_components(images[0]).document(), expected)
                files = a.observe_final_files(images[0], licenses._retain)
                self.assertNotIn("usr/bin/old", files)
                self.assertNotIn("body", files["usr/bin/tiny"])
                self.assertTrue(files["usr/bin/tiny"]["elf"])
                budget._component_proof_bytes = 512 * 1024 * 1024
                with self.assertRaisesRegex(a.OCIError, "package proof"):
                    a.observe_final_files(images[0], licenses._retain)
        self.assertFalse(budget._layer_facts)

    def test_actual_dpkg_component_hash_and_complete_terms(self):
        value = self.observe([self.debian()])
        self.assertEqual(value["unresolved"], [])
        self.assertTrue(value["complete"])
        c = value["components"][0]
        self.assertEqual(c["id"], "deb:tiny:amd64@1")
        self.assertEqual(c["expression"], "MIT")
        self.assertEqual(c["files"][0]["sha256"], hashlib.sha256(b"\x7fELFtiny").hexdigest())
        self.assertTrue(c["license_paths"])

    def test_declared_mit_without_fulltext_is_unknown(self):
        self.required_terms()
        rows = self.debian()
        rows[-1] = (rows[-1][0], COPY.split(b"Permission")[0])
        value = self.observe([rows])
        self.assertFalse(value["complete"])
        self.assertIn("license-term-unproved", {x["code"] for x in value["unresolved"]})

    def test_libpq5_dep5_heading_keeps_postgresql_declaration_unproved(self):
        self.required_terms()
        # First ten lines of Debian libpq5 15.20-0+deb12u1 copyright.
        raw = (
            b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
            b"Upstream-Name: PostgreSQL\n"
            b"Source: https://www.postgresql.org/ftp/source/\n\n"
            b"### PostgreSQL copyrights ###\n\n"
            b"Files: *\n"
            b"Copyright: Portions Copyright (c) 1996-2019, PostgreSQL Global Development Group\n"
            b"           Portions Copyright (c) 1994, The Regents of the University of California\n"
            b"License: PostgreSQL\n"
        )
        value = self.observe([self.debian(raw)])
        component = value["components"][0]
        self.assertEqual(component["raw_license_declarations"][0]["License"], "PostgreSQL")
        self.assertIsNone(component["expression"])
        self.assertEqual([gap["code"] for gap in value["unresolved"]], ["license-term-unproved"])

    def test_commented_dep5_projects_terms_from_original_proof(self):
        from getzilla import security_image_licenses as license_api

        raw = (
            b"Upstream-Name: Example\n# License: Other\nFormat: 1.0\n \t\n"
            b"Files: *\nCopyright: Example # inline\n # continued\n"
            b"License: MIT\n# See /usr/share/common-licenses/MISSING\n" + COPY.split(b"License: MIT\n", 1)[1]
        ).replace(b"\n", b"\r\n")
        with self.held_observation([self.debian(raw)]) as result:
            document, proofs, projected, material = license_api._family_projection(result)
        path = "usr/share/doc/tiny/copyright"
        self.assertEqual(proofs[path], raw)
        declaration = document["components"][0]["raw_license_declarations"][0]
        self.assertEqual(declaration["Copyright"], "Example # inline\n# continued")
        self.assertEqual(projected["components"][0]["expression"], "MIT")
        self.assertEqual(list(material.values()), [MIT.rstrip(b"\n")])
        self.assertTrue(projected["term_sources"])
        for source in projected["term_sources"]:
            self.assertEqual(source["field_index"], 1)
            self.assertEqual(source["source"]["sha256"], hashlib.sha256(raw).hexdigest())

    def test_leading_blank_lines_do_not_hide_dep5(self):
        for prefix in (b"\n", b" \t\r\n"):
            raw = prefix + COPY
            with self.subTest(prefix=prefix, valid=True):
                with self.held_observation([self.debian(raw)]) as result:
                    component = result.document()["components"][0]
                    self.assertEqual(component["expression"], "MIT")
                    proof = component["license_paths"][0]
                    self.assertEqual(result.proof_files()[proof["path"]], raw)
                    self.assertEqual(proof["sha256"], hashlib.sha256(raw).hexdigest())
            with self.subTest(prefix=prefix, valid=False):
                with self.assertRaisesRegex(self.api().OCIError, "Malformed component metadata"):
                    self.observe([self.debian(raw + b"broken field\n")])

    def test_unstructured_copyright_keeps_exact_bytes_without_license_credit(self):
        self.required_terms()
        for prefix in (
            b"Comment: prose about Format: copyright-format\n\n",
            b"# Format: copyright-format\n\n",
            b"Comment: Example\n Format: copyright-format\n\n",
            b"Title: Example\r\n \t\r\n",
            b"\n \t\r\nTitle: Example\n\n",
            b"Legacy copyright-format \xff\n\n",
        ):
            with self.subTest(prefix=prefix):
                raw = prefix + COPY
                with self.held_observation([self.debian(raw)]) as result:
                    value = result.document()
                    component = value["components"][0]
                    self.assertFalse(value["complete"])
                    self.assertEqual([gap["code"] for gap in value["unresolved"]], ["dpkg-legacy-license-scope"])
                    self.assertIsNone(component["expression"])
                    self.assertEqual(component["raw_license_declarations"], [])
                    (proof,) = component["license_paths"]
                    self.assertIn(proof, component["evidence"])
                    self.assertEqual(proof["path"], "usr/share/doc/tiny/copyright")
                    self.assertEqual(proof["bytes"], len(raw))
                    self.assertEqual(proof["sha256"], hashlib.sha256(raw).hexdigest())
                    self.assertEqual(result.proof_files()[proof["path"]], raw)

    def test_malformed_dep5_field_still_refused(self):
        with self.assertRaisesRegex(self.api().OCIError, "Malformed component metadata"):
            self.observe([self.debian(b"Format: 1.0\n# comment\n\nFiles: *\nbroken field\n")])

    def test_dpkg_status_still_rejects_comments_and_malformed_fields(self):
        for line in (b"# comment", b"broken field"):
            with self.subTest(line=line):
                rows = self.debian()
                rows[0] = (rows[0][0], line + b"\n" + rows[0][1])
                with self.assertRaisesRegex(self.api().OCIError, "Malformed component metadata"):
                    self.observe([rows])

    def test_removed_software_is_not_historical_component(self):
        value = self.observe([self.debian(), [("usr/bin/.wh.tiny", b"")]])
        self.assertNotIn("usr/bin/tiny", [v["path"] for v in value["components"][0]["files"]])

    def test_unknown_installed_elf_and_apk_explicit(self):
        self.required_terms()
        value = self.observe([[("usr/bin/alien", b"\x7fELFalien"), ("lib/apk/db/installed", b"P:alpine\nV:1\n")]])
        self.assertFalse(value["complete"])
        self.assertEqual(
            {"unsupported-apk-components", "unattributed-software"}, {x["code"] for x in value["unresolved"]}
        )

    def test_apk_full_custody_qualifies_package_without_license_gate(self):
        import base64
        body = b"\x7fELFtiny"
        checksum = base64.b64encode(hashlib.sha256(body).digest()[:20])
        raw = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nf:S\nF:usr/bin\nR:tiny\nZ:Q1" + checksum + b"\n\n"
        rows = [("lib/apk/db/installed", raw), ("usr/bin/tiny", body)]
        value = self.observe([rows])
        self.assertTrue(value["complete"])
        self.assertEqual(value["unresolved"], [])
        component = value["components"][0]
        self.assertEqual(component["id"], "apk:tiny:x86_64@1-r0")
        self.assertIsNone(component["expression"])
        self.assertEqual(component["raw_license_declarations"], ["MIT"])
        self.assertEqual([x["path"] for x in component["files"]], ["usr/bin/tiny"])
        self.assertEqual([x["sha256"] for x in component["evidence"]], [hashlib.sha256(raw).hexdigest()])

    def test_apk_declarations_report_custody_and_license_skip(self):
        import base64
        body = b"\x7fELFtiny"
        checksum = base64.b64encode(hashlib.sha256(body).digest()[:20])
        raw = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nf:S\nF:usr/bin\nR:tiny\nZ:Q1" + checksum + b"\n\n"
        changed = b"\x7fELFchanged"
        value = self.observe([[('lib/apk/db/installed', raw), ('usr/bin/tiny', changed)]])
        # The changed file is unowned executable data as well; that attribution
        # is a note, only the custody gap refuses.
        self.assertEqual([v['code'] for v in value['unresolved']], ['apk-file-custody-unproved'])
        self.assertEqual([v['code'] for v in value['license_term_notes']], ['unattributed-software'])
        self.assertEqual(value['components'], [])
        gap = value['unresolved'][0]
        self.assertEqual(gap['declarations']['database_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(gap['declarations']['license_terms'], 'skipped by owner order 2026-12-29; APK packages are open source and declared labels do not gate coverage')
        observed = gap['declarations']['file_inventory'][0]
        self.assertEqual({k: v for k, v in observed.items() if k not in {"files", "unmatched_paths"}}, {
            "id": "apk:tiny:x86_64@1-r0", "declared_license": "MIT", "declared_path_count": 1,
            "virtual": False, "matched_regular_count": 0, "matched_symlink_count": 0,
            "mismatch_count": 1, "missing_count": 0, "unchecked_count": 0,
            "modified_config_count": 0,
        })
        self.assertEqual(gap['unmatched_paths'], [{'path': 'usr/bin/tiny', 'reason': 'checksum-mismatch'}])

    def test_apk_virtual_package_is_declared_without_component_or_gap(self):
        import base64
        body = b"\x7fELFtiny"
        checksum = base64.b64encode(hashlib.sha256(body).digest()[:20])
        raw = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nf:S\nF:usr/bin\nR:tiny\nZ:Q1" + checksum + b"\n\n" \
              b"P:.run\nV:1-r0\nA:noarch\nL:\nI:0\n\n"
        rows = [("lib/apk/db/installed", raw), ("usr/bin/tiny", body)]
        value = self.observe([rows])
        self.assertTrue(value["complete"])
        self.assertEqual(value["unresolved"], [])
        self.assertEqual([x["id"] for x in value["components"]], ["apk:tiny:x86_64@1-r0"])

    def test_apk_modified_protected_config_is_expected_not_custody_failure(self):
        import base64
        body = b"original\n"
        checksum = base64.b64encode(hashlib.sha256(body).digest()[:20])
        raw = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nf:S\nF:etc\nR:tiny\nZ:Q1" + checksum + b"\n\n"
        rows = [("lib/apk/db/installed", raw), ("etc/tiny", b"edited by operator\n")]
        value = self.observe([rows])
        self.assertTrue(value["complete"])
        self.assertEqual(value["unresolved"], [])
        self.assertEqual([x["id"] for x in value["components"]], ["apk:tiny:x86_64@1-r0"])

    def test_apk_config_without_checksum_stays_unproved(self):
        raw = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nF:etc\nR:tiny\n\n"
        rows = [("lib/apk/db/installed", raw), ("etc/tiny", b"configured\n")]
        value = self.observe([rows])
        self.assertEqual([x["code"] for x in value["unresolved"]], ["apk-file-custody-unproved"])
        gap = value["unresolved"][0]
        self.assertEqual(gap["group"], "apk:tiny:x86_64@1-r0")
        self.assertEqual(gap["unmatched_paths"], [{"path": "etc/tiny", "reason": "unproved-checksum-or-kind"}])
        self.assertEqual(value["components"], [])

    def test_malformed_apk_database_remains_unqualified(self):
        raw = b"P:tiny\nV:1-r0\n"
        value = self.observe([[("lib/apk/db/installed", raw)]])
        self.assertFalse(value["complete"])
        self.assertEqual(value["components"], [])
        self.assertEqual(value["unresolved"][0]["declarations"], {
            "status": "invalid", "database_sha256": hashlib.sha256(raw).hexdigest(),
        })

    def test_term_attribution_is_a_note_and_package_custody_qualifies(self):
        from getzilla import security_image_licenses as license_api

        rows = self.debian()
        rows[-1] = (rows[-1][0], COPY.split(b"Permission")[0])
        with self.held_observation([rows]) as result:
            value = result.document()
            self.assertTrue(value["complete"])
            self.assertEqual(value["unresolved"], [])
            self.assertEqual([note["code"] for note in value["license_term_notes"]],
                             ["license-text-unrecognized", "license-term-unproved"])
            self.assertEqual(value["license_terms"], "not required; owner decision 2026-12-29 (issue #1304)")
            self.assertIsNone(value["components"][0]["expression"])
            # The family projection keeps the custody-qualified component without terms.
            _document, _proofs, projected, material = license_api._family_projection(result)
            self.assertEqual([(c["id"], c["expression"], c["license_paths"]) for c in projected["components"]],
                             [("deb:tiny:amd64@1", None, [])])
            self.assertEqual(material, {})

    def test_required_terms_policy_still_refuses_without_retained_terms(self):
        from getzilla import security_image_licenses as license_api
        from getzilla.security_artifacts import ArtifactError

        self.required_terms()
        rows = self.debian()
        rows[-1] = (rows[-1][0], COPY.split(b"Permission")[0])
        with self.held_observation([rows]) as result:
            self.assertFalse(result.document()["complete"])
            self.assertEqual(result.document()["license_term_notes"], [])
            with self.assertRaises(ArtifactError) as caught:
                license_api._family_projection(result)
            self.assertEqual(caught.exception.code, result.document()["unresolved"][0]["code"])

    def test_unattributed_software_is_a_note_and_invalid_apk_still_refuses(self):
        value = self.observe([[("usr/bin/alien", b"\x7fELFalien"), ("lib/apk/db/installed", b"P:alpine\nV:1\n")]])
        self.assertFalse(value["complete"])
        self.assertEqual([x["code"] for x in value["unresolved"]], ["unsupported-apk-components"])
        self.assertEqual([x["code"] for x in value["license_term_notes"]], ["unattributed-software"])

    def test_python_metadata_record_actual_license(self):
        body = b"print(1)\n"
        import base64

        h = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=")
        prefix = "usr/local/lib/python3.13/site-packages/"
        rows = [
            (prefix + "thing.py", body),
            (
                prefix + "thing-1.dist-info/METADATA",
                b"Name: thing\nVersion: 1\nLicense-Expression: MIT\nLicense-File: LICENSE\n",
            ),
            (prefix + "thing-1.dist-info/RECORD", b"thing.py,sha256=" + h + b",9\n"),
            (prefix + "thing-1.dist-info/licenses/LICENSE", MIT),
        ]
        value = self.observe([rows])
        self.assertTrue(value["complete"])
        self.assertEqual(value["components"][0]["id"], "pypi:thing@1")

    def test_record_hash_mismatch_does_not_attest_installation(self):
        prefix = "opt/site-packages/"
        value = self.observe(
            [
                [
                    (prefix + "thing.py", b"wrong"),
                    (
                        prefix + "thing-1.dist-info/METADATA",
                        b"Name: thing\nVersion: 1\nLicense-Expression: MIT\nLicense-File: LICENSE\n",
                    ),
                    (prefix + "thing-1.dist-info/RECORD", b"thing.py,sha256=AAAA,5\n"),
                    (prefix + "thing-1.dist-info/licenses/LICENSE", MIT),
                ]
            ]
        )
        self.assertIn("python-record-mismatch", {x["code"] for x in value["unresolved"]})

    def test_observation_expires_and_caller_json_cannot_supply_files(self):
        from getzilla import security_image_licenses as license_api

        a = self.api()
        inv, cat = self.image([self.debian()])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            result = license_api.observe_components(images[0])
            self.assertTrue(result.document()["complete"])
        with self.assertRaises(ValueError):
            result.document()
        with self.assertRaises(ValueError):
            license_api.observe_components({"complete": True})

    def test_unrecognized_additional_terms_cannot_hide_behind_mit(self):
        self.required_terms()
        prefix = "opt/site-packages/"
        rows = [
            (
                prefix + "thing-1.dist-info/METADATA",
                b"Name: thing\nVersion: 1\nLicense-Expression: MIT\nLicense-File: LICENSE\nLicense-File: EXTRA\n",
            ),
            (prefix + "thing-1.dist-info/RECORD", b""),
            (prefix + "thing-1.dist-info/licenses/LICENSE", MIT),
            (prefix + "thing-1.dist-info/licenses/EXTRA", b"Extra restrictions apply."),
        ]
        value = self.observe([rows])
        self.assertFalse(value["complete"])

    def test_nonexecutable_unowned_source_is_a_finite_software_gap(self):
        self.required_terms()
        value = self.observe([[("app/main.py", b"print(1)\n")]])
        self.assertIn("unattributed-software", {x["code"] for x in value["unresolved"]})

    def test_custody_owned_go_binary_is_accounted_by_its_package(self):
        rows = self.debian()
        rows[2] = (rows[2][0], b"\x7fELF\xff Go buildinf:some actual data")
        value = self.observe([rows])
        # The binary belongs to the qualified dpkg component, so the separate
        # unowned Go bundle gap does not apply to it.
        self.assertNotIn("unsupported-go-components", {x["code"] for x in value["unresolved"]})

    def test_unowned_go_binary_is_a_note_and_empty_catalog_still_refuses(self):
        value = self.observe([[("usr/bin/goapp", b"\x7fELF\xff Go buildinf:some actual data")]])
        self.assertEqual([x["code"] for x in value["unresolved"]], ["software-catalog-empty"])
        self.assertEqual([x["code"] for x in value["license_term_notes"]],
                         ["unsupported-go-components", "unattributed-software"])

    def test_live_observation_cannot_survive_blob_tamper(self):
        from getzilla import security_image_licenses as license_api

        a = self.api()
        inv, cat = self.image([self.debian()])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            result = license_api.observe_components(images[0])
            image = images[0]
            target = image.layout / "blobs/sha256" / image.config_digest[7:]
            body = target.read_bytes()
            target.write_bytes(b"x" * len(body))
            with self.assertRaises(ValueError):
                result.document()

    def test_component_dictionary_mutation_does_not_change_observation(self):
        from getzilla import security_image_licenses as license_api

        a = self.api()
        inv, cat = self.image([self.debian()])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            result = license_api.observe_components(images[0])
            first = result.document()
            first["components"].clear()
            self.assertEqual(len(result.document()["components"]), 1)

    def linked_image(self, layers):
        import gzip
        import io
        import json
        import tarfile
        from tests.test_offline_oci_import import LAYER, CONFIG, MANIFEST

        descriptors, diffs = [], []
        for rows in layers:
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                for name, body, mode in rows:
                    item = tarfile.TarInfo(name)
                    item.mode = 0o644
                    if mode == "symlink":
                        item.type, item.linkname = tarfile.SYMTYPE, body
                    elif mode == "hardlink":
                        item.type, item.linkname = tarfile.LNKTYPE, body
                    else:
                        item.size = len(body)
                        item.mode = mode
                    archive.addfile(item, None if isinstance(mode, str) else io.BytesIO(body))
            raw = buffer.getvalue()
            descriptors.append(self.blob(gzip.compress(raw, mtime=0), LAYER))
            diffs.append("sha256:" + hashlib.sha256(raw).hexdigest())
        config = self.blob(dict(os="linux", architecture="amd64", rootfs=dict(type="layers", diff_ids=diffs)), CONFIG)
        manifest = self.blob(dict(schemaVersion=2, mediaType=MANIFEST, config=config, layers=descriptors), MANIFEST)
        (self.layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        (self.layout / "index.json").write_text(json.dumps(dict(schemaVersion=2, manifests=[manifest])))
        ref = "example.invalid/owned@" + manifest["digest"]
        self.profile["images"] = [ref]
        return dict(
            digest="d" * 64, complete=True, gaps=[], images=[dict(reference=ref, platform="linux/amd64")]
        ), dict(
            schema_version=1,
            inventory_sha256="d" * 64,
            records=[dict(reference=ref, platform="linux/amd64", layout=str(self.layout))],
        )

    def test_common_term_symlink_is_data_and_shared_by_two_components(self):
        from getzilla import security_image_licenses as license_api

        rows = self.debian()
        rows[-1] = (
            rows[-1][0],
            b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nCopyright: Example\nLicense: MIT\n See /usr/share/common-licenses/MIT\n",
        )
        rows[0] = (
            rows[0][0],
            rows[0][1] + b"Package: tiny2\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n",
        )
        rows.extend([("var/lib/dpkg/info/tiny2.list", b"/usr/bin/tiny2\n"), ("usr/bin/tiny2", b"\x7fELFtwo")])
        layers = [
            [(p, b, 0o644) for p, b in rows]
            + [
                ("usr/share/doc/tiny2/copyright", "../tiny/copyright", "symlink"),
                ("usr/share/common-licenses/MIT", "MIT-full", "symlink"),
                ("usr/share/common-licenses/MIT-full", MIT, 0o644),
            ]
        ]
        a = self.api()
        inv, cat = self.linked_image(layers)
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            document = license_api.observe_components(images[0]).document()
            self.assertTrue(document["complete"])
            self.assertEqual(len(document["components"]), 2)
            for c in document["components"]:
                self.assertIn("usr/share/common-licenses/MIT-full", [p["path"] for p in c["license_paths"]])

    def test_alias_cycle_does_not_follow_host_paths(self):
        from getzilla import security_image_licenses as license_api

        layers = [
            [
                (
                    "var/lib/dpkg/status",
                    b"Package: tiny\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n",
                    0o644,
                ),
                ("var/lib/dpkg/info/tiny.list", "tiny.list", "symlink"),
            ]
        ]
        a = self.api()
        inv, cat = self.linked_image(layers)
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            with self.assertRaisesRegex(ValueError, "Cyclic"):
                license_api.observe_components(images[0])

    def test_shared_proof_counter_enforces_limit_before_body_read(self):
        a = self.api()
        inv, cat = self.image([self.debian()])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            images[0]._budget._component_proof_bytes = 512 * 1024 * 1024
            with self.assertRaisesRegex(ValueError, "package proof"):
                a.observe_final_files(images[0], lambda p: True)

    def test_opaque_whiteout_keeps_same_layer_new_final_data(self):
        from getzilla import security_image_licenses as license_api

        rows = self.debian()
        a = self.api()
        inv, cat = self.image([rows, [("usr/share/doc/tiny/.wh..wh..opq", b""), rows[-1]]])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            self.assertTrue(license_api.observe_components(images[0]).document()["complete"])

    def test_source_only_copyright_globs_do_not_choose_binary_license(self):
        self.required_terms()
        rows = self.debian()
        rows[-1] = (rows[-1][0], COPY + b"\nFiles: docs/*\nCopyright: Other\nLicense: custom\n Full custom terms.\n")
        value = self.observe([rows])
        self.assertIn("dpkg-binary-license-scope", {v["code"] for v in value["unresolved"]})

    def test_cpython_umbrella_does_not_close_bundled_extensions(self):
        self.required_terms()
        value = self.observe(
            [
                [
                    ("usr/local/lib/python3.13/LICENSE.txt", b"PSF history terms"),
                    ("usr/local/lib/python3.13/lib-dynload/zlib.cpython-313-x86_64-linux-gnu.so", b"\x7fELFext"),
                ]
            ]
        )
        self.assertIn("cpython-bundled-terms-unproved", {v["code"] for v in value["unresolved"]})
        self.assertEqual(len(value["components"]), 1)

    def test_vendor_component_catalog_is_not_repeated_for_each_distribution(self):
        root = "usr/local/lib/python3.13/site-packages/"
        rows = []
        for name in ("pip", "app"):
            rows.extend(
                [
                    (
                        root + name + "-1.dist-info/METADATA",
                        ("Name: " + name + "\nVersion: 1\nLicense-Expression: MIT\nLicense-File: LICENSE\n").encode(),
                    ),
                    (root + name + "-1.dist-info/RECORD", b""),
                    (root + name + "-1.dist-info/licenses/LICENSE", MIT),
                ]
            )
        rows.extend(
            [
                (root + "pip/_vendor/vendor.txt", b"example==1\n"),
                (root + "pip/_vendor/example/__init__.py", b""),
                (root + "pip/_vendor/example/LICENSE", MIT),
            ]
        )
        value = self.observe([rows])
        self.assertEqual(len([c for c in value["components"] if c["kind"] == "python-vendored"]), 1)

    def test_postgres_group_does_not_receive_global_root_license(self):
        self.required_terms()
        rows = self.debian()
        rows[0] = (rows[0][0], rows[0][1].replace(b"tiny", b"postgresql-17"))
        rows[1] = ("var/lib/dpkg/info/postgresql-17.list", b"/usr/bin/tiny\n")
        rows[-1] = ("usr/share/doc/postgresql-17/copyright", COPY)
        value = self.observe([rows])
        self.assertIn("unsupported-postgres-components", {x["code"] for x in value["unresolved"]})

    def test_hardlink_keeps_original_inode_when_target_path_is_overwritten(self):
        a = self.api()
        inv, cat = self.linked_image(
            [
                [
                    ("usr/share/common-licenses/MIT", MIT, 0o644),
                    ("usr/share/doc/tiny/copyright", "usr/share/common-licenses/MIT", "hardlink"),
                ],
                [("usr/share/common-licenses/MIT", b"new unrelated file", 0o644)],
            ]
        )
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            final = a.observe_final_files(images[0], lambda p: True)
            self.assertEqual(final["usr/share/doc/tiny/copyright"].get("body"), MIT)
            self.assertEqual(final["usr/share/doc/tiny/copyright"]["sha256"], hashlib.sha256(MIT).hexdigest())

    def test_job_replays_hardlink_against_current_lower_layer(self):
        from getzilla import security_image_licenses as licenses

        a = self.api()
        target, link = "usr/share/common-licenses/MIT", "usr/share/doc/tiny/copyright"
        budget = a._Budget(self.profile)
        with a._entry_job(budget):
            for body in (b"first", b"second"):
                inv, cat = self.linked_image([[(target, body, 0o644)], [(link, target, "hardlink")],
                                              [(target, b"later", 0o644)]])
                with a.import_layouts(cat, inv, self.profile, self.stage, _budget=budget) as images:
                    final = a.observe_final_files(images[0], licenses._retain)
                    self.assertEqual(final[link]["body"], body)
                    self.assertEqual(final[target]["body"], b"later")
            self.assertEqual(budget.totals["entries"], 4)

    def test_job_proof_cache_exhaustion_never_authorizes_incomplete_evidence(self):
        from getzilla import security_image_licenses as licenses

        a = self.api()
        inv, cat = self.image([[("LICENSE", b"owned")]])
        budget = a._Budget(self.profile)
        with a._entry_job(budget):
            budget._job.proof_bytes = 512 * 1024 * 1024
            with a.import_layouts(cat, inv, self.profile, self.stage, _budget=budget) as images:
                self.assertEqual(budget._job.proof_bytes, 512 * 1024 * 1024)
                with self.assertRaisesRegex(a.OCIError, "proof unavailable"):
                    a.observe_final_files(images[0], licenses._retain)

    def test_retained_proof_bytes_are_actual_and_expire_with_live_context(self):
        from getzilla import security_image_licenses as license_api

        a = self.api()
        inv, cat = self.image([self.debian()])
        with a.import_layouts(cat, inv, self.profile, self.stage) as images:
            result = license_api.observe_components(images[0])
            proof = result.proof_files()
            self.assertEqual(proof["usr/share/doc/tiny/copyright"], COPY)
            proof.clear()
            self.assertTrue(result.proof_files())
        with self.assertRaises(ValueError):
            result.proof_files()
