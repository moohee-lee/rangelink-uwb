from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
FIRMWARE_SCRIPTS = ROOT / "firmware/scripts"
for directory in (TOOLS, FIRMWARE_SCRIPTS):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

import finalize_phase2_evidence_bundle as bundle  # noqa: E402
from check_build_flash_layout import PUBLISHED_OUTPUT_LIMITS  # noqa: E402


def write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o600)


def canonical(value: object) -> bytes:
    return bundle.canonical_json(value)


class EvidenceFixture:
    def __init__(self, parent: Path) -> None:
        self.root = parent / "evidence"
        self.root.mkdir(mode=0o700)
        self.root = self.root.resolve(strict=True)
        for name in (
            "bundle",
            "diagnostic",
            "role1",
            "role2",
            "role3",
            "specs",
            "stack-reports",
        ):
            (self.root / name).mkdir(mode=0o700)

        self.traces = {
            "role1": "11" * 32,
            "role2": "22" * 32,
            "role3": "33" * 32,
        }
        self.translation_unit_sets = {
            "role1": "41" * 32,
            "role2": "42" * 32,
            "role3": "43" * 32,
        }
        role_receipts: dict[str, dict[str, object]] = {}
        for role_key, role, environment, spec_relative, output, _report in bundle.ROLE_LAYOUT:
            spec_data = canonical(
                {
                    "fixture": "preproduction-release-spec",
                    "imageRole": role,
                }
            )
            write_private(self.root / spec_relative, spec_data)
            artifacts: dict[str, dict[str, object]] = {}
            for name in sorted(bundle.OUTPUT_LIMITS):
                data = f"fixture-{role_key}-{name}\n".encode("ascii")
                if name == "production-build-contract.json":
                    data = canonical(
                        {
                            "environment": environment,
                            "executionEvidence": {
                                "localEvidencePolicy": (
                                    "owner-controlled-preproduction-nonsignable"
                                ),
                                "productionSignable": False,
                                "projectOwnedTranslationUnitCount": 1,
                                "projectOwnedTranslationUnitSetSha256": (
                                    self.translation_unit_sets[role_key]
                                ),
                                "schema": 3,
                                "traceSha256": self.traces[role_key],
                            },
                            "externallySecureBootSigned": False,
                            "releaseSpecSha256": hashlib.sha256(spec_data).hexdigest(),
                            "schema": 3,
                        }
                    )
                write_private(self.root / output / name, data)
                artifacts[name] = {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                }
            role_receipts[role_key] = {
                "environment": environment,
                "firmwareSha256": artifacts["firmware.bin"]["sha256"],
                "firmwareSize": artifacts["firmware.bin"]["size"],
                "imageRole": role,
                "outputArtifacts": artifacts,
                "outputSetSha256": hashlib.sha256(canonical(artifacts)).hexdigest(),
                "releaseSpecSha256": hashlib.sha256(spec_data).hexdigest(),
                "softwareVersion": 2 * role + 5,
            }

            report = {
                "abiConstructionAliases": [],
                "compilerBuiltinIndirectArtifacts": [],
                "constructorSafetyFloorBytes": 4096,
                "entries": [
                    {
                        "knownProjectBytes": 4096,
                        "name": "void loop()",
                        "path": ["void loop()"],
                    },
                    {
                        "knownProjectBytes": 2048,
                        "name": "void setup()",
                        "path": ["void setup()"],
                    },
                    {
                        "knownProjectBytes": 128,
                        "name": "src/production_main.cpp:_GLOBAL__sub_I_fixture",
                        "path": ["constructor-root"],
                    },
                ],
                "executionTraceSha256": self.traces[role_key],
                "externalRuntimeReserveBytes": 4096,
                "globalConstructorRootCount": 1,
                "knownProjectCeilingBytes": 8192,
                "largeFrames": [],
                "loopSafetyFloorBytes": 4096,
                "maxReachableFrameBytes": 1024,
                "projectTranslationUnitSetSha256": (
                    self.translation_unit_sets[role_key]
                ),
                "reachableFunctionCount": 3,
                "role": role,
                "schema": bundle.STACK_REPORT_SCHEMA,
                "startupStackBytes": 11264,
                "taskStackBytes": 16384,
                "translationUnitCount": 1,
            }
            write_private(self.root / _report, canonical(report))

        self.receipt = {
            "evidenceClass": "preproduction",
            "externallySecureBootSigned": False,
            "productionSignable": False,
            "role1": role_receipts["role1"],
            "role2": role_receipts["role2"],
            "role3": role_receipts["role3"],
            "schema": bundle.TRIAD_SCHEMA,
            "sourceInputManifestSha256": "aa" * 32,
            "toolchainManifestSha256": "bb" * 32,
        }
        receipt_data = canonical(self.receipt)
        write_private(self.root / "triad-receipt.json", receipt_data)

        diagnostic = b"diagnostic-fixture\n"
        write_private(self.root / "diagnostic/firmware.bin", diagnostic)
        receipt_digest = hashlib.sha256(receipt_data).hexdigest()
        lines = [
            (
                f"rangelink_diagnostic firmware.bin: {len(diagnostic)} / "
                f"{bundle.MAX_DIAGNOSTIC_BYTES} bytes"
            )
        ]
        for role_key, role, environment, _spec, output, _report in bundle.ROLE_LAYOUT:
            role_receipt = role_receipts[role_key]
            lines.extend(
                (
                    f"Production firmware build: PASS ({environment}, "
                    f"output={self.root / output}, build-only; 보드에는 기록하지 않음)",
                    f"{environment} published Schema-3 layout: PASS "
                    "(partition=0x10000, app=0x30000, "
                    f"firmware={role_receipt['firmwareSize']})",
                )
            )
        lines.extend(
            (
                "production Role-1/Role-2/Role-3 triad: PASS "
                f"(source={self.receipt['sourceInputManifestSha256']}, "
                f"toolchain={self.receipt['toolchainManifestSha256']}, "
                "software=7<9<11, "
                f"receipt={receipt_digest}, evidenceClass=preproduction)",
                bundle.FINAL_LOG_MARKER,
            )
        )
        write_private(
            self.root / "make-firmware-production.log",
            ("\n".join(lines) + "\n").encode("utf-8"),
        )

    def load_report(self, role: int) -> dict[str, object]:
        path = self.root / f"stack-reports/role{role}-production-stack-report.json"
        return json.loads(path.read_bytes())

    def write_report(self, role: int, value: dict[str, object]) -> None:
        path = self.root / f"stack-reports/role{role}-production-stack-report.json"
        write_private(path, canonical(value))


class Phase2EvidenceBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name)
        self.fixture = EvidenceFixture(self.parent)
        self.gate_calls: list[Path] = []

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def gate(self, root: Path) -> None:
        self.gate_calls.append(root)

    def create(self) -> Path:
        with mock.patch.object(bundle, "_run_artifact_gate", side_effect=self.gate):
            return bundle.create_bundle(
                self.fixture.root,
                "make firmware-production",
                0,
            )

    def verify(self, root: Path) -> Path:
        with mock.patch.object(bundle, "_run_artifact_gate", side_effect=self.gate):
            return bundle.verify_bundle(root)

    def test_output_limit_census_tracks_authoritative_published_set(self) -> None:
        self.assertEqual(bundle.OUTPUT_LIMITS, PUBLISHED_OUTPUT_LIMITS)
        self.assertEqual(len(bundle.OUTPUT_LIMITS), 17)

    def test_create_and_verify_canonical_path_free_preproduction_manifest(self) -> None:
        manifest_path = self.create()
        self.assertEqual(len(self.gate_calls), 3)
        self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o600)
        encoded = manifest_path.read_bytes()
        value = json.loads(encoded)
        self.assertEqual(encoded, canonical(value))
        self.assertNotIn(os.fspath(self.fixture.root).encode("utf-8"), encoded)
        self.assertEqual(value["evidenceClass"], "preproduction")
        self.assertFalse(value["productionSignable"])
        self.assertFalse(value["hardwareQualification"])
        self.assertFalse(value["externallySecureBootSigned"])
        self.assertEqual(len(value["evidence"]["roles"]), 3)
        self.verify(self.fixture.root)

    def test_bundle_remains_verifiable_after_root_relocation(self) -> None:
        self.create()
        moved = self.parent / "relocated-evidence"
        self.fixture.root.rename(moved)
        moved = moved.resolve(strict=True)
        self.fixture.root = moved
        verified = self.verify(moved)
        self.assertEqual(verified.parent, moved / "bundle")

    def test_swapped_role_reports_are_rejected(self) -> None:
        first = self.fixture.load_report(1)
        second = self.fixture.load_report(2)
        self.fixture.write_report(1, second)
        self.fixture.write_report(2, first)
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "stack report binding"):
            self.create()

    def test_stack_report_trace_mismatch_is_rejected(self) -> None:
        report = self.fixture.load_report(2)
        report["executionTraceSha256"] = "ff" * 32
        self.fixture.write_report(2, report)
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "stack report binding"):
            self.create()

    def test_stack_report_requires_exact_typed_nonempty_proof_census(self) -> None:
        original = self.fixture.load_report(1)
        mutations = {
            "boolean-role": lambda value: value.__setitem__("role", True),
            "null-entry": lambda value: value.__setitem__("entries", [None]),
            "zero-translation-units": lambda value: value.__setitem__(
                "translationUnitCount", 0
            ),
            "zero-reachable-functions": lambda value: value.__setitem__(
                "reachableFunctionCount", 0
            ),
            "null-large-frame": lambda value: value.__setitem__(
                "largeFrames", [None]
            ),
            "null-alias": lambda value: value.__setitem__(
                "abiConstructionAliases", [None]
            ),
            "null-builtin-artifact": lambda value: value.__setitem__(
                "compilerBuiltinIndirectArtifacts", [None]
            ),
            "zero-constructor-roots": lambda value: value.__setitem__(
                "globalConstructorRootCount", 0
            ),
            "constructor-over-derived-ceiling": lambda value: value[
                "entries"
            ][2].__setitem__("knownProjectBytes", 4096),
            "translation-unit-set-mismatch": lambda value: value.__setitem__(
                "projectTranslationUnitSetSha256", "ff" * 32
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                candidate = copy.deepcopy(original)
                mutate(candidate)
                self.fixture.write_report(1, candidate)
                with self.assertRaises(bundle.EvidenceBundleError):
                    self.create()
                self.assertEqual(os.listdir(self.fixture.root / "bundle"), [])
        self.fixture.write_report(1, original)

    def test_symlinked_evidence_file_is_rejected(self) -> None:
        diagnostic = self.fixture.root / "diagnostic/firmware.bin"
        outside = self.parent / "outside.bin"
        write_private(outside, diagnostic.read_bytes())
        diagnostic.unlink()
        diagnostic.symlink_to(outside)
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "single-link file"):
            self.create()

    def test_public_mode_log_is_rejected(self) -> None:
        log = self.fixture.root / "make-firmware-production.log"
        log.chmod(0o644)
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "mode-0600"):
            self.create()

    def test_log_missing_terminal_marker_is_rejected(self) -> None:
        log = self.fixture.root / "make-firmware-production.log"
        lines = log.read_bytes().splitlines(keepends=True)
        write_private(log, b"".join(lines[:-1]))
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "terminal marker"):
            self.create()

    def test_log_marker_reordering_is_rejected(self) -> None:
        log = self.fixture.root / "make-firmware-production.log"
        lines = log.read_bytes().splitlines(keepends=True)
        lines[1], lines[2] = lines[2], lines[1]
        write_private(log, b"".join(lines))
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "terminal marker"):
            self.create()

    def test_log_terminal_line_without_newline_is_rejected_as_truncated(self) -> None:
        log = self.fixture.root / "make-firmware-production.log"
        write_private(log, log.read_bytes().removesuffix(b"\n"))
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "terminal marker"):
            self.create()

    def test_artifact_gate_failure_prevents_manifest_publication(self) -> None:
        def reject(_root: Path) -> None:
            raise bundle.EvidenceBundleError("artifact gate rejected fixture")

        with mock.patch.object(bundle, "_run_artifact_gate", side_effect=reject):
            with self.assertRaisesRegex(bundle.EvidenceBundleError, "artifact gate"):
                bundle.create_bundle(
                    self.fixture.root,
                    "make firmware-production",
                    0,
                )
        self.assertEqual(os.listdir(self.fixture.root / "bundle"), [])

    def test_artifact_gate_uses_isolated_python_and_validated_tmpdir(self) -> None:
        result = mock.Mock(returncode=0, stdout=bundle.ARTIFACT_GATE_PASS.encode(), stderr=b"")
        with mock.patch.object(bundle.subprocess, "run", return_value=result) as runner:
            bundle._run_artifact_gate(self.fixture.root)
        arguments = runner.call_args.args[0]
        keywords = runner.call_args.kwargs
        self.assertIn("-I", arguments)
        self.assertIn("-B", arguments)
        self.assertEqual(keywords["env"]["PYTHONNOUSERSITE"], "1")
        tmpdir = Path(keywords["env"]["TMPDIR"])
        self.assertEqual(tmpdir, tmpdir.resolve(strict=True))
        self.assertTrue(tmpdir.is_dir())

    def test_nonzero_observed_exit_is_rejected_before_any_evidence_acceptance(self) -> None:
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "exit code 0"):
            bundle.create_bundle(
                self.fixture.root,
                "make firmware-production",
                9,
            )
        self.assertEqual(self.gate_calls, [])
        self.assertEqual(os.listdir(self.fixture.root / "bundle"), [])

    def test_noncanonical_or_path_bearing_command_is_rejected(self) -> None:
        with self.assertRaisesRegex(bundle.EvidenceBundleError, "path-free"):
            bundle.create_bundle(
                self.fixture.root,
                "/usr/bin/make firmware-production SECRET=value",
                0,
            )
        self.assertEqual(self.gate_calls, [])

    def test_mutation_after_first_snapshot_prevents_publication(self) -> None:
        original = bundle._read_private
        mutated = False

        def mutate_after_read(path: Path, relative: str, maximum: int):
            nonlocal mutated
            snapshot = original(path, relative, maximum)
            if relative == "diagnostic/firmware.bin" and not mutated:
                mutated = True
                replacement = b"x" * len(snapshot.data)
                write_private(path, replacement)
            return snapshot

        with mock.patch.object(bundle, "_read_private", side_effect=mutate_after_read):
            with self.assertRaisesRegex(
                bundle.EvidenceBundleError, "prepublication reads"
            ):
                self.create()
        self.assertTrue(mutated)
        self.assertEqual(os.listdir(self.fixture.root / "bundle"), [])

    def test_post_link_readback_failure_removes_canonical_success_name(self) -> None:
        original_publish = bundle._publish_manifest

        def mutate_after_publish(
            path: Path, value: bytes
        ) -> bundle.PublishedManifest:
            published = original_publish(path, value)
            diagnostic = self.fixture.root / "diagnostic/firmware.bin"
            write_private(diagnostic, b"z" * diagnostic.stat().st_size)
            return published

        with mock.patch.object(
            bundle, "_publish_manifest", side_effect=mutate_after_publish
        ):
            with self.assertRaisesRegex(bundle.EvidenceBundleError, "quarantined"):
                self.create()
        bundle_directory = self.fixture.root / "bundle"
        self.assertFalse((bundle_directory / bundle.MANIFEST_NAME).exists())
        quarantine = os.listdir(bundle_directory)
        self.assertEqual(len(quarantine), 1)
        self.assertIn(".quarantine-", quarantine[0])

    def test_bundle_mode_drift_uses_pinned_directory_to_remove_canonical(self) -> None:
        original_publish = bundle._publish_manifest

        def expose_after_publish(
            path: Path, value: bytes
        ) -> bundle.PublishedManifest:
            publication = original_publish(path, value)
            path.chmod(0o755)
            return publication

        with mock.patch.object(
            bundle, "_publish_manifest", side_effect=expose_after_publish
        ):
            with self.assertRaisesRegex(
                bundle.EvidenceBundleError,
                "external-alias-or-identity-uncertain",
            ):
                self.create()
        bundle_directory = self.fixture.root / "bundle"
        self.assertEqual(stat.S_IMODE(bundle_directory.stat().st_mode), 0o755)
        names = os.listdir(bundle_directory)
        self.assertNotIn(bundle.MANIFEST_NAME, names)
        self.assertEqual(len(names), 1)
        self.assertIn(".quarantine-", names[0])

    def test_bundle_path_swap_quarantines_original_and_preserves_replacement(self) -> None:
        original_publish = bundle._publish_manifest
        detached = self.parent / "detached-original-bundle"
        replacement = self.fixture.root / "bundle"

        def swap_after_publish(
            path: Path, value: bytes
        ) -> bundle.PublishedManifest:
            publication = original_publish(path, value)
            path.rename(detached)
            replacement.mkdir(mode=0o700)
            write_private(
                replacement / bundle.MANIFEST_NAME,
                (detached / bundle.MANIFEST_NAME).read_bytes(),
            )
            return publication

        with mock.patch.object(
            bundle, "_publish_manifest", side_effect=swap_after_publish
        ):
            with self.assertRaises(bundle.EvidenceBundleError):
                self.create()
        self.assertTrue((replacement / bundle.MANIFEST_NAME).is_file())
        self.assertEqual(os.listdir(replacement), [bundle.MANIFEST_NAME])
        detached_names = os.listdir(detached)
        self.assertNotIn(bundle.MANIFEST_NAME, detached_names)
        self.assertEqual(len(detached_names), 1)
        self.assertIn(".quarantine-", detached_names[0])

    def test_fsync_failure_at_each_publication_boundary_never_leaves_canonical(self) -> None:
        for fail_at in (1, 2, 3):
            with self.subTest(fail_at=fail_at):
                if os.listdir(self.fixture.root / "bundle"):
                    for path in (self.fixture.root / "bundle").iterdir():
                        path.unlink()
                real_fsync = os.fsync
                calls = 0

                def fail_selected(descriptor: int) -> None:
                    nonlocal calls
                    calls += 1
                    if calls == fail_at:
                        raise OSError("injected fsync failure")
                    real_fsync(descriptor)

                with mock.patch.object(bundle.os, "fsync", side_effect=fail_selected):
                    with self.assertRaises(bundle.EvidenceBundleError):
                        self.create()
                names = os.listdir(self.fixture.root / "bundle")
                self.assertNotIn(bundle.MANIFEST_NAME, names)
                self.assertFalse(any(name.endswith(".tmp") for name in names))
                if fail_at > 1:
                    self.assertEqual(len(names), 1)
                    quarantined = self.fixture.root / "bundle" / names[0]
                    self.assertIn(".publication-failed-", names[0])
                    self.assertEqual(quarantined.stat().st_nlink, 1)
                    self.assertEqual(
                        stat.S_IMODE(quarantined.stat().st_mode), 0o600
                    )
                with self.assertRaises(bundle.EvidenceBundleError):
                    self.verify(self.fixture.root)

    def test_cleanup_fsync_uncertainty_still_removes_canonical_and_temp_alias(self) -> None:
        real_fsync = os.fsync
        calls = 0

        def fail_after_link(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls >= 2:
                raise OSError("persistent injected directory fsync failure")
            real_fsync(descriptor)

        with mock.patch.object(bundle.os, "fsync", side_effect=fail_after_link):
            with self.assertRaisesRegex(
                bundle.EvidenceBundleError, "durability-uncertain"
            ):
                self.create()
        names = os.listdir(self.fixture.root / "bundle")
        self.assertNotIn(bundle.MANIFEST_NAME, names)
        self.assertFalse(any(name.endswith(".tmp") for name in names))
        self.assertEqual(len(names), 1)

    def test_external_hardlink_race_is_quarantined_without_canonical_name(self) -> None:
        real_unlink = os.unlink
        external_alias = self.parent / "external-staging-hardlink"
        raced = False

        def add_alias_before_staging_unlink(
            name: str,
            *,
            dir_fd: int | None = None,
        ) -> None:
            nonlocal raced
            if (
                not raced
                and dir_fd is not None
                and name.startswith(f".{bundle.MANIFEST_NAME}.")
                and name.endswith(".tmp")
            ):
                os.link(
                    name,
                    external_alias,
                    src_dir_fd=dir_fd,
                    follow_symlinks=False,
                )
                raced = True
            real_unlink(name, dir_fd=dir_fd)

        with mock.patch.object(
            bundle.os, "unlink", side_effect=add_alias_before_staging_unlink
        ):
            with self.assertRaisesRegex(
                bundle.EvidenceBundleError,
                "external-alias-or-identity-uncertain",
            ):
                self.create()
        self.assertTrue(raced)
        names = os.listdir(self.fixture.root / "bundle")
        self.assertNotIn(bundle.MANIFEST_NAME, names)
        self.assertFalse(any(name.endswith(".tmp") for name in names))
        self.assertEqual(len(names), 1)
        self.assertIn(".publication-failed-", names[0])
        self.assertEqual(
            (self.fixture.root / "bundle" / names[0]).stat().st_nlink,
            2,
        )
        with self.assertRaises(bundle.EvidenceBundleError):
            self.verify(self.fixture.root)

    def test_link_collision_after_pinned_empty_check_removes_canonical_and_temp(self) -> None:
        real_link = os.link
        injected = False

        def publish_collision(
            source: str,
            destination: str,
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
            follow_symlinks: bool = True,
        ) -> None:
            nonlocal injected
            if not injected and destination == bundle.MANIFEST_NAME:
                real_link(
                    source,
                    destination,
                    src_dir_fd=src_dir_fd,
                    dst_dir_fd=dst_dir_fd,
                    follow_symlinks=follow_symlinks,
                )
                injected = True
            real_link(
                source,
                destination,
                src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd,
                follow_symlinks=follow_symlinks,
            )

        with mock.patch.object(bundle.os, "link", side_effect=publish_collision):
            with self.assertRaises(bundle.EvidenceBundleError):
                self.create()
        self.assertTrue(injected)
        names = os.listdir(self.fixture.root / "bundle")
        self.assertNotIn(bundle.MANIFEST_NAME, names)
        self.assertFalse(any(name.endswith(".tmp") for name in names))
        self.assertEqual(len(names), 1)
        self.assertIn(".publication-failed-", names[0])
        with self.assertRaises(bundle.EvidenceBundleError):
            self.verify(self.fixture.root)

    def test_preexisting_canonical_before_pinned_check_is_not_deleted(self) -> None:
        canonical_path = self.fixture.root / "bundle" / bundle.MANIFEST_NAME
        original = canonical({"preexisting": "user-evidence"})
        write_private(canonical_path, original)
        with self.assertRaises(bundle.EvidenceBundleError):
            self.create()
        self.assertEqual(canonical_path.read_bytes(), original)
        self.assertEqual(os.listdir(canonical_path.parent), [bundle.MANIFEST_NAME])


if __name__ == "__main__":
    unittest.main()
