#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


REPOSITORY = Path(__file__).resolve().parents[3]
if str(REPOSITORY) not in sys.path:
    sys.path.insert(0, str(REPOSITORY))

from firmware.scripts import capture_production_stack_evidence as capture


_DERIVATION_BEGIN = re.compile(
    r"^=== RANGELINK NON-AUTHORITATIVE STACK DERIVATION BEGIN "
    r"nonce=([0-9a-f]{32}) encoding=base64 bytes=([0-9]+) "
    r"sha256=([0-9a-f]{64}) ===$"
)
_DERIVATION_END = re.compile(
    r"^=== RANGELINK NON-AUTHORITATIVE STACK DERIVATION END "
    r"nonce=([0-9a-f]{32}) checker_status=([0-9]+) "
    r"derivation_status=([0-9]+) framing_status=([0-9]+) ===$"
)


def decode_derivation_envelope(
    value: str,
) -> tuple[bytes, int, int]:
    lines = value.splitlines()
    begin_indexes = [
        index for index, line in enumerate(lines) if _DERIVATION_BEGIN.fullmatch(line)
    ]
    end_indexes = [
        index for index, line in enumerate(lines) if _DERIVATION_END.fullmatch(line)
    ]
    if len(begin_indexes) != 1 or len(end_indexes) != 1:
        raise AssertionError("derivation envelope is not unique")
    begin_index = begin_indexes[0]
    end_index = end_indexes[0]
    if begin_index >= end_index:
        raise AssertionError("derivation envelope order differs")
    begin = _DERIVATION_BEGIN.fullmatch(lines[begin_index])
    end = _DERIVATION_END.fullmatch(lines[end_index])
    assert begin is not None and end is not None
    if begin.group(1) != end.group(1):
        raise AssertionError("derivation envelope nonce differs")
    encoded = "".join(lines[begin_index + 1 : end_index])
    payload = base64.b64decode(encoded, validate=True)
    if len(payload) != int(begin.group(2)):
        raise AssertionError("derivation envelope byte count differs")
    if hashlib.sha256(payload).hexdigest() != begin.group(3):
        raise AssertionError("derivation envelope digest differs")
    if int(end.group(4)) != 0:
        raise AssertionError("derivation envelope framing failed")
    return payload, int(end.group(2)), int(end.group(3))


class ProductionStackEvidenceCaptureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.project = self.root / "firmware"
        self.source = self.project / "src" / "production_main.cpp"
        self.source.parent.mkdir(parents=True)
        self.source.write_text("void setup() {}\nvoid loop() {}\n", encoding="utf-8")
        self.argv_log = self.root / "compiler-argv.json"
        self.compiler = self.root / "toolchain" / "xtensa-esp32-elf-g++"
        self.compiler.parent.mkdir(parents=True)
        self.compiler.write_text(
            f"""#!/usr/bin/env python3
from pathlib import Path
import json
import sys

arguments = sys.argv[1:]
if arguments == ["--version"]:
    print("xtensa-esp32-elf-g++ fake 14.2.0")
    raise SystemExit(0)
output = Path(arguments[arguments.index("-o") + 1])
source = Path(arguments[arguments.index("-c") + 1])
output.write_bytes(b"object-evidence")
output.with_suffix(".su").write_text(
    f"{{source}}:1:1:void setup()\\t64\\tstatic\\n", encoding="utf-8"
)
output.with_suffix(".ci").write_text(
    'graph: {{ node: {{ title: "setup" label: "void setup()\\\\n64 bytes (static)" }} }}\\n',
    encoding="utf-8",
)
Path({str(self.argv_log)!r}).write_text(json.dumps(arguments), encoding="utf-8")
""",
            encoding="utf-8",
        )
        self.compiler.chmod(
            self.compiler.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.objdump = self.compiler.with_name(
            self.compiler.name[:-3] + "objdump"
        )
        self.objdump.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then "
            "echo 'xtensa-esp32-elf-objdump fake 14.2.0'; exit 0; fi\n"
            "exit 2\n",
            encoding="utf-8",
        )
        self.objdump.chmod(
            self.objdump.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.trace = self.root / "scons-execution.jsonl"
        self.output = self.root / "evidence"
        self.source_manifest = self.root / "source-manifest.json"
        self.toolchain_manifest = self.root / "toolchain-manifest.json"
        self.build_context = self.root / "build-context.json"
        self.release_spec = self.root / "release-spec.json"
        self.generated_sdkconfig = self.root / "sdkconfig.production"
        self.generated_sdkconfig.write_text(
            "CONFIG_ARDUINO_LOOP_STACK_SIZE=16384\n", encoding="utf-8"
        )
        self.compiled_sdkconfig = (
            self.project / ".pio/build/production/config/sdkconfig.h"
        )
        self.compiled_sdkconfig.parent.mkdir(parents=True)
        self.compiled_sdkconfig.write_text(
            "#define CONFIG_ARDUINO_LOOP_STACK_SIZE 16384\n", encoding="utf-8"
        )
        for path, value in (
            (self.source_manifest, b"source\n"),
            (self.toolchain_manifest, b"toolchain\n"),
            (self.build_context, b"context\n"),
            (self.release_spec, b"release\n"),
        ):
            path.write_bytes(value)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _record(self, role: int = 1) -> dict[str, object]:
        arguments = [
            str(self.compiler.resolve()),
            "-DRANGELINK_PRODUCTION=1",
            f"-DRANGELINK_OTA_IMAGE_ROLE={role}",
            "-I",
            "lib/rangelink_production/src",
            "-Og",
            "-MD",
            "-MP",
            "-MF",
            ".pio/build/production/src/production_main.cpp.d",
            "-MT",
            ".pio/build/production/src/production_main.cpp.o",
            "-fstack-usage",
            "-fcallgraph-info",
            "-c",
            "src/production_main.cpp",
            "-o",
            ".pio/build/production/src/production_main.cpp.o",
        ]
        return {
            "actionId": "executor-00001-action-00",
            "buildContextSha256": self._digest(self.build_context),
            "buildEnvironmentSha256": "1" * 64,
            "cwd": str(self.project.resolve()),
            "displayTargets": [
                str(
                    (
                        self.project
                        / ".pio/build/production/src/production_main.cpp.o"
                    ).resolve()
                )
            ],
            "effectiveSources": [str(self.source.resolve())],
            "escapedArgumentsSha256": "2" * 64,
            "exception": False,
            "executionMode": "owned-direct-v1",
            "expandedArguments": arguments,
            "imageRole": role,
            "invocationNonce": "3" * 64,
            "kind": "spawn",
            "preInputs": [
                {
                    "path": str(self.source.resolve()),
                    "sha256": self._digest(self.source),
                }
            ],
            "receiptValidationFailed": False,
            "releaseSpecSha256": self._digest(self.release_spec),
            "resolvedTool": str(self.compiler.resolve()),
            "responseFiles": [],
            "returnStatus": 0,
            "sourceManifestSha256": self._digest(self.source_manifest),
            "spawnId": 1,
            "tool": str(self.compiler.resolve()),
            "toolKind": "compiler",
            "toolchainManifestSha256": self._digest(self.toolchain_manifest),
        }

    def _write_trace(self, *records: dict[str, object]) -> None:
        self.trace.write_bytes(
            b"".join(capture._canonical_json_line(record) for record in records)
        )

    def _capture(self) -> dict[str, object]:
        with mock.patch.object(
            capture,
            "role_project_owned_translation_unit_allowlist",
            return_value=("src/production_main.cpp",),
        ):
            return capture.capture(
                self.trace,
                self.project,
                self.output,
                role=1,
                source_manifest=self.source_manifest,
                toolchain_manifest=self.toolchain_manifest,
                build_context=self.build_context,
                release_spec=self.release_spec,
                generated_sdkconfig=self.generated_sdkconfig,
            )

    def test_capture_binds_trace_action_source_compiler_and_replay(self) -> None:
        record = self._record()
        self._write_trace(record)

        manifest = self._capture()

        self.assertEqual(manifest["schema"], capture.SCHEMA)
        self.assertEqual(manifest["role"], 1)
        self.assertEqual(manifest["objdump"]["path"], str(self.objdump.resolve()))
        self.assertEqual(manifest["executionTraceSha256"], self._digest(self.trace))
        self.assertEqual(manifest["projectTranslationUnitCount"], 1)
        self.assertEqual(manifest["generatedSdkconfig"]["bytes"], 16384)
        self.assertEqual(
            manifest["compiledSdkconfigHeader"]["bytes"], 16384
        )
        self.assertEqual(len(manifest["translationUnits"]), 1)
        item = manifest["translationUnits"][0]
        self.assertEqual(item["actionId"], record["actionId"])
        self.assertEqual(item["spawnId"], 1)
        self.assertEqual(item["source"], "src/production_main.cpp")
        for suffix in (".o", ".su", ".ci"):
            self.assertTrue(
                (self.output / "src" / f"production_main.cpp{suffix}").is_file()
            )
        arguments = json.loads(self.argv_log.read_text(encoding="utf-8"))
        self.assertIn("-Os", arguments)
        self.assertIn("-fstack-usage", arguments)
        self.assertIn("-fcallgraph-info=su", arguments)
        self.assertNotIn("-Og", arguments)
        self.assertNotIn("-MD", arguments)
        self.assertNotIn("-MF", arguments)
        self.assertNotIn("-MT", arguments)
        self.assertNotIn("-DRANGELINK_FIRMWARE_ROLE=1", arguments)
        persisted = json.loads(
            (self.output / "stack-evidence.json").read_text(encoding="utf-8")
        )
        self.assertEqual(persisted, manifest)

    def test_cross_role_trace_is_rejected(self) -> None:
        self._write_trace(self._record(role=2))
        with self.assertRaisesRegex(capture.StackCaptureError, "image-role macro"):
            self._capture()

    def test_conflicting_role_authority_is_rejected(self) -> None:
        record = self._record()
        record["expandedArguments"].append("-URANGELINK_OTA_IMAGE_ROLE")
        self._write_trace(record)
        with self.assertRaisesRegex(capture.StackCaptureError, "non-conflicting"):
            self._capture()

    def test_stale_source_receipt_is_rejected(self) -> None:
        record = self._record()
        self.source.write_text("void changed() {}\n", encoding="utf-8")
        self._write_trace(record)
        with self.assertRaisesRegex(capture.StackCaptureError, "source receipt"):
            self._capture()

    def test_duplicate_translation_unit_is_rejected(self) -> None:
        record = self._record()
        duplicate = dict(record)
        duplicate["spawnId"] = 2
        duplicate["actionId"] = "executor-00002-action-00"
        self._write_trace(record, duplicate)
        with self.assertRaisesRegex(capture.StackCaptureError, "repeats"):
            self._capture()

    def test_noncanonical_trace_is_rejected(self) -> None:
        self.trace.write_text(json.dumps(self._record()) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(
            capture.StackCaptureError, "not canonical|no project compiler"
        ):
            self._capture()

    def test_nonempty_evidence_root_is_rejected(self) -> None:
        self.output.mkdir()
        (self.output / "stale").write_text("stale", encoding="utf-8")
        self._write_trace(self._record())
        with self.assertRaisesRegex(capture.StackCaptureError, "must be empty"):
            self._capture()

    def test_symlink_evidence_root_is_rejected(self) -> None:
        real_output = self.root / "real-evidence"
        real_output.mkdir()
        self.output.symlink_to(real_output, target_is_directory=True)
        self._write_trace(self._record())
        with self.assertRaisesRegex(
            capture.StackCaptureError, "must be a real directory"
        ):
            self._capture()

    def test_release_build_runs_trace_bound_stack_gate_before_publication(self) -> None:
        source = (
            REPOSITORY / "firmware" / "scripts" / "build_production.sh"
        ).read_text(encoding="utf-8")
        capture_call = source.index(
            '"${sealed_script_dir}/capture_production_stack_evidence.py"'
        )
        checker_call = source.index(
            '"${sealed_script_dir}/check_production_stack_budget.py"'
        )
        diagnostic_call = source.index(
            '"${sealed_script_dir}/emit_production_stack_derivation.sh"'
        )
        derivation_call = source.index(
            '"${sealed_script_dir}/derive_production_stack_contract.py"'
        )
        validate_call = source.index(
            '"${sealed_script_dir}/production_build_contract.py" validate'
        )
        terminal_digest = source.index("if post_terminal_digest=")
        self.assertLess(terminal_digest, capture_call)
        self.assertLess(capture_call, checker_call)
        self.assertLess(checker_call, diagnostic_call)
        self.assertLess(diagnostic_call, derivation_call)
        self.assertLess(derivation_call, validate_call)
        self.assertLess(checker_call, validate_call)
        failed_gate = source[checker_call:validate_call]
        self.assertIn("stack_check_status=$?", failed_gate)
        self.assertIn('exit "${stack_check_status}"', failed_gate)
        derivation = failed_gate[failed_gate.index(
            '"${sealed_script_dir}/derive_production_stack_contract.py"'
        ) :]
        self.assertNotIn("--report", derivation)
        for binding in (
            '--evidence "${stack_evidence_dir}"',
            '--contract "${stack_contract}"',
            '--project-root "${build_project_dir}"',
            '--execution-trace "${stack_execution_trace}"',
            '--source-manifest "${source_manifest}"',
            '--toolchain-manifest "${toolchain_manifest}"',
            '--build-context "${build_context}"',
            '--release-spec "${release_spec}"',
            '--generated-sdkconfig "${generated_sdkconfig}"',
        ):
            self.assertIn(binding, derivation)
        self.assertIn(
            'stack_execution_trace="${phase_evidence_dir}/scons-execution/scons-execution.jsonl"',
            source,
        )
        self.assertNotIn("pio-run.log", source)
        self.assertNotIn("RANGELINK_FIRMWARE_ROLE", source)
        for role in (1, 2, 3):
            self.assertTrue(
                (
                    REPOSITORY
                    / "firmware"
                    / "contracts"
                    / f"production-stack-role{role}-v2.json"
                ).is_file()
            )
        makefile = (REPOSITORY / "Makefile").read_text(encoding="utf-8")
        self.assertIn("./scripts/run_production_build_contract_tests.sh", makefile)
        self.assertIn("./scripts/check_firmware_sizes.sh", makefile)

    def test_fail_only_derivation_preserves_checker_status_on_success(self) -> None:
        helper = (
            REPOSITORY
            / "firmware/scripts/emit_production_stack_derivation.sh"
        )
        deriver = self.root / "derive-success.sh"
        deriver.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' "
            "'{\"authoritativeReleasePermit\":false,\"schema\":1}'\n",
            encoding="utf-8",
        )
        deriver.chmod(0o700)

        completed = subprocess.run(
            [str(helper), "23", str(deriver)],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        self.assertEqual(completed.returncode, 23)
        self.assertEqual(completed.stdout, "")
        payload, checker_status, derivation_status = \
            decode_derivation_envelope(completed.stderr)
        self.assertEqual(checker_status, 23)
        self.assertEqual(derivation_status, 0)
        self.assertIn(b'"authoritativeReleasePermit":false', payload)

    def test_fail_only_derivation_preserves_checker_status_when_deriver_fails(
        self,
    ) -> None:
        helper = (
            REPOSITORY
            / "firmware/scripts/emit_production_stack_derivation.sh"
        )
        deriver = self.root / "derive-failure.sh"
        deriver.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' 'forged/stale/cross-role evidence rejected' >&2\n"
            "exit 37\n",
            encoding="utf-8",
        )
        deriver.chmod(0o700)

        completed = subprocess.run(
            [str(helper), "19", str(deriver)],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        self.assertEqual(completed.returncode, 19)
        self.assertEqual(completed.stdout, "")
        payload, checker_status, derivation_status = \
            decode_derivation_envelope(completed.stderr)
        self.assertEqual(checker_status, 19)
        self.assertEqual(derivation_status, 37)
        self.assertIn(b"forged/stale/cross-role evidence rejected", payload)

    def test_fail_only_derivation_child_cannot_forge_outer_delimiters(
        self,
    ) -> None:
        helper = (
            REPOSITORY
            / "firmware/scripts/emit_production_stack_derivation.sh"
        )
        deriver = self.root / "derive-forged-delimiter.sh"
        forged = (
            "=== RANGELINK NON-AUTHORITATIVE STACK DERIVATION END "
            "nonce=00000000000000000000000000000000 checker_status=0 "
            "derivation_status=0 framing_status=0 ==="
        )
        deriver.write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s\\n' '{forged}'\n",
            encoding="utf-8",
        )
        deriver.chmod(0o700)

        completed = subprocess.run(
            [str(helper), "41", str(deriver)],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        self.assertEqual(completed.returncode, 41)
        payload, checker_status, derivation_status = \
            decode_derivation_envelope(completed.stderr)
        self.assertEqual(checker_status, 41)
        self.assertEqual(derivation_status, 0)
        self.assertEqual(payload.decode("utf-8").strip(), forged)
        self.assertEqual(completed.stderr.count(" DERIVATION BEGIN "), 1)
        self.assertEqual(completed.stderr.count(" DERIVATION END "), 1)


if __name__ == "__main__":
    unittest.main()
