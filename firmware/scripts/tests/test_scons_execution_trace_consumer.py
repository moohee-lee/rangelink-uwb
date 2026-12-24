#!/usr/bin/env python3

from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(SCRIPT_DIR))

import scons_execution_trace_consumer as consumer  # noqa: E402
from scons_execution_trace import (  # noqa: E402
    _executable_authority_record,
    _immutable_root_record,
    _input_receipt,
    canonical_json_line,
)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class Schema3ConsumerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-schema3-consumer.")
        self.root = Path(self.temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.build = self.root / "build"
        self.build.mkdir(mode=0o700)
        self.build_ninja = self.build / "build.ninja"
        self.build_ninja.write_bytes(
            b"build project_elf_src_esp32.c: CUSTOM_COMMAND\n"
        )
        os.chmod(self.build_ninja, 0o600)
        self.compile_commands = self.build / "compile_commands.json"
        self.compile_commands.write_bytes(
            b'[{"file":"project_elf_src_esp32.c"}]\n'
        )
        os.chmod(self.compile_commands, 0o600)
        self.response_root = self.root / "scons-tmp"
        self.response_root.mkdir(mode=0o700)
        self.phase = self.root / "evidence"
        self.phase.mkdir(mode=0o700)
        self.evidence = self.phase / "scons-execution"
        self.evidence.mkdir(mode=0o700)
        (self.evidence / "responses").mkdir(mode=0o700)
        self.source = self.root / "main.o"
        self.source.write_bytes(b"linked-object")
        os.chmod(self.source, 0o600)
        self.output = self.build / "firmware.elf"
        self.output.write_bytes(b"linked-elf")
        os.chmod(self.output, 0o600)
        self.linker_map = self.build / "firmware.map"
        self.linker_map.write_text(f"LOAD {self.source}\n", encoding="utf-8")
        os.chmod(self.linker_map, 0o600)
        for name, value in (
            ("bootloader.bin", b"bootloader"),
            ("partitions.bin", b"\xff" * 0xC00),
            ("boot_app0.bin", b"boot-app0"),
            ("firmware.bin", b"firmware"),
        ):
            path = self.build / name
            path.write_bytes(value)
            os.chmod(path, 0o600)
        self.binding: dict[str, object] = {
            "buildContextSha256": "33" * 32,
            "buildEnvironmentSha256": "66" * 32,
            "imageRole": 1,
            "invocationNonce": "11" * 32,
            "releaseSpecSha256": "22" * 32,
            "sourceManifestSha256": "44" * 32,
            "toolchainManifestSha256": "55" * 32,
        }
        self.environment_sha256 = "66" * 32
        self.records = self._records()
        self._seal_trace(self.records)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _file_record(path: Path, *, role: str) -> dict[str, object]:
        status = path.stat()
        value = path.read_bytes()
        return {
            "device": status.st_dev, "inode": status.st_ino,
            "mode": stat.S_IMODE(status.st_mode), "mtimeNs": status.st_mtime_ns,
            "path": str(path), "role": role, "sha256": digest(value), "size": len(value),
        }

    @staticmethod
    def _input_record(path: Path) -> dict[str, object]:
        return _input_receipt(path, "fixture input", immutable_roots=())

    def _records(self) -> list[dict[str, object]]:
        command = (
            f"/usr/bin/cc -o {self.output} "
            f"-Wl,-Map={self.linker_map} {self.source}"
        )
        arguments = [
            "/usr/bin/cc",
            "-o",
            str(self.output),
            f"-Wl,-Map={self.linker_map}",
            str(self.source),
        ]
        action = {
            "actionId": "executor-00000-action-00", "actionSha256": "77" * 32,
            "actionType": "command", "callable": None,
            "displaySha256": digest(command.encode()), "prerequisitePaths": [],
            "toolKind": "linker",
        }
        projection = {
            "actions": [action], "effectiveSources": [str(self.source)],
            "sources": [str(self.source)], "targets": [str(self.output)],
        }
        plan_sha256 = digest(canonical_json_line(projection))
        output = self._file_record(self.output, role="elf")
        linker_map = self._file_record(self.linker_map, role="linkerMap")
        executable_roots = (Path("/usr/bin"), Path("/bin"))
        delegate = {
            "codeSha256": "bb" * 32,
            "module": "test_scons_execution_trace_consumer",
            "qualname": "fixture_spawn",
        }
        header = {
            **self.binding,
            "authorizedChildEnvironmentKeys": ["LANG"],
            "authorizedChildEnvironmentSha256": self.environment_sha256,
            "authorizedShells": [
                _executable_authority_record(
                    Path("/bin/sh"), "fixture shell", executable_roots
                )
            ],
            "authorizedTools": [
                _executable_authority_record(
                    Path("/usr/bin/cc"), "fixture tool", executable_roots
                )
            ],
            "buildRoot": str(self.build),
            "displacedEscape": {
                "codeSha256": "cc" * 32,
                "module": "test_scons_execution_trace_consumer",
                "qualname": "fixture_escape",
            },
            "displacedSpawn": delegate,
            "executableAuthorityRoots": [
                _immutable_root_record(path) for path in executable_roots
            ],
            "immutableInputRoots": [], "inputRoots": [str(self.root)], "kind": "header",
            "localEvidencePolicy": "owner-controlled-preproduction-nonsignable",
            "projectDirectory": str(self.root), "schema": 3,
            "temporaryDirectory": str(self.response_root),
        }
        plan = {**self.binding, **projection, "kind": "actionPlan", "planSha256": plan_sha256}
        display = {
            **self.binding, "actionId": action["actionId"], "actionOrdinal": 0,
            "actionType": "command", "arguments": arguments, "cwd": str(self.root),
            "displayId": 1, "displaySha256": digest(command.encode()),
            "effectiveSources": [str(self.source)], "kind": "display",
            "logicalCommandSha256": digest(command.encode()), "planSha256": plan_sha256,
            "response": None, "sources": [str(self.source)], "targets": [str(self.output)],
        }
        spawn = {
            **self.binding, "actionId": action["actionId"], "actionOrdinal": 0,
            "cleanupResponsePath": None, "compositeExecutables": [], "cwd": str(self.root),
            "displacedDelegate": delegate, "displayId": 1, "displaySources": [str(self.source)],
            "displayTargets": [str(self.output)], "effectiveSources": [str(self.source)],
            "environmentEntryCount": 1, "environmentSha256": self.environment_sha256,
            "escapedArgumentsSha256": digest(canonical_json_line(arguments)), "exception": False,
            "executionMode": "owned-direct-v1", "expandedArguments": arguments,
            "expandedDisplayId": None, "immediateOutputs": [output, linker_map], "kind": "spawn",
            "linkerLibraryBindings": [],
            "linkerMapLoads": [
                {"ordinal": 0, "path": str(self.source), "spelling": str(self.source)}
            ],
            "outputCandidates": [
                {"path": str(self.output), "role": "elf"},
                {"path": str(self.linker_map), "role": "linkerMap"},
            ],
            "outputTransitions": [], "planSha256": plan_sha256,
            "postDiscoveredInputs": [self._input_record(self.source)],
            "preInputs": [self._input_record(self.source)], "receiptValidationFailed": False,
            "resolvedShell": "/bin/sh", "resolvedTool": "/usr/bin/cc", "responseFiles": [],
            "returnStatus": 0, "shebang": None, "shell": "/bin/sh", "spawnId": 1,
            "tool": "/usr/bin/cc", "toolKind": "linker",
        }
        post = {
            **self.binding, "actionIds": [action["actionId"]], "displayIds": [1],
            "effectiveSources": [str(self.source)], "kind": "executorPostAction",
            "outputs": [output, linker_map], "planSha256": plan_sha256, "postId": 1,
            "sources": [str(self.source)], "spawnIds": [1], "targets": [str(self.output)],
        }
        return [header, plan, display, spawn, post]

    def _records_with_role_macro_compilers(
        self,
        *,
        sources: tuple[Path, ...] | None = None,
        macro_role: int | None = None,
    ) -> list[dict[str, object]]:
        """Add executed workspace compiler actions to the compact linker trace."""

        records = copy.deepcopy(self.records)
        selected_sources = sources or (
            self.root / "src/production_main.cpp",
            self.root
            / "managed_components/espressif__network_provisioning/src/manager.c",
        )
        role = int(self.binding["imageRole"]) if macro_role is None else macro_role
        for index, source in enumerate(selected_sources, start=2):
            source.parent.mkdir(parents=True, exist_ok=True)
            if not source.exists():
                source.write_bytes(b"fixture compiler source\n")
                os.chmod(source, 0o600)
            output = self.build / f"role-macro-{index}.o"
            output.write_bytes(f"object-{index}".encode("ascii"))
            os.chmod(output, 0o600)
            dependency = output.with_suffix(".d")
            dependency.write_text(f"{output}: {source}\n", encoding="utf-8")
            os.chmod(dependency, 0o600)

            arguments = [
                "/usr/bin/cc",
                "-MD",
                "-o",
                str(output),
                "-c",
                "-DRANGELINK_PRODUCTION=1",
                f"-DRANGELINK_OTA_IMAGE_ROLE={role}",
                str(source),
            ]
            command_sha256 = digest(" ".join(arguments).encode("utf-8"))
            action = {
                "actionId": f"executor-{index - 1:05d}-action-00",
                "actionSha256": f"{index + 7:02x}" * 32,
                "actionType": "command",
                "callable": None,
                "displaySha256": command_sha256,
                "prerequisitePaths": [],
                "toolKind": "compiler",
            }
            projection = {
                "actions": [action],
                "effectiveSources": [str(source)],
                "sources": [str(source)],
                "targets": [str(output)],
            }
            plan_sha256 = digest(canonical_json_line(projection))
            plan = {
                **self.binding,
                **projection,
                "kind": "actionPlan",
                "planSha256": plan_sha256,
            }
            display = {
                **self.binding,
                "actionId": action["actionId"],
                "actionOrdinal": 0,
                "actionType": "command",
                "arguments": arguments,
                "cwd": str(self.root),
                "displayId": index,
                "displaySha256": command_sha256,
                "effectiveSources": [str(source)],
                "kind": "display",
                "logicalCommandSha256": command_sha256,
                "planSha256": plan_sha256,
                "response": None,
                "sources": [str(source)],
                "targets": [str(output)],
            }
            source_receipt = self._input_record(source)
            object_receipt = self._file_record(output, role="object")
            dependency_receipt = self._file_record(dependency, role="dependency")
            dependency_receipt["dependencies"] = [source_receipt]
            post_dependency = self._file_record(dependency, role="dependency")
            post_dependency.update(
                {
                    "dependencyCount": 1,
                    "dependenciesSha256": digest(
                        canonical_json_line([source_receipt])
                    ),
                }
            )
            spawn = {
                **self.binding,
                "actionId": action["actionId"],
                "actionOrdinal": 0,
                "cleanupResponsePath": None,
                "compositeExecutables": [],
                "cwd": str(self.root),
                "displacedDelegate": copy.deepcopy(self.records[0]["displacedSpawn"]),
                "displayId": index,
                "displaySources": [str(source)],
                "displayTargets": [str(output)],
                "effectiveSources": [str(source)],
                "environmentEntryCount": 1,
                "environmentSha256": self.environment_sha256,
                "escapedArgumentsSha256": digest(canonical_json_line(arguments)),
                "exception": False,
                "executionMode": "owned-direct-v1",
                "expandedArguments": arguments,
                "expandedDisplayId": None,
                "immediateOutputs": [object_receipt, dependency_receipt],
                "kind": "spawn",
                "linkerLibraryBindings": [],
                "linkerMapLoads": [],
                "outputCandidates": [
                    {"path": str(output), "role": "object"},
                    {"path": str(dependency), "role": "dependency"},
                ],
                "outputTransitions": [],
                "planSha256": plan_sha256,
                "postDiscoveredInputs": [],
                "preInputs": [source_receipt],
                "receiptValidationFailed": False,
                "resolvedShell": "/bin/sh",
                "resolvedTool": "/usr/bin/cc",
                "responseFiles": [],
                "returnStatus": 0,
                "shebang": None,
                "shell": "/bin/sh",
                "spawnId": index,
                "tool": "/usr/bin/cc",
                "toolKind": "compiler",
            }
            post = {
                **self.binding,
                "actionIds": [action["actionId"]],
                "displayIds": [index],
                "effectiveSources": [str(source)],
                "kind": "executorPostAction",
                "outputs": [object_receipt, post_dependency],
                "planSha256": plan_sha256,
                "postId": index,
                "sources": [str(source)],
                "spawnIds": [index],
                "targets": [str(output)],
            }
            records.extend((plan, display, spawn, post))
        return records

    def _seal_trace(
        self,
        records: list[dict[str, object]],
        *,
        binding: dict[str, object] | None = None,
    ) -> None:
        authority = self.binding if binding is None else binding
        prefix = b"".join(canonical_json_line(item) for item in records)
        trailer = {
            **authority, "chainSha256": digest(prefix),
            "displayCount": sum(item.get("kind") == "display" for item in records),
            "functionCount": 0, "kind": "trailer",
            "postCount": sum(item.get("kind") == "executorPostAction" for item in records),
            "recordCountBeforeTrailer": len(records), "schema": 3,
            "spawnCount": sum(item.get("kind") == "spawn" for item in records),
        }
        trace = prefix + canonical_json_line(trailer)
        (self.evidence / "scons-execution.jsonl").write_bytes(trace)
        os.chmod(self.evidence / "scons-execution.jsonl", 0o600)
        marker = {
            **authority, "chainSha256": trailer["chainSha256"],
            "recordCount": len(records) + 1, "schema": 3,
            "signingPolicy": "owner-controlled-preproduction-nonsignable",
            "traceSha256": digest(trace), "traceSize": len(trace),
        }
        (self.evidence / "complete.json").write_bytes(canonical_json_line(marker))
        os.chmod(self.evidence / "complete.json", 0o600)
        self.marker = marker

    @staticmethod
    def _phase_file_record(path: Path) -> dict[str, object]:
        status = path.stat()
        value = path.read_bytes()
        return {
            "device": status.st_dev,
            "inode": status.st_ino,
            "mode": stat.S_IMODE(status.st_mode),
            "mtimeNs": status.st_mtime_ns,
            "path": str(path),
            "sha256": digest(value),
            "size": len(value),
            "uid": status.st_uid,
        }

    @classmethod
    def _phase_tree_records(cls, root: Path) -> list[dict[str, object]]:
        records: list[dict[str, object]] = []
        for path in sorted(
            (item for item in root.rglob("*") if item.is_file()),
            key=lambda item: os.fsencode(item.relative_to(root).as_posix()),
        ):
            record = cls._phase_file_record(path)
            record["relativePath"] = path.relative_to(root).as_posix()
            records.append(record)
        return records

    def _seal_phase(
        self,
        *,
        duplicate_configuration: bool = False,
        configuration_graph: str | None = None,
        corrupt_projection_receipt: bool = False,
        role_macro_sources: tuple[Path, ...] | None = None,
    ) -> None:
        selected_role_macro_sources = role_macro_sources or (
            self.root / "src/production_main.cpp",
            self.root
            / "managed_components/espressif__network_provisioning/src/manager.c",
        )
        phase_records = self._records_with_role_macro_compilers(
            sources=selected_role_macro_sources
        )
        self._seal_trace(phase_records)
        allowed_project_sources = tuple(
            relative
            for source in selected_role_macro_sources
            for relative in (source.relative_to(self.root).as_posix(),)
            if relative.startswith(("src/", "lib/"))
        )
        trace = self._validate(
            allowed_role_translation_units=allowed_project_sources
        )
        flash_plan = [
            {
                "image": self._phase_file_record(self.build / name),
                "offset": offset,
            }
            for offset, name in (
                ("0x1000", "bootloader.bin"),
                ("0x10000", "partitions.bin"),
                ("0x18000", "boot_app0.bin"),
                ("0x30000", "firmware.bin"),
            )
        ]
        action_plan = "88" * 32
        graph = "aa" * 32
        configuration_inventory = self._phase_tree_records(self.build)
        configuration_inventory = [
            item
            for item in configuration_inventory
            if item["relativePath"] in {"build.ninja", "compile_commands.json"}
        ]
        if corrupt_projection_receipt:
            configuration_inventory[0] = {
                **configuration_inventory[0],
                "sha256": "ee" * 32,
            }
        configuration = {
            **self.binding,
            "buildInventory": configuration_inventory,
            "buildInventorySha256": digest(
                canonical_json_line(configuration_inventory)
            ),
            "graphExecutorCount": 1,
            "graphSha256": graph if configuration_graph is None else configuration_graph,
            "kind": "configurationComplete",
            "processDelayedActionsCount": 1,
            "productionSignable": False,
            "suppressedActions": {
                "factory": 1,
                "maxUpload": 1,
                "metrics": 1,
                "sizeDependency": 1,
            },
        }
        terminal_inventory = self._phase_tree_records(self.build)
        inventory = digest(canonical_json_line(terminal_inventory))
        header = {
            **self.binding,
            "kind": "header",
            "localEvidencePolicy": "owner-controlled-preproduction-nonsignable",
            "productionSignable": False,
            "schema": 1,
        }
        barrier = {
            **self.binding,
            "actionPlanSha256": action_plan,
            "buildInventoryCount": len(terminal_inventory),
            "buildInventorySha256": inventory,
            "flashPlan": flash_plan,
            "graphSha256": graph,
            "kind": "terminalBarrier",
            "outputCount": trace.output_count,
            "outputManifestSha256": trace.output_manifest_sha256,
            "productionSignable": False,
            "traceMarker": self.marker,
            "traceMarkerFile": self._phase_file_record(self.evidence / "complete.json"),
        }
        records = [header, configuration]
        if duplicate_configuration:
            records.append(copy.deepcopy(configuration))
        records.append(barrier)
        prefix = b"".join(canonical_json_line(item) for item in records)
        trailer = {
            **self.binding,
            "actionPlanSha256": action_plan,
            "buildInventorySha256": inventory,
            "chainSha256": digest(prefix),
            "graphSha256": graph,
            "kind": "trailer",
            "outputManifestSha256": trace.output_manifest_sha256,
            "productionSignable": False,
            "recordCountBeforeTrailer": len(records),
        }
        receipt = prefix + canonical_json_line(trailer)
        receipt_path = self.phase / "production-scons-phase.jsonl"
        receipt_path.write_bytes(receipt)
        os.chmod(receipt_path, 0o600)
        phase_marker = {
            **self.binding,
            "chainSha256": digest(prefix),
            "productionSignable": False,
            "receiptSha256": digest(receipt),
            "receiptSize": len(receipt),
            "schema": 1,
        }
        phase_marker_path = self.phase / "production-scons-phase-complete.json"
        phase_marker_path.write_bytes(canonical_json_line(phase_marker))
        os.chmod(phase_marker_path, 0o600)
        terminal = {
            **self.binding,
            "actionPlanSha256": action_plan,
            "buildInventorySha256": inventory,
            "flashPlan": flash_plan,
            "graphSha256": graph,
            "phaseMarker": phase_marker,
            "productionSignable": False,
            "schema": 1,
            "traceMarker": self.marker,
        }
        terminal_path = self.phase / "production-scons-terminal.json"
        terminal_path.write_bytes(canonical_json_line(terminal))
        os.chmod(terminal_path, 0o600)

    def _validate(
        self,
        *,
        expected_binding: dict[str, object] | None = None,
        environment_sha256: str | None = None,
        environment_keys: tuple[str, ...] = ("LANG",),
        source_roots: tuple[Path, ...] | None = None,
        allowed_role_translation_units: tuple[str, ...] = (),
        required_role_translation_units: tuple[str, ...] = (),
        forbidden_role_translation_units: tuple[str, ...] = (),
    ) -> consumer.SconsExecutionTraceSummary:
        return consumer.validate_scons_execution_trace(
            self.evidence,
            expected_binding=self.binding if expected_binding is None else expected_binding,
            build_root=self.build,
            action_cwd=self.root, response_source_root=self.response_root,
            expected_firmware_elf=self.output, allowed_function_actions={},
            allowed_tool_roots=(Path("/usr/bin"), Path("/bin")),
            allowed_source_roots=(self.root,) if source_roots is None else source_roots,
            allowed_immutable_source_roots=(),
            allowed_spawn_environment_keys=environment_keys,
            allowed_spawn_environment_sha256=(
                self.environment_sha256
                if environment_sha256 is None
                else environment_sha256,
            ),
            allowed_spawn_delegates={
                (
                    "test_scons_execution_trace_consumer",
                    "fixture_spawn",
                ): "bb" * 32,
                (
                    "test_scons_execution_trace_consumer",
                    "fixture_escape",
                ): "cc" * 32,
            },
            allowed_role_translation_units=allowed_role_translation_units,
            required_role_translation_units=required_role_translation_units,
            forbidden_role_translation_units=forbidden_role_translation_units,
        )

    def _validate_phase(
        self,
        *,
        allowed_role_translation_units: tuple[str, ...] = (
            "src/production_main.cpp",
        ),
        required_role_translation_units: tuple[str, ...] = (
            "src/production_main.cpp",
            "managed_components/espressif__network_provisioning/src/manager.c",
        ),
        forbidden_role_translation_units: tuple[str, ...] = (),
    ) -> consumer.ProductionSconsPhaseSummary:
        return consumer.validate_production_scons_phase(
            self.phase,
            expected_binding=self.binding,
            build_root=self.build,
            action_cwd=self.root,
            expected_firmware_elf=self.output,
            expected_boot_app0=self.build / "boot_app0.bin",
            expected_input_roots=(self.root,),
            expected_immutable_input_roots=(),
            expected_executable_roots=(Path("/usr/bin"), Path("/bin")),
            expected_temporary_directory=self.response_root,
            expected_environment_keys=("LANG",),
            expected_environment_sha256=self.environment_sha256,
            expected_spawn_delegates={
                (
                    "test_scons_execution_trace_consumer",
                    "fixture_spawn",
                ): "bb" * 32,
                (
                    "test_scons_execution_trace_consumer",
                    "fixture_escape",
                ): "cc" * 32,
            },
            allowed_role_translation_units=allowed_role_translation_units,
            required_role_translation_units=required_role_translation_units,
            forbidden_role_translation_units=forbidden_role_translation_units,
        )

    def _response_records(
        self, *, nested: bool = False
    ) -> tuple[list[dict[str, object]], Path]:
        records = copy.deepcopy(self.records)
        display_index = next(
            index for index, item in enumerate(records) if item["kind"] == "display"
        )
        spawn_index = next(
            index for index, item in enumerate(records) if item["kind"] == "spawn"
        )
        display = records[display_index]
        semantic_arguments = list(records[spawn_index]["expandedArguments"])
        nested_path = self.build / "nested-linker.rsp"
        if nested:
            nested_value = (
                f"-Wl,-Map={self.linker_map} {self.source}\n"
            ).encode("utf-8")
            nested_path.write_bytes(nested_value)
            os.chmod(nested_path, 0o600)
            display_arguments = [
                "/usr/bin/cc",
                "-o",
                str(self.output),
                f"@{nested_path}",
            ]
            display["arguments"] = display_arguments
            logical = " ".join(display_arguments)
            display["logicalCommandSha256"] = digest(logical.encode("utf-8"))
            plan = next(item for item in records if item["kind"] == "actionPlan")
            plan["actions"][0]["displaySha256"] = display["logicalCommandSha256"]
            projection = {
                "actions": plan["actions"],
                "effectiveSources": plan["effectiveSources"],
                "sources": plan["sources"],
                "targets": plan["targets"],
            }
            plan_sha256 = digest(canonical_json_line(projection))
            plan["planSha256"] = plan_sha256
            for item in records:
                if item["kind"] in {"display", "spawn", "executorPostAction"}:
                    item["planSha256"] = plan_sha256
            response_value = (
                f"-o {self.output} @{nested_path}\n"
            ).encode("utf-8")
        else:
            nested_value = None
            response_value = (
                " ".join(str(item) for item in semantic_arguments[1:]) + "\n"
            ).encode("utf-8")
        response_source = self.response_root / "linker.rsp"
        response_source.write_bytes(response_value)
        os.chmod(response_source, 0o600)
        response_status = response_source.stat()
        display["response"] = {
            "mtimeNs": response_status.st_mtime_ns,
            "path": str(response_source),
            "sha256": digest(response_value),
            "size": len(response_value),
        }
        expanded_display = copy.deepcopy(display)
        expanded_display["displayId"] = 2
        expanded_display["arguments"] = ["/usr/bin/cc", f"@{response_source}"]
        expanded_display["expandedArguments"] = display["arguments"]
        expanded_display["expandedDisplayId"] = 1
        expanded_display["logicalCommandSha256"] = digest(
            f"/usr/bin/cc @{response_source}".encode("utf-8")
        )
        expanded_display["displaySha256"] = expanded_display[
            "logicalCommandSha256"
        ]
        expanded_display["response"] = None
        records.insert(spawn_index, expanded_display)
        spawn_index += 1
        spawn = records[spawn_index]
        spawn["displayId"] = 2
        spawn["expandedDisplayId"] = 1
        spawn["decodedArguments"] = expanded_display["arguments"]
        captures = [
            {
                "captureName": "spawn-000001-000.rsp",
                "depth": 0,
                "mtimeNs": response_status.st_mtime_ns,
                "path": str(response_source),
                "private": True,
                "sha256": digest(response_value),
                "size": len(response_value),
            }
        ]
        (self.evidence / "responses" / "spawn-000001-000.rsp").write_bytes(
            response_value
        )
        os.chmod(self.evidence / "responses" / "spawn-000001-000.rsp", 0o600)
        if nested:
            assert nested_value is not None
            nested_status = nested_path.stat()
            captures.append(
                {
                    "captureName": "spawn-000001-001.rsp",
                    "depth": 1,
                    "mtimeNs": nested_status.st_mtime_ns,
                    "path": str(nested_path),
                    "private": False,
                    "sha256": digest(nested_value),
                    "size": len(nested_value),
                }
            )
            nested_capture = self.evidence / "responses" / "spawn-000001-001.rsp"
            nested_capture.write_bytes(nested_value)
            os.chmod(nested_capture, 0o600)
        spawn["responseFiles"] = captures
        cleanup = copy.deepcopy(spawn)
        cleanup.update(
            {
                "cleanupResponsePath": str(response_source),
                "compositeExecutables": [],
                "decodedArguments": ["rm", str(response_source)],
                "escapedArgumentsSha256": digest(
                    canonical_json_line(["rm", str(response_source)])
                ),
                "executionMode": "owned-unlink-v1",
                "expandedArguments": ["rm", str(response_source)],
                "immediateOutputs": [],
                "linkerLibraryBindings": [],
                "linkerMapLoads": [],
                "outputCandidates": [],
                "outputTransitions": [],
                "postDiscoveredInputs": [],
                "preInputs": [],
                "resolvedTool": "rm",
                "responseFiles": [],
                "shebang": None,
                "spawnId": 2,
                "tool": "rm",
                "toolKind": None,
            }
        )
        records.insert(spawn_index + 1, cleanup)
        post = next(item for item in records if item["kind"] == "executorPostAction")
        post["displayIds"] = [1, 2]
        post["spawnIds"] = [1, 2]
        response_source.unlink()
        return records, nested_path

    def _out_of_order_parallel_records(self) -> list[dict[str, object]]:
        """Build two independent plans whose second SPAWN completes first."""

        first = copy.deepcopy(self.records)
        header, first_plan, first_display, first_spawn, first_post = first
        second_source = self.root / "second.o"
        second_source.write_bytes(b"second-linked-object")
        os.chmod(second_source, 0o600)
        second_output = self.build / "second.elf"
        second_output.write_bytes(b"second-linked-elf")
        os.chmod(second_output, 0o600)
        second_map = self.build / "second.map"
        second_map.write_text(f"LOAD {second_source}\n", encoding="utf-8")
        os.chmod(second_map, 0o600)

        second_arguments = [
            "/usr/bin/cc",
            "-o",
            str(second_output),
            f"-Wl,-Map={second_map}",
            str(second_source),
        ]
        second_command_sha256 = digest(" ".join(second_arguments).encode())
        second_action = copy.deepcopy(first_plan["actions"][0])
        second_action.update(
            {
                "actionId": "executor-00001-action-00",
                "actionSha256": "dd" * 32,
                "displaySha256": second_command_sha256,
            }
        )
        second_projection = {
            "actions": [second_action],
            "effectiveSources": [str(second_source)],
            "sources": [str(second_source)],
            "targets": [str(second_output)],
        }
        second_plan_sha256 = digest(canonical_json_line(second_projection))
        second_plan = {
            **self.binding,
            **second_projection,
            "kind": "actionPlan",
            "planSha256": second_plan_sha256,
        }
        second_display = copy.deepcopy(first_display)
        second_display.update(
            {
                "actionId": second_action["actionId"],
                "arguments": second_arguments,
                "displayId": 2,
                "displaySha256": second_command_sha256,
                "effectiveSources": [str(second_source)],
                "logicalCommandSha256": second_command_sha256,
                "planSha256": second_plan_sha256,
                "sources": [str(second_source)],
                "targets": [str(second_output)],
            }
        )
        second_output_record = self._file_record(second_output, role="elf")
        second_map_record = self._file_record(second_map, role="linkerMap")
        second_spawn = copy.deepcopy(first_spawn)
        second_spawn.update(
            {
                "actionId": second_action["actionId"],
                "displayId": 2,
                "displaySources": [str(second_source)],
                "displayTargets": [str(second_output)],
                "effectiveSources": [str(second_source)],
                "escapedArgumentsSha256": digest(
                    canonical_json_line(second_arguments)
                ),
                "expandedArguments": second_arguments,
                "immediateOutputs": [second_output_record, second_map_record],
                "linkerMapLoads": [
                    {
                        "ordinal": 0,
                        "path": str(second_source),
                        "spelling": str(second_source),
                    }
                ],
                "outputCandidates": [
                    {"path": str(second_output), "role": "elf"},
                    {"path": str(second_map), "role": "linkerMap"},
                ],
                "planSha256": second_plan_sha256,
                "postDiscoveredInputs": [self._input_record(second_source)],
                "preInputs": [self._input_record(second_source)],
                "spawnId": 2,
            }
        )
        second_post = copy.deepcopy(first_post)
        second_post.update(
            {
                "actionIds": [second_action["actionId"]],
                "displayIds": [2],
                "effectiveSources": [str(second_source)],
                "outputs": [second_output_record, second_map_record],
                "planSha256": second_plan_sha256,
                "postId": 1,
                "sources": [str(second_source)],
                "spawnIds": [2],
                "targets": [str(second_output)],
            }
        )
        first_post["postId"] = 2
        return [
            header,
            first_plan,
            first_display,
            second_plan,
            second_display,
            second_spawn,
            second_post,
            first_spawn,
            first_post,
        ]

    def test_compact_schema3_trace_is_streamed_and_accepted(self) -> None:
        original = consumer._read_regular

        def guarded(path: Path, label: str, maximum: int, *, private: bool):
            if path.name == "scons-execution.jsonl":
                raise AssertionError("trace must be streamed")
            return original(path, label, maximum, private=private)

        with mock.patch.object(consumer, "_read_regular", side_effect=guarded):
            summary = self._validate()
        self.assertEqual((summary.record_count, summary.spawn_count), (6, 1))
        self.assertEqual(summary.final_elf_sha256, digest(b"linked-elf"))

    def test_executed_workspace_compilers_bind_role_macros_and_coverage(self) -> None:
        records = self._records_with_role_macro_compilers()
        self._seal_trace(records)
        summary = self._validate(
            allowed_role_translation_units=("src/production_main.cpp",)
        )
        expected_sources = sorted(
            (
                str(self.root / "src/production_main.cpp"),
                str(
                    self.root
                    / "managed_components/espressif__network_provisioning/src/manager.c"
                ),
            )
        )
        self.assertEqual(summary.role_macro_compiler_action_count, 2)
        self.assertEqual(summary.role_macro_translation_unit_count, 2)
        self.assertEqual(summary.required_role_macro_translation_unit_count, 2)
        self.assertEqual(
            summary.role_macro_translation_unit_set_sha256,
            digest(
                canonical_json_line(
                    sorted(
                        digest(os.fsencode(source)) for source in expected_sources
                    )
                )
            ),
        )

    def test_executed_compiler_trace_owns_role_translation_unit_gate(self) -> None:
        required = (
            "src/production_main.cpp",
            "managed_components/espressif__network_provisioning/src/manager.c",
        )
        records = self._records_with_role_macro_compilers()
        self._seal_trace(records)
        summary = self._validate(
            required_role_translation_units=required,
            allowed_role_translation_units=("src/production_main.cpp",),
        )
        self.assertEqual(summary.executed_workspace_translation_unit_count, 2)
        self.assertEqual(summary.required_role_translation_unit_count, 2)
        self.assertEqual(summary.forbidden_role_translation_unit_count, 0)
        self.assertEqual(
            summary.executed_workspace_translation_unit_set_sha256,
            digest(canonical_json_line(sorted(required))),
        )
        self.assertEqual(
            summary.required_role_translation_unit_set_sha256,
            digest(canonical_json_line(sorted(required))),
        )

        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "omits required translation units",
        ):
            self._validate(
                required_role_translation_units=(
                    *required,
                    "lib/rangelink_production/src/required.cpp",
                )
            )

        forbidden = "lib/rangelink_production/src/forbidden.cpp"
        forbidden_records = self._records_with_role_macro_compilers(
            sources=(
                self.root / required[0],
                self.root / required[1],
                self.root / forbidden,
            )
        )
        self._seal_trace(forbidden_records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "contains forbidden cross-role translation units",
        ):
            self._validate(
                required_role_translation_units=required,
                allowed_role_translation_units=("src/production_main.cpp",),
                forbidden_role_translation_units=(forbidden,),
            )

        allowed_production = (
            "lib/rangelink_production/src/common.cpp",
        )
        allowed_project = ("src/production_main.cpp", *allowed_production)
        production_source = self.root / allowed_production[0]
        production_records = self._records_with_role_macro_compilers(
            sources=(
                self.root / required[0],
                self.root / required[1],
                production_source,
            )
        )
        self._seal_trace(production_records)
        production_summary = self._validate(
            required_role_translation_units=required,
            allowed_role_translation_units=allowed_project,
        )
        self.assertEqual(
            production_summary.production_library_translation_unit_count,
            1,
        )
        self.assertEqual(
            production_summary.production_library_translation_unit_set_sha256,
            digest(canonical_json_line(list(allowed_production))),
        )
        self.assertEqual(
            production_summary.project_owned_translation_unit_count,
            len(allowed_project),
        )
        self.assertEqual(
            production_summary.project_owned_translation_unit_set_sha256,
            digest(canonical_json_line(sorted(allowed_project))),
        )

        for unexpected in (
            "src/unclassified-extra.cpp",
            "lib/rangelink_core/src/unclassified-extra.cpp",
            "lib/rangelink_production/src/unclassified-extra.cpp",
            "lib/evil/src/unclassified-extra.cpp",
        ):
            with self.subTest(unexpected=unexpected):
                extra_records = self._records_with_role_macro_compilers(
                    sources=(
                        self.root / required[0],
                        self.root / required[1],
                        production_source,
                        self.root / unexpected,
                    )
                )
                self._seal_trace(extra_records)
                with self.assertRaisesRegex(
                    consumer.SconsExecutionTraceValidationError,
                    "project-owned translation-unit census differs",
                ):
                    self._validate(
                        required_role_translation_units=required,
                        allowed_role_translation_units=allowed_project,
                    )

        missing_records = self._records_with_role_macro_compilers()
        self._seal_trace(missing_records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "project-owned translation-unit census differs",
        ):
            self._validate(
                required_role_translation_units=required,
                allowed_role_translation_units=allowed_project,
            )

    def test_role_translation_unit_domain_is_exactly_action_cwd_relative(
        self,
    ) -> None:
        role_source = (
            "lib/rangelink_production/src/"
            "platform_role1_migration_transport.cpp"
        )
        records = self._records_with_role_macro_compilers(
            sources=(
                self.root / "src/production_main.cpp",
                self.root
                / "managed_components/espressif__network_provisioning/src/manager.c",
                self.root / role_source,
            )
        )
        self._seal_trace(records)
        summary = self._validate(
            required_role_translation_units=(role_source,),
            allowed_role_translation_units=("src/production_main.cpp", role_source),
        )
        self.assertEqual(summary.executed_workspace_translation_unit_count, 3)
        self.assertEqual(summary.required_role_translation_unit_count, 1)
        self.assertEqual(
            summary.required_role_translation_unit_set_sha256,
            digest(canonical_json_line([role_source])),
        )

        # `action_cwd` is the firmware project directory.  A repository-root
        # spelling is a different authority, not a permissive alias.
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "omits required translation units",
        ):
            self._validate(
                required_role_translation_units=(f"firmware/{role_source}",),
                allowed_role_translation_units=("src/production_main.cpp", role_source),
            )

    def test_project_source_snapshot_alias_cannot_escape_the_exact_census(
        self,
    ) -> None:
        temporary_snapshot = tempfile.TemporaryDirectory(
            prefix="rangelink-source-alias.", dir=self.root.parent
        )
        self.addCleanup(temporary_snapshot.cleanup)
        snapshot_root = Path(temporary_snapshot.name)
        aliased_project = snapshot_root / self.root.name
        aliased_source = aliased_project / "src/production_main.cpp"
        records = self._records_with_role_macro_compilers(
            sources=(
                aliased_source,
                self.root
                / "managed_components/espressif__network_provisioning/src/manager.c",
            )
        )
        header = records[0]
        self.assertEqual(header["kind"], "header")
        header["inputRoots"] = [str(self.root), str(snapshot_root)]
        self._seal_trace(records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "aliases the sealed project src/lib tree outside action_cwd",
        ):
            self._validate(
                source_roots=(self.root, snapshot_root),
                allowed_role_translation_units=("src/production_main.cpp",),
            )

    def test_role_translation_unit_authority_rejects_aliases_and_duplicates(
        self,
    ) -> None:
        records = self._records_with_role_macro_compilers()
        self._seal_trace(records)
        for authority in (
            ("src/../src/production_main.cpp",),
            ("/src/production_main.cpp",),
            ("src\\production_main.cpp",),
            ("src/production_main.cpp", "src/production_main.cpp"),
            ("lib/rangelink_production/src/../src/alias.cpp",),
        ):
            with self.subTest(authority=authority), self.assertRaises(
                consumer.SconsExecutionTraceValidationError
            ):
                self._validate(required_role_translation_units=authority)

        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "escapes the exact src/lib roots",
        ):
            self._validate(
                allowed_role_translation_units=(
                    "managed_components/attacker/src/alias.cpp",
                )
            )

        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "authorities overlap",
        ):
            self._validate(
                required_role_translation_units=("src/production_main.cpp",),
                forbidden_role_translation_units=("src/production_main.cpp",),
            )

        duplicate_source = self.root / "src/production_main.cpp"
        duplicate_records = self._records_with_role_macro_compilers(
            sources=(
                duplicate_source,
                self.root
                / "managed_components/espressif__network_provisioning/src/manager.c",
                duplicate_source,
            )
        )
        self._seal_trace(duplicate_records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "repeats a workspace translation unit",
        ):
            self._validate()

    def test_executed_workspace_compiler_role_macro_attacks_are_rejected(self) -> None:
        valid = self._records_with_role_macro_compilers()
        compiler_index = next(
            index
            for index, item in enumerate(valid)
            if item.get("kind") == "spawn" and item.get("toolKind") == "compiler"
        )

        def replace(arguments: list[str], old: str, replacement: list[str]) -> None:
            position = arguments.index(old)
            arguments[position : position + 1] = replacement

        mutations = {
            "missing production": lambda arguments: arguments.remove(
                "-DRANGELINK_PRODUCTION=1"
            ),
            "duplicate production": lambda arguments: arguments.append(
                "-DRANGELINK_PRODUCTION=1"
            ),
            "conflicting production": lambda arguments: replace(
                arguments,
                "-DRANGELINK_PRODUCTION=1",
                ["-DRANGELINK_PRODUCTION=0"],
            ),
            "split production": lambda arguments: replace(
                arguments,
                "-DRANGELINK_PRODUCTION=1",
                ["-D", "RANGELINK_PRODUCTION=1"],
            ),
            "production undefine": lambda arguments: arguments.append(
                "-URANGELINK_PRODUCTION"
            ),
            "forwarded production duplicate": lambda arguments: arguments.append(
                "-Wp,-DRANGELINK_PRODUCTION=1"
            ),
            "conflicting image role": lambda arguments: replace(
                arguments,
                "-DRANGELINK_OTA_IMAGE_ROLE=1",
                ["-DRANGELINK_OTA_IMAGE_ROLE=2"],
            ),
            "split image role": lambda arguments: replace(
                arguments,
                "-DRANGELINK_OTA_IMAGE_ROLE=1",
                ["-D", "RANGELINK_OTA_IMAGE_ROLE=1"],
            ),
            "image role undefine": lambda arguments: arguments.extend(
                ["-U", "RANGELINK_OTA_IMAGE_ROLE"]
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                records = copy.deepcopy(valid)
                arguments = records[compiler_index]["expandedArguments"]
                assert isinstance(arguments, list)
                mutate(arguments)
                self._seal_trace(records)
                with self.assertRaisesRegex(
                    consumer.SconsExecutionTraceValidationError,
                    "executed compiler RANGELINK_",
                ):
                    self._validate()

    def test_executed_role_macro_uses_external_image_role_authority(self) -> None:
        for image_role in (2, 3):
            with self.subTest(accepted_role=image_role):
                role_binding = {**self.binding, "imageRole": image_role}
                records = self._records_with_role_macro_compilers(
                    macro_role=image_role
                )
                for record in records:
                    record["imageRole"] = image_role
                self._seal_trace(records, binding=role_binding)
                self.assertEqual(
                    self._validate(
                        expected_binding=role_binding,
                        allowed_role_translation_units=(
                            "src/production_main.cpp",
                        ),
                    ).role_macro_compiler_action_count,
                    2,
                )

        role_two_binding = {**self.binding, "imageRole": 2}
        records = self._records_with_role_macro_compilers(macro_role=1)
        for record in records:
            record["imageRole"] = 2
        self._seal_trace(records, binding=role_two_binding)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "RANGELINK_OTA_IMAGE_ROLE authority",
        ):
            self._validate(expected_binding=role_two_binding)

    def test_output_mutation_after_terminal_receipt_is_rejected(self) -> None:
        self.output.write_bytes(b"mutated")
        with self.assertRaisesRegex(consumer.SconsExecutionTraceValidationError, "receipt"):
            self._validate()

    def test_legacy_display_payload_is_rejected_even_when_resealed(self) -> None:
        records = copy.deepcopy(self.records)
        next(item for item in records if item["kind"] == "display")["logicalCommand"] = "/usr/bin/cc"
        self._seal_trace(records)
        with self.assertRaisesRegex(consumer.SconsExecutionTraceValidationError, "display.*schema"):
            self._validate()

    def test_duplicate_spawn_id_is_rejected_even_when_resealed(self) -> None:
        records = copy.deepcopy(self.records)
        records.insert(-1, copy.deepcopy(next(item for item in records if item["kind"] == "spawn")))
        self._seal_trace(records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "repeats a spawn ID"
        ):
            self._validate()

    def test_parallel_spawn_completion_may_be_out_of_id_order(self) -> None:
        records = self._out_of_order_parallel_records()
        self._seal_trace(records)
        summary = self._validate()
        self.assertEqual((summary.spawn_count, summary.post_count), (2, 2))

    def test_parallel_spawn_id_gap_is_rejected_after_streaming_eviction(self) -> None:
        records = self._out_of_order_parallel_records()
        first_spawn = next(
            item
            for item in records
            if item["kind"] == "spawn" and item["spawnId"] == 1
        )
        first_spawn["spawnId"] = 3
        first_post = next(
            item
            for item in records
            if item["kind"] == "executorPostAction" and item["postId"] == 2
        )
        first_post["spawnIds"] = [3]
        self._seal_trace(records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "spawn ID census is not contiguous",
        ):
            self._validate()

    def test_spawn_id_above_record_bound_is_rejected_before_indexing(self) -> None:
        records = copy.deepcopy(self.records)
        spawn = next(item for item in records if item["kind"] == "spawn")
        spawn["spawnId"] = consumer.MAX_RECORDS + 1
        post = next(
            item for item in records if item["kind"] == "executorPostAction"
        )
        post["spawnIds"] = [consumer.MAX_RECORDS + 1]
        self._seal_trace(records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "spawn ID exceeds the trace record bound",
        ):
            self._validate()

    def test_spawn_authority_diagnostic_names_only_mismatched_fields(self) -> None:
        spawn_index = next(
            index for index, item in enumerate(self.records) if item["kind"] == "spawn"
        )
        for field, value, diagnostic in (
            ("cwd", str(self.root / "not-authorized"), "cwd"),
            ("environmentSha256", "ee" * 32, "environment"),
            ("exception", True, "exception"),
        ):
            with self.subTest(field=field):
                records = copy.deepcopy(self.records)
                records[spawn_index][field] = value
                self._seal_trace(records)
                with self.assertRaisesRegex(
                    consumer.SconsExecutionTraceValidationError,
                    rf"spawn differs from its authority \({diagnostic}\)$",
                ):
                    self._validate()

    def test_missing_completion_marker_is_rejected(self) -> None:
        (self.evidence / "complete.json").unlink()
        with self.assertRaises(consumer.SconsExecutionTraceValidationError):
            self._validate()

    def test_terminal_phase_and_flash_plan_are_streamed_and_bound(self) -> None:
        self._seal_phase()
        original = consumer._read_regular

        def guarded(path: Path, label: str, maximum: int, *, private: bool):
            if path.suffix == ".jsonl":
                raise AssertionError("JSONL evidence must be streamed")
            return original(path, label, maximum, private=private)

        with mock.patch.object(consumer, "_read_regular", side_effect=guarded):
            summary = self._validate_phase()
        self.assertEqual(summary.trace.trace_size, self.marker["traceSize"])
        self.assertEqual(summary.trace.role_macro_compiler_action_count, 2)
        self.assertEqual(summary.trace.role_macro_translation_unit_count, 2)
        self.assertEqual(
            summary.trace.required_role_macro_translation_unit_count, 2
        )
        self.assertEqual(
            summary.trace.required_role_translation_unit_count, 2
        )
        self.assertEqual(
            summary.trace.executed_workspace_translation_unit_count, 2
        )
        self.assertEqual(
            [item["offset"] for item in summary.flash_plan],
            ["0x1000", "0x10000", "0x18000", "0x30000"],
        )
        self.assertEqual(
            summary.static_projection,
            consumer.ValidatedStaticProjectionAuthority(
                build_ninja_sha256=digest(self.build_ninja.read_bytes()),
                build_ninja_size=self.build_ninja.stat().st_size,
                compile_commands_sha256=digest(self.compile_commands.read_bytes()),
                compile_commands_size=self.compile_commands.stat().st_size,
                pinned_project_elf_trace_reference_count=0,
            ),
        )

    def test_phase_rejects_missing_required_role_macro_translation_units(self) -> None:
        self._seal_phase(role_macro_sources=(self.root / "src/unrelated.c",))
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "project-owned translation-unit census differs",
        ):
            self._validate_phase(required_role_translation_units=())

    def test_phase_uses_executed_trace_for_role_translation_unit_isolation(
        self,
    ) -> None:
        self._seal_phase()
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "omits required translation units",
        ):
            self._validate_phase(
                required_role_translation_units=(
                    "src/production_main.cpp",
                    "managed_components/espressif__network_provisioning/src/manager.c",
                    "lib/rangelink_production/src/missing.cpp",
                )
            )
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "contains forbidden cross-role translation units",
        ):
            self._validate_phase(
                allowed_role_translation_units=(),
                required_role_translation_units=(),
                forbidden_role_translation_units=(
                    "src/production_main.cpp",
                )
            )

    def test_phase_requires_exactly_one_configuration_complete(self) -> None:
        self._seal_phase(duplicate_configuration=True)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "exactly one ordered configurationComplete",
        ):
            self._validate_phase()

    def test_phase_binds_configuration_graph_and_projection_to_terminal(self) -> None:
        for kwargs, diagnostic in (
            ({"configuration_graph": "bb" * 32}, "terminal binding"),
            ({"corrupt_projection_receipt": True}, "unchanged terminal subset"),
        ):
            with self.subTest(kwargs=kwargs):
                self._seal_phase(**kwargs)
                with self.assertRaisesRegex(
                    consumer.SconsExecutionTraceValidationError, diagnostic
                ):
                    self._validate_phase()
                for name in (
                    "production-scons-phase.jsonl",
                    "production-scons-phase-complete.json",
                    "production-scons-terminal.json",
                ):
                    (self.phase / name).unlink()

    def test_live_terminal_tree_is_reconstructed_and_digest_bound(self) -> None:
        self._seal_phase()
        self.build_ninja.write_bytes(self.build_ninja.read_bytes() + b"# mutation\n")
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "live terminal build inventory",
        ):
            self._validate_phase()

    def test_trace_reports_semantic_pinned_project_elf_references(self) -> None:
        records = copy.deepcopy(self.records)
        header = records[0]
        header["authorizedChildEnvironmentKeys"] = [
            "LANG",
            "project_elf_src_esp32.c",
        ]
        spawn = next(item for item in records if item["kind"] == "spawn")
        spawn["environmentEntryCount"] = 2
        self._seal_trace(records)
        summary = self._validate(
            environment_keys=("LANG", "project_elf_src_esp32.c")
        )
        self.assertEqual(summary.pinned_project_elf_trace_reference_count, 1)

    def test_spawn_authority_and_closure_mutations_are_rejected(self) -> None:
        spawn_index = next(
            index for index, item in enumerate(self.records) if item["kind"] == "spawn"
        )
        header = self.records[0]
        mutations = {
            "resolved tool": lambda item: item.__setitem__(
                "resolvedTool", "/usr/bin/false"
            ),
            "resolved shell": lambda item: item.__setitem__(
                "resolvedShell", "/usr/bin/false"
            ),
            "delegate": lambda item: item.__setitem__(
                "displacedDelegate",
                {**item["displacedDelegate"], "qualname": "forged_spawn"},
            ),
            "shebang": lambda item: item.__setitem__("shebang", {}),
            "composite": lambda item: item.__setitem__(
                "compositeExecutables", [header["authorizedTools"][0]]
            ),
            "transition": lambda item: item.__setitem__(
                "outputTransitions", [{"forged": True}]
            ),
            "map loads": lambda item: item.__setitem__("linkerMapLoads", []),
            "library binding": lambda item: item.__setitem__(
                "linkerLibraryBindings", [{"forged": True}]
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                records = copy.deepcopy(self.records)
                mutate(records[spawn_index])
                self._seal_trace(records)
                with self.assertRaises(consumer.SconsExecutionTraceValidationError):
                    self._validate()

    def test_unexecuted_second_planned_action_is_rejected(self) -> None:
        records = copy.deepcopy(self.records)
        plan = next(item for item in records if item["kind"] == "actionPlan")
        second = copy.deepcopy(plan["actions"][0])
        second["actionId"] = "executor-00000-action-01"
        second["actionSha256"] = "dd" * 32
        plan["actions"].append(second)
        projection = {
            "actions": plan["actions"],
            "effectiveSources": plan["effectiveSources"],
            "sources": plan["sources"],
            "targets": plan["targets"],
        }
        plan_sha256 = digest(canonical_json_line(projection))
        plan["planSha256"] = plan_sha256
        for item in records:
            if item["kind"] in {"display", "spawn", "executorPostAction"}:
                item["planSha256"] = plan_sha256
        post = next(item for item in records if item["kind"] == "executorPostAction")
        post["actionIds"] = [
            "executor-00000-action-00",
            "executor-00000-action-01",
        ]
        self._seal_trace(records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "every planned command"
        ):
            self._validate()

    def test_post_cannot_omit_spawned_linker_sidecar(self) -> None:
        records = copy.deepcopy(self.records)
        post = next(item for item in records if item["kind"] == "executorPostAction")
        post["outputs"] = [post["outputs"][0]]
        self._seal_trace(records)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "sidecar"
        ):
            self._validate()

    def test_response_capture_and_cleanup_survive_streaming_state_eviction(self) -> None:
        records, _ = self._response_records()
        self._seal_trace(records)
        summary = self._validate()
        self.assertEqual(summary.response_count, 1)

    def test_nested_response_graph_is_exactly_reconstructed(self) -> None:
        records, _ = self._response_records(nested=True)
        self._seal_trace(records)
        self.assertEqual(self._validate().response_count, 2)

        forged = copy.deepcopy(records)
        forged_spawn = next(
            item
            for item in forged
            if item["kind"] == "spawn" and item["executionMode"] == "owned-direct-v1"
        )
        forged_spawn["expandedArguments"].insert(-1, "-Wl,--gc-sections")
        self._seal_trace(forged)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "expanded argv differs from captured response bytes",
        ):
            self._validate()

        wrong_depth = copy.deepcopy(records)
        wrong_depth_spawn = next(
            item
            for item in wrong_depth
            if item["kind"] == "spawn" and item["executionMode"] == "owned-direct-v1"
        )
        wrong_depth_spawn["responseFiles"][1]["depth"] = 0
        self._seal_trace(wrong_depth)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "order/depth"
        ):
            self._validate()

    def test_input_receipts_bind_live_or_latest_prior_producer(self) -> None:
        external = self.root / "external-input.bin"
        external.write_bytes(b"external-before")
        os.chmod(external, 0o600)
        external_receipt = _input_receipt(
            external, "external fixture", immutable_roots=()
        )
        external.write_bytes(b"external-after")
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "live input authority"
        ):
            consumer._validate_input_receipt(
                external_receipt,
                label="external fixture",
                source_roots=(self.root,),
                immutable_roots=(),
                prior_outputs={},
            )

        generated = self.build / "generated.a"
        generated.write_bytes(b"archive-before-ranlib")
        os.chmod(generated, 0o600)
        generated_receipt = _input_receipt(
            generated, "generated fixture", immutable_roots=()
        )
        prior_output = {
            "receipt": {
                key: generated_receipt[key]
                for key in (
                    "device", "inode", "mode", "mtimeNs", "path", "sha256", "size"
                )
            }
        }
        generated.write_bytes(b"archive-after-ranlib")
        consumer._validate_input_receipt(
            generated_receipt,
            label="generated fixture",
            source_roots=(self.root,),
            immutable_roots=(),
            prior_outputs={str(generated): prior_output},
        )
        forged_generated = _input_receipt(
            generated, "forged generated fixture", immutable_roots=()
        )
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "latest prior producer"
        ):
            consumer._validate_input_receipt(
                forged_generated,
                label="generated fixture",
                source_roots=(self.root,),
                immutable_roots=(),
                prior_outputs={str(generated): prior_output},
            )

    def test_trace_cannot_self_authorize_resealed_roots_or_environment(self) -> None:
        wider_roots = copy.deepcopy(self.records)
        wider_roots[0]["inputRoots"] = [str(self.root.parent)]
        self._seal_trace(wider_roots)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "header differs from authority"
        ):
            self._validate()

        forged_environment = "ee" * 32
        environment_records = copy.deepcopy(self.records)
        for record in environment_records:
            record["buildEnvironmentSha256"] = forged_environment
            if record["kind"] == "header":
                record["authorizedChildEnvironmentSha256"] = forged_environment
            elif record["kind"] == "spawn":
                record["environmentSha256"] = forged_environment
        forged_binding = {
            **self.binding,
            "buildEnvironmentSha256": forged_environment,
        }
        self._seal_trace(environment_records, binding=forged_binding)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "header differs from authority"
        ):
            self._validate(expected_binding=forged_binding)

        forged_delegate = copy.deepcopy(self.records)
        delegate = {
            **forged_delegate[0]["displacedSpawn"],
            "qualname": "forged_spawn",
        }
        forged_delegate[0]["displacedSpawn"] = delegate
        next(item for item in forged_delegate if item["kind"] == "spawn")[
            "displacedDelegate"
        ] = delegate
        self._seal_trace(forged_delegate)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError, "delegate.*allowlist"
        ):
            self._validate()

        forged_keys = copy.deepcopy(self.records)
        forged_keys[0]["authorizedChildEnvironmentKeys"] = ["FORGED"]
        self._seal_trace(forged_keys)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "environment keys differ from authority",
        ):
            self._validate()

        forged_count = copy.deepcopy(self.records)
        next(item for item in forged_count if item["kind"] == "spawn")[
            "environmentEntryCount"
        ] = 2
        self._seal_trace(forged_count)
        with self.assertRaisesRegex(
            consumer.SconsExecutionTraceValidationError,
            "environment key census differs from authority",
        ):
            self._validate()


if __name__ == "__main__":
    unittest.main()
