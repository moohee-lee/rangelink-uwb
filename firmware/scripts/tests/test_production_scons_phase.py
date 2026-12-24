#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from collections import UserList
from unittest import mock


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import production_scons_phase as phase  # noqa: E402
import create_production_scons_phase_contract as contract_creator  # noqa: E402
from production_scons_phase import (  # noqa: E402
    EXACT_CHILD_ENVIRONMENT_KEYS,
    EXPECTED_NINJA_GENERATED_TARGET_CALLS,
    GeneratedSourceController,
    PINNED_BASE_ELF2IMAGE_ACTION,
    PINNED_ELF2IMAGE_REVISION_ARGUMENTS,
    PhaseReceiptWriter,
    ProductionPhaseContract,
    ProductionSconsPhaseInstaller,
    ProductionSconsPhaseError,
    _action_material,
    classify_action_argv,
    graph_fingerprint,
)
from scons_execution_trace import canonical_json_line  # noqa: E402


def environment_digest(environment: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for key in sorted(environment):
        digest.update(
            key.encode("utf-8")
            + b"\x00"
            + environment[key].encode("utf-8")
            + b"\x00"
        )
    return digest.hexdigest()


class ProductionSconsPhaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-scons-phase.")
        self.root = Path(self.temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        self.build = self.root / "build"
        self.build.mkdir(mode=0o700)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir(mode=0o700)
        self.tmp = self.root / "tmp"
        self.tmp.mkdir(mode=0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.environment = {
            "HOME": str(self.home),
            **phase.EXACT_COMPONENT_MANAGER_ENVIRONMENT,
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "SOURCE_DATE_EPOCH": "1787760000",
            "TMPDIR": str(self.tmp),
            "TZ": "UTC",
        }
        self.binding = {
            "buildContextSha256": "11" * 32,
            "buildEnvironmentSha256": environment_digest(self.environment),
            "imageRole": 1,
            "invocationNonce": "22" * 32,
            "releaseSpecSha256": "33" * 32,
            "sourceManifestSha256": "44" * 32,
            "toolchainManifestSha256": "55" * 32,
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _write(path: Path, value: bytes = b"fixture", mode: int = 0o600) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
        path.chmod(mode)
        return path

    def _contract(self) -> tuple[Path, dict[str, str]]:
        upstream: dict[str, str] = {}
        pins: dict[str, str] = {}
        for index, key in enumerate(sorted(phase.PINNED_UPSTREAM_SHA256)):
            path = self._write(self.root / "upstream" / f"{index}.py", key.encode())
            upstream[key] = str(path)
            pins[key] = hashlib.sha256(key.encode()).hexdigest()
        immutable = self.root / "immutable"
        immutable.mkdir(mode=0o755)
        writable = self.root / "writable"
        writable.mkdir(mode=0o700)
        value = {
            "binding": self.binding,
            "buildRoot": str(self.build),
            "childEnvironment": self.environment,
            "evidenceDirectory": str(self.evidence),
            "executableAuthorityRoots": [str(immutable)],
            "immutableInputRoots": [str(immutable)],
            "projectDirectory": str(self.project),
            "schema": phase.PHASE_SCHEMA,
            "temporaryDirectory": str(self.tmp),
            "upstreamFiles": upstream,
            "writableInputRoots": [str(writable)],
        }
        contract = self.root / "phase-contract.json"
        contract.write_bytes(canonical_json_line(value))
        contract.chmod(0o600)
        return contract, pins

    def test_pinned_upstream_manifest_is_exact(self) -> None:
        self.assertEqual(
            phase.PINNED_UPSTREAM_SHA256,
            {
                "espidfAdapter": "3b806c21bd7f0682396c9bda7483cd1f257120a2683ce33e2076b0b3705abc2c",
                "platformBuilder": "928874c2a345a4093d274b0159b399f3b14716d32bddc22073ed12657f5bf1ae",
                "platformioBuilderMain": "b04b3e2473df0053f55675093f3e0f1f2040b2b60a30e0fad06aad1675a7852b",
                "platformioHooks": "78b8f6e5ce5700a6da439d33e453d95392293ee841a781761641cd3f7b110248",
                "sconsAction": "7727d7e6156cbf8e6b8097d00cc47510c11cc1120f9ddf5642a9f11e82400b4b",
                "sconsDblite": "171f781a7d6156b90d4aff4cbcac01d3c93f362b7f0b9f8a355ddbcc9aa3f8e3",
                "sconsEnvironment": "309865f707611b517fa03ea740cad8cfe220f07cae09f5fd5fb32147f2328e45",
                "sconsExecutor": "74359c9750ae090efb9274df36d390ad354c90e75f20a19c2a560eca948c9eea",
                "sconsMain": "fa3e727d0bbf745b390db5e112d2366110d08f6775e51b6d0ce12369b290223a",
                "sconsNodeFS": "c02197e351cbbf3f27c6727da2484d49c48ba2c797c04913fd7b845f50ee6582",
                "sconsSConsign": "5ddfa505fed525e0eed9b629153827731c3ca6d1ed9246c830631cd81f466156",
            },
        )

    def test_component_manager_is_pinned_to_offline_vendored_reuse(self) -> None:
        self.assertEqual(
            phase.EXACT_COMPONENT_MANAGER_ENVIRONMENT,
            {
                "IDF_COMPONENT_CHECK_NEW_VERSION": "0",
                "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS": "0",
                "IDF_COMPONENT_STRICT_CHECKSUM": "0",
                "IDF_COMPONENT_REGISTRY_URL": "http://127.0.0.1:9/",
                "IDF_COMPONENT_STORAGE_URL": "http://127.0.0.1:9/",
            },
        )
        self.assertEqual(
            phase.EXPECTED_ADAPTER_COMPONENT_MANAGER_ENVIRONMENT,
            {
                **phase.EXACT_COMPONENT_MANAGER_ENVIRONMENT,
                "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS": "1",
            },
        )
        self.assertEqual(
            contract_creator.sealed_child_environment(
                self.home, self.tmp, self.environment["SOURCE_DATE_EPOCH"]
            ),
            self.environment,
        )

    def test_contract_accepts_only_canonical_private_exact_schema(self) -> None:
        contract, pins = self._contract()
        with mock.patch.object(phase, "PINNED_UPSTREAM_SHA256", pins):
            decoded = ProductionPhaseContract.load(contract)
        self.assertEqual(decoded.child_environment, self.environment)
        self.assertEqual(decoded.binding, self.binding)
        self.assertEqual(stat.S_IMODE(contract.stat().st_mode), 0o600)
        self.assertEqual(set(decoded.upstream_files), set(pins))

        original = contract.read_bytes()
        mutations = {
            "extra-newline": original + b"\n",
            "noncanonical-json": json.dumps(json.loads(original), indent=2).encode(),
        }
        for name, value in mutations.items():
            with self.subTest(name=name):
                contract.write_bytes(value)
                contract.chmod(0o600)
                with mock.patch.object(phase, "PINNED_UPSTREAM_SHA256", pins):
                    with self.assertRaises(ProductionSconsPhaseError):
                        ProductionPhaseContract.load(contract)
        contract.write_bytes(original)
        contract.chmod(0o644)
        with mock.patch.object(phase, "PINNED_UPSTREAM_SHA256", pins):
            with self.assertRaises(ProductionSconsPhaseError):
                ProductionPhaseContract.load(contract)

    def test_contract_rejects_physical_directory_overlap(self) -> None:
        contract, pins = self._contract()
        decoded = json.loads(contract.read_bytes())
        nested_build = self.project / "nested-build"
        nested_build.mkdir(mode=0o700)
        decoded["buildRoot"] = str(nested_build)
        contract.write_bytes(canonical_json_line(decoded))
        contract.chmod(0o600)
        with mock.patch.object(phase, "PINNED_UPSTREAM_SHA256", pins):
            with self.assertRaisesRegex(
                ProductionSconsPhaseError, "physically overlaps through an alias"
            ):
                ProductionPhaseContract.load(contract)

    def test_contract_rejects_case_and_unicode_filesystem_aliases(self) -> None:
        contract, pins = self._contract()
        baseline = json.loads(contract.read_bytes())
        aliases: list[tuple[Path, Path]] = []
        case_alias = self.project.with_name(self.project.name.upper())
        if case_alias != self.project and case_alias.exists() and os.path.samefile(
            case_alias, self.project
        ):
            aliases.append((self.project, case_alias))

        unicode_path = self.root / "identity-é"
        unicode_path.mkdir(mode=0o700)
        unicode_alias = self.root / "identity-é"
        if unicode_alias != unicode_path and unicode_alias.exists() and os.path.samefile(
            unicode_alias, unicode_path
        ):
            aliases.append((unicode_path, unicode_alias))
        if not aliases:
            self.skipTest("test filesystem preserves case and Unicode normalization")

        for physical, alias in aliases:
            with self.subTest(physical=physical.name, alias=alias.name):
                decoded = json.loads(json.dumps(baseline))
                decoded["projectDirectory"] = str(physical)
                decoded["buildRoot"] = str(alias)
                contract.write_bytes(canonical_json_line(decoded))
                contract.chmod(0o600)
                with mock.patch.object(phase, "PINNED_UPSTREAM_SHA256", pins):
                    with self.assertRaisesRegex(
                        ProductionSconsPhaseError,
                        "physically overlaps through an alias",
                    ):
                        ProductionPhaseContract.load(contract)

    def test_terminal_inventory_rejects_inode_alias_and_accepts_exact_path(self) -> None:
        installer = ProductionSconsPhaseInstaller.__new__(ProductionSconsPhaseInstaller)
        installer.contract = types.SimpleNamespace(build_root=self.build)
        installer._configuration_inventory = []
        framework = self.root / "framework-inventory"
        source = self._write(
            framework / "tools/cmake/toolchain-esp32.cmake",
            b"set(_CMAKE_TOOLCHAIN_PREFIX xtensa-esp32-elf-)\n",
            0o644,
        )
        installer._generated_controller = types.SimpleNamespace(
            framework_directory=framework
        )
        for relative, _ in phase.EXPECTED_LATE_CONFIGURATION_COPIES:
            destination = self.build / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        path = self.build / "artifact.bin"
        traced = {
            "device": 7,
            "inode": 11,
            "mode": 0o600,
            "mtimeNs": 123,
            "path": str(path),
            "sha256": "aa" * 32,
            "size": 4,
        }
        artifact_final = {
            **traced,
            "relativePath": "artifact.bin",
            "uid": os.getuid(),
        }
        late_final = phase._tree_inventory(
            self.build, "terminal inventory test fixture"
        )
        late_final = [
            artifact_final if item["relativePath"] == "artifact.bin" else item
            for item in late_final
        ]
        late_final.append(artifact_final)
        late_final.sort(key=lambda item: os.fsencode(str(item["relativePath"])))
        with mock.patch.object(phase, "_tree_inventory", return_value=late_final):
            inventory, digest = installer._validate_final_inventory([traced])
        self.assertEqual(inventory, late_final)
        self.assertEqual(len(digest), 64)

        aliased = {**traced, "path": str(self.build / "ARTIFACT.bin")}
        with mock.patch.object(phase, "_tree_inventory", return_value=late_final):
            with self.assertRaisesRegex(
                ProductionSconsPhaseError,
                "one physical file to multiple lexical paths",
            ):
                installer._validate_final_inventory([aliased])

    def test_terminal_inventory_binds_exact_late_toolchain_copies(self) -> None:
        installer = ProductionSconsPhaseInstaller.__new__(ProductionSconsPhaseInstaller)
        installer.contract = types.SimpleNamespace(build_root=self.build)
        installer._configuration_inventory = []
        framework = self.root / "framework-late-copy"
        source = self._write(
            framework / "tools/cmake/toolchain-esp32.cmake",
            b"set(_CMAKE_TOOLCHAIN_PREFIX xtensa-esp32-elf-)\n",
            0o644,
        )
        installer._generated_controller = types.SimpleNamespace(
            framework_directory=framework
        )
        destinations = []
        for relative, _ in phase.EXPECTED_LATE_CONFIGURATION_COPIES:
            destination = self.build / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            destinations.append(destination)

        inventory, digest = installer._validate_final_inventory([])
        self.assertEqual(
            [item["relativePath"] for item in inventory],
            sorted(relative for relative, _ in phase.EXPECTED_LATE_CONFIGURATION_COPIES),
        )
        self.assertEqual(len(digest), 64)

        installer._configuration_inventory = inventory
        configured_inventory, configured_digest = installer._validate_final_inventory([])
        self.assertEqual(configured_inventory, inventory)
        self.assertEqual(configured_digest, digest)

        installer._configuration_inventory = []
        destinations[0].write_bytes(b"attacker-controlled toolchain\n")
        destinations[0].chmod(0o644)
        with self.assertRaisesRegex(
            ProductionSconsPhaseError,
            "configuration copy differs from its immutable source",
        ):
            installer._validate_final_inventory([])

    def test_child_environment_schema_and_digest_are_exact(self) -> None:
        self.assertEqual(set(self.environment), EXACT_CHILD_ENVIRONMENT_KEYS)
        contract, pins = self._contract()
        decoded = json.loads(contract.read_bytes())
        for name, mutate in (
            ("extra", lambda env: env.__setitem__("USER", "attacker")),
            ("missing", lambda env: env.pop("TZ")),
            ("locale", lambda env: env.__setitem__("LANG", "en_US.UTF-8")),
            (
                "component-network",
                lambda env: env.__setitem__(
                    "IDF_COMPONENT_REGISTRY_URL", "https://components.espressif.com/"
                ),
            ),
        ):
            with self.subTest(name=name):
                value = json.loads(json.dumps(decoded))
                mutate(value["childEnvironment"])
                contract.write_bytes(canonical_json_line(value))
                contract.chmod(0o600)
                with mock.patch.object(phase, "PINNED_UPSTREAM_SHA256", pins):
                    with self.assertRaises(ProductionSconsPhaseError):
                        ProductionPhaseContract.load(contract)

    def _controller_fixture(self):
        framework = self.root / "framework"
        cmake = self._write(self.root / "tools/cmake", b"cmake", 0o700)
        ninja = self._write(self.root / "tools/ninja", b"ninja", 0o700)
        uv = self._write(self.root / "tools/uv", b"uv", 0o700)
        python = self._write(self.root / "tools/python", b"python", 0o700)
        toolchain = self.root / "toolchain"
        (toolchain / "bin").mkdir(parents=True)
        gdb = self.root / "gdb"
        (gdb / "bin").mkdir(parents=True)
        esptool = self.root / "esptool"
        esptool.mkdir()
        esp_rom = self.root / "esp-rom"
        esp_rom.mkdir()
        self._write(self.project / "CMakeLists.txt", b"project(test)\n")
        self._write(
            framework / "components/bootloader/subproject/CMakeLists.txt",
            b"project(boot)\n",
        )
        embed_script = self._write(
            framework / "tools/cmake/scripts/data_file_embed_asm.cmake"
        )
        crt_root = framework / "components/mbedtls/esp_crt_bundle"
        generator = self._write(crt_root / "gen_crt_bundle.py")
        self._write(crt_root / "cacrt_all.pem")
        self._write(crt_root / "cacrt_local.pem")
        parttool = self._write(
            framework / "components/partition_table/parttool.py"
        )
        for relative in phase.CERTIFICATE_GENERATED_SOURCES.values():
            self._write(self.project / relative, b"certificate")
        partition_table = self._write(
            self.project / "partitions_rangelink_16mb.csv", b"fixture"
        )
        receipts = PhaseReceiptWriter(self.evidence, self.binding)
        original_calls: list[list[str]] = []

        def original_exec(argv, **kwargs):
            del kwargs
            original_calls.append(list(argv))
            if Path(argv[0]) == cmake:
                output = Path(argv[argv.index("-B") + 1])
                self._write(output / f"configured-{len(original_calls)}", b"configured")
                if output == self.build:
                    self._write(output / "firmware.map", b"cmake-probe-map")
                return {"out": "", "err": "", "returncode": 0}
            subtype = argv[argv.index("--partition-subtype") + 1]
            value = (
                "0x2000 0x18000\n"
                if subtype == "ota"
                else "0x400000 0x30000\n"
            )
            return {"out": value, "err": "", "returncode": 0}

        def original_check(argv, **kwargs):
            del kwargs
            return "3.14.7-final.0\n" if argv[0] == str(python) else b"[]"

        controller = GeneratedSourceController(
            project_directory=self.project,
            build_root=self.build,
            framework_directory=framework,
            cmake=cmake,
            python=python,
            ninja=ninja,
            uv=uv,
            toolchain_directory=toolchain,
            gdb_directory=gdb,
            esptool_directory=esptool,
            esp_rom_elf_directory=esp_rom,
            environment=self.environment,
            receipts=receipts,
            original_exec_command=original_exec,
            original_check_output=original_check,
        )
        adapter_environment = {
            **self.environment,
            **phase.EXPECTED_ADAPTER_COMPONENT_MANAGER_ENVIRONMENT,
            "IDF_PATH": str(framework),
            "ESP_ROM_ELF_DIR": str(esp_rom),
            "PATH": os.pathsep.join(
                (
                    str(toolchain / "bin"),
                    str(ninja.parent),
                    str(cmake),
                    str(python.parent),
                    str(toolchain / "bin"),
                    str(gdb / "bin"),
                    str(esptool),
                    self.environment["PATH"],
                )
            ),
        }
        return {
            "adapter_environment": adapter_environment,
            "cmake": cmake,
            "controller": controller,
            "embed_script": embed_script,
            "framework": framework,
            "generator": generator,
            "ninja": ninja,
            "original_calls": original_calls,
            "partition_table": partition_table,
            "parttool": parttool,
            "python": python,
            "receipts": receipts,
            "uv": uv,
        }

    def test_generated_sources_and_bootstrap_exact_census(self) -> None:
        fixture = self._controller_fixture()
        controller = fixture["controller"]
        python = fixture["python"]
        uv = fixture["uv"]
        cmake = fixture["cmake"]
        ninja = fixture["ninja"]
        framework = fixture["framework"]
        adapter = fixture["adapter_environment"]
        version_program = (
            "import sys;print('{0}.{1}.{2}-{3}.{4}'.format(*list(sys.version_info)))"
        )

        def generated_run(argv, *, cwd, **kwargs):
            del kwargs
            if Path(argv[0]) == python:
                self._write(Path(cwd) / "x509_crt_bundle", b"bundle")
            else:
                output = Path(next(item[12:] for item in argv if item.startswith("SOURCE_FILE=")))
                self._write(output, b"assembly")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with mock.patch.object(phase.subprocess, "run", side_effect=generated_run):
            controller.controlled_check_output(
                [str(python), "-c", version_program], text=True
            )
            controller.controlled_check_output(
                [str(uv), "pip", "list", "--python", str(python), "--format=json"]
            )
            controller.controlled_exec_command(
                [str(cmake), "-S", str(self.project), "-B", str(self.build), "-G", "Ninja"],
                env=adapter,
            )
            for targets in EXPECTED_NINJA_GENERATED_TARGET_CALLS:
                controller.controlled_exec_command(
                    [str(ninja), "-C", str(self.build), "-k", "0", *targets],
                    env=adapter,
                )
            controller.controlled_exec_command(
                [
                    str(cmake),
                    "-S",
                    str(framework / "components/bootloader/subproject"),
                    "-B",
                    str(self.build / "bootloader"),
                    "-G",
                    "Ninja",
                ],
                env=adapter,
            )
            common = [
                str(python),
                str(framework / "components/partition_table/parttool.py"),
                "-q",
                "--partition-table-offset",
                "0x10000",
                "--partition-table-file",
                str(self.project / "partitions_rangelink_16mb.csv"),
                "get_partition_info",
                "--info",
                "size",
                "offset",
                "--partition-type",
            ]
            controller.controlled_exec_command(
                [*common, "data", "--partition-subtype", "ota"]
            )
            controller.controlled_exec_command(
                [*common, "app", "--partition-subtype", "ota_0"]
            )
        controller.assert_complete()
        self.assertTrue((self.build / "firmware.map").is_file())
        controller.dispose_bootstrap_firmware_map()
        self.assertFalse((self.build / "firmware.map").exists())
        records = [
            json.loads(line)
            for line in (self.evidence / "production-scons-phase.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        app_record = next(item for item in records if item["kind"] == "cmakeApp")
        created_paths = [item["path"] for item in app_record["inventoryChanges"]["created"]]
        self.assertEqual(created_paths.count(str(self.build / "firmware.map")), 1)
        self.assertEqual(
            [item["kind"] for item in records[-2:]],
            ["bootstrapLinkerMapDisposalIntent", "bootstrapLinkerMapDisposed"],
        )
        self.assertFalse(any(Path(call[0]) == ninja for call in fixture["original_calls"]))
        for target in (
            "https_server.crt.S",
            "rmaker_mqtt_server.crt.S",
            "rmaker_claim_service_server.crt.S",
            "rmaker_ota_server.crt.S",
            "x509_crt_bundle",
            "x509_crt_bundle.S",
            "esp-idf/mbedtls/x509_crt_bundle",
        ):
            self.assertTrue((self.build / target).is_file(), target)
        fixture["receipts"].seal({"test": True})

    def test_generated_source_interception_fails_closed(self) -> None:
        fixture = self._controller_fixture()
        controller = fixture["controller"]
        ninja = fixture["ninja"]
        adapter = fixture["adapter_environment"]
        with self.assertRaises(ProductionSconsPhaseError):
            controller.controlled_exec_command(
                [str(ninja), "-C", str(self.build), "-k", "0", "wrong.S"],
                env=adapter,
            )
        with self.assertRaises(ProductionSconsPhaseError):
            controller.assert_complete()
        self.assertIsNone(controller.intercept(["/usr/bin/true"]))

    def test_adapter_environment_requires_parent_component_manager_policy(self) -> None:
        fixture = self._controller_fixture()
        controller = fixture["controller"]
        adapter = dict(fixture["adapter_environment"])
        adapter.pop("IDF_COMPONENT_CHECK_NEW_VERSION")
        with self.assertRaisesRegex(
            ProductionSconsPhaseError,
            "IDF_COMPONENT_CHECK_NEW_VERSION differs from its authority",
        ):
            controller._validate_adapter_environment(adapter)
        fixture["receipts"].abort_close()

    def test_cmake_probe_map_disposal_rejects_changed_entry(self) -> None:
        fixture = self._controller_fixture()
        controller = fixture["controller"]
        controller.controlled_exec_command(
            [
                str(fixture["cmake"]),
                "-S",
                str(self.project),
                "-B",
                str(self.build),
                "-G",
                "Ninja",
            ],
            env=fixture["adapter_environment"],
        )
        probe = self.build / "firmware.map"
        probe.write_bytes(b"tampered")
        probe.chmod(0o600)
        with self.assertRaises(ProductionSconsPhaseError):
            controller.dispose_bootstrap_firmware_map()
        self.assertEqual(probe.read_bytes(), b"tampered")
        fixture["receipts"].abort_close()

    def test_adapter_linker_compiler_template_is_normalized_exactly_twice(self) -> None:
        fixture = self._controller_fixture()
        installer = ProductionSconsPhaseInstaller.__new__(ProductionSconsPhaseInstaller)
        installer._generated_controller = fixture["controller"]
        installer._normalized_adapter_linker_templates = 0
        installer._original_verbose_action = lambda action, description: (
            action,
            description,
        )
        toolchain_bin = fixture["controller"].toolchain_directory / "bin"
        raw = " ".join(
            (
                f'"{fixture["cmake"]}"',
                f'-DCC="{toolchain_bin}/$CC"',
                "-DSOURCE=$SOURCE",
                "-DTARGET=$TARGET",
                f'-DCONFIG_DIR="{self.build / "config"}"',
                f'-DLD_DIR="{fixture["framework"] / "components/esp_system/ld"}"',
                "-P",
                f'"{self.build / "linker_script_generator.cmake"}"',
            )
        )
        for _ in range(2):
            normalized, description = installer.controlled_verbose_action(
                object(), raw, "Generating LD script $TARGET"
            )
            self.assertIn('-DCC="$CC"', normalized)
            self.assertNotIn(f"{toolchain_bin}/$CC", normalized)
            self.assertEqual(description, "Generating LD script $TARGET")
        self.assertEqual(installer._normalized_adapter_linker_templates, 2)
        with self.assertRaises(ProductionSconsPhaseError):
            installer.controlled_verbose_action(
                object(), raw, "Generating LD script $TARGET"
            )
        fixture["receipts"].abort_close()

    def test_production_elf2image_template_pins_revision_bounds_once(self) -> None:
        installer = ProductionSconsPhaseInstaller.__new__(ProductionSconsPhaseInstaller)
        installer._normalized_elf2image_templates = 0
        installer._original_verbose_action = lambda action, description: (
            action,
            description,
        )
        normalized, description = installer.controlled_verbose_action(
            object(), PINNED_BASE_ELF2IMAGE_ACTION, "Building $TARGET"
        )
        self.assertEqual(description, "Building $TARGET")
        self.assertEqual(normalized.count(PINNED_ELF2IMAGE_REVISION_ARGUMENTS), 1)
        self.assertEqual(installer._normalized_elf2image_templates, 1)
        with self.assertRaisesRegex(
            ProductionSconsPhaseError, "template differs from its pinned authority"
        ):
            installer.controlled_verbose_action(
                object(), PINNED_BASE_ELF2IMAGE_ACTION, "Building $TARGET"
            )

    def test_production_elf2image_template_rejects_upstream_drift(self) -> None:
        for action, description in (
            (PINNED_BASE_ELF2IMAGE_ACTION.replace("16MB", "8MB"), "Building $TARGET"),
            (PINNED_BASE_ELF2IMAGE_ACTION, "Creating $TARGET"),
            (
                PINNED_BASE_ELF2IMAGE_ACTION.replace(
                    " -o ",
                    f" {PINNED_ELF2IMAGE_REVISION_ARGUMENTS} -o ",
                ),
                "Building $TARGET",
            ),
        ):
            with self.subTest(action=action, description=description):
                installer = ProductionSconsPhaseInstaller.__new__(
                    ProductionSconsPhaseInstaller
                )
                installer._normalized_elf2image_templates = 0
                installer._original_verbose_action = lambda value, label: (
                    value,
                    label,
                )
                with self.assertRaisesRegex(
                    ProductionSconsPhaseError,
                    "template differs from its pinned authority",
                ):
                    installer.controlled_verbose_action(
                        object(), action, description
                    )

    def test_action_classifier_exact_nine_families_and_rejects_objcopy(self) -> None:
        root = str(self.root)
        cases = {
            "esptool": [f"{root}/esptool", "--chip", "esp32", "elf2image"],
            "cmakeLinkerInput": [
                f"{root}/cmake",
                f"-DCC={root}/gcc",
                f"-DSOURCE={root}/memory.ld.in",
                f"-DTARGET={root}/memory.ld",
                f"-DCONFIG_DIR={root}/config",
                f"-DLD_DIR={root}/ld",
                "-P",
                f"{root}/linker_script_generator.cmake",
            ],
            "ldgen": [f"{root}/python", f"{root}/ldgen.py"],
            "partition": [f"{root}/python", f"{root}/gen_esp32part.py"],
            "archive": [f"{root}/xtensa-esp32-elf-gcc-ar", "rcD"],
            "ranlib": [f"{root}/xtensa-esp32-elf-gcc-ranlib", "-D"],
            "compiler": [f"{root}/xtensa-esp32-elf-gcc", "-c", f"{root}/x.c"],
            "linkerPreprocessor": [f"{root}/xtensa-esp32-elf-gcc", "-E", f"{root}/memory.ld.in"],
            "linker": [f"{root}/xtensa-esp32-elf-g++", "-o", f"{root}/firmware.elf"],
        }
        for expected, argv in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(classify_action_argv(argv), expected)
        for argv in ([], ["gcc", "-c", "x.c"], [f"{root}/objcopy", "a", "b"]):
            with self.subTest(argv=argv):
                with self.assertRaises(ProductionSconsPhaseError):
                    classify_action_argv(argv)
        canonical_cmake = cases["cmakeLinkerInput"]
        malformed = (
            canonical_cmake[:1] + canonical_cmake[2:3] + canonical_cmake[1:2] + canonical_cmake[3:],
            [*canonical_cmake, canonical_cmake[1]],
            [*canonical_cmake[:1], f"-DCC={root}//gcc", *canonical_cmake[2:]],
            [*canonical_cmake[:-1], f"{root}/other.cmake"],
        )
        for argv in malformed:
            with self.subTest(malformed=argv):
                with self.assertRaises(ProductionSconsPhaseError):
                    classify_action_argv(argv)

    def test_phase_receipt_has_no_success_marker_before_terminal_seal(self) -> None:
        writer = PhaseReceiptWriter(self.evidence, self.binding)
        self.assertFalse(writer.marker.exists())
        writer.append({**self.binding, "kind": "configurationComplete"})
        self.assertFalse(writer.marker.exists())
        writer.seal({"terminal": True})
        self.assertTrue(writer.marker.is_file())

    def test_size_dependency_suppression_accepts_pinned_scons_nodelist_shape(self) -> None:
        installer = ProductionSconsPhaseInstaller.__new__(ProductionSconsPhaseInstaller)
        installer._suppressed = {
            "factory": 0,
            "maxUpload": 0,
            "metrics": 0,
            "sizeDependency": 0,
        }
        delegated: list[tuple[object, object]] = []
        installer._original_depends = lambda target, dependency: delegated.append(
            (target, dependency)
        )
        target = UserList([self.build / "firmware.bin"])
        self.assertEqual(
            installer.controlled_depends(object(), target, "checkprogsize"), []
        )
        self.assertEqual(installer._suppressed["sizeDependency"], 1)
        self.assertEqual(delegated, [])

    def test_action_signature_uses_pinned_scons_three_argument_contract(self) -> None:
        calls: list[tuple[object, object, object]] = []

        class FakeAction:
            def get_contents(self, target, source, environment):
                calls.append((target, source, environment))
                return bytearray(b"signature")

        self.assertEqual(
            _action_material(FakeAction(), "target", "source", "environment", object()),
            b"signature",
        )
        self.assertEqual(calls, [("target", "source", "environment")])

    def test_graph_fingerprint_keeps_scons_nodes_for_action_material(self) -> None:
        class FakeNode:
            def __init__(self, path, *, children=(), prerequisites=()):
                self.path = path
                self._children = list(children)
                self.prerequisites = list(prerequisites)

            def __str__(self):
                return str(self.path)

            def children(self):
                return list(self._children)

        target = FakeNode(self.build / "output.o")
        source = self.project / "input.c"
        calls: list[tuple[object, object, object]] = []

        class FakeAction:
            def get_contents(self, targets, sources, environment):
                calls.append((targets, sources, environment))
                return b"signature"

        class FakeExecutor:
            def get_all_targets(self):
                return UserList([target])

            def get_all_sources(self):
                return UserList([source])

            def get_all_children(self):
                return UserList([source])

            def get_all_prerequisites(self):
                return UserList([])

            def get_build_env(self):
                return {"marker": True}

            def get_action_list(self):
                return [FakeAction()]

        executor = FakeExecutor()
        with mock.patch.object(phase, "_flatten_action", side_effect=lambda action, *_: [action]):
            digest = graph_fingerprint([executor])
        self.assertEqual(len(digest), 64)
        self.assertIsInstance(calls[0][0], UserList)
        self.assertIsInstance(calls[0][1], UserList)
        self.assertEqual(calls[0][2], {"marker": True})

    def test_graph_fingerprint_binds_dependency_and_prerequisite_edges(self) -> None:
        class FakeNode:
            def __init__(self, path, children=(), prerequisites=()):
                self.path = path
                self._children = list(children)
                self.prerequisites = list(prerequisites)

            def __str__(self):
                return str(self.path)

            def children(self):
                return list(self._children)

        class FakeAction:
            def get_contents(self, targets, sources, environment):
                del targets, sources, environment
                return b"signature"

        class FakeExecutor:
            def __init__(self, target):
                self.target = target

            def get_all_targets(self):
                return UserList([self.target])

            def get_all_sources(self):
                return UserList([source])

            def get_all_children(self):
                return UserList(self.target.children())

            def get_all_prerequisites(self):
                return UserList(self.target.prerequisites)

            def get_build_env(self):
                return {}

            def get_action_list(self):
                return [FakeAction()]

        source = self.project / "source.c"
        child_a = self.project / "a.h"
        child_b = self.project / "b.h"
        prerequisite = self.build / "generated.h"
        with mock.patch.object(phase, "_flatten_action", side_effect=lambda action, *_: [action]):
            base = graph_fingerprint(
                [FakeExecutor(FakeNode(self.build / "x.o", [child_a], [prerequisite]))]
            )
            changed_child = graph_fingerprint(
                [FakeExecutor(FakeNode(self.build / "x.o", [child_b], [prerequisite]))]
            )
            changed_prerequisite = graph_fingerprint(
                [FakeExecutor(FakeNode(self.build / "x.o", [child_a], [child_b]))]
            )
            reordered = graph_fingerprint(
                [
                    FakeExecutor(
                        FakeNode(
                            self.build / "x.o",
                            [child_b, child_a],
                            [prerequisite, child_b],
                        )
                    )
                ]
            )
            reordered_again = graph_fingerprint(
                [
                    FakeExecutor(
                        FakeNode(
                            self.build / "x.o",
                            [child_a, child_b],
                            [child_b, prerequisite],
                        )
                    )
                ]
            )
        self.assertNotEqual(base, changed_child)
        self.assertNotEqual(base, changed_prerequisite)
        self.assertEqual(reordered, reordered_again)

    def test_pinned_sconsign_relocation_writes_only_private_metadata_root(self) -> None:
        core = Path.home() / ".cache/rangelink-platformio/rangelink_production"
        scons = core / "packages/tool-scons/scons-local-4.8.1"
        site = core / "penv/lib/python3.14/site-packages"
        code = f"""
import os,stat,sys,types
from pathlib import Path
root=Path(sys.argv[1]).resolve()
root.mkdir(mode=0o700)
build=root/'build'; temporary=root/'tmp'
build.mkdir(mode=0o700); temporary.mkdir(mode=0o700)
sys.path[:0]=[{str(scons)!r},{str(site)!r},{str(SCRIPT_DIR)!r}]
import SCons,SCons.SConsign
from SCons.Environment import Environment
from production_scons_phase import ProductionSconsPhaseInstaller
old_umask=os.umask(0o077)
try:
    env=Environment(tools=[])
    env['BUILD_DIR']=str(build); env['BUILD_CACHE_DIR']=''
    original=build/f'.sconsign{{sys.version_info.major}}{{sys.version_info.minor}}'
    env.SConsignFile(str(original))
    installer=ProductionSconsPhaseInstaller.__new__(ProductionSconsPhaseInstaller)
    installer.env=env
    installer.contract=types.SimpleNamespace(build_root=build,temporary_directory=temporary,binding={{}})
    installer.receipts=types.SimpleNamespace(append=lambda value: None)
    installer._sconsign_authority_installed=False
    installer.install_sconsign_authority()
    database,_=SCons.SConsign.Get_DataBase(env.fs.Dir(str(build)))
    database['probe']=b'value'; database.sync()
    output=temporary/'scons-metadata/signatures.dblite'
    assert output.is_file()
    assert stat.S_IMODE(output.stat().st_mode)==0o600
    assert not list(build.glob('.sconsign*'))
    assert not list((temporary/'scons-metadata').glob('*.tmp'))
finally:
    os.umask(old_umask)
"""
        completed = subprocess.run(
            [sys.executable, "-I", "-c", code, str(self.root / "sconsign-probe")],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_pinned_scons_addmethod_preserves_bound_installer(self) -> None:
        scons = (
            Path.home() / ".cache/rangelink-platformio/rangelink_production"
            / "packages/tool-scons/scons-local-4.8.1"
        )
        code = """
from SCons.Environment import Environment
class Owner:
    def __init__(self): self.values=[]
    def method(self, env, value): self.values.append((env, value)); return value + 1
env=Environment(tools=[])
owner=Owner()
env.AddMethod(owner.method, 'OwnedMethod')
assert env.OwnedMethod(4) == 5
assert owner.values == [(env, 4)]
"""
        completed = subprocess.run(
            [sys.executable, "-I", "-c", f"import sys;sys.path.insert(0,{str(scons)!r});{code}"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
