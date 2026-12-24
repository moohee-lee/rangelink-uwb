#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock


REPOSITORY = Path(__file__).resolve().parents[3]
if str(REPOSITORY) not in sys.path:
    sys.path.insert(0, str(REPOSITORY))

from firmware.scripts import capture_production_stack_evidence as capture
from firmware.scripts import check_production_stack_budget as stack


def node(title: str, name: str, frame: int | None, kind: str = "static") -> str:
    suffix = "" if frame is None else rf"\n{frame} bytes ({kind})"
    return f'node: {{ title: "{title}" label: "{name}{suffix}" }}\n'


def edge(source: str, target: str, label: str | None = None) -> str:
    suffix = "" if label is None else f' label: "{label}"'
    return (
        f'edge: {{ sourcename: "{source}" targetname: "{target}"'
        f"{suffix} }}\n"
    )


def elf_object(
    symbols: tuple[tuple[str, int, int, int], ...] = (),
) -> bytes:
    """Build one minimal ELF32 Xtensa relocatable for symtab policy tests."""

    strings = bytearray(b"\0")
    name_offsets: dict[str, int] = {}
    for name, _section, _value, _size in symbols:
        name_offsets[name] = len(strings)
        strings.extend(name.encode("ascii") + b"\0")
    section_names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    text = b"\0" * 32
    symtab = bytearray(b"\0" * 16)
    for name, section, value, size in symbols:
        symtab.extend(
            struct.pack(
                "<IIIBBH",
                name_offsets[name],
                value,
                size,
                (1 << 4) | 2,
                0,
                section,
            )
        )
    cursor = 52
    text_offset = cursor
    cursor += len(text)
    symtab_offset = cursor
    cursor += len(symtab)
    strtab_offset = cursor
    cursor += len(strings)
    shstrtab_offset = cursor
    cursor += len(section_names)
    section_offset = (cursor + 3) & ~3
    encoded = bytearray(section_offset + 5 * 40)
    ident = b"\x7fELF\x01\x01\x01" + b"\0" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        encoded,
        0,
        ident,
        1,
        94,
        1,
        0,
        0,
        section_offset,
        0,
        52,
        0,
        0,
        40,
        5,
        4,
    )
    encoded[text_offset : text_offset + len(text)] = text
    encoded[symtab_offset : symtab_offset + len(symtab)] = symtab
    encoded[strtab_offset : strtab_offset + len(strings)] = strings
    encoded[shstrtab_offset : shstrtab_offset + len(section_names)] = section_names
    sections = (
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 6, 0, text_offset, len(text), 0, 0, 4, 0),
        (7, 2, 0, 0, symtab_offset, len(symtab), 3, 1, 4, 16),
        (15, 3, 0, 0, strtab_offset, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, shstrtab_offset, len(section_names), 0, 0, 1, 0),
    )
    for index, section in enumerate(sections):
        struct.pack_into("<IIIIIIIIII", encoded, section_offset + index * 40, *section)
    return bytes(encoded)


class ProductionStackBudgetTest(unittest.TestCase):
    SOURCE_AUTHORITY = ("src/production_main.cpp",)

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.project = self.root / "firmware"
        self.source = self.project / "src" / "production_main.cpp"
        self.source.parent.mkdir(parents=True)
        self.source.write_text("void setup() {}\nvoid loop() {}\n", encoding="utf-8")
        self.compiler = self.root / "toolchain" / "xtensa-esp32-elf-g++"
        self.compiler.parent.mkdir(parents=True)
        self.compiler.write_text(self._compiler_script(), encoding="utf-8")
        self.compiler.chmod(
            self.compiler.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.objdump = self.compiler.with_name(
            self.compiler.name[:-3] + "objdump"
        )
        self._write_objdump("")
        self.trace = self.root / "scons-execution.jsonl"
        self.evidence = self.root / "evidence"
        self.contract = self.root / "contract.json"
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
        self._write_trace()
        self._write_contract()
        with mock.patch.object(
            capture,
            "role_project_owned_translation_unit_allowlist",
            return_value=self.SOURCE_AUTHORITY,
        ):
            capture.capture(
                self.trace,
                self.project,
                self.evidence,
                1,
                source_manifest=self.source_manifest,
                toolchain_manifest=self.toolchain_manifest,
                build_context=self.build_context,
                release_spec=self.release_spec,
                generated_sdkconfig=self.generated_sdkconfig,
            )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _compiler_script() -> str:
        script = r'''#!/usr/bin/env python3
from pathlib import Path
import sys

arguments = sys.argv[1:]
if arguments == ["--version"]:
    print("xtensa-esp32-elf-g++ fake 14.2.0")
    raise SystemExit(0)
output = Path(arguments[arguments.index("-o") + 1])
source = Path(arguments[arguments.index("-c") + 1])
output.write_bytes(bytes.fromhex("__ELF_HEX__"))
usage = "".join((
    f"{source}:1:1:void setup()\t64\tstatic\n",
    f"{source}:2:1:void loop()\t64\tstatic\n",
    f"{source}:3:1:void project::worker()\t512\tstatic\n",
    f"{source}:4:1:bool project::VirtualTarget::poll()\t800\tstatic\n",
    f"{source}:5:1:void project::unusedLarge()\t1200\tstatic\n",
))
output.with_suffix(".su").write_text(usage, encoding="utf-8")
graph = "graph: {\n"
graph += 'node: { title: "setup" label: "void setup()\\n64 bytes (static)" }\n'
graph += 'node: { title: "loop" label: "void loop()\\n64 bytes (static)" }\n'
graph += 'node: { title: "worker" label: "void project::worker()\\n512 bytes (static)" }\n'
graph += 'node: { title: "virtual" label: "bool project::VirtualTarget::poll()\\n800 bytes (static)" }\n'
graph += 'node: { title: "unreachable" label: "void project::unusedLarge()\\n1200 bytes (static)" }\n'
graph += 'node: { title: "memcpy" label: "void* memcpy(void*, const void*, size_t)\\n<built-in>" }\n'
graph += 'node: { title: "__indirect_call" label: "Indirect Call Placeholder" }\n'
graph += 'edge: { sourcename: "setup" targetname: "worker" }\n'
graph += 'edge: { sourcename: "worker" targetname: "memcpy" }\n'
graph += 'edge: { sourcename: "loop" targetname: "__indirect_call" }\n'
graph += "}\n"
output.with_suffix(".ci").write_text(graph, encoding="utf-8")
'''
        return script.replace("__ELF_HEX__", elf_object().hex())

    def _write_objdump(self, disassembly: str) -> None:
        self.objdump.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('xtensa-esp32-elf-objdump fake 14.2.0')\n"
            "    raise SystemExit(0)\n"
            f"sys.stdout.write({disassembly!r})\n",
            encoding="utf-8",
        )
        self.objdump.chmod(
            self.objdump.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )

    @staticmethod
    def _worker_disassembly(*lines: str) -> str:
        return "\n".join(
            (
                "Disassembly of section .text:",
                "",
                "00000000 <worker>:",
                *lines,
                "",
            )
        )

    @staticmethod
    def _sha(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _trace_record(self) -> dict[str, object]:
        arguments = [
            str(self.compiler.resolve()),
            "-DRANGELINK_PRODUCTION=1",
            "-DRANGELINK_OTA_IMAGE_ROLE=1",
            "-Os",
            "-c",
            "src/production_main.cpp",
            "-o",
            ".pio/build/production/src/production_main.cpp.o",
        ]
        return {
            "actionId": "executor-00001-action-00",
            "buildContextSha256": self._sha(self.build_context),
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
            "imageRole": 1,
            "invocationNonce": "3" * 64,
            "kind": "spawn",
            "preInputs": [
                {
                    "path": str(self.source.resolve()),
                    "sha256": self._sha(self.source),
                }
            ],
            "receiptValidationFailed": False,
            "releaseSpecSha256": self._sha(self.release_spec),
            "resolvedTool": str(self.compiler.resolve()),
            "responseFiles": [],
            "returnStatus": 0,
            "sourceManifestSha256": self._sha(self.source_manifest),
            "spawnId": 1,
            "tool": str(self.compiler.resolve()),
            "toolKind": "compiler",
            "toolchainManifestSha256": self._sha(self.toolchain_manifest),
        }

    def _write_trace(self) -> None:
        self.trace.write_bytes(capture._canonical_json_line(self._trace_record()))

    def _write_contract(self, **updates: object) -> None:
        contract: dict[str, object] = {
            "schema": stack.SCHEMA,
            "role": 1,
            "knownProjectCeilingBytes": 8192,
            "maxReachableFrameBytes": 1024,
            "externalRuntimeReserveBytes": 4096,
            "loopSafetyFloorBytes": 4096,
            "startupStackBytes": 11264,
            "constructorSafetyFloorBytes": 4096,
            "startupRomLinkerSha256": stack.STARTUP_ROM_LINKER_SHA256,
            "startupSourceSha256": stack.STARTUP_SOURCE_SHA256,
            "taskStackBytes": 16384,
            "projectTranslationUnitCount": 1,
            "projectTranslationUnitSetSha256": (
                capture.role_compiled_translation_unit_set_sha256(
                    self.SOURCE_AUTHORITY
                )
            ),
            "entryPatterns": [r"^void setup\(\)$", r"^void loop\(\)$"],
            "externalLeafPatterns": [r"^void\* memcpy\("],
            "indirectTargets": [
                {
                    "callerPattern": r"^void loop\(\)$",
                    "targetPatterns": [r"VirtualTarget::poll"],
                }
            ],
            "unreachableLargeFramePatterns": [r"project::unusedLarge"],
            "requiredFunctionPatterns": [r"project::worker"],
        }
        contract.update(updates)
        self.contract.write_bytes(capture.canonical_json(contract))

    def _refresh_manifest_artifacts(self) -> None:
        path = self.evidence / "stack-evidence.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["objdump"] = capture._objdump_identity(self.compiler)
        item = manifest["translationUnits"][0]
        item["objectSha256"] = self._sha(self.evidence / item["object"])
        item["stackUsageSha256"] = self._sha(self.evidence / item["stackUsage"])
        item["callgraphSha256"] = self._sha(self.evidence / item["callgraph"])
        path.write_bytes(capture.canonical_json(manifest))

    def _install_builtin_indirect_fixture(
        self,
        caller_edges: str,
        disassembly: str,
        *,
        indirect_targets: list[dict[str, object]] | None = None,
        extra_external: list[str] | None = None,
        extra_nodes: str = "",
    ) -> None:
        object_path = self.evidence / "src" / "production_main.cpp.o"
        object_path.write_bytes(
            elf_object((("worker", 1, 0, 32),))
        )
        graph = "graph: {\n"
        graph += node("setup", "void setup()", 64)
        graph += node("loop", "void loop()", 64)
        graph += node("worker", "void project::worker()", 512)
        graph += node("virtual", "bool project::VirtualTarget::poll()", 800)
        graph += node("unreachable", "void project::unusedLarge()", 1200)
        graph += node(
            "memset",
            "void* __builtin_memset(void*, int, unsigned int)\\n<built-in>",
            None,
        )
        graph += node("__indirect_call", "Indirect Call Placeholder", None)
        graph += extra_nodes
        graph += edge("setup", "worker")
        graph += caller_edges
        graph += "}\n"
        (self.evidence / "src" / "production_main.cpp.ci").write_text(
            graph, encoding="utf-8"
        )
        self._write_objdump(disassembly)
        external = (
            [r"^void\* __builtin_memset\("]
            if 'targetname: "memset"' in caller_edges
            else []
        )
        if extra_external:
            external.extend(extra_external)
        self._write_contract(
            externalLeafPatterns=external,
            indirectTargets=indirect_targets or [],
        )
        self._refresh_manifest_artifacts()

    def _analyze(self) -> dict[str, object]:
        with (
            mock.patch.object(
                capture,
                "role_project_owned_translation_unit_allowlist",
                return_value=self.SOURCE_AUTHORITY,
            ),
            mock.patch.object(
                stack,
                "role_project_owned_translation_unit_allowlist",
                return_value=self.SOURCE_AUTHORITY,
            ),
            mock.patch.object(
                stack.stack_capture,
                "role_project_owned_translation_unit_allowlist",
                return_value=self.SOURCE_AUTHORITY,
            ),
            mock.patch.object(stack, "_validate_startup_authority"),
        ):
            return stack.analyze(
                self.evidence,
                self.contract,
                project_root=self.project,
                execution_trace=self.trace,
                source_manifest=self.source_manifest,
                toolchain_manifest=self.toolchain_manifest,
                build_context=self.build_context,
                release_spec=self.release_spec,
                generated_sdkconfig=self.generated_sdkconfig,
            )

    def test_exact_direct_and_virtual_longest_paths_pass(self) -> None:
        report = self._analyze()
        entries = {item["name"]: item for item in report["entries"]}
        self.assertEqual(entries["void setup()"]["knownProjectBytes"], 576)
        self.assertEqual(entries["void loop()"]["knownProjectBytes"], 864)
        self.assertEqual(report["translationUnitCount"], 1)
        self.assertEqual(report["executionTraceSha256"], self._sha(self.trace))
        self.assertEqual(report["largeFrames"][0]["classification"], "unreachable")

    def test_builtin_memset_indirect_artifact_is_machine_proven(self) -> None:
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call") + edge("worker", "memset"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
            ),
        )
        report = self._analyze()
        artifacts = report["compilerBuiltinIndirectArtifacts"]
        self.assertEqual(len(artifacts), 1)
        self.assertEqual(artifacts[0]["artifactCount"], 1)
        self.assertEqual(artifacts[0]["remainingGenuineIndirectCount"], 0)

    def test_builtin_graph_surplus_is_conservative(self) -> None:
        # GCC records one callgraph edge per `__builtin_*` call created during
        # gimplification, while RTL expansion may emit an inline sequence rather
        # than a libcall for some of them. Measured on the Role-1 build,
        # RegistrationRegistry::submitRequest has 17 unlabeled `memset` edges
        # against 15 `callx8` sites. A surplus graph edge only over-counts the
        # frame budget, so it must be accepted.
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("worker", "memset")
            + edge("worker", "__indirect_call")
            + edge("worker", "memset"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
            ),
        )
        report = self._analyze()
        artifacts = report["compilerBuiltinIndirectArtifacts"]
        self.assertEqual(len(artifacts), 1)
        self.assertEqual(artifacts[0]["remainingGenuineIndirectCount"], 0)

    def test_machine_long_call_without_graph_edge_is_rejected(self) -> None:
        # The graph claims only `memset` while the machine makes a statically
        # bound long call to `memcpy`. Accepting a graph surplus must not let
        # that call disappear from the proof.
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call") + edge("worker", "memset"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t000091               \tl32r\ta9, 0",
                "\t6: R_XTENSA_ASM_EXPAND\tmemcpy",
                "   9:\t0009e0               \tcallx8\ta9",
            ),
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError,
            "machine direct sibling has no graph occurrence",
        ):
            self._analyze()

    def test_label_less_alias_origin_comes_from_the_project_translation_unit(
        self,
    ) -> None:
        # GCC writes a `node:` record only for the variant it emitted, so a
        # C1/D1 alias reached through edges has no label and therefore no
        # location to classify. Its canonical key still carries the manifest
        # translation unit, which is the same project authority a `src/`/`lib/`
        # label gives and is what lets the C1/C2 alias resolution run.
        empty = stack.Node("lib/rangelink_production/src/platform_uwb.cpp:_ZN3FooC1Ev")
        self.assertEqual(
            stack._frameless_origin(empty, self.root, empty.key), "project"
        )
        self.assertEqual(
            stack._frameless_origin(
                empty, self.root, "src/production_main.cpp:_ZN3FooC1Ev"
            ),
            "project",
        )
        # An externally linked C1/D1 alias has no translation unit in its key.
        # It is still routed to the ABI alias resolution, which is stricter: that
        # path must prove one framed C2/D2 definition through ELF identity.
        self.assertEqual(
            stack._frameless_origin(empty, self.root, "_ZN3FooC1Ev"), "project"
        )
        self.assertEqual(
            stack._frameless_origin(empty, self.root, "_ZN3FooD1Ev"), "project"
        )
        # Without any label and without an ABI alias name, the node stays
        # unknown so the walk still fails closed.
        self.assertEqual(stack._frameless_origin(empty, self.root), "unknown")
        self.assertEqual(
            stack._frameless_origin(empty, self.root, "_ZN3Foo4pollEv"),
            "unknown",
        )
        self.assertEqual(
            stack._frameless_origin(
                empty, self.root, "vendor/other.cpp:_ZN3Foo4pollEv"
            ),
            "unknown",
        )

    def test_constructor_alias_and_clone_spellings_fold_to_one_body(self) -> None:
        # Only spellings that denote the same emitted body may fold: IPA clone
        # `$` versus `.`, and the Itanium C1/C2/C3 and D1/D2 aliases. D0 is the
        # deleting destructor, a different function, so it must never fold.
        self.assertEqual(
            stack._canonical_symbol_alias("_ZN3Foo7helperE$isra$0"),
            "_ZN3Foo7helperE.isra.0",
        )
        for variant, canonical in (
            ("_ZN3FooC2Ev", "_ZN3FooC1Ev"),
            ("_ZN3FooC3Ev", "_ZN3FooC1Ev"),
            ("_ZN3FooD2Ev", "_ZN3FooD1Ev"),
        ):
            self.assertEqual(stack._canonical_symbol_alias(variant), canonical)
        self.assertEqual(
            stack._canonical_symbol_alias("_ZN3FooD0Ev"), "_ZN3FooD0Ev"
        )

    def test_unlabeled_indirect_surplus_without_machine_indirect_is_erased(
        self,
    ) -> None:
        # Measured on the Role-1 build: AtomicMigrationLifecycleLatch's
        # constructor, ProductionOtaBootGuard::beginInternal and one CBOR
        # decoder keep unlabeled `__indirect_call` placeholders that the strict
        # pairing cannot consume, while their exact ELF bodies emit no indirect
        # control transfer at all. There is no transfer to bound, so the
        # placeholder carries no stack authority and needs no contract rule.
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("worker", "memset")
            + edge("worker", "__indirect_call"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
            ),
        )
        report = self._analyze()
        artifacts = report["compilerBuiltinIndirectArtifacts"]
        paired = [
            item for item in artifacts if not item["machineIndirectAbsent"]
        ]
        absent = [item for item in artifacts if item["machineIndirectAbsent"]]
        self.assertEqual(len(paired), 1)
        self.assertEqual(paired[0]["artifactCount"], 1)
        self.assertEqual(paired[0]["remainingGenuineIndirectCount"], 1)
        self.assertEqual(len(absent), 1)
        self.assertEqual(absent[0]["artifactCount"], 1)
        self.assertEqual(absent[0]["caller"], "void project::worker()")

    def test_machine_indirect_keeps_the_unlabeled_placeholder(self) -> None:
        # The same graph shape, but the object emits one genuine indirect
        # `callx8`. Machine absence is then unprovable, so the placeholder must
        # survive and the contract must still bound it.
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("worker", "memset")
            + edge(
                "worker",
                "__indirect_call",
                "src/production_main.cpp:2:1",
            ),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t0288                 \tl32i.n\ta8, a2, 0",
                "   8:\t0008e0               \tcallx8\ta8",
            ),
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "indirect call has 0 resolution rules"
        ):
            self._analyze()
        self._write_contract(
            externalLeafPatterns=[r"^void\* __builtin_memset\("],
            indirectTargets=[
                {
                    "callerPattern": r"^void project::worker\(\)$",
                    "targetPatterns": [r"VirtualTarget::poll"],
                }
            ],
        )
        report = self._analyze()
        self.assertTrue(
            all(
                not item["machineIndirectAbsent"]
                for item in report["compilerBuiltinIndirectArtifacts"]
            )
        )
        entries = {item["name"]: item for item in report["entries"]}
        self.assertEqual(entries["void setup()"]["knownProjectBytes"], 1376)

    def test_builtin_pair_and_real_vcall_remain_separate(self) -> None:
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("worker", "memset")
            + edge(
                "worker",
                "__indirect_call",
                "src/production_main.cpp:2:1",
            ),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t0288                 \tl32i.n\ta8, a2, 0",
                "   8:\t0008e0               \tcallx8\ta8",
            ),
            indirect_targets=[
                {
                    "callerPattern": r"^void project::worker\(\)$",
                    "targetPatterns": [r"VirtualTarget::poll"],
                }
            ],
        )
        report = self._analyze()
        artifact = report["compilerBuiltinIndirectArtifacts"][0]
        self.assertEqual(artifact["artifactCount"], 1)
        self.assertEqual(artifact["remainingGenuineIndirectCount"], 1)
        entries = {item["name"]: item for item in report["entries"]}
        self.assertEqual(entries["void setup()"]["knownProjectBytes"], 1376)

    def test_forged_builtin_sibling_cannot_hide_real_vcall(self) -> None:
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call") + edge("worker", "memset"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t0288                 \tl32i.n\ta8, a2, 0",
                "   8:\t0008e0               \tcallx8\ta8",
            ),
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "genuine-call census differs"
        ):
            self._analyze()

    def test_labeled_memset_is_not_reused_as_artifact_proof(self) -> None:
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("worker", "memset")
            + edge(
                "worker",
                "memset",
                "src/production_main.cpp:2:1",
            ),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t000091               \tl32r\ta9, 0",
                "\t6: R_XTENSA_ASM_EXPAND\tmemset",
                "   9:\t0009e0               \tcallx8\ta9",
            ),
        )
        report = self._analyze()
        artifact = report["compilerBuiltinIndirectArtifacts"][0]
        self.assertEqual(artifact["artifactCount"], 1)
        self.assertEqual(artifact["directSiblingCallCount"], 2)

        graph = self.evidence / "src" / "production_main.cpp.ci"
        text = graph.read_text(encoding="utf-8").replace(
            'label: "src/production_main.cpp:2:1"',
            'label: "src/production_main.cpp:3:1"',
        )
        graph.write_text(text, encoding="utf-8")
        self._refresh_manifest_artifacts()
        with self.assertRaisesRegex(
            stack.StackBudgetError, "direct-sibling labeled source census differs"
        ):
            self._analyze()

    def test_forged_indirect_before_labeled_memset_is_rejected(self) -> None:
        # `-mlongcalls` makes a labeled direct edge behind an `__indirect_call`
        # placeholder indistinguishable, by adjacency alone, from a real
        # indirect call. The object here emits one statically bound `memset`
        # long call plus one genuine indirect `callx8`, so the placeholder must
        # survive the pairing and still demand a contract rule.
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge(
                "worker",
                "memset",
                "src/production_main.cpp:1:1",
            ),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:1",
                "   6:\t0288                 \tl32i.n\ta8, a2, 0",
                "   8:\t0008e0               \tcallx8\ta8",
            ),
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "indirect call has 0 resolution rules"
        ):
            self._analyze()

    def test_labeled_external_sibling_is_not_an_artifact(self) -> None:
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge(
                "worker",
                "esp_efuse_mac_get_default",
                "src/production_main.cpp:1:1",
            ),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tesp_efuse_mac_get_default",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:1",
                "   6:\t0288                 \tl32i.n\ta8, a2, 0",
                "   8:\t0008e0               \tcallx8\ta8",
            ),
            extra_external=[r"^esp_efuse_mac_get_default$"],
            extra_nodes=node(
                "esp_efuse_mac_get_default",
                "esp_err_t esp_efuse_mac_get_default(uint8_t*)\\n"
                "/opt/framework/esp_mac.h:111:11",
                None,
            ),
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "indirect call has 0 resolution rules"
        ):
            self._analyze()

    def test_multiple_builtin_pairs_bind_exact_machine_calls(self) -> None:
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("worker", "memset")
            + edge("worker", "__indirect_call")
            + edge("worker", "memset"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t000091               \tl32r\ta9, 0",
                "\t6: R_XTENSA_ASM_EXPAND\tmemset",
                "   9:\t0009e0               \tcallx8\ta9",
            ),
        )
        artifact = self._analyze()["compilerBuiltinIndirectArtifacts"][0]
        self.assertEqual(artifact["artifactCount"], 2)
        self.assertEqual(artifact["machineCallOffsets"], [3, 9])

    def test_reordered_builtin_edges_are_not_removed(self) -> None:
        # An unrelated edge between the placeholder and its builtin sibling
        # breaks the adjacency proof, so the pairing must leave the placeholder
        # in place. The object emits one genuine indirect `callx8` next to the
        # statically bound `memset`, which keeps the contract rule mandatory.
        self._install_builtin_indirect_fixture(
            edge("worker", "__indirect_call")
            + edge("setup", "loop")
            + edge("worker", "memset"),
            self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:1",
                "   6:\t0288                 \tl32i.n\ta8, a2, 0",
                "   8:\t0008e0               \tcallx8\ta8",
            ),
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "indirect call has 0 resolution rules"
        ):
            self._analyze()

    def test_builtin_proof_rejects_relocation_register_count_and_tail(self) -> None:
        cases = {
            "target": self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemcpy",
                "   3:\t0008e0               \tcallx8\ta8",
            ),
            "register": self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000091               \tl32r\ta9, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
            ),
            "count": self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008e0               \tcallx8\ta8",
                "src/production_main.cpp:2",
                "   6:\t000091               \tl32r\ta9, 0",
                "\t6: R_XTENSA_ASM_EXPAND\tmemset",
                "   9:\t0009e0               \tcallx8\ta9",
            ),
            "tail": self._worker_disassembly(
                "src/production_main.cpp:1",
                "   0:\t000081               \tl32r\ta8, 0",
                "\t0: R_XTENSA_ASM_EXPAND\tmemset",
                "   3:\t0008a0               \tjx\ta8",
            ),
        }
        for name, disassembly in cases.items():
            with self.subTest(name=name):
                self._install_builtin_indirect_fixture(
                    edge("worker", "__indirect_call")
                    + edge("worker", "memset"),
                    disassembly,
                )
                with self.assertRaisesRegex(
                    stack.StackBudgetError,
                    # A wrong relocation target is now reported by the machine
                    # coverage check, which names the offending call rather than
                    # only reporting a count mismatch.
                    "(?:direct-sibling (?:graph/machine call census differs|"
                    "genuine-call census differs|"
                    "proof requires exact Xtensa callx8)|"
                    "machine direct sibling has no graph occurrence)",
                ):
                    self._analyze()

    def test_global_constructor_root_and_unique_c1_c2_alias_are_reachable(
        self,
    ) -> None:
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text(
            usage.read_text(encoding="utf-8")
            + f"{self.source}:6:1:project::Owner::Owner()\t128\tstatic\n"
            + f"{self.source}:7:1:_GLOBAL__sub_I_setup\t32\tstatic\n",
            encoding="utf-8",
        )
        graph = self.evidence / "src" / "production_main.cpp.ci"
        text = graph.read_text(encoding="utf-8")
        insertion = "".join(
            (
                node(
                    f"{self.source}:_GLOBAL__sub_I_setup",
                    "cpp)\\nsrc/production_main.cpp:7:1",
                    32,
                ),
                (
                    'node: { title: "_ZN7project5OwnerC1Ev" '
                    'label: "project::Owner::Owner()\\n'
                    'src/owner.h:1:1" }\n'
                ),
                node(
                    "_ZN7project5OwnerC2Ev",
                    "project::Owner::Owner()",
                    128,
                ),
                edge(
                    f"{self.source}:_GLOBAL__sub_I_setup",
                    "_ZN7project5OwnerC1Ev",
                ),
                edge("_ZN7project5OwnerC2Ev", "worker"),
            )
        )
        prefix, suffix = text.rsplit("}\n", 1)
        graph.write_text(
            prefix + insertion + "}\n" + suffix,
            encoding="utf-8",
        )
        (self.evidence / "src" / "production_main.cpp.o").write_bytes(
            elf_object(
                (
                    ("_GLOBAL__sub_I_setup", 1, 0, 16),
                    ("_ZN7project5OwnerC1Ev", 1, 16, 16),
                    ("_ZN7project5OwnerC2Ev", 1, 16, 16),
                )
            )
        )
        self._refresh_manifest_artifacts()

        report = self._analyze()

        self.assertEqual(report["globalConstructorRootCount"], 1)
        self.assertEqual(len(report["abiConstructionAliases"]), 1)
        constructors = [
            item
            for item in report["entries"]
            if "_GLOBAL__sub_I_setup" in item["name"]
        ]
        self.assertEqual(len(constructors), 1)
        self.assertEqual(constructors[0]["knownProjectBytes"], 672)

    def test_global_constructor_known_chain_above_3072_fails(self) -> None:
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text(
            usage.read_text(encoding="utf-8")
            .replace("project::worker()\t512\t", "project::worker()\t1024\t")
            + f"{self.source}:6:1:project::Owner::Owner()\t1024\tstatic\n"
            + f"{self.source}:7:1:_GLOBAL__sub_I_setup\t32\tstatic\n"
            + f"{self.source}:8:1:void project::ctorTail()\t1024\tstatic\n",
            encoding="utf-8",
        )
        graph = self.evidence / "src" / "production_main.cpp.ci"
        text = graph.read_text(encoding="utf-8").replace(
            "worker()\\n512 bytes", "worker()\\n1024 bytes"
        )
        insertion = "".join(
            (
                node(
                    f"{self.source}:_GLOBAL__sub_I_setup",
                    "malformed label ignored\\nsrc/production_main.cpp:7:1",
                    32,
                ),
                (
                    'node: { title: "_ZN7project5OwnerC1Ev" '
                    'label: "project::Owner::Owner()\\n'
                    'src/owner.h:1:1" }\n'
                ),
                node(
                    "_ZN7project5OwnerC2Ev",
                    "project::Owner::Owner()",
                    1024,
                ),
                node("ctor-tail", "void project::ctorTail()", 1024),
                edge(
                    f"{self.source}:_GLOBAL__sub_I_setup",
                    "_ZN7project5OwnerC1Ev",
                ),
                edge("_ZN7project5OwnerC2Ev", "worker"),
                edge("worker", "ctor-tail"),
            )
        )
        prefix, suffix = text.rsplit("}\n", 1)
        graph.write_text(prefix + insertion + "}\n" + suffix, encoding="utf-8")
        (self.evidence / "src" / "production_main.cpp.o").write_bytes(
            elf_object(
                (
                    ("_GLOBAL__sub_I_setup", 1, 0, 16),
                    ("_ZN7project5OwnerC1Ev", 1, 16, 16),
                    ("_ZN7project5OwnerC2Ev", 1, 16, 16),
                )
            )
        )
        self._refresh_manifest_artifacts()

        with self.assertRaisesRegex(
            stack.StackBudgetError,
            "global constructor startup-stack ceiling exceeded",
        ):
            self._analyze()

    def test_global_constructor_requires_su_ci_object_parity(self) -> None:
        graph = self.evidence / "src" / "production_main.cpp.ci"
        text = graph.read_text(encoding="utf-8")
        insertion = node(
            f"{self.source}:_GLOBAL__sub_I_setup",
            "cpp)\\nsrc/production_main.cpp:7:1",
            32,
        )
        prefix, suffix = text.rsplit("}\n", 1)
        graph.write_text(prefix + insertion + "}\n" + suffix, encoding="utf-8")
        (self.evidence / "src" / "production_main.cpp.o").write_bytes(
            elf_object((("_GLOBAL__sub_I_setup", 1, 0, 16),))
        )
        self._refresh_manifest_artifacts()

        with self.assertRaisesRegex(
            stack.StackBudgetError, "global constructor .su/.ci parity differs"
        ):
            self._analyze()

    def test_reachable_project_c1_without_unique_c2_fails(self) -> None:
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text(
            usage.read_text(encoding="utf-8")
            + f"{self.source}:7:1:_GLOBAL__sub_I_setup\t32\tstatic\n",
            encoding="utf-8",
        )
        graph = self.evidence / "src" / "production_main.cpp.ci"
        text = graph.read_text(encoding="utf-8")
        insertion = "".join(
            (
                node(
                    f"{self.source}:_GLOBAL__sub_I_setup",
                    "cpp)\\nsrc/production_main.cpp:7:1",
                    32,
                ),
                (
                    'node: { title: "_ZN7project5OwnerC1Ev" '
                    'label: "project::Owner::Owner()\\n'
                    'src/owner.h:1:1" }\n'
                ),
                edge(
                    f"{self.source}:_GLOBAL__sub_I_setup",
                    "_ZN7project5OwnerC1Ev",
                ),
            )
        )
        prefix, suffix = text.rsplit("}\n", 1)
        graph.write_text(
            prefix + insertion + "}\n" + suffix,
            encoding="utf-8",
        )
        (self.evidence / "src" / "production_main.cpp.o").write_bytes(
            elf_object((("_GLOBAL__sub_I_setup", 1, 0, 16),))
        )
        self._refresh_manifest_artifacts()

        with self.assertRaisesRegex(
            stack.StackBudgetError, "C1/D1 alias must resolve one exact"
        ):
            self._analyze()

    def test_ambiguous_c1_c2_alias_candidates_fail_closed(self) -> None:
        project_header = f"{self.project}/lib/owner.h:1:1"
        source = stack.Node("_ZN7project5OwnerC1Ev")
        source.names.add("project::Owner::Owner()")
        source.labels.add(f"project::Owner::Owner()\n{project_header}")
        first = stack.Node("src/a.cpp:_ZN7project5OwnerC2Ev")
        first.names.add("project::Owner::Owner()")
        first.frames.append(64)
        second = stack.Node("src/b.cpp:_ZN7project5OwnerC2Ev")
        second.names.add("project::Owner::Owner()")
        second.frames.append(64)
        nodes = {item.key: item for item in (source, first, second)}

        self.assertEqual(
            stack._project_abi_alias_candidates(
                source.key, source, nodes, self.project
            ),
            {first.key, second.key},
        )

    def test_abi_alias_requires_same_object_symbol_identity(self) -> None:
        source = stack.Node("_ZN7project5OwnerC1Ev")
        source.names.add("project::Owner::Owner()")
        source.labels.add(
            "project::Owner::Owner()\nlib/rangelink_production/src/owner.h:1:1"
        )
        target = stack.Node("_ZN7project5OwnerC2Ev")
        target.names.add("project::Owner::Owner()")
        target.frames.append(64)
        target.kinds.add("static")
        target.framed_translation_units.add("src/owner.cpp")
        nodes = {source.key: source, target.key: target}
        symbol = stack.ElfFunctionSymbol
        valid = {
            "src/owner.cpp": {
                source.key: (symbol(1, 16, 4),),
                target.key: (symbol(1, 16, 4),),
            }
        }
        self.assertEqual(
            stack._project_abi_alias_candidates(
                source.key, source, nodes, self.project, valid
            ),
            {target.key},
        )
        for name, changed in (
            ("section", symbol(2, 16, 4)),
            ("size", symbol(1, 12, 4)),
            ("value", symbol(1, 16, 8)),
        ):
            with self.subTest(name=name):
                invalid = {
                    "src/owner.cpp": {
                        source.key: (symbol(1, 16, 4),),
                        target.key: (changed,),
                    }
                }
                self.assertEqual(
                    stack._project_abi_alias_candidates(
                        source.key, source, nodes, self.project, invalid
                    ),
                    set(),
                )

    def test_abi_alias_allows_d1_d2_only_and_preserves_tu_scope(self) -> None:
        source = stack.Node("src/a.cpp:_ZN7project5OwnerD1Ev")
        source.names.add("project::Owner::~Owner()")
        source.labels.add(
            "project::Owner::~Owner()\nsrc/a.cpp:1:1"
        )
        target = stack.Node("src/a.cpp:_ZN7project5OwnerD2Ev")
        target.names.add("project::Owner::~Owner()")
        target.frames.append(32)
        target.kinds.add("static")
        target.framed_translation_units.add("src/a.cpp")
        symbols = {
            "src/a.cpp": {
                "_ZN7project5OwnerD1Ev": (
                    stack.ElfFunctionSymbol(1, 8, 0),
                ),
                "_ZN7project5OwnerD2Ev": (
                    stack.ElfFunctionSymbol(1, 8, 0),
                ),
            }
        }
        self.assertEqual(
            stack._project_abi_alias_candidates(
                source.key,
                source,
                {source.key: source, target.key: target},
                self.project,
                symbols,
            ),
            {target.key},
        )
        cross_tu = stack.Node("src/b.cpp:_ZN7project5OwnerD2Ev")
        cross_tu.names.add("project::Owner::~Owner()")
        cross_tu.frames.append(32)
        cross_tu.kinds.add("static")
        cross_tu.framed_translation_units.add("src/b.cpp")
        self.assertEqual(
            stack._project_abi_alias_candidates(
                source.key,
                source,
                {source.key: source, cross_tu.key: cross_tu},
                self.project,
                symbols,
            ),
            set(),
        )
        self.assertIsNone(
            stack._abi_construction_family("_ZN7project5OwnerD0Ev")
        )

    def test_reachable_1025_frame_fails_even_below_chain_ceiling(self) -> None:
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text(
            usage.read_text(encoding="utf-8").replace(
                "project::worker()\t512\t", "project::worker()\t1025\t"
            ),
            encoding="utf-8",
        )
        graph = self.evidence / "src" / "production_main.cpp.ci"
        graph.write_text(
            graph.read_text(encoding="utf-8").replace(
                "worker()\\n512 bytes", "worker()\\n1025 bytes"
            ),
            encoding="utf-8",
        )
        self._refresh_manifest_artifacts()
        with self.assertRaisesRegex(stack.StackBudgetError, "exceeds 1024"):
            self._analyze()

    def test_callgraph_reachable_frame_cannot_hide_behind_su_name_mismatch(
        self,
    ) -> None:
        graph = self.evidence / "src" / "production_main.cpp.ci"
        graph.write_text(
            graph.read_text(encoding="utf-8").replace(
                "worker()\\n512 bytes", "worker()\\n1500 bytes"
            ),
            encoding="utf-8",
        )
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text(
            usage.read_text(encoding="utf-8").replace(
                "project::worker()\t512\tstatic",
                "project::renamedForSu()\t1500\tstatic",
            ),
            encoding="utf-8",
        )
        self._write_contract(
            unreachableLargeFramePatterns=[
                r"project::unusedLarge",
                r"project::renamedForSu",
            ]
        )
        self._refresh_manifest_artifacts()

        with self.assertRaisesRegex(
            stack.StackBudgetError,
            "reachable callgraph frame exceeds 1024",
        ):
            self._analyze()

    def test_ceiling_excess_fails_with_path(self) -> None:
        # The ceiling is pinned by arithmetic, so it can only be exceeded by a
        # deeper chain. `worker` gains a second framed callee whose own depth
        # pushes setup() past the derived closure.
        deep = "".join(
            node(f"deep{index}", f"void project::deep{index}()", 1024)
            for index in range(9)
        )
        edges = "".join(
            edge(f"deep{index}", f"deep{index + 1}") for index in range(8)
        )
        self._install_builtin_indirect_fixture(
            edge("worker", "deep0"),
            self._worker_disassembly(),
            extra_nodes=deep + edges,
        )
        with self.assertRaisesRegex(stack.StackBudgetError, "ceiling exceeded"):
            self._analyze()

    def test_contract_cannot_buy_depth_by_shrinking_a_reserve(self) -> None:
        for updates in (
            {"knownProjectCeilingBytes": 12288, "loopSafetyFloorBytes": 0},
            {"knownProjectCeilingBytes": 12288, "externalRuntimeReserveBytes": 0},
            {"knownProjectCeilingBytes": 9000},
            {"knownProjectCeilingBytes": 800},
        ):
            self._write_contract(**updates)
            with self.assertRaises(stack.StackBudgetError):
                self._analyze()

    def test_broad_entry_pattern_is_rejected(self) -> None:
        self._write_contract(entryPatterns=[r"^void (?:setup|loop)\(\)$"])
        with self.assertRaisesRegex(
            stack.StackBudgetError, "each bind one exact compiled entry"
        ):
            self._analyze()

    def test_broad_required_function_pattern_is_rejected(self) -> None:
        self._write_contract(requiredFunctionPatterns=[r"project::"])
        with self.assertRaisesRegex(
            stack.StackBudgetError, "bind one exact compiled function"
        ):
            self._analyze()

    def test_unresolved_indirect_call_fails(self) -> None:
        self._write_contract(indirectTargets=[])
        with self.assertRaisesRegex(stack.StackBudgetError, "indirect call"):
            self._analyze()

    def test_empty_indirect_target_set_is_rejected(self) -> None:
        self._write_contract(
            indirectTargets=[
                {
                    "callerPattern": r"^void loop\(\)$",
                    "targetPatterns": [],
                }
            ]
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "non-empty string list"
        ):
            self._analyze()

    def test_indirect_target_pattern_must_bind_one_exact_definition(self) -> None:
        self._write_contract(
            indirectTargets=[
                {
                    "callerPattern": r"^void loop\(\)$",
                    "targetPatterns": [r"project::"],
                }
            ]
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "must resolve one exact static"
        ):
            self._analyze()

    def test_indirect_target_patterns_may_not_overlap(self) -> None:
        self._write_contract(
            indirectTargets=[
                {
                    "callerPattern": r"^void loop\(\)$",
                    "targetPatterns": [
                        r"VirtualTarget::poll",
                        r"^bool project::VirtualTarget::poll",
                    ],
                }
            ]
        )
        with self.assertRaisesRegex(stack.StackBudgetError, "overlap"):
            self._analyze()

    def test_stale_indirect_rule_is_rejected(self) -> None:
        self._write_contract(
            indirectTargets=[
                {
                    "callerPattern": r"^void loop\(\)$",
                    "targetPatterns": [r"VirtualTarget::poll"],
                },
                {
                    "callerPattern": r"^void neverCompiled\(\)$",
                    "targetPatterns": [r"VirtualTarget::poll"],
                },
            ]
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "each bind one exact reachable caller"
        ):
            self._analyze()

    def test_indirect_caller_and_target_can_be_translation_unit_scoped(
        self,
    ) -> None:
        self._write_contract(
            indirectTargets=[
                {
                    "callerPattern": (
                        r"^src/production_main\.cpp:void loop\(\)$"
                    ),
                    "targetPatterns": [
                        r"^src/production_main\.cpp:bool "
                        r"project::VirtualTarget::poll\(\)$"
                    ],
                }
            ],
            unreachableLargeFramePatterns=[
                r"^src/production_main\.cpp:void project::unusedLarge\(\)$"
            ],
        )

        report = self._analyze()

        entries = {item["name"]: item for item in report["entries"]}
        self.assertEqual(entries["void loop()"]["knownProjectBytes"], 864)

    def test_dynamic_stack_row_fails(self) -> None:
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text(
            usage.read_text(encoding="utf-8").replace(
                "512\tstatic", "512\tdynamic,bounded"
            ),
            encoding="utf-8",
        )
        self._refresh_manifest_artifacts()
        with self.assertRaisesRegex(stack.StackBudgetError, "non-static/dynamic"):
            self._analyze()

    def test_unknown_external_frame_fails(self) -> None:
        self._write_contract(externalLeafPatterns=[])
        with self.assertRaisesRegex(
            stack.StackBudgetError, "has 0 exact rules"
        ):
            self._analyze()

    def test_project_declared_frameless_node_cannot_be_sdk_allowlisted(
        self,
    ) -> None:
        graph = self.evidence / "src" / "production_main.cpp.ci"
        graph.write_text(
            graph.read_text(encoding="utf-8").replace(
                "void* memcpy(void*, const void*, size_t)\\n<built-in>",
                "void* memcpy(void*, const void*, size_t)\\n"
                "lib/rangelink_production/src/missing.h:1:1",
            ),
            encoding="utf-8",
        )
        self._refresh_manifest_artifacts()
        with self.assertRaisesRegex(
            stack.StackBudgetError, "frameless node has project origin"
        ):
            self._analyze()

    def test_stale_external_leaf_rule_is_rejected(self) -> None:
        self._write_contract(
            externalLeafPatterns=[
                r"^void\* memcpy\(",
                r"^void neverCompiledExternal\(",
            ]
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "each bind one exact reachable node"
        ):
            self._analyze()

    def test_overlapping_external_leaf_rules_are_rejected(self) -> None:
        self._write_contract(
            externalLeafPatterns=[r"^void\* memcpy\(", r"memcpy"]
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "has 2 exact rules"
        ):
            self._analyze()

    def test_recursion_cycle_fails(self) -> None:
        graph = self.evidence / "src" / "production_main.cpp.ci"
        text = graph.read_text(encoding="utf-8")
        self.assertTrue(text.endswith("}\n"))
        text = text[:-2] + edge("worker", "setup") + "}\n"
        graph.write_text(text, encoding="utf-8")
        self._refresh_manifest_artifacts()
        with self.assertRaisesRegex(stack.StackBudgetError, "cycle"):
            self._analyze()

    def test_unclassified_large_frame_fails(self) -> None:
        self._write_contract(unreachableLargeFramePatterns=[])
        with self.assertRaisesRegex(stack.StackBudgetError, "unclassified"):
            self._analyze()

    def test_stale_unreachable_large_frame_rule_is_rejected(self) -> None:
        self._write_contract(
            unreachableLargeFramePatterns=[
                r"project::unusedLarge",
                r"project::neverCompiledLarge",
            ]
        )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "each bind one exact row"
        ):
            self._analyze()

    def test_overlapping_unreachable_large_frame_rules_are_rejected(
        self,
    ) -> None:
        self._write_contract(
            unreachableLargeFramePatterns=[
                r"project::unusedLarge",
                r"unusedLarge",
            ]
        )
        with self.assertRaisesRegex(stack.StackBudgetError, "rules=2"):
            self._analyze()

    def test_forged_or_swapped_stack_file_fails_manifest_digest(self) -> None:
        usage = self.evidence / "src" / "production_main.cpp.su"
        usage.write_text("forged\n", encoding="utf-8")
        with self.assertRaisesRegex(stack.StackBudgetError, "artifact digest"):
            self._analyze()

    def test_forged_or_swapped_object_fails_manifest_digest(self) -> None:
        object_file = self.evidence / "src" / "production_main.cpp.o"
        object_file.write_bytes(object_file.read_bytes() + b"forged")
        with self.assertRaisesRegex(stack.StackBudgetError, "artifact digest"):
            self._analyze()

    def test_stale_source_fails_trace_receipt(self) -> None:
        self.source.write_text("void changed() {}\n", encoding="utf-8")
        with self.assertRaisesRegex(stack.StackBudgetError, "source receipt"):
            self._analyze()

    def test_cross_role_contract_fails(self) -> None:
        self._write_contract(role=2)
        with mock.patch.object(
            stack,
            "role_project_owned_translation_unit_allowlist",
            return_value=self.SOURCE_AUTHORITY,
        ), mock.patch.object(
            stack.stack_capture,
            "role_project_owned_translation_unit_allowlist",
            return_value=self.SOURCE_AUTHORITY,
        ), mock.patch.object(
            stack, "_validate_startup_authority"
        ):
            with self.assertRaisesRegex(stack.StackBudgetError, "role differs"):
                stack.analyze(
                    self.evidence,
                    self.contract,
                    project_root=self.project,
                    execution_trace=self.trace,
                    source_manifest=self.source_manifest,
                    toolchain_manifest=self.toolchain_manifest,
                    build_context=self.build_context,
                    release_spec=self.release_spec,
                    generated_sdkconfig=self.generated_sdkconfig,
                )

    def test_extra_unlisted_evidence_file_fails(self) -> None:
        (self.evidence / "arbitrary.su").write_text(
            "x:1:1:void forged()\t16\tstatic\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(stack.StackBudgetError, "file allowlist"):
            self._analyze()

    def test_symlink_evidence_root_fails_before_manifest_read(self) -> None:
        linked = self.root / "linked-evidence"
        linked.symlink_to(self.evidence, target_is_directory=True)
        original = self.evidence
        self.evidence = linked
        try:
            with self.assertRaisesRegex(
                stack.StackBudgetError, "must be a real directory"
            ):
                self._analyze()
        finally:
            self.evidence = original

    def test_internal_linkage_titles_remain_translation_unit_scoped(self) -> None:
        first = self.root / "graphs" / "first.ci"
        second = self.root / "graphs" / "second.ci"
        first.parent.mkdir()
        local = "/repo/source.cpp:_ZN12_GLOBAL__N_19sameNameEv"
        graph = "graph: {\n" + node(local, "{anonymous}::sameName()", 32) + "}\n"
        first.write_text(graph, encoding="utf-8")
        second.write_text(graph, encoding="utf-8")
        nodes, _ = stack._parse_graphs([first, second], self.root / "graphs")
        local_nodes = [item for item in nodes.values() if "sameName" in item.name]
        self.assertEqual(len(local_nodes), 2)
        self.assertNotEqual(local_nodes[0].key, local_nodes[1].key)

    @staticmethod
    def _framed_node(key: str, name: str, frame: int, tu: str) -> stack.Node:
        return stack.Node(
            key=key,
            names={name},
            labels=set(),
            frames=[frame],
            kinds={"static"},
            translation_units={tu},
            framed_translation_units={tu},
        )

    def test_thunk_body_resolves_to_its_exact_abi_target(self) -> None:
        # `-fcallgraph-info` names an adjustor thunk's body with an unnamed
        # `*.LTHUNK<nn>` label that carries no frame and no location. Only the
        # Itanium ABI thunk mangling names the function it forwards to, and the
        # thunk itself keeps its own measured window frame on the path.
        target_key = "_ZN7project5Owner4stepEv"
        thunk_key = "_ZThn8_N7project5Owner4stepEv"
        body_key = "src/production_main.cpp:*.LTHUNK7"
        nodes = {
            target_key: self._framed_node(
                target_key, "bool project::Owner::step()", 96,
                "src/production_main.cpp",
            ),
            thunk_key: self._framed_node(
                thunk_key, "bool project::Owner::step()", 32,
                "src/production_main.cpp",
            ),
        }
        bodies = stack._thunk_body_children({body_key, target_key})
        self.assertEqual(bodies, {body_key})
        self.assertEqual(
            stack._thunk_body_forwarding_key(
                thunk_key, nodes[thunk_key], bodies, nodes
            ),
            target_key,
        )
        # A non-thunk parent, or a target that is not exactly one framed
        # definition, must fail closed rather than drop the body.
        with self.assertRaisesRegex(
            stack.StackBudgetError, "no exact ABI forwarding target"
        ):
            stack._thunk_body_forwarding_key(
                target_key, nodes[target_key], bodies, nodes
            )
        with self.assertRaisesRegex(
            stack.StackBudgetError, "one exact framed definition"
        ):
            stack._thunk_body_forwarding_key(
                thunk_key,
                nodes[thunk_key],
                bodies,
                {thunk_key: nodes[thunk_key]},
            )

    def test_folded_body_alias_requires_exact_elf_identity(self) -> None:
        # Measured on the Role-1 build: `-fipa-icf` emits
        # OtaRescueReturnRecoveryProof's constructor as a global symbol inside
        # OtaRollbackProof's own `.text` section, so no `.su` row and no `.ci`
        # node exist for it. Same object, same section, same value and same
        # non-zero size proves the two names denote one emitted body.
        alias_key = "_ZN7project5AliasC1Ev"
        host_key = "_ZN7project4HostC2Ev"
        tu = "src/production_main.cpp"
        nodes = {
            host_key: self._framed_node(
                host_key, "project::Host::Host()", 64, tu
            ),
            alias_key: stack.Node(key=alias_key, names=set()),
        }
        exact = stack.ElfFunctionSymbol(section_index=9, size=18, value=0)
        symbols = {tu: {alias_key: (exact,), host_key: (exact,)}}
        with mock.patch.object(
            stack, "_frameless_origin", return_value="project"
        ):
            self.assertEqual(
                stack._project_folded_body_candidates(
                    alias_key, nodes[alias_key], nodes, self.project, symbols
                ),
                {host_key},
            )
            for mismatch in (
                stack.ElfFunctionSymbol(section_index=10, size=18, value=0),
                stack.ElfFunctionSymbol(section_index=9, size=20, value=0),
                stack.ElfFunctionSymbol(section_index=9, size=18, value=4),
                stack.ElfFunctionSymbol(section_index=9, size=0, value=0),
            ):
                self.assertEqual(
                    stack._project_folded_body_candidates(
                        alias_key,
                        nodes[alias_key],
                        nodes,
                        self.project,
                        {tu: {alias_key: (mismatch,), host_key: (exact,)}},
                    ),
                    set(),
                )
            self.assertEqual(
                stack._project_folded_body_candidates(
                    alias_key, nodes[alias_key], nodes, self.project, None
                ),
                set(),
            )

    def test_repository_role_contracts_match_exact_source_authority(self) -> None:
        for role in (1, 2, 3):
            contract = stack._load_contract(
                REPOSITORY
                / "firmware"
                / "contracts"
                / f"production-stack-role{role}-v2.json"
            )
            self.assertEqual(contract["role"], role)
            self.assertEqual(contract["maxReachableFrameBytes"], 1024)
            # 16384 = 8192 known-project closure + 4096 external runtime
            # reserve + 4096 loop safety floor. The closure is the measured
            # Role-1 sticky-resume migration chain (7,728 bytes on the signed
            # Xtensa build) rounded up to the next power of two, not a relaxed
            # bound: the 1024-byte reachable frame cap and both reserves are
            # unchanged.
            self.assertEqual(contract["taskStackBytes"], 16384)
            self.assertEqual(contract["knownProjectCeilingBytes"], 8192)
            self.assertEqual(
                contract["taskStackBytes"]
                - contract["externalRuntimeReserveBytes"]
                - contract["loopSafetyFloorBytes"],
                contract["knownProjectCeilingBytes"],
            )
            self.assertEqual(contract["externalRuntimeReserveBytes"], 4096)
            self.assertEqual(contract["loopSafetyFloorBytes"], 4096)
            self.assertEqual(contract["startupStackBytes"], 11264)
            self.assertEqual(contract["constructorSafetyFloorBytes"], 4096)

    def test_startup_authority_digest_bounds_and_ctor_order_are_pinned(
        self,
    ) -> None:
        packages = self.root / "startup-packages"
        compiler = packages / "toolchain/bin/xtensa-esp32-elf-g++"
        compiler.parent.mkdir(parents=True)
        compiler.write_bytes(b"compiler")
        linker = (
            packages
            / "framework-espidf/components/esp_rom/esp32/ld/esp32.rom.ld"
        )
        startup = packages / "framework-espidf/components/esp_system/startup.c"
        linker.parent.mkdir(parents=True)
        startup.parent.mkdir(parents=True)

        def contract_for_current_files() -> dict[str, object]:
            return {
                "startupRomLinkerSha256": self._sha(linker),
                "startupSourceSha256": self._sha(startup),
                "startupStackBytes": 11264,
            }

        valid_linker = (
            "PROVIDE ( __stack = 0x3ffe3f20 );\n"
            "PROVIDE ( _stack_sentry = 0x3ffe1320 );\n"
        )
        valid_startup = "do_global_ctors();\nesp_startup_start_app();\n"
        linker.write_text(valid_linker, encoding="utf-8")
        startup.write_text(valid_startup, encoding="utf-8")
        stack._validate_startup_authority(compiler, contract_for_current_files())

        with self.subTest("digest"):
            bad_digest = contract_for_current_files()
            bad_digest["startupRomLinkerSha256"] = "0" * 64
            with self.assertRaisesRegex(
                stack.StackBudgetError, "startup authority digest differs"
            ):
                stack._validate_startup_authority(compiler, bad_digest)

        with self.subTest("bounds"):
            linker.write_text(
                valid_linker.replace("0x3ffe1320", "0x3ffe1321"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                stack.StackBudgetError, "startup stack bounds differ"
            ):
                stack._validate_startup_authority(
                    compiler, contract_for_current_files()
                )

        with self.subTest("order"):
            linker.write_text(valid_linker, encoding="utf-8")
            startup.write_text(
                "esp_startup_start_app();\ndo_global_ctors();\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                stack.StackBudgetError, "constructor/scheduler ordering differs"
            ):
                stack._validate_startup_authority(
                    compiler, contract_for_current_files()
                )


if __name__ == "__main__":
    unittest.main()
