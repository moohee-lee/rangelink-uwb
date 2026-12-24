#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from scons_action_trace import SconsActionTraceWriter, SconsTraceError  # noqa: E402
from scons_build_evidence import (  # noqa: E402
    SconsEvidenceError,
    compare_scons_final_to_map,
    parse_linker_map_loads,
    parse_targeted_sconsign_projection,
)


def _projection(root: Path) -> bytes:
    return (
        f"=== {root}:\n"
        "firmware.elf:\n"
        f"    csig: {'01' * 16}\n"
        "    timestamp: 7\n"
        "    size: 4096\n"
        "    implicit:\n"
        f"        {root / 'src/main.cpp.o'}:\n"
        f"            csig: {'02' * 16}\n"
        "            timestamp: 5\n"
        "            size: 128\n"
        f"        {root / 'esp-idf/component/libcomponent.a'}:\n"
        f"            csig: {'03' * 16}\n"
        "            timestamp: 6\n"
        "            size: 256\n"
        f"        {root / 'sections.ld'}:\n"
        f"            csig: {'04' * 16}\n"
        "            timestamp: 4\n"
        "            size: 64\n"
        f"        {root / 'toolchain/bin/xtensa-esp32-elf-g++'}:\n"
        f"            csig: {'05' * 16}\n"
        "            timestamp: 3\n"
        "            size: 512\n"
        f"    action: {'06' * 16} [${{TEMPFILE('$LINK ...')}}\n"
        "firmware_metrics(target, source, env)]\n"
    ).encode("utf-8")


class SconsOptionBEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-scons-b-test.")
        self.root = Path(self.temporary.name).resolve()
        os.chmod(self.root, 0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_targeted_sconsign_and_map_have_exact_object_closure(self) -> None:
        final = parse_targeted_sconsign_projection(
            _projection(self.root), expected_directory=self.root
        )
        map_bytes = (
            f"LOAD {self.root / 'src/main.cpp.o'}\n"
            f"LOAD {self.root / 'esp-idf/component/libcomponent.a'}\n"
            f"LOAD {self.root / 'toolchain/lib/libgcc.a'}\n"
        ).encode("utf-8")
        comparison = compare_scons_final_to_map(final, parse_linker_map_loads(map_bytes))
        self.assertEqual(comparison.object_count, 1)
        self.assertEqual(comparison.direct_archive_count, 1)
        self.assertEqual(comparison.linker_discovered_archive_count, 1)
        self.assertEqual(comparison.other_scons_input_count, 2)

    def test_map_cannot_substitute_a_decoy_object(self) -> None:
        final = parse_targeted_sconsign_projection(
            _projection(self.root), expected_directory=self.root
        )
        map_bytes = (
            f"LOAD {self.root / 'decoy/main.cpp.o'}\n"
            f"LOAD {self.root / 'esp-idf/component/libcomponent.a'}\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(SconsEvidenceError, "object closure"):
            compare_scons_final_to_map(final, parse_linker_map_loads(map_bytes))

    def test_sconsign_projection_rejects_duplicate_implicit_input(self) -> None:
        raw = _projection(self.root)
        dependency = (
            f"        {self.root / 'src/main.cpp.o'}:\n"
            f"            csig: {'02' * 16}\n"
            "            timestamp: 5\n"
            "            size: 128\n"
        ).encode("utf-8")
        raw = raw.replace(dependency, dependency + dependency)
        with self.assertRaisesRegex(SconsEvidenceError, "repeats"):
            parse_targeted_sconsign_projection(raw, expected_directory=self.root)

    def test_trace_copies_response_bytes_and_closes_hash_chain(self) -> None:
        response = self.root / "actual.rsp"
        response.write_bytes(b"-DROLE=1 main.cpp\n")
        os.chmod(response, 0o600)
        trace = self.root / "actions.jsonl"
        writer = SconsActionTraceWriter(
            trace,
            invocation_nonce="11" * 32,
            image_role=1,
            release_spec_sha256="22" * 32,
        )
        writer(
            f"Using tempfile {response} for command line:\n"
            "/audited/bin/c++ @actual.rsp -o main.cpp.o",
            [self.root / "main.cpp.o"],
            [self.root / "main.cpp"],
            {},
        )
        writer(
            f"/audited/bin/c++ @{response}",
            [self.root / "main.cpp.o"],
            [self.root / "main.cpp"],
            {},
        )
        (self.root / "main.cpp.o").write_bytes(b"compiled-object")
        writer.run_spawn(
            lambda shell, escape, command, arguments, environment: 0,
            "/bin/sh",
            lambda value: value,
            "/audited/bin/c++",
            ["/audited/bin/c++", f"@{response}"],
            {"PATH": "/audited/bin"},
        )
        writer.post_action(
            [self.root / "main.cpp.o"],
            [self.root / "main.cpp"],
            {},
        )
        writer.close()
        raw_lines = trace.read_bytes().splitlines(keepends=True)
        records = [json.loads(line) for line in raw_lines]
        self.assertEqual(
            [record["kind"] for record in records],
            ["header", "action", "spawn", "postAction", "trailer"],
        )
        self.assertEqual(records[1]["argv"][0], "/audited/bin/c++")
        response_record = records[1]["responseFiles"][0]
        copied = trace.parent / f"{trace.name}.responses" / response_record["captureName"]
        self.assertEqual(copied.read_bytes(), response.read_bytes())
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o600)
        chain = hashlib.sha256(b"".join(raw_lines[:-1])).hexdigest()
        self.assertEqual(records[-1]["chainSha256"], chain)
        self.assertEqual(records[-1]["spawnCount"], 1)
        self.assertEqual(records[-1]["postReceiptCount"], 1)

    def test_trace_rejects_response_file_with_public_mode(self) -> None:
        response = self.root / "public.rsp"
        response.write_bytes(b"-DROLE=1\n")
        os.chmod(response, 0o644)
        writer = SconsActionTraceWriter(
            self.root / "public-mode.jsonl",
            invocation_nonce="33" * 32,
            image_role=2,
            release_spec_sha256="44" * 32,
        )
        with self.assertRaisesRegex(SconsTraceError, "private trusted"):
            writer(
                f"Using tempfile {response} for command line:\n/audited/bin/c++ @public.rsp",
                [],
                [],
                {},
            )
        writer.close()

    def test_pinned_scons_tempfile_callback_feasibility(self) -> None:
        core = Path.home() / ".cache/rangelink-platformio/rangelink_production"
        python = core / "penv/bin/python"
        scons = core / "packages/tool-scons/scons.py"
        if not python.exists() or not scons.exists():
            self.skipTest("audited local PlatformIO SCons runtime is unavailable")
        source = self.root / "probe.c"
        source.write_text("int probe(void) { return 7; }\n", encoding="utf-8")
        trace = self.root / "pinned-scons.jsonl"
        sconstruct = self.root / "SConstruct"
        sconstruct.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\n"
            "from SCons.Action import Action\n"
            "from scons_action_trace import install_scons_action_trace\n"
            "env = Environment(CC='/usr/bin/cc', MAXLINELENGTH='1')\n"
            "env['CCCOM'] = \"${TEMPFILE('$CC -o $TARGET -c $CFLAGS $CCFLAGS "
            "$_CCCOMCOM $SOURCES','$CCCOMSTR')}\"\n"
            "writer = install_scons_action_trace(\n"
            "    env,\n"
            f"    Path({str(trace)!r}),\n"
            f"    invocation_nonce={'55' * 32!r},\n"
            "    image_role=1,\n"
            f"    release_spec_sha256={'66' * 32!r},\n"
            ")\n"
            f"obj = env.Object(target={str(self.root / 'probe.o')!r}, source={str(source)!r})\n"
            "env.AddPostAction(obj, Action(writer.post_action, lambda target, source, env: ''))\n"
            "Default(obj)\n",
            encoding="utf-8",
        )
        completed = subprocess.run(
            [str(python), "-E", "-s", "-B", str(scons), "-Q", "-f", str(sconstruct)],
            cwd=self.root,
            env={
                "HOME": str(self.root / "empty-home"),
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": os.defpath,
            },
            check=False,
            capture_output=True,
            timeout=30,
        )
        diagnostic = trace.read_text(encoding="utf-8") if trace.exists() else "<no trace>"
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace") + "\nTRACE:\n" + diagnostic,
        )
        records = [json.loads(line) for line in trace.read_text().splitlines()]
        actions = [record for record in records if record["kind"] == "action"]
        self.assertEqual(
            len(actions),
            1,
            [(action["logicalCommand"], action["responseFiles"]) for action in actions],
        )
        self.assertEqual(actions[0]["argv"][0], "/usr/bin/cc")
        self.assertEqual(actions[0]["targets"], [str(self.root / "probe.o")])
        self.assertEqual(len(actions[0]["responseFiles"]), 1)
        self.assertEqual(
            [record["kind"] for record in records],
            ["header", "action", "spawn", "spawn", "postAction", "trailer"],
        )
        self.assertEqual(records[-1]["spawnCount"], 2)
        captured = (
            trace.parent
            / f"{trace.name}.responses"
            / actions[0]["responseFiles"][0]["captureName"]
        )
        self.assertTrue(captured.read_bytes())


if __name__ == "__main__":
    unittest.main()
