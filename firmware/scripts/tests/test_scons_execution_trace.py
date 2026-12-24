#!/usr/bin/env python3

from __future__ import annotations

import hashlib
from functools import lru_cache
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from scons_execution_trace import (  # noqa: E402
    SconsExecutionTraceError,
    SconsExecutionTraceWriter,
    _command_contract,
    _delegate_code_sha256,
    _delegate_record,
    _parse_dependency_file,
    canonical_json_line,
    registered_command_action,
    registered_function_action,
)


def _escape(value: object) -> object:
    return value


def _delegate_constant_one(value: object) -> str:
    del value
    return "constant-one"


def _delegate_constant_two(value: object) -> str:
    del value
    return "constant-two"


def _delegate_nested_constant_one(value: object) -> str:
    del value

    def inner() -> str:
        return "nested-one"

    return inner()


def _delegate_nested_constant_two(value: object) -> str:
    del value

    def inner() -> str:
        return "nested-two"

    return inner()


def _metrics(target: object, source: object, environment: object) -> int:
    del target, source, environment
    return 0


def _resolved_program(value: str, path: str = "/usr/bin:/bin") -> Path:
    resolved = value if os.path.isabs(value) else shutil.which(value, path=path)
    if not resolved:
        raise AssertionError(f"test program is unavailable: {value}")
    return Path(os.path.abspath(resolved))


def _program_digest(value: str) -> str:
    return hashlib.sha256(_resolved_program(value).resolve(strict=True).read_bytes()).hexdigest()


@lru_cache(maxsize=1)
def _host_sdk_root() -> Path | None:
    if sys.platform != "darwin":
        return None
    # Apple clang emits SDKSettings.json even for a header-free C fixture.
    # Declare the real immutable SDK authority, including its receipt, rather
    # than allowing MacOSX.sdk aliases through the production dependency gate.
    value = subprocess.check_output(
        ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True
    ).strip()
    return Path(value).resolve(strict=True)


def _executable_authority_roots(values: tuple[str, ...]) -> tuple[Path, ...]:
    roots: set[Path] = set()
    for value in values:
        lexical = Path(os.path.abspath(value))
        resolved = lexical.resolve(strict=True)
        common = Path(os.path.commonpath((str(lexical), str(resolved))))
        if common == lexical or not common.is_dir():
            common = common.parent
        roots.add(common)
    return tuple(sorted(roots, key=lambda path: os.fsencode(str(path))))


def _child_environment_digest(environment: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for key in sorted(environment):
        digest.update(
            key.encode("utf-8")
            + b"\x00"
            + environment[key].encode("utf-8")
            + b"\x00"
        )
    return digest.hexdigest()


def _spawn_write_output(
    shell: object,
    escape: object,
    command: object,
    arguments: object,
    environment: object,
) -> int:
    del shell, escape, environment
    assert isinstance(arguments, (list, tuple))
    argv = shlex.split(" ".join(arguments), posix=True)
    if os.path.basename(str(command)) == "rm":
        Path(argv[1]).unlink()
        return 0
    if len(argv) == 2 and argv[1].startswith("@"):
        argv = [argv[0], *shlex.split(Path(argv[1][1:]).read_text(encoding="utf-8"))]
    output = argv[argv.index("-o") + 1]
    Path(output).write_bytes(b"command-output")
    return 0


def _spawn_noop(
    shell: object,
    escape: object,
    command: object,
    arguments: object,
    environment: object,
) -> int:
    del shell, escape, command, arguments, environment
    return 0


class SconsExecutionTraceTests(unittest.TestCase):
    def test_delegate_digest_binds_constants_not_only_opcode_bytes(self) -> None:
        self.assertEqual(
            _delegate_constant_one.__code__.co_code,
            _delegate_constant_two.__code__.co_code,
        )
        self.assertNotEqual(
            _delegate_record(_delegate_constant_one)["codeSha256"],
            _delegate_record(_delegate_constant_two)["codeSha256"],
        )
        self.assertEqual(
            _delegate_nested_constant_one.__code__.co_code,
            _delegate_nested_constant_two.__code__.co_code,
        )
        self.assertNotEqual(
            _delegate_record(_delegate_nested_constant_one)["codeSha256"],
            _delegate_record(_delegate_nested_constant_two)["codeSha256"],
        )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-scons-exec.")
        self.root = Path(self.temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir(mode=0o700)
        self.build = self.root / "build"
        self.build.mkdir(mode=0o700)
        self.temp = self.root / "tmp"
        self.temp.mkdir(mode=0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.previous_cwd = Path.cwd()
        os.chdir(self.root)

    def test_imported_pyc_and_audited_source_compile_have_same_delegate_digest(
        self,
    ) -> None:
        source_path = self.root / "delegate_fixture.py"
        pyc_path = self.root / "delegate_fixture.pyc"
        source = (
            "def escape(arg):\n"
            "    slash = '\\\\'\n"
            "    special = '\"$'\n"
            "    arg = arg.replace(slash, slash + slash)\n"
            "    for character in special:\n"
            "        arg = arg.replace(character, slash + character)\n"
            "    return '\"' + arg + '\"'\n"
        )
        source_path.write_text(source, encoding="utf-8")
        py_compile.compile(
            str(source_path), cfile=str(pyc_path), doraise=True
        )
        loader = importlib.machinery.SourcelessFileLoader(
            "delegate_fixture", str(pyc_path)
        )
        spec = importlib.util.spec_from_loader("delegate_fixture", loader)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        compiled_module = compile(
            source.encode("utf-8"), str(source_path), "exec", dont_inherit=True
        )
        source_code = next(
            item
            for item in compiled_module.co_consts
            if getattr(item, "co_name", None) == "escape"
        )
        self.assertEqual(
            _delegate_code_sha256(module.escape.__code__),
            _delegate_code_sha256(source_code),
        )

    def tearDown(self) -> None:
        os.chdir(self.previous_cwd)
        self.temporary.cleanup()

    def test_compiler_relative_source_is_bound_to_sealed_action_cwd(self) -> None:
        source = self.root / "lib" / "component" / "source.cpp"
        source.parent.mkdir(parents=True, mode=0o700)
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "source.cpp.o"
        arguments = [
            "/usr/bin/cc",
            "-MD",
            "-o",
            str(output),
            "-c",
            "lib/component/source.cpp",
        ]
        first = _command_contract(
            "compiler",
            Path("/usr/bin/cc"),
            arguments,
            (self.root,),
            (source,),
            (),
            action_cwd=self.root,
        )
        ambient = self.root / "unrelated-ambient-cwd"
        ambient.mkdir(mode=0o700)
        os.chdir(ambient)
        second = _command_contract(
            "compiler",
            Path("/usr/bin/cc"),
            arguments,
            (self.root,),
            (source,),
            (),
            action_cwd=self.root,
        )
        self.assertEqual(first, second)
        self.assertEqual(first.inputs, (source,))

        absolute_arguments = [*arguments[:-1], str(source)]
        self.assertEqual(
            _command_contract(
                "compiler",
                Path("/usr/bin/cc"),
                absolute_arguments,
                (self.root,),
                (source,),
                (),
                action_cwd=self.root,
            ).inputs,
            (source,),
        )

    def test_compiler_relative_source_aliases_and_wrong_roots_are_rejected(self) -> None:
        source = self.root / "lib" / "component" / "source.cpp"
        source.parent.mkdir(parents=True, mode=0o700)
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "source.cpp.o"
        for spelling in (
            "./lib/component/source.cpp",
            "lib/component/nested/../source.cpp",
            "../source.cpp",
            "component/source.cpp",
            "lib/component/wrong.cpp",
        ):
            with self.subTest(spelling=spelling):
                with self.assertRaisesRegex(
                    SconsExecutionTraceError,
                    "compiler argv does not contain its one planned source",
                ):
                    _command_contract(
                        "compiler",
                        Path("/usr/bin/cc"),
                        [
                            "/usr/bin/cc",
                            "-MD",
                            "-o",
                            str(output),
                            "-c",
                            spelling,
                        ],
                        (self.root,),
                        (source,),
                        (),
                        action_cwd=self.root,
                    )

    def test_esptool_production_images_require_exact_revision_bounded_argv(self) -> None:
        tool = self.root / "esptool"
        app_elf = self.build / "firmware.elf"
        app_bin = self.build / "firmware.bin"
        boot_elf = self.build / "bootloader.elf"
        boot_bin = self.build / "bootloader.bin"
        common = [
            str(tool),
            "--chip",
            "esp32",
            "elf2image",
            "--flash-mode",
            "dio",
            "--flash-freq",
            "40m",
            "--flash-size",
            "16MB",
            "--min-rev-full",
            "300",
            "--max-rev-full",
            "399",
        ]
        app = [*common, "--elf-sha256-offset", "0xb0", "-o", str(app_bin), str(app_elf)]
        boot = [*common, "-o", str(boot_bin), str(boot_elf)]
        self.assertEqual(
            _command_contract(
                "esptool",
                tool,
                app,
                (self.root,),
                (app_elf,),
                (),
                action_cwd=self.root,
            ).outputs,
            ((app_bin, "firmwareImage"),),
        )
        self.assertEqual(
            _command_contract(
                "esptool",
                tool,
                boot,
                (self.root,),
                (boot_elf,),
                (),
                action_cwd=self.root,
            ).outputs,
            ((boot_bin, "firmwareImage"),),
        )
        malformed = (
            [*app[:10], *app[14:]],
            [*app[:11], "299", *app[12:]],
            [*app[:10], *app[12:14], *app[10:12], *app[14:]],
            [*boot[:10], *boot[14:]],
        )
        for arguments in malformed:
            with self.subTest(arguments=arguments):
                source = boot_elf if arguments[-1] == str(boot_elf) else app_elf
                with self.assertRaisesRegex(
                    SconsExecutionTraceError,
                    "revision-bounded argv differs from production authority",
                ):
                    _command_contract(
                        "esptool",
                        tool,
                        arguments,
                        (self.root,),
                        (source,),
                        (),
                        action_cwd=self.root,
                    )

    def _writer(
        self,
        *,
        delegate: object = _spawn_write_output,
        tools: tuple[str, ...] = ("/usr/bin/cc",),
        root: Path | None = None,
        evidence: Path | None = None,
        build: Path | None = None,
        temporary: Path | None = None,
        immutable: tuple[Path, ...] = (),
        executable_roots: tuple[Path, ...] | None = None,
    ) -> SconsExecutionTraceWriter:
        root = root or self.root
        evidence = evidence or self.evidence
        build = build or self.build
        temporary = temporary or self.temp
        tool_paths = tuple(str(_resolved_program(tool)) for tool in tools)
        shell_path = str(_resolved_program("/bin/sh"))
        child_environment = {
            "HOME": str(root / "home"),
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "SOURCE_DATE_EPOCH": "1787760000",
            "TMPDIR": str(temporary),
            "TZ": "UTC",
        }
        sdk = _host_sdk_root() if "/usr/bin/cc" in tools else None
        if sdk is not None:
            child_environment["SDKROOT"] = str(sdk)
            immutable = (*immutable, sdk)
        return SconsExecutionTraceWriter(
            evidence,
            build_root=build,
            project_directory=root,
            temporary_directory=temporary,
            authorized_input_roots=(root,),
            immutable_input_roots=immutable,
            invocation_nonce="11" * 32,
            image_role=1,
            release_spec_sha256="22" * 32,
            build_context_sha256="33" * 32,
            source_manifest_sha256="44" * 32,
            toolchain_manifest_sha256="55" * 32,
            build_environment_sha256=_child_environment_digest(child_environment),
            authorized_delegate=delegate,
            authorized_escape=_escape,
            authorized_shells={shell_path: _program_digest("/bin/sh")},
            authorized_tools={
                str(_resolved_program(tool)): _program_digest(tool) for tool in tools
            },
            authorized_executable_roots=(
                executable_roots
                if executable_roots is not None
                else _executable_authority_roots((shell_path, *tool_paths))
            ),
            authorized_child_environment=child_environment,
        )

    def _case_directories(self, name: str) -> tuple[Path, Path, Path, Path]:
        root = self.root / name
        root.mkdir(mode=0o700)
        evidence = root / "evidence"
        evidence.mkdir(mode=0o700)
        build = root / "build"
        build.mkdir(mode=0o700)
        temporary = root / "tmp"
        temporary.mkdir(mode=0o700)
        return root, evidence, build, temporary

    @staticmethod
    def _python_tool(root: Path, name: str, body: str) -> tuple[Path, Path]:
        runtime = Path(sys.executable).resolve(strict=True)
        tool = root / name
        tool.write_text(f"#!{runtime}\n{body}", encoding="utf-8")
        tool.chmod(0o700)
        return tool, runtime

    def _records(self) -> list[dict[str, object]]:
        return [
            json.loads(line)
            for line in (self.evidence / "scons-execution.jsonl").read_text(
                encoding="ascii"
            ).splitlines()
        ]

    @staticmethod
    def _command(
        action_id: str,
        display: str,
        tool_kind: str = "compiler",
        prerequisite_paths: tuple[Path, ...] = (),
    ):
        return registered_command_action(
            action_id,
            expected_display=display,
            action_material=("command:" + display).encode("utf-8"),
            tool_kind=tool_kind,
            prerequisite_paths=prerequisite_paths,
        )

    @staticmethod
    def _spawn(
        writer: SconsExecutionTraceWriter,
        delegate: object,
        tool: str,
        raw_arguments: list[str],
        environment: dict[str, str] | None = None,
    ) -> int:
        environment = environment or dict(writer._authorized_child_environment)
        escaped = [writer.escape_argument(argument) for argument in raw_arguments]
        return writer.run_spawn(
            delegate,
            "/bin/sh",
            writer._escape_callback,
            writer.escape_argument(tool),
            escaped,
            environment,
        )

    def test_response_bytes_spawn_status_output_and_explicit_seal_are_bound(self) -> None:
        source = self.root / "main.c"
        output = self.build / "main.c.o"
        response = self.temp / "command.rsp"
        source.write_bytes(b"int main(void) { return 0; }\n")
        response.write_text(f"-MD -o {output} -c {source}\n", encoding="utf-8")
        os.chmod(response, 0o600)
        writer = self._writer()
        expanded = f"/usr/bin/cc -MD -o {output} -c {source}"
        writer.register_executor_plan([output], [source], [self._command("compile", expanded)])
        writer.display(
            f"Using tempfile {response} for command line:\n{expanded}",
            [output],
            [source],
            {},
        )
        writer.display(f"/usr/bin/cc @{response}", [output], [source], {})
        self._spawn(writer, _spawn_write_output, "/usr/bin/cc", ["/usr/bin/cc", f"@{response}"])
        self._spawn(writer, _spawn_write_output, "rm", ["rm", str(response)])
        writer.post_action([output], [source], {})
        marker = writer.seal()

        records = self._records()
        self.assertEqual(
            [record["kind"] for record in records],
            [
                "header",
                "actionPlan",
                "display",
                "display",
                "spawn",
                "spawn",
                "executorPostAction",
                "trailer",
            ],
        )
        spawn = records[4]
        self.assertEqual(spawn["returnStatus"], 0)
        self.assertEqual(spawn["expandedArguments"], expanded.split())
        self.assertEqual(spawn["expandedDisplayId"], 1)
        cleanup = records[5]
        self.assertEqual(cleanup["decodedArguments"], ["rm", str(response)])
        self.assertEqual(cleanup["executionMode"], "owned-unlink-v1")
        self.assertFalse(response.exists())
        captured = self.evidence / "responses" / spawn["responseFiles"][0]["captureName"]
        self.assertTrue(captured.read_bytes())
        self.assertEqual(records[6]["displayIds"], [1, 2])
        self.assertEqual(
            marker["traceSha256"],
            hashlib.sha256((self.evidence / "scons-execution.jsonl").read_bytes()).hexdigest(),
        )

    def test_forwarded_response_file_is_rejected_before_execution(self) -> None:
        source = self.root / "forwarded.c"
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "forwarded.c.o"
        response = self.temp / "linker.rsp"
        response.write_text("-T attacker.ld\n", encoding="utf-8")
        response.chmod(0o600)
        arguments = [
            "/usr/bin/cc",
            f"-Wl,@{response}",
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer()
        writer.register_executor_plan(
            [output], [source], [self._command("compile", display)]
        )
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(
            SconsExecutionTraceError, "forwarded response files"
        ):
            self._spawn(writer, _spawn_write_output, "/usr/bin/cc", arguments)
        writer.abort_close()

    def test_assembler_forwarded_response_files_are_rejected_before_execution(self) -> None:
        cases = (
            ("wa", lambda path: [f"-Wa,@{path}"]),
            ("xassembler", lambda path: ["-Xassembler", f"@{path}"]),
            ("xassembler-attached", lambda path: [f"-Xassembler=@{path}"]),
        )
        original_cwd = Path.cwd()
        for name, forwarded in cases:
            with self.subTest(name=name):
                root, evidence, build, temporary = self._case_directories(
                    f"forwarded-assembler-{name}"
                )
                os.chdir(root)
                writer: SconsExecutionTraceWriter | None = None
                try:
                    source = root / "forwarded.S"
                    source.write_text(".text\n", encoding="utf-8")
                    output = build / "forwarded.S.o"
                    response = temporary / "assembler.rsp"
                    response.write_text("--MD injected.d\n", encoding="utf-8")
                    response.chmod(0o600)
                    arguments = [
                        "/usr/bin/cc",
                        *forwarded(response),
                        "-MD",
                        "-o",
                        str(output),
                        "-c",
                        str(source),
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", display)]
                    )
                    writer.display(display, [output], [source], {})
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError, "forwarded response files"
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                        )
                    self.assertFalse(output.exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

    def test_tempfile_cleanup_rejects_every_noncanonical_encoding(self) -> None:
        cases = (
            ("absolute-rm", "/bin/rm", lambda response: ["/bin/rm", str(response)]),
            ("delete-token", "del", lambda response: ["del", str(response)]),
            ("force-flag", "rm", lambda response: ["rm", "-f", str(response)]),
            ("wrong-path", "rm", lambda response: ["rm", str(response) + ".other"]),
        )
        original_cwd = Path.cwd()
        for name, tool, arguments in cases:
            with self.subTest(name=name):
                root, evidence, build, temporary = self._case_directories(name)
                os.chdir(root)
                writer: SconsExecutionTraceWriter | None = None
                try:
                    source = root / "main.c"
                    output = build / "main.c.o"
                    response = temporary / "command.rsp"
                    source.write_text("int value;\n", encoding="utf-8")
                    response.write_text(
                        f"-MD -o {output} -c {source}\n", encoding="utf-8"
                    )
                    response.chmod(0o600)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    expanded = f"/usr/bin/cc -MD -o {output} -c {source}"
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", expanded)]
                    )
                    writer.display(
                        f"Using tempfile {response} for command line:\n{expanded}",
                        [output],
                        [source],
                        {},
                    )
                    writer.display(f"/usr/bin/cc @{response}", [output], [source], {})
                    self._spawn(
                        writer,
                        _spawn_write_output,
                        "/usr/bin/cc",
                        ["/usr/bin/cc", f"@{response}"],
                    )
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError, "cleanup command is not exact"
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            tool,
                            arguments(response),
                        )
                    self.assertTrue(response.exists())
                    self.assertFalse((evidence / "complete.json").exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

    def test_dependency_switch_and_environment_smuggling_is_rejected(self) -> None:
        cases = (
            ("duplicate-md", ["-MD"]),
            ("mmd", ["-MMD"]),
            ("mf", ["-MF", "attacker.d"]),
            ("wp", ["-Wp,-MMD,attacker.d"]),
            ("wa", ["-Wa,--MD,attacker.d"]),
            ("xassembler", ["-Xassembler", "--MD"]),
            ("xassembler-attached", ["-Xassembler=--MD"]),
            ("xpreprocessor", ["-Xpreprocessor=-MMD"]),
        )
        original_cwd = Path.cwd()
        for name, injected in cases:
            with self.subTest(name=name):
                root, evidence, build, temporary = self._case_directories(
                    f"dependency-{name}"
                )
                os.chdir(root)
                writer: SconsExecutionTraceWriter | None = None
                try:
                    source = root / "main.c"
                    output = build / "main.c.o"
                    source.write_text("int value;\n", encoding="utf-8")
                    arguments = [
                        "/usr/bin/cc",
                        "-MD",
                        *injected,
                        "-o",
                        str(output),
                        "-c",
                        str(source),
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", display)]
                    )
                    writer.display(display, [output], [source], {})
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError, "dependency switch|exactly one plain -MD"
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                        )
                    self.assertFalse(output.exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

        for variable in (
            "COMPILER_PATH",
            "DEPENDENCIES_OUTPUT",
            "LD_PRELOAD",
            "PYTHONPATH",
            "SUNPRO_DEPENDENCIES",
        ):
            with self.subTest(environment=variable):
                root, evidence, build, temporary = self._case_directories(
                    f"environment-{variable.lower()}"
                )
                os.chdir(root)
                writer = None
                try:
                    source = root / "main.c"
                    output = build / "main.c.o"
                    source.write_text("int value;\n", encoding="utf-8")
                    arguments = [
                        "/usr/bin/cc",
                        "-MD",
                        "-o",
                        str(output),
                        "-c",
                        str(source),
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", display)]
                    )
                    writer.display(display, [output], [source], {})
                    environment = {
                        "LANG": "C",
                        "PATH": "/usr/bin:/bin",
                        variable: "attacker.d",
                    }
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError, "execution-injection variable"
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                            environment,
                        )
                    self.assertFalse(output.exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

        for name, mutate, error_pattern in (
            (
                "missing-source-date-epoch",
                lambda environment: environment.pop("SOURCE_DATE_EPOCH"),
                "lacks required sealed keys",
            ),
            (
                "noncanonical-source-date-epoch",
                lambda environment: environment.__setitem__(
                    "SOURCE_DATE_EPOCH", "01787760000"
                ),
                "canonical supported epoch",
            ),
            (
                "nondeterministic-python-hash-seed",
                lambda environment: environment.__setitem__("PYTHONHASHSEED", "random"),
                "deterministic pinned value",
            ),
        ):
            with self.subTest(reproducible_environment=name):
                root, evidence, build, temporary = self._case_directories(name)
                os.chdir(root)
                writer = None
                try:
                    source = root / "main.c"
                    output = build / "main.c.o"
                    source.write_text("int value;\n", encoding="utf-8")
                    arguments = [
                        "/usr/bin/cc",
                        "-MD",
                        "-o",
                        str(output),
                        "-c",
                        str(source),
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", display)]
                    )
                    writer.display(display, [output], [source], {})
                    environment = dict(writer._authorized_child_environment)
                    mutate(environment)
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError, error_pattern
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                            environment,
                        )
                    self.assertFalse(output.exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

        root, evidence, build, temporary = self._case_directories(
            "environment-extra-safe-key"
        )
        os.chdir(root)
        writer = None
        try:
            source = root / "main.c"
            output = build / "main.c.o"
            source.write_text("int value;\n", encoding="utf-8")
            arguments = [
                "/usr/bin/cc",
                "-MD",
                "-o",
                str(output),
                "-c",
                str(source),
            ]
            display = " ".join(arguments)
            writer = self._writer(
                root=root,
                evidence=evidence,
                build=build,
                temporary=temporary,
            )
            writer.register_executor_plan(
                [output], [source], [self._command("compile", display)]
            )
            writer.display(display, [output], [source], {})
            changed_environment = dict(writer._authorized_child_environment)
            changed_environment["SAFE_EXTRA"] = "changed"
            with self.assertRaisesRegex(
                SconsExecutionTraceError, "differs from its hook-owned authority"
            ):
                self._spawn(
                    writer,
                    _spawn_write_output,
                    "/usr/bin/cc",
                    arguments,
                    changed_environment,
                )
        finally:
            if writer is not None:
                writer.abort_close()
            os.chdir(original_cwd)

    def test_compiler_child_tool_and_plugin_overrides_are_rejected(self) -> None:
        cases = (
            ("b-prefix", [f"-B{self.root / 'redirected-tools'}"]),
            ("specs", [f"--specs={self.root / 'attacker.specs'}"]),
            ("wrapper", ["-wrapper", "/usr/bin/true"]),
            ("compiler-plugin", [f"-fplugin={self.root / 'plugin.so'}"]),
            ("plugin-directory", [f"-iplugindir={self.root / 'plugins'}"]),
            ("linker-selector", ["-fuse-ld=attacker"]),
            ("xlinker-plugin", ["-Xlinker", f"--plugin={self.root / 'plugin.so'}"]),
            ("forwarded-linker-plugin", [f"-Wl,--plugin={self.root / 'plugin.so'}"]),
        )
        original_cwd = Path.cwd()
        for name, injected in cases:
            with self.subTest(name=name):
                root, evidence, build, temporary = self._case_directories(
                    f"compiler-driver-{name}"
                )
                os.chdir(root)
                writer: SconsExecutionTraceWriter | None = None
                try:
                    source = root / "main.c"
                    source.write_text("int value;\n", encoding="utf-8")
                    output = build / "main.c.o"
                    arguments = [
                        "/usr/bin/cc",
                        "-MD",
                        *injected,
                        "-o",
                        str(output),
                        "-c",
                        str(source),
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", display)]
                    )
                    writer.display(display, [output], [source], {})
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError,
                        "tool search authority|unauthorized linker plugin",
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                        )
                    self.assertFalse(output.exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

    def test_unreceipted_compiler_side_outputs_are_rejected(self) -> None:
        cases = (
            ("save-temps", ["-save-temps=obj"]),
            ("dump", ["-fdump-tree-all"]),
            ("profile", ["-fprofile-generate"]),
            ("stack-usage", ["-fstack-usage"]),
            ("optimization-report", ["-fopt-info=optimization.txt"]),
            ("link-dependency", ["-Wl,--dependency-file=linker.d"]),
        )
        original_cwd = Path.cwd()
        for name, injected in cases:
            with self.subTest(name=name):
                root, evidence, build, temporary = self._case_directories(
                    f"compiler-side-output-{name}"
                )
                os.chdir(root)
                writer: SconsExecutionTraceWriter | None = None
                try:
                    source = root / "main.c"
                    source.write_text("int value;\n", encoding="utf-8")
                    output = build / "main.c.o"
                    arguments = [
                        "/usr/bin/cc",
                        "-MD",
                        *injected,
                        "-o",
                        str(output),
                        "-c",
                        str(source),
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output], [source], [self._command("compile", display)]
                    )
                    writer.display(display, [output], [source], {})
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError, "unreceipted.*side output"
                    ):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                        )
                    self.assertFalse(output.exists())
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(original_cwd)

    def test_writable_and_immutable_input_roots_must_not_overlap(self) -> None:
        nested = self.root / "nested-authority"
        nested.mkdir(mode=0o700)
        with self.assertRaisesRegex(SconsExecutionTraceError, "roots overlap"):
            self._writer(immutable=(nested,))

        authority = self.root / "authority"
        authority.mkdir(mode=0o700)
        writable = authority / "writable"
        writable.mkdir(mode=0o700)
        evidence = self.root / "overlap-evidence"
        evidence.mkdir(mode=0o700)
        build = writable / "build"
        build.mkdir(mode=0o700)
        temporary = writable / "tmp"
        temporary.mkdir(mode=0o700)
        with self.assertRaisesRegex(SconsExecutionTraceError, "roots overlap"):
            self._writer(
                root=writable,
                evidence=evidence,
                build=build,
                temporary=temporary,
                immutable=(authority,),
            )

    def test_executable_symlink_must_stay_inside_and_match_its_authority(self) -> None:
        outside_link = self.root / "outside-cc"
        outside_link.symlink_to("/usr/bin/cc")
        with self.assertRaisesRegex(
            SconsExecutionTraceError, "resolves outside its executable authority root"
        ):
            self._writer(
                tools=(str(outside_link),),
                executable_roots=(self.root, Path("/bin")),
            )

        first = self.root / "first-tool"
        second = self.root / "second-tool"
        shutil.copyfile("/usr/bin/true", first)
        shutil.copyfile("/usr/bin/true", second)
        first.chmod(0o700)
        second.chmod(0o700)
        selected = self.root / "selected-tool"
        selected.symlink_to(first.name)
        source = self.root / "retarget.c"
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "retarget.c.o"
        arguments = [
            str(selected),
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer(
            tools=(str(selected),),
            executable_roots=(self.root, Path("/bin")),
        )
        writer.register_executor_plan(
            [output], [source], [self._command("compile", display)]
        )
        writer.display(display, [output], [source], {})
        selected.unlink()
        selected.symlink_to(second.name)
        with self.assertRaisesRegex(SconsExecutionTraceError, "not exactly authorized"):
            self._spawn(writer, _spawn_write_output, str(selected), arguments)
        writer.abort_close()

    def test_direct_tool_is_rechecked_after_the_execution_boundary(self) -> None:
        tool = self.root / "mutable-compiler"
        shutil.copyfile("/usr/bin/true", tool)
        tool.chmod(0o700)
        source = self.root / "main.c"
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "main.c.o"
        arguments = [
            str(tool),
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer(
            tools=(str(tool),),
            executable_roots=(self.root, Path("/bin")),
        )
        writer.register_executor_plan(
            [output], [source], [self._command("compile", display)]
        )
        writer.display(display, [output], [source], {})

        def mutate_tool(
            argv: list[str], environment: dict[str, str], cwd: Path
        ) -> int:
            del argv, environment, cwd
            tool.write_bytes(tool.read_bytes() + b"changed")
            return 0

        with mock.patch.object(writer, "_direct_execute", side_effect=mutate_tool):
            with self.assertRaisesRegex(
                SconsExecutionTraceError, "tool authority changed during execution"
            ):
                self._spawn(
                    writer,
                    _spawn_write_output,
                    str(tool),
                    arguments,
                )
        writer.abort_close()
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_cross_root_interpreter_symlink_is_bound_to_both_authorities(self) -> None:
        root, evidence, build, temporary = self._case_directories(
            "cross-root-interpreter"
        )
        lexical_authority = root / "toolchain-penv"
        resolved_authority = root / "runtime"
        lexical_authority.mkdir(mode=0o700)
        resolved_authority.mkdir(mode=0o700)
        runtime = resolved_authority / "python"
        shutil.copyfile("/usr/bin/true", runtime)
        runtime.chmod(0o700)
        interpreter = lexical_authority / "python"
        interpreter.symlink_to(runtime)
        old_cwd = Path.cwd()
        os.chdir(root)
        writer = None
        try:
            writer = self._writer(
                root=root,
                evidence=evidence,
                build=build,
                temporary=temporary,
                tools=(str(interpreter),),
                executable_roots=(
                    lexical_authority,
                    resolved_authority,
                    Path("/bin"),
                ),
            )
            header = json.loads(
                (evidence / "scons-execution.jsonl")
                .read_text(encoding="ascii")
                .splitlines()[0]
            )
            authority = next(
                item
                for item in header["authorizedTools"]
                if item["lexicalPath"] == str(interpreter)
            )
            self.assertEqual(authority["authorityRoot"], str(lexical_authority))
            self.assertEqual(
                authority["resolvedAuthorityRoot"], str(resolved_authority)
            )
            self.assertEqual(
                authority["symbolicLinks"][0]["linkText"], str(runtime)
            )
        finally:
            if writer is not None:
                writer.abort_close()
            os.chdir(old_cwd)

    def test_direct_esptool_launcher_and_shebang_interpreter_are_receipted(self) -> None:
        source = self.build / "firmware.elf"
        source.write_bytes(b"elf")
        output = self.build / "firmware.bin"
        esptool, runtime = self._python_tool(
            self.root,
            "esptool",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[arguments.index('-o') + 1]).write_bytes("
            "Path(arguments[-1]).read_bytes() + b'bin')\n",
        )
        arguments = [
            str(esptool),
            "--chip",
            "esp32",
            "elf2image",
            "--flash-mode",
            "dio",
            "--flash-freq",
            "40m",
            "--flash-size",
            "16MB",
            "--min-rev-full",
            "300",
            "--max-rev-full",
            "399",
            "--elf-sha256-offset",
            "0xb0",
            "-o",
            str(output),
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(esptool), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("elf2image", display, tool_kind="esptool")],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(esptool), arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        self.assertEqual(spawn["resolvedTool"], str(esptool))
        self.assertEqual(spawn["shebang"]["interpreter"]["lexicalPath"], str(runtime))
        self.assertEqual(
            [item["path"] for item in spawn["preInputs"]], [str(source)]
        )
        self.assertEqual(
            spawn["outputCandidates"],
            [{"path": str(output), "role": "firmwareImage"}],
        )

    def test_python_generator_launcher_is_an_exact_receipted_input(self) -> None:
        runtime = str(Path(sys.executable).resolve(strict=True))
        generator = self.root / "gen_esp32part.py"
        generator.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "Path(sys.argv[-1]).write_bytes(b'partition')\n",
            encoding="utf-8",
        )
        generator.chmod(0o700)
        source = self.root / "partitions.csv"
        source.write_text("# test\n", encoding="utf-8")
        output = self.build / "partitions.bin"
        arguments = [
            runtime,
            str(generator),
            "-q",
            "--offset",
            "65536",
            "--flash-size",
            "16MB",
            str(source),
            str(output),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(runtime,))
        writer.register_executor_plan(
            [output],
            [source],
            [
                self._command(
                    "partition",
                    display,
                    tool_kind="partition",
                    prerequisite_paths=(generator,),
                )
            ],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, runtime, arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(
            record for record in self._records() if record["kind"] == "spawn"
        )
        self.assertEqual(
            [item["path"] for item in spawn["preInputs"]],
            [str(generator), str(source)],
        )

        with tempfile.TemporaryDirectory(prefix="rangelink-outside-launcher.") as outside:
            outside_generator = Path(outside) / "gen_esp32part.py"
            outside_generator.write_text(generator.read_text(encoding="utf-8"), encoding="utf-8")
            outside_generator.chmod(0o700)
            root, evidence, build, temporary = self._case_directories(
                "outside-generator-case"
            )
            old_cwd = Path.cwd()
            os.chdir(root)
            rejected_writer = None
            try:
                case_source = root / "partitions.csv"
                case_source.write_text("# test\n", encoding="utf-8")
                case_output = build / "partitions.bin"
                case_arguments = [
                    runtime,
                    str(outside_generator),
                    "-q",
                    "--offset",
                    "65536",
                    "--flash-size",
                    "16MB",
                    str(case_source),
                    str(case_output),
                ]
                case_display = " ".join(case_arguments)
                rejected_writer = self._writer(
                    root=root,
                    evidence=evidence,
                    build=build,
                    temporary=temporary,
                    tools=(runtime,),
                )
                rejected_writer.register_executor_plan(
                    [case_output],
                    [case_source],
                    [
                        self._command(
                            "partition",
                            case_display,
                            tool_kind="partition",
                            prerequisite_paths=(outside_generator,),
                        )
                    ],
                )
                rejected_writer.display(
                    case_display, [case_output], [case_source], {}
                )
                with self.assertRaisesRegex(
                    SconsExecutionTraceError, "partition generator escapes"
                ):
                    self._spawn(
                        rejected_writer,
                        _spawn_write_output,
                        runtime,
                        case_arguments,
                    )
            finally:
                if rejected_writer is not None:
                    rejected_writer.abort_close()
                os.chdir(old_cwd)

        root, evidence, build, temporary = self._case_directories(
            "partition-launcher-position"
        )
        old_cwd = Path.cwd()
        os.chdir(root)
        rejected_writer = None
        try:
            expected_generator = root / "gen_esp32part.py"
            expected_generator.write_text(
                generator.read_text(encoding="utf-8"), encoding="utf-8"
            )
            expected_generator.chmod(0o700)
            preceding_generator = root / "preceding.py"
            preceding_generator.write_text(
                generator.read_text(encoding="utf-8"), encoding="utf-8"
            )
            preceding_generator.chmod(0o700)
            case_source = root / "partitions.csv"
            case_source.write_text("# test\n", encoding="utf-8")
            case_output = build / "partitions.bin"
            case_arguments = [
                runtime,
                str(preceding_generator),
                "-q",
                "--offset",
                "65536",
                "--flash-size",
                "16MB",
                str(case_source),
                str(case_output),
            ]
            case_display = " ".join(case_arguments)
            rejected_writer = self._writer(
                root=root,
                evidence=evidence,
                build=build,
                temporary=temporary,
                tools=(runtime,),
            )
            rejected_writer.register_executor_plan(
                [case_output],
                [case_source],
                [
                    self._command(
                        "partition",
                        case_display,
                        tool_kind="partition",
                        prerequisite_paths=(expected_generator,),
                    )
                ],
            )
            rejected_writer.display(
                case_display, [case_output], [case_source], {}
            )
            with self.assertRaisesRegex(
                SconsExecutionTraceError, "operands differ from the pinned graph"
            ):
                self._spawn(
                    rejected_writer,
                    _spawn_write_output,
                    runtime,
                    case_arguments,
                )
            self.assertFalse(case_output.exists())
        finally:
            if rejected_writer is not None:
                rejected_writer.abort_close()
            os.chdir(old_cwd)

    def test_partition_project_basename_is_bound_to_exact_planned_source(self) -> None:
        runtime = str(Path(sys.executable).resolve(strict=True))
        generator = self.root / "gen_esp32part.py"
        generator.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "Path(sys.argv[-1]).write_bytes(Path(sys.argv[-2]).read_bytes())\n",
            encoding="utf-8",
        )
        generator.chmod(0o700)
        source = self.root / "partitions_rangelink_16mb.csv"
        source.write_text("# production partition fixture\n", encoding="utf-8")
        output = self.build / "partitions.bin"
        arguments = [
            runtime,
            str(generator),
            "-q",
            "--offset",
            "65536",
            "--flash-size",
            "16MB",
            source.name,
            str(output),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(runtime,))
        writer.register_executor_plan(
            [output],
            [source],
            [
                self._command(
                    "partition-relative-source",
                    display,
                    tool_kind="partition",
                    prerequisite_paths=(generator,),
                )
            ],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, runtime, arguments)
        writer.post_action([output], [source], {})
        writer.seal()

        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        self.assertEqual(
            [item["path"] for item in spawn["preInputs"]],
            [str(generator), str(source)],
        )
        self.assertEqual(output.read_bytes(), source.read_bytes())

    def test_partition_relative_source_alias_spellings_are_rejected(self) -> None:
        runtime = str(Path(sys.executable).resolve(strict=True))
        for index, spelling in enumerate(
            ("./partitions.csv", "nested/../partitions.csv", "../partitions.csv")
        ):
            with self.subTest(spelling=spelling):
                root, evidence, build, temporary = self._case_directories(
                    f"partition-relative-alias-{index}"
                )
                generator = root / "gen_esp32part.py"
                generator.write_text(
                    "from pathlib import Path\n"
                    "import sys\n"
                    "Path(sys.argv[-1]).write_bytes(b'partition')\n",
                    encoding="utf-8",
                )
                generator.chmod(0o700)
                source = root / "partitions.csv"
                source.write_text("# test\n", encoding="utf-8")
                output = build / "partitions.bin"
                arguments = [
                    runtime,
                    str(generator),
                    "-q",
                    "--offset",
                    "65536",
                    "--flash-size",
                    "16MB",
                    spelling,
                    str(output),
                ]
                display = " ".join(arguments)
                writer = self._writer(
                    root=root,
                    evidence=evidence,
                    build=build,
                    temporary=temporary,
                    tools=(runtime,),
                )
                old_cwd = Path.cwd()
                os.chdir(root)
                try:
                    writer.register_executor_plan(
                        [output],
                        [source],
                        [
                            self._command(
                                "partition-relative-alias",
                                display,
                                tool_kind="partition",
                                prerequisite_paths=(generator,),
                            )
                        ],
                    )
                    writer.display(display, [output], [source], {})
                    with self.assertRaisesRegex(
                        SconsExecutionTraceError,
                        "canonical absolute path or pinned project basename",
                    ):
                        self._spawn(writer, _spawn_write_output, runtime, arguments)
                    self.assertFalse(output.exists())
                    self.assertFalse((evidence / "complete.json").exists())
                finally:
                    writer.abort_close()
                    os.chdir(old_cwd)

    def test_compiler_dependency_mutation_before_post_is_rejected(self) -> None:
        source = self.root / "mutate.c"
        output = self.build / "mutate.c.o"
        dependency = output.with_suffix(".d")
        source.write_text("int value;\n", encoding="utf-8")
        arguments = [
            "/usr/bin/cc",
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer()
        writer.register_executor_plan(
            [output], [source], [self._command("compile", display)]
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, "/usr/bin/cc", arguments)
        dependency.write_text(f"{output}: {source} injected.h\n", encoding="utf-8")
        with self.assertRaisesRegex(SconsExecutionTraceError, "output changed"):
            writer.post_action([output], [source], {})
        writer.abort_close()
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_linker_map_mutation_before_post_is_rejected(self) -> None:
        source = self.build / "input.o"
        source.write_bytes(b"object")
        output = self.build / "firmware.elf"
        mapping = self.build / "firmware.map"
        linker, runtime = self._python_tool(
            self.root,
            "test-linker",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "output = arguments[arguments.index('-o') + 1]\n"
            "source = next(value for value in arguments if value.endswith('.o'))\n"
            "mapping = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-Wl,-Map='))\n"
            "Path(output).write_bytes(Path(source).read_bytes())\n"
            "Path(mapping).write_text(f'LOAD {Path(source).resolve()}\\n', "
            "encoding='ascii')\n",
        )
        arguments = [
            str(linker),
            "-o",
            str(output),
            str(source),
            f"-Wl,-Map={mapping}",
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(linker), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("link", display, tool_kind="linker")],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(linker), arguments)
        mapping.write_text("mutated map\n", encoding="ascii")
        with self.assertRaisesRegex(SconsExecutionTraceError, "output changed"):
            writer.post_action([output], [source], {})
        writer.abort_close()
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_linker_accepts_one_unique_map_and_resolves_script_through_l_paths(self) -> None:
        source = self.build / "input.o"
        source.write_bytes(b"object")
        output = self.build / "firmware.elf"
        mapping = self.build / "firmware.map"
        script_directory = self.root / "linker-scripts"
        script_directory.mkdir(mode=0o700)
        script = script_directory / "memory.ld"
        script.write_text("SECTIONS {}\n", encoding="ascii")
        linker, runtime = self._python_tool(
            self.root,
            "test-linker",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "output = arguments[arguments.index('-o') + 1]\n"
            "source = next(value for value in arguments if value.endswith('.o'))\n"
            "mapping = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-Wl,-Map='))\n"
            "Path(output).write_bytes(Path(source).read_bytes())\n"
            "Path(mapping).write_text(f'LOAD {Path(source).resolve()}\\n', "
            "encoding='ascii')\n",
        )
        arguments = [
            str(linker),
            "-o",
            str(output),
            str(source),
            f"-L{script_directory}",
            "-Tmemory.ld",
            f"-Wl,-Map={mapping}",
            f"-Wl,--Map={mapping}",
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(linker), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("link", display, tool_kind="linker")],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(linker), arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        self.assertIn(str(script), [item["path"] for item in spawn["preInputs"]])
        self.assertEqual(
            [item["path"] for item in spawn["outputCandidates"]],
            [str(output), str(mapping)],
        )

    def test_linker_rejects_divergent_duplicate_map_outputs(self) -> None:
        source = self.build / "input.o"
        source.write_bytes(b"object")
        output = self.build / "firmware.elf"
        first_map = self.build / "first.map"
        second_map = self.build / "second.map"
        linker, runtime = self._python_tool(
            self.root,
            "test-linker",
            "raise SystemExit(99)\n",
        )
        arguments = [
            str(linker),
            "-o",
            str(output),
            str(source),
            f"-Wl,-Map={first_map}",
            f"-Wl,--Map={second_map}",
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(linker), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("link", display, tool_kind="linker")],
        )
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(SconsExecutionTraceError, "divergent map outputs"):
            self._spawn(writer, _spawn_write_output, str(linker), arguments)
        writer.abort_close()

    def test_linker_accepts_unforced_unique_static_library_resolution(self) -> None:
        source = self.build / "input.o"
        source.write_bytes(b"object")
        library_directory = self.root / "libraries"
        library_directory.mkdir(mode=0o700)
        archive = library_directory / "libfoo.a"
        archive.write_bytes(b"archive")
        output = self.build / "firmware.elf"
        mapping = self.build / "firmware.map"
        linker, runtime = self._python_tool(
            self.root,
            "unforced-static-linker",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[arguments.index('-o') + 1]).write_bytes(b'elf')\n"
            "source = next(value for value in arguments if value.endswith('.o'))\n"
            "mapping = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-Wl,-Map='))\n"
            "library_directory = next(value[2:] for value in arguments "
            "if value.startswith('-L'))\n"
            "archive = Path(library_directory) / 'libfoo.a'\n"
            "Path(mapping).write_text(f'LOAD {Path(source).resolve()}\\nLOAD "
            "{archive.resolve()}\\n', "
            "encoding='ascii')\n",
        )
        arguments = [
            str(linker),
            "-o",
            str(output),
            str(source),
            f"-L{library_directory}",
            "-lfoo",
            f"-Wl,-Map={mapping}",
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(linker), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("link", display, tool_kind="linker")],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(linker), arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        self.assertIn(str(archive), [item["path"] for item in spawn["preInputs"]])
        self.assertEqual(spawn["linkerLibraryBindings"][0]["path"], str(archive))

    def test_linker_map_binds_implicit_static_libraries_without_load_order_assumption(
        self,
    ) -> None:
        source = self.build / "input.o"
        source.write_bytes(b"object")
        implicit_directory = self.root / "implicit-toolchain-libraries"
        implicit_directory.mkdir(mode=0o700)
        libc = implicit_directory / "libc.a"
        libm = implicit_directory / "libm.a"
        libc.write_bytes(b"libc")
        libm.write_bytes(b"libm")
        output = self.build / "firmware.elf"
        mapping = self.build / "firmware.map"
        linker, runtime = self._python_tool(
            self.root,
            "implicit-static-linker",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            f"source = {str(source)!r}\n"
            f"libc = {str(libc)!r}\n"
            f"libm = {str(libm)!r}\n"
            "Path(arguments[arguments.index('-o') + 1]).write_bytes(b'elf')\n"
            "mapping = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-Wl,-Map='))\n"
            "Path(mapping).write_text("
            "f'LOAD {source}\\nLOAD {libm}\\nLOAD {libc}\\n', encoding='ascii')\n",
        )
        arguments = [
            str(linker),
            "-o",
            str(output),
            str(source),
            "-lc",
            "-lm",
            "-lc",
            f"-Wl,-Map={mapping}",
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(linker), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("link", display, tool_kind="linker")],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(linker), arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        bindings = spawn["linkerLibraryBindings"]
        self.assertEqual(
            [item["path"] for item in bindings],
            [str(libc), str(libm), str(libc)],
        )
        self.assertEqual(bindings[0]["loadOrdinals"], bindings[2]["loadOrdinals"])
        self.assertEqual(
            [item["path"] for item in spawn["linkerMapLoads"]],
            [str(source), str(libm), str(libc)],
        )
        self.assertEqual(
            {item["path"] for item in spawn["postDiscoveredInputs"]},
            {str(source), str(libm), str(libc)},
        )

    def test_linker_rejects_dynamic_resolution_and_shared_inputs(self) -> None:
        for name, flavor, message in (
            ("dynamic-mode", "dynamic", "forbids dynamic-library mode"),
            ("competing-shared", "competing", "competing shared candidate"),
            ("shared-input", "shared", "forbids shared inputs"),
        ):
            with self.subTest(name=name):
                root, evidence, build, temporary = self._case_directories(
                    f"linker-{name}"
                )
                old_cwd = Path.cwd()
                os.chdir(root)
                writer = None
                try:
                    direct_object = build / "input.o"
                    direct_object.write_bytes(b"object")
                    library_directory = root / "libraries"
                    library_directory.mkdir(mode=0o700)
                    (library_directory / "libfoo.a").write_bytes(b"archive")
                    if flavor == "competing":
                        (library_directory / "libfoo.so").write_bytes(b"shared")
                    output = build / "firmware.elf"
                    mapping = build / "firmware.map"
                    library_arguments = (
                        ["-Wl,-Bdynamic"]
                        if flavor == "dynamic"
                        else (
                            [f"-L{library_directory}", "-lfoo"]
                            if flavor == "competing"
                            else [str(library_directory / "libfoo.so")]
                        )
                    )
                    arguments = [
                        "/usr/bin/cc",
                        "-o",
                        str(output),
                        str(direct_object),
                        *library_arguments,
                        f"-Wl,-Map={mapping}",
                    ]
                    display = " ".join(arguments)
                    writer = self._writer(
                        root=root,
                        evidence=evidence,
                        build=build,
                        temporary=temporary,
                    )
                    writer.register_executor_plan(
                        [output],
                        [direct_object],
                        [self._command("link", display, tool_kind="linker")],
                    )
                    writer.display(display, [output], [direct_object], {})
                    with self.assertRaisesRegex(SconsExecutionTraceError, message):
                        self._spawn(
                            writer,
                            _spawn_write_output,
                            "/usr/bin/cc",
                            arguments,
                        )
                finally:
                    if writer is not None:
                        writer.abort_close()
                    os.chdir(old_cwd)

    def test_cmake_linker_input_composite_binds_hidden_inputs(self) -> None:
        linker_directory = self.root / "framework/components/esp_system/ld"
        source_directory = linker_directory / "esp32"
        source_directory.mkdir(parents=True, mode=0o700)
        source = source_directory / "memory.ld.in"
        source.write_text("MEMORY {}\n", encoding="ascii")
        (linker_directory / "peer.ld").write_text("peer\n", encoding="ascii")
        config_directory = self.build / "config"
        config_directory.mkdir(mode=0o700)
        (config_directory / "sdkconfig.h").write_text(
            "#define VALUE 1\n", encoding="ascii"
        )
        target_directory = self.build / "esp-idf/esp_system/ld"
        target_directory.mkdir(parents=True, mode=0o700)
        output = target_directory / "memory.ld.in"
        generator = target_directory / "linker_script_generator.cmake"
        generator.write_text("# pinned generator\n", encoding="ascii")
        nested_compiler = self.root / "xtensa-esp32-elf-gcc"
        nested_compiler.write_bytes(b"pinned nested compiler")
        nested_compiler.chmod(0o700)
        cmake, runtime = self._python_tool(
            self.root,
            "cmake",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "target = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-DTARGET='))\n"
            "source = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-DSOURCE='))\n"
            "Path(target).write_bytes(Path(source).read_bytes() + b'generated\\n')\n",
        )
        arguments = [
            str(cmake),
            f"-DCC={nested_compiler}",
            f"-DSOURCE={source}",
            f"-DTARGET={output}",
            f"-DCONFIG_DIR={config_directory}",
            f"-DLD_DIR={linker_directory}",
            "-P",
            str(generator),
        ]
        display = " ".join(arguments)
        writer = self._writer(
            tools=(str(cmake), str(runtime), str(nested_compiler))
        )
        writer.register_executor_plan(
            [output],
            [source],
            [
                self._command(
                    "cmake-memory", display, tool_kind="cmakeLinkerInput"
                )
            ],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(cmake), arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        inputs = {item["path"]: item for item in spawn["preInputs"]}
        self.assertEqual(inputs[str(config_directory)]["kind"], "directoryTree")
        self.assertEqual(inputs[str(linker_directory)]["kind"], "directoryTree")
        self.assertIn(str(generator), inputs)
        self.assertEqual(
            [item["lexicalPath"] for item in spawn["compositeExecutables"]],
            [str(nested_compiler)],
        )

    def test_cmake_linker_input_rejects_noncanonical_option_order(self) -> None:
        linker_directory = self.root / "framework/components/esp_system/ld"
        source_directory = linker_directory / "esp32"
        source_directory.mkdir(parents=True, mode=0o700)
        source = source_directory / "sections.ld.in"
        source.write_bytes(b"sections")
        config_directory = self.build / "config"
        config_directory.mkdir(mode=0o700)
        target_directory = self.build / "esp-idf/esp_system/ld"
        target_directory.mkdir(parents=True, mode=0o700)
        output = target_directory / "sections.ld.in"
        generator = target_directory / "linker_script_generator.cmake"
        generator.write_bytes(b"generator")
        nested_compiler = self.root / "xtensa-esp32-elf-gcc"
        nested_compiler.write_bytes(b"compiler")
        nested_compiler.chmod(0o700)
        cmake, runtime = self._python_tool(
            self.root, "cmake", "raise SystemExit(99)\n"
        )
        arguments = [
            str(cmake),
            f"-DCC={nested_compiler}",
            f"-DSOURCE={source}",
            f"-DTARGET={output}",
            f"-DLD_DIR={linker_directory}",
            f"-DCONFIG_DIR={config_directory}",
            "-P",
            str(generator),
        ]
        display = " ".join(arguments)
        writer = self._writer(
            tools=(str(cmake), str(runtime), str(nested_compiler))
        )
        writer.register_executor_plan(
            [output],
            [source],
            [
                self._command(
                    "cmake-sections", display, tool_kind="cmakeLinkerInput"
                )
            ],
        )
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(SconsExecutionTraceError, "definition is missing"):
            self._spawn(writer, _spawn_write_output, str(cmake), arguments)
        writer.abort_close()
        self.assertFalse(output.exists())

    def test_linker_preprocessor_binds_both_include_trees(self) -> None:
        config_directory = self.build / "config"
        config_directory.mkdir(mode=0o700)
        (config_directory / "sdkconfig.h").write_text(
            "#define VALUE 1\n", encoding="ascii"
        )
        linker_directory = self.root / "framework/components/esp_system/ld"
        linker_directory.mkdir(parents=True, mode=0o700)
        source = self.build / "esp-idf/esp_system/ld/memory.ld.in"
        source.parent.mkdir(parents=True, mode=0o700)
        source.write_text("MEMORY {}\n", encoding="ascii")
        (linker_directory / "memory.inc").write_text("include\n", encoding="ascii")
        output = self.build / "memory.ld"
        compiler, runtime = self._python_tool(
            self.root,
            "xtensa-esp32-elf-gcc",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[arguments.index('-o') + 1]).write_bytes("
            "Path(arguments[arguments.index('-E') + 1]).read_bytes())\n",
        )
        arguments = [
            str(compiler),
            f"-I{config_directory}",
            f"-I{linker_directory}",
            "-C",
            "-P",
            "-x",
            "c",
            "-E",
            str(source),
            "-o",
            str(output),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(compiler), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [
                self._command(
                    "preprocess-memory", display, tool_kind="linkerPreprocessor"
                )
            ],
        )
        writer.display(display, [output], [source], {})
        self._spawn(writer, _spawn_write_output, str(compiler), arguments)
        writer.post_action([output], [source], {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        directory_inputs = {
            item["path"]
            for item in spawn["preInputs"]
            if item["kind"] == "directoryTree"
        }
        self.assertEqual(
            directory_inputs, {str(config_directory), str(linker_directory)}
        )

    def test_linker_preprocessor_rejects_flag_order_drift(self) -> None:
        config_directory = self.build / "config"
        config_directory.mkdir(mode=0o700)
        linker_directory = self.root / "framework/components/esp_system/ld"
        linker_directory.mkdir(parents=True, mode=0o700)
        source = self.build / "esp-idf/esp_system/ld/memory.ld.in"
        source.parent.mkdir(parents=True, mode=0o700)
        source.write_bytes(b"memory")
        output = self.build / "memory.ld"
        compiler, runtime = self._python_tool(
            self.root, "xtensa-esp32-elf-gcc", "raise SystemExit(99)\n"
        )
        arguments = [
            str(compiler),
            f"-I{config_directory}",
            f"-I{linker_directory}",
            "-P",
            "-C",
            "-x",
            "c",
            "-E",
            str(source),
            "-o",
            str(output),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(compiler), str(runtime)))
        writer.register_executor_plan(
            [output],
            [source],
            [
                self._command(
                    "preprocess-memory", display, tool_kind="linkerPreprocessor"
                )
            ],
        )
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(SconsExecutionTraceError, "command grammar"):
            self._spawn(writer, _spawn_write_output, str(compiler), arguments)
        writer.abort_close()
        self.assertFalse(output.exists())

    def test_ldgen_binds_script_configuration_fragments_tools_and_archives(self) -> None:
        source = self.build / "esp-idf/esp_system/ld/sections.ld.in"
        source.parent.mkdir(parents=True, mode=0o700)
        source.write_bytes(b"sections input")
        configuration = self.root / "sdkconfig.production"
        configuration.write_bytes(b"CONFIG_VALUE=y\n")
        fragments = [self.root / "first.lf", self.root / "second.lf"]
        for index, fragment in enumerate(fragments):
            fragment.write_text(f"fragment {index}\n", encoding="ascii")
        kconfig = self.root / "framework/Kconfig"
        kconfig.parent.mkdir(mode=0o700)
        kconfig.write_bytes(b"menu test\n")
        environment_file = self.build / "config.env"
        environment_file.write_bytes(b"{}\n")
        libraries_file = self.build / "ldgen_libraries_pio"
        libraries_file.write_bytes(b"libraries\n")
        objdump = self.root / "xtensa-esp32-elf-objdump"
        objdump.write_bytes(b"objdump")
        objdump.chmod(0o700)
        archives = [self.build / "libone.a", self.build / "libtwo.a"]
        for archive in archives:
            archive.write_bytes(b"archive")
        output = self.build / "sections.ld"
        launcher = self.root / "framework/tools/ldgen/ldgen.py"
        launcher.parent.mkdir(parents=True, mode=0o700)
        launcher.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[arguments.index('--output') + 1]).write_bytes(b'sections')\n",
            encoding="utf-8",
        )
        runtime = str(Path(sys.executable).resolve(strict=True))
        arguments = [
            runtime,
            str(launcher),
            "--input",
            str(source),
            "--config",
            str(configuration),
            "--fragments",
            *(str(fragment) for fragment in fragments),
            "--output",
            str(output),
            "--kconfig",
            str(kconfig),
            "--env-file",
            str(environment_file),
            "--libraries-file",
            str(libraries_file),
            "--objdump",
            str(objdump),
        ]
        display = " ".join(arguments)
        sources = [source]
        writer = self._writer(tools=(runtime, str(objdump)))
        writer.register_executor_plan(
            [output],
            sources,
            [
                self._command(
                    "ldgen-sections",
                    display,
                    tool_kind="ldgen",
                    prerequisite_paths=tuple(archives),
                )
            ],
        )
        writer.display(display, [output], sources, {})
        self._spawn(writer, _spawn_write_output, runtime, arguments)
        writer.post_action([output], sources, {})
        writer.seal()
        spawn = next(record for record in self._records() if record["kind"] == "spawn")
        plan = next(
            record for record in self._records() if record["kind"] == "actionPlan"
        )
        self.assertEqual(
            plan["actions"][0]["prerequisitePaths"],
            [str(archive) for archive in archives],
        )
        expected_inputs = {
            str(launcher),
            str(source),
            str(configuration),
            *(str(fragment) for fragment in fragments),
            str(kconfig),
            str(environment_file),
            str(libraries_file),
            *(str(archive) for archive in archives),
        }
        self.assertEqual(
            {item["path"] for item in spawn["preInputs"]}, expected_inputs
        )
        self.assertEqual(
            [item["lexicalPath"] for item in spawn["compositeExecutables"]],
            [str(objdump)],
        )

    def test_ldgen_rejects_missing_implicit_archive_source_receipts(self) -> None:
        source = self.build / "esp-idf/esp_system/ld/sections.ld.in"
        source.parent.mkdir(parents=True, mode=0o700)
        source.write_bytes(b"sections input")
        configuration = self.root / "sdkconfig.production"
        configuration.write_bytes(b"config")
        fragment = self.root / "sections.lf"
        fragment.write_bytes(b"fragment")
        kconfig = self.root / "Kconfig"
        kconfig.write_bytes(b"kconfig")
        environment_file = self.build / "config.env"
        environment_file.write_bytes(b"env")
        libraries_file = self.build / "ldgen_libraries_pio"
        libraries_file.write_bytes(b"libraries")
        objdump = self.root / "xtensa-esp32-elf-objdump"
        objdump.write_bytes(b"objdump")
        objdump.chmod(0o700)
        output = self.build / "sections.ld"
        launcher = self.root / "ldgen.py"
        launcher.write_bytes(b"raise SystemExit(99)\n")
        runtime = str(Path(sys.executable).resolve(strict=True))
        arguments = [
            runtime,
            str(launcher),
            "--input",
            str(source),
            "--config",
            str(configuration),
            "--fragments",
            str(fragment),
            "--output",
            str(output),
            "--kconfig",
            str(kconfig),
            "--env-file",
            str(environment_file),
            "--libraries-file",
            str(libraries_file),
            "--objdump",
            str(objdump),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(runtime,))
        writer.register_executor_plan(
            [output],
            [source],
            [self._command("ldgen-sections", display, tool_kind="ldgen")],
        )
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(SconsExecutionTraceError, "planned sources"):
            self._spawn(writer, _spawn_write_output, runtime, arguments)
        writer.abort_close()
        self.assertFalse(output.exists())

    def test_child_environment_must_be_an_exact_plain_dict(self) -> None:
        class ConfusedEnvironment(dict[str, str]):
            def get(self, key: str, default: object = None) -> object:
                if key == "PATH":
                    return "/attacker/bin"
                return super().get(key, default)

        source = self.root / "environment-subclass.c"
        output = self.build / "environment-subclass.c.o"
        source.write_text("int value;\n", encoding="utf-8")
        arguments = [
            "/usr/bin/cc",
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer()
        writer.register_executor_plan(
            [output], [source], [self._command("compile", display)]
        )
        writer.display(display, [output], [source], {})
        environment = ConfusedEnvironment(writer._authorized_child_environment)
        with self.assertRaisesRegex(SconsExecutionTraceError, "exact plain"):
            self._spawn(
                writer,
                _spawn_write_output,
                "/usr/bin/cc",
                arguments,
                environment,
            )
        writer.abort_close()
        self.assertFalse(output.exists())

    def test_status_zero_without_compiler_sidecar_is_receipted_and_rejected(self) -> None:
        source = self.root / "missing-dep.c"
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "missing-dep.c.o"
        tool, runtime = self._python_tool(
            self.root,
            "object-only-compiler",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[arguments.index('-o') + 1]).write_bytes(b'object')\n",
        )
        arguments = [
            str(tool),
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(tool), str(runtime)))
        writer.register_executor_plan(
            [output], [source], [self._command("compile", display)]
        )
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(
            SconsExecutionTraceError, "immediate SCons SPAWN output cannot be inspected"
        ):
            self._spawn(writer, _spawn_write_output, str(tool), arguments)
        records = self._records()
        spawn = next(record for record in records if record["kind"] == "spawn")
        self.assertEqual(spawn["returnStatus"], 0)
        self.assertTrue(spawn["receiptValidationFailed"])
        self.assertTrue(output.exists())
        self.assertFalse(output.with_suffix(".d").exists())
        writer.abort_close()
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_dependency_parser_deduplicates_safe_lexical_spellings(self) -> None:
        source = self.root / "main.c"
        header = self.root / "include/header.h"
        output = self.build / "main.c.o"
        source.write_text("int value;\n", encoding="utf-8")
        header.parent.mkdir(mode=0o700)
        header.write_text("#pragma once\n", encoding="utf-8")
        (header.parent / "nested").mkdir(mode=0o700)
        dependencies = _parse_dependency_file(
            (
                f"{output}: main.c {header} include/header.h "
                "include/nested/../header.h include/header.h main.c\n"
            ).encode("utf-8"),
            cwd=self.root,
            expected_target=output,
            expected_source=source,
        )
        self.assertEqual(dependencies, [source, header])

        alias = self.root / "alias.c"
        alias.symlink_to(source)
        with self.assertRaisesRegex(SconsExecutionTraceError, "symbolic-link or alias"):
            _parse_dependency_file(
                f"{output}: main.c alias.c\n".encode("utf-8"),
                cwd=self.root,
                expected_target=output,
                expected_source=source,
            )

    def test_variant_source_plan_binds_its_effective_rfile_input(self) -> None:
        class SourceNode:
            def __init__(self, path: Path) -> None:
                self.path = path

            def get_abspath(self) -> str:
                return str(self.path)

        class VariantNode(SourceNode):
            def __init__(self, path: Path, effective: SourceNode) -> None:
                super().__init__(path)
                self.effective = effective

            def rfile(self) -> SourceNode:
                return self.effective

        source = self.root / "source/main.c"
        source.parent.mkdir(mode=0o700)
        source.write_text("int value;\n", encoding="utf-8")
        variant = VariantNode(self.build / "variant/main.c", SourceNode(source))
        output = self.build / "variant/main.c.o"
        output.parent.mkdir(mode=0o700)
        compiler, runtime = self._python_tool(
            self.root,
            "variant-compiler",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "output = Path(arguments[arguments.index('-o') + 1])\n"
            "source = Path(arguments[-1])\n"
            "output.write_bytes(b'object')\n"
            "output.with_suffix('.d').write_text(f'{output}: {source}\\n', "
            "encoding='utf-8')\n",
        )
        arguments = [
            str(compiler),
            "-MD",
            "-o",
            str(output),
            "-c",
            str(source),
        ]
        display = " ".join(arguments)
        writer = self._writer(tools=(str(compiler), str(runtime)))
        writer.register_executor_plan(
            [output], [variant], [self._command("compile", display)]
        )
        writer.display(display, [output], [variant], {})
        self.assertEqual(
            self._spawn(writer, _spawn_write_output, str(compiler), arguments), 0
        )
        writer.post_action([output], [SourceNode(source)], {})
        records = self._records()
        plan = next(record for record in records if record["kind"] == "actionPlan")
        spawn = next(record for record in records if record["kind"] == "spawn")
        post = next(
            record for record in records if record["kind"] == "executorPostAction"
        )
        self.assertEqual(plan["sources"], [str(variant.path)])
        self.assertEqual(plan["effectiveSources"], [str(source)])
        self.assertEqual(spawn["effectiveSources"], [str(source)])
        self.assertEqual(spawn["preInputs"][0]["path"], str(source))
        self.assertEqual(post["sources"], [str(variant.path)])
        self.assertEqual(post["effectiveSources"], [str(source)])
        dependency_output = next(
            item for item in spawn["immediateOutputs"] if item["role"] == "dependency"
        )
        post_dependency = next(
            item for item in post["outputs"] if item["role"] == "dependency"
        )
        self.assertNotIn("dependencies", post_dependency)
        self.assertEqual(
            post_dependency["dependencyCount"], len(dependency_output["dependencies"])
        )
        self.assertEqual(
            post_dependency["dependenciesSha256"],
            hashlib.sha256(
                canonical_json_line(dependency_output["dependencies"])
            ).hexdigest(),
        )
        writer.abort_close()

    def test_only_adjacent_same_executor_archive_to_ranlib_may_reuse_output(self) -> None:
        archive_path, runtime = self._python_tool(
            self.root,
            "deterministic-ar",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[1]).write_bytes(b''.join("
            "Path(value).read_bytes() for value in arguments[2:]))\n",
        )
        ranlib_path, _ = self._python_tool(
            self.root,
            "deterministic-ranlib",
            "from pathlib import Path\n"
            "import sys\n"
            "archive = Path(sys.argv[2])\n"
            "archive.write_bytes(archive.read_bytes() + b'index')\n",
        )
        archive_tool = str(archive_path)
        ranlib_tool = str(ranlib_path)
        member = self.build / "member.o"
        member.write_bytes(b"member")
        archive = self.build / "libmember.a"
        archive_arguments = [archive_tool, "rcD", str(archive), str(member)]
        ranlib_arguments = [ranlib_tool, "-D", str(archive)]
        archive_display = " ".join(archive_arguments)
        ranlib_display = " ".join(ranlib_arguments)
        writer = self._writer(
            tools=(archive_tool, ranlib_tool, str(runtime))
        )
        writer.register_executor_plan(
            [archive],
            [member],
            [
                self._command("archive", archive_display, tool_kind="archive"),
                self._command("ranlib", ranlib_display, tool_kind="ranlib"),
            ],
        )
        writer.display(archive_display, [archive], [member], {})
        self._spawn(writer, _spawn_write_output, archive_tool, archive_arguments)
        writer.display(ranlib_display, [archive], [member], {})
        self._spawn(writer, _spawn_write_output, ranlib_tool, ranlib_arguments)
        writer.post_action([archive], [member], {})
        writer.seal()
        ranlib_spawn = next(
            record
            for record in self._records()
            if record["kind"] == "spawn" and record["toolKind"] == "ranlib"
        )
        self.assertEqual(
            ranlib_spawn["outputTransitions"],
            [
                {
                    "fromActionId": "archive",
                    "fromActionOrdinal": 0,
                    "fromRole": "archive",
                    "fromSpawnId": 1,
                    "path": str(archive),
                    "toActionId": "ranlib",
                    "toActionOrdinal": 1,
                    "toRole": "archiveIndex",
                }
            ],
        )

    def test_later_executor_cannot_reuse_an_existing_output(self) -> None:
        archive_path, runtime = self._python_tool(
            self.root,
            "separate-deterministic-ar",
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "Path(arguments[1]).write_bytes(b''.join("
            "Path(value).read_bytes() for value in arguments[2:]))\n",
        )
        ranlib_path, _ = self._python_tool(
            self.root,
            "separate-deterministic-ranlib",
            "from pathlib import Path\n"
            "import sys\n"
            "archive = Path(sys.argv[2])\n"
            "archive.write_bytes(archive.read_bytes() + b'index')\n",
        )
        archive_tool = str(archive_path)
        ranlib_tool = str(ranlib_path)
        member = self.build / "member.o"
        member.write_bytes(b"member")
        archive = self.build / "libmember.a"
        archive_arguments = [archive_tool, "rcD", str(archive), str(member)]
        archive_display = " ".join(archive_arguments)
        writer = self._writer(
            tools=(archive_tool, ranlib_tool, str(runtime))
        )
        writer.register_executor_plan(
            [archive],
            [member],
            [self._command("archive", archive_display, tool_kind="archive")],
        )
        writer.display(archive_display, [archive], [member], {})
        self._spawn(writer, _spawn_write_output, archive_tool, archive_arguments)
        writer.post_action([archive], [member], {})

        ranlib_arguments = [ranlib_tool, "-D", str(archive)]
        ranlib_display = " ".join(ranlib_arguments)
        writer.register_executor_plan(
            [archive],
            [archive],
            [self._command("ranlib", ranlib_display, tool_kind="ranlib")],
        )
        writer.display(ranlib_display, [archive], [archive], {})
        with self.assertRaisesRegex(
            SconsExecutionTraceError, "outside its exact archive-to-ranlib chain"
        ):
            self._spawn(writer, _spawn_write_output, ranlib_tool, ranlib_arguments)
        writer.abort_close()
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_generic_function_action_registration_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            SconsExecutionTraceError, "generic SCons FunctionAction registration is forbidden"
        ):
            registered_function_action(
                "metrics",
                expected_display="firmware_metrics",
                action_material=b"FunctionAction:firmware_metrics",
                function=_metrics,
            )

    def test_objcopy_cannot_be_registered_as_an_authoritative_tool_kind(self) -> None:
        with self.assertRaisesRegex(
            SconsExecutionTraceError, "command action tool kind is invalid"
        ):
            registered_command_action(
                "objcopy",
                expected_display="objcopy --add-section payload=/outside/input firmware.elf",
                action_material=b"pinned-objcopy-action",
                tool_kind="objcopy",
            )

    def test_unallowlisted_function_display_cannot_be_laundered_by_post(self) -> None:
        source = self.root / "input.c"
        output = self.build / "input.c.o"
        source.write_bytes(b"int main(void) { return 0; }\n")
        display = f"/usr/bin/cc -MD -o {output} -c {source}"
        writer = self._writer()
        writer.register_executor_plan([output], [source], [self._command("compile", display)])
        writer.display(display, [output], [source], {})
        self._spawn(
            writer,
            _spawn_write_output,
            "/usr/bin/cc",
            ["/usr/bin/cc", "-MD", "-o", str(output), "-c", str(source)],
        )
        with self.assertRaisesRegex(SconsExecutionTraceError, "extra action"):
            writer.display("evil_unallowlisted_function", [output], [source], {})
        writer.abort_close()
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_shell_control_payload_is_rejected_before_delegate(self) -> None:
        source = self.root / "attack.c"
        output = self.build / "attack.c.o"
        marker = self.root / "forged"
        source.write_text("int value;\n", encoding="utf-8")
        malicious = f"literal`touch {marker}`"
        display = f'/usr/bin/cc "{malicious}" -MD -o {output} -c {source}'
        writer = self._writer()
        writer.register_executor_plan([output], [source], [self._command("compile", display)])
        writer.display(display, [output], [source], {})
        status = self._spawn(
            writer,
            _spawn_write_output,
            "/usr/bin/cc",
            ["/usr/bin/cc", malicious, "-MD", "-o", str(output), "-c", str(source)],
        )
        self.assertNotEqual(status, 0)
        self.assertFalse(marker.exists())
        writer.abort_close()

    def test_quoted_shell_metacharacter_is_literal(self) -> None:
        source = self.root / "literal.c"
        output = self.build / "literal.c.o"
        source.write_text("int value;\n", encoding="utf-8")
        display = f'/usr/bin/cc "-DVALUE=literal;value" -MD -o {output} -c {source}'
        writer = self._writer()
        writer.register_executor_plan([output], [source], [self._command("compile", display)])
        writer.display(display, [output], [source], {})
        self._spawn(
            writer,
            _spawn_write_output,
            "/usr/bin/cc",
            [
                "/usr/bin/cc",
                "-DVALUE=literal;value",
                "-MD",
                "-o",
                str(output),
                "-c",
                str(source),
            ],
        )
        writer.post_action([output], [source], {})
        writer.seal()

    def test_preexisting_output_cannot_be_laundered_by_noop_delegate(self) -> None:
        source = self.root / "stale.c"
        source.write_text("int value;\n", encoding="utf-8")
        output = self.build / "stale.c.o"
        output.write_bytes(b"stale")
        display = f"/usr/bin/cc -MD -o {output} -c {source}"
        writer = self._writer()
        writer.register_executor_plan([output], [source], [self._command("compile", display)])
        writer.display(display, [output], [source], {})
        with self.assertRaisesRegex(SconsExecutionTraceError, "already exists"):
            self._spawn(
                writer,
                _spawn_write_output,
                "/usr/bin/cc",
                ["/usr/bin/cc", "-MD", "-o", str(output), "-c", str(source)],
            )
        writer.abort_close()

    def _run_pinned_scons(self, *, fail_tool: bool) -> subprocess.CompletedProcess[bytes]:
        configured = os.environ.get("RANGELINK_TEST_PLATFORMIO_CORE")
        core = (
            Path(configured)
            if configured
            else Path.home() / ".cache/rangelink-platformio/rangelink_production"
        )
        python = core / "penv/bin/python"
        scons = core / "packages/tool-scons/scons.py"
        if not python.exists() or not scons.exists():
            self.skipTest("set RANGELINK_TEST_PLATFORMIO_CORE to the audited test runtime")
        source = self.root / "probe.c"
        source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        output = self.build / ("probe.o" if fail_tool else "firmware.elf")
        marker = self.evidence / "complete.json"
        compiler = "/usr/bin/false" if fail_tool else "/usr/bin/cc"
        runtime = Path(sys.executable).resolve(strict=True)
        linker = self.root / "test-linker"
        linker.write_text(
            f"#!{runtime}\n"
            "from pathlib import Path\n"
            "import sys\n"
            "arguments = sys.argv[1:]\n"
            "output = arguments[arguments.index('-o') + 1]\n"
            "source = next(value for value in arguments if value.endswith('.o'))\n"
            "mapping = next(value.split('=', 1)[1] for value in arguments "
            "if value.startswith('-Wl,-Map='))\n"
            "Path(output).write_bytes(Path(source).read_bytes())\n"
            "Path(mapping).write_text(f'LOAD {Path(source).resolve()}\\n', "
            "encoding='ascii')\n",
            encoding="utf-8",
        )
        linker.chmod(0o700)
        shell = "sh"
        resolved_shell = str(_resolved_program(shell))
        authorized_tools = {
            compiler: _program_digest(compiler),
            str(linker): hashlib.sha256(linker.read_bytes()).hexdigest(),
            str(runtime): hashlib.sha256(runtime.read_bytes()).hexdigest(),
        }
        child_environment = {
            "HOME": str(self.root / "empty-home"),
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "SOURCE_DATE_EPOCH": "1787760000",
            "TMPDIR": str(self.temp),
            "TZ": "UTC",
        }
        sdk = _host_sdk_root() if not fail_tool else None
        if sdk is not None:
            child_environment["SDKROOT"] = str(sdk)
        executable_authority_roots = tuple(
            str(path)
            for path in _executable_authority_roots((resolved_shell, *authorized_tools))
        )
        action_fragment = (
            f"node = env.Object(target={str(output)!r}, source={str(source)!r})\n"
            "expected = env.subst('$CC -MD -o $TARGET -c $CFLAGS $CCFLAGS $_CCCOMCOM $SOURCES', "
            "target=node, source=node[0].sources)\n"
            "writer.register_executor_plan(node, node[0].sources, [\n"
            "    registered_command_action('compile', expected_display=expected, "
            "action_material=b'pinned-CCCOM', tool_kind='compiler'),\n"
            "])\n"
        ) if fail_tool else (
            f"object_node = env.Object(target={str(self.build / 'probe.o')!r}, "
            f"source={str(source)!r})\n"
            "compile_expected = env.subst('$CC -MD -o $TARGET -c $CFLAGS $CCFLAGS "
            "$_CCCOMCOM $SOURCES', target=object_node, source=object_node[0].sources)\n"
            "writer.register_executor_plan(object_node, object_node[0].sources, [\n"
            "    registered_command_action('compile', expected_display=compile_expected, "
            "action_material=b'pinned-CCCOM', tool_kind='compiler'),\n"
            "])\n"
            "env.AddPostAction(object_node, Action(writer.post_action, "
            "lambda target, source, env: ''))\n"
            "node = env.Command(\n"
            f"    target={str(output)!r}, source=object_node,\n"
            "    action=Action('$LINK -o $TARGET $SOURCE -Wl,-Map=${TARGET}.map'),\n"
            ")\n"
            "expected = env.subst('$LINK -o $TARGET $SOURCE -Wl,-Map=${TARGET}.map', "
            "target=node, source=node[0].sources)\n"
            "writer.register_executor_plan(node, node[0].sources, [\n"
            "    registered_command_action('link', expected_display=expected, "
            "action_material=b'pinned-LINK', tool_kind='linker'),\n"
            "])\n"
        )
        sconstruct = self.root / "SConstruct"
        sconstruct.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR.parents[1])!r})\n"
            "from SCons.Action import Action\n"
            "from firmware.scripts.scons_execution_trace import (install_scons_execution_trace, "
            "registered_command_action)\n"
            f"env = Environment(CC={compiler!r}, LINK={str(linker)!r}, "
            f"SHELL={shell!r}, MAXLINELENGTH='1', "
            f"TEMPFILEDIR={str(self.temp)!r}, ENV={child_environment!r})\n"
            "env['CCCOM'] = \"${TEMPFILE('$CC -o $TARGET -c $CFLAGS $CCFLAGS "
            "$_CCCOMCOM $SOURCES','$CCCOMSTR')}\"\n"
            "writer = install_scons_execution_trace(\n"
            f"    env, Path({str(self.evidence)!r}),\n"
            f"    build_root=Path({str(self.build)!r}),\n"
            f"    project_directory=Path({str(self.root)!r}),\n"
            f"    temporary_directory=Path({str(self.temp)!r}),\n"
            f"    authorized_input_roots=(Path({str(self.root)!r}),),\n"
            f"    immutable_input_roots={('(Path(' + repr(str(sdk)) + '),)') if sdk is not None else '()'},\n"
            f"    invocation_nonce={'11' * 32!r}, image_role=1,\n"
            f"    release_spec_sha256={'22' * 32!r}, build_context_sha256={'33' * 32!r},\n"
            f"    source_manifest_sha256={'44' * 32!r}, toolchain_manifest_sha256={'55' * 32!r},\n"
            f"    build_environment_sha256={_child_environment_digest(child_environment)!r},\n"
            f"    authorized_shells={{{resolved_shell!r}: {_program_digest(shell)!r}}},\n"
            f"    authorized_tools={authorized_tools!r},\n"
            f"    authorized_child_environment={child_environment!r},\n"
            f"    authorized_executable_roots=tuple(Path(value) for value in "
            f"{executable_authority_roots!r}),\n"
            ")\n"
            "env['CCCOM'] = \"${TEMPFILE('$CC -MD -o $TARGET -c $CFLAGS $CCFLAGS "
            "$_CCCOMCOM $SOURCES','$CCCOMSTR')}\"\n"
            + action_fragment
            + "env.AddPostAction(node, Action(writer.post_action, lambda target, source, env: ''))\n"
            "seal = env.Command(\n"
            f"    target={str(marker)!r}, source=node,\n"
            "    action=Action(writer.seal_action, lambda target, source, env: ''),\n"
            ")\n"
            "Default(seal)\n",
            encoding="utf-8",
        )
        return subprocess.run(
            [str(python), "-E", "-s", "-B", str(scons), "-Q", "-f", str(sconstruct)],
            cwd=self.root,
            env={"HOME": str(self.root / "empty-home"), "LANG": "C", "LC_ALL": "C", "PATH": os.defpath},
            check=False,
            capture_output=True,
            timeout=30,
        )

    def _run_pinned_scons_variant(
        self,
        *,
        variant_count: int = 1,
        jobs: int = 1,
        mapping_change: bool = False,
        post_mismatch: bool = False,
    ) -> tuple[subprocess.CompletedProcess[bytes], Path, tuple[Path, ...], tuple[Path, ...]]:
        configured = os.environ.get("RANGELINK_TEST_PLATFORMIO_CORE")
        core = (
            Path(configured)
            if configured
            else Path.home() / ".cache/rangelink-platformio/rangelink_production"
        )
        python = core / "penv/bin/python"
        scons = core / "packages/tool-scons/scons.py"
        if not python.exists() or not scons.exists():
            self.skipTest("set RANGELINK_TEST_PLATFORMIO_CORE to the audited test runtime")
        if variant_count not in (1, 2) or jobs not in (1, 2):
            raise AssertionError("variant fixture accepts only its audited one/two-node cases")

        source_directory = self.root / "source"
        source_directory.mkdir(mode=0o700)
        source = source_directory / "shared.c"
        source.write_text("int shared(void) { return 7; }\n", encoding="utf-8")
        variant_directories = tuple(
            self.build / f"variant-{index}" for index in range(variant_count)
        )
        logical_sources = tuple(path / source.name for path in variant_directories)
        outputs = tuple(path / "shared.o" for path in variant_directories)
        marker = self.evidence / "complete.json"
        compiler, runtime = self._python_tool(
            self.root,
            "variant-compiler",
            "from pathlib import Path\n"
            "import sys\n"
            "import time\n"
            "arguments = sys.argv[1:]\n"
            "if '-o' not in arguments:\n"
            "    raise SystemExit(0)\n"
            "output = Path(arguments[arguments.index('-o') + 1])\n"
            "source = Path(arguments[arguments.index('-c') + 1])\n"
            "time.sleep(0.15)\n"
            "output.write_bytes(source.read_bytes() + output.name.encode('ascii'))\n"
            "output.with_suffix('.d').write_text(f'{output}: {source}\\n', "
            "encoding='utf-8')\n",
        )
        shell = "sh"
        resolved_shell = str(_resolved_program(shell))
        authorized_tools = {
            str(compiler): hashlib.sha256(compiler.read_bytes()).hexdigest(),
            str(runtime): hashlib.sha256(runtime.read_bytes()).hexdigest(),
        }
        child_environment = {
            "HOME": str(self.root / "empty-home"),
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "SOURCE_DATE_EPOCH": "1787760000",
            "TMPDIR": str(self.temp),
            "TZ": "UTC",
        }
        executable_authority_roots = tuple(
            str(path)
            for path in _executable_authority_roots(
                (resolved_shell, *authorized_tools)
            )
        )
        variant_declarations = "".join(
            f"VariantDir({str(variant)!r}, {str(source_directory)!r}, duplicate=0)\n"
            for variant in variant_directories
        )
        object_declarations: list[str] = []
        for index, (logical_source, output) in enumerate(
            zip(logical_sources, outputs, strict=True)
        ):
            post = (
                f"def mismatched_post_{index}(target, source, env):\n"
                f"    return writer.post_action(target, [env.File({str(self.root / 'wrong.c')!r})], env)\n"
                f"env.AddPostAction(object_{index}, Action(mismatched_post_{index}, "
                "lambda target, source, env: ''))\n"
                if post_mismatch and index == 0
                else f"env.AddPostAction(object_{index}, Action(writer.post_action, "
                "lambda target, source, env: ''))\n"
            )
            object_declarations.append(
                f"object_{index} = env.Object(target={str(output)!r}, "
                f"source={str(logical_source)!r})\n"
                f"expected_{index} = env.subst('$CC -MD -o $TARGET -c $SOURCES', "
                f"target=object_{index}, source=object_{index}[0].sources)\n"
                f"writer.register_executor_plan(object_{index}, object_{index}[0].sources, [\n"
                f"    registered_command_action('compile-{index}', "
                f"expected_display=expected_{index}, action_material=b'pinned-variant-{index}', "
                "tool_kind='compiler'),\n"
                "])\n"
                + post
            )
        change_fragment = (
            f"Path({str(logical_sources[0])!r}).parent.mkdir(parents=True, exist_ok=True)\n"
            f"Path({str(logical_sources[0])!r}).write_text('int changed;\\n', encoding='utf-8')\n"
            if mapping_change
            else ""
        )
        object_names = ", ".join(f"object_{index}" for index in range(variant_count))
        sconstruct = self.root / "SConstruct.variant"
        sconstruct.write_text(
            "from pathlib import Path\n"
            "import SCons\n"
            "import sys\n"
            "if SCons.__version__ != '4.8.1':\n"
            "    raise RuntimeError('pinned SCons version differs')\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR.parents[1])!r})\n"
            "from SCons.Action import Action\n"
            "from firmware.scripts.scons_execution_trace import (install_scons_execution_trace, "
            "registered_command_action)\n"
            f"env = Environment(CC={str(compiler)!r}, SHELL={shell!r}, "
            f"MAXLINELENGTH='1000000', ENV={child_environment!r})\n"
            + variant_declarations
            + "writer = install_scons_execution_trace(\n"
            f"    env, Path({str(self.evidence)!r}),\n"
            f"    build_root=Path({str(self.build)!r}),\n"
            f"    project_directory=Path({str(self.root)!r}),\n"
            f"    temporary_directory=Path({str(self.temp)!r}),\n"
            f"    authorized_input_roots=(Path({str(self.root)!r}),),\n"
            f"    invocation_nonce={'11' * 32!r}, image_role=1,\n"
            f"    release_spec_sha256={'22' * 32!r}, build_context_sha256={'33' * 32!r},\n"
            f"    source_manifest_sha256={'44' * 32!r}, toolchain_manifest_sha256={'55' * 32!r},\n"
            f"    build_environment_sha256={_child_environment_digest(child_environment)!r},\n"
            f"    authorized_shells={{{resolved_shell!r}: {_program_digest(shell)!r}}},\n"
            f"    authorized_tools={authorized_tools!r},\n"
            f"    authorized_child_environment={child_environment!r},\n"
            f"    authorized_executable_roots=tuple(Path(value) for value in "
            f"{executable_authority_roots!r}),\n"
            ")\n"
            "env['CCCOM'] = '$CC -MD -o $TARGET -c $SOURCES'\n"
            + "".join(object_declarations)
            + change_fragment
            + "seal = env.Command(\n"
            f"    target={str(marker)!r}, source=[{object_names}],\n"
            "    action=Action(writer.seal_action, lambda target, source, env: ''),\n"
            ")\n"
            "Default(seal)\n",
            encoding="utf-8",
        )
        completed = subprocess.run(
            [
                str(python),
                "-E",
                "-s",
                "-B",
                str(scons),
                "-Q",
                f"-j{jobs}",
                "-f",
                str(sconstruct),
            ],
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
        return completed, source, logical_sources, outputs

    def test_pinned_scons_command_actions_are_receipted(self) -> None:
        completed = self._run_pinned_scons(fail_tool=False)
        diagnostic = (
            (self.evidence / "scons-execution.jsonl").read_text(encoding="ascii")
            if (self.evidence / "scons-execution.jsonl").exists()
            else "<no trace>"
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace") + "\n" + diagnostic,
        )
        records = self._records()
        posts = [item for item in records if item["kind"] == "executorPostAction"]
        self.assertEqual(
            [item["actionIds"] for item in posts],
            [["compile"], ["link"]],
        )
        cleanup_spawns = [
            item
            for item in records
            if item["kind"] == "spawn" and item["executionMode"] == "owned-unlink-v1"
        ]
        self.assertTrue(cleanup_spawns)
        self.assertTrue(all(item["decodedArguments"][0] == "rm" for item in cleanup_spawns))
        self.assertEqual(records[-1]["kind"], "trailer")

    def test_pinned_scons_variant_dir_binds_logical_and_effective_source(self) -> None:
        completed, source, logical_sources, outputs = self._run_pinned_scons_variant()
        diagnostic = (
            (self.evidence / "scons-execution.jsonl").read_text(encoding="ascii")
            if (self.evidence / "scons-execution.jsonl").exists()
            else "<no trace>"
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace") + "\n" + diagnostic,
        )
        records = self._records()
        plan = next(record for record in records if record["kind"] == "actionPlan")
        display = next(record for record in records if record["kind"] == "display")
        spawn = next(record for record in records if record["kind"] == "spawn")
        post = next(
            record for record in records if record["kind"] == "executorPostAction"
        )
        logical = str(logical_sources[0])
        effective = str(source)
        target = str(outputs[0])
        self.assertNotEqual(logical, effective)
        for record in (plan, display, post):
            self.assertEqual(record["sources"], [logical])
            self.assertEqual(record["effectiveSources"], [effective])
            self.assertEqual(record["targets"], [target])
        self.assertEqual(spawn["displaySources"], [logical])
        self.assertEqual(spawn["displayTargets"], [target])
        self.assertEqual(spawn["effectiveSources"], [effective])
        self.assertEqual(spawn["preInputs"][0]["path"], effective)
        spawned_source = Path(spawn["cwd"], spawn["expandedArguments"][-1]).resolve(
            strict=True
        )
        self.assertEqual(spawned_source, source)
        self.assertNotEqual(spawned_source, logical_sources[0])
        self.assertEqual(post["spawnIds"], [spawn["spawnId"]])
        self.assertEqual(records[-1]["kind"], "trailer")

    def test_pinned_scons_parallel_variants_isolate_same_effective_source(self) -> None:
        completed, source, logical_sources, outputs = self._run_pinned_scons_variant(
            variant_count=2,
            jobs=2,
        )
        diagnostic = (
            (self.evidence / "scons-execution.jsonl").read_text(encoding="ascii")
            if (self.evidence / "scons-execution.jsonl").exists()
            else "<no trace>"
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace") + "\n" + diagnostic,
        )
        records = self._records()
        plans = {
            record["targets"][0]: record
            for record in records
            if record["kind"] == "actionPlan"
        }
        spawns = {
            record["displayTargets"][0]: record
            for record in records
            if record["kind"] == "spawn" and record["toolKind"] == "compiler"
        }
        posts = {
            record["targets"][0]: record
            for record in records
            if record["kind"] == "executorPostAction"
        }
        self.assertEqual(set(plans), {str(output) for output in outputs})
        self.assertEqual(set(spawns), set(plans))
        self.assertEqual(set(posts), set(plans))
        for logical_source, output in zip(logical_sources, outputs, strict=True):
            target = str(output)
            for record in (plans[target], posts[target]):
                self.assertEqual(record["sources"], [str(logical_source)])
                self.assertEqual(record["effectiveSources"], [str(source)])
            self.assertEqual(spawns[target]["displaySources"], [str(logical_source)])
            self.assertEqual(spawns[target]["effectiveSources"], [str(source)])
            self.assertEqual(spawns[target]["preInputs"][0]["path"], str(source))
            self.assertEqual(posts[target]["spawnIds"], [spawns[target]["spawnId"]])
        self.assertEqual(len({record["spawnId"] for record in spawns.values()}), 2)
        self.assertEqual(records[-1]["kind"], "trailer")

    def test_pinned_scons_variant_mapping_change_has_no_success_trailer(self) -> None:
        completed, _, _, _ = self._run_pinned_scons_variant(mapping_change=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            "source-to-rfile mapping changed",
            completed.stderr.decode("utf-8", "replace"),
        )
        records = self._records()
        self.assertFalse(any(record["kind"] == "spawn" for record in records))
        self.assertFalse(any(record["kind"] == "trailer" for record in records))
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_pinned_scons_post_source_mismatch_has_no_success_trailer(self) -> None:
        completed, _, _, _ = self._run_pinned_scons_variant(post_mismatch=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            "post receipt has no exact executor plan",
            completed.stderr.decode("utf-8", "replace"),
        )
        records = self._records()
        self.assertTrue(any(record["kind"] == "spawn" for record in records))
        self.assertFalse(
            any(record["kind"] == "executorPostAction" for record in records)
        )
        self.assertFalse(any(record["kind"] == "trailer" for record in records))
        self.assertFalse((self.evidence / "complete.json").exists())

    def test_tempfile_tool_failure_has_no_post_or_success_trailer(self) -> None:
        completed = self._run_pinned_scons(fail_tool=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertFalse((self.evidence / "complete.json").exists())
        records = self._records()
        self.assertTrue(
            any(record["kind"] == "spawn" and record["returnStatus"] != 0 for record in records)
        )
        self.assertFalse(any(record["kind"] == "executorPostAction" for record in records))
        self.assertFalse(any(record["kind"] == "trailer" for record in records))


if __name__ == "__main__":
    unittest.main()
