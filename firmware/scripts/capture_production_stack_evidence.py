#!/usr/bin/env python3
"""Replay the exact sealed SCons compiler actions for stack evidence.

The authoritative input is the schema-3 SCons execution JSONL, never verbose
terminal text. Only the exact project translation-unit allowlist for the
selected image role is replayed. Each output is bound to the original action,
expanded argv, response captures, source bytes, compiler bytes and immutable
build binding before it can be consumed by the stack-budget gate.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Iterable

_SCRIPT_DIRECTORY = Path(__file__).resolve().parent
if str(_SCRIPT_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIRECTORY))

from ota_release_common import (  # noqa: E402
    canonical_json,
    role_compiled_translation_unit_set_sha256,
    role_project_owned_translation_unit_allowlist,
)


SCHEMA = "rangelink.production-stack-evidence.v3"
TRACE_MAX_BYTES = 512 * 1024 * 1024
TRACE_LINE_MAX_BYTES = 16 * 1024 * 1024
SOURCE_MAX_BYTES = 8 * 1024 * 1024
COMPILER_MAX_BYTES = 128 * 1024 * 1024
VERSION_MAX_BYTES = 64 * 1024
SDKCONFIG_MAX_BYTES = 1024 * 1024
_SOURCE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx"})
_DEPENDENCY_FLAGS = frozenset({"-MD", "-MMD", "-MP"})
_DEPENDENCY_VALUE_FLAGS = frozenset({"-MF", "-MT", "-MQ"})
_OPTIMIZATION_FLAGS = frozenset(
    {"-O0", "-O1", "-O2", "-O3", "-Og", "-Os", "-Oz", "-Ofast"}
)
_BINDING_KEYS = (
    "buildContextSha256",
    "buildEnvironmentSha256",
    "imageRole",
    "invocationNonce",
    "releaseSpecSha256",
    "sourceManifestSha256",
    "toolchainManifestSha256",
)


class StackCaptureError(RuntimeError):
    """The sealed trace cannot be replayed without ambiguity."""


@dataclass(frozen=True)
class CompilerAction:
    action_id: str
    binding: dict[str, object]
    compiler: Path
    cwd: Path
    escaped_arguments_sha256: str
    expanded_arguments: tuple[str, ...]
    original_output: Path
    relative_source: str
    response_file_set_sha256: str
    source: Path
    source_sha256: str
    spawn_id: int


@dataclass(frozen=True)
class TraceSnapshot:
    actions: tuple[CompilerAction, ...]
    sha256: str
    size: int


def _compile_output(
    arguments: tuple[str, ...], cwd: Path, display_targets: object
) -> Path:
    outputs: list[str] = []
    index = 1
    while index < len(arguments):
        value = arguments[index]
        if value == "-o":
            if index + 1 >= len(arguments):
                raise StackCaptureError("compiler action has a truncated -o")
            outputs.append(arguments[index + 1])
            index += 2
            continue
        if value.startswith("-o") and value != "-o":
            outputs.append(value[2:])
        index += 1
    if len(outputs) != 1 or not outputs[0]:
        raise StackCaptureError("compiler action lacks one exact output")
    output = Path(outputs[0])
    if not output.is_absolute():
        output = cwd / output
    output = output.resolve(strict=False)
    if (
        not isinstance(display_targets, list)
        or display_targets != [str(output)]
    ):
        raise StackCaptureError(
            "compiler action display target differs from its exact -o output"
        )
    return output


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise StackCaptureError("SCons execution trace repeats a JSON key")
        value[key] = item
    return value


def _canonical_json_line(value: object) -> bytes:
    return (
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )


def _sha256_file(path: Path, maximum: int | None = None) -> tuple[str, int]:
    try:
        before = path.lstat()
    except OSError as exc:
        raise StackCaptureError(f"cannot inspect evidence input {path}: {exc}") from exc
    if (
        not stat.S_ISREG(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_nlink != 1
        or before.st_size < 0
        or (maximum is not None and before.st_size > maximum)
    ):
        raise StackCaptureError(f"evidence input is not one bounded regular file: {path}")
    digest = hashlib.sha256()
    total = 0
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise StackCaptureError(f"evidence input changed while opening: {path}")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if maximum is not None and total > maximum:
                raise StackCaptureError(f"evidence input exceeds its bound: {path}")
            digest.update(chunk)
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise StackCaptureError(f"evidence input changed while reading: {path}")
    finally:
        os.close(descriptor)
    return digest.hexdigest(), total


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _digest_text_list(values: Iterable[str]) -> str:
    return hashlib.sha256(canonical_json(list(values))).hexdigest()


def _validate_role_macros(arguments: tuple[str, ...], role: int) -> None:
    expected = f"-DRANGELINK_OTA_IMAGE_ROLE={role}"
    authorities = [
        value for value in arguments if "RANGELINK_OTA_IMAGE_ROLE" in value
    ]
    if authorities != [expected]:
        raise StackCaptureError(
            "compiler action lacks one exact, non-conflicting OTA image-role macro"
        )


def _source_argument_matches(value: str, source: Path, cwd: Path) -> bool:
    if value.startswith("-") or Path(value).suffix not in _SOURCE_SUFFIXES:
        return False
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = cwd / candidate
    try:
        return candidate.resolve(strict=True) == source
    except OSError:
        return False


def replay_arguments(
    original: Iterable[str],
    source: Path,
    output: Path,
    role: int,
    *,
    cwd: Path,
) -> list[str]:
    """Return one shell-free stack-evidence compiler invocation."""

    arguments = tuple(original)
    if (
        not arguments
        or "xtensa" not in Path(arguments[0]).name
        or "g++" not in Path(arguments[0]).name
    ):
        raise StackCaptureError("compiler action is not the pinned Xtensa C++ driver")
    _validate_role_macros(arguments, role)
    if "-c" not in arguments:
        raise StackCaptureError("compiler action is not compile-only")

    rewritten = [arguments[0]]
    source_count = 0
    index = 1
    while index < len(arguments):
        value = arguments[index]
        if value == "-o":
            if index + 1 >= len(arguments):
                raise StackCaptureError("compiler action has a truncated -o")
            index += 2
            continue
        if value.startswith("-o") and value != "-o":
            index += 1
            continue
        if value in _DEPENDENCY_VALUE_FLAGS:
            if index + 1 >= len(arguments):
                raise StackCaptureError(f"compiler action has a truncated {value}")
            index += 2
            continue
        if any(value.startswith(flag) and value != flag for flag in _DEPENDENCY_VALUE_FLAGS):
            index += 1
            continue
        if value in _DEPENDENCY_FLAGS or value == "-c":
            index += 1
            continue
        if _source_argument_matches(value, source, cwd):
            source_count += 1
            index += 1
            continue
        if (
            value in _OPTIMIZATION_FLAGS
            or value == "-fstack-usage"
            or value == "-fcallgraph-info"
            or value.startswith("-fcallgraph-info=")
        ):
            index += 1
            continue
        rewritten.append(value)
        index += 1
    if source_count != 1:
        raise StackCaptureError(
            f"compiler action contains {source_count} exact source arguments"
        )
    rewritten.extend(
        (
            "-Os",
            "-fstack-usage",
            "-fcallgraph-info=su",
            "-Wall",
            "-Wextra",
            "-Werror=return-type",
            "-c",
            str(source),
            "-o",
            str(output),
        )
    )
    return rewritten


def _binding(record: dict[str, object], role: int) -> dict[str, object]:
    value = {key: record.get(key) for key in _BINDING_KEYS}
    if value["imageRole"] != role:
        raise StackCaptureError("compiler action image role differs")
    for key, item in value.items():
        if key == "imageRole":
            continue
        if (
            not isinstance(item, str)
            or len(item) != 64
            or any(character not in "0123456789abcdef" for character in item)
        ):
            raise StackCaptureError(f"compiler action {key} is not SHA-256 authority")
    return value


def _response_digest(record: dict[str, object]) -> str:
    responses = record.get("responseFiles")
    if not isinstance(responses, list):
        raise StackCaptureError("compiler action responseFiles is not a list")
    projected: list[dict[str, object]] = []
    for item in responses:
        if not isinstance(item, dict):
            raise StackCaptureError("compiler response receipt is not an object")
        projected.append(
            {
                "captureName": item.get("captureName"),
                "depth": item.get("depth"),
                "sha256": item.get("sha256"),
                "size": item.get("size"),
            }
        )
        projected_item = projected[-1]
        if (
            not isinstance(projected_item["captureName"], str)
            or type(projected_item["depth"]) is not int
            or type(projected_item["size"]) is not int
            or not isinstance(projected_item["sha256"], str)
            or len(str(projected_item["sha256"])) != 64
        ):
            raise StackCaptureError("compiler response receipt is malformed")
    return hashlib.sha256(canonical_json(projected)).hexdigest()


def load_trace_compiler_actions(
    execution_trace: Path,
    project_root: Path,
    role: int,
) -> TraceSnapshot:
    """Load exact project compiler actions from one immutable JSONL snapshot."""

    if role not in (1, 2, 3):
        raise StackCaptureError("role must be 1, 2, or 3")
    project_root = project_root.resolve(strict=True)
    before = execution_trace.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_nlink != 1
        or before.st_size <= 0
        or before.st_size > TRACE_MAX_BYTES
    ):
        raise StackCaptureError("SCons execution trace is not one bounded regular file")
    digest = hashlib.sha256()
    total = 0
    actions: list[CompilerAction] = []
    bindings: list[dict[str, object]] = []
    project_token = json.dumps(
        str(project_root), ensure_ascii=True, separators=(",", ":")
    )[1:-1].encode("ascii")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(
        os, "O_NOFOLLOW", 0
    )
    descriptor = os.open(execution_trace, flags)
    try:
        opened = os.fstat(descriptor)
        identity = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
        )
        if any(
            getattr(before, field) != getattr(opened, field)
            for field in identity
        ):
            raise StackCaptureError(
                "SCons execution trace changed while opening"
            )
        stream = os.fdopen(descriptor, "rb", buffering=0, closefd=False)
        try:
            number = 0
            while True:
                line = stream.readline(TRACE_LINE_MAX_BYTES + 1)
                if not line:
                    break
                number += 1
                if len(line) > TRACE_LINE_MAX_BYTES or not line.endswith(
                    b"\n"
                ):
                    raise StackCaptureError(
                        f"SCons trace line {number} exceeds its bound"
                    )
                total += len(line)
                if total > TRACE_MAX_BYTES:
                    raise StackCaptureError(
                        "SCons execution trace exceeds its bound"
                    )
                digest.update(line)
                # The later production build validator authenticates every
                # trace record. This bounded replay consumer decodes only
                # compiler actions naming this exact project root; every byte
                # still contributes to the immutable trace digest.
                if (
                    b'"kind":"spawn"' not in line
                    or b'"toolKind":"compiler"' not in line
                    or project_token not in line
                ):
                    continue
                try:
                    record = json.loads(
                        line,
                        object_pairs_hook=_json_object,
                        parse_constant=lambda value: (_ for _ in ()).throw(
                            StackCaptureError(
                                "SCons trace contains non-finite JSON "
                                f"{value}"
                            )
                        ),
                    )
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise StackCaptureError(
                        f"SCons trace line {number} is not JSON"
                    ) from exc
                if (
                    not isinstance(record, dict)
                    or _canonical_json_line(record) != line
                ):
                    raise StackCaptureError(
                        f"SCons trace line {number} is not canonical"
                    )
                if (
                    record.get("kind") != "spawn"
                    or record.get("toolKind") != "compiler"
                ):
                    raise StackCaptureError(
                        "prefiltered SCons compiler record differs"
                    )
                effective = record.get("effectiveSources")
                if (
                    not isinstance(effective, list)
                    or len(effective) != 1
                    or not isinstance(effective[0], str)
                ):
                    raise StackCaptureError(
                        "compiler action effective source is ambiguous"
                    )
                source = Path(effective[0])
                try:
                    source = source.resolve(strict=True)
                except OSError as exc:
                    raise StackCaptureError(
                        "compiler action source is unavailable"
                    ) from exc
                if not _inside(source, project_root):
                    continue
                relative = source.relative_to(project_root)
                if relative.parts[0] not in ("src", "lib"):
                    continue
                arguments = record.get("expandedArguments")
                if not isinstance(arguments, list) or not all(
                    isinstance(item, str) and item for item in arguments
                ):
                    raise StackCaptureError(
                        "compiler action expanded argv is invalid"
                    )
                expanded = tuple(arguments)
                _validate_role_macros(expanded, role)
                cwd_value = record.get("cwd")
                if not isinstance(cwd_value, str):
                    raise StackCaptureError("compiler action cwd is invalid")
                cwd = Path(cwd_value).resolve(strict=True)
                if cwd != project_root:
                    raise StackCaptureError(
                        "project compiler action cwd differs"
                    )
                original_output = _compile_output(
                    expanded, cwd, record.get("displayTargets")
                )
                compiler_value = record.get("resolvedTool")
                if (
                    not isinstance(compiler_value, str)
                    or not expanded
                    or compiler_value != expanded[0]
                    or record.get("tool") != compiler_value
                ):
                    raise StackCaptureError(
                        "compiler action tool identity differs"
                    )
                compiler = Path(compiler_value).resolve(strict=True)
                if "xtensa" not in compiler.name or "g++" not in compiler.name:
                    raise StackCaptureError(
                        "compiler action is not Xtensa C++"
                    )
                if (
                    record.get("executionMode") != "owned-direct-v1"
                    or record.get("returnStatus") != 0
                    or record.get("exception") is not False
                    or record.get("receiptValidationFailed") is not False
                ):
                    raise StackCaptureError(
                        "compiler action did not complete exactly"
                    )
                pre_inputs = record.get("preInputs")
                if (
                    not isinstance(pre_inputs, list)
                    or len(pre_inputs) != 1
                    or not isinstance(pre_inputs[0], dict)
                ):
                    raise StackCaptureError(
                        "compiler action source receipt is ambiguous"
                    )
                source_sha256, _ = _sha256_file(
                    source, SOURCE_MAX_BYTES
                )
                if (
                    pre_inputs[0].get("path") != str(source)
                    or pre_inputs[0].get("sha256") != source_sha256
                ):
                    raise StackCaptureError(
                        "compiler action source receipt differs"
                    )
                action_id = record.get("actionId")
                spawn_id = record.get("spawnId")
                escaped = record.get("escapedArgumentsSha256")
                if (
                    not isinstance(action_id, str)
                    or type(spawn_id) is not int
                    or spawn_id <= 0
                    or not isinstance(escaped, str)
                    or len(escaped) != 64
                ):
                    raise StackCaptureError(
                        "compiler action identity is malformed"
                    )
                action_binding = _binding(record, role)
                bindings.append(action_binding)
                actions.append(
                    CompilerAction(
                        action_id=action_id,
                        binding=action_binding,
                        compiler=compiler,
                        cwd=cwd,
                        escaped_arguments_sha256=escaped,
                        expanded_arguments=expanded,
                        original_output=original_output,
                        relative_source=relative.as_posix(),
                        response_file_set_sha256=_response_digest(record),
                        source=source,
                        source_sha256=source_sha256,
                        spawn_id=spawn_id,
                    )
                )
        finally:
            stream.close()
        after = os.fstat(descriptor)
        named_after = execution_trace.lstat()
        if any(
            getattr(opened, field) != getattr(after, field)
            or getattr(opened, field) != getattr(named_after, field)
            for field in identity
        ):
            raise StackCaptureError(
                "SCons execution trace changed while reading"
            )
    finally:
        os.close(descriptor)
    if not actions:
        raise StackCaptureError("SCons trace contains no project compiler actions")
    if any(binding != bindings[0] for binding in bindings[1:]):
        raise StackCaptureError("project compiler actions have mixed build bindings")
    sources = [action.relative_source for action in actions]
    if len(sources) != len(set(sources)):
        raise StackCaptureError("SCons trace repeats a project translation unit")
    expected = tuple(role_project_owned_translation_unit_allowlist(role))
    if set(sources) != set(expected):
        missing = sorted(set(expected) - set(sources))
        extra = sorted(set(sources) - set(expected))
        raise StackCaptureError(
            f"SCons project translation-unit allowlist differs: missing={missing}, extra={extra}"
        )
    return TraceSnapshot(
        actions=tuple(sorted(actions, key=lambda item: item.relative_source)),
        sha256=digest.hexdigest(),
        size=total,
    )


def _compiler_identity(compiler: Path) -> dict[str, object]:
    compiler_sha256, compiler_size = _sha256_file(compiler, COMPILER_MAX_BYTES)
    completed = subprocess.run(
        [str(compiler), "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if completed.returncode != 0 or not completed.stdout or len(completed.stdout) > VERSION_MAX_BYTES:
        raise StackCaptureError("Xtensa compiler version observation failed")
    return {
        "path": str(compiler),
        "sha256": compiler_sha256,
        "size": compiler_size,
        "versionSha256": hashlib.sha256(completed.stdout).hexdigest(),
    }


def _objdump_for_compiler(compiler: Path) -> Path:
    """Return the exact sibling Xtensa objdump for one compiler driver."""

    compiler = compiler.resolve(strict=True)
    if not compiler.name.endswith("g++"):
        raise StackCaptureError("Xtensa compiler name cannot bind objdump")
    candidate = compiler.with_name(compiler.name[:-3] + "objdump")
    try:
        objdump = candidate.resolve(strict=True)
    except OSError as exc:
        raise StackCaptureError(f"Xtensa objdump is unavailable: {exc}") from exc
    if objdump.parent != compiler.parent or not os.access(objdump, os.X_OK):
        raise StackCaptureError(
            "Xtensa objdump must be one executable sibling of the compiler"
        )
    return objdump


def _objdump_identity(compiler: Path) -> dict[str, object]:
    """Bind the disassembler used for machine indirect-call proof."""

    objdump = _objdump_for_compiler(compiler)
    objdump_sha256, objdump_size = _sha256_file(objdump, COMPILER_MAX_BYTES)
    completed = subprocess.run(
        [str(objdump), "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if (
        completed.returncode != 0
        or not completed.stdout
        or len(completed.stdout) > VERSION_MAX_BYTES
    ):
        raise StackCaptureError("Xtensa objdump version observation failed")
    return {
        "path": str(objdump),
        "sha256": objdump_sha256,
        "size": objdump_size,
        "versionSha256": hashlib.sha256(completed.stdout).hexdigest(),
    }


def _loop_task_stack_config(
    path: Path, *, compiled_header: bool = False
) -> dict[str, object]:
    digest, size = _sha256_file(path, SDKCONFIG_MAX_BYTES)
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        raise StackCaptureError(
            f"cannot read generated production sdkconfig: {exc}"
        ) from exc
    final_digest, final_size = _sha256_file(path, SDKCONFIG_MAX_BYTES)
    if (final_digest, final_size) != (digest, size):
        raise StackCaptureError("generated sdkconfig changed while reading")
    expression = (
        r"^#define CONFIG_ARDUINO_LOOP_STACK_SIZE ([1-9][0-9]*)$"
        if compiled_header
        else r"^CONFIG_ARDUINO_LOOP_STACK_SIZE=([1-9][0-9]*)$"
    )
    values = re.findall(expression, text, re.MULTILINE)
    if len(values) != 1 or text.count("CONFIG_ARDUINO_LOOP_STACK_SIZE") != 1:
        raise StackCaptureError(
            "sdkconfig lacks one exact Arduino loop stack authority"
        )
    value = int(values[0])
    if value < 8192 or value > 65536:
        raise StackCaptureError(
            "generated Arduino loop stack is outside the audited bound"
        )
    return {"bytes": value, "sha256": digest, "size": size}


def _compiled_sdkconfig_header(snapshot: TraceSnapshot) -> tuple[Path, str]:
    main_actions = [
        action
        for action in snapshot.actions
        if action.relative_source == "src/production_main.cpp"
    ]
    if len(main_actions) != 1:
        raise StackCaptureError(
            "trace lacks one exact production_main compiler action"
        )
    action = main_actions[0]
    target = action.original_output
    if (
        target.name != "production_main.cpp.o"
        or target.parent.name != "src"
    ):
        raise StackCaptureError(
            "production_main object target does not identify the build environment"
        )
    environment_root = target.parent.parent
    header = environment_root / "config" / "sdkconfig.h"
    try:
        header = header.resolve(strict=True)
    except OSError as exc:
        raise StackCaptureError(
            f"compiled sdkconfig header is unavailable: {exc}"
        ) from exc
    if not _inside(header, environment_root.resolve(strict=True)):
        raise StackCaptureError(
            "compiled sdkconfig header escaped the traced build environment"
        )
    return header, action.action_id


def capture(
    execution_trace: Path,
    project_root: Path,
    output_root: Path,
    role: int,
    *,
    source_manifest: Path,
    toolchain_manifest: Path,
    build_context: Path,
    release_spec: Path,
    generated_sdkconfig: Path,
) -> dict[str, object]:
    project_root = project_root.resolve(strict=True)
    if output_root.exists():
        root_status = output_root.lstat()
        if not stat.S_ISDIR(root_status.st_mode) or stat.S_ISLNK(
            root_status.st_mode
        ):
            raise StackCaptureError("stack evidence root must be a real directory")
        if any(output_root.iterdir()):
            raise StackCaptureError("stack evidence root must be empty")
    else:
        output_root.mkdir(parents=True, exist_ok=False, mode=0o700)
    snapshot = load_trace_compiler_actions(execution_trace, project_root, role)
    binding = snapshot.actions[0].binding
    bound_files = {
        "sourceManifestSha256": source_manifest,
        "toolchainManifestSha256": toolchain_manifest,
        "buildContextSha256": build_context,
        "releaseSpecSha256": release_spec,
    }
    for field, path in bound_files.items():
        observed, _ = _sha256_file(path)
        if binding[field] != observed:
            raise StackCaptureError(f"SCons trace {field} differs from its sealed file")
    compilers = {action.compiler for action in snapshot.actions}
    if len(compilers) != 1:
        raise StackCaptureError("project compiler actions use mixed compiler identities")
    compiler_identity = _compiler_identity(next(iter(compilers)))
    objdump_identity = _objdump_identity(next(iter(compilers)))
    loop_task_stack = _loop_task_stack_config(generated_sdkconfig)
    compiled_header_path, compiled_header_action_id = (
        _compiled_sdkconfig_header(snapshot)
    )
    compiled_loop_task_stack = _loop_task_stack_config(
        compiled_header_path, compiled_header=True
    )
    if compiled_loop_task_stack["bytes"] != loop_task_stack["bytes"]:
        raise StackCaptureError(
            "generated and compiled Arduino loop stack authorities differ"
        )

    records: list[dict[str, object]] = []
    for action in snapshot.actions:
        relative = Path(action.relative_source)
        object_path = output_root / Path(f"{relative.as_posix()}.o")
        object_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        replay = replay_arguments(
            action.expanded_arguments,
            action.source,
            object_path,
            role,
            cwd=action.cwd,
        )
        completed = subprocess.run(
            replay,
            cwd=project_root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        if completed.returncode != 0:
            raise StackCaptureError(
                f"stack replay failed for {relative}:\n"
                + completed.stdout.decode("utf-8", "replace")
            )
        stack_path = object_path.with_suffix(".su")
        graph_path = object_path.with_suffix(".ci")
        if not object_path.is_file() or not stack_path.is_file() or not graph_path.is_file():
            raise StackCaptureError(
                f"compiler omitted stack/callgraph evidence for {relative}"
            )
        source_sha256, _ = _sha256_file(action.source, SOURCE_MAX_BYTES)
        if source_sha256 != action.source_sha256:
            raise StackCaptureError(f"source changed during stack replay: {relative}")
        object_sha256, _ = _sha256_file(object_path)
        stack_sha256, _ = _sha256_file(stack_path)
        graph_sha256, _ = _sha256_file(graph_path)
        records.append(
            {
                "actionId": action.action_id,
                "callgraph": str(graph_path.relative_to(output_root)),
                "callgraphSha256": graph_sha256,
                "escapedArgumentsSha256": action.escaped_arguments_sha256,
                "object": str(object_path.relative_to(output_root)),
                "objectSha256": object_sha256,
                "originalArgvSha256": _digest_text_list(action.expanded_arguments),
                "replayArgvSha256": _digest_text_list(replay),
                "responseFileSetSha256": action.response_file_set_sha256,
                "source": action.relative_source,
                "sourceSha256": action.source_sha256,
                "spawnId": action.spawn_id,
                "stackUsage": str(stack_path.relative_to(output_root)),
                "stackUsageSha256": stack_sha256,
            }
        )

    final_trace_sha256, final_trace_size = _sha256_file(execution_trace, TRACE_MAX_BYTES)
    final_compiler_sha256, final_compiler_size = _sha256_file(
        Path(str(compiler_identity["path"])), COMPILER_MAX_BYTES
    )
    final_objdump_sha256, final_objdump_size = _sha256_file(
        Path(str(objdump_identity["path"])), COMPILER_MAX_BYTES
    )
    final_generated_stack = _loop_task_stack_config(generated_sdkconfig)
    final_compiled_stack = _loop_task_stack_config(
        compiled_header_path, compiled_header=True
    )
    if (
        final_trace_sha256 != snapshot.sha256
        or final_trace_size != snapshot.size
        or final_compiler_sha256 != compiler_identity["sha256"]
        or final_compiler_size != compiler_identity["size"]
        or final_objdump_sha256 != objdump_identity["sha256"]
        or final_objdump_size != objdump_identity["size"]
        or final_generated_stack != loop_task_stack
        or final_compiled_stack != compiled_loop_task_stack
    ):
        raise StackCaptureError(
            "trace, compiler, or loop-stack authority changed during replay"
        )
    allowlist = tuple(role_project_owned_translation_unit_allowlist(role))
    manifest: dict[str, object] = {
        "binding": binding,
        "compiler": compiler_identity,
        "objdump": objdump_identity,
        "executionTraceSha256": snapshot.sha256,
        "executionTraceSize": snapshot.size,
        "compiledSdkconfigHeader": {
            **compiled_loop_task_stack,
            "productionMainActionId": compiled_header_action_id,
        },
        "generatedSdkconfig": loop_task_stack,
        "projectTranslationUnitCount": len(allowlist),
        "projectTranslationUnitSetSha256": (
            role_compiled_translation_unit_set_sha256(allowlist)
        ),
        "role": role,
        "schema": SCHEMA,
        "translationUnits": records,
    }
    manifest_path = output_root / "stack-evidence.json"
    manifest_path.write_bytes(canonical_json(manifest))
    return manifest


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--execution-trace", required=True, type=Path)
    parser.add_argument("--project-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--role", required=True, type=int, choices=(1, 2, 3))
    parser.add_argument("--source-manifest", required=True, type=Path)
    parser.add_argument("--toolchain-manifest", required=True, type=Path)
    parser.add_argument("--build-context", required=True, type=Path)
    parser.add_argument("--release-spec", required=True, type=Path)
    parser.add_argument("--generated-sdkconfig", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = _arguments(sys.argv[1:] if argv is None else argv)
    try:
        manifest = capture(
            arguments.execution_trace,
            arguments.project_root,
            arguments.output,
            arguments.role,
            source_manifest=arguments.source_manifest,
            toolchain_manifest=arguments.toolchain_manifest,
            build_context=arguments.build_context,
            release_spec=arguments.release_spec,
            generated_sdkconfig=arguments.generated_sdkconfig,
        )
    except (OSError, StackCaptureError) as exc:
        print(f"production stack capture: FAIL: {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "executionTraceSha256": manifest["executionTraceSha256"],
                "role": manifest["role"],
                "translationUnitCount": len(manifest["translationUnits"]),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
