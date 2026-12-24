#!/usr/bin/env python3
"""Strict consumer for sealed local PlatformIO/SCons execution receipts.

The consumer validates byte-level trace framing, the hash chain, every copied
response file, every accepted output receipt, and the explicit terminal seal.
It returns only bounded counts/digests.  Raw host paths and child environment
values are deliberately not copied into downstream release evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import stat
import types
from typing import Mapping, Sequence

from scons_execution_trace import (
    MAX_RECORDS,
    MAX_OUTPUT_BYTES,
    MAX_RESPONSE_BYTES,
    MAX_RESPONSE_DEPTH,
    MAX_RESPONSE_FILES,
    MAX_TRACE_BYTES,
    TRACE_SCHEMA,
    SconsExecutionTraceError,
    _command_contract,
    _delegate_code_sha256,
    _executable_authority_record,
    _immutable_root_record,
    _input_receipt,
    _linker_map_load_closure,
    _parse_dependency_file,
    _response_argument,
    _response_tokens,
    _shebang_record,
    canonical_json_line,
)


HEX = frozenset("0123456789abcdef")
BINDING_KEYS = frozenset(
    {
        "buildContextSha256",
        "buildEnvironmentSha256",
        "imageRole",
        "invocationNonce",
        "releaseSpecSha256",
        "sourceManifestSha256",
        "toolchainManifestSha256",
    }
)


class SconsExecutionTraceValidationError(ValueError):
    pass


@dataclass(frozen=True)
class SconsExecutionTraceSummary:
    trace_sha256: str
    trace_size: int
    chain_sha256: str
    display_count: int
    spawn_count: int
    post_count: int
    function_count: int
    response_count: int
    output_count: int
    final_elf_sha256: str
    final_elf_size: int
    record_count: int = 0
    action_plan_count: int = 0
    action_plan_set_sha256: str = ""
    output_manifest_sha256: str = ""
    marker: dict[str, object] | None = None
    pinned_project_elf_trace_reference_count: int = 0
    role_macro_compiler_action_count: int = 0
    role_macro_translation_unit_count: int = 0
    role_macro_translation_unit_set_sha256: str = ""
    required_role_macro_translation_unit_count: int = 0
    executed_workspace_translation_unit_count: int = 0
    executed_workspace_translation_unit_set_sha256: str = ""
    required_role_translation_unit_count: int = 0
    required_role_translation_unit_set_sha256: str = ""
    forbidden_role_translation_unit_count: int = 0
    forbidden_role_translation_unit_set_sha256: str = ""
    production_library_translation_unit_count: int = 0
    production_library_translation_unit_set_sha256: str = ""
    project_owned_translation_unit_count: int = 0
    project_owned_translation_unit_set_sha256: str = ""


@dataclass(frozen=True)
class ValidatedStaticProjectionAuthority:
    """Configuration-time authority; this never claims an action executed."""

    build_ninja_sha256: str
    build_ninja_size: int
    compile_commands_sha256: str
    compile_commands_size: int
    pinned_project_elf_trace_reference_count: int


@dataclass(frozen=True)
class ProductionSconsPhaseSummary:
    phase_receipt_sha256: str
    phase_receipt_size: int
    phase_chain_sha256: str
    phase_record_count: int
    action_plan_sha256: str
    build_inventory_sha256: str
    graph_sha256: str
    output_manifest_sha256: str
    terminal_marker_sha256: str
    static_projection: ValidatedStaticProjectionAuthority
    flash_plan: tuple[dict[str, object], ...]
    trace: SconsExecutionTraceSummary


def _exact_int(value: object, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum or value > (1 << 63) - 1:
        raise SconsExecutionTraceValidationError(f"{label} is not a canonical integer")
    return value


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in HEX for character in value)
    ):
        raise SconsExecutionTraceValidationError(f"{label} is not lowercase SHA-256 hex")
    return value


def _text(value: object, label: str, *, allow_newline: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise SconsExecutionTraceValidationError(f"{label} is not nonempty text")
    for character in value:
        if allow_newline and character == "\n":
            continue
        if ord(character) < 0x20 or ord(character) == 0x7F:
            raise SconsExecutionTraceValidationError(f"{label} contains a control character")
    return value


def _exact_keys(value: object, keys: set[str] | frozenset[str], label: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise SconsExecutionTraceValidationError(f"{label} has an unexpected schema")
    return value


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SconsExecutionTraceValidationError("SCons trace JSON repeats a key")
        result[key] = value
    return result


def _decode_canonical_line(line: bytes, label: str) -> dict[str, object]:
    if not line.endswith(b"\n") or b"\r" in line or b"\x00" in line:
        raise SconsExecutionTraceValidationError(f"{label} has invalid line framing")
    try:
        decoded = json.loads(
            line,
            object_pairs_hook=_json_object,
            parse_constant=lambda value: (_ for _ in ()).throw(
                SconsExecutionTraceValidationError(
                    f"{label} contains non-finite JSON number {value}"
                )
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise SconsExecutionTraceValidationError(f"{label} is not strict JSON") from error
    if not isinstance(decoded, dict) or canonical_json_line(decoded) != line:
        raise SconsExecutionTraceValidationError(f"{label} is not canonical JSON")
    return decoded


def _read_regular(path: Path, label: str, maximum: int, *, private: bool) -> tuple[bytes, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsExecutionTraceValidationError(f"{label} cannot be inspected: {error}") from error
    mode = stat.S_IMODE(before.st_mode)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or (mode & (0o077 if private else 0o022))
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SconsExecutionTraceValidationError(f"{label} is not a trusted owner regular file")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (
            (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or not stat.S_ISREG(opened.st_mode)
        ):
            raise SconsExecutionTraceValidationError(f"{label} changed identity while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > maximum:
                raise SconsExecutionTraceValidationError(f"{label} exceeds its bound")
            chunks.append(chunk)
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise SconsExecutionTraceValidationError(f"{label} changed while being read")
        return b"".join(chunks), after
    finally:
        os.close(descriptor)


def _private_directory(path: Path, label: str) -> Path:
    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        raise SconsExecutionTraceValidationError(f"{label} is unavailable: {error}") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        raise SconsExecutionTraceValidationError(f"{label} is not an exact private directory")
    return resolved


def _absolute_path(value: object, label: str) -> Path:
    text = _text(value, label)
    if not os.path.isabs(text) or os.path.normpath(text) != text:
        raise SconsExecutionTraceValidationError(f"{label} is not a canonical absolute path")
    return Path(text)


def _beneath(path: Path, root: Path, label: str) -> Path:
    try:
        path.relative_to(root)
    except ValueError as error:
        raise SconsExecutionTraceValidationError(f"{label} escaped its authority root") from error
    return path


def _beneath_one(path: Path, roots: Sequence[Path], label: str) -> Path:
    if not roots:
        raise SconsExecutionTraceValidationError(f"{label} has no authority roots")
    for root in roots:
        try:
            path.relative_to(root)
            return path
        except ValueError:
            continue
    raise SconsExecutionTraceValidationError(f"{label} escaped its authority roots")


def _path_list(value: object, label: str) -> list[Path]:
    if not isinstance(value, list):
        raise SconsExecutionTraceValidationError(f"{label} is not a path array")
    paths = [_absolute_path(item, f"{label} member") for item in value]
    if len(paths) != len(set(paths)):
        raise SconsExecutionTraceValidationError(f"{label} repeats a path")
    return paths


def _text_list(value: object, label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise SconsExecutionTraceValidationError(f"{label} is not a nonempty text array")
    return [_text(item, f"{label} member") for item in value]


def _binding(record: Mapping[str, object], expected: Mapping[str, object], label: str) -> None:
    if set(expected) != BINDING_KEYS:
        raise SconsExecutionTraceValidationError("expected SCons trace binding has wrong schema")
    for key in BINDING_KEYS:
        value = record.get(key)
        if key == "imageRole":
            if type(value) is not int or value not in (1, 2, 3):
                raise SconsExecutionTraceValidationError(f"{label} image role is invalid")
        else:
            _digest(value, f"{label} {key}")
        if value != expected[key]:
            raise SconsExecutionTraceValidationError(f"{label} binding differs from authority")


def _delegate(value: object, label: str) -> dict[str, object]:
    record = _exact_keys(value, {"codeSha256", "module", "qualname"}, label)
    code = record["codeSha256"]
    if code is not None:
        _digest(code, f"{label} code digest")
    _text(record["module"], f"{label} module")
    _text(record["qualname"], f"{label} name")
    return record


def derive_scons_posix_delegate_authority(
    tool_scons_root: Path,
) -> dict[tuple[str, str], str]:
    """Derive the exact SCons POSIX delegates from the audited package bytes.

    The package tree is independently bound by the production toolchain
    manifest.  Compiling the source with the same pinned interpreter extracts
    function bytecode without trusting a trace-provided module/name/digest.
    """

    root = Path(os.path.abspath(os.fspath(tool_scons_root)))
    candidates = sorted(
        root.glob("scons-local-*/SCons/Platform/posix.py"),
        key=lambda item: os.fsencode(str(item)),
    )
    if len(candidates) != 1:
        raise SconsExecutionTraceValidationError(
            "audited SCons package has an ambiguous POSIX delegate source"
        )
    source_path = candidates[0]
    _beneath(source_path, root, "SCons POSIX delegate source")
    source, _ = _read_regular(
        source_path,
        "SCons POSIX delegate source",
        1024 * 1024,
        private=False,
    )
    try:
        module_code = compile(source, str(source_path), "exec", dont_inherit=True)
    except (SyntaxError, UnicodeError, ValueError) as error:
        raise SconsExecutionTraceValidationError(
            f"SCons POSIX delegate source cannot be compiled: {error}"
        ) from error
    functions = {
        value.co_name: value
        for value in module_code.co_consts
        if isinstance(value, types.CodeType)
    }
    result: dict[tuple[str, str], str] = {}
    for name in ("escape", "subprocess_spawn"):
        code = functions.get(name)
        if code is None or code.co_qualname != name:
            raise SconsExecutionTraceValidationError(
                f"audited SCons delegate {name} is unavailable"
            )
        result[("SCons.Platform.posix", name)] = _delegate_code_sha256(code)
    return result


def _authority_map(
    value: object,
    *,
    label: str,
    roots: Sequence[Path],
) -> dict[str, dict[str, object]]:
    if not isinstance(value, list) or not value:
        raise SconsExecutionTraceValidationError(f"{label} is empty")
    result: dict[str, dict[str, object]] = {}
    for index, raw in enumerate(value):
        if not isinstance(raw, dict):
            raise SconsExecutionTraceValidationError(
                f"{label} member {index} is not an authority record"
            )
        lexical = _absolute_path(raw.get("lexicalPath"), f"{label} lexical path")
        try:
            expected = _executable_authority_record(
                lexical, f"{label} member {index}", roots
            )
        except SconsExecutionTraceError as error:
            raise SconsExecutionTraceValidationError(str(error)) from error
        if raw != expected or str(lexical) in result:
            raise SconsExecutionTraceValidationError(
                f"{label} member {index} differs from live authority"
            )
        result[str(lexical)] = dict(raw)
    return result


def _integer_list(value: object, label: str) -> list[int]:
    if not isinstance(value, list):
        raise SconsExecutionTraceValidationError(f"{label} is not an integer array")
    result = [_exact_int(item, f"{label} member", minimum=1) for item in value]
    if result != sorted(set(result)):
        raise SconsExecutionTraceValidationError(f"{label} is not sorted and unique")
    return result


def _output_receipt(
    value: object,
    *,
    label: str,
    build_root: Path,
    include_identity: bool,
) -> tuple[Path, str, int]:
    keys = {"mode", "mtimeNs", "path", "sha256", "size"}
    if include_identity:
        keys |= {"device", "inode"}
    record = _exact_keys(value, keys, label)
    path = _beneath(_absolute_path(record["path"], f"{label} path"), build_root, label)
    expected_sha = _digest(record["sha256"], f"{label} digest")
    expected_size = _exact_int(record["size"], f"{label} size")
    expected_mode = _exact_int(record["mode"], f"{label} mode")
    expected_mtime = _exact_int(record["mtimeNs"], f"{label} mtime")
    raw, status = _read_regular(path, label, MAX_OUTPUT_BYTES, private=False)
    if (
        len(raw) != expected_size
        or hashlib.sha256(raw).hexdigest() != expected_sha
        or stat.S_IMODE(status.st_mode) != expected_mode
        or status.st_mtime_ns != expected_mtime
    ):
        raise SconsExecutionTraceValidationError(f"{label} no longer matches its receipt")
    if include_identity and (
        status.st_dev != _exact_int(record["device"], f"{label} device")
        or status.st_ino != _exact_int(record["inode"], f"{label} inode")
    ):
        raise SconsExecutionTraceValidationError(f"{label} changed identity")
    return path, expected_sha, expected_size


def _recorded_output_receipt(
    value: object,
    *,
    label: str,
    build_root: Path,
) -> tuple[Path, str, int, int, int, int, int]:
    record = _exact_keys(
        value,
        {"device", "inode", "mode", "mtimeNs", "path", "sha256", "size"},
        label,
    )
    path = _beneath(_absolute_path(record["path"], f"{label} path"), build_root, label)
    return (
        path,
        _digest(record["sha256"], f"{label} digest"),
        _exact_int(record["size"], f"{label} size"),
        _exact_int(record["device"], f"{label} device"),
        _exact_int(record["inode"], f"{label} inode"),
        _exact_int(record["mode"], f"{label} mode"),
        _exact_int(record["mtimeNs"], f"{label} mtime"),
    )


def validate_scons_execution_trace(
    evidence_directory: Path,
    *,
    expected_binding: Mapping[str, object],
    build_root: Path,
    action_cwd: Path,
    response_source_root: Path,
    expected_firmware_elf: Path,
    allowed_function_actions: Mapping[str, str],
    allowed_tool_roots: Sequence[Path],
    allowed_source_roots: Sequence[Path],
    allowed_spawn_environment_sha256: Sequence[str],
    allowed_spawn_delegates: Mapping[tuple[str, str], str | None],
) -> SconsExecutionTraceSummary:
    """Validate a sealed trace and re-read every published output receipt."""

    directory = _private_directory(evidence_directory, "SCons trace evidence directory")
    root = Path(os.path.abspath(os.fspath(build_root)))
    expected_cwd = Path(os.path.abspath(os.fspath(action_cwd)))
    response_root = Path(os.path.abspath(os.fspath(response_source_root)))
    tool_roots = tuple(Path(os.path.abspath(os.fspath(item))) for item in allowed_tool_roots)
    source_roots = tuple(Path(os.path.abspath(os.fspath(item))) for item in allowed_source_roots)
    environment_digests = {
        _digest(item, "allowed SCons child environment digest")
        for item in allowed_spawn_environment_sha256
    }
    if not environment_digests:
        raise SconsExecutionTraceValidationError("SCons child environment digest allowlist is empty")
    final_elf = _beneath(
        Path(os.path.abspath(os.fspath(expected_firmware_elf))), root, "expected firmware ELF"
    )
    if set(os.listdir(directory)) != {"complete.json", "responses", "scons-execution.jsonl"}:
        raise SconsExecutionTraceValidationError("SCons trace evidence directory has extra entries")
    responses = _private_directory(directory / "responses", "SCons response capture directory")
    trace, _ = _read_regular(
        directory / "scons-execution.jsonl", "SCons execution trace", MAX_TRACE_BYTES, private=True
    )
    marker_raw, _ = _read_regular(
        directory / "complete.json", "SCons execution completion marker", 64 * 1024, private=True
    )
    if not trace or not trace.endswith(b"\n") or b"\r" in trace or b"\x00" in trace:
        raise SconsExecutionTraceValidationError("SCons execution trace framing is invalid")
    lines = trace.splitlines(keepends=True)
    records = [_decode_canonical_line(line, f"SCons trace record {index}") for index, line in enumerate(lines)]
    if len(records) < 3:
        raise SconsExecutionTraceValidationError("SCons execution trace is incomplete")
    marker = _decode_canonical_line(marker_raw, "SCons completion marker")

    header_keys = set(BINDING_KEYS) | {"kind", "schema"}
    header = _exact_keys(records[0], header_keys, "SCons trace header")
    if header["kind"] != "header" or header["schema"] != TRACE_SCHEMA:
        raise SconsExecutionTraceValidationError("SCons trace header is invalid")
    _binding(header, expected_binding, "SCons trace header")

    trailer_keys = set(BINDING_KEYS) | {
        "chainSha256",
        "displayCount",
        "functionCount",
        "kind",
        "postCount",
        "recordCountBeforeTrailer",
        "schema",
        "spawnCount",
    }
    trailer = _exact_keys(records[-1], trailer_keys, "SCons trace trailer")
    if trailer["kind"] != "trailer" or trailer["schema"] != TRACE_SCHEMA:
        raise SconsExecutionTraceValidationError("SCons trace trailer is invalid")
    _binding(trailer, expected_binding, "SCons trace trailer")
    chain = hashlib.sha256(b"".join(lines[:-1])).hexdigest()
    if _digest(trailer["chainSha256"], "SCons trace chain") != chain:
        raise SconsExecutionTraceValidationError("SCons trace hash chain is invalid")
    if _exact_int(trailer["recordCountBeforeTrailer"], "SCons pre-trailer record count") != len(records) - 1:
        raise SconsExecutionTraceValidationError("SCons trace record count is invalid")

    marker_keys = set(BINDING_KEYS) | {
        "chainSha256",
        "recordCount",
        "schema",
        "traceSha256",
        "traceSize",
    }
    marker = _exact_keys(marker, marker_keys, "SCons completion marker")
    _binding(marker, expected_binding, "SCons completion marker")
    if marker["schema"] != TRACE_SCHEMA:
        raise SconsExecutionTraceValidationError("SCons completion marker schema is invalid")
    trace_sha = hashlib.sha256(trace).hexdigest()
    if (
        marker["chainSha256"] != chain
        or marker["traceSha256"] != trace_sha
        or _exact_int(marker["traceSize"], "SCons trace size") != len(trace)
        or _exact_int(marker["recordCount"], "SCons record count") != len(records)
    ):
        raise SconsExecutionTraceValidationError("SCons completion marker is not bound to the trace")

    displays: dict[int, dict[str, object]] = {}
    spawns: dict[int, dict[str, object]] = {}
    posts: dict[int, dict[str, object]] = {}
    functions: dict[int, dict[str, object]] = {}
    consumed_displays: set[int] = set()
    referenced_spawns: set[int] = set()
    captured_responses: dict[str, tuple[str, str]] = {}
    response_source_paths: set[str] = set()
    cleanup_paths: list[str] = []
    output_receipts: list[tuple[Path, str, int]] = []

    for record_index, record in enumerate(records[1:-1], 1):
        kind = record.get("kind")
        _binding(record, expected_binding, f"SCons trace record {record_index}")
        if kind == "display":
            keys = set(BINDING_KEYS) | {
                "arguments",
                "cwd",
                "displayId",
                "displaySha256",
                "kind",
                "logicalCommand",
                "response",
                "sources",
                "targets",
            }
            has_expanded = "expandedArguments" in record or "expandedDisplayId" in record
            if has_expanded:
                keys |= {"expandedArguments", "expandedDisplayId"}
            item = _exact_keys(record, keys, "SCons display record")
            display_id = _exact_int(item["displayId"], "SCons display ID", minimum=1)
            if display_id in displays:
                raise SconsExecutionTraceValidationError("SCons trace repeats a display ID")
            if _absolute_path(item["cwd"], "SCons display cwd") != expected_cwd:
                raise SconsExecutionTraceValidationError("SCons display cwd differs from authority")
            arguments = _text_list(item["arguments"], "SCons display arguments")
            logical = _text(item["logicalCommand"], "SCons display command")
            for source in _path_list(item["sources"], "SCons display sources"):
                _beneath_one(source, source_roots, "SCons display source")
            for target in _path_list(item["targets"], "SCons display targets"):
                _beneath(target, root, "SCons display target")
            response = item["response"]
            displayed_bytes = logical.encode("utf-8")
            if response is not None:
                response_record = _exact_keys(
                    response, {"mtimeNs", "path", "sha256", "size"}, "SCons display response"
                )
                response_path = _beneath(
                    _absolute_path(response_record["path"], "SCons displayed response path"),
                    response_root,
                    "SCons displayed response path",
                )
                _digest(response_record["sha256"], "SCons displayed response digest")
                _exact_int(response_record["size"], "SCons displayed response size", minimum=1)
                _exact_int(response_record["mtimeNs"], "SCons displayed response mtime")
                response_source_paths.add(str(response_path))
                displayed_bytes = (
                    f"Using tempfile {response_path} for command line:\n{logical}"
                ).encode("utf-8")
            if hashlib.sha256(displayed_bytes).hexdigest() != item["displaySha256"]:
                raise SconsExecutionTraceValidationError("SCons display digest is invalid")
            if has_expanded:
                expanded_id = _exact_int(item["expandedDisplayId"], "expanded display ID", minimum=1)
                if expanded_id >= display_id:
                    raise SconsExecutionTraceValidationError("expanded display ID is not earlier")
                _text_list(item["expandedArguments"], "expanded display arguments")
            displays[display_id] = item
            del arguments
        elif kind == "spawn":
            keys = set(BINDING_KEYS) | {
                "arguments",
                "cleanupResponsePath",
                "cwd",
                "delegate",
                "displayId",
                "displaySources",
                "displayTargets",
                "environmentEntryCount",
                "environmentSha256",
                "escape",
                "exception",
                "expandedArguments",
                "expandedDisplayId",
                "immediateOutputs",
                "joinedPayloadSha256",
                "kind",
                "outputCandidates",
                "responseFiles",
                "returnStatus",
                "shell",
                "spawnId",
                "tool",
            }
            item = _exact_keys(record, keys, "SCons SPAWN record")
            spawn_id = _exact_int(item["spawnId"], "SCons SPAWN ID", minimum=1)
            if spawn_id in spawns:
                raise SconsExecutionTraceValidationError("SCons trace repeats a SPAWN ID")
            display_id = _exact_int(item["displayId"], "SCons SPAWN display ID", minimum=1)
            if display_id not in displays:
                raise SconsExecutionTraceValidationError("SCons SPAWN references an unknown display")
            display = displays[display_id]
            if item["displayTargets"] != display["targets"] or item["displaySources"] != display["sources"]:
                raise SconsExecutionTraceValidationError("SCons SPAWN display target/source drifted")
            consumed_displays.add(display_id)
            expanded_display_id = item["expandedDisplayId"]
            if expanded_display_id is not None:
                expanded_id = _exact_int(expanded_display_id, "SCons SPAWN expanded display ID", minimum=1)
                if expanded_id not in displays or expanded_id >= display_id:
                    raise SconsExecutionTraceValidationError("SCons SPAWN expanded display is invalid")
                consumed_displays.add(expanded_id)
            argv = _text_list(item["arguments"], "SCons SPAWN arguments")
            expanded = _text_list(item["expandedArguments"], "SCons expanded arguments")
            tool = _absolute_path(item["tool"], "SCons SPAWN tool")
            _beneath_one(tool, tool_roots, "SCons SPAWN tool")
            if _absolute_path(item["cwd"], "SCons SPAWN cwd") != expected_cwd:
                raise SconsExecutionTraceValidationError("SCons SPAWN cwd differs from authority")
            if Path(expanded[0]) != tool:
                raise SconsExecutionTraceValidationError("SCons SPAWN tool differs from expanded argv")
            joined = hashlib.sha256(" ".join(argv).encode("utf-8")).hexdigest()
            if item["joinedPayloadSha256"] != joined:
                raise SconsExecutionTraceValidationError("SCons SPAWN joined payload digest is invalid")
            _delegate(item["delegate"], "SCons SPAWN delegate")
            delegate_record = item["delegate"]
            assert isinstance(delegate_record, dict)
            delegate_key = (str(delegate_record["module"]), str(delegate_record["qualname"]))
            if delegate_key not in allowed_spawn_delegates:
                raise SconsExecutionTraceValidationError("SCons SPAWN delegate is not allowlisted")
            expected_delegate_digest = allowed_spawn_delegates[delegate_key]
            if delegate_record["codeSha256"] != expected_delegate_digest:
                raise SconsExecutionTraceValidationError("SCons SPAWN delegate digest differs")
            if item["escape"] is not None:
                _delegate(item["escape"], "SCons SPAWN escape")
            environment_sha = _digest(item["environmentSha256"], "SCons SPAWN environment digest")
            if environment_sha not in environment_digests:
                raise SconsExecutionTraceValidationError("SCons SPAWN environment is not allowlisted")
            _exact_int(item["environmentEntryCount"], "SCons SPAWN environment count")
            if item["exception"] is not False or item["returnStatus"] != 0:
                raise SconsExecutionTraceValidationError("sealed SCons trace contains a failed SPAWN")
            output_candidates = _path_list(item["outputCandidates"], "SCons output candidates")
            for output in output_candidates:
                _beneath(output, root, "SCons output candidate")
            immediate_values = item["immediateOutputs"]
            if not isinstance(immediate_values, list) or len(immediate_values) != len(output_candidates):
                raise SconsExecutionTraceValidationError("SCons immediate output receipt count differs")
            immediate_receipts = [
                _recorded_output_receipt(
                    value, label="immediate SCons SPAWN output", build_root=root
                )
                for value in immediate_values
            ]
            if [receipt[0] for receipt in immediate_receipts] != output_candidates:
                raise SconsExecutionTraceValidationError("SCons immediate outputs differ from candidates")
            response_files = item["responseFiles"]
            if not isinstance(response_files, list) or len(response_files) > 1:
                raise SconsExecutionTraceValidationError("SCons SPAWN response-file list is invalid")
            for response_value in response_files:
                response_record = _exact_keys(
                    response_value,
                    {"captureName", "mtimeNs", "path", "sha256", "size"},
                    "SCons SPAWN response",
                )
                capture_name = _text(response_record["captureName"], "response capture name")
                if capture_name != f"spawn-{spawn_id:06d}-00.rsp" or Path(capture_name).name != capture_name:
                    raise SconsExecutionTraceValidationError("SCons response capture name is invalid")
                original = _beneath(
                    _absolute_path(response_record["path"], "SCons response source path"),
                    response_root,
                    "SCons response source path",
                )
                digest = _digest(response_record["sha256"], "SCons response digest")
                size = _exact_int(response_record["size"], "SCons response size", minimum=1)
                _exact_int(response_record["mtimeNs"], "SCons response mtime")
                captured, _ = _read_regular(
                    responses / capture_name,
                    "captured SCons response file",
                    MAX_RESPONSE_BYTES,
                    private=True,
                )
                if len(captured) != size or hashlib.sha256(captured).hexdigest() != digest:
                    raise SconsExecutionTraceValidationError("captured SCons response bytes differ")
                if capture_name in captured_responses:
                    raise SconsExecutionTraceValidationError("SCons response capture is reused")
                captured_responses[capture_name] = (str(original), digest)
                response_source_paths.add(str(original))
                display_response = displays[_exact_int(expanded_display_id, "expanded display", minimum=1)].get("response")
                if not isinstance(display_response, dict) or any(
                    display_response.get(key) != response_record[key]
                    for key in ("mtimeNs", "path", "sha256", "size")
                ):
                    raise SconsExecutionTraceValidationError("SPAWN response differs from first display")
                try:
                    response_tokens = shlex.split(captured.decode("utf-8", "strict"), posix=True)
                except (UnicodeError, ValueError) as error:
                    raise SconsExecutionTraceValidationError(
                        "captured SCons response is not canonical argv text"
                    ) from error
                if not response_tokens or any(token.startswith("@") for token in response_tokens):
                    raise SconsExecutionTraceValidationError(
                        "captured SCons response is empty or nested"
                    )
                if expanded != [argv[0], *response_tokens]:
                    raise SconsExecutionTraceValidationError(
                        "captured SCons response differs from expanded argv"
                    )
                expanded_display = displays[
                    _exact_int(expanded_display_id, "expanded display", minimum=1)
                ]
                if expanded_display["arguments"] != expanded:
                    raise SconsExecutionTraceValidationError(
                        "expanded response argv differs from its first display"
                    )
            cleanup = item["cleanupResponsePath"]
            if cleanup is not None:
                cleanup_path = str(
                    _beneath(
                        _absolute_path(cleanup, "SCons response cleanup path"),
                        response_root,
                        "SCons response cleanup path",
                    )
                )
                try:
                    normalized_argv = shlex.split(" ".join(argv), posix=True)
                except ValueError as error:
                    raise SconsExecutionTraceValidationError("SCons cleanup argv is malformed") from error
                if os.path.basename(str(tool)) != "rm" or normalized_argv != [normalized_argv[0], cleanup_path]:
                    raise SconsExecutionTraceValidationError("SCons response cleanup command is not exact")
                if response_files or output_candidates:
                    raise SconsExecutionTraceValidationError("SCons cleanup SPAWN has extra authority")
                cleanup_paths.append(cleanup_path)
            elif not response_files and expanded != shlex.split(" ".join(argv), posix=True):
                raise SconsExecutionTraceValidationError("SCons SPAWN escaped argv is inconsistent")
            spawns[spawn_id] = item
        elif kind == "postAction":
            keys = set(BINDING_KEYS) | {
                "displayIds",
                "kind",
                "outputs",
                "postId",
                "sources",
                "spawnIds",
                "targets",
            }
            item = _exact_keys(record, keys, "SCons post-action record")
            post_id = _exact_int(item["postId"], "SCons post-action ID", minimum=1)
            if post_id in posts:
                raise SconsExecutionTraceValidationError("SCons trace repeats a post-action ID")
            display_ids = _integer_list(item["displayIds"], "SCons post display IDs")
            if any(display_id not in displays for display_id in display_ids):
                raise SconsExecutionTraceValidationError("SCons post references an unknown display")
            consumed_displays.update(display_ids)
            spawn_ids = _integer_list(item["spawnIds"], "SCons post SPAWN IDs")
            if not spawn_ids or any(spawn_id not in spawns for spawn_id in spawn_ids):
                raise SconsExecutionTraceValidationError("SCons post references an unknown SPAWN")
            referenced_spawns.update(spawn_ids)
            targets = _path_list(item["targets"], "SCons post targets")
            if not isinstance(item["outputs"], list) or len(item["outputs"]) != len(targets):
                raise SconsExecutionTraceValidationError("SCons post output count differs from targets")
            receipts = [
                _output_receipt(value, label="SCons post output", build_root=root, include_identity=True)
                for value in item["outputs"]
            ]
            if [receipt[0] for receipt in receipts] != targets:
                raise SconsExecutionTraceValidationError("SCons post outputs differ from targets")
            for target in targets:
                if not any(
                    str(target) in spawns[spawn_id]["outputCandidates"] for spawn_id in spawn_ids
                ):
                    raise SconsExecutionTraceValidationError("SCons post target lacks its SPAWN producer")
            output_receipts.extend(receipts)
            for source in _path_list(item["sources"], "SCons post sources"):
                _beneath_one(source, source_roots, "SCons post source")
            posts[post_id] = item
        elif kind == "functionPostAction":
            keys = set(BINDING_KEYS) | {
                "callableId",
                "callableSha256",
                "displayIds",
                "functionId",
                "kind",
                "outputs",
                "sources",
                "targets",
            }
            item = _exact_keys(record, keys, "SCons FunctionAction receipt")
            function_id = _exact_int(item["functionId"], "SCons FunctionAction ID", minimum=1)
            if function_id in functions:
                raise SconsExecutionTraceValidationError("SCons trace repeats a FunctionAction ID")
            callable_id = _text(item["callableId"], "SCons FunctionAction callable ID")
            callable_sha = _digest(item["callableSha256"], "SCons FunctionAction callable digest")
            if allowed_function_actions.get(callable_id) != callable_sha:
                raise SconsExecutionTraceValidationError("SCons FunctionAction is not exactly allowlisted")
            display_ids = _integer_list(item["displayIds"], "SCons FunctionAction display IDs")
            if not display_ids or any(display_id not in displays for display_id in display_ids):
                raise SconsExecutionTraceValidationError("FunctionAction receipt lacks its display")
            consumed_displays.update(display_ids)
            targets = _path_list(item["targets"], "SCons FunctionAction targets")
            if not isinstance(item["outputs"], list) or len(item["outputs"]) != len(targets):
                raise SconsExecutionTraceValidationError("FunctionAction output count differs")
            receipts = [
                _output_receipt(
                    value, label="SCons FunctionAction output", build_root=root, include_identity=False
                )
                for value in item["outputs"]
            ]
            if [receipt[0] for receipt in receipts] != targets:
                raise SconsExecutionTraceValidationError("FunctionAction outputs differ from targets")
            output_receipts.extend(receipts)
            for source in _path_list(item["sources"], "SCons FunctionAction sources"):
                _beneath_one(source, source_roots, "SCons FunctionAction source")
            functions[function_id] = item
        else:
            raise SconsExecutionTraceValidationError("SCons trace contains an unknown record kind")

    if sorted(displays) != list(range(1, len(displays) + 1)):
        raise SconsExecutionTraceValidationError("SCons display IDs are not contiguous")
    if sorted(spawns) != list(range(1, len(spawns) + 1)):
        raise SconsExecutionTraceValidationError("SCons SPAWN IDs are not contiguous")
    if sorted(posts) != list(range(1, len(posts) + 1)):
        raise SconsExecutionTraceValidationError("SCons post-action IDs are not contiguous")
    if sorted(functions) != list(range(1, len(functions) + 1)):
        raise SconsExecutionTraceValidationError("SCons FunctionAction IDs are not contiguous")
    if set(displays) != consumed_displays:
        raise SconsExecutionTraceValidationError("SCons trace has an unreceipted display hint")
    response_captures_on_disk = set(os.listdir(responses))
    if response_captures_on_disk != set(captured_responses):
        raise SconsExecutionTraceValidationError("SCons response directory has missing or extra captures")
    if sorted(cleanup_paths) != sorted(response_source_paths):
        raise SconsExecutionTraceValidationError("SCons response cleanup receipts are incomplete")
    producing_spawns = {spawn_id for spawn_id, spawn in spawns.items() if spawn["outputCandidates"]}
    if producing_spawns != referenced_spawns:
        raise SconsExecutionTraceValidationError("SCons producing SPAWN receipts are not exact")
    referenced_candidates: set[tuple[int, str]] = set()
    for post in posts.values():
        for target in post["targets"]:
            for spawn_id in post["spawnIds"]:
                if target in spawns[spawn_id]["outputCandidates"]:
                    referenced_candidates.add((spawn_id, target))
    all_candidates = {
        (spawn_id, candidate)
        for spawn_id, spawn in spawns.items()
        for candidate in spawn["outputCandidates"]
    }
    if referenced_candidates != all_candidates:
        raise SconsExecutionTraceValidationError("SCons output candidates lack exact post receipts")
    for post in posts.values():
        for output in post["outputs"]:
            path = str(output["path"])
            producer_ids = [
                spawn_id for spawn_id in post["spawnIds"] if path in spawns[spawn_id]["outputCandidates"]
            ]
            latest_id = max(producer_ids)
            latest = next(
                receipt
                for receipt in spawns[latest_id]["immediateOutputs"]
                if receipt["path"] == path
            )
            for key in ("device", "inode", "mode", "mtimeNs", "path", "sha256", "size"):
                if latest[key] != output[key]:
                    raise SconsExecutionTraceValidationError(
                        "SCons post output differs from its latest SPAWN receipt"
                    )
    final_receipts = [receipt for receipt in output_receipts if receipt[0] == final_elf]
    final_posts = [
        post
        for post in posts.values()
        if str(final_elf) in post["targets"]
    ]
    if len(final_posts) != 1:
        raise SconsExecutionTraceValidationError("SCons trace lacks exactly one final ELF post receipt")
    final_post_receipts = [
        receipt
        for receipt in final_receipts
        if any(receipt[0] == Path(output["path"]) for output in final_posts[0]["outputs"])
    ]
    if len(final_post_receipts) < 1:
        raise SconsExecutionTraceValidationError("SCons final ELF receipt is missing")
    final_sha = final_post_receipts[0][1]
    final_size = final_post_receipts[0][2]
    if any(receipt[1:] != (final_sha, final_size) for receipt in final_receipts):
        raise SconsExecutionTraceValidationError("SCons final ELF receipts disagree")

    expected_counts = {
        "displayCount": len(displays),
        "spawnCount": len(spawns),
        "postCount": len(posts),
        "functionCount": len(functions),
    }
    for key, count in expected_counts.items():
        if _exact_int(trailer[key], f"SCons trailer {key}") != count:
            raise SconsExecutionTraceValidationError("SCons trailer count is inconsistent")
    return SconsExecutionTraceSummary(
        trace_sha256=trace_sha,
        trace_size=len(trace),
        chain_sha256=chain,
        display_count=len(displays),
        spawn_count=len(spawns),
        post_count=len(posts),
        function_count=len(functions),
        response_count=len(captured_responses),
        output_count=len(output_receipts),
        final_elf_sha256=final_sha,
        final_elf_size=final_size,
    )


# Schema 3 traces can approach MAX_TRACE_BYTES.  Keep the original validator
# above as executable documentation for the superseded schema-1/2 projection,
# but route the public API through this bounded streaming implementation.
_TRACE_LINE_LIMIT = 64 * 1024 * 1024
_TRACE_HEADER_LIMIT = 1024 * 1024
_MAX_ACTION_PLANS = 100_000
_MAX_ACTIVE_STATE_BYTES = 32 * 1024 * 1024
_MAX_TERMINAL_OUTPUT_STATE_BYTES = 64 * 1024 * 1024
_PHASE_LINE_LIMIT = 64 * 1024 * 1024
_PHASE_RECEIPT_LIMIT = 128 * 1024 * 1024
_PHASE_RECORD_LIMIT = 10_000
_PHASE_SCHEMA = 1
_PHASE_RECEIPT_SCHEMA = 1
_MAX_PHASE_INVENTORY_FILES = 100_000
_PINNED_PROJECT_ELF_SOURCE_NAME = "project_elf_src_esp32.c"
_PRODUCTION_ROLE_MACRO = "RANGELINK_PRODUCTION"
_IMAGE_ROLE_MACRO = "RANGELINK_OTA_IMAGE_ROLE"
_REQUIRED_ROLE_MACRO_TRANSLATION_UNITS = (
    Path("src/production_main.cpp"),
    Path("managed_components/espressif__network_provisioning/src/manager.c"),
)
_TERMINAL_NAME = "production-scons-terminal.json"
_PHASE_RECEIPT_NAME = "production-scons-phase.jsonl"
_PHASE_COMPLETE_NAME = "production-scons-phase-complete.json"
_FLASH_LAYOUT = (
    ("0x1000", "bootloader.bin"),
    ("0x10000", "partitions.bin"),
    ("0x18000", "boot_app0.bin"),
    ("0x30000", "firmware.bin"),
)


def _semantic_text_reference_count(value: object, token: str) -> int:
    """Count semantic string occurrences for a strict zero/nonzero policy.

    One executed action can repeat a path in several validated fields, so this
    is deliberately not an action or edge census.  Its sole downstream meaning
    is that zero proves complete absence and any positive value rejects the
    configured-but-not-executed projection exception.
    """

    pending = [value]
    count = 0
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            count += item.count(token)
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return count


def _stream_descriptor(path: Path, label: str, maximum: int) -> tuple[int, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsExecutionTraceValidationError(f"{label} cannot be inspected: {error}") from error
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) & 0o077
        or before.st_size <= 0
        or before.st_size > maximum
    ):
        raise SconsExecutionTraceValidationError(f"{label} is not a private bounded regular file")
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
        os.close(descriptor)
        raise SconsExecutionTraceValidationError(f"{label} changed identity while opening")
    return descriptor, opened


def _stable_descriptor(descriptor: int, opened: os.stat_result, label: str) -> None:
    after = os.fstat(descriptor)
    stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
    if any(getattr(opened, field) != getattr(after, field) for field in stable):
        raise SconsExecutionTraceValidationError(f"{label} changed while being streamed")


def _canonical_digest(value: object) -> str:
    return hashlib.sha256(canonical_json_line(value)).hexdigest()


def _validate_executed_role_macros(
    arguments: Sequence[str],
    *,
    expected_image_role: int,
) -> None:
    """Validate role authority on one actually executed compiler argv.

    The expected role is supplied by the externally reconstructed phase
    binding, never by an action record.  Requiring the one exact attached
    spelling also rejects split ``-D`` operands, conflicting definitions,
    forwarded/combined definitions, duplicate definitions, and every ``-U``
    spelling that mentions either protected macro.
    """

    expected = {
        _PRODUCTION_ROLE_MACRO: f"-D{_PRODUCTION_ROLE_MACRO}=1",
        _IMAGE_ROLE_MACRO: f"-D{_IMAGE_ROLE_MACRO}={expected_image_role}",
    }
    for macro, expected_argument in expected.items():
        occurrences = [argument for argument in arguments if macro in argument]
        if occurrences != [expected_argument]:
            raise SconsExecutionTraceValidationError(
                f"executed compiler {macro} authority is not exactly "
                "one canonical external-role definition"
            )


def _role_translation_unit_authority(
    values: Sequence[str],
    label: str,
) -> frozenset[str]:
    """Validate a bounded, canonical project-relative compiler-source set."""

    if (
        isinstance(values, (str, bytes))
        or not isinstance(values, Sequence)
        or len(values) > _MAX_ACTION_PLANS
    ):
        raise SconsExecutionTraceValidationError(
            f"{label} is not a bounded translation-unit array"
        )
    result: set[str] = set()
    for index, value in enumerate(values):
        item = _text(value, f"{label}[{index}]")
        relative = PurePosixPath(item)
        if (
            item.startswith("/")
            or "\\" in item
            or relative.as_posix() != item
            or any(part in {"", ".", ".."} for part in relative.parts)
            or relative.suffix not in {".c", ".cc", ".cpp", ".cxx", ".s", ".S"}
        ):
            raise SconsExecutionTraceValidationError(
                f"{label}[{index}] is not a canonical project-relative "
                "translation-unit path"
            )
        if item in result:
            raise SconsExecutionTraceValidationError(
                f"{label} repeats a translation-unit path"
            )
        result.add(item)
    return frozenset(result)


def _optional_text_list(value: object, label: str) -> list[str]:
    if not isinstance(value, list):
        raise SconsExecutionTraceValidationError(f"{label} is not a text array")
    return [_text(item, f"{label} member") for item in value]


def _output_metadata(
    value: object,
    *,
    label: str,
    build_root: Path,
    dependencies: bool,
) -> dict[str, object]:
    keys = {"device", "inode", "mode", "mtimeNs", "path", "role", "sha256", "size"}
    if dependencies:
        keys |= {"dependencies"}
    record = _exact_keys(value, keys, label)
    path = _beneath(_absolute_path(record["path"], f"{label} path"), build_root, label)
    role = _text(record["role"], f"{label} role")
    if role not in {
        "archive", "archiveIndex", "dependency", "elf", "firmwareImage", "linkerInput",
        "linkerMap", "linkerScript", "object", "partitionImage",
    }:
        raise SconsExecutionTraceValidationError(f"{label} role is unsupported")
    result = {
        "device": _exact_int(record["device"], f"{label} device"),
        "inode": _exact_int(record["inode"], f"{label} inode"),
        "mode": _exact_int(record["mode"], f"{label} mode"),
        "mtimeNs": _exact_int(record["mtimeNs"], f"{label} mtime"),
        "path": str(path),
        "role": role,
        "sha256": _digest(record["sha256"], f"{label} digest"),
        "size": _exact_int(record["size"], f"{label} size", minimum=1),
    }
    if result["size"] > MAX_OUTPUT_BYTES or int(result["mode"]) & 0o022:
        raise SconsExecutionTraceValidationError(f"{label} size or mode is unsafe")
    if dependencies:
        items = record["dependencies"]
        if not isinstance(items, list) or not items:
            raise SconsExecutionTraceValidationError(f"{label} dependencies are empty")
        for item in items:
            _input_metadata(item, f"{label} dependency")
        result["dependencyCount"] = len(items)
        result["dependenciesSha256"] = _canonical_digest(items)
    return result


def _input_metadata(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise SconsExecutionTraceValidationError(f"{label} is not an input receipt")
    file_keys = {
        "device", "inode", "kind", "localTrustClass", "mode", "mtimeNs", "path",
        "productionSignable", "sha256", "size",
    }
    directory_keys = {
        "entryCount", "kind", "localTrustClass", "manifestSha256", "mode", "mtimeNs",
        "path", "productionSignable", "uid",
    }
    keys = set(value)
    if keys == file_keys:
        if value.get("kind") != "regularFile":
            raise SconsExecutionTraceValidationError(f"{label} file kind is invalid")
        _digest(value.get("sha256"), f"{label} digest")
        for key in ("device", "inode", "mode", "mtimeNs", "size"):
            _exact_int(value.get(key), f"{label} {key}")
    elif keys == directory_keys:
        if value.get("kind") != "directoryTree":
            raise SconsExecutionTraceValidationError(f"{label} directory kind is invalid")
        _digest(value.get("manifestSha256"), f"{label} manifest digest")
        for key in ("entryCount", "mode", "mtimeNs", "uid"):
            _exact_int(value.get(key), f"{label} {key}")
    else:
        raise SconsExecutionTraceValidationError(f"{label} has an unexpected schema")
    _absolute_path(value.get("path"), f"{label} path")
    _text(value.get("localTrustClass"), f"{label} trust class")
    if value.get("productionSignable") is not False:
        raise SconsExecutionTraceValidationError(f"{label} claims production signability")
    return dict(value)


def _validate_input_receipt(
    value: object,
    *,
    label: str,
    source_roots: Sequence[Path],
    immutable_roots: Sequence[Path],
    prior_outputs: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    """Bind an input to live authority or its exact prior generated receipt.

    Generated files may legitimately be changed by a later action (notably the
    archive-to-ranlib transition), so comparing every build-root input with its
    terminal bytes would reject valid builds.  A generated input is instead
    bound to the most recent preceding output receipt.  Inputs without such a
    producer are re-read using the writer's exact receipt implementation.
    """

    metadata = _input_metadata(value, label)
    path = _beneath_one(
        _absolute_path(metadata["path"], f"{label} path"),
        source_roots,
        label,
    )
    prior = prior_outputs.get(str(path))
    if prior is not None:
        receipt = prior.get("receipt")
        if not isinstance(receipt, Mapping):
            raise SconsExecutionTraceValidationError(
                f"{label} prior producer lacks its receipt"
            )
        expected = {
            "device": receipt.get("device"),
            "inode": receipt.get("inode"),
            "kind": "regularFile",
            "localTrustClass": "builder-writable-input-local-nonsignable",
            "mode": receipt.get("mode"),
            "mtimeNs": receipt.get("mtimeNs"),
            "path": str(path),
            "productionSignable": False,
            "sha256": receipt.get("sha256"),
            "size": receipt.get("size"),
        }
        if metadata != expected:
            raise SconsExecutionTraceValidationError(
                f"{label} differs from its latest prior producer"
            )
        return metadata
    try:
        expected_live = _input_receipt(
            path,
            label,
            immutable_roots=immutable_roots,
        )
    except SconsExecutionTraceError as error:
        raise SconsExecutionTraceValidationError(
            f"{label} cannot be revalidated: {error}"
        ) from error
    if metadata != expected_live:
        raise SconsExecutionTraceValidationError(
            f"{label} differs from its live input authority"
        )
    return metadata


def _expand_captured_response_graph(
    decoded_arguments: Sequence[str],
    captures: Sequence[Mapping[str, object]],
    *,
    action_cwd: Path,
    response_root: Path,
    build_root: Path,
) -> list[str]:
    """Reconstruct the writer's bounded DFS response expansion exactly."""

    cursor = 0
    visited: set[Path] = set()

    def expand(items: Sequence[str], depth: int) -> list[str]:
        nonlocal cursor
        if depth > MAX_RESPONSE_DEPTH:
            raise SconsExecutionTraceValidationError(
                "response nesting exceeds its bound"
            )
        for index, item in enumerate(items):
            if item.startswith(("-Wa,@", "-Wl,@", "-Wp,@")) or item.startswith(
                ("-Xassembler=@", "-Xlinker=@", "-Xpreprocessor=@")
            ) or (
                item in ("-Xassembler", "-Xlinker", "-Xpreprocessor")
                and index + 1 < len(items)
                and items[index + 1].startswith("@")
            ):
                raise SconsExecutionTraceValidationError(
                    "forwarded response files are outside the authorized grammar"
                )
        expanded: list[str] = []
        for item in items:
            try:
                response_path = _response_argument(item, action_cwd)
            except SconsExecutionTraceError as error:
                raise SconsExecutionTraceValidationError(
                    f"response argument is invalid: {error}"
                ) from error
            if response_path is None:
                expanded.append(item)
                continue
            response_path = _beneath_one(
                response_path,
                (response_root, build_root),
                "response source",
            )
            if response_path in visited or len(visited) >= MAX_RESPONSE_FILES:
                raise SconsExecutionTraceValidationError(
                    "response graph repeats or exceeds its bound"
                )
            visited.add(response_path)
            if cursor >= len(captures):
                raise SconsExecutionTraceValidationError(
                    "response graph lacks a captured node"
                )
            capture = captures[cursor]
            if capture.get("path") != str(response_path) or capture.get("depth") != depth:
                raise SconsExecutionTraceValidationError(
                    "response capture order/depth differs from its DFS graph"
                )
            raw = capture.get("raw")
            if not isinstance(raw, bytes):
                raise SconsExecutionTraceValidationError(
                    "response capture bytes are unavailable"
                )
            cursor += 1
            try:
                tokens = _response_tokens(raw)
            except SconsExecutionTraceError as error:
                raise SconsExecutionTraceValidationError(
                    f"captured response grammar is invalid: {error}"
                ) from error
            expanded.extend(expand(tokens, depth + 1))
        return expanded

    result = expand(decoded_arguments, 0)
    if cursor != len(captures):
        raise SconsExecutionTraceValidationError(
            "response capture census exceeds its reachable graph"
        )
    return result


def _receipt_matches_disk(record: Mapping[str, object], build_root: Path, label: str) -> None:
    path = _beneath(Path(str(record["path"])), build_root, label)
    raw, status = _read_regular(path, label, MAX_OUTPUT_BYTES, private=False)
    if (
        len(raw) != record["size"]
        or hashlib.sha256(raw).hexdigest() != record["sha256"]
        or status.st_dev != record["device"]
        or status.st_ino != record["inode"]
        or stat.S_IMODE(status.st_mode) != record["mode"]
        or status.st_mtime_ns != record["mtimeNs"]
    ):
        raise SconsExecutionTraceValidationError(f"{label} no longer matches its receipt")


def _validate_scons_execution_trace_v3(
    evidence_directory: Path,
    *,
    expected_binding: Mapping[str, object],
    build_root: Path,
    action_cwd: Path,
    response_source_root: Path,
    expected_firmware_elf: Path,
    allowed_function_actions: Mapping[str, str],
    allowed_tool_roots: Sequence[Path],
    allowed_source_roots: Sequence[Path],
    allowed_immutable_source_roots: Sequence[Path],
    allowed_spawn_environment_keys: Sequence[str],
    allowed_spawn_environment_sha256: Sequence[str],
    allowed_spawn_delegates: Mapping[tuple[str, str], str | None],
    allowed_role_translation_units: Sequence[str],
    required_role_translation_units: Sequence[str],
    forbidden_role_translation_units: Sequence[str],
) -> SconsExecutionTraceSummary:
    if allowed_function_actions:
        raise SconsExecutionTraceValidationError("schema 3 forbids generic FunctionAction authority")
    directory = _private_directory(evidence_directory, "SCons trace evidence directory")
    if set(os.listdir(directory)) != {"complete.json", "responses", "scons-execution.jsonl"}:
        raise SconsExecutionTraceValidationError("SCons trace evidence directory has extra entries")
    responses = _private_directory(directory / "responses", "SCons response capture directory")
    marker_raw, _ = _read_regular(
        directory / "complete.json", "SCons execution completion marker", 64 * 1024, private=True
    )
    marker = _decode_canonical_line(marker_raw, "SCons completion marker")
    marker_keys = set(BINDING_KEYS) | {
        "chainSha256", "recordCount", "schema", "signingPolicy", "traceSha256", "traceSize",
    }
    marker = _exact_keys(marker, marker_keys, "SCons completion marker")
    _binding(marker, expected_binding, "SCons completion marker")
    if marker["schema"] != TRACE_SCHEMA or marker["signingPolicy"] != (
        "owner-controlled-preproduction-nonsignable"
    ):
        raise SconsExecutionTraceValidationError("SCons completion marker policy is invalid")

    root = Path(os.path.abspath(os.fspath(build_root)))
    expected_cwd = Path(os.path.abspath(os.fspath(action_cwd)))
    expected_image_role = _exact_int(
        expected_binding["imageRole"], "external SCons image role", minimum=1
    )
    if expected_image_role not in (1, 2, 3):
        raise SconsExecutionTraceValidationError(
            "external SCons image role is not exactly 1, 2 or 3"
        )
    required_role_macro_sources = frozenset(
        expected_cwd / relative
        for relative in _REQUIRED_ROLE_MACRO_TRANSLATION_UNITS
    )
    required_role_sources = _role_translation_unit_authority(
        required_role_translation_units,
        "required role translation-unit authority",
    )
    allowed_project_sources = _role_translation_unit_authority(
        allowed_role_translation_units,
        "allowed project-owned translation-unit authority",
    )
    forbidden_role_sources = _role_translation_unit_authority(
        forbidden_role_translation_units,
        "forbidden role translation-unit authority",
    )
    production_prefix = "lib/rangelink_production/src/"
    project_prefixes = ("src/", "lib/")
    if any(
        not source.startswith(project_prefixes)
        for source in allowed_project_sources
    ):
        raise SconsExecutionTraceValidationError(
            "allowed project-owned translation-unit authority escapes the "
            "exact src/lib roots"
        )
    if (
        required_role_sources & forbidden_role_sources
        or allowed_project_sources & forbidden_role_sources
    ):
        raise SconsExecutionTraceValidationError(
            "allowed/required/forbidden role translation-unit authorities overlap"
        )
    role_macro_compiler_action_count = 0
    # Retain only fixed-size path identities so the terminal coverage census
    # remains bounded independently of attacker-controlled path lengths.
    role_macro_source_identities: set[str] = set()
    required_role_macro_sources_seen: set[Path] = set()
    executed_workspace_translation_units: set[str] = set()
    response_root = Path(os.path.abspath(os.fspath(response_source_root)))
    final_elf = _beneath(Path(os.path.abspath(os.fspath(expected_firmware_elf))), root, "final ELF")
    expected_tool_roots = tuple(Path(os.path.abspath(os.fspath(item))) for item in allowed_tool_roots)
    expected_source_roots = tuple(Path(os.path.abspath(os.fspath(item))) for item in allowed_source_roots)
    expected_immutable_roots = tuple(
        Path(os.path.abspath(os.fspath(item)))
        for item in allowed_immutable_source_roots
    )
    if any(item not in expected_source_roots for item in expected_immutable_roots):
        raise SconsExecutionTraceValidationError(
            "immutable input roots are outside the source-root authority"
        )
    environment_digests = {_digest(item, "allowed child environment") for item in allowed_spawn_environment_sha256}
    if not environment_digests:
        raise SconsExecutionTraceValidationError("child environment digest allowlist is empty")
    environment_keys = [
        _text(item, "allowed child environment key")
        for item in allowed_spawn_environment_keys
    ]
    if not environment_keys or environment_keys != sorted(set(environment_keys)):
        raise SconsExecutionTraceValidationError(
            "child environment key authority is empty or noncanonical"
        )
    if not allowed_spawn_delegates:
        raise SconsExecutionTraceValidationError(
            "SCons delegate authority allowlist is empty"
        )

    plans: dict[str, dict[str, object]] = {}
    displays: dict[int, dict[str, object]] = {}
    spawns: dict[int, dict[str, object]] = {}
    # A SPAWN ID is allocated before the child starts, while its trace record is
    # appended only after the child and all receipt checks finish.  Parallel
    # SCons jobs therefore complete out of ID order.  Retain a bounded global
    # census so streaming state eviction cannot hide a duplicate or a gap.
    # The fixed bitmap makes the memory bound independent of attacker-chosen
    # integer magnitudes and avoids a second set allocation at finalization.
    seen_spawn_ids = bytearray(MAX_RECORDS + 1)
    max_spawn_id = 0
    seen_plans: set[str] = set()
    captured_response_count = 0
    terminal_outputs: dict[str, dict[str, object]] = {}
    terminal_output_sizes: dict[str, int] = {}
    output_producers: dict[str, dict[str, object]] = {}
    counts = {"display": 0, "spawn": 0, "executorPostAction": 0}
    active_state_bytes = 0
    terminal_output_state_bytes = 0
    authorized_tools: dict[str, dict[str, object]] = {}
    authorized_shells: dict[str, dict[str, object]] = {}
    displaced_spawn: dict[str, object] | None = None
    trace_hash = hashlib.sha256()
    chain_hash = hashlib.sha256()
    pinned_project_elf_trace_reference_count = 0
    descriptor, opened = _stream_descriptor(
        directory / "scons-execution.jsonl", "SCons execution trace", MAX_TRACE_BYTES
    )
    total = 0
    record_count = 0
    trailer: dict[str, object] | None = None
    try:
        with os.fdopen(os.dup(descriptor), "rb", buffering=0) as stream:
            while True:
                line = stream.readline(_TRACE_LINE_LIMIT + 1)
                if not line:
                    break
                if len(line) > _TRACE_LINE_LIMIT:
                    raise SconsExecutionTraceValidationError("SCons trace record exceeds its bound")
                total += len(line)
                if total > MAX_TRACE_BYTES or record_count >= MAX_RECORDS:
                    raise SconsExecutionTraceValidationError("SCons trace exceeds its bound")
                trace_hash.update(line)
                record = _decode_canonical_line(line, f"SCons trace record {record_count}")
                pinned_project_elf_trace_reference_count += (
                    _semantic_text_reference_count(
                        record, _PINNED_PROJECT_ELF_SOURCE_NAME
                    )
                )
                kind = record.get("kind")
                if trailer is not None:
                    raise SconsExecutionTraceValidationError("SCons trailer is not the final record")
                if kind != "trailer":
                    chain_hash.update(line)
                _binding(record, expected_binding, f"SCons trace record {record_count}")
                if record_count == 0:
                    header_keys = set(BINDING_KEYS) | {
                        "authorizedChildEnvironmentKeys", "authorizedChildEnvironmentSha256",
                        "authorizedShells", "authorizedTools", "buildRoot", "displacedEscape",
                        "displacedSpawn", "executableAuthorityRoots", "immutableInputRoots",
                        "inputRoots", "kind", "localEvidencePolicy", "projectDirectory", "schema",
                        "temporaryDirectory",
                    }
                    header = _exact_keys(record, header_keys, "SCons trace header")
                    if (
                        kind != "header" or header["schema"] != TRACE_SCHEMA
                        or header["localEvidencePolicy"] != "owner-controlled-preproduction-nonsignable"
                        or _absolute_path(header["buildRoot"], "header build root") != root
                        or _absolute_path(header["projectDirectory"], "header project") != expected_cwd
                        or _absolute_path(header["temporaryDirectory"], "header temporary") != response_root
                        or tuple(_path_list(header["inputRoots"], "header input roots")) != expected_source_roots
                        or header["authorizedChildEnvironmentSha256"] not in environment_digests
                    ):
                        raise SconsExecutionTraceValidationError("SCons trace header differs from authority")
                    root_records = header["executableAuthorityRoots"]
                    if not isinstance(root_records, list) or len(root_records) != len(
                        expected_tool_roots
                    ):
                        raise SconsExecutionTraceValidationError("SCons executable roots differ")
                    for index, (root_record, expected_root) in enumerate(
                        zip(root_records, expected_tool_roots, strict=True)
                    ):
                        if (
                            not isinstance(root_record, dict)
                            or root_record != _immutable_root_record(expected_root)
                        ):
                            raise SconsExecutionTraceValidationError(
                                f"SCons executable root {index} differs from live authority"
                            )
                    immutable_records = header["immutableInputRoots"]
                    if (
                        not isinstance(immutable_records, list)
                        or len(immutable_records) != len(expected_immutable_roots)
                    ):
                        raise SconsExecutionTraceValidationError(
                            "SCons immutable input roots are malformed"
                        )
                    immutable_paths: list[Path] = []
                    for index, (immutable_record, expected_immutable_path) in enumerate(
                        zip(immutable_records, expected_immutable_roots, strict=True)
                    ):
                        if not isinstance(immutable_record, dict):
                            raise SconsExecutionTraceValidationError(
                                "SCons immutable input root is malformed"
                            )
                        immutable_path = _absolute_path(
                            immutable_record.get("path"), "immutable input root"
                        )
                        if (
                            immutable_path != expected_immutable_path
                            or immutable_record != _immutable_root_record(immutable_path)
                            or immutable_path in immutable_paths
                        ):
                            raise SconsExecutionTraceValidationError(
                                f"SCons immutable input root {index} differs from authority"
                            )
                        immutable_paths.append(immutable_path)
                    child_keys = _optional_text_list(
                        header["authorizedChildEnvironmentKeys"],
                        "authorized child environment keys",
                    )
                    if child_keys != environment_keys:
                        raise SconsExecutionTraceValidationError(
                            "authorized child environment keys differ from authority"
                        )
                    displaced_spawn = _delegate(
                        header["displacedSpawn"], "displaced spawn authority"
                    )
                    displaced_escape = _delegate(
                        header["displacedEscape"], "displaced escape authority"
                    )
                    for label, delegate_record in (
                        ("spawn", displaced_spawn),
                        ("escape", displaced_escape),
                    ):
                        delegate_key = (
                            str(delegate_record["module"]),
                            str(delegate_record["qualname"]),
                        )
                        if (
                            delegate_key not in allowed_spawn_delegates
                            or delegate_record["codeSha256"]
                            != allowed_spawn_delegates[delegate_key]
                        ):
                            raise SconsExecutionTraceValidationError(
                                f"displaced {label} delegate differs from its allowlist"
                            )
                    authorized_tools = _authority_map(
                        header["authorizedTools"],
                        label="authorized SCons tools",
                        roots=expected_tool_roots,
                    )
                    authorized_shells = _authority_map(
                        header["authorizedShells"],
                        label="authorized SCons shells",
                        roots=expected_tool_roots,
                    )
                elif kind == "actionPlan":
                    keys = set(BINDING_KEYS) | {
                        "actions", "effectiveSources", "kind", "planSha256", "sources", "targets",
                    }
                    item = _exact_keys(record, keys, "SCons action plan")
                    plan_sha = _digest(item["planSha256"], "SCons plan digest")
                    if plan_sha in seen_plans:
                        raise SconsExecutionTraceValidationError("SCons trace repeats a plan")
                    if len(seen_plans) >= _MAX_ACTION_PLANS:
                        raise SconsExecutionTraceValidationError(
                            "SCons trace exceeds the bounded action-plan census"
                        )
                    sources = _path_list(item["sources"], "SCons plan sources")
                    effective = _path_list(item["effectiveSources"], "SCons effective sources")
                    targets = _path_list(item["targets"], "SCons plan targets")
                    for path in effective:
                        _beneath_one(path, expected_source_roots, "SCons effective source")
                    for path in targets:
                        _beneath(path, root, "SCons plan target")
                    actions = item["actions"]
                    if not isinstance(actions, list) or not actions:
                        raise SconsExecutionTraceValidationError("SCons action plan is empty")
                    action_ids: list[str] = []
                    action_types: list[str] = []
                    tool_kinds: list[str] = []
                    display_digests: list[str] = []
                    prerequisite_paths: list[list[str]] = []
                    for action in actions:
                        action = _exact_keys(
                            action,
                            {"actionId", "actionSha256", "actionType", "callable", "displaySha256", "prerequisitePaths", "toolKind"},
                            "SCons planned action",
                        )
                        action_id = _text(action["actionId"], "SCons action ID")
                        if action["actionType"] != "command" or action["callable"] is not None:
                            raise SconsExecutionTraceValidationError("schema 3 plan contains FunctionAction")
                        tool_kind = _text(action["toolKind"], "SCons tool kind")
                        if tool_kind not in {"archive", "cmakeLinkerInput", "compiler", "esptool", "ldgen", "linker", "linkerPreprocessor", "partition", "ranlib"}:
                            raise SconsExecutionTraceValidationError("SCons tool kind is unsupported")
                        _digest(action["actionSha256"], "SCons action digest")
                        display_digests.append(
                            _digest(action["displaySha256"], "SCons action display digest")
                        )
                        prerequisites = _path_list(
                            action["prerequisitePaths"], "SCons prerequisites"
                        )
                        action_ids.append(action_id)
                        action_types.append("command")
                        tool_kinds.append(tool_kind)
                        prerequisite_paths.append(
                            [str(path) for path in prerequisites]
                        )
                    projection = {"actions": actions, "effectiveSources": [str(path) for path in effective], "sources": [str(path) for path in sources], "targets": [str(path) for path in targets]}
                    if _canonical_digest(projection) != plan_sha or len(set(action_ids)) != len(action_ids):
                        raise SconsExecutionTraceValidationError("SCons plan digest or action IDs are invalid")
                    active_state_bytes += len(line)
                    if active_state_bytes > _MAX_ACTIVE_STATE_BYTES:
                        raise SconsExecutionTraceValidationError(
                            "SCons active plan state exceeds its memory bound"
                        )
                    plans[plan_sha] = {"actionIds": action_ids, "toolKinds": tool_kinds, "displaySha256": display_digests, "prerequisitePaths": prerequisite_paths, "sources": [str(path) for path in sources], "effectiveSources": [str(path) for path in effective], "targets": [str(path) for path in targets], "recordBytes": len(line)}
                    seen_plans.add(plan_sha)
                elif kind == "display":
                    base = set(BINDING_KEYS) | {
                        "actionId", "actionOrdinal", "actionType", "arguments", "cwd", "displayId",
                        "displaySha256", "effectiveSources", "kind", "logicalCommandSha256", "planSha256",
                        "response", "sources", "targets",
                    }
                    optional = {"expandedArguments", "expandedDisplayId"}
                    if not set(record) in (base, base | optional):
                        raise SconsExecutionTraceValidationError("SCons display has an unexpected schema")
                    display_id = _exact_int(record["displayId"], "display ID", minimum=1)
                    plan_sha = _digest(record["planSha256"], "display plan digest")
                    plan = plans.get(plan_sha)
                    ordinal = _exact_int(record["actionOrdinal"], "action ordinal")
                    if (
                        display_id != counts["display"] + 1 or plan is None or ordinal >= len(plan["actionIds"])
                        or record["actionId"] != plan["actionIds"][ordinal]
                        or record["actionType"] != "command"
                        or record["cwd"] != str(expected_cwd)
                        or record["sources"] != plan["sources"]
                        or record["effectiveSources"] != plan["effectiveSources"]
                        or record["targets"] != plan["targets"]
                    ):
                        raise SconsExecutionTraceValidationError("SCons display differs from its plan")
                    arguments = _text_list(record["arguments"], "display arguments")
                    logical_digest = _digest(
                        record["logicalCommandSha256"], "display logical command digest"
                    )
                    _digest(record["displaySha256"], "display raw digest")
                    response = record["response"]
                    if response is not None:
                        response = _exact_keys(response, {"mtimeNs", "path", "sha256", "size"}, "display response")
                        _beneath(_absolute_path(response["path"], "display response path"), response_root, "display response")
                        _digest(response["sha256"], "display response digest")
                        _exact_int(response["mtimeNs"], "display response mtime")
                        _exact_int(response["size"], "display response size", minimum=1)
                    expanded_sha = None
                    expanded_id = None
                    if set(record) == base | optional:
                        expanded_id = _exact_int(record["expandedDisplayId"], "expanded display ID", minimum=1)
                        if expanded_id >= display_id or expanded_id not in displays:
                            raise SconsExecutionTraceValidationError("expanded display reference is invalid")
                        expanded_sha = _canonical_digest(_text_list(record["expandedArguments"], "expanded display arguments"))
                        previous_display = displays[expanded_id]
                        if (
                            previous_display["planSha256"] != plan_sha
                            or previous_display["actionId"] != record["actionId"]
                            or previous_display["actionOrdinal"] != ordinal
                            or previous_display["response"] is None
                            or response is not None
                            or expanded_sha != previous_display["argumentsSha256"]
                            or logical_digest != record["displaySha256"]
                        ):
                            raise SconsExecutionTraceValidationError(
                                "expanded display differs from its sealed predecessor"
                            )
                    elif logical_digest != plan["displaySha256"][ordinal]:
                        raise SconsExecutionTraceValidationError(
                            "SCons display command differs from its sealed plan"
                        )
                    active_state_bytes += len(line)
                    if active_state_bytes > _MAX_ACTIVE_STATE_BYTES:
                        raise SconsExecutionTraceValidationError(
                            "SCons active display state exceeds its memory bound"
                        )
                    displays[display_id] = {
                        "argumentsSha256": _canonical_digest(arguments), "expandedArgumentsSha256": expanded_sha,
                        "expandedDisplayId": expanded_id, "planSha256": plan_sha, "actionId": record["actionId"],
                        "actionOrdinal": ordinal, "response": response, "recordBytes": len(line),
                    }
                    counts["display"] += 1
                elif kind == "spawn":
                    base = set(BINDING_KEYS) | {
                        "actionId", "actionOrdinal", "cleanupResponsePath", "compositeExecutables", "cwd",
                        "displacedDelegate", "displayId", "displaySources", "displayTargets", "effectiveSources",
                        "environmentEntryCount", "environmentSha256", "escapedArgumentsSha256", "exception",
                        "executionMode", "expandedArguments", "expandedDisplayId", "immediateOutputs", "kind",
                        "linkerLibraryBindings", "linkerMapLoads", "outputCandidates", "outputTransitions",
                        "planSha256", "postDiscoveredInputs", "preInputs", "receiptValidationFailed",
                        "releaseSpecSha256", "resolvedShell", "resolvedTool", "responseFiles", "returnStatus",
                        "shebang", "shell", "sourceManifestSha256", "spawnId", "tool", "toolKind",
                        "toolchainManifestSha256", "buildContextSha256", "buildEnvironmentSha256", "imageRole", "invocationNonce",
                    }
                    if set(record) not in (base, base | {"decodedArguments"}):
                        raise SconsExecutionTraceValidationError("SCons spawn has an unexpected schema")
                    spawn_id = _exact_int(record["spawnId"], "spawn ID", minimum=1)
                    if spawn_id > MAX_RECORDS:
                        raise SconsExecutionTraceValidationError(
                            "SCons spawn ID exceeds the trace record bound"
                        )
                    if seen_spawn_ids[spawn_id]:
                        raise SconsExecutionTraceValidationError("SCons trace repeats a spawn ID")
                    display_id = _exact_int(record["displayId"], "spawn display ID", minimum=1)
                    display = displays.get(display_id)
                    plan_sha = _digest(record["planSha256"], "spawn plan digest")
                    plan = plans.get(plan_sha)
                    ordinal = _exact_int(record["actionOrdinal"], "spawn action ordinal")
                    authority_mismatches: list[str] = []
                    if display is None:
                        authority_mismatches.append("display-reference")
                    if plan is None:
                        authority_mismatches.append("plan-reference")
                    elif ordinal >= len(plan["actionIds"]):
                        authority_mismatches.append("action-ordinal")
                    else:
                        if record["actionId"] != plan["actionIds"][ordinal]:
                            authority_mismatches.append("action-id")
                        if record["displaySources"] != plan["sources"]:
                            authority_mismatches.append("display-sources")
                        if record["effectiveSources"] != plan["effectiveSources"]:
                            authority_mismatches.append("effective-sources")
                        if record["displayTargets"] != plan["targets"]:
                            authority_mismatches.append("display-targets")
                    if display is not None and display["planSha256"] != plan_sha:
                        authority_mismatches.append("display-plan")
                    if record["cwd"] != str(expected_cwd):
                        authority_mismatches.append("cwd")
                    if record["environmentSha256"] not in environment_digests:
                        authority_mismatches.append("environment")
                    if record["exception"] is not False:
                        authority_mismatches.append("exception")
                    if record["receiptValidationFailed"] is not False:
                        authority_mismatches.append("receipt-validation")
                    if record["returnStatus"] != 0:
                        authority_mismatches.append("return-status")
                    if authority_mismatches:
                        raise SconsExecutionTraceValidationError(
                            "SCons spawn differs from its authority ("
                            + ",".join(authority_mismatches)
                            + ")"
                        )
                    seen_spawn_ids[spawn_id] = 1
                    max_spawn_id = max(max_spawn_id, spawn_id)
                    if _exact_int(
                        record["environmentEntryCount"],
                        "spawn environment count",
                        minimum=1,
                    ) != len(environment_keys):
                        raise SconsExecutionTraceValidationError(
                            "spawn environment key census differs from authority"
                        )
                    _digest(record["escapedArgumentsSha256"], "escaped arguments digest")
                    expanded = _text_list(record["expandedArguments"], "spawn expanded arguments")
                    if (
                        displaced_spawn is None
                        or _delegate(
                            record["displacedDelegate"], "spawn displaced delegate"
                        )
                        != displaced_spawn
                        or record["expandedDisplayId"] != display["expandedDisplayId"]
                    ):
                        raise SconsExecutionTraceValidationError(
                            "spawn delegate/display expansion differs from authority"
                        )
                    resolved_shell = _absolute_path(
                        record["resolvedShell"], "spawn resolved shell"
                    )
                    if (
                        str(resolved_shell) not in authorized_shells
                        or record["shell"] != str(resolved_shell)
                    ):
                        raise SconsExecutionTraceValidationError(
                            "spawn shell differs from its live authority"
                        )
                    command_contract = None
                    if record["executionMode"] == "owned-direct-v1":
                        resolved_tool = _absolute_path(
                            record["resolvedTool"], "spawn resolved tool"
                        )
                        if (
                            record["toolKind"] != plan["toolKinds"][ordinal]
                            or record["cleanupResponsePath"] is not None
                            or not expanded
                            or record["tool"] != str(resolved_tool)
                            or expanded[0] != str(resolved_tool)
                            or str(resolved_tool) not in authorized_tools
                        ):
                            raise SconsExecutionTraceValidationError("direct spawn tool contract differs")
                        try:
                            expected_shebang = _shebang_record(
                                resolved_tool,
                                {**authorized_shells, **authorized_tools},
                                expected_tool_roots,
                            )
                            command_contract = _command_contract(
                                str(record["toolKind"]),
                                resolved_tool,
                                expanded,
                                expected_source_roots,
                                (Path(path) for path in plan["effectiveSources"]),
                                (
                                    Path(path)
                                    for path in plan["prerequisitePaths"][ordinal]
                                ),
                                action_cwd=expected_cwd,
                            )
                        except SconsExecutionTraceError as error:
                            raise SconsExecutionTraceValidationError(
                                f"spawn command authority is invalid: {error}"
                            ) from error
                        if record["shebang"] != expected_shebang:
                            raise SconsExecutionTraceValidationError(
                                "spawn shebang differs from live tool authority"
                            )
                        composite = record["compositeExecutables"]
                        if not isinstance(composite, list) or len(composite) != len(
                            command_contract.composite_executables
                        ):
                            raise SconsExecutionTraceValidationError(
                                "spawn composite executable census differs"
                            )
                        for authority, executable in zip(
                            composite,
                            command_contract.composite_executables,
                            strict=True,
                        ):
                            if authority != authorized_tools.get(str(executable)):
                                raise SconsExecutionTraceValidationError(
                                    "spawn composite executable is not exactly authorized"
                                )
                        if record["toolKind"] == "compiler":
                            compiler_source = command_contract.inputs[0]
                            _validate_executed_role_macros(
                                expanded,
                                expected_image_role=expected_image_role,
                            )
                            role_macro_compiler_action_count += 1
                            role_macro_source_identities.add(
                                hashlib.sha256(os.fsencode(compiler_source)).hexdigest()
                            )
                            if compiler_source in required_role_macro_sources:
                                required_role_macro_sources_seen.add(compiler_source)
                            try:
                                workspace_source = compiler_source.relative_to(
                                    expected_cwd
                                ).as_posix()
                            except ValueError:
                                workspace_source = None
                            if workspace_source is None:
                                compiler_parts = compiler_source.parts
                                aliases_project_tree = any(
                                    compiler_parts[index] == expected_cwd.name
                                    and compiler_parts[index + 1] in {"src", "lib"}
                                    for index in range(len(compiler_parts) - 1)
                                )
                                for source_root in expected_source_roots:
                                    if not expected_cwd.is_relative_to(source_root):
                                        continue
                                    try:
                                        relative_alias = compiler_source.relative_to(
                                            source_root
                                        )
                                    except ValueError:
                                        continue
                                    if relative_alias.parts and relative_alias.parts[0] in {
                                        "src",
                                        "lib",
                                    }:
                                        aliases_project_tree = True
                                if aliases_project_tree:
                                    raise SconsExecutionTraceValidationError(
                                        "executed compiler source aliases the sealed "
                                        "project src/lib tree outside action_cwd"
                                    )
                            if workspace_source is not None:
                                if workspace_source in (
                                    executed_workspace_translation_units
                                ):
                                    raise SconsExecutionTraceValidationError(
                                        "executed compiler trace repeats a workspace "
                                        "translation unit"
                                    )
                                executed_workspace_translation_units.add(
                                    workspace_source
                                )
                    elif record["executionMode"] == "owned-unlink-v1":
                        cleanup_path = record["cleanupResponsePath"]
                        if (
                            record["toolKind"] is not None
                            or not isinstance(cleanup_path, str)
                            or record["tool"] != "rm"
                            or record["resolvedTool"] != "rm"
                            or record["shebang"] is not None
                            or expanded != ["rm", cleanup_path]
                            or record["compositeExecutables"] != []
                        ):
                            raise SconsExecutionTraceValidationError("cleanup spawn contract differs")
                    else:
                        raise SconsExecutionTraceValidationError("spawn execution mode is unsupported")
                    if not isinstance(record["preInputs"], list) or not isinstance(
                        record["postDiscoveredInputs"], list
                    ):
                        raise SconsExecutionTraceValidationError(
                            "spawn input receipts are malformed"
                        )
                    pre_inputs = [
                        _validate_input_receipt(
                            item,
                            label="spawn pre-input",
                            source_roots=expected_source_roots,
                            immutable_roots=expected_immutable_roots,
                            prior_outputs=output_producers,
                        )
                        for item in record["preInputs"]
                    ]
                    post_inputs = [
                        _validate_input_receipt(
                            item,
                            label="spawn post-input",
                            source_roots=expected_source_roots,
                            immutable_roots=expected_immutable_roots,
                            prior_outputs=output_producers,
                        )
                        for item in record["postDiscoveredInputs"]
                    ]
                    if command_contract is not None:
                        if [str(item["path"]) for item in pre_inputs] != [
                            str(path) for path in command_contract.inputs
                        ]:
                            raise SconsExecutionTraceValidationError(
                                "spawn pre-inputs differ from command-derived inputs"
                            )
                    elif pre_inputs or post_inputs:
                        raise SconsExecutionTraceValidationError(
                            "cleanup spawn carries input authority"
                        )
                    candidates = record["outputCandidates"]
                    immediates = record["immediateOutputs"]
                    if not isinstance(candidates, list) or not isinstance(immediates, list) or len(candidates) != len(immediates):
                        raise SconsExecutionTraceValidationError("spawn output receipt count differs")
                    if command_contract is not None and candidates != [
                        {"path": str(path), "role": role}
                        for path, role in command_contract.outputs
                    ]:
                        raise SconsExecutionTraceValidationError(
                            "spawn outputs differ from command-derived authority"
                        )
                    if command_contract is None and candidates:
                        raise SconsExecutionTraceValidationError(
                            "cleanup spawn declares output authority"
                        )
                    outputs: dict[str, dict[str, object]] = {}
                    dependency_receipts: dict[str, list[dict[str, object]]] = {}
                    for candidate, receipt in zip(candidates, immediates, strict=True):
                        candidate = _exact_keys(candidate, {"path", "role"}, "spawn output candidate")
                        path = _beneath(_absolute_path(candidate["path"], "candidate path"), root, "candidate")
                        has_dependencies = candidate["role"] == "dependency"
                        metadata = _output_metadata(receipt, label="immediate output", build_root=root, dependencies=has_dependencies)
                        if metadata["path"] != str(path) or metadata["role"] != candidate["role"] or str(path) in outputs:
                            raise SconsExecutionTraceValidationError("spawn candidate differs from receipt")
                        outputs[str(path)] = metadata
                        if has_dependencies:
                            assert isinstance(receipt, dict)
                            dependency_receipts[str(path)] = [
                                _validate_input_receipt(
                                    dependency,
                                    label="compiler dependency",
                                    source_roots=expected_source_roots,
                                    immutable_roots=expected_immutable_roots,
                                    prior_outputs=output_producers,
                                )
                                for dependency in receipt["dependencies"]
                            ]
                    if dependency_receipts:
                        if command_contract is None or record["toolKind"] != "compiler":
                            raise SconsExecutionTraceValidationError(
                                "dependency output lacks compiler authority"
                            )
                        object_paths = [
                            path
                            for path, metadata in outputs.items()
                            if metadata["role"] == "object"
                        ]
                        if len(object_paths) != 1 or not pre_inputs:
                            raise SconsExecutionTraceValidationError(
                                "compiler dependency output lacks its object/source binding"
                            )
                        for dependency_path, receipts_for_file in dependency_receipts.items():
                            dependency_value, _ = _read_regular(
                                Path(dependency_path),
                                "compiler dependency output",
                                MAX_OUTPUT_BYTES,
                                private=False,
                            )
                            try:
                                expected_dependencies = _parse_dependency_file(
                                    dependency_value,
                                    cwd=expected_cwd,
                                    expected_target=Path(object_paths[0]),
                                    expected_source=Path(str(pre_inputs[0]["path"])),
                                )
                            except SconsExecutionTraceError as error:
                                raise SconsExecutionTraceValidationError(
                                    f"compiler dependency closure is invalid: {error}"
                                ) from error
                            if [str(item["path"]) for item in receipts_for_file] != [
                                str(path) for path in expected_dependencies
                            ]:
                                raise SconsExecutionTraceValidationError(
                                    "compiler dependency receipts differ from the dependency file"
                                )
                    expected_transitions: list[dict[str, object]] = []
                    for path, metadata in outputs.items():
                        previous = output_producers.get(path)
                        if previous is None:
                            continue
                        if not (
                            previous["planSha256"] == plan_sha
                            and previous["actionOrdinal"] == ordinal - 1
                            and previous["role"] == "archive"
                            and metadata["role"] == "archiveIndex"
                            and record["toolKind"] == "ranlib"
                        ):
                            raise SconsExecutionTraceValidationError(
                                "spawn reuses an output outside archive-to-ranlib"
                            )
                        expected_transitions.append(
                            {
                                "fromActionId": previous["actionId"],
                                "fromActionOrdinal": previous["actionOrdinal"],
                                "fromRole": previous["role"],
                                "fromSpawnId": previous["spawnId"],
                                "path": path,
                                "toActionId": record["actionId"],
                                "toActionOrdinal": ordinal,
                                "toRole": metadata["role"],
                            }
                        )
                    if record["outputTransitions"] != expected_transitions:
                        raise SconsExecutionTraceValidationError(
                            "spawn output transition history differs"
                        )
                    response_names: list[str] = []
                    response_captures: list[dict[str, object]] = []
                    response_bytes = 0
                    if not isinstance(record["responseFiles"], list) or len(
                        record["responseFiles"]
                    ) > MAX_RESPONSE_FILES:
                        raise SconsExecutionTraceValidationError("spawn responses are not an array")
                    for response_index, response in enumerate(record["responseFiles"]):
                        response = _exact_keys(response, {"captureName", "depth", "mtimeNs", "path", "private", "sha256", "size"}, "spawn response")
                        name = _text(response["captureName"], "response capture")
                        if name != f"spawn-{spawn_id:06d}-{response_index:03d}.rsp":
                            raise SconsExecutionTraceValidationError("response capture name is invalid")
                        source_path = _absolute_path(response["path"], "response source")
                        _beneath_one(source_path, (response_root, root), "response source")
                        raw, _ = _read_regular(responses / name, "response capture", MAX_RESPONSE_BYTES, private=True)
                        if len(raw) != _exact_int(response["size"], "response size", minimum=1) or hashlib.sha256(raw).hexdigest() != _digest(response["sha256"], "response digest"):
                            raise SconsExecutionTraceValidationError("captured response bytes differ")
                        response_bytes += len(raw)
                        if response_bytes > MAX_RESPONSE_BYTES:
                            raise SconsExecutionTraceValidationError(
                                "response closure exceeds its byte bound"
                            )
                        depth = _exact_int(response["depth"], "response depth")
                        if depth > MAX_RESPONSE_DEPTH:
                            raise SconsExecutionTraceValidationError(
                                "response nesting exceeds its bound"
                            )
                        _exact_int(response["mtimeNs"], "response mtime")
                        source_is_private = source_path.is_relative_to(response_root)
                        if response["private"] is not source_is_private:
                            raise SconsExecutionTraceValidationError("response privacy flag is invalid")
                        response_captures.append(
                            {"depth": depth, "path": str(source_path), "raw": raw}
                        )
                        captured_response_count += 1
                        response_names.append(str(source_path))
                    expanded_display_id = display["expandedDisplayId"]
                    outer_display_response: dict[str, object] | None = None
                    outer_response_source: str | None = None
                    if response_names and expanded_display_id is not None:
                        outer_display = displays.get(expanded_display_id)
                        outer_value = (
                            outer_display.get("response")
                            if isinstance(outer_display, dict)
                            else None
                        )
                        if isinstance(outer_value, dict):
                            outer_display_response = outer_value
                            outer_response_source = str(outer_value.get("path"))
                    cleanup = record["cleanupResponsePath"]
                    if cleanup is not None:
                        cleanup_text = str(
                            _beneath(
                                _absolute_path(cleanup, "cleanup path"),
                                response_root,
                                "cleanup path",
                            )
                        )
                        previous_spawn = spawns.get(spawn_id - 1)
                        if (
                            record["executionMode"] != "owned-unlink-v1"
                            or response_names
                            or previous_spawn is None
                            or previous_spawn["executionMode"] != "owned-direct-v1"
                            or previous_spawn["planSha256"] != plan_sha
                            or previous_spawn["actionId"] != record["actionId"]
                            or previous_spawn["actionOrdinal"] != ordinal
                            or previous_spawn.get("outerResponseSource") != cleanup_text
                            or previous_spawn.get("cleanupSpawnId") is not None
                        ):
                            raise SconsExecutionTraceValidationError(
                                "response cleanup lacks its immediately preceding TempFile authority"
                            )
                        previous_spawn["cleanupSpawnId"] = spawn_id
                    elif set(record) == base | {"decodedArguments"} and not response_names:
                        raise SconsExecutionTraceValidationError("decoded arguments lack response authority")
                    if response_names and "decodedArguments" not in record:
                        raise SconsExecutionTraceValidationError("response spawn lacks decoded arguments")
                    decoded_arguments = None
                    if "decodedArguments" in record:
                        decoded_arguments = _text_list(
                            record["decodedArguments"], "decoded arguments"
                        )
                    if record["executionMode"] == "owned-direct-v1":
                        if response_names:
                            if (
                                decoded_arguments is None
                                or _canonical_digest(decoded_arguments)
                                != display["argumentsSha256"]
                            ):
                                raise SconsExecutionTraceValidationError(
                                    "response spawn differs from its decoded display authority"
                                )
                            reconstructed = _expand_captured_response_graph(
                                decoded_arguments,
                                response_captures,
                                action_cwd=expected_cwd,
                                response_root=response_root,
                                build_root=root,
                            )
                            if reconstructed != expanded:
                                raise SconsExecutionTraceValidationError(
                                    "expanded argv differs from captured response bytes"
                                )
                            if expanded_display_id is not None:
                                first_response = record["responseFiles"][0]
                                if (
                                    outer_display_response is None
                                    or not isinstance(first_response, dict)
                                    or any(
                                        first_response.get(key)
                                        != outer_display_response.get(key)
                                        for key in ("path", "sha256", "size", "mtimeNs")
                                    )
                                ):
                                    raise SconsExecutionTraceValidationError(
                                        "TempFile response differs from its display authority"
                                    )
                                outer_path = Path(str(outer_display_response["path"]))
                                occurrences: list[int] = []
                                for index, argument in enumerate(decoded_arguments):
                                    try:
                                        candidate_response = _response_argument(
                                            argument, expected_cwd
                                        )
                                    except SconsExecutionTraceError as error:
                                        raise SconsExecutionTraceValidationError(
                                            f"response argument is invalid: {error}"
                                        ) from error
                                    if candidate_response == outer_path:
                                        occurrences.append(index)
                                if len(occurrences) != 1:
                                    raise SconsExecutionTraceValidationError(
                                        "TempFile response argument is not unique"
                                    )
                                try:
                                    outer_tokens = _response_tokens(
                                        response_captures[0]["raw"]
                                    )
                                except SconsExecutionTraceError as error:
                                    raise SconsExecutionTraceValidationError(
                                        f"TempFile response grammar is invalid: {error}"
                                    ) from error
                                outer_index = occurrences[0]
                                one_level = [
                                    *decoded_arguments[:outer_index],
                                    *outer_tokens,
                                    *decoded_arguments[outer_index + 1 :],
                                ]
                                if _canonical_digest(one_level) != display[
                                    "expandedArgumentsSha256"
                                ]:
                                    raise SconsExecutionTraceValidationError(
                                        "TempFile bytes differ from their expanded display"
                                    )
                        elif (
                            decoded_arguments is not None
                            or _canonical_digest(expanded)
                            != display["argumentsSha256"]
                        ):
                            raise SconsExecutionTraceValidationError(
                                "direct spawn argv differs from its display"
                            )
                    elif decoded_arguments != expanded:
                        raise SconsExecutionTraceValidationError(
                            "cleanup decoded argv differs from its exact operation"
                        )

                    if command_contract is not None and record["toolKind"] == "linker":
                        map_outputs = [
                            metadata
                            for metadata in outputs.values()
                            if metadata["role"] == "linkerMap"
                        ]
                        if len(map_outputs) != 1:
                            raise SconsExecutionTraceValidationError(
                                "linker spawn lacks one map sidecar"
                            )
                        map_value, _ = _read_regular(
                            Path(str(map_outputs[0]["path"])),
                            "linker map closure",
                            MAX_OUTPUT_BYTES,
                            private=False,
                        )
                        try:
                            expected_loads, expected_post_paths, expected_bindings = (
                                _linker_map_load_closure(
                                    map_value,
                                    authorized_input_roots=expected_source_roots,
                                    direct_inputs=command_contract.inputs,
                                    library_requests=command_contract.link_libraries,
                                )
                            )
                        except SconsExecutionTraceError as error:
                            raise SconsExecutionTraceValidationError(
                                f"linker map closure is invalid: {error}"
                            ) from error
                        if (
                            record["linkerMapLoads"] != expected_loads
                            or record["linkerLibraryBindings"] != expected_bindings
                            or [str(item["path"]) for item in post_inputs]
                            != [str(path) for path in expected_post_paths]
                        ):
                            raise SconsExecutionTraceValidationError(
                                "linker closure differs from its map-derived authority"
                            )
                    elif (
                        record["linkerMapLoads"] != []
                        or record["linkerLibraryBindings"] != []
                        or post_inputs
                    ):
                        raise SconsExecutionTraceValidationError(
                            "non-linker spawn carries linker closure authority"
                        )
                    for path, metadata in outputs.items():
                        output_producers[path] = {
                            "actionId": record["actionId"],
                            "actionOrdinal": ordinal,
                            "planSha256": plan_sha,
                            "receipt": metadata,
                            "role": metadata["role"],
                            "spawnId": spawn_id,
                        }
                    active_state_bytes += len(line)
                    if active_state_bytes > _MAX_ACTIVE_STATE_BYTES:
                        raise SconsExecutionTraceValidationError(
                            "SCons active spawn state exceeds its memory bound"
                        )
                    spawns[spawn_id] = {"planSha256": plan_sha, "actionId": record["actionId"], "actionOrdinal": ordinal, "displayId": display_id, "outputs": outputs, "responseSources": response_names, "outerResponseSource": outer_response_source, "cleanupSpawnId": None, "recordBytes": len(line)}
                    spawns[spawn_id]["executionMode"] = record["executionMode"]
                    counts["spawn"] += 1
                elif kind == "executorPostAction":
                    keys = set(BINDING_KEYS) | {"actionIds", "displayIds", "effectiveSources", "kind", "outputs", "planSha256", "postId", "sources", "spawnIds", "targets"}
                    item = _exact_keys(record, keys, "executor post action")
                    post_id = _exact_int(item["postId"], "post ID", minimum=1)
                    if post_id != counts["executorPostAction"] + 1:
                        raise SconsExecutionTraceValidationError("post IDs are not contiguous")
                    plan_sha = _digest(item["planSha256"], "post plan digest")
                    plan = plans.get(plan_sha)
                    if plan is None or item["actionIds"] != plan["actionIds"] or item["sources"] != plan["sources"] or item["effectiveSources"] != plan["effectiveSources"] or item["targets"] != plan["targets"]:
                        raise SconsExecutionTraceValidationError("post action differs from its plan")
                    display_ids = _integer_list(item["displayIds"], "post displays")
                    spawn_ids = _integer_list(item["spawnIds"], "post spawns")
                    if not spawn_ids or any(identifier not in spawns for identifier in spawn_ids) or any(identifier not in displays for identifier in display_ids):
                        raise SconsExecutionTraceValidationError("post action references unknown execution")
                    if (
                        any(spawns[identifier]["planSha256"] != plan_sha for identifier in spawn_ids)
                        or any(displays[identifier]["planSha256"] != plan_sha for identifier in display_ids)
                    ):
                        raise SconsExecutionTraceValidationError("post action crosses plan authority")
                    direct_ordinals = [
                        spawns[identifier]["actionOrdinal"]
                        for identifier in spawn_ids
                        if spawns[identifier]["executionMode"] == "owned-direct-v1"
                    ]
                    if direct_ordinals != list(range(len(plan["actionIds"]))):
                        raise SconsExecutionTraceValidationError(
                            "post action does not execute every planned command exactly once"
                        )
                    for identifier in spawn_ids:
                        spawn_state = spawns[identifier]
                        if (
                            spawn_state.get("outerResponseSource") is not None
                            and spawn_state.get("cleanupSpawnId") not in spawn_ids
                        ):
                            raise SconsExecutionTraceValidationError(
                                "post action lacks the exact TempFile cleanup spawn"
                            )
                    expected_outputs: dict[str, dict[str, object]] = {}
                    for identifier in spawn_ids:
                        expected_outputs.update(spawns[identifier]["outputs"])
                    outputs = item["outputs"]
                    if not isinstance(outputs, list) or not outputs:
                        raise SconsExecutionTraceValidationError("post outputs are empty")
                    observed: dict[str, dict[str, object]] = {}
                    for value in outputs:
                        dependency_shape = isinstance(value, dict) and value.get("role") == "dependency"
                        keys_with_digest = {"device", "inode", "mode", "mtimeNs", "path", "role", "sha256", "size", "dependencyCount", "dependenciesSha256"}
                        if dependency_shape:
                            value = _exact_keys(value, keys_with_digest, "post dependency output")
                            metadata = _output_metadata({key: value[key] for key in value if key not in {"dependencyCount", "dependenciesSha256"}}, label="post dependency output", build_root=root, dependencies=False)
                            metadata["dependencyCount"] = _exact_int(value["dependencyCount"], "dependency count", minimum=1)
                            metadata["dependenciesSha256"] = _digest(value["dependenciesSha256"], "dependency list digest")
                        else:
                            metadata = _output_metadata(value, label="post output", build_root=root, dependencies=False)
                        expected = expected_outputs.get(str(metadata["path"]))
                        if expected is None or any(metadata.get(key) != expected.get(key) for key in metadata):
                            raise SconsExecutionTraceValidationError("post output differs from immediate receipt")
                        observed[str(metadata["path"])] = metadata
                        output_path = str(metadata["path"])
                        projected = {
                            key: metadata[key]
                            for key in (
                                "device", "inode", "mode", "mtimeNs", "path",
                                "role", "sha256", "size",
                            )
                        }
                        projected_size = len(canonical_json_line(projected))
                        terminal_output_state_bytes += projected_size - terminal_output_sizes.get(
                            output_path, 0
                        )
                        if terminal_output_state_bytes > _MAX_TERMINAL_OUTPUT_STATE_BYTES:
                            raise SconsExecutionTraceValidationError(
                                "SCons terminal output index exceeds its memory bound"
                            )
                        terminal_output_sizes[output_path] = projected_size
                        # Reuse the already checked immediate receipt so the
                        # streaming prior-producer and terminal indexes do not
                        # retain duplicate metadata objects.
                        terminal_outputs[output_path] = expected
                    if not set(plan["targets"]) <= set(observed):
                        raise SconsExecutionTraceValidationError("planned target lacks post receipt")
                    if set(observed) != set(expected_outputs):
                        raise SconsExecutionTraceValidationError(
                            "post action omits or adds a spawned output sidecar"
                        )
                    active_state_bytes -= int(plan["recordBytes"])
                    del plans[plan_sha]
                    for identifier in display_ids:
                        active_state_bytes -= int(displays[identifier]["recordBytes"])
                        del displays[identifier]
                    for identifier in spawn_ids:
                        active_state_bytes -= int(spawns[identifier]["recordBytes"])
                        del spawns[identifier]
                    counts["executorPostAction"] += 1
                elif kind == "trailer":
                    keys = set(BINDING_KEYS) | {"chainSha256", "displayCount", "functionCount", "kind", "postCount", "recordCountBeforeTrailer", "schema", "spawnCount"}
                    trailer = _exact_keys(record, keys, "SCons trace trailer")
                else:
                    raise SconsExecutionTraceValidationError("SCons trace contains an unknown record kind")
                record_count += 1
        _stable_descriptor(descriptor, opened, "SCons execution trace")
    finally:
        os.close(descriptor)

    if (
        trailer is None
        or not seen_plans
        or plans
        or displays
        or spawns
        or counts["executorPostAction"] != len(seen_plans)
        or active_state_bytes != 0
    ):
        raise SconsExecutionTraceValidationError("SCons trace is incomplete")
    # With N unique positive IDs, max == N proves the exact set [1, N].
    if max_spawn_id != counts["spawn"]:
        raise SconsExecutionTraceValidationError(
            "SCons spawn ID census is not contiguous"
        )
    if (
        trailer["schema"] != TRACE_SCHEMA
        or trailer["chainSha256"] != chain_hash.hexdigest()
        or trailer["recordCountBeforeTrailer"] != record_count - 1
        or trailer["displayCount"] != counts["display"]
        or trailer["spawnCount"] != counts["spawn"]
        or trailer["postCount"] != counts["executorPostAction"]
        or trailer["functionCount"] != 0
        or marker["chainSha256"] != chain_hash.hexdigest()
        or marker["traceSha256"] != trace_hash.hexdigest()
        or marker["traceSize"] != total
        or marker["recordCount"] != record_count
    ):
        raise SconsExecutionTraceValidationError("SCons trailer/marker binding is inconsistent")
    if sum(1 for _ in os.scandir(responses)) != captured_response_count:
        raise SconsExecutionTraceValidationError("response capture directory differs from the trace")
    final = terminal_outputs.get(str(final_elf))
    if final is None or final["role"] != "elf":
        raise SconsExecutionTraceValidationError("SCons final ELF receipt is missing")
    for output in terminal_outputs.values():
        _receipt_matches_disk(output, root, "terminal SCons output")
    output_manifest = hashlib.sha256()
    output_manifest.update(b"[")
    for index, path in enumerate(sorted(terminal_outputs, key=os.fsencode)):
        if index:
            output_manifest.update(b",")
        output_manifest.update(
            canonical_json_line(
                {
                    key: terminal_outputs[path][key]
                    for key in (
                        "device", "inode", "mode", "mtimeNs", "path", "role",
                        "sha256", "size",
                    )
                }
            )[:-1]
        )
    output_manifest.update(b"]\n")
    missing_role_sources = sorted(
        required_role_sources - executed_workspace_translation_units,
        key=os.fsencode,
    )
    if missing_role_sources:
        raise SconsExecutionTraceValidationError(
            f"executed role-{expected_image_role} compiler trace omits required "
            f"translation units: {missing_role_sources}"
        )
    present_forbidden_sources = sorted(
        forbidden_role_sources & executed_workspace_translation_units,
        key=os.fsencode,
    )
    if present_forbidden_sources:
        raise SconsExecutionTraceValidationError(
            f"executed role-{expected_image_role} compiler trace contains forbidden "
            f"cross-role translation units: {present_forbidden_sources}"
        )
    executed_project_owned_sources = {
        source
        for source in executed_workspace_translation_units
        if source.startswith(project_prefixes)
    }
    if executed_project_owned_sources != allowed_project_sources:
        missing_allowed_sources = sorted(
            allowed_project_sources - executed_project_owned_sources,
            key=os.fsencode,
        )
        unexpected_sources = sorted(
            executed_project_owned_sources - allowed_project_sources,
            key=os.fsencode,
        )
        raise SconsExecutionTraceValidationError(
            f"executed role-{expected_image_role} project-owned "
            "translation-unit census differs from its exact allowlist: "
            f"missing={missing_allowed_sources}, unexpected={unexpected_sources}"
        )
    executed_production_library_sources = {
        source
        for source in executed_project_owned_sources
        if source.startswith(production_prefix)
    }
    executed_workspace_sources = sorted(
        executed_workspace_translation_units,
        key=os.fsencode,
    )
    required_role_source_list = sorted(required_role_sources, key=os.fsencode)
    forbidden_role_source_list = sorted(forbidden_role_sources, key=os.fsencode)
    production_library_source_list = sorted(
        executed_production_library_sources,
        key=os.fsencode,
    )
    project_owned_source_list = sorted(
        executed_project_owned_sources,
        key=os.fsencode,
    )
    return SconsExecutionTraceSummary(
        trace_sha256=trace_hash.hexdigest(), trace_size=total, chain_sha256=chain_hash.hexdigest(),
        display_count=counts["display"], spawn_count=counts["spawn"], post_count=counts["executorPostAction"],
        function_count=0, response_count=captured_response_count, output_count=len(terminal_outputs),
        final_elf_sha256=str(final["sha256"]), final_elf_size=int(final["size"]), record_count=record_count,
        action_plan_count=len(seen_plans),
        action_plan_set_sha256=_canonical_digest(sorted(seen_plans)),
        output_manifest_sha256=output_manifest.hexdigest(), marker=dict(marker),
        pinned_project_elf_trace_reference_count=(
            pinned_project_elf_trace_reference_count
        ),
        role_macro_compiler_action_count=role_macro_compiler_action_count,
        role_macro_translation_unit_count=len(role_macro_source_identities),
        role_macro_translation_unit_set_sha256=_canonical_digest(
            sorted(role_macro_source_identities)
        ),
        required_role_macro_translation_unit_count=len(
            required_role_macro_sources_seen
        ),
        executed_workspace_translation_unit_count=len(
            executed_workspace_sources
        ),
        executed_workspace_translation_unit_set_sha256=_canonical_digest(
            executed_workspace_sources
        ),
        required_role_translation_unit_count=len(required_role_source_list),
        required_role_translation_unit_set_sha256=_canonical_digest(
            required_role_source_list
        ),
        forbidden_role_translation_unit_count=len(forbidden_role_source_list),
        forbidden_role_translation_unit_set_sha256=_canonical_digest(
            forbidden_role_source_list
        ),
        production_library_translation_unit_count=len(
            production_library_source_list
        ),
        production_library_translation_unit_set_sha256=_canonical_digest(
            production_library_source_list
        ),
        project_owned_translation_unit_count=len(project_owned_source_list),
        project_owned_translation_unit_set_sha256=_canonical_digest(
            project_owned_source_list
        ),
    )


validate_scons_execution_trace = _validate_scons_execution_trace_v3


def _read_trace_header(evidence_directory: Path) -> dict[str, object]:
    path = evidence_directory / "scons-execution.jsonl"
    descriptor, opened = _stream_descriptor(path, "SCons execution trace", MAX_TRACE_BYTES)
    try:
        with os.fdopen(os.dup(descriptor), "rb", buffering=0) as stream:
            line = stream.readline(_TRACE_HEADER_LIMIT + 1)
        if not line.endswith(b"\n") or len(line) > _TRACE_HEADER_LIMIT:
            raise SconsExecutionTraceValidationError("SCons trace header is absent or oversized")
        header = _decode_canonical_line(line, "SCons trace header")
        _stable_descriptor(descriptor, opened, "SCons execution trace header")
        return header
    finally:
        os.close(descriptor)


def _phase_file_receipt(
    value: object,
    *,
    label: str,
    expected_path: Path | None = None,
) -> dict[str, object]:
    record = _exact_keys(
        value,
        {"device", "inode", "mode", "mtimeNs", "path", "sha256", "size", "uid"},
        label,
    )
    path = _absolute_path(record["path"], f"{label} path")
    if expected_path is not None and path != expected_path:
        raise SconsExecutionTraceValidationError(f"{label} path differs from authority")
    expected = {
        "device": _exact_int(record["device"], f"{label} device"),
        "inode": _exact_int(record["inode"], f"{label} inode"),
        "mode": _exact_int(record["mode"], f"{label} mode"),
        "mtimeNs": _exact_int(record["mtimeNs"], f"{label} mtime"),
        "path": str(path),
        "sha256": _digest(record["sha256"], f"{label} digest"),
        "size": _exact_int(record["size"], f"{label} size", minimum=1),
        "uid": _exact_int(record["uid"], f"{label} uid"),
    }
    raw, status = _read_regular(path, label, MAX_OUTPUT_BYTES, private=False)
    if (
        len(raw) != expected["size"]
        or hashlib.sha256(raw).hexdigest() != expected["sha256"]
        or status.st_dev != expected["device"]
        or status.st_ino != expected["inode"]
        or stat.S_IMODE(status.st_mode) != expected["mode"]
        or status.st_mtime_ns != expected["mtimeNs"]
        or status.st_uid != expected["uid"]
    ):
        raise SconsExecutionTraceValidationError(f"{label} changed after its receipt")
    return expected


def _phase_inventory_receipt(
    value: object,
    *,
    label: str,
    build_root: Path,
) -> dict[str, object]:
    record = _exact_keys(
        value,
        {
            "device",
            "inode",
            "mode",
            "mtimeNs",
            "path",
            "relativePath",
            "sha256",
            "size",
            "uid",
        },
        label,
    )
    path = _beneath(
        _absolute_path(record["path"], f"{label} path"), build_root, label
    )
    relative = _text(record["relativePath"], f"{label} relative path")
    if path.relative_to(build_root).as_posix() != relative:
        raise SconsExecutionTraceValidationError(
            f"{label} relative path differs from its absolute path"
        )
    result = {
        "device": _exact_int(record["device"], f"{label} device"),
        "inode": _exact_int(record["inode"], f"{label} inode"),
        "mode": _exact_int(record["mode"], f"{label} mode"),
        "mtimeNs": _exact_int(record["mtimeNs"], f"{label} mtime"),
        "path": str(path),
        "relativePath": relative,
        "sha256": _digest(record["sha256"], f"{label} digest"),
        "size": _exact_int(record["size"], f"{label} size"),
        "uid": _exact_int(record["uid"], f"{label} uid"),
    }
    if (
        int(result["mode"]) & 0o022
        or int(result["size"]) > MAX_OUTPUT_BYTES
        or result["uid"] != os.getuid()
    ):
        raise SconsExecutionTraceValidationError(
            f"{label} permissions, owner, or size are unsafe"
        )
    return result


def _validate_phase_inventory(
    value: object,
    *,
    label: str,
    build_root: Path,
) -> list[dict[str, object]]:
    if (
        not isinstance(value, list)
        or not value
        or len(value) > _MAX_PHASE_INVENTORY_FILES
    ):
        raise SconsExecutionTraceValidationError(
            f"{label} has an invalid file census"
        )
    result: list[dict[str, object]] = []
    identity_paths: dict[tuple[int, int], str] = {}
    prior_key: bytes | None = None
    for index, raw in enumerate(value):
        record = _phase_inventory_receipt(
            raw,
            label=f"{label} member {index}",
            build_root=build_root,
        )
        relative = str(record["relativePath"])
        key = os.fsencode(relative)
        if prior_key is not None and key <= prior_key:
            raise SconsExecutionTraceValidationError(
                f"{label} is not sorted and path-unique"
            )
        prior_key = key
        identity = (int(record["device"]), int(record["inode"]))
        previous = identity_paths.setdefault(identity, str(record["path"]))
        if previous != record["path"]:
            raise SconsExecutionTraceValidationError(
                f"{label} aliases one file identity through multiple paths"
            )
        result.append(record)
    return result


def _terminal_tree_inventory(build_root: Path) -> list[dict[str, object]]:
    """Reconstruct the producer's canonical terminal inventory from live files."""

    root = _private_directory(build_root, "terminal build root")
    records: list[dict[str, object]] = []
    for directory, names, files in os.walk(root, topdown=True, followlinks=False):
        names.sort(key=os.fsencode)
        files.sort(key=os.fsencode)
        directory_path = Path(directory)
        for name in names:
            child = directory_path / name
            status = child.lstat()
            if (
                not stat.S_ISDIR(status.st_mode)
                or stat.S_ISLNK(status.st_mode)
                or status.st_uid != os.getuid()
                or stat.S_IMODE(status.st_mode) & 0o077
            ):
                raise SconsExecutionTraceValidationError(
                    "terminal build inventory contains an unsafe directory"
                )
        for name in files:
            path = directory_path / name
            raw, status = _read_regular(
                path, "terminal build inventory file", MAX_OUTPUT_BYTES, private=False
            )
            records.append(
                {
                    "device": status.st_dev,
                    "inode": status.st_ino,
                    "mode": stat.S_IMODE(status.st_mode),
                    "mtimeNs": status.st_mtime_ns,
                    "path": str(path),
                    "relativePath": path.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw),
                    "uid": status.st_uid,
                }
            )
            if len(records) > _MAX_PHASE_INVENTORY_FILES:
                raise SconsExecutionTraceValidationError(
                    "terminal build inventory exceeds its file bound"
                )
    records.sort(key=lambda item: os.fsencode(str(item["relativePath"])))
    return _validate_phase_inventory(
        records,
        label="terminal build inventory",
        build_root=root,
    )


def _validate_flash_plan(
    value: object,
    *,
    build_root: Path,
    expected_boot_app0: Path,
) -> tuple[dict[str, object], ...]:
    if not isinstance(value, list) or len(value) != len(_FLASH_LAYOUT):
        raise SconsExecutionTraceValidationError("terminal flashPlan has an invalid census")
    bounds = (0xF000, 0xC00, 0x18000, 0x400000)
    result: list[dict[str, object]] = []
    for index, (item, (offset, name), maximum) in enumerate(
        zip(value, _FLASH_LAYOUT, bounds, strict=True)
    ):
        item = _exact_keys(item, {"image", "offset"}, f"flashPlan[{index}]")
        if item["offset"] != offset:
            raise SconsExecutionTraceValidationError("terminal flashPlan offset differs")
        image = item["image"]
        if not isinstance(image, dict) or Path(str(image.get("path"))).name != name:
            raise SconsExecutionTraceValidationError("terminal flashPlan image name differs")
        expected_path = (
            expected_boot_app0 if name == "boot_app0.bin" else build_root / name
        )
        receipt = _phase_file_receipt(
            image,
            label=f"terminal flash image {name}",
            expected_path=expected_path,
        )
        if int(receipt["size"]) > maximum or (name == "partitions.bin" and receipt["size"] != 0xC00):
            raise SconsExecutionTraceValidationError("terminal flashPlan image size is unsafe")
        result.append({"offset": offset, "image": receipt})
    return tuple(result)


def validate_production_scons_phase(
    evidence_directory: Path,
    *,
    expected_binding: Mapping[str, object],
    build_root: Path,
    action_cwd: Path,
    expected_firmware_elf: Path,
    expected_boot_app0: Path,
    expected_input_roots: Sequence[Path],
    expected_immutable_input_roots: Sequence[Path],
    expected_executable_roots: Sequence[Path],
    expected_temporary_directory: Path,
    expected_environment_keys: Sequence[str],
    expected_environment_sha256: str,
    expected_spawn_delegates: Mapping[tuple[str, str], str | None],
    allowed_role_translation_units: Sequence[str],
    required_role_translation_units: Sequence[str],
    forbidden_role_translation_units: Sequence[str],
) -> ProductionSconsPhaseSummary:
    """Validate the terminal phase seal and its schema-3 trace with bounded memory."""

    directory = _private_directory(evidence_directory, "production SCons evidence directory")
    expected_names = {
        _PHASE_RECEIPT_NAME,
        _PHASE_COMPLETE_NAME,
        _TERMINAL_NAME,
        "scons-execution",
    }
    if set(os.listdir(directory)) != expected_names:
        raise SconsExecutionTraceValidationError("production SCons evidence allowlist differs")
    root = Path(os.path.abspath(os.fspath(build_root)))
    terminal_raw, _ = _read_regular(
        directory / _TERMINAL_NAME, "production SCons terminal marker", 256 * 1024, private=True
    )
    phase_marker_raw, _ = _read_regular(
        directory / _PHASE_COMPLETE_NAME, "production SCons phase marker", 64 * 1024, private=True
    )
    terminal = _decode_canonical_line(terminal_raw, "production SCons terminal marker")
    phase_marker = _decode_canonical_line(phase_marker_raw, "production SCons phase marker")
    terminal_keys = set(BINDING_KEYS) | {
        "actionPlanSha256", "buildInventorySha256", "flashPlan", "graphSha256", "phaseMarker",
        "productionSignable", "schema", "traceMarker",
    }
    terminal = _exact_keys(terminal, terminal_keys, "production SCons terminal marker")
    _binding(terminal, expected_binding, "production SCons terminal marker")
    if terminal["schema"] != _PHASE_SCHEMA or terminal["productionSignable"] is not False:
        raise SconsExecutionTraceValidationError("production SCons terminal policy is invalid")
    for name in ("actionPlanSha256", "buildInventorySha256", "graphSha256"):
        _digest(terminal[name], f"terminal {name}")
    phase_marker_keys = set(BINDING_KEYS) | {
        "chainSha256", "productionSignable", "receiptSha256", "receiptSize", "schema",
    }
    phase_marker = _exact_keys(phase_marker, phase_marker_keys, "production SCons phase marker")
    _binding(phase_marker, expected_binding, "production SCons phase marker")
    if (
        phase_marker["schema"] != _PHASE_RECEIPT_SCHEMA
        or phase_marker["productionSignable"] is not False
        or terminal["phaseMarker"] != phase_marker
    ):
        raise SconsExecutionTraceValidationError("phase marker is not exactly bound to terminal")

    flash_plan = _validate_flash_plan(
        terminal["flashPlan"],
        build_root=root,
        expected_boot_app0=Path(os.path.abspath(os.fspath(expected_boot_app0))),
    )
    trace_header = _read_trace_header(directory / "scons-execution")
    input_roots = tuple(
        Path(os.path.abspath(os.fspath(item))) for item in expected_input_roots
    )
    immutable_input_roots = tuple(
        Path(os.path.abspath(os.fspath(item)))
        for item in expected_immutable_input_roots
    )
    executable_roots = tuple(
        Path(os.path.abspath(os.fspath(item))) for item in expected_executable_roots
    )
    temporary = Path(os.path.abspath(os.fspath(expected_temporary_directory)))
    environment_digest = _digest(
        expected_environment_sha256, "expected trace environment digest"
    )
    if (
        _path_list(trace_header.get("inputRoots"), "trace input roots")
        != list(input_roots)
        or _absolute_path(
            trace_header.get("temporaryDirectory"), "trace temporary directory"
        )
        != temporary
        or trace_header.get("authorizedChildEnvironmentSha256")
        != environment_digest
    ):
        raise SconsExecutionTraceValidationError(
            "trace header differs from external phase authority"
        )
    trace = validate_scons_execution_trace(
        directory / "scons-execution",
        expected_binding=expected_binding,
        build_root=root,
        action_cwd=action_cwd,
        response_source_root=temporary,
        expected_firmware_elf=expected_firmware_elf,
        allowed_function_actions={},
        allowed_tool_roots=executable_roots,
        allowed_source_roots=input_roots,
        allowed_immutable_source_roots=immutable_input_roots,
        allowed_spawn_environment_keys=expected_environment_keys,
        allowed_spawn_environment_sha256=[environment_digest],
        allowed_spawn_delegates=expected_spawn_delegates,
        allowed_role_translation_units=allowed_role_translation_units,
        required_role_translation_units=required_role_translation_units,
        forbidden_role_translation_units=forbidden_role_translation_units,
    )
    if (
        trace.required_role_macro_translation_unit_count
        != len(_REQUIRED_ROLE_MACRO_TRANSLATION_UNITS)
        or trace.role_macro_translation_unit_count
        < len(_REQUIRED_ROLE_MACRO_TRANSLATION_UNITS)
    ):
        raise SconsExecutionTraceValidationError(
            "executed workspace compiler role-macro coverage lacks the required "
            "production translation units"
        )
    if terminal["traceMarker"] != trace.marker:
        raise SconsExecutionTraceValidationError("terminal trace marker differs from schema-3 trace")

    receipt_path = directory / _PHASE_RECEIPT_NAME
    descriptor, opened = _stream_descriptor(
        receipt_path, "production SCons phase receipt", _PHASE_RECEIPT_LIMIT
    )
    phase_hash = hashlib.sha256()
    phase_chain = hashlib.sha256()
    phase_total = 0
    phase_records = 0
    terminal_barrier: dict[str, object] | None = None
    configuration_inventory: list[dict[str, object]] | None = None
    configuration_graph_sha256: str | None = None
    projection_records: dict[str, dict[str, object]] | None = None
    trailer: dict[str, object] | None = None
    try:
        with os.fdopen(os.dup(descriptor), "rb", buffering=0) as stream:
            while True:
                line = stream.readline(_PHASE_LINE_LIMIT + 1)
                if not line:
                    break
                if len(line) > _PHASE_LINE_LIMIT:
                    raise SconsExecutionTraceValidationError("phase receipt record exceeds its bound")
                phase_total += len(line)
                if phase_total > _PHASE_RECEIPT_LIMIT or phase_records >= _PHASE_RECORD_LIMIT:
                    raise SconsExecutionTraceValidationError("phase receipt exceeds its bound")
                phase_hash.update(line)
                record = _decode_canonical_line(line, f"phase receipt record {phase_records}")
                kind = record.get("kind")
                if trailer is not None:
                    raise SconsExecutionTraceValidationError("phase trailer is not final")
                if kind != "trailer":
                    phase_chain.update(line)
                _binding(record, expected_binding, f"phase receipt record {phase_records}")
                if record.get("productionSignable") is not False:
                    raise SconsExecutionTraceValidationError("phase receipt claims production signability")
                if phase_records == 0:
                    header = _exact_keys(
                        record,
                        set(BINDING_KEYS) | {"kind", "localEvidencePolicy", "productionSignable", "schema"},
                        "phase receipt header",
                    )
                    if (
                        kind != "header" or header["schema"] != _PHASE_RECEIPT_SCHEMA
                        or header["localEvidencePolicy"] != "owner-controlled-preproduction-nonsignable"
                    ):
                        raise SconsExecutionTraceValidationError("phase receipt header is invalid")
                elif kind == "configurationComplete":
                    if configuration_inventory is not None or terminal_barrier is not None:
                        raise SconsExecutionTraceValidationError(
                            "phase receipt must contain exactly one ordered configurationComplete"
                        )
                    keys = set(BINDING_KEYS) | {
                        "buildInventory",
                        "buildInventorySha256",
                        "graphExecutorCount",
                        "graphSha256",
                        "kind",
                        "processDelayedActionsCount",
                        "productionSignable",
                        "suppressedActions",
                    }
                    configuration = _exact_keys(
                        record, keys, "configurationComplete receipt"
                    )
                    if (
                        _exact_int(
                            configuration["processDelayedActionsCount"],
                            "configuration process-delayed count",
                        )
                        != 1
                    ):
                        raise SconsExecutionTraceValidationError(
                            "configurationComplete process-delayed census differs"
                        )
                    _exact_int(
                        configuration["graphExecutorCount"],
                        "configuration graph executor count",
                        minimum=1,
                    )
                    suppressed = _exact_keys(
                        configuration["suppressedActions"],
                        {"factory", "maxUpload", "metrics", "sizeDependency"},
                        "configuration suppressed-action census",
                    )
                    if any(
                        _exact_int(
                            suppressed[name],
                            f"configuration suppressed {name} count",
                        )
                        != 1
                        for name in sorted(suppressed)
                    ):
                        raise SconsExecutionTraceValidationError(
                            "configurationComplete suppressed-action census differs"
                        )
                    configuration_graph_sha256 = _digest(
                        configuration["graphSha256"],
                        "configuration graph digest",
                    )
                    configuration_inventory = _validate_phase_inventory(
                        configuration["buildInventory"],
                        label="configuration build inventory",
                        build_root=root,
                    )
                    if configuration["buildInventorySha256"] != _canonical_digest(
                        configuration_inventory
                    ):
                        raise SconsExecutionTraceValidationError(
                            "configuration build inventory digest differs"
                        )
                    _digest(
                        configuration["buildInventorySha256"],
                        "configuration build inventory digest",
                    )
                    by_relative = {
                        str(item["relativePath"]): item
                        for item in configuration_inventory
                    }
                    projection_records = {}
                    for name in ("build.ninja", "compile_commands.json"):
                        selected = by_relative.get(name)
                        if selected is None or int(selected["size"]) < 1:
                            raise SconsExecutionTraceValidationError(
                                f"configuration inventory lacks nonempty {name}"
                            )
                        projection_records[name] = selected
                elif kind == "terminalBarrier":
                    if configuration_inventory is None:
                        raise SconsExecutionTraceValidationError(
                            "terminal barrier precedes configurationComplete"
                        )
                    keys = set(BINDING_KEYS) | {
                        "actionPlanSha256", "buildInventoryCount", "buildInventorySha256", "flashPlan",
                        "graphSha256", "kind", "outputCount", "outputManifestSha256", "productionSignable",
                        "traceMarker", "traceMarkerFile",
                    }
                    terminal_barrier = _exact_keys(record, keys, "terminal barrier receipt")
                    if terminal_barrier["flashPlan"] != terminal["flashPlan"] or terminal_barrier["traceMarker"] != trace.marker:
                        raise SconsExecutionTraceValidationError("terminal barrier differs from terminal marker")
                    for name in ("actionPlanSha256", "buildInventorySha256", "graphSha256", "outputManifestSha256"):
                        _digest(terminal_barrier[name], f"terminal barrier {name}")
                    _exact_int(terminal_barrier["buildInventoryCount"], "build inventory count", minimum=1)
                    if _exact_int(terminal_barrier["outputCount"], "terminal output count", minimum=1) != trace.output_count:
                        raise SconsExecutionTraceValidationError("terminal output count differs from trace")
                    _phase_file_receipt(
                        terminal_barrier["traceMarkerFile"],
                        label="trace completion marker receipt",
                        expected_path=directory / "scons-execution/complete.json",
                    )
                elif kind == "trailer":
                    trailer = record
                elif "returnStatus" in record and record["returnStatus"] != 0:
                    raise SconsExecutionTraceValidationError("sealed phase receipt contains a failed process")
                phase_records += 1
        _stable_descriptor(descriptor, opened, "production SCons phase receipt")
    finally:
        os.close(descriptor)

    if (
        configuration_inventory is None
        or configuration_graph_sha256 is None
        or projection_records is None
        or terminal_barrier is None
        or trailer is None
    ):
        raise SconsExecutionTraceValidationError(
            "phase receipt lacks configurationComplete/terminal barrier/trailer"
        )
    trailer_keys = set(BINDING_KEYS) | {
        "actionPlanSha256", "buildInventorySha256", "chainSha256", "graphSha256", "kind",
        "outputManifestSha256", "productionSignable", "recordCountBeforeTrailer",
    }
    trailer = _exact_keys(trailer, trailer_keys, "phase receipt trailer")
    for name in ("actionPlanSha256", "buildInventorySha256", "graphSha256", "outputManifestSha256"):
        if trailer[name] != terminal_barrier[name]:
            raise SconsExecutionTraceValidationError("phase trailer differs from terminal barrier")
    if (
        trailer["chainSha256"] != phase_chain.hexdigest()
        or trailer["recordCountBeforeTrailer"] != phase_records - 1
        or phase_marker["chainSha256"] != phase_chain.hexdigest()
        or phase_marker["receiptSha256"] != phase_hash.hexdigest()
        or phase_marker["receiptSize"] != phase_total
        or terminal["actionPlanSha256"] != terminal_barrier["actionPlanSha256"]
        or terminal["buildInventorySha256"] != terminal_barrier["buildInventorySha256"]
        or terminal["graphSha256"] != terminal_barrier["graphSha256"]
        or configuration_graph_sha256 != terminal["graphSha256"]
        or terminal_barrier["outputManifestSha256"] != trace.output_manifest_sha256
    ):
        raise SconsExecutionTraceValidationError("phase hash chain or terminal binding is invalid")
    terminal_inventory = _terminal_tree_inventory(root)
    terminal_inventory_sha256 = _canonical_digest(terminal_inventory)
    if (
        len(terminal_inventory)
        != _exact_int(
            terminal_barrier["buildInventoryCount"],
            "terminal build inventory count",
            minimum=1,
        )
        or terminal_inventory_sha256 != terminal_barrier["buildInventorySha256"]
    ):
        raise SconsExecutionTraceValidationError(
            "live terminal build inventory differs from its sealed authority"
        )
    terminal_by_relative = {
        str(item["relativePath"]): item for item in terminal_inventory
    }
    if any(
        terminal_by_relative.get(str(item["relativePath"])) != item
        for item in configuration_inventory
    ):
        raise SconsExecutionTraceValidationError(
            "configuration build inventory is not an unchanged terminal subset"
        )
    build_ninja = projection_records["build.ninja"]
    compile_commands = projection_records["compile_commands.json"]
    return ProductionSconsPhaseSummary(
        phase_receipt_sha256=phase_hash.hexdigest(),
        phase_receipt_size=phase_total,
        phase_chain_sha256=phase_chain.hexdigest(),
        phase_record_count=phase_records,
        action_plan_sha256=str(terminal["actionPlanSha256"]),
        build_inventory_sha256=str(terminal["buildInventorySha256"]),
        graph_sha256=str(terminal["graphSha256"]),
        output_manifest_sha256=str(terminal_barrier["outputManifestSha256"]),
        terminal_marker_sha256=hashlib.sha256(terminal_raw).hexdigest(),
        static_projection=ValidatedStaticProjectionAuthority(
            build_ninja_sha256=str(build_ninja["sha256"]),
            build_ninja_size=int(build_ninja["size"]),
            compile_commands_sha256=str(compile_commands["sha256"]),
            compile_commands_size=int(compile_commands["size"]),
            pinned_project_elf_trace_reference_count=(
                trace.pinned_project_elf_trace_reference_count
            ),
        ),
        flash_plan=flash_plan,
        trace=trace,
    )
