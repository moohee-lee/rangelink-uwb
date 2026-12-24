#!/usr/bin/env python3
"""Seal one local Phase-2 firmware evidence root into a portable manifest.

This tool does not sign or qualify firmware.  It inventories an already
completed, owner-private ``make firmware-production`` evidence root and binds
the production triad, stack reports, diagnostic image, terminal log, and the
caller's observed exit status into one path-free preproduction manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_GATE = ROOT / "tools/check_production_artifacts.py"
MANIFEST_NAME = "phase2-local-evidence-manifest.json"
MANIFEST_SCHEMA = "rangelink.phase2-local-evidence-bundle.v1"
TRIAD_SCHEMA = "rangelink.production-role-triad.receipt.v1"
STACK_REPORT_SCHEMA = "rangelink.production-stack-report.v2"
FINAL_LOG_MARKER = (
    "Firmware size and Schema-3 production publication gates "
    "(roles 1/2/3): PASS"
)
ARTIFACT_GATE_PASS = (
    "RangeLink production artifact checks: PASS (sources + artifacts)\n"
)
MAX_LOG_BYTES = 1024 * 1024 * 1024
MAX_LOG_LINE_BYTES = 4 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_STACK_REPORT_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_DIAGNOSTIC_BYTES = 0x400000
MAX_COMMAND_BYTES = 4096
EXPECTED_OBSERVED_COMMAND = "make firmware-production"

OUTPUT_LIMITS = {
    "boot_app0.bin": 0x18000,
    "bootloader.bin": 0xF000,
    "bootloader.elf": 32 * 1024 * 1024,
    "bootloader.map": 64 * 1024 * 1024,
    "build-context.json": 128 * 1024,
    "build.ninja": 128 * 1024 * 1024,
    "compile_commands.json": 128 * 1024 * 1024,
    "firmware.bin": 0x400000,
    "firmware.elf": 64 * 1024 * 1024,
    "firmware.map": 128 * 1024 * 1024,
    "generated-platformio.ini": 2 * 1024 * 1024,
    "generated-product-trust-anchor.h": 128 * 1024,
    "generated-sdkconfig": 2 * 1024 * 1024,
    "partitions.bin": 0xC00,
    "production-build-contract.json": 128 * 1024,
    "resolved-toolchain-manifest.json": 16 * 1024 * 1024,
    "source-input-manifest.json": 16 * 1024 * 1024,
}

ROLE_LAYOUT = (
    (
        "role1",
        1,
        "rangelink_production",
        "specs/preproduction-role1-release-spec.json",
        "role1",
        "stack-reports/role1-production-stack-report.json",
    ),
    (
        "role2",
        2,
        "rangelink_production_rescue",
        "specs/preproduction-role2-release-spec.json",
        "role2",
        "stack-reports/role2-production-stack-report.json",
    ),
    (
        "role3",
        3,
        "rangelink_production_v5",
        "specs/preproduction-role3-release-spec.json",
        "role3",
        "stack-reports/role3-production-stack-report.json",
    ),
)

ROOT_NAMES = {
    "bundle",
    "diagnostic",
    "make-firmware-production.log",
    "role1",
    "role2",
    "role3",
    "specs",
    "stack-reports",
    "triad-receipt.json",
}
STACK_REPORT_KEYS = {
    "abiConstructionAliases",
    "compilerBuiltinIndirectArtifacts",
    "constructorSafetyFloorBytes",
    "entries",
    "executionTraceSha256",
    "externalRuntimeReserveBytes",
    "globalConstructorRootCount",
    "knownProjectCeilingBytes",
    "largeFrames",
    "loopSafetyFloorBytes",
    "maxReachableFrameBytes",
    "projectTranslationUnitSetSha256",
    "reachableFunctionCount",
    "role",
    "schema",
    "startupStackBytes",
    "taskStackBytes",
    "translationUnitCount",
}


class EvidenceBundleError(RuntimeError):
    """The evidence root could not be accepted without ambiguity."""


@dataclass(frozen=True)
class FileSnapshot:
    data: bytes
    status: tuple[int, ...]
    receipt: dict[str, object]


@dataclass(frozen=True)
class BuildContractBinding:
    trace_sha256: str
    translation_unit_count: int
    translation_unit_set_sha256: str


@dataclass(frozen=True)
class PublishedManifest:
    path: Path
    directory_descriptor: int
    directory_status: os.stat_result
    manifest_status: os.stat_result


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _reject_constant(value: str) -> object:
    raise ValueError(f"non-finite JSON number: {value}")


def _object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = item
    return value


def strict_json(data: bytes, label: str) -> dict[str, object]:
    try:
        value = json.loads(
            data,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as error:
        raise EvidenceBundleError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict) or canonical_json(value) != data:
        raise EvidenceBundleError(f"{label} is not canonical JSON")
    return value


def _plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _uint(value: object, label: str, *, minimum: int = 0) -> int:
    if not _plain_int(value) or value < minimum or value > (1 << 63) - 1:
        raise EvidenceBundleError(f"{label} is not a bounded integer")
    return value


def _text(value: object, label: str, *, maximum: int = 64 * 1024) -> str:
    if not isinstance(value, str):
        raise EvidenceBundleError(f"{label} is not text")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise EvidenceBundleError(f"{label} is not valid UTF-8") from error
    if (
        not encoded
        or len(encoded) > maximum
        or any(character in value for character in ("\x00", "\r", "\n"))
    ):
        raise EvidenceBundleError(f"{label} text is not canonical")
    return value


def _offsets(value: object, label: str) -> list[int]:
    if not isinstance(value, list):
        raise EvidenceBundleError(f"{label} is not an offset list")
    result = [_uint(item, f"{label} item") for item in value]
    if result != sorted(set(result)):
        raise EvidenceBundleError(f"{label} is not sorted and unique")
    return result


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise EvidenceBundleError(f"{label} is not a lowercase SHA-256 digest")
    return value


def _status(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_uid,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _private_directory(path: Path, label: str) -> Path:
    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        opened = resolved.stat()
    except OSError as error:
        raise EvidenceBundleError(f"{label} cannot be inspected") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(opened.st_mode)
        or opened.st_uid != os.getuid()
        or stat.S_IMODE(opened.st_mode) != 0o700
        or _status(lexical) != _status(opened)
    ):
        raise EvidenceBundleError(
            f"{label} is not an exact owner mode-0700 directory"
        )
    return resolved


def _require_census(directory: Path, expected: set[str], label: str) -> None:
    try:
        observed = set(os.listdir(directory))
    except OSError as error:
        raise EvidenceBundleError(f"{label} census cannot be read") from error
    if observed != expected:
        raise EvidenceBundleError(f"{label} census differs")


def _private_file_status(path: Path, label: str) -> os.stat_result:
    try:
        value = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise EvidenceBundleError(f"{label} cannot be inspected") from error
    if (
        path != resolved
        or stat.S_ISLNK(value.st_mode)
        or not stat.S_ISREG(value.st_mode)
        or value.st_uid != os.getuid()
        or value.st_nlink != 1
        or stat.S_IMODE(value.st_mode) != 0o600
    ):
        raise EvidenceBundleError(
            f"{label} is not an exact owner mode-0600 single-link file"
        )
    return value


def _open_private(path: Path, label: str) -> tuple[BinaryIO, os.stat_result]:
    lexical = _private_file_status(path, label)
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise EvidenceBundleError(f"{label} cannot be opened safely") from error
    try:
        opened = os.fstat(descriptor)
        if _status(opened) != _status(lexical):
            raise EvidenceBundleError(f"{label} changed before its safe open")
        return os.fdopen(descriptor, "rb", closefd=True), lexical
    except BaseException:
        os.close(descriptor)
        raise


def _read_private(path: Path, relative: str, maximum: int) -> FileSnapshot:
    label = f"evidence file {relative}"
    stream, before = _open_private(path, label)
    try:
        data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise EvidenceBundleError(f"{label} exceeds its byte bound")
        after_open = os.fstat(stream.fileno())
    except OSError as error:
        raise EvidenceBundleError(f"{label} cannot be read") from error
    finally:
        stream.close()
    try:
        after = path.lstat()
    except OSError as error:
        raise EvidenceBundleError(f"{label} disappeared after read") from error
    if _status(before) != _status(after_open) or _status(before) != _status(after):
        raise EvidenceBundleError(f"{label} changed while being read")
    if not data:
        raise EvidenceBundleError(f"{label} is empty")
    return FileSnapshot(
        data=data,
        status=_status(before),
        receipt={
            "path": relative,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        },
    )


def _bind_receipt(
    snapshot: FileSnapshot, expected: object, label: str
) -> None:
    if not isinstance(expected, dict) or set(expected) != {"sha256", "size"}:
        raise EvidenceBundleError(f"{label} receipt shape differs")
    if (
        expected.get("sha256") != snapshot.receipt["sha256"]
        or expected.get("size") != snapshot.receipt["size"]
    ):
        raise EvidenceBundleError(f"{label} differs from the triad receipt")


def _triad_roles(receipt: dict[str, object]) -> list[dict[str, object]]:
    if (
        receipt.get("schema") != TRIAD_SCHEMA
        or receipt.get("evidenceClass") != "preproduction"
        or receipt.get("productionSignable") is not False
        or receipt.get("externallySecureBootSigned") is not False
    ):
        raise EvidenceBundleError("triad receipt classification differs")
    roles: list[dict[str, object]] = []
    for role_key, image_role, environment, _spec, _output, _report in ROLE_LAYOUT:
        value = receipt.get(role_key)
        if not isinstance(value, dict):
            raise EvidenceBundleError(f"triad receipt {role_key} is absent")
        if (
            value.get("imageRole") != image_role
            or value.get("environment") != environment
            or not isinstance(value.get("outputArtifacts"), dict)
            or set(value["outputArtifacts"]) != set(OUTPUT_LIMITS)
        ):
            raise EvidenceBundleError(f"triad receipt {role_key} policy differs")
        roles.append(value)
    return roles


def _run_artifact_gate(evidence_root: Path) -> None:
    arguments = [
        os.fspath(Path(sys.executable).resolve(strict=True)),
        "-I",
        "-B",
        os.fspath(ARTIFACT_GATE.resolve(strict=True)),
        "--require-artifacts",
    ]
    for _role_key, image_role, _environment, spec, output, _report in ROLE_LAYOUT:
        arguments.extend(
            (
                f"--role{image_role}-release-spec",
                os.fspath(evidence_root / spec),
                f"--role{image_role}-output",
                os.fspath(evidence_root / output),
            )
        )
    arguments.extend(
        ("--triad-receipt", os.fspath(evidence_root / "triad-receipt.json"))
    )
    try:
        temporary_directory = Path(tempfile.gettempdir()).resolve(strict=True)
        temporary_status = temporary_directory.stat()
    except OSError as error:
        raise EvidenceBundleError(
            "artifact-gate temporary directory is unavailable"
        ) from error
    temporary_mode = stat.S_IMODE(temporary_status.st_mode)
    if (
        not stat.S_ISDIR(temporary_status.st_mode)
        or not (
            (temporary_status.st_uid == os.getuid() and temporary_mode == 0o700)
            or (temporary_status.st_uid == 0 and temporary_mode == 0o1777)
        )
    ):
        raise EvidenceBundleError("artifact-gate temporary directory is not private")
    environment = {
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "TMPDIR": os.fspath(temporary_directory),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
    }
    try:
        result = subprocess.run(
            arguments,
            cwd=ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceBundleError("production artifact gate did not complete") from error
    if (
        result.returncode != 0
        or result.stdout != ARTIFACT_GATE_PASS.encode("utf-8")
        or result.stderr
    ):
        raise EvidenceBundleError("production artifact gate did not pass exactly")


def _validate_command(command: object) -> str:
    if not isinstance(command, str):
        raise EvidenceBundleError("observed command must be text")
    try:
        encoded = command.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise EvidenceBundleError("observed command is not valid UTF-8") from error
    if (
        not encoded
        or len(encoded) > MAX_COMMAND_BYTES
        or command.strip() != command
        or any(character in command for character in ("\x00", "\r", "\n"))
    ):
        raise EvidenceBundleError("observed command is not a canonical single line")
    if command != EXPECTED_OBSERVED_COMMAND:
        raise EvidenceBundleError(
            "observed command must be the path-free make firmware-production target"
        )
    return command


def _validate_build_contract(
    data: bytes,
    environment: str,
    spec_sha256: str,
    role: int,
) -> BuildContractBinding:
    value = strict_json(data, f"Role-{role} production build contract")
    execution = value.get("executionEvidence")
    if (
        value.get("schema") != 3
        or value.get("environment") != environment
        or value.get("externallySecureBootSigned") is not False
        or value.get("releaseSpecSha256") != spec_sha256
        or not isinstance(execution, dict)
        or execution.get("schema") != 3
        or execution.get("productionSignable") is not False
        or execution.get("localEvidencePolicy")
        != "owner-controlled-preproduction-nonsignable"
    ):
        raise EvidenceBundleError(f"Role-{role} build contract policy differs")
    return BuildContractBinding(
        trace_sha256=_digest(
            execution.get("traceSha256"), f"Role-{role} execution trace"
        ),
        translation_unit_count=_uint(
            execution.get("projectOwnedTranslationUnitCount"),
            f"Role-{role} project translation-unit count",
            minimum=1,
        ),
        translation_unit_set_sha256=_digest(
            execution.get("projectOwnedTranslationUnitSetSha256"),
            f"Role-{role} project translation-unit set",
        ),
    )


def _validate_stack_entry(item: object, role: int) -> tuple[str, str, int]:
    if not isinstance(item, dict) or set(item) != {
        "knownProjectBytes",
        "name",
        "path",
    }:
        raise EvidenceBundleError(f"Role-{role} stack entry shape differs")
    name = _text(item.get("name"), f"Role-{role} stack entry name")
    known = _uint(
        item.get("knownProjectBytes"),
        f"Role-{role} known-project stack bytes",
        minimum=1,
    )
    if known > 8192:
        raise EvidenceBundleError(f"Role-{role} stack entry exceeds its ceiling")
    path = item.get("path")
    if not isinstance(path, list) or not path or len(path) > 4096:
        raise EvidenceBundleError(f"Role-{role} stack entry path differs")
    for index, step in enumerate(path):
        _text(step, f"Role-{role} stack path step {index}")
    if name in {"void setup()", "void loop()"} and path[0] != name:
        raise EvidenceBundleError(f"Role-{role} stack entry root differs")
    kind = "constructor" if ":_GLOBAL__sub_I_" in name else "task"
    return name, kind, known


def _validate_large_frame(item: object, role: int) -> tuple[str, str]:
    if not isinstance(item, dict) or set(item) != {
        "bytes",
        "classification",
        "kind",
        "name",
        "source",
    }:
        raise EvidenceBundleError(f"Role-{role} large-frame shape differs")
    name = _text(item.get("name"), f"Role-{role} large-frame name")
    source = _text(item.get("source"), f"Role-{role} large-frame source")
    _text(item.get("kind"), f"Role-{role} large-frame kind")
    if item.get("classification") != "unreachable":
        raise EvidenceBundleError(
            f"Role-{role} reachable large-frame classification is unsafe"
        )
    _uint(
        item.get("bytes"),
        f"Role-{role} large-frame bytes",
        minimum=1025,
    )
    return source, name


def _validate_alias(item: object, role: int) -> tuple[str, str]:
    if not isinstance(item, dict) or set(item) != {
        "signature",
        "source",
        "target",
    }:
        raise EvidenceBundleError(f"Role-{role} ABI alias shape differs")
    source = _text(item.get("source"), f"Role-{role} ABI alias source")
    target = _text(item.get("target"), f"Role-{role} ABI alias target")
    _text(item.get("signature"), f"Role-{role} ABI alias signature")
    if source == target:
        raise EvidenceBundleError(f"Role-{role} ABI alias is reflexive")
    return source, target


def _validate_builtin_artifact(item: object, role: int) -> None:
    expected = {
        "artifactCount",
        "caller",
        "callerKey",
        "directSiblingCallCount",
        "directSiblingTargets",
        "machineCallOffsets",
        "machineIndirectAbsent",
        "remainingGenuineIndirectCount",
        "translationUnit",
    }
    if not isinstance(item, dict) or set(item) != expected:
        raise EvidenceBundleError(
            f"Role-{role} compiler builtin artifact shape differs"
        )
    artifact_count = _uint(
        item.get("artifactCount"),
        f"Role-{role} compiler builtin artifact count",
        minimum=1,
    )
    _text(item.get("caller"), f"Role-{role} compiler builtin caller")
    _text(item.get("callerKey"), f"Role-{role} compiler builtin caller key")
    translation_unit = _text(
        item.get("translationUnit"),
        f"Role-{role} compiler builtin translation unit",
    )
    candidate = Path(translation_unit)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise EvidenceBundleError(
            f"Role-{role} compiler builtin translation unit is unsafe"
        )
    direct_count = _uint(
        item.get("directSiblingCallCount"),
        f"Role-{role} direct sibling call count",
    )
    remaining_count = _uint(
        item.get("remainingGenuineIndirectCount"),
        f"Role-{role} remaining genuine indirect count",
    )
    machine_absent = item.get("machineIndirectAbsent")
    if not isinstance(machine_absent, bool):
        raise EvidenceBundleError(
            f"Role-{role} machine-indirect absence flag is not boolean"
        )
    offsets = _offsets(
        item.get("machineCallOffsets"),
        f"Role-{role} compiler builtin machine offsets",
    )
    targets = item.get("directSiblingTargets")
    if not isinstance(targets, list):
        raise EvidenceBundleError(
            f"Role-{role} direct sibling targets are not a list"
        )
    target_names: set[str] = set()
    paired_count = 0
    flattened_offsets: list[int] = []
    observed_direct_count = 0
    for target_index, target in enumerate(targets):
        if not isinstance(target, dict) or set(target) != {
            "callCount",
            "machineCallOffsets",
            "pairedArtifactCount",
            "target",
        }:
            raise EvidenceBundleError(
                f"Role-{role} direct sibling target shape differs"
            )
        target_name = _text(
            target.get("target"),
            f"Role-{role} direct sibling target {target_index}",
        )
        if target_name in target_names:
            raise EvidenceBundleError(
                f"Role-{role} direct sibling target is duplicated"
            )
        target_names.add(target_name)
        target_offsets = _offsets(
            target.get("machineCallOffsets"),
            f"Role-{role} direct sibling target offsets",
        )
        call_count = _uint(
            target.get("callCount"),
            f"Role-{role} direct sibling target call count",
        )
        if call_count != len(target_offsets):
            raise EvidenceBundleError(
                f"Role-{role} direct sibling target call census differs"
            )
        observed_direct_count += call_count
        paired_count += _uint(
            target.get("pairedArtifactCount"),
            f"Role-{role} paired compiler artifact count",
            minimum=1,
        )
        flattened_offsets.extend(target_offsets)
    if (
        direct_count != observed_direct_count
        or offsets != sorted(flattened_offsets)
        or (machine_absent and (
            targets or offsets or direct_count != 0 or remaining_count != 0
        ))
        or (not machine_absent and (
            not targets or artifact_count != paired_count
        ))
    ):
        raise EvidenceBundleError(
            f"Role-{role} compiler builtin artifact census differs"
        )


def _validate_stack_report(
    snapshot: FileSnapshot,
    role: int,
    build: BuildContractBinding,
) -> dict[str, object]:
    value = strict_json(snapshot.data, f"Role-{role} production stack report")
    if (
        set(value) != STACK_REPORT_KEYS
        or value.get("schema") != STACK_REPORT_SCHEMA
        or not _plain_int(value.get("role"))
        or value.get("role") != role
        or value.get("executionTraceSha256") != build.trace_sha256
    ):
        raise EvidenceBundleError(f"Role-{role} stack report binding differs")
    for key in (
        "constructorSafetyFloorBytes",
        "externalRuntimeReserveBytes",
        "globalConstructorRootCount",
        "knownProjectCeilingBytes",
        "loopSafetyFloorBytes",
        "maxReachableFrameBytes",
        "reachableFunctionCount",
        "startupStackBytes",
        "taskStackBytes",
        "translationUnitCount",
    ):
        item = value.get(key)
        if not _plain_int(item) or item < 0:
            raise EvidenceBundleError(f"Role-{role} stack report {key} is invalid")
    translation_unit_set = _digest(
        value.get("projectTranslationUnitSetSha256"),
        f"Role-{role} project translation-unit set",
    )
    translation_unit_count = int(value["translationUnitCount"])
    reachable_count = int(value["reachableFunctionCount"])
    if (
        translation_unit_count < 1
        or reachable_count < 1
        or translation_unit_count != build.translation_unit_count
        or translation_unit_set != build.translation_unit_set_sha256
        or value["taskStackBytes"] != 16384
        or value["knownProjectCeilingBytes"] != 8192
        or value["externalRuntimeReserveBytes"] != 4096
        or value["loopSafetyFloorBytes"] != 4096
        or value["startupStackBytes"] != 11264
        or value["constructorSafetyFloorBytes"] != 4096
        or value["maxReachableFrameBytes"] != 1024
        or value["globalConstructorRootCount"] != 1
        or not isinstance(value.get("entries"), list)
        or not value["entries"]
        or not isinstance(value.get("largeFrames"), list)
        or not isinstance(value.get("abiConstructionAliases"), list)
        or not isinstance(value.get("compilerBuiltinIndirectArtifacts"), list)
    ):
        raise EvidenceBundleError(f"Role-{role} stack report safety relation differs")
    entries = [
        _validate_stack_entry(item, role) for item in value["entries"]
    ]
    names = [name for name, _kind, _known in entries]
    constructor_count = sum(
        kind == "constructor" for _name, kind, _known in entries
    )
    constructor_ceiling = (
        value["startupStackBytes"]
        - value["externalRuntimeReserveBytes"]
        - value["constructorSafetyFloorBytes"]
    )
    if (
        constructor_ceiling <= 0
        or len(names) != len(set(names))
        or names.count("void setup()") != 1
        or names.count("void loop()") != 1
        or constructor_count != value["globalConstructorRootCount"]
        or len(entries) != 2 + constructor_count
        or reachable_count < len(entries)
        or any(
            known > constructor_ceiling
            for _name, kind, known in entries
            if kind == "constructor"
        )
    ):
        raise EvidenceBundleError(f"Role-{role} stack entry census differs")
    large_frames = [
        _validate_large_frame(item, role) for item in value["largeFrames"]
    ]
    if len(large_frames) != len(set(large_frames)):
        raise EvidenceBundleError(f"Role-{role} large-frame census is duplicated")
    aliases = [
        _validate_alias(item, role) for item in value["abiConstructionAliases"]
    ]
    if len(aliases) != len(set(aliases)):
        raise EvidenceBundleError(f"Role-{role} ABI alias census is duplicated")
    for item in value["compilerBuiltinIndirectArtifacts"]:
        _validate_builtin_artifact(item, role)
    return value


def _line_without_ending(line: bytes) -> bytes:
    if line.endswith(b"\n"):
        line = line[:-1]
    if line.endswith(b"\r"):
        line = line[:-1]
    return line


def _scan_log(
    path: Path,
    receipt: dict[str, object],
    diagnostic_size: int,
    evidence_root: Path,
    expected_path_hashes: dict[str, str] | None,
) -> tuple[dict[str, object], dict[str, object]]:
    label = "make firmware-production log"
    stream, before = _open_private(path, label)
    if before.st_size <= 0 or before.st_size > MAX_LOG_BYTES:
        stream.close()
        raise EvidenceBundleError("make firmware-production log size is unsafe")
    hasher = hashlib.sha256()
    line_count = 0
    byte_count = 0
    last_nonempty = b""
    last_line_terminated = False
    matched_lines: dict[str, int] = {}
    role_path_hashes: dict[str, str] = {}
    marker_positions: list[int] = []
    marker_sequence: list[str] = []

    receipt_sha256 = hashlib.sha256(
        canonical_json(receipt)
    ).hexdigest()
    roles = [receipt[key] for key, *_rest in ROLE_LAYOUT]
    expected_exact: dict[bytes, str] = {
        (
            f"rangelink_diagnostic firmware.bin: {diagnostic_size} / "
            f"{MAX_DIAGNOSTIC_BYTES} bytes"
        ).encode("utf-8"): "diagnostic",
        (
            "production Role-1/Role-2/Role-3 triad: PASS "
            f"(source={receipt['sourceInputManifestSha256']}, "
            f"toolchain={receipt['toolchainManifestSha256']}, "
            f"software={roles[0]['softwareVersion']}<"
            f"{roles[1]['softwareVersion']}<{roles[2]['softwareVersion']}, "
            f"receipt={receipt_sha256}, evidenceClass=preproduction)"
        ).encode("utf-8"): "triad",
        FINAL_LOG_MARKER.encode("utf-8"): "final",
    }
    for role_key, role, environment, _spec, _output, _report in ROLE_LAYOUT:
        firmware = roles[role - 1]["outputArtifacts"]["firmware.bin"]
        expected_exact[
            (
                f"{environment} published Schema-3 layout: PASS "
                f"(partition=0x10000, app=0x30000, firmware={firmware['size']})"
            ).encode("utf-8")
        ] = f"{role_key}-layout"

    role_patterns = {
        role_key: re.compile(
            rb"^Production firmware build: PASS \("
            + re.escape(environment.encode("utf-8"))
            + rb", output=(.+), build-only; "
            + "보드에는 기록하지 않음".encode("utf-8")
            + rb"\)$"
        )
        for role_key, _role, environment, _spec, _output, _report in ROLE_LAYOUT
    }
    try:
        while True:
            line = stream.readline(MAX_LOG_LINE_BYTES + 1)
            if not line:
                break
            if len(line) > MAX_LOG_LINE_BYTES:
                raise EvidenceBundleError(
                    "make firmware-production log contains an oversized line"
                )
            hasher.update(line)
            byte_count += len(line)
            if byte_count > MAX_LOG_BYTES:
                raise EvidenceBundleError(
                    "make firmware-production log exceeds its byte bound"
                )
            line_count += 1
            last_line_terminated = line.endswith(b"\n")
            content = _line_without_ending(line)
            if content:
                last_nonempty = content
            exact_key = expected_exact.get(content)
            if exact_key is not None:
                matched_lines[exact_key] = matched_lines.get(exact_key, 0) + 1
                marker_positions.append(line_count)
                marker_sequence.append(exact_key)
            for role_key, pattern in role_patterns.items():
                match = pattern.fullmatch(content)
                if match is None:
                    continue
                marker_key = f"{role_key}-build"
                matched_lines[marker_key] = matched_lines.get(marker_key, 0) + 1
                marker_positions.append(line_count)
                marker_sequence.append(marker_key)
                try:
                    observed_path = match.group(1).decode("utf-8", errors="strict")
                except UnicodeError as error:
                    raise EvidenceBundleError(
                        f"{role_key} log output path is not UTF-8"
                    ) from error
                if not os.path.isabs(observed_path):
                    raise EvidenceBundleError(
                        f"{role_key} log output path is not absolute"
                    )
                path_hash = hashlib.sha256(observed_path.encode("utf-8")).hexdigest()
                role_path_hashes[role_key] = path_hash
                if expected_path_hashes is None:
                    expected_path = os.fspath(evidence_root / role_key)
                    if observed_path != expected_path:
                        raise EvidenceBundleError(
                            f"{role_key} log output path differs from the evidence root"
                        )
                elif expected_path_hashes.get(role_key) != path_hash:
                    raise EvidenceBundleError(
                        f"{role_key} log output path binding differs"
                    )
        after_open = os.fstat(stream.fileno())
    except OSError as error:
        raise EvidenceBundleError("make firmware-production log cannot be read") from error
    finally:
        stream.close()
    try:
        after = path.lstat()
    except OSError as error:
        raise EvidenceBundleError("make firmware-production log disappeared") from error
    if (
        _status(before) != _status(after_open)
        or _status(before) != _status(after)
        or byte_count != before.st_size
    ):
        raise EvidenceBundleError("make firmware-production log changed during read")

    expected_keys = {
        "diagnostic",
        "role1-build",
        "role1-layout",
        "role2-build",
        "role2-layout",
        "role3-build",
        "role3-layout",
        "triad",
        "final",
    }
    expected_sequence = [
        "diagnostic",
        "role1-build",
        "role1-layout",
        "role2-build",
        "role2-layout",
        "role3-build",
        "role3-layout",
        "triad",
        "final",
    ]
    if (
        matched_lines != {key: 1 for key in expected_keys}
        or len(marker_positions) != len(expected_keys)
        or marker_positions != sorted(marker_positions)
        or marker_sequence != expected_sequence
        or last_nonempty != FINAL_LOG_MARKER.encode("utf-8")
        or not last_line_terminated
        or set(role_path_hashes) != {"role1", "role2", "role3"}
    ):
        raise EvidenceBundleError(
            "make firmware-production log terminal marker contract differs"
        )
    log_receipt = {
        "path": "make-firmware-production.log",
        "sha256": hasher.hexdigest(),
        "size": byte_count,
    }
    terminal = {
        "finalMarker": "firmware-size-and-schema3-role-triad-pass-v1",
        "finalMarkerIsLastNonemptyLine": True,
        "markerCount": len(expected_keys),
        "markerOrder": expected_sequence,
        "observedOutputPathSha256": role_path_hashes,
    }
    return log_receipt, terminal


def _validate_layout(evidence_root: Path, creating: bool) -> None:
    _require_census(evidence_root, ROOT_NAMES, "Phase-2 evidence root")
    for name in ("bundle", "diagnostic", "role1", "role2", "role3", "specs", "stack-reports"):
        _private_directory(evidence_root / name, f"Phase-2 {name} directory")
    _require_census(
        evidence_root / "specs",
        {Path(item[3]).name for item in ROLE_LAYOUT},
        "release spec directory",
    )
    _require_census(
        evidence_root / "stack-reports",
        {Path(item[5]).name for item in ROLE_LAYOUT},
        "stack report directory",
    )
    _require_census(
        evidence_root / "diagnostic", {"firmware.bin"}, "diagnostic directory"
    )
    for role_key, _role, _environment, _spec, output, _report in ROLE_LAYOUT:
        if output != role_key:
            raise AssertionError("role layout is not canonical")
        _require_census(
            evidence_root / output,
            set(OUTPUT_LIMITS),
            f"{role_key} output directory",
        )
    _require_census(
        evidence_root / "bundle",
        set() if creating else {MANIFEST_NAME},
        "Phase-2 bundle directory",
    )


def _collect_evidence(
    evidence_root: Path,
    command: str,
    *,
    creating: bool,
    expected_path_hashes: dict[str, str] | None = None,
) -> dict[str, object]:
    root = _private_directory(evidence_root, "Phase-2 evidence root")
    _validate_layout(root, creating)

    receipt_snapshot = _read_private(
        root / "triad-receipt.json", "triad-receipt.json", 128 * 1024
    )
    receipt = strict_json(receipt_snapshot.data, "production triad receipt")
    triad_roles = _triad_roles(receipt)

    role_evidence: list[dict[str, object]] = []
    for layout, receipt_role in zip(ROLE_LAYOUT, triad_roles, strict=True):
        role_key, role, environment, spec_relative, output_relative, report_relative = layout
        spec = _read_private(root / spec_relative, spec_relative, 128 * 1024)
        if receipt_role.get("releaseSpecSha256") != spec.receipt["sha256"]:
            raise EvidenceBundleError(f"Role-{role} release spec binding differs")

        output_records: dict[str, object] = {}
        contract_data: bytes | None = None
        output_receipts = receipt_role["outputArtifacts"]
        for name, maximum in sorted(OUTPUT_LIMITS.items()):
            relative = f"{output_relative}/{name}"
            snapshot = _read_private(root / relative, relative, maximum)
            _bind_receipt(snapshot, output_receipts[name], f"Role-{role} {name}")
            output_records[name] = snapshot.receipt
            if name == "production-build-contract.json":
                contract_data = snapshot.data
        if contract_data is None:
            raise EvidenceBundleError(f"Role-{role} build contract is absent")
        build_binding = _validate_build_contract(
            contract_data,
            environment,
            str(spec.receipt["sha256"]),
            role,
        )

        report = _read_private(
            root / report_relative, report_relative, MAX_STACK_REPORT_BYTES
        )
        _validate_stack_report(report, role, build_binding)
        role_evidence.append(
            {
                "environment": environment,
                "executionTraceSha256": build_binding.trace_sha256,
                "imageRole": role,
                "outputArtifacts": output_records,
                "outputSetSha256": _digest(
                    receipt_role.get("outputSetSha256"),
                    f"Role-{role} output set",
                ),
                "releaseSpec": spec.receipt,
                "stackReport": {
                    **report.receipt,
                    "bindingPolicy": "canonical-role-and-execution-trace-v1",
                },
            }
        )

    # The repository's isolated validator independently re-derives the triad
    # and validates every fixed output before any local bundle is published.
    _run_artifact_gate(root)

    diagnostic = _read_private(
        root / "diagnostic/firmware.bin",
        "diagnostic/firmware.bin",
        MAX_DIAGNOSTIC_BYTES,
    )
    log_receipt, terminal = _scan_log(
        root / "make-firmware-production.log",
        receipt,
        int(diagnostic.receipt["size"]),
        root,
        expected_path_hashes,
    )
    evidence = {
        "diagnosticFirmware": {
            **diagnostic.receipt,
            "environment": "rangelink_diagnostic",
            "productionArtifact": False,
        },
        "productionLog": {
            **log_receipt,
            "terminalEvidence": terminal,
        },
        "roleTriadReceipt": receipt_snapshot.receipt,
        "roles": role_evidence,
    }
    return {
        "evidence": evidence,
        "evidenceClass": "preproduction",
        "evidenceSetSha256": hashlib.sha256(canonical_json(evidence)).hexdigest(),
        "externallySecureBootSigned": False,
        "hardwareQualification": False,
        "invocation": {
            "command": command,
            "exitCode": 0,
            "observationClass": "caller-attested-local-process-exit",
        },
        "localEvidence": True,
        "productionSignable": False,
        "schema": MANIFEST_SCHEMA,
    }


def _same_file_identity(
    observed: os.stat_result, expected: os.stat_result
) -> bool:
    return (
        observed.st_dev == expected.st_dev
        and observed.st_ino == expected.st_ino
        and observed.st_uid == expected.st_uid
        and observed.st_mode == expected.st_mode
    )


def _entry_absent(descriptor: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def _close_noexcept(descriptor: int) -> None:
    try:
        os.close(descriptor)
    except OSError:
        pass


def _quarantine_failed_publication(
    directory_descriptor: int,
    temporary_name: str,
    staged_status: os.stat_result | None,
) -> tuple[str | None, bool, bool]:
    """Remove the canonical success name after a post-link failure.

    The return flag reports whether the final cleanup fsync succeeded.  Even
    when it did not, this routine does not return until both canonical and
    staging names are absent from the live directory view.
    """

    quarantine_name = (
        f".{MANIFEST_NAME}.publication-failed-{secrets.token_hex(16)}"
    )
    quarantined = False
    try:
        os.rename(
            MANIFEST_NAME,
            quarantine_name,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
        )
        quarantined = True
    except OSError:
        try:
            os.unlink(MANIFEST_NAME, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise EvidenceBundleError(
                "failed publication retains an uncertain canonical name"
            ) from error

    try:
        os.unlink(temporary_name, dir_fd=directory_descriptor)
    except FileNotFoundError:
        pass
    except OSError as error:
        raise EvidenceBundleError(
            "failed publication retains its temporary hard-link alias"
        ) from error

    durable = True
    try:
        os.fsync(directory_descriptor)
    except OSError:
        durable = False

    if not _entry_absent(directory_descriptor, MANIFEST_NAME):
        raise EvidenceBundleError(
            "failed publication still exposes the canonical success name"
        )
    if not _entry_absent(directory_descriptor, temporary_name):
        raise EvidenceBundleError(
            "failed publication still exposes a temporary hard-link alias"
        )
    if quarantined:
        try:
            quarantine_status = os.stat(
                quarantine_name,
                dir_fd=directory_descriptor,
                follow_symlinks=False,
            )
        except OSError as error:
            raise EvidenceBundleError(
                "failed publication quarantine entry is unavailable"
            ) from error
        identity_safe = (
            staged_status is not None
            and _same_file_identity(quarantine_status, staged_status)
            and stat.S_ISREG(quarantine_status.st_mode)
            and quarantine_status.st_nlink == 1
            and stat.S_IMODE(quarantine_status.st_mode) == 0o600
            and quarantine_status.st_size == staged_status.st_size
            and quarantine_status.st_mtime_ns == staged_status.st_mtime_ns
        )
        return quarantine_name, durable, identity_safe
    return None, durable, False


def _publish_manifest(bundle: Path, value: bytes) -> PublishedManifest:
    final = bundle / MANIFEST_NAME
    temporary_name = f".{MANIFEST_NAME}.{secrets.token_hex(16)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    directory_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        directory_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        directory_flags |= os.O_CLOEXEC
    descriptor = -1
    directory_descriptor = -1
    retained_descriptor = -1
    linked = False
    staged_status: os.stat_result | None = None
    initial_absence_validated = False
    staging_created = False
    try:
        canonical_bundle = _private_directory(bundle, "Phase-2 bundle directory")
        directory_before = canonical_bundle.lstat()
        directory_descriptor = os.open(canonical_bundle, directory_flags)
        directory_opened = os.fstat(directory_descriptor)
        if (
            directory_opened.st_dev != directory_before.st_dev
            or directory_opened.st_ino != directory_before.st_ino
            or directory_opened.st_uid != directory_before.st_uid
            or directory_opened.st_mode != directory_before.st_mode
        ):
            raise EvidenceBundleError(
                "Phase-2 bundle directory changed before publication"
            )
        if os.listdir(directory_descriptor):
            raise EvidenceBundleError(
                "Phase-2 bundle directory was not empty at the pinned "
                "publication boundary"
            )
        initial_absence_validated = True
        descriptor = os.open(
            temporary_name, flags, 0o600, dir_fd=directory_descriptor
        )
        staging_created = True
        os.fchmod(descriptor, 0o600)
        view = memoryview(value)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("manifest write made no progress")
            view = view[written:]
        os.fsync(descriptor)
        staged_status = os.fstat(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.link(
            temporary_name,
            MANIFEST_NAME,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        linked = True
        published_status = os.stat(
            MANIFEST_NAME,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if (
            staged_status is None
            or not _same_file_identity(published_status, staged_status)
            or published_status.st_nlink != 2
        ):
            raise EvidenceBundleError(
                "published manifest hard-link identity differs"
            )
        os.fsync(directory_descriptor)
        os.unlink(temporary_name, dir_fd=directory_descriptor)
        os.fsync(directory_descriptor)
        sealed_status = os.stat(
            MANIFEST_NAME,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if (
            staged_status is None
            or not _same_file_identity(sealed_status, staged_status)
            or not stat.S_ISREG(sealed_status.st_mode)
            or sealed_status.st_nlink != 1
            or stat.S_IMODE(sealed_status.st_mode) != 0o600
            or sealed_status.st_size != staged_status.st_size
            or sealed_status.st_mtime_ns != staged_status.st_mtime_ns
        ):
            raise EvidenceBundleError(
                "sealed manifest identity or single-link policy differs"
            )
        directory_after = os.fstat(directory_descriptor)
        if (
            directory_after.st_dev != directory_before.st_dev
            or directory_after.st_ino != directory_before.st_ino
            or directory_after.st_uid != directory_before.st_uid
            or directory_after.st_mode != directory_before.st_mode
        ):
            raise EvidenceBundleError(
                "Phase-2 bundle directory authority changed during publication"
            )
        retained_descriptor = os.dup(directory_descriptor)
        os.set_inheritable(retained_descriptor, False)
        publication = PublishedManifest(
            path=final,
            directory_descriptor=retained_descriptor,
            directory_status=directory_after,
            manifest_status=sealed_status,
        )
        retained_descriptor = -1
        return publication
    except BaseException as error:
        if retained_descriptor >= 0:
            _close_noexcept(retained_descriptor)
            retained_descriptor = -1
        if descriptor >= 0 and staged_status is None:
            try:
                staged_status = os.fstat(descriptor)
            except OSError:
                pass
        if descriptor >= 0:
            _close_noexcept(descriptor)
            descriptor = -1
        if (
            initial_absence_validated
            and staging_created
            and directory_descriptor >= 0
        ):
            try:
                quarantine_name, durable, identity_safe = (
                    _quarantine_failed_publication(
                        directory_descriptor,
                        temporary_name,
                        staged_status,
                    )
                )
            except EvidenceBundleError as cleanup_error:
                raise EvidenceBundleError(
                    "manifest publication attempt failed and canonical "
                    "cleanup is uncertain"
                ) from cleanup_error
            disposition = (
                f"quarantined as {quarantine_name}"
                if quarantine_name is not None
                else "removed"
            )
            durability = "durable" if durable else "durability-uncertain"
            identity = (
                "single-link-verified"
                if identity_safe
                else "external-alias-or-identity-uncertain"
            )
            raise EvidenceBundleError(
                "manifest publication attempt failed; canonical name was "
                f"{disposition} ({durability}, {identity})"
            ) from error
        if not linked and directory_descriptor >= 0:
            try:
                os.unlink(temporary_name, dir_fd=directory_descriptor)
            except FileNotFoundError:
                pass
            except OSError:
                raise EvidenceBundleError(
                    "manifest staging cleanup failed; quarantine the bundle directory"
                ) from error
        if isinstance(error, EvidenceBundleError):
            raise
        raise EvidenceBundleError(
            "manifest publication failed; quarantine the bundle directory"
            if linked
            else "manifest could not be published"
        ) from error
    finally:
        if descriptor >= 0:
            _close_noexcept(descriptor)
        if directory_descriptor >= 0:
            _close_noexcept(directory_descriptor)


def _quarantine_published_manifest(
    publication: PublishedManifest,
) -> tuple[str | None, bool, bool]:
    quarantine_name = (
        f".{MANIFEST_NAME}.quarantine-{secrets.token_hex(16)}"
    )
    descriptor = publication.directory_descriptor
    try:
        directory = os.fstat(descriptor)
        expected_directory = publication.directory_status
        if (
            directory.st_dev != expected_directory.st_dev
            or directory.st_ino != expected_directory.st_ino
            or directory.st_uid != expected_directory.st_uid
        ):
            raise EvidenceBundleError(
                "bundle directory changed before manifest quarantine"
            )
        final_status = os.stat(
            MANIFEST_NAME, dir_fd=descriptor, follow_symlinks=False
        )
        renamed = False
        try:
            os.rename(
                MANIFEST_NAME,
                quarantine_name,
                src_dir_fd=descriptor,
                dst_dir_fd=descriptor,
            )
            renamed = True
        except OSError:
            try:
                os.unlink(MANIFEST_NAME, dir_fd=descriptor)
            except FileNotFoundError:
                pass
            except OSError as error:
                raise EvidenceBundleError(
                    "canonical manifest could not be removed"
                ) from error
        durable = True
        try:
            os.fsync(descriptor)
        except OSError:
            durable = False
        try:
            os.stat(MANIFEST_NAME, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise EvidenceBundleError(
                "canonical manifest name remains after quarantine"
            )
        if not renamed:
            return None, durable, False
        quarantined = os.stat(
            quarantine_name, dir_fd=descriptor, follow_symlinks=False
        )
        identity_safe = (
            _same_file_identity(quarantined, final_status)
            and _same_file_identity(
                quarantined, publication.manifest_status
            )
            and stat.S_IMODE(directory.st_mode) == 0o700
            and stat.S_ISREG(quarantined.st_mode)
            and quarantined.st_uid == os.getuid()
            and quarantined.st_nlink == 1
            and stat.S_IMODE(quarantined.st_mode) == 0o600
            and quarantined.st_size == publication.manifest_status.st_size
            and quarantined.st_mtime_ns
            == publication.manifest_status.st_mtime_ns
        )
        return quarantine_name, durable, identity_safe
    except OSError as error:
        raise EvidenceBundleError(
            "canonical manifest quarantine is uncertain"
        ) from error


def _verify_published_authority(
    publication: PublishedManifest,
    bundle: Path,
) -> None:
    current = _private_directory(bundle, "published Phase-2 bundle directory")
    try:
        lexical_directory = current.lstat()
        pinned_directory = os.fstat(publication.directory_descriptor)
        lexical_manifest = (current / MANIFEST_NAME).lstat()
        pinned_manifest = os.stat(
            MANIFEST_NAME,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
    except OSError as error:
        raise EvidenceBundleError(
            "published bundle authority cannot be rechecked"
        ) from error
    if (
        _status(lexical_directory) != _status(publication.directory_status)
        or _status(pinned_directory) != _status(publication.directory_status)
        or _status(lexical_manifest) != _status(publication.manifest_status)
        or _status(pinned_manifest) != _status(publication.manifest_status)
    ):
        raise EvidenceBundleError(
            "published bundle path differs from its pinned authority"
        )


def _manifest_path_hashes(manifest: dict[str, object]) -> dict[str, str]:
    try:
        terminal = manifest["evidence"]["productionLog"]["terminalEvidence"]
        hashes = terminal["observedOutputPathSha256"]
    except (KeyError, TypeError) as error:
        raise EvidenceBundleError("bundle manifest terminal binding is absent") from error
    if not isinstance(hashes, dict) or set(hashes) != {"role1", "role2", "role3"}:
        raise EvidenceBundleError("bundle manifest output path binding differs")
    return {key: _digest(value, f"{key} observed output path") for key, value in hashes.items()}


def verify_bundle(evidence_root: Path) -> Path:
    root = _private_directory(evidence_root, "Phase-2 evidence root")
    _validate_layout(root, creating=False)
    manifest_path = root / "bundle" / MANIFEST_NAME
    snapshot = _read_private(
        manifest_path, f"bundle/{MANIFEST_NAME}", MAX_MANIFEST_BYTES
    )
    manifest = strict_json(snapshot.data, "Phase-2 evidence manifest")
    expected_keys = {
        "evidence",
        "evidenceClass",
        "evidenceSetSha256",
        "externallySecureBootSigned",
        "hardwareQualification",
        "invocation",
        "localEvidence",
        "productionSignable",
        "schema",
    }
    invocation = manifest.get("invocation")
    if (
        set(manifest) != expected_keys
        or manifest.get("schema") != MANIFEST_SCHEMA
        or manifest.get("evidenceClass") != "preproduction"
        or manifest.get("externallySecureBootSigned") is not False
        or manifest.get("hardwareQualification") is not False
        or manifest.get("localEvidence") is not True
        or manifest.get("productionSignable") is not False
        or not isinstance(invocation, dict)
        or set(invocation) != {"command", "exitCode", "observationClass"}
        or invocation.get("exitCode") != 0
        or invocation.get("observationClass")
        != "caller-attested-local-process-exit"
    ):
        raise EvidenceBundleError("Phase-2 evidence manifest policy differs")
    command = _validate_command(invocation.get("command"))
    fresh = _collect_evidence(
        root,
        command,
        creating=False,
        expected_path_hashes=_manifest_path_hashes(manifest),
    )
    if canonical_json(fresh) != snapshot.data:
        raise EvidenceBundleError(
            "Phase-2 evidence manifest differs from its live evidence root"
        )
    return manifest_path


def create_bundle(
    evidence_root: Path,
    observed_command: str,
    observed_exit_code: int,
) -> Path:
    command = _validate_command(observed_command)
    if not _plain_int(observed_exit_code) or observed_exit_code != 0:
        raise EvidenceBundleError(
            "a Phase-2 evidence bundle requires an explicitly observed exit code 0"
        )
    root = _private_directory(evidence_root, "Phase-2 evidence root")
    manifest = _collect_evidence(
        root,
        command,
        creating=True,
    )
    encoded = canonical_json(manifest)
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise EvidenceBundleError("Phase-2 evidence manifest exceeds its byte bound")
    confirmation = _collect_evidence(
        root,
        command,
        creating=True,
    )
    if canonical_json(confirmation) != encoded:
        raise EvidenceBundleError(
            "Phase-2 evidence changed between independent prepublication reads"
        )
    publication = _publish_manifest(root / "bundle", encoded)
    # A complete post-publication pass catches cross-file mutation during the
    # first collection and proves the canonical file can be consumed again.
    try:
        try:
            verify_bundle(root)
            _verify_published_authority(publication, root / "bundle")
        except BaseException as error:
            try:
                quarantined, durable, identity_safe = (
                    _quarantine_published_manifest(publication)
                )
            except EvidenceBundleError as quarantine_error:
                raise EvidenceBundleError(
                    "manifest readback failed and canonical publication quarantine "
                    "is uncertain; quarantine the exact bundle directory"
                ) from quarantine_error
            disposition = (
                f"quarantined as {quarantined}"
                if quarantined is not None
                else "removed"
            )
            qualification = (
                "single-link-verified"
                if identity_safe
                else "external-alias-or-identity-uncertain"
            )
            durability = "durable" if durable else "durability-uncertain"
            raise EvidenceBundleError(
                "manifest readback failed; canonical publication was "
                f"{disposition} ({durability}, {qualification})"
            ) from error
    finally:
        _close_noexcept(publication.directory_descriptor)
    return publication.path


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="operation", required=True)
    create = subparsers.add_parser("create")
    create.add_argument("--evidence-root", type=Path, required=True)
    create.add_argument("--observed-command", required=True)
    create.add_argument("--observed-exit-code", type=int, required=True)
    verify = subparsers.add_parser("verify")
    verify.add_argument("--evidence-root", type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = _arguments(sys.argv[1:] if argv is None else argv)
    try:
        if arguments.operation == "create":
            path = create_bundle(
                arguments.evidence_root,
                arguments.observed_command,
                arguments.observed_exit_code,
            )
            print(
                "Phase-2 local evidence bundle: PASS "
                f"(manifest={path.name}, preproduction; hardware qualification remains open)"
            )
        else:
            path = verify_bundle(arguments.evidence_root)
            print(
                "Phase-2 local evidence bundle verification: PASS "
                f"(manifest={path.name}, preproduction; hardware qualification remains open)"
            )
    except EvidenceBundleError as error:
        print(f"Phase-2 local evidence bundle: FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
