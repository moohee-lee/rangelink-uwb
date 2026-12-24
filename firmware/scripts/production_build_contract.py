#!/usr/bin/env python3
"""Derive and verify a production build from one canonical release spec.

This helper never signs an image and never contacts hardware. It creates only
ephemeral PlatformIO/sdkconfig inputs and a read-only build evidence record.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ota_release_common import (
    BUILD_EVIDENCE_PRODUCER,
    BUILD_EVIDENCE_SCHEMA,
    BUILD_ROOT_POLICY_CLEAN,
    BUILD_ROOT_POLICY_WORKING_TREE,
    TOOLCHAIN_POLICY_LOCAL_AUDIT,
    TOOLCHAIN_LOCAL_BUILDER_IMAGE,
    MAX_IMAGE_BYTES,
    OtaReleaseError,
    PARTITIONS,
    RLIC_BYTES,
    RLIC_MAGIC,
    ROLE1_ALLOWED_EXACT_SYMBOLS,
    ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS,
    ROLE1_EXCLUSIVE_FORBIDDEN_SYMBOL_PATTERNS,
    ROLE1_FORBIDDEN_SYMBOL_PATTERNS,
    ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
    ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS,
    ROLE1_RESTRICTED_SYMBOL_PREFIXES,
    ROLE2_FORBIDDEN_COMPILED_TRANSLATION_UNITS,
    ROLE2_REQUIRED_SYMBOL_PATTERNS,
    ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS,
    ROLE2_FORBIDDEN_SYMBOL_PATTERNS,
    ROLE3_FORBIDDEN_COMPILED_TRANSLATION_UNITS,
    ROLE3_REQUIRED_SYMBOL_PATTERNS,
    ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS,
    ROLE3_FORBIDDEN_SYMBOL_PATTERNS,
    STATIC_DRAM_MINIMUM_HEADROOM,
    STATIC_IRAM_MINIMUM_HEADROOM,
    _build_evidence_matches_image,
    _decode_json_object,
    _find_exact_rlic_with_bytes,
    _fsync_directory,
    _inside_repository,
    _parse_build_evidence_bytes,
    canonical_json,
    artifact_privacy_record,
    decode_rlic,
    descriptor_matches_spec,
    factory_policy_record,
    find_exact_rlic,
    inspect_unsigned_esp_image,
    parse_release_spec,
    role_compiled_translation_unit_authority as _common_role_compiled_translation_unit_authority,
    role_project_owned_translation_unit_allowlist,
    _read_integrity_file,
    _rename_noreplace,
    _secure_output_parent,
    _write_exclusive,
)
from product_trust_anchor import (
    ProductTrustAnchorError,
    TRUST_ANCHOR_SECTION,
    find_exact_product_trust_anchor_descriptor,
    generated_product_trust_anchor_header,
)
from ninja_deps_v4 import NinjaDepsV4Error, parse_ninja_deps_v4


BUILD_CONTEXT_SCHEMA = 2
LINK_CAPTURE_SCHEMA = 2
SOURCE_MANIFEST_SCHEMA = 2
TOOLCHAIN_MANIFEST_SCHEMA = 1
# ESP-IDF emits a large, deterministic Ninja graph.  Role2 already exceeds
# 64 MiB, while the link-evidence parser has always bounded the same file at
# 128 MiB.  Export one ceiling so publication and every downstream consumer
# enforce the exact same finite limit.
BUILD_NINJA_MAX_BYTES = 128 * 1024 * 1024
BUILD_CONTEXT_KEYS = frozenset(
    {
        "buildRoot",
        "buildWorkspace",
        "buildRootPolicy",
        "invocation",
        "producerVersion",
        "schema",
        "source",
        "sourceSnapshot",
        "toolchain",
    }
)
BOOTSTRAP_SOURCE_FILES = frozenset(
    {
        "build_production.sh",
        "factory_dry_run_common.py",
        "ninja_deps_v4.py",
        "ota_release_common.py",
        "product_trust_anchor.py",
        "production_build_contract.py",
        "production_temp_root.sh",
    }
)
BUILD_OUTPUT_FILES = frozenset(
    {
        "boot_app0.bin",
        "bootloader.bin",
        "bootloader.elf",
        "bootloader.map",
        "build-context.json",
        "build.ninja",
        "firmware.bin",
        "firmware.elf",
        "firmware.map",
        "compile_commands.json",
        "partitions.bin",
        "generated-platformio.ini",
        "generated-product-trust-anchor.h",
        "generated-sdkconfig",
        "source-input-manifest.json",
        "resolved-toolchain-manifest.json",
        "production-build-contract.json",
    }
)
LINK_CAPTURE_FILES = frozenset(
    {
        "ninja-compdb.json",
        "ninja-deps.bin",
        "ninja-deps.json",
        "ninja-log.txt",
        "object.bin",
        "record.json",
        "rules.ninja",
        "source.bin",
    }
)
SOURCE_SCOPES = ("firmware", "protocol/generated/cpp")
MAKERFABS_DEPENDENCY = "firmware/.deps/Makerfabs-ESP32-UWB-DW3000/Dw3000"
MAKERFABS_REPOSITORY = "firmware/.deps/Makerfabs-ESP32-UWB-DW3000"
MAKERFABS_REVISION = "9d449b8bdb07f464791cf09ec3b36aeb3c4f6595"
MANAGED_COMPONENTS = "firmware/managed_components"
TOOLCHAIN_PACKAGES = (
    "contrib-piohome",
    "framework-arduinoespressif32",
    "framework-arduinoespressif32-libs",
    "framework-espidf",
    "tool-cmake",
    "tool-esp-rom-elfs",
    "tool-esptoolpy",
    "tool-ninja",
    "tool-scons",
    "tool-xtensa-esp-elf-gdb",
    "toolchain-xtensa-esp-elf",
)
TOOLCHAIN_COMPONENT_LIMIT = 8 * 1024 * 1024 * 1024
SOURCE_TOTAL_LIMIT = 768 * 1024 * 1024
FORBIDDEN_PRODUCTION_MACROS = (
    "RANGELINK_INTEGRATION",
    "RANGELINK_NATIVE_TESTING",
    "RANGELINK_OTA_C2A_STANDALONE",
    "RANGELINK_PHASE2_C2B_STANDALONE",
    "RANGELINK_PHASE2_C3_STANDALONE",
    "RANGELINK_RESCUE_OTA_STANDALONE",
    "RANGELINK_RESCUE_OTA_SESSION_STANDALONE",
)
ELF_MAGIC = b"\x7fELF"
ELF32_HEADER = struct.Struct("<16sHHIIIIIHHHHHH")
ELF32_SECTION = struct.Struct("<IIIIIIIIII")
ELF32_SYMBOL = struct.Struct("<IIIBBH")
ELF32_PROGRAM = struct.Struct("<IIIIIIII")
ELFCLASS32 = 1
ELFDATA2LSB = 1
ET_EXEC = 2
EM_XTENSA = 94
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_NOBITS = 8
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
PT_LOAD = 1
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4
PARTITION_ENTRY = struct.Struct("<HBBII16sI")
OTA_SELECT_ENTRY = struct.Struct("<I20sII")
PARTITION_MAGIC = 0x50AA
PARTITION_MD5_MAGIC = b"\xeb\xeb" + b"\xff" * 14
PARTITION_TABLE_SIZE = 0xC00
APP_TYPE = 0x00
OTA_0_SUBTYPE = 0x10
OTA_1_SUBTYPE = 0x11
CANONICAL_PARTITIONS = (
    (0x01, 0x02, 0x011000, 0x006000, "nvs", 0),
    (0x01, 0x04, 0x017000, 0x001000, "nvs_keys", 1),
    (0x01, 0x00, 0x018000, 0x002000, "otadata", 1),
    (0x01, 0x01, 0x01A000, 0x001000, "phy_init", 1),
    (0x01, 0x03, 0x01B000, 0x010000, "coredump", 1),
    (APP_TYPE, OTA_0_SUBTYPE, 0x030000, 0x400000, "ota_0", 0),
    (APP_TYPE, OTA_1_SUBTYPE, 0x430000, 0x400000, "ota_1", 0),
    (0x01, 0x02, 0x830000, 0x040000, "rangelink", 0),
)
PINNED_APP_ELF2IMAGE_ARGUMENTS = (
    "--chip",
    "esp32",
    "elf2image",
    "--flash_mode",
    "dio",
    "--flash_freq",
    "40m",
    "--flash_size",
    "16MB",
    "--min-rev-full",
    "300",
    "--max-rev-full",
    "399",
    "--elf-sha256-offset",
    "0xb0",
)
PINNED_BOOTLOADER_ELF2IMAGE_ARGUMENTS = (
    "--chip",
    "esp32",
    "elf2image",
    "--flash_mode",
    "dio",
    "--flash_freq",
    "40m",
    "--flash_size",
    "16MB",
    "--min-rev-full",
    "300",
    "--max-rev-full",
    "399",
)
ALLOWED_BUILD_GENERATED_TRANSLATION_UNITS = frozenset(
    {
        "https_server.crt.S",
        "project_elf_src_esp32.c",
        "rmaker_claim_service_server.crt.S",
        "rmaker_mqtt_server.crt.S",
        "rmaker_ota_server.crt.S",
        "x509_crt_bundle.S",
    }
)
PINNED_EMPTY_PROJECT_ELF_SOURCE = "project_elf_src_esp32.c"
PINNED_EMPTY_PROJECT_ELF_OBJECT = (
    "CMakeFiles/firmware.elf.dir/project_elf_src_esp32.c.obj"
)
PINNED_EMPTY_PROJECT_ELF_GENERATOR = (
    "    set(project_elf_src ${CMAKE_BINARY_DIR}/project_elf_src_${IDF_TARGET}.c)\n"
    "    add_custom_command(OUTPUT ${project_elf_src}\n"
    "        COMMAND ${CMAKE_COMMAND} -E touch ${project_elf_src}\n"
    "        VERBATIM)\n"
    "    add_custom_target(_project_elf_src DEPENDS \"${project_elf_src}\")\n"
    "    add_executable(${project_elf} \"${project_elf_src}\")\n"
    "    add_dependencies(${project_elf} _project_elf_src)\n"
).encode("utf-8")
PINNED_ESPTOOL_VERSION = "5.3.0"
PINNED_NINJA_VERSION = "1.13.1"


class ProductionBuildContractError(RuntimeError):
    """A build input/output violates the frozen production contract."""


def fail(message: str) -> None:
    raise ProductionBuildContractError(message)


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_uint(value: object, label: str, *, nonzero: bool = False) -> int:
    if not _is_plain_int(value) or value < 0 or value >= (1 << 64):
        fail(f"{label} must be a plain unsigned integer")
    if nonzero and value == 0:
        fail(f"{label} must be nonzero")
    return value


def _require_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        fail(f"{label} must be lowercase SHA-256 hex")
    return value


def _read_json(path: Path, label: str, maximum: int) -> tuple[dict[str, Any], bytes]:
    encoded = _read_regular(path, label, maximum)
    try:
        value = _decode_json_object(encoded, label)
        if canonical_json(value) != encoded:
            fail(f"{label} must be canonical JSON")
    except OtaReleaseError as error:
        fail(str(error))
    return value, encoded


def _read_regular(path: Path, label: str, maximum: int) -> bytes:
    try:
        _, value = _read_integrity_file(
            path, label, maximum=maximum, private=False,
            outside_repository=False,
        )
        return value
    except OtaReleaseError as error:
        fail(str(error))


def _read_source_regular(path: Path, label: str, maximum: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        fail(f"{label} cannot be opened safely: {error}")
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid not in (0, os.getuid())
            or stat.S_IMODE(before.st_mode) & 0o022
            or before.st_size < 0
            or before.st_size > maximum
        ):
            fail(f"{label} must be a trusted bounded regular file")
        chunks: list[bytes] = []
        length = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - length))
            if not chunk:
                break
            chunks.append(chunk)
            length += len(chunk)
            if length > maximum:
                fail(f"{label} exceeds its maximum allowed size")
        after = os.fstat(descriptor)
        if (
            length != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            fail(f"{label} changed while it was read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _resolve_executable(path: Path, label: str) -> Path:
    if path.is_symlink():
        try:
            resolved = path.resolve(strict=True)
        except OSError as error:
            fail(f"{label} is unavailable: {error}")
    else:
        try:
            resolved = path.expanduser().resolve(strict=True)
        except OSError as error:
            fail(f"{label} is unavailable: {error}")
    status = resolved.stat()
    if (
        not resolved.is_file()
        or not os.access(resolved, os.X_OK)
        or status.st_uid not in (0, os.getuid())
        or stat.S_IMODE(status.st_mode) & 0o022
    ):
        fail(f"{label} must be a trusted non-writable executable")
    return resolved


def _run_checked(
    command: list[str],
    label: str,
    *,
    cwd: Path | None = None,
    maximum: int = 64 * 1024,
    environment: dict[str, str] | None = None,
    reject_stderr: bool = False,
    timeout_seconds: int = 60,
) -> bytes:
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=environment,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        fail(f"{label} exceeded its execution timeout")
    except OSError as error:
        fail(f"{label} could not run: {error}")
    if len(completed.stdout) > maximum or len(completed.stderr) > maximum:
        fail(f"{label} output exceeded the audit bound")
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).decode("utf-8", "replace").strip()
        fail(f"{label} failed: {detail or 'no diagnostic'}")
    if reject_stderr and completed.stderr:
        detail = completed.stderr.decode("utf-8", "replace").strip()
        fail(f"{label} emitted an unexpected diagnostic: {detail or '<binary>'}")
    return completed.stdout


def _audited_ninja_executable(platformio_core_dir: Path) -> Path:
    core = platformio_core_dir.expanduser().resolve(strict=True)
    expected = core / "packages/tool-ninja/ninja"
    ninja = _resolve_executable(expected, "audited Ninja executable")
    if ninja != expected.resolve(strict=True):
        fail("Ninja executable differs from the captured PlatformIO toolchain")
    version = _run_checked(
        [str(ninja), "--version"],
        "audited Ninja version",
        maximum=4096,
        environment={
            "HOME": "/nonexistent-rangelink-build-home",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.defpath,
        },
    ).decode("ascii", "strict").strip()
    if version != PINNED_NINJA_VERSION:
        fail(
            "audited Ninja version drifted: "
            f"expected {PINNED_NINJA_VERSION}, got {version!r}"
        )
    return ninja


def _run_ninja_tool(
    platformio_core_dir: Path,
    environment_root: Path,
    tool: str,
    *,
    maximum: int,
) -> bytes:
    if tool != "compdb":
        fail("only the read-only Ninja compdb tool is permitted on the live build")
    ninja = _audited_ninja_executable(platformio_core_dir)
    return _run_checked(
        [str(ninja), "-C", str(environment_root), "-t", tool],
        f"audited Ninja {tool} projection",
        cwd=environment_root,
        maximum=maximum,
        environment={
            "HOME": "/nonexistent-rangelink-build-home",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.defpath,
        },
        reject_stderr=True,
        timeout_seconds=60,
    )


def _validate_isolated_build_root(path: Path, *, require_empty: bool) -> Path:
    if path.is_symlink():
        fail("isolated build root must not be a symlink")
    try:
        root = path.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"isolated build root is missing: {error}")
    status = root.stat()
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
        or _inside_repository(root)
    ):
        fail(
            "isolated build root must be a current-user-owned mode-700 directory "
            "outside the repository"
        )
    if require_empty and any(root.iterdir()):
        fail("isolated build root must be empty before invocation capture")
    return root


def _private_directory(path: Path, label: str, *, require_empty: bool) -> Path:
    if path.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        root = path.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"{label} is missing: {error}")
    status = root.stat()
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
        or _inside_repository(root)
    ):
        fail(
            f"{label} must be a current-user-owned mode-700 directory "
            "outside the repository"
        )
    if require_empty and any(root.iterdir()):
        fail(f"{label} must be empty before invocation capture")
    return root


def _directory_identity(root: Path) -> dict[str, object]:
    status = root.stat()
    return {
        "device": status.st_dev,
        "inode": status.st_ino,
        "pathSha256": hashlib.sha256(os.fsencode(root)).hexdigest(),
    }


def _validate_directory_identity(
    context: dict[str, object], key: str, root: Path, label: str
) -> None:
    expected = _directory_identity(root)
    record = context.get(key)
    if not isinstance(record, dict) or set(record) != set(expected):
        fail(f"production {label} context record is invalid")
    if (
        _require_uint(record.get("device"), f"{key}.device")
        != expected["device"]
        or _require_uint(record.get("inode"), f"{key}.inode")
        != expected["inode"]
        or _require_sha256(record.get("pathSha256"), f"{key}.pathSha256")
        != expected["pathSha256"]
    ):
        fail(f"production {label} changed after invocation capture")


def _validate_build_root_record(context: dict[str, object], root: Path) -> None:
    if set(context) != BUILD_CONTEXT_KEYS:
        fail("production build context key allowlist mismatch")
    if (
        not _is_plain_int(context.get("schema"))
        or context["schema"] != BUILD_CONTEXT_SCHEMA
        or context.get("producerVersion") != BUILD_EVIDENCE_PRODUCER
    ):
        fail("production build context schema or producer is invalid")
    _validate_directory_identity(context, "buildRoot", root, "build root")


def audit_build_root_checkpoint(
    isolated_build_root: Path, context_path: Path, phase: str
) -> dict[str, object]:
    if phase not in {
        "before-platformio",
        "after-build",
        "after-idedata",
        "before-validation",
    }:
        fail("build-root checkpoint phase is invalid")
    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    context, _ = _read_json(
        context_path, "production build context", 128 * 1024
    )
    _validate_build_root_record(context, root)
    status = root.stat()
    return {
        "device": status.st_dev,
        "inode": status.st_ino,
        "mode": f"{stat.S_IMODE(status.st_mode):04o}",
        "ownerUid": status.st_uid,
        "phase": phase,
        "realpath": str(root),
    }


def audit_build_root_digest(
    isolated_build_root: Path, context_path: Path
) -> dict[str, object]:
    """Return the hook-compatible digest of the complete build tree.

    This is deliberately evaluated once immediately after the only PlatformIO
    invocation and again after artifact validation/publication.  Comparing the
    two canonical records closes the otherwise unaudited outer-wrapper window
    after the SCons terminal barrier has sealed its own inventory.
    """

    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    context, _ = _read_json(
        context_path, "production build context", 128 * 1024
    )
    _validate_build_root_record(context, root)
    # Keep one inventory implementation authoritative: the terminal SCons
    # barrier and this outer-wrapper audit must hash identical receipt fields.
    from production_scons_phase import _tree_inventory, canonical_json_line

    inventory = _tree_inventory(root, "outer production build inventory")
    return {
        "fileCount": len(inventory),
        "sha256": hashlib.sha256(canonical_json_line(inventory)).hexdigest(),
    }


def verify_bootstrap_sources(
    bootstrap_root: Path, source_snapshot_root: Path
) -> dict[str, object]:
    if bootstrap_root.is_symlink():
        fail("build bootstrap root must not be a symlink")
    try:
        root = bootstrap_root.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"build bootstrap root is missing: {error}")
    root_status = root.stat()
    if (
        not root.is_dir()
        or root_status.st_uid != os.getuid()
        or stat.S_IMODE(root_status.st_mode) != 0o700
        or _inside_repository(root)
    ):
        fail(
            "build bootstrap root must be a current-user-owned mode-700 "
            "directory outside the repository"
        )
    cursor = root
    for component in ("repository", "firmware", "scripts"):
        entries = list(cursor.iterdir())
        expected = cursor / component
        if len(entries) != 1 or entries[0] != expected or expected.is_symlink():
            fail("build bootstrap directory topology is not canonical")
        cursor = expected.resolve(strict=True)
        status = cursor.stat()
        if (
            not cursor.is_dir()
            or status.st_uid != os.getuid()
            or stat.S_IMODE(status.st_mode) != 0o700
        ):
            fail("build bootstrap directory topology is unsafe")
    actual_files = {entry.name for entry in cursor.iterdir()}
    if actual_files != BOOTSTRAP_SOURCE_FILES:
        fail("build bootstrap source allowlist mismatch")

    snapshot = _validate_snapshot_root(source_snapshot_root, require_empty=False)
    snapshot_scripts = snapshot / "firmware/scripts"
    hashes: dict[str, str] = {}
    for name in sorted(BOOTSTRAP_SOURCE_FILES):
        bootstrap_file = cursor / name
        if bootstrap_file.is_symlink():
            fail(f"build bootstrap source is a symlink: {name}")
        status = bootstrap_file.stat()
        if (
            not bootstrap_file.is_file()
            or status.st_uid != os.getuid()
            or stat.S_IMODE(status.st_mode) != 0o500
        ):
            fail(f"build bootstrap source mode or ownership is unsafe: {name}")
        bootstrap_value = _read_regular(
            bootstrap_file, f"build bootstrap source {name}", 16 * 1024 * 1024
        )
        snapshot_value = _read_source_regular(
            snapshot_scripts / name,
            f"sealed build source {name}",
            16 * 1024 * 1024,
        )
        if not secrets.compare_digest(bootstrap_value, snapshot_value):
            fail(f"build bootstrap source differs from sealed snapshot: {name}")
        hashes[name] = hashlib.sha256(bootstrap_value).hexdigest()
    return {"files": hashes, "schema": 1}


def _write_private(path: Path, value: bytes) -> None:
    parent = path.parent.resolve(strict=True)
    if not parent.is_dir() or parent.stat().st_uid != os.getuid():
        fail("generated build-input parent must be a current-user-owned directory")
    if path.exists() or path.is_symlink():
        fail(f"generated build input already exists: {path.name}")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        cursor = 0
        while cursor < len(value):
            written = os.write(descriptor, value[cursor:])
            if written <= 0:
                fail(f"short write while creating {path.name}")
            cursor += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _replace_one(pattern: str, replacement: str, text: str, label: str) -> str:
    updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        fail(f"{label} must occur exactly once (found {count})")
    return updated


def _set_sdkconfig_default(
    text: str,
    name: str,
    value: str,
    *,
    label: str,
    release_value: bool = False,
) -> str:
    """Set one explicit, tracked sdkconfig default without accepting ambiguity.

    ESP-IDF accepts disabled defaults as either ``CONFIG_NAME=n`` or the
    generated ``# CONFIG_NAME is not set`` spelling.  The source-of-truth file
    is the tracked ``sdkconfig.defaults`` fragment; this helper requires every
    security-sensitive symbol to be explicit there, rejects duplicates, and
    emits the canonical generated spelling consumed by the isolated build.
    """

    if not re.fullmatch(r"CONFIG_[A-Z0-9_]+", name):
        fail(f"{label} has an invalid sdkconfig symbol")
    assignment = re.compile(rf"^{re.escape(name)}=([^\r\n]+)$", re.MULTILINE)
    disabled = re.compile(
        rf"^# {re.escape(name)} is not set$", re.MULTILINE
    )
    matches = list(assignment.finditer(text)) + list(disabled.finditer(text))
    if len(matches) != 1:
        fail(f"{label} must occur exactly once in tracked sdkconfig.defaults")
    match = matches[0]
    observed = "n" if disabled.fullmatch(match.group(0)) else match.group(1)
    if not release_value and observed != value:
        fail(f"{label} must be explicitly {value} in tracked sdkconfig.defaults")
    replacement = f"# {name} is not set" if value == "n" else f"{name}={value}"
    return text[: match.start()] + replacement + text[match.end() :]


def _environment_block(platformio: str, environment: str) -> str:
    marker = f"[env:{environment}]"
    start = platformio.find(marker)
    if start < 0:
        fail(f"PlatformIO environment is missing: {environment}")
    next_section = platformio.find("\n[", start + len(marker))
    return platformio[start:] if next_section < 0 else platformio[start:next_section]


def _validate_environment_contract(platformio: str, spec: object) -> None:
    block = _environment_block(platformio, spec.environment)
    source_projection = (
        "pre:scripts/production_role_source_projection.py"
    )
    phase_hook = "pre:scripts/production_scons_phase.py"
    if (
        block.count(source_projection) != 1
        or block.count(phase_hook) != 1
        or block.index(source_projection) > block.index(phase_hook)
    ):
        fail(
            "PlatformIO production role source projection must occur "
            "exactly once before the production SCons phase"
        )
    required = {
        f"-DRANGELINK_OTA_IMAGE_ROLE={spec.image_role}",
        f"-DRANGELINK_OTA_WRITER_SCHEMA={spec.writer_schema}",
        f"-DRANGELINK_OTA_READABLE_SCHEMA_MASK=0x{spec.readable_schema_mask:x}",
        f"-DRANGELINK_OTA_FEATURE_MASK={spec.feature_mask}",
    }
    missing = sorted(value for value in required if value not in block)
    if missing:
        fail(f"PlatformIO role contract mismatch: missing {missing}")
    common_required = {
        f"-DRANGELINK_OTA_READER_ABI={spec.reader_abi}",
        f"-DRANGELINK_OTA_JOURNAL_ABI={spec.journal_abi}",
        f"-DRANGELINK_OTA_AUTHORITY_ABI={spec.authority_abi}",
    }
    common_missing = sorted(
        value for value in common_required if platformio.count(value) != 1
    )
    if common_missing:
        fail(f"PlatformIO common contract mismatch: {common_missing}")


def _bind_project_version(platformio: str, environment: str, software_version: int) -> str:
    """Bind ESP-IDF's app descriptor version to the canonical release spec.

    The pioarduino adapter forwards ``board_build.cmake_extra_args`` directly
    to the initial CMake configure.  Accepting an existing value would create
    two authorities for ``PROJECT_VER`` (and Click/CMake last-value semantics
    would make the winner ordering-dependent), so production configuration
    rejects every pre-existing spelling before inserting one exact value into
    the selected environment.
    """

    option_pattern = r"^[ \t]*board_build\.cmake_extra_args[ \t]*="
    if re.search(option_pattern, platformio, flags=re.MULTILINE | re.IGNORECASE):
        fail(
            "PlatformIO board_build.cmake_extra_args must be absent before "
            "release-spec project-version binding"
        )
    if not _is_plain_int(software_version) or software_version <= 0:
        fail("release-spec project version is not a positive canonical integer")
    marker = f"[env:{environment}]"
    marker_pattern = rf"^{re.escape(marker)}[ \t]*$"
    matches = list(re.finditer(marker_pattern, platformio, flags=re.MULTILINE))
    if len(matches) != 1:
        fail(
            "selected PlatformIO environment must occur exactly once for "
            "project-version binding"
        )
    match = matches[0]
    insertion = (
        marker
        + "\nboard_build.cmake_extra_args = "
        + f"-DPROJECT_VER={software_version}"
    )
    return platformio[: match.start()] + insertion + platformio[match.end() :]


def _production_only_platformio(platformio: str, environment: str) -> str:
    """Keep the production family; no dormant test environment enters evidence."""
    allowed = {
        "env:rangelink_production", "env:rangelink_production_rescue",
        "env:rangelink_production_v5",
    }
    sections = list(re.finditer(r"^\[([^\]\r\n]+)\][ \t]*$", platformio, re.MULTILINE))
    if not sections:
        fail("PlatformIO config has no sections")
    parts = [platformio[:sections[0].start()]]
    for index, section in enumerate(sections):
        name = section.group(1)
        end = sections[index + 1].start() if index + 1 < len(sections) else len(platformio)
        if not name.startswith("env:") or name in allowed:
            parts.append(platformio[section.start():end])
    generated = _replace_one(
        r"^[ \t]*default_envs[ \t]*=[^\r\n]+$",
        f"default_envs = {environment}", "".join(parts),
        "production default environment",
    )
    # Fail at configuration time, before expensive compilation, if a common
    # section or one of the retained roles still introduces a test macro.
    _forbid_test_macros(generated.encode("utf-8"), "production PlatformIO preflight")
    return generated


def configure_build_inputs(
    release_spec: Path,
    expected_environment: str,
    base_platformio: Path,
    base_sdkconfig: Path,
    isolated_build_root: Path,
    output_platformio: Path,
    output_sdkconfig: Path,
    output_product_trust_anchor_header: Path,
) -> tuple[str, int, int]:
    try:
        spec, _ = parse_release_spec(release_spec)
    except OtaReleaseError as error:
        fail(str(error))
    if spec.environment != expected_environment:
        fail(
            "release spec environment does not match the selected production build "
            f"({spec.environment} != {expected_environment})"
        )
    if spec.secure_version != spec.source_secure_version:
        fail(
            "Phase-2 production builds cannot advance the eFuse secure "
            "version floor; an approved forward-only rescue transaction is required"
        )
    platformio = _read_regular(base_platformio, "PlatformIO config", 256 * 1024).decode(
        "utf-8"
    )
    platformio = _production_only_platformio(platformio, spec.environment)
    sdkconfig = _read_regular(
        base_sdkconfig, "tracked production sdkconfig defaults", 1024 * 1024
    ).decode("utf-8")
    build_root = _validate_isolated_build_root(
        isolated_build_root, require_empty=True
    )
    _validate_environment_contract(platformio, spec)
    platformio = _bind_project_version(
        platformio, spec.environment, spec.software_version
    )

    trust_header_path = output_product_trust_anchor_header.resolve(strict=False)
    trust_header_parent = trust_header_path.parent
    if trust_header_parent != output_platformio.resolve(strict=False).parent:
        fail("generated trust-anchor header must share the private build-input directory")
    contract_marker = (
        "[rangelink_production_contract]\n"
        "build_flags =\n"
        "    ${env.build_flags}\n"
    )
    if platformio.count(contract_marker) != 1:
        fail("PlatformIO production contract build-flags marker is missing or duplicated")
    platformio = platformio.replace(
        contract_marker,
        contract_marker + f'    -I"{trust_header_parent}"\n',
        1,
    )

    platformio = _replace_one(
        r"^[ \t]*-DRANGELINK_OTA_SOFTWARE_VERSION=[^\r\n]+$",
        f"    -DRANGELINK_OTA_SOFTWARE_VERSION={spec.software_version}ULL",
        platformio,
        "RLIC software-version macro",
    )
    platformio = _replace_one(
        r"^[ \t]*-DRANGELINK_OTA_SECURE_VERSION=[^\r\n]+$",
        f"    -DRANGELINK_OTA_SECURE_VERSION={spec.secure_version}",
        platformio,
        "RLIC secure-version macro",
    )
    required_sdkconfig = (
        ("CONFIG_ARDUINO_LOOP_STACK_SIZE", "16384", False),
        ("CONFIG_APP_PROJECT_VER_FROM_CONFIG", "y", False),
        (
            "CONFIG_APP_PROJECT_VER",
            f'"{spec.software_version}"',
            True,
        ),
        (
            "CONFIG_BOOTLOADER_PROJECT_VER",
            str(spec.software_version),
            True,
        ),
        ("CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK", "y", False),
        ("CONFIG_BOOTLOADER_APP_SECURE_VERSION", str(spec.secure_version), True),
        ("CONFIG_APP_ANTI_ROLLBACK", "y", False),
        ("CONFIG_APP_SECURE_VERSION", str(spec.secure_version), True),
        ("CONFIG_SECURE_SIGNED_APPS", "y", False),
        ("CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES", "n", False),
        ("CONFIG_SECURE_DISABLE_ROM_DL_MODE", "n", False),
        ("CONFIG_SECURE_INSECURE_ALLOW_DL_MODE", "y", False),
        ("CONFIG_MBEDTLS_SSL_KEYING_MATERIAL_EXPORT", "y", False),
        ("CONFIG_MBEDTLS_DYNAMIC_BUFFER", "y", False),
        ("CONFIG_SPIRAM", "y", False),
        ("CONFIG_SPIRAM_MODE_QUAD", "y", False),
        ("CONFIG_SPIRAM_TYPE_AUTO", "y", False),
        ("CONFIG_SPIRAM_SPEED_40M", "y", False),
        ("CONFIG_SPIRAM_BOOT_INIT", "y", False),
        ("CONFIG_SPIRAM_MEMTEST", "y", False),
        ("CONFIG_SPIRAM_USE_CAPS_ALLOC", "y", False),
        ("CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP", "y", False),
        ("CONFIG_SPIRAM_IGNORE_NOTFOUND", "n", False),
        ("CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY", "n", False),
        ("CONFIG_SPIRAM_ALLOW_NOINIT_SEG_EXTERNAL_MEMORY", "n", False),
        ("CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC", "y", False),
        ("CONFIG_ESP_WIFI_STATIC_TX_BUFFER", "y", False),
        ("CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER", "n", False),
        ("CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM", "4", False),
        ("CONFIG_ESP_WIFI_CACHE_TX_BUFFER_NUM", "8", False),
        ("CONFIG_BT_ACL_CONNECTIONS", "2", False),
        ("CONFIG_BT_SMP_MAX_BONDS", "8", False),
        ("CONFIG_BT_ALARM_MAX_NUM", "16", False),
        ("CONFIG_BT_BLE_DYNAMIC_ENV_MEMORY", "y", False),
        ("CONFIG_MDNS_TASK_STACK_SIZE", "3072", False),
    )
    for name, value, release_value in required_sdkconfig:
        sdkconfig = _set_sdkconfig_default(
            sdkconfig,
            name,
            value,
            label=f"production sdkconfig contract {name}",
            release_value=release_value,
        )

    sdkconfig_path = output_sdkconfig.resolve(strict=False)
    sdk_path_pattern = (
        r"^[ \t]*board_build\.esp-idf\.sdkconfig_path[ \t]*=[^\r\n]+$"
    )
    platformio, sdk_path_count = re.subn(
        sdk_path_pattern,
        f"board_build.esp-idf.sdkconfig_path = {sdkconfig_path}",
        platformio,
        flags=re.MULTILINE,
    )
    if sdk_path_count != 3:
        fail(
            "all three production role environments must share exactly three "
            f"sdkconfig_path declarations (found {sdk_path_count})"
        )
    build_dir_pattern = r"^[ \t]*build_dir[ \t]*=[^\r\n]+$"
    build_dir_count = len(re.findall(build_dir_pattern, platformio, flags=re.MULTILINE))
    if build_dir_count > 1:
        fail("PlatformIO build_dir must occur at most once")
    if build_dir_count == 1:
        platformio = re.sub(
            build_dir_pattern,
            f"build_dir = {build_root}",
            platformio,
            count=1,
            flags=re.MULTILINE,
        )
    else:
        platformio, platform_section_count = re.subn(
            r"^\[platformio\][ \t]*$",
            f"[platformio]\nbuild_dir = {build_root}",
            platformio,
            count=1,
            flags=re.MULTILINE,
        )
        if platform_section_count != 1:
            fail("PlatformIO config must contain exactly one [platformio] section")
    _write_private(output_sdkconfig, sdkconfig.encode("utf-8"))
    _write_private(
        output_product_trust_anchor_header,
        generated_product_trust_anchor_header(
            spec.product_trust_anchor, spec.factory_identity_authority
        ),
    )
    _write_private(output_platformio, platformio.encode("utf-8"))
    return spec.environment, spec.software_version, spec.secure_version


def _git_output(repository: Path, arguments: list[str], label: str) -> bytes:
    git = shutil.which("git")
    if git is None:
        fail("git is required to capture production source state")
    return _run_checked(
        [git, "-C", str(repository), *arguments], label, maximum=16 * 1024 * 1024
    )


def _git_source_date_epoch(repository: Path, git_head: str) -> str:
    """Derive SOURCE_DATE_EPOCH from the already-bound Git commit.

    This value is captured before SCons runs and becomes part of the outer build
    context hash.  A phase contract therefore cannot authorize a different epoch
    merely by repeating it in childEnvironment and the terminal trace.
    """

    if (
        len(git_head) not in (40, 64)
        or any(character not in "0123456789abcdef" for character in git_head)
    ):
        fail("git HEAD is not canonical lowercase hex")
    value = _git_output(
        repository,
        ["show", "-s", "--no-show-signature", "--format=%ct", f"{git_head}^{{commit}}"],
        "git commit timestamp",
    )
    try:
        epoch = value.decode("ascii").strip()
    except UnicodeError as error:
        fail(f"git commit timestamp is not ASCII: {error}")
    if re.fullmatch(r"[1-9][0-9]{0,11}", epoch) is None:
        fail("git commit timestamp is not a canonical SOURCE_DATE_EPOCH")
    return epoch


def _decode_git_paths(value: bytes, label: str) -> list[str]:
    paths: list[str] = []
    for encoded in value.split(b"\x00"):
        if not encoded:
            continue
        try:
            path = encoded.decode("utf-8")
        except UnicodeError as error:
            fail(f"{label} contains a non-UTF-8 path: {error}")
        candidate = Path(path)
        if candidate.is_absolute() or ".." in candidate.parts or path != candidate.as_posix():
            fail(f"{label} contains an unsafe path")
        paths.append(path)
    if len(paths) != len(set(paths)):
        fail(f"{label} paths are not unique")
    return sorted(paths)


def _safe_relative_path(value: str, label: str) -> str:
    candidate = Path(value)
    if (
        not value
        or candidate.is_absolute()
        or ".." in candidate.parts
        or value != candidate.as_posix()
    ):
        fail(f"{label} contains an unsafe path")
    return value


def _walk_regular_files(root: Path, relative_root: str, label: str) -> list[str]:
    base = root / relative_root
    if base.is_symlink():
        fail(f"{label} root must not be a symlink")
    try:
        base = base.resolve(strict=True)
    except OSError as error:
        fail(f"{label} root is missing: {error}")
    if not base.is_dir():
        fail(f"{label} root must be a directory")
    paths: list[str] = []
    for directory, names, filenames in os.walk(base, topdown=True, followlinks=False):
        directory_path = Path(directory)
        names.sort()
        filenames.sort()
        for name in list(names):
            child = directory_path / name
            if child.is_symlink():
                fail(f"{label} contains a directory symlink")
        for name in filenames:
            child = directory_path / name
            if child.is_symlink() or not child.is_file():
                fail(f"{label} contains a non-regular file")
            relative = child.relative_to(root).as_posix()
            paths.append(_safe_relative_path(relative, label))
    if len(paths) != len(set(paths)):
        fail(f"{label} paths are not unique")
    if not paths:
        fail(f"{label} is empty")
    return sorted(paths)


def _nested_git_files(repository_root: Path) -> tuple[list[str], str]:
    nested = repository_root / MAKERFABS_REPOSITORY
    if nested.is_symlink():
        fail("Makerfabs dependency root must not be a symlink")
    try:
        nested = nested.resolve(strict=True)
    except OSError as error:
        fail(f"Makerfabs dependency is missing: {error}")
    revision = _git_output(nested, ["rev-parse", "HEAD"], "Makerfabs revision").decode(
        "ascii"
    ).strip()
    if revision != MAKERFABS_REVISION:
        fail(
            "Makerfabs dependency revision is not the production pin "
            f"({revision} != {MAKERFABS_REVISION})"
        )
    nested_root = Path(
        _git_output(nested, ["rev-parse", "--show-toplevel"], "Makerfabs git root")
        .decode("utf-8")
        .strip()
    ).resolve(strict=True)
    if nested_root != nested:
        fail("Makerfabs dependency path is not its nested git root")
    status = _git_output(
        nested,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        "Makerfabs dirty-tree status",
    )
    if status:
        fail("Makerfabs dependency must be a clean pinned nested git tree")
    relative_files = _decode_git_paths(
        _git_output(
            nested,
            ["ls-files", "-z", "--", "Dw3000"],
            "Makerfabs tracked file list",
        ),
        "Makerfabs tracked file list",
    )
    missing = _decode_git_paths(
        _git_output(
            nested,
            ["ls-files", "--deleted", "-z", "--", "Dw3000"],
            "Makerfabs missing files",
        ),
        "Makerfabs missing files",
    )
    if missing or not relative_files:
        fail("Makerfabs dependency has missing tracked files or is empty")
    files = [f"{MAKERFABS_REPOSITORY}/{relative}" for relative in relative_files]
    return files, revision


def _managed_component_lock_hashes(value: bytes) -> dict[str, str]:
    try:
        text = value.decode("utf-8")
    except UnicodeError as error:
        fail(f"production dependency lock is not UTF-8: {error}")
    hashes: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        name_match = re.fullmatch(r"  ([A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+):", line)
        if name_match:
            current = name_match.group(1)
            continue
        hash_match = re.fullmatch(r"    component_hash: ([0-9a-f]{64})", line)
        if hash_match and current is not None:
            directory = current.replace("/", "__")
            if directory in hashes:
                fail("production dependency lock contains duplicate component hashes")
            hashes[directory] = hash_match.group(1)
            current = None
    if not hashes:
        fail("production dependency lock contains no managed component hashes")
    return hashes


def _validate_managed_components(repository_root: Path, package_lock_value: bytes) -> None:
    managed_root = repository_root / MANAGED_COMPONENTS
    expected_hashes = _managed_component_lock_hashes(package_lock_value)
    actual_directories = {
        path.name
        for path in managed_root.iterdir()
        if path.is_dir() and not path.is_symlink()
    }
    if actual_directories != set(expected_hashes):
        fail(
            "captured managed-component directories do not exactly match "
            "dependencies.lock"
        )
    for directory_name in sorted(actual_directories):
        component = managed_root / directory_name
        stored_hash = _read_source_regular(
            component / ".component_hash",
            f"managed component {directory_name} hash",
            256,
        ).decode("ascii").strip()
        if stored_hash != expected_hashes[directory_name]:
            fail(f"managed component {directory_name} does not match dependencies.lock")
        checksums_value = _read_source_regular(
            component / "CHECKSUMS.json",
            f"managed component {directory_name} checksums",
            16 * 1024 * 1024,
        )
        try:
            checksums = _decode_json_object(
                checksums_value, f"managed component {directory_name} checksums"
            )
        except OtaReleaseError as error:
            fail(str(error))
        if set(checksums) != {"algorithm", "created_at", "files", "version"} or (
            checksums.get("algorithm") != "sha256"
            or checksums.get("version") != "1.0"
            or not isinstance(checksums.get("created_at"), str)
        ):
            fail(f"managed component {directory_name} checksum schema is invalid")
        checksum_records = checksums.get("files")
        if not isinstance(checksum_records, list) or not checksum_records:
            fail(f"managed component {directory_name} checksum list is invalid")
        calculated_component_hash = hashlib.sha256()
        expected_files = {".component_hash", "CHECKSUMS.json"}
        previous = ""
        for checksum_record in sorted(
            checksum_records,
            key=lambda record: record.get("path", "") if isinstance(record, dict) else "",
        ):
            if not isinstance(checksum_record, dict) or set(checksum_record) != {
                "hash",
                "path",
                "size",
            }:
                fail(f"managed component {directory_name} checksum record is invalid")
            relative = checksum_record.get("path")
            if not isinstance(relative, str):
                fail(f"managed component {directory_name} checksum path is invalid")
            _safe_relative_path(relative, f"managed component {directory_name}")
            if relative <= previous:
                fail(f"managed component {directory_name} checksum paths are not unique")
            previous = relative
            size = _require_uint(
                checksum_record.get("size"),
                f"managed component {directory_name}/{relative}.size",
            )
            expected_digest = _require_sha256(
                checksum_record.get("hash"),
                f"managed component {directory_name}/{relative}.hash",
            )
            contents = _read_source_regular(
                component / relative,
                f"managed component {directory_name}/{relative}",
                64 * 1024 * 1024,
            )
            if len(contents) != size or hashlib.sha256(contents).hexdigest() != expected_digest:
                fail(f"managed component {directory_name}/{relative} checksum mismatch")
            expected_files.add(relative)
            calculated_component_hash.update(relative.encode("utf-8"))
            calculated_component_hash.update(expected_digest.encode("ascii"))
        actual_files = {
            path.relative_to(component).as_posix()
            for path in component.rglob("*")
            if path.is_file() and not path.is_symlink()
        }
        if actual_files != expected_files:
            fail(f"managed component {directory_name} file allowlist mismatch")
        if calculated_component_hash.hexdigest() != stored_hash:
            fail(f"managed component {directory_name} content hash is invalid")


def _snapshot_write(path: Path, value: bytes, executable: bool) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        fail(f"source snapshot path already exists: {path.name}")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o500 if executable else 0o400,
    )
    try:
        cursor = 0
        while cursor < len(value):
            written = os.write(descriptor, value[cursor:])
            if written <= 0:
                fail(f"short write while creating source snapshot {path.name}")
            cursor += written
        os.fchmod(descriptor, 0o500 if executable else 0o400)
    finally:
        os.close(descriptor)


def _capture_file_records(
    root: Path,
    files: list[str],
    *,
    snapshot_root: Path | None,
) -> tuple[list[dict[str, object]], int]:
    records: list[dict[str, object]] = []
    total = 0
    for relative in files:
        _safe_relative_path(relative, "production source file list")
        path = root / relative
        value = _read_source_regular(
            path, f"source input {relative}", 64 * 1024 * 1024
        )
        status = path.stat()
        total += len(value)
        if total > SOURCE_TOTAL_LIMIT:
            fail("production source manifest exceeds the total size bound")
        executable = bool(stat.S_IMODE(status.st_mode) & 0o111)
        record = {
            "path": relative,
            "sha256": hashlib.sha256(value).hexdigest(),
            "size": len(value),
        }
        records.append(record)
        if snapshot_root is not None:
            _snapshot_write(snapshot_root / relative, value, executable)
    return records, total


def _dependency_record(
    name: str,
    path: str,
    records: list[dict[str, object]],
    **fields: object,
) -> dict[str, object]:
    prefix = f"{path}/"
    selected = [record for record in records if str(record["path"]).startswith(prefix)]
    if not selected:
        fail(f"{name} dependency record has no source files")
    return {
        "fileCount": len(selected),
        "name": name,
        "path": path,
        "totalSize": sum(int(record["size"]) for record in selected),
        "treeSha256": hashlib.sha256(canonical_json(selected)).hexdigest(),
        **fields,
    }


def _capture_source_manifest(
    repository: Path,
    *,
    snapshot_root: Path | None = None,
    package_lock_sha256: str,
    package_lock_value: bytes | None = None,
) -> tuple[dict[str, object], bytes, bytes, bool]:
    try:
        root = repository.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"repository root is missing: {error}")
    if not root.is_dir() or root != Path(
        _git_output(root, ["rev-parse", "--show-toplevel"], "git root")
        .decode("utf-8")
        .strip()
    ).resolve(strict=True):
        fail("repository root does not match git rev-parse")
    head = _git_output(root, ["rev-parse", "HEAD"], "git HEAD").decode("ascii").strip()
    if len(head) not in (40, 64) or any(
        character not in "0123456789abcdef" for character in head
    ):
        fail("git HEAD is not canonical lowercase hex")
    path_arguments = ["--", *SOURCE_SCOPES]
    repository_files = _decode_git_paths(
        _git_output(
            root,
            ["ls-files", "--cached", "--others", "--exclude-standard", "-z", *path_arguments],
            "git source file list",
        ),
        "git source file list",
    )
    missing = _decode_git_paths(
        _git_output(
            root,
            ["ls-files", "--deleted", "-z", *path_arguments],
            "git missing source list",
        ),
        "git missing source list",
    )
    if missing:
        fail(f"tracked production source inputs are missing: {missing}")
    if not repository_files:
        fail("production source manifest is empty")
    makerfabs_files, makerfabs_revision = _nested_git_files(root)
    if package_lock_value is not None:
        _validate_managed_components(root, package_lock_value)
    managed_files = _walk_regular_files(
        root, MANAGED_COMPONENTS, "ESP-IDF managed components"
    )
    files = sorted(set(repository_files + makerfabs_files + managed_files))
    if len(files) != len(repository_files) + len(makerfabs_files) + len(managed_files):
        fail("production source scopes overlap unexpectedly")
    records, _ = _capture_file_records(root, files, snapshot_root=snapshot_root)
    nested_dependencies = [
        _dependency_record(
            "makerfabs-dw3000",
            MAKERFABS_DEPENDENCY,
            records,
            revision=makerfabs_revision,
        ),
        _dependency_record(
            "esp-idf-managed-components",
            MANAGED_COMPONENTS,
            records,
            lockSha256=package_lock_sha256,
        ),
    ]
    manifest: dict[str, object] = {
        "files": records,
        "gitHead": head,
        "missingTracked": [],
        "nestedDependencies": nested_dependencies,
        "schema": SOURCE_MANIFEST_SCHEMA,
    }
    encoded = canonical_json(manifest)
    status = _git_output(
        root,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        "git dirty-tree status",
    )
    diff = _git_output(
        root,
        ["diff", "--binary", "--full-index", "HEAD", "--"],
        "git dirty-tree diff",
    )
    dirty_digest = hashlib.sha256(
        b"RangeLink/build-dirty-tree-v1\x00"
        + status
        + b"\x00"
        + diff
        + b"\x00"
        + encoded
    ).digest()
    ending_head = _git_output(root, ["rev-parse", "HEAD"], "git HEAD recheck").decode(
        "ascii"
    ).strip()
    ending_status = _git_output(
        root,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        "git dirty-tree status recheck",
    )
    ending_diff = _git_output(
        root,
        ["diff", "--binary", "--full-index", "HEAD", "--"],
        "git dirty-tree diff recheck",
    )
    if ending_head != head or ending_status != status or ending_diff != diff:
        fail("repository changed while source state was captured")
    ending_makerfabs_files, ending_revision = _nested_git_files(root)
    if ending_makerfabs_files != makerfabs_files or ending_revision != makerfabs_revision:
        fail("Makerfabs dependency changed while source state was captured")
    return manifest, encoded, dirty_digest, bool(status)


def _validate_snapshot_root(path: Path, *, require_empty: bool) -> Path:
    if path.is_symlink():
        fail("source snapshot root must not be a symlink")
    try:
        root = path.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"source snapshot root is missing: {error}")
    status = root.stat()
    allowed_modes = {0o700} if require_empty else {0o500, 0o700}
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) not in allowed_modes
        or _inside_repository(root)
    ):
        fail(
            "source snapshot root must be a current-user-owned mode-700 directory "
            "outside the repository"
        )
    if require_empty and any(root.iterdir()):
        fail("source snapshot root must be empty before source capture")
    return root


def _seal_source_snapshot(snapshot_root: Path) -> None:
    root = _validate_snapshot_root(snapshot_root, require_empty=False)
    directories = [path for path in root.rglob("*") if path.is_dir()]
    for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
        if directory.is_symlink():
            fail("source snapshot contains a directory symlink")
        os.chmod(directory, 0o500)
    os.chmod(root, 0o500)


def _populate_build_workspace(
    snapshot_root: Path,
    workspace_root: Path,
    manifest: dict[str, object],
) -> None:
    """Create the disposable project tree consumed by PlatformIO.

    The sealed source snapshot is the evidence authority and is never passed to
    PlatformIO.  ESP-IDF's component manager is allowed to operate only on this
    disposable copy; final validation rejects every mutation, addition,
    deletion, rename, and symlink in that copy.
    """

    snapshot = _validate_snapshot_root(snapshot_root, require_empty=False)
    workspace = _private_directory(
        workspace_root, "disposable build workspace", require_empty=True
    )
    records = manifest.get("files")
    if not isinstance(records, list) or not records:
        fail("source manifest cannot populate an empty build workspace")
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size"}:
            fail("source manifest contains an invalid workspace record")
        relative = record.get("path")
        if not isinstance(relative, str):
            fail("source manifest workspace path is invalid")
        _safe_relative_path(relative, "source manifest workspace")
        source = snapshot / relative
        source_status = source.stat()
        value = _read_source_regular(
            source, f"sealed workspace input {relative}", 64 * 1024 * 1024
        )
        if (
            len(value) != record.get("size")
            or hashlib.sha256(value).hexdigest() != record.get("sha256")
        ):
            fail(f"sealed workspace input differs from its manifest: {relative}")
        destination = workspace / relative
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = 0o700 if stat.S_IMODE(source_status.st_mode) & 0o111 else 0o600
        descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            mode,
        )
        try:
            cursor = 0
            while cursor < len(value):
                written = os.write(descriptor, value[cursor:])
                if written <= 0:
                    fail(f"short write while creating build workspace {relative}")
                cursor += written
            os.fchmod(descriptor, mode)
        finally:
            os.close(descriptor)


def _validate_workspace_identity(
    context: dict[str, object], build_workspace_root: Path
) -> Path:
    workspace = _private_directory(
        build_workspace_root, "disposable build workspace", require_empty=False
    )
    _validate_directory_identity(
        context, "buildWorkspace", workspace, "disposable build workspace"
    )
    return workspace


def _validate_source_manifest_structure(
    manifest: dict[str, object], *, package_lock_sha256: str
) -> None:
    if set(manifest) != {
        "files",
        "gitHead",
        "missingTracked",
        "nestedDependencies",
        "schema",
    }:
        fail("source input manifest key allowlist mismatch")
    if (
        not _is_plain_int(manifest.get("schema"))
        or manifest["schema"] != SOURCE_MANIFEST_SCHEMA
        or manifest.get("missingTracked") != []
    ):
        fail("source input manifest schema or missing-file record is invalid")
    head = manifest.get("gitHead")
    if (
        not isinstance(head, str)
        or len(head) not in (40, 64)
        or any(character not in "0123456789abcdef" for character in head)
    ):
        fail("source input manifest git HEAD is invalid")
    records = manifest.get("files")
    if not isinstance(records, list) or not records:
        fail("source input manifest file list is invalid")
    previous = ""
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size"}:
            fail("source input manifest contains an invalid file record")
        relative = record.get("path")
        if not isinstance(relative, str):
            fail("source input manifest contains a non-string path")
        _safe_relative_path(relative, "source input manifest")
        if relative <= previous:
            fail("source input manifest file paths must be unique and sorted")
        previous = relative
        _require_uint(record.get("size"), f"source input {relative}.size")
        _require_sha256(record.get("sha256"), f"source input {relative}.sha256")
    dependencies = manifest.get("nestedDependencies")
    if not isinstance(dependencies, list) or len(dependencies) != 2:
        fail("source input manifest dependency allowlist is invalid")
    expected = [
        _dependency_record(
            "makerfabs-dw3000",
            MAKERFABS_DEPENDENCY,
            records,
            revision=MAKERFABS_REVISION,
        ),
        _dependency_record(
            "esp-idf-managed-components",
            MANAGED_COMPONENTS,
            records,
            lockSha256=package_lock_sha256,
        ),
    ]
    if dependencies != expected:
        fail("source input manifest dependency records are invalid")


def _verify_source_snapshot(
    snapshot_root: Path,
    manifest: dict[str, object],
    *,
    package_lock_sha256: str,
) -> None:
    root = _validate_snapshot_root(snapshot_root, require_empty=False)
    _validate_source_manifest_structure(
        manifest, package_lock_sha256=package_lock_sha256
    )
    expected_records = manifest.get("files")
    if not isinstance(expected_records, list) or not expected_records:
        fail("source snapshot manifest file list is invalid")
    expected: dict[str, dict[str, object]] = {}
    for record in expected_records:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size"}:
            fail("source snapshot manifest contains an invalid file record")
        relative = record.get("path")
        if not isinstance(relative, str):
            fail("source snapshot manifest contains a non-string path")
        _safe_relative_path(relative, "source snapshot manifest")
        if relative in expected:
            fail("source snapshot manifest contains a duplicate path")
        _require_uint(record.get("size"), f"source snapshot {relative}.size")
        _require_sha256(record.get("sha256"), f"source snapshot {relative}.sha256")
        expected[relative] = record
    actual = _walk_regular_files(root, ".", "source snapshot")
    normalized_actual = [
        Path(relative).relative_to(".").as_posix() if relative.startswith("./") else relative
        for relative in actual
    ]
    if set(normalized_actual) != set(expected):
        fail("source snapshot file allowlist changed after capture")
    for relative, record in expected.items():
        path = root / relative
        status = path.stat()
        if status.st_uid != os.getuid() or stat.S_IMODE(status.st_mode) & 0o222:
            fail(f"source snapshot file is writable or has the wrong owner: {relative}")
        value = _read_source_regular(
            path, f"source snapshot {relative}", 64 * 1024 * 1024
        )
        if len(value) != record["size"] or hashlib.sha256(value).hexdigest() != record["sha256"]:
            fail(f"source snapshot content changed after capture: {relative}")


def _hash_regular_file(path: Path, label: str) -> tuple[str, int, int]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        fail(f"{label} cannot be opened safely: {error}")
    try:
        before = os.fstat(descriptor)
        mode = stat.S_IMODE(before.st_mode)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid not in (0, os.getuid())
            or before.st_size < 0
            or before.st_size > TOOLCHAIN_COMPONENT_LIMIT
        ):
            fail(f"{label} is not a trusted regular file")
        digest = hashlib.sha256()
        length = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            length += len(chunk)
            if length > TOOLCHAIN_COMPONENT_LIMIT:
                fail(f"{label} exceeds the component size bound")
        after = os.fstat(descriptor)
        if (
            length != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            fail(f"{label} changed while it was hashed")
        return digest.hexdigest(), length, mode
    finally:
        os.close(descriptor)


def _require_empty_regular_file(path: Path, label: str) -> None:
    digest, size, mode = _hash_regular_file(path, label)
    if (
        size != 0
        or digest != hashlib.sha256(b"").hexdigest()
        or mode & 0o022
    ):
        fail(f"{label} is not the exact protected empty regular file")


def _toolchain_component_record(
    core_root: Path,
    name: str,
    relative: str,
    *,
    ignore_python_cache: bool = False,
) -> dict[str, object]:
    _safe_relative_path(relative, f"toolchain component {name}")
    path = core_root / relative
    if path.is_symlink():
        fail(f"toolchain component root must not be a symlink: {name}")
    try:
        path = path.resolve(strict=True)
    except OSError as error:
        fail(f"toolchain component is missing ({name}): {error}")
    if path != core_root and core_root not in path.parents:
        fail(f"toolchain component escapes the PlatformIO core: {name}")
    entries: list[dict[str, object]] = []
    total = 0
    if path.is_file():
        candidates = [path]
    elif path.is_dir():
        candidates = sorted(path.rglob("*"), key=lambda item: item.relative_to(path).as_posix())
    else:
        fail(f"toolchain component is not a regular file or directory: {name}")
    for candidate in candidates:
        relative_candidate = candidate.relative_to(path).as_posix() if path.is_dir() else "."
        if candidate.name == ".lock":
            continue
        if candidate.is_symlink():
            target = os.readlink(candidate)
            resolved = candidate.resolve(strict=True)
            entry: dict[str, object] = {
                "mode": stat.S_IMODE(candidate.lstat().st_mode),
                "path": relative_candidate,
                "target": target,
                "type": "symlink",
            }
            if resolved != core_root and core_root not in resolved.parents:
                if not (
                    ignore_python_cache
                    and candidate.parent.name == "bin"
                    and candidate.name.startswith("python")
                ):
                    fail(
                        "toolchain symlink escapes the PlatformIO core: "
                        f"{name}/{relative_candidate}"
                    )
                digest, size, resolved_mode = _hash_regular_file(
                    resolved,
                    f"resolved Python runtime {name}/{relative_candidate}",
                )
                entry.update(
                    {
                        "resolvedMode": resolved_mode,
                        "resolvedSha256": digest,
                        "resolvedSize": size,
                    }
                )
            entries.append(entry)
            continue
        if candidate.is_dir():
            mode = stat.S_IMODE(candidate.stat().st_mode)
            if candidate.stat().st_uid not in (0, os.getuid()):
                fail(f"toolchain directory has the wrong owner: {name}")
            continue
        digest, size, mode = _hash_regular_file(
            candidate, f"toolchain component {name}/{relative_candidate}"
        )
        total += size
        if total > TOOLCHAIN_COMPONENT_LIMIT:
            fail(f"toolchain component exceeds the total size bound: {name}")
        entries.append(
            {
                "mode": mode,
                "path": relative_candidate,
                "sha256": digest,
                "size": size,
                "type": "file",
            }
        )
    if not entries:
        fail(f"toolchain component contains no auditable files: {name}")
    return {
        "fileCount": sum(1 for entry in entries if entry["type"] == "file"),
        "name": name,
        "path": relative,
        "totalSize": total,
        "treeSha256": hashlib.sha256(canonical_json(entries)).hexdigest(),
    }


def _capture_toolchain_manifest(core_directory: Path) -> tuple[dict[str, object], bytes]:
    if core_directory.is_symlink():
        fail("PlatformIO core directory must not be a symlink")
    try:
        core = core_directory.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"PlatformIO core directory is missing: {error}")
    core_status = core.stat()
    if (
        not core.is_dir()
        or core_status.st_uid != os.getuid()
        or stat.S_IMODE(core_status.st_mode) & 0o022
        or _inside_repository(core)
    ):
        fail("PlatformIO core must be a trusted non-writable directory outside the repository")
    components = [
        _toolchain_component_record(core, "platform:espressif32", "platforms/espressif32"),
        _toolchain_component_record(
            core, "platformio-environment", "penv", ignore_python_cache=True
        ),
    ]
    components.extend(
        _toolchain_component_record(core, f"package:{name}", f"packages/{name}")
        for name in TOOLCHAIN_PACKAGES
    )
    manifest: dict[str, object] = {
        "components": components,
        "schema": TOOLCHAIN_MANIFEST_SCHEMA,
    }
    return manifest, canonical_json(manifest)


def _tool_version(executable: Path) -> str:
    value = _run_checked([str(executable), "--version"], "PlatformIO version").decode(
        "utf-8"
    ).strip()
    if (
        not 1 <= len(value) <= 256
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
    ):
        fail("PlatformIO version output is invalid")
    return value


def capture_build_context(
    repository_root: Path,
    isolated_build_root: Path,
    source_snapshot_root: Path,
    build_workspace_root: Path,
    platformio_executable: Path,
    platformio_core_dir: Path,
    package_lock: Path,
    source_manifest_output: Path,
    toolchain_manifest_output: Path,
    context_output: Path,
) -> dict[str, object]:
    root = _validate_isolated_build_root(isolated_build_root, require_empty=True)
    snapshot = _validate_snapshot_root(source_snapshot_root, require_empty=True)
    workspace = _private_directory(
        build_workspace_root, "disposable build workspace", require_empty=True
    )
    pio = _resolve_executable(platformio_executable, "PlatformIO executable")
    core = platformio_core_dir.expanduser().resolve(strict=True)
    expected_pio = (core / "penv/bin/pio").resolve(strict=True)
    if pio != expected_pio:
        fail("PlatformIO executable must be the launcher inside the audited core")
    package_lock_value = _read_regular(
        package_lock, "production dependency lock", 16 * 1024 * 1024
    )
    package_lock_sha256 = hashlib.sha256(package_lock_value).hexdigest()
    manifest, manifest_bytes, dirty_digest, dirty = _capture_source_manifest(
        repository_root,
        snapshot_root=snapshot,
        package_lock_sha256=package_lock_sha256,
        package_lock_value=package_lock_value,
    )
    ending_manifest, ending_manifest_bytes, ending_dirty_digest, ending_dirty = (
        _capture_source_manifest(
            repository_root,
            snapshot_root=None,
            package_lock_sha256=package_lock_sha256,
            package_lock_value=package_lock_value,
        )
    )
    if (
        ending_manifest_bytes != manifest_bytes
        or ending_dirty_digest != dirty_digest
        or ending_dirty != dirty
    ):
        fail("production source inputs changed while the source snapshot was created")
    _seal_source_snapshot(snapshot)
    _verify_source_snapshot(
        snapshot,
        ending_manifest,
        package_lock_sha256=package_lock_sha256,
    )
    _populate_build_workspace(snapshot, workspace, ending_manifest)
    _, toolchain_manifest_bytes = _capture_toolchain_manifest(core)
    invocation = {
        "nonce": secrets.token_hex(32),
        "producerVersion": BUILD_EVIDENCE_PRODUCER,
        "startedAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    source = {
        "dirtyTreeSha256": dirty_digest.hex(),
        "gitHead": manifest["gitHead"],
        "inputManifestSha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "sourceDateEpoch": _git_source_date_epoch(
            repository_root, str(manifest["gitHead"])
        ),
    }
    context: dict[str, object] = {
        "buildRootPolicy": (
            BUILD_ROOT_POLICY_WORKING_TREE if dirty else BUILD_ROOT_POLICY_CLEAN
        ),
        "buildRoot": {
            "device": root.stat().st_dev,
            "inode": root.stat().st_ino,
            "pathSha256": hashlib.sha256(os.fsencode(root)).hexdigest(),
        },
        "buildWorkspace": _directory_identity(workspace),
        "sourceSnapshot": {
            "device": snapshot.stat().st_dev,
            "inode": snapshot.stat().st_ino,
            "pathSha256": hashlib.sha256(os.fsencode(snapshot)).hexdigest(),
        },
        "invocation": invocation,
        "producerVersion": BUILD_EVIDENCE_PRODUCER,
        "schema": BUILD_CONTEXT_SCHEMA,
        "source": source,
        "toolchain": {
            "builderImageDigest": TOOLCHAIN_LOCAL_BUILDER_IMAGE,
            "executionPolicy": TOOLCHAIN_POLICY_LOCAL_AUDIT,
            "packageLockSha256": package_lock_sha256,
            "platformioVersion": _tool_version(pio),
            "pythonVersion": f"Python {platform.python_version()}",
            "resolvedPackagesSha256": hashlib.sha256(
                toolchain_manifest_bytes
            ).hexdigest(),
        },
    }
    _write_private(source_manifest_output, manifest_bytes)
    _write_private(toolchain_manifest_output, toolchain_manifest_bytes)
    _write_private(context_output, canonical_json(context))
    return context


def _exact_descriptor_bytes(image: bytes, expected: dict[str, object]) -> bytes:
    matches: list[bytes] = []
    cursor = 0
    while True:
        offset = image.find(RLIC_MAGIC, cursor)
        if offset < 0:
            break
        if offset + RLIC_BYTES <= len(image):
            candidate = image[offset : offset + RLIC_BYTES]
            try:
                decoded = decode_rlic(candidate)
            except OtaReleaseError:
                pass
            else:
                if decoded == expected:
                    matches.append(candidate)
        cursor = offset + 1
    if len(matches) != 1:
        fail("could not resolve the exact single build descriptor bytes")
    return matches[0]


def _load_and_verify_context(
    *,
    context_path: Path,
    source_manifest_path: Path,
    toolchain_manifest_path: Path,
    source_snapshot_root: Path,
    build_workspace_root: Path,
    isolated_build_root: Path,
    platformio_executable: Path,
    platformio_core_dir: Path,
    package_lock: Path,
) -> tuple[dict[str, object], bytes, bytes]:
    context, _ = _read_json(context_path, "production build context", 128 * 1024)
    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    _validate_build_root_record(context, root)
    snapshot = _validate_snapshot_root(source_snapshot_root, require_empty=False)
    workspace = _validate_workspace_identity(context, build_workspace_root)
    source_snapshot = context.get("sourceSnapshot")
    expected_snapshot = {
        "device": snapshot.stat().st_dev,
        "inode": snapshot.stat().st_ino,
        "pathSha256": hashlib.sha256(os.fsencode(snapshot)).hexdigest(),
    }
    if not isinstance(source_snapshot, dict) or set(source_snapshot) != set(
        expected_snapshot
    ):
        fail("production source snapshot context is invalid")
    if (
        _require_uint(source_snapshot.get("device"), "sourceSnapshot.device")
        != expected_snapshot["device"]
        or _require_uint(source_snapshot.get("inode"), "sourceSnapshot.inode")
        != expected_snapshot["inode"]
        or _require_sha256(
            source_snapshot.get("pathSha256"), "sourceSnapshot.pathSha256"
        )
        != expected_snapshot["pathSha256"]
    ):
        fail("production source snapshot root changed after invocation capture")

    invocation = context.get("invocation")
    if not isinstance(invocation, dict) or set(invocation) != {
        "nonce",
        "producerVersion",
        "startedAtUtc",
    }:
        fail("production build invocation record is invalid")
    nonce = invocation.get("nonce")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(character not in "0123456789abcdef" for character in nonce)
        or invocation.get("producerVersion") != BUILD_EVIDENCE_PRODUCER
    ):
        fail("production build invocation nonce or producer is invalid")
    started = invocation.get("startedAtUtc")
    if not isinstance(started, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", started
    ):
        fail("production build invocation timestamp is invalid")
    try:
        if datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ").strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ) != started:
            fail("production build invocation timestamp is noncanonical")
    except ValueError:
        fail("production build invocation timestamp is invalid")

    supplied_manifest, supplied_manifest_bytes = _read_json(
        source_manifest_path, "source input manifest", 16 * 1024 * 1024
    )
    package_lock_value = _read_regular(
        package_lock, "production dependency lock", 16 * 1024 * 1024
    )
    package_lock_sha256 = hashlib.sha256(package_lock_value).hexdigest()
    _verify_source_snapshot(
        snapshot,
        supplied_manifest,
        package_lock_sha256=package_lock_sha256,
    )
    source = context.get("source")
    expected_source = {
        "dirtyTreeSha256": source.get("dirtyTreeSha256") if isinstance(source, dict) else None,
        "gitHead": supplied_manifest["gitHead"],
        "inputManifestSha256": hashlib.sha256(supplied_manifest_bytes).hexdigest(),
        "sourceDateEpoch": (
            source.get("sourceDateEpoch") if isinstance(source, dict) else None
        ),
    }
    if not isinstance(source, dict) or set(source) != set(expected_source):
        fail("production build source context is invalid")
    for name, expected in expected_source.items():
        actual = source.get(name)
        if name == "sourceDateEpoch":
            if (
                not isinstance(actual, str)
                or re.fullmatch(r"[1-9][0-9]{0,11}", actual) is None
            ):
                fail("source.sourceDateEpoch is invalid")
        elif name != "gitHead":
            actual = _require_sha256(actual, f"source.{name}")
            if name == "dirtyTreeSha256":
                expected = _require_sha256(expected, f"source.{name}")
        if actual != expected:
            fail(f"production build source context drifted: {name}")
    if context.get("buildRootPolicy") not in {
        BUILD_ROOT_POLICY_CLEAN,
        BUILD_ROOT_POLICY_WORKING_TREE,
    }:
        fail("production build root/source policy is invalid")

    pio = _resolve_executable(platformio_executable, "PlatformIO executable")
    core = platformio_core_dir.expanduser().resolve(strict=True)
    if pio != (core / "penv/bin/pio").resolve(strict=True):
        fail("PlatformIO executable must remain inside the audited core")
    _, supplied_toolchain_manifest_bytes = _read_json(
        toolchain_manifest_path,
        "resolved toolchain manifest",
        4 * 1024 * 1024,
    )
    _, current_toolchain_manifest_bytes = _capture_toolchain_manifest(core)
    if supplied_toolchain_manifest_bytes != current_toolchain_manifest_bytes:
        fail("resolved PlatformIO toolchain changed during the production build")
    expected_toolchain = {
        "builderImageDigest": TOOLCHAIN_LOCAL_BUILDER_IMAGE,
        "executionPolicy": TOOLCHAIN_POLICY_LOCAL_AUDIT,
        "packageLockSha256": package_lock_sha256,
        "platformioVersion": _tool_version(pio),
        "pythonVersion": f"Python {platform.python_version()}",
        "resolvedPackagesSha256": hashlib.sha256(
            supplied_toolchain_manifest_bytes
        ).hexdigest(),
    }
    toolchain = context.get("toolchain")
    if not isinstance(toolchain, dict) or set(toolchain) != set(expected_toolchain):
        fail("production build toolchain context is invalid")
    for name, expected in expected_toolchain.items():
        actual = toolchain.get(name)
        if name in {"packageLockSha256", "resolvedPackagesSha256"}:
            actual = _require_sha256(actual, f"toolchain.{name}")
        elif not isinstance(actual, str) or not 1 <= len(actual) <= 256:
            fail(f"toolchain.{name} is invalid")
        if actual != expected:
            fail(f"production build toolchain context drifted: {name}")
    return context, supplied_manifest_bytes, supplied_toolchain_manifest_bytes


def _elf_sections(value: bytes) -> list[tuple[str, tuple[int, ...], bytes]]:
    if len(value) < ELF32_HEADER.size:
        fail("production ELF header is truncated")
    fields = ELF32_HEADER.unpack_from(value)
    ident = fields[0]
    if (
        ident[:4] != ELF_MAGIC
        or ident[4] != ELFCLASS32
        or ident[5] != ELFDATA2LSB
        or ident[6] != 1
        or fields[1] != ET_EXEC
        or fields[2] != EM_XTENSA
        or fields[3] != 1
        or fields[4] == 0
        or fields[8] != ELF32_HEADER.size
    ):
        fail("production ELF identity, machine, type, or entrypoint is invalid")
    section_offset = fields[6]
    section_entry_size = fields[11]
    section_count = fields[12]
    string_index = fields[13]
    if (
        section_entry_size != ELF32_SECTION.size
        or section_count < 4
        or section_count > 4096
        or string_index <= 0
        or string_index >= section_count
        or section_offset < ELF32_HEADER.size
        or section_offset + section_entry_size * section_count > len(value)
    ):
        fail("production ELF section table is invalid")
    sections = [
        ELF32_SECTION.unpack_from(value, section_offset + index * section_entry_size)
        for index in range(section_count)
    ]
    string_section = sections[string_index]
    string_offset, string_size = string_section[4], string_section[5]
    if (
        string_section[1] != SHT_STRTAB
        or string_offset > len(value)
        or string_size > len(value) - string_offset
    ):
        fail("production ELF section-name table is invalid")
    strings = value[string_offset : string_offset + string_size]
    names: set[str] = set()
    decoded_sections: list[tuple[str, tuple[int, ...], bytes]] = []
    for section in sections:
        name_offset = section[0]
        data_offset, data_size = section[4], section[5]
        if section[1] != SHT_NOBITS and (
            data_offset > len(value) or data_size > len(value) - data_offset
        ):
            fail("production ELF section data is out of bounds")
        if name_offset >= len(strings):
            fail("production ELF section name is out of bounds")
        name_end = strings.find(b"\x00", name_offset)
        if name_end < 0:
            fail("production ELF section name is unterminated")
        try:
            name = strings[name_offset:name_end].decode("ascii")
        except UnicodeError:
            fail("production ELF section name is non-ASCII")
        if name in names and name:
            fail(f"production ELF contains duplicate section name: {name}")
        names.add(name)
        data = (
            b""
            if section[1] == SHT_NOBITS
            else value[data_offset : data_offset + data_size]
        )
        decoded_sections.append((name, section, data))
    required = {".flash.appdesc", ".flash.rodata", ".flash.text"}
    if not required.issubset(names):
        fail(f"production ELF is missing required sections: {sorted(required - names)}")
    return decoded_sections


def _elf_runtime_progbits(value: bytes) -> bytes:
    """Return only bytes mapped into the runtime image.

    Unstripped ELF files can repeat constant initializers in DWARF sections.
    Those bytes are debug metadata rather than a second linked descriptor, so
    exact-one checks operate only on allocated PROGBITS.  A separator prevents
    a malformed descriptor from spanning two distinct sections.
    """

    allocated = [
        data
        for _, section, data in _elf_sections(value)
        if section[1] == SHT_PROGBITS and section[2] & SHF_ALLOC
    ]
    if not allocated:
        fail("production ELF contains no allocated PROGBITS sections")
    return b"\x00".join(allocated)


def _elf_defined_symbol_names(value: bytes) -> tuple[str, ...]:
    """Return the canonical defined-symbol set from the final linked ELF.

    Debug strings and discarded input sections are deliberately ignored.  The
    final ELF symbol table is the role-isolation oracle because a source/object
    name can still occur in DWARF or the linker map after every runtime section
    from that object was garbage-collected.
    """

    sections = _elf_sections(value)
    symbol_sections = [item for item in sections if item[1][1] == SHT_SYMTAB]
    if len(symbol_sections) != 1:
        fail("production ELF must contain exactly one symbol table")
    _, symbol_header, symbol_bytes = symbol_sections[0]
    linked_string_index = symbol_header[6]
    entry_size = symbol_header[9]
    if (
        linked_string_index <= 0
        or linked_string_index >= len(sections)
        or entry_size != ELF32_SYMBOL.size
        or len(symbol_bytes) == 0
        or len(symbol_bytes) % entry_size != 0
    ):
        fail("production ELF symbol table metadata is invalid")
    _, string_header, strings = sections[linked_string_index]
    if string_header[1] != SHT_STRTAB or not strings or strings[0] != 0:
        fail("production ELF symbol string table is invalid")
    names: set[str] = set()
    for cursor in range(0, len(symbol_bytes), entry_size):
        name_offset, value_address, _, _, _, section_index = ELF32_SYMBOL.unpack_from(
            symbol_bytes, cursor
        )
        if section_index == 0 or value_address == 0 or name_offset == 0:
            continue
        if section_index >= len(sections):
            # SHN_ABS and other reserved indices are defined metadata, but not
            # a linked runtime service.  Reject ordinary out-of-range indices.
            if section_index < 0xFF00:
                fail("production ELF symbol section index is invalid")
            continue
        if not (sections[section_index][1][2] & SHF_ALLOC):
            continue
        if name_offset >= len(strings):
            fail("production ELF symbol name is out of bounds")
        end = strings.find(b"\x00", name_offset)
        if end < 0:
            fail("production ELF symbol name is unterminated")
        try:
            name = strings[name_offset:end].decode("ascii")
        except UnicodeError:
            fail("production ELF symbol name is non-ASCII")
        if not name or len(name) > 4096:
            fail("production ELF symbol name length is invalid")
        names.add(name)
    if "app_main" not in names:
        fail("production ELF is missing the app_main entry symbol")
    return tuple(sorted(names))


def _elf_exact_allocated_symbol(
    value: bytes, expected_name: str
) -> dict[str, int]:
    """Return one exact linked symbol including binding/type authority."""

    sections = _elf_sections(value)
    symbol_sections = [item for item in sections if item[1][1] == SHT_SYMTAB]
    if len(symbol_sections) != 1:
        fail("production ELF must contain exactly one symbol table")
    _, symbol_header, symbol_bytes = symbol_sections[0]
    string_index = symbol_header[6]
    entry_size = symbol_header[9]
    if (
        string_index <= 0
        or string_index >= len(sections)
        or entry_size != ELF32_SYMBOL.size
        or len(symbol_bytes) % entry_size != 0
    ):
        fail("production ELF symbol table metadata is invalid")
    _, string_header, strings = sections[string_index]
    if string_header[1] != SHT_STRTAB or not strings or strings[0] != 0:
        fail("production ELF symbol string table is invalid")
    matches: list[dict[str, int]] = []
    for cursor in range(0, len(symbol_bytes), entry_size):
        name_offset, address, size, info, _other, section_index = (
            ELF32_SYMBOL.unpack_from(symbol_bytes, cursor)
        )
        if (
            name_offset == 0
            or section_index == 0
            or section_index >= len(sections)
            or not (sections[section_index][1][2] & SHF_ALLOC)
        ):
            continue
        end = strings.find(b"\0", name_offset)
        if end < 0:
            fail("production ELF symbol name is unterminated")
        try:
            name = strings[name_offset:end].decode("ascii", "strict")
        except UnicodeError:
            fail("production ELF symbol name is non-ASCII")
        if name == expected_name:
            matches.append(
                {
                    "address": address,
                    "binding": info >> 4,
                    "sectionIndex": section_index,
                    "size": size,
                    "type": info & 0x0F,
                }
            )
    if len(matches) != 1:
        fail(
            "production ELF must contain one exact loop stack authority symbol"
        )
    return matches[0]


def _elf_load_segments(value: bytes) -> list[tuple[int, int, int, int, int]]:
    fields = ELF32_HEADER.unpack_from(value)
    program_offset = fields[5]
    program_entry_size = fields[9]
    program_count = fields[10]
    if (
        program_offset < ELF32_HEADER.size
        or program_entry_size != ELF32_PROGRAM.size
        or program_count < 1
        or program_count > 64
        or program_offset + program_entry_size * program_count > len(value)
    ):
        fail("production ELF program-header table is invalid")
    loads: list[tuple[int, int, int, int, int]] = []
    for index in range(program_count):
        fields = ELF32_PROGRAM.unpack_from(
            value, program_offset + index * program_entry_size
        )
        p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags, p_align = fields
        if p_type != PT_LOAD:
            continue
        if (
            p_memsz == 0
            or p_filesz > p_memsz
            or p_offset > len(value)
            or p_filesz > len(value) - p_offset
            or p_vaddr + p_memsz >= (1 << 32)
            or p_align not in (1, 0x1000, 0x10000)
        ):
            fail("production ELF contains an invalid PT_LOAD segment")
        loads.append((p_vaddr, p_filesz, p_memsz, p_flags, p_offset))
    if not loads:
        fail("production ELF contains no PT_LOAD segments")
    return loads


def _elf_linked_memory_sections(value: bytes) -> dict[str, tuple[int, int]]:
    """Return the final linked ESP32 memory-accounting sections.

    The linker map is useful audit output, but it is not the artifact executed
    by the device.  Treat the allocated section headers in the final ELF as the
    primary size/address observation and require the map to agree exactly.
    """

    expected_types = {
        ".dram0.data": SHT_PROGBITS,
        ".dram0.bss": SHT_NOBITS,
        ".noinit": SHT_NOBITS,
        ".iram0.vectors": SHT_PROGBITS,
        ".iram0.text": SHT_PROGBITS,
        ".iram0.text_end": SHT_NOBITS,
        ".iram0.data": SHT_PROGBITS,
        ".iram0.bss": SHT_PROGBITS,
        ".dram0.heap_start": SHT_PROGBITS,
    }
    decoded_sections = _elf_sections(value)
    decoded = {name: section for name, section, _ in decoded_sections}
    if not set(expected_types).issubset(decoded):
        fail(
            "production ELF is missing linked memory sections: "
            f"{sorted(set(expected_types) - set(decoded))}"
        )
    zero_boundary_markers = {
        ".iram0.data",
        ".iram0.bss",
        ".dram0.heap_start",
    }
    result: dict[str, tuple[int, int]] = {}
    for name, expected_type in expected_types.items():
        section = decoded[name]
        if name in zero_boundary_markers:
            valid = (
                section[1] == SHT_PROGBITS
                and section[2] == SHF_WRITE
                and section[5] == 0
            )
        else:
            valid = section[1] == expected_type and bool(section[2] & SHF_ALLOC)
        if not valid:
            fail(
                "production ELF memory section contract drifted: "
                f"{name} type={section[1]} flags=0x{section[2]:x} "
                f"address=0x{section[3]:x} size={section[5]}"
            )
        result[name] = (section[3], section[5])

    regions = {
        "dram": (0x3FFBDB5C, 0x1E6A4, {".dram0.data", ".noinit", ".dram0.bss"}),
        "iram": (
            0x40080000,
            0x20000,
            {
                ".iram0.vectors",
                ".iram0.text",
                ".iram0.text_end",
                ".iram0.data",
                ".iram0.bss",
            },
        ),
    }
    for region_name, (origin, capacity, allowed_names) in regions.items():
        intervals: list[tuple[int, int, str]] = []
        for name, section, _ in decoded_sections:
            address, size, flags = section[3], section[5], section[2]
            in_region = origin <= address <= origin + capacity
            intersects = size > 0 and address < origin + capacity and address + size > origin
            if not (flags & SHF_ALLOC) or not (in_region or intersects):
                continue
            if name not in allowed_names:
                fail(
                    f"production ELF contains an unclassified allocated {region_name} "
                    f"section: {name or '<unnamed>'}"
                )
            if address < origin or size > capacity or address - origin > capacity - size:
                fail(f"production ELF allocated section escapes {region_name}: {name}")
            if size:
                intervals.append((address, address + size, name))
        intervals.sort()
        for previous, current in zip(intervals, intervals[1:]):
            if current[0] < previous[1]:
                fail(
                    "production ELF allocated memory sections overlap: "
                    f"{previous[2]} and {current[2]}"
                )

    load_segments = _elf_load_segments(value)
    expected_loads = {
        "dram": (
            result[".dram0.data"][0],
            result[".dram0.heap_start"][0],
            PF_R | PF_W,
        ),
        "iram": (
            result[".iram0.vectors"][0],
            result[".iram0.bss"][0] + result[".iram0.bss"][1],
            PF_R | PF_W | PF_X,
        ),
    }
    for region_name, (start, end, expected_flags) in expected_loads.items():
        matches = [
            segment
            for segment in load_segments
            if segment[0] < end and segment[0] + segment[2] > start
        ]
        if (
            len(matches) != 1
            or matches[0][0] != start
            or matches[0][0] + matches[0][2] != end
            or matches[0][3] != expected_flags
        ):
            fail(
                f"production ELF PT_LOAD does not exactly bind the {region_name} "
                "map endpoint"
            )
    return result


def _parse_linker_map_budget(map_text: str, elf: bytes) -> dict[str, object]:
    """Cross-check the pinned ESP32 ELF and linker-map memory contract."""

    def unique(pattern: str, label: str) -> re.Match[str]:
        matches = list(re.finditer(pattern, map_text, re.MULTILINE))
        if len(matches) != 1:
            fail(f"production linker map must contain exactly one {label} row")
        return matches[0]

    expected_regions = {
        "dram0_0_seg": (0x3FFBDB5C, 0x1E6A4, "rw"),
        "iram0_0_seg": (0x40080000, 0x20000, "xr"),
    }
    regions: dict[str, tuple[int, int]] = {}
    for name, expected in expected_regions.items():
        match = unique(
            rf"^{re.escape(name)}[ \t]+(0x[0-9a-fA-F]+)[ \t]+"
            r"(0x[0-9a-fA-F]+)[ \t]+([a-z]+)[ \t]*$",
            name,
        )
        observed = (
            int(match.group(1), 16),
            int(match.group(2), 16),
            match.group(3),
        )
        if observed != expected:
            fail(f"production linker map {name} region contract drifted")
        regions[name] = observed[:2]

    section_names = (
        ".dram0.data",
        ".dram0.bss",
        ".noinit",
        ".iram0.vectors",
        ".iram0.text",
        ".iram0.text_end",
        ".iram0.data",
        ".iram0.bss",
    )
    map_sections: dict[str, tuple[int, int]] = {}
    for name in section_names:
        match = unique(
            rf"^{re.escape(name)}[ \t]*(?:\n[ \t]+)?"
            r"(0x[0-9a-fA-F]+)[ \t]+"
            r"(0x[0-9a-fA-F]+)[ \t]*$",
            name,
        )
        map_sections[name] = (
            int(match.group(1), 16),
            int(match.group(2), 16),
        )

    endpoint_patterns = {
        "dram0_0_seg": r"^[ \t]+(0x[0-9a-fA-F]+)[ \t]+_heap_low_start = ABSOLUTE \(\.\)[ \t]*$",
        "iram0_0_seg": r"^[ \t]+(0x[0-9a-fA-F]+)[ \t]+_iram_end = ABSOLUTE \(\.\)[ \t]*$",
    }
    endpoints = {
        name: int(unique(pattern, f"{name} endpoint").group(1), 16)
        for name, pattern in endpoint_patterns.items()
    }
    sections = _elf_linked_memory_sections(elf)
    for name in section_names:
        if map_sections[name] != sections[name]:
            fail(f"production ELF and linker map disagree for {name}")
    if sections[".dram0.heap_start"] != (endpoints["dram0_0_seg"], 0):
        fail("production ELF and linker map disagree for the DRAM endpoint")
    if (
        sections[".iram0.bss"][0] + sections[".iram0.bss"][1]
        != endpoints["iram0_0_seg"]
    ):
        fail("production ELF and linker map disagree for the IRAM endpoint")

    def record(
        region_name: str,
        payload_names: tuple[str, ...],
        ordered_names: tuple[str, ...],
        minimum_headroom: int,
    ) -> dict[str, object]:
        origin, capacity = regions[region_name]
        endpoint = endpoints[region_name]
        member_record: dict[str, object] = {}
        previous_end: int | None = None
        for name in ordered_names:
            address, size = sections[name]
            if (
                address < origin
                or size > capacity
                or address - origin > capacity - size
            ):
                fail(f"production linker map {name} is outside {region_name}")
            if previous_end is not None:
                # The pinned ESP-IDF esp32 linker script starts .dram0.bss
                # with ALIGNED_SYMBOL(8, _bss_start).  Account for precisely
                # that linker-owned gap; every other output-section boundary
                # remains exactly contiguous and fail-closed.
                expected_address = (
                    (previous_end + 7) & ~7
                    if name == ".dram0.bss"
                    else previous_end
                )
                if address < previous_end:
                    fail(
                        f"production linker map {name} overlaps or precedes the "
                        f"previous {region_name} section"
                    )
                if address != expected_address:
                    fail(
                        f"production linker map {name} has an unexpected "
                        f"{region_name} alignment gap"
                    )
            previous_end = address + size
            member_record[name] = {"address": address, "size": size}
        assert previous_end is not None
        if previous_end != endpoint:
            fail(f"production linker map {region_name} endpoint is inconsistent")
        first_address = sections[ordered_names[0]][0]
        reserved = first_address - origin
        payload = sum(sections[name][1] for name in payload_names)
        padding = endpoint - first_address - payload
        if reserved < 0 or padding < 0 or endpoint > origin + capacity:
            fail(f"production linker map {region_name} accounting is invalid")
        headroom = origin + capacity - endpoint
        if headroom < minimum_headroom:
            fail(
                f"production linker map {region_name} headroom {headroom} is below "
                f"the temporary Phase2 floor {minimum_headroom}"
            )
        return {
            "capacityBytes": capacity,
            "endAddress": endpoint,
            "headroomBytes": headroom,
            "minimumHeadroomBytes": minimum_headroom,
            "origin": origin,
            "paddingBytes": padding,
            "payloadBytes": payload,
            "payloadSections": member_record,
            "region": region_name,
            "reservedBytes": reserved,
        }

    return {
        "classification": "static-link-budget-only",
        "productionRuntimeQualification": "external-hardware-blocker",
        "runtimeHighWaterGate": "external-hardware-phase8-required",
        "schema": 1,
        "staticDram": record(
            "dram0_0_seg",
            (".dram0.data", ".dram0.bss", ".noinit"),
            (".dram0.data", ".noinit", ".dram0.bss"),
            STATIC_DRAM_MINIMUM_HEADROOM,
        ),
        "staticIram": record(
            "iram0_0_seg",
            (".iram0.vectors", ".iram0.text"),
            (
                ".iram0.vectors",
                ".iram0.text",
                ".iram0.text_end",
                ".iram0.data",
                ".iram0.bss",
            ),
            STATIC_IRAM_MINIMUM_HEADROOM,
        ),
    }


def _loop_task_stack_authority_record(
    elf: bytes, linker_map: str
) -> dict[str, object]:
    loop_stack_symbol_name = "_Z27getArduinoLoopTaskStackSizev"
    loop_stack_symbol = _elf_exact_allocated_symbol(
        elf, loop_stack_symbol_name
    )
    if (
        loop_stack_symbol["binding"] != 1
        or loop_stack_symbol["type"] != 2
        or loop_stack_symbol["size"] <= 0
    ):
        fail("production loop stack authority is not one strong GLOBAL FUNC")
    providers = re.findall(
        rf"^{re.escape(loop_stack_symbol_name)}[ \t]+(.+)[ \t]*$",
        linker_map,
        re.MULTILINE,
    )
    if (
        len(providers) != 1
        or re.search(
            r"(?:^|/)src/production_main\.cpp\.o$",
            providers[0].strip(),
        )
        is None
    ):
        fail("linked Arduino loop stack authority is not production_main.cpp.o")

    sections = _elf_sections(elf)
    section_index = loop_stack_symbol["sectionIndex"]
    if section_index <= 0 or section_index >= len(sections):
        fail("production loop stack authority section is invalid")
    section_name, section, section_bytes = sections[section_index]
    section_type, section_flags = section[1], section[2]
    section_address, section_size = section[3], section[5]
    symbol_address = loop_stack_symbol["address"]
    symbol_size = loop_stack_symbol["size"]
    if (
        section_type != SHT_PROGBITS
        or section_flags & (SHF_ALLOC | SHF_EXECINSTR)
            != (SHF_ALLOC | SHF_EXECINSTR)
        or section_flags & SHF_WRITE
        or symbol_address < section_address
        or symbol_size > section_size
        or symbol_address - section_address > section_size - symbol_size
        or len(section_bytes) != section_size
    ):
        fail("production loop stack authority is not bounded executable code")
    start = symbol_address - section_address
    body = section_bytes[start : start + symbol_size]

    # production_main pins this authority to an Xtensa size-optimized literal
    # return even when the enclosing Arduino action ends in -Og.  Decode the
    # exact instruction sequence instead of trusting the source or reporting a
    # hard-coded policy value:
    #   entry a1,32; movi.n a2,imm; slli a2,a2,sa; retw.n
    #
    # Both operands are read out of the encoding rather than pinned to one
    # byte string: GCC picks whichever (imm, sa) pair is cheapest for the
    # requested constant, and it has already used both `movi.n a2,3;
    # slli a2,a2,12` (12288) and `movi.n a2,1; slli a2,a2,14` (16384) for this
    # same source.  Pinning one pair would make the gate reject a correct
    # image; deriving `imm << sa` keeps it deciding on machine code alone.
    #
    #   MOVI.N (RI7, op0=0xC): body[3]=0x0C fixes imm7[6:4]=0, so
    #     body[4] = imm7[3:0]<<4 | target-AR.
    #   SLLI (RRR, op0=0/op1=1/op2=0b000x): body[5]=t<<4|op0,
    #     body[6]=r<<4|s, body[7]=op2<<4|op1, and sa = 32 - (op2[0]:t).
    if (
        len(body) != 10
        or body[:4] != bytes.fromhex("3641000c")
        or body[4] & 0x0F != 0x02
        or body[5] & 0x0F != 0x00
        or body[6] != 0x22
        or body[7] & 0x0F != 0x01
        or (body[7] >> 4) & 0x0E != 0x00
        or body[8:] != bytes.fromhex("1df0")
    ):
        fail("production loop stack authority body is not the pinned Xtensa form")
    shift_encoding = (((body[7] >> 4) & 0x01) << 4) | (body[5] >> 4)
    if not 1 <= shift_encoding <= 31:
        fail("production loop stack authority shift amount is not encodable")
    returned_bytes = (body[4] >> 4) << (32 - shift_encoding)
    if returned_bytes != 16384:
        fail(
            "production loop stack authority returns "
            f"{returned_bytes}, expected 16384"
        )
    return {
        **loop_stack_symbol,
        "bodySha256": hashlib.sha256(body).hexdigest(),
        "bytes": returned_bytes,
        "provider": "src/production_main.cpp.o",
        "section": section_name,
        "symbol": loop_stack_symbol_name,
    }


def _role_isolation_record(
    elf: bytes, image_role: int
) -> dict[str, object]:
    symbols = _elf_defined_symbol_names(elf)
    if image_role == 1:
        required = (
            "app_main",
            *ROLE1_ALLOWED_EXACT_SYMBOLS,
            *ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        )
        forbidden = ROLE1_FORBIDDEN_SYMBOL_PATTERNS
        allowed_exact = ROLE1_ALLOWED_EXACT_SYMBOLS
        restricted_prefixes = ROLE1_RESTRICTED_SYMBOL_PREFIXES
    elif image_role == 2:
        required = ("app_main",) + ROLE2_REQUIRED_SYMBOL_PATTERNS
        forbidden = ROLE2_FORBIDDEN_SYMBOL_PATTERNS
        allowed_exact = ()
        restricted_prefixes = ()
    elif image_role == 3:
        required = ("app_main",) + ROLE3_REQUIRED_SYMBOL_PATTERNS
        forbidden = ROLE3_FORBIDDEN_SYMBOL_PATTERNS
        allowed_exact = ()
        restricted_prefixes = ()
    else:
        fail("production image role has no role-isolation contract")
    missing = [
        pattern
        for pattern in required
        if (
            pattern not in symbols
            if pattern in allowed_exact or pattern == "app_main"
            else not any(pattern in name for name in symbols)
        )
    ]
    present = [pattern for pattern in forbidden if any(pattern in name for name in symbols)]
    unexpected_restricted = [
        name
        for name in symbols
        if any(name.startswith(prefix) for prefix in restricted_prefixes)
        and name not in allowed_exact
    ]
    if missing:
        fail(f"production ELF is missing required role symbols: {missing}")
    if present:
        fail(f"production ELF contains forbidden cross-role service symbols: {present}")
    if unexpected_restricted:
        fail(
            "production ELF contains unaudited shared rescue symbols: "
            f"{unexpected_restricted}"
        )
    return {
        "allowedExactSymbols": list(allowed_exact),
        "definedSymbolSetSha256": hashlib.sha256(
            canonical_json(list(symbols))
        ).hexdigest(),
        "forbiddenSymbolPatterns": list(forbidden),
        "imageRole": image_role,
        "requiredSymbolPatterns": list(required),
        "restrictedSymbolPrefixes": list(restricted_prefixes),
        "schema": 1,
    }


def _validate_partition_table(value: bytes) -> None:
    entries = b"".join(
        PARTITION_ENTRY.pack(
            PARTITION_MAGIC,
            entry_type,
            subtype,
            offset,
            size,
            label.encode("ascii").ljust(16, b"\x00"),
            flags,
        )
        for entry_type, subtype, offset, size, label, flags in CANONICAL_PARTITIONS
    )
    expected = (
        entries
        + PARTITION_MD5_MAGIC
        + hashlib.md5(entries, usedforsecurity=False).digest()
    ).ljust(PARTITION_TABLE_SIZE, b"\xff")
    if len(value) != PARTITION_TABLE_SIZE or not secrets.compare_digest(
        value, expected
    ):
        fail(
            "production partition table must exactly match the canonical "
            "eight-entry layout, flags, MD5 trailer, and erased padding"
        )


def _validate_idedata(value: bytes) -> dict[str, tuple[int, Path]]:
    try:
        record = json.loads(value)
        extra = record["extra"]
        application_offset = int(str(extra["application_offset"]), 0)
        images = {
            Path(str(item["path"])).name: (
                int(str(item["offset"]), 0),
                Path(str(item["path"])),
            )
            for item in extra["flash_images"]
        }
    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        fail(f"production idedata is invalid: {error}")
    if (
        application_offset != PARTITIONS["ota_0"]["address"]
        or images.get("partitions.bin", (None,))[0] != 0x10000
        or images.get("boot_app0.bin", (None,))[0] != 0x18000
    ):
        fail("production idedata flash offsets are invalid")
    return images


def validate_boot_app0(value: bytes) -> None:
    """Validate the exact pinned ESP32 two-sector initial OTA selector."""

    if len(value) != 0x2000:
        fail("production boot_app0 must be exactly two 4096-byte OTA-data sectors")
    expected_sequences = (1, 0)
    for index, expected_sequence in enumerate(expected_sequences):
        sector = value[index * 0x1000 : (index + 1) * 0x1000]
        ota_seq, label, ota_state, crc = OTA_SELECT_ENTRY.unpack_from(sector)
        expected_crc = zlib.crc32(
            struct.pack("<I", expected_sequence), 0xFFFFFFFF
        ) & 0xFFFFFFFF
        if (
            ota_seq != expected_sequence
            or label != b"\xff" * 20
            or ota_state != 0xFFFFFFFF
            or crc != expected_crc
            or any(byte != 0xFF for byte in sector[OTA_SELECT_ENTRY.size :])
        ):
            fail(
                "production boot_app0 must select ota_0 with canonical sequence "
                "1/0, UNDEFINED states, valid CRCs, and erased padding"
            )


def _forbid_test_macros(value: bytes, label: str) -> None:
    found = [macro for macro in FORBIDDEN_PRODUCTION_MACROS if macro.encode("ascii") in value]
    if found:
        fail(f"{label} contains forbidden test-only macros: {found}")


def _path_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _resolve_compile_path(
    value: str, directory: Path, label: str, *, require_exists: bool = True
) -> Path:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = directory / candidate
    try:
        return candidate.resolve(strict=require_exists)
    except OSError as error:
        fail(f"{label} cannot be resolved safely: {error}")


CompileDirectoryIdentity = tuple[int, int, int, int, int]
StaticProjectionOutputIdentity = tuple[int, int, int, int, int, int, int]


def _resolve_compile_directory(
    value: str,
    directory: Path,
    label: str,
    *,
    expected_identity: CompileDirectoryIdentity | None = None,
) -> tuple[Path, CompileDirectoryIdentity]:
    """Resolve one compiler search path without accepting symlink aliases."""

    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = directory / candidate
    normalized = Path(os.path.abspath(os.fspath(candidate)))
    if candidate != normalized:
        fail(f"{label} must use a canonical directory path without traversal")
    candidate = normalized
    try:
        before = candidate.lstat()
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        fail(f"{label} directory cannot be resolved safely: {error}")
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISDIR(before.st_mode)
        or resolved != candidate
    ):
        fail(f"{label} must be an exact non-symlink directory")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(candidate, flags)
    except OSError as error:
        fail(f"{label} directory cannot be opened safely: {error}")
    try:
        opened = os.fstat(descriptor)
        try:
            after = candidate.lstat()
        except OSError as error:
            fail(f"{label} directory changed while it was inspected: {error}")
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_mtime_ns")
        if (
            not stat.S_ISDIR(opened.st_mode)
            or any(getattr(before, field) != getattr(opened, field) for field in stable)
            or any(getattr(opened, field) != getattr(after, field) for field in stable)
        ):
            fail(f"{label} directory changed while it was inspected")
        identity = tuple(getattr(opened, field) for field in stable)
        if expected_identity is not None and identity != expected_identity:
            fail(f"{label} directory changed after it was validated")
    finally:
        os.close(descriptor)
    return resolved, identity


def _inspect_static_projection_output(
    value: str,
    directory: Path,
    environment_root: Path,
    label: str,
) -> tuple[Path, StaticProjectionOutputIdentity | None]:
    """Validate a CMake-projected output path without claiming it executed."""

    if not value or os.path.normpath(value) != value:
        fail(f"{label} must use one canonical lexical path")
    raw = Path(value)
    candidate = raw if raw.is_absolute() else directory / raw
    try:
        lexical = Path(os.path.abspath(os.fspath(candidate)))
    except (OSError, RuntimeError, ValueError) as error:
        fail(f"{label} cannot be resolved safely: {error}")
    if not _path_within(lexical, environment_root):
        fail(f"{label} escapes its environment")
    try:
        before = lexical.lstat()
    except FileNotFoundError:
        try:
            resolved = lexical.resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as error:
            fail(f"{label} cannot be resolved safely: {error}")
        if resolved != lexical:
            fail(
                f"{label} must use one canonical lexical path without symlink aliases"
            )
        return lexical, None
    except (OSError, ValueError) as error:
        fail(f"{label} cannot be inspected safely: {error}")
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        fail(f"{label} must be an exact non-symlink regular file when present")
    try:
        resolved = lexical.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        fail(f"{label} cannot be resolved safely: {error}")
    if resolved != lexical:
        fail(f"{label} must use one canonical lexical path without symlink aliases")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(lexical, flags)
    except (OSError, ValueError) as error:
        fail(f"{label} cannot be opened safely: {error}")
    try:
        opened = os.fstat(descriptor)
        try:
            after = lexical.lstat()
        except (OSError, ValueError) as error:
            fail(f"{label} changed while it was inspected: {error}")
        stable = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
        )
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) & 0o022
            or opened.st_nlink != 1
            or any(getattr(before, field) != getattr(opened, field) for field in stable)
            or any(getattr(opened, field) != getattr(after, field) for field in stable)
        ):
            fail(f"{label} is not a stable private regular file")
        identity = tuple(getattr(opened, field) for field in stable)
    finally:
        os.close(descriptor)
    return lexical, identity


def _expand_compile_arguments(
    arguments: list[str],
    directory: Path,
    build_root: Path,
    index: int,
    response_records: dict[str, dict[str, object]],
) -> list[str]:
    expanded: list[str] = []
    for argument in arguments:
        if not argument.startswith("@"):
            expanded.append(argument)
            continue
        if argument == "@" or argument[1:].startswith("@"):
            fail(f"production compile command {index} has an invalid response file")
        response = _resolve_compile_path(
            argument[1:], directory, f"compile command {index} response file"
        )
        if not _path_within(response, build_root):
            fail(
                f"production compile command {index} response file is outside "
                "the isolated build root"
            )
        response_value = _read_source_regular(
            response, f"compile command {index} response file", 4 * 1024 * 1024
        )
        relative_response = response.relative_to(build_root).as_posix()
        response_record = {
            "path": relative_response,
            "sha256": hashlib.sha256(response_value).hexdigest(),
            "size": len(response_value),
        }
        previous_record = response_records.setdefault(
            relative_response, response_record
        )
        if previous_record != response_record:
            fail(
                f"production compile response file changed while inspected: "
                f"{relative_response}"
            )
        try:
            response_arguments = shlex.split(response_value.decode("utf-8"), posix=True)
        except (UnicodeError, ValueError) as error:
            fail(f"production compile command {index} response file is invalid: {error}")
        if any(item.startswith("@") for item in response_arguments):
            fail(f"production compile command {index} has nested response files")
        expanded.extend(response_arguments)
    return expanded


def _require_compile_role_macros(
    arguments: list[str], image_role: int, index: int
) -> None:
    definitions: list[str] = []
    undefinitions: list[str] = []
    cursor = 1
    while cursor < len(arguments):
        argument = arguments[cursor]
        if argument in {"-D", "-U"}:
            if cursor + 1 >= len(arguments):
                fail(
                    f"production compile command {index} has a truncated "
                    f"{argument} option"
                )
            target = definitions if argument == "-D" else undefinitions
            target.append(arguments[cursor + 1])
            cursor += 2
            continue
        if argument.startswith("-D") and argument != "-D":
            definitions.append(argument[2:])
        elif argument.startswith("-U") and argument != "-U":
            undefinitions.append(argument[2:])
        cursor += 1

    expected = {
        "RANGELINK_PRODUCTION": "RANGELINK_PRODUCTION=1",
        "RANGELINK_OTA_IMAGE_ROLE": f"RANGELINK_OTA_IMAGE_ROLE={image_role}",
    }
    for name, exact_definition in expected.items():
        matches = [
            definition
            for definition in definitions
            if definition.split("=", 1)[0] == name
        ]
        undefined = [
            value for value in undefinitions if value.split("=", 1)[0] == name
        ]
        if matches != [exact_definition] or undefined:
            fail(
                f"production compile command {index} must define exactly "
                f"{exact_definition} without undefinition or override"
            )


def _single_compile_path_option(
    arguments: list[str],
    option: str,
    directory: Path,
    label: str,
    *,
    require_exists: bool = True,
) -> Path:
    operand = _single_compile_path_option_operand(arguments, option, label)
    return _resolve_compile_path(
        operand,
        directory,
        f"{label} {option} path",
        require_exists=require_exists,
    )


def _single_compile_path_option_operand(
    arguments: list[str], option: str, label: str
) -> str:
    operands: list[str] = []
    cursor = 1
    while cursor < len(arguments):
        argument = arguments[cursor]
        if argument == option:
            if cursor + 1 >= len(arguments):
                fail(f"{label} has a truncated {option} option")
            operands.append(arguments[cursor + 1])
            cursor += 2
            continue
        if argument.startswith(option) and argument != option:
            operands.append(argument[len(option) :])
        cursor += 1
    if len(operands) != 1 or not operands[0]:
        fail(f"{label} must contain exactly one {option} path")
    return operands[0]


def _replace_single_compile_path_option(
    arguments: list[str], option: str, replacement: Path
) -> list[str]:
    rewritten: list[str] = []
    matches = 0
    cursor = 0
    while cursor < len(arguments):
        argument = arguments[cursor]
        if argument == option:
            if cursor + 1 >= len(arguments):
                fail(f"pinned generated-source replay has truncated {option}")
            rewritten.extend((argument, str(replacement)))
            matches += 1
            cursor += 2
            continue
        if argument.startswith(option) and argument != option:
            rewritten.append(option + str(replacement))
            matches += 1
        else:
            rewritten.append(argument)
        cursor += 1
    if matches != 1:
        fail(f"pinned generated-source replay requires exactly one {option}")
    return rewritten


def _compile_record_arguments(
    record: dict[str, object], index: int
) -> tuple[list[str], bytes]:
    command = record.get("command")
    arguments = record.get("arguments")
    if isinstance(command, str) and arguments is None:
        try:
            return shlex.split(command, posix=True), command.encode("utf-8")
        except ValueError as error:
            fail(f"production compile command {index} cannot be parsed: {error}")
    if (
        isinstance(arguments, list)
        and command is None
        and all(isinstance(argument, str) for argument in arguments)
    ):
        return list(arguments), "\x00".join(arguments).encode("utf-8")
    fail(f"production compile command {index} has ambiguous command fields")


def _pinned_generated_compile_record(
    compile_commands_value: bytes,
    build_ninja_value: bytes,
    rules_ninja_value: bytes,
    ninja_compdb_value: bytes,
    environment_root: Path,
    build_root: Path,
    platformio_core_dir: Path,
) -> tuple[
    dict[str, object],
    list[str],
    list[str],
    Path,
    Path,
    Path,
    Path,
    str,
]:
    try:
        commands = json.loads(compile_commands_value)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"production compile commands are invalid JSON: {error}")
    if not isinstance(commands, list) or not commands or len(commands) > 100_000:
        fail("production compile command list is empty or exceeds its bound")
    expected_source = environment_root / PINNED_EMPTY_PROJECT_ELF_SOURCE
    expected_output = environment_root / PINNED_EMPTY_PROJECT_ELF_OBJECT
    expected_depfile = Path(str(expected_output) + ".d")
    try:
        build_ninja_text = build_ninja_value.decode("utf-8")
        rules_ninja_text = rules_ninja_value.decode("utf-8")
    except UnicodeError as error:
        fail(f"production Ninja compile graph is not UTF-8: {error}")
    _validate_rules_include(build_ninja_text)
    edges = _parse_ninja_build_edges(build_ninja_text, environment_root)
    rules = _parse_ninja_rules(rules_ninja_text)
    _, final_closure = _final_ninja_link_graph(build_ninja_text, environment_root)
    compdb = _index_ninja_compdb(
        _decode_ninja_compdb(ninja_compdb_value), build_root
    )
    matches: list[
        tuple[
            dict[str, object],
            list[str],
            list[str],
            Path,
            Path,
            Path,
            Path,
            str,
        ]
    ] = []
    for index, record in enumerate(commands):
        if not isinstance(record, dict) or set(record) not in (
            {"command", "directory", "file", "output"},
            {"arguments", "directory", "file", "output"},
        ):
            fail(f"production compile command {index} is not an object")
        directory_value = record.get("directory")
        file_value = record.get("file")
        output_value = record.get("output")
        if not all(
            isinstance(value, str)
            for value in (directory_value, file_value, output_value)
        ):
            fail(f"production compile command {index} has invalid path fields")
        directory = _resolve_compile_path(
            directory_value,
            build_root,
            f"production compile command {index} directory",
        )
        if not _path_within(directory, build_root):
            fail(f"production compile command {index} directory escapes the build")
        source = _resolve_compile_path(
            file_value,
            directory,
            f"production compile command {index} file metadata",
            require_exists=False,
        )
        if source != expected_source:
            continue
        declared_output = _resolve_compile_path(
            output_value,
            directory,
            "pinned empty generated translation-unit output metadata",
            require_exists=False,
        )
        candidates = compdb.get(declared_output, [])
        if len(candidates) != 1:
            fail(
                "pinned empty generated translation unit must have exactly one "
                "audited Ninja compdb record"
            )
        edge = edges.get(declared_output)
        if edge is None or declared_output not in final_closure:
            fail("pinned empty generated translation unit is not in the final data closure")
        response_records: dict[str, dict[str, object]] = {}
        (
            raw_arguments,
            effective_arguments,
            derived_directory,
            source_operand,
            output,
            depfile,
            ninja_binding_sha256,
        ) = _derive_effective_compile_command(
            raw_record=record,
            effective_record=candidates[0],
            index=index,
            build_root=build_root,
            environment_root=environment_root,
            edge=edge,
            rules=rules,
            response_records=response_records,
        )
        compiler = _resolve_compile_path(
            effective_arguments[0],
            derived_directory,
            "pinned empty generated translation-unit compiler",
        )
        core = platformio_core_dir.expanduser().resolve(strict=True)
        if not _path_within(compiler, core):
            fail("pinned empty generated translation-unit compiler is unaudited")
        if (
            source_operand != expected_source
            or declared_output != expected_output
            or output != expected_output
            or depfile != expected_depfile
        ):
            fail("pinned empty generated translation-unit path contract drifted")
        matches.append(
            (
                record,
                raw_arguments,
                effective_arguments,
                derived_directory,
                source,
                output,
                depfile,
                ninja_binding_sha256,
            )
        )
    if len(matches) != 1:
        fail(
            "production compile commands must contain exactly one pinned empty "
            "project-ELF translation unit"
        )
    return matches[0]


def _capture_regular_with_stat(
    path: Path, label: str, maximum: int
) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        fail(f"{label} cannot be securely opened: {error}")
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) & 0o022
            or before.st_size < 0
            or before.st_size > maximum
        ):
            fail(f"{label} must be a trusted bounded regular file")
        chunks: list[bytes] = []
        length = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - length))
            if not chunk:
                break
            chunks.append(chunk)
            length += len(chunk)
            if length > maximum:
                fail(f"{label} exceeds its maximum allowed size")
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_size", "st_mtime_ns")
        if length != before.st_size or any(
            getattr(before, field) != getattr(after, field) for field in stable
        ):
            fail(f"{label} changed while it was captured")
        return b"".join(chunks), before
    finally:
        os.close(descriptor)


def _captured_input_record(
    path: Path, value: bytes, status: os.stat_result, build_root: Path
) -> dict[str, object]:
    return {
        "device": status.st_dev,
        "inode": status.st_ino,
        "mode": f"{stat.S_IMODE(status.st_mode):04o}",
        "mtimeNs": status.st_mtime_ns,
        "pathSha256": hashlib.sha256(
            os.fsencode(path.relative_to(build_root))
        ).hexdigest(),
        "sha256": hashlib.sha256(value).hexdigest(),
        "size": len(value),
    }


def _require_captured_file_unchanged(
    path: Path,
    value: bytes,
    status: os.stat_result,
    label: str,
    maximum: int,
) -> None:
    current, current_status = _capture_regular_with_stat(path, label, maximum)
    stable = (
        "st_dev",
        "st_ino",
        "st_uid",
        "st_mode",
        "st_size",
        "st_mtime_ns",
    )
    if not secrets.compare_digest(current, value) or any(
        getattr(current_status, field) != getattr(status, field) for field in stable
    ):
        fail(f"{label} changed after its secure capture")


def _link_artifact_record(path: Path, value: bytes, build_root: Path) -> dict[str, object]:
    return {
        "pathSha256": hashlib.sha256(
            os.fsencode(path.relative_to(build_root))
        ).hexdigest(),
        "sha256": hashlib.sha256(value).hexdigest(),
        "size": len(value),
    }


def capture_link_evidence(
    release_spec: Path,
    expected_environment: str,
    isolated_build_root: Path,
    build_context: Path,
    source_manifest: Path,
    toolchain_manifest: Path,
    platformio_core_dir: Path,
    output_dir: Path,
) -> dict[str, object]:
    spec, spec_digest = parse_release_spec(release_spec)
    if spec.environment != expected_environment:
        fail("link capture environment differs from release spec")
    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    context, context_bytes = _read_json(
        build_context, "production build context", 128 * 1024
    )
    _validate_build_root_record(context, root)
    source_manifest_bytes = _read_regular(
        source_manifest, "production source manifest", 32 * 1024 * 1024
    )
    toolchain_manifest_bytes = _read_regular(
        toolchain_manifest, "production toolchain manifest", 32 * 1024 * 1024
    )
    if (
        context.get("source", {}).get("inputManifestSha256")
        != hashlib.sha256(source_manifest_bytes).hexdigest()
        or context.get("toolchain", {}).get("resolvedPackagesSha256")
        != hashlib.sha256(toolchain_manifest_bytes).hexdigest()
    ):
        fail("link capture source/toolchain manifests differ from build context")
    environment_root = (root / expected_environment).resolve(strict=True)
    compile_commands_path = environment_root / "compile_commands.json"
    compile_commands_value, compile_commands_status = _capture_regular_with_stat(
        compile_commands_path, "production compile commands", 64 * 1024 * 1024
    )
    build_ninja_path = environment_root / "build.ninja"
    rules_ninja_path = environment_root / "CMakeFiles/rules.ninja"
    ninja_deps_database_path = environment_root / ".ninja_deps"
    ninja_log_path = environment_root / ".ninja_log"
    build_ninja_value, build_ninja_status = _capture_regular_with_stat(
        build_ninja_path, "production Ninja build graph", BUILD_NINJA_MAX_BYTES
    )
    rules_ninja_value, rules_ninja_status = _capture_regular_with_stat(
        rules_ninja_path, "production Ninja rules", 16 * 1024 * 1024
    )
    ninja_deps_database_value, ninja_deps_database_status = _capture_regular_with_stat(
        ninja_deps_database_path, "production Ninja dependency database", 64 * 1024 * 1024
    )
    ninja_log_value, ninja_log_status = _capture_regular_with_stat(
        ninja_log_path, "production Ninja execution log", 64 * 1024 * 1024
    )
    (
        ninja_dependency_records,
        ninja_deps_projection_value,
        ninja_deps_counts,
    ) = _decode_ninja_dependencies(ninja_deps_database_value, environment_root)
    ninja_compdb_value = _run_ninja_tool(
        platformio_core_dir, environment_root, "compdb", maximum=256 * 1024 * 1024
    )
    for label, path, before, before_status, maximum in (
        (
            "build graph",
            build_ninja_path,
            build_ninja_value,
            build_ninja_status,
            BUILD_NINJA_MAX_BYTES,
        ),
        (
            "rules",
            rules_ninja_path,
            rules_ninja_value,
            rules_ninja_status,
            16 * 1024 * 1024,
        ),
        (
            "dependency database",
            ninja_deps_database_path,
            ninja_deps_database_value,
            ninja_deps_database_status,
            64 * 1024 * 1024,
        ),
        (
            "execution log",
            ninja_log_path,
            ninja_log_value,
            ninja_log_status,
            64 * 1024 * 1024,
        ),
    ):
        _require_captured_file_unchanged(
            path,
            before,
            before_status,
            f"production Ninja {label} after compdb projection",
            maximum,
        )
    (
        compile_record,
        raw_arguments,
        effective_arguments,
        _,
        source_path,
        object_path,
        depfile_path,
        ninja_command_binding_sha256,
    ) = _pinned_generated_compile_record(
        compile_commands_value,
        build_ninja_value,
        rules_ninja_value,
        ninja_compdb_value,
        environment_root,
        root,
        platformio_core_dir,
    )
    source_value, source_status = _capture_regular_with_stat(
        source_path, "pinned empty project-ELF source", 64 * 1024
    )
    if source_value:
        fail("pinned project-ELF source was not empty at link capture")
    object_value, object_status = _capture_regular_with_stat(
        object_path, "pinned project-ELF object", 32 * 1024 * 1024
    )
    if not object_value:
        fail("pinned project-ELF object must be nonempty at capture")
    pinned_dependencies = ninja_dependency_records.get(object_path)
    if pinned_dependencies is not None and (
        pinned_dependencies.get("dependencies") != [source_path]
        or pinned_dependencies.get("mtime") != object_status.st_mtime_ns
    ):
        fail("pinned project-ELF Ninja dependency evidence is invalid")
    ninja_execution_records = _decode_ninja_log(ninja_log_value, environment_root)
    if len(ninja_execution_records.get(object_path, [])) != 1:
        fail("pinned project-ELF object lacks a unique Ninja execution row")
    link_paths = {
        "buildNinja": build_ninja_path,
        "compileCommands": compile_commands_path,
        "firmwareElf": environment_root / "firmware.elf",
        "firmwareMap": environment_root / "firmware.map",
        "ninjaDepsDatabase": ninja_deps_database_path,
        "ninjaLog": ninja_log_path,
        "rulesNinja": rules_ninja_path,
    }
    firmware_elf_value, firmware_elf_status = _capture_regular_with_stat(
        link_paths["firmwareElf"], "link capture firmwareElf", 64 * 1024 * 1024
    )
    firmware_map_value, firmware_map_status = _capture_regular_with_stat(
        link_paths["firmwareMap"], "link capture firmwareMap", 128 * 1024 * 1024
    )
    link_values = {
        "buildNinja": build_ninja_value,
        "compileCommands": compile_commands_value,
        "firmwareElf": firmware_elf_value,
        "firmwareMap": firmware_map_value,
        "ninjaDepsDatabase": ninja_deps_database_value,
        "ninjaLog": ninja_log_value,
        "rulesNinja": rules_ninja_value,
    }
    stable_captures = (
        (compile_commands_path, compile_commands_value, compile_commands_status, "compile commands", 64 * 1024 * 1024),
        (build_ninja_path, build_ninja_value, build_ninja_status, "build graph", BUILD_NINJA_MAX_BYTES),
        (rules_ninja_path, rules_ninja_value, rules_ninja_status, "rules", 16 * 1024 * 1024),
        (ninja_deps_database_path, ninja_deps_database_value, ninja_deps_database_status, "dependency database", 64 * 1024 * 1024),
        (ninja_log_path, ninja_log_value, ninja_log_status, "execution log", 64 * 1024 * 1024),
        (source_path, source_value, source_status, "pinned source", 64 * 1024),
        (object_path, object_value, object_status, "pinned object", 32 * 1024 * 1024),
        (link_paths["firmwareElf"], firmware_elf_value, firmware_elf_status, "firmware ELF", 64 * 1024 * 1024),
        (link_paths["firmwareMap"], firmware_map_value, firmware_map_status, "firmware map", 128 * 1024 * 1024),
    )
    for path, before, before_status, label, maximum in stable_captures:
        _require_captured_file_unchanged(
            path,
            before,
            before_status,
            f"production {label} after link-evidence capture",
            maximum,
        )
    invocation = context.get("invocation")
    if not isinstance(invocation, dict):
        fail("link capture build invocation is invalid")
    record: dict[str, object] = {
        "bindings": {
            name: _link_artifact_record(link_paths[name], value, root)
            for name, value in link_values.items()
        },
        "buildContextSha256": hashlib.sha256(context_bytes).hexdigest(),
        "compileRecordSha256": hashlib.sha256(
            canonical_json(compile_record)
        ).hexdigest(),
        "environment": expected_environment,
        "effectiveArgumentsSha256": hashlib.sha256(
            "\x00".join(effective_arguments).encode("utf-8")
        ).hexdigest(),
        "imageRole": spec.image_role,
        "inputs": {
            "object": _captured_input_record(
                object_path, object_value, object_status, root
            ),
            "source": _captured_input_record(
                source_path, source_value, source_status, root
            ),
        },
        "invocationNonce": invocation.get("nonce"),
        "ninjaCommandBindingSha256": ninja_command_binding_sha256,
        "ninjaProjections": {
            "compdb": {
                "sha256": hashlib.sha256(ninja_compdb_value).hexdigest(),
                "size": len(ninja_compdb_value),
            },
            "deps": {
                "sha256": hashlib.sha256(ninja_deps_projection_value).hexdigest(),
                "size": len(ninja_deps_projection_value),
            },
        },
        "producerVersion": BUILD_EVIDENCE_PRODUCER,
        "rawArgumentsSha256": hashlib.sha256(
            "\x00".join(raw_arguments).encode("utf-8")
        ).hexdigest(),
        "releaseSpecSha256": spec_digest,
        "schema": LINK_CAPTURE_SCHEMA,
        "sourceManifestSha256": hashlib.sha256(source_manifest_bytes).hexdigest(),
        "toolchainManifestSha256": hashlib.sha256(
            toolchain_manifest_bytes
        ).hexdigest(),
    }
    parent, output_name = _secure_output_parent(output_dir)
    staging = Path(tempfile.mkdtemp(prefix=f".{output_name}.tmp-", dir=parent))
    os.chmod(staging, 0o700)
    try:
        values = {
            "ninja-compdb.json": ninja_compdb_value,
            "ninja-deps.bin": ninja_deps_database_value,
            "ninja-deps.txt": ninja_deps_projection_value,
            "ninja-log.txt": ninja_log_value,
            "object.bin": object_value,
            "record.json": canonical_json(record),
            "rules.ninja": rules_ninja_value,
            "source.bin": source_value,
        }
        if frozenset(values) != LINK_CAPTURE_FILES:
            fail("internal link capture file allowlist mismatch")
        for name, value in values.items():
            _write_exclusive(staging / name, value)
        _fsync_directory(staging)
        final = parent / output_name
        _rename_noreplace(staging, final)
        _fsync_directory(parent)
        return record
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _load_link_evidence(
    release_spec: Path,
    expected_environment: str,
    isolated_build_root: Path,
    build_context: Path,
    source_manifest: Path,
    toolchain_manifest: Path,
    platformio_core_dir: Path,
    capture_dir: Path,
) -> tuple[dict[str, object], str, dict[Path, bytes], dict[str, bytes]]:
    spec, spec_digest = parse_release_spec(release_spec)
    if spec.environment != expected_environment:
        fail("link evidence environment differs from release spec")
    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    context, context_bytes = _read_json(
        build_context, "production build context", 128 * 1024
    )
    _validate_build_root_record(context, root)
    source_manifest_bytes = _read_regular(
        source_manifest, "production source manifest", 32 * 1024 * 1024
    )
    toolchain_manifest_bytes = _read_regular(
        toolchain_manifest, "production toolchain manifest", 32 * 1024 * 1024
    )
    capture = _private_directory(
        capture_dir, "private post-link evidence", require_empty=False
    )
    if frozenset(entry.name for entry in capture.iterdir()) != LINK_CAPTURE_FILES:
        fail("private post-link evidence file allowlist mismatch")
    raw_values: dict[str, bytes] = {}
    for name, maximum in (
        ("ninja-compdb.json", 256 * 1024 * 1024),
        ("ninja-deps.bin", 64 * 1024 * 1024),
        ("ninja-deps.txt", 256 * 1024 * 1024),
        ("ninja-log.txt", 64 * 1024 * 1024),
        ("object.bin", 32 * 1024 * 1024),
        ("record.json", 256 * 1024),
        ("rules.ninja", 16 * 1024 * 1024),
        ("source.bin", 1),
    ):
        value, status = _capture_regular_with_stat(
            capture / name, f"private post-link {name}", maximum
        )
        if stat.S_IMODE(status.st_mode) != 0o600:
            fail("private post-link evidence files must have exact mode 600")
        raw_values[name] = value
    try:
        record = _decode_json_object(raw_values["record.json"], "post-link evidence")
    except OtaReleaseError as error:
        fail(str(error))
    if canonical_json(record) != raw_values["record.json"]:
        fail("post-link evidence record must be canonical JSON")
    expected_keys = {
        "bindings",
        "buildContextSha256",
        "compileRecordSha256",
        "environment",
        "effectiveArgumentsSha256",
        "imageRole",
        "inputs",
        "invocationNonce",
        "ninjaCommandBindingSha256",
        "ninjaProjections",
        "producerVersion",
        "rawArgumentsSha256",
        "releaseSpecSha256",
        "schema",
        "sourceManifestSha256",
        "toolchainManifestSha256",
    }
    if set(record) != expected_keys:
        fail("post-link evidence record key allowlist mismatch")
    invocation = context.get("invocation")
    if (
        not isinstance(invocation, dict)
        or record.get("schema") != LINK_CAPTURE_SCHEMA
        or not _is_plain_int(record.get("schema"))
        or record.get("producerVersion") != BUILD_EVIDENCE_PRODUCER
        or record.get("environment") != expected_environment
        or record.get("imageRole") != spec.image_role
        or not _is_plain_int(record.get("imageRole"))
        or record.get("invocationNonce") != invocation.get("nonce")
        or _require_sha256(
            record.get("releaseSpecSha256"), "link releaseSpecSha256"
        )
        != spec_digest
        or _require_sha256(
            record.get("buildContextSha256"), "link buildContextSha256"
        )
        != hashlib.sha256(context_bytes).hexdigest()
        or _require_sha256(
            record.get("sourceManifestSha256"), "link sourceManifestSha256"
        )
        != hashlib.sha256(source_manifest_bytes).hexdigest()
        or _require_sha256(
            record.get("toolchainManifestSha256"), "link toolchainManifestSha256"
        )
        != hashlib.sha256(toolchain_manifest_bytes).hexdigest()
    ):
        fail("post-link evidence release/build binding mismatch")
    environment_root = (root / expected_environment).resolve(strict=True)
    compile_commands_path = environment_root / "compile_commands.json"
    compile_commands_value = _read_regular(
        compile_commands_path, "production compile commands", 64 * 1024 * 1024
    )
    build_ninja_path = environment_root / "build.ninja"
    rules_ninja_path = environment_root / "CMakeFiles/rules.ninja"
    ninja_deps_database_path = environment_root / ".ninja_deps"
    ninja_log_path = environment_root / ".ninja_log"
    build_ninja_value = _read_regular(
        build_ninja_path, "production Ninja build graph", BUILD_NINJA_MAX_BYTES
    )
    rules_ninja_value = _read_regular(
        rules_ninja_path, "production Ninja rules", 16 * 1024 * 1024
    )
    (
        compile_record,
        raw_arguments,
        effective_arguments,
        _,
        source_path,
        object_path,
        depfile_path,
        ninja_command_binding_sha256,
    ) = _pinned_generated_compile_record(
        compile_commands_value,
        build_ninja_value,
        rules_ninja_value,
        raw_values["ninja-compdb.json"],
        environment_root,
        root,
        platformio_core_dir,
    )
    if (
        _require_sha256(
            record.get("compileRecordSha256"), "link compileRecordSha256"
        )
        != hashlib.sha256(canonical_json(compile_record)).hexdigest()
        or _require_sha256(record.get("rawArgumentsSha256"), "link rawArgumentsSha256")
        != hashlib.sha256(
            "\x00".join(raw_arguments).encode("utf-8")
        ).hexdigest()
        or _require_sha256(
            record.get("effectiveArgumentsSha256"),
            "link effectiveArgumentsSha256",
        )
        != hashlib.sha256(
            "\x00".join(effective_arguments).encode("utf-8")
        ).hexdigest()
        or _require_sha256(
            record.get("ninjaCommandBindingSha256"),
            "link ninjaCommandBindingSha256",
        )
        != ninja_command_binding_sha256
    ):
        fail("post-link evidence compile-command binding mismatch")
    projections = record.get("ninjaProjections")
    if not isinstance(projections, dict) or set(projections) != {"compdb", "deps"}:
        fail("post-link evidence Ninja projection allowlist mismatch")
    for name, file_name in (
        ("compdb", "ninja-compdb.json"),
        ("deps", "ninja-deps.txt"),
    ):
        candidate = projections.get(name)
        value = raw_values[file_name]
        if not isinstance(candidate, dict) or set(candidate) != {"sha256", "size"}:
            fail(f"post-link evidence Ninja {name} projection shape mismatch")
        if (
            _require_sha256(candidate.get("sha256"), f"link Ninja {name}.sha256")
            != hashlib.sha256(value).hexdigest()
            or _require_uint(candidate.get("size"), f"link Ninja {name}.size")
            != len(value)
        ):
            fail(f"post-link evidence Ninja {name} projection binding mismatch")
    _decode_ninja_dependencies(raw_values["ninja-deps.txt"], environment_root)
    bindings = record.get("bindings")
    link_paths = {
        "buildNinja": build_ninja_path,
        "compileCommands": compile_commands_path,
        "firmwareElf": environment_root / "firmware.elf",
        "firmwareMap": environment_root / "firmware.map",
        "ninjaDepsDatabase": ninja_deps_database_path,
        "ninjaLog": ninja_log_path,
        "rulesNinja": rules_ninja_path,
    }
    if not isinstance(bindings, dict) or set(bindings) != set(link_paths):
        fail("post-link evidence artifact binding allowlist mismatch")
    for name, path in link_paths.items():
        maximum = (
            BUILD_NINJA_MAX_BYTES
            if name == "buildNinja"
            else 64 * 1024 * 1024
        )
        value = _read_regular(path, f"post-link current {name}", maximum)
        expected = _link_artifact_record(path, value, root)
        candidate = bindings.get(name)
        if not isinstance(candidate, dict) or set(candidate) != set(expected):
            fail(f"post-link evidence {name} binding shape mismatch")
        if (
            _require_sha256(candidate.get("pathSha256"), f"link {name}.pathSha256")
            != expected["pathSha256"]
            or _require_sha256(candidate.get("sha256"), f"link {name}.sha256")
            != expected["sha256"]
            or _require_uint(candidate.get("size"), f"link {name}.size")
            != expected["size"]
        ):
            fail(f"post-link evidence {name} changed after capture")
    inputs = record.get("inputs")
    expected_input_paths = {
        "object": object_path,
        "source": source_path,
    }
    captured_values = {
        "object": raw_values["object.bin"],
        "source": raw_values["source.bin"],
    }
    if not isinstance(inputs, dict) or set(inputs) != set(expected_input_paths):
        fail("post-link evidence input allowlist mismatch")
    restored: dict[Path, bytes] = {}
    input_keys = {
        "device",
        "inode",
        "mode",
        "mtimeNs",
        "pathSha256",
        "sha256",
        "size",
    }
    for name, path in expected_input_paths.items():
        candidate = inputs.get(name)
        value = captured_values[name]
        if not isinstance(candidate, dict) or set(candidate) != input_keys:
            fail(f"post-link evidence {name} input shape mismatch")
        if (
            not _is_plain_int(candidate.get("device"))
            or candidate["device"] < 0
            or not _is_plain_int(candidate.get("inode"))
            or candidate["inode"] <= 0
            or not _is_plain_int(candidate.get("mtimeNs"))
            or candidate["mtimeNs"] < 0
            or not isinstance(candidate.get("mode"), str)
            or re.fullmatch(r"0[0-7]{3}", candidate["mode"]) is None
            or int(candidate["mode"], 8) & 0o022
            or _require_sha256(
                candidate.get("pathSha256"), f"link {name}.pathSha256"
            )
            != hashlib.sha256(os.fsencode(path.relative_to(root))).hexdigest()
            or _require_sha256(candidate.get("sha256"), f"link {name}.sha256")
            != hashlib.sha256(value).hexdigest()
            or _require_uint(candidate.get("size"), f"link {name}.size")
            != len(value)
        ):
            fail(f"post-link evidence {name} input binding mismatch")
        restored[path] = value
    if captured_values["source"] or not captured_values["object"]:
        fail("post-link evidence captured input topology is invalid")
    return (
        record,
        hashlib.sha256(raw_values["record.json"]).hexdigest(),
        restored,
        {
            "ninjaCompdb": raw_values["ninja-compdb.json"],
            "ninjaDepsDatabase": raw_values["ninja-deps.bin"],
            "ninjaDepsProjection": raw_values["ninja-deps.txt"],
            "ninjaLog": raw_values["ninja-log.txt"],
            "rulesNinja": raw_values["rules.ninja"],
        },
    )


def restore_link_evidence(
    release_spec: Path,
    expected_environment: str,
    isolated_build_root: Path,
    build_context: Path,
    source_manifest: Path,
    toolchain_manifest: Path,
    platformio_core_dir: Path,
    capture_dir: Path,
) -> str:
    _, record_sha256, restored, _ = _load_link_evidence(
        release_spec,
        expected_environment,
        isolated_build_root,
        build_context,
        source_manifest,
        toolchain_manifest,
        platformio_core_dir,
        capture_dir,
    )
    for path, value in restored.items():
        if path.is_symlink():
            fail("post-link restored input must not be a symlink")
        if path.exists():
            current, _ = _capture_regular_with_stat(
                path, "existing post-link input", max(1, len(value))
            )
            if not secrets.compare_digest(current, value):
                fail("existing post-link input differs from captured bytes")
            continue
        parent = path.parent.resolve(strict=True)
        root = _validate_isolated_build_root(
            isolated_build_root, require_empty=False
        )
        if not _path_within(parent, root):
            fail("post-link restore destination escapes the build root")
        _write_private(path, value)
    return record_sha256


def _replay_pinned_empty_generated_translation_unit(
    arguments: list[str],
    compiler: Path,
    source: Path,
    output: Path,
    directory: Path,
    index: int,
) -> None:
    """Recompile the pinned empty shim and compare its exact relocatable object."""

    _require_empty_regular_file(source, "pinned empty project-ELF source")
    actual = _read_regular(
        output,
        f"production compile command {index} generated object",
        32 * 1024 * 1024,
    )
    with tempfile.TemporaryDirectory(
        prefix="rangelink-empty-tu-replay-"
    ) as temporary:
        root = Path(temporary)
        os.chmod(root, 0o700)
        replay_object = root / "project_elf_src_esp32.c.o"
        replay_depfile = root / "project_elf_src_esp32.c.o.d"
        command = _replace_single_compile_path_option(
            arguments, "-o", replay_object
        )
        command = _replace_single_compile_path_option(
            command, "-MF", replay_depfile
        )
        command = _replace_single_compile_path_option(
            command, "-MT", replay_object
        )
        command[0] = str(compiler)
        environment = {
            "HOME": "/nonexistent-rangelink-build-home",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.defpath,
        }
        _run_checked(
            command,
            "pinned empty generated translation-unit replay",
            cwd=directory,
            maximum=1024 * 1024,
            environment=environment,
        )
        replayed = _read_regular(
            replay_object,
            "replayed pinned empty generated object",
            32 * 1024 * 1024,
        )
        depfile_value = _read_regular(
            replay_depfile,
            "replayed pinned empty generated depfile",
            1024 * 1024,
        )
        try:
            depfile_text = depfile_value.decode("utf-8").replace("\\\n", " ")
            target_text, separator, dependency_text = depfile_text.partition(":")
            targets = shlex.split(target_text, posix=True)
            dependencies = shlex.split(dependency_text, posix=True)
        except (UnicodeError, ValueError) as error:
            fail(f"replayed pinned empty generated depfile is invalid: {error}")
        if not separator or len(targets) != 1:
            fail("replayed pinned empty generated depfile topology is invalid")
        replay_target = _resolve_compile_path(
            targets[0], root, "replayed pinned empty generated depfile target"
        )
        replay_dependencies = [
            _resolve_compile_path(
                item, directory, "replayed pinned empty generated dependency"
            )
            for item in dependencies
        ]
        if replay_target != replay_object or replay_dependencies != [source]:
            fail(
                "replayed pinned empty generated depfile is not exact source-only"
            )
    if not secrets.compare_digest(actual, replayed):
        fail(
            "pinned empty generated translation unit object differs from exact replay"
        )


def _ninja_logical_lines(text: str) -> list[str]:
    if "\x00" in text or "\r" in text:
        fail("production Ninja graph contains a forbidden control byte")
    logical = text.splitlines()
    # The pinned CMake generator emits no continued build/rule lines.  A
    # home-grown partial implementation of Ninja's odd/even '$' escaping is
    # more dangerous than rejecting drift at this trust boundary.
    if any(line.endswith("$") for line in logical):
        fail("production Ninja graph contains an unsupported continuation")
    return logical


def _ninja_path_identity(token: str, base: Path) -> Path | None:
    if not token or token in {"|", "||"} or "$" in token:
        return None
    candidate = Path(token)
    if not candidate.is_absolute():
        candidate = base / candidate
    return candidate.resolve(strict=False)


def _parse_ninja_rules(text: str) -> dict[str, dict[str, str]]:
    """Parse only the narrow rule-block grammar emitted by pinned CMake/Ninja."""

    rules: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line in _ninja_logical_lines(text):
        if line.startswith("rule "):
            name = line[5:].strip()
            if not name or re.fullmatch(r"[A-Za-z0-9_.-]+", name) is None:
                fail("production Ninja rules contain an invalid rule name")
            if name in rules:
                fail("production Ninja rules contain a duplicate rule")
            rules[name] = {}
            current = name
            continue
        if line.startswith((" ", "\t")):
            if current is None or not line.strip():
                continue
            key, separator, value = line.strip().partition("=")
            key = key.strip()
            value = value.strip()
            if not separator or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) is None:
                fail("production Ninja rules contain a malformed binding")
            if key in rules[current]:
                fail("production Ninja rules contain a duplicate binding")
            rules[current][key] = value
            continue
        if line.strip() and not line.startswith("#"):
            fail("production Ninja rules contain an unaudited top-level statement")
    return rules


def _parse_ninja_build_edges(
    text: str, environment_root: Path
) -> dict[Path, dict[str, object]]:
    """Return exact single-output build edges and their edge-local bindings."""

    edges: dict[Path, dict[str, object]] = {}
    current_outputs: list[Path] = []
    for line in _ninja_logical_lines(text):
        if line.startswith("build "):
            outputs_text, separator, inputs_text = line[6:].partition(":")
            if not separator:
                fail("production Ninja graph contains a malformed build edge")
            output_tokens = outputs_text.split()
            if "|" in output_tokens:
                marker = output_tokens.index("|")
                explicit_tokens = output_tokens[:marker]
                implicit_tokens = output_tokens[marker + 1 :]
            else:
                explicit_tokens = output_tokens
                implicit_tokens = []
            if not explicit_tokens:
                fail("production Ninja graph contains a build edge without output")
            input_tokens = inputs_text.split()
            if not input_tokens:
                fail("production Ninja graph contains a build edge without rule")
            rule = input_tokens[0]
            explicit_inputs: list[Path] = []
            for token in input_tokens[1:]:
                if token in {"|", "||", "|@"}:
                    break
                identity = _ninja_path_identity(token, environment_root)
                if identity is None:
                    fail("production Ninja compile graph uses an unresolved input")
                explicit_inputs.append(identity)
            current_outputs = []
            for token in explicit_tokens:
                identity = _ninja_path_identity(token, environment_root)
                if identity is None:
                    fail("production Ninja compile graph uses an unresolved output")
                if identity in edges:
                    fail("production Ninja graph contains duplicate output edges")
                edges[identity] = {
                    "bindings": {},
                    "explicitInputPaths": explicit_inputs,
                    "explicitOutputCount": len(explicit_tokens),
                    "implicitOutputCount": len(implicit_tokens),
                    "rule": rule,
                }
                current_outputs.append(identity)
            continue
        if line.startswith((" ", "\t")) and line.strip() and current_outputs:
            key, separator, value = line.strip().partition("=")
            key = key.strip()
            value = value.strip()
            if not separator or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) is None:
                fail("production Ninja graph contains a malformed edge binding")
            for output in current_outputs:
                bindings = edges[output]["bindings"]
                assert isinstance(bindings, dict)
                if key in bindings:
                    fail("production Ninja graph contains a duplicate edge binding")
                bindings[key] = value
            continue
        if line.strip() and not line.startswith("#"):
            current_outputs = []
    return edges


def _validate_rules_include(build_ninja_text: str) -> None:
    includes = [
        line.strip()
        for line in _ninja_logical_lines(build_ninja_text)
        if line.strip().startswith("include ")
    ]
    if includes != ["include CMakeFiles/rules.ninja"]:
        fail(
            "production Ninja graph must include exactly one canonical "
            "CMakeFiles/rules.ninja"
        )
    if any(
        line.strip().startswith("subninja ")
        for line in _ninja_logical_lines(build_ninja_text)
    ):
        fail("production Ninja graph contains an unaudited subninja import")
    if any(
        line.strip().startswith(("dyndep =", "rspfile =", "rspfile_content ="))
        or " |@ " in f" {line.strip()} "
        for line in _ninja_logical_lines(build_ninja_text)
    ):
        fail("production Ninja graph contains an unsupported dynamic/rspfile edge")


def _validate_compile_rule(
    rule_name: str, rules: dict[str, dict[str, str]]
) -> dict[str, str]:
    rule = rules.get(rule_name)
    if rule is None:
        fail("production Ninja compile edge references an undefined rule")
    if set(rule) != {"command", "depfile", "deps", "description"}:
        fail("production Ninja compile rule key allowlist drifted")
    if rule.get("depfile") != "$DEP_FILE" or rule.get("deps") != "gcc":
        fail("production Ninja compile rule depfile/deps contract drifted")
    command = rule.get("command")
    if not isinstance(command, str):
        fail("production Ninja compile rule has no command")
    grammar = re.compile(
        r"^\$\{LAUNCHER\}\$\{CODE_CHECK\}"
        r"/[^\s$;&|`]+ "
        r"\$DEFINES \$INCLUDES \$FLAGS "
        r"-MD -MT \$out -MF \$DEP_FILE -o \$out -c \$in$"
    )
    if grammar.fullmatch(command) is None:
        fail("production Ninja compile rule dependency injection drifted")
    variable_names = re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", command)
    used = {left or right for left, right in variable_names}
    if not used.issubset(
        {"LAUNCHER", "CODE_CHECK", "DEFINES", "INCLUDES", "FLAGS", "out", "in", "DEP_FILE"}
    ):
        fail("production Ninja compile rule uses an unaudited command variable")
    return rule


def _decode_ninja_compdb(value: bytes) -> list[dict[str, object]]:
    try:
        records = json.loads(value)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"audited Ninja compdb is invalid JSON: {error}")
    if not isinstance(records, list) or not records or len(records) > 100_000:
        fail("audited Ninja compdb is empty or exceeds its bound")
    for index, record in enumerate(records):
        if not isinstance(record, dict) or set(record) != {
            "command",
            "directory",
            "file",
            "output",
        }:
            fail(f"audited Ninja compdb record {index} has an invalid shape")
        if not all(isinstance(record[key], str) for key in record):
            fail(f"audited Ninja compdb record {index} has invalid fields")
    return records


def _index_ninja_compdb(
    records: list[dict[str, object]], build_root: Path
) -> dict[Path, list[dict[str, object]]]:
    indexed: dict[Path, list[dict[str, object]]] = {}
    for index, record in enumerate(records):
        # `ninja -t compdb` deliberately emits non-compile/custom edges with
        # an empty command.  They are not candidates, but a nonempty command
        # is always bounded to the isolated build root and keyed by output.
        if record["command"] == "":
            continue
        directory = _resolve_compile_path(
            str(record["directory"]),
            build_root,
            f"audited Ninja compdb record {index} directory",
        )
        output = _resolve_compile_path(
            str(record["output"]),
            directory,
            f"audited Ninja compdb record {index} output",
            require_exists=False,
        )
        if not _path_within(directory, build_root) or not _path_within(
            output, build_root
        ):
            fail("audited Ninja compdb nonempty record escapes the build root")
        indexed.setdefault(output, []).append(record)
    return indexed


def _decode_ninja_dependencies(
    value: bytes, environment_root: Path
) -> tuple[dict[Path, dict[str, object]], bytes, dict[str, int]]:
    """Decode raw Ninja v4 dependency bytes without opening the live log."""

    try:
        parsed = parse_ninja_deps_v4(value, environment_root)
    except NinjaDepsV4Error as error:
        fail(f"production Ninja dependency database is invalid: {error}")
    records = {
        output: {
            "dependencies": list(record.dependencies),
            "mtime": record.mtime_ns,
            "sourceRecordIndex": record.source_record_index,
        }
        for output, record in parsed.by_output().items()
    }
    counts = {
        "dependencyRecordCount": parsed.dependency_record_count,
        "nodeCount": parsed.node_count,
        "pathRecordCount": parsed.path_record_count,
        "recordCount": parsed.record_count,
        "supersededDependencyRecordCount": (
            parsed.superseded_dependency_record_count
        ),
    }
    return records, parsed.canonical_projection(), counts


def _decode_ninja_log(
    value: bytes, environment_root: Path
) -> dict[Path, list[dict[str, object]]]:
    try:
        lines = value.decode("utf-8").splitlines()
    except UnicodeError as error:
        fail(f"production Ninja execution log is not UTF-8: {error}")
    if not lines or lines[0] != "# ninja log v7":
        fail("production Ninja execution log version drifted")
    records: dict[Path, list[dict[str, object]]] = {}
    for index, line in enumerate(lines[1:], 1):
        fields = line.split("\t")
        if len(fields) != 5:
            fail(f"production Ninja execution log row {index} is malformed")
        start, end, mtime, output_value, command_hash = fields
        if (
            re.fullmatch(r"[0-9]+", start) is None
            or re.fullmatch(r"[0-9]+", end) is None
            or re.fullmatch(r"[0-9]+", mtime) is None
            or re.fullmatch(r"[0-9a-f]{1,16}", command_hash) is None
        ):
            fail(f"production Ninja execution log row {index} is invalid")
        output = _ninja_path_identity(output_value, environment_root)
        if output is None:
            fail("production Ninja execution log contains an invalid output")
        records.setdefault(output, []).append({
            "commandHash": command_hash,
            "end": int(end, 10),
            "mtime": int(mtime, 10),
            "start": int(start, 10),
        })
    if not records:
        fail("production Ninja execution log is empty")
    return records


def _dependency_options_present(arguments: list[str]) -> bool:
    standalone = {"-M", "-MM", "-MD", "-MMD", "-MF", "-MT", "-MQ", "-MP", "-MG"}
    for argument in arguments:
        if argument in standalone:
            return True
        if any(argument.startswith(option) and argument != option for option in ("-MF", "-MT", "-MQ")):
            return True
        if argument.startswith("-Wp,"):
            fields = argument[4:].split(",")
            if any(field in standalone or field.startswith(("-MF", "-MT", "-MQ")) for field in fields):
                return True
    return False


def _reject_shell_control(command: str, label: str) -> None:
    """Reject shell composition that cannot be represented by audited argv."""

    if any(token in command for token in ("\n", "\r", ";", "&", "|", "`", "$(", "<", ">")):
        fail(f"{label} contains a forbidden shell-control operator")


def _single_compile_source_operand(
    arguments: list[str],
    directory: Path,
    label: str,
    *,
    require_exists: bool = True,
) -> Path:
    positions = [index for index, value in enumerate(arguments) if value == "-c"]
    if len(positions) != 1 or positions[0] + 1 >= len(arguments):
        fail(f"{label} must contain exactly one standalone -c and source operand")
    return _resolve_compile_path(
        arguments[positions[0] + 1],
        directory,
        f"{label} -c source",
        require_exists=require_exists,
    )


def _derive_effective_compile_command(
    *,
    raw_record: dict[str, object],
    effective_record: dict[str, object],
    index: int,
    build_root: Path,
    environment_root: Path,
    edge: dict[str, object],
    rules: dict[str, dict[str, str]],
    response_records: dict[str, dict[str, object]],
) -> tuple[list[str], list[str], Path, Path, Path, Path, str]:
    raw_directory_value = raw_record.get("directory")
    effective_directory_value = effective_record.get("directory")
    if not isinstance(raw_directory_value, str) or not isinstance(effective_directory_value, str):
        fail(f"production compile command {index} directory is invalid")
    raw_directory = _resolve_compile_path(
        raw_directory_value,
        build_root,
        f"production compile command {index} directory",
    )
    effective_directory = _resolve_compile_path(
        effective_directory_value,
        build_root,
        f"audited Ninja compile command {index} directory",
    )
    if raw_directory != effective_directory:
        fail(f"production compile command {index} directory differs from Ninja")
    raw_arguments, _ = _compile_record_arguments(raw_record, index)
    effective_arguments, _ = _compile_record_arguments(effective_record, index)
    if isinstance(raw_record.get("command"), str):
        _reject_shell_control(
            str(raw_record["command"]), f"production compile command {index}"
        )
    if isinstance(effective_record.get("command"), str):
        _reject_shell_control(
            str(effective_record["command"]),
            f"audited Ninja compile command {index}",
        )
    raw_arguments = _expand_compile_arguments(
        raw_arguments, raw_directory, build_root, index, response_records
    )
    effective_arguments = _expand_compile_arguments(
        effective_arguments, effective_directory, build_root, index, response_records
    )
    if _dependency_options_present(raw_arguments):
        fail(
            f"production compile command {index} duplicates Ninja-owned dependency flags"
        )
    output = _single_compile_path_option(
        raw_arguments,
        "-o",
        raw_directory,
        f"production compile command {index}",
        require_exists=False,
    )
    source = _single_compile_source_operand(
        raw_arguments, raw_directory, f"production compile command {index}"
    )
    rule_name = edge.get("rule")
    inputs = edge.get("explicitInputPaths")
    bindings = edge.get("bindings")
    if (
        not isinstance(rule_name, str)
        or not isinstance(inputs, list)
        or inputs != [source]
        or not isinstance(bindings, dict)
        or set(bindings)
        != {
            "DEFINES",
            "DEP_FILE",
            "FLAGS",
            "INCLUDES",
            "OBJECT_DIR",
            "OBJECT_FILE_DIR",
            "TARGET_COMPILE_PDB",
            "TARGET_PDB",
        }
        or edge.get("explicitOutputCount") != 1
        or edge.get("implicitOutputCount") != 0
    ):
        fail(f"production compile command {index} Ninja edge/source contract drifted")
    rule = _validate_compile_rule(rule_name, rules)
    depfile_value = bindings.get("DEP_FILE")
    if not isinstance(depfile_value, str) or not depfile_value:
        fail(f"production compile command {index} Ninja edge has no exact DEP_FILE")
    depfile = _resolve_compile_path(
        depfile_value,
        environment_root,
        f"production compile command {index} Ninja DEP_FILE",
        require_exists=False,
    )
    if depfile != Path(str(output) + ".d") or not _path_within(depfile, build_root):
        fail(f"production compile command {index} Ninja DEP_FILE path drifted")
    injection = ["-MD", "-MT", str(output.relative_to(raw_directory)), "-MF", str(depfile.relative_to(raw_directory))]
    # Ninja may preserve an absolute output/source spelling.  Compare semantic
    # path operands while requiring the injected five-token sequence exactly once.
    candidates: list[int] = []
    for cursor in range(0, len(effective_arguments) - 4):
        if effective_arguments[cursor] != "-MD" or effective_arguments[cursor + 1] != "-MT" or effective_arguments[cursor + 3] != "-MF":
            continue
        target = _resolve_compile_path(
            effective_arguments[cursor + 2], effective_directory,
            f"audited Ninja compile command {index} -MT", require_exists=False,
        )
        candidate_depfile = _resolve_compile_path(
            effective_arguments[cursor + 4], effective_directory,
            f"audited Ninja compile command {index} -MF", require_exists=False,
        )
        if target == output and candidate_depfile == depfile:
            candidates.append(cursor)
    if len(candidates) != 1:
        fail(f"audited Ninja compile command {index} dependency injection is ambiguous")
    cursor = candidates[0]
    reduced = effective_arguments[:cursor] + effective_arguments[cursor + 5 :]
    if reduced != raw_arguments or _dependency_options_present(reduced):
        fail(f"production compile command {index} differs from audited Ninja expansion")
    effective_output = _single_compile_path_option(
        effective_arguments, "-o", effective_directory,
        f"audited Ninja compile command {index}",
        require_exists=False,
    )
    effective_source = _single_compile_source_operand(
        effective_arguments,
        effective_directory,
        f"audited Ninja compile command {index}",
    )
    if effective_output != output or effective_source != source:
        fail(f"audited Ninja compile command {index} path contract drifted")
    binding = {
        "depfilePathSha256": hashlib.sha256(os.fsencode(depfile.relative_to(build_root))).hexdigest(),
        "outputPathSha256": hashlib.sha256(os.fsencode(output.relative_to(build_root))).hexdigest(),
        "ruleCommandSha256": hashlib.sha256(rule["command"].encode("utf-8")).hexdigest(),
        "ruleName": rule_name,
        "sourcePathSha256": hashlib.sha256(os.fsencode(source.relative_to(build_root) if _path_within(source, build_root) else source)).hexdigest(),
    }
    return (
        raw_arguments,
        effective_arguments,
        raw_directory,
        source,
        output,
        depfile,
        hashlib.sha256(canonical_json(binding)).hexdigest(),
    )


def _final_ninja_link_graph(
    text: str, environment_root: Path
) -> tuple[dict[Path, set[Path]], set[Path]]:
    graph: dict[Path, set[Path]] = {}
    unresolved_inputs: set[Path] = set()
    final = (environment_root / "firmware.elf").resolve(strict=True)
    final_edge_count = 0
    for line in _ninja_logical_lines(text):
        if not line.startswith("build "):
            continue
        outputs_text, separator, inputs_text = line[6:].partition(":")
        if not separator:
            fail("production Ninja graph contains a malformed build edge")
        outputs = [
            identity
            for token in outputs_text.split()
            if (identity := _ninja_path_identity(token, environment_root))
            is not None
        ]
        input_tokens = inputs_text.split()
        if not input_tokens:
            fail("production Ninja graph contains a build edge without a rule")
        # Explicit and implicit inputs feed the artifact.  Order-only inputs
        # merely schedule configuration targets and must never make an
        # unbuilt compile-command superset look linked.
        dependency_tokens: list[str] = []
        for token in input_tokens[1:]:
            if token == "|@":
                fail("production final Ninja data closure uses unsupported dyndep")
            if token == "||":
                break
            if token != "|":
                dependency_tokens.append(token)
        inputs: set[Path] = set()
        has_unresolved_input = False
        for token in dependency_tokens:
            identity = _ninja_path_identity(token, environment_root)
            if identity is None:
                has_unresolved_input = True
            else:
                inputs.add(identity)
        for output in outputs:
            if output in graph:
                fail("production Ninja graph contains duplicate output edges")
            graph[output] = inputs
            if has_unresolved_input:
                unresolved_inputs.add(output)
            if output == final:
                final_edge_count += 1
    if final_edge_count != 1:
        fail("production Ninja graph must contain exactly one final firmware.elf edge")
    closure: set[Path] = set()
    pending = [final]
    while pending:
        current = pending.pop()
        if current in closure:
            continue
        if current in unresolved_inputs:
            fail("production final Ninja data closure contains an unresolved input")
        closure.add(current)
        pending.extend(graph.get(current, ()))
    return graph, closure


def _map_has_exact_object_record(
    text: str,
    output: Path,
    environment_root: Path,
    ninja_graph: dict[Path, set[Path]],
    final_closure: set[Path],
) -> bool:
    def hexadecimal(value: str) -> bool:
        return re.fullmatch(r"0x[0-9a-fA-F]+", value) is not None

    for line in text.splitlines():
        fields = line.strip().split()
        if not fields:
            continue
        if len(fields) == 2 and fields[0] == "LOAD":
            candidate = _ninja_path_identity(fields[1], environment_root)
            if candidate == output:
                return True
            continue
        is_contribution = (
            len(fields) >= 4
            and fields[0].startswith(".")
            and hexadecimal(fields[1])
            and hexadecimal(fields[2])
        ) or (
            len(fields) >= 3
            and hexadecimal(fields[0])
            and hexadecimal(fields[1])
        )
        if not is_contribution:
            continue
        artifact = fields[-1]
        archive_match = re.fullmatch(r"(.+\.a)\(([^()]+)\)", artifact)
        if archive_match is None or Path(archive_match.group(2)).name != output.name:
            continue
        archive = _ninja_path_identity(archive_match.group(1), environment_root)
        if archive is None or archive not in final_closure:
            continue
        # A map row naming lib.a(member.o) is only evidence for this exact
        # compiler output when the exact archive edge consumes that output.
        # A flat final-link closure plus a basename comparison is ambiguous:
        # another object with the same basename can otherwise satisfy the row.
        archive_inputs = ninja_graph.get(archive)
        if archive_inputs is None or output not in archive_inputs:
            continue
        if sum(candidate.name == output.name for candidate in archive_inputs) != 1:
            continue
        return True
    return False


def _validate_compile_commands_legacy(
    value: bytes,
    build_ninja: bytes,
    rules_ninja: bytes,
    ninja_compdb: bytes,
    ninja_deps_database: bytes,
    ninja_deps_projection: bytes,
    ninja_log: bytes,
    linker_map: bytes,
    snapshot_root: Path,
    build_workspace_root: Path,
    isolated_build_root: Path,
    platformio_core_dir: Path,
    image_role: int,
    expected_environment: str,
) -> tuple[set[str], dict[str, object]]:
    try:
        commands = json.loads(value)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"production compile commands are invalid JSON: {error}")
    if not isinstance(commands, list) or not commands or len(commands) > 100_000:
        fail("production compile command list is empty or exceeds its bound")
    snapshot = _validate_snapshot_root(snapshot_root, require_empty=False)
    workspace = _private_directory(
        build_workspace_root, "disposable build workspace", require_empty=False
    )
    build_root = _validate_isolated_build_root(
        isolated_build_root, require_empty=False
    )
    core = platformio_core_dir.expanduser().resolve(strict=True)
    environment_root = (build_root / expected_environment).resolve(strict=True)
    try:
        ninja_text = build_ninja.decode("utf-8")
        rules_text = rules_ninja.decode("utf-8")
        linker_map_text = linker_map.decode("utf-8")
    except UnicodeError as error:
        fail(f"production build/link graph is not UTF-8: {error}")
    _validate_rules_include(ninja_text)
    ninja_rules = _parse_ninja_rules(rules_text)
    ninja_edges = _parse_ninja_build_edges(ninja_text, environment_root)
    ninja_graph, final_closure = _final_ninja_link_graph(
        ninja_text, environment_root
    )
    ninja_compdb_index = _index_ninja_compdb(
        _decode_ninja_compdb(ninja_compdb), build_root
    )
    ninja_dependencies = _decode_ninja_dependencies(
        ninja_deps_projection, environment_root
    )
    ninja_execution = _decode_ninja_log(ninja_log, environment_root)
    linked_compile_outputs: set[Path] = set()
    for output in final_closure:
        edge = ninja_edges.get(output)
        if edge is None:
            continue
        rule_name = edge.get("rule")
        if not isinstance(rule_name, str):
            continue
        rule = ninja_rules.get(rule_name)
        if not isinstance(rule, dict):
            continue
        if rule.get("depfile") == "$DEP_FILE" or rule.get("deps") == "gcc":
            _validate_compile_rule(rule_name, ninja_rules)
            linked_compile_outputs.add(output)
    expected_production_main = workspace / "firmware/src/production_main.cpp"
    expected_network_manager = (
        workspace
        / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
    )
    production_main_seen = False
    network_manager_seen = False
    referenced_workspace_paths: set[str] = set()
    response_records: dict[str, dict[str, object]] = {}
    normalized_commands: list[dict[str, object]] = []
    workspace_translation_units = 0
    workspace_outputs: list[Path] = []
    pinned_generated_outputs: list[Path] = []
    pinned_generated_command: dict[str, object] | None = None
    compile_record_outputs: set[Path] = set()

    def validate_input(path: Path, label: str) -> None:
        if _path_within(path, workspace):
            relative = path.relative_to(workspace).as_posix()
            authority = snapshot / relative
            if not authority.is_file() or authority.is_symlink():
                fail(f"{label} is not present in the sealed source snapshot")
            working_value = _read_source_regular(path, label, 64 * 1024 * 1024)
            authority_value = _read_source_regular(
                authority, f"sealed {label}", 64 * 1024 * 1024
            )
            if not secrets.compare_digest(working_value, authority_value):
                fail(f"{label} differs from the sealed source snapshot")
            referenced_workspace_paths.add(relative)
            return
        if _path_within(path, core) or _path_within(path, build_root):
            return
        fail(f"{label} escapes the sealed workspace, build root, and audited toolchain")

    def dependency_identity(path: Path, label: str) -> dict[str, object]:
        validate_input(path, label)
        value = _read_source_regular(path, label, 64 * 1024 * 1024)
        if _path_within(path, workspace):
            path_class = "sealed-workspace"
            identity = path.relative_to(workspace).as_posix()
        elif _path_within(path, core):
            path_class = "audited-toolchain"
            identity = hashlib.sha256(
                os.fsencode(path.relative_to(core))
            ).hexdigest()
        else:
            path_class = "audited-build-generated"
            identity = hashlib.sha256(
                os.fsencode(path.relative_to(build_root))
            ).hexdigest()
        return {
            "class": path_class,
            "identity": identity,
            "sha256": hashlib.sha256(value).hexdigest(),
            "size": len(value),
        }

    def dependency_projection(
        output: Path, source: Path, index: int, *, pinned_empty: bool
    ) -> tuple[str, str]:
        candidate = ninja_dependencies.get(output)
        if candidate is None:
            if not pinned_empty:
                fail(
                    f"linked production compile command {index} has no Ninja "
                    "dependency entry"
                )
            dependencies = [source]
            mode = "replayed-pinned-empty-source-v1"
        else:
            if candidate.get("status") != "VALID":
                fail(
                    f"linked production compile command {index} has stale Ninja "
                    "dependencies"
                )
            dependencies = candidate.get("dependencies")
            if not isinstance(dependencies, list) or source not in dependencies:
                fail(
                    f"linked production compile command {index} Ninja dependencies "
                    "omit its source"
                )
            if pinned_empty and dependencies != [source]:
                fail("pinned empty project-ELF Ninja dependency set is not source-only")
            mode = "ninja-deps-gcc-v1"
        identities = [
            dependency_identity(
                dependency,
                f"production compile command {index} dependency",
            )
            for dependency in dependencies
        ]
        return mode, hashlib.sha256(canonical_json(identities)).hexdigest()

    for index, record in enumerate(commands):
        if not isinstance(record, dict) or set(record) not in (
            {"command", "directory", "file", "output"},
            {"arguments", "directory", "file", "output"},
        ):
            fail(f"production compile command {index} is not an object")
        file_name = record.get("file")
        directory = record.get("directory")
        output_name = record.get("output")
        if (
            not isinstance(file_name, str)
            or not isinstance(directory, str)
            or not isinstance(output_name, str)
        ):
            fail(f"production compile command {index} has invalid path fields")
        resolved_directory = _resolve_compile_path(
            directory,
            build_root,
            f"production compile command {index} directory",
        )
        if not _path_within(resolved_directory, build_root):
            fail(f"production compile command {index} directory escapes the build")
        declared_output = _resolve_compile_path(
            output_name,
            resolved_directory,
            f"production compile command {index} output metadata",
            require_exists=False,
        )
        if declared_output in compile_record_outputs:
            fail("production compile commands contain a duplicate output record")
        compile_record_outputs.add(declared_output)
        edge = ninja_edges.get(declared_output)
        if edge is None:
            fail(f"production compile command {index} has no exact Ninja build edge")
        effective_candidates = ninja_compdb_index.get(declared_output, [])
        if len(effective_candidates) != 1:
            fail(
                f"production compile command {index} must have exactly one nonempty "
                "audited Ninja compdb record"
            )
        (
            raw_arguments,
            effective_arguments,
            resolved_directory,
            compiled_operand,
            actual_output,
            depfile,
            ninja_command_binding_sha256,
        ) = _derive_effective_compile_command(
            raw_record=record,
            effective_record=effective_candidates[0],
            index=index,
            build_root=build_root,
            environment_root=environment_root,
            edge=edge,
            rules=ninja_rules,
            response_records=response_records,
        )
        parsed_arguments = effective_arguments
        _forbid_test_macros(
            "\x00".join(parsed_arguments).encode("utf-8"),
            f"expanded production compile command {index}",
        )
        compiler = _resolve_compile_path(
            parsed_arguments[0],
            resolved_directory,
            f"production compile command {index} compiler",
        )
        if not _path_within(compiler, core):
            fail(f"production compile command {index} compiler is outside the audited core")
        compiled_file = _resolve_compile_path(
            file_name,
            resolved_directory,
            f"production compile command {index} file metadata",
        )
        if compiled_operand != compiled_file:
            fail(
                f"production compile command {index} file metadata differs from "
                "the actual -c operand"
            )
        validate_input(compiled_file, f"production compile command {index} source")
        if declared_output != actual_output:
            fail(
                f"production compile command {index} output metadata differs "
                "from the actual -o operand"
            )
        if not _path_within(actual_output, build_root) or not _path_within(
            depfile, build_root
        ):
            fail(
                f"production compile command {index} output or depfile escapes "
                "the isolated build root"
            )
        linked = actual_output in linked_compile_outputs
        is_pinned_empty_generated_source = (
            compiled_file
            == build_root
            / expected_environment
            / PINNED_EMPTY_PROJECT_ELF_SOURCE
        )
        if is_pinned_empty_generated_source and linked:
            _replay_pinned_empty_generated_translation_unit(
                parsed_arguments,
                compiler,
                compiled_file,
                actual_output,
                resolved_directory,
                index,
            )
            pinned_generated_outputs.append(actual_output)
        if linked:
            if len(ninja_execution.get(actual_output, [])) != 1:
                fail(
                    f"linked production compile command {index} must have exactly "
                    "one Ninja execution-log row"
                )
            object_value, object_status = _capture_regular_with_stat(
                actual_output,
                f"production compile command {index} object",
                32 * 1024 * 1024,
            )
            dependency_mode, dependency_set_sha256 = dependency_projection(
                actual_output,
                compiled_file,
                index,
                pinned_empty=is_pinned_empty_generated_source,
            )
            dependency_record = ninja_dependencies.get(actual_output)
            if dependency_record is not None:
                dependency_mtime = dependency_record.get("mtime")
                if (
                    not _is_plain_int(dependency_mtime)
                    or dependency_mtime != object_status.st_mtime_ns
                ):
                    fail(
                        f"linked production compile command {index} Ninja dependency "
                        "mtime differs from its object"
                    )
            output_content_sha256: str | None = hashlib.sha256(object_value).hexdigest()
        else:
            dependency_mode = "configured-not-linked-v1"
            dependency_set_sha256 = None
            output_content_sha256 = None
        if _path_within(compiled_file, workspace):
            _require_compile_role_macros(parsed_arguments, image_role, index)
            if linked:
                workspace_translation_units += 1
                workspace_outputs.append(actual_output)
            source_class = "sealed-workspace"
            source_identity = compiled_file.relative_to(workspace).as_posix()
        elif _path_within(compiled_file, build_root):
            if compiled_file.name not in ALLOWED_BUILD_GENERATED_TRANSLATION_UNITS:
                fail(
                    f"production compile command {index} uses an unaudited "
                    "build-generated translation unit"
                )
            if compiled_file.name == PINNED_EMPTY_PROJECT_ELF_SOURCE:
                if not is_pinned_empty_generated_source:
                    fail(
                        "project-ELF generated source is not the exact pinned empty TU"
                    )
                _require_empty_regular_file(
                    compiled_file, "pinned empty project-ELF source"
                )
                source_class = "audited-build-generated-pinned-empty"
            else:
                source_class = "audited-build-generated"
            source_identity = compiled_file.name
        elif _path_within(compiled_file, core):
            source_class = "audited-toolchain"
            source_identity = hashlib.sha256(
                os.fsencode(compiled_file.relative_to(core))
            ).hexdigest()
        else:
            fail(f"production compile command {index} source classification failed")
        normalized_record = {
                "dependencyMode": dependency_mode,
                "dependencySetSha256": dependency_set_sha256,
                "effectiveArgumentsSha256": hashlib.sha256(
                    "\x00".join(effective_arguments).encode("utf-8")
                ).hexdigest(),
                "linked": linked,
                "ninjaCommandBindingSha256": ninja_command_binding_sha256,
                "outputContentSha256": output_content_sha256,
                "outputPathSha256": hashlib.sha256(
                    os.fsencode(actual_output.relative_to(build_root))
                ).hexdigest(),
                "rawArgumentsSha256": hashlib.sha256(
                    "\x00".join(raw_arguments).encode("utf-8")
                ).hexdigest(),
                "sourceClass": source_class,
                "sourceIdentity": source_identity,
            }
        normalized_commands.append(normalized_record)
        if is_pinned_empty_generated_source:
            if pinned_generated_command is not None:
                fail("production compile graph contains duplicate pinned commands")
            source_value = _read_source_regular(
                compiled_file, "pinned empty project-ELF source", 64 * 1024
            )
            pinned_generated_command = {
                "dependencyMode": dependency_mode,
                "effectiveArgumentsSha256": normalized_record[
                    "effectiveArgumentsSha256"
                ],
                "compileRecordSha256": hashlib.sha256(
                    canonical_json(record)
                ).hexdigest(),
                "dependencySetSha256": dependency_set_sha256,
                "depfilePathSha256": hashlib.sha256(
                    os.fsencode(depfile.relative_to(build_root))
                ).hexdigest(),
                "ninjaCommandBindingSha256": ninja_command_binding_sha256,
                "objectPathSha256": normalized_record["outputPathSha256"],
                "objectSha256": normalized_record["outputContentSha256"],
                "rawArgumentsSha256": normalized_record["rawArgumentsSha256"],
                "schema": 2,
                "sourcePathSha256": hashlib.sha256(
                    os.fsencode(compiled_file.relative_to(build_root))
                ).hexdigest(),
                "sourceSha256": hashlib.sha256(source_value).hexdigest(),
            }

        # Forced include/imacros inputs are compiler sources too.  Include
        # directories are recorded so a manager-deleted component cannot be
        # misclassified as unused merely because it is header-only.
        cursor = 1
        while cursor < len(parsed_arguments):
            argument = parsed_arguments[cursor]
            option: str | None = None
            operand: str | None = None
            if argument in {"-include", "-imacros", "-I", "-isystem", "-iquote"}:
                option = argument
                if cursor + 1 >= len(parsed_arguments):
                    fail(f"production compile command {index} has a truncated {argument}")
                operand = parsed_arguments[cursor + 1]
                cursor += 2
            elif argument.startswith("-I") and argument != "-I":
                option, operand = "-I", argument[2:]
                cursor += 1
            elif argument.startswith("-isystem") and argument != "-isystem":
                option, operand = "-isystem", argument[len("-isystem") :]
                cursor += 1
            elif argument.startswith("-iquote") and argument != "-iquote":
                option, operand = "-iquote", argument[len("-iquote") :]
                cursor += 1
            elif argument.startswith("-include") or argument.startswith("-imacros"):
                fail(
                    f"production compile command {index} uses an ambiguous forced input"
                )
            else:
                cursor += 1
            if option is None or operand is None:
                continue
            resolved_input = _resolve_compile_path(
                operand,
                resolved_directory,
                f"production compile command {index} {option} input",
            )
            if option in {"-include", "-imacros"}:
                if not resolved_input.is_file():
                    fail(f"production compile command {index} forced input is not a file")
                validate_input(
                    resolved_input,
                    f"production compile command {index} forced input",
                )
            elif _path_within(resolved_input, workspace):
                referenced_workspace_paths.add(
                    resolved_input.relative_to(workspace).as_posix()
                )
            elif not (
                _path_within(resolved_input, core)
                or _path_within(resolved_input, build_root)
            ):
                fail(
                    f"production compile command {index} include directory escapes "
                    "the sealed workspace, build root, and audited toolchain"
                )
        if linked and file_name.endswith("firmware/src/production_main.cpp"):
            if compiled_file != expected_production_main:
                fail("production_main.cpp was not compiled from the disposable workspace")
            production_main_seen = True
        if linked and file_name.endswith(
            "firmware/managed_components/espressif__network_provisioning/src/manager.c"
        ):
            if compiled_file != expected_network_manager:
                fail(
                    "network_provisioning was not compiled from the disposable "
                    "managed-component workspace"
                )
            network_manager_seen = True
    if not production_main_seen:
        fail("production compile commands do not contain captured production_main.cpp")
    if not network_manager_seen:
        fail(
            "production compile commands do not contain captured "
            "network_provisioning manager.c"
        )
    linked_record_outputs = compile_record_outputs & final_closure
    if linked_record_outputs != linked_compile_outputs:
        fail(
            "production final data closure and compile-command output set differ"
        )
    required_linked_outputs = [*workspace_outputs, *pinned_generated_outputs]
    if len({output.name for output in required_linked_outputs}) != len(
        required_linked_outputs
    ):
        fail("production required linked object basenames are ambiguous")
    for index, output in enumerate(required_linked_outputs):
        if output not in final_closure:
            fail(
                "production Ninja graph does not transitively feed a required "
                f"object to the exact final link edge: command {index}"
            )
        if not _map_has_exact_object_record(
            linker_map_text,
            output,
            environment_root,
            ninja_graph,
            final_closure,
        ):
            fail(
                "production linker map omits an exact required object/LOAD row: "
                f"command {index}"
            )
    response_values = [response_records[name] for name in sorted(response_records)]
    if pinned_generated_command is None:
        fail("production compile graph omits the pinned generated command")
    return referenced_workspace_paths, {
        "commandCount": len(normalized_commands),
        "commandSetSha256": hashlib.sha256(
            canonical_json(normalized_commands)
        ).hexdigest(),
        "linkedCommandCount": len(linked_compile_outputs),
        "linkedWorkspaceObjectCount": len(workspace_outputs),
        "ninjaCompdbSha256": hashlib.sha256(ninja_compdb).hexdigest(),
        "ninjaDependencyDatabaseSha256": hashlib.sha256(
            ninja_deps_database
        ).hexdigest(),
        "ninjaDependencyEntryCount": len(ninja_dependencies),
        "ninjaDependencyProjectionSha256": hashlib.sha256(
            ninja_deps_projection
        ).hexdigest(),
        "ninjaLogSha256": hashlib.sha256(ninja_log).hexdigest(),
        "pinnedGeneratedCommand": pinned_generated_command,
        "responseFileCount": len(response_values),
        "responseFileSetSha256": hashlib.sha256(
            canonical_json(response_values)
        ).hexdigest(),
        "rulesNinjaSha256": hashlib.sha256(rules_ninja).hexdigest(),
        "schema": 2,
        "workspaceTranslationUnitCount": workspace_translation_units,
    }


def _attest_schema3_pinned_empty_project_elf_source(
    build_ninja_text: str,
    environment_root: Path,
    platformio_core_dir: Path,
) -> tuple[Path, Path]:
    """Attest ESP-IDF's disposable empty project-ELF translation unit.

    Schema-3 SCons receipts are the executed-graph authority and do not execute
    this CMake-only dummy edge.  The independent CMake static projection may
    therefore reference an absent source and object.  Absence is acceptable
    only for this exact lexical path after the audited generator and the exact
    source -> object -> firmware.elf Ninja data closure have all been proven;
    this attestation never claims that the dummy compile actually ran.
    """

    core = platformio_core_dir.expanduser().resolve(strict=True)
    project_cmake = (
        core / "packages/framework-espidf/tools/cmake/project.cmake"
    )
    generator = _read_regular(
        project_cmake,
        "audited ESP-IDF project ELF source generator",
        2 * 1024 * 1024,
    )
    if generator.count(PINNED_EMPTY_PROJECT_ELF_GENERATOR) != 1:
        fail("audited ESP-IDF empty project-ELF source generator contract drifted")

    cmake = _resolve_executable(
        core / "packages/tool-cmake/bin/cmake", "audited CMake executable"
    )
    if not _path_within(cmake, core):
        fail("audited CMake executable escapes the PlatformIO core")

    source = environment_root / PINNED_EMPTY_PROJECT_ELF_SOURCE
    object_path = environment_root / PINNED_EMPTY_PROJECT_ELF_OBJECT
    depfile = Path(str(object_path) + ".d")
    edges = _parse_ninja_build_edges(build_ninja_text, environment_root)

    source_edge = edges.get(source)
    expected_source_bindings = {
        "COMMAND": f"cd {environment_root} && {cmake} -E touch {source}",
        "DESC": f"Generating {PINNED_EMPTY_PROJECT_ELF_SOURCE}",
        "restat": "1",
    }
    expected_source_edge_line = (
        f"build {PINNED_EMPTY_PROJECT_ELF_SOURCE} | "
        f"${{cmake_ninja_workdir}}{PINNED_EMPTY_PROJECT_ELF_SOURCE}: CUSTOM_COMMAND"
    )
    if (
        source_edge is None
        or source_edge.get("rule") != "CUSTOM_COMMAND"
        or source_edge.get("explicitInputPaths") != []
        or source_edge.get("explicitOutputCount") != 1
        or source_edge.get("implicitOutputCount") != 1
        or source_edge.get("bindings") != expected_source_bindings
        or _ninja_logical_lines(build_ninja_text).count(expected_source_edge_line) != 1
    ):
        fail("pinned empty project-ELF source generator edge drifted")

    compile_edge = edges.get(object_path)
    compile_bindings = (
        compile_edge.get("bindings") if isinstance(compile_edge, dict) else None
    )
    expected_compile_binding_keys = {
        "DEFINES",
        "DEP_FILE",
        "FLAGS",
        "INCLUDES",
        "OBJECT_DIR",
        "OBJECT_FILE_DIR",
        "TARGET_COMPILE_PDB",
        "TARGET_PDB",
    }
    if (
        compile_edge is None
        or compile_edge.get("rule") != "C_COMPILER__firmware.2eelf_unscanned_"
        or compile_edge.get("explicitInputPaths") != [source]
        or compile_edge.get("explicitOutputCount") != 1
        or compile_edge.get("implicitOutputCount") != 0
        or not isinstance(compile_bindings, dict)
        or set(compile_bindings) != expected_compile_binding_keys
        or _resolve_compile_path(
            str(compile_bindings.get("DEP_FILE", "")),
            environment_root,
            "pinned empty project-ELF Ninja depfile",
            require_exists=False,
        )
        != depfile
        or compile_bindings.get("OBJECT_DIR") != "CMakeFiles/firmware.elf.dir"
        or compile_bindings.get("OBJECT_FILE_DIR")
        != "CMakeFiles/firmware.elf.dir"
    ):
        fail("pinned empty project-ELF compile edge drifted")

    final = environment_root / "firmware.elf"
    final_edge = edges.get(final)
    if (
        final_edge is None
        or final_edge.get("rule") != "CXX_EXECUTABLE_LINKER__firmware.2eelf_"
        or object_path not in final_edge.get("explicitInputPaths", [])
        or final_edge.get("explicitOutputCount") != 1
        or final_edge.get("implicitOutputCount") != 0
    ):
        fail("pinned empty project-ELF object is outside the final Ninja link edge")

    closure: set[Path] = set()
    pending = [final]
    while pending:
        current = pending.pop()
        if current in closure:
            continue
        closure.add(current)
        edge = edges.get(current)
        if edge is None:
            continue
        inputs = edge.get("explicitInputPaths")
        if not isinstance(inputs, list) or not all(
            isinstance(item, Path) for item in inputs
        ):
            fail("production Ninja explicit-input closure is malformed")
        pending.extend(inputs)
    if object_path not in closure or source not in closure:
        fail("pinned empty project-ELF source/object leave the final Ninja data closure")

    try:
        source.lstat()
    except FileNotFoundError:
        pass
    except OSError as error:
        fail(f"pinned empty project-ELF source cannot be inspected: {error}")
    else:
        _require_empty_regular_file(source, "pinned empty project-ELF source")
    return source, object_path


def _validate_sealed_static_projection_authority(
    compile_commands: bytes,
    build_ninja: bytes,
    *,
    projection_authority: object | None,
) -> int:
    """Bind the configuration-only projection to its validated phase receipt."""

    try:
        from scons_execution_trace_consumer import (
            ValidatedStaticProjectionAuthority,
        )
    except ImportError as error:
        fail(f"sealed static projection authority helper is unavailable: {error}")
    if type(projection_authority) is not ValidatedStaticProjectionAuthority:
        fail(
            "Schema-3 static projection requires exactly one validated static "
            "projection authority"
        )
    build_ninja_sha256 = _require_sha256(
        projection_authority.build_ninja_sha256,
        "sealed build.ninja projection digest",
    )
    build_ninja_size = _require_uint(
        projection_authority.build_ninja_size,
        "sealed build.ninja projection size",
        nonzero=True,
    )
    compile_commands_sha256 = _require_sha256(
        projection_authority.compile_commands_sha256,
        "sealed compile_commands.json projection digest",
    )
    compile_commands_size = _require_uint(
        projection_authority.compile_commands_size,
        "sealed compile_commands.json projection size",
        nonzero=True,
    )
    trace_reference_count = _require_uint(
        projection_authority.pinned_project_elf_trace_reference_count,
        "pinned project-ELF trace reference count",
    )
    if (
        build_ninja_size != len(build_ninja)
        or not secrets.compare_digest(
            build_ninja_sha256, hashlib.sha256(build_ninja).hexdigest()
        )
        or compile_commands_size != len(compile_commands)
        or not secrets.compare_digest(
            compile_commands_sha256,
            hashlib.sha256(compile_commands).hexdigest(),
        )
    ):
        fail("live static compile projection differs from its sealed phase receipt")
    return trace_reference_count


def _role_compiled_translation_unit_authority(
    image_role: int,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        return _common_role_compiled_translation_unit_authority(image_role)
    except OtaReleaseError as error:
        fail(str(error))


def _validate_compile_commands(
    value: bytes,
    build_ninja: bytes,
    linker_map: bytes,
    snapshot_root: Path,
    build_workspace_root: Path,
    isolated_build_root: Path,
    platformio_core_dir: Path,
    image_role: int,
    expected_environment: str,
    *,
    projection_authority: object | None = None,
) -> tuple[set[str], dict[str, object]]:
    """Validate the static compile projection without legacy Ninja sidecars.

    Schema-3 SCons receipts own the executed graph.  This independent projection
    still binds every advertised translation unit to the sealed workspace,
    audited toolchain and isolated output root, but deliberately does not revive
    schema-2 ``rules.ninja``/compdb/deps/log capture assumptions.
    """

    try:
        commands = json.loads(value)
        build_ninja_text = build_ninja.decode("utf-8")
        linker_map.decode("utf-8")
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"production static compile projection is invalid: {error}")
    if not isinstance(commands, list) or not commands or len(commands) > 100_000:
        fail("production compile command list is empty or exceeds its bound")
    snapshot = _validate_snapshot_root(snapshot_root, require_empty=False)
    workspace = _private_directory(
        build_workspace_root, "disposable build workspace", require_empty=False
    )
    build_root = _validate_isolated_build_root(
        isolated_build_root, require_empty=False
    )
    core = platformio_core_dir.expanduser().resolve(strict=True)
    environment_root = (build_root / expected_environment).resolve(strict=True)
    if not _path_within(environment_root, build_root):
        fail("production compile environment escapes the isolated build root")

    referenced_workspace_paths: set[str] = set()
    output_paths: dict[Path, StaticProjectionOutputIdentity | None] = {}
    response_records: dict[str, dict[str, object]] = {}
    normalized: list[dict[str, object]] = []
    compiled_workspace_translation_units: set[str] = set()
    production_main_seen = False
    network_manager_seen = False
    pinned_generated_seen = 0
    expected_pinned_source = environment_root / PINNED_EMPTY_PROJECT_ELF_SOURCE
    expected_pinned_object = environment_root / PINNED_EMPTY_PROJECT_ELF_OBJECT

    def path_is_absent(path: Path, label: str) -> bool:
        try:
            path.lstat()
        except FileNotFoundError:
            return True
        except OSError as error:
            fail(f"{label} cannot be inspected safely: {error}")
        return False

    pinned_source_absent = path_is_absent(
        expected_pinned_source, "pinned empty project-ELF source"
    )
    pinned_object_absent = path_is_absent(
        expected_pinned_object, "pinned empty project-ELF object"
    )
    projection_trace_reference_count = (
        _validate_sealed_static_projection_authority(
            value,
            build_ninja,
            projection_authority=projection_authority,
        )
    )
    ninja_edges = _parse_ninja_build_edges(build_ninja_text, environment_root)
    validated_search_directories: dict[
        Path,
        tuple[CompileDirectoryIdentity, Path | None, CompileDirectoryIdentity | None],
    ] = {}

    def validate_input(path: Path, label: str) -> str:
        if _path_within(path, workspace):
            relative = path.relative_to(workspace).as_posix()
            authority = snapshot / relative
            if not authority.is_file() or authority.is_symlink():
                fail(f"{label} is absent from the sealed source snapshot")
            working = _read_source_regular(path, label, 64 * 1024 * 1024)
            sealed = _read_source_regular(
                authority, f"sealed {label}", 64 * 1024 * 1024
            )
            if not secrets.compare_digest(working, sealed):
                fail(f"{label} differs from the sealed source snapshot")
            referenced_workspace_paths.add(relative)
            return relative
        if _path_within(path, core):
            return "toolchain:" + hashlib.sha256(
                os.fsencode(path.relative_to(core))
            ).hexdigest()
        if _path_within(path, build_root):
            return "build:" + hashlib.sha256(
                os.fsencode(path.relative_to(build_root))
            ).hexdigest()
        fail(f"{label} escapes the sealed workspace, build root and audited toolchain")

    def require_sealed_directory_chain(path: Path, label: str) -> None:
        cursor = path
        while True:
            try:
                status = cursor.lstat()
            except OSError as error:
                fail(f"{label} directory ancestry cannot be inspected: {error}")
            if (
                stat.S_ISLNK(status.st_mode)
                or not stat.S_ISDIR(status.st_mode)
                or status.st_uid != os.getuid()
                or stat.S_IMODE(status.st_mode) & 0o222
            ):
                fail(f"{label} directory ancestry is not sealed")
            if cursor == snapshot:
                return
            if not _path_within(cursor, snapshot) or cursor.parent == cursor:
                fail(f"{label} directory ancestry escapes the sealed snapshot")
            cursor = cursor.parent

    def validate_search_directory(value: str, base: Path, label: str) -> None:
        if not value:
            fail(f"{label} directory operand is empty")
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = base / candidate
        normalized = Path(os.path.abspath(os.fspath(candidate)))
        if candidate != normalized:
            fail(f"{label} must use a canonical directory path without traversal")
        candidate = normalized
        if candidate in validated_search_directories:
            return
        search, search_identity = _resolve_compile_directory(value, base, label)
        if _path_within(search, workspace):
            relative = search.relative_to(workspace)
            authority, authority_identity = _resolve_compile_directory(
                str(snapshot / relative),
                snapshot,
                f"sealed {label}",
            )
            if authority != snapshot / relative:
                fail(f"{label} differs from its sealed workspace directory")
            require_sealed_directory_chain(authority, f"sealed {label}")
            validated_search_directories[search] = (
                search_identity,
                authority,
                authority_identity,
            )
            return
        if _path_within(search, core) or _path_within(search, build_root):
            validated_search_directories[search] = (search_identity, None, None)
            return
        fail(
            f"{label} directory escapes the sealed workspace, build root and "
            "audited toolchain"
        )

    def validate_forced_input(
        value: str,
        base: Path,
        label: str,
        *,
        joined: bool,
    ) -> None:
        if joined and (
            not value
            or not os.path.isabs(value)
            or os.path.normpath(value) != value
        ):
            fail(f"{label} has an ambiguous joined forced-input path")
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = base / candidate
        lexical = Path(os.path.abspath(os.fspath(candidate)))
        include = _resolve_compile_path(value, base, label)
        try:
            status = lexical.lstat()
        except OSError as error:
            fail(f"{label} cannot be inspected safely: {error}")
        if (
            stat.S_ISLNK(status.st_mode)
            or not stat.S_ISREG(status.st_mode)
            or include != lexical
        ):
            fail(f"{label} must be an exact non-symlink regular file")
        validate_input(include, label)

    for index, record in enumerate(commands):
        if not isinstance(record, dict) or set(record) not in (
            {"command", "directory", "file", "output"},
            {"arguments", "directory", "file", "output"},
        ):
            fail(f"production compile command {index} has an unexpected schema")
        directory_value = record.get("directory")
        file_value = record.get("file")
        output_value = record.get("output")
        if not all(isinstance(item, str) and item for item in (
            directory_value, file_value, output_value
        )):
            fail(f"production compile command {index} has invalid path fields")
        assert isinstance(directory_value, str)
        assert isinstance(file_value, str)
        assert isinstance(output_value, str)
        directory, _ = _resolve_compile_directory(
            directory_value,
            build_root,
            f"production compile command {index} directory",
        )
        if not _path_within(directory, build_root):
            fail(f"production compile command {index} directory escapes the build")
        arguments, _ = _compile_record_arguments(record, index)
        if isinstance(record.get("command"), str):
            _reject_shell_control(
                str(record["command"]), f"production compile command {index}"
            )
        arguments = _expand_compile_arguments(
            arguments, directory, build_root, index, response_records
        )
        if not arguments:
            fail(f"production compile command {index} has no argv")
        _forbid_test_macros(
            "\x00".join(arguments).encode("utf-8"),
            f"production compile command {index}",
        )
        compiler = _resolve_compile_path(
            arguments[0], directory, f"production compile command {index} compiler"
        )
        if not _path_within(compiler, core):
            fail(f"production compile command {index} compiler is unaudited")
        source_positions = [
            cursor for cursor, argument in enumerate(arguments) if argument == "-c"
        ]
        pinned_lexical_identity = (
            file_value == str(expected_pinned_source)
            and len(source_positions) == 1
            and source_positions[0] + 1 < len(arguments)
            and arguments[source_positions[0] + 1] == str(expected_pinned_source)
        )
        source = _single_compile_source_operand(
            arguments,
            directory,
            f"production compile command {index}",
            require_exists=not (
                pinned_lexical_identity and pinned_source_absent
            ),
        )
        metadata_source = _resolve_compile_path(
            file_value,
            directory,
            f"production compile command {index} file",
            require_exists=not (
                pinned_lexical_identity and pinned_source_absent
            ),
        )
        if source != metadata_source:
            fail(f"production compile command {index} source metadata differs from argv")
        output_operand = _single_compile_path_option_operand(
            arguments,
            "-o",
            f"production compile command {index}",
        )
        if output_operand != output_value:
            fail(
                f"production compile command {index} output metadata differs "
                "lexically from argv"
            )
        output, output_identity = _inspect_static_projection_output(
            output_operand,
            directory,
            environment_root,
            f"production compile command {index} output",
        )
        if output in output_paths:
            fail("production compile commands contain a duplicate output")
        output_paths[output] = output_identity

        source_suffix = source.suffix
        expected_rule_prefix = (
            "C_COMPILER"
            if source_suffix == ".c"
            else (
                "CXX_COMPILER"
                if source_suffix in {".cc", ".cpp", ".cxx"}
                else "ASM_COMPILER" if source_suffix in {".s", ".S"} else None
            )
        )
        static_edge = ninja_edges.get(output)
        static_rule = (
            static_edge.get("rule") if isinstance(static_edge, dict) else None
        )
        if (
            expected_rule_prefix is None
            or not isinstance(static_rule, str)
            or not (
                static_rule == expected_rule_prefix
                or static_rule.startswith(expected_rule_prefix + "__")
            )
            or static_edge.get("explicitInputPaths") != [source]
            or static_edge.get("explicitOutputCount") != 1
            or static_edge.get("implicitOutputCount") != 0
        ):
            fail(
                f"production compile command {index} lacks its exact sealed "
                "Ninja compile edge/source/output shape"
            )

        is_pinned_generated = source.name == PINNED_EMPTY_PROJECT_ELF_SOURCE
        if is_pinned_generated:
            if (
                not pinned_lexical_identity
                or source != expected_pinned_source
                or metadata_source != expected_pinned_source
                or output != expected_pinned_object
            ):
                fail(
                    "project-ELF generated source/object lack their exact pinned "
                    "lexical identity"
                )
            pinned_generated_seen += 1
            if pinned_generated_seen != 1:
                fail("production compile commands contain duplicate pinned empty TUs")
            attested_source, attested_object = (
                _attest_schema3_pinned_empty_project_elf_source(
                    build_ninja_text, environment_root, core
                )
            )
            if source != attested_source or output != attested_object:
                fail("pinned empty project-ELF compile record differs from its graph")
            if pinned_source_absent or pinned_object_absent:
                if projection_trace_reference_count != 0:
                    fail(
                        "missing pinned empty project-ELF artifacts are referenced "
                        "by the executed SCons trace"
                    )
            if not pinned_object_absent:
                _read_source_regular(
                    output,
                    "pinned empty project-ELF object",
                    64 * 1024 * 1024,
                )
            if (
                path_is_absent(
                    expected_pinned_source,
                    "pinned empty project-ELF source",
                )
                != pinned_source_absent
                or path_is_absent(
                    expected_pinned_object,
                    "pinned empty project-ELF object",
                )
                != pinned_object_absent
            ):
                fail(
                    "pinned empty project-ELF artifact presence changed during "
                    "static projection validation"
                )

        if _path_within(source, workspace):
            # CMake's compdb is source authority, not the executed SCons argv.
            # Exact production/role macro enforcement belongs to Schema-3 trace.
            source_identity = validate_input(
                source, f"production compile command {index} source"
            )
            compiled_workspace_translation_units.add(source_identity)
            if source == workspace / "firmware/src/production_main.cpp":
                production_main_seen = True
            if source == (
                workspace
                / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
            ):
                network_manager_seen = True
        elif _path_within(source, build_root):
            if source.name not in ALLOWED_BUILD_GENERATED_TRANSLATION_UNITS:
                fail(
                    f"production compile command {index} uses an unaudited "
                    "build-generated translation unit"
                )
            source_identity = validate_input(
                source, f"production compile command {index} generated source"
            )
        else:
            source_identity = validate_input(
                source, f"production compile command {index} source"
            )

        cursor = 1
        while cursor < len(arguments):
            argument = arguments[cursor]
            option: str | None = None
            operand: str | None = None
            joined_forced_input = False
            if argument in {"-include", "-imacros", "-I", "-isystem", "-iquote"}:
                option = argument
                if cursor + 1 >= len(arguments):
                    fail(f"production compile command {index} has truncated {argument}")
                operand = arguments[cursor + 1]
                cursor += 2
            elif argument.startswith("-I") and argument != "-I":
                option, operand = "-I", argument[2:]
                cursor += 1
            elif argument.startswith("-isystem") and argument != "-isystem":
                option, operand = "-isystem", argument[len("-isystem") :]
                cursor += 1
            elif argument.startswith("-iquote") and argument != "-iquote":
                option, operand = "-iquote", argument[len("-iquote") :]
                cursor += 1
            elif argument.startswith("-include") and argument != "-include":
                option, operand = "-include", argument[len("-include") :]
                joined_forced_input = True
                cursor += 1
            elif argument.startswith("-imacros") and argument != "-imacros":
                option, operand = "-imacros", argument[len("-imacros") :]
                joined_forced_input = True
                cursor += 1
            else:
                cursor += 1
            if option is None or operand is None:
                continue
            label = f"production compile command {index} {option} input"
            if option in {"-include", "-imacros"}:
                validate_forced_input(
                    operand,
                    directory,
                    label,
                    joined=joined_forced_input,
                )
            else:
                validate_search_directory(operand, directory, label)

        normalized.append(
            {
                "argumentsSha256": hashlib.sha256(
                    "\x00".join(arguments).encode("utf-8")
                ).hexdigest(),
                "outputSha256": hashlib.sha256(
                    os.fsencode(output.relative_to(build_root))
                ).hexdigest(),
                "sourceIdentity": source_identity,
            }
        )

    if pinned_generated_seen != 1:
        fail("production compile commands omit the pinned empty project-ELF TU")
    if not production_main_seen or not network_manager_seen:
        fail(
            "production compile commands omit production_main.cpp or the "
            "network_provisioning manager"
        )
    for output, identity in sorted(
        output_paths.items(), key=lambda item: os.fsencode(item[0])
    ):
        rechecked, rechecked_identity = _inspect_static_projection_output(
            str(output),
            output.parent,
            environment_root,
            "production compile output recheck",
        )
        if rechecked != output or rechecked_identity != identity:
            fail("production compile output changed after it was validated")
    for search, (search_identity, authority, authority_identity) in sorted(
        validated_search_directories.items(), key=lambda item: os.fsencode(item[0])
    ):
        _resolve_compile_directory(
            str(search),
            search.parent,
            "production compile search path recheck",
            expected_identity=search_identity,
        )
        if authority is not None:
            assert authority_identity is not None
            rechecked, _ = _resolve_compile_directory(
                str(authority),
                authority.parent,
                "sealed production compile search path recheck",
                expected_identity=authority_identity,
            )
            if rechecked != authority:
                fail("sealed production compile search path changed")
            require_sealed_directory_chain(
                rechecked,
                "sealed production compile search path recheck",
            )
    return referenced_workspace_paths, {
        "commandCount": len(normalized),
        "commandSetSha256": hashlib.sha256(canonical_json(normalized)).hexdigest(),
        "imageRole": image_role,
        "responseFileCount": len(response_records),
        "schema": 3,
        "workspaceTranslationUnitCount": len(
            compiled_workspace_translation_units
        ),
        "workspaceTranslationUnitSetSha256": hashlib.sha256(
            canonical_json(sorted(compiled_workspace_translation_units))
        ).hexdigest(),
    }


def _validate_workspace_after_build(
    workspace_root: Path,
    snapshot_root: Path,
    manifest: dict[str, object],
    referenced_workspace_paths: set[str],
    compile_commands: bytes,
    linker_map: bytes,
) -> None:
    workspace = _private_directory(
        workspace_root, "disposable build workspace", require_empty=False
    )
    snapshot = _validate_snapshot_root(snapshot_root, require_empty=False)
    records = manifest.get("files")
    if not isinstance(records, list) or not records:
        fail("source manifest is unavailable for build-workspace verification")
    expected: dict[str, dict[str, object]] = {}
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size"}:
            fail("source manifest contains an invalid build-workspace record")
        relative = record.get("path")
        if not isinstance(relative, str):
            fail("source manifest build-workspace path is invalid")
        _safe_relative_path(relative, "source manifest build workspace")
        expected[relative] = record

    actual_files = set(_walk_regular_files(workspace, ".", "build workspace"))
    additions = sorted(actual_files - set(expected))
    if additions:
        fail(f"disposable build workspace contains added files: {additions[:8]}")

    expected_directories = {workspace}
    for relative in actual_files:
        cursor = (workspace / relative).parent
        while cursor != workspace:
            expected_directories.add(cursor)
            cursor = cursor.parent
    for directory, names, _ in os.walk(workspace, topdown=True, followlinks=False):
        directory_path = Path(directory)
        for name in names:
            child = directory_path / name
            if child.is_symlink():
                fail("disposable build workspace contains a directory symlink")
        if directory_path not in expected_directories:
            fail(
                "disposable build workspace contains an added or renamed directory: "
                f"{directory_path.relative_to(workspace)}"
            )

    for relative in sorted(actual_files):
        record = expected[relative]
        value = _read_source_regular(
            workspace / relative,
            f"disposable build workspace {relative}",
            64 * 1024 * 1024,
        )
        authority = _read_source_regular(
            snapshot / relative,
            f"sealed build authority {relative}",
            64 * 1024 * 1024,
        )
        if (
            len(value) != record.get("size")
            or hashlib.sha256(value).hexdigest() != record.get("sha256")
            or not secrets.compare_digest(value, authority)
        ):
            fail(f"disposable build workspace input changed: {relative}")

    missing = sorted(set(expected) - actual_files)
    if missing:
        fail(
            "component manager or build process deleted captured source inputs: "
            f"{missing[:8]}"
        )


def _audited_esptool_invocation(
    platformio_core_dir: Path, esptool_path: Path
) -> tuple[list[str], dict[str, str]]:
    core = platformio_core_dir.expanduser().resolve(strict=True)
    expected_tool = (core / "penv/bin/esptool").resolve(strict=True)
    tool = _resolve_executable(esptool_path, "esptool executable")
    if tool != expected_tool:
        fail("esptool must be the launcher captured inside the audited PlatformIO core")
    python_launcher = core / "penv/bin/python"
    # Preserve the venv launcher path when executing. Resolving this symlink to
    # the base interpreter discards pyvenv.cfg discovery and therefore the
    # audited core's site-packages (including esptool itself).
    _resolve_executable(
        python_launcher, "audited PlatformIO Python interpreter"
    )
    environment = {
        "HOME": "/nonexistent-rangelink-build-home",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": os.defpath,
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return [str(python_launcher), "-I", "-B", str(tool)], environment


def _verify_with_esptool(
    platformio_core_dir: Path, esptool_path: Path, firmware: bytes
) -> None:
    command_prefix, environment = _audited_esptool_invocation(
        platformio_core_dir, esptool_path
    )
    version = _run_checked(
        [*command_prefix, "version"],
        "esptool version",
        environment=environment,
    ).decode(
        "utf-8", "replace"
    )
    observed_versions = re.findall(
        r"(?<![0-9.])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9.])", version
    )
    if not observed_versions or set(observed_versions) != {PINNED_ESPTOOL_VERSION}:
        fail(
            "esptool version differs from the pinned canonical image contract: "
            f"expected {PINNED_ESPTOOL_VERSION}"
        )
    major = int(PINNED_ESPTOOL_VERSION.split(".", 1)[0])
    command = "image-info" if major >= 5 else "image_info"
    with tempfile.TemporaryDirectory(prefix="rangelink-esptool-image-") as temporary:
        root = Path(temporary)
        os.chmod(root, 0o700)
        snapshot = root / "firmware.bin"
        _write_private(snapshot, firmware)
        arguments = ["--chip", "esp32", command]
        if major < 5:
            arguments.extend(("--version", "2"))
        arguments.append(str(snapshot))
        output = _run_checked(
            [*command_prefix, *arguments],
            "official esptool image verification",
            cwd=root,
            maximum=1024 * 1024,
            environment=environment,
        )
        if not output.strip():
            fail("official esptool image verification returned no audit output")


def _verify_elf_image_equivalence(
    platformio_core_dir: Path,
    esptool_path: Path,
    elf: bytes,
    firmware: bytes,
    arguments: tuple[str, ...],
    label: str,
) -> None:
    """Rebuild an image with the producer-owned canonical unpadded argv."""

    rebuilt = _reconstruct_elf_image(
        platformio_core_dir, esptool_path, elf, arguments, label
    )
    if not secrets.compare_digest(rebuilt, firmware):
        fail(
            f"production {label} binary is not the exact pinned unpadded "
            f"esptool image of its ELF"
        )


def _reconstruct_elf_image(
    platformio_core_dir: Path,
    esptool_path: Path,
    elf: bytes,
    arguments: tuple[str, ...],
    label: str,
) -> bytes:
    """Return canonical unpadded image bytes from one immutable ELF snapshot."""

    command_prefix, environment = _audited_esptool_invocation(
        platformio_core_dir, esptool_path
    )
    with tempfile.TemporaryDirectory(prefix="rangelink-esptool-elf-") as temporary:
        root = Path(temporary)
        os.chmod(root, 0o700)
        elf_path = root / "firmware.elf"
        rebuilt_path = root / "firmware.bin"
        _write_private(elf_path, elf)
        output = _run_checked(
            [
                *command_prefix,
                *arguments,
                "-o",
                str(rebuilt_path),
                str(elf_path),
            ],
            f"official esptool {label} ELF-to-image reconstruction",
            cwd=root,
            maximum=1024 * 1024,
            environment=environment,
        )
        if not output.strip():
            fail("official esptool ELF-to-image reconstruction returned no audit output")
        rebuilt = _read_regular(
            rebuilt_path, "reconstructed production firmware", MAX_IMAGE_BYTES
        )
        return rebuilt


def _replace_private_artifact(path: Path, value: bytes, label: str) -> None:
    if path.is_symlink():
        fail(f"{label} output must not be a symlink")
    parent = path.parent.resolve(strict=True)
    parent_status = parent.stat()
    if (
        not parent.is_dir()
        or parent_status.st_uid != os.getuid()
        or stat.S_IMODE(parent_status.st_mode) & 0o022
    ):
        fail(f"{label} output parent is unsafe")
    if path.exists():
        status = path.stat()
        if (
            not path.is_file()
            or status.st_uid != os.getuid()
            or stat.S_IMODE(status.st_mode) & 0o022
        ):
            fail(f"{label} existing output is unsafe")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.canonical-", dir=parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(value)
        offset = 0
        while offset < len(view):
            offset += os.write(descriptor, view[offset:])
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
        _fsync_directory(parent)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _restore_pinned_empty_project_elf_source(
    environment_root: Path, platformio_core_dir: Path
) -> Path:
    """Restore ESP-IDF's exact empty dummy TU when post-build cleanup removed it."""

    core = platformio_core_dir.expanduser().resolve(strict=True)
    generator = _read_regular(
        core / "packages/framework-espidf/tools/cmake/project.cmake",
        "audited ESP-IDF project ELF source generator",
        2 * 1024 * 1024,
    )
    if generator.count(PINNED_EMPTY_PROJECT_ELF_GENERATOR) != 1:
        fail("audited ESP-IDF empty project-ELF source generator contract drifted")
    source = environment_root / PINNED_EMPTY_PROJECT_ELF_SOURCE
    if source.is_symlink():
        fail("pinned empty project-ELF source must not be a symlink")
    if source.exists():
        _require_empty_regular_file(source, "pinned empty project-ELF source")
        return source
    _write_private(source, b"")
    return source


def canonicalize_unsigned_images(
    release_spec: Path,
    expected_environment: str,
    isolated_build_root: Path,
    build_context: Path,
    toolchain_manifest: Path,
    platformio_core_dir: Path,
    esptool_executable: Path,
) -> tuple[str, str]:
    """Replace weak builder images with exact producer-owned logical images."""

    spec, _ = parse_release_spec(release_spec)
    if spec.environment != expected_environment:
        fail("canonical image environment does not match release spec")
    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    context, _ = _read_json(build_context, "production build context", 128 * 1024)
    _validate_build_root_record(context, root)
    core = platformio_core_dir.expanduser().resolve(strict=True)
    _, expected_toolchain = _read_json(
        toolchain_manifest, "resolved toolchain manifest", 32 * 1024 * 1024
    )
    _, current_toolchain = _capture_toolchain_manifest(core)
    if current_toolchain != expected_toolchain:
        fail("audited PlatformIO toolchain changed before canonical image generation")
    environment_root = (root / expected_environment).resolve(strict=True)
    if root not in environment_root.parents:
        fail("canonical image environment escapes the isolated build root")
    _restore_pinned_empty_project_elf_source(environment_root, core)
    elf = _read_regular(
        environment_root / "firmware.elf", "production application ELF", 64 * 1024 * 1024
    )
    bootloader_elf = _read_regular(
        environment_root / "bootloader.elf",
        "production bootloader ELF",
        32 * 1024 * 1024,
    )
    image = _reconstruct_elf_image(
        core,
        esptool_executable,
        elf,
        PINNED_APP_ELF2IMAGE_ARGUMENTS,
        "application",
    )
    bootloader = _reconstruct_elf_image(
        core,
        esptool_executable,
        bootloader_elf,
        PINNED_BOOTLOADER_ELF2IMAGE_ARGUMENTS,
        "bootloader",
    )
    info = inspect_unsigned_esp_image(image, allow_sbv2_padding=False)
    if info.logical_size != len(image) or info.app_secure_version != spec.secure_version:
        fail("canonical application image descriptor differs from release spec")
    descriptor_matches_spec(find_exact_rlic(image), spec)
    try:
        trust_anchor, _ = find_exact_product_trust_anchor_descriptor(image)
    except ProductTrustAnchorError as error:
        fail(f"canonical application trust anchor is invalid: {error}")
    if trust_anchor != spec.product_trust_anchor:
        fail("canonical application trust anchor differs from release spec")
    _verify_with_esptool(core, esptool_executable, image)
    _verify_with_esptool(core, esptool_executable, bootloader)
    _, ending_toolchain = _capture_toolchain_manifest(core)
    if ending_toolchain != expected_toolchain:
        fail("audited PlatformIO toolchain changed during canonical image generation")
    _replace_private_artifact(
        environment_root / "firmware.bin", image, "canonical application"
    )
    _replace_private_artifact(
        environment_root / "bootloader.bin", bootloader, "canonical bootloader"
    )
    return hashlib.sha256(image).hexdigest(), hashlib.sha256(bootloader).hexdigest()


def _load_phase_authority(
    phase_evidence_dir: Path,
    *,
    build_root: Path,
    project_directory: Path,
    platformio_core_dir: Path,
    base_binding: dict[str, object],
    expected_source_date_epoch: str,
) -> dict[str, object]:
    """Rebuild and validate the pre-execution phase authority.

    The terminal receipt must never authorize its own roots or child environment.
    The sibling contract is checked against paths already fixed by the outer
    builder invocation and roots deterministically derived from the audited core.
    """

    try:
        from create_production_scons_phase_contract import (
            ContractCreationError,
            environment_sha256,
            executable_roots,
            immutable_roots,
            upstream_files,
        )
        from scons_execution_trace_consumer import (
            derive_scons_posix_delegate_authority,
        )
    except ImportError as error:
        fail(f"production phase authority helper is unavailable: {error}")
    evidence = phase_evidence_dir.expanduser().resolve(strict=True)
    release_root = evidence.parent
    contract_path = release_root / "production-scons-phase-contract.json"
    contract_bytes = _read_regular(
        contract_path, "production SCons phase contract", 1024 * 1024
    )
    try:
        contract = _decode_json_object(
            contract_bytes, "production SCons phase contract"
        )
    except OtaReleaseError as error:
        fail(str(error))
    expected_keys = {
        "binding",
        "buildRoot",
        "childEnvironment",
        "evidenceDirectory",
        "executableAuthorityRoots",
        "immutableInputRoots",
        "projectDirectory",
        "schema",
        "temporaryDirectory",
        "upstreamFiles",
        "writableInputRoots",
    }
    if (
        set(contract) != expected_keys
        or contract.get("schema") != 1
        or canonical_json(contract) != contract_bytes
    ):
        fail("production SCons phase contract schema/framing is invalid")
    core = platformio_core_dir.expanduser().resolve(strict=True)
    try:
        expected_executable_roots = tuple(executable_roots(core))
        expected_immutable_roots = tuple(immutable_roots(core))
        expected_upstream = upstream_files(core)
        expected_spawn_delegates = derive_scons_posix_delegate_authority(
            core / "packages/tool-scons"
        )
    except ContractCreationError as error:
        fail(f"production SCons phase authority cannot be reconstructed: {error}")
    temporary = (release_root / "scons-tmp").resolve(strict=True)
    child_home = (release_root / "scons-home").resolve(strict=True)
    child = contract.get("childEnvironment")
    epoch = expected_source_date_epoch
    expected_child = {
        "HOME": str(child_home),
        "IDF_COMPONENT_CHECK_NEW_VERSION": "0",
        "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS": "0",
        "IDF_COMPONENT_REGISTRY_URL": "http://127.0.0.1:9/",
        "IDF_COMPONENT_STORAGE_URL": "http://127.0.0.1:9/",
        "IDF_COMPONENT_STRICT_CHECKSUM": "0",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "SOURCE_DATE_EPOCH": epoch,
        "TMPDIR": str(temporary),
        "TZ": "UTC",
    }
    if (
        not isinstance(epoch, str)
        or re.fullmatch(r"[1-9][0-9]{0,11}", epoch) is None
        or not isinstance(child, dict)
        or canonical_json(child) != canonical_json(expected_child)
    ):
        fail("production SCons child environment differs from external authority")
    try:
        build_environment_sha256 = environment_sha256(dict(child))
    except ContractCreationError as error:
        fail(f"production SCons child environment is invalid: {error}")
    expected_binding = {
        **base_binding,
        "buildEnvironmentSha256": build_environment_sha256,
    }
    expected_paths = {
        "buildRoot": str(build_root),
        "evidenceDirectory": str(evidence),
        "projectDirectory": str(project_directory),
        "temporaryDirectory": str(temporary),
    }
    if (
        any(contract.get(key) != value for key, value in expected_paths.items())
        or canonical_json(contract.get("binding"))
        != canonical_json(expected_binding)
        or contract.get("executableAuthorityRoots")
        != [str(path) for path in expected_executable_roots]
        or contract.get("immutableInputRoots")
        != [str(path) for path in expected_immutable_roots]
        or contract.get("writableInputRoots") != [str(release_root)]
        or contract.get("upstreamFiles") != expected_upstream
    ):
        fail("production SCons phase contract differs from reconstructed authority")
    return {
        "binding": expected_binding,
        "environmentKeys": tuple(sorted(child)),
        "environmentSha256": build_environment_sha256,
        "executableRoots": expected_executable_roots,
        "immutableRoots": expected_immutable_roots,
        "inputRoots": (release_root, *expected_immutable_roots),
        "spawnDelegates": expected_spawn_delegates,
        "temporaryDirectory": temporary,
    }


def validate_build_artifact(
    release_spec: Path,
    expected_environment: str,
    isolated_build_root: Path,
    generated_platformio: Path,
    generated_sdkconfig: Path,
    generated_product_trust_anchor_header_path: Path,
    build_context: Path,
    source_manifest: Path,
    toolchain_manifest: Path,
    source_snapshot_root: Path,
    build_workspace_root: Path,
    platformio_executable: Path,
    platformio_core_dir: Path,
    package_lock: Path,
    esptool_executable: Path,
    phase_evidence_dir: Path,
    output_dir: Path,
) -> dict[str, object]:
    try:
        spec, spec_digest = parse_release_spec(release_spec)
    except OtaReleaseError as error:
        fail(str(error))
    if spec.environment != expected_environment:
        fail("release spec environment changed between configure and validation")
    context, source_manifest_bytes, toolchain_manifest_bytes = _load_and_verify_context(
        context_path=build_context,
        source_manifest_path=source_manifest,
        toolchain_manifest_path=toolchain_manifest,
        source_snapshot_root=source_snapshot_root,
        build_workspace_root=build_workspace_root,
        isolated_build_root=isolated_build_root,
        platformio_executable=platformio_executable,
        platformio_core_dir=platformio_core_dir,
        package_lock=package_lock,
    )
    _, build_context_bytes = _read_json(
        build_context, "production build context", 128 * 1024
    )
    root = _validate_isolated_build_root(isolated_build_root, require_empty=False)
    root_names = {entry.name for entry in root.iterdir()}
    if expected_environment not in root_names or not root_names.issubset(
        {expected_environment, "project.checksum"}
    ):
        fail("isolated PlatformIO build root contains an unexpected top-level entry")
    environment_root = root / expected_environment
    if environment_root.is_symlink():
        fail("isolated PlatformIO environment output must not be a symlink")
    environment_root = environment_root.resolve(strict=True)
    environment_status = environment_root.stat()
    if (
        not environment_root.is_dir()
        or environment_status.st_uid != os.getuid()
        or stat.S_IMODE(environment_status.st_mode) & 0o022
    ):
        fail("isolated PlatformIO environment output is unsafe")

    artifact_paths = {
        "firmware": environment_root / "firmware.bin",
        "bootloader": environment_root / "bootloader.bin",
        "bootloaderElf": environment_root / "bootloader.elf",
        "bootloaderMap": environment_root / "bootloader/bootloader.map",
        "elf": environment_root / "firmware.elf",
        "map": environment_root / "firmware.map",
        "compileCommands": environment_root / "compile_commands.json",
        "buildNinja": environment_root / "build.ninja",
        "partitions": environment_root / "partitions.bin",
    }
    artifact_values = {
        "buildContext": build_context_bytes,
        "firmware": _read_regular(
            artifact_paths["firmware"], "unsigned production firmware", MAX_IMAGE_BYTES
        ),
        "bootloader": _read_regular(
            artifact_paths["bootloader"], "production bootloader", 1024 * 1024
        ),
        "bootloaderElf": _read_regular(
            artifact_paths["bootloaderElf"],
            "production bootloader ELF",
            32 * 1024 * 1024,
        ),
        "bootloaderMap": _read_regular(
            artifact_paths["bootloaderMap"],
            "production bootloader linker map",
            64 * 1024 * 1024,
        ),
        "elf": _read_regular(
            artifact_paths["elf"], "production ELF", 64 * 1024 * 1024
        ),
        "map": _read_regular(
            artifact_paths["map"], "production linker map", 128 * 1024 * 1024
        ),
        "compileCommands": _read_regular(
            artifact_paths["compileCommands"],
            "production compile commands",
            128 * 1024 * 1024,
        ),
        "buildNinja": _read_regular(
            artifact_paths["buildNinja"],
            "production Ninja build graph",
            BUILD_NINJA_MAX_BYTES,
        ),
        "partitions": _read_regular(
            artifact_paths["partitions"], "production partition binary", 256 * 1024
        ),
    }
    (
        required_role_translation_units,
        forbidden_role_translation_units,
    ) = _role_compiled_translation_unit_authority(spec.image_role)
    allowed_role_translation_units = role_project_owned_translation_unit_allowlist(
        spec.image_role
    )
    try:
        from scons_execution_trace_consumer import (
            SconsExecutionTraceValidationError,
            validate_production_scons_phase,
        )

        invocation = context.get("invocation")
        source_record = context.get("source")
        toolchain_record = context.get("toolchain")
        if not all(
            isinstance(item, dict)
            for item in (invocation, source_record, toolchain_record)
        ):
            fail("production context lacks its phase bindings")
        base_phase_binding = {
            "buildContextSha256": hashlib.sha256(build_context_bytes).hexdigest(),
            "imageRole": spec.image_role,
            "invocationNonce": invocation["nonce"],
            "releaseSpecSha256": spec_digest,
            "sourceManifestSha256": source_record["inputManifestSha256"],
            "toolchainManifestSha256": toolchain_record["resolvedPackagesSha256"],
        }
        phase_authority = _load_phase_authority(
            phase_evidence_dir,
            build_root=environment_root,
            project_directory=Path(build_workspace_root).resolve(strict=True)
            / "firmware",
            platformio_core_dir=platformio_core_dir,
            base_binding=base_phase_binding,
            expected_source_date_epoch=str(source_record["sourceDateEpoch"]),
        )
        phase_binding = phase_authority["binding"]
        assert isinstance(phase_binding, dict)
        phase_summary = validate_production_scons_phase(
            phase_evidence_dir,
            expected_binding=phase_binding,
            build_root=environment_root,
            action_cwd=Path(build_workspace_root).resolve(strict=True) / "firmware",
            expected_firmware_elf=artifact_paths["elf"],
            expected_boot_app0=(
                Path(platformio_core_dir).resolve(strict=True)
                / "packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin"
            ),
            expected_input_roots=phase_authority["inputRoots"],
            expected_immutable_input_roots=phase_authority["immutableRoots"],
            expected_executable_roots=phase_authority["executableRoots"],
            expected_temporary_directory=phase_authority["temporaryDirectory"],
            expected_environment_keys=phase_authority["environmentKeys"],
            expected_environment_sha256=str(
                phase_authority["environmentSha256"]
            ),
            expected_spawn_delegates=phase_authority["spawnDelegates"],
            allowed_role_translation_units=allowed_role_translation_units,
            required_role_translation_units=required_role_translation_units,
            forbidden_role_translation_units=forbidden_role_translation_units,
        )
    except SconsExecutionTraceValidationError as error:
        fail(f"production SCons evidence is invalid: {error}")
    image = artifact_values["firmware"]
    info = inspect_unsigned_esp_image(image, allow_sbv2_padding=False)
    if info.logical_size != len(image) or info.app_secure_version != spec.secure_version:
        fail("ESP app descriptor secure version does not match the release spec")
    descriptor = find_exact_rlic(image)
    descriptor_matches_spec(descriptor, spec)
    descriptor_bytes = _exact_descriptor_bytes(image, descriptor)
    try:
        trust_anchor, trust_descriptor = find_exact_product_trust_anchor_descriptor(
            image
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    if trust_anchor != spec.product_trust_anchor:
        fail("firmware product trust anchor does not match the release spec")
    elf_runtime = _elf_runtime_progbits(artifact_values["elf"])
    _forbid_test_macros(artifact_values["elf"], "production ELF")
    elf_descriptor = find_exact_rlic(elf_runtime)
    descriptor_matches_spec(elf_descriptor, spec)
    elf_descriptor_bytes = _exact_descriptor_bytes(elf_runtime, elf_descriptor)
    if elf_descriptor_bytes != descriptor_bytes:
        fail("production ELF and firmware RLIC descriptor bytes differ")
    try:
        elf_trust_anchor, elf_trust_descriptor = (
            find_exact_product_trust_anchor_descriptor(elf_runtime)
        )
    except ProductTrustAnchorError as error:
        fail(f"production ELF product trust anchor is invalid: {error}")
    if elf_trust_anchor != trust_anchor or elf_trust_descriptor != trust_descriptor:
        fail("production ELF and firmware product trust-anchor bytes differ")
    try:
        map_text = artifact_values["map"].decode("utf-8")
    except UnicodeError as error:
        fail(f"production linker map is not UTF-8: {error}")
    for token in (
        ".rodata.rangelink_ota_contract",
        "ota_image_descriptor_embedded",
        TRUST_ANCHOR_SECTION,
        "kCompiledProductTrustAnchorDescriptor",
        "kCompiledFactoryIdentityAuthorityPublicKey",
    ):
        if token not in map_text:
            fail(f"production linker map is missing the required token: {token}")
    _forbid_test_macros(artifact_values["map"], "production linker map")
    memory_budget = _parse_linker_map_budget(
        map_text, artifact_values["elf"]
    )
    _loop_task_stack_authority_record(artifact_values["elf"], map_text)
    role_isolation = _role_isolation_record(
        artifact_values["elf"], spec.image_role
    )
    referenced_workspace_paths, _legacy_compile_projection = _validate_compile_commands(
        artifact_values["compileCommands"],
        artifact_values["buildNinja"],
        artifact_values["map"],
        source_snapshot_root,
        build_workspace_root,
        isolated_build_root,
        platformio_core_dir,
        spec.image_role,
        spec.environment,
        projection_authority=phase_summary.static_projection,
    )
    try:
        source_manifest_record = _decode_json_object(
            source_manifest_bytes, "source input manifest"
        )
    except OtaReleaseError as error:
        fail(str(error))
    _validate_workspace_after_build(
        build_workspace_root,
        source_snapshot_root,
        source_manifest_record,
        referenced_workspace_paths,
        artifact_values["compileCommands"],
        artifact_values["map"],
    )
    _validate_partition_table(artifact_values["partitions"])
    boot_app0_path = Path(str(phase_summary.flash_plan[2]["image"]["path"]))
    artifact_values["bootApp0"] = _read_regular(
        boot_app0_path, "production boot_app0", 1024 * 1024
    )
    validate_boot_app0(artifact_values["bootApp0"])
    _forbid_test_macros(artifact_values["bootloaderElf"], "production bootloader ELF")
    _forbid_test_macros(
        artifact_values["bootloaderMap"], "production bootloader linker map"
    )
    _verify_with_esptool(platformio_core_dir, esptool_executable, image)
    _verify_with_esptool(
        platformio_core_dir, esptool_executable, artifact_values["bootloader"]
    )
    _verify_elf_image_equivalence(
        platformio_core_dir,
        esptool_executable,
        artifact_values["elf"],
        image,
        PINNED_APP_ELF2IMAGE_ARGUMENTS,
        "application",
    )
    _verify_elf_image_equivalence(
        platformio_core_dir,
        esptool_executable,
        artifact_values["bootloaderElf"],
        artifact_values["bootloader"],
        PINNED_BOOTLOADER_ELF2IMAGE_ARGUMENTS,
        "bootloader",
    )
    _, ending_toolchain_manifest_bytes = _capture_toolchain_manifest(
        platformio_core_dir
    )
    if ending_toolchain_manifest_bytes != toolchain_manifest_bytes:
        fail("audited PlatformIO toolchain changed during image reconstruction")

    platformio = _read_regular(
        generated_platformio, "generated PlatformIO config", 256 * 1024
    )
    sdkconfig = _read_regular(
        generated_sdkconfig, "generated sdkconfig", 1024 * 1024
    )
    trust_header = _read_regular(
        generated_product_trust_anchor_header_path,
        "generated product trust-anchor header",
        128 * 1024,
    )
    if trust_header != generated_product_trust_anchor_header(
        spec.product_trust_anchor, spec.factory_identity_authority
    ):
        fail("generated product trust-anchor header differs from the release spec")
    sdkconfig_text = sdkconfig.decode("utf-8")
    platformio_text = platformio.decode("utf-8")
    _forbid_test_macros(platformio, "generated PlatformIO config")
    if platformio_text.count(f"build_dir = {root}") != 1:
        fail("generated PlatformIO config does not bind the isolated build root")
    expected_trust_include = (
        f'-I"{generated_product_trust_anchor_header_path.resolve(strict=True).parent}"'
    )
    if platformio_text.count(expected_trust_include) != 1:
        fail("generated PlatformIO config does not bind the trust-anchor header path")
    for name in (
        "CONFIG_ARDUINO_LOOP_STACK_SIZE",
        "CONFIG_BOOTLOADER_APP_SECURE_VERSION",
        "CONFIG_APP_SECURE_VERSION",
    ):
        expected_value = (
            "16384" if name == "CONFIG_ARDUINO_LOOP_STACK_SIZE"
            else str(spec.secure_version)
        )
        if sdkconfig_text.count(f"{name}={expected_value}") != 1:
            fail(f"generated sdkconfig drifted: {name}")

    flash_artifacts = (
        ("bootloader", "bootloader.bin"),
        ("partitions", "partitions.bin"),
        ("bootApp0", "boot_app0.bin"),
        ("firmware", "firmware.bin"),
    )
    public_flash_plan: list[dict[str, object]] = []
    for flash_entry, (artifact_name, expected_name) in zip(
        phase_summary.flash_plan, flash_artifacts, strict=True
    ):
        image_receipt = flash_entry["image"]
        assert isinstance(image_receipt, dict)
        artifact_value = artifact_values[artifact_name]
        artifact_sha256 = hashlib.sha256(artifact_value).hexdigest()
        if (
            Path(str(image_receipt.get("path"))).name != expected_name
            or image_receipt.get("size") != len(artifact_value)
            or image_receipt.get("sha256") != artifact_sha256
        ):
            fail("terminal flashPlan differs from the validated production artifact")
        public_flash_plan.append(
            {
                "image": {
                    "name": expected_name,
                    "sha256": artifact_sha256,
                    "size": len(artifact_value),
                },
                "offset": flash_entry["offset"],
            }
        )
    execution_evidence = {
        "actionPlanSha256": phase_summary.action_plan_sha256,
        "actionPlanSetSha256": phase_summary.trace.action_plan_set_sha256,
        "buildInventorySha256": phase_summary.build_inventory_sha256,
        "displayCount": phase_summary.trace.display_count,
        "executedWorkspaceTranslationUnitCount": (
            phase_summary.trace.executed_workspace_translation_unit_count
        ),
        "executedWorkspaceTranslationUnitSetSha256": (
            phase_summary.trace.executed_workspace_translation_unit_set_sha256
        ),
        "flashPlan": public_flash_plan,
        "forbiddenRoleTranslationUnitCount": (
            phase_summary.trace.forbidden_role_translation_unit_count
        ),
        "forbiddenRoleTranslationUnitSetSha256": (
            phase_summary.trace.forbidden_role_translation_unit_set_sha256
        ),
        "graphSha256": phase_summary.graph_sha256,
        "localEvidencePolicy": "owner-controlled-preproduction-nonsignable",
        "outputCount": phase_summary.trace.output_count,
        "outputManifestSha256": phase_summary.output_manifest_sha256,
        "phaseChainSha256": phase_summary.phase_chain_sha256,
        "phaseReceiptSha256": phase_summary.phase_receipt_sha256,
        "phaseReceiptSize": phase_summary.phase_receipt_size,
        "phaseRecordCount": phase_summary.phase_record_count,
        "postCount": phase_summary.trace.post_count,
        "productionLibraryTranslationUnitCount": (
            phase_summary.trace.production_library_translation_unit_count
        ),
        "productionLibraryTranslationUnitSetSha256": (
            phase_summary.trace.production_library_translation_unit_set_sha256
        ),
        "projectOwnedTranslationUnitCount": (
            phase_summary.trace.project_owned_translation_unit_count
        ),
        "projectOwnedTranslationUnitSetSha256": (
            phase_summary.trace.project_owned_translation_unit_set_sha256
        ),
        "productionSignable": False,
        "responseCount": phase_summary.trace.response_count,
        "requiredRoleTranslationUnitCount": (
            phase_summary.trace.required_role_translation_unit_count
        ),
        "requiredRoleTranslationUnitSetSha256": (
            phase_summary.trace.required_role_translation_unit_set_sha256
        ),
        "schema": 3,
        "spawnCount": phase_summary.trace.spawn_count,
        "terminalMarkerSha256": phase_summary.terminal_marker_sha256,
        "traceChainSha256": phase_summary.trace.chain_sha256,
        "traceRecordCount": phase_summary.trace.record_count,
        "traceSha256": phase_summary.trace.trace_sha256,
        "traceSize": phase_summary.trace.trace_size,
    }

    evidence: dict[str, object] = {
        "artifactPrivacy": artifact_privacy_record(),
        "artifacts": {
            name: {
                "size": len(artifact_values[name]),
                "sha256": hashlib.sha256(artifact_values[name]).hexdigest(),
            }
            for name in (
                "bootApp0",
                "bootloader",
                "bootloaderElf",
                "bootloaderMap",
                "buildContext",
                "buildNinja",
                "compileCommands",
                "elf",
                "map",
                "partitions",
            )
        },
        "buildRootPolicy": context["buildRootPolicy"],
        "buildContext": context,
        "executionEvidence": execution_evidence,
        "schema": BUILD_EVIDENCE_SCHEMA,
        "environment": spec.environment,
        "releaseSpecSha256": spec_digest,
        "externallySecureBootSigned": False,
        "factoryPolicy": factory_policy_record(),
        "firmware": {
            "size": len(image),
            "sha256": hashlib.sha256(image).hexdigest(),
            "appSecureVersion": info.app_secure_version,
        },
        "descriptor": descriptor,
        "descriptorSha256": hashlib.sha256(descriptor_bytes).hexdigest(),
        "factoryIdentityAuthority": spec.factory_identity_authority.record(),
        "productTrustAnchor": {
            **trust_anchor.record(),
            "descriptorSha256": hashlib.sha256(trust_descriptor).hexdigest(),
            "descriptorSize": len(trust_descriptor),
        },
        "generatedInputs": {
            "platformioSha256": hashlib.sha256(platformio).hexdigest(),
            "productTrustAnchorHeaderSha256": hashlib.sha256(trust_header).hexdigest(),
            "sdkconfigSha256": hashlib.sha256(sdkconfig).hexdigest(),
        },
        "invocation": context["invocation"],
        "memoryBudget": memory_budget,
        "roleIsolation": role_isolation,
        "source": context["source"],
        "toolchain": context["toolchain"],
    }
    encoded = canonical_json(evidence)
    parsed_evidence = _parse_build_evidence_bytes(
        encoded,
        spec,
        spec_digest,
        allow_preproduction=True,
    )
    _build_evidence_matches_image(
        parsed_evidence,
        unsigned_size=info.logical_size,
        unsigned_sha256=info.logical_sha256,
        app_secure_version=info.app_secure_version,
        descriptor=descriptor,
        descriptor_sha256=hashlib.sha256(descriptor_bytes).hexdigest(),
        product_trust_anchor=trust_anchor,
        product_trust_anchor_descriptor_sha256=hashlib.sha256(
            trust_descriptor
        ).hexdigest(),
        product_trust_anchor_descriptor_size=len(trust_descriptor),
    )

    parent, output_name = _secure_output_parent(output_dir)
    staging = Path(tempfile.mkdtemp(prefix=f".{output_name}.tmp-", dir=parent))
    os.chmod(staging, 0o700)
    try:
        output_values = {
            "boot_app0.bin": artifact_values["bootApp0"],
            "bootloader.bin": artifact_values["bootloader"],
            "bootloader.elf": artifact_values["bootloaderElf"],
            "bootloader.map": artifact_values["bootloaderMap"],
            "build-context.json": artifact_values["buildContext"],
            "build.ninja": artifact_values["buildNinja"],
            "firmware.bin": artifact_values["firmware"],
            "firmware.elf": artifact_values["elf"],
            "firmware.map": artifact_values["map"],
            "compile_commands.json": artifact_values["compileCommands"],
            "partitions.bin": artifact_values["partitions"],
            "generated-platformio.ini": platformio,
            "generated-product-trust-anchor.h": trust_header,
            "generated-sdkconfig": sdkconfig,
            "source-input-manifest.json": source_manifest_bytes,
            "resolved-toolchain-manifest.json": toolchain_manifest_bytes,
            "production-build-contract.json": encoded,
        }
        if frozenset(output_values) != BUILD_OUTPUT_FILES:
            fail("internal production build output allowlist mismatch")
        for name, value in output_values.items():
            _write_exclusive(staging / name, value)
        _fsync_directory(staging)
        final = parent / output_name
        _rename_noreplace(staging, final)
        _fsync_directory(parent)
        return evidence
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="derive/verify production build inputs; no signing or hardware access"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    preflight_output = subparsers.add_parser("preflight-output")
    preflight_output.add_argument("--output-dir", type=Path, required=True)
    context = subparsers.add_parser("context")
    context.add_argument("--repository-root", type=Path, required=True)
    context.add_argument("--isolated-build-root", type=Path, required=True)
    context.add_argument("--source-snapshot-root", type=Path, required=True)
    context.add_argument("--build-workspace-root", type=Path, required=True)
    context.add_argument("--platformio-executable", type=Path, required=True)
    context.add_argument("--platformio-core-dir", type=Path, required=True)
    context.add_argument("--package-lock", type=Path, required=True)
    context.add_argument("--source-manifest-output", type=Path, required=True)
    context.add_argument("--toolchain-manifest-output", type=Path, required=True)
    context.add_argument("--context-output", type=Path, required=True)
    configure = subparsers.add_parser("configure")
    configure.add_argument("--release-spec", type=Path, required=True)
    configure.add_argument("--expected-environment", required=True)
    configure.add_argument("--base-platformio", type=Path, required=True)
    configure.add_argument("--base-sdkconfig", type=Path, required=True)
    configure.add_argument("--isolated-build-root", type=Path, required=True)
    configure.add_argument("--output-platformio", type=Path, required=True)
    configure.add_argument(
        "--output-product-trust-anchor-header", type=Path, required=True
    )
    configure.add_argument("--output-sdkconfig", type=Path, required=True)
    checkpoint = subparsers.add_parser("root-check")
    checkpoint.add_argument("--isolated-build-root", type=Path, required=True)
    checkpoint.add_argument("--build-context", type=Path, required=True)
    checkpoint.add_argument(
        "--phase",
        required=True,
        choices=(
            "before-platformio",
            "after-build",
            "after-idedata",
            "before-validation",
        ),
    )
    root_digest = subparsers.add_parser("build-root-digest")
    root_digest.add_argument("--isolated-build-root", type=Path, required=True)
    root_digest.add_argument("--build-context", type=Path, required=True)
    bootstrap = subparsers.add_parser("bootstrap-check")
    bootstrap.add_argument("--bootstrap-root", type=Path, required=True)
    bootstrap.add_argument("--source-snapshot-root", type=Path, required=True)
    link_capture = subparsers.add_parser("capture-link-evidence")
    link_capture.add_argument("--release-spec", type=Path, required=True)
    link_capture.add_argument("--expected-environment", required=True)
    link_capture.add_argument("--isolated-build-root", type=Path, required=True)
    link_capture.add_argument("--build-context", type=Path, required=True)
    link_capture.add_argument("--source-manifest", type=Path, required=True)
    link_capture.add_argument("--toolchain-manifest", type=Path, required=True)
    link_capture.add_argument("--platformio-core-dir", type=Path, required=True)
    link_capture.add_argument("--output-dir", type=Path, required=True)
    link_restore = subparsers.add_parser("restore-link-evidence")
    link_restore.add_argument("--release-spec", type=Path, required=True)
    link_restore.add_argument("--expected-environment", required=True)
    link_restore.add_argument("--isolated-build-root", type=Path, required=True)
    link_restore.add_argument("--build-context", type=Path, required=True)
    link_restore.add_argument("--source-manifest", type=Path, required=True)
    link_restore.add_argument("--toolchain-manifest", type=Path, required=True)
    link_restore.add_argument("--platformio-core-dir", type=Path, required=True)
    link_restore.add_argument("--capture-dir", type=Path, required=True)
    canonicalize = subparsers.add_parser("canonicalize-images")
    canonicalize.add_argument("--release-spec", type=Path, required=True)
    canonicalize.add_argument("--expected-environment", required=True)
    canonicalize.add_argument("--isolated-build-root", type=Path, required=True)
    canonicalize.add_argument("--build-context", type=Path, required=True)
    canonicalize.add_argument("--toolchain-manifest", type=Path, required=True)
    canonicalize.add_argument("--platformio-core-dir", type=Path, required=True)
    canonicalize.add_argument("--esptool-executable", type=Path, required=True)
    validate = subparsers.add_parser("validate")
    validate.add_argument("--release-spec", type=Path, required=True)
    validate.add_argument("--expected-environment", required=True)
    validate.add_argument("--isolated-build-root", type=Path, required=True)
    validate.add_argument("--generated-platformio", type=Path, required=True)
    validate.add_argument(
        "--generated-product-trust-anchor-header", type=Path, required=True
    )
    validate.add_argument("--generated-sdkconfig", type=Path, required=True)
    validate.add_argument("--build-context", type=Path, required=True)
    validate.add_argument("--source-manifest", type=Path, required=True)
    validate.add_argument("--toolchain-manifest", type=Path, required=True)
    validate.add_argument("--source-snapshot-root", type=Path, required=True)
    validate.add_argument("--build-workspace-root", type=Path, required=True)
    validate.add_argument("--platformio-executable", type=Path, required=True)
    validate.add_argument("--platformio-core-dir", type=Path, required=True)
    validate.add_argument("--package-lock", type=Path, required=True)
    validate.add_argument("--esptool-executable", type=Path, required=True)
    validate.add_argument("--phase-evidence-dir", type=Path, required=True)
    validate.add_argument("--output-dir", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "preflight-output":
            parent, name = _secure_output_parent(args.output_dir)
            print(parent / name)
            return 0
        if args.command == "context":
            context = capture_build_context(
                args.repository_root,
                args.isolated_build_root,
                args.source_snapshot_root,
                args.build_workspace_root,
                args.platformio_executable,
                args.platformio_core_dir,
                args.package_lock,
                args.source_manifest_output,
                args.toolchain_manifest_output,
                args.context_output,
            )
            print(context["invocation"]["nonce"])
            print(context["buildRootPolicy"])
            return 0
        if args.command == "configure":
            environment, software, secure = configure_build_inputs(
                args.release_spec,
                args.expected_environment,
                args.base_platformio,
                args.base_sdkconfig,
                args.isolated_build_root,
                args.output_platformio,
                args.output_sdkconfig,
                args.output_product_trust_anchor_header,
            )
            print(environment)
            print(software)
            print(secure)
            return 0
        if args.command == "root-check":
            record = audit_build_root_checkpoint(
                args.isolated_build_root, args.build_context, args.phase
            )
            print(json.dumps(record, sort_keys=True, separators=(",", ":")))
            return 0
        if args.command == "build-root-digest":
            record = audit_build_root_digest(
                args.isolated_build_root, args.build_context
            )
            print(json.dumps(record, sort_keys=True, separators=(",", ":")))
            return 0
        if args.command == "bootstrap-check":
            record = verify_bootstrap_sources(
                args.bootstrap_root, args.source_snapshot_root
            )
            print(json.dumps(record, sort_keys=True, separators=(",", ":")))
            return 0
        if args.command == "capture-link-evidence":
            record = capture_link_evidence(
                args.release_spec,
                args.expected_environment,
                args.isolated_build_root,
                args.build_context,
                args.source_manifest,
                args.toolchain_manifest,
                args.platformio_core_dir,
                args.output_dir,
            )
            print(hashlib.sha256(canonical_json(record)).hexdigest())
            return 0
        if args.command == "restore-link-evidence":
            print(
                restore_link_evidence(
                    args.release_spec,
                    args.expected_environment,
                    args.isolated_build_root,
                    args.build_context,
                    args.source_manifest,
                    args.toolchain_manifest,
                    args.platformio_core_dir,
                    args.capture_dir,
                )
            )
            return 0
        if args.command == "canonicalize-images":
            application_sha256, bootloader_sha256 = canonicalize_unsigned_images(
                args.release_spec,
                args.expected_environment,
                args.isolated_build_root,
                args.build_context,
                args.toolchain_manifest,
                args.platformio_core_dir,
                args.esptool_executable,
            )
            print(application_sha256)
            print(bootloader_sha256)
            return 0
        evidence = validate_build_artifact(
            args.release_spec,
            args.expected_environment,
            args.isolated_build_root,
            args.generated_platformio,
            args.generated_sdkconfig,
            args.generated_product_trust_anchor_header,
            args.build_context,
            args.source_manifest,
            args.toolchain_manifest,
            args.source_snapshot_root,
            args.build_workspace_root,
            args.platformio_executable,
            args.platformio_core_dir,
            args.package_lock,
            args.esptool_executable,
            args.phase_evidence_dir,
            args.output_dir,
        )
        print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
        return 0
    except (OtaReleaseError, ProductionBuildContractError, OSError, UnicodeError) as error:
        print(f"production build contract failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
