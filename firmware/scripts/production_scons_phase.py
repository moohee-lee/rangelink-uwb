#!/usr/bin/env python3
"""Fail-closed PlatformIO/SCons production phase installation.

The PlatformIO ESP-IDF adapter performs configuration-time work before SCons
owns the final action graph.  This hook pins the exact adapter/runtime sources,
receipts those bootstrap commands, replaces the adapter's broad Ninja source
generation with five narrowly defined generated-source chains, removes
non-authoritative convenience actions, and installs the direct-execution trace
only after the reachable graph reaches a fixed point.

All evidence produced here is local, owner-controlled and explicitly not
production-signable.  Production signing additionally requires the separate
UID/read-only/no-network builder attestation described by the release policy.
"""

from __future__ import annotations

import atexit
import collections
from dataclasses import dataclass
import hashlib
import inspect
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import threading
from typing import Any, Callable, Iterable, Mapping, Sequence

_PLATFORMIO_ENV: Any | None = None
if "Import" in globals():  # pragma: no cover - PlatformIO/SCons script context
    Import("env")  # type: ignore[name-defined]
    _PLATFORMIO_ENV = env  # type: ignore[name-defined]
    _SCRIPT_DIRECTORY = Path(os.path.abspath(env.subst("$PROJECT_DIR"))) / "scripts"  # type: ignore[name-defined]
else:
    _SCRIPT_DIRECTORY = Path(__file__).resolve().parent
if str(_SCRIPT_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIRECTORY))

from scons_execution_trace import (
    SconsExecutionTraceError,
    canonical_json_line,
    install_scons_execution_trace,
    registered_command_action,
)


PHASE_SCHEMA = 1
PHASE_RECEIPT_SCHEMA = 1
MAX_PHASE_RECEIPT_BYTES = 128 * 1024 * 1024
MAX_PHASE_RECORDS = 10_000
MAX_PHASE_FILE_BYTES = 512 * 1024 * 1024
MAX_BOOTSTRAP_FILES = 100_000
MAX_BOOTSTRAP_OUTPUT_BYTES = 16 * 1024 * 1024
HEX = frozenset("0123456789abcdef")

TERMINAL_MARKER_NAME = "production-scons-terminal.json"
FORBIDDEN_SCONS_OUTPUT_NAMES = frozenset({"firmware.factory.bin"})
EXPECTED_FLASH_PLAN = (
    ("0x1000", "bootloader.bin"),
    ("0x10000", "partitions.bin"),
    ("0x18000", "boot_app0.bin"),
    ("0x30000", "firmware.bin"),
)

EXACT_COMPONENT_MANAGER_ENVIRONMENT = {
    "IDF_COMPONENT_CHECK_NEW_VERSION": "0",
    # The production preflight validates every vendored managed component against
    # dependencies.lock and .component_hash before the source snapshot is made.
    # OVERWRITE=1 forces Component Manager to download even a valid local copy;
    # STRICT_CHECKSUM=1 asks the registry for remote checksum metadata.  Both are
    # therefore incompatible with the deliberately offline build boundary.  The
    # zero values make Component Manager reuse only the already-bound local copy;
    # validate_hash_eq_hashfile still binds it to the lock entry, while the earlier
    # source-contract validation supplies the full directory-content check.
    "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS": "0",
    "IDF_COMPONENT_STRICT_CHECKSUM": "0",
    "IDF_COMPONENT_REGISTRY_URL": "http://127.0.0.1:9/",
    "IDF_COMPONENT_STORAGE_URL": "http://127.0.0.1:9/",
}

# The pinned ESP-IDF PlatformIO adapter assigns OVERWRITE=1 at module load
# (before it constructs ``idf_env``).  Accept that exact observed prestate, but
# never pass it to a child process: _bootstrap_environment() replaces it with
# the offline vendored-reuse values above.
EXPECTED_ADAPTER_COMPONENT_MANAGER_ENVIRONMENT = {
    **EXACT_COMPONENT_MANAGER_ENVIRONMENT,
    "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS": "1",
}

# ESP-IDF 5.5 copies the selected chip toolchain file into both the main and
# bootloader CMake binary directories during the execution-time configure
# step.  Those copies are created inside CMake rather than by a SCons target,
# so they cannot appear in the SCons output trace.  Treat only this exact,
# immutable-input-bound copy census as a terminal inventory authority.
EXPECTED_LATE_CONFIGURATION_COPIES = (
    (
        "toolchain/toolchain-esp32.cmake",
        "tools/cmake/toolchain-esp32.cmake",
    ),
    (
        "bootloader/toolchain/toolchain-esp32.cmake",
        "tools/cmake/toolchain-esp32.cmake",
    ),
)

PINNED_UPSTREAM_SHA256 = {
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
}

PINNED_SUPPRESSED_FUNCTION_LINES = {
    "esp32_create_combined_bin": 1752,
    "firmware_metrics": 1007,
    "maxUpload": 1855,
}

PINNED_BASE_ELF2IMAGE_ACTION = (
    "$ERASETOOL --chip esp32 elf2image "
    "--flash-mode ${__get_board_flash_mode(__env__)} "
    "--flash-freq ${__get_board_f_image(__env__)} "
    '--flash-size 16MB -o "$TARGET" "$SOURCES"'
)
PINNED_ELF2IMAGE_REVISION_ARGUMENTS = (
    "--min-rev-full 300 --max-rev-full 399"
)

EXPECTED_NINJA_GENERATED_TARGET_CALLS = (
    ("https_server.crt.S",),
    (
        "rmaker_mqtt_server.crt.S",
        "rmaker_claim_service_server.crt.S",
        "rmaker_ota_server.crt.S",
    ),
    ("x509_crt_bundle.S", "esp-idf/mbedtls/x509_crt_bundle"),
)

CERTIFICATE_GENERATED_SOURCES = {
    "https_server.crt.S": (
        "managed_components/espressif__esp_insights/server_certs/https_server.crt"
    ),
    "rmaker_mqtt_server.crt.S": (
        "managed_components/espressif__esp_rainmaker/server_certs/"
        "rmaker_mqtt_server.crt"
    ),
    "rmaker_claim_service_server.crt.S": (
        "managed_components/espressif__esp_rainmaker/server_certs/"
        "rmaker_claim_service_server.crt"
    ),
    "rmaker_ota_server.crt.S": (
        "managed_components/espressif__esp_rainmaker/server_certs/"
        "rmaker_ota_server.crt"
    ),
}

EXACT_CHILD_ENVIRONMENT_KEYS = frozenset(
    {
        "HOME",
        *EXACT_COMPONENT_MANAGER_ENVIRONMENT,
        "LANG",
        "LC_ALL",
        "PATH",
        "PYTHONHASHSEED",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONNOUSERSITE",
        "SOURCE_DATE_EPOCH",
        "TMPDIR",
        "TZ",
    }
)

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


class ProductionSconsPhaseError(RuntimeError):
    """Raised when the selected production SCons authority is incomplete."""


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in HEX for character in value)
    ):
        raise ProductionSconsPhaseError(f"{label} is not lowercase SHA-256 hex")
    return value


def _canonical_absolute(value: object, label: str, *, must_exist: bool) -> Path:
    if (
        not isinstance(value, str)
        or not value
        or not os.path.isabs(value)
        or os.path.normpath(value) != value
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
    ):
        raise ProductionSconsPhaseError(f"{label} is not a canonical absolute path")
    path = Path(value)
    if must_exist:
        try:
            resolved = path.resolve(strict=True)
        except OSError as error:
            raise ProductionSconsPhaseError(f"{label} is unavailable: {error}") from error
        if resolved != path:
            raise ProductionSconsPhaseError(f"{label} traverses a symbolic link")
    return path


def _read_regular(
    path: Path,
    label: str,
    *,
    maximum: int = MAX_PHASE_FILE_BYTES,
    private: bool = False,
    owners: frozenset[int] | None = None,
) -> tuple[bytes, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise ProductionSconsPhaseError(f"{label} cannot be inspected: {error}") from error
    allowed = owners if owners is not None else frozenset({0, os.getuid()})
    mode = stat.S_IMODE(before.st_mode)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid not in allowed
        or before.st_nlink != 1
        or mode & (0o077 if private else 0o022)
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise ProductionSconsPhaseError(f"{label} is not a trusted bounded regular file")
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ProductionSconsPhaseError(f"{label} changed identity while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise ProductionSconsPhaseError(f"{label} exceeds its capture bound")
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
        )
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise ProductionSconsPhaseError(f"{label} changed while being read")
        return b"".join(chunks), after
    finally:
        os.close(descriptor)


def _directory_fsync(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISDIR(status.st_mode):
            raise ProductionSconsPhaseError("phase durability target is not a directory")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_exclusive(path: Path, value: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        offset = 0
        while offset < len(value):
            written = os.write(descriptor, value[offset:])
            if written <= 0:
                raise ProductionSconsPhaseError("short phase evidence write")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _directory_fsync(path.parent)


def _file_receipt(
    path: Path,
    label: str,
    *,
    private: bool = False,
    owners: frozenset[int] | None = None,
) -> dict[str, object]:
    value, status = _read_regular(path, label, private=private, owners=owners)
    return {
        "device": status.st_dev,
        "inode": status.st_ino,
        "mode": stat.S_IMODE(status.st_mode),
        "mtimeNs": status.st_mtime_ns,
        "path": str(path),
        "sha256": hashlib.sha256(value).hexdigest(),
        "size": len(value),
        "uid": status.st_uid,
    }


def _assert_unique_file_identity_paths(
    records: Iterable[Mapping[str, object]], label: str
) -> None:
    """Reject distinct lexical names that address one physical regular file.

    ``Path.resolve()`` deliberately cannot be used for this boundary: on common
    case-insensitive or Unicode-normalizing filesystems it preserves the caller's
    spelling even when two spellings open the same inode.  Receipts already bind
    the kernel identity, so use that identity as the authority and require its
    lexical name to remain globally unique through the terminal snapshot.
    """

    identity_paths: dict[tuple[int, int], str] = {}
    path_identities: dict[str, tuple[int, int]] = {}
    for record in records:
        device = record.get("device")
        inode = record.get("inode")
        path = record.get("path")
        if (
            type(device) is not int
            or device < 0
            or type(inode) is not int
            or inode < 0
            or not isinstance(path, str)
            or not os.path.isabs(path)
            or os.path.normpath(path) != path
        ):
            raise ProductionSconsPhaseError(
                f"{label} contains an invalid file identity receipt"
            )
        identity = (device, inode)
        previous_path = identity_paths.setdefault(identity, path)
        if previous_path != path:
            raise ProductionSconsPhaseError(
                f"{label} maps one physical file to multiple lexical paths"
            )
        previous_identity = path_identities.setdefault(path, identity)
        if previous_identity != identity:
            raise ProductionSconsPhaseError(
                f"{label} rebinds one lexical path to multiple physical files"
            )


def _directory_identity_chain(
    path: Path, label: str
) -> tuple[tuple[int, int], ...]:
    """Return the physical identity of a directory and each lexical ancestor."""

    current = path
    identities: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    while True:
        try:
            status = current.stat()
        except OSError as error:
            raise ProductionSconsPhaseError(
                f"{label} ancestry cannot be inspected: {error}"
            ) from error
        if not stat.S_ISDIR(status.st_mode):
            raise ProductionSconsPhaseError(f"{label} ancestry is not a directory")
        identity = (status.st_dev, status.st_ino)
        if identity in seen:
            raise ProductionSconsPhaseError(f"{label} ancestry contains an identity cycle")
        identities.append(identity)
        seen.add(identity)
        parent = current.parent
        if parent == current:
            break
        current = parent
    return tuple(identities)


def _assert_no_physical_directory_overlap(
    roots: Sequence[Path], label: str
) -> None:
    """Reject equal or ancestor-related roots using inode identity, not spelling."""

    chains = [(_directory_identity_chain(root, label), root) for root in roots]
    for index, (left_chain, left) in enumerate(chains):
        for right_chain, right in chains[index + 1 :]:
            if left_chain[0] in right_chain or right_chain[0] in left_chain:
                raise ProductionSconsPhaseError(
                    f"{label} physically overlaps through an alias: {left} and {right}"
                )


def _regular_authority_path(path: Path, label: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ProductionSconsPhaseError(f"{label} cannot be resolved: {error}") from error
    if not resolved.is_file():
        raise ProductionSconsPhaseError(f"{label} does not resolve to a regular file")
    return resolved


def _environment_sha256(environment: Mapping[str, str]) -> str:
    digest = hashlib.sha256()
    for key in sorted(environment):
        value = environment[key]
        if not isinstance(key, str) or not isinstance(value, str):
            raise ProductionSconsPhaseError("phase environment is not normalized text")
        digest.update(key.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00")
    return digest.hexdigest()


def _bounded_output_record(value: object, label: str) -> dict[str, object]:
    if value is None:
        encoded = b""
        encoding = "none"
    elif isinstance(value, str):
        encoded = value.encode("utf-8", "strict")
        encoding = "utf-8"
    elif isinstance(value, bytes):
        encoded = value
        encoding = "bytes"
    else:
        raise ProductionSconsPhaseError(f"{label} is not text or bytes")
    if len(encoded) > MAX_BOOTSTRAP_OUTPUT_BYTES:
        raise ProductionSconsPhaseError(f"{label} exceeds its capture bound")
    return {
        "encoding": encoding,
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "size": len(encoded),
    }


def _tree_inventory(root: Path, label: str) -> list[dict[str, object]]:
    """Hash a bounded regular-file tree without following symbolic links."""

    root = _canonical_absolute(str(root), label, must_exist=True)
    records: list[dict[str, object]] = []
    for directory, names, files in os.walk(root, topdown=True, followlinks=False):
        names.sort(key=os.fsencode)
        files.sort(key=os.fsencode)
        directory_path = Path(directory)
        for name in names:
            child = directory_path / name
            status = child.lstat()
            if stat.S_ISLNK(status.st_mode):
                raise ProductionSconsPhaseError(f"{label} contains a symbolic-link directory")
            if not stat.S_ISDIR(status.st_mode):
                raise ProductionSconsPhaseError(f"{label} contains a non-directory entry")
        for name in files:
            path = directory_path / name
            relative = path.relative_to(root).as_posix()
            receipt = _file_receipt(path, label)
            receipt["relativePath"] = relative
            records.append(receipt)
            if len(records) > MAX_BOOTSTRAP_FILES:
                raise ProductionSconsPhaseError(f"{label} file census exceeds its bound")
    records.sort(key=lambda item: os.fsencode(str(item["relativePath"])))
    return records


def _inventory_changes(
    before: Sequence[Mapping[str, object]],
    after: Sequence[Mapping[str, object]],
) -> dict[str, list[dict[str, object]]]:
    before_map = {str(item["relativePath"]): dict(item) for item in before}
    after_map = {str(item["relativePath"]): dict(item) for item in after}
    created = [after_map[path] for path in sorted(set(after_map) - set(before_map))]
    deleted = [before_map[path] for path in sorted(set(before_map) - set(after_map))]
    modified = [
        {"before": before_map[path], "after": after_map[path]}
        for path in sorted(set(before_map) & set(after_map))
        if before_map[path] != after_map[path]
    ]
    return {"created": created, "deleted": deleted, "modified": modified}


@dataclass(frozen=True)
class ProductionPhaseContract:
    binding: dict[str, object]
    build_root: Path
    child_environment: dict[str, str]
    evidence_directory: Path
    executable_authority_roots: tuple[Path, ...]
    immutable_input_roots: tuple[Path, ...]
    project_directory: Path
    temporary_directory: Path
    upstream_files: dict[str, Path]
    writable_input_roots: tuple[Path, ...]

    @classmethod
    def load(cls, path: Path) -> "ProductionPhaseContract":
        value, status = _read_regular(
            path,
            "production SCons phase contract",
            maximum=1024 * 1024,
            private=True,
            owners=frozenset({os.getuid()}),
        )
        try:
            decoded = json.loads(value)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ProductionSconsPhaseError("phase contract is not JSON") from error
        keys = {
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
            not isinstance(decoded, dict)
            or set(decoded) != keys
            or decoded.get("schema") != PHASE_SCHEMA
            or canonical_json_line(decoded) != value
            or stat.S_IMODE(status.st_mode) & 0o077
        ):
            raise ProductionSconsPhaseError("phase contract schema/framing is not exact")
        binding = decoded["binding"]
        if not isinstance(binding, dict) or set(binding) != BINDING_KEYS:
            raise ProductionSconsPhaseError("phase contract binding schema is not exact")
        normalized_binding: dict[str, object] = {}
        for key in sorted(BINDING_KEYS):
            item = binding[key]
            if key == "imageRole":
                if type(item) is not int or item not in (1, 2, 3):
                    raise ProductionSconsPhaseError("phase image role is invalid")
            else:
                _digest(item, f"phase binding {key}")
            normalized_binding[key] = item
        child = decoded["childEnvironment"]
        if (
            type(child) is not dict
            or set(child) != EXACT_CHILD_ENVIRONMENT_KEYS
            or any(not isinstance(key, str) or not isinstance(item, str) for key, item in child.items())
            or child.get("PYTHONHASHSEED") != "0"
            or child.get("PYTHONDONTWRITEBYTECODE") != "1"
            or child.get("PYTHONNOUSERSITE") != "1"
            or any(
                child.get(key) != value
                for key, value in EXACT_COMPONENT_MANAGER_ENVIRONMENT.items()
            )
            or child.get("LANG") != "C"
            or child.get("LC_ALL") != "C"
            or child.get("TZ") != "UTC"
        ):
            raise ProductionSconsPhaseError(
                "phase child environment is not the exact sealed map"
            )
        if _environment_sha256(child) != binding["buildEnvironmentSha256"]:
            raise ProductionSconsPhaseError("phase child environment digest differs")

        def roots(name: str) -> tuple[Path, ...]:
            raw = decoded[name]
            if not isinstance(raw, list) or not raw:
                raise ProductionSconsPhaseError(f"phase {name} is empty")
            result = tuple(
                _canonical_absolute(item, f"phase {name} member", must_exist=True)
                for item in raw
            )
            if len(result) != len(set(result)):
                raise ProductionSconsPhaseError(f"phase {name} repeats a root")
            _assert_no_physical_directory_overlap(result, f"phase {name}")
            return result

        upstream = decoded["upstreamFiles"]
        if not isinstance(upstream, dict) or set(upstream) != set(PINNED_UPSTREAM_SHA256):
            raise ProductionSconsPhaseError("phase upstream-file schema is not exact")
        upstream_files = {
            key: _canonical_absolute(value, f"phase upstream {key}", must_exist=True)
            for key, value in upstream.items()
        }
        for key, upstream_path in upstream_files.items():
            upstream_value, _ = _read_regular(upstream_path, f"phase upstream {key}")
            if hashlib.sha256(upstream_value).hexdigest() != PINNED_UPSTREAM_SHA256[key]:
                raise ProductionSconsPhaseError(f"phase upstream {key} digest differs")

        evidence = _canonical_absolute(
            decoded["evidenceDirectory"], "phase evidence directory", must_exist=True
        )
        if stat.S_IMODE(evidence.stat().st_mode) != 0o700 or evidence.stat().st_uid != os.getuid():
            raise ProductionSconsPhaseError("phase evidence directory is not private")
        build = _canonical_absolute(
            decoded["buildRoot"], "phase build root", must_exist=True
        )
        project = _canonical_absolute(
            decoded["projectDirectory"], "phase project directory", must_exist=True
        )
        temporary = _canonical_absolute(
            decoded["temporaryDirectory"], "phase temporary directory", must_exist=True
        )
        child_home = _canonical_absolute(
            child["HOME"], "phase child HOME", must_exist=True
        )
        if child["TMPDIR"] != str(temporary):
            raise ProductionSconsPhaseError(
                "phase child TMPDIR differs from the temporary-directory authority"
            )
        executable_roots = roots("executableAuthorityRoots")
        immutable_roots = roots("immutableInputRoots")
        writable_roots = roots("writableInputRoots")
        _assert_no_physical_directory_overlap(
            (*writable_roots, *immutable_roots), "phase input authority roots"
        )
        dedicated_writable = (build, project, temporary, evidence, child_home)
        _assert_no_physical_directory_overlap(
            dedicated_writable,
            "phase dedicated writable directories",
        )
        _assert_no_physical_directory_overlap(
            (*dedicated_writable, *immutable_roots),
            "phase writable and immutable authorities",
        )
        return cls(
            binding=normalized_binding,
            build_root=build,
            child_environment=dict(child),
            evidence_directory=evidence,
            executable_authority_roots=executable_roots,
            immutable_input_roots=immutable_roots,
            project_directory=project,
            temporary_directory=temporary,
            upstream_files=upstream_files,
            writable_input_roots=writable_roots,
        )


class PhaseReceiptWriter:
    """Private append-only receipt for configuration-time actions."""

    def __init__(self, directory: Path, binding: Mapping[str, object]) -> None:
        self.directory = directory
        self.path = directory / "production-scons-phase.jsonl"
        self.marker = directory / "production-scons-phase-complete.json"
        if self.marker.exists() or (directory / TERMINAL_MARKER_NAME).exists():
            raise ProductionSconsPhaseError("phase evidence directory is not fresh")
        self._descriptor = os.open(
            self.path,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_APPEND
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        self._binding = dict(binding)
        self._chain = hashlib.sha256()
        self._bytes = 0
        self._records = 0
        self._sealed = False
        self._closed = False
        self._lock = threading.Lock()
        self.append(
            {
                **self._binding,
                "kind": "header",
                "localEvidencePolicy": "owner-controlled-preproduction-nonsignable",
                "productionSignable": False,
                "schema": PHASE_RECEIPT_SCHEMA,
            }
        )
        atexit.register(self.abort_close)

    def _append_locked(self, value: bytes, *, chain: bool) -> None:
        if (
            self._sealed
            or self._closed
            or self._records >= MAX_PHASE_RECORDS
            or self._bytes + len(value) > MAX_PHASE_RECEIPT_BYTES
        ):
            raise ProductionSconsPhaseError("phase receipt is sealed or exceeds its bound")
        offset = 0
        while offset < len(value):
            written = os.write(self._descriptor, value[offset:])
            if written <= 0:
                raise ProductionSconsPhaseError("short phase receipt write")
            offset += written
        self._bytes += len(value)
        self._records += 1
        if chain:
            self._chain.update(value)

    def append(self, record: dict[str, object], *, chain: bool = True) -> None:
        value = canonical_json_line(record)
        with self._lock:
            self._append_locked(value, chain=chain)

    def append_durable(self, record: dict[str, object], *, chain: bool = True) -> None:
        value = canonical_json_line(record)
        with self._lock:
            self._append_locked(value, chain=chain)
            os.fsync(self._descriptor)

    def process(
        self,
        *,
        kind: str,
        arguments: Sequence[str],
        cwd: Path,
        environment: Mapping[str, str],
        inputs: Sequence[Path],
        outputs: Sequence[Path],
        execute: Callable[[], int],
    ) -> int:
        if any(not isinstance(item, str) or not item for item in arguments):
            raise ProductionSconsPhaseError("phase process argv is invalid")
        pre_outputs: list[dict[str, object]] = []
        for output in outputs:
            try:
                output.lstat()
            except FileNotFoundError:
                pre_outputs.append({"path": str(output), "state": "absent"})
            else:
                raise ProductionSconsPhaseError("phase process output already exists")
        input_receipts = [_file_receipt(path, "phase process input") for path in inputs]
        status = execute()
        if type(status) is not int:
            raise ProductionSconsPhaseError("phase process returned a non-integer status")
        output_receipts = (
            [_file_receipt(path, "phase process output") for path in outputs]
            if status == 0
            else []
        )
        self.append(
            {
                **self._binding,
                "arguments": list(arguments),
                "cwd": str(cwd),
                "environmentKeys": sorted(environment),
                "environmentSha256": _environment_sha256(environment),
                "inputs": input_receipts,
                "kind": kind,
                "outputs": output_receipts,
                "preOutputs": pre_outputs,
                "productionSignable": False,
                "returnStatus": status,
            }
        )
        if status != 0:
            raise ProductionSconsPhaseError(f"phase process {kind} failed with status {status}")
        return status

    def observed_exec_command(
        self,
        *,
        kind: str,
        arguments: Sequence[str],
        cwd: Path,
        environment: Mapping[str, str],
        inputs: Sequence[Path],
        inventory_root: Path | None,
        required_created_paths: Sequence[Path] = (),
        execute: Callable[[], Mapping[str, object]],
    ) -> dict[str, object]:
        """Receipt a PlatformIO bootstrap command and its complete tree delta."""

        if any(not isinstance(item, str) or not item for item in arguments):
            raise ProductionSconsPhaseError("bootstrap exec argv is invalid")
        input_receipts = [_file_receipt(path, "bootstrap exec input") for path in inputs]
        before = (
            _tree_inventory(inventory_root, "bootstrap pre-inventory")
            if inventory_root is not None
            else []
        )
        raw_result = execute()
        if not isinstance(raw_result, Mapping) or set(raw_result) != {
            "err",
            "out",
            "returncode",
        }:
            raise ProductionSconsPhaseError("bootstrap exec result schema is not exact")
        status = raw_result["returncode"]
        if type(status) is not int:
            raise ProductionSconsPhaseError("bootstrap exec status is not an integer")
        out = raw_result["out"]
        err = raw_result["err"]
        out_record = _bounded_output_record(out, "bootstrap stdout")
        err_record = _bounded_output_record(err, "bootstrap stderr")
        after = (
            _tree_inventory(inventory_root, "bootstrap post-inventory")
            if inventory_root is not None
            else []
        )
        changes = _inventory_changes(before, after) if inventory_root is not None else None
        required_created = {str(Path(os.path.abspath(path))) for path in required_created_paths}
        if required_created:
            if changes is None:
                raise ProductionSconsPhaseError(
                    "bootstrap required-created authority lacks an inventory"
                )
            created = {str(item["path"]) for item in changes["created"]}
            deleted = {str(item["path"]) for item in changes["deleted"]}
            modified = {
                str(item["after"]["path"])
                for item in changes["modified"]
                if isinstance(item.get("after"), Mapping)
            }
            if not required_created <= created or required_created & (deleted | modified):
                raise ProductionSconsPhaseError(
                    "bootstrap required-created output lacks exact creation provenance"
                )
        self.append(
            {
                **self._binding,
                "arguments": list(arguments),
                "cwd": str(cwd),
                "environmentKeys": sorted(environment),
                "environmentSha256": _environment_sha256(environment),
                "inputs": input_receipts,
                "inventoryChanges": changes,
                "inventoryRoot": str(inventory_root) if inventory_root is not None else None,
                "kind": kind,
                "productionSignable": False,
                "returnStatus": status,
                "stderr": err_record,
                "stdout": out_record,
            }
        )
        if status != 0:
            raise ProductionSconsPhaseError(
                f"bootstrap exec command {kind} failed with status {status}"
            )
        return {"err": err, "out": out, "returncode": status}

    def observed_check_output(
        self,
        *,
        kind: str,
        arguments: Sequence[str],
        cwd: Path,
        environment: Mapping[str, str],
        inputs: Sequence[Path],
        execute: Callable[[], object],
    ) -> object:
        value = execute()
        output = _bounded_output_record(value, f"{kind} stdout")
        self.append(
            {
                **self._binding,
                "arguments": list(arguments),
                "cwd": str(cwd),
                "environmentKeys": sorted(environment),
                "environmentSha256": _environment_sha256(environment),
                "inputs": [_file_receipt(path, f"{kind} input") for path in inputs],
                "kind": kind,
                "output": output,
                "productionSignable": False,
                "returnStatus": 0,
            }
        )
        return value

    def derivation_copy(self, source: Path, output: Path, *, kind: str) -> None:
        value, _ = _read_regular(source, "phase derivation source")
        try:
            output.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ProductionSconsPhaseError("phase derivation output already exists")
        _write_exclusive(output, value)
        self.append(
            {
                **self._binding,
                "input": _file_receipt(source, "phase derivation source"),
                "kind": kind,
                "output": _file_receipt(output, "phase derivation output"),
                "productionSignable": False,
            }
        )

    def seal(self, extra: Mapping[str, object]) -> dict[str, object]:
        with self._lock:
            if self._sealed or self._closed:
                raise ProductionSconsPhaseError("phase receipt is already finalized")
            trailer = {
                **self._binding,
                "chainSha256": self._chain.hexdigest(),
                "kind": "trailer",
                "productionSignable": False,
                "recordCountBeforeTrailer": self._records,
                **dict(extra),
            }
            self._append_locked(canonical_json_line(trailer), chain=False)
            os.fsync(self._descriptor)
            os.close(self._descriptor)
            self._closed = True
            self._sealed = True
        value, _ = _read_regular(
            self.path,
            "sealed phase receipt",
            maximum=MAX_PHASE_RECEIPT_BYTES,
            private=True,
            owners=frozenset({os.getuid()}),
        )
        marker = {
            **self._binding,
            "chainSha256": trailer["chainSha256"],
            "productionSignable": False,
            "receiptSha256": hashlib.sha256(value).hexdigest(),
            "receiptSize": len(value),
            "schema": PHASE_RECEIPT_SCHEMA,
        }
        _write_exclusive(self.marker, canonical_json_line(marker))
        return marker

    def abort_close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                os.fsync(self._descriptor)
            finally:
                os.close(self._descriptor)
                self._closed = True


class GeneratedSourceController:
    """Own every ESP-IDF configuration-time child process used by this build."""

    def __init__(
        self,
        *,
        project_directory: Path,
        build_root: Path,
        framework_directory: Path,
        cmake: Path,
        python: Path,
        ninja: Path,
        uv: Path,
        toolchain_directory: Path,
        gdb_directory: Path,
        esptool_directory: Path,
        esp_rom_elf_directory: Path,
        environment: Mapping[str, str],
        receipts: PhaseReceiptWriter,
        original_exec_command: Callable[..., Mapping[str, object]],
        original_check_output: Callable[..., object],
    ) -> None:
        self.project_directory = project_directory
        self.build_root = build_root
        self.framework_directory = framework_directory
        self.cmake = cmake
        self.python = python
        self.ninja = ninja
        self.uv = uv
        self.toolchain_directory = toolchain_directory
        self.gdb_directory = gdb_directory
        self.esptool_directory = esptool_directory
        self.esp_rom_elf_directory = esp_rom_elf_directory
        self.environment = dict(environment)
        self.receipts = receipts
        self.original_exec_command = original_exec_command
        self.original_check_output = original_check_output
        self.calls: list[tuple[str, ...]] = []
        self.cmake_calls: list[str] = []
        self.partition_calls: list[str] = []
        self.check_output_calls: list[str] = []
        self._cmake_probe_map_receipt: dict[str, object] | None = None
        self._cmake_probe_map_disposed = False

    def _cmake_probe_map(self) -> Path:
        return self.build_root / "firmware.map"

    def _probe_map_receipt(self) -> dict[str, object]:
        return _file_receipt(
            self._cmake_probe_map(),
            "CMake bootstrap linker-map probe",
            private=True,
            owners=frozenset({os.getuid()}),
        )

    def _assert_probe_map_unchanged(self) -> None:
        if self._cmake_probe_map_receipt is None or self._cmake_probe_map_disposed:
            raise ProductionSconsPhaseError(
                "CMake bootstrap linker-map provenance is incomplete"
            )
        if self._probe_map_receipt() != self._cmake_probe_map_receipt:
            raise ProductionSconsPhaseError(
                "CMake bootstrap linker-map changed after its creation receipt"
            )

    def dispose_bootstrap_firmware_map(self) -> None:
        """Remove only the receipted CMake probe so the real linker owns the path."""

        self._assert_probe_map_unchanged()
        expected = dict(self._cmake_probe_map_receipt or {})
        self.receipts.append_durable(
            {
                **self.receipts._binding,
                "kind": "bootstrapLinkerMapDisposalIntent",
                "productionSignable": False,
                "target": expected,
            }
        )
        directory_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        directory_flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_descriptor = os.open(self.build_root, directory_flags)
        file_descriptor = -1
        try:
            directory_status = os.fstat(directory_descriptor)
            lexical_status = self.build_root.stat()
            if (
                not stat.S_ISDIR(directory_status.st_mode)
                or (directory_status.st_dev, directory_status.st_ino)
                != (lexical_status.st_dev, lexical_status.st_ino)
            ):
                raise ProductionSconsPhaseError(
                    "CMake bootstrap linker-map directory authority changed"
                )
            file_descriptor = os.open(
                "firmware.map",
                os.O_RDONLY
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=directory_descriptor,
            )
            opened = os.fstat(file_descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or stat.S_IMODE(opened.st_mode) & 0o077
                or opened.st_size < 0
                or opened.st_size > MAX_PHASE_FILE_BYTES
            ):
                raise ProductionSconsPhaseError(
                    "CMake bootstrap linker-map is not one private regular file"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(
                    file_descriptor,
                    min(1024 * 1024, MAX_PHASE_FILE_BYTES + 1 - total),
                )
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_PHASE_FILE_BYTES:
                    raise ProductionSconsPhaseError(
                        "CMake bootstrap linker-map exceeds its bound"
                    )
            after = os.fstat(file_descriptor)
            stable = (
                "st_dev",
                "st_ino",
                "st_uid",
                "st_mode",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
            )
            if any(getattr(opened, field) != getattr(after, field) for field in stable):
                raise ProductionSconsPhaseError(
                    "CMake bootstrap linker-map changed while being read"
                )
            current = {
                "device": after.st_dev,
                "inode": after.st_ino,
                "mode": stat.S_IMODE(after.st_mode),
                "mtimeNs": after.st_mtime_ns,
                "path": str(self._cmake_probe_map()),
                "sha256": hashlib.sha256(b"".join(chunks)).hexdigest(),
                "size": total,
                "uid": after.st_uid,
            }
            if current != expected:
                raise ProductionSconsPhaseError(
                    "CMake bootstrap linker-map differs at disposal"
                )
            os.unlink("firmware.map", dir_fd=directory_descriptor)
            try:
                os.stat(
                    "firmware.map",
                    dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                pass
            else:
                raise ProductionSconsPhaseError(
                    "CMake bootstrap linker-map remains after disposal"
                )
            os.fsync(directory_descriptor)
        finally:
            if file_descriptor >= 0:
                os.close(file_descriptor)
            os.close(directory_descriptor)
        self._cmake_probe_map_disposed = True
        self.receipts.append_durable(
            {
                **self.receipts._binding,
                "kind": "bootstrapLinkerMapDisposed",
                "productionSignable": False,
                "target": expected,
            }
        )

    def _bootstrap_environment(self) -> dict[str, str]:
        return {
            **self.environment,
            **EXACT_COMPONENT_MANAGER_ENVIRONMENT,
            "ESP_ROM_ELF_DIR": str(self.esp_rom_elf_directory),
            "IDF_PATH": str(self.framework_directory),
            "PATH": self._adapter_path(),
        }

    def _adapter_path(self) -> str:
        return os.pathsep.join(
            (
                str(self.toolchain_directory / "bin"),
                str(self.ninja.parent),
                str(self.cmake),
                str(self.python.parent),
                str(self.toolchain_directory / "bin"),
                str(self.gdb_directory / "bin"),
                str(self.esptool_directory),
                self.environment["PATH"],
            )
        )

    def _validate_adapter_environment(self, raw: object) -> None:
        if not isinstance(raw, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in raw.items()
        ):
            raise ProductionSconsPhaseError("ESP-IDF adapter environment is malformed")
        expected_values = {
            **EXPECTED_ADAPTER_COMPONENT_MANAGER_ENVIRONMENT,
            "ESP_ROM_ELF_DIR": str(self.esp_rom_elf_directory),
            "IDF_PATH": str(self.framework_directory),
            "PATH": self._adapter_path(),
        }
        for key, expected in expected_values.items():
            if raw.get(key) != expected:
                raise ProductionSconsPhaseError(
                    f"ESP-IDF adapter environment {key} differs from its authority "
                    f"(expectedSha256={hashlib.sha256(expected.encode()).hexdigest()}, "
                    f"observedSha256={hashlib.sha256(str(raw.get(key)).encode()).hexdigest()})"
                )

    def _run(
        self,
        kind: str,
        arguments: Sequence[str],
        *,
        cwd: Path,
        inputs: Sequence[Path],
        outputs: Sequence[Path],
    ) -> None:
        def execute() -> int:
            completed = subprocess.run(
                list(arguments),
                cwd=cwd,
                env=self.environment,
                shell=False,
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if len(completed.stdout) + len(completed.stderr) > 16 * 1024 * 1024:
                raise ProductionSconsPhaseError("generated-source process output is oversized")
            return completed.returncode

        self.receipts.process(
            kind=kind,
            arguments=arguments,
            cwd=cwd,
            environment=self.environment,
            inputs=inputs,
            outputs=outputs,
            execute=execute,
        )

    def _embed(self, source: Path, output: Path, file_type: str) -> None:
        script = (
            self.framework_directory
            / "tools/cmake/scripts/data_file_embed_asm.cmake"
        )
        arguments = [
            str(self.cmake),
            "-D",
            f"DATA_FILE={source}",
            "-D",
            f"SOURCE_FILE={output}",
            "-D",
            f"FILE_TYPE={file_type}",
            "-P",
            str(script),
        ]
        self._run(
            f"generatedSource{file_type.title()}Embed",
            arguments,
            cwd=self.build_root,
            inputs=(_regular_authority_path(self.cmake, "CMake"), source, script),
            outputs=(output,),
        )

    def _generate_certificates(self, targets: Sequence[str]) -> None:
        for target in targets:
            relative = CERTIFICATE_GENERATED_SOURCES.get(target)
            if relative is None:
                raise ProductionSconsPhaseError("unknown generated certificate target")
            source = self.project_directory / relative
            output = self.build_root / target
            self._embed(source, output, "TEXT")

    def _generate_x509(self) -> None:
        crt = self.framework_directory / "components/mbedtls/esp_crt_bundle"
        generator = crt / "gen_crt_bundle.py"
        all_certificates = crt / "cacrt_all.pem"
        local_certificates = crt / "cacrt_local.pem"
        bundle = self.build_root / "x509_crt_bundle"
        arguments = [
            str(self.python),
            str(generator),
            "--input",
            str(all_certificates),
            str(local_certificates),
            "-q",
            "--max-certs",
            "200",
        ]
        self._run(
            "generatedSourceX509Bundle",
            arguments,
            cwd=self.build_root,
            inputs=(
                _regular_authority_path(self.python, "ESP-IDF Python"),
                generator,
                all_certificates,
                local_certificates,
            ),
            outputs=(bundle,),
        )
        cmake_bundle = self.build_root / "esp-idf/mbedtls/x509_crt_bundle"
        cmake_bundle.parent.mkdir(parents=True, exist_ok=True)
        self.receipts.derivation_copy(
            bundle, cmake_bundle, kind="generatedSourceX509CmakeDerivation"
        )
        self._embed(bundle, self.build_root / "x509_crt_bundle.S", "BINARY")

    def intercept(self, arguments: Sequence[str]) -> dict[str, object] | None:
        argv = [str(item) for item in arguments]
        if not argv or Path(argv[0]) != self.ninja:
            return None
        if (
            len(argv) < 6
            or argv[1:5] != ["-C", str(self.build_root), "-k", "0"]
        ):
            raise ProductionSconsPhaseError("Ninja generated-source invocation is not exact")
        targets = tuple(argv[5:])
        ordinal = len(self.calls)
        if ordinal >= len(EXPECTED_NINJA_GENERATED_TARGET_CALLS) or (
            targets != EXPECTED_NINJA_GENERATED_TARGET_CALLS[ordinal]
        ):
            raise ProductionSconsPhaseError("Ninja generated-source target set/order differs")
        self.calls.append(targets)
        if targets == EXPECTED_NINJA_GENERATED_TARGET_CALLS[0]:
            self._generate_certificates(targets)
        elif targets == EXPECTED_NINJA_GENERATED_TARGET_CALLS[1]:
            self._generate_certificates(targets)
        else:
            self._generate_x509()
        self.receipts.append(
            {
                **self.receipts._binding,
                "arguments": argv,
                "kind": "suppressedBroadNinjaGeneration",
                "productionSignable": False,
                "replacementTargets": list(targets),
                "returnStatus": 0,
            }
        )
        return {"err": "", "out": "", "returncode": 0}

    def _cmake_kind(self, argv: Sequence[str]) -> str | None:
        if not argv or Path(argv[0]) != self.cmake:
            return None
        if argv.count("-S") != 1 or argv.count("-B") != 1 or argv.count("-G") != 1:
            raise ProductionSconsPhaseError("CMake configure grammar is not exact")
        source = Path(argv[argv.index("-S") + 1])
        output = Path(argv[argv.index("-B") + 1])
        if argv[argv.index("-G") + 1] != "Ninja":
            raise ProductionSconsPhaseError("CMake generator is not pinned to Ninja")
        if source == self.project_directory and output == self.build_root:
            return "cmakeApp"
        expected_source = (
            self.framework_directory / "components/bootloader/subproject"
        )
        if source == expected_source and output == self.build_root / "bootloader":
            return "cmakeBootloader"
        raise ProductionSconsPhaseError("CMake configure source/build pair differs")

    def _partition_kind(self, argv: Sequence[str]) -> str | None:
        script = self.framework_directory / "components/partition_table/parttool.py"
        if len(argv) < 2 or Path(argv[0]) != self.python or Path(argv[1]) != script:
            return None
        fixed = [
            str(self.python),
            str(script),
            "-q",
            "--partition-table-offset",
            "0x10000",
            "--partition-table-file",
        ]
        if list(argv[:6]) != fixed[:6] or len(argv) != 15:
            raise ProductionSconsPhaseError("parttool query prefix/length differs")
        table = Path(argv[6])
        suffix = list(argv[7:])
        common = ["get_partition_info", "--info", "size", "offset", "--partition-type"]
        if suffix[:5] != common or suffix[5] not in ("data", "app"):
            raise ProductionSconsPhaseError("parttool query grammar differs")
        if suffix[6:8] != ["--partition-subtype", "ota" if suffix[5] == "data" else "ota_0"]:
            raise ProductionSconsPhaseError("parttool query subtype differs")
        expected_table = self.project_directory / "partitions_rangelink_16mb.csv"
        if table != expected_table:
            raise ProductionSconsPhaseError("parttool partition table differs")
        return "partitionOtaDataQuery" if suffix[5] == "data" else "partitionOta0Query"

    def controlled_exec_command(self, *args: object, **kwargs: object) -> dict[str, object]:
        if len(args) != 1 or not isinstance(args[0], (list, tuple)):
            raise ProductionSconsPhaseError("bootstrap exec_command call shape differs")
        argv = [str(item) for item in args[0]]
        if any(not isinstance(item, str) for item in args[0]):
            raise ProductionSconsPhaseError("bootstrap exec_command argv is not text")
        if set(kwargs) - {"env"}:
            raise ProductionSconsPhaseError("bootstrap exec_command kwargs differ")
        supplied_environment = kwargs.get("env")
        if Path(argv[0]) == self.ninja:
            if set(kwargs) != {"env"}:
                raise ProductionSconsPhaseError("Ninja generation lacks its adapter environment")
            self._validate_adapter_environment(supplied_environment)
            result = self.intercept(argv)
            if result is None:
                raise ProductionSconsPhaseError("Ninja invocation escaped its replacement")
            return result
        cmake_kind = self._cmake_kind(argv)
        if cmake_kind is not None:
            if set(kwargs) != {"env"}:
                raise ProductionSconsPhaseError("CMake configure lacks its adapter environment")
            self._validate_adapter_environment(supplied_environment)
            expected_order = ["cmakeApp", "cmakeBootloader"]
            if len(self.cmake_calls) >= len(expected_order) or cmake_kind != expected_order[
                len(self.cmake_calls)
            ]:
                raise ProductionSconsPhaseError("CMake configure call order differs")
            self.cmake_calls.append(cmake_kind)
            source = Path(argv[argv.index("-S") + 1])
            cmake_lists = source / "CMakeLists.txt"
            environment = self._bootstrap_environment()
            probe_map = self._cmake_probe_map()
            if cmake_kind == "cmakeApp":
                try:
                    probe_map.lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise ProductionSconsPhaseError(
                        "CMake bootstrap linker-map output already exists"
                    )
            else:
                self._assert_probe_map_unchanged()
            result = self.receipts.observed_exec_command(
                kind=cmake_kind,
                arguments=argv,
                cwd=self.project_directory,
                environment=environment,
                inputs=(_regular_authority_path(self.cmake, "CMake"), cmake_lists),
                inventory_root=self.build_root,
                required_created_paths=(probe_map,) if cmake_kind == "cmakeApp" else (),
                execute=lambda: self.original_exec_command(argv, env=environment),
            )
            if cmake_kind == "cmakeApp":
                self._cmake_probe_map_receipt = self._probe_map_receipt()
            else:
                self._assert_probe_map_unchanged()
            return result
        partition_kind = self._partition_kind(argv)
        if partition_kind is not None:
            if kwargs:
                raise ProductionSconsPhaseError("parttool query has unexpected kwargs")
            expected_order = ["partitionOtaDataQuery", "partitionOta0Query"]
            if len(self.partition_calls) >= len(expected_order) or partition_kind != expected_order[
                len(self.partition_calls)
            ]:
                raise ProductionSconsPhaseError("parttool query order differs")
            self.partition_calls.append(partition_kind)
            environment = self._bootstrap_environment()
            result = self.receipts.observed_exec_command(
                kind=partition_kind,
                arguments=argv,
                cwd=self.project_directory,
                environment=environment,
                inputs=(
                    _regular_authority_path(Path(argv[0]), "parttool Python"),
                    Path(argv[1]),
                    Path(argv[6]),
                ),
                inventory_root=None,
                execute=lambda: self.original_exec_command(argv, env=environment),
            )
            expected_stdout = (
                "0x2000 0x18000\n"
                if partition_kind.endswith("DataQuery")
                else "0x400000 0x30000\n"
            )
            if result["out"] != expected_stdout:
                raise ProductionSconsPhaseError("parttool result differs from fixed flash layout")
            return result
        raise ProductionSconsPhaseError("unowned ESP-IDF bootstrap exec_command invocation")

    def controlled_check_output(self, *args: object, **kwargs: object) -> object:
        if len(args) != 1 or not isinstance(args[0], (list, tuple)):
            raise ProductionSconsPhaseError("bootstrap check_output call shape differs")
        if any(not isinstance(item, str) for item in args[0]):
            raise ProductionSconsPhaseError("bootstrap check_output argv is not text")
        argv = [str(item) for item in args[0]]
        version_program = (
            "import sys;print('{0}.{1}.{2}-{3}.{4}'.format(*list(sys.version_info)))"
        )
        if argv == [str(self.python), "-c", version_program]:
            if kwargs != {"text": True}:
                raise ProductionSconsPhaseError("Python version probe kwargs differ")
            kind = "idfPythonVersionProbe"
            call_kwargs: dict[str, object] = {"text": True}
            inputs = (_regular_authority_path(self.python, "ESP-IDF Python"),)
        elif argv == [
            str(self.uv),
            "pip",
            "list",
            "--python",
            str(self.python),
            "--format=json",
        ]:
            if kwargs:
                raise ProductionSconsPhaseError("uv package probe kwargs differ")
            kind = "idfPythonPackageProbe"
            call_kwargs = {}
            inputs = (
                _regular_authority_path(self.uv, "uv"),
                _regular_authority_path(self.python, "ESP-IDF Python"),
            )
        else:
            raise ProductionSconsPhaseError("unowned bootstrap check_output invocation")
        expected = ["idfPythonVersionProbe", "idfPythonPackageProbe"]
        if len(self.check_output_calls) >= len(expected) or kind != expected[
            len(self.check_output_calls)
        ]:
            raise ProductionSconsPhaseError("bootstrap check_output call order differs")
        self.check_output_calls.append(kind)
        environment = self._bootstrap_environment()
        return self.receipts.observed_check_output(
            kind=kind,
            arguments=argv,
            cwd=self.project_directory,
            environment=environment,
            inputs=inputs,
            execute=lambda: self.original_check_output(
                argv,
                cwd=self.project_directory,
                env=environment,
                **call_kwargs,
            ),
        )

    def assert_complete(self) -> None:
        if (
            tuple(self.calls) != EXPECTED_NINJA_GENERATED_TARGET_CALLS
            or self.cmake_calls != ["cmakeApp", "cmakeBootloader"]
            or self.partition_calls
            != ["partitionOtaDataQuery", "partitionOta0Query"]
            or self.check_output_calls
            != ["idfPythonVersionProbe", "idfPythonPackageProbe"]
        ):
            raise ProductionSconsPhaseError("generated-source replacement call census differs")
        self._assert_probe_map_unchanged()


def _defined_absolute_path(argument: str, prefix: str, label: str) -> Path:
    if not argument.startswith(prefix) or len(argument) == len(prefix):
        raise ProductionSconsPhaseError(f"{label} definition is missing")
    value = argument[len(prefix) :]
    if (
        not os.path.isabs(value)
        or os.path.normpath(value) != value
        or any(character in value for character in "\x00\r\n")
    ):
        raise ProductionSconsPhaseError(f"{label} is not one canonical absolute path")
    return Path(value)


def classify_action_argv(arguments: Sequence[str]) -> str:
    """Classify only the nine retained direct-action grammar families."""

    argv = list(arguments)
    if not argv or not os.path.isabs(argv[0]):
        raise ProductionSconsPhaseError("SCons action tool is not exact and absolute")
    tool = Path(argv[0]).name
    if tool in ("esptool", "esptool.py") and argv[1:4] == ["--chip", "esp32", "elf2image"]:
        return "esptool"
    if tool == "cmake" and (
        any(item.startswith("-DCC=") for item in argv[1:])
        or any(item.endswith("linker_script_generator.cmake") for item in argv[1:])
    ):
        if len(argv) != 8 or argv[6] != "-P":
            raise ProductionSconsPhaseError(
                "SCons CMake linker-input command grammar differs"
            )
        for index, prefix, label in (
            (1, "-DCC=", "SCons CMake nested compiler"),
            (2, "-DSOURCE=", "SCons CMake linker-input source"),
            (3, "-DTARGET=", "SCons CMake linker-input target"),
            (4, "-DCONFIG_DIR=", "SCons CMake config directory"),
            (5, "-DLD_DIR=", "SCons CMake linker directory"),
        ):
            _defined_absolute_path(argv[index], prefix, label)
        generator = Path(argv[7])
        if (
            not generator.is_absolute()
            or os.path.normpath(str(generator)) != str(generator)
            or generator.name != "linker_script_generator.cmake"
        ):
            raise ProductionSconsPhaseError(
                "SCons CMake linker-input generator differs"
            )
        return "cmakeLinkerInput"
    if len(argv) > 1 and Path(argv[1]).name == "ldgen.py":
        return "ldgen"
    if len(argv) > 1 and Path(argv[1]).name == "gen_esp32part.py":
        return "partition"
    if tool.endswith(("gcc-ar", "-ar")):
        return "archive"
    if tool.endswith(("gcc-ranlib", "-ranlib")):
        return "ranlib"
    if tool.endswith(("gcc", "g++")):
        if "-c" in argv:
            return "compiler"
        if "-E" in argv and any(item.endswith("memory.ld.in") for item in argv):
            return "linkerPreprocessor"
        if any(item.endswith(".elf") for item in argv) and "-o" in argv:
            return "linker"
    raise ProductionSconsPhaseError("SCons action is outside the pinned direct-tool census")


def _flatten_action(action: object, target: object, source: object, env: object, executor: object) -> list[object]:
    try:
        from SCons.Action import CommandGeneratorAction, FunctionAction, ListAction
    except ImportError as error:  # pragma: no cover - only outside SCons runtime
        raise ProductionSconsPhaseError("SCons runtime is unavailable") from error
    if isinstance(action, ListAction):
        result: list[object] = []
        for item in action.list:
            result.extend(_flatten_action(item, target, source, env, executor))
        return result
    if isinstance(action, FunctionAction):
        raise ProductionSconsPhaseError("reachable generic SCons FunctionAction is forbidden")
    if isinstance(action, CommandGeneratorAction) and not hasattr(action, "cmd_list"):
        generated = action._generate(target, source, env, 1, executor)
        return _flatten_action(generated, target, source, env, executor)
    return [action]


def _action_material(action: object, target: object, source: object, env: object, executor: object) -> bytes:
    del executor
    getter = getattr(action, "get_contents", None)
    if not callable(getter):
        raise ProductionSconsPhaseError("SCons action lacks signature material")
    # Pinned SCons 4.8.1 ActionBase.get_contents has the same three-argument
    # contract used by Executor.get_contents.  Executor is relevant to command
    # expansion/stringification, but is not part of action signature material.
    value = getter(target, source, env)
    if isinstance(value, str):
        value = value.encode("utf-8")
    elif isinstance(value, bytearray):
        value = bytes(value)
    if not isinstance(value, bytes) or not value:
        raise ProductionSconsPhaseError(
            "SCons action signature material is not non-empty bytes"
        )
    return value


def _expanded_action(action: object, target: object, source: object, env: object, executor: object) -> tuple[str, list[str]]:
    stringifier = getattr(action, "strfunction", None)
    if not callable(stringifier):
        raise ProductionSconsPhaseError("SCons action lacks an exact stringifier")
    display = stringifier(target, source, env, executor)
    if not isinstance(display, str) or not display or "\n" in display or "\r" in display:
        raise ProductionSconsPhaseError("SCons action display is not one command")
    try:
        arguments = shlex.split(display, posix=True)
    except ValueError as error:
        raise ProductionSconsPhaseError("SCons action display cannot be parsed") from error
    if not arguments:
        raise ProductionSconsPhaseError("SCons action display has no argv")
    return display, arguments


def canonical_graph_projection(executors: Iterable[object]) -> list[dict[str, object]]:
    projection: list[dict[str, object]] = []
    for executor in executors:
        # Action signature expansion must receive SCons Nodes.  Converting them
        # to strings first breaks construction-variable expansion (for example
        # CPPPATH/RDirs).  Only the canonical fingerprint projection is text.
        target_nodes = executor.get_all_targets()
        source_nodes = executor.get_all_sources()
        targets = [os.path.abspath(str(item)) for item in target_nodes]
        sources = [os.path.abspath(str(item)) for item in source_nodes]
        children = sorted(
            {os.path.abspath(str(item)) for item in executor.get_all_children()},
            key=os.fsencode,
        )
        prerequisites = sorted(
            {os.path.abspath(str(item)) for item in executor.get_all_prerequisites()},
            key=os.fsencode,
        )
        dependency_edges: list[dict[str, str]] = []
        prerequisite_edges: list[dict[str, str]] = []
        for target in target_nodes:
            target_path = os.path.abspath(str(target))
            for child in sorted(
                {os.path.abspath(str(item)) for item in target.children()},
                key=os.fsencode,
            ):
                dependency_edges.append({"from": target_path, "to": child})
            raw_prerequisites = getattr(target, "prerequisites", None) or ()
            for prerequisite in sorted(
                {os.path.abspath(str(item)) for item in raw_prerequisites},
                key=os.fsencode,
            ):
                prerequisite_edges.append(
                    {"from": target_path, "to": prerequisite}
                )
        build_env = executor.get_build_env()
        actions: list[str] = []
        for action in executor.get_action_list():
            for flattened in _flatten_action(
                action, target_nodes, source_nodes, build_env, executor
            ):
                material = _action_material(
                    flattened, target_nodes, source_nodes, build_env, executor
                )
                actions.append(hashlib.sha256(material).hexdigest())
        projection.append(
            {
                "actions": actions,
                "children": children,
                "dependencyEdges": dependency_edges,
                "prerequisiteEdges": prerequisite_edges,
                "prerequisites": prerequisites,
                "sources": sources,
                "targets": targets,
            }
        )
    projection.sort(key=lambda item: canonical_json_line(item))
    return projection


def graph_fingerprint(executors: Iterable[object]) -> str:
    projection = canonical_graph_projection(executors)
    return hashlib.sha256(canonical_json_line(projection)).hexdigest()


def _callable(action: object) -> object | None:
    function = getattr(action, "execfunction", None)
    if callable(function):
        return function
    if inspect.isfunction(action):
        return action
    return None


def _source_identity(function: object) -> tuple[str, int, str, tuple[str, ...]] | None:
    code = getattr(function, "__code__", None)
    if code is None:
        return None
    return (
        os.path.abspath(code.co_filename),
        int(code.co_firstlineno),
        str(getattr(function, "__name__", "")),
        tuple(code.co_names),
    )


class ProductionSconsPhaseInstaller:
    """Hook-owned interception and terminal graph registration."""

    def __init__(self, env: Any, contract: ProductionPhaseContract) -> None:
        self.env = env
        self.contract = contract
        self.receipts = PhaseReceiptWriter(contract.evidence_directory, contract.binding)
        self._original_process_delayed = env.ProcessDelayedActions
        self._original_add_pre = env.AddPreAction
        self._original_add_post = env.AddPostAction
        self._original_depends = env.Depends
        self._original_execute = env.Execute
        self._original_verbose_action = env.VerboseAction
        self._process_delayed_calls = 0
        self._execute_calls = 0
        self._suppressed = {"factory": 0, "maxUpload": 0, "metrics": 0, "sizeDependency": 0}
        self._normalized_adapter_linker_templates = 0
        self._normalized_elf2image_templates = 0
        self._writer: object | None = None
        self._generated_controller: GeneratedSourceController | None = None
        self._platformio_proc: object | None = None
        self._original_exec_command: Callable[..., Mapping[str, object]] | None = None
        self._original_check_output: Callable[..., object] | None = None
        self._exec_command_wrapper: Callable[..., Mapping[str, object]] | None = None
        self._check_output_wrapper: Callable[..., object] | None = None
        self._rewritten_environment_ids: set[int] = set()
        self._configuration_inventory: list[dict[str, object]] | None = None
        self._registered_graph_sha256: str | None = None
        self._registered_action_plan_sha256: str | None = None
        self._terminal_marker = contract.evidence_directory / TERMINAL_MARKER_NAME
        self._sconsign_authority_installed = False

    def install_sconsign_authority(self) -> None:
        """Relocate SCons' exit-written signature DB outside the sealed build tree."""

        if self._sconsign_authority_installed:
            raise ProductionSconsPhaseError("SCons signature authority was installed twice")
        import platformio
        import SCons
        import SCons.SConsign

        if SCons.__version__ != "4.8.1" or platformio.__version__ != "6.1.19":
            raise ProductionSconsPhaseError("SCons/PlatformIO runtime version differs")
        if self.env.subst("$BUILD_CACHE_DIR"):
            raise ProductionSconsPhaseError("production SCons build cache is forbidden")
        expected_original = self.contract.build_root / (
            f".sconsign{sys.version_info.major}{sys.version_info.minor}"
        )
        sconsign = SCons.SConsign
        if (
            sconsign.DB_Name != str(expected_original)
            or sconsign.DataBase != {}
            or sconsign.DB_sync_list != []
            or sconsign.sig_files != []
            or sconsign.ForDirectory is not sconsign.DB
            or sconsign.DB_Module is not SCons.dblite
        ):
            raise ProductionSconsPhaseError(
                "SCons signature database was opened or redirected before the pre-hook"
            )
        temporary = _canonical_absolute(
            str(self.contract.temporary_directory),
            "SCons signature metadata parent",
            must_exist=True,
        )
        temporary_status = temporary.stat()
        if (
            temporary_status.st_uid != os.getuid()
            or stat.S_IMODE(temporary_status.st_mode) != 0o700
        ):
            raise ProductionSconsPhaseError(
                "SCons signature metadata parent is not private"
            )
        metadata = temporary / "scons-metadata"
        try:
            os.mkdir(metadata, 0o700)
        except OSError as error:
            raise ProductionSconsPhaseError(
                f"SCons signature metadata directory is not fresh: {error}"
            ) from error
        _directory_fsync(temporary)
        base = metadata / "signatures"
        for candidate in (base, Path(str(base) + ".dblite"), Path(str(base) + ".tmp")):
            if candidate.exists() or candidate.is_symlink():
                raise ProductionSconsPhaseError(
                    "SCons signature metadata output already exists"
                )
        self.env.SConsignFile(str(base), dbm_module=SCons.dblite)
        if (
            sconsign.DB_Name != str(base)
            or sconsign.DataBase != {}
            or sconsign.DB_sync_list != []
            or sconsign.sig_files != []
            or sconsign.ForDirectory is not sconsign.DB
            or sconsign.DB_Module is not SCons.dblite
        ):
            raise ProductionSconsPhaseError(
                "SCons signature authority did not remain unopened after relocation"
            )
        self.receipts.append(
            {
                **self.contract.binding,
                "kind": "sconsignAuthorityRelocated",
                "originalBase": str(expected_original),
                "productionSignable": False,
                "relocatedBase": str(base),
            }
        )
        self._sconsign_authority_installed = True

    def _pinned_platform_builder(self) -> Path:
        return self.contract.upstream_files["platformBuilder"]

    def _suppression_kind(self, action: object) -> str | None:
        function = _callable(action)
        identity = _source_identity(function) if function is not None else None
        if identity is None or identity[0] != str(self._pinned_platform_builder()):
            return None
        _, line, name, names = identity
        if name == "firmware_metrics" and line == PINNED_SUPPRESSED_FUNCTION_LINES[name]:
            return "metrics"
        if name == "esp32_create_combined_bin" and line == PINNED_SUPPRESSED_FUNCTION_LINES[name]:
            return "factory"
        if (
            name == "<lambda>"
            and line == PINNED_SUPPRESSED_FUNCTION_LINES["maxUpload"]
            and "_update_max_upload_size" in names
        ):
            return "maxUpload"
        return None

    def controlled_add_post(self, env: Any, files: object, action: object) -> object:
        del env
        kind = self._suppression_kind(action)
        if kind in ("metrics", "factory"):
            self._suppressed[kind] += 1
            return []
        return self._original_add_post(files, action)

    def controlled_add_pre(self, env: Any, files: object, action: object) -> object:
        del env
        kind = self._suppression_kind(action)
        if kind == "maxUpload":
            self._suppressed[kind] += 1
            return []
        return self._original_add_pre(files, action)

    def controlled_depends(self, env: Any, target: object, dependency: object) -> object:
        del env
        sequence_types = (list, tuple, collections.UserList)
        targets = target if isinstance(target, sequence_types) else (target,)
        dependencies = (
            dependency if isinstance(dependency, sequence_types) else (dependency,)
        )
        if (
            any(str(item).endswith("firmware.bin") for item in targets)
            and [str(item) for item in dependencies] == ["checkprogsize"]
        ):
            self._suppressed["sizeDependency"] += 1
            return []
        return self._original_depends(target, dependency)

    def controlled_execute(
        self, env: Any, action: object, *args: object, **kwargs: object
    ) -> object:
        del env, action, args, kwargs
        self._execute_calls += 1
        raise ProductionSconsPhaseError(
            "configuration-time env.Execute is forbidden in the production build"
        )

    def controlled_verbose_action(
        self, env: Any, action: object, description: object
    ) -> object:
        del env
        if isinstance(action, str) and "elf2image" in action:
            if (
                action != PINNED_BASE_ELF2IMAGE_ACTION
                or description != "Building $TARGET"
                or self._normalized_elf2image_templates != 0
            ):
                raise ProductionSconsPhaseError(
                    "production ElfToBin template differs from its pinned authority"
                )
            marker = ' -o "$TARGET" "$SOURCES"'
            if action.count(marker) != 1:
                raise ProductionSconsPhaseError(
                    "production ElfToBin output insertion point differs"
                )
            action = action.replace(
                marker,
                f" {PINNED_ELF2IMAGE_REVISION_ARGUMENTS}{marker}",
                1,
            )
            self._normalized_elf2image_templates += 1
        if isinstance(action, str) and (
            "-DCC=" in action or "linker_script_generator.cmake" in action
        ):
            if self._generated_controller is None:
                raise ProductionSconsPhaseError(
                    "linker-input action lacks its adapter authority"
                )
            toolchain_bin = self._generated_controller.toolchain_directory / "bin"
            expected = f'-DCC="{toolchain_bin}/$CC"'
            replacement = '-DCC="$CC"'
            if (
                action.count(expected) != 1
                or action.count("-DCC=") != 1
                or action.count("linker_script_generator.cmake") != 1
                or replacement in action
                or description != "Generating LD script $TARGET"
            ):
                raise ProductionSconsPhaseError(
                    "ESP-IDF linker-input compiler template differs"
                )
            action = action.replace(expected, replacement, 1)
            self._normalized_adapter_linker_templates += 1
            if self._normalized_adapter_linker_templates > 2:
                raise ProductionSconsPhaseError(
                    "ESP-IDF linker-input normalization census exceeded"
                )
        return self._original_verbose_action(action, description)

    @staticmethod
    def _exact_existing_package(platform: Any, name: str) -> Path:
        raw = platform.get_package_dir(name)
        if not isinstance(raw, str) or not raw:
            raise ProductionSconsPhaseError(f"required PlatformIO package {name} is absent")
        return _canonical_absolute(raw, f"PlatformIO package {name}", must_exist=True)

    def _discover_idf_python(self, core_directory: Path) -> Path:
        penv = core_directory / "penv"
        candidates: list[Path] = []
        for directory in sorted(penv.glob(".espidf-*"), key=lambda item: os.fsencode(str(item))):
            metadata = directory / "pio-idf-venv.json"
            python = directory / "bin/python"
            if metadata.is_file() and python.exists():
                candidates.append(python)
        if len(candidates) != 1:
            raise ProductionSconsPhaseError(
                "audited PlatformIO core does not contain one exact ESP-IDF Python"
            )
        return candidates[0]

    def install_bootstrap_guards(self) -> None:
        import platformio.proc as platformio_proc

        platform = self.env.PioPlatform()
        framework = self._exact_existing_package(platform, "framework-espidf")
        cmake_package = self._exact_existing_package(platform, "tool-cmake")
        ninja_package = self._exact_existing_package(platform, "tool-ninja")
        toolchain = self._exact_existing_package(platform, "toolchain-xtensa-esp-elf")
        gdb = self._exact_existing_package(platform, "tool-xtensa-esp-elf-gdb")
        esptool = self._exact_existing_package(platform, "tool-esptoolpy")
        esp_rom = self._exact_existing_package(platform, "tool-esp-rom-elfs")
        core = _canonical_absolute(
            self.env.subst("$PROJECT_CORE_DIR"),
            "PlatformIO core directory",
            must_exist=True,
        )
        cmake = cmake_package / "bin/cmake"
        ninja = ninja_package / "ninja"
        uv = core / "penv/bin/uv"
        python = self._discover_idf_python(core)
        for path, label in (
            (cmake, "CMake"),
            (ninja, "Ninja"),
            (uv, "uv"),
            (python, "ESP-IDF Python"),
        ):
            _regular_authority_path(path, label)
        original_exec_command = platformio_proc.exec_command
        original_check_output = subprocess.check_output
        if not callable(original_exec_command) or not callable(original_check_output):
            raise ProductionSconsPhaseError("bootstrap process delegates are not callable")
        controller = GeneratedSourceController(
            project_directory=self.contract.project_directory,
            build_root=self.contract.build_root,
            framework_directory=framework,
            cmake=cmake,
            python=python,
            ninja=ninja,
            uv=uv,
            toolchain_directory=toolchain,
            gdb_directory=gdb,
            esptool_directory=esptool,
            esp_rom_elf_directory=esp_rom,
            environment=self.contract.child_environment,
            receipts=self.receipts,
            original_exec_command=original_exec_command,
            original_check_output=original_check_output,
        )
        exec_wrapper = controller.controlled_exec_command
        check_wrapper = controller.controlled_check_output
        platformio_proc.exec_command = exec_wrapper
        subprocess.check_output = check_wrapper
        self._generated_controller = controller
        self._platformio_proc = platformio_proc
        self._original_exec_command = original_exec_command
        self._original_check_output = original_check_output
        self._exec_command_wrapper = exec_wrapper
        self._check_output_wrapper = check_wrapper

    def _close_bootstrap_guards(self) -> None:
        if (
            self._generated_controller is None
            or self._platformio_proc is None
            or self._original_exec_command is None
            or self._original_check_output is None
            or self._exec_command_wrapper is None
            or self._check_output_wrapper is None
        ):
            raise ProductionSconsPhaseError("bootstrap process guards were not installed")
        if (
            getattr(self._platformio_proc, "exec_command", None)
            is not self._exec_command_wrapper
            or subprocess.check_output is not self._check_output_wrapper
        ):
            raise ProductionSconsPhaseError("bootstrap process guard authority was displaced")
        self._generated_controller.assert_complete()
        if self._execute_calls != 0:
            raise ProductionSconsPhaseError("configuration-time env.Execute was attempted")
        self._platformio_proc.exec_command = self._original_exec_command
        subprocess.check_output = self._original_check_output

    def install_method_guards(self) -> None:
        self.env.AddMethod(self.controlled_add_post, "AddPostAction")
        self.env.AddMethod(self.controlled_add_pre, "AddPreAction")
        self.env.AddMethod(self.controlled_depends, "Depends")
        self.env.AddMethod(self.controlled_execute, "Execute")
        self.env.AddMethod(self.controlled_process_delayed, "ProcessDelayedActions")
        self.env.AddMethod(self.controlled_verbose_action, "VerboseAction")

    def _remove_size_default(self) -> None:
        from SCons.Script import DEFAULT_TARGETS

        retained = [item for item in DEFAULT_TARGETS if str(item) != "checkprogsize"]
        if len(retained) + 1 != len(DEFAULT_TARGETS):
            raise ProductionSconsPhaseError("checkprogsize default target census differs")
        DEFAULT_TARGETS[:] = retained

    def _flash_plan_paths(self) -> list[tuple[str, Path]]:
        if self._generated_controller is None:
            raise ProductionSconsPhaseError("flash plan lacks its framework authority")
        build = self.contract.build_root
        platform = self.env.PioPlatform()
        arduino_raw = platform.get_package_dir("framework-arduinoespressif32")
        if not isinstance(arduino_raw, str) or not arduino_raw:
            raise ProductionSconsPhaseError("Arduino framework package is absent")
        arduino = _canonical_absolute(
            arduino_raw, "Arduino framework package", must_exist=True
        )
        boot_app0 = arduino / "tools/partitions/boot_app0.bin"
        expected = [
            ("0x1000", build / "bootloader.bin"),
            ("0x10000", build / "partitions.bin"),
            ("0x18000", boot_app0),
        ]
        raw_extra = self.env.get("FLASH_EXTRA_IMAGES")
        if not isinstance(raw_extra, (list, tuple)) or len(raw_extra) != 3:
            raise ProductionSconsPhaseError("FLASH_EXTRA_IMAGES census differs")
        observed: list[tuple[str, Path]] = []
        for item in raw_extra:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise ProductionSconsPhaseError("FLASH_EXTRA_IMAGES member is malformed")
            observed.append((str(item[0]), Path(os.path.abspath(self.env.subst(str(item[1]))))))
        if observed != expected:
            raise ProductionSconsPhaseError("PlatformIO flash extra-image plan differs")
        if self.env.subst("$ESP32_APP_OFFSET") != "0x30000":
            raise ProductionSconsPhaseError("PlatformIO application offset differs")
        return [*expected, ("0x30000", build / "firmware.bin")]

    def _flash_plan(self) -> list[dict[str, object]]:
        plan_paths = self._flash_plan_paths()
        bounds = {
            "bootloader.bin": 0xF000,
            "partitions.bin": 0xC00,
            "boot_app0.bin": 0x18000,
            "firmware.bin": 0x400000,
        }
        result: list[dict[str, object]] = []
        for (offset, path), (expected_offset, expected_name) in zip(
            plan_paths, EXPECTED_FLASH_PLAN, strict=True
        ):
            if offset != expected_offset or path.name != expected_name:
                raise ProductionSconsPhaseError("terminal flash plan member differs")
            receipt = _file_receipt(path, "terminal flash image")
            if receipt["size"] <= 0 or receipt["size"] > bounds[path.name]:
                raise ProductionSconsPhaseError("terminal flash image size is unsafe")
            if path.name == "partitions.bin" and receipt["size"] != 0xC00:
                raise ProductionSconsPhaseError("partition table image size differs")
            result.append({"offset": offset, "image": receipt})
        return result

    def _validate_final_inventory(
        self, output_records: Sequence[Mapping[str, object]]
    ) -> tuple[list[dict[str, object]], str]:
        if self._configuration_inventory is None:
            raise ProductionSconsPhaseError("configuration inventory was not captured")
        if self._generated_controller is None:
            raise ProductionSconsPhaseError(
                "terminal inventory lacks its framework authority"
            )
        framework = self._generated_controller.framework_directory
        late_copy_sources: dict[str, dict[str, object]] = {}
        for relative, source_relative in EXPECTED_LATE_CONFIGURATION_COPIES:
            if relative in late_copy_sources:
                raise ProductionSconsPhaseError(
                    "late configuration copy census contains a duplicate path"
                )
            source = framework / source_relative
            late_copy_sources[relative] = _file_receipt(
                source, "late configuration copy source"
            )
        final = _tree_inventory(self.contract.build_root, "terminal build inventory")
        _assert_unique_file_identity_paths(
            (
                *self._configuration_inventory,
                *output_records,
                *late_copy_sources.values(),
                *final,
            ),
            "terminal build authority",
        )
        initial_by_path = {
            str(item["relativePath"]): item for item in self._configuration_inventory
        }
        output_by_path: dict[str, Mapping[str, object]] = {}
        for item in output_records:
            path = Path(str(item["path"]))
            try:
                relative = path.relative_to(self.contract.build_root).as_posix()
            except ValueError as error:
                raise ProductionSconsPhaseError("traced output escaped the build root") from error
            output_by_path[relative] = item
        late_paths = set(late_copy_sources)
        if late_paths & set(output_by_path):
            raise ProductionSconsPhaseError(
                "configuration copy was claimed by a SCons output authority"
            )
        final_by_path = {str(item["relativePath"]): item for item in final}
        expected_paths = set(initial_by_path) | set(output_by_path) | late_paths
        if set(final_by_path) != expected_paths:
            unexpected = sorted(
                set(final_by_path) ^ expected_paths
            )
            raise ProductionSconsPhaseError(
                "terminal build inventory differs from configuration plus traced outputs: "
                + ",".join(unexpected[:8])
            )
        for relative, initial in initial_by_path.items():
            if final_by_path[relative] != initial:
                raise ProductionSconsPhaseError(
                    "configuration file changed during SCons execution"
                )
        for relative, traced in output_by_path.items():
            final_item = final_by_path[relative]
            for key in ("device", "inode", "mode", "mtimeNs", "path", "sha256", "size"):
                if final_item.get(key) != traced.get(key):
                    raise ProductionSconsPhaseError(
                        "terminal inventory differs from traced output authority"
                    )
        for relative, source in late_copy_sources.items():
            observed = [final_by_path[relative]]
            if relative in initial_by_path:
                observed.append(initial_by_path[relative])
            for final_item in observed:
                for key in ("mode", "mtimeNs", "sha256", "size", "uid"):
                    if final_item.get(key) != source.get(key):
                        raise ProductionSconsPhaseError(
                            "configuration copy differs from its immutable source"
                        )
        digest = hashlib.sha256(canonical_json_line(final)).hexdigest()
        return final, digest

    def _scan_final_path_leaks(self) -> None:
        if self._generated_controller is None:
            raise ProductionSconsPhaseError("path-leak scan lacks controller authority")
        roots = {root for root, _ in self._host_path_authorities()}
        needles = [str(path).encode("utf-8") for path in roots if len(str(path)) >= 8]
        for name in ("firmware.bin", "firmware.elf", "bootloader.bin", "bootloader.elf"):
            value, _ = _read_regular(
                self.contract.build_root / name,
                f"terminal path-leak target {name}",
            )
            if any(needle in value for needle in needles):
                raise ProductionSconsPhaseError(
                    f"terminal artifact {name} contains an unremapped host path"
                )

    def terminal_action(self, target: object, source: object, env: object) -> int:
        del env
        targets = [os.path.abspath(str(item)) for item in target]  # type: ignore[union-attr]
        if targets != [str(self._terminal_marker)]:
            raise ProductionSconsPhaseError("terminal target identity differs")
        if (
            self._writer is None
            or self._registered_graph_sha256 is None
            or self._registered_action_plan_sha256 is None
        ):
            raise ProductionSconsPhaseError("terminal barrier lacks a registered trace")
        build = self.contract.build_root
        flash_plan = self._flash_plan()
        boot_app0 = Path(str(flash_plan[2]["image"]["path"]))
        expected_sources = [
            build / "firmware.bin",
            build / "firmware.elf",
            build / "bootloader.bin",
            build / "bootloader.elf",
            build / "partitions.bin",
            boot_app0,
        ]
        source_paths = [Path(os.path.abspath(str(item))) for item in source]  # type: ignore[union-attr]
        if source_paths != expected_sources:
            raise ProductionSconsPhaseError("terminal source dependency set/order differs")
        for forbidden in FORBIDDEN_SCONS_OUTPUT_NAMES:
            if (build / forbidden).exists():
                raise ProductionSconsPhaseError("forbidden combined factory image exists")
        output_records = self._writer.terminal_output_records()
        final_inventory, final_inventory_sha256 = self._validate_final_inventory(
            output_records
        )
        self._scan_final_path_leaks()
        trace_marker = self._writer.seal()
        trace_marker_receipt = _file_receipt(
            self._writer.marker_path, "terminal SCons trace marker"
        )
        terminal_record = {
            **self.contract.binding,
            "buildInventoryCount": len(final_inventory),
            "buildInventorySha256": final_inventory_sha256,
            "actionPlanSha256": self._registered_action_plan_sha256,
            "flashPlan": flash_plan,
            "graphSha256": self._registered_graph_sha256,
            "kind": "terminalBarrier",
            "outputCount": len(output_records),
            "outputManifestSha256": hashlib.sha256(
                canonical_json_line(list(output_records))
            ).hexdigest(),
            "productionSignable": False,
            "traceMarker": trace_marker,
            "traceMarkerFile": trace_marker_receipt,
        }
        self.receipts.append(terminal_record)
        phase_marker = self.receipts.seal(
            {
                "buildInventorySha256": final_inventory_sha256,
                "actionPlanSha256": self._registered_action_plan_sha256,
                "graphSha256": self._registered_graph_sha256,
                "outputManifestSha256": terminal_record["outputManifestSha256"],
            }
        )
        marker = {
            **self.contract.binding,
            "buildInventorySha256": final_inventory_sha256,
            "actionPlanSha256": self._registered_action_plan_sha256,
            "flashPlan": flash_plan,
            "graphSha256": self._registered_graph_sha256,
            "phaseMarker": phase_marker,
            "productionSignable": False,
            "schema": PHASE_SCHEMA,
            "traceMarker": trace_marker,
        }
        _write_exclusive(self._terminal_marker, canonical_json_line(marker))
        return 0

    def _install_terminal_barrier(self) -> None:
        from SCons.Action import Action
        from SCons.Script import Default

        flash_plan_paths = self._flash_plan_paths()
        build = self.contract.build_root
        sources = [
            build / "firmware.bin",
            build / "firmware.elf",
            build / "bootloader.bin",
            build / "bootloader.elf",
            build / "partitions.bin",
            flash_plan_paths[2][1],
        ]
        terminal = self.env.Command(
            str(self._terminal_marker),
            [str(path) for path in sources],
            Action(self.terminal_action, lambda target, source, env: ""),
        )
        Default(None)
        Default(terminal)

    def _reachable_executors(self) -> list[object]:
        from SCons.Script import DEFAULT_TARGETS

        pending = list(DEFAULT_TARGETS)
        seen_nodes: set[int] = set()
        executors: dict[int, object] = {}
        while pending:
            node = pending.pop()
            identity = id(node)
            if identity in seen_nodes:
                continue
            seen_nodes.add(identity)
            executor = node.get_executor()
            actions = executor.get_action_list()
            if actions:
                executors[id(executor)] = executor
                pending.extend(executor.get_all_targets())
                pending.extend(executor.get_all_sources())
                pending.extend(executor.get_all_prerequisites())
            pending.extend(node.children())
        return sorted(
            executors.values(),
            key=lambda item: tuple(os.path.abspath(str(node)) for node in item.get_all_targets()),
        )

    def _rewrite_environment(self, build_env: Any) -> None:
        if id(build_env) in self._rewritten_environment_ids:
            return
        platform = self.env.PioPlatform()
        toolchain = Path(platform.get_package_dir("toolchain-xtensa-esp-elf"))
        binary = toolchain / "bin"
        expected_existing = {
            "AR": "xtensa-esp32-elf-gcc-ar",
            "CC": "xtensa-esp32-elf-gcc",
            "CXX": "xtensa-esp32-elf-g++",
            "RANLIB": "xtensa-esp32-elf-gcc-ranlib",
        }
        for variable, expected_name in expected_existing.items():
            current = str(build_env.subst(f"${variable}"))
            if Path(current).name != expected_name:
                raise ProductionSconsPhaseError(
                    f"{variable} role differs before absolute-tool rewrite"
                )
        link_name = Path(str(build_env.subst("$LINK"))).name
        if link_name == "xtensa-esp32-elf-gcc":
            link = binary / "xtensa-esp32-elf-gcc"
        elif link_name == "xtensa-esp32-elf-g++":
            link = binary / "xtensa-esp32-elf-g++"
        else:
            raise ProductionSconsPhaseError("LINK role differs before absolute-tool rewrite")
        tools = {
            "AR": binary / "xtensa-esp32-elf-gcc-ar",
            "CC": binary / "xtensa-esp32-elf-gcc",
            "CXX": binary / "xtensa-esp32-elf-g++",
            "LINK": link,
            "RANLIB": binary / "xtensa-esp32-elf-gcc-ranlib",
        }
        if any(not path.is_file() for path in tools.values()):
            raise ProductionSconsPhaseError("absolute production toolchain is incomplete")
        build_env.Replace(
            **{key: str(path) for key, path in tools.items()},
            ARFLAGS=["rcD"],
            RANLIBFLAGS=["-D"],
            ENV=dict(self.contract.child_environment),
        )
        for variable in ("CCCOM", "CXXCOM", "ASPPCOM"):
            value = build_env.get(variable)
            if not isinstance(value, str):
                continue
            if " -MD " not in f" {value} ":
                marker = " -o "
                if marker not in value:
                    raise ProductionSconsPhaseError(f"{variable} has no exact -o insertion point")
                build_env[variable] = value.replace(marker, " -MD -o ", 1)
        flags: list[str] = []
        for root, replacement in self._host_path_authorities():
            for option in ("-ffile-prefix-map", "-fmacro-prefix-map", "-fdebug-prefix-map"):
                flags.append(f"{option}={root}={replacement}")
        build_env.AppendUnique(CCFLAGS=flags)
        resolved_shell = Path(str(build_env.subst("$SHELL")))
        if not resolved_shell.is_absolute():
            located = self.env.WhereIs(str(resolved_shell))
            if not located:
                raise ProductionSconsPhaseError("production SCons shell cannot be resolved")
            resolved_shell = Path(located)
        resolved_shell = resolved_shell.resolve(strict=True)
        build_env["SHELL"] = str(resolved_shell)
        self._rewritten_environment_ids.add(id(build_env))

    def _host_path_authorities(self) -> tuple[tuple[Path, str], ...]:
        if self._generated_controller is None:
            raise ProductionSconsPhaseError("host-path authority lacks its controller")
        controller = self._generated_controller
        raw: list[tuple[Path, str]] = [
            (self.contract.project_directory, "/rangelink/src"),
            (self.contract.build_root, "/rangelink/build"),
            (self.contract.temporary_directory, "/rangelink/tmp"),
            (self.contract.evidence_directory, "/rangelink/evidence"),
            (Path(self.contract.child_environment["HOME"]), "/rangelink/home"),
            (controller.framework_directory, "/rangelink/framework"),
            (controller.toolchain_directory, "/rangelink/toolchain"),
            (controller.gdb_directory, "/rangelink/gdb"),
            (controller.esptool_directory, "/rangelink/esptool"),
            (controller.esp_rom_elf_directory, "/rangelink/rom"),
            (controller.cmake.parent, "/rangelink/cmake"),
            (controller.ninja.parent, "/rangelink/ninja"),
            (controller.python.parent, "/rangelink/idf-python"),
            (controller.uv.parent, "/rangelink/platformio-python"),
        ]
        raw.extend(
            (root, f"/rangelink/immutable/{index:02d}")
            for index, root in enumerate(self.contract.immutable_input_roots)
        )
        raw.extend(
            (root, f"/rangelink/writable/{index:02d}")
            for index, root in enumerate(self.contract.writable_input_roots)
        )
        raw.extend(
            (root, f"/rangelink/executable/{index:02d}")
            for index, root in enumerate(self.contract.executable_authority_roots)
        )
        unique: dict[Path, str] = {}
        for root, replacement in raw:
            if not root.is_absolute() or os.path.normpath(str(root)) != str(root):
                raise ProductionSconsPhaseError("host-path authority is not canonical")
            unique.setdefault(root, replacement)
        return tuple(
            sorted(
                unique.items(),
                key=lambda item: (-len(item[0].parts), os.fsencode(str(item[0]))),
            )
        )

    @staticmethod
    def _tool_digest(path: Path) -> str:
        return hashlib.sha256(path.resolve(strict=True).read_bytes()).hexdigest()

    def _add_authorized_tool(self, tools: dict[str, str], path: Path) -> None:
        lexical = Path(os.path.abspath(path))
        _regular_authority_path(lexical, "SCons authorized tool")
        tools[str(lexical)] = self._tool_digest(lexical)
        with lexical.open("rb") as stream:
            first = stream.readline(4097)
        if not first.startswith(b"#!"):
            return
        if len(first) > 4096 or b"\r" in first or b"\x00" in first:
            raise ProductionSconsPhaseError("SCons tool shebang is malformed")
        try:
            fields = first[2:].decode("ascii", "strict").strip().split()
        except UnicodeError as error:
            raise ProductionSconsPhaseError("SCons tool shebang is not ASCII") from error
        if len(fields) not in (1, 2) or not os.path.isabs(fields[0]) or Path(fields[0]).name == "env":
            raise ProductionSconsPhaseError("SCons tool shebang is indirect")
        interpreter = Path(os.path.abspath(fields[0]))
        if str(interpreter) not in tools:
            self._add_authorized_tool(tools, interpreter)

    def _plan_and_install_trace(self, executors: Sequence[object]) -> tuple[object, str]:
        authorized_tools: dict[str, str] = {}
        plans: list[
            tuple[
                object,
                Any,
                list[tuple[str, str, bytes, str, tuple[Path, ...]]],
            ]
        ] = []
        action_plan_projection: list[dict[str, object]] = []
        no_op_aliases: list[dict[str, object]] = []
        for executor in executors:
            build_env = executor.get_build_env()
            targets = executor.get_all_targets()
            sources = executor.get_all_sources()
            actions: list[tuple[str, str, bytes, str, tuple[Path, ...]]] = []
            for action in executor.get_action_list():
                for flattened in _flatten_action(action, targets, sources, build_env, executor):
                    display, arguments = _expanded_action(
                        flattened, targets, sources, build_env, executor
                    )
                    tool_kind = classify_action_argv(arguments)
                    prerequisites: tuple[Path, ...] = ()
                    if tool_kind == "partition":
                        prerequisites = (Path(arguments[1]),)
                    elif tool_kind == "ldgen":
                        libraries_index = arguments.index("--libraries-file") + 1
                        libraries_file = Path(arguments[libraries_index])
                        rows = libraries_file.read_text(encoding="utf-8").splitlines()
                        ordered: list[Path] = []
                        for row in rows:
                            if not row:
                                continue
                            if row != row.strip() or " " in row or "\t" in row:
                                raise ProductionSconsPhaseError(
                                    "ldgen library authority row is not one canonical path"
                                )
                            path = Path(row)
                            if not path.is_absolute():
                                raise ProductionSconsPhaseError(
                                    "ldgen library authority is not absolute"
                                )
                            if path not in ordered:
                                ordered.append(path)
                        prerequisites = tuple(ordered)
                    action_id = f"executor-{len(plans):05d}-action-{len(actions):02d}"
                    actions.append(
                        (
                            action_id,
                            display,
                            _action_material(flattened, targets, sources, build_env, executor),
                            tool_kind,
                            prerequisites,
                        )
                    )
                    tool_path = Path(arguments[0])
                    self._add_authorized_tool(authorized_tools, tool_path)
                    if tool_kind == "cmakeLinkerInput":
                        nested = _defined_absolute_path(
                            arguments[1], "-DCC=", "SCons CMake nested compiler"
                        )
                        if self._generated_controller is None or nested != (
                            self._generated_controller.toolchain_directory
                            / "bin/xtensa-esp32-elf-gcc"
                        ):
                            raise ProductionSconsPhaseError(
                                "SCons CMake nested compiler differs from the toolchain authority"
                            )
                        self._add_authorized_tool(authorized_tools, nested)
                    elif tool_kind == "ldgen":
                        nested = Path(arguments[arguments.index("--objdump") + 1])
                        self._add_authorized_tool(authorized_tools, nested)
            if not actions:
                raw_actions = executor.get_action_list()
                target_paths = [os.path.abspath(str(item)) for item in targets]
                source_paths = [os.path.abspath(str(item)) for item in sources]
                expected_target = str(self.contract.project_directory / "buildprog")
                expected_source = str(self.contract.build_root / "firmware.bin")
                if (
                    len(raw_actions) != 1
                    or type(raw_actions[0]).__module__ != "SCons.Action"
                    or type(raw_actions[0]).__name__ != "ListAction"
                    or getattr(raw_actions[0], "list", None) != []
                    or target_paths != [expected_target]
                    or source_paths != [expected_source]
                ):
                    raise ProductionSconsPhaseError(
                        "reachable SCons executor flattened to an unknown no-op"
                    )
                no_op_record = {
                    "actions": [],
                    "noOpAlias": True,
                    "sources": source_paths,
                    "targets": target_paths,
                }
                no_op_aliases.append(no_op_record)
                action_plan_projection.append(no_op_record)
                continue
            plans.append((executor, build_env, actions))
            action_plan_projection.append(
                {
                    "actions": [
                        {
                            "actionId": action_id,
                            "display": display,
                            "materialSha256": hashlib.sha256(material).hexdigest(),
                            "prerequisites": [str(path) for path in prerequisites],
                            "toolKind": tool_kind,
                        }
                        for action_id, display, material, tool_kind, prerequisites in actions
                    ],
                    "sources": [os.path.abspath(str(item)) for item in sources],
                    "targets": [os.path.abspath(str(item)) for item in targets],
                }
            )
        if len(no_op_aliases) != 1:
            raise ProductionSconsPhaseError("PlatformIO no-op alias census differs")
        self.receipts.append(
            {
                **self.contract.binding,
                "aliases": no_op_aliases,
                "kind": "recognizedNoOpAliases",
                "productionSignable": False,
            }
        )
        action_plan_projection.sort(key=canonical_json_line)
        registered_action_plan_sha256 = hashlib.sha256(
            canonical_json_line(action_plan_projection)
        ).hexdigest()

        root_spawn = self.env.get("SPAWN")
        root_escape = self.env.get("ESCAPE")
        if not callable(root_spawn) or not callable(root_escape):
            raise ProductionSconsPhaseError("root SCons process delegate is invalid")
        distinct_environments: dict[int, Any] = {id(self.env): self.env}
        for _, build_env, _ in plans:
            distinct_environments[id(build_env)] = build_env
        for build_env in distinct_environments.values():
            if (
                build_env.get("PRINT_CMD_LINE_FUNC") is not None
                or build_env.get("SPAWN") is not root_spawn
                or build_env.get("ESCAPE") is not root_escape
            ):
                raise ProductionSconsPhaseError(
                    "executor SCons process delegate differs from the root authority"
                )
        shell = Path(os.path.abspath(self.env.subst("$SHELL"))).resolve(strict=True)
        shell_digest = self._tool_digest(shell)
        evidence = self.contract.evidence_directory / "scons-execution"
        try:
            os.mkdir(evidence, 0o700)
        except OSError as error:
            raise ProductionSconsPhaseError(
                f"SCons execution evidence directory is not fresh: {error}"
            ) from error
        writer = install_scons_execution_trace(
            self.env,
            evidence,
            build_root=self.contract.build_root,
            project_directory=self.contract.project_directory,
            temporary_directory=self.contract.temporary_directory,
            authorized_input_roots=self.contract.writable_input_roots,
            immutable_input_roots=self.contract.immutable_input_roots,
            authorized_shells={str(shell): shell_digest},
            authorized_tools=authorized_tools,
            authorized_child_environment=self.contract.child_environment,
            authorized_executable_roots=self.contract.executable_authority_roots,
            **{
                "invocation_nonce": self.contract.binding["invocationNonce"],
                "image_role": self.contract.binding["imageRole"],
                "release_spec_sha256": self.contract.binding["releaseSpecSha256"],
                "build_context_sha256": self.contract.binding["buildContextSha256"],
                "source_manifest_sha256": self.contract.binding["sourceManifestSha256"],
                "toolchain_manifest_sha256": self.contract.binding["toolchainManifestSha256"],
                "build_environment_sha256": self.contract.binding["buildEnvironmentSha256"],
            },
        )
        callback_values = {
            key: self.env[key]
            for key in ("PRINT_CMD_LINE_FUNC", "ESCAPE", "SPAWN", "PSPAWN")
        }
        for build_env in distinct_environments.values():
            for key, value in callback_values.items():
                build_env[key] = value
        from SCons.Action import Action
        from SCons.Environment import Base

        for executor, build_env, actions in plans:
            targets = executor.get_all_targets()
            sources = executor.get_all_sources()
            registered = [
                registered_command_action(
                    action_id,
                    expected_display=display,
                    action_material=material,
                    tool_kind=tool_kind,
                    prerequisite_paths=prerequisites,
                )
                for action_id, display, material, tool_kind, prerequisites in actions
            ]
            writer.register_executor_plan(targets, sources, registered)
            Base.AddPostAction(
                build_env,
                targets,
                Action(writer.post_action, lambda target, source, env: ""),
            )
        return writer, registered_action_plan_sha256

    def controlled_process_delayed(self, env: Any) -> None:
        del env
        from SCons.Script import ARGUMENTS, COMMAND_LINE_TARGETS

        self._process_delayed_calls += 1
        if self._process_delayed_calls != 1:
            raise ProductionSconsPhaseError("ProcessDelayedActions was not invoked exactly once")
        if int(ARGUMENTS.get("PIOVERBOSE", 0)) != 1 or COMMAND_LINE_TARGETS:
            raise ProductionSconsPhaseError(
                "production SCons phase requires one default `pio run -v` invocation"
            )
        self._close_bootstrap_guards()
        self._original_process_delayed()
        self._remove_size_default()
        if self._suppressed != {
            "factory": 1,
            "maxUpload": 1,
            "metrics": 1,
            "sizeDependency": 1,
        }:
            raise ProductionSconsPhaseError(
                "suppressed SCons action census differs: "
                + json.dumps(self._suppressed, sort_keys=True, separators=(",", ":"))
            )
        if self._normalized_adapter_linker_templates != 2:
            raise ProductionSconsPhaseError(
                "ESP-IDF linker-input normalization census differs"
            )
        if self._normalized_elf2image_templates != 1:
            raise ProductionSconsPhaseError(
                "production ElfToBin normalization census differs"
            )
        if self._generated_controller is None:
            raise ProductionSconsPhaseError("generated-source controller is absent")
        self._generated_controller.dispose_bootstrap_firmware_map()
        initial = self._reachable_executors()
        distinct_environments: dict[int, Any] = {id(self.env): self.env}
        for executor in initial:
            build_env = executor.get_build_env()
            distinct_environments[id(build_env)] = build_env
        for build_env in distinct_environments.values():
            self._rewrite_environment(build_env)
        first = self._reachable_executors()
        first_fingerprint = graph_fingerprint(first)
        second = self._reachable_executors()
        second_fingerprint = graph_fingerprint(second)
        if first_fingerprint != second_fingerprint or [id(item) for item in first] != [
            id(item) for item in second
        ]:
            raise ProductionSconsPhaseError("SCons reachable graph did not reach a fixed point")
        self._configuration_inventory = _tree_inventory(
            self.contract.build_root, "configuration-complete build inventory"
        )
        configuration_inventory_sha256 = hashlib.sha256(
            canonical_json_line(self._configuration_inventory)
        ).hexdigest()
        self.receipts.append(
            {
                **self.contract.binding,
                "buildInventory": self._configuration_inventory,
                "buildInventorySha256": configuration_inventory_sha256,
                "graphExecutorCount": len(second),
                "graphSha256": second_fingerprint,
                "kind": "configurationComplete",
                "processDelayedActionsCount": self._process_delayed_calls,
                "productionSignable": False,
                "suppressedActions": dict(self._suppressed),
            }
        )
        self._registered_graph_sha256 = second_fingerprint
        (
            self._writer,
            self._registered_action_plan_sha256,
        ) = self._plan_and_install_trace(second)
        self._install_terminal_barrier()


def install_from_platformio(env: Any, contract_path: Path) -> ProductionSconsPhaseInstaller:
    contract = ProductionPhaseContract.load(contract_path)
    if Path(os.path.abspath(env.subst("$PROJECT_DIR"))) != contract.project_directory:
        raise ProductionSconsPhaseError("phase project directory differs from PlatformIO")
    if Path(os.path.abspath(env.subst("$BUILD_DIR"))) != contract.build_root:
        raise ProductionSconsPhaseError("phase build root differs from PlatformIO")
    installer = ProductionSconsPhaseInstaller(env, contract)
    installer.install_sconsign_authority()
    installer.install_bootstrap_guards()
    installer.install_method_guards()
    env["RANGELINK_PRODUCTION_SCONS_PHASE"] = installer
    return installer


if _PLATFORMIO_ENV is not None:  # pragma: no cover - executed only by PlatformIO/SCons
    raw_contract = os.environ.get("RANGELINK_SCONS_PHASE_CONTRACT", "")
    if not raw_contract:
        raise ProductionSconsPhaseError("RANGELINK_SCONS_PHASE_CONTRACT is required")
    install_from_platformio(_PLATFORMIO_ENV, Path(raw_contract))
