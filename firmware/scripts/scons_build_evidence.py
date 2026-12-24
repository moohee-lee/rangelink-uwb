#!/usr/bin/env python3
"""Read-only parser/probe for PlatformIO/SCons final-link evidence.

PlatformIO's SCons graph, not ESP-IDF's configure-time Ninja graph, owns the
actual RangeLink application objects and final ELF.  This module deliberately
parses only a targeted ``sconsign`` projection for ``firmware.elf`` and the
linker's exact ``LOAD`` rows.  It does not execute a build or mutate a SCons
database, and it does not treat SCons' MD5 csig as a security digest.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Iterable


MAXIMUM_SCONSIGN_DATABASE = 64 * 1024 * 1024
MAXIMUM_SCONSIGN_PROJECTION = 16 * 1024 * 1024
MAXIMUM_LINKER_MAP = 128 * 1024 * 1024
SCONSIGN_SIGNATURE = re.compile(r"^[0-9a-f]{32}$")


class SconsEvidenceError(ValueError):
    """Raised when SCons evidence is incomplete, ambiguous, or mutable."""


@dataclass(frozen=True)
class SconsImplicitInput:
    path: Path
    csig: str
    timestamp: int
    size: int


@dataclass(frozen=True)
class SconsFinalEntry:
    directory: Path
    name: str
    csig: str
    timestamp: int
    size: int
    implicit: tuple[SconsImplicitInput, ...]
    action_signature: str
    action_description: str

    @property
    def object_inputs(self) -> frozenset[Path]:
        return frozenset(item.path for item in self.implicit if item.path.suffix == ".o")

    @property
    def archive_inputs(self) -> frozenset[Path]:
        return frozenset(item.path for item in self.implicit if item.path.suffix == ".a")

    @property
    def other_inputs(self) -> frozenset[Path]:
        return frozenset(
            item.path
            for item in self.implicit
            if item.path.suffix not in (".o", ".a")
        )


@dataclass(frozen=True)
class LinkMapLoads:
    ordered: tuple[Path, ...]

    @property
    def unique(self) -> frozenset[Path]:
        return frozenset(self.ordered)

    @property
    def objects(self) -> frozenset[Path]:
        return frozenset(path for path in self.ordered if path.suffix == ".o")

    @property
    def archives(self) -> frozenset[Path]:
        return frozenset(path for path in self.ordered if path.suffix == ".a")


@dataclass(frozen=True)
class SconsLinkComparison:
    object_count: int
    direct_archive_count: int
    linker_discovered_archive_count: int
    other_scons_input_count: int
    load_row_count: int
    unique_load_count: int


def _read_regular_stable(
    path: Path,
    label: str,
    maximum: int,
) -> tuple[bytes, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsEvidenceError(f"{label} cannot be inspected: {error}") from error
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SconsEvidenceError(f"{label} is not a bounded owner regular file")
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SconsEvidenceError(f"{label} cannot be securely opened: {error}") from error
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsEvidenceError(f"{label} changed identity while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise SconsEvidenceError(f"{label} exceeds its size bound")
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise SconsEvidenceError(f"{label} changed while being read")
        return b"".join(chunks), after
    finally:
        os.close(descriptor)


def _parse_nonnegative_integer(value: str, label: str) -> int:
    if not value or not value.isascii() or not value.isdecimal():
        raise SconsEvidenceError(f"{label} is not a canonical nonnegative integer")
    number = int(value, 10)
    if number > (1 << 63) - 1:
        raise SconsEvidenceError(f"{label} exceeds its supported range")
    return number


def _canonical_absolute_path(
    value: str,
    label: str,
    *,
    allow_linker_dot_segments: bool = False,
) -> Path:
    if not value or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise SconsEvidenceError(f"{label} contains an invalid character")
    path = Path(value)
    if not path.is_absolute():
        raise SconsEvidenceError(f"{label} is not a canonical absolute path")
    normalized = os.path.normpath(value)
    if not allow_linker_dot_segments and normalized != value:
        raise SconsEvidenceError(f"{label} is not a canonical absolute path")
    # GNU ld prints some compiler-runtime archives through a canonical
    # ``bin/../lib/...`` search spelling.  The raw map digest preserves that
    # spelling, while set comparison uses this normalized absolute identity.
    return Path(normalized)


def parse_targeted_sconsign_projection(
    raw: bytes,
    *,
    expected_directory: Path,
    expected_entry: str = "firmware.elf",
) -> SconsFinalEntry:
    """Parse exact verbose output for one ``-d DIR -e ENTRY`` projection."""

    if not raw or len(raw) > MAXIMUM_SCONSIGN_PROJECTION or not raw.endswith(b"\n"):
        raise SconsEvidenceError("targeted sconsign projection is empty, truncated, or oversized")
    if b"\r" in raw or b"\x00" in raw:
        raise SconsEvidenceError("targeted sconsign projection has forbidden framing")
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise SconsEvidenceError("targeted sconsign projection is not UTF-8") from error
    lines = text[:-1].split("\n")
    if any(
        any(ord(character) < 0x20 or ord(character) == 0x7F for character in line)
        for line in lines
    ):
        raise SconsEvidenceError("targeted sconsign projection contains controls")
    directory = expected_directory.resolve(strict=True)
    if lines[:2] != [f"=== {directory}:", f"{expected_entry}:"]:
        raise SconsEvidenceError("targeted sconsign projection header is not exact")
    if len(lines) < 8:
        raise SconsEvidenceError("targeted sconsign projection is incomplete")

    cursor = 2

    def field(prefix: str) -> str:
        nonlocal cursor
        if cursor >= len(lines) or not lines[cursor].startswith(prefix):
            raise SconsEvidenceError(f"targeted sconsign projection lacks {prefix.strip()}")
        result = lines[cursor][len(prefix) :]
        cursor += 1
        return result

    csig = field("    csig: ")
    if SCONSIGN_SIGNATURE.fullmatch(csig) is None:
        raise SconsEvidenceError("targeted sconsign entry csig is invalid")
    timestamp = _parse_nonnegative_integer(field("    timestamp: "), "sconsign timestamp")
    size = _parse_nonnegative_integer(field("    size: "), "sconsign size")
    if cursor >= len(lines) or lines[cursor] != "    implicit:":
        raise SconsEvidenceError("targeted sconsign projection lacks implicit dependencies")
    cursor += 1
    inputs: list[SconsImplicitInput] = []
    seen: set[Path] = set()
    while cursor < len(lines) and lines[cursor].startswith("        "):
        path_line = lines[cursor]
        if path_line.startswith("            ") or not path_line.endswith(":"):
            raise SconsEvidenceError("targeted sconsign dependency path is malformed")
        path = _canonical_absolute_path(path_line[8:-1], "sconsign dependency path")
        if path in seen:
            raise SconsEvidenceError("targeted sconsign projection repeats an implicit input")
        seen.add(path)
        cursor += 1
        dependency_csig = field("            csig: ")
        if SCONSIGN_SIGNATURE.fullmatch(dependency_csig) is None:
            raise SconsEvidenceError("sconsign dependency csig is invalid")
        dependency_timestamp = _parse_nonnegative_integer(
            field("            timestamp: "), "sconsign dependency timestamp"
        )
        dependency_size = _parse_nonnegative_integer(
            field("            size: "), "sconsign dependency size"
        )
        inputs.append(
            SconsImplicitInput(
                path=path,
                csig=dependency_csig,
                timestamp=dependency_timestamp,
                size=dependency_size,
            )
        )
    if not inputs:
        raise SconsEvidenceError("targeted sconsign projection has no implicit inputs")
    if cursor >= len(lines) or not lines[cursor].startswith("    action: "):
        raise SconsEvidenceError("targeted sconsign projection lacks its action")
    action_first = lines[cursor][len("    action: ") :]
    cursor += 1
    action_match = re.match(r"^([0-9a-f]{32}) (\[.*)$", action_first)
    if action_match is None:
        raise SconsEvidenceError("targeted sconsign action header is invalid")
    action_lines = [action_match.group(2), *lines[cursor:]]
    if len(action_lines) > 16 or not action_lines[-1].endswith("]"):
        raise SconsEvidenceError("targeted sconsign action description is malformed")
    action_description = "\n".join(action_lines)
    if len(action_description.encode("utf-8")) > 64 * 1024:
        raise SconsEvidenceError("targeted sconsign action description is oversized")
    return SconsFinalEntry(
        directory=directory,
        name=expected_entry,
        csig=csig,
        timestamp=timestamp,
        size=size,
        implicit=tuple(inputs),
        action_signature=action_match.group(1),
        action_description=action_description,
    )


def parse_linker_map_loads(raw: bytes) -> LinkMapLoads:
    if not raw or len(raw) > MAXIMUM_LINKER_MAP or not raw.endswith(b"\n"):
        raise SconsEvidenceError("linker map is empty, truncated, or oversized")
    if b"\r" in raw or b"\x00" in raw:
        raise SconsEvidenceError("linker map has forbidden framing")
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise SconsEvidenceError("linker map is not UTF-8") from error
    loads: list[Path] = []
    for line in text[:-1].split("\n"):
        if not line.startswith("LOAD "):
            continue
        loads.append(
            _canonical_absolute_path(
                line[5:],
                "linker map LOAD path",
                allow_linker_dot_segments=True,
            )
        )
    if not loads:
        raise SconsEvidenceError("linker map has no LOAD records")
    if any(path.suffix not in (".o", ".a") for path in loads):
        raise SconsEvidenceError("linker map LOAD set contains an unsupported input type")
    return LinkMapLoads(tuple(loads))


def compare_scons_final_to_map(
    final: SconsFinalEntry,
    loads: LinkMapLoads,
) -> SconsLinkComparison:
    if final.object_inputs != loads.objects:
        raise SconsEvidenceError("SCons final object closure differs from linker map LOAD objects")
    if not final.archive_inputs <= loads.archives:
        raise SconsEvidenceError("a direct SCons archive is absent from linker map LOAD records")
    return SconsLinkComparison(
        object_count=len(final.object_inputs),
        direct_archive_count=len(final.archive_inputs),
        linker_discovered_archive_count=len(loads.archives - final.archive_inputs),
        other_scons_input_count=len(final.other_inputs),
        load_row_count=len(loads.ordered),
        unique_load_count=len(loads.unique),
    )


def _tool_path(core: Path, relative: str, label: str) -> Path:
    candidate = core / relative
    try:
        status = candidate.lstat()
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise SconsEvidenceError(f"{label} is missing: {error}") from error
    if candidate.is_symlink():
        # The audited core Python launcher is commonly a symlink to its pinned
        # runtime.  The caller's toolchain manifest must bind that resolved
        # runtime closure; this local probe records but does not elevate it.
        if label != "audited core Python":
            raise SconsEvidenceError(f"{label} must not be a symlink")
    elif not stat.S_ISREG(status.st_mode):
        raise SconsEvidenceError(f"{label} is not a regular file")
    if resolved != core / relative and label != "audited core Python":
        raise SconsEvidenceError(f"{label} escaped the audited core")
    return candidate


def run_targeted_sconsign_projection(
    *,
    platformio_core: Path,
    environment_root: Path,
) -> tuple[bytes, str]:
    """Run exact pinned ``sconsign`` read-only and bracket the raw database."""

    core = platformio_core.resolve(strict=True)
    environment = environment_root.resolve(strict=True)
    database = environment / ".sconsign314.dblite"
    database_before, database_status = _read_regular_stable(
        database, "SCons signature database", MAXIMUM_SCONSIGN_DATABASE
    )
    python = _tool_path(core, "penv/bin/python", "audited core Python")
    sconsign = _tool_path(
        core, "packages/tool-scons/sconsign.py", "audited sconsign tool"
    )
    command = [
        str(python),
        "-E",
        "-s",
        "-B",
        str(sconsign),
        "-a",
        "-c",
        "-i",
        "-s",
        "-t",
        "-v",
        "-d",
        str(environment),
        "-e",
        "firmware.elf",
        str(database),
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=environment,
            env={
                "HOME": "/nonexistent-rangelink-build-home",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": os.defpath,
            },
            check=False,
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SconsEvidenceError(f"audited sconsign projection failed: {error}") from error
    if (
        completed.returncode != 0
        or completed.stderr
        or not completed.stdout
        or len(completed.stdout) > MAXIMUM_SCONSIGN_PROJECTION
    ):
        raise SconsEvidenceError("audited sconsign projection was not clean and bounded")
    database_after, after_status = _read_regular_stable(
        database, "SCons signature database after projection", MAXIMUM_SCONSIGN_DATABASE
    )
    stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
    if database_before != database_after or any(
        getattr(database_status, field) != getattr(after_status, field) for field in stable
    ):
        raise SconsEvidenceError("audited sconsign projection changed its database")
    return completed.stdout, hashlib.sha256(database_before).hexdigest()


def probe_completed_build(
    *,
    platformio_core: Path,
    environment_root: Path,
) -> tuple[SconsFinalEntry, SconsLinkComparison, dict[str, str]]:
    """Read-only Option-B feasibility probe; returns no host paths in summary."""

    environment = environment_root.resolve(strict=True)
    projection, database_sha256 = run_targeted_sconsign_projection(
        platformio_core=platformio_core,
        environment_root=environment,
    )
    final = parse_targeted_sconsign_projection(
        projection, expected_directory=environment
    )
    map_bytes, _ = _read_regular_stable(
        environment / "firmware.map", "production linker map", MAXIMUM_LINKER_MAP
    )
    loads = parse_linker_map_loads(map_bytes)
    comparison = compare_scons_final_to_map(final, loads)
    digests = {
        "firmwareMapSha256": hashlib.sha256(map_bytes).hexdigest(),
        "sconsignDatabaseSha256": database_sha256,
        "sconsignProjectionSha256": hashlib.sha256(projection).hexdigest(),
    }
    return final, comparison, digests


def canonical_path_set_digest(paths: Iterable[Path], root: Path) -> str:
    """Hash a sorted relative-path preimage without publishing absolute paths."""

    resolved_root = root.resolve(strict=True)
    values: list[bytes] = []
    for path in paths:
        try:
            relative = path.relative_to(resolved_root)
        except ValueError as error:
            raise SconsEvidenceError("path-set member escaped its authority root") from error
        values.append(os.fsencode(relative))
    if len(values) != len(set(values)):
        raise SconsEvidenceError("path-set digest input contains an alias")
    return hashlib.sha256(b"\x00".join(sorted(values))).hexdigest()
