#!/usr/bin/env python3
"""Bounded, read-only decoder for Ninja dependency-log format version 4.

Ninja normally loads ``.ninja_deps`` through a mutable recovery path: a bad
or partial log can be unlinked, truncated, or re-compacted while it is being
opened.  Production release evidence must never be repaired in place, so this
module implements the pinned Ninja 1.13.1 v4 format without opening the source
path or invoking Ninja.  Callers are expected to obtain ``value`` through
their descriptor-backed evidence reader before calling this module.
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path


FILE_SIGNATURE = b"# ninjadeps\n"
FORMAT_VERSION = 4
HEADER_SIZE = len(FILE_SIGNATURE) + 4
MAX_RECORD_SIZE = (1 << 19) - 1
DEFAULT_MAX_FILE_SIZE = 64 * 1024 * 1024
DEFAULT_MAX_RECORDS = 2_000_000
DEFAULT_MAX_NODES = 1_000_000
DEFAULT_MAX_TOTAL_DEPENDENCIES = 16_000_000
MAX_SIGNED_TIMESTAMP = (1 << 63) - 1


class NinjaDepsV4Error(ValueError):
    """The captured dependency log is not an exact, bounded v4 stream."""


@dataclass(frozen=True)
class NinjaDependencyRecord:
    """The last dependency record for one canonical output path."""

    output: Path
    output_spelling: str
    mtime_ns: int
    dependencies: tuple[Path, ...]
    dependency_spellings: tuple[str, ...]
    source_record_index: int


@dataclass(frozen=True)
class ParsedNinjaDepsV4:
    """A deterministic projection of a fully validated v4 byte stream."""

    version: int
    record_count: int
    path_record_count: int
    dependency_record_count: int
    superseded_dependency_record_count: int
    node_count: int
    records: tuple[NinjaDependencyRecord, ...]

    def by_output(self) -> dict[Path, NinjaDependencyRecord]:
        """Return a fresh exact-output index suitable for contract validation."""

        return {record.output: record for record in self.records}

    def projection_value(self) -> dict[str, object]:
        """Return the canonical JSON-compatible evidence projection."""

        return {
            "dependencyRecordCount": self.dependency_record_count,
            "nodeCount": self.node_count,
            "pathRecordCount": self.path_record_count,
            "recordCount": self.record_count,
            "records": [
                {
                    "dependencies": [
                        str(path) for path in record.dependencies
                    ],
                    "dependencySpellings": list(record.dependency_spellings),
                    "mtimeNs": record.mtime_ns,
                    "output": str(record.output),
                    "outputSpelling": record.output_spelling,
                    "sourceRecordIndex": record.source_record_index,
                }
                for record in self.records
            ],
            "schema": 1,
            "supersededDependencyRecordCount": (
                self.superseded_dependency_record_count
            ),
            "version": self.version,
        }

    def canonical_projection(self) -> bytes:
        """Encode the deterministic projection using repository JSON rules."""

        encoded = json.dumps(
            self.projection_value(),
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return (encoded + "\n").encode("utf-8")


@dataclass(frozen=True)
class _Node:
    spelling: str
    path: Path


def _fail(message: str) -> None:
    raise NinjaDepsV4Error(message)


def _canonical_node_path(spelling: str, environment_root: Path) -> Path:
    if not spelling:
        _fail("Ninja dependency node path is empty")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in spelling):
        _fail("Ninja dependency node path contains a control character")
    candidate = Path(spelling)
    if not candidate.is_absolute():
        candidate = environment_root / candidate
    try:
        return candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as error:
        _fail(f"Ninja dependency node path cannot be resolved: {error}")


def _decode_path_record(
    payload: bytes,
    expected_id: int,
    environment_root: Path,
) -> _Node:
    if len(payload) < 5 or len(payload) % 4 != 0:
        _fail("Ninja dependency path record has an invalid size")
    path_and_padding = payload[:-4]
    padding = len(path_and_padding) - len(path_and_padding.rstrip(b"\x00"))
    if padding > 3:
        _fail("Ninja dependency path record has excessive padding")
    path_value = path_and_padding[:-padding] if padding else path_and_padding
    if not path_value or b"\x00" in path_value:
        _fail("Ninja dependency path record has an invalid path payload")
    if padding != (-len(path_value)) % 4:
        _fail("Ninja dependency path record padding is non-canonical")
    checksum = struct.unpack_from("<I", payload, len(payload) - 4)[0]
    if checksum != ((~expected_id) & 0xFFFFFFFF):
        _fail("Ninja dependency path record checksum/id is invalid")
    try:
        spelling = path_value.decode("utf-8", "strict")
    except UnicodeError as error:
        _fail(f"Ninja dependency path record is not UTF-8: {error}")
    return _Node(
        spelling=spelling,
        path=_canonical_node_path(spelling, environment_root),
    )


def parse_ninja_deps_v4(
    value: bytes,
    environment_root: Path,
    *,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_total_dependencies: int = DEFAULT_MAX_TOTAL_DEPENDENCIES,
) -> ParsedNinjaDepsV4:
    """Parse captured Ninja v4 bytes without mutating any filesystem object.

    The decoder deliberately rejects Ninja's recoverable-tail semantics.  A
    production evidence stream must end exactly at a complete record and every
    path/checksum/id must be canonical.  Repeated dependency records for the
    same output are valid append-only updates; the last complete record wins.
    """

    if not isinstance(value, bytes):
        _fail("Ninja dependency log must be immutable bytes")
    for label, bound in (
        ("file size", max_file_size),
        ("record count", max_records),
        ("node count", max_nodes),
        ("dependency count", max_total_dependencies),
    ):
        if type(bound) is not int or bound <= 0:
            _fail(f"Ninja dependency {label} bound is invalid")
    if len(value) > max_file_size:
        _fail("Ninja dependency log exceeds its file-size bound")
    if len(value) < HEADER_SIZE or value[: len(FILE_SIGNATURE)] != FILE_SIGNATURE:
        _fail("Ninja dependency log signature is invalid")
    version = struct.unpack_from("<i", value, len(FILE_SIGNATURE))[0]
    if version != FORMAT_VERSION:
        _fail("Ninja dependency log version/byte order is invalid")

    try:
        root = environment_root.expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as error:
        _fail(f"Ninja dependency environment root is invalid: {error}")
    if not root.is_dir() or root.is_symlink():
        _fail("Ninja dependency environment root must be a real directory")

    nodes: list[_Node] = []
    canonical_nodes: set[Path] = set()
    latest: dict[int, tuple[int, int, tuple[int, ...]]] = {}
    cursor = HEADER_SIZE
    record_count = 0
    path_record_count = 0
    dependency_record_count = 0
    superseded_count = 0
    total_dependencies = 0

    while cursor < len(value):
        if record_count >= max_records:
            _fail("Ninja dependency log exceeds its record-count bound")
        if len(value) - cursor < 4:
            _fail("Ninja dependency log ends with a partial record header")
        raw_size = struct.unpack_from("<I", value, cursor)[0]
        cursor += 4
        is_dependencies = bool(raw_size & 0x80000000)
        size = raw_size & 0x7FFFFFFF
        if size == 0 or size > MAX_RECORD_SIZE:
            _fail("Ninja dependency log record size is invalid")
        end = cursor + size
        if end > len(value):
            _fail("Ninja dependency log ends with a partial record payload")
        payload = value[cursor:end]
        cursor = end
        current_record_index = record_count
        record_count += 1

        if not is_dependencies:
            if len(nodes) >= max_nodes:
                _fail("Ninja dependency log exceeds its node-count bound")
            node = _decode_path_record(payload, len(nodes), root)
            if node.path in canonical_nodes:
                _fail("Ninja dependency log contains a duplicate canonical path")
            nodes.append(node)
            canonical_nodes.add(node.path)
            path_record_count += 1
            continue

        if len(payload) < 12 or len(payload) % 4 != 0:
            _fail("Ninja dependency-list record has an invalid size")
        fields = struct.unpack(f"<{len(payload) // 4}I", payload)
        output_id = fields[0]
        dependency_ids = tuple(fields[3:])
        if output_id >= len(nodes):
            _fail("Ninja dependency-list output id is missing or forward-referenced")
        if any(identifier >= len(nodes) for identifier in dependency_ids):
            _fail("Ninja dependency-list input id is missing or forward-referenced")
        if len(set(dependency_ids)) != len(dependency_ids):
            _fail("Ninja dependency-list contains a duplicate input id")
        total_dependencies += len(dependency_ids)
        if total_dependencies > max_total_dependencies:
            _fail("Ninja dependency log exceeds its total-dependency bound")
        mtime_ns = fields[1] | (fields[2] << 32)
        if mtime_ns > MAX_SIGNED_TIMESTAMP:
            _fail("Ninja dependency-list timestamp exceeds signed TimeStamp")
        if output_id in latest:
            superseded_count += 1
        latest[output_id] = (
            current_record_index,
            mtime_ns,
            dependency_ids,
        )
        dependency_record_count += 1

    records: list[NinjaDependencyRecord] = []
    for output_id, (
        source_record_index,
        mtime_ns,
        dependency_ids,
    ) in latest.items():
        output = nodes[output_id]
        dependencies = tuple(nodes[identifier] for identifier in dependency_ids)
        records.append(
            NinjaDependencyRecord(
                output=output.path,
                output_spelling=output.spelling,
                mtime_ns=mtime_ns,
                dependencies=tuple(node.path for node in dependencies),
                dependency_spellings=tuple(node.spelling for node in dependencies),
                source_record_index=source_record_index,
            )
        )
    records.sort(key=lambda record: os.fsencode(str(record.output)))
    return ParsedNinjaDepsV4(
        version=version,
        record_count=record_count,
        path_record_count=path_record_count,
        dependency_record_count=dependency_record_count,
        superseded_dependency_record_count=superseded_count,
        node_count=len(nodes),
        records=tuple(records),
    )


__all__ = [
    "FORMAT_VERSION",
    "MAX_RECORD_SIZE",
    "NinjaDependencyRecord",
    "NinjaDepsV4Error",
    "ParsedNinjaDepsV4",
    "parse_ninja_deps_v4",
]
