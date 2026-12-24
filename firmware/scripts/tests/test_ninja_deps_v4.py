from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(SCRIPTS))

from ninja_deps_v4 import (  # noqa: E402
    FILE_SIGNATURE,
    FORMAT_VERSION,
    MAX_RECORD_SIZE,
    NinjaDepsV4Error,
    parse_ninja_deps_v4,
)


def header(version: int = FORMAT_VERSION) -> bytes:
    return FILE_SIGNATURE + struct.pack("<i", version)


def path_record(path: bytes, identifier: int, *, padding: int | None = None) -> bytes:
    expected_padding = (-len(path)) % 4
    actual_padding = expected_padding if padding is None else padding
    payload = path + (b"\x00" * actual_padding) + struct.pack(
        "<I", (~identifier) & 0xFFFFFFFF
    )
    return struct.pack("<I", len(payload)) + payload


def deps_record(output_id: int, mtime_ns: int, dependency_ids: list[int]) -> bytes:
    fields = [
        output_id,
        mtime_ns & 0xFFFFFFFF,
        (mtime_ns >> 32) & 0xFFFFFFFF,
        *dependency_ids,
    ]
    payload = struct.pack(f"<{len(fields)}I", *fields)
    return struct.pack("<I", len(payload) | 0x80000000) + payload


class NinjaDepsV4Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def parse(self, value: bytes, **bounds: int):
        return parse_ninja_deps_v4(value, self.root, **bounds)

    def valid_log(self) -> bytes:
        return (
            header()
            + path_record(b"obj/main.c.obj", 0)
            + path_record(b"src/main.c", 1)
            + path_record(b"include/main.h", 2)
            + deps_record(0, 123456789, [1, 2])
        )

    def test_valid_projection_is_canonical_and_exact(self) -> None:
        parsed = self.parse(self.valid_log())
        self.assertEqual(parsed.version, 4)
        self.assertEqual(parsed.record_count, 4)
        self.assertEqual(parsed.path_record_count, 3)
        self.assertEqual(parsed.dependency_record_count, 1)
        self.assertEqual(parsed.superseded_dependency_record_count, 0)
        self.assertEqual(parsed.node_count, 3)
        record = parsed.records[0]
        self.assertEqual(record.output, self.root / "obj/main.c.obj")
        self.assertEqual(record.output_spelling, "obj/main.c.obj")
        self.assertEqual(record.mtime_ns, 123456789)
        self.assertEqual(
            record.dependencies,
            (self.root / "src/main.c", self.root / "include/main.h"),
        )
        projection = parsed.canonical_projection()
        self.assertTrue(projection.endswith(b"\n"))
        self.assertEqual(
            json.loads(projection)["records"][0]["sourceRecordIndex"], 3
        )
        self.assertEqual(projection, parsed.canonical_projection())

    def test_last_dependency_record_wins_and_is_counted(self) -> None:
        value = (
            self.valid_log()
            + path_record(b"include/new.h", 3)
            + deps_record(0, 987654321, [1, 3])
        )
        parsed = self.parse(value)
        self.assertEqual(parsed.dependency_record_count, 2)
        self.assertEqual(parsed.superseded_dependency_record_count, 1)
        self.assertEqual(parsed.records[0].mtime_ns, 987654321)
        self.assertEqual(
            parsed.records[0].dependency_spellings,
            ("src/main.c", "include/new.h"),
        )

    def test_signature_version_and_byte_order_are_exact(self) -> None:
        for value in (
            b"",
            b"# baddeps\n" + struct.pack("<i", 4),
            header(3),
            FILE_SIGNATURE + struct.pack(">i", FORMAT_VERSION),
        ):
            with self.subTest(value=value):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(value)

    def test_partial_header_payload_and_oversized_record_are_rejected(self) -> None:
        cases = (
            header() + b"\x01",
            header() + struct.pack("<I", 8) + b"short",
            header() + struct.pack("<I", MAX_RECORD_SIZE + 1),
        )
        for value in cases:
            with self.subTest(length=len(value)):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(value)

    def test_path_padding_checksum_utf8_and_controls_are_rejected(self) -> None:
        bad_checksum = bytearray(path_record(b"src/main.c", 0))
        bad_checksum[-1] ^= 1
        cases = (
            header() + path_record(b"abc", 0, padding=0),
            header() + bytes(bad_checksum),
            header() + path_record(b"\xff", 0),
            header() + path_record(b"line\nfeed", 0),
            header() + path_record(b"nul\x00inside", 0),
        )
        for value in cases:
            with self.subTest(value=value[-24:]):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(value)

    def test_duplicate_canonical_path_is_rejected(self) -> None:
        value = (
            header()
            + path_record(b"src/main.c", 0)
            + path_record(b"src/../src/main.c", 1)
        )
        with self.assertRaisesRegex(NinjaDepsV4Error, "duplicate canonical path"):
            self.parse(value)

    def test_forward_output_and_dependency_ids_are_rejected(self) -> None:
        one_node = header() + path_record(b"obj/main.o", 0)
        for value in (
            one_node + deps_record(1, 1, []),
            one_node + deps_record(0, 1, [1]),
        ):
            with self.subTest(value=value):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(value)

    def test_duplicate_inputs_and_unsigned_overflow_timestamp_are_rejected(self) -> None:
        two_nodes = (
            header()
            + path_record(b"obj/main.o", 0)
            + path_record(b"src/main.c", 1)
        )
        for value in (
            two_nodes + deps_record(0, 1, [1, 1]),
            two_nodes + deps_record(0, 1 << 63, [1]),
        ):
            with self.subTest(value=value[-32:]):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(value)

    def test_all_explicit_bounds_fail_closed(self) -> None:
        valid = self.valid_log()
        cases = (
            {"max_file_size": len(valid) - 1},
            {"max_records": 3},
            {"max_nodes": 2},
            {"max_total_dependencies": 1},
        )
        for bounds in cases:
            with self.subTest(bounds=bounds):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(valid, **bounds)
        for bound in (0, -1, True):
            with self.subTest(bound=bound):
                with self.assertRaises(NinjaDepsV4Error):
                    self.parse(valid, max_records=bound)

    def test_zero_dependency_record_is_preserved_for_caller_policy(self) -> None:
        value = header() + path_record(b"obj/empty.o", 0) + deps_record(0, 0, [])
        parsed = self.parse(value)
        self.assertEqual(parsed.records[0].dependencies, ())
        self.assertEqual(parsed.records[0].mtime_ns, 0)

    def test_existing_real_log_parses_without_writing_it(self) -> None:
        candidate = SCRIPTS.parent / ".pio/build/rangelink_production/.ninja_deps"
        if not candidate.is_file():
            self.skipTest("local real Ninja dependency log is unavailable")
        before = candidate.read_bytes()
        before_digest = hashlib.sha256(before).hexdigest()
        parsed = parse_ninja_deps_v4(before, candidate.parent)
        after = candidate.read_bytes()
        self.assertEqual(hashlib.sha256(after).hexdigest(), before_digest)
        self.assertGreater(parsed.node_count, 0)
        self.assertGreater(len(parsed.records), 0)
        self.assertTrue(all(record.output.is_absolute() for record in parsed.records))


if __name__ == "__main__":
    unittest.main()
