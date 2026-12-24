from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from protocol.reference.ble import (  # noqa: E402
    FLAG_ABORT,
    FLAG_END,
    FLAG_START,
    Fragment,
    Reassembler,
    abort_fragment,
    fragment_record,
)
from protocol.reference.cbor import (  # noqa: E402
    SCHEMA,
    decode,
    encode,
    normalize_alias,
    validate_alias,
)
from protocol.reference.contract import ble  # noqa: E402
from protocol.reference.errors import (  # noqa: E402
    DecodeError,
    ExpiredError,
    OutOfOrderError,
    ValidationError,
)


CAPABILITIES = {
    "uwb_supported": True,
    "provisioned_sts_supported": True,
    "supported_address_lengths": [2, 8],
    "supported_config_ids": [4],
    "supported_channels": [9],
    "supported_preamble_indices": [11],
    "supported_slot_durations_ms": [2],
    "background_ranging_supported": False,
}


def sample_field(field: dict, index: int):
    if "const" in field:
        return field["const"]
    kind = field["type"]
    if kind.startswith("nullable_"):
        return None
    if kind == "bytes":
        size = field.get("size_bytes", min(field.get("max_bytes", 16), 16))
        return bytes(((index + 1) & 0xFF,)) * size
    if kind == "opaque_uwb_address":
        return b"\x01\x02"
    if kind == "boolean":
        return index % 2 == 0
    if kind in ("uint", "int"):
        return index + 1
    if kind == "enum":
        return 1
    if kind == "text":
        return "Door" if field.get("constraint_ref") else "safe"
    if kind in ("semantic_fira_profile", "semantic_fira_configuration"):
        raise AssertionError("semantic fields must have const")
    if kind == "version_pair":
        return [2, 0]
    if kind == "array_version_pair":
        return [[2, 0]]
    if kind == "array_uint":
        return [field.get("allowed_values", [4])[0]]
    if kind == "array_bytes":
        return [b"certificate"]
    if kind == "capability_map":
        return CAPABILITIES
    raise AssertionError(kind)


def sample_body(message_name: str) -> dict:
    fields = ble()["body_schemas"][message_name]["fields"]
    return {
        field["name"]: sample_field(field, index)
        for index, field in enumerate(fields)
        if field["required"]
    }


class DeterministicCborTests(unittest.TestCase):
    def test_known_deterministic_encodings(self) -> None:
        fixtures = (
            (0, "00"),
            (23, "17"),
            (24, "1818"),
            (256, "190100"),
            (-1, "20"),
            (b"UW", "425557"),
            ([2, 0], "820200"),
            ({24: "b", 0: "a"}, "a200616118186162"),
        )
        for value, expected in fixtures:
            with self.subTest(value=value):
                encoded = encode(value)
                self.assertEqual(encoded.hex(), expected)
                self.assertEqual(decode(encoded), value)

    def test_rejects_noncanonical_duplicate_indefinite_and_trailing(self) -> None:
        malformed = (
            bytes.fromhex("1817"),  # 23 encoded with one unnecessary byte
            bytes.fromhex("a200010002"),  # duplicate key 0
            bytes.fromhex("a21818000000"),  # map key 24 precedes shorter key 0
            bytes.fromhex("9f01ff"),  # indefinite array
            bytes.fromhex("0000"),  # trailing value
            bytes.fromhex("63ff0000"),  # invalid UTF-8
            bytes.fromhex("6365cc81"),  # decomposed non-NFC e + acute
        )
        for value in malformed:
            with self.subTest(value=value.hex()), self.assertRaises(DecodeError):
                decode(value)

    def test_every_body_schema_round_trips_and_rejects_unknowns(self) -> None:
        for message_name in ble()["messages"]:
            with self.subTest(message=message_name):
                body = sample_body(message_name)
                encoded = SCHEMA.encode_body(message_name, body)
                self.assertEqual(SCHEMA.decode_body(message_name, encoded), body)
                unknown = dict(body)
                unknown["not_in_contract"] = 1
                with self.assertRaises(ValidationError):
                    SCHEMA.encode_body(message_name, unknown)

    def test_renewal_record_and_certificate_byte_bounds_are_enforced(self) -> None:
        for message, field, maximum in (
            ("channel_renewal_request", "handshake_record", 256),
            ("channel_renewal_result", "handshake_record", 256),
            ("board_identity_result", "tls_certificate_der", 2048),
        ):
            with self.subTest(message=message):
                body = sample_body(message)
                body[field] = bytes(maximum)
                self.assertEqual(SCHEMA.decode_body(message, SCHEMA.encode_body(message, body)), body)
                body[field] = bytes(maximum + 1)
                with self.assertRaises(ValidationError):
                    SCHEMA.encode_body(message, body)

    def test_schema_enforces_required_const_address_and_integer_bounds(self) -> None:
        offer = sample_body("session_offer")
        del offer["session_nonce"]
        with self.assertRaises(ValidationError):
            SCHEMA.encode_body("session_offer", offer)

        offer = sample_body("session_offer")
        offer["androidx_config_id"] = 1
        with self.assertRaises(ValidationError):
            SCHEMA.encode_body("session_offer", offer)

        request = sample_body("session_request")
        request["phone_address"] = b"\x01\x02\x03\x04"
        with self.assertRaises(ValidationError):
            SCHEMA.encode_body("session_request", request)

        telemetry = sample_body("telemetry")
        telemetry["distance_mm"] = 1 << 31
        with self.assertRaises(ValidationError):
            SCHEMA.encode_body("telemetry", telemetry)

    def test_alias_normalization_and_forbidden_scalars(self) -> None:
        self.assertEqual(normalize_alias("Cafe\u0301"), "Café")
        for value in ("", " lead", "trail ", "bad\nname", "x\u202ey", "x\ufdd0"):
            with self.subTest(value=repr(value)), self.assertRaises(ValidationError):
                validate_alias(value)
        self.assertEqual(validate_alias("개러지 Door"), "개러지 Door")

    def test_bounded_decoder_mutation_loop_never_accepts_noncanonical_reencoding(self) -> None:
        rng = random.Random(0xCB0A)
        canonical = SCHEMA.encode_body("session_offer", sample_body("session_offer"))
        rejected = 0
        for _ in range(200):
            mutated = bytearray(canonical)
            offset = rng.randrange(len(mutated))
            mutated[offset] ^= 1 << rng.randrange(8)
            try:
                decoded = decode(bytes(mutated))
                self.assertEqual(encode(decoded), bytes(mutated))
            except (DecodeError, ValidationError):
                rejected += 1
        self.assertGreater(rejected, 20)


class BleFragmentTests(unittest.TestCase):
    def test_exact_header_and_full_bound_reassembly(self) -> None:
        record = bytes((index % 251 for index in range(4096)))
        packets = fragment_record(record, 0x01020304, 37)
        first = Fragment.decode(packets[0])
        last = Fragment.decode(packets[-1])
        self.assertEqual(packets[0][:12].hex(), "555702010102030400001000")
        self.assertEqual(first.flags, FLAG_START)
        self.assertEqual(last.flags, FLAG_END)
        reassembler = Reassembler()
        completed = None
        for index, packet in enumerate(packets):
            completed = reassembler.push(packet, now_ms=1000 + index)
        self.assertEqual(completed, record)
        self.assertIsNone(reassembler.inflight_transfer_id)

    def test_single_fragment_sets_start_and_end(self) -> None:
        packet = fragment_record(b"record", 7, 100)[0]
        fragment = Fragment.decode(packet)
        self.assertEqual(fragment.flags, FLAG_START | FLAG_END)
        self.assertEqual(Reassembler().push(packet, now_ms=0), b"record")

    def test_gap_duplicate_second_start_transfer_conflict_and_abort(self) -> None:
        packets = fragment_record(b"a" * 100, 7, 20)
        reassembler = Reassembler()
        reassembler.push(packets[0], now_ms=0)
        for bad in (packets[0], packets[2], fragment_record(b"b" * 50, 8, 20)[0]):
            with self.subTest(packet=bad[:12].hex()), self.assertRaises(OutOfOrderError):
                reassembler.push(bad, now_ms=1)
        self.assertIsNone(reassembler.push(abort_fragment(7, 100), now_ms=2))
        self.assertIsNone(reassembler.inflight_transfer_id)

    def test_timeout_clears_state(self) -> None:
        packets = fragment_record(b"x" * 50, 9, 10)
        reassembler = Reassembler(timeout_ms=5)
        reassembler.push(packets[0], now_ms=10)
        with self.assertRaises(ExpiredError):
            reassembler.push(packets[1], now_ms=16)
        self.assertIsNone(reassembler.inflight_transfer_id)

    def test_rejects_oversize_unknown_flags_and_malformed_end(self) -> None:
        with self.assertRaises(ValidationError):
            fragment_record(b"x" * 4097, 1, 20)
        valid = bytearray(fragment_record(b"hello", 1, 20)[0])
        for offset, value in ((0, 0), (3, 0x80), (10, 1), (11, 6)):
            mutated = bytearray(valid)
            mutated[offset] = value
            with self.subTest(offset=offset), self.assertRaises(DecodeError):
                Fragment.decode(bytes(mutated))

    def test_fragment_header_fuzz_is_bounded(self) -> None:
        rng = random.Random(0xB1E)
        packet = fragment_record(b"z" * 64, 0x1234, 64)[0]
        for _ in range(256):
            mutated = bytearray(packet)
            mutated[rng.randrange(12)] ^= rng.randrange(1, 256)
            try:
                fragment = Fragment.decode(bytes(mutated))
                self.assertLessEqual(fragment.total_length, 4096)
                self.assertLessEqual(fragment.offset + len(fragment.payload), fragment.total_length)
            except DecodeError:
                pass


if __name__ == "__main__":
    unittest.main()
