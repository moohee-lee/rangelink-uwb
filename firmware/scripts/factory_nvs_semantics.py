#!/usr/bin/env python3
"""Strict semantic parser for the factory-generated plaintext ESP-IDF NVS image."""

from __future__ import annotations

import struct
import zlib


PAGE_BYTES = 4096
PAGE_HEADER_BYTES = 32
ENTRY_BITMAP_BYTES = 32
ENTRY_OFFSET = PAGE_HEADER_BYTES + ENTRY_BITMAP_BYTES
ENTRY_BYTES = 32
ENTRIES_PER_PAGE = 126
PAGE_STATE_ACTIVE = 0xFFFFFFFE
PAGE_STATE_FULL = 0xFFFFFFFC
PAGE_VERSION_V2 = 0xFE
TYPE_U8 = 0x01
TYPE_BLOB_DATA = 0x42
TYPE_BLOB_INDEX = 0x48
ENTRY_STATE_WRITTEN = 0b10


class FactoryNvsSemanticError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryNvsSemanticError(message)


def _entry_state(bitmap: bytes, index: int) -> int:
    bit_offset = index * 2
    return (bitmap[bit_offset // 8] >> (bit_offset % 8)) & 0x03


def _entry_crc_valid(entry: bytes) -> bool:
    expected = struct.unpack_from("<I", entry, 4)[0]
    actual = zlib.crc32(entry[:4] + entry[8:32], 0xFFFFFFFF) & 0xFFFFFFFF
    return expected == actual


def _key(entry: bytes) -> str:
    field = entry[8:24]
    raw = field.split(b"\x00", 1)[0]
    if not raw or len(raw) > 15:
        fail("NVS entry key length is invalid")
    try:
        value = raw.decode("ascii")
    except UnicodeError as error:
        fail(f"NVS entry key is non-ASCII: {error}")
    if any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for character in value):
        fail("NVS entry key contains a forbidden character")
    if field[len(raw) :] != b"\x00" * (16 - len(raw)):
        fail("NVS entry key padding is noncanonical")
    return value


def parse_factory_plaintext_nvs(
    value: bytes, *, require_factory_identity: bool = False
) -> dict[str, dict[str, bytes]]:
    if len(value) < 2 * PAGE_BYTES or len(value) % PAGE_BYTES:
        fail("plaintext NVS partition must contain whole 4096-byte pages")

    namespaces: dict[int, str] = {}
    chunks: dict[tuple[int, str], dict[int, bytes]] = {}
    indexes: dict[tuple[int, str], tuple[int, int, int]] = {}
    page_sequences: set[int] = set()
    used_pages: list[tuple[int, int]] = []
    erased_pages_seen = False

    for page_number in range(len(value) // PAGE_BYTES):
        page = value[page_number * PAGE_BYTES : (page_number + 1) * PAGE_BYTES]
        if page == b"\xff" * PAGE_BYTES:
            erased_pages_seen = True
            continue
        if erased_pages_seen:
            fail("non-erased NVS page follows the reserved/erased tail")
        state, sequence = struct.unpack_from("<II", page, 0)
        if state not in {PAGE_STATE_ACTIVE, PAGE_STATE_FULL}:
            fail("NVS page state is not canonical ACTIVE/FULL")
        if sequence in page_sequences:
            fail("NVS page sequence is duplicated")
        page_sequences.add(sequence)
        used_pages.append((state, sequence))
        if page[8] != PAGE_VERSION_V2 or any(byte != 0xFF for byte in page[9:28]):
            fail("NVS page version/reserved bytes are invalid")
        expected_page_crc = struct.unpack_from("<I", page, 28)[0]
        if zlib.crc32(page[4:28], 0xFFFFFFFF) & 0xFFFFFFFF != expected_page_crc:
            fail("NVS page header CRC is invalid")
        bitmap = page[PAGE_HEADER_BYTES:ENTRY_OFFSET]
        index = 0
        while index < ENTRIES_PER_PAGE:
            state_bits = _entry_state(bitmap, index)
            entry_start = ENTRY_OFFSET + index * ENTRY_BYTES
            entry = page[entry_start : entry_start + ENTRY_BYTES]
            if state_bits == 0b11:
                if entry != b"\xff" * ENTRY_BYTES:
                    fail("empty NVS entry contains non-erased bytes")
                index += 1
                continue
            if state_bits != ENTRY_STATE_WRITTEN:
                fail("NVS entry bitmap contains erased/invalid history")
            entry_type = entry[1]
            span = entry[2]
            if span < 1 or index + span > ENTRIES_PER_PAGE or not _entry_crc_valid(entry):
                fail("NVS entry span or header CRC is invalid")
            namespace_index = entry[0]
            key = _key(entry)
            if entry_type == TYPE_U8:
                if namespace_index != 0 or span != 1 or entry[3] != 0xFF:
                    fail("NVS namespace declaration encoding is invalid")
                declared_index = entry[24]
                if (
                    declared_index == 0
                    or declared_index in namespaces
                    or key in namespaces.values()
                    or entry[25:32] != b"\xff" * 7
                ):
                    fail("NVS namespace declaration value is invalid or duplicated")
                namespaces[declared_index] = key
                index += 1
                continue
            if namespace_index == 0:
                fail("NVS data entry uses the namespace-declaration index")
            identity = (namespace_index, key)
            if entry_type == TYPE_BLOB_DATA:
                if entry[3] == 0xFF or identity in indexes:
                    fail("NVS blob chunk index/order is invalid")
                chunk_length = struct.unpack_from("<H", entry, 24)[0]
                if entry[26:28] != b"\xff\xff" or chunk_length > (span - 1) * ENTRY_BYTES:
                    fail("NVS blob chunk length/reserved bytes are invalid")
                data_start = entry_start + ENTRY_BYTES
                padded = page[data_start : data_start + (span - 1) * ENTRY_BYTES]
                data = padded[:chunk_length]
                if any(byte != 0xFF for byte in padded[chunk_length:]):
                    fail("NVS blob chunk padding is noncanonical")
                if zlib.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF != struct.unpack_from(
                    "<I", entry, 28
                )[0]:
                    fail("NVS blob chunk CRC is invalid")
                per_key = chunks.setdefault(identity, {})
                if entry[3] in per_key:
                    fail("NVS blob chunk index is duplicated")
                per_key[entry[3]] = data
                for data_index in range(index + 1, index + span):
                    if _entry_state(bitmap, data_index) != ENTRY_STATE_WRITTEN:
                        fail("NVS blob payload bitmap is inconsistent")
                index += span
                continue
            if entry_type == TYPE_BLOB_INDEX:
                if span != 1 or entry[3] != 0xFF or identity in indexes:
                    fail("NVS blob index encoding is invalid or duplicated")
                total_length = struct.unpack_from("<I", entry, 24)[0]
                chunk_count = entry[28]
                chunk_start = entry[29]
                if total_length == 0 or chunk_count == 0 or entry[30:32] != b"\xff\xff":
                    fail("NVS blob index length/count/reserved bytes are invalid")
                indexes[identity] = (total_length, chunk_count, chunk_start)
                index += 1
                continue
            fail(f"factory plaintext NVS contains unsupported entry type 0x{entry_type:02x}")

    if (
        not used_pages
        or [sequence for _, sequence in used_pages] != list(range(len(used_pages)))
        or any(state != PAGE_STATE_FULL for state, _ in used_pages[:-1])
        or used_pages[-1][0] != PAGE_STATE_ACTIVE
    ):
        fail("factory NVS page topology must be FULL* then one ACTIVE with sequence 0..N-1")
    if len(namespaces) != 3 or set(namespaces.values()) != {"state", "state5", "ota"}:
        fail("factory NVS must declare exactly state, state5, and ota namespaces")
    if set(chunks) != set(indexes):
        fail("NVS blob chunks and indexes do not form the same key set")

    decoded: dict[str, dict[str, bytes]] = {name: {} for name in namespaces.values()}
    for identity, (total_length, chunk_count, chunk_start) in indexes.items():
        namespace_index, key = identity
        namespace = namespaces.get(namespace_index)
        if namespace is None:
            fail("NVS blob refers to an undeclared namespace")
        expected_indexes = list(range(chunk_start, chunk_start + chunk_count))
        actual_chunks = chunks[identity]
        if sorted(actual_chunks) != expected_indexes:
            fail("NVS blob chunk sequence is incomplete or noncanonical")
        data = b"".join(actual_chunks[index] for index in expected_indexes)
        if len(data) != total_length or key in decoded[namespace]:
            fail("NVS blob total length or key uniqueness is invalid")
        decoded[namespace][key] = data

    expected_state5 = {"root_a", "cut_a", "cut_b", "wap_psk"}
    if require_factory_identity:
        expected_state5.update({"fib_a", "fib_b"})
    expected_key_sets = {
        "state": {"state_a", "life_a", "life_b"},
        "state5": expected_state5,
        "ota": set(),
    }
    if {name: set(records) for name, records in decoded.items()} != expected_key_sets:
        fail("factory NVS initial key set/absence contract is invalid")
    # state5/op_a and state5/op_b are the later migration operational-intent
    # peers (exactly 384 bytes when CutoverArmed).  Factory initialization must
    # leave both absent; their presence here is an unauthorized phase advance.
    return decoded
