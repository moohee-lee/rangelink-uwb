"""BLE v2 fragment framing and bounded, contiguous reassembly."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .contract import ble
from .errors import DecodeError, ExpiredError, OutOfOrderError, ValidationError


_FRAGMENT = ble()["fragment"]
MAGIC = bytes.fromhex(_FRAGMENT["magic_hex"])
MAJOR = 2
HEADER_BYTES = _FRAGMENT["header_size_bytes"]
MAX_RECORD_BYTES = _FRAGMENT["max_record_bytes"]
TIMEOUT_MS = _FRAGMENT["reassembly_timeout_ms"]
FLAG_START = _FRAGMENT["flags"]["start"]
FLAG_END = _FRAGMENT["flags"]["end"]
FLAG_ABORT = _FRAGMENT["flags"]["abort"]
KNOWN_FLAGS = FLAG_START | FLAG_END | FLAG_ABORT


@dataclass(frozen=True)
class Fragment:
    transfer_id: int
    offset: int
    total_length: int
    payload: bytes
    flags: int
    major: int = MAJOR

    def encode(self) -> bytes:
        _validate_fragment(self)
        return struct.pack(
            ">2sBBIHH",
            MAGIC,
            self.major,
            self.flags,
            self.transfer_id,
            self.offset,
            self.total_length,
        ) + self.payload

    @classmethod
    def decode(cls, packet: bytes) -> "Fragment":
        if not isinstance(packet, bytes) or len(packet) < HEADER_BYTES:
            raise DecodeError("BLE fragment is shorter than 12-byte header")
        magic, major, flags, transfer_id, offset, total_length = struct.unpack(
            ">2sBBIHH", packet[:HEADER_BYTES]
        )
        if magic != MAGIC:
            raise DecodeError("BLE fragment magic mismatch")
        fragment = cls(transfer_id, offset, total_length, packet[HEADER_BYTES:], flags, major)
        _validate_fragment(fragment, decoding=True)
        return fragment


def _validate_fragment(fragment: Fragment, *, decoding: bool = False) -> None:
    error = DecodeError if decoding else ValidationError
    if fragment.major != MAJOR:
        raise error("unsupported BLE fragment major version")
    if type(fragment.flags) is not int or fragment.flags & ~KNOWN_FLAGS:
        raise error("BLE fragment contains unknown flags")
    for name, value, maximum in (
        ("transfer_id", fragment.transfer_id, 0xFFFFFFFF),
        ("offset", fragment.offset, 0xFFFF),
        ("total_length", fragment.total_length, 0xFFFF),
    ):
        if type(value) is not int or not 0 <= value <= maximum:
            raise error(f"BLE fragment {name} is outside wire bounds")
    if not isinstance(fragment.payload, bytes):
        raise error("BLE fragment payload must be bytes")
    if fragment.flags & FLAG_ABORT:
        if fragment.flags != FLAG_ABORT or fragment.offset != 0 or fragment.payload:
            raise error("ABORT must be the sole flag with offset zero and empty payload")
        if fragment.total_length > MAX_RECORD_BYTES:
            raise error("ABORT total length exceeds record bound")
        return
    if not 1 <= fragment.total_length <= MAX_RECORD_BYTES:
        raise error("BLE fragment total length is outside bounded record size")
    end_offset = fragment.offset + len(fragment.payload)
    if end_offset > fragment.total_length:
        raise error("BLE fragment payload exceeds declared total")
    if fragment.flags & FLAG_START and fragment.offset != 0:
        raise error("START fragment must have offset zero")
    if fragment.flags & FLAG_END:
        if end_offset != fragment.total_length:
            raise error("END fragment must terminate exactly at total length")
    elif end_offset >= fragment.total_length:
        raise error("non-END fragment must leave bytes remaining")
    if not fragment.payload:
        raise error("non-ABORT fragment payload must not be empty")


def fragment_record(record: bytes, transfer_id: int, payload_bytes: int) -> list[bytes]:
    if not isinstance(record, bytes) or not 1 <= len(record) <= MAX_RECORD_BYTES:
        raise ValidationError("record size is outside BLE fragment bound")
    if type(payload_bytes) is not int or payload_bytes <= 0 or payload_bytes > 0xFFFF:
        raise ValidationError("fragment payload size is invalid")
    packets: list[bytes] = []
    for offset in range(0, len(record), payload_bytes):
        payload = record[offset:offset + payload_bytes]
        flags = (FLAG_START if offset == 0 else 0)
        if offset + len(payload) == len(record):
            flags |= FLAG_END
        packets.append(Fragment(transfer_id, offset, len(record), payload, flags).encode())
    return packets


def abort_fragment(transfer_id: int, total_length: int = 0) -> bytes:
    return Fragment(transfer_id, 0, total_length, b"", FLAG_ABORT).encode()


@dataclass
class _Inflight:
    transfer_id: int
    total_length: int
    started_at_ms: int
    next_offset: int
    data: bytearray


class Reassembler:
    """One-inflight, hard-deadline, strictly contiguous reassembler."""

    def __init__(self, *, timeout_ms: int = TIMEOUT_MS, max_record_bytes: int = MAX_RECORD_BYTES):
        if timeout_ms <= 0 or not 1 <= max_record_bytes <= MAX_RECORD_BYTES:
            raise ValueError("invalid reassembler bounds")
        self.timeout_ms = timeout_ms
        self.max_record_bytes = max_record_bytes
        self._inflight: _Inflight | None = None

    @property
    def inflight_transfer_id(self) -> int | None:
        return None if self._inflight is None else self._inflight.transfer_id

    def reset(self) -> None:
        self._inflight = None

    def _expire(self, now_ms: int) -> None:
        if self._inflight is not None and now_ms - self._inflight.started_at_ms > self.timeout_ms:
            transfer_id = self._inflight.transfer_id
            self.reset()
            raise ExpiredError(f"BLE transfer {transfer_id} exceeded reassembly timeout")

    def push(self, packet: bytes, *, now_ms: int) -> bytes | None:
        if type(now_ms) is not int or now_ms < 0:
            raise ValidationError("reassembly time must be a nonnegative integer")
        self._expire(now_ms)
        fragment = Fragment.decode(packet)
        if fragment.flags == FLAG_ABORT:
            if self._inflight is None or fragment.transfer_id != self._inflight.transfer_id:
                raise OutOfOrderError("ABORT does not match the active transfer")
            if fragment.total_length not in (0, self._inflight.total_length):
                raise ValidationError("ABORT total length conflicts with active transfer")
            self.reset()
            return None

        if fragment.flags & FLAG_START:
            if self._inflight is not None:
                raise OutOfOrderError("a second START violates one-inflight rule")
            if fragment.total_length > self.max_record_bytes:
                raise ValidationError("fragmented record exceeds configured bound")
            self._inflight = _Inflight(
                fragment.transfer_id,
                fragment.total_length,
                now_ms,
                0,
                bytearray(),
            )
        elif self._inflight is None:
            raise OutOfOrderError("continuation fragment arrived without START")

        state = self._inflight
        assert state is not None
        if fragment.transfer_id != state.transfer_id:
            raise OutOfOrderError("fragment transfer ID conflicts with active transfer")
        if fragment.total_length != state.total_length:
            raise ValidationError("fragment total length changed mid-transfer")
        if fragment.offset != state.next_offset:
            raise OutOfOrderError(
                f"fragment offset {fragment.offset} is not exact next offset {state.next_offset}"
            )
        state.data.extend(fragment.payload)
        state.next_offset += len(fragment.payload)
        if len(state.data) > state.total_length:
            self.reset()
            raise ValidationError("reassembly exceeded declared total")
        if fragment.flags & FLAG_END:
            if state.next_offset != state.total_length:
                self.reset()
                raise ValidationError("END did not complete the record")
            result = bytes(state.data)
            self.reset()
            return result
        return None
