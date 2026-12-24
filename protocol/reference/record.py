"""RangeLink v2 36-byte records, AES-GCM, sequencing, and idempotency."""

from __future__ import annotations

import struct
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .cbor import SCHEMA
from .contract import ble, v2
from .crypto import domain_hash
from .errors import (
    ConflictError,
    CryptoError,
    DecodeError,
    OutOfOrderError,
    ReplayError,
    ValidationError,
)


_BLE = ble()
_RECORD = _BLE["record"]
MAGIC = bytes.fromhex(_RECORD["magic_hex"])
MAJOR = v2()["version"]["major"]
MINOR = v2()["version"]["minor"]
HEADER_BYTES = _RECORD["header_size_bytes"]
TAG_BYTES = _RECORD["aead_tag_bytes"]
MAX_BODY_BYTES = _RECORD["max_body_bytes"]
FLAG_ENCRYPTED = _RECORD["flags"]["encrypted"]
FLAG_RESPONSE = _RECORD["flags"]["response"]
FLAG_ERROR = _RECORD["flags"]["error"]
KNOWN_FLAGS = FLAG_ENCRYPTED | FLAG_RESPONSE | FLAG_ERROR
MESSAGE_TYPES: dict[str, int] = _BLE["messages"]
MESSAGE_NAMES = {value: name for name, value in MESSAGE_TYPES.items()}


@dataclass(frozen=True)
class RecordHeader:
    message_type: int
    flags: int
    request_id: bytes
    sequence: int
    body_length: int
    major: int = MAJOR
    minor: int = MINOR

    @property
    def message_name(self) -> str:
        try:
            return MESSAGE_NAMES[self.message_type]
        except KeyError as error:
            raise ValidationError(f"unknown record message type {self.message_type}") from error

    def encode(self) -> bytes:
        _validate_header(self)
        return struct.pack(
            ">2sBBHH16sQI",
            MAGIC,
            self.major,
            self.minor,
            self.message_type,
            self.flags,
            self.request_id,
            self.sequence,
            self.body_length,
        )

    @classmethod
    def decode(cls, data: bytes) -> "RecordHeader":
        if not isinstance(data, bytes) or len(data) < HEADER_BYTES:
            raise DecodeError("record is shorter than 36-byte header")
        magic, major, minor, message_type, flags, request_id, sequence, body_length = struct.unpack(
            ">2sBBHH16sQI", data[:HEADER_BYTES]
        )
        if magic != MAGIC:
            raise DecodeError("record magic mismatch")
        result = cls(message_type, flags, request_id, sequence, body_length, major, minor)
        _validate_header(result, decoding=True)
        return result


def _validate_header(header: RecordHeader, *, decoding: bool = False) -> None:
    error = DecodeError if decoding else ValidationError
    if header.major != MAJOR or header.minor != MINOR:
        raise error("unsupported record version")
    if header.message_type not in MESSAGE_NAMES:
        raise error("unknown record message type")
    if type(header.flags) is not int or header.flags & ~KNOWN_FLAGS:
        raise error("record contains unknown flags")
    if not isinstance(header.request_id, bytes) or len(header.request_id) != 16:
        raise error("record request ID must be 16 bytes")
    if type(header.sequence) is not int or not 0 <= header.sequence <= 0xFFFFFFFFFFFFFFFF:
        raise error("record sequence is outside u64")
    if type(header.body_length) is not int or not 0 <= header.body_length <= MAX_BODY_BYTES:
        raise error("record body length exceeds bound")
    if header.message_name in ("client_hello", "server_hello"):
        if header.flags & FLAG_ENCRYPTED or header.sequence != 0:
            raise error("hello records must be plaintext sequence zero")
    elif not header.flags & FLAG_ENCRYPTED or header.sequence < 1:
        raise error("post-hello records must be encrypted at secure sequence >= 1")
    if bool(header.flags & FLAG_ERROR) != (header.message_name == "error"):
        raise error("ERROR flag and message type must agree")


@dataclass(frozen=True)
class Record:
    header: RecordHeader
    body: dict[str, Any]
    body_bytes: bytes
    wire: bytes

    @property
    def message_name(self) -> str:
        return self.header.message_name

    @property
    def plaintext_image(self) -> bytes:
        return self.header.encode() + self.body_bytes


def nonce(connection_id: bytes, sequence: int) -> bytes:
    if not isinstance(connection_id, bytes) or len(connection_id) != 4:
        raise ValidationError("connection ID must be 4 bytes")
    if type(sequence) is not int or not 0 <= sequence <= 0xFFFFFFFFFFFFFFFF:
        raise ValidationError("sequence is outside u64")
    return connection_id + sequence.to_bytes(8, "big")


def make_header(
    message_name: str,
    flags: int,
    request_id: bytes,
    sequence: int,
    body_length: int,
) -> RecordHeader:
    try:
        message_type = MESSAGE_TYPES[message_name]
    except KeyError as error:
        raise ValidationError(f"unknown message {message_name}") from error
    return RecordHeader(message_type, flags, request_id, sequence, body_length)


def encode_record(
    message_name: str,
    body: dict[str, Any],
    request_id: bytes,
    sequence: int,
    *,
    flags: int = 0,
    key: bytes | None = None,
    connection_id: bytes | None = None,
) -> Record:
    body_bytes = SCHEMA.encode_body(message_name, body)
    encrypted = key is not None
    if encrypted:
        flags |= FLAG_ENCRYPTED
    elif flags & FLAG_ENCRYPTED:
        raise ValidationError("encrypted flag requires an AES key")
    if message_name == "error":
        flags |= FLAG_ERROR
    header = make_header(message_name, flags, request_id, sequence, len(body_bytes))
    header_bytes = header.encode()
    if encrypted:
        if not isinstance(key, bytes) or len(key) != 32 or connection_id is None:
            raise ValidationError("AES-256-GCM requires 32-byte key and connection ID")
        wire_body = AESGCM(key).encrypt(nonce(connection_id, sequence), body_bytes, header_bytes)
    else:
        wire_body = body_bytes
    wire = header_bytes + wire_body
    return Record(header, body, body_bytes, wire)


def decode_record(
    wire: bytes,
    *,
    key: bytes | None = None,
    connection_id: bytes | None = None,
) -> Record:
    if not isinstance(wire, bytes):
        raise TypeError("record wire value must be bytes")
    header = RecordHeader.decode(wire)
    encrypted = bool(header.flags & FLAG_ENCRYPTED)
    expected = HEADER_BYTES + header.body_length + (TAG_BYTES if encrypted else 0)
    if len(wire) != expected:
        raise DecodeError(f"record length {len(wire)} does not match header length {expected}")
    wire_body = wire[HEADER_BYTES:]
    if encrypted:
        if not isinstance(key, bytes) or len(key) != 32 or connection_id is None:
            raise CryptoError("encrypted record requires AES-256 key and connection ID")
        try:
            body_bytes = AESGCM(key).decrypt(
                nonce(connection_id, header.sequence), wire_body, wire[:HEADER_BYTES]
            )
        except InvalidTag as error:
            raise CryptoError("AES-GCM tag/AAD/nonce validation failed") from error
    else:
        if key is not None or connection_id is not None:
            # A caller may have channel context while decoding plaintext only before establishment;
            # reject it to make accidental downgrade paths visible.
            raise CryptoError("plaintext record supplied to secure decoder")
        body_bytes = wire_body
    try:
        body = SCHEMA.decode_body(header.message_name, body_bytes)
    except (DecodeError, ValidationError) as error:
        raise DecodeError(f"invalid {header.message_name} body: {error}") from error
    return Record(header, body, body_bytes, wire)


def tbs_record_image(
    message_name: str,
    body: dict[str, Any],
    request_id: bytes,
    sequence: int,
    *,
    flags: int,
    omitted_field: str,
) -> bytes:
    if omitted_field not in body:
        raise ValidationError(f"TBS source does not contain {omitted_field}")
    tbs_body = dict(body)
    del tbs_body[omitted_field]
    body_bytes = SCHEMA.encode_body(message_name, tbs_body, omit_required=(omitted_field,))
    header = make_header(message_name, flags, request_id, sequence, len(body_bytes))
    return header.encode() + body_bytes


def idempotency_body_hash(message_name: str, body_bytes: bytes) -> bytes:
    return domain_hash(
        "idempotency_body_hash",
        MESSAGE_TYPES[message_name].to_bytes(2, "big"),
        body_bytes,
    )


@dataclass(frozen=True)
class ReceivedRecord:
    record: Record
    duplicate: bool


class SecureSender:
    """Strict sender that never encrypts conflicting content under a used nonce."""

    def __init__(
        self,
        key: bytes,
        connection_id: bytes,
        *,
        first_sequence: int = 1,
        cache_entries: int = 64,
    ) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("SecureSender requires AES-256 key")
        nonce(connection_id, first_sequence)
        if first_sequence < 1 or cache_entries <= 0:
            raise ValueError("invalid secure sender sequencing bounds")
        self.key = key
        self.connection_id = connection_id
        self.next_sequence = first_sequence
        self.cache_entries = cache_entries
        self._request_cache: OrderedDict[bytes, tuple[str, bytes, int, Record]] = OrderedDict()

    def preview_tbs(
        self,
        message_name: str,
        body: dict[str, Any],
        request_id: bytes,
        *,
        flags: int = 0,
        omitted_field: str,
    ) -> bytes:
        return tbs_record_image(
            message_name,
            body,
            request_id,
            self.next_sequence,
            flags=flags | FLAG_ENCRYPTED,
            omitted_field=omitted_field,
        )

    def encode(
        self,
        message_name: str,
        body: dict[str, Any],
        request_id: bytes,
        *,
        flags: int = 0,
    ) -> Record:
        body_bytes = SCHEMA.encode_body(message_name, body)
        body_hash = idempotency_body_hash(message_name, body_bytes)
        normalized_flags = flags | FLAG_ENCRYPTED | (FLAG_ERROR if message_name == "error" else 0)
        cached = self._request_cache.get(request_id)
        if cached is not None:
            cached_name, cached_hash, cached_flags, cached_record = cached
            if (cached_name == message_name and cached_hash == body_hash
                    and cached_flags == normalized_flags):
                self._request_cache.move_to_end(request_id)
                return cached_record
            raise ConflictError("request ID was reused with different message/body/flags")
        if self.next_sequence > 0xFFFFFFFFFFFFFFFF:
            raise OutOfOrderError("secure sequence exhausted")
        record = encode_record(
            message_name,
            body,
            request_id,
            self.next_sequence,
            flags=flags,
            key=self.key,
            connection_id=self.connection_id,
        )
        self.next_sequence += 1
        self._request_cache[request_id] = (message_name, body_hash, normalized_flags, record)
        while len(self._request_cache) > self.cache_entries:
            self._request_cache.popitem(last=False)
        return record


class SecureReceiver:
    """Exact-next receiver with bounded exact-duplicate result recognition."""

    def __init__(
        self,
        key: bytes,
        connection_id: bytes,
        *,
        first_sequence: int = 1,
        cache_entries: int = 64,
    ) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("SecureReceiver requires AES-256 key")
        nonce(connection_id, first_sequence)
        if first_sequence < 1 or cache_entries <= 0:
            raise ValueError("invalid secure receiver sequencing bounds")
        self.key = key
        self.connection_id = connection_id
        self.expected_sequence = first_sequence
        self.cache_entries = cache_entries
        self._sequence_cache: OrderedDict[int, Record] = OrderedDict()
        self._request_cache: OrderedDict[bytes, tuple[str, bytes, int]] = OrderedDict()

    def decode(self, wire: bytes) -> ReceivedRecord:
        header = RecordHeader.decode(wire)
        if header.sequence < self.expected_sequence:
            cached = self._sequence_cache.get(header.sequence)
            if cached is not None and hmac_compare(cached.wire, wire):
                self._sequence_cache.move_to_end(header.sequence)
                return ReceivedRecord(cached, True)
            if cached is not None:
                raise ConflictError("previous sequence was replayed with modified bytes")
            raise ReplayError("sequence is older than the exact-duplicate cache")
        if header.sequence > self.expected_sequence:
            raise OutOfOrderError(
                f"expected secure sequence {self.expected_sequence}, found {header.sequence}"
            )
        record = decode_record(wire, key=self.key, connection_id=self.connection_id)
        body_hash = idempotency_body_hash(record.message_name, record.body_bytes)
        prior = self._request_cache.get(header.request_id)
        if prior is not None:
            prior_name, prior_hash, _ = prior
            if prior_name == record.message_name and prior_hash == body_hash:
                raise ReplayError("exact request retry used a new sequence instead of cached wire record")
            raise ConflictError("request ID was reused with different message/body")
        self.expected_sequence += 1
        self._sequence_cache[header.sequence] = record
        self._request_cache[header.request_id] = (record.message_name, body_hash, header.sequence)
        while len(self._sequence_cache) > self.cache_entries:
            self._sequence_cache.popitem(last=False)
        while len(self._request_cache) > self.cache_entries:
            self._request_cache.popitem(last=False)
        return ReceivedRecord(record, False)


def hmac_compare(left: bytes, right: bytes) -> bool:
    # Constant-time comparison is cheap and avoids making exact-retry classification
    # itself an oracle for modified authenticated records.
    import hmac

    return hmac.compare_digest(left, right)
