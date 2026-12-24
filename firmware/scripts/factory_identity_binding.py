#!/usr/bin/env python3
"""Prepare and assemble immutable RangeLink factory-identity mirrors.

This tool never loads a private key. ``prepare`` verifies the append-only
factory ledger and emits the exact binary payload that a purpose-limited,
offline factory-identity authority/HSM must sign. ``assemble`` verifies a
canonical low-S raw P-256
signature and emits byte-identical ``fib_a``/``fib_b`` blobs for protected NVS.
It does not access a serial port, flash, eFuse, HSM, or network.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import zlib
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import factory_identity_ledger as ledger


SCHEMA = 1
DOMAIN = "RangeLink-v2/factory-identity-binding-request-v1"
SIGNATURE_DOMAIN = b"RangeLink-v2/factory-identity-binding-signature-v1\x00"
MAGIC = b"FIB1"
RECORD_GENERATION = 1
PAYLOAD_BYTES = 446
RECORD_BYTES = 514
REQUEST_FIELDS = {
    "boardId",
    "domain",
    "ledgerEventSha256",
    "payloadHex",
    "schema",
    "signaturePreimageSha256",
}
HEX_64 = re.compile(r"[0-9a-f]{64}")


class FactoryIdentityBindingError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryIdentityBindingError(message)


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def _read_regular(path: Path, label: str, maximum: int) -> bytes:
    if path.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as error:
        fail(f"{label} cannot be opened: {error}")
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_size <= 0
            or info.st_size > maximum
            or info.st_mode & 0o022
        ):
            fail(f"{label} must be a bounded caller-owned non-writable regular file")
        value = bytearray()
        while len(value) < info.st_size:
            block = os.read(descriptor, info.st_size - len(value))
            if not block:
                fail(f"{label} was truncated while reading")
            value.extend(block)
        after = os.fstat(descriptor)
        if (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ) != (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        ):
            fail(f"{label} changed while reading")
        return bytes(value)
    finally:
        os.close(descriptor)


def _write_fresh(path: Path, value: bytes, mode: int) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        offset = 0
        while offset < len(value):
            offset += os.write(descriptor, value[offset:])
        os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
    finally:
        os.close(descriptor)
    if path.read_bytes() != value:
        fail(f"output readback differs: {path.name}")


def _decode_id(value: object, label: str) -> bytes:
    if not isinstance(value, str) or not ledger.BOARD_ID_RE.fullmatch(value):
        fail(f"{label} is invalid")
    try:
        decoded = base64.urlsafe_b64decode(value + "==")
    except (TypeError, ValueError) as error:
        fail(f"{label} is invalid: {error}")
    if (
        len(decoded) != 16
        or not any(decoded)
        or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value
    ):
        fail(f"{label} is not canonical nonzero 16-byte base64url")
    return decoded


def _hex_bytes(value: object, size: int, label: str) -> bytes:
    if not isinstance(value, str) or len(value) != size * 2 or not re.fullmatch(
        rf"[0-9a-f]{{{size * 2}}}", value
    ):
        fail(f"{label} is invalid")
    decoded = bytes.fromhex(value)
    if not any(decoded):
        fail(f"{label} must be nonzero")
    return decoded


def _binding_payload(record: ledger.BoardRecord, board_id: str) -> bytes:
    if record.state != "Provisioned":
        fail("factory identity binding requires the exact Provisioned ledger state")
    binding = record.binding
    serial = _hex_bytes(binding.get("tlsSerialHex"), len(str(binding.get("tlsSerialHex"))) // 2,
                        "TLS serial")
    if serial[0] == 0:
        fail("TLS serial must be canonical positive big-endian bytes")
    values = (
        _decode_id(board_id, "board ID"),
        _hex_bytes(binding.get("efuseMacHex"), 6, "eFuse MAC"),
        _hex_bytes(binding.get("chipIdentitySha256"), 32, "chip identity"),
        _hex_bytes(binding.get("boardIdentitySpkiSha256"), 32, "board SPKI"),
        _hex_bytes(binding.get("bleIdentitySpkiSha256"), 32, "BLE SPKI"),
        _hex_bytes(binding.get("tlsCertificateSha256"), 32, "TLS certificate"),
        _hex_bytes(binding.get("tlsSpkiSha256"), 32, "TLS SPKI"),
        hashlib.sha256(serial).digest(),
        _decode_id(binding.get("pairingCredentialId"), "pairing credential ID"),
        _hex_bytes(binding.get("flashEncryptionKeySha256"), 32, "flash key digest"),
        _hex_bytes(binding.get("recoveryPublicKeySha256"), 32, "recovery key digest"),
        _hex_bytes(binding.get("factoryBundleJsonSha256"), 32, "factory bundle digest"),
        _hex_bytes(binding.get("ceremonyPlanSha256"), 32, "ceremony plan digest"),
        _hex_bytes(binding.get("releaseBindingSha256"), 32, "release binding digest"),
        _hex_bytes(record.event_hash, 32, "ledger event digest"),
    )
    wafer = binding.get("waferVersionMajor")
    coding = binding.get("codingScheme")
    if type(wafer) is not int or wafer < 3 or wafer > 0xFFFFFFFF:
        fail("wafer version is invalid")
    if type(coding) is not int or coding != 0:
        fail("coding scheme is invalid")
    payload = bytearray()
    payload.extend(MAGIC)
    payload.extend(struct.pack(">HHQ", SCHEMA, RECORD_BYTES, RECORD_GENERATION))
    payload.extend(values[0])
    payload.extend(values[1])
    payload.extend(struct.pack(">II", wafer, coding))
    for value in values[2:]:
        payload.extend(value)
    if len(payload) != PAYLOAD_BYTES:
        fail("factory identity payload size invariant failed")
    return bytes(payload)


def _load_factory_identity_authority(value: bytes) -> ec.EllipticCurvePublicKey:
    try:
        if b"BEGIN CERTIFICATE" in value:
            key = x509.load_pem_x509_certificate(value).public_key()
        elif value.startswith(b"0"):
            key = x509.load_der_x509_certificate(value).public_key()
        else:
            key = serialization.load_pem_public_key(value)
    except (ValueError, TypeError) as error:
        fail(f"factory identity binding authority is invalid: {error}")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        fail("factory identity binding authority must be P-256")
    return key


def verify_record(
    record: bytes,
    authority: ec.EllipticCurvePublicKey,
    *,
    expected_board_id: str | None = None,
) -> bytes:
    if len(record) != RECORD_BYTES or record[:4] != MAGIC:
        fail("factory identity record header/length is invalid")
    if struct.unpack_from(">HHQ", record, 4) != (
        SCHEMA,
        RECORD_BYTES,
        RECORD_GENERATION,
    ):
        fail("factory identity record schema/generation is invalid")
    if zlib.crc32(record[:-4]) != int.from_bytes(record[-4:], "big"):
        fail("factory identity record CRC differs")
    payload = record[:PAYLOAD_BYTES]
    signature = record[PAYLOAD_BYTES:-4]
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if r == 0 or r >= ledger.P256_ORDER or s == 0 or s > ledger.P256_ORDER // 2:
        fail("factory identity record signature is not canonical low-S P-256")
    try:
        authority.verify(
            encode_dss_signature(r, s),
            SIGNATURE_DOMAIN + payload,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as error:
        raise FactoryIdentityBindingError(
            "factory identity record signature is invalid"
        ) from error
    if expected_board_id is not None and _decode_id(
        expected_board_id, "expected board ID"
    ) != payload[16:32]:
        fail("factory identity record board ID differs")
    return payload


def prepare(args: argparse.Namespace) -> None:
    ledger_authority = ledger._load_authority(args.ledger_authority_public_key)
    view = ledger.verify_path(args.ledger, ledger_authority)
    record = view.boards.get(args.board_id)
    if record is None:
        fail("board is absent from the verified factory ledger")
    payload = _binding_payload(record, args.board_id)
    preimage = SIGNATURE_DOMAIN + payload
    request = {
        "boardId": args.board_id,
        "domain": DOMAIN,
        "ledgerEventSha256": record.event_hash,
        "payloadHex": payload.hex(),
        "schema": SCHEMA,
        "signaturePreimageSha256": hashlib.sha256(preimage).hexdigest(),
    }
    _write_fresh(args.output_request, canonical_json(request), 0o600)


def _load_request(path: Path) -> dict[str, Any]:
    encoded = _read_regular(path, "binding request", 4096)
    try:
        value = json.loads(encoded)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"binding request JSON is invalid: {error}")
    if (
        not isinstance(value, dict)
        or set(value) != REQUEST_FIELDS
        or canonical_json(value) != encoded
        or value.get("schema") != SCHEMA
        or value.get("domain") != DOMAIN
    ):
        fail("binding request is not exact canonical schema 1")
    payload_hex = value.get("payloadHex")
    if not isinstance(payload_hex, str) or len(payload_hex) != PAYLOAD_BYTES * 2:
        fail("binding request payload length is invalid")
    try:
        payload = bytes.fromhex(payload_hex)
    except ValueError as error:
        fail(f"binding request payload is invalid: {error}")
    if payload[:4] != MAGIC or len(payload) != PAYLOAD_BYTES:
        fail("binding request payload header is invalid")
    board_id = value.get("boardId")
    if _decode_id(board_id, "binding request board ID") != payload[16:32]:
        fail("binding request board ID differs from payload")
    expected = hashlib.sha256(SIGNATURE_DOMAIN + payload).hexdigest()
    if value.get("signaturePreimageSha256") != expected:
        fail("binding request preimage digest differs")
    if value.get("ledgerEventSha256") != payload[-32:].hex():
        fail("binding request ledger digest differs from payload")
    return value


def assemble(args: argparse.Namespace) -> None:
    request = _load_request(args.request)
    payload = bytes.fromhex(request["payloadHex"])
    signature_text = _read_regular(args.signature, "binding signature", 1024)
    if not re.fullmatch(rb"[0-9a-f]{128}\n?", signature_text):
        fail("binding signature must be canonical raw P-256 lowercase hex")
    signature = bytes.fromhex(signature_text.strip().decode("ascii"))
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if r == 0 or r >= ledger.P256_ORDER or s == 0 or s > ledger.P256_ORDER // 2:
        fail("binding signature is not canonical low-S P-256")
    authority = _load_factory_identity_authority(
        _read_regular(
            args.factory_identity_authority,
            "factory identity binding authority",
            64 * 1024,
        )
    )
    try:
        authority.verify(
            encode_dss_signature(r, s),
            SIGNATURE_DOMAIN + payload,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as error:
        raise FactoryIdentityBindingError(
            "binding signature is invalid"
        ) from error
    record_without_crc = payload + signature
    record = record_without_crc + struct.pack(">I", zlib.crc32(record_without_crc))
    if len(record) != RECORD_BYTES:
        fail("factory identity record size invariant failed")
    verify_record(record, authority, expected_board_id=request["boardId"])
    output = args.output_dir
    if output.exists() or output.is_symlink():
        fail("binding output directory must not already exist")
    output.mkdir(mode=0o700, parents=False)
    try:
        _write_fresh(output / "fib_a.bin", record, 0o600)
        _write_fresh(output / "fib_b.bin", record, 0o600)
        receipt = {
            "boardId": request["boardId"],
            "factoryIdentityRecordSha256": hashlib.sha256(record).hexdigest(),
            "ledgerEventSha256": request["ledgerEventSha256"],
            "mirrorsByteIdentical": True,
            "schema": SCHEMA,
        }
        _write_fresh(
            output / "factory-identity-binding-receipt.json",
            canonical_json(receipt),
            0o600,
        )
    except Exception:
        if output.exists():
            shutil.rmtree(output)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--ledger", required=True, type=Path)
    prepare_parser.add_argument("--ledger-authority-public-key", required=True, type=Path)
    prepare_parser.add_argument("--board-id", required=True)
    prepare_parser.add_argument("--output-request", required=True, type=Path)
    assemble_parser = subparsers.add_parser("assemble")
    assemble_parser.add_argument("--request", required=True, type=Path)
    assemble_parser.add_argument("--signature", required=True, type=Path)
    assemble_parser.add_argument(
        "--factory-identity-authority", required=True, type=Path
    )
    assemble_parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args)
    else:
        assemble(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
