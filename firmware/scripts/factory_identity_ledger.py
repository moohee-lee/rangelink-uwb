#!/usr/bin/env python3
"""Append-only, externally signed RangeLink factory identity ledger.

The ledger stores public identifiers and cryptographic digests only.  It never
generates a signing key and never talks to a fixture, serial port, flasher, or
HSM.  Production stations submit an event signed by the configured ledger
authority; this tool verifies the complete chain and global non-reuse indexes
before durably appending one canonical JSON line.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


SCHEMA = 1
DOMAIN = "RangeLink-v2/factory-identity-ledger-event-v1"
SIGNATURE_DOMAIN = b"RangeLink-v2/factory-identity-ledger-signature-v1\x00"
ZERO_SHA256 = "0" * 64
MAX_EVENT_BYTES = 32 * 1024
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)

STATES = (
    "Reserved",
    "BoundToChip",
    "Provisioned",
    "Verified",
    "Shipped",
    "Quarantined",
    "Scrapped",
)
TRANSITIONS = {
    None: {"Reserved"},
    "Reserved": {"BoundToChip", "Quarantined", "Scrapped"},
    "BoundToChip": {"Provisioned", "Quarantined", "Scrapped"},
    "Provisioned": {"Verified", "Quarantined", "Scrapped"},
    "Verified": {"Shipped", "Quarantined", "Scrapped"},
    "Shipped": {"Quarantined"},
    "Quarantined": {"Scrapped"},
    "Scrapped": set(),
}

SHA_FIELDS = {
    "chipIdentitySha256",
    "boardIdentitySpkiSha256",
    "bleIdentitySpkiSha256",
    "tlsCertificateSha256",
    "tlsSpkiSha256",
    "flashEncryptionKeySha256",
    "recoveryPublicKeySha256",
    "factoryBundleJsonSha256",
    "ceremonyPlanSha256",
    "factoryTranscriptSha256",
    "runtimeReceiptSha256",
    "releaseBindingSha256",
}
IDENTITY_FIELDS = (
    "boardId",
    "efuseMacHex",
    "chipIdentitySha256",
    "boardIdentitySpkiSha256",
    "bleIdentitySpkiSha256",
    "tlsSerialHex",
    "tlsSpkiSha256",
    "pairingCredentialId",
    "flashEncryptionKeySha256",
    "recoveryPublicKeySha256",
)
BINDING_FIELDS = set(IDENTITY_FIELDS) | {
    "waferVersionMajor",
    "codingScheme",
    "tlsCertificateSha256",
    "factoryBundleJsonSha256",
    "ceremonyPlanSha256",
    "factoryTranscriptSha256",
    "runtimeReceiptSha256",
    "releaseBindingSha256",
}
EVENT_FIELDS = {
    "schema",
    "domain",
    "eventId",
    "sequence",
    "previousLedgerHash",
    "previousBoardEventHash",
    "boardId",
    "fromState",
    "toState",
    "binding",
    "reasonCode",
    "authorityKeyId",
    "signatureHex",
}
SIGNING_REQUEST_SCHEMA = 1
SIGNING_REQUEST_DOMAIN = "RangeLink-v2/factory-identity-ledger-signing-request-v1"
SIGNING_REQUEST_FIELDS = {
    "domain",
    "schema",
    "signaturePreimageSha256",
    "unsignedEvent",
}

BOARD_ID_RE = re.compile(r"[A-Za-z0-9_-]{22}")
UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
HEX_RE = re.compile(r"[0-9a-f]+")


class LedgerError(ValueError):
    """The ledger or proposed event violates a fail-closed contract."""


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
        "ascii"
    )


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _exact_mapping(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise LedgerError(f"{label} fields are not exact")
    return value


def _hex(value: object, byte_count: int, label: str) -> str:
    if not isinstance(value, str) or len(value) != byte_count * 2 or not HEX_RE.fullmatch(value):
        raise LedgerError(f"{label} is not canonical lowercase hex")
    return value


def _sha(value: object, label: str) -> str:
    return _hex(value, 32, label)


def _nullable_state(value: object, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in STATES:
        raise LedgerError(f"{label} is invalid")
    return value


def _chip_identity_sha256(
    efuse_mac_hex: str, wafer_version_major: int, coding_scheme: int
) -> str:
    return hashlib.sha256(
        b"RangeLink-v2/chip-identity-v1\x00"
        + bytes.fromhex(efuse_mac_hex)
        + struct.pack(">II", wafer_version_major, coding_scheme)
    ).hexdigest()


def _validate_binding(
    value: object, to_state: str, board_id: str, *, require_complete: bool
) -> dict[str, Any]:
    if not isinstance(value, dict) or any(key not in BINDING_FIELDS for key in value):
        raise LedgerError("binding has an unknown field")
    binding: dict[str, Any] = {}
    for key, item in value.items():
        if key in SHA_FIELDS:
            binding[key] = _sha(item, f"binding {key}")
        elif key == "efuseMacHex":
            binding[key] = _hex(item, 6, "binding eFuse MAC")
        elif key == "tlsSerialHex":
            if not isinstance(item, str) or not (2 <= len(item) <= 40) or len(item) % 2:
                raise LedgerError("binding TLS serial length is invalid")
            binding[key] = _hex(item, len(item) // 2, "binding TLS serial")
            if binding[key].startswith("00"):
                raise LedgerError("binding TLS serial is not canonical positive big-endian")
        elif key in {"boardId", "pairingCredentialId"}:
            if not isinstance(item, str) or not BOARD_ID_RE.fullmatch(item):
                raise LedgerError(f"binding {key} is invalid")
            binding[key] = item
        elif key == "waferVersionMajor":
            if type(item) is not int or not (3 <= item <= 0xFFFFFFFF):
                raise LedgerError("binding wafer version is invalid")
            binding[key] = item
        elif key == "codingScheme":
            if type(item) is not int or item != 0:
                raise LedgerError("binding coding scheme is invalid")
            binding[key] = item
        else:
            raise LedgerError(f"binding validator is missing for {key}")
    if binding.get("boardId", board_id) != board_id:
        raise LedgerError("binding board ID differs from event board ID")
    if require_complete and to_state in {"BoundToChip", "Provisioned", "Verified", "Shipped"}:
        for required in (
            "efuseMacHex",
            "waferVersionMajor",
            "codingScheme",
            "chipIdentitySha256",
        ):
            if required not in binding:
                raise LedgerError(f"{to_state} requires {required}")
    chip_fields = (
        "efuseMacHex",
        "waferVersionMajor",
        "codingScheme",
        "chipIdentitySha256",
    )
    if all(field in binding for field in chip_fields) and binding[
        "chipIdentitySha256"
    ] != _chip_identity_sha256(
        binding["efuseMacHex"],
        binding["waferVersionMajor"],
        binding["codingScheme"],
    ):
        raise LedgerError("binding chip identity digest is inconsistent")
    if require_complete and to_state in {"Provisioned", "Verified", "Shipped"}:
        for required in (
            "boardIdentitySpkiSha256",
            "bleIdentitySpkiSha256",
            "tlsCertificateSha256",
            "tlsSpkiSha256",
            "tlsSerialHex",
            "pairingCredentialId",
            "flashEncryptionKeySha256",
            "recoveryPublicKeySha256",
            "factoryBundleJsonSha256",
            "ceremonyPlanSha256",
            "releaseBindingSha256",
        ):
            if required not in binding:
                raise LedgerError(f"{to_state} requires {required}")
    if require_complete and to_state in {"Verified", "Shipped"}:
        for required in ("factoryTranscriptSha256", "runtimeReceiptSha256"):
            if required not in binding:
                raise LedgerError(f"{to_state} requires {required}")
    return binding


def event_preimage(event: Mapping[str, object]) -> bytes:
    unsigned = dict(event)
    unsigned.pop("signatureHex", None)
    return SIGNATURE_DOMAIN + canonical_json(unsigned)


def event_hash(event: Mapping[str, object]) -> str:
    return _sha256(canonical_json(dict(event)))


def _load_authority(path: Path) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise LedgerError("ledger authority must be a P-256 public key")
    return key


def _verify_signature(event: Mapping[str, object], authority: ec.EllipticCurvePublicKey) -> None:
    raw = bytes.fromhex(_hex(event["signatureHex"], 64, "event signature"))
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    if r == 0 or r >= P256_ORDER or s == 0 or s > P256_ORDER // 2:
        raise LedgerError("event signature is not canonical P-256 low-S")
    try:
        authority.verify(encode_dss_signature(r, s), event_preimage(event), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise LedgerError("event signature is invalid") from exc


@dataclass(frozen=True)
class BoardRecord:
    state: str
    binding: dict[str, Any]
    event_hash: str


@dataclass(frozen=True)
class LedgerView:
    sequence: int
    head_hash: str
    boards: dict[str, BoardRecord]
    unique: dict[str, dict[str, str]]
    event_ids: frozenset[str]


def empty_view() -> LedgerView:
    return LedgerView(0, ZERO_SHA256, {}, {field: {} for field in IDENTITY_FIELDS}, frozenset())


def _parse_event(encoded: bytes, authority: ec.EllipticCurvePublicKey) -> dict[str, Any]:
    if not encoded or len(encoded) > MAX_EVENT_BYTES or not encoded.endswith(b"\n"):
        raise LedgerError("event length or newline framing is invalid")
    try:
        event = json.loads(encoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LedgerError("event JSON is invalid") from exc
    _exact_mapping(event, EVENT_FIELDS, "event")
    if canonical_json(event) != encoded:
        raise LedgerError("event JSON is not canonical")
    if event["schema"] != SCHEMA or event["domain"] != DOMAIN:
        raise LedgerError("event schema/domain is invalid")
    if not isinstance(event["eventId"], str) or not UUID_RE.fullmatch(event["eventId"]):
        raise LedgerError("event ID is invalid")
    if type(event["sequence"]) is not int or not (1 <= event["sequence"] <= 0xFFFFFFFFFFFFFFFF):
        raise LedgerError("event sequence is invalid")
    _sha(event["previousLedgerHash"], "previous ledger hash")
    _sha(event["previousBoardEventHash"], "previous board event hash")
    if not isinstance(event["boardId"], str) or not BOARD_ID_RE.fullmatch(event["boardId"]):
        raise LedgerError("event board ID is invalid")
    if not isinstance(event["authorityKeyId"], str) or not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,64}", event["authorityKeyId"]
    ):
        raise LedgerError("authority key ID is invalid")
    # Authenticate the exact bytes before returning detailed binding or state
    # diagnostics for attacker-controlled content.
    _verify_signature(event, authority)
    from_state = _nullable_state(event["fromState"], "from state")
    to_state = _nullable_state(event["toState"], "to state")
    if to_state is None or to_state not in TRANSITIONS.get(from_state, set()):
        raise LedgerError("event state transition is invalid")
    event["binding"] = _validate_binding(
        event["binding"], to_state, event["boardId"], require_complete=False
    )
    reason = event["reasonCode"]
    if not isinstance(reason, str) or len(reason) > 96 or not re.fullmatch(r"[a-z0-9_.-]*", reason):
        raise LedgerError("event reason code is invalid")
    if to_state in {"Quarantined", "Scrapped"} and not reason:
        raise LedgerError("terminal exception transition requires a reason code")
    if to_state not in {"Quarantined", "Scrapped"} and reason:
        raise LedgerError("normal transition must not carry a reason code")
    return event


def apply_to_view(view: LedgerView, event: Mapping[str, object]) -> LedgerView:
    board_id = str(event["boardId"])
    prior = view.boards.get(board_id)
    from_state = event["fromState"]
    if event["sequence"] != view.sequence + 1 or event["previousLedgerHash"] != view.head_hash:
        raise LedgerError("event global chain is stale or discontinuous")
    if event["eventId"] in view.event_ids:
        raise LedgerError("event ID was already consumed")
    if prior is None:
        if from_state is not None or event["previousBoardEventHash"] != ZERO_SHA256:
            raise LedgerError("new board event has a prior board authority")
        merged: dict[str, Any] = {"boardId": board_id}
    else:
        if from_state != prior.state or event["previousBoardEventHash"] != prior.event_hash:
            raise LedgerError("event board chain is stale or discontinuous")
        merged = dict(prior.binding)
    supplied = event["binding"]
    assert isinstance(supplied, dict)
    for field, value in supplied.items():
        old = merged.get(field)
        if old is not None and old != value:
            raise LedgerError(f"immutable binding changed: {field}")
        merged[field] = value
    # Validate the merged authority as well as the event delta. Exception
    # transitions may omit bindings, but they never erase an existing value.
    _validate_binding(
        merged, str(event["toState"]), board_id, require_complete=True
    )

    unique = {field: dict(index) for field, index in view.unique.items()}
    for field in IDENTITY_FIELDS:
        value = merged.get(field)
        if value is None:
            continue
        owner = unique[field].get(value)
        if owner is not None and owner != board_id:
            raise LedgerError(f"global identity collision: {field}")
        unique[field][value] = board_id

    digest = event_hash(event)
    boards = dict(view.boards)
    boards[board_id] = BoardRecord(str(event["toState"]), merged, digest)
    return LedgerView(
        int(event["sequence"]), digest, boards, unique, view.event_ids | {str(event["eventId"])}
    )


def load_ledger(lines: Iterable[bytes], authority: ec.EllipticCurvePublicKey) -> LedgerView:
    view = empty_view()
    for line_number, encoded in enumerate(lines, 1):
        try:
            event = _parse_event(encoded, authority)
            view = apply_to_view(view, event)
        except LedgerError as exc:
            raise LedgerError(f"ledger line {line_number}: {exc}") from exc
    return view


def _secure_open(path: Path, flags: int, mode: int = 0o600) -> int:
    if path.is_symlink():
        raise LedgerError("ledger path must not be a symlink")
    descriptor = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), mode)
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        os.close(descriptor)
        raise LedgerError("ledger must be a private caller-owned regular file")
    return descriptor


def _lexical_path(path: Path) -> Path:
    absolute = Path(os.path.abspath(path))
    if absolute.is_symlink():
        raise LedgerError("ledger path must not be a symlink")
    # macOS exposes /var through the system-owned /private/var symlink. Resolve
    # the containing directory once, then retain the final entry name so a
    # caller-supplied ledger symlink can never be followed.
    return absolute.parent.resolve(strict=False) / absolute.name


def verify_path(path: Path, authority: ec.EllipticCurvePublicKey) -> LedgerView:
    path = _lexical_path(path)
    if not path.exists():
        return empty_view()
    descriptor = _secure_open(path, os.O_RDONLY)
    try:
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return load_ledger(stream, authority)
    finally:
        os.close(descriptor)


def append_event(path: Path, encoded: bytes, authority: ec.EllipticCurvePublicKey) -> LedgerView:
    path = _lexical_path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = _secure_open(path, os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        with os.fdopen(descriptor, "r+b", closefd=False) as stream:
            stream.seek(0)
            view = load_ledger(stream, authority)
            event = _parse_event(encoded, authority)
            next_view = apply_to_view(view, event)
            stream.seek(0, os.SEEK_END)
            start = stream.tell()
            stream.write(encoded)
            stream.flush()
            os.fsync(descriptor)
            stream.seek(start)
            if stream.read(len(encoded)) != encoded:
                raise LedgerError("ledger append readback mismatch")
            os.fsync(descriptor)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return next_view
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _summary(view: LedgerView) -> dict[str, object]:
    counts = {state: 0 for state in STATES}
    for record in view.boards.values():
        counts[record.state] += 1
    return {
        "schema": SCHEMA,
        "sequence": view.sequence,
        "headHash": view.head_hash,
        "boardCount": len(view.boards),
        "stateCounts": counts,
    }


def _read_private(path: Path, label: str, maximum: int = MAX_EVENT_BYTES) -> bytes:
    resolved = _lexical_path(path)
    descriptor = _secure_open(resolved, os.O_RDONLY)
    try:
        info = os.fstat(descriptor)
        if info.st_size <= 0 or info.st_size > maximum:
            raise LedgerError(f"{label} size is invalid")
        value = os.read(descriptor, info.st_size)
        if len(value) != info.st_size or os.read(descriptor, 1):
            raise LedgerError(f"{label} changed while reading")
        return value
    finally:
        os.close(descriptor)


def _write_fresh_private(path: Path, value: bytes) -> None:
    path = _lexical_path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = _secure_open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        if os.write(descriptor, value) != len(value):
            raise LedgerError("private output write was incomplete")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if _read_private(path, "private output", len(value)) != value:
        raise LedgerError("private output readback differs")


def prepare_signing_request(
    view: LedgerView,
    *,
    board_id: str,
    to_state: str,
    binding: object,
    reason_code: str,
    authority_key_id: str,
    event_id: str,
) -> dict[str, object]:
    if not BOARD_ID_RE.fullmatch(board_id):
        raise LedgerError("event board ID is invalid")
    prior = view.boards.get(board_id)
    from_state = prior.state if prior is not None else None
    if to_state not in TRANSITIONS.get(from_state, set()):
        raise LedgerError("event state transition is invalid")
    validated_binding = _validate_binding(
        binding, to_state, board_id, require_complete=False
    )
    if not UUID_RE.fullmatch(event_id):
        raise LedgerError("event ID is invalid")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", authority_key_id):
        raise LedgerError("authority key ID is invalid")
    if not re.fullmatch(r"[a-z0-9_.-]{0,96}", reason_code):
        raise LedgerError("event reason code is invalid")
    if (to_state in {"Quarantined", "Scrapped"}) != bool(reason_code):
        raise LedgerError("event reason code does not match terminal transition")
    unsigned: dict[str, object] = {
        "schema": SCHEMA,
        "domain": DOMAIN,
        "eventId": event_id,
        "sequence": view.sequence + 1,
        "previousLedgerHash": view.head_hash,
        "previousBoardEventHash": (
            prior.event_hash if prior is not None else ZERO_SHA256
        ),
        "boardId": board_id,
        "fromState": from_state,
        "toState": to_state,
        "binding": validated_binding,
        "reasonCode": reason_code,
        "authorityKeyId": authority_key_id,
    }
    preimage = event_preimage({**unsigned, "signatureHex": ""})
    return {
        "domain": SIGNING_REQUEST_DOMAIN,
        "schema": SIGNING_REQUEST_SCHEMA,
        "signaturePreimageSha256": _sha256(preimage),
        "unsignedEvent": unsigned,
    }


def assemble_signed_event(
    view: LedgerView,
    request_encoded: bytes,
    signature_encoded: bytes,
    authority: ec.EllipticCurvePublicKey,
) -> bytes:
    try:
        request = json.loads(request_encoded)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise LedgerError("signing request JSON is invalid") from exc
    _exact_mapping(request, SIGNING_REQUEST_FIELDS, "signing request")
    if canonical_json(request) != request_encoded:
        raise LedgerError("signing request JSON is not canonical")
    if (
        request["schema"] != SIGNING_REQUEST_SCHEMA
        or request["domain"] != SIGNING_REQUEST_DOMAIN
    ):
        raise LedgerError("signing request schema/domain is invalid")
    unsigned = request["unsignedEvent"]
    if not isinstance(unsigned, dict) or set(unsigned) != EVENT_FIELDS - {"signatureHex"}:
        raise LedgerError("unsigned event fields are not exact")
    preimage = event_preimage({**unsigned, "signatureHex": ""})
    if request["signaturePreimageSha256"] != _sha256(preimage):
        raise LedgerError("signing request preimage digest differs")
    if not re.fullmatch(rb"[0-9a-f]{128}\n?", signature_encoded):
        raise LedgerError("event signature must be canonical raw P-256 hex")
    event = {**unsigned, "signatureHex": signature_encoded.strip().decode("ascii")}
    encoded = canonical_json(event)
    parsed = _parse_event(encoded, authority)
    apply_to_view(view, parsed)
    return encoded


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--authority-public-key", required=True, type=Path)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("verify")
    apply_parser = subparsers.add_parser("apply")
    apply_parser.add_argument("--event", required=True, type=Path)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--board-id", required=True)
    prepare_parser.add_argument("--to-state", required=True, choices=STATES)
    prepare_parser.add_argument("--binding", required=True, type=Path)
    prepare_parser.add_argument("--reason-code", default="")
    prepare_parser.add_argument("--authority-key-id", required=True)
    prepare_parser.add_argument("--event-id")
    prepare_parser.add_argument("--output-request", required=True, type=Path)
    assemble_parser = subparsers.add_parser("assemble")
    assemble_parser.add_argument("--request", required=True, type=Path)
    assemble_parser.add_argument("--signature", required=True, type=Path)
    assemble_parser.add_argument("--output-event", required=True, type=Path)
    args = parser.parse_args()

    authority = _load_authority(args.authority_public_key)
    if args.command == "verify":
        view = verify_path(args.ledger, authority)
    elif args.command == "apply":
        encoded = args.event.read_bytes()
        view = append_event(args.ledger, encoded, authority)
    elif args.command == "prepare":
        view = verify_path(args.ledger, authority)
        try:
            binding = json.loads(_read_private(args.binding, "binding input"))
        except (UnicodeError, json.JSONDecodeError) as error:
            raise LedgerError(f"binding input JSON is invalid: {error}") from error
        request = prepare_signing_request(
            view,
            board_id=args.board_id,
            to_state=args.to_state,
            binding=binding,
            reason_code=args.reason_code,
            authority_key_id=args.authority_key_id,
            event_id=args.event_id or str(uuid.uuid4()),
        )
        _write_fresh_private(args.output_request, canonical_json(request))
    else:
        view = verify_path(args.ledger, authority)
        encoded = assemble_signed_event(
            view,
            _read_private(args.request, "signing request"),
            _read_private(args.signature, "event signature", 1024),
            authority,
        )
        _write_fresh_private(args.output_event, encoded)
    print(json.dumps(_summary(view), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
