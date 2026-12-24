#!/usr/bin/env python3
"""Project a board-signed receipt frame into the canonical host JSON record."""

from __future__ import annotations

import json
import hashlib
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from factory_ceremony_contract import P256_ORDER, RUNTIME_SECURITY_FIELDS
from ota_release_common import canonical_json


FRAME_MAGIC = b"RFR1"
FRAME_SCHEMA = 1
SIGNATURE_BYTES = 64
TBS_MAXIMUM_BYTES = 2048
SIGNATURE_DOMAIN = b"RangeLink-v2/post-lock-runtime-acceptance-v1"
BINDING_DOMAIN = "RangeLink-v2/runtime-receipt-frame-binding-v1"


class FactoryRuntimeReceiptFrameError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryRuntimeReceiptFrameError(message)


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            fail(f"runtime receipt contains duplicate key: {key}")
        result[key] = value
    return result


def _constant(value: str) -> None:
    fail(f"runtime receipt contains non-finite number: {value}")


def _hex(value: object, byte_length: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != byte_length * 2
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * (byte_length * 2)
    ):
        fail(f"{label} must be nonzero lowercase {byte_length}-byte hex")
    return value


def _uint(value: object, bits: int, label: str, *, nonzero: bool = False) -> int:
    if type(value) is not int or value < 0 or value >= 1 << bits:
        fail(f"{label} must be a plain uint{bits}")
    if nonzero and value == 0:
        fail(f"{label} must be nonzero")
    return value


TBS_KEYS = {
    "boardIdHex",
    "bootCounter",
    "bootNonceHex",
    "ceremonyIdHex",
    "challengeNonceHex",
    "hardwareSecureFloor",
    "hardwareSecurity",
    "observedAtUtc",
    "offlineHealthPassed",
    "persistentInstalledSoftwareVersion",
    "persistentMinimumSecureVersion",
    "receiptDomain",
    "releaseJsonSha256",
    "result",
    "runningImageSha256",
    "runningOtaState",
    "runningSecureVersion",
    "runtimeTranscriptSha256",
}


def verify_and_project_runtime_receipt_frame(
    frame: bytes, board_identity_public_key: ec.EllipticCurvePublicKey
) -> dict[str, object]:
    if (
        not isinstance(frame, bytes)
        or len(frame) < 8 + SIGNATURE_BYTES
        or len(frame) > 8 + TBS_MAXIMUM_BYTES + SIGNATURE_BYTES
        or frame[:4] != FRAME_MAGIC
        or int.from_bytes(frame[4:6], "big") != FRAME_SCHEMA
    ):
        fail("runtime receipt frame header/schema/size is invalid")
    tbs_length = int.from_bytes(frame[6:8], "big")
    if (
        tbs_length == 0
        or tbs_length > TBS_MAXIMUM_BYTES
        or len(frame) != 8 + tbs_length + SIGNATURE_BYTES
    ):
        fail("runtime receipt frame length binding is invalid")
    tbs = frame[8 : 8 + tbs_length]
    signature = frame[-SIGNATURE_BYTES:]
    if not tbs.endswith(b"\n"):
        fail("runtime receipt TBS must end in one canonical newline")
    try:
        receipt = json.loads(
            tbs,
            object_pairs_hook=_pairs,
            parse_constant=_constant,
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        fail(f"runtime receipt TBS is invalid JSON: {error}")
    if not isinstance(receipt, dict) or set(receipt) != TBS_KEYS:
        fail("runtime receipt TBS key allowlist mismatch")
    if canonical_json(receipt) != tbs:
        fail("runtime receipt TBS is not exact host canonical JSON")
    for name, size in (
        ("boardIdHex", 16),
        ("bootNonceHex", 32),
        ("ceremonyIdHex", 32),
        ("challengeNonceHex", 32),
        ("releaseJsonSha256", 32),
        ("runningImageSha256", 32),
        ("runtimeTranscriptSha256", 32),
    ):
        _hex(receipt[name], size, name)
    if receipt["bootNonceHex"] in {
        receipt["challengeNonceHex"],
        receipt["ceremonyIdHex"],
    }:
        fail("runtime boot nonce must be independent")
    floor = _uint(receipt["hardwareSecureFloor"], 32, "hardware floor", nonzero=True)
    running = _uint(receipt["runningSecureVersion"], 32, "running secure version", nonzero=True)
    persistent = _uint(
        receipt["persistentMinimumSecureVersion"],
        32,
        "persistent minimum secure version",
        nonzero=True,
    )
    if floor > 32 or floor != running or floor != persistent:
        fail("runtime receipt secure-version sources disagree")
    _uint(receipt["persistentInstalledSoftwareVersion"], 64, "installed software version", nonzero=True)
    _uint(receipt["bootCounter"], 64, "boot counter", nonzero=True)
    if (
        receipt["receiptDomain"] != SIGNATURE_DOMAIN.decode("ascii")
        or receipt["result"] != "passed"
        or receipt["runningOtaState"] != "VALID"
        or receipt["offlineHealthPassed"] is not True
    ):
        fail("runtime receipt state/result gate failed")
    hardware = receipt["hardwareSecurity"]
    if (
        not isinstance(hardware, dict)
        or set(hardware) != RUNTIME_SECURITY_FIELDS
        or any(value is not True for value in hardware.values())
    ):
        fail("runtime receipt hardware security is incomplete")
    observed = receipt["observedAtUtc"]
    if (
        not isinstance(observed, str)
        or len(observed) != 20
        or observed[4] != "-"
        or observed[7] != "-"
        or observed[10] != "T"
        or observed[13] != ":"
        or observed[16] != ":"
        or observed[19] != "Z"
    ):
        fail("runtime receipt UTC seconds are invalid")
    try:
        parsed = datetime.strptime(observed, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        fail("runtime receipt UTC seconds are out of range")
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != observed:
        fail("runtime receipt UTC seconds are noncanonical")
    if not isinstance(board_identity_public_key, ec.EllipticCurvePublicKey) or not isinstance(
        board_identity_public_key.curve, ec.SECP256R1
    ):
        fail("board identity public key must be P-256")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("runtime receipt signature must be raw canonical P-256 low-S")
    try:
        board_identity_public_key.verify(
            encode_dss_signature(r, s),
            SIGNATURE_DOMAIN + tbs,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("runtime receipt board identity signature verification failed")
    projected = dict(receipt)
    projected["boardSignatureHex"] = signature.hex()
    return projected


def verify_and_bind_runtime_receipt_frame(
    frame: bytes, board_identity_public_key: ec.EllipticCurvePublicKey
) -> dict[str, object]:
    """Return exact digests for the later factory-authority transcript event."""

    projected = verify_and_project_runtime_receipt_frame(
        frame, board_identity_public_key
    )
    return {
        "schema": 1,
        "domain": BINDING_DOMAIN,
        "boardRuntimeReceiptFrameSha256": hashlib.sha256(frame).hexdigest(),
        "boardRuntimeReceiptProjectionSha256": hashlib.sha256(
            canonical_json(projected)
        ).hexdigest(),
        "runtimeAcceptance": projected,
    }
