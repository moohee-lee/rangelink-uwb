#!/usr/bin/env python3
"""Fail-closed host client for the RangeLink Role-1 migration wire.

The initial and cutover paths start fresh TLS sessions with self-authenticated
LAN-2.0 maintenance records.  They never negotiate or consume the application
LAN minor/replay floor.  A sticky-maintenance reconnect starts with one
``migration.resume`` request and retains the board's exact
hello-result/snapshot/ready recovery response sequence.  Artifact delivery
then uses the raw R1OT v1 stream frozen by ``role1_migration_frames.cpp``.

Controller proof keys are accepted only as raw, private files outside the
repository. They are never logged or placed in the signed campaign plan. Python and
OpenSSL may retain implementation-internal copies, so zeroization is explicitly
best effort rather than a claim of process-wide secret erasure.

Every network-capable path requires a canonical signed campaign plan v3 and an
independently provisioned P-256 campaign-authority key plus its out-of-band SPKI
fingerprint.  Unsigned v1 plans and trust-on-first-use are intentionally absent.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import struct
import sys
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterator, Protocol

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from product_trust_anchor import (
    ProductTrustAnchorError,
    product_trust_anchor_from_certificate_bytes,
)
from validate_factory_bundle import BundleValidationError, validate_board_tls_profile


LAN_PORT = 51837
LAN_PROTOCOL_MAJOR = 2
LAN_PROTOCOL_MINOR = 0
LAN_MAXIMUM_JSON_BYTES = 65536
LAN_MESSAGE_LIFETIME_MS = 30_000
LAN_MAXIMUM_CLOCK_SKEW_MS = 120_000
LAN_MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP = 32

R1OT_VERSION = 1
R1OT_HEADER_BYTES = 16
R1OT_IMAGE_CHUNK = 1
R1OT_FINISH = 2
R1OT_MAXIMUM_CHUNK_BYTES = 2048
R1OT_MAXIMUM_IMAGE_BYTES = 3 * 1024 * 1024

SIGNED_MANIFEST_BYTES = 192
SIGNED_MANIFEST_TBS_BYTES = 128
CANONICAL_OTA0_ADDRESS = 0x00030000
CANONICAL_OTA1_ADDRESS = 0x00430000
CANONICAL_OTA_PARTITION_BYTES = 0x00400000
RANGELINK_PRODUCT_ID = bytes(
    (
        0x52, 0x4C, 0x32, 0x00, 0x45, 0x53, 0x50, 0x33,
        0x32, 0x57, 0x52, 0x56, 0x44, 0x57, 0x33, 0x4B,
    )
)
CAMPAIGN_PLAN_SIGNATURE_DOMAIN = (
    b"RangeLink-v2/role1-migration-campaign-plan-v3"
)
CAMPAIGN_PLAN_SIGNATURE_ALGORITHM = "ECDSA P-256 SHA-256 raw low-S"
CAMPAIGN_PLAN_MAXIMUM_VALIDITY_MS = 7 * 24 * 60 * 60 * 1000
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    16,
)
REPOSITORY_DIR = Path(__file__).resolve().parents[2]
CONTROLLER_PROOF_MARKER = "!" * 43
CONTROLLER_REQUEST_TRANSCRIPT_DOMAIN = (
    b"RangeLink-v2/controller-request-transcript-v1\x00"
)
CONTROLLER_CHALLENGE_PROOF_DOMAIN = (
    b"RangeLink-v2/controller-challenge-proof-v1\x00"
)
CONTROLLER_CHALLENGE_MODE = 1

PLAN_KEYS = frozenset(
    {
        "schema",
        "signatureAlgorithm",
        "signatureDomain",
        "signatureHex",
        "tbs",
    }
)

PLAN_TBS_KEYS = frozenset(
    {
        "boardCertificateSha256",
        "boardCertificateSpkiSha256",
        "boardEpoch",
        "boardId",
        "campaignOperationId",
        "campaignAuthoritySpkiSha256",
        "credentialEpoch",
        "credentialGeneration",
        "credentialKeyId",
        "imageBytes",
        "imageSha256",
        "cutoverManifestSha256",
        "minimumBoardSequence",
        "notAfterMs",
        "notBeforeMs",
        "nextRequestSequence",
        "pairingCredentialId",
        "controllerProofKeySha256",
        "productCaSha256",
        "productCaSpkiSha256",
        "protocolVersion",
        "schema",
        "signedManifestSha256",
    }
)

ENVELOPE_KEYS = frozenset(
    {
        "protocol",
        "type",
        "messageId",
        "correlationId",
        "boardId",
        "pairingCredentialId",
        "keyId",
        "epoch",
        "sequence",
        "sessionNonce",
        "sentAtMs",
        "expiresAtMs",
        "payload",
    }
)


class Role1MigrationClientError(RuntimeError):
    """A local, TLS-identity, or migration-wire failure."""


class UncertainWriteError(Role1MigrationClientError):
    """TLS may have accepted a non-retryable prefix of one exact frame."""


class _StreamLike(Protocol):
    def recv(self, size: int) -> bytes: ...

    def send(self, value: bytes | bytearray | memoryview) -> int: ...


def fail(message: str) -> None:
    raise Role1MigrationClientError(message)


def _wipe(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            fail(f"JSON contains duplicate key: {key}")
        output[key] = value
    return output


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _ordered_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _decode_id(value: object, label: str) -> bytes:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]{22}", value) is None:
        fail(f"{label} must be canonical 22-character base64url")
    try:
        decoded = base64.urlsafe_b64decode(value + "==")
    except (TypeError, ValueError) as error:
        fail(f"{label} is invalid: {error}")
    if len(decoded) != 16 or not any(decoded):
        fail(f"{label} must decode to nonzero 16 bytes")
    if _base64url(decoded) != value:
        fail(f"{label} is not canonical base64url")
    return decoded


def _base64url(value: bytes | bytearray) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decimal_text(value: object, bits: int, label: str, *, zero: bool = False) -> int:
    pattern = r"0|[1-9][0-9]{0,19}" if zero else r"[1-9][0-9]{0,19}"
    if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
        qualifier = "nonnegative" if zero else "nonzero"
        fail(f"{label} must be canonical {qualifier} decimal text")
    parsed = int(value, 10)
    if parsed > (1 << bits) - 1:
        fail(f"{label} exceeds uint{bits}")
    return parsed


def _sha256_hex(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        fail(f"{label} must be lowercase SHA-256 hex")
    if value == "0" * 64:
        fail(f"{label} must be nonzero")
    return value


def _uuid_text(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        value,
    ) is None:
        fail(f"{label} must be a lowercase canonical UUID")
    try:
        parsed = uuid.UUID(value)
    except ValueError as error:
        fail(f"{label} is invalid: {error}")
    if parsed.int == 0 or str(parsed) != value:
        fail(f"{label} must be a nonzero canonical UUID")
    return value


@dataclass(frozen=True)
class MigrationPlan:
    board_id: bytes
    board_id_text: str
    pairing_credential_id: bytes
    pairing_credential_id_text: str
    board_epoch: int
    credential_epoch: int
    credential_generation: int
    credential_key_id: int
    controller_proof_key_sha256: bytes
    campaign_operation_id: str
    next_request_sequence: int
    minimum_board_sequence: int
    signed_manifest_sha256: str
    image_sha256: str
    image_bytes: int
    product_ca_sha256: str
    product_ca_spki_sha256: str
    board_certificate_sha256: str
    board_certificate_spki_sha256: str
    campaign_authority_spki_sha256: str
    not_before_ms: int
    not_after_ms: int
    cutover_manifest_sha256: str | None
    authorization: "CampaignPlanAuthorization | None" = None


@dataclass(frozen=True)
class CampaignPlanAuthorization:
    encoded_plan_sha256: bytes
    tbs_sha256: bytes
    signer_spki_sha256: str
    signature: bytes


def _migration_plan_tbs(plan: MigrationPlan) -> dict[str, object]:
    return {
        "boardCertificateSha256": plan.board_certificate_sha256,
        "boardCertificateSpkiSha256": plan.board_certificate_spki_sha256,
        "boardEpoch": str(plan.board_epoch),
        "boardId": plan.board_id_text,
        "campaignAuthoritySpkiSha256": plan.campaign_authority_spki_sha256,
        "campaignOperationId": plan.campaign_operation_id,
        "credentialEpoch": str(plan.credential_epoch),
        "credentialGeneration": str(plan.credential_generation),
        "credentialKeyId": str(plan.credential_key_id),
        "cutoverManifestSha256": plan.cutover_manifest_sha256,
        "imageBytes": str(plan.image_bytes),
        "imageSha256": plan.image_sha256,
        "minimumBoardSequence": str(plan.minimum_board_sequence),
        "nextRequestSequence": str(plan.next_request_sequence),
        "notAfterMs": str(plan.not_after_ms),
        "notBeforeMs": str(plan.not_before_ms),
        "pairingCredentialId": plan.pairing_credential_id_text,
        "controllerProofKeySha256": plan.controller_proof_key_sha256.hex(),
        "productCaSha256": plan.product_ca_sha256,
        "productCaSpkiSha256": plan.product_ca_spki_sha256,
        "protocolVersion": LAN_PROTOCOL_MAJOR,
        "schema": 3,
        "signedManifestSha256": plan.signed_manifest_sha256,
    }


@dataclass(frozen=True)
class ValidatedMigration:
    plan: MigrationPlan
    signed_manifest: bytes
    image: bytes
    product_ca: x509.Certificate
    canonical_signed_plan: bytes


@dataclass(frozen=True)
class SessionFreshness:
    session_nonce: bytes
    request_message_id: str
    attempt_operation_id: str


@dataclass(frozen=True)
class MigrationOutcome:
    completion_provenance: str
    expected_image_bytes: int
    received_image_bytes: int
    transfer_required: bool


@dataclass(frozen=True)
class CutoverOutcome:
    status: str


def _public_key_spki_sha256(public_key: ec.EllipticCurvePublicKey) -> str:
    encoded = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(encoded).hexdigest()


def _trusted_datetime_ms(value: datetime | None) -> int:
    selected = datetime.now(UTC) if value is None else value
    if not isinstance(selected, datetime) or selected.tzinfo is None:
        fail("trusted campaign validation time must be timezone-aware")
    offset = selected.utcoffset()
    if offset is None:
        fail("trusted campaign validation time must have a UTC offset")
    try:
        milliseconds = int(selected.timestamp() * 1000)
    except (OverflowError, OSError, ValueError) as error:
        fail(f"trusted campaign validation time is invalid: {error}")
    if milliseconds <= 0 or milliseconds > 0xFFFFFFFFFFFFFFFF:
        fail("trusted campaign validation time is outside uint64 milliseconds")
    return milliseconds


def _verify_campaign_plan_signature(
    public_key: ec.EllipticCurvePublicKey,
    tbs: dict[str, object],
    signature_hex: object,
) -> bytes:
    if (
        not isinstance(signature_hex, str)
        or re.fullmatch(r"[0-9a-f]{128}", signature_hex) is None
    ):
        fail("campaign plan signature must be 64 raw bytes in lowercase hex")
    signature = bytes.fromhex(signature_hex)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("campaign plan signature must be canonical raw P-256 low-S")
    try:
        public_key.verify(
            encode_dss_signature(r, s),
            CAMPAIGN_PLAN_SIGNATURE_DOMAIN + b"\x00" + _canonical_json(tbs),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("campaign plan signature verification failed")
    return signature


def load_migration_plan_bytes(
    encoded: bytes,
    campaign_authority_public_key: ec.EllipticCurvePublicKey,
    expected_campaign_authority_spki_sha256: str,
    *,
    trusted_now: datetime | None = None,
) -> MigrationPlan:
    if not isinstance(
        campaign_authority_public_key, ec.EllipticCurvePublicKey
    ) or not isinstance(campaign_authority_public_key.curve, ec.SECP256R1):
        fail("trusted campaign-authority public key must be ECDSA P-256")
    expected_signer = _sha256_hex(
        expected_campaign_authority_spki_sha256,
        "expected campaign-authority SPKI SHA-256",
    )
    actual_signer = _public_key_spki_sha256(campaign_authority_public_key)
    if not hmac.compare_digest(actual_signer, expected_signer):
        fail("trusted campaign-authority public key SPKI fingerprint mismatch")
    try:
        value = json.loads(
            encoded,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda item: fail(
                f"campaign plan contains non-finite number: {item}"
            ),
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        fail(f"campaign plan is invalid JSON: {error}")
    if not isinstance(value, dict) or frozenset(value) != PLAN_KEYS:
        fail("campaign plan key allowlist mismatch")
    if _canonical_json(value) != encoded:
        fail("campaign plan must be canonical sorted-key JSON")
    if type(value.get("schema")) is not int or value.get("schema") != 3:
        fail("campaign plan schema must be plain integer 3")
    if (
        value.get("signatureAlgorithm") != CAMPAIGN_PLAN_SIGNATURE_ALGORITHM
        or value.get("signatureDomain")
        != CAMPAIGN_PLAN_SIGNATURE_DOMAIN.decode("ascii")
    ):
        fail("campaign plan signature policy is invalid")
    tbs = value.get("tbs")
    if not isinstance(tbs, dict) or frozenset(tbs) != PLAN_TBS_KEYS:
        fail("campaign plan TBS key allowlist mismatch")
    if type(tbs.get("schema")) is not int or tbs.get("schema") != 3:
        fail("campaign plan TBS schema must be plain integer 3")
    if (
        type(tbs.get("protocolVersion")) is not int
        or tbs.get("protocolVersion") != LAN_PROTOCOL_MAJOR
    ):
        fail("campaign plan protocolVersion must be plain integer 2")

    signer = _sha256_hex(
        tbs.get("campaignAuthoritySpkiSha256"),
        "campaignAuthoritySpkiSha256",
    )
    if not hmac.compare_digest(signer, actual_signer):
        fail("campaign plan signer SPKI binding mismatch")
    not_before_ms = _decimal_text(
        tbs.get("notBeforeMs"), 64, "notBeforeMs"
    )
    not_after_ms = _decimal_text(tbs.get("notAfterMs"), 64, "notAfterMs")
    if (
        not_after_ms <= not_before_ms
        or not_after_ms - not_before_ms > CAMPAIGN_PLAN_MAXIMUM_VALIDITY_MS
    ):
        fail("campaign plan validity window is invalid or exceeds seven days")
    now_ms = _trusted_datetime_ms(trusted_now)
    if now_ms < not_before_ms:
        fail("campaign plan is not yet valid")
    if now_ms > not_after_ms:
        fail("campaign plan has expired")

    signature = _verify_campaign_plan_signature(
        campaign_authority_public_key, tbs, value.get("signatureHex")
    )

    board_text = tbs.get("boardId")
    credential_text = tbs.get("pairingCredentialId")
    board_id = _decode_id(board_text, "boardId")
    credential_id = _decode_id(credential_text, "pairingCredentialId")
    if hmac.compare_digest(board_id, credential_id):
        fail("boardId and pairingCredentialId must be independent")
    board_epoch = _decimal_text(tbs.get("boardEpoch"), 64, "boardEpoch")
    credential_epoch = _decimal_text(
        tbs.get("credentialEpoch"), 64, "credentialEpoch"
    )
    if board_epoch != credential_epoch:
        fail("current LAN v2 pairing epoch must equal boardEpoch")
    next_request_sequence = _decimal_text(
        tbs.get("nextRequestSequence"), 64, "nextRequestSequence"
    )
    if next_request_sequence == 0 or next_request_sequence >= 0xFFFFFFFFFFFFFFFD:
        fail("nextRequestSequence is zero or cannot leave a usable maintenance cursor")
    image_bytes = _decimal_text(tbs.get("imageBytes"), 32, "imageBytes")
    if image_bytes > R1OT_MAXIMUM_IMAGE_BYTES:
        fail("imageBytes exceeds the Role-1 migration limit")
    assert isinstance(board_text, str)
    assert isinstance(credential_text, str)
    return MigrationPlan(
        board_id=board_id,
        board_id_text=board_text,
        pairing_credential_id=credential_id,
        pairing_credential_id_text=credential_text,
        board_epoch=board_epoch,
        credential_epoch=credential_epoch,
        credential_generation=_decimal_text(
            tbs.get("credentialGeneration"), 64, "credentialGeneration"
        ),
        credential_key_id=_decimal_text(
            tbs.get("credentialKeyId"), 32, "credentialKeyId"
        ),
        controller_proof_key_sha256=bytes.fromhex(
            _sha256_hex(
                tbs.get("controllerProofKeySha256"),
                "controllerProofKeySha256",
            )
        ),
        campaign_operation_id=_uuid_text(
            tbs.get("campaignOperationId"), "campaignOperationId"
        ),
        next_request_sequence=next_request_sequence,
        minimum_board_sequence=_decimal_text(
            tbs.get("minimumBoardSequence"), 64, "minimumBoardSequence"
        ),
        signed_manifest_sha256=_sha256_hex(
            tbs.get("signedManifestSha256"), "signedManifestSha256"
        ),
        image_sha256=_sha256_hex(tbs.get("imageSha256"), "imageSha256"),
        image_bytes=image_bytes,
        product_ca_sha256=_sha256_hex(
            tbs.get("productCaSha256"), "productCaSha256"
        ),
        product_ca_spki_sha256=_sha256_hex(
            tbs.get("productCaSpkiSha256"), "productCaSpkiSha256"
        ),
        board_certificate_sha256=_sha256_hex(
            tbs.get("boardCertificateSha256"), "boardCertificateSha256"
        ),
        board_certificate_spki_sha256=_sha256_hex(
            tbs.get("boardCertificateSpkiSha256"),
            "boardCertificateSpkiSha256",
        ),
        campaign_authority_spki_sha256=signer,
        not_before_ms=not_before_ms,
        not_after_ms=not_after_ms,
        cutover_manifest_sha256=(
            None
            if tbs.get("cutoverManifestSha256") is None
            else _sha256_hex(
                tbs.get("cutoverManifestSha256"),
                "cutoverManifestSha256",
            )
        ),
        authorization=CampaignPlanAuthorization(
            encoded_plan_sha256=hashlib.sha256(encoded).digest(),
            tbs_sha256=hashlib.sha256(_canonical_json(tbs)).digest(),
            signer_spki_sha256=actual_signer,
            signature=signature,
        ),
    )


def _read_regular(path: Path, label: str, maximum: int) -> bytes:
    if maximum <= 0 or not hasattr(os, "O_NOFOLLOW"):
        fail(f"host cannot safely read {label}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path.expanduser(), flags)
    except OSError as error:
        fail(f"{label} cannot be securely opened: {error.strerror}")
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size <= 0
            or before.st_size > maximum
        ):
            fail(f"{label} is not a bounded regular file")
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            descriptor = -1
            value = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
        for field in (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        ):
            if getattr(before, field) != getattr(after, field):
                fail(f"{label} changed while being read")
        if len(value) != before.st_size or len(value) > maximum:
            fail(f"{label} changed length while being read")
        return value
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _load_trusted_campaign_authority_public_key(
    path: Path,
    expected_spki_sha256: str,
) -> ec.EllipticCurvePublicKey:
    """Load an independently provisioned, immutable-enough trust anchor file."""

    expected = _sha256_hex(
        expected_spki_sha256,
        "expected campaign-authority SPKI SHA-256",
    )
    if not hasattr(os, "O_NOFOLLOW"):
        fail("host cannot safely open the trusted campaign-authority key")
    requested = path.expanduser()
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(requested, flags)
    except OSError as error:
        fail(
            "trusted campaign-authority public key cannot be securely opened: "
            f"{error.strerror}"
        )
    encoded = b""
    try:
        before = os.fstat(descriptor)
        mode = stat.S_IMODE(before.st_mode)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size <= 0
            or before.st_size > 16 * 1024
            or before.st_uid not in {0, os.getuid()}
            or mode & 0o022
            or before.st_nlink != 1
        ):
            fail(
                "trusted campaign-authority public key must be a bounded, "
                "single-link, root/current-user-owned regular file that is "
                "not group/other writable"
            )
        try:
            resolved = requested.resolve(strict=True)
            named = resolved.stat()
            repository = REPOSITORY_DIR.resolve(strict=True)
        except OSError as error:
            fail(
                "trusted campaign-authority public key changed while opening: "
                f"{error.strerror}"
            )
        if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino):
            fail("trusted campaign-authority public key changed while opening")
        if resolved == repository or resolved.is_relative_to(repository):
            fail(
                "trusted campaign-authority public key must be provisioned "
                "outside the Git repository"
            )
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            descriptor = -1
            encoded = stream.read(16 * 1024 + 1)
            after = os.fstat(stream.fileno())
        for field in (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        ):
            if getattr(before, field) != getattr(after, field):
                fail("trusted campaign-authority public key changed while being read")
        if len(encoded) != before.st_size or len(encoded) > 16 * 1024:
            fail("trusted campaign-authority public key changed length while being read")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    try:
        public_key = serialization.load_pem_public_key(encoded)
    except (TypeError, ValueError) as error:
        fail(f"trusted campaign-authority public key is invalid: {error}")
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        fail("trusted campaign-authority public key must be ECDSA P-256")
    canonical_pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not hmac.compare_digest(encoded, canonical_pem):
        fail("trusted campaign-authority public key must use canonical PEM SPKI")
    actual = _public_key_spki_sha256(public_key)
    if not hmac.compare_digest(actual, expected):
        fail("trusted campaign-authority public key SPKI fingerprint mismatch")
    return public_key


def _read_controller_proof_key(path: Path) -> bytearray:
    if not hasattr(os, "O_NOFOLLOW"):
        fail("host cannot safely open the controller proof key")
    requested = path.expanduser()
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(requested, flags)
    except OSError as error:
        fail(f"controller proof key cannot be securely opened: {error.strerror}")
    proof_key = bytearray(32)
    extra = bytearray(1)
    stream = None
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size != 32
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) & 0o077
        ):
            fail(
                "controller proof key must be an exact 32-byte current-user-owned "
                "regular file with mode 600 or stricter"
            )
        try:
            resolved = requested.resolve(strict=True)
            named = resolved.stat()
            repository = REPOSITORY_DIR.resolve(strict=True)
        except OSError as error:
            fail(f"controller proof key changed while opening: {error.strerror}")
        if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino):
            fail("controller proof key changed while opening")
        if resolved == repository or resolved.is_relative_to(repository):
            fail("controller proof key must be stored outside the Git repository")
        stream = os.fdopen(descriptor, "rb", buffering=0)
        descriptor = -1
        if stream.readinto(proof_key) != 32 or stream.readinto(extra) != 0:
            fail("controller proof key changed while being read")
        after = os.fstat(stream.fileno())
        for field in (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        ):
            if getattr(before, field) != getattr(after, field):
                fail("controller proof key changed while being read")
        if not any(proof_key):
            fail("controller proof key must be exactly 32 nonzero raw bytes")
        return proof_key
    except BaseException:
        _wipe(proof_key)
        raise
    finally:
        extra[0] = 0
        if stream is not None:
            stream.close()
        elif descriptor >= 0:
            os.close(descriptor)


@contextmanager
def controller_proof_key_buffer(path: Path) -> Iterator[bytearray]:
    proof_key = _read_controller_proof_key(path)
    try:
        yield proof_key
    finally:
        _wipe(proof_key)


def validate_controller_proof_key(
    plan: MigrationPlan, proof_key: bytearray
) -> None:
    if len(proof_key) != 32 or not any(proof_key):
        fail("controller proof key must be exactly 32 nonzero raw bytes")
    if not hmac.compare_digest(
        hashlib.sha256(proof_key).digest(),
        plan.controller_proof_key_sha256,
    ):
        fail("controller proof key does not match the signed campaign plan")


def _validate_manifest_and_image(
    plan: MigrationPlan, signed_manifest: bytes, image: bytes
) -> None:
    if len(signed_manifest) != SIGNED_MANIFEST_BYTES:
        fail("signed manifest must be the exact 192-byte schema-v2 encoding")
    if (
        signed_manifest[:4] != b"RLO2"
        or struct.unpack_from(">H", signed_manifest, 4)[0] != 2
        or struct.unpack_from(">H", signed_manifest, 6)[0]
        != SIGNED_MANIFEST_BYTES
        or any(signed_manifest[8:24])
        or signed_manifest[24:40] != RANGELINK_PRODUCT_ID
        or signed_manifest[53] != 1
        or signed_manifest[54] != 2
        or signed_manifest[55] != 0
        or any(signed_manifest[120:SIGNED_MANIFEST_TBS_BYTES])
    ):
        fail("signed manifest is not the canonical production V5 rescue-migrator profile")
    target_partition = signed_manifest[52]
    software_version = struct.unpack_from(">Q", signed_manifest, 40)[0]
    secure_version = struct.unpack_from(">I", signed_manifest, 48)[0]
    target_address, target_size = struct.unpack_from(">II", signed_manifest, 56)
    image_size, verified_length = struct.unpack_from(">II", signed_manifest, 64)
    reader_abi, writer_schema = struct.unpack_from(">HH", signed_manifest, 104)
    readable_mask = struct.unpack_from(">I", signed_manifest, 108)[0]
    journal_abi, authority_abi = struct.unpack_from(">HH", signed_manifest, 112)
    feature_mask = struct.unpack_from(">I", signed_manifest, 116)[0]
    if (
        target_partition not in (0, 1)
        or software_version == 0
        or secure_version == 0
        or target_address
        != (
            CANONICAL_OTA0_ADDRESS
            if target_partition == 0
            else CANONICAL_OTA1_ADDRESS
        )
        or target_size != CANONICAL_OTA_PARTITION_BYTES
        or image_size == 0
        or image_size > target_size
        or image_size != verified_length
        or image_size > R1OT_MAXIMUM_IMAGE_BYTES
        or reader_abi != 5
        or writer_schema != 4
        or readable_mask != ((1 << 3) | (1 << 4) | (1 << 5))
        or journal_abi != 1
        or authority_abi != 1
        or feature_mask != 0
        or not any(signed_manifest[SIGNED_MANIFEST_TBS_BYTES:])
    ):
        fail("signed manifest fields violate the frozen Role-1 migration contract")
    if len(image) != image_size or len(image) != plan.image_bytes:
        fail("image length does not match the campaign and signed manifest")
    manifest_digest = hashlib.sha256(signed_manifest).hexdigest()
    image_digest = hashlib.sha256(image).digest()
    if not hmac.compare_digest(manifest_digest, plan.signed_manifest_sha256):
        fail("signed manifest digest does not match the campaign plan")
    if not hmac.compare_digest(image_digest.hex(), plan.image_sha256):
        fail("image digest does not match the campaign plan")
    if not hmac.compare_digest(image_digest, signed_manifest[72:104]):
        fail("image digest does not match the signed manifest")


def _validate_operational_manifest(signed_manifest: bytes) -> None:
    """Mirror the firmware's canonical V5Operational manifest profile.

    The board remains the signature-verification authority.  The host has no
    OTA release public key in this campaign input, so this check deliberately
    proves only exact schema-v2 encoding and the frozen role-3 capability
    profile; it never claims that a nonzero signature was cryptographically
    verified locally.
    """

    if len(signed_manifest) != SIGNED_MANIFEST_BYTES:
        fail(
            "signed operational manifest must be the exact 192-byte "
            "schema-v2 encoding"
        )
    if (
        signed_manifest[:4] != b"RLO2"
        or struct.unpack_from(">H", signed_manifest, 4)[0] != 2
        or struct.unpack_from(">H", signed_manifest, 6)[0]
        != SIGNED_MANIFEST_BYTES
        or any(signed_manifest[8:24])
        or signed_manifest[24:40] != RANGELINK_PRODUCT_ID
        or signed_manifest[53] != 1
        or signed_manifest[54] != 3
        or signed_manifest[55] != 0
        or any(signed_manifest[120:SIGNED_MANIFEST_TBS_BYTES])
    ):
        fail(
            "signed operational manifest is not the canonical production "
            "V5Operational profile"
        )
    target_partition = signed_manifest[52]
    software_version = struct.unpack_from(">Q", signed_manifest, 40)[0]
    secure_version = struct.unpack_from(">I", signed_manifest, 48)[0]
    target_address, target_size = struct.unpack_from(">II", signed_manifest, 56)
    image_size, verified_length = struct.unpack_from(">II", signed_manifest, 64)
    image_digest = signed_manifest[72:104]
    reader_abi, writer_schema = struct.unpack_from(">HH", signed_manifest, 104)
    readable_mask = struct.unpack_from(">I", signed_manifest, 108)[0]
    journal_abi, authority_abi = struct.unpack_from(">HH", signed_manifest, 112)
    feature_mask = struct.unpack_from(">I", signed_manifest, 116)[0]
    if (
        target_partition != 0
        or software_version == 0
        or secure_version == 0
        or target_address != CANONICAL_OTA0_ADDRESS
        or target_size != CANONICAL_OTA_PARTITION_BYTES
        or image_size == 0
        or image_size > target_size
        or image_size != verified_length
        or not any(image_digest)
        or reader_abi != 5
        or writer_schema != 5
        or readable_mask != ((1 << 4) | (1 << 5))
        or journal_abi != 1
        or authority_abi != 1
        or feature_mask != 0
        or not any(signed_manifest[SIGNED_MANIFEST_TBS_BYTES:])
    ):
        fail(
            "signed operational manifest fields violate the frozen "
            "V5Operational contract"
        )


def load_validated_operational_manifest(path: Path) -> bytes:
    signed_manifest = _read_regular(
        path, "signed operational manifest", SIGNED_MANIFEST_BYTES
    )
    _validate_operational_manifest(signed_manifest)
    return signed_manifest


def _require_authorized_campaign_plan(
    plan: MigrationPlan,
    now_ms: int,
    *,
    signed_operational_manifest: bytes | None = None,
) -> None:
    authorization = plan.authorization
    if (
        type(now_ms) is not int
        or now_ms <= 0
        or now_ms > 0xFFFFFFFFFFFFFFFF
        or authorization is None
        or len(authorization.encoded_plan_sha256) != 32
        or not any(authorization.encoded_plan_sha256)
        or len(authorization.tbs_sha256) != 32
        or not hmac.compare_digest(
            authorization.tbs_sha256,
            hashlib.sha256(_canonical_json(_migration_plan_tbs(plan))).digest(),
        )
        or len(authorization.signature) != 64
        or not any(authorization.signature)
        or not hmac.compare_digest(
            authorization.signer_spki_sha256,
            plan.campaign_authority_spki_sha256,
        )
        or now_ms < plan.not_before_ms
        or now_ms > plan.not_after_ms
    ):
        fail("a currently valid signed campaign plan v3 is required")
    r = int.from_bytes(authorization.signature[:32], "big")
    s = int.from_bytes(authorization.signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("signed campaign authorization is not canonical low-S P-256")
    if signed_operational_manifest is not None:
        _validate_operational_manifest(signed_operational_manifest)
        if plan.cutover_manifest_sha256 is None or not hmac.compare_digest(
            hashlib.sha256(signed_operational_manifest).hexdigest(),
            plan.cutover_manifest_sha256,
        ):
            fail("cutover manifest digest does not match the signed campaign plan")


def _validate_product_ca_binding(
    plan: MigrationPlan,
    product_ca: x509.Certificate,
) -> None:
    if not isinstance(product_ca, x509.Certificate):
        fail("product CA must be a parsed X.509 certificate")
    try:
        anchor = product_trust_anchor_from_certificate_bytes(
            product_ca.public_bytes(serialization.Encoding.DER)
        )
    except (ProductTrustAnchorError, TypeError, ValueError) as error:
        fail(f"product CA rejected: {error}")
    if (
        not hmac.compare_digest(anchor.certificate_sha256, plan.product_ca_sha256)
        or not hmac.compare_digest(
            anchor.spki_sha256, plan.product_ca_spki_sha256
        )
    ):
        fail("product CA certificate or SPKI does not match the campaign plan")


def _trusted_datetime_from_ms(now_ms: int) -> datetime:
    if type(now_ms) is not int or not 1 <= now_ms <= 0xFFFFFFFFFFFFFFFF:
        fail("trusted campaign validation time is outside uint64 milliseconds")
    try:
        return datetime.fromtimestamp(now_ms / 1000, UTC)
    except (OverflowError, OSError, ValueError) as error:
        fail(f"trusted campaign validation time is invalid: {error}")


def _revalidate_migration_trust(
    migration: ValidatedMigration,
    campaign_authority_public_key: ec.EllipticCurvePublicKey,
    expected_campaign_authority_spki_sha256: str,
    now_ms: int,
    *,
    signed_operational_manifest: bytes | None = None,
) -> None:
    """Re-establish signed campaign and artifact trust at an action boundary."""

    if (
        not isinstance(migration, ValidatedMigration)
        or type(migration.canonical_signed_plan) is not bytes
        or not 1 <= len(migration.canonical_signed_plan) <= 16 * 1024
        or type(migration.signed_manifest) is not bytes
        or type(migration.image) is not bytes
        or (
            signed_operational_manifest is not None
            and type(signed_operational_manifest) is not bytes
        )
    ):
        fail("validated migration has invalid immutable input types")
    verified_plan = load_migration_plan_bytes(
        migration.canonical_signed_plan,
        campaign_authority_public_key,
        expected_campaign_authority_spki_sha256,
        trusted_now=_trusted_datetime_from_ms(now_ms),
    )
    if verified_plan != migration.plan:
        fail("in-memory migration plan differs from its verified signed encoding")
    _validate_product_ca_binding(verified_plan, migration.product_ca)
    _validate_manifest_and_image(
        verified_plan,
        migration.signed_manifest,
        migration.image,
    )
    _require_authorized_campaign_plan(
        verified_plan,
        now_ms,
        signed_operational_manifest=signed_operational_manifest,
    )


def load_validated_migration(
    plan_path: Path,
    signed_manifest_path: Path,
    image_path: Path,
    product_ca_path: Path,
    campaign_authority_public_key: ec.EllipticCurvePublicKey,
    expected_campaign_authority_spki_sha256: str,
    *,
    trusted_now: datetime | None = None,
) -> ValidatedMigration:
    canonical_signed_plan = _read_regular(plan_path, "campaign plan", 16 * 1024)
    plan = load_migration_plan_bytes(
        canonical_signed_plan,
        campaign_authority_public_key,
        expected_campaign_authority_spki_sha256,
        trusted_now=trusted_now,
    )
    signed_manifest = _read_regular(
        signed_manifest_path, "signed manifest", SIGNED_MANIFEST_BYTES
    )
    image = _read_regular(image_path, "migration image", R1OT_MAXIMUM_IMAGE_BYTES)
    ca_encoded = _read_regular(product_ca_path, "product CA certificate", 4096)
    try:
        anchor = product_trust_anchor_from_certificate_bytes(ca_encoded)
        product_ca = x509.load_der_x509_certificate(anchor.certificate_der)
    except (ProductTrustAnchorError, ValueError) as error:
        fail(f"product CA rejected: {error}")
    if (
        not hmac.compare_digest(anchor.certificate_sha256, plan.product_ca_sha256)
        or not hmac.compare_digest(anchor.spki_sha256, plan.product_ca_spki_sha256)
    ):
        fail("product CA certificate or SPKI does not match the campaign plan")
    _validate_manifest_and_image(plan, signed_manifest, image)
    return ValidatedMigration(
        plan,
        signed_manifest,
        image,
        product_ca,
        canonical_signed_plan,
    )


def validate_tls_peer(
    peer_der: bytes,
    product_ca: x509.Certificate,
    plan: MigrationPlan,
    now: datetime,
) -> None:
    try:
        peer = x509.load_der_x509_certificate(peer_der)
        validate_board_tls_profile(
            peer, product_ca, f"urn:uwb-board:{plan.board_id_text}"
        )
    except (ValueError, BundleValidationError) as error:
        fail(f"TLS board certificate profile rejected: {error}")
    if now.tzinfo is None:
        fail("trusted certificate time must be timezone-aware")
    current = now.astimezone(UTC)
    if not (
        product_ca.not_valid_before_utc <= current < product_ca.not_valid_after_utc
        and peer.not_valid_before_utc <= current < peer.not_valid_after_utc
    ):
        fail("trusted wall clock is outside product CA or board certificate validity")
    leaf_spki = peer.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not hmac.compare_digest(
        hashlib.sha256(peer_der).hexdigest(),
        plan.board_certificate_sha256,
    ):
        fail("TLS board certificate leaf continuity check failed")
    if not hmac.compare_digest(
        hashlib.sha256(leaf_spki).hexdigest(),
        plan.board_certificate_spki_sha256,
    ):
        fail("TLS board certificate SPKI continuity check failed")


def _tls_context(product_ca: x509.Certificate) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False
    context.load_verify_locations(
        cadata=product_ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
    )
    return context


def encode_r1ot_frame(frame_type: int, sequence: int, payload: bytes) -> bytes:
    if (
        frame_type not in (R1OT_IMAGE_CHUNK, R1OT_FINISH)
        or type(sequence) is not int
        or sequence < 0
        or sequence > 0xFFFFFFFF
        or len(payload) > R1OT_MAXIMUM_CHUNK_BYTES
        or (frame_type == R1OT_IMAGE_CHUNK and len(payload) == 0)
        or (frame_type == R1OT_FINISH and len(payload) != 0)
    ):
        fail("R1OT frame arguments violate the frozen wire contract")
    header = bytearray(R1OT_HEADER_BYTES)
    header[:4] = b"R1OT"
    header[4] = R1OT_VERSION
    header[5] = frame_type
    struct.pack_into(">I", header, 8, sequence)
    struct.pack_into(">H", header, 12, len(payload))
    return bytes(header) + payload


def _frame_json(body: bytes | bytearray) -> bytearray:
    if len(body) < 2 or len(body) > LAN_MAXIMUM_JSON_BYTES:
        fail("LAN JSON body length violates the frozen framing contract")
    output = bytearray(4 + len(body))
    struct.pack_into(">I", output, 0, len(body))
    output[4:] = body
    return output


def _controller_proof_json_frame(
    plan: MigrationPlan,
    envelope: dict[str, object],
    proof_key: bytearray,
) -> bytearray:
    template = _ordered_json(envelope)
    needle = (
        f'"controllerProof":"{CONTROLLER_PROOF_MARKER}"'
    ).encode("ascii")
    if template.count(needle) != 1:
        fail("internal controller-proof envelope template failure")
    if len(proof_key) != 32 or not any(proof_key):
        fail("controller proof key is invalid")
    transcript = hashlib.sha256(
        CONTROLLER_REQUEST_TRANSCRIPT_DOMAIN + template
    ).digest()
    try:
        message_id = uuid.UUID(str(envelope["messageId"])).bytes
        session_nonce = base64.urlsafe_b64decode(
            str(envelope["sessionNonce"]) + "=="
        )
    except (KeyError, ValueError) as error:
        fail(f"controller proof binding is invalid: {error}")
    if len(session_nonce) != 16 or not any(session_nonce):
        fail("controller proof session nonce is invalid")
    binding = b"".join(
        (
            bytes((CONTROLLER_CHALLENGE_MODE,)),
            plan.board_id,
            plan.pairing_credential_id,
            plan.credential_key_id.to_bytes(4, "big"),
            plan.board_epoch.to_bytes(8, "big"),
            plan.credential_generation.to_bytes(8, "big"),
            session_nonce,
            message_id,
            bytes.fromhex(plan.board_certificate_sha256),
            transcript,
        )
    )
    proof = bytearray(
        hmac.digest(
            proof_key,
            CONTROLLER_CHALLENGE_PROOF_DOMAIN + binding,
            "sha256",
        )
    )
    try:
        encoded = _base64url(proof).encode("ascii")
        if len(encoded) != len(CONTROLLER_PROOF_MARKER):
            fail("internal controller proof encoding failure")
        body = template.replace(
            CONTROLLER_PROOF_MARKER.encode("ascii"), encoded, 1
        )
        return _frame_json(body)
    finally:
        _wipe(proof)


class _ExactWriteChannel:
    """One TLS-session writer implementing the firmware exact-write rule."""

    def __init__(self, stream: _StreamLike) -> None:
        self._stream = stream
        self._tainted = False

    @property
    def tainted(self) -> bool:
        return self._tainted

    def send_exact(self, value: bytes | bytearray) -> None:
        if self._tainted:
            raise UncertainWriteError(
                "TLS session is tainted; reconnect with a fresh resume attempt"
            )
        try:
            transferred = self._stream.send(memoryview(value))
        except BaseException as error:
            self._tainted = True
            raise UncertainWriteError(
                "TLS exact write outcome is uncertain; same-session retry is forbidden"
            ) from error
        if type(transferred) is not int or transferred != len(value):
            self._tainted = True
            raise UncertainWriteError(
                "TLS returned a partial exact write; same-session retry is forbidden"
            )


def _recv_exact(stream: _StreamLike, length: int) -> bytes:
    if length <= 0:
        fail("internal receive length is invalid")
    output = bytearray()
    while len(output) < length:
        try:
            block = stream.recv(length - len(output))
        except BaseException as error:
            fail(f"TLS receive failed before a complete frame: {type(error).__name__}")
        if not block:
            fail("TLS peer closed before the expected protocol frame")
        if len(block) > length - len(output):
            fail("TLS stream returned more bytes than requested")
        output.extend(block)
    return bytes(output)


def _recv_json(stream: _StreamLike) -> dict[str, object]:
    header = _recv_exact(stream, 4)
    length = struct.unpack(">I", header)[0]
    if length < 2 or length > LAN_MAXIMUM_JSON_BYTES:
        fail("LAN response length prefix is outside 2..65536")
    body = _recv_exact(stream, length)
    try:
        value = json.loads(
            body,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda item: fail(
                f"LAN response contains non-finite number: {item}"
            ),
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        fail(f"LAN response is invalid JSON: {error}")
    if not isinstance(value, dict):
        fail("LAN response envelope must be an object")
    return value


def _envelope(
    plan: MigrationPlan,
    message_type: str,
    message_id: str,
    sequence: int,
    session_nonce: bytes,
    sent_at_ms: int,
    payload: dict[str, object],
) -> dict[str, object]:
    if sent_at_ms <= 0 or sent_at_ms > 0xFFFFFFFFFFFFFFFF:
        fail("trusted request time is outside uint64")
    if type(sequence) is not int or not 1 <= sequence <= 0xFFFFFFFFFFFFFFFF:
        fail("LAN request sequence is outside nonzero uint64")
    if len(session_nonce) != 16 or not any(session_nonce):
        fail("LAN session nonce must be exactly 16 nonzero bytes")
    _uuid_text(message_id, "request messageId")
    return {
        "protocol": {"major": LAN_PROTOCOL_MAJOR, "minor": LAN_PROTOCOL_MINOR},
        "type": message_type,
        "messageId": message_id,
        "correlationId": None,
        "boardId": plan.board_id_text,
        "pairingCredentialId": plan.pairing_credential_id_text,
        "keyId": str(plan.credential_key_id),
        "epoch": str(plan.credential_epoch),
        "sequence": str(sequence),
        "sessionNonce": _base64url(session_nonce),
        "sentAtMs": str(sent_at_ms),
        "expiresAtMs": str(min(0xFFFFFFFFFFFFFFFF, sent_at_ms + LAN_MESSAGE_LIFETIME_MS)),
        "payload": payload,
    }


def build_hello_frame(
    plan: MigrationPlan,
    message_id: str,
    sequence: int,
    session_nonce: bytes,
    sent_at_ms: int,
    proof_key: bytearray,
    *,
    authorized_now_ms: int,
) -> bytearray:
    _require_authorized_campaign_plan(plan, authorized_now_ms)
    payload: dict[str, object] = {
        "pairingCredentialId": plan.pairing_credential_id_text,
        "controllerProof": CONTROLLER_PROOF_MARKER,
        "challengeNonce": _base64url(session_nonce),
        "supportedProtocol": {"major": 2, "minor": 0},
    }
    return _controller_proof_json_frame(
        plan,
        _envelope(
            plan,
            "hello.request",
            message_id,
            sequence,
            session_nonce,
            sent_at_ms,
            payload,
        ),
        proof_key,
    )


def build_open_frame(
    migration: ValidatedMigration,
    attempt_operation_id: str,
    sequence: int,
    session_nonce: bytes,
    sent_at_ms: int,
    proof_key: bytearray,
    *,
    authorized_now_ms: int,
) -> bytearray:
    _require_authorized_campaign_plan(
        migration.plan, authorized_now_ms
    )
    payload: dict[str, object] = {
        "pairingCredentialId": migration.plan.pairing_credential_id_text,
        "controllerProof": CONTROLLER_PROOF_MARKER,
        "challengeNonce": _base64url(session_nonce),
        "supportedProtocol": {"major": 2, "minor": 0},
        "credentialGeneration": str(migration.plan.credential_generation),
        "campaignOperationId": migration.plan.campaign_operation_id,
        "attemptOperationId": attempt_operation_id,
        "signedManifest": _base64url(migration.signed_manifest),
    }
    return _controller_proof_json_frame(
        migration.plan,
        _envelope(
            migration.plan,
            "migration.open",
            attempt_operation_id,
            sequence,
            session_nonce,
            sent_at_ms,
            payload,
        ),
        proof_key,
    )


def build_resume_frame(
    migration: ValidatedMigration,
    request_message_id: str,
    attempt_operation_id: str,
    sequence: int,
    session_nonce: bytes,
    sent_at_ms: int,
    proof_key: bytearray,
    *,
    authorized_now_ms: int,
) -> bytearray:
    _require_authorized_campaign_plan(
        migration.plan, authorized_now_ms
    )
    payload: dict[str, object] = {
        "pairingCredentialId": migration.plan.pairing_credential_id_text,
        "controllerProof": CONTROLLER_PROOF_MARKER,
        "challengeNonce": _base64url(session_nonce),
        "supportedProtocol": {"major": 2, "minor": 0},
        "credentialGeneration": str(migration.plan.credential_generation),
        "campaignOperationId": migration.plan.campaign_operation_id,
        "attemptOperationId": attempt_operation_id,
        "signedManifest": _base64url(migration.signed_manifest),
    }
    return _controller_proof_json_frame(
        migration.plan,
        _envelope(
            migration.plan,
            "migration.resume",
            request_message_id,
            sequence,
            session_nonce,
            sent_at_ms,
            payload,
        ),
        proof_key,
    )


def build_cutover_frame(
    plan: MigrationPlan,
    signed_operational_manifest: bytes,
    message_id: str,
    sequence: int,
    session_nonce: bytes,
    sent_at_ms: int,
    proof_key: bytearray,
    *,
    authorized_now_ms: int,
) -> bytearray:
    _require_authorized_campaign_plan(
        plan,
        authorized_now_ms,
        signed_operational_manifest=signed_operational_manifest,
    )
    payload: dict[str, object] = {
        "pairingCredentialId": plan.pairing_credential_id_text,
        "controllerProof": CONTROLLER_PROOF_MARKER,
        "challengeNonce": _base64url(session_nonce),
        "supportedProtocol": {"major": 2, "minor": 0},
        "credentialGeneration": str(plan.credential_generation),
        "campaignOperationId": plan.campaign_operation_id,
        "attemptOperationId": message_id,
        "signedOperationalManifest": _base64url(signed_operational_manifest),
    }
    return _controller_proof_json_frame(
        plan,
        _envelope(
            plan,
            "migration.cutover",
            message_id,
            sequence,
            session_nonce,
            sent_at_ms,
            payload,
        ),
        proof_key,
    )


class _ResponseVerifier:
    def __init__(
        self,
        plan: MigrationPlan,
        session_nonce: bytes,
        now_ms: Callable[[], int],
    ) -> None:
        self._plan = plan
        self._session_nonce_text = _base64url(session_nonce)
        self._now_ms = now_ms
        self._last_sequence: int | None = None

    def envelope(
        self,
        value: dict[str, object],
        expected_type: str,
        expected_correlation: str,
        *,
        allow_forward_gap: bool = False,
    ) -> tuple[str, dict[str, object]]:
        if frozenset(value) != ENVELOPE_KEYS:
            fail("LAN response envelope key allowlist mismatch")
        if value.get("protocol") != {"major": 2, "minor": 0}:
            fail("LAN response protocol is not 2.0")
        if value.get("type") != expected_type:
            fail(f"unexpected LAN response order; expected {expected_type}")
        message_id = _uuid_text(value.get("messageId"), "response messageId")
        correlation = _uuid_text(
            value.get("correlationId"), "response correlationId"
        )
        if correlation != expected_correlation:
            fail("LAN response correlationId does not match the active attempt")
        if value.get("boardId") != self._plan.board_id_text:
            fail("LAN response boardId does not match the TLS board")
        if value.get("pairingCredentialId") != self._plan.pairing_credential_id_text:
            fail("LAN response pairingCredentialId mismatch")
        if _decimal_text(value.get("keyId"), 32, "response keyId") != self._plan.credential_key_id:
            fail("LAN response keyId mismatch")
        if _decimal_text(value.get("epoch"), 64, "response epoch") != self._plan.credential_epoch:
            fail("LAN response credential epoch mismatch")
        if value.get("sessionNonce") != self._session_nonce_text:
            fail("LAN response sessionNonce mismatch")
        sequence = _decimal_text(value.get("sequence"), 64, "response sequence")
        if self._last_sequence is None:
            if sequence < self._plan.minimum_board_sequence:
                fail("LAN response sequence rolled back below the campaign floor")
        elif allow_forward_gap:
            if sequence <= self._last_sequence:
                fail("LAN migration response did not advance across the frozen TX gap")
        elif self._last_sequence == 0xFFFFFFFFFFFFFFFF or sequence != self._last_sequence + 1:
            fail("LAN migration responses are not sequence-adjacent")
        self._last_sequence = sequence
        sent_at = _decimal_text(value.get("sentAtMs"), 64, "response sentAtMs")
        expires_at = _decimal_text(
            value.get("expiresAtMs"), 64, "response expiresAtMs"
        )
        now = self._now_ms()
        if (
            expires_at < sent_at
            or now > expires_at
            or sent_at > min(0xFFFFFFFFFFFFFFFF, now + LAN_MAXIMUM_CLOCK_SKEW_MS)
        ):
            fail("LAN response freshness validation failed")
        payload = value.get("payload")
        if not isinstance(payload, dict):
            fail("LAN response payload must be an object")
        return message_id, payload

    def hello_result(
        self, value: dict[str, object], correlation: str
    ) -> tuple[str, int]:
        message_id, payload = self.envelope(value, "hello.result", correlation)
        if frozenset(payload) != {
            "pairingCredentialId",
            "challengeNonce",
            "pairingAuthenticated",
            "boardEpoch",
            "boardRevision",
            "credentialGeneration",
            "supportedProtocol",
        }:
            fail("hello.result payload key allowlist mismatch")
        if (
            payload.get("pairingCredentialId")
            != self._plan.pairing_credential_id_text
            or payload.get("challengeNonce") != self._session_nonce_text
            or payload.get("pairingAuthenticated") is not True
            or payload.get("supportedProtocol") != {"major": 2, "minor": 0}
            or _decimal_text(payload.get("boardEpoch"), 64, "hello boardEpoch")
            != self._plan.board_epoch
            or _decimal_text(
                payload.get("credentialGeneration"),
                64,
                "hello credentialGeneration",
            )
            != self._plan.credential_generation
        ):
            fail("hello.result authentication binding mismatch")
        revision = _decimal_text(
            payload.get("boardRevision"), 64, "hello boardRevision"
        )
        return message_id, revision

    def snapshot(
        self,
        value: dict[str, object],
        correlation: str,
        expected_revision: int,
    ) -> str:
        message_id, payload = self.envelope(value, "snapshot", correlation)
        if frozenset(payload) != {
            "boardRevision",
            "policyRevision",
            "registrations",
            "revocationTombstones",
        }:
            fail("mandatory snapshot payload key allowlist mismatch")
        board_revision = _decimal_text(
            payload.get("boardRevision"), 64, "snapshot boardRevision"
        )
        policy_revision = _decimal_text(
            payload.get("policyRevision"), 64, "snapshot policyRevision"
        )
        if (
            board_revision != expected_revision
            or policy_revision != board_revision
            or not isinstance(payload.get("registrations"), list)
            or not isinstance(payload.get("revocationTombstones"), list)
        ):
            fail("mandatory snapshot is stale or structurally invalid")
        return message_id

    def ready(
        self,
        value: dict[str, object],
        attempt_operation_id: str,
        *,
        allow_initial_frozen_gap: bool = False,
    ) -> tuple[bool, int]:
        _, payload = self.envelope(
            value,
            "migration.ready",
            attempt_operation_id,
            allow_forward_gap=allow_initial_frozen_gap,
        )
        if frozenset(payload) != {
            "campaignOperationId",
            "attemptOperationId",
            "requiredOffset",
            "maximumChunkBytes",
            "transferRequired",
        }:
            fail("migration.ready payload key allowlist mismatch")
        maximum_chunk = payload.get("maximumChunkBytes")
        if (
            payload.get("campaignOperationId")
            != self._plan.campaign_operation_id
            or payload.get("attemptOperationId") != attempt_operation_id
            or payload.get("requiredOffset") != "0"
            or type(maximum_chunk) is not int
            or not 1 <= maximum_chunk <= R1OT_MAXIMUM_CHUNK_BYTES
            or type(payload.get("transferRequired")) is not bool
        ):
            fail("migration.ready violates the offset-zero transfer contract")
        return bool(payload["transferRequired"]), maximum_chunk

    def result(
        self,
        value: dict[str, object],
        attempt_operation_id: str,
        image_bytes: int,
        transfer_required: bool,
    ) -> MigrationOutcome:
        _, payload = self.envelope(
            value, "migration.result", attempt_operation_id
        )
        if frozenset(payload) != {
            "campaignOperationId",
            "attemptOperationId",
            "status",
            "expectedImageBytes",
            "receivedImageBytes",
            "completionProvenance",
            "recoveredFromFullReadback",
        }:
            fail("migration.result payload key allowlist mismatch")
        expected = _decimal_text(
            payload.get("expectedImageBytes"), 32, "result expectedImageBytes"
        )
        received = _decimal_text(
            payload.get("receivedImageBytes"),
            32,
            "result receivedImageBytes",
            zero=True,
        )
        provenance = payload.get("completionProvenance")
        recovered = payload.get("recoveredFromFullReadback")
        base_valid = (
            payload.get("campaignOperationId")
            == self._plan.campaign_operation_id
            and payload.get("attemptOperationId") == attempt_operation_id
            and payload.get("status") == "completed"
            and expected == image_bytes
            and type(recovered) is bool
        )
        streamed = (
            provenance == "streamed"
            and received == expected
            and recovered is False
            and transfer_required
        )
        readback = (
            provenance == "fullReadbackRecovery"
            and received == 0
            and recovered is True
            and not transfer_required
        )
        previous = (
            provenance == "previouslyCompleted"
            and received == 0
            and recovered is False
            and not transfer_required
        )
        if not base_valid or not (streamed or readback or previous):
            fail("migration.result completion provenance is inconsistent")
        assert isinstance(provenance, str)
        return MigrationOutcome(provenance, expected, received, transfer_required)

    def cutover_result(
        self,
        value: dict[str, object],
        request_message_id: str,
    ) -> CutoverOutcome:
        _, payload = self.envelope(
            value, "migration.cutover.result", request_message_id
        )
        if frozenset(payload) != {"campaignOperationId", "status"}:
            fail("migration.cutover.result payload key allowlist mismatch")
        status = payload.get("status")
        if (
            payload.get("campaignOperationId")
            != self._plan.campaign_operation_id
            or status not in {"staged", "alreadyStaged"}
        ):
            fail("migration.cutover.result campaign or status mismatch")
        assert isinstance(status, str)
        return CutoverOutcome(status)


def _fresh_nonzero_nonce() -> bytes:
    for _ in range(4):
        value = os.urandom(16)
        if any(value):
            return value
    fail("host entropy source returned an all-zero session nonce")


def _fresh_uuid(excluded: set[str]) -> str:
    for _ in range(8):
        value = str(uuid.uuid4())
        if value not in excluded:
            return value
    fail("host entropy source repeated a migration operation UUID")


def _default_freshness(plan: MigrationPlan) -> SessionFreshness:
    request = _fresh_uuid({plan.campaign_operation_id})
    attempt = _fresh_uuid({plan.campaign_operation_id, request})
    return SessionFreshness(_fresh_nonzero_nonce(), request, attempt)


def _reciprocal_tls_close(stream: object) -> None:
    pending = getattr(stream, "pending", None)
    if not callable(pending) or pending() != 0:
        fail("TLS stream has pending or unverifiable trailing application data")
    reciprocal = getattr(stream, "reciprocal_close", None)
    if callable(reciprocal):
        try:
            if reciprocal() is not True:
                fail("TLS reciprocal close_notify was not completed")
        except Role1MigrationClientError:
            raise
        except BaseException as error:
            fail(f"TLS reciprocal close_notify failed: {type(error).__name__}")
        return
    unwrap = getattr(stream, "unwrap", None)
    if not callable(unwrap):
        fail("TLS stream cannot prove reciprocal close_notify")
    try:
        raw = unwrap()
        raw.close()
    except (OSError, ssl.SSLError) as error:
        fail(f"TLS reciprocal close_notify failed: {error}")


class Role1MigrationController:
    def __init__(
        self,
        *,
        campaign_authority_public_key: ec.EllipticCurvePublicKey,
        expected_campaign_authority_spki_sha256: str,
        now_ms: Callable[[], int] | None = None,
        freshness: Callable[[MigrationPlan], SessionFreshness] | None = None,
    ) -> None:
        self._campaign_authority_public_key = campaign_authority_public_key
        self._expected_campaign_authority_spki_sha256 = (
            expected_campaign_authority_spki_sha256
        )
        self._now_ms = now_ms or (
            lambda: int(datetime.now(UTC).timestamp() * 1000)
        )
        self._freshness = freshness or _default_freshness
        # Keep strong references so object-id reuse cannot turn a previously
        # used TLS stream into apparent fresh-session evidence.  A controller
        # never writes twice on one stream, including after an uncertain write.
        self._claimed_streams: list[object] = []
        self._used_session_nonces: set[bytes] = set()
        self._used_request_message_ids: set[str] = set()
        self._used_attempt_operation_ids: set[str] = set()

    def _revalidate(
        self,
        migration: ValidatedMigration,
        *,
        signed_operational_manifest: bytes | None = None,
    ) -> None:
        _revalidate_migration_trust(
            migration,
            self._campaign_authority_public_key,
            self._expected_campaign_authority_spki_sha256,
            self._now_ms(),
            signed_operational_manifest=signed_operational_manifest,
        )

    def _claim_fresh_stream(self, stream: object) -> None:
        if any(previous is stream for previous in self._claimed_streams):
            fail("TLS stream was already used; a fresh session is required")
        self._claimed_streams.append(stream)

    def _fresh(self, plan: MigrationPlan) -> SessionFreshness:
        fresh = self._freshness(plan)
        if (
            len(fresh.session_nonce) != 16
            or not any(fresh.session_nonce)
            or _uuid_text(fresh.request_message_id, "fresh request messageId")
            == plan.campaign_operation_id
            or _uuid_text(fresh.attempt_operation_id, "fresh attemptOperationId")
            in {plan.campaign_operation_id, fresh.request_message_id}
        ):
            fail("fresh session material is structurally invalid or reused")
        session_nonce = bytes(fresh.session_nonce)
        if (
            session_nonce in self._used_session_nonces
            or fresh.request_message_id in self._used_request_message_ids
            or fresh.attempt_operation_id in self._used_attempt_operation_ids
        ):
            fail("fresh session material is structurally invalid or reused")
        self._used_session_nonces.add(session_nonce)
        self._used_request_message_ids.add(fresh.request_message_id)
        self._used_attempt_operation_ids.add(fresh.attempt_operation_id)
        return fresh

    def _send_and_wipe(
        self, channel: _ExactWriteChannel, frame: bytearray
    ) -> None:
        try:
            channel.send_exact(frame)
        finally:
            _wipe(frame)

    def _deliver(
        self,
        stream: _StreamLike,
        channel: _ExactWriteChannel,
        verifier: _ResponseVerifier,
        migration: ValidatedMigration,
        attempt_operation_id: str,
        *,
        allow_initial_frozen_gap: bool,
    ) -> MigrationOutcome:
        transfer_required, maximum_chunk = verifier.ready(
            _recv_json(stream),
            attempt_operation_id,
            allow_initial_frozen_gap=allow_initial_frozen_gap,
        )
        if transfer_required:
            sequence = 0
            for offset in range(0, len(migration.image), maximum_chunk):
                frame = bytearray(
                    encode_r1ot_frame(
                        R1OT_IMAGE_CHUNK,
                        sequence,
                        migration.image[offset : offset + maximum_chunk],
                    )
                )
                self._send_and_wipe(channel, frame)
                sequence += 1
            finish = bytearray(encode_r1ot_frame(R1OT_FINISH, sequence, b""))
            self._send_and_wipe(channel, finish)
        outcome = verifier.result(
            _recv_json(stream),
            attempt_operation_id,
            len(migration.image),
            transfer_required,
        )
        _reciprocal_tls_close(stream)
        return outcome

    def run_initial_over_stream(
        self,
        stream: _StreamLike,
        migration: ValidatedMigration,
        proof_key: bytearray,
    ) -> MigrationOutcome:
        self._revalidate(migration)
        validate_controller_proof_key(migration.plan, proof_key)
        self._claim_fresh_stream(stream)
        fresh = self._fresh(migration.plan)
        channel = _ExactWriteChannel(stream)
        verifier = _ResponseVerifier(
            migration.plan, fresh.session_nonce, self._now_ms
        )
        open_now_ms = self._now_ms()
        open_frame = build_open_frame(
            migration,
            fresh.attempt_operation_id,
            migration.plan.next_request_sequence,
            fresh.session_nonce,
            open_now_ms,
            proof_key,
            authorized_now_ms=open_now_ms,
        )
        self._send_and_wipe(channel, open_frame)
        return self._deliver(
            stream,
            channel,
            verifier,
            migration,
            fresh.attempt_operation_id,
            allow_initial_frozen_gap=False,
        )

    def run_resume_over_stream(
        self,
        stream: _StreamLike,
        migration: ValidatedMigration,
        proof_key: bytearray,
    ) -> MigrationOutcome:
        self._revalidate(migration)
        validate_controller_proof_key(migration.plan, proof_key)
        self._claim_fresh_stream(stream)
        fresh = self._fresh(migration.plan)
        channel = _ExactWriteChannel(stream)
        verifier = _ResponseVerifier(
            migration.plan, fresh.session_nonce, self._now_ms
        )
        resume_now_ms = self._now_ms()
        resume = build_resume_frame(
            migration,
            fresh.request_message_id,
            fresh.attempt_operation_id,
            migration.plan.next_request_sequence,
            fresh.session_nonce,
            resume_now_ms,
            proof_key,
            authorized_now_ms=resume_now_ms,
        )
        self._send_and_wipe(channel, resume)
        hello_result_id, board_revision = verifier.hello_result(
            _recv_json(stream), fresh.request_message_id
        )
        verifier.snapshot(
            _recv_json(stream), hello_result_id, board_revision
        )
        return self._deliver(
            stream,
            channel,
            verifier,
            migration,
            fresh.attempt_operation_id,
            allow_initial_frozen_gap=False,
        )

    def run_cutover_over_stream(
        self,
        stream: _StreamLike,
        migration: ValidatedMigration,
        proof_key: bytearray,
        signed_operational_manifest: bytes,
    ) -> CutoverOutcome:
        """Stage one immutable cutover request on a fresh authenticated TLS session."""

        self._revalidate(
            migration,
            signed_operational_manifest=signed_operational_manifest,
        )
        validate_controller_proof_key(migration.plan, proof_key)
        self._claim_fresh_stream(stream)
        fresh = self._fresh(migration.plan)
        channel = _ExactWriteChannel(stream)
        verifier = _ResponseVerifier(
            migration.plan, fresh.session_nonce, self._now_ms
        )
        cutover_now_ms = self._now_ms()
        cutover = build_cutover_frame(
            migration.plan,
            signed_operational_manifest,
            fresh.attempt_operation_id,
            migration.plan.next_request_sequence,
            fresh.session_nonce,
            cutover_now_ms,
            proof_key,
            authorized_now_ms=cutover_now_ms,
        )
        self._send_and_wipe(channel, cutover)
        try:
            outcome = verifier.cutover_result(
                _recv_json(stream), fresh.attempt_operation_id
            )
        except BaseException as error:
            raise UncertainWriteError(
                "cutover request was fully written but no exact authenticated "
                "result was established; automatic retry is forbidden"
            ) from error

        # Firmware is allowed to close immediately after the complete result.
        # Do not require reciprocal close_notify or perform another recv.  If
        # the stream can report buffered application data, however, an extra
        # frame is a protocol violation rather than success.
        pending = getattr(stream, "pending", None)
        if callable(pending):
            try:
                trailing = pending()
            except BaseException as error:
                fail(
                    "TLS trailing-data check failed after cutover result: "
                    f"{type(error).__name__}"
                )
            if type(trailing) is not int or trailing != 0:
                fail("TLS stream contains trailing data after cutover result")
        return outcome

    def run_network(
        self,
        *,
        address: str,
        port: int,
        timeout_seconds: float,
        migration: ValidatedMigration,
        proof_key: bytearray,
        resume: bool,
        trusted_now: datetime | None = None,
    ) -> MigrationOutcome:
        self._revalidate(migration)
        try:
            remote = str(ipaddress.IPv4Address(address))
        except ipaddress.AddressValueError as error:
            fail(f"migration address must be an explicit IPv4 address: {error}")
        if type(port) is not int or not 1 <= port <= 65535:
            fail("migration port must be a plain integer 1..65535")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not 1 <= timeout_seconds <= 60
        ):
            fail("timeout must be between 1 and 60 seconds")
        context = _tls_context(migration.product_ca)
        raw: socket.socket | None = None
        tls: ssl.SSLSocket | None = None
        try:
            raw = socket.create_connection((remote, port), timeout=timeout_seconds)
            raw.settimeout(timeout_seconds)
            tls = context.wrap_socket(raw, server_hostname=None)
            raw = None
            peer = tls.getpeercert(binary_form=True)
            if not peer:
                fail("TLS peer did not provide a board certificate")
            validate_tls_peer(
                peer,
                migration.product_ca,
                migration.plan,
                trusted_now or datetime.now(UTC),
            )
            outcome = (
                self.run_resume_over_stream(tls, migration, proof_key)
                if resume
                else self.run_initial_over_stream(tls, migration, proof_key)
            )
            tls = None
            return outcome
        finally:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()

    def run_cutover_network(
        self,
        *,
        address: str,
        port: int,
        timeout_seconds: float,
        migration: ValidatedMigration,
        proof_key: bytearray,
        signed_operational_manifest: bytes,
        trusted_now: datetime | None = None,
    ) -> CutoverOutcome:
        """Open exactly one new TLS connection and never retry cutover."""

        self._revalidate(
            migration,
            signed_operational_manifest=signed_operational_manifest,
        )
        try:
            remote = str(ipaddress.IPv4Address(address))
        except ipaddress.AddressValueError as error:
            fail(f"migration address must be an explicit IPv4 address: {error}")
        if type(port) is not int or not 1 <= port <= 65535:
            fail("migration port must be a plain integer 1..65535")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not 1 <= timeout_seconds <= 60
        ):
            fail("timeout must be between 1 and 60 seconds")
        context = _tls_context(migration.product_ca)
        raw: socket.socket | None = None
        tls: ssl.SSLSocket | None = None
        try:
            # Deliberately no retry loop: once the cutover frame write starts,
            # only an explicit operator invocation may reconcile an immutable
            # already-staged request on another fresh session.
            raw = socket.create_connection((remote, port), timeout=timeout_seconds)
            raw.settimeout(timeout_seconds)
            tls = context.wrap_socket(raw, server_hostname=None)
            raw = None
            peer = tls.getpeercert(binary_form=True)
            if not peer:
                fail("TLS peer did not provide a board certificate")
            validate_tls_peer(
                peer,
                migration.product_ca,
                migration.plan,
                trusted_now or datetime.now(UTC),
            )
            return self.run_cutover_over_stream(
                tls,
                migration,
                proof_key,
                signed_operational_manifest,
            )
        finally:
            if tls is not None:
                tls.close()
            if raw is not None:
                raw.close()


def success_summary(outcome: MigrationOutcome) -> str:
    return (
        "Role-1 migration: PASS "
        f"(provenance={outcome.completion_provenance}, "
        f"bytes={outcome.expected_image_bytes}, "
        f"transferRequired={str(outcome.transfer_required).lower()})"
    )


def cutover_success_summary(outcome: CutoverOutcome) -> str:
    return f"Role-1 cutover: PASS (status={outcome.status})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "RangeLink Role-1 LAN migration.open 또는 sticky migration.resume를 "
            "실행하거나, 별도 fresh TLS session에서 migration.cutover를 "
            "exact-write로 전송합니다."
        )
    )
    parser.add_argument("--address", required=True, help="명시적인 보드 IPv4 주소")
    parser.add_argument("--port", type=int, default=LAN_PORT)
    parser.add_argument("--campaign-plan", required=True, type=Path)
    parser.add_argument("--signed-manifest", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--product-ca-cert", required=True, type=Path)
    parser.add_argument(
        "--campaign-authority-public-key",
        required=True,
        type=Path,
        help="repository 밖에 독립 provision된 trusted ECDSA P-256 PEM public key",
    )
    parser.add_argument(
        "--campaign-authority-spki-sha256",
        required=True,
        help="out-of-band로 고정한 campaign authority DER-SPKI SHA-256",
    )
    parser.add_argument("--proof-key-file", required=True, type=Path)
    parser.add_argument(
        "--cutover-manifest",
        type=Path,
        help=(
            "migration 완료 후 별도 operator invocation에서 전송할 exact "
            "192-byte signed V5Operational manifest"
        ),
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help=(
            "sticky maintenance reboot/reconnect 경로를 사용합니다. 새 attempt/session을 "
            "생성하며 artifact offset은 항상 0입니다."
        ),
    )
    parser.add_argument("--timeout-seconds", type=float, default=15.0)
    args = parser.parse_args(argv)
    try:
        if args.cutover_manifest is not None and args.resume:
            fail("--cutover-manifest and --resume are mutually exclusive")
        campaign_authority = _load_trusted_campaign_authority_public_key(
            args.campaign_authority_public_key,
            args.campaign_authority_spki_sha256,
        )
        migration = load_validated_migration(
            args.campaign_plan,
            args.signed_manifest,
            args.image,
            args.product_ca_cert,
            campaign_authority,
            args.campaign_authority_spki_sha256,
        )
        operational_manifest = (
            load_validated_operational_manifest(args.cutover_manifest)
            if args.cutover_manifest is not None
            else None
        )
        controller = Role1MigrationController(
            campaign_authority_public_key=campaign_authority,
            expected_campaign_authority_spki_sha256=(
                args.campaign_authority_spki_sha256
            ),
        )
        controller._revalidate(
            migration,
            signed_operational_manifest=operational_manifest,
        )
        with controller_proof_key_buffer(args.proof_key_file) as proof_key:
            if operational_manifest is not None:
                cutover_outcome = controller.run_cutover_network(
                    address=args.address,
                    port=args.port,
                    timeout_seconds=args.timeout_seconds,
                    migration=migration,
                    proof_key=proof_key,
                    signed_operational_manifest=operational_manifest,
                )
                summary = cutover_success_summary(cutover_outcome)
            else:
                migration_outcome = controller.run_network(
                    address=args.address,
                    port=args.port,
                    timeout_seconds=args.timeout_seconds,
                    migration=migration,
                    proof_key=proof_key,
                    resume=args.resume,
                )
                summary = success_summary(migration_outcome)
        print(summary)
        return 0
    except (
        Role1MigrationClientError,
        OSError,
        ssl.SSLError,
        ValueError,
    ) as error:
        print(f"Role-1 migration: FAIL - {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
