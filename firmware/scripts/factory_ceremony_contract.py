#!/usr/bin/env python3
"""Pure, hardware-write-free contracts for the RangeLink factory ceremony.

This module parses and verifies immutable ceremony plans, signed observations,
one-shot approval capabilities, and hash-chained transcript events.  It has no
serial, subprocess, ESP flashing, or eFuse backend.  A future physical executor
must independently verify the emitted intent and keep its own durable replay
ledger before it is allowed to mutate hardware.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


PLAN_SCHEMA = 1
EVIDENCE_SCHEMA = 1
APPROVAL_SCHEMA = 1
EVENT_SCHEMA = 1
INTENT_SCHEMA = 1

PLAN_DOMAIN = "RangeLink-v2/factory-ceremony-plan-v1"
EVIDENCE_DOMAIN = "RangeLink-v2/factory-ceremony-evidence-v1"
APPROVAL_DOMAIN = "RangeLink-v2/factory-ceremony-approval-v1"
EVENT_DOMAIN = b"RangeLink-v2/factory-ceremony-event-v1\x00"
INTENT_DOMAIN = "RangeLink-v2/factory-mutation-intent-v1"
RUNTIME_RECEIPT_DOMAIN = "RangeLink-v2/post-lock-runtime-acceptance-v1"
POLICY_ID = "rangelink-factory-first-uart-lockdown-v2"

MAX_DOCUMENT_BYTES = 512 * 1024
MAX_PLAN_LIFETIME = timedelta(days=14)
MAX_APPROVAL_LIFETIME = timedelta(minutes=15)
MAX_EVIDENCE_AGE = timedelta(minutes=5)
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    16,
)

ZERO_SHA256 = "0" * 64
PREFINAL_WR_DIS = 0xF589
FINAL_WR_DIS = 0xF58D
SECURE_VERSION_WR_DIS_BIT = 1 << 9
RUNTIME_SECURITY_FIELDS = {
    "downloadCacheDisabled",
    "downloadDecryptDisabled",
    "downloadEncryptDisabled",
    "flashEncryptionEnabled",
    "flashEncryptionReleaseConfigurationValid",
    "flashEncryptionReleaseMode",
    "jtagDisabled",
    "nvsKeysLoaded",
    "nvsKeysPartitionPresent",
    "otaNamespaceOpen",
    "protectedStateInitialized",
    "protectedStatePartitionPresent",
    "secureBootEnabled",
    "secureBootReleaseConfigurationValid",
    "state5NamespaceOpen",
    "stateNamespaceOpen",
    "uartRomDownloadDisabled",
}
RUNTIME_RECEIPT_KEYS = {
    "boardIdHex",
    "boardSignatureHex",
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

PHASE_PLAN_BOUND = "plan-bound"
PHASE_IDENTITY_CONFIRMED = "identity-confirmed"
PHASE_FLOOR_PENDING = "floor-preburn-recovery-required"
PHASE_FLOOR_CONFIRMED = "floor-preburn-confirmed"
PHASE_PRELOCK_PENDING = "prelock-security-recovery-required"
PHASE_PRELOCK_CONFIRMED = "prelock-security-confirmed"
PHASE_FLASH_PENDING = "encrypted-flash-write-recovery-required"
PHASE_FLASH_CONFIRMED = "encrypted-flash-write-confirmed"
PHASE_UART_ACCEPTED = "uart-open-acceptance-confirmed"
PHASE_FINAL_PENDING = "final-uart-batch-recovery-required"
PHASE_FINAL_CONFIRMED = "final-uart-batch-confirmed"
PHASE_RUNTIME_CONFIRMED = "post-lock-runtime-confirmed"
PHASE_AUTHORITY_CONFIRMED = "factory-authority-readback-confirmed"
PHASE_RELEASED = "released"
PHASE_QUARANTINED = "quarantined"

ALL_PHASES = (
    PHASE_PLAN_BOUND,
    PHASE_IDENTITY_CONFIRMED,
    PHASE_FLOOR_PENDING,
    PHASE_FLOOR_CONFIRMED,
    PHASE_PRELOCK_PENDING,
    PHASE_PRELOCK_CONFIRMED,
    PHASE_FLASH_PENDING,
    PHASE_FLASH_CONFIRMED,
    PHASE_UART_ACCEPTED,
    PHASE_FINAL_PENDING,
    PHASE_FINAL_CONFIRMED,
    PHASE_RUNTIME_CONFIRMED,
    PHASE_AUTHORITY_CONFIRMED,
    PHASE_RELEASED,
    PHASE_QUARANTINED,
)

ACTION_FLOOR = "secure-version-floor-preburn"
ACTION_PRELOCK = "prelock-security-batch"
ACTION_FLASH = "address-bound-encrypted-flash-write"
ACTION_FINAL = "final-uart-wrdis-bit2-batch"
ACTION_RELEASE = "release-board"

ACTION_ORDER = (ACTION_FLOOR, ACTION_PRELOCK, ACTION_FLASH, ACTION_FINAL)
ACTION_TRANSITIONS = {
    ACTION_FLOOR: (PHASE_IDENTITY_CONFIRMED, PHASE_FLOOR_PENDING),
    ACTION_PRELOCK: (PHASE_FLOOR_CONFIRMED, PHASE_PRELOCK_PENDING),
    ACTION_FLASH: (PHASE_PRELOCK_CONFIRMED, PHASE_FLASH_PENDING),
    ACTION_FINAL: (PHASE_UART_ACCEPTED, PHASE_FINAL_PENDING),
}
ACTION_CAPABILITIES = {
    ACTION_FLOOR: "rangelink.factory.efuse.floor-preburn.v1",
    ACTION_PRELOCK: "rangelink.factory.efuse.prelock-security.v1",
    ACTION_FLASH: "rangelink.factory.flash.address-bound-write.v1",
    ACTION_FINAL: "rangelink.factory.efuse.final-uart-wrdis-batch.v1",
    ACTION_RELEASE: "rangelink.factory.release.v1",
}
RECOVERY_CAPABILITY = "rangelink.factory.recovery-readback.v1"

EVIDENCE_SIGNER_ROLE = {
    "identity-preflight": "fixtureAuthority",
    "mutation-interlock": "fixtureAuthority",
    "floor-readback": "executorEvidenceAuthority",
    "prelock-readback": "executorEvidenceAuthority",
    "flash-readback": "executorEvidenceAuthority",
    "uart-open-acceptance": "executorEvidenceAuthority",
    "final-readback": "executorEvidenceAuthority",
    "post-lock-runtime-acceptance": "factoryReadbackAuthority",
    "factory-authority-readback": "factoryReadbackAuthority",
}


class CeremonyContractError(RuntimeError):
    """A fail-closed ceremony contract violation."""


class SignedMismatch(CeremonyContractError):
    """A validly signed physical readback contradicts the approved target."""


def fail(message: str) -> None:
    raise CeremonyContractError(message)


def canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeError) as error:
        fail(f"value cannot be represented as canonical JSON: {error}")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def domain_digest(domain: bytes, value: bytes) -> str:
    return sha256_bytes(domain + value)


def _reject_constant(value: str) -> None:
    fail(f"non-finite JSON number is forbidden: {value}")


def _object_no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON key is forbidden: {key}")
        result[key] = value
    return result


def decode_canonical_object(encoded: bytes, label: str) -> dict[str, object]:
    if not encoded or len(encoded) > MAX_DOCUMENT_BYTES:
        fail(f"{label} size is invalid")
    try:
        value = json.loads(
            encoded,
            object_pairs_hook=_object_no_duplicates,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        fail(f"{label} is invalid JSON: {error}")
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    if canonical_json(value) != encoded:
        fail(f"{label} must be canonical JSON")
    return value


def _require_keys(value: object, expected: set[str], label: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != expected:
        fail(f"{label} key allowlist mismatch")
    return value


def _plain_uint(
    value: object,
    bits: int,
    label: str,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> int:
    if type(value) is not int or value < minimum or value >= (1 << bits):
        fail(f"{label} must be a plain unsigned {bits}-bit integer")
    if maximum is not None and value > maximum:
        fail(f"{label} exceeds its maximum")
    return value


def _require_bool(value: object, expected: bool | None, label: str) -> bool:
    if type(value) is not bool or (expected is not None and value is not expected):
        fail(f"{label} must be {expected if expected is not None else 'boolean'}")
    return value


def _require_text(value: object, pattern: str, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        fail(f"{label} has invalid syntax")
    return value


def _require_hex(value: object, byte_length: int, label: str, *, nonzero: bool = True) -> str:
    text = _require_text(value, rf"[0-9a-f]{{{byte_length * 2}}}", label)
    if nonzero and text == "0" * (byte_length * 2):
        fail(f"{label} must be nonzero")
    return text


def _require_sha256(value: object, label: str, *, nonzero: bool = True) -> str:
    return _require_hex(value, 32, label, nonzero=nonzero)


def _utc_seconds(value: object, label: str) -> datetime:
    text = _require_text(
        value,
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
        label,
    )
    try:
        parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        fail(f"{label} is not a valid UTC timestamp")
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != text:
        fail(f"{label} is noncanonical")
    return parsed


def utc_text(value: datetime) -> str:
    if value.tzinfo is None:
        fail("timestamp must be timezone-aware")
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _decode_board_id(value: object, label: str) -> bytes:
    text = _require_text(value, r"[A-Za-z0-9_-]{22}", label)
    try:
        decoded = base64.urlsafe_b64decode(text + "==")
    except (ValueError, TypeError) as error:
        fail(f"{label} is invalid base64url: {error}")
    if len(decoded) != 16 or decoded == bytes(16):
        fail(f"{label} must decode to nonzero 16 bytes")
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != text:
        fail(f"{label} must be canonical unpadded base64url")
    return decoded


def _chip_identity_sha256(mac_hex: str, wafer_major: int, coding_scheme: int) -> str:
    return sha256_bytes(
        b"RangeLink-v2/chip-identity-v1\x00"
        + bytes.fromhex(mac_hex)
        + wafer_major.to_bytes(4, "big")
        + coding_scheme.to_bytes(4, "big")
    )


def public_key_spki_sha256(key: ec.EllipticCurvePublicKey) -> str:
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        fail("ceremony authority key must be P-256")
    encoded = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_bytes(encoded)


def public_key_sec1_sha256(key: ec.EllipticCurvePublicKey) -> str:
    encoded = key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return sha256_bytes(encoded)


def raw_low_s_signature_hex(
    key: ec.EllipticCurvePrivateKey, domain: str, tbs: bytes
) -> str:
    """Test/planning helper; production private keys belong in an external HSM."""

    der = key.sign(domain.encode("ascii") + tbs, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()


def verify_raw_low_s_signature(
    key: ec.EllipticCurvePublicKey,
    domain: str,
    tbs: bytes,
    signature_hex: object,
    label: str,
) -> None:
    signature = _require_hex(signature_hex, 64, f"{label} signature")
    raw = bytes.fromhex(signature)
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail(f"{label} signature must be canonical raw P-256 low-S")
    try:
        key.verify(
            encode_dss_signature(r, s),
            domain.encode("ascii") + tbs,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail(f"{label} signature verification failed")


@dataclass(frozen=True)
class TrustedAuthorities:
    plan: ec.EllipticCurvePublicKey
    approval: ec.EllipticCurvePublicKey
    fixture: ec.EllipticCurvePublicKey
    executor_evidence: ec.EllipticCurvePublicKey
    factory_readback: ec.EllipticCurvePublicKey
    board_identity: ec.EllipticCurvePublicKey

    def by_role(self, role: str) -> ec.EllipticCurvePublicKey:
        mapping = {
            "planAuthority": self.plan,
            "approvalAuthority": self.approval,
            "fixtureAuthority": self.fixture,
            "executorEvidenceAuthority": self.executor_evidence,
            "factoryReadbackAuthority": self.factory_readback,
            "boardIdentity": self.board_identity,
        }
        try:
            return mapping[role]
        except KeyError:
            fail(f"unknown authority role: {role}")


PLAN_KEYS = {
    "actions",
    "artifacts",
    "board",
    "ceremonyIdHex",
    "createdAtUtc",
    "domain",
    "expiresAtUtc",
    "keys",
    "policy",
    "release",
    "schema",
    "signatureHex",
}
BOARD_KEYS = {
    "boardId",
    "boardIdHex",
    "chipIdentitySha256",
    "codingScheme",
    "efuseMacHex",
    "factoryBundleJsonSha256",
    "waferVersionMajor",
}
RELEASE_KEYS = {
    "buildEvidenceSha256",
    "releaseJsonSha256",
    "releaseSpecSha256",
    "resolvedToolchainManifestSha256",
    "secureBootEfuseKeyDigestHex",
    "secureVersion",
    "signedBootloaderSha256",
    "signedBootloaderSize",
    "signedImageSha256",
    "signedImageSize",
    "softwareVersion",
    "sourceInputManifestSha256",
    "targetPartitionAddress",
}
KEY_KEYS = {
    "approvalAuthoritySpkiSha256",
    "boardIdentityPublicKeySec1Sha256",
    "boardIdentityPublicKeySpkiSha256",
    "executorEvidenceAuthoritySpkiSha256",
    "factoryReadbackAuthoritySpkiSha256",
    "fixtureAuthoritySpkiSha256",
    "flashEncryptionKeySha256",
    "otaPublicKeySpkiSha256",
    "planAuthoritySpkiSha256",
    "productCaCertificateSha256",
}
POLICY_KEYS = {
    "dryRunJsonSha256",
    "factoryPolicyId",
    "factoryPolicySha256",
    "requiredExecutionOrderSha256",
}
ARTIFACT_NAMES = {
    "bootApp0",
    "nvsKeysCiphertext",
    "partitionTable",
    "protectedNvsCiphertext",
    "signedBootloader",
    "signedOta0",
}
ARTIFACT_KEYS = {
    "address",
    "name",
    "requiresAddressBoundEncryption",
    "size",
    "sourceSha256",
    "stagedSha256",
}


def _validate_action_parameters(
    action: str, value: object, plan: Mapping[str, object]
) -> dict[str, object]:
    release = plan["release"]
    assert isinstance(release, dict)
    secure_version = release["secureVersion"]
    assert type(secure_version) is int
    record = _require_keys(
        value,
        {"action", "capability", "irreversible", "parameters"},
        f"plan action {action}",
    )
    if record["action"] != action or record["capability"] != ACTION_CAPABILITIES[action]:
        fail(f"plan action {action} identity/capability mismatch")
    _require_bool(record["irreversible"], True, f"plan action {action} irreversible")
    parameters = record["parameters"]
    if action == ACTION_FLOOR:
        fields = _require_keys(
            parameters,
            {
                "expectedEffectiveVersion",
                "expectedRawValue",
                "mustPrecedeSecondStageBoot",
            },
            "floor-preburn parameters",
        )
        if (
            _plain_uint(fields["expectedEffectiveVersion"], 32, "floor effective", minimum=1, maximum=32)
            != secure_version
            or _plain_uint(fields["expectedRawValue"], 32, "floor raw")
            != (1 << secure_version) - 1
        ):
            fail("floor-preburn parameters do not equal the release secure version")
        _require_bool(fields["mustPrecedeSecondStageBoot"], True, "floor boot gate")
    elif action == ACTION_PRELOCK:
        fields = _require_keys(
            parameters,
            {
                "approvedEfuseBatchReviewSha256",
                "forbiddenWrDisMask",
                "requiredWrDisMask",
                "uartDownloadMustRemainEnabled",
            },
            "prelock parameters",
        )
        _require_sha256(fields["approvedEfuseBatchReviewSha256"], "approved eFuse batch review")
        if _plain_uint(fields["requiredWrDisMask"], 16, "prelock WR_DIS") != PREFINAL_WR_DIS:
            fail("prelock WR_DIS mask must be exactly 0xF589")
        if _plain_uint(fields["forbiddenWrDisMask"], 16, "forbidden WR_DIS") != SECURE_VERSION_WR_DIS_BIT:
            fail("prelock forbidden WR_DIS mask must be exactly bit 9")
        _require_bool(fields["uartDownloadMustRemainEnabled"], True, "prelock UART gate")
    elif action == ACTION_FLASH:
        fields = _require_keys(
            parameters,
            {"addressBindingsSha256", "completeFlashLayoutSha256"},
            "encrypted-flash parameters",
        )
        _require_sha256(fields["addressBindingsSha256"], "flash address bindings")
        _require_sha256(fields["completeFlashLayoutSha256"], "complete flash layout")
    elif action == ACTION_FINAL:
        fields = _require_keys(
            parameters,
            {
                "atomicFields",
                "forbiddenWrDisMask",
                "requiredFinalWrDisMask",
                "requiredPrefinalWrDisMask",
            },
            "final UART parameters",
        )
        if fields["atomicFields"] != ["UART_DOWNLOAD_DIS", "WR_DIS.bit2"]:
            fail("final UART action must be the indivisible UART+WR_DIS.bit2 pair")
        if (
            _plain_uint(fields["requiredPrefinalWrDisMask"], 16, "final precondition WR_DIS")
            != PREFINAL_WR_DIS
            or _plain_uint(fields["requiredFinalWrDisMask"], 16, "final WR_DIS")
            != FINAL_WR_DIS
            or _plain_uint(fields["forbiddenWrDisMask"], 16, "final forbidden WR_DIS")
            != SECURE_VERSION_WR_DIS_BIT
        ):
            fail("final UART WR_DIS masks are not the approved 0xF589->0xF58D transition")
    else:
        fail(f"unknown mutation action: {action}")
    assert isinstance(parameters, dict)
    return record


def validate_plan(
    encoded: bytes, authorities: TrustedAuthorities
) -> tuple[dict[str, object], str]:
    plan = decode_canonical_object(encoded, "factory ceremony plan")
    _require_keys(plan, PLAN_KEYS, "factory ceremony plan")
    if type(plan["schema"]) is not int or plan["schema"] != PLAN_SCHEMA:
        fail("factory ceremony plan schema is invalid")
    if plan["domain"] != PLAN_DOMAIN:
        fail("factory ceremony plan domain is invalid")
    _require_hex(plan["ceremonyIdHex"], 32, "ceremony ID")
    created = _utc_seconds(plan["createdAtUtc"], "plan createdAtUtc")
    expires = _utc_seconds(plan["expiresAtUtc"], "plan expiresAtUtc")
    if expires <= created or expires - created > MAX_PLAN_LIFETIME:
        fail("factory ceremony plan lifetime is invalid")

    board = _require_keys(plan["board"], BOARD_KEYS, "plan board")
    board_id_bytes = _decode_board_id(board["boardId"], "plan board ID")
    if _require_hex(board["boardIdHex"], 16, "plan board ID hex") != board_id_bytes.hex():
        fail("plan board ID text and hex forms differ")
    mac = _require_hex(board["efuseMacHex"], 6, "plan physical eFuse MAC")
    wafer = _plain_uint(board["waferVersionMajor"], 32, "plan wafer revision", minimum=3)
    coding = _plain_uint(board["codingScheme"], 32, "plan coding scheme")
    if coding != 0:
        fail("plan coding scheme must be ESP32 NONE/0")
    if _require_sha256(board["chipIdentitySha256"], "plan chip identity") != _chip_identity_sha256(mac, wafer, coding):
        fail("plan chip identity digest does not match MAC/revision/coding")
    _require_sha256(board["factoryBundleJsonSha256"], "factory bundle JSON")

    release = _require_keys(plan["release"], RELEASE_KEYS, "plan release")
    for name in (
        "buildEvidenceSha256",
        "releaseJsonSha256",
        "releaseSpecSha256",
        "resolvedToolchainManifestSha256",
        "secureBootEfuseKeyDigestHex",
        "signedBootloaderSha256",
        "signedImageSha256",
        "sourceInputManifestSha256",
    ):
        _require_sha256(release[name], f"plan release {name}")
    _plain_uint(release["signedBootloaderSize"], 32, "signed bootloader size", minimum=1)
    _plain_uint(release["signedImageSize"], 32, "signed image size", minimum=1)
    secure_version = _plain_uint(release["secureVersion"], 32, "release secure version", minimum=1, maximum=32)
    software_text = _require_text(release["softwareVersion"], r"[1-9][0-9]{0,19}", "release software version")
    if int(software_text) > 0xFFFFFFFFFFFFFFFF:
        fail("release software version exceeds uint64")
    if _plain_uint(release["targetPartitionAddress"], 32, "target partition address") != 0x30000:
        fail("factory release must target canonical ota_0 address 0x30000")

    artifacts = plan["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(ARTIFACT_NAMES):
        fail("plan artifact list is incomplete")
    seen: set[str] = set()
    by_name: dict[str, dict[str, object]] = {}
    for index, item in enumerate(artifacts):
        record = _require_keys(item, ARTIFACT_KEYS, f"plan artifact {index}")
        name = record["name"]
        if not isinstance(name, str) or name not in ARTIFACT_NAMES or name in seen:
            fail("plan artifact name is unknown or duplicated")
        seen.add(name)
        _plain_uint(record["address"], 32, f"artifact {name} address")
        _plain_uint(record["size"], 32, f"artifact {name} size", minimum=1)
        _require_sha256(record["sourceSha256"], f"artifact {name} source")
        _require_sha256(record["stagedSha256"], f"artifact {name} staged")
        _require_bool(record["requiresAddressBoundEncryption"], None, f"artifact {name} encryption flag")
        by_name[name] = record
    if seen != ARTIFACT_NAMES:
        fail("plan artifact allowlist mismatch")
    expected_addresses = {
        "signedBootloader": 0x1000,
        "partitionTable": 0x10000,
        "nvsKeysCiphertext": 0x17000,
        "bootApp0": 0x18000,
        "signedOta0": 0x30000,
        "protectedNvsCiphertext": 0x830000,
    }
    for name, address in expected_addresses.items():
        if by_name[name]["address"] != address:
            fail(f"plan artifact {name} has a noncanonical address")
    expected_encryption = {
        "signedBootloader": True,
        "partitionTable": True,
        "nvsKeysCiphertext": True,
        "bootApp0": True,
        "signedOta0": True,
        "protectedNvsCiphertext": False,
    }
    for name, expected in expected_encryption.items():
        record = by_name[name]
        if record["requiresAddressBoundEncryption"] is not expected:
            fail(f"plan artifact {name} address-bound encryption policy is invalid")
        same_digest = record["sourceSha256"] == record["stagedSha256"]
        if expected == same_digest:
            fail(f"plan artifact {name} source/staged digest relation is invalid")
    if (
        by_name["signedOta0"]["sourceSha256"] != release["signedImageSha256"]
        or by_name["signedOta0"]["size"] != release["signedImageSize"]
        or by_name["signedBootloader"]["sourceSha256"] != release["signedBootloaderSha256"]
        or by_name["signedBootloader"]["size"] != release["signedBootloaderSize"]
    ):
        fail("signed flash artifacts do not match the bound release")

    keys = _require_keys(plan["keys"], KEY_KEYS, "plan key bindings")
    for name in KEY_KEYS:
        _require_sha256(keys[name], f"plan key binding {name}")
    expected_key_fingerprints = {
        "planAuthoritySpkiSha256": public_key_spki_sha256(authorities.plan),
        "approvalAuthoritySpkiSha256": public_key_spki_sha256(authorities.approval),
        "fixtureAuthoritySpkiSha256": public_key_spki_sha256(authorities.fixture),
        "executorEvidenceAuthoritySpkiSha256": public_key_spki_sha256(authorities.executor_evidence),
        "factoryReadbackAuthoritySpkiSha256": public_key_spki_sha256(authorities.factory_readback),
        "boardIdentityPublicKeySpkiSha256": public_key_spki_sha256(authorities.board_identity),
        "boardIdentityPublicKeySec1Sha256": public_key_sec1_sha256(authorities.board_identity),
    }
    for name, expected in expected_key_fingerprints.items():
        if keys[name] != expected:
            fail(f"plan trusted key fingerprint mismatch: {name}")
    if keys["flashEncryptionKeySha256"] == release["secureBootEfuseKeyDigestHex"]:
        fail("Flash Encryption and Secure Boot key digests must be independent")

    policy = _require_keys(plan["policy"], POLICY_KEYS, "plan policy")
    if policy["factoryPolicyId"] != POLICY_ID:
        fail("plan factory policy ID is invalid")
    for name in ("dryRunJsonSha256", "factoryPolicySha256", "requiredExecutionOrderSha256"):
        _require_sha256(policy[name], f"plan policy {name}")

    actions = plan["actions"]
    if not isinstance(actions, dict) or set(actions) != set(ACTION_ORDER):
        fail("plan action allowlist mismatch")
    for action in ACTION_ORDER:
        _validate_action_parameters(action, actions[action], plan)

    tbs = dict(plan)
    signature = tbs.pop("signatureHex")
    verify_raw_low_s_signature(
        authorities.plan,
        PLAN_DOMAIN,
        canonical_json(tbs),
        signature,
        "factory ceremony plan",
    )
    return plan, sha256_bytes(encoded)


EVIDENCE_KEYS = {
    "boardIdHex",
    "ceremonyIdHex",
    "domain",
    "efuseMacHex",
    "journalHeadSha256",
    "journalSequence",
    "kind",
    "nonceHex",
    "observedAtUtc",
    "payload",
    "planSha256",
    "producerRole",
    "producerSpkiSha256",
    "schema",
    "signatureHex",
}


def _validate_interlock_payload(payload: object, action: str | None) -> dict[str, object]:
    expected = {
        "codingScheme",
        "fixtureCycleIdHex",
        "fixtureLatchClosed",
        "releasedOnlyToRomLoader",
        "resetHeldBeforeSession",
        "romLoaderSessionActive",
        "secondStageBootObserved",
        "waferVersionMajor",
    }
    if action is not None:
        expected.update(
            {
                "action",
                "observedSecureVersionRaw",
                "observedUartDownloadDisabled",
                "observedWrDis",
            }
        )
    else:
        expected.update(
            {
                "observedFlashCryptCount",
                "observedSecureVersionEffective",
                "observedSecureVersionRaw",
                "observedUartDownloadDisabled",
                "observedWrDis",
            }
        )
    value = _require_keys(payload, expected, "fixture interlock payload")
    if action is not None and value["action"] != action:
        fail("fixture interlock is bound to the wrong action")
    _require_hex(value["fixtureCycleIdHex"], 16, "fixture cycle ID")
    _signed_bool(value, "fixtureLatchClosed", True)
    _signed_bool(value, "resetHeldBeforeSession", True)
    _signed_bool(value, "releasedOnlyToRomLoader", True)
    _signed_bool(value, "romLoaderSessionActive", True)
    _signed_bool(value, "secondStageBootObserved", False)
    _plain_uint(value["waferVersionMajor"], 32, "interlock wafer revision", minimum=3)
    if _plain_uint(value["codingScheme"], 32, "interlock coding scheme") != 0:
        fail("interlock coding scheme must be ESP32 NONE/0")
    if action is None:
        if (
            _plain_uint(value["observedFlashCryptCount"], 8, "initial FLASH_CRYPT_CNT") != 0
            or _plain_uint(value["observedSecureVersionEffective"], 32, "initial floor effective") != 0
            or _plain_uint(value["observedSecureVersionRaw"], 32, "initial floor raw") != 0
            or _plain_uint(value["observedWrDis"], 16, "initial WR_DIS") != 0
        ):
            raise SignedMismatch("signed physical identity preflight is not pristine")
        _signed_bool(value, "observedUartDownloadDisabled", False)
    else:
        # The release-bound value is checked by validate_evidence, which has
        # access to the immutable plan.  This helper validates only the signed
        # physical observation's shape and action-independent preconditions.
        _plain_uint(value["observedSecureVersionRaw"], 32, "interlock floor raw")
        expected_wr_dis = 0 if action in {ACTION_FLOOR, ACTION_PRELOCK} else PREFINAL_WR_DIS
        if _plain_uint(value["observedWrDis"], 16, "interlock WR_DIS") != expected_wr_dis:
            raise SignedMismatch("signed interlock WR_DIS precondition is wrong")
        _signed_bool(value, "observedUartDownloadDisabled", False)
    return value


def validate_evidence(
    encoded: bytes,
    plan: Mapping[str, object],
    plan_sha256: str,
    authorities: TrustedAuthorities,
    *,
    expected_kind: str,
    expected_head: str,
    expected_sequence: int,
    now: datetime,
    expected_action: str | None = None,
) -> tuple[dict[str, object], str]:
    evidence = decode_canonical_object(encoded, "factory ceremony evidence")
    _require_keys(evidence, EVIDENCE_KEYS, "factory ceremony evidence")
    if type(evidence["schema"]) is not int or evidence["schema"] != EVIDENCE_SCHEMA:
        fail("factory ceremony evidence schema is invalid")
    if evidence["domain"] != EVIDENCE_DOMAIN or evidence["kind"] != expected_kind:
        fail("factory ceremony evidence domain/kind mismatch")
    board = plan["board"]
    assert isinstance(board, dict)
    if (
        evidence["ceremonyIdHex"] != plan["ceremonyIdHex"]
        or evidence["planSha256"] != plan_sha256
        or evidence["boardIdHex"] != board["boardIdHex"]
        or evidence["efuseMacHex"] != board["efuseMacHex"]
        or evidence["journalHeadSha256"] != expected_head
        or type(evidence["journalSequence"]) is not int
        or evidence["journalSequence"] != expected_sequence
    ):
        fail("factory ceremony evidence board/plan/transcript binding mismatch")
    _require_hex(evidence["nonceHex"], 32, "evidence nonce")
    observed = _utc_seconds(evidence["observedAtUtc"], "evidence observedAtUtc")
    normalized_now = now.astimezone(UTC)
    if observed > normalized_now or normalized_now - observed > MAX_EVIDENCE_AGE:
        fail("factory ceremony evidence is stale or from the future")
    plan_created = _utc_seconds(plan["createdAtUtc"], "plan createdAtUtc")
    plan_expires = _utc_seconds(plan["expiresAtUtc"], "plan expiresAtUtc")
    if not plan_created <= observed <= plan_expires or normalized_now > plan_expires:
        fail("factory ceremony evidence is outside the plan validity window")
    role = EVIDENCE_SIGNER_ROLE.get(expected_kind)
    if role is None or evidence["producerRole"] != role:
        fail("factory ceremony evidence producer role is invalid")
    key = authorities.by_role(role)
    if evidence["producerSpkiSha256"] != public_key_spki_sha256(key):
        fail("factory ceremony evidence producer key is not plan-anchored")
    tbs = dict(evidence)
    signature = tbs.pop("signatureHex")
    verify_raw_low_s_signature(
        key, EVIDENCE_DOMAIN, canonical_json(tbs), signature, "factory ceremony evidence"
    )
    if expected_kind in {"identity-preflight", "mutation-interlock"}:
        interlock = _validate_interlock_payload(evidence["payload"], expected_action)
        if (
            interlock["waferVersionMajor"] != board["waferVersionMajor"]
            or interlock["codingScheme"] != board["codingScheme"]
        ):
            fail("fixture interlock chip identity differs from the immutable plan")
        if expected_kind == "mutation-interlock":
            assert expected_action is not None
            release = plan["release"]
            assert isinstance(release, dict)
            secure_version = _plain_uint(
                release["secureVersion"], 32, "plan secureVersion", minimum=1
            )
            expected_floor_raw = (
                0 if expected_action == ACTION_FLOOR else (1 << secure_version) - 1
            )
            if interlock["observedSecureVersionRaw"] != expected_floor_raw:
                raise SignedMismatch(
                    "signed interlock anti-rollback floor precondition is wrong"
                )
    return evidence, sha256_bytes(encoded)


APPROVAL_KEYS = {
    "action",
    "approvalAuthoritySpkiSha256",
    "approvalKind",
    "boardIdHex",
    "capability",
    "ceremonyIdHex",
    "domain",
    "evidenceSha256",
    "expiresAtUtc",
    "expectedPhase",
    "issuedAtUtc",
    "journalHeadSha256",
    "journalSequence",
    "planSha256",
    "schema",
    "semanticIntentionSha256",
    "signatureHex",
    "tokenIdHex",
}


def validate_approval(
    encoded: bytes,
    plan: Mapping[str, object],
    plan_sha256: str,
    authorities: TrustedAuthorities,
    *,
    action: str,
    approval_kind: str,
    expected_phase: str,
    expected_head: str,
    expected_sequence: int,
    evidence_sha256: str,
    semantic_intention_sha256: str,
    now: datetime,
    used_token_ids: set[str],
) -> tuple[dict[str, object], str]:
    token = decode_canonical_object(encoded, "factory approval capability")
    _require_keys(token, APPROVAL_KEYS, "factory approval capability")
    if type(token["schema"]) is not int or token["schema"] != APPROVAL_SCHEMA:
        fail("factory approval capability schema is invalid")
    if token["domain"] != APPROVAL_DOMAIN:
        fail("factory approval capability domain is invalid")
    expected_capability = (
        RECOVERY_CAPABILITY if approval_kind == "recovery" else ACTION_CAPABILITIES[action]
    )
    board = plan["board"]
    assert isinstance(board, dict)
    if (
        token["approvalKind"] != approval_kind
        or token["action"] != action
        or token["capability"] != expected_capability
        or token["ceremonyIdHex"] != plan["ceremonyIdHex"]
        or token["planSha256"] != plan_sha256
        or token["boardIdHex"] != board["boardIdHex"]
        or token["expectedPhase"] != expected_phase
        or token["journalHeadSha256"] != expected_head
        or type(token["journalSequence"]) is not int
        or token["journalSequence"] != expected_sequence
        or token["evidenceSha256"] != evidence_sha256
        or token["semanticIntentionSha256"] != semantic_intention_sha256
    ):
        fail("factory approval capability binding mismatch")
    token_id = _require_hex(token["tokenIdHex"], 32, "approval token ID")
    if token_id in used_token_ids:
        fail("factory approval capability was already consumed")
    issued = _utc_seconds(token["issuedAtUtc"], "approval issuedAtUtc")
    expires = _utc_seconds(token["expiresAtUtc"], "approval expiresAtUtc")
    normalized_now = now.astimezone(UTC)
    plan_created = _utc_seconds(plan["createdAtUtc"], "plan createdAtUtc")
    plan_expires = _utc_seconds(plan["expiresAtUtc"], "plan expiresAtUtc")
    if (
        expires <= issued
        or expires - issued > MAX_APPROVAL_LIFETIME
        or normalized_now < issued
        or normalized_now > expires
    ):
        fail("factory approval capability is stale, premature, or too long-lived")
    if (
        issued < plan_created
        or expires > plan_expires
        or normalized_now < plan_created
        or normalized_now > plan_expires
    ):
        fail("factory approval capability is outside the immutable plan validity window")
    if token["approvalAuthoritySpkiSha256"] != public_key_spki_sha256(authorities.approval):
        fail("factory approval capability key is not plan-anchored")
    tbs = dict(token)
    signature = tbs.pop("signatureHex")
    verify_raw_low_s_signature(
        authorities.approval,
        APPROVAL_DOMAIN,
        canonical_json(tbs),
        signature,
        "factory approval capability",
    )
    return token, sha256_bytes(encoded)


def action_semantic_intention(plan: Mapping[str, object], action: str) -> tuple[dict[str, object], str]:
    actions = plan["actions"]
    assert isinstance(actions, dict)
    record = actions[action]
    assert isinstance(record, dict)
    encoded = canonical_json(record)
    return record, domain_digest(b"RangeLink-v2/factory-action-intention-v1\x00", encoded)


def event_digest(event_without_digest: Mapping[str, object]) -> str:
    return domain_digest(EVENT_DOMAIN, canonical_json(event_without_digest))


def make_event(
    *,
    ceremony_id: str,
    plan_sha256: str,
    sequence: int,
    previous_digest: str,
    phase_before: str,
    phase_after: str,
    kind: str,
    recorded_at: datetime,
    event_nonce_hex: str,
    payload: Mapping[str, object],
) -> dict[str, object]:
    record: dict[str, object] = {
        "ceremonyIdHex": ceremony_id,
        "eventKind": kind,
        "eventNonceHex": _require_hex(event_nonce_hex, 32, "event nonce"),
        "phaseAfter": phase_after,
        "phaseBefore": phase_before,
        "planSha256": plan_sha256,
        "previousEventSha256": previous_digest,
        "recordedAtUtc": utc_text(recorded_at),
        "schema": EVENT_SCHEMA,
        "sequence": sequence,
        "payload": dict(payload),
    }
    record["eventSha256"] = event_digest(record)
    return record


EVENT_KEYS = {
    "ceremonyIdHex",
    "eventKind",
    "eventNonceHex",
    "eventSha256",
    "payload",
    "phaseAfter",
    "phaseBefore",
    "planSha256",
    "previousEventSha256",
    "recordedAtUtc",
    "schema",
    "sequence",
}


def validate_event_shape(
    record: object,
    *,
    ceremony_id: str,
    plan_sha256: str,
    sequence: int,
    previous_digest: str,
) -> dict[str, object]:
    event = _require_keys(record, EVENT_KEYS, "factory ceremony event")
    if type(event["schema"]) is not int or event["schema"] != EVENT_SCHEMA:
        fail("factory ceremony event schema is invalid")
    if (
        event["ceremonyIdHex"] != ceremony_id
        or event["planSha256"] != plan_sha256
        or type(event["sequence"]) is not int
        or event["sequence"] != sequence
        or event["previousEventSha256"] != previous_digest
    ):
        fail("factory ceremony event chain binding mismatch")
    _require_hex(event["eventNonceHex"], 32, "event nonce")
    _utc_seconds(event["recordedAtUtc"], "event recordedAtUtc")
    digest = _require_sha256(event["eventSha256"], "event digest")
    tbs = dict(event)
    tbs.pop("eventSha256")
    if event_digest(tbs) != digest:
        fail("factory ceremony event digest mismatch")
    if event["phaseBefore"] not in ALL_PHASES and event["phaseBefore"] != "none":
        fail("factory ceremony event phaseBefore is invalid")
    if event["phaseAfter"] not in ALL_PHASES:
        fail("factory ceremony event phaseAfter is invalid")
    return event


def validate_signed_readback_payload(
    kind: str,
    payload: object,
    plan: Mapping[str, object],
    *,
    action: str | None = None,
    intent_sha256: str | None = None,
    authorities: TrustedAuthorities | None = None,
) -> dict[str, object]:
    release = plan["release"]
    board = plan["board"]
    actions = plan["actions"]
    assert isinstance(release, dict) and isinstance(board, dict) and isinstance(actions, dict)
    secure_version = release["secureVersion"]
    assert type(secure_version) is int
    raw_floor = (1 << secure_version) - 1
    if kind == "floor-readback":
        fields = _require_keys(
            payload,
            {
                "action",
                "intentSha256",
                "secondStageBootObserved",
                "secureVersionEffective",
                "secureVersionRaw",
                "secureVersionReadable",
                "secureVersionWriteable",
            },
            "floor readback payload",
        )
        _expect_action_intent(fields, ACTION_FLOOR, intent_sha256)
        raw = _plain_uint(fields["secureVersionRaw"], 32, "floor raw readback")
        effective = _plain_uint(fields["secureVersionEffective"], 32, "floor effective readback")
        if raw != raw_floor or effective != raw.bit_count() or effective != secure_version:
            raise SignedMismatch("signed floor readback is lower, higher, or noncontiguous")
        _signed_bool(fields, "secureVersionReadable", True)
        _signed_bool(fields, "secureVersionWriteable", True)
        _signed_bool(fields, "secondStageBootObserved", False)
    elif kind == "prelock-readback":
        fields = _require_keys(
            payload,
            {
                "action",
                "approvedEfuseBatchReviewSha256",
                "flashCryptConfig",
                "flashCryptCount",
                "intentSha256",
                "secureBootEnabled",
                "secureVersionEffective",
                "secureVersionRaw",
                "secureVersionWriteable",
                "uartDownloadDisabled",
                "wrDisValue",
            },
            "prelock readback payload",
        )
        _expect_action_intent(fields, ACTION_PRELOCK, intent_sha256)
        expected_review = actions[ACTION_PRELOCK]["parameters"]["approvedEfuseBatchReviewSha256"]
        if (
            fields["approvedEfuseBatchReviewSha256"] != expected_review
            or _plain_uint(fields["flashCryptConfig"], 8, "FLASH_CRYPT_CONFIG") != 0xF
            or _plain_uint(fields["flashCryptCount"], 8, "FLASH_CRYPT_CNT") != 0x7F
            or _plain_uint(fields["secureVersionRaw"], 32, "prelock floor raw") != raw_floor
            or _plain_uint(fields["secureVersionEffective"], 32, "prelock floor effective") != secure_version
            or _plain_uint(fields["wrDisValue"], 16, "prelock WR_DIS") != PREFINAL_WR_DIS
        ):
            raise SignedMismatch("signed prelock readback does not match the exact approved state")
        _signed_bool(fields, "secureBootEnabled", True)
        _signed_bool(fields, "secureVersionWriteable", True)
        _signed_bool(fields, "uartDownloadDisabled", False)
    elif kind == "flash-readback":
        fields = _require_keys(
            payload,
            {
                "action",
                "allAddressBindingsMatched",
                "allArtifactDigestsMatched",
                "encryptedFlashReadbackManifestSha256",
                "intentSha256",
                "uartDownloadDisabled",
            },
            "flash readback payload",
        )
        _expect_action_intent(fields, ACTION_FLASH, intent_sha256)
        _require_sha256(fields["encryptedFlashReadbackManifestSha256"], "encrypted flash readback manifest")
        _signed_bool(fields, "allAddressBindingsMatched", True)
        _signed_bool(fields, "allArtifactDigestsMatched", True)
        _signed_bool(fields, "uartDownloadDisabled", False)
    elif kind == "uart-open-acceptance":
        fields = _require_keys(
            payload,
            {
                "hardwareSecurityExceptFinalUartPassed",
                "offlineHealthPassed",
                "productionCredentialsEnabled",
                "releaseJsonSha256",
                "result",
                "runningImageSha256",
                "transcriptSha256",
                "uartDownloadDisabled",
            },
            "UART-open acceptance payload",
        )
        if (
            fields["result"] != "passed"
            or fields["releaseJsonSha256"] != release["releaseJsonSha256"]
            or fields["runningImageSha256"] != release["signedImageSha256"]
        ):
            raise SignedMismatch("UART-open acceptance is not bound to the approved release")
        _require_sha256(fields["transcriptSha256"], "UART-open acceptance transcript")
        _signed_bool(fields, "hardwareSecurityExceptFinalUartPassed", True)
        _signed_bool(fields, "offlineHealthPassed", True)
        _signed_bool(fields, "productionCredentialsEnabled", False)
        _signed_bool(fields, "uartDownloadDisabled", False)
    elif kind == "final-readback":
        fields = _require_keys(
            payload,
            {
                "action",
                "finalAllEfuseReadbackSha256",
                "finalUartEfuseBatchReceiptSha256",
                "intentSha256",
                "secureVersionEffective",
                "secureVersionRaw",
                "secureVersionWriteable",
                "uartDownloadDisabled",
                "wrDisBit2Set",
                "wrDisBit9Set",
                "wrDisValue",
            },
            "final UART readback payload",
        )
        _expect_action_intent(fields, ACTION_FINAL, intent_sha256)
        _require_sha256(fields["finalAllEfuseReadbackSha256"], "final all-eFuse readback")
        _require_sha256(fields["finalUartEfuseBatchReceiptSha256"], "final UART batch receipt")
        if (
            _plain_uint(fields["wrDisValue"], 16, "final WR_DIS") != FINAL_WR_DIS
            or _plain_uint(fields["secureVersionRaw"], 32, "final floor raw") != raw_floor
            or _plain_uint(fields["secureVersionEffective"], 32, "final floor effective") != secure_version
        ):
            raise SignedMismatch("signed final UART/eFuse state is partial or has extra bits")
        _signed_bool(fields, "wrDisBit2Set", True)
        _signed_bool(fields, "wrDisBit9Set", False)
        _signed_bool(fields, "uartDownloadDisabled", True)
        _signed_bool(fields, "secureVersionWriteable", True)
    elif kind == "post-lock-runtime-acceptance":
        fields = _require_keys(
            payload,
            RUNTIME_RECEIPT_KEYS,
            "post-lock runtime receipt payload",
        )
        if (
            fields["receiptDomain"] != RUNTIME_RECEIPT_DOMAIN
            or fields["result"] != "passed"
            or fields["boardIdHex"] != board["boardIdHex"]
            or fields["ceremonyIdHex"] != plan["ceremonyIdHex"]
            or fields["releaseJsonSha256"] != release["releaseJsonSha256"]
            or fields["runningImageSha256"] != release["signedImageSha256"]
            or fields["runningOtaState"] != "VALID"
            or _plain_uint(fields["runningSecureVersion"], 32, "runtime secure version") != secure_version
            or _plain_uint(fields["hardwareSecureFloor"], 32, "runtime hardware floor") != secure_version
            or _plain_uint(
                fields["persistentInstalledSoftwareVersion"],
                64,
                "persistent installed software version",
                minimum=1,
            )
            != int(str(release["softwareVersion"]))
            or _plain_uint(
                fields["persistentMinimumSecureVersion"],
                32,
                "persistent minimum secure version",
                minimum=1,
            )
            != secure_version
        ):
            raise SignedMismatch("post-lock runtime receipt does not match the board/release/floor")
        _require_hex(fields["challengeNonceHex"], 32, "runtime challenge")
        boot_nonce = _require_hex(fields["bootNonceHex"], 32, "runtime boot nonce")
        if boot_nonce in {fields["challengeNonceHex"], plan["ceremonyIdHex"]}:
            raise SignedMismatch("runtime boot nonce is not independent")
        _plain_uint(fields["bootCounter"], 64, "runtime boot counter", minimum=1)
        _require_sha256(fields["runtimeTranscriptSha256"], "runtime transcript")
        _utc_seconds(fields["observedAtUtc"], "runtime receipt observedAtUtc")
        _signed_bool(fields, "offlineHealthPassed", True)
        hardware = fields["hardwareSecurity"]
        if (
            not isinstance(hardware, dict)
            or set(hardware) != RUNTIME_SECURITY_FIELDS
            or any(value is not True for value in hardware.values())
        ):
            raise SignedMismatch("post-lock runtime hardware security is incomplete")
        if authorities is None:
            fail("board identity authority is required for runtime receipt verification")
        runtime_tbs = dict(fields)
        board_signature = runtime_tbs.pop("boardSignatureHex")
        verify_raw_low_s_signature(
            authorities.board_identity,
            RUNTIME_RECEIPT_DOMAIN,
            canonical_json(runtime_tbs) + b"\n",
            board_signature,
            "board runtime receipt",
        )
    elif kind == "factory-authority-readback":
        fields = _require_keys(
            payload,
            {
                "allArtifactBindingsVerified",
                "allEfusesVerified",
                "boardRuntimeReceiptFrameSha256",
                "boardRuntimeReceiptProjectionSha256",
                "deviceProductionReadbackSha256",
                "finalStage",
                "result",
                "runtimeReceiptEvidenceSha256",
            },
            "factory authority readback payload",
        )
        if fields["result"] != "passed" or fields["finalStage"] != "deviceProductionReady-post-lock":
            raise SignedMismatch("factory authority readback is not a passed post-lock result")
        _require_sha256(fields["deviceProductionReadbackSha256"], "device production readback")
        _require_sha256(fields["boardRuntimeReceiptFrameSha256"], "board runtime receipt frame")
        _require_sha256(fields["boardRuntimeReceiptProjectionSha256"], "board runtime receipt host projection")
        _require_sha256(fields["runtimeReceiptEvidenceSha256"], "runtime receipt evidence")
        _signed_bool(fields, "allArtifactBindingsVerified", True)
        _signed_bool(fields, "allEfusesVerified", True)
    else:
        fail(f"unsupported signed readback kind: {kind}")
    assert isinstance(fields, dict)
    return fields


def runtime_receipt_binding_digests(payload: object) -> tuple[str, str]:
    """Reconstruct the only valid RFR1 frame and host projection digests."""

    fields = _require_keys(
        payload, RUNTIME_RECEIPT_KEYS, "post-lock runtime receipt binding"
    )
    signature_hex = _require_hex(
        fields["boardSignatureHex"], 64, "board runtime receipt signature"
    )
    tbs = dict(fields)
    tbs.pop("boardSignatureHex")
    encoded_tbs = canonical_json(tbs) + b"\n"
    if len(encoded_tbs) > 2048:
        fail("board runtime receipt TBS exceeds the RFR1 limit")
    frame = (
        b"RFR1"
        + (1).to_bytes(2, "big")
        + len(encoded_tbs).to_bytes(2, "big")
        + encoded_tbs
        + bytes.fromhex(signature_hex)
    )
    return (
        sha256_bytes(frame),
        sha256_bytes(canonical_json(fields) + b"\n"),
    )


def _expect_action_intent(fields: Mapping[str, object], action: str, intent_sha256: str | None) -> None:
    if fields["action"] != action or fields["intentSha256"] != intent_sha256:
        fail("signed readback is bound to the wrong mutation intent")


def _signed_bool(fields: Mapping[str, object], name: str, expected: bool) -> None:
    value = fields[name]
    if type(value) is not bool:
        fail(f"signed readback {name} must be boolean")
    if value is not expected:
        raise SignedMismatch(f"signed readback {name} contradicts the approved target")


def make_mutation_intent(
    plan: Mapping[str, object],
    plan_sha256: str,
    *,
    action: str,
    event_sequence: int,
    event_sha256: str,
    previous_head: str,
    approval: Mapping[str, object],
    fixture_evidence: Mapping[str, object],
) -> tuple[dict[str, object], bytes, str]:
    intention, intention_sha256 = action_semantic_intention(plan, action)
    board = plan["board"]
    assert isinstance(board, dict)
    intent: dict[str, object] = {
        "action": action,
        "approvalCapability": dict(approval),
        "boardIdHex": board["boardIdHex"],
        "ceremonyIdHex": plan["ceremonyIdHex"],
        "domain": INTENT_DOMAIN,
        "efuseMacHex": board["efuseMacHex"],
        "fixtureEvidence": dict(fixture_evidence),
        "journalEventSha256": event_sha256,
        "journalSequence": event_sequence,
        "noHardwareBackendIncluded": True,
        "planSha256": plan_sha256,
        "previousJournalHeadSha256": previous_head,
        "schema": INTENT_SCHEMA,
        "semanticIntention": dict(intention),
        "semanticIntentionSha256": intention_sha256,
    }
    encoded = canonical_json(intent)
    return intent, encoded, domain_digest(b"RangeLink-v2/factory-mutation-intent-digest-v1\x00", encoded)


INTENT_KEYS = {
    "action",
    "approvalCapability",
    "boardIdHex",
    "ceremonyIdHex",
    "domain",
    "efuseMacHex",
    "fixtureEvidence",
    "journalEventSha256",
    "journalSequence",
    "noHardwareBackendIncluded",
    "planSha256",
    "previousJournalHeadSha256",
    "schema",
    "semanticIntention",
    "semanticIntentionSha256",
}


def validate_mutation_intent(
    encoded: bytes,
    journal_event: Mapping[str, object],
    plan: Mapping[str, object],
    plan_sha256: str,
    authorities: TrustedAuthorities,
    *,
    now: datetime,
) -> tuple[dict[str, object], str]:
    """Independent verifier contract for a future external hardware backend."""

    intent = decode_canonical_object(encoded, "factory mutation intent")
    _require_keys(intent, INTENT_KEYS, "factory mutation intent")
    if type(intent["schema"]) is not int or intent["schema"] != INTENT_SCHEMA:
        fail("factory mutation intent schema is invalid")
    if intent["domain"] != INTENT_DOMAIN or intent["noHardwareBackendIncluded"] is not True:
        fail("factory mutation intent domain/hardware-boundary marker is invalid")
    action = intent["action"]
    if not isinstance(action, str) or action not in ACTION_TRANSITIONS:
        fail("factory mutation intent action is invalid")
    board = plan["board"]
    assert isinstance(board, dict)
    if (
        intent["ceremonyIdHex"] != plan["ceremonyIdHex"]
        or intent["planSha256"] != plan_sha256
        or intent["boardIdHex"] != board["boardIdHex"]
        or intent["efuseMacHex"] != board["efuseMacHex"]
    ):
        fail("factory mutation intent board/plan binding mismatch")
    sequence = _plain_uint(intent["journalSequence"], 32, "intent journal sequence", minimum=1)
    previous = _require_sha256(intent["previousJournalHeadSha256"], "intent previous head")
    event = validate_event_shape(
        journal_event,
        ceremony_id=str(plan["ceremonyIdHex"]),
        plan_sha256=plan_sha256,
        sequence=sequence,
        previous_digest=previous,
    )
    required_phase, pending_phase = ACTION_TRANSITIONS[action]
    if (
        event["eventKind"] != "mutation-intent-started"
        or event["phaseBefore"] != required_phase
        or event["phaseAfter"] != pending_phase
        or intent["journalEventSha256"] != event["eventSha256"]
    ):
        fail("factory mutation intent journal-event binding mismatch")
    event_payload = _require_keys(
        event["payload"],
        {
            "action",
            "approvalCapability",
            "fixtureEvidence",
            "semanticIntentionSha256",
        },
        "mutation intent event payload",
    )
    if (
        event_payload["action"] != action
        or event_payload["approvalCapability"] != intent["approvalCapability"]
        or event_payload["fixtureEvidence"] != intent["fixtureEvidence"]
    ):
        fail("factory mutation intent payload differs from the durable event")
    intention, semantic_sha = action_semantic_intention(plan, action)
    if (
        intent["semanticIntention"] != intention
        or intent["semanticIntentionSha256"] != semantic_sha
        or event_payload["semanticIntentionSha256"] != semantic_sha
    ):
        fail("factory mutation intent semantic intention mismatch")
    fixture, fixture_sha = validate_evidence(
        canonical_json(intent["fixtureEvidence"]),
        plan,
        plan_sha256,
        authorities,
        expected_kind="mutation-interlock",
        expected_head=previous,
        expected_sequence=sequence,
        now=now,
        expected_action=action,
    )
    approval, _ = validate_approval(
        canonical_json(intent["approvalCapability"]),
        plan,
        plan_sha256,
        authorities,
        action=action,
        approval_kind="mutation",
        expected_phase=required_phase,
        expected_head=previous,
        expected_sequence=sequence,
        evidence_sha256=fixture_sha,
        semantic_intention_sha256=semantic_sha,
        now=now,
        used_token_ids=set(),
    )
    del fixture, approval
    return intent, domain_digest(
        b"RangeLink-v2/factory-mutation-intent-digest-v1\x00", encoded
    )


def readback_kind_for_action(action: str) -> str:
    return {
        ACTION_FLOOR: "floor-readback",
        ACTION_PRELOCK: "prelock-readback",
        ACTION_FLASH: "flash-readback",
        ACTION_FINAL: "final-readback",
    }[action]


def pending_action_for_phase(phase: str) -> str | None:
    return {
        PHASE_FLOOR_PENDING: ACTION_FLOOR,
        PHASE_PRELOCK_PENDING: ACTION_PRELOCK,
        PHASE_FLASH_PENDING: ACTION_FLASH,
        PHASE_FINAL_PENDING: ACTION_FINAL,
    }.get(phase)


def confirmed_phase_for_action(action: str) -> str:
    return {
        ACTION_FLOOR: PHASE_FLOOR_CONFIRMED,
        ACTION_PRELOCK: PHASE_PRELOCK_CONFIRMED,
        ACTION_FLASH: PHASE_FLASH_CONFIRMED,
        ACTION_FINAL: PHASE_FINAL_CONFIRMED,
    }[action]
