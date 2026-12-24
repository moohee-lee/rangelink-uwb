#!/usr/bin/env python3
"""Verify signed post-lock factory readback without contacting or mutating hardware."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from factory_dry_run_common import FACTORY_WR_DIS_FINAL_MASK, locate_tool
from factory_dry_run_common import (
    FACTORY_WR_DIS_PREFINAL_MASK,
    factory_required_execution_order,
)
from ota_release_common import (
    P256_ORDER,
    RELEASE_SPEC_SCHEMA,
    OtaReleaseError,
    _decode_json_object,
    _read_integrity_file,
    _spec_from_release_record,
    canonical_json,
    factory_policy_record,
)
from validate_factory_bundle import BundleValidationError, MANIFEST_KEYS, validate_bundle
from validate_factory_dry_run import (
    EXPECTED_IMAGE_LAYOUT,
    EXPECTED_SOURCE_IDS,
    load_plan,
    strict_equal,
    validate_efuse_plan,
    validate_plan_invariants,
)
from factory_release_binding import (
    ApprovedFactoryRelease,
    FactoryDryRunError,
    parse_factory_release_binding,
    validate_approved_factory_release,
)


READBACK_SCHEMA = 2
READBACK_SIGNATURE_DOMAIN = factory_policy_record()["readbackSignatureDomain"].encode(
    "ascii"
)
RUNTIME_RECEIPT_DOMAIN = factory_policy_record()[
    "runtimeAcceptanceReceiptDomain"
].encode("ascii")
READBACK_STAGE = factory_policy_record()["signedReadbackStage"]
FACTORY_ARTIFACT_FILES = {
    "approvedEfuseBatchReviewSha256": "approved-efuse-batch-review.json",
    "dryRunJsonSha256": "factory-dry-run.json",
    "encryptedFlashReadbackManifestSha256": "encrypted-flash-readback-manifest.json",
    "finalAllEfuseReadbackSha256": "final-all-efuse-readback.json",
    "finalUartEfuseBatchReceiptSha256": "final-uart-efuse-batch-receipt.json",
    "nvsKeysCiphertextSha256": "nvs-keys.ciphertext.bin",
    "preLockExecutionReadbackSha256": "prelock-execution-readback.json",
    "protectedNvsCiphertextSha256": "protected-nvs.ciphertext.bin",
}
FACTORY_BUNDLE_COPY_FILE = "factory-bundle.json"
RUNTIME_TRANSCRIPT_FILE = "post-lock-runtime-transcript.json"
FACTORY_EVENT_SCHEMA = 1
FACTORY_CONTEXT_KEYS = {
    "boardIdHex",
    "buildEvidenceSha256",
    "ceremonyIdHex",
    "factoryBundleJsonSha256",
    "factoryDryRunJsonSha256",
    "releaseJsonSha256",
    "releaseSpecSha256",
    "secureVersion",
    "signedBootloaderSha256",
    "signedImageSha256",
    "softwareVersion",
}


class DeviceReadbackError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise DeviceReadbackError(message)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        fail(f"{label} must be lowercase SHA-256 hex")
    return value


def _load_public_key(
    path: Path, label: str, *, allow_raw_uncompressed_sec1: bool = False
) -> tuple[ec.EllipticCurvePublicKey, str, bytes]:
    try:
        _, encoded = _read_integrity_file(
            path, f"{label} public key", maximum=64 * 1024
        )
        if allow_raw_uncompressed_sec1 and len(encoded) == 65:
            if encoded[0] != 0x04:
                fail(f"{label} raw public key must be uncompressed SEC1")
            key = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), encoded
            )
        else:
            key = serialization.load_pem_public_key(encoded)
    except (OtaReleaseError, ValueError) as error:
        fail(f"{label} public key is invalid: {error}")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        fail(f"{label} public key must be P-256")
    der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return key, _sha256(der), encoded


def _verify_signature(
    domain: bytes,
    tbs: bytes,
    signature_hex: object,
    key: ec.EllipticCurvePublicKey,
    label: str,
) -> None:
    if (
        not isinstance(signature_hex, str)
        or len(signature_hex) != 128
        or any(character not in "0123456789abcdef" for character in signature_hex)
    ):
        fail(f"{label} signature must be exactly 64 raw bytes in lowercase hex")
    signature = bytes.fromhex(signature_hex)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail(f"{label} signature must be canonical raw P-256 low-S")
    try:
        key.verify(
            encode_dss_signature(r, s),
            domain + tbs,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail(f"{label} signature verification failed")


def _utc_seconds(value: object, label: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        fail(f"{label} must be canonical UTC seconds")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        fail(f"{label} is invalid")
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        fail(f"{label} is noncanonical")
    return parsed


def _require_nonzero_hex(value: object, byte_length: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != byte_length * 2
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * (byte_length * 2)
    ):
        fail(f"{label} must be nonzero lowercase {byte_length}-byte hex")
    return value


def _chip_identity_sha256(mac_hex: str, wafer_major: int, coding_scheme: int) -> str:
    return _sha256(
        b"RangeLink-v2/chip-identity-v1\x00"
        + bytes.fromhex(mac_hex)
        + wafer_major.to_bytes(4, "big")
        + coding_scheme.to_bytes(4, "big")
    )


def _validate_factory_artifacts(
    directory: Path,
    factory_execution: dict[str, object],
    runtime_transcript_sha256: str,
    factory_bundle_sha256: str,
) -> dict[str, bytes]:
    if directory.is_symlink():
        fail("factory evidence artifact directory must not be a symlink")
    try:
        root = directory.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"factory evidence artifact directory is unavailable: {error}")
    status = root.stat()
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        fail("factory evidence artifact directory must be current-user mode 700")
    expected_names = set(FACTORY_ARTIFACT_FILES.values()) | {
        FACTORY_BUNDLE_COPY_FILE,
        RUNTIME_TRANSCRIPT_FILE,
    }
    if {entry.name for entry in root.iterdir()} != expected_names:
        fail("factory evidence artifact file allowlist mismatch")
    expected_hashes = {
        file_name: _require_sha256(factory_execution.get(field), field)
        for field, file_name in FACTORY_ARTIFACT_FILES.items()
    }
    expected_hashes[RUNTIME_TRANSCRIPT_FILE] = runtime_transcript_sha256
    expected_hashes[FACTORY_BUNDLE_COPY_FILE] = factory_bundle_sha256
    values: dict[str, bytes] = {}
    for file_name, expected_digest in expected_hashes.items():
        path = root / file_name
        try:
            _, value = _read_integrity_file(
                path,
                f"factory evidence artifact {file_name}",
                maximum=32 * 1024 * 1024,
            )
        except OtaReleaseError as error:
            fail(str(error))
        if not value or _sha256(value) != expected_digest:
            fail(f"factory evidence artifact hash mismatch: {file_name}")
        values[file_name] = value
    return values


def _canonical_event(encoded: bytes, record_type: str) -> dict[str, object]:
    try:
        value = _decode_json_object(encoded, record_type)
    except OtaReleaseError as error:
        fail(str(error))
    if canonical_json(value) != encoded:
        fail(f"{record_type} must be canonical JSON")
    if type(value.get("schema")) is not int or value.get("schema") != FACTORY_EVENT_SCHEMA:
        fail(f"{record_type} schema is invalid")
    if value.get("recordType") != record_type:
        fail(f"{record_type} record type is invalid")
    context = value.get("context")
    if not isinstance(context, dict) or set(context) != FACTORY_CONTEXT_KEYS:
        fail(f"{record_type} context allowlist is invalid")
    return value


def _decode_factory_board_id(value: object) -> str:
    if not isinstance(value, str) or len(value) != 22:
        fail("factory bundle boardId is invalid")
    try:
        decoded = base64.urlsafe_b64decode(value + "==")
    except ValueError as error:
        fail(f"factory bundle boardId is invalid: {error}")
    if len(decoded) != 16 or base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != value:
        fail("factory bundle boardId is noncanonical")
    return decoded.hex()


def _factory_bundle_artifact(
    root: Path,
    manifest: dict[str, object],
    relative: str,
    maximum: int,
) -> bytes:
    artifacts = manifest.get("artifacts")
    metadata = artifacts.get(relative) if isinstance(artifacts, dict) else None
    if not isinstance(metadata, dict) or set(metadata) != {
        "sensitivity",
        "sha256",
        "size",
    }:
        fail(f"factory bundle artifact metadata is invalid: {relative}")
    try:
        _, value = _read_integrity_file(
            root / relative,
            f"factory bundle {relative}",
            maximum=maximum,
            private=relative.startswith("private/"),
        )
    except OtaReleaseError as error:
        fail(str(error))
    if (
        type(metadata.get("size")) is not int
        or len(value) != metadata.get("size")
        or _sha256(value) != metadata.get("sha256")
    ):
        fail(f"factory bundle artifact changed: {relative}")
    return value


def _load_factory_bundle_semantics(
    directory: Path,
) -> tuple[dict[str, object], bytes, bytes, bytes, bytes]:
    if directory.is_symlink():
        fail("factory bundle directory must not be a symlink")
    try:
        root = directory.expanduser().resolve(strict=True)
        status = root.stat()
    except OSError as error:
        fail(f"factory bundle is unavailable: {error}")
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        fail("factory bundle directory must be current-user mode 700")
    try:
        validated = validate_bundle(root)
        _, manifest_bytes = _read_integrity_file(
            root / "factory-bundle.json",
            "actual factory-bundle.json",
            maximum=2 * 1024 * 1024,
            private=True,
        )
        manifest = _decode_json_object(manifest_bytes, "actual factory-bundle.json")
    except (BundleValidationError, OtaReleaseError, OSError, ValueError) as error:
        fail(f"actual factory bundle is invalid: {error}")
    if (
        not isinstance(validated, dict)
        or not strict_equal(validated, manifest)
        or set(manifest) != MANIFEST_KEYS
    ):
        fail("actual factory bundle changed or violates its schema")
    board_public = _factory_bundle_artifact(
        root, manifest, "public/board-identity-public.bin", 65
    )
    nvs_keys = _factory_bundle_artifact(
        root, manifest, "private/nvs-keys.bin", 0x1000
    )
    protected_nvs = _factory_bundle_artifact(
        root, manifest, "private/rangelink-nvs.bin", 0x40000
    )
    if manifest.get("boardIdentityFingerprintSha256") != _sha256(board_public):
        fail("factory bundle board key fingerprint mismatch")
    return manifest, manifest_bytes, board_public, nvs_keys, protected_nvs


def _load_dry_run_semantics(
    directory: Path,
) -> tuple[dict[str, object], bytes, dict[str, dict[str, object]], dict[str, bytes]]:
    if directory.is_symlink():
        fail("factory dry-run directory must not be a symlink")
    try:
        root = directory.expanduser().resolve(strict=True)
        status = root.stat()
    except OSError as error:
        fail(f"factory dry-run is unavailable: {error}")
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        fail("factory dry-run directory must be current-user mode 700")
    try:
        _, plan_bytes = _read_integrity_file(
            root / "factory-dry-run.json",
            "actual factory-dry-run.json",
            maximum=2 * 1024 * 1024,
            private=True,
        )
        plan = _decode_json_object(plan_bytes, "actual factory-dry-run.json")
        validate_plan_invariants(plan)
    except (OtaReleaseError, OSError, ValueError) as error:
        fail(f"actual factory dry-run is invalid: {error}")
    image_list = plan.get("flashImages")
    if not isinstance(image_list, list) or len(image_list) != len(EXPECTED_IMAGE_LAYOUT):
        fail("actual factory dry-run image set is invalid")
    records: dict[str, dict[str, object]] = {}
    values: dict[str, bytes] = {}
    for record in image_list:
        if not isinstance(record, dict) or not isinstance(record.get("name"), str):
            fail("actual factory dry-run image record is invalid")
        name = record["name"]
        if name in records or name not in EXPECTED_IMAGE_LAYOUT:
            fail("actual factory dry-run image name is invalid")
        relative = record.get("output")
        if (
            not isinstance(relative, str)
            or Path(relative).is_absolute()
            or ".." in Path(relative).parts
            or record.get("sourceId") != EXPECTED_SOURCE_IDS[name]
        ):
            fail(f"actual factory dry-run image path/source is invalid: {name}")
        offset, region_size, _ = EXPECTED_IMAGE_LAYOUT[name]
        if (
            type(record.get("offset")) is not int
            or record.get("offset") != offset
            or type(record.get("regionSize")) is not int
            or record.get("regionSize") != region_size
            or type(record.get("outputSize")) is not int
            or record["outputSize"] <= 0
            or record["outputSize"] > region_size
        ):
            fail(f"actual factory dry-run image geometry is invalid: {name}")
        try:
            _, image_bytes = _read_integrity_file(
                root / relative,
                f"actual factory dry-run image {name}",
                maximum=region_size,
                private=True,
            )
        except OtaReleaseError as error:
            fail(str(error))
        if (
            len(image_bytes) != record.get("outputSize")
            or _sha256(image_bytes) != record.get("outputSha256")
        ):
            fail(f"actual factory dry-run image hash mismatch: {name}")
        records[name] = record
        values[name] = image_bytes
    if set(records) != set(EXPECTED_IMAGE_LAYOUT):
        fail("actual factory dry-run image set is incomplete")
    return plan, plan_bytes, records, values


def _event_context(
    event: dict[str, object], expected: dict[str, object], label: str
) -> None:
    if not strict_equal(event.get("context"), expected):
        fail(f"{label} does not bind the exact board/release/build/ceremony context")


def _load_freshness_context(path: Path) -> dict[str, object]:
    try:
        _, encoded = _read_integrity_file(
            path, "runtime freshness context", maximum=4096, private=True
        )
        value = _decode_json_object(encoded, "runtime freshness context")
    except OtaReleaseError as error:
        fail(str(error))
    if canonical_json(value) != encoded or set(value) != {
        "boardIdHex",
        "ceremonyIdHex",
        "minimumExclusiveBootCounter",
        "runtimeChallengeNonceHex",
        "schema",
    }:
        fail("runtime freshness context schema is invalid")
    if type(value.get("schema")) is not int or value.get("schema") != 1:
        fail("runtime freshness context version is invalid")
    _require_nonzero_hex(value.get("boardIdHex"), 16, "freshness board ID")
    _require_nonzero_hex(value.get("ceremonyIdHex"), 32, "freshness ceremony ID")
    _require_nonzero_hex(
        value.get("runtimeChallengeNonceHex"), 32, "freshness runtime challenge"
    )
    counter = value.get("minimumExclusiveBootCounter")
    if type(counter) is not int or counter < 0 or counter > 0xFFFFFFFFFFFFFFFF:
        fail("freshness minimum boot counter is invalid")
    return value


def _validate_semantic_factory_artifacts(
    artifacts: dict[str, bytes],
    expected_context: dict[str, object],
    plan: dict[str, object],
    plan_bytes: bytes,
    image_records: dict[str, dict[str, object]],
    image_values: dict[str, bytes],
    factory_manifest_bytes: bytes,
    bundle_nvs_keys: bytes,
    bundle_protected_nvs: bytes,
    final_efuses: dict[str, object],
    factory_execution: dict[str, object],
    runtime: dict[str, object],
    final_readback_time: datetime,
    runtime_time: datetime,
    signed_time: datetime,
) -> None:
    if artifacts[FACTORY_BUNDLE_COPY_FILE] != factory_manifest_bytes:
        fail("factory artifact copy does not match the actual factory bundle")
    if artifacts["factory-dry-run.json"] != plan_bytes:
        fail("factory artifact copy does not match the actual dry-run")

    planned_changes = plan.get("plannedEfuseChanges")
    if not isinstance(planned_changes, list):
        fail("actual dry-run planned eFuse changes are missing")
    planned_sha256 = _sha256(canonical_json(planned_changes))

    review = _canonical_event(
        artifacts["approved-efuse-batch-review.json"],
        "approved-efuse-batch-review-v1",
    )
    if set(review) != {
        "approved",
        "approvedAtUtc",
        "approvalNonceHex",
        "context",
        "finalAtomicBatchId",
        "plannedEfuseChangesSha256",
        "recordType",
        "requiredFinalWrDisMask",
        "requiredPrefinalWrDisMask",
        "schema",
    }:
        fail("approved eFuse batch review key allowlist is invalid")
    _event_context(review, expected_context, "approved eFuse batch review")
    approval_nonce = _require_nonzero_hex(
        review.get("approvalNonceHex"), 32, "eFuse approval nonce"
    )
    if (
        review.get("approved") is not True
        or review.get("plannedEfuseChangesSha256") != planned_sha256
        or review.get("finalAtomicBatchId")
        != "final-uart-and-shared-write-protect-v1"
        or type(review.get("requiredPrefinalWrDisMask")) is not int
        or review.get("requiredPrefinalWrDisMask") != FACTORY_WR_DIS_PREFINAL_MASK
        or type(review.get("requiredFinalWrDisMask")) is not int
        or review.get("requiredFinalWrDisMask") != FACTORY_WR_DIS_FINAL_MASK
    ):
        fail("approved eFuse batch review policy is invalid")
    review_time = _utc_seconds(review.get("approvedAtUtc"), "eFuse approval time")

    prelock = _canonical_event(
        artifacts["prelock-execution-readback.json"],
        "prelock-execution-readback-v1",
    )
    if set(prelock) != {
        "approvalNonceHex",
        "approvedEfuseBatchReviewSha256",
        "context",
        "observedAtUtc",
        "observedEfuses",
        "recordType",
        "result",
        "schema",
    }:
        fail("prelock readback key allowlist is invalid")
    _event_context(prelock, expected_context, "prelock readback")
    expected_prelock_efuses = json.loads(json.dumps(final_efuses))
    expected_prelock_efuses["UART_DOWNLOAD_DIS"] = False
    expected_prelock_efuses["WR_DIS"]["value"] = FACTORY_WR_DIS_PREFINAL_MASK
    if (
        prelock.get("approvalNonceHex") != approval_nonce
        or prelock.get("approvedEfuseBatchReviewSha256")
        != factory_execution.get("approvedEfuseBatchReviewSha256")
        or prelock.get("result") != "passed"
        or not strict_equal(prelock.get("observedEfuses"), expected_prelock_efuses)
    ):
        fail("prelock eFuse execution/readback semantics are invalid")
    prelock_time = _utc_seconds(prelock.get("observedAtUtc"), "prelock readback time")

    flash = _canonical_event(
        artifacts["encrypted-flash-readback-manifest.json"],
        "encrypted-flash-readback-manifest-v1",
    )
    if set(flash) != {
        "context",
        "flashEncryptionKeySha256",
        "images",
        "observedAtUtc",
        "recordType",
        "result",
        "schema",
    }:
        fail("encrypted flash readback manifest key allowlist is invalid")
    _event_context(flash, expected_context, "encrypted flash readback")
    expected_images: list[dict[str, object]] = []
    for name in sorted(image_records, key=lambda item: image_records[item]["offset"]):
        record = image_records[name]
        plaintext_key = (
            "signedPlaintextSha256"
            if name in {"bootloader", "ota_0"}
            else "flashPlaintextSha256"
        )
        expected_images.append(
            {
                "ciphertextSha256": record["outputSha256"],
                "name": name,
                "offset": record["offset"],
                "readbackResult": "passed",
                "size": record["outputSize"],
                "verifiedPlaintextSha256": record[plaintext_key],
            }
        )
    if (
        flash.get("flashEncryptionKeySha256")
        != factory_execution.get("flashEncryptionKeySha256")
        or flash.get("result") != "passed"
        or not strict_equal(flash.get("images"), expected_images)
    ):
        fail("encrypted flash readback does not bind exact dry-run images")
    flash_time = _utc_seconds(flash.get("observedAtUtc"), "flash readback time")

    nvs_keys = artifacts["nvs-keys.ciphertext.bin"]
    protected_nvs = artifacts["protected-nvs.ciphertext.bin"]
    if (
        nvs_keys != image_values["nvs-keys"]
        or _sha256(bundle_nvs_keys) != image_records["nvs-keys"].get("sourceSha256")
        or protected_nvs != bundle_protected_nvs
        or protected_nvs != image_values["rangelink"]
        or _sha256(bundle_protected_nvs)
        != image_records["rangelink"].get("sourceSha256")
    ):
        fail("NVS ciphertext artifacts do not bind factory bundle/dry-run bytes")

    uart = _canonical_event(
        artifacts["final-uart-efuse-batch-receipt.json"],
        "final-uart-efuse-batch-receipt-v1",
    )
    if set(uart) != {
        "after",
        "approvalNonceHex",
        "approvedEfuseBatchReviewSha256",
        "atomicBatchId",
        "before",
        "context",
        "executedAtUtc",
        "executionNonceHex",
        "recordType",
        "result",
        "schema",
    }:
        fail("final UART eFuse receipt key allowlist is invalid")
    _event_context(uart, expected_context, "final UART eFuse receipt")
    _require_nonzero_hex(uart.get("executionNonceHex"), 32, "UART execution nonce")
    if (
        uart.get("approvalNonceHex") != approval_nonce
        or uart.get("approvedEfuseBatchReviewSha256")
        != factory_execution.get("approvedEfuseBatchReviewSha256")
        or uart.get("atomicBatchId") != "final-uart-and-shared-write-protect-v1"
        or uart.get("before")
        != {"UART_DOWNLOAD_DIS": False, "WR_DIS": FACTORY_WR_DIS_PREFINAL_MASK}
        or uart.get("after")
        != {"UART_DOWNLOAD_DIS": True, "WR_DIS": FACTORY_WR_DIS_FINAL_MASK}
        or uart.get("result") != "passed"
    ):
        fail("final UART/shared-WR_DIS atomic receipt semantics are invalid")
    uart_time = _utc_seconds(uart.get("executedAtUtc"), "final UART batch time")

    final = _canonical_event(
        artifacts["final-all-efuse-readback.json"],
        "final-all-efuse-readback-v1",
    )
    if set(final) != {
        "context",
        "finalUartEfuseBatchReceiptSha256",
        "observedAtUtc",
        "observedEfuses",
        "recordType",
        "result",
        "schema",
    }:
        fail("final all-eFuse readback key allowlist is invalid")
    _event_context(final, expected_context, "final all-eFuse readback")
    if (
        final.get("finalUartEfuseBatchReceiptSha256")
        != factory_execution.get("finalUartEfuseBatchReceiptSha256")
        or final.get("result") != "passed"
        or not strict_equal(final.get("observedEfuses"), final_efuses)
        or final.get("observedAtUtc")
        != final_readback_time.strftime("%Y-%m-%dT%H:%M:%SZ")
    ):
        fail("final all-eFuse readback does not match signed evidence")

    transcript = _canonical_event(
        artifacts[RUNTIME_TRANSCRIPT_FILE], "post-lock-runtime-transcript-v1"
    )
    transcript_fields = {
        "bootCounter",
        "bootNonceHex",
        "challengeNonceHex",
        "context",
        "hardwareSecureFloor",
        "hardwareSecurity",
        "observedAtUtc",
        "offlineHealthPassed",
        "persistentInstalledSoftwareVersion",
        "persistentMinimumSecureVersion",
        "recordType",
        "result",
        "runningImageSha256",
        "runningOtaState",
        "runningSecureVersion",
        "schema",
    }
    if set(transcript) != transcript_fields:
        fail("post-lock runtime transcript key allowlist is invalid")
    _event_context(transcript, expected_context, "post-lock runtime transcript")
    runtime_projection = {
        name: runtime[name]
        for name in transcript_fields
        if name not in {"context", "recordType", "schema"}
    }
    if not strict_equal(
        {name: transcript[name] for name in runtime_projection}, runtime_projection
    ):
        fail("runtime transcript does not match the board-signed runtime receipt")

    if not (
        review_time < prelock_time < flash_time < uart_time < final_readback_time
        <= runtime_time <= signed_time
    ):
        fail("factory semantic artifacts violate the required ceremony chronology")


def _verify_device_production_readback_semantics(
    evidence_path: Path,
    authority_public_key_path: Path,
    board_identity_public_key_path: Path,
    release_json_path: Path,
    factory_bundle_path: Path,
    factory_dry_run_path: Path,
    factory_artifacts_path: Path,
    freshness_context_path: Path,
    cryptographically_approved_release: ApprovedFactoryRelease,
) -> dict[str, object]:
    try:
        _, encoded = _read_integrity_file(
            evidence_path, "device production readback evidence", maximum=64 * 1024
        )
        evidence = _decode_json_object(encoded, "device production readback evidence")
        _, release_bytes = _read_integrity_file(
            release_json_path, "bound release.json", maximum=128 * 1024
        )
        release = _decode_json_object(release_bytes, "bound release.json")
    except OtaReleaseError as error:
        fail(str(error))
    if canonical_json(evidence) != encoded:
        fail("device production readback evidence must be canonical JSON")
    if canonical_json(release) != release_bytes:
        fail("bound release.json must be canonical JSON")
    if release.get("releaseClass") != "production" or release.get(
        "factoryLifecycle"
    ) != factory_policy_record():
        fail("bound release is not an exact production/factory lifecycle artifact")
    if not strict_equal(release, cryptographically_approved_release.record):
        fail("bound release was not authorized by the approved release signatures")
    try:
        spec = _spec_from_release_record(release)
    except OtaReleaseError as error:
        fail(f"bound release contract is invalid: {error}")
    reconstructed_spec = spec.spec_json()
    if spec.target_partition_name != "ota_0" or spec.partition["address"] != 0x30000:
        fail("factory production readback requires the authorized ota_0 image")
    release_spec_sha256 = _require_sha256(
        release.get("releaseSpecSha256"), "release spec"
    )
    if _sha256(canonical_json(reconstructed_spec)) != release_spec_sha256:
        fail("bound release-spec digest is inconsistent")
    release_image = release.get("image")
    if not isinstance(release_image, dict):
        fail("bound release image record is missing")
    signed_image_sha256 = _require_sha256(
        release_image.get("sha256"), "signed release image"
    )
    unsigned_image_sha256 = _require_sha256(
        release_image.get("unsignedLogicalSha256"), "unsigned logical release image"
    )
    secure_boot_digest = _require_sha256(
        release_image.get("secureBootEfuseKeyDigestSha256"),
        "Secure Boot v2 eFuse key digest",
    )
    if set(evidence) != {
        "boardIdentity",
        "ceremonyIdHex",
        "factoryExecution",
        "factoryAuthorityPublicKeySpkiSha256",
        "factoryStage",
        "finalEfuseReadbackAtUtc",
        "observedEfuses",
        "release",
        "runtimeAcceptance",
        "schema",
        "signedAtUtc",
        "signatureDomain",
        "signatureHex",
    }:
        fail("device production readback evidence key allowlist mismatch")
    if type(evidence.get("schema")) is not int or evidence["schema"] != READBACK_SCHEMA:
        fail("device production readback evidence schema is invalid")
    if evidence.get("factoryStage") != READBACK_STAGE:
        fail("device production readback is not the final post-lock stage")
    if evidence.get("signatureDomain") != READBACK_SIGNATURE_DOMAIN.decode("ascii"):
        fail("device production readback signature domain is invalid")
    ceremony_id = _require_nonzero_hex(
        evidence.get("ceremonyIdHex"), 32, "factory ceremony ID"
    )
    final_readback_time = _utc_seconds(
        evidence.get("finalEfuseReadbackAtUtc"), "final eFuse readback time"
    )
    signed_time = _utc_seconds(evidence.get("signedAtUtc"), "factory signature time")
    identity = evidence.get("boardIdentity")
    if not isinstance(identity, dict) or set(identity) != {
        "boardIdHex",
        "boardIdentityPublicKeySha256",
        "chipIdentitySha256",
        "codingScheme",
        "efuseMacHex",
        "factoryBundleJsonSha256",
        "waferVersionMajor",
    }:
        fail("device production readback board identity is invalid")
    board_id = _require_nonzero_hex(identity.get("boardIdHex"), 16, "board ID")
    freshness = _load_freshness_context(freshness_context_path)
    if (
        freshness.get("boardIdHex") != board_id
        or freshness.get("ceremonyIdHex") != ceremony_id
    ):
        fail("runtime freshness context does not match board/ceremony")
    mac_hex = _require_nonzero_hex(identity.get("efuseMacHex"), 6, "eFuse MAC")
    wafer_major = identity.get("waferVersionMajor")
    coding_scheme = identity.get("codingScheme")
    if type(wafer_major) is not int or wafer_major < 3 or wafer_major > 0xFFFFFFFF:
        fail("board wafer revision is invalid")
    if type(coding_scheme) is not int or coding_scheme != 0:
        fail("board coding scheme must be ESP32 NONE/0")
    if _require_sha256(identity.get("chipIdentitySha256"), "chip identity") != (
        _chip_identity_sha256(mac_hex, wafer_major, coding_scheme)
    ):
        fail("chip identity digest does not match canonical eFuse identity")
    factory_bundle_sha256 = _require_nonzero_hex(
        identity.get("factoryBundleJsonSha256"), 32, "factory bundle digest"
    )

    board_public, board_public_fingerprint, board_public_encoded = _load_public_key(
        board_identity_public_key_path,
        "board identity",
        allow_raw_uncompressed_sec1=True,
    )
    if _require_sha256(
        identity.get("boardIdentityPublicKeySha256"), "board identity public key"
    ) != board_public_fingerprint:
        fail("board identity public-key fingerprint mismatch")

    (
        factory_manifest,
        factory_manifest_bytes,
        factory_board_public,
        factory_nvs_keys,
        factory_protected_nvs,
    ) = _load_factory_bundle_semantics(factory_bundle_path)
    try:
        factory_approved_release = parse_factory_release_binding(
            factory_manifest.get("approvedRelease")
        )
    except FactoryDryRunError as error:
        fail(f"factory bundle approved release is invalid: {error}")
    if (
        _sha256(factory_manifest_bytes) != factory_bundle_sha256
        or factory_board_public != board_public_encoded
        or _decode_factory_board_id(factory_manifest.get("boardId")) != board_id
        or factory_manifest.get("softwareVersion") != str(spec.software_version)
        or type(factory_manifest.get("minimumSecureVersion")) is not int
        or factory_manifest.get("minimumSecureVersion") != spec.secure_version
    ):
        fail("actual factory bundle does not match board/release identity")

    dry_run, dry_run_bytes, dry_run_images, dry_run_image_values = (
        _load_dry_run_semantics(factory_dry_run_path)
    )
    dry_run_sha256 = _sha256(dry_run_bytes)
    dry_run_board = dry_run.get("board")
    try:
        approved_release = parse_factory_release_binding(
            dry_run.get("approvedRelease")
        )
    except FactoryDryRunError as error:
        fail(f"factory dry-run approved release is invalid: {error}")
    release_build_evidence = release.get("buildEvidence")
    build_evidence_sha256 = (
        _require_sha256(release_build_evidence.get("sha256"), "release build evidence")
        if isinstance(release_build_evidence, dict)
        and set(release_build_evidence) == {"file", "sha256"}
        and release_build_evidence.get("file") == "production-build-contract.json"
        else None
    )
    if (
        not isinstance(dry_run_board, dict)
        or dry_run_board.get("boardId") != factory_manifest.get("boardId")
        or dry_run_board.get("bundleManifestSha256") != factory_bundle_sha256
        or not strict_equal(approved_release, factory_approved_release)
        or not strict_equal(
            approved_release, cryptographically_approved_release.binding
        )
        or not isinstance(release_build_evidence, dict)
        or approved_release.get("releaseJsonSha256") != _sha256(release_bytes)
        or approved_release.get("releaseSpecSha256") != release_spec_sha256
        or build_evidence_sha256 is None
        or approved_release.get("buildEvidenceSha256") != build_evidence_sha256
        or approved_release.get("signedImageSha256") != signed_image_sha256
        or type(approved_release.get("softwareVersion")) is not int
        or approved_release.get("softwareVersion") != spec.software_version
        or type(approved_release.get("secureVersion")) is not int
        or approved_release.get("secureVersion") != spec.secure_version
        or approved_release.get("targetPartition") != "ota_0"
        or type(approved_release.get("targetPartitionAddress")) is not int
        or approved_release.get("targetPartitionAddress") != 0x30000
        or approved_release.get("productTrustAnchor")
        != spec.product_trust_anchor.record()
        or approved_release.get("secureBootEfuseKeyDigestHex")
        != secure_boot_digest
        or approved_release.get("unsignedLogicalImageSha256")
        != unsigned_image_sha256
    ):
        fail("actual factory dry-run does not bind the exact factory/release/build")
    signed_bootloader_sha256 = _require_sha256(
        approved_release.get("signedBootloaderSha256"),
        "approved signed bootloader",
    )
    expected_source_bindings = {
        "bootloader": (
            approved_release["signedBootloaderSha256"],
            approved_release["signedBootloaderSize"],
            "approved-production-bootloader-sbv2-external-signature",
        ),
        "partition-table": (
            approved_release["partitionsSha256"],
            approved_release["partitionsSize"],
            None,
        ),
        "nvs-keys": (
            _sha256(factory_nvs_keys),
            len(factory_nvs_keys),
            None,
        ),
        "otadata": (
            approved_release["bootApp0Sha256"],
            approved_release["bootApp0Size"],
            None,
        ),
        "ota_0": (
            approved_release["signedImageSha256"],
            approved_release["signedImageSize"],
            "approved-production-release-sbv2-external-signature",
        ),
        "rangelink": (
            _sha256(factory_protected_nvs),
            len(factory_protected_nvs),
            None,
        ),
    }
    for name, (source_sha256, source_size, signed_transform) in (
        expected_source_bindings.items()
    ):
        record = dry_run_images[name]
        plaintext_field = (
            "signedPlaintextSha256"
            if signed_transform is not None
            else "flashPlaintextSha256"
        )
        transforms = record.get("transforms")
        expected_transforms = (
            [
                signed_transform,
                f"esp32-flash-encryption-address-0x{record['offset']:x}",
            ]
            if signed_transform is not None
            else (
                ["esp-idf-nvs-aes-xts-encrypted-in-bundle"]
                if name == "rangelink"
                else [f"esp32-flash-encryption-address-0x{record['offset']:x}"]
            )
        )
        if (
            record.get("sourceSha256") != source_sha256
            or record.get("sourceSize") != source_size
            or record.get(plaintext_field) != source_sha256
            or not strict_equal(transforms, expected_transforms)
        ):
            fail(f"factory dry-run source/release binding mismatch: {name}")

    expected_context: dict[str, object] = {
        "boardIdHex": board_id,
        "buildEvidenceSha256": build_evidence_sha256,
        "ceremonyIdHex": ceremony_id,
        "factoryBundleJsonSha256": factory_bundle_sha256,
        "factoryDryRunJsonSha256": dry_run_sha256,
        "releaseJsonSha256": _sha256(release_bytes),
        "releaseSpecSha256": release_spec_sha256,
        "secureVersion": spec.secure_version,
        "signedBootloaderSha256": signed_bootloader_sha256,
        "signedImageSha256": signed_image_sha256,
        "softwareVersion": spec.software_version,
    }

    bound_release = evidence.get("release")
    expected_release = {
        "releaseJsonSha256": _sha256(release_bytes),
        "releaseSpecSha256": release_spec_sha256,
        "secureBootEfuseKeyDigestHex": secure_boot_digest,
        "secureVersion": spec.secure_version,
        "signedImageSha256": signed_image_sha256,
        "unsignedLogicalImageSha256": unsigned_image_sha256,
    }
    if not isinstance(bound_release, dict) or set(bound_release) != set(
        expected_release
    ):
        fail("device production readback release binding is invalid")
    for name, expected in expected_release.items():
        actual = bound_release.get(name)
        if type(actual) is not type(expected) or actual != expected:
            fail(f"device production readback release binding mismatch: {name}")

    factory_execution = evidence.get("factoryExecution")
    factory_execution_fields = {
        "approvedEfuseBatchReviewSha256",
        "dryRunJsonSha256",
        "encryptedFlashReadbackManifestSha256",
        "flashEncryptionKeySha256",
        "finalAllEfuseReadbackSha256",
        "finalUartEfuseBatchReceiptSha256",
        "nvsKeysCiphertextSha256",
        "preLockExecutionReadbackSha256",
        "protectedNvsCiphertextSha256",
    }
    if not isinstance(factory_execution, dict) or set(factory_execution) != (
        factory_execution_fields
    ):
        fail("factory execution/readback binding is invalid")
    for name in factory_execution_fields:
        _require_nonzero_hex(
            factory_execution.get(name), 32, f"factory execution {name}"
        )
    dry_run_keys = dry_run.get("keys")
    if not isinstance(dry_run_keys, dict) or set(dry_run_keys) != {
        "flashEncryptionKeyPerDevice",
        "flashEncryptionKeySha256",
        "flashEncryptionKeySource",
        "secureBootDigestHex",
        "secureBootPublicKeySha256",
        "secureBootScheme",
        "secureBootSigningMode",
    }:
        fail("factory dry-run key contract is invalid")
    if (
        dry_run_keys.get("flashEncryptionKeyPerDevice") is not True
        or dry_run_keys.get("flashEncryptionKeySource")
        != "operator-private-immutable-snapshot"
        or dry_run_keys.get("secureBootScheme") != "RSA-3072 Secure Boot v2"
        or dry_run_keys.get("secureBootSigningMode")
        != "external-hsm-approved-artifacts-only"
        or _require_sha256(
            dry_run_keys.get("flashEncryptionKeySha256"),
            "dry-run Flash Encryption key",
        )
        != factory_execution.get("flashEncryptionKeySha256")
        or _require_sha256(
            dry_run_keys.get("secureBootDigestHex"),
            "dry-run Secure Boot eFuse digest",
        )
        != secure_boot_digest
    ):
        fail("factory dry-run key digest/mode differs from release execution")
    _require_sha256(
        dry_run_keys.get("secureBootPublicKeySha256"),
        "dry-run Secure Boot public key",
    )
    try:
        validate_efuse_plan(
            dry_run,
            str(factory_execution["flashEncryptionKeySha256"]),
            str(dry_run_keys["secureBootDigestHex"]),
            spec.secure_version,
        )
    except FactoryDryRunError as error:
        fail(f"factory dry-run eFuse plan is invalid: {error}")

    efuses = evidence.get("observedEfuses")
    required_efuses = factory_policy_record()["finalEfuseFields"]
    if not isinstance(required_efuses, dict):
        fail("internal final eFuse policy is invalid")
    if not isinstance(efuses, dict) or set(efuses) != set(required_efuses) | {
        "CODING_SCHEME",
        "MAC",
        "RD_DIS",
        "WAFER_VERSION_MAJOR",
        "WR_DIS",
    }:
        fail("device production readback eFuse allowlist is invalid")
    expected_simple = {
        name: expected
        for name, expected in required_efuses.items()
        if isinstance(expected, (bool, int))
    }
    for name, expected in expected_simple.items():
        if type(efuses.get(name)) is not type(expected) or efuses[name] != expected:
            fail(f"device production readback final eFuse is invalid: {name}")
    if type(efuses.get("SECURE_VERSION")) is not dict:
        fail("SECURE_VERSION readback is invalid")
    secure_version_record = efuses["SECURE_VERSION"]
    if set(secure_version_record) != {
        "effectiveVersion",
        "rawValue",
        "readable",
        "writeable",
    }:
        fail("SECURE_VERSION readback shape is invalid")
    raw_secure_version = secure_version_record.get("rawValue")
    if (
        type(raw_secure_version) is not int
        or raw_secure_version != (1 << spec.secure_version) - 1
        or type(secure_version_record.get("effectiveVersion")) is not int
        or secure_version_record["effectiveVersion"] != raw_secure_version.bit_count()
        or secure_version_record["effectiveVersion"] != spec.secure_version
        or secure_version_record.get("readable") is not True
        or secure_version_record.get("writeable") is not True
    ):
        fail("SECURE_VERSION floor/read-write policy does not match the release")
    block1 = efuses.get("BLOCK1")
    if block1 != {"readable": False, "value": "redacted", "writeable": False}:
        fail("Flash Encryption BLOCK1 is not read/write protected")
    block2 = efuses.get("BLOCK2")
    if block2 != {
        "readable": True,
        "valueHex": secure_boot_digest,
        "writeable": False,
    }:
        fail("Secure Boot v2 BLOCK2 digest/protection mismatch")
    if efuses.get("MAC") != {"readable": True, "valueHex": mac_hex}:
        fail("eFuse MAC readback mismatch")
    if efuses.get("WAFER_VERSION_MAJOR") != {
        "readable": True,
        "value": wafer_major,
    } or efuses.get("CODING_SCHEME") != {
        "readable": True,
        "value": coding_scheme,
    }:
        fail("eFuse chip identity readback mismatch")
    rd_dis = efuses.get("RD_DIS")
    if rd_dis != {"readable": True, "value": 1, "writeable": False}:
        fail("RD_DIS must protect only Flash Encryption BLOCK1")
    wr_dis = efuses.get("WR_DIS")
    if not isinstance(wr_dis, dict) or set(wr_dis) != {"readable", "value"}:
        fail("WR_DIS readback is invalid")
    wr_dis_value = wr_dis.get("value")
    if (
        type(wr_dis_value) is not int
        or wr_dis_value < 0
        or wr_dis_value > 0xFFFF
        or wr_dis.get("readable") is not True
        or wr_dis_value != FACTORY_WR_DIS_FINAL_MASK
    ):
        fail(
            "WR_DIS security key/count/config/control protection or "
            "SECURE_VERSION writability is invalid"
        )

    runtime = evidence.get("runtimeAcceptance")
    if not isinstance(runtime, dict) or set(runtime) != {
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
    }:
        fail("post-lock runtime acceptance receipt is invalid")
    if (
        runtime.get("receiptDomain") != RUNTIME_RECEIPT_DOMAIN.decode("ascii")
        or runtime.get("result") != "passed"
        or runtime.get("boardIdHex") != board_id
        or runtime.get("ceremonyIdHex") != ceremony_id
        or runtime.get("releaseJsonSha256") != _sha256(release_bytes)
        or runtime.get("runningImageSha256") != signed_image_sha256
        or runtime.get("runningOtaState") != "VALID"
        or type(runtime.get("runningSecureVersion")) is not int
        or runtime["runningSecureVersion"] != spec.secure_version
        or type(runtime.get("hardwareSecureFloor")) is not int
        or runtime["hardwareSecureFloor"] != spec.secure_version
        or type(runtime.get("persistentInstalledSoftwareVersion")) is not int
        or runtime["persistentInstalledSoftwareVersion"] != spec.software_version
        or type(runtime.get("persistentMinimumSecureVersion")) is not int
        or runtime["persistentMinimumSecureVersion"] != spec.secure_version
        or runtime.get("offlineHealthPassed") is not True
    ):
        fail("post-lock runtime receipt does not match the board/release/security gate")
    challenge_nonce = _require_nonzero_hex(
        runtime.get("challengeNonceHex"), 32, "runtime challenge nonce"
    )
    boot_nonce = _require_nonzero_hex(
        runtime.get("bootNonceHex"), 32, "runtime boot nonce"
    )
    boot_counter = runtime.get("bootCounter")
    if (
        challenge_nonce != freshness.get("runtimeChallengeNonceHex")
        or boot_nonce in {challenge_nonce, ceremony_id}
        or type(boot_counter) is not int
        or boot_counter <= freshness.get("minimumExclusiveBootCounter")
        or boot_counter > 0xFFFFFFFFFFFFFFFF
    ):
        fail("runtime receipt freshness/boot replay protection failed")
    runtime_transcript_sha256 = _require_sha256(
        runtime.get("runtimeTranscriptSha256"), "post-lock runtime transcript"
    )
    artifact_values = _validate_factory_artifacts(
        factory_artifacts_path,
        factory_execution,
        runtime_transcript_sha256,
        factory_bundle_sha256,
    )
    runtime_time = _utc_seconds(runtime.get("observedAtUtc"), "runtime receipt time")
    if not final_readback_time <= runtime_time <= signed_time:
        fail("factory readback/runtime/signature chronology is invalid")
    hardware = runtime.get("hardwareSecurity")
    expected_hardware = factory_policy_record()["runtimeSecurityStatus"]
    if not isinstance(hardware, dict) or not isinstance(expected_hardware, dict) or set(
        hardware
    ) != set(expected_hardware):
        fail("runtime hardware-security receipt allowlist is invalid")
    for name in expected_hardware:
        if hardware.get(name) is not True:
            fail(f"runtime hardware-security gate failed: {name}")
    _validate_semantic_factory_artifacts(
        artifact_values,
        expected_context,
        dry_run,
        dry_run_bytes,
        dry_run_images,
        dry_run_image_values,
        factory_manifest_bytes,
        factory_nvs_keys,
        factory_protected_nvs,
        efuses,
        factory_execution,
        runtime,
        final_readback_time,
        runtime_time,
        signed_time,
    )
    runtime_tbs = dict(runtime)
    board_signature_hex = runtime_tbs.pop("boardSignatureHex")
    _verify_signature(
        RUNTIME_RECEIPT_DOMAIN,
        canonical_json(runtime_tbs),
        board_signature_hex,
        board_public,
        "board runtime receipt",
    )

    public_key, fingerprint, _ = _load_public_key(
        authority_public_key_path, "factory readback authority"
    )
    if _require_sha256(
        evidence.get("factoryAuthorityPublicKeySpkiSha256"),
        "factory authority key fingerprint",
    ) != fingerprint:
        fail("device production readback authority key fingerprint mismatch")
    tbs_record = dict(evidence)
    signature_hex = tbs_record.pop("signatureHex")
    _verify_signature(
        READBACK_SIGNATURE_DOMAIN,
        canonical_json(tbs_record),
        signature_hex,
        public_key,
        "factory combined readback",
    )
    return evidence


def verify_device_production_readback(
    evidence_path: Path,
    authority_public_key_path: Path,
    board_identity_public_key_path: Path,
    release_json_path: Path,
    factory_bundle_path: Path,
    factory_dry_run_path: Path,
    factory_artifacts_path: Path,
    freshness_context_path: Path,
    approved_release_bundle_path: Path,
    approved_build_output_path: Path,
    approved_signed_bootloader_path: Path,
    secure_boot_public_key_path: Path,
    ota_public_key_path: Path,
    trusted_builder_authority_public_key_path: Path,
    espsecure_path: Path,
) -> dict[str, object]:
    """Verify release authority, Secure Boot, build, factory, and device evidence.

    The factory/readback signatures are not substitutes for the independent OTA
    and Secure Boot authorities.  Always reconstruct the canonical factory
    binding from one immutable validation snapshot before accepting a final
    board record.
    """

    try:
        approved = validate_approved_factory_release(
            approved_release_bundle_path,
            approved_build_output_path,
            approved_signed_bootloader_path,
            secure_boot_public_key_path,
            ota_public_key_path,
            espsecure_path,
            trusted_builder_authority_public_key=(
                trusted_builder_authority_public_key_path
            ),
        )
    except (FactoryDryRunError, OtaReleaseError, OSError, ValueError) as error:
        fail(f"approved production release validation failed: {error}")
    return _verify_device_production_readback_semantics(
        evidence_path,
        authority_public_key_path,
        board_identity_public_key_path,
        release_json_path,
        factory_bundle_path,
        factory_dry_run_path,
        factory_artifacts_path,
        freshness_context_path,
        approved,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify signed final factory readback only; never opens serial, flashes, "
            "or writes eFuses"
        )
    )
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--factory-authority-public-key", type=Path, required=True)
    parser.add_argument(
        "--board-identity-public-key",
        type=Path,
        required=True,
        help=(
            "factory bundle public/board-identity-public.bin (65-byte "
            "uncompressed SEC1 P-256), or a P-256 SPKI PEM"
        ),
    )
    parser.add_argument("--release-json", type=Path, required=True)
    parser.add_argument("--approved-release-bundle", type=Path, required=True)
    parser.add_argument("--approved-build-output", type=Path, required=True)
    parser.add_argument("--approved-signed-bootloader", type=Path, required=True)
    parser.add_argument("--secure-boot-public-key", type=Path, required=True)
    parser.add_argument("--ota-public-key", type=Path, required=True)
    parser.add_argument(
        "--trusted-builder-authority-public-key", type=Path, required=True
    )
    parser.add_argument("--espsecure", type=Path)
    parser.add_argument("--factory-bundle", type=Path, required=True)
    parser.add_argument("--factory-dry-run", type=Path, required=True)
    parser.add_argument("--factory-artifacts", type=Path, required=True)
    parser.add_argument("--freshness-context", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        espsecure = locate_tool("espsecure", args.espsecure)
        evidence = verify_device_production_readback(
            args.evidence,
            args.factory_authority_public_key,
            args.board_identity_public_key,
            args.release_json,
            args.factory_bundle,
            args.factory_dry_run,
            args.factory_artifacts,
            args.freshness_context,
            args.approved_release_bundle,
            args.approved_build_output,
            args.approved_signed_bootloader,
            args.secure_boot_public_key,
            args.ota_public_key,
            args.trusted_builder_authority_public_key,
            espsecure,
        )
        print(
            "Device production readback: PASS "
            f"(board={evidence['boardIdentity']['boardIdHex']}; full post-lock "
            "eFuse + board-signed runtime receipt + factory combined signature; "
            "no hardware mutation)"
        )
        return 0
    except (DeviceReadbackError, OSError, UnicodeError, json.JSONDecodeError) as error:
        print(f"Device production readback failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
