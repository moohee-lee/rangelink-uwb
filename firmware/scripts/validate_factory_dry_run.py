#!/usr/bin/env python3
"""Validate a RangeLink factory dry-run image set without touching hardware."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from factory_dry_run_common import (
    FLASH_CRYPT_CONFIG,
    FactoryDryRunError,
    anonymous_binary_file,
    anonymous_fd_path,
    complete_flash_layout,
    factory_lifecycle_policy,
    factory_required_execution_order,
    is_inside_repository,
    locate_tool,
    planned_efuse_changes,
    read_anonymous_file,
    reset_anonymous_file,
    run_espsecure,
    sha256_bytes,
    sha256_file,
    validate_normalized_efuse_snapshot,
)
from factory_release_binding import (
    validate_approved_factory_release,
    validate_factory_release_build_binding,
)
from validate_factory_bundle import BundleValidationError, validate_bundle
from ota_release_common import OtaReleaseError, _read_integrity_file


SCHEMA = 2
PLAN_KEYS = frozenset(
    {
        "authorizationRequiredBeforeHardwareMutation",
        "approvedRelease",
        "board",
        "createdAt",
        "efuseSnapshot",
        "eraseWriteBurnCommandsGenerated",
        "factoryLifecycle",
        "flashImages",
        "flashLayout",
        "flashSize",
        "generator",
        "generatorVersion",
        "hardwareMutationPerformed",
        "hardwareRead",
        "keys",
        "plannedEfuseChanges",
        "requiredExecutionOrder",
        "schema",
        "status",
        "stopConditions",
        "tools",
    }
)
EXPECTED_IMAGE_LAYOUT = {
    "bootloader": (0x1000, 0xF000, True),
    "partition-table": (0x10000, 0x1000, False),
    "nvs-keys": (0x17000, 0x1000, False),
    "otadata": (0x18000, 0x2000, False),
    "ota_0": (0x30000, 0x400000, True),
    "rangelink": (0x830000, 0x40000, False),
}
EXPECTED_SOURCE_IDS = {
    "bootloader": "approved-release/signed-bootloader",
    "partition-table": "approved-build/partitions.bin",
    "nvs-keys": "factory-bundle/private/nvs-keys.bin",
    "otadata": "approved-build/boot_app0.bin",
    "ota_0": "approved-release/image.sbv2.bin",
    "rangelink": "factory-bundle/private/rangelink-nvs.bin",
}
ENCRYPTED_IMAGE_NAMES = {
    "bootloader",
    "partition-table",
    "nvs-keys",
    "otadata",
    "ota_0",
}


def fail(message: str) -> None:
    raise FactoryDryRunError(message)


def capture_integrity_input(
    path: Path,
    label: str,
    maximum: int,
    *,
    private: bool = False,
    outside_repository: bool = False,
) -> bytes:
    try:
        _, value = _read_integrity_file(
            path,
            label,
            maximum=maximum,
            private=private,
            outside_repository=outside_repository,
        )
        return value
    except OtaReleaseError as error:
        fail(str(error))


def strict_equal(left: object, right: object) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return set(left) == set(right) and all(
            strict_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            strict_equal(first, second) for first, second in zip(left, right)
        )
    return left == right


def safe_relative_file(root: Path, relative: object, label: str) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        fail(f"{label} path is unsafe")
    candidate = root / relative
    if candidate.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        fail(f"{label} is missing: {error}")
    if not resolved.is_relative_to(root) or not resolved.is_file():
        fail(f"{label} escapes the dry-run directory")
    return resolved


def load_plan(directory: Path) -> tuple[Path, dict[str, object]]:
    if directory.is_symlink():
        fail("dry-run directory must not be a symlink")
    root = directory.expanduser().resolve(strict=True)
    if not root.is_dir() or is_inside_repository(root):
        fail("dry-run directory must be a directory outside the Git repository")
    if root.stat().st_uid != os.getuid() or stat.S_IMODE(root.stat().st_mode) != 0o700:
        fail("dry-run directory must be owned by this user with mode 700")
    plan_path = root / "factory-dry-run.json"
    try:
        plan_bytes = capture_integrity_input(
            plan_path,
            "factory-dry-run.json",
            2 * 1024 * 1024,
            private=True,
        )
        plan = json.loads(plan_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"factory-dry-run.json is invalid: {error}")
    if not isinstance(plan, dict):
        fail("factory-dry-run.json must contain an object")
    return root, plan


def validate_plan_invariants(plan: dict[str, object]) -> None:
    if set(plan) != PLAN_KEYS:
        fail("dry-run top-level key allowlist mismatch")
    if type(plan.get("schema")) is not int or plan.get("schema") != SCHEMA:
        fail(f"unsupported dry-run schema: {plan.get('schema')!r}")
    if plan.get("status") != "dry-run-prepared-not-authorized":
        fail("dry-run status must remain dry-run-prepared-not-authorized")
    if plan.get("hardwareMutationPerformed") is not False:
        fail("dry-run must attest that no hardware mutation occurred")
    if plan.get("eraseWriteBurnCommandsGenerated") is not False:
        fail("dry-run must not contain executable erase/write/burn commands")
    if plan.get("authorizationRequiredBeforeHardwareMutation") is not True:
        fail("dry-run must require separate authorization")
    if type(plan.get("flashSize")) is not int or plan.get("flashSize") != 0x1000000:
        fail("dry-run flash size must be exactly 16 MiB")
    if not strict_equal(plan.get("flashLayout"), complete_flash_layout()):
        fail("dry-run complete flash layout mismatch")
    if not strict_equal(plan.get("factoryLifecycle"), factory_lifecycle_policy()):
        fail("dry-run factory lifecycle policy mismatch")
    if not strict_equal(
        plan.get("requiredExecutionOrder"), factory_required_execution_order()
    ):
        fail("dry-run factory transition order mismatch")
    board = plan.get("board")
    if not isinstance(board, dict):
        fail("dry-run board binding is missing")
    hardware_read = plan.get("hardwareRead")
    if not isinstance(hardware_read, dict):
        fail("dry-run hardware-read provenance is invalid")
    efuse_read = hardware_read.get("efuseSummary")
    flash_identity = hardware_read.get("flashIdentity")
    if not isinstance(efuse_read, dict) or efuse_read.get("kind") not in {
        "operator-supplied-json",
        "live-espefuse-summary",
    }:
        fail("dry-run eFuse-read provenance is invalid")
    if efuse_read.get("kind") == "live-espefuse-summary" and efuse_read.get(
        "serialReadOnlyOperationPerformed"
    ) is not True:
        fail("live eFuse provenance must be explicitly read-only")
    if not isinstance(flash_identity, dict) or flash_identity.get("kind") not in {
        "operator-supplied-offline-size",
        "live-esptool-no-stub-flash-id",
    }:
        fail("dry-run flash identity provenance is invalid")
    if flash_identity.get("sizeBytes") != 0x1000000:
        fail("dry-run physical flash identity is not 16 MiB")
    if flash_identity.get("kind") == "live-esptool-no-stub-flash-id" and (
        flash_identity.get("serialReadOnlyOperationPerformed") is not True
        or flash_identity.get("mac") != board.get("mac")
    ):
        fail("live flash-id provenance disagrees with the board binding")


def validate_public_key(
    root: Path,
    plan: dict[str, object],
    espsecure: Path,
) -> tuple[Path, bytes, str]:
    keys = plan.get("keys")
    if not isinstance(keys, dict) or set(keys) != {
        "flashEncryptionKeyPerDevice",
        "flashEncryptionKeySha256",
        "flashEncryptionKeySource",
        "secureBootDigestHex",
        "secureBootPublicKeySha256",
        "secureBootScheme",
        "secureBootSigningMode",
    }:
        fail("dry-run key metadata is missing")
    if keys.get("secureBootScheme") != "RSA-3072 Secure Boot v2":
        fail("dry-run Secure Boot scheme is invalid")
    if keys.get("secureBootSigningMode") != "external-hsm-approved-artifacts-only":
        fail("dry-run must not use a local Secure Boot private signing key")
    public_path = safe_relative_file(
        root, "public/secure-boot-v2-public.pem", "Secure Boot public key"
    )
    digest_path = safe_relative_file(
        root, "public/secure-boot-v2-digest.bin", "Secure Boot digest"
    )
    public_bytes = capture_integrity_input(
        public_path, "dry-run Secure Boot public key", 64 * 1024, private=True
    )
    digest = capture_integrity_input(
        digest_path, "dry-run Secure Boot digest", 32, private=True
    )
    try:
        public_key = serialization.load_pem_public_key(public_bytes)
    except ValueError as error:
        fail(f"Secure Boot public key is invalid: {error}")
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 3072:
        fail("Secure Boot public key must be RSA-3072")
    public_der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if keys.get("secureBootPublicKeySha256") != sha256_bytes(public_der):
        fail("Secure Boot public-key SHA-256 mismatch")
    if len(digest) != 32 or keys.get("secureBootDigestHex") != digest.hex():
        fail("Secure Boot public-key digest mismatch")
    with (
        anonymous_binary_file(public_bytes) as public_file,
        anonymous_binary_file() as generated_file,
    ):
        run_espsecure(
            espsecure,
            "digest-sbv2-public-key",
            [
                "--keyfile",
                anonymous_fd_path(public_file),
                "--output",
                anonymous_fd_path(generated_file),
            ],
            pass_fds=(public_file.fileno(), generated_file.fileno()),
        )
        generated = read_anonymous_file(
            generated_file, 32, "regenerated Secure Boot digest"
        )
        if generated != digest:
            fail("espsecure Secure Boot digest regeneration mismatch")
    return public_path, public_bytes, digest.hex()


def validate_flash_key(path: Path, plan: dict[str, object]) -> tuple[bytes, str]:
    value = capture_integrity_input(
        path,
        "per-device Flash Encryption key",
        32,
        private=True,
        outside_repository=True,
    )
    if len(value) != 32 or not any(value):
        fail("Flash Encryption key must be a nonzero 32-byte file")
    fingerprint = sha256_bytes(value)
    keys = plan.get("keys")
    if not isinstance(keys, dict) or keys.get("flashEncryptionKeySha256") != fingerprint:
        fail("Flash Encryption key SHA-256 does not match the dry-run")
    if keys.get("flashEncryptionKeyPerDevice") is not True:
        fail("Flash Encryption key must be marked per-device")
    if keys.get("flashEncryptionKeySource") != "operator-private-immutable-snapshot":
        fail("Flash Encryption key source is not the immutable snapshot contract")
    return value, fingerprint


def validate_efuse_plan(
    plan: dict[str, object],
    flash_key_sha256: str,
    secure_boot_digest_hex: str,
    release_secure_version: int,
) -> None:
    snapshot = validate_normalized_efuse_snapshot(plan.get("efuseSnapshot"))
    board = plan.get("board")
    if not isinstance(board, dict):
        fail("dry-run board binding is missing")
    if not all(
        strict_equal(board.get(name), snapshot.get(snapshot_name))
        for name, snapshot_name in (
            ("mac", "mac"),
            ("chipRevisionMajor", "chipRevisionMajor"),
            ("codingScheme", "codingScheme"),
        )
    ):
        fail("dry-run board binding disagrees with the eFuse snapshot")
    expected = planned_efuse_changes(
        snapshot,
        flash_key_sha256,
        secure_boot_digest_hex,
        release_secure_version,
    )
    if not strict_equal(plan.get("plannedEfuseChanges"), expected):
        fail("planned eFuse change list mismatch")


def capture_factory_bundle_artifact(
    bundle: Path,
    manifest: dict[str, object],
    relative: str,
    maximum: int,
) -> bytes:
    artifacts = manifest.get("artifacts")
    metadata = artifacts.get(relative) if isinstance(artifacts, dict) else None
    if not isinstance(metadata, dict):
        fail(f"factory bundle artifact is not bound: {relative}")
    value = capture_integrity_input(
        bundle / relative,
        f"factory bundle {relative}",
        maximum,
        private=relative.startswith("private/"),
    )
    if (
        type(metadata.get("size")) is not int
        or len(value) != metadata.get("size")
        or hashlib.sha256(value).hexdigest() != metadata.get("sha256")
    ):
        fail(f"factory bundle artifact changed: {relative}")
    return value


def validate_bundle_binding(
    plan: dict[str, object], bundle_path: Path
) -> tuple[Path, dict[str, object], bytes, bytes]:
    bundle = bundle_path.expanduser().resolve(strict=True)
    manifest = validate_bundle(bundle)
    manifest_bytes = capture_integrity_input(
        bundle / "factory-bundle.json", "factory bundle manifest", 2 * 1024 * 1024
    )
    try:
        captured_manifest = json.loads(manifest_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"captured factory bundle manifest is invalid: {error}")
    if not strict_equal(captured_manifest, manifest):
        fail("factory bundle changed after validation")
    board = plan.get("board")
    if not isinstance(board, dict):
        fail("dry-run board binding is missing")
    if manifest.get("boardId") != board.get("boardId"):
        fail("factory bundle boardId does not match the dry-run")
    if hashlib.sha256(manifest_bytes).hexdigest() != board.get("bundleManifestSha256"):
        fail("factory bundle manifest SHA-256 mismatch")
    nvs_keys = capture_factory_bundle_artifact(
        bundle, manifest, "private/nvs-keys.bin", 0x1000
    )
    protected_nvs = capture_factory_bundle_artifact(
        bundle, manifest, "private/rangelink-nvs.bin", 0x40000
    )
    return bundle, manifest, nvs_keys, protected_nvs


def validate_images(
    root: Path,
    plan: dict[str, object],
    flash_key: bytes,
    public_key: bytes,
    espsecure: Path,
    source_values: dict[str, bytes],
) -> None:
    image_list = plan.get("flashImages")
    if not isinstance(image_list, list) or len(image_list) != len(EXPECTED_IMAGE_LAYOUT):
        fail("dry-run must contain exactly six flash images")
    records: dict[str, dict[str, object]] = {}
    outputs: set[str] = set()
    for item in image_list:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            fail("dry-run contains an invalid flash image record")
        name = str(item["name"])
        if name in records or name not in EXPECTED_IMAGE_LAYOUT:
            fail(f"dry-run contains an unexpected or duplicate image: {name}")
        records[name] = item
        hash_key = "signedPlaintextSha256" if EXPECTED_IMAGE_LAYOUT[name][2] else (
            "flashPlaintextSha256"
        )
        if set(item) != {
            "name",
            "offset",
            "offsetHex",
            "output",
            "outputSha256",
            "outputSize",
            "regionSize",
            "sourceId",
            "sourceSha256",
            "sourceSize",
            "transforms",
            hash_key,
        }:
            fail(f"dry-run image record key allowlist mismatch: {name}")
        relative = item.get("output")
        output = safe_relative_file(root, relative, f"{name} output")
        if not isinstance(relative, str) or relative in outputs:
            fail(f"dry-run contains a duplicate output path: {relative}")
        outputs.add(relative)
        if stat.S_IMODE(output.stat().st_mode) & 0o077:
            fail(f"dry-run image is accessible by group/others: {name}")
        offset, region_size, signed = EXPECTED_IMAGE_LAYOUT[name]
        if (
            type(item.get("offset")) is not int
            or item.get("offset") != offset
            or item.get("offsetHex") != f"0x{offset:06x}"
            or type(item.get("regionSize")) is not int
            or item.get("regionSize") != region_size
        ):
            fail(f"dry-run image address/region mismatch: {name}")
        size = item.get("outputSize")
        if type(size) is not int or size <= 0 or size > region_size:
            fail(f"dry-run image size is invalid: {name}")
        output_value = capture_integrity_input(
            output, f"dry-run image {name}", region_size, private=True
        )
        if len(output_value) != size or hashlib.sha256(output_value).hexdigest() != item.get(
            "outputSha256"
        ):
            fail(f"dry-run image hash/size mismatch: {name}")
        source_id = item.get("sourceId")
        source_size = item.get("sourceSize")
        if (
            not isinstance(source_id, str)
            or source_id != EXPECTED_SOURCE_IDS[name]
            or type(source_size) is not int
            or source_id not in source_values
        ):
            fail(f"dry-run source identity/size type is invalid: {name}")
        source = source_values[source_id]
        if len(source) != source_size or hashlib.sha256(source).hexdigest() != item.get(
            "sourceSha256"
        ):
            fail(f"dry-run source hash/size mismatch: {name}")

        if name not in ENCRYPTED_IMAGE_NAMES:
            if item.get("transforms") != ["esp-idf-nvs-aes-xts-encrypted-in-bundle"]:
                fail("protected NVS transform metadata mismatch")
            if output_value != source:
                fail("protected NVS dry-run output differs from its validated bundle")
            continue

        transforms = item.get("transforms")
        if not isinstance(transforms, list) or not transforms or not str(
            transforms[-1]
        ).endswith(f"address-0x{offset:x}"):
            fail(f"address-bound encryption metadata mismatch: {name}")
        expected_plaintext_hash = (
            item.get("signedPlaintextSha256")
            if signed
            else item.get("flashPlaintextSha256")
        )
        if not isinstance(expected_plaintext_hash, str) or not re.fullmatch(
            r"[0-9a-f]{64}", expected_plaintext_hash
        ):
            fail(f"dry-run plaintext SHA-256 is invalid: {name}")
        if expected_plaintext_hash != hashlib.sha256(source).hexdigest():
            fail(f"dry-run plaintext hash does not bind the captured source: {name}")
        with (
            anonymous_binary_file(flash_key) as key_file,
            anonymous_binary_file(output_value) as encrypted_file,
            anonymous_binary_file() as decrypted_file,
        ):
            run_espsecure(
                espsecure,
                "decrypt-flash-data",
                [
                    "--keyfile",
                    anonymous_fd_path(key_file),
                    "--address",
                    hex(offset),
                    "--flash-crypt-conf",
                    hex(FLASH_CRYPT_CONFIG),
                    "--output",
                    anonymous_fd_path(decrypted_file),
                    anonymous_fd_path(encrypted_file),
                ],
                pass_fds=(
                    key_file.fileno(),
                    encrypted_file.fileno(),
                    decrypted_file.fileno(),
                ),
            )
            decrypted_value = read_anonymous_file(
                decrypted_file, region_size, f"decrypted dry-run image {name}"
            )
            if hashlib.sha256(decrypted_value).hexdigest() != expected_plaintext_hash:
                fail(f"dry-run address-bound decryption hash mismatch: {name}")
            if signed:
                expected_transform = (
                    "approved-production-release-sbv2-external-signature"
                    if name == "ota_0"
                    else "approved-production-bootloader-sbv2-external-signature"
                )
                if transforms[0] != expected_transform:
                    fail(f"Secure Boot transform metadata mismatch: {name}")
                with (
                    anonymous_binary_file(public_key) as public_file,
                    anonymous_binary_file(decrypted_value) as signed_file,
                ):
                    run_espsecure(
                        espsecure,
                        "verify-signature",
                        [
                            "--version",
                            "2",
                            "--keyfile",
                            anonymous_fd_path(public_file),
                            anonymous_fd_path(signed_file),
                        ],
                        pass_fds=(public_file.fileno(), signed_file.fileno()),
                    )
            elif decrypted_value != source:
                fail(f"dry-run decrypted source mismatch: {name}")

    if set(records) != set(EXPECTED_IMAGE_LAYOUT):
        fail("dry-run flash image set is incomplete")
    actual_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
    }
    expected_files = outputs | {
        "factory-dry-run.json",
        "factory-dry-run.txt",
        "public/secure-boot-v2-public.pem",
        "public/secure-boot-v2-digest.bin",
    }
    if actual_files != expected_files:
        fail(
            "dry-run contains missing/unexpected file(s): "
            + ", ".join(sorted(actual_files ^ expected_files))
        )
    for path in root.rglob("*"):
        if path.is_symlink():
            fail(f"symlink is forbidden in dry-run output: {path.relative_to(root)}")
        if path.is_dir() and stat.S_IMODE(path.stat().st_mode) != 0o700:
            fail(f"dry-run directory must have mode 700: {path.relative_to(root)}")
        if path.is_file() and stat.S_IMODE(path.stat().st_mode) & 0o077:
            fail(f"dry-run file permissions are too broad: {path.relative_to(root)}")
        if path.is_file() and path.stat().st_size <= 2 * 1024 * 1024:
            if b"PRIVATE KEY-----" in path.read_bytes():
                fail(f"private signing key leaked into dry-run: {path.relative_to(root)}")


def validate(
    directory: Path,
    flash_key_path: Path,
    factory_bundle_path: Path,
    approved_release_bundle: Path,
    approved_build_output: Path,
    approved_signed_bootloader: Path,
    ota_public_key: Path,
    trusted_builder_authority_public_key: Path,
    espsecure_path: Path | None,
) -> dict[str, object]:
    root, plan = load_plan(directory)
    validate_plan_invariants(plan)
    espsecure = locate_tool("espsecure", espsecure_path)
    tools = plan.get("tools")
    if not isinstance(tools, dict) or tools.get("espsecureSha256") != sha256_file(
        espsecure
    ):
        fail("espsecure executable SHA-256 differs from the preparation tool")
    flash_key, flash_key_sha256 = validate_flash_key(flash_key_path, plan)
    public_key_path, public_key_bytes, digest_hex = validate_public_key(
        root, plan, espsecure
    )
    approved = validate_approved_factory_release(
        approved_release_bundle,
        approved_build_output,
        approved_signed_bootloader,
        public_key_path,
        ota_public_key,
        espsecure,
        trusted_builder_authority_public_key=(
            trusted_builder_authority_public_key
        ),
    )
    if not strict_equal(plan.get("approvedRelease"), approved.binding):
        fail("dry-run approved production release binding mismatch")
    _, manifest, nvs_keys_bytes, protected_nvs_bytes = validate_bundle_binding(
        plan, factory_bundle_path
    )
    validate_factory_release_build_binding(approved, manifest)
    validate_efuse_plan(
        plan,
        flash_key_sha256,
        digest_hex,
        approved.spec.secure_version,
    )
    source_values = {
        "approved-release/signed-bootloader": approved.signed_bootloader_bytes,
        "approved-build/partitions.bin": approved.partitions_bytes,
        "factory-bundle/private/nvs-keys.bin": nvs_keys_bytes,
        "approved-build/boot_app0.bin": approved.boot_app0_bytes,
        "approved-release/image.sbv2.bin": approved.signed_image_bytes,
        "factory-bundle/private/rangelink-nvs.bin": protected_nvs_bytes,
    }
    validate_images(
        root,
        plan,
        flash_key,
        public_key_bytes,
        espsecure,
        source_values,
    )
    return plan


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Factory dry-run의 주소, SHA-256, RSA 서명, 주소별 Flash Encryption "
            "복호화와 eFuse 변경표를 검증합니다. 하드웨어를 열지 않습니다."
        )
    )
    parser.add_argument("dry_run", type=Path)
    parser.add_argument("--flash-encryption-key", required=True, type=Path)
    parser.add_argument("--factory-bundle", required=True, type=Path)
    parser.add_argument("--approved-release-bundle", required=True, type=Path)
    parser.add_argument("--approved-build-output", required=True, type=Path)
    parser.add_argument("--approved-signed-bootloader", required=True, type=Path)
    parser.add_argument("--ota-public-key", required=True, type=Path)
    parser.add_argument(
        "--trusted-builder-authority-public-key", required=True, type=Path
    )
    parser.add_argument("--espsecure", type=Path)
    args = parser.parse_args()
    try:
        plan = validate(
            args.dry_run,
            args.flash_encryption_key,
            args.factory_bundle,
            args.approved_release_bundle,
            args.approved_build_output,
            args.approved_signed_bootloader,
            args.ota_public_key,
            args.trusted_builder_authority_public_key,
            args.espsecure,
        )
    except (
        BundleValidationError,
        FactoryDryRunError,
        OSError,
        ValueError,
    ) as error:
        print(f"Factory dry-run validation: FAIL - {error}", file=sys.stderr)
        return 1
    board = plan["board"]
    assert isinstance(board, dict)
    print(
        "Factory dry-run validation: PASS "
        f"(boardId={board['boardId']}, MAC={board['mac']})"
    )
    print("Hardware unchanged: serial/flash/erase/eFuse 작업을 실행하지 않았습니다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
