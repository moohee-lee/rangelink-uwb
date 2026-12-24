#!/usr/bin/env python3
"""Read-only preflight for RangeLink external factory inputs.

This command validates inputs and prints the expected flash map. It never opens
a serial port, signs an image, writes flash, or changes an eFuse.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from factory_dry_run_common import FactoryDryRunError
from factory_release_binding import (
    _build_output_files,
    _capture,
    _factory_flash_plan_bindings,
    _sdkconfig_secure_version,
)
from ota_release_common import BUILD_EVIDENCE_FILE, OtaReleaseError, canonical_json
from validate_factory_bundle import BundleValidationError, validate_bundle


APP_OFFSET = 0x30000
PARTITION_OFFSET = 0x10000
BOOTLOADER_OFFSET = 0x1000
BOOT_APP0_OFFSET = 0x18000
APP_PARTITION_BYTES = 0x400000


class FactoryInputError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise FactoryInputError(message)


def require_regular_file(path: Path, label: str) -> Path:
    if path.is_symlink():
        fail(f"{label} must not be a symlink")
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        fail(f"{label} is missing: {error}")
    if not resolved.is_file() or resolved.stat().st_size == 0:
        fail(f"{label} must be a nonempty regular file")
    return resolved


def check_sdkconfig(
    sdkconfig: Path,
    *,
    expected_sha256: str,
    expected_secure_version: int,
) -> None:
    try:
        encoded = _capture(sdkconfig, "approved generated sdkconfig", 2 * 1024 * 1024)
        text = encoded.decode("utf-8")
        secure_version = _sdkconfig_secure_version(encoded)
    except (FactoryDryRunError, UnicodeError) as error:
        fail(str(error))
    if hashlib.sha256(encoded).hexdigest() != expected_sha256:
        fail("approved generated sdkconfig does not match build evidence")
    if secure_version != expected_secure_version:
        fail("approved generated sdkconfig secure version differs from the release")
    required = {
        "CONFIG_SECURE_BOOT=y",
        "CONFIG_SECURE_BOOT_V2_ENABLED=y",
        "CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y",
        "CONFIG_SECURE_FLASH_ENC_ENABLED=y",
        "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y",
        "CONFIG_NVS_ENCRYPTION=y",
        "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y",
    }
    lines = text.splitlines()
    invalid = sorted(setting for setting in required if lines.count(setting) != 1)
    if invalid:
        fail(
            "production sdkconfig security setting(s) must be active exactly once: "
            + ", ".join(invalid)
        )
    forbidden_patterns = (
        r"^CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES=y$",
        r"^CONFIG_SECURE_BOOT_SIGNING_KEY=",
        r"^CONFIG_SECURE_BOOT_INSECURE=y$",
        r"^CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y$",
    )
    for pattern in forbidden_patterns:
        if re.search(pattern, text, flags=re.MULTILINE):
            fail(f"local build violates external-signing policy: {pattern}")


def check_build(
    build_output: Path,
    *,
    expected_build_evidence_sha256: str | None = None,
    expected_secure_version: int | None = None,
) -> dict[str, object]:
    """Validate the exact approved build output against its schema-3 flash plan."""

    try:
        _, build_files = _build_output_files(build_output)
        evidence_bytes = _capture(
            build_files[BUILD_EVIDENCE_FILE],
            "approved production build contract",
            128 * 1024,
        )
        evidence = json.loads(evidence_bytes)
        if not isinstance(evidence, dict) or canonical_json(evidence) != evidence_bytes:
            fail("approved production build contract must be canonical JSON")
        evidence_sha256 = hashlib.sha256(evidence_bytes).hexdigest()
        if (
            expected_build_evidence_sha256 is not None
            and evidence_sha256 != expected_build_evidence_sha256
        ):
            fail("approved build-output contract differs from the factory bundle")
        if (
            evidence.get("environment") != "rangelink_production"
            or evidence.get("externallySecureBootSigned") is not False
        ):
            fail("approved build contract is not an unsigned rangelink_production build")
        flash_bindings = _factory_flash_plan_bindings(evidence)
        generated_inputs = evidence.get("generatedInputs")
        firmware = evidence.get("firmware")
        if (
            not isinstance(generated_inputs, dict)
            or not isinstance(generated_inputs.get("sdkconfigSha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", generated_inputs["sdkconfigSha256"])
            is None
            or not isinstance(firmware, dict)
            or type(firmware.get("appSecureVersion")) is not int
            or not 1 <= firmware["appSecureVersion"] <= 32
        ):
            fail("approved build contract sdkconfig/secure-version binding is invalid")
        app_secure_version = firmware["appSecureVersion"]
        if (
            expected_secure_version is not None
            and app_secure_version != expected_secure_version
        ):
            fail("approved build contract secure version differs from the factory bundle")
    except (
        FactoryDryRunError,
        OtaReleaseError,
        UnicodeError,
        json.JSONDecodeError,
    ) as error:
        fail(str(error))

    artifacts: dict[str, object] = {}
    for name, maximum in (
        ("bootloader.bin", PARTITION_OFFSET - BOOTLOADER_OFFSET),
        ("partitions.bin", 0xC00),
        ("boot_app0.bin", BOOT_APP0_OFFSET),
        ("firmware.bin", APP_PARTITION_BYTES),
    ):
        path = build_files[name]
        try:
            value = _capture(path, f"approved build-output {name}", maximum)
        except FactoryDryRunError as error:
            fail(str(error))
        expected = flash_bindings[name]
        digest = hashlib.sha256(value).hexdigest()
        if len(value) != expected["size"] or digest != expected["sha256"]:
            fail(f"approved build-output {name} differs from schema-3 flashPlan")
        artifacts[name] = {
            "path": path,
            "size": len(value),
            "sha256": digest,
        }
    check_sdkconfig(
        build_files["generated-sdkconfig"],
        expected_sha256=generated_inputs["sdkconfigSha256"],
        expected_secure_version=app_secure_version,
    )
    return artifacts


def check_bundle_layout(manifest: dict[str, object]) -> None:
    try:
        flash_layout = manifest["flashLayout"]
        nvs_keys = flash_layout["nvsKeys"]
        protected = flash_layout["protectedState"]
    except (KeyError, TypeError) as error:
        fail(f"factory bundle flash layout is incomplete: {error}")
    expected = (
        (nvs_keys, 0x17000, 0x1000, "private/nvs-keys.bin"),
        (protected, 0x830000, 0x40000, "private/rangelink-nvs.bin"),
    )
    for item, offset, size, source in expected:
        if not isinstance(item, dict) or (
            item.get("offset"), item.get("size"), item.get("source")
        ) != (offset, size, source):
            fail(f"factory bundle layout mismatch for {source}")
    if nvs_keys.get("requiresFlashEncryption") is not True:
        fail("nvs-keys.bin must be marked for external flash encryption")
    if protected.get("nvsEncrypted") is not True:
        fail("rangelink-nvs.bin must be NVS-encrypted")
    if manifest.get("hardwareMutationsPerformed") is not False:
        fail("factory bundle must attest that hardware was not changed")


def check_edge_ca(edge_package: Path, manifest: dict[str, object]) -> None:
    ca_path = require_regular_file(
        edge_package / "driver/src/board-root-ca.pem", "prepared Edge product CA"
    )
    try:
        certificate = x509.load_pem_x509_certificate(ca_path.read_bytes())
    except ValueError as error:
        fail(f"prepared Edge product CA is invalid: {error}")
    expected = manifest.get("productCaSha256")
    actual = certificate.fingerprint(hashes.SHA256()).hex()
    if actual != expected:
        fail("Edge package product CA does not match the board factory bundle")


def print_result(
    bundle: Path,
    manifest: dict[str, object],
    build_artifacts: dict[str, object],
    edge_package: Path | None,
) -> None:
    board_id = str(manifest["boardId"])
    rows = [
        (
            BOOTLOADER_OFFSET,
            build_artifacts["bootloader.bin"]["path"],
            "외부 서명 후 주소별 flash 암호화 필요",
        ),
        (
            PARTITION_OFFSET,
            build_artifacts["partitions.bin"]["path"],
            "주소별 flash 암호화 필요",
        ),
        (0x17000, bundle / "private/nvs-keys.bin", "외부 flash 암호화 필요"),
        (
            BOOT_APP0_OFFSET,
            build_artifacts["boot_app0.bin"]["path"],
            "otadata 주소별 flash 암호화 필요",
        ),
        (
            APP_OFFSET,
            build_artifacts["firmware.bin"]["path"],
            "외부 서명 후 주소별 flash 암호화 필요",
        ),
        (0x830000, bundle / "private/rangelink-nvs.bin", "NVS 암호화 완료"),
    ]
    print(f"Factory input preflight: PASS (boardId={board_id})")
    for offset, path, state in rows:
        print(f"  0x{offset:06x}  {path}  [{state}]")
    print("  schema-3 flashPlan: MATCH (병합 factory image는 사용하지 않음)")
    if edge_package is not None:
        print(f"  Edge product CA: MATCH ({edge_package})")
    print("Hardware unchanged: serial/flash/eFuse 작업을 실행하지 않았습니다.")
    print(
        "External approval still required: Secure Boot v2 signing, per-device "
        "Flash Encryption, flash, eFuse provisioning, and readback."
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "보드별 factory bundle, production build와 선택한 Edge 제품 CA를 "
            "읽기 전용으로 교차 검증합니다."
        )
    )
    parser.add_argument("bundle", type=Path)
    parser.add_argument(
        "--approved-build-output",
        type=Path,
        required=True,
        help="production-build-contract.json을 포함하는 승인된 build-output 디렉터리",
    )
    parser.add_argument(
        "--edge-package",
        type=Path,
        help="prepare_driver.py가 만든 package root(예: smartthings-edge/build)",
    )
    args = parser.parse_args()
    try:
        manifest = validate_bundle(args.bundle)
        check_bundle_layout(manifest)
        approved_release = manifest.get("approvedRelease")
        if (
            not isinstance(approved_release, dict)
            or not isinstance(approved_release.get("buildEvidenceSha256"), str)
            or type(approved_release.get("secureVersion")) is not int
            or not 1 <= approved_release["secureVersion"] <= 32
        ):
            fail("factory bundle lacks its approved build-evidence binding")
        build_artifacts = check_build(
            args.approved_build_output,
            expected_build_evidence_sha256=approved_release["buildEvidenceSha256"],
            expected_secure_version=approved_release["secureVersion"],
        )
        if args.edge_package is not None:
            check_edge_ca(args.edge_package.resolve(strict=True), manifest)
        print_result(
            args.bundle.resolve(strict=True),
            manifest,
            build_artifacts,
            args.edge_package,
        )
    except (
        BundleValidationError,
        FactoryInputError,
        OSError,
        ValueError,
    ) as error:
        print(f"Factory input preflight: FAIL - {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
