#!/usr/bin/env python3
"""Bind a factory image set to one fully validated production OTA release."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from factory_dry_run_common import (
    FactoryDryRunError,
    anonymous_binary_file,
    anonymous_fd_path,
    locate_tool,
    run_espsecure,
)
from ota_release_common import (
    BUNDLE_FILES,
    BUILD_EVIDENCE_FILE,
    OtaReleaseError,
    ReleaseSpec,
    SBV2_SECTOR_BYTES,
    _read_integrity_file,
    _secure_output_parent,
    _spec_from_release_record,
    _validate_sbv2_sector,
    _write_exclusive,
    canonical_json,
    validate_release_directory,
)
from production_build_contract import (
    BUILD_NINJA_MAX_BYTES,
    BUILD_OUTPUT_FILES,
    ProductionBuildContractError,
    _validate_partition_table,
    validate_boot_app0,
)
from product_trust_anchor import (
    ProductTrustAnchorError,
    factory_identity_authority_from_record,
    product_trust_anchor_from_record,
)


FACTORY_RELEASE_BINDING_KEYS = frozenset(
    {
        "buildEvidenceSha256",
        "bootApp0Sha256",
        "bootApp0Size",
        "factoryIdentityAuthority",
        "manifestSha256",
        "otaPublicKeySec1Sha256",
        "otaPublicKeySpkiSha256",
        "partitionsSha256",
        "partitionsSize",
        "productTrustAnchor",
        "releaseAttestationSignatureSha256",
        "releaseJsonSha256",
        "releaseSpecSha256",
        "schema",
        "secureBootEfuseKeyDigestHex",
        "secureVersion",
        "signedBootloaderSha256",
        "signedBootloaderSize",
        "signedImageSha256",
        "signedImageSize",
        "softwareVersion",
        "targetPartition",
        "targetPartitionAddress",
        "unsignedLogicalImageSha256",
        "unsignedLogicalImageSize",
        "unsignedBootloaderSha256",
        "unsignedBootloaderElfSha256",
        "unsignedBootloaderMapSha256",
        "unsignedBootloaderSize",
    }
)

_FACTORY_FLASH_LAYOUT = (
    ("0x1000", "bootloader.bin", "bootloader", 0xF000),
    ("0x10000", "partitions.bin", "partitions", 0xC00),
    ("0x18000", "boot_app0.bin", "bootApp0", 0x18000),
    ("0x30000", "firmware.bin", "firmware", 0x400000),
)

APPROVED_BUILD_OUTPUT_LIMITS = {
    "boot_app0.bin": 0x18000,
    "bootloader.bin": 0xF000,
    "bootloader.elf": 32 * 1024 * 1024,
    "bootloader.map": 64 * 1024 * 1024,
    "build-context.json": 128 * 1024,
    "build.ninja": BUILD_NINJA_MAX_BYTES,
    "compile_commands.json": 128 * 1024 * 1024,
    "firmware.bin": 0x400000,
    "firmware.elf": 64 * 1024 * 1024,
    "firmware.map": 128 * 1024 * 1024,
    "generated-platformio.ini": 2 * 1024 * 1024,
    "generated-product-trust-anchor.h": 128 * 1024,
    "generated-sdkconfig": 2 * 1024 * 1024,
    "partitions.bin": 0xC00,
    BUILD_EVIDENCE_FILE: 128 * 1024,
    "resolved-toolchain-manifest.json": 16 * 1024 * 1024,
    "source-input-manifest.json": 16 * 1024 * 1024,
}


@dataclass(frozen=True)
class ApprovedFactoryRelease:
    root: Path
    signed_image: Path
    spec: ReleaseSpec
    record: dict[str, object]
    build_evidence: dict[str, object]
    binding: dict[str, object]
    bootloader: Path
    signed_bootloader: Path
    boot_app0: Path
    partitions: Path
    signed_image_bytes: bytes
    signed_bootloader_bytes: bytes
    boot_app0_bytes: bytes
    partitions_bytes: bytes


def fail(message: str) -> None:
    raise FactoryDryRunError(message)


def _plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_factory_release_binding(value: object) -> dict[str, object]:
    """Parse the exact release/build/signature record consumed by factory seed."""

    if not isinstance(value, dict) or frozenset(value) != FACTORY_RELEASE_BINDING_KEYS:
        fail("factory release binding key allowlist mismatch")
    for name in (
        "buildEvidenceSha256",
        "bootApp0Sha256",
        "manifestSha256",
        "otaPublicKeySec1Sha256",
        "otaPublicKeySpkiSha256",
        "partitionsSha256",
        "releaseAttestationSignatureSha256",
        "releaseJsonSha256",
        "releaseSpecSha256",
        "secureBootEfuseKeyDigestHex",
        "signedBootloaderSha256",
        "signedImageSha256",
        "unsignedLogicalImageSha256",
        "unsignedBootloaderSha256",
        "unsignedBootloaderElfSha256",
        "unsignedBootloaderMapSha256",
    ):
        if not isinstance(value.get(name), str) or re.fullmatch(
            r"[0-9a-f]{64}", str(value.get(name))
        ) is None:
            fail(f"factory release binding {name} is not canonical SHA-256 hex")
    if not _plain_int(value.get("schema")) or value.get("schema") != 2:
        fail("factory release binding schema is invalid")
    if value.get("targetPartition") != "ota_0" or value.get(
        "targetPartitionAddress"
    ) != 0x30000:
        fail("factory release binding must target ota_0 at 0x30000")
    secure_version = value.get("secureVersion")
    software_version = value.get("softwareVersion")
    if not _plain_int(secure_version) or not 1 <= secure_version <= 32:
        fail("factory release binding secureVersion must be a plain integer 1..32")
    if (
        not _plain_int(software_version)
        or software_version < 1
        or software_version > 0xFFFFFFFFFFFFFFFF
    ):
        fail("factory release binding softwareVersion must be a nonzero uint64")
    for name, maximum in (
        ("signedBootloaderSize", 2 * 1024 * 1024),
        ("signedImageSize", 8 * 1024 * 1024),
        ("unsignedLogicalImageSize", 4 * 1024 * 1024),
        ("bootApp0Size", 1024 * 1024),
        ("partitionsSize", 1024 * 1024),
        ("unsignedBootloaderSize", 2 * 1024 * 1024),
    ):
        item = value.get(name)
        if not _plain_int(item) or item < 1 or item > maximum:
            fail(f"factory release binding {name} is outside its exact size bound")
    try:
        factory_identity_authority_from_record(
            value.get("factoryIdentityAuthority")
        )
        product_trust_anchor_from_record(value.get("productTrustAnchor"))
    except ProductTrustAnchorError as error:
        fail(str(error))
    return value


def factory_release_binding_sha256(value: object) -> str:
    return hashlib.sha256(canonical_json(parse_factory_release_binding(value))).hexdigest()


def _capture(path: Path, label: str, maximum: int) -> bytes:
    try:
        _, value = _read_integrity_file(path, label, maximum=maximum)
        return value
    except OtaReleaseError as error:
        fail(str(error))


def _build_output_files(build_output: Path) -> tuple[Path, dict[str, Path]]:
    if build_output.is_symlink():
        fail("approved build-output directory must not be a symlink")
    try:
        root = build_output.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"approved build-output directory is unavailable: {error}")
    status = root.stat()
    if (
        not root.is_dir()
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        fail("approved build-output must be current-user-owned with mode 700")
    if {entry.name for entry in root.iterdir()} != BUILD_OUTPUT_FILES:
        fail("approved build-output file allowlist mismatch")
    files: dict[str, Path] = {}
    for name in BUILD_OUTPUT_FILES:
        path = root / name
        if path.is_symlink() or not path.is_file():
            fail(f"approved build-output artifact is unsafe: {name}")
        item_status = path.stat()
        if item_status.st_uid != os.getuid() or stat.S_IMODE(item_status.st_mode) & 0o077:
            fail(f"approved build-output artifact permissions are too broad: {name}")
        files[name] = path
    return root, files


def _factory_flash_plan_bindings(
    build_evidence: dict[str, object],
) -> dict[str, dict[str, object]]:
    """Bind the schema-4 build and schema-3 terminal plan to artifacts."""

    if not _plain_int(build_evidence.get("schema")) or build_evidence.get("schema") != 4:
        fail("approved build evidence must use schema 4")
    execution_evidence = build_evidence.get("executionEvidence")
    artifacts = build_evidence.get("artifacts")
    firmware = build_evidence.get("firmware")
    if (
        not isinstance(execution_evidence, dict)
        or not _plain_int(execution_evidence.get("schema"))
        or execution_evidence.get("schema") != 3
        or not isinstance(artifacts, dict)
        or not isinstance(firmware, dict)
    ):
        fail("approved build evidence schema-3 execution records are incomplete")
    flash_plan = execution_evidence.get("flashPlan")
    if not isinstance(flash_plan, list) or len(flash_plan) != len(
        _FACTORY_FLASH_LAYOUT
    ):
        fail("approved build evidence flashPlan census is invalid")

    result: dict[str, dict[str, object]] = {}
    for index, (entry, (offset, filename, artifact_name, maximum)) in enumerate(
        zip(flash_plan, _FACTORY_FLASH_LAYOUT, strict=True)
    ):
        if not isinstance(entry, dict) or set(entry) != {"image", "offset"}:
            fail(f"approved build evidence flashPlan[{index}] is malformed")
        image = entry.get("image")
        if (
            entry.get("offset") != offset
            or not isinstance(image, dict)
            or set(image) != {"name", "sha256", "size"}
            or image.get("name") != filename
        ):
            fail(f"approved build evidence flashPlan[{index}] layout is invalid")
        size = image.get("size")
        digest = image.get("sha256")
        if (
            not _plain_int(size)
            or size < 1
            or size > maximum
            or (filename == "partitions.bin" and size != 0xC00)
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        ):
            fail(f"approved build evidence flashPlan[{index}] receipt is invalid")
        artifact = firmware if artifact_name == "firmware" else artifacts.get(
            artifact_name
        )
        if (
            not isinstance(artifact, dict)
            or not _plain_int(artifact.get("size"))
            or artifact.get("size") != size
            or artifact.get("sha256") != digest
        ):
            fail(
                "approved build evidence flashPlan differs from "
                f"the {artifact_name} artifact record"
            )
        result[filename] = {
            "name": filename,
            "sha256": digest,
            "size": size,
        }
    return result


def _sdkconfig_secure_version(encoded: bytes) -> int:
    try:
        text = encoded.decode("utf-8")
    except UnicodeError as error:
        fail(f"production sdkconfig is not UTF-8: {error}")
    values: dict[str, int] = {}
    for name in (
        "CONFIG_BOOTLOADER_APP_SECURE_VERSION",
        "CONFIG_APP_SECURE_VERSION",
    ):
        matches = re.findall(rf"^{name}=([0-9]+)$", text, flags=re.MULTILINE)
        if len(matches) != 1:
            fail(f"production sdkconfig must define {name} exactly once")
        value = int(matches[0], 10)
        if value < 1 or value > 32:
            fail(f"production sdkconfig {name} must be in ESP32 range 1..32")
        values[name] = value
    if len(set(values.values())) != 1:
        fail("bootloader/app sdkconfig secure versions differ")
    return next(iter(values.values()))


def _validate_approved_factory_release_snapshot(
    release_bundle: Path,
    build_output: Path,
    signed_bootloader: Path,
    secure_boot_public_key: Path,
    ota_public_key: Path,
    trusted_builder_authority_public_key: Path,
    espsecure: Path,
) -> ApprovedFactoryRelease:
    """Cryptographically validate and canonicalize the approved ota_0 release."""

    try:
        secure_public_value = _capture(
            secure_boot_public_key, "Secure Boot public key", 64 * 1024
        )
        ota_public_value = _capture(ota_public_key, "OTA public key", 64 * 1024)
        ota_key = serialization.load_pem_public_key(ota_public_value)
        if not isinstance(ota_key, ec.EllipticCurvePublicKey) or not isinstance(
            ota_key.curve, ec.SECP256R1
        ):
            fail("OTA public key must be P-256")
        ota_spki = ota_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        ota_sec1 = ota_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        with tempfile.TemporaryDirectory(
            prefix="rangelink-approved-release-keys-"
        ) as temporary:
            key_root = Path(temporary)
            os.chmod(key_root, 0o700)
            secure_snapshot = key_root / "secure-boot-public.pem"
            ota_snapshot = key_root / "ota-public.pem"
            for snapshot, encoded in (
                (secure_snapshot, secure_public_value),
                (ota_snapshot, ota_public_value),
            ):
                snapshot.write_bytes(encoded)
                os.chmod(snapshot, 0o600)
            record = validate_release_directory(
                release_bundle,
                secure_snapshot,
                ota_snapshot,
                espsecure,
                trusted_builder_authority_public_key_path=(
                    trusted_builder_authority_public_key
                ),
            )
        spec = _spec_from_release_record(record)
    except (OtaReleaseError, OSError, ValueError) as error:
        fail(f"approved production release is invalid: {error}")
    if (
        spec.environment != "rangelink_production"
        or spec.image_role != 1
        or spec.target_partition_name != "ota_0"
        or spec.partition["address"] != 0x30000
    ):
        fail(
            "factory initialization requires an approved Role1 "
            "rangelink_production ota_0 release"
        )
    if spec.secure_version < 1 or spec.secure_version > 32:
        fail("approved release secure version exceeds ESP32 SECURE_VERSION capacity")

    root = release_bundle.expanduser().resolve(strict=True)
    _, build_files = _build_output_files(build_output)
    signed_image = root / "image.sbv2.bin"
    evidence_path = root / BUILD_EVIDENCE_FILE
    release_path = root / "release.json"
    try:
        evidence_bytes = _capture(
            evidence_path, "approved release build evidence", 128 * 1024
        )
        release_bytes = _capture(
            release_path, "approved release.json", 128 * 1024
        )
        build_evidence = json.loads(evidence_bytes)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"approved release build evidence cannot be read: {error}")
    if not isinstance(build_evidence, dict) or canonical_json(build_evidence) != evidence_bytes:
        fail("approved release build evidence must be canonical JSON")
    if _capture(
        build_files[BUILD_EVIDENCE_FILE],
        "approved build-output build evidence",
        128 * 1024,
    ) != evidence_bytes:
        fail("approved release and build-output use different build evidence")
    image = record.get("image")
    manifest = record.get("manifest")
    attestation = record.get("releaseAttestation")
    evidence_record = record.get("buildEvidence")
    if not all(isinstance(value, dict) for value in (image, manifest, attestation, evidence_record)):
        fail("approved release artifact records are incomplete")
    assert isinstance(image, dict)
    assert isinstance(manifest, dict)
    assert isinstance(attestation, dict)
    assert isinstance(evidence_record, dict)
    signed_image_value = _capture(
        signed_image, "approved externally signed application", 8 * 1024 * 1024
    )
    if (
        not _plain_int(image.get("size"))
        or len(signed_image_value) != image.get("size")
        or hashlib.sha256(signed_image_value).hexdigest() != image.get("sha256")
    ):
        fail("approved signed application changed after release validation")
    binding: dict[str, object] = {
        "buildEvidenceSha256": evidence_record["sha256"],
        "manifestSha256": manifest["sha256"],
        "otaPublicKeySec1Sha256": hashlib.sha256(ota_sec1).hexdigest(),
        "otaPublicKeySpkiSha256": hashlib.sha256(ota_spki).hexdigest(),
        "releaseAttestationSignatureSha256": attestation["signatureSha256"],
        "releaseJsonSha256": hashlib.sha256(release_bytes).hexdigest(),
        "releaseSpecSha256": record["releaseSpecSha256"],
        "factoryIdentityAuthority": spec.factory_identity_authority.record(),
        "productTrustAnchor": spec.product_trust_anchor.record(),
        "schema": 2,
        "secureBootEfuseKeyDigestHex": image["secureBootEfuseKeyDigestSha256"],
        "secureVersion": spec.secure_version,
        "signedImageSha256": image["sha256"],
        "signedImageSize": image["size"],
        "softwareVersion": spec.software_version,
        "targetPartition": "ota_0",
        "targetPartitionAddress": 0x30000,
        "unsignedLogicalImageSha256": image["unsignedLogicalSha256"],
        "unsignedLogicalImageSize": image["unsignedLogicalSize"],
    }
    firmware = build_evidence.get("firmware")
    artifacts = build_evidence.get("artifacts")
    generated_inputs = build_evidence.get("generatedInputs")
    if not all(isinstance(value, dict) for value in (firmware, artifacts, generated_inputs)):
        fail("approved build evidence artifact records are incomplete")
    assert isinstance(firmware, dict)
    assert isinstance(artifacts, dict)
    assert isinstance(generated_inputs, dict)
    flash_bindings = _factory_flash_plan_bindings(build_evidence)
    build_bindings = {
        "firmware.bin": flash_bindings["firmware.bin"],
        "bootloader.bin": flash_bindings["bootloader.bin"],
        "bootloader.elf": artifacts.get("bootloaderElf"),
        "bootloader.map": artifacts.get("bootloaderMap"),
        "build-context.json": artifacts.get("buildContext"),
        "build.ninja": artifacts.get("buildNinja"),
        "boot_app0.bin": flash_bindings["boot_app0.bin"],
        "compile_commands.json": artifacts.get("compileCommands"),
        "firmware.elf": artifacts.get("elf"),
        "firmware.map": artifacts.get("map"),
        "partitions.bin": flash_bindings["partitions.bin"],
    }
    build_values: dict[str, bytes] = {}
    for name, expected in build_bindings.items():
        if not isinstance(expected, dict):
            fail(f"approved build evidence is missing {name}")
        path = build_files[name]
        maximum = (
            BUILD_NINJA_MAX_BYTES
            if name == "build.ninja"
            else 128 * 1024 * 1024
        )
        value = _capture(
            path, f"approved build-output {name}", maximum
        )
        if (
            not _plain_int(expected.get("size"))
            or len(value) != expected.get("size")
            or hashlib.sha256(value).hexdigest() != expected.get("sha256")
        ):
            fail(f"approved build-output artifact does not match evidence: {name}")
        build_values[name] = value
    try:
        validate_boot_app0(build_values["boot_app0.bin"])
        _validate_partition_table(build_values["partitions.bin"])
    except ProductionBuildContractError as error:
        fail(f"approved boot_app0/partition semantics are invalid: {error}")
    binding.update(
        {
            "bootApp0Sha256": hashlib.sha256(
                build_values["boot_app0.bin"]
            ).hexdigest(),
            "bootApp0Size": len(build_values["boot_app0.bin"]),
            "partitionsSha256": hashlib.sha256(
                build_values["partitions.bin"]
            ).hexdigest(),
            "partitionsSize": len(build_values["partitions.bin"]),
            "unsignedBootloaderSha256": hashlib.sha256(
                build_values["bootloader.bin"]
            ).hexdigest(),
            "unsignedBootloaderSize": len(build_values["bootloader.bin"]),
            "unsignedBootloaderElfSha256": hashlib.sha256(
                build_values["bootloader.elf"]
            ).hexdigest(),
            "unsignedBootloaderMapSha256": hashlib.sha256(
                build_values["bootloader.map"]
            ).hexdigest(),
        }
    )
    sdkconfig = build_files["generated-sdkconfig"]
    sdkconfig_bytes = _capture(
        sdkconfig, "approved generated sdkconfig", 2 * 1024 * 1024
    )
    platformio_bytes = _capture(
        build_files["generated-platformio.ini"],
        "approved generated PlatformIO config",
        2 * 1024 * 1024,
    )
    trust_header_bytes = _capture(
        build_files["generated-product-trust-anchor.h"],
        "approved generated product trust-anchor header",
        128 * 1024,
    )
    if hashlib.sha256(sdkconfig_bytes).hexdigest() != generated_inputs.get(
        "sdkconfigSha256"
    ):
        fail("approved generated sdkconfig does not match build evidence")
    if hashlib.sha256(platformio_bytes).hexdigest() != generated_inputs.get(
        "platformioSha256"
    ):
        fail("approved generated PlatformIO config does not match build evidence")
    if hashlib.sha256(trust_header_bytes).hexdigest() != generated_inputs.get(
        "productTrustAnchorHeaderSha256"
    ):
        fail("approved generated product trust-anchor header does not match build evidence")
    source = build_evidence.get("source")
    toolchain = build_evidence.get("toolchain")
    source_manifest_bytes = _capture(
        build_files["source-input-manifest.json"],
        "approved source input manifest",
        16 * 1024 * 1024,
    )
    toolchain_manifest_bytes = _capture(
        build_files["resolved-toolchain-manifest.json"],
        "approved resolved toolchain manifest",
        16 * 1024 * 1024,
    )
    if (
        not isinstance(source, dict)
        or hashlib.sha256(source_manifest_bytes).hexdigest()
        != source.get("inputManifestSha256")
        or not isinstance(toolchain, dict)
        or hashlib.sha256(toolchain_manifest_bytes).hexdigest()
        != toolchain.get("resolvedPackagesSha256")
    ):
        fail("approved build source/toolchain manifests do not match build evidence")
    if _sdkconfig_secure_version(sdkconfig_bytes) != spec.secure_version:
        fail("approved generated sdkconfig secure version does not match the release")
    if (
        len(build_values["firmware.bin"]) != image["unsignedLogicalSize"]
        or hashlib.sha256(build_values["firmware.bin"]).hexdigest()
        != image["unsignedLogicalSha256"]
    ):
        fail("approved unsigned build output does not match the signed release")
    try:
        _, signed_bootloader_value = _read_integrity_file(
            signed_bootloader,
            "externally signed production bootloader",
            maximum=2 * 1024 * 1024,
        )
        public_key = serialization.load_pem_public_key(secure_public_value)
    except (OtaReleaseError, ValueError) as error:
        fail(f"approved signed bootloader input is invalid: {error}")
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 3072:
        fail("Secure Boot public key must be RSA-3072")
    _validate_sbv2_sector(signed_bootloader_value, public_key)
    unsigned_bootloader = build_values["bootloader.bin"]
    padded_size = (
        (len(unsigned_bootloader) + SBV2_SECTOR_BYTES - 1)
        // SBV2_SECTOR_BYTES
        * SBV2_SECTOR_BYTES
    )
    expected_padded = unsigned_bootloader + b"\xff" * (
        padded_size - len(unsigned_bootloader)
    )
    if signed_bootloader_value[:-SBV2_SECTOR_BYTES] != expected_padded:
        fail("externally signed bootloader does not contain the approved build bytes")
    with (
        anonymous_binary_file(secure_public_value) as public_file,
        anonymous_binary_file(signed_bootloader_value) as signed_file,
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
    binding["signedBootloaderSha256"] = hashlib.sha256(
        signed_bootloader_value
    ).hexdigest()
    binding["signedBootloaderSize"] = len(signed_bootloader_value)
    parse_factory_release_binding(binding)
    return ApprovedFactoryRelease(
        root=root,
        signed_image=signed_image,
        spec=spec,
        record=record,
        build_evidence=build_evidence,
        binding=binding,
        bootloader=build_files["bootloader.bin"],
        signed_bootloader=signed_bootloader.expanduser().resolve(strict=True),
        boot_app0=build_files["boot_app0.bin"],
        partitions=build_files["partitions.bin"],
        signed_image_bytes=signed_image_value,
        signed_bootloader_bytes=signed_bootloader_value,
        boot_app0_bytes=build_values["boot_app0.bin"],
        partitions_bytes=build_values["partitions.bin"],
    )


def validate_approved_factory_release(
    release_bundle: Path,
    build_output: Path,
    signed_bootloader: Path,
    secure_boot_public_key: Path,
    ota_public_key: Path,
    espsecure: Path,
    *,
    trusted_builder_authority_public_key: Path | None = None,
) -> ApprovedFactoryRelease:
    """Validate one immutable snapshot of every release/factory build input.

    The public paths may be owner-writable.  Capture each file once through an
    O_NOFOLLOW descriptor, then make every semantic and cryptographic decision
    from private snapshot bytes.  This prevents a same-UID swap/restore race
    from mixing a validated release with a different build or key set.
    """

    if release_bundle.is_symlink():
        fail("approved release directory must not be a symlink")
    try:
        original_release = release_bundle.expanduser().resolve(strict=True)
    except OSError as error:
        fail(f"approved release directory is unavailable: {error}")
    release_status = original_release.stat()
    if (
        not original_release.is_dir()
        or release_status.st_uid != os.getuid()
        or stat.S_IMODE(release_status.st_mode) != 0o700
        or {entry.name for entry in original_release.iterdir()} != BUNDLE_FILES
    ):
        fail("approved release directory allowlist/ownership is invalid")
    original_build, build_files = _build_output_files(build_output)
    release_limits = {
        "image.sbv2.bin": 8 * 1024 * 1024,
        BUILD_EVIDENCE_FILE: 128 * 1024,
        "trusted-builder-attestation.json": 16 * 1024,
        "trusted-builder-authority-policy.json": 16 * 1024,
        "manifest-v2.bin": 4096,
        "manifest-v2.tbs.bin": 4096,
        "release-attestation.sig": 4096,
        "release-attestation.tbs.json": 128 * 1024,
        "release.json": 128 * 1024,
    }
    if frozenset(APPROVED_BUILD_OUTPUT_LIMITS) != BUILD_OUTPUT_FILES:
        fail("internal approved build-output size-bound allowlist mismatch")
    try:
        with tempfile.TemporaryDirectory(
            prefix="rangelink-approved-factory-snapshot-"
        ) as temporary:
            snapshot_root = Path(temporary)
            os.chmod(snapshot_root, 0o700)
            release_snapshot = snapshot_root / "release"
            build_snapshot = snapshot_root / "build"
            release_snapshot.mkdir(mode=0o700)
            build_snapshot.mkdir(mode=0o700)
            for name in sorted(BUNDLE_FILES):
                _write_exclusive(
                    release_snapshot / name,
                    _capture(
                        original_release / name,
                        f"approved release snapshot {name}",
                        release_limits[name],
                    ),
                    0o600,
                )
            for name in sorted(BUILD_OUTPUT_FILES):
                _write_exclusive(
                    build_snapshot / name,
                    _capture(
                        build_files[name],
                        f"approved build snapshot {name}",
                        APPROVED_BUILD_OUTPUT_LIMITS[name],
                    ),
                    0o600,
                )
            signed_bootloader_snapshot = snapshot_root / "signed-bootloader.bin"
            secure_key_snapshot = snapshot_root / "secure-boot-public.pem"
            ota_key_snapshot = snapshot_root / "ota-public.pem"
            builder_key_snapshot = snapshot_root / "trusted-builder-public.pem"
            if trusted_builder_authority_public_key is None:
                fail("trusted-builder authority public key is required")
            for destination, source, label, maximum in (
                (
                    signed_bootloader_snapshot,
                    signed_bootloader,
                    "externally signed bootloader",
                    2 * 1024 * 1024,
                ),
                (
                    secure_key_snapshot,
                    secure_boot_public_key,
                    "Secure Boot public key",
                    64 * 1024,
                ),
                (ota_key_snapshot, ota_public_key, "OTA public key", 64 * 1024),
                (
                    builder_key_snapshot,
                    trusted_builder_authority_public_key,
                    "trusted-builder authority public key",
                    64 * 1024,
                ),
            ):
                _write_exclusive(
                    destination, _capture(source, label, maximum), 0o600
                )
            approved = _validate_approved_factory_release_snapshot(
                release_snapshot,
                build_snapshot,
                signed_bootloader_snapshot,
                secure_key_snapshot,
                ota_key_snapshot,
                builder_key_snapshot,
                espsecure,
            )
    except OSError as error:
        fail(f"approved factory input snapshot failed: {error}")
    return ApprovedFactoryRelease(
        root=original_release,
        signed_image=original_release / "image.sbv2.bin",
        spec=approved.spec,
        record=approved.record,
        build_evidence=approved.build_evidence,
        binding=approved.binding,
        bootloader=build_files["bootloader.bin"],
        signed_bootloader=signed_bootloader.expanduser().resolve(strict=True),
        boot_app0=build_files["boot_app0.bin"],
        partitions=build_files["partitions.bin"],
        signed_image_bytes=approved.signed_image_bytes,
        signed_bootloader_bytes=approved.signed_bootloader_bytes,
        boot_app0_bytes=approved.boot_app0_bytes,
        partitions_bytes=approved.partitions_bytes,
    )


def validate_factory_release_build_binding(
    approved: ApprovedFactoryRelease,
    factory_manifest: dict[str, object],
) -> None:
    """Require factory bundle/build/generated inputs to equal the approved release."""

    if factory_manifest.get("softwareVersion") != str(approved.spec.software_version):
        fail("factory bundle softwareVersion does not match the approved release")
    minimum = factory_manifest.get("minimumSecureVersion")
    if not _plain_int(minimum) or minimum != approved.spec.secure_version:
        fail("factory bundle minimumSecureVersion does not match the approved release")
    if factory_manifest.get("releaseSpecSha256") != approved.binding.get(
        "releaseSpecSha256"
    ):
        fail("factory bundle releaseSpecSha256 does not match the approved release")
    if factory_manifest.get("approvedRelease") != approved.binding:
        fail("factory bundle approvedRelease binding does not match the approved release")
    if factory_manifest.get(
        "factoryReleaseBindingSha256"
    ) != factory_release_binding_sha256(approved.binding):
        fail("factory bundle release binding digest does not match the approved release")
    anchor = approved.spec.product_trust_anchor
    if (
        factory_manifest.get("productCaSha256") != anchor.certificate_sha256
        or factory_manifest.get("productCaSpkiSha256") != anchor.spki_sha256
        or factory_manifest.get("productTrustAnchorEvidenceSha256")
        != anchor.evidence_sha256
    ):
        fail("factory bundle product CA trust anchor does not match the approved release")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "검증된 ota_0 release/build/external signatures에서 factory seed용 "
            "canonical binding을 생성합니다."
        )
    )
    parser.add_argument("--approved-release-bundle", required=True, type=Path)
    parser.add_argument("--approved-build-output", required=True, type=Path)
    parser.add_argument("--approved-signed-bootloader", required=True, type=Path)
    parser.add_argument("--secure-boot-public-key", required=True, type=Path)
    parser.add_argument("--ota-public-key", required=True, type=Path)
    parser.add_argument(
        "--trusted-builder-authority-public-key", required=True, type=Path
    )
    parser.add_argument("--espsecure", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        espsecure = locate_tool("espsecure", args.espsecure)
        approved = validate_approved_factory_release(
            args.approved_release_bundle,
            args.approved_build_output,
            args.approved_signed_bootloader,
            args.secure_boot_public_key,
            args.ota_public_key,
            espsecure,
            trusted_builder_authority_public_key=(
                args.trusted_builder_authority_public_key
            ),
        )
        parent, name = _secure_output_parent(args.output)
        output = parent / name
        _write_exclusive(output, canonical_json(approved.binding), 0o600)
    except (FactoryDryRunError, OtaReleaseError, OSError, ValueError) as error:
        print(f"Factory release binding: FAIL - {error}", file=sys.stderr)
        return 1
    print(
        "Factory release binding: PASS "
        f"(sha256={factory_release_binding_sha256(approved.binding)}, output={output})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
