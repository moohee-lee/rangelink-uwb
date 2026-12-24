#!/usr/bin/env python3
"""Prepare signed, address-encrypted RangeLink images without writing hardware."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from check_build_flash_layout import LayoutError
from check_factory_inputs import FactoryInputError, check_bundle_layout, check_edge_ca
from factory_dry_run_common import (
    APPLICATION_OFFSET,
    BOOTLOADER_OFFSET,
    BOOT_APP0_OFFSET,
    FLASH_CRYPT_CONFIG,
    NVS_KEYS_OFFSET,
    PARTITION_TABLE_OFFSET,
    PROTECTED_NVS_OFFSET,
    FactoryDryRunError,
    anonymous_binary_file,
    anonymous_fd_path,
    complete_flash_layout,
    ensure_secure_output_root,
    factory_lifecycle_policy,
    factory_required_execution_order,
    locate_tool,
    planned_efuse_changes,
    read_efuse_summary,
    read_flash_identity,
    read_anonymous_file,
    reject_reused_binding,
    reset_anonymous_file,
    run_espsecure,
    sha256_bytes,
    sha256_file,
    validate_pristine_esp32_efuses,
    write_file_exclusive,
    write_text_exclusive,
)
from ota_release_common import (
    OtaReleaseError,
    _fsync_directory,
    _read_integrity_file,
    _rename_noreplace,
    canonical_json,
)
from validate_factory_bundle import BundleValidationError, validate_bundle
from factory_release_binding import (
    validate_approved_factory_release,
    validate_factory_release_build_binding,
)


SCHEMA = 2
TOOL_VERSION = "2.0"
VALIDATOR = Path(__file__).resolve().parent / "validate_factory_dry_run.py"


def _validator_command(args: argparse.Namespace, stage: Path) -> list[str]:
    """Return the exact independent validator invocation for a staged plan."""

    return [
        sys.executable,
        str(VALIDATOR),
        str(stage),
        "--flash-encryption-key",
        str(args.flash_encryption_key),
        "--factory-bundle",
        str(args.bundle),
        "--approved-release-bundle",
        str(args.approved_release_bundle),
        "--approved-build-output",
        str(args.approved_build_output),
        "--approved-signed-bootloader",
        str(args.approved_signed_bootloader),
        "--ota-public-key",
        str(args.ota_public_key),
        "--trusted-builder-authority-public-key",
        str(args.trusted_builder_authority_public_key),
        "--espsecure",
        str(args.espsecure_resolved),
    ]


def _publish_validated_stage(
    stage: Path,
    final: Path,
    parent: Path,
    validate: Callable[[], None],
) -> None:
    """Validate private staging, durably seal it, then publish no-replace."""

    if not hasattr(os, "O_NOFOLLOW"):
        raise FactoryDryRunError(
            "host cannot safely seal factory dry-run staging"
        )

    def reject_walk(error: OSError) -> None:
        raise FactoryDryRunError(
            f"factory dry-run staging cannot be traversed: {error}"
        )

    def directory_status(path: Path) -> os.stat_result:
        try:
            status = path.lstat()
        except OSError as error:
            raise FactoryDryRunError(
                f"factory dry-run staging directory is unavailable: {error}"
            ) from error
        if (
            not stat.S_ISDIR(status.st_mode)
            or status.st_uid != os.getuid()
            or stat.S_IMODE(status.st_mode) != 0o700
        ):
            raise FactoryDryRunError(
                "factory dry-run staging directories must be real "
                "current-user-owned mode-700 directories"
            )
        return status

    def file_status(path: Path) -> os.stat_result:
        try:
            status = path.lstat()
        except OSError as error:
            raise FactoryDryRunError(
                f"factory dry-run staging file is unavailable: {error}"
            ) from error
        mode = stat.S_IMODE(status.st_mode)
        if (
            not stat.S_ISREG(status.st_mode)
            or status.st_uid != os.getuid()
            or status.st_nlink != 1
            or mode not in (0o600, 0o644)
        ):
            raise FactoryDryRunError(
                "factory dry-run staging files must be current-user-owned "
                "single-link regular files without unsafe mode bits"
            )
        return status

    def stable_identity(status: os.stat_result) -> tuple[int, ...]:
        return (
            status.st_dev,
            status.st_ino,
            status.st_uid,
            status.st_mode,
            status.st_nlink,
            status.st_size,
            status.st_mtime_ns,
            status.st_ctime_ns,
        )

    def relative_name(path: Path) -> str:
        return "." if path == stage else path.relative_to(stage).as_posix()

    def capture_stage_snapshot(*, flush: bool) -> bytes:
        entries: list[dict[str, object]] = []
        directory_status(stage)
        walked = False
        for directory, directories, files in os.walk(
            stage,
            topdown=False,
            followlinks=False,
            onerror=reject_walk,
        ):
            walked = True
            directory_path = Path(directory)
            expected_directory = directory_status(directory_path)
            for name in sorted(directories):
                directory_status(directory_path / name)
            directory_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(
                os, "O_CLOEXEC", 0
            )
            directory_flags |= getattr(os, "O_DIRECTORY", 0)
            try:
                descriptor = os.open(directory_path, directory_flags)
            except OSError as error:
                raise FactoryDryRunError(
                    f"factory dry-run staging directory cannot be sealed: {error}"
                ) from error
            try:
                expected_identity = stable_identity(expected_directory)
                if stable_identity(os.fstat(descriptor)) != expected_identity:
                    raise FactoryDryRunError(
                        "factory dry-run staging directory changed while being sealed"
                    )
                if flush:
                    os.fsync(descriptor)
                if (
                    stable_identity(os.fstat(descriptor)) != expected_identity
                    or stable_identity(directory_status(directory_path))
                    != expected_identity
                ):
                    raise FactoryDryRunError(
                        "factory dry-run staging directory changed while being sealed"
                    )
            finally:
                os.close(descriptor)
            entries.append(
                {
                    "device": expected_directory.st_dev,
                    "inode": expected_directory.st_ino,
                    "kind": "directory",
                    "mode": stat.S_IMODE(expected_directory.st_mode),
                    "modifiedNs": expected_directory.st_mtime_ns,
                    "changedNs": expected_directory.st_ctime_ns,
                    "links": expected_directory.st_nlink,
                    "ownerUid": expected_directory.st_uid,
                    "path": relative_name(directory_path),
                    "size": expected_directory.st_size,
                }
            )
            for name in sorted(files):
                file_path = directory_path / name
                expected_file = file_status(file_path)
                expected_identity = stable_identity(expected_file)
                flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                flags |= getattr(os, "O_NONBLOCK", 0)
                try:
                    descriptor = os.open(file_path, flags)
                except OSError as error:
                    raise FactoryDryRunError(
                        f"factory dry-run staging file cannot be sealed: {error}"
                    ) from error
                try:
                    if stable_identity(os.fstat(descriptor)) != expected_identity:
                        raise FactoryDryRunError(
                            "factory dry-run staging file changed while being sealed"
                        )
                    digest = hashlib.sha256()
                    captured_size = 0
                    while True:
                        block = os.read(descriptor, 1024 * 1024)
                        if not block:
                            break
                        captured_size += len(block)
                        digest.update(block)
                    if captured_size != expected_file.st_size:
                        raise FactoryDryRunError(
                            "factory dry-run staging file changed while being sealed"
                        )
                    if flush:
                        os.fsync(descriptor)
                    if (
                        stable_identity(os.fstat(descriptor)) != expected_identity
                        or stable_identity(file_status(file_path)) != expected_identity
                    ):
                        raise FactoryDryRunError(
                            "factory dry-run staging file changed while being sealed"
                        )
                finally:
                    os.close(descriptor)
                entries.append(
                    {
                        "changedNs": expected_file.st_ctime_ns,
                        "device": expected_file.st_dev,
                        "inode": expected_file.st_ino,
                        "kind": "file",
                        "links": expected_file.st_nlink,
                        "mode": stat.S_IMODE(expected_file.st_mode),
                        "modifiedNs": expected_file.st_mtime_ns,
                        "ownerUid": expected_file.st_uid,
                        "path": relative_name(file_path),
                        "sha256": digest.hexdigest(),
                        "size": expected_file.st_size,
                    }
                )
        if not walked:
            raise FactoryDryRunError("factory dry-run staging cannot be traversed")
        entries.sort(key=lambda entry: (str(entry["path"]), str(entry["kind"])))
        return canonical_json({"entries": entries, "schema": 1})

    prevalidation_snapshot = capture_stage_snapshot(flush=False)
    validate()
    if capture_stage_snapshot(flush=True) != prevalidation_snapshot:
        raise FactoryDryRunError(
            "factory dry-run staging changed during semantic validation"
        )
    _fsync_directory(parent)
    if capture_stage_snapshot(flush=False) != prevalidation_snapshot:
        raise FactoryDryRunError(
            "factory dry-run staging changed after semantic validation"
        )
    _rename_noreplace(stage, final)
    _fsync_directory(parent)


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
        raise FactoryDryRunError(str(error)) from error


def load_flash_encryption_key(path: Path) -> bytes:
    value = capture_integrity_input(
        path,
        "per-device Flash Encryption key",
        32,
        private=True,
        outside_repository=True,
    )
    if len(value) != 32 or not any(value):
        raise FactoryDryRunError(
            "ESP32 CODING_SCHEME=None requires a nonzero 32-byte Flash Encryption key"
        )
    return value


def capture_factory_bundle_artifact(
    bundle: Path,
    manifest: dict[str, object],
    relative: str,
    maximum: int,
) -> bytes:
    artifacts = manifest.get("artifacts")
    metadata = artifacts.get(relative) if isinstance(artifacts, dict) else None
    if not isinstance(metadata, dict):
        raise FactoryDryRunError(f"factory bundle artifact is not bound: {relative}")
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
        raise FactoryDryRunError(f"factory bundle artifact changed: {relative}")
    return value


def encrypt_and_verify(
    espsecure: Path,
    flash_key: bytes,
    offset: int,
    plaintext: bytes,
    ciphertext: Path,
) -> None:
    with (
        anonymous_binary_file(flash_key) as key_file,
        anonymous_binary_file(plaintext) as plaintext_file,
        anonymous_binary_file() as ciphertext_file,
        anonymous_binary_file() as decrypted_file,
    ):
        run_espsecure(
            espsecure,
            "encrypt-flash-data",
            [
                "--keyfile",
                anonymous_fd_path(key_file),
                "--address",
                hex(offset),
                "--flash-crypt-conf",
                hex(FLASH_CRYPT_CONFIG),
                "--output",
                anonymous_fd_path(ciphertext_file),
                anonymous_fd_path(plaintext_file),
            ],
            pass_fds=(
                key_file.fileno(),
                plaintext_file.fileno(),
                ciphertext_file.fileno(),
            ),
        )
        ciphertext_value = read_anonymous_file(
            ciphertext_file, 8 * 1024 * 1024, "encrypted flash image"
        )
        key_file.seek(0)
        with anonymous_binary_file(ciphertext_value) as captured_ciphertext:
            reset_anonymous_file(decrypted_file)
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
                    anonymous_fd_path(captured_ciphertext),
                ],
                pass_fds=(
                    key_file.fileno(),
                    captured_ciphertext.fileno(),
                    decrypted_file.fileno(),
                ),
            )
            decrypted_value = read_anonymous_file(
                decrypted_file, 8 * 1024 * 1024, "decrypted flash image"
            )
        if decrypted_value != plaintext:
            raise FactoryDryRunError(
                f"address-bound Flash Encryption readback mismatch at 0x{offset:x}"
            )
        write_file_exclusive(ciphertext, ciphertext_value)


def artifact_record(
    *,
    name: str,
    offset: int,
    region_size: int,
    source_id: str,
    source: bytes,
    signed_sha256: str | None,
    output: Path,
    relative_output: str,
    transforms: list[str],
) -> dict[str, object]:
    size = output.stat().st_size
    if size <= 0 or size > region_size:
        raise FactoryDryRunError(
            f"{name} output size {size} exceeds region size {region_size}"
        )
    result: dict[str, object] = {
        "name": name,
        "offset": offset,
        "offsetHex": f"0x{offset:06x}",
        "regionSize": region_size,
        "sourceId": source_id,
        "sourceSize": len(source),
        "sourceSha256": hashlib.sha256(source).hexdigest(),
        "transforms": transforms,
        "output": relative_output,
        "outputSize": size,
        "outputSha256": sha256_file(output),
    }
    if signed_sha256 is not None:
        result["signedPlaintextSha256"] = signed_sha256
    else:
        result["flashPlaintextSha256"] = hashlib.sha256(source).hexdigest()
    return result


def build_review(plan: dict[str, object]) -> str:
    board = plan["board"]
    assert isinstance(board, dict)
    lines = [
        "RangeLink Factory dry-run 검토표",
        "================================",
        f"상태: {plan['status']}",
        f"Board ID: {board['boardId']}",
        f"Physical MAC: {board['mac']}",
        f"ESP32 revision: {board['chipRevisionMajor']}",
        "Hardware mutation: 없음 (flash/erase/eFuse burn 미실행)",
        "",
        "[Flash image set]",
    ]
    flash_images = plan["flashImages"]
    assert isinstance(flash_images, list)
    for image in flash_images:
        assert isinstance(image, dict)
        lines.append(
            f"{image['offsetHex']}  {image['output']}  "
            f"{image['outputSize']} B  SHA-256={image['outputSha256']}"
        )
    lines.extend(["", "[예정 eFuse 변경 - 아직 실행하지 않음]"])
    changes = plan["plannedEfuseChanges"]
    assert isinstance(changes, list)
    for change in changes:
        assert isinstance(change, dict)
        condition = f" / 조건: {change['condition']}" if "condition" in change else ""
        lines.append(
            f"{change['order']:02d} {change['field']}: "
            f"{change['current']} -> {change['planned']} ({change['operation']}){condition}"
        )
    lines.extend(["", "[필수 target-unit 상태 전이]"])
    execution_order = plan["requiredExecutionOrder"]
    assert isinstance(execution_order, list)
    for index, phase in enumerate(execution_order, start=1):
        lines.append(f"{index}. {phase}")
    lines.extend(
        [
            "",
            (
                "이 산출물은 주소 종속 ciphertext입니다. "
                "주소가 바뀌면 사용할 수 없습니다."
            ),
            "실행 가능한 erase/write/burn 명령은 생성하지 않았습니다.",
            (
                "별도 소유자 승인 전에는 어떤 이미지도 "
                "보드에 기록하지 마십시오."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def prepare(args: argparse.Namespace) -> Path:
    os.umask(0o077)
    bundle = args.bundle.expanduser().resolve(strict=True)
    manifest = validate_bundle(bundle)
    bundle_manifest_bytes = capture_integrity_input(
        bundle / "factory-bundle.json", "factory bundle manifest", 2 * 1024 * 1024
    )
    if json.loads(bundle_manifest_bytes) != manifest:
        raise FactoryDryRunError("factory bundle changed after validation")
    nvs_keys_source = capture_factory_bundle_artifact(
        bundle, manifest, "private/nvs-keys.bin", 0x1000
    )
    protected_nvs_source = capture_factory_bundle_artifact(
        bundle, manifest, "private/rangelink-nvs.bin", 0x40000
    )
    check_bundle_layout(manifest)
    if args.edge_package is not None:
        check_edge_ca(args.edge_package.expanduser().resolve(strict=True), manifest)

    raw_efuses, efuse_source = read_efuse_summary(
        port=args.port,
        summary_file=args.efuse_summary_file,
        espefuse=args.espefuse,
    )
    efuses = validate_pristine_esp32_efuses(raw_efuses)
    flash_identity = read_flash_identity(
        port=args.port,
        flash_size_mib=args.flash_size_mib,
        esptool=args.esptool,
    )
    board_id = str(manifest["boardId"])
    mac = str(efuses["mac"])
    if flash_identity.get("mac") not in {None, mac}:
        raise FactoryDryRunError("eFuse summary MAC and flash-id MAC disagree")

    secure_boot_public_bytes = capture_integrity_input(
        args.secure_boot_public_key,
        "Secure Boot v2 public key",
        64 * 1024,
        outside_repository=True,
    )
    try:
        public_key = serialization.load_pem_public_key(secure_boot_public_bytes)
    except ValueError as error:
        raise FactoryDryRunError(f"Secure Boot v2 public key is invalid: {error}")
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 3072:
        raise FactoryDryRunError("Secure Boot v2 public key must be RSA-3072")
    flash_key_bytes = load_flash_encryption_key(args.flash_encryption_key)
    flash_key_sha256 = sha256_bytes(flash_key_bytes)
    output_root = ensure_secure_output_root(args.output_root)
    reject_reused_binding(
        output_root,
        board_id=board_id,
        mac=mac,
        flash_key_sha256=flash_key_sha256,
    )

    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    secure_boot_public_sha256 = sha256_bytes(public_der)

    board_root = output_root / board_id
    if board_root.is_symlink():
        raise FactoryDryRunError("board dry-run directory must not be a symlink")
    board_root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(board_root, 0o700)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_name = (
        f"{timestamp}-{str(manifest['initialStateSha256'])[:12]}-"
        f"{secrets.token_hex(4)}"
    )
    final = board_root / run_name
    stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=board_root))
    os.chmod(stage, 0o700)
    completed = False
    final_created = False
    try:
        images = stage / "images"
        public = stage / "public"
        images.mkdir(mode=0o700)
        public.mkdir(mode=0o700)
        public_key_path = public / "secure-boot-v2-public.pem"
        digest_path = public / "secure-boot-v2-digest.bin"
        write_file_exclusive(public_key_path, public_pem)

        approved_release = validate_approved_factory_release(
            args.approved_release_bundle,
            args.approved_build_output,
            args.approved_signed_bootloader,
            public_key_path,
            args.ota_public_key,
            args.espsecure_resolved,
            trusted_builder_authority_public_key=(
                args.trusted_builder_authority_public_key
            ),
        )
        validate_factory_release_build_binding(
            approved_release,
            manifest,
        )

        with tempfile.TemporaryDirectory(prefix=".work-", dir=output_root) as work_text:
            work = Path(work_text)
            os.chmod(work, 0o700)
            run_espsecure(
                args.espsecure_resolved,
                "digest-sbv2-public-key",
                ["--keyfile", str(public_key_path), "--output", str(digest_path)],
            )
            os.chmod(digest_path, 0o600)
            digest_bytes = digest_path.read_bytes()
            if len(digest_bytes) != 32:
                raise FactoryDryRunError("Secure Boot v2 public-key digest must be 32 bytes")

            source_specs = [
                {
                    "name": "bootloader",
                    "offset": BOOTLOADER_OFFSET,
                    "region": PARTITION_TABLE_OFFSET - BOOTLOADER_OFFSET,
                    "sourceId": "approved-release/signed-bootloader",
                    "source": approved_release.signed_bootloader_bytes,
                    "sign": False,
                    "approvedBootloaderSigned": True,
                    "output": "bootloader-0x001000.signed.encrypted.bin",
                },
                {
                    "name": "partition-table",
                    "offset": PARTITION_TABLE_OFFSET,
                    "region": 0x1000,
                    "sourceId": "approved-build/partitions.bin",
                    "source": approved_release.partitions_bytes,
                    "sign": False,
                    "output": "partitions-0x010000.encrypted.bin",
                },
                {
                    "name": "nvs-keys",
                    "offset": NVS_KEYS_OFFSET,
                    "region": 0x1000,
                    "sourceId": "factory-bundle/private/nvs-keys.bin",
                    "source": nvs_keys_source,
                    "sign": False,
                    "output": "nvs-keys-0x017000.encrypted.bin",
                },
                {
                    "name": "otadata",
                    "offset": BOOT_APP0_OFFSET,
                    "region": 0x2000,
                    "sourceId": "approved-build/boot_app0.bin",
                    "source": approved_release.boot_app0_bytes,
                    "sign": False,
                    "output": "boot-app0-0x018000.encrypted.bin",
                },
                {
                    "name": "ota_0",
                    "offset": APPLICATION_OFFSET,
                    "region": 0x400000,
                    "sourceId": "approved-release/image.sbv2.bin",
                    "source": approved_release.signed_image_bytes,
                    "sign": False,
                    "approvedReleaseSigned": True,
                    "output": "firmware-0x030000.signed.encrypted.bin",
                },
            ]
            image_records: list[dict[str, object]] = []
            for spec in source_specs:
                source = spec["source"]
                if not isinstance(source, bytes):
                    raise FactoryDryRunError("captured factory source is not bytes")
                plaintext = source
                signed_sha256: str | None = None
                transforms: list[str] = []
                if spec.get("approvedBootloaderSigned") is True:
                    signed_sha256 = hashlib.sha256(source).hexdigest()
                    transforms.append(
                        "approved-production-bootloader-sbv2-external-signature"
                    )
                elif spec.get("approvedReleaseSigned") is True:
                    signed_sha256 = hashlib.sha256(source).hexdigest()
                    transforms.append(
                        "approved-production-release-sbv2-external-signature"
                    )
                output = images / str(spec["output"])
                encrypt_and_verify(
                    args.espsecure_resolved,
                    flash_key_bytes,
                    int(spec["offset"]),
                    plaintext,
                    output,
                )
                transforms.append(
                    f"esp32-flash-encryption-address-0x{int(spec['offset']):x}"
                )
                image_records.append(
                    artifact_record(
                        name=str(spec["name"]),
                        offset=int(spec["offset"]),
                        region_size=int(spec["region"]),
                        source_id=str(spec["sourceId"]),
                        source=source,
                        signed_sha256=signed_sha256,
                        output=output,
                        relative_output=f"images/{spec['output']}",
                        transforms=transforms,
                    )
                )

        protected_output = images / "rangelink-nvs-0x830000.nvs-encrypted.bin"
        write_file_exclusive(protected_output, protected_nvs_source)
        image_records.append(
            artifact_record(
                name="rangelink",
                offset=PROTECTED_NVS_OFFSET,
                region_size=0x40000,
                source_id="factory-bundle/private/rangelink-nvs.bin",
                source=protected_nvs_source,
                signed_sha256=None,
                output=protected_output,
                relative_output="images/rangelink-nvs-0x830000.nvs-encrypted.bin",
                transforms=["esp-idf-nvs-aes-xts-encrypted-in-bundle"],
            )
        )
        image_records.sort(key=lambda item: int(item["offset"]))

        digest_hex = digest_path.read_bytes().hex()
        plan: dict[str, object] = {
            "schema": SCHEMA,
            "generator": "RangeLink prepare_factory_dry_run.py",
            "generatorVersion": TOOL_VERSION,
            "createdAt": datetime.now(UTC).isoformat(),
            "status": "dry-run-prepared-not-authorized",
            "hardwareMutationPerformed": False,
            "eraseWriteBurnCommandsGenerated": False,
            "authorizationRequiredBeforeHardwareMutation": True,
            "board": {
                "boardId": board_id,
                "mac": mac,
                "chipRevisionMajor": efuses["chipRevisionMajor"],
                "codingScheme": efuses["codingScheme"],
                "bundleManifestSha256": hashlib.sha256(
                    bundle_manifest_bytes
                ).hexdigest(),
            },
            "hardwareRead": {
                "efuseSummary": efuse_source,
                "flashIdentity": flash_identity,
            },
            "efuseSnapshot": efuses,
            "keys": {
                "secureBootScheme": "RSA-3072 Secure Boot v2",
                "secureBootPublicKeySha256": secure_boot_public_sha256,
                "secureBootDigestHex": digest_hex,
                "secureBootSigningMode": "external-hsm-approved-artifacts-only",
                "flashEncryptionKeySha256": flash_key_sha256,
                "flashEncryptionKeySource": "operator-private-immutable-snapshot",
                "flashEncryptionKeyPerDevice": True,
            },
            "tools": {
                "espsecurePath": str(args.espsecure_resolved),
                "espsecureSha256": sha256_file(args.espsecure_resolved),
            },
            "flashSize": 0x1000000,
            "flashLayout": complete_flash_layout(),
            "flashImages": image_records,
            "approvedRelease": approved_release.binding,
            "factoryLifecycle": factory_lifecycle_policy(),
            "plannedEfuseChanges": planned_efuse_changes(
                efuses,
                flash_key_sha256,
                digest_hex,
                approved_release.spec.secure_version,
            ),
            "requiredExecutionOrder": factory_required_execution_order(),
            "stopConditions": [
                "보드 MAC, boardId, bundle 또는 image SHA-256 불일치",
                "전원 또는 USB 연결 불안정",
                "eFuse snapshot이 이 plan과 다름",
                "주소/크기/Flash Encryption key 불일치",
                "서명 검증 또는 암호화 복호화 readback 실패",
                "OTA/rollback/recovery 절차 미승인",
            ],
        }
        write_text_exclusive(
            stage / "factory-dry-run.json",
            json.dumps(plan, ensure_ascii=False, indent=2) + "\n",
        )
        write_text_exclusive(stage / "factory-dry-run.txt", build_review(plan))
        validator_command = _validator_command(args, stage)

        def validate_stage() -> None:
            validation = subprocess.run(
                validator_command,
                cwd=Path(__file__).resolve().parents[2],
                text=True,
                capture_output=True,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            if validation.returncode != 0:
                detail = validation.stderr.strip() or validation.stdout.strip()
                raise FactoryDryRunError(
                    f"generated dry-run validation failed: {detail}"
                )

        _publish_validated_stage(stage, final, board_root, validate_stage)
        final_created = True
        completed = True
    finally:
        if stage.exists():
            shutil.rmtree(stage)
        # Never delete an atomically published result as implicit rollback. A
        # post-publication durability failure is an operator quarantine event.
    return final


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "현재 ESP32의 읽기 전용 eFuse snapshot에 보드별 factory bundle을 "
            "결합하고, 서명·주소별 암호화 image와 검토표만 생성합니다. "
            "flash/erase/eFuse burn은 실행하지 않습니다."
        )
    )
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--approved-release-bundle", required=True, type=Path)
    parser.add_argument("--approved-build-output", required=True, type=Path)
    parser.add_argument("--ota-public-key", required=True, type=Path)
    parser.add_argument(
        "--trusted-builder-authority-public-key", required=True, type=Path
    )
    parser.add_argument("--secure-boot-public-key", required=True, type=Path)
    parser.add_argument("--approved-signed-bootloader", required=True, type=Path)
    parser.add_argument("--flash-encryption-key", required=True, type=Path)
    hardware = parser.add_mutually_exclusive_group(required=True)
    hardware.add_argument("--port", help="읽기 전용 eFuse summary를 가져올 /dev/... 포트")
    hardware.add_argument(
        "--efuse-summary-file",
        type=Path,
        help="espefuse summary --format json 결과(offline/test용)",
    )
    parser.add_argument(
        "--flash-size-mib",
        type=int,
        help=(
            "--efuse-summary-file 사용 시 확인된 flash 크기. "
            "현재 layout은 16만 허용"
        ),
    )
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--edge-package", type=Path)
    parser.add_argument("--espsecure", type=Path)
    parser.add_argument("--espefuse", type=Path)
    parser.add_argument("--esptool", type=Path)
    args = parser.parse_args()
    try:
        args.espsecure_resolved = locate_tool("espsecure", args.espsecure)
        result = prepare(args)
    except (
        BundleValidationError,
        FactoryDryRunError,
        FactoryInputError,
        LayoutError,
        OtaReleaseError,
        OSError,
        ValueError,
    ) as error:
        print(f"Factory dry-run preparation: FAIL - {error}", file=sys.stderr)
        return 1
    plan_path = result / "factory-dry-run.json"
    print("Factory dry-run preparation: PASS")
    print(f"Dry-run: {result}")
    print(f"Plan SHA-256: {sha256_file(plan_path)}")
    print("Hardware unchanged: flash/erase/eFuse burn을 실행하지 않았습니다.")
    print("별도 승인 전에는 생성된 image를 보드에 기록하지 마십시오.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
