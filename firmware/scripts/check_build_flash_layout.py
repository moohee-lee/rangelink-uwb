#!/usr/bin/env python3
"""빌드 산출물의 파티션 테이블과 앱 기록 위치가 일치하는지 검사한다."""

from __future__ import annotations

import argparse
import configparser
import csv
import hashlib
import json
import os
import stat
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from ota_release_common import OtaReleaseError, load_build_evidence, parse_release_spec
from production_build_contract import BUILD_NINJA_MAX_BYTES, BUILD_OUTPUT_FILES
from scons_execution_trace_consumer import (
    BINDING_KEYS,
    SconsExecutionTraceValidationError,
    _binding,
    _decode_canonical_line,
    _digest,
    _exact_int,
    _exact_keys,
    _private_directory,
    _read_regular,
    _validate_flash_plan,
)


FIRMWARE_DIR = Path(__file__).resolve().parents[1]
PARTITION_ENTRY = struct.Struct("<HBBII16sI")
PARTITION_MAGIC = 0x50AA
APP_TYPE = 0x00
OTA_0_SUBTYPE = 0x10
PRODUCTION_ENVIRONMENTS = frozenset(
    {
        "rangelink_production",
        "rangelink_production_rescue",
        "rangelink_production_v5",
    }
)
PRODUCTION_IMAGE_ROLES = {
    "rangelink_production": 1,
    "rangelink_production_rescue": 2,
    "rangelink_production_v5": 3,
}
TERMINAL_MARKER_NAME = "production-scons-terminal.json"
PHASE_COMPLETE_NAME = "production-scons-phase-complete.json"
BOOT_APP0_RELATIVE_PATH = Path(
    "packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin"
)
PUBLISHED_OUTPUT_LIMITS = {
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
    "production-build-contract.json": 128 * 1024,
    "resolved-toolchain-manifest.json": 16 * 1024 * 1024,
    "source-input-manifest.json": 16 * 1024 * 1024,
}
PRODUCTION_APP_PARTITION_BYTES = 0x400000
PRODUCTION_WARNING_APP_BYTES = PRODUCTION_APP_PARTITION_BYTES * 90 // 100


@dataclass(frozen=True)
class ExpectedLayout:
    partition_file: str
    partition_table_offset: int
    application_offset: int


EXPECTED_LAYOUTS = {
    "rangelink_diagnostic": ExpectedLayout(
        "partitions_diagnostic_16mb.csv", 0x8000, 0x10000
    ),
    "rangelink_production": ExpectedLayout(
        "partitions_rangelink_16mb.csv", 0x10000, 0x30000
    ),
    "rangelink_production_rescue": ExpectedLayout(
        "partitions_rangelink_16mb.csv", 0x10000, 0x30000
    ),
    "rangelink_production_v5": ExpectedLayout(
        "partitions_rangelink_16mb.csv", 0x10000, 0x30000
    ),
}


class LayoutError(RuntimeError):
    pass


def parse_offset(value: object, description: str) -> int:
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError) as error:
        raise LayoutError(f"{description} 값이 올바른 정수가 아닙니다: {value!r}") from error


def load_platformio_section(
    environment: str, platformio_path: Path
) -> configparser.SectionProxy:
    config = configparser.ConfigParser(interpolation=None)
    config.read(platformio_path, encoding="utf-8")
    section_name = f"env:{environment}"
    if section_name not in config:
        raise LayoutError(f"platformio.ini에 [{section_name}] 환경이 없습니다")
    return config[section_name]


def first_csv_app_offset(path: Path) -> int:
    with path.open(encoding="utf-8", newline="") as stream:
        rows = csv.reader(line for line in stream if not line.lstrip().startswith("#"))
        for row in rows:
            if len(row) >= 5 and row[1].strip().lower() == "app":
                return parse_offset(row[3], f"{path.name} 첫 앱 offset")
    raise LayoutError(f"{path.name}에 앱 파티션이 없습니다")


def binary_ota_0_layout(data: bytes, label: str) -> tuple[int, int]:
    for cursor in range(0, len(data) - PARTITION_ENTRY.size + 1, PARTITION_ENTRY.size):
        magic, entry_type, subtype, offset, size, _label, _flags = PARTITION_ENTRY.unpack_from(
            data, cursor
        )
        if magic != PARTITION_MAGIC:
            break
        if entry_type == APP_TYPE and subtype == OTA_0_SUBTYPE:
            return offset, size
    raise LayoutError(f"{label}에 ota_0 파티션이 없습니다")


def binary_ota_0_offset(path: Path) -> int:
    offset, _size = binary_ota_0_layout(path.read_bytes(), str(path))
    return offset


def metadata_offsets(path: Path) -> tuple[int, int]:
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
        extra = metadata["extra"]
        application_offset = parse_offset(extra["application_offset"], "application_offset")
        partition_offsets = [
            parse_offset(image["offset"], "partitions.bin offset")
            for image in extra["flash_images"]
            if Path(image["path"]).name == "partitions.bin"
        ]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise LayoutError(f"{path}의 flash metadata를 읽을 수 없습니다: {error}") from error
    if len(partition_offsets) != 1:
        raise LayoutError(
            f"{path}에서 partitions.bin 기록 위치를 하나만 찾지 못했습니다: {partition_offsets}"
        )
    return partition_offsets[0], application_offset


def _production_build_directory(path: Path) -> Path:
    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        raise LayoutError(f"production build directory를 검사할 수 없습니다: {error}") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) != 0o700
    ):
        raise LayoutError("production build directory가 canonical private directory가 아닙니다")
    return resolved


def _canonical_protected_directory(path: Path, label: str) -> Path:
    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        raise LayoutError(f"{label}을 검사할 수 없습니다: {error}") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid not in (0, os.getuid())
        or stat.S_IMODE(status.st_mode) & 0o022
    ):
        raise LayoutError(f"{label}가 canonical protected directory가 아닙니다")
    return resolved


def _audited_boot_app0_path(platformio_core_dir: Path) -> Path:
    """Derive the sole accepted boot_app0 path from caller-owned authority."""

    core = _canonical_protected_directory(
        platformio_core_dir, "audited PlatformIO core"
    )
    current = core
    for component in BOOT_APP0_RELATIVE_PATH.parts[:-1]:
        current = _canonical_protected_directory(
            current / component,
            f"audited PlatformIO core {component} directory",
        )
    expected = current / BOOT_APP0_RELATIVE_PATH.name
    try:
        lexical = expected.lstat()
        resolved = expected.resolve(strict=True)
    except OSError as error:
        raise LayoutError(
            f"audited PlatformIO core boot_app0을 검사할 수 없습니다: {error}"
        ) from error
    if (
        expected != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISREG(lexical.st_mode)
        or lexical.st_uid not in (0, os.getuid())
        or lexical.st_nlink != 1
        or stat.S_IMODE(lexical.st_mode) & 0o022
    ):
        raise LayoutError(
            "audited PlatformIO core boot_app0가 canonical protected regular file이 아닙니다"
        )
    return expected


def terminal_flash_offsets(
    evidence_directory: Path,
    build_directory: Path,
    *,
    expected_image_role: int,
    platformio_core_dir: Path,
) -> tuple[int, int]:
    """Revalidate the four terminal flash receipts without idedata.

    Full phase/trace-chain validation remains the release consumer's job. This
    layout gate independently rereads the canonical terminal and phase-complete
    markers and then verifies every flash image receipt against the live file,
    including path, size, digest, inode, mode, owner, and mtime.
    """

    build = _production_build_directory(build_directory)
    expected_boot_app0 = _audited_boot_app0_path(platformio_core_dir)
    try:
        evidence = _private_directory(
            evidence_directory, "production SCons evidence directory"
        )
        terminal_raw, _ = _read_regular(
            evidence / TERMINAL_MARKER_NAME,
            "production SCons terminal marker",
            256 * 1024,
            private=True,
        )
        complete_raw, _ = _read_regular(
            evidence / PHASE_COMPLETE_NAME,
            "production SCons phase completion marker",
            64 * 1024,
            private=True,
        )
        terminal = _decode_canonical_line(
            terminal_raw, "production SCons terminal marker"
        )
        complete = _decode_canonical_line(
            complete_raw, "production SCons phase completion marker"
        )
        terminal = _exact_keys(
            terminal,
            set(BINDING_KEYS)
            | {
                "actionPlanSha256",
                "buildInventorySha256",
                "flashPlan",
                "graphSha256",
                "phaseMarker",
                "productionSignable",
                "schema",
                "traceMarker",
            },
            "production SCons terminal marker",
        )
        expected_binding = {key: terminal[key] for key in BINDING_KEYS}
        _binding(terminal, expected_binding, "production SCons terminal marker")
        complete = _exact_keys(
            complete,
            set(BINDING_KEYS)
            | {
                "chainSha256",
                "productionSignable",
                "receiptSha256",
                "receiptSize",
                "schema",
            },
            "production SCons phase completion marker",
        )
        _binding(
            complete,
            expected_binding,
            "production SCons phase completion marker",
        )
        if (
            terminal.get("schema") != 1
            or terminal.get("productionSignable") is not False
            or terminal.get("imageRole") != expected_image_role
            or complete.get("schema") != 1
            or complete.get("productionSignable") is not False
            or terminal.get("phaseMarker") != complete
        ):
            raise LayoutError("terminal marker가 phase completion marker와 결속되지 않았습니다")
        for name in (
            "actionPlanSha256",
            "buildInventorySha256",
            "graphSha256",
        ):
            _digest(terminal[name], f"terminal {name}")
        for name in ("chainSha256", "receiptSha256"):
            _digest(complete[name], f"phase completion {name}")
        _exact_int(complete["receiptSize"], "phase completion receiptSize", minimum=1)
        plan = _validate_flash_plan(
            terminal.get("flashPlan"),
            build_root=build,
            expected_boot_app0=expected_boot_app0,
        )
    except (OSError, SconsExecutionTraceValidationError) as error:
        raise LayoutError(f"terminal flashPlan 검증 실패: {error}") from error

    paths = [Path(str(item["image"]["path"])) for item in plan]
    if len(paths) != len(set(paths)):
        raise LayoutError("terminal flashPlan이 image path를 중복합니다")
    for path in paths:
        try:
            if path.resolve(strict=True) != path:
                raise LayoutError("terminal flashPlan image path가 canonical하지 않습니다")
        except OSError as error:
            raise LayoutError(f"terminal flashPlan image path를 해석할 수 없습니다: {error}") from error
    forbidden = build / "firmware.factory.bin"
    if forbidden.exists() or forbidden.is_symlink():
        raise LayoutError("production build에 금지된 firmware.factory.bin이 존재합니다")
    offsets = [parse_offset(item["offset"], "terminal flashPlan offset") for item in plan]
    return offsets[1], offsets[3]


def check_published_production_output(
    environment: str,
    *,
    release_spec_path: Path,
    build_output: Path,
) -> int:
    """Verify a fresh wrapper output whose private phase evidence already passed.

    ``build_production*.sh`` validates the complete streamed phase/trace and only
    publishes this fixed output set after the terminal barrier.  This size gate
    consumes that canonical Schema-3 contract and independently re-reads every
    published file receipt; it never falls back to PlatformIO idedata.
    """

    if environment not in PRODUCTION_ENVIRONMENTS:
        raise LayoutError("published production output requires a production environment")
    try:
        root = _private_directory(build_output, "published production build output")
    except SconsExecutionTraceValidationError as error:
        raise LayoutError(f"published production output is unsafe: {error}") from error
    root_status = root.stat()
    if frozenset(PUBLISHED_OUTPUT_LIMITS) != BUILD_OUTPUT_FILES:
        raise LayoutError("published production output internal allowlist differs")
    if set(os.listdir(root)) != set(PUBLISHED_OUTPUT_LIMITS):
        raise LayoutError("published production output file allowlist differs")
    try:
        spec, spec_sha256 = parse_release_spec(release_spec_path)
        evidence = load_build_evidence(
            root / "production-build-contract.json",
            spec,
            spec_sha256,
            allow_preproduction=True,
        )
    except OtaReleaseError as error:
        raise LayoutError(f"published Schema-3 build evidence is invalid: {error}") from error
    if (
        spec.environment != environment
        or spec.image_role != PRODUCTION_IMAGE_ROLES[environment]
        or evidence.record.get("environment") != environment
    ):
        raise LayoutError("published build role/environment differs from its release spec")

    artifacts = evidence.record.get("artifacts")
    generated = evidence.record.get("generatedInputs")
    source = evidence.record.get("source")
    toolchain = evidence.record.get("toolchain")
    if not all(
        isinstance(item, dict)
        for item in (artifacts, generated, source, toolchain)
    ):
        raise LayoutError("published build evidence lacks artifact bindings")
    assert isinstance(artifacts, dict)
    assert isinstance(generated, dict)
    assert isinstance(source, dict)
    assert isinstance(toolchain, dict)
    bindings: dict[str, dict[str, object]] = {
        "boot_app0.bin": artifacts["bootApp0"],
        "bootloader.bin": artifacts["bootloader"],
        "bootloader.elf": artifacts["bootloaderElf"],
        "bootloader.map": artifacts["bootloaderMap"],
        "build-context.json": artifacts["buildContext"],
        "build.ninja": artifacts["buildNinja"],
        "compile_commands.json": artifacts["compileCommands"],
        "firmware.bin": evidence.record["firmware"],
        "firmware.elf": artifacts["elf"],
        "firmware.map": artifacts["map"],
        "generated-platformio.ini": {
            "sha256": generated["platformioSha256"]
        },
        "generated-product-trust-anchor.h": {
            "sha256": generated["productTrustAnchorHeaderSha256"]
        },
        "generated-sdkconfig": {"sha256": generated["sdkconfigSha256"]},
        "partitions.bin": artifacts["partitions"],
        "resolved-toolchain-manifest.json": {
            "sha256": toolchain["resolvedPackagesSha256"]
        },
        "source-input-manifest.json": {
            "sha256": source["inputManifestSha256"]
        },
    }
    if set(bindings) | {"production-build-contract.json"} != set(
        PUBLISHED_OUTPUT_LIMITS
    ):
        raise LayoutError("published production receipt mapping is incomplete")
    values: dict[str, bytes] = {}
    statuses: dict[str, os.stat_result] = {}
    try:
        for name, expected in bindings.items():
            if not isinstance(expected, dict):
                raise LayoutError(f"published build evidence lacks {name} binding")
            value, status = _read_regular(
                root / name,
                f"published production artifact {name}",
                PUBLISHED_OUTPUT_LIMITS[name],
                private=True,
            )
            digest = hashlib.sha256(value).hexdigest()
            if digest != expected.get("sha256") or (
                "size" in expected and len(value) != expected.get("size")
            ):
                raise LayoutError(
                    f"published production artifact differs from Schema-3 evidence: {name}"
                )
            values[name] = value
            statuses[name] = status
        contract_value, contract_status = _read_regular(
            root / "production-build-contract.json",
            "published production build contract",
            PUBLISHED_OUTPUT_LIMITS["production-build-contract.json"],
            private=True,
        )
        statuses["production-build-contract.json"] = contract_status
    except SconsExecutionTraceValidationError as error:
        raise LayoutError(f"published production artifact is unsafe: {error}") from error
    if hashlib.sha256(contract_value).hexdigest() != evidence.sha256:
        raise LayoutError("published production build contract changed while validating")

    flash_plan = evidence.execution_evidence.get("flashPlan")
    expected_flash = (
        ("0x1000", "bootloader.bin"),
        ("0x10000", "partitions.bin"),
        ("0x18000", "boot_app0.bin"),
        ("0x30000", "firmware.bin"),
    )
    if not isinstance(flash_plan, list) or len(flash_plan) != len(expected_flash):
        raise LayoutError("published Schema-3 flashPlan census differs")
    for index, (entry, (offset, name)) in enumerate(
        zip(flash_plan, expected_flash, strict=True)
    ):
        image = entry.get("image") if isinstance(entry, dict) else None
        if (
            not isinstance(entry, dict)
            or entry.get("offset") != offset
            or not isinstance(image, dict)
            or image.get("name") != name
            or image.get("size") != len(values[name])
            or image.get("sha256") != hashlib.sha256(values[name]).hexdigest()
        ):
            raise LayoutError(f"published Schema-3 flashPlan[{index}] differs")
    partition_offset, partition_size = binary_ota_0_layout(
        values["partitions.bin"], "published partitions.bin"
    )
    if partition_offset != EXPECTED_LAYOUTS[environment].application_offset:
        raise LayoutError("published partition binary ota_0 offset differs")
    if partition_size != PRODUCTION_APP_PARTITION_BYTES:
        raise LayoutError("published partition binary ota_0 size differs")
    firmware_size = len(values["firmware.bin"])
    if firmware_size > PRODUCTION_WARNING_APP_BYTES:
        raise LayoutError(
            f"published firmware exceeds the 90% release size gate: "
            f"{firmware_size} > {PRODUCTION_WARNING_APP_BYTES}"
        )
    try:
        final_root = _private_directory(
            root, "published production build output after validation"
        )
        final_root_status = final_root.stat()
        stable_directory_fields = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(
            getattr(root_status, field) != getattr(final_root_status, field)
            for field in stable_directory_fields
        ) or set(os.listdir(final_root)) != set(PUBLISHED_OUTPUT_LIMITS):
            raise LayoutError("published production output changed while validating")
        stable_file_fields = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        for name, before in statuses.items():
            after = (final_root / name).lstat()
            if any(
                getattr(before, field) != getattr(after, field)
                for field in stable_file_fields
            ):
                raise LayoutError(
                    f"published production artifact changed while validating: {name}"
                )
    except SconsExecutionTraceValidationError as error:
        raise LayoutError(f"published production output is unsafe: {error}") from error
    except OSError as error:
        raise LayoutError(
            f"published production output changed while validating: {error}"
        ) from error
    print(
        f"{environment} published Schema-3 layout: PASS "
        f"(partition=0x10000, app=0x30000, firmware={firmware_size})"
    )
    return firmware_size


def check(
    environment: str,
    *,
    build_dir: Path | None = None,
    platformio_path: Path | None = None,
    phase_evidence_dir: Path | None = None,
    platformio_core_dir: Path | None = None,
) -> None:
    if environment not in EXPECTED_LAYOUTS:
        choices = ", ".join(EXPECTED_LAYOUTS)
        raise LayoutError(f"지원하지 않는 환경입니다: {environment} (허용: {choices})")

    expected = EXPECTED_LAYOUTS[environment]
    platformio_path = platformio_path or FIRMWARE_DIR / "platformio.ini"
    section = load_platformio_section(environment, platformio_path)
    configured_partition = section.get("board_build.partitions", "").strip()
    configured_application_offset = parse_offset(
        section.get("board_upload.offset_address"),
        f"[{section.name}] board_upload.offset_address",
    )
    if configured_partition != expected.partition_file:
        raise LayoutError(
            f"{environment} 파티션 파일 불일치: {configured_partition!r} != "
            f"{expected.partition_file!r}"
        )
    if configured_application_offset != expected.application_offset:
        raise LayoutError(
            f"{environment} 업로드 앱 위치 불일치: "
            f"0x{configured_application_offset:x} != 0x{expected.application_offset:x}"
        )

    csv_path = FIRMWARE_DIR / expected.partition_file
    csv_application_offset = first_csv_app_offset(csv_path)
    build_dir = build_dir or FIRMWARE_DIR / ".pio" / "build" / environment
    binary_application_offset = binary_ota_0_offset(build_dir / "partitions.bin")
    if environment in PRODUCTION_ENVIRONMENTS:
        if phase_evidence_dir is None:
            raise LayoutError("production flash layout에는 --phase-evidence-dir가 필요합니다")
        if platformio_core_dir is None:
            raise LayoutError(
                "production flash layout에는 --platformio-core-dir이 필요합니다"
            )
        metadata_partition_offset, metadata_application_offset = terminal_flash_offsets(
            phase_evidence_dir,
            build_dir,
            expected_image_role=PRODUCTION_IMAGE_ROLES[environment],
            platformio_core_dir=platformio_core_dir,
        )
    else:
        if phase_evidence_dir is not None:
            raise LayoutError("diagnostic flash layout은 phase evidence를 받지 않습니다")
        if platformio_core_dir is not None:
            raise LayoutError("diagnostic flash layout은 PlatformIO core 권위를 받지 않습니다")
        metadata_partition_offset, metadata_application_offset = metadata_offsets(
            build_dir / "idedata.json"
        )

    actual = {
        "CSV 앱": csv_application_offset,
        "binary ota_0": binary_application_offset,
        "upload 앱": metadata_application_offset,
    }
    mismatches = [
        f"{name}=0x{offset:x}"
        for name, offset in actual.items()
        if offset != expected.application_offset
    ]
    if mismatches:
        raise LayoutError(
            f"{environment} 앱 위치가 일치하지 않습니다: " + ", ".join(mismatches)
        )
    if metadata_partition_offset != expected.partition_table_offset:
        raise LayoutError(
            f"{environment} 파티션 테이블 기록 위치 불일치: "
            f"0x{metadata_partition_offset:x} != 0x{expected.partition_table_offset:x}"
        )

    print(
        f"{environment} flash layout: PASS "
        f"(partition=0x{metadata_partition_offset:x}, app=0x{metadata_application_offset:x})"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("legacy_environment", nargs="?")
    parser.add_argument("--environment", choices=sorted(EXPECTED_LAYOUTS))
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--platformio", type=Path)
    parser.add_argument("--phase-evidence-dir", type=Path)
    parser.add_argument("--platformio-core-dir", type=Path)
    parser.add_argument("--release-spec", type=Path)
    parser.add_argument("--published-build-output", type=Path)
    args = parser.parse_args()
    environment = args.environment or args.legacy_environment
    if environment is None or (
        args.environment is not None and args.legacy_environment is not None
    ):
        parser.error("specify exactly one environment")
    try:
        published = args.published_build_output is not None or args.release_spec is not None
        if published:
            if (
                args.legacy_environment is not None
                or args.environment is None
                or args.published_build_output is None
                or args.release_spec is None
                or args.build_dir is not None
                or args.platformio is not None
                or args.phase_evidence_dir is not None
                or args.platformio_core_dir is not None
            ):
                parser.error(
                    "published output mode requires exactly --release-spec and "
                    "--published-build-output"
                )
            check_published_production_output(
                environment,
                release_spec_path=args.release_spec,
                build_output=args.published_build_output,
            )
        else:
            check(
                environment,
                build_dir=args.build_dir,
                platformio_path=args.platformio,
                phase_evidence_dir=args.phase_evidence_dir,
                platformio_core_dir=args.platformio_core_dir,
            )
    except (LayoutError, OSError, struct.error) as error:
        print(f"Flash layout: FAIL - {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
