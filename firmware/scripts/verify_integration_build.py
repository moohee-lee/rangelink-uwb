#!/usr/bin/env python3
"""Fail closed when a test-only integration image has a split flash layout."""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path


PARTITION_ENTRY = struct.Struct("<HBBLL16sL")
PARTITION_MAGIC = 0x50AA
EXPECTED_PARTITIONS = (
    ("nvs", 0x01, 0x02, 0x011000, 0x006000, 0),
    ("nvs_keys", 0x01, 0x04, 0x017000, 0x001000, 1),
    ("otadata", 0x01, 0x00, 0x018000, 0x002000, 1),
    ("phy_init", 0x01, 0x01, 0x01A000, 0x001000, 1),
    ("coredump", 0x01, 0x03, 0x01B000, 0x010000, 1),
    ("ota_0", 0x00, 0x10, 0x030000, 0x400000, 0),
    ("ota_1", 0x00, 0x11, 0x430000, 0x400000, 0),
    ("rangelink", 0x01, 0x02, 0x830000, 0x040000, 0),
)


class VerificationError(RuntimeError):
    pass


def read_regular(path: Path, maximum: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"missing regular build artifact: {path}")
    value = path.read_bytes()
    if not value or len(value) > maximum:
        raise VerificationError(f"invalid build artifact size: {path}")
    return value


def define_value(header: str, name: str) -> str | None:
    matches = re.findall(
        rf"^#define[ \t]+{re.escape(name)}[ \t]+([^\r\n]+)$",
        header,
        flags=re.MULTILINE,
    )
    if len(matches) > 1:
        raise VerificationError(f"duplicate build setting: {name}")
    return matches[0].strip() if matches else None


def parse_partitions(value: bytes) -> tuple[tuple[object, ...], ...]:
    if len(value) != 0xC00:
        raise VerificationError("partition table must be exactly 0xC00 bytes")
    records: list[tuple[object, ...]] = []
    for offset in range(0, len(value), PARTITION_ENTRY.size):
        entry = value[offset : offset + PARTITION_ENTRY.size]
        if entry == b"\xff" * PARTITION_ENTRY.size:
            break
        magic, kind, subtype, address, size, raw_label, flags = PARTITION_ENTRY.unpack(
            entry
        )
        if magic != PARTITION_MAGIC:
            # ESP-IDF may append an MD5 record after the actual entries.
            if entry[:2] == b"\xeb\xeb":
                break
            raise VerificationError(f"invalid partition entry at 0x{offset:x}")
        label = raw_label.split(b"\0", 1)[0].decode("ascii")
        records.append((label, kind, subtype, address, size, flags))
    return tuple(records)


def verify(build: Path) -> None:
    build = build.expanduser().resolve()
    app_config = read_regular(build / "config/sdkconfig.h", 2 * 1024 * 1024).decode()
    boot_config = read_regular(
        build / "bootloader/config/sdkconfig.h", 2 * 1024 * 1024
    ).decode()
    for label, config in (("application", app_config), ("bootloader", boot_config)):
        if define_value(config, "CONFIG_PARTITION_TABLE_OFFSET") != "0x10000":
            raise VerificationError(
                f"{label} partition-table offset is not exactly 0x10000"
            )
        for symbol in (
            "CONFIG_SECURE_BOOT",
            "CONFIG_SECURE_FLASH_ENC_ENABLED",
            "CONFIG_FLASH_ENCRYPTION_ENABLED",
        ):
            if define_value(config, symbol) is not None:
                raise VerificationError(f"integration {label} enabled {symbol}")

    if define_value(app_config, "CONFIG_MBEDTLS_SSL_PROTO_TLS1_2") != "1":
        raise VerificationError("integration HTTPS server must enable TLS 1.2")

    if define_value(app_config, "CONFIG_COMPILER_OPTIMIZATION_SIZE") != "1" or any(
        define_value(app_config, symbol) is not None for symbol in (
            "CONFIG_COMPILER_OPTIMIZATION_DEBUG", "CONFIG_COMPILER_OPTIMIZATION_PERF",
            "CONFIG_COMPILER_OPTIMIZATION_NONE",
        )
    ):
        raise VerificationError("integration framework must select size optimization (-Os)")

    if parse_partitions(read_regular(build / "partitions.bin", 0xC00)) != EXPECTED_PARTITIONS:
        raise VerificationError("integration partition table differs from the fixed layout")
    bootloader = read_regular(build / "bootloader.bin", 0xF000)
    firmware = read_regular(build / "firmware.bin", 0x400000)
    if bootloader[0] != 0xE9 or firmware[0] != 0xE9:
        raise VerificationError("bootloader or application lacks the ESP image magic")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {Path(sys.argv[0]).name} BUILD_DIRECTORY", file=sys.stderr)
        return 2
    try:
        verify(Path(sys.argv[1]))
    except (OSError, UnicodeError, VerificationError) as error:
        print(f"RangeLink integration layout: FAIL - {error}", file=sys.stderr)
        return 1
    print("RangeLink integration layout: PASS (bootloader/app/table at 0x10000)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
