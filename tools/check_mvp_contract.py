#!/usr/bin/env python3
"""Verify the frozen legacy v1 contract and authoritative production registry."""

from __future__ import annotations

import configparser
import csv
import json
import re
import struct
import sys
from pathlib import Path

from protocol_codegen import RegistryError, load_registry, sync_generated


ROOT = Path(__file__).resolve().parents[1]


class ContractError(RuntimeError):
    pass


class Verifier:
    def __init__(self) -> None:
        self.count = 0

    def require(self, condition: bool, description: str) -> None:
        if not condition:
            raise ContractError(description)
        self.count += 1

    def contains(self, source: str, expected: str, description: str) -> None:
        self.require(expected in compact(source), f"{description}: expected `{expected}`")

    def matches(self, source: str, pattern: str, description: str) -> None:
        self.require(re.search(pattern, source, re.DOTALL | re.IGNORECASE) is not None,
                     f"{description}: pattern `{pattern}` not found")


def compact(text: str) -> str:
    return re.sub(r"\s+", "", text)


def source_tree(root: Path, suffixes: tuple[str, ...]) -> str:
    paths = sorted(path for path in root.rglob("*") if path.is_file() and path.suffix in suffixes)
    if not paths:
        raise ContractError(f"no source files found under {root.relative_to(ROOT)}")
    return "\n".join(path.read_text(encoding="utf-8") for path in paths)


def load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ContractError(f"cannot read {path.relative_to(ROOT)}: {error}") from error
    if not isinstance(value, dict):
        raise ContractError(f"{path.relative_to(ROOT)} must contain a JSON object")
    return value


def encode_v1_session(version: int, fixture: dict, key_info: bytes) -> bytes:
    return b"".join(
        (
            bytes((version,)),
            fixture["session_id"].to_bytes(4, "big"),
            bytes.fromhex(fixture["phone_address_hex"]),
            bytes.fromhex(fixture["board_address_hex"]),
            bytes((fixture["channel"], fixture["preamble_index"])),
            key_info,
            fixture["slot_duration_rstu"].to_bytes(2, "big"),
        )
    )


def check_registry_and_fixtures(verifier: Verifier, registry: dict) -> tuple[dict, dict]:
    stale = sync_generated(registry, check_only=True)
    verifier.require(not stale, "generated protocol constants are stale: " + ", ".join(map(str, stale)))

    fixture_manifest = registry["fixtures"]
    legacy = load_json(ROOT / fixture_manifest["legacy_v1_ble"]["path"])
    crypto = load_json(ROOT / fixture_manifest["fira_crypto_vectors"]["path"])
    v1 = registry["v1"]

    verifier.require(legacy["protocol_version"] == v1["protocol_version"] == 1,
                     "legacy protocol version drifted")
    verifier.require(legacy["ble_uuids"] == v1["ble"]["uuids"], "legacy BLE UUID fixture drifted")
    verifier.require(bytes.fromhex(legacy["board_address_hex"]) == b"\x02\x00",
                     "legacy board short address drifted")
    key_info = bytes.fromhex(legacy["static_sts_key_info_hex"])
    verifier.require(key_info == bytes((7, 8, 1, 2, 3, 4, 5, 6)),
                     "legacy Static-STS key-info drifted")

    board_info = legacy["board_info"]
    for name, expected_channel, expected_preamble in (
        ("boot_ch5_p10_hex", 5, 10),
        ("configured_ch9_p11_hex", 9, 11),
    ):
        packet = bytes.fromhex(board_info[name])
        verifier.require(len(packet) == v1["ble"]["board_info"]["size_bytes"],
                         f"{name} board-info size drifted")
        verifier.require(
            packet == bytes((1, 2, 2, 0, 1, expected_channel, expected_preamble, 1)),
            f"{name} board-info bytes drifted",
        )

    session_names = set()
    for fixture in legacy["session_packets"]:
        session_names.add(fixture["name"])
        encoded = encode_v1_session(legacy["protocol_version"], fixture, key_info)
        verifier.require(len(encoded) == v1["ble"]["session"]["size_bytes"],
                         f"{fixture['name']} session size drifted")
        verifier.require(encoded == bytes.fromhex(fixture["packet_hex"]),
                         f"{fixture['name']} session bytes drifted")
    verifier.require("legacy_ch9_p11_interop_fixture" in session_names,
                     "neutral CH9/P11 BLE fixture is missing")

    commands = legacy["commands"]
    verifier.require(
        [bytes.fromhex(commands[name])[0] for name in
         ("stop_hex", "start_hex", "reset_counters_hex")] == [0, 1, 2],
        "legacy command bytes drifted",
    )

    telemetry = legacy["telemetry"]
    packet = bytes.fromhex(telemetry["counter_endian_fixture_hex"])
    verifier.require(len(packet) == v1["ble"]["telemetry"]["size_bytes"],
                     "legacy telemetry size drifted")
    verifier.require(
        struct.unpack_from("<IIIi", packet, 4)
        == (
            telemetry["expected_rim_count"],
            telemetry["expected_response_count"],
            telemetry["expected_final_count"],
            telemetry["expected_distance_mm"],
        ),
        "legacy telemetry little-endian fixture drifted",
    )

    vector_names = [vector["name"] for vector in crypto["vectors"]]
    verifier.require("legacy_ch9_p11_interop_fixture" in vector_names,
                     "neutral CH9/P11 crypto fixture is missing")
    verifier.require("qorvo_fira_1_3_provisioned_sts_no_rotation" in vector_names,
                     "FiRa 1.3 P-STS fixture is missing")
    verifier.require(all(token not in " ".join(vector_names).lower()
                         for token in ("s25", "galaxy", "samsung")),
                     "crypto fixture labels must not name a handset model or vendor")
    return legacy, crypto


def check_legacy_sources(verifier: Verifier, registry: dict, legacy: dict) -> None:
    android = source_tree(ROOT / "android/app/src", (".kt",))
    firmware = source_tree(ROOT / "firmware/src", (".cpp", ".cc", ".c", ".hpp", ".h"))
    android_compact = compact(android)
    firmware_compact = compact(firmware)

    verifier.matches(android, r"\bconst\s+val\s+VERSION(?:\s*:\s*(?:Byte|Int))?\s*=\s*1\b",
                     "Android legacy protocol version")
    verifier.matches(android, r"\bconst\s+val\s+SESSION_PACKET_SIZE\s*=\s*21\b",
                     "Android legacy session packet size")
    verifier.matches(android, r"\bconst\s+val\s+TELEMETRY_PACKET_SIZE\s*=\s*20\b",
                     "Android legacy telemetry packet size")
    verifier.contains(android, "slotDurationRstu:Int=2400", "Android legacy 2 ms slot RSTU")
    verifier.require("RangingParameters.CONFIG_UNICAST_DS_TWR" in android,
                     "Android legacy Static-STS FiRa config is missing")
    verifier.require("RangingParameters.RANGING_SLOT_DURATION_2_MILLIS" in android,
                     "Android legacy 2 ms slot selection is missing")
    verifier.require("0x12345678" in android_compact.lower(), "Android legacy session ID fixture is missing")

    key_match = re.search(
        r"STATIC_STS_KEY_INFO\s*=\s*byteArrayOf\((.*?)\)", android, re.DOTALL | re.IGNORECASE
    )
    key_bytes = (
        [int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]{2})", key_match.group(1))]
        if key_match is not None
        else []
    )
    verifier.require(key_bytes == list(bytes.fromhex(legacy["static_sts_key_info_hex"])),
                     "Android legacy Static-STS key-info is missing or changed")

    for name, uuid in legacy["ble_uuids"].items():
        verifier.require(uuid in android.lower(), f"Android legacy {name} UUID is missing")
        verifier.require(uuid in firmware.lower(), f"firmware legacy {name} UUID is missing")

    verifier.matches(firmware, r"\b(?:k\w*)?ProtocolVersion\s*=\s*1\s*;",
                     "firmware legacy protocol version")
    verifier.matches(firmware, r"\b(?:k\w*)?BoardAddress\s*\[\s*2\s*\]\s*=\s*\{\s*0x02\s*,\s*0x00\s*\}",
                     "firmware legacy board address")
    verifier.matches(firmware, r"\b(?:k\w*)?SessionPacketLength\s*=\s*21\s*;",
                     "firmware legacy session packet size")
    verifier.matches(firmware, r"\b(?:k\w*)?TelemetryPacketLength\s*=\s*20\s*;",
                     "firmware legacy telemetry packet size")
    for symbol, value in (
        ("RimSlot", 1),
        ("RrmSlot", 2),
        ("RfmSlot", 3),
        ("MeasurementReportSlot", 4),
        ("ResultReportSlot", 5),
    ):
        verifier.matches(firmware, rf"\b(?:k\w*)?{symbol}\s*=\s*{value}\s*;",
                         f"firmware legacy {symbol}")

    verifier.contains(
        firmware,
        "memcpy(output.baseIv,config.keyInfo+2,6);memcpy(output.baseIv+6,config.keyInfo,2);",
        "legacy Android key-info to FiRa VUpper field order",
    )
    verifier.require("0X725703EA" in firmware_compact.upper(),
                     "firmware legacy CH9/P11 PHY STS vector is missing")
    verifier.matches(firmware, r"buildVUpperVariant\s*\([^;]*,\s*1\s*,",
                     "firmware legacy reversed-vendor VUpper mapping")


def check_toolchain_pins(verifier: Verifier) -> None:
    wrapper = (ROOT / "android/gradle/wrapper/gradle-wrapper.properties").read_text(encoding="utf-8")
    platformio = (ROOT / "firmware/platformio.ini").read_text(encoding="utf-8")
    requirements = (ROOT / "tools/requirements.txt").read_text(encoding="utf-8")
    verifier.require("gradle-9.7.1-bin.zip" in wrapper, "Gradle wrapper pin drifted")
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(platformio)
    verifier.require(config.get("env:rangelink_diagnostic", "extends", fallback="") == "",
                     "diagnostic environment must use the frozen common environment")
    verifier.require(config.get("env:makerfabs_dw3000", "extends", fallback="") == "env:rangelink_diagnostic",
                     "Makerfabs alias must extend the diagnostic environment")
    for environment in ("rangelink_diagnostic", "makerfabs_dw3000"):
        inherited = config.get("env:rangelink_diagnostic", "platform",
                               fallback=config.get("env", "platform", fallback=""))
        pin = config.get(
            f"env:{environment}", "platform",
            fallback=inherited,
        )
        verifier.require(pin == "espressif32@7.1.0",
                         f"PlatformIO pin drifted for {environment}")
    verifier.matches(
        requirements,
        r"(?:^|\n)cryptography[^\n]+(?:\n|$)",
        "cryptography dependency is missing",
    )


def check_firmware_flash_layout(verifier: Verifier) -> None:
    config = configparser.ConfigParser(interpolation=None)
    config.read(ROOT / "firmware/platformio.ini", encoding="utf-8")
    common = config["env"]
    diagnostic = config["env:rangelink_diagnostic"]
    production = config["env:rangelink_production"]

    verifier.require(
        "board_build.partitions" not in common,
        "production partition layout must not be inherited by every firmware environment",
    )
    for name, section, partition_file, application_offset in (
        (
            "diagnostic",
            diagnostic,
            "partitions_diagnostic_16mb.csv",
            0x10000,
        ),
        (
            "production",
            production,
            "partitions_rangelink_16mb.csv",
            0x30000,
        ),
    ):
        verifier.require(
            section.get("board_build.partitions") == partition_file,
            f"{name} partition file drifted",
        )
        verifier.require(
            int(section.get("board_upload.offset_address", ""), 0) == application_offset,
            f"{name} upload application offset drifted",
        )
        with (ROOT / "firmware" / partition_file).open(encoding="utf-8", newline="") as stream:
            rows = csv.reader(line for line in stream if not line.lstrip().startswith("#"))
            app_offsets = [
                int(row[3].strip(), 0)
                for row in rows
                if len(row) >= 5 and row[1].strip().lower() == "app"
            ]
        verifier.require(
            bool(app_offsets) and app_offsets[0] == application_offset,
            f"{name} first app partition offset drifted",
        )

    sdkconfig = (ROOT / "firmware/sdkconfig.defaults").read_text(encoding="utf-8")
    verifier.require(
        "CONFIG_PARTITION_TABLE_OFFSET=0x10000" in sdkconfig,
        "production partition table offset drifted",
    )

    production_builder = (
        ROOT / "firmware/scripts/build_production.sh"
    ).read_text(encoding="utf-8")
    verifier.require(
        '"PLATFORMIO_CORE_DIR=${production_core_dir}"' in production_builder,
        "production PlatformIO core isolation is missing",
    )
    verifier.require(
        'production_environment="${RANGELINK_PRODUCTION_ENV:-rangelink_production}"' in production_builder
        and '-e "${production_environment}"' in production_builder
        and 'case "${production_environment}" in' in production_builder,
        "production build wrapper does not select the production environment",
    )
    verifier.require(
        "-t upload" not in production_builder,
        "production build wrapper must not expose an upload path",
    )


def check() -> int:
    verifier = Verifier()
    try:
        registry = load_registry()
    except RegistryError as error:
        raise ContractError(str(error)) from error
    verifier.require(True, "protocol registry validation")
    legacy, _ = check_registry_and_fixtures(verifier, registry)
    check_legacy_sources(verifier, registry, legacy)
    check_toolchain_pins(verifier)
    check_firmware_flash_layout(verifier)
    return verifier.count


def main() -> None:
    try:
        count = check()
    except (ContractError, OSError, ValueError, KeyError, struct.error) as error:
        print(f"MVP/production contract: FAIL - {error}", file=sys.stderr)
        raise SystemExit(1) from error
    print(f"MVP/production contract: PASS ({count} checks)")


if __name__ == "__main__":
    main()
