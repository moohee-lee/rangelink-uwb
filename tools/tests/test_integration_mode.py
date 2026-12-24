from __future__ import annotations

import json
import importlib.util
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[2]
FIRMWARE_SCRIPTS = REPOSITORY / "firmware/scripts"
if str(FIRMWARE_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(FIRMWARE_SCRIPTS))

import prepare_integration_kit as integration  # noqa: E402
import production_build_contract as production_contract  # noqa: E402
import verify_integration_build as integration_build  # noqa: E402


class IntegrationModeTests(unittest.TestCase):
    def test_android_deadline_bounds_match_board_issuance_lifetimes(self) -> None:
        # The phone charges the complete request round trip against these
        # board issuance lifetimes; a mismatch could accept a late start.
        firmware = (REPOSITORY / "firmware/lib/rangelink_production/src/rangelink_production/ble_application.h").read_text()
        android = (REPOSITORY / "android/app/src/main/java/com/astrix/rangelink/uwb/RangingRequestTimes.kt").read_text()
        for board_name, phone_name in [
            ("kSessionOfferLifetimeMs", "OFFER_LIFETIME_MS"),
            ("kSessionStartDeadlineMs", "START_LIFETIME_MS"),
        ]:
            board = re.search(rf"\b{board_name}\s*=\s*UINT64_C\((\d+)\)", firmware)
            phone = re.search(rf"\b{phone_name}\s*=\s*([\d_]+)L", android)
            self.assertIsNotNone(board)
            self.assertIsNotNone(phone)
            self.assertEqual(int(board[1]), int(phone[1].replace("_", "")))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_integration_discovery_isolated_from_installed_production_driver(self) -> None:
        script = REPOSITORY / "smartthings-edge/scripts/prepare_driver.py"
        spec = importlib.util.spec_from_file_location("prepare_edge_test", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        build = self.root / "edge-build"
        source = REPOSITORY / "smartthings-edge/driver"
        for name in ["config.yml", "src/discovery.lua", "src/config.lua", "search-parameters.yml"]:
            target = build / "driver" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / name, target)
        module.brand_integration_package(build)
        runtime = (build / "driver/src/config.lua").read_text()
        self.assertIn('mdns_service = "_rangelink-test._tcp"', runtime)
        self.assertFalse((build / "driver/search-parameters.yml").exists())
        self.assertIn('mdns_service = "_uwb-access._tcp"', (source / "src/config.lua").read_text())
        self.assertIn('service: _uwb-access._tcp', (source / "search-parameters.yml").read_text())
        firmware = (REPOSITORY / "firmware/lib/rangelink_production/src/platform_lan.cpp").read_text()
        self.assertIn('kLanMdnsService[] = "_rangelink-test"', firmware)
        self.assertIn('kLanMdnsService[] = "_uwb-access"', firmware)

    def test_kit_is_complete_private_and_tamper_evident(self) -> None:
        kit = integration.prepare(self.root)
        integration.validate(kit)
        manifest = json.loads((kit / "integration-kit.json").read_text())

        self.assertEqual("integration-test-only", manifest["mode"])
        self.assertEqual("intentionally-not-enabled", manifest["hardwareSecurity"])
        self.assertEqual(0x40000, manifest["nvsSize"])
        self.assertEqual(
            0o600,
            stat.S_IMODE((kit / "private/integration-rangelink-nvs.bin").stat().st_mode),
        )
        self.assertTrue(
            (kit / "private/android-onboarding-claim.txt")
            .read_text(encoding="ascii")
            .startswith("rlc1.")
        )
        self.assertTrue(
            (kit / "private/pairing-qr-payload.txt")
            .read_text(encoding="ascii")
            .startswith("rl1.")
        )

        public_id = kit / "public/board-id.txt"
        public_id.write_text("tampered\n", encoding="ascii")
        with self.assertRaises(integration.IntegrationKitError):
            integration.validate(kit)

    def test_security_relaxation_is_test_only_and_forbidden_in_release(self) -> None:
        defaults = integration.sdkconfig_defaults().decode("utf-8")
        for symbol in integration.DISABLED_SDKCONFIG:
            self.assertIn(f"# {symbol} is not set", defaults)
        self.assertIn("CONFIG_ESPTOOLPY_FLASHSIZE_16MB=y", defaults)
        self.assertIn(
            "RANGELINK_INTEGRATION",
            production_contract.FORBIDDEN_PRODUCTION_MACROS,
        )

    def test_split_bootloader_partition_offset_is_rejected(self) -> None:
        build = self.root / "build"
        (build / "config").mkdir(parents=True)
        (build / "bootloader/config").mkdir(parents=True)
        valid_app_config = (
            "#define CONFIG_PARTITION_TABLE_OFFSET 0x10000\n"
            "#define CONFIG_MBEDTLS_SSL_PROTO_TLS1_2 1\n"
            "#define CONFIG_COMPILER_OPTIMIZATION_SIZE 1\n"
        )
        valid_boot_config = "#define CONFIG_PARTITION_TABLE_OFFSET 0x10000\n"
        (build / "config/sdkconfig.h").write_text(valid_app_config)
        (build / "bootloader/config/sdkconfig.h").write_text(valid_boot_config)

        table = bytearray()
        for label, kind, subtype, address, size, flags in integration_build.EXPECTED_PARTITIONS:
            table.extend(
                integration_build.PARTITION_ENTRY.pack(
                    integration_build.PARTITION_MAGIC,
                    kind,
                    subtype,
                    address,
                    size,
                    label.encode("ascii").ljust(16, b"\0"),
                    flags,
                )
            )
        table.extend(b"\xff" * (0xC00 - len(table)))
        (build / "partitions.bin").write_bytes(table)
        (build / "bootloader.bin").write_bytes(b"\xe9bootloader")
        (build / "firmware.bin").write_bytes(b"\xe9application")
        integration_build.verify(build)

        (build / "bootloader/config/sdkconfig.h").write_text(
            "#define CONFIG_PARTITION_TABLE_OFFSET 0x8000\n"
        )
        with self.assertRaises(integration_build.VerificationError):
            integration_build.verify(build)

    def test_integration_build_rejects_https_without_tls12(self) -> None:
        build = self.root / "build"
        (build / "config").mkdir(parents=True)
        (build / "bootloader/config").mkdir(parents=True)
        config = "#define CONFIG_PARTITION_TABLE_OFFSET 0x10000\n"
        (build / "config/sdkconfig.h").write_text(config)
        (build / "bootloader/config/sdkconfig.h").write_text(config)

        with self.assertRaisesRegex(
            integration_build.VerificationError,
            "HTTPS server must enable TLS 1.2",
        ):
            integration_build.verify(build)

    def test_integration_build_rejects_unoptimized_or_conflicting_framework(self) -> None:
        build = self.root / "build"
        (build / "config").mkdir(parents=True)
        (build / "bootloader/config").mkdir(parents=True)
        base = ("#define CONFIG_PARTITION_TABLE_OFFSET 0x10000\n"
                "#define CONFIG_MBEDTLS_SSL_PROTO_TLS1_2 1\n")
        (build / "bootloader/config/sdkconfig.h").write_text(base)
        for choice in ("", "#define CONFIG_COMPILER_OPTIMIZATION_DEBUG 1\n",
                       "#define CONFIG_COMPILER_OPTIMIZATION_SIZE 0\n",
                       "#define CONFIG_COMPILER_OPTIMIZATION_SIZE 1\n"
                       "#define CONFIG_COMPILER_OPTIMIZATION_DEBUG 1\n"):
            (build / "config/sdkconfig.h").write_text(base + choice)
            with self.subTest(choice=choice), self.assertRaisesRegex(
                integration_build.VerificationError, "framework must select size optimization"
            ):
                integration_build.verify(build)


if __name__ == "__main__":
    unittest.main()
